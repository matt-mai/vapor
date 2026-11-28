// Package pro authenticates selected Ubuntu Pro archive requests with
// credentials from APT auth configuration.
package pro

import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/matt-mai/vapor/internal/schema/base"
)

// DefaultAuthDir is APT's per-machine credential directory.
const DefaultAuthDir = "/etc/apt/auth.conf.d"

// Environment variables that replace credential-file lookup when set.
const (
	EnvUsername = "VAPOR_PRO_USERNAME"
	EnvPassword = "VAPOR_PRO_PASSWORD" //nolint:gosec // Environment variable name, not a secret.
)

// MaxAuthDirSize bounds the credential files read from one auth directory.
const MaxAuthDirSize int64 = 1 << 20

const httpsScheme = "https"

// ErrCredentialsNotFound reports that no entry matches the selected archive.
var ErrCredentialsNotFound = errors.New("pro archive credentials not found")

// Credentials hold one APT machine login. Values remain in memory only and are
// redacted from formatting.
type Credentials struct {
	username string
	password string
}

// Empty reports whether the entry has no login.
func (c Credentials) Empty() bool {
	return c.username == "" && c.password == ""
}

// String implements fmt.Stringer without exposing either value.
func (c Credentials) String() string { return "pro credentials [redacted]" }

// GoString implements fmt.GoStringer without exposing either value.
func (c Credentials) GoString() string { return c.String() }

// LoadDefaultCredentials uses VAPOR_PRO_USERNAME/VAPOR_PRO_PASSWORD when the
// username is set, replacing credential-file lookup. Otherwise it searches
// VAPOR_AUTH_DIR, or DefaultAuthDir when unset.
func LoadDefaultCredentials(archiveURL string) (Credentials, error) {
	if _, err := credentialsQueryFor(archiveURL); err != nil {
		return Credentials{}, err
	}
	username := os.Getenv(EnvUsername)
	password := os.Getenv(EnvPassword)
	if username != "" {
		return Credentials{username: username, password: password}, nil
	}
	if password != "" {
		return Credentials{}, errors.New("pro credentials environment is incomplete")
	}
	dir := os.Getenv("VAPOR_AUTH_DIR")
	if dir == "" {
		dir = DefaultAuthDir
	}
	return LoadCredentials(archiveURL, dir)
}

// LoadCredentials returns the first matching machine entry for archiveURL.
// Files are searched in lexical order. A missing directory or unmatched entry
// reports ErrCredentialsNotFound.
func LoadCredentials(archiveURL, authDir string) (Credentials, error) {
	query, err := credentialsQueryFor(archiveURL)
	if err != nil {
		return Credentials{}, err
	}
	if authDir == "" {
		return Credentials{}, ErrCredentialsNotFound
	}
	// Anchor to the directory so entries are opened relative to it: a path
	// swapped for a symlink after the listing is refused, not followed.
	root, err := openAuthRoot(authDir)
	if err != nil {
		return Credentials{}, err
	}
	defer func() { _ = root.Close() }()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return Credentials{}, errors.New("cannot read pro credentials directory")
	}
	budget := MaxAuthDirSize
	for _, entry := range entries {
		if !authFileCandidate(entry) {
			continue
		}
		credentials, matched, err := credentialsFromFile(root, entry.Name(), query, &budget)
		if err != nil {
			return Credentials{}, err
		}
		if matched {
			return credentials, nil
		}
	}
	return Credentials{}, ErrCredentialsNotFound
}

func openAuthRoot(authDir string) (*os.Root, error) {
	root, err := os.OpenRoot(authDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrCredentialsNotFound
		}
		return nil, errors.New("cannot read pro credentials directory")
	}
	return root, nil
}

func authFileCandidate(entry fs.DirEntry) bool {
	name := entry.Name()
	if strings.HasPrefix(name, ".") || entry.IsDir() || entry.Type()&fs.ModeSymlink != 0 {
		return false
	}
	ext := filepath.Ext(name)
	return ext == "" || ext == ".conf"
}

func credentialsFromFile(root *os.Root, name string, query credentialsQuery, budget *int64) (Credentials, bool, error) {
	// Open relative to the directory without following links; a symlink
	// swapped in after the listing fails here instead of being followed.
	// O_NONBLOCK keeps the open from blocking on a FIFO or device entry;
	// it has no effect on the regular files the validation below requires.
	// An open failure on a regular file (permissions, a vanished entry,
	// resource exhaustion) is a read error, not a nonmatch: skipping an
	// unreadable candidate could report "credentials not found" or let a
	// later candidate supply credentials for an archive it does not match.
	//nolint:gosec // name is a directory entry name from ReadDir, not caller text.
	file, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		// A symlink is refused, not followed: it is a nonmatch. Root
		// reports an escaping link as a synthetic "path escapes" error
		// rather than ELOOP, so classify with Lstat as well. Any other
		// non-regular entry (a socket refuses the open with ENXIO) is a
		// nonmatch like the descriptor check below, not a fatal error.
		if errors.Is(err, unix.ELOOP) {
			return Credentials{}, false, nil
		}
		if info, lerr := root.Lstat(name); lerr == nil && !info.Mode().IsRegular() {
			return Credentials{}, false, nil
		}
		return Credentials{}, false, errors.New("cannot read pro credentials file")
	}
	defer func() { _ = file.Close() }()
	// Validate the opened descriptor, not the listed entry: only the file
	// behind this handle is read. A non-regular entry is a nonmatch; a
	// failed stat leaves the file type unknown and fails closed.
	info, err := file.Stat()
	if err != nil {
		return Credentials{}, false, errors.New("cannot read pro credentials file")
	}
	if !info.Mode().IsRegular() {
		return Credentials{}, false, nil
	}
	// The descriptor is a regular file; blocking reads are fine now.
	if err = unix.SetNonblock(int(file.Fd()), false); err != nil {
		return Credentials{}, false, errors.New("cannot read pro credentials file")
	}
	// Charge the budget for bytes actually consumed, not the stat size: a
	// sparse or truncated file must not exhaust the budget it never read.
	// The +1 detects a file with more content than the budget allows.
	remaining := *budget
	counting := &countingReader{reader: io.LimitReader(file, remaining+1)}
	credentials, matched, err := parseAuthFile(counting, query)
	*budget -= counting.read
	if err != nil {
		return Credentials{}, false, err
	}
	if counting.read > remaining {
		return Credentials{}, false, errors.New("pro credentials directory is too large")
	}
	return credentials, matched, nil
}

// countingReader records how many bytes pass through it.
type countingReader struct {
	reader io.Reader
	read   int64
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	r.read += int64(n)
	return n, err
}

func parseAuthFile(reader io.Reader, query credentialsQuery) (Credentials, bool, error) {
	tokens := newAuthTokens(reader)
	var entry authParse
	for {
		token, ok := tokens.next()
		if !ok {
			break
		}
		done, err := entry.consume(tokens, token, query)
		if err != nil {
			return Credentials{}, false, err
		}
		if done {
			return entry.credentials()
		}
	}
	if err := tokens.err(); err != nil {
		return Credentials{}, false, errors.New("pro credentials file is malformed")
	}
	if entry.matched {
		return entry.credentials()
	}
	return Credentials{}, false, nil
}

// authTokens yields whitespace-separated tokens, dropping full-line and
// trailing comments. APT auth files use '#' for both.
type authTokens struct {
	scanner *bufio.Scanner
	pending []string
	errVal  error
}

func newAuthTokens(reader io.Reader) *authTokens {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 64*1024)
	scanner.Split(bufio.ScanLines)
	return &authTokens{scanner: scanner}
}

func (tokens *authTokens) next() (string, bool) {
	for len(tokens.pending) == 0 {
		if tokens.errVal != nil || !tokens.scanner.Scan() {
			return "", false
		}
		tokens.pending = authLineFields(tokens.scanner.Text())
	}
	token := tokens.pending[0]
	tokens.pending = tokens.pending[1:]
	return token, true
}

func (tokens *authTokens) err() error {
	if tokens.errVal != nil {
		return tokens.errVal
	}
	return tokens.scanner.Err()
}

func authLineFields(line string) []string {
	fields := strings.Fields(line)
	for i := range fields {
		if strings.HasPrefix(fields[i], "#") {
			return fields[:i]
		}
	}
	return fields
}

type authParse struct {
	matched  bool
	login    string
	password string
}

func (p *authParse) consume(tokens *authTokens, token string, query credentialsQuery) (bool, error) {
	if token != "machine" {
		return false, p.readCredential(tokens, token)
	}
	if p.matched {
		return true, nil
	}
	return false, p.readMachine(tokens, query)
}

func (p *authParse) credentials() (Credentials, bool, error) {
	return authEntry(p.login, p.password)
}

func (p *authParse) readMachine(tokens *authTokens, query credentialsQuery) error {
	machine, ok := tokens.next()
	if !ok {
		return errors.New("pro credentials file is malformed")
	}
	parsed, ok := parseMachine(machine)
	p.matched = ok && parsed.matches(query)
	p.login, p.password = "", ""
	return nil
}

// readCredential consumes a field's value even when the stanza does not match,
// so a value spelled like a keyword cannot be read as the next stanza.
func (p *authParse) readCredential(tokens *authTokens, token string) error {
	if token != "login" && token != "password" {
		return nil
	}
	value, ok := tokens.next()
	if !ok {
		return errors.New("pro credentials file is malformed")
	}
	if !p.matched {
		return nil
	}
	if token == "login" {
		p.login = value
	} else {
		p.password = value
	}
	return nil
}

func authEntry(login, password string) (Credentials, bool, error) {
	if login == "" {
		return Credentials{}, false, errors.New("pro credentials entry is incomplete")
	}
	return Credentials{username: login, password: password}, true, nil
}

type credentialsQuery struct {
	scheme string
	host   string
	port   string
	path   string
}

func credentialsQueryFor(archiveURL string) (credentialsQuery, error) {
	if err := base.ValidateInputURL(archiveURL, true); err != nil {
		return credentialsQuery{}, errors.New("pro archive URL must be a credential-free HTTPS URL")
	}
	parsed, err := url.Parse(archiveURL)
	if err != nil {
		return credentialsQuery{}, errors.New("pro archive URL is malformed")
	}
	return credentialsQuery{
		scheme: parsed.Scheme,
		host:   strings.ToLower(parsed.Hostname()),
		port:   normalizedPort(parsed),
		path:   parsed.Path,
	}, nil
}

func parseMachine(value string) (credentialsQuery, bool) {
	if !strings.Contains(value, "://") {
		value = httpsScheme + "://" + value
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != httpsScheme || parsed.Hostname() == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return credentialsQuery{}, false
	}
	return credentialsQuery{
		scheme: parsed.Scheme,
		host:   strings.ToLower(parsed.Hostname()),
		port:   normalizedPort(parsed),
		path:   parsed.Path,
	}, true
}

func normalizedPort(value *url.URL) string {
	if port := value.Port(); port != "" {
		return port
	}
	if value.Scheme == "https" {
		return "443"
	}
	return ""
}

func (m credentialsQuery) matches(archive credentialsQuery) bool {
	if m.scheme != archive.scheme || m.host != archive.host || m.port != archive.port {
		return false
	}
	machinePath := strings.TrimSuffix(m.path, "/")
	archivePath := strings.TrimSuffix(archive.path, "/")
	return machinePath == "" || archivePath == machinePath ||
		strings.HasPrefix(archivePath, machinePath+"/")
}
