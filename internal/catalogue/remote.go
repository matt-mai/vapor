package catalogue

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/matt-mai/vapor/internal/schema/base"
	"github.com/matt-mai/vapor/internal/schema/contents"
)

// MaxRemoteArchiveSize bounds the acquired Git archive before it is cached and
// decompressed. It leaves room for tar overhead above MaxTreeContentSize.
const MaxRemoteArchiveSize int64 = 512 << 20

// MaxRemoteRepositorySize bounds the temporary repository while a remote
// catalogue is fetched. It is twice the archive bound so that pack overhead
// cannot reject a catalogue the archive bound would accept. On Unix the same
// bound is enforced while Git writes: the Git process runs with RLIMIT_FSIZE
// at this value, so the kernel refuses any single file write past it.
const MaxRemoteRepositorySize int64 = 2 * MaxRemoteArchiveSize

const (
	maxGitResponseSize int64 = 1 << 20
	maxGitTreeSize     int64 = 16 << 20
	maxArchiveSize     int64 = MaxRemoteArchiveSize
)

const (
	// remoteFetchTimeout bounds one remote acquisition end to end. Git has no
	// transfer bound of its own, so a stalled or hostile endpoint would otherwise
	// hold a lock until the process is interrupted.
	remoteFetchTimeout = 10 * time.Minute
	// remoteStoragePollInterval is how often the temporary repository is measured.
	// The kernel-level file-size bound is the hard cap on what Git can write;
	// the watch only samples while the fetch runs, so it cannot bound peak usage,
	// and a final measurement after the fetch enforces the bound on the finished
	// repository and fails closed if that measurement itself fails.
	remoteStoragePollInterval = 250 * time.Millisecond
)

// remoteLimits carries the acquisition bounds so a test can compress them.
type remoteLimits struct {
	timeout time.Duration
	storage int64
	poll    time.Duration
}

var defaultRemoteLimits = remoteLimits{
	timeout: remoteFetchTimeout,
	storage: MaxRemoteRepositorySize,
	poll:    remoteStoragePollInterval,
}

// RemoteSource selects one branch, tag or full commit from a catalogue URL.
type RemoteSource struct {
	URL    string
	Branch *string
	Tag    *string
	Commit *string
}

// RemoteSnapshot is an immutable remote catalogue acquisition.
type RemoteSnapshot struct {
	Commit        string
	ArchiveSHA256 string
	ArchiveSize   int64
	Tree          Tree
}

// GitRunner executes Git with bounded standard output.
type GitRunner interface {
	Run(ctx context.Context, limit int64, args ...string) ([]byte, error)
}

// CommandGit runs the host Git executable. Catalogue acquisition needs Git at
// lock time; builds never call it.
type CommandGit struct {
	// FileSizeLimit caps any single file Git may write, enforced by the kernel
	// (RLIMIT_FSIZE) while Git writes. Zero selects MaxRemoteRepositorySize.
	FileSizeLimit int64
}

// fileSizeLimit returns the per-file write cap applied to the Git process.
func (g CommandGit) fileSizeLimit() int64 {
	if g.FileSizeLimit > 0 {
		return g.FileSizeLimit
	}
	return MaxRemoteRepositorySize
}

// ResolveRemote resolves the declared selector, fetches the exact commit and
// snapshots its archive. Commit identity does not authenticate the publisher.
func ResolveRemote(ctx context.Context, git GitRunner, source RemoteSource, store BlobStore) (RemoteSnapshot, error) {
	if ctx == nil {
		return RemoteSnapshot{}, errors.New("resolution context must not be nil")
	}
	if git == nil {
		return RemoteSnapshot{}, errors.New("git runner must not be nil")
	}
	if store == nil {
		return RemoteSnapshot{}, errors.New("blob store must not be nil")
	}
	if err := validateRemoteSource(source); err != nil {
		return RemoteSnapshot{}, err
	}
	return resolveRemoteWithLimits(ctx, git, source, store, defaultRemoteLimits)
}

func resolveRemoteWithLimits(ctx context.Context, git GitRunner, source RemoteSource, store BlobStore,
	limits remoteLimits,
) (RemoteSnapshot, error) {
	acquisition, cancel := context.WithTimeout(ctx, limits.timeout)
	defer cancel()
	commit, err := resolveRemoteCommit(acquisition, git, source)
	if err != nil {
		return RemoteSnapshot{}, err
	}
	archive, err := fetchRemoteArchiveWithLimits(acquisition, git, source.URL, commit, limits)
	if err != nil {
		return RemoteSnapshot{}, err
	}
	tree, err := SnapshotArchive(acquisition, archive, store)
	if err != nil {
		if acquisition.Err() != nil {
			return RemoteSnapshot{}, remoteFailure(acquisition, "catalogue acquisition was canceled")
		}
		return RemoteSnapshot{}, err
	}
	sum := sha256.Sum256(archive)
	return RemoteSnapshot{
		Commit:        commit,
		ArchiveSHA256: hex.EncodeToString(sum[:]),
		ArchiveSize:   int64(len(archive)),
		Tree:          tree,
	}, nil
}

func validateRemoteSource(source RemoteSource) error {
	if err := base.ValidateInputURL(source.URL, false); err != nil {
		return err
	}
	selectors := 0
	for _, selector := range []*string{source.Branch, source.Tag, source.Commit} {
		if selector != nil {
			selectors++
		}
	}
	if selectors != 1 {
		return errors.New("remote catalogue requires exactly one branch, tag or commit")
	}
	if source.Commit != nil {
		if !isCommitHash(*source.Commit) {
			return errors.New("catalogue commit must be a full lowercase 40- or 64-hex object ID")
		}
		return nil
	}
	ref := source.Tag
	if ref == nil {
		ref = source.Branch
	}
	if err := contents.ValidateGitRef(*ref); err != nil {
		return err
	}
	return nil
}

func resolveRemoteCommit(ctx context.Context, git GitRunner, source RemoteSource) (string, error) {
	if source.Commit != nil {
		return *source.Commit, nil
	}
	ref, tag := remoteRef(source)
	args := []string{"ls-remote", source.URL, ref}
	if tag {
		args = append(args, ref+"^{}")
	}
	output, err := git.Run(ctx, maxGitResponseSize, args...)
	if err != nil {
		return "", remoteFailure(ctx, "catalogue ref lookup failed")
	}
	commit, err := parseRemoteRefs(output, ref, tag)
	if err != nil {
		return "", err
	}
	return commit, nil
}

func remoteRef(source RemoteSource) (string, bool) {
	if source.Tag != nil {
		return "refs/tags/" + *source.Tag, true
	}
	return "refs/heads/" + *source.Branch, false
}

func parseRemoteRefs(output []byte, ref string, tag bool) (string, error) {
	peeled := ""
	direct := ""
	for line := range strings.Lines(string(output)) {
		if err := recordRemoteRef(strings.TrimSuffix(line, "\n"), ref, &direct, &peeled); err != nil {
			return "", err
		}
	}
	if tag && peeled != "" {
		return peeled, nil
	}
	if direct == "" {
		return "", errors.New("catalogue selector was not found")
	}
	return direct, nil
}

func recordRemoteRef(line, ref string, direct, peeled *string) error {
	hash, name, ok := strings.Cut(line, "\t")
	if !ok || !isCommitHash(hash) {
		return errors.New("catalogue ref lookup returned malformed data")
	}
	switch name {
	case ref:
		if *direct != "" {
			return errors.New("catalogue ref lookup returned duplicate refs")
		}
		*direct = hash
	case ref + "^{}":
		if *peeled != "" {
			return errors.New("catalogue ref lookup returned duplicate peeled refs")
		}
		*peeled = hash
	}
	return nil
}

func fetchRemoteArchive(ctx context.Context, git GitRunner, url, commit string) ([]byte, error) {
	return fetchRemoteArchiveWithLimits(ctx, git, url, commit, defaultRemoteLimits)
}

func fetchRemoteArchiveWithLimits(ctx context.Context, git GitRunner, url, commit string,
	limits remoteLimits,
) ([]byte, error) {
	dir, err := os.MkdirTemp("", "vapor-catalogue-")
	if err != nil {
		return nil, errors.New("create catalogue acquisition directory failed")
	}
	defer func() { _ = os.RemoveAll(dir) }()
	objectFormat := "sha1"
	if len(commit) == 64 {
		objectFormat = "sha256"
	}
	if _, runErr := git.Run(ctx, maxGitResponseSize, "init", "--bare", "--quiet",
		"--object-format="+objectFormat, dir); runErr != nil {
		return nil, errors.New("initialize catalogue repository failed")
	}
	if fetchErr := fetchRemoteCommit(ctx, git, dir, url, commit, limits); fetchErr != nil {
		return nil, fetchErr
	}
	output, err := git.Run(ctx, maxGitResponseSize, "-C", dir, "rev-parse", "--verify", "FETCH_HEAD^{commit}")
	if err != nil {
		return nil, errors.New("catalogue commit is unavailable")
	}
	if strings.TrimSpace(string(output)) != commit {
		return nil, errors.New("catalogue commit did not resolve to the requested object")
	}
	if inspectErr := inspectRemoteTree(ctx, git, dir, commit); inspectErr != nil {
		return nil, inspectErr
	}
	archive, err := git.Run(ctx, maxArchiveSize, "-C", dir, "archive", "--format=tar.gz", commit)
	if err != nil {
		return nil, errors.New("catalogue archive acquisition failed")
	}
	return archive, nil
}

// fetchRemoteCommit fetches exactly one commit while the temporary repository is
// measured. Git has no transfer bound, so the fetch runs under a kernel-enforced
// per-file write cap (RLIMIT_FSIZE at the storage bound): the kernel refuses a
// pack write past the bound while Git writes, the sampling watch cancels a fetch
// that grows past it, and the final measurement rejects a finished repository
// above it.
func fetchRemoteCommit(ctx context.Context, git GitRunner, dir, url, commit string, limits remoteLimits) error {
	fetchCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	watch := startStorageWatch(ctx, dir, limits.storage, limits.poll, cancel)
	_, err := git.Run(fetchCtx, maxGitResponseSize, "-C", dir, "fetch", "--quiet", "--depth=1", "--no-tags", url,
		commit)
	full := watch.stopAndReport(ctx)
	size, sizeErr := repositorySizeStrict(ctx, dir)
	if sizeErr != nil {
		if ctx.Err() != nil {
			return remoteFailure(ctx, "catalogue commit is unavailable")
		}
		// Fail closed: a measurement that could not run must not read as
		// "under the limit".
		return errors.New("catalogue temporary storage could not be measured")
	}
	if !full && size > limits.storage {
		// The watch only samples, so a fetch that outgrew the bound between
		// polls is caught by measuring the finished repository. A pack the
		// kernel capped while writing still leaves the repository above the
		// bound once the small repository files are counted.
		full = true
	}
	if full {
		return errors.New("catalogue fetch exceeded the temporary storage limit")
	}
	if err != nil {
		if errors.Is(err, errGitFileSizeLimit) {
			// The kernel refused a Git write past the file-size bound.
			return errors.New("catalogue fetch exceeded the temporary storage limit")
		}
		return remoteFailure(ctx, "catalogue commit is unavailable")
	}
	return nil
}

// remoteFailure reports an exhausted acquisition bound instead of a command
// failure, so a timeout is not mistaken for a bad commit or ref.
func remoteFailure(ctx context.Context, message string) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return errors.New("catalogue acquisition timed out")
	}
	return errors.New(message)
}

type storageWatch struct {
	ctx      context.Context
	dir      string
	limit    int64
	interval time.Duration
	cancel   context.CancelFunc
	stop     chan struct{}
	done     chan struct{}
	size     int64
	full     bool
}

func startStorageWatch(ctx context.Context, dir string, limit int64, interval time.Duration,
	cancel context.CancelFunc,
) *storageWatch {
	watch := &storageWatch{
		ctx: ctx, dir: dir, limit: limit, interval: interval, cancel: cancel,
		stop: make(chan struct{}), done: make(chan struct{}),
	}
	go watch.run()
	return watch
}

func (w *storageWatch) run() {
	defer close(w.done)
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	for {
		select {
		case <-w.stop:
			return
		case <-w.ctx.Done():
			return
		case <-ticker.C:
			// Sampling stays best-effort: the final measurement after the
			// fetch is the one that must not fail silently.
			if size, err := repositorySize(w.ctx, w.dir); err == nil {
				w.size = size
			}
			if w.size > w.limit {
				w.full = true
				w.cancel()
				return
			}
		}
	}
}

// stopAndReport joins the watcher, but not past ctx: a canceled acquisition
// must not wait on a watcher that is still walking the repository.
func (w *storageWatch) stopAndReport(ctx context.Context) bool {
	close(w.stop)
	select {
	case <-w.done:
		return w.full
	case <-ctx.Done():
		return false
	}
}

// repositorySize sums the regular files below dir for the periodic sample. The
// walk stops as soon as ctx is done, so a canceled acquisition is not held by
// the measurement. An entry that vanishes or cannot be inspected mid-fetch is
// skipped rather than failing the sample, but a failure to read the root
// itself is reported so a failed scan cannot read as "under the limit"; the
// final post-fetch measurement is repositorySizeStrict.
func repositorySize(ctx context.Context, dir string) (int64, error) {
	return walkRepositorySize(ctx, dir, false)
}

// repositorySizeStrict is the final measurement after the fetch, when no writer
// is mutating the repository anymore. The walk still stops as soon as ctx is
// done. It fails closed on any walk or stat error anywhere below dir: an
// incomplete measurement must not read as "under the limit".
func repositorySizeStrict(ctx context.Context, dir string) (int64, error) {
	return walkRepositorySize(ctx, dir, true)
}

func walkRepositorySize(ctx context.Context, dir string, strict bool) (int64, error) {
	sizer := &repositorySizer{ctx: ctx, dir: dir, strict: strict}
	err := filepath.WalkDir(dir, sizer.walk)
	return sizer.size, err
}

// repositorySizer accumulates the regular-file bytes of one walk. In strict
// mode every error is reported; a best-effort sample skips what it cannot read.
type repositorySizer struct {
	ctx    context.Context
	dir    string
	strict bool
	size   int64
}

func (s *repositorySizer) walk(path string, entry fs.DirEntry, walkErr error) error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if walkErr != nil {
		if s.strict || path == s.dir {
			return walkErr
		}
		return nil //nolint:nilerr // A concurrent removal is not a sample failure.
	}
	info, infoErr := entry.Info()
	if infoErr != nil {
		if s.strict {
			return infoErr
		}
		return nil //nolint:nilerr // A concurrent removal is not a sample failure.
	}
	if info.Mode().IsRegular() {
		s.size += info.Size()
	}
	return nil
}

func inspectRemoteTree(ctx context.Context, git GitRunner, dir, commit string) error {
	output, err := git.Run(ctx, maxGitTreeSize, "-C", dir, "ls-tree", "-r", "-z", "--full-tree", commit)
	if err != nil {
		return errors.New("catalogue tree inspection failed")
	}
	return validateRemoteTree(output)
}

func validateRemoteTree(output []byte) error {
	for record := range bytes.SplitSeq(output, []byte{0}) {
		if len(record) == 0 {
			continue
		}
		metadata, _, found := bytes.Cut(record, []byte{'\t'})
		fields := bytes.Fields(metadata)
		if !found || len(fields) != 3 {
			return errors.New("catalogue tree inspection returned malformed data")
		}
		if string(fields[0]) == "160000" || string(fields[1]) == "commit" {
			return errors.New("catalogue tree contains a gitlink")
		}
	}
	return nil
}

func isCommitHash(value string) bool {
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	for _, char := range value {
		if !strings.ContainsRune("0123456789abcdef", char) {
			return false
		}
	}
	return true
}

// gitWaitDelay bounds how long Run waits on the standard output pipe after the
// git process exits or the context is canceled. A killed git can leave a
// helper holding the inherited pipe open; without a delay, Run would block on
// that helper instead of returning at the deadline.
var gitWaitDelay = 5 * time.Second

// Run executes Git without a shell and bounds its standard output. On Unix the
// Git process is started through the wrapper re-execution, so RLIMIT_FSIZE
// caps any file Git writes while it runs; a Git killed by SIGXFSZ is reported
// as errGitFileSizeLimit rather than a plain command failure.
func (g CommandGit) Run(ctx context.Context, limit int64, args ...string) ([]byte, error) {
	if limit <= 0 {
		return nil, errors.New("git output limit must be positive")
	}
	cmd, err := commandGit(ctx, args...)
	if err != nil {
		return nil, err
	}
	cmd.WaitDelay = gitWaitDelay
	cmd.Env = append(os.Environ(), gitWrapperEnvs(g.fileSizeLimit())...)
	cmd.Env = append(cmd.Env, "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")
	cmd.Stderr = io.Discard
	output := &limitedBuffer{limit: limit}
	cmd.Stdout = output
	err = cmd.Run()
	if output.overflow {
		return nil, errGitOutputTooLarge
	}
	if err != nil {
		if isFileSizeSignal(err) {
			return nil, errGitFileSizeLimit
		}
		return nil, errors.New("git command failed")
	}
	return output.Bytes(), nil
}

var errGitOutputTooLarge = errors.New("git output exceeded the configured limit")

// errGitFileSizeLimit reports that the kernel refused a Git write past the
// RLIMIT_FSIZE cap, so the acquisition hit its storage bound while writing.
var errGitFileSizeLimit = errors.New("git file size limit reached")

type limitedBuffer struct {
	data     bytes.Buffer
	limit    int64
	overflow bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if int64(b.data.Len())+int64(len(p)) > b.limit {
		b.overflow = true
		return 0, fmt.Errorf("git output exceeds %d bytes", b.limit)
	}
	return b.data.Write(p)
}

func (b *limitedBuffer) Bytes() []byte {
	return b.data.Bytes()
}
