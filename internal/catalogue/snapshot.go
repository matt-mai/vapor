package catalogue

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/klauspost/compress/gzip"

	"github.com/matt-mai/vapor/internal/schema/base"
)

// MaxArchiveDecompressedSize bounds tar bytes after decompression. It allows
// maximum-size file content plus one maximum-length path and header per entry.
const MaxArchiveDecompressedSize int64 = MaxTreeContentSize + MaxTreeEntries*(MaxTreePathSize+512)

// MaxArchiveHeaders bounds every header block processed from an archive,
// including PAX and GNU metadata headers that do not become tree entries.
const MaxArchiveHeaders = MaxTreeEntries + 1

// directoryChunkSize bounds how many directory entries one read returns, so
// the walk holds only one chunk of names in memory at a time.
const directoryChunkSize = 64

// BlobStore publishes verified content-addressed bytes while ctx is live.
type BlobStore interface {
	StoreContext(ctx context.Context, reader io.Reader, digest string, size int64) error
}

// SnapshotDirectory resolves declaredPath against specDir, validates its tree
// and caches every regular file byte for offline use.
func SnapshotDirectory(specDir, declaredPath string, store BlobStore) (Tree, error) {
	if specDir == "" {
		return Tree{}, errors.New("spec directory must not be empty")
	}
	if store == nil {
		return Tree{}, errors.New("blob store must not be nil")
	}
	if err := base.ValidateLocalPath(declaredPath); err != nil {
		return Tree{}, err
	}
	root, err := os.OpenRoot(filepath.Join(specDir, filepath.FromSlash(declaredPath)))
	if err != nil {
		return Tree{}, errors.New("open catalogue directory failed")
	}
	defer func() { _ = root.Close() }()

	entries, err := readDirectoryEntries(root, store)
	if err != nil {
		return Tree{}, err
	}
	return NewTree(entries)
}

// SnapshotArchive validates and caches a verified tar or tar.gz catalogue
// archive, then returns its canonical tree. The walk, every cache write, the
// final tree validation and the archive publication all stop as soon as ctx
// is done, so a canceled acquisition does not keep publishing past its
// deadline.
func SnapshotArchive(ctx context.Context, data []byte, store BlobStore) (Tree, error) {
	if ctx == nil {
		return Tree{}, errors.New("snapshot context must not be nil")
	}
	return snapshotArchiveWithHeaderLimit(ctx, data, store, MaxArchiveHeaders)
}

// snapshotArchiveWithHeaderLimit is SnapshotArchive with an explicit header
// limit. Walking the real limit means processing a hundred thousand headers, so
// the header-bound test passes a small one.
func snapshotArchiveWithHeaderLimit(ctx context.Context, data []byte, store BlobStore, maxHeaders int) (Tree, error) {
	if store == nil {
		return Tree{}, errors.New("blob store must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return Tree{}, err
	}
	reader, closeReader, err := archiveReader(data)
	if err != nil {
		return Tree{}, err
	}
	if closeReader != nil {
		defer func() { _ = closeReader.Close() }()
	}
	decompressed := &archiveBudgetReader{ctx: ctx, reader: reader, limit: MaxArchiveDecompressedSize}
	entries, err := readArchiveEntries(ctx, decompressed, store, maxHeaders)
	if err != nil {
		return Tree{}, err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return Tree{}, ctxErr
	}
	tree, err := NewTree(entries)
	if err != nil {
		return Tree{}, err
	}
	if err := cacheArchive(ctx, data, store); err != nil {
		return Tree{}, err
	}
	return tree, nil
}

func readDirectoryEntries(root *os.Root, store BlobStore) ([]Entry, error) {
	walk := &directoryWalk{
		root:       root,
		store:      store,
		maxEntries: MaxTreeEntries,
		chunkSize:  directoryChunkSize,
		entries:    make([]Entry, 0, directoryChunkSize),
		budget:     MaxTreeContentSize,
	}
	if err := walk.run("."); err != nil {
		return nil, err
	}
	return walk.entries, nil
}

// directoryWalk enumerates a catalogue directory in bounded chunks. fs.WalkDir
// reads and sorts a whole directory before the first callback, so its entry
// limit could only fire after the full enumeration; charging the limit before
// each entry is processed stops the walk before an over-limit entry is read
// or cached.
type directoryWalk struct {
	root       *os.Root
	store      BlobStore
	maxEntries int
	chunkSize  int
	entries    []Entry
	budget     int64
}

func (w *directoryWalk) run(dir string) error {
	file, err := w.root.Open(dir)
	if err != nil {
		return fmt.Errorf("read catalogue entry %q", dir)
	}
	defer func() { _ = file.Close() }()
	for {
		chunk, err := file.ReadDir(w.chunkSize)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read catalogue entry %q", dir)
		}
		if err := w.runChunk(dir, chunk); err != nil {
			return err
		}
	}
}

func (w *directoryWalk) runChunk(dir string, chunk []fs.DirEntry) error {
	slices.SortFunc(chunk, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	for _, item := range chunk {
		if err := w.runEntry(dir, item); err != nil {
			return err
		}
	}
	return nil
}

func (w *directoryWalk) runEntry(dir string, item fs.DirEntry) error {
	// Charge the entry before doing its work: a file past the limit must be
	// rejected without being read or cached.
	if len(w.entries) >= w.maxEntries {
		return fmt.Errorf("catalogue tree has more than %d entries", w.maxEntries)
	}
	name := path.Join(dir, item.Name())
	entry, err := snapshotDirectoryEntry(w.root, name, &w.budget, w.store)
	if err != nil {
		return err
	}
	if err := appendTreeEntry(&w.entries, &entry, w.maxEntries); err != nil {
		return err
	}
	if item.IsDir() {
		return w.run(name)
	}
	return nil
}

func snapshotDirectoryEntry(root *os.Root, name string, budget *int64, store BlobStore) (Entry, error) {
	info, err := root.Lstat(filepath.FromSlash(name))
	if err != nil {
		return Entry{}, fmt.Errorf("read catalogue entry %q", name)
	}
	switch {
	case info.IsDir():
		return Entry{Path: name, Kind: KindDir}, nil
	case info.Mode()&fs.ModeSymlink != 0:
		target, err := root.Readlink(filepath.FromSlash(name))
		if err != nil {
			return Entry{}, fmt.Errorf("read catalogue symlink %q", name)
		}
		return Entry{Path: name, Kind: KindSymlink, Target: target}, nil
	case info.Mode().IsRegular():
		return snapshotDirectoryFile(root, name, info.Size(), budget, store)
	default:
		return Entry{}, fmt.Errorf("catalogue entry %q has an unsupported file type", name)
	}
}

func snapshotDirectoryFile(root *os.Root, name string, size int64, budget *int64,
	store BlobStore) (Entry, error) {
	limit := min(MaxTreeFileSize, *budget)
	if size > limit {
		return Entry{}, fmt.Errorf("catalogue file %q exceeds the size limit", name)
	}
	data, opened, err := readCatalogueFile(root, name, limit)
	if err != nil {
		return Entry{}, err
	}
	*budget -= int64(len(data))
	// Local directory snapshots are not bound to an acquisition deadline.
	return cachedFileEntry(context.Background(), name, opened.Mode().Perm()&0o111 != 0, data, store)
}

func readArchiveEntries(ctx context.Context, reader *archiveBudgetReader, store BlobStore, maxHeaders int) ([]Entry, error) {
	entries := make([]Entry, 0, 64)
	budget := MaxTreeContentSize
	archive := tar.NewReader(&headerCountingReader{reader: reader, maxHeaders: maxHeaders})
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry, skip, done, err := nextArchiveEntry(ctx, archive, &budget, store)
		if err != nil {
			return nil, err
		}
		if done {
			return entries, reader.finish()
		}
		if skip {
			continue
		}
		if err := appendTreeEntry(&entries, &entry, MaxTreeEntries); err != nil {
			return nil, err
		}
	}
}

func nextArchiveEntry(ctx context.Context, archive *tar.Reader, budget *int64, store BlobStore) (Entry, bool, bool, error) {
	header, err := archive.Next()
	if errors.Is(err, io.EOF) {
		return Entry{}, false, true, nil
	}
	if errors.Is(err, errTooManyArchiveHeaders) {
		return Entry{}, false, false, err
	}
	if err != nil {
		return Entry{}, false, false, errors.New("catalogue archive is not a valid tar archive")
	}
	entry, skip, err := snapshotArchiveEntry(ctx, archive, header, budget, store)
	return entry, skip, false, err
}

func snapshotArchiveEntry(ctx context.Context, archive *tar.Reader, header *tar.Header, budget *int64,
	store BlobStore,
) (Entry, bool, error) {
	name, skip := archiveEntryName(header.Name, header.Typeflag == tar.TypeDir)
	if skip {
		return Entry{}, true, nil
	}
	switch header.Typeflag {
	case tar.TypeDir:
		return Entry{Path: name, Kind: KindDir}, false, nil
	case tar.TypeReg:
		entry, err := snapshotArchiveFile(ctx, archive, header, name, budget, store)
		return entry, false, err
	case tar.TypeSymlink:
		return Entry{Path: name, Kind: KindSymlink, Target: header.Linkname}, false, nil
	case tar.TypeXHeader, tar.TypeXGlobalHeader:
		return Entry{}, true, nil
	default:
		return Entry{}, false, fmt.Errorf("catalogue archive entry %q has an unsupported type", name)
	}
}

func snapshotArchiveFile(ctx context.Context, archive *tar.Reader, header *tar.Header, name string, budget *int64,
	store BlobStore,
) (Entry, error) {
	if header.Size < 0 || header.Size > MaxTreeFileSize || header.Size > *budget {
		return Entry{}, fmt.Errorf("catalogue archive file %q exceeds the size limit", name)
	}
	content, err := io.ReadAll(io.LimitReader(archive, header.Size+1))
	if err != nil || int64(len(content)) != header.Size {
		return Entry{}, errors.New("catalogue archive contains truncated file data")
	}
	*budget -= header.Size
	return cachedFileEntry(ctx, name, header.Mode&0o111 != 0, content, store)
}

type archiveBudgetReader struct {
	ctx    context.Context
	reader io.Reader
	read   int64
	limit  int64
}

var errArchiveTooLarge = errors.New("catalogue archive exceeds the decompressed size limit")

func (r *archiveBudgetReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if r.read > r.limit {
		return 0, errArchiveTooLarge
	}
	n, err := r.reader.Read(data)
	r.read += int64(n)
	if r.read > r.limit {
		return n, errArchiveTooLarge
	}
	return n, err
}

// finish reads the stream to its end under the same budget. A tar reader stops
// at the end-of-archive marker, so only this drain reaches the gzip trailer
// where the checksum and length are verified.
func (r *archiveBudgetReader) finish() error {
	_, err := io.Copy(io.Discard, r)
	if errors.Is(err, errArchiveTooLarge) {
		return err
	}
	if err != nil {
		if r.ctx.Err() != nil {
			return r.ctx.Err()
		}
		return errors.New("catalogue archive failed integrity validation")
	}
	return nil
}

// errTooManyArchiveHeaders is wrapped with the limit in use when an archive
// exceeds its header bound.
var errTooManyArchiveHeaders = errors.New("too many archive headers")

const tarBlockSize = 512

// headerCountingReader sits between the budget reader and the tar.Reader and
// counts every 512-byte header block the tar.Reader processes. tar.Reader
// consumes PAX and GNU long-name metadata headers internally and merges them
// into the following entry, so counting only returned entries would miss
// them; walking the blocks counts each metadata header as it is read. The
// size field of each header says how many data blocks follow, which keeps the
// block walk in step with the tar.Reader — except that a size record in a PAX
// extended header replaces the next entry's own size field, which the walk
// honors.
type headerCountingReader struct {
	reader     io.Reader
	maxHeaders int
	headers    int
	// dataBlocksLeft counts 512-byte data blocks still to pass through before
	// the next header block.
	dataBlocksLeft int64
	// pax scans the data blocks of a PAX extended header for a size record;
	// paxScanLeft counts those blocks still to pass through.
	pax         paxSizeScanner
	paxScanLeft int64
	// paxSize and hasPaxSize carry the scanned size record to the next entry
	// header, like the tar.Reader's merge of PAX records.
	paxSize    int64
	hasPaxSize bool
	// endSeen marks the first all-zero end-of-archive block; nothing after it
	// is processed as a header.
	endSeen  bool
	block    [tarBlockSize]byte
	blockLen int
	blockOff int
	// pendingErr is delivered once the partial block in flight is served.
	pendingErr error
}

func (r *headerCountingReader) Read(p []byte) (int, error) {
	for r.blockOff >= r.blockLen {
		if r.pendingErr != nil {
			err := r.pendingErr
			r.pendingErr = nil
			return 0, err
		}
		n, err := io.ReadFull(r.reader, r.block[:])
		if n == 0 {
			return 0, err
		}
		r.blockLen, r.blockOff = n, 0
		if err == nil {
			if classifyErr := r.classifyBlock(); classifyErr != nil {
				r.blockLen, r.blockOff = 0, 0
				return 0, classifyErr
			}
		} else {
			r.pendingErr = err
		}
	}
	n := copy(p, r.block[r.blockOff:r.blockLen])
	r.blockOff += n
	return n, nil
}

// classifyBlock runs when a full block was read: either it is entry data the
// tar.Reader is consuming, or the next header it will process.
func (r *headerCountingReader) classifyBlock() error {
	if r.dataBlocksLeft > 0 {
		r.dataBlocksLeft--
		if r.paxScanLeft > 0 {
			r.paxScanLeft--
			r.pax.feed(r.block[:])
			if r.paxScanLeft == 0 && r.pax.found {
				r.paxSize, r.hasPaxSize = r.pax.size, true
			}
		}
		return nil
	}
	if r.endSeen || isZeroBlock(r.block[:]) {
		r.endSeen = true
		return nil
	}
	r.headers++
	if r.headers > r.maxHeaders {
		return fmt.Errorf("catalogue archive has more than %d headers: %w", r.maxHeaders, errTooManyArchiveHeaders)
	}
	size := tarEntrySize(r.block[124:136])
	switch {
	case r.block[156] == tar.TypeXHeader:
		// The data blocks of this PAX header carry its records; scan them for
		// a size record that the tar.Reader applies to the next entry.
		r.pax = paxSizeScanner{}
		r.paxScanLeft = (size + tarBlockSize - 1) / tarBlockSize
	case r.hasPaxSize && !isMetaTypeFlag(r.block[156]):
		// The tar.Reader merges the PAX records into this entry, so the
		// scanned size, not this header's own size field, says how many data
		// blocks follow it.
		size = r.paxSize
	}
	r.hasPaxSize = false
	r.dataBlocksLeft = (size + tarBlockSize - 1) / tarBlockSize
	return nil
}

// isMetaTypeFlag reports whether a typeflag belongs to a metadata header whose
// data blocks are sized by its own size field, matching the tar.Reader's
// header-only types.
func isMetaTypeFlag(flag byte) bool {
	switch flag {
	case tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink, tar.TypeGNUSparse:
		return true
	}
	return false
}

// paxSizeKey is the PAX record that overrides an entry's size.
const paxSizeKey = "size"

// paxSizeScanner reads a stream of PAX metadata blocks and keeps the value of
// the last "size" record. Records are "<length> <key>=<value>\n" with the
// length counting the whole record, so the scanner works byte by byte without
// buffering: a hostile length field cannot make it allocate.
type paxSizeScanner struct {
	// state 0 reads a record's length prefix, state 1 reads its body.
	state      int
	broken     bool
	length     int64
	digits     int
	recordLeft int64
	keyPos     int
	keyIsSize  bool
	inValue    bool
	value      int64
	found      bool
	size       int64
}

func (s *paxSizeScanner) feed(block []byte) {
	for _, b := range block {
		if s.broken {
			return
		}
		if s.state == 0 {
			s.feedLength(b)
		} else {
			s.feedBody(b)
		}
	}
}

func (s *paxSizeScanner) feedLength(b byte) {
	switch {
	case b >= '0' && b <= '9':
		s.digits++
		s.length = s.length*10 + int64(b-'0')
		if s.length < 0 {
			s.length = 1 << 40
		}
	case b == ' ' && s.length > int64(s.digits)+1:
		s.recordLeft = s.length - int64(s.digits) - 1
		s.keyPos, s.keyIsSize, s.inValue, s.value = 0, true, false, 0
		s.state = 1
	default:
		// Malformed stream; the tar.Reader rejects the archive anyway.
		s.broken = true
	}
}

func (s *paxSizeScanner) feedBody(b byte) {
	s.recordLeft--
	if s.recordLeft < 0 {
		s.broken = true
		return
	}
	if !s.inValue {
		s.feedKey(b)
	} else {
		s.feedValue(b)
	}
	if s.recordLeft == 0 {
		s.endRecord()
	}
}

func (s *paxSizeScanner) feedKey(b byte) {
	switch {
	case b == '=':
		s.inValue = true
	case s.keyPos < len(paxSizeKey) && b == paxSizeKey[s.keyPos]:
		s.keyPos++
	default:
		s.keyIsSize = false
	}
}

func (s *paxSizeScanner) feedValue(b byte) {
	if s.keyIsSize && s.keyPos == len(paxSizeKey) && b >= '0' && b <= '9' {
		s.value = s.value*10 + int64(b-'0')
		if s.value < 0 {
			s.value = 1 << 40
		}
	}
}

func (s *paxSizeScanner) endRecord() {
	if s.inValue && s.keyIsSize && s.keyPos == len(paxSizeKey) {
		s.found = true
		s.size = s.value
	}
	s.state, s.length, s.digits = 0, 0, 0
}

func isZeroBlock(block []byte) bool {
	for _, b := range block {
		if b != 0 {
			return false
		}
	}
	return true
}

// tarEntrySize parses the size field of a header block, accepting both the
// octal and the base-256 encoding archive/tar allows.
func tarEntrySize(field []byte) int64 {
	if len(field) == 0 {
		return 0
	}
	if field[0]&0x80 != 0 {
		return base256Size(field)
	}
	return octalSize(field)
}

// base256Size decodes the binary size encoding whose top bit marks the field.
// A value too large to represent reads as huge so the decompressed-byte cap,
// not this count, rejects it.
func base256Size(field []byte) int64 {
	size := int64(field[0] & 0x7f)
	for _, b := range field[1:] {
		size = size<<8 | int64(b)
		if size < 0 {
			return 1 << 40
		}
	}
	return size
}

// octalSize decodes the NUL- or space-padded octal size field. A malformed
// digit reads as huge for the same reason as base256Size.
func octalSize(field []byte) int64 {
	var size int64
	for _, b := range field {
		if b == 0 || b == ' ' {
			continue
		}
		if b < '0' || b > '7' {
			return 1 << 40
		}
		size = size*8 + int64(b-'0')
		if size < 0 {
			return 1 << 40
		}
	}
	return size
}

func archiveReader(data []byte) (io.Reader, io.Closer, error) {
	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		return bytes.NewReader(data), nil, nil
	}
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, nil, errors.New("catalogue archive is not valid gzip data")
	}
	return reader, reader, nil
}

func archiveEntryName(name string, directory bool) (string, bool) {
	for strings.HasPrefix(name, "./") {
		name = strings.TrimPrefix(name, "./")
	}
	if directory {
		name = strings.TrimSuffix(name, "/")
	}
	if name == "" || name == "." {
		return "", directory
	}
	return name, false
}

func appendTreeEntry(entries *[]Entry, entry *Entry, maxEntries int) error {
	if len(*entries) >= maxEntries {
		return fmt.Errorf("catalogue tree has more than %d entries", maxEntries)
	}
	*entries = append(*entries, *entry)
	return nil
}

func readCatalogueFile(root *os.Root, name string, limit int64) ([]byte, fs.FileInfo, error) {
	// O_NONBLOCK prevents a replacement FIFO from blocking before the opened
	// descriptor is checked.
	file, err := root.OpenFile(filepath.FromSlash(name), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("read catalogue file %q", name)
	}
	info, statErr := file.Stat()
	if statErr != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, nil, fmt.Errorf("catalogue file %q is not a regular file", name)
	}
	data, readErr := io.ReadAll(io.LimitReader(file, limit+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil {
		return nil, nil, fmt.Errorf("read catalogue file %q", name)
	}
	if int64(len(data)) > limit {
		return nil, nil, fmt.Errorf("catalogue file %q exceeds the size limit", name)
	}
	return data, info, nil
}

// contextReader fails a read once ctx is done, so a cache write fed by it
// cannot continue past the acquisition deadline.
type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r *contextReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(data)
}

func cachedFileEntry(ctx context.Context, name string, executable bool, data []byte, store BlobStore) (Entry, error) {
	if err := ctx.Err(); err != nil {
		return Entry{}, err
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	reader := &contextReader{ctx: ctx, reader: bytes.NewReader(data)}
	if err := store.StoreContext(ctx, reader, digest, int64(len(data))); err != nil {
		if ctx.Err() != nil {
			return Entry{}, ctx.Err()
		}
		return Entry{}, fmt.Errorf("cache catalogue file %q", name)
	}
	return Entry{
		Path:       name,
		Kind:       KindFile,
		Executable: executable,
		SHA256:     digest,
		Size:       int64(len(data)),
	}, nil
}

func cacheArchive(ctx context.Context, data []byte, store BlobStore) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	reader := &contextReader{ctx: ctx, reader: bytes.NewReader(data)}
	if err := store.StoreContext(ctx, reader, hex.EncodeToString(sum[:]), int64(len(data))); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("cache catalogue archive failed")
	}
	return nil
}
