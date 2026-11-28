package locking

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/matt-mai/vapor/internal/cache"
	"github.com/matt-mai/vapor/internal/schema/lock"
)

// Bundle writes every blob a lockfile references into w as an uncompressed tar archive,
// and reports how many blobs it wrote and how many content bytes they hold. Only
// referenced blobs travel: moving a whole cache is neither small nor safe to share, and
// a build reads nothing else. A blob referenced twice is written once.
//
// Entries sit at the cache's own layout, so extracting the archive into a cache
// directory is all a receiving machine has to do. Headers carry no clock and no owner,
// so a bundle of one lock is the same bytes wherever it is made.
// Bundle takes a BlobStore rather than a cache so the publisher can be driven by a
// test double.
func Bundle(lockfile *lock.Lockfile, store BlobStore, w io.Writer) (int, int64, error) {
	if store == nil {
		return 0, 0, errors.New("bundle requires a cache")
	}
	blobs, err := Blobs(lockfile)
	if err != nil {
		return 0, 0, err
	}
	archive := tar.NewWriter(w)
	written := make(map[string]bool, len(blobs))
	count, bytes := 0, int64(0)
	for position := range blobs {
		blob := &blobs[position]
		if written[blob.Digest] {
			continue
		}
		written[blob.Digest] = true
		if err := writeBlob(archive, store, blob); err != nil {
			return 0, 0, err
		}
		count++
		bytes += blob.Size
	}
	if err := archive.Close(); err != nil {
		return 0, 0, fmt.Errorf("finish bundle: %w", err)
	}
	return count, bytes, nil
}

// writeBlob takes a BlobStore rather than a cache so its reader can be a test double.
func writeBlob(archive *tar.Writer, store BlobStore, blob *Blob) error {
	if !validBundleDigest(blob.Digest) {
		return fmt.Errorf("bundle %s: invalid digest %q", blob.Label, blob.Digest)
	}
	if blob.Size < 0 {
		return fmt.Errorf("bundle %s: invalid size %d", blob.Label, blob.Size)
	}
	header := &tar.Header{
		Typeflag: tar.TypeReg, Name: cacheEntryPath(blob.Digest), Mode: 0o600,
		Size: blob.Size, Format: tar.FormatPAX,
		ModTime: time.Time{}, AccessTime: time.Time{}, ChangeTime: time.Time{},
	}
	if err := archive.WriteHeader(header); err != nil {
		return fmt.Errorf("bundle %s: %w", blob.Label, err)
	}
	reader, err := store.Open(blob.Digest, blob.Size)
	if err != nil {
		return fmt.Errorf("bundle %s: %w", blob.Label, err)
	}
	defer func() { _ = reader.Close() }()
	// The cache verifies the bytes as it reads them, so a blob that no longer matches
	// its digest fails here instead of traveling as trusted content. That check runs at
	// the end of the reader, which a copy stopping at the recorded size never reaches,
	// so read one byte past it: the digest is then checked, and a byte that is still
	// there means the blob is longer than the header says.
	if _, err := io.CopyN(archive, reader, blob.Size); err != nil {
		return fmt.Errorf("bundle %s: %w", blob.Label, err)
	}
	if _, err := io.CopyN(io.Discard, reader, 1); !errors.Is(err, io.EOF) {
		if err == nil {
			err = fmt.Errorf("cache blob is longer than %d bytes", blob.Size)
		}
		return fmt.Errorf("bundle %s: %w", blob.Label, err)
	}
	return nil
}

// BundleLimits bounds one bundle import. Every field is required: a zero limit would
// silently accept an unbounded bundle, so callers pass DefaultBundleLimits or their
// own explicit values.
type BundleLimits struct {
	// MaxEntries bounds the members one bundle may hold, and with it the map of
	// digests the import keeps.
	MaxEntries int
	// MaxMemberSize bounds the logical size one member may declare. A PAX sparse
	// member can declare far more bytes than the archive holds, and the import
	// stages what the header declares before the digest is known.
	MaxMemberSize int64
	// MaxTotalSize bounds the bytes the import may stage in total, because every
	// member is written to the cache before its digest check completes.
	MaxTotalSize int64
	// MaxStreamSize bounds the decompressed bytes the archive may yield, counting
	// headers, padding and PAX metadata the tar reader consumes internally before
	// any entry rule applies.
	MaxStreamSize int64
}

// DefaultBundleLimits returns the bounds used for bundle import.
func DefaultBundleLimits() BundleLimits {
	return BundleLimits{
		MaxEntries:    1 << 20,
		MaxMemberSize: 4 << 30,
		MaxTotalSize:  64 << 30,
		MaxStreamSize: 128 << 30,
	}
}

func (l BundleLimits) validate() error {
	if l.MaxEntries <= 0 || l.MaxMemberSize <= 0 || l.MaxTotalSize <= 0 || l.MaxStreamSize <= 0 {
		return errors.New("bundle limits must all be positive")
	}
	return nil
}

// Unbundle extracts a bundle into a cache and reports how many blobs were added and how
// many the cache already held. The import runs under DefaultBundleLimits and stops
// between members when ctx is canceled.
//
// A bundle is not trusted input: an entry is accepted only at a cache path, it is
// refused once the import's entry, size or stream bounds are exceeded, and the cache
// keeps only bytes that match their own digest.
func Unbundle(ctx context.Context, store *cache.Cache, r io.Reader) (added, present int, err error) {
	if store == nil {
		return 0, 0, errors.New("unbundle requires a cache")
	}
	return unbundle(ctx, store, r, DefaultBundleLimits())
}

func unbundle(ctx context.Context, store *cache.Cache, r io.Reader, limits BundleLimits) (int, int, error) {
	if err := limits.validate(); err != nil {
		return 0, 0, err
	}
	if r == nil {
		return 0, 0, errors.New("unbundle requires a reader")
	}
	// The budget sits beneath tar.Reader, so it counts every decompressed byte the
	// reader consumes, including the metadata it handles without yielding an entry.
	// The context reader turns a cancellation into a read failure mid-archive.
	stream := &streamBudget{reader: contextReader{ctx: ctx, reader: r}, left: limits.MaxStreamSize}
	return unbundleEntries(ctx, store, tar.NewReader(stream), limits)
}

func unbundleEntries(ctx context.Context, store *cache.Cache, archive *tar.Reader, limits BundleLimits) (int, int, error) {
	seen := make(map[string]bool)
	budget := bundleBudget{limits: limits}
	added, present := 0, 0
	for {
		if err := ctx.Err(); err != nil {
			return added, present, err
		}
		digest, size, done, err := nextBundleEntry(archive, seen)
		if err != nil {
			return added, present, err
		}
		if done {
			return added, present, nil
		}
		held, err := takeBoundedEntry(ctx, store, archive, &budget, digest, size)
		if err != nil {
			return added, present, err
		}
		if held {
			present++
			continue
		}
		added++
	}
}

// takeBoundedEntry charges one member against the import's bounds and only then stores
// it, so a header alone cannot commit disk or work past the bounds.
func takeBoundedEntry(ctx context.Context, store *cache.Cache, archive io.Reader,
	budget *bundleBudget, digest string, size int64,
) (bool, error) {
	if err := budget.charge(size); err != nil {
		return false, err
	}
	return takeEntry(ctx, store, archive, digest, size)
}

// bundleBudget carries the running bounds of one import: how many members it has
// accepted and how many bytes it has allowed to be staged.
type bundleBudget struct {
	limits  BundleLimits
	entries int
	staged  int64
}

// charge accepts one member's declared size against the remaining bounds before any
// of its bytes are staged, so a header alone cannot commit disk or work.
func (b *bundleBudget) charge(size int64) error {
	b.entries++
	if b.entries > b.limits.MaxEntries {
		return fmt.Errorf("bundle exceeds %d entries", b.limits.MaxEntries)
	}
	if size > b.limits.MaxMemberSize {
		return fmt.Errorf("bundle member of %d bytes exceeds the %d byte member bound",
			size, b.limits.MaxMemberSize)
	}
	if size > b.limits.MaxTotalSize-b.staged {
		return fmt.Errorf("bundle exceeds the %d byte storage bound", b.limits.MaxTotalSize)
	}
	b.staged += size
	return nil
}

// errStreamBound reports a bundle that yielded more decompressed bytes than
// MaxStreamSize. It is a sentinel so the caller can report the stream bound rather
// than a decode failure, which is what a truncated read otherwise looks like.
var errStreamBound = errors.New("bundle exceeds the decompressed stream bound")

// streamBudget fails once the archive has yielded more than left bytes. It is the
// only bound that applies to metadata, because tar.Reader consumes PAX and GNU
// headers itself and never presents them as entries.
//
// The budget is spent exactly when the stream ends on its last byte, so an
// exhausted budget is not an overflow by itself: the next read asks the stream
// whether it has anything left, and only a byte that exists is over the bound.
type streamBudget struct {
	reader io.Reader
	left   int64
}

func (b *streamBudget) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return b.overflow()
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.reader.Read(p)
	b.left -= int64(n)
	return n, err
}

// overflow reports a read past the budget, unless the stream has already ended.
func (b *streamBudget) overflow() (int, error) {
	var probe [1]byte
	n, err := b.reader.Read(probe[:])
	if n > 0 {
		return 0, errStreamBound
	}
	if errors.Is(err, io.EOF) {
		return 0, io.EOF
	}
	return 0, err
}

// nextBundleEntry reads the next entry and reports whether the archive ended.
func nextBundleEntry(archive *tar.Reader, seen map[string]bool) (string, int64, bool, error) {
	header, err := archive.Next()
	if errors.Is(err, io.EOF) {
		return "", 0, true, nil
	}
	if err != nil {
		if errors.Is(err, errStreamBound) {
			return "", 0, false, errStreamBound
		}
		return "", 0, false, fmt.Errorf("read bundle: %w", err)
	}
	digest, err := cacheEntryDigest(header)
	if err != nil {
		return "", 0, false, err
	}
	if seen[digest] {
		return "", 0, false, fmt.Errorf("bundle repeats %s", digest)
	}
	seen[digest] = true
	return digest, header.Size, false, nil
}

// takeEntry stores one bundle entry unless the cache holds that blob. A file at the
// blob's path is not enough: an interrupted write or a damaged disk keeps the name, and
// only the bundle still has the bytes that make the lock replayable.
func takeEntry(ctx context.Context, store *cache.Cache, archive io.Reader, digest string, size int64) (bool, error) {
	if store.Has(digest) && store.VerifyContext(ctx, digest, size) == nil {
		return true, nil
	}
	// The reader sits on top of the tar reader, not beneath it: a sparse member's
	// logical bytes are served from the reader's own buffer without touching the
	// archive stream, so only a check on every read of the entry stops a canceled
	// import mid-member.
	if err := store.Store(contextReader{ctx: ctx, reader: archive}, digest, size); err != nil {
		return false, fmt.Errorf("bundle %s: %w", digest, err)
	}
	return false, nil
}

func cacheEntryPath(digest string) string {
	return "sha256/" + digest[:2] + "/" + digest
}

// cacheEntryDigest reads the digest a bundle entry claims, and refuses a name that is not
// exactly the cache path of that digest.
func cacheEntryDigest(header *tar.Header) (string, error) {
	parts := strings.Split(header.Name, "/")
	if len(parts) != 3 || parts[0] != "sha256" || !validBundleDigest(parts[2]) ||
		parts[1] != parts[2][:2] {
		return "", fmt.Errorf("bundle entry %q is not a cache path", header.Name)
	}
	if header.Typeflag != tar.TypeReg {
		return "", fmt.Errorf("bundle entry %q is not a file", header.Name)
	}
	if header.Size < 0 {
		return "", fmt.Errorf("bundle entry %q has a negative size", header.Name)
	}
	return parts[2], nil
}

func validBundleDigest(digest string) bool {
	if len(digest) != 64 {
		return false
	}
	for _, character := range digest {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}
