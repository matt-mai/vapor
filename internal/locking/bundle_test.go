package locking

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/matt-mai/vapor/internal/cache"
)

// eofReader hands out content and then reports err, the way a verified cache reader
// reports a digest mismatch at the end of a blob.
type eofReader struct {
	content []byte
	err     error
}

func (r *eofReader) Read(p []byte) (int, error) {
	if len(r.content) == 0 {
		return 0, r.err
	}
	n := copy(p, r.content)
	r.content = r.content[n:]
	return n, nil
}

func (r *eofReader) Close() error { return nil }

type eofStore struct{ reader io.ReadCloser }

func (s eofStore) Open(string, int64) (io.ReadCloser, error) { return s.reader, nil }

func writeTestBlob(t *testing.T, store BlobStore, blob *Blob) error {
	t.Helper()
	archive := tar.NewWriter(io.Discard)
	err := writeBlob(archive, store, blob)
	return errors.Join(err, archive.Close())
}

// A lock digest that is not a digest has no cache path, so the bundle has to refuse it
// before building one: slicing a short digest into a shard index is a panic.
func TestBundleRefusesAnInvalidDigest(t *testing.T) {
	t.Parallel()
	for _, digest := range []string{"", "a", "abc", strings.Repeat("A", 64), strings.Repeat("z", 64)} {
		blob := &Blob{Digest: digest, Size: 4, Label: `local input "ca.pem"`}
		err := writeTestBlob(t, failingStore{err: errors.New("store opened")}, blob)
		if err == nil {
			t.Fatalf("digest %q accepted", digest)
		}
		if !strings.Contains(err.Error(), "invalid digest") {
			t.Fatalf("digest %q: error = %v, want an invalid digest", digest, err)
		}
	}
}

func TestBundleRefusesANegativeSize(t *testing.T) {
	t.Parallel()
	blob := &Blob{Digest: strings.Repeat("a", 64), Size: -1, Label: `local input "ca.pem"`}
	err := writeTestBlob(t, failingStore{err: errors.New("store opened")}, blob)
	if err == nil || !strings.Contains(err.Error(), "invalid size") {
		t.Fatalf("error = %v, want an invalid size", err)
	}
}

// A verified cache reader checks the digest when it reports EOF. Copying exactly the
// recorded size stops one read short of that, so a blob that had changed on disk would
// travel as content no cache accepts.
func TestBundleReadsToTheEndOfTheVerifiedReader(t *testing.T) {
	t.Parallel()
	blob := &Blob{Digest: strings.Repeat("a", 64), Size: 4, Label: `local input "ca.pem"`}
	store := eofStore{reader: &eofReader{content: []byte("data"),
		err: errors.New("cache blob failed SHA256 verification")}}
	err := writeTestBlob(t, store, blob)
	if err == nil {
		t.Fatal("a blob whose digest check failed at end of file was bundled")
	}
	if !strings.Contains(err.Error(), "SHA256") {
		t.Fatalf("error = %v, want the reader's verification failure", err)
	}
}

func TestBundleRefusesABlobLongerThanItsRecordedSize(t *testing.T) {
	t.Parallel()
	blob := &Blob{Digest: strings.Repeat("a", 64), Size: 4, Label: `local input "ca.pem"`}
	store := eofStore{reader: &eofReader{content: []byte("data and more"), err: io.EOF}}
	err := writeTestBlob(t, store, blob)
	if err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Fatalf("error = %v, want the blob refused as longer than its size", err)
	}
}

// The extra read must not turn a blob that ends exactly at its recorded size into a
// failure.
func TestBundleAcceptsABlobThatEndsAtItsRecordedSize(t *testing.T) {
	t.Parallel()
	blob := &Blob{Digest: strings.Repeat("a", 64), Size: 4, Label: `local input "ca.pem"`}
	store := eofStore{reader: &eofReader{content: []byte("data"), err: io.EOF}}
	if err := writeTestBlob(t, store, blob); err != nil {
		t.Fatalf("error = %v, want the blob bundled", err)
	}
}

// testEntry is one bundle member whose body matches its digest.
type testEntry struct {
	digest string
	body   []byte
}

func realEntry(t *testing.T, body string) testEntry {
	t.Helper()
	sum := sha256.Sum256([]byte(body))
	return testEntry{digest: hex.EncodeToString(sum[:]), body: []byte(body)}
}

// bundleArchive writes entries as a well-formed bundle.
func bundleArchive(t *testing.T, entries ...testEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	archive := tar.NewWriter(&buf)
	for _, entry := range entries {
		header := &tar.Header{Typeflag: tar.TypeReg, Name: cacheEntryPath(entry.digest),
			Mode: 0o600, Size: int64(len(entry.body)), Format: tar.FormatPAX}
		if err := archive.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write(entry.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// bundleWithDeclaredSize writes a member whose header declares far more bytes than the
// archive holds. The body is deliberately absent: the member bound must refuse the
// entry before any declared byte is read, so the test never allocates them.
func bundleWithDeclaredSize(t *testing.T, digest string, declared int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	archive := tar.NewWriter(&buf)
	header := &tar.Header{Typeflag: tar.TypeReg, Name: cacheEntryPath(digest),
		Mode: 0o600, Size: declared, Format: tar.FormatPAX}
	if err := archive.WriteHeader(header); err != nil {
		t.Fatal(err)
	}
	buf.Write(make([]byte, 1024))
	return buf.Bytes()
}

func testBundleLimits() BundleLimits {
	return BundleLimits{MaxEntries: 1 << 10, MaxMemberSize: 1 << 20,
		MaxTotalSize: 1 << 20, MaxStreamSize: 1 << 20}
}

func testCache(t *testing.T) *cache.Cache {
	t.Helper()
	store, err := cache.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// A PAX sparse member can declare a logical size far larger than the archive occupies,
// and the import stages what the header declares before the digest is known. The member
// bound refuses the declared size outright, without reading a single staged byte.
func TestUnbundleRefusesAMemberBeyondTheMemberBound(t *testing.T) {
	t.Parallel()
	store := testCache(t)
	digest := strings.Repeat("a", 64)
	raw := bundleWithDeclaredSize(t, digest, 1<<32)
	limits := testBundleLimits()
	limits.MaxMemberSize = 16
	_, _, err := unbundle(context.Background(), store, bytes.NewReader(raw), limits)
	if err == nil || !strings.Contains(err.Error(), "member bound") {
		t.Fatalf("error = %v, want the member bound refused", err)
	}
	if store.Has(digest) {
		t.Fatal("a refused member was staged")
	}
}

// The storage bound accumulates declared sizes, so a bundle of many small members is
// refused as soon as their total passes it, before the next member is staged.
func TestUnbundleRefusesStagingBeyondTheTotalBound(t *testing.T) {
	t.Parallel()
	store := testCache(t)
	first := realEntry(t, "first-")
	second := realEntry(t, "second")
	raw := bundleArchive(t, first, second)
	limits := testBundleLimits()
	limits.MaxTotalSize = 8
	added, _, err := unbundle(context.Background(), store, bytes.NewReader(raw), limits)
	if err == nil || !strings.Contains(err.Error(), "storage bound") {
		t.Fatalf("error = %v, want the storage bound refused", err)
	}
	if added != 1 || !store.Has(first.digest) || store.Has(second.digest) {
		t.Fatalf("added = %d, first held %v, second held %v, want only the first staged",
			added, store.Has(first.digest), store.Has(second.digest))
	}
}

// The entry bound keeps the digest map of the import from growing without limit.
func TestUnbundleRefusesBeyondTheEntryBound(t *testing.T) {
	t.Parallel()
	store := testCache(t)
	first := realEntry(t, "first")
	second := realEntry(t, "second")
	raw := bundleArchive(t, first, second)
	limits := testBundleLimits()
	limits.MaxEntries = 1
	added, _, err := unbundle(context.Background(), store, bytes.NewReader(raw), limits)
	if err == nil || !strings.Contains(err.Error(), "exceeds 1 entries") {
		t.Fatalf("error = %v, want the entry bound refused", err)
	}
	if added != 1 {
		t.Fatalf("added = %d, want the first member accepted before the bound", added)
	}
}

// The stream bound sits beneath the tar reader, so metadata and padding count towards
// the work the import does even though no entry rule ever sees them.
func TestUnbundleRefusesBeyondTheStreamBound(t *testing.T) {
	t.Parallel()
	store := testCache(t)
	entry := realEntry(t, "payload")
	raw := bundleArchive(t, entry)
	limits := testBundleLimits()
	limits.MaxStreamSize = 100
	_, _, err := unbundle(context.Background(), store, bytes.NewReader(raw), limits)
	if !errors.Is(err, errStreamBound) {
		t.Fatalf("error = %v, want the stream bound sentinel", err)
	}
	if store.Has(entry.digest) {
		t.Fatal("a refused bundle was staged")
	}
}

// A canceled context stops the import between members instead of running to the end
// of the archive.
func TestUnbundleStopsWhenTheContextIsCancelled(t *testing.T) {
	t.Parallel()
	store := testCache(t)
	entry := realEntry(t, "payload")
	raw := bundleArchive(t, entry)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := unbundle(ctx, store, bytes.NewReader(raw), testBundleLimits())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if store.Has(entry.digest) {
		t.Fatal("a canceled import staged a blob")
	}
}

// A bundle within the bounds imports normally, and a second import counts the blob as
// already present.
func TestUnbundleAcceptsABundleWithinTheBounds(t *testing.T) {
	t.Parallel()
	store := testCache(t)
	entry := realEntry(t, "payload")
	raw := bundleArchive(t, entry)
	added, present, err := unbundle(context.Background(), store, bytes.NewReader(raw), testBundleLimits())
	if err != nil || added != 1 || present != 0 {
		t.Fatalf("added = %d, present = %d, err = %v, want 1 added and no error", added, present, err)
	}
	added, present, err = unbundle(context.Background(), store, bytes.NewReader(raw), testBundleLimits())
	if err != nil || added != 0 || present != 1 {
		t.Fatalf("added = %d, present = %d, err = %v, want 1 already present and no error", added, present, err)
	}
}

func TestUnbundleRefusesInvalidLimits(t *testing.T) {
	t.Parallel()
	store := testCache(t)
	entry := realEntry(t, "payload")
	raw := bundleArchive(t, entry)
	_, _, err := unbundle(context.Background(), store, bytes.NewReader(raw), BundleLimits{})
	if err == nil || !strings.Contains(err.Error(), "bundle limits") {
		t.Fatalf("error = %v, want the limits refused", err)
	}
}

// cancelAfterReader cancels ctx once it has served at least after bytes, so the
// cancellation lands after the tar header (and whatever the threshold covers) is
// already buffered: the next logical read of the member or of the cached blob
// observes it, not the between-members check.
type cancelAfterReader struct {
	reader io.Reader
	cancel context.CancelFunc
	after  int
	served int
}

func (r *cancelAfterReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	r.served += n
	if r.served >= r.after {
		r.cancel()
	}
	return n, err
}

// A canceled import stops while a member is staged, not only between members.
func TestUnbundleStopsMidMemberWhenTheContextIsCancelled(t *testing.T) {
	t.Parallel()
	store := testCache(t)
	entry := realEntry(t, "payload")
	raw := bundleArchive(t, entry)
	ctx, cancel := context.WithCancel(context.Background())
	source := &cancelAfterReader{reader: bytes.NewReader(raw), cancel: cancel, after: 512}
	added, present, err := unbundle(ctx, store, source, testBundleLimits())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if added != 0 || present != 0 || store.Has(entry.digest) {
		t.Fatalf("added = %d, present = %d, staged = %v, want nothing staged or counted",
			added, present, store.Has(entry.digest))
	}
}

// paxSparseArchive writes one PAX sparse member: the extended header declares a
// logical size of 1 MiB while the archive holds a single 512-byte data block, so the
// tar reader serves most of the member's logical bytes itself without reading the
// archive stream. The import must still observe a cancellation during those reads.
func paxSparseArchive(t *testing.T, digest string) []byte {
	t.Helper()
	data := bytes.Repeat([]byte("x"), 512)
	logical := int64(1 << 20)

	var pax bytes.Buffer
	for _, kv := range [][2]string{
		{"GNU.sparse.major", "0"},
		{"GNU.sparse.minor", "1"},
		{"GNU.sparse.numblocks", "1"},
		{"GNU.sparse.size", fmt.Sprintf("%d", logical)},
		{"GNU.sparse.map", "512,512"},
	} {
		record := kv[0] + "=" + kv[1] + "\n"
		length := len(record) + 2
		for {
			text := fmt.Sprintf("%d %s", length, record)
			if len(text) == length {
				pax.WriteString(text)
				break
			}
			length = len(text)
		}
	}
	records := pax.Bytes()

	var archive bytes.Buffer
	writeBlock(&archive, "./PaxHeaders.0/sparse", 'x', int64(len(records)))
	archive.Write(records)
	archive.Write(make([]byte, (512-len(records)%512)%512))
	writeBlock(&archive, cacheEntryPath(digest), tar.TypeReg, int64(len(data)))
	archive.Write(data)
	archive.Write(make([]byte, 1024))
	return archive.Bytes()
}

// writeBlock writes one hand-made 512-byte tar block; the PAX extended header needed
// here cannot be produced by tar.Writer.
func writeBlock(buf *bytes.Buffer, name string, typeflag byte, size int64) {
	var block [512]byte
	copy(block[0:100], name)
	copy(block[100:108], tarOctal(0o600, 8))
	copy(block[108:148], tarZeros(40))
	copy(block[124:136], tarOctal(size, 12))
	block[156] = typeflag
	copy(block[257:263], "ustar\x00")
	copy(block[263:265], "00")
	copy(block[329:345], tarZeros(16))
	copy(block[148:156], "        ")
	var sum int64
	for i := range block {
		sum += int64(block[i])
	}
	copy(block[148:156], fmt.Sprintf("%06o\x00 ", sum))
	buf.Write(block[:])
}

func tarOctal(value int64, n int) []byte {
	digits := fmt.Sprintf("%0*o", n-1, value)
	out := make([]byte, n)
	copy(out, digits)
	return out
}

func tarZeros(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = '0'
	}
	out[n-1] = 0
	return out
}

// A sparse member's hole bytes never reach the archive stream, so a context check
// below the tar reader cannot see them; the check on the entry read must stop the
// staging instead.
func TestUnbundleStopsMidSparseMemberWhenTheContextIsCancelled(t *testing.T) {
	t.Parallel()
	store := testCache(t)
	digest := strings.Repeat("ab", 32)
	raw := paxSparseArchive(t, digest)
	ctx, cancel := context.WithCancel(context.Background())
	// Everything but the trailing end-of-archive blocks is served before the
	// cancellation lands; the remaining ~1 MiB of hole bytes is then read from the
	// tar reader alone.
	source := &cancelAfterReader{reader: bytes.NewReader(raw), cancel: cancel, after: len(raw) - 1024}
	added, present, err := unbundle(ctx, store, source, testBundleLimits())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if added != 0 || present != 0 || store.Has(digest) {
		t.Fatalf("added = %d, present = %d, staged = %v, want nothing staged or counted",
			added, present, store.Has(digest))
	}
}

// A canceled import stops while it verifies a blob the cache already holds, instead of
// hashing the whole file to report it present.
func TestUnbundleStopsMidVerifyWhenTheContextIsCancelled(t *testing.T) {
	t.Parallel()
	store := testCache(t)
	entry := realEntry(t, "payload")
	if err := store.Store(bytes.NewReader(entry.body), entry.digest, int64(len(entry.body))); err != nil {
		t.Fatal(err)
	}
	raw := bundleArchive(t, entry)
	ctx, cancel := context.WithCancel(context.Background())
	source := &cancelAfterReader{reader: bytes.NewReader(raw), cancel: cancel, after: 512}
	added, present, err := unbundle(ctx, store, source, testBundleLimits())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if added != 0 || present != 0 {
		t.Fatalf("added = %d, present = %d, want the canceled verify counted as neither", added, present)
	}
}
