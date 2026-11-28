package locking

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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
