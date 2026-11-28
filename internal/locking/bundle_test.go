package locking

import (
	"archive/tar"
	"errors"
	"io"
	"strings"
	"testing"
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
