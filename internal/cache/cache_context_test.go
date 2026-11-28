package cache

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
)

// cancelOnEOFReader cancels the deadline once the blob's last byte has been
// read, so the write and the digest check succeed and only publication
// (sync, close, rename) remains.
type cancelOnEOFReader struct {
	reader io.Reader
	cancel context.CancelFunc
}

func (r *cancelOnEOFReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if errors.Is(err, io.EOF) {
		r.cancel()
	}
	return n, err
}

// Publication must not continue past a deadline that hits after the last
// context-checked read: a fully written and verified blob may not be synced
// in or renamed into the cache once ctx is done.
func TestStoreContextDoesNotPublishAfterDeadline(t *testing.T) {
	t.Parallel()
	c, dir := newTestCache(t)
	data := []byte("blob content")
	digest := digestOf(data)
	ctx, cancel := context.WithCancel(context.Background())
	reader := &cancelOnEOFReader{reader: bytes.NewReader(data), cancel: cancel}
	if err := c.StoreContext(ctx, reader, digest, int64(len(data))); !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if c.Has(digest) {
		t.Fatal("blob was published after the deadline")
	}
	assertNoStaging(t, dir)
}
