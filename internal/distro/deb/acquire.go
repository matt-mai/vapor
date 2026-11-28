package deb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

// MaxIndexAcquisitionSize bounds compressed index bytes before verification.
// The allowance covers encoding overhead above the decompressed index bound.
const MaxIndexAcquisitionSize int64 = MaxIndexSize + (1 << 20)

// IndexFetcher retrieves one acquisition path relative to the repository suite.
type IndexFetcher interface {
	Fetch(ctx context.Context, path string) (io.ReadCloser, error)
}

// IndexStore is the verified content-addressed cache used for index reuse.
type IndexStore interface {
	Open(digest string, size int64) (io.ReadCloser, error)
	Store(reader io.Reader, digest string, size int64) error
}

// AcquireIndex returns a verified, decompressed package index. A valid cached
// blob is reused without fetching, but it is decoded through the same verified
// path a fetched blob takes, so a warm cache accepts exactly what a cold run
// accepts. Otherwise each acquisition path is tried in order; only bytes matching
// the authenticated SHA256 and size enter the cache. A cached blob that fails the
// signed check is not a hit, and if the fallback fails too, the returned error
// names that verification failure alongside the fetch failures.
func AcquireIndex(ctx context.Context, fetcher IndexFetcher, store IndexStore, index *Index) ([]byte, error) {
	if ctx == nil {
		return nil, errors.New("index acquisition context is nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if fetcher == nil || store == nil {
		return nil, errors.New("index acquisition requires a fetcher and store")
	}
	if index.Size < 0 || index.Size > MaxIndexAcquisitionSize {
		return nil, errors.New("index size is outside the acquisition bound")
	}
	digest := strings.ToLower(index.SHA256)
	data, ok, warmErr, err := cachedIndex(ctx, store, index, digest)
	if err != nil {
		return nil, err
	}
	if ok {
		return data, nil
	}
	data, err = acquireIndexFallback(ctx, fetcher, store, index, digest)
	if err != nil {
		if warmErr != nil {
			// The warm blob failed the signed check, so a failed fallback reports
			// it alongside the fetch failures: the caller can tell the signed-data
			// problem from a mirror outage.
			return nil, errors.Join(warmErr, err)
		}
		return nil, err
	}
	return data, nil
}

// cachedIndex reads the verified cache, but a run that ended does not get its
// bytes back: the cancellation is checked before the blob is read, again between
// the read and the signed verification, and once more after, for a run that ended
// while it was verified. Either way the caller must not parse the bytes. A blob
// that Open proved but that fails the signed check comes back as warmErr — not a
// hit, but a reason a failed fallback can name instead of dropping it.
func cachedIndex(ctx context.Context, store IndexStore, index *Index, digest string) (data []byte, ok bool, warmErr, err error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, false, nil, ctxErr
	}
	data, ok, warmErr, err = readCachedIndex(ctx, store, index, digest)
	if err != nil {
		return nil, false, nil, err
	}
	if !ok {
		return nil, false, warmErr, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, false, nil, err
	}
	return data, true, nil, nil
}

// acquireIndexFallback tries each acquisition path in order. A path that verifies
// while the run was canceled still fails the acquisition: a fetcher can return
// bytes after cancellation, and the caller must not parse them.
func acquireIndexFallback(ctx context.Context, fetcher IndexFetcher, store IndexStore,
	index *Index, digest string) ([]byte, error) {
	var failures []error
	for _, path := range index.AcquirePaths {
		data, err := acquireIndexPath(ctx, fetcher, store, index, digest, path)
		if err == nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			return data, nil
		}
		failures = append(failures, err)
		if ctxErr := ctx.Err(); ctxErr != nil {
			// A canceled context ends the fallback: no other path will answer, and
			// the cancellation survives the exit even when the last path failed
			// for its own reason, so the caller can tell the run was ended.
			return nil, errors.Join(append(failures, ctxErr)...)
		}
	}
	if len(failures) == 0 {
		return nil, errors.New("index acquisition failed: metadata names no acquisition path")
	}
	return nil, errors.Join(failures...)
}

// acquireIndexPath reports why one path failed instead of dropping the failure, so a
// fallback that ends in failure still names what was tried and what each path said.
// Index paths are relative suite paths, and the fetchers' own errors are Vapor's.
func acquireIndexPath(ctx context.Context, fetcher IndexFetcher, store IndexStore,
	index *Index, digest, path string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	compressed, err := fetchIndex(ctx, fetcher, path, index.Size)
	if err != nil {
		// A fetcher may report its own text for a cancellation; the context is
		// what proves the run was ended rather than the path failing.
		if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(err, ctxErr) {
			err = errors.Join(err, ctxErr)
		}
		return nil, fmt.Errorf("fetch %q: %w", path, err)
	}
	// The run may have ended while the response was in flight: bytes that arrive
	// just before cancellation are neither verified nor stored.
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	data, err := VerifyIndex(index, compressed)
	if err != nil {
		return nil, fmt.Errorf("verify %q: %w", path, err)
	}
	// The run may have ended while the index was being verified: bytes verified
	// during a canceled run are not stored.
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if err := store.Store(bytes.NewReader(compressed), digest, index.Size); err != nil {
		return nil, fmt.Errorf("store %q: %w", path, err)
	}
	return data, nil
}

// readCachedIndex is the warm path. Open already proved the cached blob's digest, and
// the bytes then go through VerifyIndex — the same size, digest, decode and plain-record
// checks a fetched blob gets — so a warm hit cannot accept anything a cold run refuses.
// A run that ended while the blob was being read does not start that verification: the
// cancellation is checked between the read and the signed check. A blob that fails the
// check is reported, not dropped: the fallback may still answer, but if it does not,
// the caller must see the signed-data problem.
func readCachedIndex(ctx context.Context, store IndexStore, index *Index,
	digest string) (data []byte, ok bool, warmErr, err error) {
	reader, openErr := store.Open(digest, index.Size)
	if openErr != nil {
		if reader != nil {
			_ = reader.Close()
		}
		return nil, false, nil, nil
	}
	if reader == nil {
		return nil, false, nil, nil
	}
	compressed, readErr := io.ReadAll(io.LimitReader(reader, index.Size+1))
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil || int64(len(compressed)) != index.Size {
		return nil, false, nil, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, false, nil, ctxErr
	}
	data, err = VerifyIndex(index, compressed)
	if err != nil {
		return nil, false, fmt.Errorf("cached index %s: %w", digest, err), nil
	}
	return data, true, nil, nil
}

func fetchIndex(ctx context.Context, fetcher IndexFetcher, path string, size int64) ([]byte, error) {
	reader, err := fetcher.Fetch(ctx, path)
	if err != nil {
		if reader != nil {
			_ = reader.Close()
		}
		return nil, err
	}
	if reader == nil {
		return nil, errors.New("index fetcher returned no data")
	}
	compressed, readErr := io.ReadAll(io.LimitReader(reader, size+1))
	closeErr := reader.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(compressed)) != size {
		return nil, errors.New("index size does not match authenticated metadata")
	}
	return compressed, nil
}
