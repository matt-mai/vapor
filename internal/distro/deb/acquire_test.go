package deb_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/matt-mai/vapor/internal/cache"
	"github.com/matt-mai/vapor/internal/distro/deb"
)

func TestAcquireIndexByHashFallback(t *testing.T) {
	index, content, store, compressed, _ := acquireFixture(t, deb.ByHashPrefer)
	if len(index.AcquirePaths) != 2 {
		t.Fatalf("acquire paths = %v", index.AcquirePaths)
	}
	fetcher := &recordingFetcher{
		data: map[string][]byte{index.AcquirePaths[1]: compressed},
		errs: map[string]error{index.AcquirePaths[0]: errors.New("unavailable")},
	}
	data, err := deb.AcquireIndex(context.Background(), fetcher, store, &index)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, content) {
		t.Fatalf("data = %q, want %q", data, content)
	}
	want := []string{index.AcquirePaths[0], index.AcquirePaths[1]}
	if len(fetcher.calls) != len(want) || fetcher.calls[0] != want[0] || fetcher.calls[1] != want[1] {
		t.Fatalf("fetch calls = %v, want %v", fetcher.calls, want)
	}
}

func TestAcquireIndexRequireDoesNotFallBack(t *testing.T) {
	index, _, store, _, _ := acquireFixture(t, deb.ByHashRequire)
	if len(index.AcquirePaths) != 1 {
		t.Fatalf("acquire paths = %v", index.AcquirePaths)
	}
	fetcher := &recordingFetcher{errs: map[string]error{index.AcquirePaths[0]: errors.New("unavailable")}}
	if _, err := deb.AcquireIndex(context.Background(), fetcher, store, &index); err == nil {
		t.Fatal("acquisition succeeded without the required by-hash path")
	}
	if len(fetcher.calls) != 1 || fetcher.calls[0] != index.AcquirePaths[0] {
		t.Fatalf("fetch calls = %v, want only %q", fetcher.calls, index.AcquirePaths[0])
	}
}

func TestAcquireIndexRejectsFetchedTampering(t *testing.T) {
	index, _, store, compressed, _ := acquireFixture(t, deb.ByHashPrefer)
	tampered := bytes.Clone(compressed)
	tampered[len(tampered)-1] ^= 0xff
	fetcher := &recordingFetcher{data: map[string][]byte{}}
	for _, path := range index.AcquirePaths {
		fetcher.data[path] = tampered
	}
	if _, err := deb.AcquireIndex(context.Background(), fetcher, store, &index); err == nil {
		t.Fatal("accepted tampered index bytes")
	}
	if _, err := store.Open(index.SHA256, index.Size); err == nil {
		t.Fatal("tampered index entered the cache")
	}
}

func TestAcquireIndexReusesCache(t *testing.T) {
	index, content, store, compressed, _ := acquireFixture(t, deb.ByHashPrefer)
	fetcher := &recordingFetcher{data: map[string][]byte{}}
	for _, path := range index.AcquirePaths {
		fetcher.data[path] = compressed
	}
	if _, err := deb.AcquireIndex(context.Background(), fetcher, store, &index); err != nil {
		t.Fatal(err)
	}
	fetched := len(fetcher.calls)
	data, err := deb.AcquireIndex(context.Background(), fetcher, store, &index)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, content) {
		t.Fatalf("data = %q, want %q", data, content)
	}
	if len(fetcher.calls) != fetched {
		t.Fatalf("cache hit fetched again: %v", fetcher.calls)
	}
}

func TestAcquireIndexReplacesTamperedCache(t *testing.T) {
	index, content, store, compressed, dir := acquireFixture(t, deb.ByHashPrefer)
	fetcher := &recordingFetcher{data: map[string][]byte{index.AcquirePaths[0]: compressed}}
	if _, err := deb.AcquireIndex(context.Background(), fetcher, store, &index); err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(compressed)
	tampered[len(tampered)-1] ^= 0xff
	if err := os.WriteFile(filepath.Join(dir, "sha256", index.SHA256[:2], index.SHA256), tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	fetcher.calls = nil
	data, err := deb.AcquireIndex(context.Background(), fetcher, store, &index)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, content) {
		t.Fatalf("data = %q, want %q", data, content)
	}
	if len(fetcher.calls) != 1 {
		t.Fatalf("fetch calls = %v, want one replacement fetch", fetcher.calls)
	}
	reader, err := store.Open(index.SHA256, index.Size)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestAcquireIndexReusesCacheWithoutAPlainIndex covers a release that names no plain
// index: there is nothing extra to check a decode against, but the warm hit still
// decodes the verified cached blob, so the second run fetches nothing.
func TestAcquireIndexReusesCacheWithoutAPlainIndex(t *testing.T) {
	index, content, store, compressed, _ := acquireFixtureWithoutPlain(t)
	if index.PlainSHA256 != "" || index.PlainSize != 0 {
		t.Fatalf("plain = %q/%d, want none", index.PlainSHA256, index.PlainSize)
	}
	fetcher := &recordingFetcher{data: map[string][]byte{index.AcquirePaths[0]: compressed}}
	for range 2 {
		data, err := deb.AcquireIndex(context.Background(), fetcher, store, &index)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(data, content) {
			t.Fatalf("data = %q, want %q", data, content)
		}
	}
	if len(fetcher.calls) != 1 {
		t.Fatalf("fetch calls = %v, want one fetch", fetcher.calls)
	}
}

// TestAcquireIndexRefusesADecodedIndexThePlainRecordDisagreesWith states the parity rule:
// the signed plain record decides the answer on both paths. A cold decode that does not
// reproduce it is not used, and neither is a cached blob whose decode disagrees with it —
// a warm hit runs the same verified decode, so it accepts exactly what a cold run accepts.
func TestAcquireIndexRefusesADecodedIndexThePlainRecordDisagreesWith(t *testing.T) {
	content := []byte("Package: demo\nVersion: 1.0-1\nArchitecture: amd64\nFilename: pool/main/d/demo/demo_1.0-1_amd64.deb\nSize: 1\nSHA256: " + validSHA256 + "\n\n")
	other := bytes.Replace(content, []byte("Version: 1.0-1"), []byte("Version: 9.9-9"), 1)
	compressed := gzipData(t, content)
	canonical := "main/binary-amd64/Packages.gz"
	release := releaseWithFiles(map[string]deb.ReleaseFile{
		canonical:                    releaseFile(compressed),
		"main/binary-amd64/Packages": releaseFile(other),
	}, true)
	index, err := deb.SelectIndex(release, "main", "amd64", deb.ByHashPrefer)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store, err := cache.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	fetcher := &recordingFetcher{data: map[string][]byte{}}
	for _, path := range index.AcquirePaths {
		fetcher.data[path] = compressed
	}
	if _, err := deb.AcquireIndex(context.Background(), fetcher, store, &index); err == nil {
		t.Fatal("accepted a decode the signed plain index disagrees with")
	}
	if _, err := store.Open(index.SHA256, index.Size); err == nil {
		t.Fatal("a decode the plain index disagrees with entered the cache")
	}
	// Warm: the same blob planted in the cache must be refused the same way, because
	// the warm hit decodes the verified blob instead of trusting anything beside it.
	if err := os.MkdirAll(filepath.Join(dir, "sha256", index.SHA256[:2]), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sha256", index.SHA256[:2], index.SHA256), compressed, 0o600); err != nil {
		t.Fatal(err)
	}
	fetcher.calls = nil
	fetcher.data = map[string][]byte{}
	if _, err := deb.AcquireIndex(context.Background(), fetcher, store, &index); err == nil {
		t.Fatal("a warm hit accepted a decode the signed plain index disagrees with")
	}
}

// TestAcquireIndexFailedFallbackKeepsTheWarmVerificationError covers the gap a dropped
// warm error left: the cached blob passes its compressed digest but its decode disagrees
// with the signed plain index, and every acquisition path fails too. The returned error
// must carry both the fetch failures and the signed-data problem, not just the mirror
// outage.
func TestAcquireIndexFailedFallbackKeepsTheWarmVerificationError(t *testing.T) {
	content := []byte("Package: demo\nVersion: 1.0-1\nArchitecture: amd64\nFilename: pool/main/d/demo/demo_1.0-1_amd64.deb\nSize: 1\nSHA256: " + validSHA256 + "\n\n")
	other := bytes.Replace(content, []byte("Version: 1.0-1"), []byte("Version: 9.9-9"), 1)
	compressed := gzipData(t, content)
	canonical := "main/binary-amd64/Packages.gz"
	release := releaseWithFiles(map[string]deb.ReleaseFile{
		canonical:                    releaseFile(compressed),
		"main/binary-amd64/Packages": releaseFile(other),
	}, true)
	index, err := deb.SelectIndex(release, "main", "amd64", deb.ByHashPrefer)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store, err := cache.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	// The planted blob matches the compressed digest Open proves, so the warm path
	// reaches the signed plain-index check and fails there.
	if mkdirErr := os.MkdirAll(filepath.Join(dir, "sha256", index.SHA256[:2]), 0o700); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	if writeErr := os.WriteFile(filepath.Join(dir, "sha256", index.SHA256[:2], index.SHA256), compressed, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	mirror := errors.New("archive unreachable")
	fetcher := &recordingFetcher{errs: map[string]error{}}
	for _, path := range index.AcquirePaths {
		fetcher.errs[path] = mirror
	}
	_, err = deb.AcquireIndex(context.Background(), fetcher, store, &index)
	if err == nil {
		t.Fatal("acquisition succeeded without a verifiable index")
	}
	if !errors.Is(err, mirror) {
		t.Fatalf("error lost the fetch failures: %v", err)
	}
	if !strings.Contains(err.Error(), "signed plain index") {
		t.Fatalf("error hides the warm-cache verification failure: %v", err)
	}
}

func TestAcquireIndexBoundsFetchedBytes(t *testing.T) {
	index, _, store, compressed, _ := acquireFixture(t, deb.ByHashPrefer)
	reader := &countingReader{data: append(bytes.Clone(compressed), 'x')}
	fetcher := fetchFunc(func(context.Context, string) (io.ReadCloser, error) {
		return reader, nil
	})
	if _, err := deb.AcquireIndex(context.Background(), fetcher, store, &index); err == nil {
		t.Fatal("accepted oversized index")
	}
	if reader.read != int(index.Size+1) {
		t.Fatalf("read %d bytes, want %d", reader.read, index.Size+1)
	}
}

func TestAcquireIndexRejectsOversizedEvidence(t *testing.T) {
	index, _, store, _, _ := acquireFixture(t, deb.ByHashPrefer)
	index.Size = deb.MaxIndexAcquisitionSize + 1
	fetcher := &recordingFetcher{}
	if _, err := deb.AcquireIndex(context.Background(), fetcher, store, &index); err == nil {
		t.Fatal("accepted oversized index evidence")
	}
	if len(fetcher.calls) != 0 {
		t.Fatalf("oversized evidence fetched: %v", fetcher.calls)
	}
}

func sha256Of(data []byte) (string, int64) {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), int64(len(data))
}

func acquireFixtureWithoutPlain(t *testing.T) (deb.Index, []byte, *cache.Cache, []byte, string) {
	t.Helper()
	content := []byte("Package: demo\nVersion: 1.0-1\nArchitecture: amd64\nFilename: pool/main/d/demo/demo_1.0-1_amd64.deb\nSize: 1\nSHA256: " + validSHA256 + "\n\n")
	compressed := gzipData(t, content)
	canonical := "main/binary-amd64/Packages.gz"
	release := releaseWithFiles(map[string]deb.ReleaseFile{canonical: releaseFile(compressed)}, true)
	index, err := deb.SelectIndex(release, "main", "amd64", deb.ByHashPrefer)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store, err := cache.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	return index, content, store, compressed, dir
}

func acquireFixture(t *testing.T, policy deb.ByHashPolicy) (deb.Index, []byte, *cache.Cache, []byte, string) {
	t.Helper()
	content := []byte("Package: demo\nVersion: 1.0-1\nArchitecture: amd64\nFilename: pool/main/d/demo/demo_1.0-1_amd64.deb\nSize: 1\nSHA256: " + validSHA256 + "\n\n")
	compressed := gzipData(t, content)
	canonical := "main/binary-amd64/Packages.gz"
	// A real release file names the plain index too, which is what lets a decoded
	// index be checked against authenticated metadata.
	release := releaseWithFiles(map[string]deb.ReleaseFile{
		canonical:                    releaseFile(compressed),
		"main/binary-amd64/Packages": releaseFile(content),
	}, true)
	index, err := deb.SelectIndex(release, "main", "amd64", policy)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store, err := cache.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	return index, content, store, compressed, dir
}

type recordingFetcher struct {
	data  map[string][]byte
	errs  map[string]error
	calls []string
}

func (f *recordingFetcher) Fetch(_ context.Context, path string) (io.ReadCloser, error) {
	f.calls = append(f.calls, path)
	if err, ok := f.errs[path]; ok {
		return nil, err
	}
	data, ok := f.data[path]
	if !ok {
		return nil, errors.New("not found")
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

type fetchFunc func(context.Context, string) (io.ReadCloser, error)

func (f fetchFunc) Fetch(ctx context.Context, path string) (io.ReadCloser, error) {
	return f(ctx, path)
}

type countingReader struct {
	data []byte
	read int
}

func (r *countingReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	r.read += n
	return n, nil
}

func (*countingReader) Close() error {
	return nil
}

// TestAcquireIndexWarmHitDecodesTheCachedBlob states what a warm hit is: the cached blob
// Open already verified is decoded through the same VerifyIndex path a fetch takes, so
// the answer comes from the blob and the fetcher is never asked again.
func TestAcquireIndexWarmHitDecodesTheCachedBlob(t *testing.T) {
	index, content, store, compressed, dir := acquireFixture(t, deb.ByHashPrefer)
	if err := os.MkdirAll(filepath.Join(dir, "sha256", index.SHA256[:2]), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sha256", index.SHA256[:2], index.SHA256), compressed, 0o600); err != nil {
		t.Fatal(err)
	}
	fetcher := &recordingFetcher{errs: map[string]error{}}
	for _, path := range index.AcquirePaths {
		fetcher.errs[path] = errors.New("archive unreachable")
	}
	data, err := deb.AcquireIndex(context.Background(), fetcher, store, &index)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, content) {
		t.Fatalf("data = %q, want %q", data, content)
	}
	if len(fetcher.calls) != 0 {
		t.Fatalf("fetch calls = %v, want none", fetcher.calls)
	}
}

// TestAcquireIndexFallbackFailureNamesEveryPath is the diagnostic a fallback owes the
// reader: when every path fails, the error says which paths were tried and why each
// one failed, rather than collapsing to "index acquisition failed".
func TestAcquireIndexFallbackFailureNamesEveryPath(t *testing.T) {
	index, _, store, _, _ := acquireFixture(t, deb.ByHashPrefer)
	missing := errors.New("archive answered 404")
	fetcher := &recordingFetcher{errs: map[string]error{}}
	for _, path := range index.AcquirePaths {
		fetcher.errs[path] = missing
	}
	_, err := deb.AcquireIndex(context.Background(), fetcher, store, &index)
	if err == nil {
		t.Fatal("acquisition succeeded without either path")
	}
	message := err.Error()
	for _, path := range index.AcquirePaths {
		if !strings.Contains(message, path) {
			t.Fatalf("error does not name %q: %s", path, message)
		}
	}
	if !errors.Is(err, missing) {
		t.Fatalf("error does not carry the fetch failure: %v", err)
	}
}

// TestAcquireIndexStopsTheFallbackOnCancellation covers the same rule from the other
// side: a canceled run reports the cancellation and does not ask the next path.
func TestAcquireIndexStopsTheFallbackOnCancellation(t *testing.T) {
	index, _, store, _, _ := acquireFixture(t, deb.ByHashPrefer)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	fetcher := fetchFunc(func(context.Context, string) (io.ReadCloser, error) {
		calls++
		cancel()
		return nil, errors.New("transport error")
	})
	_, err := deb.AcquireIndex(ctx, fetcher, store, &index)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want the cancellation", err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want one attempt before the cancellation ended the fallback", calls)
	}
}

// TestAcquireIndexRefusesAnAlreadyCanceledContext covers the check before acquisition:
// a run that is over before it starts neither fetches nor reads the cache.
func TestAcquireIndexRefusesAnAlreadyCanceledContext(t *testing.T) {
	index, _, store, compressed, _ := acquireFixture(t, deb.ByHashPrefer)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fetcher := &recordingFetcher{data: map[string][]byte{}}
	for _, path := range index.AcquirePaths {
		fetcher.data[path] = compressed
	}
	data, err := deb.AcquireIndex(ctx, fetcher, store, &index)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want the cancellation", err)
	}
	if data != nil {
		t.Fatalf("data = %q, want none", data)
	}
	if len(fetcher.calls) != 0 {
		t.Fatalf("fetch calls = %v, want none", fetcher.calls)
	}
}

// TestAcquireIndexCacheHitAfterCancellationReturnsNoBytes covers the check before a
// cache hit is returned: the cached blob decodes cleanly, but the run ended while it
// was read, so the bytes are not handed back for parsing.
func TestAcquireIndexCacheHitAfterCancellationReturnsNoBytes(t *testing.T) {
	index, _, store, compressed, _ := acquireFixture(t, deb.ByHashPrefer)
	fetcher := &recordingFetcher{data: map[string][]byte{index.AcquirePaths[0]: compressed}}
	if _, err := deb.AcquireIndex(context.Background(), fetcher, store, &index); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	canceling := &cancelOnOpenStore{IndexStore: store, cancel: cancel}
	fetcher.calls = nil
	data, err := deb.AcquireIndex(ctx, fetcher, canceling, &index)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want the cancellation", err)
	}
	if data != nil {
		t.Fatalf("data = %q, want none", data)
	}
	if len(fetcher.calls) != 0 {
		t.Fatalf("fetch calls = %v, want none", fetcher.calls)
	}
}

// TestAcquireIndexSuccessfulFetchAfterCancellationReturnsNoBytes covers the check
// before fetched bytes are verified and stored: the fetcher answers with valid
// bytes after the run was canceled, and those bytes must neither reach the caller
// nor enter the cache.
func TestAcquireIndexSuccessfulFetchAfterCancellationReturnsNoBytes(t *testing.T) {
	index, _, store, compressed, _ := acquireFixture(t, deb.ByHashPrefer)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fetcher := fetchFunc(func(context.Context, string) (io.ReadCloser, error) {
		cancel()
		return io.NopCloser(bytes.NewReader(compressed)), nil
	})
	data, err := deb.AcquireIndex(ctx, fetcher, store, &index)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want the cancellation", err)
	}
	if data != nil {
		t.Fatalf("data = %q, want none", data)
	}
	if _, err := store.Open(index.SHA256, index.Size); err == nil {
		t.Fatal("bytes received after cancellation entered the cache")
	}
}

// TestAcquireIndexCanceledRunDoesNotReadTheCache covers the check before the warm
// path touches its cache entry: a run that is already over never opens, reads or
// verifies the cached blob.
func TestAcquireIndexCanceledRunDoesNotReadTheCache(t *testing.T) {
	index, _, store, compressed, _ := acquireFixture(t, deb.ByHashPrefer)
	fetcher := &recordingFetcher{data: map[string][]byte{index.AcquirePaths[0]: compressed}}
	if _, err := deb.AcquireIndex(context.Background(), fetcher, store, &index); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	opening := &openCountingStore{IndexStore: store}
	fetcher.calls = nil
	data, err := deb.AcquireIndex(ctx, fetcher, opening, &index)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want the cancellation", err)
	}
	if data != nil {
		t.Fatalf("data = %q, want none", data)
	}
	if opening.opens != 0 {
		t.Fatalf("cache opens = %d, want none for a canceled run", opening.opens)
	}
	if len(fetcher.calls) != 0 {
		t.Fatalf("fetch calls = %v, want none", fetcher.calls)
	}
}

// openCountingStore records how often the warm path opens the cache.
type openCountingStore struct {
	deb.IndexStore
	opens int
}

func (s *openCountingStore) Open(digest string, size int64) (io.ReadCloser, error) {
	s.opens++
	return s.IndexStore.Open(digest, size)
}

// cancelOnOpenStore cancels the context the first time the cache is opened, so the
// cache-hit path in AcquireIndex runs to completion after the run ended.
type cancelOnOpenStore struct {
	deb.IndexStore
	cancel context.CancelFunc
}

func (s *cancelOnOpenStore) Open(digest string, size int64) (io.ReadCloser, error) {
	s.cancel()
	return s.IndexStore.Open(digest, size)
}

// TestAcquireIndexCanceledCacheReadDoesNotStartVerification covers the warm handoff:
// the run ends while the cached blob is being read, so the signed verification must
// not start. The planted blob would fail the plain-record check, so a run that did
// start verification would report that failure and fall back to fetching — neither
// may happen for a canceled run.
func TestAcquireIndexCanceledCacheReadDoesNotStartVerification(t *testing.T) {
	content := []byte("Package: demo\nVersion: 1.0-1\nArchitecture: amd64\nFilename: pool/main/d/demo/demo_1.0-1_amd64.deb\nSize: 1\nSHA256: " + validSHA256 + "\n\n")
	other := bytes.Replace(content, []byte("Version: 1.0-1"), []byte("Version: 9.9-9"), 1)
	compressed := gzipData(t, content)
	canonical := "main/binary-amd64/Packages.gz"
	release := releaseWithFiles(map[string]deb.ReleaseFile{
		canonical:                    releaseFile(compressed),
		"main/binary-amd64/Packages": releaseFile(other),
	}, true)
	index, err := deb.SelectIndex(release, "main", "amd64", deb.ByHashPrefer)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store, err := cache.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if mkdirErr := os.MkdirAll(filepath.Join(dir, "sha256", index.SHA256[:2]), 0o700); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	if writeErr := os.WriteFile(filepath.Join(dir, "sha256", index.SHA256[:2], index.SHA256), compressed, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	canceling := &cancelOnReadStore{IndexStore: store, cancel: cancel}
	fetcher := &recordingFetcher{errs: map[string]error{}}
	for _, path := range index.AcquirePaths {
		fetcher.errs[path] = errors.New("archive unreachable")
	}
	data, err := deb.AcquireIndex(ctx, fetcher, canceling, &index)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want the cancellation", err)
	}
	if data != nil {
		t.Fatalf("data = %q, want none", data)
	}
	if strings.Contains(err.Error(), "signed plain index") {
		t.Fatalf("a canceled read still ran the signed verification: %v", err)
	}
	if len(fetcher.calls) != 0 {
		t.Fatalf("fetch calls = %v, want none after a canceled cache read", fetcher.calls)
	}
}

// cancelOnReadStore cancels the context while the cached blob is being read, so the
// warm path finishes the read after the run ended.
type cancelOnReadStore struct {
	deb.IndexStore
	cancel context.CancelFunc
}

func (s *cancelOnReadStore) Open(digest string, size int64) (io.ReadCloser, error) {
	reader, err := s.IndexStore.Open(digest, size)
	if err != nil {
		return nil, err
	}
	return &cancelOnReadReader{ReadCloser: reader, cancel: s.cancel}, nil
}

type cancelOnReadReader struct {
	io.ReadCloser
	cancel context.CancelFunc
	fired  bool
}

func (r *cancelOnReadReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if n > 0 && !r.fired {
		r.fired = true
		r.cancel()
	}
	return n, err
}

// TestAcquireIndexCanceledVerificationDoesNotStore covers the cold handoff: the run
// ends while the fetched index is being verified, so the verified bytes must not
// enter the cache.
func TestAcquireIndexCanceledVerificationDoesNotStore(t *testing.T) {
	index, _, store, compressed, _ := acquireFixture(t, deb.ByHashPrefer)
	ctx := &cancelDuringVerifyContext{Context: context.Background()}
	fetcher := fetchFunc(func(context.Context, string) (io.ReadCloser, error) {
		ctx.armed = true
		return io.NopCloser(bytes.NewReader(compressed)), nil
	})
	data, err := deb.AcquireIndex(ctx, fetcher, store, &index)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want the cancellation", err)
	}
	if data != nil {
		t.Fatalf("data = %q, want none", data)
	}
	if _, err := store.Open(index.SHA256, index.Size); err == nil {
		t.Fatal("bytes verified during a canceled run entered the cache")
	}
}

// cancelDuringVerifyContext simulates a run that ends while VerifyIndex scans the
// fetched bytes: the fetcher arms the context, the check after the fetch still
// passes, and the next check — the one after verification — sees the cancellation.
type cancelDuringVerifyContext struct {
	context.Context
	armed  bool
	checks int
}

func (c *cancelDuringVerifyContext) Err() error {
	if c.armed {
		c.checks++
		if c.checks > 1 {
			return context.Canceled
		}
	}
	return c.Context.Err()
}

// TestAcquireIndexKeepsTheCancellationWhenTheLastPathFailedForItsOwnReason covers
// the gap the fetch-side join cannot reach: the context ends while a path is being
// verified, so the path's own failure is what the loop holds. The cancellation must
// still ride along, or the caller cannot tell the run was ended.
func TestAcquireIndexKeepsTheCancellationWhenTheLastPathFailedForItsOwnReason(t *testing.T) {
	index, _, store, compressed, _ := acquireFixture(t, deb.ByHashPrefer)
	tampered := bytes.Clone(compressed)
	tampered[len(tampered)-1] ^= 0xff
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	fetcher := fetchFunc(func(context.Context, string) (io.ReadCloser, error) {
		calls++
		cancel()
		return io.NopCloser(bytes.NewReader(tampered)), nil
	})
	_, err := deb.AcquireIndex(ctx, fetcher, store, &index)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want the cancellation to survive the verify failure", err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want one attempt before the cancellation ended the fallback", calls)
	}
}
