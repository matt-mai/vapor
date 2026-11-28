package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/matt-mai/vapor/internal/cache"
	"github.com/matt-mai/vapor/internal/schema/lock"
)

// gcWorkspace is a working directory holding one lock that references one cached blob.
type gcWorkspace struct {
	dir      string
	cacheDir string
	lockPath string
	digest   string
}

// newGCWorkspaceFor fills dir with a lock naming one cached blob, and dates that blob so
// the grace window does not protect it.
func newGCWorkspaceFor(t *testing.T, dir string) *gcWorkspace {
	t.Helper()
	cacheDir := filepath.Join(dir, "cache")
	store, err := cache.New(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("locked artifact\n")
	if err := store.Store(bytes.NewReader(payload), cacheDigest(payload), int64(len(payload))); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(dir, "image.lock.yaml")
	writeLockReferencing(t, lockPath, cacheDigest(payload))
	stamp := time.Now().Add(-24 * time.Hour)
	if err := os.Chtimes(filepath.Join(cacheDir, "sha256", cacheDigest(payload)[:2], cacheDigest(payload)), stamp, stamp); err != nil {
		t.Fatal(err)
	}
	return &gcWorkspace{dir: dir, cacheDir: cacheDir, lockPath: lockPath, digest: cacheDigest(payload)}
}

// writeLockReferencing writes the smallest lock that names one local input.
func writeLockReferencing(t *testing.T, path, digest string) {
	t.Helper()
	text := "version: 1\nspec: \"" + strings.Repeat("0", 64) + "\"\n" + `
provider: {distro: ubuntu, release: "26.04"}
platforms: [linux/amd64]
local-inputs:
  - role: ca
    path: ca.pem
    sha256: ` + digest + `
    size: 16
catalogues: []
repositories: []
packages: []
slices: []
artifacts: []
`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// addGarbageBlob caches one unreferenced blob so a sweep has something to remove.
func (w *gcWorkspace) addGarbageBlob(t *testing.T, payload string) string {
	t.Helper()
	store, err := cache.New(w.cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Store(strings.NewReader(payload), cacheDigest([]byte(payload)), int64(len(payload))); err != nil {
		t.Fatal(err)
	}
	digest := cacheDigest([]byte(payload))
	stamp := time.Now().Add(-24 * time.Hour)
	if err := os.Chtimes(filepath.Join(w.cacheDir, "sha256", digest[:2], digest), stamp, stamp); err != nil {
		t.Fatal(err)
	}
	return digest
}

func cacheDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestRun_CacheGCReportsWithoutDeleting(t *testing.T) {
	t.Parallel()
	workspace := newGCWorkspaceFor(t, t.TempDir())
	garbage := workspace.addGarbageBlob(t, "garbage\n")
	var stdout, stderr bytes.Buffer
	code := run([]string{"cache", "gc", workspace.lockPath, "--cache-dir", workspace.cacheDir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("code = %d, stderr = %q", code, stderr.String())
	}
	for _, want := range []string{"kept 1 cached blob referenced by 1 lock file", "1 blob deleted with --apply", "repeat with --apply"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	}
	if _, err := os.Lstat(filepath.Join(workspace.cacheDir, "sha256", garbage[:2], garbage)); err != nil {
		t.Fatalf("garbage blob was deleted without --apply: %v", err)
	}
}

func TestRun_CacheGCAppliesTheSweepAndKeepsTheLock(t *testing.T) {
	t.Parallel()
	workspace := newGCWorkspaceFor(t, t.TempDir())
	garbage := workspace.addGarbageBlob(t, "garbage\n")
	var stdout, stderr bytes.Buffer
	code := run([]string{"cache", "gc", workspace.lockPath, "--cache-dir", workspace.cacheDir, "--apply"},
		&stdout, &stderr)
	if code != 0 {
		t.Fatalf("code = %d, stderr = %q", code, stderr.String())
	}
	if _, err := os.Lstat(filepath.Join(workspace.cacheDir, "sha256", garbage[:2], garbage)); !os.IsNotExist(err) {
		t.Fatalf("garbage blob survived --apply: %v", err)
	}
	kept := filepath.Join(workspace.cacheDir, "sha256", workspace.digest[:2], workspace.digest)
	if _, err := os.Stat(kept); err != nil {
		t.Fatalf("locked blob was deleted: %v", err)
	}
	if strings.Contains(stdout.String(), "repeat with --apply") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestRun_CacheGCReportsAnAbsentBlob(t *testing.T) {
	t.Parallel()
	workspace := newGCWorkspaceFor(t, t.TempDir())
	kept := filepath.Join(workspace.cacheDir, "sha256", workspace.digest[:2], workspace.digest)
	if err := os.Remove(kept); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"cache", "gc", workspace.lockPath, "--cache-dir", workspace.cacheDir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("code = %d, stderr = %q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "1 referenced blob absent from the cache") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestRun_CacheGCNeedsALockToKeep(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	var stdout, stderr bytes.Buffer
	code := run([]string{"cache", "gc", "--cache-dir", filepath.Join(dir, "cache")}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("code = %d, stdout = %q", code, stdout.String())
	}
	if !strings.Contains(stderr.String(), "name a lock or use vaporize cache clean") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

// TestRun_CacheGCSkipsANamedPipeLock plants a FIFO with a lock suffix next to a real
// lock. Discovery collects regular files only, so the sweep reports the real lock
// instead of stalling on the pipe while it holds the exclusive GC guard.
func TestRun_CacheGCSkipsANamedPipeLock(t *testing.T) {
	workspace := newGCWorkspaceFor(t, t.TempDir())
	t.Chdir(workspace.dir)
	if err := syscall.Mkfifo(filepath.Join(workspace.dir, "pipe.lock.yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- run([]string{"cache", "gc", "--cache-dir", workspace.cacheDir}, &stdout, &stderr)
	}()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("code = %d, stderr = %q", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "referenced by 1 lock file") {
			t.Fatalf("stdout = %q", stdout.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("cache gc blocked on a named pipe lock")
	}
}

// TestRun_CacheGCDiscoversASymlinkedLock links a lock by symlink, the way a shared
// checkout names the same lock, and plants a symlink to a FIFO beside it. Discovery
// must follow the link to the regular lock — the lock loader accepts it — while the
// link to the pipe is skipped without stalling the sweep on the exclusive GC guard.
func TestRun_CacheGCDiscoversASymlinkedLock(t *testing.T) {
	workspace := newGCWorkspaceFor(t, t.TempDir())
	t.Chdir(workspace.dir)
	garbage := workspace.addGarbageBlob(t, "garbage\n")
	if err := os.Symlink("image.lock.yaml", filepath.Join(workspace.dir, "linked.lock.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(workspace.dir, "pipe.lock.yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("pipe.lock.yaml", filepath.Join(workspace.dir, "pipelink.lock.yaml")); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- run([]string{"cache", "gc", "--cache-dir", workspace.cacheDir, "--apply"}, &stdout, &stderr)
	}()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("code = %d, stderr = %q", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "referenced by 2 lock files") {
			t.Fatalf("stdout = %q", stdout.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("cache gc blocked on a symlinked named pipe lock")
	}
	if _, err := os.Lstat(filepath.Join(workspace.cacheDir, "sha256", garbage[:2], garbage)); !os.IsNotExist(err) {
		t.Fatalf("garbage blob survived --apply: %v", err)
	}
	kept := filepath.Join(workspace.cacheDir, "sha256", workspace.digest[:2], workspace.digest)
	if _, err := os.Stat(kept); err != nil {
		t.Fatalf("blob referenced through the symlinked lock was deleted: %v", err)
	}
}

func TestRun_CacheGCCannotSweepWhileLockPublishes(t *testing.T) {
	fixture := newBuildFixture(t)
	t.Chdir(fixture.dir)
	var stderr bytes.Buffer
	if code := run(fixture.args("lock"), io.Discard, &stderr); code != 0 {
		t.Fatalf("seed lock failed: %s", stderr.String())
	}
	index := backdateFixtureIndex(t, fixture)
	workspace := gcWorkspace{cacheDir: fixture.cacheDir}
	garbage := workspace.addGarbageBlob(t, "unreferenced input\n")
	garbagePath := filepath.Join(fixture.cacheDir, "sha256", garbage[:2], garbage)
	resume, result := pauseLockPublication(t, fixture.args("lock"))
	gc := []string{"cache", "gc", "--cache-dir", fixture.cacheDir, "--apply"}
	assertGCBusy(t, gc)
	assertGCBusy(t, []string{"cache", "clean", "--cache-dir", fixture.cacheDir, "--apply"})
	writeLockReferencing(t, filepath.Join(fixture.dir, "other.lock.yaml"), strings.Repeat("a", 64))
	assertGCBusy(t, gc)
	resume()
	if err := <-result; err != "" {
		t.Fatalf("publish lock failed: %s", err)
	}
	stderr.Reset()
	if code := run(gc, io.Discard, &stderr); code != 0 {
		t.Fatalf("GC after publication failed: %s", stderr.String())
	}
	if _, err := os.Stat(index); err != nil {
		t.Fatalf("newly locked index was deleted: %v", err)
	}
	if _, err := os.Stat(garbagePath); !os.IsNotExist(err) {
		t.Fatalf("unreferenced blob survived GC: %v", err)
	}
	stderr.Reset()
	if code := run(append(fixture.args("build"), "--oci-dir", filepath.Join(fixture.dir, "image")), io.Discard, &stderr); code != 0 {
		t.Fatalf("build after GC failed: %s", stderr.String())
	}
}

func assertGCBusy(t *testing.T, args []string) {
	t.Helper()
	var stderr bytes.Buffer
	if code := run(args, io.Discard, &stderr); code != 1 || !strings.Contains(stderr.String(), "cache is busy; retry") {
		t.Fatalf("GC during publication: code = %d, stderr = %q", code, stderr.String())
	}
}

func backdateFixtureIndex(t *testing.T, fixture *buildFixture) string {
	t.Helper()
	seed, err := lock.LoadLockfile(fixture.lockPath)
	if err != nil {
		t.Fatal(err)
	}
	digest := seed.Repositories[0].Indexes[0].SHA256
	index := filepath.Join(fixture.cacheDir, "sha256", digest[:2], digest)
	stamp := time.Now().Add(-24 * time.Hour)
	if timeErr := os.Chtimes(index, stamp, stamp); timeErr != nil {
		t.Fatal(timeErr)
	}
	if removeErr := os.Remove(fixture.lockPath); removeErr != nil {
		t.Fatal(removeErr)
	}
	return index
}

func pauseLockPublication(t *testing.T, args []string) (func(), <-chan string) {
	t.Helper()
	ready, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	result := make(chan string, 1)
	t.Cleanup(func() { resume(); <-done })
	go func() {
		defer close(done)
		writer := &publicationPause{pause: sync.OnceFunc(func() { close(ready); <-release })}
		if code := run(args, io.Discard, writer); code != 0 {
			result <- writer.String()
			return
		}
		result <- ""
	}()
	select {
	case <-ready:
	case err := <-result:
		t.Fatalf("lock exited before publication: %s", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for lock publication")
	}
	return resume, result
}

type publicationPause struct {
	bytes.Buffer
	pause func()
}

func (p *publicationPause) Write(data []byte) (int, error) {
	if bytes.Contains(data, []byte("write lock")) {
		p.pause()
	}
	return p.Buffer.Write(data)
}

// A sweep that runs while a bundle is being written could remove a source between
// verification and open, and a sweep during an import could remove a blob already
// counted as present. Both transfers hold the shared guard, so the collector refuses
// to run until the transfer finishes, and works normally again afterwards.
func TestRun_CacheCollectorWaitsForBundleTransfers(t *testing.T) {
	t.Parallel()
	workspace := newGCWorkspaceFor(t, t.TempDir())
	garbage := workspace.addGarbageBlob(t, "garbage\n")
	garbagePath := filepath.Join(workspace.cacheDir, "sha256", garbage[:2], garbage)
	bundlePath := filepath.Join(workspace.dir, "inputs.tar")
	gc := []string{"cache", "gc", workspace.lockPath, "--cache-dir", workspace.cacheDir, "--apply"}
	clean := []string{"cache", "clean", "--cache-dir", workspace.cacheDir, "--apply"}

	resume, result := pauseTransferOutput(t, []string{"cache", "bundle", workspace.lockPath,
		"--cache-dir", workspace.cacheDir, "--output", bundlePath}, "wrote ")
	assertGCBusy(t, gc)
	assertGCBusy(t, clean)
	resume()
	if err := <-result; err != "" {
		t.Fatalf("bundle failed: %s", err)
	}

	resume, result = pauseTransferOutput(t, []string{"cache", "unbundle", bundlePath,
		"--cache-dir", workspace.cacheDir}, "added ")
	assertGCBusy(t, gc)
	assertGCBusy(t, clean)
	resume()
	if err := <-result; err != "" {
		t.Fatalf("unbundle failed: %s", err)
	}

	var stderr bytes.Buffer
	if code := run(gc, io.Discard, &stderr); code != 0 {
		t.Fatalf("GC after the transfers failed: %s", stderr.String())
	}
	if _, err := os.Stat(garbagePath); !os.IsNotExist(err) {
		t.Fatalf("unreferenced blob survived GC: %v", err)
	}
	kept := filepath.Join(workspace.cacheDir, "sha256", workspace.digest[:2], workspace.digest)
	if _, err := os.Stat(kept); err != nil {
		t.Fatalf("locked blob was deleted: %v", err)
	}
}

// pauseTransferOutput runs args in the background and pauses the command the first
// time its stdout contains marker, so a test can act while the transfer is in flight.
func pauseTransferOutput(t *testing.T, args []string, marker string) (func(), <-chan string) {
	t.Helper()
	ready, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	result := make(chan string, 1)
	t.Cleanup(func() { resume(); <-done })
	go func() {
		defer close(done)
		writer := &markerPause{marker: []byte(marker), pause: sync.OnceFunc(func() { close(ready); <-release })}
		if code := run(args, writer, io.Discard); code != 0 {
			result <- writer.String()
			return
		}
		result <- ""
	}()
	select {
	case <-ready:
	case err := <-result:
		t.Fatalf("transfer exited before reporting %q: %s", marker, err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the transfer to reach its report")
	}
	return resume, result
}

type markerPause struct {
	bytes.Buffer
	marker []byte
	pause  func()
}

func (p *markerPause) Write(data []byte) (int, error) {
	if bytes.Contains(data, p.marker) {
		p.pause()
	}
	return p.Buffer.Write(data)
}

func TestRun_CacheCleanNeedsApply(t *testing.T) {
	t.Parallel()
	workspace := newGCWorkspaceFor(t, t.TempDir())
	var stdout, stderr bytes.Buffer
	if code := run([]string{"cache", "clean", "--cache-dir", workspace.cacheDir}, &stdout, &stderr); code != 0 {
		t.Fatalf("code = %d, stderr = %q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "repeat with --apply") {
		t.Fatalf("stdout = %q", stdout.String())
	}
	kept := filepath.Join(workspace.cacheDir, "sha256", workspace.digest[:2], workspace.digest)
	if _, err := os.Stat(kept); err != nil {
		t.Fatalf("clean deleted without --apply: %v", err)
	}
	stdout.Reset()
	if code := run([]string{"cache", "clean", "--cache-dir", workspace.cacheDir, "--apply"}, &stdout, &stderr); code != 0 {
		t.Fatalf("code = %d, stderr = %q", code, stderr.String())
	}
	if _, err := os.Stat(kept); !os.IsNotExist(err) {
		t.Fatalf("clean kept the blob: %v", err)
	}
	if !strings.Contains(stdout.String(), "deleted every cached input") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

// A bundle is how a locked build moves to a machine that never fetched anything. It
// carries only what the lock references, and what arrives is verified rather than
// trusted, so the receiving build is offline and still reads nothing unchecked.
func TestRun_CacheBundleMovesExactlyTheLockedInputs(t *testing.T) {
	t.Parallel()
	workspace := newGCWorkspaceFor(t, t.TempDir())
	garbage := workspace.addGarbageBlob(t, "garbage\n")
	bundlePath := filepath.Join(workspace.dir, "inputs.tar")
	var stdout, stderr bytes.Buffer
	code := run([]string{"cache", "bundle", workspace.lockPath, "--cache-dir", workspace.cacheDir,
		"--output", bundlePath}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("bundle code = %d, stderr = %q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "wrote 1 blob (16 B)") {
		t.Fatalf("stdout = %q, want one blob reported", stdout.String())
	}
	entries := bundleEntries(t, bundlePath)
	want := "sha256/" + workspace.digest[:2] + "/" + workspace.digest
	if len(entries) != 1 || entries[0] != want {
		t.Fatalf("entries = %v, want only %q", entries, want)
	}
	fresh := filepath.Join(t.TempDir(), "cache")
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"cache", "unbundle", bundlePath, "--cache-dir", fresh}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("unbundle code = %d, stderr = %q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "added 1 blob") {
		t.Fatalf("stdout = %q, want one blob added", stdout.String())
	}
	store, err := cache.New(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if !store.Has(workspace.digest) || store.Has(garbage) {
		t.Fatalf("cache holds the wrong blobs: locked %v, garbage %v", store.Has(workspace.digest), store.Has(garbage))
	}
}

func TestRun_CacheUnbundleRefusesAPlantedEntry(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "bundle.tar")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	archive := tar.NewWriter(file)
	if err := archive.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "../../escape",
		Size: 3, Mode: 0o600}); err != nil {
		t.Fatal(err)
	}
	if _, err := archive.Write([]byte("bad")); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"cache", "unbundle", path, "--cache-dir", filepath.Join(t.TempDir(), "cache")},
		&stdout, &stderr)
	if code == 0 {
		t.Fatalf("code = 0, want the planted entry refused: %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "is not a cache path") {
		t.Fatalf("stderr = %q, want the entry refused", stderr.String())
	}
}

// TestRun_CacheUnbundleRefusesANamedPipe checks that a bundle path naming a FIFO is
// refused at open instead of blocking the reader before the archive is validated.
func TestRun_CacheUnbundleRefusesANamedPipe(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	pipe := filepath.Join(dir, "bundle.tar")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- run([]string{"cache", "unbundle", pipe, "--cache-dir", filepath.Join(dir, "cache")},
			&stdout, &stderr)
	}()
	select {
	case code := <-done:
		if code != 1 {
			t.Fatalf("code = %d, stdout = %q", code, stdout.String())
		}
		if !strings.Contains(stderr.String(), "not a regular file") {
			t.Fatalf("stderr = %q, want the named pipe refused", stderr.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("cache unbundle blocked on a named pipe bundle")
	}
}

// bundleEntries lists what a bundle archive holds.
func bundleEntries(t *testing.T, path string) []string {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	archive := tar.NewReader(file)
	var names []string
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			return names
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, header.Name)
	}
}

// A bundle published over the lockfile it was made from would leave an archive where
// the next build reads its inputs, so the output may not be the input.
func TestRun_CacheBundleRefusesTheLockfileAsOutput(t *testing.T) {
	t.Parallel()
	workspace := newGCWorkspaceFor(t, t.TempDir())
	before, err := os.ReadFile(workspace.lockPath)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"cache", "bundle", workspace.lockPath, "--cache-dir", workspace.cacheDir,
		"--output", workspace.lockPath}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "is the lockfile being bundled") {
		t.Fatalf("code = %d, stderr = %q", code, stderr.String())
	}
	after, err := os.ReadFile(workspace.lockPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("lockfile changed: %v", err)
	}
}

// A bundle published over one of the cached blobs it exports would replace a verified
// input with a tar archive, so the output may not name a blob the lock references. The
// blob must survive untouched and no archive may appear at its path.
func TestRun_CacheBundleRefusesACachedBlobAsOutput(t *testing.T) {
	t.Parallel()
	workspace := newGCWorkspaceFor(t, t.TempDir())
	blobPath := filepath.Join(workspace.cacheDir, "sha256", workspace.digest[:2], workspace.digest)
	before, err := os.ReadFile(blobPath)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"cache", "bundle", workspace.lockPath, "--cache-dir", workspace.cacheDir,
		"--output", blobPath}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "is cached blob "+workspace.digest+" being bundled") {
		t.Fatalf("code = %d, stderr = %q", code, stderr.String())
	}
	after, err := os.ReadFile(blobPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("cached blob changed: %v", err)
	}
	store, err := cache.New(workspace.cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Verify(workspace.digest, int64(len(before))); err != nil {
		t.Fatalf("cached blob no longer verifies: %v", err)
	}
	leftovers, err := filepath.Glob(filepath.Join(workspace.cacheDir, "sha256", workspace.digest[:2], ".vapor-bundle-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("temporary bundle files left behind: %v", leftovers)
	}
}

// The same refusal must hold when the destination only spells the blob path relative to
// the working directory, so the check compares resolved paths rather than raw strings.
func TestRun_CacheBundleRefusesACachedBlobAsRelativeOutput(t *testing.T) {
	workspace := newGCWorkspaceFor(t, t.TempDir())
	t.Chdir(workspace.dir)
	before, err := os.ReadFile(filepath.Join("cache", "sha256", workspace.digest[:2], workspace.digest))
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"cache", "bundle", "image.lock.yaml", "--cache-dir", "cache",
		"--output", filepath.Join("cache", "sha256", workspace.digest[:2], workspace.digest)}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "being bundled") {
		t.Fatalf("code = %d, stderr = %q", code, stderr.String())
	}
	after, err := os.ReadFile(filepath.Join("cache", "sha256", workspace.digest[:2], workspace.digest))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("cached blob changed: %v", err)
	}
}

// A bundle published over the cache's own GC guard would replace the guard entry while
// the export still holds the shared flock on the old inode, so a sweep could lock the
// new one mid-transfer. The output may not name the guard, and the shared/exclusive
// exclusion must still hold on the same inode afterwards.
func TestRun_CacheBundleRefusesTheGCGuardAsOutput(t *testing.T) {
	t.Parallel()
	workspace := newGCWorkspaceFor(t, t.TempDir())
	store, err := cache.New(workspace.cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	// Hold the shared guard the way an in-flight transfer does.
	release, err := store.LockGC(false)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	guard := store.GuardPath()
	before, err := os.Stat(guard)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"cache", "bundle", workspace.lockPath, "--cache-dir", workspace.cacheDir,
		"--output", guard}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "is the cache GC guard") {
		t.Fatalf("code = %d, stderr = %q", code, stderr.String())
	}
	after, err := os.Stat(guard)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("GC guard was replaced: %v", err)
	}
	// While the shared guard is held, an exclusive sweep on the same inode is refused.
	other, err := cache.New(workspace.cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.LockGC(true); err == nil {
		t.Fatal("GC acquired the guard while a transfer held it")
	} else if !strings.Contains(err.Error(), "cache is busy; retry") {
		t.Fatal(err)
	}
	release()
	if releaseExclusive, err := other.LockGC(true); err != nil {
		t.Fatalf("GC could not acquire the guard after the transfer: %v", err)
	} else {
		releaseExclusive()
	}
}

// A lock naming something that is not a digest is still a decodable lock, so bundling
// has to refuse it: the digest becomes a cache path, and a short one used to panic. No
// archive may be published either way.
func TestRun_CacheBundleRefusesAnInvalidDigest(t *testing.T) {
	t.Parallel()
	workspace := newGCWorkspaceFor(t, t.TempDir())
	writeLockReferencing(t, workspace.lockPath, "a")
	bundlePath := filepath.Join(workspace.dir, "inputs.tar")
	var stdout, stderr bytes.Buffer
	code := run([]string{"cache", "bundle", workspace.lockPath, "--cache-dir", workspace.cacheDir,
		"--output", bundlePath}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "invalid digest") {
		t.Fatalf("code = %d, stderr = %q", code, stderr.String())
	}
	if _, err := os.Lstat(bundlePath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("bundle published: %v", err)
	}
}

// A blob that changed on disk fails its digest check when the reader reaches the end of
// the file. The bundle must fail then, and the failure must leave no published archive:
// neither the output file nor the temporary file the exporter writes before renaming.
func TestRun_CacheBundlePublishesNothingWhenACachedBlobFailsVerification(t *testing.T) {
	t.Parallel()
	workspace := newGCWorkspaceFor(t, t.TempDir())
	damaged := filepath.Join(workspace.cacheDir, "sha256", workspace.digest[:2], workspace.digest)
	if err := os.WriteFile(damaged, []byte("tampered content"), 0o600); err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(workspace.dir, "inputs.tar")
	var stdout, stderr bytes.Buffer
	code := run([]string{"cache", "bundle", workspace.lockPath, "--cache-dir", workspace.cacheDir,
		"--output", bundlePath}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "failed SHA256 verification") {
		t.Fatalf("code = %d, stderr = %q", code, stderr.String())
	}
	if _, err := os.Lstat(bundlePath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("bundle published: %v", err)
	}
	leftovers, err := filepath.Glob(filepath.Join(workspace.dir, ".vapor-bundle-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("temporary bundle files left behind: %v", leftovers)
	}
}

// openThenEOFStore opens successfully and fails the read only at end of file, the way
// the cache's verified reader reports a digest mismatch after the last byte is read.
type openThenEOFStore struct {
	content []byte
	err     error
}

func (s *openThenEOFStore) Open(string, int64) (io.ReadCloser, error) {
	return &openThenEOFReader{content: s.content, err: s.err}, nil
}

type openThenEOFReader struct {
	content []byte
	err     error
}

func (r *openThenEOFReader) Read(p []byte) (int, error) {
	if len(r.content) == 0 {
		return 0, r.err
	}
	n := copy(p, r.content)
	r.content = r.content[n:]
	return n, nil
}

func (r *openThenEOFReader) Close() error { return nil }

// The tamper test above fails inside the cache's initial open check. This one injects
// the failure after a successful open, where the reader's digest check fires at the
// verified end of the blob: the publisher must fail there too, and publish nothing.
func TestCacheBundlePublishesNothingWhenVerificationFailsAtEndOfBlob(t *testing.T) {
	t.Parallel()
	workspace := newGCWorkspaceFor(t, t.TempDir())
	loaded, err := lock.LoadLockfile(workspace.lockPath)
	if err != nil {
		t.Fatal(err)
	}
	store := &openThenEOFStore{content: []byte("locked artifact\n"),
		err: errors.New("cache blob failed SHA256 verification")}
	bundlePath := filepath.Join(workspace.dir, "inputs.tar")
	root, base, err := pinBundleDir(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	err = publishBundle(io.Discard, loaded, store, root, base, bundlePath)
	if err == nil || !strings.Contains(err.Error(), "failed SHA256 verification") {
		t.Fatalf("error = %v, want the reader's end-of-file verification failure", err)
	}
	if _, statErr := os.Lstat(bundlePath); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("bundle published: %v", statErr)
	}
	leftovers, globErr := filepath.Glob(filepath.Join(workspace.dir, ".vapor-bundle-*"))
	if globErr != nil {
		t.Fatal(globErr)
	}
	if len(leftovers) != 0 {
		t.Fatalf("temporary bundle files left behind: %v", leftovers)
	}
}

// The export pins the output's parent directory once, so a directory swapped under the
// resolved path after pinning cannot redirect the publication: the archive lands in the
// pinned directory, and the replacement directory the path now names stays empty.
func TestCacheBundlePublishesIntoThePinnedDirectory(t *testing.T) {
	t.Parallel()
	workspace := newGCWorkspaceFor(t, t.TempDir())
	loaded, err := lock.LoadLockfile(workspace.lockPath)
	if err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(workspace.dir, "inputs.tar")
	root, base, err := pinBundleDir(output)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	// Swap the directory the output path names: move it aside, then put a fresh
	// directory at the same path.
	moved := filepath.Join(t.TempDir(), "moved")
	if err = os.Rename(workspace.dir, moved); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(workspace.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	store, err := cache.New(filepath.Join(moved, "cache"))
	if err != nil {
		t.Fatal(err)
	}
	if err = publishBundle(io.Discard, loaded, store, root, base, output); err != nil {
		t.Fatalf("publish into the pinned directory failed: %v", err)
	}
	if _, err = os.Lstat(filepath.Join(moved, "inputs.tar")); err != nil {
		t.Fatalf("bundle not published into the pinned directory: %v", err)
	}
	if _, err = os.Lstat(output); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("bundle leaked into the replacement directory: %v", err)
	}
	leftovers, err := filepath.Glob(filepath.Join(moved, ".vapor-bundle-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("temporary bundle files left behind: %v", leftovers)
	}
}

// A cache file at the right path is not the right content. Unbundling onto a damaged
// blob used to count it as present and leave the build unable to replay its lock.
func TestRun_CacheUnbundleRepairsADamagedBlob(t *testing.T) {
	t.Parallel()
	workspace := newGCWorkspaceFor(t, t.TempDir())
	bundlePath := filepath.Join(workspace.dir, "inputs.tar")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"cache", "bundle", workspace.lockPath, "--cache-dir", workspace.cacheDir,
		"--output", bundlePath}, &stdout, &stderr); code != 0 {
		t.Fatalf("bundle code = %d, stderr = %q", code, stderr.String())
	}
	damaged := filepath.Join(workspace.cacheDir, "sha256", workspace.digest[:2], workspace.digest)
	if err := os.WriteFile(damaged, []byte("truncated"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code := run([]string{"cache", "unbundle", bundlePath, "--cache-dir", workspace.cacheDir}, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "added 1 blob") {
		t.Fatalf("code = %d stdout = %q stderr = %q", code, stdout.String(), stderr.String())
	}
	store, err := cache.New(workspace.cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Verify(workspace.digest, 16); err != nil {
		t.Fatalf("blob was not repaired: %v", err)
	}
}
