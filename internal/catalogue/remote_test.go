package catalogue

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/gzip"

	"github.com/matt-mai/vapor/internal/cache"
)

func TestResolveRemoteBranchAndAnnotatedTag(t *testing.T) {
	fixture := newGitFixture(t)
	first := fixture.commit(t, "format: v3\n")
	fixture.tagAnnotated(t, "v1.0", first)
	second := fixture.commit(t, "format: v3\n# changed\n")
	fixture.push(t)

	store := newTestCache(t)
	branch := "main"
	branchSnapshot, err := ResolveRemote(context.Background(), CommandGit{}, RemoteSource{URL: fixture.url, Branch: &branch}, store)
	if err != nil {
		t.Fatal(err)
	}
	if branchSnapshot.Commit != second {
		t.Fatalf("branch commit = %q, want %q", branchSnapshot.Commit, second)
	}
	if branchSnapshot.ArchiveSHA256 == "" || branchSnapshot.ArchiveSize == 0 {
		t.Fatalf("archive evidence missing: %+v", branchSnapshot)
	}
	if digest, digestErr := branchSnapshot.Tree.Digest(); digestErr != nil || digest == "" {
		t.Fatalf("tree digest = %q, %v", digest, digestErr)
	}

	tag := "v1.0"
	tagSnapshot, err := ResolveRemote(context.Background(), CommandGit{}, RemoteSource{URL: fixture.url, Tag: &tag}, store)
	if err != nil {
		t.Fatal(err)
	}
	if tagSnapshot.Commit != first {
		t.Fatalf("tag commit = %q, want peeled commit %q", tagSnapshot.Commit, first)
	}
	if tagObject := fixture.revParse(t, "v1.0"); tagSnapshot.Commit == tagObject {
		t.Fatal("annotated tag object was not peeled to its commit")
	}
}

func TestResolveRemoteDirectCommitBypassesRefLookup(t *testing.T) {
	fixture := newGitFixture(t)
	first := fixture.commit(t, "format: v3\n")
	fixture.tagAnnotated(t, "v1.0", first)
	fixture.commit(t, "format: v3\n# changed\n")
	fixture.push(t)

	runner := &recordingGit{inner: CommandGit{}}
	snapshot, err := ResolveRemote(context.Background(), runner, RemoteSource{URL: fixture.url, Commit: &first}, newTestCache(t))
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Commit != first {
		t.Fatalf("commit = %q, want %q", snapshot.Commit, first)
	}
	for _, call := range runner.calls {
		if len(call) > 0 && call[0] == "ls-remote" {
			t.Fatal("direct commit performed a moving-ref lookup")
		}
	}
}

func TestResolveRemoteMovedBranch(t *testing.T) {
	fixture := newGitFixture(t)
	first := fixture.commit(t, "format: v3\n")
	fixture.push(t)
	branch := "main"
	before, err := ResolveRemote(context.Background(), CommandGit{}, RemoteSource{URL: fixture.url, Branch: &branch}, newTestCache(t))
	if err != nil {
		t.Fatal(err)
	}
	if before.Commit != first {
		t.Fatalf("first resolution = %q, want %q", before.Commit, first)
	}

	second := fixture.commit(t, "format: v3\n# moved\n")
	fixture.push(t)
	after, err := ResolveRemote(context.Background(), CommandGit{}, RemoteSource{URL: fixture.url, Branch: &branch}, newTestCache(t))
	if err != nil {
		t.Fatal(err)
	}
	if after.Commit != second {
		t.Fatalf("second resolution = %q, want %q", after.Commit, second)
	}
}

func TestResolveRemoteUnavailableCommit(t *testing.T) {
	fixture := newGitFixture(t)
	fixture.commit(t, "format: v3\n")
	fixture.push(t)
	missing := strings.Repeat("a", 40)
	_, err := ResolveRemote(context.Background(), CommandGit{}, RemoteSource{URL: fixture.url, Commit: &missing}, newTestCache(t))
	if err == nil || err.Error() != "catalogue commit is unavailable" {
		t.Fatalf("unavailable commit: %v", err)
	}
	if strings.Contains(err.Error(), fixture.url) {
		t.Fatal("error exposed the catalogue URL")
	}
}

func TestResolveRemoteValidatesSource(t *testing.T) {
	ctx := context.Background()
	store := newTestCache(t)
	branch, tag := "main", "v1"
	tests := []struct {
		name   string
		source RemoteSource
	}{
		{"empty URL", RemoteSource{Branch: &branch}},
		{"no selector", RemoteSource{URL: "https://example.com/catalogue"}},
		{"two selectors", RemoteSource{URL: "https://example.com/catalogue", Branch: &branch, Tag: &tag}},
		{"invalid ref", RemoteSource{URL: "https://example.com/catalogue", Branch: new("HEAD")}},
		{"short commit", RemoteSource{URL: "https://example.com/catalogue", Commit: new("abc123")}},
		{"uppercase commit", RemoteSource{URL: "https://example.com/catalogue", Commit: new(strings.Repeat("A", 40))}},
		{"credentials", RemoteSource{URL: "https://user:pass@example.com/catalogue", Branch: &branch}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ResolveRemote(ctx, CommandGit{}, test.source, store); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
	if _, err := ResolveRemote(ctx, CommandGit{}, RemoteSource{URL: "https://example.com/catalogue", Branch: &branch}, nil); err == nil {
		t.Fatal("expected nil store error")
	}
	if _, err := ResolveRemote(ctx, nil, RemoteSource{URL: "https://example.com/catalogue", Branch: &branch}, store); err == nil {
		t.Fatal("expected nil git runner error")
	}
	var nilContext context.Context
	if _, err := ResolveRemote(nilContext, CommandGit{}, RemoteSource{URL: "https://example.com/catalogue", Branch: &branch}, store); err == nil {
		t.Fatal("expected nil context error")
	}
}

func TestResolveRemoteMalformedRefResponse(t *testing.T) {
	branch := "main"
	_, err := ResolveRemote(context.Background(), stubGit{output: []byte("not a ref advertisement\n")}, RemoteSource{URL: "https://example.com/catalogue", Branch: &branch}, newTestCache(t))
	if err == nil || err.Error() != "catalogue ref lookup returned malformed data" {
		t.Fatalf("malformed response: %v", err)
	}
}

func TestResolveRemoteRedactsGitFailure(t *testing.T) {
	branch := "main"
	secret := errors.New("git failed at /secret/path")
	_, err := ResolveRemote(context.Background(), stubGit{err: secret}, RemoteSource{URL: "https://example.com/catalogue", Branch: &branch}, newTestCache(t))
	if err == nil || err.Error() != "catalogue ref lookup failed" {
		t.Fatalf("git failure: %v", err)
	}
}

func TestParseRemoteRefs(t *testing.T) {
	first, second := strings.Repeat("1", 40), strings.Repeat("2", 40)
	tests := []struct {
		name    string
		output  string
		ref     string
		tag     bool
		want    string
		wantErr bool
	}{
		{"branch", first + "\trefs/heads/main\n", "refs/heads/main", false, first, false},
		{"lightweight tag", first + "\trefs/tags/v1\n", "refs/tags/v1", true, first, false},
		{"annotated tag", first + "\trefs/tags/v1\n" + second + "\trefs/tags/v1^{}\n", "refs/tags/v1", true, second, false},
		{"missing", first + "\trefs/heads/other\n", "refs/heads/main", false, "", true},
		{"malformed line", "not-a-ref\n", "refs/heads/main", false, "", true},
		{"uppercase hash", strings.Repeat("A", 40) + "\trefs/heads/main\n", "refs/heads/main", false, "", true},
		{"duplicate", first + "\trefs/heads/main\n" + second + "\trefs/heads/main\n", "refs/heads/main", false, "", true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseRemoteRefs([]byte(test.output), test.ref, test.tag)
			if test.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("got %q, %v; want %q", got, err, test.want)
			}
		})
	}
}

func TestFetchRemoteArchiveSelectsObjectFormat(t *testing.T) {
	for _, test := range []struct {
		name   string
		commit string
		format string
	}{
		{"sha1", strings.Repeat("a", 40), "sha1"},
		{"sha256", strings.Repeat("a", 64), "sha256"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var init []string
			runner := funcGit(func(_ context.Context, _ int64, args ...string) ([]byte, error) {
				command := strings.Join(args, " ")
				switch {
				case args[0] == "init":
					init = append([]string(nil), args...)
				case strings.Contains(command, "rev-parse"):
					return []byte(test.commit + "\n"), nil
				}
				return nil, nil
			})
			if _, err := fetchRemoteArchive(context.Background(), runner, "https://example.com/catalogue", test.commit); err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(init, " "); !strings.Contains(got, "--object-format="+test.format) {
				t.Fatalf("init = %q, want object format %s", got, test.format)
			}
		})
	}
}

func TestResolveRemoteIgnoresAmbientObjectFormat(t *testing.T) {
	fixture := newGitFixture(t)
	fixture.commit(t, "format: v3\n")
	fixture.push(t)
	t.Setenv("GIT_DEFAULT_HASH", "sha256")
	branch := "main"
	if _, err := ResolveRemote(context.Background(), CommandGit{}, RemoteSource{URL: fixture.url, Branch: &branch}, newTestCache(t)); err != nil {
		t.Fatal(err)
	}
}

func TestFetchRemoteArchiveRejectsGitlink(t *testing.T) {
	commit := strings.Repeat("a", 40)
	submodule := strings.Repeat("b", 40)
	runner := funcGit(func(_ context.Context, _ int64, args ...string) ([]byte, error) {
		command := strings.Join(args, " ")
		switch {
		case strings.Contains(command, "archive"):
			t.Fatal("archive ran after a gitlink was found")
		case strings.Contains(command, "ls-tree"):
			return []byte("160000 commit " + submodule + "\tsub\x00"), nil
		case strings.Contains(command, "rev-parse"):
			return []byte(commit + "\n"), nil
		}
		return nil, nil
	})
	_, err := fetchRemoteArchive(context.Background(), runner, "https://example.com/catalogue", commit)
	if err == nil || err.Error() != "catalogue tree contains a gitlink" {
		t.Fatalf("error = %v", err)
	}
}

func TestValidateRemoteTreeRejectsMalformedData(t *testing.T) {
	if err := validateRemoteTree([]byte("garbage\x00")); err == nil {
		t.Fatal("malformed tree accepted")
	}
}

func TestCommandGitBoundsOutput(t *testing.T) {
	_, err := (CommandGit{}).Run(context.Background(), 8, "--version")
	if !errors.Is(err, errGitOutputTooLarge) {
		t.Fatalf("bounded output error = %v", err)
	}
}

type funcGit func(context.Context, int64, ...string) ([]byte, error)

func (f funcGit) Run(ctx context.Context, limit int64, args ...string) ([]byte, error) {
	return f(ctx, limit, args...)
}

type stubGit struct {
	output []byte
	err    error
}

func (g stubGit) Run(context.Context, int64, ...string) ([]byte, error) {
	return g.output, g.err
}

type recordingGit struct {
	inner GitRunner
	calls [][]string
}

func (g *recordingGit) Run(ctx context.Context, limit int64, args ...string) ([]byte, error) {
	g.calls = append(g.calls, append([]string(nil), args...))
	return g.inner.Run(ctx, limit, args...)
}

type gitFixture struct {
	url  string
	work string
}

func newGitFixture(t *testing.T) *gitFixture {
	t.Helper()
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("git executable is required for catalogue acquisition tests")
	}
	root := t.TempDir()
	bare := filepath.Join(root, "catalogue.git")
	fixture := &gitFixture{
		url:  "",
		work: filepath.Join(t.TempDir(), "work"),
	}
	runGit(t, "", "init", "--bare", "--quiet", bare)
	runGit(t, "", "init", "--quiet", "-b", "main", fixture.work)
	runGit(t, fixture.work, "config", "user.name", "Vapor Test")
	runGit(t, fixture.work, "config", "user.email", "vapor@example.invalid")
	runGit(t, fixture.work, "remote", "add", "origin", bare)

	handler := &cgi.Handler{
		Path:   gitPath,
		Args:   []string{"http-backend"},
		Stderr: io.Discard,
		Logger: log.New(io.Discard, "", 0),
		Env: []string{
			"GIT_PROJECT_ROOT=" + root,
			"GIT_HTTP_EXPORT_ALL=1",
		},
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	fixture.url = server.URL + "/catalogue.git"
	return fixture
}

func (f *gitFixture) commit(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(f.work, "chisel.yaml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, f.work, "add", "chisel.yaml")
	runGit(t, f.work, "commit", "--quiet", "-m", "update catalogue")
	return f.revParse(t, "HEAD")
}

func (f *gitFixture) tagAnnotated(t *testing.T, name, commit string) {
	t.Helper()
	runGit(t, f.work, "tag", "-a", name, "-m", "catalogue release", commit)
}

func (f *gitFixture) push(t *testing.T) {
	t.Helper()
	runGit(t, f.work, "push", "--quiet", "--tags", "origin", "main")
}

func (f *gitFixture) revParse(t *testing.T, ref string) string {
	t.Helper()
	output := runGit(t, f.work, "rev-parse", ref)
	return strings.TrimSpace(output)
}

func newTestCache(t *testing.T) *cache.Cache {
	t.Helper()
	store, err := cache.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	if dir != "" {
		args = append([]string{"-C", dir}, args...)
	}
	cmd := exec.CommandContext(context.Background(), "git", args...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, output)
	}
	return string(output)
}

// A fetch that outgrows the temporary repository bound must be aborted instead
// of running to completion: the tree bound only checks what the archive contains
// after the bytes are already on disk.
func TestFetchRemoteCommitAbortsOnStorageBound(t *testing.T) {
	commit := strings.Repeat("a", 40)
	var fetchCtxErr error
	runner := funcGit(func(ctx context.Context, _ int64, args ...string) ([]byte, error) {
		command := strings.Join(args, " ")
		switch {
		case strings.Contains(command, " fetch "):
			// Stand in for a remote that keeps sending: write past the bound and
			// wait for the watcher to cancel the context.
			pack := filepath.Join(args[1], "objects", "pack")
			if err := os.MkdirAll(pack, 0o755); err != nil {
				return nil, err
			}
			if err := os.WriteFile(filepath.Join(pack, "big.pack"), make([]byte, 4096), 0o644); err != nil {
				return nil, err
			}
			<-ctx.Done()
			fetchCtxErr = ctx.Err()
			return nil, ctx.Err()
		case strings.Contains(command, " rev-parse "):
			return []byte(commit + "\n"), nil
		}
		return nil, nil
	})
	limits := remoteLimits{timeout: 10 * time.Second, storage: 1 << 10, poll: time.Millisecond}
	_, err := fetchRemoteArchiveWithLimits(context.Background(), runner, "https://example.com/catalogue", commit, limits)
	if err == nil || err.Error() != "catalogue fetch exceeded the temporary storage limit" {
		t.Fatalf("error = %v, want the storage bound", err)
	}
	if !errors.Is(fetchCtxErr, context.Canceled) {
		t.Fatalf("fetch context = %v, want a cancellation from the storage watch", fetchCtxErr)
	}
}

// A fetch that finishes above the bound without the watcher ever sampling must
// still be rejected: the storage bound is enforced by a final measurement, not
// only by the polling watch.
func TestFetchRemoteCommitRejectsRepositoryAboveTheBoundAfterCompletion(t *testing.T) {
	commit := strings.Repeat("a", 40)
	runner := funcGit(func(_ context.Context, _ int64, args ...string) ([]byte, error) {
		command := strings.Join(args, " ")
		switch {
		case strings.Contains(command, " fetch "):
			// The fetch completes immediately, long before the first poll.
			pack := filepath.Join(args[1], "objects", "pack")
			if err := os.MkdirAll(pack, 0o755); err != nil {
				return nil, err
			}
			return nil, os.WriteFile(filepath.Join(pack, "big.pack"), make([]byte, 4096), 0o644)
		case strings.Contains(command, " rev-parse "):
			return []byte(commit + "\n"), nil
		}
		return nil, nil
	})
	limits := remoteLimits{timeout: 10 * time.Second, storage: 1 << 10, poll: time.Hour}
	_, err := fetchRemoteArchiveWithLimits(context.Background(), runner, "https://example.com/catalogue", commit, limits)
	if err == nil || err.Error() != "catalogue fetch exceeded the temporary storage limit" {
		t.Fatalf("error = %v, want the storage bound", err)
	}
}

func TestFetchRemoteCommitAcceptsRepositoryAtTheBound(t *testing.T) {
	commit := strings.Repeat("a", 40)
	runner := funcGit(func(_ context.Context, _ int64, args ...string) ([]byte, error) {
		command := strings.Join(args, " ")
		switch {
		case strings.Contains(command, " fetch "):
			pack := filepath.Join(args[1], "objects", "pack")
			if err := os.MkdirAll(pack, 0o755); err != nil {
				return nil, err
			}
			return nil, os.WriteFile(filepath.Join(pack, "small.pack"), make([]byte, 1<<10), 0o644)
		case strings.Contains(command, " ls-tree "):
			return nil, nil
		case strings.Contains(command, " rev-parse "):
			return []byte(commit + "\n"), nil
		}
		return nil, nil
	})
	limits := remoteLimits{timeout: 10 * time.Second, storage: 1 << 10, poll: time.Millisecond}
	if _, err := fetchRemoteArchiveWithLimits(context.Background(), runner, "https://example.com/catalogue", commit,
		limits); err != nil {
		t.Fatalf("repository at the bound rejected: %v", err)
	}
}

func TestResolveRemoteDeadlineIsReportedAsATimeout(t *testing.T) {
	branch := "main"
	blocking := funcGit(func(ctx context.Context, _ int64, _ ...string) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	limits := remoteLimits{timeout: 20 * time.Millisecond, storage: MaxRemoteRepositorySize, poll: time.Millisecond}
	_, err := resolveRemoteWithLimits(context.Background(), blocking,
		RemoteSource{URL: "https://example.com/catalogue", Branch: &branch}, newTestCache(t), limits)
	if err == nil || err.Error() != "catalogue acquisition timed out" {
		t.Fatalf("error = %v, want the acquisition timeout", err)
	}
}

func TestRepositorySizeIgnoresVanishedEntries(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pack"), make([]byte, 12), 0o644); err != nil {
		t.Fatal(err)
	}
	size, err := repositorySize(context.Background(), dir)
	if err != nil {
		t.Fatalf("repositorySize: %v", err)
	}
	if size != 12 {
		t.Fatalf("size = %d, want 12", size)
	}
}

// The size walk must stop at the deadline: a canceled acquisition cannot be
// held by measuring the repository it was fetching into.
func TestRepositorySizeStopsOnCanceledContext(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pack"), make([]byte, 12), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := repositorySize(ctx, dir); !errors.Is(err, context.Canceled) {
		t.Fatalf("repositorySize error = %v, want context.Canceled", err)
	}
}

// A final measurement that cannot run must fail closed: a missing repository
// root is an error, not a size of zero that reads as "under the limit".
func TestRepositorySizeFailsClosedOnUnreadableRoot(t *testing.T) {
	dir := t.TempDir()
	if _, err := repositorySize(context.Background(), filepath.Join(dir, "missing")); err == nil {
		t.Fatal("repositorySize of a missing repository = nil error, want a measurement failure")
	}
}

// A fetch whose finished repository cannot be measured must be rejected: the
// storage bound fails closed on a final measurement error instead of treating
// the failed scan as "under the limit".
func TestFetchRemoteCommitFailsClosedOnMeasurementError(t *testing.T) {
	commit := strings.Repeat("a", 40)
	runner := funcGit(func(_ context.Context, _ int64, args ...string) ([]byte, error) {
		command := strings.Join(args, " ")
		switch {
		case strings.Contains(command, " fetch "):
			// Remove the repository so the final measurement cannot run.
			return nil, os.RemoveAll(args[1])
		case strings.Contains(command, " rev-parse "):
			return []byte(commit + "\n"), nil
		}
		return nil, nil
	})
	limits := remoteLimits{timeout: 10 * time.Second, storage: MaxRemoteRepositorySize, poll: time.Hour}
	_, err := fetchRemoteArchiveWithLimits(context.Background(), runner, "https://example.com/catalogue", commit, limits)
	if err == nil || err.Error() != "catalogue temporary storage could not be measured" {
		t.Fatalf("error = %v, want the fail-closed measurement error", err)
	}
}

// The final measurement must fail closed on an error below the root too: an
// unreadable subdirectory must not read as a smaller, "under the limit" size.
// The mid-fetch sample stays best-effort and still tolerates the same tree.
func TestRepositorySizeStrictFailsClosedOnUnreadableDescendant(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions, so the walk error cannot be produced")
	}
	dir := t.TempDir()
	sub := filepath.Join(dir, "objects", "pack")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "big.pack"), make([]byte, 4096), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sub, 0o755) })
	if _, err := repositorySizeStrict(context.Background(), dir); err == nil {
		t.Fatal("repositorySizeStrict with an unreadable descendant = nil error, want a measurement failure")
	}
	if _, err := repositorySize(context.Background(), dir); err != nil {
		t.Fatalf("repositorySize with an unreadable descendant: %v", err)
	}
}

// A fetch whose finished repository cannot be fully measured must be rejected:
// a pack hidden in an unreadable subdirectory is an incomplete final
// measurement, not a repository under the storage limit.
func TestFetchRemoteCommitFailsClosedOnIncompleteFinalMeasurement(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions, so the walk error cannot be produced")
	}
	commit := strings.Repeat("a", 40)
	packDir := ""
	runner := funcGit(func(_ context.Context, _ int64, args ...string) ([]byte, error) {
		command := strings.Join(args, " ")
		switch {
		case strings.Contains(command, " fetch "):
			packDir = filepath.Join(args[1], "objects", "pack")
			if err := os.MkdirAll(packDir, 0o755); err != nil {
				return nil, err
			}
			if err := os.WriteFile(filepath.Join(packDir, "big.pack"), make([]byte, 4096), 0o644); err != nil {
				return nil, err
			}
			return nil, os.Chmod(packDir, 0o000)
		case strings.Contains(command, " rev-parse "):
			return []byte(commit + "\n"), nil
		}
		return nil, nil
	})
	t.Cleanup(func() {
		if packDir != "" {
			_ = os.Chmod(packDir, 0o755)
		}
	})
	limits := remoteLimits{timeout: 10 * time.Second, storage: MaxRemoteRepositorySize, poll: time.Hour}
	_, err := fetchRemoteArchiveWithLimits(context.Background(), runner, "https://example.com/catalogue", commit, limits)
	if err == nil || err.Error() != "catalogue temporary storage could not be measured" {
		t.Fatalf("error = %v, want the fail-closed measurement error", err)
	}
}

func smallGzipArchive(t *testing.T) []byte {
	t.Helper()
	var tarBuf bytes.Buffer
	writer := tar.NewWriter(&tarBuf)
	body := []byte("format: v3\n")
	header := &tar.Header{Name: "chisel.yaml", Mode: 0o644, Size: int64(len(body))}
	if err := writer.WriteHeader(header); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	gzipWriter := gzip.NewWriter(&gz)
	if _, err := gzipWriter.Write(tarBuf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	return gz.Bytes()
}

// blockingStore stands in for a cache write still streaming when the
// acquisition deadline hits: it keeps reading until the context-bound reader
// reports the cancellation.
type blockingStore struct {
	sawCancellation bool
}

func (s *blockingStore) StoreContext(_ context.Context, reader io.Reader, _ string, _ int64) error {
	buffer := make([]byte, 512)
	for {
		_, err := reader.Read(buffer)
		switch {
		case err == nil:
			continue
		case errors.Is(err, io.EOF):
			time.Sleep(time.Millisecond)
		case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
			s.sawCancellation = true
			return err
		default:
			return err
		}
	}
}

// The acquisition deadline must also bound snapshot creation and cache writes:
// a lock that missed its deadline must not keep publishing blobs past it.
func TestResolveRemoteDeadlineStopsCacheWrite(t *testing.T) {
	commit := strings.Repeat("a", 40)
	archive := smallGzipArchive(t)
	runner := funcGit(func(_ context.Context, _ int64, args ...string) ([]byte, error) {
		command := strings.Join(args, " ")
		switch {
		case strings.Contains(command, " rev-parse "):
			return []byte(commit + "\n"), nil
		case strings.Contains(command, " archive "):
			return archive, nil
		}
		return nil, nil
	})
	store := &blockingStore{}
	limits := remoteLimits{timeout: 50 * time.Millisecond, storage: MaxRemoteRepositorySize, poll: time.Hour}
	_, err := resolveRemoteWithLimits(context.Background(), runner,
		RemoteSource{URL: "https://example.com/catalogue", Commit: &commit}, store, limits)
	if err == nil || err.Error() != "catalogue acquisition timed out" {
		t.Fatalf("error = %v, want the acquisition timeout", err)
	}
	if !store.sawCancellation {
		t.Fatal("cache write did not observe the acquisition deadline")
	}
}

// Canceling the context kills git, but a helper git spawned can keep the
// inherited standard output pipe open. WaitDelay must bound that wait, or Run
// blocks on the helper long past the deadline.
func TestCommandGitRunReturnsWhenHelperHoldsPipe(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git executable is required for catalogue acquisition tests")
	}
	original := gitWaitDelay
	gitWaitDelay = 100 * time.Millisecond
	t.Cleanup(func() { gitWaitDelay = original })
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	// The "hang" alias runs `sleep 30` through a shell, so the sleeping helper
	// outlives the killed git process while holding the standard output pipe.
	_, err := (CommandGit{}).Run(ctx, maxGitResponseSize, "-c", "alias.hang=!sleep 30", "hang")
	if err == nil {
		t.Fatal("expected an error from the canceled git command")
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("Run waited %v on a helper holding the pipe; WaitDelay did not bound it", elapsed)
	}
}
