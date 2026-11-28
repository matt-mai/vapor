//go:build unix

package catalogue

import (
	"context"
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The file-size bound must be enforced while Git writes, not measured after:
// with RLIMIT_FSIZE at the bound, the kernel refuses the write and no file in
// the repository may end up larger than the cap.
func TestCommandGitFileSizeLimitIsEnforcedWhileWriting(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git executable is required for catalogue acquisition tests")
	}
	dir := t.TempDir()
	runGit(t, "", "init", "--quiet", "--bare", dir)
	// The cap sits above the hook samples git init writes, so only the config
	// write can cross it.
	const limit = 1 << 13
	_, err := (CommandGit{FileSizeLimit: limit}).Run(context.Background(), 1<<20,
		"-C", dir, "config", "big.value", strings.Repeat("x", 1<<16))
	if !errors.Is(err, errGitFileSizeLimit) {
		t.Fatalf("error = %v, want the file-size limit sentinel", err)
	}
	walkErr := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return infoErr
		}
		if info.Mode().IsRegular() && info.Size() > limit {
			t.Errorf("file %s = %d bytes, want at most the %d-byte cap", path, info.Size(), limit)
		}
		return nil
	})
	if walkErr != nil {
		t.Fatal(walkErr)
	}
}

// A remote that ships a pack larger than the storage bound must be stopped by
// the kernel write cap while the fetch writes: the fetch fails with the
// storage bound, not with a completed over-limit repository.
func TestFetchRemoteCommitKernelCapStopsOversizedPack(t *testing.T) {
	fixture := newGitFixture(t)
	big := make([]byte, 2<<20)
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fixture.work, "big.bin"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, fixture.work, "add", "big.bin")
	runGit(t, fixture.work, "commit", "--quiet", "-m", "oversized catalogue")
	commit := fixture.revParse(t, "HEAD")
	fixture.push(t)

	const bound = 1 << 20
	runner := CommandGit{FileSizeLimit: bound}
	limits := remoteLimits{timeout: 30 * time.Second, storage: bound, poll: 50 * time.Millisecond}
	_, err := fetchRemoteArchiveWithLimits(context.Background(), runner, fixture.url, commit, limits)
	if err == nil || err.Error() != "catalogue fetch exceeded the temporary storage limit" {
		t.Fatalf("error = %v, want the storage bound", err)
	}
}
