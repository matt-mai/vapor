package catalogue

import (
	"os"
	"testing"
)

// TestMain turns the test binary into the Git wrapper when the parent
// re-executes it, so CommandGit crosses the real process boundary in tests
// instead of running Git in-process.
func TestMain(m *testing.M) {
	if GitWrapperRequested() {
		os.Exit(RunGitWrapper(os.Args[1:]))
	}
	os.Exit(m.Run())
}

// The wrapper must refuse to run Git when the bound it was given is not a
// positive number: a wrapper failure must not degrade into an unlimited Git.
func TestRunGitWrapperRefusesInvalidLimit(t *testing.T) {
	t.Setenv(gitWrapperMark, "1")
	t.Setenv(gitWrapperLimit, "not-a-number")
	if code := RunGitWrapper([]string{"--version"}); code != gitWrapperFailExit {
		t.Fatalf("exit = %d, want %d", code, gitWrapperFailExit)
	}
}
