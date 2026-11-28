//go:build !unix

package catalogue

import (
	"context"
	"os/exec"
)

// gitWrapperEnvs is empty off Unix: there is no rlimit mechanism to carry a
// file-size bound to the child, so Git runs with the sampling watch and the
// final strict measurement as its storage bound.
func gitWrapperEnvs(int64) []string {
	return nil
}

// commandGit runs the host Git directly off Unix.
func commandGit(ctx context.Context, args ...string) (*exec.Cmd, error) {
	return exec.CommandContext(ctx, "git", args...), nil //nolint:gosec // No shell; arguments are validated before use.
}

// runGitWrapper is unreachable off Unix: the parent never sets the wrapper
// mark there.
func runGitWrapper([]string) int {
	return gitWrapperFailExit
}

// isFileSizeSignal is always false off Unix: no SIGXFSZ exists there.
func isFileSizeSignal(error) bool {
	return false
}
