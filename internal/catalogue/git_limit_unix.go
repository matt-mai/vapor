//go:build unix

package catalogue

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"
)

// gitWrapperEnvs carries the file-size bound to the re-executed wrapper
// process. The bound travels out of band because the wrapper must apply it
// before it execs Git, and Git's own arguments are passed through verbatim.
func gitWrapperEnvs(fileSizeLimit int64) []string {
	return []string{
		gitWrapperMark + "=1",
		gitWrapperLimit + "=" + strconv.FormatInt(fileSizeLimit, 10),
	}
}

// commandGit starts Git through the wrapper: this process's own binary is
// re-executed with the wrapper mark, and the wrapper applies RLIMIT_FSIZE
// before execing Git, so the kernel refuses any single file write past the
// bound while Git writes. The executable is this process's own binary, so the
// path is not attacker controlled.
func commandGit(ctx context.Context, args ...string) (*exec.Cmd, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, errors.New("git wrapper cannot locate its own binary")
	}
	return exec.CommandContext(ctx, self, args...), nil //nolint:gosec // own binary; arguments are validated before use
}

// runGitWrapper applies the file-size bound and execs the host Git with the
// arguments the parent passed through. It never returns on success.
func runGitWrapper(args []string) int {
	limit, err := strconv.ParseInt(os.Getenv(gitWrapperLimit), 10, 64)
	if err != nil || limit <= 0 {
		fmt.Fprintln(os.Stderr, "vapor git wrapper has an invalid file size limit")
		return gitWrapperFailExit
	}
	if limitErr := setFileSizeLimit(limit); limitErr != nil {
		fmt.Fprintln(os.Stderr, "vapor git wrapper could not set the file size limit")
		return gitWrapperFailExit
	}
	gitPath, err := exec.LookPath("git")
	if err != nil {
		fmt.Fprintln(os.Stderr, "vapor git wrapper could not find the git executable")
		return gitWrapperFailExit
	}
	argv := append([]string{"git"}, args...)
	// gitPath is resolved by LookPath and argv is the validated Git arguments.
	if execErr := syscall.Exec(gitPath, argv, os.Environ()); execErr != nil { //nolint:gosec // resolved, not tainted
		fmt.Fprintln(os.Stderr, "vapor git wrapper could not execute git")
		return gitWrapperFailExit
	}
	return 0
}

// setFileSizeLimit applies the per-file write cap. An unprivileged process
// cannot raise a hard limit it inherited, so the enforced cap is the smaller
// of the requested bound and the inherited hard limit; if even that cannot be
// set the wrapper fails closed instead of running Git unlimited.
func setFileSizeLimit(limit int64) error {
	var inherited syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &inherited); err != nil {
		return err
	}
	bound := min(inherited.Max, uint64(limit)) //nolint:gosec // positive, checked by the caller
	return syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: bound, Max: bound})
}

// isFileSizeSignal reports whether the command died from SIGXFSZ, the signal
// the kernel sends when a write crosses RLIMIT_FSIZE.
func isFileSizeSignal(err error) bool {
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return false
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	return ok && status.Signaled() && status.Signal() == syscall.SIGXFSZ
}
