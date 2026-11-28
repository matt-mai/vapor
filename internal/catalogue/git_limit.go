package catalogue

import "os"

const (
	// gitWrapperMark re-executes this binary as the Git wrapper when set. The
	// mark is checked before any argument parsing, exactly like the mutation
	// sandbox worker mark.
	gitWrapperMark = "VAPOR_GIT_WRAPPER"
	// gitWrapperLimit carries the file-size bound in bytes to the wrapper,
	// because the wrapper has to apply it before it execs Git.
	gitWrapperLimit = "VAPOR_GIT_FSIZE_LIMIT"
	// gitWrapperFailExit is how the wrapper exits when it cannot apply the
	// bound: Git must not run unlimited because the wrapper failed.
	gitWrapperFailExit = 125
)

// GitWrapperRequested reports whether this process was re-executed to run the
// host Git under the acquisition file-size bound.
func GitWrapperRequested() bool {
	return os.Getenv(gitWrapperMark) == "1"
}

// RunGitWrapper runs the re-executed process: it applies the file-size bound
// and replaces itself with the host Git, passing args through unchanged.
func RunGitWrapper(args []string) int {
	return runGitWrapper(args)
}
