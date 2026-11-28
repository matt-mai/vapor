//go:build linux

package mutation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestWorkerExitErrorClassifiesDeath covers the parent's mapping from a worker exit
// to a failure kind. Executing a real process is the only way to obtain an
// *exec.ExitError, and the exit status the kernel leaves behind is exactly what the
// mapping reads: a signal death must not be reported as a bound nobody can attribute.
//
// Every Go runtime fatal error exits with the same status, so the fatal cases run
// as re-executed children that really die the way they claim: only an allocation
// the data limit refused may be reported as the memory bound. A deadlock or panic
// leaves the same exit status but a different stderr, and must be reported as a
// death, not as memory exhaustion.
func TestWorkerExitErrorClassifiesDeath(t *testing.T) {
	if mode := os.Getenv("VAPOR_TEST_CHILD_FATAL"); mode != "" {
		runChildFatal(mode)
		os.Exit(0)
	}
	t.Parallel()
	cases := []struct {
		name  string
		shell string // run through /bin/sh when set
		fatal string // re-executed child mode instead of a shell command
		want  FailureKind
	}{
		{"cpu bound", fmt.Sprintf("exit %d", workerCPUExitCode), "", FailureCPUTime},
		{"memory fatal", "", "oom", FailureMemory},
		// The runtime words a refused allocation two ways; both are the memory bound.
		{"memory fatal arena", "echo 'fatal error: runtime: cannot allocate memory' >&2; exit 2", "", FailureMemory},
		// A thread whose stack the data limit refused is named by cgo as out of
		// memory in thread_start; that wording is the memory bound.
		{"memory fatal thread start", "echo 'runtime/cgo: out of memory in thread_start' >&2; exit 2", "", FailureMemory},
		// A generic thread-creation failure names no refused allocation: cgo can
		// fail to start a thread for reasons other than the data limit, so it is
		// a worker death, not the memory bound.
		{"thread creation failure", "echo 'runtime/cgo: pthread_create failed: Resource temporarily unavailable' >&2; exit 2", "", FailureWorkerDeath},
		// A fatal signal line says the process faulted, not why; without evidence
		// the data limit was hit it is a worker death, not the memory bound.
		{"fatal signal", "echo 'SIGSEGV: segmentation violation' >&2; exit 2", "", FailureWorkerDeath},
		// A deadlock fatal exits 2 with a "fatal error:" line that names no
		// refused allocation, so it must not be reported as the memory bound.
		{"deadlock fatal", "echo 'fatal error: all goroutines are asleep - deadlock!' >&2; exit 2", "", FailureWorkerDeath},
		// A panic's own text may quote anything, including memory wording; only a
		// "fatal error:" or "runtime/cgo:" line may claim the memory bound.
		{"panic quoting memory", "echo 'panic: out of memory (script content)' >&2; exit 2", "", FailureWorkerDeath},
		{"panic fatal", "", "panic", FailureWorkerDeath},
		{"signal death", "kill -KILL $$", "", FailureWorkerDeath},
		{"unexpected exit", "exit 7", "", FailureWorkerDeath},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			if testCase.fatal == "oom" && raceDetectorOn {
				// ThreadSanitizer's shadow memory needs more data segment than the
				// child's limit allows, so the child cannot boot under -race. The
				// shell-pinned memory wordings above still cover the classification.
				t.Skip("race detector needs more data segment than the OOM child's limit")
			}
			var errBuf bytes.Buffer
			var cmd *exec.Cmd
			if testCase.fatal != "" {
				cmd = exec.CommandContext(context.Background(), os.Args[0], "-test.run", "^TestWorkerExitErrorClassifiesDeath$")
				cmd.Env = append(os.Environ(), "VAPOR_TEST_CHILD_FATAL="+testCase.fatal, "GOMAXPROCS=2")
			} else {
				cmd = exec.CommandContext(context.Background(), "/bin/sh", "-c", testCase.shell)
			}
			cmd.Stderr = &errBuf
			runErr := cmd.Run()
			if testCase.fatal != "" {
				var exitErr *exec.ExitError
				if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != runtimeFatalExitCode {
					t.Fatalf("child fatal %q: exit = %v, want exit status %d (a real runtime fatal)", testCase.fatal, runErr, runtimeFatalExitCode)
				}
			}
			err := workerExitError(runErr, errBuf.Bytes())
			var scriptErr *ScriptError
			if !errors.As(err, &scriptErr) {
				t.Fatalf("error is not a sandbox failure: %v", err)
			}
			if scriptErr.Kind != testCase.want {
				t.Fatalf("failure kind = %s, want %s (%v)", scriptErr.Kind, testCase.want, err)
			}
		})
	}
}

// runChildFatal dies the way a worker dies for one runtime fatal case, leaving the
// exit status and stderr a real worker would leave behind.
func runChildFatal(mode string) {
	switch mode {
	case "oom":
		// The data limit refuses the allocation, so the loop never reaches any
		// declared total: the kernel ends the child at the limit, which is the
		// exit under test.
		limit := uint64(64 << 20)
		if err := syscall.Setrlimit(syscall.RLIMIT_DATA, &syscall.Rlimit{Cur: limit, Max: limit}); err != nil {
			os.Exit(1)
		}
		var keep [][]byte
		for {
			keep = append(keep, make([]byte, 1<<20))
			if len(keep) > 4096 {
				// Unreachable: the data limit refuses the allocation long before
				// 4 GiB is held.
				os.Exit(1)
			}
		}
	case "panic":
		panic("unhandled panic")
	}
}

// TestApplyWorkerLimitsHonorsInheritedHardLimit covers the regression where the
// one-second hard-limit headroom made the CPU setup fail under an inherited hard
// limit equal to the requested bound: an unprivileged process cannot raise a hard
// limit, so the headroom must be capped at what the parent already imposed, and
// only a hard limit below the requested bound is a setup failure. The check runs
// in a re-executed child because lowering a hard limit is irreversible for the
// calling process and would leak into the other tests.
func TestApplyWorkerLimitsHonorsInheritedHardLimit(t *testing.T) {
	const cpu = 5
	if inherited := os.Getenv("VAPOR_TEST_INHERITED_CPU_HARD"); inherited != "" {
		hard := uint64(cpu)
		if inherited == "below" {
			hard--
		}
		if err := syscall.Setrlimit(syscall.RLIMIT_CPU, &syscall.Rlimit{Cur: hard, Max: hard}); err != nil {
			os.Exit(2)
		}
		limits := DefaultSandboxLimits()
		limits.MaxCPUTime = cpu * time.Second
		if err := applyWorkerLimits(&limits); err != nil {
			os.Exit(3)
		}
		// The inherited hard limit must not have been raised.
		var got syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_CPU, &got); err != nil || got.Cur != cpu || got.Max != hard {
			os.Exit(4)
		}
		os.Exit(0)
	}
	t.Parallel()
	for _, inherited := range []string{"equal", "below"} {
		t.Run(inherited, func(t *testing.T) {
			t.Parallel()
			cmd := exec.CommandContext(context.Background(), os.Args[0], "-test.run", "^TestApplyWorkerLimitsHonorsInheritedHardLimit$")
			cmd.Env = append(os.Environ(), "VAPOR_TEST_INHERITED_CPU_HARD="+inherited)
			runErr := cmd.Run()
			if inherited == "equal" {
				if runErr != nil {
					t.Fatalf("CPU setup failed under an inherited hard limit equal to the bound: %v", runErr)
				}
				return
			}
			var exitErr *exec.ExitError
			if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 3 {
				t.Fatalf("inherited hard limit below the bound: exit = %v, want exit code 3", runErr)
			}
		})
	}
}

// TestWorkerEnvPinsGOMAXPROCS guards the trigger behind flaky "worker exceeded
// the memory bound" failures on large hosts. The worker environment is rebuilt
// from scratch, so without an explicit GOMAXPROCS the worker's scheduler size —
// and with it the number of OS threads whose stacks count against RLIMIT_DATA on
// Linux 4.7+ — defaults to the host's core count. The pin keeps the worker's
// baseline data-segment use fixed, so the memory bound measures what the script
// allocates rather than how many cores the build host has.
func TestWorkerEnvPinsGOMAXPROCS(t *testing.T) {
	t.Parallel()
	const prefix = "GOMAXPROCS="
	pinned := ""
	for _, entry := range workerEnv("/tmp/vapor-sandbox-root", DefaultSandboxLimits()) {
		if after, ok := strings.CutPrefix(entry, prefix); ok {
			pinned = after
		}
	}
	value, err := strconv.Atoi(pinned)
	if err != nil {
		t.Fatalf("worker environment does not pin GOMAXPROCS: %q", pinned)
	}
	if value < 1 || value > 4 {
		t.Fatalf("worker GOMAXPROCS = %d, want a small fixed value independent of the host", value)
	}
}
