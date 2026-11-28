//go:build linux

package mutation

import (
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
func TestWorkerExitErrorClassifiesDeath(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		shell string
		want  FailureKind
	}{
		{"cpu bound", fmt.Sprintf("exit %d", workerCPUExitCode), FailureCPUTime},
		{"runtime fatal", fmt.Sprintf("exit %d", runtimeFatalExitCode), FailureMemory},
		{"signal death", "kill -KILL $$", FailureWorkerDeath},
		{"unexpected exit", "exit 7", FailureWorkerDeath},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			runErr := exec.CommandContext(context.Background(), "/bin/sh", "-c", testCase.shell).Run()
			err := workerExitError(runErr)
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
