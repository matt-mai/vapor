//go:build linux

package mutation

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"testing"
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
