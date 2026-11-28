package mutation

import (
	"bytes"
	"context"
)

// RunScript runs one script in a sandboxed worker process with its files held in
// memory. The worker has no host filesystem and no network, an address-space and
// CPU limit, and is killed when ctx ends or the wall-clock bound expires.
//
// A failure of any kind returns an error and no result: the caller must treat the
// script as having changed nothing.
func RunScript(ctx context.Context, request *ScriptRequest, limits SandboxLimits) (*ScriptResult, error) {
	indexed := *request
	indexed.FileIndex = indexFiles(request.Files)
	return runScript(ctx, &indexed, &limits, func(name string) (*bytes.Reader, error) {
		return bytes.NewReader(request.Files[name]), nil
	})
}

// AdversarialCase is one published attack on the mutation sandbox and the
// failure it must produce. The contract is the expected kind, not the exact
// message, so wording can improve without weakening the guarantee.
type AdversarialCase struct {
	Name        string
	Description string
	Expect      FailureKind
}

// AdversarialCases returns the frozen adversarial suite. Every case must fail
// with its expected kind and leave the committed tree unchanged.
func AdversarialCases() []AdversarialCase {
	return []AdversarialCase{
		{"oversized script", "a script larger than the script bound is rejected before parsing", FailureScriptSize},
		{"repeated read", "reading the same large file in a loop exceeds the read bound", FailureRead},
		{"oversized write", "one content write larger than the write bound fails", FailureWrite},
		{"write loop", "many small writes exceed the cumulative script write bound", FailureWrite},
		{"cumulative growth", "scripts that each stay in budget exceed the build-wide growth bound", FailureVFSGrowth},
		{"oversized message", "an oversized script and file index are refused before encoding", FailureMessage},
		{"string repetition", "a single huge string allocation is refused by the worker memory bound", FailureMemory},
		{"deep recursion", "recursive helper calls exhaust the stack inside the memory bound", FailureMemory},
		{"blocking sleep", "a script that blocks exceeds the wall-clock bound", FailureWallTime},
		{"busy loop", "a script that spins exceeds the CPU bound", FailureCPUTime},
		{"step exhaustion", "a script exceeding the step budget fails on steps, not on time", FailureSteps},
		{"host access", "reading or writing a host path is denied by the content API", FailureCapability},
		{"network access", "opening a network connection is unavailable to the worker", FailureCapability},
		{"cancellation", "canceling a running script stops it and discards its staged changes", FailureCancelled},
		{"worker death", "an abruptly killed worker fails the build without committing", FailureWorkerDeath},
	}
}
