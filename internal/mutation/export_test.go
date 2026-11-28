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
	// Ambiguous lists the kinds that may stand in for Expect when the platform
	// cannot name the bound that ended the worker. Only heap exhaustion needs it:
	// the data limit is enforced by the kernel, but a Go runtime at that limit
	// does not always reach the allocation it refuses, and a death it cannot
	// attribute is reported as a worker death.
	Ambiguous []FailureKind
}

// AdversarialCases returns the frozen adversarial suite. Every case must fail
// with its expected kind and leave the committed tree unchanged.
func AdversarialCases() []AdversarialCase {
	return []AdversarialCase{
		{"oversized script", "a script larger than the script bound is rejected before parsing", FailureScriptSize, nil},
		{"repeated read", "reading the same large file in a loop exceeds the read bound", FailureRead, nil},
		{"oversized write", "one content write larger than the write bound fails", FailureWrite, nil},
		{"write loop", "many small writes exceed the cumulative script write bound", FailureWrite, nil},
		{"cumulative growth", "scripts that each stay in budget exceed the build-wide growth bound", FailureVFSGrowth, nil},
		{"oversized message", "an oversized script and file index are refused before encoding", FailureMessage, nil},
		{"string repetition", "a single huge string allocation is refused by the worker memory bound",
			FailureMemory, []FailureKind{FailureWorkerDeath}},
		{"deep recursion", "nested helper calls each hold a large value, so the frames together empty the heap",
			FailureMemory, []FailureKind{FailureWorkerDeath}},
		{"blocking sleep", "a script that blocks exceeds the wall-clock bound", FailureWallTime, nil},
		{"busy loop", "a script that spins exceeds the CPU bound", FailureCPUTime, nil},
		{"step exhaustion", "a script exceeding the step budget fails on steps, not on time", FailureSteps, nil},
		{"host access", "reading or writing a host path is denied by the content API", FailureCapability, nil},
		{"network access", "opening a network connection is unavailable to the worker", FailureCapability, nil},
		{"cancellation", "canceling a running script stops it and discards its staged changes", FailureCancelled, nil},
		{"worker death", "an abruptly killed worker fails the build without committing", FailureWorkerDeath, nil},
	}
}
