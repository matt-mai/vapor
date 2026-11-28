#!/bin/bash
# Check the release gate without GitHub, the network, or a release.
#
# The gate is the only thing between a tag and a write-enabled publish, so it is
# fed the answers GitHub would give: a green run publishes, and every way a run
# can be missing, unfinished or red refuses.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
workflow="$here/../../.github/workflows/release.yml"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The gate must be a read-only job that the write-enabled publish waits for,
# and the step under test is taken from the workflow itself so the test cannot
# drift from what CI runs.
python3 - "$workflow" "$tmp/gate.sh" <<'PY'
import sys, yaml
workflow, out = sys.argv[1], sys.argv[2]
doc = yaml.safe_load(open(workflow))
jobs = doc["jobs"]
if doc.get("permissions") != {"contents": "read"}:
    sys.exit("the workflow default must be read-only")
gate_job = jobs.get("gate")
if gate_job is None:
    sys.exit("the gate must be its own job, not a step of the write-enabled job")
if gate_job.get("permissions") != {"contents": "read", "actions": "read"}:
    sys.exit("the gate job must be read-only")
publish = jobs.get("publish")
if publish is None or publish.get("needs") != "gate":
    sys.exit("publish must wait for the gate job")
if publish.get("permissions") != {"contents": "write"}:
    sys.exit("publish must be the only job with write access")
if any("run" in s for s in publish.get("steps", [])):
    sys.exit("the gate must not run inside the write-enabled job")
steps = gate_job["steps"]
gate = next(i for i, s in enumerate(steps) if "run" in s)
open(out, "w").write(steps[gate]["run"])
PY

export PATH="$tmp/bin:$PATH"
mkdir -p "$tmp/bin"

# Ancestry answers $ON_MAIN; nothing else is read from the repository.
cat > "$tmp/bin/git" <<'SH'
#!/bin/bash
case "$*" in
    *merge-base*) [ "${ON_MAIN:-1}" = 1 ] ;;
    *) exit 0 ;;
esac
SH

# GitHub answers the newest run for the commit ($RUN_ID), its state ($RUN_STATE)
# and its jobs ($RUN_JOBS, one "name conclusion" line per job).
cat > "$tmp/bin/gh" <<'SH'
#!/bin/bash
args="$*"
case "$args" in
    *'/runs?head_sha='*) printf '%s' "${RUN_ID:-}" ;;
    *'/jobs'*) printf '%s\n' "${RUN_JOBS:-}" ;;
    *'/actions/runs/'*) printf '%s' "${RUN_STATE:-completed/success}" ;;
    *) exit 1 ;;
esac
SH
chmod +x "$tmp/bin/git" "$tmp/bin/gh"

export GITHUB_SHA=0123456789abcdef GITHUB_REF_NAME=v1.2.3 GITHUB_REPOSITORY=o/r
export RUN_ID=11 RUN_STATE=completed/success
export RUN_JOBS=$'lint success\ntest success\ne2e-debian success'

run_gate() {
    ON_MAIN=${ON_MAIN:-1} bash "$tmp/gate.sh"
}

if ! run_gate; then
    echo 'a green run was refused' >&2
    exit 1
fi

# Each case names the answer that must refuse the release.
refuses() {
    local why=$1
    shift
    if env "$@" bash "$tmp/gate.sh" 2> "$tmp/error"; then
        echo "$why unexpectedly passed the gate" >&2
        exit 1
    fi
}

refuses 'a commit outside main' ON_MAIN=0
refuses 'a commit with no ci run' RUN_ID=
refuses 'a run still in progress' RUN_STATE=in_progress/
refuses 'a failed run' RUN_STATE=completed/failure
refuses 'a run with a failed job' RUN_JOBS=$'lint success\ntest success\ne2e-debian failure'
refuses 'a skipped gating job' RUN_JOBS=$'lint success\ntest skipped\ne2e-debian success'
refuses 'a run missing a gating job' RUN_JOBS=$'lint success\ntest success'
refuses 'a similarly named job' RUN_JOBS=$'lint success\ntest success\ne2e-debian-lite success'
refuses 'a job whose name only ends in a gating name' \
    RUN_JOBS=$'fast-lint success\ntest success\ne2e-debian success'

# A refusal says why, so a failed release is readable without the log.
grep -q 'release refused' "$tmp/error" || {
    echo 'the refusal did not say why' >&2
    exit 1
}

echo "release gate ok"
