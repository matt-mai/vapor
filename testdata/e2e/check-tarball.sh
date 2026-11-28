#!/bin/bash
# Import a published tarball into an isolated store and run one command in it.
# Usage: check-tarball.sh ARCHIVE ENTRYPOINT EXPECTED [ARGS...]
set -euo pipefail

# A wedged engine has to fail this check instead of hanging the run that called it.
# A wedged call can ignore timeout's TERM, so -k makes the bound absolute.
command -v timeout >/dev/null 2>&1 || {
    echo 'missing timeout: every engine call is bounded with it' >&2
    exit 1
}
limit=(timeout -k "${E2E_KILL_GRACE:-10}" "${E2E_IMAGE_TIMEOUT:-600}")

archive=$1
entrypoint=$2
expected=$3
shift 3
store=$(mktemp -d)
podman=(podman --root "$store/graph" --runroot "$store/run" --tmpdir "$store/tmp" --storage-driver vfs)
image=
cleanup() {
    local status=$?
    # E2E_KEEP_CONTAINERS leaves the container and its store in place for inspection.
    if [ "${E2E_KEEP_CONTAINERS:-0}" = 1 ]; then
        exit "$status"
    fi
    local failed=0
    if [ -s "$store/container" ]; then
        # A removal that fails is reported and the store kept, so the container id
        # file is not lost with it.
        if ! "${limit[@]}" "${podman[@]}" rm --force --ignore --cidfile "$store/container" >/dev/null; then
            echo "check-tarball: could not remove container $(cat "$store/container"); keeping $store/container" >&2
            failed=1
        fi
    fi
    if [[ $image =~ ^(sha256:)?[a-f0-9]{64}$ ]]; then
        "${limit[@]}" "${podman[@]}" image rm "$image" >/dev/null || true
    fi
    if [ "$failed" = 0 ]; then
        rm -rf "$store"
    else
        # A container left behind fails the check instead of passing silently.
        status=1
    fi
    exit "$status"
}
trap cleanup EXIT

"${limit[@]}" "${podman[@]}" load --input "$archive"
image=$("${limit[@]}" "${podman[@]}" image list --no-trunc --quiet)
if ! [[ $image =~ ^(sha256:)?[a-f0-9]{64}$ ]]; then
    echo 'expected exactly one image in the isolated archive store' >&2
    exit 1
fi
# No --rm: the container has to stay in the store so cleanup can remove it through
# its id file, and E2E_KEEP_CONTAINERS can leave it for inspection.
# The output goes to a file, not to a command substitution: an engine that outlives
# the bound still holds the write end of a captured pipe, which would make this call
# wait for the engine instead of for the bound.
run_log=$store/run.log
"${limit[@]}" "${podman[@]}" run --cidfile "$store/container" --pull=never --network=none \
    --timeout 30 --platform linux/amd64 --entrypoint "$entrypoint" "$image" "$@" >"$run_log" 2>&1 || {
    status=$?
    cat "$run_log" >&2
    if ((status == 124 || status == 137)); then
        # 124 is the bound expiring; 137 is the kill grace ending an engine that
        # outlived TERM. Either way the engine never answered.
        echo "check-tarball: the engine did not answer within the ${E2E_IMAGE_TIMEOUT:-600}s bound" >&2
    fi
    exit 1
}
if ! grep -Fq "$expected" "$run_log"; then
    echo "the imported image printed '$(cat "$run_log")', which does not contain '$expected'" >&2
    exit 1
fi
