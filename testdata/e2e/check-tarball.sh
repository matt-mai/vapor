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
    # E2E_KEEP_CONTAINERS leaves the container and its store in place for inspection.
    if [ "${E2E_KEEP_CONTAINERS:-0}" = 1 ]; then
        return 0
    fi
    if [ -s "$store/container" ]; then
        "${limit[@]}" "${podman[@]}" rm --force --ignore --cidfile "$store/container" >/dev/null || true
    fi
    if [[ $image =~ ^(sha256:)?[a-f0-9]{64}$ ]]; then
        "${limit[@]}" "${podman[@]}" image rm "$image" >/dev/null || true
    fi
    rm -rf "$store"
}
trap cleanup EXIT

"${limit[@]}" "${podman[@]}" load --input "$archive"
image=$("${limit[@]}" "${podman[@]}" image list --no-trunc --quiet)
if ! [[ $image =~ ^(sha256:)?[a-f0-9]{64}$ ]]; then
    echo 'expected exactly one image in the isolated archive store' >&2
    exit 1
fi
output=$("${limit[@]}" "${podman[@]}" run --rm --cidfile "$store/container" --pull=never --network=none \
    --timeout 30 --platform linux/amd64 --entrypoint "$entrypoint" "$image" "$@" 2>&1) || {
    echo "$output" >&2
    exit 1
}
if ! grep -Fq "$expected" <<< "$output"; then
    echo "the imported image printed '$output', which does not contain '$expected'" >&2
    exit 1
fi
