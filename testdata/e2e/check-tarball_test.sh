#!/bin/bash
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ARCHIVE="$tmp/image.tar" ENGINE_LOG="$tmp/engine.log"
export PATH="$tmp:$PATH" TMPDIR="$tmp"
cat > "$tmp/podman" <<'SH'
#!/bin/bash
set -euo pipefail
[[ $1 == --root && $3 == --runroot && $5 == --tmpdir && $7 == --storage-driver && $8 == vfs ]]
root=$2
shift 8
if [ -n "${HANG_ON:-}" ] && [ "$1 $2" = "$HANG_ON" ]; then
    # A wedged engine can ignore TERM; only the kill grace stops it.
    trap '' TERM
    sleep 30
fi
case "$1 $2" in
    'load --input')
        [[ $3 == "$ARCHIVE" && ! -e "$root" && -f $3 ]]
        mkdir "$root"
        ;;
    'image list')
        [[ -d $root ]]
        printf '%064d\n' 1
        ;;
    'run --cidfile')
        [[ -d $root && " $* " == *' --pull=never '* && " $* " == *' --help ' ]]
        # No --rm: the container has to stay in the store so cleanup can remove it
        # through its id file and E2E_KEEP_CONTAINERS can leave it for inspection.
        if [[ " $* " == *' --rm '* ]]; then
            echo 'the run passed --rm, so an exited container would vanish on its own' >&2
            exit 1
        fi
        while [ $# -gt 0 ]; do
            [ "$1" = --cidfile ] && printf 'tarball-container\n' > "$2"
            shift
        done
        printf '%s\n' "${HELP_OUTPUT:-port to listen on}"
        ;;
    'rm --force')
        echo "rm $*" >> "$ENGINE_LOG"
        if [ "${RM_FAILS:-0}" = 1 ]; then
            echo 'mock engine refuses to remove' >&2
            exit 1
        fi
        ;;
    'image rm')
        echo "image rm $*" >> "$ENGINE_LOG"
        [[ -d $root ]]
        ;;
    *) exit 1 ;;
esac
SH
chmod +x "$tmp/podman"
if bash "$here/check-tarball.sh" "$ARCHIVE" /usr/bin/server 'port to listen on' --help; then
    echo 'missing archive unexpectedly passed' >&2
    exit 1
fi
touch "$ARCHIVE"
if HELP_OUTPUT='wrong binary' bash "$here/check-tarball.sh" "$ARCHIVE" /usr/bin/server 'port to listen on' --help 2> "$tmp/error" ||
    ! grep -Fq "which does not contain 'port to listen on'" "$tmp/error"; then
    echo 'wrong server output unexpectedly passed' >&2
    exit 1
fi
bash "$here/check-tarball.sh" "$ARCHIVE" /usr/bin/server 'port to listen on' --help

# Cleanup removes the imported image and the container the check started.
: > "$ENGINE_LOG"
bash "$here/check-tarball.sh" "$ARCHIVE" /usr/bin/server 'port to listen on' --help
grep -Fq 'rm --force' "$ENGINE_LOG" || {
    echo 'cleanup did not remove the container the check started' >&2
    cat "$ENGINE_LOG" >&2
    exit 1
}
grep -Fq 'image rm' "$ENGINE_LOG" || {
    echo 'cleanup did not remove the imported image' >&2
    cat "$ENGINE_LOG" >&2
    exit 1
}
# E2E_KEEP_CONTAINERS leaves the container and its store in place for inspection.
: > "$ENGINE_LOG"
E2E_KEEP_CONTAINERS=1 bash "$here/check-tarball.sh" "$ARCHIVE" /usr/bin/server 'port to listen on' --help
if grep -Fq 'rm --force' "$ENGINE_LOG" || grep -Fq 'image rm' "$ENGINE_LOG"; then
    echo 'E2E_KEEP_CONTAINERS still removed the container or the image' >&2
    cat "$ENGINE_LOG" >&2
    exit 1
fi
# The kept store stays behind on purpose; clear it so the failed-removal check below
# sees only its own store.
rm -rf "$tmp"/tmp.*

# An engine that never answers has to fail the check, not hang the run that called it.
# The mock sleeps 30s when HANG_ON names the call and ignores TERM, so only the kill
# grace stops it. The bound is asserted through the failure it reports, not through a
# wall clock: every startup window here widens on a loaded runner, and an elapsed
# seconds budget then fails the test for being slow rather than for being unbounded.
if E2E_IMAGE_TIMEOUT=1 E2E_KILL_GRACE=1 HANG_ON='run --cidfile' \
    bash "$here/check-tarball.sh" "$ARCHIVE" /usr/bin/server 'port to listen on' --help 2> "$tmp/error"; then
    echo 'a hanging engine unexpectedly passed' >&2
    exit 1
fi
grep -Fq 'the engine did not answer within the 1s bound' "$tmp/error" || {
    echo 'a hanging engine failed without reporting the bound that stopped it' >&2
    cat "$tmp/error" >&2
    exit 1
}

# A removal that fails fails the check: a container left behind must not let the run
# pass. The failure is reported and the store with the container id file is kept, so
# the id is not lost.
if RM_FAILS=1 bash "$here/check-tarball.sh" "$ARCHIVE" /usr/bin/server 'port to listen on' --help 2> "$tmp/error"; then
    echo 'a failed removal unexpectedly passed' >&2
    cat "$tmp/error" >&2
    exit 1
fi
grep -Fq 'could not remove container tarball-container' "$tmp/error" || {
    echo 'a failed removal was not reported' >&2
    cat "$tmp/error" >&2
    exit 1
}
kept=$(find "$tmp" -mindepth 1 -maxdepth 1 -type d -name 'tmp.*')
[ -n "$kept" ] && grep -Fq 'tarball-container' "$kept/container" || {
    echo 'the id of the container that could not be removed was lost' >&2
    exit 1
}
rm -rf "$kept"
