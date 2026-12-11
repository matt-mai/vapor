#!/bin/bash
# The container engine the harness tests talk to. Sourced, not run: it writes a mock
# `podman` into a directory the caller puts on PATH, so one fake engine serves both
# check-tarball_test.sh and cleanup_test.sh instead of each growing its own.
#
# The mock covers both shapes the runner uses: a plain call, and the isolated-store call
# the tarball check makes, which passes `--root … --runroot … --tmpdir … vfs` ahead of the
# subcommand. `fresh` records which one arrived, because a store that does not exist yet
# is exactly what that check asserts.
#
# Behaviour is chosen by environment, so one mock can stand in for a healthy engine, one
# that refuses a removal, one that fails a start, and one that never answers:
#   ENGINE_LOG    file every call is appended to (required)
#   EXPORT_TAR    archive `export` prints
#   ARCHIVE       the archive `load --input` must be given
#   HELP_OUTPUT   what a foreground run in an isolated store prints
#   HOST_ARCH     what `info` reports (default x86_64)
#   RM_FAILS=1    refuse to remove a container the run recorded
#   RUN_FAILS=1   fail to start a detached container
#   HANG_ON       subcommand pair that ignores TERM and sleeps, in an isolated store
#   HANG_RUN      detached run that ignores TERM and sleeps
#   HANG_PID_FILE file the wedged call records its pid in

write_mock_engine() {
    local target=$1
    cat > "$target" <<'SH'
#!/bin/bash
set -uo pipefail
echo "$*" >> "${ENGINE_LOG:?}"

# The tarball check keeps its import in a store of its own, so the store prefix is part
# of what makes it a different test from the runner's own cleanup.
fresh=0
root=
if [ "${1:-}" = --root ]; then
    [[ ${3:-} = --runroot && ${5:-} = --tmpdir && ${7:-} = --storage-driver && ${8:-} = vfs ]]
    root=$2
    fresh=1
    shift 8
fi

call="${1:-} ${2:-}"
case "${1:-}" in
    info) echo "${HOST_ARCH:-x86_64}" ;;
    create) echo created-container ;;
    export) cat "${EXPORT_TAR:?}" ;;
    logs) echo 'mock container log' ;;
    load)
        # The archive is imported into a store that has never seen it, so the store
        # directory must not exist before the load and must exist after it.
        [ "${2:-}" = --input ] && [ -f "${3:-}" ] && [ "${3:-}" = "${ARCHIVE:?}" ] &&
            [ ! -e "$root" ] && mkdir "$root"
        ;;
    image)
        case "${2:-}" in
            list) [ -d "$root" ] && printf '%064d\n' 1 ;;
            rm) [ -d "$root" ] ;;
            *) exit 1 ;;
        esac
        ;;
    rm)
        # A removal the run itself recorded can be refused; the filesystem helper's own
        # container is always removable, so a failure is reported where the run asked.
        if [ "${RM_FAILS:-0}" = 1 ] && [ "${3:-}" != created-container ]; then
            echo 'mock engine refuses to remove' >&2
            exit 1
        fi
        ;;
    run)
        shift
        all=$*
        cidfile= detached=0 ready=0 pulled=0
        while [ $# -gt 0 ]; do
            case "$1" in
                --cidfile) cidfile=$2; shift ;;
                -d) detached=1 ;;
                --not-a-flag) ready=1 ;;
                --pull=never) pulled=1 ;;
                --rm)
                    # Auto-removal would make an exited container vanish even under
                    # E2E_KEEP_CONTAINERS.
                    echo 'the run passed --rm' >&2
                    exit 1
                    ;;
            esac
            shift
        done
        if [ "$fresh" = 1 ] && { [ "$pulled" != 1 ] || [ -z "$cidfile" ] || [ ! -d "$root" ]; }; then
            echo 'an isolated-store run did not import first or record its container' >&2
            exit 1
        fi
        if [ "$detached" = 1 ]; then
            [ "${RUN_FAILS:-0}" = 1 ] && exit 125
            if [ -n "${HANG_RUN:-}" ]; then
                # A wedged engine can ignore TERM; only the kill grace stops it. Ignore
                # TERM first, then log the branch and record the pid, so the test can
                # prove the wedged process itself was killed.
                trap '' TERM
                echo 'run: wedged, ignoring TERM' >> "$ENGINE_LOG"
                echo $$ > "$HANG_PID_FILE"
                exec sleep 30
            fi
            printf 'serving-container\n' > "$cidfile"
            exit 0
        fi
        # A foreground run records its id the same way, so cleanup owns it too. The
        # isolated store names its container apart, so a test can tell the two apart.
        id=foreground-container
        [ "$fresh" = 1 ] && id=tarball-container
        [ -n "$cidfile" ] && printf '%s\n' "$id" > "$cidfile"
        case " $all " in
            *'python ok'*) echo 'python ok' ;;
            *getuid*) echo 1 ;;
            *tls.py*) echo 'tls ok' ;;
        esac
        if [ "$fresh" = 1 ]; then
            # A wedged engine can ignore TERM; only the kill grace stops it.
            if [ "${HANG_ON:-}" = "$call" ]; then
                trap '' TERM
                sleep 30
            fi
            printf '%s\n' "${HELP_OUTPUT:-port to listen on}"
            exit 0
        fi
        [ "$ready" = 1 ] && exit 2
        exit 0
        ;;
    *) exit 1 ;;
esac
SH
    chmod +x "$target"
}
