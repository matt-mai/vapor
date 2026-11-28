#!/bin/bash
# Check that the runner removes only containers this run created, honours
# E2E_KEEP_CONTAINERS, bounds every engine call with a kill grace, and never hangs
# or removes a container that was not created. A mock engine stands in for Podman;
# no image is built and nothing touches the network.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ALLOW_PROTOCOL=file
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="url.file://$tmp/upstream.insteadOf"
export GIT_CONFIG_VALUE_0=https://github.com/canonical/chisel-releases
export GIT_AUTHOR_NAME=Fixture GIT_AUTHOR_EMAIL=fixture@example.invalid
export GIT_COMMITTER_NAME=$GIT_AUTHOR_NAME GIT_COMMITTER_EMAIL=$GIT_AUTHOR_EMAIL
upstream="$tmp/upstream"
git init --quiet --initial-branch=main "$upstream"
printf 'catalogue\n' > "$upstream/chisel.yaml"
git -C "$upstream" add chisel.yaml
git -C "$upstream" commit --quiet -m catalogue

mkdir -p "$tmp/bin" "$tmp/realbin" "$tmp/testdata/e2e" "$tmp/cmd" "$tmp/internal"
# The hang test at the end runs with these ahead of the mocks: a mocked timeout or
# sleep would let it pass without ever killing the wedged call.
ln -s "$(command -v timeout)" "$tmp/realbin/timeout"
ln -s "$(command -v sleep)" "$tmp/realbin/sleep"
touch "$tmp/go.mod" "$tmp/go.sum"
cp -r "$here/." "$tmp/testdata/e2e/"
rm -rf "$tmp/testdata/e2e/.work"
export ENGINE_LOG="$tmp/engine.log" EXPORT_TAR="$tmp/root.tar"
mkdir -p "$tmp/root/app" "$tmp/root/etc/ssl/certs"
# runtime-slices' mutation checks require a real-looking bundle in the exported
# root and the mozilla directory gone.
printf -- '-----BEGIN CERTIFICATE-----\nmock\n-----END CERTIFICATE-----\n' \
    > "$tmp/root/etc/ssl/certs/ca-certificates.crt"
tar -cf "$EXPORT_TAR" -C "$tmp/root" ./app ./etc

# The build is not under test, so `go build -o PATH` writes a stub vaporize that answers
# the subcommands the runner calls. Like the real command, it refuses a key it cannot
# load and writes nothing for a refused build.
cat > "$tmp/bin/go" <<'SH'
#!/bin/bash
[ "$1" = build ] || exit 1
while [ $# -gt 0 ]; do
    [ "$1" = -o ] && target=$2
    shift
done
cat > "$target" <<'STUB'
#!/bin/bash
set -euo pipefail
case "$1" in
    lock) exit 0 ;;
    build)
        for arg in "$@"; do
            [ "$arg" = /dev/null ] && exit 1
        done
        # A refused build has already exited above, so only a build that ran reaches
        # here and creates the directories the runner named. The layout gets a fixed
        # index.json so the run's rebuild comparisons see two identical builds.
        previous=
        for arg in "$@"; do
            case "$previous" in
                --oci-dir)
                    mkdir -p "$arg"
                    printf '{"schemaVersion":2}\n' > "$arg/index.json"
                    ;;
                --attestations-dir) mkdir -p "$arg" ;;
            esac
            previous=$arg
        done
        echo sha256:1111111111111111111111111111111111111111111111111111111111111111
        ;;
    *) exit 1 ;;
esac
STUB
chmod +x "$target"
SH
printf '#!/bin/bash\nexit 0\n' > "$tmp/bin/uv"

# timeout is mocked too: it logs the bound it was given and then runs the command, so
# the test can see that every engine call is bounded with a kill grace (-k).
cat > "$tmp/bin/timeout" <<'SH'
#!/bin/bash
echo "timeout $*" >> "$ENGINE_LOG"
if [ "$1" = -k ]; then
    shift 3
else
    shift 1
fi
exec "$@"
SH

# The mock engine logs every call. It writes the container id the way Podman does, so
# the runner can only name containers it actually started.
cat > "$tmp/bin/podman" <<'SH'
#!/bin/bash
set -uo pipefail
echo "$*" >> "$ENGINE_LOG"
case "$1" in
    info) echo x86_64 ;;
    create) echo created-container ;;
    export) cat "$EXPORT_TAR" ;;
    logs) echo 'mock container log' ;;
    rm)
        # RM_FAILS refuses to remove the containers the run itself recorded. The
        # filesystem helper's own container is still removed, so the run reaches
        # the server step and only its recorded containers fail removal.
        if [ "${RM_FAILS:-0}" = 1 ] && [ "$3" != created-container ]; then
            echo 'mock engine refuses to remove' >&2
            exit 1
        fi
        exit 0
        ;;
    run)
        shift
        all=$*
        cidfile= detached=0 ready=0
        while [ $# -gt 0 ]; do
            case "$1" in
                --cidfile) cidfile=$2; shift ;;
                -d) detached=1 ;;
                --not-a-flag) ready=1 ;;
            esac
            shift
        done
        if [ "$detached" = 1 ]; then
            [ "${RUN_FAILS:-0}" = 1 ] && exit 125
            if [ -n "${HANG_RUN:-}" ]; then
                # A wedged engine can ignore TERM; only the kill grace stops it.
                # Ignore TERM first (SIG_IGN survives the exec below), then log
                # the branch and record the pid, so the test can prove the
                # wedged process itself was killed once the grace had passed.
                trap '' TERM
                echo 'run: wedged, ignoring TERM' >> "$ENGINE_LOG"
                echo $$ > "$HANG_PID_FILE"
                exec sleep 30
            fi
            printf 'serving-container\n' > "$cidfile"
            exit 0
        fi
        # A foreground run records its id the same way, so cleanup owns it too.
        [ -n "$cidfile" ] && printf 'foreground-container\n' > "$cidfile"
        case " $all " in
            *'python ok'*) echo 'python ok' ;;
            *'getuid'*) echo 1 ;;
            *'tls.py'*) echo 'tls ok' ;;
        esac
        [ "$ready" = 1 ] && exit 2
        exit 0
        ;;
    *) exit 1 ;;
esac
SH
# The CA bundle download succeeds; the server itself never answers unless HEALTHY
# makes the mock answer, which is what reaches the healthy-server cleanup branch.
cat > "$tmp/bin/curl" <<'SH'
#!/bin/bash
case " $* " in
    *cacert.pem*)
        while [ $# -gt 0 ]; do
            [ "$1" = -o ] && { printf 'mock bundle\n' > "$2"; exit 0; }
            shift
        done
        exit 0
        ;;
esac
if [ "${HEALTHY:-0}" = 1 ]; then
    case " $* " in
        */health*) echo ok ;;
        *) echo 'hello from vapor' ;;
    esac
    exit 0
fi
exit 22
SH
printf '#!/bin/bash\necho 1\n' > "$tmp/bin/seq"
printf '#!/bin/bash\n:\n' > "$tmp/bin/sleep"
chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:$PATH" CONTAINER_ENGINE=podman CATALOGUE_REF=main

run_engine() {
    local status=0
    : > "$ENGINE_LOG"
    "$@" bash "$tmp/testdata/e2e/run.sh" runtime-artifact > "$tmp/output" 2>&1 || status=$?
    if [ "$status" = 0 ]; then
        echo 'the runner passed without ever reaching the failure' >&2
        cat "$tmp/output" >&2
        exit 1
    fi
    grep -Fq 'the server did not answer' "$tmp/output" || {
        echo 'the runner stopped somewhere other than the missing server' >&2
        cat "$tmp/output" >&2
        exit 1
    }
}

# Every engine call must go through the wrapper with exactly the arguments the
# runner derives from the environment: the kill grace and one of the two bounds.
# The mock timeout logs the bound it was given and then execs the call, so every
# engine line must also be exactly the arguments of one timeout line: a call that
# bypassed the wrapper has no matching timeout line.
assert_wrapped() {
    local grace=${E2E_KILL_GRACE:-10} run_bound=${E2E_RUN_TIMEOUT:-120} image_bound=${E2E_IMAGE_TIMEOUT:-600}
    if grep '^timeout ' "$ENGINE_LOG" |
        grep -qvE -- "^timeout -k $grace ($run_bound|$image_bound) "; then
        echo "an engine call was not wrapped as 'timeout -k $grace <bound> ...'" >&2
        cat "$ENGINE_LOG" >&2
        exit 1
    fi
    local engine_calls wrapped
    engine_calls=$(grep -v '^timeout ' "$ENGINE_LOG" | LC_ALL=C sort)
    if [ -z "$engine_calls" ]; then
        echo 'no engine call was logged at all' >&2
        cat "$ENGINE_LOG" >&2
        exit 1
    fi
    wrapped=$(sed -n 's/^timeout -k [^ ]* [^ ]* [^ ]* //p' "$ENGINE_LOG" | LC_ALL=C sort)
    if [ "$wrapped" != "$engine_calls" ]; then
        echo 'an engine call bypassed the timeout wrapper' >&2
        cat "$ENGINE_LOG" >&2
        exit 1
    fi
}

# A failed run removes the containers it started, detached and foreground alike, by
# the ids the engine reported, and leaves no staging directory behind.
run_engine
grep -Fxq 'rm -f serving-container' "$ENGINE_LOG" || {
    echo 'the failed run did not remove the detached container it started' >&2
    cat "$ENGINE_LOG" >&2
    exit 1
}
grep -Fxq 'rm -f foreground-container' "$ENGINE_LOG" || {
    echo 'the failed run did not remove the foreground container it started' >&2
    cat "$ENGINE_LOG" >&2
    exit 1
}
# Every engine call went through the timeout wrapper with a kill grace, so a call
# that ignores TERM still dies instead of hanging the run.
assert_wrapped
if grep -Fq 'vapor-e2e-' "$ENGINE_LOG" || [ -n "$(ls -d "$tmp/testdata/e2e/.work/containers."* 2>/dev/null)" ]; then
    echo 'cleanup removed a fixed container name or left the id directory behind' >&2
    cat "$ENGINE_LOG" >&2
    exit 1
fi
# No container run passes --rm: auto-removal would make an exited container
# disappear even under E2E_KEEP_CONTAINERS.
if grep -Eq '(^| )run( |$).* --rm( |$)' "$ENGINE_LOG"; then
    echo 'a container run passed --rm, so an exited container would vanish on its own' >&2
    cat "$ENGINE_LOG" >&2
    exit 1
fi

# A container the engine never created is never removed: the engine fails the start,
# so no id is ever written and the cleanup path has nothing to name.
: > "$ENGINE_LOG"
if env RUN_FAILS=1 bash "$tmp/testdata/e2e/run.sh" runtime-artifact > "$tmp/output" 2>&1; then
    echo 'the runner passed although the engine refused to start the server' >&2
    exit 1
fi
# check-filesystem.sh creates and removes its own container and the foreground checks
# record theirs, both of which is correct; any other removal here names a container
# the run never got.
if grep -F 'rm -f' "$ENGINE_LOG" | grep -Fqv -e 'created-container' -e 'foreground-container'; then
    echo 'a container that was never created was removed anyway' >&2
    cat "$ENGINE_LOG" >&2
    exit 1
fi
assert_wrapped

# E2E_KEEP_CONTAINERS leaves the containers for inspection, through the same path.
run_engine env E2E_KEEP_CONTAINERS=1
if grep -Fq 'rm -f serving-container' "$ENGINE_LOG" ||
    grep -Fq 'rm -f foreground-container' "$ENGINE_LOG"; then
    echo 'E2E_KEEP_CONTAINERS still removed a container' >&2
    cat "$ENGINE_LOG" >&2
    exit 1
fi
assert_wrapped
rm -rf "$tmp/testdata/e2e/.work"

# A removal that fails is reported and the id files are kept, so the ids survive for
# a manual removal instead of being lost with the id directory.
: > "$ENGINE_LOG"
if env RM_FAILS=1 bash "$tmp/testdata/e2e/run.sh" runtime-artifact > "$tmp/output" 2>&1; then
    echo 'the runner passed without ever reaching the failure' >&2
    cat "$tmp/output" >&2
    exit 1
fi
grep -Fq 'the server did not answer' "$tmp/output" || {
    echo 'the runner stopped somewhere other than the missing server' >&2
    cat "$tmp/output" >&2
    exit 1
}
grep -Fq 'could not remove container serving-container' "$tmp/output" || {
    echo 'a failed removal was not reported' >&2
    cat "$tmp/output" >&2
    exit 1
}
grep -Fq 'could not remove container foreground-container' "$tmp/output" || {
    echo 'a failed foreground removal was not reported' >&2
    cat "$tmp/output" >&2
    exit 1
}
kept=$(ls -d "$tmp/testdata/e2e/.work/containers."* 2>/dev/null) || kept=
if [ -z "$kept" ]; then
    echo 'the id directory was removed although removals failed' >&2
    cat "$tmp/output" >&2
    exit 1
fi
for idfile in "$kept"/*; do
    [ -s "$idfile" ] || {
        echo "the id file $idfile was emptied or deleted although its removal failed" >&2
        exit 1
    }
done
grep -Fq 'serving-container' "$kept"/runtime-artifact-* || {
    echo 'the detached container id was lost with the failed removal' >&2
    exit 1
}
assert_wrapped
rm -rf "$tmp/testdata/e2e/.work"

# An image with several foreground checks starts several containers: each gets its own
# id file, and cleanup removes every one of them.
: > "$ENGINE_LOG"
if bash "$tmp/testdata/e2e/run.sh" runtime-packages > "$tmp/output" 2>&1; then
    echo 'the runner passed without ever reaching the failure' >&2
    cat "$tmp/output" >&2
    exit 1
fi
grep -Fq 'the server did not answer' "$tmp/output" || {
    echo 'the runner stopped somewhere other than the missing server' >&2
    cat "$tmp/output" >&2
    exit 1
}
for n in 1 2 3; do
    grep -Eq -- "--cidfile .*/run-$n " "$ENGINE_LOG" || {
        echo "foreground run $n did not get an id file of its own" >&2
        cat "$ENGINE_LOG" >&2
        exit 1
    }
done
if [ "$(grep -Fxc 'rm -f foreground-container' "$ENGINE_LOG")" != 3 ]; then
    echo 'cleanup did not remove each foreground container it started' >&2
    cat "$ENGINE_LOG" >&2
    exit 1
fi
assert_wrapped

# An engine call that ignores TERM is still bounded: the kill grace stops it, so a
# wedged start fails the run instead of hanging it. This run uses the real timeout
# and sleep ahead of the mocks, so the bound is actually enforced and the wedged
# call is actually killed: with mocked timing tools it could pass without killing
# anything.
: > "$ENGINE_LOG"
started=$SECONDS
if env PATH="$tmp/realbin:$PATH" E2E_RUN_TIMEOUT=1 E2E_KILL_GRACE=1 HANG_RUN=1 \
    HANG_PID_FILE="$tmp/hang.pid" \
    bash "$tmp/testdata/e2e/run.sh" runtime-artifact > "$tmp/output" 2>&1; then
    echo 'the runner passed although the engine never answered' >&2
    cat "$tmp/output" >&2
    exit 1
fi
if ((SECONDS - started > 10)); then
    echo "a TERM-ignoring engine call was not killed: it took $((SECONDS - started))s to fail" >&2
    cat "$tmp/output" >&2
    exit 1
fi
grep -Fxq 'rm -f foreground-container' "$ENGINE_LOG" || {
    echo 'the interrupted run did not remove the foreground container it started' >&2
    cat "$ENGINE_LOG" >&2
    exit 1
}
grep -Fq 'run: wedged, ignoring TERM' "$ENGINE_LOG" || {
    echo 'the mock never reached its TERM-ignoring branch, so the fast failure proved nothing about the kill grace' >&2
    cat "$ENGINE_LOG" >&2
    exit 1
}
# The wedged call ignored TERM, so only the kill grace can have stopped it. Prove
# the hung process itself is gone: a run that failed for any other reason would
# have left the wedged call running until its own sleep expired.
[ -s "$tmp/hang.pid" ] || {
    echo 'the wedged engine call never recorded its pid' >&2
    cat "$ENGINE_LOG" >&2
    exit 1
}
wedged=$(cat "$tmp/hang.pid")
if kill -0 "$wedged" 2>/dev/null; then
    echo "the TERM-ignoring engine call (pid $wedged) survived the run: the kill grace never fired" >&2
    kill -9 "$wedged" 2>/dev/null || true
    cat "$ENGINE_LOG" >&2
    exit 1
fi

# A run that succeeds end to end must still fail when cleanup cannot remove the
# container it started: containers left behind cannot let the run pass. The build
# image answers every step here, so the refused removal is the only failure.
: > "$ENGINE_LOG"
status=0
RM_FAILS=1 bash "$tmp/testdata/e2e/run.sh" builder-packages > "$tmp/output" 2>&1 || status=$?
if [ "$status" = 0 ]; then
    echo 'a passing run whose container could not be removed still exited zero' >&2
    cat "$tmp/output" >&2
    exit 1
fi
grep -Fq 'could not remove container foreground-container' "$tmp/output" || {
    echo 'the failed removal was not reported' >&2
    cat "$tmp/output" >&2
    exit 1
}
kept=$(ls -d "$tmp/testdata/e2e/.work/containers."* 2>/dev/null) || kept=
if [ -z "$kept" ]; then
    echo 'the id directory was removed although the removal failed' >&2
    cat "$tmp/output" >&2
    exit 1
fi
grep -Fq 'foreground-container' "$kept"/run-1 || {
    echo 'the id of the container that could not be removed was lost' >&2
    exit 1
}
assert_wrapped
rm -rf "$tmp/testdata/e2e/.work"

# A healthy server answers, so the run reaches the healthy-server branch: its
# container goes even under E2E_KEEP_CONTAINERS, which only keeps the containers
# of a failed run for inspection. runtime-slices serves and is not reloaded from
# its tarball, so with the mock answering the run passes end to end.
: > "$ENGINE_LOG"
status=0
env HEALTHY=1 E2E_KEEP_CONTAINERS=1 bash "$tmp/testdata/e2e/run.sh" runtime-slices \
    > "$tmp/output" 2>&1 || status=$?
if [ "$status" != 0 ]; then
    echo 'a healthy run that kept its failed containers failed anyway' >&2
    cat "$tmp/output" >&2
    exit 1
fi
grep -Fxq 'rm -f serving-container' "$ENGINE_LOG" || {
    echo 'the healthy server container was not removed although the run keeps failed ones' >&2
    cat "$ENGINE_LOG" >&2
    exit 1
}
rm -rf "$tmp/testdata/e2e/.work"

# The same healthy branch with a removal the engine refuses: the failure is
# surfaced and the run cannot pass under E2E_KEEP_CONTAINERS with the server
# container still in the engine.
: > "$ENGINE_LOG"
status=0
env HEALTHY=1 RM_FAILS=1 E2E_KEEP_CONTAINERS=1 bash "$tmp/testdata/e2e/run.sh" runtime-slices \
    > "$tmp/output" 2>&1 || status=$?
if [ "$status" = 0 ]; then
    echo 'a healthy run whose server container could not be removed still exited zero' >&2
    cat "$tmp/output" >&2
    exit 1
fi
grep -Fq 'could not remove container serving-container' "$tmp/output" || {
    echo 'the failed removal of the healthy server was not reported' >&2
    cat "$tmp/output" >&2
    exit 1
}
rm -rf "$tmp/testdata/e2e/.work"
