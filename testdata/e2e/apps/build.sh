#!/bin/sh
# The build a builder image performs inside the container, using only what the
# image carries: the shipped interpreter, the package manager, and the network.
#
# It fails on the first error, so a broken image cannot pass by accident.
set -eu

cd /app

echo "== python: $(/usr/bin/python3 --version)"
/usr/bin/python3 -m venv /tmp/venv
/tmp/venv/bin/python -m pip install --quiet --no-cache-dir --no-input --retries 5 --timeout 60 packaging
/tmp/venv/bin/python -c 'import packaging; print("== pip install ok:", packaging.__version__)'

# Vapor never runs maintainer scripts, so dpkg's database is only as good as the files
# it unpacked. Reading a record it wrote proves the database parses and holds what the
# build put there. A record's status field is deliberately absent when the image holds
# a slice, so this only asks for the name.
echo "== dpkg database"
/usr/bin/dpkg --list base-files

# apt reads the source list Vapor generated and both keyrings without touching the
# network: an unusable keyring fails here rather than in a later build.
echo "== apt sources"
/usr/bin/apt-get check

echo "== base accounts"
# apt's postinst gives its download directories to `_apt` and `root`, and a script that
# names an account needs the record even though no maintainer script runs here. Debian
# ships its account databases nearly empty, so this fails on an image that skipped
# base-passwd's masters.
: > /tmp/probe
chown root:root /tmp/probe

echo "== apt-get install curl"
# apt drops to `_apt` only when it can reach root's group by name; otherwise it warns
# and fetches as root for the rest of the run.
update=$(apt-get update -qq 2>&1) || { printf '%s\n' "$update" >&2; exit 1; }
case "$update" in
    *unsandboxed*) echo "apt could not drop privileges: $update" >&2; exit 1 ;;
esac
apt-get install -y -qq curl
echo "== curl: $(curl --version | head -1)"

# Installing curl installs ca-certificates, whose post-install script rebuilds the
# bundle. apt reports success even when a tool that script calls is absent, and the
# failure mode is silent: the rebuild appends the whole list to the bundle already in
# the image. So the certificates are counted rather than the script's exit status read.
echo "== trust bundle"
/usr/bin/python3 - <<'PY'
import re, ssl
bundle = open("/etc/ssl/certs/ca-certificates.crt").read()
blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", bundle, re.S)
roots = ssl.create_default_context().get_ca_certs()
if not blocks:
    raise SystemExit("the bundle holds no certificate at all")
if len(blocks) != len(set(blocks)):
    raise SystemExit(f"the bundle repeats certificates: {len(blocks)} blocks, {len(set(blocks))} distinct")
if len(roots) != len(blocks):
    raise SystemExit(f"the bundle holds {len(blocks)} certificates and the interpreter trusts {len(roots)}")
print(f"== trusted: {len(roots)} certificates, each once")
PY

echo "== unit tests"
/tmp/venv/bin/python -m unittest discover -s /app -t /app -v

echo "== serving"
PORT=8081 /usr/bin/python3 /app/server.py &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT

for _ in $(seq 1 50); do
    if page=$(curl --silent --fail --max-time 2 http://127.0.0.1:8081/ 2>/dev/null); then
        echo "== response: $page"
        break
    fi
    kill -0 "$server" 2>/dev/null || { echo "server died" >&2; exit 1; }
    sleep 0.2
done

case "$page" in
    "hello from vapor"*) echo "== build ok" ;;
    *) echo "unexpected response: ${page:-none}" >&2; exit 1 ;;
esac
