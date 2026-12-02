# Vapor in one page

Vapor is a rootless, daemonless CLI called `vaporize` that turns a small YAML file,
`image.yaml` (the image specification), into a reproducible OCI container image. You
describe the image's end state — distro, packages, slices (file groups carved out of a
package), artifacts (your own verified binaries), filesystem entries, container runtime
settings — and Vapor verifies every input into a lock file (`image.lock.yaml`), then
assembles the image offline from the lock plus a verified content cache. No Docker, no
root, no package maintainer scripts; the same lock produces the same image bytes on any
machine.

Getting the binary: it is a Go program. From a source checkout:
`go build -o bin/vaporize ./cmd/vaporize` (Go version per `go.mod`). Otherwise use the
project's released binary.

## Core commands

```bash
vaporize lock                                                    # after EVERY change to image.yaml
vaporize build --oci-dir out/image --attestations-dir out/attestations [--tarball out/image.tar]
vaporize vex -o out/vex/                                          # generate + verify OpenVEX statements from the lock
vaporize inspect [image.lock.yaml]                                # show what the lock recorded
```

- `--oci-dir` writes an OCI image layout, `--tarball` a single OCI archive. Both refuse
  a path that already exists, and all output paths must differ from each other. Use
  fresh paths (or delete old ones) per build.
- `--attestations-dir` writes one plain JSON document per platform and kind into
  `<dir>/<image-dir>/`. `<image-dir>` is the spec's `image` value with `%`→`%25`,
  `/`→`%2F`, `:`→`%3A`; a name too long for a directory entry is truncated and suffixed
  with `=<sha256-of-the-name>`. File names use dashes for the platform:
  `linux-amd64-spdx.json` (the SBOM), `linux-amd64-provenance.json`,
  `linux-amd64-vex.json`, and the `linux-arm64-...` equivalents. If the spec sets
  `sbom: {enabled: false}`, no `-spdx.json` files are written.
- Builds never download: they read only the lock and the cache (`--cache-dir`, default
  `vapor` under the user cache directory, override with `VAPOR_CACHE_DIR`). A missing
  cache blob fails the build; re-lock to refill the cache (needs network).
- Changing `image.yaml`, or any local input file it references (trust keys, CA sources,
  `vex.inputs`), changes a recorded digest: the lock no longer matches and
  `vaporize lock` must be re-run before any build or `vex` run.
  `vaporize lock --check` reports drift without writing; `--diff` prints it.
- Exit codes: `0` success, `1` the command failed (bad input, failed check), `2` the
  command line was wrong. Diagnostics go to stderr; stdout carries only results.
- `vaporize build` also embeds the attestations in the OCI layout. `--push` publishes to
  a registry — never use it during an audit.

## Unpacking an image without a container engine

An OCI layout is `oci-layout`, `index.json` and `blobs/sha256/<digest>`. Read
`index.json` → `manifests[]` (one per platform; `jq '.manifests[] | .platform'`) →
manifest digest → the manifest blob lists `layers` in order. Each layer is a
(gzip-compressed) tar applied on top of the previous ones. A file named `.wh.<name>` in
a layer deletes `<name>` from the layers below. To build one platform's rootfs:

```bash
mkdir rootfs
jq -r '.manifests[] | select(.platform.os=="linux" and .platform.architecture=="amd64") | .digest' out/image/index.json
# -> sha256:<hex>; the manifest is out/image/blobs/sha256/<hex>
jq -r '.layers[].digest' out/image/blobs/sha256/<manifest-hex> | while read d; do
  tar -xf "out/image/blobs/sha256/${d#sha256:}" -C rootfs        # tar auto-detects gzip
done
# apply whiteouts: for each rootfs/**/.wh.<name>, delete rootfs/**/<name> and the whiteout file
find rootfs -name '.wh.*' | while read w; do rm -f "${w%/.wh.*}/$(basename "$w" | cut -c5-)" "$w"; done
```

The `--tarball` archive contains the same layout: `mkdir ocidir && tar -xf out/image.tar -C ocidir`.
If a container engine is available, `podman load -i out/image.tar` plus `podman export`
also yields a rootfs, but plain tar is enough. Multi-platform images: unpack each
platform's manifests into separate rootfs directories.

## Checking whether a path is absent

After extraction, a path is present when `[ -e rootfs<path> ]` (follows symlinks) or
`[ -L rootfs<path> ]` (a symlink, even a dangling one, is not a missing file). Test every
`absent-paths` candidate with both checks in every platform's rootfs before writing it.

## Minimal spec context

```yaml
version: 1
name: demo                  # image name, lowercase letters/digits/_ . -
image: ghcr.io/team/app     # registry repository, no tag
distro: ubuntu              # or debian
release: "26.04"            # quote it; ubuntu 26.04/resolute, debian 13/trixie or 12/bookworm
platforms: [linux/amd64]    # default linux/amd64; linux/amd64 + linux/arm64 supported
contents:
  packages: [busybox-static]                          # whole packages
  slices: [{package: base-files, slice: release-info}] # file groups; claimed via `package`
  artifacts: [{name: server, ...}]                    # claimed via `artifact: server`
vex:
  inputs: [vex/review.json]     # local OpenVEX v0.2.0 documents, see reference/openvex-inputs.md
  check-absent-paths: true      # default true
  assertions: [...]             # inline claims, see reference/vex-spec.md
```

The YAML is read strictly: no anchors, aliases, merge keys or custom tags; no unknown
fields; no `${...}` interpolation; no duplicate keys; no explicit `null`. A rejected file
fails with a single error at `vaporize lock`.
