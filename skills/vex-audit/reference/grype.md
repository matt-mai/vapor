# Scanning with grype and researching findings

## Install

First run downloads grype's vulnerability database, so network is required once.

- Linuxbrew/macOS: `brew install grype`
- With Go: `go install github.com/anchore/grype@latest`
- Release script: `curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin`

Check with `grype --version`.

## Primary scan: the per-platform SPDX SBOM

The build writes one SBOM per platform under the attestations directory (see
`reference/vapor-primer.md` for the exact layout and name escaping):

```bash
grype sbom:out/attestations/<image-dir>/linux-amd64-spdx.json -o json > grype-linux-amd64.json
grype sbom:out/attestations/<image-dir>/linux-arm64-spdx.json -o json > grype-linux-arm64.json
```

Fallbacks when no SBOM exists (`sbom: {enabled: false}` in the spec) or you also want
image-level results: `grype dir:<extracted-rootfs>` (rootfs unpacked as in the primer),
`grype oci:<oci-layout-dir>`, `grype oci-archive:<image.tar>` — scheme names vary by grype
version, `grype --help` lists them — or a registry reference if the image was pushed.

## Reading the JSON output

Top level `matches[]`, each with:

- `vulnerability.id` (e.g. `CVE-…`, `GHSA-…`), `vulnerability.severity`
  (Critical/High/Medium/Low/Negligible/Unknown), `vulnerability.dataSource` (the advisory
  database grype matched against), `vulnerability.fix.versions[]`, `vulnerability.fix.state`,
  `relatedVulnerabilities[]` (aliases — the same issue may appear under a CVE and a GHSA id).
- `artifact.name`, `artifact.version`, `artifact.purl`, `artifact.type`,
  `artifact.locations[]` (paths inside the image).
- `matchDetails[]` — why it matched (e.g. the exact version range).

Triage every match, at every severity. Map each match's purl/name to a spec entry:
`contents.packages` / `contents.slices` packages, or a `contents.artifacts` entry.

## Where to research a finding

Use web search against these, in this order:

- **OSV** — https://osv.dev — affected version ranges per package/ecosystem, often with
  the fixing commit.
- **NVD** — https://nvd.nist.gov — CVE description, references, affected configurations.
- **GitHub Security Advisories** — https://github.com/advisories — GHSA entries: affected
  and patched versions, sometimes architecture notes.
- **Distro trackers** — the most common false-positive source, because Debian and Ubuntu
  backport security fixes into released versions: Ubuntu CVE pages
  (https://ubuntu.com/security/CVE-XXXX-YYYY) list per-release package status
  (needed / ignored / not-affected / fixed with version); the Debian security tracker
  (https://security-tracker.debian.org) does the same per release. Compare against the
  spec's `distro` + `release` and the locked version. If the tracker marks the package
  not-affected/ignored for that release, or fixed in the locked version, the grype match
  is a false positive (or already `fixed`).
- **Upstream project** — advisories/changelog for artifacts (`contents.artifacts`), which
  are not distro packages.

## Architecture-specific findings

Advisories sometimes restrict a vulnerability to one architecture. A VEX claim covers all
declared platforms at once, so write `not_affected` only if the finding applies to none of
them; if it applies to only some platforms, use `affected` or `under_investigation` and name
the affected platforms in the statement.

## Absent file or path

Unpack the platform rootfs (see `reference/vapor-primer.md`), then test the file the
advisory names (or grype's `artifact.locations`) with `[ -e rootfs<path> ] || [ -L
rootfs<path> ]` — a symlink to a present file counts as present. If the vulnerable file is
absent in every platform's rootfs, that is evidence for `not_affected` and gives you
verified `absent-paths` candidates.
