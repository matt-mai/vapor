---
name: vex-audit
description: Load when asked to audit the vulnerability claims of a Vapor-built container image. Scan its SBOM or image with grype, research each finding, decide which do not apply (architecture-specific, absent path or file, distro backport), write valid vex claims into image.yaml or its OpenVEX input files, remove claims that no longer apply, and verify with vaporize lock and vaporize vex. Use for "add VEX statements", "check scanner false positives", "clean up stale VEX entries", "is CVE-x relevant to this image".
---

# Auditing an image's vulnerability claims (VEX) with grype

This skill is self-contained: an agent with no prior knowledge of Vapor can run it.
Everything needed is in this directory:

| File | Read it for |
| --- | --- |
| `reference/vapor-primer.md` | What Vapor/`vaporize` is, the spec/lock/build model, key commands, where SBOM and attestations land, how to unpack an OCI image without a container engine. |
| `reference/vex-spec.md` | The complete `vex` mapping in `image.yaml`: fields, statuses, justifications, absent-paths, validation rules, examples. |
| `reference/openvex-inputs.md` | The strict OpenVEX v0.2.0 format of `vex.inputs` files, for adding or removing claims in imported documents. |
| `reference/grype.md` | Installing grype, scanning SBOMs/images, reading the JSON output, and where to research CVEs. |

## Hard rules

- Never invent a path to make a claim look checked. A `not_affected` claim that names no `absent-paths` is published with a note and a warning, so write the justification you can defend. If a finding cannot be evidenced either way, use `under_investigation`.
- Never push, publish or commit. Editing `image.yaml` and the `vex.inputs` files, then running `vaporize lock` and `vaporize vex`, is the whole job.
- A claim applies to every declared platform at once, and a claim naming a package or artifact the lock does not hold on a platform fails the build. Only claim about products present on all declared platforms.
- `vex.inputs` files are managed too: extend the matching document with new claims, remove stale statements, and remove the file from `inputs` when no statements remain (an OpenVEX document must contain at least one statement).
- Match the existing file style and keep diffs minimal.

## Workflow

### 1. Orient

- Find the project directory holding `image.yaml` (ask the user if unclear) and read it. Note `platforms` (default `linux/amd64`), `contents.packages`, `contents.slices` (each names a `package`), `contents.artifacts` (each has `name` and `sbom: {name, version}`), and any existing `vex` block (`inputs`, `assertions`).
- Ensure `vaporize` is on PATH. Ensure grype is installed (`reference/grype.md`); its first run downloads the vulnerability database, so network is needed.
- If `image.lock.yaml` is missing, run `vaporize lock`. If no build output exists yet, build: `vaporize build --oci-dir out/image --attestations-dir out/attestations` (add `--tarball out/image.tar` if you also want one archive). Output paths must not exist already and must differ from each other; use fresh paths or remove old ones. The first lock downloads inputs; builds afterwards are offline and read only the lock plus the verified cache.

### 2. Inventory per platform

- For each platform in `platforms`, locate its SBOM: `out/attestations/<image-dir>/<platform>-spdx.json`, where `<image-dir>` is the spec's `image` value with `%`→`%25`, `/`→`%2F`, `:`→`%3A` (overly long names are truncated and suffixed with `=<sha256>`; just glob `out/attestations/*/` for `*-spdx.json`). Platform names use dashes: `linux-amd64`, `linux-arm64`.
- `vaporize inspect` shows what the lock recorded (packages, slices, artifacts per platform). Use it to map every product to a spec entry.
- If the spec sets `sbom: {enabled: false}`, no SBOM files exist; scan the image itself instead (fallbacks in `reference/grype.md`).

### 3. Scan with grype

- For each platform: `grype sbom:<sbom-path> -o json > grype-<platform>.json`. Read each match's vulnerability id, severity, data source, fix versions, and the artifact's name, version, purl and locations (`reference/grype.md` lists the JSON fields).
- Triage every match, at every severity.

### 4. Research and decide per finding

For each grype match:

1. **Product**: map the match's purl/name to a `contents.packages` or `contents.slices` package, or a `contents.artifacts` entry. If the product is not in the spec, find out if it is a false positive (grype misidentified it) or a missing spec entry (the lock does not hold it). If the product is missing, return this information to the user and do not write a claim about it.
2. **Version applicability**: compare the locked version against the advisory's affected ranges (OSV, NVD) and the distro tracker for the spec's `distro` + `release` (Ubuntu CVE pages, Debian security tracker). Distro backports are the most common false positive: the distro may have patched the CVE inside the locked version even though upstream ranges still list it.
3. **Platform applicability**: check whether the advisory is about another operating system (a Windows or macOS-only flaw), another architecture (a 32-bit-only overflow), or a distribution and release the spec does not build. The spec fixes one `distro` and `release` and lists its `platforms`, so a finding about another one never reaches this image. A claim covers every declared platform at once: when the flaw reaches none of them, write `not_affected` and say why in `statement`; when it reaches some, write `affected` or `under_investigation` and name the platforms.
4. **Affected path/file**: unpack the platform's rootfs (see `reference/vapor-primer.md`) and check whether the file the advisory names is present, resolving symlinks — a symlink pointing at a present file means present. If the vulnerable file is absent, that is evidence for `not_affected` and gives you `absent-paths` candidates.
5. **Research online**: OSV, NVD, GitHub Security Advisories, the distro security tracker for the spec's distro and release, and the upstream project's advisories/changelog for artifacts (`reference/grype.md`).

Decision per finding:

- `fixed` — the lock already holds a fixed version.
- `not_affected` — the finding does not reach this image. Any one of these reasons is enough on its own: the distro tracker says not-affected or ignored for this release; the advisory covers another operating system, architecture, distribution or release than the spec builds; the vulnerable code or file is not shipped; the code path is not reachable in this image. Requires a `justification` that matches the reason, and a `statement` that states it in one sentence, including a platform mismatch ("This advisory covers Windows builds only; the image is Debian 13."). When the reason is content being absent, add an `absent-paths` list you verified in every platform's rootfs: every path named is checked, and a claim that names none is published with a note and a warning.
- `affected` — it applies and is unfixed; `statement` says what a reader must do.
- `under_investigation` — the last resort, for research that neither confirms nor rules the finding out. A finding ruled out by operating system, architecture, release, version range, unreachable code or a distro backport belongs in a claim.

The justification states which reason the claim rests on:
`vulnerable_code_not_present` or `component_not_present` when the vulnerable content is not shipped, `vulnerable_code_not_in_execute_path` when it ships but nothing in the image runs it, `vulnerable_code_cannot_be_controlled_by_adversary` when the trigger cannot be supplied, `inline_mitigations_already_exist` when the build or configuration removes the effect.

### 5. Audit the existing claims

- Read the current `vex.assertions` and every file listed in `vex.inputs`. For each existing claim, re-derive whether it still applies: is the product still in the spec and lock? Is the vulnerability still relevant (the package may have been upgraded past it, or grype no longer reports it and research shows it resolved)?
- Remove claims that no longer apply: drop the inline assertion, or drop the statement from the input document (and remove the file from `inputs` if no statements remain). Never leave a claim about a product the image no longer contains — generation fails on it.
- Check for conflicts: two sources must not state different things about the same vulnerability and the same product (that stops the build), and the same vulnerability must not be claimed twice for the same product.

### 6. Write the claims

- New claims go into a `vex.inputs` document when inputs exist (strict OpenVEX rules in `reference/openvex-inputs.md`; copy product purls verbatim from the platform SPDX SBOMs). When no inputs exist, write them inline under `vex.assertions` (`reference/vex-spec.md`).
- Every claim needs a `statement`. `not_affected` needs a `justification`, and verified `absent-paths` whenever the claim rests on missing content. The other statuses must not carry `justification` or `absent-paths`.
- An imported statement carries no paths, so it publishes with the note that nothing in the image confirms it, without a warning. That is fine for an argument about reachability or mitigation. A claim that rests on content being absent needs the paths, so write it inline in `vex.assertions` or accept the note.
- Edit `image.yaml` (and input files) with minimal diffs in the existing style.

### 7. Verify

- `vaporize lock` — must succeed. Any change to `image.yaml` or to a `vex.inputs` file changes a recorded digest, so re-locking is mandatory.
- `vaporize vex -o out/vex/` — must succeed. This validates the claims against the lock and checks every `absent-paths` entry against the assembled image on each platform. If it fails, fix the claim (correct product, correct verified paths), never the check.
- Do not run `vaporize build --push`. A local rebuild into fresh output paths is fine if the user wants refreshed artifacts.

### 8. Report

End with a table: finding → product → platform(s) → grype severity → research conclusion → status written → action taken (added / updated / removed / kept), the verification results, and a list of anything left `under_investigation` with the reason.
