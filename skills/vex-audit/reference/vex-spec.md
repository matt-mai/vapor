# The `vex` mapping in image.yaml

`vex` declares what the image claims about known vulnerabilities. Vapor never looks a
vulnerability up online: every claim is either written inline under `assertions` or
imported from a local OpenVEX v0.2.0 document listed under `inputs` (format rules in
`reference/openvex-inputs.md`).

```yaml
vex:
  check-absent-paths: true
  inputs: [vex/review.json]
  assertions:
    - vulnerability: CVE-2099-12345
      package: example-library          # a package from contents.packages or contents.slices
      status: not_affected
      justification: vulnerable_code_not_present
      statement: The vulnerable code is not compiled into this build.
      absent-paths: [/usr/bin/example] # verified absent in the image
    - vulnerability: GHSA-example
      artifact: server                 # an artifact name from contents.artifacts
      status: affected
      statement: Update to a server build that carries the fix.
```

## Fields

| Field | Type | Rules |
| --- | --- | --- |
| `inputs` | list of strings | Paths of local OpenVEX v0.2.0 documents, relative to `image.yaml`: clean, slash-separated, no `..`, no absolute path, no backslash, no duplicates. Locking records each input's SHA256 and size; builds read only the locked bytes, so editing an input requires re-running `vaporize lock`. Exactly one JSON document per file. |
| `check-absent-paths` | boolean | Default `true`. With it on, every `not_affected` claim must name at least one `absent-paths` entry, and each is checked against the finished image before publication: a path that exists — even through a symlink — or that cannot be resolved fails the build. With it off, a `not_affected` claim may omit `absent-paths` and the published statement says the paths were not checked. Audits keep the default. |
| `assertions` | list | Inline claims, one per entry, fields below. |

## Assertion fields

| Field | Rules |
| --- | --- |
| `vulnerability` | Required. A single-line identifier such as `CVE-…` or `GHSA-…`, without surrounding whitespace or control characters. |
| `package` / `artifact` | Exactly one is required. `package` names a package the lock holds whole (`contents.packages`) or as slices (`contents.slices`); `artifact` names an artifact from `contents.artifacts`. |
| `status` | One of the four values below. |
| `justification` | Only for `not_affected`, and required there. One of the five labels below. |
| `statement` | Required, nonblank. One sentence a reader can act on. |
| `absent-paths` | Only for `not_affected`: clean absolute image paths such as `/usr/bin/example`, no duplicates. |

`status` is one of:

- `not_affected` — the vulnerability does not apply. Needs a `justification`, and by
  default `absent-paths` the image must not contain.
- `affected` — it does apply. `statement` says what a reader has to do about it.
- `fixed` — a fixed version is already in the image.
- `under_investigation` — still being reviewed.

`justification` is one of `component_not_present`, `vulnerable_code_not_present`,
`vulnerable_code_not_in_execute_path`,
`vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist`.

## Semantics an audit must respect

- Claims resolve per platform against the lock. A claim naming a package or artifact the
  lock does not hold on a platform fails that platform — so only claim about products
  present on every declared platform. A claim about content the image does not contain is
  an error, not a skip.
- Two sources stating different things about the same vulnerability and the same product
  stop the build; the same vulnerability claimed twice for the same package or artifact is
  refused as a duplicate.
- `not_affected` claims are published only after their absent paths match the finished
  image. In the published statement a package is named by its package URL (purl), the same
  identifier the SPDX SBOM carries, so a scanner can match the two.
- Every platform at least one claim applies to gets one OpenVEX statement attached to its
  image; a platform no claim applies to gets none. `vaporize vex -o <dir>` writes the same
  statements to files and runs the same checks.
- Typical validation errors: `not_affected requires nonempty absent-paths when checking is
  enabled`, `only not_affected permits justification or absent-paths`, `duplicate VEX
  assertion identity`, and from `vaporize vex`: `package "x" is not locked on linux/amd64`.
