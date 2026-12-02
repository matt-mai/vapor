# Editing `vex.inputs` OpenVEX documents

`vex.inputs` lists local files, each holding exactly one OpenVEX v0.2.0 JSON document.
Vapor decodes them strictly at `vaporize vex` / build time; a document that violates any
rule below is refused. Keep the JSON valid and minimal — only fields from the lists here.

## Document rules

- Exactly one JSON document per file (a second document is refused); at most 4 MiB;
  at most 1000 statements; at least one statement — an empty `statements: []` is refused,
  so if pruning leaves none, delete the file and remove its path from `inputs`.
- Unknown fields are refused (the decoder rejects anything it does not know), so never
  invent fields.
- Required: `@context` exactly `"https://openvex.dev/ns/v0.2.0"`, `@id` an absolute IRI
  (e.g. `"https://example.com/vex/review-2026-01"`), `author` nonblank, `timestamp` an
  RFC3339 timestamp (`"2026-01-15T10:00:00Z"`), `version` an integer ≥ 1.
- Allowed but optional: `role`, `last_updated` (RFC3339), `tooling`.
- Author, role, tooling and timestamps never reach the image, so updating them is safe and
  does not change image bytes.

## Statement rules (each entry of `statements`)

- `vulnerability.name` required (e.g. `"CVE-2099-12345"`); `vulnerability.aliases` is
  refused — never add aliases; `vulnerability.@id` and `vulnerability.description` are
  allowed.
- `products`: nonempty. Each product is identified by a purl: either `@id: "pkg:..."` or
  `identifiers: {"purl": "pkg:..."}`, optionally with one `identifiers.cpe` beside it (at
  most two identifiers, only `purl` and `cpe`). When both `@id` and `identifiers.purl`
  are present they must agree. Hashes and subcomponents are refused.
  - Copy the purl **verbatim from the platform SPDX SBOM** (`<attestations-dir>/<image-dir>/<platform>-spdx.json`)
    so type, name, version and qualifiers match the lock exactly. A stated `arch`
    qualifier must equal the image's architecture or be `all`; a stated `distro` qualifier
    must match the lock; every product named must be locked on every declared platform, or
    generation fails.
- `status`: one of `not_affected`, `affected`, `fixed`, `under_investigation`.
- `not_affected` requires a valid `justification` (the same five labels as inline
  assertions: `component_not_present`, `vulnerable_code_not_present`,
  `vulnerable_code_not_in_execute_path`,
  `vulnerable_code_cannot_be_controlled_by_adversary`,
  `inline_mitigations_already_exist`). `affected` requires a nonblank `action_statement`.
  The other statuses may carry `impact_statement`. `status_notes` is free text and is kept
  as the claim's note.
- Allowed but optional: `@id`, `version`, `timestamp`, `last_updated`,
  `action_statement_timestamp` (RFC3339 when present).

## Example document

```json
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://example.com/vex/app-review-1",
  "author": "security-team",
  "timestamp": "2026-01-15T10:00:00Z",
  "version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2099-12345"},
      "products": [{"@id": "pkg:deb/ubuntu/example-library@1.2.3?arch=amd64&distro=ubuntu-26.04"}],
      "status": "not_affected",
      "justification": "vulnerable_code_not_present",
      "impact_statement": "The vulnerable code is not compiled into this build; /usr/bin/example is absent from the image."
    }
  ]
}
```

## Important pairing rule

An imported statement carries no image paths. While `check-absent-paths` is on (the
default), a `not_affected` claim that only an imported document makes is refused, because
it has no absent paths to check. So absence-based `not_affected` claims belong inline in
`vex.assertions` (with verified `absent-paths`); pair an imported `not_affected` statement
with an inline assertion about the same product that names the paths. Imported documents
are the natural home for `affected`, `fixed` and `under_investigation` claims.
