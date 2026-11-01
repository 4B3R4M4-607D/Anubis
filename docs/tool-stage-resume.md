# Tool-stage resume design

Status: design only. The implemented `--resume-from` behavior restores a sanitized
GET frontier into a new builtin-only scan. This document does not enable resuming,
skipping, or replaying Nuclei, Dalfox, sqlmap, Semgrep, or other external stages.

## Goal and safety rule

Allow a future scan to reuse a completed, parsed stage result only when its inputs,
policy, toolchain and output artifact match exactly. A mismatch must invalidate the
cache and schedule a fresh stage under the new scan's scope and budget. Resume must
never replay an ambiguous POST or claim that cached work consumed new live requests.

## Fingerprint manifest (schema 1 proposal)

Store one immutable manifest per tool stage under the parent scan artifact directory.
Canonicalize the manifest as UTF-8 JSON with stable field names, normalized URLs,
sorted set-valued fields, and deterministic encoding; fingerprint the canonical
bytes with SHA-256. Include:

- schema version, stage kind/name, adapter version, parent scan ID, and stage status;
- canonical in-scope origins, include/exclude policy, private-address policy, and
  effective method restrictions;
- exact normalized targets and candidate IDs/values (or a digest of the ordered
  candidate sequence), request/body digest, and non-secret request options;
- managed binary version and SHA-256; Nuclei template snapshot digest or SecLists
  list ID, upstream commit, path and content SHA-256 when used;
- effective thread/rate/timeout/retry settings, stage request reservation and
  relevant global limits;
- output format/parser schema, adapter version, completion state and sanitized
  normalized-output digest.

Do not include volatile timestamps, temporary paths, process IDs, or the new scan's
ID in the content fingerprint. Keep lineage and creation metadata alongside it.

## Authentication and sensitive context

Schema 1 must mark authenticated/session-bound stages as non-reusable. Do not save
cookie/token values or unsalted hashes of them. A later design may add keyed context
binding, but only with a defined key lifecycle and an explicit threat review. Merely
re-supplying a cookie file is not proof that its session generation or privileges
match the original. Operators may still create a new authenticated scan; its stages
run normally.

Likewise, stages using POST, workflow variables, per-request secret headers, or
state-changing effects are non-reusable in schema 1. This avoids replaying or
silently reusing a result whose server-side state may have changed.

## Reuse eligibility and validation

A stage is reusable only if it finished successfully, produced a parseable and
sanitized normalized result, and its stored output digest verifies. Reject reuse if
the manifest is missing/unknown, incomplete, truncated, cancelled, partial, or
modified; if any fingerprint input differs; if the tool/template/list snapshot is
unavailable; or if the current scope/policy is stricter. Never trust process exit
code alone. Unknown fields/schema versions fail closed.

On reuse, preserve original stage provenance and request spend, add a cache/reuse
record to the child scan, and count zero new target requests for that stage. The
child still applies its own scope check to every imported normalized target/finding;
out-of-scope records are discarded and reported as a coverage issue. Cached results
must not be presented as fresh verification or as a clean result.

## Implementation acceptance criteria

1. Canonicalization tests prove stable fingerprints for semantically identical
   inputs and changed fingerprints for scope, target, method, body, candidate order,
   options, adapter, binary, template/list hash, or policy changes.
2. Secret canaries never appear in manifests, fingerprints' source fields, logs,
   result JSON, reports, or SQLite. Authenticated and stateful stages are explicitly
   rejected for reuse.
3. Positive test reuses a completed anonymous read-only fixture stage without
   issuing a second upstream request; provenance shows original and child scan IDs.
4. Negative tests reject tampered output, truncated/failed stages, missing tools or
   templates, unknown schema versions, stricter scope, and expired/invalid manifests.
5. Reuse remains under the child scan's target scope, policy and presentation rules;
   totals distinguish historical requests from new request spend.
6. Existing GET-frontier resume behavior remains unchanged and documented separately.

No implementation should begin until the artifact format, redaction contract, and
reporting semantics above are reflected in tests and the checkpoint schema plan.
