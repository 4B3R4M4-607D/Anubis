# Review triage: `anubis-review.md`

Reviewed 2026-11-02 against the current source and readiness suite. The review is
useful as a checklist, but several severity labels and some claimed omissions are
not supported by the code. Treat its grade and comparisons as subjective.

## Accepted and fixed

- **SQLi was skipped by default.** With `MaxRequests == 0`, the SQL probe ceiling
  used to fall to 8 parameters, and the reserve check compared requests against
  zero, so every SQL target returned before probing. Unlimited mode now allows
  the configured maximum of 40 parameter candidates and only applies the request
  reserve when a positive `--max-requests` exists. A JSON POST SQLi regression now
  runs without a request cap and verifies the positive control.
- **Redaction omitted some credential names.** Text and URL redaction now cover
  `auth`, `jwt`, `bearer`, and `credential` names in addition to existing patterns.
  `API_SECRET`, `x-api-key`, and multiline JSON secret values were already matched
  by the old `secret`, `api-key`, and whitespace patterns; those review examples
  were not gaps. A finding title changed to `JavaScript key material` so generic
  redaction does not mistake its label for a `credential=value` assignment.
- **Git config signature regex compilation.** Hoisted the expression out of the
  per-line loop.

## Not accepted as critical findings

- **Content-discovery child-engine race:** the child has a separate result and
  reads shared options/secrets; those are initialized before the goroutines start
  and are not mutated during their work. The shared fetcher owns its locks. The
  review does not identify a current unsynchronized write. Race tests pass.
- **WebUI CSRF:** the UI binds only to loopback, serves only GET/HEAD, validates
  Host and cross-origin headers, and has no state-changing operation. A bearer
  token could be defense-in-depth, but the report's claimed critical/high impact
  is not established.
- **Redaction examples `API_SECRET`, `x-api-key`, multiline JSON:** existing regex
  behavior already covered these forms. Tests now lock this in alongside the
  newly added `auth`/`jwt` cases.

## Valid follow-ups, not release blockers

- Add fuzz tests for URL, HTML, JSON, and redaction parsers; keep each target
  bounded and seed it with malformed-input regressions.
- Measure gateway CONNECT/TLS overhead before considering keep-alive; current
  one-request connection lifetime is deliberate containment.
- Add structured scan events/request explanations to improve operator debugging.
- Consider splitting large files or adding detector interfaces only when a new
  detector needs them. Avoid a broad refactor before current scan coverage is
  better measured.
- Treat browser XSS, time-based SQLi, public OAST validation, and new protocols as
  separate feature work with paired vulnerable/patched labs and safe request
  policies. They are not quick audit fixes.

## Next priorities

1. Make secret findings more actionable without persisting live key material:
   include source line/column and a stable local fingerprint; decide whether an
   explicit local-only reveal command is needed. Default reports, DB, logs, and
   PoCs continue to omit the complete secret.
2. Expand paired SQLi positives and patched controls under both unlimited and
   explicit request-cap modes; report when the 40-parameter detector ceiling is
   reached.
3. Add bounded parser fuzz targets, starting with `redact.URL`, scope URL parsing,
   HTML discovery, and JSON replacement.
4. Add a scan-stage explanation/verbose view so the operator can distinguish
   “not discovered”, “out of scope”, “not eligible”, “tool failed”, and “limit
   reached” without reading subprocess internals.

Verification after accepted fixes: `make verify` passed, including vet/race,
69-case corpus, release, checkpoint/resume, DOM SAST, and OAST gates.
