# Evidence, workflows and recovery — 2026-11-01

This checkpoint implements the bounded follow-up to the reference review. Runtime
remains deterministic. Reference project source was neither copied nor executed.
These features do not establish general business-logic coverage or release readiness.

## Operator usage

Global `--home` precedes the command; scan flags precede target URLs.

```sh
./bin/anubis --home ./anubis-data scan --builtin-only --allow-private \
  --cookies-file /private/cookies.txt --workflow-file /private/workflows.json \
  --max-requests 100 --threads 2 --rate 5 http://127.0.0.1:38102/

./bin/anubis --home ./anubis-data scan --resume-from SCAN_ID \
  --cookies-file /private/cookies.txt --allow-private --max-requests 100
```

Workflow files are private JSON arrays. This example fetches a fresh form nonce,
then submits an explicitly selected GET. It performs an assertion, not an XSS or
CSRF exploit verdict. Change the path and expected text to match your fixture.

```json
[
  {
    "name": "nonce-sequence",
    "steps": [
      {
        "request": {
          "url": "http://127.0.0.1:38102/vulnerabilities/xss_r/",
          "method": "GET"
        },
        "expected_status": 200,
        "extract": {"nonce": "input:user_token"}
      },
      {
        "request": {
          "url": "http://127.0.0.1:38102/vulnerabilities/xss_r/?name=workflow-proof&user_token={{nonce}}",
          "method": "GET"
        },
        "expected_status": 200,
        "contains": "Hello workflow-proof"
      }
    ]
  }
]
```

Each step requires `expected_status`; `contains` is optional. `extract` accepts a
unique enabled `input:name` or a scalar `json:dotted.path` string/number. Initial
`variables` are optional. Interpolation supports query values, header values and
URL-encoded form values with context-appropriate encoding. Origin and path must
be literal. No shell, evaluation or regex extractor is available. POST steps use
RequestSpec's body/header format and are never automatically retried. Scope,
session origin, rate, body-size and total-budget checks still apply. Execution
stops on transport failure, truncation, assertion or extraction failure.

Limits: 2 MiB input, ten workflows, fifty steps per workflow, one hundred initial
variables and 4096 bytes per initial value. Extracted values enter runtime
redaction. Result records contain step outcome/context/method/status, not variable
values. Imported cookie state is immutable: this does not implement login or
Set-Cookie session renewal. JSON body/multipart interpolation and cross-role
state-change verification remain future work.

## Evidence and scheduling

`evidence_version: 1`, `evidence_records` and `correlations` add stable IDs to
sanitized findings. Matching considers scan, local request context, origin
including port, method, parameter and the remaining query values. The tested
parameter's payload value is excluded from the correlation key. A request-file
entry has its own `request:N` context, keeping different bodies/header overrides
separate. Finding context labels and derived opaque evidence context IDs have
different purposes; neither contains session values. Unknown Nuclei request
methods remain `UNKNOWN` rather than being asserted as GET.

Correlation is a navigation aid. It does not remove findings, merge verdicts,
establish independence or promote potential XSS/SQLi to verified. Timestamps are
explicitly scan start, not exact HTTP collection time. Full request/response
provenance and contradiction resolution are not implemented.

The crawler rotates across origins, preserving FIFO order within each origin
and its cursor between batches. Request count is unlimited unless the operator
sets `--max-requests N`, which caps all scan stages together. No per-tool or
per-phase quota is assigned. When the total cap is set, crawl/tool traffic leaves
a verifier reserve. Per-tool counts and repeated issue counts expose actual use
and exhaustion. A successful tool process can still have incomplete coverage
after gateway rejection.

## Checkpoints and schema compatibility

SQLite schema 4 preserves endpoint method and local request context and stores
live progress separately from result snapshots. Migration
from schema 2 preserves IDs and existing records transactionally. Older binaries
supporting schema 2 reject the upgraded database. Back up private data separately;
a source Git checkpoint does not back up scan databases or sessions.

The engine saves a sanitized running snapshot before crawling and after each
completed batch. It includes pending GET tasks and transport/budget failures,
visited crawl URLs and the fair scheduling cursor. A process kill can replay
in-flight GETs from the last completed snapshot. Completed HTTP error responses
are not automatically reconsidered because the session changed.

`--resume-from` restores stored scope into a **new builtin-only scan**, with its
own budget and `resume_of` parent ID. Re-supply prior header names/session files.
It does not merge old findings, resume external tool stages or replay explicit
request-file, workflow or POST steps. Those options are rejected during resume.
Old results without a versioned frontier cannot resume. The saved frontier is
capped at 2000 tasks; omissions set `frontier_limited`. URLs changed by redaction
cannot auto-resume, and omitted tasks produce an explicit coverage gap. Credentials
and workflow variables are not persisted to enable recovery.

External tool-stage reuse remains unimplemented. Its proposed fail-closed artifact
fingerprint, eligibility rules and acceptance criteria are in
[tool-stage-resume.md](tool-stage-resume.md).

`--discovery-cache` optionally caches eligible queryless JS/CSS discovery GETs
inside one run/session: 30 seconds, 32 entries, 8 MiB with LRU eviction. It excludes
token preflight, workflows, verifiers, tool traffic, per-request headers, bodies,
queries, Set-Cookie and restrictive cache directives. POST invalidates it.
Scope/cancellation checks precede lookup. It is not a shared assessment cache.

## Measured validation

- `make build check`: build, vet and race-enabled package tests passed.
- Labelled corpus: 48/48; verified TP/FP/FN/TN = 11/0/0/23, reflection =
  5/0/0/4, coverage gates = 2/0/0/3. Source maps are observations now; older
  checkpoints' verified counts describe the old classification.
- Seven-service curriculum: private evidence at
  `anubis-data/training/20261101T001659-curriculum/summary.json`. All seven
  services exercised; sessions checked for leakage. Runs remain partial.
- DVWA impossible: `20261101T003001-curriculum/summary.json`, scan
  `28330c055723fd855f258837`, 83 requests, 56 endpoints, two passed workflow
  steps, no reflection candidate. Fresh nonce proves sequence handling, not
  general CSRF coverage. Ordinary crawling remains token-unaware.
- SQLmap scan `3ccaa73127c601e1b7486d91`: 201 requests, Nuclei 12 / sqlmap 170
  tool requests, two potential findings, no credential leak detected.
- Dalfox scan `70a1ca8b5ccc8cc7c4476211`: 319 requests, Dalfox 288 / Nuclei 12,
  26 evidence records in 25 groups; builtin/Dalfox candidates linked without
  verdict promotion. Budget exhausted: coverage partial, 473 repeated budget
  issues summarized. No browser-execution claim.
- Live GET resume: parent `727d5b00275610b1b046b203`, child
  `e5fd33680e023198192da4f8`; 16 new requests, root not replayed.
  `python3 scripts/test-checkpoint-resume.py` also verifies recovery after killing
  only its own scanner child against an ephemeral local fixture.
- Managed-home schema migration: 7 scans / 77 endpoints preserved from schema 2
  to 3; regression fixture additionally checks endpoint ID/method/context.

## Next acceptance work

1. Add labelled workflow cases for JSON extraction and additional form contexts;
   distinguish successful HTTP steps from verified security effects.
2. Validate real outbound OAST callback collection and request correlation with an
   explicitly selected provider; provider failure handling alone is insufficient.
3. Keep browser verification manual until proxy containment and positive/negative
   execution controls are tested. Reflection/Dalfox classification stays potential.
4. Measure cold installation and scan resource use on a fresh supported Linux host;
   document libc/Python/tool-version compatibility before packaging a release.
5. Extend lab coverage by module with positive and patched controls. Seven reachable
   services do not mean all their lessons or real-world vulnerability classes have
   been covered. Full stage-artifact resume needs complete request/session/tool
   fingerprints and is separate from the GET frontier recovery implemented here.
