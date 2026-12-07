# Developer handoff

## Latest focused fix — 2026-12-08

Content-discovery soft-404 signatures now normalize the weekday/month/UTC timestamp
shape found in VulnerableApp-style HTML error pages. A mocked scan confirms that
dynamic soft-404 candidates are suppressed while a different real route remains
visible. `go test ./...` passed. The six-app lab measurement listed below remains
historical and has not been repeated with this fix.

## Latest verified checkpoint — 2026-12-07

Scan-detail UI now uses same-origin incremental polling instead of reloading the
whole document every three seconds. It updates status and section contents without
replacing dropdown elements; section open/closed state remains keyed in
`sessionStorage`. Verified by `go test ./internal/webui`, a Chromium interaction
against a running loopback Juice Shop scan (closed section stayed closed, status
advanced from `running` to `partial`), and `make verify`.

The seven-app builtin and tool-enabled replay summaries are documented in
[lab coverage](lab-coverage-matrix.md). The tool-enabled profile was bounded and
all seven scan results are `partial`; never present these as exhaustive target
coverage. Katana v1.8.0's Burp-detection helper sends an exact
`GET http://burpsuite/` through its configured proxy. Anubis now intercepts this
known Katana-only preflight locally and does not report it as a scope/coverage
issue. A regression test checks that no upstream request occurs and that ordinary
off-scope requests still get denied. See the tagged
[Katana client source](https://github.com/projectdiscovery/katana/blob/v1.8.0/pkg/engine/common/http.go)
and [proxy helper](https://github.com/projectdiscovery/utils/blob/v0.11.6/proxy/burp.go).
The CLI now names the primary crawl gateway as Katana; a real local Juice Shop
run completed the Katana stage (10 proxied requests, 9 URLs) without the probe
appearing as a scope issue. Its overall 60-second bounded scan was cancelled in
SAST, so treat it as a focused regression check. `make verify` passed after this
wiring fix. No external assessment was run; the saved private program snapshot is stale
and cannot be used as scope authorization.

## Request-count behavior — 2026-11-02

Current CLI defaults to unlimited request count. `--max-requests N` is the only
request-count cap and applies across all stages, including tools, retries and
verification; the old `--tool-max-requests` flag was removed. When a total cap is
explicitly supplied, crawl/tool traffic preserves a verifier reserve. Rate,
scope and configured pacing remain separate. Duration, crawler page count and
link depth also default to unlimited; the corresponding flags activate those
bounds. `--depth` is followed link hops, not directory fuzzing depth. Check the latest
verification result in `docs/progress.md` before using a handoff build.

## Nuclei coverage clarification — 2026-11-02

Anubis does not tech-filter Nuclei. Without explicit `--nuclei-template-id`, it
passes the whole managed HTTP template snapshot; generic/CVE HTTP templates are
included. The private program log's template hash is not the historical one-template
fallback hash, confirming that run had the broad snapshot but was stopped at the
old 55-request per-tool quota. Current code removes that quota. It still limits
Nuclei to HTTP, disables OAST, and excludes `dos`, `fuzz`, `bruteforce`, and
`intrusive` tags. If no managed snapshot exists, current code reports a coverage
issue and skips Nuclei; run `anubis templates update`. Missing-snapshot behavior is
tested. `make verify` passes after this change.

## Historical budget correction — superseded 2026-11-02

This earlier checkpoint removed per-tool and per-phase quotas but still described
a scan-wide default request limit. The current behavior is documented at the top:
request count is unlimited unless `--max-requests N` is supplied.

## Current checkpoint — 2026-11-02 (bounded discovery and parallel orchestration)

Read this update before relying on the older readiness checkpoint below. Added
opt-in SecLists hidden-path discovery (`--content-discovery`), bounded to 25 GET
candidates across at most five explicit roots with two soft-404 controls. It shares
the guarded fetcher and runs alongside the crawler. Optional WPScan also starts
alongside crawling; after crawl Nuclei, Dalfox, and SQLmap run concurrently on
independent gateway listeners with fixed request-budget shares.

`--sqlmap-auto` is implemented and locally exercised against Juice Shop. It waits
for crawl results, then selects at most one in-scope GET query key that is not
repeated or obviously sensitive. It does not infer POST bodies. Scan
`19915cf73ce3086c8c6a84e4` selected `q` from the `/rest/products/search` seed;
SQLmap consumed its assigned 26-request cap and was cancelled normally, producing
no SQLmap finding. The overall local scan was partial. No external target was
contacted.

WPScan defaults to its own detection mode plus `vp,dbe,u,vt`, one thread and
bounded throttle. Custom options remain a documented manual-terminal route. This
host's `doctor` currently reports WPScan missing, so its installation/API-key path
was not end-to-end exercised in this checkpoint. The WPScan API key remains opt-in.

Deduplication review is in [deduplication.md](deduplication.md). Exact fetch
deduplication must preserve query values/order/repeated and empty keys; semantic
grouping is reporting-only. No longest-query suppression. Thorn has tech-aware
Nuclei tag selection; Anubis currently scans a broader default HTTP template set
with safer exclusions/gateway bounds, but is less targeted. See
[architecture](architecture.md) for details and follow-ups.

Validation: focused packages passed; `make verify` passed including vet/race,
69/69 labelled cases, release, checkpoint/resume, DOM SAST and OAST. Next priorities
are the six remaining lab content-discovery measurements, then a reviewed
technology-to-Nuclei-tag planner with an operator broad-scan override. Do not claim
complete WSTG/OWASP Top 10 coverage from this work.
Implementation checkpoint: `a29c33a`.

## Current checkpoint — 2026-11-02 (distribution + operating readiness)

Scope correction and pilot gate: the operator-held main HTML snapshot contains
nine rendered scope entries (the earlier 4/9 count in Hermes was wrong), but the
snapshot is dated 2025-10-01 and is not current authorization evidence. The live
program must be checked by the operator before external scanning. `scope check`
now supports offline candidate batches with `--check-file --require-all`; see
[scope validation](scope-validation.md). No external scan has been run in this
continuation.

The batch scope CLI is covered by tests and `make verify` passed after this
change (69/69 corpus plus all readiness fixtures). The candidate file must be
operator-prepared and private; a successful local policy check is not evidence of
authorization.

Operating-readiness work landed on top of the OAST/DOM SAST checkpoint:

- **TLS**: default verification; `--tls-ca FILE` replaces roots for the scan,
  `--tls-insecure` disables verification with a warning. Both apply to tool egress
  via the gateway, are recorded as `tls_custom_ca` / `tls_verification_disabled`
  in `result.json` and add a `tls` issue. Untrusted peers fail closed.
- **Pipeline**: `--fail-on none|verified|any` persists results first, then exits
  non-zero when the class is reached; observations never trip it.
- **Distribution**: `VERSION`, ldflags stamping (`anubis version --json`),
  `make release` → `dist/anubis_<version>_linux_amd64.tar.gz` + `SHA256SUMS`,
  MIT `LICENSE`, clean-extract smoke test.
- **Realistic-network tests**: `internal/scan/realism_test.go` (self-signed TLS,
  redirect scope, 429/Retry-After, truncation, gzip, WAF 403, hanging handler,
  gateway trust inheritance).
- **Docs**: `docs/operations.md` runbook and `docs/readiness.md` go/no-go matrix;
  README status is "supervised beta".

Verified: `make check` (vet + race) green, benchmark 69/69, `make verify` →
`all readiness gates passed` (now including the release artifact), TLS lab
end-to-end, and `--fail-on verified` exiting 1 with a persisted result. No external
target was contacted. Read [readiness](readiness.md) §3 before promising a client
anything: verified-XSS, public OAST provider, minified-bundle taint, JSON API
discovery, authentication automation and real-app FP/FN rates remain open.

## Prior checkpoint — 2026-11-02 (OAST end-to-end, classic-script fixtures)

OAST now has three separated roles and an end-to-end loopback proof. New
`internal/oast` package: 128-bit tokens bound to scan id / request context id /
method / parameter with an expiry window, a loopback-only bounded collector that
stores only method, path prefix, query key names, peer and timestamp, correlation
that aggregates duplicates and separates unknown/expired/outside-window hits, and
private registry/hit files (0600, schema 1). Engine: request-file `oast_probe`
(query/form name or JSON pointer, one scalar placeholder, never combined with other
wordlist checks), flags `--oast-callback`/`--oast-hits`/`--oast-wait`, registry at
`artifacts/<scan>/oast-registry.json`, `result.json.oast` accounting. CLI:
`oast serve` (collector only) and `oast correlate` (verdict only). Matches are
`potential` leads only; nothing is promoted to `verified`.

Evidence: `python3 scripts/train-oast-ssrf.py` — positive scan
`c29f63023d5555c01769feec` (11 requests, 1 matched token, 1 potential), control
`eba01c5606b413e0ef94e748` (0 findings), standalone correlate reproduced the result,
registry 0600, collector summary free of credential material. Summary:
`anubis-data/training/20261102T004922-oast-ssrf/summary.json`. Public providers,
public callback routing and SSRF impact remain unproven; the Docker labs are on an
`internal` network with no host route, so the target-side proof uses a loopback
fixture. Architecture: [architecture.md](architecture.md#oast-boundary-collection-injection-correlation).

DOM SAST gained the missing classic-script fixtures: four adapter tests (rules fire
after the fallback with script-mode positions; mixed module syntax plus `with` stays
partial; empty/failed/garbage fallback stays partial; cancellation stops the run and
stays a coverage gap) and `legacy-sink.js`/`legacy-safe.js` in
`scripts/train-dom-sast.py`. Real-tool scan `9a067f3b320530f7fd47e73a`: stage
completed, `input_count=4`, one potential on each unsafe file, none on the controls.

Minified-bundle evaluation: Semgrep 1.183.0 fails to parse Juice Shop `main.js`
(1,242,633 B) with code 3 and zero results (a 180 s timeout does not help) while the
pinned ESLint DOM SAST stage parsed the same asset and emitted seven sink leads
(scan `1c4b98c9f4ee486493695a53`). Semgrep coverage stays `partial`; no verdict
promotion. See [dom-sast.md](dom-sast.md).

JSON API lesson: the VulnerableApp positive/prepared pair was re-run with API
assertions (scan `c321c5a082b19cb40724516e`): one `verified` error-based SQLi on the
positive, zero on the prepared control, `application/json` recorded, JSON echo never
promoted. Because Anubis sends a browser-like `Accept` header, the vulnerable
endpoint returns an HTML error page for marker probes; that reflection stays a
`potential` lead. bWAPP `sqli_1.php` at `security_level=high` is not a valid SQLi
negative control (identical empty results), so it is not used.

`make check` (vet + full race suite, including the new package), build and the
69-case benchmark passed. Browser XSS (TODO §5) remains optional and unimplemented.

## Prior checkpoint — 2026-11-02 (DOM SAST parser fallback)

DOM SAST parser follow-up: the known DVWA `dvwaPage.js` failure was caused by
parsing classic script as a strict ES module (`with` statement). A separately
hash-pinned classic-script config is now selected only after this specific ESLint
diagnostic; only affected files are rerun. Other parse failures still make the
stage partial. Adapter/toolchain tests, `make check`, and `make build` passed.
Authenticated seven-app SAST replay completed all seven DOM stages with unchanged
sink-lead counts; scan results remain partial for other bounded coverage. Summary:
`anubis-data/training/20261102T001026-dom-sast-seven/summary.json`. Technical
handoff: [dom-sast.md](dom-sast.md). This work is currently uncommitted.

Added opt-in `--api-catalog`: four conventional OpenAPI/Swagger paths per
included origin, GET-only, scope-checked and under the shared request budget.
Only recognized JSON catalogs are indexed; writes and parameterized operations
remain ineligible. Synthetic tests, full race suite/build and seven-app loopback
sweep passed. No lab app exposed a catalog; see matrix and summary
`anubis-data/training/20261101T235947-api-catalog-seven`. This leaves a positive
app-level catalog lesson as a gap. Source checkpoint: `e525faa`.

## Prior checkpoint — 2026-11-01

Latest scanner change classifies request markers echoed in JSON/non-HTML responses
as info observations; raw HTML reflection remains potential. Synthetic JSON echo and
patched no-echo controls pass, with `apiKey` canary redacted. Race suite/build and
69-case benchmark pass; all seven Docker lab seeds reached after the change (all
partial). Summary artifacts are in `anubis-data/training/api-json-echo-20261101.json`
and `anubis-data/training/20261101T235158-curriculum`. This does not provide an
app-level JSON API positive/patched pair; API input fuzzing and authenticated method
discovery remain off. The OpenAPI catalog path-discovery sweep is documented above.
Latest OpenAPI checkpoint is `e525faa`; DOM SAST parser follow-up and handoff are
in the current uncommitted changes.

Managed DOM sink SAST is implemented: ESLint 10.14.0 plus
Mozilla `eslint-plugin-no-unsanitized` 4.1.5, pinned lock/config hashes, user-local
Node/npm install, and a separate scan stage. It emits `potential` sink leads only;
parser/size gaps are `partial`, and missing JS is `skipped`. Fresh install into a
temporary data home succeeded without sudo; `tools status` detected `v10.14.0`.
`python3 scripts/train-dom-sast.py` passed the vulnerable/patched fixture. The
authenticated seven-lab replay is recorded in `docs/lab-coverage-matrix.md` and
`docs/progress.md`; its original DVWA parser gap is superseded by the classic-script
fallback documented above. Full race checks, build and the
67-case benchmark and fresh-install check passed. Code checkpoint `23d2e45`.
Latest toolchain fix is `f6ee18e`; DOM signal triage docs are `3d0100a`. The working
tree was clean after those commits; check again before continuing in case the
operator has made new edits.

The latest toolchain follow-up fixes a probe hazard discovered during the review:
legacy Dalfox interprets `dalfox version` as a target and tries DNS. Current code
uses `--version`, then a validated help-only fallback for legacy builds. Regression
tests cover both generations and ensure no positional target is invoked. Preserve
this no-network probe behavior when changing tool doctor or install logic.

The normal managed scanner plan was replayed across all seven Docker labs by
`scripts/train-tools-seven.py`, latest summary
`anubis-data/training/20261101T232913-tools-seven/summary.json`. The profile is
1 thread/1 rps/90 requests per app with tool updates disabled; all seven results
were partial and below cap. Cookie leak checks passed. DVWA DOM SAST surfaced its
known fatal parser gap as stage `partial`; VulnNodeApp repeated a known verified
SQLi, not a new assessment result. `make check` passed. Nuclei's fallback template
digest remains recorded on every run. Prior code checkpoint `f5903f0` added this
provenance; docs for the repeated replay are currently being recorded.

SecLists guidance is already implemented and documented in
[`architecture.md`](architecture.md#wordlist-and-payload-provenance): curated
immutable corpus entries, user-local install and hash verification, explicit
per-check selection, deterministic filtering, hard request caps, provenance, and
lab controls. Credential brute force/password spraying remain outside scope; do not
interpret an upstream directory named “bruteforce” as permission to guess logins.

Fresh-install check: as UID 1000, `tools install all` succeeded in a clean mode-0700
home without sudo; all 10 tools were detected and every home entry remained UID-1000
owned. Summary: `anubis-data/training/fresh-install-20261101.json`. The install
needed network access and used about 791 MB; this is not cross-OS/offline portability
evidence.

First normal scan from a separate empty home also auto-installed the selected plan
dependencies and updated the Nuclei snapshot (14,126 files, digest in the lab
matrix). Loopback Juice Shop scan `5ccd897e838de212ee34a08e` used 20/30 requests
and stayed partial; the temporary 877 MB home was removed. Summary:
`anubis-data/training/first-run-auto-update-20261101.json`.

Next priorities: continue the unchecked API lessons only where a reversible request
and a positive/patched control exist. The DOM SAST replay's manual triage found
third-party and application-code sink leads, but did not establish exploitability or
an FP rate; see the lab matrix. OAST provider/callback-to-request correlation and
browser execution remain open. Do not claim real-world readiness from local lab
counts, and do not test an external target without the operator providing its
explicit authorized scope.

## Prior checkpoints

Checkpoint `63b9953` fixes Semgrep stage fingerprint metadata to derive
`max-target-bytes` from the adapter's 4 MiB setting instead of the stale 1,000,000
value; focused regression and full race/check, build, benchmark passed. A temporary
ESLint 10.14.0 + Mozilla `no-unsanitized` 4.1.5 evaluation parsed the large Juice
Shop bundle and produced seven sink warnings, but does not prove taint flow. Next
integrate only as potential evidence, with managed npm installation and seven-app
positive/patched calibration. Source bundle and temp npm tree were removed.

Latest scanner checkpoint `1bcabb8` corrects the managed Dalfox doctor/status probe
to use its `version` subcommand; `tools status` now reports Dalfox detected. Focused
regression, `make check` and build pass. No target traffic occurred.

Latest OAST checkpoint `12d5c0f` adds exact `full-id` matching from collected events to
the payload file generated by that same listener session. The private summary
records a 1-based payload index and matched/generated counts, with payload file and
line bounds. This does not map an event to a scan/request or establish a finding.
Fake-client tests pass; no provider or target was contacted. Scanner checkpoint
`4af1dd9` raises Semgrep's per-file target limit to 4 MiB (under the global 16 MiB
JS budget), allowing Juice Shop's 1.24 MB `main.js` to reach analysis; Semgrep
1.183.0 still reports a syntax error (code 3, zero results). `--no-strict` and
`--experimental` do not resolve it, so coverage remains partial. Next assess a
supported parser update or independent deterministic JS analyzer with positive and
patched controls. See current progress and checkpoints for validation details.

Latest scanner checkpoint `60936fd` extends explicitly supplied JSON POST analysis
to nested object/array scalar leaves (RFC 6901), capped at 16 leaves and 8 levels.
It also fixes a reproduced leak of a sensitive JSON sibling into generated curl
PoCs; short tokens are redacted structurally. Full race/check, build, 67-case
benchmark and seven-app curriculum passed; summary
`20261101T213225-curriculum` reached all seeds in 688 requests, all partial. There
is no current lab with a safe nested-JSON positive/patched pair, so treat the new
behavior as engine-fixture coverage only. See [progress](progress.md),
[checkpoints](checkpoints.md), and [developer TODO](developer-todo.md).

Previous source-map checkpoint `d1ba21a` added bounded Semgrep analysis of inline JavaScript
from verified source maps. VulnNodeApp vendor-map negative and a vulnerable/patched
loopback XSS source-map pair passed; the fixture produced one `potential` and no
patched finding, with source-text leak checks passing. Reproduction after the
checkpoint: scan `fab41ba913474037b67b82ee`, 9 requests, 4 Semgrep inputs, one
potential, zero patched findings. Seven-app curriculum
`20261101T211106-curriculum` reached all 7 seeds (688 requests, all partial),
benchmark 67/67, `make check`, and build passed. Juice Shop's 1.24 MB bundle is
still a Semgrep coverage gap.

Read-only Juice Shop API inventory scan `d40f6db075293ebe0607f3f8` fetched
`/api/Challenges` once (JSON 200), with zero input surfaces/findings and `verify=0`.
This is transport/discovery evidence only; Anubis does not guess JSON fields as
fuzzable inputs, and this is not a clean API security result. The paired query API
scan `08f6124406dd1cc4d4777212` tested `/rest/products/search?q=anubis` in 6
requests and reproduced one controlled `verified` SQLi. See
[progress](progress.md), [checkpoints](checkpoints.md), and
[lab matrix](lab-coverage-matrix.md). No external target or OAST provider was
contacted.

Earlier Semgrep coverage checkpoint `9b05d6a` classifies Semgrep coverage errors as stage `partial` rather than
`failed`; partial outputs remain non-reusable. Verified on Juice Shop
(`be98f7ffbed9ade2c8c8b91d`): 8/9 inputs analyzed, one >1 MB bundle skipped, one
chunk timeout. A seven-app Semgrep sweep is summarized privately at
`anubis-data/training/20261101T204813-semgrep-seven/summary.json` (16 inputs, 15
analyzed, zero Semgrep findings, cookie artifact search passed). See the matrix and
developer TODO; this is not a clean security conclusion.

Earlier lab replay: `20261101T204301-curriculum` reached all seven service seeds
(688 requests), with all scan statuses partial; benchmark 67/67. Resource/evidence
details and scan IDs are in [lab coverage](lab-coverage-matrix.md). Juice Shop's
large `main.js` has no source-map reference and `/main.js.map` is an SPA soft-404, so
the known Semgrep bundle limitation remains unresolved. Do not promote curriculum
counts into real-world accuracy claims.

Earlier working update: the main plan indexed the existing [SecLists
architecture](architecture.md#wordlist-and-payload-provenance): only pinned,
reviewed, bounded per-class corpora are used; credential brute force and password
spraying remain out of scope. OAST listener output has a bounded, deduplicated,
private event summary and removes its raw event stream; a fake-client integration
test passed. It does not yet prove a live provider callback or correlate callback
events to scan requests. Source commit `cacee25` is local and not pushed. No provider
or external target was contacted. `make check`
(vet + race suite), build, and focused OAST tests pass. See the latest entries in
[progress](progress.md) and [checkpoints](checkpoints.md).

Checkpoint `b793167` records each external scanner execution under `tool_runs` with
status, binary version/SHA-256, template SHA-256, requests/allowance, findings and
duration. Local Nuclei `git-config` positive/patched fixture scans are
`8dc70de8528ccaf9d741a383` / `5778d0ee24b0c31d2f9b0a53`; Dalfox cap cancellation is
`fe37e1dd436a2b34aefd2a9f`. Full checks, 67-case benchmark, and seven-app
`20261101T203244-curriculum` passed. No external target ran. The curriculum is
builtin-only; see the separate tool scans for external adapter accounting.

Checkpoint `6390db4`: reports now include both the global `tool_request_limit` and per-phase
`tool_request_limits`, rendered as actual request spend over allocated allowance.
This is exercised by unit/report tests; the seven-app builtin-only curriculum
`20261101T202423-curriculum` reached 7/7 seeds (688 requests, all partial). Benchmark
67/67, race suite and build pass. No external target ran. Remaining provenance gap:
tie each tool's exact binary/template hash and request spend together in a stage record.

Latest scanner commit `287465a`: `--tool-max-requests N` sets the absolute external-tool cap;
zero retains the one-third default. The gateway enforces it, clamps it under the
global budget/verifier reserve, shares it across phases, and stores effective
`tool_request_limit`. Unit/gateway cancellation tests pass, as do `make check`, build,
67-case benchmark, and the seven-app curriculum `20261101T202044-curriculum` (7/7
seeds; all partial). No external target ran. Check [architecture](architecture.md)
and [TODO](developer-todo.md) before changing request budget policy.

Current local checkpoint `5d43db4`: scan startup derives the toolchain set
from active phases, freezes only those binaries, and skips Nuclei template operations
when Nuclei is disabled. `--no-update` in a fresh data home makes no downloads and
reports the missing selected tool with an install hint. Seven-app curriculum
`20261101T200259-curriculum` reached all seeds (688 requests; all partial). Build,
race suite, and benchmark 67/67 pass. No external target ran.

Latest addition: SecLists is explicitly the pinned source for reviewed payload and
fuzzing corpora; Anubis owns list selection, filtering, request caps and evidence.
Credential brute-force lists remain out of scope. Anonymous Semgrep-stage resume is
implemented behind `--resume-semgrep` plus `--resume-from`. Local VulnNodeApp
parent/child passed (`c508f46f66fbc5627b9548b6` →
`266614ffd4db5fca71ac84b0`); one matching parent JS asset was reused, two child-only
assets were analyzed fresh, and combined stage lineage was persisted. Auth/stateful
contexts are rejected.
`make check`, build and the seven-app `20261101T195509-curriculum` passed (688
requests; all scans remain partial). No external target ran. Read
[tool-stage-resume.md](tool-stage-resume.md) and the first checkpoint entry before
changing this contract. Source checkpoint `7e84d8a` is local, not pushed; the working
tree is clean.

Next: inspect the remaining unchecked items in [developer TODO](developer-todo.md),
prioritize large-bundle/partial-parser SAST coverage, and continue the lab matrix.
Do not equate a partial seven-app curriculum or the Semgrep cache test with
operational readiness.

An earlier scanner change made Semgrep's 1,000,000-byte per-file limit explicit and
reports skipped JavaScript URLs with redaction. Parse errors map to asset URLs
without including raw source snippets; tagged `PartialParsing` errors report the
skipped token-range count and up to three source line/column ranges. Juice Shop scan
`f963e0694c044b67a71ae5a6` confirms the 1.24 MB main bundle remains unanalyzed;
this is a reported gap, not fixed coverage. Focused tests, build, and `make check`
passed; seven-app curriculum `20261101T193134-curriculum` reached all seeds (688
requests, all partial). That curriculum is builtin-only and does not exercise
Semgrep; the separate Juice Shop scan is the adapter integration evidence. Inspect
the matching entry in the lab matrix and TODO before continuing.
Latest code checkpoint: `9d47abd`.

Earlier docs checkpoint `2295fd1` clarified the [SecLists architecture](architecture.md)
and completed the design (not implementation) for external tool-stage recovery in
[tool-stage-resume.md](tool-stage-resume.md). Existing recovery still only restores
a sanitized GET frontier into a new builtin-only scan. The design excludes
authenticated/session-bound and POST/workflow stage reuse pending a separate secret
context design. Both docs and Semgrep changes are committed locally; nothing was pushed.

`scripts/train-seven.py` now records per-scanner wall/CPU time, peak RSS, process
I/O, stage request counts and per-service data-home bytes via Linux procfs. Latest
resource baseline: `anubis-data/training/20261101T192111-curriculum/summary.json`;
see the lab matrix for per-app figures. This measures the Anubis built-in process,
not Docker service or host-wide use. Latest checkpoint `3bcd87e`.

Latest code addition: nested JSON navigation extraction from a five-key allowlist,
with same-origin/queryless requirements and 12-level/100-link limits. Rejected
endpoint-like fields and exhausted limits are visible as coverage issues. Synthetic
engine positive/negative controls pass; no current lab supplied a positive
hypermedia body. Validation: `make check`, build, benchmark 67/67 and seven-app
curriculum `20261101T191755-curriculum` (all partial). No external target. Source
checkpoint `25c959d`.

Latest code addition: bounded OpenAPI 3/Swagger 2 catalog indexing. It follows
only same-origin, in-scope concrete GET paths without path variables; other
methods/parameterized paths are inventoried, and no request body is inferred.
Synthetic engine boundaries pass. None of the seven current labs returned a
recognized catalog, so app-level coverage is still a TODO. Validation passed:
`make check`, build, benchmark 67/67, seven-app curriculum
`20261101T190954-curriculum` (all partial). No external target. Source checkpoint
`3c54ee8`.

Latest follow-up: parameter-name discovery now normalizes only the operator-named
rotating CSRF field when comparing responses. DVWA low/impossible pair reached
exact `name`: low had one parameter lead and one built-in potential; impossible
had one lead and zero XSS potentials. Scans
`5ef7e047402e252dfd55c5ae` / `12a43ddcc8cdb475866edb83`; persistent summary
`anubis-data/training/20261101T190218-dvwa-parameter-discovery/summary.json`.
Both are partial and this is not verified XSS. Full checks and seven-app
curriculum passed (`20261101T190056-curriculum`, all partial); no external target.
Source checkpoint `f2b5f91`. Harness: `scripts/train-dvwa-parameter-discovery.py`.

Latest continuation (2026-11-01): content discovery supports exact selection
(`candidate_exact`) as well as substring selection. This lets an operator choose a
specific reviewed SecLists entry without depending on the first substring match.
Authenticated WebWolf local lesson observed `/WebWolf/files` HTTP 200 with one
candidate (scan `d0a0081fa844cd12e25bebb3`); this is not a vulnerability claim.
Validation passed: `make check`, build, 67/67 benchmark, and seven-app seed-reach
curriculum (`20261101T185533-curriculum`; all scans partial). No external target
ran. Source checkpoint `c3c4081`. See newest section in [checkpoints](checkpoints.md) and
[developer TODO](developer-todo.md).

Mulai dari [TODO developer berikutnya](developer-todo.md): urutan takeover,
baseline commands, prioritas implementasi, kriteria selesai dan checklist sebelum
serah terima. Source checkpoint terbaru tercatat di [checkpoints](checkpoints.md).
Dokumen ini melengkapi TODO dengan konteks lingkungan dan batas desain.

Current continuation (2026-11-01):
[hermes.md](hermes.md) is the latest session log: H2 error-based SQLi support now
has a VulnerableApp positive/PreparedStatement negative pair; exact H2 syntax errors
are distinguished from ordinary H2 data exceptions. Harness
`scripts/train-vulnerableapp-parameter-pair.py`, scan
`0ac3b19ed3994945d273a911` (17 requests; verified positive, no patched SQLi).
WebWolf callback receiver control also passed, but is not Anubis OAST integration.
Latest seven-app curriculum `20261101T184345-curriculum`, all seeds reached and
all scans partial. Latest source checkpoint `9693699`. No external target ran.

Prior local checkpoint `c55824c` integrated the pinned SecLists XSS alert-only
candidate as explicit `xss_payload_fuzzing`; it queues only stable raw HTML
reflection for Dalfox. Authenticated DVWA low/impossible integration passed
with one potential on low, zero leads on patched, and no session/CSRF leakage.
Validation: race suite, build, benchmark 67/67, and seven-app curriculum reached
all seeds (all scans partial; summary `20261101T154830-curriculum`; checkpoint
`c55824c`). Next continue
the open prioritized TODO; do not infer target scope or run external assessment.
Earlier continuation includes list-driven, hash-pinned SecLists
LFI canary verifier, opt-in GET content-path discovery with stable soft-404
controls, and opt-in GET parameter-name discovery routed to deterministic checks
(Juice Shop exact-`q` positive SQLi); method-aware
API coverage; managed Dalfox v3 with an explicit
scoped target mode and bounded explicit-query parameter scan (bWAPP low retained
four candidates with zero POST denials); explicit tool-budget cancellation messages;
gateway-enforced subprocess cancellation; bWAPP positive and escaped synthetic
negative control (the bWAPP high XSS case was invalid); managed Nuclei exact-template selection; bounded JSON
POST SQLi replay; duplicate explicit/form POST suppression; and the latest seven-app
curriculum. A pinned Nuclei `git-config` template was also checked against a
synthetic loopback positive/patched fixture (potential on positive, no match on
404 control); this is adapter evidence only. Semgrep's per-rule timeout is now ten
seconds; a fresh-home Juice Shop run completed with no rule timeout, and a
synthetic source-to-sink positive/patched fixture passed. One >1 MiB bundle remains
skipped. The earlier SQL
injection verifier, disclosure probes, workflow/form hardening and historical
private program integration remain in that log.
[.env retrieval](architecture.md) is now classified as an info observation until
the operator confirms sensitive live values. Latest seven-app curriculum after
that change: `anubis-data/training/20261101T052309-curriculum/summary.json`; 67-case
corpus and `make build check` passed.
[lab-coverage-matrix.md](lab-coverage-matrix.md) records per-module expected versus
observed behaviour, scan IDs and gaps; it supersedes the older aggregate tables for
current detector claims.

Latest local training added an authenticated VulnNodeApp POST XSS pair. The raw
`/reflected-xss` route produced one potential lead and sanitizer route
`/xss-exercise` produced none (scan `a61c80965874f96314b31852`, 46 requests at 1
rps). It also corrected input-surface metadata for explicitly authorized POST
forms. Reproduce with `python3 scripts/train-vulnnode-xss-pair.py`; no external
target was used. See the latest Hermes entry and lab matrix. Next: run the full
`make check`/build, benchmark, and seven-app curriculum have passed against this
code (`20261101T151951-curriculum`, all seven seeds reached, scans partial). Next,
continue endpoint-specific controls and design nonce-aware Dalfox support.
External-tool POSTs now require an operator-authorized exact action, one discovered
non-sensitive form schema and only its urlencoded field names. If a page has
multiple forms sharing the same action, the crawler records a gap and does not
auto-submit; use a private request-file entry for the specific body.
[provenance-workflow-resume.md](provenance-workflow-resume.md) documents the earlier
features, schema compatibility, measured runs and remaining acceptance work.
[Reference review](reference-review.md) records read-only THORN/BLACK-RECON
analysis; no reference source was copied or executed. Source maps are observations;
historical verified counts must not be reused as current vulnerability metrics.

Latest change: `parameter-special-chars` is a pinned SecLists low-impact, opt-in
single-character GET parameter fuzzer. Stable response differences are leads only;
the Juice Shop `<` candidate queued the built-in SQLi verifier, which independently
confirmed the known issue. Full race suite and seven-app curriculum passed at
`20261101T053614-curriculum`; see [progress](progress.md) and
[lab matrix](lab-coverage-matrix.md). To replay, run
`anubis wordlists install parameter-special-chars`, then
`python3 scripts/train-seven.py`. The new mode is limited to one named scalar GET
parameter and up to 25 candidates. Additional paired XSS coverage remains open.
Do not treat no-lead as a clean scan.

Dalfox verifier integration is now implemented with
`parameter_fuzzing.verifier=dalfox`: only a stable HTML lead is queued, and Dalfox
v3 receives only the selected parameter. Authenticated bWAPP harness
`python3 scripts/train-parameter-dalfox.py` passed on loopback port 38106 with one
worker/1 rps; scan `e7724c9b20403a54a35e92b7` produced one potential on `firstname`
after five gateway requests and passed cookie-leak checks. Engine tests cover both
constant and HTML-escaped patched responses; the escaped case caught/fixed raw `<`
normalization that altered HTML tag syntax. A DVWA low/impossible fuzzer pair has
now passed; see the latest follow-up below. The seven-lab run is
`anubis-data/training/20261101T150021-curriculum/summary.json`. Full race checks
and the 67-case corpus passed. This does not authorize an external target; keep
following the TODO and explicit scope gate.

Latest follow-up adds token refresh to parameter fuzzing. Replay the authenticated
DVWA raw/escaped pair with `python3 scripts/train-parameter-dvwa-xss.py`: low scan
`cbe8099b572180dc930b4ea9` produced one stable lead, impossible scan
`92f6eeaf66dd3c6d095f8da2` produced none with a fresh token for each request. This
is fuzzer signal calibration; neither scan asserts XSS. Token-aware Dalfox is now
supported through exact route bindings: `python3 scripts/train-token-dalfox.py`
passed on loopback with scan `a30b972191405fb26bb3c0e7`, 9 tool requests and one
potential candidate. Its lab limitation is documented: DVWA's low XSS route does
not enforce the token; gateway unit tests prove fresh replacement at each bound
request. Latest seven-app curriculum after this change:
`anubis-data/training/20261101T153450-curriculum/summary.json`; all seeds reached,
all scans partial. See [Hermes](hermes.md) and the
[coverage matrix](lab-coverage-matrix.md).

Read this first, then [progress](progress.md), the latest session log
[hermes](hermes.md), [plan](anubis-plan.md), [architecture](architecture.md), and
the latest [checkpoint](checkpoints.md). The README is the operator entrypoint.
Keep those documents synchronized when behavior changes. A completed development
checkpoint is not a resumable scan.

Latest tested SecLists features: install the pinned LFI, content-path or parameter
list with `wordlists install <ID>`. Content and parameter discovery only run from
explicit request-file entries. For parameter discovery, use a GET URL (including any required static control
query), one `candidate_exact` or `candidate_contains` filter, and `max_candidates`
(1..25). Static GET controls are preserved; candidate-name collisions are skipped.
Use a safe `candidate_value` when a default marker would make a typed baseline
invalid. The baseline and candidates repeat for stability; only the discovered
parameter is sent to built-in GET checks, and it remains a lead unless a verifier
establishes a result.
See [README](../README.md) and [architecture](architecture.md) for the contracts.
The bounded seven-lab lesson can be replayed with
`python3 scripts/train-parameter-discovery.py`; it uses local fixture services and
keeps each run under `anubis-data/training/` (ignored by Git). Authenticated positive
controls can be replayed with `python3 scripts/train-parameter-authenticated.py`; it
obtains fixture cookies in the harness and checks that cookie values do not enter
CLI output or artifacts. The local WebWolf receiver control can be replayed with
`python3 scripts/test-webwolf-callback.py`; it sends one loopback callback with a unique
nonce and checks the authenticated inbox. This does not exercise target-originated OAST. WebGoat SQLi POST lesson: `python3 scripts/train-webgoat-sqli.py`;
it uses a read-only lesson SELECT and asserts one potential differential, not verified.

For LFI canary verification, install the pinned list with
`wordlists install lfi-path-test`, then explicitly select it in a private request
file using endpoint, parameter, `candidate_contains`, `max_candidates` (1..25), and
an operator-provided marker. Read [README](../README.md) and the architecture section
for the JSON contract. It never runs against crawler-discovered parameters. On the
local VulnNodeApp fixture the marker repeated after four of twelve selected
candidates; evidence stores only a potential finding and list/hash/candidate counts.
The scan must remain partial when coverage issues exist. Wordlist jobs now use
round-robin scheduling. Latest verifier changes and remaining gaps are listed in
[progress](progress.md) and the [developer TODO](developer-todo.md). In particular,
Dalfox output stays potential pending pentester reproduction; no browser was run.
Do not run the external program check until the full current program scope has been
explicitly verified; the prior wildcard measurement is historical only.

## Product contract

- Local Go CLI, deterministic runtime, zero AI tokens. SQLite and Markdown/JSON
  evidence, optional read-only loopback UI. Linux is the implemented platform.
- Anubis assists the pentester. The human reproduces findings, determines impact,
  takes screenshots, and writes/submits reports. Reflection is not verified XSS.
- Assessment accepts operator-supplied sessions (`-H` / `--headers-file`). Login,
  cookie/token acquisition and refresh stay outside the engine. Never persist
  credentials or pass them in scanner subprocess arguments/environment.
- Explicit URL origins authorize header injection; wildcard discovery alone
  does not. Scope/OOS, DNS pinning, rate/concurrency, retry, GET/side-effect rules
  and total request budgets apply at the HTTP boundary and tool gateway.
- No sudo for scans or tool installs. Do not install global dependencies or
  replace binaries used by other projects. Docker access is for local labs.
- Treat missing capabilities, access failures and resource limits as coverage
  gaps. Synthetic TP/FP/FN results describe only their labelled corpus.

## Reproduce the development environment

```sh
make build
make test
make check
./bin/anubis --home ./anubis-data lab benchmark
make verify          # all readiness gates in one command (loopback only)
```

Build prerequisites: Go 1.24+ and a C compiler for the SQLite driver. This host
has Go 1.26.5. If cache permissions require the existing local cache layout:

```sh
export GOPATH=/tmp/anubis-go
export GOMODCACHE=/home/aberama/go/pkg/mod
export GOCACHE=/tmp/anubis-go-cache
```

The absolute cache path is host-specific, not a product requirement. Use a normal
writable Go cache on another machine. Python 3 is used by lab scripts and the
Semgrep venv installer. Docker/Compose is optional for the core regression suite.

## Lab environment

Compose project: `anubis-labs`, file: `lab/docker/compose.yaml`. Only `edge`
publishes loopback ports; apps/databases remain on the internal network.

| Application | Entrypoint | Fixture login |
| --- | --- | --- |
| Juice Shop | `http://127.0.0.1:38101/` | Not required for baseline |
| DVWA | `http://127.0.0.1:38102/login.php` | `admin` / `password` |
| VulnerableApp | `http://127.0.0.1:38103/VulnerableApp/` | Module-specific |
| WebGoat | `http://127.0.0.1:38104/WebGoat/login` | Existing host account; do not recreate |
| WebWolf | `http://127.0.0.1:38105/WebWolf/login` | Companion to WebGoat |
| bWAPP | `http://127.0.0.1:38106/login.php` | `bee` / `bug` |
| VulnNodeApp | `http://127.0.0.1:38107/` | `fixture@example.invalid` / `labpass` |

These credentials are deliberately public local fixtures. Real session headers
belong in private files, never these documents. The operator registered WebGoat
manually; obtain the account/session from the operator if needed. Its image
healthcheck lacks curl, so Docker reports unhealthy while the login page works.
Do not recreate WebGoat to fix that flag and lose its account state.

VulnNodeApp checkout is ignored and must be cloned on a fresh machine; see
[Docker instructions](docker-lab-todo.md). Compose uses the lab-owned corrected
Dockerfile. Source revision tested: `3393db1ae7813128067c8d243985b9cef57abcb1`.
VulnNode database fixtures run only on a fresh volume. bWAPP was initialized once.
Do not reset databases, run `down -v`, prune images, or change other host services.

## Evidence and operational caveats

- `anubis-data/` and `lab/docker/results/` contain local evidence and are ignored.
  Checkpoint records reference paths/IDs; those artifacts need a separate private
  transfer if a new developer needs them. Git alone does not include toolchains,
  Docker images, databases, session headers or private program material.
- Managed tools are per data-home. In `anubis-data`, all nine registered binaries
  are detected: Subfinder, dnsx, httpx, Katana, Nuclei, Dalfox, Semgrep, sqlmap and
  Interactsh client. Nuclei v3.11.1 has a 14,126-file / 73 MB hash-locked template
  snapshot. `anubis-data/managed-lab` has a separate inventory. Run `doctor` in the
  selected home before scans; scan artifacts record the exact tool/template locks.
- Nuclei training scan `81e6445ca73baeb91f9e1c28` on DVWA's login path was partial
  after the per-tool budget; 15 POST attempts were stopped by the method policy.
  Use `--skip-nuclei` when reserving budget for an explicit verifier.
  A second scan, Juice Shop `01254e7503f6c955f0ab89e1`, spent 100 bounded Nuclei
  requests and 9 built-in requests; 27 POST, 2 HEAD and one out-of-scope CONNECT
  were blocked. A later narrow selection of `owasp-juice-shop-detect` matched the
  Juice Shop title in one request and did not match DVWA's login page in one
  request (`38e31cf45b02fccd018765be` / `c37d1f76100a67d3ff14a48c`). A safe exact
  `git-config` template also passed one synthetic positive/patched fixture pair;
  broader vulnerability-template efficacy is not established.
- Raw API tools must honor the gateway; it is not an OS egress sandbox. Avoid
  treating the registry as permission to run arbitrary binaries/templates.
- Scan interruption persists partial results and stale-running recovery exists.
  Sanitized GET frontier checkpoints now support `scan --resume-from ID` into a
  new builtin-only scan. Re-supply sessions. No POST/workflow/tool-stage replay;
  see the recovery guide for caps, redacted tasks and failure semantics.
- SQLite schema is now 4; migrations preserve endpoint method/context and IDs,
  and live progress is stored separately from result checkpoints.
  Old binaries supporting schema 2 reject this database. Back up private data
  separately before exchanging binaries.
- Private program exports are excluded through local Git configuration; operator
  input under `lab/target` is ignored by the repository. No live bug-bounty
  assessment is a default lab step.

## Verdict discipline

A detector may create a verified finding only with a positive signature, a control
request that behaves differently (soft-404, relative-value control) and a repeated
identical observation. Everything else stays potential or observation. HTTP 200
login pages, DB-failure bodies and non-2xx seeds are coverage gaps, not clean
results and not findings. Disclosed file bodies and credential values must never
be reproduced in evidence; corpus canaries (`ForbidInResult`) enforce that.
Verification traffic has its own budget class: if `verify=0` in
`requests_by_stage`, the built-in checks never ran and the scan's silence means
nothing.

## How to continue

### Shared tools (2026-11-04)

`ANUBIS_HOME` now isolates assessment data only. Managed binaries, templates and
language dependencies resolve from the shared user tool home
`$XDG_DATA_HOME/anubis/tools` (default `~/.local/share/anubis/tools`), overridable
with absolute `ANUBIS_TOOL_HOME`. Scans pin immutable version paths in memory,
validate hashes and record provenance; they do not create per-scan binary links
or copies. Existing tool directories under custom homes are ignored by the code.
After operator authorization, the unused stores at `anubis-data/tools`,
`anubis-data/managed-lab/tools` and
`anubis-data/training/clean-install-20261101/tools` plus all 818 legacy artifact
toolchain snapshots were removed. Reports and other artifact content were
preserved; the shared tool home remains at `~/.local/share/anubis/tools`.

Follow the next tasks in [progress](progress.md), keeping positive and patched
controls for every detector change. Run bounded lab checks; HTTP 200 alone does
not establish a valid login or even a working app (bWAPP returned a DB error with
200 before setup; VulnNodeApp renders its login form with 200 on protected URLs).
Record expected vs observed behavior and access/method/browser gaps separately
from detector FN. Update docs, run checks, then create a local Git checkpoint.
Do not push/publish without an explicit request.

## WPScan integration checkpoint — 2026-11-02

WPScan was added after the scope-preflight checkpoint. `--wpscan` is opt-in;
`--wpscan-apikey` / `WPSCAN_API_TOKEN` enables its vulnerability API checks. Ruby
>=3.3 + RubyGems are host prerequisites, but the official WPScan gem and data
cache live under the selected Anubis home and install/update without sudo. The
adapter limits scanning to five observed in-scope concrete origins, passive
checks, one thread, target gateway and shared rate/request limits. It does not
forward Anubis authentication headers or cookie sessions. API traffic bypasses
the target gateway and discloses component/version data to WPScan; operator consent
and upstream license review are required. Findings are `potential` advisories or
`observation` records, never verified. Details and limitations are in README and
[architecture](architecture.md).

Validation: `go test ./internal/adapters ./internal/cli ./internal/toolchain ./internal/scan`
passed. Local loopback fixture scan `f59813f85f84d22b87ebb21c` with WPScan 4.2.0
completed: 5 target-tool requests, 4 observations, zero potentials, no API token.
This proves the managed local database and gateway path work, not real WordPress
coverage or advisory accuracy. No external target was contacted. Remaining WPScan
work: repeat on a dedicated WordPress positive/patched fixture, test API-key flow
only with an operator-provided key, and design authenticated-session forwarding
before implementing it.
