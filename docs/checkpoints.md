# Development checkpoints

## 2026-12-08 — content-discovery soft-404 response shape

Normalized weekday/month/UTC timestamps in content-discovery response signatures
so two dynamic HTML not-found controls can be compared. Tests cover signature
stability without hiding changed content and a mocked scan with one soft-404
candidate plus one real route. `go test ./...` and `git diff --check` passed. No
live lab replay or external assessment was run for this focused change.

## 2026-12-08 — discovery and Nuclei failure recovery

Katana/Subfinder preserve complete captured scoped discovery after failed
executions; Nuclei now does the same for potential findings. Failed output tails
are discarded, and the execution error remains visible alongside usable results.
Subprocess fixtures exercise imported managed executables, real runner/audit
handling, off-scope filtering, cut records, exit 7 and stderr retention. Adapter
and CLI race tests passed. Full `make verify` passed with 69/69 corpus cases,
release, hard-kill/resume, DOM SAST and OAST controls. This gate also covers the
recent required-header metadata and curl reproduction changes. Raw findings
remain unverified until independently reproduced; recovery is limited to captured
records. No external assessment was run.

## 2026-12-07 — incremental scan UI and seven-app verification

The scan detail UI no longer uses a 3-second meta refresh. Same-origin polling
updates status, section headings, and section bodies while preserving each
dropdown DOM node and its current open/closed state. State restoration is keyed by
stable section names. Added `connect-src 'self'` to the restrictive CSP to permit
the polling request. Validation: `go test ./internal/webui`; Chromium against an
active loopback Juice Shop scan confirmed a closed progress dropdown remained
closed, and status advanced from `running` to `partial`; `make verify` passed after
the source change (69 labelled cases, race suite, release, hard-kill resume, DOM
SAST and OAST fixtures).

Both local seven-app harnesses ran. Builtin curriculum reached all seven apps in
688 total requests; tool-enabled replay reached all seven in the explicit
90-request/app profile without tool/template updates. Scan IDs, findings, tool
versions and issue details are in `docs/lab-coverage-matrix.md`; private raw
artifacts remain under ignored `anubis-data/`. All integrated tool runs were
`partial` by design of the bounded harness. These results do not establish
production FP/FN or maximum-scan coverage.

An isolated scope-gateway probe recorded Katana attempting a denied
`http://burpsuite/` URL absent from fixture HTML. Source review found Katana
v1.8.0 calls its proxy helper to detect Burp, which sends that exact URL through
the configured proxy. The gateway now intercepts this exact Katana-only
preflight locally, without upstream access or target scope/coverage issue. A
regression test checks that the upstream transport is untouched and that
near-matching off-scope URLs retain ordinary denial behavior. See the tagged
[Katana source](https://github.com/projectdiscovery/katana/blob/v1.8.0/pkg/engine/common/http.go)
and [proxy helper](https://github.com/projectdiscovery/utils/blob/v0.11.6/proxy/burp.go).
The CLI now gives the primary crawler gateway the `katana` identity; an actual
Juice Shop scan with managed Katana v1.8.0 completed crawling (10 proxied requests,
9 discovered URLs) with no Burp-probe issue. The overall scan was cancelled at
the explicitly supplied 60-second duration during SAST, so this only validates
the crawler/scope regression. `go test ./internal/cli ./internal/scan`, the
targeted run, and full `make verify` passed after the CLI wiring change. No
external assessment was performed; the private program snapshot remains stale.

## 2026-11-04 — shared toolchain, version-pinned scans

Changed `ANUBIS_HOME` to select assessment data only. Managed binaries, language
dependencies and Nuclei templates now use the shared per-user
`$XDG_DATA_HOME/anubis/tools` path, with an absolute `ANUBIS_TOOL_HOME` override.
Scan startup pins selected immutable version directories, validates manifest and
hash, and records version/digest in result provenance. Removed the per-scan
hard-link snapshot code and create the scan artifact workspace explicitly.
At implementation time, old custom-home data was not changed. After operator
authorization, three redundant tool stores and 818 old artifact toolchain
directories were removed; reports and other artifact contents were retained.
Four
separate physical Nuclei installs with identical SHA-256 were identified; this
change directs future scans to the shared store. `go test ./...` and full
`make verify` pass, including DOM SAST/OAST.
Recorded as a local Git checkpoint; not pushed.

## 2026-11-02 — request-count cap is opt-in

Default `--max-requests` is now unlimited; removed `--tool-max-requests` so there
is one intuitive request-count control. Supplying `--max-requests N` caps the
combined requests across all scan stages and preserves a verifier tail. With it
omitted, request count itself does not stop crawling or tools. RPS and scope
still apply; duration and crawler limits are independently opt-in. CLI and reports say `unlimited` when no
cap is set. Regression tests cover default-unlimited and explicit-cap behavior.
Focused tests and `make verify` passed.

## 2026-11-02 — time and crawler limits are opt-in

`--duration`, `--max-pages`, and `--depth` now default to zero/unlimited. When
specified, these flags add a time, built-in crawler page count, or followed-link
hop limit. Depth is unrelated to directory fuzzing. Page-cap exhaustion records a
coverage issue and makes the scan partial. A local crawler regression fixture
covers unlimited and explicitly bounded behavior. Katana uses the same optional
depth, follows the scan context for cancellation/deadline, and has no default
30-second duration or 1,000-endpoint cutoff. `make verify` passed all readiness
gates.

## 2026-11-02 — Subfinder and tool runtime defaults

Removed Subfinder's 1,000 URL-seed cap and added deduplication. The message was
unrelated to `--max-requests`; it was generated after roughly 500 hosts were
expanded into HTTP/HTTPS seeds. Scan-time tool and SAST subprocesses now follow the
scan context without a hidden three-minute timeout. `--rate` remains a pace, not a
request-count quota. Captured tool output still has a memory bound and fails
explicitly if truncated. Focused adapter/runner tests and `make verify` passed all
readiness gates.

## 2026-11-02 — Nuclei always broad by default, fail closed without templates

Documented and tested the actual selection contract: absent explicit
`--nuclei-template-id`, Anubis passes the full managed HTTP template directory to
Nuclei; target technology does not filter template IDs. HTTP CVE/generic templates
are included from that snapshot. HTTP-only, disabled OAST, and exclusions for
`dos`, `fuzz`, `bruteforce`, and `intrusive` remain intentional safety boundaries.
The narrow template-ID selector remains opt-in.

Removed a silent one-template Git HEAD fallback when no managed snapshot exists.
Anubis now records a coverage issue and skips Nuclei, with instructions to update
the snapshot. The supplied private program output's template hash (`ed8b…`) is not the old
fallback hash (`a3cee0…`), so it used the managed corpus, but Nuclei was stopped at
its old 55-request quota. Focused adapter/CLI tests and `make verify` passed; no
external targets were contacted.

## 2026-11-02 — shared external-tool request pool (superseded by opt-in global cap)

This earlier checkpoint removed per-tool shares, but retained a global
`--max-requests` default. The newer checkpoint above also removes that default:
request count is unlimited unless `--max-requests N` is explicitly supplied.
Focused scan/CLI/report tests and `make verify` pass, including vet/race, 69-case
corpus, release, checkpoint/resume, DOM SAST and OAST gates. No external target was
contacted.

## 2026-11-02 — bounded content discovery and parallel tool execution

Implemented opt-in SecLists hidden-path checks (`--content-discovery`), capped to
25 candidates across five concrete roots with two soft-404 controls and no recursive
wordlist replay. It overlaps the built-in crawl on the guarded shared fetcher.
Optional WPScan now runs concurrently with crawl using its default detection mode,
single thread, bounded pacing and `vp,dbe,u,vt` enumeration. Post-crawl Nuclei,
Dalfox and SQLmap have separate gateway listeners and fixed per-tool shares of the
shared request budget.

Implemented `--sqlmap-auto`: after crawl, select at most one deterministically
ordered in-scope GET endpoint with a single non-sensitive query value. POST body
selection stays manual. Local Juice Shop E2E scan `19915cf73ce3086c8c6a84e4`
selected `/rest/products/search?q=test`; SQLmap reached its assigned 26-request
cap and was cleanly cancelled; no SQLmap finding. The scan was partial and no
external target was contacted. `make verify` passed, including vet/race, 69-case
corpus, release, checkpoint/resume, DOM SAST and OAST fixtures.

Added [deduplication review](deduplication.md), architecture comparison with
Thorn's tech-aware Nuclei strategy, and developer TODO/handoff updates. Safe fetch
deduplication remains exact; query-shape grouping is reporting-only. Anubis's broad
default HTTP Nuclei run is less targeted than Thorn's technology-mapped scan; a
reviewed mapping planner remains a follow-up. WPScan is missing on this host, so
its live installation/API-key path was not exercised.
Implementation checkpoint: `a29c33a`.

## 2026-11-02 — offline batch scope preflight

`scope check` now accepts `--check-file` (one candidate URL per line) and
`--require-all`. It emits a JSON decision per candidate and returns non-zero if any
candidate fails the include/OOS policy; no network requests are made. CLI tests
cover an allowed origin, an explicit exclusion and an outside hostname. Added a
private-program scope review and first-pilot procedure. Corrected the Hermes
snapshot count: main local private program HTML has nine rendered entries, but it is
dated 2025-10-01 and is not live authorization evidence. `make verify` passed after
the code/doc changes. No external target was scanned.

## 2026-11-02 — distribution artifact, TLS trust controls, operating readiness

Added explicit TLS trust decisions (`--tls-ca`, `--tls-insecure`) that are recorded
in `result.json` and apply to tool egress too; default behaviour on an untrusted
peer is fail-closed. Added the `--fail-on none|verified|any` pipeline gate (results
persist before the exit code), version/commit/build-date stamping with
`anubis version --json`, `make release` (tarball + SHA256SUMS) and an MIT LICENSE.
Added `internal/scan/realism_test.go` covering self-signed TLS, redirect scope,
429/Retry-After, 2 MiB truncation, gzip discovery, WAF 403, hanging handlers and
gateway trust inheritance. Wrote `docs/operations.md` (runbook) and
`docs/readiness.md` (go/no-go matrix, gaps). `make verify` now also validates the
release artifact and checksum. Verified: `make check` green, benchmark 69/69,
`make verify` → `all readiness gates passed`, TLS lab end-to-end (0 endpoints
without flags, 1 with custom CA or insecure), `--fail-on verified` exits 1 with a
stored result. No external target contacted.

## 2026-11-02 — OAST collection/injection/correlation and classic-script fixtures

Added the `internal/oast` package: 128-bit tokens bound to scan id, request context
id, method and parameter with an expiry window; a loopback-only bounded collector
(method, path prefix, query key names, peer, timestamp; max 4096 hits / 64 per
token); correlation that aggregates duplicates and separates unknown/expired/
outside-window hits; and private (0600, schema 1) registry/hit files. Engine gained
the request-file `oast_probe` block, `--oast-callback`/`--oast-hits`/`--oast-wait`,
`artifacts/<scan>/oast-registry.json` and `result.json.oast` accounting. CLI gained
`oast serve` (collection only) and `oast correlate` (verdict only); matches are
`potential` leads that never become `verified`.

Also added DOM SAST classic-script fixtures: adapter tests for rule firing after the
fallback (script-mode positions, no raw message/source in artifacts), mixed module
syntax plus `with` staying partial, empty/failed/garbage fallback staying partial,
and cancellation during the fallback staying a coverage gap; plus
`legacy-sink.js`/`legacy-safe.js` in the real-tool harness (scan
`9a067f3b320530f7fd47e73a` → 4 inputs, one potential per unsafe file, none on the
controls; fresh run `386fdd0f4dd437109f85fd94`).

End-to-end OAST proof on a loopback SSRF-like fixture via
`python3 scripts/train-oast-ssrf.py`: positive `c29f63023d5555c01769feec`
(11 requests, 1 matched token, 1 potential), control
`eba01c5606b413e0ef94e748` (0 findings), standalone correlate reproduced the same
result, registry 0600, no credential material in the collector summary. Public
providers and SSRF impact remain unproven.

Minified-bundle evaluation: Semgrep 1.183.0 fails on Juice Shop `main.js`
(1,242,633 B) with code 3 and zero results while the pinned ESLint DOM SAST stage
parsed it and reported seven sink leads (scan `1c4b98c9f4ee486493695a53`). Semgrep
coverage stays `partial`; no promotion. JSON API lesson re-run with API assertions
on the VulnerableApp positive/prepared pair (scan `c321c5a082b19cb40724516e`):
one verified error-based SQLi, zero on the control, `application/json` recorded,
JSON echo never promoted.

`make check` (vet + full race suite), `make build`, benchmark 69/69, and the
seven-app curriculum `20261102T005412-curriculum` (7/7 seeds, 688 requests, all
partial) passed. No external target or public OAST provider was contacted.

A readiness gate (`make verify`) now bundles those checks plus checkpoint/resume
isolation and the two managed-tool fixture pairs, so an operator can validate a
build with one loopback-only command. This host's run ended with
`all readiness gates passed` (benchmark 69/69, DOM SAST `inputs=4 legacy=1/0`,
OAST `matched=1 control=0 registry=0o600`).

## 2026-11-02 — DOM SAST classic-script parser fallback

Added a second pinned ESLint config for classic scripts and a narrow retry when
module parsing fails specifically on `with` in strict mode. All other parse and
fallback failures remain explicit partial coverage. Updated tool identity and
fingerprint inputs; tests include an exercised adapter retry and config hashes.
`make check` (race) and build passed. Seven authenticated lab stages completed;
sink potential counts were unchanged. See the [technical handoff](dom-sast.md) and
private summary `anubis-data/training/20261102T001026-dom-sast-seven/summary.json`.

## 2026-11-02 — opt-in OpenAPI catalog discovery

Added four-path, GET-only `--api-catalog` discovery per included origin, with the
existing scope and request-budget enforcement. Recognized catalogs reuse the
bounded parser; non-GET and parameterized routes stay ineligible. Synthetic tests,
full race suite/build, and a seven-app loopback sweep passed. No Docker app exposed
a catalog; per-app totals were 6–25 requests, and all scans remained partial.
Summary: `20261101T235947-api-catalog-seven`. See [lab matrix](lab-coverage-matrix.md).

## 2026-11-01 — classify JSON response echoes as observations

Request-body reflection now considers the response media type: an echoed JSON or
other non-HTML value is an informational observation, while the same input echoed
in HTML remains a `potential` lead. Added media-type/HTML regression coverage and
two synthetic JSON API cases. `api-json-echo` produced one observation, zero
potential; `api-json-no-echo` produced no finding. Canary redaction passed; corpus
is 69/69 with API echo matrix 1/0/0/1. `make check` and build passed. Seven-app
curriculum summary `20261101T235158-curriculum` reached all seeds and remained
partial. No non-loopback target was used. See the API echo section in the lab matrix.

## 2026-11-01 — first-run managed install and template update

From a clean user-owned home, a normal scan to Juice Shop loopback automatically
installed the selected five dependencies and updated a 14,126-file Nuclei template
snapshot with SHA-256 `ed8b29370c7a9e26ab7828461bbc15bfa89fb3e6e75fab440ef6c80b9d5160c7`.
With 1 thread/1 rps and 30 request cap, scan `5ccd897e838de212ee34a08e` used 20
requests and stayed partial; gateway budget and scope/method denials were recorded.
The temporary home was mode 0700 and entirely UID-1000-owned; only its mode-0600
summary remains in ignored training data. Registry traffic was needed; no external
target was scanned. See the lab matrix.

## 2026-11-01 — verify a clean no-sudo toolchain install

With UID 1000, ran `tools install all` into a new mode-0700 temporary data home
without invoking sudo. All 10 tools installed and were detected by both `tools status`
and `doctor --json`; the 10,817 filesystem entries were all UID-1000-owned.
The data home used 790,720,694 bytes and was removed after recording the mode-0600
summary at `anubis-data/training/fresh-install-20261101.json`. This covers this
Linux host and online registries only; cross-OS and offline install remain open.
No scan target was contacted.

## 2026-11-01 — repeat seven-app integrated tool replay

Re-ran `scripts/train-tools-seven.py`; latest private summary is
`anubis-data/training/20261101T232913-tools-seven/summary.json`. Seven loopback
apps, 1 thread/1 rps, 90 request cap/app, no updates. All scans stayed under cap,
were partial, and passed cookie-leak checks. Nuclei's bundled fallback template
digest appears on every run. DVWA ESLint had a fatal parser error and DOM SAST
remained partial; VulnNodeApp repeated a known verified SQLi positive. `make check`
passed. No non-loopback target/provider was used. See the current lab matrix.

## 2026-11-01 — integrated external-tool training across seven loopback labs

Added `scripts/train-tools-seven.py` using the ordinary scan plan without tool or
template updates. It runs one thread, 1 rps, 90-request cap, 8 pages/depth 2 against
ports 38101–38107; auth fixtures are session-local. Cookie leak checks passed for CLI
and result/report artifacts. The full replay reached all seven labs: all stayed
under cap and partial; VulnNodeApp repeated the known verified `id` SQLi. Katana,
Nuclei, Semgrep and DOM SAST produced per-run provenance; Dalfox was selected only
for query-bearing inputs and cancelled on its shared sub-budget for DVWA/bWAPP.
Nuclei uses `-ni`. Summary:
`anubis-data/training/20261101T231854-tools-seven/summary.json`; see the matrix for
each scan/tool hash and request count. Initially, fallback-mode `tool_runs` omitted
Nuclei template provenance. Added a helper for the bundled Git HEAD template SHA
and made the harness reject missing template hashes; all seven replayed Nuclei runs
now record `a3cee04d134196542055f85264e3568ac80f2e79ff31996453402c8a2e9f6ca7`.
`make check`, build, benchmark 67/67 and `python3 -m py_compile` passed. No
non-loopback target/provider was contacted. Code/docs checkpoint `f5903f0`.

## 2026-11-01 — keep Dalfox compatibility probes offline

Inspection found that the `version` argument is unsafe on legacy Dalfox: it is
treated as a URL and attempted DNS for host `version`. Switched the primary probe to
`--version` (works on v3). When a legacy CLI rejects that flag, Anubis now verifies
its `-h` output and reports detection without retaining the large help text; it never
falls back to a positional target. Regression fixtures assert that `version` is
never called and cover modern v3 output plus truncated legacy help output.
`make check`, build, and benchmark 67/67 pass. Both local data homes now report
Dalfox detected: default home v3.2.4, managed-lab legacy import via safe help probe.
No HTTP scan target was contacted. Reproduction showed the old probe attempted DNS
resolution for the literal host `version`; the new unit/final-status probes are local.

## 2026-11-01 — manually triage DOM SAST leads across seven labs

Reviewed emitted sink locations against the corresponding live loopback JavaScript
assets. Ten of 27 leads fell under conventionally third-party paths/files; several
inspected Juice Shop bundle locations were template/library helpers, including a
sanitizer call. VulnerableApp's six sinks referenced API-backed challenge data or
fetched templates. This does not establish source reachability, exploitability, or
an FP rate. No findings were suppressed or promoted. Details are in the lab matrix.
No target outside loopback was accessed. `make check`, build, benchmark and fresh
managed DOM SAST installation were already verified at checkpoint `23d2e45`.

## 2026-11-01 — managed DOM sink SAST integration and seven-app training

Added `dom-sast` to managed tool lifecycle and normal external-mode scan planning.
It installs pinned ESLint 10.14.0 and Mozilla `eslint-plugin-no-unsanitized` 4.1.5
from the embedded lockfile using `npm ci --ignore-scripts`, with local Node/npm and
no sudo. Node versions are checked, npm cache is removed after install, and the
dependency tree is hidden behind a symlink so Go package discovery skips npm's Go
samples. Per-scan tool freezing, fingerprint, tool-run provenance, 4 MiB cap, and
bounded JSON audit summaries are in place. Unsafe sink results are `potential` only;
source and raw linter output are not stored. No-JS status is `skipped`, parser/size
gaps are `partial`.

Fixture `scripts/train-dom-sast.py`: vulnerable `innerHTML` one potential, patched
`textContent` zero, source-artifact check passed. Authenticated seven-app summary:
`anubis-data/training/20261101T224228-dom-sast-seven/summary.json`; counts/statuses are
in the lab matrix. Cookie values were checked against CLI output and artifacts. DVWA
legacy `dvwaPage.js` still causes a parser gap, correctly leaving the stage partial.
`make check`, build, benchmark 67/67 and `tools status` passed. No external target was
tested.

## 2026-11-01 — evaluate modern JavaScript DOM sink analyzer

Temporary, no-lifecycle-script install of ESLint 10.14.0 plus Mozilla
`eslint-plugin-no-unsanitized` 4.1.5 parsed the Juice Shop 1,242,633-byte bundle
and emitted seven DOM sink warnings. It emitted one warning on the `innerHTML`
positive fixture and zero on the paired `textContent` control. This plugin identifies
unsafe sinks but does not prove user-controlled data flow; it is not yet integrated,
and such output must remain `potential`. No npm dependency tree or source bundle was
retained. Also fixed Semgrep fingerprint metadata to record the actual 4 MiB limit;
the regression test ties cache metadata to the runtime setting. Next: implement
managed installation/adapter and calibrate across the lab matrix before enabling it.

## 2026-11-01 — correct Dalfox status probe

Changed the Dalfox version probe from the unsupported `--version` flag to its
`version` subcommand. A focused fake-binary test confirms only the supported
subcommand is used. Rebuilt Anubis reports the installed Dalfox as detected instead
of probe-failed; Semgrep remains detected at 1.183.0. `make check` (vet + race) and
`make build` pass. No scanning or target traffic occurred for this change.

## 2026-11-01 — isolate Juice Shop bundle parse failure

Managed Semgrep 1.183.0 was run directly on the local 1,242,633-byte Juice Shop
bundle using Anubis's bundled rules and 4 MiB cap. It returned a `Syntax error`
(code 3) and zero results. Adding `--no-strict` or `--experimental` did not change
that outcome. Temporary source/output files were removed and the diagnostic printed
no bundle snippets. Keep the stage partial; next investigate an updated supported
parser or a second deterministic JS analyzer with vulnerable/patched controls.

## 2026-11-01 — Semgrep bundle input cap and adapter v3

Increased the explicit per-file Semgrep input limit to 4 MiB, below the existing
16 MiB aggregate JavaScript cap, and bumped the adapter identity to v3 to invalidate
stage artifacts created with the previous input policy. Juice Shop scan
`d429416696d79c34271bdce7` now sends its 1,242,633-byte `main.js` to Semgrep rather
than skipping it; Semgrep 1.183.0 still reports a syntax error and the stage remains
partial. This removes a size-limit gap but does not resolve the parser gap.

The vulnerable/patched source-map-to-Semgrep harness passed with one potential on
the positive and zero on the patched control, with source-text artifact check
passing (`e3a7106b77724a6fa36f579b`). Seven-lab regression curriculum
`20261101T214115-curriculum` reached 7/7 seeds in 688 requests; all scans remain
partial and the VulnNodeApp LFI canary reproduced after 4/12 candidates. `make
check` (vet + race), build, and synthetic benchmark 67/67 passed. No external target
or provider was contacted.

## 2026-11-01 — exact OAST event to generated-payload matching

The OAST collector now records a payload index when an event's normalized full ID
exactly matches a generated payload in the same listener session. Summary schema 2
includes generated/matched counts, payload file size, file truncation and line-limit
state. It stores no scan/request mapping and assigns no vulnerability verdict; no
target injection was added. Host canonicalization is local and makes no DNS query.

Tests cover exact-vs-substring behavior, URL/case/trailing-dot normalization,
duplicates, overlong payload lines and a fake-client CLI integration that checks
mode 0600 plus removal of the raw event stream. No public provider or target was
contacted. Real provider and target-triggered callback tests still require an
operator-selected provider and remain TODO.

## 2026-11-01 — bounded nested JSON probing and secret scrubbing

Anubis now traverses explicit JSON request bodies to scalar leaves, including nested
objects and arrays. Stable RFC 6901 pointers identify the fields; each body is capped
at 16 leaves / 8 levels, with a coverage gap on truncation. Null and sensitive
credential/token leaves are skipped. Numeric precision and sibling data are
preserved when replacing one selected leaf. Values under sensitive keys join runtime
scrubbing where safe, and generated JSON PoCs mask them structurally even when a
token is too short for global replacement.

Unit/engine tests cover object/array paths, `~`/`/` escaping, cap diagnostics,
numeric precision, skipped sensitive fields, and reflection leads. A regression
confirmed the secret sibling was present in a curl PoC before the fix and absent
after it. No local app offers a safe nested-JSON positive/patched pair, so there is
no app-level vulnerability claim for this extension.

Validation: `make check` (vet + full race suite), `make build`, benchmark 67/67 and
seven-app curriculum `20261101T213225-curriculum` (7/7 seeds, 688 requests, all
partial). The VulnNodeApp LFI canary again matched after 4/12 tried candidates.
No external target or OAST provider was contacted. Source checkpoint `60936fd` is
local and not pushed.

## 2026-11-01 — bounded source-map JavaScript analysis

Semgrep now analyzes inline JavaScript from a source map only after map signature,
same-directory soft-404 control and repeated response pass. It reads
`sourcesContent` only, does not fetch listed source paths, and enforces 100 source
entries / 4 MiB per map within the global 16 MiB JS budget. Input identity is opaque
and included in stage-cache fingerprints; the adapter version is v2. Semgrep audit
stores only a version/result/error count summary so snippets cannot leak through
tool logs.

Local VulnNodeApp vendor map: 11 inputs, zero findings. The reproducible fixture
`python3 scripts/train-sourcemap-semgrep.py` produced one potential for vulnerable
`location.hash -> innerHTML` source and zero for the `DOMPurify.sanitize` control;
artifact source-text leak check passed. Seven-app curriculum
`20261101T211106-curriculum`: 7/7 seeds, 688 requests, all partial. Benchmark 67/67;
`make check` and build passed. Juice Shop's large bundle remains unhandled because
it has no source map and Semgrep cannot fully parse it. No external target/provider
was contacted.

Read-only API inventory follow-up: Juice Shop `GET /api/Challenges` scan
`d40f6db075293ebe0607f3f8` returned JSON 200 in one request. It generated no input
surface and no finding (`verify=0`), correctly avoiding guessed fuzzing of arbitrary
JSON keys. This is a route/transport lesson, not a negative security verdict; a
schema-backed or explicitly declared API input lesson remains open.

Paired Juice Shop GET input scan `08f6124406dd1cc4d4777212` tested
`/rest/products/search?q=anubis`: six requests (2 crawl, 4 verify), one verified
SQLite error-based SQLi after baseline/benign-suffix controls and identical repeat.
The queryless route remains a no-input transport check. Both cases are local lab
evidence.

## 2026-11-01 — report Semgrep coverage gaps as partial stages

The seven-app SAST sweep found that Semgrep can return usable results alongside an
incomplete-coverage error (for example Juice Shop's oversized bundle and a timed-out
chunk). The CLI incorrectly labeled that whole stage `failed`. Added a typed
`CoverageIncompleteError` and mapped it to `ToolStageArtifact.status=partial`; binary,
schema and other execution failures remain `failed`, and context cancellation remains
`cancelled`. Partial stages cannot be resumed from cache.

Reproduced on Juice Shop scan `be98f7ffbed9ade2c8c8b91d`: 8 of 9 selected assets
analyzed, one >1 MB bundle skipped, one per-rule timeout, zero Semgrep findings, and
stage status `partial`. Seven-app SAST summary is the ignored/private
`anubis-data/training/20261101T204813-semgrep-seven/summary.json`: 215 requests,
16 inputs, 15 analyzed, zero Semgrep findings, cookie leak search passed. All scan
statuses remain partial. `make check` (vet + race), `make build`, benchmark 67/67,
and focused tests passed. No external target or OAST provider was contacted.
Source checkpoint `9b05d6a` is local and not pushed.

## 2026-11-01 — seven-app replay after OAST listener work

Replayed `python3 scripts/train-seven.py` on all seven active local services using
the current binary. All seeds were reached (688 requests); all scans remain partial.
Juice Shop recorded 1 verified, DVWA 2 verified + 1 potential, bWAPP 4 potential,
and VulnNodeApp 2 verified + 2 potential. The VulnNodeApp SecLists LFI canary
reproduced after 4/12 selected candidates. Runtime totals: 71.405 summed wall
seconds, 4.80 sampled CPU seconds and 41.14 MiB peak RSS. Synthetic benchmark 67/67.

Also checked Juice Shop's 1,242,633-byte `main.js`: no `sourceMappingURL` was
present and `/main.js.map` returned the SPA shell. Source maps cannot recover source
for this fixture; its Semgrep parse/size gap remains open. These checks are lab-only;
no external target or OAST provider was contacted. The curriculum is builtin-only,
so it does not validate the OAST listener or Semgrep bundle handling.

## 2026-11-01 — SecLists plan index and OAST event summary

Added a concise SecLists decision to the main implementation plan: use pinned,
reviewed, class-specific upstream lists for bounded non-credential fuzzing; retain
credential brute force/password spraying as out of scope. The architecture and
working manager already implement this policy for the curated corpora.

The OAST listener now normalizes and deduplicates Interactsh JSONL into a bounded
0600 summary, drops raw event data after collection, records completion/timeout/
cancellation, and explicitly reports that it has event IDs only—no scan/request
correlation or vulnerability verdict. A fake-client CLI integration test verifies
the artifact permissions, data minimization and output. No provider or target was
contacted. `make check` (vet + race suite), `make build`, and focused OAST tests pass.
Real provider delivery, target-triggered callbacks and request correlation remain
open. Source commit `cacee25` (local, not pushed).

## 2026-11-01 — per-tool execution provenance and Nuclei pair

Added `tool_runs` to persisted results. Each Katana/Nuclei/Dalfox/sqlmap execution
records completion/cancellation status, binary version and SHA-256, Nuclei template
SHA-256 where relevant, proxied request count, allocated allowance, finding count,
and duration. Reports expose these fields without command arguments, raw tool output,
credentials or payloads. Budget-denied tools are classified as cancelled when the
gateway reports a reserve/cap stop.

End-to-end local Nuclei v3.11.1 `git-config` pair: `gitconfig-exposed` yielded one
potential in scan `8dc70de8528ccaf9d741a383`; `gitconfig-patched-404` yielded zero in
`5778d0ee24b0c31d2f9b0a53`. Each spent 1/8 requests and recorded the same binary and
template digests. Dalfox v3.2.4 on local VulnNodeApp stopped at a two-request cap and
persisted `cancelled`, 2/2 requests, the binary digest and zero findings
(`fe37e1dd436a2b34aefd2a9f`).

Validation: `make check` (vet + race), `make build`, benchmark 67/67, and curriculum
`20261101T203244-curriculum` (7/7 seeds, 688 requests, all partial). The curriculum
is builtin-only; external tools were validated in the separate loopback scans above.
No external target. Source commit `b793167` (local, not pushed).

## 2026-11-01 — report per-tool allowance and spend

Extended result provenance with `tool_request_limits`, populated when each
sequential external-tool phase receives its fair share of remaining allowance.
Terminal/Markdown summaries show `used/allowance` per tool alongside the global
effective cap. This separates actual gateway request spend from reserved allowance.

Validation: phase allocation, default/custom cap, gateway cancellation, and report
format tests pass under `make check`; build passes. Seven-app curriculum
`20261101T202423-curriculum`: 7/7 seeds, 688 requests, all scans partial. Benchmark
67/67. The builtin-only curriculum does not exercise external tool phase reports;
those are covered by direct engine/report tests. No external target. Source commit
`6390db4` (local, not pushed).

## 2026-11-01 — configurable external-tool request cap

Added `--tool-max-requests N` as an absolute per-scan cap; zero keeps the one-third
default. The fetcher clamps the effective cap to the global budget minus the
built-in verifier reserve, applies it to all external-tool gateway traffic, and
shares it fairly across sequential tool phases. The effective cap is persisted as
`tool_request_limit` and printed in reports. Budget cancellation diagnostics now
identify custom-vs-default policy. The global request budget and verifier reserve
remain hard limits.

Validation: unit tests cover default phase shares, custom cap, clamp and active
subprocess cancellation through the gateway. `make check` (vet + race suite) and
`make build` pass. Seven-app curriculum `20261101T202044-curriculum`: 7/7 seeds,
688 requests, all statuses partial. Benchmark 67/67 (verified 15/0/0/38; reflection
5/0/0/4; coverage 2/0/0/3). No external target. Source commit `287465a` (local,
not pushed).

## 2026-11-01 — per-scan managed tool dependencies

Changed scan startup to derive dependencies from enabled stages instead of walking
the full tool registry. Builtin-only runs need no external binaries; normal runs
select Semgrep and enabled network scanners, Subfinder only for wildcard scope, and
sqlmap only for explicit SQLmap targets. Skipped scanners are not installed,
updated, or frozen. Nuclei templates are inspected/updated only if Nuclei is enabled.
`FreezeSelected` keeps irrelevant installed tools out of the immutable scan view.

Validation: CLI tool-plan tests and selected-snapshot test pass under `make check`;
`make build` passes. Seven-app curriculum `20261101T200259-curriculum` reaches all
seven seeds, 688 requests, all results partial. A normal local VulnNodeApp scan with
only Semgrep enabled (`3672b379aa1dd639d2424500`) records just Semgrep in its toolchain
and snapshot. A fresh data-home scan with `--no-update` leaves tool and snapshot
directories empty and writes a `toolchain` issue naming the missing required tool and
install command. Benchmark 67/67. No external target. Source commit:
`5d43db4` (local, not pushed).

## 2026-11-01 — SecLists decision and anonymous Semgrep resume

Made the SecLists architecture decision explicit: use pinned upstream corpora for
reviewed fuzz/discovery checks (including LFI), with Anubis owning selection,
filtering, request caps and provenance. Upstream credential wordlists do not enable
credential brute force.

Implemented schema-1 `ToolStageArtifact` metadata and `--resume-semgrep`, an opt-in
extension of GET-frontier resume. It re-fetches queryless JS assets, hashes the
canonical scope/tool/rules/options/asset descriptor, verifies the parent normalized
finding digest, and re-applies current scope. Authenticated, workflow, request-file,
wordlist, POST and custom-header contexts are ineligible. On mismatch Semgrep runs
again; there is no Nuclei/Dalfox/sqlmap reuse. The child report exposes stage status
and parent lineage. Also fixed startup so `--skip-nuclei` skips template auto-update.

Runtime parent/child on local VulnNodeApp: parent
`c508f46f66fbc5627b9548b6`, child `266614ffd4db5fca71ac84b0`. Parent stored one
reusable Semgrep input. The child re-fetched three JS assets; the original input
matched, and Semgrep analyzed the two newly discovered assets. `result.json` records
`reused_from`, a combined reusable output digest, and zero Semgrep HTTP requests. A
first attempt exposed that newly discovered JS must not alter the parent-stage
comparison; resume now compares parent assets separately and analyzes child-only
assets before storing the combined child stage.

Validation: `make check` (vet + race suite), `make build`, focused cache/runtime
tests, seven-app run `20261101T195509-curriculum` (all seven seeds reached, 688
requests, all scans partial), and synthetic benchmark 67/67 (verified
15/0/0/38; reflection 5/0/0/4; coverage 2/0/0/3). No external target was assessed.
Large or partial Semgrep output is deliberately non-reusable. Source checkpoint
`7e84d8a` is local and not pushed.

## 2026-11-01 — explicit Semgrep bundle coverage

Semgrep's installed 1.183.0 help confirms a default 1,000,000-byte target limit.
Anubis now applies that cap explicitly, excludes larger JS assets before invoking
Semgrep, and emits a sanitized URL coverage issue instead of leaving the omission to
tool stderr. Structured Semgrep parse errors now report type and mapped asset URL
without copying raw error messages/source snippets. Tests cover the cap, args, path
mapping and secret redaction. Scan `f963e0694c044b67a71ae5a6` on local Juice Shop
reached Semgrep and reported the 1,242,633-byte `main.js`; 28 requests, partial,
zero Semgrep findings. This improves coverage accounting but does not analyze the
large bundle. `make build` and focused adapter/scan/CLI tests passed; full validation
passed: `make check` (vet + race suite), followed by seven-app curriculum
`20261101T193134-curriculum` (all 7 seeds reached, 688 requests, all partial).
Curriculum scans are builtin-only and do not exercise Semgrep; the separate Juice
Shop run is the adapter integration evidence. The 67-case benchmark also passed
(TP/FP/FN/TN 15/0/0/38; reflection 5/0/0/4; coverage 2/0/0/3). These corpus
metrics are not estimates for live applications.
Source checkpoint: `e8284e8` (local commit; not pushed).

Follow-up diagnosis found Semgrep 1.183.0 uses a tagged array for `PartialParsing`;
the adapter now recognizes it and emits the error class, mapped URL, skipped
token-range count and up to three source line/column ranges without the raw message.
Unit tests use Semgrep's actual tagged
shape and a secret-bearing message. A direct local fixture shows this Semgrep build
cannot parse JS class static blocks (also with `--experimental`); Prettier on the
Juice Shop bundle still leaves partial parse ranges. Do not claim large-bundle SAST
coverage until an unmodified-source parser/verifier can handle these constructs.
Espree 9.4.1 on this host accepts the static-block fixture, but parser support alone
does not provide taint analysis and has not been added as a product dependency.
Validation after the decoder fix: `make check` (vet + race suite), `make build`,
and `git diff --check` passed. The seven-app curriculum remains the prior
`20261101T193134-curriculum`; this error-decoding change does not alter requests.
Source checkpoint: `9d47abd` (local commit; not pushed).

## 2026-11-01 — SecLists flow clarification and tool-stage resume design

Clarified the SecLists architecture as an operator-selected pipeline: validate the
check/list/endpoint and request limits, verify pinned corpus, schedule bounded
candidates deterministically, route leads to a suitable verifier, and report list
provenance separately from verifier evidence. LFI `Fuzzing/LFI` is an explicit
example; wordlist matches remain leads.

Added a design-only contract for future external tool-stage reuse. Schema 1 proposal
hashes scope, policy, ordered inputs, adapter/binary, template or wordlist snapshot,
options and sanitized output. Authenticated/session-bound and POST/workflow stages
are non-reusable until secret context binding is designed. No runtime resume behavior
changed. `git diff --check` passed; no scanner tests were needed for these docs-only
changes. Current working-tree changes are not committed yet.

## 2026-11-01 — seven-app scanner resource profile

Extended `scripts/train-seven.py` to sample each built-in Anubis process using
Linux procfs: wall/CPU seconds, peak RSS, process block I/O, total requests,
`requests_by_stage`, and post-run per-service data-home bytes. The 50 ms sampler
requires no sudo/helper binary and records a `procfs_sampled` flag. It does not
measure Docker target containers or host-wide resource use.

Run `20261101T192111-curriculum`: 688 total requests; 69.1 summed scanner-process
seconds; 3.26 sampled CPU seconds; 46.6 MiB maximum peak RSS; 1.78 MB combined
per-service data homes. Largest service: VulnNodeApp, 258 requests/25.94 s. The
full per-app table and raw counters are in the lab matrix and ignored summary JSON.
All seven scans partial. Harness smoke check passed. Source checkpoint `3bcd87e`.

## 2026-11-01 — bounded nested JSON API links

Added deterministic nested JSON link extraction for a small key allowlist. Only
same-origin, queryless HTTP(S) candidates pass; arbitrary strings, external URLs,
protocol-relative URLs, tokenized query links, and action-like paths are rejected.
The crawler still applies scope, safe-route, RPS, concurrency, and request/page
budgets. Limits: 12 JSON levels and 100 unique links per response. Filter counts
and limit hits become coverage issues. Engine tests cover a positive nested link,
negative candidate classes, provenance and the candidate cap.

No seven-app fixture exposed a positive JSON hypermedia field in the fixed
curriculum. `make check`, build, benchmark 67/67, and seven-app curriculum passed
(`20261101T191755-curriculum`; all partial). No external target. Source checkpoint
`25c959d`.

## 2026-11-01 — bounded OpenAPI catalog indexing

Added passive indexing for recognized OpenAPI 3 and Swagger 2 JSON. Deterministic
limits are 250 paths and 1,000 operations. Same-origin servers only; scoped
concrete GET routes without path parameters enter the normal crawler. Non-GET and
parameterized routes are inventoried as ineligible surfaces; request bodies and
path values are never inferred. Synthetic engine tests prove these boundaries,
including external-server rejection and limit behavior.

No current lab served a recognized catalog during the seven-app curriculum, so
real-app coverage remains open. `make check`, build, benchmark 67/67, and all seven
curriculum seeds passed (`20261101T190954-curriculum`; all partial). No external
target ran. Source checkpoint `3c54ee8`.

## 2026-11-01 — CSRF-aware SecLists parameter-name discovery pair

Fixed parameter-name discovery baselines for tokenized GET forms. Fresh hidden
token values are now normalized by the explicitly declared `token_field` when
comparing baseline/control and candidate repeats; other response changes remain
significant. Regression covers both dynamic token equality and a real body delta.
The initial impossible-level run revealed the bug (`unstable-baseline-control`,
candidate untried); after the fix, the persistent harness
`scripts/train-dvwa-parameter-discovery.py` passed on both DVWA levels.

Pinned SecLists exact `name`, max 1: low scan `5ef7e047402e252dfd55c5ae` yielded
one parameter lead plus one built-in potential; impossible scan
`12a43ddcc8cdb475866edb83` yielded one parameter lead and zero XSS potentials.
Artifacts and summary remain under
`anubis-data/training/20261101T190218-dvwa-parameter-discovery/`. Sessions/tokens
were checked absent. Both scans are partial; this does not claim XSS verification.
After the code change: `make check`, build, labelled benchmark 67/67, and all
seven lab seeds passed (`20261101T190056-curriculum`; all partial). No external
target ran. Source checkpoint `f2b5f91`.

## 2026-11-01 — exact SecLists route selector and authenticated WebWolf lesson

Added `candidate_exact` as an alternative to `candidate_contains` for bounded
SecLists web-content discovery. Exactly one selector is accepted. This was
necessary because substring `files` selected `_files` before `files` in upstream
ordering. Added verified-manager and request-validation tests; request diagnostics
for non-matching routes expose only status/content type. The request-file explicit
`Accept` header now overrides the fetcher's default.

WebWolf local authenticated lesson found `/WebWolf/files` as HTTP 200 with one
exact candidate. Scan `d0a0081fa844cd12e25bebb3`, 5 requests; cookie absent from
output/artifacts. Training summary:
`anubis-data/training/20261101T185449-webwolf-content-discovery/summary.json`.
No vulnerability verdict. Validation: focused packages, `make check`, build,
67/67 benchmark, and all seven local labs seed-reached; summary
`20261101T185533-curriculum`. All scans partial. No external target. Source
checkpoint `c3c4081`.

## 2026-11-01 — H2 SQLi signature and VulnerableApp paired lesson

Added a specific H2 SQL syntax-error signature for
`org.h2.jdbc.JdbcSQLSyntaxErrorException`; the generic H2 data-conversion exception
is not accepted. Unit fixtures cover both. New harness
`scripts/train-vulnerableapp-parameter-pair.py` uses pinned SecLists parameter-name
discovery on `ErrorBasedSQLInjectionVulnerability/LEVEL_2?id=` and
`UnionBasedSQLInjectionVulnerability/LEVEL_3?id=`. The positive yields one
high/verified SQLi after quote, benign control and repeat; the PreparedStatement
control yields no SQLi finding. Scan `0ac3b19ed3994945d273a911`, 17 requests.

Also reran WebWolf's local receiver control: submitted loopback nonce appears in
authenticated inbox and absent control does not (`20261101T184250-webwolf-callback`).
This is not Anubis OAST or SSRF integration. `make check`, build, 67/67 labelled
benchmark and seven-app curriculum passed; latest curriculum
`20261101T184345-curriculum`, all scans partial. Source checkpoint `f97947b`. No
external target ran.

## 2026-11-01 — authenticated WebWolf JWT POST transport lesson

`scripts/train-webwolf-jwt-post.py` verifies local harmless JWT encode, valid decode,
and malformed decode, then imports a temporary Netscape cookie jar and makes one
explicit Anubis POST to `/WebWolf/jwt/decode`. Scan
`a5b09d38e1fcc33f53441288` reached the authenticated endpoint with HTTP 200 in four
requests. Session, dummy key and generated JWT were absent from output/artifacts.
No vulnerability verdict is claimed. This does not close WebWolf target-triggered
SSRF or Anubis OAST integration.
Source checkpoint `9693699`.

## 2026-11-01 — pinned SecLists XSS corpus and Dalfox lead path

Added manifest entry `xss-polyglot-ultimate` from the exact pinned SecLists
XSS polyglot file (commit `00f80ec9cc39bed63ee40cf6805a6b1b77e87644`, SHA-256
`d6f617a3d1eb534319b789f95e32afb75dbcffd1a5b08f96d8b325e4be260942`). Explicit
request-file mode requires one scalar GET parameter, the reviewed list, Dalfox and
one candidate. Only repeated raw HTML reflection queues Dalfox; no corpus match
creates a finding and browser execution remains manual.

Validation: `make check`, build, 67/67 labelled benchmark, targeted manager/engine
tests, and `scripts/train-seclists-xss.py` against authenticated DVWA low/impossible.
Low queued one Dalfox potential; impossible produced no lead. Seven-app curriculum
reached all seeds in `20261101T154830-curriculum`; all scans partial. Source
checkpoint: `c55824c`. No external target was assessed.

## Per-request token binding for Dalfox — 2026-11-01

The CLI now registers ephemeral, exact same-origin route/selected-parameter token
bindings for Dalfox candidates produced by token-aware parameter fuzzing. The
gateway fetches a fresh token through Anubis's scoped fetcher before every matching
GET. Both token preflight and tool target count against global and active Dalfox
budgets; refresh errors cancel the tool. A request to that bound route without its
selected parameter exactly once is rejected and cancels the tool before upstream.
Values are runtime-only and redacted.

Gateway tests prove distinct token replacement on successive requests, parameter
preservation, budget accounting, redaction, and rejection of out-of-scope,
userinfo/fragment, duplicate-scalar and invalid-parameter bindings. End-to-end local
DVWA harness `scripts/train-token-dalfox.py` scan
`a30b972191405fb26bb3c0e7`: 27 requests, 9 Dalfox/tool requests including token
preflights, one parameter lead and one potential Dalfox candidate. The low XSS route
does not enforce the fetched token; runtime integration proves CLI/gateway wiring,
while fresh replacement on each request is proven by the gateway test. No external
target ran.

After this change: `make check` including race tests, build, benchmark 67/67 and
seven-app curriculum passed. Summary
`anubis-data/training/20261101T153450-curriculum/summary.json`; all seeds reached,
all scans partial. Next TODO: evaluate reviewed, bounded SecLists XSS/SQLi candidate
corpora. Do not advance to external assessment before scope and operational gates.

## Authenticated POST XSS pair and surface eligibility — 2026-11-01

Added a VulnNodeApp positive/sanitizer POST pair using an operator fixture account.
Only `/reflected-xss?default=English` and `/xss-exercise?default=English` were
authorized for POST. Scan `a61c80965874f96314b31852` used 46 requests at 1 rps and
produced one potential raw-reflection lead and zero on the sanitizer endpoint. It
inventoried those two POST forms as eligible and an unrelated profile update form
as skipped; cookies were absent from CLI/artifacts. Harness:
`python3 scripts/train-vulnnode-xss-pair.py`.

The training run exposed and fixed inaccurate eligibility metadata for explicitly
authorized POST forms. A regression test covers the scheduling and surface record.
`make check` (vet and race suite), `make build`, benchmark (67/67) and the seven-app
curriculum passed after the change. Curriculum summary
`anubis-data/training/20261101T151951-curriculum/summary.json`; all seeds reached,
all scans partial. No external assessment. Remaining priorities: nonce-aware Dalfox
request handling and more endpoint-level positive/patched controls.

## Token-aware parameter fuzzing + DVWA low/impossible XSS signal pair — 2026-11-01

Added fresh CSRF refresh to parameter-value fuzzing. Each baseline, control,
candidate and repeat fetches its own token. Token signature normalization changes
only the matching input's original value attribute; it preserves raw response HTML.
A self-closing/single-quoted DVWA token test caught and fixed a normalization bug.
The escaped patched fixture produces no lead, raw reflection produces one. A
lead-only `verifier: none` option was added; Dalfox is rejected in token-refresh
mode until an external-request nonce hook can be designed safely.

Authenticated local DVWA low scan `cbe8099b572180dc930b4ea9` gave one stable lead;
impossible scan `92f6eeaf66dd3c6d095f8da2` got one fresh token per request and gave
zero leads. Both had zero potential/verified XSS. Harness:
`scripts/train-parameter-dvwa-xss.py`. `make check`, build, 67-case corpus and the
seven-lab curriculum passed (`20261101T150947-curriculum`, all seeds reached,
partial). No external target. Next: another app-level paired XSS case and a
nonce-aware Dalfox/gateway design.

## Parameter fuzz leads through scoped Dalfox — 2026-11-01

Added opt-in `parameter_fuzzing.verifier=dalfox`. Only stable HTML leads are queued;
Dalfox v3 is constrained to the selected query parameter, preserving other static
control fields without probing them. The tool uses the scope/rate/request gateway
and yields potential evidence only. A Dalfox selection does not also invoke the
unrelated built-in SQLi verifier. Old Dalfox versions fail closed for this narrow
mode. Added engine tests and authenticated bWAPP harness
`scripts/train-parameter-dalfox.py`.

An escaped HTML fixture caught and fixed a false lead where raw `<` normalization
modified HTML tag syntax. Raw markup delimiters are now excluded from replacement;
their encoded forms still normalize. Both constant and escaped patched HTML tests
produce no lead.

Targeted scan `e7724c9b20403a54a35e92b7`: 10 requests, 5 Dalfox gateway requests,
one `<` lead and one potential candidate on `firstname`; cookie redaction passed.
Full `make check`, build, corpus 67/67 and seven-app curriculum passed; latest
summary `20261101T150021-curriculum`, all seeds reached, all scans partial. No
external assessment. Next is an application-level patched XSS endpoint and broader
paired parameter-fuzz training.

## SecLists parameter-value fuzzer — 2026-11-01

Implemented opt-in `parameter_fuzzing` over pinned SecLists
`Fuzzing/special-chars.txt`, scoped to one printable ASCII candidate, one explicit
GET parameter and 1..25 attempts. Stable differences are leads; built-in SQLi
verification remains independent. Added positive/patched/validation engine tests,
README/architecture/handoff/TODO updates, and a Juice Shop lesson in the seven-app
curriculum. `make build check` passed. Curriculum summary:
`anubis-data/training/20261101T053614-curriculum/summary.json`; Juice Shop scan
`837a71ee5aecb1da914498fe` confirmed SQLi after one selected candidate; all other
six seeds reached. No external target was scanned. Remaining: paired patched
parameter-fuzz lesson and XSS/Dalfox corroboration.

## `.DS_Store` structural signature — 2026-11-01

Replaced the eight-byte `Bud1` prefix check with bounded structural validation of
the header, allocator bounds, block table, `DSDB` directory record, and DSDB master
block. The 67-case corpus now has a structurally consistent synthetic positive and
four malformed controls (magic-only blob, out-of-bounds allocator, missing DSDB,
invalid page size), in addition to the text decoy. This is not a full parser for
Finder records. The layout follows the documented reverse-engineered field structure in
[Debian Hachoir's parser](https://sources.debian.org/src/hachoir/3.1.0%2Bdfsg-5/hachoir/parser/misc/dsstore.py/).

Validation: `make build check`; 67/67 corpus (verified TP/FP/FN/TN 15/0/0/38),
result `anubis-data/artifacts/lab-benchmark-20261031T222958.583495209.json`; and
full seven-app curriculum; latest summary
`anubis-data/training/20261101T053030-curriculum/summary.json` (ignored). All seeds
were reached. VulnNodeApp's pinned LFI canary still reproduced after 4/12 selected
entries, with 8 untried. No external targets were contacted.

## Dotenv observation classification — 2026-11-01

Changed `.env`, `.env.local` and `.env.production` probes from `verified/high` to
info observations. The detector still confirms repeatable retrieval against a
distinct control but does not infer secret sensitivity or validity from filename
and syntax. Regression corpus positive and redirect-entry cases expect the
observation; patched 404, HTML decoy, soft-404 and canary-redaction controls pass.

Validation: `make build check`; 63/63 labelled cases (verified TP/FP/FN/TN
15/0/0/34); full seven-app curriculum, all seeds reached. Latest artifacts:
`anubis-data/artifacts/lab-benchmark-20261031T222524.937351384.json` and
`anubis-data/training/20261101T052309-curriculum/summary.json` (both ignored).
VulnNodeApp again produced one potential pinned-LFI canary signal; 4/12 selected
entries were tried, 8 untried. No external targets were contacted.

## WebWolf local callback receiver control — 2026-11-01

Added `scripts/test-webwolf-callback.py`. It sends a single host-originated GET to
`/WebWolf/landing/{unique-token}`, authenticates separately to the inbox, then verifies
the unique callback is present and an unsubmitted token is absent. HTTP status was 200
for both callback and inbox. Summary: `anubis-data/training/20261101T052109-webwolf-callback/summary.json`.
This confirms the local receiver and exact token lookup only; it does not exercise
target-originated SSRF or integrate WebWolf with `anubis oast listen`. The WebGoat
SSRF Task2 class accepts only exact `http://ifconfig.pro`; that external fetch was not
run. No public OAST provider or non-lab target was contacted.

## WebGoat endpoint-specific SQLi training — 2026-11-01

Added `scripts/train-webgoat-sqli.py`. The harness logs into the local WebGoat fixture,
passes a private Netscape cookie jar to Anubis, and explicitly sends the lesson's
read-only `SELECT * FROM employees WHERE department = 'Marketing'` to the mapped
POST endpoint `/WebGoat/SqlInjection/attack2` as field `query`. The baseline, truthy
and falsy lesson responses were stable; Anubis emitted one potential Boolean SQLi
differential and a curl PoC. The same scan sent blank exercise fields to the
PreparedStatement mitigation route `/WebGoat/SqlInjectionMitigations/attack10a`; it
produced zero SQLi findings. Run: 22 requests (1 crawl, 21 verify), scan
`433c4c0b082f871132e9c269`. Fixture session values were absent from CLI output and
artifacts. Summary: `anubis-data/training/20261101T051614-webgoat-sqli/summary.json`.
This is a paired positive/patched control for the response-based SQLi signal; the
positive remains potential, not verified.

## Semantic parameter-name filtering audit — 2026-11-01

The parameter-name filter now identifies tokens across camelCase, acronym, underscore
and hyphen boundaries, then keeps a conservative substring check for compact names
that cannot be safely tokenized. This avoids false negatives for nine harmless SecLists
entries previously rejected only because `profile` contains `file`, `author` contains
`auth`, or `monkey` contains `key`. A pinned-list audit covered all 6,453 entries:
9 restored, 0 newly rejected. This count concerns selector behavior; it does not claim
that every accepted parameter is safe to probe.

Validation: `make build check` passed; authenticated positive controls reconfirmed on
DVWA, bWAPP and VulnNodeApp (`20261101T050855-auth-parameter-discovery`). Seven-app
parameter replay preserved the Juice Shop `q` SQLi positive; six root-only scans remain
narrow. Summary: `20261101T050919-parameter-discovery`.

## Pinned SecLists parameter discovery — 2026-11-01

Added `web-parameter-names`, pinned SecLists
`Discovery/Web-Content/burp-parameter-names.txt` at commit
`00f80ec9cc39bed63ee40cf6805a6b1b77e87644` (6,453 lines, 54,157 bytes,
SHA-256 `91f7e457415ffd0e4278d13887804036b62240a135a022a6fd6e831a7151899f`).
Explicit request-file mode takes a GET URL (static query controls are preserved),
exactly one exact-name or case-sensitive substring selector, and 1..25 candidates.
It filters credentials, PII, state-changing, SSRF and sensitive resource names,
uses a plain text marker or an operator-supplied safe candidate value, repeats
baseline/candidate responses and fails closed on unstable/truncated results. Stable
differences are observations and only the selected parameter is passed to existing
deterministic GET checks; no parameter-name match is a finding.

Seven-app lab curriculum was bounded to 3 candidates/app at 2 rps and one thread.
Juice Shop exact `q` on `/rest/products/search` found one stable parameter and the
built-in SQLi verifier confirmed the known SQLite signature with control and repeat
(scan `5fda199390284a099a755298`, 19 requests, 1 verified SQLi). Six app roots had
no differences in their selected `Search` prefix; this is limited coverage, not a
negative security result. Summary at this feature checkpoint:
`anubis-data/training/20261101T050326-parameter-discovery/summary.json`.
`make build check` and the labelled 63-case corpus passed. External targets were
not contacted.

The authenticated extension fixes two important use cases: preserving a static
GET form control (`Submit=Submit`) and using benign numeric `candidate_value=1` so
the SQL verifier's baseline is valid. DVWA SQLi `id`, bWAPP SQLi `title`, and
VulnNodeApp SQLi `id` all yielded a parameter observation and one verified built-in
SQLi result. Temporary fixture cookies stayed outside Anubis artifacts and passed
stdout/stderr leak checks. Summary:
`anubis-data/training/20261101T050200-auth-parameter-discovery/summary.json`.
Per-app scans at that checkpoint: DVWA `c3407f54b3def93466ce7a3c`, bWAPP
`0572a15e6ea4d2139339882c`, VulnNodeApp `9c52d54a330a6a722bc11103`.

## Pinned SecLists content discovery — 2026-11-01

Added the pinned SecLists `Discovery/Web-Content/common.txt` manifest entry
(commit `00f80ec9cc39bed63ee40cf6805a6b1b77e87644`, 38,536 bytes, SHA-256
`47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a`). The
request-file mode is GET-only, requires a queryless directory plus substring filter
and max 1..25, rejects traversal/URL and action-like paths, and compares two unique
not-found controls before probing. Unstable controls fail closed with every selected
path counted untried; successful differences become endpoint observations, never
vulnerability findings. Positive Juice Shop `/ftp` and SPA soft-404 `/AdminTools`
negative controls passed. The bounded seven-app lesson summary is
`anubis-data/training/20261101T044355-content-discovery/summary.json`; all seeds ran,
VulnerableApp failed closed on dynamic controls, and other apps tried three of the
fifteen selected-filter paths. Results are coverage measurements, not a clean scan.

## Explain external-tool budget stops — 2026-11-01

External scanner cancellation caused by gateway budget reservation now reports the
tool name, requests sent, one-third allowance and gateway reason. The bounded escaped
fixture run `109e56783d0aa972621df515` reached 30 tool requests under
`--max-requests 90`; stderr identified the budget stop, and the result was partial.
`make check` and `make build` passed. The fixed ratio remains a configuration gap to
evaluate after comparing request coverage across all seven local apps.

The comparison baseline `20261101T041050-curriculum` then reached all seven local
apps with the built-in profile. All seven scans remained partial; the VulnNodeApp
LFI canary reproduced after four of twelve selected candidates. Session-cookie and
canary-content leak checks passed. IDs, counts and remaining per-app gaps are in the
[lab matrix](lab-coverage-matrix.md); this was a local run only.

## Dalfox v3 bounded query scan and gateway HEAD support — 2026-11-01

The Dalfox v3 adapter supplies only the parameter names already present in an
operator-selected GET URL and uses `--skip-discovery`; this prevents unrelated
form POST attempts while retaining explicit query testing. On authenticated bWAPP
low, run `aad3535874869361955571e1` produced four Dalfox potential records with 30
tool requests and zero POST denials. The escaped loopback control
`7877891317a5e54c17e1032c` produced zero Dalfox findings after 30 requests. Both
are partial because the global policy reserves only one third of `--max-requests`
for scanner tools. The bWAPP high-level XSS page still reflects a marker verbatim;
the historical no-finding run is no longer considered a patched negative control.

The gateway accepts zero-body HEAD requests under the same scope, rate and request
budgets as GET. HEAD with a request body and unsupported methods remain denied;
regression tests cover both paths. `make build check` and the labelled benchmark
passed 63/63. No external target was contacted.

## Semgrep bundle timeout and fresh data-home toolchain — 2026-11-01

Semgrep defaulted to a five-second per-rule timeout and reported one timeout on a
368 KB Juice Shop bundle. The adapter now explicitly uses a bounded ten-second
per-rule timeout, while the whole subprocess remains capped at three minutes. A
regression test locks the CLI argument; `make build check` and the 63-case corpus
pass. The fresh-home Juice Shop scan `23ae71c0cde140c172e77119` completed with zero
Semgrep analysis errors; one bundle >1 MiB was skipped and remains a coverage gap.
A synthetic JS taint pair `1628570711042cb5a95ec1ca` yielded one potential on the
unsafe sink and none after `DOMPurify.sanitize` (2 files, no analysis errors).
An isolated attempt to include the 1.24 MiB bundle with a 2 MiB Semgrep cap took
8.58 seconds but returned a parser/syntax error; the default skip remains until
large-bundle parsing can be handled explicitly.

Fresh user-local tool install at ignored
`anubis-data/training/clean-install-20261101`: `tools install all` completed for
9/9 tools without invoking sudo; `doctor --json` detected 9/9. `templates update`
installed 14,126 hash-locked templates, and a fresh-home Nuclei scan
`b541a6244471823be3a0fa72` produced the expected single potential from the local
Git-config fixture. This tests a fresh data home on this machine, not a separate
OS/host. Latest seven-app built-in rerun: `20261101T034659-curriculum`; all seeds
reached, all scans partial. No external targets were contacted.

## Nuclei `git-config` positive/patched fixture pair — 2026-11-01

Managed Nuclei v3.11.1 ran the exact pinned template ID `git-config` through the
Anubis gateway against a temporary loopback fixture. Positive scan
`51e604facc3a6460551cfd3d` used one Nuclei request and produced
`Git Configuration - Detect` as potential; the built-in verifier independently
reported a verified Git config disclosure. Patched scan
`7d079ed13ab816e0cf8a7fa5` returned 404 and produced no Nuclei finding. Both scans
used template snapshot SHA-256
`ed8b29370c7a9e26ab7828461bbc15bfa89fb3e6e75fab440ef6c80b9d5160c7`; both remain
partial. This calibrates one template/fixture pair, not broad accuracy. No external
target was contacted. Full details are in [Hermes](hermes.md) and the [lab
matrix](lab-coverage-matrix.md).

## Build/race verification and seven-app curriculum rerun — 2026-11-01

The current POST schema guard and JSON POST SQLi replay changes passed
`make build check` (build, vet, race tests) and the labelled benchmark (63/63).
`doctor` detects Semgrep and all other managed tools. The seven-app harness reached
all seven seeds again; latest raw results are in the ignored
`anubis-data/training/20261101T033215-curriculum/summary.json`, and scan IDs plus
per-app counts are in [lab coverage matrix](lab-coverage-matrix.md). The scans
remain partial. VulnNodeApp's pinned SecLists canary check reproduced as expected
with 4/12 candidates tried; the result remains potential. No external target was
contacted. Source checkpoint: `9f971d8`.

Juice Shop follow-up `7e8569d79ac99d4c5637d88a` sent one explicit JSON login POST
with dummy invalid credentials and received HTTP 401. The scanner recorded an
access gap and did not continue body probes. This is a gate control only, not
authenticated write coverage; see the lab matrix.

## Same-action POST ambiguity and gateway field allowlist — 2026-11-01

Lab review showed bWAPP's `/xss_post.php` has three POST forms sharing one action.
`--post-form` alone could otherwise make a crawler choose and submit a security
selector or navigation form. The scanner now suppresses automatic submission when
one page has multiple POST forms for an authorized action, records a coverage gap,
and directs the operator to a specific request-file body.

The external gateway now requires a POST to match an exact operator-authorized
action and an Anubis-discovered unique/non-sensitive form schema; content type must
be urlencoded and field names must be in the discovered schema. Ambiguous actions,
sensitive forms, arbitrary fields and oversized bodies are blocked. Explicit
request-file POSTs remain operator-authored core requests. Race tests cover the
accepted field set and blocked unknown/ambiguous cases.

bWAPP retest: low `d0b2561bdd198fabee5fa22e` (20 requests, 2 unique potential
reflections, no automatic POST); high `f89ba86614394d44be2df753` (20 requests, 0
potential, no automatic POST). Session level remained low. `make build check` and
benchmark 63/63 passed. Latest seven-app curriculum `20261101T031757-curriculum`
was rerun after this gateway change: `anubis-data/training/20261101T032750-curriculum/`.
All seven seeds reached; all scans remain partial and the VulnNodeApp LFI canary
assertion passed. Details: [Hermes](hermes.md), [matrix](lab-coverage-matrix.md).

## JSON POST SQLi controls and duplicate form replay suppression — 2026-11-01

Explicit request-file JSON POST scalar fields now use bounded SQL error and
boolean-differential controls while preserving sibling values and JSON content
type. Replay uses the exact JSON body model; error-based finding PoCs retain the
JSON body and Content-Type. A synthetic positive test verifies baseline, quote,
benign control and repeat behavior; boolean-only results remain potential. The
VulnNodeApp `/blind-sqli` lesson was exercised with an authenticated JSON POST
fixture (`31ba44e2cc1527af022ec41b`): transport worked, 17 requests, no repeatable
database-error or stable differential, zero findings. This is an inconclusive
blind-SQLi result and not a negative control.

The same bWAPP `/xss_post.php` action had been tested via request-file and then
replayed by authorized form discovery, duplicating two parameter candidates.
Crawler form submission now skips an exact action already covered by an explicit
POST request. Regression test ensures explicit request input still receives its
own bounded tests and the form is not automatically replayed. bWAPP low result
`e675678b3993e2882dc0b48d`: 2 unique POST reflection potentials (previously 4);
high patched session `a73234e77d0ff814cdb315e0`: 0 candidates. Session restored to
low after the negative control. Both are partial; XSS execution is not verified.

Validation: targeted scan/request regressions, full `make build check` (vet + race)
and benchmark 63/63 passed. Full seven-app curriculum after these changes reached
all seven seeds: `anubis-data/training/20261101T031757-curriculum/`; all scans remain
partial. See [Hermes](hermes.md), [matrix](lab-coverage-matrix.md) and [progress](progress.md).
See [Hermes](hermes.md), [matrix](lab-coverage-matrix.md) and [progress](progress.md).

## Exact Nuclei template selection and lab controls — 2026-11-01

Added repeatable `--nuclei-template-id ID` (maximum ten). Anubis accepts only
simple lowercase IDs, rejects wildcards and paths, and supplies the exact IDs to
Nuclei's `-id` selector while keeping the pinned template snapshot, HTTP-only
protocol, no-OAST flag, gateway, rate and budget. `--skip-nuclei` remains
incompatible with explicit template IDs. Added adapter-argument and CLI selector
tests.

Training pair using official `owasp-juice-shop-detect`: Juice Shop positive scan
`38e31cf45b02fccd018765be` made one Nuclei request and produced one info-severity
technology fingerprint as `potential`; DVWA negative `c37d1f76100a67d3ff14a48c`
made one Nuclei request and produced no Nuclei finding. This calibrates only
template routing/matching for this technology fingerprint; it is not a vulnerability
detector accuracy claim. Earlier full-corpus Nuclei scans were partial and mostly
spent quota on denied methods. Downstream tool phase budgeting now excludes tools
without runnable targets/candidates; unit tests cover the explicit-Dalfox/no-Nuclei
case.

Validation: `make build check` (race suite) passed before lab runs; targeted positive
and negative runs completed within one Nuclei request each. Source checkpoint can
be found with `git log --oneline --grep='add exact Nuclei template selector'`.

## Managed Nuclei templates and budget opt-out — 2026-11-01

Installed all nine registered binaries in `anubis-data` without sudo. Nuclei
v3.11.1 updated its official template corpus; the original 4 MiB per-file
validation limit rejected `http/technologies/wordpress/plugins/wordpress-plugin-detect.yaml`
(10,079,081 bytes). Increased the per-file cap to 16 MiB while retaining the
512 MiB total and 50,000-file snapshot bounds. Errors now identify the rejected
relative path and observed size. The installed snapshot contains 14,126 files,
73 MB, SHA-256 `ed8b29370c7a9e26ab7828461bbc15bfa89fb3e6e75fab440ef6c80b9d5160c7`.

Trained the template stage against the local DVWA login page:
`81e6445ca73baeb91f9e1c28`, 21 total requests (1 crawl, 20 tool), 2 header
observations, no potential/verified findings; partial after the bounded Nuclei
phase ended. Fifteen attempted POST requests were refused by the gateway before
reaching DVWA. This is a method-policy success but a template-coverage gap; no
Nuclei positive/patched pair is calibrated yet. Added `--skip-nuclei`; skipped
tools are removed from fair phase allocation so a selected verifier gets the
remaining allowance.

Validation: template updater/import, actionable oversize-file regression,
`make build check` (vet + race), and labelled benchmark 63/63. The displayed
benchmark is confined to its labelled in-memory corpus and does not validate
Nuclei accuracy. Tool inventory and training details are in [Hermes](hermes.md),
[progress](progress.md) and [handoff](handoff.md).

Source checkpoint: `git log --oneline --grep='expose bounded Nuclei skip option'`.

## Managed Dalfox v3 and explicit XSS verifier targets — 2026-11-01

Dalfox v3.2.4 installed successfully without sudo after fixing two manager/adapter
compatibility issues: select the official per-archive `.sha256` sidecar when the
release's aggregate checksum omits platform binaries; use `--version` for the v3
version probe. The adapter selects v2/v3 argument families, uses v3 `--workers`,
`--rate-limit`, `--skip-mining`, `--retries 0`, and bounded `--scan-timeout`, then
parses v3's JSONL metadata + finding records. The emitted same-origin scoped payload
URL is retained as the operator curl PoC; all Dalfox records remain potential.

Added `--dalfox-target` (up to 10 scoped GET URLs with query parameters), allowing
operator-selected independent candidate generation even when Anubis built-ins did
not detect a reflection. bWAPP low scan `f0e9847ba379801bce18363e` produced 2
built-in and 4 Dalfox potential findings; high explicit-target control
`6c5ade04a20d48852f5a552c` produced no XSS findings. Scope validation rejected an
outside URL before launching the tool. Gateway denial messages now include the
denied HTTP method.

Validation: manager-sidecar, Dalfox v2/v3 argument, v3 output/PoC and gateway tests;
`make build check` (vet + race tests); synthetic benchmark 63/63 with unchanged
metrics (verified 17/0/0/32, reflection 5/0/0/4, coverage 2/0/0/3). Full seven-app
built-in curriculum from `20261101T021642-curriculum` remains current; these changes
were separately exercised on bWAPP. Browser execution was not used, and the high
control did not yield a Dalfox or built-in candidate. Nuclei remains uninstalled in
this data-home and is recorded as a toolchain gap.

Source checkpoint can be found with `git log --oneline --grep='add Dalfox v3 verifier targets'`.

## Method-aware API handling and external-tool budget enforcement — 2026-11-01

Source change: a successful explicit non-GET request to the exact seed route now
explains a seed GET `405 Method Not Allowed`; Anubis still records both method
results. Added `TestSuccessfulExplicitPostExplainsSeed405` and passed
`go test ./internal/scan`.

VulnerableApp LEVEL_8 POST transport control: scan
`b523d9ceb8148a534e9ad859`, 4 requests, 2 endpoints, POST 200 JSON / GET 405,
no findings. LEVEL_9 secure username-enumeration control: scan
`2784465e9d90e538d0ceb271`, 6 requests, 3 endpoints, 0 findings; the tested
existing and nonexistent usernames returned the same generic error. This does not
claim username-enumeration detection. No account state was changed; only dummy
credentials were used.

Plan/TODO/matrix/Hermes updated. `make build check`, 63-case benchmark and the
seven-app curriculum passed. Follow-up bWAPP GET/Search low/high scans:
`b495f0ffd1ec88078b714143` / `9791e2a6e88f4bc3225e076c`; POST/Search low/high
scans: `b1bf74a01ce097b84b1d32dc` / `53cf71c6be8cd59f10a35e04`. All positive
low-level controls were verified and high-level controls had 0 SQLi findings.
Managed sqlmap used its 33-request allowance; after
the first gateway budget denial, its subprocess was terminated. The run
`1e7df4dbba3705f003d5ae58` retained the built-in verified finding, while sqlmap
itself did not match before budget. A pre-fix run generated 1,842 denied requests;
gateway-linked tool contexts and `TestGatewayBudgetStopsActiveToolContext` now
cover the cancellation behavior. Latest build/check and 63-case benchmark passed.
Source checkpoint commit can be found with `git log --oneline --grep='cancel tool subprocess'`.
SecLists design remains documented in
[architecture](architecture.md#wordlist-and-payload-provenance).

## Pinned SecLists LFI verifier and full lab rerun — 2026-11-01

Commits: `7f04a75` (wordlist manager), `f50bce1` (seven-app matrix),
`76b7db5` (list-driven LFI canary verification), `cb92a72` (cancellation accounting),
`5d1334f` (round-robin list scheduling).

Implemented a pinned SecLists list manager (`wordlists list/install/update/verify`)
and explicit request-file integration. Each request names the route, scalar
parameter, candidate substring, marker and maximum of 1..25 candidates. The engine
verifies local list/license integrity, filters encoded/evasion candidates, respects
scope/rate/request budgets, repeats a marker-positive request once, and records
hash plus candidate accounting. Marker/file contents remain out of persisted
evidence; findings remain potential.

Validation: `make build check` (build, vet, race tests), synthetic benchmark 63/63,
full seven-app local curriculum, VulnNodeApp LFI positive control, patched negative
unit control, request-budget stop, scan cancellation accounting, list refresh
failure/cancellation, round-robin order, and report redaction. Latest lab artifact
(ignored): `anubis-data/training/20261101T020856-curriculum/`. Latest wordlist scan:
`083846c50a9606a9d0c8bac6` (258 requests, 4/12 selected candidates tried before
marker reproduction, 8 untried, 4 capped). Every lab scan remains partial where
coverage issues exist. No external assessment was run in this checkpoint.

Next: exercise an authenticated JSON/API lesson in VulnerableApp, then continue
OAST/containment/portability roadmap. External target
work remains gated on verifying the complete current program scope.

## Managed SQLi/OAST tools and selected nonce workflow — 2026-10-31

Commit subject: `feat: add managed SQLi evidence and scoped token preflight`.
Sqlmap and Interactsh client managed install verified; detection-only SQLi
evidence obtained from DVWA; selected-request nonce refresh tested on one-use
fixture and DVWA. OAST unavailable-provider behavior tested; real callback
correlation and browser containment remain unvalidated. Complete results and
version details: [training-continuation.md](training-continuation.md).

## Authenticated curriculum and explicit POST — 2026-10-31

Commit subject: `feat: replay scoped POST requests and train authenticated lab workflows`.
See [training-continuation.md](training-continuation.md) for seven-service
curriculum, authenticated controls, managed Dalfox/Semgrep execution, measured
coverage and remaining limitations. This checkpoint does not complete the entire
post-Hermes roadmap.

## Cookie/discovery implementation checkpoint — 2026-10-31

Commit subject: `feat: import Netscape sessions and discover robots and sitemaps`.
Details, measured seven-service baseline, validation and remaining milestones:
[execution-20261031.md](execution-20261031.md).

Checkpoints describe source state and reproducible verification. They are not
runtime scan-resume checkpoints. Local Git commits preserve source; ignored
evidence, private inputs, toolchains, containers and volumes need separate backup.

## CP-001 — Documentation and existing alpha baseline (2026-10-31)

Git history is being initialized for the existing workspace; no remote/push is
part of this step. The checkpoint commit subject is
`chore: checkpoint documented Anubis alpha baseline`.

The host has no Git author identity configured. Automated local checkpoints use
the explicit identity `Anubis Checkpoint Bot <anubis-checkpoint@localhost>` via
per-command Git settings, not an invented operator identity or global config.
Configure a real developer identity locally before creating human-authored commits.

Included: scoped Go engine, header-assisted sessions, tool adapters/lifecycle,
SQLite/MD/JSON output, 28-case corpus, six-app Docker topology, corrected Node
Dockerfile, README/ignore rules, architecture, progress and developer handoff.

Prior validation: build/unit/vet/race passed; labelled benchmark 28/28 passed.
Docker readiness artifact:
`lab/docker/results/20261031T143614-extended-ready/http-checks.json` (ignored).
DVWA authenticated built-in result:
`anubis-data/integration/dvwa-auth-final/artifacts/f4b8f81e665c8d94a5b7aaf4/`.
Previous managed DVWA result:
`anubis-data/managed-lab/artifacts/b477d841f52317f421413da5/` (cancelled at 90s,
Semgrep unavailable; do not treat as full adapter coverage).

Next: reproducible six-app assessment, access/error-page coverage controls,
regression cases for observed gaps. Current next steps live in `progress.md`.

## CP-002 — Coverage gates, budget classes and disclosure verifiers (2026-10-31)

Scope: finish the inherited access/coverage gate work, upgrade the labelled
corpus harness, add request-budget classes with a reserved verifier tail, add
verified file/source-map disclosure probes, add masked static-JavaScript
credential observations, and fix three coverage defects found by live-lab scans
(probes skipped after a root redirect, path-scoped targets never probed, wrong
entrypoint silently empty).

Validation (all executed on this host):

- `make build` — OK.
- `make check` (`go vet ./...`, `go test -race ./...`) — OK.
- `./bin/anubis --home ./anubis-data lab benchmark` — 48 passed / 0 failed;
  Verified TP=12 FP=0 FN=0 TN=22, Reflection TP=5 FP=0 FN=0 TN=4,
  Coverage TP=2 FP=0 FN=0 TN=3.
  Artifact: `anubis-data/artifacts/lab-benchmark-20261031T152255.415335941.json` (ignored).
- Builtin-only bounded lab scans (ignored artifacts under `anubis-data/artifacts/`):
  DVWA `44c45b94728e6d8536b287aa` (crawl=2 verify=4, login-form access gap,
  no findings), Juice Shop `f501002f2d47d966cba3b67b` (crawl=10 verify=13,
  11 surfaces), bWAPP `7dc1fb9e7ca51902dc4b11f4` (302 chain to `login.php`,
  access gap), VulnNodeApp `b6ba4f2af6ad9118765601e9` (crawl=5 verify=11,
  two verified source-map disclosures, severity low),
  VulnerableApp `8acdc2718a6e01a13c1779b1` (crawl=5 verify=5, probes inside
  `/VulnerableApp/`, origin-root path-scope gap recorded).
- Manual confirmation of the VulnNodeApp source maps: HTTP 200 with JSON
  `mappings`/`sources` (76 213 B and 311 949 B), soft-404 control path 404;
  `/.env` and `/.git/config` 404 with the same body as the control, so they were
  correctly not reported.

Gaps carried forward: no browser XSS verification, no verified credential impact,
no authenticated baseline in this checkpoint (operator session required), SPA
discovery for VulnerableApp/WebGoat still limited, per-stage reporting for tool
gateway traffic still JSON-only.

Measured numbers and reasoning live in [hermes](hermes.md); this entry records
source state and reproducible verification only. Source commit for this
checkpoint: subject `feat: coverage gates, budget classes and verified disclosure
probes` (resolve with `git log --oneline --grep='verified disclosure probes'`).

## Creating the next checkpoint

```sh
make build
make test
make check
./bin/anubis --home ./anubis-data lab benchmark
git status --short
git diff --check
# Review changed source/docs and staged paths before committing.
git add README.md .gitignore Makefile go.mod go.sum cmd internal scripts docs lab/docker
git diff --cached --stat
git commit -m 'feat: describe the completed change'
git log -3 --oneline
```

Ignored files must not be force-added. `.gitignore` does not untrack files that
were committed previously and is not a secret scanner. Before any future push,
review `git ls-files` and the staged diff for credentials/private program data.
No Git remote is needed for local checkpoints. Append a checkpoint entry with
tests, expected/actual outcomes, gaps and local evidence paths. A commit cannot
contain its own SHA; find its SHA by subject and record it in the next checkpoint
or handoff update.

## 2026-11-01 — evidence, workflow and GET recovery checkpoint

Source subject: `feat: correlate evidence and add bounded workflows and GET recovery`
(resolve its SHA with `git log --oneline --grep='bounded workflows'`). Previous
reference review checkpoint: `0eb9a37`; previous implementation: `c322a2d`.

Implemented context/method-aware evidence IDs, typed sequential workflows, fair
origin scheduling and tool quotas, repeated issue counts, sanitized GET frontier
snapshots/resume, optional isolated static discovery cache and SQLite schema 3.
No reference-project code was copied/executed. README, progress, architecture and
handoff reflect the current contracts; [detailed evidence and next gates](provenance-workflow-resume.md).

Validation: build/vet/race tests, 48/48 labelled corpus, seven-service curriculum,
DVWA impossible workflow controls, managed sqlmap/Dalfox evidence, live GET resume,
kill/restart fixture and schema migration preservation. Existing labs were left
running. All lab scans remain partial; source-map observations and potential tool
matches are not counted as verified vulnerabilities. Private runtime evidence is
ignored and requires separate transfer. No external assessment or remote push.

## 2026-11-01 — developer takeover checklist

Implementation baseline resolved to `05d7dec`. Added
[developer-todo.md](developer-todo.md) with ordered takeover commands, workflow/form
controls, module-level lab curriculum, OAST/browser acceptance gates, portability,
recovery and return-handoff checklist. Linked from README, handoff and progress.

Documentation-only checkpoint; local documentation links and `git diff --check`
passed. No engine changes, lab reruns or new scan coverage claims. Commit subject:
`docs: add ordered developer takeover and acceptance checklist`.

## 2026-11-01 — roadmap updated from reference review

Updated [anubis-plan.md](anubis-plan.md) with adopted concepts, current
implementation limits and active milestones for workflow controls, module-level
lab coverage, OAST validation, browser containment, portability and optional
stage resume. Marked the original recommendations in
[reference-review.md](reference-review.md) as a historical snapshot to prevent
duplicating work already present in Anubis. Local plan links and `git diff --check`
passed. No engine tests were run for this documentation change.

Re-review pass on 2026-11-01 checked the reference files again and added concrete
notes on stratified verifier sampling, stage signatures, coverage manifests and
multi-session safeguards. Active roadmap now starts with candidate fairness and
coverage accounting. No reference tools were executed. Other engine files were
already modified in the shared worktree; this docs checkpoint stages only these
documentation files and leaves those changes untouched.

## JSON request/workflow continuation

Implemented top-level scalar JSON probes for explicit request-file POSTs,
JSON-response reflection parsing, JSON curl PoC content type/body, and safe
workflow interpolation into JSON string values. Nested object/array fields are
not probed; SQLi replay remains urlencoded-only. Validation: `make build check`,
63-case corpus, and a VulnerableApp rerun (69 requests/60 endpoints; still partial,
API lessons not reached). Engine tests cover JSON shape/reflection/PoC; detailed
result in Hermes and ignored evidence under
`anubis-data/training/20261101T012235-curriculum/`. Next is explicit API lesson
training and lab-only canary path-traversal oracle. Not ready for external scan.

After operator feedback, the review scope was widened to inventory both repo
architectures and Blackrecon's pipeline/engine/resource/browser layers. Updated
the review with stage capability contracts and the limits around workflow
differential testing. Still not a line-by-line audit of every engine/dependency.

## 2026-11-01 — built-in SQL injection verifier, probe expansion, workflow hardening, lab matrix

Engine checkpoint after the ordered takeover in [developer-todo.md](developer-todo.md).
New: `internal/scan/sqli.go` (error-based SQL injection verified with a
type-preserving control and a repeated identical signature; boolean differential
kept `potential`), four additional disclosure probes (`.git/logs/HEAD`, `.htpasswd`,
`/id_rsa`, `.env.local`, `.env.production`), clicked-submit fidelity in form
discovery, and workflow hardening (header revalidation after interpolation, empty
extractor rejection, extracted values registered as runtime secrets). Two real
defects were found by new tests and fixed: interpolated CRLF header injection and a
SQL probe replay that dropped the token preflight.

Measured: `make build check` green; labelled corpus 63/63 with verified
17/0/0/32, reflection 5/0/0/4, coverage 2/0/0/3; kill/restart fixture still passes.
Curriculum rerun on six live services (Juice Shop, VulnerableApp, DVWA low,
DVWA impossible, VulnNodeApp, bWAPP) with per-module expected/observed in
[lab-coverage-matrix.md](lab-coverage-matrix.md); real SQL injection confirmed on
Juice Shop, DVWA low and VulnNodeApp, and none on DVWA impossible (negative
control). WebGoat/WebWolf were not exercised (operator session not supplied).

Real-target integration check on one explicitly scoped private program wildcard: GET-only,
1 rps, 45 requests, 39 out-of-scope URLs refused without a request leaving scope,
0 verified/potential findings. Apex inclusion came from the operator's wildcard and
still needs confirmation against the full 9-entry scope list.

No lab reset, no toolchain update, no external tool invocation and no push. Commit
subject: `feat: add built-in SQL injection verifier and harden workflow controls`.

## 2026-11-02 — optional WPScan stage

Added managed WPScan installation (official Ruby gem in the selected Anubis data
home; no sudo), package integrity pinning and local DB update; optional CLI
`--wpscan` / `--wpscan-apikey` with `WPSCAN_API_TOKEN` fallback; five observed
concrete scope roots maximum; passive single-thread scan through the target gateway
and shared request budget. API token is runtime-only and scrubbed. API requests
are explicit because WPScan receives component/version identifiers outside the
target gateway. Advisories remain `potential`; component/version detections are
`observation`. Current adapter does not forward Anubis auth headers/cookies. See
README, architecture, developer TODO, handoff and progress for boundaries.

Local loopback fixture scan `f59813f85f84d22b87ebb21c`: WPScan 4.2.0, 5 target
requests, 4 observations, no API token, no public target. This validates the
managed binary/database/gateway mechanics, not real WordPress coverage or advisory
accuracy. `make verify` passed after the final source/test changes (69-case corpus,
race suite, checkpoint isolation, DOM SAST and OAST fixtures). Pending work:
WordPress positive/patched lab, operator-provided API token integration, auth
forwarding design and accuracy measurements. No commit/push performed.
