# Lab coverage matrix (2026-11-01)

## Verifier regression replay — 2026-12-07, build 5e4104f

After the GET-header and SQL control fixes, `scripts/train-seven.py` completed on
all seven local apps with fixture authentication where required. Every seed was
reached; all verdict counts equal the earlier `20261207T204555-curriculum` replay.
Total HTTP requests were 687 (DVWA used one fewer request). Raw summaries remain
private in `anubis-data/training/20261207T214321-curriculum/summary.json`.

| App | Scan ID | Requests | Verified / potential / observation |
| --- | --- | ---: | --- |
| Juice Shop | `509770b8a79fa6c1f7dbebac` | 67 | 1 / 0 / 10 |
| DVWA low | `566c05cf46ccd0f0b880ca68` | 116 | 2 / 1 / 56 |
| VulnerableApp | `8b42c4daf043a6f287d40749` | 69 | 0 / 0 / 4 |
| WebGoat | `0fd757cdf96169bd42264491` | 38 | 0 / 0 / 7 |
| WebWolf | `71712bfaec46e6115827fe7a` | 38 | 0 / 0 / 9 |
| bWAPP | `a78f0673ea4ca0f6234126ad` | 101 | 0 / 4 / 21 |
| VulnNodeApp | `1edf7018464b9346f91e35fa` | 258 | 2 / 2 / 58 |

The separate `ANUBIS_TRAIN_ONLY=dvwa ANUBIS_DVWA_SECURITY=impossible` replay
(`1210470cfe7e2203c01c46fe`, 113 requests) produced zero verified findings and zero
reflection candidates, versus one reflection candidate at low security. Both
nonce workflow steps passed; the fresh-token escaped-response assertion passed.
Evidence: `anubis-data/training/20261207T214445-curriculum/summary.json`.
Cookie/canary leak assertions passed in both runs.

All results remain `partial`. This replay validates the existing builtin lessons
and selected control paths; it neither repeats external-tool coverage nor proves
every lesson in these apps was assessed. Ordinary crawling remains token-unaware;
the explicit DVWA control workflow supplies fresh tokens.

## Seven-app curriculum and integrated tool replay (2026-12-07)

Both current harnesses were replayed against the seven loopback apps after the
operator brought the Docker lab up. They use fixture sessions where required and
do not send requests beyond the local lab gateway. Complete per-scan details and
private evidence are retained under the ignored training data home:

- Builtin curriculum: `anubis-data/training/20261207T204555-curriculum/summary.json`
  (7/7 seeds reached; total 688 requests; all results `partial`). Juice Shop had
  one verified control and the expected SecLists parameter canary; DVWA had two
  verified controls and one potential reflection lead; VulnNodeApp had two
  verified controls and the expected path-traversal canary. Other app outputs are
  observations/leads, not proof of detector completeness.
- Integrated tool plan: `anubis-data/training/20261207T204748-tools-seven/summary.json`
  (7/7 seeds reached; 68 requests per app; all results `partial`; no tool/template
  updates). Katana, Nuclei, Dalfox, Semgrep and DOM SAST versions and hashes are
  recorded. Enabled stages ran when eligible; Nuclei/Dalfox/Katana cancellations
  under the explicitly bounded harness are coverage gaps, not clean scans.

The lab replay confirmed orchestration and positive canary paths but did not
measure production FP/FN, demonstrate maximum unbounded scan coverage, or justify
external use. Keep interpreting `partial` and the recorded issues per scan.

### Katana proxy-preflight scope noise

Katana v1.8.0's Burp detection helper sends `GET http://burpsuite/` through the
configured proxy. As Anubis supplies its guarded gateway as that proxy, this
probe was previously recorded as a denied off-scope gateway issue even though it
was not discovered from target content. Anubis now intercepts this exact
Katana-only URL locally before the guarded fetcher. A gateway regression test
confirms zero upstream calls and confirms a similar but non-exact off-scope URL
still gets normal scope denial. This interception is not a general relaxation
of scope policy.

## OAST loopback lesson — collection separate from verdict (2026-11-02)

No Docker lab app can reach a host collector (the lab network is `internal` with no
gateway route), so the end-to-end OAST path is trained against a loopback fixture:
`/fetch?url=` performs one server-side GET (SSRF-like), `/no-fetch?url=` ignores the
value. Anubis injects a unique 128-bit token into `url` via `oast_probe`, the
bundled collector records the hit, and the correlation stage maps it back.

| Target | Endpoint | Scan ID | Requests | OAST tokens | Collected hits | Matched | Findings |
|---|---|---:|---:|---:|---:|---:|---:|
| loopback SSRF-like fixture | `/fetch?url=placeholder` | `c29f63023d5555c01769feec` | 11 | 1 | 1 | 1 | 1 `potential` |
| loopback control (no fetch) | `/no-fetch?url=placeholder` | `eba01c5606b413e0ef94e748` | 11 | 1 | 1 (previous session) | 0 | 0 |

The control scan shares the collector hit file with the positive run, so its single
collected hit is the previous scan's token and is counted as `unknown_hits`; that is
the intended fail-closed behaviour, not a match. `oast correlate` replayed the
positive registry into the same one-finding result. Registry mode was 0600 and the
collector summary contained no cookie/authorization/placeholder material. Private
summary: `anubis-data/training/20261102T004922-oast-ssrf/summary.json`.

This proves loopback collection, injection binding and correlation. It does not
prove an external provider, public callback routing, or SSRF impact.

## JSON API positive/patched lesson (2026-11-02)

| App | Endpoint (positive) | Endpoint (patched) | Scan ID | Requests | Positive SQLi | Patched SQLi |
|---|---|---|---:|---:|---|---|
| VulnerableApp | `ErrorBasedSQLInjectionVulnerability/LEVEL_2?id=1` | `UnionBasedSQLInjectionVulnerability/LEVEL_3?id=1` | `c321c5a082b19cb40724516e` | 17 | 1 `verified` (error-based, `id`) | 0 |

Both endpoints are JSON APIs (`text/plain` JSON body for the unsafe one,
`application/json` for the prepared one). Parameter-name discovery used the pinned
`web-parameter-names` list with `candidate_exact=id`, one candidate, 1 thread and
2 rps. Measured nuance: Anubis sends `Accept: text/html,application/javascript,...`,
so the vulnerable endpoint answers an **HTML error page** for the marker probe; that
reflection is a `potential` lead (an HTML echo), not a JSON observation, and it is
not XSS verification. JSON echo promotion stayed at zero.

## DOM SAST classic-script fixture (2026-11-02)

`python3 scripts/train-dom-sast.py` now serves four assets on an ephemeral loopback
server: `positive.js` (module, innerHTML), `patched.js` (module, textContent),
`legacy-sink.js` (classic `with` + innerHTML), `legacy-safe.js` (classic `with` +
textContent).

| Scan ID | Stage | Inputs | Positive lead | Patched lead | Legacy positive | Legacy safe |
|---|---|---:|---:|---:|---:|---:|
| `9a067f3b320530f7fd47e73a` | completed | 4 | 1 | 0 | 1 (line 3, col 5) | 0 |

The fallback is triggered only by the strict-mode `with` diagnostic; the second
parser run uses the separately pinned classic-script config. Findings remain sink
patterns (`potential`), and no source text reached the artifacts.

## Minified bundle parser measurement (2026-11-02)

| Input | Size | Semgrep 1.183.0 | ESLint DOM SAST 10.14.0 |
|---|---:|---|---|
| Juice Shop `main.js` (rolldown bundle) | 1,242,633 B | `Syntax error` code 3, no span, 0 results (unchanged with `--timeout 180`) | parses; 7 sink `potential` (scan `1c4b98c9f4ee486493695a53`) |
| synthetic minified modern syntax | ~150 B | positioned `PartialParsing` (2 spans), 1 taint result | parses; 1 warning on unsafe file, 0 on safe file |
| synthetic 1-line 1.17 MB file | 1,177,850 B | rule timeout, not a syntax error | not run (size limit 4 MiB would accept it) |

Semgrep coverage stays `partial` for the bundle; DOM SAST is the independent
sink-pattern signal. Neither path proves taint flow, reachability or browser
execution.


## DOM SAST classic-script parser fallback (2026-11-02)

The ESLint module-mode parser rejected DVWA's `dvwa/js/dvwaPage.js` because a
classic `<script>` may use `with`. A narrow fallback now re-runs only assets with
that specific strict-mode diagnostic using the separately pinned classic-script
config. Other parser failures continue to mark the stage partial. Authenticated
replay `python3 scripts/train-dom-sast-seven.py` completed DOM SAST on all seven
apps; all full scans remained partial for other coverage constraints. Findings are
still sink-pattern leads only and counts match the prior DOM SAST replay.
Private summary: `anubis-data/training/20261102T001026-dom-sast-seven/summary.json`.

| App | Scan ID | Requests | JS inputs | DOM SAST | Sink potentials |
|---|---|---:|---:|---|---:|
| Juice Shop | `77cf6c623cf4eac8b929f29a` | 24 | 7 | completed | 11 |
| DVWA (fixture session) | `f3a45c23c6bbdcc039532770` | 24 | 1 | completed | 0 |
| VulnerableApp | `8a42fafd91f2610a35a0e6e8` | 15 | 1 | completed | 6 |
| WebGoat (fixture session) | `3c5460a304433beab2ece0ce` | 25 | 1 | completed | 0 |
| WebWolf (fixture session) | `0dd5b2f052b25ded3da44704` | 21 | 29 | completed | 6 |
| bWAPP (fixture session) | `f92d7a5423265c4346d172e4` | 38 | 1 | completed | 1 |
| VulnNodeApp (fixture session) | `93d4562f539ef1186c70a217` | 53 | 1 | completed | 3 |

This validates parser/runtime recovery for the known DVWA syntax and regression
coverage for the seven applications. It is not source-to-sink validation, browser
execution, or a clean assessment result.

## Opt-in OpenAPI path discovery on seven local apps (2026-11-02)

`--api-catalog` probes four fixed conventional paths per included origin using
scoped GET requests, then indexes only recognized OpenAPI 3 / Swagger 2 JSON. The
seven-app sweep used builtin-only mode, 1 thread, 1 rps, and a 25-request cap per
app. All seven scans completed as partial within 6–25 requests. No app exposed a
recognized catalog, so this validates request-budget behavior and confirms the
existing synthetic parser tests remain the only positive catalog evidence. No
non-GET catalog operations were eligible or sent. Summary:
`anubis-data/training/20261101T235947-api-catalog-seven/summary.json`.

| App | Scan ID | Requests | Status | Recognized catalogs |
|---|---|---:|---|---:|
| Juice Shop | `02c8178fcc25462f33e73014` | 22 | partial | 0 |
| DVWA | `b060c0c12b4dd363eb5b8977` | 15 | partial | 0 |
| VulnerableApp | `8eebd3502897357d53ec2834` | 24 | partial | 0 |
| WebGoat | `2c15b2d24354b1250300f67b` | 25 | partial | 0 |
| WebWolf | `05bc79471e93cacc1a78f4f6` | 25 | partial | 0 |
| bWAPP | `ec8c2bd1b586e0c653055254` | 6 | partial | 0 |
| VulnNodeApp | `7d58521d72cec45f7dc88c1c` | 25 | partial | 0 |

## Explicit JSON API echo classification (synthetic controls)

The request-body scanner now distinguishes an API echo from an HTML-reflection
lead. Synthetic `api-json-echo` scan `12771c7c113da047b12a3e54` sent 15 requests
and emitted one `observation` on `/query`, zero `potential` findings. The patched
`api-json-no-echo` control `80d7e0dacab0b7a09c917eda` also used 15 requests and
emitted no finding. Both runs completed; an `apiKey` canary remained absent from
the evidence/PoC fields. The labelled corpus matrix is 1 TP / 0 FP / 0 FN / 1 TN
for the expected input-echo observation, not for vulnerability detection. Summary:
`anubis-data/training/api-json-echo-20261101.json`.

The separately tested control where JSON request input is reflected in an HTML
response still yields a `potential` HTML lead. SQLi probes and deterministic SQLi
evidence on explicitly supplied JSON requests are unchanged. This adds confidence
to classification, not API security coverage. The opt-in `--api-catalog` probes
conventional document paths, but no matching positive/patched JSON API pair has
been identified in the seven Docker apps.

## Fresh home first scan (2026-11-01)

A normal scan from an empty mode-0700 home automatically installed the selected
toolchain and created the managed Nuclei snapshot before scanning Juice Shop at
`127.0.0.1:38101`. The command used 1 thread, 1 rps, max-pages 1, depth 0, a
30-request cap, and left updates enabled. Scan `5ccd897e838de212ee34a08e` used
20 requests (crawl/tool/verify: 1/10/9) and remained `partial`. Katana used 3/3
tool requests and Nuclei 7/7; the gateway enforced its allowance and verifier
reserve. The Nuclei snapshot contained 14,126 files and had SHA-256
`ed8b29370c7a9e26ab7828461bbc15bfa89fb3e6e75fab440ef6c80b9d5160c7`.

The selected stages installed Katana, Nuclei, Dalfox, Semgrep, and DOM SAST; other
tools remained absent because this origin scan did not need them. All 23,014 entries
in the temporary home were owned by UID 1000 and the home mode was `0700`. The
temporary home was removed after a mode-0600 summary was recorded at
`anubis-data/training/first-run-auto-update-20261101.json` (about 877 MB on disk).
Template/tool registry traffic occurred; the assessment target and all HTTP requests
were loopback-only. No candidate or vulnerability finding was produced. The result
is not a clean scan: the request/tool budget and blocked out-of-scope or POST actions
are recorded as gaps. This validates the first-run path on this Linux host, not
offline/cross-OS installation.

## Latest integrated managed-tool sweep (2026-11-01)

Replay `python3 scripts/train-tools-seven.py` summary:
`anubis-data/training/20261101T232913-tools-seven/summary.json`. Same profile as
the prior replay: one thread, 1 rps, 90 requests/app, 8 pages/depth 2, no tool or
template updates, loopback ports 38101–38107. The harness completed all seven apps,
checked auth-cookie values against CLI output and report artifacts, and required
Nuclei template provenance. Every scan stayed below cap and was `partial`.
The Nuclei fallback SHA-256 was
`a3cee04d134196542055f85264e3568ac80f2e79ff31996453402c8a2e9f6ca7` on all seven
tool-run records. No external target or OAST provider was contacted.

| App | Scan | Requests: crawl/tool/verify | Tool runs (requests/status) | Static stages | Findings: verified/potential/observation | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| Juice Shop | `e810d8698e550c9052c7a989` | 10/18/23 | Katana 10 completed; Nuclei 8 completed | Semgrep partial (5), DOM SAST completed (5) | 0/11/8 | partial; Semgrep parser/coverage gap |
| DVWA | `8ea8f8ab0b6effbfe5b4d7df` | 10/30/16 | Katana 10 cancelled; Nuclei 8 completed; Dalfox 12 cancelled | Semgrep completed (1), DOM SAST partial (1) | 0/1/15 | partial; ESLint fatal parse yielded tool-run `failed`, correctly mapped to stage `partial` |
| VulnerableApp | `275d111304330922a2521010` | 8/6/10 | Katana 6 completed; Nuclei 0 completed | Semgrep and DOM SAST completed (1 each) | 0/6/5 | partial; bounded discovery/gateway coverage |
| WebGoat | `89b8e07bdba7fb1d1e3126a1` | 8/1/17 | Katana 1 completed; Nuclei 0 completed | Semgrep and DOM SAST completed (1 each) | 0/0/5 | partial; policy/scope/discovery limits |
| WebWolf | `f7ac0a45b3215e314f93a0b1` | 8/10/13 | Katana 10 cancelled; Nuclei 0 completed | Semgrep and DOM SAST completed (29 each) | 0/6/8 | partial; Katana allowance and policy limits |
| bWAPP | `208bc6a1ef1d6a0277a87801` | 10/21/37 | Katana 1 completed; Nuclei 8 completed; Dalfox 12 cancelled | Semgrep and DOM SAST completed (1 each) | 0/3/13 | partial; bounded Dalfox/gateway/scope |
| VulnNodeApp | `4789bfc787dbbc12c94bb83f` | 10/13/45 | Katana 10 cancelled; Nuclei 3 cancelled | Semgrep and DOM SAST completed (1 each) | 1/3/22 | partial; known verified SQLi `id` positive repeated |

The DVWA DOM SAST execution artifact summarizes the parser result without retaining
the raw linter message: one file, zero warnings, one fatal parse error. This is a
coverage gap, not a new scanner finding. The VulnNodeApp SQLi repeats the known lab
positive; counts are not false-positive/false-negative accuracy metrics. The prior
integrated replay below remains as historical evidence.

## Integrated managed-tool sweep (2026-11-01)

Harness `python3 scripts/train-tools-seven.py`, private summary
`anubis-data/training/20261101T231854-tools-seven/summary.json`. It used the normal
tool plan with updates disabled: one thread, 1 rps, 90 requests/app, 8 pages, depth
2. All target URLs were loopback ports 38101–38107; Nuclei's adapter uses `-ni` and
excludes `dos,fuzz,bruteforce,intrusive`. Tool requests pass through the Anubis
gateway. Authenticated apps used temporary fixture cookie jars; the harness checked
CLI output and result/report artifacts for cookie values (frozen executable snapshots
were excluded from byte-substring leak checks). Every app stayed within 90 requests;
no scan was clean. Tool and stage counts below are actual run records, not coverage
claims. This managed-lab home did not have an imported Nuclei template snapshot, so
Nuclei used Anubis's bundled Git HEAD fallback template; this sweep does not measure
broad Nuclei template coverage. Subfinder and sqlmap were not selected by these
single-origin scans; Dalfox ran only on query-bearing candidates.
The bundled fallback template SHA-256 `a3cee04d134196542055f85264e3568ac80f2e79ff31996453402c8a2e9f6ca7`
is recorded on every Nuclei `tool_runs` entry, including apps where the executed
template made zero requests. This supports reproducing which template bytes Anubis
offered; it does not expand template coverage.

| App | Scan | Requests: crawl/tool/verify | Tool runs (requests/status) | Static stages | Findings: verified/potential/observation | Status/gap |
| --- | --- | --- | --- | --- | --- | --- |
| Juice Shop | `582c5fec089e85f09c426c9d` | 10/18/23 | Katana 10 completed; Nuclei 8 completed | Semgrep partial (5 inputs), DOM SAST completed (5) | 0/11/8 | partial; Semgrep parser/coverage gap |
| DVWA | `8a7027aa33e021f66263f9a8` | 10/30/16 | Katana 10 cancelled; Nuclei 8 completed; Dalfox 12 cancelled | Semgrep completed (1), DOM SAST partial (1) | 0/1/15 | partial; shared tool budget, DOM parser gap |
| VulnerableApp | `1f0ce5de87db732761c25d36` | 8/6/10 | Katana 6 completed; Nuclei 0 completed | Semgrep and DOM SAST completed (1 each) | 0/6/5 | partial; bounded discovery/gateway coverage |
| WebGoat | `fdd74347aed4dadf646136b1` | 8/1/17 | Katana 1 completed; Nuclei 0 completed | Semgrep and DOM SAST completed (1 each) | 0/0/5 | partial; policy/scope/discovery limits |
| WebWolf | `0d9125bb3cbc765ba449ab1c` | 8/10/13 | Katana 10 cancelled; Nuclei 0 completed | Semgrep and DOM SAST completed (29 each) | 0/6/8 | partial; Katana allowance and policy limits |
| bWAPP | `3c96234b91b3293173a787b7` | 10/21/37 | Katana 1 completed; Nuclei 8 completed; Dalfox 12 cancelled | Semgrep and DOM SAST completed (1 each) | 0/3/13 | partial; bounded Dalfox/gateway/scope |
| VulnNodeApp | `88417486dd45e0659d5a4c18` | 10/13/45 | Katana 10 cancelled; Nuclei 3 cancelled | Semgrep and DOM SAST completed (1 each) | 1/3/22 | partial; verified SQLi on the known `id` fixture; tool budget/policy gaps |

Dalfox ran only where query-bearing candidates existed; cancelled stages stopped at
their allocated budget. The VulnNodeApp verified `id` SQLi repeats an established
local positive, not a newly discovered real-target result. No Dalfox finding was
emitted in this bounded replay. Results are partial and require operator review;
these counts are not accuracy metrics. The harness can restrict a rerun to one app
with `ANUBIS_TRAIN_ONLY=<app>`.

## Managed DOM sink SAST (ESLint + Mozilla no-unsanitized)

`python3 scripts/train-dom-sast.py` exercises a local vulnerable/patched pair.
The `innerHTML` case produced one `potential`; the paired `textContent` case
produced zero. Stage output remained separate from Semgrep, source-artifact checks
passed, and no source text or raw linter messages were persisted.

Authenticated seven-app sweep: private summary
`anubis-data/training/20261101T224228-dom-sast-seven/summary.json`. Runs used the
managed DOM SAST and Semgrep tools, one thread, 2 rps, max 80 requests/app, with
fixture cookies for DVWA, WebGoat, WebWolf, bWAPP and VulnNodeApp. Cookie values were
checked against CLI output and per-scan artifacts. All seven seeds/scopes completed;
the DOM SAST stage analyzed JS on three anonymous apps and all authenticated apps.
DVWA's one `dvwaPage.js` input caused a parser error, correctly leaving DOM SAST
partial. WebGoat had one JS input and zero sink leads. Other apps emitted only
`potential` sink leads, with counts below. These counts measure sink patterns, not
taint-flow accuracy or exploitable XSS.

| App | Scan | JS inputs | DOM SAST | Sink potentials |
| --- | --- | ---: | --- | ---: |
| Juice Shop | `f232ea146e651366202a7ad5` | 7 | completed | 11 |
| DVWA (fixture session) | `be6b2c1377e0e57641924895` | 1 | partial: parser error | 0 |
| VulnerableApp | `b66e3aed61eb2d1aa9c4bd1f` | 1 | completed | 6 |
| WebGoat (fixture session) | `2ce2c0857331789144a32d30` | 1 | completed | 0 |
| WebWolf (fixture session) | `2dbae5c01e43f7a0e077b666` | 29 | completed | 6 |
| bWAPP (fixture session) | `6d996ff0177ade07af226cea` | 1 | completed | 1 |
| VulnNodeApp (fixture session) | `9945114c663a1be9c3b9a5e0` | 1 | completed | 3 |

The parser-based fallback closes the large-bundle syntax gap for sink enumeration,
but it does not replace Semgrep's taint rules and cannot establish source reachability.
The scan must remain partial when either static stage reports incomplete coverage.

### Manual review of this replay's sink leads

Read-only review of the 27 emitted leads found 10 under conventionally third-party
paths/files: WebWolf WebJars (6, including inline source-map entries), bWAPP
`html5.js` (1), and VulnNodeApp jQuery (3). These are not automatically suppressed
or called false positives: vulnerable dependency code is possible, and path names
do not prove ownership. Juice Shop contributed 11 leads in bundled/minified assets;
several inspected locations were library/template helpers, including code that calls
a sanitizer before assignment. VulnerableApp contributed 6 application-script sinks
whose values come from API-backed challenge data or fetched templates. No
source-to-sink trace or browser execution was established for any lead. This review
supports keeping the detector at `potential` and identifies provenance/taint-aware
triage as an open SAST gap; it is not a measured FP rate.

## Bounded nested JSON engine fixture

The engine now replaces scalar leaves by JSON Pointer inside explicitly supplied
objects/arrays, preserves sibling numeric values, skips token-like fields, and emits
a coverage issue above 16 leaves or 8 levels. Paired in-process tests produce nested
JSON reflection candidates for ordinary values and no candidate for `csrfToken`.
They also prove the token sibling is redacted from PoC output. None of the seven app
labs currently provides a known safe nested-JSON vulnerable/patched endpoint, so
this is not counted as app-level coverage.

The post-change seven-app regression curriculum is
`20261101T213225-curriculum`: all seven seeds reached in 688 requests; all scan
statuses remain partial. Existing Juice Shop, DVWA, bWAPP and VulnNodeApp signals
were retained; the VulnNodeApp LFI canary matched after four of twelve selected
candidates.

## Read-only API route inventory

Juice Shop `GET /api/Challenges` returned JSON 200 when scoped as the exact API
route. Scan `d40f6db075293ebe0607f3f8` sent one request and recorded zero input
surfaces/findings; `verify=0` means built-in input checks had no declared input to
test. Anubis deliberately does not turn arbitrary response JSON properties into
fuzzable parameters. This validates transport and route access only, not API
security. A schema-backed or operator-declared API input lesson remains open.

Paired query-bearing API seed `/rest/products/search?q=anubis` reached the built-in
deterministic verifier in scan `08f6124406dd1cc4d4777212`: 2 crawl + 4 verify
requests, one `verified` SQLite error-based SQLi. The signature was absent from
baseline and benign-suffix controls, then repeated. This confirms the known local
positive path while the queryless route remains a no-input transport check.

## Inline source-map SAST

The VulnNodeApp JavaScript scope includes a verified vendor source map. Anubis
extracted ten inline JS entries plus the fetched JS asset (11 Semgrep inputs),
completed the stage, and emitted no findings. This is a negative control for
vendor-library sources, not evidence that other source maps are clean.

The harness `python3 scripts/train-sourcemap-semgrep.py` served vulnerable and
patched maps on loopback. Semgrep analyzed four inputs across the two maps, returned
one potential for the `location.hash -> innerHTML` source and none for the
`DOMPurify.sanitize` control. The artifact check confirmed fixture source text was
not persisted. Raw run summary is ignored under `anubis-data/training/`.

## Managed Semgrep across seven labs

Private summary: `anubis-data/training/20261101T204813-semgrep-seven/summary.json`.
Runs used Semgrep 1.183.0, one thread, 1 rps, max 60 requests/app and 20 pages;
network scanners were disabled. The fixture-authenticated apps used local cookie jars
(mode 0600); a scan-artifact search found no cookie values. Across the selected
scopes, Anubis chose 16 JavaScript inputs and analyzed 15; no Semgrep findings were
emitted. Six apps completed their inputs; Juice Shop was partial (8/9 analyzed),
with `main.js` (1,242,633 bytes) skipped and one chunk timing out. This is not a
negative vulnerability verdict.

| App | Scan | Inputs | Semgrep status | Note |
| --- | --- | ---: | --- | --- |
| Juice Shop | `be98f7ffbed9ade2c8c8b91d` | 9 (8 analyzed) | partial | `main.js` skipped; one chunk timeout |
| DVWA | `d3498354a8f293ede590fe77` | 1 | completed | fixture session |
| VulnerableApp | `09441076f64093b17b370265` | 1 | completed | app-context scope |
| WebGoat | `781f9525e38576a79677ae52` | 1 | completed | `/WebGoat/start.mvc` seed |
| WebWolf | `facac3f7b7bc3664cf20d529` | 2 | completed | app-context scope |
| bWAPP | `9a424552d5b8237264b9e796` | 1 | completed | fixture session |
| VulnNodeApp | `ec51a28fa6b9c7875a46d8a0` | 1 | completed | fixture session |

The report now uses `partial` for Semgrep coverage gaps instead of `failed`, while
keeping process/schema failures separate and excluding partial stages from cache
reuse. The change was reproduced on Juice Shop. Full `make check`, build, focused
tests, and benchmark 67/67 passed. No external targets were assessed.

External-tool run provenance integration: Nuclei v3.11.1 exact `git-config`
template on `gitconfig-exposed` produced one potential (`8dc70de8528ccaf9d741a383`);
`gitconfig-patched-404` produced zero Nuclei findings
(`5778d0ee24b0c31d2f9b0a53`). Both used one proxied request and recorded identical
binary SHA-256 `c4958814…` and template SHA-256 `ed8b2937…`, plus cap 8, duration,
status and finding count. Separately, Dalfox v3.2.4 on local VulnNodeApp was stopped
at its explicit two-request cap (`fe37e1dd436a2b34aefd2a9f`); the result records
`cancelled`, binary hash, requests 2/2 and zero findings. These are controlled local
integrations, not broad scanner accuracy claims.

Latest seven-app regression after scan-scoped tool installation and custom tool
budget: `20261101T202044-curriculum`. All seeds reached; 688 requests; all seven
scans partial. Synthetic benchmark 67/67. The curriculum is builtin-only and checks
regressions in its existing detectors/wordlists, not external scanner tool caps.

Latest run on current binary after the OAST event-summary change:
`20261101T204301-curriculum`. All seven seeds reached; 688 requests, 71.405 summed
scanner wall seconds, 4.80 sampled CPU seconds, 41.14 MiB maximum process RSS; every
scan remained partial. Juice Shop recorded 1 verified, DVWA 2 verified + 1 potential,
bWAPP 4 potential, and VulnNodeApp 2 verified + 2 potential. The VulnNodeApp pinned
LFI lesson reproduced its harmless marker (4/12 candidates tried). Benchmark
remains 67/67. This builtin-only curriculum does not exercise the OAST listener or
Semgrep. Source map spot checks on Juice Shop's 1,242,633-byte `main.js` found no
`sourceMappingURL`; `/main.js.map` returned the app shell, so that route does not
provide an unminified-source fallback for the known Semgrep parser limitation.

## Fixed seven-app resource baseline

Run: `anubis-data/training/20261101T192111-curriculum/summary.json`. Scanner
settings are unchanged from `train-seven.py`: built-in only, 2 threads, 10 rps,
60 pages, depth 3, 500-request cap. Resource sampler reads the Anubis PID from
Linux procfs every 50 ms; wall/CPU/RSS and process I/O exclude Docker target
containers. Data-home size is measured after each scan. Metrics are estimates from
one host and one run, not capacity guarantees.

| App | Requests (crawl/verify) | Wall s | CPU s | Peak RSS MiB | Data home MB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Juice Shop | 67 (35/32) | 6.773 | 0.40 | 46.6 | 0.135 |
| DVWA | 117 (56/61) | 11.787 | 0.63 | 27.8 | 0.540 |
| VulnerableApp | 69 (60/9) | 6.926 | 0.28 | 24.9 | 0.184 |
| WebGoat | 38 (12/26) | 3.791 | 0.11 | 24.7 | 0.106 |
| WebWolf | 38 (11/27) | 3.795 | 0.13 | 32.7 | 0.107 |
| bWAPP | 101 (62/39) | 10.115 | 0.41 | 26.4 | 0.271 |
| VulnNodeApp | 258 (25/233) | 25.938 | 1.30 | 27.1 | 0.435 |

Combined: 688 requests, 69.125 summed scanner seconds, 3.26 sampled CPU seconds,
46.6 MiB maximum peak RSS, and 1.778 MB service data homes. Process-level read /
write byte counters are retained in the JSON summary.

Post-Semgrep-diagnostic regression curriculum: `20261101T193134-curriculum`.
All seven seeds were reached (688 requests); all scans remain partial. This harness
uses builtin-only scans, so it validates the normal seven-app crawl/verifier path,
not Semgrep integration. Semgrep-specific local Juice Shop evidence is listed below.

Current continuation curriculum: `20261101T195509-curriculum`. All seven seeds were
reached in 688 requests; all seven scan statuses are partial. The run recorded one
verified SQLi result on Juice Shop, authenticated control results on DVWA/VulnNodeApp,
and the pinned wordlist lessons. Aggregate measured scanner time was 76.94 wall
seconds and 3.19 CPU seconds; peak RSS was 41.1 MiB. This builtin-only curriculum
does not exercise Semgrep. Full data: the ignored `summary.json` in that run folder.

Semgrep resume was separately exercised on local VulnNodeApp. Parent
`c508f46f66fbc5627b9548b6` saved one reusable queryless JS input. Child
`266614ffd4db5fca71ac84b0` refetched three JS assets, reused the unchanged parent
input, analyzed two child-only assets, and persisted the combined
`tool_stages[semgrep]` result with the parent ID. The child used 10 total HTTP
requests, including the refetch and built-in checks; Semgrep itself issued zero HTTP
requests. This validates one anonymous asset set only.

Nested JSON link extraction and OpenAPI catalog indexing are covered by synthetic
engine fixtures. The seven-app curriculum did not expose a positive OpenAPI catalog
or JSON hypermedia link; no app-level positive is claimed.

OpenAPI catalog index is covered by synthetic engine fixtures only. The seven
local apps did not return a recognized OpenAPI/Swagger JSON document during the
fixed curriculum. Therefore no app-level API catalog discovery claim is made.

DVWA authenticated XSS GET endpoint plus pinned SecLists parameter-name discovery:
exact `name`, max one, fresh token from the endpoint on impossible. Low scan
`5ef7e047402e252dfd55c5ae` recorded one stable parameter lead and one built-in
potential; impossible scan `12a43ddcc8cdb475866edb83` recorded one stable lead and
zero XSS potentials. Session/token absent from artifacts. This demonstrates
parameter input discovery plus negative verifier behavior, not verified XSS.
Detailed summary: `anubis-data/training/20261101T190218-dvwa-parameter-discovery/summary.json`.

## Latest focused follow-up

Authenticated WebWolf `GET /WebWolf/` + pinned SecLists content list used
`candidate_exact: files`, one candidate, stable not-found controls, one route
observation at `/WebWolf/files` (HTTP 200). Scan `d0a0081fa844cd12e25bebb3`, 5
requests; session absent from CLI and artifacts. This is not a vulnerability
finding. Full curriculum rerun `20261101T185533-curriculum` reached all seven
seeds; all scans remained partial.

This matrix records what was actually exercised per application, not what the
applications are known to contain. A blank "observed" cell is a coverage gap, not
a clean result. The seven-app baseline rows were produced by
`scripts/train-seven.py` with the built-in engine only (`--builtin-only`), 2 threads,
10 rps, 60 pages, depth 3 and a 500-request budget. Targeted follow-up lesson rows
state their own scan IDs and limits. `scripts/train-webgoat-sqli.py` adds an
endpoint-specific lesson on the authenticated WebGoat SQL injection module.

Environment: `anubis-labs` compose project on loopback 38101-38107. Seven-app
curriculum ran on 2026-11-01 with fixture login for DVWA, bWAPP, WebGoat, WebWolf,
and VulnNodeApp. WebGoat and WebWolf seeds were reached. All scans are partial;
the table records exercised coverage, not a clean result.

SecLists content-discovery lesson also ran on all seven apps using anonymous GET,
the same pinned `web-content-common` digest, filter `Admin`, and max 3. On an
earlier run, VulnerableApp's dynamic 404 responses produced misleading route
differences. The detector now ignores candidate HTTP 404 responses and normalizes
ISO timestamps before comparing controls. In the latest rerun, six apps tried 3/3
candidates with no route difference; VulnerableApp's controls were unstable, so it
sent 0 and recorded 3 untried. Twelve of 15 matching paths were limited. This is a
small sample and does not establish missing routes. Full counters appear below.

Latest full curriculum after the dotenv classification change ran on all seven apps:
`anubis-data/training/20261101T052309-curriculum/summary.json`. All seeds were
reached; all scans remained partial. Scan IDs: Juice Shop `89a79981dc72c66bb0fef154`,
DVWA `4d26efb17087302e3a7f82df`, VulnerableApp `ece01d6fd8615e640e6c0a10`,
WebGoat `29eededdc74389bd571d5e1f`, WebWolf `6347b297bf0c5bcce31ddf91`,
bWAPP `cb547a03324405f8762d3d97`, VulnNodeApp `36c53fa785e1c1930a1888e1`.
The pinned LFI lesson again reproduced one canary match on VulnNodeApp after 4 of
12 selected candidates; 8 remained untried. These are coverage measurements, not
accuracy claims.

After adding `.DS_Store` structural checks, the full seven-app curriculum ran again
with the updated binary: `anubis-data/training/20261101T053030-curriculum/summary.json`.
All seven seeds were reached, all results stayed partial, and VulnNodeApp again
reproduced its bounded LFI canary (4 tried, 8 untried). Scan IDs: Juice Shop
`65cad72be7e0dcee59557752`, DVWA `f3c79da76f5e0f10fbb3f36c`, VulnerableApp
`41d7324a1553bdc75860dd34`, WebGoat `6c07a31b0621dbd264038bca`, WebWolf
`7e82873a0890c3a6f0504912`, bWAPP `8fdef4d3b6ba8195cee5bf3f`, VulnNodeApp
`22fd8b76976c04899afd03b6`.

After adding pinned SecLists parameter-value fuzzing, the seven-app curriculum ran
again: `anubis-data/training/20261101T053614-curriculum/summary.json`. All seeds
were reached; all scans remained partial. Juice Shop scan
`837a71ee5aecb1da914498fe` selected and tried one `<` character, reproduced one
stable response lead, then the built-in SQLi verifier independently confirmed its
known error-based SQLi on `q`. The list digest is
`35d0cac8294508c83d31bcdbd263464c78064ea719be4e5a54ce96f4f24d327c`. The separate
apostrophe-only run `921be36a45c29eabd5032d47` produced no response difference;
this is a no-lead control, not a negative vulnerability verdict. The other six
apps retained their prior lesson coverage. No external target was scanned.

Latest code validation rerun after wiring fuzz leads to Dalfox:
`anubis-data/training/20261101T150021-curriculum/summary.json`. All seven seeds
were reached; Juice Shop `5e4b020dda360a5d10e47405`, DVWA
`734ceddbb0fcc8032026fdd1`, VulnerableApp `c4242715b110507b1b922ff5`, WebGoat
`0570f3ae645f77420eb9f1ca`, WebWolf `f4f88599fb6f2da8014531c2`, bWAPP
`f2156dbc49091dcb2a39a2c0`, VulnNodeApp `a9109a290e633bfe444fe6df`. As before,
all baseline scans are partial. The dedicated authenticated bWAPP/Dalfox lesson
below supplies the XSS candidate-path evidence; it is not part of this built-in-only
curriculum.

After adding token-aware parameter fuzzing, the final seven-app curriculum ran
again: `anubis-data/training/20261101T150947-curriculum/summary.json`. All seeds
were reached. Scan IDs: Juice Shop `f343e71c430cb4588fdd26c8`, DVWA
`f5775760160bb5c1da75e11f`, VulnerableApp `04e5042c1a4b101478ff0485`, WebGoat
`b8e24fc0eb31d3146ce9b21e`, WebWolf `0ec0b00f313aef5ffd9b19a6`, bWAPP
`34449fcb02afe969e484b39a`, VulnNodeApp `b1bd076ac4bfa0fddf2bdf05`. All results
remain partial.

The first parameter-name lesson used SecLists `burp-parameter-names.txt`, filtered
to three `Search` names at each root except Juice Shop's known search API, where
the exact name `q` was selected. Juice Shop produced a stable parameter lead and
the built-in SQL verifier confirmed its known SQLi. The other six root prefixes
had no response differences; those six results do not establish that parameters
are absent. Every run was partial and limited to 3 candidates (or one exact `q`).
Latest replay (after semantic-filter audit): `anubis-data/training/20261101T050919-parameter-discovery/summary.json`. Juice Shop `0d2ab2de6864a511a4ab6d03`; DVWA `749b2659f387ff575561566e`; VulnerableApp `341610e0edca50992fa8a38f`; WebGoat `0610bc914101c09d12d24ee3`; WebWolf `3be5f16e16ec134aaba440ef`; bWAPP `acd61b12d307133ed15a2ded`; VulnNodeApp `7b99b5cbc02442efc344e351`.

Full pinned-name-list audit restored nine benign substring collisions while retaining
conservative rejection for compact sensitive names. Tests and a seven-lab replay passed.
WebGoat SQLi paired lesson summary: `anubis-data/training/20261101T051614-webgoat-sqli/summary.json`.

An authenticated endpoint-specific follow-up covered three additional known SQLi
GET routes. The fixture login ran outside Anubis; temporary Netscape cookies were
checked for leakage and not persisted. Query controls were kept in the URL and
numeric `id` parameters used benign `candidate_value=1`. All three exact names were
discovered and sent to the built-in SQL verifier. Summary:
`anubis-data/training/20261101T050855-auth-parameter-discovery/summary.json`. Latest scans: DVWA `21940f392ebc71ed48015991`, bWAPP `ed1073ed58f74136e6bedeea`, VulnNodeApp `287abdf29e26400a8e26cf92`.

Artifacts: latest rerun `anubis-data/training/20261101T041050-curriculum/`, previous
`20261101T034659-curriculum/`, earlier
round-robin baseline `anubis-data/training/20261101T020856-curriculum/`, plus the DVWA
impossible negative control in `20261101T014128-curriculum/` (ignored by Git).

Latest seven-app scan IDs: Juice Shop `1920e3a3475106047911dabe`, DVWA low
`eba0101884aad72247106721`, VulnerableApp `9963ddbbbc893a02173e3791`, WebGoat
`cc410ed3ac7e71c9a5604aac`, WebWolf `507c8eba0dcc4bcb47c69b32`, bWAPP
`3cb5027da1acd2aed2e9b20e`, and VulnNodeApp `dbdae4de6249fbffd0336d50`.

Latest seven-app content-discovery run: `20261101T044355-content-discovery`.
Scan IDs: Juice Shop `59c82ade0dabf93a0493c407`, DVWA
`b03e72baa86c9c496d004210`, VulnerableApp `b8af75f0d9307592ad95d822`, WebGoat
`f92abae93ccfeb03bba21c13`, WebWolf `120efda0ddc25c2c72b5f0b3`, bWAPP
`010b681b52ca2b2e1a8ac8e0`, and VulnNodeApp `f43e24e5882e8a4be7cc175e`.

## Session and method matrix

| Application | Session | Seed reached | Requests (crawl/verify) | Endpoints | Surfaces | Verdicts |
| --- | --- | --- | --- | --- | --- | --- |
| Juice Shop `38101` | anonymous | yes | 63 (32/31) | 30 | 11 | 1 verified, 10 observations |
| VulnerableApp `38103` | anonymous | yes | 69 (60/9) | 60 | 0 | 4 observations |
| DVWA `38102` (low) | fixture authenticated | yes | 117 (56/61) | 54 | 16 | 2 verified, 1 potential, 56 observations |
| DVWA `38102` (impossible) | fixture authenticated | yes | 114 (55/59) | 56 | 14 | 0 (negative control; workflow 2/2 passed) |
| VulnNodeApp `38107` | fixture authenticated | yes | 258 (25/233) | 25 | 9 | 2 verified, 2 potential, 58 observations |
| bWAPP `38106` | fixture authenticated | yes | 101 (60/41) | 60 | 12 | 4 potential, 21 observations |
| WebGoat `38104` | fixture authenticated | yes | 38 (12/26) | 12 | 0 | 7 observations |
| WebWolf `38105` | fixture authenticated | yes | 38 (11/27) | 11 | 3 | 9 observations |

## Per-module expected versus observed

| Synthetic control | Expected | Observed | Verdict |
| --- | --- | --- | --- |
| Dotenv positive `env-exposed` and redirect-entry `env-after-redirect` | Repeated, control-distinct configuration retrieval, but no live-secret assessment | Both return `Environment configuration file exposed` as info observation; `lab-canary-value` is absent from results | Signature and impact classification separated; corpus cases pass |
| Dotenv controls `env-patched-404`, HTML decoy, and soft-404 | No artifact observation | No dotenv observation | Negative controls pass |
| `.DS_Store` structured fixture vs. malformed controls | Allocator bounds and `DSDB` master block required | Structured synthetic file passes; 96-byte magic-only blob, out-of-bounds allocator, missing `DSDB`, and invalid page size do not | 67-case corpus positive/negative controls pass; this is not a complete file decoder |
| Parameter-value fuzzer and Dalfox queue | Stable HTML change queues only the selected v3 parameter; constant and HTML-escaped outputs are patched controls | bWAPP low produced one `firstname` Dalfox potential; synthetic constant and encoded controls produced no lead. Encoded control caught raw `<` normalization changing tag syntax; regression now passes. | Candidate routing and signature negative control pass; app-level patched endpoint pair remains open |

| Module / endpoint | Method | Expected control | Observed | Verdict | Scan ID |
| --- | --- | --- | --- | --- | --- |
| Juice Shop `/rest/products/search?q=` | GET | SQLi present in the shipped app | `Error-based SQL injection` (high) on `q`, verified by signature + control + repeat | correct positive | `462544ef240a3c879eebfeff` |
| Juice Shop `/rest/products/search?q=anubis` + SecLists `parameter-special-chars` | GET | one selected punctuation candidate `<`; response difference is only a lead | Candidate repeated after stable difference; built-in SQLi verifier independently reproduced SQLite syntax error with original, benign control and confirmation; one verified SQLi on `q` | SecLists-to-deterministic-verifier positive passed; no automatic browser/XSS claim | `837a71ee5aecb1da914498fe` |
| Juice Shop same parameter + apostrophe-only selector | GET | candidate may be ignored by endpoint | 1 selected/tried, 0 stable differences, no SQLi finding | no-lead control; not a clean security verdict | `921be36a45c29eabd5032d47` |
| bWAPP `/xss_get.php` + SecLists parameter-value fuzz and Dalfox | authenticated GET, one `<` candidate on `firstname`, one thread/1 rps | lead is not XSS proof; Dalfox must receive only selected parameter through the gateway | One stable HTML lead, Dalfox 5 gateway requests, one `potential` XSS candidate on `firstname`; `lastname` and submit-control parameters were not tested by Dalfox. Fixture cookie absent from CLI output and artifacts. | candidate-to-tool route passed; no verified XSS/browser execution claim | `e7724c9b20403a54a35e92b7` |
| DVWA `/vulnerabilities/xss_r/?name=` low vs impossible + SecLists parameter fuzz | authenticated GET, `name=anubis`, `Submit=Submit`, one `<` candidate; impossible refreshes `user_token` from the same form before each request | low raw reflection should produce a stable lead; impossible escaped output should not | Low: selected/tried 1, stable matches 1 (`cbe8099b572180dc930b4ea9`). Impossible: selected/tried 1, matches 0 (`92f6eeaf66dd3c6d095f8da2`). Runtime token does not enter report; both scans had 0 potential/verified XSS findings because this lesson is lead-only. | real authenticated positive/patched control for fuzzer; not a Dalfox/XSS-verifier claim | `cbe8099b572180dc930b4ea9`, `92f6eeaf66dd3c6d095f8da2` |
| DVWA `/vulnerabilities/xss_r/?name=` low vs impossible + pinned SecLists XSS | authenticated GET; one alert-only polyglot candidate, fresh token from `/security.php`, 1 thread/1 rps | Low: one stable raw HTML reflection queued Dalfox (9 gateway requests), one `potential` Dalfox candidate. Impossible: one candidate tried, no raw reflection, no Dalfox process. Session and CSRF values absent from CLI/artifacts. | pinned corpus lead-to-Dalfox path passed; this is not browser execution or a verified XSS claim | `268ed4af87f0a379d83000fd`, `06aa9684126eada5d5cf4b4f` |
| VulnNodeApp `/reflected-xss` vs `/xss-exercise` | authenticated, explicitly authorized POST form; one 1 rps scan, 46 total requests | raw reflection on first endpoint; blacklist/sanitizer control on second | one potential `Unescaped POST HTML input reflection` on `/reflected-xss` and zero on `/xss-exercise`; 2 POST surfaces eligible, unrelated profile update form skipped; cookie leak checks passed | paired application-level reflection control passed; potential only, no browser execution | `a61c80965874f96314b31852` |
| DVWA token-aware Dalfox gateway path | authenticated low XSS route, one `<` candidate on `name`; per-request token fetched from same-origin `/security.php` | stable parameter lead queues Dalfox; gateway refreshes and inserts a live token for every matching tool request | scan `a30b972191405fb26bb3c0e7`: 27 requests, 9 Dalfox/tool requests including Anubis-owned token preflights, one potential Dalfox candidate; session and observed CSRF values absent from output/artifacts | validates CLI-to-gateway token plumbing and accounting. DVWA low XSS route does not enforce the token, so this is not proof of protection on a token-enforcing route; distinct token replacement is asserted in Gateway unit test | `a30b972191405fb26bb3c0e7` |
| VulnerableApp `/ErrorBasedSQLInjectionVulnerability/LEVEL_2?id=` and `/UnionBasedSQLInjectionVulnerability/LEVEL_3?id=` | GET; SecLists exact-name discovery for `id`, benign `candidate_value=1`; 1 thread/2 rps | SQL syntax error on vulnerable H2 query; no SQL error on PreparedStatement control | Positive `id` was discovered and the H2 `JdbcSQLSyntaxErrorException` repeated after benign control; one high/verified SQLi. Patched LEVEL_3 produced no SQLi candidate. 17 total requests, both wordlist runs tried 1/1 with pinned hash; scan remains partial due bounded crawl. | endpoint-specific positive and patched SQLi controls passed; operator reproduction still required | `0ac3b19ed3994945d273a911` |
| WebWolf `/WebWolf/landing/{nonce}` and authenticated `/WebWolf/requests` | one host-originated loopback GET; separate authenticated inbox read | unique callback token appears; never-submitted control absent | callback HTTP 200, inbox HTTP 200, unique nonce captured, absent control not found; no Anubis OAST process or target-triggered callback ran | receiver-only control passed; SSRF/OAST integration remains untested | `20261101T184250-webwolf-callback` |
| WebWolf authenticated `/WebWolf/jwt/encode` and `/WebWolf/jwt/decode` | harmless fixture HS256 dummy key; explicit Anubis POST with imported Netscape cookie | valid JWT encodes/decodes; malformed dummy token returns invalid without disrupting app | direct valid encode/decode and malformed decode controls passed; Anubis POST `/jwt/decode` returned HTTP 200 (scan `a5b09d38e1fcc33f53441288`, 4 requests); session, dummy key and signed token absent from output/artifacts | authenticated POST transport/access lesson only; no vulnerability or OAST finding claimed | `a5b09d38e1fcc33f53441288` |
| Juice Shop `/rest/user/login` | explicit JSON POST with dummy invalid credentials | login rejection must not be promoted to a vulnerability; protected/denied responses are coverage gaps | HTTP 401; Anubis recorded `access: explicit request denied` and did not mutate/probe body fields after rejection | access gate behaved as designed; login-abuse detection remains unassessed | `7e8569d79ac99d4c5637d88a` |
| Juice Shop `/` + SecLists content discovery | bounded GET-only `common.txt` subset (`ftp`, max 5) | existing `/ftp` differs from missing-path controls | 5 candidates tried; `/ftp` recorded HTTP 200 as `wordlist:web-content-common`; 1 path differs, 0 findings | route discovery positive; observation only | `73996d00b0883008ea019c95` |
| Juice Shop `/` + SecLists content discovery | bounded GET-only `common.txt` subset (`AdminTools`, max 1) | SPA soft-404 returns HTTP 200 for absent routes | candidate returned same normalized response as two random not-found controls; 1 candidate tried, 0 discovered endpoints | soft-404 negative passed | `9ab0cc19a99a009b7893c510` |
| Juice Shop content-discovery controls, rerun after 404/timestamp fix | `ftp` positive max 5; `AdminTools` SPA soft-404 negative max 1 | retain known `/ftp`; suppress absent SPA path | positive found `/ftp` among 5 (scan `e4c0deaa0ccd837f330a64cc`); negative tried 1, found 0 (scan `55271a4b999234bfc8554374`) | controls passed; endpoints remain observations | `e4c0deaa0ccd837f330a64cc`, `55271a4b999234bfc8554374` |
| Seven app roots + SecLists content discovery | GET-only pinned `common.txt`, case-sensitive filter `Admin`, max 3 per app | all services handle a bounded candidate batch; dynamic not-found fails closed | Juice Shop, DVWA, WebGoat, WebWolf, bWAPP, VulnNodeApp tried 3/3 with 0 path differences; VulnerableApp unstable controls 0/3 tried, 3 untried. Candidate 404s are ignored; ISO timestamps are normalized. All 12 of 15 matching candidates past the selected prefix are limited. | traversal successful, but intentionally narrow; no-difference does not imply route absence | `59c82ade0dabf93a0493c407`, `b03e72baa86c9c496d004210`, `b8af75f0d9307592ad95d822`, `f92abae93ccfeb03bba21c13`, `120efda0ddc25c2c72b5f0b3`, `010b681b52ca2b2e1a8ac8e0`, `f43e24e5882e8a4be7cc175e` |
| Juice Shop `/rest/products/search` + SecLists parameter discovery | GET, exact `q`, one candidate, marker repeated for stability | parameter changes result data; SQLi verifier should identify the known SQLite error behavior | Stable `q` observation; built-in SQL verifier repeated its error signature against baseline/control. 19 total requests (4 crawl, 15 verify); one verified SQLi on `q`, observation only for discovery. | positive parameter discovery + verifier control; not an external target | `5fda199390284a099a755298` |
| Six app roots + SecLists parameter discovery | GET, case-sensitive substring `Search`, max 3 each | bounded search-name prefix; no assumption of absent parameters | 3/3 tried, 0 response differences per app; all 4 remaining safe filter matches marked limited. | limited negative observations only; endpoint-specific profiles still needed | DVWA `e294ebdb7d27daf1608fe3bc`, VulnerableApp `59155a2f5678198a5551eb53`, WebGoat `a6ed33349a6f53ae2ec4b2fa`, WebWolf `48b1e3f53885a5019bd26923`, bWAPP `d14b7790c3923a09ecf824a6`, VulnNodeApp `82f3d27cf143ce8837878638` |
| Authenticated SQLi parameter-name controls | DVWA `/vulnerabilities/sqli/?Submit=Submit` exact `id=1`; bWAPP `/sqli_1.php` exact `title` with marker; VulnNodeApp `/error-based-sqli?default=English` exact `id=1` | known SQLi control should retain a valid benign baseline then reach deterministic SQL verifier | Parameter observation + verified SQLi for all three. DVWA: 19 requests/15 verify (`c3407f54b3def93466ce7a3c`); bWAPP: 10/6 (`0572a15e6ea4d2139339882c`); VulnNodeApp: 19/15 (`9c52d54a330a6a722bc11103`). Fixture cookies were temporary and leak-checked. | positive parameter discovery and verifier correlation; app-level hardening controls not part of this lesson | `c3407f54b3def93466ce7a3c`, `0572a15e6ea4d2139339882c`, `9c52d54a330a6a722bc11103` |
| DVWA `/vulnerabilities/sqli/` (low) | GET | SQLi present at low security | `Error-based SQL injection` (high) on `id`; MySQL/MariaDB signature via HTTP 500 fatal-error body | correct positive | `40d828e4f864126a94307900` |
| DVWA `/vulnerabilities/sqli/` (impossible) | GET | parameterised, must not fire | no SQLi finding, no reflection candidate; two-step nonce workflow passed | correct negative | `bcec3f6eaeb77da98e735527` |
| DVWA `/vulnerabilities/open_redirect/` | GET | open redirect present | `Parameter-controlled external HTTP redirect` (verified) with relative-value control | correct positive | `83b6bd341e19f8379f7998e9` |
| DVWA `/vulnerabilities/xss_r/?name=` (low) | GET | raw reflection, escaped control at `impossible` | potential reflection at `low`; 0 candidates at `impossible` | correct, XSS stays potential | `83b6bd341e19f8379f7998e9`, `bcec3f6eaeb77da98e735527` |
| VulnNodeApp `/error-based-sqli?id=` | GET | SQLi present | `Error-based SQL injection` (high) | correct positive | `27139fb13957ca16e3c02033` |
| VulnNodeApp `/idor?id=` | GET | numeric identifier reused in a query | `Error-based SQL injection` (high); the same `id` also drives an object lookup, so the IDOR question is separate and unresolved | positive detection, IDOR/BOLA unassessed | `27139fb13957ca16e3c02033` |
| VulnNodeApp `/arbitrary-file-retrieval?filename=` | GET | file read via explicit SecLists candidate + marker | pinned LFI list, filter `etc/passwd`, maximum 12; 4 tried, marker repeated once, 8 selected entries untried | positive canary control; potential only, impact remains operator review | `27139fb13957ca16e3c02033` |
| bWAPP `/xss_get.php` | GET | raw reflection in two parameters | 4 potential reflections (`firstname`, `lastname`) | correct, XSS stays potential | `8ad939df8db604ce4f4a87d6` |
| bWAPP `/xss_post.php` low | explicit POST + authenticated form | raw reflected inputs in POST body | 20 requests, 2 unique potential reflection candidates (`firstname`, `lastname`); three same-action forms were marked ambiguous and no crawler POST was sent | positive reflection signal; execution remains unverified; no duplicate automatic form action | `d0b2561bdd198fabee5fa22e` |
| bWAPP `/xss_post.php` high | explicit POST + authenticated form | patched output encoding | 20 requests, 0 potential reflections, 2 header observations; three same-action forms were not auto-submitted | correct negative for reflection detector; scan remains partial and session was restored low | `f89ba86614394d44be2df753` |
| bWAPP `/xss_get.php` low + Dalfox v3 | GET | reflected XSS on two parameters | Built-in made 2 potential reflections; Dalfox v3.2.4 produced 4 additional potential records across two inputs (2 matches/input), with exact in-scope payload URLs and curl PoCs. 62 tool requests at 2 rps; unsupported methods/out-of-scope variants were blocked by gateway. | deterministic tool evidence added; all remain potential pending operator reproduction | `f0e9847ba379801bce18363e` |
| bWAPP `/xss_get.php` low + explicit Dalfox, v3 bounded parameter mode | GET | preserve positive while suppressing unrelated form discovery | 4 Dalfox potential records; 30 tool requests; 0 POST policy denials. Dalfox stopped at its phase allowance and the run is partial. | positive control retained; less policy noise. | `aad3535874869361955571e1` |
| bWAPP `/xss_get.php` high + explicit Dalfox (historical run) | GET | previously treated as patched XSS negative control | Old run `6c5ade04a20d48852f5a552c` had no finding, but a direct follow-up after setting bWAPP security level to high still showed the raw marker in the response. | **Invalid negative control**; do not use as evidence of Dalfox patched recall. Replace with an actually escaped synthetic fixture. | `6c5ade04a20d48852f5a552c` |
| Synthetic loopback HTML reflection, escaped + explicit Dalfox v3 | GET | HTML-escaped query value; patched negative control | 30 Dalfox tool requests, 0 Dalfox findings, 2 informational observations; tool stopped at the reserved request allowance and scan is partial. | bounded patched-control pass for this fixture; not a claim about browser/runtime cases | `7877891317a5e54c17e1032c` |
| bWAPP SQLi lessons | GET/POST | SQLi present | not reached: crawler hit the page budget before those modules; no request budget left for their parameters | gap | `682b86c039a0c8b63c6ad7c0` |
| bWAPP `/sqli_1.php?title=` low | GET | SQLi present in SQL Injection (GET/Search) lesson | built-in verifier confirmed MySQL/MariaDB error signature, same-type benign control and repeat; 12 requests at 1 rps | correct positive; high severity, curl PoC emitted with cookie redacted | `b495f0ffd1ec88078b714143` |
| bWAPP `/sqli_1.php?title=` high | GET | patched control after setting only fixture session to high | 14 requests; 0 verified/potential findings; 4 header observations | correct negative for built-in SQLi detector | `9791e2a6e88f4bc3225e076c` |
| DVWA `/login.php` + managed Nuclei | GET/tool | template stage stays within tool budget and unsupported POST is not sent | 20 tool requests; 15 POST attempts denied before upstream; 2 header observations, no candidate; process stopped at phase allowance | gateway control passed; scan partial and Nuclei accuracy uncalibrated | `81e6445ca73baeb91f9e1c28` |
| Juice Shop `/` + managed Nuclei | GET/tool | template stage stays bounded and GET-only target does not imply full template coverage | 100 Nuclei gateway requests, 9 built-in verify requests; 27 POST + 2 HEAD attempts and one out-of-scope CONNECT denied before upstream; one header observation, no Nuclei candidate; partial | policy/budget controls worked; Nuclei template accuracy remains uncalibrated | `01254e7503f6c955f0ab89e1` |
| Juice Shop `/` + selected Nuclei ID `owasp-juice-shop-detect` | GET/tool | exact official technology fingerprint matches Juice Shop title | one Nuclei request, template matched, one info-severity potential record; total 11 requests including 9 built-in | positive template-routing control; technology fingerprint only, not a vulnerability | `38e31cf45b02fccd018765be` |
| DVWA `/login.php` + selected Nuclei ID `owasp-juice-shop-detect` | GET/tool | Juice Shop fingerprint should not match DVWA login page | one Nuclei request, no Nuclei record; two built-in header observations | negative template-routing control; detector scope limited to this template and fixture pair | `c37d1f76100a67d3ff14a48c` |
| Synthetic loopback fixture `/.git/config` + Nuclei ID `git-config` | GET/tool | exposed Git config positive, then same fixture returns 404 as patched control | pinned snapshot `ed8b2937…`; one Nuclei request per run; positive emitted `Git Configuration - Detect` as potential, patched emitted no Nuclei finding; built-in detector independently verified positive only | positive/patched Nuclei routing and parser control passed; Nuclei verdict stays potential; not an app-level accuracy claim | `51e604facc3a6460551cfd3d`, `7d079ed13ab816e0cf8a7fa5` |
| Synthetic loopback JavaScript source-to-sink + Semgrep | GET/JS | `location.hash -> innerHTML` positive, `DOMPurify.sanitize` patched control | One Semgrep potential on `/vuln.js`; none on `/safe.js`; 2 JS files scanned, zero analysis errors | positive/patched static-flow control passed; result remains potential pending runtime validation | `1628570711042cb5a95ec1ca` |
| Juice Shop frontend bundle + managed Semgrep | GET/JS | managed SAST runtime, bounded parsing on bundled assets | 24 total requests, 8 endpoints, 6 JS files analyzed, 0 findings/errors after 10-second rule timeout; 1 bundle >1 MiB skipped by Semgrep | runtime passes; large-file coverage remains partial, not a negative security result | `23ae71c0cde140c172e77119` |
| Juice Shop frontend bundle + explicit Semgrep file-size coverage | GET/JS | report unsupported large bundle precisely while scanning eligible assets | Scan `f963e0694c044b67a71ae5a6` used Semgrep 1.183.0, 28 requests/10 endpoints; `main.js` (1,242,633 bytes) was named in a sanitized coverage issue, eligible assets were analyzed, no Semgrep findings | size skip is visible and reproducible; this does not reduce the large-bundle analysis gap | `f963e0694c044b67a71ae5a6` |
| bWAPP `/sqli_6.php` low | explicit POST form | SQLi present in SQL Injection (POST/Search) lesson | exact `--post-form` action authorized once; POST returned 200, built-in verifier confirmed error signature/control/repeat on `title`; PoC uses curl POST and redacts cookie | correct positive; 6 requests | `b1bf74a01ce097b84b1d32dc` |
| bWAPP `/sqli_6.php` high | explicit POST form | patched control at high level | 8 requests; 0 verified/potential findings; POST route still returned 200 | correct negative for POST SQLi detector | `53cf71c6be8cd59f10a35e04` |
| bWAPP SQLi + sqlmap | GET | deterministic tool corroboration, low level | managed sqlmap 1.10.11 reached 33-request tool allowance; gateway denied the next request and terminated the subprocess. No sqlmap finding before budget; built-in SQLi finding remained verified. | tool corroboration inconclusive, budget limit correctly enforced | `1e7df4dbba3705f003d5ae58` |
| WebGoat `/WebGoat/` and WebWolf `/WebWolf/` seeds | GET | authenticated learning apps | 38 and 38 requests, 12 and 11 endpoints; 7 and 9 observations, no verified/potential findings | access reached, lesson-specific authenticated workflows remain unassessed | `c6db8fedcb59013a2051b11b`, `f5e33279081135e854a53323` |
| VulnerableApp `/VulnerableApp/*` | GET/JSON/POST | many lessons | 60 endpoints fetched, 9 verify requests: module routes are path-based with POST/JSON bodies, which GET-only profile does not schedule | gap (method profile) | `55eeda95afbdbf7cbbcd9bb5` |
| VulnerableApp Authentication LEVEL_8 | POST form → JSON | explicit request-file transport control; dummy credentials | POST returned HTTP 200 JSON `Invalid credentials`; GET to the same POST-only route returned 405. Anubis records both methods and no longer treats this expected 405 as a failed seed when the explicit method succeeded. No vulnerability verdict claimed. | method/API transport control passed | `b523d9ceb8148a534e9ad859` |
| VulnerableApp Authentication LEVEL_9 | POST form → JSON | secure generic-error negative control | nonexistent `anubis-invalid-user` and known test username `admin_weak` both returned the same generic `Invalid credentials`; Anubis produced 0 potential/verified findings. Username-enumeration detector is not implemented, so this validates the control response and request path only. | negative control observed; detector gap remains | `2784465e9d90e538d0ceb271` |
| VulnNodeApp `/blind-sqli` | explicit authenticated JSON POST | JSON body parsed; bounded SQLi controls preserve JSON sibling fields | POST returned HTTP 200 HTML, 17 requests; no error signature/differential, 0 findings. Direct lab controls (baseline, quote, benign suffix, truthy/falsy) all returned 200 with no DB error. | transport verified; blind SQLi remains inconclusive for the current response-based checks | `31ba44e2cc1527af022ec41b` |
| Juice Shop `/api/*` writes, basket, reviews | POST/PUT | not scheduled | latest curriculum remains GET-oriented; write routes are not covered | gap (policy) | `8c7625546ec8c874a3588c1d` |

| WebGoat SQL Injection lesson 2 `/WebGoat/SqlInjection/attack2` + PreparedStatement lesson `/WebGoat/SqlInjectionMitigations/attack10a` | explicit authenticated POST | SELECT lesson positive truthy/falsy control; mitigation lesson patched control | 22 requests (1 crawl, 21 verify); one potential Boolean SQLi on `query`; 0 SQLi findings on PreparedStatement control; cookie leak checks passed | paired positive/patched control passed; signal remains potential | `433c4c0b082f871132e9c269` |

| WebWolf local landing receiver `/WebWolf/landing/{nonce}` | anonymous GET callback; inbox read as fixture account | one unique nonce should be captured; unsubmitted nonce control absent | host harness got HTTP 200 and found its unique nonce in `/WebWolf/requests`; negative token absent. This did not originate from a target scan. | receiver positive/nonce correlation passed; no SSRF verdict or Anubis OAST integration claim | `20261101T052109-webwolf-callback` |

## Gap reasons, kept separate from detector false negatives

1. **Method profile.** The engine schedules GET and only POST actions the operator
   authorises (`--post-form`, `--request-file`). Top-level scalar JSON and urlencoded
   request bodies are supported when explicitly supplied; API schema parsing is
   opt-in via `--api-catalog`, while API input generation, nested JSON traversal,
   multipart, and authenticated method discovery remain gaps.
   VulnerableApp's explicit login transport was exercised, but most API lessons and
   Juice Shop write endpoints stay unassessed.
2. **Page budget.** bWAPP has 100+ lessons behind one menu; 60 pages does not reach
   the SQLi/XSS-specific modules. Raising `--max-pages` with the same request budget
   only moves the cut-off.
3. **Session.** WebGoat/WebWolf need an operator-supplied account. The harness does
   not create accounts and does not store credentials.
4. **Verifier scope.** File-inclusion endpoints are detected only when the operator
   supplies the exact request (`--request-file`); there is no generic LFI oracle yet.
5. **Browser execution.** No DOM XSS verification: reflections stay potential.
6. **Token-aware crawling.** DVWA `impossible` needs a per-page CSRF token. The
   harness proves the escaped-output control itself, and the engine can replay a
   token-refreshing workflow, but ordinary crawling is still token-unaware.

## Regression corpus (the labelled ground truth for these detectors)

`./bin/anubis --home ./anubis-data lab benchmark` after the 2026-11-01 changes:

```
Cases: 63 passed / 0 failed
Verified detectors: TP=17 FP=0 FN=0 TN=32
HTML-reflection signals: TP=5 FP=0 FN=0 TN=4
Coverage/access gates: TP=2 FP=0 FN=0 TN=3
```

Corpus composition: git-exposure 10, redirect 9, html-reflection 9, coverage 5,
file-exposure 17, js-secret 3, sqli 10. These numbers describe this synthetic
corpus only. They are not an accuracy estimate for the lab applications above and
certainly not for the open internet.
