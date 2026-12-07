# Hermes development log

## Failure recovery checkpoint — 2026-12-08

Completed adapter recovery for failed Katana/Subfinder discovery and Nuclei
matches. Complete captured records survive together with the execution error;
partial trailing lines are ignored and scope filtering still applies. Real
subprocess fixtures validate result recovery and audit diagnostics. `make verify`
passed all gates (69 corpus cases, race suite, release, checkpoint/resume,
DOM SAST, OAST). The latest seven-app builtin replay and DVWA impossible control
are documented in the lab matrix; this adapter checkpoint uses subprocess
fixtures, not a new seven-app external-tool sweep. Remaining measured coverage
gaps, including content discovery on the other six apps and WordPress paired
controls, remain open. No external assessment was performed.

## Current handoff — local seven-lab replay and UI polling (2026-12-07)

The 3-second full-page reload on scan detail pages was replaced by incremental
same-origin polling. Status and result sections update while preserving the open
state and DOM identity of each dropdown. Unit tests, direct Chromium interaction
on a live loopback scan, and `make verify` passed. See the latest
[progress](progress.md) entry and the lab replay evidence in the
[coverage matrix](lab-coverage-matrix.md).

The seven-app builtin and integrated-tool replays are complete for this pass, but
every run in the tool-enabled pass was `partial` because its training profile was
intentionally bounded. The harness summaries and positive canaries are recorded
in the matrix; do not treat them as an exhaustive scan or real-world accuracy
measurement. The Docker apps are still running on their loopback-published ports.

Resolved the `http://burpsuite/` scope noise. Katana v1.8.0 uses its configured
proxy to request this exact URL when checking whether the proxy is Burp; it is a
tool preflight, not a target-derived link. Anubis now intercepts that exact
Katana-only request locally, before the shared fetcher, and does not record it as
a scope/coverage issue. A regression test verifies no upstream request; other
out-of-scope requests keep standard denial behavior. See the tagged
[Katana source](https://github.com/projectdiscovery/katana/blob/v1.8.0/pkg/engine/common/http.go)
and [proxy helper](https://github.com/projectdiscovery/utils/blob/v0.11.6/proxy/burp.go).
The CLI names the crawler gateway `katana`, enabling the narrow interception in
the actual scan path. A managed Katana run against local Juice Shop completed the
crawl (10 proxied requests, 9 discovered URLs) without a Burp-probe issue; the
overall run hit its explicit 60-second duration during SAST. `make verify` passed
after the wiring fix. The gateway remains the policy boundary for arbitrary
crawler candidates. No external target assessment was done. The saved InstaDeep
program snapshot is stale and does not authorize a scan.

## Correction — InstaDeep saved scope count and current gate (2026-11-02)

The earlier 2026-11-01 statement that only 4 of 9 scope rows were rendered is
incorrect. A read-only parse of the main private snapshot
`lab/Yeswehack/Instadeep/index.html` finds nine rendered scope spans. The other
saved file `index_files/instadeep-wildcards-program.html` is not the scope table.
This corrects only the local snapshot count: that snapshot says last update
2025-10-01 and does not establish current scope/rules. No live scope API data was
available in this session, and no external scan was run. Current gate and offline
candidate-check procedure are in [scope-validation.md](scope-validation.md).

## Follow-up — integrated toolchain sweep over the seven lab apps (2026-11-01)

Added `scripts/train-tools-seven.py`, which runs the normal tool plan on all seven
loopback Docker apps with one thread, 1 rps, max 90 requests/app, 8 pages/depth 2,
and tool/template updates disabled. Katana, Nuclei, Dalfox, Semgrep and DOM SAST use
the managed-lab data home; Nuclei receives `-ni` and Anubis excludes `dos,fuzz,
bruteforce,intrusive` tags. Authenticated apps use short-lived mode-0600 fixture
cookies. CLI and non-toolchain artifact leak checks passed. The sweep reached all
apps; all scans stayed below cap and were partial. VulnNodeApp reproduced the known
verified `id` SQLi; bounded Dalfox runs on DVWA/bWAPP were cancelled at their
allocated request budget with no Dalfox finding. First review found fallback-mode
Nuclei executions had no template hash. Added `NucleiFallbackTemplateSHA256()` and
propagated it to tool runs whenever the managed template snapshot is absent. The
harness now checks every Nuclei execution has a 64-hex template hash. Full replay:
`anubis-data/training/20261101T231854-tools-seven/summary.json`; all seven Nuclei
runs record `a3cee04d134196542055f85264e3568ac80f2e79ff31996453402c8a2e9f6ca7`.
Matrix lists updated scan IDs, tool hashes, requests and gaps. Juice Shop Semgrep
and DVWA DOM parser gaps remain. No non-loopback target/provider was contacted.
`make check`, build, benchmark 67/67 and Python compilation passed; checkpoint is
`f5903f0`.

## Follow-up — offline Dalfox compatibility probe (2026-11-01)

Current tool status revealed default Anubis data home uses Dalfox v3.2.4, while the
isolated lab home contains a legacy v2 import. The previously selected `version`
subcommand caused the legacy CLI to parse `version` as a URL and attempt DNS
resolution for that host. The registry now probes `--version`; if rejected, it runs
only `-h`, validates the Dalfox help signature, and reports version-unavailable
detection without preserving the large help output. A fake legacy binary fails if
the positional `version` arg is invoked; a second fixture covers modern version
output and help truncation. Both real local data homes now report Dalfox detected.
`make check`, build, and 67/67 synthetic benchmark passed. No HTTP target was
contacted; final doctor probes perform no network access. Code checkpoint `f6ee18e`.

## Follow-up — manual DOM sink lead triage on the seven-app replay (2026-11-01)

Re-read the 27 DOM sink locations from replay
`20261101T224228-dom-sast-seven` against the live JavaScript assets over loopback.
Ten leads were under conventionally third-party paths/files: six WebWolf WebJars
leads (including inline source-map entries), one bWAPP `html5.js` lead, and three
VulnNodeApp jQuery leads. Several inspected Juice Shop bundle locations were
template/library helpers, including one path that invokes a sanitizer. The six
VulnerableApp sinks referenced API-backed challenge data or fetched templates.
This is only manual context review: there is no source-to-sink analysis or browser
execution proof, so the result is not an FP rate and no candidate was suppressed.
The lab matrix now records this triage. This replay contacted loopback apps only;
`make check`/build/benchmark and the managed-tool checkpoint remain `23d2e45`.

## Follow-up — managed DOM sink SAST installation and seven-lab replay (2026-11-01)

Integrated the parser-based DOM sink stage after Semgrep's Juice Shop bundle parser
failure. Managed ESLint 10.14.0 and Mozilla `eslint-plugin-no-unsanitized` 4.1.5 use
an embedded, integrity-checked npm lockfile and pinned config. Installation uses
user-local Node/npm, disables lifecycle scripts, and requires no sudo. A fresh
temporary data-home install with the rebuilt binary succeeded; `tools status`
reported DOM SAST `v10.14.0` detected. Package dependencies are stored under a
hidden directory behind a symlink so Go package discovery ignores npm's embedded Go
sample files.

The separate bounded adapter stores only sanitized summaries, respects a 4 MiB per
asset limit, and marks sink matches `potential` only. It does not establish source
reachability or browser execution. Parse/size gaps produce `partial`; no-JS is
`skipped`. A loopback vulnerable `innerHTML` fixture produced one potential, while
the patched `textContent` control produced none. Authenticated seven-lab replay
`20261101T224228-dom-sast-seven` is documented in the lab matrix; DVWA's legacy JS
parser error correctly remains partial. Cookie-leak checks passed. `make check`,
build, benchmark 67/67, and clean-home install/status passed. No non-loopback target
was contacted. Code/docs checkpoint `23d2e45`; a follow-up handoff metadata edit is
pending its documentation checkpoint.

## Follow-up — exact OAST payload matching (2026-11-01)

The listener exact-matches Interactsh `full-id` values to payloads generated in that
same session. Schema-v2 summary events include a 1-based payload index; summary
counts matched/generated events and reports payload file/line bounds. URL/case/trailing
dot normalization is local and no DNS lookup occurs. It does not correlate payloads
to scan/request IDs, inject callbacks, or create findings. Fake-client and exact-match
tests pass. No provider or target was contacted. Changes remain uncommitted.

## Follow-up — bounded nested JSON inputs and evidence redaction (2026-11-01)

Explicit JSON POST request bodies now expose scalar leaves inside nested objects
and arrays as stable RFC 6901 pointers. Anubis probes at most 16 leaves and 8 levels
per body, preserves sibling values/numeric precision, skips null and
credential/token-like fields, and reports a coverage issue when a bound is reached.
Static sensitive values are registered before scanning where safe, and generated
PoCs also mask token/password-like sibling fields structurally, including short
values. This required a regression fix: an initial test
reproduced a CSRF-like value in a curl PoC; after the fix the nested input remains
testable and that value is absent.

The seven app labs have no known safe nested-JSON positive/patched endpoint, so the
extension is backed by engine fixtures only. Validation passed: `make check` (vet +
race suite), build, benchmark 67/67, and curriculum
`20261101T213225-curriculum` (7/7 seeds, 688 requests, all partial). No external
target or OAST provider was contacted. Source checkpoint `60936fd` is local and not
pushed.

## Follow-up — reproducible seven-app resource measurement (2026-11-01)

`train-seven.py` now samples scanner-process wall time, CPU ticks, peak RSS,
process read/write bytes, request-stage counts and per-service data-home bytes
without sudo or a helper program. The fixed run `20261101T192111-curriculum`
recorded 688 requests, 69.1 summed scanner seconds, 3.26 CPU seconds, 46.6 MiB
maximum RSS and 1.78 MB combined service data homes. Data excludes Docker container
resource use and is not a capacity guarantee. Full per-app metrics are in the lab
matrix and ignored summary artifact.

## Follow-up — nested JSON navigation extraction (2026-11-01)

Added bounded link extraction for nested JSON allowlist keys (`href`, `url`, `uri`,
`endpoint`, `link`). Only same-origin queryless HTTP(S) candidates go through the
normal crawler. Arbitrary fields, cross-origin/protocol-relative links, query
values, and action-like routes are rejected. It caps at 12 levels/100 unique links
and emits coverage issues for filtered candidates or limit hits. Synthetic fixture
proves positive GET follow and the negative boundaries. No seven-app lab response
provided a positive hypermedia body. `make check`, build, benchmark 67/67 and
seven-app curriculum passed (`20261101T191755-curriculum`; all partial). No
external target ran.

## Follow-up — bounded OpenAPI catalog indexing (2026-11-01)

Crawler recognizes OpenAPI 3 and Swagger 2 JSON and indexes at most 250 paths /
1,000 operations deterministically. Same-origin servers only. It queues scoped,
concrete GET operations without path parameters; write methods and parameterized
routes are inventoried but never requested. Synthetic engine tests verify GET
discovery, write suppression, templated path accounting, cross-origin rejection,
and bounds. The seven running apps did not expose a recognized catalog, so a real
app positive remains open. `make check`, build, 67/67 benchmark and seven-app
curriculum passed (`20261101T190722-curriculum`, all partial). No external target.

## Follow-up — CSRF-aware parameter-name discovery on DVWA (2026-11-01)

The first paired lesson found `name` at low but the impossible control stopped
before its candidate because each GET rotates `user_token`. Added token-field
normalization to parameter-name baseline/control and candidate signatures, plus a
regression preserving real response deltas. Persistent harness
`scripts/train-dvwa-parameter-discovery.py` now passes both: low
`5ef7e047402e252dfd55c5ae` (one parameter lead, one built-in potential), impossible
`12a43ddcc8cdb475866edb83` (one lead, zero XSS potentials). Sessions/tokens are
absent from artifacts. This is input discovery, not verified XSS. After code
change `make check`, build, 67/67 benchmark and seven-app curriculum passed
(`20261101T190056-curriculum`; all partial); no external target ran.

## Follow-up — exact SecLists content selection and WebWolf route observation (2026-11-01)

Content discovery gained a `candidate_exact` selector alongside
`candidate_contains`; validation requires exactly one. The change came from a
real selection ambiguity: substring `files` selected `_files` before the intended
`files` entry. An authenticated WebWolf lesson then found `/WebWolf/files` with
HTTP 200 in one candidate and 5 total requests (`d0a0081fa844cd12e25bebb3`).
Session did not appear in CLI output or artifacts. This is route observation only.
Also made explicit request-file `Accept` take precedence over the engine default
and added status/content-type-only diagnostics for candidates matching not-found
controls. `make check`, build, labelled benchmark 67/67 and seven-app curriculum
passed (`20261101T185533-curriculum`; all scans partial). No external target ran.

## Follow-up — authenticated WebWolf JWT POST transport lesson (2026-11-01)

Added `scripts/train-webwolf-jwt-post.py`. Local fixture checks passed for harmless
JWT encoding with a dummy training key, valid decode and malformed-token decode.
Anubis then imported the temporary Netscape session and sent one explicit POST to
`/WebWolf/jwt/decode`, returned HTTP 200. Scan `a5b09d38e1fcc33f53441288`: 4 total
requests, 1 crawl and 3 verification requests; no vulnerability finding is claimed.
Session, dummy signing key and generated JWT were absent from CLI output and all
artifacts. One failed initial attempt used path scope `/WebWolf/home`, correctly
blocked sibling `/WebWolf/jwt/decode`; the harness now scopes only the needed
`/WebWolf/` prefix.

This is authenticated POST transport/access coverage, not a vulnerability lesson.
WebWolf's only callback test remains host-generated at `/landing/{nonce}`; target-
triggered SSRF, Anubis OAST integration and callback correlation remain open. No
public provider or external target was contacted.

## Follow-up — VulnerableApp H2 SQLi pair and WebWolf receiver retest (2026-11-01)

SecLists parameter-name discovery on VulnerableApp's SQLi endpoint selected the
known `id` parameter, but its existing H2 syntax error was not recognized. Added
only `org.h2.jdbc.JdbcSQLSyntaxErrorException` as the H2 error family. A unit
negative confirms `JdbcSQLDataException` alone does not match. The paired local
lesson uses `/ErrorBasedSQLInjectionVulnerability/LEVEL_2?id=` and
`/UnionBasedSQLInjectionVulnerability/LEVEL_3?id=` with exact `id` selection and
benign candidate value `1`. Scan `0ac3b19ed3994945d273a911` used 17 requests,
discovered the selected parameter at both endpoints, verified one H2 SQLi on the
positive, and produced no SQLi potential/finding on the PreparedStatement control.
The scan remains partial because it intentionally caps crawl at one page.

WebWolf control `scripts/test-webwolf-callback.py` was rerun: loopback callback
HTTP 200 appeared in authenticated inbox; unsubmitted token control was absent.
This proves receiver behavior only. Anubis OAST integration and a target-triggered
callback remain TODO; do not fuzz `/landing/{nonce}` because requests persist to
the receiver inbox.

After the scanner change: focused scan tests, `make check` (vet + race), build and
67-case benchmark passed (67/67; 15/0/0/38 labelled detector counts). Seven-app
curriculum reached all seeds, all scans partial, summary
`20261101T184345-curriculum`: Juice Shop `c1f06b285cc66e82c20756d7`, DVWA
`c87bc5115a5b741304926b28`, VulnerableApp `f2fb6e28db8e791eccac2030`, WebGoat
`f69f1e539282876cdfe9765d`, WebWolf `ab2be5d4d42f51b2b9853c63`, bWAPP
`b196ef84d0019cf6de0cb2a0`, VulnNodeApp `b2ba8522ec8d6b217b21a7e5`. No external
target ran. Source checkpoint `f97947b`.

## Follow-up — pinned SecLists XSS lead to Dalfox (2026-11-01)

Reviewed and pinned SecLists `Fuzzing/XSS/Polyglots/XSS-Polyglot-Ultimate-0xsobky.txt`
at commit `00f80ec9cc39bed63ee40cf6805a6b1b77e87644`, SHA-256
`d6f617a3d1eb534319b789f95e32afb75dbcffd1a5b08f96d8b325e4be260942` (one 145-byte
line). The wordlist manager only exposes this reviewed single alert-only candidate,
and only with `max_candidates=1`. New request-file mode `xss_payload_fuzzing`
requires one explicit non-sensitive scalar GET parameter and `verifier=dalfox`.
Two baseline requests must be stable; Anubis queues only repeated raw reflection
from a 2xx HTML response. Escaped, non-HTML, truncated, unstable, or baseline-present
responses fail closed. The corpus match is not a finding, and no browser runs.
Generic SQLi corpora remain excluded from automatic replay; sqlmap owns its
controlled deterministic probe strategy.

`scripts/train-seclists-xss.py` passed against authenticated DVWA low/impossible.
Low scan `268ed4af87f0a379d83000fd`: 27 requests, one pinned candidate matched,
nine Dalfox gateway requests and one potential Dalfox result. Impossible scan
`06aa9684126eada5d5cf4b4f`: 16 requests, candidate tried, zero matches and no
Dalfox invocation. Session and directly captured CSRF values were not present in
CLI output or any artifact. The app's impossible control is meaningful for output
escaping; the observed result does not establish browser execution. Manager,
selector, request validation, raw-reflection positive and escaped negative tests
pass.

Validation after feature: focused Go tests, `make check` (vet + race), `make build`,
benchmark 67/67 and all seven local app seeds reached in
`20261101T154830-curriculum`; all seven scans are partial. Source checkpoint
`c55824c`. No external target ran.
Next: continue the remaining TODO and operational readiness gates; external scope
must still be explicit and validated before any assessment.

## Follow-up — per-request token binding for Dalfox (2026-11-01)

Implemented ephemeral gateway token-route bindings for selected parameter-fuzz
leads. CLI registers only the target origin/path, selected scalar parameter, token
source URL and hidden field. Each matching Dalfox GET triggers a fresh token fetch
through Anubis's scoped fetcher before the target request is sent. Both source and
target consume the global request limit and active Dalfox allowance. A token parse,
scope, or upstream failure cancels the active tool. Requests to the bound route that
omit or duplicate the selected parameter are denied before upstream and cancel the
tool. Token values enter the runtime redactor and are not persisted. The binding is
per scan and kept only in memory.

Gateway unit tests assert two different token values reach two successive target
requests, the chosen parameter is preserved, both calls per request count toward
global/tool budget, runtime tokens are redacted, and out-of-scope/userinfo/fragment/
ambiguous parameter bindings are rejected. `scripts/train-token-dalfox.py` exercised
the complete CLI → managed Dalfox → gateway flow on local DVWA: scan
`a30b972191405fb26bb3c0e7` had 27 total requests, 9 Dalfox/tool requests (including
Anubis-owned token preflights), one selected/tried/matched lead and one potential
Dalfox candidate. Session and directly observed CSRF values were absent from CLI and
artifacts. Accuracy limitation: this runtime lab uses the dynamic token exposed by
`/security.php`, but the DVWA low XSS route does not enforce it; distinct replacement
on each route request is proven by the gateway unit test, not by a CSRF-protected
application integration.

Validation: targeted scan/CLI/adapter tests, full `make check` including race suite,
build, benchmark 67/67 and seven-app curriculum all passed. Latest curriculum
`anubis-data/training/20261101T153450-curriculum/summary.json`; all seeds reached,
all scans partial. No external target ran. Next: evaluate SecLists-specific XSS/SQLi
corpora for reviewed, bounded candidate generation, then continue external scope
readiness gates.

## Follow-up — VulnNodeApp authenticated POST XSS pair (2026-11-01)

Added `scripts/train-vulnnode-xss-pair.py`. The harness logs into the local
VulnNodeApp fixture, checks both POST routes directly with one harmless markup
string, imports the temporary Netscape cookie jar, and authorizes only the two
matching POST form actions. With 1 thread, 1 rps and a 60-request ceiling, scan
`a61c80965874f96314b31852` used 46 requests and produced one potential
`Unescaped POST HTML input reflection` on `/reflected-xss`, zero reflection leads
on `/xss-exercise`, 12 observations, and 9 issues/skips. Two of the three discovered
POST surfaces were eligible; the unrelated profile form remained skipped. Cookie
leak checks passed. This is an application-level positive/sanitizer pair; no browser
execution or confirmed XSS claim.

The first run exposed incorrect coverage metadata: a POST form was actually
authorized and replayed but marked as skipped under the GET-only profile. The scan
now marks only exact, unique, non-sensitive and authorized/scheduled POST forms as
eligible, and a regression test asserts both the replay and metadata. Focused
`internal/scan` tests and `make build` passed. Full `make check`, benchmark and
seven-app replay also passed: benchmark 67/67, and all seven seeds reached in
`anubis-data/training/20261101T151951-curriculum/summary.json` (all scans partial).
Regression harness rerun `a61c80965874f96314b31852` asserts the two authorized POST
surfaces eligible and the unrelated profile update ineligible. No external target ran.

## Follow-up — token-aware parameter fuzzing and DVWA XSS pair (2026-11-01)

Allowed `parameter_fuzzing` to combine with request-file `token_source_url` /
`token_field`. The fuzzer refreshes CSRF before the explicit request baseline,
repeated baseline control, candidate and stable-difference confirmation. Dynamic
token values in matching hidden input attributes are normalized by replacing only
that raw input tag's value attribute; the rest of the HTML is preserved byte for
byte. A DVWA-style self-closing, single-quoted input regression caught an initial
normalizer omission and was fixed. The HTML-escaped patched-response control now
produces no lead while raw reflection does. `verifier: none` allows explicit
lead-only calibration; Dalfox plus per-request token refresh is rejected because
the current tool gateway cannot refresh nonce for each external-tool request.

Added `scripts/train-parameter-dvwa-xss.py`. It logs into the loopback DVWA fixture,
uses one thread/1 rps and one `<` candidate, manually checks raw vs escaped output,
and checks PHP session values do not leak. Authenticated DVWA low scan
`cbe8099b572180dc930b4ea9`: selected/tried 1, stable lead 1. DVWA impossible scan
`92f6eeaf66dd3c6d095f8da2`: fresh token before each request, selected/tried 1,
stable leads 0. Neither produced a verified/potential XSS finding; these are
fuzzer signal controls, not an XSS verifier claim. bWAPP high remains unsuitable
as a patched control.

Validation: token-aware positive/escaped-negative tests, DVWA pair, `make check`
(vet + race), build, corpus 67/67, and all seven lab seeds passed. Latest curriculum
summary `anubis-data/training/20261101T150947-curriculum/summary.json`; scans remain
partial. No external target was tested. Remaining: add another app-level XSS pair
and design a nonce-aware Dalfox/gateway interface before attempting Dalfox on
token-protected routes.

## Follow-up — route parameter-value XSS leads through Dalfox (2026-11-01)

Added optional `parameter_fuzzing.verifier: dalfox`. Only a stable response
difference from an explicitly selected parameter and an HTML content type can
queue Dalfox. Selected candidates now retain both endpoint URL and parameter name;
Dalfox v3 receives only that `--param` name while preserving any form/control query
values required by the application. The adapter refuses selected-parameter scans
on old Dalfox versions rather than testing a broader set. Default fuzz behavior
still uses the built-in SQLi verifier; explicit Dalfox selection skips that
unrelated verifier. Dalfox remains potential evidence, no browser is launched, and
all tool traffic uses the Anubis gateway.

Regression tests cover selected parameter argument generation, stable HTML
positive, constant and HTML-escaped patched response no-lead, non-HTML rejection
and no pre-verifier promotion. The escaped-output test caught a false lead: raw `<`
normalization was replacing HTML tag delimiters. Normalization now skips raw markup
delimiters and only normalizes their encoded representations. Added
`scripts/train-parameter-dalfox.py`, which logs into local bWAPP
outside Anubis with a temporary cookie jar, runs a single `<` candidate on
`firstname` at 1 rps/one thread, checks that only `firstname` was tested, and
checks cookie redaction from CLI/artifacts. Latest run `e7724c9b20403a54a35e92b7`:
10 total HTTP requests, 5 via Dalfox gateway, one `potential` candidate on
`firstname`; no verified XSS claim. A previous end-to-end run exposed that
Dalfox tested the unrelated `lastname` and `form` fields, so the exact parameter
constraint was added and replayed successfully.

Validation after the final code change: `make check` (vet and full race suite),
`make build`, corpus 67/67, targeted bWAPP/Dalfox harness, and seven-app curriculum
all passed. Latest curriculum summary:
`anubis-data/training/20261101T150021-curriculum/summary.json`; all seven seeds
reached, all scans partial. No external host was assessed. Next: expand paired XSS
coverage to more endpoints. bWAPP high is not patched and must not be used as an
application-level negative. A synthetic encoded-output control passes; an
app-level patched XSS pair remains open.

## Follow-up — pinned SecLists parameter-value fuzzing (2026-11-01)

Added manifest entry `parameter-special-chars` from SecLists
`Fuzzing/special-chars.txt`, pinned at commit
`00f80ec9cc39bed63ee40cf6805a6b1b77e87644`, with SHA-256
`35d0cac8294508c83d31bcdbd263464c78064ea719be4e5a54ce96f4f24d327c` (32 ASCII
candidates). New request-file field `parameter_fuzzing` is constrained to GET, one
named scalar query parameter, one exact/substring printable ASCII selector and
1..25 candidates. The stable baseline is fetched twice; each candidate is sent
once; stable response differences are repeated and recorded as observations. A
lead may queue the existing deterministic SQLi verifier; it never becomes a
finding solely because it came from SecLists. Results include the list digest and
bounded candidate counts; raw candidate values are not added to result endpoints.

Added engine tests for positive stable differences, constant and HTML-escaped
patched controls, and unsafe request rejection. Updated the end-to-end seven-app curriculum to install
the pinned list privately for the Juice Shop run and assert both list accounting
and independent SQLi confirmation. Validation passed: `make build`, focused
wordlist/scan tests, `make check` (vet and race suite), and all seven curriculum
seeds. Juice Shop scan `837a71ee5aecb1da914498fe` used 67 requests; the `<`
candidate gave one stable lead and built-in SQLi verified `q`. Separate apostrophe
scan `921be36a45c29eabd5032d47` had no parameter difference and no SQLi verdict.
That result is no-lead coverage, not proof of safety. Full summary is
`anubis-data/training/20261101T053614-curriculum/summary.json`; no external target
was tested. Broader XSS parameter fuzz paired with Dalfox remains TODO.

## Follow-up — validate `.DS_Store` structure before reporting (2026-11-01)

The previous signature accepted any response beginning with the eight-byte
`Bud1` magic. It now checks bounded header/allocator offsets and size, allocator
block-table bounds, a `DSDB` directory entry, and a plausible DSDB master block
before reporting retrieval. This is not a full Finder record decoder. The fixture
positive builds these fields; magic-only, out-of-bounds allocator, missing-DSDB,
invalid-page-size and text decoys are rejected. The implementation follows the
reverse-engineered layout parsed in
[Debian Hachoir](https://sources.debian.org/src/hachoir/3.1.0%2Bdfsg-5/hachoir/parser/misc/dsstore.py/).

`make build check` passed, then the corpus passed 67/67 with verified TP/FP/FN/TN
15/0/0/38, reflection 5/0/0/4, coverage 2/0/0/3. The full seven-app curriculum
reached all seeds with the updated binary; VulnNodeApp reproduced one pinned LFI
canary after 4/12 selected entries (8 untried). Summary:
`anubis-data/training/20261101T053030-curriculum/summary.json`. No external target
was contacted.

## Follow-up — separate dotenv retrieval from vulnerability impact (2026-11-01)

The exposure matcher previously treated a repeated dotenv-formatted response as a
`verified/high` vulnerability based on syntax alone, even though values are withheld
from evidence and may be placeholders. It now records `Environment configuration
file exposed` as an informational observation; control and repeat still establish
that the artifact is retrievable, while the operator must assess whether values are
sensitive and live. `.env`, `.env.local`, and `.env.production` share this policy.

The synthetic positive and redirect-entry controls still capture the observation;
patched 404, HTML-decoy and soft-404 controls do not. Canary `lab-canary-value`
remains absent from results. `make build check` passed, and the 63-case corpus passed
with verified TP/FP/FN/TN 15/0/0/34, reflection 5/0/0/4, coverage 2/0/0/3.
The full seven-app curriculum then reached all seeds (all results partial by known
coverage gaps); summary `anubis-data/training/20261101T052309-curriculum/`.
VulnNodeApp reproduced one pinned SecLists LFI canary after 4/12 selected entries;
8 remained untried. No external target was contacted.

## Architecture decision — SecLists as curated corpus source (2026-11-01)

Confirmed SecLists as the preferred upstream for suitable fuzzing and scanner
payload corpora, avoiding manually maintained duplicates. The architecture requires
pinning commit/path/hash/license and explicit check purpose, then selecting a small
bounded corpus with positive and patched lab controls before enabling it. This is
consistent with the existing LFI/content/parameter manifests and open TODO for
low-impact parameter fuzzing plus XSS/SQLi candidate lists. SecLists credential
brute-force/password-spray corpora remain unsupported; fuzz lists do not enable
requests by themselves or bypass scope, rate, concurrency, and request budgets.

## Follow-up — WebWolf local callback receiver control (2026-11-01)

Inspected the embedded WebWolf mappings and lesson docs. `/WebWolf/landing/**` is the
unauthenticated landing receiver; `/WebWolf/requests` is the authenticated inbox.
`python3 scripts/test-webwolf-callback.py` sends one host-originated GET with a unique
nonce, logs into the inbox separately, and verifies the nonce is present while an
unsubmitted control token is absent. Both HTTP statuses were 200. Summary:
`anubis-data/training/20261101T052109-webwolf-callback/summary.json`. This validates
the local receiver only, not a target-originated callback or Anubis OAST. WebGoat SSRF
Task2 source accepts only exact `http://ifconfig.pro`; that external request was not
made. No public OAST provider or external target was contacted.


## Follow-up — endpoint-specific WebGoat SQLi differential (2026-11-01)

Inspected the local WebGoat lesson catalog and handler mapping, then added a paired
positive/patched run to `scripts/train-webgoat-sqli.py`. Fixture login happens outside
Anubis; the scanner receives a private Netscape jar. The vulnerable route
`/WebGoat/SqlInjection/attack2` accepts a read-only SELECT over the seeded Marketing
row; the control route `/WebGoat/SqlInjectionMitigations/attack10a` checks a
PreparedStatement exercise. One `potential` Boolean SQLi differential on `query`
was recorded with a curl PoC; the control emitted zero SQLi findings. Total 22 requests
(1 crawl, 21 verify). The positive remains potential, not verified. Cookie leak checks
passed. Scan `433c4c0b082f871132e9c269`; summary:
`anubis-data/training/20261101T051614-webgoat-sqli/summary.json`. No non-lab target was contacted.


## Follow-up — semantic parameter-name filter audit (2026-11-01)

Replaced substring-only safety decisions with semantic token checks across camelCase,
acronym, underscore and hyphen boundaries, retaining a conservative compact-name
substring check to avoid admitting opaque compounds such as concatenated credentials.
The full pinned SecLists list (6,453 entries) was compared against the previous filter:
nine previously rejected lexical collisions (`Profile`, `ProfileField`, `ProfileForm`,
`author`, `authorID`, `authorName`, `profile`, `profileId`, `strProfileData`) are now
accepted; no previously accepted name became rejected. Regression coverage includes
`profileFile`, `apiKey`, `apikey`, `csrfToken`, `user_id`, `deleteUser`, `authorityType`
and `transactionId`. This audit measures filtering outcomes, not endpoint behavior.

`make build check` passed. Latest authenticated replay reconfirmed DVWA `id`, bWAPP
`title`, and VulnNodeApp `id` SQLi controls; cookies passed leak checks. Summary:
`anubis-data/training/20261101T050855-auth-parameter-discovery/summary.json`. The
seven-app parameter replay retained the Juice Shop `q` positive; six root-prefix runs
were narrow/inconclusive. Summary: `anubis-data/training/20261101T050919-parameter-discovery/summary.json`.


## Follow-up — authenticated parameter controls and query preservation (2026-11-01)

The bounded parameter-name mode now preserves explicit operator-supplied GET control
query values and skips candidate names already present. When a candidate is found,
only that selected parameter is passed to the existing deterministic GET checks;
other static control parameters are not fuzzed. Added `candidate_value` for safe
alphanumeric/dot/underscore/hyphen baselines when the default marker is invalid for a
typed field. The scanner validates the value and keeps all SQL/XSS payloads inside
the built-in verifier. Tests cover query preservation, verifier-only selection,
candidate collisions, safe-value validation, cancellation and counters.

Authenticated local lessons acquire fixture sessions outside Anubis and pass a
temporary Netscape cookie jar. DVWA's GET SQLi handler requires `Submit=Submit`, and
the numeric `id` baseline requires `1`; bWAPP's `title` and VulnNodeApp's numeric `id`
also reached their existing built-in SQLi verifiers. All three parameter leads were
confirmed by SQL error signature + control + repeat (DVWA 19 requests, bWAPP 10,
VulnNodeApp 19). The fixture harness checked stdout/stderr and artifact directories
for cookie leakage. Historical first replay summary:
`anubis-data/training/20261101T050200-auth-parameter-discovery/summary.json`. Newer result is recorded at the top of this log.
Scan IDs and remaining coverage are in the matrix. This materially improves the
parameter-discovery-to-verifier path, but WebGoat, WebWolf and VulnerableApp still
need endpoint-specific positive/patched lessons. No external target was contacted.

## Follow-up — bounded SecLists parameter-name discovery (2026-11-01)

Added pinned `web-parameter-names` from SecLists
`Discovery/Web-Content/burp-parameter-names.txt` (commit
`00f80ec9cc39bed63ee40cf6805a6b1b77e87644`, SHA-256
`91f7e457415ffd0e4278d13887804036b62240a135a022a6fd6e831a7151899f`, 6,453 lines,
54,157 bytes, MIT). `wordlists install/verify` passed. The request-file mode is
explicit, GET-only and queryless; it accepts one exact or case-sensitive substring
selector and up to 25 names. Candidate names containing credential, personal-data,
state-change or sensitive-resource terms are filtered. A plain alphanumeric marker
is sent twice per candidate; the original baseline is repeated, dynamic/truncated
responses fail closed, and stable differences are endpoint observations queued for
the existing deterministic GET checks.

The seven-app lesson used 1 thread, 2 rps and max 60 requests/app. Juice Shop's
known `/rest/products/search` endpoint with exact `q` produced one stable parameter
observation and the built-in SQL verifier confirmed the known SQLite error with a
benign control and repeat: one high verified SQLi in 19 total requests (scan
`5fda199390284a099a755298`). Six other app roots tested only three `Search` names
each and showed no difference; these narrow prefixes are not negative coverage.
Feature-checkpoint summary: `anubis-data/training/20261101T050326-parameter-discovery/summary.json`; the later replay is recorded at the top of this log. Six root-only lessons remain narrow and inconclusive.
An initial all-roots lesson without the Juice Shop endpoint found no leads; the
targeted known positive showed why root-only curriculum was insufficient. No
external target was contacted. Next, expand endpoint-specific positive/patched
parameter lessons across remaining labs and review safety-name coverage; only then
evaluate additional SecLists payload classes for XSS/SQLi verifiers.

## Follow-up — pinned SecLists web-content discovery (2026-11-01)

Added `web-content-common`, pinning SecLists
`Discovery/Web-Content/common.txt` at commit `00f80ec9cc39bed63ee40cf6805a6b1b77e87644`
(SHA-256 `47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a`,
4,752 lines, 38,536 bytes). The local installer and hash verifier passed. The
request-file feature is opt-in: queryless GET directory + substring filter + a
1..25 cap. It strips one leading slash, rejects traversal, encoded and URL syntax,
then requests two unique missing paths. An unstable control stops before candidates;
otherwise paths whose normalized response differs are endpoint observations, not
findings. This response-only heuristic is deliberately conservative and can miss
dynamic routes; it does not claim completeness.

Local positive `73996d00b0883008ea019c95` found Juice Shop `/ftp` among five
selected paths. Soft-404 negative `9ab0cc19a99a009b7893c510` did not report the
SPA's absent `/AdminTools` route even though it returned HTTP 200. Unit tests cover
unsafe/action-like candidate rejection, unstable controls, budget accounting, and
stable soft-404 suppression. Then `scripts/train-content-discovery.py` ran on all seven apps with a filter
`Admin`, max three. An initial run exposed false route observations from dynamic
404 bodies in VulnerableApp. The detector now ignores candidate 404s and normalizes
ISO timestamps in response signatures. The latest rerun: six sent 3/3 with no
differences; VulnerableApp controls remained unstable, so it sent 0 and left 3
untried. Twelve of fifteen filter matches were limited, so clean prefixes do not
imply absent routes. Summary: `anubis-data/training/20261101T044355-content-discovery/summary.json`;
IDs are in the lab matrix. No external target was contacted. Next compare a
curated, low-impact parameter candidate list against explicit deterministic
verifiers, keeping payload matches as leads only.

## Follow-up — explain tool budget cancellation to operator (2026-11-01)

Tool phases are capped at one third of `--max-requests` by the shared budget
policy. Before this change, the gateway recorded its reservation reason but the
scanner stderr only showed a subprocess `CANCELLED` signal. CLI errors now combine
those facts and include the requests used and allowance. The escaped loopback
fixture scan `109e56783d0aa972621df515` reached the cap with 30/30 Dalfox requests;
stderr said it stopped after 30 proxied requests with a 30-request allowance and
reserved verifier budget. Scan remains partial; no target traffic was outside the
local fixture. `make check` and `make build` pass. Then
`python3 scripts/train-seven.py` reached all seven local apps; latest IDs and counts are
in the lab matrix and raw summary is
`anubis-data/training/20261101T041050-curriculum/summary.json`. All seven scans were
partial, and the VulnNodeApp canary path traversal control reproduced. The harness
checked that fixture cookies and canary contents were not persisted in output or
artifacts. The one-third ratio itself remains fixed; evaluate it against per-app lab
coverage before deciding whether to expose it as a setting.

## Follow-up — Dalfox v3 scoped parameter mode (2026-11-01)

Dalfox v3 now receives `--skip-discovery` plus one `--param` per unique query
parameter on the operator-selected URL. Its normal query scan remains enabled, but
it no longer discovers and submits unrelated page forms. The tool still runs through
the scope/rate/request-budget gateway. Regression tests and `make build` passed.

On authenticated bWAPP low, scan `aad3535874869361955571e1` produced four Dalfox
potential records on `firstname`/`lastname`, used 30 tool requests at 2 rps, and
recorded zero POST policy denials. It stopped at its tool allowance and remains
partial; the result is candidate evidence, not a verified XSS report. A preceding
control attempt using a v2 data home had a 90-second cap and is not used here.

A separate local fixture returned `html.EscapeString(q)` in an HTML text node.
Dalfox scan `7877891317a5e54c17e1032c` used 30 tool requests and emitted zero
Dalfox findings. Together with the bWAPP positive, this gives a tested positive /
escaped-negative pair for the v3 adapter. The fixture is intentionally narrow; it
does not validate DOM XSS or browser execution.

Control review exposed a lab mistake: a historical bWAPP high scan was called a
patched negative, but after setting level 2 through `security_level_set.php`,
`/xss_get.php` still reflected the marker verbatim. The historical no-finding run
does not establish a Dalfox false-negative or patched control because its session
state was not proven. The matrix now labels it invalid; an escaped synthetic
fixture supplied the patched negative control. Compare fixed one-third tool quota
against coverage across the seven-app curriculum before making the ratio configurable.
No external target was contacted.

## Follow-up — Semgrep rule timeout and clean-home toolchain validation (2026-11-01)

`make build check` passed: build, `go vet`, and all Go tests under the race detector.
The labelled lab benchmark passed 63/63 (verified detector metrics 17/0/0/32,
reflection 5/0/0/4, coverage/access 2/0/0/3; synthetic corpus only). `doctor` now
reports all managed tools detected, including Semgrep; its earlier `probe-failed`
state did not reproduce.

On the fresh data home `anubis-data/training/clean-install-20261101`,
`tools install all` installed all nine registered binaries without invoking sudo;
`doctor --json` returned `detected` for 9/9. `templates update` installed 14,126
templates at SHA-256
`ed8b29370c7a9e26ab7828461bbc15bfa89fb3e6e75fab440ef6c80b9d5160c7`. A Nuclei
scan on a local synthetic Git-config fixture used one request and emitted one
potential finding (`b541a6244471823be3a0fa72`). This is a fresh data-home check on
this host, not a clean OS/host portability claim.

The first real Semgrep Juice Shop run reported one default 5-second per-rule
timeout on a 368 KB bundle. The adapter now passes `--timeout 10`, keeping its
existing three-minute whole-process deadline. Re-run `23ae71c0cde140c172e77119`
completed with exit 0, one Semgrep execution log, zero analysis errors/findings;
Semgrep itself skipped one >1 MiB file. A loopback source-flow control
`1628570711042cb5a95ec1ca` produced exactly one potential on `location.hash ->
innerHTML` and none on the `DOMPurify.sanitize` control (2 files, 0 Semgrep errors).
These validate runtime, output parsing and one source/sink rule; the candidate
remains potential, and skipped bundles still create a coverage limitation.
An isolated second run forced the 1.24 MB Juice Shop bundle through a 2 MB target
cap (8.58 seconds); Semgrep emitted a syntax/parse error for that file. Keep the
current size guard until minified-bundle handling can preserve coverage without
turning a tool parser error into a silent negative.

Reran `python3 scripts/train-seven.py` against the seven loopback apps using the
built-in engine. All seven seeds reached; scan IDs, endpoints and per-app verdicts
are in the [lab matrix](lab-coverage-matrix.md), with raw summary at
`anubis-data/training/20261101T034659-curriculum/summary.json`. Every scan remains
partial and still reports policy/coverage gaps; this run is not a clean bill of
health. The VulnNodeApp LFI canary check again passed: pinned list hash matched,
4/12 selected candidates were tried, one marker reproduced, and the finding stayed
potential. No external target was contacted.

Next local curriculum gap: Juice Shop write/API routes remain outside the GET
profile. Explore one reversible, fixture-controlled request with explicit method,
body and session semantics before adding any automated write-route discovery. The
InstaDeep scope list remains unverified, so do not resume external assessment.

Nuclei vulnerability-template control pair: exact pinned template ID `git-config`
was run against a temporary loopback HTTP fixture via Anubis's proxy gateway. The
positive fixture served a fake, non-secret `[core]` Git config; Nuclei v3.11.1
used one request and emitted `Git Configuration - Detect` as `potential`. The
patched run returned 404 and emitted no Nuclei finding. Scan IDs are
`51e604facc3a6460551cfd3d` and `7d079ed13ab816e0cf8a7fa5`; both used the pinned
template snapshot `ed8b29370c7a9e26ab7828461bbc15bfa89fb3e6e75fab440ef6c80b9d5160c7`.
The built-in Git verifier independently confirmed only the positive. Both scans
were partial, so this validates adapter routing/parsing and this fixture pair only,
not general Nuclei recall or accuracy. An initial `--no-update` attempt in an
empty data home correctly did not run Nuclei; the successful pair used the
configured managed home. A subsequent fresh-home install and Nuclei run passed,
as detailed in the newest entry above. No external target was contacted.

Targeted Juice Shop auth-route control: direct POST to `/rest/user/login` with
deliberately invalid dummy credentials returned 401 and the generic login error.
Anubis scan `7e8569d79ac99d4c5637d88a` used an explicit JSON POST request-file entry
and a one-page root seed (11 requests total); it recorded an `access` gap for the
401 and did not probe/mutate the request body. This confirms access-gate behavior,
not login-abuse detection or a clean security result. A first exploratory run used
the POST-only endpoint as a GET seed and got HTTP 500; that run was discarded as a
test setup error, and the corrected run seeded `/` instead. No account or app data
was created or changed.

## 2026-11-01: SecLists as the curated payload source

Architecture now treats SecLists as the upstream source for reviewed payload and
wordlist data, with future manifest entries grouped by use case (content/path
discovery, LFI, and bounded parameter fuzzing). Each list must be pinned by
commit/path/hash and license, with explicit selection/request budgets plus
positive and negative lab coverage before it is enabled. Discovery matches remain
leads; deterministic tools such as Dalfox/sqlmap provide separate verification
evidence. Broad fuzzing is opt-in; credential brute force, spraying, web shells,
evasion, destructive and DoS lists remain excluded from automatic profiles. The
manager currently integrates only the pinned LFI list; the developer TODO records
the next categories to evaluate.

## Follow-up — safe policy for shared POST actions (2026-11-01)

The bWAPP XSS page has three POST forms that share `/xss_post.php`: the reflected
input form, security-level selector and bug menu. A `--post-form` exact action was
therefore ambiguous and had produced an extra POST after an explicit request. The
engine now counts POST forms per page/action, marks shared actions as coverage gaps
and does not auto-submit them. An explicit request-file body still runs normally.

The external HTTP gateway now allows POST only when the operator authorized the
exact action, Anubis discovered one unique non-sensitive form for it, content type
is urlencoded and every submitted field name belongs to that form. Unknown fields,
ambiguous actions, oversized bodies and sensitive forms are blocked before upstream.
Regression tests exercise valid field forwarding, unknown-field rejection, shared
action rejection and explicit request behavior.

Retested bWAPP with the current binary: low `d0b2561bdd198fabee5fa22e` (20
requests, 2 POST reflection potentials, no automatic form POST) and high
`f89ba86614394d44be2df753` (20 requests, zero potentials, no automatic form POST).
The session remained at low. `make build check` and 63-case corpus passed. The
seven-app curriculum was rerun afterward at
`anubis-data/training/20261101T032750-curriculum/`. All seven seeds reached and all
scans remain partial. Scan IDs: Juice Shop `462544ef240a3c879eebfeff`, DVWA
`40d828e4f864126a94307900`, VulnerableApp `55eeda95afbdbf7cbbcd9bb5`, WebGoat
`c6db8fedcb59013a2051b11b`, WebWolf `f5e33279081135e854a53323`, bWAPP
`c406a4debc990194b7c8e5f6`, VulnNodeApp `27139fb13957ca16e3c02033`. The pinned
LFI canary assertion passed. No external target ran.

## Follow-up — explicit JSON SQLi replay and POST candidate dedup (2026-11-01)

The explicit request-file path previously parsed JSON scalar fields for reflection
but skipped SQLi controls. Added bounded JSON replay for single-quote/error and
boolean-differential checks, preserving `Content-Type`, target scalar replacement,
and sibling JSON fields. A new synthetic SQL error control returns a database
signature only for the quote probe; Anubis produced a verified SQLi with a JSON
curl PoC preserving the other field. Boolean differential findings remain
potential. Full `make build check` (including race) and the 63-case synthetic
benchmark passed.

Training on VulnNodeApp authenticated `/blind-sqli` with JSON
`{"username":"anubis-json-control"}`: scan `31ba44e2cc1527af022ec41b`, 17
requests, HTTP 200 POST, no repeated DB error or qualifying boolean differential,
zero findings. Separate direct response controls (baseline, quote, benign suffix,
truthy and falsy) all returned HTTP 200 without a DB error signature. This tests
JSON transport and preserves an inconclusive blind SQLi gap; it does not show the
route is safe. The current app page returns HTML rather than JSON.

bWAPP `/xss_post.php` low scan `9d71e7bb4d9397c64b95b8df` originally produced four
potential records because the request-file POST and authorized crawler form replay
tested the same action in separate contexts. The scanner now suppresses the
automatic form replay if an explicit POST request targets the exact same URL. New
regression test confirms no submit-button replay. Retest low: `e675678b3993e2882dc0b48d`,
20 requests, 2 potential reflections (`firstname`, `lastname`); high patched
control: `a73234e77d0ff814cdb315e0`, 20 requests, 0 potential; the temporary bWAPP
session was restored to low. XSS remains potential; browser execution not tested.

The full seven-app curriculum was rerun after these changes; latest summary is
`anubis-data/training/20261101T032750-curriculum/summary.json`. The earlier
`20261101T031757-curriculum` run is retained as the immediately preceding source
baseline. No external target was scanned.

## Follow-up — exact Nuclei template controls and current seven-app rerun (2026-11-01)

The managed toolchain now detects all nine registered binaries. The pinned Nuclei
template snapshot is 14,126 files / 73 MB with SHA-256
`ed8b29370c7a9e26ab7828461bbc15bfa89fb3e6e75fab440ef6c80b9d5160c7`. Added
`--nuclei-template-id` (up to ten exact syntax-validated IDs; no path or wildcard)
to run a narrow, reproducible template selection. The official
`owasp-juice-shop-detect` template matched the local Juice Shop in one Nuclei
request (`38e31cf45b02fccd018765be`) and did not match the DVWA login page in one
request (`c37d1f76100a67d3ff14a48c`). This is a technology fingerprint control,
not vulnerability detector accuracy. Earlier broad Nuclei runs were partial and
spent quota on disallowed methods. Tool phase allocation is recomputed after crawl
to remove Nuclei without targets and verifiers without candidates.

Then `scripts/train-seven.py` was rerun against the seven local services using the
current source. All seven seeds were reached; all runs remained partial (coverage
is not clean). Summary: `anubis-data/training/20261101T030720-curriculum/summary.json`.
Juice Shop `050093defa2e868c617de7d6` (63 requests, 1 verified SQLi), DVWA low
`05970f143fdd58c7513a47f3` (117 requests, 2 verified, 1 potential), VulnerableApp
`fd1c4b1e51c138dd6624a59c` (69 requests, 4 observations), WebGoat
`9f1bbd03a2692f1151ca3fd6` (38 requests, 7 observations), WebWolf
`5846a054837847e21eacb1ba` (38 requests, 9 observations), bWAPP
`c2d26caa61c046154717429b` (101 requests, 4 potential reflections), VulnNodeApp
`cb30da24f53a86c16ca057d4` (258 requests, 2 verified, 2 potential). The LFI
wordlist still had pinned hash, 4/12 candidates tried, marker reproduced, and 8
untried. Credential/canary leak assertions passed.

Validation after template selector and dynamic budget-plan changes: `make build
check` passed, including race tests; benchmark 63/63 (synthetic corpus only).
Next curriculum work: API/JSON routes on VulnerableApp or another service, then
bWAPP POST XSS and a vulnerability-template positive/patched pair for Nuclei.

## Follow-up — method-aware API transport lesson (2026-11-01)

The seven-app curriculum had exposed a method-profile gap, so I exercised one
VulnerableApp endpoint that accepts POST only. The app's JSON catalog declares
Authentication `LEVEL_8` as `POST`; its route answers `405 Allow: POST` to the
ordinary seed GET. The UI template sends `username` and `password` as
`application/x-www-form-urlencoded`, then receives JSON.

- Direct dummy-credential request returned HTTP 200 JSON `Invalid credentials`.
- Anubis `--request-file` scan recorded the POST as HTTP 200 and the GET as 405.
  Before the fix, that expected GET response created a misleading seed coverage
  issue even though the exact route succeeded over POST. The engine now suppresses
  that one issue only when a request-file non-GET to the identical URL returned
  2xx. Both endpoint records remain in the result. New regression test:
  `TestSuccessfulExplicitPostExplainsSeed405`.
- Scan `b523d9ceb8148a534e9ad859`: 4 requests, 2 endpoints, 0 findings, partial
  only because browser XSS and complete Nuclei template corpus are unavailable.
- Secure negative control: Authentication `LEVEL_9` returns the same generic
  `Invalid credentials` response for `anubis-invalid-user` and `admin_weak` with a
  dummy password. Anubis request-file scan `2784465e9d90e538d0ceb271`: 6 requests,
  3 endpoints, 0 potential/verified findings. This confirms transport/control
  behavior only; username-enumeration detection is not implemented.
- `go test ./internal/scan` passed. No endpoint state was changed and no valid
  account/password was submitted.
- Full seven-app curriculum rerun after the source change reached all seven:
  Juice Shop `3bf461d67ba8a8c6777e1d4e` (63 requests, 1 verified SQLi), DVWA low
  `83b6bd341e19f8379f7998e9` (117 requests, 2 verified/1 potential), VulnerableApp
  `f49b8fc57096dea382e2ac83` (69 requests, 4 observations), WebGoat
  `4dec421b3693410d5ba3b0b3` (38 requests, 7 observations), WebWolf
  `a909069c60fbc0eb58490f4f` (38 requests, 9 observations), bWAPP
  `8ad939df8db604ce4f4a87d6` (101 requests, 4 potential reflections), and
  VulnNodeApp `4b3224feeb69d60f468aa8a5` (258 requests, 2 verified/2 potential).
  SecLists provenance remained correct; VulnNodeApp tried 4/12 selected candidates,
  repeated its marker once, and accounted for 8 untried entries. All scans remain
  partial. Summary: `anubis-data/training/20261101T021642-curriculum/summary.json`.
- `make build check`, `git diff --check`, and the 63-case corpus passed; benchmark
  metrics stayed TP/FP/FN/TN 17/0/0/32 (reflection 5/0/0/4; coverage 2/0/0/3).

The API milestone is now **transport coverage demonstrated, vulnerability detection
still open**. Remaining useful work: parse passive API catalogs/JSON links, keep
automatic scheduling read-only, and add deliberate request-file lessons for JSON
and multipart only when safe controls are available. The current request-file path
already supports top-level scalar JSON reflection and urlencoded POST bodies.

### bWAPP SQLi positive/patched pair and tool-budget cancellation

The bWAPP menu exposed `/sqli_1.php` (SQL Injection GET/Search), with `title` and
`action=search`. A fixture session at low security produced a built-in verified
MySQL/MariaDB error-based SQLi after control and repeat: scan
`b495f0ffd1ec88078b714143` (12 requests, 1 rps, 1 endpoint under test). The same
route after changing only that session to `security_level=2` yielded no SQLi
finding: `9791e2a6e88f4bc3225e076c` (14 requests). Four header observations are
not SQLi verdicts; both scans remain partial because crawl depth was deliberately
zero and browser/template coverage is unavailable. Fixture level was restored to
low afterward.

The separate POST/Search lesson `/sqli_6.php` was exercised through exact
`--post-form` authorization. At low, the form POST and built-in verifier produced
a verified SQLi on `title`: `b1bf74a01ce097b84b1d32dc` (6 requests); the generated
curl PoC uses POST and masks the session cookie. At high, the same form path
returned 200 but no verified/potential SQLi:
`53cf71c6be8cd59f10a35e04` (8 requests). Session security level was restored to
low after the control.

Installed managed sqlmap 1.10.11 without sudo. In a bounded low-level run, Anubis
allowed its 33-request tool allotment and the built-in verifier still produced the
verified finding. The first run revealed sqlmap continued probing the gateway after
budget denial, generating 1,842 rejected requests. Added gateway-linked subprocess
cancellation (`Gateway.ToolContext`) and a regression check. Re-run
`1e7df4dbba3705f003d5ae58` stopped on the first budget denial (33 tool requests,
one denied request) and recorded the killed process. SQLmap did not emit its own
structured match before its budget; no independent tool confirmation is claimed.
The scan also records the expected missing managed Nuclei installation in this data
home, so it is not a complete toolchain run.

### Dalfox v3 integration and independent target path

The first managed install exposed two lifecycle incompatibilities: the latest
release uses a per-archive `.sha256` sidecar while its aggregate checksum omits
platform archives, and Dalfox v3 uses `--version`. The manager now prefers a
same-asset checksum sidecar, and the version probe was updated. Dalfox v3 also
renamed `--worker` to `--workers` and removed legacy `--skip-headless` /
`--skip-bav`; Anubis now selects CLI arguments by managed major version, adds
`--rate-limit`, `--retries 0`, and a bounded injection-stage timeout for v3.

Dalfox JSONL starts with a `meta` record and uses `payload`, `data`, and
`message_str` in each finding. The parser now skips metadata, preserves the
in-scope same-origin payload URL for the curl PoC, rejects out-of-scope tool URLs,
and keeps all tool output `potential`. An explicit `--dalfox-target` option accepts
up to ten operator-selected, scoped GET URLs with query parameters, so Dalfox can
generate candidates even when Anubis's built-in reflection detector did not nominate
the route.

bWAPP XSS at low: scan `f0e9847ba379801bce18363e` produced 2 built-in and 4
Dalfox/v3.2.4 potential records on `firstname` / `lastname` (2 tool matches per
input; 62 tool requests, 2 rps). The report PoCs contain Dalfox's emitted `<svg>`
URL and masked session cookie. All six remain potential pending operator
reproduction. High-level direct `--dalfox-target` negative control:
`6c5ade04a20d48852f5a552c`, 89 tool requests and no tool or built-in XSS findings.
The ordinary high scan without explicit Dalfox (`e734d1dc7610b5673586f188`) did not
invoke Dalfox because the built-in profile supplied no reflection candidate; this
motivated the explicit independent-target option. No browser was started. These
scans remain partial; the data-home still lacks Nuclei, which is reported as a
toolchain issue. The fixture session security level was restored to low.

New regression coverage includes `TestDalfoxV3MetaAndReproducibleURL`,
`TestDalfoxVersionSpecificBoundedArguments`, and the release-sidecar installer
test. Next verify the low control through explicit `--dalfox-target`, reduce
unnecessary gateway denials, and keep checking out-of-scope targets before any
tool is launched.

---

Laporan sesi pengembangan engine Anubis. Dokumen lain tetap berbahasa Inggris dan
sinkron dengan perilaku produk: [handoff](handoff.md), [progress](progress.md),
[architecture](architecture.md), [checkpoints](checkpoints.md),
[matriks cakupan lab](lab-coverage-matrix.md). Dokumen ini mencatat **apa yang
diubah, bukti yang diukur, dan apa yang belum dibuktikan**. Log sesi lama tetap
disimpan apa adanya di bagian arsip paling bawah; angka di dalamnya hanya berlaku
untuk source version masing-masing.

---

# Sesi 2026-11-01 (WIB)

Baseline masuk: commit `05d7dec` + dokumen `88c5829`, working tree bersih.
Sasaran sesi: mengambil alih engine, menutup prioritas TODO §2, menambah
kemampuan deteksi yang benar-benar dibutuhkan scanner siap pakai, melatih pada
tujuh service lab, lalu menguji ke target nyata dari program InstaDeep.

## Ringkasan lintas sesi

| Item | `2745e45` (31 Okt) | `05d7dec` (baseline hari ini) | Setelah sesi ini |
| --- | --- | --- | --- |
| Kasus corpus berlabel | 28 | 48 | **63** |
| Benchmark | 28/28 | 48/48 | **63/63** |
| Matriks detektor verified (TP/FP/FN/TN) | 7/0/0/12 | 11/0/0/23 | **17/0/0/32** |
| Detektor SQL injection bawaan | tidak ada | tidak ada | **error-based verified + boolean differential potential** |
| Probe disclosure terverifikasi | 1 (`.git/HEAD`) | 5 | **9** (tambah `.git/logs/HEAD`, `.htpasswd`, `/id_rsa`, `.env.local`, `.env.production`) |
| Kontrol workflow/form | minim | sebagian | **extractor, encoding, header, sequential POST, redaksi end-to-end** |
| Matriks cakupan lab | tidak ada | tidak ada | [ada](lab-coverage-matrix.md) |

Semua angka corpus berlaku hanya untuk corpus sintetis ini.

## 0. Ambil alih dan baseline

Dijalankan sesuai TODO §1 sebelum menyentuh engine:

```
git status --short                # bersih
git log -5 --oneline              # 88c5829 docs, 05d7dec feat, ...
go version                        # go1.26.5, gcc 15.3.0, Python 3.14.6
make build                        # ok
make check                        # vet + race tests, semua paket ok
./bin/anubis --home ./anubis-data lab benchmark
                                  # 48 passed / 0 failed
                                  # verified TP=11 FP=0 FN=0 TN=23
                                  # reflection 5/0/0/4, coverage 2/0/0/3
python3 scripts/test-checkpoint-resume.py
                                  # durable pending GET frontier, parent lineage,
                                  # tanpa replay root/POST
docker compose -f lab/docker/compose.yaml ps -a
                                  # 7 service + edge up; WebGoat unhealthy (healthcheck)
./bin/anubis --home ./anubis-data/managed-lab doctor --json
                                  # katana, nuclei, dalfox, semgrep, sqlmap,
                                  # interactsh-client detected; subfinder/dnsx/httpx missing
```

Baseline **identik** dengan yang dijanjikan `developer-todo.md`. Tidak ada reset
volume, `down -v`, atau perubahan service host.

## 1. Detektor SQL injection bawaan (kemampuan baru terbesar)

Sebelum sesi ini SQLi hanya bisa lewat sqlmap sebagai subprocess eksternal:
tidak ada verifikasi bawaan, tidak ada kontrol negatif, dan tidak ada hitungan
budget per-parameter. File baru: `internal/scan/sqli.go` (372 baris).

Desain dua tingkat, sengaja berbeda:

**a. Error-based → `verified`.** Bar syarat bukti sama dengan probe disclosure:
1. signature positif — body memuat frasa driver konkret (MySQL/MariaDB, MySQL
   driver code `ER_*`, PostgreSQL, MSSQL, Oracle, SQLite, PDO/SQLSTATE, Sequelize,
   Hibernate, Django);
2. kontrol — varian nilai asli yang *sama tipenya* tidak menghasilkan signature
   yang sama (`1` → `10`, bukan `1anubisq`; suffix huruf pada konteks numerik
   justru menciptakan error SQL sendiri, itu pelajaran nyata dari DVWA);
3. konfirmasi — signature identik muncul lagi pada status yang sama.

Batas yang dipasang setelah melihat target nyata:

- Baseline yang **sudah** memuat error database tidak dipakai sebagai pembanding
  (kalau tidak, error lama akan dikaitkan ke kutip yang disuntikkan).
- Status **4xx ditolak** sebagai bukti: halaman blokir WAF bisa mengutip
  "You have an error in your SQL syntax" tanpa query menyentuh database.
- Status **5xx diterima**: mode gagal klasik PHP/Java mengembalikan HTTP 500
  dengan pesan driver di body. Tanpa aturan ini DVWA (fatal error mysqli) hilang
  sebagai false negative.
- Pesan driver tidak pernah dikutip ke evidence — pesan itu bisa memuat query
  server-side dan nilai dari tabel lain.

**b. Boolean differential → `potential`.** `AND 1=1` (truthy, harus mirip
baseline) versus `AND 1=2` (falsy, harus berbeda tajam dan stabil saat diulang).
Tidak pernah naik ke verified: logika aplikasi bisa menghasilkan bentuk yang sama.
Perbandingan memakai Jaccard shingle 4-byte (`bodySimilarity`), jadi halaman
dengan nonce per-request otomatis gugur karena arm truthy tidak lagi mirip
baseline.

Biaya dan pengamanan budget:

- `sqlProbeLimit()` = `min(maxRequests/12, 40)` dibatasi minimal 8, jadi scan
  40-request tidak memboroskan dan scan 500-request tetap menyentuh endpoint nyata.
- Probing berhenti di 3/4 budget (`sqlBudgetNoted`) agar probe disclosure dan
  source map tetap punya jatah; kedua kondisi dicatat sebagai gap `coverage`,
  bukan didiamkan.
- Satu temuan per `path + method + parameter` (`sqlSeen`), supaya endpoint yang
  sama lewat dua bentuk query string tidak menghasilkan dua temuan.
- Probe mewarisi **token preflight** (`token_source_url`/`token_field`) untuk GET
  maupun POST. Ini penting: tanpa itu, probe ke endpoint ber-token akan menguji
  halaman error, bukan endpoint aslinya.

Boot di dua jalur nyata: `parameters()` (query GET hasil crawl) dan
`runRequestSpecs()` (POST form/request-file yang sudah diotorisasi operator).

### Bukti pada aplikasi lab sungguhan (bukan fixture)

| Aplikasi | Endpoint | Hasil | Scan ID |
| --- | --- | --- | --- |
| Juice Shop | `/rest/products/search?q=` (anonim) | verified high `Error-based SQL injection` | `a6b47ef3f8948e9b09149468` |
| DVWA low | `/vulnerabilities/sqli/?id=` | verified high (via HTTP 500 fatal mysqli) | `75b438d0754a9c1ad98c94de` |
| VulnNodeApp | `/error-based-sqli?id=` | verified high (`ER_PARSE_ERROR`) | `3abc2f0e80ca2e79e13193a8` |
| VulnNodeApp | `/idor?id=` | verified high | `3abc2f0e80ca2e79e13193a8` |
| DVWA impossible (patched) | `/vulnerabilities/sqli/?id=` | **0 temuan** (kontrol negatif) | `208008c4f165abe175bfbbef` |

Pemeriksaan manual pendukung (di luar engine, untuk ground truth):

```
GET /vulnerabilities/sqli/?id=anubis          -> 200, tanpa error
GET /vulnerabilities/sqli/?id=anubis%27       -> 500, "You have an error in your SQL syntax"
GET /vulnerabilities/sqli/?id=1%20AND%201=1   -> 17907 byte
GET /vulnerabilities/sqli/?id=1%20AND%201=2   -> 15408 byte  (baris hasil hilang)
```

Sepuluh kasus corpus baru mengunci perilaku ini: positif MySQL, patched/escaped,
decoy dokumentasi (baseline sudah memuat error), flaky (error sekali lalu hilang),
WAF 403, HTTP 500, kontrol yang menghasilkan error *berbeda*, boolean differential,
boolean konstan, dan boolean dinamis.

## 2. Perluasan probe disclosure

Empat probe baru dengan signature ketat + kontrol soft-404 di direktori yang sama
(mekanisme lama dipakai ulang, termasuk probe per-direktori dan probe root saat
scope mengizinkan):

| Probe | Signature | Severity |
| --- | --- | --- |
| `/.git/logs/HEAD` | baris reflog: dua object id 40-hex + ident `<email>` + epoch + tz + TAB | medium |
| `/.htpasswd` | `user:` + `$apr1$`/`$2b$`/`{SHA}`/crypt(3) | high |
| `/id_rsa` | blok `-----BEGIN … PRIVATE KEY-----` … `-----END` | high |
| `/.env.local`, `/.env.production` | signature dotenv yang sama dengan `.env` | high |

Dua pelajaran teknis yang muncul saat menulis signature-nya:

- **Reflog memang memuat `<` dan `>`** (alamat email). Penolakan karakter kurung
  sudut sebagai "decoy HTML" membuat detektor tidak pernah bisa positif. Diganti
  dengan penolakan `<html`, `<!doctype`, `<body`.
- **Judul temuan bisa dimakan scrubber generik.** `htpasswd credential file
  disclosure` berubah menjadi `htpasswd [REDACTED] file disclosure` karena regex
  kredensial mencocokkan `passwd` + spasi + kata berikutnya. Judul diganti menjadi
  `Apache htpasswd-format hash file disclosure` (tanda hubung memutus pola) dan
  kasus corpus mengunci judulnya.

Tidak ada isi file yang dikutip ke evidence; hash dan materi kunci privat hanya
disebut keberadaannya. Kasus `htpasswd-exposed` dan `privatekey-exposed` memakai
`ForbidInResult` untuk membuktikan canary tidak bocor ke evidence/PoC/URL/issue.

## 3. Pengerasan workflow dan form (TODO §2)

Item 2.1-2.4 dikerjakan sebagai kontrol regresi, dan menemukan **dua cacat nyata**:

### Cacat 1 — header injection lewat interpolasi

`renderWorkflowRequest` memvalidasi header **sebelum** substitusi. Variabel yang
berisi `\r\n` (atau nama header routing seperti `Host`) lolos validasi awal lalu
masuk ke transport. Perbaikan: header dirender ulang dan `ParseHeaders` dijalankan
**setelah** substitusi; nilai dengan CR/LF/NUL dan header hop-by-hop ditolak
dengan pesan yang tidak memuat nilainya. Ada uji untuk CRLF, NUL, dan nilai benign.

### Cacat 2 — probe SQL kehilangan token preflight

Ditemukan oleh `TestFreshTokenBeforeEachRequestAndScrub` yang mulai gagal: replay
GET untuk probe SQL memakai `e.http.verify()` sehingga **tidak** mengambil token
baru, padahal request aslinya memakai `token_source_url`. Endpoint ber-token akan
menjawab halaman error dan perbandingan SQL menguji respons yang salah. Perbaikan:
replay GET memakai `e.http.RequestSpec` lengkap dengan `TokenSourceURL`/`TokenField`.

### Perbaikan perilaku lain

- `input:` extractor menolak nilai kosong. Sebelumnya token kosong diteruskan dan
  kegagalan muncul sebagai assertion yang membingungkan.
- Nilai hasil ekstraksi langsung didaftarkan sebagai runtime secret. Sebelumnya
  nonce hanya di-scrub kalau langkah berikutnya memakainya; nonce yang diekstrak
  di langkah terakhir bisa masuk endpoint/evidence.
- Query dan form body di-encode penuh setelah substitusi (`&`, `=`, spasi, `+`
  tidak menciptakan parameter baru); nilai yang memuat `{{` ditolak supaya tidak
  ada ekspansi bersarang.
- Scope diperiksa di batas HTTP **setelah** interpolasi, jadi workflow tidak bisa
  keluar dari include list operator. Diuji: request out-of-scope tidak pernah
  mencapai transport dan dicatat sebagai issue `workflow` + record `failed`.
- Assertion yang gagal menghentikan sisa langkah (diuji: langkah ketiga tidak
  pernah dikirim).

### Uji end-to-end artefak (level CLI)

`internal/cli/workflow_artifact_test.go` menjalankan scan nyata terhadap
`httptest` server dengan nonce, lalu memeriksa **seluruh file** di data home
(result.json, Markdown, SQLite) dan stdout/stderr: string nonce tidak boleh muncul
di mana pun. Uji ini juga memastikan langkah setelah kegagalan assertion tidak
pernah dieksekusi dan `workflow_steps` berisi `passed` lalu `failed`.

## 4. Kesetiaan discovery: kontrol submit

Form GET klasik (`if (isset($_GET['Submit']))`) tidak pernah menjalankan handler
kalau nilai tombol submit tidak ikut dikirim. Discovery sebelumnya membuang semua
`type=submit`, sehingga DVWA `sqli`/`sqli_blind` tidak pernah benar-benar diuji —
endpoint "tercapai" (HTTP 200) tetapi query tidak dieksekusi.

Perbaikan: nilai tombol submit yang **diklik** (dan `type=image`) ikut dikirim,
sama seperti browser. Nama yang terlihat sensitif tetap diberi nilai `Submit`.
Dampak terukur: DVWA low berubah dari 0 temuan SQLi menjadi verified high pada
crawl biasa tanpa `--seed` manual.

## 5. Hasil pelatihan tujuh service

Detail per modul ada di [matriks cakupan lab](lab-coverage-matrix.md). Ringkas:

| Service | Session | Requests | Endpoints | Verified | Potential |
| --- | --- | ---: | ---: | ---: | ---: |
| Juice Shop | anonim | 63 | 30 | 1 | 0 |
| VulnerableApp | anonim | 69 | 60 | 0 | 0 |
| DVWA low | fixture | 117 | 54 | 2 | 1 |
| DVWA impossible | fixture | 114 | 56 | 0 | 0 |
| VulnNodeApp | fixture | 252 | 24 | 2 | 1 |
| bWAPP | fixture | 101 | 60 | 0 | 4 |
| WebGoat / WebWolf | tidak diberikan | 0 | 0 | 0 | 0 |

Harness juga menjalankan kontrol independen sebelum scan DVWA: ambil token baru
untuk `impossible`, kirim marker, dan pastikan output ter-escape. Kontrol itu
lulus; hasil engine tetap tidak boleh disamakan dengan dukungan CSRF-refresh
otomatis.

Gap yang dicatat sebagai gap, bukan FN detektor: profil method (POST/JSON tidak
dijadwalkan), page budget (bWAPP berhenti sebelum modul SQLi), sesi operator
(WebGoat/WebWolf), LFI generik belum ada, eksekusi browser belum ada, dan crawling
masih token-unaware. VulnerableApp hanya mendapat 9 request verify karena
rute-nya berbasis path dengan body POST/JSON.

## 6. Uji integrasi target nyata (InstaDeep, YesWeHack)

Sumber scope: snapshot lokal `lab/Yeswehack/Instadeep/index.html` (program
"Instadeep - wildcards program", update terakhir 2025-10-01). Entri yang terbaca
dari snapshot mencakup 9 scope entries. Program hostnames sengaja tidak diulang di
riwayat tracked ini karena snapshot program privat. Koreksi 2026-11-02: pernyataan
lama bahwa hanya 4/9 baris ter-render itu keliru; parser memeriksa file inner-page,
bukan tabel pada main `index.html`. Snapshot tetap bertanggal 2025-10-01 dan tidak
membuktikan daftar scope/rules masih berlaku. Lihat [scope validation
gate](scope-validation.md); operator harus membandingkan live program sebelum
assessment berikutnya.

Batas yang dipatuhi: GET-only (`--builtin-only`, tanpa tool eksternal), 1
request/detik, 10 halaman, 45 request, tanpa POST/mutasi, tanpa follow redirect ke
luar scope, tanpa credential.

### Percobaan 1 — corporate hostname snapshot sebagai target eksplisit

```
Scan 08747dd6f7d142e515a10025   requests=2 (crawl=2, verify=0)   status=partial
endpoint: HTTP 301 from explicit www host to its apex hostname
issue: redirect | destination not included by the exact explicit URL rule
```

Perilaku ini **benar**: include eksplisit pada hostname `www` tidak memberi izin
ke apex. Scan tidak berpura-pura bersih — ia mencatat
bahwa tidak ada konten in-scope yang tercapai.

### Percobaan 2 — include wildcard dari snapshot

```
Scan 7798f6682043558b0e94e907   requests=39 (crawl=7, verify=32)   status=partial
endpoint: 200 pada apex (WordPress)
          301 dari `www` menuju route `/solutions`
          200 4 berkas JS (jquery, jquery-migrate, purify, fancybox)
temuan:   0 verified, 0 potential, 4 observation (JS sink .innerHTML di library vendored)
issue:    39 scope denials (third-party and non-confirmed destinations)
          1 budget (crawl berhenti lebih awal demi jatah verifier)
          1 discovery (wildcard root di-seed; subdomain discovery butuh Subfinder)
```

Yang dibuktikan: engine berjalan pada infrastruktur nyata, menyelesaikan 32
permintaan verifikasi (probe disclosure + parameter) pada 1 rps, dan **menolak 39
URL di luar scope** tanpa satu pun permintaan keluar. Yang tidak dibuktikan: tidak
ada temuan pada situs marketing WordPress ini, dan itu bukan klaim "target aman" —
halaman yang diuji hanya 7, tidak ada parameter yang diuji, dan file backup yang
dicoba hanya jalur probe baku.

Catatan penting: wildcard engine Anubis mengizinkan apex sesuai semantik yang
terdokumentasi, tetapi itu tidak membuktikan apex diizinkan oleh program. Karena
scope snapshot sudah tua, jangan ulangi pilot pada apex atau hostname lain sampai
operator mengonfirmasi aturan live.

## 7. Berkas yang berubah

Baru:

- `internal/scan/sqli.go` — detektor SQLi (error-based verified, boolean potential).
- `internal/scan/sqli_test.go` — signature, kontrol numerik, similarity, varian.
- `internal/scan/workflow_controls_test.go` — extractor, encoding, header, scope,
  sequential POST, redaksi nonce.
- `internal/cli/workflow_artifact_test.go` — nonce tidak boleh tersimpan di artefak.
- `docs/lab-coverage-matrix.md` — matriks cakupan lab.

Diubah:

- `internal/scan/scan.go` — field SQLi, hook ke `parameters()`.
- `internal/scan/request.go` — hook SQLi pada POST terotorisasi.
- `internal/scan/exposure.go` — 4 probe baru + 3 signature baru.
- `internal/scan/workflow.go` — revalidasi header, tolak nilai kosong, daftarkan
  secret hasil ekstraksi.
- `internal/scan/discovery.go` — sertakan kontrol submit yang diklik.
- `internal/lab/corpus.go` — 15 kasus baru (10 sqli, 5 file-exposure).
- `internal/scan/request_test.go`, `internal/scan/token_test.go` — ekspektasi
  jumlah request diganti menjadi invarian (token selalu fresh, POST tetap
  terefleksi) karena verifier baru menambah probe.
- `README.md` — bagian "What the built-in checks verify".
- `docs/lab-coverage-matrix.md` (baru), `docs/progress.md`, `docs/developer-todo.md`,
  `docs/architecture.md`, `docs/checkpoints.md`, `docs/hermes.md`.

## 8. Verifikasi akhir sesi

```
make build / make check            -> vet + race tests semua paket ok
./bin/anubis lab benchmark         -> 63/63 cases, verified 17/0/0/32,
                                      reflection 5/0/0/4, coverage 2/0/0/3
python3 scripts/test-checkpoint-resume.py
                                   -> hard-kill recovery ok
curriculum 6 service + DVWA impossible
                                   -> semua scan 0 error, artefak berisi hasil
                                      parsial dengan gap yang dijelaskan
instadeep (2 percobaan)            -> tercatat di atas
```

## 9. Yang belum terbukti (jangan diklaim)

- Angka corpus adalah corpus sintetis; tidak ada estimasi presisi/recall dunia nyata.
- Boolean differential SQLi berhenti di `potential`; OAST callback dan exploit
  reproduction were not part of that archived session.
- Tidak ada eksekusi browser, jadi semua refleksi (termasuk bWAPP) tetap
  `potential`, bukan XSS terverifikasi.
- IDOR/BOLA pada VulnNodeApp `/idor` belum dinilai; detektor hanya menemukan SQLi
  di parameter yang sama.
- WebGoat/WebWolf belum dijalankan (sesi operator belum diberikan).
- Target nyata: 2 scan, 41 request total, 0 temuan. Itu bukan bukti target aman.
- Scope InstaDeep live belum diverifikasi. The 4/9 local-render count was corrected
  later: the main snapshot contains nine entries, but is stale (2025-10-01).

## 10. Langkah berikutnya

1. Konfirmasi 9 entri scope InstaDeep ke program, lalu ulangi integrasi dengan
   `--targets-file` eksplisit (bukan wildcard) dan `--robots`.
2. OAST: at that archived point, correlation was not implemented. It has since
   been added and verified against a loopback fixture; a public provider is still
   needed for targets unable to reach a local callback collector.
3. Detektor LFI/path-traversal berbasis kontrol eksplisit (`--request-file` sudah
   bisa, oracle generik belum).
4. JSON/multipart body untuk workflow dan request-file; VulnerableApp menunggu ini.
5. Browser XSS dengan bukti containment proxy, atau tetap manual.
6. Portabilitas: build bersih di host lain, ukur CPU/RAM/request spend.

---

# Arsip: sesi 2026-10-31 (WIB)

Dimulai dari baseline commit `2745e45` + perubahan setengah jadi
(`internal/scan/access.go`, login/DB-error gate). Isi di bawah ini dipertahankan
apa adanya; angkanya hanya berlaku untuk source version tersebut.

### Ringkasan

| Item | Sebelum | Sesudah |
| --- | --- | --- |
| Kasus corpus berlabel | 28 | **48** |
| Benchmark | 28/28 lulus | **48/48 lulus** |
| Detektor terverifikasi (matriks) | TP=7 FP=0 FN=0 TN=12 | **TP=12 FP=0 FN=0 TN=22** |
| Sinyal refleksi HTML | 5/0/0/4 | 5/0/0/4 (tidak berubah) |
| Gate coverage/access | belum ada | **TP=2 FP=0 FN=0 TN=3** |
| Akuntansi budget per stage | tidak ada | `requests_by_stage` crawl/verify/tool |
| Probe disclosure terverifikasi | 1 (`.git/HEAD`) | **5** (`.git/HEAD`, `.git/config`, `.env`, `.DS_Store`, source map) |
| Detektor kredensial JS | tidak ada | 5 aturan, evidence ter-mask |

`make build`, `go vet ./...`, `go test -race ./...`, `lab benchmark` semuanya
hijau pada akhir sesi. Semua angka di atas hanya berlaku untuk corpus sintetis
ini, bukan akurasi scanner secara umum.

### 1. Menyelesaikan gate access/coverage yang setengah jadi

Pekerjaan yang diwariskan (deteksi form login pada respons HTTP 200 dan body
error database) dilengkapi dan dikunci dengan uji:

- `internal/scan/access.go` — `hasLoginForm` (POST + tepat satu password +
  field identitas + bukan intent registrasi) dan `databaseErrorPage` (prefix
  `connection failed:` + signature kegagalan koneksi konkret).
- `internal/scan/access_test.go` — 14 kontrol form (GET, tanpa `method`,
  registrasi, dua password, password `disabled`, identitas hidden, dsb.), 10
  varian body DB error, plus dua uji end-to-end: halaman login 200 tidak boleh
  menghasilkan finding dan harus mencatat gap `access`; body DB error tidak
  boleh menghasilkan finding dan harus mencatat gap `availability`.
- 5 kasus corpus baru (`access-login-200`, `access-login-get`,
  `access-registration-200`, `availability-db-error`,
  `availability-db-timeout`) mengunci perilaku positif **dan** kontrol negatif.

Keputusan: form login adalah **bukti coverage**, bukan kerentanan, dan tidak
membuktikan sesi kedaluwarsa. Ini menutup prioritas #1 di `progress.md`.

### 2. Harness training/labelling dinaikkan kelasnya

`internal/lab/corpus.go` sekarang menyimpan ekspektasi per kasus, bukan hanya
hitungan:

- `ExpectFindings` (status + potongan judul + `EvidenceNotContains`),
  `ExpectIssues` (stage + potongan alasan), `ForbidIssueStages`,
  `ForbidFindings`, `ForbidInResult` (canary yang tidak boleh muncul di hasil).
- `Case.Check` mengembalikan **daftar kegagalan yang bisa dibaca**, dan
  `anubis lab benchmark` mencetak `[fail] <id> (<kategori>): <alasan>` ke stderr.
- Matriks baru `Coverage` (TP/FP/FN/TN) memisahkan "aplikasi tidak tersedia /
  sesi tidak terbukti" dari detektor kerentanan.
- `TestLabelledCorpus` menolak corpus tanpa kontrol negatif (TN wajib > 0).

Ini yang membuat setiap perubahan detektor berikutnya punya kunci regresi, dan
membuat false negative (mis. "scan bersih" padahal aplikasi error) terlihat
sebagai kegagalan kasus.

### 3. Budget request berkelas + reservasi verifikasi

Masalah yang tercatat di `progress.md`: external discovery bisa menghabiskan
seluruh budget sebelum verifier bawaan berjalan.

- `internal/scan/http.go`: stage `crawl`, `verify`, `tool`; `reservedBudget`
  (0 di bawah 16 request, lalu `max/4` dibatasi 4..50); error dipisah
  `errReservedBudget` vs `errBudgetExhausted`.
- Traffic `crawl`/`tool` tidak boleh memakai ekor reserve; traffic `verify`
  boleh memakai seluruh budget. Crawl berhenti lebih awal, bukan menabrak
  total budget, dan mencatat satu gap `budget` (bukan spam per URL).
- `RequestsByStage` disimpan di `model.Result` (`requests_by_stage`) dan
  dicetak di laporan: `Requests by stage: crawl=2 verify=4`. `verify=0`
  berarti pemeriksaan bawaan tidak pernah berjalan — sinyal jujur, bukan hasil
  bersih.
- Verifikasi parameter, redirect, probe disclosure, dan source map memakai
  kelas `verify`; gateway tool memakai kelas `tool`.
- Uji: `TestReservedBudget`, `TestVerificationReserveIsElastic`,
  `TestCrawlStopsBeforeVerifierBudget` (total request tetap ≤ budget, gap
  tercatat, `verify` tidak nol, jumlah stage = total request).

### 4. Probe disclosure terverifikasi (file & source map)

`internal/scan/exposure.go` menggantikan probe `.git/HEAD` tunggal dengan tabel:

| Probe | Signature | Severity |
| --- | --- | --- |
| `/.git/HEAD` | regex HEAD + panjang ≤ 256 | medium |
| `/.git/config` | `[core]` + `repositoryformatversion` | medium |
| `/.env` | ≥2 baris `KEY=value`, tanpa `<`/`>` | high |
| `/.DS_Store` | magic biner `\0\0\0\1Bud1` | low |
| `<script>.js.map` | JSON `mappings` + `sources`/`file` | low + jumlah source |

Disiplin bukti sama seperti verifier lama: signature cocok **dan** kontrol
soft-404 (path acak) mengembalikan isi berbeda **dan** respons ulang identik.
Isi file tidak pernah dikutip ke evidence (file bisa berisi kredensial); untuk
source map hanya jumlah entri `sources` yang dilaporkan, plus saran menilai
apakah itu kode aplikasi atau library vendored.

### 5. Detektor kredensial di JavaScript (observasi)

`internal/scan/secrets.go`: AWS key id, Google API credential, Stripe live
credential, Slack token, blok private key. Status **observation**, bukan
verified — keberadaan pola tidak membuktikan validitas/izin.

- Evidence hanya menampilkan 4 karakter awal + jumlah karakter (`AKIA********
  (20 chars)`); nilai penuh tidak pernah masuk hasil.
- Kasus corpus memakai canary (`ForbidInResult`): `js-secret-aws-key`,
  `js-secret-private-key` gagal bila nilai bocor ke evidence/PoC/URL/issue.
- Kontrol negatif `js-secret-clean` (prefix `sk_test_`, `AKIA` pendek).

Temuan teknis penting: scrubber generik (`internal/redact`) menulis ulang teks
finding yang berpola `secret: value` / `access key id` menjadi `[REDACTED]`.
Judul dan catatan detektor kini dirancang agar tidak memicu scrubber; ada uji
khusus (`TestSecretObservationIsMaskedAndScrubSafe`) yang gagal bila judul
berubah jadi `[REDACTED]`.

### 6. Gap yang ditemukan lewat scan lab nyata — lalu diperbaiki

Validasi lawan Docker lab (bukan hanya fixture) menemukan tiga cacat nyata:

1. **Probe hanya jalan di depth 0.** DVWA `38102` mengembalikan 302 dari `/`
   ke `/login.php`, sehingga semua probe disclosure terlewat
   (`verify=0`). Sekarang probe berjalan sekali per origin pada halaman HTML
   pertama (kasus `env-after-redirect` mengunci ini).
2. **Entrypoint salah tampak seperti target bersih.** VulnerableApp discan di
   `/` → HTTP 404, hasil kosong tanpa penjelasan. Sekarang seed non-2xx
   mencatat gap `coverage` ("verify the entrypoint and path before trusting an
   empty result").
3. **Target berpath (`/VulnerableApp/`) melewati semua probe** karena path
   scope menolak `/.git/HEAD`. Sekarang probe mengarah ke direktori yang
   melayani halaman (`.git`, `.env` di bawah `/VulnerableApp/`), kontrol
   soft-404 dibuat di direktori yang sama agar tetap dalam scope, dan bila
   root origin di luar path scope, hal itu dicatat sebagai gap (bukan
   didiamkan).

Selain itu severity source map diturunkan ke `low` setelah melihat kasus nyata
(AdminLTE/Bootstrap: 76 KB dan 312 KB map library vendored, bukan kode aplikasi).

### Bukti terukur

#### Benchmark

```
Cases: 48 passed / 0 failed
Verified detectors: TP=12 FP=0 FN=0 TN=22
HTML-reflection signals: TP=5 FP=0 FN=0 TN=4
Coverage/access gates: TP=2 FP=0 FN=0 TN=3
```

Artefak: `anubis-data/artifacts/lab-benchmark-20261031T152255.415335941.json`.

Komposisi 48 kasus: Git HEAD 10, redirect 9, refleksi HTML 9, coverage/access 5,
file-exposure 12, secret JS 3.

#### Scan lab (builtin-only, bounded)

| Aplikasi | Scan ID | Requests (crawl/verify) | Hasil |
| --- | --- | --- | --- |
| DVWA `38102` | `44c45b94728e6d8536b287aa` | 2/4 | gap `access` form login, 0 finding |
| Juice Shop `38101` | `f501002f2d47d966cba3b67b` | 10/13 | 11 surface (6 eligible), observasi sink JS |
| bWAPP `38106` | `7dc1fb9e7ca51902dc4b11f4` | 3/4 | 302 `/`→`/portal.php`→`login.php`, gap `access` |
| VulnNodeApp `38107` | `b6ba4f2af6ad9118765601e9` | 5/11 | **2 verified** source map (low) |
| VulnerableApp `38103/VulnerableApp/` | `8acdc2718a6e01a13c1779b1` | 5/5 | probe dalam scope, gap root-path dicatat |

Verifikasi manual TP source map VulnNodeApp:

```
/adminlte.min.js.map                 200 76213B  (JSON: mappings,sources,sourcesContent)
/bootstrap.bundle.min.js.map         200 311949B
/anubis-missing-control-test         404 883B
/.env                                404 883B   (identik kontrol → tidak dilaporkan)
/.git/config                         404 883B
```

#### Batasan yang dinyatakan, bukan disembunyikan

- Refleksi HTML tetap **kandidat**, bukan XSS terverifikasi; belum ada eksekusi
  browser.
- Kredensial JS tetap observasi; validitas dan izin tidak diuji.
- Source map `low` karena bisa berupa library vendored; nilai nyata harus
  ditinjau manusia.
- Sesi terautentikasi (DVWA `admin`) tidak diuji pada sesi itu karena header
  sesi adalah milik operator dan tidak boleh disimpan di repo.
- Semua metrik corpus sintetis; FN dunia nyata belum terukur.

### Berkas yang berubah (sesi 2026-10-31)

Baru: `internal/scan/access.go`, `access_test.go`, `budget_test.go`,
`exposure.go`, `secrets.go`, `secrets_test.go`, `docs/hermes.md`.

Diubah: `internal/scan/scan.go` (gate, stage, seed gap, probe per origin),
`http.go` (kelas budget), `gateway.go` (`tool` + `StageStats`),
`discovery.go` (`LoginForm`), `internal/model/model.go` (`RequestsByStage`),
`internal/report/report.go` (baris stage), `internal/lab/corpus.go` (harness +
17 kasus baru), `internal/lab/lab_test.go`, `internal/cli/scan.go` (matriks
coverage + alasan gagal), `README.md`, `docs/{progress,labs,architecture,checkpoints,handoff}.md`.

### Reproduksi cepat

```sh
export GOPATH=/tmp/anubis-go GOMODCACHE=/home/aberama/go/pkg/mod GOCACHE=/tmp/anubis-go-cache
make build && make test && make check
./bin/anubis --home ./anubis-data lab benchmark
./bin/anubis --home ./anubis-data scan --builtin-only --allow-private \
  --threads 4 --rate 20 --max-pages 25 --depth 2 --max-requests 150 \
  http://127.0.0.1:38103/VulnerableApp/
```

### Langkah berikutnya (sesi 2026-10-31, belum dikerjakan saat itu)

1. Verifikasi XSS di browser (context + eksekusi) sebelum label verified.
2. POST/PUT/DELETE terbatas dengan konfirmasi operator; sekarang GET-only.
3. Laporan per-stage untuk tool gateway (Nuclei/Dalfox) di CLI, bukan hanya JSON.
4. Semgrep live install + korelasi taint JS lintas berkas.
5. OAST/SSRF dan verifier SQLi berbasis kontrol.
6. Resume scan sejati (queue/checkpoint), bukan hanya partial persistence.
7. Perluas corpus: `.env` dengan kutip/komentar, source map `file`-only, probe
   `/.git/objects`? (hindari noise) dan WebGoat/VulnerableApp SPA discovery.

Catatan: butir 5 (verifier SQLi berbasis kontrol) dan butir 7 (perluasan corpus)
dikerjakan pada sesi 2026-11-01 di atas.

## Sesi lanjutan: JSON request probes (lanjutan roadmap)

Request-file POST `application/json` sekarang mencoba field top-level scalar satu
per satu. Field sibling dipertahankan, marker dimasukkan sebagai JSON string,
object/array/null tidak diprobe, respons JSON ditelusuri untuk string marker, dan
kandidat tetap `potential`. PoC mempertahankan Content-Type/body JSON. Workflow
boleh menginterpolasi variable ke string values dalam JSON object/array melalui
encoding JSON; key JSON dan bentuk route tetap literal. SQLi verifier tidak
menerima JSON karena replay SQLi yang ada masih urlencoded.

Validasi: `make build check` lulus; uji engine memeriksa body/content-type,
reflection JSON, PoC dan penolakan object field; benchmark 63/63. Training ulang
VulnerableApp scan `771172ce3943e73298b46920`: 69 request, 60 endpoint, 4
observation, partial. Belum ada target API lesson JSON yang dijalankan dengan
request-file; crawl tetap memiliki 4 coverage gap dan 2 discovery issues. Jadi
fitur ini belum mengubah coverage nyata aplikasi.

Bukti lokal diabaikan Git: `anubis-data/training/20261101T012235-curriculum/summary.json`.
Berikutnya: ekstrak satu lesson JSON dari UI/API lab dan jalankan dengan request
spec eksplisit; setelah itu implementasikan file-inclusion oracle yang hanya
menilai canary/marker operator pada fixture lab, dengan kontrol baseline dan
negative. Jangan ubah output kosong menjadi klaim aman.

## Sesi 2026-11-01: canary file-read dan desain wordlist

Canary file-read eksplisit kini diuji di VulnNodeApp yang sudah hidup. Request file
memasok parameter `filename`, payload OS metadata `../../../../etc/os-release`,
dan marker `PRETTY_NAME=`. Engine meminta baseline, lalu dua request identik; marker
harus tidak ada di baseline dan muncul konsisten. Temuan tetap `potential`; bukti
tidak menyimpan isi file/marker. Harness curriculum sekarang mewajibkan temuan ini
untuk kasus VulnNodeApp, sehingga regresi canary membuat sesi training gagal.

Validasi final: `make build check` lulus (termasuk `go vet` dan race suite).
Training VulnNodeApp `73ce3c0a460a1ce1806e262b`: 256 request, 25 endpoint, 9 input
surfaces, status partial, 58 observations, 3 potential, 2 verified; assertion
canary lulus. Ringkasan ignored: `anubis-data/training/20261101T013126-curriculum/summary.json`.

Saran SecLists ditambahkan ke arsitektur dan TODO: gunakan subset terkurasi,
manifest dengan upstream commit/path/SHA-256/lisensi/ukuran, install eksplisit tanpa
sudo ke data home, verifikasi sebelum dipakai, urutan deterministik, dan snapshot
hash beserta hitungan dicoba/dibatasi per scan. Setiap kelas payload tunduk pada
scope, rate, concurrency, deadline, dan budget global; daftar brute force kredensial,
web shell, evasion, destructive, dan DoS dikecualikan dari profil otomatis. Ini masih
desain; implementasi wordlist manager belum ada. Rujukan: [SecLists upstream](https://github.com/danielmiessler/SecLists),
[lisensi upstream](https://github.com/danielmiessler/SecLists/blob/master/LICENSE).

### Lanjutan: manager SecLists terimplementasi

CLI memiliki `wordlists list/install/update/verify`. Manifest awal memuat satu
list LFI terkurasi dengan commit `00f80ec9cc39bed63ee40cf6805a6b1b77e87644`,
path upstream, SHA-256, ukuran 22,238 byte/570 baris, kategori, tujuan, MIT dan
atribusi. Install menyimpan file mode `0600` di `<ANUBIS_HOME>/wordlists`, memakai
file sementara lalu rename atomik setelah size dan hash cocok; MIT notice disimpan
bersama data wordlist. `update` mengunduh ulang manifest yang sama dan tidak
mengikuti branch bergerak.

Verifikasi: `make build check` lulus dengan race suite; unit test memakai HTTP
fixture untuk pinned path/install/hash dan mendeteksi tamper. Uji CLI terhadap
upstream lulus: install, list menampilkan verified, lalu verify; file 22,238 byte
mode `0600`. Data tinggal di `anubis-data/wordlists/` yang di-ignore Git.

Batas pada checkpoint ini: manager belum terhubung ke scan. `wordlists update` tidak
mengubah commit; maintainer harus review konten, provenance dan hash sebelum
memperbarui manifest.

### Lanjutan: integrasi list ke verifier VulnNodeApp

`path_traversal` pada request-file kini menerima `wordlist`, `candidate_contains`,
`max_candidates` wajib (1..25), dan marker operator. Satu payload manual lama tetap
didukung. Manager memverifikasi file/notice pinned, mengurutkan sesuai upstream,
mendedup, melewatkan kandidat encoded/obfuscated, menerapkan filter substring dan
limit. Candidate positif yang marker-nya absent dari baseline diminta ulang sekali;
marker konsisten membuat finding `potential` dan menghentikan list. Tidak membaca
atau menyimpan isi file. Coverage `wordlist_runs` menyimpan SHA-256, input, duplikat,
filtered, selected, limited, tried, untried, matches dan stop reason; report CLI
menampilkan hitungan tanpa payload/marker.

Uji manager tambahan: HTTP 503, hash mismatch dan context cancellation tidak
mengganti list terpasang yang valid; kandidat dipilih deterministik, dide-duplicate,
difilter, dan dibatasi. Request validation menolak selector tanpa filter, limit >25,
serta campuran payload manual dan wordlist. Summary report diuji agar hanya hitungan
terlihat.

Curriculum penuh pada saat manager integration pertama: `20261101T014919-curriculum`.
Detail hasil terbaru setelah test/fairness fix ada di bawah.

### Lanjutan: list-driven canary verification

Request-file dapat memilih `wordlist`, `candidate_contains` dan `max_candidates`
untuk `path_traversal`. Engine mensyaratkan parameter serta marker eksplisit; jumlah
kandidat dibatasi 1..25. Daftar harus terinstal dan lolos hash/permission check di
data home scan. Parser mempertahankan urutan upstream, dedup exact, dan menyaring
candidate encoded/obfuscated. Verifier mengirim kandidat satu kali; jika marker
muncul dan tidak ada pada baseline, ia mengirim request identik sekali lagi. Jika
marker terulang pada status yang sama, ia mengeluarkan `potential`, menyimpan PoC
curl, menghentikan daftar, dan tidak menyimpan marker atau isi file. Parameter itu
dikecualikan dari generic reflection/SQLi probing untuk menghindari duplikasi.

`model.WordlistRun` merekam hash, input, deduplicated, filtered, selected, limited,
tried, untried, matches, budget stop dan alasan berhenti. Report summary menampilkan
semua hitungan. Uji unit mencakup order/repeat/stop setelah match, patched negative,
request-budget exhaustion, scan cancellation accounting, selector bounds, ringkasan
tanpa canary marker, kandidat dedup/filter/limit, serta failed refresh/cancellation/
hash mismatch tidak menghapus list valid.

Wordlist jobs yang berasal dari beberapa request specs kini round-robin, satu
kandidat per job per putaran; uji regresi memastikan pola A1,B1,A2,B2.

Full curriculum tujuh app setelah fairness update: artifact ignored
`anubis-data/training/20261101T020856-curriculum/`; semua seed tercapai dan semua
scan partial. VulnNodeApp `083846c50a9606a9d0c8bac6`: 258 requests; 569 input entries,
553 filtered, 12 selected, 4 capped, 4 tried, 8 untried, 1 marker reproduction.
Terdapat 2 verified SQLi, 2 potential (salah satunya canary path traversal), dan 58
observations. Training harness memastikan marker tidak muncul di stdout, result,
report atau SQLite. Benchmark 63/63.

Validasi final setelah fixture cancellation: `make build check` lengkap dan race suite
lulus; benchmark 63/63. Belum ada scan target eksternal.

### Lanjutan: Nuclei template store dan kontrol kuota — 2026-11-01

Semua sembilan binary terdaftar kini terdeteksi pada `anubis-data` tanpa sudo:
Subfinder, dnsx, httpx, Katana, Nuclei, Dalfox, Semgrep, sqlmap dan Interactsh
client. Nuclei v3.11.1 memperbarui corpus template resmi; validasi lama menolak
satu template 10,079,081 byte karena cap 4 MiB. Cap satu-file dinaikkan ke 16 MiB;
batas total snapshot 512 MiB dan jumlah file 50,000 tetap. Error sekarang menyebut
nama relatif file dan ukuran. Snapshot content-addressed berisi 14,126 file,
73 MB, SHA-256 `ed8b29370c7a9e26ab7828461bbc15bfa89fb3e6e75fab440ef6c80b9d5160c7`.

Scan DVWA `81e6445ca73baeb91f9e1c28` menjalankan Nuclei pada target login yang
secara sengaja sempit: 21 requests total (1 crawl, 20 tool), 2 observasi header,
tidak ada kandidat. Lima belas POST yang diminta template ditolak gateway dan
tidak mencapai app. Nuclei berhenti setelah kuota fase tool habis; hasil partial,
bukan negatif. Temuan latihan: `--skip-nuclei` sekarang menghapus fase Nuclei dari
alokasi kuota sehingga allowance bisa dipakai verifier eksplisit berikutnya.
Snapshot dan installation tests lulus; belum ada template Nuclei positif/patched
pair untuk menyatakan detector terkalibrasi.

Validasi source: oversize-template diagnostic test, `make build check` dengan
race suite, dan benchmark 63/63 (corpus sintetis saja). Lihat [checkpoint](checkpoints.md),
[matriks lab](lab-coverage-matrix.md) dan [progress](progress.md). Berikutnya:
scan kedua pada Juice Shop `01254e7503f6c955f0ab89e1` memakai seluruh kuota Nuclei
100 request lalu menyisakan 9 built-in request. Dua puluh tujuh POST, dua HEAD dan
satu CONNECT di luar scope ditolak sebelum upstream; tanpa kandidat Nuclei. Hasil
partial. Downstream tool plan kini disusun ulang dari target/candidate yang benar-
benar dapat dijalankan, sehingga tool tanpa target dan tool yang di-skip tidak
mengunci kuota fase berikutnya.

Lalu selector ID terbatas ditambahkan sebagai `--nuclei-template-id` (maksimum 10,
tanpa path/wildcard), diteruskan ke flag `-id` Nuclei. Scan Juice Shop dengan
`owasp-juice-shop-detect` memakai satu request dan memberi satu temuan teknologi
info/potential (`38e31cf45b02fccd018765be`). Kontrol negatif DVWA `/login.php`
dengan ID yang sama memakai satu request dan tidak menghasilkan temuan
(`c37d1f76100a67d3ff14a48c`). Ini menguji template routing/matching untuk satu
fingerprint, bukan kerentanan. Uji argumen adapter dan validasi selector lulus.

Berikutnya: pilih template kerentanan HTTP yang aman dan punya positive/patched
fixture pair di salah satu lab; ukur apakah allowlist tag/method perlu dipersempit
agar metode terlarang tidak menghabiskan kuota awal.
# Sesi 2026-11-01: arsitektur SecLists dan desain resume stage

Klarifikasi [arsitektur SecLists](architecture.md): operator memilih check/list;
Anubis mengecek eligibility, scope dan budget; memverifikasi hash corpus pinned;
menjadwalkan kandidat secara deterministik dan terbatas; lalu mengirim lead ke
verifier yang sesuai. Provenance corpus dipisahkan dari evidence verifier. Contoh
LFI memakai subset `Fuzzing/LFI`; match wordlist sendiri bukan finding.

Menyelesaikan TODO desain fingerprint stage-artifact di
[tool-stage-resume.md](tool-stage-resume.md). Ini kontrak desain saja, bukan fitur
runtime. Resume tool stage harus fail-closed saat scope, policy, input, tool, adapter,
template/list atau hasil berubah. Schema awal mengecualikan authenticated/session,
POST dan workflow karena belum ada pembuktian konteks rahasia yang aman. Resume GET
frontier yang ada tetap tidak berubah. `git diff --check` lulus; belum dibuat commit.

## Follow-up — explicit Semgrep bundle coverage (2026-11-01)

Semgrep 1.183.0 help reports a default 1,000,000-byte per-file target limit. The
adapter now applies this cap explicitly, omits oversized JavaScript before invoking
the tool, and returns a coverage issue containing only sanitized asset URLs.
Semgrep parse/analysis errors are summarized by type and mapped input URL; raw
messages and source snippets are not copied into the issue. Focused tests cover
argument selection, exact size boundary, path mapping and query-secret redaction.

A local Juice Shop run (`f963e0694c044b67a71ae5a6`) fetched 10 endpoints in 28
requests and reported `/main.js` (1,242,633 bytes) as not analyzed. Scan remained
partial with zero Semgrep findings. This closes silent omission, not the large-bundle
analysis gap. `make check` (vet + race suite), build and 67/67 labelled benchmark
passed; benchmark metrics remain limited to that corpus. Seven-app curriculum
`20261101T193134-curriculum` reached all 7 seeds in 688 requests; all scans partial.
The curriculum is builtin-only, while the separate Juice Shop run exercised Semgrep.
No external target was scanned.

## Follow-up — Semgrep PartialParsing diagnostics and grammar limit (2026-11-01)

Direct local Semgrep 1.183.0 tests showed its JSON `type` can be a tagged array,
not a string. The adapter now decodes the tagged `PartialParsing` form and reports
its error class, original asset URL and skipped token-range count; it drops the raw
message, which can include source text. Unit coverage uses that actual JSON shape and
checks token/query canaries do not leak. `make check`/build are pending for this
follow-up.

A local JavaScript control containing `class A { static { ... } }` returns
`PartialParsing` under the managed Semgrep build, including `--experimental`. Running
Prettier on Juice Shop `main.js` produces parseable structure but the same scan still
has partial parse ranges. No source rewriting has been introduced because that could
alter static-analysis semantics and line provenance. Large-bundle SAST remains an
explicit gap; no external targets were touched. `make check`, `make build`, and
`git diff --check` passed after the decoder change. Code checkpoint `2061e49` is
committed locally; docs follow-up is pending commit.

The diagnostic now includes up to three original source line/column ranges as well
as the total skipped-token count. A host-local Espree 9.4.1 parser accepted the
static-block control; this is not a taint verifier, so Anubis does not depend on it.
Adapter tests and full race checks passed after adding the position mapping.
## Follow-up — repeat integrated seven-lab tool training (2026-11-01)

Re-ran `python3 scripts/train-tools-seven.py` with one thread, 1 rps, 90 requests
per app, no tool/template updates, and only the seven loopback lab origins. All
seven app scans completed under cap and remained `partial`; authenticated cookie
leak checks passed. Nuclei fallback template SHA-256 appears on every Nuclei run.
Known VulnNodeApp `id` SQLi repeated. DVWA's one DOM SAST input hit a fatal parser
error (zero warnings); the tool-run records `failed`, while the DOM SAST stage
correctly reports `partial`, preserving the coverage gap. No external target or
OAST provider was contacted.

Summary: `anubis-data/training/20261101T232913-tools-seven/summary.json`; app-level
request counts, scan IDs and stages are in [lab-coverage-matrix.md](lab-coverage-matrix.md).
`make check` passed before this replay. No code changed in this follow-up.

## Follow-up — clean user-local toolchain install (2026-11-01)

Installed all registered dependencies into a new mode-0700 `/tmp` Anubis home as
UID 1000 using `tools install all`; no sudo command was invoked. `tools status` and
`doctor --json` both detected 10/10 tools. All 10,817 entries were owned by UID
1000. The install occupied 790,720,694 bytes and needed network registries. The
temporary binaries were removed after a mode-0600 summary was recorded at
`anubis-data/training/fresh-install-20261101.json`. This proves fresh Linux
installation only, not offline or cross-OS portability. No scan target was
contacted.

## Follow-up — first normal scan from a clean Anubis home (2026-11-01)

Created a fresh mode-0700 home and ran a normal (updates enabled) scan against only
Juice Shop loopback with 1 thread, 1 rps and a 30-request cap. Anubis installed the
five dependencies selected by that scan plan and updated the managed Nuclei corpus
to 14,126 files, digest
`ed8b29370c7a9e26ab7828461bbc15bfa89fb3e6e75fab440ef6c80b9d5160c7`. Scan
`5ccd897e838de212ee34a08e` used 20 requests and was partial; gateway tool limits and
scope/POST denials were recorded. The home was mode 0700, all entries owned by UID
1000, and removed after a mode-0600 summary was saved at
`anubis-data/training/first-run-auto-update-20261101.json`. Tool/template registries
were contacted for updates; no non-loopback scan target was contacted. This is
current-host online-install evidence, not a clean vulnerability result or portability
claim.

## Follow-up — bound API JSON echo verdicts (2026-11-01)

An explicitly supplied request-body scalar echoed in a JSON/non-HTML response now
creates an informational `observation`, not a vulnerability `potential`. Matching
input reflected as HTML still remains `potential`. Added `Content-Type` normalization
including media-type parameters and structured `+json`; added a regression proving
JSON input echoed into HTML remains a lead. The synthetic benchmark has an explicit
JSON echo/no-echo API pair: 15 requests each, one observation on positive, no finding
on patched, zero potential on both. `apiKey` canary leak check passed. API echo
matrix is 1/0/0/1; it measures echo-signal classification only. Summary:
`anubis-data/training/api-json-echo-20261101.json`.

After the change, `make check` (vet + race), build and the synthetic benchmark
69/69 passed. Seven-app builtin curriculum reached all seeds; all statuses stayed
partial; cookie leak checks passed. Summary:
`anubis-data/training/20261101T235158-curriculum/summary.json`. No external target
was touched. A matched JSON API pair remains absent from the seven Docker apps.

## Sesi 2026-11-02 (lanjutan) — OAST end-to-end, fixture classic-script, lesson API JSON

Rangkuman: Anubis sekarang punya jalur OAST lengkap tetapi tetap terpisah antara
kolektor, injeksi, dan verdict; fixture classic-script `with` membuktikan aturan sink
tetap bekerja setelah fallback; lesson API JSON positif/patched dijalankan pada lab;
dan parser bundle minified diukur ulang. Semua angka di bawah berasal dari eksekusi
nyata pada sesi ini; tidak ada target eksternal atau provider publik yang dihubungi.

### 1. OAST: collect ≠ inject ≠ verdict (§4 TODO)

Paket baru `internal/oast`:

- `NewToken` membuat nonce 128-bit (32 hex) yang terikat ke `scan_id`,
  `request_id` (context id engine, mis. `request:1`), method, URL yang diuji dan
  parameter. Token punya `Issued`/`Expires` (TTL default 600 detik, batas 3600).
- `Registry` menyimpan token (maksimum 256) dan `Lookup` membedakan *live*,
  *expired*, dan *unknown*.
- `Collector` hanya mau bind ke alamat loopback (`127.0.0.1`/`::1`/`localhost`);
  bind publik ditolak dengan pesan agar operator memakai provider eksternal.
  Ia menyimpan **hanya** method, path prefix, nama query key, peer host, dan waktu.
  Nilai query, header, body, dan user-agent tidak pernah disimpan. Batas: 4096 hit
  total dan 64 hit per token; ringkasan ditulis atomik dengan mode 0600 setiap hit
  dan saat shutdown.
- `Correlate` mengagregasi duplikat menjadi satu match (dengan `hit_count`,
  `first`, `last`, daftar method) serta menghitung `expired_tokens`, `unknown_hits`,
  `expired_hits`, `duplicate_hits`, dan `outside_window_hits` secara terpisah.
  Token yang sudah lewat masa berlaku tidak pernah menjadi temuan.
- `SaveRegistry`/`LoadRegistry`/`LoadHits` memakai schema version 1 sehingga
  verdict bisa dijalankan sebagai proses terpisah.

Integrasi engine (`internal/scan/oast.go`):

- Block request-file baru `oast_probe: {"parameter": "...", "ttl_seconds": N}`.
  Hanya untuk method GET/POST dengan tepat satu nilai skalar placeholder; menerima
  nama query/form atau JSON Pointer (`/a/b`) kalau body JSON. Nama sensitif
  (`password`, `token`, dst.) dan penggabungan dengan cek wordlist lain ditolak.
- Nilai placeholder diganti `CallbackURL(base, token)` lewat `setRequestValue`,
  sehingga tidak ada field lain yang berubah dan request tetap request yang diuji.
  Setelah request terkirim, engine mencatat endpoint dengan source `oast-probe` dan
  **tidak** melakukan probe reflection/SQLi pada nilai nonce tersebut.
- Tanpa `--oast-callback`, probe dicatat sebagai issue stage `oast` (bukan klaim).
- `CorrelateOAST` membuat temuan `potential`/`medium` "Target-originated OAST
  callback" dengan evidence yang menyebut jumlah hit, rentang waktu, method,
  `request_id`, dan parameter, ditambah kalimat bahwa penerimaan callback tidak
  membuktikan akses data, dukungan protokol, atau exploitability. URL temuan adalah
  request yang diuji (bukan URL callback), dan PoC memakai URL itu.

CLI (`internal/cli/oast.go`, `internal/cli/scan.go`):

- `anubis oast serve --listen 127.0.0.1:0 --duration 2m --out hits.json` — kolektor
  murni, mencetak base URL, menulis ringkasan privat, tidak memberi verdict.
- `anubis oast correlate --registry FILE --hits FILE [--out FILE]` — verdict
  terpisah yang menghasilkan findings JSON mode 0600 dan mencetak batasan korelasi.
- Flag scan baru: `--oast-callback`, `--oast-hits`, `--oast-wait` (0..120s).
  `--oast-hits` mewajibkan `--oast-callback`; OAST tidak boleh digabung
  `--resume-from`. Registry selalu ditulis ke
  `artifacts/<scan>/oast-registry.json` (0600) dan ringkasan masuk `result.json`
  pada field `oast` (`tokens`, `collected_hits`, `matched_tokens`, status, catatan).

Validasi:
- `go test ./internal/oast ./internal/scan ./internal/cli -race` lulus, termasuk
  tes provider tidak tersedia, timeout, cancellation, duplikat, kap per-token,
  penolakan bind non-loopback, penolakan callback dengan kredensial/query/fragment,
  expiry, dan token tak dikenal.
- Harness `python3 scripts/train-oast-ssrf.py` (fixture SSRF-like loopback +
  kolektor Anubis) lulus: scan positif `c29f63023d5555c01769feec` → 11 request,
  `matched_tokens=1`, satu temuan `potential` pada `request:1`/parameter `url`;
  scan kontrol non-fetching `eba01c5606b413e0ef94e748` → 0 temuan, `unknown_hits=1`
  (sisa hit sesi sebelumnya di file yang sama, bukan match). `oast correlate`
  standalone menghasilkan hasil identik (`matched_tokens=1`), registry mode 0600,
  dan ringkasan tidak memuat `Cookie`/`Authorization`/nilai placeholder.

Batasan OAST yang belum terbukti: routing callback publik, provider eksternal,
dan dampak SSRF. Container lab berada di network `internal` tanpa gateway sehingga
tidak dapat menjangkau kolektor di host; itu sebabnya bukti target-triggered memakai
fixture loopback, bukan aplikasi Docker.

### 2. DOM SAST: fixture classic-script `with` dan cancellation (§5A)

Adapter: empat test baru membuktikan (a) setelah fallback `sourceType: script`,
aturan `no-unsanitized/property` tetap menghasilkan satu `potential` dengan
line/column mode script, sementara message mentah dan source tidak masuk evidence
atau artefak; (b) file dengan `with` **dan** `import/export` tetap `partial` tanpa
temuan; (c) fallback kosong, non-zero exit, dan JSON rusak tetap `partial`;
(d) cancellation saat fallback berjalan berhenti < 20 detik dan menjadi coverage
gap, bukan hasil bersih.

Harness nyata `scripts/train-dom-sast.py` kini memuat empat aset: `positive.js`,
`patched.js`, `legacy-sink.js` (innerHTML di dalam `with`), `legacy-safe.js`
(textContent di dalam `with`). Hasil dengan ESLint 10.14.0 + no-unsanitized 4.1.5
terpasang: scan `9a067f3b320530f7fd47e73a`, stage `completed`, `input_count=4`,
1 potential pada `positive.js` (line 1 col 44) dan 1 pada `legacy-sink.js`
(line 3 col 5), 0 pada kedua kontrol, dan pemeriksaan "source tidak tersimpan di
artefak" lulus.

### 3. Evaluasi parser bundle minified modern (§5A-2)

Diukur langsung di host ini:

- Semgrep 1.183.0 pada `main.js` Juice Shop (1.242.633 byte, bundle rolldown)
  mengembalikan `Syntax error` code 3 tanpa span dan **nol** result; menaikkan
  `--timeout` ke 180 detik tidak mengubah hasil. Ini kegagalan parse, bukan timeout.
- ESLint DOM SAST mem-parse bundle yang sama dan menyelesaikan stage: scan
  `1c4b98c9f4ee486493695a53` (`--seed .../main.js`, 12 request) → semgrep `partial`,
  dom-sast `completed`, 7 sink `potential` pada satu aset 1,24 MB.
- Fixture minified sintetis (top-level `await`, private class field, `static {}`,
  satu baris) di-parse bersih oleh ESLint dengan satu warning benar, sedangkan
  Semgrep memberi `PartialParsing` berposisi (dua span) dan tetap mengembalikan
  satu hasil taint. File minified 1,17 MB satu baris menghasilkan error *timeout
  rule* pada Semgrep, bukan syntax error.
- Bisection baris pada bundle Juice Shop tidak konklusif (prefiks terpotong dapat
  tetap valid secara sintaksis), jadi penyebab konstruk spesifik tidak diklaim.

Keputusan: coverage Semgrep untuk bundle besar tetap `partial` dan tidak pernah
dipromosikan; ESLint DOM SAST adalah sinyal independen yang sudah tersedia dan
kini terdokumentasi sebagai penutup gap deteksi sink (bukan taint).

### 4. Lesson API JSON reversible (§3)

`scripts/train-vulnerableapp-parameter-pair.py` diperluas menjadi lesson API
eksplisit dengan pasangan nyata:

- Positif: `/VulnerableApp/ErrorBasedSQLInjectionVulnerability/LEVEL_2?id=1`
  (balasan JSON dalam `text/plain`; injeksi `'` memunculkan
  `StatementCallback; bad SQL grammar`, jadi ini positif error-based).
- Patched: `/VulnerableApp/UnionBasedSQLInjectionVulnerability/LEVEL_3?id=1`
  (`application/json`, PreparedStatement).
- Keduanya lewat `parameter_discovery` (list `web-parameter-names` terpin,
  `candidate_exact=id`, `max_candidates=1`), 1 thread, 2 rps, batas 120 request.

Hasil scan `c321c5a082b19cb40724516e`: 17 request (crawl 7, verify 10), satu
`verified` "Error-based SQL injection" dengan parameter `id`, **nol** temuan SQLi
pada kontrol, content-type `application/json` tercatat, dan echo JSON tidak pernah
dipromosikan menjadi temuan. Catatan penting yang ditemukan saat sesi ini: Anubis
mengirim `Accept: text/html,...` sehingga endpoint rentan membalas **halaman error
HTML** untuk marker probe; refleksi itu tetap `potential` (bukan echo JSON) dan
tidak diklaim sebagai XSS.

Koreksi pengukuran: bWAPP `sqli_1.php` pada `security_level=high` **bukan** kontrol
negatif SQLi yang valid — baik low maupun high memberi halaman kosong untuk nilai
berkutip (escape menghilangkan hasil), jadi tidak dipakai sebagai patched control.

### 5. Dokumentasi

`README.md` bagian OAST ditulis ulang: tiga peran (collect/inject/correlate), kontrak
`oast_probe`, aturan token/expiry, apa yang dikirim ke kolektor, dan penegasan bahwa
hit OAST tidak pernah menjadi `verified`.

### 6. Verifikasi

- `make check` (vet + seluruh race suite, termasuk paket `internal/oast` baru) lulus.
- `make build` lulus; benchmark sintetis tetap **69/69**
  (`Verified 15/0/0/38`, reflection `5/0/0/4`, API echo `1/0/0/1`, coverage `2/0/0/3`).
- Curriculum tujuh lab dijalankan ulang setelah perubahan (lihat
  `docs/lab-coverage-matrix.md` dan `docs/progress.md`).

### 7. Gate kesiapan operasi

Ditambahkan `scripts/verify-readiness.sh` + target `make verify`: satu perintah
loopback-only yang menjalankan build, `go vet` + race suite penuh, benchmark
(harus `0 failed`), cek inventory Semgrep/DOM SAST di data home, uji isolasi
checkpoint/resume, lalu replay dua pasangan fixture managed-tool (DOM SAST
classic-script dan OAST collect/correlate) dengan assertion pada hasilnya. Harness
latihan kini menerima override `ANUBIS_TRAIN_HOME`/`ANUBIS_TRAIN_DIR`.
Scan yang diberi `--oast-callback`/`--oast-hits` tanpa entri `oast_probe` sekarang
melaporkan `oast.status=not_injected` plus issue coverage, bukan diam.
Eksekusi di host ini: `Cases: 69 passed / 0 failed`, checkpoint/resume hard-kill
lulus, DOM SAST `inputs=4 legacy_potential=1 legacy_safe=0`, OAST
`matched=1 control_matched=0 registry=0o600`, dan penutup `all readiness gates
passed`.

### 8. Yang belum terbukti / jangan diklaim

- OAST ke provider publik dan callback lintas jaringan belum diuji; hanya kolektor
  loopback dan kontrak korelasinya yang tervalidasi.
- Temuan OAST adalah lead: tidak membuktikan SSRF, akses data, atau eksekusi.
- Semgrep tetap gagal pada bundle rolldown Juice Shop; tidak ada promosi verdict
  dari DOM SAST.
- Browser XSS tetap manual; §5 TODO masih opsional dan belum dikerjakan.
- Semua scan lab tetap `partial`; tidak ada klaim kesiapan produksi dari angka lab.

## Sesi 2026-11-02 (lanjutan 2) — kesiapan distribusi dan operasi target nyata

Pertanyaan yang dijawab sesi ini: *apakah Anubis sudah siap didistribusikan atau
dioperasikan ke target nyata?* Jawaban terukur: **siap bersyarat** untuk pengujian
greybox yang diawasi pada target berizin; **belum** untuk operasi tanpa pengawasan,
klaim XSS terverifikasi, atau distribusi sebagai layanan. Matriks go/no-go dan
seluruh gap ada di [readiness](readiness.md); prosedur operasi ada di
[operations](operations.md).

### 1. Celah operasional yang ditemukan dan ditutup

1. **TLS hanya system roots.** Target dengan PKI internal (umum di enterprise)
   sebelumnya mustahil dipindai: semua request gagal dan hasilnya hanya coverage
   gap. Sekarang ada dua keputusan eksplisit:
   - `--tls-ca FILE` memuat root CA privat (PEM, maks 1 MiB) dan menggantikan root
     store untuk scan itu;
   - `--tls-insecure` mematikan verifikasi, mencetak peringatan ke stderr, dan
     menandai hasil sebagai bukti terdegradasi.
   Keduanya berlaku juga untuk egress tool karena gateway meneruskan request lewat
   fetcher yang sama. Provenance masuk `result.json`
   (`tls_custom_ca`/`tls_verification_disabled`) plus issue stage `tls`, sehingga
   scan menjadi `partial` secara otomatis. Tanpa flag, peer tak tepercaya gagal
   tertutup: nol endpoint + issue `fetch` — bukan "bersih".

2. **Tidak ada kontrak exit code untuk pipeline.** Ditambahkan
   `--fail-on none|verified|any`. Hasil selalu dipersist dan dicetak lebih dulu,
   lalu exit code diterapkan; `observation` tidak pernah memicu gate. Diuji
   end-to-end: scan VulnerableApp `LEVEL_2` dengan `--fail-on verified` keluar
   dengan kode 1, satu finding `verified`, artefak tetap tersimpan dan tercatat di
   `scans list`.

3. **Tidak ada mekanisme distribusi.** Ditambahkan `VERSION`, stamping
   version/commit/build date lewat ldflags, `anubis version --json`,
   `make release` yang menghasilkan `dist/anubis_<versi>_linux_amd64.tar.gz`
   (binary + README + LICENSE + VERSION) dan `SHA256SUMS`, serta `LICENSE` MIT agar
   artefak legal untuk didistribusikan. Tarball diuji dengan ekstraksi bersih:
   `version`, `init`, `doctor`, dan scan builtin terhadap Juice Shop loopback
   berjalan tanpa data home lama.

4. **Ketiadaan uji kondisi jaringan nyata.** Ditambahkan
   `internal/scan/realism_test.go` (10 test): TLS self-signed gagal-tertutup/CA
   kustom/insecure, rantai 302 dalam scope, redirect luar scope tidak diambil,
   429 + `Retry-After` diulang dan dihitung, body >2 MiB terpotong + issue,
   respons gzip tetap menggerakkan discovery, WAF 403 hanya coverage, handler
   menggantung dibatasi deadline, dan transport gateway memakai kepercayaan TLS
   yang sama. Satu temuan desain terkonfirmasi dan didokumentasikan: include
   ber-scope path (`https://host/app`) memang memblokir redirect ke path saudara —
   operator harus memakai scope origin bila ingin crawl.

5. **Tidak ada runbook.** `docs/operations.md` menulis alur lengkap: otorisasi dan
   scope, data home, session, TLS, budget, pemilihan cek, OAST, cara membaca hasil
   (`verified`/`potential`/`observation`/`partial`), exit code, penanganan bukti,
   dan stop conditions.

### 2. Bukti eksekusi

- `make check` (vet + race suite penuh) hijau; benchmark tetap 69/69
  (`Verified 15/0/0/38`, reflection `5/0/0/4`, API echo `1/0/0/1`, coverage
  `2/0/0/3`).
- `make verify` lulus seluruh gate, sekarang termasuk artefak rilis:
  `release: anubis_0.2.0-dev_linux_amd64.tar.gz`, `sha256sum -c` OK, binary
  ter-ekstrak melaporkan `version`/`version --json` dengan commit.
- Uji TLS end-to-end terhadap server HTTPS self-signed loopback (OpenSSL,
  SAN IP 127.0.0.1):
  - tanpa flag → `partial`, 0 endpoint, issue `fetch`+`coverage`;
  - `--tls-ca cert.pem` → 1 endpoint, `tls_custom_ca: true`, issue `tls`;
  - `--tls-insecure` → 1 endpoint, `tls_verification_disabled: true`, warning
    stderr + issue `tls`.
- `--fail-on verified` end-to-end → exit 1 dengan 1 verified, artefak tersimpan.
- Distribusi: tarball 5,3 MB, `SHA256SUMS` valid, binary berjalan dari direktori
  hasil ekstraksi dengan home baru.

### 3. Yang masih membatasi status "conditional"

Tidak berubah dari penilaian sebelumnya dan sekarang tercatat eksplisit di
[readiness](readiness.md) §3: tanpa eksekusi browser untuk XSS, tanpa validasi
provider OAST publik, Semgrep tetap gagal pada bundle minified besar, tanpa
discovery API JSON otomatis, tanpa otomasi autentikasi, hanya linux/amd64 dan
artefak belum ditandatangani, dan **belum ada pengukuran FP/FN pada aplikasi
nyata** — semua kontrol positif/patched berasal dari fixture loopback atau lab
Docker. Karena itu laporan klien wajib menyebut angka lab sebagai angka lab, dan
setiap temuan tetap direproduksi manusia.
