# Current progress

## 2026-12-08 — large JavaScript response coverage

A supervised, exact-origin pilot exposed a JavaScript body larger than the old
2 MiB response cap. The scanner now accepts up to 8 MiB only for recognized
JavaScript content types; HTML and other responses keep the 2 MiB bound. A local
fixture proves that a URL literal after byte 2 MiB is discovered. If literal
tokenization reaches its 250,000-token safety cap, the scan records a coverage
issue instead of silently treating the remaining source as analyzed. Semgrep and
DOM SAST retain separate 4 MiB per-file limits and can still report partial
coverage on larger bundles. No real-target vulnerability claim follows from the
pilot; private target details remain outside this repository.

## 2026-12-08 — persistent multi-origin frontier and HTTP/2

The crawler now retains per-origin queue heads across batches while preserving
the previous FIFO and origin-rotation order. A deterministic 1,000-step
push/take comparison and a 5,000-page compaction check cover ordering and pending
work. The 10,000-page mixed-origin batch microbenchmark fell from about 8 ms
to about 67 microseconds. Fast crawls now persist the initial checkpoint, the
first completed batch, and then at most every 25 batches or one second, plus a
final crawl checkpoint. A 100-page local fixture checks that all pages and the
final frontier survive with a bounded number of snapshots. In-flight GETs may
be replayed after a hard kill between checkpoints; no POST is resumed.

The guarded transport now attempts HTTP/2 even with its custom DNS-pinning
dialer and TLS configuration. A local HTTP/2 TLS server with an explicit CA
confirmed protocol negotiation through the scanner. Proxy authentication and
large-site end-to-end capacity are still unmeasured. These changes do not alter
the supervised-beta readiness verdict.

## 2026-12-08 — checkpoint and single-origin crawl performance

Profiling found two costs that grow with a large crawl: each batch checkpoint
reinserted every known endpoint/finding into SQLite, and fair-queue selection
rebuilt every pending URL bucket even when all URLs shared one origin. Checkpoints
now persist the complete resumable JSON snapshot only; final or cancelled results
populate normalized tables. Interrupted scans populate those tables atomically
during recovery. A 1,000-endpoint store microbenchmark changed from about 4.5–7.2
ms and 20,061 allocations per save to about 0.4 ms and 56 allocations. The
single-origin 10,000-page queue microbenchmark changed from about 11.7 ms / 7 MiB
per four-page selection to about 0.0005 ms / 168 B. Multi-origin scans retain the
fair queue and its linear per-batch cost. Full snapshot serialization and frontier
capture still scale with accumulated pages; these measurements are microbenchmarks,
not an end-to-end throughput guarantee.

## 2026-12-08 — Spring-style soft-404 timestamp normalization

Content discovery now normalizes the weekday/month/UTC timestamp emitted in
VulnerableApp-style HTML not-found pages before comparing its two controls and
candidate responses. The existing ISO timestamp handling remains in place. A
signature test checks that changed route content is preserved, and a mocked scan
checks that a dynamic soft-404 is suppressed while a real route is still reported.
This is a response-shape correction, not a claim of wider path coverage.

## 2026-12-08 — preserve Nuclei matches on execution failure

Nuclei now parses complete captured JSONL records even when the subprocess exits
unsuccessfully. In-scope matches remain `potential` with template attribution and
curl hints; execution and parsing errors are returned alongside them. The CLI
already persists findings and failure issues together. Unterminated output tails
are discarded on failure. The real subprocess fixture now includes Nuclei:
complete in-scope match, off-scope match, cut JSON tail, stderr and exit 7. It
checks recovery of exactly one potential finding and retention of audit failure
diagnostics. This does not recover uncaptured output or promote template matches
to verified vulnerabilities.

## 2026-12-07 — subprocess integration evidence for partial discovery

Added a regression using imported local fixture executables through the real
managed-tool runner and audit path. Both Katana and Subfinder fixtures emit a
complete in-scope record, an off-scope record, an unfinished tail, stderr, then
exit 7. The adapters retain only complete scoped discovery while propagating the
failure; saved execution JSON retains exit code and stderr. The focused test and
adapter race suite passed. This validates failed subprocess output handling
without a network dependency; it does not establish recovery of bytes never
captured or behavior after a host hard kill.

## 2026-12-07 — retain partial external discovery

Katana and Subfinder adapters no longer discard all stdout from the current
invocation when it exits with an error. Complete captured records are parsed,
scope-filtered and deduplicated, while the original execution error still reaches
the scan's coverage reporting. A trailing unterminated line is discarded on an
unsuccessful run to avoid inventing truncated URLs/hosts. Successful Katana output
still accepts a complete final JSON record without a newline. Regression tests
cover cancellation, off-scope records, duplicate records, malformed JSON with
preserved cancellation identity, and truncated Subfinder hosts. Output that was
never captured cannot be recovered; tool completion is not implied by reuse.

## 2026-12-07 — request-header hints in SQL curl reproduction

SQL findings now retain `required_headers` as names only. Sanitization adds the
corresponding masked `-H` placeholders to curl after applying global auth hints,
so request-file session/tenant/Accept headers are not silently lost. Existing
POST Content-Type arguments are retained without duplicate placeholder headers.
Values must be supplied by the operator. Regression tests exercise the SQL replay
path and repeated sanitization with global Authorization plus a request-specific
tenant header, checking stable placeholders and absence of credential values.

## 2026-12-07 — seven-app verifier regression and DVWA control

Replayed the builtin curriculum on build `5e4104f` after the request-header and
SQL-control changes. Seven seeds reached, 687 requests, verdict counts unchanged
against the earlier same-day baseline. The DVWA impossible replay separately
passed fresh-token workflow assertions and yielded zero reflection candidates
and zero verified findings. All scans remain partial. Full scan IDs, counts and
private summary paths are in [lab coverage](lab-coverage-matrix.md). This is
regression evidence for existing lessons, not exhaustive app coverage. No
external assessment was performed and no lab database reset was needed.

## 2026-12-07 — SQL comparison controls reject incomplete evidence

Error-based SQL verification now requires a complete successful baseline and
complete probe/confirmation bodies. A control returning an access denial, rate
limit or generic upstream failure cannot serve as evidence that a database error
is absent. An incomplete/incomparable control records a coverage issue and
withholds error-based verification. A distinct database signature on a server
error control remains supported. Boolean confirmation also rejects truncated
responses. Regression fixtures cover ordinary controls, 401, 403, 429, generic
502, distinct/same database errors and a truncated control. Focused scanner tests
passed; these synthetic controls measure the comparison logic, not production
accuracy.

Full verification initially exposed the existing MySQL unknown-column control:
its `mysqli_sql_exception: Unknown column` response lacked a classifier signature.
Added that concrete driver signature and a matching regression. `make verify`
then passed all gates, including the 69-case corpus, race suite, release,
checkpoint/resume, DOM SAST and local OAST controls.

## 2026-12-07 — preserve GET verifier request context

Fixed GET SQLi replay dropping request-specific headers while the baseline carried
them. Probe, benign control and confirmation now clone the target headers; the
SecLists parameter-value path also carries the original request headers into the
SQL verifier. Global scan headers/cookies continue through the existing fetcher.
Paired positive/patched transport fixtures exercise an explicit session header and
JSON Accept header in both unlimited and 40-request modes: the positive gets one
verified result and the patched control gets none; every replay retains context.
`go test ./internal/scan` passed. This is fixture evidence of request fidelity,
not a new claim of production SQLi coverage.

## 2026-12-07 — reproducible secret source locations

JavaScript credential observations now include the first candidate's one-based
line and byte column, zero-based byte offset, and SHA-256 of the decoded response
body. Operators can retrieve the source URL and compare the digest before locating
the candidate; pretty-printing changes offsets. Raw candidate values remain
masked. These are source-version identifiers, not validation of credential
permissions or impact. Tests cover start-of-file, CRLF and multibyte text preceding
the candidate, response digest correctness and absence of the raw credential.
`go test ./internal/scan` passed. One observation per rule/source remains the
existing behavior; when multiple candidates exist the report explicitly says only
the first is summarized.

## 2026-12-07 — incremental live UI updates and seven-lab replay

Replaced the scan page's 3-second full-document meta refresh with same-origin
polling. It updates the visible status and section contents while retaining each
`details` element, so opening or closing a section no longer interrupts the
operator's click. Open/closed state is keyed by section name in session storage;
the page stops polling after the scan leaves `running`. The CSP explicitly allows
same-origin polling only. `go test ./internal/webui` passed. A real Chromium check
on a loopback Juice Shop scan kept “Live progress” closed across polls, then updated
the status from `running` to `partial` without a document reload.

Replayed both builtin curriculum and the enabled tool plan across the seven local
Docker apps. Details, bounded settings, tool versions/hashes, scan IDs and gaps are
in [lab-coverage-matrix](lab-coverage-matrix.md). All seven seed checks reached
their apps in both replays. Builtin replay found expected positive SQLi canaries
on DVWA and VulnNodeApp; the SecLists parameter canary matched on Juice Shop and
the path-traversal canary matched on VulnNodeApp. Integrated Katana/Nuclei/Dalfox/
Semgrep/DOM-SAST replay ran each enabled stage where eligible, but every scan was
`partial` under the explicitly bounded training profile; tool stages cancelled at
the profile's shared request cap. This is integration evidence, not a claim of
exhaustive coverage or real-world FN/FP rates.

`make verify` passed after the UI and named-gateway changes: 69-case benchmark, race suite,
distribution/checkpoint gates, DOM SAST fixture and OAST fixture. Local source
review resolved the denied `http://burpsuite/` candidate: Katana v1.8.0 checks
whether its configured proxy is Burp by issuing that exact request through the
proxy. The Anubis gateway now intercepts this exact Katana-only preflight locally,
without forwarding it or recording a target scope/coverage issue. A regression
test confirms the upstream transport is never called and similar non-probe
off-scope URLs still follow normal scope denial. Source: [Katana proxy setup]
(https://github.com/projectdiscovery/katana/blob/v1.8.0/pkg/engine/common/http.go)
and [Burp detection helper]
(https://github.com/projectdiscovery/utils/blob/v0.11.6/proxy/burp.go). This does
not imply arbitrary tools cannot attempt out-of-scope requests; Anubis's gateway
remains the enforcement layer. No external target was assessed. The private program
snapshot is stale and is not current authorization evidence.

Integration exposed and fixed a wiring oversight: the primary crawl gateway was
created without the `katana` tool identity, so it could not apply the special
preflight interception. The CLI now creates a named Katana gateway. A local
Juice Shop run using the real managed Katana v1.8.0 completed its crawler stage
(10 proxied target requests, 9 discovered URLs) and recorded no `burpsuite`
gateway issue. The overall scan was cancelled at the explicitly supplied 60s
duration while SAST was still running; it is a focused scope regression check,
not a full app assessment. The old “Subfinder discovery limit reached” text in
the operator's earlier logs belongs to prior artifacts: the 1,000 URL-seed cap
was removed in commit `66d49c6`; current parser tests cover 501 unique hosts.

## 2026-11-04 — live scan visibility and local storage audit

Running scans now persist a separate progress record, so `anubis serve` can
open the scan detail page before the first result checkpoint exists. The list
refreshes every three seconds; detail shows stage, active tools, elapsed time,
explicit duration remaining (when `--duration` was set), request/retry totals,
pages, endpoints, findings and per-tool request counts. It does not invent an
ETA for unbounded runs. CLI output announces toolchain/template preparation,
wildcard discovery, Katana crawl, built-in crawl/checks, deterministic verifier
work, SAST and completion; a five-second heartbeat reports current counters.
Crawl URLs are redacted before display and persistence. Focused tests cover the
running-without-result UI path and progress URL redaction. `go test ./...` and
`make verify` passed, including build, vet/race, labelled corpus, release,
checkpoint/resume, DOM SAST and OAST gates. A live Docker-backed UI scan smoke
test remains open.

Storage audit: `/home/aberama/.local/share/anubis` measured about 950 MiB; the
`tools/` subtree was 687 MiB, led by Semgrep (375 MiB), Nuclei binary (137 MiB),
Nuclei templates (73 MiB), Katana (65 MiB), WPScan (54 MiB), SQLMap (42 MiB),
and supporting tools/data. Artifacts were 261 MiB and the SQLite DB 2 MiB.
Per-scan executable snapshots are hard links, not copies: the central Nuclei
binary and one artifact path had the same inode and link count 10. Multiple
`find` paths therefore do not mean multiple 143 MiB Nuclei binaries. The larger
space use is the managed tool/dependency set plus actual scan evidence. No files
were deleted or altered during the audit.

## 2026-11-04 — shared toolchain across data homes

Corrected the isolation design. `ANUBIS_HOME` now selects engagement state only;
the default managed tool store is `$XDG_DATA_HOME/anubis/tools` or
`~/.local/share/anubis/tools`, independent of that data home. `ANUBIS_TOOL_HOME`
is an absolute-path override. Scans no longer create per-scan executable hard
links: they resolve each selected tool to its immutable version directory, pin
that version in memory for the run, verify its manifest/hash, and record version
plus digest in result provenance. Templates and managed language dependencies
also live in the shared tool home. Old `<ANUBIS_HOME>/tools` trees are not used or
deleted automatically. Artifacts, reports, logs, wordlists and databases remain
isolated under each selected data home.

Audit correction: the 65-link Nuclei group is one 137 MiB inode, but Nuclei was
physically installed in four data homes (`~/.local/share/anubis`,
`./anubis-data`, `./anubis-data/managed-lab`, and
`./anubis-data/training/clean-install-20261101`). Their hashes match, while their
inode IDs differ: four real copies, about 548 MiB total. No copies were removed.
Config, tool pinning and no-artifact-snapshot regression tests pass. The first
full readiness run exposed that the removed snapshot had also created the scan
scratch directory; scan startup now creates that workspace explicitly. The
rerun of `make verify` passed: build, vet/race, corpus 69/69, shared toolchain
inventory, release, checkpoint/resume, DOM SAST and OAST.

After operator authorization, removed the three unused per-home tool stores
(`anubis-data/tools`, `anubis-data/managed-lab/tools`, and
`anubis-data/training/clean-install-20261101/tools`) plus 818 old artifact
`toolchain/` snapshot directories. Preserved all 819 `result.json` reports and
all other artifact contents; the shared tool home was untouched. `anubis-data`
fell from 2.7 GiB to 170 MiB, and filesystem free space rose from 70 GiB to
72 GiB. `doctor` still detects all 11 shared tools and no legacy artifact
toolchain directories remain under the checked homes.

## 2026-11-02 — external audit triage

## 2026-11-02 — external audit triage

Reviewed `anubis-review.md` against source. Fixed the confirmed unlimited-mode
SQLi short-circuit and redaction omissions for auth/JWT/bearer/credential values;
hoisted a per-line Git config regex. Several alleged redaction gaps were already
covered, and the content-discovery shared-state race was not demonstrated. Full
triage and follow-up priorities are recorded in `anubis-review-response.md`.
`make verify` passes all readiness gates.

## 2026-11-02 — request-count cap is opt-in

Changed `--max-requests` default to unlimited (`0`) and removed the separate
`--tool-max-requests` flag. If supplied, `--max-requests N` is the sole total
request-count cap across built-in checks, crawling, external tools, retries and
verification; otherwise tools are not stopped by a request quota. The scan banner
and report state whether the cap is unlimited or set. Rate and scope remain
independent controls. Regression tests cover
unlimited tool traffic, explicit shared caps and verifier reserve. Focused tests
and `make verify` passed, including vet/race, the 69-case corpus, release,
checkpoint/resume, DOM SAST and OAST gates. No external target was contacted.

## 2026-11-02 — time and crawler limits are opt-in

Default `--duration`, `--max-pages`, and `--depth` are now zero/unlimited. Explicit
flags activate those bounds. Page count applies to Anubis's built-in crawler;
depth counts followed link hops from a seed and is unrelated to directory
fuzzing. Hitting an explicit page cap leaves a clear coverage issue and scan status
partial. Katana now uses the configured depth, no implicit crawl-duration cap,
and no arbitrary 1,000-endpoint truncation; returned URLs are deduplicated.
The startup banner prints effective request, duration, page, and depth cap states.
Regression fixtures check unlimited traversal and explicit page/depth limits.
Adapter tests cover Katana's unbounded default and explicit depth. Focused tests
and `make verify` passed all readiness gates.

## 2026-11-02 — remove hidden Subfinder result and tool-runtime caps

Removed Subfinder's fixed 1,000 URL-seed cutoff (about 500 unique hosts because
each host becomes HTTP and HTTPS); duplicate seeds are deduplicated. This was a
discovery-output cap, not the HTTP `--max-requests` budget. Scan-time external
tools and SAST subprocesses now run under the scan context without an independent
three-minute timeout. `--rate` still controls pacing, including Subfinder's
provider request rate. The runner's bounded stdout/stderr capture remains an
explicit error if output exceeds its capacity. Regression tests cover >1,000
Subfinder seeds and parent-context cancellation. Focused tests and `make verify`
passed all readiness gates.

## 2026-11-02 — Nuclei broad selection and missing-snapshot fail-closed

Confirmed Nuclei is **not** tech-filtered in Anubis. With no `--nuclei-template-id`,
the adapter passes the whole managed template snapshot to Nuclei; CVE and generic
HTTP checks are not excluded based on fingerprint. The explicit template-ID flag
is the only narrowing path. The profile remains HTTP-only, disables OAST, and
excludes `dos`, `fuzz`, `bruteforce`, and `intrusive` templates for scope/safety
containment.

Found and fixed a real false-coverage risk: when the managed snapshot was missing,
the adapter silently substituted one bundled Git HEAD template. It now records a
template coverage issue, skips Nuclei, and tells the operator to run
`anubis templates update` (or enable updates). Added adapter tests for full-snapshot
selection and missing-snapshot behavior. Focused tests and `make verify` passed,
including race suite and all readiness gates. No external target was contacted.

The supplied private program command did not include `--nuclei-template-id`; its output
shows a managed template digest and 55/55 Nuclei requests under the old per-tool
quota. That is an incomplete broad-corpus run, not a technology-selected scan.

## 2026-11-02 — remove default external-tool quotas (superseded by opt-in global cap)

Removed fixed per-tool and per-phase request shares. Katana, Nuclei, Dalfox,
WPScan and SQLmap now draw from one shared request pool; no tool is stopped merely
because its assigned share expired while another tool's share went unused.
At this historical checkpoint, `--tool-max-requests` was an optional combined
cap. The newer checkpoint above removes it and makes total `--max-requests`
opt-in; no count cap applies when omitted.

Added regression coverage for skewed sequential/concurrent tool use and the
uncapped-by-tool default, plus updated operator, architecture, resume and report
docs. Focused `go test ./internal/scan ./internal/cli ./internal/report` and full
`make verify` passed, including vet/race, the 69-case corpus, release, resume,
DOM SAST and OAST gates. No external target was contacted. Existing older scan
results continue to show their historical per-tool allowances.

## 2026-11-02 — bounded directory discovery, parallel stages, SQLmap auto

Added explicit `--content-discovery`, backed by the pinned SecLists
`web-content-common` list. It probes at most 25 candidates across five explicit
roots, checks two soft-404 controls, never recurses into every discovered folder,
and uses the shared scope/rate/request-budget fetcher concurrently with the built-in
crawl. Parallel scheduling now overlaps this stage and optional WPScan with crawl;
after crawl, Nuclei, Dalfox and eligible SQLmap run in parallel with independent
gateway listeners and fixed per-tool request shares.

Added `--sqlmap-auto`, which selects at most one deterministic in-scope GET URL
with one non-sensitive query parameter after crawl. It skips credentials, repeated
values, malformed queries, POSTs, and out-of-scope endpoints. POST SQLi still needs
an operator-selected/authorized request. WPScan now uses its default detection
mode, one thread and bounded pacing, with enumeration `vp,dbe,u,vt`; custom WPScan
flags remain a manual CLI task. Review of Thorn found it has technology-aware
Nuclei selection; Anubis still runs broad managed HTTP templates by default with
intrusive/DoS/fuzz/bruteforce classes excluded, so it is broader but less targeted.
The detailed comparison and scheduling graph are in [architecture](architecture.md).

The deduplication design review is recorded in [deduplication.md](deduplication.md):
exact fetch identities only for request suppression, a separate lossy analysis
grouping, and monotonic finite queue limits. Do not implement longest-query-wins
as a fetch suppression rule.

Verification: focused packages passed; `make verify` passed build, vet/race suite,
69/69 labelled cases, release/checkpoint/resume, DOM SAST and OAST fixtures. Local
Juice Shop scan `19915cf73ce3086c8c6a84e4` exercised `--sqlmap-auto`; it selected
`/rest/products/search?q=test` only after the crawl and SQLmap stopped at its
assigned 26/26 request allowance. The scan was partial by design and no SQLmap
finding was produced. No external target was contacted. Remaining limitations:
SQLmap auto does not infer POST bodies; content discovery is opt-in and may have
soft-404 gaps; WPScan API-key behavior was not exercised with a live key.
Implementation checkpoint: `a29c33a`.

## 2026-11-02 — external scope preflight and stale handoff correction

Added `scope check --check-file FILE --require-all` to validate a complete
candidate URL batch offline against the same include/OOS policy used by scans. It
prints one JSON decision per URL, and strict mode exits non-zero if any is denied.
CLI tests cover include, exclusion, and out-of-scope candidates; no network code is
called. Corrected the prior Hermes count: the operator-held main HTML snapshot
contains nine rendered scope entries, but is dated 2025-10-01 and does not prove
current scope. Live program scope/rules still need operator confirmation before any
external scan. Added [scope validation procedure](scope-validation.md) and aligned
the current TODO/handoff status with supervised beta and the implemented OAST path.
Focused `go test ./internal/cli` and full `make verify` passed: 69/69 corpus,
race suite, release checksum, checkpoint/resume, DOM SAST fixture and OAST fixture.
No external target was accessed.

## 2026-11-02 (lanjutan 2) — distribution and real-target operating readiness

Closed four operational gaps that blocked real engagements and one distribution
gap:

1. **TLS trust is explicit.** Default verification against system roots; `--tls-ca
   FILE` replaces the root store for that scan (private PKI), `--tls-insecure`
   disables verification with a stderr warning. Both apply to every request
   including tool egress through the gateway, are recorded in `result.json`
   (`tls_custom_ca` / `tls_verification_disabled`) and add a `tls` issue, which
   makes the scan `partial`. Without either flag an untrusted peer fails closed
   (zero endpoints + `fetch` issue).
2. **Pipeline gate.** `--fail-on none|verified|any` persists and prints results,
   then exits non-zero when the class is reached; observations never trip it.
   Verified end-to-end: VulnerableApp `LEVEL_2` scan exits 1 with one `verified`
   finding and a stored artifact.
3. **Distribution.** `VERSION` + ldflags stamping (`anubis version`,
   `version --json` with commit/build date/go), `make release` producing
   `dist/anubis_<version>_linux_amd64.tar.gz` (binary, README, LICENSE, VERSION)
   with `SHA256SUMS`, an MIT `LICENSE`, and a clean-extract smoke test.
4. **Hostile-network behaviour tests** (`internal/scan/realism_test.go`): self-signed
   TLS fail-closed/custom-CA/insecure, in-scope redirect chains, out-of-scope
   redirect refusal, 429 + `Retry-After`, 2 MiB truncation, gzip discovery, WAF 403
   as coverage only, hanging handler bounded by the scan deadline, and gateway
   transport sharing the same trust decision.
5. **Runbook and assessment.** `docs/operations.md` (authorization, scope, sessions,
   TLS, budgets, OAST, reading results, exit codes, evidence, stop conditions) and
   `docs/readiness.md` (go/no-go per engagement type, proven gates, known gaps).
   README status is now "supervised beta"; `make verify` also validates the release
   artifact, checksum and provenance.

Executed evidence: `make check` (vet + full race) green; benchmark 69/69; `make
verify` reports `all readiness gates passed` including
`release: anubis_0.2.0-dev_linux_amd64.tar.gz`; TLS end-to-end against a loopback
OpenSSL server produced 0 endpoints without flags, 1 endpoint with `--tls-ca`
(`tls_custom_ca: true`) and 1 with `--tls-insecure`
(`tls_verification_disabled: true`). No external target was contacted.

Readiness verdict: **conditionally ready** for supervised, authorized greybox web
testing; not ready for unattended operation, verified-XSS claims, or
service-level distribution. Remaining blockers are listed in
[readiness](readiness.md) §3.

## 2026-11-02 (lanjutan) — OAST collect/inject/correlate, fixture classic-script, lesson API JSON

**OAST end-to-end.** New `internal/oast` package: 128-bit tokens bound to
`scan_id`/`request_id`/method/parameter with an expiry window, a loopback-only
bounded collector (method, path prefix, query key names, peer, timestamp only;
values/headers/bodies discarded; 4096 hits and 64 hits per token), correlation that
aggregates duplicates and separates unknown/expired/outside-window hits, and
private registry/hit files (0600, schema 1). Engine support: request-file block
`oast_probe` (query/form name or JSON pointer, exactly one scalar placeholder,
never combined with other wordlist checks, sensitive names rejected), new flags
`--oast-callback`, `--oast-hits`, `--oast-wait`, registry persisted to
`artifacts/<scan>/oast-registry.json`, and `result.json.oast` accounting. CLI:
`oast serve` (collection only) and `oast correlate` (verdict only) keep collection
separate from interpretation; `oast listen` remains the Interactsh path.

Matched callbacks are `potential`/`medium` leads naming the correlated request and
parameter, and the evidence states that reception does not establish data access or
exploitability. Nothing becomes `verified`. Loopback harness
`python3 scripts/train-oast-ssrf.py` passed: positive scan
`c29f63023d5555c01769feec` (11 requests, one matched token, one potential), control
scan `eba01c5606b413e0ef94e748` (zero findings), standalone `oast correlate`
reproduced the same result, registry mode 0600, no credential material in the
collector summary. Public-provider callbacks, cross-network routing and SSRF impact
remain unproven. The Docker labs sit on an `internal` network with no host route, so
target-triggered evidence used the loopback fixture instead.

**DOM SAST classic-script fixtures.** Four adapter tests now cover: rules still fire
after the `sourceType: script` fallback (with script-mode line/column and no raw
message/source in evidence or artifacts), mixed module-only syntax plus `with`
staying partial, empty/failed/garbage fallback staying partial, and cancellation
during the fallback stopping the run and staying a coverage gap. The real-tool
harness gained `legacy-sink.js`/`legacy-safe.js`: scan `9a067f3b320530f7fd47e73a`
completed four inputs with one potential on each unsafe file and none on the two
controls.

**Minified bundle parser evaluation.** Semgrep 1.183.0 fails to parse Juice Shop's
1,242,633-byte rolldown bundle (code 3, no span, zero results; a 180 s timeout does
not help), while the pinned ESLint DOM SAST stage parsed the same asset and produced
seven sink leads in scan `1c4b98c9f4ee486493695a53`. A synthetic modern minified
fixture (top-level await, private field, static block) parses cleanly in ESLint and
yields one correct warning; Semgrep reports positioned `PartialParsing` and still
returns one taint result, and a 1.17 MB single-line file triggers a rule timeout
rather than a syntax error. Semgrep coverage stays `partial`; no verdict promotion.

**JSON API lesson.** `scripts/train-vulnerableapp-parameter-pair.py` now asserts API
properties on the existing positive/patched pair: scan
`c321c5a082b19cb40724516e` produced one `verified` error-based SQLI on
`ErrorBasedSQLInjectionVulnerability/LEVEL_2` (parameter `id`), zero SQLi on the
`UnionBasedSQLInjectionVulnerability/LEVEL_3` prepared control, recorded
`application/json`, and never promoted a JSON echo. New measurement: because Anubis
sends a browser-like `Accept` header, the vulnerable endpoint answers an HTML error
page for marker probes, so that reflection remains a `potential` lead rather than a
JSON observation. bWAPP `sqli_1.php` at `security_level=high` is not a valid SQLi
negative control (identical empty result for a quoted value), so it is not used.

Validation: `make check` (vet + full race suite, including `internal/oast`), build,
and the 69-case benchmark (15/0/0/38 verified, reflection 5/0/0/4, API echo 1/0/0/1,
coverage 2/0/0/3) passed. No external target or public OAST provider was contacted.

**Operational readiness gate.** Added `scripts/verify-readiness.sh` and
`make verify`: one loopback-only command that builds, runs `go vet` plus the full
race suite, requires the labelled benchmark to report `0 failed`, checks that the
managed data home still detects Semgrep and DOM SAST, exercises checkpoint/resume
isolation, and replays the classic-script DOM SAST fixture and the OAST
collection/correlation fixture with assertions on their results. The training
harnesses now honour `ANUBIS_TRAIN_HOME`/`ANUBIS_TRAIN_DIR`, so the gate can point
at an alternate managed home. A scan configured with `--oast-callback`/`--oast-hits`
but no `oast_probe` entry now reports `oast.status=not_injected` plus a coverage
issue instead of staying silent. Executed on this host: `make verify` reported
`Cases: 69 passed / 0 failed`, the hard-kill checkpoint/resume check, DOM SAST
`completed inputs=4 legacy_potential=1 legacy_safe=0`, OAST `matched=1
control_matched=0 registry=0o600`, and `all readiness gates passed`.

## 2026-11-02 — handle classic-script `with` in DOM SAST

Reproduced the DVWA parser failure on `dvwa/js/dvwaPage.js`: ESLint's ES-module
grammar rejects `with` in strict mode although classic scripts allow it. Added a
separately integrity-pinned classic-script config; the adapter retries only the
file(s) with that exact parser diagnostic, while other parser failures and failed
fallbacks remain partial. Tool version identity and the stage config digest include
both configs. Tests cover the fallback selection and config integrity. The managed
tool installed successfully; the authenticated seven-app DOM SAST replay completed
all seven stages and preserved previous sink lead counts (11, 0, 6, 0, 6, 1, 3).
Every lead remains potential; all full scans remain partial for unrelated coverage
gaps. Summary: `anubis-data/training/20261102T001026-dom-sast-seven/summary.json`.
`make check` including race tests and `make build` passed. No external target.
Technical details and contributor TODO: [DOM SAST parser modes](dom-sast.md).

## 2026-11-02 — opt-in OpenAPI catalog path discovery

Added `scan --api-catalog`, an opt-in probe for four fixed conventional JSON
catalog paths per included origin (`openapi.json`, `swagger.json`, `api-docs`,
`v3/api-docs`). The implementation uses the existing guarded GET fetcher, applies
path scope before requests, respects the shared rate/request budgets, and indexes
only recognized catalogs. Concrete safe GET operations enter the normal crawler;
write methods and path-parameter operations remain ineligible. Added a local
engine positive fixture for a discovered Swagger-style JSON catalog and write
suppression. `go test ./internal/scan ./internal/cli`, `make check` (including race
tests), and `make build` passed. The seven-app sweep used 1 rps and a 25-request
cap per app; all seven runs stayed within cap and no app exposed a recognized
catalog. This is a coverage/budget result, not a negative API-security result.
Matrix: [lab coverage](lab-coverage-matrix.md). Training summary:
`anubis-data/training/20261101T235947-api-catalog-seven/summary.json`. All targets
were loopback labs; no external target was scanned.

## 2026-11-01 — classify JSON API echoes below vulnerability leads

Explicit request-body probing previously marked an echoed JSON scalar `potential`,
which could overstate a normal API data echo as an XSS/injection lead. It now emits
`observation`/info when the reflected marker is in a JSON or other non-HTML response;
raw reflection in an HTML response remains `potential`. `Content-Type` parameters
and structured `+json` types are parsed, and regression tests preserve the HTML
positive. Added synthetic `api-json-echo` and `api-json-no-echo` controls with
`apiKey` redaction assertion. Both passed (15 requests each), with matrix 1/0/0/1
for expected echo observation and zero potential findings; see
`anubis-data/training/api-json-echo-20261101.json`. This is an input-echo signal
measure, not API vulnerability accuracy, and no Docker app has a matched JSON echo
pair yet. `make check`, build, and 69/69 benchmark passed. Replayed the seven-app
curriculum: all seeds reached, all scan statuses partial, cookies remained absent
from output/artifacts; summary `20261101T235158-curriculum`. No external targets.

## 2026-11-01 — first normal scan from an empty data home

Ran the regular scan command from a fresh mode-0700 home against only Juice Shop
loopback (`127.0.0.1:38101`), with 1 thread/1 rps and 30-request cap; updates were
enabled. Anubis installed the five required stages (Katana, Nuclei, Dalfox, Semgrep,
DOM SAST) and fetched the hash-locked Nuclei snapshot (14,126 files,
`ed8b29370c7a9e26ab7828461bbc15bfa89fb3e6e75fab440ef6c80b9d5160c7`) before scan
execution. Scan `5ccd897e838de212ee34a08e` used 20 requests and remained partial;
the gateway enforced the tool cap/verifier reserve and refused out-of-scope or
unauthorized POST actions. The temporary 877 MB data home was user-owned and mode
0700, then removed after saving a mode-0600 training summary. No non-loopback target
was scanned. This closes the first-run Linux path check only; it does not claim
offline or cross-OS portability. Full details are in the [matrix](lab-coverage-matrix.md).

## 2026-11-01 — fresh toolchain installation without sudo

Created a clean mode-0700 data home under `/tmp` as UID 1000 and ran
`anubis tools install all` without invoking sudo. All ten registered tools installed;
`tools status` and `doctor --json` detected 10/10. Every entry in the home was
owned by UID 1000. The home occupied 790,720,694 bytes on this filesystem and was
removed after recording a mode-0600 summary at
`anubis-data/training/fresh-install-20261101.json`. This verifies a fresh install on
the current Linux host, not cross-OS portability or offline installation. Tool
installation used the configured network registries; no scan target was contacted.

## 2026-11-01 — repeat integrated tool training across seven labs

Replayed the ordinary managed tool plan with `scripts/train-tools-seven.py` after
the previous checkpoint. Summary `20261101T232913-tools-seven`: all seven loopback
apps reached, 1 thread/1 rps, 90-request cap per app, no tool/template updates,
all scans `partial` and under budget. Auth-cookie leak checks passed. All Nuclei
tool runs carry the bundled fallback template SHA-256. The known VulnNodeApp SQLi
positive repeated. DVWA's DOM SAST subprocess returned a fatal parser error (one
input, zero warnings); adapter mapped it to stage `partial`, preserving the actual
coverage gap. No external target or callback provider was contacted. Details and
scan IDs are in the [lab matrix](lab-coverage-matrix.md). `make check` passed.

## 2026-11-01 — integrated Katana/Nuclei/Dalfox/SAST replay on seven labs

Added `scripts/train-tools-seven.py` to exercise the regular external-tool scan plan
against the seven existing loopback Docker labs. It uses a single thread, 1 rps,
max 90 requests/app, max 8 pages/depth 2, and `--no-update`; Nuclei is already
configured with `-ni` and excludes aggressive tags. Cookie values were checked
against CLI output and result/report artifacts. All seven scans stayed below the cap
and remained `partial`. Katana and Nuclei stages executed across the curriculum;
Dalfox ran only for query-bearing candidates and hit its allocated budget on DVWA
and bWAPP. The known VulnNodeApp `id` SQLi positive repeated as `verified`; no
Dalfox lead was emitted. Juice Shop Semgrep and DVWA DOM SAST parser gaps remain.
The replay found a provenance gap when Nuclei used the bundled `git-head` fallback:
its template hash was missing from `tool_runs`. Added a SHA-256 helper and CLI
recording path, and made the harness require a 64-hex template hash on every Nuclei
run. Replayed all seven apps; behavior/request counts remained consistent and all
Nuclei runs now record fallback hash `a3cee04d134196542055f85264e3568ac80f2e79ff31996453402c8a2e9f6ca7`.
Updated summary `20261101T231854-tools-seven`; per-app tool hashes/requests/statuses
are in the lab matrix. No non-loopback target or callback provider was contacted.

## 2026-11-01 — make Dalfox doctor/install probe safe across CLI generations

The old `dalfox version` probe was not safe across versions: the local v2 CLI treats
`version` as a target URL and tried DNS resolution for host `version`. The default
data home has Dalfox v3.2.4, which supports `--version`; the isolated lab home has a
legacy v2 import, which rejects that flag. Anubis now uses `--version` first and
falls back only to validated `-h` output for legacy CLI. It never passes the word
`version` as a positional argument. Tests cover both probe generations, truncated
help, and assert the unsafe argument is never executed. Both data homes now report
Dalfox detected. `make check`, build and benchmark 67/67 pass. No HTTP scan target
was contacted. The prior probe's unintended DNS attempt is documented; no future
doctor/install probe should perform network activity.

## 2026-11-01 — integrate and train managed DOM sink SAST

Normal external-mode scans now run a separate managed ESLint 10.14.0 + Mozilla
`eslint-plugin-no-unsanitized` 4.1.5 stage. The complete npm lockfile is embedded,
SHA-256 checked, and installed with `npm ci --ignore-scripts` into the user's Anubis
data home; Node.js 20.19+/22.13+/24+ and npm are required, no sudo. Dependency files
live in a hidden directory behind a symlink so `go test ./...` does not discover Go
samples shipped inside npm packages. Per-scan snapshots, config/tool/input fingerprint,
bounded 4 MiB input selection, audit summaries, and result provenance are recorded.
Raw source and linter messages are not persisted. No JS is explicitly `skipped`;
parse errors and oversize inputs make the stage `partial`. Sink matches are always
`potential`; they do not prove source reachability or browser execution.

`python3 scripts/train-dom-sast.py` passed the local vulnerable/patched pair: one
`innerHTML` potential, zero `textContent` control findings, and source artifact check
passed. Authenticated seven-app sweep `20261101T224228-dom-sast-seven` passed its
CLI/artifact cookie leak checks: Juice Shop 7 inputs/11 leads; DVWA 1 input/partial
parser error/0 leads; VulnerableApp 1/6; WebGoat 1/0; WebWolf 29/6; bWAPP 1/1;
VulnNodeApp 1/3. Every emitted lead is `potential`; this is not false-positive rate
or XSS accuracy measurement. `make check` (vet + race), build, benchmark 67/67 and
tool status for Dalfox/Semgrep/DOM SAST pass. No non-loopback targets were touched.

Manual triage of that seven-app DOM replay reviewed the emitted line locations
against the live loopback JS assets. Ten of 27 were in conventionally third-party
paths/files; several inspected Juice Shop bundle sinks were template/library helpers
including a sanitizer call. VulnerableApp's six sinks used API-backed challenge data
or fetched templates. No source-to-sink trace or browser execution was proven. This
is useful triage evidence, not a measured FP rate, and no lead was suppressed. See
the lab matrix. Next: continue only reversible API lessons with paired lab controls;
OAST request correlation still depends on provider selection and a callback control.

## 2026-11-01 — evaluate parser-capable DOM sink fallback

In an isolated temp npm project with lifecycle scripts disabled, ESLint 10.14.0 and
Mozilla `eslint-plugin-no-unsanitized` 4.1.5 parsed Juice Shop's 1,242,633-byte
bundle that Semgrep rejects. The plugin emitted seven unsafe-DOM-sink warnings for
that bundle, one warning for a fixture assigning `location.hash` to `innerHTML`, and
zero for the paired `textContent` control. This confirms syntax coverage and a
deterministic sink signal, not source-to-sink taint or exploitability. The package
was not added to Anubis or its runtime toolchain; warnings remain an evaluated
candidate, not findings. Next work is a reproducible managed installation and
adapter that keeps these results at `potential`, plus calibration across the seven
apps and existing vulnerable/patched controls. No downloaded bundle or npm tree was
retained. This pass also corrected Semgrep fingerprint metadata to derive the 4 MiB
target cap from the adapter setting; a regression test prevents drift from runtime
arguments. Full race suite, build and the 67-case synthetic benchmark passed.

## 2026-11-01 — fix Dalfox tool-status version probe

`tools status` used `dalfox --version`, but the managed Dalfox CLI exposes the
`version` subcommand. It therefore marked a working tool `probe-failed` and retained
the full usage text as its diagnostic. The registry now probes with `version`; a
fake-binary regression accepts only that exact subcommand. After rebuilding, local
`tools status` reports Dalfox detected and Semgrep 1.183.0 detected. Focused test,
`make check` (vet + race) and `make build` passed. This changes detection only; no
scan, tool update, or target request was performed in this step.

## 2026-11-01 — isolate Juice Shop Semgrep parser gap

Replayed the 1,242,633-byte Juice Shop `main.js` directly through managed Semgrep
1.183.0 with Anubis's bundled local rules and the same 4 MiB file cap/minimal
environment. The JSON diagnostic is `Syntax error` (code 3), with zero results.
Tested both `--no-strict` and `--experimental`; each still returned zero results and
one syntax error. The diagnostic process used a temporary directory and deleted it;
no bundle or raw parser output was retained. The Anubis scan remains `partial`, which
is the correct coverage state. A separate parser-capable DOM sink analyzer was then
evaluated; see the next entry. Do not convert sink warnings to verified XSS or mark
the Semgrep stage complete while parsing is incomplete.

## 2026-11-01 — raise bounded Semgrep file size for real app bundles

Raised Semgrep's explicit per-file cap from 1,000,000 bytes to 4 MiB, within the
existing 16 MiB aggregate JavaScript budget. The adapter version is now v3 so the
Semgrep stage cache cannot reuse an output produced under the old input-size policy.
On local Juice Shop, scan `d429416696d79c34271bdce7` selected all nine JS inputs,
including the 1,242,633-byte `main.js`; Semgrep 1.183.0 still returned a syntax
error for that bundle and the stage remained partial. The size skip is fixed, parser
coverage is not. No source snippets were added to diagnostics.

The source-map vulnerable/patched fixture passed again with adapter v3
(`e3a7106b77724a6fa36f579b`): one potential on the vulnerable source, zero on the
patched control, four inputs, and source-text artifact check passed. The seven-lab
builtin curriculum `20261101T214115-curriculum` reached all seven seeds (688
requests; all partial), including the pinned VulnNodeApp LFI canary after 4/12 tried
candidates. `make check` (vet + race), `make build`, and benchmark 67/67 passed.
This curriculum checks cross-app regression, not Semgrep analysis on all seven apps.
The established separate seven-app Semgrep sweep remains 15/16 analyzed; no Semgrep
finding there is a vulnerability conclusion. No external target/provider contacted.

## 2026-11-01 — correlate OAST events to generated payloads

`oast listen` now reads the bounded local payload list and exact-matches each
Interactsh event's `full-id` against it. The mode-0600 schema-v2 summary records
the 1-based matched payload index, count generated/matched, payload-file size, and
file/line truncation state. Matching is case-insensitive on a canonical hostname
and performs no DNS/network lookup. A callback still has no scan/request context
or vulnerability verdict; no payload is injected into a target.

Tests cover exact matching, normalization, no substring matches, duplicate payloads,
overlong lines, event summary permissions and raw-data removal. Fake Interactsh CLI
integration passes; no provider or target was contacted. Remaining OAST gates are a
user-selected provider's real callback, controlled target-originated event, and
nonce-to-scan/request correlation.

## 2026-11-01 — bounded nested JSON request probing and redaction

Explicit JSON POST bodies now enumerate scalar leaves through nested objects and
arrays using stable RFC 6901 pointers. Each request is limited to 16 leaves and 8
pointer levels; nulls and credential/token-like fields are not probed, and reaching
a cap records a coverage issue. Sibling values and large integer precision remain
intact. Values from sensitive JSON keys join the runtime scrubber where safe, and
generated JSON PoCs mask these fields structurally, including short values.

Focused engine tests cover nested objects/arrays, escaped pointer segments, stable
paths, depth/field limits, numeric precision, sensitive-field exclusion, and
coverage reporting. A regression first reproduced `fixture-token` leaking into a
PoC, then passed after adding JSON sensitive-field registration and structural
masking (including short tokens). No app among the
seven current labs provides a safe nested-JSON positive/patched pair, so this is
engine-fixture evidence only. Final seven-app curriculum
`20261101T213225-curriculum`: 7/7 seeds, 688 requests, all partial; the pinned LFI
canary still reproduced on VulnNodeApp (4/12 tried). `make check` (vet + race),
build and benchmark 67/67 passed. No external target or OAST provider was contacted.

## 2026-11-01 — bounded source-map JavaScript analysis

Verified source maps that contain inline `sourcesContent` now feed bounded JS
entries to Semgrep after signature, same-directory soft-404 control and repeated
response checks. Anubis never fetches paths named by a map. Extraction is capped at
100 sources and 4 MiB per map, within the 16 MiB scan JS budget; source paths and
code are omitted from result/tool-audit artifacts. Stage fingerprints include an
opaque source identity and the adapter version was bumped to v2.

VulnNodeApp's verified vendor map produced 11 Semgrep inputs and zero findings.
`python3 scripts/train-sourcemap-semgrep.py` served a local vulnerable/patched pair:
the `location.hash -> innerHTML` source-map case produced one `potential`, the
`DOMPurify.sanitize` control produced none, and source-text artifact checks passed.
Seven-lab curriculum `20261101T211106-curriculum` reached all seeds in 688 requests;
all scans remain partial. Benchmark 67/67; `make check` (vet + race suite) and build
passed. Juice Shop's 1.24 MB `main.js` still has no source map and remains an open
Semgrep coverage gap. No external target or OAST provider was contacted.

Read-only Juice Shop API route scan `d40f6db075293ebe0607f3f8` fetched
`GET /api/Challenges` once (JSON 200), with zero input surfaces/findings and
`verify=0`. This confirms route access only; arbitrary JSON response fields are not
treated as input parameters, and API security is not inferred from the empty result.
The schema-backed/operator-declared API input lesson remains open.

Paired API input lesson: explicit Juice Shop GET
`/rest/products/search?q=anubis`, scan `08f6124406dd1cc4d4777212`, sent 6 requests
(2 crawl, 4 verify) and produced one built-in `verified` SQLite error-based SQLi.
The quote signature was absent on baseline and benign-suffix control and repeated
identically. This is a lab regression of a deterministic check, not broad API
coverage or live-target accuracy.

## 2026-11-01 — Semgrep partial-coverage state and seven-app study

Ran managed Semgrep against the seven local apps with fixture sessions where
required, one thread, 1 rps, a 60-request cap and a 20-page crawl. The pinned
summary is `anubis-data/training/20261101T204813-semgrep-seven/summary.json` (private,
ignored). It contains 215 requests and 16 selected JS inputs; 15 were analyzed.
No Semgrep findings were emitted. This is limited lab evidence, not a clean result.
Juice Shop had 8/9 inputs analyzed; one 1,242,633-byte bundle was skipped and one
chunk timed out. DVWA, VulnerableApp, WebGoat, WebWolf, bWAPP and VulnNodeApp each
completed their selected Semgrep inputs. Cookie jars were mode 0600; a scan-artifact
search found no fixture cookie values.

The Juice Shop scan exposed an accounting bug: the adapter returned partial findings
and a typed coverage error, while CLI marked the whole stage `failed`. Added
`CoverageIncompleteError`; stage status now becomes `partial`, distinct from binary /
schema failure and cancellation, and partial artifacts remain ineligible for resume.
Reproduced on Juice Shop scan `be98f7ffbed9ade2c8c8b91d`: Semgrep is `partial` with
the size skip and per-rule timeout reported. `make check` (vet + race), build,
benchmark 67/67 and focused tests pass. No external target or OAST provider was used.
Code checkpoint `9b05d6a` is local and not pushed.

## 2026-11-01 — seven-lab curriculum replay and bundle-source-map check

Replayed `python3 scripts/train-seven.py` against the current binary and all seven
services. All seeds were reached in 688 requests; all scans remain `partial`. The
run recorded Juice Shop 1 verified, DVWA 2 verified + 1 potential, bWAPP 4 potential,
and VulnNodeApp 2 verified + 2 potential. VulnNodeApp's pinned LFI canary matched
after 4/12 selected candidates. Aggregate scanner time was 71.405 wall seconds and
4.80 sampled CPU seconds; maximum RSS was 41.14 MiB. Synthetic benchmark passed
67/67, which is limited to its labelled corpus.

Checked Juice Shop's 1,242,633-byte `/main.js`: it has no `sourceMappingURL`; the
obvious `/main.js.map` path returns the SPA shell. This rules out a source-map
fallback for this specific fixture, not for other apps. The known Semgrep size/parser
gap remains open. No external target or OAST provider was contacted.

## 2026-11-01 — SecLists plan index and bounded OAST event normalization

The main plan now links the established SecLists design in one place: pinned,
reviewed lists are selected by vulnerability class, fuzzing is bounded and opt-in,
and credential brute force/password spraying remain out of scope. The manifest and
wordlist CLI already provide curated LFI, content, parameter and XSS corpora.

OAST listener events are now summarized with deduplication and field/stream bounds;
raw JSONL is removed after processing, the summary is private, and status metadata
distinguishes timeout/cancellation. Output explicitly says events are not correlated
to a scan/request and do not establish impact. Fake Interactsh CLI test passed; no
provider or target was contacted. Validation: focused OAST tests, `make check` (vet +
race suite), and `make build` passed. Remaining OAST gates: operator-selected provider
delivery, target-triggered controlled callback, and request/scan nonce correlation.

## 2026-11-01 — persisted per-tool execution provenance

Result JSON and reports now expose one execution record per network scanner stage:
status, binary version/hash, Nuclei template hash, proxied requests, per-phase
allowance, finding count, and duration. No raw command/output or payload is stored.
Gateway cap/reserve stops map to `cancelled` instead of `failed`.

Validated with local Nuclei positive/patched `git-config` fixtures: one potential on
exposed, zero on patched 404, one request each, identical binary/template hashes.
Dalfox was deliberately stopped at a two-request cap and persisted a cancelled run
record. `make check`, build, benchmark 67/67 and seven-app curriculum
`20261101T203244-curriculum` (7/7 seeds, 688 requests, all partial) passed. No
external target ran.

## 2026-11-01 — per-tool allowance and spend reporting

Each external tool phase now records its allocated request allowance. Reports show
the per-scan external cap and `requests_used/allowance` for each tool, alongside
existing `requests_by_tool` counts. Unit tests cover default and custom fair shares
and summary rendering. `make check`, build, benchmark 67/67, and seven-app curriculum
`20261101T202423-curriculum` (7/7 seeds, 688 requests, all partial) passed. No
external target ran.

## 2026-11-01 — configurable external-tool budget

Replaced the fixed-only external-tool request policy with `--tool-max-requests N`;
zero preserves the one-third default. The gateway enforces the effective cap for
all tools, including token preflight traffic, and retains fair phase allocation.
The effective cap is clamped below the global request budget so reserved built-in
verification traffic remains available; it is persisted and shown in reports.
Cancellation diagnostics explain whether the cap came from default policy or the
operator flag.

`make check` (vet + race), build, and benchmark 67/67 passed. Curriculum
`20261101T202044-curriculum` reached all seven seeds with 688 requests; all remain
partial. No external target ran.

## 2026-11-01 — scan-scoped tool installation and snapshots

Scan startup now installs/updates only dependencies of enabled phases and freezes
only those binaries. Builtin-only skips external toolchain preparation; wildcard
scope adds Subfinder, enabled Katana/Nuclei/Dalfox add their binaries, and explicit
sqlmap targets add sqlmap. Skipped tools no longer trigger their binary/template
updates. This also removes an unnecessary Nuclei template update when Nuclei is
disabled.

`make check` and build passed. The seven-app run
`20261101T200259-curriculum` reached all seeds in 688 requests; all statuses remain
partial. A normal VulnNodeApp scan with Katana/Nuclei/Dalfox skipped records only
Semgrep in the toolchain and snapshot (`3672b379aa1dd639d2424500`). This is local
evidence; no external target ran. The scanner is still experimental alpha.

## 2026-11-01 — SecLists architecture and Semgrep stage reuse

SecLists remains the pinned upstream corpus for reviewed fuzz/discovery inputs; the
architecture now states directly that Anubis owns selection, filtering, budgets and
provenance. Credential brute-force lists remain outside capability scope.

Implemented opt-in `--resume-semgrep` for anonymous GET-only scans. A child refetches
the parent's queryless JavaScript assets and reuses Semgrep findings only when
scope, binary, rules, asset bytes, adapter/options and normalized-output digest
match. New child-only JS is analyzed on cache miss. Auth/session, workflows,
request-file/wordlist endpoints, POSTs and custom headers reject reuse. The child
report records `reused_from`; the stage adds zero Semgrep requests while asset
refetches remain counted in crawl. A skipped Nuclei stage no longer triggers an
unneeded Nuclei template update.

Parent/child validation on VulnNodeApp passed: `c508f46f66fbc5627b9548b6` to
`266614ffd4db5fca71ac84b0`; the child refetched three JS assets, reused the matching
parent input and analyzed two child-only assets. The combined child stage was
persisted as reusable with parent lineage. `make check`, `make build`, and benchmark
67/67 passed.
Seven-app curriculum `20261101T195509-curriculum`: all seven seeds reached, 688
requests, all scans partial. This is local lab evidence only; no external target was
run. Remaining broad gaps include Semgrep's JS parser/large-bundle coverage and the
rest of the operational TODO list.

## 2026-11-01 — report Semgrep's per-file coverage limit

Semgrep help for managed version 1.183.0 confirmed the 1,000,000-byte default
target limit. The adapter now applies this limit explicitly and reports oversized
JavaScript assets by sanitized URL. Parse/analysis errors are summarized by type and
mapped asset without persisting the tool's source snippets. Juice Shop scan
`f963e0694c044b67a71ae5a6` (28 requests, 10 endpoints, partial) named its
1,242,633-byte `main.js`; no Semgrep finding was reported. This makes the blind spot
visible, but large-bundle analysis is still incomplete. Focused adapter/scan/CLI
tests, `make build`, and full `make check` passed. Seven-app curriculum
`20261101T193134-curriculum` reached all 7 seeds in 688 requests; all scans remain
partial. This harness uses builtin-only scans, so Semgrep-specific coverage is the
separate Juice Shop run above. The labelled benchmark passed 67/67 (verified
TP/FP/FN/TN 15/0/0/38; reflection 5/0/0/4; coverage 2/0/0/3). These numbers apply
only to the synthetic regression corpus.

Further diagnosis: Semgrep 1.183.0 emits error `type` as a tagged JSON array for
`PartialParsing`; the adapter previously expected a string and lost that class.
The parser now recognizes tagged errors, maps them to the original JS URL, and
reports skipped token-range counts and up to three source line/column ranges
without retaining error text. A direct Semgrep-controlled fixture confirms this version rejects standard JavaScript
`static {}` class blocks, even with `--experimental`. Formatting the Juice Shop
bundle allowed most of it to parse but still produced partial parses. This remains
an upstream parser-coverage limitation; no transformed source is fed to SAST.
Espree 9.4.1 on this host accepts the static-block fixture, but parser support alone
does not supply a taint rule engine, so it is not adopted as an Anubis dependency.

## 2026-11-01 — SecLists architecture and stage-resume contract

Clarified the SecLists flow in [architecture](architecture.md): explicit check/list
selection, eligibility/scope/budget validation, pinned-hash verification,
deterministic bounded scheduling, verifier routing, and separate wordlist/verifier
provenance. LFI path fuzzing is called out as a curated use case; the match alone is
not a vulnerability verdict.

Completed the design TODO for external tool-stage resume in
[tool-stage-resume.md](tool-stage-resume.md). This is design only: existing
`--resume-from` still restores only a sanitized GET frontier into a new builtin-only
scan. Authenticated/session-bound and POST/workflow stages are explicitly excluded
from artifact reuse in the first schema proposal. Next: implement and test a single
anonymous read-only stage only after this artifact contract is accepted.

## 2026-11-01 — seven-lab resource baseline

`scripts/train-seven.py` now samples the Anubis scanner process without sudo or an
external binary: elapsed wall time, Linux procfs CPU ticks, peak RSS, process block
read/write bytes, per-stage HTTP requests, and the resulting per-app data-home
bytes. Measurement is sampled every 50 ms; artifacts retain exact per-service
metrics. It measures the built-in scanner process, not Docker service resource use.

The fixed seven-app run `20261101T192111-curriculum` spent 688 requests in about
69.1 scanner-process seconds total, about 3.26 sampled CPU seconds, and 1.78 MB of
per-app data-home files combined. Peak scanner RSS was 46.6 MiB (Juice Shop). The
largest run was VulnNodeApp: 258 requests, 25.94 s, 1.30 CPU s, 27.1 MiB peak RSS,
and 0.41 MB data home. Full per-app data is in the summary. These are one-host
baseline observations, not capacity guarantees.

## 2026-11-01 — bounded nested JSON API link discovery

Crawler now extracts navigation candidates from nested JSON fields named `href`,
`url`, `uri`, `endpoint`, or `link`. Candidates must be same-origin HTTP(S), have
no query or fragment, and pass the usual route/scope policy; arbitrary strings and
non-leading relative values are ignored. Traversal is capped at 12 levels and 100
unique links. Filtered endpoint-like values and limit hits become coverage issues
instead of silent omissions. A local HTTP engine fixture proves it follows the
valid GET link and skips tokenized, cross-origin, protocol-relative, arbitrary-text,
and action-like routes.

The seven labs returned no recognized OpenAPI catalog or positive hypermedia-link
shape in this curriculum, so the positive remains synthetic only. The seven-app
curriculum passed at `20261101T191755-curriculum`; `make check`, build, and benchmark
67/67 passed. All scans remain partial; no external target ran.

## 2026-11-01 — bounded OpenAPI catalog indexing

The crawler now recognizes OpenAPI 3 and Swagger 2 JSON catalogs. It indexes a
deterministic maximum of 250 paths and 1,000 operations, rejects cross-origin
servers, queues only scoped concrete GET routes without path parameters, and
records non-GET or parameterized operations as ineligible surfaces. It never
infers/sends a request body or guesses path values. Synthetic engine tests cover
safe GET discovery, write suppression, parameterized routes, external server
rejection, and the catalog cap.

No current lab returned a recognized OpenAPI catalog during the seven-app
curriculum, so there is no real-app positive yet. `make check`, build, benchmark
67/67, and all seven lab seeds passed; curriculum
`20261101T190954-curriculum`, all scans partial. No external target ran.

## 2026-11-01 — rotating CSRF normalization in parameter-name discovery

A new DVWA parameter-name lesson exposed a false negative: low found exact
parameter `name`, while impossible stopped before sending the candidate because
its CSRF token rotates on each GET and the baseline comparator treated that as
response instability. Parameter-name comparisons now normalize only the named
hidden token field for baseline, candidate repeats and verifier baseline. Added a
regression test that ensures token rotation disappears while real response changes
remain visible.

The persistent harness `scripts/train-dvwa-parameter-discovery.py` passed the
authenticated low/impossible pair using pinned SecLists `web-parameter-names`,
exact `name`, one candidate, 1 thread and 1 rps. Low scan
`5ef7e047402e252dfd55c5ae`: one stable parameter lead and one potential from the
built-in XSS check. Impossible scan `12a43ddcc8cdb475866edb83`: one stable
parameter lead and zero XSS potentials. Both remain partial; parameter discovery
is not an XSS verdict. Tokens are absent from output and artifacts. Summary:
`anubis-data/training/20261101T190218-dvwa-parameter-discovery/summary.json`.
Full validation after the code change passed `make check`, build, benchmark 67/67,
and seven-app curriculum `20261101T190056-curriculum`; all seven scans partial.
No external target ran.

## 2026-11-01 — exact SecLists route selection and WebWolf authenticated discovery

Web content discovery now accepts exactly one `candidate_exact` or
`candidate_contains` selector. This resolves an ambiguity found during WebWolf
training: substring `files` selected `_files` earlier in SecLists order, while the
intended route entry was exactly `files`. Added exact selection through the
verified wordlist manager, validation and regression coverage. No corpus or
manifest contents changed. Non-matching candidates now leave a coverage diagnostic
with status and content type, without recording response bodies or candidate
payloads. Explicit request-file `Accept` overrides the default negotiation header.

`scripts/train-webwolf-content-discovery.py` passed against the local authenticated
WebWolf fixture. Scan `d0a0081fa844cd12e25bebb3`: one exact candidate, `/WebWolf/files`
observed HTTP 200, 5 total requests, one thread, 1 request/second, and no cookie
leak in CLI output or artifacts. This is route discovery, not a vulnerability
finding. Full validation passed: `make check` (vet and race), build, 67/67 labelled
benchmark, and all seven local apps reached their curriculum seeds; summary
`20261101T185533-curriculum`. All seven scans remain partial. No external target
was scanned.

## 2026-11-01 — H2 error signature and VulnerableApp positive/patched pair

The first endpoint-specific VulnerableApp lesson correctly found `id` but did not
produce a SQLi verdict: its H2 `JdbcSQLSyntaxErrorException` was not in Anubis's
concrete driver signature set. Added that exact exception signature and a negative
unit fixture for `JdbcSQLDataException`, avoiding a broad H2-error match. The
authenticated-free local lesson pairs
`ErrorBasedSQLInjectionVulnerability/LEVEL_2?id=` with
`UnionBasedSQLInjectionVulnerability/LEVEL_3?id=`. It uses the pinned SecLists
parameter-name corpus to select exact `id`, a benign `candidate_value=1`, then the
existing controlled SQLi verifier. Scan `0ac3b19ed3994945d273a911`: 17 requests,
positive H2 error reproduced as one high/verified SQLi; PreparedStatement control
produced zero SQLi findings. Both list runs tried 1/1 with the expected hash.
The scan remained partial due its deliberately small crawl budget.

WebWolf's focused receiver check passed again
(`20261101T184250-webwolf-callback`): unique loopback callback appeared in the
authenticated inbox and an unsubmitted token did not. This remains a receiver
control only; no Anubis OAST or target-triggered SSRF flow was exercised. Avoid
parameter fuzzing on its callback receiver because each GET creates inbox state.

After the detector change, `make check` (vet + full race suite), build and the
67-case labelled benchmark passed (67/67; 15/0/0/38 detector counts). Seven-app
curriculum reached all seeds, all scans partial, summary
`20261101T184345-curriculum`: Juice Shop `c1f06b285cc66e82c20756d7`, DVWA
`c87bc5115a5b741304926b28`, VulnerableApp `f2fb6e28db8e791eccac2030`, WebGoat
`f69f1e539282876cdfe9765d`, WebWolf `ab2be5d4d42f51b2b9853c63`, bWAPP
`b196ef84d0019cf6de0cb2a0`, VulnNodeApp `b2ba8522ec8d6b217b21a7e5`. No external
target ran. Source checkpoint `f97947b`.

## 2026-11-01 — authenticated WebWolf JWT POST transport lesson

Added `scripts/train-webwolf-jwt-post.py`. It logs in to the local WebWolf fixture,
checks harmless JWT encode, valid decode and malformed-token decode controls, then
imports the temporary Netscape session into Anubis and sends one explicit POST to
`/WebWolf/jwt/decode`. Scan `a5b09d38e1fcc33f53441288` reached the authenticated
endpoint with HTTP 200 in 4 total requests (1 crawl, 3 verify); no vulnerability
finding is expected or claimed. Session cookie, dummy signing key and generated JWT
were absent from output and artifacts. This closes WebWolf's authenticated POST
transport lesson, not its SSRF/OAST lesson; only the host-generated receiver control
exists. No callback provider was contacted.

## 2026-11-01 — pinned SecLists XSS lead to Dalfox

Added the pinned SecLists `Fuzzing/XSS/Polyglots/XSS-Polyglot-Ultimate-0xsobky.txt`
entry (commit `00f80ec9cc39bed63ee40cf6805a6b1b77e87644`, SHA-256
`d6f617a3d1eb534319b789f95e32afb75dbcffd1a5b08f96d8b325e4be260942`). New explicit
request-file mode `xss_payload_fuzzing` accepts exactly one non-sensitive scalar
GET parameter and one candidate; it requires the reviewed list ID and Dalfox.
Only stable raw reflection in a 2xx HTML response queues the selected parameter.
Escaped/non-HTML responses are suppressed; corpus matches never create findings.
No browser runs.

Local authenticated DVWA harness `scripts/train-seclists-xss.py`: security `low`
selected/tried/matched one candidate, queued Dalfox, and produced one potential
Dalfox result (`268ed4af87f0a379d83000fd`, 27 requests, 9 Dalfox gateway requests).
`impossible` selected/tried one, matched zero, and ran no Dalfox
(`06aa9684126eada5d5cf4b4f`, 16 requests). Session and CSRF values were absent
from output and artifacts. Dalfox output remains potential; browser execution and
operator reproduction are still required for a final XSS verdict.

After this change: focused tests, `make check` (vet + race), build, the 67-case
labelled benchmark (67/67), and seven-app curriculum passed. Curriculum summary:
`20261101T154830-curriculum`; all seven seeds reached and every scan remained
partial. Source checkpoint `c55824c`. No external target ran.

## 2026-11-01 — per-request token binding for Dalfox

Gateway now accepts an ephemeral binding for the exact same-origin target route,
selected parameter, token source and token field. Before each matching Dalfox GET,
Anubis fetches a fresh token through its own scoped fetcher and inserts it into the
request. Token source and target requests both consume the global/tool budgets; a
refresh failure stops the tool. Tests cover distinct tokens on successive requests,
parameter preservation, scope/input rejection, accounting and redaction.

Full loopback harness `scripts/train-token-dalfox.py` produced scan
`a30b972191405fb26bb3c0e7`: 27 requests, 9 Dalfox/tool requests including token
preflights, one parameter lead and one potential Dalfox candidate. Session and
observed CSRF values did not appear in CLI output or artifacts. Important limit:
DVWA's `/security.php` supplied a live dynamic token, but the XSS endpoint at
security level `low` does not enforce it; a unit test proves replacement reaches
each target request. This does not claim CSRF enforcement integration coverage.

After this change, targeted tests, full `make check` (vet + race suite), `make build`,
67-case benchmark and seven-app curriculum passed. Curriculum
`20261101T153450-curriculum` reached all seven seeds; all scans remain partial. No
external target was scanned. Next: evaluate reviewed SecLists XSS/SQLi candidate
corpora and continue the explicit-scope operational gates.

## 2026-11-01 — SecLists corpus policy clarified

Architecture now explicitly defines SecLists as a curated, vulnerability-class
source rather than a global payload dump: reviewed LFI subsets require a bounded
operator-selected parameter and marker; XSS candidates must go through Dalfox;
SQLi should prefer sqlmap's own deterministic payload strategy and exclude generic
write, stacked-statement, and time-delay candidates. Every new list requires an
immutable commit/path/hash, attribution, hard limits, request-budget accounting,
and positive/patched lab controls. Credential brute-force lists remain out of scope.
The next implementation task remains evaluation of a low-impact XSS corpus and
its paired verifier/control lessons.

## 2026-11-01 — authenticated POST XSS pair on VulnNodeApp

Added `scripts/train-vulnnode-xss-pair.py`. The local fixture login then manually
confirmed raw `<svg/onload=alert(1)>` reflection on `/reflected-xss` and sanitizer
output on `/xss-exercise`. A 1 rps Anubis scan with only those two POST actions
authorized completed 46 requests: one potential reflection lead on the raw endpoint,
zero on the control, and no session-cookie leak. Scan
`a61c80965874f96314b31852`; details in the [lab matrix](lab-coverage-matrix.md).

The run exposed inaccurate surface metadata: an explicitly authorized, scheduled
POST form was shown as ineligible under the GET-only profile. Surface accounting now
marks only unambiguous, authorized POST forms (or fully specified explicit POSTs) as
eligible; a regression test covers it. This does not imply all inputs on the form
were tested. The harness also asserts these two surfaces eligible and the unrelated
profile-update POST ineligible. Final scan `a61c80965874f96314b31852`: 46 requests,
one lead, zero filtered-control leads, 2 eligible and 1 skipped POST form.

After this code change, `make check` (go vet + full race suite), `make build`, and
the 67-case benchmark passed (15/0/0/38 verified-detector counts; reflection
signals 5/0/0/4; coverage/access 2/0/0/3; synthetic corpus only). The seven-app
curriculum replay `20261101T151951-curriculum` reached all seven seeds; all scans
remain partial. Scan IDs: Juice Shop `3f92c9576d2987cbbdd80006`, DVWA
`f8e080277a02e37d82f44a47`, VulnerableApp `67169bd8b82d4fad01e02ec5`, WebGoat
`92d16ef8d7c08fc64837bb28`, WebWolf `b2ee085ffd6eb7b8e18a6b81`, bWAPP
`588bcc8ff83f0e47c6566028`, VulnNodeApp `1022f39ff64ad83ef27ac208`. The
VulnNodeApp LFI canary reproduced after four selected candidates. Token-aware
Dalfox design remains open; no external assessment was run.

## 2026-11-01 — token-aware parameter fuzzing and DVWA pair

Parameter-value fuzzing now accepts per-request CSRF refresh via
`token_source_url`/`token_field`; every baseline/control/candidate/repeat request
gets a fresh token. Response normalization replaces only that hidden input's value
inside its original raw tag, preserving malformed/raw reflected markup so the
normalizer cannot sanitize away the signal. Synthetic raw-positive and escaped
negative controls pass, including DVWA-style single-quoted self-closing token input.
`verifier: none` supports lead-only calibration. Dalfox+fresh-token is explicitly
rejected because the external tool path cannot refresh the nonce for every request.

Real local DVWA pair passed with one candidate at 1 rps: low scan
`cbe8099b572180dc930b4ea9` had 1 stable lead; impossible scan
`92f6eeaf66dd3c6d095f8da2` fetched a new token for each request and had 0 leads.
Neither claimed verified/potential XSS. New harness:
`python3 scripts/train-parameter-dvwa-xss.py`. Race suite, build, 67-case corpus,
and seven-app curriculum passed; latest summary
`20261101T150947-curriculum`. Remaining: another app-level XSS pair and nonce-aware
Dalfox/gateway support. No external scan was run.

## 2026-11-01 — scoped Dalfox verification for fuzz leads

Extended explicit SecLists parameter-value fuzzing with
`parameter_fuzzing.verifier=dalfox`. A stable HTML response difference now queues
the endpoint and exact selected parameter; Dalfox v3 receives only that selector,
and its traffic remains behind the scoped, rate-limited gateway. If Dalfox is
selected, the unrelated built-in SQLi verifier is skipped; default mode still
selects built-in SQLi. All Dalfox results remain potential and headless execution
is not used. Older Dalfox versions refuse selected-parameter mode instead of
silently broadening it.

Added positive/patched engine tests and `scripts/train-parameter-dalfox.py`.
Authenticated local bWAPP scan `e7724c9b20403a54a35e92b7`: 10 requests total, 5
Dalfox gateway requests, one stable `<` lead and one potential Dalfox candidate on
`firstname`; other query parameters were excluded. Cookie leak checks passed.
Validation: `make check`, `make build`, corpus 67/67, targeted harness, and latest
seven-app curriculum all passed. Curriculum summary:
`20261101T150021-curriculum`; all seeds reached, all results partial. No external
target was scanned. An HTML-escaped response fixture caught and fixed a signature
normalization false lead for raw `<` (tag delimiters are no longer normalized as
input). The synthetic encoded-output negative now passes. Next: pair this verifier
with an app-level patched endpoint and extend parameter-fuzz lessons beyond this
one endpoint.

## 2026-11-01 — pinned SecLists parameter-value fuzzing

Added `parameter-special-chars` from pinned SecLists
`Fuzzing/special-chars.txt` (commit `00f80ec9cc39bed63ee40cf6805a6b1b77e87644`,
SHA-256 `35d0cac8294508c83d31bcdbd263464c78064ea719be4e5a54ce96f4f24d327c`). The
new explicit request-file mode supports one printable ASCII candidate selector,
one scalar GET query parameter and a 1..25 candidate limit. Stable response changes
are observations only and queue the built-in SQLi verifier; the corpus cannot
directly create a vulnerability finding. README, architecture and developer TODO
were updated.

Validation: `make build`, focused `go test ./internal/scan ./internal/wordlists`,
and full `make check` (vet + race suite) passed. Positive and patched engine
fixtures passed. The seven-app curriculum passed at
`anubis-data/training/20261101T053614-curriculum/summary.json`; all seeds reached.
Juice Shop scan `837a71ee5aecb1da914498fe` used 67 requests, selected/tried/matched
one `<` candidate and independently verified SQLi on `q`. A separate apostrophe
candidate run selected/tried 1 with 0 response differences; that is no lead, not a
clean verdict. Other six app outcomes are in the lab matrix. No external target
was touched. Remaining acceptance: broader positive/patched parameter-value
coverage, especially a Dalfox-backed XSS candidate/verifier pair.

Updated 2026-11-01 (seventeenth update of the day). Status: experimental alpha; release
validation incomplete. Developer pengganti: mulai dari [TODO berurutan](developer-todo.md).
Current behavior and measured evidence are detailed in
[hermes.md](hermes.md) (latest session log), [lab coverage matrix](lab-coverage-matrix.md)
and [training continuation](training-continuation.md). Historical logs describe their
own source versions and must not override this board.

## Implemented

- `.DS_Store` exposure check now validates bounded structural fields (allocator
  offsets/size, block table, `DSDB` directory entry, and master block) after the
  `Bud1` magic. Magic-only, out-of-bounds allocator, missing `DSDB`, invalid-page,
  and text decoys are rejected; a structured synthetic positive passes. This is a
  bounded signature check, not a full decoder for Finder records.
- `make build check` passed; corpus 67/67, verified TP/FP/FN/TN 15/0/0/38,
  reflection 5/0/0/4, coverage 2/0/0/3. The seven-app curriculum reached all seeds
  with the latest binary; VulnNodeApp again tried 4 of 12 pinned LFI candidates,
  reproduced the canary, and accounted for 8 untried. See the updated matrix.

- Dotenv file retrieval no longer becomes a `verified/high` vulnerability based only
  on two `KEY=value` lines. Repeated retrieval with a distinct not-found control is
  recorded as an info observation until an operator establishes sensitive live
  values. Positive, redirect-entry, patched-404, HTML-decoy and soft-404 fixtures
  pass; the secret canary stays redacted. This corrects the evidence/impact boundary
  identified in the prior review.
- Validation after this change: `make build check` passed; labelled corpus 63/63,
  verified TP/FP/FN/TN 15/0/0/34, reflection 5/0/0/4, coverage 2/0/0/3. Full
  seven-app rerun reached all seeds, with results in
  `anubis-data/training/20261101T052309-curriculum/summary.json`; VulnNodeApp again
  reproduced the pinned LFI canary after 4/12 selected entries (8 untried). The
  corpus metrics are not real-world accuracy estimates.

- Dalfox v3 explicit GET target mode passes only query parameter names from the
  selected URL and skips parameter discovery. This avoids POST attempts on unrelated
  discovered forms while preserving the bWAPP low positive control: four Dalfox
  candidates, 30 tool requests, zero POST policy denials. The scan remains partial
  at its tool-request allowance. A bWAPP high setting is not a valid negative XSS
  control: a direct response check still returned the raw marker; use an actually
  escaped fixture for patched-control testing. Synthetic escaped HTML fixture
  `7877891317a5e54c17e1032c` was negative (0 Dalfox findings after 30 tool requests).
- When a gateway budget denial cancels an external scanner, stderr now explains
  requests used, the one-third tool allowance, and the preserved-budget reason.
  Escaped-fixture scan `109e56783d0aa972621df515` reached the 30-request cap and
  verified this message end-to-end; the result remains partial.
- SecLists now has a pinned `web-content-common` list alongside the LFI canary
  list. Explicit request-file content discovery sends at most 25 safe GET paths,
  checks two normalized not-found controls, fails closed on unstable soft-404s, ignores
  candidate 404s and normalizes ISO timestamps before comparing responses; route
  differences are endpoint observations only. Juice Shop `/ftp` positive and SPA
  soft-404 `/AdminTools` negative controls passed (`73996d00…` / `9ab0cc19…`).
- Content discovery then ran on all seven local apps with 3 candidates/app. Six
  apps sent 3/3 and found no route difference in that narrow prefix; VulnerableApp
  failed closed on unstable soft-404 controls (0 sent, 3 untried). Twelve of fifteen
  matching list entries were limited, so these runs do not imply missing routes.
  IDs and counters: [lab matrix](lab-coverage-matrix.md); private summary:
  `anubis-data/training/20261101T044355-content-discovery/summary.json`.
- Added pinned SecLists `burp-parameter-names.txt` and opt-in GET
  parameter discovery (exact-name or substring, 1..25 names, stable repeated
  baseline/candidate, action and sensitive-name filter). Stable differences enter
  built-in SQLi/reflection verification; leads themselves remain observations.
  Juice Shop `q` on `/rest/products/search` yielded one stable lead and one verified
  SQLi via existing error/control/repeat logic. Run `5fda199390284a099a755298`;
  seven-app summary `20261101T050919-parameter-discovery` (replay after semantic-filter audit). Six app roots showed no
  difference for only three selected `Search` names each; this is narrow coverage,
  not evidence of absent parameters.
- Authenticated follow-up covers DVWA SQLi `id` with `Submit=Submit` and benign
  `id=1`, bWAPP SQLi `title`, and VulnNodeApp SQLi `id` with `default=English` and
  `id=1`. All three produced a stable parameter observation and one built-in SQLi
  verified result; temporary fixture cookies passed leak checks. Summary:
  `20261101T050855-auth-parameter-discovery` (latest replay; all three positives reconfirmed). WebWolf and VulnerableApp
  still need endpoint-specific controls; WebGoat has a paired SQLi lesson documented below.

- Local WebWolf callback receiver passed a unique-nonce control: one host-originated
  GET to `/WebWolf/landing/{nonce}` returned 200, authenticated `/WebWolf/requests`
  displayed it, and an unsubmitted nonce control was absent. Summary:
  `20261101T052109-webwolf-callback`. This proves the local receiver only; it does
  not prove target-originated SSRF or Anubis OAST integration. WebGoat SSRF Task2 was
  source-inspected and only accepts exact `http://ifconfig.pro`; it was not run against
  that external host. No public provider was contacted.

- WebGoat has a paired endpoint-specific SQLi lesson: authenticated POST to
  `/WebGoat/SqlInjection/attack2` (read-only SELECT) yields a truthy/falsy signal;
  `/WebGoat/SqlInjectionMitigations/attack10a` is the PreparedStatement control.
  Latest run: 22 requests (1 crawl, 21 verify), one SQLi `potential` on the vulnerable
  lesson, zero SQLi findings on the patched control, curl PoC and cookie-leak checks
  passed. Summary: `20261101T051614-webgoat-sqli`; scan `433c4c0b082f871132e9c269`.

- Parameter-name safety filter now splits camelCase/acronyms and underscore/hyphen
  names into semantic tokens, while retaining a conservative check for compact
  compounds. Full pinned-list audit (6,453 entries) restored nine harmless substring
  collisions (`Profile`, `ProfileField`, `ProfileForm`, `author`, `authorID`,
  `authorName`, `profile`, `profileId`, `strProfileData`) and introduced no new
  rejections. Alias and harmful-compound fixtures pass. Authenticated DVWA/bWAPP/
  VulnNodeApp controls reconfirmed; seven-app replay retained Juice Shop `q` positive.
  Summary paths and IDs: [lab matrix](lab-coverage-matrix.md).

- Local deterministic Go CLI, SQLite schema 4, Markdown/JSON evidence and read-only
  localhost reader. Runtime has no LLM dependency.
- Scope/OOS, DNS pinning, exact-origin sessions, rate/concurrency limits, bounded
  retries and total request budget with verifier reserve and per-stage/tool counts.
- Gateway budget exhaustion cancels the active scanner subprocess, preventing
  repeated denied requests after its tool allowance is spent.
- Manual headers and Netscape cookies, runtime secret redaction, scoped HTTP/HTTPS
  tool gateway. Login and session-cookie renewal remain operator responsibilities.
- Explicit POST-only JSON API routes can be supplied with `--request-file`. A
  successful explicit non-GET request suppresses the misleading seed-GET 405
  coverage issue for that exact path; the 405 endpoint is still recorded.
- HTML/forms/static JS discovery including clicked submit controls, opt-in
  robots/sitemaps, explicit GET/POST request files and exact POST form-action
  authorization. Sensitive forms stay manual.
- POST safety: action shared by multiple discovered forms is a coverage gap and is
  never auto-submitted. External-tool POSTs require a unique non-sensitive
  discovered form, operator-authorized exact action, urlencoded body, and only
  known field names; gateway rejects unknown fields. bWAPP XSS POST low/high
  retests yielded 2/0 potentials with no automatic POST replay.
- Fresh form nonce preflight for selected requests; typed sequential workflows
  with assertions, bounded extraction (`input:` and `json:` dotted paths), encoded
  interpolation including JSON string values, and post-interpolation header/scope
  revalidation. Failed workflows stop; POST is not automatically retried; extracted
  values become runtime secrets. Explicit request files now probe top-level scalar
  JSON POST fields, parse JSON reflection as potential, and preserve JSON shape for
  bounded error-based/boolean SQLi controls; synthetic positive replay and curl PoC
  tests pass. No automatic API-form discovery, nested scalar traversal or multipart.
- Built-in detection: verified Git (`HEAD`, `config`, `logs/HEAD`), `.DS_Store`,
  `.htpasswd`, and PEM private-key disclosure; source-map retrieval is an observation;
  parameter-controlled open redirect and error-based SQL injection are verified;
  unescaped HTML reflection and boolean SQL differential stay potential; static JS
  credential/sink checks are observations.
  Dotenv-formatted `.env`/`.env.local`/`.env.production` retrieval is an info
  observation until sensitive live values are manually established.
- Managed Katana/Nuclei/Dalfox/Semgrep/sqlmap/Interactsh toolchain paths. Detection-only
  GET sqlmap is opt-in. Tool presence and template versions vary by data home: inspect
  doctor.
- Dalfox adapter handles managed v2/v3 CLI/output versions; explicit scoped
  `--dalfox-target` can independently generate XSS candidates even if built-in
  reflection did not. Findings remain potential and carry a curl PoC from the tool's
  in-scope payload URL. Dalfox v3 installation and bWAPP positive/patched controls
  passed. Nuclei v3.11.1 is installed in this data-home with a 14,126-file,
  73 MB hash-locked template snapshot; the adapter selects HTTP templates only.
  A DVWA login-path run reached its
  bounded Nuclei allowance and was partial; 15 attempted POSTs were blocked by
  the gateway. A second bounded Juice Shop run reached 100 Nuclei requests plus
  9 built-in checks; 27 POST, 2 HEAD, and one out-of-scope CONNECT were blocked
  before upstream. `--skip-nuclei` is available to reserve tool budget for a
  targeted verifier, and the downstream phase plan now omits tools with no
  runnable candidates. The exact `owasp-juice-shop-detect` ID matched Juice Shop
  in one Nuclei request and did not match DVWA in one request. A selected `git-config`
  template also matched a synthetic exposed-config fixture and did not match its
  patched 404 control (one request each); Nuclei findings remain potential. This
  validates the adapter on one fixture pair, not vulnerability-template accuracy
  across the deployed apps.
- Semgrep's per-rule timeout is now 10 seconds (up from its 5-second default) with
  the adapter's existing 3-minute subprocess ceiling. Fresh-home Juice Shop scan
  completed with zero Semgrep errors; Semgrep skipped one bundle >1 MiB. A synthetic
  JS flow fixture produced one potential on `location.hash -> innerHTML` and no
  finding when sanitized by DOMPurify. Both results remain bounded static coverage,
  not runtime XSS confirmation.
  A manual 2 MB Semgrep cap made a 1.24 MiB bundle return a parser error after
  8.58 seconds, so the default large-file skip remains explicit coverage debt.
- Evidence IDs and method/context-aware correlation without automatic promotion;
  fair origin queue, adapter quotas, repeated-issue summaries.
- Sanitized per-batch GET frontier checkpoints and builtin-only continuation into
  a new scan; optional per-run static discovery cache. Schema 2 to 3 migration
  preserves endpoint records and method/context separation.
- Disclosure signature/control/confirmation checks; static JS credential
  observations; access/login/database failure coverage gates. Source maps are
  observations, not verified vulnerabilities.
- Outbound OAST listener with explicit provider selection and private payload/event
  artifacts. Real callback correlation has still not been validated.

## Current verification

Build, vet and race tests pass. Labelled corpus: 63/63 cases; verified TP/FP/FN/TN
17/0/0/32, reflection 5/0/0/4, coverage gates 2/0/0/3. These are corpus metrics, not
real-world accuracy estimates.

All seven applications are running. Latest full curriculum (built-in engine only,
rerun 2026-11-01 after Dalfox scoping and budget-error changes) reached all seven:
Juice Shop 63/30 (1 verified, 10 observations), VulnerableApp 69/60 (4 observations),
DVWA low 117/54 (2 verified, 1 potential, 56 observations), VulnNodeApp 258/25
(2 verified, 2 potential including canary path traversal), bWAPP 101/60
(4 potential, 21 observations), WebGoat 38/12 (7 observations), and WebWolf 38/11
(9 observations). All scans are partial. Per-module expected-versus-observed detail
and scan IDs: [lab coverage matrix](lab-coverage-matrix.md). Latest raw summary is
under ignored `anubis-data/training/20261101T041050-curriculum/`. The dedicated
DVWA impossible control remains from `20261101T014128-curriculum/`.

Historical real-target integration check (private program) is not current readiness
evidence: it used an incomplete wildcard scope and the operator's full 9-entry
scope list is still unverified. Do not resume external assessment until that list
is explicitly checked and recorded.

GET continuation and a dedicated kill/restart fixture passed. Latest JSON-workflow
continuation passed `make build check`, 63-case corpus and VulnerableApp rerun
(69 requests, 60 endpoints, 4 observations, partial; API JSON lessons still not
reached). A follow-up local API lesson then exercised VulnerableApp Authentication
LEVEL_8 POST (HTTP 200 JSON; scan `b523d9ceb8148a534e9ad859`) and LEVEL_9 secure
generic-error control (two username variants, 0 findings; scan
`2784465e9d90e538d0ceb271`). The earlier “API not reached” statement refers to
the seven-app curriculum; these are targeted follow-up scans, not full lesson
coverage. A regression check for expected GET 405 plus successful explicit POST
passed. Details are in `docs/hermes.md` and the [lab matrix](lab-coverage-matrix.md).

Targeted follow-up also exercised bWAPP POST XSS low/high controls and VulnNodeApp
JSON POST parsing. Request-file POST and crawler-discovered submission of the same
exact action were duplicating XSS candidates; crawler now suppresses its replay
when that action already has an explicit POST request. bWAPP low dropped from 4
duplicate potentials to 2 unique input candidates, and the high session remained
at 0. VulnNodeApp JSON blind-SQLi route accepted the explicit JSON request but
returned no repeatable database-error or boolean differential; this is an
inconclusive blind-SQLi coverage gap, not a negative security claim.

## Latest continuation (2026-11-01)

Added an explicit, operator-provided path traversal canary check for GET and
urlencoded/JSON scalar request fields. It compares against the exact baseline,
requires the marker twice with a stable status, and records only a sanitized
potential finding (marker contents are not persisted). It does not generate file
paths or scan all discovered parameters. `make build check` passed, including the
race suite. VulnNodeApp fixture scan `73ce3c0a460a1ce1806e262b` completed with 256
requests, 25 endpoints, 9 input surfaces, 58 observations, 3 potential and 2
verified findings; the explicit OS metadata marker was detected. This proves the
canary control only; impact review remains manual. Raw artifacts are ignored under
`anubis-data/training/20261101T013126-curriculum/summary.json`.

SecLists manager and its first scanner integration are implemented for one curated
LFI list. Request-file selects endpoint, parameter, candidate substring, marker and
1..25 candidate limit. The verifier reads only a pinned, installed, hash-checked
list; it deduplicates in source order, skips encoded/obfuscated variants, repeats a
marker-positive candidate once, then stops. The explicitly tested parameter is
not sent through a second generic probe. Global scope/rate/request budgets apply.
Result JSON and CLI/Markdown summaries record source hash and input/dedup/filter/
selected/tried/untried/limited/match/stop counts without storing marker contents.
Wordlist entries are scheduled round-robin, one candidate per job per round; a
regression test confirms the order A1,B1,A2,B2. Full seven-app curriculum
`20261101T020856-curriculum` passed; VulnNodeApp scan
`083846c50a9606a9d0c8bac6` tried 4 of 12 selected candidates, had 4 additional
matching entries capped and 8 selected entries untried after reproducing one marker.
The finding stayed potential; duplicate reflection candidate count dropped from 3
to 2 when the tested parameter was skipped. Patched negative, deterministic-order,
budget-stop and scan-cancellation accounting tests pass. `make build check`, race
suite and 63-case corpus pass.
See [architecture](architecture.md#wordlist-and-payload-provenance),
[lab matrix](lab-coverage-matrix.md), and [TODO](developer-todo.md).
Source checkpoint: `5d1334f` (round-robin wordlist scheduling); earlier related
checkpoints: `cb92a72`, `76b7db5`, `189c4a5`, `7f04a75`, `f50bce1`.

## Next work and acceptance gates

1. Confirm the full private program scope list, then rerun the integration check with an
   explicit `--targets-file` rather than a wildcard, and keep 1 rps.
2. Exercise real outbound OAST events with an operator-selected provider and add
   request correlation before claiming SSRF or blind-injection verification.
3. Prove browser proxy containment and execution controls before enabling automatic
   browser XSS verification. Potential findings stay potential in the meantime.
4. Continue method-aware lab training: explicit VulnerableApp POST transport is
   demonstrated, but API discovery and username-enumeration detection are open. Add
   nested JSON and multipart support only with safe controls.
5. Measure fresh-host installation, libc/Python compatibility and resource use for
   release packaging. Managed install success here is not portability evidence.
6. Design complete stage-artifact fingerprints if tool-stage resume is needed.
   Current resume is GET frontier continuation, not a full scan restart engine.

No automatic login, session-cookie renewal, multi-role BAC/business logic,
full-repository SAST or general CSRF effect verifier. JSON/multipart workflow body
interpolation is unsupported. Tool gateway is not an OS egress sandbox. Training
has not exhausted every lesson in the deployed apps. Read [handoff](handoff.md)
before continuing; update this board and create a local source checkpoint after
validated changes. Do not publish private evidence or push without a request.

## Follow-up after method/API lesson (2026-11-01)

The targeted bWAPP SQL Injection GET/Search and POST/Search low lessons each
produced one built-in verified finding after a database signature, same-type benign
control, and repeat. Both lessons at fixture security level `high` produced 0
verified/potential findings. Managed sqlmap reached its 33-request allowance; the gateway denied one
request and canceled the subprocess. Before that change it continued making 1,842
denied proxy attempts. sqlmap did not produce an independent match before budget;
do not count it as corroborating evidence. Scan IDs and partial-coverage reasons:
[lab matrix](lab-coverage-matrix.md). The bWAPP session fixture was restored to low.

Validation after the change: gateway/CLI tests passed; build/check and the full
seven-app curriculum are recorded in the latest [Hermes entry](hermes.md). Targeted
artifacts remain ignored in `anubis-data/artifacts/`.

Dalfox v3.2.4 was then installed through the managed checksum sidecar. Its JSONL
output parser and CLI options now support v3; `--dalfox-target` adds an explicit
scoped path independent of built-in candidate generation. bWAPP low returned 4
additional Dalfox potential records; high explicit control returned none.
`make build check` and the 63-case corpus passed again. Details and tool request accounting
are in [Hermes](hermes.md) and [matrix](lab-coverage-matrix.md).

## Juice Shop explicit login POST control (2026-11-01)

An explicit JSON POST to `/rest/user/login` with dummy invalid credentials
returned HTTP 401. Scan `7e8569d79ac99d4c5637d88a` recorded the access gap and did
not mutate/probe the body after denial. No account or application data was changed.
This validates access-gate handling only; authenticated writes and login-abuse
detection remain open.

## 2026-11-02 — managed WPScan integration

Added optional `--wpscan` and `--wpscan-apikey` (`WPSCAN_API_TOKEN` fallback). The
official Ruby gem installs under Anubis's user data directory without sudo, is
version/probe checked and package-hash pinned; the local WPScan database is
updated with managed install/update. Per-scan selection is limited to at most five
observed concrete origins from explicit non-wildcard scope. WPScan runs passive,
single-threaded and through the target gateway with shared rate/request budgets,
short timeouts and zero retries. API lookups are opt-in and run outside the target
gateway; docs explicitly describe component/version disclosure, quota and upstream
license caveat. Runtime API tokens are scrubbed from outputs. Current adapter does
not forward Anubis cookies/headers or authenticated state. Advisories map to
`potential`, component/version evidence to `observation`.

Local proof: WPScan 4.2.0 against the loopback WordPress-shaped fixture; scan
`f59813f85f84d22b87ebb21c` completed with 5 WPScan target requests (16 total), 4
observations, zero potentials, and no API key/external vulnerability lookup. This
checks installation, database availability, scope/gateway and JSON parsing, not
WPScan advisory accuracy or real WordPress coverage. API-key path is covered with
unit-level argument/parser/redaction logic; a real token must be supplied by the
operator before an API integration run.

Nuclei review: current integration uses managed hash-locked HTTP templates, OAST
disabled, intrusive/DOS/fuzz/bruteforce tags excluded, and the same request gateway
and phase cap. Exact `--nuclei-template-id` is available for targeted fast checks;
broad runs can exhaust the bounded Nuclei allocation and become partial. Current
template findings remain `potential`. WPScan and Nuclei remain separate optional
stages with explicit evidence and provenance.
