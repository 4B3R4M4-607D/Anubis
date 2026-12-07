# Anubis

Anubis is a local web vulnerability scanner for authorized assessments. It
combines scoped crawling, bounded verification, evidence capture, and optional
managed tools.

**Current status: supervised beta.** Scoped HTTP scanning, labelled regression
labs, managed tool installation/update, SQLite storage, Markdown evidence, a
localhost reader, TLS trust controls and an end-to-end OAST pipeline are
implemented. It is approved for **supervised, authorized greybox testing**; it is
not approved for unattended operation, for "verified XSS" claims, or for
distribution as a service. Read [readiness](docs/readiness.md) for the go/no-go
matrix and the exact gaps, and [operations](docs/operations.md) for the runbook.
Runtime uses no LLM/API calls; authentication tokens supplied by an operator are
independent of the zero-AI-token design.

Start with the [quick start](docs/quickstart.md), review the
[operator runbook](docs/operations.md), and check the
[current release](https://github.com/4B3R4M4-607D/Anubis/releases/tag/v0.2.0-beta.4).
The [progress log](docs/progress.md) and
[workflow guide](docs/provenance-workflow-resume.md) cover development details.
The earlier [post-Hermes review](docs/review-next-plan.md) is historical planning;
use current CLI help and progress for feature availability.

## Documentation and developer entrypoint

| Document | Purpose |
| --- | --- |
| [Quick start](docs/quickstart.md) | Fresh install, single/wildcard scans, optional WPScan, and Docker lab shutdown |
| [Approved design](docs/anubis-plan.md) | Product decisions and intended V0 scope |
| [Architecture](docs/architecture.md) | Code map, request boundaries, verdicts and persistence |
| [Workflow and recovery guide](docs/provenance-workflow-resume.md) | Workflow JSON, evidence IDs, GET resume, cache and measured validation |
| [Current progress](docs/progress.md) | Completed work, active batch, known gaps and next tasks |
| [Developer handoff](docs/handoff.md) | Setup, lab access, constraints and continuation instructions |
| [Developer TODO](docs/developer-todo.md) | Ordered takeover checklist, priorities and acceptance criteria |
| [Checkpoints](docs/checkpoints.md) | Source checkpoints, evidence references and verification workflow |
| [Implementation history](docs/implementation-status.md) | Earlier milestones and measured integration results |
| [Labelled labs](docs/labs.md) | Benchmark interpretation and reproducible detector cases |
| [Scanner comparison](docs/comparative-benchmark-2026-11-02.md) | Bounded local comparison with Nikto and Wapiti; findings and limitations |
| [Docker labs](docs/docker-lab-todo.md) | Deploy/rebuild instructions, ports and fixture accounts |
| [Operator runbook](docs/operations.md) | Scope, sessions, TLS, budgets, OAST, result reading, stop conditions |
| [Readiness assessment](docs/readiness.md) | Go/no-go by engagement type, proven gates, known gaps |
| [External scope gate](docs/scope-validation.md) | Private scope review and offline candidate preflight before a real-target pilot |

Start a handoff with `docs/handoff.md` and `docs/progress.md`. Development
checkpoints use local Git commits. Runtime evidence and private inputs are
deliberately excluded from Git and require a separate private transfer.

## Build

Initial target: Debian/Ubuntu/Kali Linux x86_64. Building requires Go 1.24+ and a C
compiler for the bundled SQLite driver. Running the resulting binary requires
neither a compiler nor the `sqlite3` command, and does not request sudo. This build
links to the host libc; compatibility with older distributions needs release testing.

```sh
make build
./bin/anubis version
./bin/anubis --home ./anubis-data init
./bin/anubis --home ./anubis-data doctor
./bin/anubis --home ./anubis-data scans list
```

Without `--home`, Anubis uses `ANUBIS_HOME`, then
`$XDG_DATA_HOME/anubis`, then `~/.local/share/anubis`. Keep global flags before the
command. Directories use private permissions when created; existing directory
permissions are not changed.

Engagement data (database, reports, logs and wordlists) follows `--home` or
`ANUBIS_HOME`. Managed executables, language environments and Nuclei templates
are shared across those data homes at `$XDG_DATA_HOME/anubis/tools` (default
`~/.local/share/anubis/tools`). Set `ANUBIS_TOOL_HOME` to an absolute path to
choose a different shared store. Scans pin the installed version and digest, then
execute directly from its immutable version directory; they do not create a
per-scan binary snapshot. Existing tool directories inside custom data homes are
left untouched and are no longer selected by default.

### Operational readiness gate

```sh
make verify          # scripts/verify-readiness.sh
```

### Distribution

The current public candidate is `0.2.0-beta.4` for supervised, authorized
Linux/amd64 use. See [release notes](docs/release-notes-0.2.0-beta.4.md) for
installation, verified gates, and limits.

```sh
make release                     # dist/anubis_<version>_linux_amd64.tar.gz + SHA256SUMS
sha256sum -c dist/SHA256SUMS
```

The tarball contains the binary, `README.md`, `LICENSE` and `VERSION`. The binary
is stamped with version, commit and build date (`anubis version`, `anubis version
--json`), built with `-trimpath`, and runs from any directory with a user-local
data home:

```sh
mkdir -p ~/opt/anubis && tar -C ~/opt/anubis -xzf anubis_<version>_linux_amd64.tar.gz
~/opt/anubis/anubis version
~/opt/anubis/anubis --home ~/.local/share/anubis init
```

Releases are linux/amd64 and unsigned; CGO is required for the bundled SQLite
driver, so other architectures need their own C toolchain. No sudo is used at any
point. Treat a distributed binary as a tool an operator runs under supervision
(see [readiness](docs/readiness.md)).

The [license](LICENSE) includes an additional authorized-use condition; it is
not the unmodified MIT license.

`make verify` is the single command to run before handing a build to an operator.
It builds, runs `go vet` plus the full race suite, runs the labelled corpus
benchmark (must report `0 failed`), checks that the managed data home still detects
Semgrep and DOM SAST, exercises checkpoint/resume isolation, and replays the two
managed-tool fixture pairs: the classic-script DOM SAST fallback and the OAST
collection/correlation pipeline. Every scan it starts is loopback-only, and it
contacts no public OAST provider. It proves the gates, not that a target is secure:
lab scans remain `partial` by design.

## Scope diagnostics

This command evaluates rules locally and makes no network requests:

```sh
./bin/anubis scope check \
  --include '*.example.com' \
  --exclude admin.example.com \
  https://example.com https://api.example.com https://admin.example.com

./bin/anubis scope check \
  --targets-file targets.txt \
  --oos-file excluded.txt \
  https://api.example.com

./bin/anubis scope check \
  --targets-file targets.txt --oos-file excluded.txt \
  --check-file pilot-candidates.txt --require-all   # offline batch gate
```

- A plain domain includes only that hostname, across HTTP(S) ports.
- A wildcard includes its root domain and all subdomains.
- A URL rule restricts the origin and path subtree; query/fragment are not allowed
  in rules. Candidate URLs may contain query parameters.
- Exclusions always win; URL paths are case-sensitive.
- Use ASCII/punycode hostnames. Ambiguous path encodings and dot segments fail closed.
- File input accepts one rule per line, blank lines, and full-line `#` comments.

The HTTP request boundary checks scope and pins each dial to a validated public
IP. Redirects are not automatically followed. `--allow-private` permits explicitly
scoped local lab targets. Scope matching alone is not a kernel egress firewall.

## Run the labelled labs

```sh
./bin/anubis --home ./anubis-data lab benchmark
./bin/anubis --home ./anubis-data lab test
./bin/anubis --home ./anubis-data lab test --patched
./bin/anubis lab cases
./bin/anubis lab serve --case redirect-allowlist
```

`lab benchmark` runs 69 independent scenarios without sockets. It reports
TP/FP/FN/TN for Git/file/source disclosure verification, separately for HTML
reflection signals, API JSON echo observations, and access/availability coverage
gates. API echoes remain informational and do not count as vulnerabilities. These
metrics describe this synthetic corpus only, not general scanner accuracy.
`lab serve` can expose an individual fixture on loopback for manual or
external-tool tests. Details: [docs/labs.md](docs/labs.md).

The local Docker application curriculum and per-scanner resource profile run with
`python3 scripts/train-seven.py`. Its ignored summary records request counts by
stage, wall/CPU time, peak RSS, process block I/O, and per-app data-home size.
Resource sampling uses Linux procfs and measures the Anubis process, not lab
containers or whole-host usage. Current baseline details are in
[docs/lab-coverage-matrix.md](docs/lab-coverage-matrix.md).

The integrated managed-tool replay is `python3 scripts/train-tools-seven.py`. It
uses the loopback Docker apps only, one thread, 1 request/second and a 90-request
cap per app, with tool/template updates disabled. Katana, Nuclei, Dalfox, Semgrep,
and DOM SAST run through the normal scan plan; the summary records their actual
stage/tool runs and cookie-redaction checks. Earlier managed-lab runs used a
single bundled Git HEAD fallback and did not represent broad Nuclei-template
coverage; current Anubis skips Nuclei when the managed snapshot is absent. Install
the snapshot for broad Nuclei lab training. It may take several minutes, and partial
results are expected under these bounds. See the latest run in the lab matrix.

Curated SecLists wordlists are installed only when explicitly requested. LFI canary,
content-path, parameter-name, and XSS candidate checks require explicit request-file
entries; they do not run automatically during a normal crawl:

```sh
./bin/anubis --home ./anubis-data wordlists list
./bin/anubis --home ./anubis-data wordlists install lfi-path-test
./bin/anubis --home ./anubis-data wordlists verify lfi-path-test
./bin/anubis --home ./anubis-data wordlists install web-content-common
./bin/anubis --home ./anubis-data wordlists verify web-content-common
./bin/anubis --home ./anubis-data wordlists install web-parameter-names
./bin/anubis --home ./anubis-data wordlists verify web-parameter-names
./bin/anubis --home ./anubis-data wordlists install xss-polyglot-ultimate
./bin/anubis --home ./anubis-data wordlists verify xss-polyglot-ultimate
```

Installation is user-local, requires no sudo, verifies the pinned SHA-256 and
stores the upstream MIT notice. `wordlists update` re-fetches the same pinned
manifest version; a newer upstream revision requires a reviewed Anubis manifest
change. A list is sent to a target only when an operator selects a supported check
in a request file.

## Scan and read evidence

Put command flags before targets:

```sh
# Terminal 1: local synthetic application
./bin/anubis lab serve

# Terminal 2: bounded HTTP scan; no external tool installation or execution
./bin/anubis --home ./anubis-data scan --builtin-only --no-update \
  --allow-private --threads 2 --rate 5 --max-pages 20 --max-requests 100 \
  --exclude http://127.0.0.1:38108/excluded http://127.0.0.1:38108

# Local report reader in a separate process
./bin/anubis --home ./anubis-data serve
```

UI: `http://127.0.0.1:6969`. The three Markdown files, `result.json`, and tool logs
are under `<data>/artifacts/<scan-id>/`. SQLite preserves results until removed
by the operator. Scope and measured request/retry counts are persisted. A failed or
missing capability makes coverage partial; absence of a finding does not mean safe.

Anubis assists the operator. Its curl reproductions are evidence drafts; the
pentester reproduces findings, decides impact, takes screenshots when required,
and writes/submits the final report. No screenshot or report submission is automated.

## What the built-in checks verify

Verified (signature + control + repeated identical response): Git `.git/HEAD`,
`.git/config` and `.git/logs/HEAD` disclosure, `.DS_Store` disclosure,
`.htpasswd` hash files, PEM private keys at `/id_rsa`, parameter-controlled
external redirects, and error-based SQL injection. A dotenv-formatted `.env`,
`.env.local` or `.env.production` that is repeatedly retrieved is an observation
until an operator confirms that it contains sensitive, live values. Disclosed
bodies are never quoted into evidence because a leaked file may itself contain
credentials; source-map observations report only a source count. When a verified
map contains inline JavaScript, bounded `sourcesContent` entries are analyzed
locally by Semgrep; source code is omitted from reports and tool-audit output. SQL
driver messages are never reproduced.

Error-based SQL injection is verified only when a single-quote suffix produces a
concrete driver signature (MySQL/MariaDB, PostgreSQL, MSSQL, Oracle, SQLite,
Sequelize, PDO, Hibernate, Django) that the original value and a type-preserving
control did not produce, repeated identically on a second request. A block page
(4xx) is never accepted as evidence, and a body that already reports a database
error is not used as a baseline. Boolean differential detection (`AND 1=1` versus
`AND 1=2` with a stable repeat and a baseline-matching truthy arm) stays
`potential`: application logic produces the same shape.

Potential: unescaped HTML reflection (execution unverified, so never reported as
XSS), boolean-based SQL injection differentials. Observations: cookie/header
hygiene, static JavaScript sinks, and static JavaScript credential patterns (AWS
key id, Google API credential, Stripe live credential, Slack token, private key
block) with only a masked prefix in evidence.

Coverage gates: an HTTP 200 page containing a login form, a body reporting a
database connection failure, HTTP 401/403, or a non-2xx seed URL records an
access/availability/coverage gap. Those gaps mark the scan `partial`; they are not
vulnerabilities and an empty finding list never implies a clean application.

TLS verification uses the system roots. For a private PKI add
`--tls-ca private/root-ca.pem` (replaces the root store for that scan); for a
deliberately unverified peer use `--tls-insecure`. Both apply to every request,
including tool egress through the gateway, and both are recorded in `result.json`
(`tls_custom_ca` / `tls_verification_disabled`) plus a `tls` issue. Without either
flag an untrusted peer fails closed: zero endpoints and a `fetch` coverage issue.

For pipelines, `--fail-on none|verified|any` exits non-zero after persisting the
results when the finding class is reached (observations never trip it).

When `--max-requests N` is set, the total budget has classes (`crawl`, `verify`,
`tool`) and a reserved verifier tail, so discovery traffic cannot consume every
request before built-in checks run. Without that flag request count is unlimited.
The summary prints `Requests by stage: crawl=… verify=…`; `verify=0` means
verification never executed.

## Authenticated requests

Explicit form requests can be supplied using `--request-file private/requests.json`:

```json
[
  {"url":"http://127.0.0.1:38107/blind-sqli","method":"POST",
   "headers":{"Content-Type":["application/x-www-form-urlencoded"]},
   "body":"username=labuser"}
]
```

These requests require normal target scope and route policy. POST requests are
not automatically retried after network/rate errors. Urlencoded fields receive
bounded reflection probes: HTML echoes remain potential leads, while JSON/non-HTML
echoes are observations. `--post-form URL`
authorizes automatic submission only when Anubis discovers one non-sensitive POST
form for that action. If multiple forms share an action, none is auto-submitted;
use one exact `--request-file` body instead. External-tool POSTs are constrained
to the discovered form's urlencoded field names; unknown fields, ambiguous actions,
and credential/token forms are blocked. This is not general login bypass or CSRF
verification. Request files can contain secrets: keep them private.

For explicitly selected POST requests with `Content-Type: application/json`,
Anubis walks nested objects and arrays to scalar leaves and probes each one
independently using an RFC 6901 JSON Pointer. Sibling values and numeric precision
are preserved. Work is capped at 16 scalar inputs and 8 pointer levels; sensitive
fields and nulls are skipped, and hitting a cap creates a coverage issue. Values
under credential/token-like fields are removed from generated curl evidence even
when they are siblings to the input being tested. Short values are masked
structurally so common one-character values are not globally replaced; longer
values also join the runtime scrubber. A reflected value in a JSON response is an
informational API-input echo, not a vulnerability candidate. A raw marker reflected
in an HTML response remains **potential** for operator review. The engine also performs bounded single-quote/error and
boolean-differential SQLi controls on these scalars. A repeated, controlled
database-error signature may produce a verified error-based SQLi; boolean
differentials remain potential. Neither path establishes browser execution or full
injection impact. Generated curl evidence retains the JSON content type and body.

An explicit request can ask for a path traversal canary comparison:

```json
[{"url":"http://127.0.0.1:38107/arbitrary-file-retrieval?filename=DosAndDonts.txt",
  "method":"GET",
  "path_traversal":{"parameter":"filename",
    "payload":"../../../../etc/os-release","marker":"PRETTY_NAME="}}]
```

The request can supply one explicit payload or use a pinned wordlist with an
explicit substring filter and candidate maximum:

```json
{"url":"http://127.0.0.1:38107/arbitrary-file-retrieval?filename=DosAndDonts.txt",
 "method":"GET",
 "path_traversal":{"parameter":"filename","wordlist":"lfi-path-test",
   "candidate_contains":"etc/passwd","max_candidates":12,"marker":"root:x:0:0"}}
```

The list must already be installed and hash-verified under the scan's Anubis data
home. Candidate order follows the pinned list; encoded/evasion entries are skipped.
Each candidate is tried at most twice and the first reproduced marker stops the
list. Global rate and request budgets still apply. Coverage records include list
hash, selected/tried/untried, filtered and limit counts. Markers and response
contents are never copied into evidence. Findings remain **potential** for operator
review. This example is for the local lab; operators must select an authorized
endpoint, parameter, candidate filter, and non-sensitive canary marker.

For GET-only content discovery, select a queryless directory URL and either an
exact entry or a substring-filtered prefix of the pinned SecLists `common.txt` list:

```json
[{
  "url":"http://127.0.0.1:38101/",
  "method":"GET",
  "content_discovery":{"wordlist":"web-content-common",
    "candidate_contains":"ftp","max_candidates":5}
}]
```

Use `candidate_exact` when a lab or operator wants one specific path from the
list; provide exactly one of `candidate_exact` or `candidate_contains`.

Anubis first requests two unique not-found paths. If their normalized responses
differ, discovery stops as ambiguous (for example, a dynamic soft-404). Candidate
paths must be plain relative paths; traversal, encodings, queries and URL syntax are
filtered, as are obvious action routes such as logout, delete, update and checkout.
Responses that differ from the stable not-found controls are added as endpoint
observations only, never as vulnerability findings. Candidate requests are bounded
by `max_candidates` (1..25), plus two not-found controls; the global rate and scan
budget also apply.

Parameter-name discovery is opt-in and requires an explicit GET request. Its URL
may include operator-supplied control query values, which Anubis preserves; a
candidate name already present in that query is skipped. Choose one case-sensitive
substring filter or one exact name. Anubis repeats the baseline and each candidate
request to suppress unstable responses, uses a plain alphanumeric marker unless a
safe `candidate_value` is supplied, and filters sensitive or action-like parameter
names using word boundaries plus a conservative compact-name check. Stable differences become endpoint observations and are passed to built-in
deterministic checks; the wordlist match itself is never a finding. Each candidate
costs two discovery requests, plus verifier traffic under the ordinary budget.
Example for the local Juice Shop lab:

```json
[{
  "url":"http://127.0.0.1:38101/rest/products/search",
  "method":"GET",
  "parameter_discovery":{"wordlist":"web-parameter-names",
    "candidate_exact":"q","max_candidates":1}
}]
```

GET handlers can still perform state changes. Use this only on explicitly
authorized endpoints and session contexts.

For low-impact parameter-value fuzzing, the pinned SecLists
`Fuzzing/special-chars.txt` corpus is available as `parameter-special-chars`.
This opt-in mode accepts only one explicitly named scalar GET parameter, one
printable ASCII candidate filter, and 1..25 candidates. For example, to test only
an apostrophe in a local lab:

```json
[{"url":"http://127.0.0.1:38101/rest/products/search?q=anubis",
  "method":"GET",
  "parameter_fuzzing":{"parameter":"q","wordlist":"parameter-special-chars",
    "candidate_exact":"'","max_candidates":1}}]
```

Each selected candidate is sent once and a stable response difference is repeated.
Differences are observations only; by default Anubis queues its built-in
deterministic SQLi check with controlled probes and controls. No response
difference means the candidate produced no lead, not that the parameter is safe.
Fuzzing is GET-only;
credential brute force, state-changing POST fuzzing, and automatic browser
execution are not part of this mode. Install the pinned corpus first with
`anubis wordlists install parameter-special-chars`.

Token-protected GET forms can combine parameter fuzzing with the request-level
`token_source_url` and `token_field`: Anubis obtains a fresh token before each
baseline/control/candidate request and normalizes that hidden token field when it
compares HTML responses. Set `verifier` to `none` for a lead-only lesson or use the
default/built-in SQLi verifier. Dalfox is also supported: Anubis registers the exact
target route and selected parameter with its gateway, which refreshes the token
through Anubis's scoped fetcher before each matching Dalfox request. Token-source
fetches consume the same global request pool. A refresh failure stops
the active Dalfox process. Requests to the bound route without the selected
parameter exactly once are denied before upstream. Credentials and token values
remain runtime-only.

### SecLists XSS candidate to Dalfox

An opt-in request-file mode uses one pinned SecLists alert-only polyglot as a
bounded reflection lead, then queues only that exact GET parameter for Dalfox.
It requires an explicit scalar query parameter, the reviewed list ID, Dalfox as
the verifier, and `max_candidates: 1`:

```json
[{"url":"https://authorized.example/search?q=baseline",
  "method":"GET",
  "xss_payload_fuzzing":{"parameter":"q",
    "wordlist":"xss-polyglot-ultimate","verifier":"dalfox",
    "max_candidates":1}}]
```

The candidate is sent once and repeated only after raw reflection in an HTML
response. Escaped, non-HTML, truncated, unstable, or baseline-present responses
do not queue Dalfox. A stable reflection is not an XSS finding; Dalfox output
remains `potential` until the operator reproduces it. The mode supports the same
request-level `token_source_url` and `token_field` refresh flow as other explicit
GET fuzzing. Install the reviewed corpus first with
`anubis wordlists install xss-polyglot-ultimate`. Anubis does not launch a browser
for this check.

To send stable HTML response leads to managed Dalfox instead of the built-in SQLi
check, set `"verifier":"dalfox"` in `parameter_fuzzing`. Anubis restricts this
Dalfox run to that exact selected parameter, passes HTTP through its scoped gateway,
and records Dalfox output as potential evidence. Headless/browser execution remains
disabled. The authenticated local bWAPP positive plus constant and HTML-escaped
patched HTML fixtures are covered by the engine test and
`python3 scripts/train-parameter-dalfox.py`; the harness checks
the cookie is absent from CLI output and scan artifacts.
The token-bound route is covered by `python3 scripts/train-token-dalfox.py` and
gateway regression tests. The real DVWA integration uses a live `security.php`
token source with the low-level XSS endpoint (which does not enforce that token);
the test proves request routing, refresh, budgeting and redaction, while the unit
test proves distinct fresh values reach each bound target request.
The authenticated DVWA low/impossible fresh-token signal pair can be replayed with
`python3 scripts/train-parameter-dvwa-xss.py`; it reports stable leads only and
does not claim an XSS verdict.

For a numeric parameter whose arbitrary marker makes the baseline invalid, an
operator can supply a harmless expected value such as `candidate_value: "1"`.
Values are restricted to letters, digits, dot, underscore and hyphen. This value
is only for identifying the parameter; SQLi/XSS payloads still come from the
deterministic verifier.

A selected request can refresh a form nonce with `token_source_url` and
`token_field`. Before each baseline/probe the engine fetches that same-origin,
in-scope page, extracts exactly one matching input, and inserts its fresh value
into the GET query or urlencoded POST body. Example:

```json
[{"url":"http://127.0.0.1:38102/vulnerabilities/xss_r/?name=probe",
  "method":"GET",
  "token_source_url":"http://127.0.0.1:38102/vulnerabilities/xss_r/",
  "token_field":"user_token"}]
```

Nonce preflight uses the normal session, limiter and budget. Token values remain
in memory and join the scrubber. This refreshes a selected form token, not the
login session, and does not by itself verify CSRF exploitability. Ordinary crawl
and external tools do not inherit this request-file-specific nonce policy.

`--skip-katana` skips external crawling for targeted verification runs. Dalfox
now receives built-in reflection candidates rather than every query URL. Nuclei
uses the full managed, hash-locked HTTP template snapshot; Anubis does not filter
templates based on detected target technology. `--nuclei-template-id` is an
operator-requested narrowing option only. Generic and CVE HTTP templates in the
snapshot are included by default. `--skip-nuclei` skips that stage so its requests
remain available to other enabled stages.
External tools share the total request budget, while Anubis preserves room for
built-in checks when `--max-requests` is set. Without that flag, the HTTP request
count is unlimited. `--duration`, `--max-pages`, and `--depth` are also unlimited
unless explicitly supplied. `--max-pages` limits pages fetched by Anubis's own
crawler; `--depth` limits followed link hops in the built-in and Katana crawlers,
not directory fuzzing.
Scope and configured rate still apply. With `--max-requests`, every request from
Anubis and its tools counts toward that total. A scan can stop early if the
operator sets any of these limits or cancels it.

For repeatable, narrow template checks, `--nuclei-template-id ID` can be repeated
up to ten times. IDs use a restricted identifier syntax; Anubis does not accept
arbitrary template paths or wildcards through this flag. For example, the pinned
`owasp-juice-shop-detect` template makes one GET request to the local Juice Shop:

```sh
./bin/anubis --home ./anubis-data scan --no-update --skip-katana --skip-dalfox \
  --nuclei-template-id owasp-juice-shop-detect --allow-private \
  http://127.0.0.1:38101/
```

This intentionally narrowed run is only a template-selection example. Normal
scans use the entire managed HTTP corpus unless `--nuclei-template-id` is supplied.
Template matches remain `potential` and require operator reproduction.

### Optional WordPress assessment with WPScan

WPScan is an explicit opt-in stage. It runs only against up to five concrete,
non-wildcard in-scope origins that Anubis observed during crawl; Anubis does not
automatically run it on every target. Ruby >= 3.3 and RubyGems must be available
on `PATH`. Anubis installs the official gem in its user data home without sudo,
updates WPScan's local vulnerability database during managed install/update, and
uses one thread with the shared request gateway/rate budget:

```sh
./bin/anubis --home ./anubis-data scan --target https://wordpress.example/ \
  --wpscan --wpscan-apikey "$WPSCAN_API_TOKEN"
```

You may omit `--wpscan-apikey` and set `WPSCAN_API_TOKEN` in the environment.
Anubis selects WPScan's `vp,dbe,u,vt` enumeration preset and leaves WPScan's
detection mode at its own default. Threads and request pacing remain bounded by
Anubis. Without an API token, WPScan can still identify the requested low-hanging
items, but vulnerability advisory data is unavailable; with a token, WPScan can
look up vulnerability data for detected WordPress/plugin/theme versions. API
results are advisory and stay `potential`; version/component observations stay
`observation`. WPScan uses its [own license](https://github.com/wpscanteam/wpscan/blob/master/LICENSE),
including a commercial-license requirement for commercial use; check its terms
before using or redistributing it. A token enables requests to
WPScan's vulnerability API, which discloses detected WordPress/plugin/theme
versions to that service and consumes the account's API quota. The token is passed
to the child process through its environment and scrubbed from Anubis outputs.

This adapter currently does not forward Anubis `-H`, imported cookies, or a logged-in
session to WPScan. It does not brute force credentials and does not attempt uploads
or destructive checks. If WPScan
is unavailable or the host has no RubyGems, `tools install wpscan` reports that
dependency; Anubis does not install system Ruby or request sudo.
For a different WPScan enumeration list, detection mode, or other WPScan flags,
run WPScan directly in a terminal; Anubis intentionally does not expose arbitrary
argument passthrough.

### Optional hidden-path discovery

Katana and the built-in crawler follow discovered links; `--content-discovery`
adds a bounded pass over the pinned SecLists `web-content-common` list and runs
in parallel with the built-in crawl and optional WPScan stage.
It checks at most 25 candidate paths total across up to five explicit target
roots, using GET requests and two random-path controls to guard against soft-404
responses. A list match is only an endpoint observation. Install the list once
with `wordlists install web-content-common`, or let a normal scan install/update
it when the flag is selected:

```sh
./bin/anubis --home ./anubis-data scan --target https://example.org/ \
  --content-discovery --rate 2 --max-requests 120
```

The pass does not recursively brute-force discovered directories. It skips
wildcard-only scope. `--no-update` prevents automatic SecLists installation, so
the pinned list must already be present. See [directory discovery design](docs/architecture.md#bounded-hidden-path-discovery).

Netscape cookie snapshots can be imported with `--cookies-file private/cookies.txt`
or the input-only alias `--cookie-jar`. Cookies obey domain/path/Secure/expiry
and the explicit target-origin boundary. Import does not write the source file,
rotate cookies from Set-Cookie, or log in automatically. Combining an imported
jar with a raw `-H 'Cookie: ...'` is rejected. Curl evidence references a private
cookie-file placeholder.

Optional `--robots --sitemap` enables bounded metadata discovery. These sources
remain subject to scope, exclusions, route policy and the shared request budget.
Sitemap indexes are limited to ten documents and 200 locations per document;
XML directives are rejected. Gzipped sitemap files are not yet supported.

The crawler indexes recognized OpenAPI 3 and Swagger 2 JSON catalogs with fixed
path/operation limits. It follows only scoped concrete GET routes without path
parameters. Other methods and parameterized routes are listed as surfaces; Anubis
does not invent bodies or path values. No lab service exposed a recognized catalog
in the current seven-app curriculum, so this feature currently has synthetic
engine coverage only. To probe four conventional same-origin document paths
(`openapi.json`, `swagger.json`, `api-docs`, and `v3/api-docs`) when the crawler
has not linked them, explicitly enable `--api-catalog`. This makes at most four
extra scoped GET requests per included origin, within the shared request budget;
it does not probe write operations.

For non-catalog JSON responses, Anubis follows only nested `href`, `url`, `uri`,
`endpoint`, and `link` fields that resolve to same-origin queryless HTTP(S) routes.
Traversal is capped at 12 levels and 100 unique links per response. Filtered values
and limit hits are reported as coverage gaps; arbitrary JSON strings are ignored.

Anubis supports assessment with or without authentication. Supply an existing
session with repeatable `-H` / `--header`, with flags before targets:

```sh
./bin/anubis --home ./anubis-data scan --no-update --allow-private \
  --threads 2 --rate 5 \
  -H 'Cookie: PHPSESSID=YOUR_SESSION; security=low' \
  -H 'X-Assessment-ID: anubis-lab' \
  --seed 'http://127.0.0.1:38102/vulnerabilities/xss_r/?name=probe' \
  http://127.0.0.1:38102/

./bin/anubis scan -H 'Authorization: Bearer YOUR_TOKEN' https://app.example.com/

# Alternatively: private file containing one Name: value per line
chmod 600 /path/to/headers.txt
./bin/anubis scan --headers-file /path/to/headers.txt https://app.example.com/
```

Header files avoid credentials in shell history/process arguments. Anubis reads
them for that invocation without importing them into configuration or SQLite.
The operator maintains and removes the original file. Values are never supplied
to scanner subprocesses in arguments/environment. The gateway injects them for
built-in requests and managed HTTP tools, including HTTPS.

Headers apply only to origins explicitly provided as HTTP(S) target URLs, within
their allowed paths. A different scheme, port, or discovered subdomain receives
no headers unless its URL was also explicitly targeted. A bare domain/wildcard
alone cannot authorize header forwarding. All explicit target origins share the
same header set; use separate scans for different accounts or credentials.

Credential headers stay in memory; reports and tool audit logs redact known
credential values, and curl PoCs contain header placeholders. Routing/hop-by-hop
headers are rejected. HTTP 401/403 produces an access coverage gap. Supplying
headers does not prove login: Anubis does not automate login, refresh tokens,
rotate sessions or compare roles. Session cookies remain fixed for the run.
Browser execution, business-logic and authorization verification remain separate
capabilities.

## Managed tools

The registry now also supports managed `sqlmap` and `interactsh-client` installs:

```sh
./bin/anubis --home ./anubis-data tools install sqlmap interactsh-client
# Detection-only SQLi verifier: explicitly select target and parameter.
./bin/anubis --home ./anubis-data scan --no-update --skip-katana --skip-dalfox --skip-nuclei \
  --sqlmap-target 'https://app.example.com/search?id=1' --sqlmap-parameter id \
  https://app.example.com/
# Or select one safe GET parameter after crawl:
./bin/anubis --home ./anubis-data scan --sqlmap-auto https://app.example.com/
```

`--sqlmap-auto` waits for crawler results, then chooses one deterministic,
in-scope GET URL with a single non-sensitive query parameter. It does not infer
POST bodies or select credentials/tokens. If no candidate is found, SQLmap is
skipped and a coverage issue is recorded; for POST, select and authorize the
request manually. sqlmap runs level/risk 1, boolean/error techniques, one thread, no enumeration,
dump or takeover flags. It uses the shared HTTP gateway/session. Tool evidence
remains potential and includes the emitted payload; independently reproduce it.
`--skip-dalfox` and `--skip-nuclei` leave the shared request pool for other enabled
stages when running a targeted SQLi experiment.
Sqlmap and Semgrep use private Python venvs; Python/venv must be available.

External tools have no default request quota. `--max-requests N` is the only
request-count cap and applies to all scan stages together; omit it for unlimited
request count. When explicitly set, Anubis reserves part of that total for
built-in verification. Reports show whether the total cap is unlimited or set and
record actual request counts by tool. Each `tool_runs` record records the executed
binary/template digest, status, spend, runtime, and finding count.

Dalfox is installed and version-checked through the managed toolchain. Its adapter
uses version-specific CLI flags and parses the tool's JSONL metadata/finding records;
matches stay `potential`. By default it verifies reflection candidates discovered by
Anubis. To independently ask Dalfox to inspect a scoped GET URL (including when the
built-in detector found no reflection), supply an explicit target:

```sh
./bin/anubis --home ./anubis-data scan --no-update --skip-katana \
  --dalfox-target 'https://app.example.com/search?q=known-value' \
  https://app.example.com/
```

Each explicit URL must be in scope and include query parameters; at most ten can be
given. The normal rate, tool budget, gateway and session handling still apply.
For Dalfox v3, Anubis skips page discovery and passes the unique query parameter
names from each explicit URL, preventing unrelated form submissions. A tool stopped
at its request quota is reported as a budget stop, not a clean result.

OAST has three separate roles: collect, inject, and correlate.

```sh
# 1. Collection: Anubis's own bounded loopback collector (no external provider)
./bin/anubis --home ./anubis-data oast serve --listen 127.0.0.1:0 \
  --duration 2m --out private/hits.json

# ...or an operator-selected Interactsh provider, which polls outbound only
./bin/anubis --home ./anubis-data oast listen --server YOUR_PROVIDER_HOST --duration 2m

# 2. Injection into one explicit, reversible request (request-file entry)
#    {"url":"http://lab/fetch?url=placeholder","method":"GET",
#     "oast_probe":{"parameter":"url","ttl_seconds":120}}
./bin/anubis --home ./anubis-data scan --no-update --builtin-only \
  --oast-callback http://127.0.0.1:PORT --oast-hits private/hits.json \
  --oast-wait 5s --request-file private/requests.json http://lab/

# 3. Verdict: map received callbacks back to the exact request and parameter
./bin/anubis --home ./anubis-data oast correlate \
  --registry anubis-data/artifacts/<scan>/oast-registry.json \
  --hits private/hits.json --out private/correlation.json
```

Injection rules: `oast_probe` needs an explicit parameter (or RFC 6901 JSON
pointer) with exactly one scalar placeholder value, cannot be combined with other
wordlist checks, refuses sensitive names, and is skipped when `--oast-callback` is
absent (recorded as a coverage issue). Each token is 128-bit random, bound to the
scan id, request context id, method and parameter, expires after `ttl_seconds`
(default 600, max 3600), and is written to a private `oast-registry.json` (0600).

What is sent: only the callback URL with the random token in its path is sent to
the injected parameter. Anubis never sends target data, headers, cookies, bodies or
findings to the collector. A collector stores only method, path prefix, query key
names, peer address and timestamp; query values, headers and bodies are discarded.

A matched callback is reported as a **potential** lead with the correlated request
and parameter, and the evidence states that reception does not establish data
access, protocol support or exploitability. Unknown, expired, duplicate and
out-of-window callbacks are counted separately and never become findings. Silence
is a coverage fact, not proof the target issued no out-of-band request. Nothing is
promoted to `verified` by OAST.

`oast listen` keeps private session state and writes protocol/ID/timestamp
summaries; event `full-id` values are matched exactly against the payloads
generated in that same session. It does not inject probes. Provider unavailability
is a coverage gap, not a negative result. Public-provider callback collection has
not been validated end-to-end on this host; the loopback collector and the
correlation contract are validated locally (`python3 scripts/train-oast-ssrf.py`).

Headless Dalfox remains disabled: source inspection of installed v2.13.0 shows
its Chromium path constructs a separate context without the Anubis proxy allocator.
Operator browser reproduction remains the supported path until browser egress,
session and scope controls are independently validated.

`doctor` inspects only `<shared-tools>/<name>/current/<name>`, avoiding collisions
with unrelated executables on `PATH`. A successful version probe means
**detected**, not verified compatibility. `doctor --json` provides structured results.

```sh
./bin/anubis --home ./anubis-data tools install all
./bin/anubis --home ./anubis-data tools install wpscan
./bin/anubis --home ./anubis-data tools import --name katana --path /usr/local/bin/katana
./bin/anubis --home ./anubis-data tools rollback katana
./bin/anubis --home ./anubis-data templates update
./bin/anubis --home ./anubis-data templates import --path /path/to/trusted/nuclei-templates
```

Normal scans derive dependencies from the enabled stages: builtin-only needs no
external binary; skipped tools are not installed or updated; Subfinder is
needed only for wildcard scope; sqlmap is needed only for `--sqlmap-target` or
`--sqlmap-auto`.
Semgrep is used for ordinary external-mode scans. Nuclei templates update only when
Nuclei is enabled. `--no-update` disables downloads/updates and reports missing
required tools. Release binaries need official published checksums; Semgrep uses a
private Python venv and wheel-only installation from PyPI. JavaScript DOM sink SAST
uses pinned ESLint and Mozilla `eslint-plugin-no-unsanitized` packages in the shared
tool home. It requires Node.js 20.19+, 22.13+, or 24+ and npm, runs without
sudo, and disables npm lifecycle scripts. Download checksum
integrity is not a substitute for independent publisher-signature trust. Failed
updates retain the previous active version. Each scan pins selected tools to
immutable version paths and records their version/hash; no executable snapshot is
created under artifacts. The content-addressed Nuclei template snapshot is shared.
If a required tool is absent from the shared tool home, a normal scan installs only
the tools required by its plan and updates the Nuclei template snapshot when enabled.
If the template snapshot is absent (for example, with `--no-update` on a fresh
shared tool home), Nuclei is skipped
with a coverage issue rather than silently running one fallback template. Run
`anubis templates update` to prepare it. This path needs network access for the
selected tool and template registries. See the recorded [first-run lab check](docs/lab-coverage-matrix.md#fresh-home-first-scan).

Subfinder, Katana, Nuclei, Dalfox, Semgrep and DOM sink SAST adapters are present. HTTP probing and
DNS dialing currently use the built-in guarded transport rather than dnsx/httpx
subprocesses. Nuclei uses its full imported/updated HTTP template snapshot. If that
snapshot is missing, Anubis records a coverage issue and skips Nuclei instead of
silently substituting one template. Semgrep uses bundled local rules;
no LLM/API token is required. Semgrep allows up to ten seconds per rule/file and
three minutes for the whole subprocess. The per-file target cap is 4 MiB, bounded
by the 16 MiB aggregate JavaScript budget. Anubis reports oversized JavaScript assets
by sanitized URL, and parse/analysis errors include the tool's error class and
mapped asset URL (plus up to three line/column ranges and skipped-token count for
partial parses) without copying source snippets into diagnostics. The second
parser-based DOM sink stage emits `potential` leads for unsafe DOM assignment/call
patterns; it does not prove source reachability or execute a browser. Parser errors
and unscanned inputs remain coverage gaps, not negative results. Existing
authenticated sessions are supported through the headers above.
The DOM SAST parser first uses ES-module grammar, then retries only a file with the
classic-script-specific `'with' in strict mode` error under a separate pinned script
config. Other parser errors stay partial. See [DOM SAST parser modes](docs/dom-sast.md)
for hashes, design, training results and contribution tasks.

External HTTP scanners receive an ephemeral HTTP/HTTPS proxy that applies scope,
GET-by-default routing with explicitly authorized POST form actions, side-effect
checks, concurrency, RPS and request budgets. A private CA is
used for TLS interception and removed afterwards. This proxy is not an OS sandbox:
approved tools must honor the proxy. Network-dependent integration validation is
ongoing against six deployed local Docker applications; see the handoff for URLs.

The process runner uses direct argument arrays, a minimal inherited environment,
timeout/cancellation, process groups, and bounded stdout/stderr buffers. It is not
a sandbox. Adapters must redact output and enforce scope before using it with
untrusted targets. Its implementation currently targets Linux.

## Verification

```sh
make test
make check
```

Tests exercise labelled vulnerable/patched cases, scope escapes and exclusion precedence, command argument handling,
environment filtering, nonzero exits, timeout/cancellation, output bounds, SQLite
migration/persistence, template integrity, installer failures, TLS proxy behavior
over `net.Pipe`, escaped UI output, and CLI initialization. Tests do not scan external targets.

See [docs/implementation-status.md](docs/implementation-status.md) for milestone progress.

## Git hygiene and checkpoints

`.gitignore` excludes generated binaries, local data/reports, SQLite files,
private program exports, downloaded lab checkouts, environment files, common
credential/header files, logs, caches and local checkpoint archives. Keep custom
data homes and credential files under ignored directories such as `private/`.
Never force-add runtime artifacts. Ignore rules do not remove previously tracked
files or detect secrets with arbitrary filenames: review staged changes before
any commit or push.

Use the [checkpoint workflow](docs/checkpoints.md) after meaningful validated
changes. Update progress/handoff together with code, recording commands, observed
results, limitations and next steps. A development checkpoint does not implement
scan resume. No remote or automatic publication is configured by this workflow.

## Workflows, recovery and discovery cache

`scan --workflow-file /private/workflows.json` runs explicitly selected GET/POST
steps with status/text assertions and bounded HTML-input/JSON extraction. Values
can feed later query, header and URL-encoded form values; origin/path stay literal.
A failed step stops that workflow. Cookie acquisition/renewal remains manual.

`scan --resume-from SCAN_ID` continues the saved pending GET frontier as a new
builtin-only scan, restoring scope and requiring session inputs again. It does
not replay workflows, explicit request files, POSTs or external tools. Redacted
URLs cannot auto-resume; frontier omissions are reported. SQLite upgrades to
schema 4; older binaries reject newer databases. Running scans expose persisted
stage progress in `anubis serve` and periodic CLI status without requiring an
initial result checkpoint.

For a completed anonymous crawl, add `--resume-semgrep` to re-fetch the parent's
queryless JavaScript assets and reuse Semgrep only when scope, asset bytes, managed
binary, bundled rules, and output digest match. Authentication, custom headers,
request files, forms, workflows, POSTs and stateful endpoints make the stage
ineligible. On a match, child-only JS assets are analyzed by Semgrep as a fresh
subset; a changed parent asset makes Anubis rerun the whole stage. Refetch requests
count in the child scan. Other external scanners are not resumed. See
[tool-stage-resume.md](docs/tool-stage-resume.md) for the exact limits.

`scan --discovery-cache` enables a bounded, per-run cache for eligible static
JS/CSS discovery only. Verifier responses are never cached. Evidence correlations
link related findings without promoting verdicts. See the
[guide](docs/provenance-workflow-resume.md) for examples, limits and test evidence.
