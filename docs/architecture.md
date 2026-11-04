# Architecture

Anubis is an experimental Go scanner orchestrator. The CLI owns lifecycle and
persistence; the HTTP engine owns scope, request execution and built-in checks.

```text
CLI -> scope/config -> shared tool version pin -> discovery -> Engine.Run
                                          |             |
                                     HTTP gateway <-> guarded fetcher
                                          |
                              Katana / Nuclei / Dalfox / sqlmap

Pinned SecLists corpus -> bounded selector -> scoped requests -> deterministic verifier
Collected JavaScript -> Semgrep ---------------------------> normalized candidates
                   \-> ESLint + no-unsanitized -----------> sink-pattern leads
All results -> credential redaction -> SQLite + Markdown/JSON -> localhost reader
```

SecLists is a versioned input source, not a scanner or verdict engine. The
maintained manifest pins each supported upstream file by commit, path, digest and
license notice. Operators install verified copies in their user data home without
sudo; a scan selects only an explicitly supported list/check pair. The selector
applies a hard candidate cap and the regular scope, rate, concurrency and request
budgets before any candidate reaches the guarded fetcher. Candidate observations
go to a class-appropriate deterministic verifier where available. Results retain
list provenance and coverage counts, while a payload match alone cannot become a
finding. Credential guessing, password spraying and unbounded corpus replay remain
out of scope. See [Wordlist and payload provenance](#wordlist-and-payload-provenance)
for the review and update rules.

| Package | Responsibility |
| --- | --- |
| `internal/cli` | Flags, scan exclusion lock, tool lifecycle, orchestration, cancellation and persistence |
| `internal/scope` | Host/wildcard/origin/path rules, exclusion precedence, URL ambiguity rejection |
| `internal/scan` | Guarded DNS/dialing, global limiter/budgets, crawler, forms/JS discovery, header injection, proxy, built-in detection |
| `internal/adapters` | Tool arguments, bounded output parsing, execution audit, candidate normalization |
| `internal/runner` | No-shell process execution, minimal environment, process groups and cancellation |
| `internal/toolchain` | Shared managed binaries, Python/npm environments, integrity checks, rollback, version pinning and templates |
| `internal/model` | Results, findings, endpoints, input surfaces, coverage issues |
| `internal/store` | SQLite schema 4, scan/progress state, normalized records and full result JSON |
| `internal/report` | Terminal summary, three evidence Markdown files and `result.json` |
| `internal/redact` | Generic credential/URL redaction and shell quoting |
| `internal/webui` | Read-only HTML reader, escaped output, loopback listener |
| `internal/lab` | In-memory vulnerable/patched fixtures and labelled detector benchmark |

## Data homes and shared toolchain

`ANUBIS_HOME` isolates engagement state: the database, logs, artifacts and
wordlists remain there. Managed executables, Python/npm dependencies and Nuclei
templates are shared across data homes at `$XDG_DATA_HOME/anubis/tools` (default
`~/.local/share/anubis/tools`). `ANUBIS_TOOL_HOME` can select another absolute
shared path. This avoids reinstalling the same large tools for each lab or
engagement. Scans resolve the selected tools to immutable version directories,
verify their manifests and hashes, and record version/hash provenance in the
result. They do not create per-scan executable hard links or copies. Old
`<ANUBIS_HOME>/tools` directories are ignored by default but left untouched.

## Request boundary

Requests must pass scope checks before dialing. DNS answers are validated and
the same IP is dialed, avoiding a second resolver pass. Private addresses require
`--allow-private`. Redirects are handled as explicit subsequent scoped requests.
The fetcher enforces concurrency, RPS, request budget, bounded retry and body size.

Request-count, duration, crawler page-count and crawler link-depth limits are
opt-in. With no `--max-requests`, the fetcher does not cap request count. With no
`--duration`, the scan context has no time deadline; with no `--max-pages` or
`--depth`, the built-in crawler has no page or link-hop ceiling. Configured RPS,
scope policy, and operator cancellation still apply. `--max-pages` counts pages
fetched by Anubis's crawler, and `--depth` counts followed links from a seed in
both Anubis and Katana; the depth flag does not control hidden-directory wordlist
checks. Katana receives no implicit duration or endpoint-count cap.
When `--max-requests N` is explicitly set, it caps the total across crawl, tools,
retries and verification. In that capped mode, crawl/tool traffic preserve a
verifier tail of `max/4` clamped to 4..50 requests once the budget reaches 16;
verification may spend the remaining total.
When crawl reaches
the reserve it stops queueing pages, records one `budget` gap and lets
verification of already-fetched pages run. Per-scan `requests_by_stage` makes
the split auditable; `verify=0` means deterministic checks never ran.

Header values are cloned into runtime state and applied only to explicit target
URL origins. The external-tool gateway uses that same fetcher, so credentials do
not enter subprocess arguments/environment. The gateway handles HTTP and HTTPS
with an ephemeral local CA. It forwards allowed GET routes and explicitly authorized bounded POST form
actions; tools that ignore proxy settings are outside its containment guarantees.
An external POST also must match a discovered, unique, non-sensitive form action,
use urlencoded content, and contain only that form's field names. Multiple forms
sharing one action, hidden credentials/tokens, unknown fields or oversized bodies
are denied. Explicit request-file POSTs are operator-authored core requests and do
not open the external-tool gateway to arbitrary form bodies.
Each external scanner subprocess runs under a gateway-linked context. When the
gateway denies a request because that phase/request budget is spent, it cancels
the active subprocess so the tool cannot keep generating requests that will only
be rejected. Tool traffic counters include sent requests; gateway issues account
for the budget stop. There is no separate external-tool cap. An interrupted tool
reports its consumed requests and gateway reason. Reports show actual request
counts by tool without assigning each tool a quota.

Nuclei uses only HTTP templates from Anubis's hash-locked managed snapshot,
disables OAST and excludes the `dos`, `fuzz`, `bruteforce` and `intrusive` tags.
It does not use target technology detection to filter templates: the default
selects the whole managed HTTP snapshot, including generic/CVE templates in that
corpus. Only an explicit `--nuclei-template-id` narrows selection. If the managed
snapshot is missing, Anubis records a coverage issue and skips Nuclei; it does not
fall back silently to a single template.
An operator may narrow a run to at most ten exact, syntax-validated template IDs
with `--nuclei-template-id`; paths and wildcards are not accepted. This allows a
small deterministic lab check without spending request budget on the full set.
The gateway additionally allows GET or an exact operator-authorized POST action;
unsupported methods and out-of-scope paths are blocked and recorded. `--skip-nuclei`
removes Nuclei from execution. A large template set can consume the remaining shared
scan budget and leave the scan partial; that is a coverage gap, not a clean result.

WPScan is an optional, operator-enabled WordPress stage. The CLI selects at most
five concrete origins from non-wildcard include rules; it does not infer a
WordPress installation from a banner and launch scans automatically. It can start
from the explicit in-scope root while crawling is still running.
The official Ruby gem and database are kept under the shared tool home,
installed without sudo, version-probed and package-hash checked. Ruby >= 3.3 and
RubyGems remain host prerequisites. During scans WPScan receives private
output/cache paths, one thread, target gateway proxying, and bounded timeouts and
retries. Target requests pass scope and request-budget checks. Without an API
token it identifies WordPress and passively visible components; only with
`--wpscan-apikey` or `WPSCAN_API_TOKEN` does Anubis enable vulnerable plugin/theme
checks. Tokens are runtime secrets and scrubbed from evidence. API lookup sends
component/version data to WPScan outside the target gateway, so the operator
must opt in. WPScan JSON becomes `observation` or `potential`, never a verified
finding. Anubis does not forward `-H`, imported cookies or authenticated sessions
to WPScan. Its bounded profile enumerates vulnerable plugins, database-export
exposures, usernames and vulnerable themes (`vp,dbe,u,vt`), while leaving WPScan's
detection mode at its default. It does not brute force credentials, upload files
or run destructive checks. For custom WPScan flags, the operator can run WPScan
manually; Anubis intentionally has no arbitrary argument passthrough. WPScan has
separate license terms; operators must review them.

### Bounded hidden-path discovery

Katana and the built-in crawler discover linked routes. The explicit
`--content-discovery` profile adds SecLists `web-content-common` as a separate
GET-only path candidate source. It selects at most 25 candidates in total across
up to five concrete target roots, requires the pinned list and two stable
not-found controls, and only emits endpoint observations. Its work runs in
parallel with the main crawl through the same guarded fetcher, rate limiter and
request budget. It does not recursively replay the list under each newly found
directory, which avoids multiplicative growth. Wildcard-only scopes are skipped.
`--no-update` requires the operator to install/verify the list first.

## Parallel phase design

Dependency graph: initial scope/seed validation precedes network work. Bounded
path discovery and the built-in crawl overlap. WPScan begins concurrently with
that work when enabled. After crawl completion, Nuclei, Dalfox, and SQLmap run
concurrently when their inputs are available. `--sqlmap-auto` deterministically
selects at most one in-scope GET URL with one non-sensitive query value after the
crawl; POST bodies still require an operator-selected request/parameter. Parallel
external tasks get separate gateway listeners and draw from the same global
request/rate ledger. No fixed per-tool shares are assigned. Results are merged in
a stable tool-plan order.

## Nuclei selection model

Current Anubis behavior uses the full managed HTTP template snapshot by default,
with OAST disabled and `dos`, `fuzz`, `bruteforce`, and `intrusive` tags excluded;
it does not apply technology-based filtering, and operator-supplied exact template
IDs are the only narrowing mechanism. This is broader in
template coverage than Thorn's reviewed implementation but less targeted: Thorn
combines general vulnerability tags with tech-specific tag scans after httpx
fingerprinting, while Anubis currently has no equivalent technology-to-tag
planner. Thorn enables OAST and retries; Anubis disables OAST and retries and
routes requests through its scoped budget gateway. So Anubis favors tighter
containment and broader default HTTP corpus selection; Thorn's tech-aware mode
spends requests more selectively and covers OAST/network templates that Anubis
does not. A future `smart` Nuclei profile should add deterministic fingerprint
signals and map them to reviewed tags only as an additional optional narrowed run;
the full managed HTTP corpus remains the default.

Dalfox can verify Anubis reflection candidates or scan an operator-supplied,
scoped GET URL through `--dalfox-target` (up to ten). For v3, it skips discovery
and tests only the unique query parameter names present in that exact URL, avoiding
unrelated form submission attempts while preserving a bounded parameter check. This explicit route means
Dalfox can be used as an independent candidate generator when the built-in
reflection detector did not nominate a URL. Dalfox v2/v3 use different CLI
arguments; the adapter selects by managed version and accepts their structured
JSONL findings only as `potential`, with a curl PoC derived from the emitted
same-origin URL. The browser is not launched by Anubis.

### Tool lifecycle by scan plan

The CLI derives a per-scan dependency set before installation and version pinning
from the shared tool home.
`--builtin-only` needs no external binaries. A normal scan uses Semgrep, the
parser-based DOM sink analyzer, and enabled Katana/Nuclei/Dalfox phases. WPScan is
installed and updated only when `--wpscan` is selected. Subfinder
is needed only for wildcard scope, and sqlmap only for `--sqlmap-target` or
`--sqlmap-auto`. Skipped tools are not installed or updated. `--no-update`
suppresses automatic installation/update and leaves missing
tools visible as stage issues. `tools install all` remains an explicit operator
choice; `oast listen` uses the separately managed Interactsh client. The DOM sink
analyzer installs user-locally from a hash-pinned npm lockfile with
`npm ci --ignore-scripts`; it requires supported Node.js and npm, uses no sudo, and
is stored in the shared tool home. Scans pin each selected version and execute
directly from that immutable version directory; artifacts record version/hash
provenance without linking binaries into each scan. Its rules emit only
`potential` sink-pattern leads, not taint or runtime verdicts. If no JavaScript input is discovered the stage
is `skipped`; parser errors or size caps leave it `partial`.
The listener records bounded event summaries and exact-matches event full IDs to
the locally generated payload file. It does not correlate a payload to a scan or
request, inject probes, or produce vulnerability findings.

The managed DOM SAST stage analyzes collected JavaScript in ES-module mode, then
retries only files with the specific classic-script incompatibility diagnostic
`'with' in strict mode` using a separately pinned classic-script configuration.
Other parse errors remain explicit partial-coverage gaps. Both modes run the same
sink rules and can emit only `potential` leads. See the
[DOM SAST parser-mode handoff](dom-sast.md) for integrity, tests and limitations.

## Discovery and verdicts

### Wordlist and payload provenance

SecLists is Anubis's upstream source for reviewed payload and wordlist data; we
should not hand-maintain duplicate payload collections when a suitable upstream
list exists. The manager contains a curated LFI canary list, a common web-content
path list and a GET parameter-name list. Each entry pins the upstream commit and
file path, SHA-256, category, purpose, license/attribution and size. Lists are installed and
re-fetched explicitly under the user's Anubis data home (no sudo), verified
before use, and never fetched from a moving branch during a scan. A scan records
the exact list hash and version so a candidate run can be reproduced.

This follows the operator suggestion to reuse established SecLists material for
fuzzing (including LFI) instead of inventing payloads. The architecture treats
SecLists as a catalog of reviewed inputs, not as a scanner policy: Anubis maps a
specific pinned file to a specific check, applies deterministic filtering and
hard request caps, then records which candidates were actually sent. Credential
guessing lists are not enabled for login brute force; “bruteforce” in an upstream
directory name does not grant a capability.

The intended flow is: operator selects a check and list ID; Anubis validates that
the check supports that list, the endpoint/method/parameter is eligible, and the
candidate cap and request budget fit; the pinned list is verified; candidates are
filtered and scheduled deterministically; observed differences are sent to the
matching deterministic verifier where available; and the result records list
provenance, tried/untried counts, limits, and verifier evidence separately. This
is how SecLists contributes to LFI/path traversal fuzzing (for example the curated
`Fuzzing/LFI/LFI-LFISuite-pathtotest.txt` canary set), as well as content discovery,
parameter discovery, and narrowly scoped XSS candidate generation. A wordlist
match or response difference alone never becomes a vulnerability finding.

Add lists by reviewed detector/use case, rather than downloading or enabling all
of SecLists: examples include content/path discovery, LFI, and bounded parameter
name/value fuzzing. SecLists brute-force collections are source material only; Anubis
does not perform credential brute force or password spraying. A list must never
enable a check by itself. Each supported list needs a documented selection policy,
request budget, expected evidence, and lab positive/negative coverage before it is
available to a scan profile. Fuzzing is opt-in, restricted to a declared parameter
and method, and uses low-impact candidates by default; action-like routes,
state-changing methods, destructive payload classes and unbounded corpus runs are
excluded unless a separately designed, explicitly scoped feature supports them.
Keep discovery lists distinct from exploit-verification lists: a
matching path or reflected string is a lead, not a finding. Prefer a deterministic
verifier such as Dalfox or sqlmap where appropriate, and report its evidence
separately from the candidate list that produced the lead.

Corpus selection is vulnerability-class specific. For example, an LFI lesson may
use a small, reviewed subset of SecLists `Fuzzing/LFI` against an explicitly named
GET parameter and require a harmless operator-selected marker; XSS candidates
must be bounded and passed to Dalfox for independent verification; SQLi candidate
generation should prefer sqlmap's own deterministic payload strategy rather than
blindly replaying a generic SQLi list. Lists containing stacked statements, writes,
time delays, credential attempts, evasion, or other state-changing/high-impact
entries are excluded from automatic profiles. A matching payload or response
change never proves the vulnerability by itself.

SecLists is therefore the versioned corpus provider; Anubis owns selection,
request safety, scheduling, evidence and reporting. The manifest maps each
reviewed upstream file to one capability (for example `Fuzzing/LFI` to path
traversal, `Discovery/Web-Content` to route discovery, and
`Fuzzing/special-chars.txt` to low-impact parameter fuzzing). The operator
chooses the capability and target input; Anubis applies its selector and hard
candidate cap. There is no generic “replay any SecLists file” option. This
avoids duplicating upstream payloads and keeps corpus updates reviewable and
reproducible.

Brute-force terminology is split by purpose. Credential guessing (usernames,
passwords, spraying, or login loops) is outside the scanner roadmap.
Non-credential discovery and fuzz wordlists can be added per vulnerability
class, including LFI, after impact review, pinning, candidate limits, and
vulnerable/patched lab coverage. Authenticated scans use operator-supplied
cookies or tokens; Anubis does not guess those credentials.

Do not import SecLists wholesale or track its moving default branch. Each addition
names one upstream file and immutable commit, verifies its digest, records its
license/attribution, and selects candidates deterministically under a hard per-job
limit. Updating upstream means a maintainer reviews the changed content, updates
the pin and expected hash, then reruns the affected positive and patched lab pair
plus request-budget, redaction, and reproducibility checks. Routine scans consume
only the locally installed verified corpus and do not reach GitHub. Credential
brute-force lists remain out of scope even when they are present in SecLists.

The wordlist manifest is curated by maintainers from SecLists paths, not by
accepting arbitrary paths or fetching the whole repository at runtime. A list
entry records the upstream commit, path, digest, license/attribution, intended
check, safe default selector, and maximum candidate/request cost. An operator may
install or update a pinned entry; the scanner uses only the installed verified
copy. Findings retain the list ID and digest for reproducibility, while reports
avoid printing sensitive payloads. Add a new corpus only after lab tests show both
a useful positive signal and a patched/negative control, plus correct budget and
coverage accounting.

The path traversal verifier can consume this list only through an explicit
request-file entry naming the endpoint, scalar parameter, substring filter,
candidate maximum (1..25), and expected marker. It verifies the installed list hash,
keeps source order while de-duplicating, filters percent-encoded/obfuscated evasion
candidates, and records selected/tried/untried/filtered/limited counts plus the
hash. Each candidate is requested once; only a marker-positive candidate is
repeated for confirmation. The first reproduced marker stops the list. Jobs from
multiple request-file entries run round-robin, one candidate per entry per round;
a positive candidate is immediately repeated for confirmation. Global scope, RPS,
concurrency, timeout and request budgets govern every request. The module does not
auto-select discovered parameters and keeps findings potential;
the operator reviews file sensitivity and impact. The automatic profile excludes
credential brute force/password spraying, web shells, evasion, destructive payloads
and denial-of-service lists. It also does not run broad fuzzing lists by default:
the operator/profile must explicitly select a supported class, and global scope,
rate, concurrency, timeout and request budgets still apply. SecLists upstream:
[repository](https://github.com/danielmiessler/SecLists) and
[license](https://github.com/danielmiessler/SecLists/blob/00f80ec9cc39bed63ee40cf6805a6b1b77e87644/LICENSE).
The installer stores the upstream license notice with the list. `wordlists update`
re-downloads the currently pinned manifest; maintainers must review and pin a new
commit/hash to advance upstream.

The first parameter-value corpus is SecLists
`Fuzzing/special-chars.txt`, pinned at commit
`00f80ec9cc39bed63ee40cf6805a6b1b77e87644` (32 single printable ASCII
candidates, SHA-256 `35d0cac8294508c83d31bcdbd263464c78064ea719be4e5a54ce96f4f24d327c`).
It is intentionally opt-in and accepts one named scalar GET query parameter,
one exact or substring character selector, and at most 25 candidates. The stable
baseline is fetched twice; each candidate is sent once and any differing response
is repeated before being recorded as an observation. A response difference can
queue the built-in SQLi verifier, whose independent controls decide whether an
SQLi finding is warranted. The character list itself never yields a vulnerability
finding. Request errors, truncation, unstable controls and budget exhaustion are
reported as coverage gaps. This small list is a robustness starter corpus, not a
replacement for class-specific reviewed payloads or deterministic XSS/SQLi
verifiers.

By default, stable parameter-value leads go to the built-in SQLi verifier. An
explicit `parameter_fuzzing.verifier: dalfox` instead queues only a stable HTML
lead for the exact selected parameter. Dalfox v3 receives a single `--param`
selector (other query controls remain on the URL but are not tested as parameters),
and all HTTP remains behind the gateway with the scan's rate/request allowance.
Tool output remains `potential`; this path does not run a browser and does not
promote a reflected string to verified XSS. Selected-parameter mode refuses older
Dalfox versions rather than silently widening its parameter set. The local bWAPP
lesson plus constant and HTML-escaped patched fixtures are covered by the training
harness and engine tests. An authenticated DVWA low/impossible pair is now in the
training matrix; the paired lead-only lesson validates the response-difference
logic, not automatic XSS verification.

The separately pinned SecLists XSS entry is
`Fuzzing/XSS/Polyglots/XSS-Polyglot-Ultimate-0xsobky.txt`, commit
`00f80ec9cc39bed63ee40cf6805a6b1b77e87644`, SHA-256
`d6f617a3d1eb534319b789f95e32afb75dbcffd1a5b08f96d8b325e4be260942`. Anubis
exposes only this reviewed one-line alert-only candidate through
`xss_payload_fuzzing`; the selector hard-rejects other list IDs and limits above
one. It requires one explicit, non-sensitive scalar GET parameter and Dalfox.
Anubis requires a repeated stable baseline, raw candidate reflection in a 2xx HTML
response, and a repeated stable candidate response before adding the exact route
and parameter to Dalfox. Escaped or non-HTML reflection is not queued. There is no
finding from the corpus match itself, and no headless browser is launched. The
authenticated DVWA low/impossible pair and engine/selector tests cover this route;
Dalfox's lab output remains potential pending operator reproduction.

Token-protected GET parameter fuzzing reuses the request-level
`token_source_url`/`token_field` preflight for every request, including repeat
confirmation. Response comparison normalizes only the selected hidden input's
token attribute without reparsing/serializing the rest of the HTML; a regression
test uses a single-quoted, self-closing DVWA-style input. For stable leads, Anubis
binds the exact same-origin route, selected parameter, token source and field with
the gateway. It fetches and injects a fresh token before each matching Dalfox
request. Token fetches use the Anubis fetcher and count against the global request
and active tool budgets. A refresh failure stops Dalfox; requests to a bound route
without the selected parameter exactly once are denied before upstream and stop the
tool. A lead-only
`verifier: none` mode remains available for controlled paired lab studies.

Content discovery also requires an explicit request-file entry for a queryless GET
directory, exactly one exact-path or substring filter and a candidate maximum. Two unique missing paths establish
a normalized soft-404 control; unstable controls fail closed. Plain path candidates
are GETed once after traversal/encoding/URL syntax and common action-like route
segments (logout, delete, update, checkout, etc.) are filtered. Responses that differ
from the control are listed as endpoints with source provenance. They remain route
observations, not vulnerabilities. Candidate count is capped at 25, in addition to
two not-found controls. The current content list is SecLists
`Discovery/Web-Content/common.txt`, pinned at the same commit and verified by size
and SHA-256 before use.

Parameter-name discovery is a separate explicit request-file mode on an operator
selected GET URL. It may include static control query values, which are preserved;
candidate names colliding with those values are skipped. The operator supplies one
exact name or a case-sensitive substring and a 1..25 maximum. Names that look like
credentials, personal data, state changes, SSRF destinations or sensitive resource
selectors are filtered using case-insensitive word tokens across camelCase,
acronym, underscore and hyphen boundaries, plus a conservative compact-compound
check. Three audited harmless substring collisions (`profile`/`file`,
`author`/`auth`, `monkey`/`key`) are allowed unless a separately tokenized risky
component is present. The baseline is repeated and each candidate is requested
twice; the default value is a plain alphanumeric marker, or an operator may supply a
safe value from letters, digits, dot, underscore and hyphen when a typed parameter
needs a valid baseline (for example `id=1`). Unstable or truncated responses fail
closed. For a token-protected GET form, only the explicitly named hidden
`token_field` is normalized when comparing the repeated baseline and candidate
responses; changes elsewhere remain visible. A stable difference is recorded as a parameter observation and queued for
the existing deterministic GET checks. It is not a vulnerability verdict. Each
selected candidate costs two discovery requests, plus the normal verifier spend. SecLists
`Discovery/Web-Content/burp-parameter-names.txt` is pinned at commit
`00f80ec9cc39bed63ee40cf6805a6b1b77e87644`, SHA-256
`91f7e457415ffd0e4278d13887804036b62240a135a022a6fd6e831a7151899f`.

The crawler parses HTML links, forms, inline JavaScript and bounded static literal
JavaScript API/module references. A discovered form includes the value of the submit
control a browser would send when that button is clicked, because applications that
gate their handler on `isset($_GET['Submit'])` never execute otherwise. It
inventories unsupported inputs as surfaces and records why they were skipped.
Dynamic SPA expressions and browser execution are not generally resolved. An exact,
unambiguous, non-sensitive POST form explicitly authorized with `--post-form` is
inventoried as eligible after Anubis schedules its bounded replay; ambiguous or
credential/token forms remain skipped. Eligibility still does not mean every field
was tested.

When a JSON response is a recognized OpenAPI 3 or Swagger 2 document, Anubis
indexes at most 250 paths and 1,000 operations in deterministic order. It accepts
only same-origin server definitions. Concrete, scoped GET operations without
path parameters enter the ordinary bounded crawler; unsafe routes are filtered
by the existing route policy. Non-GET operations and routes requiring path values
are recorded as ineligible surfaces. Anubis does not infer request bodies,
credentials, or path parameter values from the catalog. Synthetic engine fixtures
cover positive GET discovery, write-method suppression, template inventory,
cross-origin server rejection, and catalog limits. None of the current seven lab
apps exposed a recognized OpenAPI document in the fixed curriculum, so app-level
catalog behavior remains unobserved. The opt-in `--api-catalog` probe requests four
fixed conventional paths per included origin using GET only; all requests use the
same scope, rate and global request-budget boundary. Only recognized JSON catalogs
are indexed, and the scan records their `openapi-catalog` source provenance.

Other JSON responses may contribute links only from nested `href`, `url`, `uri`,
`endpoint`, and `link` string fields. Candidates must be HTTP(S), same-origin,
queryless and pass the normal safe-route and scope checks. Anubis caps traversal at
12 JSON levels and 100 unique links per response; ignored endpoint-like values and
limit hits produce coverage issues. Arbitrary strings and query-bearing links are
not followed, avoiding speculative route construction and tokenized URLs. JSON
link extraction is navigation evidence only, not an API vulnerability verdict.

Semgrep runs bundled local JavaScript data-flow rules on collected assets and inline
JavaScript recovered from verified source maps, without fetching rules or using AI.
Source-map input is accepted only after the map passes its positive signature,
same-directory soft-404 control, and repeated-response check. Anubis reads only
`sourcesContent` for `.js`, `.mjs`, `.cjs`, and `.jsx` entries; it never fetches
source paths named inside a map. Extraction is capped at 100 entries and 4 MiB per
map, and shares the 16 MiB scan JavaScript budget. Each Semgrep file is capped at
4 MiB so common minified bundles above Semgrep's 1 MB default can be analyzed while
remaining within the aggregate scan budget. Source code is temporary input to
Semgrep and is not copied into evidence or tool audit output. Each rule/file has a
ten-second timeout and the complete process has a three-minute deadline.
Tool-reported timeouts, parse errors and skipped large files remain explicit
coverage gaps; a static source-to-sink match is only a potential candidate until
runtime behavior is reproduced.

Built-in Git HEAD/config/reflog, `.DS_Store`, `.htpasswd`, private-key, dotenv
configuration and source-map checks use a positive signature, a soft-404 control
path in the same directory, and a repeated identical response. Dotenv retrieval is
an info observation: format and filename do not prove that values are live secrets.
Source-map retrieval is also an observation until source sensitivity is reviewed;
when a map contains bounded inline JavaScript, those sources are additionally
eligible for static analysis but map access alone does not increase severity.
Probe paths are derived from the directory that served the first HTML page of each
origin (plus the origin root when the operator's path scope allows it), so
path-scoped applications are still probed but never outside scope. Disclosed bodies
are never quoted into evidence; source maps report only a source count. Unescaped
HTML reflection stays potential. Cookie/header/static-sink and
JavaScript-credential observations are informational. Tool matches and static taint
matches remain potential until independent verification. Authenticated evidence
describes that request context; it does not establish anonymous exposure or
authorization bypass.

SQL injection has its own evidence bar. Error-based detection is `verified` only
when a quote suffix produces a concrete driver signature that a type-preserving
control did not produce and a repeat request reproduces, on a matching status or a
5xx (the classic PHP/Java failure mode); 4xx block pages and baselines that already
report a database error are rejected. Boolean differential detection stays
`potential`. Both run through the same scoped fetcher, keep the request's token
preflight, and stop early to leave budget for the remaining verifiers.
H2 error matching is limited to `org.h2.jdbc.JdbcSQLSyntaxErrorException`; other H2
driver errors such as the baseline's `JdbcSQLDataException` are not treated as SQLi.
The H2 signature is covered by a concrete unit fixture and the local
VulnerableApp vulnerable/prepared-query pair.
For an explicitly supplied JSON POST request, scalar leaves in nested objects and
arrays are enumerated in stable RFC 6901 JSON Pointer order and replayed individually
while preserving sibling values, numeric precision and content type. Sensitive
fields and nulls are skipped; probing is capped at 16 leaves and 8 pointer levels,
with a coverage issue when a cap is reached. Multipart and automatic JSON API input
discovery are not covered. Values under credential/token-like JSON keys join the
runtime scrubber where safe; generated PoCs also mask those fields structurally,
including short tokens. JSON error-based curl PoCs preserve the request body with
those values redacted.
If a unique marker is echoed in a JSON response, Anubis records an informational
`JSON request input reflection` observation; an API echo alone is not a vulnerability
or XSS signal. The same request value reflected in an HTML response remains a
`potential` HTML-reflection lead. Synthetic positive/patched API controls exercise
this distinction; none of the seven Docker apps currently provides an equivalent
known-safe JSON echo pair.
Blind SQLi that creates no stable response oracle remains unassessed; no timing-based
probes are run.

HTTP 200 is not evidence of assessment: pages containing a login form record an
`access` gap, bodies reporting a database failure record an `availability` gap,
and a non-2xx seed records a `coverage` gap instead of an unexplained empty
result.

## Persistence boundary

Results are sanitized before SQLite/report persistence; tool audit logs apply
the same configured-secret scrubber. Only header names and authorized origins
are retained, with curl placeholders. Original header files remain operator-owned.
Markdown/JSON files are atomically replaced individually. A scan-level report set
is not an atomic multi-file transaction. SQLite remains the persisted snapshot.

An explicit `partial`/`cancelled` result carries useful evidence and gaps. Missing
browser execution/full template corpus currently makes normal CLI runs partial.
Timeouts and unavailable tools are reported rather than counted as clean scans.

## Current workflow, evidence and recovery boundary

See [the implementation guide](provenance-workflow-resume.md) for exact contracts.
Workflow steps reuse the scoped HTTP boundary, with typed interpolation and no
POST retry. Evidence indexing runs after sanitization; correlations never merge
or promote verdicts. Endpoint uniqueness includes scan, local request context,
method and URL. SQLite schema 4 migrates old rows transactionally and stores
live progress independently from result snapshots, so a running scan has a
detail page before its first checkpoint. The UI refreshes every three seconds;
the CLI prints stage/tool transitions and a five-second heartbeat.

Per-batch snapshots persist sanitized pending GET tasks and visited crawl URLs.
Resume restores scope into a new builtin-only run and never persists credentials
for replay. Fair origin rotation preserves scheme/port separation. Sequential
adapter phases share a bounded allowance and expose request counts. Optional
static discovery cache is run-local, excludes verifiers and is invalidated by POST.

## OAST boundary (collection, injection, correlation)

Out-of-band testing is split into three independent steps so a received callback
can never be mistaken for an exploitability verdict.

**Collection.** `anubis oast serve --listen 127.0.0.1:0 --out hits.json` binds a
loopback-only collector (`127.0.0.1`, `::1`, `localhost`); a public bind is refused
with a hint to use an external provider. The handler accepts GET/POST/HEAD/PUT/
OPTIONS on `/<token>[/prefix]`, requires a 32-hex token, and stores only method,
path prefix (max 128 bytes), lowercased query key names (max 10), the peer host and
a UTC timestamp. Query values, headers, bodies, cookies and user agents are
discarded. Bounds: 4096 hits total, 64 hits per token; the summary is rewritten
atomically with mode 0600 on every accepted hit and again on shutdown, and it sets
`truncated` when a limit is reached. Collection duration is bounded (1 s..1 h).

`anubis oast listen --server HOST` remains the Interactsh path: it polls outbound,
keeps private session state, and matches event `full-id` values exactly against the
payloads generated in that session. It performs no injection.

**Injection.** A request-file entry may carry
`"oast_probe": {"parameter": "url", "ttl_seconds": 120}`. Validation requires:
GET or POST; exactly one scalar placeholder value for that parameter; a plain query
or urlencoded field name, or an RFC 6901 JSON pointer for JSON bodies; a
non-sensitive name; and no other wordlist-driven check on the same entry. Injection
runs through `setRequestValue`, so the rest of the request is byte-identical and the
request remains the operator's explicit reversible request. Each entry gets a fresh
128-bit token bound to `scan_id`, `request_id` (`request:N`), method, redacted URL
and parameter, with `issued`/`expires` (default 600 s, max 3600 s). Tokens are kept
in memory and written to `artifacts/<scan>/oast-registry.json` (0600, schema 1).
The nonce value is never fuzzed by reflection or SQLi checks. Without
`--oast-callback`, the probe is skipped and recorded as an `oast` coverage issue.

**Correlation.** `Correlate` maps hit tokens to registry entries, aggregates
duplicate deliveries into one match (`hit_count`, `first`, `last`, methods), and
counts `expired_tokens`, `unknown_hits`, `expired_hits`, `duplicate_hits` and
`outside_window_hits` separately. Tokens past expiry are rejected. `--oast-hits`
plus `--oast-wait` (0..120 s) performs the same correlation inside the scan;
`anubis oast correlate --registry FILE --hits FILE` performs it as a standalone
step, which also lets any collector that can emit the documented hit schema be used.

**Verdict policy.** A match yields one `potential`/`medium` finding titled
"Target-originated OAST callback", with the correlated request id and parameter and
evidence stating that reception does not establish data access, protocol support or
exploitability. `result.json` also carries an `oast` summary (tokens, collected
hits, matched tokens, status, note). No OAST path can produce `verified`, and
silence is a coverage fact, not a clean result.
