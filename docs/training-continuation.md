# Training continuation — 2026-10-31

## Authenticated DVWA parameter-fuzz pair (2026-11-01)

The `parameter_fuzzing` request mode now accepts the same fresh-token
`token_source_url`/`token_field` contract as explicit requests. Every baseline,
control, candidate and repeat gets a new token. Signature normalization replaces
only the matching hidden input's value while preserving the rest of the response
markup. A fixture for a single-quoted, self-closing DVWA input protects this path.
When a stable lead selects Dalfox, the gateway binds the exact route/parameter and
refreshes that token before each matching tool request through Anubis's budgeted
fetcher. A gateway test asserts distinct tokens reach successive target requests;
failure to refresh cancels Dalfox. `verifier: none` remains available for measured
signal studies.

Run `python3 scripts/train-parameter-dvwa-xss.py` to replay the authenticated
DVWA low/impossible pair. The manual control first confirms raw low reflection and
HTML-escaped impossible output. At 1 rps with one `<` candidate, low scan
`cbe8099b572180dc930b4ea9` produced 1 stable response lead; impossible scan
`92f6eeaf66dd3c6d095f8da2` refreshed its nonce for every request and produced 0.
These are fuzzer false-positive controls, not verified XSS findings. Session values
were absent from CLI/artifacts. To train the gateway-to-Dalfox nonce path, run
`python3 scripts/train-token-dalfox.py`: it uses a live DVWA `security.php` token
source and observed a parameter lead plus Dalfox gateway traffic (scan
`a30b972191405fb26bb3c0e7`, 9 tool requests, one potential Dalfox candidate). The
DVWA low XSS route does not enforce that token, so the runtime test proves route
binding, refresh/accounting and redaction; the gateway unit test proves token
replacement.
Latest seven-app curriculum summary:
`anubis-data/training/20261101T150947-curriculum/summary.json`; all seeds reached,
all scans partial. No external target was scanned.

## Follow-up: dotenv impact boundary (2026-11-01)

The scanner no longer calls a dotenv-formatted response `verified/high` on syntax
alone. It records confirmed retrieval as an info observation pending manual review
of whether values are sensitive and live. The 67-case positive, redirect-entry,
patched, HTML-decoy and soft-404 controls passed; canary values remain redacted.
`make build check` passed, then the full seven-app curriculum reached every seed.
See the latest [lab matrix](lab-coverage-matrix.md) and
[Hermes entry](hermes.md) for scan IDs and coverage limits.

This batch uses authenticated sessions and explicit request replay, not only
landing-page smoke tests. It does not establish exhaustive coverage of every
lesson/vulnerability in the apps. Six apps plus the WebWolf companion are running.

## Changes

- RequestSpec GET/POST runtime model, private JSON `--request-file` input, 50
  requests/file and 64 KiB/body; methods/routes/headers validated before scanning.
- Urlencoded POST input-reflection probes preserve method/body in redacted curl
  evidence. No automatic POST retry after ambiguous transport failure or 429/503.
- `--post-form URL` opts into one exact discovered form action. Credential/token
  forms remain manual. Gateway supports POST only to those explicitly selected
  actions, bounded body and Content-Type/Origin/Referer/Accept forwarding.
- Tool request quota protects crawler budget; `--skip-katana` supports targeted
  verification. Dalfox receives up to ten built-in reflection candidates.
- Git config matcher rejects HTML decoys; source-map structure requires version
  3 and typed mappings/sources; truncated/error/identical controls cannot confirm
  a disclosure. Public source maps now produce observations, not verified bugs.
- Semgrep live install exposed deprecated `python -m semgrep`; launcher fixed.
  Semgrep 1.183.0 installed successfully in the managed home and executed during
  managed VulnNodeApp scan `f320c1efbe368f6bbfb976c7` without an adapter error.
- Netscape parser accepts Mozilla empty session expiry and IP hosts; regression
  covers loopback cookies. Imported cookie contexts now appear in metadata and
  authenticated evidence wording. No automatic login inside the engine.
- Linked sitemap XML is discovered even with misleading Content-Type. Real
  VulnerableApp sitemap increased the reachable endpoint baseline from 5 to 60.

## Reproduction

```sh
make build
make check
python3 scripts/train-seven.py
ANUBIS_TRAIN_ONLY=vulnerableapp python3 scripts/train-seven.py
DVWA_LAB_PASSWORD=password python3 scripts/test-dvwa-auth.py --managed --home anubis-data/managed-lab
```

Harness uses local public fixture credentials, private temporary cookie/request
files and removes those files after each case. It checks CLI/stored artifacts
for exact session values. Headers remain operator-supplied in the product;
fixture login in scripts is not an engine auto-login implementation.

## Measured curriculum

Artifact: `anubis-data/training/20261031T233120-curriculum/summary.json`.

| Service | Session | Requests | Endpoints | Surfaces |
| --- | --- | ---: | ---: | ---: |
| Juice Shop | anonymous REST seed | 50 | 30 | 11 |
| DVWA | fixture authenticated | 83 | 54 | 16 |
| VulnerableApp | anonymous (before sitemap content-type fix) | 10 | 5 | 0 |
| WebGoat | fixture authenticated | 23 | 12 | 0 |
| WebWolf | fixture authenticated | 23 | 11 | 3 |
| bWAPP | fixture authenticated | 76 | 60 | 12 |
| VulnNodeApp | fixture authenticated + POST | 78 | 24 | 9 |

All selected seed endpoints returned 200; this is not a claim that every page
behind a SPA or every stateful lesson was tested. Scripts separately verify login
before scanning. Runs are partial and record their coverage/method/policy gaps.

Follow-up VulnerableApp artifact:
`anubis-data/training/20261031T233241-curriculum/summary.json`:
64 requests, 60 endpoints after linked sitemap parsing was fixed.

DVWA confirmed a controlled external HTTP redirect with repeat/control requests.
bWAPP yielded four reflection candidates; Node yielded one (POST) candidate.
Browser execution has not been established. Source-map hits in the measured
curriculum were generated before their downgrade to observations; do not count
those old verified records as confirmed vulnerabilities.

Managed DVWA follow-up: `4060f0b66b15503b7587b98d`, 76.7 seconds,
319 requests = 12 crawl + 300 tool + 7 verify. Nuclei, Dalfox and Semgrep all
exited 0 with retained execution logs. Two potential records (built-in and Dalfox)
remain candidates. Tool quota was reached; process success does not establish
exhaustive payload coverage. Exact session credential was absent from artifacts.

After source-map reclassification: corpus 48/48 passed; verified-detector matrix
11/0/0/23, reflection 5/0/0/4, coverage 2/0/0/3. One previous verified positive is
now an expected observation; this is a label correction, not an accuracy gain.

## Managed SQLi verifier and OAST collector follow-up

The current RequestSpec also supports `token_source_url` / `token_field`.
Each selected baseline/probe obtains a new form token first; preflight uses the
same scoped fetcher and budget. A synthetic one-use-token server asserts both
submissions use fresh values, and the values join the runtime scrubber. DVWA
impossible run `7611bd96ea2b403369add6b6` exercised the selected GET request
workflow (81 requests, 54 endpoints, zero reflection candidates). Earlier notes
about missing request-file token refresh below are historical; ordinary crawl
and external verifiers remain token-unaware unless configured separately.

Managed sqlmap 1.10.11 and Interactsh client v1.4.1 were installed successfully.
The official sqlmap project documents pip installation:
https://github.com/sqlmapproject/sqlmap/wiki/Download-and-update . Interactsh's
multi-component release required selecting the client-specific archive before
checksum verification; the generic archive selector initially selected the server.

Sqlmap detection-only DVWA scan `5f6a84da0424b54782b4087a` completed in 16.584s:
201 requests = 12 crawl + 182 tool + 7 verify, one built-in HTML-reflection
candidate plus one sqlmap SQLi evidence record. Explicit target parameter `id`,
level/risk 1, boolean/error techniques, one thread, no enumeration/dump/takeover.
The cookie stayed behind the gateway; the lab helper's leakage check passed.
Sqlmap payload is represented in its finding URL/curl proof and sanitized.

`oast listen --server HOST --duration 2m` now wraps the managed client, isolates
configuration/session files, requires explicit provider selection, disables HTTP
fallback/update checks, and produces bounded event summaries. A test against
`invalid.localhost` reported registration failure and no callback conclusion.
Real callback collection and automatic SSRF/blind-XSS correlation have not been
validated. No public provider was silently selected for a target assessment.

Installed Dalfox v2.13.0 source (`pkg/scanning/headless.go`) uses a separate
chromedp context without configuring the proxy in its allocator. Enabling its
headless flag alone would not establish Anubis request-boundary enforcement.
Headless remains disabled; operator browser reproduction is supported instead.
This resolves the preference for an HTTP-first tool workflow without claiming
automated DOM-XSS confirmation.

Remaining roadmap items below must be read with this follow-up: sqlmap adapter
and OAST collector are now present, but full POST/token-aware sqlmap, automatic
OAST probe correlation and browser-managed verification are still not implemented.

Additional DVWA control study: `high` still reflects the HTML marker because its
source filters script-like text rather than encoding all HTML. `impossible`
returns no reflection candidates (scan `2bb8d9405e9136ab701622c7`, 77 requests,
53 endpoints) but requires a fresh CSRF token. That run is inconclusive for
detector recall, not a patched true negative. The escaped synthetic controls
remain the valid negative tests. The harness labels this limitation explicitly.

The harness now also performs independent HTTP controls before a DVWA scan:
fetch a fresh form token for `impossible`, submit the marker with that token, and
assert escaped output. Low/high retain raw markup. This passed in follow-up run
`85ec27c7290e121642372e10`. The manual harness control establishes lab ground
truth, while the engine's own fixed-token workflow is still inconclusive. These
two results must not be conflated into automated CSRF-refresh support.

Final checks for this batch: build, vet, complete race suite and corpus pass.
Request tests also cover method/body fidelity through the selected POST gateway,
denied POST to a different action, no retry on ambiguous POST transport failure,
and preservation of the POST curl proof after redaction.

The selected POST action model is conservative: it is not a full browser form
implementation, session-cookie refresh, CSRF state-change verifier or login-bypass
engine. Multipart/JSON mutation, generalized token/role workflows, POST-aware sqlmap,
browser-managed verification and automatic OAST probe correlation remain unimplemented. The plan in
`review-next-plan.md` remains the backlog; this document does not mark it complete.


## WebGoat SQLi lesson replay (2026-11-01)

Run `python3 scripts/train-webgoat-sqli.py` to replay the explicit, authenticated
read-only SELECT lesson. The harness creates a temporary cookie jar outside Anubis,
checks CLI/artifact redaction, and expects a potential truthy/falsy SQL differential on the vulnerable lesson and no
SQLi finding on the PreparedStatement mitigation lesson. The positive remains unverified.
Latest result was 22 requests (1 crawl, 21 verify), scan `433c4c0b082f871132e9c269`;
private summary `anubis-data/training/20261101T051614-webgoat-sqli/summary.json`.


## WebWolf local callback receiver control (2026-11-01)

`python3 scripts/test-webwolf-callback.py` sends one host-originated GET to the
unauthenticated `/WebWolf/landing/{nonce}` receiver, logs into the WebWolf inbox, and
checks that the unique nonce appears while an unsubmitted control nonce does not.
Latest result: one callback captured; summary
`anubis-data/training/20261101T052109-webwolf-callback/summary.json`. This is a local
receiver/correlation check only: it does not test a target-generated callback, an
Anubis SSRF verdict, or public Interactsh.
