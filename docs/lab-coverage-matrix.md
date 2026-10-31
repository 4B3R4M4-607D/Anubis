# Lab coverage matrix (2026-11-01)

This matrix records what was actually exercised per application, not what the
applications are known to contain. A blank "observed" cell is a coverage gap, not
a clean result. The seven-app baseline rows were produced by
`scripts/train-seven.py` with the built-in engine only (`--builtin-only`), 2 threads,
10 rps, 60 pages, depth 3 and a 500-request budget. Targeted follow-up lesson rows
state their own scan IDs and limits.

Environment: `anubis-labs` compose project on loopback 38101-38107. Seven-app
curriculum ran on 2026-11-01 with fixture login for DVWA, bWAPP, WebGoat, WebWolf,
and VulnNodeApp. WebGoat and WebWolf seeds were reached. All scans are partial;
the table records exercised coverage, not a clean result.

Artifacts: latest rerun `anubis-data/training/20261101T041050-curriculum/`, previous
`20261101T034659-curriculum/`, earlier
round-robin baseline `anubis-data/training/20261101T020856-curriculum/`, plus the DVWA
impossible negative control in `20261101T014128-curriculum/` (ignored by Git).

Latest seven-app scan IDs: Juice Shop `1920e3a3475106047911dabe`, DVWA low
`eba0101884aad72247106721`, VulnerableApp `9963ddbbbc893a02173e3791`, WebGoat
`cc410ed3ac7e71c9a5604aac`, WebWolf `507c8eba0dcc4bcb47c69b32`, bWAPP
`3cb5027da1acd2aed2e9b20e`, and VulnNodeApp `dbdae4de6249fbffd0336d50`.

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

| Module / endpoint | Method | Expected control | Observed | Verdict | Scan ID |
| --- | --- | --- | --- | --- | --- |
| Juice Shop `/rest/products/search?q=` | GET | SQLi present in the shipped app | `Error-based SQL injection` (high) on `q`, verified by signature + control + repeat | correct positive | `462544ef240a3c879eebfeff` |
| Juice Shop `/rest/user/login` | explicit JSON POST with dummy invalid credentials | login rejection must not be promoted to a vulnerability; protected/denied responses are coverage gaps | HTTP 401; Anubis recorded `access: explicit request denied` and did not mutate/probe body fields after rejection | access gate behaved as designed; login-abuse detection remains unassessed | `7e8569d79ac99d4c5637d88a` |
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
| bWAPP `/sqli_6.php` low | explicit POST form | SQLi present in SQL Injection (POST/Search) lesson | exact `--post-form` action authorized once; POST returned 200, built-in verifier confirmed error signature/control/repeat on `title`; PoC uses curl POST and redacts cookie | correct positive; 6 requests | `b1bf74a01ce097b84b1d32dc` |
| bWAPP `/sqli_6.php` high | explicit POST form | patched control at high level | 8 requests; 0 verified/potential findings; POST route still returned 200 | correct negative for POST SQLi detector | `53cf71c6be8cd59f10a35e04` |
| bWAPP SQLi + sqlmap | GET | deterministic tool corroboration, low level | managed sqlmap 1.10.11 reached 33-request tool allowance; gateway denied the next request and terminated the subprocess. No sqlmap finding before budget; built-in SQLi finding remained verified. | tool corroboration inconclusive, budget limit correctly enforced | `1e7df4dbba3705f003d5ae58` |
| WebGoat `/WebGoat/` and WebWolf `/WebWolf/` seeds | GET | authenticated learning apps | 38 and 38 requests, 12 and 11 endpoints; 7 and 9 observations, no verified/potential findings | access reached, lesson-specific authenticated workflows remain unassessed | `c6db8fedcb59013a2051b11b`, `f5e33279081135e854a53323` |
| VulnerableApp `/VulnerableApp/*` | GET/JSON/POST | many lessons | 60 endpoints fetched, 9 verify requests: module routes are path-based with POST/JSON bodies, which GET-only profile does not schedule | gap (method profile) | `55eeda95afbdbf7cbbcd9bb5` |
| VulnerableApp Authentication LEVEL_8 | POST form → JSON | explicit request-file transport control; dummy credentials | POST returned HTTP 200 JSON `Invalid credentials`; GET to the same POST-only route returned 405. Anubis records both methods and no longer treats this expected 405 as a failed seed when the explicit method succeeded. No vulnerability verdict claimed. | method/API transport control passed | `b523d9ceb8148a534e9ad859` |
| VulnerableApp Authentication LEVEL_9 | POST form → JSON | secure generic-error negative control | nonexistent `anubis-invalid-user` and known test username `admin_weak` both returned the same generic `Invalid credentials`; Anubis produced 0 potential/verified findings. Username-enumeration detector is not implemented, so this validates the control response and request path only. | negative control observed; detector gap remains | `2784465e9d90e538d0ceb271` |
| VulnNodeApp `/blind-sqli` | explicit authenticated JSON POST | JSON body parsed; bounded SQLi controls preserve JSON sibling fields | POST returned HTTP 200 HTML, 17 requests; no error signature/differential, 0 findings. Direct lab controls (baseline, quote, benign suffix, truthy/falsy) all returned 200 with no DB error. | transport verified; blind SQLi remains inconclusive for the current response-based checks | `31ba44e2cc1527af022ec41b` |
| Juice Shop `/api/*` writes, basket, reviews | POST/PUT | not scheduled | latest curriculum remains GET-oriented; write routes are not covered | gap (policy) | `8c7625546ec8c874a3588c1d` |

## Gap reasons, kept separate from detector false negatives

1. **Method profile.** The engine schedules GET and only POST actions the operator
   authorises (`--post-form`, `--request-file`). Top-level scalar JSON and urlencoded
   request bodies are supported when explicitly supplied; automatic API catalog
   parsing, nested JSON traversal, multipart, and API method discovery remain gaps.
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
