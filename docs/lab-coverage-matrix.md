# Lab coverage matrix (2026-11-01)

This matrix records what was actually exercised per application, not what the
applications are known to contain. A blank "observed" cell is a coverage gap, not
a clean result. Every row was produced by `scripts/train-seven.py` with the
built-in engine only (`--builtin-only`), 2 threads, 10 rps, 60 pages, depth 3 and
a 500-request budget.

Environment: `anubis-labs` compose project on loopback 38101-38107. Seven-app
curriculum ran on 2026-11-01 with fixture login for DVWA, bWAPP, WebGoat, WebWolf,
and VulnNodeApp. WebGoat and WebWolf seeds were reached. All scans are partial;
the table records exercised coverage, not a clean result.

Artifacts: `anubis-data/training/20261101T015543-curriculum/` plus the DVWA
impossible negative control in `20261101T014128-curriculum/` (ignored by Git).

## Session and method matrix

| Application | Session | Seed reached | Requests (crawl/verify) | Endpoints | Surfaces | Verdicts |
| --- | --- | --- | --- | --- | --- | --- |
| Juice Shop `38101` | anonymous | yes | 63 (32/31) | 30 | 11 | 1 verified |
| VulnerableApp `38103` | anonymous | yes | 69 (60/9) | 60 | 0 | 4 observations |
| DVWA `38102` (low) | fixture authenticated | yes | 117 (56/61) | 54 | 16 | 2 verified, 1 potential |
| DVWA `38102` (impossible) | fixture authenticated | yes | 114 (55/59) | 56 | 14 | 0 (negative control; workflow 2/2 passed) |
| VulnNodeApp `38107` | fixture authenticated | yes | 258 (25/233) | 25 | 9 | 2 verified, 2 potential |
| bWAPP `38106` | fixture authenticated | yes | 101 (62/39) | 60 | 12 | 4 potential |
| WebGoat `38104` | fixture authenticated | yes | 38 (12/26) | 12 | 0 | 7 observations |
| WebWolf `38105` | fixture authenticated | yes | 38 (11/27) | 11 | 3 | 9 observations |

## Per-module expected versus observed

| Module / endpoint | Method | Expected control | Observed | Verdict | Scan ID |
| --- | --- | --- | --- | --- | --- |
| Juice Shop `/rest/products/search?q=` | GET | SQLi present in the shipped app | `Error-based SQL injection` (high) on `q`, verified by signature + control + repeat | correct positive | `635961f2eaedcc0682bc79e5` |
| DVWA `/vulnerabilities/sqli/` (low) | GET | SQLi present at low security | `Error-based SQL injection` (high) on `id`; MySQL/MariaDB signature via HTTP 500 fatal-error body | correct positive | `1baf866c8b7641fabee5e920` |
| DVWA `/vulnerabilities/sqli/` (impossible) | GET | parameterised, must not fire | no SQLi finding, no reflection candidate; two-step nonce workflow passed | correct negative | `bcec3f6eaeb77da98e735527` |
| DVWA `/vulnerabilities/open_redirect/` | GET | open redirect present | `Parameter-controlled external HTTP redirect` (verified) with relative-value control | correct positive | `1baf866c8b7641fabee5e920` |
| DVWA `/vulnerabilities/xss_r/?name=` (low) | GET | raw reflection, escaped control at `impossible` | potential reflection at `low`; 0 candidates at `impossible` | correct, XSS stays potential | `1baf866c8b7641fabee5e920`, `bcec3f6eaeb77da98e735527` |
| VulnNodeApp `/error-based-sqli?id=` | GET | SQLi present | `Error-based SQL injection` (high) | correct positive | `529ee66d0526e8ab63bf6aaf` |
| VulnNodeApp `/idor?id=` | GET | numeric identifier reused in a query | `Error-based SQL injection` (high); the same `id` also drives an object lookup, so the IDOR question is separate and unresolved | positive detection, IDOR/BOLA unassessed | `529ee66d0526e8ab63bf6aaf` |
| VulnNodeApp `/arbitrary-file-retrieval?filename=` | GET | file read via explicit SecLists candidate + marker | pinned LFI list, filter `etc/passwd`, maximum 12; 4 tried, marker repeated once, 8 selected entries untried | positive canary control; potential only, impact remains operator review | `529ee66d0526e8ab63bf6aaf` |
| bWAPP `/xss_get.php` | GET | raw reflection in two parameters | 4 potential reflections (`firstname`, `lastname`) | correct, XSS stays potential | `6ae84e834c9a9d9df9421466` |
| bWAPP SQLi lessons | GET/POST | SQLi present | not reached: crawler hit the page budget before those modules; no request budget left for their parameters | gap | `682b86c039a0c8b63c6ad7c0` |
| WebGoat `/WebGoat/` and WebWolf `/WebWolf/` seeds | GET | authenticated learning apps | 38 and 38 requests, 12 and 11 endpoints; 7 and 9 observations, no verified/potential findings | access reached, lesson-specific authenticated workflows remain unassessed | `34ca1f1458412590b8294f8c`, `de56baaea591c4b2a78304ae` |
| VulnerableApp `/VulnerableApp/*` | GET/JSON/POST | many lessons | 60 endpoints fetched, 9 verify requests: module routes are path-based with POST/JSON bodies, which GET-only profile does not schedule | gap (method profile) | `b12609b6b22a7e0aa91fb635` |
| Juice Shop `/api/*` writes, basket, reviews | POST/PUT | not scheduled | recorded as surfaces with `method not scheduled by GET-only profile` | gap (policy) | `a6b47ef3f8948e9b09149468` |

## Gap reasons, kept separate from detector false negatives

1. **Method profile.** The engine schedules GET and only POST actions the operator
   authorises (`--post-form`, `--request-file`). JSON and multipart bodies are not
   implemented, so VulnerableApp's lesson API and Juice Shop's write endpoints stay
   unassessed.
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
