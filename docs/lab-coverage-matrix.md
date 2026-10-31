# Lab coverage matrix (2026-11-01)

This matrix records what was actually exercised per application, not what the
applications are known to contain. A blank "observed" cell is a coverage gap, not
a clean result. Every row was produced by `scripts/train-seven.py` with the
built-in engine only (`--builtin-only`), 2 threads, 10 rps, 60 pages, depth 3 and
a 500-request budget.

Environment: `anubis-labs` compose project on loopback 38101-38107, all services
`Up`. WebGoat and WebWolf were not exercised this round: the fixture login in the
harness uses `admin-webgoat`, and the operator-owned account from the previous
session was not re-supplied. That is an access gap, not a detector result.

Artifacts: `anubis-data/training/20261101T0101*-curriculum/` (ignored by Git).

## Session and method matrix

| Application | Session | Seed reached | Requests (crawl/verify) | Endpoints | Surfaces | Verdicts |
| --- | --- | --- | --- | --- | --- | --- |
| Juice Shop `38101` | anonymous | yes | 63 (32/31) | 30 | 11 | 1 verified |
| VulnerableApp `38103` | anonymous | yes | 69 (60/9) | 60 | 0 | 4 observations |
| DVWA `38102` (low) | fixture authenticated | yes | 117 (56/61) | 54 | 16 | 2 verified, 1 potential |
| DVWA `38102` (impossible) | fixture authenticated | yes | 114 (56/58) | 56 | 14 | 0 (negative control) |
| VulnNodeApp `38107` | fixture authenticated | yes | 256 (25/231) | 25 | 9 | 2 verified, 3 potential |
| bWAPP `38106` | fixture authenticated | yes | 101 (62/39) | 60 | 12 | 4 potential |
| WebGoat `38104` / WebWolf `38105` | not supplied | n/a | 0 | 0 | 0 | access gap |

## Per-module expected versus observed

| Module / endpoint | Method | Expected control | Observed | Verdict | Scan ID |
| --- | --- | --- | --- | --- | --- |
| Juice Shop `/rest/products/search?q=` | GET | SQLi present in the shipped app | `Error-based SQL injection` (high) on `q`, verified by signature + control + repeat | correct positive | `a6b47ef3f8948e9b09149468` |
| DVWA `/vulnerabilities/sqli/` (low) | GET | SQLi present at low security | `Error-based SQL injection` (high) on `id`; MySQL/MariaDB signature via HTTP 500 fatal-error body | correct positive | `75b438d0754a9c1ad98c94de` |
| DVWA `/vulnerabilities/sqli/` (impossible) | GET | parameterised, must not fire | no SQLi finding, no reflection candidate; two-step nonce workflow passed | correct negative | `208008c4f165abe175bfbbef` |
| DVWA `/vulnerabilities/open_redirect/` | GET | open redirect present | `Parameter-controlled external HTTP redirect` (low), verified with relative-value control | correct positive | `75b438d0754a9c1ad98c94de` |
| DVWA `/vulnerabilities/xss_r/?name=` (low) | GET | raw reflection, escaped control at `impossible` | potential reflection at `low`; 0 candidates at `impossible` | correct, XSS stays potential | `75b438d0754a9c1ad98c94de`, `208008c4f165abe175bfbbef` |
| VulnNodeApp `/error-based-sqli?id=` | GET | SQLi present | `Error-based SQL injection` (high) | correct positive | `3abc2f0e80ca2e79e13193a8` |
| VulnNodeApp `/idor?id=` | GET | numeric identifier reused in a query | `Error-based SQL injection` (high); the same `id` also drives an object lookup, so the IDOR question is separate and unresolved | positive detection, IDOR/BOLA unassessed | `3abc2f0e80ca2e79e13193a8` |
| VulnNodeApp `/arbitrary-file-retrieval?filename=` | GET | file read via explicit OS canary marker | operator-supplied `../../../../etc/os-release` + `PRETTY_NAME=` marker repeated; potential path traversal candidate | positive canary control; impact remains operator review | `73ce3c0a460a1ce1806e262b` |
| bWAPP `/xss_get.php` | GET | raw reflection in two parameters | 4 potential reflections (`firstname`, `lastname`) | correct, XSS stays potential | `682b86c039a0c8b63c6ad7c0` |
| bWAPP SQLi lessons | GET/POST | SQLi present | not reached: crawler hit the page budget before those modules; no request budget left for their parameters | gap | `682b86c039a0c8b63c6ad7c0` |
| VulnerableApp `/VulnerableApp/*` | GET/JSON/POST | many lessons | 60 endpoints fetched, 9 verify requests: the module routes are path-based with POST/JSON bodies, which the GET-only profile does not schedule | gap (method profile) | `19a4cf0b6f2d4a12e269cbc2` |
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
