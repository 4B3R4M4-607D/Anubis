# Labelled lab corpus

The labs are deterministic HTTP applications, not model training data. Their
purpose is to expose detector blind spots and turn each fix into a regression
case. A negative control is as important as a vulnerable application.

## Docker challenge benchmark

The README's Docker score is for **five named challenges**, not whole-application
completion. [The scorer](../scripts/benchmark-homelab.py) fixes the denominator
and matches each finding by title, route and parameter. A challenge counts as
**verified** only for a matching `verified` finding; a `potential` finding is
detected but not verified. The 2026-12-08 run scored DVWA 2/3, Juice Shop 1/1,
and WebGoat 0/1 verified: **3/5 (60%)**. All five yielded a signal. Every scan
was `partial`.

| Application | Selected challenge | Result |
| --- | --- | --- |
| DVWA `low` | SQL injection at `/vulnerabilities/sqli/`, `id` | `verified` |
| DVWA `low` | Open redirect at `/vulnerabilities/open_redirect/source/low.php`, `redirect` | `verified` |
| DVWA `low` | Reflected-XSS lead at `/vulnerabilities/xss_r/`, `name` | `potential` only |
| Juice Shop | Search SQL injection at `/rest/products/search`, `q` | `verified` |
| WebGoat | SQL injection lesson 2 at `/WebGoat/SqlInjection/attack2`, `query` | `potential` only |

DVWA `impossible` was a negative XSS control: it produced no matching XSS lead.
WebGoat's prepared-statement lesson was a negative SQLi control: it produced no
matching SQLi lead. Login and candidate endpoints were supplied by the training
scripts; this is a guided local profile, not a no-hint black-box run. Anubis did
not execute browser JavaScript or prove full exploit impact.

The local images used in this measurement were DVWA
`sha256:3ee612cf78bbccc98397775a2bb44ef5493914c7779112ab86f6f5c0961b9354`,
Juice Shop
`sha256:aacf3fd20e28435c76c152c48449d4f06e54e649cc7b7859e4e0823cb9a5548c`,
and WebGoat
`sha256:14015b0df3ca324d1bea36b6bc288c22f56d9363f51f6cd3d5028466c229ccc3`.
The Compose file uses mutable `latest` tags, so a later pull can change the
challenge implementation and score.

To repeat the run, prepare the three local Docker applications and their lab
accounts, install the pinned `parameter-special-chars` wordlist for Juice Shop,
then run these commands from the repository root:

```sh
ANUBIS_TRAIN_ONLY=dvwa python3 scripts/train-seven.py
ANUBIS_TRAIN_ONLY=dvwa ANUBIS_DVWA_SECURITY=impossible python3 scripts/train-seven.py
ANUBIS_TRAIN_ONLY=juice-shop python3 scripts/train-seven.py
python3 scripts/train-webgoat-sqli.py
python3 scripts/benchmark-homelab.py
```

The scorer reads the latest matching local `summary.json` and `result.json`
artifacts. Pass its `--dvwa-low`, `--dvwa-impossible`, `--juice-shop`, and
`--webgoat` flags to select exact summary files. Those artifacts remain in the
ignored private data home; the scorer prints which files it used. The other four
Docker applications are not in this denominator.

## Current 69 scenarios

| Family | Cases | Positive and negative variants |
| --- | ---: | --- |
| Git HEAD exposure | 10 | Symbolic, detached SHA-1/SHA-256, CRLF; patched 404, forbidden, soft-404, HTML decoy, invalid reference, disappearing exposure |
| HTTP redirect | 9 | 302/307/308; local allowlist, relative-only, body-only, HTTP 200 Location, fixed external destination, inconsistent confirmation |
| HTML reflection | 9 | Raw HTML, strict CSP, changing nonce, attribute/comment context; entity escaping, text/plain, JSON, forbidden response |
| API JSON input echo | 2 | Explicit JSON POST scalar echoed as JSON data (observation only) and patched no-echo response |
| File / source disclosure | 21 | `.env`/`.env.local`, `.git/config`, `.git/logs/HEAD`, `.DS_Store`, `.htpasswd`, PEM private key, source map; controls for 404, HTML decoy, magic-only DS_Store, out-of-bounds allocator, missing DSDB entry, invalid page size, text decoy, soft-404 and root-redirect entrypoints |
| SQL injection | 10 | MySQL signature (HTTP 200 and HTTP 500), distinct-error control; escaped input, documentation decoy, disappearing signature, WAF 403; numeric boolean differential plus constant and nonce-per-request controls |
| Static JS credentials | 3 | AWS key id, private key block; clean control with `sk_test_` prefix and short decoys |
| Coverage / access gates | 5 | HTTP 200 login form, DB-failure body, and controls (GET login form, registration form, generic DB timeout) |

Every case can assert findings, forbidden findings, coverage issues, forbidden
issue stages, expected scan status, and a raw canary that must never survive
redaction into evidence, PoC, URL or issue text. `anubis lab benchmark` prints
the reason each failing case failed.

Reflection positives mean **input reflection signal**, not XSS ground truth.
Comment/attribute cases intentionally remain candidates until context and browser
execution can be established. The benchmark must never count them as verified XSS.
Credential positives are observations: a pattern match does not prove the secret
is valid or privileged.

The API JSON echo pair measures whether an explicitly submitted scalar is echoed
back as JSON data. A positive control is an `observation`, not a vulnerability
candidate; the patched no-echo control must remain empty. This matrix does not
measure API vulnerability detection accuracy.

The extended corpus exposed a real blind spot during development: detached Git
HEAD files were missed by the initial symbolic-reference matcher. Both SHA-1 and
SHA-256 cases now exercise that path. A second defect skipped parameter testing
on 3xx responses, missing redirect inputs; redirect cases guard that behavior.
A third round of live-lab validation found that disclosure probes never ran when
the root redirected to a login page, never ran for path-scoped targets, and that a
wrong entrypoint produced an unexplained empty result; `env-after-redirect` and
the seed/path-scope coverage gates now hold those fixes.

## Run

```sh
./bin/anubis --home ./anubis-data lab benchmark
./bin/anubis lab cases
./bin/anubis --home ./anubis-data lab test --case git-soft404
./bin/anubis lab serve --case redirect-flaky
```

The benchmark writes a JSON artifact containing case labels, complete results,
timing and confusion matrices. A mismatch fails the command. A network/error-only
result cannot pass a negative case: requests must complete and fetch endpoints.

`lab test` stores one fixture scan in SQLite and exports evidence. `lab serve`
defaults to 127.0.0.1:38108; it can be used for curl or scanner integration when the
host allows sockets. No Docker or sudo is needed. `bash scripts/test-live-lab.sh`
performs a real-loopback smoke test when run outside the restricted sandbox.

## Quality boundary

Passing these scenarios is not proof of coverage for all Git deployments,
redirect handling, file disclosure or XSS. Missing families include browser DOM
execution, framework sanitization, hydration, WAF variants, cache poisoning,
multi-step flows, and cross-file JavaScript data flow. Source-map detection exists
but its value depends on the operator reviewing whether application sources are
included. Add cases before promoting detectors in those families. Do not tune
solely to one bug-bounty program.

Budget behaviour is part of the corpus contract: discovery traffic cannot spend
the reserved verifier tail, so a page-budget flood must still leave verification
requests. `TestCrawlStopsBeforeVerifierBudget` and
`TestVerificationReserveIsElastic` hold that invariant; per-scan
`requests_by_stage` makes it auditable.

Installer, scope, HTTP retry/budget, proxy, SQLite and UI tests are additional
engineering regression tests; they are not counted as vulnerability samples.

Eight additional cookie-hygiene regressions cover missing/proper Secure and
HttpOnly flags, SameSite=None combinations, analytics-versus-session semantics,
HTTP-versus-HTTPS and Expires dates containing commas. They exercise the complete
HTTP scan path against JSON responses. Cookie values must never appear in output;
all these flags stay informational rather than verified vulnerabilities.
