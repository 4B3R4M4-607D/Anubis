# Labelled lab corpus

Anubis uses Docker applications for integration measurements and deterministic
in-memory HTTP fixtures for labelled regression tests. Neither is model training
data. Negative controls are part of both measurements.

## Expanded nine-instance API benchmark

The original seven applications remain the release baseline. An additional
pair of pinned [VAmPI](https://github.com/erev0s/VAmPI) containers exercises
OpenAPI 3 discovery, API login enumeration, and cross-session object access. Both
containers use image digest
`sha256:0a5a224b6e14ae7da6a6ea265178ff71286ff903aec74adee98f660bb0e4ca12`.
The vulnerable instance is at `127.0.0.1:38109`; the mode-0 instance is at
`127.0.0.1:38110`. VAmPI documents that some routes remain vulnerable in mode
0, so this pair is a negative control **only for the two explicitly tested cases**.

Start all existing applications and the API pair with:

```sh
docker compose -f lab/docker/compose.yaml --profile extended --profile legacy --profile source --profile api up -d
curl --noproxy '*' http://127.0.0.1:38109/createdb
curl --noproxy '*' http://127.0.0.1:38110/createdb
make build
python3 scripts/train-seven.py
python3 scripts/benchmark-vampi.py
# Repeat the two commands above three times, collecting each summary path.
python3 scripts/benchmark-expanded.py \
  --seven-summary anubis-data/training/<seven-run-1>/summary.json \
  --seven-summary anubis-data/training/<seven-run-2>/summary.json \
  --seven-summary anubis-data/training/<seven-run-3>/summary.json \
  --vampi-summary anubis-data/training/<vampi-run-1>/summary.json \
  --vampi-summary anubis-data/training/<vampi-run-2>/summary.json \
  --vampi-summary anubis-data/training/<vampi-run-3>/summary.json
```

`/createdb` is a one-time lab setup operation; the scanner excludes it. The
expanded checker requires three independent nine-instance runs, the existing
seven-app gate in each run, OpenAPI coverage in both VAmPI modes, the login
control's expected behavior, and no scanner GET to
`/createdb`. The [2026-12-08 sanitized record](../benchmarks/expanded-homelab-2026-12-08.json)
shows 8 verified findings across the seven original apps in each run and 7
indexed OpenAPI surfaces per VAmPI scan. Explicit login and object-access
probes each produced a `potential` lead only in the vulnerable mode: TP 1,
FN 0, FP 0 for each case in each run. The object probe first confirms two
distinct authenticated identities through a scoped session-check endpoint.
Neither lead is a `verified` vulnerability claim. This is not a whole-app
accuracy score.
The [discovery audit](../benchmarks/discovery-audit-2026-12-08.json) records
visited GET URLs, endpoints, eligible surfaces, request stages and issue counts
for all 27 scans. Reproduce it from local raw artifacts with
`python3 scripts/audit-discovery-coverage.py --output benchmarks/discovery-audit-2026-12-08.json`.
Each service's counts were identical in the three runs, but every scan was
`partial`. These are observed counts; the labs have no labelled inventory of
all reachable routes, so they cannot be converted to discovery recall.

The OpenAPI fix treats an empty `servers.url` as the API root. The crawler also
blocks state-changing setup paths such as `/createdb`, even when a catalog
advertises them as GET operations.
The current WebGoat image can report Docker `unhealthy` because its bundled
healthcheck invokes `curl`, which is absent inside that image. The curriculum
uses the actual login and endpoint responses for reachability; this image
healthcheck result is not treated as a scanner verdict.

## Docker lab scores

The README reports verified findings and scan time for all seven applications
from one bounded pass. The seven-app table below also gives request and memory
measurements. Only two applications currently have validated challenge catalog
denominators; their separate scores follow. Four are unscored and WebWolf is a
helper app. A
sanitized [result snapshot](../benchmarks/docker-homelab-2026-12-08-gate.json) records
image hashes, scan IDs and counts. Raw scan results remain in the ignored local
Anubis data home. No percentage is inferred from a handful of selected cases.
The [distribution gate record](../benchmarks/distribution-gate-2026-12-08.json)
preserves the counts and timing for all three independent runs.

| Lab and catalog unit | Completion | Found / total |
| --- | ---: | ---: |
| DVWA, visible vulnerability modules at `low` security | 10.5% | 2/19 |
| OWASP Juice Shop, Docker-enabled native scoreboard challenges | 0% | 0/100 |
| OWASP VulnerableApp | Not scored | — |
| WebGoat | Not scored | — |
| WebWolf | N/A (helper app) | — |
| bWAPP | Not scored | — |
| VulnNodeApp | Not scored | — |

**DVWA.** The exact local image used was
`sha256:3ee612cf78bbccc98397775a2bb44ef5493914c7779112ab86f6f5c0961b9354`.
Its vulnerability menu contains 19 visible modules. An authenticated,
`builtin-only` local scan made 116 requests and produced `verified` findings in
two module paths: SQL injection and open redirect. It ended `partial`. The
[scorer](../scripts/benchmark-homelab.py) counts distinct visible modules with
at least one `verified` finding. Other security levels and DVWA's intentionally
[undocumented vulnerabilities](https://github.com/digininja/DVWA/blob/master/README.md)
are outside this denominator, so 2/19 is a **visible-module score**, not the
fraction of every vulnerability in DVWA.

**Juice Shop.** The exact local image used was
`sha256:aacf3fd20e28435c76c152c48449d4f06e54e649cc7b7859e4e0823cb9a5548c`.
The [scoreboard runner](../scripts/benchmark-juice-scoreboard.py) starts a new
container, reads `/api/Challenges`, runs one anonymous root scan with built-in
checks, then reads the native scoreboard again and stops the container. The
catalog contained 118 entries; 18 were marked disabled in Docker. Of the 100
remaining challenges, zero changed from unsolved to solved after 30 scanner
requests. The scan ended `partial`. This measures **native challenge completion**,
which is stricter than Anubis reporting a potential or verified finding. Some
challenge dependencies were unavailable in this Docker environment.

The two scored rows use different lab-provided units; do not add their
numerators or compare the percentages as a scanner accuracy ranking. A fresh
seven-app scan pass on 2026-12-08 at 23:28 WIB completed with `partial` status
for every app.
This is the third of three independent runs that passed the distribution gate:

| Application | Requests | Wall time | Peak scanner RSS | Verified findings |
| --- | ---: | ---: | ---: | ---: |
| OWASP Juice Shop | 67 | 6.8 s | 44.5 MiB | 1 |
| DVWA | 115 | 11.6 s | 23.5 MiB | 2 |
| OWASP VulnerableApp | 73 | 7.3 s | 21.9 MiB | 1 |
| WebGoat | 44 | 4.4 s | 24.4 MiB | 1 |
| WebWolf | 38 | 3.8 s | 22.7 MiB | 0 |
| bWAPP | 112 | 11.2 s | 25.8 MiB | 1 |
| VulnNodeApp | 258 | 25.9 s | 25.3 MiB | 2 |

Per-scan IDs and exact metrics are in the sanitized snapshot. Wall times and
RSS were sampled from the Anubis process; application startup is excluded.

Verified findings are detector outcomes; they do not prove a native challenge
was solved. [WebWolf is WebGoat's helper application](https://owasp.github.io/www-project-webgoat/)
and has no standalone challenge catalog. The other unscored applications lack a
version-pinned full catalog with a mapping from scanner evidence to challenges.
The older five-case selected-challenge exercise was removed from the README
because it could not serve as a whole-lab denominator.

To rerun with the same local images, prepare DVWA and its database/login, then:

```sh
ANUBIS_TRAIN_ONLY=dvwa python3 scripts/train-seven.py
python3 scripts/benchmark-juice-scoreboard.py --image sha256:aacf3fd20e28435c76c152c48449d4f06e54e649cc7b7859e4e0823cb9a5548c
python3 scripts/benchmark-homelab.py
```

The first command uses the prepared local DVWA Compose lab. The Juice Shop
runner creates its own fresh container. The final command selects the latest
matching local artifacts; pass `--dvwa-summary` and `--juice-summary` to select
exact files. Both scripts score only local data and publish no sessions or raw
responses. Use `--seven-summary` to pin the seven-app evidence file.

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
