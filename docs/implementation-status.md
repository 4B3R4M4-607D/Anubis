# Implementation status

The product design is approved. A milestone is complete only after its code and
checks pass. Current status is supervised beta for authorized, operator-led
greybox assessments; external readiness remains conditional on live scope/rules
review and real-engagement validation. See [readiness](readiness.md) and the
[scope gate](scope-validation.md).

## Current revision — 2 November 2026

Optional WPScan support is implemented behind `--wpscan`; the managed gem/database
are user-local and no-sudo. `--wpscan-apikey` or `WPSCAN_API_TOKEN` opts into
WPScan's external vulnerability API. Local WPScan 4.2.0 fixture run completed
within the gateway budget (5 tool requests); this validates integration mechanics,
not advisory accuracy or coverage on a full WordPress lab. WPScan auth forwarding
and API-key-backed advisory validation remain open. See [WPScan operator details](advanced-reference.md#optional-wordpress-assessment-with-wpscan).

Anubis supports assessment with or without an operator-supplied authenticated
session. Repeatable `-H` / `--header` and `--headers-file` are implemented. Headers
are injected at the guarded HTTP boundary for built-in checks and tool proxy
requests. Only explicit target URL origins receive them; wildcard discovery,
cross-scheme/port redirects and out-of-scope routes do not inherit credentials.
Header values are runtime-only, with known credential redaction in evidence,
tool audits, progress output, SQLite and reports. Curl PoCs preserve header names
and use placeholders. Results retain only header names and authorized origins.
Automatic login, token refresh and multi-role/business-logic verification remain
unimplemented; 401/403 responses become access coverage gaps.

Local service access now works. Juice Shop (38101), DVWA (38102), WebGoat
(38104; WebWolf 38105), VulnerableApp (38103), bWAPP (38106) and VulnNodeApp
(38107) are deployed and reachable. The older notes below about socket/Docker
isolation describe previous sessions. WebGoat's unhealthy flag comes from a missing `curl` binary in
its image healthcheck; its HTTP login page responds, and the container/account
was not recreated.

The VulnNodeApp upstream Dockerfile used `RUN COPY`, which incorrectly invokes
COPY in a shell. Compose now selects the lab-owned corrected Dockerfile and a
matching ignore file. Its source checkout remains unchanged at
`3393db1ae7813128067c8d243985b9cef57abcb1`. The app/database start successfully;
fixture login with email `fixture@example.invalid` / password `labpass` reaches a
protected database-backed page. bWAPP initially returned HTTP 200 containing
`Unknown database 'bWAPP'`; first-time installation created its missing database,
and `bee` / `bug` login now reaches its portal. Existing app databases/volumes
were not reset. VulnerableApp's actual entrypoint is `/VulnerableApp/`, not `/`.
These are lab readiness checks, not vulnerability-detection coverage measurements.

Authenticated DVWA validation:

- Negative control redirects anonymous access to login. A session supplied by
  Cookie reaches `/vulnerabilities/xss_r/` with HTTP 200.
- Built-in run `f4b8f81e665c8d94a5b7aaf4`: 16 requests, 12 endpoints, 1 potential
  HTML-reflection candidate, 0 verified. The page budget leaves coverage partial.
- Managed run `b477d841f52317f421413da5`: 117 requests, 12 endpoints, 1 potential,
  0 verified. Katana and bundled-template Nuclei exited successfully. Dalfox was
  terminated at the deliberately short 90-second scan deadline; status is
  cancelled and its error is retained. Managed Semgrep is unavailable in that
  home. This does not establish full adapter compatibility or full coverage.
- Both runs checked that the exact PHPSESSID was absent from CLI output,
  retained artifacts and SQLite, and that curl PoCs contained Cookie placeholders.
- Final build, `go test ./...`, `go vet ./...` and `go test -race ./...` passed.
- Repeat with `DVWA_LAB_PASSWORD=... python3 scripts/test-dvwa-auth.py`; use
  `--managed --home anubis-data/managed-lab` to exercise installed managed tools.
  This loopback-only helper obtains a lab session outside the scanner and removes
  its temporary private header file. It does not reset the app/database.

Regression tests cover header parsing/repetition, protected endpoints, exact
origin restriction, caller-header immutability, HTTP and HTTPS gateways,
cross-origin redirects, 401 coverage, artifact/audit redaction, redacted CLI
errors, and blocked logout/password-change GET routes. The labelled 403 case now
expects partial coverage rather than a completed scan. The 28-case corpus still
measures only its labelled detectors, not general FP/FN rates.

## M1 — Foundation (complete)

- Go module, binary entrypoint, build/test commands.
- Private data directory configuration and SQLite schema version 1.
- Domain, wildcard, URL and file scope rules with OOS precedence.
- Local `scope check` command with JSONL decisions.
- Direct process runner with timeout, cancellation, bounded output, and a minimal environment.
- Registry for seven approved tools and `doctor` version probes.
- `init`, `version`, and `scans list` CLI commands.
- Unit and local integration tests.

Verification on Linux x86_64 / Go 1.26.5:

- `go test ./...` passed.
- `go vet ./...` passed.
- `go test -race ./...` passed.
- `make build` passed; binary generated at `bin/anubis` (approximately 7.6 MiB).
- Binary smoke tests passed for version, init, doctor, scans list, and wildcard/OOS matching.

Dependencies were resolved from the local module cache because network access was
blocked. SQLite uses `github.com/mattn/go-sqlite3` v1.14.28; building requires CGO
and a C compiler, running does not. Its bundled C source emits a const-qualifier
compiler warning; it did not prevent build or tests. No external target was scanned.

## M2 — Managed tool lifecycle

Official release resolution, checksums/provenance, safe extraction, atomic install,
compatibility probes, update checks, rollback, snapshots, and `--no-update`.
Semgrep needs a separate runtime/install strategy. System dependency installation
must remain separate from non-interactive scans.

Implemented: official binary download with published SHA-256 checks, guarded
archive extraction, atomic version activation, local import, rollback and per-scan
executable snapshots. Semgrep has a wheel-only private venv installer. Nuclei
templates can update/import to content-addressed snapshots. `--no-update` skips
update/download calls. Tests cover snapshots, corruption and archive rejection.
Live upstream downloads and Semgrep installation remain untested here due to
network restrictions. Publisher provenance/signature verification beyond release
checksums remains future work.

## M3 — Discovery pipeline

Job lifecycle/checkpoints, global concurrency, scope enforcement at request and
redirect boundaries, Subfinder/dnsx/httpx/Katana adapters, endpoint normalization,
coverage gaps, adaptive throttle and bounded retry.

Implemented: built-in HTTP crawler, guarded DNS/dialing, scope/OOS at each request,
RPS and concurrency limits, request/page/duration budgets, 429/503 retry with
Retry-After, Subfinder/Katana adapters, scan exclusion lock, partial results and
stale-running recovery. dnsx/httpx subprocess adapters and true scan resume are
not implemented; guarded built-in transport currently fills those roles.

## M4 — Detection and verification

Nuclei/Dalfox/Semgrep adapters, JS artifacts, approved non-destructive rules,
observation normalization, XSS and redirect verifiers, evidence redaction,
deduplication and reproducible PoC generation.

Implemented: Git HEAD and HTTP redirect verification with controls, HTML-reflection
candidates, static JS observations, Semgrep local-rule adapter, Nuclei/Dalfox
candidate parsers/execution adapters, and redacted execution artifacts. External
HTTP scanners are configured through a shared HTTP/HTTPS gateway. Browser XSS
execution, advanced grouping and live compatibility tests are pending. XSS is
never promoted to verified from string reflection alone.

## M5 — Reports and local reader

Three Markdown outputs, terminal summary, severity counts, partial-scan reporting,
and `anubis serve` bound to 127.0.0.1:6969 with escaped evidence and read-only pages.

Implemented and tested using in-memory requests. Actual listener startup cannot
be exercised in this sandbox. SQLite schema 2 stores normalized findings and the
complete scan-result snapshot. Final impact assessment/screenshots/submission
remain the human pentester's responsibility.

## M6 — Release gate

Regression labs including vulnerable and patched cases, scope escape tests,
non-root installation, update failure recovery, cron interruption/recovery,
adapter version compatibility and resource benchmarks. Verified labels must
depend on vulnerability-specific evidence; no guarantee of daily/weekly findings.

The corpus now includes 28 independent labelled applications plus the initial
vulnerable/patched lab, with JSON benchmark artifacts and per-detector confusion
matrices. Docker Compose for the six apps in `lab/target` is prepared; deployment
is pending host execution because Docker socket access is denied in this session.
See `docs/docker-lab-todo.md`. No live private program assessment has been started.

This is an experimental alpha, not a completed V0 release. Synthetic-corpus
success does not establish real-world recall or readiness for unattended scanning.

## Latest local verification

- Build, `go vet ./...`, and `go test -race ./...` passed.
- Binary `lab benchmark`: 28 passed, 0 failed. Git/redirect matrix TP=7, FP=0,
  FN=0, TN=12; HTML-reflection signal matrix TP=5, FP=0, FN=0, TN=4.
- Initial vulnerable lab: 2 verified, 1 potential, 4 observations; patched lab:
  0 verified, 0 potential, 0 observations.
- Binary is approximately 17 MiB. RAM comparisons with Burp have not been measured.
- All-profile Docker Compose validation and shell syntax checks passed. Containers
  are not deployed: Docker daemon access is denied from the current sandbox.
- Host instructions and port preflight use loopback ports 38101–38107; the custom
  fixture server defaults to 38108. Existing services/images have not been removed.

## Core Docker host handoff

The operator deployed Juice Shop, DVWA/MariaDB and WebGoat, but reported no host
port mappings and an unhealthy WebGoat. The initial internal-only network design
did not support the requested host publishing. Compose now adds an `edge` proxy
on ingress plus lab networks; applications/databases remain lab-only. Static
topology validation rejects the original mistake. Host apply and WebGoat health
diagnosis are pending; this session still cannot access the Docker daemon.
Instructions: `docs/docker-core-repair.md`. No additional vulnerable apps started.

The scanner also checks cookie hygiene as informational observations, including
on JSON responses. Eight positive/negative regressions cover Secure, HttpOnly,
SameSite=None and Expires parsing without promoting cookie names to proven
authentication vulnerabilities or persisting cookie values.
