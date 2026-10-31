# Current progress

Updated 2026-11-01 (second update of the day). Status: experimental alpha; release
validation incomplete. Developer pengganti: mulai dari [TODO berurutan](developer-todo.md).
Current behavior and measured evidence are detailed in
[hermes.md](hermes.md) (latest session log), [lab coverage matrix](lab-coverage-matrix.md)
and [training continuation](training-continuation.md). Historical logs describe their
own source versions and must not override this board.

## Implemented

- Local deterministic Go CLI, SQLite schema 3, Markdown/JSON evidence and read-only
  localhost reader. Runtime has no LLM dependency.
- Scope/OOS, DNS pinning, exact-origin sessions, rate/concurrency limits, bounded
  retries and total request budget with verifier reserve and per-stage/tool counts.
- Manual headers and Netscape cookies, runtime secret redaction, scoped HTTP/HTTPS
  tool gateway. Login and session-cookie renewal remain operator responsibilities.
- HTML/forms/static JS discovery including clicked submit controls, opt-in
  robots/sitemaps, explicit GET/POST request files and exact POST form-action
  authorization. Sensitive forms stay manual.
- Fresh form nonce preflight for selected requests; typed sequential workflows
  with assertions, bounded extraction (`input:` and `json:` dotted paths), encoded
  interpolation including JSON string values, and post-interpolation header/scope
  revalidation. Failed workflows stop; POST is not automatically retried; extracted
  values become runtime secrets. Explicit request files now probe top-level scalar
  JSON POST fields and parse JSON reflection as potential; no automatic API-form
  discovery, nested scalar traversal, multipart or SQLi JSON replay yet.
- Built-in detection: verified Git (`HEAD`, `config`, `logs/HEAD`), dotenv
  (`.env`, `.env.local`, `.env.production`), `.DS_Store`, `.htpasswd`, PEM private
  key and source-map disclosure; verified parameter-controlled open redirect;
  verified error-based SQL injection; potential unescaped HTML reflection and
  boolean SQL differential; static JS credential/sink observations.
- Managed Katana/Nuclei/Dalfox/Semgrep/sqlmap/Interactsh toolchain paths. Detection-only
  GET sqlmap is opt-in. Tool presence and template versions vary by data home: inspect
  doctor.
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

Six applications plus the WebWolf companion are running. Curriculum rerun
2026-11-01 (built-in engine only): Juice Shop 63 requests/30 endpoints (1 verified
SQLi), VulnerableApp 69/60 (0 verified, method-profile gap), DVWA low 117/54
(1 verified SQLi, 1 verified open redirect, 1 potential reflection), DVWA impossible
114/56 (0 findings, negative control), VulnNodeApp 252/24 (2 verified SQLi,
1 potential), bWAPP 101/60 (4 potential reflections). WebGoat/WebWolf were not run
this round because the operator-owned account was not re-supplied. Per-module
expected-versus-observed detail: [lab coverage matrix](lab-coverage-matrix.md).

Real-target integration check (InstaDeep, one explicitly scoped wildcard, GET-only,
1 rps, 45 requests): 39 out-of-scope URLs blocked without a request leaving scope,
7 in-scope endpoints fetched, 0 verified/potential findings, 4 vendored-JS
observations. The apex host was only reached because `*.instadeep.com` is the
operator's include; confirm the 9-entry scope list before reporting. Scan IDs and
constraints are in [hermes.md](hermes.md#6-uji-integrasi-target-nyata-instadeep-yeswehack).

GET continuation and a dedicated kill/restart fixture passed. Latest JSON-workflow
continuation passed `make build check`, 63-case corpus and VulnerableApp rerun
(69 requests, 60 endpoints, 4 observations, partial; API JSON lessons still not
reached). Evidence is in `docs/hermes.md`. No lab reset or `down -v` was needed.

## Next work and acceptance gates

1. Confirm the full InstaDeep scope list, then rerun the integration check with an
   explicit `--targets-file` rather than a wildcard, and keep 1 rps.
2. Exercise real outbound OAST events with an operator-selected provider and add
   request correlation before claiming SSRF or blind-injection verification.
3. Prove browser proxy containment and execution controls before enabling automatic
   browser XSS verification. Potential findings stay potential in the meantime.
4. Add JSON/multipart body support and a generic path-traversal oracle; VulnerableApp
   and VulnNodeApp file-retrieval lessons stay unassessed without them.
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
