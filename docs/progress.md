# Current progress

Reference review after implementation checkpoint `c322a2d`:
[reference-review.md](reference-review.md) evaluates THORN and BLACK-RECON source
concepts for evidence provenance, scheduling, workflow and resume. Reference
projects were read only; no code was copied or executed.

Selected request token refresh is now implemented with `token_source_url` and
`token_field` on RequestSpec. Fresh preflight is repeated for each GET/POST
baseline/probe, under the same origin/scope/session/budget. A one-use-token fixture
checks sequencing and runtime redaction; DVWA impossible request-file run
`7611bd96ea2b403369add6b6` exercised it (81 requests, zero reflection candidates).
This is neither session-cookie renewal nor a general CSRF state-change verifier.

Verifier continuation: sqlmap 1.10.11 and Interactsh client v1.4.1 install through
the managed toolchain. `--sqlmap-target` / `--sqlmap-parameter` provide opt-in
detection-only GET verification; managed DVWA returned tool SQLi evidence.
`oast listen --server HOST` collects provider callbacks without inbound laptop
ports; only unavailable-provider behavior has been exercised, not real callback
correlation/SSRF verification. See `training-continuation.md` and README.

Current continuation adds explicit POST RequestSpec/replay, bounded form-body
reflection probes, exact-action POST form opt-in, corresponding gateway forwarding,
stronger disclosure controls, tool quota, candidate-driven Dalfox, and a repaired
Semgrep launcher (1.183.0 installed and managed scan exercised). Cookie import now
accepts Mozilla session expiry and loopback domains. `scripts/train-seven.py`
logs into DVWA/bWAPP/Node/WebGoat/WebWolf outside the engine and checks artifacts
for session leakage. It also exercises the scoped VulnerableApp sitemap, including
its misleading content type. See `training-continuation.md` for results and limits.

Latest implementation: [execution-20261031.md](execution-20261031.md) records
Netscape cookie import, robots/sitemap discovery, counter fixes, and a measured
seven-service baseline. The remainder of the post-Hermes plan is still pending.

Post-Hermes review: [review-next-plan.md](review-next-plan.md) records code-level
issues and the next milestones for Netscape cookies, form/POST request handling,
robots/sitemap, tool-backed evidence, optional browser, OAST and tool dependencies.
These are planned changes; existing CLI behavior is unchanged by the review.

Updated: 2026-10-31 (session 2). Status: **experimental alpha; V0 incomplete**.
This is the current task board; [implementation status](implementation-status.md)
contains milestone history. [Handoff](handoff.md) explains how to resume work.
The latest session log, measured numbers and lab evidence are in
[hermes](hermes.md).

## Completed and evidenced

- Go CLI, SQLite schema 2, read-only local report reader and MD/JSON export.
- Scope/OOS, guarded DNS dialing, global rate/concurrency/request budgets,
  bounded retries and cancellation with partial-result persistence.
- **Budget classes**: crawl/tool traffic cannot spend the reserved verifier tail;
  `requests_by_stage` (crawl/verify/tool) is persisted and printed, so
  `verify=0` is visible instead of implying a clean scan.
- Managed binary import/install/update, per-scan executable snapshots,
  template snapshot/import, private Semgrep installer (live install pending).
- HTML/form/static JS discovery; GET-only policy with skipped input inventory.
- Manual session headers via `-H`/file, exact-origin forwarding, HTTP/HTTPS tool
  gateway and known credential redaction across evidence/audit/storage.
- Git HEAD/config, `.env`, `.DS_Store` and JavaScript source-map disclosure
  verifiers (signature + soft-404 control + confirmation), bounded per origin and
  per scoped directory; bodies are never echoed into evidence.
- Static JavaScript credential observations (AWS/Google/Stripe/Slack/private key)
  with masked evidence and leak canaries in the corpus.
- HTTP-200 login-form and DB-error bodies recorded as access/availability gaps,
  never as findings; a non-2xx seed is recorded as a coverage gap.
- Nuclei/Dalfox/Semgrep adapters implemented.
- **48** labelled synthetic cases with positive and patched/decoy controls,
  coverage matrix, forbidden-finding checks, canary leak checks and per-failure
  reasons; benchmark 48/48 with Verified TP=12 FP=0 FN=0 TN=22.
- Six Docker apps plus WebWolf reachable; bounded builtin-only baselines captured
  for DVWA, Juice Shop, bWAPP, VulnNodeApp and VulnerableApp (see
  [hermes](hermes.md) for scan IDs and request splits).

## In progress: breadth of real lab assessment

1. Reproducible bounded baselines across all six Docker apps, including a run
   with an operator-supplied session (login validity stays outside the engine).
2. Distinguish access/discovery/method gaps from detector false negatives in each
   baseline; file the material gap as a regression case before fixing it.
3. Investigate SPA discovery for VulnerableApp and WebGoat (JS-driven routes,
   `sitemap.xml`, `scanner/dast` JSON) without executing unsafe flows.
4. Save measured results and a source checkpoint for the next developer.

## Next priorities

- Finish live managed Semgrep installation and a controlled positive/negative JS
  integration; exercise template and adapter version compatibility.
- Report per-stage request spend for tool gateway traffic (Nuclei/Dalfox) in the
  CLI summary, not only in `result.json`.
- Investigate Dalfox behavior with realistic low-RPS time/request budgets. The
  previous 90-second managed DVWA run cancelled; no completed Dalfox coverage claim.
- Add browser-based XSS verification and independent context controls before any
  verified-XSS label.
- Extend disclosure probes carefully (dotenv variants with quotes/comments,
  source maps with `file` only) and add POST-capable bounded probes with explicit
  operator consent.
- Expand detector families only with labelled positive and patched controls.
- Resource measurements, release portability, true scan resume and packaging.

## Known limits

No automatic login/session refresh, multi-role/BAC/business-logic automation,
browser execution, full-repository SAST, SSRF/OAST or strong SQLi verifier yet.
POST/PUT/DELETE probes are not scheduled. File probes target the served directory
and the origin root only when the operator's path scope allows it; a scoped
subdirectory leaves root-level files unassessed and that gap is recorded.
Installed tools and templates vary by data home; `doctor` and execution artifacts
are the source of truth. The gateway is not a kernel sandbox. Full
release-readiness/real-world FN rates are unmeasured.

## Latest validation

`make build`, `go vet ./...`, `go test -race ./...` passed. Labelled benchmark:
48 passed / 0 failed (Verified TP=12 FP=0 FN=0 TN=22; reflection TP=5 FP=0 FN=0
TN=4; coverage gates TP=2 FP=0 FN=0 TN=3). Six Docker HTTP entrypoints + WebWolf
returned 200. Builtin-only lab scans recorded the DVWA/bWAPP login gaps, Juice
Shop JS sinks, two verified source-map findings on VulnNodeApp (confirmed
manually: 200 + JSON `mappings`/`sources`, control 404) and the path-scope gap on
VulnerableApp. Session details and evidence paths belong in [hermes](hermes.md);
source commit IDs belong in [checkpoints](checkpoints.md).
