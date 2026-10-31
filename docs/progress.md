# Current progress

Updated: 2026-10-31. Status: **experimental alpha; V0 incomplete**.
This is the current task board; [implementation status](implementation-status.md)
contains milestone history. [Handoff](handoff.md) explains how to resume work.

## Completed and evidenced

- Go CLI, SQLite schema 2, read-only local report reader and MD/JSON export.
- Scope/OOS, guarded DNS dialing, global rate/concurrency/request budgets,
  bounded retries and cancellation with partial-result persistence.
- Managed binary import/install/update, per-scan executable snapshots,
  template snapshot/import, private Semgrep installer (live install pending).
- HTML/form/static JS discovery; GET-only policy with skipped input inventory.
- Manual session headers via `-H`/file, exact-origin forwarding, HTTP/HTTPS tool
  gateway and known credential redaction across evidence/audit/storage.
- Git HEAD and redirect verification; HTML reflection candidates; informational
  cookie/header/static-sink checks. Nuclei/Dalfox/Semgrep adapters implemented.
- 28 labelled synthetic detector cases plus discovery/header/cookie engineering
  regressions. Prior benchmark passed 28/28; metrics are corpus-specific.
- Six Docker apps plus WebWolf reachable. DVWA authenticated reflection test
  yielded one potential, not verified XSS. Node and bWAPP fixture login tested.
- README, ignore rules, architecture, handoff and checkpoint workflow prepared.

## In progress: lab assessment and coverage honesty

1. Run reproducible bounded baselines across all six Docker apps.
2. Capture known positive/negative controls with manual sessions outside the
   engine. Distinguish access/discovery/method gaps from detector false negatives.
3. Fix the most material gap exposed, add regression controls, re-run affected labs.
4. Save measured results and a source checkpoint for the next developer.

## Next priorities

- Detect HTTP-200 login/error pages as coverage evidence rather than implying
  that an authenticated endpoint was actually assessed.
- Finish live managed Semgrep installation and a controlled positive/negative JS
  integration; exercise template and adapter version compatibility.
- Prevent external discovery from consuming the entire budget before built-in
  verifiers; record per-stage budget/coverage when scheduling tools.
- Investigate Dalfox behavior with realistic low-RPS time/request budgets. The
  previous 90-second managed DVWA run cancelled; no completed Dalfox coverage claim.
- Add browser-based XSS verification and independent context controls before any
  verified-XSS label. Improve SPA/static discovery without executing unsafe flows.
- Expand detector families only with labelled positive and patched controls.
- Resource measurements, release portability, true scan resume and packaging.

## Known limits

No automatic login/session refresh, multi-role/BAC/business-logic automation,
browser execution, full-repository SAST, SSRF/OAST or strong SQLi verifier yet.
POST/PUT/DELETE probes are not scheduled. Installed tools and templates vary by
data home; `doctor` and execution artifacts are the source of truth. The gateway
is not a kernel sandbox. Full release-readiness/real-world FN rates are unmeasured.

## Latest validation

Before this development batch: `make build`, unit tests, vet and race tests passed;
labelled benchmark 28 passed / 0 failed. Six Docker HTTP entrypoints + WebWolf
returned 200; meaningful session/DB checks passed for DVWA, bWAPP and VulnNodeApp.
Current batch results and source commit IDs belong in [checkpoints](checkpoints.md).
