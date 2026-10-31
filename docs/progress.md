# Current progress

Updated 2026-11-01. Status: experimental alpha; release validation incomplete.
Developer pengganti: mulai dari [TODO berurutan](developer-todo.md).
Current behavior and measured evidence are detailed in
[provenance/workflow/recovery](provenance-workflow-resume.md) and
[training continuation](training-continuation.md). Historical logs describe their
own source versions and must not override this board.

## Implemented

- Local deterministic Go CLI, SQLite schema 3, Markdown/JSON evidence and read-only
  localhost reader. Runtime has no LLM dependency.
- Scope/OOS, DNS pinning, exact-origin sessions, rate/concurrency limits, bounded
  retries and total request budget with verifier reserve and per-stage/tool counts.
- Manual headers and Netscape cookies, runtime secret redaction, scoped HTTP/HTTPS
  tool gateway. Login and session-cookie renewal remain operator responsibilities.
- HTML/forms/static JS discovery, opt-in robots/sitemaps, explicit GET/POST request
  files and exact POST form-action authorization. Sensitive forms stay manual.
- Fresh form nonce preflight for selected requests; typed sequential workflows
  with assertions, bounded extraction and encoded interpolation. Failed workflows
  stop; POST is not automatically retried.
- Managed Katana/Nuclei/Dalfox/Semgrep/sqlmap/Interactsh toolchain paths. Semgrep
  launcher repaired; managed Semgrep 1.183.0 executes. Detection-only GET sqlmap
  is opt-in. Tool presence and template versions vary by data home: inspect doctor.
- Evidence IDs and method/context-aware correlation without automatic promotion;
  fair origin queue, adapter quotas, repeated-issue summaries.
- Sanitized per-batch GET frontier checkpoints and builtin-only continuation into
  a new scan; optional per-run static discovery cache. Schema 2 to 3 migration
  preserves endpoint records and method/context separation.
- Disclosure signature/control/confirmation checks; static JS credential
  observations; access/login/database failure coverage gates. Source maps are
  observations, not verified vulnerabilities.
- Outbound OAST listener with explicit provider selection and private payload/event
  artifacts. Real callback correlation has not been validated.

## Current verification

Build, vet and race tests pass. Labelled corpus: 48/48; verified TP/FP/FN/TN
11/0/0/23, reflection 5/0/0/4, coverage gates 2/0/0/3. These are corpus metrics,
not real-world accuracy estimates.

Seven-service curriculum exercised six applications plus the WebWolf companion,
including manually acquired fixture sessions and leakage checks. All runs remain
partial. DVWA low reflection positive and impossible escaped negative controls
were exercised; impossible also passed a two-step nonce workflow. Managed sqlmap
and Dalfox produced additional potential evidence. Dalfox exhausted its allowance:
process completion does not mean complete coverage. Browser execution is manual.

Private evidence paths, scan IDs and limits:
[latest checkpoint measurements](provenance-workflow-resume.md#measured-validation).
GET continuation and a dedicated kill/restart fixture passed. Existing managed
SQLite migration preserved 7 scans and 77 endpoints. No lab reset or external
bug-bounty assessment was needed for this checkpoint.

## Next work and acceptance gates

1. Broaden labelled workflow/extractor/form controls and module-by-module lab
   coverage. Validate security effects separately from HTTP workflow assertions.
2. Exercise real outbound OAST events with an operator-selected provider and add
   request correlation before claiming SSRF verification.
3. Prove browser proxy containment and execution controls before enabling automatic
   browser XSS verification. Potential findings stay potential in the meantime.
4. Measure fresh-host installation, libc/Python compatibility and resource use for
   release packaging. Managed install success here is not portability evidence.
5. Design complete stage-artifact fingerprints if tool-stage resume is needed.
   Current resume is GET frontier continuation, not a full scan restart engine.

No automatic login, session-cookie renewal, multi-role BAC/business logic,
full-repository SAST or general CSRF effect verifier. JSON/multipart workflow body
interpolation is unsupported. Tool gateway is not an OS egress sandbox. Training
has not exhausted every lesson in the deployed apps. Read [handoff](handoff.md)
before continuing; update this board and create a local source checkpoint after
validated changes. Do not publish private evidence or push without a request.
