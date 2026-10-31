# Architecture

Anubis is an experimental Go scanner orchestrator. The CLI owns lifecycle and
persistence; the HTTP engine owns scope, request execution and built-in checks.

```text
CLI -> scope/config -> tool snapshot -> discovery -> Engine.Run
                                          |             |
                                     HTTP gateway <-> guarded fetcher
                                          |
                              Katana / Nuclei / Dalfox

Collected JavaScript -> Semgrep -> normalized candidates
All results -> credential redaction -> SQLite + Markdown/JSON -> localhost reader
```

| Package | Responsibility |
| --- | --- |
| `internal/cli` | Flags, scan exclusion lock, tool lifecycle, orchestration, cancellation and persistence |
| `internal/scope` | Host/wildcard/origin/path rules, exclusion precedence, URL ambiguity rejection |
| `internal/scan` | Guarded DNS/dialing, global limiter/budgets, crawler, forms/JS discovery, header injection, proxy, built-in detection |
| `internal/adapters` | Tool arguments, bounded output parsing, execution audit, candidate normalization |
| `internal/runner` | No-shell process execution, minimal environment, process groups and cancellation |
| `internal/toolchain` | Managed binaries, private Semgrep venv, integrity checks, rollback, immutable per-run snapshots and templates |
| `internal/model` | Results, findings, endpoints, input surfaces, coverage issues |
| `internal/store` | SQLite schema 2, scan state, normalized records and full result JSON |
| `internal/report` | Terminal summary, three evidence Markdown files and `result.json` |
| `internal/redact` | Generic credential/URL redaction and shell quoting |
| `internal/webui` | Read-only HTML reader, escaped output, loopback listener |
| `internal/lab` | In-memory vulnerable/patched fixtures and labelled detector benchmark |

## Request boundary

Requests must pass scope checks before dialing. DNS answers are validated and
the same IP is dialed, avoiding a second resolver pass. Private addresses require
`--allow-private`. Redirects are handled as explicit subsequent scoped requests.
The fetcher enforces concurrency, RPS, request budget, bounded retry and body size.

Header values are cloned into runtime state and applied only to explicit target
URL origins. The external-tool gateway uses that same fetcher, so credentials do
not enter subprocess arguments/environment. The gateway handles HTTP and HTTPS
with an ephemeral local CA. It forwards only allowed GET routes; tools that
ignore proxy settings are outside its containment guarantees.

## Discovery and verdicts

The crawler parses HTML links, forms, inline JavaScript and bounded static literal
JavaScript API/module references. It inventories unsupported inputs as surfaces
and records why they were skipped. Dynamic SPA expressions and browser execution
are not generally resolved. Eligibility never means that an input was tested.

Built-in Git HEAD and HTTP redirect verifiers use repeated requests/controls.
Unescaped HTML reflection stays potential. Cookie/header/static-sink observations
are informational. Tool matches and static taint matches remain potential until
independent verification. Authenticated evidence describes that request context;
it does not establish anonymous exposure or authorization bypass.

## Persistence boundary

Results are sanitized before SQLite/report persistence; tool audit logs apply
the same configured-secret scrubber. Only header names and authorized origins
are retained, with curl placeholders. Original header files remain operator-owned.
Markdown/JSON files are atomically replaced individually. A scan-level report set
is not an atomic multi-file transaction. SQLite remains the persisted snapshot.

An explicit `partial`/`cancelled` result carries useful evidence and gaps. Missing
browser execution/full template corpus currently makes normal CLI runs partial.
Timeouts and unavailable tools are reported rather than counted as clean scans.
