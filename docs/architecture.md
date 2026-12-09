# Architecture

Anubis is a Go CLI with a guarded HTTP engine, optional managed plugins, and a
local result store. A scan is planned from explicit scope, then passes every
request through one policy and budget boundary.

```text
CLI and scope rules
       |
       v
Crawl and discovery ----> built-in verification
       |                         |
       +--> plugin adapters ------+
                 |               |
                 v               v
          guarded gateway --> normalized findings and coverage issues
                                      |
                                      v
                           redaction --> SQLite and reports
```

## Main components

| Package | Responsibility |
| --- | --- |
| `internal/cli` | Commands, scan planning, plugin selection and persistence |
| `internal/scope` | Include/exclude rules and URL decisions |
| `internal/scan` | HTTP fetcher, crawler, request budgets, discovery and built-in checks |
| `internal/adapters` | External plugin invocation and result normalization |
| `internal/toolchain` | Managed plugin and template installation, integrity and version pinning |
| `internal/model` | Result, finding, endpoint and coverage-issue types |
| `internal/redact` | Secret and URL redaction before persistence |
| `internal/store` | SQLite state and results |
| `internal/report` and `internal/webui` | JSON/Markdown output and workspace UI |
| `internal/lab` | Deterministic vulnerable and patched fixtures |

## Native engine and plugin boundary

Anubis implements DNS resolution with IP pinning, HTTP fetching, scope checks, crawl scheduling, HTML/JavaScript link extraction, robots and sitemap handling, API catalog parsing, request budgets, and several built-in verification checks inside `internal/scan`. The inventory queries Certificate Transparency providers, resolves exact DNS names, and reuses Anubis's transport and HTML parser for HTTP status and same-origin navigation. Nuclei remains a managed plugin with separately updated template snapshots.

The crawler coverage fixture compares the retired Katana 1.9.0 settings with
Anubis's static, metadata, and Chromium profiles. It counts a route only when
the fixture receives the request and the crawler emits the route. Run it with
`python3 benchmarks/crawler-coverage.py` after building Anubis, with
Katana 1.9.0 and Chromium available locally.
[Measured fixture results](../benchmarks/crawler-coverage-2026-12-09.json)

An offline inventory fixture measures scope filtering and preview assembly
with 1,000 and 2,500 candidates. Half the hostnames are already exact
targets. This benchmark records elapsed time and allocation size for the preview
operation. It generates no provider traffic or HTTP probes.
[Inventory preview measurements](../benchmarks/inventory-preview-2026-12-09.json)

A wildcard is an authorization rule, not an asset inventory. Anubis seeds exact hosts directly, filters supplied and discovered URLs with the same include/exclude policy, and records a coverage gap when a host pattern has no concrete asset. A scan result cannot claim complete wildcard coverage from a pattern alone.

## Request boundary

Scope is checked before every HTTP request. The default transport validates DNS
answers and dials the validated IP, blocking private addresses unless the
operator explicitly enables local targets. Redirects are treated as new URLs and
checked again. The fetcher enforces configured concurrency, request rate,
request budget, timeouts and bounded response bodies.

External HTTP plugins use an ephemeral local gateway that applies the same scope
and budgets. The gateway is not an operating-system sandbox; an approved tool
must honor its proxy. Explicit POST requests and discovered form actions have
separate authorization rules. Anubis does not automatically retry POSTs.

## Discovery and verdicts

The crawler collects scoped links, forms, JavaScript URL literals and selected
API references. Built-in checks compare a candidate with controls and repeat
positive observations. Optional plugins produce normalized leads and observations.
A plugin match alone is never promoted to a verified finding.

Results distinguish `verified`, `potential` and `observation` findings. Gaps in
scope, access, availability, parsing, budgets or plugins are recorded as issues and
can make the scan `partial`. Zero findings is not a security verdict. See the
[operator runbook](operations.md#7-reading-the-result) for interpretation.

## Data and recovery

`ANUBIS_HOME` selects an engagement's SQLite database, reports and artifacts.
Managed binaries and templates use a separate shared user-local plugin home.
Reports are redacted before they are stored; private request and session files
remain the operator's responsibility.

A running scan checkpoints its pending GET frontier. `--resume-from` creates a
new builtin-only scan from that saved frontier and requires session inputs again.
It does not replay POSTs, workflows or external plugins. See the
[command reference](reference.md#resume-and-recovery) for the command shape.

## Verification

`make verify` builds the release, runs the Go race suite and 69 labelled corpus
cases, checks checkpoint recovery, and exercises local DOM SAST and OAST
fixtures. These tests validate contracts and packaging; they do not estimate
real-world detection rates. See [readiness](readiness.md) for remaining limits.
