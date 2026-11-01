# Comparative scanner benchmark — 2026-11-02

## Scope and limits

This is a small, reproducible local comparison, not a product ranking or an
accuracy benchmark. All three tools scanned the same Juice Shop instance through
the lab edge at `http://127.0.0.1:38101/`. No public target or callback provider
was contacted. The app was not seeded with a known vulnerable test case for this
run, so zero vulnerability findings cannot be scored as true negatives or false
negatives.

Anubis ran builtin-only to isolate its own crawler/checks from the external tools
it can orchestrate. Consequently this does not measure Anubis + Nuclei/Dalfox/
sqlmap/Katana as a combined pipeline. The Anubis executable reported commit
`f07c3bb`; the later `a8d7de0` change only added offline scope-file checking and
documentation, not scan engine behavior.

## Versions and results

| Tool | Version | Run limits | Observed result |
|---|---|---|---|
| Anubis | `0.2.0-dev` (`f07c3bb`) | builtin-only, 1 thread, 2 req/s, max 45 requests, 10 pages, depth 1, 90 s | 24 requests in 11.5 s; 8 endpoints; 6 informational observations (missing CSP and JavaScript sink patterns); 0 potential, 0 verified; 10 coverage/policy issues; status `partial`; no eligible input surfaces on this SPA seed |
| Nikto | `2.6.0` | tuning `123b` (interesting files, misconfiguration, info disclosure, software identification); 0.5 s pause; 45 s host cap; 3 s timeout; updates disabled | Hit 45 s cap; reported 4 items: wildcard CORS header, two uncommon headers, and one robots.txt entry. These are informational review leads; no confirmed application vulnerability was demonstrated. Nikto did not report request count in its JSON output. |
| Wapiti | `3.2.10` | modules `xss,sql,exec,file,redirect,backup,methods,nikto`; polite mode; 1 task; depth 1; max 60 s; max 15 s/module | Crawled 8 URLs/forms; 0 vulnerabilities and 0 anomalies; 8 additional HTTP-method observations. It tried POST/PATCH/DELETE/PUT against JavaScript asset paths and reported response differences as “possible interesting methods,” illustrating that these require triage. Its JSON report did not expose total HTTP request count. |

Anubis result: `anubis-data/managed-lab/artifacts/adc4ad6717c06680b8a78d69/`.
Nikto JSON: `/tmp/anubis-bench-nikto.json.json`. Wapiti JSON:
`/tmp/anubis-bench-wapiti.json` and crawl state under `~/.wapiti/scans/`.
The latter are local, untracked artifacts and are not committed.

## What this says about Anubis

- **Against Nikto:** Nikto's strength is broad web-server and deployment
  reconnaissance: dangerous/default files, version/software fingerprints,
  headers and configuration. This run produced more raw server observations in
  its fixed 45-second window. Anubis found a different signal—client-side JS sink
  patterns—and records request budgets, scope decisions, issues and evidence in
  its scan store. This is complementary coverage, not a win for either tool.
- **Against Wapiti:** Wapiti offers a broader built-in set of active web-app
  injection modules and reports WSTG mappings. It crawled the same SPA's static
  assets and tried uncommon HTTP methods, but found no vulnerability in this
  unauthenticated run. Anubis's built-in scan was more conservative and stopped
  at observations because it found no eligible user-controlled inputs. Neither
  run exercised authenticated workflows or a known vulnerable endpoint.
- **Against Nuclei, Dalfox and sqlmap:** Anubis delegates selected checks to these
  specialized engines behind its scope/rate/request gateway. Nuclei is
  template-driven; Dalfox targets XSS; sqlmap targets SQL injection. This
  benchmark did not enable those adapters, so their comparative detector
  performance is **not measured here**. Anubis's value is their orchestration,
  guardrails, result normalization and triage workflow, rather than claiming its
  built-in rules replace each specialist.
- **Against browser-driven DAST (Burp Scanner / ZAP):** those tools can use a
  browser-powered crawler, active/passive rules, and richer authentication or
  recorded-login workflows. Anubis currently accepts operator-supplied session
  material but does not automate login or execute a browser; it therefore has
  less dynamic attack-surface coverage on modern SPAs and complex workflows.

## Capability snapshot

| Capability | Anubis today | Specialist comparison |
|---|---|---|
| Scope, pacing, request budget, local evidence | Strong design emphasis; tested gateway and explicit partial/issue accounting | Nikto/Wapiti expose scan tuning, but their workflows are not Anubis's unified evidence model |
| Dangerous files / server fingerprinting | Limited builtin coverage; can use selected Nuclei templates | Nikto is purpose-built and broad here |
| Input-driven XSS / SQLi | Conservative built-in leads plus optional Dalfox/sqlmap/Nuclei adapters; app-level paired controls exist, coverage remains incomplete | Wapiti has dedicated modules; Burp/ZAP offer broader configured audit rules |
| JavaScript / DOM | DOM sink SAST leads; no browser proof | Burp/ZAP browser-based paths have more runtime context; this remains an Anubis gap |
| Authentication | Manual cookie/header import; no login or refresh automation | Burp and Wapiti have richer configured login/session workflows |
| Business logic / BAC | Operator-led only | Automated scanners also cannot reliably establish arbitrary business intent; manual testing remains essential |
| Reporting | Local JSON/Markdown/evidence and CLI curl reproduction | Commercial DAST tools generally provide more mature finding triage, collaboration and reporting |

The external-tool comparisons are capability descriptions from their official
documentation, not claims from this one-target experiment. Nikto describes its
focus on dangerous files, outdated components, configuration and fingerprinting
([Nikto](https://cirt.net/Nikto/)); Wapiti documents crawler-driven black-box
injection modules and GET/POST testing ([Wapiti](https://wapiti-scanner.github.io/));
Nuclei is template-driven ([ProjectDiscovery](https://docs.projectdiscovery.io/tools/nuclei));
Burp Scanner combines crawling and auditing with browser/authentication support
([Burp Scanner](https://portswigger.net/burp/documentation/scanner)); ZAP documents
active/passive rules and cautions that active scan cannot find logical flaws
([ZAP active scan](https://www.zaproxy.org/docs/desktop/start/features/ascan/)).

## Conclusions and next measurement

Anubis is a **guarded scanner/orchestrator in supervised beta**, not a drop-in
replacement for Nikto, Wapiti, Burp or ZAP. Nikto is stronger for breadth of
server checks; Wapiti has a broader built-in active injection menu; browser DAST
tools have a richer crawler and auth workflow. Anubis is differentiated by
explicit scope/budget enforcement, private evidence, deterministic verifier
adapters, and a pentester-oriented local workflow, but its detector coverage and
real-world accuracy are not yet established.

To measure detection quality, repeat this comparison on **paired positive and
patched endpoints** in the seven labs (for example, known SQLi/XSS cases), record
requests/runtime and findings by severity/status, and manually adjudicate every
candidate. Keep each tool's rules/templates/version pinned and use comparable
scope, authentication state, request/time caps and non-destructive scan settings.
The current one-target run must not be used to calculate precision, recall, or a
numeric “better than” score.
