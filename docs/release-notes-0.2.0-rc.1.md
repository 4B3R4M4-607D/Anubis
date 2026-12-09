# Anubis 0.2.0-rc.1

First release candidate for Anubis 0.2.0. This candidate promotes the beta.9
snapshot without changing scanner behaviour, so operators can validate the exact
artifact that is intended to become the stable 0.2.0 release.

## What is in this candidate

- Timing presets Paranoid 1/1 through Insane 64/500; threads 1..512 and rate
  1..5000, with Unlimited (0) for pages, depth, requests and duration.
- Parallel wildcard-root discovery with per-provider deadlines, free passive
  sources (anubisdb, subdomaincenter, crt.name, rapiddns, sitedossier, crt.sh,
  wayback, urlscan, hackertarget) and optional DNS wordlist brute force with
  wildcard filtering and a public resolver pool.
- Raised coverage ceilings across SQL parameters, query keys, source maps,
  discovery links/forms, JSON/OpenAPI indexing, workflows, request files,
  browser crawl, inventory links, bulk UI actions and managed tool limits.
- Web UI: dashboard, paged scan/report views, report review/export, pause/resume,
  delegated cgroup job control, and the project inventory workflow.
- Static Linux/amd64 artifact built with `make static`; `scripts/verify-release.py`
  covers archive extraction, CLI, local UI and TLS session lifecycle.

## Compatibility and scope

- Configuration and profile files from 0.2.0-beta.x remain valid.
- Scope enforcement, private-address/SSRF guards, secret redaction, token
  preflight and the evidence bar are unchanged by design.

This is a release candidate: report any regression before 0.2.0 is tagged
stable.
