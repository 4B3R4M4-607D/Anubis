# Anubis 0.2.0-beta.9

Static Linux/amd64 release focused on removing artificial scan ceilings and making
asset discovery finish on real multi-root scopes.

## Scanner limits

- Timing presets now form a real ladder: Paranoid 1/1, Sneaky 1/3, Polite 2/5,
  Normal 4/10, Aggressive 8/25, Insane 64/500 (threads / requests per second).
- Threads accept 1..512 and rate accepts 1..5000, matching the native engine.
- Max pages, crawl depth, max requests and scan duration accept a positive value
  or **Unlimited** (0). Profile defaults moved off the old paranoid 1/1 floor.
- Browser DOM crawl budget raised to 100 pages / depth 10 and no longer requires a
  positive duration.
- Internal caps raised across the engine: 500 SQL parameters, 200 query keys,
  1000 source-map probes, 20k discovered links, 500 forms, 10k JSON API links,
  10k OpenAPI paths, 1M JavaScript tokens, 5000 request-file specs, larger request
  bodies and timeouts (HTTP 60s, gateway 60s, UI write 300s).
- CLI plugin caps raised: 100 Nuclei templates, 50 sqlmap targets, 100 Dalfox
  targets, 50 WPScan targets.

## Asset discovery

- Wildcard roots are queried in parallel instead of sequentially; a 20-root scope
  no longer stops at the first few roots when the deadline expires.
- Passive providers each get a bounded deadline, so one slow or throttled source
  does not consume the root budget.
- Added free sources ported from assetfinder/subfinder behavior: anubisdb.com,
  subdomaincenter (cuttlefish), crt.name, rapiddns and sitedossier, plus a retry
  for flaky crt.sh responses.
- Optional DNS wordlist brute force with wildcard-DNS filtering, a round-robin
  public resolver pool, global concurrency control and partial-result retention.
  The UI exposes the wordlist path and a per-root label budget; the CLI exposes
  `--brute`, `--wordlist`, `--workers` and `--brute-words`.
- Multi-root discovery returns provider results even when individual sources
  fail; roots are only marked as gaps when the overall deadline expires or a root
  produced no hosts.

## Web UI and reports

- Project form exposes Unlimited caps and the new timing presets.
- Subdomain Discovery includes DNS brute controls and still feeds the same scope
  preview, HTTP check and add-to-scope workflow.
- Dashboard, paged scan/report views, report review/export, pause/resume and
  delegated cgroup job control are included in this snapshot.
- Bulk selection limits raised from 100 to 5000 IDs.

## Operations

- Static binary remains the release artifact (`make static`), with larger managed
  tool download/archive limits and probe timeouts for slow hosts.
- `make test` and `go vet ./...` are clean for this release.

Scope enforcement, private-address/SSRF guards, secret redaction, token
preflight and the evidence bar are unchanged by design: this release removes
artificial coverage ceilings, not the safety invariants of an authorized scan.
