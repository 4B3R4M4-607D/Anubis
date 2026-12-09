# Anubis 0.2.0-beta.6

Linux/amd64 release with a **static executable**. Extract the archive, verify `SHA256SUMS`, and run `anubis version`; Go and sudo are not needed at runtime.

- The workspace groups targets and scan history under Projects. Projects accept line-separated in-scope and out-of-scope rules, including wildcard host patterns. Exact hosts start scans; wildcard rules filter scope and are not expanded into arbitrary hosts.
- Robots and sitemap discovery are enabled for project scans. Stage progress and dashboard counts update without a browser reload. A safety duration ceiling remains internal, alongside request and rate limits.
- The remote UI requires HTTPS plus credentials configured from the CLI with `anubis auth set --user NAME --password-stdin`. There is no default password. Local loopback serving remains available.
- `anubis plugins status` reports name, status, path and concise version. `tools` remains a compatibility alias. The labelled corpus runs with `anubis benchmark`; `lab test` and `lab serve` were removed from the public CLI.

The README's nine-instance homelab numbers were measured with beta.5 and are retained as historical results. This release does not claim a new live-lab score. Static distribution is Linux/amd64 only and unsigned.
