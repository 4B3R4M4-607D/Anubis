# Anubis 0.2.0-beta.8

Static Linux/amd64 maintenance release for wildcard scope correctness.

- Compound wildcard host rules such as `xxx.*.example.com` and `xxx-*.example.com` now use the same host matching rules for scope decisions and HTTPS gateway authority checks.
- The optional Katana adapter's early scope filter accepts these patterns; the gateway still checks every request and applies exclusions.
- Pattern text is no longer submitted as a literal seed host. Pattern-only scope records a coverage gap until concrete asset URLs are supplied or discovered.
- A wildcard URL cannot be mistaken for an exact origin when authorizing request headers.

The core already contains native DNS-safe HTTP transport, crawling, metadata discovery, and built-in verification. Subfinder, dnsx, httpx, Katana and Dalfox remain optional external plugins. This release does not add autonomous wildcard enumeration or claim a new nine-instance homelab score; the README's measured score belongs to beta.5.
