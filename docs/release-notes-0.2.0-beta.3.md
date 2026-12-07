# Anubis 0.2.0-beta.3

This prerelease is for supervised scanning of explicitly authorized web targets
on Linux/amd64. It is not an unattended production scanner.

## Changes from beta.2

- A persistent crawl frontier retains origin heads across batches while keeping
  the previous FIFO and origin-rotation order. Deterministic sequence tests
  compare it with the prior algorithm, including origin re-entry and compaction.
- Fast crawls checkpoint after the first completed batch, then at least every
  25 batches or one second, and once at the end of crawling. This bounds repeated
  full-result serialization while preserving a resumable GET frontier.
- The guarded HTTP transport now negotiates HTTP/2 with its DNS-pinning dialer
  and explicit TLS trust configuration. A local HTTP/2 TLS fixture verifies it.

The 10,000-page queue microbenchmark improved from milliseconds to tens of
microseconds per four-page selection on the development host. A 100-page local
crawl verifies bounded checkpoint count and final frontier preservation. These
measurements are not a whole-site capacity or vulnerability-detection guarantee.

## Install and verify

Verify `sha256sum -c SHA256SUMS`, then extract
`anubis_0.2.0-beta.3_linux_amd64.tar.gz`. Run `anubis version --json` to inspect
version and source commit. From source, `make verify` runs race tests, 69 labelled
cases, release extraction, hard-kill resume, and local DOM SAST/OAST fixtures.

Findings and coverage need human review. Real-application false-positive and
false-negative rates, public OAST routing, browser XSS proof, automatic
authentication, and large-site capacity remain unvalidated. See
[readiness](readiness.md) and [operations](operations.md).
