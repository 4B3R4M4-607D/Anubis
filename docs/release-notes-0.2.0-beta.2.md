# Anubis 0.2.0-beta.2

This prerelease is for supervised scanning of explicitly authorized web targets
on Linux/amd64. It is not an unattended production scanner.

## Changes from beta.1

- Crawl checkpoints keep a full resumable snapshot but defer normalized endpoint
  and finding table writes until final persistence. Interrupted scans fill those
  tables atomically during recovery.
- Single-origin crawls take FIFO batches directly; multi-origin crawls retain
  origin rotation.
- Current tracked source and documentation use generic examples for private
  program material. Local private exports remain excluded from Git.

Microbenchmarks on the development host: saving a 1,000-endpoint checkpoint fell
from about 4.5–7.2 ms to 0.4 ms; taking four pages from a 10,000-page single-origin
frontier fell from about 11.7 ms to 0.0005 ms. These isolated results do not
establish end-to-end throughput. Multi-origin queue selection and full snapshot
serialization still grow with the number of pending or discovered pages.

## Install and verify

Verify `sha256sum -c SHA256SUMS`, then extract
`anubis_0.2.0-beta.2_linux_amd64.tar.gz` into an operator-controlled directory.
Run `anubis version --json` and keep engagement data in a private home. From
source, `make verify` checks the release archive, race suite, 69 labelled cases,
checkpoint recovery, and local DOM SAST/OAST fixtures.

Findings and scan coverage need human review. No real-application false-positive
or false-negative rate has been established. Browser XSS proof, public OAST
provider validation, automated authentication, and broad JSON API discovery
remain open. See [readiness](readiness.md) and [operations](operations.md).
