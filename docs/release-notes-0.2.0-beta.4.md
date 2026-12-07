# Anubis 0.2.0-beta.4

This prerelease is for supervised scanning of explicitly authorized web targets
on Linux/amd64. It is not an unattended production scanner.

## Changes from beta.3

- Recognized JavaScript and ECMAScript responses now have an 8 MiB body limit;
  other responses remain capped at 2 MiB. A local fixture confirms discovery
  of a URL literal beyond the previous 2 MiB limit.
- Reaching the 250,000-token JavaScript literal-discovery limit now records a
  coverage issue. Separate 4 MiB per-file limits still apply to Semgrep and
  DOM SAST, and larger inputs can remain partially analyzed.
- Builtin-only scans no longer report an unrelated missing Nuclei CVE corpus.

Two limited, anonymous GET pilots on an operator-selected external program
returned no findings and both remained `partial`. They do not establish target
security or a real-application detection rate. Private program details are not
included in this release.

## Install and verify

Verify `sha256sum -c SHA256SUMS`, then extract
`anubis_0.2.0-beta.4_linux_amd64.tar.gz`. Run `anubis version --json` to inspect
version and source commit. From source, `make verify` checks race tests, 69
labelled cases, release extraction, hard-kill resume, and local DOM SAST/OAST
fixtures. See [readiness](readiness.md) and [operations](operations.md) for
known limits and operation guidance.
