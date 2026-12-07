# Anubis 0.2.0-beta.1

This prerelease is for supervised scanning of explicitly authorized web targets
on Linux/amd64. It is not a service or an unattended production scanner.

## Included

- Guarded HTTP crawler and scoped gateway for optional tools, with request,
  rate, page, depth and duration controls.
- Reproducible evidence, partial-coverage reporting, local scan reader,
  checkpoint recovery, and private engagement data homes.
- Built-in checks and optional managed Nuclei, Dalfox, SQLmap, WPScan, Semgrep,
  DOM SAST and OAST workflows. Optional tools need their own installation and
  may need network access to their official releases or templates.
- Content-discovery soft-404 handling for dynamic ISO and weekday/month/UTC
  timestamps. Tool failures retain complete captured scoped records and findings
  while marking their stage partial.

## Verification

Run `make verify` from source to build and exercise vet, race tests, 69 labelled
cases, the exact versioned release archive, checkpoint recovery, DOM SAST, and
loopback OAST fixtures. The release archive includes `anubis`, `README.md`,
`LICENSE`, and `VERSION`; verify it with `sha256sum -c SHA256SUMS`.

```sh
tar -xzf anubis_0.2.0-beta.1_linux_amd64.tar.gz -C /path/to/install
/path/to/install/anubis version --json
/path/to/install/anubis --home /path/to/private/data init
```

## Limits

The labelled corpus and Docker labs do not establish false-positive or
false-negative rates for real applications. Scans can finish `partial`; inspect
coverage issues before interpreting findings. XSS reflection and OAST callbacks
are leads, not verified exploits. There is no validated public OAST provider,
browser execution proof, automatic authentication, or automatic JSON API input
discovery. Artifacts are unsigned and depend on a compatible Linux libc. For
external targets, obtain current written scope and rules before scanning.

See [readiness](readiness.md) and [operations](operations.md) for the full
engagement boundary and runbook.
