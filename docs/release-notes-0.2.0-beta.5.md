# Anubis 0.2.0-beta.5

This prerelease supports supervised, explicitly authorized web assessment on
Linux/amd64. The source tag is `v0.2.0-beta.5` at commit
`e453e2b97f168d6e7a43ce1007ddd08b4c4547d0`.

## Changes

- Added the local web workspace: target and report CRUD, scanner profiles,
  path finder, site map, dashboard and scan history. The sidebar uses plain
  menu labels without numbered prefixes.
- Added optional Chromium DOM crawling behind the scoped request gateway and
  shared request budget. It discovers rendered links; it does not verify XSS.
- Added bounded API login enumeration and cross-session object-access probes.
  Their results are `potential` leads pending operator review.
- Removed maintainer-only `scripts/` from the repository. Users run
  `anubis lab benchmark` directly for the 69-case labelled corpus and
  `anubis scan` for their own authorized targets. The Docker nine-instance
  release measurement is separately documented and is not the 69-case score.

## Release-binary benchmark

The Linux/amd64 archive contains binary SHA-256
`cd15563d3d9e021fb48a8c4ac977f1d32f3a9b08a3e85165c546d7d10540565a`.
That exact binary was used for three independent nine-instance local Docker
measurements on 2026-12-08 at 23:36–23:40 WIB. Each seven-application run
produced eight `verified` findings, meeting all per-app quotas. The slowest
single scan took 25.98 seconds; seven sequential scans took about 71.1 seconds
per run. Two VAmPI API probes produced `potential` leads in vulnerable mode
only, with no lead in their mode-specific controls. All 27 scans remained
`partial`; the lab result does not measure whole-app recall or production
accuracy. The [distribution record](../benchmarks/distribution-gate-0.2.0-beta.5.json),
[expanded record](../benchmarks/expanded-homelab-0.2.0-beta.5.json) and
[discovery audit](../benchmarks/discovery-audit-0.2.0-beta.5.json) include the
release binary and archive hashes.

| Lab instance | Verified | Potential API leads | Third-run scan time |
| --- | ---: | ---: | ---: |
| OWASP Juice Shop | 1 | — | 6.8 s |
| DVWA | 2 | — | 11.5 s |
| OWASP VulnerableApp | 1 | — | 7.3 s |
| WebGoat | 1 | — | 4.4 s |
| WebWolf | 0 | — | 3.8 s |
| bWAPP | 1 | — | 11.3 s |
| VulnNodeApp | 2 | — | 25.9 s |
| VAmPI vulnerable mode | 0 | 2 | 1.9 s |
| VAmPI mode-0 control | 0 | 0 | 1.8 s |

The released binary also passed `anubis lab benchmark`: 69 passed, 0 failed.
Its cases are synthetic fixtures, separate from the Docker score.

## Install

Verify `sha256sum -c SHA256SUMS`, extract
`anubis_0.2.0-beta.5_linux_amd64.tar.gz`, then run `anubis version --json`.
