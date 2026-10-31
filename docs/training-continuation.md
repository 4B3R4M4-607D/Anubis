# Training continuation — 2026-10-31

This batch uses authenticated sessions and explicit request replay, not only
landing-page smoke tests. It does not establish exhaustive coverage of every
lesson/vulnerability in the apps. Six apps plus the WebWolf companion are running.

## Changes

- RequestSpec GET/POST runtime model, private JSON `--request-file` input, 50
  requests/file and 64 KiB/body; methods/routes/headers validated before scanning.
- Urlencoded POST input-reflection probes preserve method/body in redacted curl
  evidence. No automatic POST retry after ambiguous transport failure or 429/503.
- `--post-form URL` opts into one exact discovered form action. Credential/token
  forms remain manual. Gateway supports POST only to those explicitly selected
  actions, bounded body and Content-Type/Origin/Referer/Accept forwarding.
- Tool request quota protects crawler budget; `--skip-katana` supports targeted
  verification. Dalfox receives up to ten built-in reflection candidates.
- Git config matcher rejects HTML decoys; source-map structure requires version
  3 and typed mappings/sources; truncated/error/identical controls cannot confirm
  a disclosure. Public source maps now produce observations, not verified bugs.
- Semgrep live install exposed deprecated `python -m semgrep`; launcher fixed.
  Semgrep 1.183.0 installed successfully in the managed home and executed during
  managed VulnNodeApp scan `f320c1efbe368f6bbfb976c7` without an adapter error.
- Netscape parser accepts Mozilla empty session expiry and IP hosts; regression
  covers loopback cookies. Imported cookie contexts now appear in metadata and
  authenticated evidence wording. No automatic login inside the engine.
- Linked sitemap XML is discovered even with misleading Content-Type. Real
  VulnerableApp sitemap increased the reachable endpoint baseline from 5 to 60.

## Reproduction

```sh
make build
make check
python3 scripts/train-seven.py
ANUBIS_TRAIN_ONLY=vulnerableapp python3 scripts/train-seven.py
DVWA_LAB_PASSWORD=password python3 scripts/test-dvwa-auth.py --managed --home anubis-data/managed-lab
```

Harness uses local public fixture credentials, private temporary cookie/request
files and removes those files after each case. It checks CLI/stored artifacts
for exact session values. Headers remain operator-supplied in the product;
fixture login in scripts is not an engine auto-login implementation.

## Measured curriculum

Artifact: `anubis-data/training/20261031T233120-curriculum/summary.json`.

| Service | Session | Requests | Endpoints | Surfaces |
| --- | --- | ---: | ---: | ---: |
| Juice Shop | anonymous REST seed | 50 | 30 | 11 |
| DVWA | fixture authenticated | 83 | 54 | 16 |
| VulnerableApp | anonymous (before sitemap content-type fix) | 10 | 5 | 0 |
| WebGoat | fixture authenticated | 23 | 12 | 0 |
| WebWolf | fixture authenticated | 23 | 11 | 3 |
| bWAPP | fixture authenticated | 76 | 60 | 12 |
| VulnNodeApp | fixture authenticated + POST | 78 | 24 | 9 |

All selected seed endpoints returned 200; this is not a claim that every page
behind a SPA or every stateful lesson was tested. Scripts separately verify login
before scanning. Runs are partial and record their coverage/method/policy gaps.

Follow-up VulnerableApp artifact:
`anubis-data/training/20261031T233241-curriculum/summary.json`:
64 requests, 60 endpoints after linked sitemap parsing was fixed.

DVWA confirmed a controlled external HTTP redirect with repeat/control requests.
bWAPP yielded four reflection candidates; Node yielded one (POST) candidate.
Browser execution has not been established. Source-map hits in the measured
curriculum were generated before their downgrade to observations; do not count
those old verified records as confirmed vulnerabilities.

Managed DVWA follow-up: `4060f0b66b15503b7587b98d`, 76.7 seconds,
319 requests = 12 crawl + 300 tool + 7 verify. Nuclei, Dalfox and Semgrep all
exited 0 with retained execution logs. Two potential records (built-in and Dalfox)
remain candidates. Tool quota was reached; process success does not establish
exhaustive payload coverage. Exact session credential was absent from artifacts.

After source-map reclassification: corpus 48/48 passed; verified-detector matrix
11/0/0/23, reflection 5/0/0/4, coverage 2/0/0/3. One previous verified positive is
now an expected observation; this is a label correction, not an accuracy gain.

## Remaining limits

Additional DVWA control study: `high` still reflects the HTML marker because its
source filters script-like text rather than encoding all HTML. `impossible`
returns no reflection candidates (scan `2bb8d9405e9136ab701622c7`, 77 requests,
53 endpoints) but requires a fresh CSRF token. That run is inconclusive for
detector recall, not a patched true negative. The escaped synthetic controls
remain the valid negative tests. The harness labels this limitation explicitly.

The harness now also performs independent HTTP controls before a DVWA scan:
fetch a fresh form token for `impossible`, submit the marker with that token, and
assert escaped output. Low/high retain raw markup. This passed in follow-up run
`85ec27c7290e121642372e10`. The manual harness control establishes lab ground
truth, while the engine's own fixed-token workflow is still inconclusive. These
two results must not be conflated into automated CSRF-refresh support.

Final checks for this batch: build, vet, complete race suite and corpus pass.
Request tests also cover method/body fidelity through the selected POST gateway,
denied POST to a different action, no retry on ambiguous POST transport failure,
and preservation of the POST curl proof after redaction.

The selected POST action model is conservative: it is not a full browser form
implementation, session refresh, CSRF state-change verifier or login-bypass
engine. Multipart/JSON mutation, token refresh, role comparison, sqlmap adapter,
browser-managed verification and OAST remain unimplemented. The plan in
`review-next-plan.md` remains the backlog; this document does not mark it complete.
