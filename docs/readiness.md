# Readiness assessment

**Decision (2026-12-08):** Anubis is ready for supervised, explicitly authorized
web assessment on Linux/amd64. It is not ready for unattended production scans,
verified XSS claims, or distribution as a hosted service.

"Ready" means the local safety, evidence, budget and packaging gates pass with
`make verify`. It does not mean the detectors have a measured false-positive or
false-negative rate on real applications.

## Latest evidence

`make verify` passed after the benchmark changes. Three fresh independent
seven-app builtin runs on 2026-12-08 at 23:36–23:40 WIB used the exact beta.5
release binary. Each produced eight verified findings, met every per-app quota,
and finished every scan within
26.0 seconds. Their sequential seven-scan totals were 71.1 seconds each;
the 60-second gate is per scan. The
[sanitized three-run record](../benchmarks/distribution-gate-0.2.0-beta.5.json)
contains scan IDs, counts, timings, seed reachability and verifier request counts.
All scans remained `partial` with coverage issues.
An expanded three-run, nine-instance lab benchmark retained all eight verified
findings per run and added a pinned VAmPI vulnerable/safe pair. Explicit probes
reported login enumeration and cross-session object access as `potential` in
the vulnerable mode only (TP 1, FN 0, FP 0 for each case per run); see the
[expanded record](../benchmarks/expanded-homelab-0.2.0-beta.5.json).
The [27-scan discovery audit](../benchmarks/discovery-audit-0.2.0-beta.5.json)
shows stable observed URL and surface counts across three runs per instance.
It does not measure discovery recall because a labelled route denominator is
missing. Optional `--browser-crawl` now discovers JavaScript-rendered links
behind the scoped, metered gateway; its positive and negative controls pass in
the local integration fixture. The 27-scan Docker audit does not exercise this
optional mode.
Limited external pilots remained `partial` and do not measure production coverage
or false-positive/false-negative rates. Broader assessment requires current,
authenticated program scope and rules.

## Package and upgrade verification

`make verify` runs vet and the race suite, verifies the checksum, and extracts
the release tarball into a clean temporary directory. It compares the packaged
version and embedded build metadata, runs the labelled benchmark with the
extracted binary, and exercises local and TLS Web UI access. The TLS smoke test
uses a trusted loopback certificate and checks that sign-out revokes the session.

Supply the verified prior tarball as `PREVIOUS_PACKAGE=/absolute/path/to/...`
to test migration and rollback from beta.8. The verifier uses synthetic data in
a separate data home. It checks project scope, reports, the saved GET checkpoint,
settings after restart, and restoration with the old binary. The packaging
verifier uses Python 3 and its standard library.

Record the verification output alongside the exact archive SHA256. Use
`doctor --provenance-only --json` with the optional plugin home being qualified
to capture binary, package, and template snapshot digests. The built-in corpus
qualifies native behavior and does not run managed plugins. The distribution
review and manual finding gate below are separate from package verification.

## Distribution benchmark gate

This is Anubis's **internal release target**, not an OWASP pass mark. It uses
the same bounded, authenticated/seeded seven-app Docker profile: two workers,
10 requests/second,
at most 500 requests and 90 seconds per application. Timing is the **whole
Anubis scan**, excluding container startup. The reference host is a 4-core
Intel i7-1165G7 with 8 GiB RAM; compare timings on that host or an equivalent
machine.

| Application | Minimum verified findings per scan | Maximum scan time | Current (2026-12-08, third run) |
| --- | ---: | ---: | ---: |
| OWASP Juice Shop | 1 | 60 s | 1 in 6.8 s ✓ |
| DVWA | 2 | 60 s | 2 in 11.5 s ✓ |
| OWASP VulnerableApp | 1 | 60 s | 1 in 7.3 s ✓ |
| WebGoat | 1 | 60 s | 1 in 4.4 s ✓ |
| bWAPP | 1 | 60 s | 1 in 11.3 s ✓ |
| VulnNodeApp | 2 | 60 s | 2 in 25.9 s ✓ |
| WebWolf (helper) | No finding quota | 60 s | 0 in 3.8 s ✓ |

**Pass condition:** at least **8 verified findings across the six vulnerable
applications**, meeting every per-app minimum and the 60-second limit in
**three independent runs**. Each run must reach its configured
seed and execute built-in verification. `partial` is allowed only when the
coverage issue is understood and disclosed. The maintainer's release gate
checks the raw scan artifacts from three separate runs. Gate schema
v3 also requires the eight reviewed finding identities (title, endpoint path,
parameter), matching evidence records, no duplicate or unreviewed verified
findings, coherent request accounting within the 500-request cap, and a finite
positive scan time. Adding a new verified finding requires manual review and
an explicit manifest update; a count increase alone cannot pass the gate. The
checker requires an HTTP 200 seed endpoint in each scan artifact and rejects
process timings shorter than the recorded scan duration. The current
measured result is **8/8 findings in all three independent runs**. The
distribution benchmark gate passes; every scan remained `partial` with recorded
coverage issues. See the [sanitized snapshot](../benchmarks/docker-homelab-0.2.0-beta.5.json)
and [three-run record](../benchmarks/distribution-gate-0.2.0-beta.5.json).

Before a release candidate, a human must reproduce all eight claimed findings
and find **zero false `verified` verdicts** in these labs and the patched
controls. `make verify` and the package/checksum gate must pass on the release
commit. These requirements reflect the need to measure both true and false
positives, as in the [OWASP Benchmark scoring model](https://owasp.org/projects/benchmark?tab=scoring).
Passing this local gate is necessary to promote Anubis beyond the current
supervised Linux/amd64 beta. It does not validate unattended scans or
real-world detection accuracy.

## 1. Go / no-go by engagement type

| Engagement | Decision | Conditions |
| --- | --- | --- |
| Local lab / training / CTF with loopback targets | **Go** | Use the lab home; expect `partial` |
| Authorized greybox web app, operator watches the run | **Go** | Explicit origin scope, sessions from private files, verify `partial` issues afterwards |
| Authorized blackbox app, operator on standby | **Go with care** | Start `--threads 1 --rate 1`, small budget, `--builtin-only` first |
| Internal app behind a private PKI | **Go** | Supply `--tls-ca`; result records `tls_custom_ca` |
| Blind SSRF/blind XSS verification | **Conditional** | Loopback collector only; a public provider is not validated here. Leads stay `potential` |
| Verified XSS claim | **No** | Browser discovery does not execute XSS verification; reflection is a lead only |
| Unattended CI scan of a production app | **No** | No FP-rate measurement, no alerting, no provider validation |
| Distributed to third parties as a service | **No** | Single platform, no support/update channel, no signed releases |
| Windows / macOS operation | **No** | Linux only; SQLite driver needs CGO per platform |

## 2. Gates that are proven (re-run with `make verify`)

| Gate | Evidence | Residual risk |
| --- | --- | --- |
| Verdict discipline | 69-case labelled corpus: verified 15/0/0/38, reflection 5/0/0/4, API echo 1/0/0/1, coverage 2/0/0/3 | Corpus is synthetic; real-app FP/FN unmeasured |
| Scope enforcement | Out-of-scope redirects, JSON links, tool egress and DNS pinning all blocked and recorded; redirect/scope tests in `internal/scan` | Wildcard-scope behaviour on unusual DNS (CNAME chains, CDN) is only partly exercised |
| Budget integrity | crawl/verify/tool classes, reserved verifier tail, `verify=0` detection, tool cap clamping | Long-running engagements need per-target tuning |
| Secret handling | Header/cookie scrubbing, curl placeholders, artifact leak checks in every harness | Operator-supplied request files can contain secrets; they are their responsibility |
| TLS trust decisions | default fails closed; `--tls-ca` replaces roots; `--tls-insecure` is explicit and recorded | TLS 1.0/1.1-only targets are refused (deliberate) |
| Hostile-network behaviour | 302 chains, out-of-scope redirects, 429 + `Retry-After`, 2 MiB general / 8 MiB JavaScript body bounds, gzip, WAF 403, hanging handler bounded by deadline, and scoped HTTP/2 over custom CA (tests in `internal/scan/realism_test.go`) | No proxy-auth scenario or large HTTP/2 deployment measurement |
| OAST pipeline | loopback collect/inject/correlate end-to-end, duplicate/expired/unknown accounting | Public provider, cross-network callback routing unproven |
| DOM sink SAST | managed ESLint + no-unsanitized, classic-script fallback fixtures, 7 leads on a 1.24 MB bundle Semgrep cannot parse | Sink patterns, not taint; no browser XSS verification |
| Browser discovery | Optional Chromium crawl finds rendered links; local control blocks unsafe route and out-of-scope subresource through gateway | At most 10 pages; no XSS verifier or login automation |
| Resume / interruption | sanitized GET frontier, hard-kill recovery, no POST/root replay | Tool-stage reuse limited to anonymous Semgrep |
| Distribution | `make release` tarball + SHA256SUMS, version/commit/build-date stamped, extracted binary runs from a clean home | linux/amd64 only; unsigned; no updater |

## 3. Known gaps (must be stated in any client-facing summary)

1. **No browser XSS verification.** Browser crawl, `--dalfox-target` and DOM
   SAST give discovery or candidates, never proof.
2. **No public OAST provider validation.** Loopback collector and correlation are
   proven; routing, provider availability and timing on the internet are not.
3. **Semgrep cannot parse large minified bundles.** Juice Shop `main.js`
   (1,242,633 B) fails with a syntax error; DOM SAST covers sink patterns only.
4. **No automatic JSON-body API discovery.** JSON inputs are probed only when the
   operator supplies an explicit request file; OpenAPI catalogs are indexed only
   when `--api-catalog` is enabled and a catalog exists.
5. **No authentication automation.** Login, MFA, token refresh and cookie
   acquisition are operator responsibilities by design (nonce refresh is the
   exception, per explicit request entry).
6. **Detector breadth is web-only.** No infrastructure, container, cloud, mobile
   or Active Directory capability in this engine.
7. **Lab-scoped accuracy.** All positive/patched controls are local fixtures or
   Docker labs. A real-app false-positive rate has not been measured.
8. **Single platform, unsigned artifacts.** linux/amd64 CGO build; no code signing
   or reproducible-build attestation beyond `-trimpath` and SHA256SUMS.
9. **No report/submission automation.** Markdown/JSON evidence and a local reader
   only; triage, screenshots and submissions stay with the operator.

## 4. Pre-engagement checklist

Before an external run, verify the current program scope and rules while
authenticated to the program. Keep the export private. Record exact included
origins, exclusions, allowed request rate and prohibited actions, then check
every proposed URL offline with `scope check --check-file ... --require-all`.

```sh
make verify                                              # all gates green
anubis version && anubis --home "$ANUBIS_HOME" doctor     # provenance + tools

anubis scope check --include '<authorized origin>' --exclude '<excluded>' <url>
anubis scan --target '<authorized origin>' \
  --threads 1 --rate 1 --max-pages 20 --max-requests 120 \
  --builtin-only --no-update --fail-on none              # safe first pass
```

Then widen only what the results justify: enable tools, add request-file entries,
add OAST probes, raise budgets. Record the scope decision and any `--tls-insecure`
or custom CA in the engagement notes.

## 5. What would move this to "ready without conditions"

- One or more authorized real-target engagements with documented FP/FN review,
  including at least one behind a WAF and one with an SSO/session flow.
- A validated public OAST provider path (routing, timeout, cancellation, dedupe).
- Browser XSS verification with positive, escaped and cancellation controls,
  using the existing scoped, metered browser gateway.
- A parser or taint engine that covers minified modern bundles end to end.
- Signed release artifacts for a second platform, plus an update channel.

Until then the operator reproduces every finding, determines impact and writes the
report. Anubis reduces grunt work and records coverage; it does not certify a
target.
