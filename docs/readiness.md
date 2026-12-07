# Readiness assessment

## Verification update — 2026-12-08

`make verify` passed after the latest UI change. The scan detail page now updates
incrementally and a local Chromium check confirmed live status updates without
resetting dropdown state. Seven-app builtin and tool-enabled replays also reached
all seven lab seeds; the tool-enabled scans were bounded and all remained
`partial`. This increases confidence in local orchestration and UI behavior. Two
bounded, anonymous, exact-origin GET pilots on an operator-selected program
returned no findings and both remained `partial`. They do not measure production
coverage or false-positive/false-negative rates. The saved private scope snapshot
does not establish current authenticated program rules, so broader assessment
awaits those rules.

**Verdict (2026-11-02): conditionally ready for supervised, authorized greybox web
testing. Not ready for unattended operation or broad production assessment.**

"Ready" here means: the safety gates, evidence integrity, budget control and
distribution mechanics hold up and can be re-verified by anyone with `make verify`.
It does not mean the detector set has a measured false-positive rate on real
applications; that requires engagements, not labs.

## 1. Go / no-go by engagement type

| Engagement | Decision | Conditions |
| --- | --- | --- |
| Local lab / training / CTF with loopback targets | **Go** | Use the lab home; expect `partial` |
| Authorized greybox web app, operator watches the run | **Go** | Explicit origin scope, sessions from private files, verify `partial` issues afterwards |
| Authorized blackbox app, operator on standby | **Go with care** | Start `--threads 1 --rate 1`, small budget, `--builtin-only` first |
| Internal app behind a private PKI | **Go** | Supply `--tls-ca`; result records `tls_custom_ca` |
| Blind SSRF/blind XSS verification | **Conditional** | Loopback collector only; a public provider is not validated here. Leads stay `potential` |
| Verified XSS claim | **No** | No browser execution; reflection is a lead only |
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
| DOM sink SAST | managed ESLint + no-unsanitized, classic-script fallback fixtures, 7 leads on a 1.24 MB bundle Semgrep cannot parse | Sink patterns, not taint; no browser execution |
| Resume / interruption | sanitized GET frontier, hard-kill recovery, no POST/root replay | Tool-stage reuse limited to anonymous Semgrep |
| Distribution | `make release` tarball + SHA256SUMS, version/commit/build-date stamped, extracted binary runs from a clean home | linux/amd64 only; unsigned; no updater |

## 3. Known gaps (must be stated in any client-facing summary)

1. **No browser execution.** XSS stays a lead. `--dalfox-target` and DOM SAST give
   candidates, never proof.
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

Before an external run, verify the current program scope/rules while authenticated
to the program, keep the export private, and offline-check every proposed candidate
with `scope check --check-file ... --require-all`. The local private program snapshot is
dated 2025-10-01 and is not a substitute for current rules. See
[scope-validation](scope-validation.md).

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
- A browser execution path that routes subresources, redirects and sessions
  through the scope/budget boundary, with positive/escaped/cancellation controls.
- A parser or taint engine that covers minified modern bundles end to end.
- Signed release artifacts for a second platform, plus an update channel.

Until then the operator reproduces every finding, determines impact and writes the
report. Anubis reduces grunt work and records coverage; it does not certify a
target.
