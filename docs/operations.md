# Operator runbook

This is the operating procedure for running Anubis against an authorized target.
It assumes the build, `doctor` and `make verify` gates pass (see
[readiness](readiness.md)). Anubis assists a pentester; it does not replace
reproduction, impact analysis, screenshots or report writing, and it never
acquires credentials.

## 1. Authorization and scope (do this before anything else)

For private programs, verify the current scope and rules in the authenticated
program interface. Keep the export private and check the exact pilot URL set
offline before scanning.

1. Obtain written authorization and note the exact hostnames, ports, schemes and
   paths in scope.
2. Encode scope explicitly. An explicit URL origin authorizes header/session
   injection; a bare domain or wildcard does not:

```sh
anubis scope check --include 'https://app.example.com' --exclude 'https://app.example.com/admin' https://app.example.com
```

3. Prefer origin-level includes (`https://host`) when you want crawling.
   A path-scoped include (`https://host/app`) only allows that path, so redirects
   to sibling paths are recorded as `redirect`/`not-followed-out-of-scope`.
   This is intentional, not a bug.
4. Never add a host to scope because a page linked to it. Out-of-scope redirects,
   JSON links and tool egress are blocked and reported.

## 2. Private data home

```sh
export ANUBIS_HOME=$HOME/.local/share/anubis-prod
anubis init
anubis doctor                 # 10/10 expected after `plugins install all`
anubis plugins install all      # user-local, no sudo; needs registry/release access
anubis templates update       # pinned Nuclei snapshot with recorded digest
```

Keep one data home per engagement when evidence must stay separated. Managed
tools and their language dependencies are shared across those homes from
`$XDG_DATA_HOME/anubis/plugins` (override with absolute `ANUBIS_PLUGIN_HOME`). Existing `anubis/tools` stores are reused.
The `anubis-data/` directory in this repository is a development lab home, not an
engagement home. Existing `<ANUBIS_HOME>/tools` directories are not automatically
deleted or migrated.

## 3. Sessions and TLS

Operator-supplied session material stays in private files and is only sent to
explicit origins:

```sh
anubis scan --target https://app.example.com \
  --headers-file private/session.headers   # Authorization: Bearer … / Cookie: …
```

TLS is verified with the system roots by default.

| Situation | Flag | Evidence effect |
| --- | --- | --- |
| Internal PKI / private root CA | `--tls-ca private/root-ca.pem` | `result.json` sets `tls_custom_ca: true`, plus a `tls` issue |
| Dev/self-signed target you must reach | `--tls-insecure` | `result.json` sets `tls_verification_disabled: true`, stderr warning, `tls` issue |

Both flags apply to every request, including tool egress through the Anubis
gateway. An untrusted peer without either flag fails closed: zero endpoints and a
`fetch` coverage issue — never an empty "clean" result. Minimum TLS version is 1.2.

## 4. Optional limits and pacing

```sh
anubis scan --target https://app.example.com \
  --threads 2 --rate 3 --max-pages 50 --depth 2 --max-requests 300 \
  --duration 20m
```

- `crawl`, `verify` and `tool` are separate budget classes; crawl cannot consume
  the verifier tail. `verify=0` in the summary means the built-in checks never
  ran, so silence proves nothing.
- Request count has no default cap. Add `--max-requests N` to cap all requests
  across scan stages; only in that mode is a verifier reserve maintained.
- `--duration`, `--max-pages` and `--depth` also have no default cap. They become
  limits only when explicitly supplied. Page count applies to Anubis's crawler;
  depth is followed link hops for Anubis and Katana, not directory fuzzing depth.
  `--skip-katana/--skip-nuclei/
  --skip-dalfox` remove those stages and leave requests for enabled stages.
- 429/503 responses are retried with a bounded backoff that honours
  `Retry-After` (max 60 s, max 3 attempts, GET only).
- HTML and other non-JavaScript responses are capped at 2 MiB; recognized
  JavaScript responses are capped at 8 MiB. Truncation is recorded as a coverage
  issue. Semgrep and DOM SAST still cap individual JavaScript inputs at 4 MiB,
  so fetching a larger bundle does not make those stages complete.

## 5. Choosing checks

| Goal | Explicit selection |
| --- | --- |
| Only built-in checks, no subprocesses | `--builtin-only --no-update` |
| One reversible request with reflection/SQLi controls | `--request-file private/requests.json` |
| Bounded path/parameter/value fuzzing | `content_discovery`, `parameter_discovery`, `parameter_fuzzing`, `xss_payload_fuzzing` blocks in the request file |
| Known XSS candidate, no crawler dependency | `--dalfox-target 'https://host/search?q=known'` |
| Blind SSRF/blind XSS | `oast serve` + `oast_probe` + `--oast-callback/--oast-hits` |

POST is never auto-retried. External-tool POSTs require an authorized, unique,
non-sensitive form action. Wordlist checks require a pinned list and a hard
candidate cap; credential brute force and password spraying are out of scope by
design.

## 6. OAST on a real engagement

```sh
# 1. Collector. Loopback is the tested path; the callback must be reachable by
#    the target, so for external targets use a provider (Interactsh) instead.
anubis oast listen --server YOUR_PROVIDER_HOST --duration 10m

# 2. Inject one explicit, reversible request per suspected fetcher.
#    {"url":"https://app.example.com/proxy?url=placeholder","method":"GET",
#     "oast_probe":{"parameter":"url","ttl_seconds":600}}
anubis scan --target https://app.example.com --request-file private/oast.json \
  --oast-callback https://YOUR-CALLBACK-BASE --oast-hits private/hits.json --oast-wait 30s

# 3. Correlate later or from another process.
anubis oast correlate --registry artifacts/<scan>/oast-registry.json \
  --hits private/hits.json --out private/correlation.json
```

Only the callback URL and its random token reach the target. Collection stores
method, path prefix, query key names, peer and timestamp. A match is a
`potential` lead: it proves an out-of-band request arrived, not data access.

## 7. Reading the result

```sh
anubis scans list
anubis --home "$ANUBIS_HOME" serve      # local read-only report reader
```

- `verified` = positive signature + a differently-behaving control + a repeated
  identical observation. Only the built-in deterministic checks can produce it.
- `potential` = a lead needing human reproduction (reflection, blind signals,
  parser/taint findings, OAST callbacks, tool output).
- `observation` = informational (missing headers, JSON echoes, dotenv exposure
  pending review).
- `partial` is the normal status for external scans. Read the `issues` array:
  `coverage`, `access`, `availability`, `budget`, `policy`, `scope`, `tls`.
  A gap is not a clean result.
- `requests_by_stage` and `tool_runs` record what was actually spent. Check
  `tool_stages` for `partial`/`reused_from` before trusting SAST coverage.

Exit codes: `0` when the scan completed (findings do not change it), `1` on
operational failure. For pipelines, persist first and gate explicitly:

```sh
anubis scan … --fail-on verified    # non-zero only for verified findings
anubis scan … --fail-on any         # non-zero for potential or verified
```

Observations never trip the gate. The report files are written before the exit
code is applied.

## 8. Evidence handling

- `result.json`, reports and the SQLite snapshot are sanitized: configured secret
  values, tokens and cookies never appear; curl evidence uses placeholders.
- Disclosed file bodies and credential values are not reproduced in evidence.
- Keep `artifacts/`, `private/` and `*.db` out of version control and transfer
  them privately. Git never contains toolchains, sessions or program data.
- Do not paste session headers into tickets, chat or the repo.

## 9. What Anubis will never claim

- That an unescaped reflection is XSS, or that a callback is SSRF impact.
- That a Semgrep/DOM SAST sink pattern is source-to-sink reachable.
- That a scan is clean when coverage, access or budget gaps exist.
- That Nuclei template matches are validated findings for your target.

## 10. Stop conditions

Stop and re-scope when: responses indicate another customer's data, a write
succeeded unexpectedly, the target returns sustained 5xx, the budget is exhausted
before verification, or the tool gateway reports repeated scope denials. Record
the stop reason in the engagement notes; a stopped scan is a coverage fact.
