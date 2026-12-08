# Command reference

Start with [quick start](quickstart.md) for a first scan or
[operations](operations.md) for an engagement procedure. The CLI prints the
current options and defaults:

```sh
anubis --help
anubis scan --help
anubis scope check --help
```

## Scope and scan limits

Scope checks are offline. URL includes restrict an origin and optional path;
exclusions take precedence. For many candidates, keep rules and URLs in private
files:

```sh
anubis scope check \
  --targets-file private/in-scope.txt \
  --oos-file private/out-of-scope.txt \
  --check-file private/candidates.txt --require-all
```

A bounded builtin-only scan uses no managed subprocesses:

```sh
anubis scan --target https://app.example.com \
  --builtin-only --no-update \
  --threads 1 --rate 1 --max-pages 10 --depth 1 \
  --max-requests 50 --duration 2m
```

| Flag | Meaning |
| --- | --- |
| `--threads`, `--rate` | Maximum concurrency and requests per second |
| `--max-requests` | Total request cap across crawl, retries, tools and verification |
| `--max-pages`, `--depth` | Built-in crawler page count and followed-link depth |
| `--duration` | Maximum scan time |
| `--builtin-only --no-update` | Built-in checks without tool execution or downloads |

Request count, duration, page count and depth have no default cap. Set limits for
external targets. A page or request cap can leave the result `partial`.

## Sessions and TLS

Supply session material through private files; an explicit URL origin is needed
for header injection. Never commit these files:

```sh
anubis scan --target https://app.example.com \
  --headers-file private/session.headers
```

System TLS verification is on by default. Use `--tls-ca private/root-ca.pem` for
a private CA. `--tls-insecure` disables verification and records that decision in
the result. See [operations](operations.md#3-sessions-and-tls).

## Explicit requests

`--request-file` accepts an array of request objects. The example below is an
operator-selected GET; replace the URL only with an authorized route:

```json
[
  {"url":"https://app.example.com/search?q=test","method":"GET"}
]
```

```sh
anubis scan --target https://app.example.com \
  --request-file private/requests.json \
  --threads 1 --rate 1 --max-requests 50 --duration 2m
```

Explicit POST entries need an authorized, reversible action and a reviewed body.
POSTs are not automatically retried. The scanner does not acquire a login or
refresh an arbitrary session for you.

## Managed checks

```sh
anubis tools install all
anubis templates update
anubis doctor
```

Tools are selected from the scan plan. `--skip-katana`, `--skip-nuclei` and
`--skip-dalfox` remove individual stages. Wordlist checks, WPScan and public
OAST collection require explicit selection and their own prerequisites. The
[scan recipes](recipes.md) show WPScan and target-file examples. Tool output is
normalized as leads or observations until an operator confirms impact.

## Results and exit codes

```sh
anubis scans list
anubis serve
anubis scan --target https://app.example.com --fail-on verified
```

A scan writes JSON and Markdown under `artifacts/<scan-id>/` in its data home.
Exit code `0` means the command completed, not that a target is safe. `--fail-on`
can make a completed scan exit nonzero for selected finding classes after results
are written. Review `issues`, `requests_by_stage` and tool-stage status.

## Resume and recovery

```sh
anubis scan --resume-from SCAN_ID
```

Resume starts a new builtin-only scan from saved pending GET URLs. It restores
scope but requires private session inputs again. It does not replay POSTs,
workflows, request files or external tools. For an eligible completed anonymous
crawl, `--resume-semgrep` can reuse unchanged Semgrep results; the scanner checks
scope, asset bytes, tool version, rules and output digest before reuse. Review
coverage issues for anything it could not restore.
