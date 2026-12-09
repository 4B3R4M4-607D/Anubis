# Command reference

Start with [quick start](quickstart.md) for a first scan or
[operations](operations.md) for an engagement procedure. The CLI prints the
current options and defaults:

```sh
anubis --help
anubis scan --help
anubis scope check --help
anubis inventory subdomains --help
```

## Passive subdomain inventory

`anubis inventory subdomains [--exclude HOST] [--source PROVIDER] [--timeout 60s] [--json] DOMAIN`
accepts a single DNS domain after its flags. Exclusions accept hostnames and
wildcard host rules. JSON output includes each hostname's reporting sources.

| Provider | Records | Configuration |
| --- | --- | --- |
| `crtsh` | Public Certificate Transparency | Enabled by default |
| `wayback` | Archived URL index | Enabled by default |
| `urlscan` | Public historical search results | Enabled by default. Set `ANUBIS_URLSCAN_TOKEN` for an API key. |
| `hackertarget` | Forward DNS index | Enabled by default. The public endpoint can cap results. |
| `certspotter` | Public Certificate Transparency | Enabled in the default search when `ANUBIS_CERTSPOTTER_TOKEN` is set. Explicit selection supports limited unauthenticated requests for personal use and evaluation. |
| `virustotal` | Domain relationships for direct subdomains | Set `ANUBIS_VIRUSTOTAL_TOKEN`. |
| `alienvault` | OTX passive DNS | Set `ANUBIS_ALIENVAULT_TOKEN`. |
| `chaos` | ProjectDiscovery DNS dataset | Set `ANUBIS_CHAOS_TOKEN`. |
| `securitytrails` | Subdomain records | Set `ANUBIS_SECURITYTRAILS_TOKEN`. |
| `local` | Operator-supplied hostnames or HTTP(S) URLs, one per line | Set `ANUBIS_SUBDOMAIN_INVENTORY_FILE` to a local file. |

Source contracts are documented by each provider.
[Wayback CDX](https://github.com/internetarchive/wayback/blob/master/wayback-cdx-server/README.md)
[urlscan Search](https://urlscan.io/docs/search/)
[Cert Spotter](https://sslmate.com/help/reference/ct_search_api_v1)
[VirusTotal](https://docs.virustotal.com/reference/domain-object-subdomains)
[HackerTarget](https://hackertarget.com/find-dns-host-records/)

The command prints available results and exits non-zero if a provider fails
or reaches a lookup limit. Names in third-party indexes may be historical.
Use the client's DNS zone or asset register to assess completeness.

Anubis uses native implementations of these providers, including providers
from the Subfinder v2.17.0 catalog. The Web UI queries all configured sources.
The CLI's `--source` option lets operators diagnose an individual source.
[Upstream source](https://github.com/projectdiscovery/subfinder/tree/v2.17.0/pkg/subscraping/sources)

The project menu includes **Subdomain Discovery**. The preview queries the
fixed domain suffixes in the current wildcard rules and displays candidates
that pass the include and exclude rules. A URL wildcard keeps its scheme,
port, and path. A hostname wildcard proposes HTTPS URLs. The Web UI allows
up to 40 seconds per root and 60 seconds for the lookup. Any provider
failure, pagination limit, or reported history restriction appears with the
results collected so far.

**Check HTTP during discovery** is enabled by default. Clear it for passive
lookup only. HTTP checks queue one GET per eligible URL and show the status
code. **Check selected HTTP** checks or retries selected rows. Timeout, DNS
failure, and TLS failure appear as no HTTP response. Use **Select all** or
select individual rows, then use
**Remove selected** to discard candidates or **Add responding to In scope** to
edit the draft. **Save project** persists the scope, and **Start scan** is a
separate project action.

## DNS, HTTP and link inventory

| Command | Result |
| --- | --- |
| `anubis inventory dns --type A example.com` | Records for one exact hostname. Supported types are IP (A and AAAA), A, AAAA, CNAME, TXT, MX, NS, and CAA. |
| `anubis inventory http https://example.com/` | Status and content type from one HEAD request. Add `--title` to retrieve the HTML title with a single GET. |
| `anubis inventory links --max-pages 10 https://example.com/` | Status and content type for pages reached by following same-origin HTML anchors with GET. |

Each command prints JSON and accepts `--timeout`. Both web commands accept
repeatable `--exclude` rules and `--allow-private` for explicit private origins.
CAA queries use the nameservers configured in `/etc/resolv.conf`. The output
contains CAA records for the queried name and any alias returned with the answer.
Link inventory skips redirects, scripts, forms and links with query strings.
It defaults to 10 pages and accepts up to 100. If a fetch fails or the page
limit is reached, it prints the available results and exits non-zero.

Anubis uses its native crawler in `scan`. The legacy `--skip-katana` flag is
still accepted for script compatibility. DNS and web inventory commands take
explicit targets and return results independently of the scan pipeline.

## Scope and scan limits

The Project form's **Timing preset** fills **Threads** and **Rate / second**
with preset values as soon as you select one. The ladder is Paranoid (1/1),
Sneaky (1/3), Polite (2/5), Normal (4/10), Aggressive (8/25) and Insane
(64/500), where each pair is threads and requests per second. Insane is meant
for localhost or lab targets you own; **Custom** restores your previous values.
You can also edit the two fields directly up to the engine bounds (512 threads,
5000 requests/second).
**Max pages**, **Crawl depth**, **Max requests** and **Scan duration** accept a
positive limit or the **Unlimited** checkbox, which submits 0 and removes the
cap. Leaving every cap unlimited makes the crawler run until discovery finishes.

Scan progress shows the current stage, pages processed, requests, and elapsed
time. **Time budget left** is the remaining configured duration. Crawl
discovers URLs as it runs, so its final workload is unknown during the scan.
Project pages show elapsed time for the current project job. The HTTP
inventory check can show an estimate from completed batches because it
already knows the number of URLs to check.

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
| `--max-requests` | Total request cap across crawl, retries, plugins and verification |
| `--max-pages`, `--depth` | Built-in crawler page count and followed-link depth |
| `--duration` | Maximum scan time |
| `--builtin-only --no-update` | Built-in checks without managed scanner plugins or downloads; `--browser-crawl` still launches Chromium when selected |
| `--browser-crawl` | Optional Chromium DOM link discovery through the scoped request gateway; requires Chromium, `--max-requests` of 0 (unlimited) or `>= 40`; crawl budget defaults to 100 pages / depth 10 when caps are unlimited |
| `--browser-binary` | Explicit Chromium executable for `--browser-crawl` |

Request count, duration, page count and depth have no default cap. Set limits for
external targets. A page or request cap can leave the result `partial`.
Browser discovery visits at most 10 pages and depth 5, and uses the shared
request budget. It follows rendered links but does not prove XSS or perform
login. It can be combined with `--builtin-only`; in that case Chromium is the
only optional subprocess and no managed scanner runs.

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
`enumeration_probe` and `object_access_probe` are explicit request-file options
for repeatable API comparisons. The latter needs two bearer tokens and a scoped
identity endpoint; each is limited to three entries per scan. Both report only
`potential` leads. See the [API comparison recipe](recipes.md#optional-compare-api-login-and-object-access).

## Managed checks

```sh
anubis plugins install all
anubis templates update
anubis doctor
```

Tools are selected from the scan plan. `--skip-nuclei` and
`--skip-dalfox` remove individual stages. Wordlist checks, WPScan and public
OAST collection require explicit selection and their own prerequisites. The
[scan recipes](recipes.md) show WPScan and target-file examples. Tool output is
normalized as leads or observations until an operator confirms impact.

## Results and exit codes

Anubis reports severity, evidence confidence, and verification status for each
finding. Severity uses the FIRST scale when CVSS data is available.

| Severity | CVSS score |
| --- | --- |
| Critical | 9.0–10.0 |
| High | 7.0–8.9 |
| Medium | 4.0–6.9 |
| Low | 0.1–3.9 |
| None | 0.0 |

Anubis computes the base score from supported CVSS 3.0, 3.1, or 4.0 vectors
supplied by Nuclei or WPScan. It displays the base vector alongside the score.
A numeric advisory score supplied without a vector is shown as a reported
score. Checks without CVSS data keep their assessment severity when available.
Informational observations keep the Info label, and missing ratings are Unrated.
CVSS is owned by FIRST.Org, Inc. and used by permission.
[FIRST CVSS specification](https://www.first.org/cvss/specification-document)

Potential findings default to Tentative confidence and carry **Needs manual
check**. Firm is available when a detector explicitly supplies stronger
confidence for an unverified result. Verified findings carry Certain
confidence for the behavior the check actually verified.
[Burp issue confidence](https://portswigger.net/burp/documentation/desktop/running-scans/results/issues)
[Acunetix confidence and severity](https://www.acunetix.com/support/docs/managing-and-prioritizing-vulnerabilities/)

```sh
anubis scans list
anubis serve
anubis scan --target https://app.example.com --fail-on verified
```

A scan writes JSON and Markdown under `artifacts/<scan-id>/` in its data home.
The loopback web workspace provides target profile CRUD, bounded scanner forms,
path finder (crawl plus pinned directory probes), scan history, a Reports menu
with download and confirmed single or multi selection deletion, and per-scan site maps. The dashboard
shows scan diagrams and recent engine activity. Report deletion removes a
finished scan's database rows and exported files; active scans are protected.
It launches the same engine as `anubis scan`; CLI workflows remain usable.
External scanner plugins are opt-in per profile, and saved headers stay in private
profile files rather than appearing in the browser after save.
Exit code `0` means the command completed, not that a target is safe. `--fail-on`
can make a completed scan exit nonzero for selected finding classes after results
are written. Review `issues`, `requests_by_stage` and tool-stage status.

## Asset coverage and manual review

Open a scan from **Reports** to see HTTP responses, crawler, verifier and tool
attempts, access errors and stage gaps grouped by hostname. **Explicit scope**
marks hosts named in the scan scope. Counts include charged retries and can
group several origins or ports. A verification attempt records traffic.
Review the stage gaps and findings before making an assessment. Archived
results created before per-asset tracking show only their saved evidence.
New final JSON reports include the same breakdown in `asset_coverage`.

Use **Review queue** to find pending manual checks. Open **Manual review** on
a finding to mark it Confirmed, False positive, or Accepted risk, add a note,
or reopen it. Decisions and notes are stored in the workspace database.
History follows matching findings in the same saved project. CLI and older
reports match within the same saved scope. Each scan has its own decision.
Deleting a report also deletes reviews entered through that report.

## Detector benchmark

`anubis benchmark` uses labelled in-memory fixtures. Its JSON report records
the compiled version, revision, binary SHA256, fixture definitions digest, and
TP, FP, FN and TN for each detector and expected verdict. Each fixture
contributes one row to its labelled detector. A detector with only positive
fixtures has no negative control measured. Managed plugins and their templates
are outside this corpus. The report marks the template snapshot as
`not_used`. Scans that run a managed template stage can record its digest in
`tool_runs[].template_sha256`.

## Resume and recovery

```sh
anubis scan --resume-from SCAN_ID
```

Resume starts a new builtin-only scan from saved pending GET URLs. It restores
scope but requires private session inputs again. It does not replay POSTs,
workflows, request files or external plugins. For an eligible completed anonymous
crawl, `--resume-semgrep` can reuse unchanged Semgrep results; the scanner checks
scope, asset bytes, tool version, rules and output digest before reuse. Review
coverage issues for anything it could not restore. The **Recovery** section
shows saved and resumable GET counts by host in the asset coverage table, marks
truncated queues, and links a continuation to its parent report.

## Remote UI

In **Settings**, **Anubis Full Power** gives the Web UI process all Go CPU
workers available at startup for local inventory and report processing.
The setting defaults to off and is saved in the current data home. Scan
processes use their own CPU and request settings. This option controls CPU workers.

Set private credentials with `anubis auth set --user NAME --password-stdin`. For a VPS, run `anubis serve --listen 0.0.0.0:6969 --self-signed --tls-host PUBLIC_IP_OR_DNS`. The generated certificate and key are stored under `<ANUBIS_HOME>/ui/tls/` and reused. The certificate is self-signed, so clients must trust it explicitly. You can instead supply `--tls-cert CERT --tls-key KEY`. Public binding without TLS is rejected. `ANUBIS_CPU_WORKERS` sets Go CPU workers; otherwise Anubis uses half the available workers, rounded down with a minimum of one, unless `GOMAXPROCS` is explicitly set.
