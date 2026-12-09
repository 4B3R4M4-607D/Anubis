# Anubis

Anubis is a local web vulnerability scanner for authorized assessments. It
combines scoped crawling, built-in verification, optional managed plugins, and
redacted evidence. It runs without an LLM service.

**Status:** supervised beta for Linux/amd64. Confirm scope and request limits
before scanning, watch the run, and reproduce every finding before reporting it.

An expanded [nine-instance homelab benchmark](docs/labs.md#expanded-nine-instance-api-benchmark)
retains the seven-app baseline and adds a pinned VAmPI vulnerable/safe API pair.
Explicit session-pair probes now report login enumeration and cross-session
object access as `potential` leads in the vulnerable mode, with no lead in the
mode-specific controls. This is not a claim of commercial-scanner parity.

## Homelab benchmark

Three fresh independent bounded runs across all nine local Docker instances,
measured on 2026-12-08 at 23:36–23:40 WIB with the exact Anubis
`0.2.0-beta.5` release binary.
The table shows the third run:

| Lab instance | Verified findings within one minute | One-minute window | Actual scan time | Potential API leads |
| --- | ---: | ---: | ---: | ---: |
| OWASP Juice Shop | **1** | 1 minute | 6.8 s | — |
| DVWA | **2** | 1 minute | 11.5 s | — |
| OWASP VulnerableApp | **1** | 1 minute | 7.3 s | — |
| WebGoat | **1** | 1 minute | 4.4 s | — |
| WebWolf (WebGoat helper) | **0** | 1 minute | 3.8 s | — |
| bWAPP | **1** | 1 minute | 11.3 s | — |
| VulnNodeApp | **2** | 1 minute | 25.9 s | — |
| VAmPI vulnerable mode | **0** | 1 minute | 1.9 s | **2** |
| VAmPI mode-0 control | **0** | 1 minute | 1.8 s | **0** |

Times measure the Anubis process only. All nine scans took about 74.8 seconds
per sequential run; the seven-app subset took 71.1 seconds. The 60-second gate
applies to each application scan. VAmPI's two API leads are `potential`, so they
do not increase the total of eight `verified` findings. Every scan ended
`partial`; zero verified
findings does not mean zero vulnerabilities. Challenge-completion percentages
are omitted here because a full, comparable challenge catalog is not yet
validated for every application. See the [method and per-lab request/RSS data](docs/labs.md#docker-lab-scores),
[sanitized snapshot](benchmarks/docker-homelab-0.2.0-beta.5.json). To run
the engine's self-contained labelled benchmark directly:

```sh
./bin/anubis benchmark
```

**Distribution target:** at least 8 verified findings across the six vulnerable
apps, with the per-app minimums met in no more than 60 seconds per scan, in three
independent runs. The fresh measured result is 8/8 in all three runs. In the
nine-instance extension, two VAmPI API probes produced `potential` leads only
in the vulnerable mode in every run. See the [release gate and its
limits](docs/readiness.md#distribution-benchmark-gate) and the
[three-run nine-instance record](benchmarks/expanded-homelab-0.2.0-beta.5.json).

The separate in-memory regression suite passed **69/69 labelled cases**. That
is a test-suite result, not a lab challenge-completion score.

## Quick start

Download the **static Linux/amd64 binary** from the latest release, verify its SHA256 checksum, and extract it. No Go compiler or `sudo` is required to run Anubis. `sudo` is only needed if you choose a system-wide Go installation to build from source. All Anubis data and plugins can stay under your user account.

To build from source with Go 1.24+ and a C compiler:

```sh
git clone https://github.com/4B3R4M4-607D/Anubis.git
cd Anubis
make build
./bin/anubis version
```

The [latest release archive and checksum](https://github.com/4B3R4M4-607D/Anubis/releases/tag/v0.2.0-beta.9) contain a static binary. The archive is unsigned; verify the checksum before use.


For VPS access, configure a private password through stdin, then create a user-local self-signed certificate for the address clients will use:

```sh
anubis auth set --user anubis --password-stdin
anubis serve --listen 0.0.0.0:6969 --self-signed --tls-host 203.0.113.10
```

Supply a password of at least 12 characters on stdin, preferably from a password manager or a shell read without echo. Replace the example IP with your VPS public IP or DNS name. The certificate is stored under `<ANUBIS_HOME>/ui/tls/` and browsers must trust it explicitly. `--tls-cert` and `--tls-key` remain available for an existing certificate. Anubis uses half the available Go CPU workers by default, rounded down with a minimum of one; `ANUBIS_CPU_WORKERS` or an explicit `GOMAXPROCS` overrides this setting. Request concurrency and rate limits are configured separately.

First check the exact authorized origin and exclusions **offline**:

```sh
./bin/anubis scope check \
  --include 'https://app.example.com' \
  --exclude 'https://app.example.com/admin' \
  https://app.example.com https://app.example.com/admin
```

Then run a small supervised scan. Replace the example origin and exclusion with
values from the current authorization:

```sh
./bin/anubis scan --target https://app.example.com \
  --exclude https://app.example.com/admin \
  --builtin-only --no-update \
  --threads 1 --rate 1 --max-pages 10 --depth 1 \
  --max-requests 50 --duration 2m
```

`--builtin-only` runs built-in checks without external scanner subprocesses.
For JavaScript-rendered links, add `--browser-crawl` to a bounded scan with at
least 40 requests. It uses an installed Chromium through Anubis's scoped gateway
and remains discovery only; see the [command reference](docs/reference.md).
Results go to the user-local Anubis data home unless `--home` or `ANUBIS_HOME`
selects another path.

## Passive subdomain inventory

```sh
anubis inventory subdomains --exclude admin.example.com --json example.com
```

Anubis combines crt.sh, the Wayback Machine, public urlscan.io results, and
HackerTarget. It also supports providers that require API keys and a local
inventory file. [Provider configuration](docs/reference.md#passive-subdomain-inventory)
A wildcard in a scan sets its scope and seeds the root domain.

In the Web UI, open **Subdomain Discovery** from a project and set **In scope**
and **Out of scope**. **Discover subdomains** checks HTTP by default. Review
the sources and HTTP results, select responding URLs to add to **In scope**,
and save the project.

The same inventory command can inspect an exact hostname, check one URL's HTTP
status, or map HTML navigation on a single origin.

```sh
anubis inventory dns --type A example.com
anubis inventory http https://example.com/
anubis inventory links --max-pages 10 https://example.com/
```

## CLI help: `anubis -h`

Run `./bin/anubis -h` after building, or `anubis -h` after installing it on
`PATH`. The top-level help lists the available commands.

```text
Anubis — local security assessment engine

Usage: anubis [--home PATH] COMMAND

Commands:
  init          Create private directories and migrate SQLite
  doctor        Inspect the managed toolchain (--json for structured output)
  plugins       Install, update, import, inspect or roll back optional plugins
  templates     Update, import or inspect Nuclei template snapshots
  wordlists     List, install/update or verify pinned curated payload lists
  oast serve    Run a bounded loopback callback collector (collection only)
  oast correlate Map received callbacks to injected tokens (verdict only)
  oast listen   Collect callbacks from an explicit Interactsh provider
  scope check   Evaluate URL scope without making network requests
  inventory     Inspect subdomains, DNS records, HTTP status or site links
  scans list    List stored scans as JSON
  scan          Run the built-in scoped web profile (flags before targets)
  benchmark     Run the labelled in-memory engine benchmark
  auth set      Configure remote UI credentials from stdin
  serve         Open loopback UI or HTTPS UI (--self-signed --tls-host HOST)
  version       Print version

Example:
  anubis scope check --include '*.example.com' --exclude admin.example.com https://api.example.com
  anubis scope check --targets-file scope.txt --check-file candidates.txt --require-all

Use scan --help for request budgets and concurrency settings.
```

Use `./bin/anubis scan --help` for scan flags, request budgets, and concurrency.

## Usage examples

| Task | Command |
| --- | --- |
| List saved scans | `./bin/anubis scans list` |
| Open scanner workspace | `./bin/anubis serve` |
| Check tool availability | `./bin/anubis doctor` |
| Run labelled benchmark | `./bin/anubis benchmark` |

For an authorized session, put headers in an untracked private file. Only
explicitly targeted URL origins receive those headers:

```sh
./bin/anubis scan --target https://app.example.com \
  --headers-file private/session.headers \
  --threads 1 --rate 1 --max-requests 50 --duration 2m
```

For a reviewed set of targets, use private include, exclusion, and candidate
files. `--require-all` fails the offline check if any candidate is denied. Candidate files accept HTTP(S) URLs, hostnames, and IP addresses. A bare hostname or IP address is checked as an HTTPS origin. The command reports one decision per candidate without contacting any host:

```sh
./bin/anubis scope check \
  --targets-file private/in-scope.txt \
  --oos-file private/out-of-scope.txt \
  --check-file private/candidates.txt --require-all
```

The [scan recipes](docs/recipes.md) cover wildcard scope, target files, WPScan,
and local Docker labs. The [command reference](docs/reference.md) covers request
files, optional plugins, TLS, and recovery.

## Read results and limitations

`verified` means a built-in check saw a signature, a different control, and a
repeated observation. `potential` is a lead; `observation` is informational.
`partial` records a coverage, access, budget, or tool gap. Zero findings never
proves a target safe. Reports and `result.json` live in
`<ANUBIS_HOME>/artifacts/<scan-id>/`; `anubis serve` opens the local workspace with target profiles, bounded scan configuration, path finder, findings, site maps, and a separate Reports menu. The dashboard charts scan status and request volume alongside recent activity. Reports can be downloaded or deleted individually or through multi selection; deletion removes the finished scans' SQLite rows and exported artifact directories after confirmation. Active scans cannot be deleted. The workspace has Obsidian and Papyrus themes; the browser remembers the selected theme. Projects are private files under `<ANUBIS_HOME>/ui/`; scans still run through the same CLI engine. Remote binding requires a TLS certificate and credentials configured with `anubis auth set --user NAME --password-stdin`; there is no published default password. For example, `anubis serve --listen 0.0.0.0:6969 --tls-cert cert.pem --tls-key key.pem`.

| Documentation | Purpose |
| --- | --- |
| [Quick start](docs/quickstart.md) | Installation and first bounded scan |
| [Operator runbook](docs/operations.md) | Scope, sessions, pacing, evidence, stop conditions |
| [Readiness](docs/readiness.md) | Supported use and known gaps |
| [Documentation index](docs/README.md) | All public guides |

Run `make verify` before distributing a build. It checks the race suite, labelled
corpus, release packaging, checkpoint recovery, and local DOM SAST/OAST fixtures.
These gates do not measure accuracy on production targets.

The [license](LICENSE) includes an authorized-use condition and is not the
unmodified MIT license.
