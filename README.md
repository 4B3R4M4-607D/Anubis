# Anubis

Anubis is a local web vulnerability scanner for authorized assessments. It
combines scoped crawling, built-in verification, optional managed tools, and
redacted evidence. It runs without an LLM service.

**Status:** supervised beta for Linux/amd64. Confirm scope and request limits
before scanning, watch the run, and reproduce every finding before reporting it.

## Docker homelab benchmark: 5 selected challenges

**3/5 selected challenges produced a `verified` finding (60%)** on local Docker
applications, measured 2026-12-08 with Anubis `0.2.0-beta.4`. All five produced
a signal, but a `potential` lead does not count as verified or as an exploit.

| Application | Verified / selected | Detected / selected | Scan status |
| --- | ---: | ---: | --- |
| DVWA (`low`) | **2/3 (66.7%)** | 3/3 | `partial` |
| OWASP Juice Shop | **1/1 (100%)** | 1/1 | `partial` |
| WebGoat | **0/1 (0%)** | 1/1 | `partial` |
| **Selected total** | **3/5 (60%)** | **5/5** | — |

The [fixed challenge list](scripts/benchmark-homelab.py) contains DVWA SQL
injection, open redirect, and reflected-XSS lead; Juice Shop search SQL
injection; and WebGoat SQL injection lesson 2. DVWA's XSS lead and WebGoat's
boolean SQLi differential remained `potential`, so they are **not** counted as
verified. The DVWA `impossible` XSS control produced no XSS lead, and the
WebGoat prepared-statement control produced no SQLi lead.

This is a **selected, seeded, partly authenticated** challenge set. It is not a
score for every DVWA/WebGoat/Juice Shop lesson, and `verified` is a scanner
verdict, not completion of an exploit or business-impact proof. All scans were
`partial`; four other Docker apps have no score in this benchmark. The
[benchmark method and image IDs](docs/labs.md#docker-challenge-benchmark) state
what was run. Recompute the table from local training artifacts with:

```sh
python3 scripts/benchmark-homelab.py
```

The separate in-memory regression suite passed **69/69 labelled cases**. That
number is a test-suite result, not a Docker-lab solve rate.

## Quick start

Build from source with Go 1.24+ and a C compiler:

```sh
git clone https://github.com/4B3R4M4-607D/Anubis.git
cd Anubis
make build
./bin/anubis version
```

A [Linux/amd64 release archive and checksum](https://github.com/4B3R4M4-607D/Anubis/releases/tag/v0.2.0-beta.4)
are also available. The archive is unsigned and uses CGO; check the checksum
before installing it.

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
Results go to the user-local Anubis data home unless `--home` or `ANUBIS_HOME`
selects another path.

## CLI help: `anubis -h`

Run `./bin/anubis -h` after building, or `anubis -h` after installing it on
`PATH`. The top-level help lists the available commands (shown from beta.4):

```text
Anubis — local security assessment engine

Usage: anubis [--home PATH] COMMAND

Commands:
  init          Create private directories and migrate SQLite
  doctor        Inspect the managed toolchain (--json for structured output)
  tools         Install, update, import, inspect or roll back managed binaries
  templates     Update, import or inspect Nuclei template snapshots
  wordlists     List, install/update or verify pinned curated payload lists
  oast serve    Run a bounded loopback callback collector (collection only)
  oast correlate Map received callbacks to injected tokens (verdict only)
  oast listen   Collect callbacks from an explicit Interactsh provider
  scope check   Evaluate URL scope without making network requests
  scans list    List stored scans as JSON
  scan          Run the built-in scoped web profile (flags before targets)
  lab test      Test the synthetic lab without opening a socket (--patched)
  lab serve     Serve a loopback-only synthetic lab
  serve         Read local reports at http://127.0.0.1:6969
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
| Open local reports | `./bin/anubis serve` |
| Check tool availability | `./bin/anubis doctor` |
| List lab cases | `./bin/anubis lab cases` |

For an authorized session, put headers in an untracked private file. Only
explicitly targeted URL origins receive those headers:

```sh
./bin/anubis scan --target https://app.example.com \
  --headers-file private/session.headers \
  --threads 1 --rate 1 --max-requests 50 --duration 2m
```

For a reviewed set of targets, use private include, exclusion, and candidate
files. `--require-all` fails the offline check if any candidate is denied:

```sh
./bin/anubis scope check \
  --targets-file private/in-scope.txt \
  --oos-file private/out-of-scope.txt \
  --check-file private/candidates.txt --require-all
```

The [scan recipes](docs/recipes.md) cover wildcard scope, target files, WPScan,
and local Docker labs. The [command reference](docs/reference.md) covers request
files, optional tools, TLS, and recovery.

## Read results and limitations

`verified` means a built-in check saw a signature, a different control, and a
repeated observation. `potential` is a lead; `observation` is informational.
`partial` records a coverage, access, budget, or tool gap. Zero findings never
proves a target safe. Reports and `result.json` live in
`<ANUBIS_HOME>/artifacts/<scan-id>/`; `anubis serve` opens a local read-only viewer.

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
