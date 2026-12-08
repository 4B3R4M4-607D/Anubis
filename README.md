# Anubis

Anubis is a local web vulnerability scanner for authorized assessments. It
combines scoped crawling, built-in verification, optional managed tools, and
redacted evidence. It runs without an LLM service.

**Status:** supervised beta for Linux/amd64. Confirm scope and request limits
before scanning, watch the run, and reproduce every finding before reporting it.

## Homelab benchmark

**15/15 verified-positive fixtures detected (100%)** in Anubis's labelled local
corpus. The full suite passed **69/69 cases** on 2026-12-08 with Anubis
`0.2.0-beta.4`. The score describes this corpus, not a general vulnerability
solve rate.

| Measured outcome | Result | What it counts |
| --- | ---: | --- |
| Verified-positive detection | **15/15 (100%)** | Intentionally vulnerable fixtures requiring a `verified` finding |
| Verified-negative controls | **38/38 (100%)** | Cases that correctly produced no `verified` finding |
| Reflection leads | 5/5 | Expected `potential` signals; browser XSS is not proven |
| JSON echo observations | 1/1 | Expected `observation`; not a vulnerability claim |
| Coverage and access gaps | 2/2 | Expected `partial` signals; not vulnerabilities |
| All labelled expectations | **69/69 passed** | Positive and negative checks across the whole suite |

The 69 fixtures use deterministic in-memory HTTP, with no external target or
managed tool. A separate [seven-app Docker replay](scripts/train-seven.py) on
2026-12-07 reached 7/7 application entrypoints, but every scan remained
`partial`; this is reachability, not a vulnerability-solve score. Do not compare
the 15/15 figure with black-box pentest benchmarks or use it to claim a real
application is secure. See the [case list and methodology](docs/labs.md),
[fixture definitions](internal/lab/corpus.go), and
[readiness limits](docs/readiness.md).

Reproduce the numbers from the repository root:

```sh
make build
./bin/anubis --home ./anubis-data lab benchmark
```

The command prints TP/FP/FN/TN for each signal class and writes a JSON result
under the ignored `anubis-data/artifacts/` directory.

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
