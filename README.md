# Anubis

Anubis is a local web vulnerability scanner for authorized assessments. It
combines scoped crawling, bounded verification, evidence capture, and optional
managed tools. Anubis itself needs no LLM or API token; an optional WPScan token
can enable advisory lookups.

**Status:** supervised beta for Linux/amd64. An operator must confirm scope,
watch the scan, and reproduce findings. Anubis is not an unattended production
scanner. Read the [readiness assessment](docs/readiness.md) before a real target.

## Start here

| I want to… | Read |
| --- | --- |
| Install Anubis and run a small first scan | [Quick start](docs/quickstart.md) |
| Set scope, sessions, budgets, TLS and review results | [Operator runbook](docs/operations.md) |
| Decide whether Anubis fits an engagement | [Readiness assessment](docs/readiness.md) |
| Find advanced options or development records | [Documentation index](docs/README.md) |

## Install a release

Download the Linux/amd64 archive and `SHA256SUMS` from the
[beta.4 release](https://github.com/4B3R4M4-607D/Anubis/releases/tag/v0.2.0-beta.4).
From the download directory:

```sh
sha256sum -c SHA256SUMS
mkdir -p "$HOME/opt/anubis"
tar -C "$HOME/opt/anubis" -xzf anubis_0.2.0-beta.4_linux_amd64.tar.gz
export PATH="$HOME/opt/anubis:$PATH"
anubis version
```

The archive includes the binary, README, license and version. It needs no sudo.
It is unsigned and built with CGO, so compatibility with older Linux systems
has not been established. To build from source, use Go 1.24+ and a C compiler:

```sh
make build
./bin/anubis version
```

## First bounded scan

Use an origin and exclusions from the target's current authorization. The scope
check is offline and sends no requests:

```sh
anubis scope check \
  --include 'https://app.example.com' \
  --exclude 'https://app.example.com/admin' \
  https://app.example.com https://app.example.com/admin
```

Then run a small, supervised GET scan. Replace the example origin and exclusion
with the authorized values:

```sh
anubis scan --target https://app.example.com \
  --exclude https://app.example.com/admin \
  --builtin-only --no-update \
  --threads 1 --rate 1 --max-pages 10 --depth 1 \
  --max-requests 50 --duration 2m
```

Anubis stores scans under `ANUBIS_HOME`, or the user-local data directory when
that variable is unset.
See [quick start](docs/quickstart.md) for setup, wildcard scope and files.

## Read the result

```sh
anubis scans list
anubis serve
```

The local reader opens at `http://127.0.0.1:6969`. Reports and `result.json` are
under the selected data home's `artifacts/<scan-id>/` directory.

- `verified` means a built-in check saw a signature, a different control and a
  repeated observation. Reproduce it before reporting impact.
- `potential` is a lead, not confirmed exploitation.
- `observation` is informational.
- `partial` means coverage, access, budget or tool limits prevented a complete
  assessment. Zero findings never proves a target is safe.

For exact verdict rules and gaps, read [operations](docs/operations.md) and
[readiness](docs/readiness.md).

## Development and license

Run `make verify` before publishing a build. It runs the race suite, a 69-case
labelled corpus, release checks, checkpoint recovery, and local DOM SAST/OAST
fixtures. These are local tests, not a measure of accuracy on real applications.

The [license](LICENSE) includes an additional authorized-use condition; it is
not the unmodified MIT license. The [documentation index](docs/README.md) lists
architecture, lab methods, advanced commands and historical development notes.
