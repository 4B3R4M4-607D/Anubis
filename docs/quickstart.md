# Anubis quick start

This guide gets you from a Linux/amd64 release to a small first scan. Anubis is
a supervised beta: confirm current authorization and rate limits, watch the run,
and reproduce findings before reporting them.

For more detail, use the [operator runbook](operations.md). For a feature or
engagement decision, read [readiness](readiness.md).

## Steps

1. [Install the release](#1-install-the-release).
2. [Check scope offline](#2-check-scope-offline).
3. [Run a bounded scan](#3-run-a-bounded-scan).
4. [Read the result](#4-read-the-result).

After the first scan, use [scan recipes](recipes.md) for wildcard scope, target
files and WPScan. Request-file examples are in the
[command reference](reference.md).

## 1. Install the release

Download the Linux/amd64 archive and `SHA256SUMS` from the
[beta.7 release](https://github.com/4B3R4M4-607D/Anubis/releases/tag/v0.2.0-beta.7).
Run these commands in the download directory:

```sh
sha256sum -c SHA256SUMS
mkdir -p "$HOME/opt/anubis"
tar -C "$HOME/opt/anubis" -xzf anubis_0.2.0-beta.7_linux_amd64.tar.gz
export PATH="$HOME/opt/anubis:$PATH"
export ANUBIS_HOME="$HOME/.local/share/anubis"

anubis version
anubis --home "$ANUBIS_HOME" init
```

Installation is user-local and needs no sudo. This first path uses built-in
checks, so it does not install external plugins, templates or wordlists.

Plugin binaries and dependencies are shared between data homes. The default shared
store is `$XDG_DATA_HOME/anubis/plugins` (`~/.local/share/anubis/plugins`); override
it with an absolute `ANUBIS_PLUGIN_HOME`. Existing `anubis/tools` stores are reused. Reports and databases remain
under the selected `ANUBIS_HOME`.

The `--home` value stores results for this example. Managed plugin installations,
when enabled later, use a separate shared user-local store. See
[operations](operations.md#2-private-data-home).

## 2. Check scope offline

Scope checks are offline and do not send requests. Add every program exclusion:

```sh
anubis scope check \
  --include 'https://app.example.com' \
  --exclude 'https://app.example.com/admin' \
  https://app.example.com https://app.example.com/admin
```

## 3. Run a bounded scan

```sh
anubis --home "$ANUBIS_HOME" scan \
  --target https://app.example.com \
  --exclude https://app.example.com/admin \
  --builtin-only --no-update \
  --threads 1 --rate 1 --max-pages 10 --depth 1 \
  --max-requests 50 --duration 2m
```

Replace the example origin and exclusion with the current authorized values.
The scan sends requests, including built-in verification GETs. `--max-requests`
caps all scan stages; `--max-pages`, `--depth` and `--duration` add separate
limits. Without these flags, those limits are unset.

## 4. Read the result

```sh
anubis --home "$ANUBIS_HOME" scans list
anubis --home "$ANUBIS_HOME" serve
```

The local report reader opens at `http://127.0.0.1:6969`. A `partial` result
means coverage was limited; zero findings does not establish a safe target.
Review the `issues` and request counts before deciding on a wider scan. See
[result interpretation](operations.md#7-reading-the-result).

## Next steps

- For wildcard scopes, target files, WPScan or Docker labs, use the
  [scan recipes](recipes.md).
- For sessions, TLS, budgets and report handling, use the
  [operator runbook](operations.md).
- For request files, optional checks and recovery, use the
  [command reference](reference.md).
