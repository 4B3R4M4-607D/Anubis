# Anubis quick start

Anubis is currently a supervised beta. Use it only on targets you are authorized
to assess, stay within program rate/request limits, and manually reproduce findings.
It does not cover all WSTG/OWASP Top 10 cases and is not an unattended scanner.

## Fresh install and preparation

Download the release archive and its `SHA256SUMS` file from the same release page.
Verify the checksum before extracting:

```sh
sha256sum -c SHA256SUMS
mkdir -p "$HOME/opt/anubis"
tar -C "$HOME/opt/anubis" -xzf anubis_<version>_linux_amd64.tar.gz
export PATH="$HOME/opt/anubis:$PATH"
export ANUBIS_HOME="$HOME/.local/share/anubis"

anubis version
anubis --home "$ANUBIS_HOME" init
anubis --home "$ANUBIS_HOME" tools install all
anubis --home "$ANUBIS_HOME" templates update
anubis --home "$ANUBIS_HOME" wordlists install web-content-common
anubis --home "$ANUBIS_HOME" doctor
```

Installation is user-local and does not use sudo. `tools install all` needs
network access and host prerequisites. WPScan needs Ruby 3.3+ and RubyGems; it is
optional during scans. You can omit `tools install all` and allow enabled tools to
be managed during a normal scan instead. Install `web-content-common` only if you
plan to use `--content-discovery`.

Tool binaries and dependencies are shared between data homes. The default shared
store is `$XDG_DATA_HOME/anubis/tools` (`~/.local/share/anubis/tools`); override
it with an absolute `ANUBIS_TOOL_HOME`. Reports and databases remain under the
selected `ANUBIS_HOME`.

Request count is unlimited by default. `--max-requests N` is the only request
count cap; when supplied, it applies across crawling, tools, retries and built-in
verification. Duration, crawler page count and link depth are also unlimited by
default; `--duration`, `--max-pages` and `--depth` add those limits only when set.
`--max-pages` applies to Anubis's built-in crawler. `--depth` controls followed
link hops in both the built-in and Katana crawlers, not directory fuzzing depth.
Scope and the configured rate still apply.

## Check scope first

Scope checks are offline and do not send requests. Add every program exclusion:

```sh
anubis scope check \
  --include 'https://app.example.com' \
  --exclude 'https://app.example.com/admin' \
  https://app.example.com https://app.example.com/admin
```

## Scan one domain

```sh
anubis --home "$ANUBIS_HOME" scan \
  --target https://app.example.com \
  --exclude https://app.example.com/admin \
  --content-discovery \
  --threads 2 --rate 2 --max-pages 50 --depth 2 \
  --max-requests 250 --duration 20m
```

Content discovery is opt-in. It tries a bounded set of hidden paths from the
pinned SecLists list. Ordinary scans still crawl linked pages without this flag.

## Scan wildcard scope

Quote wildcard targets so the shell does not expand them. Confirm that the program
allows the root and every discovered subdomain before running this command:

```sh
anubis scope check \
  --include '*.example.com' \
  --exclude 'admin.example.com' \
  https://example.com https://shop.example.com https://admin.example.com

anubis --home "$ANUBIS_HOME" scan \
  --target '*.example.com' \
  --exclude 'admin.example.com' \
  --threads 2 --rate 2 --max-pages 100 --depth 2 \
  --max-requests 400 --duration 30m
```

Wildcard scope invokes subdomain discovery. Wildcard-only targets are skipped by
the hidden-path wordlist stage. To test hidden paths on the root, add the root as
an explicit target too, if it is authorized, for example:
`--target 'https://example.com' --target '*.example.com'`.

## Load wildcard and single targets from files

`--targets-file` reads one include rule per line. Put wildcard rules and exact
single-host rules together in the same file; blank lines and full-line comments
starting with `#` are ignored. For example, create `private/targets.txt`:

```text
# Authorized wildcard and its subdomains
*.example.com

# Explicit single-host target
https://portal.other-example.net
```

Put exclusions in a separate file, for example `private/excluded.txt`:

```text
admin.example.com
https://portal.other-example.net/internal
```

Review candidate URLs against those rules without making network requests, then
start one scan using both files:

```sh
anubis --home "$ANUBIS_HOME" scope check \
  --targets-file private/targets.txt \
  --oos-file private/excluded.txt \
  --check-file private/candidates.txt --require-all

anubis --home "$ANUBIS_HOME" scan \
  --targets-file private/targets.txt \
  --oos-file private/excluded.txt \
  --threads 2 --rate 2 --max-pages 100 --depth 2 \
  --max-requests 400 --duration 30m
```

For wildcard rules Anubis runs subdomain discovery. A normal single-host rule is
scanned directly. Keep the target and exclusion files private and include only
assets currently authorized by the program.

## Optional WordPress scan

WPScan is opt-in and uses Anubis's bounded `vp,dbe,u,vt` profile. An API token is
optional; if supplied, it enables WPScan vulnerability lookups and sends detected
component/version information to WPScan's API.

```sh
export WPSCAN_API_TOKEN='your-token'
anubis --home "$ANUBIS_HOME" scan \
  --target https://wordpress.example.com --wpscan \
  --threads 2 --rate 2 --max-requests 250
```

For a different WPScan enumeration or custom flags, run WPScan manually.

## Stop the local Docker training labs

From the Anubis repository root, stop all core and profiled lab containers while
keeping their containers, images, and volumes for later use:

```sh
docker compose -f lab/docker/compose.yaml \
  --profile extended --profile legacy --profile source stop
```

Start them again with:

```sh
docker compose -f lab/docker/compose.yaml \
  --profile extended --profile legacy --profile source up -d
```

To remove the lab containers and networks while preserving downloaded images and
named volumes (including the DVWA database), use `down` instead of `stop`:

```sh
docker compose -f lab/docker/compose.yaml \
  --profile extended --profile legacy --profile source down
```

Do not add `-v` if you want to preserve database volumes.
