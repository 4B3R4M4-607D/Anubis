# Scan recipes

These examples follow the [quick start](quickstart.md). Confirm every target and
rate against the current authorization before sending requests. Commands assume
`ANUBIS_HOME` and `PATH` are set as shown in the quick start.

## Contents

- [Enable managed checks](#optional-enable-managed-checks)
- [Scan wildcard scope](#optional-scan-wildcard-scope)
- [Load targets from files](#optional-load-wildcard-and-single-targets-from-files)
- [Run WPScan](#optional-wordpress-scan)
- [Compare API login and object access](#optional-compare-api-login-and-object-access)
- [Stop local Docker labs](#stop-the-local-docker-training-labs)

## Optional: enable managed checks

```sh
anubis --home "$ANUBIS_HOME" plugins install all
anubis --home "$ANUBIS_HOME" templates update
anubis --home "$ANUBIS_HOME" doctor
```

These installations need network access and host prerequisites. WPScan needs
Ruby 3.3+ and RubyGems. Install `web-content-common` only if you plan to use
`--content-discovery`; it is not part of an ordinary crawl.

## Optional: scan wildcard scope

Quote wildcard targets so the shell does not expand them. Use the built-in
inventory to review candidate hosts from public certificate records.

```sh
anubis inventory subdomains --exclude admin.example.com example.com
```

Confirm the authorized scope before selecting exact hosts for assessment.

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

The wildcard seeds the root and allows matching hosts inside the scan scope.
Supply reviewed subdomains as exact targets to include them from the start.
Wildcard-only targets are skipped by the hidden-path wordlist stage. To test
hidden paths on an authorized root, add the root as an explicit target, such as
`--target 'https://example.com' --target '*.example.com'`.

## Optional: load wildcard and single targets from files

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

Wildcard rules seed the root. Single-host rules seed the specified host. Keep
the target and exclusion files private and include only assets currently
authorized by the program.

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

## Optional: compare API login and object access

Use a private `request-file` only when the engagement permits login attempts
and both test accounts belong to you. The login probe keeps the invalid
password constant, changes only the identity, and repeats both failed
responses. The object probe requires two different bearer sessions, a scoped
`/me` endpoint that confirms their identities, and a unique private marker in
an object owned by the first account. For example:

```json
[
  {
    "url": "https://api.example.com/users/login",
    "method": "POST",
    "headers": {"Content-Type": ["application/json"]},
    "body": "{\"username\":\"known-test-user\",\"password\":\"invalid-test-password\"}",
    "enumeration_probe": {
      "identity_field": "/username",
      "absent_value": "absent-test-user-1234",
      "failure_key": "status",
      "failure_value": "fail",
      "message_key": "message"
    }
  },
  {
    "url": "https://api.example.com/books/owned-test-object",
    "method": "GET",
    "headers": {"Authorization": ["Bearer OWNER_TEST_TOKEN"]},
    "object_access_probe": {
      "alternate_headers": {"Authorization": ["Bearer OTHER_TEST_TOKEN"]},
      "marker": "unique-private-test-marker",
      "session_check_url": "https://api.example.com/me",
      "identity_path": "data.username",
      "owner_identity": "known-test-user",
      "other_identity": "other-test-user"
    }
  }
]
```

Store this JSON with mode `0600`, then scan the exact authorized origin with
`--request-file private/api-probes.json --builtin-only --max-requests 100`.
These checks report `potential` leads. Anubis does not persist the bearer
tokens, private marker, or response messages in its evidence.

## Stop the local Docker training labs

From the Anubis repository root, stop all core and profiled lab containers while
keeping their containers, images, and volumes for later use:

```sh
docker compose -f lab/docker/compose.yaml \
  --profile extended --profile legacy --profile source --profile api stop
```

Start them again with:

```sh
docker compose -f lab/docker/compose.yaml \
  --profile extended --profile legacy --profile source --profile api up -d
```

To remove the lab containers and networks while preserving downloaded images and
named volumes (including the DVWA database), use `down` instead of `stop`:

```sh
docker compose -f lab/docker/compose.yaml \
  --profile extended --profile legacy --profile source --profile api down
```

Do not add `-v` if you want to preserve database volumes.
