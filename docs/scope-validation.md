# Scope validation gate before external assessment

Anubis is conditionally ready for supervised, authorized greybox testing. This
does not grant scope by itself. Do not start an external scan until the exact
program scope, exclusions, current rules, and allowed request rate are checked
against the live program or a current program export.

## InstaDeep snapshot status

The local private snapshot at `lab/Yeswehack/Instadeep/index.html` contains nine
rendered scope entries. A prior Hermes entry incorrectly said only 4/9 were
rendered; that count came from a separate saved inner-page file, which is not the
scope table in the main snapshot. This corrects the count only. The snapshot says
last updated 2025-10-01, so it does **not** verify current program scope or rules.
The scope values remain in the private lab directory and are deliberately not
copied into tracked documentation or a source-controlled target file.

The [YesWeHack API documentation](https://apps.yeswehack.com/doc) describes
program-scope retrieval as OAuth-authenticated. A public page/search result or this
old snapshot is not enough to attest the user's current private program scope. The
operator must verify the live program while logged into the account, or export the
current scope from the authorized program UI.

## Required operator review

Before a real-target scan, record privately:

- program name and date/time when the scope was checked;
- every exact in-scope hostname/URL and each wildcard as a separate entry;
- every out-of-scope asset, third-party provider, Auth0 tenant, and excluded path;
- current automation permission, request-rate limit, and prohibited actions;
- which authenticated account/session will be supplied, if any.

Do not expand wildcard scope to CNAME destinations, apex hosts, sibling services,
or third-party authentication tenants unless the live rules explicitly include
them. For the first pilot, prefer exact confirmed asset entries over broad wildcard
rules.

## Offline scope preflight

Prepare private files, one rule or URL per line:

- `private/instadeep-in-scope.txt`: exact confirmed in-scope URL/origin rules;
- `private/instadeep-out-of-scope.txt`: exclusions and third-party boundaries;
- `private/instadeep-candidates.txt`: exact first-pilot URLs chosen from confirmed
  assets.

Check the candidate batch without sending network requests:

```sh
./bin/anubis scope check \
  --targets-file private/instadeep-in-scope.txt \
  --oos-file private/instadeep-out-of-scope.txt \
  --check-file private/instadeep-candidates.txt --require-all
```

The command prints one JSON decision per candidate and exits non-zero if any URL
is outside scope or excluded. Review every line. Any denied candidate, wildcard
ambiguity, missing asset, or candidate outside a confirmed entry blocks the pilot.
The command is an offline policy check; it cannot verify program authorization or
whether the rules are current. Keep all three files out of Git and chat.

## First supervised pilot after the gate

Use one exact low-risk corporate web application, not a biomedical product or a
customer-data workflow. Start builtin-only and GET-oriented, at one request per
second, with a small page and request budget. Do not enable POST, wordlist fuzzing,
Nuclei, OAST, or credentials until the first result's scope, access, TLS, budget,
and route issues have been reviewed. Keep the operator at the terminal. Stop on
unexpected writes, sustained 5xx, sensitive data exposure, or repeated scope
denials.

Example shape (replace the seed only with a privately validated URL):

```sh
./bin/anubis --home "$ANUBIS_HOME" scan \
  --targets-file private/instadeep-in-scope.txt \
  --oos-file private/instadeep-out-of-scope.txt \
  --seed 'https://CONFIRMED-HOST/' \
  --builtin-only --no-update --threads 1 --rate 1 \
  --max-pages 10 --depth 1 --max-requests 45 --duration 10m \
  --fail-on none
```

This is an operating procedure, not authorization evidence. Until the live scope
review is recorded by the operator, external testing remains a no-go. See
[readiness](readiness.md) and the [operations runbook](operations.md).
