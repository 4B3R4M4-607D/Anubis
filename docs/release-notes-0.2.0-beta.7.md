# Anubis 0.2.0-beta.7

Static Linux/amd64 release. No Go compiler or sudo is required to run the extracted binary.

- `anubis serve --listen 0.0.0.0:6969 --self-signed --tls-host PUBLIC_IP_OR_DNS` creates and reuses a user-local TLS certificate. Remote UI access still requires credentials set with `anubis auth set --user NAME --password-stdin`. A publicly known default password is not enabled.
- The public CLI uses `plugins`; the old `tools` command alias is removed. New installations use a `plugins` data directory, while existing `tools` stores are reused. `ANUBIS_PLUGIN_HOME` is the preferred override.
- Offline `scope check` accepts bare host candidates as HTTPS origins and applies all include and exclude rules before reporting a decision.
- The process defaults to half of the available Go CPU workers at startup. `ANUBIS_CPU_WORKERS` or explicit `GOMAXPROCS` overrides this; request concurrency and rate limits remain separate.

Wildcard rules do not trigger automatic asset enumeration or scanning. External scanner implementations have not been copied into Anubis. The nine-instance README benchmark remains the measured beta.5 result and is not a beta.7 live-lab claim.
