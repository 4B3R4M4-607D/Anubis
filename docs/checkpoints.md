# Development checkpoints

Checkpoints describe source state and reproducible verification. They are not
runtime scan-resume checkpoints. Local Git commits preserve source; ignored
evidence, private inputs, toolchains, containers and volumes need separate backup.

## CP-001 — Documentation and existing alpha baseline (2026-10-31)

Git history is being initialized for the existing workspace; no remote/push is
part of this step. The checkpoint commit subject is
`chore: checkpoint documented Anubis alpha baseline`.

The host has no Git author identity configured. Automated local checkpoints use
the explicit identity `Anubis Checkpoint Bot <anubis-checkpoint@localhost>` via
per-command Git settings, not an invented operator identity or global config.
Configure a real developer identity locally before creating human-authored commits.

Included: scoped Go engine, header-assisted sessions, tool adapters/lifecycle,
SQLite/MD/JSON output, 28-case corpus, six-app Docker topology, corrected Node
Dockerfile, README/ignore rules, architecture, progress and developer handoff.

Prior validation: build/unit/vet/race passed; labelled benchmark 28/28 passed.
Docker readiness artifact:
`lab/docker/results/20261031T143614-extended-ready/http-checks.json` (ignored).
DVWA authenticated built-in result:
`anubis-data/integration/dvwa-auth-final/artifacts/f4b8f81e665c8d94a5b7aaf4/`.
Previous managed DVWA result:
`anubis-data/managed-lab/artifacts/b477d841f52317f421413da5/` (cancelled at 90s,
Semgrep unavailable; do not treat as full adapter coverage).

Next: reproducible six-app assessment, access/error-page coverage controls,
regression cases for observed gaps. Current next steps live in `progress.md`.

## Creating the next checkpoint

```sh
make build
make test
make check
./bin/anubis --home ./anubis-data lab benchmark
git status --short
git diff --check
# Review changed source/docs and staged paths before committing.
git add README.md .gitignore Makefile go.mod go.sum cmd internal scripts docs lab/docker
git diff --cached --stat
git commit -m 'feat: describe the completed change'
git log -3 --oneline
```

Ignored files must not be force-added. `.gitignore` does not untrack files that
were committed previously and is not a secret scanner. Before any future push,
review `git ls-files` and the staged diff for credentials/private program data.
No Git remote is needed for local checkpoints. Append a checkpoint entry with
tests, expected/actual outcomes, gaps and local evidence paths. A commit cannot
contain its own SHA; find its SHA by subject and record it in the next checkpoint
or handoff update.
