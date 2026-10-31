#!/usr/bin/env bash
set -euo pipefail

# Run from the repository root. No down, prune, image removal or volume deletion.
bash lab/docker/preflight.sh
docker compose -f lab/docker/compose.yaml pull edge
docker compose -f lab/docker/compose.yaml up -d juice-shop dvwa dvwa-db webgoat edge
bash lab/docker/diagnose-core.sh
