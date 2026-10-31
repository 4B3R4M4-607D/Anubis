#!/usr/bin/env bash
set -euo pipefail

# Read-only Docker diagnostics; temporary binds verify that published ports are free.
docker version --format 'Docker server: {{.Server.Version}}'
docker compose version
config_path=$(mktemp /tmp/anubis-compose.XXXXXX.json)
docker compose -f lab/docker/compose.yaml --profile extended --profile legacy --profile source config --format json >"$config_path"
python3 lab/docker/validate-config.py "$config_path"
python3 - "$config_path" <<'PY'
import json, socket, sys
with open(sys.argv[1]) as handle:
    config = json.load(handle)
seen = set()
failures = []
for name, service in config['services'].items():
    for item in service.get('ports', []):
        host = item.get('host_ip', '')
        port = int(item['published'])
        if host != '127.0.0.1' or not 30000 <= port <= 65535:
            failures.append(f'{name}: expected loopback port >=30000, got {host}:{port}')
            continue
        if port in seen:
            failures.append(f'{name}: duplicate host port {port}')
            continue
        seen.add(port)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.bind((host, port))
        except OSError as error:
            failures.append(f'{name}: {host}:{port} unavailable: {error}')
        else:
            print(f'FREE {name}: {host}:{port}')
if failures:
    for error in failures:
        print(f'BLOCKED {error}', file=sys.stderr)
    sys.exit(1)
print('Port preflight passed. No existing service was stopped or changed.')
PY
echo "Resolved Compose retained at: $config_path"
