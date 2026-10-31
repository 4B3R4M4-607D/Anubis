#!/usr/bin/env bash
set -euo pipefail

results_dir="lab/docker/results/$(date -u +%Y%m%dT%H%M%S)-$$"
mkdir -p "$results_dir"
echo "Diagnostics: $results_dir"
capture_final_state() {
  docker compose -f lab/docker/compose.yaml logs --no-color --tail 100 edge juice-shop dvwa webgoat >"$results_dir/startup.log" 2>&1 || true
  container_id=$(docker compose -f lab/docker/compose.yaml ps -q webgoat 2>/dev/null) || true
  if [[ -n "$container_id" ]]; then
    docker inspect "$container_id" --format '{{json .State.Health}}' >"$results_dir/webgoat-health.json" 2>&1 || true
  fi
}
trap capture_final_state EXIT
docker compose -f lab/docker/compose.yaml ps -a | tee "$results_dir/containers.txt"
docker compose -f lab/docker/compose.yaml logs --no-color --tail 100 edge juice-shop dvwa webgoat >"$results_dir/startup.log" 2>&1
for service in edge webgoat; do
  container_id=$(docker compose -f lab/docker/compose.yaml ps -q "$service")
  if [[ -n "$container_id" ]]; then
    docker inspect "$container_id" --format '{{json .NetworkSettings.Ports}}' >"$results_dir/$service-ports.json"
    docker inspect "$container_id" --format '{{json .State.Health}}' >"$results_dir/$service-health.json"
  fi
done

# Read-only checks, bounded waits; no database setup/reset or authentication.
python3 - "$results_dir" "${JUICE_PORT:-38101}" "${DVWA_PORT:-38102}" "${WEBGOAT_PORT:-38104}" "${WEBWOLF_PORT:-38105}" <<'PY'
import json, pathlib, sys, time, urllib.error, urllib.request
output = pathlib.Path(sys.argv[1])
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
    type('NoRedirect', (urllib.request.HTTPRedirectHandler,),
         {'redirect_request': lambda *args: None})())
targets = [('juice-shop', sys.argv[2], '/'), ('dvwa', sys.argv[3], '/login.php'),
           ('webgoat', sys.argv[4], '/WebGoat/'), ('webwolf', sys.argv[5], '/WebWolf/')]
pending = {name: (port, path) for name, port, path in targets}
checks = {}
deadline = time.monotonic() + 180
while pending and time.monotonic() < deadline:
    for name, (port, path) in list(pending.items()):
        url = f'http://127.0.0.1:{port}{path}'
        try:
            try:
                response = opener.open(url, timeout=3)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                code = response.code
                gateway = response.headers.get('X-Anubis-Lab-Gateway')
                location = response.headers.get('Location')
            checks[name] = {'url': url, 'status': code, 'gateway': gateway,
                            'location': location, 'ready': 200 <= code < 400 and gateway == 'edge'}
            if checks[name]['ready']:
                del pending[name]
        except (OSError, urllib.error.URLError) as error:
            checks[name] = {'url': url, 'ready': False, 'error': str(error)}
    if pending:
        time.sleep(3)
(output / 'http-checks.json').write_text(json.dumps(checks, indent=2))
print(json.dumps(checks, indent=2))
if pending:
    print('Some services are not ready; inspect startup/health logs. No exploit test ran.', file=sys.stderr)
    sys.exit(1)
PY
echo "Diagnostics: $results_dir"
