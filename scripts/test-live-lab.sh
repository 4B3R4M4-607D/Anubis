#!/usr/bin/env bash
set -euo pipefail

# Run from the repository root on a host with loopback socket access.
# The temporary data is retained so failed tests remain debuggable.
make build
lab_data=$(mktemp -d /tmp/anubis-live-lab.XXXXXX)
lab_pid=''
cleanup() {
  if [[ -n "$lab_pid" ]]; then
    kill "$lab_pid" 2>/dev/null || true
    wait "$lab_pid" 2>/dev/null || true
  fi
  echo "Lab data retained at: $lab_data"
}
trap cleanup EXIT

./bin/anubis --home "$lab_data" lab serve >"$lab_data/server.log" 2>&1 &
lab_pid=$!
ready=0
for attempt in {1..20}; do
  if ! kill -0 "$lab_pid" 2>/dev/null; then
    echo 'Lab failed to start; see server.log' >&2
    exit 1
  fi
  if curl --noproxy '*' --max-time 1 --fail --silent -D "$lab_data/headers.txt" http://127.0.0.1:38108/ >"$lab_data/root.html" && rg -qi '^X-Anubis-Lab: synthetic' "$lab_data/headers.txt"; then
    ready=1
    break
  fi
  sleep 0.1
done
if [[ "$ready" != 1 ]]; then
  echo 'Lab did not become ready' >&2
  exit 1
fi
./bin/anubis --home "$lab_data" scan --builtin-only --no-update \
  --allow-private --threads 2 --rate 100 --max-pages 20 --max-requests 100 \
  --duration 2m --exclude http://127.0.0.1:38108/excluded http://127.0.0.1:38108

python3 - "$lab_data/anubis.db" <<'PY'
import json, sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    row = db.execute('SELECT result_json FROM scan_results').fetchone()
    assert row is not None, 'scan result not persisted'
    result = json.loads(row[0])
verified = [f for f in result['findings'] if f['status'] == 'verified']
potential = [f for f in result['findings'] if f['status'] == 'potential']
assert len(verified) == 2, verified
assert len(potential) == 1, potential
assert not any('/excluded' in e['url'] for e in result['endpoints'])
print('Loopback smoke test passed: two verified, one potential, no OOS fetch.')
PY
