#!/bin/sh
# Anubis operational readiness verification.
#
# Runs the deterministic gates that must stay green before handing a scanner
# build to an operator: build, vet + race suite, labelled corpus benchmark,
# toolchain inventory, checkpointed resume, and the two managed-tool fixture
# pairs (DOM SAST classic-script fallback, OAST collection/correlation).
#
# It never contacts an external target or a public OAST provider. Every scan it
# starts is limited to loopback fixtures or the local Docker lab.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

DATA_HOME=${ANUBIS_DATA_HOME:-./anubis-data}
LAB_HOME=${ANUBIS_LAB_HOME:-./anubis-data/managed-lab}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/anubis-verify.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM

log() { printf '\n== %s ==\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

log "build"
make build >/dev/null || fail "make build"
./bin/anubis version | grep -q '^anubis ' || fail "binary does not report a version"

log "vet + race suite"
make check >"$WORK/check.log" 2>&1 || { tail -30 "$WORK/check.log" >&2; fail "make check"; }

log "labelled corpus benchmark"
./bin/anubis --home "$DATA_HOME" lab benchmark >"$WORK/bench.log" 2>&1 || { tail -20 "$WORK/bench.log" >&2; fail "lab benchmark"; }
grep -q '0 failed' "$WORK/bench.log" || { tail -5 "$WORK/bench.log" >&2; fail "benchmark reported failures"; }
grep 'Cases:' "$WORK/bench.log"

log "distribution gate regression tests"
python3 scripts/test_distribution_benchmark.py >"$WORK/distribution-tests.log" 2>&1 || { cat "$WORK/distribution-tests.log" >&2; fail "distribution gate regression tests"; }
tail -2 "$WORK/distribution-tests.log"
python3 scripts/test_expanded_benchmark.py >"$WORK/expanded-tests.log" 2>&1 || { cat "$WORK/expanded-tests.log" >&2; fail "expanded benchmark regression tests"; }
tail -2 "$WORK/expanded-tests.log"

log "toolchain inventory ($LAB_HOME)"
./bin/anubis --home "$LAB_HOME" doctor >"$WORK/doctor.log" 2>&1 || { tail -20 "$WORK/doctor.log" >&2; fail "doctor"; }
grep -q 'semgrep *detected' "$WORK/doctor.log" || fail "semgrep is not detected in $LAB_HOME"
grep -q 'dom-sast *detected' "$WORK/doctor.log" || fail "dom-sast is not detected in $LAB_HOME"

log "distribution artifact"
make release >"$WORK/release.log" 2>&1 || { tail -20 "$WORK/release.log" >&2; fail "make release"; }
version=$(cat VERSION)
tarball="dist/anubis_${version}_linux_amd64.tar.gz"
[ -f "$tarball" ] || fail "current release tarball missing: $tarball"
[ -f dist/SHA256SUMS ] || fail "release checksum file missing"
( grep -F "  $(basename "$tarball")" dist/SHA256SUMS | grep -q . ) || fail "checksum does not name current release"
( cd dist && sha256sum -c SHA256SUMS ) >"$WORK/sums.log" 2>&1 || { cat "$WORK/sums.log" >&2; fail "release checksum"; }
install -d "$WORK/unpacked"
tar -C "$WORK/unpacked" -xzf "$tarball" || fail "release tarball unreadable"
[ -x "$WORK/unpacked/anubis" ] || fail "release tarball has no executable"
"$WORK/unpacked/anubis" version | grep -q "commit=" || fail "released binary lost version provenance"
"$WORK/unpacked/anubis" version --json >"$WORK/version.json" || fail "released binary cannot print JSON provenance"
grep -q '"commit"' "$WORK/version.json" || fail "released binary has no JSON provenance"
python3 - "$WORK/version.json" "$version" <<'PY'
import json, sys
actual = json.load(open(sys.argv[1], encoding="utf-8"))
assert actual["version"] == sys.argv[2], actual
assert actual["commit"] not in ("", "unknown"), actual
PY
printf 'release: %s\n' "$(basename "$tarball")"

log "checkpoint/resume isolation"
python3 scripts/test-checkpoint-resume.py >"$WORK/resume.log" 2>&1 || { tail -20 "$WORK/resume.log" >&2; fail "checkpoint resume"; }
tail -1 "$WORK/resume.log"

log "DOM SAST classic-script fixture (real ESLint)"
ANUBIS_TRAIN_HOME="$LAB_HOME" python3 scripts/train-dom-sast.py >"$WORK/dom.log" 2>&1 || { tail -20 "$WORK/dom.log" >&2; fail "DOM SAST fixture"; }
python3 - "$WORK/dom.log" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
data = json.loads(raw[raw.index('{'):])
assert data["dom_sast_stage"]["status"] == "completed", data["dom_sast_stage"]
assert data["legacy_script_potential_count"] == 1, data
assert data["legacy_script_safe_finding_count"] == 0, data
assert data["patched_finding_count"] == 0, data
print("dom-sast: completed inputs=%d legacy_potential=%d legacy_safe=%d" % (
    data["dom_sast_stage"]["input_count"], data["legacy_script_potential_count"], data["legacy_script_safe_finding_count"]))
PY

log "OAST collection + correlation fixture"
ANUBIS_TRAIN_HOME="$LAB_HOME" python3 scripts/train-oast-ssrf.py >"$WORK/oast.log" 2>&1 || { tail -30 "$WORK/oast.log" >&2; fail "OAST fixture"; }
python3 - "$WORK/oast.log" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
data = json.loads(raw[raw.index('{'):])
assert data["positive_oast"]["matched_tokens"] == 1, data["positive_oast"]
assert data["control_oast"]["matched_tokens"] == 0, data["control_oast"]
assert data["positive_findings"] == 1 and data["control_findings"] == 0, data
assert data["registry_mode"] == "0o600", data
print("oast: matched=%d control_matched=%d registry=%s" % (
    data["positive_oast"]["matched_tokens"], data["control_oast"]["matched_tokens"], data["registry_mode"]))
PY

log "result"
printf 'all readiness gates passed\n'
printf 'note: lab scans stay partial by design; this proves the gates, not target security\n'
