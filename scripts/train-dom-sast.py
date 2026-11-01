#!/usr/bin/env python3
"""Train Anubis's parser-based DOM sink lead stage on a local vulnerable/patched pair."""

import json
import os
import pathlib
import re
import subprocess
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading


ROOT = pathlib.Path(__file__).resolve().parents[1]
HOME = pathlib.Path(os.environ.get("ANUBIS_TRAIN_HOME", ROOT / "anubis-data" / "managed-lab"))
TRAIN_DIR = pathlib.Path(os.environ.get("ANUBIS_TRAIN_DIR", ROOT / "anubis-data" / "training"))
RUN = TRAIN_DIR / time.strftime("%Y%m%dT%H%M%S-dom-sast")
RUN.mkdir(parents=True, mode=0o700)

SOURCES = {
    "positive.js": "const localProbe = location.hash.slice(1); document.body.innerHTML = localProbe;",
    "patched.js": "const localProbe = location.hash.slice(1); document.body.textContent = localProbe;",
    # Classic script (sloppy mode) that the module parse rejects with the 'with'
    # diagnostic: the non-strict fallback must still produce the sink warning.
    "legacy-sink.js": (
        "function render(form) {\n"
        "  with (form) {\n"
        "    document.body.innerHTML = '<b>' + value + '</b>';\n"
        "  }\n"
        "}\n"
    ),
    "legacy-safe.js": (
        "function render(form) {\n"
        "  with (form) {\n"
        "    document.body.textContent = value;\n"
        "  }\n"
        "}\n"
    ),
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?", 1)[0].lstrip("/")
        if path in SOURCES:
            body = SOURCES[path].encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path in ("", "index.html"):
            body = (
                b"<script src='/positive.js'></script><script src='/patched.js'></script>"
                b"<script src='/legacy-sink.js'></script><script src='/legacy-safe.js'></script>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"not found")

    def log_message(self, *_args):
        pass


server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
server.daemon_threads = True
base = f"http://127.0.0.1:{server.server_port}"
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
try:
    command = [
        str(ROOT / "bin" / "anubis"), "--home", str(HOME), "scan",
        "--target", base + "/", "--allow-private", "--no-update",
        "--skip-katana", "--skip-nuclei", "--skip-dalfox",
        "--max-pages", "5", "--depth", "1", "--threads", "1", "--rate", "2",
        "--max-requests", "40", "--duration", "2m",
    ]
    run = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, timeout=180)
finally:
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)

if run.returncode != 0:
    raise SystemExit(run.stderr or run.stdout or f"Anubis exited {run.returncode}")
scan_match = re.search(r"\bScan ([0-9a-f]{24}) \[", run.stdout)
if not scan_match:
    raise SystemExit("scan id missing from CLI output: " + run.stdout[-1000:])
artifact = HOME / "artifacts" / scan_match.group(1)
result = json.loads((artifact / "result.json").read_text())
stage = next((item for item in result.get("tool_stages", []) if item.get("name") == "dom-sast"), {})
findings = [item for item in result.get("findings", []) if str(item.get("tool", "")).startswith("eslint-no-unsanitized/")]
positive = [item for item in findings if item.get("url", "").endswith("/positive.js")]
patched = [item for item in findings if item.get("url", "").endswith("/patched.js")]
legacy_positive = [item for item in findings if item.get("url", "").endswith("/legacy-sink.js")]
legacy_safe = [item for item in findings if item.get("url", "").endswith("/legacy-safe.js")]
if stage.get("status") != "completed" or stage.get("input_count") != 4:
    raise SystemExit(f"DOM SAST did not analyze all four fixture inputs: {stage}")
if len(positive) != 1 or positive[0].get("status") != "potential":
    raise SystemExit(f"expected one potential on unsafe innerHTML control: {positive}")
if patched:
    raise SystemExit(f"textContent control produced a DOM SAST finding: {patched}")
if len(legacy_positive) != 1 or legacy_positive[0].get("status") != "potential":
    raise SystemExit(f"classic-script 'with' fallback did not keep the sink rule: {legacy_positive}")
if legacy_safe:
    raise SystemExit(f"classic-script textContent control produced a finding: {legacy_safe}")
for finding in findings:
    if finding.get("status") != "potential":
        raise SystemExit("DOM sink warnings must remain potential findings")

source_markers = [value.encode() for value in SOURCES.values()]
for path in artifact.rglob("*"):
    if path.is_file():
        data = path.read_bytes()
        if any(marker in data for marker in source_markers):
            raise SystemExit(f"fixture source persisted in artifact: {path.name}")

summary = {
    "scan_id": result["id"],
    "scan_status": result["status"],
    "requests": result.get("requests"),
    "dom_sast_stage": stage,
    "positive_potential_count": len(positive),
    "patched_finding_count": len(patched),
    "legacy_script_potential_count": len(legacy_positive),
    "legacy_script_safe_finding_count": len(legacy_safe),
    "all_dom_findings_are_potential": all(item.get("status") == "potential" for item in findings),
    "source_artifact_check": "passed",
    "scope": "ephemeral 127.0.0.1 vulnerable/patched fixture",
}
summary_path = RUN / "summary.json"
summary_path.write_text(json.dumps(summary, indent=2) + "\n")
summary_path.chmod(0o600)
print(json.dumps(summary, indent=2))
