#!/usr/bin/env python3
"""Run a bounded local positive/patched source-map-to-Semgrep control."""

import json
import pathlib
import re
import subprocess
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


ROOT = pathlib.Path(__file__).resolve().parents[1]
RUN = ROOT / "anubis-data" / "training" / time.strftime("%Y%m%dT%H%M%S-sourcemap-semgrep")
RUN.mkdir(parents=True, mode=0o700)

SOURCES = {
    "vuln.js": 'function render(){const value=window.location.hash;document.getElementById("app").innerHTML=value;} render();',
    "safe.js": 'function render(){const value=DOMPurify.sanitize(window.location.hash);document.getElementById("app").innerHTML=value;} render();',
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.lstrip("/")
        if path in SOURCES and not path.endswith(".map"):
            self.send_bytes(200, "application/javascript", b'console.log("bundle");')
            return
        if path.endswith(".map") and path[:-4] in SOURCES:
            source_name = path[:-4]
            body = json.dumps({
                "version": 3,
                "file": source_name,
                "sources": [f"webpack://private/src/{source_name}"],
                "sourcesContent": [SOURCES[source_name]],
                "names": [],
                "mappings": "AAAA",
            }).encode()
            self.send_bytes(200, "application/json", body)
            return
        self.send_bytes(404, "text/plain", b"not found")

    def send_bytes(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
server.daemon_threads = True
base = f"http://127.0.0.1:{server.server_port}"

import threading

thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
try:
    command = [
        str(ROOT / "bin" / "anubis"), "--home", str(ROOT / "anubis-data"), "scan",
        "--target", base + "/", "--seed", base + "/vuln.js", "--seed", base + "/safe.js",
        "--allow-private", "--no-update", "--skip-katana", "--skip-nuclei", "--skip-dalfox",
        "--max-pages", "3", "--depth", "1", "--threads", "1", "--rate", "1",
        "--max-requests", "30", "--duration", "2m",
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
artifact = ROOT / "anubis-data" / "artifacts" / scan_match.group(1)
result = json.loads((artifact / "result.json").read_text())
semgrep_findings = [
    finding for finding in result.get("findings", [])
    if str(finding.get("tool", "")).startswith("semgrep/")
]
stage = next((item for item in result.get("tool_stages", []) if item.get("name") == "semgrep"), {})
if stage.get("status") != "completed" or stage.get("input_count") != 4:
    raise SystemExit(f"Semgrep did not complete both bundles and embedded sources: {stage}")
if len(semgrep_findings) != 1 or "vuln.js.map#anubis-source-" not in semgrep_findings[0].get("url", ""):
    raise SystemExit(f"expected one source-map finding for the vulnerable control: {semgrep_findings}")
if "safe.js.map" in " ".join(item.get("url", "") for item in semgrep_findings):
    raise SystemExit("patched DOMPurify source produced a finding")

source_marker = 'function render(){const value=window.location.hash;document.getElementById'.encode()
for file_path in artifact.rglob("*"):
    if file_path.is_file() and source_marker in file_path.read_bytes():
        raise SystemExit(f"source code was persisted in artifact: {file_path.name}")

summary = {
    "scan_id": result["id"],
    "scan_status": result["status"],
    "requests": result.get("requests"),
    "semgrep_stage": stage,
    "semgrep_findings": semgrep_findings,
    "patched_control_findings": 0,
    "source_code_artifact_check": "passed",
    "scope": "ephemeral 127.0.0.1 fixture",
}
summary_path = RUN / "summary.json"
summary_path.write_text(json.dumps(summary, indent=2) + "\n")
summary_path.chmod(0o600)
print(json.dumps(summary, indent=2))
