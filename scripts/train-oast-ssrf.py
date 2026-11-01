#!/usr/bin/env python3
"""Train Anubis OAST injection, collection and correlation on a loopback pair.

The target fixture behaves like a server-side URL fetcher: one endpoint performs a
GET on the supplied URL, the control endpoint ignores it. Anubis injects a unique
callback token, the bundled collector records the hit, and the correlation stage
turns the match into a potential lead. No external provider is contacted.
"""

import json
import os
import pathlib
import re
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
HOME = pathlib.Path(os.environ.get("ANUBIS_TRAIN_HOME", ROOT / "anubis-data" / "managed-lab"))
TRAIN_DIR = pathlib.Path(os.environ.get("ANUBIS_TRAIN_DIR", ROOT / "anubis-data" / "training"))
RUN = TRAIN_DIR / time.strftime("%Y%m%dT%H%M%S-oast-ssrf")
RUN.mkdir(parents=True, mode=0o700)


class Target(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        params = urllib.parse.parse_qs(parsed.query)
        if parsed.path == "/fetch" and params.get("url"):
            value = params["url"][0]
            try:
                request = urllib.request.Request(value, headers={"User-Agent": "LabSSRF/1.0"})
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open(request, timeout=5) as response:
                    response.read(1024)
                body = b"<html><body>fetched</body></html>"
            except Exception:
                body = b"<html><body>fetch failed</body></html>"
            self.respond(body)
            return
        if parsed.path == "/no-fetch":
            self.respond(b"<html><body>ignored</body></html>")
            return
        self.respond(b"<html><body>target</body></html>")

    def respond(self, body):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


server = ThreadingHTTPServer(("127.0.0.1", 0), Target)
server.daemon_threads = True
base = f"http://127.0.0.1:{server.server_port}"
threading.Thread(target=server.serve_forever, daemon=True).start()

hits_path = RUN / "hits.json"


def start_collector():
    process = subprocess.Popen(
        [str(ROOT / "bin" / "anubis"), "--home", str(HOME), "oast", "serve",
         "--listen", "127.0.0.1:0", "--duration", "90s", "--out", str(hits_path)],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    line = process.stdout.readline()
    match = re.search(r"OAST collector: (http://127\.0\.0\.1:\d+)", line)
    if not match:
        process.kill()
        raise SystemExit(f"collector did not announce a callback base: {line!r}")
    return process, match.group(1)


def run_scan(callback, endpoint, request_file):
    request_file.write_text(json.dumps([
        {"url": endpoint, "method": "GET", "oast_probe": {"parameter": "url", "ttl_seconds": 120}}
    ]))
    request_file.chmod(0o600)
    command = [
        str(ROOT / "bin" / "anubis"), "--home", str(HOME), "scan", "--no-update",
        "--builtin-only", "--skip-katana", "--skip-nuclei", "--skip-dalfox",
        "--allow-private", "--target", base, "--request-file", str(request_file),
        "--oast-callback", callback, "--oast-hits", str(hits_path), "--oast-wait", "5s",
        "--threads", "1", "--rate", "5", "--max-pages", "1", "--depth", "0",
        "--max-requests", "40", "--duration", "60s",
    ]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        raise SystemExit(result.stderr or result.stdout or f"Anubis exited {result.returncode}")
    scan_id = re.search(r"\bScan ([0-9a-f]{24}) \[", result.stdout).group(1)
    artifact = HOME / "artifacts" / scan_id
    return scan_id, result.stdout + result.stderr, json.loads((artifact / "result.json").read_text()), artifact


collector, callback = start_collector()
try:
    positive_id, positive_output, positive, positive_dir = run_scan(
        callback, base + "/fetch?url=placeholder", RUN / "positive.json")
    control_id, control_output, control, control_dir = run_scan(
        callback, base + "/no-fetch?url=placeholder", RUN / "control.json")
finally:
    collector.terminate()
    try:
        collector.wait(timeout=10)
    except subprocess.TimeoutExpired:
        collector.kill()
    server.shutdown()
    server.server_close()

positive_oast = positive.get("oast") or {}
control_oast = control.get("oast") or {}
positive_findings = [f for f in positive.get("findings", []) if "OAST" in f.get("title", "")]
control_findings = [f for f in control.get("findings", []) if "OAST" in f.get("title", "")]
if positive_oast.get("matched_tokens") != 1 or len(positive_findings) != 1:
    raise SystemExit(f"positive scan did not correlate one callback: {positive_oast} {positive_findings}")
if positive_findings[0].get("status") != "potential" or positive_findings[0].get("severity") != "medium":
    raise SystemExit(f"OAST finding promoted beyond a lead: {positive_findings[0]}")
if positive_findings[0].get("parameter") != "url":
    raise SystemExit(f"OAST finding lost its parameter binding: {positive_findings[0]}")
if control_findings:
    raise SystemExit(f"non-fetching control produced an OAST finding: {control_findings}")
if control_oast.get("matched_tokens") not in (0, None):
    raise SystemExit(f"control matched a callback: {control_oast}")

registry = positive_dir / "oast-registry.json"
if not registry.is_file():
    raise SystemExit("scan did not persist its private OAST registry")
if registry.stat().st_mode & 0o777 != 0o600:
    raise SystemExit(f"registry permissions are not 0600: {oct(registry.stat().st_mode)}")
registry_data = json.loads(registry.read_text())
if len(registry_data.get("tokens", [])) != 1:
    raise SystemExit(f"registry should hold exactly one token: {registry_data}")

# The standalone verdict stage must reproduce the in-scan correlation.
correlate = subprocess.run(
    [str(ROOT / "bin" / "anubis"), "--home", str(HOME), "oast", "correlate",
     "--registry", str(registry), "--hits", str(hits_path), "--out", str(RUN / "correlation.json")],
    cwd=ROOT, capture_output=True, text=True, timeout=60)
if correlate.returncode != 0:
    raise SystemExit(correlate.stderr or correlate.stdout)
correlated = json.loads((RUN / "correlation.json").read_text())
if correlated.get("matched_tokens") != 1 or len(correlated.get("findings", [])) != 1:
    raise SystemExit(f"standalone correlate disagreed with the scan: {correlated}")

# No credential or session material may appear in the collector summary.
hits_raw = hits_path.read_text() if hits_path.is_file() else ""
token = registry_data["tokens"][0]["token"]
if token in hits_raw:
    pass  # the token is the correlation key, not a secret
for forbidden in ("placeholder", "Cookie", "Authorization"):
    if forbidden in hits_raw:
        raise SystemExit(f"collector summary leaked {forbidden}")

summary = {
    "positive_scan": positive_id,
    "control_scan": control_id,
    "callback_base": "<loopback collector>",
    "positive_oast": positive_oast,
    "control_oast": control_oast,
    "positive_findings": len(positive_findings),
    "control_findings": len(control_findings),
    "standalone_correlation": {"matched_tokens": correlated.get("matched_tokens"), "findings": len(correlated.get("findings", []))},
    "registry_mode": oct(registry.stat().st_mode & 0o777),
    "hits": len(json.loads(hits_path.read_text()).get("hits", [])) if hits_path.is_file() else 0,
    "requests": {"positive": positive.get("requests"), "control": control.get("requests")},
    "scope": "ephemeral 127.0.0.1 SSRF-like fixture with Anubis loopback collector",
    "not_proven": "external provider availability, public callback routing, SSRF impact and data access",
}
summary_path = RUN / "summary.json"
summary_path.write_text(json.dumps(summary, indent=2) + "\n")
summary_path.chmod(0o600)
print(json.dumps(summary, indent=2))
