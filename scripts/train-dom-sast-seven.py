#!/usr/bin/env python3
"""Run bounded parser-based DOM sink SAST over the seven local Docker labs."""

import json
import http.cookiejar
import os
import pathlib
import re
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request


ROOT = pathlib.Path(__file__).resolve().parents[1]
HOME = ROOT / "anubis-data" / "managed-lab"
RUN = ROOT / "anubis-data" / "training" / time.strftime("%Y%m%dT%H%M%S-dom-sast-seven")
RUN.mkdir(parents=True, mode=0o700)
APPS = [
    ("juice-shop", 38101, "/", None, None),
    ("dvwa", 38102, "/", "dvwa", "/vulnerabilities/xss_r/?name=anubis"),
    ("vulnerableapp", 38103, "/VulnerableApp/", None, None),
    ("webgoat", 38104, "/WebGoat/", "webgoat", "/WebGoat/start.mvc"),
    ("webwolf", 38105, "/WebWolf/", "webwolf", "/WebWolf/home"),
    ("bwapp", 38106, "/", "bwapp", "/xss_get.php?firstname=anubis&lastname=probe&form=submit"),
    ("vulnnodeapp", 38107, "/", "node", "/error-based-sqli?id=1"),
]

def prepare_cookie(name, base, temp):
    jar = http.cookiejar.MozillaCookieJar()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
    if name == "dvwa":
        with opener.open(base + "/login.php", timeout=10) as response:
            page = response.read().decode(errors="replace")
        token = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)", page).group(1)
        form = {"username": os.environ.get("DVWA_LAB_USER", "admin"), "password": os.environ.get("DVWA_LAB_PASSWORD", "password"), "Login": "Login", "user_token": token}
        route = "/login.php"
    elif name in ("webgoat", "webwolf"):
        context = "WebGoat" if name == "webgoat" else "WebWolf"
        form = {"username": "admin-webgoat", "password": os.environ.get("WEBGOAT_LAB_PASSWORD", "password")}
        route = f"/{context}/login"
    elif name == "bwapp":
        form = {"login": "bee", "password": "bug", "security_level": "0", "form": "submit"}
        route = "/login.php"
    else:
        form = {"username": "fixture@example.invalid", "password": "labpass"}
        route = "/?default=English"
    with opener.open(base + route, data=urllib.parse.urlencode(form).encode(), timeout=15) as response:
        page = response.read().decode(errors="replace")
        if name == "node" and "Anubis Local Fixture" not in page:
            raise SystemExit("VulnNodeApp local fixture login failed")
        if name == "dvwa" and "/login.php" in response.url:
            raise SystemExit("DVWA local fixture login failed")
        if name in ("webgoat", "webwolf") and "/login" in response.url:
            raise SystemExit(f"{name} local fixture login failed")
        if name == "bwapp" and "/portal.php" not in response.url:
            raise SystemExit("bWAPP local fixture login failed")
    cookie = temp / "cookies.txt"
    jar.save(str(cookie), ignore_discard=True)
    os.chmod(cookie, 0o600)
    if name == "dvwa":
        with cookie.open("a") as file:
            file.write("127.0.0.1\tFALSE\t/\tFALSE\t0\tsecurity\tlow\n")
    return cookie

rows = []
for name, port, scope_path, login, seed_path in APPS:
    base = f"http://127.0.0.1:{port}"
    target = base + scope_path
    with tempfile.TemporaryDirectory(prefix="anubis-dom-sast-training-") as temporary:
        command = [
            str(ROOT / "bin" / "anubis"), "--home", str(HOME), "scan", "--target", target,
            "--allow-private", "--no-update", "--skip-katana", "--skip-nuclei", "--skip-dalfox",
            "--threads", "1", "--rate", "2", "--max-pages", "8", "--depth", "2",
            "--max-requests", "80", "--duration", "150s",
        ]
        if login:
            cookie = prepare_cookie(login, base, pathlib.Path(temporary))
            command += ["--cookies-file", str(cookie)]
        if seed_path:
            command += ["--seed", base + seed_path]
        run = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, timeout=180)
        if login:
            jar = http.cookiejar.MozillaCookieJar(str(cookie))
            jar.load(ignore_discard=True)
            secrets = [item.value for item in jar if len(item.value) >= 6]
            if any(secret in run.stdout + run.stderr for secret in secrets):
                raise SystemExit(f"{name}: authentication cookie leaked to CLI output")
        else:
            secrets = []
    if run.returncode:
        raise SystemExit(f"{name} scan failed:\n{run.stdout[-1000:]}\n{run.stderr[-1000:]}")
    match = re.search(r"\bScan ([0-9a-f]{24}) \[", run.stdout)
    if not match:
        raise SystemExit(f"scan id missing for {name}: {run.stdout[-500:]}")
    artifact = HOME / "artifacts" / match.group(1)
    result = json.loads((artifact / "result.json").read_text())
    for file in artifact.rglob("*"):
        if file.is_file() and any(secret.encode() in file.read_bytes() for secret in secrets):
            raise SystemExit(f"{name}: authentication cookie persisted in {file.name}")
    stage = next((item for item in result.get("tool_stages", []) if item.get("name") == "dom-sast"), {})
    findings = [item for item in result.get("findings", []) if str(item.get("tool", "")).startswith("eslint-no-unsanitized/")]
    if not stage:
        raise SystemExit(f"{name}: DOM SAST stage missing")
    if any(item.get("status") != "potential" for item in findings):
        raise SystemExit(f"{name}: sink analyzer emitted a non-potential result")
    rows.append({
        "app": name,
        "scan_id": result["id"],
        "scan_status": result["status"],
        "requests": result.get("requests"),
        "javascript_inputs": stage.get("input_count", 0),
        "dom_sast_status": stage.get("status"),
        "dom_sast_reason": stage.get("reason", ""),
        "dom_sink_potentials": len(findings),
    })

summary = {
    "apps": rows,
    "apps_scanned": len(rows),
    "all_dom_findings_are_potential": True,
    "scope": "loopback Docker labs only; one thread; 2 requests/second; max 80 requests/app",
    "interpretation": "sink patterns are leads only; no source-to-sink flow or browser execution is established",
}
path = RUN / "summary.json"
path.write_text(json.dumps(summary, indent=2) + "\n")
path.chmod(0o600)
print(json.dumps(summary, indent=2))
