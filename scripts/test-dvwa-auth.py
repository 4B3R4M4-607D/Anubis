#!/usr/bin/env python3
"""Exercise a supplied DVWA lab session; no reset, registration, or Docker changes.

The login helper is specific to the loopback lab, not Anubis's login automation.
Set DVWA_LAB_PASSWORD or enter it when prompted. Temporary headers are removed.
"""

import argparse
import getpass
import http.cookiejar
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile
import urllib.parse
import urllib.request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--home", default="anubis-data/integration/dvwa-auth")
    parser.add_argument("--managed", action="store_true", help="also run installed managed tools")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    base = "http://127.0.0.1:38102"
    seed = base + "/vulnerabilities/xss_r/?name=AnubisAuthCheck"
    home = Path(args.home).resolve()
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))

    # Confirm the negative control before obtaining an authenticated session.
    with opener.open(seed, timeout=10) as response:
        assert urllib.parse.urlsplit(response.url).path == "/login.php", "negative control did not require login"
        login = response.read().decode()
    token = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)", login)
    assert token, "DVWA login CSRF field not found"
    password = os.environ.get("DVWA_LAB_PASSWORD") or getpass.getpass("DVWA lab password: ")
    form = urllib.parse.urlencode({"username": os.environ.get("DVWA_LAB_USER", "admin"), "password": password, "Login": "Login", "user_token": token.group(1)}).encode()
    with opener.open(base + "/login.php", data=form, timeout=10) as response:
        assert urllib.parse.urlsplit(response.url).path != "/login.php", "DVWA login failed"

    # security=low affects this lab request's cookie, without a setup/reset POST.
    cookies = "; ".join(c.name + "=" + c.value for c in jar if c.name != "security") + "; security=low"
    request = urllib.request.Request(seed, headers={"Cookie": cookies})
    with opener.open(request, timeout=10) as response:
        assert "/vulnerabilities/xss_r/" in response.url, "authenticated endpoint redirected away"
        assert b"Hello AnubisAuthCheck" in response.read(), "authenticated reflection baseline missing"
    print("DVWA control passed: anonymous -> login; session header -> protected endpoint HTTP 200.", flush=True)

    # Header values stay out of argv, stdout, retained reports, and the database.
    with tempfile.TemporaryDirectory(prefix="anubis-dvwa-session-") as temporary:
        header_file = Path(temporary) / "headers.txt"
        fd = os.open(header_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write("Cookie: " + cookies + "\n")
        command = [str(root / "bin/anubis"), "--home", str(home), "scan", "--no-update", "--allow-private", "--threads", "2", "--rate", "15", "--max-pages", "12", "--max-requests", "900" if args.managed else "100", "--duration", "180s" if args.managed else "90s", "--headers-file", str(header_file), "--seed", seed]
        if args.managed and os.environ.get('ANUBIS_TRAIN_SQLMAP'):
            command+=['--skip-dalfox','--sqlmap-parameter','id','--sqlmap-target',base+'/vulnerabilities/sqli/?id=1&Submit=Submit']
        if not args.managed:
            command.append("--builtin-only")
        else:
            command.append("--skip-katana")
        for path in ["/vulnerabilities/csrf", "/vulnerabilities/exec", "/vulnerabilities/brute"]:
            command.extend(["--exclude", base + path])
        command.append(base + "/")
        completed = subprocess.run(command, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=210)
        # Check first, then print, so a regression cannot echo the active cookie.
        session_values = [c.value for c in jar if c.name == "PHPSESSID"]
        assert session_values, "PHPSESSID missing"
        assert not any(value in completed.stdout for value in session_values), "session leaked to CLI output"
        print(completed.stdout, end="")
        assert completed.returncode == 0, "Anubis scan failed"

    with sqlite3.connect(home / "anubis.db") as db:
        row = db.execute("SELECT result_json FROM scan_results ORDER BY rowid DESC LIMIT 1").fetchone()
    assert row, "result missing"
    result = json.loads(row[0])
    assert any("/vulnerabilities/xss_r/" in ep["url"] and ep["status_code"] == 200 for ep in result["endpoints"]), "protected endpoint not scanned"
    candidates = [f for f in result["findings"] if f["status"] == "potential" and f.get("parameter") == "name" and "/vulnerabilities/xss_r/" in f["url"]]
    assert candidates, "expected HTML-reflection candidate missing"
    assert all("Cookie: [REDACTED]" in f["poc"] for f in candidates), "authenticated curl PoC missing placeholder"
    # Inspect retained artifacts and SQLite for the exact session credential.
    for path in [home / "anubis.db", *(home / "artifacts" / result["id"]).rglob("*")]:
        if path.is_file() and "toolchain" not in path.parts:
            data = path.read_bytes()
            assert not any(value.encode() in data for value in session_values), "session credential persisted: " + str(path)
    print("Authenticated DVWA checks passed (scan status: " + result["status"] + "): reflection remains potential; redacted curl PoC present; session not persisted.")


if __name__ == "__main__":
    main()
