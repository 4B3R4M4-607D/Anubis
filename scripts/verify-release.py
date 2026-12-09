#!/usr/bin/env python3
"""Exercise the contents of a release archive with local fixtures only."""
import argparse
from contextlib import closing, contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import tarfile
import tempfile
import threading
import time
import uuid
from urllib.parse import urlencode

HOST = "127.0.0.1"
PROJECT = "a" * 24
SCAN = "b" * 24


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def unpack(archive, directory, *, legacy=False):
    directory.mkdir()
    expected = {"anubis", "README.md", "LICENSE", "VERSION"}
    if not legacy:
        expected.add("anubis.service")
    with tarfile.open(archive, "r:gz") as bundle:
        members = [entry for entry in bundle.getmembers() if entry.name != "." or not entry.isdir()]
        require({entry.name.removeprefix("./") for entry in members} == expected and len(members) == len(expected),
                "unexpected package contents")
        for entry in members:
            require(entry.isfile(), f"non-regular package member {entry.name}")
            output = directory / entry.name.removeprefix("./")
            with bundle.extractfile(entry) as source, output.open("xb") as dest:
                shutil.copyfileobj(source, dest)
            output.chmod(entry.mode & 0o777)
    return directory / "anubis"


def command(binary, *args, **kwargs):
    result = subprocess.run([binary, *args], text=True, capture_output=True, timeout=60, **kwargs)
    require(result.returncode == 0, f"{binary.name} {' '.join(map(str, args))}: {result.stderr.strip()}")
    return result.stdout


@contextmanager
def serve(binary, home, env, tls=False):
    with socket.socket() as listener:
        listener.bind((HOST, 0))
        port = listener.getsockname()[1]
    args = ["--home", home, "serve", "--listen", f"{HOST}:{port}"]
    if tls:
        args.extend(["--self-signed", "--tls-host", HOST])
    with subprocess.Popen([binary, *args], env=env, cwd=home, stdout=subprocess.DEVNULL) as process:
        try:
            for _ in range(100):
                require(process.poll() is None, f"Web UI exited with code {process.returncode}")
                try:
                    if tls:
                        trust = ssl.create_default_context(cafile=str(home / "ui/tls/cert.pem"))
                        if request(port, "/login", tls=trust)[0] == 200:
                            break
                    else:
                        with socket.create_connection((HOST, port), timeout=0.2):
                            break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("Web UI did not start")
            yield port
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def request(port, path, method="GET", form=None, cookie=None, tls=None):
    connection = (http.client.HTTPSConnection(HOST, port, context=tls, timeout=3)
                  if tls else http.client.HTTPConnection(HOST, port, timeout=3))
    headers = {}
    if cookie:
        headers["Cookie"] = cookie
    if form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if method == "POST":
        protocol = "https" if tls else "http"
        headers["Origin"] = f"{protocol}://{HOST}:{port}"
    try:
        connection.request(method, path, urlencode(form) if form is not None else None, headers)
        response = connection.getresponse()
        return response.status, response.headers, response.read().decode()
    finally:
        connection.close()


def smoke(binary, home, env, management_only=False):
    command(binary, "--home", home, "init", env=env)
    doctor = json.loads(command(binary, "--home", home, "doctor", "--provenance-only", "--json", env=env))
    require(bool(doctor) and all(row["state"] == "missing" for row in doctor), "clean plugin store expected")
    with serve(binary, home, env) as port:
        status, _, page = request(port, "/projects")
        require(status == 200 and "Projects" in page, "local UI smoke failed")

    command(binary, "--home", home, "auth", "set", "--user", "fixture", "--password-stdin",
            env=env, input="local-release-fixture-password\n")
    with serve(binary, home, env, tls=True) as port:
        trust = ssl.create_default_context(cafile=str(home / "ui/tls/cert.pem"))
        require(request(port, "/", tls=trust)[0] == 303, "remote UI allowed unauthenticated access")
        status, headers, _ = request(port, "/login", "POST",
                                     {"username": "fixture", "password": "local-release-fixture-password"}, tls=trust)
        require(status == 303 and headers["Set-Cookie"], "remote login failed")
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        status, _, page = request(port, "/", cookie=cookie, tls=trust)
        require(status == 200 and "Sign out" in page, "remote dashboard or sign out missing")
        require(request(port, "/logout", "POST", cookie=cookie, tls=trust)[0] == 303, "remote logout failed")
        require(request(port, "/", cookie=cookie, tls=trust)[0] == 303, "logout left a session active")

    if management_only:
        print("Management-only verification: detector benchmark skipped; this does not satisfy the release gate.")
        return
    print(command(binary, "--home", home, "benchmark", env=env), end="")
    artifacts = list((home / "artifacts").glob("lab-benchmark-*.json"))
    require(len(artifacts) == 1, "expected one packaged-binary benchmark report")
    result = json.loads(artifacts[0].read_text())
    with binary.open("rb") as handle:
        digest = hashlib.sha256(handle.read()).hexdigest()
    require(result["Failed"] == 0 and result["Passed"] > 0 and result["build"]["binary_sha256"] == digest,
            "benchmark failed or its binary digest does not match the unpacked package")


def seed_previous_home(home):
    ui = home / "ui"
    ui.mkdir(mode=0o700)
    (ui / "profiles.json").write_text(json.dumps([{
        "id": PROJECT, "name": "Release migration fixture", "target": "https://fixture.example",
        "includes": ["https://fixture.example"], "excludes": ["https://fixture.example/private"],
        "threads": 1, "rate": 1, "max_pages": 20, "depth": 2, "max_requests": 100,
    }]))
    scope = {"include": ["https://fixture.example"], "exclude": ["https://fixture.example/private"]}
    result = {
        "id": SCAN, "status": "partial", "frontier_version": 1,
        "frontier": [{"url": "https://fixture.example/queued", "resume_allowed": True}],
        "endpoints": [{"url": "https://fixture.example/", "method": "GET", "status_code": 200}],
        "findings": [{"id": "fixture-1", "status": "potential", "severity": "medium",
                      "title": "Stored fixture finding", "url": "https://fixture.example/"}],
    }
    with sqlite3.connect(home / "anubis.db") as db:
        require(db.execute("PRAGMA user_version").fetchone() == (4,), "beta.8 schema differs from fixture")
        db.execute("INSERT INTO scans(id,status,scope_json,created_at) VALUES(?,?,?,?)",
                   (SCAN, "partial", json.dumps(scope), "2026-01-01T00:00:00Z"))
        db.execute("INSERT INTO scan_results VALUES (?,?)", (SCAN, json.dumps(result)))
    artifacts = home / "artifacts" / SCAN
    artifacts.mkdir()
    (artifacts / "result.json").write_text(json.dumps(result))
    return scope, result


def upgrade(previous, binary, directory, env):
    home, backup, restored = (directory / name for name in ("previous-home", "backup", "restored"))
    version = json.loads(command(previous, "version", "--json", env=env))
    require(version["version"] == "0.2.0-beta.8", "expected the beta.8 package as upgrade baseline")
    command(previous, "--home", home, "init", env=env)
    scope, result = seed_previous_home(home)
    # The old UI and subprocesses are stopped. Copy files and use SQLite backup
    # for a consistent database snapshot, including any committed WAL changes.
    shutil.copytree(home, backup, ignore=shutil.ignore_patterns("anubis.db*"))
    with closing(sqlite3.connect(home / "anubis.db")) as source, closing(sqlite3.connect(backup / "anubis.db")) as dest:
        source.backup(dest)
    command(binary, "--home", home, "init", env=env)
    with sqlite3.connect(home / "anubis.db") as db:
        require(db.execute("PRAGMA user_version").fetchone() == (5,), "upgrade did not reach schema 5")
        require(db.execute("PRAGMA integrity_check").fetchone() == ("ok",), "upgraded database damaged")
        require(json.loads(db.execute("SELECT scope_json FROM scans WHERE id=?", (SCAN,)).fetchone()[0]) == scope,
                "scope changed during migration")
        require(json.loads(db.execute("SELECT result_json FROM scan_results WHERE scan_id=?", (SCAN,)).fetchone()[0]) == result,
                "finding, report, or checkpoint changed during migration")
    with serve(binary, home, env) as port:
        status, _, projects = request(port, "/projects")
        require(status == 200 and "Release migration fixture" in projects, "upgraded project missing")
        status, _, report = request(port, f"/reports/{SCAN}")
        require(status == 200 and "Stored fixture finding" in report and "1 resumable" in report,
                "upgraded report or checkpoint missing")
        status, _, download = request(port, f"/reports/{SCAN}/download/result.json")
        require(status == 200 and json.loads(download) == result, "upgraded report download changed")
        status, _, settings = request(port, "/settings")
        csrf = re.search(r'name="csrf" value="([^"]+)"', settings)
        require(status == 200 and csrf, "upgraded Settings page unavailable")
        require(request(port, "/settings", "POST", {"csrf": csrf[1], "full_power": "1"})[0] == 303,
                "could not save settings on upgraded data home")
    with serve(binary, home, env) as port:
        status, _, settings = request(port, "/settings")
        require(status == 200 and re.search(r'name="full_power"[^>]+checked', settings), "settings lost on restart")

    shutil.copytree(backup, restored)
    old_scans = json.loads(command(previous, "--home", restored, "scans", "list", env=env))
    require(any(row["id"] == SCAN for row in old_scans), "beta.8 could not read its restored backup")
    with serve(previous, restored, env) as port:
        status, _, projects = request(port, "/projects")
        require(status == 200 and "Release migration fixture" in projects, "restored project missing in beta.8")
        status, _, download = request(port, f"/reports/{SCAN}/download/result.json")
        require(status == 200 and json.loads(download) == result, "restored report changed")
    print("Beta.8 fixture upgrade, settings restart, and restore passed.")


def verify_systemd(binary, root, env):
    home = root / "systemd-home"
    command(binary, "--home", home, "init", env=env)
    findings = [{"id": str(i), "status": "potential", "severity": "medium",
                 "title": f"Synthetic finding {i}", "evidence": "s" * 4096} for i in range(2000)]
    result = json.dumps({"id": SCAN, "status": "partial", "findings": findings})
    with sqlite3.connect(home / "anubis.db") as db:
        db.execute("INSERT INTO scans(id,status,scope_json,created_at) VALUES(?,?,?,?)",
                   (SCAN, "partial", "{}", "2026-01-01T00:00:00Z"))
        db.execute("INSERT INTO scan_results VALUES (?,?)", (SCAN, result))
    with socket.socket() as listener:
        listener.bind((HOST, 0))
        port = listener.getsockname()[1]
    name = "anubis-release-test-" + uuid.uuid4().hex[:12] + ".service"
    unit = (binary.parent / "anubis.service").read_text()
    properties = {"Type", "CPUQuota", "MemoryMax", "MemorySwapMax", "KillMode", "TimeoutStopSec", "OOMPolicy", "Delegate"}
    args = ["systemd-run", "--user", "--quiet", "--collect", "--unit", name]
    for line in unit.splitlines():
        key = line.partition("=")[0]
        if key in properties:
            args += ["-p", line]
        elif key == "Environment":
            args += ["-E", line.partition("=")[2]]
    args += ["-E", f"TMPDIR={home}", str(binary), "--home", str(home), "serve", "--listen", f"{HOST}:{port}"]
    def ready():
        for _ in range(150):
            try:
                if request(port, "/settings")[0] == 200:
                    return
            except OSError:
                time.sleep(.03)
        raise RuntimeError("packaged UI did not start in systemd")

    try:
        subprocess.run(args, check=True, timeout=15)
        ready()
        def property_value(key):
            return subprocess.check_output(["systemctl", "--user", "show", name, f"--property={key}", "--value"],
                                           text=True, timeout=5).strip()
        cgroup = Path("/sys/fs/cgroup") / property_value("ControlGroup").lstrip("/")
        pid = int(property_value("MainPID"))
        require((cgroup / "memory.max").read_text().strip() == str(512 << 20), "RAM limit did not apply")
        cpu_quota, cpu_period = map(int, (cgroup / "cpu.max").read_text().split())
        require(2 * cpu_quota == cpu_period, "CPU limit did not apply")
        require((cgroup / "memory.swap.max").read_text().strip() == "0", "swap limit did not apply")
        latencies = []
        outcome = {}
        def download():
            started = time.monotonic()
            try:
                status, _, body = request(port, f"/reports/{SCAN}/download/reviewed-report.json")
                outcome.update(status=status, bytes=len(body.encode()), same=json.loads(body)["result"] == json.loads(result))
            except Exception as error:
                outcome["error"] = str(error)
            outcome["elapsed_ms"] = round((time.monotonic() - started) * 1000, 2)

        worker = threading.Thread(target=download)
        worker.start()
        temp_disk = 0
        while worker.is_alive():
            allocated = 0
            for fd in Path(f"/proc/{pid}/fd").iterdir():
                try:
                    if os.readlink(fd).startswith(str(home / ".review-export-")):
                        allocated += fd.stat().st_blocks * 512
                except FileNotFoundError:
                    continue
            temp_disk = max(temp_disk, allocated)
            start = time.monotonic()
            require(request(port, "/api/status")[0] == 200, "status request failed during export")
            latencies.append(round((time.monotonic() - start) * 1000, 2))
            time.sleep(.005)
        worker.join()
        require(outcome.get("status") == 200 and outcome.get("same"), f"reviewed export failed: {outcome}")
        require(request(port, f"/reports/{SCAN}")[0] == 200, "large report page failed")
        measurements = {"findings": len(findings), "stored_bytes": len(result.encode()),
                        "cgroup_memory_peak_bytes": int((cgroup / "memory.peak").read_text()),
                        "sampled_export_disk_peak_bytes": temp_disk,
                        "status_samples": len(latencies), "status_max_ms": max(latencies, default=None),
                        "download": outcome}
        subprocess.run(["systemctl", "--user", "restart", name], check=True, timeout=15)
        ready()
        require(request(port, f"/reports/{SCAN}")[0] == 200, "report missing after service restart")
        print(json.dumps(measurements, sort_keys=True))
    finally:
        subprocess.run(["systemctl", "--user", "stop", name], capture_output=True, timeout=15)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("version")
    parser.add_argument("commit")
    parser.add_argument("build_date")
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--systemd", action="store_true", help="test the packaged unit limits and report load in a systemd user service")
    parser.add_argument("--management-only", action="store_true",
                        help="test packaging, UI, authentication and upgrade/restore without executing scanners; not a full release gate")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="anubis-release-") as tmp:
        root = Path(tmp)
        binary = unpack(args.archive, root / "package")
        metadata = json.loads(command(binary, "version", "--json"))
        require((binary.parent / "VERSION").read_text().strip() == args.version, "packaged VERSION differs")
        expected = {"version": args.version, "commit": args.commit, "build_date": args.build_date}
        require(all(metadata.get(key) == value for key, value in expected.items()), "binary build metadata differs")
        env = os.environ | {"ANUBIS_PLUGIN_HOME": str(root / "plugins"), "XDG_DATA_HOME": str(root / "xdg")}
        smoke(binary, root / "clean-home", env, args.management_only)
        if args.previous:
            upgrade(unpack(args.previous, root / "previous-package", legacy=True), binary, root, env)
        if args.systemd:
            verify_systemd(binary, root, env)
        print("Extracted archive, CLI, local UI, and TLS session lifecycle passed.")


if __name__ == "__main__":
    main()
