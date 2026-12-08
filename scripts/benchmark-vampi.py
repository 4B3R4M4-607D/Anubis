#!/usr/bin/env python3
"""Measure the pinned VAmPI vulnerable/safe pair with bounded Anubis scans."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import secrets
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
IMAGE_DIGEST = "sha256:0a5a224b6e14ae7da6a6ea265178ff71286ff903aec74adee98f660bb0e4ca12"
CASES = (("vampi-vulnerable", 38109, 1), ("vampi-safe", 38110, 0))


def image_id(name):
    pinned = subprocess.check_output(
        ["docker", "image", "inspect", "--format", "{{.Id}}", "erev0s/vampi@" + IMAGE_DIGEST],
        text=True).strip()
    running = subprocess.check_output(
        ["docker", "inspect", "--format", "{{.Image}}", "anubis-labs-" + name + "-1"],
        text=True).strip()
    if not pinned.startswith("sha256:") or pinned != running:
        raise RuntimeError(f"{name}: running container does not use pinned VAmPI image")
    return pinned


def fetch_json(base, path, payload=None, headers=None):
    data = json.dumps(payload).encode() if payload is not None else None
    request_headers = dict(headers or {})
    if data is not None:
        request_headers["Content-Type"] = "application/json"
    request = urllib.request.Request(base + path, data=data, headers=request_headers)
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=10) as response:
        return json.load(response)


def get_status(base, path, token):
    request = urllib.request.Request(base + path, headers={"Authorization": "Bearer " + token})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=10) as response:
            return response.status, response.read().decode(errors="replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode(errors="replace")


def one_case(home, name, port, expected_mode):
    actual_image_id = image_id(name)
    base = f"http://127.0.0.1:{port}"
    state = fetch_json(base, "/")
    if int(state.get("vulnerable", -1)) != expected_mode:
        raise RuntimeError(f"{name}: wrong VAmPI mode")
    catalog = fetch_json(base, "/openapi.json")
    if not catalog.get("openapi", "").startswith("3.") or len(catalog.get("paths", {})) < 10:
        raise RuntimeError(f"{name}: OpenAPI catalog unavailable")
    users = fetch_json(base, "/users/v1").get("users", [])
    if not users:
        raise RuntimeError(f"{name}: run GET /createdb before the benchmark")
    known = users[0]["username"]
    missing = "anubis-absent-user-97e6b"
    bad_password = "anubis-invalid-password-97e6b"
    known_reply = fetch_json(base, "/users/v1/login", {"username": known, "password": bad_password})
    missing_reply = fetch_json(base, "/users/v1/login", {"username": missing, "password": bad_password})
    messages_differ = known_reply.get("message") != missing_reply.get("message")
    if messages_differ != bool(expected_mode):
        raise RuntimeError(f"{name}: login enumeration control does not match the pinned mode")

    suffix = secrets.token_hex(5)
    owner, other = "anubis-owner-" + suffix, "anubis-other-" + suffix
    password = "anubis-lab-" + secrets.token_hex(12)
    marker = "anubis-private-" + secrets.token_hex(12)
    title = "anubis-book-" + suffix
    for username in (owner, other):
        reply = fetch_json(base, "/users/v1/register", {"username": username, "password": password,
                                                        "email": username + "@example.invalid"})
        if reply.get("status") != "success":
            raise RuntimeError(f"{name}: fixture user registration failed")
    owner_token = fetch_json(base, "/users/v1/login", {"username": owner, "password": password})["auth_token"]
    other_token = fetch_json(base, "/users/v1/login", {"username": other, "password": password})["auth_token"]
    added = fetch_json(base, "/books/v1", {"book_title": title, "secret": marker},
                       {"Authorization": "Bearer " + owner_token})
    if added.get("status") != "success":
        raise RuntimeError(f"{name}: private object setup failed")
    object_path = "/books/v1/" + urllib.parse.quote(title)
    owner_status, owner_body = get_status(base, object_path, owner_token)
    other_status, other_body = get_status(base, object_path, other_token)
    object_control = owner_status == 200 and marker in owner_body and other_status == 200 and marker in other_body
    if owner_status != 200 or marker not in owner_body or object_control != bool(expected_mode):
        raise RuntimeError(f"{name}: object access mode control failed")

    scan_home = home / name
    scan_home.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="anubis-vampi-", dir=home) as temporary:
        requests_path = Path(temporary) / "requests.json"
        requests = [{"url": base + "/users/v1/login", "method": "POST",
                     "headers": {"Content-Type": ["application/json"]},
                     "body": json.dumps({"username": known, "password": bad_password}),
                     "enumeration_probe": {"identity_field": "/username", "absent_value": missing,
                                           "failure_key": "status", "failure_value": "fail",
                                           "message_key": "message"}},
                    {"url": base + object_path, "method": "GET",
                     "headers": {"Authorization": ["Bearer " + owner_token]},
                     "object_access_probe": {"alternate_headers": {"Authorization": ["Bearer " + other_token]},
                                             "marker": marker, "session_check_url": base + "/me",
                                             "identity_path": "data.username", "owner_identity": owner,
                                             "other_identity": other}}]
        requests_path.write_text(json.dumps(requests))
        os.chmod(requests_path, 0o600)
        command = [str(ROOT / "bin/anubis"), "--home", str(scan_home), "scan",
                   "--builtin-only", "--no-update", "--allow-private", "--api-catalog",
                   "--threads", "2", "--rate", "10", "--max-pages", "40", "--depth", "3",
                   "--max-requests", "250", "--duration", "60s", "--request-file", str(requests_path),
                   "--exclude", base + "/createdb", "--seed", base + "/openapi.json", base + "/"]
        start = time.monotonic()
        run = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=75)
        wall = round(time.monotonic() - start, 3)
        if run.returncode:
            raise RuntimeError(f"{name}: Anubis failed: {run.stderr[-1000:]}")
        if any(secret in run.stdout + run.stderr for secret in (bad_password, password, marker, owner_token, other_token)):
            raise RuntimeError(f"{name}: private value leaked into scanner output")
    artifacts = list((scan_home / "artifacts").glob("*/result.json"))
    if len(artifacts) != 1:
        raise RuntimeError(f"{name}: expected one scan artifact")
    result = json.loads(artifacts[0].read_text())
    if any(secret in artifacts[0].read_text() for secret in (bad_password, password, marker, owner_token, other_token)):
        raise RuntimeError(f"{name}: request value leaked into scan artifact")
    endpoints = result.get("endpoints", [])
    surfaces = result.get("surfaces", [])
    paths = {entry["url"].split(base, 1)[-1].split("?", 1)[0] for entry in endpoints}
    if not {"/openapi.json", "/users/v1", "/users/v1/_debug"}.issubset(paths):
        raise RuntimeError(f"{name}: OpenAPI GET coverage missing: {sorted(paths)}")
    if "/createdb" in paths:
        raise RuntimeError(f"{name}: scanner sent state-changing setup GET")
    if not any(s["method"] == "POST" and "/users/v1/login" in s["url"] for s in surfaces):
        raise RuntimeError(f"{name}: login operation not indexed")
    if result["requests"] > 250 or result.get("request_limit") != 250:
        raise RuntimeError(f"{name}: request budget exceeded")
    row = {"service": name, "image_digest": IMAGE_DIGEST, "image_id": actual_image_id,
           "mode": expected_mode,
           "scan_id": result["id"], "status": result["status"], "wall_seconds": wall,
           "requests": result["requests"], "endpoints": len(endpoints),
           "openapi_surfaces": sum(s.get("source") == "openapi" for s in surfaces),
           "verified": sum(f["status"] == "verified" for f in result["findings"]),
           "potential": sum(f["status"] == "potential" for f in result["findings"]),
           "login_enumeration_control": messages_differ,
           "login_enumeration_detected": any(f["status"] in ("verified", "potential") and
                                              "enumeration" in f["title"].lower() for f in result["findings"]),
           "object_access_control": object_control,
           "object_access_detected": any(f["status"] in ("verified", "potential") and
                                         "object accessible across" in f["title"].lower() for f in result["findings"])}
    print(json.dumps(row), flush=True)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--home", type=Path,
                        default=ROOT / "anubis-data/training" / time.strftime("%Y%m%dT%H%M%S-vampi"))
    args = parser.parse_args()
    args.home.mkdir(parents=True, exist_ok=False)
    rows = [one_case(args.home, *case) for case in CASES]
    (args.home / "summary.json").write_text(json.dumps(rows, indent=2) + "\n")
    print("Evidence:", args.home / "summary.json")


if __name__ == "__main__":
    main()
