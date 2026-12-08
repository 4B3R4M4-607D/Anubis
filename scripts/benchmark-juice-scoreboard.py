#!/usr/bin/env python3
"""Measure Anubis against a fresh local Juice Shop native scoreboard.

Requires a locally installed Juice Shop Docker image. Starts an isolated
container, captures the scoreboard before and after a bounded anonymous scan,
then stops the container. Results stay in ignored anubis-data/benchmarks.
"""

import argparse
import datetime as dt
import json
from pathlib import Path
import subprocess
import time
import urllib.request
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]


def command(args, **kwargs):
    return subprocess.run(args, check=True, text=True, capture_output=True, **kwargs).stdout.strip()


def scoreboard(base):
    with urllib.request.urlopen(base + "/api/Challenges", timeout=5) as response:
        data = json.load(response)
    if data.get("status") != "success" or not isinstance(data.get("data"), list):
        raise ValueError("Juice Shop challenge catalog has an unexpected shape")
    return {row["key"]: row for row in data["data"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="bkimminich/juice-shop:latest",
                        help="local Docker image; the script never pulls a new image")
    args = parser.parse_args()
    name = "anubis-juice-benchmark-" + uuid4().hex[:10]
    run_dir = ROOT / "anubis-data" / "benchmarks" / (dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-juice-scoreboard")
    run_dir.mkdir(parents=True, mode=0o700)
    container = None
    try:
        container = command(["docker", "run", "--rm", "-d", "--pull=never", "--name", name,
                             "-p", "127.0.0.1::3000", args.image])
        image_id = command(["docker", "inspect", "--format", "{{.Image}}", container])
        address = command(["docker", "port", container, "3000/tcp"])
        if not address.startswith("127.0.0.1:"):
            raise ValueError(f"unexpected published address: {address}")
        base = "http://" + address
        for _ in range(60):
            try:
                before = scoreboard(base)
                break
            except (OSError, ValueError, json.JSONDecodeError):
                time.sleep(1)
        else:
            raise TimeoutError("fresh Juice Shop did not expose its scoreboard within 60s")
        if any(row["solved"] for row in before.values()):
            raise ValueError("fresh Juice Shop scoreboard was not empty")

        scan_args = [str(ROOT / "bin" / "anubis"), "--home", str(run_dir), "scan",
                     "--target", base, "--allow-private", "--builtin-only", "--no-update",
                     "--threads", "2", "--rate", "10", "--max-pages", "60", "--depth", "3",
                     "--max-requests", "500", "--duration", "90s"]
        subprocess.run(scan_args, check=True, capture_output=True, text=True, timeout=120)
        after = scoreboard(base)
        if before.keys() != after.keys():
            raise ValueError("Juice Shop challenge catalog changed during scan")
        enabled = {key for key, row in before.items() if row.get("disabledEnv") != "Docker"}
        solved = sorted(key for key in enabled if after[key]["solved"] and not before[key]["solved"])
        result_files = list((run_dir / "artifacts").glob("*/result.json"))
        if len(result_files) != 1:
            raise ValueError("expected one Anubis result artifact")
        result = json.loads(result_files[0].read_text())
        summary = {
            "lab": "OWASP Juice Shop",
            "date_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            "image_id": image_id,
            "catalog_total": len(before),
            "docker_disabled": len(before) - len(enabled),
            "challenge_total": len(enabled),
            "solved_before": 0,
            "solved_after": len(solved),
            "solved_keys": solved,
            "percent": round(100 * len(solved) / len(enabled), 2),
            "scan_id": result["id"],
            "scan_status": result["status"],
            "scan_requests": result["requests"],
            "profile": "anonymous root, builtin-only, no-update, 2 threads, 10 rps, 60 pages, depth 3, 500 requests, 90s",
        }
        path = run_dir / "scoreboard-summary.json"
        path.write_text(json.dumps(summary, indent=2) + "\n")
        path.chmod(0o600)
        print(f'OWASP Juice Shop | {summary["percent"]:g}% | {len(solved)}/{len(enabled)}')
        print(f'Catalog: {len(before)} total, {summary["docker_disabled"]} disabled in Docker; scan {result["status"]}, {result["requests"]} requests')
        print(f"Evidence: {path}")
    finally:
        if container:
            subprocess.run(["docker", "stop", container], capture_output=True, text=True, timeout=30)


if __name__ == "__main__":
    main()
