#!/usr/bin/env python3
"""Exercise opt-in, GET-only API catalog discovery against the seven local labs."""
import json
from pathlib import Path
import subprocess
import time

ROOT = Path(__file__).resolve().parent.parent
APPS = [
    ("juice-shop", 38101, "/"),
    ("dvwa", 38102, "/login.php"),
    ("vulnerableapp", 38103, "/VulnerableApp/"),
    ("webgoat", 38104, "/WebGoat/"),
    ("webwolf", 38105, "/WebWolf/"),
    ("bwapp", 38106, "/"),
    ("vulnnodeapp", 38107, "/"),
]


def main():
    run_dir = ROOT / "anubis-data" / "training" / time.strftime("%Y%m%dT%H%M%S-api-catalog-seven")
    run_dir.mkdir(parents=True, mode=0o700)
    summary = []
    for name, port, path in APPS:
        base = f"http://127.0.0.1:{port}"
        home = run_dir / name
        command = [
            str(ROOT / "bin" / "anubis"), "--home", str(home), "scan",
            "--no-update", "--builtin-only", "--allow-private", "--api-catalog",
            "--target", base, "--seed", base + path,
            "--threads", "1", "--rate", "1", "--max-pages", "5",
            "--depth", "1", "--max-requests", "25", "--duration", "60s",
        ]
        proc = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=70)
        print(proc.stdout, end="")
        if proc.stderr:
            print(proc.stderr, end="", file=__import__("sys").stderr)
        if proc.returncode:
            raise SystemExit(f"{name}: scan failed with exit {proc.returncode}")
        results = sorted((home / "artifacts").glob("*/result.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        if not results:
            raise SystemExit(f"{name}: missing result artifact")
        data = json.loads(results[0].read_text())
        catalog = [e for e in data.get("endpoints", []) if e.get("source") == "openapi-catalog"]
        unsafe = [s for s in data.get("surfaces", []) if s.get("source") == "openapi" and s.get("method") != "GET" and s.get("eligible")]
        if data.get("requests", 10**9) > 25 or unsafe:
            raise SystemExit(f"{name}: request cap or write suppression failed")
        row = {"service": name, "scan_id": data["id"], "status": data["status"],
               "requests": data["requests"], "openapi_catalogs": len(catalog),
               "catalog_sources": catalog, "unsafe_write_surfaces": unsafe}
        summary.append(row)
        print(json.dumps({"api_catalog_training": row}, sort_keys=True))
    path = run_dir / "summary.json"
    path.write_text(json.dumps(summary, indent=2) + "\n")
    path.chmod(0o600)
    print(f"API catalog training summary: {path}")


if __name__ == "__main__":
    main()
