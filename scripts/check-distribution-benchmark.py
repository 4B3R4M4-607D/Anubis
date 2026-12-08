#!/usr/bin/env python3
"""Enforce the bounded seven-app distribution gate on three independent runs."""

import argparse
import json
from pathlib import Path

TARGETS = (
    ("juice-shop", 1),
    ("dvwa", 2),
    ("vulnerableapp", 1),
    ("webgoat", 1),
    ("webwolf", 0),  # WebGoat helper; it has no finding quota.
    ("bwapp", 1),
    ("vulnnodeapp", 2),
)
MAX_SECONDS = 60.0
REQUIRED_RUNS = 3


def check_run(path):
    rows = json.loads(path.read_text())
    if not isinstance(rows, list) or tuple(r.get("service") for r in rows) != tuple(x[0] for x in TARGETS):
        raise ValueError(f"{path}: expected all seven applications in curriculum order")
    failures = []
    ids = []
    for row, (name, minimum) in zip(rows, TARGETS):
        scan_id = row["scan_id"]
        ids.append(scan_id)
        result = json.loads((path.parent / name / "artifacts" / scan_id / "result.json").read_text())
        if result["id"] != scan_id or result["status"] != row["status"]:
            raise ValueError(f"{path}: result mismatch for {name}")
        verified = sum(f["status"] == "verified" for f in result["findings"])
        seconds = row["resource_metrics"]["wall_seconds"]
        print(f"{name:15} {verified}/{minimum} verified  {seconds:.1f}/{MAX_SECONDS:g}s  {result['status']}")
        if verified < minimum:
            failures.append(f"{name}: {verified} verified; need {minimum}")
        if seconds > MAX_SECONDS:
            failures.append(f"{name}: {seconds:.1f}s; limit {MAX_SECONDS:g}s")
        if not row.get("seed_reached") or result.get("requests_by_stage", {}).get("verify", 0) < 1:
            failures.append(f"{name}: seed or verifier coverage missing")
        if result["status"] not in ("completed", "partial"):
            failures.append(f"{name}: scan status {result['status']}")
    return failures, tuple(ids)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", type=Path, action="append", required=True,
                        help="fresh seven-app curriculum summary.json; pass three distinct runs")
    args = parser.parse_args()
    failures = []
    seen = set()
    for path in args.summary:
        print(f"\n{path}")
        run_failures, ids = check_run(path)
        if ids in seen:
            failures.append(f"{path}: duplicate run")
        seen.add(ids)
        failures.extend(f"{path}: {failure}" for failure in run_failures)
    if len(seen) < REQUIRED_RUNS:
        failures.append(f"{len(seen)}/{REQUIRED_RUNS} independent runs supplied")
    if failures:
        print("\nFAIL: distribution benchmark gate")
        for failure in failures:
            print(" -", failure)
        return 1
    print("\nPASS: measured distribution benchmark gate")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
