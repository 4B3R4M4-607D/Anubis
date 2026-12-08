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
    evidence = []
    for row, (name, minimum) in zip(rows, TARGETS):
        scan_id = row["scan_id"]
        ids.append(scan_id)
        result = json.loads((path.parent / name / "artifacts" / scan_id / "result.json").read_text())
        if result["id"] != scan_id or result["status"] != row["status"]:
            raise ValueError(f"{path}: result mismatch for {name}")
        verified = sum(f["status"] == "verified" for f in result["findings"])
        seconds = row["resource_metrics"]["wall_seconds"]
        evidence.append({"service": name, "scan_id": scan_id, "verified_findings": verified,
                         "wall_seconds": seconds, "status": result["status"],
                         "seed_reached": bool(row.get("seed_reached")),
                         "verify_requests": result.get("requests_by_stage", {}).get("verify", 0)})
        print(f"{name:15} {verified}/{minimum} verified  {seconds:.1f}/{MAX_SECONDS:g}s  {result['status']}")
        if verified < minimum:
            failures.append(f"{name}: {verified} verified; need {minimum}")
        if seconds > MAX_SECONDS:
            failures.append(f"{name}: {seconds:.1f}s; limit {MAX_SECONDS:g}s")
        if not row.get("seed_reached") or result.get("requests_by_stage", {}).get("verify", 0) < 1:
            failures.append(f"{name}: seed or verifier coverage missing")
        if result["status"] not in ("completed", "partial"):
            failures.append(f"{name}: scan status {result['status']}")
    return failures, tuple(ids), evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", type=Path, action="append", required=True,
                        help="fresh seven-app curriculum summary.json; pass three distinct runs")
    parser.add_argument("--json-out", type=Path,
                        help="write a sanitized record of the checked runs when the gate passes")
    args = parser.parse_args()
    failures = []
    seen = set()
    runs = []
    for path in args.summary:
        print(f"\n{path}")
        run_failures, ids, evidence = check_run(path)
        if ids in seen:
            failures.append(f"{path}: duplicate run")
        seen.add(ids)
        runs.append(evidence)
        failures.extend(f"{path}: {failure}" for failure in run_failures)
    if len(seen) < REQUIRED_RUNS:
        failures.append(f"{len(seen)}/{REQUIRED_RUNS} independent runs supplied")
    if failures:
        print("\nFAIL: distribution benchmark gate")
        for failure in failures:
            print(" -", failure)
        return 1
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps({"gate": "passed", "required_runs": REQUIRED_RUNS,
                                             "max_scan_seconds": MAX_SECONDS, "runs": runs}, indent=2) + "\n")
    print("\nPASS: measured distribution benchmark gate")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
