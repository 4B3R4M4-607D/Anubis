#!/usr/bin/env python3
"""Combine the seven-app release baseline with the VAmPI API control pair."""

import argparse
import importlib.util
import json
import math
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "distribution_gate", Path(__file__).with_name("check-distribution-benchmark.py"))
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)
IMAGE_DIGEST = "sha256:0a5a224b6e14ae7da6a6ea265178ff71286ff903aec74adee98f660bb0e4ca12"


def vampi_check(path):
    rows = json.loads(path.read_text())
    if not isinstance(rows, list) or [r.get("service") for r in rows] != ["vampi-vulnerable", "vampi-safe"]:
        raise ValueError("expected vulnerable and safe VAmPI scans")
    seen = set()
    evidence = []
    image_ids = set()
    for row, expected_mode in zip(rows, (1, 0)):
        name, scan_id = row["service"], row["scan_id"]
        if scan_id in seen:
            raise ValueError("VAmPI scan ID reused")
        seen.add(scan_id)
        result = json.loads((path.parent / name / "artifacts" / scan_id / "result.json").read_text())
        if result["id"] != scan_id or result["status"] != row["status"]:
            raise ValueError(f"{name}: summary and artifact mismatch")
        if (row["mode"] != expected_mode or row["login_enumeration_control"] != bool(expected_mode)
                or row.get("object_access_control") != bool(expected_mode)):
            raise ValueError(f"{name}: mode control failed")
        if row["image_digest"] != IMAGE_DIGEST:
            raise ValueError(f"{name}: image digest differs from pinned lab")
        if not isinstance(row.get("image_id"), str) or not row["image_id"].startswith("sha256:"):
            raise ValueError(f"{name}: running image ID missing")
        image_ids.add(row["image_id"])
        if result["requests"] > 250 or result.get("request_limit") != 250:
            raise ValueError(f"{name}: request limit mismatch")
        wall = row.get("wall_seconds")
        duration_ns = result.get("duration_ns")
        if (isinstance(wall, bool) or not isinstance(wall, (int, float)) or
                not math.isfinite(wall) or wall <= 0 or
                isinstance(duration_ns, bool) or not isinstance(duration_ns, int) or
                duration_ns <= 0 or duration_ns / 1e9 > wall + 0.1):
            raise ValueError(f"{name}: invalid or inconsistent timing")
        port = 38109 if expected_mode else 38110
        endpoints = result.get("endpoints", [])
        # VAmPI has separate ports from the seven-app curriculum.
        seen_paths = {gate.urlsplit(e.get("url", "")).path for e in endpoints
                      if gate.urlsplit(e.get("url", "")).hostname == "127.0.0.1"
                      and gate.urlsplit(e.get("url", "")).port == port}
        if not {"/openapi.json", "/users/v1", "/users/v1/_debug"}.issubset(seen_paths) or "/createdb" in seen_paths:
            raise ValueError(f"{name}: API discovery or state-change control failed")
        surfaces = result.get("surfaces", [])
        catalog_count = sum(s.get("source") == "openapi" for s in surfaces)
        if catalog_count < 5 or catalog_count != row["openapi_surfaces"]:
            raise ValueError(f"{name}: OpenAPI surface accounting mismatch")
        verified = sum(f["status"] == "verified" for f in result["findings"])
        if verified != row["verified"]:
            raise ValueError(f"{name}: verified finding count mismatch")
        if len(endpoints) != row["endpoints"] or result["requests"] != row["requests"]:
            raise ValueError(f"{name}: endpoint or request accounting mismatch")
        enum_findings = [f for f in result["findings"] if f["status"] in ("verified", "potential") and
                         "enumeration" in f["title"].lower()]
        detected = bool(enum_findings)
        if detected != row["login_enumeration_detected"]:
            raise ValueError(f"{name}: enumeration result mismatch")
        object_findings = [f for f in result["findings"] if f["status"] in ("verified", "potential") and
                           "object accessible across" in f["title"].lower()]
        object_detected = bool(object_findings)
        if object_detected != row.get("object_access_detected"):
            raise ValueError(f"{name}: object access result mismatch")
        records = {record.get("id"): record.get("finding_id") for record in result.get("evidence_records", [])}
        if len(enum_findings) > 1 or len(object_findings) > 1 or any(
                not finding.get("id") or records.get(finding.get("evidence_id")) != finding["id"]
                for finding in enum_findings + object_findings):
            raise ValueError(f"{name}: API lead duplicated or missing matching evidence")
        if sum(f["status"] == "potential" for f in result["findings"]) != row["potential"]:
            raise ValueError(f"{name}: potential finding count mismatch")
        evidence.append({"service": name, "scan_id": scan_id, "requests": result["requests"],
                         "image_id": row["image_id"],
                         "openapi_surfaces": catalog_count, "verified": verified,
                         "enumeration_detected": detected, "object_access_detected": object_detected,
                         "wall_seconds": row["wall_seconds"]})
    if len(image_ids) != 1:
        raise ValueError("VAmPI pair used different image IDs")
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seven-summary", required=True, type=Path, action="append")
    parser.add_argument("--vampi-summary", required=True, type=Path, action="append")
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args()
    if len(args.seven_summary) != 3 or len(args.vampi_summary) != 3:
        raise ValueError("exactly three seven-app and three VAmPI pair runs are required")
    runs, all_ids = [], []
    for seven_path, vampi_path in zip(args.seven_summary, args.vampi_summary):
        failures, ids, seven = gate.check_run(seven_path)
        if failures:
            raise ValueError("seven-app baseline failed: " + "; ".join(failures))
        vampi = vampi_check(vampi_path)
        all_ids.extend(ids)
        all_ids.extend(row["scan_id"] for row in vampi)
        baseline_verified = sum(row["verified_findings"] for row in seven)
        api_detected = int(vampi[0]["enumeration_detected"] and not vampi[1]["enumeration_detected"])
        object_detected = int(vampi[0]["object_access_detected"] and not vampi[1]["object_access_detected"])
        runs.append({"seven_app_verified": baseline_verified, "seven_app_evidence": seven,
                     "vampi_evidence": vampi, "api_enumeration_true_positive": api_detected,
                     "api_enumeration_false_negative": 1 - api_detected,
                     "api_enumeration_false_positive": int(vampi[1]["enumeration_detected"]),
                     "api_object_access_true_positive": object_detected,
                     "api_object_access_false_negative": 1 - object_detected,
                     "api_object_access_false_positive": int(vampi[1]["object_access_detected"])})
    if len(all_ids) != len(set(all_ids)):
        raise ValueError("scan ID reused across expanded benchmark runs")
    if any(run["api_enumeration_true_positive"] != 1 or run["api_object_access_true_positive"] != 1 or
           run["api_enumeration_false_positive"] or run["api_object_access_false_positive"] for run in runs):
        raise ValueError("expanded API detection gate failed: both leads must appear only in vulnerable mode")
    report = {"schema_version": 2, "lab_count": 9, "required_runs": 3, "runs": runs,
              "note": "The VAmPI safe mode remains vulnerable in some routes. The control pair scores only login enumeration, not whole-app specificity."}
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n")
    print("Expanded runs:", ", ".join(
        f"7-app verified={run['seven_app_verified']} API enumeration TP={run['api_enumeration_true_positive']} FP={run['api_enumeration_false_positive']} object TP={run['api_object_access_true_positive']} FP={run['api_object_access_false_positive']}"
        for run in runs))


if __name__ == "__main__":
    main()
