#!/usr/bin/env python3
"""Enforce the bounded seven-app distribution gate on three independent runs."""

import argparse
import json
import math
from pathlib import Path
from urllib.parse import urlsplit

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
MAX_REQUESTS = 500
PORTS = {name: 38101 + index for index, (name, _) in enumerate(TARGETS)}
SEED_PATHS = {
    "juice-shop": "/rest/products/search",
    "dvwa": "/vulnerabilities/xss_r/",
    "vulnerableapp": "/VulnerableApp/sitemap.xml",
    "webgoat": "/WebGoat/start.mvc",
    "webwolf": "/WebWolf/home",
    "bwapp": "/xss_get.php",
    "vulnnodeapp": "/error-based-sqli",
}

# Reviewed findings from the pinned seven-app curriculum. A new verified
# finding must be reviewed and added here before it contributes to a release.
EXPECTED = {
    "juice-shop": {("Error-based SQL injection", "/rest/products/search", "q")},
    "dvwa": {
        ("Error-based SQL injection", "/vulnerabilities/sqli/", "id"),
        ("Parameter-controlled external HTTP redirect", "/vulnerabilities/open_redirect/source/low.php", "redirect"),
    },
    "vulnerableapp": {("Parameter-controlled external HTTP redirect", "/VulnerableApp/Http3xxStatusCodeBasedInjection/LEVEL_1", "returnTo")},
    "webgoat": {("Parameter-controlled external HTTP redirect", "/WebGoat/OpenRedirect/realRedirect", "url")},
    "webwolf": set(),
    "bwapp": {("Error-based SQL injection", "/sqli_1.php", "title")},
    "vulnnodeapp": {
        ("Error-based SQL injection", "/idor", "id"),
        ("Error-based SQL injection", "/error-based-sqli", "id"),
    },
}


def finding_key(finding):
    return (finding.get("title"), urlsplit(finding.get("url", "")).path,
            finding.get("parameter", ""))


def lab_url(raw, name):
    try:
        parsed = urlsplit(raw)
        return parsed.scheme == "http" and parsed.hostname == "127.0.0.1" and parsed.port == PORTS[name]
    except ValueError:
        return False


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
        seed_hits = [endpoint for endpoint in result.get("endpoints", [])
                     if urlsplit(endpoint.get("url", "")).path == SEED_PATHS[name]
                     and lab_url(endpoint.get("url", ""), name)
                     and endpoint.get("status_code") == 200]
        if not seed_hits or row.get("seed_reached") is not True:
            failures.append(f"{name}: seed did not return HTTP 200 in scan artifact")
        verified_findings = [f for f in result["findings"] if f["status"] == "verified"]
        keys = [finding_key(f) for f in verified_findings]
        verified = len(keys)
        missing = EXPECTED[name] - set(keys)
        unexpected = set(keys) - EXPECTED[name]
        if missing:
            failures.append(f"{name}: reviewed findings missing: {sorted(missing)}")
        if unexpected:
            failures.append(f"{name}: unreviewed verified findings: {sorted(unexpected)}")
        if len(keys) != len(set(keys)):
            failures.append(f"{name}: duplicate verified finding identity")
        records = {r.get("id"): r.get("finding_id") for r in result.get("evidence_records", [])}
        for finding in verified_findings:
            if not lab_url(finding.get("url", ""), name):
                failures.append(f"{name}: verified finding is outside expected lab origin")
            if not finding.get("id") or records.get(finding.get("evidence_id")) != finding["id"]:
                failures.append(f"{name}: verified finding lacks matching evidence record")
        seconds = row["resource_metrics"]["wall_seconds"]
        if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not math.isfinite(seconds) or seconds <= 0:
            raise ValueError(f"{path}: invalid wall time for {name}")
        scan_ns = result.get("duration_ns")
        if (isinstance(scan_ns, bool) or not isinstance(scan_ns, int) or scan_ns <= 0
                or scan_ns / 1e9 > seconds + 0.1):
            failures.append(f"{name}: scan duration exceeds measured process wall time")
        stages = result.get("requests_by_stage", {})
        requests = result.get("requests")
        if (not isinstance(requests, int) or isinstance(requests, bool) or requests < 1
                or requests > MAX_REQUESTS or result.get("request_limit") != MAX_REQUESTS
                or not isinstance(stages, dict) or any(not isinstance(v, int) or isinstance(v, bool) or v < 0 for v in stages.values())
                or sum(stages.values()) != requests):
            failures.append(f"{name}: request budget or stage accounting invalid")
        if row.get("requests") != requests or row.get("requests_by_stage") != stages:
            failures.append(f"{name}: summary request accounting mismatch")
        if result["status"] == "partial" and not result.get("issues"):
            failures.append(f"{name}: partial scan has no disclosed issues")
        evidence.append({"service": name, "scan_id": scan_id, "verified_findings": verified,
                         "wall_seconds": seconds, "status": result["status"],
                         "seed_reached": bool(row.get("seed_reached")),
                         "verify_requests": result.get("requests_by_stage", {}).get("verify", 0)})
        print(f"{name:15} {verified}/{minimum} verified  {seconds:.1f}/{MAX_SECONDS:g}s  {result['status']}")
        if verified < minimum:
            failures.append(f"{name}: {verified} verified; need {minimum}")
        if seconds > MAX_SECONDS:
            failures.append(f"{name}: {seconds:.1f}s; limit {MAX_SECONDS:g}s")
        if stages.get("verify", 0) < 1:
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
    if len(args.summary) != REQUIRED_RUNS:
        failures.append(f"exactly {REQUIRED_RUNS} runs required; supplied {len(args.summary)}")
    if len(seen) < REQUIRED_RUNS:
        failures.append(f"{len(seen)}/{REQUIRED_RUNS} independent runs supplied")
    all_ids = [row["scan_id"] for run in runs for row in run]
    if len(all_ids) != len(set(all_ids)):
        failures.append("scan ID reused across applications or runs")
    if failures:
        print("\nFAIL: distribution benchmark gate")
        for failure in failures:
            print(" -", failure)
        return 1
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps({"gate": "passed", "schema_version": 3,
                                             "required_runs": REQUIRED_RUNS,
                                             "max_scan_seconds": MAX_SECONDS, "runs": runs}, indent=2) + "\n")
    print("\nPASS: measured distribution benchmark gate")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
