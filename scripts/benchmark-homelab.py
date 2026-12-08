#!/usr/bin/env python3
"""Score a declared subset of local Docker challenges from train-seven results.

The score is not an all-challenges score for any application. A challenge counts
as verified only when Anubis emits a matching `verified` finding. `potential`
counts as detected but never verified. No requests are made by this scorer.
"""

import argparse
import json
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]

# This list is the denominator. Changes to it must be reviewed as benchmark
# changes, not silently mixed with scanner improvements.
CHALLENGES = {
    "dvwa": (
        ("Error-based SQL injection", "/vulnerabilities/sqli/", "id", "SQL injection"),
        ("Parameter-controlled external HTTP redirect", "/vulnerabilities/open_redirect/source/low.php", "redirect", "Open redirect"),
        ("Unescaped HTML input reflection", "/vulnerabilities/xss_r/", "name", "Reflected XSS lead"),
    ),
    "juice-shop": (
        ("Error-based SQL injection", "/rest/products/search", "q", "Search SQL injection"),
    ),
    "webgoat": (
        ("Boolean-based SQL injection differential", "/WebGoat/SqlInjection/attack2", "query", "SQL injection lesson 2"),
    ),
}


def select_run(training_root, service, security_level=None, summary_path=None):
    choices = []
    pattern = "*-webgoat-sqli/summary.json" if service == "webgoat" else "*-curriculum/summary.json"
    candidates = [summary_path] if summary_path else training_root.glob(pattern)
    for path in candidates:
        rows = json.loads(path.read_text())
        if service == "webgoat":
            if rows.get("service") == service and rows.get("patched_control", {}).get("sql_injection_findings") == 0:
                choices.append((path, rows))
        elif len(rows) == 1 and rows[0].get("service") == service:
            if service != "dvwa" or rows[0].get("security_level", "low") == security_level:
                choices.append((path, rows[0]))
    if not choices:
        raise ValueError(f"no one-app {service} {security_level or ''} run under {training_root}")
    path, row = max(choices, key=lambda item: item[0].parent.name)
    result_path = path.parent / service / "artifacts" / row["scan_id"] / "result.json"
    result = json.loads(result_path.read_text())
    if result["id"] != row["scan_id"] or row["status"] != result["status"]:
        raise ValueError(f"scan metadata differs from result: {result_path}")
    if service != "webgoat" and not row.get("seed_reached"):
        raise ValueError(f"challenge seed was not reached: {result_path}")
    if service == "webgoat" and any(
        urlsplit(finding["url"]).path == "/WebGoat/SqlInjectionMitigations/attack10a"
        and "SQL injection" in finding["title"]
        and finding["status"] in ("verified", "potential")
        for finding in result["findings"]
    ):
        raise ValueError(f"WebGoat prepared-statement control produced an SQLi lead: {result_path}")
    return result_path, result


def matching_status(result, title, path, parameter):
    statuses = {
        finding["status"]
        for finding in result["findings"]
        if finding["title"] == title
        and urlsplit(finding["url"]).path == path
        and finding.get("parameter") == parameter
    }
    if "verified" in statuses:
        return "verified"
    if "potential" in statuses:
        return "potential"
    return "missed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--training-root", type=Path, default=ROOT / "anubis-data/training")
    parser.add_argument("--dvwa-low", type=Path, help="exact DVWA low summary.json")
    parser.add_argument("--dvwa-impossible", type=Path, help="exact DVWA impossible summary.json")
    parser.add_argument("--juice-shop", type=Path, help="exact Juice Shop summary.json")
    parser.add_argument("--webgoat", type=Path, help="exact WebGoat lesson summary.json")
    args = parser.parse_args()
    runs = {
        "dvwa": select_run(args.training_root, "dvwa", "low", args.dvwa_low),
        "juice-shop": select_run(args.training_root, "juice-shop", summary_path=args.juice_shop),
        "webgoat": select_run(args.training_root, "webgoat", summary_path=args.webgoat),
    }
    control_path, control = select_run(args.training_root, "dvwa", "impossible", args.dvwa_impossible)
    control_status = matching_status(control, *CHALLENGES["dvwa"][2][:3])
    if control_status != "missed":
        raise ValueError(f"DVWA impossible XSS negative control produced {control_status}")

    rows = []
    for service, challenges in CHALLENGES.items():
        result_path, result = runs[service]
        scored = [
            {"challenge": label, "status": matching_status(result, title, path, parameter)}
            for title, path, parameter, label in challenges
        ]
        rows.append({
            "service": service,
            "selected": len(scored),
            "verified": sum(item["status"] == "verified" for item in scored),
            "detected": sum(item["status"] in ("verified", "potential") for item in scored),
            "scan_status": result["status"],
            "scan_id": result["id"],
            "result_path": str(result_path),
            "challenges": scored,
        })
    total = sum(row["selected"] for row in rows)
    verified = sum(row["verified"] for row in rows)
    detected = sum(row["detected"] for row in rows)
    print("Application | Verified / selected | Detected / selected | Scan status")
    print("--- | ---: | ---: | ---")
    for row in rows:
        print(f'{row["service"]} | {row["verified"]}/{row["selected"]} '
              f'({row["verified"] / row["selected"]:.1%}) | '
              f'{row["detected"]}/{row["selected"]} | {row["scan_status"]}')
    print(f"Selected total | {verified}/{total} ({verified / total:.1%}) | {detected}/{total} | —")
    print(f"DVWA impossible XSS negative control: passed ({control_path})")
    print("Only listed challenges are scored; `potential` is detected, not verified.")
    for row in rows:
        print(f'{row["service"]} evidence: {row["result_path"]}')
        for challenge in row["challenges"]:
            print(f'  {challenge["challenge"]}: {challenge["status"]}')


if __name__ == "__main__":
    main()
