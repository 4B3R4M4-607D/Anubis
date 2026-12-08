#!/usr/bin/env python3
"""Print seven-app benchmark and catalog notes from local artifacts.

DVWA counts visible low-security modules with a matching verified finding.
Juice Shop uses its native challenge scoreboard on a fresh Docker instance.
The two denominators have different meanings and are never combined. Other
applications have scan metrics but no claimed challenge-completion percentage.
"""

import argparse
import datetime as dt
import json
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
SEVEN_SERVICES = ("juice-shop", "dvwa", "vulnerableapp", "webgoat", "webwolf", "bwapp", "vulnnodeapp")

# Extracted from the vulnerability menu of local DVWA image
# sha256:3ee612cf78bbccc98397775a2bb44ef5493914c7779112ab86f6f5c0961b9354.
# One visible module at low security counts as one challenge unit. DVWA also
# contains intentionally undocumented vulnerabilities, excluded from this list.
DVWA_MODULES = (
    "brute", "exec", "csrf", "fi", "upload", "captcha", "sqli",
    "sqli_blind", "weak_id", "xss_d", "xss_r", "xss_s", "csp",
    "javascript", "authbypass", "open_redirect", "cryptography", "api", "bac",
)
DVWA_IMAGE_ID = "sha256:3ee612cf78bbccc98397775a2bb44ef5493914c7779112ab86f6f5c0961b9354"
DVWA_MENU_SHA256 = "1d43260b986da87cf046a6f5584984b53887ef3a01f0e579f49b01b103229a42"


def latest_dvwa_summary(training_root):
    choices = []
    for path in training_root.glob("*-curriculum/summary.json"):
        rows = json.loads(path.read_text())
        if (isinstance(rows, list) and len(rows) == 1
                and rows[0].get("service") == "dvwa"
                and rows[0].get("security_level", "low") == "low"):
            choices.append(path)
    if not choices:
        raise ValueError("no one-app DVWA low run found")
    return max(choices, key=lambda path: path.parent.name)


def latest_juice_summary(benchmarks_root):
    choices = list(benchmarks_root.glob("*-juice-scoreboard/scoreboard-summary.json"))
    if not choices:
        raise ValueError("no fresh Juice Shop scoreboard benchmark found")
    return max(choices, key=lambda path: path.parent.name)


def dvwa_score(summary_path):
    rows = json.loads(summary_path.read_text())
    if not isinstance(rows, list) or len(rows) != 1:
        raise ValueError("expected one DVWA training run")
    row = rows[0]
    if row.get("service") != "dvwa" or row.get("security_level", "low") != "low":
        raise ValueError("expected a DVWA low-security run")
    result_path = summary_path.parent / "dvwa" / "artifacts" / row["scan_id"] / "result.json"
    result = json.loads(result_path.read_text())
    if result["id"] != row["scan_id"] or not row.get("seed_reached"):
        raise ValueError("DVWA result or seed does not match summary")
    verified = set()
    for finding in result["findings"]:
        if finding["status"] != "verified":
            continue
        parts = urlsplit(finding["url"]).path.split("/")
        if len(parts) > 2 and parts[1] == "vulnerabilities" and parts[2] in DVWA_MODULES:
            verified.add(parts[2])
    return {
        "found": len(verified), "total": len(DVWA_MODULES),
        "modules": sorted(verified), "scan_status": result["status"],
        "result_path": result_path, "scan_id": result["id"],
        "scan_requests": result["requests"],
    }


def juice_score(summary_path):
    data = json.loads(summary_path.read_text())
    if data.get("lab") != "OWASP Juice Shop" or data.get("solved_before") != 0:
        raise ValueError("expected a fresh Juice Shop native scoreboard run")
    if data["catalog_total"] != data["challenge_total"] + data["docker_disabled"]:
        raise ValueError("Juice Shop catalog arithmetic is inconsistent")
    if data["solved_after"] != len(data["solved_keys"]):
        raise ValueError("Juice Shop solved-key count is inconsistent")
    return {"found": data["solved_after"], "total": data["challenge_total"],
            "scan_status": data["scan_status"], "summary_path": summary_path,
            "scan_id": data["scan_id"], "scan_requests": data["scan_requests"],
            "catalog_total": data["catalog_total"], "docker_disabled": data["docker_disabled"],
            "image_id": data["image_id"]}


def latest_seven_summary(training_root):
    for path in sorted(training_root.glob("*-curriculum/summary.json"), reverse=True):
        rows = json.loads(path.read_text())
        if isinstance(rows, list) and tuple(row.get("service") for row in rows) == SEVEN_SERVICES:
            return path
    raise ValueError("no complete seven-app scan summary found")


def seven_app_evidence(summary_path):
    rows = json.loads(summary_path.read_text())
    if tuple(row.get("service") for row in rows) != SEVEN_SERVICES:
        raise ValueError("expected all seven applications in one scan pass")
    evidence = {}
    for row in rows:
        result_path = summary_path.parent / row["service"] / "artifacts" / row["scan_id"] / "result.json"
        result = json.loads(result_path.read_text())
        if result["id"] != row["scan_id"]:
            raise ValueError("seven-app scan ID mismatch")
        evidence[row["service"]] = {
            "scan_id": row["scan_id"], "status": result["status"],
            "requests": result["requests"],
            "verified_findings": sum(f["status"] == "verified" for f in result["findings"]),
            "wall_seconds": row["resource_metrics"]["wall_seconds"],
            "peak_rss_bytes": row["resource_metrics"]["peak_rss_bytes"],
        }
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dvwa-summary", type=Path, help="exact DVWA low summary.json")
    parser.add_argument("--juice-summary", type=Path, help="exact Juice Shop scoreboard-summary.json")
    parser.add_argument("--seven-summary", type=Path, help="exact seven-app curriculum summary.json")
    parser.add_argument("--json-out", type=Path, help="write a sanitized benchmark summary")
    args = parser.parse_args()
    dvwa_path = args.dvwa_summary or latest_dvwa_summary(ROOT / "anubis-data/training")
    juice_path = args.juice_summary or latest_juice_summary(ROOT / "anubis-data/benchmarks")
    dvwa = dvwa_score(dvwa_path)
    juice = juice_score(juice_path)
    seven_path = args.seven_summary or latest_seven_summary(ROOT / "anubis-data/training")
    seven = seven_app_evidence(seven_path)
    print("Lab | Verified findings | Scan time")
    print("--- | ---: | ---:")
    for name, key in (("OWASP Juice Shop", "juice-shop"), ("DVWA", "dvwa"),
                      ("OWASP VulnerableApp", "vulnerableapp"), ("WebGoat", "webgoat"),
                      ("WebWolf (WebGoat helper)", "webwolf"), ("bWAPP", "bwapp"),
                      ("VulnNodeApp", "vulnnodeapp")):
        row = seven[key]
        print(f'{name} | {row["verified_findings"]} | {row["wall_seconds"]:.1f} s')
    print("\nCatalog scores (different units; see docs/labs.md):")
    print("Lab | Completion | Found / catalog")
    print("--- | ---: | ---:")
    for name, row in (("DVWA", dvwa), ("OWASP Juice Shop", juice)):
        print(f'{name} | {round(100 * row["found"] / row["total"], 1):g}% | {row["found"]}/{row["total"]}')
    print("DVWA verified modules:", ", ".join(dvwa["modules"]) or "none")
    print("DVWA result:", dvwa["result_path"], "status:", dvwa["scan_status"])
    print("Juice Shop scoreboard:", juice["summary_path"], "status:", juice["scan_status"])
    print("DVWA excludes undocumented issues; Juice Shop counts Docker-enabled scoreboard entries.")
    if args.json_out:
        report = {
            "date": dt.datetime.now(dt.timezone.utc).date().isoformat(),
            "anubis_version": (ROOT / "VERSION").read_text().strip(),
            "dvwa": {
                "unit": "visible low-security vulnerability modules with a verified finding",
                "found": dvwa["found"], "total": dvwa["total"],
                "percent": round(100 * dvwa["found"] / dvwa["total"], 2),
                "verified_modules": dvwa["modules"],
                "image_id": DVWA_IMAGE_ID, "menu_sha256": DVWA_MENU_SHA256,
                "scan_id": dvwa["scan_id"], "scan_status": dvwa["scan_status"],
                "scan_requests": dvwa["scan_requests"],
            },
            "juice_shop": {
                "unit": "Docker-enabled challenges newly solved on the native scoreboard",
                "found": juice["found"], "total": juice["total"],
                "percent": round(100 * juice["found"] / juice["total"], 2),
                "catalog_total": juice["catalog_total"],
                "docker_disabled": juice["docker_disabled"],
                "image_id": juice["image_id"],
                "scan_id": juice["scan_id"], "scan_status": juice["scan_status"],
                "scan_requests": juice["scan_requests"],
            },
            "seven_app_scan": seven,
            "seven_app_note": "Verified finding counts are scan evidence, not challenge completion scores. Four applications lack a validated full challenge denominator; WebWolf is a helper application.",
        }
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n")
        print("Sanitized summary:", args.json_out)


if __name__ == "__main__":
    main()
