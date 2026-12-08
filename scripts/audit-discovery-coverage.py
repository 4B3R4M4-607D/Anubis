#!/usr/bin/env python3
"""Summarize discovery evidence from every scan in an expanded lab benchmark.

Only aggregate counts leave the local artifact directory. The result is an
observed-coverage audit, not recall: the labs have no labelled route inventory.
"""

import argparse
import collections
import json
from pathlib import Path


def scan_entries(manifest):
    for number, run in enumerate(manifest["runs"], 1):
        for group in ("seven_app_evidence", "vampi_evidence"):
            for entry in run[group]:
                yield number, entry["service"], entry["scan_id"]


def audit(manifest, artifact_root):
    index = collections.defaultdict(list)
    for path in artifact_root.rglob("result.json"):
        if path.parent.parent.name == "artifacts":
            index[path.parent.name].append(path)
    observations = []
    for run, service, scan_id in scan_entries(manifest):
        paths = index[scan_id]
        if len(paths) != 1:
            raise ValueError(f"{service} run {run}: expected one artifact for {scan_id}, found {len(paths)}")
        result = json.loads(paths[0].read_text())
        if result.get("id") != scan_id:
            raise ValueError(f"{service} run {run}: artifact ID mismatch")
        surfaces = result.get("surfaces", [])
        endpoints = result.get("endpoints", [])
        stages = result.get("requests_by_stage", {})
        if sum(stages.values()) != result["requests"]:
            raise ValueError(f"{service} run {run}: request stage totals do not match")
        observations.append({
            "run": run,
            "service": service,
            "scan_id": scan_id,
            "status": result["status"],
            "requests": result["requests"],
            "requests_by_stage": dict(sorted(stages.items())),
            "visited_get_urls": len(result.get("visited_get_urls", [])),
            "endpoints": len(endpoints),
            "endpoint_sources": dict(sorted(collections.Counter(e.get("source", "unknown") for e in endpoints).items())),
            "surfaces": len(surfaces),
            "eligible_surfaces": sum(bool(s.get("eligible")) for s in surfaces),
            "issue_stages": dict(sorted(collections.Counter(i.get("stage", "unknown") for i in result.get("issues", [])).items())),
        })
    expected = manifest["lab_count"] * len(manifest["runs"])
    if len(observations) != expected:
        raise ValueError(f"expected {expected} observations, found {len(observations)}")
    return {
        "schema_version": 1,
        "measurement": "observed discovery only; no labelled route inventory or recall denominator",
        "lab_count": manifest["lab_count"],
        "run_count": len(manifest["runs"]),
        "observations": observations,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=Path("benchmarks/expanded-homelab-2026-12-08.json"))
    parser.add_argument("--artifacts", type=Path, default=Path("anubis-data/training"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = audit(json.loads(args.manifest.read_text()), args.artifacts)
    payload = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(payload)
    else:
        print(payload, end="")


if __name__ == "__main__":
    main()
