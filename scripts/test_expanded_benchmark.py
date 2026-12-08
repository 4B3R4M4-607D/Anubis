#!/usr/bin/env python3
"""Regression checks for the expanded API-pair benchmark contract."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("expanded", Path(__file__).with_name("benchmark-expanded.py"))
expanded = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(expanded)


class ExpandedBenchmarkTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.rows = []
        for name, port, mode in (("vampi-vulnerable", 38109, 1), ("vampi-safe", 38110, 0)):
            scan_id = name + "-id"
            base = f"http://127.0.0.1:{port}"
            endpoints = [{"url": base + path, "status_code": 200} for path in
                         ("/openapi.json", "/users/v1", "/users/v1/_debug")]
            surfaces = [{"url": base + "/users/v1", "method": "GET", "source": "openapi"}
                        for _ in range(5)]
            result = {"id": scan_id, "status": "partial", "request_limit": 250,
                      "requests": 15, "duration_ns": 1_500_000_000,
                      "endpoints": endpoints, "surfaces": surfaces, "findings": []}
            artifact = self.root / name / "artifacts" / scan_id / "result.json"
            artifact.parent.mkdir(parents=True)
            artifact.write_text(json.dumps(result))
            self.rows.append({"service": name, "scan_id": scan_id, "status": "partial",
                              "mode": mode, "login_enumeration_control": bool(mode),
                              "image_digest": expanded.IMAGE_DIGEST,
                              "image_id": "sha256:synthetic-vampi-image",
                              "openapi_surfaces": 5, "verified": 0, "potential": 0,
                              "endpoints": len(endpoints), "requests": 15,
                              "login_enumeration_detected": False,
                              "object_access_control": bool(mode), "object_access_detected": False,
                              "wall_seconds": 2.0})
        self.summary = self.root / "summary.json"
        self.summary.write_text(json.dumps(self.rows))

    def test_valid_pair(self):
        self.assertEqual(len(expanded.vampi_check(self.summary)), 2)

    def test_setup_get_is_rejected(self):
        artifact = self.root / "vampi-safe" / "artifacts" / "vampi-safe-id" / "result.json"
        result = json.loads(artifact.read_text())
        result["endpoints"].append({"url": "http://127.0.0.1:38110/createdb", "status_code": 200})
        artifact.write_text(json.dumps(result))
        with self.assertRaisesRegex(ValueError, "state-change control"):
            expanded.vampi_check(self.summary)

    def test_mode_control_is_rejected(self):
        self.rows[0]["login_enumeration_control"] = False
        self.summary.write_text(json.dumps(self.rows))
        with self.assertRaisesRegex(ValueError, "mode control"):
            expanded.vampi_check(self.summary)

    def test_process_wall_must_cover_scan(self):
        self.rows[0]["wall_seconds"] = 0.1
        self.summary.write_text(json.dumps(self.rows))
        with self.assertRaisesRegex(ValueError, "inconsistent timing"):
            expanded.vampi_check(self.summary)

    def test_object_finding_claim_requires_artifact(self):
        self.rows[0]["object_access_detected"] = True
        self.summary.write_text(json.dumps(self.rows))
        with self.assertRaisesRegex(ValueError, "object access result mismatch"):
            expanded.vampi_check(self.summary)


if __name__ == "__main__":
    unittest.main()
