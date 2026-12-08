#!/usr/bin/env python3
"""Regression tests for the release benchmark's evidence and budget gates."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location(
    "distribution_gate", Path(__file__).with_name("check-distribution-benchmark.py"))
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


class DistributionGateTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.summary = self.root / "summary.json"
        self.rows = []
        for name, _ in gate.TARGETS:
            scan_id = name + "-scan"
            findings = []
            records = []
            for index, (title, path, parameter) in enumerate(sorted(gate.EXPECTED[name])):
                finding_id, evidence_id = f"finding-{index}", f"evidence-{index}"
                findings.append({"id": finding_id, "evidence_id": evidence_id,
                                 "status": "verified", "title": title,
                                 "url": f"http://127.0.0.1:{gate.PORTS[name]}{path}", "parameter": parameter})
                records.append({"id": evidence_id, "finding_id": finding_id})
            result = {"id": scan_id, "status": "partial", "findings": findings,
                      "evidence_records": records, "issues": [{"stage": "coverage"}],
                      "duration_ns": 4_000_000_000,
                      "endpoints": [{"url": f"http://127.0.0.1:{gate.PORTS[name]}" + gate.SEED_PATHS[name],
                                     "status_code": 200}],
                      "request_limit": 500, "requests": 3,
                      "requests_by_stage": {"crawl": 1, "verify": 2}}
            artifact = self.root / name / "artifacts" / scan_id / "result.json"
            artifact.parent.mkdir(parents=True)
            artifact.write_text(json.dumps(result))
            self.rows.append({"service": name, "scan_id": scan_id, "status": "partial",
                              "seed_reached": True, "requests": 3,
                              "requests_by_stage": result["requests_by_stage"],
                              "resource_metrics": {"wall_seconds": 5.0}})
        self.summary.write_text(json.dumps(self.rows))

    def result(self, name):
        path = self.root / name / "artifacts" / (name + "-scan") / "result.json"
        return path, json.loads(path.read_text())

    def save(self, path, data):
        path.write_text(json.dumps(data))

    def test_reviewed_evidence_passes(self):
        failures, _, _ = gate.check_run(self.summary)
        self.assertEqual(failures, [])

    def test_duplicate_does_not_satisfy_quota(self):
        path, result = self.result("dvwa")
        result["findings"][1]["title"] = result["findings"][0]["title"]
        result["findings"][1]["url"] = result["findings"][0]["url"]
        result["findings"][1]["parameter"] = result["findings"][0]["parameter"]
        self.save(path, result)
        failures, _, _ = gate.check_run(self.summary)
        self.assertTrue(any("duplicate verified" in item for item in failures))
        self.assertTrue(any("reviewed findings missing" in item for item in failures))

    def test_unreviewed_finding_and_broken_evidence_fail(self):
        path, result = self.result("juice-shop")
        result["findings"][0]["title"] = "unreviewed claim"
        result["findings"][0]["evidence_id"] = "missing"
        self.save(path, result)
        failures, _, _ = gate.check_run(self.summary)
        self.assertTrue(any("unreviewed verified" in item for item in failures))
        self.assertTrue(any("matching evidence" in item for item in failures))

    def test_budget_and_duration_fail(self):
        path, result = self.result("webwolf")
        result["requests"] = 501
        self.save(path, result)
        failures, _, _ = gate.check_run(self.summary)
        self.assertTrue(any("request budget" in item for item in failures))
        self.rows[0]["resource_metrics"]["wall_seconds"] = float("nan")
        self.save(self.summary, self.rows)
        with self.assertRaisesRegex(ValueError, "invalid wall time"):
            gate.check_run(self.summary)

    def test_seed_claim_requires_endpoint_evidence(self):
        path, result = self.result("dvwa")
        result["endpoints"][0]["status_code"] = 403
        self.save(path, result)
        failures, _, _ = gate.check_run(self.summary)
        self.assertTrue(any("seed did not return HTTP 200" in item for item in failures))

    def test_origin_mismatch_fails(self):
        path, result = self.result("dvwa")
        result["endpoints"][0]["url"] = "http://127.0.0.1:38101/vulnerabilities/xss_r/"
        result["findings"][0]["url"] = result["findings"][0]["url"].replace(":38102", ":38101")
        self.save(path, result)
        failures, _, _ = gate.check_run(self.summary)
        self.assertTrue(any("seed did not return HTTP 200" in item for item in failures))
        self.assertTrue(any("outside expected lab origin" in item for item in failures))

    def test_process_time_must_cover_scan_duration(self):
        path, result = self.result("webgoat")
        result["duration_ns"] = 6_000_000_000
        self.save(path, result)
        failures, _, _ = gate.check_run(self.summary)
        self.assertTrue(any("scan duration exceeds" in item for item in failures))


if __name__ == "__main__":
    unittest.main()
