#!/usr/bin/env python3
"""Tests for the deliberately restricted public sample report format."""

import importlib.util
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("sample_results", Path(__file__).with_name("sample-results.py"))
results = importlib.util.module_from_spec(spec)
spec.loader.exec_module(results)


class SampleResultsTest(unittest.TestCase):
    def create(self, log, exit_code=0, live=True, trusted=False):
        return results.create_report(log, "2026-12-08T10:00:00Z", 42, exit_code, "5.1.1", "stable", live, trusted)

    def test_report_retains_only_known_milestones(self):
        log = "\n".join(results.STEPS.values()) + "\nAuthorization: Bearer DO_NOT_PUBLISH\n"
        report = self.create(log)
        self.assertEqual("PASS", report["result"])
        self.assertTrue(all(report["steps"].values()))
        self.assertNotIn("DO_NOT_PUBLISH", json.dumps(report))
        self.assertNotIn("DO_NOT_PUBLISH", results.render(report))

    def test_report_handles_failed_startup(self):
        log = results.STEPS["issuer_ready"] + "\nFailed phase: pair/readiness/verifier-service (exit 1)\n"
        report = self.create(log, exit_code=1)
        self.assertEqual("FAIL", report["result"])
        self.assertEqual("readiness/verifier-service", report["failure_phase"])
        self.assertTrue(report["steps"]["issuer_ready"])
        self.assertFalse(report["steps"]["verifier_ready"])

    def test_fixture_run_does_not_claim_status_registry_coverage(self):
        report = self.create("\n".join(results.STEPS.values()), live=False)
        self.assertIsNone(report["steps"]["credential_valid"])
        self.assertIsNone(report["steps"]["status_list_available"])

    def test_rejects_non_schema_data(self):
        report = self.create("\n".join(results.STEPS.values()))
        report["issuer"]["private_key"] = "DO_NOT_PUBLISH"
        with self.assertRaises(ValueError):
            results.validate(report)

    def test_pass_requires_all_applicable_milestones(self):
        with self.assertRaises(ValueError):
            self.create(results.STEPS["issuer_ready"])

    def test_trusted_report_requires_explicit_tp2_evidence(self):
        log = "\n".join([*results.STEPS.values(), *results.TP2_STEPS.values()])
        report = self.create(log, trusted=True)
        self.assertEqual(2, report["schema_version"])
        self.assertEqual("sandbox_tp2", report["registry_mode"])
        self.assertIn("TP2.0: validated", results.render(report))
        self.assertTrue(report["steps"]["tp2_trust_valid"])
        with self.assertRaises(ValueError):
            self.create("\n".join(results.STEPS.values()), trusted=True)

    def test_trusted_failure_does_not_claim_tp2_validation(self):
        report = self.create("\n".join(results.STEPS.values()), exit_code=1, trusted=True)
        self.assertIn("TP2.0: not completed", results.render(report))
        self.assertFalse(report["steps"]["tp2_trust_valid"])

    def test_sandbox_allowlist_diagnostic_is_explicit_in_report(self):
        log = "\n".join([*results.STEPS.values(), *results.TP2_STEPS.values()])
        report = results.create_report(log, "2026-12-08T10:00:00Z", 42, 0, "5.2.0", "5.2.0", True, True, True)
        self.assertEqual("sandbox_tp2_sandbox_hosts", report["registry_mode"])
        self.assertIn("not an unmodified sample result", results.render(report))

    def test_dry_run_never_contacts_github(self):
        report = self.create("\n".join(results.STEPS.values()))
        with patch.object(results.urllib.request, "build_opener") as opener, redirect_stdout(io.StringIO()) as output:
            results.publish(report, dry_run=True)
            opener.assert_not_called()
        self.assertIn("GitHub did not execute the sample tests", output.getvalue())

    def test_publication_sends_only_the_validated_report(self):
        report = self.create("\n".join(results.STEPS.values()))
        with patch.dict(os.environ, {"GH_TOKEN": "test-publishing-token"}), \
                patch.object(results.urllib.request, "build_opener") as opener, redirect_stdout(io.StringIO()):
            request_opener = opener.return_value
            request_opener.open.return_value.__enter__.return_value.status = 204
            results.publish(report)
            request = request_opener.open.call_args.args[0]
            payload = json.loads(request.data)
            self.assertEqual("POST", request.get_method())
            self.assertEqual({"ref", "inputs"}, set(payload))
            self.assertEqual({"report_json"}, set(payload["inputs"]))
            self.assertEqual(report, json.loads(payload["inputs"]["report_json"]))
            self.assertNotIn("test-publishing-token", request.data.decode())

    def test_git_push_selects_only_report_json_paths(self):
        event = {"before": "a" * 40, "after": "b" * 40}
        with patch.object(results.subprocess, "run") as run:
            run.return_value.stdout = "sample-results/test.json\nsample-results/raw.log\nsample-results/private/env.json\n"
            self.assertEqual(["sample-results/test.json"], results.pushed_reports(event))

    def test_git_export_and_push_report_pass_and_failure(self):
        original_dir = Path.cwd()
        with tempfile.TemporaryDirectory() as temp, redirect_stdout(io.StringIO()):
            try:
                os.chdir(temp)
                good = self.create("\n".join(results.STEPS.values()))
                bad = self.create("Failed phase: pair/wallet-flow (exit 1)", exit_code=1)
                Path("pass.json").write_text(json.dumps(good))
                Path("fail.json").write_text(json.dumps(bad))
                results.export_for_git("pass.json")
                results.export_for_git("fail.json")
                paths = ["sample-results/pass-sandbox.json", "sample-results/fail-sandbox.json"]
                with patch.object(results, "pushed_reports", return_value=paths):
                    self.assertEqual(1, results.render_pushed_reports({}, "summary.md"))
                summary = Path("summary.md").read_text()
                self.assertIn("Result: **PASS**", summary)
                self.assertIn("Result: **FAIL**", summary)
            finally:
                os.chdir(original_dir)


if __name__ == "__main__":
    unittest.main()
