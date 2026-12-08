#!/usr/bin/env python3
"""Verify the local report format and ensure private diagnostics are not exported."""

import importlib.util
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path


spec = importlib.util.spec_from_file_location("sample_junit_report", Path(__file__).with_name("sample-junit-report.py"))
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)


class SampleJUnitReportTest(unittest.TestCase):
    def create(self, console, exit_code=0, live=True, trusted=False, issuer_tag="5.2.0", verifier_tag="5.2.0"):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "TEST-junit-jupiter.xml"
            status = report.write_report(console, output, "2026-12-08T10:00:00Z", 42, exit_code,
                                         issuer_tag, verifier_tag, live, trusted)
            return status, ET.parse(output).getroot(), output.read_text()

    def test_success_is_one_xray_test_with_image_metadata(self):
        console = "\n".join([*report.STEPS.values(),
                             f"Sample commit: issuer {'a' * 40} (blob {'b' * 40})",
                             f"Image executed: swiyu-issuer-service ghcr.io/swiyu-admin-ch/swiyu-issuer@sha256:{'c' * 64}"])
        status, suite, _ = self.create(console)
        self.assertEqual(0, status)
        self.assertEqual("1", suite.get("tests"))
        self.assertEqual("0", suite.get("failures"))
        self.assertEqual("0", suite.get("errors"))
        case = suite.find("testcase")
        self.assertEqual(report.CLASS_NAME, case.get("classname"))
        self.assertEqual(report.TEST_NAME, case.get("name"))
        self.assertEqual(report.TEST_KEY, case.find("properties/property[@name='test_key']").get("value"))
        self.assertEqual("5.2.0", suite.find("properties/property[@name='sample.issuer.image_tag']").get("value"))
        self.assertEqual("a" * 40, suite.find("properties/property[@name='sample.issuer.sample_commit']").get("value"))
        self.assertEqual("sha256:" + "c" * 64, suite.find("properties/property[@name='sample.issuer.image_digest']").get("value"))

    def test_fixture_mode_does_not_require_live_registry_checks(self):
        console = "\n".join(value for key, value in report.STEPS.items() if key not in report.SANDBOX_ONLY)
        status, suite, _ = self.create(console, live=False)
        self.assertEqual(0, status)
        self.assertIn("Sandbox Status List: N/A", suite.findtext("testcase/system-out"))
        self.assertNotIn("Trust Statement", suite.findtext("testcase/system-out"))

    def test_sample_image_tags_are_read_from_rendered_compose(self):
        console = "\n".join([*report.STEPS.values(),
                             "Image reference: ghcr.io/swiyu-admin-ch/swiyu-issuer:5.1.2",
                             "Image reference: ghcr.io/swiyu-admin-ch/swiyu-verifier:5.2.0"])
        status, suite, _ = self.create(console, issuer_tag="", verifier_tag="")
        self.assertEqual(0, status)
        self.assertEqual("5.1.2", suite.find("properties/property[@name='sample.issuer.image_tag']").get("value"))
        self.assertEqual("5.2.0", suite.find("properties/property[@name='sample.verifier.image_tag']").get("value"))

    def test_unresolved_sample_tag_does_not_prevent_reporting_preflight_failure(self):
        console = "Failed phase: pair/preflight (exit 1)"
        status, suite, _ = self.create(console, exit_code=1, issuer_tag="5.1.2", verifier_tag="")
        self.assertEqual(1, status)
        self.assertEqual("5.1.2", suite.find("properties/property[@name='sample.issuer.image_tag']").get("value"))
        self.assertEqual("Unknown", suite.find("properties/property[@name='sample.verifier.image_tag']").get("value"))
        self.assertIsNotNone(suite.find("testcase/error"))

    def test_report_identity_matches_the_existing_junit_test(self):
        root = Path(__file__).resolve().parents[1]
        source = root / "test-wallet-application/src/test/java" / (report.CLASS_NAME.replace(".", "/") + ".java")
        java = source.read_text()
        self.assertIn(f'key = "{report.TEST_KEY}"', java)
        self.assertIn(f'summary = "{report.TEST_SUMMARY}"', java)
        self.assertIn(f"void {report.TEST_NAME}(", java)

    def test_trusted_mode_requires_all_tp2_checks(self):
        status, suite, _ = self.create("\n".join([*report.STEPS.values(), *report.TP2_STEPS.values()]), trusted=True)
        self.assertEqual(0, status)
        self.assertEqual("sandbox_tp2", suite.find("properties/property[@name='sample.registry_mode']").get("value"))
        self.assertIn("TRUST_PROTOCOL_2_0, no allowlist): PASS", suite.findtext("testcase/system-out"))
        status, suite, _ = self.create("\n".join(report.STEPS.values()), trusted=True)
        self.assertEqual(1, status)
        self.assertIsNotNone(suite.find("testcase/error"))

    def test_failed_startup_is_reported_even_without_maven(self):
        console = report.STEPS["issuer_ready"] + "\nFailed phase: pair/readiness/verifier-service (exit 1)"
        status, suite, _ = self.create(console, exit_code=1)
        self.assertEqual(1, status)
        self.assertEqual("1", suite.get("errors"))
        self.assertIn("readiness/verifier-service", suite.find("testcase/error").get("message"))
        self.assertIn("Verifier readiness: Not completed", suite.findtext("testcase/system-out"))

    def test_failed_journey_keeps_first_causal_phase(self):
        status, suite, _ = self.create("Failed phase: pair/wallet-flow (exit 1)\nFailed phase: pair/cleanup (exit 1)", exit_code=1)
        self.assertEqual(1, status)
        self.assertEqual("1", suite.get("failures"))
        self.assertEqual("0", suite.get("errors"))
        self.assertIn("wallet-flow", suite.find("testcase/failure").get("message"))

    def test_cleanup_error_is_not_a_pass_even_when_all_steps_completed(self):
        console = "\n".join([*report.STEPS.values(), "Failed phase: pair/cleanup (exit 1)"])
        status, suite, _ = self.create(console, exit_code=1)
        self.assertEqual(1, status)
        self.assertIn("cleanup", suite.find("testcase/error").get("message"))

    def test_missing_milestones_cannot_be_reported_as_success(self):
        status, suite, _ = self.create(report.STEPS["issuer_ready"])
        self.assertEqual(1, status)
        self.assertEqual("1", suite.get("errors"))

    def test_private_diagnostics_are_never_exported(self):
        console = "\n".join(["Authorization: Bearer DO_NOT_PUBLISH", "DID: DO_NOT_PUBLISH",
                             "Sample commit: issuer DO_NOT_PUBLISH (blob DO_NOT_PUBLISH)",
                             "Failed phase: pair/wallet-flow (exit 1)", "DO_NOT_PUBLISH"])
        _, suite, xml = self.create(console, exit_code=1)
        self.assertNotIn("DO_NOT_PUBLISH", xml)
        self.assertIsNotNone(suite.find("testcase/failure"))


if __name__ == "__main__":
    unittest.main()
