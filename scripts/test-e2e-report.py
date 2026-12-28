#!/usr/bin/env python3
"""Verify that the combined E2E report keeps every result of every group."""

import contextlib
import importlib.util
import io
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock


spec = importlib.util.spec_from_file_location("e2e_report", Path(__file__).with_name("e2e-report.py"))
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)

GROUP_1 = """<testsuite name="JUnit Jupiter" tests="2" skipped="0" failures="1" errors="0" time="12.5">
<properties><property name="basedir" value="/group1"/></properties>
<testcase classname="a.FirstTest" name="passes" time="1"><properties>
<property name="test_key" value="EIDOMNI-1"/></properties></testcase>
<testcase classname="a.FirstTest" name="fails" time="2"><failure message="boom"/></testcase>
<system-out>unique-id</system-out></testsuite>"""
GROUP_2 = """<testsuite name="JUnit Jupiter" tests="1" skipped="1" failures="0" errors="0" time="1,003">
<testcase classname="b.SecondTest" name="skipped" time="0"><skipped/></testcase></testsuite>"""


class E2eReportTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def write(self, path, content):
        file = self.root / "reports" / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(content, encoding="utf-8")

    def run_main(self, *arguments):
        output = self.root / "xray.xml"
        console = io.StringIO()
        command = ["e2e-report.py", "--reports", str(self.root / "reports"), "--xray-output", str(output), *arguments]
        with mock.patch.object(sys, "argv", command), contextlib.redirect_stdout(console):
            status = report.main()
        return status, ET.parse(output).getroot() if output.exists() else None, console.getvalue()

    def test_all_groups_are_combined_into_one_xray_report(self):
        self.write("e2e-group-1/target/TEST-junit-jupiter.xml", GROUP_1)
        self.write("e2e-group-2/target/TEST-junit-jupiter.xml", GROUP_2)
        status, suite, _ = self.run_main("--groups", "2")
        self.assertEqual(0, status)
        self.assertEqual(("3", "1", "1", "0", "1015.5"),
                         tuple(suite.get(name) for name in ("tests", "skipped", "failures", "errors", "time")))
        self.assertEqual(["passes", "fails", "skipped"], [case.get("name") for case in suite.findall("testcase")])
        self.assertEqual("EIDOMNI-1", suite.find("testcase/properties/property[@name='test_key']").get("value"))
        self.assertEqual("boom", suite.find("testcase/failure").get("message"))

    def test_missing_group_fails_but_keeps_the_available_results(self):
        self.write("e2e-group-1/target/TEST-junit-jupiter.xml", GROUP_1)
        status, suite, console = self.run_main("--groups", "2")
        self.assertEqual(1, status)
        self.assertEqual("2", suite.get("tests"))
        self.assertIn("1 of 2 groups", console)

    def test_no_report_at_all_fails(self):
        (self.root / "reports").mkdir()
        status, suite, _ = self.run_main("--groups", "2")
        self.assertEqual(1, status)
        self.assertIsNone(suite)


if __name__ == "__main__":
    unittest.main()
