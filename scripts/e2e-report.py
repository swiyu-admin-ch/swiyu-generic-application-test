#!/usr/bin/env python3
"""Combine the reports of all E2E groups of a CI run."""

import argparse
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


XRAY_REPORT = "TEST-junit-jupiter.xml"
COUNTERS = ("tests", "skipped", "failures", "errors")


def seconds(suite):
    """JUnit reports write 1234.5 seconds as "1,234.5"."""
    return float(suite.get("time").replace(",", ""))


def merge_xray(files, output):
    """Write one Xray JUnit report with the test cases of every group."""
    suites = [ET.parse(file).getroot() for file in files]
    merged = suites[0]
    for suite in suites[1:]:
        cases = merged.findall("testcase")
        position = list(merged).index(cases[-1]) + 1 if cases else len(merged)
        for case in reversed(suite.findall("testcase")):
            merged.insert(position, case)
    for counter in COUNTERS:
        merged.set(counter, str(sum(int(suite.get(counter)) for suite in suites)))
    merged.set("time", str(round(sum(seconds(suite) for suite in suites), 3)))
    ET.ElementTree(merged).write(output, encoding="utf-8", xml_declaration=True)
    return int(merged.get("tests"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reports", type=Path, required=True, help="directory with one sub-directory per group")
    parser.add_argument("--groups", type=int, required=True, help="number of groups that must have a report")
    parser.add_argument("--xray-output", type=Path, required=True, help="combined Xray JUnit report to write")
    args = parser.parse_args()

    xray = sorted(args.reports.rglob(XRAY_REPORT))
    if xray:
        print(f"Combined Xray report: {merge_xray(xray, args.xray_output)} tests from {len(xray)} groups")
    if len(xray) != args.groups:
        print(f"::error title=Incomplete E2E report::{len(xray)} of {args.groups} groups have an Xray report")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
