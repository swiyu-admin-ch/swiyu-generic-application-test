#!/usr/bin/env python3
"""Combine the reports of all E2E groups of a CI run."""

import argparse
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


XRAY_REPORT = "TEST-junit-jupiter.xml"
COUNTERS = ("tests", "skipped", "failures", "errors")
SLOWEST = 15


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


def class_durations(reports):
    """(seconds, class, group, tests) of every test class, slowest first."""
    durations = []
    for file in reports.rglob("surefire-reports/TEST-*.xml"):
        suite = ET.parse(file).getroot()
        group = file.relative_to(reports).parts[0].rsplit("-", 1)[-1]
        durations.append((seconds(suite), suite.get("name").rsplit(".", 1)[-1], group, int(suite.get("tests"))))
    return sorted(durations, key=lambda entry: (-entry[0], entry[1]))


def duration_summary(durations):
    """Markdown for the job summary: the balance of the groups and the slowest classes."""
    lines = ["## E2E test duration", "", "| Group | Classes | Duration |", "| --- | --- | --- |"]
    for group in sorted({entry[2] for entry in durations}):
        times = [entry[0] for entry in durations if entry[2] == group]
        lines.append(f"| {group} | {len(times)} | {minutes(sum(times))} |")
    lines.append(f"| All | {len(durations)} | {minutes(sum(entry[0] for entry in durations))} |")
    lines += ["", f"### {min(SLOWEST, len(durations))} slowest test classes", "",
              "| Test class | Group | Tests | Duration |", "| --- | --- | --- | --- |"]
    lines += [f"| {name} | {group} | {tests} | {minutes(time)} |"
              for time, name, group, tests in durations[:SLOWEST]]
    return "\n".join(lines) + "\n"


def minutes(time):
    return f"{int(time) // 60} min {int(time) % 60:02d} s"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reports", type=Path, required=True, help="directory with one sub-directory per group")
    parser.add_argument("--groups", type=int, required=True, help="number of groups that must have a report")
    parser.add_argument("--xray-output", type=Path, required=True, help="combined Xray JUnit report to write")
    parser.add_argument("--summary", type=Path, help="Markdown file to append the durations to")
    parser.add_argument("--durations-output", type=Path, help="file to write the new lines of scripts/e2e-class-durations.txt to")
    args = parser.parse_args()

    durations = class_durations(args.reports)
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as summary:
            summary.write(duration_summary(durations))
    if args.durations_output:
        args.durations_output.write_text(
            "".join(f"{max(1, round(time))} {name}\n" for time, name, _, _ in durations), encoding="utf-8")
    xray = sorted(args.reports.rglob(XRAY_REPORT))
    if xray:
        print(f"Combined Xray report: {merge_xray(xray, args.xray_output)} tests from {len(xray)} groups")
    if len(xray) != args.groups:
        print(f"::error title=Incomplete E2E report::{len(xray)} of {args.groups} groups have an Xray report")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
