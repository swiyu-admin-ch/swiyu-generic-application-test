#!/usr/bin/env python3
"""Split the E2E test classes into groups of similar duration, one group per CI job."""

import argparse
import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TEST_SOURCES = ROOT / "test-wallet-application/src/test/java"
DURATIONS = Path(__file__).with_name("e2e-class-durations.txt")
# The default Surefire selection, so the groups run the same classes as a plain `mvn verify`.
SUREFIRE_DEFAULTS = ("Test*.java", "*Test.java", "*Tests.java", "*TestCase.java")
UNKNOWN_DURATION = 10


def test_classes(sources=TEST_SOURCES):
    """Every class of the default selection, ordered like EnvironmentClassOrderer to keep container reuse."""
    files = {file for pattern in SUREFIRE_DEFAULTS for file in sources.rglob(pattern)}
    return sorted((file.relative_to(sources).as_posix() for file in files),
                  key=lambda name: (*environment((sources / name).read_text(encoding="utf-8")), name))


def environment(source):
    """The issuer and verifier variants a class declares. A wrong value only costs an extra container start."""
    header = re.split(r"^(?:\w+ )*class ", source, maxsplit=1, flags=re.MULTILINE)[0]
    return variants(header, "UseIssuers"), variants(header, "UseVerifiers")


def variants(header, annotation):
    declared = re.search(rf"@{annotation}\((.*?)\)", header, re.DOTALL)
    names = re.findall(r"\b[A-Z][A-Z0-9_]+\b", declared.group(1)) if declared else ["DEFAULT"]
    return ",".join(sorted(names))


def read_durations(file=DURATIONS):
    lines = (line.split("#")[0].split() for line in file.read_text(encoding="utf-8").splitlines())
    return {name: int(seconds) for seconds, name in filter(None, lines)}


def split(classes, durations, count):
    """Cut the ordered classes into consecutive groups so that the longest group is as short as possible."""
    if not 1 <= count <= len(classes):
        raise ValueError(f"Cannot split {len(classes)} classes into {count} groups")
    total = [0]
    for name in classes:
        total.append(total[-1] + durations.get(Path(name).stem, UNKNOWN_DURATION))
    # best[end] = (duration of the longest group, start of each group) for the first `end` classes.
    best = {end: (total[end], [0]) for end in range(1, len(classes) + 1)}
    for size in range(2, count + 1):
        best = {end: min((max(best[start][0], total[end] - total[start]), [*best[start][1], start])
                         for start in range(size - 1, end))
                for end in range(size, len(classes) + 1)}
    starts = best[len(classes)][1]
    return [classes[start:end] for start, end in zip(starts, [*starts[1:], len(classes)])]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--group", type=int, required=True, help="number of the group to select, starting at 1")
    parser.add_argument("--groups", type=int, required=True, help="total number of groups")
    parser.add_argument("--output", type=Path, required=True, help="file to pass to -Dsurefire.includesFile")
    args = parser.parse_args()
    if not 1 <= args.group <= args.groups:
        parser.error("--group must be between 1 and --groups")
    durations = read_durations()
    selected = split(test_classes(), durations, args.groups)[args.group - 1]
    args.output.write_text("\n".join(selected) + "\n", encoding="utf-8")
    seconds = sum(durations.get(Path(name).stem, UNKNOWN_DURATION) for name in selected)
    print(f"Group {args.group} of {args.groups}: {len(selected)} classes, about {seconds // 60} min of tests")
    return 0


if __name__ == "__main__":
    sys.exit(main())
