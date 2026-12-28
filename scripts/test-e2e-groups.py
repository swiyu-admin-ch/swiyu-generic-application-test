#!/usr/bin/env python3
"""Verify that the E2E groups never lose or repeat a test class."""

import importlib.util
import unittest
from pathlib import Path


spec = importlib.util.spec_from_file_location("e2e_groups", Path(__file__).with_name("e2e-groups.py"))
groups = importlib.util.module_from_spec(spec)
spec.loader.exec_module(groups)


class E2eGroupsTest(unittest.TestCase):
    def test_every_class_of_the_suite_is_in_exactly_one_group(self):
        expected = {file.relative_to(groups.TEST_SOURCES).as_posix()
                    for file in groups.TEST_SOURCES.rglob("*.java")
                    if file.name.endswith(("Test.java", "Tests.java", "TestCase.java")) or file.name.startswith("Test")}
        for count in (1, 2, 4, 7):
            selected = [name for group in groups.split(groups.test_classes(), groups.read_durations(), count)
                        for name in group]
            self.assertEqual(len(selected), len(set(selected)))
            self.assertEqual(expected, set(selected))

    def test_longest_group_is_as_short_as_possible(self):
        durations = {"A": 5, "B": 5, "C": 1, "D": 1, "E": 8}
        self.assertEqual([["A.java", "B.java"], ["C.java", "D.java", "E.java"]],
                         groups.split([f"{name}.java" for name in "ABCDE"], durations, 2))

    def test_class_without_a_known_duration_is_still_selected(self):
        self.assertEqual([["Known.java"], ["BrandNewTest.java"]],
                         groups.split(["Known.java", "BrandNewTest.java"], {"Known": 3}, 2))

    def test_more_groups_than_classes_is_rejected(self):
        with self.assertRaises(ValueError):
            groups.split(["OnlyTest.java"], {}, 2)

    def test_environment_is_read_from_the_class_annotations(self):
        source = """
            @UseIssuers({IssuerVariant.STRICT, IssuerVariant.DEFAULT})
            @UseVerifiers(
                    VerifierVariant.CACHED)
            """.replace("            ", "") + "class SomeTest extends BaseTest {\n    @UseIssuers(IssuerVariant.HSM)\n"
        self.assertEqual(("DEFAULT,STRICT", "CACHED"), groups.environment(source))
        self.assertEqual(("DEFAULT", "DEFAULT"), groups.environment("class SomeTest extends BaseTest {\n"))

    def test_durations_only_name_existing_classes(self):
        existing = {Path(name).stem for name in groups.test_classes()}
        self.assertEqual(set(), set(groups.read_durations()) - existing)


if __name__ == "__main__":
    unittest.main()
