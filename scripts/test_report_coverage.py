"""Regression tests for the CI coverage summary and changed-line threshold."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import report_coverage as coverage


class CoverageReport(unittest.TestCase):
    def test_diff_counts_only_new_side_and_ignores_header_text_inside_hunks(self):
        diff = """diff --git a/scripts/a.py b/scripts/a.py
--- a/scripts/a.py
+++ b/scripts/a.py
@@ -1 +2,3 @@
+++ b/scripts/unrelated.py
@@ -20,2 +24,0 @@
@@ -30 +32 @@
diff --git a/scripts/gone.py b/scripts/gone.py
--- a/scripts/gone.py
+++ /dev/null
@@ -1 +0,0 @@
"""
        ranges = coverage.changed_ranges(diff)
        self.assertEqual(set(ranges), {"scripts/a.py"})
        self.assertEqual([n for span in ranges["scripts/a.py"] for n in span], [2, 3, 4, 32])

    def test_invalid_or_unusable_reports_fail(self):
        for report in ("", "DA:1,1", "SF:/absolute\nDA:1,1", "SF:scripts/../outside\nDA:1,1",
                       "SF:scripts/file|link\nDA:1,1", "SF:scripts/file.py\nend_of_record\nDA:1,0"):
            with self.subTest(report=report), self.assertRaises(ValueError):
                coverage.read_lcov(report)

    def test_no_changed_executable_lines(self):
        files = coverage.read_lcov("SF:scripts/sample.py\nDA:9,0")
        summary, passed = coverage.summarize({"Python": files}, {})
        self.assertTrue(passed)
        self.assertIn("N/A", summary)
        self.assertIn("0/1 (0.00%)", summary)

    def test_exact_threshold_and_failure_with_cross_language_reports(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(coverage, "OUTPUT", Path(directory)):
            folder = coverage.OUTPUT
            rust = folder / "rust.lcov"
            rust.write_text("SF:crates\\lib.rs\nDA:1,0\nDA:2,0\nend_of_record\n"
                            "SF:crates\\lib.rs\nDA:1,1\nDA:1,0\n", encoding="utf-8")
            python = folder / "python.lcov"
            python.write_text("SF:scripts\\a.py\nDA:1,1\nDA:2,3\nDA:4,1\nDA:5,0\n", encoding="utf-8")
            diff = folder / "changes.diff"
            diff.write_text("+++ b/crates/lib.rs\n@@ -0,0 +1,2 @@\n"
                            "diff --git a/scripts/a.py b/scripts/a.py\n+++ b/scripts/a.py\n"
                            "@@ -0,0 +1,4 @@\n", encoding="utf-8")
            self.assertEqual(coverage.main(), 0)
            self.assertIn("SF:crates/lib.rs", rust.read_text(encoding="utf-8"))
            summary = folder / "summary.md"
            self.assertIn("4/5 (80.00%)", summary.read_text(encoding="utf-8"))
            with diff.open("a", encoding="utf-8") as output:
                output.write("@@ -10 +5 @@\n")
            self.assertEqual(coverage.main(), 1)
            self.assertIn("4/6 (66.67%)", summary.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
