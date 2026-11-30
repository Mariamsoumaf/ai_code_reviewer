"""Tests for reading source files, the reviewer, and the report."""

import tempfile
import unittest
from pathlib import Path

from main import create_default_reviewer
from reviewer.code_reviewer import CodeReviewer, Detector, ReportFormatter
from reviewer.models import (Finding, InvalidPythonSourceError,
                             NotAPythonFileError, Severity,
                             SourceFileNotFoundError)
from reviewer.source_file import SourceFile
from tests.test_detectors import source_from

EXAMPLES_FOLDER = Path(__file__).parent.parent / "examples"


class FixedFindingsDetector(Detector):
    """A fake detector, so the reviewer can be tested on its own."""

    def __init__(self, findings):
        self._findings = findings

    def find_issues(self, source_file):
        return self._findings


class CodeReviewerTest(unittest.TestCase):
    def test_puts_most_serious_findings_first(self):
        low = Finding("DUPLICATE", Severity.LOW, 1, "copy")
        high = Finding("SECURITY", Severity.HIGH, 9, "eval")
        reviewer = CodeReviewer([FixedFindingsDetector([low]),
                                 FixedFindingsDetector([high])])
        findings = reviewer.review(source_from("answer = 42"))
        self.assertEqual(findings, [high, low])

    def test_unsafe_example_has_expected_number_of_findings(self):
        source_file = SourceFile.from_path(
            EXAMPLES_FOLDER / "ai_generated_login.py")
        findings = create_default_reviewer().review(source_file)
        self.assertEqual(len(findings), 10)

    def test_fixed_example_has_no_findings(self):
        source_file = SourceFile.from_path(EXAMPLES_FOLDER / "safe_login.py")
        self.assertEqual(create_default_reviewer().review(source_file), [])


class ReportFormatterTest(unittest.TestCase):
    def test_summary_counts_each_severity(self):
        findings = [Finding("SECURITY", Severity.HIGH, 1, "eval"),
                    Finding("SECURITY", Severity.HIGH, 2, "exec"),
                    Finding("DUPLICATE", Severity.LOW, 5, "copy")]
        report = ReportFormatter().format("demo.py", findings)
        self.assertIn("Summary: 2 high, 0 medium, 1 low (3 total)", report)

    def test_clean_report_says_no_issues(self):
        report = ReportFormatter().format("demo.py", [])
        self.assertIn("No issues found", report)


class SourceFileTest(unittest.TestCase):
    def test_keeps_lines_of_valid_code(self):
        source_file = SourceFile("total = 1\nprint(total)\n")
        self.assertEqual(source_file.lines(), ["total = 1", "print(total)"])

    def test_invalid_code_raises_error_with_line_number(self):
        with self.assertRaises(InvalidPythonSourceError) as context:
            SourceFile("total = 1\nprint(total\n")
        self.assertEqual(context.exception.line_number, 2)

    def test_missing_file_raises_not_found(self):
        with self.assertRaises(SourceFileNotFoundError):
            SourceFile.from_path("this_file_does_not_exist.py")

    def test_non_python_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            text_file = Path(folder) / "notes.txt"
            text_file.write_text("hello", encoding="utf-8")
            with self.assertRaises(NotAPythonFileError):
                SourceFile.from_path(text_file)

    def test_reads_python_file_from_disk(self):
        with tempfile.TemporaryDirectory() as folder:
            python_file = Path(folder) / "sample.py"
            python_file.write_text("answer = 42\n", encoding="utf-8")
            source_file = SourceFile.from_path(python_file)
        self.assertEqual(source_file.lines(), ["answer = 42"])


if __name__ == "__main__":
    unittest.main()
