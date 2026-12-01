"""Unit tests for the AI Code Reviewer (Clean Code, Chapter 9).

Each security rule is tested with unsafe code (must be found) and safe code
(must be ignored). The learning tests at the end check how Python's ast
module behaves (Chapter 8: Boundaries).

Run:  python -m unittest -v
"""

import ast
import tempfile
import textwrap
import unittest
from pathlib import Path

from code_reviewer import (CodeExecutionRule, CodeReviewer, Detector,
                           DuplicateDetector, Finding, HardcodedSecretRule,
                           InvalidPythonSourceError, NotAPythonFileError,
                           ReportFormatter, SecurityDetector, Severity,
                           ShellInjectionRule, SourceFile,
                           SourceFileNotFoundError, SqlInjectionRule,
                           UnsafeDeserializationRule, WeakHashRule,
                           create_default_reviewer)

HERE = Path(__file__).parent


def source_from(code):
    return SourceFile(textwrap.dedent(code))


def lines_found_by(rule, code):
    findings = SecurityDetector([rule]).find_issues(source_from(code))
    return [finding.line for finding in findings]


class CodeExecutionRuleTest(unittest.TestCase):
    def test_finds_eval(self):
        self.assertEqual(lines_found_by(CodeExecutionRule(), "eval(text)"),
                         [1])

    def test_finds_exec(self):
        self.assertEqual(lines_found_by(CodeExecutionRule(), "exec(text)"),
                         [1])

    def test_ignores_safe_conversion(self):
        self.assertEqual(lines_found_by(CodeExecutionRule(), "float(text)"),
                         [])


class HardcodedSecretRuleTest(unittest.TestCase):
    def test_finds_password_in_variable(self):
        code = 'DB_PASSWORD = "admin123"'
        self.assertEqual(lines_found_by(HardcodedSecretRule(), code), [1])

    def test_finds_api_key_in_keyword_argument(self):
        code = 'connect(api_key="sk-12345")'
        self.assertEqual(lines_found_by(HardcodedSecretRule(), code), [1])

    def test_ignores_secret_read_from_environment(self):
        code = 'DB_PASSWORD = os.environ["DB_PASSWORD"]'
        self.assertEqual(lines_found_by(HardcodedSecretRule(), code), [])

    def test_ignores_normal_text(self):
        code = 'title = "Welcome"'
        self.assertEqual(lines_found_by(HardcodedSecretRule(), code), [])


class SqlInjectionRuleTest(unittest.TestCase):
    def test_finds_concatenated_query(self):
        code = 'query = "SELECT * FROM users WHERE name = " + name'
        self.assertEqual(lines_found_by(SqlInjectionRule(), code), [1])

    def test_finds_f_string_query(self):
        code = 'run(f"DELETE FROM users WHERE id = {user_id}")'
        self.assertEqual(lines_found_by(SqlInjectionRule(), code), [1])

    def test_finds_format_query(self):
        code = 'run("UPDATE users SET name = {}".format(name))'
        self.assertEqual(lines_found_by(SqlInjectionRule(), code), [1])

    def test_ignores_parameterized_query(self):
        code = 'run("SELECT * FROM users WHERE name = ?", (name,))'
        self.assertEqual(lines_found_by(SqlInjectionRule(), code), [])

    def test_ignores_text_that_is_not_sql(self):
        code = 'greeting = "Hello " + name'
        self.assertEqual(lines_found_by(SqlInjectionRule(), code), [])


class ShellInjectionRuleTest(unittest.TestCase):
    def test_finds_shell_true(self):
        code = 'subprocess.run("ls " + folder, shell=True)'
        self.assertEqual(lines_found_by(ShellInjectionRule(), code), [1])

    def test_finds_os_system(self):
        code = 'os.system("rm " + name)'
        self.assertEqual(lines_found_by(ShellInjectionRule(), code), [1])

    def test_ignores_argument_list(self):
        code = 'subprocess.run(["ls", folder])'
        self.assertEqual(lines_found_by(ShellInjectionRule(), code), [])


class UnsafeDeserializationRuleTest(unittest.TestCase):
    def test_finds_pickle_load_with_medium_severity(self):
        source_file = source_from("data = pickle.load(file)")
        rule = UnsafeDeserializationRule()
        findings = SecurityDetector([rule]).find_issues(source_file)
        self.assertEqual(findings[0].severity, Severity.MEDIUM)

    def test_ignores_json_load(self):
        code = "data = json.load(file)"
        self.assertEqual(
            lines_found_by(UnsafeDeserializationRule(), code), [])


class WeakHashRuleTest(unittest.TestCase):
    def test_finds_md5_hash(self):
        code = "digest = hashlib.md5(text).hexdigest()"
        self.assertEqual(lines_found_by(WeakHashRule(), code), [1])

    def test_ignores_pbkdf2_hash(self):
        code = 'digest = hashlib.pbkdf2_hmac("sha256", text, salt, 1000)'
        self.assertEqual(lines_found_by(WeakHashRule(), code), [])


class SecurityDetectorTest(unittest.TestCase):
    def test_reports_one_finding_for_a_long_concatenation(self):
        code = 'query = "SELECT * FROM t WHERE a = " + first + " AND " + last'
        self.assertEqual(lines_found_by(SqlInjectionRule(), code), [1])


FIVE_LINE_BLOCK = ("total = 0\n"
                   "count = 0\n"
                   "for price in prices:\n"
                   "    total += price\n"
                   "    count += 1\n")


class DuplicateDetectorTest(unittest.TestCase):
    def setUp(self):
        self.detector = DuplicateDetector()

    def test_finds_block_copied_twice(self):
        code = FIVE_LINE_BLOCK + "print(total)\n" + FIVE_LINE_BLOCK
        findings = self.detector.find_issues(source_from(code))
        self.assertEqual(len(findings), 1)

    def test_reports_line_where_copy_starts(self):
        code = FIVE_LINE_BLOCK + "print(total)\n" + FIVE_LINE_BLOCK
        finding = self.detector.find_issues(source_from(code))[0]
        self.assertEqual(finding.line, 7)

    def test_ignores_blocks_shorter_than_minimum(self):
        short_block = "first = 1\nsecond = 2\nthird = 3\nfourth = 4\n"
        code = short_block + "print(first)\n" + short_block
        self.assertEqual(self.detector.find_issues(source_from(code)), [])

    def test_ignores_blank_lines_and_comments_inside_copy(self):
        changed_copy = FIVE_LINE_BLOCK.replace(
            "count = 0\n", "count = 0\n\n# start the loop\n")
        code = FIVE_LINE_BLOCK + "print(total)\n" + changed_copy
        self.assertEqual(len(self.detector.find_issues(source_from(code))), 1)

    def test_code_without_copies_has_no_findings(self):
        self.assertEqual(
            self.detector.find_issues(source_from(FIVE_LINE_BLOCK)), [])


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
        source_file = SourceFile.from_path(HERE / "ai_generated_login.py")
        findings = create_default_reviewer().review(source_file)
        self.assertEqual(len(findings), 10)

    def test_reviewer_finds_no_issues_in_its_own_code(self):
        source_file = SourceFile.from_path(HERE / "code_reviewer.py")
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


class AstLearningTest(unittest.TestCase):
    def test_parse_keeps_line_numbers(self):
        tree = ast.parse("first = 1\nsecond = 2\n")
        second_assignment = tree.body[1]
        self.assertEqual(second_assignment.lineno, 2)

    def test_keyword_arguments_have_line_numbers(self):
        call = ast.parse("run('ls', shell=True)").body[0].value
        keyword = call.keywords[0]
        self.assertEqual((keyword.arg, keyword.lineno), ("shell", 1))

    def test_f_string_becomes_joined_str(self):
        expression = ast.parse("f'SELECT {name}'").body[0].value
        self.assertIsInstance(expression, ast.JoinedStr)

    def test_invalid_code_raises_syntax_error_with_line(self):
        with self.assertRaises(SyntaxError) as context:
            ast.parse("good = 1\nbad = (\n")
        self.assertIsNotNone(context.exception.lineno)


if __name__ == "__main__":
    unittest.main()
