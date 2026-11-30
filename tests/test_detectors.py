"""Tests for the security rules and the duplicate detector.

Each security rule is tested with unsafe code (must be found) and safe code
(must be ignored).
"""

import textwrap
import unittest

from reviewer.duplicates import DuplicateDetector
from reviewer.models import Severity
from reviewer.security import (CodeExecutionRule, HardcodedSecretRule,
                               SecurityDetector, ShellInjectionRule,
                               SqlInjectionRule, UnsafeDeserializationRule,
                               WeakHashRule)
from reviewer.source_file import SourceFile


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


if __name__ == "__main__":
    unittest.main()
