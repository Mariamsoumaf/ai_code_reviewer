"""AI Code Reviewer: finds security problems and copy-paste in Python code
written by AI assistants, without running it (static analysis).

Usage:
    python code_reviewer.py <file.py>

Exit codes: 0 = no issues, 1 = issues found, 2 = the file could not be read.
"""

import ast
import re
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

EXIT_NO_ISSUES = 0
EXIT_ISSUES_FOUND = 1
EXIT_ERROR = 2
SEPARATOR_WIDTH = 60
SECURITY_CATEGORY = "SECURITY"
SECRET_NAME_PATTERN = re.compile(
    r"(password|passwd|pwd|secret|api_?key|token)", re.IGNORECASE)
SQL_KEYWORDS = ("SELECT", "INSERT", "UPDATE", "DELETE", "DROP")
MIN_DUPLICATE_LINES = 5
COMMENT_PREFIX = "#"
PYTHON_EXTENSION = ".py"


def create_default_reviewer():
    return CodeReviewer([SecurityDetector(), DuplicateDetector()])


def main(arguments):
    if len(arguments) != 1:
        print("Usage: python code_reviewer.py <file.py>")
        return EXIT_ERROR
    try:
        source_file = SourceFile.from_path(arguments[0])
    except ReviewError as error:
        print(f"Error: {error}")
        return EXIT_ERROR

    findings = create_default_reviewer().review(source_file)
    print(ReportFormatter().format(source_file.name, findings))
    return EXIT_ISSUES_FOUND if findings else EXIT_NO_ISSUES


class Severity(Enum):
    HIGH = 1
    MEDIUM = 2
    LOW = 3


@dataclass(frozen=True)
class Finding:
    category: str
    severity: Severity
    line: int
    message: str


class ReviewError(Exception):
    """Base class for every expected error in the reviewer."""


class SourceFileNotFoundError(ReviewError):
    def __init__(self, path):
        super().__init__(f"File not found: {path}")
        self.path = path


class NotAPythonFileError(ReviewError):
    def __init__(self, path):
        super().__init__(f"Not a Python file (expected .py): {path}")
        self.path = path


class InvalidPythonSourceError(ReviewError):
    def __init__(self, source_name, line_number):
        super().__init__(
            f"{source_name} is not valid Python "
            f"(syntax error on line {line_number})")
        self.line_number = line_number


class SourceFile:
    def __init__(self, text, name="<text>"):
        self._name = name
        self._lines = text.splitlines()
        self._tree = self._parse(text)

    @classmethod
    def from_path(cls, path):
        file_path = Path(path)
        if not file_path.is_file():
            raise SourceFileNotFoundError(file_path)
        if file_path.suffix != PYTHON_EXTENSION:
            raise NotAPythonFileError(file_path)
        return cls(file_path.read_text(encoding="utf-8"), str(file_path))

    @property
    def name(self):
        return self._name

    def lines(self):
        return list(self._lines)

    def nodes(self):
        return ast.walk(self._tree)

    def _parse(self, text):
        try:
            return ast.parse(text)
        except SyntaxError as error:
            raise InvalidPythonSourceError(self._name, error.lineno) from error


class Detector(ABC):
    @abstractmethod
    def find_issues(self, source_file):
        """Return a list of Findings (an empty list when the code is fine)."""


class CodeReviewer:
    def __init__(self, detectors):
        self._detectors = list(detectors)

    def review(self, source_file):
        findings = [finding
                    for detector in self._detectors
                    for finding in detector.find_issues(source_file)]
        return sorted(findings, key=most_serious_first)


class ReportFormatter:
    def format(self, source_name, findings):
        lines = [f"AI Code Review: {source_name}", "=" * SEPARATOR_WIDTH]
        lines += [self._format_finding(finding) for finding in findings]
        lines += ["-" * SEPARATOR_WIDTH, self._summarize(findings)]
        return "\n".join(lines)

    def _format_finding(self, finding):
        return (f"[{finding.severity.name:<6}] {finding.category:<9} "
                f"line {finding.line:>3}: {finding.message}")

    def _summarize(self, findings):
        if not findings:
            return "No issues found ✅"
        counts = [f"{self._count(findings, severity)} {severity.name.lower()}"
                  for severity in Severity]
        return f"Summary: {', '.join(counts)} ({len(findings)} total)"

    def _count(self, findings, severity):
        return sum(1 for finding in findings if finding.severity == severity)


def most_serious_first(finding):
    return finding.severity.value, finding.line


class SecurityDetector(Detector):
    def __init__(self, rules=None):
        self._rules = rules if rules is not None else all_security_rules()

    def find_issues(self, source_file):
        findings = []
        for node in source_file.nodes():
            for rule in self._rules:
                findings.extend(rule.inspect(node))
        return remove_repeats(findings)


class SecurityRule(ABC):
    severity = Severity.HIGH

    def inspect(self, node):
        if self.matches(node):
            return [Finding(SECURITY_CATEGORY, self.severity, node.lineno,
                            self.describe(node))]
        return []

    @abstractmethod
    def matches(self, node):
        """Return True when the node breaks this rule."""

    @abstractmethod
    def describe(self, node):
        """Explain the problem and the safer alternative."""


class ForbiddenCallRule(SecurityRule):
    """A rule that only checks the name of the called function."""
    forbidden_calls = set()

    def matches(self, node):
        return (isinstance(node, ast.Call)
                and dotted_name(node.func) in self.forbidden_calls)


class CodeExecutionRule(ForbiddenCallRule):
    forbidden_calls = {"eval", "exec"}

    def describe(self, node):
        return (f"{dotted_name(node.func)}() runs any code it receives: "
                "parse the input explicitly instead")


class HardcodedSecretRule(SecurityRule):
    def matches(self, node):
        if isinstance(node, ast.Assign):
            return any(self._is_secret(target, node.value)
                       for target in node.targets)
        if isinstance(node, ast.keyword):
            return self._is_secret_name(node.arg) and is_text(node.value)
        return False

    def describe(self, node):
        return ("secret written inside the code: "
                "load it from an environment variable")

    def _is_secret(self, target, assigned_value):
        return (self._is_secret_name(dotted_name(target))
                and is_text(assigned_value))

    def _is_secret_name(self, name):
        return bool(name) and bool(SECRET_NAME_PATTERN.search(name))


class SqlInjectionRule(SecurityRule):
    def matches(self, node):
        if isinstance(node, (ast.BinOp, ast.JoinedStr)):
            return self._mixes_sql_with_variables(node)
        return self._is_formatted_sql_call(node)

    def describe(self, node):
        return ("SQL query built from strings (SQL injection): "
                "use a parameterized query with ? placeholders")

    def _mixes_sql_with_variables(self, node):
        parts = list(ast.walk(node))
        has_sql_text = any(starts_with_sql(part) for part in parts)
        has_variable = any(isinstance(part, (ast.Name, ast.Attribute,
                                             ast.Call, ast.FormattedValue))
                           for part in parts)
        return has_sql_text and has_variable

    def _is_formatted_sql_call(self, node):
        return (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "format"
                and starts_with_sql(node.func.value))


class ShellInjectionRule(SecurityRule):
    def matches(self, node):
        if not isinstance(node, ast.Call):
            return False
        return dotted_name(node.func) == "os.system" or self._uses_shell(node)

    def describe(self, node):
        return ("command runs through the shell (command injection): "
                "pass a list of arguments without shell=True")

    def _uses_shell(self, call):
        return any(keyword.arg == "shell" and is_true(keyword.value)
                   for keyword in call.keywords)


class UnsafeDeserializationRule(ForbiddenCallRule):
    severity = Severity.MEDIUM
    forbidden_calls = {"pickle.load", "pickle.loads", "marshal.loads"}

    def describe(self, node):
        return (f"{dotted_name(node.func)}() can run hidden code from the "
                "data: use json for untrusted data")


class WeakHashRule(ForbiddenCallRule):
    severity = Severity.MEDIUM
    forbidden_calls = {"hashlib.md5", "hashlib.sha1"}

    def describe(self, node):
        return (f"{dotted_name(node.func)} is too weak for passwords: "
                "use hashlib.pbkdf2_hmac with a salt")


def all_security_rules():
    return [CodeExecutionRule(), HardcodedSecretRule(), SqlInjectionRule(),
            ShellInjectionRule(), UnsafeDeserializationRule(),
            WeakHashRule()]


def dotted_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        owner = dotted_name(node.value)
        return f"{owner}.{node.attr}" if owner else node.attr
    return ""


def is_text(node):
    return (isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and node.value != "")


def is_true(node):
    return isinstance(node, ast.Constant) and node.value is True


def starts_with_sql(node):
    if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
        return False
    return node.value.strip().upper().startswith(SQL_KEYWORDS)


def remove_repeats(findings):
    return list(dict.fromkeys(findings))


@dataclass(frozen=True)
class CodeLine:
    number: int
    text: str


class DuplicateDetector(Detector):
    def __init__(self, min_lines=MIN_DUPLICATE_LINES):
        self._min_lines = min_lines

    def find_issues(self, source_file):
        code_lines = self._meaningful_lines(source_file)
        first_positions = {}
        findings = []
        position = 0
        while position <= len(code_lines) - self._min_lines:
            block = self._block_at(code_lines, position)
            original = first_positions.setdefault(block, position)
            if self._is_separate_copy(original, position):
                length = self._copy_length(code_lines, original, position)
                findings.append(self._finding(
                    code_lines[original:original + length],
                    code_lines[position:position + length]))
                position += length
            else:
                position += 1
        return findings

    def _meaningful_lines(self, source_file):
        code_lines = []
        for number, text in enumerate(source_file.lines(), start=1):
            stripped = text.strip()
            if stripped and not stripped.startswith(COMMENT_PREFIX):
                code_lines.append(CodeLine(number, stripped))
        return code_lines

    def _block_at(self, code_lines, position):
        block = code_lines[position:position + self._min_lines]
        return tuple(code_line.text for code_line in block)

    def _is_separate_copy(self, original, position):
        return original + self._min_lines <= position

    def _copy_length(self, code_lines, original, position):
        length = self._min_lines
        while (position + length < len(code_lines)
               and original + length < position
               and code_lines[original + length].text
               == code_lines[position + length].text):
            length += 1
        return length

    def _finding(self, original_block, copied_block):
        copy_start = copied_block[0].number
        message = (f"lines {copy_start}-{copied_block[-1].number} repeat "
                   f"lines {original_block[0].number}-"
                   f"{original_block[-1].number}: "
                   "move them into one shared function")
        return Finding("DUPLICATE", Severity.LOW, copy_start, message)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
