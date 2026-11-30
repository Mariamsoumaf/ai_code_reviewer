"""Runs the detectors, orders the findings, and formats the report."""

from abc import ABC, abstractmethod

from reviewer.models import Severity

SEPARATOR_WIDTH = 60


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
