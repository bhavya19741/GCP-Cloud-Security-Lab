import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import report_generator as report


class DashboardTests(unittest.TestCase):
    def test_explicit_empty_report(self):
        self.assertEqual(report.validated_findings({"findings": [], "total_findings": 0}, "test"), [])

    def test_missing_or_inconsistent_counts(self):
        for data in [{}, {"total_findings": 1, "findings": []},
                     {"total_findings": False, "findings": []}]:
            with self.assertRaises(ValueError):
                report.validated_findings(data, "test")

    def test_bad_row_preserves_previous_output(self):
        with TemporaryDirectory() as folder, patch.object(report, "BASE_DIR", Path(folder)):
            output = Path(folder) / "security_assessment_report.html"
            output.write_text("previous")
            data = {"total_findings": 1, "findings": [{"issue": "example", "severity": "typo"}]}
            (Path(folder) / "iam_audit_report.json").write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                report.generate_report()
            self.assertEqual(output.read_text(), "previous")

    def test_escaped_evidence_and_partial_report_warning(self):
        with TemporaryDirectory() as folder, patch.object(report, "BASE_DIR", Path(folder)):
            row = {"issue": "policy", "severity": "High", "name": "<example>"}
            data = {"total_findings": 1, "findings": [row]}
            (Path(folder) / "iam_audit_report.json").write_text(json.dumps(data))
            report.generate_report()
            html = (Path(folder) / "security_assessment_report.html").read_text(encoding="utf-8")
            self.assertIn("&lt;example&gt;", html)
            self.assertIn("storage_audit_report.json", html)

class CoverageTests(unittest.TestCase):
    def test_missing_inputs_preserve_existing_file(self):
        with TemporaryDirectory() as folder, patch.object(report, "BASE_DIR", Path(folder)):
            output = Path(folder) / "security_assessment_report.html"
            output.write_text("previous")
            with self.assertRaises(ValueError):
                report.generate_report()
            (Path(folder) / "iam_audit_report.json").write_text('{"total_findings":0,"findings":[]}')
            with self.assertRaises(ValueError):
                report.generate_report(require_all=True)
            self.assertEqual(output.read_text(), "previous")

class PublicationTests(unittest.TestCase):
    def test_failed_replace_preserves_dashboard(self):
        with TemporaryDirectory() as folder, patch.object(report, "BASE_DIR", Path(folder)):
            root = Path(folder)
            output = root / "security_assessment_report.html"
            output.write_text("original")
            (root / "iam_audit_report.json").write_text('{"total_findings":0,"findings":[]}')
            before = set(root.iterdir())
            with patch.object(Path, "replace", side_effect=PermissionError), self.assertRaises(PermissionError):
                report.generate_report()
            self.assertEqual(output.read_text(), "original")
            self.assertEqual(set(root.iterdir()), before)

class AmbiguousEvidence(unittest.TestCase):
    def test_duplicate_severity(self):
        with TemporaryDirectory() as folder, patch.object(report, "BASE_DIR", Path(folder)):
            source = Path(folder) / "iam_audit_report.json"
            source.write_text('{"total_findings":1,"findings":[{"issue":"example",'
                              '"severity":"Critical","severity":"Low"}]}')
            with self.assertRaisesRegex(ValueError, "Duplicate field"):
                report.generate_report()
            self.assertFalse((Path(folder) / "security_assessment_report.html").exists())

class EvidenceNumbers(unittest.TestCase):
    def test_invalid_values_do_not_publish(self):
        with TemporaryDirectory() as folder, patch.object(report, "BASE_DIR", Path(folder)):
            path = Path(folder) / "iam_audit_report.json"
            for token in ("NaN", "Infinity", "-Infinity", "1e999"):
                path.write_text('{"findings":[],"total_findings":0,"metric":' + token + '}')
                with self.assertRaisesRegex(ValueError, "Non-finite"):
                    report.generate_report()
            self.assertFalse((Path(folder) / "security_assessment_report.html").exists())

class RedactionTests(unittest.TestCase):
    def test_no_custom_fields_in_html(self):
        with TemporaryDirectory() as folder, patch.object(report, "BASE_DIR", Path(folder)):
            row = {"severity": "High", "issue": "private-issue", "members": ["private-user"],
                   "recommendation": "private-advice"}
            data = {"findings": [row], "total_findings": 1}
            (Path(folder) / "iam_audit_report.json").write_text(json.dumps(data))
            report.generate_report(redact=True)
            html = (Path(folder) / "security_assessment_report.html").read_text(encoding="utf-8")
            self.assertNotIn("private-", html)
            self.assertIn("Finding details withheld", html)
            self.assertIn("High", html)
