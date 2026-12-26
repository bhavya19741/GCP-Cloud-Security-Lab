import unittest
from iam_auditor import audit_iam_policy


class PolicyInput(unittest.TestCase):
    def test_invalid_members(self):
        for members in ("allUsers", None, [], [False]):
            with self.assertRaises(ValueError):
                audit_iam_policy({"bindings": [{"role": "roles/viewer", "members": members}]})

    def test_valid_public(self):
        binding = {"role": "roles/viewer", "members": ["allUsers"]}
        self.assertEqual(audit_iam_policy({"bindings": [binding]})[0]["severity"], "Critical")


class SummaryTests(unittest.TestCase):
    def test_counts_only(self):
        from unittest.mock import patch, mock_open
        from io import StringIO
        from iam_auditor import main
        import json

        data = {"bindings": [{"role": "roles/editor", "members": ["user:a@example.org"]}]}
        with patch("sys.argv", ["iam_auditor.py", "example", "--summary"]), \
             patch("builtins.open", mock_open(read_data=json.dumps(data))), \
             patch("sys.stdout", new_callable=StringIO) as output, \
             patch("pathlib.Path.write_text") as write:
            main()
            write.assert_not_called()
            self.assertEqual(json.loads(output.getvalue()),
                             {"Critical": 0, "High": 1, "Medium": 0, "Low": 0})

class DuplicateKeys(unittest.TestCase):
    def test_shadowed_bindings_and_members(self):
        import json
        from iam_auditor import unique_fields

        for raw in ['{"bindings":[{}],"bindings":[]}',
                    '{"bindings":[{"members":["allUsers"],"members":[]}]}']:
            with self.assertRaises(ValueError):
                json.loads(raw, object_pairs_hook=unique_fields)

class IdentifierTests(unittest.TestCase):
    def test_padded_grants(self):
        for role, member in [("roles/owner ", "user:a@example.org"),
                             ("roles/viewer", " allUsers")]:
            with self.assertRaises(ValueError):
                audit_iam_policy({"bindings": [{"role": role, "members": [member]}]})

    def test_control_characters(self):
        for role, member in [("roles/\x1b[2Jviewer", "allUsers"),
                             ("roles/editor", "user:a\nfake line")]:
            with self.assertRaises(ValueError):
                audit_iam_policy({"bindings": [{"role": role, "members": [member]}]})

class PublicationTests(unittest.TestCase):
    def test_failed_replace_preserves_report(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        from iam_auditor import write_report
        with TemporaryDirectory() as directory:
            output = Path(directory) / "report.json"
            output.write_text("previous")
            with patch.object(Path, "replace", side_effect=OSError), self.assertRaises(OSError):
                write_report({}, output)
            self.assertEqual(output.read_text(), "previous")
            self.assertEqual(list(output.parent.iterdir()), [output])
            write_report({}, output)
            self.assertEqual(output.read_text(), "{}")

class ExportTests(unittest.TestCase):
    def test_unrelated_export_never_returns_zero_findings(self):
        from unittest.mock import patch, mock_open
        from io import StringIO
        from iam_auditor import main
        for raw in ('{"error":{},"bindings":[]}', '{"binding":[]}', '{}'):
            with patch("sys.argv", ["audit", "fixture", "--summary"]), \
                 patch("builtins.open", mock_open(read_data=raw)), \
                 patch("sys.stdout", new_callable=StringIO) as output, \
                 patch("sys.stderr", new_callable=StringIO), self.assertRaises(SystemExit) as err:
                main()
            self.assertEqual(err.exception.code, 2)
            self.assertEqual(output.getvalue(), "")

class ConditionalTests(unittest.TestCase):
    def test_condition_is_labeled_without_copying_expression(self):
        grant = {"role": "roles/editor", "members": ["allUsers"],
                 "condition": {"expression": "resource.name == 'fixture-only'"}}
        findings = audit_iam_policy({"bindings": [grant]})
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(row["issue"].startswith("Conditional") for row in findings))
        self.assertNotIn("fixture-only", str(findings))
        grant["condition"] = {}
        with self.assertRaises(ValueError):
            audit_iam_policy({"bindings": [grant]})

class SeverityGateTests(unittest.TestCase):
    def test_summary_threshold(self):
        from unittest.mock import patch, mock_open
        from io import StringIO
        from iam_auditor import main
        raw = '{"bindings":[{"role":"roles/editor","members":["user:demo@example.org"]}]}'
        for level, expected in [("Critical", 0), ("High", 1), ("Low", 1)]:
            with patch("sys.argv", ["audit", "fixture", "--summary", "--fail-on", level]), \
                 patch("builtins.open", mock_open(read_data=raw)), \
                 patch("sys.stdout", new_callable=StringIO) as output:
                self.assertEqual(main(), expected)
                self.assertNotIn("demo@", output.getvalue())

class PrivilegedGrantTests(unittest.TestCase):
    def test_privileged_roles_and_viewer_control(self):
        for role in ("roles/iam.serviceAccountTokenCreator", "roles/resourcemanager.projectIamAdmin",
                     "roles/viewer"):
            policy = {"bindings": [{"role": role, "members": ["user:demo@example.org"]}]}
            rows = audit_iam_policy(policy)
            self.assertEqual([row["severity"] for row in rows], [] if role == "roles/viewer" else ["High"])

class ExemptionTests(unittest.TestCase):
    def test_count_only_and_malformed_exemptions(self):
        log = {"logType": "DATA_READ", "exemptedMembers": ["user:a@example.org"] * 2}
        policy = {"auditConfigs": [{"service": "allServices", "auditLogConfigs": [log]}]}
        findings = audit_iam_policy(policy)
        self.assertEqual(findings[0]["exempt_count"], 1)
        self.assertNotIn("example.org", str(findings))
        log["exemptedMembers"] = []
        self.assertEqual(audit_iam_policy(policy), [])
        log["exemptedMembers"] = "invalid"
        with self.assertRaises(ValueError):
            audit_iam_policy(policy)

class ExportVersionTests(unittest.TestCase):
    def test_version_types_and_constants(self):
        from iam_auditor import reject_constant
        import json
        for version in (True, 2, "3", None):
            with self.assertRaises(ValueError):
                audit_iam_policy({"version": version, "bindings": []})
        for version in (0, 1, 3):
            self.assertEqual(audit_iam_policy({"version": version}), [])
        with self.assertRaises(ValueError):
            json.loads('{"bindings":[],"extra":NaN}', parse_constant=reject_constant)
