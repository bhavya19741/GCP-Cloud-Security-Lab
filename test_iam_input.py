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
