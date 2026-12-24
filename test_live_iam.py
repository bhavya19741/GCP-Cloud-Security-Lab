import unittest
from unittest.mock import MagicMock

from live_iam import summarize


class PolicyReadTests(unittest.TestCase):
    def setUp(self):
        self.factory = MagicMock()
        self.post = self.factory.return_value.__enter__.return_value.post
        self.response = self.post.return_value
        self.response.status_code = 200

    def test_request_and_summary(self):
        self.response.json.return_value = {"bindings": [
            {"role": "roles/editor", "members": ["user:demo@example.org"]},
            {"role": "roles/viewer", "members": ["allUsers"]},
        ]}
        self.assertEqual(summarize("lab-demo", self.factory), {"High": 1, "Critical": 1})
        self.post.assert_called_once_with(
            "https://cloudresourcemanager.googleapis.com/v1/projects/lab-demo:getIamPolicy",
            json={"options": {"requestedPolicyVersion": 3}},
            timeout=15, allow_redirects=False,
        )

    def test_denial_and_redirect_are_not_clean_reports(self):
        for code in (403, 302):
            self.response.status_code = code
            with self.assertRaises(RuntimeError):
                summarize("lab-demo", self.factory)
        self.response.json.assert_not_called()

    def test_invalid_project_never_loads_credentials(self):
        with self.assertRaises(ValueError):
            summarize("lab-demo/other", self.factory)
        self.factory.assert_not_called()

    def test_malformed_bindings(self):
        self.response.json.return_value = {"bindings": None}
        with self.assertRaises(ValueError):
            summarize("lab-demo", self.factory)

    def test_reject_incomplete_policy_entries(self):
        for entry in [None, {}, {"role": "roles/viewer", "members": "allUsers"},
                      {"role": "roles/viewer", "members": [""]},
                      {"role": "roles/viewer", "members": [42]},
                      {"members": ["allUsers"]}]:
            with self.subTest(entry=entry):
                self.response.json.return_value = {"bindings": [entry]}
                with self.assertRaises(ValueError):
                    summarize("lab-demo", self.factory)

    def test_empty_policy_is_valid(self):
        self.response.json.return_value = {"version": 1}
        self.assertEqual(summarize("lab-demo", self.factory), {})

    def test_duplicate_response_keys(self):
        import json
        raw = '{"bindings":[{"role":"roles/owner"}],"bindings":[]}'
        self.response.json.side_effect = lambda **kwargs: json.loads(raw, **kwargs)
        with self.assertRaises(ValueError):
            summarize("lab-demo", self.factory)

    def test_error_envelope_is_not_an_empty_policy(self):
        self.response.json.return_value = {"error": {"message": "private detail"}}
        with self.assertRaisesRegex(ValueError, "^Unexpected IAM error response$"):
            summarize("lab-demo", self.factory)

    def test_unrecognized_success_body(self):
        for body in ({}, {"binding": []}, {"version": True}, {"version": "3"}, {"version": 2}):
            self.response.json.return_value = body
            with self.assertRaises(ValueError):
                summarize("lab-demo", self.factory)
        self.response.json.return_value = {"bindings": [], "version": 3}
        self.assertEqual(summarize("lab-demo", self.factory), {})
