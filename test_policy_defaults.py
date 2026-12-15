"""Regression cases for defaults in offline VPC and bucket exports."""
import unittest

from firewall_auditor import audit_firewalls
from storage_auditor import audit_storage


class IngressTests(unittest.TestCase):
    def findings(self, **selectors):
        rule = {
            "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
            "logConfig": {"enable": True},
            **selectors,
        }
        return audit_firewalls([rule])["findings"]

    def test_implicit_source_matches_explicit_any_ipv4(self):
        explicit = self.findings(sourceRanges=["0.0.0.0/0"])
        self.assertEqual(len(explicit), 1)
        self.assertEqual(self.findings(), explicit)

    def test_identity_and_tag_selectors_do_not_default_to_any(self):
        self.assertEqual(self.findings(sourceTags=["internal"]), [])
        self.assertEqual(self.findings(sourceServiceAccounts=["demo@example.org"]), [])

    def test_public_range_still_applies_with_tag(self):
        self.assertEqual(len(self.findings(sourceTags=["internal"], sourceRanges=["::/0"])), 1)

    def test_disabled_and_outbound_rules(self):
        self.assertEqual(self.findings(disabled=True), [])
        self.assertEqual(self.findings(direction="EGRESS"), [])


class StorageTests(unittest.TestCase):
    def findings(self, prevention):
        return audit_storage({
            "iamConfiguration": {
                "publicAccessPrevention": prevention,
                "uniformBucketLevelAccess": {"enabled": True},
            },
            "iamPolicy": {"bindings": [{
                "role": "roles/storage.objectViewer",
                "members": ["allUsers", "allAuthenticatedUsers"],
            }]},
        })["findings"]

    def test_enforced_prevention_leaves_only_dormant_grants(self):
        findings = self.findings("enforced")
        self.assertEqual(len(findings), 2)
        for item in findings:
            self.assertEqual(item["severity"], "Medium")
            self.assertIn("blocked", item["issue"])

    def test_inherited_prevention_requires_review(self):
        findings = self.findings("inherited")
        self.assertEqual([f["severity"] for f in findings], ["Critical", "Critical", "High"])
