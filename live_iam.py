"""Read one project IAM policy and print aggregate counts only."""
import argparse
from collections import Counter
import json
import re

from iam_auditor import audit_iam_policy


def adc_session():
    import google.auth
    from google.auth.transport.requests import AuthorizedSession

    credentials, _ = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloud-platform.read-only"]
    )
    return AuthorizedSession(credentials)


def summarize(project, session_factory=adc_session):
    if not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", project):
        raise ValueError("Expected a standard project ID")
    url = f"https://cloudresourcemanager.googleapis.com/v1/projects/{project}:getIamPolicy"
    with session_factory() as session:
        response = session.post(
            url, json={"options": {"requestedPolicyVersion": 3}},
            timeout=15, allow_redirects=False,
        )
        if response.status_code != 200:
            raise RuntimeError(f"Policy read failed (HTTP {response.status_code})")
        policy = response.json()
    if not isinstance(policy, dict) or not isinstance(policy.get("bindings", []), list):
        raise ValueError("Invalid policy")
    for binding in policy.get("bindings", []):
        if not isinstance(binding, dict):
            raise ValueError("Invalid binding")
        role = binding.get("role")
        members = binding.get("members")
        if not isinstance(role, str) or not role.strip():
            raise ValueError("Missing role")
        if not isinstance(members, list) or not members or not all(
            isinstance(member, str) and member.strip() for member in members
        ):
            raise ValueError("Invalid member list")
    findings = audit_iam_policy(policy)
    return dict(Counter(finding["severity"] for finding in findings))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project_id")
    args = parser.parse_args()
    try:
        counts = summarize(args.project_id)
    except Exception:
        parser.exit(1, "IAM read failed. Check project ID, ADC, connectivity and permission.\n")
    print(json.dumps({"findings_by_severity": counts}, sort_keys=True))
