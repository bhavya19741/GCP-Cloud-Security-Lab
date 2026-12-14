
import json
import argparse
from pathlib import Path

RISKY_ROLES = {
    "roles/owner": "Critical",
    "roles/editor": "High"
}

PUBLIC_MEMBERS = {
    "allUsers",
    "allAuthenticatedUsers"
}


def audit_iam_policy(policy):
    findings = []

    bindings = policy.get("bindings", [])

    for binding in bindings:
        role = binding.get("role", "unknown")
        members = binding.get("members", [])

        if role in RISKY_ROLES:
            findings.append({
                "severity": RISKY_ROLES[role],
                "issue": "Broad IAM role",
                "role": role,
                "members": members
            })

        for member in members:
            if member in PUBLIC_MEMBERS:
                findings.append({
                    "severity": "Critical",
                    "issue": "Public access detected",
                    "role": role,
                    "members": [member]
                })

    return findings


def main():
    parser = argparse.ArgumentParser(
        description="Offline Google Cloud IAM policy auditor"
    )

    parser.add_argument(
        "file",
        help="Path to exported IAM policy JSON"
    )

    args = parser.parse_args()

    try:
        with open(args.file, "r", encoding="utf-8") as file:
            policy = json.load(file)

        if not isinstance(policy, dict):
            raise ValueError("IAM policy must be a JSON object.")

        findings = audit_iam_policy(policy)

        print("\n===== GCP IAM SECURITY AUDIT =====")
        print("Total findings:", len(findings))

        if not findings:
            print("No configured risk patterns detected.")

        for index, finding in enumerate(findings, start=1):
            print(f"\nFinding #{index}")
            print("Severity:", finding["severity"])
            print("Issue:", finding["issue"])
            print("Role:", finding["role"])
            print("Members:", ", ".join(finding["members"]))

        report = {
            "total_findings": len(findings),
            "findings": findings
        }

        Path("iam_audit_report.json").write_text(
            json.dumps(report, indent=4),
            encoding="utf-8"
        )

        print("\nReport saved: iam_audit_report.json")

    except FileNotFoundError:
        print("Error: Policy file not found.")

    except json.JSONDecodeError:
        print("Error: Invalid JSON file.")

    except ValueError as error:
        print("Error:", error)


if __name__ == "__main__":
    main()
