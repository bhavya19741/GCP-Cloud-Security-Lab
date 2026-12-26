
import json
import argparse
from tempfile import NamedTemporaryFile
from pathlib import Path

RISKY_ROLES = {
    "roles/owner": "Critical",
    "roles/editor": "High",
    "roles/resourcemanager.projectIamAdmin": "High",
    "roles/iam.serviceAccountTokenCreator": "High"
}

PUBLIC_MEMBERS = {
    "allUsers",
    "allAuthenticatedUsers"
}


def audit_iam_policy(policy):
    if not isinstance(policy, dict) or not isinstance(policy.get("bindings", []), list):
        raise ValueError("Invalid policy")
    if "version" in policy and (type(policy["version"]) is not int or policy["version"] not in (0, 1, 3)):
        raise ValueError("Unsupported IAM version")
    for binding in policy.get("bindings", []):
        if not isinstance(binding, dict):
            raise ValueError("Invalid binding")
        role = binding.get("role")
        members = binding.get("members")
        if not isinstance(role, str) or not role.strip() or not role.isprintable() or role != role.strip():
            raise ValueError("Missing role")
        if not isinstance(members, list) or not members or not all(
            isinstance(member, str) and member.isprintable() and member.strip() and member == member.strip() for member in members
        ):
            raise ValueError("Invalid member list")
    findings = []
    configs = policy.get("auditConfigs", [])
    if not isinstance(configs, list):
        raise ValueError("Invalid audit configuration")
    for config in configs:
        logs = config.get("auditLogConfigs", []) if isinstance(config, dict) else None
        if not isinstance(logs, list):
            raise ValueError("Invalid log configuration")
        for log in logs:
            exempt = log.get("exemptedMembers", []) if isinstance(log, dict) else None
            if not isinstance(exempt, list) or not all(
                isinstance(member, str) and member.strip() for member in exempt
            ):
                raise ValueError("Invalid audit exemptions")
            if exempt:
                findings.append({"severity": "Medium", "issue": "Audit logging exemptions",
                                 "exempt_count": len(set(exempt))})

    bindings = policy.get("bindings", [])

    for binding in bindings:
        role = binding.get("role", "unknown")
        members = binding.get("members", [])

        conditional = "condition" in binding
        if conditional:
            condition = binding["condition"]
            if (not isinstance(condition, dict) or not isinstance(condition.get("expression"), str)
                    or not condition["expression"].strip()):
                raise ValueError("Invalid IAM condition")

        if role in RISKY_ROLES:
            label = {
                "roles/resourcemanager.projectIamAdmin": "Project IAM administration",
                "roles/iam.serviceAccountTokenCreator": "Service account token creation",
            }.get(role, "Broad IAM role")
            findings.append({
                "severity": RISKY_ROLES[role],
                "issue": "Conditional " + label.lower() if conditional else label,
                "role": role,
                "members": members
            })

        for member in members:
            if member in PUBLIC_MEMBERS:
                findings.append({
                    "severity": "Critical",
                    "issue": "Conditional public grant" if conditional else "Public access detected",
                    "role": role,
                    "members": [member]
                })

    return findings


def reject_constant(token):
    raise ValueError("Nonstandard JSON constant")


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Ambiguous IAM policy")
    return fields


def write_report(report, output):
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=output.parent,
                                delete=False) as handle:
            temporary = Path(handle.name)
            json.dump(report, handle, indent=4)
        temporary.replace(output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(
        description="Offline Google Cloud IAM policy auditor"
    )

    parser.add_argument(
        "file",
        help="Path to exported IAM policy JSON"
    )

    parser.add_argument("--summary", action="store_true",
                        help="Print severity counts without writing a report")
    levels = ("Critical", "High", "Medium", "Low")
    parser.add_argument("--fail-on", choices=levels, help="Exit 1 at or above this severity")
    args = parser.parse_args()

    try:
        with open(args.file, "r", encoding="utf-8") as file:
            policy = json.load(file, object_pairs_hook=unique_fields, parse_constant=reject_constant)

        if (not isinstance(policy, dict) or "error" in policy or
                not {"bindings", "version", "etag", "auditConfigs"}.intersection(policy)):
            raise ValueError("IAM policy must be a JSON object.")

        findings = audit_iam_policy(policy)
        status = int(bool(args.fail_on) and any(
            levels.index(row["severity"]) <= levels.index(args.fail_on) for row in findings
        ))
        if args.summary:
            counts = {level: sum(row["severity"] == level for row in findings)
                      for level in ("Critical", "High", "Medium", "Low")}
            print(json.dumps(counts))
            return status

        print("\n===== GCP IAM SECURITY AUDIT =====")
        print("Total findings:", len(findings))

        if not findings:
            print("No configured risk patterns detected.")

        for index, finding in enumerate(findings, start=1):
            print(f"\nFinding #{index}")
            print("Severity:", finding["severity"])
            print("Issue:", finding["issue"])
            if "exempt_count" in finding:
                print("Exempt principals:", finding["exempt_count"])
                continue
            print("Role:", finding["role"])
            print("Members:", ", ".join(finding["members"]))

        report = {
            "total_findings": len(findings),
            "findings": findings
        }

        write_report(report, Path("iam_audit_report.json"))

        print("\nReport saved: iam_audit_report.json")
        return status

    except (OSError, ValueError, RecursionError):
        parser.exit(2, "Unable to read a valid IAM policy or save the report.\n")


if __name__ == "__main__":
    raise SystemExit(main())
