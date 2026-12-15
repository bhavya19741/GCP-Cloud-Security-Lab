

import json
import argparse


def audit_storage(data):
    findings = []

    bucket = data.get("name", "Unknown Bucket")
    config = data.get("iamConfiguration", {})

    # Prevention can override a binding without removing it from the policy.
    enforced = config.get("publicAccessPrevention") == "enforced"
    for binding in data.get("iamPolicy", {}).get("bindings", []):
        for member in binding.get("members", []):
            if member in ["allUsers", "allAuthenticatedUsers"]:
                findings.append({
                    "severity": "Medium" if enforced else "Critical",
                    "issue": (
                        "Public binding blocked by bucket-level prevention"
                        if enforced else "Public IAM access detected"
                    ),
                    "role": binding.get("role"),
                    "member": member
                })

    # Check Public Access Prevention
    if not enforced:
        findings.append({
            "severity": "High",
            "issue": "Public Access Prevention not enforced at bucket level",
            "recommendation": "Review and enforce Public Access Prevention"
        })

    # Check Uniform Bucket-Level Access
    if not config.get("uniformBucketLevelAccess", {}).get("enabled", False):
        findings.append({
            "severity": "Medium",
            "issue": "Uniform Bucket-Level Access not enabled",
            "recommendation": "Enable Uniform Bucket-Level Access"
        })

    return {
        "bucket": bucket,
        "total_findings": len(findings),
        "findings": findings
    }


def main():
    parser = argparse.ArgumentParser(
        description="GCP Cloud Storage Security Auditor"
    )
    parser.add_argument("file", help="Bucket configuration JSON file")
    args = parser.parse_args()

    with open(args.file, "r", encoding="utf-8") as file:
        data = json.load(file)

    report = audit_storage(data)

    print("\n===== GCP STORAGE SECURITY AUDIT =====")
    print("Bucket:", report["bucket"])
    print("Total findings:", report["total_findings"])

    for index, finding in enumerate(report["findings"], 1):
        print(f"\nFinding #{index}")

        for key, value in finding.items():
            print(f"{key.capitalize()}: {value}")

    with open("storage_audit_report.json", "w") as file:
        json.dump(report, file, indent=4)

    print("\nReport saved: storage_audit_report.json")


if __name__ == "__main__":
    main()
