
import json
import argparse
from collections import Counter


SUSPICIOUS_METHODS = {
    "SetIamPolicy": ("High", "IAM policy modification"),
    "CreateServiceAccountKey": ("High", "Service account key creation"),
    "compute.firewalls.insert": ("High", "Firewall rule creation"),
    "storage.buckets.delete": ("High", "Storage bucket deletion"),
    "UpdateSink": ("High", "Logging sink modification"),
    "DeleteSink": ("High", "Logging sink deletion")
}


def analyze_logs(logs):
    findings = []
    denied_events = Counter()

    for log in logs:
        payload = log.get("protoPayload", {})
        method = payload.get("methodName", "")
        principal = payload.get(
            "authenticationInfo", {}
        ).get("principalEmail", "Unknown")

        ip = payload.get(
            "requestMetadata", {}
        ).get("callerIp", "Unknown")

        timestamp = log.get("timestamp", "Unknown")
        status = payload.get("status", {}).get("code", 0)

        for keyword, details in SUSPICIOUS_METHODS.items():
            if method.lower().endswith(keyword.lower()):
                findings.append({
                    "severity": details[0],
                    "issue": details[1],
                    "method": method,
                    "principal": principal,
                    "source_ip": ip,
                    "timestamp": timestamp,
                    "status_code": status
                })
                break

        if status == 7:
            denied_events[principal] += 1

    for principal, count in denied_events.items():
        if count >= 3:
            findings.append({
                "severity": "Medium",
                "issue": "Repeated permission-denied events",
                "principal": principal,
                "event_count": count
            })

    return {
        "total_logs_analyzed": len(logs),
        "total_findings": len(findings),
        "findings": findings
    }


def main():
    parser = argparse.ArgumentParser(
        description="GCP Cloud Audit Log Analyzer"
    )

    parser.add_argument("file", help="Audit log JSON file")
    args = parser.parse_args()

    with open(args.file, "r", encoding="utf-8") as file:
        logs = json.load(file)

    report = analyze_logs(logs)

    print("\n===== GCP CLOUD AUDIT LOG ANALYSIS =====")
    print("Total logs analyzed:", report["total_logs_analyzed"])
    print("Total findings:", report["total_findings"])

    for index, finding in enumerate(report["findings"], 1):
        print(f"\nFinding #{index}")

        for key, value in finding.items():
            print(f"{key.capitalize()}: {value}")

    with open("audit_log_report.json", "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\nReport saved: audit_log_report.json")


if __name__ == "__main__":
    main()

