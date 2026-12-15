
import json
import argparse


SENSITIVE_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB"
}


def port_allowed(port, ranges):
    if not ranges:
        return True

    for value in ranges:
        value = str(value)

        if "-" in value:
            start, end = map(int, value.split("-"))

            if start <= port <= end:
                return True

        elif int(value) == port:
            return True

    return False


def audit_firewalls(rules):
    findings = []

    for rule in rules:
        name = rule.get("name", "Unknown")
        direction = rule.get("direction", "INGRESS")
        sources = rule.get("sourceRanges", [])
        allowed = rule.get("allowed", [])

        if rule.get("disabled", False):
            continue

        if direction != "INGRESS" or not allowed:
            continue

        # Ingress defaults to any IPv4 source only when no selector is set.
        implicit_ipv4 = not (
            sources or rule.get("sourceTags") or rule.get("sourceServiceAccounts")
        )
        public_access = (
            implicit_ipv4 or "0.0.0.0/0" in sources
            or "::/0" in sources
        )

        if public_access:
            for entry in allowed:
                protocol = entry.get("IPProtocol", "").lower()
                ports = entry.get("ports", [])

                if protocol == "all":
                    findings.append({
                        "severity": "Critical",
                        "rule": name,
                        "issue": "All inbound protocols publicly allowed",
                        "recommendation": "Restrict protocols and source ranges"
                    })

                elif protocol in ["tcp", "6"]:
                    if not ports or "0-65535" in ports:
                        findings.append({
                            "severity": "Critical",
                            "rule": name,
                            "issue": "All TCP ports publicly allowed",
                            "recommendation": "Allow only required ports"
                        })

                    else:
                        for port, service in SENSITIVE_PORTS.items():
                            if port_allowed(port, ports):
                                findings.append({
                                    "severity": "High",
                                    "rule": name,
                                    "issue": f"Public {service} access",
                                    "port": port,
                                    "recommendation": "Restrict trusted source ranges"
                                })

        if not rule.get("logConfig", {}).get("enable", False):
            findings.append({
                "severity": "Medium",
                "rule": name,
                "issue": "Firewall logging disabled",
                "recommendation": "Review and enable firewall logging"
            })

    return {
        "total_rules_analyzed": len(rules),
        "total_findings": len(findings),
        "findings": findings
    }


def main():
    parser = argparse.ArgumentParser(
        description="GCP Firewall Security Auditor"
    )

    parser.add_argument(
        "file",
        help="Firewall rules JSON file"
    )

    args = parser.parse_args()

    with open(args.file, "r", encoding="utf-8") as file:
        rules = json.load(file)

    report = audit_firewalls(rules)

    print("\n===== GCP FIREWALL SECURITY AUDIT =====")
    print("Total rules analyzed:", report["total_rules_analyzed"])
    print("Total findings:", report["total_findings"])

    for index, finding in enumerate(report["findings"], 1):
        print(f"\nFinding #{index}")

        for key, value in finding.items():
            print(f"{key.capitalize()}: {value}")

    with open(
        "firewall_audit_report.json",
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(report, file, indent=4)

    print("\nReport saved: firewall_audit_report.json")


if __name__ == "__main__":
    main()

