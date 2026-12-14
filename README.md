
# GCP Cloud Security Lab

![Python](https://img.shields.io/badge/Python-3.x-blue?logo=python)
![Google Cloud](https://img.shields.io/badge/Google-Cloud-4285F4?logo=googlecloud)
![Security](https://img.shields.io/badge/Domain-Cloud%20Security-red)
![License](https://img.shields.io/badge/License-MIT-green)
![Environment](https://img.shields.io/badge/Environment-Offline%20Lab-orange)

## Project Overview

GCP Cloud Security Lab is a Python-based cloud security
assessment framework designed to identify potential
security misconfigurations and suspicious activities
within Google Cloud Platform configurations.

The project demonstrates cloud security auditing,
security monitoring, risk assessment, security
automation and remediation planning.

## Key Features

- IAM permission auditing
- Excessive privilege detection
- Public access detection
- Cloud Storage security assessment
- Cloud Audit Log analysis
- Suspicious activity detection
- VPC Firewall security auditing
- Automated JSON security reports
- Consolidated HTML security dashboard
- Security remediation recommendations

## Project Architecture

```mermaid
flowchart TD
    A[Sample GCP Configuration and Logs]
    A --> B[IAM Security Auditor]
    A --> C[Cloud Storage Auditor]
    A --> D[Cloud Audit Log Analyzer]
    A --> E[Firewall Security Auditor]
    B --> F[JSON Security Reports]
    C --> F
    D --> F
    E --> F
    F --> G[Automated Report Generator]
    G --> H[HTML Security Dashboard]
    H --> I[Security Remediation Guide]
```

## Security Assessment Modules

| Module | Security Controls |
|--------|-------------------|
| IAM Security | Least privilege and public permissions |
| Cloud Storage | Public access and bucket security |
| Audit Logs | Security event detection and monitoring |
| VPC Firewall | Public ports and network exposure |
| Reporting | Consolidated security assessment |
| Remediation | Security hardening recommendations |

## Security Assessment Results

The following results were obtained using synthetic
offline security test datasets.

| Module | Critical | High | Medium | Total |
|--------|----------|------|--------|-------|
| IAM Security | 2 | 1 | 0 | 3 |
| Cloud Storage | 1 | 1 | 1 | 3 |
| Audit Log Analysis | 0 | 5 | 1 | 6 |
| Firewall Security | 1 | 5 | 2 | 8 |
| Total | 4 | 12 | 4 | 20 |

## Repository Structure

```text
GCP-Cloud-Security-Lab/
|
|-- iam_auditor.py
|-- storage_auditor.py
|-- audit_log_analyzer.py
|-- firewall_auditor.py
|-- report_generator.py
|
|-- sample_iam_policy.json
|-- sample_storage_config.json
|-- sample_audit_logs.json
|-- sample_firewall_rules.json
|
|-- iam_audit_report.json
|-- storage_audit_report.json
|-- audit_log_report.json
|-- firewall_audit_report.json
|
|-- security_assessment_report.html
|-- SECURITY_REMEDIATION.md
|-- README.md
|-- LICENSE
```

## Technologies Used

- Python 3
- Google Cloud Platform concepts
- Identity and Access Management
- Cloud Storage
- Cloud Audit Logs
- Virtual Private Cloud
- JSON
- HTML5
- CSS3
- Git and GitHub

## Installation

Clone the repository:

```bash
git clone https://github.com/bhavya19741/GCP-Cloud-Security-Lab.git
cd GCP-Cloud-Security-Lab
```

Python 3 is required.

No external Python libraries are required.

## Usage

### IAM Security Audit

```bash
python iam_auditor.py sample_iam_policy.json
```

### Cloud Storage Security Audit

```bash
python storage_auditor.py sample_storage_config.json
```

### Cloud Audit Log Analysis

```bash
python audit_log_analyzer.py sample_audit_logs.json
```

### Firewall Security Audit

```bash
python firewall_auditor.py sample_firewall_rules.json
```

### Generate Consolidated Security Report

```bash
python report_generator.py
```

Open security_assessment_report.html in a web browser
to view the generated security dashboard.

## Security Dashboard

The generated HTML report includes:

- Executive summary
- Severity classification
- Module-wise security assessment
- Detailed security findings
- Supporting evidence
- Remediation recommendations

## Security Remediation

Detailed remediation recommendations are available in:

[Security Remediation Guide](SECURITY_REMEDIATION.md)

## Security Concepts Demonstrated

- Cloud Security Posture Assessment
- Identity and Access Management
- Principle of Least Privilege
- Cloud Network Security
- Security Misconfiguration Detection
- Security Event Monitoring
- Security Risk Assessment
- Security Automation
- Incident Investigation
- Security Reporting

## Testing Status

- IAM Auditor: Sample test passed
- Storage Auditor: Sample test passed
- Audit Log Analyzer: Sample test passed
- Firewall Auditor: Sample test passed
- Automated unit testing: Planned
- Live GCP validation: Planned

## Limitations

- Uses synthetic offline JSON datasets.
- Does not connect directly to live GCP resources.
- Does not evaluate every effective IAM permission.
- Does not calculate effective firewall reachability.
- Rule-based detections require contextual investigation.
- Severity classifications are illustrative.
- Does not automatically modify cloud resources.

## Future Roadmap

- [ ] Automated unit testing
- [ ] GitHub Actions CI pipeline
- [ ] Live GCP API integration
- [ ] Service account security assessment
- [ ] Cloud Security Command Center integration
- [ ] CIS benchmark mapping
- [ ] Infrastructure-as-Code security scanning
- [ ] Multi-project security assessment
- [ ] Automated remediation workflows

## Author

**Bhavya Kumar**

MCA Cyber Security Student |
Aspiring Cloud Security Engineer

Interests:

- Cloud Security Engineering
- Google Cloud Platform
- Security Automation
- SOC and Threat Detection
- Network Security
- Ethical Hacking

[GitHub](https://github.com/bhavya19741) |
[LinkedIn](https://www.linkedin.com/in/bhavya-kumar-81924b246/)

## Disclaimer

This project is intended for educational purposes
and authorized security assessments only.

All included test configurations and audit logs
are synthetic. Findings do not represent confirmed
vulnerabilities in a production cloud environment.

## License

This project is licensed under the MIT License.
