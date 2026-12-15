
# GCP Cloud Security Lab


[![CI Status](https://github.com/bhavya19741/GCP-Cloud-Security-Lab/actions/workflows/security-tests.yml/badge.svg)](https://github.com/bhavya19741/GCP-Cloud-Security-Lab/actions)
![Python](https://img.shields.io/badge/Python-3.12%20%7C%203.13%20%7C%203.14-blue?logo=python)
![Google Cloud](https://img.shields.io/badge/Google%20Cloud-Security-4285F4?logo=googlecloud)
![License](https://img.shields.io/badge/License-MIT-green)
![Environment](https://img.shields.io/badge/Environment-Offline%20Lab-orange)

## Live Security Dashboard

[![View Live Dashboard](https://img.shields.io/badge/View-Live%20Security%20Dashboard-0284C7?style=for-the-badge)](https://bhavya19741.github.io/GCP-Cloud-Security-Lab/)

Explore the publicly deployed GCP Cloud Security Assessment Report. The table below records the December 14, 2026 lab run; it is not a live security status indicator.

| Assessment Metric | Result |
|---|---:|
| Security Modules | 4 |
| Total Simulated Findings | 20 |
| Critical Findings | 4 |
| High Findings | 12 |
| Medium Findings | 4 |
| Automated Tests Passed | 4/4 |
| CI Pipeline Jobs Passed | 7/7 |
| Lines Scanned by Bandit | 592 |
| Bandit Findings | 0 |

### DevSecOps Implementation

- Automated integration testing using Pytest.
- Continuous integration using GitHub Actions.
- Cross-platform validation on Windows and Ubuntu.
- Python 3.12, 3.13 and 3.14 compatibility.
- Static Application Security Testing using Bandit.
- Automated security report generation.
- Public dashboard deployment using GitHub Pages.

> All assessment findings are based on synthetic offline lab data. Live GCP API integration is planned for a future release.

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

The audit scripts require no external Python libraries. For development and testing, install the dependencies in `requirements-dev.txt`.

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -v
```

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
- Automated integration testing: 4 tests passed in the recorded run
- GitHub Actions: Windows and Ubuntu, Python 3.12–3.14
- Bandit: no findings in the recorded scan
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

- [x] Automated integration testing
- [x] GitHub Actions CI pipeline
- [x] Bandit static analysis
- [ ] Expand unit and negative-case test coverage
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
