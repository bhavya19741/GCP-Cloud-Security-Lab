
import argparse
from tempfile import NamedTemporaryFile
import math
import json
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone
from html import escape


BASE_DIR = Path(__file__).resolve().parent

REPORT_FILES = {
    "IAM Security": "iam_audit_report.json",
    "Storage Security": "storage_audit_report.json",
    "Audit Log Monitoring": "audit_log_report.json",
    "Firewall Security": "firewall_audit_report.json"
}

RECOMMENDATIONS = {
    "IAM Security":
        "Review excessive permissions and apply least privilege.",
    "Storage Security":
        "Review public access and enforce bucket security controls.",
    "Audit Log Monitoring":
        "Investigate flagged activity and configure monitoring alerts.",
    "Firewall Security":
        "Restrict inbound traffic and review firewall logging."
}


def finite_number(token):
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("Non-finite evidence")
    return value


def unique_report_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate field in module report")
    return fields


def validated_findings(data, filename):
    """Reject inconsistent input before overwriting a previous report."""
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError(f"{filename}: expected a findings list")
    rows = data["findings"]
    count = data.get("total_findings")
    if type(count) is not int or count != len(rows):
        raise ValueError(f"{filename}: total_findings does not match rows")
    for index, row in enumerate(rows, 1):
        if not isinstance(row, dict) or not all(
            isinstance(row.get(key), str) and row[key].strip()
            for key in ("severity", "issue")
        ):
            raise ValueError(f"{filename}: invalid finding {index}")
        if row["severity"].title() not in ("Critical", "High", "Medium", "Low"):
            raise ValueError(f"{filename}: unsupported severity at row {index}")
        if "recommendation" in row and not isinstance(row["recommendation"], str):
            raise ValueError(f"{filename}: invalid recommendation at row {index}")
    return rows


def generate_report(require_all=False, *, redact=False):
    findings = []
    module_counts = {}
    missing_reports = []

    for module, filename in REPORT_FILES.items():
        path = BASE_DIR / filename

        if not path.exists():
            missing_reports.append(filename)
            continue

        with path.open("r", encoding="utf-8") as file:
            data = json.load(file, object_pairs_hook=unique_report_fields,
                             parse_constant=finite_number, parse_float=finite_number)

        module_findings = validated_findings(data, filename)
        module_counts[module] = len(module_findings)

        for finding in module_findings:
            findings.append({
                **finding,
                "module": module
            })

    if not module_counts or (require_all and missing_reports):
        raise ValueError("Missing reports: " + ", ".join(missing_reports))

    severity = Counter(
        finding.get("severity", "Unknown").title()
        for finding in findings
    )

    severity_order = {
        "Critical": 0,
        "High": 1,
        "Medium": 2,
        "Low": 3
    }

    findings.sort(
        key=lambda item: severity_order.get(
            item.get("severity", "").title(), 4
        )
    )

    generated = datetime.now(timezone.utc).strftime(
        "%Y-%m-%d %H:%M UTC"
    )

    rows = ""

    for index, finding in enumerate(findings, 1):
        level = finding.get("severity", "Unknown").title()
        module = finding["module"]
        issue = finding.get("issue", "Unknown")

        recommendation = finding.get(
            "recommendation",
            RECOMMENDATIONS[module]
        )

        details = "; ".join(
            f"{key}: {value}"
            for key, value in finding.items()
            if key not in [
                "severity", "module",
                "issue", "recommendation"
            ]
        )

        if redact:
            issue = "Finding details withheld"
            details = "Withheld"
            recommendation = RECOMMENDATIONS[module]

        rows += f"""
        <tr>
            <td data-label="ID">{index}</td>
            <td data-label="Module">{escape(module)}</td>
            <td data-label="Severity" class="{escape(level.lower())}">
                {escape(level)}
            </td>
            <td data-label="Security finding">{escape(issue)}</td>
            <td data-label="Evidence">{escape(details)}</td>
            <td data-label="Recommendation">{escape(recommendation)}</td>
        </tr>
        """

    modules_html = ""

    for module, count in module_counts.items():
        modules_html += f"""
        <div class="module">
            <span>{escape(module)}</span>
            <strong>{count} findings</strong>
        </div>
        """

    warning = ""

    if missing_reports:
        warning = (
            "<p class='high'>Missing reports: "
            + escape(", ".join(missing_reports))
            + "</p>"
        )

    html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport"
      content="width=device-width, initial-scale=1.0">
<title>GCP Security Assessment Report</title>

<style>
* {{
    box-sizing: border-box;
}}

body {{
    background: #0f172a;
    color: #e2e8f0;
    font-family: Arial, sans-serif;
    margin: 0;
    padding: 32px;
}}

.container {{
    max-width: 1400px;
    margin: auto;
}}

h1 {{
    color: #38bdf8;
}}

.subtitle {{
    color: #94a3b8;
    line-height: 1.6;
}}

.cards {{
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(160px, 1fr));
    gap: 16px;
    margin: 30px 0;
}}

.card {{
    background: #1e293b;
    padding: 24px;
    border-radius: 12px;
    border: 1px solid #334155;
}}

.number {{
    font-size: 36px;
    font-weight: bold;
    margin-top: 12px;
}}

.critical {{ color: #f87171; }}
.high {{ color: #fb923c; }}
.medium {{ color: #facc15; }}
.low {{ color: #4ade80; }}

.module {{
    background: #1e293b;
    padding: 18px;
    margin: 10px 0;
    border-radius: 8px;
    display: flex;
    justify-content: space-between;
}}

.table-wrapper {{
    overflow-x: auto;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    background: #1e293b;
}}

th, td {{
    padding: 14px;
    text-align: left;
    border-bottom: 1px solid #334155;
    vertical-align: top;
    overflow-wrap: anywhere;
}}

th {{
    background: #334155;
    color: #f8fafc;
}}

footer {{
    color: #94a3b8;
    margin-top: 40px;
    line-height: 1.6;
}}


* {{
    box-sizing: border-box;
}}

body {{
    max-width: 100%;
    overflow-wrap: anywhere;
}}

table {{ table-layout: fixed; }}
th:first-child {{ width: 4rem; }}
th:nth-child(3) {{ width: 7rem; }}
@media (max-width: 960px) {{
    body {{ padding: clamp(12px, 4vw, 28px); }}
    h1 {{ font-size: clamp(1.45rem, 5vw, 2rem); }}
    .cards {{ grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }}
    .card {{ padding: 14px; overflow-wrap: anywhere; }}
    .module {{ gap: 12px; }}
    table, tbody, tr {{ display: block; background: transparent; }}
    thead {{ position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }}
    tr {{ background: #1e293b; border-radius: 12px; margin-bottom: 18px; }}
    td {{ display: grid; grid-template-columns: minmax(0, 1fr); gap: 5px; line-height: 1.45; }}
    td::before {{ content: attr(data-label); color: #94a3b8; font-size: .8rem; }}
    td:last-child {{ border: none; }}
}}
</style>
</head>

<body>
<div class="container">

<h1>GCP Cloud Security Assessment Report</h1>

<p class="subtitle">
    Prepared by Bhavya Kumar<br>
    Cloud Security Engineering Portfolio<br>
    Generated: {generated}<br>
    Environment: Synthetic Offline Security Lab
</p>

{warning}

<h2>Executive Summary</h2>

<p>
    This assessment consolidates security findings
    from IAM, Cloud Storage, Cloud Audit Logs
    and VPC Firewall configuration analysis.
    Findings represent simulated security risks
    requiring contextual review.
</p>

<div class="cards">

    <div class="card">
        Total Findings
        <div class="number">{len(findings)}</div>
    </div>

    <div class="card">
        Critical
        <div class="number critical">
            {severity["Critical"]}
        </div>
    </div>

    <div class="card">
        High
        <div class="number high">
            {severity["High"]}
        </div>
    </div>

    <div class="card">
        Medium
        <div class="number medium">
            {severity["Medium"]}
        </div>
    </div>

    <div class="card">
        Low
        <div class="number low">
            {severity["Low"]}
        </div>
    </div>

</div>

<h2>Module-wise Assessment</h2>

{modules_html}

<h2>Detailed Security Findings</h2>

<div class="table-wrapper">
<table aria-label="Synthetic security findings">
<thead>
<tr>
    <th>ID</th>
    <th>Module</th>
    <th>Severity</th>
    <th>Security Finding</th>
    <th>Evidence</th>
    <th>Recommendation</th>
</tr>
</thead>
<tbody>
{rows}
</tbody>
</table>
</div>

<footer>
    <strong>GCP Cloud Security Lab</strong><br>
    Developed by Bhavya Kumar<br>
    Educational Cybersecurity Portfolio Project<br><br>

    Disclaimer: This report is generated from
    synthetic offline test data. Findings do not
    represent confirmed vulnerabilities in a
    production GCP environment.
</footer>

</div>
</body>
</html>
"""

    output = BASE_DIR / "security_assessment_report.html"
    with NamedTemporaryFile(dir=output.parent, delete=False) as handle:
        temporary = Path(handle.name)
    try:
        temporary.write_text(html, encoding="utf-8")
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)

    print("\n===== GCP SECURITY ASSESSMENT =====")
    print("Modules processed:", len(module_counts))
    print("Total findings:", len(findings))
    print("Critical:", severity["Critical"])
    print("High:", severity["High"])
    print("Medium:", severity["Medium"])
    print("Low:", severity["Low"])

    if missing_reports:
        print("Missing reports:", ", ".join(missing_reports))

    print("\nReport saved:", output.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-all", action="store_true", help="Require every module report")
    parser.add_argument("--redact", action="store_true", help="Omit custom text and evidence")
    args = parser.parse_args()
    try:
        generate_report(require_all=args.require_all, redact=args.redact)
    except ValueError as error:
        parser.error(str(error))
