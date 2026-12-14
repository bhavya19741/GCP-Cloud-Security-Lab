
import json
import subprocess
import sys
from pathlib import Path

import pytest

BASE_DIR = Path(__file__).resolve().parent

TEST_CASES = [
    (
        "iam_auditor.py",
        "sample_iam_policy.json",
        "iam_audit_report.json",
        3
    ),
    (
        "storage_auditor.py",
        "sample_storage_config.json",
        "storage_audit_report.json",
        3
    ),
    (
        "audit_log_analyzer.py",
        "sample_audit_logs.json",
        "audit_log_report.json",
        6
    ),
    (
        "firewall_auditor.py",
        "sample_firewall_rules.json",
        "firewall_audit_report.json",
        8
    )
]


@pytest.mark.parametrize(
    "script,sample,report,expected",
    TEST_CASES
)
def test_security_auditor(
    script, sample, report, expected, tmp_path
):
    assert (BASE_DIR / script).exists()
    assert (BASE_DIR / sample).exists()

    result = subprocess.run(
        [
            sys.executable,
            str(BASE_DIR / script),
            str(BASE_DIR / sample)
        ],
        cwd=tmp_path,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30
    )

    assert result.returncode == 0, result.stderr

    report_path = tmp_path / report

    assert report_path.exists()

    with report_path.open(
        "r", encoding="utf-8"
    ) as file:
        data = json.load(file)

    assert len(data["findings"]) == expected

    for finding in data["findings"]:
        assert finding["severity"] in [
            "Critical",
            "High",
            "Medium",
            "Low"
        ]

        assert finding.get("issue")
