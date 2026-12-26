# GCP Cloud Security Lab

[Sample dashboard](https://bhavya19741.github.io/GCP-Cloud-Security-Lab/) · [CI runs](https://github.com/bhavya19741/GCP-Cloud-Security-Lab/actions) · [Remediation guide](SECURITY_REMEDIATION.md)

The dashboard summarizes **20 synthetic findings** across project IAM, storage, audit logs and firewall rules. Start with a critical finding, compare its evidence with the sample JSON, then review the suggested fix. These examples describe a lab, not a production environment.

## Reproduce the report

Use Python 3.12–3.14 in a virtual environment. Run from the repository root. The four auditors overwrite their local JSON reports.

```sh
python -m pip install -r requirements-dev.txt
python -m pytest -v
python iam_auditor.py sample_iam_policy.json
python storage_auditor.py sample_storage_config.json
python audit_log_analyzer.py sample_audit_logs.json
python firewall_auditor.py sample_firewall_rules.json
python report_generator.py --require-all
```

Open `security_assessment_report.html` locally. The public copy in `docs/index.html` should contain synthetic data only. Never commit real policies, credentials or logs.

## Optional read-only IAM check

For an authorized project, use trusted Application Default Credentials (ADC), preferably a short-lived identity limited to `resourcemanager.projects.getIamPolicy`. Avoid downloaded service account keys. The client requests a read-only scope. Existing ADC can have broader rights, so limit the identity itself.

```sh
python -m pip install -r requirements.txt
python live_iam.py YOUR_PROJECT_ID
```

The client calls [projects.getIamPolicy](https://cloud.google.com/resource-manager/reference/rest/v1/projects/getIamPolicy) once per check using Google's POST read method. It requests policy version 3 and prints counts by severity without saving principals or modifying the dashboard. A failed read exits nonzero.

The IAM rules flag owner/editor bindings and public principals. They do not evaluate conditions, inherited grants or effective access. Review flagged bindings in context. Storage, logs and firewall checks still use local files.

## Verification

CI runs Pytest on Windows and Ubuntu, Bandit on source code and pip-audit against resolved runtime and development dependencies. The weekly run rechecks newly disclosed vulnerabilities. API tests inject a mock session and require no cloud credentials.

## Review IAM totals privately

Run `python iam_auditor.py sample_iam_policy.json --summary` for severity counts without principal names. This mode leaves any existing JSON report untouched. The dashboard will still use the previous report.

Use `--require-all` to stop before replacing the HTML if any module report is missing. Without it, partial inputs produce a warning. Both modes reject an empty input directory. This check cannot detect stale reports.

Leading or trailing whitespace in IAM roles or members stops the audit. Check the original export before interpreting a missing finding.

The read-only client treats a top-level API error as a failed read even with HTTP 200. It does not print the response body.

The IAM audit rejects nonprintable role and member characters before displaying findings. This prevents embedded line breaks or terminal escapes from changing the console report.

The offline IAM report is written beside its destination and replaced only after the write closes. A failed replacement leaves the previous report intact. Check the exit code before using it.

Offline input must include a policy field (`bindings`, `version`, `etag` or `auditConfigs`). Use `{"bindings":[]}` for a synthetic empty policy. An empty object or API error exits 2 without emitting a clean summary.

Run `python report_generator.py --redact` to replace the usual HTML output with a version that omits evidence, issue text and custom recommendations. Module names, severity, counts and built-in advice remain visible. Source JSON stays unchanged.

Conditional grants keep their review severity but are labeled separately in detailed IAM findings. The auditor checks for a nonempty expression without copying or evaluating it. Review the condition in the original policy before inferring effective access.

The live reader requires a recognizable policy field and checks explicit versions against 0, 1 and 3. An empty object is treated as inconclusive. An explicit empty bindings list is accepted.

Run `python iam_auditor.py policy.json --summary --fail-on High` for an offline CI check. High or Critical findings exit 1, invalid input exits 2, and a valid policy below threshold exits 0. Without the flag, findings do not affect exit status.

The lab treats project IAM administrator and service account token creator bindings as High review priorities. Check scope, intended principals and conditions. A role match does not establish effective access or misuse.

Each audit log configuration with exempted members raises one Medium finding. The finding counts distinct principals without copying their identities. Check the original service and log type before judging coverage. Inherited policies are outside this check.

Offline policies with an explicit version require integer 0, 1 or 3, matching the live reader. Nonstandard JSON constants such as `NaN` stop the offline audit.
