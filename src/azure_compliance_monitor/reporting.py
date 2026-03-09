# Builds and writes compliance reports in JSON, Markdown, and CSV formats.
from __future__ import annotations

import csv
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from azure_compliance_monitor.models import CheckResult, Finding, RunReport


def build_run_report(
    checks: list[CheckResult],
    duration_seconds: float,
    drift: dict[str, Any] | None = None,
) -> RunReport:
    total = len(checks)
    passed = sum(1 for check in checks if check.passed)
    failed = total - passed
    violations = sum(check.violation_count for check in checks)
    errors = sum(check.error_count for check in checks)

    return RunReport(
        generated_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        duration_seconds=round(duration_seconds, 3),
        total_checks=total,
        passed_checks=passed,
        failed_checks=failed,
        violation_count=violations,
        error_count=errors,
        checks=checks,
        drift=drift,
    )


def write_json_report(report: RunReport, output_dir: str) -> Path:
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    filename = output_path / "compliance-report.json"

    payload = {
        "generated_at": report.generated_at,
        "duration_seconds": report.duration_seconds,
        "summary": {
            "total_checks": report.total_checks,
            "passed_checks": report.passed_checks,
            "failed_checks": report.failed_checks,
            "violation_count": report.violation_count,
            "error_count": report.error_count,
        },
        "checks": [serialize_check_result(check) for check in report.checks],
    }
    if report.drift is not None:
        payload["drift"] = report.drift

    filename.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return filename


def write_csv_report(report: RunReport, output_dir: str) -> Path:
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    filename = output_path / "compliance-findings.csv"

    with filename.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "check_name",
                "check_type",
                "passed",
                "kind",
                "severity",
                "subscription_id",
                "resource_id",
                "message",
                "details_json",
            ]
        )

        for check in report.checks:
            if not check.findings and not check.errors:
                writer.writerow(
                    [
                        check.name,
                        check.check_type,
                        str(check.passed),
                        "summary",
                        "",
                        "",
                        "",
                        check.summary,
                        json.dumps(check.metadata, sort_keys=True),
                    ]
                )
                continue

            for finding in check.findings:
                writer.writerow(
                    [
                        check.name,
                        check.check_type,
                        str(check.passed),
                        "violation",
                        finding.severity,
                        finding.subscription_id or "",
                        finding.resource_id or "",
                        finding.message,
                        json.dumps(finding.details, sort_keys=True),
                    ]
                )

            for error in check.errors:
                writer.writerow(
                    [
                        check.name,
                        check.check_type,
                        str(check.passed),
                        "error",
                        "",
                        "",
                        "",
                        error,
                        "",
                    ]
                )

    return filename


def write_markdown_report(report: RunReport, output_dir: str) -> Path:
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    filename = output_path / "compliance-report.md"

    lines = [
        "# Azure Compliance Report",
        "",
        f"- Generated at: {report.generated_at}",
        f"- Duration (seconds): {report.duration_seconds}",
        f"- Total checks: {report.total_checks}",
        f"- Passed checks: {report.passed_checks}",
        f"- Failed checks: {report.failed_checks}",
        f"- Total violations: {report.violation_count}",
        f"- Total errors: {report.error_count}",
        "",
    ]

    if report.drift is not None:
        lines.extend(
            [
                "## Drift Summary",
                "",
                f"- Baseline report: {report.drift.get('baseline_report', '<unknown>')}",
                (
                    "- Baseline generated at: "
                    f"{report.drift.get('baseline_generated_at', '<unknown>')}"
                ),
                f"- New violations: {report.drift.get('new_violations', 0)}",
                f"- Resolved violations: {report.drift.get('resolved_violations', 0)}",
                f"- Persistent violations: {report.drift.get('persistent_violations', 0)}",
                "",
            ]
        )

    lines.extend(
        [
            "| Check | Type | Passed | Violations | Errors |",
            "|---|---|---:|---:|---:|",
        ]
    )

    for check in report.checks:
        lines.append(
            f"| {check.name} | {check.check_type} | "
            f"{str(check.passed)} | {check.violation_count} | {check.error_count} |"
        )

    lines.append("")
    lines.append("## Check Details")

    for check in report.checks:
        lines.extend(
            [
                "",
                f"### {check.name}",
                f"- Type: `{check.check_type}`",
                f"- Passed: `{check.passed}`",
                f"- Summary: {check.summary}",
                f"- Violations: {check.violation_count}",
                f"- Errors: {check.error_count}",
            ]
        )

        if check.metadata:
            lines.append("- Metadata:")
            for key, value in check.metadata.items():
                lines.append(f"  - {key}: {value}")

        if check.findings:
            lines.append("- Findings:")
            for finding in check.findings:
                resource = finding.resource_id or "<not set>"
                sub = finding.subscription_id or "<not set>"
                lines.append(f"  - {finding.message} (resource: `{resource}`, sub: `{sub}`)")

        if check.errors:
            lines.append("- Errors:")
            for error in check.errors:
                lines.append(f"  - {error}")

    filename.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return filename


def compute_drift_summary(
    report: RunReport,
    baseline_report_path: str,
    sample_limit: int = 20,
) -> dict[str, Any]:
    baseline_path = Path(baseline_report_path)
    payload = json.loads(baseline_path.read_text(encoding="utf-8"))

    baseline_signatures = _collect_baseline_signatures(payload)
    current_signatures = _collect_current_signatures(report)

    new = sorted(current_signatures - baseline_signatures)
    resolved = sorted(baseline_signatures - current_signatures)
    persistent = sorted(current_signatures & baseline_signatures)

    return {
        "baseline_report": str(baseline_path),
        "baseline_generated_at": payload.get("generated_at"),
        "new_violations": len(new),
        "resolved_violations": len(resolved),
        "persistent_violations": len(persistent),
        "sample_new": [_decode_signature(item) for item in new[:sample_limit]],
        "sample_resolved": [_decode_signature(item) for item in resolved[:sample_limit]],
    }


def _collect_current_signatures(report: RunReport) -> set[str]:
    signatures: set[str] = set()
    for check in report.checks:
        for finding in check.findings:
            signatures.add(_finding_signature(check.check_type, check.name, finding))
    return signatures


def _collect_baseline_signatures(payload: dict[str, Any]) -> set[str]:
    signatures: set[str] = set()
    checks = payload.get("checks", [])
    if not isinstance(checks, list):
        return signatures

    for check in checks:
        if not isinstance(check, dict):
            continue
        check_type = str(check.get("check_type", ""))
        check_name = str(check.get("name", ""))
        findings = check.get("findings", [])
        if not isinstance(findings, list):
            continue

        for finding in findings:
            if not isinstance(finding, dict):
                continue
            signatures.add(
                _finding_signature_from_dict(
                    check_type,
                    check_name,
                    finding,
                )
            )

    return signatures


def _finding_signature(check_type: str, check_name: str, finding: Finding) -> str:
    return "||".join(
        [
            check_type,
            check_name,
            finding.subscription_id or "",
            finding.resource_id or "",
            finding.message,
        ]
    )


def _finding_signature_from_dict(
    check_type: str,
    check_name: str,
    finding: dict[str, Any],
) -> str:
    subscription_id = str(
        finding.get("subscription_id")
        or finding.get("subscriptionId")
        or ""
    )
    resource_id = str(finding.get("resource_id") or finding.get("resourceId") or "")
    message = str(finding.get("message") or "")
    return "||".join([check_type, check_name, subscription_id, resource_id, message])


def _decode_signature(signature: str) -> dict[str, str]:
    parts = signature.split("||", 4)
    while len(parts) < 5:
        parts.append("")
    return {
        "check_type": parts[0],
        "check_name": parts[1],
        "subscription_id": parts[2],
        "resource_id": parts[3],
        "message": parts[4],
    }


def serialize_check_result(result: CheckResult) -> dict:
    payload = asdict(result)
    payload["violation_count"] = result.violation_count
    payload["error_count"] = result.error_count
    return payload
