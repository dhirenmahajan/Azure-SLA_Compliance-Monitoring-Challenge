# Exports optional Prometheus-formatted run metrics when the prototype flag is enabled.
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def render_prometheus_metrics(last_run: dict[str, Any] | None) -> str:
    """
    Prototype Prometheus exposition for compliance summary metrics.

    This intentionally exports low-cardinality, run-level metrics so the
    integration can be evaluated without changing core SLA logic.
    """
    lines: list[str] = []

    _emit_help_type(
        lines,
        "azure_compliance_last_run_present",
        "Whether the app has at least one completed run (1=yes, 0=no).",
        "gauge",
    )
    _emit_help_type(
        lines,
        "azure_compliance_last_run_ok",
        "Outcome of the most recent run (1=ok, 0=failed).",
        "gauge",
    )
    _emit_help_type(
        lines,
        "azure_compliance_last_run_timestamp_seconds",
        "Timestamp of the most recent run in Unix seconds.",
        "gauge",
    )
    _emit_help_type(
        lines,
        "azure_compliance_last_run_duration_seconds",
        "Duration of the most recent run in seconds.",
        "gauge",
    )
    _emit_help_type(
        lines,
        "azure_compliance_checks_total",
        "Count of checks in the most recent run by status.",
        "gauge",
    )
    _emit_help_type(
        lines,
        "azure_compliance_findings_total",
        "Total violations in the most recent run.",
        "gauge",
    )
    _emit_help_type(
        lines,
        "azure_compliance_errors_total",
        "Total errors in the most recent run.",
        "gauge",
    )
    _emit_help_type(
        lines,
        "azure_compliance_check_pass",
        "Per-check pass flag for the most recent run (1=pass, 0=fail).",
        "gauge",
    )
    _emit_help_type(
        lines,
        "azure_compliance_check_violations",
        "Per-check violation count for the most recent run.",
        "gauge",
    )
    _emit_help_type(
        lines,
        "azure_compliance_check_errors",
        "Per-check error count for the most recent run.",
        "gauge",
    )

    if not isinstance(last_run, dict):
        lines.append("azure_compliance_last_run_present 0")
        lines.append("azure_compliance_last_run_ok 0")
        lines.append("azure_compliance_last_run_timestamp_seconds 0")
        lines.append("azure_compliance_last_run_duration_seconds 0")
        lines.append('azure_compliance_checks_total{status="total"} 0')
        lines.append('azure_compliance_checks_total{status="passed"} 0')
        lines.append('azure_compliance_checks_total{status="failed"} 0')
        lines.append("azure_compliance_findings_total 0")
        lines.append("azure_compliance_errors_total 0")
        return "\n".join(lines) + "\n"

    report = last_run.get("report") if isinstance(last_run.get("report"), dict) else {}
    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    checks = report.get("checks") if isinstance(report.get("checks"), list) else []

    total_checks = _to_float(summary.get("total_checks"))
    passed_checks = _to_float(summary.get("passed_checks"))
    failed_checks = _to_float(summary.get("failed_checks"))
    findings_total = _to_float(summary.get("violation_count"))
    errors_total = _to_float(summary.get("error_count"))
    duration_seconds = _to_float(report.get("duration_seconds"))
    generated_at = str(report.get("generated_at") or "")
    ts_seconds = _iso_to_unix_seconds(generated_at)
    ok_value = 1.0 if bool(last_run.get("ok")) else 0.0

    lines.append("azure_compliance_last_run_present 1")
    lines.append(f"azure_compliance_last_run_ok {ok_value:.0f}")
    lines.append(f"azure_compliance_last_run_timestamp_seconds {ts_seconds:.0f}")
    lines.append(f"azure_compliance_last_run_duration_seconds {duration_seconds}")
    lines.append(f'azure_compliance_checks_total{{status="total"}} {total_checks}')
    lines.append(f'azure_compliance_checks_total{{status="passed"}} {passed_checks}')
    lines.append(f'azure_compliance_checks_total{{status="failed"}} {failed_checks}')
    lines.append(f"azure_compliance_findings_total {findings_total}")
    lines.append(f"azure_compliance_errors_total {errors_total}")

    for check in checks:
        if not isinstance(check, dict):
            continue
        name = _escape_label(str(check.get("name") or "unknown"))
        check_type = _escape_label(str(check.get("check_type") or "unknown"))
        passed = 1.0 if bool(check.get("passed")) else 0.0
        violations = _to_float(check.get("violation_count"))
        errors = _to_float(check.get("error_count"))
        labels = f'check_name="{name}",check_type="{check_type}"'
        lines.append(f"azure_compliance_check_pass{{{labels}}} {passed:.0f}")
        lines.append(f"azure_compliance_check_violations{{{labels}}} {violations}")
        lines.append(f"azure_compliance_check_errors{{{labels}}} {errors}")

    return "\n".join(lines) + "\n"


def _emit_help_type(lines: list[str], metric: str, help_text: str, metric_type: str) -> None:
    lines.append(f"# HELP {metric} {help_text}")
    lines.append(f"# TYPE {metric} {metric_type}")


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _to_float(raw: Any) -> float:
    try:
        return float(raw)
    except Exception:
        return 0.0


def _iso_to_unix_seconds(raw: str) -> float:
    if not raw:
        return 0.0
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return 0.0
