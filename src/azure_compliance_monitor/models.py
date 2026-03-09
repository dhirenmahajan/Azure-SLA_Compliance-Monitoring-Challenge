# Defines shared dataclasses for check outputs, summaries, and report payloads.
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass
class Finding:
    check_name: str
    check_type: str
    message: str
    subscription_id: str | None = None
    resource_id: str | None = None
    severity: str = "high"
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class CheckResult:
    name: str
    check_type: str
    started_at: str = field(default_factory=utc_now_iso)
    finished_at: str = ""
    passed: bool = True
    summary: str = ""
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def violation_count(self) -> int:
        return len(self.findings)

    @property
    def error_count(self) -> int:
        return len(self.errors)

    def close(self) -> None:
        self.finished_at = utc_now_iso()


@dataclass
class RunReport:
    generated_at: str
    duration_seconds: float
    total_checks: int
    passed_checks: int
    failed_checks: int
    violation_count: int
    error_count: int
    checks: list[CheckResult]
    drift: dict[str, Any] | None = None
