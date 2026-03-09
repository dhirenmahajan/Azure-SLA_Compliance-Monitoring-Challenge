# Registers and constructs the set of compliance checks enabled for a run.
from __future__ import annotations

from typing import Any

from .base import ComplianceCheck
from .metrics import MetricThresholdCheck
from .sla_refund import SlaRefundEligibilityCheck

CHECK_REGISTRY = {
    MetricThresholdCheck.check_type: MetricThresholdCheck,
    SlaRefundEligibilityCheck.check_type: SlaRefundEligibilityCheck,
}


def build_checks(raw_checks: list[dict[str, Any]]) -> list[ComplianceCheck]:
    checks: list[ComplianceCheck] = []
    for check_config in raw_checks:
        check_type = str(check_config["type"])
        check_cls = CHECK_REGISTRY[check_type]
        checks.append(check_cls(check_config))
    return checks
