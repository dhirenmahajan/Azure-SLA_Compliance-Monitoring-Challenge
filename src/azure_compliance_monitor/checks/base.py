# Defines the base compliance-check contract and shared helper behavior.
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from azure_compliance_monitor.azure_client import ArmClient
from azure_compliance_monitor.config import FiltersConfig
from azure_compliance_monitor.models import CheckResult


class ComplianceCheck(ABC):
    check_type = "base"
    _COMMON_METADATA_KEYS = (
        "service",
        "service_category",
        "service_id",
        "sla_reference",
        "sla_last_reviewed",
        "sla_target_percent",
        "sla_credit_tiers",
        "sla_notes",
    )

    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self.name = str(config["name"])

    def apply_common_metadata(self, result: CheckResult) -> None:
        for key in self._COMMON_METADATA_KEYS:
            if key in result.metadata:
                continue
            value = self.config.get(key)
            if value is None:
                continue
            result.metadata[key] = value

    @abstractmethod
    def run(
        self,
        arm_client: ArmClient,
        default_subscriptions: list[str],
        filters: FiltersConfig,
    ) -> CheckResult:
        raise NotImplementedError
