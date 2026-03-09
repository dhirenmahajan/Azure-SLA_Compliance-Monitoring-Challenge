# Orchestrates check execution, timing, and aggregated compliance run results.
from __future__ import annotations

import logging
import time

from azure_compliance_monitor.azure_client import ArmClient
from azure_compliance_monitor.checks import build_checks
from azure_compliance_monitor.config import MonitorConfig
from azure_compliance_monitor.filters import apply_subscription_filters
from azure_compliance_monitor.models import CheckResult

LOGGER = logging.getLogger(__name__)


class MonitorRunner:
    def __init__(self, config: MonitorConfig) -> None:
        self.config = config

    def run(self) -> tuple[list[CheckResult], float]:
        start = time.perf_counter()
        results: list[CheckResult] = []
        checks = build_checks(self.config.checks)

        with ArmClient(
            timeout_seconds=self.config.request_timeout_seconds,
            max_retries=self.config.max_retries,
        ) as arm_client:
            default_subscriptions = [sub.id for sub in self.config.subscriptions]
            if not default_subscriptions:
                LOGGER.info(
                    "No explicit subscriptions configured. Discovering accessible subscriptions."
                )
                try:
                    default_subscriptions = arm_client.list_subscriptions()
                except Exception as exc:  # keep run alive for explicit-resource checks
                    LOGGER.error("Subscription discovery failed: %s", exc)
                    default_subscriptions = []

            default_subscriptions = apply_subscription_filters(
                default_subscriptions,
                self.config.filters,
            )
            LOGGER.info(
                "Subscription scope resolved to %s subscriptions",
                len(default_subscriptions),
            )

            for check in checks:
                LOGGER.info("Running check: %s (%s)", check.name, check.check_type)
                try:
                    result = check.run(
                        arm_client,
                        default_subscriptions,
                        self.config.filters,
                    )
                except Exception as exc:  # broad on purpose: check isolation.
                    LOGGER.exception("Unhandled error while running check %s", check.name)
                    result = CheckResult(name=check.name, check_type=check.check_type)
                    result.passed = False
                    result.errors.append(str(exc))
                    result.summary = "Check crashed"
                    result.close()
                results.append(result)

        duration = time.perf_counter() - start
        return results, duration
