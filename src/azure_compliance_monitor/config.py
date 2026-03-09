# Loads, normalizes, and validates YAML configuration for monitor execution.
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

SUPPORTED_CHECK_TYPES = {
    "metric_threshold",
    "sla_refund_eligibility",
}
SUPPORTED_OUTPUT_FORMATS = {"json", "markdown", "csv"}
PLACEHOLDER_SUBSCRIPTION_IDS = {
    "00000000-0000-0000-0000-000000000000",
    "11111111-1111-1111-1111-111111111111",
}


@dataclass
class SubscriptionConfig:
    id: str
    name: str | None = None
    resource_groups: list[str] = field(default_factory=list)


@dataclass
class FilterScopeConfig:
    subscriptions: list[str] = field(default_factory=list)
    resource_groups: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    resource_types: list[str] = field(default_factory=list)


@dataclass
class FiltersConfig:
    include: FilterScopeConfig = field(default_factory=FilterScopeConfig)
    exclude: FilterScopeConfig = field(default_factory=FilterScopeConfig)


@dataclass
class MonitorConfig:
    subscriptions: list[SubscriptionConfig]
    checks: list[dict[str, Any]]
    filters: FiltersConfig = field(default_factory=FiltersConfig)
    output_dir: str = "./reports"
    output_formats: list[str] = field(default_factory=lambda: ["json", "markdown"])
    request_timeout_seconds: int = 30
    max_retries: int = 3
    baseline_report: str | None = None


class ConfigError(ValueError):
    """Raised when configuration is invalid."""


class ConfigLoader:
    @staticmethod
    def load(path: str | Path) -> MonitorConfig:
        config_path = Path(path)
        if not config_path.exists():
            raise ConfigError(f"Config file does not exist: {config_path}")

        raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        if not isinstance(raw, dict):
            raise ConfigError("Configuration root must be an object")

        subscriptions = ConfigLoader._parse_subscriptions(raw.get("subscriptions", []))
        checks = ConfigLoader._parse_checks(raw.get("checks", []))
        filters = ConfigLoader._parse_filters(raw.get("filters", {}))

        output = raw.get("output", {}) or {}
        monitor = raw.get("monitor", {}) or {}

        output_formats = output.get("formats", ["json", "markdown"])
        if not isinstance(output_formats, list) or not output_formats:
            raise ConfigError("output.formats must be a non-empty list")

        normalized_formats = [str(item).lower() for item in output_formats]
        unsupported = [
            fmt for fmt in normalized_formats if fmt not in SUPPORTED_OUTPUT_FORMATS
        ]
        if unsupported:
            raise ConfigError(f"Unsupported output formats: {', '.join(unsupported)}")

        timeout_seconds = int(monitor.get("request_timeout_seconds", 30))
        retries = int(monitor.get("max_retries", 3))
        baseline_report = monitor.get("baseline_report")

        return MonitorConfig(
            subscriptions=subscriptions,
            checks=checks,
            filters=filters,
            output_dir=str(output.get("directory", "./reports")),
            output_formats=normalized_formats,
            request_timeout_seconds=max(5, timeout_seconds),
            max_retries=max(0, retries),
            baseline_report=str(baseline_report) if baseline_report else None,
        )

    @staticmethod
    def _parse_subscriptions(raw: Any) -> list[SubscriptionConfig]:
        if raw is None:
            return []
        if not isinstance(raw, list):
            raise ConfigError("subscriptions must be a list")

        items: list[SubscriptionConfig] = []
        for entry in raw:
            if not isinstance(entry, dict):
                raise ConfigError("each subscriptions entry must be an object")
            sub_id = str(entry.get("id", "")).strip()
            if not sub_id:
                raise ConfigError("each subscription must include a non-empty id")
            if sub_id in PLACEHOLDER_SUBSCRIPTION_IDS:
                raise ConfigError(
                    "Placeholder subscription ID detected in config. "
                    "Replace sample IDs with your real Azure Subscription ID."
                )
            resource_groups = entry.get("resource_groups", []) or []
            if not isinstance(resource_groups, list):
                raise ConfigError(
                    f"subscription {sub_id}: resource_groups must be a list"
                )
            items.append(
                SubscriptionConfig(
                    id=sub_id,
                    name=entry.get("name"),
                    resource_groups=[str(group) for group in resource_groups],
                )
            )
        return items

    @staticmethod
    def _parse_checks(raw: Any) -> list[dict[str, Any]]:
        if not isinstance(raw, list) or not raw:
            raise ConfigError("checks must be a non-empty list")

        parsed: list[dict[str, Any]] = []
        for idx, check in enumerate(raw, start=1):
            if not isinstance(check, dict):
                raise ConfigError(f"checks[{idx}] must be an object")
            check_type = str(check.get("type", "")).strip()
            if not check_type:
                raise ConfigError(f"checks[{idx}] missing required field: type")
            if check_type not in SUPPORTED_CHECK_TYPES:
                raise ConfigError(
                    f"checks[{idx}] has unsupported type '{check_type}'. "
                    f"Supported types: {', '.join(sorted(SUPPORTED_CHECK_TYPES))}"
                )
            if not str(check.get("name", "")).strip():
                raise ConfigError(f"checks[{idx}] missing required field: name")
            parsed.append(check)
        return parsed

    @staticmethod
    def _parse_filters(raw: Any) -> FiltersConfig:
        if raw is None:
            return FiltersConfig()
        if not isinstance(raw, dict):
            raise ConfigError("filters must be an object")

        include = ConfigLoader._parse_filter_scope(raw.get("include", {}))
        exclude = ConfigLoader._parse_filter_scope(raw.get("exclude", {}))
        return FiltersConfig(include=include, exclude=exclude)

    @staticmethod
    def _parse_filter_scope(raw: Any) -> FilterScopeConfig:
        if raw is None:
            return FilterScopeConfig()
        if not isinstance(raw, dict):
            raise ConfigError("filters include/exclude entries must be objects")

        return FilterScopeConfig(
            subscriptions=ConfigLoader._normalize_string_list(raw.get("subscriptions")),
            resource_groups=ConfigLoader._normalize_string_list(raw.get("resource_groups"))
            or ConfigLoader._normalize_string_list(raw.get("resourceGroups")),
            services=ConfigLoader._normalize_string_list(raw.get("services")),
            recommendations=ConfigLoader._normalize_string_list(raw.get("recommendations")),
            resource_types=ConfigLoader._normalize_string_list(raw.get("resource_types"))
            or ConfigLoader._normalize_string_list(raw.get("resourceTypes")),
        )

    @staticmethod
    def _normalize_string_list(raw: Any) -> list[str]:
        if raw is None:
            return []
        if not isinstance(raw, list):
            raise ConfigError("filter lists must be arrays")
        return [str(item).strip() for item in raw if str(item).strip()]


def resolve_subscriptions(
    check_config: dict[str, Any], default_subscriptions: list[str]
) -> list[str]:
    subscriptions = check_config.get("subscriptions")
    if subscriptions is None:
        return list(default_subscriptions)
    if not isinstance(subscriptions, list) or not subscriptions:
        raise ConfigError("check-level subscriptions must be a non-empty list")

    deduped: list[str] = []
    seen: set[str] = set()
    for sub in subscriptions:
        normalized = str(sub).strip()
        if not normalized:
            continue
        key = normalized.lower()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(normalized)
    return deduped
