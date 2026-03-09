# Provides reusable include/exclude filtering helpers for discovered resources.
from __future__ import annotations

from typing import Any, Iterable

from azure_compliance_monitor.config import FiltersConfig


def dedupe_preserving_order(values: Iterable[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        key = value.lower()
        if key in seen:
            continue
        seen.add(key)
        result.append(value)
    return result


def apply_subscription_filters(
    subscriptions: list[str], filters: FiltersConfig
) -> list[str]:
    include = {item.lower() for item in filters.include.subscriptions}
    exclude = {item.lower() for item in filters.exclude.subscriptions}

    filtered: list[str] = []
    for subscription_id in dedupe_preserving_order(subscriptions):
        key = subscription_id.lower()
        if include and key not in include:
            continue
        if key in exclude:
            continue
        filtered.append(subscription_id)

    return filtered


def filter_resource_ids(resource_ids: list[str], filters: FiltersConfig) -> list[str]:
    return [resource_id for resource_id in resource_ids if should_include_resource(resource_id, filters)]


def should_include_resource(
    resource_id: str | None,
    filters: FiltersConfig,
    subscription_id: str | None = None,
) -> bool:
    resource_id_norm = (resource_id or "").strip()
    resource_key = resource_id_norm.lower()

    sub_id = (subscription_id or extract_subscription_id(resource_id_norm) or "").strip()
    sub_key = sub_id.lower()

    include_subs = {item.lower() for item in filters.include.subscriptions}
    exclude_subs = {item.lower() for item in filters.exclude.subscriptions}

    if include_subs and (not sub_key or sub_key not in include_subs):
        return False
    if sub_key and sub_key in exclude_subs:
        return False

    include_rgs = {normalize_resource_group_id(item) for item in filters.include.resource_groups}
    exclude_rgs = {normalize_resource_group_id(item) for item in filters.exclude.resource_groups}

    rg_id = normalize_resource_group_id(extract_resource_group_id(resource_id_norm))
    if include_rgs and (not rg_id or rg_id not in include_rgs):
        return False
    if rg_id and rg_id in exclude_rgs:
        return False

    exclude_services = {item.strip().lower() for item in filters.exclude.services}
    if resource_key and resource_key in exclude_services:
        return False

    return True


def filter_rows_by_resource_id(
    rows: list[Any],
    filters: FiltersConfig,
    resource_id_key: str = "id",
    subscription_key: str = "subscriptionId",
) -> list[Any]:
    result: list[Any] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        resource_id = row.get(resource_id_key)
        subscription_id = row.get(subscription_key)
        if should_include_resource(
            resource_id if isinstance(resource_id, str) else None,
            filters,
            subscription_id if isinstance(subscription_id, str) else None,
        ):
            result.append(row)
    return result


def extract_subscription_id(resource_id: str | None) -> str | None:
    if not resource_id:
        return None
    parts = resource_id.strip().split("/")
    if len(parts) < 3:
        return None
    if parts[1].lower() != "subscriptions":
        return None
    return parts[2]


def extract_resource_group_id(resource_id: str | None) -> str | None:
    if not resource_id:
        return None

    parts = resource_id.strip().split("/")
    if len(parts) < 5:
        return None
    if parts[1].lower() != "subscriptions" or parts[3].lower() != "resourcegroups":
        return None
    return f"/subscriptions/{parts[2]}/resourceGroups/{parts[4]}"


def normalize_resource_group_id(resource_group_id: str | None) -> str:
    if not resource_group_id:
        return ""
    trimmed = resource_group_id.strip()
    if not trimmed:
        return ""
    return trimmed.lower()
