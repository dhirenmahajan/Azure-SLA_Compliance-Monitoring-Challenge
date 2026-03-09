# Implements SLA guardrail checks based on Azure Monitor metric thresholds.
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Callable

from azure_compliance_monitor.azure_client import ArmClient, AzureApiError
from azure_compliance_monitor.config import FiltersConfig, resolve_subscriptions
from azure_compliance_monitor.filters import (
    apply_subscription_filters,
    filter_resource_ids,
    filter_rows_by_resource_id,
)
from azure_compliance_monitor.models import CheckResult, Finding

from .base import ComplianceCheck

METRICS_API_VERSION = "2018-01-01"
RESOURCE_GRAPH_API_VERSION = "2022-10-01"


def _get_comparator(operator: str) -> Callable[[float, float], bool]:
    ops: dict[str, Callable[[float, float], bool]] = {
        ">": lambda value, threshold: value > threshold,
        ">=": lambda value, threshold: value >= threshold,
        "<": lambda value, threshold: value < threshold,
        "<=": lambda value, threshold: value <= threshold,
        "==": lambda value, threshold: value == threshold,
        "!=": lambda value, threshold: value != threshold,
    }
    if operator not in ops:
        raise ValueError(f"Unsupported operator '{operator}'")
    return ops[operator]


class MetricThresholdCheck(ComplianceCheck):
    check_type = "metric_threshold"

    def run(
        self,
        arm_client: ArmClient,
        default_subscriptions: list[str],
        filters: FiltersConfig,
    ) -> CheckResult:
        result = CheckResult(name=self.name, check_type=self.check_type)
        self.apply_common_metadata(result)

        metric_name = str(self.config.get("metric_name", "")).strip()
        if not metric_name:
            result.passed = False
            result.errors.append("metric_name is required")
            result.summary = "Metric check missing metric_name"
            result.close()
            return result

        subscriptions = apply_subscription_filters(
            resolve_subscriptions(self.config, default_subscriptions),
            filters,
        )
        resource_ids = self._resolve_resource_ids()
        discovered_count_raw = 0
        auto_discovery_enabled = bool(self.config.get("auto_discover_resources", True))
        auto_discovery_used = False

        if not resource_ids and auto_discovery_enabled:
            auto_discovery_used = True
            try:
                resource_ids, discovered_count_raw = self._discover_resource_ids(
                    arm_client=arm_client,
                    subscriptions=subscriptions,
                    filters=filters,
                )
            except (AzureApiError, ValueError) as exc:
                result.passed = False
                result.errors.append(str(exc))
                result.summary = "Metric resource auto-discovery failed"
                result.metadata["auto_discovery_used"] = auto_discovery_used
                result.metadata["auto_discovery_enabled"] = auto_discovery_enabled
                result.metadata["subscriptions"] = subscriptions
                result.close()
                return result

        filtered_resource_ids = filter_resource_ids(resource_ids, filters)
        skip_if_no_resources = bool(self.config.get("skip_if_no_resources", False))
        if not resource_ids:
            if skip_if_no_resources:
                result.passed = True
                if auto_discovery_used:
                    result.summary = "Skipped: no resources discovered for this check."
                else:
                    result.summary = "Skipped: no resource identifiers configured."
                result.metadata["skipped"] = True
                result.metadata["auto_discovery_used"] = auto_discovery_used
                result.metadata["auto_discovery_enabled"] = auto_discovery_enabled
                result.metadata["subscriptions"] = subscriptions
                result.close()
                return result
            result.passed = False
            if auto_discovery_used:
                result.errors.append("No resources discovered for this metric check.")
                result.summary = "Metric check found no matching resources"
            else:
                result.errors.append("resource_id or resource_ids must be configured")
                result.summary = "Metric check missing resource identifiers"
            result.metadata["auto_discovery_used"] = auto_discovery_used
            result.metadata["auto_discovery_enabled"] = auto_discovery_enabled
            result.metadata["subscriptions"] = subscriptions
            result.close()
            return result
        if not filtered_resource_ids:
            result.passed = True
            result.summary = "No resources left after applying include/exclude filters."
            result.metadata["resource_count_raw"] = len(resource_ids)
            result.metadata["resource_count"] = 0
            result.metadata["resources_skipped_by_filter"] = len(resource_ids)
            result.metadata["auto_discovery_used"] = auto_discovery_used
            result.metadata["auto_discovery_enabled"] = auto_discovery_enabled
            result.metadata["subscriptions"] = subscriptions
            result.close()
            return result

        aggregation = str(self.config.get("aggregation", "Average"))
        aggregation_field = aggregation.lower()
        operator = str(self.config.get("operator", ">="))
        threshold = float(self.config.get("threshold", 0.0))
        interval = str(self.config.get("interval", "PT1H"))
        evaluation = str(self.config.get("evaluation", "average")).lower()
        lookback_hours = int(self.config.get("lookback_hours", 24))
        skip_if_no_data = bool(self.config.get("skip_if_no_data", False))
        point_operator = str(self.config.get("point_operator", "<="))
        point_threshold_raw = self.config.get("point_threshold")
        point_threshold = (
            float(point_threshold_raw)
            if point_threshold_raw is not None
            else threshold
        )

        try:
            comparator = _get_comparator(operator)
        except ValueError as exc:
            result.passed = False
            result.errors.append(str(exc))
            result.summary = "Metric check has invalid operator"
            result.close()
            return result

        point_comparator = None
        if evaluation in {"attainment", "attainment_percentage", "compliance_rate"}:
            try:
                point_comparator = _get_comparator(point_operator)
            except ValueError as exc:
                result.passed = False
                result.errors.append(str(exc))
                result.summary = "Metric check has invalid point_operator"
                result.close()
                return result

        window_end = datetime.now(timezone.utc)
        window_start = window_end - timedelta(hours=max(1, lookback_hours))
        timespan = f"{window_start.strftime('%Y-%m-%dT%H:%M:%SZ')}/{window_end.strftime('%Y-%m-%dT%H:%M:%SZ')}"

        values_evaluated = 0
        no_data_resources = 0
        attainment_points_total = 0
        attainment_points_passing = 0

        for resource_id in filtered_resource_ids:
            params = {
                "metricnames": metric_name,
                "timespan": timespan,
                "interval": interval,
                "aggregation": aggregation,
            }
            metric_namespace = self.config.get("metric_namespace")
            if metric_namespace:
                params["metricnamespace"] = str(metric_namespace)

            path = f"{resource_id}/providers/microsoft.insights/metrics"

            try:
                payload = arm_client.request(
                    "GET",
                    path,
                    api_version=METRICS_API_VERSION,
                    params=params,
                )
            except AzureApiError as exc:
                result.errors.append(f"{resource_id}: {exc}")
                continue

            try:
                value, point_stats = self._extract_metric_value(
                    payload=payload,
                    aggregation_field=aggregation_field,
                    evaluation=evaluation,
                    point_comparator=point_comparator,
                    point_threshold=point_threshold,
                )
            except ValueError as exc:
                result.errors.append(str(exc))
                break
            if value is None:
                no_data_resources += 1
                if skip_if_no_data:
                    continue
                result.errors.append(
                    f"{resource_id}: no datapoints found for metric '{metric_name}'"
                )
                continue

            attainment_points_total += point_stats["total_points"]
            attainment_points_passing += point_stats["passing_points"]
            values_evaluated += 1
            if not comparator(value, threshold):
                if evaluation in {"attainment", "attainment_percentage", "compliance_rate"}:
                    message = (
                        f"Metric '{metric_name}' attainment {value:.4f}% does not satisfy "
                        f"{operator} {threshold}%. "
                        f"(point condition: value {point_operator} {point_threshold})."
                    )
                else:
                    message = (
                        f"Metric '{metric_name}' value {value:.4f} does not satisfy "
                        f"{operator} {threshold}."
                    )
                result.findings.append(
                    Finding(
                        check_name=self.name,
                        check_type=self.check_type,
                        resource_id=resource_id,
                        message=message,
                        details={
                            "metric": metric_name,
                            "value": value,
                            "threshold": threshold,
                            "operator": operator,
                            "aggregation": aggregation,
                            "evaluation": evaluation,
                            "timespan": timespan,
                            "point_operator": point_operator,
                            "point_threshold": point_threshold,
                            "point_total": point_stats["total_points"],
                            "point_passing": point_stats["passing_points"],
                        },
                    )
                )

        result.metadata["metric_name"] = metric_name
        metric_namespace = self.config.get("metric_namespace")
        if metric_namespace:
            result.metadata["metric_namespace"] = str(metric_namespace)
        result.metadata["threshold"] = threshold
        result.metadata["operator"] = operator
        result.metadata["aggregation"] = aggregation
        result.metadata["evaluation"] = evaluation
        result.metadata["resource_count"] = len(filtered_resource_ids)
        result.metadata["resource_count_raw"] = len(resource_ids)
        result.metadata["resources_skipped_by_filter"] = len(resource_ids) - len(
            filtered_resource_ids
        )
        result.metadata["subscriptions"] = subscriptions
        result.metadata["auto_discovery_enabled"] = auto_discovery_enabled
        result.metadata["auto_discovery_used"] = auto_discovery_used
        result.metadata["auto_discovery_discovered_count_raw"] = discovered_count_raw
        result.metadata["values_evaluated"] = values_evaluated
        result.metadata["no_data_resources"] = no_data_resources
        result.metadata["skip_if_no_data"] = skip_if_no_data
        if evaluation in {"attainment", "attainment_percentage", "compliance_rate"}:
            result.metadata["point_operator"] = point_operator
            result.metadata["point_threshold"] = point_threshold
            result.metadata["attainment_points_total"] = attainment_points_total
            result.metadata["attainment_points_passing"] = attainment_points_passing

        result.passed = result.violation_count == 0 and result.error_count == 0
        result.summary = (
            f"Evaluated {values_evaluated}/{len(filtered_resource_ids)} resources for metric {metric_name}. "
            f"Violations: {result.violation_count}, Errors: {result.error_count}."
        )
        result.close()
        return result

    def _resolve_resource_ids(self) -> list[str]:
        single = self.config.get("resource_id")
        multiple = self.config.get("resource_ids")

        ids: list[str] = []
        if isinstance(single, str) and single.strip():
            ids.append(single.strip())

        if isinstance(multiple, list):
            for item in multiple:
                value = str(item).strip()
                if value:
                    ids.append(value)

        # Deduplicate while preserving order.
        seen: set[str] = set()
        unique_ids: list[str] = []
        for item in ids:
            if item in seen:
                continue
            seen.add(item)
            unique_ids.append(item)
        return unique_ids

    def _discover_resource_ids(
        self,
        arm_client: ArmClient,
        subscriptions: list[str],
        filters: FiltersConfig,
    ) -> tuple[list[str], int]:
        if not subscriptions:
            return [], 0

        resource_type = self._resolve_resource_type_for_discovery()
        if not resource_type:
            raise ValueError(
                "Auto-discovery requires metric_namespace or resource_type in check config."
            )

        where_clause = str(self.config.get("resource_graph_where") or "true")
        top = max(1, int(self.config.get("discovery_top", 1000)))
        max_discovered_resources = int(self.config.get("max_discovered_resources", 200))

        query = (
            "Resources "
            f"| where type =~ '{resource_type}' "
            f"| where {where_clause} "
            "| project id, subscriptionId, resourceGroup, type, kind"
        )

        payload = arm_client.request(
            "POST",
            "/providers/Microsoft.ResourceGraph/resources",
            api_version=RESOURCE_GRAPH_API_VERSION,
            json_body={
                "subscriptions": subscriptions,
                "query": query,
                "options": {
                    "$top": top,
                    "resultFormat": "objectArray",
                },
            },
        )

        rows = payload.get("data", [])
        if not isinstance(rows, list):
            return [], 0

        filtered_rows = filter_rows_by_resource_id(rows, filters)
        ids: list[str] = []
        seen: set[str] = set()
        for row in filtered_rows:
            if not isinstance(row, dict):
                continue
            resource_id = str(row.get("id") or "").strip()
            if not resource_id:
                continue
            key = resource_id.lower()
            if key in seen:
                continue
            seen.add(key)
            ids.append(resource_id)
            if max_discovered_resources > 0 and len(ids) >= max_discovered_resources:
                break

        return ids, len(rows)

    def _resolve_resource_type_for_discovery(self) -> str:
        explicit = str(self.config.get("resource_type") or "").strip().lower()
        if explicit:
            return explicit

        namespace = str(self.config.get("metric_namespace") or "").strip().lower()
        if namespace:
            return namespace

        return ""

    def _extract_metric_value(
        self,
        payload: dict,
        aggregation_field: str,
        evaluation: str,
        point_comparator: Callable[[float, float], bool] | None = None,
        point_threshold: float | None = None,
    ) -> tuple[float | None, dict[str, int]]:
        data_points: list[tuple[str, float]] = []
        for metric in payload.get("value", []) or []:
            for timeseries in metric.get("timeseries", []) or []:
                for entry in timeseries.get("data", []) or []:
                    raw_value = entry.get(aggregation_field)
                    if raw_value is None:
                        continue
                    timestamp = str(entry.get("timeStamp", ""))
                    data_points.append((timestamp, float(raw_value)))

        if not data_points:
            return None, {"total_points": 0, "passing_points": 0}

        stats = {"total_points": len(data_points), "passing_points": len(data_points)}

        if evaluation == "latest":
            return sorted(data_points, key=lambda item: item[0])[-1][1], stats
        if evaluation == "minimum":
            return min(value for _, value in data_points), stats
        if evaluation == "maximum":
            return max(value for _, value in data_points), stats
        if evaluation in {"average", "mean"}:
            total = sum(value for _, value in data_points)
            return total / len(data_points), stats
        if evaluation in {"attainment", "attainment_percentage", "compliance_rate"}:
            if point_comparator is None or point_threshold is None:
                raise ValueError(
                    "Attainment evaluation requires point_operator and point_threshold."
                )
            passing_points = sum(
                1 for _, value in data_points if point_comparator(value, point_threshold)
            )
            total_points = len(data_points)
            attainment = (passing_points * 100.0) / total_points
            return attainment, {
                "total_points": total_points,
                "passing_points": passing_points,
            }

        raise ValueError(
            "Unsupported evaluation mode. Use one of: latest, minimum, maximum, average, attainment_percentage"
        )
