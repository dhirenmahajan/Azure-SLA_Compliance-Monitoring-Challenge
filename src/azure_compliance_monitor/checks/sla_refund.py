# Calculates service-credit eligibility using service-specific SLA formula logic.
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from azure_compliance_monitor.azure_client import ArmClient, AzureApiError
from azure_compliance_monitor.config import FiltersConfig, resolve_subscriptions
from azure_compliance_monitor.filters import apply_subscription_filters, filter_rows_by_resource_id
from azure_compliance_monitor.models import CheckResult, Finding

from .base import ComplianceCheck

RESOURCE_GRAPH_API_VERSION = "2022-10-01"
RESOURCE_HEALTH_API_VERSION = "2025-05-01"
METRICS_API_VERSION = "2018-01-01"
WEB_SITES_API_VERSION = "2025-05-01"
STORAGE_RESOURCE_TYPE = "microsoft.storage/storageaccounts"
SQL_METRIC_NAMESPACE = "Microsoft.Sql/servers/databases"
SQL_SUCCESS_METRIC_CANDIDATES = [
    "connection_successful",
]
SQL_FAILURE_METRIC_CANDIDATES = [
    "connection_failed",
    "connection_failed_user_error",
    "connection_failed_internal",
    "connection_failed_resource_limit",
]
LEGAL_GRADE_MODES = {
    "sql_connection_minute_formula",
    "consumption_execution_based",
    "storage_availability_hourly_formula",
    "cosmos_availability_hourly_formula",
    "vm_availability_metric_formula",
    "app_service_healthcheck_minute_formula",
}

DEFAULT_SLA_PROFILES: list[dict[str, Any]] = [
    {
        "service_id": "virtual_machines",
        "service_name": "Azure Virtual Machines",
        "resource_types": ["microsoft.compute/virtualmachines"],
        "resource_graph_where": "true",
        "calculation_mode": "vm_availability_metric_formula",
        "sla_target_percent": 99.95,
        "credit_tiers": [
            {"uptime_less_than": 99.95, "credit_percent": 10},
            {"uptime_less_than": 99.0, "credit_percent": 25},
            {"uptime_less_than": 95.0, "credit_percent": 100},
        ],
        "sla_reference": "Virtual Machines SLA matrix (Availability Zones, Availability Set/Dedicated Host Group, and Single-Instance/Shared Disk by disk type), Jan 2026",
    },
    {
        "service_id": "app_service",
        "service_name": "Azure App Service",
        "resource_types": ["microsoft.web/sites"],
        "resource_graph_where": "tostring(kind) !contains 'functionapp'",
        "calculation_mode": "app_service_healthcheck_minute_formula",
        "sla_target_percent": 99.95,
        "credit_tiers": [
            {"uptime_less_than": 99.95, "credit_percent": 10},
            {"uptime_less_than": 99.0, "credit_percent": 25},
            {"uptime_less_than": 95.0, "credit_percent": 100},
        ],
        "sla_reference": "App Service section, Apps without Availability Zones table (Jan 2026 SLA doc)",
    },
    {
        "service_id": "azure_functions",
        "service_name": "Azure Functions",
        "resource_types": ["microsoft.web/sites"],
        "resource_graph_where": "tostring(kind) contains 'functionapp'",
        "calculation_mode": "functions_plan_aware_formula",
        "sla_target_percent": 99.95,
        "credit_tiers": [
            {"uptime_less_than": 99.95, "credit_percent": 10},
            {"uptime_less_than": 99.0, "credit_percent": 25},
            {"uptime_less_than": 95.0, "credit_percent": 100},
        ],
        "sla_reference": "Azure Functions section, Consumption/Flex/Premium/Dedicated table (Jan 2026 SLA doc). Consumption uses execution-based uptime when available.",
    },
    {
        "service_id": "storage_accounts",
        "service_name": "Azure Storage Accounts (Write Path)",
        "resource_types": [STORAGE_RESOURCE_TYPE],
        "resource_graph_where": "true",
        "calculation_mode": "storage_availability_hourly_formula",
        "sla_target_percent": 99.9,
        "credit_tiers": [
            {"uptime_less_than": 99.9, "credit_percent": 10},
            {"uptime_less_than": 99.0, "credit_percent": 25},
        ],
        "storage_use_sla_matrix": True,
        "storage_request_mode": "write",
        "storage_access_tier_group": "auto",
        "sla_reference": "Storage Accounts SLA matrix by tier/redundancy/read-write (Jan 2026 SLA doc)",
    },
    {
        "service_id": "storage_accounts_read",
        "service_name": "Azure Storage Accounts (Read Path)",
        "resource_types": [STORAGE_RESOURCE_TYPE],
        "resource_graph_where": "isnotempty(properties.primaryEndpoints.blob)",
        "calculation_mode": "storage_availability_hourly_formula",
        "sla_target_percent": 99.9,
        "credit_tiers": [
            {"uptime_less_than": 99.9, "credit_percent": 10},
            {"uptime_less_than": 99.0, "credit_percent": 25},
        ],
        "storage_use_sla_matrix": True,
        "storage_request_mode": "read",
        "storage_access_tier_group": "auto",
        "sla_reference": "Storage Accounts SLA matrix by tier/redundancy/read-write (Jan 2026 SLA doc)",
    },
    {
        "service_id": "azure_sql_database",
        "service_name": "Azure SQL Database",
        "resource_types": ["microsoft.sql/servers/databases"],
        "resource_graph_where": "name !~ 'master'",
        "calculation_mode": "sql_connection_minute_formula",
        "sla_target_percent": 99.99,
        "credit_tiers": [
            {"uptime_less_than": 99.99, "credit_percent": 10},
            {"uptime_less_than": 99.0, "credit_percent": 25},
            {"uptime_less_than": 95.0, "credit_percent": 100},
        ],
        "sla_reference": "Azure SQL Database SLA matrix (zone redundant vs non-zone/basic/standard), Jan 2026",
    },
    {
        "service_id": "azure_cosmos_db",
        "service_name": "Azure Cosmos DB",
        "resource_types": ["microsoft.documentdb/databaseaccounts"],
        "resource_graph_where": "array_length(properties.locations) == 1",
        "calculation_mode": "cosmos_availability_hourly_formula",
        "sla_target_percent": 99.99,
        "credit_tiers": [
            {"uptime_less_than": 99.99, "credit_percent": 10},
            {"uptime_less_than": 99.0, "credit_percent": 25},
        ],
        "sla_reference": "Azure Cosmos DB single-region Availability Percentage table (Jan 2026 SLA doc)",
    },
]


class SlaRefundEligibilityCheck(ComplianceCheck):
    check_type = "sla_refund_eligibility"

    def run(
        self,
        arm_client: ArmClient,
        default_subscriptions: list[str],
        filters: FiltersConfig,
    ) -> CheckResult:
        result = CheckResult(name=self.name, check_type=self.check_type)
        self.apply_common_metadata(result)

        lookback_days = max(1, int(self.config.get("lookback_days", 30)))
        max_pages = max(1, int(self.config.get("max_pages", 10)))
        top = max(1, int(self.config.get("top", 300)))
        max_resources_per_service = max(1, int(self.config.get("max_resources_per_service", 50)))
        fail_on_refund_eligibility = bool(self.config.get("fail_on_refund_eligibility", True))
        fail_on_downtime_events = bool(self.config.get("fail_on_downtime_events", False))

        subscriptions = apply_subscription_filters(
            resolve_subscriptions(self.config, default_subscriptions),
            filters,
        )
        if not subscriptions:
            result.passed = False
            result.errors.append("No subscriptions available after applying filters.")
            result.summary = "SLA eligibility check could not run because subscription scope is empty."
            result.close()
            return result

        window_end = datetime.now(timezone.utc)
        window_start = window_end - timedelta(days=lookback_days)
        window_minutes = max(1.0, (window_end - window_start).total_seconds() / 60.0)

        service_profiles = self._resolve_service_profiles()

        service_summaries: list[dict[str, Any]] = []
        refund_eligible_services = 0
        downtime_services = 0

        for profile in service_profiles:
            try:
                resources = self._discover_resources(
                    arm_client=arm_client,
                    subscriptions=subscriptions,
                    profile=profile,
                    top=top,
                )
            except AzureApiError as exc:
                result.errors.append(
                    f"{profile.get('service_name', profile.get('service_id', 'service'))}: {exc}"
                )
                continue

            filtered_resources = filter_rows_by_resource_id(resources, filters)
            if len(filtered_resources) > max_resources_per_service:
                filtered_resources = filtered_resources[:max_resources_per_service]

            summary = self._evaluate_service(
                arm_client=arm_client,
                profile=profile,
                resources=filtered_resources,
                window_start=window_start,
                window_end=window_end,
                window_minutes=window_minutes,
                max_pages=max_pages,
            )
            service_summaries.append(summary)

            if summary["refund_eligible"]:
                refund_eligible_services += 1
                result.findings.append(
                    Finding(
                        check_name=self.name,
                        check_type=self.check_type,
                        severity="high",
                        message=(
                            f"{summary['service_name']}: potential service credit "
                            f"{summary['potential_service_credit_percent']}% (worst observed uptime "
                            f"{summary['worst_uptime_percent']:.4f}%)."
                        ),
                        details=summary,
                    )
                )
            elif summary["downtime_event_count"] > 0:
                downtime_services += 1
                result.findings.append(
                    Finding(
                        check_name=self.name,
                        check_type=self.check_type,
                        severity="medium",
                        message=(
                            f"{summary['service_name']}: downtime events observed "
                            f"({summary['downtime_event_count']}) but no service credit threshold crossed."
                        ),
                        details=summary,
                    )
                )

        result.metadata["subscriptions"] = subscriptions
        result.metadata["lookback_days"] = lookback_days
        result.metadata["window_start"] = _iso(window_start)
        result.metadata["window_end"] = _iso(window_end)
        result.metadata["services_evaluated"] = len(service_summaries)
        result.metadata["refund_eligible_services"] = refund_eligible_services
        result.metadata["downtime_services"] = downtime_services
        result.metadata["sla_source_document"] = (
            "OnlineSvcsConsolidatedSLA(WW)(English)(January2026)CR (2) (1).docx"
        )
        result.metadata["sla_results"] = service_summaries

        pass_refund_gate = (not fail_on_refund_eligibility) or refund_eligible_services == 0
        pass_downtime_gate = (not fail_on_downtime_events) or downtime_services == 0
        result.passed = result.error_count == 0 and pass_refund_gate and pass_downtime_gate
        result.summary = (
            f"Evaluated {len(service_summaries)} services over {lookback_days} day(s). "
            f"Refund-eligible services: {refund_eligible_services}, "
            f"services with downtime: {downtime_services}, errors: {result.error_count}."
        )
        result.close()
        return result

    def _resolve_service_profiles(self) -> list[dict[str, Any]]:
        raw = self.config.get("services")
        if not isinstance(raw, list) or not raw:
            return [dict(item) for item in DEFAULT_SLA_PROFILES]

        profiles: list[dict[str, Any]] = []
        for entry in raw:
            if not isinstance(entry, dict):
                continue
            service_name = str(entry.get("service_name") or entry.get("service_id") or "").strip()
            resource_types = entry.get("resource_types")
            if not service_name or not isinstance(resource_types, list) or not resource_types:
                continue

            tiers = self._normalize_credit_tiers(entry.get("credit_tiers"))
            profiles.append(
                {
                    "service_id": str(entry.get("service_id") or service_name).strip().lower().replace(" ", "_"),
                    "service_name": service_name,
                    "resource_types": [str(item).strip().lower() for item in resource_types if str(item).strip()],
                    "resource_graph_where": str(entry.get("resource_graph_where") or "true"),
                    "calculation_mode": str(entry.get("calculation_mode") or "resource_health_proxy"),
                    "sla_target_percent": float(entry.get("sla_target_percent", 99.9)),
                    "credit_tiers": tiers,
                    "sla_reference": str(entry.get("sla_reference") or "Configured in monitor config"),
                    "storage_use_sla_matrix": bool(entry.get("storage_use_sla_matrix", False)),
                    "storage_request_mode": str(entry.get("storage_request_mode") or "write"),
                    "storage_access_tier_group": str(
                        entry.get("storage_access_tier_group") or "auto"
                    ),
                    "storage_redundancy_override": str(
                        entry.get("storage_redundancy_override") or ""
                    ),
                }
            )

        return profiles or [dict(item) for item in DEFAULT_SLA_PROFILES]

    def _normalize_credit_tiers(self, raw: Any) -> list[dict[str, float]]:
        if not isinstance(raw, list) or not raw:
            return [
                {"uptime_less_than": 99.9, "credit_percent": 10.0},
                {"uptime_less_than": 99.0, "credit_percent": 25.0},
            ]

        tiers: list[dict[str, float]] = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            try:
                uptime_less_than = float(item.get("uptime_less_than"))
                credit_percent = float(item.get("credit_percent"))
            except (TypeError, ValueError):
                continue
            tiers.append(
                {
                    "uptime_less_than": uptime_less_than,
                    "credit_percent": credit_percent,
                }
            )

        return tiers or [
            {"uptime_less_than": 99.9, "credit_percent": 10.0},
            {"uptime_less_than": 99.0, "credit_percent": 25.0},
        ]

    def _discover_resources(
        self,
        arm_client: ArmClient,
        subscriptions: list[str],
        profile: dict[str, Any],
        top: int,
    ) -> list[dict[str, Any]]:
        quoted_types = ", ".join(
            f"'{resource_type}'" for resource_type in profile["resource_types"]
        )
        where_clause = str(profile.get("resource_graph_where") or "true")

        query = (
            "Resources "
            f"| where type in~ ({quoted_types}) "
            f"| where {where_clause} "
            "| project id, name, type, kind, subscriptionId, resourceGroup, location, "
            "skuName=tostring(sku.name), sqlTier=tostring(sku.tier), "
            "accessTier=tostring(properties.accessTier), "
            "appRedundancyMode=tostring(properties.redundancyMode), "
            "appZoneRedundant=tobool(properties.zoneRedundant), "
            "appZones=zones, "
            "cosmosLocations=properties.locations, "
            "cosmosWriteLocations=properties.writeLocations, "
            "cosmosReadLocations=properties.readLocations, "
            "cosmosMultiWrite=tobool(properties.enableMultipleWriteLocations), "
            "zoneRedundant=tobool(properties.zoneRedundant), "
            "vmAvailabilitySetId=tostring(properties.availabilitySet.id), "
            "vmHostId=tostring(properties.host.id), "
            "vmHostGroupId=tostring(properties.hostGroup.id), "
            "vmZones=zones, "
            "vmOsDiskType=tostring(properties.storageProfile.osDisk.managedDisk.storageAccountType), "
            "vmDataDiskTypes=properties.storageProfile.dataDisks"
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
            return []
        return [row for row in rows if isinstance(row, dict)]

    def _evaluate_service(
        self,
        arm_client: ArmClient,
        profile: dict[str, Any],
        resources: list[dict[str, Any]],
        window_start: datetime,
        window_end: datetime,
        window_minutes: float,
        max_pages: int,
    ) -> dict[str, Any]:
        worst_uptime: float | None = None
        potential_credit = 0.0
        downtime_minutes_total = 0.0
        downtime_events_total = 0
        unsupported_count = 0
        evaluated_count = 0
        resources_with_downtime = 0
        resource_samples: list[dict[str, Any]] = []
        target_values: list[float] = []
        rule_counts: dict[str, int] = {}
        function_sla_modes: dict[str, int] = {}
        function_plan_counts: dict[str, int] = {}
        calculation_mode_counts: dict[str, int] = {}
        legal_grade_resources = 0
        proxy_grade_resources = 0
        vm_group_context = self._build_vm_group_context(resources) if self._is_vm_profile(profile) else None

        for row in resources:
            resource_id = str(row.get("id") or "").strip()
            if not resource_id:
                continue

            function_eval: dict[str, Any] | None = None
            sql_eval: dict[str, Any] | None = None
            metric_eval: dict[str, Any] | None = None
            calculation_mode = "resource_health_proxy"
            uptime_override: float | None = None
            if self._is_functions_profile(profile):
                function_eval = self._evaluate_function_resource(
                    arm_client=arm_client,
                    resource_id=resource_id,
                    window_start=window_start,
                    window_end=window_end,
                    window_minutes=window_minutes,
                    max_pages=max_pages,
                )
                function_mode = str(function_eval.get("calculation_mode") or "unknown")
                function_plan = str(function_eval.get("plan_class") or "unknown")
                function_sla_modes[function_mode] = function_sla_modes.get(function_mode, 0) + 1
                function_plan_counts[function_plan] = function_plan_counts.get(function_plan, 0) + 1
                downtime_minutes = float(function_eval.get("downtime_minutes", 0.0))
                downtime_events = int(function_eval.get("downtime_events", 0))
                current_state = str(function_eval.get("current_state") or "Unknown")
                unsupported = bool(function_eval.get("unsupported", False))
                calculation_mode = function_mode
                if function_eval.get("uptime_percent_override") is not None:
                    uptime_override = float(function_eval["uptime_percent_override"])
            elif self._is_sql_profile(profile) and self._profile_prefers_sql_official_formula(profile):
                sql_eval = self._evaluate_sql_resource_official_formula(
                    arm_client=arm_client,
                    resource_id=resource_id,
                    window_start=window_start,
                    window_end=window_end,
                )
                calculation_mode = str(sql_eval.get("calculation_mode") or "sql_formula_unavailable")
                if bool(sql_eval.get("official_formula_applied")):
                    downtime_minutes = float(sql_eval.get("downtime_minutes", 0.0))
                    downtime_events = int(sql_eval.get("downtime_events", 0))
                    current_state = "MeasuredByConnectionAttempts"
                    unsupported = False
                    if sql_eval.get("uptime_percent_override") is not None:
                        uptime_override = float(sql_eval["uptime_percent_override"])
                else:
                    downtime_minutes, downtime_events, current_state, unsupported = self._evaluate_resource_downtime(
                        arm_client=arm_client,
                        resource_id=resource_id,
                        window_start=window_start,
                        window_end=window_end,
                        max_pages=max_pages,
                    )
                    sql_eval["fallback_mode"] = "resource_health_proxy"
                    sql_eval["fallback_downtime_minutes"] = round(downtime_minutes, 3)
                    sql_eval["fallback_downtime_events"] = downtime_events
                    calculation_mode = str(
                        sql_eval.get("calculation_mode")
                        or "sql_formula_unavailable_resource_health_fallback"
                    )
            elif self._is_storage_profile(profile) and self._profile_uses_mode(
                profile, {"storage_availability_hourly_formula"}
            ):
                metric_eval = self._evaluate_percent_metric_formula(
                    arm_client=arm_client,
                    resource_id=resource_id,
                    window_start=window_start,
                    window_end=window_end,
                    metric_namespace="Microsoft.Storage/storageAccounts",
                    metric_candidates=["Availability"],
                    interval="PT1H",
                    aggregation="Average",
                    calculation_mode="storage_availability_hourly_formula",
                    reason="Storage SLA formula driven by hourly availability percentage.",
                    treat_any_drop_as_downtime=True,
                )
                calculation_mode = str(metric_eval.get("calculation_mode") or "storage_formula_unavailable")
                if bool(metric_eval.get("official_formula_applied")):
                    uptime_override = float(metric_eval.get("uptime_percent_override") or 0.0)
                    downtime_minutes = float(metric_eval.get("downtime_minutes", 0.0))
                    downtime_events = int(metric_eval.get("downtime_events", 0))
                    current_state = "MeasuredByAvailabilityMetric"
                    unsupported = False
                else:
                    downtime_minutes, downtime_events, current_state, unsupported = self._evaluate_resource_downtime(
                        arm_client=arm_client,
                        resource_id=resource_id,
                        window_start=window_start,
                        window_end=window_end,
                        max_pages=max_pages,
                    )
                    metric_eval["fallback_mode"] = "resource_health_proxy"
                    metric_eval["fallback_downtime_minutes"] = round(downtime_minutes, 3)
                    metric_eval["fallback_downtime_events"] = downtime_events
            elif self._is_cosmos_profile(profile) and self._profile_uses_mode(
                profile, {"cosmos_availability_hourly_formula"}
            ):
                metric_eval = self._evaluate_percent_metric_formula(
                    arm_client=arm_client,
                    resource_id=resource_id,
                    window_start=window_start,
                    window_end=window_end,
                    metric_namespace="Microsoft.DocumentDB/databaseAccounts",
                    metric_candidates=["ServiceAvailability", "Availability"],
                    interval="PT1H",
                    aggregation="Average",
                    calculation_mode="cosmos_availability_hourly_formula",
                    reason="Cosmos availability formula computed from hourly service availability percentage.",
                    treat_any_drop_as_downtime=True,
                )
                calculation_mode = str(metric_eval.get("calculation_mode") or "cosmos_formula_unavailable")
                if bool(metric_eval.get("official_formula_applied")):
                    uptime_override = float(metric_eval.get("uptime_percent_override") or 0.0)
                    downtime_minutes = float(metric_eval.get("downtime_minutes", 0.0))
                    downtime_events = int(metric_eval.get("downtime_events", 0))
                    current_state = "MeasuredByAvailabilityMetric"
                    unsupported = False
                else:
                    downtime_minutes, downtime_events, current_state, unsupported = self._evaluate_resource_downtime(
                        arm_client=arm_client,
                        resource_id=resource_id,
                        window_start=window_start,
                        window_end=window_end,
                        max_pages=max_pages,
                    )
                    metric_eval["fallback_mode"] = "resource_health_proxy"
                    metric_eval["fallback_downtime_minutes"] = round(downtime_minutes, 3)
                    metric_eval["fallback_downtime_events"] = downtime_events
            elif self._is_app_service_profile(profile) and self._profile_uses_mode(
                profile, {"app_service_healthcheck_minute_formula"}
            ):
                metric_eval = self._evaluate_percent_metric_formula(
                    arm_client=arm_client,
                    resource_id=resource_id,
                    window_start=window_start,
                    window_end=window_end,
                    metric_namespace="Microsoft.Web/sites",
                    metric_candidates=["HealthCheckStatus"],
                    interval="PT1M",
                    aggregation="Average",
                    calculation_mode="app_service_healthcheck_minute_formula",
                    reason="App Service minute-level deployment availability from HealthCheckStatus.",
                    treat_any_drop_as_downtime=True,
                )
                calculation_mode = str(metric_eval.get("calculation_mode") or "app_service_formula_unavailable")
                if bool(metric_eval.get("official_formula_applied")):
                    uptime_override = float(metric_eval.get("uptime_percent_override") or 0.0)
                    downtime_minutes = float(metric_eval.get("downtime_minutes", 0.0))
                    downtime_events = int(metric_eval.get("downtime_events", 0))
                    current_state = "MeasuredByHealthCheckStatus"
                    unsupported = False
                else:
                    downtime_minutes, downtime_events, current_state, unsupported = self._evaluate_resource_downtime(
                        arm_client=arm_client,
                        resource_id=resource_id,
                        window_start=window_start,
                        window_end=window_end,
                        max_pages=max_pages,
                    )
                    metric_eval["fallback_mode"] = "resource_health_proxy"
                    metric_eval["fallback_downtime_minutes"] = round(downtime_minutes, 3)
                    metric_eval["fallback_downtime_events"] = downtime_events
            elif self._is_vm_profile(profile) and self._profile_uses_mode(
                profile, {"vm_availability_metric_formula"}
            ):
                metric_eval = self._evaluate_percent_metric_formula(
                    arm_client=arm_client,
                    resource_id=resource_id,
                    window_start=window_start,
                    window_end=window_end,
                    metric_namespace="Microsoft.Compute/virtualMachines",
                    metric_candidates=["VmAvailabilityMetric"],
                    interval="PT1H",
                    aggregation="Average",
                    calculation_mode="vm_availability_metric_formula",
                    reason="VM SLA availability formula computed from VmAvailabilityMetric.",
                    treat_any_drop_as_downtime=True,
                )
                calculation_mode = str(metric_eval.get("calculation_mode") or "vm_formula_unavailable")
                if bool(metric_eval.get("official_formula_applied")):
                    uptime_override = float(metric_eval.get("uptime_percent_override") or 0.0)
                    downtime_minutes = float(metric_eval.get("downtime_minutes", 0.0))
                    downtime_events = int(metric_eval.get("downtime_events", 0))
                    current_state = "MeasuredByVmAvailabilityMetric"
                    unsupported = False
                else:
                    downtime_minutes, downtime_events, current_state, unsupported = self._evaluate_resource_downtime(
                        arm_client=arm_client,
                        resource_id=resource_id,
                        window_start=window_start,
                        window_end=window_end,
                        max_pages=max_pages,
                    )
                    metric_eval["fallback_mode"] = "resource_health_proxy"
                    metric_eval["fallback_downtime_minutes"] = round(downtime_minutes, 3)
                    metric_eval["fallback_downtime_events"] = downtime_events
            else:
                downtime_minutes, downtime_events, current_state, unsupported = self._evaluate_resource_downtime(
                    arm_client=arm_client,
                    resource_id=resource_id,
                    window_start=window_start,
                    window_end=window_end,
                    max_pages=max_pages,
                )
            if unsupported:
                unsupported_count += 1
                continue

            evaluated_count += 1
            calculation_mode_counts[calculation_mode] = (
                calculation_mode_counts.get(calculation_mode, 0) + 1
            )
            if calculation_mode in LEGAL_GRADE_MODES:
                legal_grade_resources += 1
            else:
                proxy_grade_resources += 1
            if downtime_minutes > 0 or downtime_events > 0:
                resources_with_downtime += 1

            if uptime_override is not None:
                uptime_percent = float(uptime_override)
            else:
                uptime_percent = max(0.0, 100.0 * (window_minutes - downtime_minutes) / window_minutes)
            effective = self._resolve_effective_sla_for_resource(
                profile=profile,
                row=row,
                arm_client=arm_client,
                vm_group_context=vm_group_context,
            )
            effective_tiers = effective["credit_tiers"]
            effective_target = float(effective["sla_target_percent"])
            effective_rule = str(effective.get("rule_label") or "default")
            target_values.append(effective_target)
            rule_counts[effective_rule] = rule_counts.get(effective_rule, 0) + 1
            credit_percent = _determine_credit_percent(uptime_percent, effective_tiers)

            worst_uptime = uptime_percent if worst_uptime is None else min(worst_uptime, uptime_percent)
            potential_credit = max(potential_credit, credit_percent)
            downtime_minutes_total += downtime_minutes
            downtime_events_total += downtime_events

            if len(resource_samples) < 10:
                resource_samples.append(
                    {
                        "resource_id": resource_id,
                        "resource_name": row.get("name"),
                        "resource_type": row.get("type"),
                        "uptime_percent": round(uptime_percent, 6),
                        "downtime_minutes": round(downtime_minutes, 3),
                        "downtime_events": downtime_events,
                        "current_state": current_state,
                        "credit_percent": credit_percent,
                        "effective_sla_target_percent": effective_target,
                        "effective_credit_tiers": effective_tiers,
                        "effective_sla_rule": effective_rule,
                        "function_sla_calculation_mode": (
                            function_eval.get("calculation_mode")
                            if function_eval is not None
                            else None
                        ),
                        "function_plan_class": (
                            function_eval.get("plan_class")
                            if function_eval is not None
                            else None
                        ),
                        "function_execution_stats": (
                            function_eval.get("execution_stats")
                            if function_eval is not None
                            else None
                        ),
                        "sql_formula_evidence": (
                            sql_eval if sql_eval is not None else None
                        ),
                        "metric_formula_evidence": (
                            metric_eval if metric_eval is not None else None
                        ),
                        "calculation_mode": calculation_mode,
                        "legal_grade_evidence": calculation_mode in LEGAL_GRADE_MODES,
                    }
                )

        resolved_target = min(target_values) if target_values else float(profile["sla_target_percent"])

        return {
            "service_id": profile["service_id"],
            "service_name": profile["service_name"],
            "resource_types": profile["resource_types"],
            "sla_reference": profile["sla_reference"],
            "sla_target_percent": resolved_target,
            "credit_tiers": profile["credit_tiers"],
            "effective_sla_targets_percent": sorted({round(value, 3) for value in target_values}),
            "effective_sla_rule_counts": rule_counts,
            "function_sla_mode_counts": function_sla_modes,
            "function_plan_counts": function_plan_counts,
            "calculation_mode_counts": calculation_mode_counts,
            "legal_grade_resources": legal_grade_resources,
            "proxy_grade_resources": proxy_grade_resources,
            "legal_grade_ready": evaluated_count > 0 and proxy_grade_resources == 0,
            "resources_discovered": len(resources),
            "resources_evaluated": evaluated_count,
            "resources_unsupported_by_resource_health": unsupported_count,
            "resources_with_downtime": resources_with_downtime,
            "downtime_event_count": downtime_events_total,
            "total_downtime_minutes": round(downtime_minutes_total, 3),
            "worst_uptime_percent": round(worst_uptime, 6) if worst_uptime is not None else 100.0,
            "potential_service_credit_percent": potential_credit,
            "refund_eligible": potential_credit > 0,
            "resource_samples": resource_samples,
        }

    def _resolve_effective_sla_for_resource(
        self,
        profile: dict[str, Any],
        row: dict[str, Any],
        arm_client: ArmClient,
        vm_group_context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        del arm_client
        default = {
            "sla_target_percent": float(profile["sla_target_percent"]),
            "credit_tiers": list(profile["credit_tiers"]),
            "rule_label": "default",
        }
        if self._is_vm_profile(profile):
            return self._resolve_vm_sla_for_resource(row, vm_group_context or {})
        if self._is_sql_profile(profile):
            return self._resolve_sql_sla_for_resource(row)
        if self._is_app_service_profile(profile):
            return self._resolve_app_service_sla_for_resource(row)
        if self._is_cosmos_profile(profile):
            return self._resolve_cosmos_sla_for_resource(row)
        if not self._is_storage_profile(profile):
            return default
        if not bool(profile.get("storage_use_sla_matrix", False)):
            return default

        request_mode = _normalize_storage_request_mode(profile.get("storage_request_mode"))
        tier_group = _resolve_storage_tier_group(
            row=row,
            configured_tier_group=profile.get("storage_access_tier_group"),
        )
        redundancy = _resolve_storage_redundancy(
            row=row,
            configured_override=profile.get("storage_redundancy_override"),
        )
        target_percent, credit_tiers = _resolve_storage_credit_tiers(
            request_mode=request_mode,
            tier_group=tier_group,
            redundancy=redundancy,
        )
        return {
            "sla_target_percent": target_percent,
            "credit_tiers": credit_tiers,
            "rule_label": f"storage:{tier_group}:{request_mode}:{redundancy}",
        }

    def _is_storage_profile(self, profile: dict[str, Any]) -> bool:
        resource_types = profile.get("resource_types")
        if not isinstance(resource_types, list):
            return False
        return any(str(item).strip().lower() == STORAGE_RESOURCE_TYPE for item in resource_types)

    def _is_vm_profile(self, profile: dict[str, Any]) -> bool:
        return str(profile.get("service_id") or "").strip().lower() == "virtual_machines"

    def _is_sql_profile(self, profile: dict[str, Any]) -> bool:
        return str(profile.get("service_id") or "").strip().lower() == "azure_sql_database"

    def _is_functions_profile(self, profile: dict[str, Any]) -> bool:
        return str(profile.get("service_id") or "").strip().lower() == "azure_functions"

    def _is_app_service_profile(self, profile: dict[str, Any]) -> bool:
        return str(profile.get("service_id") or "").strip().lower() == "app_service"

    def _is_cosmos_profile(self, profile: dict[str, Any]) -> bool:
        return str(profile.get("service_id") or "").strip().lower() == "azure_cosmos_db"

    def _profile_prefers_sql_official_formula(self, profile: dict[str, Any]) -> bool:
        mode = str(profile.get("calculation_mode") or "").strip().lower()
        if not mode:
            return True
        return mode in {"sql_connection_minute_formula", "official", "official_formula"}

    def _profile_uses_mode(self, profile: dict[str, Any], accepted_modes: set[str]) -> bool:
        mode = str(profile.get("calculation_mode") or "").strip().lower()
        if not mode:
            return False
        return mode in accepted_modes

    def _build_vm_group_context(self, resources: list[dict[str, Any]]) -> dict[str, Any]:
        zone_groups: dict[tuple[str, str], dict[str, Any]] = {}
        availability_set_counts: dict[str, int] = {}
        host_group_counts: dict[str, int] = {}

        for row in resources:
            if not isinstance(row, dict):
                continue
            subscription = _normalize_id(row.get("subscriptionId"))
            location = str(row.get("location") or "").strip().lower()
            zone = _extract_first_vm_zone(row.get("vmZones"))
            if subscription and location and zone:
                key = (subscription, location)
                entry = zone_groups.setdefault(key, {"count": 0, "zones": set()})
                entry["count"] += 1
                entry["zones"].add(zone)

            availability_set_id = _normalize_id(row.get("vmAvailabilitySetId"))
            if availability_set_id:
                availability_set_counts[availability_set_id] = (
                    availability_set_counts.get(availability_set_id, 0) + 1
                )

            host_group_id = _normalize_id(row.get("vmHostGroupId") or row.get("vmHostId"))
            if host_group_id:
                host_group_counts[host_group_id] = host_group_counts.get(host_group_id, 0) + 1

        return {
            "zone_groups": zone_groups,
            "availability_set_counts": availability_set_counts,
            "host_group_counts": host_group_counts,
        }

    def _resolve_vm_sla_for_resource(
        self,
        row: dict[str, Any],
        vm_group_context: dict[str, Any],
    ) -> dict[str, Any]:
        subscription = _normalize_id(row.get("subscriptionId"))
        location = str(row.get("location") or "").strip().lower()
        zone = _extract_first_vm_zone(row.get("vmZones"))
        zone_groups = vm_group_context.get("zone_groups") or {}
        availability_set_counts = vm_group_context.get("availability_set_counts") or {}
        host_group_counts = vm_group_context.get("host_group_counts") or {}
        availability_set_id = _normalize_id(row.get("vmAvailabilitySetId"))
        host_group_id = _normalize_id(row.get("vmHostGroupId") or row.get("vmHostId"))
        disk_profile = _resolve_vm_disk_profile(row)
        has_shared_disk = bool(disk_profile.get("has_shared_disk", False))
        disk_class = str(disk_profile.get("disk_class") or "premium")

        if subscription and location and zone:
            zone_entry = zone_groups.get((subscription, location))
            if isinstance(zone_entry, dict):
                zone_count = int(zone_entry.get("count", 0))
                zones = zone_entry.get("zones") or set()
                if zone_count >= 2 and len(zones) >= 2:
                    return {
                        "sla_target_percent": 99.99,
                        "credit_tiers": [
                            {"uptime_less_than": 99.99, "credit_percent": 10.0},
                            {"uptime_less_than": 99.0, "credit_percent": 25.0},
                            {"uptime_less_than": 95.0, "credit_percent": 100.0},
                        ],
                        "rule_label": "vm:availability_zones_multi_instance",
                    }

        in_availability_set = bool(
            availability_set_id and int(availability_set_counts.get(availability_set_id, 0)) >= 2
        )
        in_dedicated_host_group = bool(
            host_group_id and int(host_group_counts.get(host_group_id, 0)) >= 2
        )
        if (in_availability_set or in_dedicated_host_group) and not has_shared_disk:
            return {
                "sla_target_percent": 99.95,
                "credit_tiers": [
                    {"uptime_less_than": 99.95, "credit_percent": 10.0},
                    {"uptime_less_than": 99.0, "credit_percent": 25.0},
                    {"uptime_less_than": 95.0, "credit_percent": 100.0},
                ],
                "rule_label": "vm:availability_set_or_dedicated_host_group",
            }

        if disk_class == "standard_hdd":
            return {
                "sla_target_percent": 95.0,
                "credit_tiers": [
                    {"uptime_less_than": 95.0, "credit_percent": 10.0},
                    {"uptime_less_than": 92.0, "credit_percent": 25.0},
                    {"uptime_less_than": 90.0, "credit_percent": 100.0},
                ],
                "rule_label": "vm:single_or_shared_disk:standard_hdd",
            }
        if disk_class == "standard_ssd":
            return {
                "sla_target_percent": 99.5,
                "credit_tiers": [
                    {"uptime_less_than": 99.5, "credit_percent": 10.0},
                    {"uptime_less_than": 95.0, "credit_percent": 25.0},
                    {"uptime_less_than": 90.0, "credit_percent": 100.0},
                ],
                "rule_label": "vm:single_or_shared_disk:standard_ssd",
            }
        return {
            "sla_target_percent": 99.9,
            "credit_tiers": [
                {"uptime_less_than": 99.9, "credit_percent": 10.0},
                {"uptime_less_than": 99.0, "credit_percent": 25.0},
                {"uptime_less_than": 95.0, "credit_percent": 100.0},
            ],
            "rule_label": "vm:single_or_shared_disk:premium_or_ultra",
        }

    def _resolve_sql_sla_for_resource(self, row: dict[str, Any]) -> dict[str, Any]:
        tier = str(row.get("sqlTier") or "").strip().lower().replace(" ", "")
        zone_redundant = _to_bool(row.get("zoneRedundant"))
        zr_tiers = {"generalpurpose", "businesscritical", "premium", "hyperscale"}
        if zone_redundant and tier in zr_tiers:
            return {
                "sla_target_percent": 99.995,
                "credit_tiers": [
                    {"uptime_less_than": 99.995, "credit_percent": 10.0},
                    {"uptime_less_than": 99.0, "credit_percent": 25.0},
                    {"uptime_less_than": 95.0, "credit_percent": 100.0},
                ],
                "rule_label": f"sql:zone_redundant:{tier or 'unknown'}",
            }

        return {
            "sla_target_percent": 99.99,
            "credit_tiers": [
                {"uptime_less_than": 99.99, "credit_percent": 10.0},
                {"uptime_less_than": 99.0, "credit_percent": 25.0},
                {"uptime_less_than": 95.0, "credit_percent": 100.0},
            ],
            "rule_label": f"sql:standard_availability:{tier or 'unknown'}",
        }

    def _resolve_app_service_sla_for_resource(self, row: dict[str, Any]) -> dict[str, Any]:
        redundancy_mode = str(row.get("appRedundancyMode") or "").strip().lower()
        zone_redundant = _to_bool(row.get("appZoneRedundant"))
        zones = row.get("appZones")
        zone_count = len(zones) if isinstance(zones, list) else 0
        has_az = zone_redundant or zone_count >= 2 or (
            redundancy_mode not in {"", "none", "null"}
        )
        if has_az:
            return {
                "sla_target_percent": 99.99,
                "credit_tiers": [
                    {"uptime_less_than": 99.99, "credit_percent": 10.0},
                    {"uptime_less_than": 99.0, "credit_percent": 25.0},
                    {"uptime_less_than": 95.0, "credit_percent": 100.0},
                ],
                "rule_label": "app_service:availability_zones",
            }
        return {
            "sla_target_percent": 99.95,
            "credit_tiers": [
                {"uptime_less_than": 99.95, "credit_percent": 10.0},
                {"uptime_less_than": 99.0, "credit_percent": 25.0},
                {"uptime_less_than": 95.0, "credit_percent": 100.0},
            ],
            "rule_label": "app_service:single_region_non_az",
        }

    def _resolve_cosmos_sla_for_resource(self, row: dict[str, Any]) -> dict[str, Any]:
        multi_write = _to_bool(row.get("cosmosMultiWrite"))
        locations = row.get("cosmosLocations")
        write_locations = row.get("cosmosWriteLocations")
        location_count = len(locations) if isinstance(locations, list) else 0
        write_location_count = len(write_locations) if isinstance(write_locations, list) else 0
        has_zone_redundant_single_region = False
        if location_count == 1 and isinstance(locations, list) and locations:
            first = locations[0]
            if isinstance(first, dict):
                has_zone_redundant_single_region = _to_bool(first.get("isZoneRedundant"))

        if multi_write or write_location_count >= 2:
            return {
                "sla_target_percent": 99.999,
                "credit_tiers": [
                    {"uptime_less_than": 99.999, "credit_percent": 10.0},
                    {"uptime_less_than": 99.0, "credit_percent": 25.0},
                ],
                "rule_label": "cosmos:multi_write_locations",
            }
        if location_count >= 2:
            return {
                "sla_target_percent": 99.999,
                "credit_tiers": [
                    {"uptime_less_than": 99.999, "credit_percent": 10.0},
                    {"uptime_less_than": 99.0, "credit_percent": 25.0},
                ],
                "rule_label": "cosmos:multi_region_read_availability",
            }
        if has_zone_redundant_single_region:
            return {
                "sla_target_percent": 99.995,
                "credit_tiers": [
                    {"uptime_less_than": 99.995, "credit_percent": 10.0},
                    {"uptime_less_than": 99.0, "credit_percent": 25.0},
                ],
                "rule_label": "cosmos:single_region_availability_zones",
            }
        return {
            "sla_target_percent": 99.99,
            "credit_tiers": [
                {"uptime_less_than": 99.99, "credit_percent": 10.0},
                {"uptime_less_than": 99.0, "credit_percent": 25.0},
            ],
            "rule_label": "cosmos:single_region",
        }

    def _evaluate_sql_resource_official_formula(
        self,
        arm_client: ArmClient,
        resource_id: str,
        window_start: datetime,
        window_end: datetime,
    ) -> dict[str, Any]:
        metric_names = self._list_metric_names(
            arm_client=arm_client,
            resource_id=resource_id,
            metric_namespace=SQL_METRIC_NAMESPACE,
        )
        if not metric_names:
            return {
                "official_formula_applied": False,
                "calculation_mode": "sql_metric_definitions_unavailable",
                "reason": "No SQL metric definitions returned by Azure Monitor.",
                "uptime_percent_override": None,
            }

        metric_names_lower = {name.lower(): name for name in metric_names}

        success_metric = ""
        for candidate in SQL_SUCCESS_METRIC_CANDIDATES:
            key = candidate.lower()
            if key in metric_names_lower:
                success_metric = metric_names_lower[key]
                break
        if not success_metric:
            return {
                "official_formula_applied": False,
                "calculation_mode": "sql_success_metric_missing",
                "reason": "No connection success metric was found for SQL SLA formula.",
                "uptime_percent_override": None,
            }

        failure_metrics: list[str] = []
        if "connection_failed" in metric_names_lower:
            failure_metrics.append(metric_names_lower["connection_failed"])
        else:
            for candidate in SQL_FAILURE_METRIC_CANDIDATES:
                key = candidate.lower()
                if key in metric_names_lower:
                    failure_metrics.append(metric_names_lower[key])

        if not failure_metrics:
            return {
                "official_formula_applied": False,
                "calculation_mode": "sql_failure_metric_missing",
                "reason": "No connection failure metric was found for SQL SLA formula.",
                "uptime_percent_override": None,
                "success_metric": success_metric,
            }

        success_series = self._query_metric_series_total(
            arm_client=arm_client,
            resource_id=resource_id,
            metric_name=success_metric,
            metric_namespace=SQL_METRIC_NAMESPACE,
            window_start=window_start,
            window_end=window_end,
            interval="PT1M",
        )
        if not success_series:
            return {
                "official_formula_applied": False,
                "calculation_mode": "sql_success_series_unavailable",
                "reason": "No minute-level success data found for SQL SLA formula.",
                "uptime_percent_override": None,
                "success_metric": success_metric,
                "failure_metrics": failure_metrics,
            }

        failure_series: dict[str, float] = {}
        for metric_name in failure_metrics:
            series = self._query_metric_series_total(
                arm_client=arm_client,
                resource_id=resource_id,
                metric_name=metric_name,
                metric_namespace=SQL_METRIC_NAMESPACE,
                window_start=window_start,
                window_end=window_end,
                interval="PT1M",
            )
            for timestamp, value in series.items():
                failure_series[timestamp] = failure_series.get(timestamp, 0.0) + value

        total_window_minutes = max(
            1, int((window_end - window_start).total_seconds() // 60)
        )
        attempted_minutes = 0
        unavailable_minutes = 0
        downtime_events = 0
        in_downtime = False

        cursor = window_start.replace(second=0, microsecond=0)
        minute_end = window_end.replace(second=0, microsecond=0)
        while cursor < minute_end:
            stamp = cursor.strftime("%Y-%m-%dT%H:%M:%SZ")
            successes = float(success_series.get(stamp, 0.0))
            failures = float(failure_series.get(stamp, 0.0))
            attempts = successes + failures
            unavailable_minute = attempts > 0 and successes <= 0.0 and failures > 0.0
            if attempts > 0:
                attempted_minutes += 1
            if unavailable_minute:
                unavailable_minutes += 1
            if unavailable_minute and not in_downtime:
                downtime_events += 1
            in_downtime = unavailable_minute
            cursor += timedelta(minutes=1)

        if attempted_minutes == 0:
            return {
                "official_formula_applied": False,
                "calculation_mode": "sql_no_connection_attempts",
                "reason": "No connection attempt telemetry found in the selected window.",
                "uptime_percent_override": None,
                "success_metric": success_metric,
                "failure_metrics": failure_metrics,
            }

        uptime_percent = max(
            0.0,
            100.0
            * (total_window_minutes - unavailable_minutes)
            / max(1, total_window_minutes),
        )
        return {
            "official_formula_applied": True,
            "calculation_mode": "sql_connection_minute_formula",
            "reason": "SQL SLA minute-level formula applied using connection success/failure metrics.",
            "success_metric": success_metric,
            "failure_metrics": failure_metrics,
            "total_window_minutes": total_window_minutes,
            "attempted_minutes": attempted_minutes,
            "unavailable_minutes": unavailable_minutes,
            "downtime_minutes": float(unavailable_minutes),
            "downtime_events": downtime_events,
            "uptime_percent_override": uptime_percent,
        }

    def _evaluate_function_resource(
        self,
        arm_client: ArmClient,
        resource_id: str,
        window_start: datetime,
        window_end: datetime,
        window_minutes: float,
        max_pages: int,
    ) -> dict[str, Any]:
        downtime_minutes, downtime_events, current_state, unsupported = self._evaluate_resource_downtime(
            arm_client=arm_client,
            resource_id=resource_id,
            window_start=window_start,
            window_end=window_end,
            max_pages=max_pages,
        )
        if unsupported:
            return {
                "downtime_minutes": downtime_minutes,
                "downtime_events": downtime_events,
                "current_state": current_state,
                "unsupported": True,
                "uptime_percent_override": None,
                "plan_class": "unknown",
                "calculation_mode": "unsupported_resource_health",
                "execution_stats": None,
            }

        plan_class = self._resolve_function_plan_class(arm_client, resource_id)
        execution_stats: dict[str, Any] | None = None
        uptime_override: float | None = None
        calculation_mode = "deployment_minutes_resource_health"

        if plan_class == "consumption":
            execution_stats = self._evaluate_function_consumption_execution(
                arm_client=arm_client,
                resource_id=resource_id,
                window_start=window_start,
                window_end=window_end,
            )
            uptime_override = execution_stats.get("uptime_percent")
            if isinstance(uptime_override, (int, float)):
                calculation_mode = "consumption_execution_based"
            else:
                calculation_mode = "consumption_fallback_deployment_minutes"

        if uptime_override is None:
            uptime_override = max(0.0, 100.0 * (window_minutes - downtime_minutes) / window_minutes)

        return {
            "downtime_minutes": downtime_minutes,
            "downtime_events": downtime_events,
            "current_state": current_state,
            "unsupported": False,
            "uptime_percent_override": float(uptime_override),
            "plan_class": plan_class,
            "calculation_mode": calculation_mode,
            "execution_stats": execution_stats,
        }

    def _resolve_function_plan_class(self, arm_client: ArmClient, resource_id: str) -> str:
        try:
            payload = arm_client.request("GET", resource_id, api_version=WEB_SITES_API_VERSION)
        except AzureApiError:
            return "unknown"

        sku_name = ""
        sku = payload.get("sku")
        if isinstance(sku, dict):
            sku_name = str(sku.get("name") or "").strip()
        props = payload.get("properties")
        if isinstance(props, dict):
            if not sku_name:
                sku_name = str(props.get("sku") or "").strip()

        return _classify_function_plan(sku_name)

    def _evaluate_function_consumption_execution(
        self,
        arm_client: ArmClient,
        resource_id: str,
        window_start: datetime,
        window_end: datetime,
    ) -> dict[str, Any]:
        metric_names = self._list_metric_names(
            arm_client=arm_client,
            resource_id=resource_id,
            metric_namespace="Microsoft.Web/sites",
        )
        if not metric_names:
            return {
                "method": "execution_based",
                "reason": "metric_definitions_unavailable",
                "uptime_percent": None,
            }

        metric_names_lower = {name.lower(): name for name in metric_names}
        total_candidates = [
            "FunctionExecutionCount",
            "OnDemandFunctionExecutionCount",
            "AlwaysReadyFunctionExecutionCount",
        ]
        unavailable_candidates = [
            "FunctionExecutionFailureCount",
            "FunctionExecutionFailedCount",
            "FunctionExecutionErrors",
            "FailedFunctionExecutionCount",
        ]

        total_components: list[dict[str, Any]] = []
        unavailable_components: list[dict[str, Any]] = []

        for candidate in total_candidates:
            key = candidate.lower()
            if key not in metric_names_lower:
                continue
            value = self._query_metric_total(
                arm_client=arm_client,
                resource_id=resource_id,
                metric_name=metric_names_lower[key],
                metric_namespace="Microsoft.Web/sites",
                window_start=window_start,
                window_end=window_end,
            )
            if value is None:
                continue
            total_components.append({"metric": metric_names_lower[key], "value": value})

        total_triggered_executions = sum(item["value"] for item in total_components)
        if total_triggered_executions <= 0:
            return {
                "method": "execution_based",
                "reason": "no_triggered_executions",
                "total_triggered_executions": total_triggered_executions,
                "unavailable_executions": 0.0,
                "uptime_percent": 100.0,
                "total_metrics_used": [item["metric"] for item in total_components],
                "unavailable_metrics_used": [],
            }

        for candidate in unavailable_candidates:
            key = candidate.lower()
            if key not in metric_names_lower:
                continue
            value = self._query_metric_total(
                arm_client=arm_client,
                resource_id=resource_id,
                metric_name=metric_names_lower[key],
                metric_namespace="Microsoft.Web/sites",
                window_start=window_start,
                window_end=window_end,
            )
            if value is None:
                continue
            unavailable_components.append({"metric": metric_names_lower[key], "value": value})

        if not unavailable_components:
            return {
                "method": "execution_based",
                "reason": "unavailable_execution_metric_missing",
                "total_triggered_executions": total_triggered_executions,
                "uptime_percent": None,
                "total_metrics_used": [item["metric"] for item in total_components],
                "unavailable_metrics_used": [],
            }

        unavailable_executions = sum(item["value"] for item in unavailable_components)
        unavailable_executions = max(0.0, min(unavailable_executions, total_triggered_executions))
        uptime_percent = max(
            0.0,
            100.0 * (total_triggered_executions - unavailable_executions) / max(1.0, total_triggered_executions),
        )

        return {
            "method": "execution_based",
            "reason": "ok",
            "total_triggered_executions": total_triggered_executions,
            "unavailable_executions": unavailable_executions,
            "uptime_percent": uptime_percent,
            "total_metrics_used": [item["metric"] for item in total_components],
            "unavailable_metrics_used": [item["metric"] for item in unavailable_components],
        }

    def _list_metric_names(
        self,
        arm_client: ArmClient,
        resource_id: str,
        metric_namespace: str,
    ) -> set[str]:
        path = f"{resource_id}/providers/microsoft.insights/metricDefinitions"
        try:
            payload = arm_client.request(
                "GET",
                path,
                api_version=METRICS_API_VERSION,
                params={"metricnamespace": metric_namespace},
            )
        except AzureApiError:
            return set()

        values = payload.get("value", [])
        if not isinstance(values, list):
            return set()

        names: set[str] = set()
        for item in values:
            if not isinstance(item, dict):
                continue
            name_obj = item.get("name")
            if not isinstance(name_obj, dict):
                continue
            value = str(name_obj.get("value") or "").strip()
            if value:
                names.add(value)
        return names

    def _query_metric_total(
        self,
        arm_client: ArmClient,
        resource_id: str,
        metric_name: str,
        metric_namespace: str,
        window_start: datetime,
        window_end: datetime,
    ) -> float | None:
        timespan = (
            f"{window_start.strftime('%Y-%m-%dT%H:%M:%SZ')}/"
            f"{window_end.strftime('%Y-%m-%dT%H:%M:%SZ')}"
        )
        path = f"{resource_id}/providers/microsoft.insights/metrics"
        try:
            payload = arm_client.request(
                "GET",
                path,
                api_version=METRICS_API_VERSION,
                params={
                    "metricnames": metric_name,
                    "metricnamespace": metric_namespace,
                    "timespan": timespan,
                    "interval": "PT1H",
                    "aggregation": "Total",
                },
            )
        except AzureApiError:
            return None

        total = 0.0
        has_data = False
        for metric in payload.get("value", []) or []:
            for timeseries in metric.get("timeseries", []) or []:
                for entry in timeseries.get("data", []) or []:
                    value = entry.get("total")
                    if value is None:
                        continue
                    has_data = True
                    try:
                        total += float(value)
                    except (TypeError, ValueError):
                        continue
        if not has_data:
            return None
        return max(0.0, total)

    def _query_metric_series(
        self,
        arm_client: ArmClient,
        resource_id: str,
        metric_name: str,
        metric_namespace: str,
        window_start: datetime,
        window_end: datetime,
        interval: str,
        aggregation: str,
    ) -> dict[str, float]:
        timespan = (
            f"{window_start.strftime('%Y-%m-%dT%H:%M:%SZ')}/"
            f"{window_end.strftime('%Y-%m-%dT%H:%M:%SZ')}"
        )
        path = f"{resource_id}/providers/microsoft.insights/metrics"
        try:
            payload = arm_client.request(
                "GET",
                path,
                api_version=METRICS_API_VERSION,
                params={
                    "metricnames": metric_name,
                    "metricnamespace": metric_namespace,
                    "timespan": timespan,
                    "interval": interval,
                    "aggregation": aggregation,
                },
            )
        except AzureApiError:
            return {}

        aggregation_key = aggregation.strip().lower()
        buckets: dict[str, list[float]] = {}
        for metric in payload.get("value", []) or []:
            for timeseries in metric.get("timeseries", []) or []:
                for entry in timeseries.get("data", []) or []:
                    value = entry.get(aggregation_key)
                    if value is None:
                        continue
                    timestamp = _metric_minute_key(entry.get("timeStamp"))
                    if not timestamp:
                        continue
                    try:
                        parsed = float(value)
                    except (TypeError, ValueError):
                        continue
                    buckets.setdefault(timestamp, []).append(parsed)

        series: dict[str, float] = {}
        for timestamp, values in buckets.items():
            if not values:
                continue
            if aggregation_key == "average":
                series[timestamp] = sum(values) / len(values)
            elif aggregation_key == "minimum":
                series[timestamp] = min(values)
            elif aggregation_key == "maximum":
                series[timestamp] = max(values)
            else:
                series[timestamp] = sum(values)
        return series

    def _evaluate_percent_metric_formula(
        self,
        arm_client: ArmClient,
        resource_id: str,
        window_start: datetime,
        window_end: datetime,
        metric_namespace: str,
        metric_candidates: list[str],
        interval: str,
        aggregation: str,
        calculation_mode: str,
        reason: str,
        treat_any_drop_as_downtime: bool,
    ) -> dict[str, Any]:
        metric_names = self._list_metric_names(
            arm_client=arm_client,
            resource_id=resource_id,
            metric_namespace=metric_namespace,
        )
        if not metric_names:
            return {
                "official_formula_applied": False,
                "calculation_mode": f"{calculation_mode}_metric_definitions_unavailable",
                "reason": "No metric definitions returned by Azure Monitor.",
                "uptime_percent_override": None,
            }

        metric_names_lower = {name.lower(): name for name in metric_names}
        metric_used = ""
        for candidate in metric_candidates:
            key = candidate.lower()
            if key in metric_names_lower:
                metric_used = metric_names_lower[key]
                break
        if not metric_used:
            return {
                "official_formula_applied": False,
                "calculation_mode": f"{calculation_mode}_metric_missing",
                "reason": "Required SLA metric is not available for this resource.",
                "uptime_percent_override": None,
                "metric_candidates": metric_candidates,
            }

        series = self._query_metric_series(
            arm_client=arm_client,
            resource_id=resource_id,
            metric_name=metric_used,
            metric_namespace=metric_namespace,
            window_start=window_start,
            window_end=window_end,
            interval=interval,
            aggregation=aggregation,
        )
        if not series:
            return {
                "official_formula_applied": False,
                "calculation_mode": f"{calculation_mode}_series_unavailable",
                "reason": "No datapoints found for selected SLA metric.",
                "uptime_percent_override": None,
                "metric_used": metric_used,
            }

        sorted_points = sorted(series.items(), key=lambda item: item[0])
        percentages = [_normalize_percent_value(value) for _, value in sorted_points]
        uptime_percent = max(0.0, min(100.0, sum(percentages) / len(percentages)))
        window_minutes = max(1.0, (window_end - window_start).total_seconds() / 60.0)
        downtime_minutes = max(0.0, window_minutes * (1.0 - (uptime_percent / 100.0)))

        downtime_events = 0
        in_downtime = False
        for value in percentages:
            if treat_any_drop_as_downtime:
                unavailable = value < 100.0
            else:
                unavailable = value <= 0.0
            if unavailable and not in_downtime:
                downtime_events += 1
            in_downtime = unavailable

        return {
            "official_formula_applied": True,
            "calculation_mode": calculation_mode,
            "reason": reason,
            "metric_used": metric_used,
            "interval": interval,
            "aggregation": aggregation,
            "points_count": len(percentages),
            "uptime_percent_override": uptime_percent,
            "downtime_minutes": downtime_minutes,
            "downtime_events": downtime_events,
        }

    def _query_metric_series_total(
        self,
        arm_client: ArmClient,
        resource_id: str,
        metric_name: str,
        metric_namespace: str,
        window_start: datetime,
        window_end: datetime,
        interval: str = "PT1H",
    ) -> dict[str, float]:
        timespan = (
            f"{window_start.strftime('%Y-%m-%dT%H:%M:%SZ')}/"
            f"{window_end.strftime('%Y-%m-%dT%H:%M:%SZ')}"
        )
        path = f"{resource_id}/providers/microsoft.insights/metrics"
        try:
            payload = arm_client.request(
                "GET",
                path,
                api_version=METRICS_API_VERSION,
                params={
                    "metricnames": metric_name,
                    "metricnamespace": metric_namespace,
                    "timespan": timespan,
                    "interval": interval,
                    "aggregation": "Total",
                },
            )
        except AzureApiError:
            return {}

        series: dict[str, float] = {}
        for metric in payload.get("value", []) or []:
            for timeseries in metric.get("timeseries", []) or []:
                for entry in timeseries.get("data", []) or []:
                    total_value = entry.get("total")
                    if total_value is None:
                        continue
                    timestamp = _metric_minute_key(entry.get("timeStamp"))
                    if not timestamp:
                        continue
                    try:
                        value = float(total_value)
                    except (TypeError, ValueError):
                        continue
                    series[timestamp] = series.get(timestamp, 0.0) + value
        return series

    def _evaluate_resource_downtime(
        self,
        arm_client: ArmClient,
        resource_id: str,
        window_start: datetime,
        window_end: datetime,
        max_pages: int,
    ) -> tuple[float, int, str, bool]:
        current_state = "Unknown"
        unsupported = False

        current_path = f"{resource_id}/providers/Microsoft.ResourceHealth/availabilityStatuses/current"
        try:
            current_payload = arm_client.request(
                "GET",
                current_path,
                api_version=RESOURCE_HEALTH_API_VERSION,
            )
            current_state = str((current_payload.get("properties") or {}).get("availabilityState") or "Unknown")
        except AzureApiError as exc:
            if _is_resource_health_unsupported(exc):
                return 0.0, 0, "Unsupported", True
            raise

        events_path = f"{resource_id}/providers/Microsoft.ResourceHealth/events"
        try:
            events = arm_client.paginate(
                events_path,
                api_version=RESOURCE_HEALTH_API_VERSION,
                item_key="value",
                max_pages=max_pages,
            )
        except AzureApiError as exc:
            if _is_resource_health_unsupported(exc):
                unsupported = True
                events = []
            else:
                raise

        if unsupported:
            return 0.0, 0, current_state, True

        downtime_minutes = 0.0
        downtime_events = 0
        for event in events:
            if not isinstance(event, dict):
                continue
            props = event.get("properties")
            if not isinstance(props, dict):
                continue
            if not _is_downtime_event(props):
                continue

            start = _parse_dt(
                props.get("impactStartTime")
                or props.get("occurredTime")
                or props.get("reportedTime")
            )
            end = _parse_dt(
                props.get("impactMitigationTime")
                or props.get("resolvedTime")
                or props.get("lastUpdateTime")
            )

            if start is None:
                continue
            overlap = _overlap_minutes(start, end or window_end, window_start, window_end)
            if overlap <= 0:
                continue

            downtime_events += 1
            downtime_minutes += overlap

        if downtime_events == 0 and current_state.lower() in {"degraded", "unavailable"}:
            downtime_events = 1

        return downtime_minutes, downtime_events, current_state, False


def _is_downtime_event(props: dict[str, Any]) -> bool:
    availability_state = str(props.get("availabilityState") or "").strip().lower()
    impact_type = str(props.get("impactType") or "").strip().lower()
    reason_type = str(props.get("reasonType") or "").strip().lower()
    title = str(props.get("title") or "").strip().lower()

    if availability_state in {"unavailable", "degraded"}:
        return True
    if impact_type in {"downtime", "degraded"}:
        return True
    if reason_type in {"unplanned", "incident"}:
        return True
    if "outage" in title or "unavailable" in title:
        return True
    return False


def _parse_dt(raw: Any) -> datetime | None:
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _metric_minute_key(raw: Any) -> str:
    parsed = _parse_dt(raw)
    if parsed is None:
        return ""
    rounded = parsed.replace(second=0, microsecond=0)
    return rounded.strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_percent_value(value: float) -> float:
    if value <= 1.0:
        return max(0.0, min(100.0, value * 100.0))
    return max(0.0, min(100.0, value))


def _overlap_minutes(
    start: datetime,
    end: datetime,
    window_start: datetime,
    window_end: datetime,
) -> float:
    if end < start:
        return 0.0
    clipped_start = max(start, window_start)
    clipped_end = min(end, window_end)
    if clipped_end <= clipped_start:
        return 0.0
    return max(0.0, (clipped_end - clipped_start).total_seconds() / 60.0)


def _determine_credit_percent(uptime_percent: float, tiers: list[dict[str, Any]]) -> float:
    credit = 0.0
    for tier in tiers:
        try:
            threshold = float(tier.get("uptime_less_than"))
            tier_credit = float(tier.get("credit_percent"))
        except (TypeError, ValueError):
            continue
        if uptime_percent < threshold:
            credit = max(credit, tier_credit)
    return credit


def _normalize_storage_request_mode(raw: Any) -> str:
    normalized = str(raw or "write").strip().lower()
    if normalized in {"read", "reads"}:
        return "read"
    return "write"


def _resolve_storage_tier_group(row: dict[str, Any], configured_tier_group: Any) -> str:
    configured = str(configured_tier_group or "auto").strip().lower()
    if configured in {"hot_transaction", "cool_cold_archive"}:
        return configured

    access_tier = str(row.get("accessTier") or "").strip().lower()
    if access_tier in {"cool", "cold", "archive"}:
        return "cool_cold_archive"
    return "hot_transaction"


def _resolve_storage_redundancy(row: dict[str, Any], configured_override: Any) -> str:
    override = str(configured_override or "").strip().lower()
    if override in {"lrs", "zrs", "grs", "gzrs", "ra_grs", "ra_gzrs"}:
        return override

    sku_name = str(row.get("skuName") or "").strip().lower().replace("-", "").replace("_", "")
    if "ragzrs" in sku_name:
        return "ra_gzrs"
    if "ragrs" in sku_name:
        return "ra_grs"
    if "gzrs" in sku_name:
        return "gzrs"
    if "grs" in sku_name:
        return "grs"
    if "zrs" in sku_name:
        return "zrs"
    return "lrs"


def _resolve_storage_credit_tiers(
    request_mode: str,
    tier_group: str,
    redundancy: str,
) -> tuple[float, list[dict[str, float]]]:
    is_ra_read = request_mode == "read" and redundancy in {"ra_grs", "ra_gzrs"}

    if tier_group == "cool_cold_archive":
        if request_mode == "write":
            return (
                99.0,
                [
                    {"uptime_less_than": 99.0, "credit_percent": 10.0},
                    {"uptime_less_than": 98.0, "credit_percent": 25.0},
                ],
            )
        return (
            99.9,
            [
                {"uptime_less_than": 99.9, "credit_percent": 10.0},
                {"uptime_less_than": 98.0, "credit_percent": 25.0},
            ],
        )

    if request_mode == "write":
        return (
            99.9,
            [
                {"uptime_less_than": 99.9, "credit_percent": 10.0},
                {"uptime_less_than": 99.0, "credit_percent": 25.0},
            ],
        )

    if is_ra_read:
        return (
            99.99,
            [
                {"uptime_less_than": 99.99, "credit_percent": 10.0},
                {"uptime_less_than": 99.0, "credit_percent": 25.0},
            ],
        )

    return (
        99.9,
        [
            {"uptime_less_than": 99.9, "credit_percent": 10.0},
            {"uptime_less_than": 99.0, "credit_percent": 25.0},
        ],
    )


def _classify_function_plan(raw_sku_name: str) -> str:
    sku = str(raw_sku_name or "").strip().lower().replace("-", "").replace("_", "")
    if not sku:
        return "unknown"
    if "flexconsumption" in sku:
        return "flex_consumption"
    if sku == "dynamic" or "consumption" in sku:
        return "consumption"
    if sku.startswith("ep") or "elasticpremium" in sku or "premium" in sku:
        return "premium"
    return "dedicated"


def _normalize_id(raw: Any) -> str:
    return str(raw or "").strip().lower()


def _extract_first_vm_zone(raw: Any) -> str:
    if isinstance(raw, list) and raw:
        first = str(raw[0] or "").strip()
        return first
    if isinstance(raw, str):
        text = raw.strip().strip("[]")
        if not text:
            return ""
        return text.replace('"', "").replace("'", "")
    return ""


def _resolve_vm_disk_profile(row: dict[str, Any]) -> dict[str, Any]:
    disk_types: list[str] = []
    has_shared_disk = False
    os_disk = str(row.get("vmOsDiskType") or "").strip()
    if os_disk:
        disk_types.append(os_disk)

    data_disks = row.get("vmDataDiskTypes")
    if isinstance(data_disks, list):
        for disk in data_disks:
            if not isinstance(disk, dict):
                continue
            managed_disk = disk.get("managedDisk")
            if isinstance(managed_disk, dict):
                disk_type = str(managed_disk.get("storageAccountType") or "").strip()
                if disk_type:
                    disk_types.append(disk_type)
                try:
                    if int(managed_disk.get("maxShares", 1)) > 1:
                        has_shared_disk = True
                except (TypeError, ValueError):
                    pass
            else:
                disk_type = str(disk.get("storageAccountType") or "").strip()
                if disk_type:
                    disk_types.append(disk_type)

    disk_class = _worst_vm_disk_class(disk_types)
    return {
        "disk_class": disk_class,
        "disk_types": disk_types,
        "has_shared_disk": has_shared_disk,
    }


def _worst_vm_disk_class(disk_types: list[str]) -> str:
    if not disk_types:
        return "premium"
    rank = {
        "standard_hdd": 0,
        "standard_ssd": 1,
        "premium": 2,
    }
    worst_class = "premium"
    worst_rank = rank[worst_class]
    for raw in disk_types:
        current = _classify_vm_disk_type(raw)
        current_rank = rank[current]
        if current_rank < worst_rank:
            worst_rank = current_rank
            worst_class = current
    return worst_class


def _classify_vm_disk_type(raw: str) -> str:
    text = str(raw or "").strip().lower().replace("_", "").replace("-", "")
    if not text:
        return "premium"
    if "standardssd" in text:
        return "standard_ssd"
    if "standard" in text or "hdd" in text:
        return "standard_hdd"
    if "premium" in text or "ultra" in text:
        return "premium"
    return "premium"


def _to_bool(raw: Any) -> bool:
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, (int, float)):
        return raw != 0
    text = str(raw or "").strip().lower()
    if text in {"true", "1", "yes"}:
        return True
    if text in {"false", "0", "no", ""}:
        return False
    return False


def _is_resource_health_unsupported(exc: AzureApiError) -> bool:
    if exc.status_code not in {400, 404}:
        return False
    text = str(exc).lower()
    tokens = (
        "resourcetypenotsupported",
        "not supported",
        "unsupported resource type",
        "could not be found",
    )
    return any(token in text for token in tokens)


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")
