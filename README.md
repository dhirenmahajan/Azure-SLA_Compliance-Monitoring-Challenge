# Azure SLA Compliance Monitoring Tool (Self-Hosted, Web-Based)

I built this project for the **Azure SLA Compliance Monitoring** challenge.

The goal was to create a practical tool that checks SLA compliance for common Azure services, runs locally or in CI, and is easy for a team to adopt without heavy setup.

## Table of Contents

- [Challenge Purpose and Requirements](#challenge-purpose-and-requirements)
- [My Approach and Thought Process](#my-approach-and-thought-process)
- [Decision Metrics I Used](#decision-metrics-i-used)
- [Tool Comparison and Why I Chose This Stack](#tool-comparison-and-why-i-chose-this-stack)
- [Tradeoffs I Accepted](#tradeoffs-i-accepted)
- [What I Optimized For](#what-i-optimized-for)
- [Why I Deferred Prometheus (For Now)](#why-i-deferred-prometheus-for-now)
- [How I Researched Azure SLAs and Metrics](#how-i-researched-azure-slas-and-metrics)
- [What I Define as SLA Compliance (Per Service) and Why](#what-i-define-as-sla-compliance-per-service-and-why)
- [High-Level Architecture and Implementation](#high-level-architecture-and-implementation)
- [Setup](#setup)
- [Demo Flow](#demo-flow)
- [Sample CSV Report](#sample-csv-report)
- [How This Works for a Team (10-50 Users)](#how-this-works-for-a-team-10-50-users)
- [Automation, Custom Code, and Practical Enhancements](#automation-custom-code-and-practical-enhancements)
- [Clever/Practical Decisions I Made](#cleverpractical-decisions-i-made)
- [Current Limitations and Next Improvements](#current-limitations-and-next-improvements)
- [Resources I looked at](#Resources-I-looked-at)
- [Project Structure](#project-structure)

## Challenge Purpose and Requirements

I needed to:

- Use free-tier features or open-source tools,
- monitor SLA compliance for Azure resources,
- support multiple resources/subscriptions,
- use configurable rules and thresholds,
- produce reports and useful outputs,
- handle failures,
- run locally or in CI with minimal friction.

I focused on these commonly used services:

- Azure Virtual Machines
- Azure App Service
- Azure Functions
- Azure Storage Accounts
- Azure SQL Database
- Azure Cosmos DB

I chose these six because they are widely used in real Azure projects (compute, app hosting, storage, and databases), and I have personally used them in my own Azure work. That helped me implement service-specific SLA logic with a practical understanding of how these services behave in real environments.

Common services coverage snapshot:

![Common services coverage](Screenshots/Common_Azure_Services.png)

## My Approach and Thought Process

I kept the design simple and practical:

1. Use **Azure-native APIs** as the source of truth.
2. Use **config-driven checks** so teams can update thresholds without changing code.
3. Build a **self-hosted web app** for usability.
4. Keep authentication low-friction with **App Registration + Reader + env vars**.
5. Add **SLA refund eligibility logic** for service-credit style evidence.

I intentionally implemented **Resource Graph auto-discovery first** so users do not need to manually enter every resource ID.

In my design I also planned for refund eligibility logic: many Azure SLAs mention service credits if uptime falls below the promise. My tool flags those cases for investigation so teams can quickly review whether a credit claim may be justified.

I also leveraged AI tools during development. For example, I used ChatGPT to brainstorm implementation ideas and generate code snippets (such as how to use `DefaultAzureCredential` for auth). Those AI-generated examples helped me write boilerplate faster, and then I reviewed and adapted them to fit this codebase. I also used AI assistance to sketch UI text and flow.

## Decision Metrics I Used

I used the following decision metrics when choosing the architecture:

- Setup friction (local + CI)
- Cost (free/open-source first)
- SLA evidence quality
- Ability to scale across many resources
- Ease of team usage
- Operational complexity
- Extensibility for future enhancements

## Tool Comparison and Why I Chose This Stack

| Option | Pros | Cons | Decision |
|---|---|---|---|
| Azure Monitor Metrics API | Native SLA-relevant metrics, no extra infra | Metric availability varies by service/SKU | Chosen as primary metric source |
| Azure Resource Graph | Fast cross-subscription discovery | Not historical SLA engine by itself | Chosen for low-friction discovery |
| Azure Resource Health | Useful fallback when formula metrics missing | Not always legal-grade for all SLA formulas | Chosen as fallback/evidence |
| Prometheus exporters | Great for dashboards/alerting | Adds runtime infra and ops complexity | Deferred as primary; optional prototype only |
| Azure Policy/Defender checks | Strong governance/security coverage | Not the core SLA metric objective here | Out of primary scope |

## Tradeoffs I Accepted

- Perfect legal-grade reconstruction is not always possible from generic platform metrics alone.
- I prioritized transparent evidence fields over false precision.
- I kept dependencies light and avoided over-engineering with Log Analytics workspaces or managed cloud components.

## What I Optimized For

I optimized for:

- local reproducibility,
- understandable config,
- clear reports,
- operational reliability in CI,
- and realistic team usage (10-50 users sharing one config).

## Why I Deferred Prometheus (For Now)

I evaluated Prometheus integration, but I did not choose it as the primary monitoring path in this version.

My priorities were low-friction local/CI execution and direct SLA evidence from Azure-native APIs. A full Prometheus stack is valuable, but it adds operational overhead (continuous scrape infrastructure, exporter management, additional query layer) that I did not want to force on day-one users.

I still see Prometheus as a useful enhancement for dashboards and alerting. To support that future direction, I added a lightweight prototype `/metrics` endpoint behind a feature flag so observability can be layered in without replacing the core SLA engine.


## How I Researched Azure SLAs and Metrics

I researched SLA definitions service-by-service, then mapped each one to what is realistically available via Azure APIs.

My process:

1. Read SLA definitions for top services.
2. Identify measurable fields (availability, latency, connection success/failure, execution counts).
3. Validate whether those metrics are exposed in Azure Monitor for target resource types.
4. Implement service-specific logic in `checks/metrics.py` and `checks/sla_refund.py`.
5. Add fallback evidence mode where strict formula data is missing.

## What I Define as SLA Compliance (Per Service) and Why

This section is aligned with `docs/CHALLENGE_SUBMISSION.md` and derived directly from the current implementation:

- `config/config.yaml`
- `src/azure_compliance_monitor/checks/metrics.py`
- `src/azure_compliance_monitor/checks/sla_refund.py`

| Service | SLA compliance definition I implemented | Metrics/formulas used in code | Why this definition |
|---|---|---|---|
| Azure Virtual Machines | Compliance is evaluated with topology-aware SLA targets and VM availability metric evidence. | Refund mode `vm_availability_metric_formula` uses `VmAvailabilityMetric` (`Microsoft.Compute/virtualMachines`, `PT1H`, `Average`). Effective SLA target is resolved per resource: 99.99 (multi-instance across AZs), 99.95 (Availability Set/Dedicated Host group), or single/shared disk tier targets (99.9 premium/ultra, 99.5 standard SSD, 95.0 standard HDD). | VM SLA is not one fixed number; legal SLA depends on deployment topology and disk class. |
| Azure App Service | Compliance is deployment-minute style availability using health check signal, with AZ-aware target selection. | Guardrail check: `HealthCheckStatus` (`Microsoft.Web/sites`, `Average`, 30d, threshold `>= 0.9995`). Refund mode `app_service_healthcheck_minute_formula` uses `HealthCheckStatus` at `PT1M` with downtime inferred when availability drops below 100%. Effective target is 99.99 (AZ-enabled) or 99.95 (non-AZ). | App Service SLA is connectivity/deployment-minute oriented and differs for AZ vs non-AZ deployments. |
| Azure Functions | Compliance is plan-aware: execution-based for Consumption when telemetry exists, otherwise deployment-minute availability. | Refund mode `functions_plan_aware_formula`. Consumption path computes uptime from execution metrics: total candidates (`FunctionExecutionCount`, `OnDemandFunctionExecutionCount`, `AlwaysReadyFunctionExecutionCount`) and failure candidates (`FunctionExecutionFailureCount`, `FunctionExecutionFailedCount`, `FunctionExecutionErrors`, `FailedFunctionExecutionCount`). Non-consumption (Flex/Premium/Dedicated) uses deployment-minute/resource-health path. Target is 99.95. | Functions SLA differs by hosting model; Consumption is execution-based while other plans are availability-minute based. |
| Azure Storage Accounts | Compliance is hourly availability with SLA matrix applied by request path, access tier group, and redundancy model. | Guardrail checks: `Availability` (`Microsoft.Storage/storageAccounts`, `Average`, 30d) for Hot/Transaction (`>=99.9`) and Cool/Cold/Archive (`>=99.0`). Refund mode `storage_availability_hourly_formula` uses hourly `Availability` and applies dynamic matrix for read/write + tier + redundancy (LRS/ZRS/GRS/GZRS/RA-*). | Storage SLA tables are explicitly split across read/write path and tier/redundancy categories. |
| Azure SQL Database | Compliance combines availability guardrails with minute-level connection-attempt formula for claim-grade logic. | Guardrail checks: `availability` (`Microsoft.Sql/servers/databases`, `Average`, 30d) with thresholds `>=99.995` (zone redundant tiers) and `>=99.99` (non-zone/basic/standard). Refund mode `sql_connection_minute_formula` uses `connection_successful` and `connection_failed*` metrics at `PT1M`; unavailable minute is counted when attempts exist but successes are zero and failures are positive. | SQL SLA language is connection-attempt/minute based and distinguishes zone-redundant vs non-zone deployment targets. |
| Azure Cosmos DB | Compliance is single-region availability + latency attainment guardrails, with topology-aware availability targets in refund mode. | Guardrail checks: `ServiceAvailability` (`Average`, 30d, `>=99.99`) and latency attainment using `ServerSideLatencyDirect` (`Maximum`, `PT1H`, attainment `>=99.99%` where each point is `<10ms`). Refund mode `cosmos_availability_hourly_formula` uses `ServiceAvailability`/`Availability` hourly with target resolved by topology: 99.99 single-region, 99.995 single-region AZ, 99.999 multi-region read or multi-write. | Cosmos SLA varies by topology (single-region, AZ, multi-region, multi-write), and latency attainment is a distinct SLA dimension. |

Service SLA references used in the implementation:

- VM SLA reference:
![VM SLA](Screenshots/VM_SLA.png)
- App Service SLA reference:
![App Service SLA](Screenshots/AppService_SLA.png)
- Functions SLA reference:
![Functions SLA](Screenshots/Functions_SLA.png)
- Storage SLA reference:
![Storage Accounts SLA](Screenshots/Storage_Accounts_SLA.png)
- SQL Database SLA reference:
![SQL Database SLA](Screenshots/SQLDatabase_SLA.png)
- Cosmos DB availability SLA reference:
![Cosmos DB Availability SLA](Screenshots/CosmosDb_Availability_SLA.png)
- Cosmos DB latency SLA reference:
![Cosmos DB Latency SLA](Screenshots/CosmosDb_latency_SLA.png)

## High-Level Architecture and Implementation

Architecture screenshot:

![Architecture](Screenshots/app_architecture.png)

## Setup

### 1. Install dependencies

```bash
python3 -m pip install -r requirements.txt
```

### 2. Create Azure App Registration (one-time)

1. Go to Azure Portal -> App registrations -> New registration.
2. Create a client secret.
3. Assign **Reader** role to this app at subscription scope (or specific resource groups).
4. Copy Tenant ID, Client ID, and Client Secret.

Auth setup screenshots:

![App setup](Screenshots/MonitoringAppSetup.png)
![Client secret/key](Screenshots/Certification_key.png)

### 3. Configure env vars

```bash
cp .env.example .env
```

Set:

```bash
AZURE_TENANT_ID=<tenant-id>
AZURE_CLIENT_ID=<client-id>
AZURE_CLIENT_SECRET=<client-secret>
```

This removes dependency on interactive `az login`.

### 4. Run web app

```bash
PYTHONPATH=src python3 -m azure_compliance_monitor --config config/config.yaml --host 127.0.0.1 --port 8000
```

Open: [http://127.0.0.1:8000](http://127.0.0.1:8000)

### 5. Docker Compose strategy (easiest deployment)

I also use Docker Compose for one-command local deployment.

```bash
docker compose up --build
```

This uses:

- `docker-compose.yml` for service wiring,
- `.env` for Azure credentials,
- `./config` mounted to `/app/config`,
- `./reports` mounted to `/app/reports`,
- port `8000` exposed to localhost.

Docker deployment screenshot:

![Docker deployment](Screenshots/docker-build-example.png)

Stop it with:

```bash
docker compose down
```

### 6. Trigger scan via API (Optional if you want to)

```bash
curl -X POST http://127.0.0.1:8000/api/run \
  -H "Content-Type: application/json" \
  -d '{
    "config_path": "config/config.yaml",
    "output_dir": "reports/final",
    "formats": ["json", "markdown", "csv"]
  }'
```

## Demo Flow

1. Start web app.
2. Open dashboard and run scan.
3. Review summary and service-grouped checks.
4. Review SLA refund eligibility table.
5. Open generated JSON/Markdown/CSV reports.

Demo screenshots:

- UI load page:
![UI load page](Screenshots/UI_loadpage.png)
- Summary of checks:
![Summary of checks](<Screenshots/Summary of checks.png>)
- Refund eligibility panel:
![Refund eligibility](Screenshots/refund_eligibilty.png)
- Checks panel:
![Metric comparison](Screenshots/Metric_comparison.png)

## Sample CSV Report

I included a sample CSV output here:

- [docs/Sample-compliance-findings.csv](docs/Sample-compliance-findings.csv)

Sample rows:

```csv
check_name,check_type,passed,kind,severity,subscription_id,resource_id,message,details_json
App Service health check uptime >= 99.95% over last 30d,metric_threshold,True,summary,,,,Skipped: no resources discovered for this check.,...
Storage (Hot/Transaction) availability >= 99.9% over last 30d,metric_threshold,True,summary,,,,"Evaluated 2/2 resources for metric Availability. Violations: 0, Errors: 0.",...
Azure SQL DB non-zone/basic/standard availability >= 99.99% over last 30d,metric_threshold,True,summary,,,,"Evaluated 1/1 resources for metric availability. Violations: 0, Errors: 0.",...
```
## How This Works for a Team (10-50 Users)

- Shared `config/config.yaml` for common thresholds and service scope.
- App Registration + Reader role for controlled read-only access.
- Web UI for non-CLI users.
- API-based execution for CI scheduling.
- Output artifacts for audit/review:
  - `compliance-report.json`
  - `compliance-report.md`
  - `compliance-findings.csv`

## Automation, Custom Code, and Practical Enhancements

### Custom code included

- Service-specific SLA metric checks (`metric_threshold`)
- Service-specific refund eligibility engine (`sla_refund_eligibility`)
- Resource auto-discovery via Resource Graph
- Fallback handling using Resource Health when strict formula data is unavailable
- Optional Prometheus prototype endpoint (`/metrics`, feature-flagged)

### CI automation

- GitHub Actions workflow runs scans and uploads report artifacts:
  - `.github/workflows/compliance-monitor.yml`

## Clever/Practical Decisions I Made

- I prioritized **low friction** first (discovery + App Registration auth).
- I kept **Azure APIs as source of truth** for SLA metrics.
- I avoided overbuilding (no required external monitoring stack).
- I made the app usable by both engineers and non-engineers.
- I included report formats suited for both humans and automation.

## Current Limitations and Next Improvements

Current limitations:

- Cosmos throughput SLA is not fully implemented yet (availability and latency are implemented).
- Some legal-grade SLA formulas can be limited by metric availability on specific SKUs.

Next improvements:

- Add throughput-focused SLA checks where data is available.
- Add unit tests per SLA formula mode.
- Add historical trend view in UI.
- Add optional Prometheus/Grafana integration for operational dashboards.

## Resources I looked at

- Azure resource monitoring (Turbo360): [https://turbo360.com/blog/azure-resource-monitoring](https://turbo360.com/blog/azure-resource-monitoring)
- Explore your Azure resources - Azure Resource Graph (Microsoft Learn): [https://learn.microsoft.com/en-us/azure/governance/resource-graph/concepts/explore-resources](https://learn.microsoft.com/en-us/azure/governance/resource-graph/concepts/explore-resources)
- Azure monitoring REST API walkthrough (Microsoft Learn): [https://learn.microsoft.com/en-us/azure/azure-monitor/platform/rest-api-walkthrough](https://learn.microsoft.com/en-us/azure/azure-monitor/platform/rest-api-walkthrough)
- Service Level Agreements (SLA) for Online Services (Microsoft Licensing): [https://www.microsoft.com/licensing/docs/view/Service-Level-Agreements-SLA-for-Online-Services?lang=1](https://www.microsoft.com/licensing/docs/view/Service-Level-Agreements-SLA-for-Online-Services?lang=1)
- Service Level Agreement for Microsoft Online Services (Jan 1, 2026 DOCX): challenge-provided file `OnlineSvcsConsolidatedSLA(WW)(English)(January2026)CR (2) (1).docx`
- Azure Quick Review (azqr) GitHub repository: [https://github.com/Azure/azqr](https://github.com/Azure/azqr)

## Project Structure

```text
.
├── .github/workflows/compliance-monitor.yml
├── config/config.yaml
├── docker-compose.yml
├── docs/
├── Screenshots/
├── reports/
├── src/azure_compliance_monitor/
│   ├── checks/
│   ├── static/
│   ├── templates/
│   └── *.py
├── Dockerfile
├── README.md
├── pyproject.toml
└── requirements.txt
```
