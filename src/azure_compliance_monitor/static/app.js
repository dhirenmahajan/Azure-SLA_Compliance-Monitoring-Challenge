// Handles client-side scan execution, status updates, and rendering of results.
const form = document.getElementById("run-form");
const runBtn = document.getElementById("run-btn");
const statusText = document.getElementById("status-text");
const summaryPanel = document.getElementById("summary-panel");
const checksPanel = document.getElementById("checks-panel");
const checksGroups = document.getElementById("checks-groups");
const reportsBlock = document.getElementById("generated-reports");
const slaPanel = document.getElementById("sla-panel");
const slaBody = document.getElementById("sla-body");

const totalChecksEl = document.getElementById("total-checks");
const passedChecksEl = document.getElementById("passed-checks");
const failedChecksEl = document.getElementById("failed-checks");
const violationCountEl = document.getElementById("violation-count");
const errorCountEl = document.getElementById("error-count");
const durationSecondsEl = document.getElementById("duration-seconds");

function selectedFormats() {
  return Array.from(document.querySelectorAll("fieldset input[type='checkbox']"))
    .filter((item) => item.checked)
    .map((item) => item.value);
}

function setStatus(message, isError = false) {
  statusText.textContent = message;
  statusText.classList.toggle("status-good", !isError);
  statusText.classList.toggle("status-bad", isError);
}

function renderSummary(payload) {
  const report = payload.report;
  const summary = report.summary;

  totalChecksEl.textContent = summary.total_checks;
  passedChecksEl.textContent = summary.passed_checks;
  failedChecksEl.textContent = summary.failed_checks;
  violationCountEl.textContent = summary.violation_count;
  errorCountEl.textContent = summary.error_count;
  durationSecondsEl.textContent = report.duration_seconds;

  reportsBlock.innerHTML = "";
  const generated = payload.generated_reports || [];
  for (const absPath of generated) {
    const link = document.createElement("a");
    link.href = `/api/report-file?path=${encodeURIComponent(absPath)}`;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.textContent = absPath.split("/").pop();
    reportsBlock.appendChild(link);
  }

  summaryPanel.hidden = false;
  renderSlaPanel(report.checks);
  renderChecksByService(report.checks);
  checksPanel.hidden = false;
}

function renderChecksByService(checks) {
  checksGroups.innerHTML = "";
  const groups = groupChecksByService(checks);

  for (const [service, serviceChecks] of groups.entries()) {
    const block = document.createElement("article");
    block.className = "service-group";

    const heading = document.createElement("h3");
    heading.textContent = service;
    block.appendChild(heading);

    const serviceMeta = extractServiceMeta(serviceChecks);
    if (serviceMeta.length > 0) {
      const meta = document.createElement("p");
      meta.className = "service-meta";
      meta.innerHTML = serviceMeta.map((entry) => escapeHtml(entry)).join(" | ");
      block.appendChild(meta);
    }

    const wrap = document.createElement("div");
    wrap.className = "table-wrap";
    const table = document.createElement("table");
    table.innerHTML = `
      <thead>
        <tr>
          <th>Check</th>
          <th>Type</th>
          <th>Passed</th>
          <th>Violations</th>
          <th>Errors</th>
          <th>Summary</th>
        </tr>
      </thead>
    `;
    const tbody = document.createElement("tbody");
    for (const check of serviceChecks) {
      const row = document.createElement("tr");
      const passedBadge = check.passed
        ? '<span class="badge badge-ok">PASS</span>'
        : '<span class="badge badge-fail">FAIL</span>';
      row.innerHTML = `
        <td>${escapeHtml(check.name)}</td>
        <td><code>${escapeHtml(check.check_type)}</code></td>
        <td>${passedBadge}</td>
        <td>${check.violation_count}</td>
        <td>${check.error_count}</td>
        <td class="summary-cell">${escapeHtml(check.summary || "")}</td>
      `;
      tbody.appendChild(row);

      if (Array.isArray(check.findings) && check.findings.length > 0) {
        const detailRow = document.createElement("tr");
        detailRow.innerHTML = `
          <td colspan="6"><strong>Findings:</strong> ${check.findings
            .map((finding) => escapeHtml(finding.message))
            .join(" | ")}</td>
        `;
        tbody.appendChild(detailRow);
      }

      if (Array.isArray(check.errors) && check.errors.length > 0) {
        const errorRow = document.createElement("tr");
        errorRow.innerHTML = `
          <td colspan="6"><strong>Errors:</strong> ${check.errors
            .map((error) => escapeHtml(error))
            .join(" | ")}</td>
        `;
        tbody.appendChild(errorRow);
      }
    }

    table.appendChild(tbody);
    wrap.appendChild(table);
    block.appendChild(wrap);
    checksGroups.appendChild(block);
  }
}

function groupChecksByService(checks) {
  const groups = new Map();
  for (const check of checks) {
    const service = resolveServiceLabel(check);
    if (!groups.has(service)) {
      groups.set(service, []);
    }
    groups.get(service).push(check);
  }
  return groups;
}

function resolveServiceLabel(check) {
  const metadata = check?.metadata || {};
  const explicit = String(metadata.service || "").trim();
  if (explicit) {
    return explicit;
  }

  if (check.check_type === "sla_refund_eligibility") {
    return "SLA Refund Eligibility";
  }

  const namespace = String(metadata.metric_namespace || "").toLowerCase();
  const metricName = String(metadata.metric_name || "").toLowerCase();
  const checkName = String(check.name || "").toLowerCase();

  if (namespace === "microsoft.web/sites") {
    if (checkName.includes("function")) {
      return "Azure Functions";
    }
    return "Azure App Service";
  }
  if (namespace === "microsoft.storage/storageaccounts") {
    return "Azure Storage Accounts";
  }
  if (namespace === "microsoft.sql/servers/databases") {
    return "Azure SQL Database";
  }
  if (namespace === "microsoft.documentdb/databaseaccounts") {
    return "Azure Cosmos DB";
  }
  if (metricName.includes("vm") || checkName.includes("vm")) {
    return "Azure Virtual Machines";
  }
  return "Other";
}

function extractServiceMeta(serviceChecks) {
  const references = new Set();
  const targets = new Set();
  const reviewedDates = new Set();
  for (const check of serviceChecks) {
    const metadata = check?.metadata || {};
    if (metadata.sla_reference) {
      references.add(String(metadata.sla_reference));
    }
    if (metadata.sla_target_percent !== undefined && metadata.sla_target_percent !== null) {
      targets.add(`SLA target: ${metadata.sla_target_percent}%`);
    }
    if (metadata.sla_last_reviewed) {
      reviewedDates.add(`Last reviewed: ${metadata.sla_last_reviewed}`);
    }
  }

  const lines = [];
  if (targets.size > 0) {
    lines.push(...targets);
  }
  if (reviewedDates.size > 0) {
    lines.push(...reviewedDates);
  }
  if (references.size > 0) {
    lines.push(...references);
  }
  return lines;
}

function renderSlaPanel(checks) {
  const serviceRows = [];
  for (const check of checks) {
    if (check.check_type !== "sla_refund_eligibility") {
      continue;
    }
    const serviceResults = check.metadata?.sla_results;
    if (!Array.isArray(serviceResults)) {
      continue;
    }
    for (const row of serviceResults) {
      serviceRows.push(row);
    }
  }

  if (serviceRows.length === 0) {
    slaPanel.hidden = true;
    slaBody.innerHTML = "";
    return;
  }

  slaBody.innerHTML = "";
  for (const row of serviceRows) {
    const tr = document.createElement("tr");
    const eligible = Boolean(row.refund_eligible);
    const eligibleBadge = eligible
      ? '<span class="badge badge-fail">Yes</span>'
      : '<span class="badge badge-ok">No</span>';
    const worstUptime = Number(row.worst_uptime_percent || 0).toFixed(4);
    const slaTarget = Number(row.sla_target_percent || 0).toFixed(3);
    const potentialCredit = Number(row.potential_service_credit_percent || 0).toFixed(2);

    tr.innerHTML = `
      <td>${escapeHtml(row.service_name || "")}</td>
      <td>${Number(row.resources_evaluated || 0)}</td>
      <td>${worstUptime}</td>
      <td>${slaTarget}</td>
      <td>${Number(row.downtime_event_count || 0)}</td>
      <td>${Number(row.total_downtime_minutes || 0).toFixed(3)}</td>
      <td>${eligibleBadge}</td>
      <td>${potentialCredit}</td>
    `;
    slaBody.appendChild(tr);
  }
  slaPanel.hidden = false;
}

function escapeHtml(input) {
  return String(input)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

async function runScan(evt) {
  evt.preventDefault();
  const formats = selectedFormats();
  if (formats.length === 0) {
    setStatus("Select at least one output format.", true);
    return;
  }

  const payload = {
    config_path: document.getElementById("config-path").value.trim(),
    output_dir: document.getElementById("output-dir").value.trim(),
    baseline_report: document.getElementById("baseline-report").value.trim(),
    formats,
  };

  runBtn.disabled = true;
  setStatus("Running compliance scan...");

  try {
    const response = await fetch("/api/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await response.json();

    if (!response.ok) {
      setStatus(data.error || "Scan failed.", true);
      return;
    }

    renderSummary(data);

    const { report } = data;
    const summary = report.summary;
    if (summary.error_count > 0 || summary.failed_checks > 0) {
      setStatus(
        `Scan finished with issues. Failed checks: ${summary.failed_checks}, errors: ${summary.error_count}.`,
        true,
      );
    } else {
      setStatus(`Scan finished successfully at ${report.generated_at}.`, false);
    }
  } catch (error) {
    setStatus(`Request failed: ${error}`, true);
  } finally {
    runBtn.disabled = false;
  }
}

async function loadLastRun() {
  try {
    const response = await fetch("/api/last-run");
    if (!response.ok) {
      return;
    }
    const payload = await response.json();
    renderSummary(payload);
    setStatus("Loaded previous run from this dashboard session.");
  } catch (_err) {
    // Best effort only.
  }
}

form.addEventListener("submit", runScan);
loadLastRun();
