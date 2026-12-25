const $ = (selector) => document.querySelector(selector);
const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (char) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
}[char]));
const safeExternalUrl = (value) => {
  try {
    const parsed = new URL(String(value));
    return parsed.protocol === "https:" ? parsed.href : "";
  } catch (_) {
    return "";
  }
};
const reportHref = (name) => "/" + String(name).split("/").map(encodeURIComponent).join("/");
const STATUS_OPTIONS = ["detected", "candidate", "under_review", "locally_reproduced", "validated", "rejected", "report_ready"];
let model = { programs: [], findings: [], audits: [], tools: [], reports: [], tasks: [], executions: [] };

async function get(path) {
  const response = await fetch(path, { headers: { Accept: "application/json" } });
  if (!response.ok) throw new Error(`${path} returned ${response.status}`);
  return response.json();
}

async function post(path, body) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(payload.error || `${path} returned ${response.status}`);
  return payload;
}

function toast(message, failed = false) {
  const element = $("#toast");
  element.textContent = message;
  element.classList.toggle("error-toast", failed);
  element.style.display = "block";
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { element.style.display = "none"; }, 3500);
}

function metric(label, value, detail = "") {
  return `<article class="metric"><strong>${esc(value)}</strong><span>${esc(label)}</span>${detail ? `<small>${esc(detail)}</small>` : ""}</article>`;
}

function setView(view) {
  document.querySelectorAll(".view").forEach((section) => section.classList.toggle("active", section.id === `view-${view}`));
  document.querySelectorAll(".nav-item").forEach((button) => {
    const active = button.dataset.view === view;
    button.classList.toggle("active", active);
    button.setAttribute("aria-current", active ? "page" : "false");
  });
}

function empty(message) {
  return `<p class="empty">${esc(message)}</p>`;
}

function renderOverview(overview) {
  $("#overview-cards").innerHTML = [
    metric("Programs seen", overview.programs_seen ?? 0, `${overview.history_count ?? 0} program snapshots`),
    metric("New candidates", overview.new_candidates ?? 0, overview.candidate_report_updated_at ? `Report ${overview.candidate_report_updated_at}` : "No candidate report yet"),
    metric("Queued tasks", overview.queued_tasks ?? 0, overview.active_task_id ? `Active: ${overview.active_task_id}` : "No active task"),
    metric("Persisted findings", model.findings.length, "Across all lifecycle states"),
    metric("Audit reports", overview.audit_report_count ?? 0, `Discovery: ${overview.last_run?.status || "not run"}`),
  ].join("");
  $("#overview-updated").textContent = overview.last_run_utc ? `Last discovery: ${overview.last_run_utc}` : "No discovery run recorded";
  const run = overview.last_run || {};
  $("#overview-discovery").innerHTML = `<div class="detail-grid">
    <span>Last result</span><strong>${esc(run.status || "not run")}</strong>
    <span>Source</span><strong>${esc(run.source_name || "unknown")}</strong>
    <span>Found candidates</span><strong>${esc(run.candidate_count ?? "unknown")}</strong>
    <span>New / changed</span><strong>${esc(run.new_count ?? "unknown")} / ${esc((run.changed_program_ids || []).length)}</strong>
    <span>Last attempt</span><strong>${esc(overview.last_run_utc || "unknown")}</strong>
  </div>`;
  const severity = overview.findings_by_severity || {};
  $("#overview-severity").innerHTML = Object.entries(severity).map(([name, count]) =>
    `<div class="row"><span>${esc(name)}</span><strong>${esc(count)}</strong></div>`
  ).join("") || empty("No findings recorded.");
}

function renderDiscovery(overview) {
  const last = overview.last_run || {};
  const sourceUrl = safeExternalUrl(last.source_url);
  $("#discovery-details").innerHTML = `<div class="detail-grid">
    <span>Last run status</span><strong>${esc(last.status || "not run")}</strong>
    <span>Source</span><strong>${esc(last.source_name || "Immunefi public feed")}</strong>
    <span>Programs found</span><strong>${esc(last.candidate_count ?? "unknown")}</strong>
    <span>New programs</span><strong>${esc(last.new_count ?? "unknown")}</strong>
    <span>Changed IDs</span><strong>${esc((last.changed_program_ids || []).join(", ") || "none reported")}</strong>
    <span>Last completed</span><strong>${esc(overview.last_run_utc || "not recorded")}</strong>
    <span>Candidate report updated</span><strong>${esc(overview.candidate_report_updated_at || "not available")}</strong>
  </div>${sourceUrl ? `<p><a class="link" href="${esc(sourceUrl)}" target="_blank" rel="noopener noreferrer">Open configured public feed</a></p>` : ""}
  <p class="muted">A program listed here is a lead. Verify its official program page and exact scope before reviewing any source.</p>`;
}

function renderPrograms() {
  const query = $("#program-search").value.trim().toLowerCase();
  const programs = model.programs.filter((program) => JSON.stringify(program).toLowerCase().includes(query));
  $("#program-count").textContent = `${programs.length} shown / ${model.programs.length} in report`;
  $("#programs").innerHTML = programs.length ? programs.map((program) => {
    const url = safeExternalUrl(program.url);
    const repos = Array.isArray(program.repository_urls) ? program.repository_urls : [];
    const repoLinks = repos.map(safeExternalUrl).filter(Boolean).map((repo) => `<a class="link" href="${esc(repo)}" target="_blank" rel="noopener noreferrer">Repository</a>`).join(" · ");
    const chains = Array.isArray(program.chains) ? program.chains.join(", ") : "unknown";
    const bounty = program.max_bounty_usd == null ? "unknown" : `$${Number(program.max_bounty_usd).toLocaleString()}`;
    return `<article class="row program-row"><div><strong>${esc(program.name || program.program_id)}</strong><small>${esc(program.program_id)} · launch ${esc(program.launch_date || "unknown")}</small><small>Maximum bounty: ${esc(bounty)} · KYC: ${esc(program.kyc_required == null ? "unknown" : program.kyc_required ? "required" : "not required")} · invite-only: ${esc(program.invite_only == null ? "unknown" : program.invite_only ? "yes" : "no")}</small><small>Chains: ${esc(chains)} · source: ${esc(program.source_name || "unrecorded")}</small><small>Eligibility: ${esc(program.eligibility || "unverified")}</small></div><div class="row-links">${url ? `<a class="link" href="${esc(url)}" target="_blank" rel="noopener noreferrer">Program page</a>` : `<span class="status">No program URL</span>`}${repoLinks}</div></article>`;
  }).join("") : empty(model.programs.length ? "No programs match this search." : "No new candidate report found.");
}

function renderTasks() {
  const query = ($("#task-search")?.value || "").trim().toLowerCase();
  const tasks = model.tasks.filter((task) => JSON.stringify(task).toLowerCase().includes(query));
  const countEl = $("#task-count");
  if (countEl) countEl.textContent = `${tasks.length} shown / ${model.tasks.length} queued`;
  const box = $("#tasks");
  if (!box) return;
  box.innerHTML = tasks.length ? tasks.map((task) => {
    const repo = safeExternalUrl(task.repository_url || (Array.isArray(task.repository_urls) ? task.repository_urls[0] : ""));
    const scope = safeExternalUrl(task.official_scope_url || task.program_url);
    const bounty = task.max_bounty_usd == null ? "unknown" : `$${Number(task.max_bounty_usd).toLocaleString()}`;
    return `<article class="row"><div><strong>${esc(task.program_name || task.program_id || task.task_id)}</strong><small>${esc(task.task_id)} · status: ${esc(task.status || "unknown")} · priority: ${esc(task.priority ?? "unknown")}</small><small>Max bounty: ${esc(bounty)} · authorization confirmed: ${esc(task.authorization_confirmed ? "yes" : "no")} · attempts: ${esc(task.attempts ?? 0)}</small><small>Source commit: ${esc(task.source_commit_sha || "not pinned")}</small></div><div class="row-links">${scope ? `<a class="link" href="${esc(scope)}" target="_blank" rel="noopener noreferrer">Scope</a>` : ""}${repo ? `<a class="link" href="${esc(repo)}" target="_blank" rel="noopener noreferrer">Repository</a>` : `<span class="status">No repository URL</span>`}</div></article>`;
  }).join("") : empty(model.tasks.length ? "No tasks match this search." : "No tasks queued yet. Discovery creates awaiting_authorization tasks only.");
  const execBox = $("#executions");
  if (execBox) {
    execBox.innerHTML = model.executions.length ? model.executions.map((item) => {
      const payload = item.payload && typeof item.payload === "object" ? item.payload : {};
      return `<article class="row"><div><strong>${esc(item.execution_id || "execution")}</strong><small>Task: ${esc(item.task_id || "unknown")} · status: ${esc(item.status || "unknown")}</small><small>${esc(item.started_at || item.updated_at || "")} ${esc(item.finished_at ? "→ " + item.finished_at : "")}</small><small>${esc(JSON.stringify(payload).slice(0, 300))}</small></div></article>`;
    }).join("") : empty("No executions recorded yet.");
  }
}

function renderChains(chains) {
  $("#chains").innerHTML = chains.length ? `<div class="chip-list">${chains.map((chain) => `<span class="chip">${esc(chain)}</span>`).join("")}</div><p class="muted">Derived only from the current candidate report; this is not a list of all chains the audit engine supports.</p>` : empty("The current candidate report contains no chain metadata.");
}

function auditCard(audit) {
  const repo = safeExternalUrl(audit.repository_url);
  const scope = safeExternalUrl(audit.scope_url);
  return `<article class="row"><div><strong>${esc(audit.repository_url || audit.name)}</strong><small>Commit: ${esc(audit.commit_hash || "not recorded")} · created: ${esc(audit.created_at || "unknown")}</small><small>Solidity files: ${esc(audit.solidity_file_count ?? 0)} · Rust manifests: ${esc(audit.rust_manifest_found ? "yes" : "no")} · Anchor manifest: ${esc(audit.anchor_project_found ? "yes" : "no")}</small><small>Build checks: ${esc(audit.build_checks_enabled ? "enabled" : "not enabled")}</small></div><div class="row-links">${repo ? `<a class="link" href="${esc(repo)}" target="_blank" rel="noopener noreferrer">Repository</a>` : ""}${scope ? `<a class="link" href="${esc(scope)}" target="_blank" rel="noopener noreferrer">Scope</a>` : ""}<a class="link" href="${esc(reportHref(audit.name))}">JSON summary</a></div></article>`;
}

function renderAudits() {
  $("#audits").innerHTML = model.audits.length ? model.audits.map(auditCard).join("") : empty("No audit-summary.json reports have been saved.");
  const evm = model.audits.filter((item) => Number(item.solidity_file_count) > 0);
  $("#evm-audits").innerHTML = evm.length ? evm.map(auditCard).join("") : empty("No reports record Solidity files.");
  const solana = model.audits.filter((item) => item.anchor_project_found || item.rust_manifest_found);
  $("#solana-audits").innerHTML = solana.length ? solana.map(auditCard).join("") : empty("No reports record Rust or Anchor manifests. This is not evidence of an audit.");
}

function renderFindings() {
  const query = $("#finding-search").value.trim().toLowerCase();
  const findings = model.findings.filter((finding) => [finding.title, finding.project, finding.status, finding.severity, finding.finding_id].join(" ").toLowerCase().includes(query));
  $("#findings").innerHTML = findings.length ? findings.map((finding) => {
    const options = STATUS_OPTIONS.map((status) => `<option value="${status}" ${status === finding.status ? "selected" : ""}>${status.replaceAll("_", " ")}</option>`).join("");
    return `<article class="row finding-row"><div><strong>${esc(finding.finding_id)} · ${esc(finding.title)}</strong><small>${esc(finding.severity)} · confidence ${esc(finding.confidence)} · ${esc(finding.project)}</small><small>Status: ${esc(finding.status)} · updated ${esc(finding.updated_at || "unknown")}</small></div><label class="status-label">Status<select data-finding="${esc(finding.finding_id)}">${options}</select></label></article>`;
  }).join("") : empty(model.findings.length ? "No findings match this search." : "No findings persisted. This is not a clean-audit claim.");
  document.querySelectorAll("[data-finding]").forEach((select) => {
    select.addEventListener("change", async () => {
      const original = model.findings.find((item) => item.finding_id === select.dataset.finding)?.status;
      select.disabled = true;
      try {
        await post(`/api/findings/${encodeURIComponent(select.dataset.finding)}/status`, { status: select.value, reason: "Dashboard status update" });
        toast("Finding status saved");
        await load();
      } catch (error) {
        select.value = original || "detected";
        toast(`Could not save finding status: ${error.message}`, true);
      } finally {
        select.disabled = false;
      }
    }, { once: true });
  });
}

function renderReports() {
  $("#reports").innerHTML = model.reports.length ? model.reports.map((report) => `<article class="row"><a class="link" href="${esc(reportHref(report.name))}">${esc(report.name)}</a><span class="status">${Number(report.bytes).toLocaleString()} bytes</span></article>`).join("") : empty("No reports generated yet.");
}

function renderTools() {
  $("#tools").innerHTML = model.tools.map((tool) => `<article class="row tool-row"><div><strong>${esc(tool.name)}</strong><small>${esc(tool.version || tool.path || "No version output")}</small></div><span class="tool-status ${esc(tool.status)}">${esc(tool.status)}</span></article>`).join("") || empty("No tool probes returned.");
}

function renderIntegrations(integrations) {
  $("#integrations").innerHTML = integrations.map((item) => `<article class="row"><div><strong>${esc(item.name)}</strong><small>${esc(item.details || (item.authentication_required ? `Required variables: ${(item.missing || []).join(", ") || "configured"}` : "No API key required"))}</small></div><span class="tool-status ${esc(item.status)}">${esc(item.status)}</span></article>`).join("") + `<p class="notice">Secret values are not entered or displayed in this dashboard. Configure webhook variables in the process or CI environment, then restart the service.</p>`;
}

function renderSettings(settings) {
  const entries = Object.entries(settings);
  $("#settings").innerHTML = entries.length ? `<div class="detail-grid">${entries.map(([key, value]) => `<span>${esc(key.replaceAll("_", " "))}</span><strong>${esc(value == null ? "not set" : value)}</strong>`).join("")}</div><p class="muted">Settings are read from config/settings.json. Use the CLI or edit that file to change them; credentials are excluded from this view.</p>` : empty("No non-secret settings are available.");
}

function renderLogs(logs) {
  $("#logs").innerHTML = logs.length ? [...logs].reverse().map((entry) => `<article class="row"><div><strong>${esc(entry.kind || "event")}</strong><small>${esc(entry.at || "time unknown")}</small><small>${esc(JSON.stringify(entry.details || {}))}</small></div></article>`).join("") : empty("No local event log has been recorded.");
}

function renderTestStatus(status) {
  const name = status.status || "unknown";
  $("#test-status").innerHTML = `<div class="detail-grid"><span>Result</span><strong class="tool-status ${esc(name)}">${esc(name)}</strong><span>Updated</span><strong>${esc(status.updated_at || "not recorded")}</strong><span>Details</span><strong>${esc(status.message || status.summary || "No test run has been recorded by the helper script.")}</strong></div>`;
}

function renderGithub(info, integrations) {
  const actions = integrations.find((item) => item.name === "GitHub Actions") || {};
  const repo = safeExternalUrl(info.remote_url);
  $("#github-status").innerHTML = `<div class="detail-grid"><span>Local repository</span><strong>${repo ? `<a class="link" href="${esc(repo)}" target="_blank" rel="noopener noreferrer">${esc(info.repository || info.remote_url)}</a>` : esc(info.repository || "not detected")}</strong><span>Branch</span><strong>${esc(info.branch || "unknown")}</strong><span>Commit</span><strong>${esc(info.commit || "unknown")}</strong><span>Workflow files</span><strong>${esc(actions.status || "not detected")}</strong><span>Authenticated connection</span><strong>Not connected by this local dashboard</strong></div><p class="muted">Remote workflow results must be checked in GitHub. The local app never reads GitHub tokens or claims a remote connection.</p>`;
}

async function load() {
  const errorBox = $("#load-error");
  try {
    const [overview, programs, tasks, executions, chains, findings, tools, integrations, reports, audits, settings, logs, testStatus, github] = await Promise.all([
      get("/api/overview"), get("/api/programs"), get("/api/tasks").catch(() => []), get("/api/executions").catch(() => []), get("/api/chains"), get("/api/findings"), get("/api/tools"),
      get("/api/integrations"), get("/api/reports"), get("/api/audits"), get("/api/settings"), get("/api/logs"),
      get("/api/test-status"), get("/api/github"),
    ]);
    model = { programs, findings, audits, tools, reports, tasks, executions };
    renderOverview(overview);
    renderDiscovery(overview);
    renderPrograms();
    renderTasks();
    renderChains(chains);
    renderAudits();
    renderFindings();
    renderReports();
    renderTools();
    renderIntegrations(integrations);
    renderSettings(settings);
    renderLogs(logs);
    renderTestStatus(testStatus);
    renderGithub(github, integrations);
    errorBox.hidden = true;
    $("#last-refresh").textContent = `Updated locally at ${new Date().toLocaleTimeString()}`;
  } catch (error) {
    errorBox.textContent = `Local dashboard data could not be loaded: ${error.message}`;
    errorBox.hidden = false;
    toast("Dashboard data unavailable", true);
    console.error(error);
  }
}

document.querySelectorAll(".nav-item").forEach((button) => button.addEventListener("click", () => setView(button.dataset.view)));
$("#program-search").addEventListener("input", renderPrograms);
$("#task-search")?.addEventListener("input", renderTasks);
$("#finding-search").addEventListener("input", renderFindings);
$("#refresh-tools").addEventListener("click", async () => {
  try {
    const response = await fetch("/api/tools?refresh=1", { headers: { Accept: "application/json" } });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    model.tools = await response.json();
    renderTools();
    toast("Tool probes completed");
  } catch (error) {
    toast(`Tool checks failed: ${error.message}`, true);
  }
});
$("#run-discovery").addEventListener("click", async (event) => {
  const button = event.currentTarget;
  button.disabled = true;
  button.textContent = "Running…";
  try {
    const result = await post("/api/discovery/run", {});
    toast(`Discovery ${result.status || "finished"}${result.exit_code ? ` (exit ${result.exit_code})` : ""}`, result.status !== "completed");
    await load();
  } catch (error) {
    toast(`Discovery failed: ${error.message}`, true);
  } finally {
    button.disabled = false;
    button.textContent = "Run discovery";
  }
});

setView("overview");
load();
setInterval(load, 30000);
