/* AI-IPDS SOC dashboard.
 * The UI renders only data delivered by the Python/Qt backend. It does not
 * generate demo telemetry, sample incidents, synthetic metrics, or fake actions.
 */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const esc = (value) => String(value ?? "—").replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[char]);
  const fmt = (value) => Number.isFinite(Number(value)) ? Number(value).toLocaleString() : "—";
  const time = (value) => {
    if (!value) return "—";
    const parsed = new Date(value);
    return Number.isNaN(parsed.getTime()) ? String(value) : parsed.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  };
  const dateTime = (value) => {
    if (!value) return "—";
    const parsed = new Date(value);
    return Number.isNaN(parsed.getTime()) ? String(value) : parsed.toLocaleString();
  };
  const list = (value) => Array.isArray(value) ? value : [];
  const MAX_ROWS = 160;
  const state = {
    alerts: [], flows: [], profiles: [], correlations: [], geo: [], blocked: [],
    incidents: [], approvals: [], altron: null, host: null, taskResult: null,
    processResult: null, sentinel: null, sentinelProgress: [], eventCount: 0, detectionCount: 0, highCount: 0, flowCount: 0,
    lastEvent: null, geoRotation: 0, approvalListRequested: false, lastTaskTarget: "ultronResult"
  };

  function setText(id, value) {
    const node = $(id);
    if (node) node.textContent = value == null ? "—" : String(value);
  }
  function boundedPush(target, value) {
    target.unshift(value);
    if (target.length > MAX_ROWS) target.length = MAX_ROWS;
  }
  function emptyRow(columns, message) {
    return `<tr><td colspan="${columns}" class="empty-cell">${esc(message)}</td></tr>`;
  }
  function severity(value) {
    const raw = String(value || "INFO").toLowerCase();
    if (raw.includes("critical")) return "critical";
    if (raw.includes("high") || raw.includes("blocked")) return "high";
    if (raw.includes("medium") || raw.includes("suspicious")) return "medium";
    if (raw.includes("low")) return "low";
    return "info";
  }
  function isDetection(event) {
    const sev = severity(event?.severity || event?.sev);
    return ["critical", "high", "medium"].includes(sev) || Number(event?.threat_score || 0) > 0 || String(event?.action || "").toLowerCase() === "block";
  }
  function isHigh(event) {
    return ["critical", "high"].includes(severity(event?.severity || event?.sev));
  }
  function toast(message, kind = "info") {
    const region = $("toastRegion");
    if (!region) return;
    const node = document.createElement("div");
    node.className = `toast ${kind === "warn" ? "warn" : kind === "error" ? "error" : ""}`;
    node.textContent = String(message || "");
    region.appendChild(node);
    window.setTimeout(() => node.remove(), 4200);
  }
  window.toast = toast;

  function sendAltron(command) {
    if (!command || typeof command !== "object") return false;
    window._altron_pending_command = JSON.stringify(command);
    return true;
  }
  function sendTask(request, resultTarget = "ultronResult") {
    const text = String(request || "").trim();
    if (!text) return;
    if (!state.altron?.enabled) {
      toast("Enable ULTRON before submitting an AI task.", "warn");
      return;
    }
    state.lastTaskTarget = resultTarget;
    sendAltron({ action: "task", request: text });
    setText("cmdReply", "Task submitted. Waiting for the backend result…");
    setText("forensicResultState", "TASK SUBMITTED");
    setText("ultronResultState", "TASK SUBMITTED");
  }

  function navigate(target) {
    const section = $(target);
    if (!section || !section.classList.contains("view-section")) return;
    document.querySelectorAll(".view-section").forEach((node) => node.classList.toggle("active", node === section));
    document.querySelectorAll(".nav-item").forEach((node) => node.classList.toggle("active", node.dataset.target === target));
    setText("currentSection", section.dataset.title || target.toUpperCase());
    $("sidebar")?.classList.remove("open");
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function renderKpis() {
    setText("kpiEvents", fmt(state.eventCount));
    setText("kpiAlerts", fmt(state.detectionCount));
    setText("kpiHigh", fmt(state.highCount));
    setText("kpiBlocked", fmt(state.blocked.length));
    setText("kpiFlows", fmt(state.flows.length));
    setText("kpiGeo", fmt(state.geo.length));
    setText("navThreatCount", fmt(detections.length));
    setText("flowCount", `${fmt(state.flowCount)} records`);
    setText("blockedCount", `${fmt(state.blocked.length)} entries`);
    setText("incidentCount", `${fmt(state.incidents.length)} incidents`);
    if (state.lastEvent) {
      setText("lastEventTime", `Last event ${time(state.lastEvent)}`);
      setText("captureState", "EVENTS RECEIVED");
      $("captureState")?.classList.add("good");
      $("bridgeDot")?.classList.add("online");
      setText("bridgeLabel", "Backend telemetry active");
      setText("bridgeDetail", "Live events received from AI-IPDS");
      setText("footerStatus", `Last event ${time(state.lastEvent)}`);
    }
    setText("threatState", state.detectionCount ? `${state.detectionCount} DETECTION EVENTS` : "NO DETECTIONS RECEIVED");
  }

  function renderFeed() {
    const target = $("eventFeed");
    if (!target) return;
    if (!state.alerts.length) {
      target.innerHTML = `<div class="empty-state"><span class="empty-mark">⌁</span><b>Listening for events</b><small>Start packet capture to populate this feed.</small></div>`;
      return;
    }
    target.innerHTML = state.alerts.slice(0, 10).map((event) => {
      const sev = severity(event.severity || event.sev);
      const title = event.type || event.msg || event.category || "Network event";
      const src = event.src_ip || event.src || "Unknown source";
      const action = event.action || "observed";
      return `<div class="event-row"><i class="event-marker ${sev}"></i><div class="event-main"><b>${esc(title)}</b><small>${esc(src)} · ${esc(action)}${event.category ? ` · ${esc(event.category)}` : ""}</small></div><time class="event-time">${esc(time(event.timestamp || event.time))}</time></div>`;
    }).join("");
  }

  function renderProfiles() {
    const rows = state.profiles.slice().sort((a, b) => Number(b.score || 0) - Number(a.score || 0));
    const renderRow = (profile, full = false) => {
      const risk = String(profile.risk || profile.threat_status || "UNKNOWN").toLowerCase();
      const categories = list(profile.categories).join(", ") || "—";
      return `<tr><td><code>${esc(profile.src_ip || profile.ip)}</code></td><td><span class="risk-pill ${risk.includes("malicious") || risk.includes("blocked") ? "high" : risk.includes("suspicious") ? "suspicious" : "clean"}">${esc(profile.risk || profile.threat_status || "UNKNOWN")}</span></td><td>${esc(profile.score ?? profile.threat_score ?? "—")}</td><td>${esc(profile.alert_count ?? profile.attack_count ?? "—")}</td>${full ? `<td>${esc(categories)}</td>` : ""}<td>${esc(profile.block_status || (profile.is_blocked ? "BLOCKED" : "Not blocked"))}</td></tr>`;
    };
    $("topThreats").innerHTML = rows.length ? rows.slice(0, 7).map((row) => renderRow(row)).join("") : emptyRow(5, "No threat profiles received yet.");
    $("threatProfiles").innerHTML = rows.length ? rows.map((row) => renderRow(row, true)).join("") : emptyRow(6, "No threat profiles received.");
    $("intelProfiles").innerHTML = rows.length ? rows.map((row) => renderRow(row)).join("") : emptyRow(5, "No source profiles received.");
  }

  function renderAlerts() {
    const filter = $("severityFilter")?.value || "all";
    const rows = state.alerts.filter((event) => {
      if (filter === "all") return true;
      const sev = severity(event.severity || event.sev);
      if (filter === "low") return ["low", "info"].includes(sev);
      return sev === filter;
    });
    $("alertTable").innerHTML = rows.length ? rows.slice(0, 100).map((event) => {
      const sev = severity(event.severity || event.sev);
      return `<tr><td>${esc(time(event.timestamp || event.time))}</td><td><span class="severity-pill ${sev}">${esc(event.severity || event.sev || "INFO")}</span></td><td>${esc(event.type || event.msg || event.category || "Security event")}</td><td><code>${esc(event.src_ip || event.src || "—")}</code></td><td>${esc(event.action || "observed")}</td><td>${esc(event.threat_score ?? "—")}</td></tr>`;
    }).join("") : emptyRow(6, "No events match this filter.");
  }

  function renderNetwork() {
    const flows = state.flows;
    $("flowTable").innerHTML = flows.length ? flows.slice(0, 80).map((flow) => {
      const risk = String(flow.risk || "UNKNOWN").toLowerCase();
      return `<tr><td><code>${esc(flow.src || "—")}</code></td><td><code>${esc(flow.dst || "—")}</code></td><td>${esc(flow.protocol || "—")}</td><td>${esc(flow.packets ?? "—")}</td><td><span class="risk-pill ${risk.includes("high") ? "high" : risk.includes("suspicious") ? "suspicious" : "clean"}">${esc(flow.risk || "—")}</span></td></tr>`;
    }).join("") : emptyRow(5, "Waiting for flow events.");

    const protocols = new Map();
    const sources = new Map();
    flows.forEach((flow) => {
      const protocol = String(flow.protocol || "Unknown").toUpperCase();
      protocols.set(protocol, (protocols.get(protocol) || 0) + 1);
      const src = String(flow.src || "Unknown");
      const item = sources.get(src) || { count: 0, packets: 0, risks: new Set() };
      item.count += 1;
      item.packets += Number(flow.packets || 0);
      if (flow.risk) item.risks.add(String(flow.risk));
      sources.set(src, item);
    });
    const protocolRows = [...protocols.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
    const maxProtocol = Math.max(1, ...protocolRows.map((row) => row[1]));
    $("protocolDistribution").innerHTML = protocolRows.length ? protocolRows.map(([name, count]) => `<div class="dist-row"><span>${esc(name)}</span><div class="dist-track"><div class="dist-fill" style="width:${Math.round(count / maxProtocol * 100)}%"></div></div><b>${fmt(count)}</b></div>`).join("") : `<div class="empty-state compact">Protocol data appears when flows are received.</div>`;
    const talkers = [...sources.entries()].sort((a, b) => b[1].count - a[1].count).slice(0, 12);
    $("talkersTable").innerHTML = talkers.length ? talkers.map(([ip, item]) => `<tr><td><code>${esc(ip)}</code></td><td>${fmt(item.count)}</td><td>${fmt(item.packets)}</td><td>${esc([...item.risks].join(", ") || "—")}</td></tr>`).join("") : emptyRow(4, "No source activity yet.");
  }

  function renderIncidents() {
    $("incidentTable").innerHTML = state.incidents.length ? state.incidents.slice(0, 70).map((incident) => {
      const id = incident.incident_id || incident.id || incident.case_id || "—";
      const sev = severity(incident.severity || incident.sev);
      const title = incident.title || incident.summary || incident.type || incident.description || "ULTRON incident";
      const source = incident.src_ip || incident.host || incident.asset || "—";
      const status = incident.status || incident.state || "Open";
      const canRequest = id !== "—" && state.altron?.enabled;
      return `<tr><td><code>${esc(id)}</code></td><td><span class="severity-pill ${sev}">${esc(incident.severity || incident.sev || "INFO")}</span></td><td>${esc(title)}</td><td>${esc(source)}</td><td>${esc(status)}</td><td>${canRequest ? `<button class="unblock-button" data-temp-block="${esc(id)}">Request 5-min block</button>` : "—"}</td></tr>`;
    }).join("") : emptyRow(6, "No ULTRON incidents have been received yet. Detection alerts are listed under Threat detection.");
    $("correlationList").innerHTML = state.correlations.length ? state.correlations.slice(0, 20).map((item) => `<div class="correlation-item"><b>${esc(item.correlation || item.title || "Correlation signal")}</b><p>${esc(item.src_ip || "Unknown source")} · Score ${esc(item.score ?? "—")} · ${esc(list(item.categories).join(", ") || "No category labels")} · ${esc(time(item.timestamp))}</p></div>`).join("") : `<div class="empty-state compact">No correlation signals received.</div>`;
  }

  function renderBlocked() {
    const unique = new Map();
    state.blocked.forEach((entry) => { if (entry?.ip) unique.set(entry.ip, entry); });
    state.blocked = [...unique.values()];
    $("blockedTable").innerHTML = state.blocked.length ? state.blocked.map((entry) => `<tr><td class="blocked-ip">${esc(entry.ip)}</td><td>${esc(entry.reason || "—")}</td><td>${esc(entry.btype || entry.type || "—")}</td><td>${esc(entry.time || entry.timestamp || "—")}</td><td><button class="unblock-button" data-unblock="${esc(entry.ip)}">Unblock</button></td></tr>`).join("") : emptyRow(5, "No blocked addresses reported by the backend.");
    renderKpis();
  }

  function renderHosts() {
    const host = state.host;
    if (!host) return;
    const cpu = host.cpu_percent ?? host.cpu_usage ?? host.cpu;
    const memory = host.memory_percent ?? host.ram_percent ?? host.memory_usage;
    const gpu = host.gpu_percent ?? host.gpu_usage;
    const processes = host.process_count ?? host.processes_count ?? (Array.isArray(host.processes) ? host.processes.length : null);
    setText("hostCpu", cpu == null ? "—" : `${fmt(cpu)}%`);
    setText("hostMemory", memory == null ? "—" : `${fmt(memory)}%`);
    setText("hostGpu", gpu == null ? "—" : `${fmt(gpu)}%`);
    setText("hostProcesses", processes == null ? "—" : fmt(processes));
    setText("hostTelemetryState", "TELEMETRY RECEIVED");
    $("hostOutput").textContent = JSON.stringify(host, null, 2);
  }

  function renderTaskResult(result) {
    state.taskResult = result;
    const output = JSON.stringify(result, null, 2);
    setText("ultronResult", output);
    setText(state.lastTaskTarget, output);
    setText("forensicResultState", "RESULT RECEIVED");
    setText("ultronResultState", "RESULT RECEIVED");
    setText("cmdReply", "ULTRON returned a task result.");
  }

  function renderGeo() {
    const rows = state.geo;
    const valid = rows.filter((row) => Number.isFinite(Number(row.latitude)) && Number.isFinite(Number(row.longitude)) && !(Number(row.latitude) === 0 && Number(row.longitude) === 0) && !row.is_private && !row.is_loopback);
    const countries = new Set(rows.map((row) => row.country_name || row.country).filter(Boolean));
    setText("geoSummary", `${fmt(rows.length)} IP records · ${fmt(countries.size)} countries`);
    $("geoEmpty").style.display = rows.length ? "none" : "block";
    $("geoDot")?.classList.toggle("online", rows.length > 0);
    drawGlobe(valid);
  }

  function drawGlobe(rows) {
    const canvas = $("geoGlobe");
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const w = rect.width, h = rect.height, cx = w / 2, cy = h / 2;
    const radius = Math.min(w * .34, h * .43, 112);
    ctx.clearRect(0, 0, w, h);
    const gradient = ctx.createRadialGradient(cx - radius * .35, cy - radius * .4, 2, cx, cy, radius * 1.2);
    gradient.addColorStop(0, "rgba(34,113,142,.28)");
    gradient.addColorStop(.72, "rgba(15,46,67,.18)");
    gradient.addColorStop(1, "rgba(9,19,32,.02)");
    ctx.beginPath(); ctx.arc(cx, cy, radius, 0, Math.PI * 2); ctx.fillStyle = gradient; ctx.fill();
    ctx.strokeStyle = "rgba(74,151,177,.35)"; ctx.lineWidth = 1; ctx.stroke();
    ctx.save(); ctx.beginPath(); ctx.arc(cx, cy, radius, 0, Math.PI * 2); ctx.clip();
    ctx.strokeStyle = "rgba(93,156,177,.18)"; ctx.lineWidth = .7;
    for (let i = -2; i <= 2; i++) {
      const lat = i * Math.PI / 6;
      const ry = radius * Math.cos(lat);
      ctx.beginPath(); ctx.ellipse(cx, cy - radius * Math.sin(lat), radius, Math.max(2, ry * .28), 0, 0, Math.PI * 2); ctx.stroke();
    }
    for (let i = 0; i < 6; i++) {
      const angle = i * Math.PI / 6 + state.geoRotation;
      ctx.beginPath(); ctx.ellipse(cx, cy, Math.abs(radius * Math.sin(angle)) + 1, radius, 0, 0, Math.PI * 2); ctx.stroke();
    }
    rows.forEach((row) => {
      const lat = Number(row.latitude) * Math.PI / 180;
      const lon = Number(row.longitude) * Math.PI / 180 + state.geoRotation;
      const depth = Math.cos(lat) * Math.cos(lon);
      if (depth < -.08) return;
      const x = cx + radius * Math.cos(lat) * Math.sin(lon);
      const y = cy - radius * Math.sin(lat);
      const blocked = !!row.is_blocked;
      const threat = Number(row.threat_score || 0) > 0 || String(row.threat_status || "").toUpperCase() !== "CLEAN";
      ctx.beginPath(); ctx.arc(x, y, blocked ? 3.2 : threat ? 2.8 : 2, 0, Math.PI * 2);
      ctx.fillStyle = blocked ? "#49c89a" : threat ? "#e66b78" : "#48c6d9"; ctx.fill();
      if (threat || blocked) { ctx.beginPath(); ctx.arc(x, y, 5.5, 0, Math.PI * 2); ctx.strokeStyle = blocked ? "rgba(73,200,154,.35)" : "rgba(230,107,120,.35)"; ctx.stroke(); }
    });
    ctx.restore();
  }

  function renderAltron() {
    const data = state.altron;
    if (!data) return;
    const enabled = !!data.enabled;
    document.body.classList.toggle("ultron-mode", enabled);
    $("socView").hidden = enabled;
    $("sidebar").hidden = enabled;
    $("ultronView").hidden = !enabled;
    $("pageSwitch")?.setAttribute("aria-pressed", String(enabled));
    setText("pageSwitchLabel", enabled ? "ULTRON · ON" : "ULTRON · OFF");
    setText("ultronBrain", data.brain || (enabled ? "Ready" : "Disabled"));
    setText("ultronOpenIncidents", fmt(data.open_incidents ?? data.active_incidents ?? 0));
    setText("ultronPending", fmt(data.pending_approvals ?? state.approvals.length));
    setText("ultronScopeKpi", fmt(data.redteam_scope_count ?? 0));
    setText("scopeCount", fmt(data.redteam_scope_count ?? 0));
    if ($("ultronAutomationSelect")) $("ultronAutomationSelect").value = data.automation_level || "assisted";
    setText("ultronHoneypot", data.honeypot_active ? `ACTIVE · ${(data.honeypot_ports || []).join(", ")}` : "Stopped");
    setText("honeypotLabel", data.honeypot_active ? "Honeypot listeners active" : "Honeypot listeners stopped");
    setText("honeypotPorts", `Loopback ports: ${(data.honeypot_ports || []).join(", ") || "not reported"}`);
    setText("honeypotState", data.honeypot_active ? "LISTENERS ACTIVE" : "LISTENERS STOPPED");
    $("honeypotState")?.classList.toggle("good", !!data.honeypot_active);
    $("honeypotOrb")?.classList.toggle("active", !!data.honeypot_active);
    setText("ultronIntel", data.threat_intel || "Local IOC store");
    setText("ultronEvidence", data.evidence_root || "Configured by backend");
    setText("ultronScopeText", `${fmt(data.redteam_scope_count ?? 0)} registered targets`);
    setText("ultronAgentMode", data.agent_mode || "Bounded multi-step tool reasoning");
    setText("ultronDescription", enabled ? "ULTRON is enabled. Submit a supported task or review pending approvals." : "ULTRON is disabled.");
    const pill = $("ultronStatusPill");
    pill?.classList.toggle("enabled", enabled);
    if (pill) pill.innerHTML = `<i></i><span>${enabled ? "ENABLED" : "DISABLED"}</span>`;
    const honeyButton = $("ultronHoneypotButton");
    if (honeyButton) { honeyButton.disabled = !enabled; honeyButton.textContent = data.honeypot_active ? "Stop" : "Start"; }
    const overviewHoneyButton = $("honeypotToggle");
    if (overviewHoneyButton) { overviewHoneyButton.disabled = !enabled; overviewHoneyButton.textContent = data.honeypot_active ? "Stop honeypot" : "Start honeypot"; }
    $("runTaskButton").disabled = !enabled;
    $("investigateLatest").disabled = !enabled;
    $("ultronCapabilities").innerHTML = list(data.capabilities).length ? data.capabilities.map((item) => `<li>${esc(item)}</li>`).join("") : "<li>No capabilities reported by backend status.</li>";
    $("ultronLimitations").innerHTML = list(data.limitations).length ? data.limitations.map((item) => `<li>${esc(item)}</li>`).join("") : "<li>No limitations list was returned.</li>";
    renderApprovals();
    if (!state.approvalListRequested) {
      state.approvalListRequested = true;
      sendAltron({ action: "list_approvals" });
    }
  }

  function renderApprovals() {
    const target = $("approvalList");
    if (!target) return;
    setText("approvalCount", `${state.approvals.length} pending`);
    target.innerHTML = state.approvals.length ? state.approvals.map((approval) => {
      const id = approval.approval_id || approval.id;
      const title = approval.description || approval.action || "Temporary block request";
      const detail = [approval.reason, approval.duration_seconds ? `${approval.duration_seconds}s` : "", approval.status || "Pending"].filter(Boolean).join(" · ");
      return `<div class="approval-item"><b>${esc(title)}</b><p>${esc(detail)} · ID ${esc(id || "—")}</p><div class="approval-actions"><button class="approve" data-approve="${esc(id)}">Approve</button><button data-reject="${esc(id)}">Reject</button></div></div>`;
    }).join("") : `<div class="empty-state compact">No pending approvals.</div>`;
  }

  // Qt WebEngine callback surface. Names and payloads match app.py.
  window.ingestAlert = (data) => {
    if (!data || typeof data !== "object") return;
    boundedPush(state.alerts, data);
    state.eventCount += 1;
    if (isDetection(data)) state.detectionCount += 1;
    if (isHigh(data)) state.highCount += 1;
    state.lastEvent = data.timestamp || data.time || new Date().toISOString();
    renderKpis(); renderFeed(); renderAlerts(); renderProfiles();
  };
  window.ingestFlow = (data) => { if (!data || typeof data !== "object") return; boundedPush(state.flows, data); state.flowCount += 1; renderNetwork(); renderKpis(); };
  window.ingestThreatProfile = (data) => {
    if (!data || typeof data !== "object") return;
    const ip = data.src_ip || data.ip;
    const index = state.profiles.findIndex((row) => (row.src_ip || row.ip) === ip);
    if (index >= 0) state.profiles[index] = data; else boundedPush(state.profiles, data);
    renderProfiles();
  };
  window.ingestCorrelation = (data) => { if (!data || typeof data !== "object") return; boundedPush(state.correlations, data); renderIncidents(); };
  window.ingestGeoData = (data) => {
    if (!data || typeof data !== "object") return;
    state.geo = list(data.ip_table);
    renderGeo(); renderKpis();
  };
  window.addLiveThreat = (data) => {
    if (!data || typeof data !== "object") return;
    // The authoritative source coordinates are supplied by ingestGeoData.
    if (data.ip && !state.geo.some((row) => row.ip === data.ip)) {
      state.geo.push({ ip: data.ip, latitude: data.latitude, longitude: data.longitude, threat_status: data.severity || "SUSPICIOUS" });
      renderGeo();
    }
  };
  window.ingestBlockedIP = (data) => {
    if (!data || typeof data !== "object" || !data.ip) return;
    const index = state.blocked.findIndex((row) => row.ip === data.ip);
    if (index >= 0) state.blocked[index] = data; else state.blocked.unshift(data);
    renderBlocked();
  };
  window.removeBlockedIP = (ip) => { state.blocked = state.blocked.filter((row) => row.ip !== ip); renderBlocked(); };
  window.syncBlockedIPs = (rows) => { if (Array.isArray(rows)) { state.blocked = rows.filter((row) => row && row.ip); renderBlocked(); } };
  window.ingestSysmon = (data) => { if (data && typeof data === "object") { state.host = data; renderHosts(); } };
  window.ingestAltronStatus = (data) => { if (data && typeof data === "object") { state.altron = data; renderAltron(); } };
  window.ingestAltronIncident = (data) => { if (data && typeof data === "object") { boundedPush(state.incidents, data); renderIncidents(); renderKpis(); } };
  window.ingestAltronInvestigation = (data) => { if (data && typeof data === "object") renderTaskResult(data); };
  window.ingestAltronTaskResult = (data) => { if (data && typeof data === "object") renderTaskResult(data); };
  window.ingestUltronApproval = (data) => {
    if (!data || typeof data !== "object") return;
    const id = data.approval_id || data.id;
    state.approvals = state.approvals.filter((row) => (row.approval_id || row.id) !== id);
    if (String(data.status || "").toLowerCase() === "pending") state.approvals.unshift(data);
    renderApprovals();
  };
  window.ingestUltronApprovals = (rows) => { state.approvals = Array.isArray(rows) ? rows : []; renderApprovals(); };
  window.ingestSentinelProgress = (data) => {
    if (!data || typeof data !== "object") return;
    boundedPush(state.sentinelProgress, data);
    setText("bridgeDetail", data.message || data.status || "Sentinel progress received");
  };
  window.sentinelApplySettings = (data) => {
    if (!data || typeof data !== "object") return;
    state.sentinel = data;
    $("settingAiEnabled").checked = !!data.ai_enabled;
    $("settingMode").value = data.mode || "assisted";
    $("settingAutoInvestigate").checked = data.auto_investigate !== false;
    $("settingSuricata").checked = !!data.suricata_enabled;
    const agents = data.agents || {};
    $("agentTriage").checked = agents.triage !== false;
    $("agentLog").checked = agents.log_analysis !== false;
    $("agentIntel").checked = agents.threat_intel !== false;
    $("agentCorrelation").checked = agents.correlation !== false;
    $("agentResponse").checked = !!agents.response;
    setText("settingsState", "POLICY LOADED");
    setText("settingsMessage", "Saved policy loaded from backend.");
    $("bridgeDot")?.classList.add("online");
    setText("bridgeLabel", "Qt backend bridge ready");
    setText("bridgeDetail", "Sentinel policy received");
  };

  function bindEvents() {
    $("sectionNav")?.addEventListener("click", (event) => {
      const button = event.target.closest("[data-target]");
      if (button) navigate(button.dataset.target);
    });
    document.addEventListener("click", (event) => {
      const button = event.target.closest("button");
      if (!button) return;
      if (button.dataset.goto) navigate(button.dataset.goto);
      if (button.dataset.openUltron !== undefined) {
        if (state.altron?.enabled) renderAltron(); else sendAltron({ action: "set_enabled", enabled: true });
      }
      if (button.dataset.task) {
        const inferredTarget = button.dataset.resultTarget || (button.closest("#hosts") ? "hostOutput" : button.closest("#forensics") ? "forensicOutput" : button.closest("#intel") ? "iocOutput" : "ultronResult");
        sendTask(button.dataset.task, inferredTarget);
      }
      if (button.dataset.unblock) {
        if (typeof window.ipdsUnblock === "function") { window.ipdsUnblock(button.dataset.unblock); toast(`Unblock requested for ${button.dataset.unblock}.`); }
        else toast("The IP unblock bridge is not ready.", "warn");
      }
      if (button.dataset.approve) sendAltron({ action: "approve_action", approval_id: button.dataset.approve, actor: "operator" });
      if (button.dataset.reject) sendAltron({ action: "reject_action", approval_id: button.dataset.reject, actor: "operator", reason: "Rejected from AI-IPDS dashboard" });
      if (button.dataset.tempBlock) sendAltron({ action: "request_temp_block", incident_id: button.dataset.tempBlock, actor: "operator", duration_seconds: 300, reason: "Operator requested a bounded temporary block" });
    });
    $("pageSwitch")?.addEventListener("click", () => sendAltron({ action: "set_enabled", enabled: !state.altron?.enabled }));
    $("mobileMenu")?.addEventListener("click", () => $("sidebar")?.classList.toggle("open"));
    $("severityFilter")?.addEventListener("change", renderAlerts);
    $("investigateLatest")?.addEventListener("click", () => sendAltron({ action: "investigate_latest" }));
    $("ultronAutomationSelect")?.addEventListener("change", (event) => sendAltron({ action: "set_automation", level: event.target.value }));
    $("honeypotToggle")?.addEventListener("click", () => sendAltron({ action: state.altron?.honeypot_active ? "honeypot_stop" : "honeypot_start" }));
    $("ultronHoneypotButton")?.addEventListener("click", () => sendAltron({ action: state.altron?.honeypot_active ? "honeypot_stop" : "honeypot_start" }));
    $("cmdForm")?.addEventListener("submit", (event) => {
      event.preventDefault();
      const input = $("cmdInput");
      if (input.value.trim()) { sendTask(input.value); input.value = ""; }
    });
    $("forensicForm")?.addEventListener("submit", (event) => {
      event.preventDefault();
      const input = $("forensicTask");
      if (input.value.trim()) { sendTask(input.value, "forensicOutput"); input.value = ""; }
    });
    $("blockForm")?.addEventListener("submit", (event) => {
      event.preventDefault();
      const ip = $("blockIp").value.trim();
      const reason = $("blockReason").value.trim();
      if (!ip || !reason) return;
      if (typeof window.ipdsBlock !== "function") { setText("blockMessage", "Backend block bridge is not ready."); return; }
      window.ipdsBlock(ip, reason);
      setText("blockMessage", `Block request submitted for ${ip}. Waiting for backend confirmation.`);
      $("blockIp").value = "";
    });
    $("iocForm")?.addEventListener("submit", (event) => {
      event.preventDefault();
      const indicator = $("iocValue").value.trim();
      if (!indicator) return;
      setText("iocMessage", `Submitting local IOC lookup for ${indicator}…`);
      sendTask(`Look up this indicator in the local IOC store: ${indicator}`, "iocOutput");
    });
    $("sentinelSettingsForm")?.addEventListener("submit", (event) => {
      event.preventDefault();
      const payload = {
        ai_enabled: $("settingAiEnabled").checked,
        mode: $("settingMode").value,
        auto_investigate: $("settingAutoInvestigate").checked,
        suricata_enabled: $("settingSuricata").checked,
        agents: {
          triage: $("agentTriage").checked,
          log_analysis: $("agentLog").checked,
          threat_intel: $("agentIntel").checked,
          correlation: $("agentCorrelation").checked,
          response: $("agentResponse").checked
        }
      };
      window._sentinel_pending_settings = JSON.stringify(payload);
      setText("settingsMessage", "Policy update submitted. Waiting for backend confirmation…");
      toast("Sentinel policy update submitted.");
    });
  }

  function startClock() {
    const update = () => setText("clock", new Date().toLocaleTimeString());
    update();
    window.setInterval(update, 1000);
  }

  function startGlobeRotation() {
    window.setInterval(() => {
      if (!state.geo.length || $("socView")?.hidden) return;
      state.geoRotation += 0.012;
      drawGlobe(state.geo.filter((row) => Number.isFinite(Number(row.latitude)) && Number.isFinite(Number(row.longitude)) && !(Number(row.latitude) === 0 && Number(row.longitude) === 0) && !row.is_private && !row.is_loopback));
    }, 120);
  }

  function init() {
    bindEvents();
    startClock();
    startGlobeRotation();
    renderKpis(); renderFeed(); renderAlerts(); renderNetwork(); renderProfiles(); renderIncidents(); renderBlocked(); renderApprovals();
    window.addEventListener("resize", () => renderGeo());
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init, { once: true });
  else init();
})();
