/* ALTRON dashboard controls. UI state is driven by backend acknowledgements. */
(() => {
  "use strict";
  if (window.__altronDashboardInstalled) return;
  window.__altronDashboardInstalled = true;
  const $ = id => document.getElementById(id);
  let enabled = false;
  let lastStatus = {};

  function send(command) {
    window._altron_pending_command = JSON.stringify(command);
  }
  function applyTheme(on) {
    document.documentElement.classList.toggle("altron-active", !!on);
    document.body.classList.toggle("altron-active", !!on);
    const btn = $("altron-master-toggle");
    if (btn) {
      btn.setAttribute("aria-pressed", on ? "true" : "false");
      btn.textContent = on ? "ALTRON · ON" : "ALTRON · OFF";
      btn.classList.toggle("is-on", !!on);
    }
    const state = $("altron-master-state");
    if (state) state.textContent = on ? "AUTONOMOUS DEFENCE LAYER ENABLED" : "DEFENCE LAYER STANDBY";
  }
  function renderStatus(data) {
    if (!data || typeof data !== "object") return;
    lastStatus = data;
    enabled = !!data.enabled;
    applyTheme(enabled);
    const fields = {
      "altron-brain-state": data.brain || "unknown",
      "altron-automation-level": data.automation_level || "assisted",
      "altron-open-incidents": data.open_incidents ?? 0,
      "altron-total-incidents": data.incidents_seen ?? 0,
      "altron-honeypot-state": data.honeypot_active ? "ACTIVE" : "STOPPED",
      "altron-honeypot-ports": (data.honeypot_ports || []).join(", ") || "None",
    };
    Object.entries(fields).forEach(([id, value]) => { if ($(id)) $(id).textContent = String(value); });
    const caps = $("altron-capabilities");
    if (caps && Array.isArray(data.capabilities)) caps.innerHTML = data.capabilities.map(x => "<li>" + escapeHtml(x) + "</li>").join("");
    const limits = $("altron-limitations");
    if (limits && Array.isArray(data.limitations)) limits.innerHTML = data.limitations.map(x => "<li>" + escapeHtml(x) + "</li>").join("");
    const honey = $("altron-honeypot-toggle");
    if (honey) {
      honey.dataset.active = data.honeypot_active ? "true" : "false";
      honey.textContent = data.honeypot_active ? "STOP HONEY PORTS" : "START HONEY PORTS";
    }
  }
  function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, ch => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch]));
  }
  function addIncident(item) {
    const list = $("altron-incident-list");
    if (!list || !item) return;
    const row = document.createElement("article");
    row.className = "altron-incident";
    row.innerHTML = "<div><b>" + escapeHtml(item.severity || "INFO") + " · " + escapeHtml(item.category || "Detection") + "</b><small>" + escapeHtml(item.source_ip || "unknown") + " · " + escapeHtml(item.timestamp || "") + "</small><p>" + escapeHtml(item.signature || "Incident received") + "</p></div><span>" + escapeHtml(item.status || "OPEN") + "</span>";
    list.prepend(row);
    while (list.children.length > 30) list.lastElementChild.remove();
  }
  window.ingestAltronStatus = renderStatus;
  window.ingestAltronIncident = addIncident;
  window.ingestAltronInvestigation = result => {
    const host = $("altron-investigation-result");
    if (!host || !result) return;
    host.textContent = "INCIDENT " + result.incident_id + " · " +
      (result.response_plan ? result.response_plan.action : "REVIEW") + " · " +
      (result.observed_facts || []).join(" | ") + " · Evidence gaps: " +
      (result.evidence_gaps || []).join("; ");
  };
  window.altronSetEnabled = on => send({action:"set_enabled", enabled:!!on});
  window.altronSetAutomation = level => send({action:"set_automation", level:String(level)});
  window.altronHoneypot = on => send({action:on ? "honeypot_start" : "honeypot_stop"});
  window.altronInvestigateLatest = () => send({action:"investigate_latest"});
  window.ingestAltronTaskResult = result => {
    const host = $("altron-task-result");
    if (host) host.textContent = JSON.stringify(result, null, 2);
  };
  window.altronSubmitTask = () => {
    const field = $("altron-task-input");
    if (!field || !field.value.trim()) return;
    const host = $("altron-task-result");
    if (host) host.textContent = "ALTRON is processing the request using its local model and validated tools…";
    send({action:"task", request:field.value.trim()});
  };
  window.altronOpenDocs = () => { if (typeof showTab === "function") showTab("docs"); };
  document.addEventListener("DOMContentLoaded", () => {
    const toggle = $("altron-master-toggle");
    if (toggle) toggle.addEventListener("click", () => window.altronSetEnabled(!enabled));
    const automation = $("altron-automation-select");
    if (automation) automation.addEventListener("change", () => window.altronSetAutomation(automation.value));
    const honey = $("altron-honeypot-toggle");
    if (honey) honey.addEventListener("click", () => {
      const active = honey.dataset.active !== "true";
      honey.dataset.active = active ? "true" : "false";
      honey.textContent = active ? "STOP HONEY PORTS" : "START HONEY PORTS";
      window.altronHoneypot(active);
    });
    const investigate = $("altron-investigate-btn");
    if (investigate) investigate.addEventListener("click", window.altronInvestigateLatest);
    const task = $("altron-task-submit");
    if (task) task.addEventListener("click", window.altronSubmitTask);
    applyTheme(false);
  });
})();
