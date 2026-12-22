/* ULTRON frontend navigation and accessibility layer.
   Existing altron_* DOM IDs and Qt bridge contracts are intentionally preserved. */
(() => {
  "use strict";
  if (window.__ultronFrontendInstalled) return;
  window.__ultronFrontendInstalled = true;

  const get = id => document.getElementById(id);
  const reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function brand() {
    const logo = document.querySelector(".nav-logo");
    if (logo) {
      const dot = logo.querySelector(".dot");
      logo.textContent = "ULTRON";
      if (dot) logo.prepend(dot);
      logo.setAttribute("aria-label", "ULTRON security command centre");
    }
    const hero = document.querySelector("#tab-overview .hero-tag");
    if (hero) hero.textContent = "AI-IPDS · INTRUSION DETECTION & PREVENTION";
    const toggle = get("altron-master-toggle");
    if (toggle) {
      toggle.textContent = toggle.getAttribute("aria-pressed") === "true" ? "ULTRON · ON" : "ULTRON · OFF";
      toggle.setAttribute("aria-label", "Toggle ULTRON command mode");
    }
  }

  function openDocs() {
    document.body.classList.add("ultron-docs-open");
    const docs = get("tab-docs");
    const command = get("tab-altron");
    if (docs) docs.setAttribute("aria-hidden", "false");
    if (command) command.setAttribute("aria-hidden", "true");
    window.scrollTo({top: 0, behavior: reduceMotion ? "auto" : "smooth"});
  }

  function showCommand() {
    document.body.classList.remove("ultron-docs-open");
    const docs = get("tab-docs");
    const command = get("tab-altron");
    if (docs) docs.setAttribute("aria-hidden", "true");
    if (command) command.setAttribute("aria-hidden", "false");
    window.scrollTo({top: 0, behavior: reduceMotion ? "auto" : "smooth"});
  }

  function addDocsReturn() {
    const header = document.querySelector("#tab-docs .altron-header");
    if (!header || header.querySelector(".ultron-docs-return")) return;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "altron-action ultron-docs-return";
    button.textContent = "RETURN TO ULTRON COMMAND CENTRE";
    button.addEventListener("click", showCommand);
    header.appendChild(button);
  }

  function addSectionNav() {
    const shell = document.querySelector("#tab-altron .altron-command-shell");
    const header = shell && shell.querySelector(".altron-header");
    if (!shell || !header || shell.querySelector(".ultron-section-nav")) return;

    const entries = [
      ["SYSTEM", ".altron-command-top"],
      ["CAPABILITIES", ".altron-module-grid"],
      ["BRAIN & CONTROLS", ".altron-command-bottom"],
      ["INCIDENT STREAM", ".altron-wide"],
      ["SOC RUNBOOK", "#tab-docs"]
    ];

    const nav = document.createElement("nav");
    nav.className = "ultron-section-nav";
    nav.setAttribute("aria-label", "ULTRON command centre sections");

    entries.forEach(([label, selector], index) => {
      const isDocs = selector === "#tab-docs";
      const target = isDocs ? get("tab-docs") : shell.querySelector(selector);
      if (!target) return;
      if (!target.id) target.id = "ultron-section-" + (index + 1);

      const link = document.createElement("a");
      link.href = "#" + target.id;
      link.textContent = label;
      link.addEventListener("click", event => {
        event.preventDefault();
        if (isDocs) {
          openDocs();
          return;
        }
        target.scrollIntoView({behavior: reduceMotion ? "auto" : "smooth", block: "start"});
      });
      nav.appendChild(link);
    });

    header.insertAdjacentElement("afterend", nav);
  }

  function accessibility() {
    const toggle = get("altron-master-toggle");
    if (toggle) toggle.setAttribute("aria-label", "Toggle ULTRON command centre");

    const incidents = get("altron-incident-list");
    if (incidents) {
      incidents.setAttribute("aria-live", "polite");
      incidents.setAttribute("aria-relevant", "additions text");
    }

    const result = get("altron-task-result");
    if (result) result.setAttribute("role", "status");
  }

  function observeMode() {
    const observer = new MutationObserver(() => {
      const enabled = document.body.classList.contains("altron-mode");
      if (!enabled) document.body.classList.remove("ultron-docs-open");

      const toggle = get("altron-master-toggle");
      if (toggle) {
        toggle.textContent = enabled ? "ULTRON · ON" : "ULTRON · OFF";
        toggle.setAttribute("aria-pressed", enabled ? "true" : "false");
      }
      document.documentElement.dataset.ultronMode = enabled ? "on" : "off";
    });
    observer.observe(document.body, {attributes: true, attributeFilter: ["class"]});
  }

  function init() {
    brand();
    addSectionNav();
    addDocsReturn();
    accessibility();
    observeMode();
    window.altronOpenDocs = openDocs;
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init, {once: true});
  } else {
    init();
  }
})();