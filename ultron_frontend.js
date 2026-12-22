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

  function addSectionNav() {
    const shell = document.querySelector("#tab-altron .altron-command-shell");
    const header = shell && shell.querySelector(".altron-header");
    if (!shell || !header || shell.querySelector(".ultron-section-nav")) return;
    const entries = [
      ["SYSTEM", ".altron-command-top"],
      ["CAPABILITIES", ".altron-module-grid"],
      ["BRAIN & CONTROLS", ".altron-command-bottom"],
      ["INCIDENT STREAM", ".altron-wide"]
    ];
    const nav = document.createElement("nav");
    nav.className = "ultron-section-nav";
    nav.setAttribute("aria-label", "ULTRON command centre sections");
    entries.forEach(([label, selector], index) => {
      const target = shell.querySelector(selector);
      if (!target) return;
      if (!target.id) target.id = "ultron-section-" + (index + 1);
      const link = document.createElement("a");
      link.href = "#" + target.id;
      link.textContent = label;
      link.addEventListener("click", event => {
        event.preventDefault();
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
      const toggle = get("altron-master-toggle");
      if (toggle) {
        toggle.textContent = enabled ? "ULTRON · ON" : "ULTRON · OFF";
        toggle.setAttribute("aria-pressed", enabled ? "true" : "false");
      }
      document.documentElement.dataset.ultronMode = enabled ? "on" : "off";
    });
    observer.observe(document.body, {attributes:true, attributeFilter:["class"]});
  }

  function init() { brand(); addSectionNav(); accessibility(); observeMode(); }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init, {once:true});
  else init();
})();