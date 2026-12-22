/* ULTRON SOC composition. Existing bridge-owned controls are moved, not recreated. */
(() => {
"use strict";
if(window.__ultronSocCommandCenterInstalled)return;
window.__ultronSocCommandCenterInstalled=true;
const ROOT="ultron-soc-root";
const LOGO="https://static.wikia.nocookie.net/marvelcinematicuniverse/images/6/6a/Ultron_Infobox.jpg/revision/latest?cb=20261116120014";
const $=id=>document.getElementById(id);
function move(id,target){const n=$(id);if(n&&target&&n.parentElement!==target)target.appendChild(n);return n;}
function build(){
 const tab=$("tab-altron"),legacy=tab&&tab.querySelector(".altron-command-shell");
 if(!tab||!legacy||$(ROOT))return;
 const root=document.createElement("div");root.id=ROOT;
 root.innerHTML="<header class='soc-topbar'><div class='soc-brand'><span class='soc-brand-mark'>U</span><span>ULTRON AI</span></div><nav class='soc-nav' aria-label='ULTRON workspace'><button type='button' data-target='soc-threats' aria-current='page'>SOC Analyst AI Hub</button><button type='button' data-target='soc-triage'>Autonomous Triage</button><button type='button' data-target='soc-playbook'>Playbook Command</button><button type='button' data-target='soc-telemetry'>Intelligence Feed</button></nav><div class='soc-status-pill' id='soc-system-status'>SYSTEM · WAITING FOR BACKEND</div><div class='soc-analyst'>AI-IPDS · SOC</div></header><main><section class='soc-main' aria-label='ULTRON security operations centre'><aside class='soc-panel soc-left' id='soc-threats'><div class='soc-panel-head'><h2>ACTIVE THREAT MONITOR</h2><small>LIVE BACKEND EVENTS</small></div><div class='soc-filter-row'><button type='button' data-filter='all' aria-pressed='true'>All Threats</button><button type='button' data-filter='critical' aria-pressed='false'>Critical</button><button type='button' data-filter='high' aria-pressed='false'>High</button><button type='button' data-filter='triaged' aria-pressed='false'>Triaged</button></div><div id='soc-incident-slot'></div><div id='soc-status-slot'></div></aside><section class='soc-center' aria-label='ULTRON central intelligence core'><div class='soc-hud' aria-hidden='true'><span class='soc-hud-tick'></span></div><img class='soc-core-image' src='"+LOGO+"' alt='ULTRON metallic robotic face' loading='eager'><div class='soc-core-fallback' aria-hidden='true'>ULTRON</div><div class='soc-core-caption'><h2>ULTRON AI · CORE</h2><p>AI DEFENCE INTELLIGENCE · POLICY-GOVERNED RESPONSE</p></div><div class='soc-core-readout'><span>NEURAL CORE: <b id='soc-brain-readout'>UNKNOWN</b></span><span>OPEN INCIDENTS: <b id='soc-open-readout'>0</b></span></div></section><aside class='soc-panel soc-right' id='soc-playbook'><div class='soc-panel-head'><h2>ULTRON AI COPILOT · ACTION CENTER</h2><small>APPROVAL-GATED</small></div><div class='soc-panel-body'><p>Review backend-reported incidents, investigate evidence and ask ULTRON to prepare defensive response plans.</p><button type='button' class='soc-execute' id='soc-execute-playbook'>⚡ DRAFT CONTAINMENT PLAYBOOK</button><div class='soc-quick-prompts'><button type='button' data-prompt='Investigate the latest incident. Summarize observed facts, evidence gaps, confidence and recommended defensive next steps.'>Investigate Latest</button><button type='button' data-prompt='Create an evidence preservation checklist for the latest incident. Do not modify evidence.'>Evidence Checklist</button><button type='button' data-prompt='Review suspicious source indicators and explain what can and cannot be concluded from available telemetry.'>Review IOC</button><button type='button' data-prompt='Draft a least-disruptive containment plan with scope, approval gates, rollback and verification steps. Do not execute it.'>Containment Plan</button></div><div id='soc-brain-controls'></div><div id='soc-side-controls'></div><button type='button' class='soc-doc-link' id='soc-open-docs'>Open SOC operations documentation</button></div></aside></section><section class='soc-bottom' aria-label='Security intelligence summary'><article class='soc-panel'><div class='soc-panel-head'><h2>MITRE ATT&CK TACTICS</h2><small>REFERENCE ONLY</small></div><div class='soc-mitre-grid'><div class='soc-mitre-item'><b>T1078</b><small>Valid Accounts</small></div><div class='soc-mitre-item'><b>T1021.002</b><small>SMB Shares</small></div><div class='soc-mitre-item'><b>T1059</b><small>Command & Scripting</small></div></div></article><article class='soc-panel'><div class='soc-panel-head'><h2>ATTACK PROGRESSION</h2><small>NO SYNTHETIC EVENTS</small></div><div class='soc-timeline'><div class='soc-timeline-track'><div class='soc-timeline-step'><b>Detection</b><span>Awaiting event</span></div><div class='soc-timeline-step'><b>Investigation</b><span>Awaiting event</span></div><div class='soc-timeline-step'><b>Response</b><span>Approval required</span></div></div>Timeline entries appear when supported timestamps arrive from the backend.</div></article><article class='soc-panel soc-telemetry-panel' id='soc-telemetry'><div class='soc-panel-head'><h2>LIVE EVENT & TELEMETRY</h2><small>BACKEND-REPORTED COUNTS</small></div><div id='soc-metrics-slot' class='soc-telemetry'></div><div class='soc-footer-actions'><button type='button' id='soc-refresh-status'>Refresh view</button><button type='button' id='soc-open-docs-bottom'>SOC Runbook</button></div></article></section></main>";
 legacy.insertAdjacentElement("beforebegin",root);
 const oldStatus=legacy.querySelector(".altron-status-card");
 const metrics=legacy.querySelector(".altron-metrics");
 const brain=legacy.querySelector(".altron-command-bottom > .altron-panel");
 const side=legacy.querySelector(".altron-side-stack");
 move("altron-incident-list",$("soc-incident-slot"));
 if(oldStatus){move("altron-master-state",oldStatus);move("altron-brain-state",oldStatus);move("altron-open-incidents",oldStatus);move("altron-total-incidents",oldStatus);$("soc-status-slot").appendChild(oldStatus);const h=oldStatus.querySelector("h3");if(h)h.textContent="LIVE DEFENCE STATUS";}
 if(metrics)$("soc-metrics-slot").appendChild(metrics);
 if(brain){brain.id="soc-triage";$("soc-brain-controls").appendChild(brain);}
 if(side)$("soc-side-controls").appendChild(side);
 legacy.remove();
 const img=root.querySelector(".soc-core-image"),fallback=root.querySelector(".soc-core-fallback");
 img.src=LOGO;
 img.addEventListener("error",()=>{img.hidden=true;fallback.style.display="grid";},{once:true});
 root.querySelectorAll(".soc-nav button").forEach(btn=>btn.addEventListener("click",()=>{
  root.querySelectorAll(".soc-nav button").forEach(x=>x.removeAttribute("aria-current"));btn.setAttribute("aria-current","page");
  const target=$(btn.dataset.target);if(target)target.scrollIntoView({behavior:"smooth",block:"start"});
  if(btn.dataset.target==="soc-triage")$("altron-investigate-btn")?.focus();
  if(btn.dataset.target==="soc-playbook")$("altron-task-input")?.focus();
 }));
 root.querySelectorAll(".soc-filter-row button").forEach(btn=>btn.addEventListener("click",()=>{
  root.querySelectorAll(".soc-filter-row button").forEach(x=>x.setAttribute("aria-pressed","false"));btn.setAttribute("aria-pressed","true");
  const f=btn.dataset.filter;root.querySelectorAll("#altron-incident-list .altron-incident").forEach(card=>{
   const t=card.textContent.toLowerCase();card.hidden=!(f==="all"||(f==="critical"&&t.includes("critical"))||(f==="high"&&t.includes("high"))||(f==="triaged"&&/\b(triaged|contained|resolved)\b/.test(t)));
  });
 }));
 root.querySelectorAll("[data-prompt]").forEach(btn=>btn.addEventListener("click",()=>{const input=$("altron-task-input");if(input){input.value=btn.dataset.prompt;input.focus();}}));
 $("soc-execute-playbook")?.addEventListener("click",()=>{const input=$("altron-task-input");if(input){input.value="Draft a least-disruptive containment playbook for the latest incident. Include evidence, affected scope, approval gates, rollback and verification. Do not execute containment actions.";input.focus();input.scrollIntoView({behavior:"smooth",block:"center"});}});
 const docs=()=>{if(typeof window.altronOpenDocs==="function")window.altronOpenDocs();};
 $("soc-open-docs")?.addEventListener("click",docs);$("soc-open-docs-bottom")?.addEventListener("click",docs);
 $("soc-refresh-status")?.addEventListener("click",sync);
 function sync(){const master=$("altron-master-state")?.textContent||"WAITING FOR BACKEND",brainState=$("altron-brain-state")?.textContent||"UNKNOWN",open=$("altron-open-incidents")?.textContent||"0",total=$("altron-total-incidents")?.textContent||"0";$("soc-system-status").textContent="SYSTEM · "+master+" · "+open+" OPEN / "+total+" OBSERVED";$("soc-brain-readout").textContent=brainState.toUpperCase();$("soc-open-readout").textContent=open;}
 sync();const observer=new MutationObserver(sync);["altron-master-state","altron-brain-state","altron-open-incidents","altron-total-incidents"].forEach(id=>{const n=$(id);if(n)observer.observe(n,{childList:true,characterData:true,subtree:true});});
}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",build,{once:true});else build();
})();