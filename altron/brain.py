"""ULTRON defensive reasoning, response governance and audit."""
from __future__ import annotations
import ipaddress, json, os, uuid
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock

from .incident_store import IncidentStore

def utc():
    return datetime.now(timezone.utc).isoformat()

class AltronPolicy:
    DEFAULT_PROTECTED = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"]
    REVERSIBLE = {"MONITOR", "RATE_LIMIT", "TEMP_BLOCK", "PARTIAL_ISOLATION"}
    APPROVAL_REQUIRED = {"FULL_ISOLATION", "EMERGENCY_LOCKDOWN", "PROCESS_TERMINATION", "CREDENTIAL_ROTATION", "DATABASE_READ_ONLY", "BACKUP_RESTORE"}

    def __init__(self, path="config/altron_policy.json"):
        self.path = Path(path)
        self._lock = RLock()
        self._data = {"enabled": False, "automation_level": "assisted",
            "auto_actions": ["MONITOR", "RATE_LIMIT", "TEMP_BLOCK"],
            "protected_ips": list(self.DEFAULT_PROTECTED), "redteam_scope": [],
            "honeypot_enabled": False, "honeypot_bind": "127.0.0.1",
            "honeypot_ports": [2222, 8081]}
        try:
            saved = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(saved, dict): self.update(saved, persist=False)
        except (OSError, ValueError, TypeError):
            self.save()

    def get(self):
        with self._lock: return json.loads(json.dumps(self._data))

    def update(self, incoming, persist=True):
        if not isinstance(incoming, dict): raise ValueError("Policy update must be an object.")
        with self._lock:
            if isinstance(incoming.get("enabled"), bool): self._data["enabled"] = incoming["enabled"]
            if incoming.get("automation_level") in ("manual", "assisted", "autonomous"):
                self._data["automation_level"] = incoming["automation_level"]
            if isinstance(incoming.get("auto_actions"), list):
                self._data["auto_actions"] = sorted({str(x).upper() for x in incoming["auto_actions"] if str(x).upper() in self.REVERSIBLE})
            if isinstance(incoming.get("protected_ips"), list):
                clean = list(self.DEFAULT_PROTECTED)
                for item in incoming["protected_ips"][:100]:
                    try:
                        network = str(ipaddress.ip_network(str(item), strict=False))
                        if network not in clean: clean.append(network)
                    except ValueError: pass
                self._data["protected_ips"] = clean
            if isinstance(incoming.get("redteam_scope"), list):
                self._data["redteam_scope"] = [str(x).strip()[:128] for x in incoming["redteam_scope"][:50] if str(x).strip()]
            if isinstance(incoming.get("honeypot_enabled"), bool): self._data["honeypot_enabled"] = incoming["honeypot_enabled"]
            self._data["honeypot_bind"] = "127.0.0.1"
            if isinstance(incoming.get("honeypot_ports"), list):
                self._data["honeypot_ports"] = sorted({p for p in incoming["honeypot_ports"] if isinstance(p, int) and not isinstance(p, bool) and 1024 <= p <= 65535})[:8]
            if persist: self.save()
            return self.get()

    def is_protected_ip(self, value):
        """Return True for protected or invalid addresses (fail closed)."""
        try:
            address = ipaddress.ip_address(str(value).strip())
        except ValueError:
            return True
        addresses = [address]
        if getattr(address, "ipv4_mapped", None) is not None:
            addresses.append(address.ipv4_mapped)
        for network_text in self.get().get("protected_ips", []):
            try:
                network = ipaddress.ip_network(network_text, strict=False)
                if any(candidate.version == network.version and candidate in network for candidate in addresses):
                    return True
            except ValueError:
                # Invalid persisted policy entries never broaden blocking rights.
                continue
        return False

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(self._data, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

class AltronBrain:
    def __init__(self, policy=None, audit_path="logs/altron_audit.jsonl",
                 incident_db_path="logs/ultron_incidents.sqlite3", incident_store=None):
        self.policy = policy or AltronPolicy()
        self.audit_path = Path(audit_path)
        self.store = incident_store or IncidentStore(incident_db_path)
        self._lock = RLock()
        self._incidents = {}

    def _audit(self, event):
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, self.audit_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"timestamp": utc(), **event}, ensure_ascii=True) + "\n")

    def ingest_incident(self, telemetry):
        if not isinstance(telemetry, dict): raise ValueError("Telemetry must be an object.")
        source = str(telemetry.get("source_ip") or telemetry.get("src") or "unknown")[:64]
        try: ipaddress.ip_address(source)
        except ValueError: source = "unknown"
        severity = str(telemetry.get("severity", "INFO")).upper()
        if severity not in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}: severity = "INFO"
        try: score = max(0.0, min(100.0, float(telemetry.get("threat_score", 0))))
        except (TypeError, ValueError): score = 0.0
        iid = str(telemetry.get("id") or uuid.uuid4())[:80]
        item = {"id": iid, "timestamp": utc(), "source_ip": source, "severity": severity,
            "category": str(telemetry.get("category", ""))[:80],
            "signature": str(telemetry.get("signature") or telemetry.get("msg") or "")[:300],
            "threat_score": score, "status": "open", "decision": None}
        if self.store.get_incident(iid) is not None:
            iid = str(uuid.uuid4())
            item["id"] = iid
        self.store.create_incident(item)
        with self._lock:
            self._incidents[iid] = item
        self._audit({"event": "incident_ingested", "incident_id": iid, "source_ip": source, "severity": severity, "threat_score": score})
        return dict(item)

    def plan_response(self, incident):
        score, severity = float(incident.get("threat_score", 0)), incident.get("severity", "INFO")
        action = "TEMP_BLOCK" if severity in ("HIGH", "CRITICAL") or score >= 80 else ("RATE_LIMIT" if score >= 50 else "MONITOR")
        policy = self.policy.get()
        protected = self.policy.is_protected_ip(incident.get("source_ip", ""))
        if protected: action = "HUMAN_REVIEW"
        auto = policy["enabled"] and policy["automation_level"] == "autonomous" and action in policy["auto_actions"] and action in AltronPolicy.REVERSIBLE and not protected
        return {"action": action, "execution": "eligible_for_reviewed_adapter" if auto else "recommendation_only",
            "requires_approval": not auto, "reason": "Proportionate action selected from severity and score; protected assets are excluded.",
            "rollback": action in {"TEMP_BLOCK", "RATE_LIMIT"}}

    def investigate(self, incident_id, telemetry=None):
        item = self.store.get_incident(incident_id)
        if item is None:
            with self._lock:
                item = self._incidents.get(incident_id)
        if not item:
            raise KeyError("Unknown ULTRON incident.")
        facts = [f"Source IP: {item['source_ip']}", f"Severity: {item['severity']}",
                 f"Detection: {item['signature'] or 'No signature supplied'}", f"Threat score: {item['threat_score']:.1f}/100"]
        if isinstance(telemetry, dict) and telemetry.get("protocol"): facts.append("Protocol: " + str(telemetry["protocol"])[:16])
        gaps = ["External reputation lookup is not configured.", "No packet capture or host forensic artifact attached."]
        plan = self.plan_response(item)
        result = {"incident_id": incident_id, "timestamp": utc(), "observed_facts": facts,
            "hypotheses": ["Suspicious activity requires corroboration."] if item["severity"] in ("HIGH", "CRITICAL") else [],
            "evidence_gaps": gaps, "response_plan": plan, "confidence": 35,
            "reasoning": "Deterministic evidence-led triage; optional local LLM findings remain advisory.",
            "limitations": ["Alert metadata only unless additional evidence is attached.", "No external lookup was performed."]}
        self.store.add_investigation(incident_id, result)
        self._audit({"event": "investigation_completed", "incident_id": incident_id, "action": plan["action"]})
        return result

    def record_action(self, incident_id, action, status, actor="operator", details=None):
        action = str(action).upper()
        if action in AltronPolicy.APPROVAL_REQUIRED and status != "approved": status = "approval_required"
        if action not in AltronPolicy.REVERSIBLE | AltronPolicy.APPROVAL_REQUIRED | {"HUMAN_REVIEW", "NO_ACTION"}:
            raise ValueError("Action is not allowlisted.")
        event = {"event": "response_action", "incident_id": str(incident_id)[:80], "action": action,
                 "status": str(status)[:32], "actor": str(actor)[:80], "details": details if isinstance(details, dict) else {}}
        self.store.add_action(
            event["incident_id"], event["action"], event["status"],
            event["actor"], event["details"],
        )
        self._audit(event)
        return {"recorded": True, **event}

    def record_model_assessment(self, assessment):
        """Record bounded LLM analysis as advisory evidence, never as authority."""
        if not isinstance(assessment, dict):
            raise ValueError("Model assessment must be an object.")
        safe = {
            "source_ip": str(assessment.get("source_ip", ""))[:64],
            "status": str(assessment.get("status", "unknown"))[:24],
            "model": str(assessment.get("model", ""))[:128],
            "confidence": max(0, min(100, int(assessment.get("confidence", 0) or 0))),
            "summary": str(assessment.get("summary") or assessment.get("error") or "")[:500],
            "response_action": str((assessment.get("response") or {}).get("action", "HUMAN_REVIEW"))[:32],
        }
        safe["authority"] = "advisory_only"
        self._audit({"event": "model_assessment_recorded", "assessment": safe})
        return safe

    def status(self):
        p = self.policy.get()
        counts = self.store.counts()
        return {"enabled": p["enabled"], "automation_level": p["automation_level"], "brain": "ready",
            "open_incidents": counts["active"], "incidents_seen": counts["total"],
            "capabilities": ["incident triage and evidence-gap analysis", "policy-gated five-minute temporary blocking through the existing IPDS response engine",
                "forensic SHA-256 evidence manifests", "loopback honeypot listeners",
                "authorized-scope red-team planning", "SOC workflows and recovery guidance"],
            "limitations": ["No unrestricted shell or remote command execution.", "No autonomous destructive actions.",
                "No external reputation claims without a provider.", "Firewall rule state is not independently verified by the current adapter.", "Forensic conclusions require analyst validation.",
                "Red-team tasks require explicit authorized scope."]}
