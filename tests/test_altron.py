import os, tempfile, unittest
from unittest.mock import patch
from pathlib import Path
from altron.brain import AltronBrain, AltronPolicy
from altron.forensics import EvidenceVault
from altron.honeypot import HoneyPortManager
from altron.redteam import RedTeamScope, PassiveWebAssessment
from altron.threat_intel import ThreatIntelStore
from altron.protection import ProtectionPlanner
from altron.assistant import AltronTaskAssistant
from altron.llm import NvidiaNimClient, _redact_sensitive_context
from sentinel_settings import SentinelSettings

class AltronTests(unittest.TestCase):
    def test_policy_allowlist(self):
        with tempfile.TemporaryDirectory() as d:
            p = AltronPolicy(str(Path(d) / "policy.json"))
            value = p.update({"enabled": True, "automation_level": "autonomous",
                              "auto_actions": ["TEMP_BLOCK", "EMERGENCY_LOCKDOWN", "SHELL"]})
            self.assertEqual(value["auto_actions"], ["TEMP_BLOCK"])

    def test_protected_asset_never_auto_blocked(self):
        with tempfile.TemporaryDirectory() as d:
            p = AltronPolicy(str(Path(d) / "policy.json"))
            p.update({"enabled": True, "automation_level": "autonomous"})
            brain = AltronBrain(p, str(Path(d) / "audit.jsonl"))
            incident = brain.ingest_incident({"source_ip": "127.0.0.1", "severity": "CRITICAL", "threat_score": 99})
            plan = brain.investigate(incident["id"])["response_plan"]
            self.assertEqual(plan["action"], "HUMAN_REVIEW")
            self.assertTrue(plan["requires_approval"])

    def test_evidence_manifest_hash(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "evidence"; root.mkdir()
            (root / "sample.txt").write_text("evidence", encoding="utf-8")
            item = EvidenceVault(str(root)).manifest(["sample.txt"])["entries"][0]
            self.assertEqual(item["status"], "hashed")
            self.assertEqual(len(item["sha256"]), 64)

    def test_honeypot_loopback_only(self):
        with self.assertRaises(ValueError): HoneyPortManager("0.0.0.0")

    def test_redteam_requires_explicit_https_scope(self):
        scope = RedTeamScope(["example.org"])
        audit = PassiveWebAssessment(scope)
        with self.assertRaises(PermissionError):
            audit.inspect_https("https://not-in-scope.example/")

    def test_threat_intel_unknown_is_not_assumed_malicious(self):
        with tempfile.TemporaryDirectory() as d:
            store = ThreatIntelStore(str(Path(d) / "intel.sqlite3"))
            self.assertEqual(store.lookup("192.0.2.10")["reputation"], "unknown")
            self.assertEqual(store.add_ip("192.0.2.10", "unit-test", 90)["reputation"], "listed")

    def test_protection_actions_are_approval_gated(self):
        proposal = ProtectionPlanner().propose("database", "Suspicious database activity")
        self.assertEqual(proposal.action, "DATABASE_READ_ONLY")
        self.assertTrue(proposal.approval_required)

    def test_nvidia_prompt_redacts_credentials(self):
        cleaned = _redact_sensitive_context("Authorization: Bearer abc123 password=secret token=xyz")
        self.assertNotIn("abc123", cleaned)
        self.assertNotIn("secret", cleaned)
        self.assertNotIn("xyz", cleaned)
        self.assertIn("[REDACTED]", cleaned)

    def test_nvidia_client_requires_environment_key(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "NVIDIA_API_KEY"):
                NvidiaNimClient("nvidia/nemotron-3-nano-30b-a3b")

    def test_nvidia_settings_are_validated(self):
        with tempfile.TemporaryDirectory() as d:
            settings = SentinelSettings(str(Path(d) / "settings.json"))
            saved = settings.update({"ai_provider": "nvidia", "nvidia_model": "custom/model",
                                     "nvidia_timeout_seconds": 999})
            self.assertEqual(saved["ai_provider"], "nvidia")
            self.assertEqual(saved["nvidia_model"], "custom/model")
            self.assertEqual(saved["nvidia_timeout_seconds"], 180)
            self.assertNotIn("nvidia_api_key", saved)

    def test_task_assistant_uses_safe_fallback_without_local_model(self):
        with tempfile.TemporaryDirectory() as d:
            policy = AltronPolicy(str(Path(d) / "policy.json"))
            brain = AltronBrain(policy, str(Path(d) / "audit.jsonl"))
            evidence = EvidenceVault(str(Path(d) / "evidence"))
            intel = ThreatIntelStore(str(Path(d) / "intel.sqlite3"))
            scope = RedTeamScope([])
            assistant = AltronTaskAssistant(
                lambda: {"ollama_base_url": "https://invalid", "ollama_model": "test"},
                brain, evidence, intel, scope, ProtectionPlanner())
            caps = assistant.handle("show capabilities")
            self.assertEqual(caps["intent"], "capabilities")
            lookup = assistant.handle("lookup IOC 192.0.2.10")
            self.assertEqual(lookup["result"]["reputation"], "unknown")

if __name__ == "__main__": unittest.main()
