import tempfile, unittest
from pathlib import Path
from altron.brain import AltronBrain, AltronPolicy
from altron.forensics import EvidenceVault
from altron.honeypot import HoneyPortManager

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

if __name__ == "__main__": unittest.main()
