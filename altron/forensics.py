"""Defensive evidence manifests with path confinement and SHA-256 hashes."""
import hashlib, json
from datetime import datetime, timezone
from pathlib import Path

class EvidenceVault:
    def __init__(self, root="evidence"):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def manifest(self, paths):
        entries = []
        for raw in paths[:100]:
            candidate = Path(raw)
            if not candidate.is_absolute(): candidate = self.root / candidate
            try:
                if candidate.is_symlink() or not candidate.is_file():
                    raise ValueError("not a regular file")
                resolved = candidate.resolve(strict=True)
                relative = resolved.relative_to(self.root)
            except (OSError, ValueError):
                entries.append({"path": str(raw)[:300], "status": "rejected_outside_evidence_root"})
                continue
            digest, size = hashlib.sha256(), 0
            with resolved.open("rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    digest.update(chunk); size += len(chunk)
            entries.append({"path": str(relative), "status": "hashed", "size_bytes": size, "sha256": digest.hexdigest()})
        result = {"timestamp": datetime.now(timezone.utc).isoformat(), "algorithm": "SHA-256", "entries": entries}
        target = self.root / ("manifest-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + ".json")
        target.write_text(json.dumps(result, indent=2), encoding="utf-8")
        result["manifest_path"] = str(target)
        return result
