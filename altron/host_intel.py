"""Read-only, bounded endpoint inventory for ULTRON investigations."""
from __future__ import annotations

import platform
from datetime import datetime, timezone


class HostTelemetryCollector:
    """Collect a minimal process and resource snapshot; never changes host state."""

    def collect_snapshot(self, limit=100):
        try:
            limit = int(limit)
        except (TypeError, ValueError, OverflowError):
            raise ValueError("Process limit must be an integer.") from None
        limit = max(1, min(250, limit))
        try:
            import psutil
        except ImportError:
            return {
                "available": False,
                "platform": platform.system().lower(),
                "reason": "psutil is not installed; endpoint inventory is unavailable.",
                "analysis_only": True,
            }

        processes = []
        inaccessible = 0
        try:
            total = len(psutil.pids())
        except Exception:
            total = None

        for process in psutil.process_iter(attrs=["pid", "name", "status", "create_time"]):
            if len(processes) >= limit:
                break
            try:
                info = process.info
                processes.append({
                    "pid": int(info.get("pid") or 0),
                    "name": str(info.get("name") or "unknown")[:120],
                    "status": str(info.get("status") or "unknown")[:32],
                    "created_at": (
                        datetime.fromtimestamp(float(info["create_time"]), timezone.utc).isoformat()
                        if info.get("create_time") is not None else None
                    ),
                })
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError, ValueError):
                inaccessible += 1

        processes.sort(key=lambda item: item["pid"])
        try:
            memory = psutil.virtual_memory()
            memory_summary = {
                "total_bytes": int(memory.total),
                "available_bytes": int(memory.available),
                "percent_used": float(memory.percent),
            }
        except Exception:
            memory_summary = None

        return {
            "available": True,
            "platform": platform.system().lower(),
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "total_processes": total,
            "returned_processes": len(processes),
            "truncated": total is not None and total > len(processes),
            "inaccessible_processes": inaccessible,
            "processes": processes,
            "memory": memory_summary,
            "analysis_only": True,
            "privacy": "Command lines, environment variables, usernames, executable paths and file contents are not collected.",
            "limitations": [
                "This is an inventory snapshot, not proof that a process is malicious.",
                "Permission restrictions may hide protected processes.",
                "No process termination, service control or host modification is available.",
            ],
        }
