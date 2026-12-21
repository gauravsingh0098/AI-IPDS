"""Local threat-intelligence IOC store; no invented reputation or live lookup."""
import ipaddress, sqlite3, time
from pathlib import Path

class ThreatIntelStore:
    def __init__(self, path="logs/altron_threat_intel.sqlite3"):
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS indicators (
                indicator TEXT PRIMARY KEY, kind TEXT NOT NULL, confidence INTEGER NOT NULL,
                source TEXT NOT NULL, first_seen REAL NOT NULL, expires_at REAL)""")

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.execute("PRAGMA journal_mode=WAL")
        return db

    def add_ip(self, value, source, confidence=50, ttl_seconds=86400):
        ip = str(ipaddress.ip_address(value))
        confidence = max(0, min(100, int(confidence)))
        now = time.time()
        with self._connect() as db:
            db.execute("INSERT OR REPLACE INTO indicators VALUES(?,?,?,?,?,?)",
                       (ip, "ip", confidence, str(source)[:120], now,
                        now + max(60, min(31536000, int(ttl_seconds)))))
        return self.lookup(ip)

    def lookup(self, value):
        try: indicator = str(ipaddress.ip_address(value))
        except ValueError: return {"indicator": str(value)[:128], "reputation": "unknown"}
        with self._connect() as db:
            row = db.execute("SELECT kind,confidence,source,first_seen,expires_at FROM indicators WHERE indicator=?",
                             (indicator,)).fetchone()
        if not row: return {"indicator": indicator, "reputation": "unknown", "source": None}
        if row[4] is not None and row[4] <= time.time():
            with self._connect() as db: db.execute("DELETE FROM indicators WHERE indicator=?", (indicator,))
            return {"indicator": indicator, "reputation": "unknown", "source": None}
        return {"indicator": indicator, "kind": row[0], "confidence": row[1],
                "source": row[2], "first_seen": row[3], "reputation": "listed"}
