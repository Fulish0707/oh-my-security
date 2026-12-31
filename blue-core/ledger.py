from datetime import datetime, timezone
import logging
from pathlib import Path
import sqlite3
import threading
from typing import Any

logger = logging.getLogger("blue-core.ledger")


class IncidentLedger:
    """Fail-open persistent SQLite ledger of autonomous safeguard actions."""

    def __init__(self, db_path: str = "/app/data/ledger.db", max_rows: int = 5000) -> None:
        self.db_path = db_path
        self.max_rows = max(1, int(max_rows))
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=2.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        try:
            parent = Path(self.db_path).parent
            parent.mkdir(parents=True, exist_ok=True)
            with self._lock:
                with self._connect() as conn:
                    conn.execute("PRAGMA journal_mode=WAL;")
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS incident_actions (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            timestamp TEXT NOT NULL,
                            request_id TEXT NOT NULL,
                            client_ip TEXT NOT NULL,
                            action TEXT NOT NULL,
                            ttl_seconds INTEGER NOT NULL DEFAULT 0,
                            offense_count INTEGER NOT NULL DEFAULT 0,
                            risk_score INTEGER NOT NULL DEFAULT 0,
                            mitre_attack_id TEXT NOT NULL DEFAULT '',
                            attack_type TEXT NOT NULL DEFAULT '',
                            reason TEXT NOT NULL DEFAULT '',
                            autopilot_mode TEXT NOT NULL DEFAULT 'guarded_auto'
                        )
                        """
                    )
                    conn.commit()
        except Exception as exc:
            logger.warning("IncidentLedger init failed (fail-open): %s", exc)

    def record(self, entry: dict[str, Any]) -> bool:
        ts = str(
            entry.get("timestamp")
            or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        )
        row = (
            ts,
            str(entry.get("request_id", "")),
            str(entry.get("client_ip", "")),
            str(entry.get("action", "NONE")),
            int(entry.get("ttl_seconds", 0) or 0),
            int(entry.get("offense_count", 0) or 0),
            int(entry.get("risk_score", 0) or 0),
            str(entry.get("mitre_attack_id", "")),
            str(entry.get("attack_type", "")),
            str(entry.get("reason", "")),
            str(entry.get("autopilot_mode", "guarded_auto")),
        )
        try:
            with self._lock:
                with self._connect() as conn:
                    conn.execute(
                        """
                        INSERT INTO incident_actions (
                            timestamp, request_id, client_ip, action,
                            ttl_seconds, offense_count, risk_score,
                            mitre_attack_id, attack_type, reason, autopilot_mode
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        row,
                    )
                    conn.execute(
                        """
                        DELETE FROM incident_actions
                        WHERE id <= (
                            SELECT id FROM incident_actions
                            ORDER BY id DESC
                            LIMIT 1 OFFSET ?
                        )
                        """,
                        (self.max_rows,),
                    )
                    conn.commit()
            return True
        except Exception as exc:
            logger.warning("IncidentLedger record failed (fail-open): %s", exc)
            return False

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 500))
        try:
            with self._lock:
                with self._connect() as conn:
                    rows = conn.execute(
                        """
                        SELECT id, timestamp, request_id, client_ip, action,
                               ttl_seconds, offense_count, risk_score,
                               mitre_attack_id, attack_type, reason, autopilot_mode
                        FROM incident_actions
                        ORDER BY id DESC
                        LIMIT ?
                        """,
                        (safe_limit,),
                    ).fetchall()
            return [dict(r) for r in rows]
        except Exception as exc:
            logger.warning("IncidentLedger recent failed (fail-open): %s", exc)
            return []

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {"total": 0}
        try:
            with self._lock:
                with self._connect() as conn:
                    rows = conn.execute(
                        """
                        SELECT action, COUNT(*) AS cnt
                        FROM incident_actions
                        GROUP BY action
                        """
                    ).fetchall()
            total = 0
            for row in rows:
                cnt = int(row["cnt"])
                counts[str(row["action"])] = cnt
                total += cnt
            counts["total"] = total
            return counts
        except Exception as exc:
            logger.warning("IncidentLedger summary failed (fail-open): %s", exc)
            return counts
