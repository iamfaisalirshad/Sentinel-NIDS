"""SQLite storage for Sentinel NIDS alerts."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from config import DATABASE_PATH, ensure_dirs

SCHEMA_FILE = Path(__file__).resolve().parent / "schema.sql"


class DatabaseManager:
    """Small thread-safe wrapper around the alert database."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        ensure_dirs()
        self.db_path = Path(db_path) if db_path else DATABASE_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        return conn

    @contextmanager
    def _session(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def init_db(self) -> None:
        schema = SCHEMA_FILE.read_text(encoding="utf-8")
        with self._session() as conn:
            conn.executescript(schema)

    def insert_alert(self, alert: dict[str, Any]) -> int:
        with self._session() as conn:
            cursor = conn.execute(
                """
                INSERT INTO alerts (
                    timestamp, attack_type, severity, source_ip,
                    destination_ip, description, packet_count, extra
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.get("timestamp"),
                    alert.get("attack_type"),
                    alert.get("severity"),
                    alert.get("source_ip"),
                    alert.get("destination_ip"),
                    alert.get("description"),
                    int(alert.get("packet_count", 1)),
                    json.dumps(alert.get("extra", {})),
                ),
            )
            return int(cursor.lastrowid)

    def get_recent_alerts(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                """
                SELECT id, timestamp, attack_type, severity, source_ip,
                       destination_ip, description, packet_count, extra
                FROM alerts
                ORDER BY id DESC
                LIMIT ?
                """,
                (max(1, min(int(limit), 1000)),),
            ).fetchall()
        return [self._row_to_alert(row) for row in rows]

    def get_stats(self) -> dict[str, Any]:
        with self._session() as conn:
            total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            high = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE UPPER(severity) = 'HIGH'"
            ).fetchone()[0]
            medium = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE UPPER(severity) = 'MEDIUM'"
            ).fetchone()[0]
            low = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE UPPER(severity) = 'LOW'"
            ).fetchone()[0]
            unique_sources = conn.execute(
                "SELECT COUNT(DISTINCT source_ip) FROM alerts"
            ).fetchone()[0]
        return {
            "total_alerts": int(total),
            "high_alerts": int(high),
            "medium_alerts": int(medium),
            "low_alerts": int(low),
            "unique_sources": int(unique_sources),
        }

    def get_top_attackers(self, limit: int = 5) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                """
                SELECT source_ip, COUNT(*) AS alert_count
                FROM alerts
                GROUP BY source_ip
                ORDER BY alert_count DESC, source_ip ASC
                LIMIT ?
                """,
                (max(1, min(int(limit), 50)),),
            ).fetchall()
        return [
            {"source_ip": row["source_ip"], "alert_count": int(row["alert_count"])}
            for row in rows
        ]

    def clear_alerts(self) -> int:
        with self._session() as conn:
            count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            conn.execute("DELETE FROM alerts")
        return int(count)

    def close(self) -> None:
        """Release SQLite file handles (important on Windows)."""
        sqlite3.connect(self.db_path).close()

    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> dict[str, Any]:
        alert = dict(row)
        try:
            alert["extra"] = json.loads(alert.get("extra") or "{}")
        except (TypeError, json.JSONDecodeError):
            alert["extra"] = {}
        return alert
