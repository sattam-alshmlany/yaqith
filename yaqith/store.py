"""Keeps the history. PostgreSQL when DATABASE_URL is set, a local SQLite file otherwise.

Times are Unix seconds, so both databases hold them the same way.
"""

import json
import sqlite3
from pathlib import Path

SCHEMA = (Path(__file__).parent.parent / "database" / "schema.sql").read_text(encoding="utf-8")


class Store:
    def __init__(self, url: str | None = None, path: str = "yaqith.db"):
        self.postgres = bool(url)
        if url:
            import psycopg
            from psycopg.rows import dict_row

            # prepare_threshold=None: Supabase's pooler does not keep prepared statements.
            self.db = psycopg.connect(url, row_factory=dict_row, prepare_threshold=None)
            self.db.execute("SET LOCAL search_path = yaqith")
        else:
            self.db = sqlite3.connect(path)
            self.db.row_factory = sqlite3.Row
            self.db.executescript(SCHEMA)

    def __enter__(self):
        return self

    def __exit__(self, kind, *_):
        # One transaction for the whole run: all of it is saved, or none of it.
        self.db.rollback() if kind else self.db.commit()
        self.db.close()

    def run(self, sql: str, *values):
        return self.db.execute(sql.replace("?", "%s") if self.postgres else sql, values)

    def rows(self, sql: str, *values) -> list[dict]:
        return [dict(r) for r in self.run(sql, *values).fetchall()]

    # Checks

    def add_check(self, result, now: int):
        self.run(
            "INSERT INTO checks (service, at, ok, ms, status, error) VALUES (?, ?, ?, ?, ?, ?)",
            result.service, now, int(result.ok), result.ms, result.status, result.error,
        )

    def checks_since(self, since: int) -> list[dict]:
        return self.rows(
            "SELECT service, at, ok, ms, error FROM checks WHERE at >= ? ORDER BY at", since
        )

    def first_check(self) -> int | None:
        return self.rows("SELECT MIN(at) AS at FROM checks")[0]["at"]

    def forget_before(self, moment: int):
        self.run("DELETE FROM checks WHERE at < ?", moment)

    # Incidents

    def open_incidents(self) -> dict[str, dict]:
        rows = self.rows("SELECT * FROM incidents WHERE ended_at IS NULL")
        return {r["service"]: r for r in rows}

    def open_incident(self, service: str, now: int, reason: str):
        self.run(
            "INSERT INTO incidents (service, started_at, reason) VALUES (?, ?, ?)",
            service, now, reason,
        )

    def close_incident(self, service: str, now: int):
        self.run(
            "UPDATE incidents SET ended_at = ? WHERE service = ? AND ended_at IS NULL",
            now, service,
        )

    def incidents(self, since: int = 0) -> list[dict]:
        """Those that were open at any time after `since`, newest first."""
        return self.rows(
            "SELECT * FROM incidents WHERE ended_at IS NULL OR ended_at >= ? "
            "ORDER BY started_at DESC", since,
        )

    # The latest certificate, headers and open ports of each target

    def findings(self) -> dict[str, dict]:
        rows = self.rows("SELECT target, at, data FROM findings")
        return {r["target"]: {"at": r["at"], **json.loads(r["data"])} for r in rows}

    def save_finding(self, target: str, now: int, data: dict):
        self.run(
            "INSERT INTO findings (target, at, data) VALUES (?, ?, ?) "
            "ON CONFLICT (target) DO UPDATE SET at = excluded.at, data = excluded.data",
            target, now, json.dumps(data),
        )

    # Alerts wait here until they are delivered

    def add_alert(self, target: str, now: int, message: str):
        self.run("INSERT INTO alerts (target, at, message) VALUES (?, ?, ?)", target, now, message)

    def waiting_alerts(self) -> list[dict]:
        return self.rows("SELECT id, message FROM alerts WHERE sent = 0 ORDER BY id")

    def mark_sent(self, ids: list[int]):
        for i in ids:
            self.run("UPDATE alerts SET sent = 1 WHERE id = ?", i)
