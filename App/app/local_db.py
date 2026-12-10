import json
import os
import sqlite3
from typing import Any, Dict, List


def get_desktop_data_dir() -> str:
    base = os.path.join(os.path.expanduser("~"), ".codeauditai")
    os.makedirs(base, exist_ok=True)
    return base


class DesktopStorage:
    """Persistent multi-project SQLite storage for CodeAuditAI Desktop (~/.codeauditai/desktop.db)."""

    def __init__(self, db_path: str | None = None):
        self.db_path = db_path or os.path.join(get_desktop_data_dir(), "desktop.db")
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=20.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        with self._conn() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS projects (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    location TEXT UNIQUE NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS file_audits (
                    file_path TEXT PRIMARY KEY,
                    project_location TEXT NOT NULL,
                    rating TEXT NOT NULL,
                    summary TEXT,
                    findings_json TEXT NOT NULL,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            conn.commit()

    def add_project(self, name: str, source_type: str, location: str):
        with self._conn() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO projects (name, source_type, location) VALUES (?, ?, ?)",
                (name, source_type, location),
            )
            conn.commit()

    def list_projects(self) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM projects ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]

    def delete_project(self, location: str):
        with self._conn() as conn:
            conn.execute("DELETE FROM file_audits WHERE project_location = ?", (location,))
            conn.execute("DELETE FROM projects WHERE location = ?", (location,))
            conn.commit()

    def save_audit(self, file_path: str, project_location: str, rating: str, summary: str, findings: List[Dict[str, Any]]):
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO file_audits (file_path, project_location, rating, summary, findings_json, updated_at)
                VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(file_path) DO UPDATE SET
                    rating = excluded.rating,
                    summary = excluded.summary,
                    findings_json = excluded.findings_json,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (file_path, project_location, rating, summary, json.dumps(findings)),
            )
            conn.commit()
