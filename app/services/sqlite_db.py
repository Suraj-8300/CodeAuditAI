import sqlite3
import os
from typing import Dict, Any, Optional, List
from app.services.storage_paths import get_data_dir

class SQLiteStorageService:
    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or os.path.join(get_data_dir(), "codeaudit.db")
        self._init_db()

    def _get_connection(self):
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    def _init_db(self):
        """Initializes the database schema if tables do not exist."""
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        with self._get_connection() as conn:
            cursor = conn.cursor()
            
            # Repositories Table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS repositories (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    path TEXT UNIQUE,
                    name TEXT,
                    summary TEXT
                )
            """)
            
            # Files Table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS files (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    repo_path TEXT,
                    file_path TEXT UNIQUE,
                    hash TEXT,
                    summary TEXT,
                    importance TEXT,
                    language TEXT
                )
            """)
            
            # Audits Table (Security & Performance cached reports + diff/critic)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS audits (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    file_path TEXT UNIQUE,
                    security_report TEXT,
                    performance_report TEXT,
                    unified_diff TEXT DEFAULT '',
                    critic_notes TEXT DEFAULT '',
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # Backward-compatible migration for existing databases
            existing_cols = {
                row[1] for row in cursor.execute("PRAGMA table_info(audits)").fetchall()
            }
            if "unified_diff" not in existing_cols:
                cursor.execute("ALTER TABLE audits ADD COLUMN unified_diff TEXT DEFAULT ''")
            if "critic_notes" not in existing_cols:
                cursor.execute("ALTER TABLE audits ADD COLUMN critic_notes TEXT DEFAULT ''")

            # AST Symbols Table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS symbols (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    repo_path TEXT,
                    file_path TEXT,
                    name TEXT,
                    symbol_type TEXT,
                    signature TEXT,
                    start_line INTEGER,
                    end_line INTEGER,
                    is_entry_point INTEGER DEFAULT 0
                )
            """)
            
            # Performance indexes
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_files_repo_path ON files(repo_path);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_files_path ON files(file_path);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_audits_path ON audits(file_path);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_symbols_repo ON symbols(repo_path);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_symbols_file ON symbols(file_path);")
            
            conn.commit()

    # --- Repository Operations ---
    
    def upsert_repository(self, path: str, name: str, summary: str):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO repositories (path, name, summary)
                VALUES (?, ?, ?)
                ON CONFLICT(path) DO UPDATE SET
                    name=excluded.name,
                    summary=excluded.summary
            """, (path, name, summary))
            conn.commit()

    def get_repository(self, path: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM repositories WHERE path = ?", (path,))
            row = cursor.fetchone()
            return dict(row) if row else None

    def get_all_repositories(self) -> List[Dict[str, Any]]:
        """Returns a list of all indexed repositories with their file counts and audited file counts."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT 
                    r.id,
                    COALESCE(r.path, f.repo_path) AS path,
                    COALESCE(r.name, '') AS name,
                    COALESCE(r.summary, '') AS summary,
                    COUNT(DISTINCT f.id) AS file_count,
                    COUNT(DISTINCT a.id) AS audited_count
                FROM files f
                LEFT JOIN repositories r ON r.path = f.repo_path
                LEFT JOIN audits a ON a.file_path = f.file_path
                WHERE f.repo_path IS NOT NULL AND f.repo_path != ''
                GROUP BY COALESCE(r.path, f.repo_path)
                ORDER BY r.id DESC, file_count DESC
            """)
            repos = []
            for row in cursor.fetchall():
                d = dict(row)
                if not d["name"] and d["path"]:
                    d["name"] = os.path.basename(d["path"].rstrip("/"))
                repos.append(d)
            return repos

    def delete_repository(self, repo_path: str) -> bool:
        """Removes a repository, its file catalog, and cached audits from SQLite."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                DELETE FROM audits 
                WHERE file_path IN (SELECT file_path FROM files WHERE repo_path = ?)
            """, (repo_path,))
            cursor.execute("DELETE FROM symbols WHERE repo_path = ?", (repo_path,))
            cursor.execute("DELETE FROM files WHERE repo_path = ?", (repo_path,))
            cursor.execute("DELETE FROM repositories WHERE path = ?", (repo_path,))
            conn.commit()
            return True


    # --- File Operations ---

    def upsert_file_metadata(self, repo_path: str, file_path: str, file_hash: str, 
                             summary: str = "", importance: str = "Medium", language: str = ""):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO files (repo_path, file_path, hash, summary, importance, language)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(file_path) DO UPDATE SET
                    hash=excluded.hash,
                    summary=excluded.summary,
                    importance=excluded.importance,
                    language=excluded.language
            """, (repo_path, file_path, file_hash, summary, importance, language))
            conn.commit()

    def get_file_metadata(self, file_path: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM files WHERE file_path = ?", (file_path,))
            row = cursor.fetchone()
            return dict(row) if row else None

    def get_repo_files(self, repo_path: str) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM files WHERE repo_path = ?", (repo_path,))
            return [dict(row) for row in cursor.fetchall()]

    # --- Symbol Operations ---

    def replace_file_symbols(self, repo_path: str, file_path: str, symbols: List[Dict[str, Any]]):
        """Replaces stored AST symbols for a given file."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM symbols WHERE file_path = ?", (file_path,))
            for sym in symbols:
                cursor.execute(
                    """
                    INSERT INTO symbols (repo_path, file_path, name, symbol_type, signature, start_line, end_line, is_entry_point)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        repo_path,
                        file_path,
                        sym.get("name", ""),
                        sym.get("symbol_type", "function"),
                        sym.get("signature", ""),
                        sym.get("start_line", 0),
                        sym.get("end_line", 0),
                        1 if sym.get("is_entry_point") else 0,
                    ),
                )
            conn.commit()

    def get_repo_symbols(self, repo_path: str) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM symbols WHERE repo_path = ?", (repo_path,))
            return [dict(row) for row in cursor.fetchall()]

    def get_file_symbols(self, file_path: str) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM symbols WHERE file_path = ?", (file_path,))
            return [dict(row) for row in cursor.fetchall()]

    # --- Audit Operations ---

    def upsert_audit(
        self,
        file_path: str,
        security_report: str,
        performance_report: str,
        unified_diff: str = "",
        critic_notes: str = "",
    ):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO audits (file_path, security_report, performance_report, unified_diff, critic_notes, timestamp)
                VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(file_path) DO UPDATE SET
                    security_report=excluded.security_report,
                    performance_report=excluded.performance_report,
                    unified_diff=excluded.unified_diff,
                    critic_notes=excluded.critic_notes,
                    timestamp=CURRENT_TIMESTAMP
            """, (file_path, security_report, performance_report, unified_diff, critic_notes))
            conn.commit()

    def get_repo_audits(self, repo_path: str) -> List[Dict[str, Any]]:
        """Returns all cached audits belonging to files in a repository."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT a.* FROM audits a
                INNER JOIN files f ON f.file_path = a.file_path
                WHERE f.repo_path = ?
            """, (repo_path,))
            return [dict(row) for row in cursor.fetchall()]

    def get_audit(self, file_path: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM audits WHERE file_path = ?", (file_path,))
            row = cursor.fetchone()
            return dict(row) if row else None

    def clear_audit(self, file_path: str):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM audits WHERE file_path = ?", (file_path,))
            conn.commit()

    def clear_all_audits(self):
        """Removes every cached audit record from the database."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM audits")
            conn.commit()
