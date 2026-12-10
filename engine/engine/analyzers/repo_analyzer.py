"""
repo_analyzer.py
----------------
Whole-repository structural mapper, SHA-256 hasher, zero-LLM importance triage,
cross-file call/import context, and ephemeral ChromaDB vector index.
"""

import hashlib
import os
import re
from collections import defaultdict
from typing import Any, Dict, List, Optional

from engine.analyzers.ast_analyzer import analyze_code_deterministic, detect_language
from engine.analyzers.secret_scanner import scan_secrets
from engine.core.models import Severity

IGNORE_DIRS = {
    ".git", ".venv", "venv", "node_modules", "__pycache__",
    "dist", "build", "target", ".idea", ".vscode", "cloned_repos",
}

IGNORE_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp",
    ".zip", ".tar", ".gz", ".rar", ".pdf", ".db", ".sqlite",
    ".sqlite3", ".pyc", ".woff", ".woff2", ".eot", ".ttf",
    ".pem", ".key", ".p12", ".pfx", ".crt", ".lock",
}

SENSITIVE_FILES = {
    ".env", ".env.local", ".env.development", ".env.production",
    ".env.test", "id_rsa", "id_ed25519", "credentials.json",
    "secrets.json", "service-account.json",
}

LOW_VALUE_EXTS = {".md", ".txt", ".rst", ".lock"}
LOW_VALUE_NAMES = {
    ".gitignore", ".editorconfig", ".prettierrc", "requirements.txt",
    "pyproject.toml", "package-lock.json", "LICENSE", "README.md", "INFO.md",
}


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()


def should_ignore_rel(rel_path: str) -> bool:
    parts = rel_path.replace("\\", "/").split("/")
    if any(p in IGNORE_DIRS for p in parts[:-1]):
        return True
    name = parts[-1]
    if name in SENSITIVE_FILES or name.startswith(".env."):
        return True
    _, ext = os.path.splitext(name.lower())
    return ext in IGNORE_EXTS


def classify_importance(rel_path: str, ast_res: Dict[str, Any]) -> str:
    name = os.path.basename(rel_path)
    _, ext = os.path.splitext(name.lower())
    if name in LOW_VALUE_NAMES or ext in LOW_VALUE_EXTS:
        return "Low"
    if ast_res.get("findings") or ast_res.get("sinks"):
        return "High"
    lower = rel_path.lower()
    if any(k in lower for k in ("main.py", "app.py", "server.py", "index.ts", "index.js", "auth", "api", "route")):
        return "High"
    if ext in (".py", ".js", ".ts", ".go", ".rs", ".java"):
        return "Medium"
    return "Low"


class EphemeralVectorIndex:
    """
    Session-scoped vector index using ChromaDB in a temporary directory
    (automatically deleted after the audit), with lightweight keyword fallback.
    """

    def __init__(self, chroma_dir: Optional[str] = None):
        self._collection = None
        self._fallback_chunks: List[Dict[str, str]] = []
        if chroma_dir:
            try:
                import chromadb  # type: ignore

                os.makedirs(chroma_dir, exist_ok=True)
                client = chromadb.PersistentClient(path=chroma_dir)
                self._collection = client.get_or_create_collection(name="ephemeral_repo")
            except Exception:
                self._collection = None

    def add_file(self, rel_path: str, content: str):
        lines = content.splitlines()
        chunk_size = 60
        docs, ids, metas = [], [], []
        for i in range(0, len(lines), chunk_size):
            chunk = "\n".join(lines[i : i + chunk_size]).strip()
            if not chunk:
                continue
            cid = hashlib.sha1(f"{rel_path}:{i}".encode()).hexdigest()[:16]
            docs.append(f"# File: {rel_path} (L{i+1})\n{chunk}")
            ids.append(cid)
            metas.append({"file": rel_path, "start_line": i + 1})
            self._fallback_chunks.append({"file": rel_path, "content": f"# File: {rel_path}\n{chunk}"})

        if self._collection and docs:
            try:
                self._collection.add(documents=docs, ids=ids, metadatas=metas)
            except Exception:
                pass

    def search(self, query: str, exclude_file: str = "", limit: int = 3) -> List[str]:
        if self._collection:
            try:
                res = self._collection.query(query_texts=[query], n_results=limit + 2)
                docs = (res.get("documents") or [[]])[0]
                metas = (res.get("metadatas") or [[]])[0]
                hits = []
                for doc, meta in zip(docs, metas):
                    if meta and meta.get("file") == exclude_file:
                        continue
                    hits.append(doc[:1200])
                    if len(hits) >= limit:
                        break
                if hits:
                    return hits
            except Exception:
                pass

        # Keyword fallback
        tokens = [t for t in re.findall(r"[a-zA-Z_]{3,}", query.lower())]
        scored = []
        for c in self._fallback_chunks:
            if c["file"] == exclude_file:
                continue
            low = c["content"].lower()
            score = sum(1 for t in tokens if t in low)
            if score > 0:
                scored.append((score, c["content"][:1200]))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [s[1] for s in scored[:limit]]


def build_repo_context(repo_root: str, chroma_dir: Optional[str] = None, max_files: int = 200) -> Dict[str, Any]:
    """
    Walks a repository, computes SHA-256 hashes, AST skeletons, import graph,
    importance triage (0 LLM calls), and populates an ephemeral ChromaDB index.
    """
    files_meta: List[Dict[str, Any]] = []
    map_lines: List[str] = []
    importers: Dict[str, List[str]] = defaultdict(list)
    vindex = EphemeralVectorIndex(chroma_dir=chroma_dir)

    for root, dirs, filenames in os.walk(repo_root):
        dirs[:] = [d for d in sorted(dirs) if d not in IGNORE_DIRS]
        for fn in sorted(filenames):
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, repo_root).replace("\\", "/")
            if should_ignore_rel(rel):
                continue
            try:
                if os.path.getsize(full) > 1_000_000:
                    continue
                with open(full, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
            except OSError:
                continue

            if not content.strip():
                continue

            fhash = sha256_text(content)
            ast_res = analyze_code_deterministic(rel, content)
            sec_findings = scan_secrets(rel, content)
            det_all = sec_findings + ast_res.get("findings", [])
            if any(x.severity == Severity.CRITICAL for x in det_all):
                det_rating = "CRITICAL"
            elif any(x.severity == Severity.WARNING for x in det_all):
                det_rating = "WARNING"
            else:
                det_rating = "SAFE"
            importance = classify_importance(rel, ast_res)
            if det_rating == "CRITICAL":
                importance = "High"
            elif det_rating == "WARNING" and importance == "Low":
                importance = "Medium"
            lang = detect_language(rel)

            # Track simple import references for blast-radius context
            mod_stem = os.path.splitext(os.path.basename(rel))[0]
            if mod_stem and len(mod_stem) > 2:
                importers[rel] = []

            vindex.add_file(rel, content)
            files_meta.append({
                "rel_path": rel,
                "full_path": full,
                "sha256": fhash,
                "language": lang,
                "importance": importance,
                "det_rating": det_rating,
                "det_findings_count": len(det_all),
                "sinks": ast_res.get("sinks", []),
                "skeleton": ast_res.get("skeleton", ""),
                "content": content,
            })
            map_lines.append(f"- [{importance}] {rel} ({lang})")

            if len(files_meta) >= max_files:
                break
        if len(files_meta) >= max_files:
            break

    # Cross-file reference scan for blast radius
    for f in files_meta:
        stem = os.path.splitext(os.path.basename(f["rel_path"]))[0]
        if len(stem) <= 2:
            continue
        for other in files_meta:
            if other["rel_path"] == f["rel_path"]:
                continue
            if stem in other["content"]:
                importers[f["rel_path"]].append(other["rel_path"])

    return {
        "file_count": len(files_meta),
        "files": files_meta,
        "repo_map": "\n".join(map_lines[:150]),
        "importers": dict(importers),
        "vector_index": vindex,
    }
