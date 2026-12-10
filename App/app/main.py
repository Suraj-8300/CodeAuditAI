import os
from typing import List, Optional
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from app.local_db import DesktopStorage
from engine.agents import audit_file_code
from engine.patcher import apply_snippet_fix

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
IGNORE_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", ".idea", ".vscode"}
IGNORE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".zip", ".pdf", ".db", ".pyc", ".pem", ".key"}

db = DesktopStorage()

app = FastAPI(title="CodeAuditAI Desktop", version="0.1.0")


class AddProjectRequest(BaseModel):
    path: str


class LocalAuditRequest(BaseModel):
    file_path: str
    project_location: str
    api_key: Optional[str] = None
    provider: str = "gemini"


class LocalApplyRequest(BaseModel):
    file_path: str
    original_snippet: str
    fixed_snippet: str


def _safe_path(raw: str) -> str:
    if not raw or "\x00" in raw:
        raise HTTPException(status_code=400, detail="Invalid path.")
    return os.path.realpath(os.path.abspath(raw.strip()))


@app.get("/", response_class=HTMLResponse)
def serve_desktop_ui():
    path = os.path.join(STATIC_DIR, "index.html")
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="Desktop UI not found.")
    with open(path, "r", encoding="utf-8") as f:
        return HTMLResponse(content=f.read())


@app.get("/api/health")
def health():
    return {"status": "healthy", "service": "CodeAuditAI Desktop", "mode": "desktop", "db_path": db.db_path}


@app.get("/api/projects")
def list_projects():
    return {"projects": db.list_projects()}


@app.post("/api/projects")
def add_local_project(payload: AddProjectRequest):
    clean = _safe_path(payload.path)
    if not os.path.isdir(clean):
        raise HTTPException(status_code=400, detail="Directory does not exist.")
    db.add_project(os.path.basename(clean) or clean, "local", clean)
    return {"status": "added", "location": clean}


@app.delete("/api/projects")
def remove_project(location: str = Query(...)):
    db.delete_project(location)
    return {"status": "deleted"}


@app.get("/api/local/browse")
def browse_local_folder(path: str = Query(...)):
    clean = _safe_path(path)
    if not os.path.isdir(clean):
        raise HTTPException(status_code=400, detail="Directory does not exist.")
    files: List[str] = []
    for root, dirs, filenames in os.walk(clean):
        dirs[:] = [d for d in sorted(dirs) if d not in IGNORE_DIRS]
        for fn in sorted(filenames):
            if fn.startswith(".env"):
                continue
            _, ext = os.path.splitext(fn.lower())
            if ext in IGNORE_EXTS:
                continue
            full = os.path.join(root, fn)
            try:
                if os.path.getsize(full) > 1_000_000:
                    continue
            except OSError:
                continue
            files.append(os.path.relpath(full, clean))
            if len(files) >= 500:
                break
        if len(files) >= 500:
            break
    return {"root": clean, "files": files}


@app.get("/api/local/file")
def read_local_file(path: str = Query(...)):
    clean = _safe_path(path)
    if not os.path.isfile(clean):
        raise HTTPException(status_code=404, detail="File not found.")
    with open(clean, "r", encoding="utf-8", errors="replace") as f:
        return {"path": clean, "content": f.read()}


@app.post("/api/local/audit")
async def audit_local_file(payload: LocalAuditRequest):
    clean = _safe_path(payload.file_path)
    if not os.path.isfile(clean):
        raise HTTPException(status_code=404, detail="File not found.")
    with open(clean, "r", encoding="utf-8", errors="replace") as f:
        source_code = f.read()

    result = await audit_file_code(
        file_path=clean,
        source_code=source_code,
        api_key=payload.api_key,
        provider=payload.provider,
    )
    db.save_audit(
        file_path=clean,
        project_location=payload.project_location,
        rating=result.overall_rating,
        summary=result.summary,
        findings=[f.model_dump() for f in result.findings],
    )
    return result.model_dump()


@app.post("/api/local/apply")
def apply_local_fix(payload: LocalApplyRequest):
    clean = _safe_path(payload.file_path)
    if not os.path.isfile(clean):
        raise HTTPException(status_code=404, detail="File not found.")
    with open(clean, "r", encoding="utf-8", errors="replace") as f:
        source_code = f.read()

    patch_res = apply_snippet_fix(clean, source_code, payload.original_snippet, payload.fixed_snippet)
    if not patch_res.applied:
        raise HTTPException(status_code=400, detail=patch_res.error or "Failed to apply fix.")

    with open(clean, "w", encoding="utf-8") as f:
        f.write(patch_res.updated_content)

    return {
        "applied": True,
        "updated_content": patch_res.updated_content,
        "unified_diff": patch_res.unified_diff,
    }
