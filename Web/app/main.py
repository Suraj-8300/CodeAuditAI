import asyncio
import json
import os
import re
import secrets
import shutil
import tempfile
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app.github_client import (
    commit_file_update,
    create_fork_and_pr,
    exchange_oauth_code,
    get_authenticated_user,
    get_file_content,
    get_filtered_tree,
    get_repo_branches,
    list_user_repos,
)
from app.github_store import list_stored_audits, load_repo_audit, save_repo_audit
from engine.agents import audit_file_code
from engine.analyzers import build_repo_context
from engine.analyzers.repo_analyzer import sha256_text
from engine.core.models import FileAuditResult
from engine.exporters import export_markdown, export_sarif
from engine.patcher import apply_snippet_fix

load_dotenv()

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
SESSION_COOKIE_NAME = "codeaudit_session"

# In-memory session store for Web (keeps GitHub OAuth token strictly server-side)
_SESSIONS: Dict[str, Dict[str, Any]] = {}
_OAUTH_STATES: Dict[str, str] = {}

app = FastAPI(
    title="CodeAuditAI Web",
    description="Online GitHub repository & code snippet security and performance auditor.",
    version="0.3.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://suraj.shinelikesun.workers.dev",
        "https://codeauditai-ija1.onrender.com",
        "http://127.0.0.1:8001",
        "http://localhost:8787",
    ],
    allow_origin_regex=r"^https://([a-z0-9-]+\.)?shinelikesun\.workers\.dev$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

if os.path.exists(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


class RepoLinkRequest(BaseModel):
    github_url: str


class GitHubTokenLoginRequest(BaseModel):
    token: str


class GitHubCommitRequest(BaseModel):
    owner: str
    repo: str
    path: str
    branch: str
    content: str
    sha: str
    message: str = "fix: apply CodeAuditAI remediation"


class AuditFileRequest(BaseModel):
    owner: str
    repo: str
    path: str
    branch: str = "main"
    content: Optional[str] = None
    api_key: Optional[str] = None
    provider: str = "gemini"
    model: Optional[str] = None


class AuditSnippetRequest(BaseModel):
    code: str
    filename: str = "snippet.py"
    api_key: Optional[str] = None
    provider: str = "gemini"
    model: Optional[str] = None


class AuditRepoRequest(BaseModel):
    owner: str
    repo: str
    branch: str = "main"
    scope: str = "high_medium"  # high | high_medium | all
    api_key: Optional[str] = None
    provider: str = "gemini"
    model: Optional[str] = None
    max_high_files: int = 50


class ApplyFixRequest(BaseModel):
    owner: str
    repo: str
    path: str
    branch: str
    sha: str
    source_code: str
    original_snippet: str
    fixed_snippet: str
    commit_message: str = "fix: apply CodeAuditAI remediation"
    commit_to_github: bool = True


class CreatePRRequest(BaseModel):
    owner: str
    repo: str
    path: str
    branch: str
    source_code: str
    original_snippet: str
    fixed_snippet: str
    pr_title: str = "fix: apply CodeAuditAI security remediation"
    pr_description: str = ""


GITHUB_REPO_RE = re.compile(r"^https://github\.com/[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+/?$")


def _get_session(request: Request) -> Optional[Dict[str, Any]]:
    sid = request.cookies.get(SESSION_COOKIE_NAME)
    if not sid:
        return None
    return _SESSIONS.get(sid)


def _require_session(request: Request) -> Dict[str, Any]:
    session = _get_session(request)
    if not session:
        raise HTTPException(status_code=401, detail="Authentication required. Sign in with GitHub to access Audit Studio.")
    return session


def _github_oauth_configured() -> bool:
    return bool(os.getenv("GITHUB_CLIENT_ID") and os.getenv("GITHUB_CLIENT_SECRET"))


def _handle_httpx_error(e: httpx.HTTPStatusError):
    status = e.response.status_code
    try:
        detail = e.response.json().get("message", e.response.text)
    except Exception:
        detail = e.response.text
    raise HTTPException(status_code=status, detail=f"GitHub API error: {detail}")


def _serve_static_html(filename: str) -> HTMLResponse:
    path = os.path.join(STATIC_DIR, filename)
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail=f"{filename} not found.")
    with open(path, "r", encoding="utf-8") as f:
        return HTMLResponse(content=f.read())


@app.get("/", response_class=HTMLResponse)
def serve_home():
    return _serve_static_html("index.html")


@app.get("/login", response_class=HTMLResponse)
def serve_login(request: Request):
    if _get_session(request):
        return RedirectResponse(url="/")
    return _serve_static_html("login.html")


@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "service": "CodeAuditAI Web",
        "mode": "web",
        "version": "0.3.0",
        "github_oauth_configured": _github_oauth_configured(),
    }


# ---------------------------------------------------------------------------
# GitHub Authentication
# ---------------------------------------------------------------------------

@app.get("/api/auth/me")
def auth_me(request: Request):
    session = _get_session(request)
    return {
        "authenticated": bool(session),
        "oauth_configured": _github_oauth_configured(),
        "user": session["user"] if session else None,
    }


def _is_safe_next_url(next_url: Optional[str]) -> str:
    if not next_url:
        return "/"
    val = next_url.strip()
    if val.startswith("/") and not val.startswith("//"):
        return val
    allowed_prefixes = (
        "https://suraj.shinelikesun.workers.dev",
        "https://codeauditai-ija1.onrender.com",
        "http://127.0.0.1:",
        "http://localhost:",
    )
    if val.startswith(allowed_prefixes):
        return val
    return "/"


@app.get("/api/auth/github/login")
def github_login(request: Request, next: Optional[str] = Query(default=None)):
    client_id = os.getenv("GITHUB_CLIENT_ID", "").strip()
    if not client_id or not os.getenv("GITHUB_CLIENT_SECRET", "").strip():
        raise HTTPException(
            status_code=501,
            detail="GitHub OAuth is not configured on the server. Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET in Web/.env.",
        )

    state = secrets.token_urlsafe(24)
    _OAUTH_STATES[state] = _is_safe_next_url(next)

    redirect_uri = os.getenv("GITHUB_REDIRECT_URI") or str(
        request.url_for("github_callback")
    )
    params = urlencode({
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": "repo read:user user:email",
        "state": state,
    })
    return RedirectResponse(url=f"https://github.com/login/oauth/authorize?{params}")


@app.get("/api/auth/github/callback")
async def github_callback(request: Request, code: str, state: str):
    next_url = _OAUTH_STATES.pop(state, None)
    if next_url is None:
        raise HTTPException(status_code=400, detail="Invalid or expired OAuth state.")

    client_id = os.getenv("GITHUB_CLIENT_ID", "").strip()
    client_secret = os.getenv("GITHUB_CLIENT_SECRET", "").strip()
    redirect_uri = os.getenv("GITHUB_REDIRECT_URI") or str(
        request.url_for("github_callback")
    )

    try:
        token = await exchange_oauth_code(client_id, client_secret, code, redirect_uri)
        user = await get_authenticated_user(token)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"GitHub login failed: {str(e)}")

    sid = secrets.token_urlsafe(32)
    _SESSIONS[sid] = {"token": token, "user": user}

    is_https = redirect_uri.startswith("https://")
    resp = RedirectResponse(url=next_url)
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=sid,
        httponly=True,
        secure=is_https,
        samesite="none" if is_https else "lax",
        max_age=60 * 60 * 24 * 7,
    )
    return resp


@app.post("/api/auth/github/token")
async def github_token_login(payload: GitHubTokenLoginRequest, response: Response):
    token = payload.token.strip()
    if not token:
        raise HTTPException(status_code=400, detail="GitHub token is required.")
    try:
        user = await get_authenticated_user(token)
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 401:
            raise HTTPException(status_code=401, detail="Invalid or expired GitHub token.")
        _handle_httpx_error(e)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"GitHub login failed: {str(e)}")

    sid = secrets.token_urlsafe(32)
    _SESSIONS[sid] = {"token": token, "user": user}
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=sid,
        httponly=True,
        samesite="lax",
        max_age=60 * 60 * 24 * 7,
    )
    return {"authenticated": True, "user": user}


@app.post("/api/auth/logout")
def auth_logout(request: Request, response: Response):
    sid = request.cookies.get(SESSION_COOKIE_NAME)
    if sid:
        _SESSIONS.pop(sid, None)
    response.delete_cookie(SESSION_COOKIE_NAME)
    return {"status": "logged_out"}


# ---------------------------------------------------------------------------
# Repository Validation & GitHub REST API Endpoints
# ---------------------------------------------------------------------------

@app.post("/api/repos/validate")
def validate_repo_link(payload: RepoLinkRequest):
    url = payload.github_url.strip().rstrip("/")
    if url.endswith(".git"):
        url = url[:-4]
    if not GITHUB_REPO_RE.match(url):
        raise HTTPException(
            status_code=400,
            detail="Invalid GitHub URL. Use format: https://github.com/owner/repo",
        )
    parts = url.split("/")
    return {
        "valid": True,
        "owner": parts[-2],
        "repo": parts[-1],
        "url": url,
    }


@app.get("/api/github/repos")
async def api_user_repos(request: Request):
    session = _get_session(request)
    if not session:
        raise HTTPException(status_code=401, detail="Sign in with GitHub to list your repositories.")
    try:
        repos = await list_user_repos(session["token"])
        return {"repos": repos}
    except httpx.HTTPStatusError as e:
        _handle_httpx_error(e)


@app.get("/api/github/branches")
async def api_repo_branches(
    request: Request,
    owner: str = Query(...),
    repo: str = Query(...),
):
    session = _require_session(request)
    token = session["token"]
    try:
        return await get_repo_branches(owner, repo, token)
    except httpx.HTTPStatusError as e:
        _handle_httpx_error(e)


@app.get("/api/github/tree")
async def api_repo_tree(
    request: Request,
    owner: str = Query(...),
    repo: str = Query(...),
    branch: str = Query(default="main"),
):
    session = _require_session(request)
    token = session["token"]
    try:
        files = await get_filtered_tree(owner, repo, branch, token)
        return {"owner": owner, "repo": repo, "branch": branch, "files": files}
    except httpx.HTTPStatusError as e:
        _handle_httpx_error(e)


@app.get("/api/github/file")
async def api_repo_file(
    request: Request,
    owner: str = Query(...),
    repo: str = Query(...),
    path: str = Query(...),
    ref: str = Query(default="main"),
):
    session = _require_session(request)
    token = session["token"]
    try:
        return await get_file_content(owner, repo, path, ref, token)
    except httpx.HTTPStatusError as e:
        _handle_httpx_error(e)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/github/commit")
async def api_commit_file(request: Request, payload: GitHubCommitRequest):
    session = _get_session(request)
    if not session:
        raise HTTPException(
            status_code=401,
            detail="Sign in with GitHub to commit changes directly to your repository.",
        )
    try:
        return await commit_file_update(
            owner=payload.owner,
            repo=payload.repo,
            path=payload.path,
            branch=payload.branch,
            content=payload.content,
            sha=payload.sha,
            message=payload.message,
            token=session["token"],
        )
    except httpx.HTTPStatusError as e:
        _handle_httpx_error(e)


# ---------------------------------------------------------------------------
# Engine Auditing & PR-Style Patch Application
# ---------------------------------------------------------------------------

@app.post("/api/audit/file")
async def api_audit_github_file(request: Request, payload: AuditFileRequest):
    session = _require_session(request)
    token = session["token"]
    user_login = session.get("user", {}).get("login")
    source_code = payload.content
    if source_code is None:
        try:
            f = await get_file_content(payload.owner, payload.repo, payload.path, payload.branch, token)
            source_code = f["content"]
        except httpx.HTTPStatusError as e:
            _handle_httpx_error(e)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    result = await audit_file_code(
        file_path=payload.path,
        source_code=source_code,
        api_key=payload.api_key,
        provider=payload.provider,
        model=payload.model,
    )
    data = result.model_dump()
    data["sha256"] = sha256_text(source_code)

    # Keep saved repo snapshot in sync so "Load Saved" and repo switching never show stale state
    try:
        snapshot = await load_repo_audit(payload.owner, payload.repo, token, user_login)
        if snapshot is not None:
            file_audits = [fa for fa in snapshot.get("file_audits", []) if fa.get("file_path") != payload.path]
            file_audits.append(data)
            snapshot["file_audits"] = file_audits
            snapshot["high_risk_audited"] = len(file_audits)

            idx_list = snapshot.get("files_index", [])
            updated_idx = False
            for entry in idx_list:
                if entry.get("path") == payload.path:
                    entry["rating"] = data["overall_rating"]
                    entry["findings_count"] = len(data.get("findings", []))
                    entry["audited_by"] = "ai" if data.get("llm_status") == "ok" else "static"
                    entry["sha256"] = data["sha256"]
                    updated_idx = True
                    break
            if not updated_idx:
                idx_list.append({
                    "path": payload.path,
                    "language": data["language"],
                    "importance": data.get("importance", "Medium"),
                    "sha256": data["sha256"],
                    "rating": data["overall_rating"],
                    "findings_count": len(data.get("findings", [])),
                    "audited_by": "ai" if data.get("llm_status") == "ok" else "static",
                })
            snapshot["files_index"] = idx_list

            model_results = [
                FileAuditResult(**{k: v for k, v in r.items() if k in FileAuditResult.model_fields})
                for r in file_audits
            ]
            md_report = export_markdown(f"{payload.owner}/{payload.repo}", model_results)
            await save_repo_audit(payload.owner, payload.repo, snapshot, md_report, token, user_login)
    except Exception as e:
        print(f"[web] Failed to sync single-file audit into saved snapshot: {e}")

    return data


@app.post("/api/audit/snippet")
async def api_audit_snippet(payload: AuditSnippetRequest):
    if not payload.code.strip():
        raise HTTPException(status_code=400, detail="Code snippet cannot be empty.")
    result = await audit_file_code(
        file_path=payload.filename,
        source_code=payload.code,
        api_key=payload.api_key,
        provider=payload.provider,
        model=payload.model,
    )
    return result.model_dump()


@app.post("/api/audit/repo")
async def api_audit_whole_repo(request: Request, payload: AuditRepoRequest):
    """
    Ephemeral whole-repo audit:
    1. Shallow-clones repo into /tmp/codeaudit_sessions/<id>/repo
    2. Builds AST repo_map, call/import blast radius, SHA-256 hashes, & ephemeral ChromaDB
    3. Reuses cached findings from GitHub Store when SHA-256 matches
    4. Audits High-importance files with cross-file RAG + blast-radius context
    5. Saves compact audit.json + report.md to GitHub Store (or local fallback)
    6. Immediately deletes /tmp clone + ChromaDB (0 bytes left on server disk)
    """
    if not re.match(r"^[a-zA-Z0-9_.-]+$", payload.owner) or not re.match(r"^[a-zA-Z0-9_.-]+$", payload.repo):
        raise HTTPException(status_code=400, detail="Invalid owner or repo name.")

    session = _require_session(request)
    token = session["token"]
    user_login = session.get("user", {}).get("login")

    session_dir = os.path.join(tempfile.gettempdir(), "codeaudit_sessions", uuid.uuid4().hex)
    repo_dir = os.path.join(session_dir, "repo")
    chroma_dir = os.path.join(session_dir, "chroma")
    os.makedirs(session_dir, exist_ok=True)

    try:
        clone_url = (
            f"https://x-access-token:{token}@github.com/{payload.owner}/{payload.repo}.git"
            if token
            else f"https://github.com/{payload.owner}/{payload.repo}.git"
        )
        proc = await asyncio.create_subprocess_exec(
            "git", "clone", "--depth=1", "--branch", payload.branch, "--", clone_url, repo_dir,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        _, stderr = await asyncio.wait_for(proc.communicate(), timeout=120)
        if proc.returncode != 0:
            err = stderr.decode("utf-8", errors="ignore").replace(token or "", "***")
            raise HTTPException(status_code=400, detail=f"git clone failed: {err}")

        ctx = build_repo_context(repo_dir, chroma_dir=chroma_dir)
        vindex = ctx["vector_index"]
        importers = ctx["importers"]
        repo_map = ctx["repo_map"]

        previous = await load_repo_audit(payload.owner, payload.repo, token, user_login)
        prev_by_path: Dict[str, Dict[str, Any]] = {}
        if previous:
            for item in previous.get("file_audits", []):
                prev_by_path[item["file_path"]] = item

        if payload.scope == "all":
            target_files = [f for f in ctx["files"] if f["importance"] in ("High", "Medium", "Low")][: max(1, payload.max_high_files)]
        elif payload.scope == "high_medium":
            target_files = [f for f in ctx["files"] if f["importance"] in ("High", "Medium")][: max(1, payload.max_high_files)]
        else:
            target_files = [f for f in ctx["files"] if f["importance"] == "High"][: max(1, payload.max_high_files)]
            if not target_files:
                target_files = [f for f in ctx["files"] if f["importance"] == "Medium"][: max(1, payload.max_high_files)]

        sem = asyncio.Semaphore(3)

        async def audit_one(fmeta: Dict[str, Any]) -> Dict[str, Any]:
            rel = fmeta["rel_path"]
            cached = prev_by_path.get(rel)
            if cached and cached.get("sha256") == fmeta["sha256"]:
                return {**cached, "cached": True}

            async with sem:
                clues = vindex.search(
                    f"security or performance issues related to {rel} {' '.join(fmeta['sinks'])}",
                    exclude_file=rel,
                    limit=3,
                )
                refs = importers.get(rel, [])
                blast = f"Referenced by: {', '.join(refs[:8])}" if refs else "No direct internal importers detected."
                res = await audit_file_code(
                    file_path=rel,
                    source_code=fmeta["content"],
                    api_key=payload.api_key,
                    provider=payload.provider,
                    repo_map=repo_map,
                    retrieved_context=clues,
                    blast_radius=blast,
                    importance=fmeta["importance"],
                )
                data = res.model_dump()
                data["sha256"] = fmeta["sha256"]
                data["cached"] = False
                return data

        audited_results = list(await asyncio.gather(*(audit_one(f) for f in target_files)))
        audited_map = {r["file_path"]: r for r in audited_results}
        files_index = [
            {
                "path": f["rel_path"],
                "language": f["language"],
                "importance": f["importance"],
                "sha256": f["sha256"],
                "rating": audited_map[f["rel_path"]]["overall_rating"] if f["rel_path"] in audited_map else f.get("det_rating", "SAFE"),
                "findings_count": len(audited_map[f["rel_path"]]["findings"]) if f["rel_path"] in audited_map else f.get("det_findings_count", 0),
                "audited_by": "ai" if f["rel_path"] in audited_map else "static",
            }
            for f in ctx["files"]
        ]

        model_results = [FileAuditResult(**{k: v for k, v in r.items() if k in FileAuditResult.model_fields}) for r in audited_results]
        md_report = export_markdown(f"{payload.owner}/{payload.repo}", model_results)

        snapshot = {
            "owner": payload.owner,
            "repo": payload.repo,
            "branch": payload.branch,
            "scope": payload.scope,
            "audited_at": datetime.now(timezone.utc).isoformat(),
            "total_files": ctx["file_count"],
            "high_risk_audited": len(audited_results),
            "repo_map": repo_map,
            "files_index": files_index,
            "file_audits": audited_results,
        }
        stored_at = await save_repo_audit(payload.owner, payload.repo, snapshot, md_report, token, user_login)
        snapshot["stored_at"] = stored_at
        return snapshot
    except asyncio.TimeoutError:
        raise HTTPException(status_code=504, detail="Repository clone timed out.")
    finally:
        # Zero server disk retention: delete cloned repo + ephemeral ChromaDB immediately
        shutil.rmtree(session_dir, ignore_errors=True)


@app.post("/api/audit/repo/stream")
async def api_audit_whole_repo_stream(request: Request, payload: AuditRepoRequest):
    """Streams real-time SSE progress events for whole-repo auditing."""
    if not re.match(r"^[a-zA-Z0-9_.-]+$", payload.owner) or not re.match(r"^[a-zA-Z0-9_.-]+$", payload.repo):
        raise HTTPException(status_code=400, detail="Invalid owner or repo name.")

    session = _require_session(request)
    token = session["token"]
    user_login = session.get("user", {}).get("login")

    def sse(obj: Dict[str, Any]) -> str:
        return f"data: {json.dumps(obj)}\n\n"

    async def event_generator():
        session_dir = os.path.join(tempfile.gettempdir(), "codeaudit_sessions", uuid.uuid4().hex)
        repo_dir = os.path.join(session_dir, "repo")
        chroma_dir = os.path.join(session_dir, "chroma")
        os.makedirs(session_dir, exist_ok=True)
        try:
            yield sse({"stage": "cloning", "progress": 10, "message": f"Cloning {payload.owner}/{payload.repo} ({payload.branch})..."})
            clone_url = (
                f"https://x-access-token:{token}@github.com/{payload.owner}/{payload.repo}.git"
                if token
                else f"https://github.com/{payload.owner}/{payload.repo}.git"
            )
            proc = await asyncio.create_subprocess_exec(
                "git", "clone", "--depth=1", "--branch", payload.branch, "--", clone_url, repo_dir,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, stderr = await asyncio.wait_for(proc.communicate(), timeout=120)
            if proc.returncode != 0:
                err = stderr.decode("utf-8", errors="ignore").replace(token or "", "***")
                yield sse({"stage": "error", "detail": f"git clone failed: {err}"})
                return

            yield sse({"stage": "indexing", "progress": 25, "message": "Building AST map, call-graph blast radius & ephemeral ChromaDB..."})
            ctx = build_repo_context(repo_dir, chroma_dir=chroma_dir)
            vindex = ctx["vector_index"]
            importers = ctx["importers"]
            repo_map = ctx["repo_map"]

            previous = await load_repo_audit(payload.owner, payload.repo, token, user_login)
            prev_by_path: Dict[str, Dict[str, Any]] = {}
            if previous:
                for item in previous.get("file_audits", []):
                    prev_by_path[item["file_path"]] = item

            if payload.scope == "all":
                target_files = [f for f in ctx["files"] if f["importance"] in ("High", "Medium", "Low")][: max(1, payload.max_high_files)]
            elif payload.scope == "high_medium":
                target_files = [f for f in ctx["files"] if f["importance"] in ("High", "Medium")][: max(1, payload.max_high_files)]
            else:
                target_files = [f for f in ctx["files"] if f["importance"] == "High"][: max(1, payload.max_high_files)]
                if not target_files:
                    target_files = [f for f in ctx["files"] if f["importance"] == "Medium"][: max(1, payload.max_high_files)]

            total = max(1, len(target_files))
            audited_results: List[Dict[str, Any]] = []

            for idx, fmeta in enumerate(target_files, start=1):
                rel = fmeta["rel_path"]
                pct = 25 + int((idx / total) * 65)
                cached = prev_by_path.get(rel)
                if cached and cached.get("sha256") == fmeta["sha256"]:
                    item_res = {**cached, "cached": True}
                    audited_results.append(item_res)
                    yield sse({
                        "stage": "auditing", "progress": pct, "done": idx, "total": total,
                        "file": rel, "cached": True,
                        "message": f"[{idx}/{total}] {rel} (SHA-256 cached)",
                    })
                    continue

                yield sse({
                    "stage": "auditing", "progress": pct - 2, "done": idx - 1, "total": total,
                    "file": rel, "cached": False,
                    "message": f"[{idx}/{total}] Auditing {rel} ({fmeta['importance']} risk)...",
                })
                clues = vindex.search(
                    f"security or performance issues related to {rel} {' '.join(fmeta['sinks'])}",
                    exclude_file=rel,
                    limit=3,
                )
                refs = importers.get(rel, [])
                blast = f"Referenced by: {', '.join(refs[:8])}" if refs else "No direct internal importers detected."
                res = await audit_file_code(
                    file_path=rel,
                    source_code=fmeta["content"],
                    api_key=payload.api_key,
                    provider=payload.provider,
                    model=payload.model,
                    repo_map=repo_map,
                    retrieved_context=clues,
                    blast_radius=blast,
                    importance=fmeta["importance"],
                )
                data = res.model_dump()
                data["sha256"] = fmeta["sha256"]
                data["cached"] = False
                audited_results.append(data)

                if data.get("llm_error"):
                    yield sse({
                        "stage": "warning", "progress": pct, "done": idx, "total": total,
                        "file": rel, "llm_error": data["llm_error"],
                        "message": f"[{idx}/{total}] {rel} — {data['llm_error']}",
                    })

            yield sse({"stage": "saving", "progress": 95, "message": "Saving compact audit snapshot & wiping /tmp workspace..."})
            audited_map = {r["file_path"]: r for r in audited_results}
            files_index = [
                {
                    "path": f["rel_path"],
                    "language": f["language"],
                    "importance": f["importance"],
                    "sha256": f["sha256"],
                    "rating": audited_map[f["rel_path"]]["overall_rating"] if f["rel_path"] in audited_map else f.get("det_rating", "SAFE"),
                    "findings_count": len(audited_map[f["rel_path"]]["findings"]) if f["rel_path"] in audited_map else f.get("det_findings_count", 0),
                    "audited_by": "ai" if f["rel_path"] in audited_map else "static",
                }
                for f in ctx["files"]
            ]
            model_results = [FileAuditResult(**{k: v for k, v in r.items() if k in FileAuditResult.model_fields}) for r in audited_results]
            md_report = export_markdown(f"{payload.owner}/{payload.repo}", model_results)

            snapshot = {
                "owner": payload.owner,
                "repo": payload.repo,
                "branch": payload.branch,
                "scope": payload.scope,
                "audited_at": datetime.now(timezone.utc).isoformat(),
                "total_files": ctx["file_count"],
                "high_risk_audited": len(audited_results),
                "repo_map": repo_map,
                "files_index": files_index,
                "file_audits": audited_results,
            }
            stored_at = await save_repo_audit(payload.owner, payload.repo, snapshot, md_report, token, user_login)
            snapshot["stored_at"] = stored_at
            yield sse({"stage": "complete", "progress": 100, "message": "Audit complete!", "snapshot": snapshot})
        except asyncio.TimeoutError:
            yield sse({"stage": "error", "detail": "Repository clone timed out after 120s."})
        except Exception as e:
            yield sse({"stage": "error", "detail": str(e)})
        finally:
            shutil.rmtree(session_dir, ignore_errors=True)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.get("/api/audits/history")
async def api_list_audit_history(request: Request):
    session = _require_session(request)
    token = session["token"]
    user_login = session.get("user", {}).get("login")
    return {"audits": await list_stored_audits(token, user_login)}


@app.get("/api/audits/repo")
async def api_get_stored_repo_audit(
    request: Request,
    owner: str = Query(...),
    repo: str = Query(...),
):
    session = _require_session(request)
    token = session["token"]
    user_login = session.get("user", {}).get("login")
    data = await load_repo_audit(owner, repo, token, user_login)
    if not data:
        raise HTTPException(status_code=404, detail="No stored audit found for this repository.")
    return data


@app.get("/api/audits/export/markdown")
async def api_export_markdown(request: Request, owner: str = Query(...), repo: str = Query(...)):
    session = _require_session(request)
    token = session["token"]
    user_login = session.get("user", {}).get("login")
    data = await load_repo_audit(owner, repo, token, user_login)
    if not data:
        raise HTTPException(status_code=404, detail="No stored audit found for this repository.")
    models = [FileAuditResult(**{k: v for k, v in r.items() if k in FileAuditResult.model_fields}) for r in data.get("file_audits", [])]
    md = export_markdown(f"{owner}/{repo}", models)
    return PlainTextResponse(
        content=md,
        headers={"Content-Disposition": f'attachment; filename="{owner}_{repo}_audit.md"'},
    )


@app.get("/api/audits/export/sarif")
async def api_export_sarif(request: Request, owner: str = Query(...), repo: str = Query(...)):
    session = _require_session(request)
    token = session["token"]
    user_login = session.get("user", {}).get("login")
    data = await load_repo_audit(owner, repo, token, user_login)
    if not data:
        raise HTTPException(status_code=404, detail="No stored audit found for this repository.")
    models = [FileAuditResult(**{k: v for k, v in r.items() if k in FileAuditResult.model_fields}) for r in data.get("file_audits", [])]
    sarif = export_sarif(models)
    return JSONResponse(
        content=sarif,
        headers={"Content-Disposition": f'attachment; filename="{owner}_{repo}.sarif.json"'},
    )


@app.post("/api/audit/apply")
async def api_apply_and_commit_fix(request: Request, payload: ApplyFixRequest):
    patch_res = apply_snippet_fix(
        file_path=payload.path,
        source_code=payload.source_code,
        original_snippet=payload.original_snippet,
        fixed_snippet=payload.fixed_snippet,
    )
    if not patch_res.applied:
        raise HTTPException(status_code=400, detail=patch_res.error or "Failed to apply patch.")

    commit_info = None
    if payload.commit_to_github:
        session = _get_session(request)
        if not session:
            raise HTTPException(status_code=401, detail="Sign in with GitHub to commit fixes directly.")
        try:
            commit_info = await commit_file_update(
                owner=payload.owner,
                repo=payload.repo,
                path=payload.path,
                branch=payload.branch,
                content=patch_res.updated_content,
                sha=payload.sha,
                message=payload.commit_message,
                token=session["token"],
            )
        except httpx.HTTPStatusError as e:
            _handle_httpx_error(e)

    return {
        "applied": True,
        "updated_content": patch_res.updated_content,
        "unified_diff": patch_res.unified_diff,
        "commit": commit_info,
    }


@app.post("/api/audit/pr")
async def api_create_pull_request(request: Request, payload: CreatePRRequest):
    session = _require_session(request)
    token = session["token"]
    user_login = session.get("user", {}).get("login")
    if not user_login:
        raise HTTPException(status_code=400, detail="GitHub username unavailable in session.")

    patch_res = apply_snippet_fix(
        file_path=payload.path,
        source_code=payload.source_code,
        original_snippet=payload.original_snippet,
        fixed_snippet=payload.fixed_snippet,
    )
    if not patch_res.applied:
        raise HTTPException(status_code=400, detail=patch_res.error or "Failed to apply patch.")

    fix_branch = f"codeauditai/fix-{uuid.uuid4().hex[:8]}"
    pr_body = (
        f"## CodeAuditAI Automated Remediation\n\n"
        f"- **Target File:** `{payload.path}`\n"
        f"- **Details:** {payload.pr_description or payload.pr_title}\n\n"
        f"```diff\n{patch_res.unified_diff}\n```\n"
    )
    try:
        pr_info = await create_fork_and_pr(
            owner=payload.owner,
            repo=payload.repo,
            path=payload.path,
            base_branch=payload.branch,
            updated_content=patch_res.updated_content,
            pr_title=payload.pr_title,
            pr_body=pr_body,
            fix_branch=fix_branch,
            token=token,
            user_login=user_login,
        )
    except httpx.HTTPStatusError as e:
        _handle_httpx_error(e)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    return {
        "applied": True,
        "unified_diff": patch_res.unified_diff,
        "pr": pr_info,
    }


# ---------------------------------------------------------------------------
# Desktop App Downloads (Windows & Linux)
# ---------------------------------------------------------------------------

APP_DIST_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "App", "dist"))


@app.get("/api/downloads")
async def get_desktop_downloads():
    """Returns Windows & Linux desktop download links from Admin/, env vars, or local App/dist."""
    releases = {
        "windows": {
            "platform": "windows",
            "version": "0.1.0",
            "available": False,
            "url": os.getenv("WINDOWS_DOWNLOAD_URL", "").strip() or "/downloads/windows",
        },
        "linux": {
            "platform": "linux",
            "version": "0.1.0",
            "available": False,
            "url": os.getenv("LINUX_DOWNLOAD_URL", "").strip() or "/downloads/linux",
        },
    }

    admin_url = os.getenv("ADMIN_URL", "").strip().rstrip("/")
    if admin_url:
        try:
            async with httpx.AsyncClient(timeout=3.0) as client:
                r = await client.get(f"{admin_url}/api/releases")
                if r.status_code == 200:
                    for item in r.json().get("releases", []):
                        plat = str(item.get("platform", "")).lower()
                        if plat in releases and item.get("download_url"):
                            releases[plat]["version"] = item.get("version", "0.1.0")
                            releases[plat]["url"] = item["download_url"]
                            releases[plat]["available"] = True
        except Exception:
            pass

    if os.path.isfile(os.path.join(APP_DIST_DIR, "CodeAuditAI.exe")):
        releases["windows"]["available"] = True
    if os.path.isfile(os.path.join(APP_DIST_DIR, "CodeAuditAI")):
        releases["linux"]["available"] = True

    return {"releases": releases}


@app.get("/downloads/{platform}")
def download_desktop_binary(platform: str):
    plat = platform.lower()
    if plat == "windows":
        env_url = os.getenv("WINDOWS_DOWNLOAD_URL", "").strip()
        if env_url:
            return RedirectResponse(url=env_url)
        exe_path = os.path.join(APP_DIST_DIR, "CodeAuditAI.exe")
        if os.path.isfile(exe_path):
            return FileResponse(exe_path, filename="CodeAuditAI-Windows.exe", media_type="application/octet-stream")
        raise HTTPException(
            status_code=404,
            detail="Windows installer not built yet. Run App/build.py on Windows or publish a release URL in Admin.",
        )
    if plat == "linux":
        env_url = os.getenv("LINUX_DOWNLOAD_URL", "").strip()
        if env_url:
            return RedirectResponse(url=env_url)
        bin_path = os.path.join(APP_DIST_DIR, "CodeAuditAI")
        if os.path.isfile(bin_path):
            return FileResponse(bin_path, filename="CodeAuditAI-Linux", media_type="application/octet-stream")
        raise HTTPException(
            status_code=404,
            detail="Linux binary not built yet. Run App/build.py on Linux or publish a release URL in Admin.",
        )
    raise HTTPException(status_code=400, detail="Unsupported platform. Use 'windows' or 'linux'.")
