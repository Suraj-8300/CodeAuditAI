"""
github_client.py
----------------
Async GitHub OAuth & REST API client for CodeAuditAI Web.
Allows browsing repos, branches, filtered code trees, file contents,
and committing fixes directly to a branch without cloning to disk.
"""

import base64
import os
from typing import Any, Dict, List, Optional
import httpx

GITHUB_API = "https://api.github.com"

IGNORE_DIRS = {
    ".git", ".venv", "venv", "node_modules", "__pycache__",
    "dist", "build", "target", ".idea", ".vscode", ".next",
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


def _headers(token: Optional[str] = None) -> Dict[str, str]:
    h = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "CodeAuditAI-Web/0.2",
    }
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def should_ignore_path(path: str) -> bool:
    parts = path.split("/")
    if any(p in IGNORE_DIRS for p in parts[:-1]):
        return True
    name = parts[-1]
    if name in SENSITIVE_FILES or name.startswith(".env."):
        return True
    _, ext = os.path.splitext(name)
    return ext.lower() in IGNORE_EXTS


async def exchange_oauth_code(
    client_id: str, client_secret: str, code: str, redirect_uri: Optional[str] = None
) -> str:
    payload: Dict[str, str] = {
        "client_id": client_id,
        "client_secret": client_secret,
        "code": code,
    }
    if redirect_uri:
        payload["redirect_uri"] = redirect_uri

    async with httpx.AsyncClient(timeout=15.0) as client:
        res = await client.post(
            "https://github.com/login/oauth/access_token",
            headers={"Accept": "application/json"},
            json=payload,
        )
        res.raise_for_status()
        data = res.json()
        if "access_token" not in data:
            raise ValueError(data.get("error_description") or "GitHub OAuth token exchange failed.")
        return data["access_token"]


async def get_authenticated_user(token: str) -> Dict[str, Any]:
    async with httpx.AsyncClient(timeout=15.0) as client:
        res = await client.get(f"{GITHUB_API}/user", headers=_headers(token))
        res.raise_for_status()
        u = res.json()
        return {
            "id": u.get("id"),
            "login": u.get("login"),
            "name": u.get("name") or u.get("login"),
            "avatar_url": u.get("avatar_url"),
            "html_url": u.get("html_url"),
        }


async def list_user_repos(token: str, per_page: int = 50) -> List[Dict[str, Any]]:
    async with httpx.AsyncClient(timeout=15.0) as client:
        res = await client.get(
            f"{GITHUB_API}/user/repos",
            headers=_headers(token),
            params={"sort": "updated", "per_page": per_page, "affiliation": "owner,collaborator,organization_member"},
        )
        res.raise_for_status()
        return [
            {
                "owner": r["owner"]["login"],
                "repo": r["name"],
                "full_name": r["full_name"],
                "private": r["private"],
                "default_branch": r["default_branch"],
                "url": r["html_url"],
                "updated_at": r["updated_at"],
            }
            for r in res.json()
        ]


async def get_repo_branches(owner: str, repo: str, token: Optional[str] = None) -> Dict[str, Any]:
    hdrs = _headers(token)
    hdrs["Cache-Control"] = "no-cache"
    async with httpx.AsyncClient(timeout=15.0) as client:
        repo_res = await client.get(f"{GITHUB_API}/repos/{owner}/{repo}", headers=hdrs)
        repo_res.raise_for_status()
        repo_data = repo_res.json()

        br_res = await client.get(
            f"{GITHUB_API}/repos/{owner}/{repo}/branches",
            headers=hdrs,
            params={"per_page": 50},
        )
        br_res.raise_for_status()
        return {
            "default_branch": repo_data.get("default_branch", "main"),
            "private": repo_data.get("private", False),
            "can_push": bool(repo_data.get("permissions", {}).get("push", False)),
            "branches": [b["name"] for b in br_res.json()],
        }


async def get_filtered_tree(
    owner: str, repo: str, branch: str, token: Optional[str] = None
) -> List[Dict[str, Any]]:
    hdrs = _headers(token)
    hdrs["Cache-Control"] = "no-cache"
    async with httpx.AsyncClient(timeout=20.0) as client:
        res = await client.get(
            f"{GITHUB_API}/repos/{owner}/{repo}/git/trees/{branch}",
            headers=hdrs,
            params={"recursive": "1"},
        )
        res.raise_for_status()
        data = res.json()
        tree = data.get("tree", [])
        files: List[Dict[str, Any]] = []
        for item in tree:
            if item.get("type") != "blob":
                continue
            path = item.get("path", "")
            size = item.get("size", 0)
            if not path or size > 1_000_000 or should_ignore_path(path):
                continue
            files.append({"path": path, "size": size, "sha": item.get("sha")})
        return files


async def get_file_content(
    owner: str, repo: str, path: str, ref: str, token: Optional[str] = None
) -> Dict[str, Any]:
    hdrs = _headers(token)
    hdrs["Cache-Control"] = "no-cache"
    async with httpx.AsyncClient(timeout=15.0) as client:
        res = await client.get(
            f"{GITHUB_API}/repos/{owner}/{repo}/contents/{path}",
            headers=hdrs,
            params={"ref": ref},
        )
        res.raise_for_status()
        data = res.json()
        if isinstance(data, list) or data.get("type") != "file":
            raise ValueError("Target path is not a file.")
        raw_b64 = data.get("content", "")
        content = base64.b64decode(raw_b64).decode("utf-8", errors="replace")
        return {
            "path": data.get("path"),
            "sha": data.get("sha"),
            "size": data.get("size"),
            "content": content,
        }


async def commit_file_update(
    owner: str,
    repo: str,
    path: str,
    branch: str,
    content: str,
    sha: str,
    message: str,
    token: str,
) -> Dict[str, Any]:
    encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
    async with httpx.AsyncClient(timeout=20.0) as client:
        res = await client.put(
            f"{GITHUB_API}/repos/{owner}/{repo}/contents/{path}",
            headers=_headers(token),
            json={
                "message": message,
                "content": encoded,
                "sha": sha,
                "branch": branch,
            },
        )
        res.raise_for_status()
        data = res.json()
        return {
            "commit_sha": data.get("commit", {}).get("sha"),
            "html_url": data.get("commit", {}).get("html_url"),
            "new_file_sha": data.get("content", {}).get("sha"),
        }


async def create_fork_and_pr(
    owner: str,
    repo: str,
    path: str,
    base_branch: str,
    updated_content: str,
    pr_title: str,
    pr_body: str,
    fix_branch: str,
    token: str,
    user_login: str,
) -> Dict[str, Any]:
    """Forks repo if needed, creates a fix branch, commits patched file, and opens a GitHub PR."""
    import asyncio

    hdrs = _headers(token)
    same_owner = owner.lower() == user_login.lower()
    fork_owner = owner if same_owner else user_login

    async with httpx.AsyncClient(timeout=25.0) as client:
        if not same_owner:
            fr = await client.post(f"{GITHUB_API}/repos/{owner}/{repo}/forks", headers=hdrs)
            if fr.status_code not in (200, 201, 202):
                fr.raise_for_status()

        # Wait briefly if fork is freshly initializing on GitHub
        base_sha = None
        for _ in range(8):
            ref_res = await client.get(
                f"{GITHUB_API}/repos/{fork_owner}/{repo}/git/ref/heads/{base_branch}",
                headers=hdrs,
            )
            if ref_res.status_code == 200:
                base_sha = ref_res.json().get("object", {}).get("sha")
                break
            await asyncio.sleep(1.5)
        if not base_sha:
            raise ValueError(f"Branch '{base_branch}' not ready on {fork_owner}/{repo}. Try again in a few seconds.")

        # Create fix branch
        br_res = await client.post(
            f"{GITHUB_API}/repos/{fork_owner}/{repo}/git/refs",
            headers=hdrs,
            json={"ref": f"refs/heads/{fix_branch}", "sha": base_sha},
        )
        if br_res.status_code not in (200, 201):
            br_res.raise_for_status()

    # Fetch file sha on the new branch and commit update
    file_meta = await get_file_content(fork_owner, repo, path, fix_branch, token)
    commit_info = await commit_file_update(
        owner=fork_owner,
        repo=repo,
        path=path,
        branch=fix_branch,
        content=updated_content,
        sha=file_meta["sha"],
        message=pr_title,
        token=token,
    )

    head_ref = fix_branch if same_owner else f"{fork_owner}:{fix_branch}"
    async with httpx.AsyncClient(timeout=20.0) as client:
        pr_res = await client.post(
            f"{GITHUB_API}/repos/{owner}/{repo}/pulls",
            headers=hdrs,
            json={
                "title": pr_title,
                "head": head_ref,
                "base": base_branch,
                "body": pr_body,
            },
        )
        pr_res.raise_for_status()
        pr_data = pr_res.json()

    return {
        "pr_number": pr_data.get("number"),
        "pr_url": pr_data.get("html_url"),
        "branch": fix_branch,
        "fork_owner": fork_owner,
        "commit": commit_info,
    }
