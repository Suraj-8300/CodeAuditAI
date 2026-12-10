import os
import sys
import tempfile

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from fastapi.testclient import TestClient
from app.main import app
from engine.analyzers import analyze_code_deterministic, build_repo_context, scan_secrets
from engine.patcher import apply_snippet_fix
from engine.exporters import export_markdown, export_sarif
from engine.core.models import FileAuditResult

client = TestClient(app)


def test_engine_analyzers_and_patcher():
    code = 'import os\nos.system(user_input)\nSECRET = "ghp_1234567890abcdefghij123456"\n'
    secrets = scan_secrets("app.py", code)
    ast_res = analyze_code_deterministic("app.py", code)
    assert len(secrets) == 1 and secrets[0].cwe_id == "CWE-798"
    assert len(ast_res["findings"]) == 1 and ast_res["findings"][0].cwe_id == "CWE-78"

    patch = apply_snippet_fix("app.py", code, "os.system(user_input)", "import subprocess\nsubprocess.run([user_input], shell=False)")
    assert patch.applied and patch.syntax_valid and "+import subprocess" in patch.unified_diff


def test_engine_repo_context_triage():
    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, "main.py"), "w") as f:
            f.write("import os\nos.system(cmd)\n")
        with open(os.path.join(tmp, "README.md"), "w") as f:
            f.write("# Docs\n")
        with open(os.path.join(tmp, ".env"), "w") as f:
            f.write("GEMINI_API_KEY=secret\n")

        ctx = build_repo_context(tmp)
        paths = [x["rel_path"] for x in ctx["files"]]
        assert "main.py" in paths
        assert ".env" not in paths  # Secrets must never be indexed
        main_meta = next(x for x in ctx["files"] if x["rel_path"] == "main.py")
        readme_meta = next(x for x in ctx["files"] if x["rel_path"] == "README.md")
        assert main_meta["importance"] == "High"
        assert readme_meta["importance"] == "Low"


def test_web_endpoints():
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/auth/me").status_code == 200
    assert client.get("/api/downloads").status_code == 200
    # Studio endpoints must reject unauthenticated requests
    assert client.get("/api/github/repos").status_code == 401
    assert client.post("/api/audit/file", json={"owner": "a", "repo": "b", "path": "x.py"}).status_code == 401
    assert client.post("/api/audit/repo", json={"owner": "a", "repo": "b"}).status_code == 401

    v = client.post("/api/repos/validate", json={"github_url": "https://github.com/Suraj-8300/CodeAuditAI"})
    assert v.status_code == 200 and v.json()["repo"] == "CodeAuditAI"

    snip = client.post("/api/audit/snippet", json={"code": "import os\nos.system(x)\n", "filename": "s.py"})
    assert snip.status_code == 200
    data = snip.json()
    assert data["overall_rating"] == "CRITICAL"
    assert data["markdown_report"]
    assert len(data["findings"]) >= 1

    apply_res = client.post("/api/audit/apply", json={
        "owner": "a", "repo": "b", "path": "s.py", "branch": "main", "sha": "1",
        "source_code": "import os\nos.system(x)\n",
        "original_snippet": "os.system(x)",
        "fixed_snippet": "import subprocess\nsubprocess.run([x], shell=False)",
        "commit_to_github": False,
    })
    assert apply_res.status_code == 200 and apply_res.json()["applied"] is True


def test_exporters():
    res = FileAuditResult(file_path="app.py", language="Python", overall_rating="CRITICAL", findings=[], summary="1 issue")
    assert "app.py" in export_markdown("repo", [res])
    sarif = export_sarif([res])
    assert sarif["version"] == "2.1.0"


def test_llm_503_model_fallback():
    import asyncio
    from unittest.mock import patch
    import httpx
    from engine.agents.reviewer import audit_file_code

    calls = []

    async def fake_call_single(client, prompt, prov, api_key, chosen_model):
        calls.append((prov, chosen_model))
        if chosen_model == "gemini-3.5-flash-lite":
            req = httpx.Request("POST", "https://example.com")
            resp = httpx.Response(503, request=req, text='{"error":{"code":503,"status":"UNAVAILABLE"}}')
            raise httpx.HTTPStatusError("503 Unavailable", request=req, response=resp)
        return '{"markdown_report": "#### Summary\\nClean", "findings": []}'

    with patch("engine.agents.reviewer._call_single_model", side_effect=fake_call_single):
        res = asyncio.run(audit_file_code("app.py", "print('ok')", api_key="test-key", provider="gemini"))

    assert res.llm_status == "ok"
    assert res.llm_error is None
    assert ("gemini", "gemini-3.5-flash-lite") in calls
    assert ("gemini", "gemini-3.1-flash-lite") in calls
    assert "gemini-3.1-flash-lite" in res.summary


def test_flexible_patch_apply():
    from engine.patcher.diff_patcher import apply_snippet_fix
    src = "def run():\r\n    os.system('ls')\r\n    return True\r\n"
    res = apply_snippet_fix(
        "app.py",
        src,
        "os.system('ls')",
        "subprocess.run(['ls'], shell=False)",
    )
    assert res.applied is True
    assert "    subprocess.run(['ls'], shell=False)" in res.updated_content
    assert res.syntax_valid is True


def test_report_matches_findings_no_fluff():
    from engine.agents.reviewer import _build_deterministic_markdown
    from engine.core.models import AuditFinding, FindingCategory, Severity

    clean_md = _build_deterministic_markdown("clean.py", "Python", "SAFE", [], "Isolated", "#### Summary\nHandles config loading.")
    assert "#### Summary" in clean_md
    assert "#### Security" not in clean_md
    assert "#### Performance" not in clean_md

    sec_finding = AuditFinding(
        id="f1", file_path="app.py", line_start=10, line_end=10,
        category=FindingCategory.SECURITY, severity=Severity.CRITICAL,
        cwe_id="CWE-78", title="OS injection", description="Avoid os.system",
    )
    sec_md = _build_deterministic_markdown("app.py", "Python", "CRITICAL", [sec_finding], "Isolated", "#### Summary\nRuns shell commands.")
    assert "#### Summary" in sec_md
    assert "#### Security" in sec_md
    assert "OS injection" in sec_md
    assert "#### Performance" not in sec_md


def test_deterministic_innerhtml_fix_and_safe_clear():
    import asyncio
    from unittest.mock import patch
    from engine.agents.reviewer import audit_file_code

    js_code = (
        "el.innerHTML = '';\n"
        "box.innerHTML = DOMPurify.sanitize(html);\n"
        "msg.innerHTML = userInput;\n"
        "card.innerHTML = `<span>${name}</span>`;\n"
    )
    with patch("engine.agents.reviewer._env_key_for_provider", return_value=""):
        res = asyncio.run(audit_file_code("app.js", js_code, api_key=""))
    # Empty clear and DOMPurify-sanitized lines should be skipped; the 2 remaining should have committable fixes + diffs
    assert len(res.findings) == 2
    assert res.findings[0].fixed_snippet == "msg.textContent = userInput;"
    assert "DOMPurify.sanitize" in res.findings[1].fixed_snippet
    assert res.findings[0].hunk_diff and res.findings[1].hunk_diff


def test_create_pull_request_endpoint():
    from unittest.mock import AsyncMock, patch
    from fastapi.testclient import TestClient
    from app.main import app, _SESSIONS, SESSION_COOKIE_NAME

    _SESSIONS["pr_sess"] = {"token": "gho_test", "user": {"login": "octocat"}}
    client = TestClient(app)
    client.cookies.set(SESSION_COOKIE_NAME, "pr_sess")

    mock_pr = AsyncMock(return_value={"pr_number": 42, "pr_url": "https://github.com/fportantier/vulpy/pull/42"})
    with patch("app.main.create_fork_and_pr", mock_pr):
        res = client.post("/api/audit/pr", json={
            "owner": "fportantier",
            "repo": "vulpy",
            "path": "app.py",
            "branch": "master",
            "source_code": "import os\nos.system(cmd)\n",
            "original_snippet": "os.system(cmd)",
            "fixed_snippet": "subprocess.run([cmd], shell=False)",
            "pr_title": "fix(CWE-78): OS command injection",
        })
    assert res.status_code == 200
    body = res.json()
    assert body["applied"] is True
    assert body["pr"]["pr_number"] == 42
    assert body["pr"]["pr_url"].endswith("/pull/42")
