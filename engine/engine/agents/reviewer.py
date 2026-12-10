import hashlib
import json
import os
import re
import time
from typing import Any, Dict, List, Optional
import httpx

from engine.analyzers.ast_analyzer import analyze_code_deterministic, detect_language
from engine.analyzers.secret_scanner import scan_secrets
from engine.core.models import AuditFinding, FileAuditResult, FindingCategory, Severity
from engine.patcher.diff_patcher import apply_snippet_fix


PROVIDER_MODEL_FALLBACKS: Dict[str, List[str]] = {
    "gemini": [
        "gemini-3.5-flash-lite",     # 15 RPM / 250K TPM / 500 RPD
        "gemini-3.1-flash-lite",     # 15 RPM / 250K TPM / 500 RPD
        "gemini-3.8-flash",          # 5 RPM / 250K TPM / 20 RPD
        "gemini-3.6-flash",          # 5 RPM / 250K TPM / 20 RPD
        "gemini-4-hydrogen",         # 5 RPM / 250K TPM / 20 RPD
        "gemini-3-flash-preview",    # 5 RPM / 250K TPM / 20 RPD
        "gemini-flash-lite-latest",  # 10 RPM / 250K TPM / 20 RPD
        "gemma-4-31b-it",            # 30 RPM / 16K TPM / 14.4K RPD
        "gemma-4-26b-a4b-it",        # 30 RPM / 16K TPM / 14.4K RPD
    ],
    "openai": ["gpt-4o-mini", "gpt-4.1-mini", "gpt-4o", "gpt-3.5-turbo"],
    "deepseek": ["deepseek-coder", "deepseek-chat"],
    "claude": ["claude-3-7-sonnet-latest", "claude-3-5-haiku-latest", "claude-3-5-sonnet-latest"],
}

# Safe per-model RPM budgets (kept slightly below hard caps to avoid 429 bursts)
_GEMINI_SAFE_RPM: Dict[str, int] = {
    "gemini-3.5-flash-lite": 12,
    "gemini-3.1-flash-lite": 12,
    "gemini-flash-lite-latest": 8,
    "gemini-3.8-flash": 4,
    "gemini-3.6-flash": 4,
    "gemini-4-hydrogen": 4,
    "gemini-3-flash-preview": 4,
    "gemma-4-31b-it": 20,
    "gemma-4-26b-a4b-it": 20,
}
_MODEL_COOLDOWN_UNTIL: Dict[str, float] = {}
_MODEL_CALL_TIMESTAMPS: Dict[str, List[float]] = {}

_TRANSIENT_HTTP_CODES = {404, 429, 500, 502, 503, 504}


def _model_has_budget(model_name: str) -> bool:
    now = time.monotonic()
    if _MODEL_COOLDOWN_UNTIL.get(model_name, 0.0) > now:
        return False
    cap = _GEMINI_SAFE_RPM.get(model_name)
    if not cap:
        return True
    recent = [t for t in _MODEL_CALL_TIMESTAMPS.get(model_name, []) if now - t < 60.0]
    _MODEL_CALL_TIMESTAMPS[model_name] = recent
    return len(recent) < cap


def _record_model_call(model_name: str) -> None:
    now = time.monotonic()
    recent = [t for t in _MODEL_CALL_TIMESTAMPS.get(model_name, []) if now - t < 60.0]
    recent.append(now)
    _MODEL_CALL_TIMESTAMPS[model_name] = recent


def _mark_model_cooldown(model_name: str, seconds: float) -> None:
    _MODEL_COOLDOWN_UNTIL[model_name] = time.monotonic() + seconds


def _env_key_for_provider(prov: str) -> str:
    if prov == "gemini":
        return (os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or "").strip()
    if prov == "openai":
        return (os.getenv("OPENAI_API_KEY") or "").strip()
    if prov in ("claude", "anthropic"):
        return (os.getenv("ANTHROPIC_API_KEY") or "").strip()
    if prov == "deepseek":
        return (os.getenv("DEEPSEEK_API_KEY") or "").strip()
    return ""


async def _call_single_model(
    client: httpx.AsyncClient, prompt: str, prov: str, api_key: str, chosen_model: str
) -> str:
    if prov == "openai":
        res = await client.post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={"model": chosen_model, "temperature": 0.15, "messages": [{"role": "user", "content": prompt}]},
        )
        res.raise_for_status()
        return res.json()["choices"][0]["message"]["content"]

    if prov == "deepseek":
        res = await client.post(
            "https://api.deepseek.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={"model": chosen_model, "temperature": 0.15, "messages": [{"role": "user", "content": prompt}]},
        )
        res.raise_for_status()
        return res.json()["choices"][0]["message"]["content"]

    if prov in ("claude", "anthropic"):
        res = await client.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={"model": chosen_model, "max_tokens": 4096, "temperature": 0.15, "messages": [{"role": "user", "content": prompt}]},
        )
        res.raise_for_status()
        content = res.json().get("content", [])
        return "".join(c.get("text", "") for c in content if c.get("type") == "text")

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{chosen_model}:generateContent?key={api_key}"
    # Gemma 4 has a 16K TPM cap, so keep prompt compact when falling back to Gemma
    eff_prompt = prompt[:11000] if chosen_model.startswith("gemma-") and len(prompt) > 11000 else prompt
    res = await client.post(
        url,
        headers={"Content-Type": "application/json"},
        json={
            "contents": [{"parts": [{"text": eff_prompt}]}],
            "generationConfig": {"temperature": 0.15},
        },
    )
    res.raise_for_status()
    data = res.json()
    parts = data.get("candidates", [{}])[0].get("content", {}).get("parts", [])
    return "".join(p.get("text", "") for p in parts)


async def _call_llm(prompt: str, provider: str, api_key: str, model: Optional[str] = None) -> tuple[str, str, str]:
    """Call LLM with automatic per-provider model fallback and cross-provider env fallback."""
    primary = (provider or "gemini").lower().strip()
    if primary == "anthropic":
        primary = "claude"

    attempts: List[tuple[str, str, str]] = []
    primary_models = list(dict.fromkeys(([model.strip()] if model and model.strip() else []) + PROVIDER_MODEL_FALLBACKS.get(primary, ["gemini-2.5-flash"])))
    for m in primary_models:
        attempts.append((primary, api_key, m))

    # Cross-provider fallback using configured server env keys if primary provider is overloaded
    for alt_prov, alt_models in PROVIDER_MODEL_FALLBACKS.items():
        if alt_prov == primary:
            continue
        alt_key = _env_key_for_provider(alt_prov)
        if alt_key:
            for m in alt_models[:2]:
                attempts.append((alt_prov, alt_key, m))

    last_err: Optional[Exception] = None
    # Prefer models that are not in cooldown and have RPM headroom; keep cooled-down ones as last resort
    ready = [a for a in attempts if _model_has_budget(a[2])]
    deferred = [a for a in attempts if a not in ready]
    ordered_attempts = ready + deferred

    async with httpx.AsyncClient(timeout=55.0) as client:
        for idx, (prov, key, m) in enumerate(ordered_attempts):
            try:
                _record_model_call(m)
                text = await _call_single_model(client, prompt, prov, key, m)
                if idx > 0 or m != attempts[0][2]:
                    print(f"[engine] Model selected/fallback succeeded: {prov}/{m}")
                return text, prov, m
            except httpx.HTTPStatusError as e:
                last_err = e
                code = e.response.status_code
                if code in (401, 403):
                    raise
                if code in _TRANSIENT_HTTP_CODES:
                    cd = 65.0 if code == 429 else (600.0 if code == 404 else 45.0)
                    _mark_model_cooldown(m, cd)
                    print(f"[engine] {prov}/{m} returned HTTP {code}; rotating to next model (cooldown {int(cd)}s)...")
                    continue
                raise
            except httpx.TimeoutException as e:
                last_err = e
                _mark_model_cooldown(m, 30.0)
                print(f"[engine] {prov}/{m} timed out; trying next fallback model...")
                continue

    if last_err is not None:
        raise last_err
    raise RuntimeError("No LLM models available.")


def _format_llm_error(err: Exception, provider: str) -> str:
    if isinstance(err, httpx.HTTPStatusError):
        code = err.response.status_code
        body = err.response.text[:220]
        if code in (429, 502, 503, 504):
            return f"{provider} models temporarily busy (HTTP {code}, tried fallback models) — completed with Static/AST + Secret Scan."
        if code in (401, 403):
            return f"{provider} API key rejected or unauthorized (HTTP {code}). Check your BYOK key."
        if code == 400 and ("token" in body.lower() or "context" in body.lower() or "limit" in body.lower()):
            return f"{provider} model token/context limit reached (HTTP 400) — completed with Static/AST + Secret Scan."
        return f"{provider} API notice (HTTP {code}) — completed with Static/AST + Secret Scan."
    if isinstance(err, httpx.TimeoutException):
        return f"{provider} request timed out across fallback models — completed with Static/AST + Secret Scan."
    return f"{provider} unavailable ({str(err)}) — completed with Static/AST + Secret Scan."


async def _invoke_llm_deep_audit(
    file_path: str,
    source_code: str,
    language: str,
    ast_context: str,
    provider: str,
    api_key: str,
    model: Optional[str] = None,
    repo_map: str = "",
    retrieved_context: Optional[List[str]] = None,
    blast_radius: str = "",
) -> Dict[str, Any]:
    """
    Performs deep repo-aware Security + Performance review, returning both:
    - markdown_report: Executive Security & Performance analysis
    - findings: Structured JSON items with exact original_snippet & fixed_snippet
    """
    clues = "\n---\n".join(retrieved_context or [])
    prompt = (
        f"You are an elite Security Engineer & Principal Performance Architect auditing **{language}**.\n"
        f"Target File: `{file_path}`\n\n"
        f"--- Repository Map ---\n{repo_map[:3500] if repo_map else 'N/A'}\n\n"
        f"--- Cross-File Blast Radius ---\n{blast_radius or 'N/A'}\n\n"
        f"--- Related Codebase Context (ChromaDB RAG) ---\n{clues[:3500] if clues else 'N/A'}\n\n"
        f"--- AST Skeleton & Deterministic Sinks ---\n{ast_context or 'N/A'}\n\n"
        f"--- Target Source Code ---\n```{language.lower()}\n{source_code[:14000]}\n```\n\n"
        "Respond with ONLY a single valid JSON object with two keys:\n"
        "1. \"markdown_report\": Keep it ultra-concise and strictly aligned 1:1 with `findings`:\n"
        "   - #### Summary (1-2 crisp sentences on what the file does and its status)\n"
        "   - #### Security (ONLY include if there is at least one `security` item in `findings`; omit this heading completely if none)\n"
        "   - #### Performance (ONLY include if there is at least one `performance` item in `findings`; omit this heading completely if none)\n"
        "   Do NOT add filler text like 'No issues found' or Big-O commentary on clean code.\n"
        "2. \"findings\": A JSON array of specific actionable issues (empty [] if clean). Each item MUST have:\n"
        '   {"line_start": int, "line_end": int, "category": "security"|"performance", '
        '"severity": "CRITICAL"|"WARNING"|"INFO", "cwe_id": "CWE-XXX"|null, '
        '"title": str, "description": str, "original_snippet": str, "fixed_snippet": str}\n'
        "CRITICAL RULE: `original_snippet` MUST be an exact, verbatim substring from the Target Source Code so a git diff patch can be applied cleanly."
    )

    raw_text, used_prov, used_model = await _call_llm(prompt, provider, api_key, model)
    match = re.search(r"\{[\s\S]*\}", raw_text)
    if not match:
        return {"markdown_report": raw_text, "findings": [], "used_provider": used_prov, "used_model": used_model}
    try:
        parsed = json.loads(match.group(0))
        if isinstance(parsed, dict):
            return {
                "markdown_report": str(parsed.get("markdown_report", "")),
                "findings": parsed.get("findings", []) if isinstance(parsed.get("findings"), list) else [],
                "used_provider": used_prov,
                "used_model": used_model,
            }
    except json.JSONDecodeError:
        pass
    return {"markdown_report": raw_text, "findings": [], "used_provider": used_prov, "used_model": used_model}


def _extract_summary_text(ai_markdown: str, file_path: str, rating: str, findings_count: int) -> str:
    if ai_markdown.strip():
        # Extract only the Summary section from AI output so Report & PR Changes match 1:1
        m = re.search(
            r"(?:^|\n)#{1,4}\s*(?:Executive\s+)?Summary\s*\n+([\s\S]*?)(?=\n#{1,4}\s|\Z)",
            ai_markdown,
            flags=re.IGNORECASE,
        )
        if m and m.group(1).strip():
            return m.group(1).strip()
        first_chunk = re.split(r"\n#{1,4}\s", ai_markdown.strip(), maxsplit=1)[0].strip()
        if first_chunk:
            return first_chunk
    if findings_count == 0:
        return f"`{file_path}` is clean — no security or performance issues detected."
    return f"`{file_path}` has {findings_count} actionable finding(s) rated **{rating}**."


def _build_deterministic_markdown(
    file_path: str,
    language: str,
    rating: str,
    findings: List[AuditFinding],
    blast_radius: str,
    ai_markdown: str = "",
) -> str:
    summary_text = _extract_summary_text(ai_markdown, file_path, rating, len(findings))
    lines = [
        f"### `{file_path}` · `{language}` · **[{rating}]**",
        f"> **Cross-File Blast Radius:** {blast_radius or 'Isolated / Entrypoint'}",
        "",
        "#### Summary",
        summary_text,
    ]

    sec_findings = [f for f in findings if f.category in (FindingCategory.SECURITY, FindingCategory.SECRET)]
    perf_findings = [f for f in findings if f.category == FindingCategory.PERFORMANCE]

    if sec_findings:
        lines.extend(["", "#### Security"])
        for f in sec_findings:
            cwe = f" ({f.cwe_id})" if f.cwe_id else ""
            lines.append(f"- **[{f.severity.value}] {f.title}{cwe}** · `L{f.line_start}` — {f.description}")

    if perf_findings:
        lines.extend(["", "#### Performance"])
        for f in perf_findings:
            lines.append(f"- **[{f.severity.value}] {f.title}** · `L{f.line_start}` — {f.description}")

    return "\n".join(lines)


async def audit_file_code(
    file_path: str,
    source_code: str,
    api_key: Optional[str] = None,
    provider: str = "gemini",
    model: Optional[str] = None,
    repo_map: str = "",
    retrieved_context: Optional[List[str]] = None,
    blast_radius: str = "",
    importance: str = "Medium",
) -> FileAuditResult:
    """
    Runs deterministic secret + AST pre-pass + deep repo-aware AI review,
    generating both a rich Markdown report and structured PR-diff findings.
    """
    language = detect_language(file_path)
    secret_findings = scan_secrets(file_path, source_code)
    ast_res = analyze_code_deterministic(file_path, source_code)
    det_findings: List[AuditFinding] = secret_findings + ast_res.get("findings", [])

    llm_findings: List[AuditFinding] = []
    ai_markdown = ""
    llm_status = "static_only"
    llm_error: Optional[str] = None

    prov = (provider or "gemini").lower().strip()
    used_provider = prov
    used_model = model or ""
    env_fallback = _env_key_for_provider(prov)

    effective_key = (api_key or env_fallback).strip()
    if effective_key:
        try:
            deep = await _invoke_llm_deep_audit(
                file_path=file_path,
                source_code=source_code,
                language=language,
                ast_context=ast_res.get("skeleton", ""),
                provider=prov,
                api_key=effective_key,
                model=model,
                repo_map=repo_map,
                retrieved_context=retrieved_context,
                blast_radius=blast_radius,
            )
            llm_status = "ok"
            used_provider = deep.get("used_provider", prov)
            used_model = deep.get("used_model", used_model)
            ai_markdown = deep.get("markdown_report", "")
            for item in deep.get("findings", []):
                orig = str(item.get("original_snippet", "") or "")
                fixed = str(item.get("fixed_snippet", "") or "")
                hunk_diff = ""
                syntax_ok = True
                if orig and fixed and orig != fixed:
                    patch = apply_snippet_fix(file_path, source_code, orig, fixed)
                    if patch.applied:
                        hunk_diff = patch.unified_diff
                    syntax_ok = patch.syntax_valid

                sev_raw = str(item.get("severity", "WARNING")).upper()
                sev = Severity(sev_raw) if sev_raw in Severity.__members__ else Severity.WARNING
                cat_raw = str(item.get("category", "security")).lower()
                cat = FindingCategory(cat_raw) if cat_raw in ("security", "performance", "secret") else FindingCategory.SECURITY

                fid = hashlib.sha1(f"{file_path}:{item.get('line_start', 1)}:{item.get('title', '')}".encode()).hexdigest()[:12]
                llm_findings.append(
                    AuditFinding(
                        id=f"ai-{fid}",
                        file_path=file_path,
                        line_start=int(item.get("line_start") or 1),
                        line_end=int(item.get("line_end") or item.get("line_start") or 1),
                        category=cat,
                        severity=sev,
                        cwe_id=item.get("cwe_id"),
                        title=str(item.get("title") or "Code Finding"),
                        description=str(item.get("description") or ""),
                        original_snippet=orig,
                        fixed_snippet=fixed,
                        hunk_diff=hunk_diff,
                        syntax_valid=syntax_ok,
                    )
                )
        except Exception as e:
            llm_status = "error"
            llm_error = _format_llm_error(e, prov.capitalize())
            print(f"[engine] {llm_error}")

    seen: Dict[tuple, int] = {}
    all_findings: List[AuditFinding] = []
    for f in det_findings + llm_findings:
        if f.original_snippet and f.fixed_snippet and f.original_snippet != f.fixed_snippet and not f.hunk_diff:
            patch = apply_snippet_fix(file_path, source_code, f.original_snippet, f.fixed_snippet)
            if patch.applied:
                f.hunk_diff = patch.unified_diff
                f.syntax_valid = patch.syntax_valid
        key = (f.line_start, f.title.lower())
        if key in seen:
            prev_idx = seen[key]
            if f.fixed_snippet and not all_findings[prev_idx].fixed_snippet:
                all_findings[prev_idx] = f
            continue
        seen[key] = len(all_findings)
        all_findings.append(f)

    if any(f.severity == Severity.CRITICAL for f in all_findings):
        rating = "CRITICAL"
    elif any(f.severity == Severity.WARNING for f in all_findings):
        rating = "WARNING"
    else:
        rating = "SAFE"

    md_report = _build_deterministic_markdown(
        file_path=file_path,
        language=language,
        rating=rating,
        findings=all_findings,
        blast_radius=blast_radius,
        ai_markdown=ai_markdown,
    )
    mode_note = f"Static + AI ({used_provider}/{used_model})" if llm_status == "ok" else "Static/AST + Secret Scan"
    summary = f"{len(all_findings)} finding(s) in {file_path} [{rating}] via {mode_note}."

    return FileAuditResult(
        file_path=file_path,
        language=language,
        importance=importance,
        overall_rating=rating,
        findings=all_findings,
        summary=summary,
        markdown_report=md_report,
        blast_radius=blast_radius,
        llm_status=llm_status,
        llm_error=llm_error,
    )
