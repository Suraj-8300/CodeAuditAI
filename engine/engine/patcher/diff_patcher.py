import ast
import difflib
import os
from engine.core.models import PatchApplyResult


def build_unified_diff(original: str, updated: str, file_path: str) -> str:
    """Builds a standard unified diff between original and updated file content."""
    orig_lines = original.splitlines(keepends=True)
    upd_lines = updated.splitlines(keepends=True)
    diff = difflib.unified_diff(
        orig_lines,
        upd_lines,
        fromfile=f"a/{file_path}",
        tofile=f"b/{file_path}",
        n=3,
    )
    return "".join(diff)


def validate_syntax(content: str, file_path: str) -> tuple[bool, str | None]:
    """Validates syntax for supported languages (currently Python AST)."""
    _, ext = os.path.splitext(file_path)
    if ext.lower() == ".py":
        try:
            ast.parse(content)
            return True, None
        except SyntaxError as e:
            return False, f"SyntaxError at line {e.lineno}: {e.msg}"
    return True, None


def _find_flexible_match(source_code: str, original_snippet: str) -> str | None:
    """
    If exact substring match fails due to CRLF or minor leading/trailing whitespace
    differences from an LLM, locate a unique line-trimmed block match in source_code.
    """
    norm_src = source_code.replace("\r\n", "\n")
    norm_orig = original_snippet.replace("\r\n", "\n").strip("\n")
    if norm_orig and norm_orig in norm_src:
        return norm_orig

    orig_lines = [ln.strip() for ln in norm_orig.splitlines() if ln.strip()]
    if not orig_lines:
        return None

    src_lines = norm_src.splitlines()
    matches: list[tuple[int, int]] = []
    n = len(orig_lines)
    for i in range(len(src_lines)):
        if src_lines[i].strip() != orig_lines[0]:
            continue
        k = 0
        j = i
        while j < len(src_lines) and k < n:
            if not src_lines[j].strip():
                j += 1
                continue
            if src_lines[j].strip() != orig_lines[k]:
                break
            k += 1
            j += 1
        if k == n:
            matches.append((i, j))

    if len(matches) == 1:
        start, end = matches[0]
        return "\n".join(src_lines[start:end])
    return None


def apply_snippet_fix(
    file_path: str,
    source_code: str,
    original_snippet: str,
    fixed_snippet: str,
) -> PatchApplyResult:
    """
    Safely replaces original_snippet in source_code with fixed_snippet,
    validates syntax, and returns the updated content + unified diff.
    """
    target = original_snippet
    work_source = source_code
    if not target or target not in work_source:
        work_source = source_code.replace("\r\n", "\n")
        flex = _find_flexible_match(work_source, original_snippet or "")
        if not flex:
            return PatchApplyResult(
                applied=False,
                file_path=file_path,
                updated_content=source_code,
                syntax_valid=True,
                error="Original snippet not found in file; cannot apply patch safely.",
            )
        target = flex
        # Preserve base indentation if fixed_snippet lost leading indent
        first_target_line = target.splitlines()[0] if target.splitlines() else ""
        base_indent = first_target_line[: len(first_target_line) - len(first_target_line.lstrip())]
        fixed_lines = fixed_snippet.replace("\r\n", "\n").splitlines()
        if base_indent and fixed_lines and not fixed_lines[0].startswith((" ", "\t")):
            fixed_snippet = "\n".join((base_indent + ln if ln.strip() else ln) for ln in fixed_lines)

    updated = work_source.replace(target, fixed_snippet.replace("\r\n", "\n"), 1)
    ok, err = validate_syntax(updated, file_path)
    if not ok:
        return PatchApplyResult(
            applied=False,
            file_path=file_path,
            updated_content=source_code,
            syntax_valid=False,
            error=err,
        )

    diff = build_unified_diff(work_source, updated, file_path)
    return PatchApplyResult(
        applied=True,
        file_path=file_path,
        updated_content=updated,
        unified_diff=diff,
        syntax_valid=True,
    )
