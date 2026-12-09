"""
diff_builder.py
---------------
Generates standard unified git diff patches from original source code and
remediated code blocks extracted from agent reports.
"""

import difflib
import os
import re
from typing import List, Optional


_CODE_BLOCK_RE = re.compile(r"```[a-zA-Z0-9_+-]*\n([\s\S]*?)```")


def extract_code_blocks(markdown_text: str) -> List[str]:
    """Extracts fenced code blocks from a markdown report."""
    if not markdown_text:
        return []
    return [m.group(1).strip("\n") for m in _CODE_BLOCK_RE.finditer(markdown_text) if m.group(1).strip()]


def build_unified_diff(
    original_code: str,
    revised_code: str,
    file_path: str,
    repo_root: Optional[str] = None,
) -> str:
    """Produces a standard unified git diff between original_code and revised_code."""
    if not revised_code or original_code.strip() == revised_code.strip():
        return ""

    if repo_root and os.path.isabs(file_path):
        try:
            rel = os.path.relpath(file_path, repo_root)
        except ValueError:
            rel = os.path.basename(file_path)
    else:
        rel = os.path.basename(file_path)

    rel_posix = rel.replace("\\", "/")
    orig_lines = original_code.splitlines(keepends=True)
    rev_lines = revised_code.splitlines(keepends=True)

    diff_lines = list(
        difflib.unified_diff(
            orig_lines,
            rev_lines,
            fromfile=f"a/{rel_posix}",
            tofile=f"b/{rel_posix}",
            lineterm="\n",
        )
    )
    if not diff_lines:
        return ""
    header = f"diff --git a/{rel_posix} b/{rel_posix}\n"
    return header + "".join(diff_lines)
