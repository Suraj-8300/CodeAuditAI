import ast
import hashlib
import os
import re
from typing import Any, Dict, List, Optional

from engine.core.models import AuditFinding, FindingCategory, Severity

SENSITIVE_SINKS = {
    "eval", "exec", "compile", "pickle.loads", "pickle.load",
    "yaml.load", "marshal.loads", "subprocess.run", "subprocess.Popen",
    "subprocess.call", "os.system", "os.popen", "cursor.execute",
    "conn.execute", "session.execute", "sqlite3.connect", "open",
}

DANGEROUS_CALL_RULES = {
    "eval": ("CWE-95", Severity.CRITICAL, "Dangerous eval() call", "Avoid eval(); use ast.literal_eval() or explicit parsing."),
    "exec": ("CWE-95", Severity.CRITICAL, "Dangerous exec() call", "Avoid dynamic code execution via exec()."),
    "os.system": ("CWE-78", Severity.CRITICAL, "OS command injection risk (os.system)", "Use subprocess.run([...], shell=False) instead of os.system()."),
    "os.popen": ("CWE-78", Severity.CRITICAL, "OS command injection risk (os.popen)", "Use subprocess.run([...], shell=False) instead of os.popen()."),
    "pickle.loads": ("CWE-502", Severity.CRITICAL, "Insecure deserialization (pickle.loads)", "Never unpickle untrusted data; use JSON instead."),
    "pickle.load": ("CWE-502", Severity.CRITICAL, "Insecure deserialization (pickle.load)", "Never unpickle untrusted data; use JSON instead."),
    "yaml.load": ("CWE-502", Severity.WARNING, "Unsafe yaml.load() without SafeLoader", "Use yaml.safe_load() instead of yaml.load()."),
}


def detect_language(file_path: str) -> str:
    ext_map = {
        ".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript",
        ".ts": "TypeScript", ".tsx": "TypeScript", ".go": "Go",
        ".rs": "Rust", ".java": "Java", ".c": "C", ".cpp": "C++",
        ".html": "HTML", ".css": "CSS", ".sql": "SQL", ".sh": "Shell",
    }
    _, ext = os.path.splitext(file_path.lower())
    return ext_map.get(ext, "Text")


def _get_call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
        return f"{node.func.value.id}.{node.func.attr}"
    return ""


def analyze_python_ast(file_path: str, source_code: str) -> Dict[str, Any]:
    """Extracts Python AST skeleton, sinks, and deterministic security findings."""
    findings: List[AuditFinding] = []
    sinks: List[str] = []
    skeleton_lines: List[str] = []
    lines = source_code.splitlines()

    try:
        tree = ast.parse(source_code)
    except SyntaxError as e:
        return {
            "syntax_valid": False,
            "syntax_error": f"SyntaxError at line {e.lineno}: {e.msg}",
            "sinks": [],
            "skeleton": "",
            "findings": [],
        }

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = [a.arg for a in node.args.args]
            skeleton_lines.append(f"def {node.name}({', '.join(args)}) [L{node.lineno}]")
        elif isinstance(node, ast.ClassDef):
            skeleton_lines.append(f"class {node.name} [L{node.lineno}]")
        elif isinstance(node, ast.Call):
            cname = _get_call_name(node)
            if cname in SENSITIVE_SINKS:
                sinks.append(cname)
            if cname in DANGEROUS_CALL_RULES:
                cwe, sev, title, desc = DANGEROUS_CALL_RULES[cname]
                line_no = getattr(node, "lineno", 1)
                orig = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else cname
                fid = hashlib.sha1(f"{file_path}:{line_no}:{cname}".encode()).hexdigest()[:12]
                if cname == "yaml.load":
                    fixed = re.sub(r"\byaml\.load\b", "yaml.safe_load", orig, count=1)
                elif cname == "eval":
                    fixed = re.sub(r"\beval\s*\(", "ast.literal_eval(", orig, count=1)
                else:
                    fixed = ""
                findings.append(
                    AuditFinding(
                        id=f"ast-{fid}",
                        file_path=file_path,
                        line_start=line_no,
                        line_end=line_no,
                        category=FindingCategory.SECURITY,
                        severity=sev,
                        cwe_id=cwe,
                        title=title,
                        description=desc,
                        original_snippet=orig,
                        fixed_snippet=fixed,
                    )
                )
            elif cname in ("subprocess.run", "subprocess.Popen", "subprocess.call"):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        line_no = getattr(node, "lineno", 1)
                        orig = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else cname
                        fid = hashlib.sha1(f"{file_path}:{line_no}:shell_true".encode()).hexdigest()[:12]
                        findings.append(
                            AuditFinding(
                                id=f"ast-{fid}",
                                file_path=file_path,
                                line_start=line_no,
                                line_end=line_no,
                                category=FindingCategory.SECURITY,
                                severity=Severity.CRITICAL,
                                cwe_id="CWE-78",
                                title=f"Command injection risk ({cname} with shell=True)",
                                description="Pass an argument list with shell=False instead of shell=True.",
                                original_snippet=orig,
                            )
                        )

    return {
        "syntax_valid": True,
        "syntax_error": None,
        "sinks": sorted(set(sinks)),
        "skeleton": "\n".join(skeleton_lines[:60]),
        "findings": findings,
    }


def analyze_polyglot_patterns(file_path: str, source_code: str) -> Dict[str, Any]:
    """Lightweight deterministic security scan for JS/TS/SQL/Go/etc."""
    findings: List[AuditFinding] = []
    lines = source_code.splitlines()
    patterns = [
        (re.compile(r"\beval\s*\("), "CWE-95", Severity.CRITICAL, "Dangerous eval() usage", "Avoid eval(); use safe JSON or explicit parsing."),
        (re.compile(r"\.innerHTML\s*="), "CWE-79", Severity.WARNING, "Potential DOM XSS via innerHTML", "Use textContent or sanitize HTML before assigning innerHTML."),
        (re.compile(r"dangerouslySetInnerHTML"), "CWE-79", Severity.WARNING, "Potential XSS via dangerouslySetInnerHTML", "Sanitize HTML with DOMPurify before rendering."),
    ]
    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith(("//", "/*", "*")):
            continue
        for pat, cwe, sev, title, desc in patterns:
            if pat.search(line):
                # Skip safe innerHTML clears (e.g. el.innerHTML = "") or already-sanitized assignments
                if "innerHTML" in title:
                    if re.search(r"\.innerHTML\s*=\s*(['\"])\1\s*;?", line) or "DOMPurify.sanitize" in line:
                        continue
                fixed = ""
                if "innerHTML" in title and ".innerHTML" in line:
                    # If assigning HTML markup, wrap RHS with DOMPurify.sanitize; otherwise use .textContent
                    if "<" in line and ">" in line:
                        fixed = re.sub(r"(\.innerHTML\s*=\s*)(.+?)(;?)$", r"\1DOMPurify.sanitize(\2)\3", stripped, count=1)
                    else:
                        fixed = stripped.replace(".innerHTML", ".textContent", 1)
                fid = hashlib.sha1(f"{file_path}:{line_no}:{title}".encode()).hexdigest()[:12]
                findings.append(
                    AuditFinding(
                        id=f"pat-{fid}",
                        file_path=file_path,
                        line_start=line_no,
                        line_end=line_no,
                        category=FindingCategory.SECURITY,
                        severity=sev,
                        cwe_id=cwe,
                        title=title,
                        description=desc,
                        original_snippet=stripped,
                        fixed_snippet=fixed,
                    )
                )
    return {
        "syntax_valid": True,
        "syntax_error": None,
        "sinks": [],
        "skeleton": "",
        "findings": findings,
    }


def analyze_code_deterministic(file_path: str, source_code: str) -> Dict[str, Any]:
    lang = detect_language(file_path)
    if lang == "Python":
        res = analyze_python_ast(file_path, source_code)
    else:
        res = analyze_polyglot_patterns(file_path, source_code)
    res["language"] = lang
    return res
