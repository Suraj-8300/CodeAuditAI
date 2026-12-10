"""
ast_analyzer.py
---------------
AST-aware structural parser, skeletonizer, and deterministic pre-pass analyzer.
Supports full Python `ast` analysis (functions, classes, methods, decorators,
imports, call sites, entry points, and static security/syntax checks) as well
as regex-based structural extraction for polyglot languages (JS/TS, Go, Java,
C/C++, Rust, PHP, Ruby).
"""

import ast
import os
import re
from typing import Dict, List, Any, Optional


# Sensitive sink patterns for taint-flow & deterministic pre-pass detection
SENSITIVE_SINKS = {
    "eval", "exec", "compile", "pickle.loads", "pickle.load",
    "yaml.load", "marshal.loads", "subprocess.run", "subprocess.Popen",
    "subprocess.call", "os.system", "os.popen", "cursor.execute",
    "conn.execute", "session.execute", "sqlite3.connect", "open",
    "requests.get", "requests.post", "httpx.get", "urllib.request.urlopen",
}

ENTRY_POINT_DECORATORS = {
    "get", "post", "put", "delete", "patch", "route", "websocket",
    "api_route", "command", "app.get", "app.post", "router.get", "router.post",
}


class ASTAnalyzer:
    """Extracts AST symbols, compressed skeletons, imports, call sites, and deterministic pre-pass findings."""

    @staticmethod
    def analyze_file(file_path: str, source_code: Optional[str] = None) -> Dict[str, Any]:
        """Analyzes a source file and returns symbols, skeleton, imports, calls, entry_points, and static_findings."""
        if not file_path or "\x00" in file_path:
            return ASTAnalyzer._empty_result()

        safe_path = os.path.realpath(os.path.abspath(file_path))
        if source_code is None:
            if not os.path.isfile(safe_path):
                return ASTAnalyzer._empty_result()
            try:
                with open(safe_path, "r", encoding="utf-8", errors="ignore") as f:
                    source_code = f.read()
            except OSError:
                return ASTAnalyzer._empty_result()

        _, ext = os.path.splitext(safe_path)
        ext = ext.lower()

        if ext == ".py":
            return ASTAnalyzer._analyze_python(safe_path, source_code)
        return ASTAnalyzer._analyze_polyglot(safe_path, source_code, ext)

    @staticmethod
    def _empty_result() -> Dict[str, Any]:
        return {
            "symbols": [],
            "skeleton": "",
            "imports": [],
            "calls": [],
            "entry_points": [],
            "sinks": [],
            "static_findings": [],
            "syntax_valid": True,
            "syntax_error": None,
        }

    @staticmethod
    def _analyze_python(file_path: str, source_code: str) -> Dict[str, Any]:
        result = ASTAnalyzer._empty_result()
        try:
            tree = ast.parse(source_code, filename=file_path)
        except SyntaxError as exc:
            result["syntax_valid"] = False
            result["syntax_error"] = f"Line {exc.lineno}: {exc.msg}"
            result["skeleton"] = f"# [SyntaxError at line {exc.lineno}: {exc.msg}]"
            return result

        symbols: List[Dict[str, Any]] = []
        imports: List[str] = []
        calls: List[str] = []
        entry_points: List[str] = []
        sinks: List[str] = []
        static_findings: List[Dict[str, Any]] = []
        skeleton_lines: List[str] = []

        # Collect imports
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.append(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.append(node.module)

        # Top-level symbols & skeleton
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                sym, skel = ASTAnalyzer._extract_py_func(node, prefix="")
                symbols.append(sym)
                skeleton_lines.append(skel)
                if sym["is_entry_point"]:
                    entry_points.append(sym["name"])
            elif isinstance(node, ast.ClassDef):
                class_doc = ast.get_docstring(node) or ""
                bases = [ASTAnalyzer._unparse_safe(b) for b in node.bases]
                base_str = f"({', '.join(bases)})" if bases else ""
                symbols.append({
                    "name": node.name,
                    "symbol_type": "class",
                    "signature": f"class {node.name}{base_str}:",
                    "start_line": node.lineno,
                    "end_line": getattr(node, "end_lineno", node.lineno),
                    "docstring": class_doc.split("\n")[0][:120] if class_doc else "",
                    "is_entry_point": False,
                })
                skeleton_lines.append(f"class {node.name}{base_str}:")
                if class_doc:
                    skeleton_lines.append(f'    """{class_doc.splitlines()[0][:100]}"""')
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        msym, mskel = ASTAnalyzer._extract_py_func(item, prefix=f"{node.name}.", indent="    ")
                        symbols.append(msym)
                        skeleton_lines.append(mskel)
                        if msym["is_entry_point"]:
                            entry_points.append(msym["name"])

        # Call sites & deterministic AST security pre-pass
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                call_name = ASTAnalyzer._get_call_name(node.func)
                if call_name:
                    calls.append(call_name)
                    if call_name in SENSITIVE_SINKS or any(call_name.endswith("." + s) for s in ("execute", "system", "popen", "loads")):
                        sinks.append(call_name)
                    ASTAnalyzer._check_py_call_security(node, call_name, static_findings)

        result["symbols"] = symbols
        result["skeleton"] = "\n".join(skeleton_lines)
        result["imports"] = sorted(set(imports))
        result["calls"] = sorted(set(calls))
        result["entry_points"] = sorted(set(entry_points))
        result["sinks"] = sorted(set(sinks))
        result["static_findings"] = static_findings
        return result

    @staticmethod
    def _extract_py_func(node: ast.AST, prefix: str = "", indent: str = "") -> tuple:
        assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        is_async = isinstance(node, ast.AsyncFunctionDef)
        async_kw = "async " if is_async else ""
        args_list = [a.arg for a in node.args.args]
        ret = f" -> {ASTAnalyzer._unparse_safe(node.returns)}" if node.returns else ""
        sig = f"{async_kw}def {node.name}({', '.join(args_list)}){ret}:"

        decorators = [ASTAnalyzer._unparse_safe(d) for d in node.decorator_list]
        is_entry = any(
            any(ep in dec.lower() for ep in ENTRY_POINT_DECORATORS)
            for dec in decorators
        ) or node.name in ("main", "handler", "lambda_handler")

        doc = ast.get_docstring(node) or ""
        first_doc = doc.splitlines()[0][:100] if doc else ""

        skel_parts = []
        for dec in decorators:
            skel_parts.append(f"{indent}@{dec}")
        skel_parts.append(f"{indent}{sig}")
        if first_doc:
            skel_parts.append(f'{indent}    """{first_doc}"""')
        skel_parts.append(f"{indent}    ...")

        sym = {
            "name": f"{prefix}{node.name}",
            "symbol_type": "route" if is_entry and decorators else "function",
            "signature": sig,
            "start_line": node.lineno,
            "end_line": getattr(node, "end_lineno", node.lineno),
            "docstring": first_doc,
            "is_entry_point": is_entry,
        }
        return sym, "\n".join(skel_parts)

    @staticmethod
    def _check_py_call_security(node: ast.Call, call_name: str, findings: List[Dict[str, Any]]) -> None:
        line = getattr(node, "lineno", 0)
        if call_name in ("eval", "exec"):
            findings.append({
                "cwe": "CWE-94",
                "severity": "CRITICAL",
                "line": line,
                "message": f"Dynamic code execution via `{call_name}()` detected by AST pre-pass.",
            })
        elif call_name in ("pickle.loads", "pickle.load", "marshal.loads"):
            findings.append({
                "cwe": "CWE-502",
                "severity": "CRITICAL",
                "line": line,
                "message": f"Insecure deserialization via `{call_name}()` detected by AST pre-pass.",
            })
        elif call_name in ("os.system", "os.popen"):
            findings.append({
                "cwe": "CWE-78",
                "severity": "CRITICAL",
                "line": line,
                "message": f"OS command execution via `{call_name}()` detected by AST pre-pass.",
            })
        elif call_name.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    findings.append({
                        "cwe": "CWE-78",
                        "severity": "CRITICAL",
                        "line": line,
                        "message": f"`{call_name}(..., shell=True)` allows shell injection.",
                    })
        elif call_name == "yaml.load":
            has_safe_loader = any(kw.arg == "Loader" for kw in node.keywords)
            if not has_safe_loader:
                findings.append({
                    "cwe": "CWE-502",
                    "severity": "WARNING",
                    "line": line,
                    "message": "`yaml.load()` without explicit `SafeLoader` can execute arbitrary Python objects.",
                })
        elif call_name.endswith(".execute") and node.args:
            arg0 = node.args[0]
            if isinstance(arg0, ast.JoinedStr) or (
                isinstance(arg0, ast.BinOp) and isinstance(arg0.op, (ast.Add, ast.Mod))
            ):
                findings.append({
                    "cwe": "CWE-89",
                    "severity": "CRITICAL",
                    "line": line,
                    "message": f"Potential SQL injection: dynamic string formatting passed to `{call_name}()`.",
                })

    @staticmethod
    def _get_call_name(func_node: ast.AST) -> str:
        if isinstance(func_node, ast.Name):
            return func_node.id
        if isinstance(func_node, ast.Attribute):
            parent = ASTAnalyzer._get_call_name(func_node.value)
            return f"{parent}.{func_node.attr}" if parent else func_node.attr
        return ""

    @staticmethod
    def _unparse_safe(node: Optional[ast.AST]) -> str:
        if node is None:
            return ""
        try:
            return ast.unparse(node)
        except Exception:
            return "..."

    @staticmethod
    def _analyze_polyglot(file_path: str, source_code: str, ext: str) -> Dict[str, Any]:
        """Regex-based structural extraction for non-Python files (JS/TS, Go, Java, C/C++, Rust, PHP)."""
        result = ASTAnalyzer._empty_result()
        symbols: List[Dict[str, Any]] = []
        imports: List[str] = []
        skeleton_lines: List[str] = []
        entry_points: List[str] = []

        lines = source_code.splitlines()
        func_pattern = re.compile(
            r"^\s*(?:export\s+)?(?:async\s+)?(?:function\s+([A-Za-z_]\w*)|"
            r"(?:public|private|protected|static|\s)*class\s+([A-Za-z_]\w*)|"
            r"func\s+(?:\([^)]*\)\s+)?([A-Za-z_]\w*)|"
            r"(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*))"
        )
        import_pattern = re.compile(
            r'^\s*(?:import\s+.*from\s+[\'"]([^\'"]+)[\'"]|require\([\'"]([^\'"]+)[\'"]\)|#include\s+[<"]([^>"]+)[>"])'
        )

        for idx, line in enumerate(lines, start=1):
            imp_m = import_pattern.match(line)
            if imp_m:
                mod = next((g for g in imp_m.groups() if g), None)
                if mod:
                    imports.append(mod)

            fn_m = func_pattern.match(line)
            if fn_m:
                name = next((g for g in fn_m.groups() if g), None)
                if name:
                    is_class = "class " in line
                    sym_type = "class" if is_class else "function"
                    sig = line.strip()[:120]
                    symbols.append({
                        "name": name,
                        "symbol_type": sym_type,
                        "signature": sig,
                        "start_line": idx,
                        "end_line": idx,
                        "docstring": "",
                        "is_entry_point": name in ("main", "handler"),
                    })
                    skeleton_lines.append(f"{sig} {{ ... }}")
                    if name in ("main", "handler"):
                        entry_points.append(name)

        result["symbols"] = symbols
        result["skeleton"] = "\n".join(skeleton_lines)
        result["imports"] = sorted(set(imports))
        result["entry_points"] = sorted(set(entry_points))
        return result

    @staticmethod
    def validate_code_syntax(code: str, file_path: str) -> tuple[bool, Optional[str]]:
        """Validates syntax of a proposed remediation code block (AST check for Python, brace balance for C-style)."""
        _, ext = os.path.splitext(file_path)
        ext = ext.lower()
        if ext == ".py":
            try:
                ast.parse(code)
                return True, None
            except SyntaxError as exc:
                return False, f"Python SyntaxError at line {exc.lineno}: {exc.msg}"
        if ext in {".js", ".ts", ".jsx", ".tsx", ".java", ".c", ".cpp", ".go", ".rs", ".php"}:
            opens = code.count("{")
            closes = code.count("}")
            if opens != closes:
                return False, f"Unbalanced braces detected ({{={opens}, }}={closes})"
        return True, None
