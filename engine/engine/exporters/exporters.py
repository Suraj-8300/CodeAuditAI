import json
from typing import Any, Dict, List
from engine.core.models import FileAuditResult


def export_markdown(repo_name: str, results: List[FileAuditResult]) -> str:
    lines = [f"# CodeAuditAI Report — `{repo_name}`", ""]
    for res in results:
        lines.append(f"## `{res.file_path}` ({res.overall_rating})")
        lines.append(res.summary)
        lines.append("")
        for f in res.findings:
            cwe = f" ({f.cwe_id})" if f.cwe_id else ""
            lines.append(f"- **[{f.severity.value}]** {f.title}{cwe} (L{f.line_start}–L{f.line_end}): {f.description}")
            if f.hunk_diff:
                lines.append("```diff")
                lines.append(f.hunk_diff.rstrip())
                lines.append("```")
        lines.append("")
    return "\n".join(lines)


def export_sarif(results: List[FileAuditResult]) -> Dict[str, Any]:
    rules: Dict[str, Dict[str, Any]] = {}
    sarif_results: List[Dict[str, Any]] = []

    for res in results:
        for f in res.findings:
            rule_id = f.cwe_id or f.id
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "shortDescription": {"text": f.title},
                }
            level = "error" if f.severity.value == "CRITICAL" else "warning"
            sarif_results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f.description},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": res.file_path},
                        "region": {"startLine": max(1, f.line_start)},
                    }
                }],
            })

    return {
        "version": "2.1.0",
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "CodeAuditAI",
                    "version": "0.2.0",
                    "rules": list(rules.values()),
                }
            },
            "results": sarif_results,
        }],
    }
