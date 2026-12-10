import hashlib
import re
from typing import List, Tuple
from engine.core.models import AuditFinding, FindingCategory, Severity

SECRET_PATTERNS: List[Tuple[str, str, re.Pattern[str]]] = [
    ("AWS Access Key", "CWE-798", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", "CWE-798", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("Google / Gemini API Key", "CWE-798", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("OpenAI / Stripe Key", "CWE-798", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("Private Key Header", "CWE-321", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]


def scan_secrets(file_path: str, source_code: str) -> List[AuditFinding]:
    """Deterministically scans source text for hardcoded credentials and keys."""
    findings: List[AuditFinding] = []
    if not source_code:
        return findings

    for line_no, line in enumerate(source_code.splitlines(), start=1):
        for title, cwe_id, pattern in SECRET_PATTERNS:
            if pattern.search(line):
                fid = hashlib.sha1(f"{file_path}:{line_no}:{title}".encode()).hexdigest()[:12]
                findings.append(
                    AuditFinding(
                        id=f"sec-{fid}",
                        file_path=file_path,
                        line_start=line_no,
                        line_end=line_no,
                        category=FindingCategory.SECRET,
                        severity=Severity.CRITICAL,
                        cwe_id=cwe_id,
                        title=f"Hardcoded {title}",
                        description=f"Detected potential {title} on line {line_no}. Move secrets to environment variables.",
                        original_snippet=line.strip(),
                    )
                )
    return findings
