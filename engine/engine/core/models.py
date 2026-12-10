from enum import Enum
from typing import List, Optional
from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    WARNING = "WARNING"
    INFO = "INFO"


class FindingCategory(str, Enum):
    SECURITY = "security"
    PERFORMANCE = "performance"
    SECRET = "secret"


class AuditFinding(BaseModel):
    """Structured finding supporting PR-style inline diff review and one-click apply."""

    id: str
    file_path: str
    line_start: int = 1
    line_end: int = 1
    category: FindingCategory = FindingCategory.SECURITY
    severity: Severity = Severity.WARNING
    cwe_id: Optional[str] = None
    title: str
    description: str
    original_snippet: str = ""
    fixed_snippet: str = ""
    hunk_diff: str = ""
    syntax_valid: bool = True


class FileAuditResult(BaseModel):
    file_path: str
    language: str = "Unknown"
    importance: str = "Medium"
    overall_rating: str = "SAFE"
    findings: List[AuditFinding] = Field(default_factory=list)
    summary: str = ""
    markdown_report: str = ""
    blast_radius: str = ""
    llm_status: str = "ok"
    llm_error: Optional[str] = None


class PatchApplyResult(BaseModel):
    applied: bool
    file_path: str
    updated_content: str
    unified_diff: str = ""
    syntax_valid: bool = True
    error: Optional[str] = None
