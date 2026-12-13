"""Typed schemas, unified diff parsing and deterministic line-citation grounding."""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


Category = Literal["security", "reliability", "cost"]


class DiffLine(BaseModel):
    line_no: int
    kind: Literal["add", "context"]
    content: str


class DiffFile(BaseModel):
    path: str
    stack: str
    added_lines: dict[int, str] = Field(default_factory=dict)
    context_lines: dict[int, str] = Field(default_factory=dict)
    raw_hunks: str = ""

    @property
    def valid_lines(self) -> set[int]:
        return set(self.added_lines.keys()) | set(self.context_lines.keys())


class ParsedDiff(BaseModel):
    pr_title: str = ""
    pr_description: str = ""
    files: list[DiffFile] = Field(default_factory=list)

    @property
    def stacks(self) -> list[str]:
        return sorted({f.stack for f in self.files if f.stack != "other"})

    def file_map(self) -> dict[str, DiffFile]:
        return {f.path: f for f in self.files}

    def format_numbered(self) -> str:
        """Render the diff with explicit new-file line numbers for grounded citations."""
        parts: list[str] = []
        if self.pr_title:
            parts.append(f"PR Title: {self.pr_title}")
        if self.pr_description:
            parts.append(f"PR Description: {self.pr_description}")
        for diff_file in self.files:
            parts.append(f"\n=== FILE: {diff_file.path} (stack={diff_file.stack}) ===")
            all_lines = sorted(
                [(ln, "+", txt) for ln, txt in diff_file.added_lines.items()]
                + [(ln, " ", txt) for ln, txt in diff_file.context_lines.items()],
                key=lambda item: item[0],
            )
            for ln, prefix, txt in all_lines:
                parts.append(f"{ln:4d} {prefix} {txt}")
        return "\n".join(parts)


def detect_stack(path: str) -> str:
    lower = path.lower()
    if lower.endswith((".tf", ".tfvars")):
        return "terraform"
    if lower.endswith((".bicep", ".bicepparam")):
        return "bicep"
    if lower.endswith("dockerfile") or "/dockerfile." in lower or lower.startswith("dockerfile."):
        return "docker"
    if lower.endswith(".py"):
        return "python"
    if ".github/workflows/" in lower and lower.endswith((".yml", ".yaml")):
        return "github-actions"
    if lower.endswith((".yml", ".yaml")):
        return "yaml"
    return "other"


_DIFF_HEADER = re.compile(r"^\+\+\+\s+(?:b/)?(.+?)\s*$")
_HUNK_HEADER = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@")


def parse_diff(diff_text: str, *, pr_title: str = "", pr_description: str = "") -> ParsedDiff:
    """Parse a standard unified diff into indexed files with exact new-side line numbers."""
    files: list[DiffFile] = []
    current: DiffFile | None = None
    hunk_lines: list[str] = []
    new_line = 0

    def _flush() -> None:
        nonlocal current, hunk_lines
        if current is not None:
            current.raw_hunks = "\n".join(hunk_lines)
            files.append(current)
            current = None
            hunk_lines = []

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            _flush()
            continue
        if raw_line.startswith("--- "):
            continue
        m_header = _DIFF_HEADER.match(raw_line)
        if m_header:
            path = m_header.group(1)
            if path == "/dev/null":
                _flush()
                continue
            _flush()
            current = DiffFile(path=path, stack=detect_stack(path))
            continue
        if current is None:
            continue
        m_hunk = _HUNK_HEADER.match(raw_line)
        if m_hunk:
            new_line = int(m_hunk.group(1))
            hunk_lines.append(raw_line)
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            current.added_lines[new_line] = raw_line[1:]
            hunk_lines.append(raw_line)
            new_line += 1
        elif raw_line.startswith("-") and not raw_line.startswith("---"):
            hunk_lines.append(raw_line)
        elif raw_line.startswith(" "):
            current.context_lines[new_line] = raw_line[1:]
            hunk_lines.append(raw_line)
            new_line += 1

    _flush()
    return ParsedDiff(pr_title=pr_title, pr_description=pr_description, files=files)


class PolicyDocument(BaseModel):
    id: str
    title: str
    category: Category
    applies_to: list[str]
    allowed_groups: list[str] = Field(default_factory=lambda: ["all"])
    severity: Severity = Severity.HIGH
    content: str


class ReviewFinding(BaseModel):
    rule_id: str = Field(
        description="Standard ID (e.g. SEC-001) or static rule ID (e.g. STATIC-SECRET)."
    )
    category: Category
    severity: Severity
    file_path: str = Field(description="Exact file path from the PR diff.")
    line: int = Field(ge=1, description="Exact line number present in the PR diff.")
    title: str
    explanation: str
    recommendation: str
    source: str = "agent"


class SpecialistOutput(BaseModel):
    """Structured output contract returned by each specialist agent."""

    findings: list[ReviewFinding] = Field(default_factory=list)
    summary: str = ""


class AgentCallMetric(BaseModel):
    agent_name: str
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    cost_usd: float = 0.0
    latency_ms: int = 0
    retrieved_policy_ids: list[str] = Field(default_factory=list)


class ReviewReport(BaseModel):
    pr_title: str = ""
    config_name: str = "multi-agent-rag"
    findings: list[ReviewFinding] = Field(default_factory=list)
    rejected_ungrounded: int = 0
    rejected_bad_policy: int = 0
    retrieved_policy_ids: list[str] = Field(default_factory=list)
    metrics: list[AgentCallMetric] = Field(default_factory=list)
    total_input_tokens: int = 0
    total_output_tokens: int = 0
    total_cost_usd: float = 0.0
    total_latency_ms: int = 0

    def has_blocking_severity(self, fail_on: Severity | None) -> bool:
        if fail_on is None:
            return False
        order = {Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}
        threshold = order[fail_on]
        return any(order[f.severity] >= threshold for f in self.findings)


def filter_grounded_findings(
    findings: list[ReviewFinding],
    parsed_diff: ParsedDiff,
    *,
    allowed_policy_ids: set[str] | None = None,
) -> tuple[list[ReviewFinding], int, int]:
    """Deterministically reject findings citing non-existent files/lines or unretrieved policies."""
    files = parsed_diff.file_map()
    kept: list[ReviewFinding] = []
    rejected_ungrounded = 0
    rejected_bad_policy = 0

    for finding in findings:
        diff_file = files.get(finding.file_path)
        if diff_file is None:
            rejected_ungrounded += 1
            continue
        valid = diff_file.valid_lines
        # Allow a +/- 2 line tolerance within the changed hunk so minor line offsets still ground
        if finding.line not in valid and not any(abs(finding.line - ln) <= 2 for ln in valid):
            rejected_ungrounded += 1
            continue
        if (
            allowed_policy_ids is not None
            and not finding.rule_id.startswith("STATIC-")
            and finding.rule_id not in allowed_policy_ids
        ):
            rejected_bad_policy += 1
            continue
        kept.append(finding)

    return kept, rejected_ungrounded, rejected_bad_policy
