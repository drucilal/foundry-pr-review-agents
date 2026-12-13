"""Fast $0 deterministic static pre-scanner for high-confidence PR defects."""

from __future__ import annotations

import re

from pr_reviewer.schemas import Category, DiffFile, ParsedDiff, ReviewFinding, Severity

_RULES: list[tuple[str, Category, Severity, set[str], re.Pattern[str], str, str, str]] = [
    (
        "STATIC-SECRET",
        "security",
        Severity.CRITICAL,
        {"python", "terraform", "bicep", "docker", "github-actions", "yaml", "other"},
        re.compile(
            r"(sk_live_[A-Za-z0-9]{12,}|sk-ant-[A-Za-z0-9\-_]{16,}|AKIA[0-9A-Z]{16}|"
            r"(?:api_key|secret_key|password|db_password)\s*[:=]\s*['\"][^'\"$\{]{8,}['\"])",
            re.IGNORECASE,
        ),
        "Hardcoded secret or credential in diff",
        "A literal credential or API key appears in added lines, violating SEC-003.",
        "Remove the literal secret immediately, rotate it if real, and inject via Key Vault, "
        "Secrets Manager, or Managed Identity.",
    ),
    (
        "STATIC-PUBLIC-DB",
        "security",
        Severity.CRITICAL,
        {"terraform", "bicep"},
        re.compile(
            r"(publicly_accessible\s*=\s*true|publicNetworkAccess\s*:\s*['\"]Enabled['\"]|"
            r"cidr_blocks\s*=\s*\[\s*['\"]0\.0\.0\.0/0['\"]\s*\])",
            re.IGNORECASE,
        ),
        "Public network exposure on cloud infrastructure",
        "Added IaC enables public access or 0.0.0.0/0 exposure, violating SEC-002.",
        "Restrict network access to private subnets/endpoints and explicit app security groups.",
    ),
    (
        "STATIC-WILDCARD-IAM",
        "security",
        Severity.CRITICAL,
        {"terraform", "bicep"},
        re.compile(
            r"(actions\s*=\s*\[\s*['\"]\*['\"]\s*\]|['\"]Action['\"]\s*:\s*['\"]\*['\"]|"
            r"roleDefinitionId.*8e3af657-a8ff-443c-a75c-2fe8c4bcb635)",
            re.IGNORECASE,
        ),
        "Overly permissive wildcard IAM or Owner role assignment",
        "Added IaC grants wildcard '*' permissions or Azure Owner role, violating SEC-001.",
        "Scope IAM actions and role definitions to the minimum required operations and targets.",
    ),
    (
        "STATIC-TLS-DISABLED",
        "security",
        Severity.CRITICAL,
        {"python"},
        re.compile(r"\bverify\s*=\s*False\b"),
        "TLS certificate verification disabled",
        "Outbound HTTP call sets verify=False, exposing traffic to MITM attacks (SEC-005).",
        "Remove verify=False and trust the proper CA bundle instead.",
    ),
    (
        "STATIC-SHELL-TRUE",
        "security",
        Severity.CRITICAL,
        {"python"},
        re.compile(r"\bshell\s*=\s*True\b"),
        "Subprocess invoked with shell=True",
        "Executing commands with shell=True enables command injection if inputs vary (SEC-005).",
        "Pass an argument list with shell=False.",
    ),
    (
        "STATIC-BARE-EXCEPT",
        "reliability",
        Severity.HIGH,
        {"python"},
        re.compile(r"^\s*except\s*:\s*(?:pass)?\s*$"),
        "Bare except swallows all errors silently",
        "Bare 'except:' catches SystemExit/KeyboardInterrupt and hides failures (REL-003).",
        "Catch specific transient exception types and log structured error context.",
    ),
    (
        "STATIC-DOCKER-ROOT",
        "security",
        Severity.HIGH,
        {"docker"},
        re.compile(r"^\s*USER\s+root\s*$", re.IGNORECASE),
        "Container explicitly runs as root",
        "Running containers as root widens container-escape blast radius (SEC-004).",
        "Create an unprivileged user and switch to it via 'USER app'.",
    ),
    (
        "STATIC-GHA-WRITE-ALL",
        "security",
        Severity.HIGH,
        {"github-actions"},
        re.compile(r"^\s*permissions\s*:\s*write-all\s*$", re.IGNORECASE),
        "GitHub Actions workflow requests write-all permissions",
        "Broad workflow token permissions violate least privilege (SEC-006).",
        "Declare explicit minimal permissions (e.g., contents: read, pull-requests: write).",
    ),
]


def _scan_file(diff_file: DiffFile) -> list[ReviewFinding]:
    findings: list[ReviewFinding] = []
    for line_no, text in sorted(diff_file.added_lines.items()):
        # Skip pure comments
        stripped = text.strip()
        if stripped.startswith(("#", "//")):
            continue
        for rule_id, category, severity, stacks, pattern, title, explanation, rec in _RULES:
            if diff_file.stack not in stacks:
                continue
            # Ignore 0.0.0.0/0 on HTTPS port 443 egress lines in Terraform
            if rule_id == "STATIC-PUBLIC-DB" and "0.0.0.0/0" in text:
                if (
                    "443" in diff_file.raw_hunks
                    and "egress" in diff_file.raw_hunks
                    and "5432" not in diff_file.raw_hunks
                ):
                    continue
            if pattern.search(text):
                findings.append(
                    ReviewFinding(
                        rule_id=rule_id,
                        category=category,
                        severity=severity,
                        file_path=diff_file.path,
                        line=line_no,
                        title=title,
                        explanation=explanation,
                        recommendation=rec,
                        source="static-prescan",
                    )
                )
    return findings


def run_static_prescan(parsed_diff: ParsedDiff) -> list[ReviewFinding]:
    """Run deterministic $0 static checks across all added lines in the diff."""
    findings: list[ReviewFinding] = []
    for diff_file in parsed_diff.files:
        findings.extend(_scan_file(diff_file))
    return findings
