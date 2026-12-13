"""PR Markdown comment and SARIF 2.1.0 report renderers for GitHub Actions integration."""

from __future__ import annotations

from typing import Any

from pr_reviewer.schemas import ReviewReport, Severity

COMMENT_MARKER = "<!-- foundry-pr-review-agents -->"

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


def render_markdown(report: ReviewReport) -> str:
    """Render an idempotent GitHub Pull Request review comment in Markdown."""
    lines = [
        COMMENT_MARKER,
        f"## Automated PR Architecture Review (`{report.config_name}`)",
        "",
    ]
    if not report.findings:
        lines.append("No high-confidence security, reliability, or cloud-cost issues found.")
    else:
        lines.extend(
            [
                f"Found **{len(report.findings)}** grounded issue(s):",
                "",
                "| Severity | Rule | Location | Issue |",
                "|---|---|---|---|",
            ]
        )
        for f in report.findings:
            lines.append(
                f"| `{f.severity.value.upper()}` | `{f.rule_id}` | "
                f"`{f.file_path}:{f.line}` | **{f.title}** — {f.explanation} "
                f"*Fix:* {f.recommendation} |"
            )

    policies = ", ".join(report.retrieved_policy_ids) if report.retrieved_policy_ids else "none"
    lines.extend(
        [
            "",
            "<details>",
            "<summary>Review telemetry &amp; grounding metadata</summary>",
            "",
            f"- **Scoped standards retrieved (AI Search):** `{policies}`",
            f"- **Rejected ungrounded line citations:** `{report.rejected_ungrounded}`",
            f"- **Rejected unretrieved policy citations:** `{report.rejected_bad_policy}`",
            f"- **Tokens:** `{report.total_input_tokens}` in / `{report.total_output_tokens}` out",
            f"- **Cost:** `${report.total_cost_usd:.5f}`"
            f" · **Latency:** `{report.total_latency_ms} ms`",
            "</details>",
        ]
    )
    return "\n".join(lines)


def to_sarif(report: ReviewReport) -> dict[str, Any]:
    """Export grounded findings to SARIF 2.1.0 for GitHub Code Scanning."""
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "defaultConfiguration": {"level": _SARIF_LEVEL[f.severity]},
                "properties": {"category": f.category, "severity": f.severity.value},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {
                    "text": f"{f.title}: {f.explanation} Recommendation: {f.recommendation}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "foundry-pr-review-agents",
                        "version": "0.1.0",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
