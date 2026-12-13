"""CLI entry point for local PR reviews and automated GitHub Actions PR workflows."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from pr_reviewer.clients import DEFAULT_MODEL, build_chat_client
from pr_reviewer.middleware import SpendLedger
from pr_reviewer.reporting import render_markdown, to_sarif
from pr_reviewer.schemas import Severity
from pr_reviewer.search import build_retriever
from pr_reviewer.workflow import ReviewMode, run_review


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Microsoft Agent Framework multi-agent PR review with Azure AI Search."
    )
    parser.add_argument("--diff-file", type=Path, required=True, help="Unified diff file path.")
    parser.add_argument("--pr-title", default="", help="Pull request title.")
    parser.add_argument("--pr-description", default="", help="Pull request description.")
    parser.add_argument(
        "--mode",
        choices=("static-only", "single-agent", "multi-agent-no-rag", "multi-agent-rag"),
        default="multi-agent-rag",
    )
    parser.add_argument(
        "--provider",
        choices=("anthropic", "azure-foundry"),
        default="anthropic",
        help="Model runtime provider.",
    )
    parser.add_argument("--model", default=DEFAULT_MODEL, help="Model or Foundry deployment name.")
    parser.add_argument(
        "--search-backend",
        choices=("auto", "local", "azure"),
        default="auto",
        help="Policy search backend (uses Azure AI Search if AZURE_SEARCH_ENDPOINT is set).",
    )
    parser.add_argument(
        "--caller-groups",
        default="all,platform-eng",
        help="Comma-separated ACL groups for pre-filtered policy retrieval.",
    )
    parser.add_argument("--max-spend", type=float, default=0.50, help="Hard per-PR spend cap USD.")
    parser.add_argument("--markdown-out", type=Path, help="Optional path for PR Markdown comment.")
    parser.add_argument("--sarif-out", type=Path, help="Optional path for SARIF 2.1.0 report.")
    parser.add_argument("--json-out", type=Path, help="Optional path for full JSON report + spans.")
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low"),
        default=None,
        help="Exit non-zero if any grounded finding meets or exceeds this severity.",
    )
    return parser.parse_args(argv)


async def _run(args: argparse.Namespace) -> int:
    diff_text = args.diff_file.read_text(encoding="utf-8")
    ledger = SpendLedger(max_cost_usd=args.max_spend)
    mode: ReviewMode = args.mode
    client = (
        None
        if mode == "static-only"
        else build_chat_client(provider=args.provider, model=args.model, ledger=ledger)
    )
    retriever = build_retriever(backend=args.search_backend)
    groups = [g.strip() for g in args.caller_groups.split(",") if g.strip()]

    report, telemetry = await run_review(
        diff_text,
        pr_title=args.pr_title,
        pr_description=args.pr_description,
        mode=mode,
        client=client,
        retriever=retriever,
        caller_groups=groups,
        ledger=ledger,
    )

    md = render_markdown(report)
    if args.markdown_out:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(md, encoding="utf-8")
    else:
        print(md)

    if args.sarif_out:
        args.sarif_out.parent.mkdir(parents=True, exist_ok=True)
        args.sarif_out.write_text(json.dumps(to_sarif(report), indent=2), encoding="utf-8")

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = {"report": report.model_dump(mode="json"), "otel_spans": telemetry.summary()}
        args.json_out.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    fail_on = Severity(args.fail_on) if args.fail_on else None
    if report.has_blocking_severity(fail_on):
        return 2
    return 0


def main(argv: list[str] | None = None) -> None:
    sys.exit(asyncio.run(_run(parse_args(argv))))


if __name__ == "__main__":
    main()
