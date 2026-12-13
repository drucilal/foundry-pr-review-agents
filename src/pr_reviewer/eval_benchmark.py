"""20-PR 4-way ablation benchmark runner and bootstrap CI scorer."""

from __future__ import annotations

import argparse
import asyncio
import json
import random
from dataclasses import dataclass
from pathlib import Path
from statistics import median
from typing import Any

import yaml

from pr_reviewer.clients import DEFAULT_MODEL, build_chat_client
from pr_reviewer.middleware import SpendLedger
from pr_reviewer.schemas import ReviewFinding, ReviewReport
from pr_reviewer.workflow import ReviewMode, run_review

CASES_PATH = Path(__file__).resolve().parents[2] / "evals" / "cases.yaml"
RESULTS_DIR = Path(__file__).resolve().parents[2] / "evals" / "results"


@dataclass(frozen=True)
class ExpectedDefect:
    file_path: str
    line_low: int
    line_high: int
    category: str
    accepted_rules: tuple[str, ...]


@dataclass(frozen=True)
class BenchmarkCase:
    id: str
    title: str
    clean: bool
    diff: str
    expected: tuple[ExpectedDefect, ...]


def load_cases(path: Path = CASES_PATH) -> list[BenchmarkCase]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    cases: list[BenchmarkCase] = []
    for item in raw["cases"]:
        expected = tuple(
            ExpectedDefect(
                file_path=e["file_path"],
                line_low=int(e["line_range"][0]),
                line_high=int(e["line_range"][1]),
                category=e["category"],
                accepted_rules=tuple(e["accepted_rules"]),
            )
            for e in item.get("expected", [])
        )
        cases.append(
            BenchmarkCase(
                id=item["id"],
                title=item["title"],
                clean=bool(item["clean"]),
                diff=item["diff"],
                expected=expected,
            )
        )
    return cases


def matches_expected(finding: ReviewFinding, expected: ExpectedDefect) -> bool:
    if finding.file_path != expected.file_path:
        return False
    if not (expected.line_low - 2 <= finding.line <= expected.line_high + 2):
        return False
    if finding.rule_id in expected.accepted_rules:
        return True
    # Also accept matching category on the exact defective file/line range (for no-RAG mode
    # where the agent hasn't seen our exact rule IDs, so comparisons stay fair!).
    return finding.category == expected.category


def score_case(case: BenchmarkCase, report: ReviewReport) -> dict[str, Any]:
    """Score one PR report against its ground-truth defects."""
    matched_expected: set[int] = set()
    matched_findings: set[int] = set()

    for ei, exp in enumerate(case.expected):
        for fi, finding in enumerate(report.findings):
            if fi in matched_findings:
                continue
            if matches_expected(finding, exp):
                matched_expected.add(ei)
                matched_findings.add(fi)
                break

    tp = len(matched_expected)
    fn = len(case.expected) - tp
    fp = len(report.findings) - len(matched_findings)
    clean_fp = 1 if (case.clean and len(report.findings) > 0) else 0

    return {
        "case_id": case.id,
        "clean": case.clean,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "clean_fp": clean_fp,
        "findings_count": len(report.findings),
        "rejected_ungrounded": report.rejected_ungrounded,
        "rejected_bad_policy": report.rejected_bad_policy,
        "input_tokens": report.total_input_tokens,
        "output_tokens": report.total_output_tokens,
        "cost_usd": report.total_cost_usd,
        "latency_ms": report.total_latency_ms,
        "findings": [f.model_dump(mode="json") for f in report.findings],
    }


def _bootstrap_ci(
    rows: list[dict[str, Any]], metric_fn, *, n_boot: int = 2000, seed: int = 42
) -> tuple[float, float]:
    rng = random.Random(seed)
    n = len(rows)
    if n == 0:
        return 0.0, 0.0
    samples: list[float] = []
    for _ in range(n_boot):
        draw = [rows[rng.randrange(n)] for _ in range(n)]
        samples.append(metric_fn(draw))
    samples.sort()
    return samples[int(0.025 * n_boot)], samples[int(0.975 * n_boot)]


def _recall(rows: list[dict[str, Any]]) -> float:
    tp = sum(r["tp"] for r in rows)
    fn = sum(r["fn"] for r in rows)
    return tp / (tp + fn) if (tp + fn) > 0 else 0.0


def _precision(rows: list[dict[str, Any]]) -> float:
    tp = sum(r["tp"] for r in rows)
    fp = sum(r["fp"] for r in rows)
    return tp / (tp + fp) if (tp + fp) > 0 else 1.0


def _f1(rows: list[dict[str, Any]]) -> float:
    p = _precision(rows)
    r = _recall(rows)
    return (2 * p * r / (p + r)) if (p + r) > 0 else 0.0


def summarize_config(config_name: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    recall = _recall(rows)
    precision = _precision(rows)
    f1 = _f1(rows)
    rec_lo, rec_hi = _bootstrap_ci(rows, _recall)
    prec_lo, prec_hi = _bootstrap_ci(rows, _precision)
    f1_lo, f1_hi = _bootstrap_ci(rows, _f1)

    clean_rows = [r for r in rows if r["clean"]]
    clean_fpr = sum(r["clean_fp"] for r in clean_rows) / len(clean_rows) if clean_rows else 0.0
    latencies = [r["latency_ms"] for r in rows]
    p50_ms = int(median(latencies)) if latencies else 0
    avg_in_tokens = round(sum(r["input_tokens"] for r in rows) / max(len(rows), 1))
    total_cost = round(sum(r["cost_usd"] for r in rows), 5)

    return {
        "config": config_name,
        "cases": len(rows),
        "tp": sum(r["tp"] for r in rows),
        "fp": sum(r["fp"] for r in rows),
        "fn": sum(r["fn"] for r in rows),
        "recall": round(recall, 3),
        "recall_ci": [round(rec_lo, 3), round(rec_hi, 3)],
        "precision": round(precision, 3),
        "precision_ci": [round(prec_lo, 3), round(prec_hi, 3)],
        "f1": round(f1, 3),
        "f1_ci": [round(f1_lo, 3), round(f1_hi, 3)],
        "clean_fpr": round(clean_fpr, 3),
        "clean_fp_count": sum(r["clean_fp"] for r in clean_rows),
        "clean_total": len(clean_rows),
        "rejected_ungrounded": sum(r["rejected_ungrounded"] for r in rows),
        "rejected_bad_policy": sum(r["rejected_bad_policy"] for r in rows),
        "avg_input_tokens": avg_in_tokens,
        "p50_ms": p50_ms,
        "total_cost_usd": total_cost,
    }


def render_summary_markdown(summaries: list[dict[str, Any]]) -> str:
    lines = [
        "# 20-PR 4-Way Ablation Benchmark Summary",
        "",
        "| Config | Recall (95% CI) | Precision (95% CI) | F1 (95% CI) "
        "| Clean-PR FPR | Avg Input Tok | p50 ms | Total $ |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for s in summaries:
        lines.append(
            f"| `{s['config']}` "
            f"| {s['recall']:.2f} ({s['recall_ci'][0]:.2f}–{s['recall_ci'][1]:.2f}) "
            f"| {s['precision']:.2f} ({s['precision_ci'][0]:.2f}–{s['precision_ci'][1]:.2f}) "
            f"| {s['f1']:.2f} ({s['f1_ci'][0]:.2f}–{s['f1_ci'][1]:.2f}) "
            f"| {s['clean_fpr']:.2f} ({s['clean_fp_count']}/{s['clean_total']}) "
            f"| {s['avg_input_tokens']} "
            f"| {s['p50_ms']} "
            f"| ${s['total_cost_usd']:.4f} |"
        )
    return "\n".join(lines) + "\n"


async def run_benchmark(
    configs: list[ReviewMode],
    *,
    provider: str = "anthropic",
    model: str = DEFAULT_MODEL,
    max_spend: float = 3.00,
    cases_path: Path = CASES_PATH,
    results_dir: Path = RESULTS_DIR,
) -> list[dict[str, Any]]:
    cases = load_cases(cases_path)
    results_dir.mkdir(parents=True, exist_ok=True)
    ledger = SpendLedger(max_cost_usd=max_spend)
    summaries: list[dict[str, Any]] = []

    for mode in configs:
        print(f"=== Running config: {mode} ({len(cases)} PRs) ===", flush=True)
        client = (
            None
            if mode == "static-only"
            else build_chat_client(provider=provider, model=model, ledger=ledger)
        )
        rows: list[dict[str, Any]] = []
        jsonl_path = results_dir / f"{mode}.jsonl"
        with jsonl_path.open("w", encoding="utf-8") as fh:
            for case in cases:
                report, _ = await run_review(
                    case.diff,
                    pr_title=case.title,
                    mode=mode,
                    client=client,
                    ledger=ledger,
                )
                scored = score_case(case, report)
                rows.append(scored)
                fh.write(json.dumps(scored) + "\n")
                fh.flush()
                print(
                    f"  {case.id:7s} tp={scored['tp']} fp={scored['fp']} fn={scored['fn']} "
                    f"tok={scored['input_tokens']} "
                    f"${scored['cost_usd']:.5f} {scored['latency_ms']}ms",
                    flush=True,
                )
        summary = summarize_config(mode, rows)
        summaries.append(summary)
        print(
            f"  -> {mode}: R={summary['recall']:.2f} P={summary['precision']:.2f} "
            f"F1={summary['f1']:.2f} FPR={summary['clean_fpr']:.2f} "
            f"cost=${summary['total_cost_usd']:.4f}",
            flush=True,
        )

    md = render_summary_markdown(summaries)
    (results_dir / "summary.md").write_text(md, encoding="utf-8")
    (results_dir / "summary.json").write_text(json.dumps(summaries, indent=2), encoding="utf-8")
    return summaries


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run 20-PR 4-way benchmark ablation.")
    parser.add_argument(
        "--configs",
        nargs="+",
        default=["static-only", "single-agent", "multi-agent-no-rag", "multi-agent-rag"],
        choices=("static-only", "single-agent", "multi-agent-no-rag", "multi-agent-rag"),
    )
    parser.add_argument("--provider", default="anthropic", choices=("anthropic", "azure-foundry"))
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--max-spend", type=float, default=3.00)
    args = parser.parse_args(argv)
    asyncio.run(
        run_benchmark(
            args.configs,
            provider=args.provider,
            model=args.model,
            max_spend=args.max_spend,
        )
    )


if __name__ == "__main__":
    main()
