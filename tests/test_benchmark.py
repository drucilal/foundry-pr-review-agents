"""Unit tests for the 20-PR benchmark fixtures, scoring and bootstrap CI math."""

from pr_reviewer.eval_benchmark import load_cases, score_case, summarize_config
from pr_reviewer.schemas import ReviewFinding, ReviewReport, Severity, parse_diff


def test_all_20_benchmark_cases_parse_cleanly_with_valid_ground_truth():
    cases = load_cases()
    assert len(cases) == 20
    clean = [c for c in cases if c.clean]
    buggy = [c for c in cases if not c.clean]
    assert len(clean) == 4
    assert len(buggy) == 16

    for case in cases:
        parsed = parse_diff(case.diff, pr_title=case.title)
        assert len(parsed.files) >= 1, f"{case.id} failed to parse diff"
        file_map = parsed.file_map()
        for exp in case.expected:
            assert exp.file_path in file_map, f"{case.id} missing {exp.file_path}"


def test_scoring_and_bootstrap_summary_metrics():
    cases = load_cases()
    pr01 = cases[0]
    clean01 = next(c for c in cases if c.clean)

    good_report = ReviewReport(
        findings=[
            ReviewFinding(
                rule_id="SEC-002",
                category="security",
                severity=Severity.CRITICAL,
                file_path="infra/postgres.bicep",
                line=5,
                title="Public DB",
                explanation="Enabled.",
                recommendation="Disable.",
            )
        ],
        total_input_tokens=500,
        total_cost_usd=0.0001,
        total_latency_ms=200,
    )
    clean_report = ReviewReport(findings=[], total_input_tokens=400, total_latency_ms=150)

    r1 = score_case(pr01, good_report)
    r2 = score_case(clean01, clean_report)
    assert (r1["tp"], r1["fp"], r1["fn"]) == (1, 0, 0)
    assert (r2["tp"], r2["fp"], r2["clean_fp"]) == (0, 0, 0)

    summary = summarize_config("test", [r1, r2])
    assert summary["recall"] == 1.0
    assert summary["precision"] == 1.0
    assert summary["clean_fpr"] == 0.0
