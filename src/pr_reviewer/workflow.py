"""Microsoft Agent Framework WorkflowBuilder parallel fan-out/fan-in PR review orchestration."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Literal

from agent_framework import (
    Agent,
    BaseChatClient,
    Executor,
    Workflow,
    WorkflowBuilder,
    WorkflowContext,
    handler,
)

from pr_reviewer.middleware import (
    BudgetGuardMiddleware,
    OTelTracingMiddleware,
    SecretRedactionMiddleware,
    SpendLedger,
)
from pr_reviewer.prescan import run_static_prescan
from pr_reviewer.schemas import (
    AgentCallMetric,
    Category,
    ParsedDiff,
    ReviewFinding,
    ReviewReport,
    Severity,
    SpecialistOutput,
    filter_grounded_findings,
    parse_diff,
)
from pr_reviewer.search import LocalHybridRetriever, PolicyRetriever, PolicySearchContextProvider
from pr_reviewer.telemetry import TelemetryRuntime, create_telemetry

ReviewMode = Literal["static-only", "single-agent", "multi-agent-no-rag", "multi-agent-rag"]

_BASE_RULES = """\
Review ONLY the added or modified code in the numbered unified diff below.
Rules:
- Report ONLY concrete, high-confidence engineering defects actually present in the diff.
- If the PR is clean and follows best practices, return an empty findings list (no nitpicks).
- Every finding MUST cite the exact `file_path` and `line` number shown in the numbered diff.
- Do NOT duplicate issues already listed in the static pre-scan unless adding a distinct bug.
- Cite the exact standard `rule_id` (e.g. SEC-001, REL-002, COST-003) that applies.
"""

SPECIALIST_PROMPTS: dict[Category, str] = {
    "security": (
        "You are the Security & IAM PR Specialist. Focus strictly on IAM/RBAC least privilege, "
        "network exposure, secret hygiene, container root/pinning, SQL/shell injection, TLS, "
        "GitHub Actions permissions/injection, and LLM prompt-injection/tool boundaries.\n"
        + _BASE_RULES
    ),
    "reliability": (
        "You are the Reliability & Distributed Systems PR Specialist. Focus strictly on missing "
        "network timeouts, multi-replica idempotency races, unbounded retry loops, bare excepts, "
        "blocking I/O inside async functions, missing HA/health checks/backups, and unbounded "
        "agent loops.\n" + _BASE_RULES
    ),
    "cost": (
        "You are the Cloud Cost & Architecture PR Specialist. Focus strictly on unbounded log "
        "retention, over-provisioned compute SKUs or missing autoscaling caps, N+1 DB/LLM calls "
        "in loops, unnecessary frontier-tier model usage without caching, full-corpus context "
        "stuffing instead of scoped search, missing storage lifecycles, and Docker layer order.\n"
        + _BASE_RULES
    ),
}

SINGLE_AGENT_PROMPT = (
    "You are a Staff Cloud & AI Engineer reviewing a pull request across Security/IAM, "
    "Reliability/Distributed Systems, and Cloud Cost/Architecture.\n" + _BASE_RULES
)


@dataclass
class ReviewWorkItem:
    parsed_diff: ParsedDiff
    static_findings: list[ReviewFinding]
    formatted_prompt: str


@dataclass
class SpecialistBatch:
    agent_name: str
    findings: list[ReviewFinding] = field(default_factory=list)
    retrieved_policy_ids: list[str] = field(default_factory=list)
    metric: AgentCallMetric | None = None
    parsed_diff: ParsedDiff | None = None
    static_findings: list[ReviewFinding] = field(default_factory=list)


class IntakePreScanExecutor(Executor):
    """MAF workflow entry node: parses diff and executes $0 deterministic static pre-scan."""

    def __init__(self, *, id: str = "intake-prescan") -> None:
        super().__init__(id=id)

    @handler
    async def handle(
        self,
        parsed_diff: ParsedDiff,
        ctx: WorkflowContext[ReviewWorkItem],
    ) -> None:
        static_findings = run_static_prescan(parsed_diff)
        static_summary = (
            "\n".join(
                f"- [{f.rule_id}] {f.file_path}:{f.line} — {f.title}" for f in static_findings
            )
            if static_findings
            else "(none)"
        )
        prompt = (
            f"{parsed_diff.format_numbered()}\n\n"
            f"=== STATIC PRE-SCAN ALREADY FLAGGED (do not duplicate) ===\n{static_summary}\n"
        )
        await ctx.send_message(
            ReviewWorkItem(
                parsed_diff=parsed_diff,
                static_findings=static_findings,
                formatted_prompt=prompt,
            )
        )


def _extract_specialist_output(response) -> SpecialistOutput:
    if isinstance(response.value, SpecialistOutput):
        return response.value
    text = (response.text or "").strip()
    if not text:
        return SpecialistOutput()
    try:
        return SpecialistOutput.model_validate(json.loads(text))
    except Exception:
        return SpecialistOutput()


class SpecialistReviewExecutor(Executor):
    """MAF workflow node wrapping one specialist (or generalist) MAF Agent."""

    def __init__(
        self,
        *,
        id: str,
        agent_name: str,
        instructions: str,
        client: BaseChatClient,
        retriever: PolicyRetriever | None,
        category: Category | None,
        use_rag: bool,
        top_k: int,
        caller_groups: list[str],
        ledger: SpendLedger,
        telemetry: TelemetryRuntime,
    ) -> None:
        super().__init__(id=id)
        self._agent_name = agent_name
        self._instructions = instructions
        self._client = client
        self._retriever = retriever
        self._category = category
        self._use_rag = use_rag
        self._top_k = top_k
        self._caller_groups = caller_groups
        self._ledger = ledger
        self._telemetry = telemetry

    @handler
    async def handle(
        self,
        work: ReviewWorkItem,
        ctx: WorkflowContext[SpecialistBatch],
    ) -> None:
        providers = []
        search_provider: PolicySearchContextProvider | None = None
        if self._use_rag and self._retriever is not None:
            search_provider = PolicySearchContextProvider(
                self._retriever,
                category=self._category,
                stacks=work.parsed_diff.stacks,
                caller_groups=self._caller_groups,
                top_k=self._top_k,
            )
            providers.append(search_provider)

        agent = Agent(
            client=self._client,
            name=self._agent_name,
            instructions=self._instructions,
            context_providers=providers,
            middleware=[
                SecretRedactionMiddleware(),
                BudgetGuardMiddleware(self._ledger),
                OTelTracingMiddleware(self._telemetry),
            ],
        )

        started = time.perf_counter()
        response = await agent.run(
            work.formatted_prompt,
            options={
                "response_format": SpecialistOutput,
                "metadata": {"agent_name": self._agent_name},
            },
        )
        elapsed_ms = round((time.perf_counter() - started) * 1000)

        parsed_out = _extract_specialist_output(response)
        for finding in parsed_out.findings:
            finding.source = self._agent_name
            if self._category is not None:
                finding.category = self._category

        usage = response.usage_details or {}
        extra = getattr(response, "additional_properties", None) or {}
        retrieved_ids = list(search_provider.last_retrieved_ids) if search_provider else []
        metric = AgentCallMetric(
            agent_name=self._agent_name,
            model=str(getattr(response, "model", "") or getattr(self._client, "model", "unknown")),
            input_tokens=int(usage.get("input_token_count") or 0),
            output_tokens=int(usage.get("output_token_count") or 0),
            cache_read_tokens=int(usage.get("cache_read_input_token_count") or 0),
            cache_write_tokens=int(usage.get("cache_creation_input_token_count") or 0),
            cost_usd=float(extra.get("cost_usd", 0.0)),
            latency_ms=int(extra.get("latency_ms", elapsed_ms)),
            retrieved_policy_ids=retrieved_ids,
        )

        await ctx.send_message(
            SpecialistBatch(
                agent_name=self._agent_name,
                findings=parsed_out.findings,
                retrieved_policy_ids=retrieved_ids,
                metric=metric,
                parsed_diff=work.parsed_diff,
                static_findings=work.static_findings,
            )
        )


def _deduplicate_findings(findings: list[ReviewFinding]) -> list[ReviewFinding]:
    severity_rank = {
        Severity.CRITICAL: 4,
        Severity.HIGH: 3,
        Severity.MEDIUM: 2,
        Severity.LOW: 1,
    }
    ordered = sorted(
        findings,
        key=lambda f: (-severity_rank[f.severity], f.file_path, f.line, f.rule_id),
    )
    unique: list[ReviewFinding] = []
    for candidate in ordered:
        duplicate = False
        for existing in unique:
            same_file = existing.file_path == candidate.file_path
            close_line = abs(existing.line - candidate.line) <= 3
            same_rule = existing.rule_id == candidate.rule_id
            same_cat = existing.category == candidate.category
            if same_file and close_line and (same_rule or same_cat):
                duplicate = True
                break
        if not duplicate:
            unique.append(candidate)
    return unique


class SynthesizerExecutor(Executor):
    """MAF fan-in node: enforces deterministic grounding gate, deduplicates and yields report."""

    def __init__(
        self,
        *,
        config_name: str,
        enforce_policy_ids: bool,
        id: str = "synthesizer",
    ) -> None:
        super().__init__(id=id)
        self._config_name = config_name
        self._enforce_policy_ids = enforce_policy_ids

    @handler
    async def handle_many(
        self,
        batches: list[SpecialistBatch],
        ctx: WorkflowContext[None, ReviewReport],
    ) -> None:
        await self._finalize(batches, ctx)

    @handler
    async def handle_one(
        self,
        batch: SpecialistBatch,
        ctx: WorkflowContext[None, ReviewReport],
    ) -> None:
        await self._finalize([batch], ctx)

    async def _finalize(
        self,
        batches: list[SpecialistBatch],
        ctx: WorkflowContext[None, ReviewReport],
    ) -> None:
        parsed_diff = batches[0].parsed_diff
        assert parsed_diff is not None
        static_findings = list(batches[0].static_findings)

        all_findings: list[ReviewFinding] = list(static_findings)
        retrieved_ids: list[str] = []
        metrics: list[AgentCallMetric] = []

        for batch in batches:
            all_findings.extend(batch.findings)
            for pid in batch.retrieved_policy_ids:
                if pid not in retrieved_ids:
                    retrieved_ids.append(pid)
            if batch.metric is not None:
                metrics.append(batch.metric)

        allowed_ids = set(retrieved_ids) if (self._enforce_policy_ids and retrieved_ids) else None
        grounded, bad_lines, bad_policies = filter_grounded_findings(
            all_findings, parsed_diff, allowed_policy_ids=allowed_ids
        )
        deduped = _deduplicate_findings(grounded)

        report = ReviewReport(
            pr_title=parsed_diff.pr_title,
            config_name=self._config_name,
            findings=deduped,
            rejected_ungrounded=bad_lines,
            rejected_bad_policy=bad_policies,
            retrieved_policy_ids=retrieved_ids,
            metrics=metrics,
            total_input_tokens=sum(m.input_tokens for m in metrics),
            total_output_tokens=sum(m.output_tokens for m in metrics),
            total_cost_usd=round(sum(m.cost_usd for m in metrics), 6),
        )
        await ctx.yield_output(report)


def build_review_workflow(
    *,
    mode: ReviewMode,
    client: BaseChatClient | None,
    retriever: PolicyRetriever | None = None,
    caller_groups: list[str] | None = None,
    ledger: SpendLedger | None = None,
    telemetry: TelemetryRuntime | None = None,
    top_k: int = 4,
) -> Workflow:
    """Compile a Microsoft Agent Framework Workflow for single-agent or parallel fan-out review."""
    if mode == "static-only":
        raise ValueError("static-only mode runs without an LLM workflow")
    if client is None:
        raise ValueError(f"chat client is required for mode={mode!r}")

    active_retriever = retriever if retriever is not None else LocalHybridRetriever()
    active_ledger = ledger if ledger is not None else SpendLedger()
    active_telemetry = telemetry if telemetry is not None else create_telemetry()
    groups = caller_groups or ["all"]

    intake = IntakePreScanExecutor()

    if mode == "single-agent":
        generalist = SpecialistReviewExecutor(
            id="generalist-reviewer",
            agent_name="generalist-reviewer",
            instructions=SINGLE_AGENT_PROMPT,
            client=client,
            retriever=active_retriever,
            category=None,
            use_rag=True,
            top_k=top_k * 2,
            caller_groups=groups,
            ledger=active_ledger,
            telemetry=active_telemetry,
        )
        synth = SynthesizerExecutor(config_name=mode, enforce_policy_ids=True)
        return (
            WorkflowBuilder(name="single-agent-pr-review", start_executor=intake)
            .add_edge(intake, generalist)
            .add_edge(generalist, synth)
            .build()
        )

    use_rag = mode == "multi-agent-rag"
    specialists: list[Executor] = [
        SpecialistReviewExecutor(
            id=f"specialist-{cat}",
            agent_name=f"{cat}-specialist",
            instructions=SPECIALIST_PROMPTS[cat],
            client=client,
            retriever=active_retriever if use_rag else None,
            category=cat,
            use_rag=use_rag,
            top_k=top_k,
            caller_groups=groups,
            ledger=active_ledger,
            telemetry=active_telemetry,
        )
        for cat in ("security", "reliability", "cost")
    ]
    synth = SynthesizerExecutor(config_name=mode, enforce_policy_ids=use_rag)
    return (
        WorkflowBuilder(name=f"maf-{mode}", start_executor=intake)
        .add_fan_out_edges(intake, specialists)
        .add_fan_in_edges(specialists, synth)
        .build()
    )


async def run_review(
    diff_text: str,
    *,
    pr_title: str = "",
    pr_description: str = "",
    mode: ReviewMode = "multi-agent-rag",
    client: BaseChatClient | None = None,
    retriever: PolicyRetriever | None = None,
    caller_groups: list[str] | None = None,
    ledger: SpendLedger | None = None,
    telemetry: TelemetryRuntime | None = None,
    top_k: int = 4,
) -> tuple[ReviewReport, TelemetryRuntime]:
    """Execute an end-to-end PR review under the requested orchestration mode."""
    active_telemetry = telemetry if telemetry is not None else create_telemetry()
    parsed = parse_diff(diff_text, pr_title=pr_title, pr_description=pr_description)
    started = time.perf_counter()

    with active_telemetry.tracer.start_as_current_span(f"workflow.{mode}") as span:
        span.set_attribute("review.mode", mode)
        span.set_attribute("review.files", len(parsed.files))
        span.set_attribute("review.stacks", ",".join(parsed.stacks))

        if mode == "static-only":
            findings = _deduplicate_findings(run_static_prescan(parsed))
            report = ReviewReport(
                pr_title=pr_title,
                config_name=mode,
                findings=findings,
                total_latency_ms=round((time.perf_counter() - started) * 1000),
            )
            span.set_attribute("review.findings", len(findings))
            return report, active_telemetry

        workflow = build_review_workflow(
            mode=mode,
            client=client,
            retriever=retriever,
            caller_groups=caller_groups,
            ledger=ledger,
            telemetry=active_telemetry,
            top_k=top_k,
        )
        result = await workflow.run(parsed)
        outputs = result.get_outputs()
        if not outputs or not isinstance(outputs[-1], ReviewReport):
            raise RuntimeError(f"Workflow {mode!r} did not yield a ReviewReport")
        report = outputs[-1]
        report.total_latency_ms = round((time.perf_counter() - started) * 1000)
        span.set_attribute("review.findings", len(report.findings))
        span.set_attribute("review.cost_usd", report.total_cost_usd)
        return report, active_telemetry
