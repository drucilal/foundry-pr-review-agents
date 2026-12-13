"""Microsoft Agent Framework AgentMiddleware: secret redaction, spend circuit breaker, OTel."""

from __future__ import annotations

import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from agent_framework import AgentContext, AgentMiddleware, Message

from pr_reviewer.telemetry import TelemetryRuntime


class BudgetExceededError(RuntimeError):
    """Raised fail-closed when a PR review exceeds its configured spend ceiling."""


_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("anthropic-key", re.compile(r"sk-ant-[A-Za-z0-9\-_]{16,}")),
    ("stripe-live-key", re.compile(r"sk_live_[A-Za-z0-9]{12,}")),
    ("aws-access-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    (
        "generic-secret",
        re.compile(
            r"((?:api_key|secret_key|password|db_password|client_secret)\s*[:=]\s*['\"])([^'\"\s]{8,})(['\"])",
            re.IGNORECASE,
        ),
    ),
]


def redact_secrets(text: str) -> tuple[str, int]:
    """Redact literal secrets before sending PR diffs to external LLM providers."""
    redactions = 0
    out = text
    for name, pattern in _SECRET_PATTERNS:
        if name == "generic-secret":
            out, count = pattern.subn(r"\1[REDACTED_SECRET]\3", out)
        else:
            out, count = pattern.subn(f"[REDACTED_{name.upper()}]", out)
        redactions += count
    return out, redactions


class SecretRedactionMiddleware(AgentMiddleware):
    """MAF AgentMiddleware that strips literal secrets from messages before model invocation.

    Note: The deterministic static pre-scanner runs *before* redaction so literal secrets
    still trigger a CRITICAL STATIC-SECRET finding without ever leaving the host to an LLM.
    """

    def __init__(self) -> None:
        self.total_redactions: int = 0

    async def process(
        self,
        context: AgentContext,
        call_next: Callable[[], Awaitable[None]],
    ) -> None:
        redacted_messages: list[Message] = []
        for msg in context.messages:
            text = getattr(msg, "text", None)
            if text:
                cleaned, count = redact_secrets(text)
                self.total_redactions += count
                if count > 0:
                    redacted_messages.append(Message(role=msg.role, contents=[cleaned]))
                    continue
            redacted_messages.append(msg)
        context.messages[:] = redacted_messages
        await call_next()


@dataclass
class SpendLedger:
    max_cost_usd: float = 0.50
    total_cost_usd: float = 0.0
    total_input_tokens: int = 0
    total_output_tokens: int = 0
    calls: list[dict] = field(default_factory=list)

    def record(
        self,
        *,
        agent_name: str,
        model: str,
        input_tokens: int,
        output_tokens: int,
        cost_usd: float,
        latency_ms: int,
    ) -> None:
        self.total_input_tokens += input_tokens
        self.total_output_tokens += output_tokens
        self.total_cost_usd += cost_usd
        self.calls.append(
            {
                "agent_name": agent_name,
                "model": model,
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "cost_usd": cost_usd,
                "latency_ms": latency_ms,
            }
        )


class BudgetGuardMiddleware(AgentMiddleware):
    """MAF AgentMiddleware enforcing a hard per-run USD ceiling across parallel agents."""

    def __init__(self, ledger: SpendLedger) -> None:
        self._ledger = ledger

    async def process(
        self,
        context: AgentContext,
        call_next: Callable[[], Awaitable[None]],
    ) -> None:
        if self._ledger.total_cost_usd >= self._ledger.max_cost_usd:
            raise BudgetExceededError(
                f"Spend budget exceeded ({self._ledger.total_cost_usd:.4f} >= "
                f"{self._ledger.max_cost_usd:.4f} USD)"
            )
        await call_next()


class OTelTracingMiddleware(AgentMiddleware):
    """MAF AgentMiddleware emitting OpenTelemetry GenAI spans per specialist invocation."""

    def __init__(self, telemetry: TelemetryRuntime) -> None:
        self._telemetry = telemetry

    async def process(
        self,
        context: AgentContext,
        call_next: Callable[[], Awaitable[None]],
    ) -> None:
        agent_name = getattr(context.agent, "name", None) or "agent"
        started = time.perf_counter()
        with self._telemetry.tracer.start_as_current_span(f"agent.{agent_name}") as span:
            span.set_attribute("gen_ai.agent.name", agent_name)
            await call_next()
            elapsed_ms = round((time.perf_counter() - started) * 1000)
            span.set_attribute("review.latency_ms", elapsed_ms)
            result = context.result
            usage = getattr(result, "usage_details", None)
            if usage:
                if usage.get("input_token_count") is not None:
                    span.set_attribute("gen_ai.usage.input_tokens", int(usage["input_token_count"]))
                if usage.get("output_token_count") is not None:
                    span.set_attribute(
                        "gen_ai.usage.output_tokens", int(usage["output_token_count"])
                    )
