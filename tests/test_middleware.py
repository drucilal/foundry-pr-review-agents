"""Tests for Microsoft Agent Framework middleware, ContextProvider and OpenTelemetry spans."""

from collections.abc import Mapping, Sequence
from typing import Any

import pytest
from agent_framework import (
    Agent,
    BaseChatClient,
    ChatResponse,
    Message,
    UsageDetails,
)

from pr_reviewer.middleware import (
    BudgetExceededError,
    BudgetGuardMiddleware,
    OTelTracingMiddleware,
    SecretRedactionMiddleware,
    SpendLedger,
)
from pr_reviewer.search import LocalHybridRetriever, PolicySearchContextProvider
from pr_reviewer.telemetry import create_telemetry


class RecordingChatClient(BaseChatClient):
    """Minimal MAF BaseChatClient double recording messages & injected instructions."""

    def __init__(self, reply_text: str = "ok") -> None:
        super().__init__()
        self.reply_text = reply_text
        self.seen_messages: list[Message] = []
        self.seen_options: dict[str, Any] = {}

    async def _inner_get_response(
        self,
        *,
        messages: Sequence[Message],
        stream: bool,
        options: Mapping[str, Any],
        **kwargs: Any,
    ) -> ChatResponse:
        self.seen_messages = list(messages)
        self.seen_options = dict(options)
        return ChatResponse(
            messages=[Message(role="assistant", contents=[self.reply_text])],
            model="fake-model",
            usage_details=UsageDetails(input_token_count=120, output_token_count=35),
        )


@pytest.mark.asyncio
async def test_maf_agent_runs_secret_redaction_policy_search_and_otel_middleware():
    telemetry = create_telemetry()
    redactor = SecretRedactionMiddleware()
    ledger = SpendLedger(max_cost_usd=1.00)
    provider = PolicySearchContextProvider(
        LocalHybridRetriever(), category="security", stacks=["terraform"], top_k=3
    )
    client = RecordingChatClient(reply_text="reviewed")

    agent = Agent(
        client=client,
        name="security-specialist",
        instructions="Review Terraform diffs for security issues.",
        context_providers=[provider],
        middleware=[redactor, BudgetGuardMiddleware(ledger), OTelTracingMiddleware(telemetry)],
    )

    resp = await agent.run('publicly_accessible = true\nkey = "sk_live_1234567890abcdef"\n')
    assert resp.text == "reviewed"
    assert redactor.total_redactions == 1
    sent_text = "\n".join(m.text for m in client.seen_messages if m.text)
    assert "sk_live_1234567890abcdef" not in sent_text
    assert "[REDACTED_STRIPE-LIVE-KEY]" in sent_text

    # ContextProvider injected scoped top-3 security standards into instructions
    assert len(provider.last_retrieved_ids) == 3
    assert "SEC-002" in provider.last_retrieved_ids
    instructions = str(client.seen_options.get("instructions", ""))
    assert "SEC-002" in instructions

    # OpenTelemetry recorded agent span with GenAI usage attributes
    spans = telemetry.summary()
    assert len(spans) == 1
    assert spans[0]["name"] == "agent.security-specialist"
    assert spans[0]["attributes"]["gen_ai.usage.input_tokens"] == 120
    assert spans[0]["attributes"]["gen_ai.usage.output_tokens"] == 35


@pytest.mark.asyncio
async def test_budget_guard_middleware_blocks_when_spend_cap_reached():
    ledger = SpendLedger(max_cost_usd=0.05, total_cost_usd=0.06)
    client = RecordingChatClient()
    agent = Agent(
        client=client,
        name="cost-specialist",
        instructions="Review cost.",
        middleware=[BudgetGuardMiddleware(ledger)],
    )
    with pytest.raises(BudgetExceededError, match="Spend budget exceeded"):
        await agent.run("review this")
    assert client.seen_messages == []
