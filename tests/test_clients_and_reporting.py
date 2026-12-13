"""Tests for dual Anthropic/Azure Foundry chat clients, SARIF/Markdown reporting and MCP tools."""

from types import SimpleNamespace

import httpx
import pytest
from agent_framework import Message

from pr_reviewer.clients import AnthropicChatClient, AzureFoundryChatClient, build_chat_client
from pr_reviewer.mcp_tools import create_mcp_server
from pr_reviewer.middleware import SpendLedger
from pr_reviewer.reporting import COMMENT_MARKER, render_markdown, to_sarif
from pr_reviewer.schemas import (
    ReviewFinding,
    ReviewReport,
    Severity,
    SpecialistOutput,
    parse_diff,
)


@pytest.mark.asyncio
async def test_anthropic_chat_client_parses_structured_output_and_records_cost():
    ledger = SpendLedger(max_cost_usd=1.0)
    expected = SpecialistOutput(findings=[], summary="clean")

    class FakeMessages:
        async def parse(self, **kwargs):
            assert kwargs["output_format"] is SpecialistOutput
            return SimpleNamespace(
                parsed_output=expected,
                usage=SimpleNamespace(
                    input_tokens=400,
                    output_tokens=80,
                    cache_creation_input_tokens=0,
                    cache_read_input_tokens=100,
                ),
            )

    fake_sdk = SimpleNamespace(messages=FakeMessages())
    client = AnthropicChatClient(model="claude-haiku-5-5", ledger=ledger, client=fake_sdk)
    resp = await client.get_response(
        [Message(role="user", contents=["review"])],
        options={"response_format": SpecialistOutput, "instructions": "Be strict."},
    )
    assert resp.value == expected
    assert ledger.total_input_tokens == 400
    assert ledger.total_cost_usd > 0


@pytest.mark.asyncio
async def test_azure_foundry_chat_client_uses_entra_bearer_token_and_json_schema():
    seen: dict = {}

    class FakeCredential:
        async def get_token(self, scope: str):
            seen["scope"] = scope
            return SimpleNamespace(token="fake-entra-jwt")

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers["Authorization"]
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": '{"findings": [], "summary": "ok"}'}}],
                "usage": {"prompt_tokens": 250, "completion_tokens": 40},
            },
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        client = AzureFoundryChatClient(
            endpoint="https://my-foundry.services.ai.azure.com",
            deployment="gpt-4o-mini",
            credential=FakeCredential(),
            http_client=http_client,
        )
        resp = await client.get_response(
            [Message(role="user", contents=["review"])],
            options={"response_format": SpecialistOutput, "instructions": "Check IAM."},
        )

    assert seen["scope"] == "https://cognitiveservices.azure.com/.default"
    assert seen["auth"] == "Bearer fake-entra-jwt"
    assert "/openai/deployments/gpt-4o-mini/chat/completions" in seen["url"]
    assert isinstance(resp.value, SpecialistOutput)


def test_build_chat_client_rejects_unknown_provider():
    with pytest.raises(ValueError, match="unknown provider"):
        build_chat_client(provider="bogus")


def test_markdown_and_sarif_render_cleanly():
    report = ReviewReport(
        pr_title="Test PR",
        config_name="multi-agent-rag",
        findings=[
            ReviewFinding(
                rule_id="SEC-001",
                category="security",
                severity=Severity.CRITICAL,
                file_path="infra/iam.tf",
                line=14,
                title="Wildcard IAM",
                explanation="Grants '*'.",
                recommendation="Restrict actions.",
            )
        ],
        retrieved_policy_ids=["SEC-001"],
        total_input_tokens=500,
        total_output_tokens=100,
        total_cost_usd=0.0001,
        total_latency_ms=420,
    )
    md = render_markdown(report)
    assert COMMENT_MARKER in md
    assert "`SEC-001`" in md
    assert "`infra/iam.tf:14`" in md

    sarif = to_sarif(report)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "SEC-001"
    assert sarif["runs"][0]["results"][0]["level"] == "error"
    assert report.has_blocking_severity(Severity.CRITICAL) is True


def test_mcp_server_registers_read_only_context_tools():
    diff = parse_diff(
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1,2 @@\n x=1\n+y=2\n"
    )
    server = create_mcp_server(parsed_diff=diff)
    assert server.name == "foundry-pr-review-context"
