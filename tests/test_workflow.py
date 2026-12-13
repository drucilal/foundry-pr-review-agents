"""End-to-end tests for Microsoft Agent Framework parallel fan-out/fan-in workflow."""

from collections.abc import Mapping, Sequence
from typing import Any

import pytest
from agent_framework import BaseChatClient, ChatResponse, Message, UsageDetails

from pr_reviewer.schemas import ReviewFinding, Severity, SpecialistOutput
from pr_reviewer.workflow import run_review

MULTI_STACK_DIFF = """\
diff --git a/infra/storage.bicep b/infra/storage.bicep
--- a/infra/storage.bicep
+++ b/infra/storage.bicep
@@ -1,4 +1,8 @@
 resource pg 'Microsoft.DBforPostgreSQL/flexibleServers@2023-06-01-preview' = {
   name: 'app-pg'
+  properties: {
+    network: {
+      publicNetworkAccess: 'Enabled'
+    }
+  }
 }
diff --git a/src/service.py b/src/service.py
--- a/src/service.py
+++ b/src/service.py
@@ -1,2 +1,9 @@
 import requests
+async def sync_items(items):
+    results = []
+    for item in items:
+        r = requests.get(f"https://api.example.com/items/{item}")
+        results.append(r.json())
+    return results
"""


class FakeSpecialistClient(BaseChatClient):
    """Returns realistic SpecialistOutput objects keyed by agent_name metadata."""

    def __init__(self) -> None:
        super().__init__()
        self.called_agents: list[str] = []
        self.instructions_by_agent: dict[str, str] = {}

    async def _inner_get_response(
        self,
        *,
        messages: Sequence[Message],
        stream: bool,
        options: Mapping[str, Any],
        **kwargs: Any,
    ) -> ChatResponse:
        agent_name = str(options.get("metadata", {}).get("agent_name", "unknown"))
        self.called_agents.append(agent_name)
        self.instructions_by_agent[agent_name] = str(options.get("instructions", ""))

        findings: list[ReviewFinding] = []
        if agent_name == "security-specialist":
            findings = [
                ReviewFinding(
                    rule_id="SEC-002",
                    category="security",
                    severity=Severity.CRITICAL,
                    file_path="infra/storage.bicep",
                    line=5,
                    title="Public PostgreSQL access enabled",
                    explanation="PostgreSQL Flexible Server sets publicNetworkAccess: Enabled.",
                    recommendation="Set publicNetworkAccess: 'Disabled' and use private endpoints.",
                ),
                # Hallucinated line should be dropped by deterministic grounding gate
                ReviewFinding(
                    rule_id="SEC-002",
                    category="security",
                    severity=Severity.HIGH,
                    file_path="infra/storage.bicep",
                    line=400,
                    title="Ghost finding",
                    explanation="Does not exist.",
                    recommendation="N/A",
                ),
            ]
        elif agent_name == "reliability-specialist":
            findings = [
                ReviewFinding(
                    rule_id="REL-001",
                    category="reliability",
                    severity=Severity.HIGH,
                    file_path="src/service.py",
                    line=5,
                    title="Outbound HTTP call missing timeout",
                    explanation="requests.get lacks an explicit timeout.",
                    recommendation="Use httpx.AsyncClient with an explicit timeout.",
                ),
                ReviewFinding(
                    rule_id="REL-999",
                    category="reliability",
                    severity=Severity.MEDIUM,
                    file_path="src/service.py",
                    line=5,
                    title="Unretrieved invented standard",
                    explanation="Not in AI Search results.",
                    recommendation="N/A",
                ),
            ]
        elif agent_name == "cost-specialist":
            findings = [
                ReviewFinding(
                    rule_id="COST-003",
                    category="cost",
                    severity=Severity.HIGH,
                    file_path="src/service.py",
                    line=4,
                    title="N+1 outbound API calls inside loop",
                    explanation="Per-item sequential HTTP call scales linearly with list size.",
                    recommendation="Batch requests or bound concurrency with asyncio.Semaphore.",
                )
            ]
        elif agent_name == "generalist-reviewer":
            findings = [
                ReviewFinding(
                    rule_id="REL-001",
                    category="reliability",
                    severity=Severity.HIGH,
                    file_path="src/service.py",
                    line=5,
                    title="Outbound HTTP call missing timeout",
                    explanation="requests.get has no explicit timeout.",
                    recommendation="Use httpx.AsyncClient with an explicit timeout.",
                )
            ]

        out = SpecialistOutput(findings=findings, summary=f"{agent_name} completed")
        return ChatResponse(
            messages=[Message(role="assistant", contents=[out.model_dump_json()])],
            model="fake-haiku",
            value=out,
            usage_details=UsageDetails(input_token_count=300, output_token_count=90),
            additional_properties={"cost_usd": 0.0001, "latency_ms": 15},
        )


@pytest.mark.asyncio
async def test_multi_agent_rag_fans_out_to_all_three_specialists_and_grounds_citations():
    client = FakeSpecialistClient()
    report, telemetry = await run_review(
        MULTI_STACK_DIFF,
        pr_title="Add Postgres Bicep and async item sync",
        mode="multi-agent-rag",
        client=client,
    )
    assert set(client.called_agents) == {
        "security-specialist",
        "reliability-specialist",
        "cost-specialist",
    }
    # Each specialist received only its scoped standards via PolicySearchContextProvider
    assert "[SEC-002]" in client.instructions_by_agent["security-specialist"]
    assert "[COST-" not in client.instructions_by_agent["security-specialist"]
    assert "[COST-003]" in client.instructions_by_agent["cost-specialist"]

    # Ghost line 400 and unretrieved REL-999 rejected deterministically; real defects kept
    assert report.rejected_ungrounded == 1
    assert report.rejected_bad_policy == 1
    rule_ids = {f.rule_id for f in report.findings}
    assert "REL-001" in rule_ids
    assert "COST-003" in rule_ids
    # Static pre-scan + security-specialist both flagged line 5 security -> deduplicated to 1!
    sec_on_line5 = [f for f in report.findings if f.file_path == "infra/storage.bicep"]
    assert len(sec_on_line5) == 1

    # OTel captured workflow root span + 3 parallel agent spans
    span_names = {s["name"] for s in telemetry.summary()}
    assert {
        "workflow.multi-agent-rag",
        "agent.security-specialist",
        "agent.reliability-specialist",
        "agent.cost-specialist",
    } <= span_names


@pytest.mark.asyncio
async def test_single_agent_and_static_only_modes_work():
    client = FakeSpecialistClient()
    single_report, _ = await run_review(MULTI_STACK_DIFF, mode="single-agent", client=client)
    assert client.called_agents == ["generalist-reviewer"]
    assert len(single_report.retrieved_policy_ids) == 8
    assert any(f.file_path == "infra/storage.bicep" for f in single_report.findings)

    static_report, _ = await run_review(MULTI_STACK_DIFF, mode="static-only")
    assert any(f.rule_id == "STATIC-PUBLIC-DB" for f in static_report.findings)
    assert static_report.total_cost_usd == 0.0
