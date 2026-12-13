"""Tests for LocalHybridRetriever, AzureAISearchRetriever, index schema and ACL pre-filtering."""

from pr_reviewer.search import (
    AzureAISearchRetriever,
    LocalHybridRetriever,
    build_odata_filter,
    build_search_index_definition,
)


def test_local_hybrid_retriever_scopes_by_category_and_stack():
    retriever = LocalHybridRetriever()
    hits = retriever.search(
        "aws_db_instance publicly_accessible = true 0.0.0.0/0",
        category="security",
        stacks=["terraform"],
        top_k=3,
    )
    assert len(hits) == 3
    assert all(h.document.category == "security" for h in hits)
    assert hits[0].document.id == "SEC-002"


def test_acl_pre_filtering_prevents_restricted_policy_leakage():
    retriever = LocalHybridRetriever()
    default_hits = retriever.search(
        "customer-managed KMS Key Vault CMK 90-day rotation Tier-0",
        category="security",
        stacks=["terraform"],
        caller_groups=["all"],
        top_k=5,
    )
    assert "SEC-008" not in {h.document.id for h in default_hits}

    sec_eng_hits = retriever.search(
        "customer-managed KMS Key Vault CMK 90-day rotation Tier-0",
        category="security",
        stacks=["terraform"],
        caller_groups=["security-eng"],
        top_k=5,
    )
    assert "SEC-008" in {h.document.id for h in sec_eng_hits}


def test_odata_filter_builder_combines_category_stacks_and_acl():
    expr = build_odata_filter(
        category="reliability",
        stacks=["python", "bicep"],
        caller_groups=["all", "platform-eng"],
    )
    assert "category eq 'reliability'" in expr
    assert "applies_to/any(t: t eq 'python' or t eq 'bicep')" in expr
    assert "allowed_groups/any(g: g eq 'all' or g eq 'platform-eng')" in expr


def test_azure_ai_search_retriever_passes_hybrid_vector_and_filter():
    captured: dict = {}

    class FakeSearchClient:
        def search(self, **kwargs):
            captured.update(kwargs)
            return [
                {
                    "id": "SEC-002",
                    "title": "Private Network Isolation",
                    "category": "security",
                    "applies_to": ["bicep"],
                    "allowed_groups": ["all"],
                    "severity": "critical",
                    "content": "Disable publicNetworkAccess.",
                    "@search.score": 0.91,
                }
            ]

    retriever = AzureAISearchRetriever(
        endpoint="https://example.search.windows.net",
        index_name="cloud-engineering-standards",
        client=FakeSearchClient(),
    )
    hits = retriever.search(
        "publicNetworkAccess Enabled", category="security", stacks=["bicep"], top_k=3
    )
    assert len(hits) == 1
    assert hits[0].document.id == "SEC-002"
    assert captured["search_text"] == "publicNetworkAccess Enabled"
    assert len(captured["vector_queries"]) == 1
    assert "category eq 'security'" in captured["filter"]
    assert "applies_to/any(t: t eq 'bicep')" in captured["filter"]


def test_search_index_definition_includes_hnsw_and_semantic_config():
    index = build_search_index_definition()
    assert index.name == "cloud-engineering-standards"
    field_names = {f.name for f in index.fields}
    assert {"id", "category", "applies_to", "allowed_groups", "content_vector"} <= field_names
    assert index.vector_search is not None
    assert index.semantic_search is not None
