"""Hybrid policy retrieval (Azure AI Search + local BM25/vector RRF) and MAF ContextProvider."""

from __future__ import annotations

import hashlib
import math
import os
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any, Protocol

from agent_framework import AgentSession, ContextProvider, SessionContext, SupportsAgentRun

from pr_reviewer.schemas import Category, PolicyDocument
from pr_reviewer.standards import ENGINEERING_STANDARDS

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
EMBEDDING_DIM = 256


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def deterministic_embed(text: str, dim: int = EMBEDDING_DIM) -> list[float]:
    """Deterministic unit-normalized hashed word + char-trigram embedding for $0 local parity.

    Production Azure AI Search deployments swap this for Azure OpenAI text-embedding-3-small
    (1536 dims) configured via AZURE_EMBEDDING_DEPLOYMENT.
    """
    vec = [0.0] * dim
    tokens = _tokenize(text)
    features: list[str] = list(tokens)
    for tok in tokens:
        if len(tok) >= 4:
            for i in range(len(tok) - 2):
                features.append(f"3g:{tok[i : i + 3]}")
    for feat in features:
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        idx = int.from_bytes(digest[:4], "little") % dim
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(v * v for v in vec))
    if norm == 0.0:
        return vec
    return [v / norm for v in vec]


def _cosine(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b, strict=True))


@dataclass(frozen=True)
class SearchHit:
    document: PolicyDocument
    score: float


class PolicyRetriever(Protocol):
    def search(
        self,
        query: str,
        *,
        category: Category | None = None,
        stacks: list[str] | None = None,
        caller_groups: list[str] | None = None,
        top_k: int = 3,
    ) -> list[SearchHit]: ...


def build_odata_filter(
    *,
    category: Category | None = None,
    stacks: list[str] | None = None,
    caller_groups: list[str] | None = None,
) -> str | None:
    """Build an Azure AI Search OData pre-filter for category, stack tags and ACL groups."""
    clauses: list[str] = []
    if category is not None:
        clauses.append(f"category eq '{category}'")
    if stacks:
        clean = [re.sub(r"[^a-z0-9_-]", "", s.lower()) for s in stacks if s]
        clean = [s for s in clean if s]
        if clean:
            or_expr = " or ".join(f"t eq '{s}'" for s in clean)
            clauses.append(f"applies_to/any(t: {or_expr})")
    groups = caller_groups or ["all"]
    clean_groups = [re.sub(r"[^a-z0-9_-]", "", g.lower()) for g in groups if g]
    if clean_groups:
        g_expr = " or ".join(f"g eq '{g}'" for g in clean_groups)
        clauses.append(f"allowed_groups/any(g: {g_expr})")
    return " and ".join(clauses) if clauses else None


class LocalHybridRetriever:
    """In-process hybrid BM25 (true corpus IDF) + vector RRF retriever with metadata pre-filtering.

    Mirrors Azure AI Search's pre-filtered hybrid RRF semantics so tests and benchmarks run
    reproducibly offline at $0 Azure hosting cost.
    """

    def __init__(
        self,
        documents: list[PolicyDocument] | None = None,
        *,
        rrf_k: int = 60,
        bm25_k1: float = 1.5,
        bm25_b: float = 0.75,
    ) -> None:
        self._docs = list(documents if documents is not None else ENGINEERING_STANDARDS)
        self._rrf_k = rrf_k
        self._bm25_k1 = bm25_k1
        self._bm25_b = bm25_b

        self._doc_tokens: list[list[str]] = []
        self._doc_tf: list[Counter[str]] = []
        self._doc_vecs: list[list[float]] = []
        df: Counter[str] = Counter()

        for doc in self._docs:
            full_text = f"{doc.id} {doc.title} {' '.join(doc.applies_to)} {doc.content}"
            toks = _tokenize(full_text)
            self._doc_tokens.append(toks)
            tf = Counter(toks)
            self._doc_tf.append(tf)
            for term in tf:
                df[term] += 1
            self._doc_vecs.append(deterministic_embed(full_text))

        n_docs = max(len(self._docs), 1)
        self._avgdl = sum(len(t) for t in self._doc_tokens) / n_docs
        self._idf = {
            term: math.log((n_docs - freq + 0.5) / (freq + 0.5) + 1.0) for term, freq in df.items()
        }

    def _matches_filter(
        self,
        doc: PolicyDocument,
        *,
        category: Category | None,
        stacks: list[str] | None,
        caller_groups: list[str],
    ) -> bool:
        if category is not None and doc.category != category:
            return False
        if stacks and not (set(stacks) & set(doc.applies_to)):
            return False
        if not (set(caller_groups) & set(doc.allowed_groups)):
            return False
        return True

    def _bm25_score(self, query_tokens: list[str], idx: int) -> float:
        tf = self._doc_tf[idx]
        dl = len(self._doc_tokens[idx]) or 1
        score = 0.0
        for term in query_tokens:
            freq = tf.get(term, 0)
            if freq == 0:
                continue
            idf = self._idf.get(term, 0.0)
            denom = freq + self._bm25_k1 * (1.0 - self._bm25_b + self._bm25_b * dl / self._avgdl)
            score += idf * (freq * (self._bm25_k1 + 1.0)) / denom
        return score

    def search(
        self,
        query: str,
        *,
        category: Category | None = None,
        stacks: list[str] | None = None,
        caller_groups: list[str] | None = None,
        top_k: int = 3,
    ) -> list[SearchHit]:
        groups = caller_groups or ["all"]
        candidates = [
            i
            for i, doc in enumerate(self._docs)
            if self._matches_filter(doc, category=category, stacks=stacks, caller_groups=groups)
        ]
        # If stack pre-filter returns empty (e.g. 'other' file), relax stack filter only, NEVER ACL
        if not candidates and stacks:
            candidates = [
                i
                for i, doc in enumerate(self._docs)
                if self._matches_filter(doc, category=category, stacks=None, caller_groups=groups)
            ]
        if not candidates:
            return []

        q_tokens = _tokenize(query)
        q_vec = deterministic_embed(query)

        bm25_ranked = sorted(
            candidates, key=lambda i: (-self._bm25_score(q_tokens, i), self._docs[i].id)
        )
        vec_ranked = sorted(
            candidates, key=lambda i: (-_cosine(q_vec, self._doc_vecs[i]), self._docs[i].id)
        )

        rrf_scores: dict[int, float] = {i: 0.0 for i in candidates}
        for rank, idx in enumerate(bm25_ranked, start=1):
            rrf_scores[idx] += 1.0 / (self._rrf_k + rank)
        for rank, idx in enumerate(vec_ranked, start=1):
            rrf_scores[idx] += 1.0 / (self._rrf_k + rank)

        top_indices = sorted(candidates, key=lambda i: (-rrf_scores[i], self._docs[i].id))[:top_k]
        return [
            SearchHit(document=self._docs[i], score=round(rrf_scores[i], 6)) for i in top_indices
        ]


class AzureAISearchRetriever:
    """Azure AI Search hybrid (BM25 + HNSW vector RRF) retriever authenticated via Entra IAM.

    Uses DefaultAzureCredential (Managed Identity / GitHub OIDC / Azure CLI) with zero admin keys.
    """

    def __init__(
        self,
        *,
        endpoint: str | None = None,
        index_name: str | None = None,
        client: Any = None,
        embed_fn: Any = None,
    ) -> None:
        self.endpoint = endpoint or os.environ.get("AZURE_SEARCH_ENDPOINT", "")
        self.index_name = index_name or os.environ.get(
            "AZURE_SEARCH_INDEX_NAME", "cloud-engineering-standards"
        )
        self._embed_fn = embed_fn or deterministic_embed
        if client is not None:
            self._client = client
        else:
            if not self.endpoint:
                raise ValueError("AZURE_SEARCH_ENDPOINT must be set for AzureAISearchRetriever")
            from azure.identity import DefaultAzureCredential
            from azure.search.documents import SearchClient

            self._client = SearchClient(
                endpoint=self.endpoint,
                index_name=self.index_name,
                credential=DefaultAzureCredential(),
            )

    def search(
        self,
        query: str,
        *,
        category: Category | None = None,
        stacks: list[str] | None = None,
        caller_groups: list[str] | None = None,
        top_k: int = 3,
    ) -> list[SearchHit]:
        from azure.search.documents.models import VectorizedQuery

        vector_query = VectorizedQuery(
            vector=self._embed_fn(query),
            k_nearest_neighbors=max(top_k * 2, 6),
            fields="content_vector",
        )
        odata_filter = build_odata_filter(
            category=category, stacks=stacks, caller_groups=caller_groups
        )
        results = self._client.search(
            search_text=query,
            vector_queries=[vector_query],
            filter=odata_filter,
            select=[
                "id",
                "title",
                "category",
                "applies_to",
                "allowed_groups",
                "severity",
                "content",
            ],
            top=top_k,
        )
        hits: list[SearchHit] = []
        for row in results:
            doc = PolicyDocument(
                id=row["id"],
                title=row["title"],
                category=row["category"],
                applies_to=list(row.get("applies_to", [])),
                allowed_groups=list(row.get("allowed_groups", ["all"])),
                severity=row.get("severity", "high"),
                content=row["content"],
            )
            hits.append(SearchHit(document=doc, score=float(row.get("@search.score", 0.0))))
        return hits


def build_search_index_definition(
    index_name: str = "cloud-engineering-standards",
    *,
    vector_dimensions: int = EMBEDDING_DIM,
) -> Any:
    """Build an Azure AI Search SearchIndex schema with HNSW vector search and metadata filters."""
    from azure.search.documents.indexes.models import (
        HnswAlgorithmConfiguration,
        SearchableField,
        SearchField,
        SearchFieldDataType,
        SearchIndex,
        SemanticConfiguration,
        SemanticField,
        SemanticPrioritizedFields,
        SemanticSearch,
        SimpleField,
        VectorSearch,
        VectorSearchProfile,
    )

    fields = [
        SimpleField(name="id", type=SearchFieldDataType.String, key=True, filterable=True),
        SearchableField(name="title", type=SearchFieldDataType.String),
        SimpleField(
            name="category", type=SearchFieldDataType.String, filterable=True, facetable=True
        ),
        SearchField(
            name="applies_to",
            type=SearchFieldDataType.Collection(SearchFieldDataType.String),
            filterable=True,
            facetable=True,
        ),
        SearchField(
            name="allowed_groups",
            type=SearchFieldDataType.Collection(SearchFieldDataType.String),
            filterable=True,
        ),
        SimpleField(name="severity", type=SearchFieldDataType.String, filterable=True),
        SearchableField(name="content", type=SearchFieldDataType.String),
        SearchField(
            name="content_vector",
            type=SearchFieldDataType.Collection(SearchFieldDataType.Single),
            searchable=True,
            vector_search_dimensions=vector_dimensions,
            vector_search_profile_name="hnsw-cosine",
        ),
    ]
    vector_search = VectorSearch(
        algorithms=[HnswAlgorithmConfiguration(name="hnsw-algo")],
        profiles=[
            VectorSearchProfile(name="hnsw-cosine", algorithm_configuration_name="hnsw-algo")
        ],
    )
    semantic_search = SemanticSearch(
        configurations=[
            SemanticConfiguration(
                name="standards-semantic",
                prioritized_fields=SemanticPrioritizedFields(
                    title_field=SemanticField(field_name="title"),
                    content_fields=[SemanticField(field_name="content")],
                ),
            )
        ]
    )
    return SearchIndex(
        name=index_name,
        fields=fields,
        vector_search=vector_search,
        semantic_search=semantic_search,
    )


def build_retriever(*, backend: str = "auto") -> PolicyRetriever:
    """Return AzureAISearchRetriever when configured, else LocalHybridRetriever."""
    if backend == "azure" or (backend == "auto" and os.environ.get("AZURE_SEARCH_ENDPOINT")):
        return AzureAISearchRetriever()
    if backend in ("local", "auto"):
        return LocalHybridRetriever()
    raise ValueError(f"unknown search backend {backend!r} (expected 'auto', 'local' or 'azure')")


class PolicySearchContextProvider(ContextProvider):
    """Microsoft Agent Framework ContextProvider injecting scoped AI Search standards per run.

    Instead of stuffing all 24 standards into every prompt, retrieves only top-k relevant
    standards filtered by specialist category, diff stacks, and caller ACL groups.
    """

    def __init__(
        self,
        retriever: PolicyRetriever,
        *,
        category: Category | None = None,
        stacks: list[str] | None = None,
        caller_groups: list[str] | None = None,
        top_k: int = 3,
        source_id: str | None = None,
    ) -> None:
        super().__init__(source_id=source_id or f"policy-search:{category or 'all'}")
        self._retriever = retriever
        self._category = category
        self._stacks = stacks
        self._caller_groups = caller_groups or ["all"]
        self._top_k = top_k
        self.last_retrieved_ids: list[str] = []

    async def before_run(
        self,
        *,
        agent: SupportsAgentRun,
        session: AgentSession,
        context: SessionContext,
        state: dict[str, Any],
    ) -> None:
        msgs = context.get_messages()
        query_text = "\n".join(str(m.text) for m in msgs if getattr(m, "text", None))
        hits = self._retriever.search(
            query_text,
            category=self._category,
            stacks=self._stacks,
            caller_groups=self._caller_groups,
            top_k=self._top_k,
        )
        self.last_retrieved_ids = [h.document.id for h in hits]
        state["retrieved_policy_ids"] = list(self.last_retrieved_ids)
        if not hits:
            return
        lines = [
            "Retrieved Engineering Standards (cite ONLY these rule IDs when flagging violations):"
        ]
        for hit in hits:
            d = hit.document
            lines.append(
                f"- [{d.id}] ({d.severity.value}, {d.category}, stacks={','.join(d.applies_to)}) "
                f"{d.title}: {d.content}"
            )
        context.extend_instructions(self.source_id, "\n".join(lines))
