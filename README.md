# Multi-Agent PR & Cloud Architecture Reviewer (Microsoft Agent Framework + Azure AI Search)

An automated pull-request architecture reviewer built on **Microsoft Agent
Framework** (`WorkflowBuilder` parallel fan-out/fan-in, `ContextProvider`,
`AgentMiddleware`), **Azure AI Search** (pre-filtered hybrid BM25 + HNSW vector
search with ACL trimming), **Azure AI Foundry** (`DefaultAzureCredential` /
Entra Managed Identity), **OpenTelemetry**, **MCP**, and **Azure Bicep**.

Runs automatically on every GitHub Pull Request (`on: pull_request`), retrieves
only the scoped engineering standards relevant to the diff's stacks and
specialist domain (avoiding full-repo/full-handbook context stuffing), posts an
idempotent Markdown review comment, and uploads **SARIF 2.1.0** findings to
GitHub Code Scanning.

## Architecture

```
GitHub PR Event (opened / synchronize)
   │  git diff origin/<base>...HEAD
   ▼
[IntakePreScanExecutor]  ($0 static pre-scan: secrets, public DB, wildcard IAM, verify=False, USER root)
   │
   ├──────────────────┬──────────────────┐   MAF WorkflowBuilder.add_fan_out_edges()
   ▼                  ▼                  ▼
[Security Agent]  [Reliability Agent]  [Cost Agent]
   │                  │                  │
   │  PolicySearchContextProvider (Azure AI Search hybrid BM25 + HNSW vector + OData category/stack/ACL pre-filter)
   │  AgentMiddleware: SecretRedactionMiddleware → BudgetGuardMiddleware → OTelTracingMiddleware
   │  BaseChatClient: AzureFoundryChatClient (Entra IAM) OR AnthropicChatClient (ephemeral prompt cache)
   └──────────────────┬──────────────────┘   MAF WorkflowBuilder.add_fan_in_edges()
                      ▼
            [SynthesizerExecutor]
              • Deterministic line-citation gate (rejects hallucinated file/line)
              • Deterministic policy-ID grounding gate (rejects unretrieved rule IDs)
              • Severity-ordered deduplication
                      │
                      ▼
       PR Markdown Comment + SARIF 2.1.0 + OpenTelemetry Spans
```

## Layout

| Folder | Contents |
|---|---|
| `src/pr_reviewer/` | MAF parallel workflow (`workflow.py`), Azure AI Search + local hybrid RRF retriever & `ContextProvider` (`search.py`), dual Foundry/Anthropic clients (`clients.py`), MAF middleware (`middleware.py`), static pre-scanner (`prescan.py`), OTel (`telemetry.py`), read-only MCP v2 server (`mcp_tools.py`), Markdown/SARIF reporting (`reporting.py`), CLI & benchmark runner |
| `evals/` | 20 labeled PR diffs (`cases.yaml`: 16 buggy + 4 clean) and live 4-way ablation results (`results/`) |
| `infra/azure/` | Reference Azure Bicep deployment (Container Apps, User-Assigned Managed Identity, Azure AI Search with `disableLocalAuth: true`, Key Vault, Log Analytics + App Insights) |
| `.github/workflows/` | CI (`ci.yml`) and automatic PR review + SARIF Code Scanning (`pr-review.yml`) |
| `docs/decisions/` | Architecture decision record (`0001-multi-agent-vs-single-agent-and-ai-search.md`) |

## 20-PR 4-Way Benchmark Ablation (Live Results)

Scored across 20 PR fixtures (16 buggy covering 20 ground-truth defects across
Bicep, Terraform, Dockerfiles, Python services, and GitHub Actions + 4 clean
PRs to measure False-Positive Rate) on `claude-haiku-5-5` (`$0.045` total live
spend, 95% bootstrap CIs over PRs):

| Config | Recall (95% CI) | Precision (95% CI) | F1 (95% CI) | Clean-PR FPR | Avg Input Tok | p50 ms | Total $ |
|---|---|---|---|---|---|---|---|
| `static-only` | 0.40 (0.20–0.62) | 1.00 (1.00–1.00) | 0.57 (0.33–0.77) | 0.00 (0/4) | 0 | 0 | $0.0000 |
| `single-agent` (generalist + AI Search) | 0.95 (0.85–1.00) | 0.66 (0.54–0.80) | 0.78 (0.67–0.89) | 0.25 (1/4) | 269 | 3502 | $0.0077 |
| `multi-agent-no-rag` (3 parallel, no RAG) | 1.00 (1.00–1.00) | 0.48 (0.39–0.58) | 0.65 (0.56–0.73) | 1.00 (4/4) | 807 | 4530 | $0.0207 |
| `multi-agent-rag` (3 parallel + scoped AI Search) | 1.00 (1.00–1.00) | 0.57 (0.47–0.72) | 0.73 (0.64–0.84) | 0.25 (1/4) | 807 | 3380 | $0.0171 |

Key measured takeaways ([ADR 0001](docs/decisions/0001-multi-agent-vs-single-agent-and-ai-search.md)):

- **Scoped AI Search RAG is essential for multi-agent review:** Adding
  category/stack-filtered retrieval cut Clean-PR false positives from **1.00
  (4/4) → 0.25 (1/4)**, reduced extra findings by **32%**, lowered p50 latency
  by **25%** (4.5s → 3.4s), and lowered cost by **17%**.
- **Honest trade-off:** `multi-agent-rag` achieved **100% recall (20/20)** in
  parallel wall-clock time (3.38s p50), while `single-agent` + AI Search
  delivered higher precision (`0.66` vs. `0.57`) and F1 (`0.78` vs. `0.73`) at
  **2.2× lower cost** (`$0.0004`/PR vs. `$0.0009`/PR).

## Supply-Chain & Security Hygiene

- Pins clean `agent-framework-core==1.27.0` in `uv.lock` (explicitly avoiding
  the compromised `agent-framework` 1.26.1/1.26.2 PyPI meta-package versions).
- Zero static Azure API keys: both `AzureFoundryChatClient` and
  `AzureAISearchRetriever` authenticate via Entra `DefaultAzureCredential`
  (Managed Identity / GitHub OIDC federation).
- Pre-filtered ACL security trimming (`allowed_groups/any(...)`) ensures
  restricted internal standards (`SEC-008`) are never returned to unauthorized
  callers.

## Local Setup & Usage

```bash
uv sync --frozen
uv run ruff check
uv run pytest -v

# Run a PR review on any unified diff (defaults to local hybrid BM25+vector index)
uv run --env-file .env python -m pr_reviewer.cli \
    --diff-file pr.diff \
    --mode multi-agent-rag \
    --provider anthropic \
    --markdown-out review.md \
    --sarif-out review.sarif \
    --fail-on critical

# Or target Azure AI Foundry + Azure AI Search via Entra DefaultAzureCredential
uv run python -m pr_reviewer.cli \
    --diff-file pr.diff \
    --mode multi-agent-rag \
    --provider azure-foundry \
    --search-backend azure

# Reproduce the 20-PR 4-way benchmark ablation
uv run --env-file .env python -m pr_reviewer.eval_benchmark
```
