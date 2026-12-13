# 0001: Single-Agent vs. Parallel Multi-Agent Fan-Out and Scoped AI Search Retrieval

Date: 2026-12-13
Status: accepted

## Problem

Teams adopting multi-agent frameworks for automated pull-request review often
deploy parallel specialist agents without measuring two questions:

1. Does splitting a PR review across parallel specialists (`Security`,
   `Reliability`, `Cost`) actually outperform a single generalist agent on
   recall, precision, false positives, latency, and cost?
2. What does scoped hybrid retrieval (Azure AI Search BM25 + vector RRF with
   category/stack/ACL pre-filtering injected via Microsoft Agent Framework
   `ContextProvider`) change compared to letting specialists review diffs
   without retrieved organizational standards?

## Experiment

Evaluated four configurations across 20 synthetic PR diffs (`evals/cases.yaml`:
16 buggy PRs covering 20 ground-truth defects across Bicep, Terraform,
Dockerfiles, Python services, and GitHub Actions, plus 4 clean PRs with zero
defects to measure false-positive rate). All LLM configs ran live on
`claude-haiku-5-5` (`$0.045` total spend across 60 live LLM PR runs), scored
against ground truth with 2,000-resample bootstrap 95% confidence intervals
over PRs (`evals/results/summary.md`).

| Config | Recall (95% CI) | Precision (95% CI) | F1 (95% CI) | Clean-PR FPR | Avg Input Tok | p50 ms | Total $ |
|---|---|---|---|---|---|---|---|
| `static-only` | 0.40 (0.20–0.62) | 1.00 (1.00–1.00) | 0.57 (0.33–0.77) | 0.00 (0/4) | 0 | 0 | $0.0000 |
| `single-agent` (generalist + AI Search) | 0.95 (0.85–1.00) | 0.66 (0.54–0.80) | 0.78 (0.67–0.89) | 0.25 (1/4) | 269 | 3502 | $0.0077 |
| `multi-agent-no-rag` (3 parallel, no RAG) | 1.00 (1.00–1.00) | 0.48 (0.39–0.58) | 0.65 (0.56–0.73) | 1.00 (4/4) | 807 | 4530 | $0.0207 |
| `multi-agent-rag` (3 parallel + scoped AI Search) | 1.00 (1.00–1.00) | 0.57 (0.47–0.72) | 0.73 (0.64–0.84) | 0.25 (1/4) | 807 | 3380 | $0.0171 |

## Findings

1. **Unconstrained multi-agent fan-out over-triggers without scoped RAG:**
   `multi-agent-no-rag` hit 1.00 recall (20/20) but flagged **4/4 clean PRs
   (1.00 FPR)** and generated 22 extra findings (precision 0.48, F1 0.65).
   Each specialist felt pressure to emit something in its lane without
   explicit organizational criteria.
2. **Scoped hybrid AI Search retrieval materially stabilizes multi-agent review:**
   Comparing `multi-agent-no-rag` to `multi-agent-rag` on the exact same
   parallel MAF workflow, injecting top-4 category/stack-filtered standards
   via `PolicySearchContextProvider` + deterministic policy-ID grounding:
   - Cut Clean-PR false-positive rate from **1.00 (4/4) → 0.25 (1/4)**;
   - Reduced total extra findings by **32% (22 → 15)** and raised F1
     (`0.65 → 0.73`);
   - Reduced median latency by **25% (4,530 ms → 3,380 ms)** and cost by
     **17% ($0.0207 → $0.0171)** because grounded specialists emitted fewer
     speculative output tokens.
3. **Single-agent + AI Search vs. Multi-agent + AI Search is a real trade-off:**
   Overall F1 confidence intervals overlap (`single-agent` 0.67–0.89 vs.
   `multi-agent-rag` 0.64–0.84). `multi-agent-rag` achieved **1.00 recall**
   (catching both security and reliability flaws on multi-concern PRs like
   `PR11` where `single-agent` missed 1/20) at comparable wall-clock latency
   (3.38s vs. 3.50s p50 thanks to parallel fan-out), while `single-agent`
   delivered higher precision (0.66 vs. 0.57) at **2.2× lower cost**
   (`$0.0004`/PR vs. `$0.0009`/PR).

## Decision

- Keep `static-only` as the mandatory $0 pre-scan step (catches 40% of
  high-severity defects with 1.00 precision before any tokens are spent).
- Always run LLM reviewers with **scoped hybrid AI Search retrieval**—never
  deploy unconstrained `multi-agent-no-rag` in CI due to alert fatigue.
- Recommend routing routine single-stack PRs to `single-agent` (best F1 and
  lowest cost) and high-risk infrastructure/IAM/multi-stack PRs to
  `multi-agent-rag` (100% measured recall in parallel wall-clock time).

## Limitations

- 20 synthetic PR fixtures (16 buggy, 4 clean), 1 trial per config on one
  model (`claude-haiku-5-5`). Intervals are wide on `n=20`; production
  rollout should continuously expand the fixture set from real accepted vs.
  dismissed PR comments.
- Several "false positives" on buggy PRs were legitimate secondary concerns
  (e.g., flagging missing error handling alongside a planted SQL injection);
  strict scoring counts any finding outside the labeled ground truth as `fp`.
