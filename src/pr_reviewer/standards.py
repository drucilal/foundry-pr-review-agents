"""Public cloud engineering standards corpus indexed into Azure AI Search / LocalHybridRetriever.

All standards are generic industry best practices (CIS, OWASP, AWS/Azure Well-Architected)
with zero employer-specific content.
"""

from __future__ import annotations

from pr_reviewer.schemas import PolicyDocument, Severity

ENGINEERING_STANDARDS: list[PolicyDocument] = [
    # --- SECURITY & IAM (8 standards) ---
    PolicyDocument(
        id="SEC-001",
        title="Least-Privilege IAM & RBAC (No Wildcard Actions or Owner Roles)",
        category="security",
        applies_to=["terraform", "bicep"],
        allowed_groups=["all", "platform-eng", "security-eng"],
        severity=Severity.CRITICAL,
        content=(
            "Never grant wildcard IAM actions (e.g., '*', 's3:*', 'bedrock:*') or broad built-in "
            "Azure roles (Owner, Contributor) to workload managed identities. Scope actions to the "
            "exact operations required and restrict resource ARNs/scopes to specific targets."
        ),
    ),
    PolicyDocument(
        id="SEC-002",
        title="Private Network Isolation for Databases & Storage",
        category="security",
        applies_to=["terraform", "bicep"],
        allowed_groups=["all", "platform-eng", "security-eng"],
        severity=Severity.CRITICAL,
        content=(
            "Managed databases (RDS, Azure PostgreSQL Flexible Server, Storage Accounts) must "
            "disable public network access (publicly_accessible = false / publicNetworkAccess: "
            "'Disabled'), enable encryption at rest, and restrict ingress strictly to application "
            "security groups or private endpoints—never 0.0.0.0/0."
        ),
    ),
    PolicyDocument(
        id="SEC-003",
        title="Zero Hardcoded Secrets & Managed Identity First",
        category="security",
        applies_to=["terraform", "bicep", "python", "docker", "github-actions"],
        allowed_groups=["all", "platform-eng", "security-eng"],
        severity=Severity.CRITICAL,
        content=(
            "Never hardcode API keys, database passwords, SAS tokens, or client secrets in code, "
            "IaC defaults, Docker ENV instructions, or workflow YAML. Authenticate to Azure AI "
            "Foundry, Azure AI Search, and AWS Bedrock with Managed Identities / IAM roles and "
            "inject unavoidable external keys from Key Vault or Secrets Manager."
        ),
    ),
    PolicyDocument(
        id="SEC-004",
        title="Non-Root Container Execution & Minimal Base Images",
        category="security",
        applies_to=["docker"],
        allowed_groups=["all", "platform-eng"],
        severity=Severity.HIGH,
        content=(
            "Production Dockerfiles must create and switch to a non-root USER before ENTRYPOINT "
            "or CMD, pin base image tags instead of ':latest', and avoid copying '.env' files or "
            "build credentials into image layers."
        ),
    ),
    PolicyDocument(
        id="SEC-005",
        title="TLS Verification & Safe Subprocess / SQL Execution",
        category="security",
        applies_to=["python"],
        allowed_groups=["all", "security-eng"],
        severity=Severity.CRITICAL,
        content=(
            "Never disable TLS certificate validation (verify=False), never execute shell commands "
            "with shell=True using untrusted inputs, and never interpolate variables into SQL "
            "queries via f-strings—always use parameterized queries."
        ),
    ),
    PolicyDocument(
        id="SEC-006",
        title="GitHub Actions Least-Privilege Permissions & Pinned Actions",
        category="security",
        applies_to=["github-actions"],
        allowed_groups=["all", "platform-eng", "security-eng"],
        severity=Severity.HIGH,
        content=(
            "GitHub Actions workflows must declare minimal explicit 'permissions' blocks (never "
            "'write-all'), avoid interpolating untrusted pull_request title/body directly inside "
            "inline 'run:' shell scripts (script injection), and prefer OIDC federation over "
            "long-lived cloud keys."
        ),
    ),
    PolicyDocument(
        id="SEC-007",
        title="Prompt Injection & Untrusted Tool-Output Boundaries",
        category="security",
        applies_to=["python"],
        allowed_groups=["all", "security-eng"],
        severity=Severity.HIGH,
        content=(
            "LLM agent code that invokes write tools must enforce explicit allowlists, parameter "
            "validation, and approval or policy gates in deterministic code rather than relying "
            "solely on system prompt instructions to block untrusted user or retrieved text."
        ),
    ),
    PolicyDocument(
        id="SEC-008",
        title="Sensitive Internal Audit & Key Rotation Policy (Security-Eng Only)",
        category="security",
        applies_to=["terraform", "bicep", "python"],
        allowed_groups=["security-eng"],
        severity=Severity.HIGH,
        content=(
            "Restricted security-engineering policy: customer-managed KMS/Key Vault keys (CMK) "
            "with 90-day automated rotation are mandatory for Tier-0 regulated stores."
        ),
    ),
    # --- RELIABILITY & DISTRIBUTED SYSTEMS (8 standards) ---
    PolicyDocument(
        id="REL-001",
        title="Explicit Network Timeouts on All Outbound HTTP & SDK Calls",
        category="reliability",
        applies_to=["python"],
        allowed_groups=["all", "platform-eng"],
        severity=Severity.HIGH,
        content=(
            "Every outbound HTTP request (requests, httpx, aiohttp) and model/database client call "
            "must configure an explicit timeout. Calls without timeouts hang worker threads or "
            "async event loops indefinitely during upstream partial outages."
        ),
    ),
    PolicyDocument(
        id="REL-002",
        title="Idempotency Keys & Multi-Replica Concurrency Safety for Writes",
        category="reliability",
        applies_to=["python", "terraform", "bicep"],
        allowed_groups=["all", "platform-eng"],
        severity=Severity.HIGH,
        content=(
            "Mutating API endpoints, payment/billing operations, and retried background jobs must "
            "enforce idempotency via durable database uniqueness constraints (e.g., Postgres "
            "ON CONFLICT DO NOTHING) rather than in-process locks or check-then-act races that "
            "fail under multiple replicas."
        ),
    ),
    PolicyDocument(
        id="REL-003",
        title="Bounded Retries with Exponential Backoff & Explicit Exception Handling",
        category="reliability",
        applies_to=["python"],
        allowed_groups=["all", "platform-eng"],
        severity=Severity.HIGH,
        content=(
            "Never write unbounded 'while True' retry loops or swallow exceptions with bare "
            "'except: pass'. Retry only transient errors (429/5xx/timeouts) with a strict max "
            "attempt limit, exponential backoff + jitter, and structured error logging."
        ),
    ),
    PolicyDocument(
        id="REL-004",
        title="Health Probes & Multi-Replica High Availability for Services",
        category="reliability",
        applies_to=["terraform", "bicep", "docker"],
        allowed_groups=["all", "platform-eng"],
        severity=Severity.MEDIUM,
        content=(
            "Production stateless container services (ECS Fargate, Azure Container Apps, AKS) "
            "should run minReplicas / desired_count >= 2 across availability zones with liveness "
            "and readiness health checks so rolling deployments and host failures stay online."
        ),
    ),
    PolicyDocument(
        id="REL-005",
        title="Structured Audit Logging & Database Backup Protection",
        category="reliability",
        applies_to=["terraform", "bicep"],
        allowed_groups=["all", "platform-eng"],
        severity=Severity.HIGH,
        content=(
            "Production relational databases must enable automated backups and deletion protection "
            "(skip_final_snapshot = false / backupRetentionDays >= 7). Never disable backups on "
            "stateful production stores."
        ),
    ),
    PolicyDocument(
        id="REL-006",
        title="Async Event-Loop Safety (No Blocking Calls Inside Async Handlers)",
        category="reliability",
        applies_to=["python"],
        allowed_groups=["all", "platform-eng"],
        severity=Severity.HIGH,
        content=(
            "Never call synchronous blocking I/O (time.sleep, requests.get, blocking DB drivers) "
            "directly inside 'async def' coroutines; use async clients (httpx.AsyncClient, "
            "asyncio.sleep) or offload to a thread pool to avoid starving concurrent requests."
        ),
    ),
    PolicyDocument(
        id="REL-007",
        title="Deterministic Bounds on LLM Agent Loops & Tool Calls",
        category="reliability",
        applies_to=["python"],
        allowed_groups=["all", "platform-eng"],
        severity=Severity.HIGH,
        content=(
            "Agent execution loops must enforce a hard maximum step/iteration count, per-run "
            "token/spend ceiling, and structured schema validation before executing side effects."
        ),
    ),
    PolicyDocument(
        id="REL-008",
        title="CI Concurrency Cancellation & Frozen Lockfiles",
        category="reliability",
        applies_to=["docker", "github-actions"],
        allowed_groups=["all", "platform-eng"],
        severity=Severity.MEDIUM,
        content=(
            "Docker builds and CI pipelines must install dependencies from frozen lockfiles "
            "(uv sync --frozen / pip --require-hashes) so builds are reproducible and protected "
            "against unpinned transitive package drift."
        ),
    ),
    # --- CLOUD COST & ARCHITECTURE (8 standards) ---
    PolicyDocument(
        id="COST-001",
        title="Log & Telemetry Retention Caps (Never Infinite Retention)",
        category="cost",
        applies_to=["terraform", "bicep"],
        allowed_groups=["all", "platform-eng"],
        severity=Severity.MEDIUM,
        content=(
            "Always configure explicit log retention policies (e.g., 30–90 days on CloudWatch "
            "Log Groups and Azure Log Analytics Workspaces). Unbounded log retention causes "
            "compounding storage bills."
        ),
    ),
    PolicyDocument(
        id="COST-002",
        title="Right-Sized Compute, Scale-to-Zero / Autoscale Bounds & GPU Guardrails",
        category="cost",
        applies_to=["terraform", "bicep"],
        allowed_groups=["all", "platform-eng"],
        severity=Severity.HIGH,
        content=(
            "Avoid over-provisioned default instance SKUs (e.g., db.r6g.8xlarge or 16-vCPU "
            "containers for dev/standard API workloads) and always set an upper 'maxReplicas' / "
            "autoscaling cap to prevent runaway traffic or retry storms from spiking cloud spend."
        ),
    ),
    PolicyDocument(
        id="COST-003",
        title="Eliminate N+1 Database & LLM API Calls Inside Loops",
        category="cost",
        applies_to=["python"],
        allowed_groups=["all", "platform-eng"],
        severity=Severity.HIGH,
        content=(
            "Avoid issuing individual database queries or LLM API calls per item inside unbounded "
            "loops (N+1 pattern). Batch queries, pre-filter via hybrid search, or parallelize with "
            "bounded concurrency and result caching."
        ),
    ),
    PolicyDocument(
        id="COST-004",
        title="LLM Model Tiering & Prompt Caching for High-Volume Workflows",
        category="cost",
        applies_to=["python"],
        allowed_groups=["all", "platform-eng"],
        severity=Severity.MEDIUM,
        content=(
            "Default routine classification, extraction, and triage nodes to fast/small models "
            "(e.g., Haiku / gpt-4o-mini) with prompt caching on static system prefixes rather than "
            "routing every call to frontier/opus-tier models without measured accuracy lift."
        ),
    ),
    PolicyDocument(
        id="COST-005",
        title="Scoped Hybrid Retrieval Instead of Full-Corpus Context Stuffing",
        category="cost",
        applies_to=["python"],
        allowed_groups=["all", "platform-eng"],
        severity=Severity.HIGH,
        content=(
            "Do not load entire policy handbooks or full repositories into every LLM prompt. "
            "Retrieve only top-k relevant chunks via metadata-filtered hybrid search (Azure AI "
            "Search / pgvector) to reduce input token cost and improve grounding precision."
        ),
    ),
    PolicyDocument(
        id="COST-006",
        title="Storage Lifecycle Policies & Unattached Resource Cleanup",
        category="cost",
        applies_to=["terraform", "bicep"],
        allowed_groups=["all", "platform-eng"],
        severity=Severity.MEDIUM,
        content=(
            "Object storage buckets and Azure Storage Accounts holding transient artifacts or "
            "logs should define lifecycle expiration/tiering rules (e.g., Cool/Archive/Delete) "
            "rather than retaining stale blobs indefinitely in Hot storage."
        ),
    ),
    PolicyDocument(
        id="COST-007",
        title="Multi-Stage Docker Builds & Layer Caching Order",
        category="cost",
        applies_to=["docker"],
        allowed_groups=["all", "platform-eng"],
        severity=Severity.LOW,
        content=(
            "Copy dependency manifests (pyproject.toml, uv.lock) and install dependencies before "
            "copying application source code so code edits do not invalidate dependency layers "
            "and bloat CI build time and registry storage."
        ),
    ),
    PolicyDocument(
        id="COST-008",
        title="Unbounded LLM max_tokens & Missing Spend Guardrails",
        category="cost",
        applies_to=["python"],
        allowed_groups=["all", "platform-eng"],
        severity=Severity.MEDIUM,
        content=(
            "Set explicit max_tokens limits and per-run spend/token budgets in agent middleware "
            "so runaway generation or repeated retries cannot exhaust monthly model quotas."
        ),
    ),
]
