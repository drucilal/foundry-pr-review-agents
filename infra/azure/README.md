# Azure Reference Deployment (Bicep)

Reference infrastructure for deploying `foundry-pr-review-agents` on Azure using:

- **Azure AI Foundry** (model inference authenticated via User-Assigned Managed Identity — zero static API keys)
- **Azure AI Search** (`disableLocalAuth: true`, `publicNetworkAccess: 'Disabled'`, `semanticSearch: 'standard'`, RBAC `Search Index Data Reader` scoped to the workload identity)
- **Azure Container Apps** (`minReplicas: 2`, `maxReplicas: 6`, internal ingress)
- **Azure Key Vault** (RBAC authorization, soft-delete + purge protection, private network access)
- **Log Analytics Workspace + Application Insights** (30-day retention cap per `COST-001` + OpenTelemetry span ingestion)

## Notes

- This directory is a reference Bicep blueprint; CI does not provision live Azure resources.
- To create and populate the Azure AI Search index schema (`cloud-engineering-standards`), use `pr_reviewer.search.build_search_index_definition()` with `SearchIndexClient` and `DefaultAzureCredential`.
- For GitHub Actions (`on: pull_request`), configure Azure Workload Identity Federation (OIDC) with `id-token: write` rather than storing long-lived service principal secrets.
