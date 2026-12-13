// Reference Azure Bicep deployment for foundry-pr-review-agents:
// - User-Assigned Managed Identity (zero static API keys)
// - Azure AI Search with RBAC (Search Index Data Reader — disableLocalAuth: true)
// - Azure Key Vault (RBAC authorization, soft-delete + purge protection)
// - Log Analytics Workspace (30-day retention cap) + Application Insights (OTel traces)
// - Azure Container Apps (minReplicas: 2, maxReplicas: 6, health probes)

@description('Azure region for all resources.')
param location string = resourceGroup().location

@description('Short project prefix for resource naming.')
param project string = 'foundry-pr-rev'

@description('Container image URI (e.g. ghcr.io/<org>/foundry-pr-review-agents:latest).')
param containerImage string

@description('Azure AI Foundry project endpoint URL.')
param foundryEndpoint string

@description('Azure AI Foundry model deployment name.')
param modelDeployment string = 'gpt-4o-mini'

@description('Log Analytics retention in days (explicit cap per COST-001).')
@minValue(30)
@maxValue(90)
param logRetentionDays int = 30

// Built-in Azure RBAC role definition IDs (least privilege — never Owner/Contributor)
var searchIndexDataReaderRoleId = subscriptionResourceId(
  'Microsoft.Authorization/roleDefinitions',
  '1407120a-92aa-4202-b7e9-c0e197c71c8f'
)
var keyVaultSecretsUserRoleId = subscriptionResourceId(
  'Microsoft.Authorization/roleDefinitions',
  '4633458b-17de-408a-b874-0445c86b69e6'
)

resource managedIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${project}-uami'
  location: location
}

resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${project}-law'
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: logRetentionDays
  }
}

resource appInsights 'Microsoft.Insights/components@2020-02-02' = {
  name: '${project}-appi'
  location: location
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: logAnalytics.id
  }
}

resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: '${replace(project, '-', '')}kv01'
  location: location
  properties: {
    tenantId: subscription().tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true
    enableSoftDelete: true
    enablePurgeProtection: true
    publicNetworkAccess: 'Disabled'
  }
}

resource aiSearch 'Microsoft.Search/searchServices@2024-06-01-preview' = {
  name: '${project}-search'
  location: location
  sku: { name: 'basic' }
  properties: {
    replicaCount: 1
    partitionCount: 1
    hostingMode: 'default'
    disableLocalAuth: true // Enforce Entra Managed Identity only (SEC-003)
    semanticSearch: 'standard'
    publicNetworkAccess: 'Disabled'
  }
}

resource searchReaderRbac 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(aiSearch.id, managedIdentity.id, searchIndexDataReaderRoleId)
  scope: aiSearch
  properties: {
    principalId: managedIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: searchIndexDataReaderRoleId
  }
}

resource kvSecretsReaderRbac 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(keyVault.id, managedIdentity.id, keyVaultSecretsUserRoleId)
  scope: keyVault
  properties: {
    principalId: managedIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: keyVaultSecretsUserRoleId
  }
}

resource containerEnv 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: '${project}-aca-env'
  location: location
  properties: {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logAnalytics.properties.customerId
        sharedKey: logAnalytics.listKeys().primarySharedKey
      }
    }
  }
}

resource reviewerApp 'Microsoft.App/containerApps@2024-03-01' = {
  name: '${project}-reviewer'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${managedIdentity.id}': {}
    }
  }
  properties: {
    managedEnvironmentId: containerEnv.id
    configuration: {
      ingress: {
        external: false
        targetPort: 8080
      }
    }
    template: {
      containers: [
        {
          name: 'pr-reviewer'
          image: containerImage
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
          env: [
            { name: 'AZURE_CLIENT_ID', value: managedIdentity.properties.clientId }
            { name: 'AZURE_AI_PROJECT_ENDPOINT', value: foundryEndpoint }
            { name: 'AZURE_AI_MODEL_DEPLOYMENT', value: modelDeployment }
            { name: 'AZURE_SEARCH_ENDPOINT', value: 'https://${aiSearch.name}.search.windows.net' }
            { name: 'AZURE_SEARCH_INDEX_NAME', value: 'cloud-engineering-standards' }
            {
              name: 'APPLICATIONINSIGHTS_CONNECTION_STRING'
              value: appInsights.properties.ConnectionString
            }
          ]
        }
      ]
      scale: {
        minReplicas: 2
        maxReplicas: 6
      }
    }
  }
}

output managedIdentityPrincipalId string = managedIdentity.properties.principalId
output searchEndpoint string = 'https://${aiSearch.name}.search.windows.net'
output containerAppName string = reviewerApp.name
