// Azure Policy guardrails — definitions, initiative, and assignment at subscription scope.
//
// SAFE DEFAULTS: guardrailEffect defaults to Audit and defenderEffect to
// AuditIfNotExists. Assign in audit mode first, remediate, then move to Deny
// following docs/safe-rollout.md. Do not deploy straight to Deny.
//
// This template has not been deployed against a live subscription as part of
// this repo ($0 reference implementation). Run `az bicep build` and a
// what-if deployment in a test subscription before using it anywhere real:
//   az deployment sub what-if --location eastus --template-file infra/assignment.bicep
targetScope = 'subscription'

@description('Effect for deny-capable guardrails. Audit first; Deny only after remediation and exemptions.')
@allowed([
  'Audit'
  'Deny'
  'Disabled'
])
param guardrailEffect string = 'Audit'

@description('Effect for Defender plan policies. DeployIfNotExists enables billable plans.')
@allowed([
  'AuditIfNotExists'
  'DeployIfNotExists'
  'Disabled'
])
param defenderEffect string = 'AuditIfNotExists'

@description('Azure regions resources are allowed to be created in.')
param allowedLocations array = [
  'eastus'
  'westus2'
]

@description('Region for the policy assignment managed identity.')
param assignmentLocation string = 'eastus'

@description('Set true only when defenderEffect is DeployIfNotExists: grants the assignment identity Contributor at subscription scope so remediation can write Microsoft.Security/pricings. Prefer a narrower custom role in production (see docs/remediation.md).')
param assignRemediationRole bool = false

var definitions = [
  loadJsonContent('../policies/definitions/01-deny-public-ip-addresses.json')
  loadJsonContent('../policies/definitions/02-audit-private-endpoint-storage.json')
  loadJsonContent('../policies/definitions/03-audit-private-endpoint-key-vault.json')
  loadJsonContent('../policies/definitions/04-audit-private-endpoint-sql.json')
  loadJsonContent('../policies/definitions/05-enforce-minimum-tls.json')
  loadJsonContent('../policies/definitions/06-allowed-locations.json')
  loadJsonContent('../policies/definitions/07-require-tag.json')
  loadJsonContent('../policies/definitions/08-disable-public-network-access-paas.json')
  loadJsonContent('../policies/definitions/09-require-defender-plan.json')
  loadJsonContent('../policies/definitions/10-aks-disable-local-accounts.json')
  loadJsonContent('../policies/definitions/11-aks-require-azure-rbac.json')
  loadJsonContent('../policies/definitions/12-storage-secure-transfer.json')
]

resource policyDefinitions 'Microsoft.Authorization/policyDefinitions@2023-04-01' = [
  for def in definitions: {
    name: def.name
    properties: def.properties
  }
]

var definitionIdPrefix = '${subscription().id}/providers/Microsoft.Authorization/policyDefinitions'

resource initiative 'Microsoft.Authorization/policySetDefinitions@2023-04-01' = {
  name: 'azure-policy-guardrails'
  properties: {
    displayName: 'Azure Policy guardrails (network, data, identity, governance)'
    policyType: 'Custom'
    description: 'Custom guardrails mapped to NIST 800-53 / FedRAMP controls. Audit first, then deny. See docs/safe-rollout.md.'
    metadata: {
      category: 'Governance'
      version: '1.0.0'
    }
    parameters: {
      guardrailEffect: {
        type: 'String'
        allowedValues: [
          'Audit'
          'Deny'
          'Disabled'
        ]
        defaultValue: 'Audit'
      }
      allowedLocations: {
        type: 'Array'
        defaultValue: [
          'eastus'
          'westus2'
        ]
      }
      defenderEffect: {
        type: 'String'
        allowedValues: [
          'AuditIfNotExists'
          'DeployIfNotExists'
          'Disabled'
        ]
        defaultValue: 'AuditIfNotExists'
      }
    }
    policyDefinitions: [
      {
        policyDefinitionReferenceId: 'deny-public-ip-addresses'
        policyDefinitionId: '${definitionIdPrefix}/deny-public-ip-addresses'
        parameters: { effect: { value: '[parameters(\'guardrailEffect\')]' } }
      }
      {
        policyDefinitionReferenceId: 'audit-private-endpoint-storage'
        policyDefinitionId: '${definitionIdPrefix}/audit-private-endpoint-storage'
        parameters: { effect: { value: 'AuditIfNotExists' } }
      }
      {
        policyDefinitionReferenceId: 'audit-private-endpoint-key-vault'
        policyDefinitionId: '${definitionIdPrefix}/audit-private-endpoint-key-vault'
        parameters: { effect: { value: 'AuditIfNotExists' } }
      }
      {
        policyDefinitionReferenceId: 'audit-private-endpoint-sql'
        policyDefinitionId: '${definitionIdPrefix}/audit-private-endpoint-sql'
        parameters: { effect: { value: 'AuditIfNotExists' } }
      }
      {
        policyDefinitionReferenceId: 'enforce-minimum-tls'
        policyDefinitionId: '${definitionIdPrefix}/enforce-minimum-tls'
        parameters: { effect: { value: '[parameters(\'guardrailEffect\')]' } }
      }
      {
        policyDefinitionReferenceId: 'allowed-locations'
        policyDefinitionId: '${definitionIdPrefix}/allowed-locations'
        parameters: {
          effect: { value: '[parameters(\'guardrailEffect\')]' }
          allowedLocations: { value: '[parameters(\'allowedLocations\')]' }
        }
      }
      {
        policyDefinitionReferenceId: 'require-tag-owner'
        policyDefinitionId: '${definitionIdPrefix}/require-tag'
        parameters: {
          effect: { value: '[parameters(\'guardrailEffect\')]' }
          tagName: { value: 'owner' }
        }
      }
      {
        policyDefinitionReferenceId: 'require-tag-environment'
        policyDefinitionId: '${definitionIdPrefix}/require-tag'
        parameters: {
          effect: { value: '[parameters(\'guardrailEffect\')]' }
          tagName: { value: 'environment' }
        }
      }
      {
        policyDefinitionReferenceId: 'require-tag-data-classification'
        policyDefinitionId: '${definitionIdPrefix}/require-tag'
        parameters: {
          effect: { value: '[parameters(\'guardrailEffect\')]' }
          tagName: { value: 'data-classification' }
        }
      }
      {
        policyDefinitionReferenceId: 'disable-public-network-access-paas'
        policyDefinitionId: '${definitionIdPrefix}/disable-public-network-access-paas'
        parameters: { effect: { value: '[parameters(\'guardrailEffect\')]' } }
      }
      {
        policyDefinitionReferenceId: 'require-defender-plan-virtualmachines'
        policyDefinitionId: '${definitionIdPrefix}/require-defender-plan'
        parameters: {
          effect: { value: '[parameters(\'defenderEffect\')]' }
          planName: { value: 'VirtualMachines' }
        }
      }
      {
        policyDefinitionReferenceId: 'require-defender-plan-storageaccounts'
        policyDefinitionId: '${definitionIdPrefix}/require-defender-plan'
        parameters: {
          effect: { value: '[parameters(\'defenderEffect\')]' }
          planName: { value: 'StorageAccounts' }
        }
      }
      {
        policyDefinitionReferenceId: 'require-defender-plan-containers'
        policyDefinitionId: '${definitionIdPrefix}/require-defender-plan'
        parameters: {
          effect: { value: '[parameters(\'defenderEffect\')]' }
          planName: { value: 'Containers' }
        }
      }
      {
        policyDefinitionReferenceId: 'require-defender-plan-keyvaults'
        policyDefinitionId: '${definitionIdPrefix}/require-defender-plan'
        parameters: {
          effect: { value: '[parameters(\'defenderEffect\')]' }
          planName: { value: 'KeyVaults' }
        }
      }
      {
        policyDefinitionReferenceId: 'aks-disable-local-accounts'
        policyDefinitionId: '${definitionIdPrefix}/aks-disable-local-accounts'
        parameters: { effect: { value: '[parameters(\'guardrailEffect\')]' } }
      }
      {
        policyDefinitionReferenceId: 'aks-require-azure-rbac'
        policyDefinitionId: '${definitionIdPrefix}/aks-require-azure-rbac'
        parameters: { effect: { value: '[parameters(\'guardrailEffect\')]' } }
      }
      {
        policyDefinitionReferenceId: 'storage-secure-transfer'
        policyDefinitionId: '${definitionIdPrefix}/storage-secure-transfer'
        parameters: { effect: { value: '[parameters(\'guardrailEffect\')]' } }
      }
    ]
  }
  dependsOn: [
    policyDefinitions
  ]
}

resource assignment 'Microsoft.Authorization/policyAssignments@2022-06-01' = {
  name: 'azure-policy-guardrails'
  location: assignmentLocation
  // Managed identity is required for DeployIfNotExists remediation
  // (Defender plans). It is harmless in audit mode.
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    displayName: 'Azure Policy guardrails'
    policyDefinitionId: initiative.id
    enforcementMode: 'Default'
    parameters: {
      guardrailEffect: { value: guardrailEffect }
      allowedLocations: { value: allowedLocations }
      defenderEffect: { value: defenderEffect }
    }
  }
}

// Contributor (b24988ac-6180-42a0-ab88-20f7382dd24c) at subscription scope.
// Only created when explicitly requested; a narrower custom role that can
// write Microsoft.Security/pricings/* is preferred in production.
resource remediationRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (assignRemediationRole) {
  name: guid(subscription().id, assignment.id, 'defender-remediation')
  properties: {
    principalId: assignment.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: '${subscription().id}/providers/Microsoft.Authorization/roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c'
  }
}

output initiativeId string = initiative.id
output assignmentId string = assignment.id
output assignmentPrincipalId string = assignment.identity.principalId
