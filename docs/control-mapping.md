# Control mapping — NIST 800-53 / FedRAMP (illustrative)

This is an **illustrative mapping**, not a compliance claim. It shows which
NIST SP 800-53 Rev. 5 controls each policy supports; FedRAMP baselines
(Low/Moderate/High) select from the same control families, so a policy that
supports a control helps evidence that control in a FedRAMP package — it does
not by itself satisfy it. Authorizing officials and assessors decide
sufficiency; most controls also need process, people, and evidence beyond a
policy definition.

| Policy | Effect (default → target) | NIST 800-53 controls supported | FedRAMP relevance | What it evidences |
|---|---|---|---|---|
| `deny-public-ip-addresses` | Audit → Deny | SC-7 (Boundary Protection), AC-4 (Information Flow Enforcement) | Moderate/High boundary controls | No direct internet exposure; ingress only via controlled entry points |
| `audit-private-endpoint-storage` | AuditIfNotExists | SC-7, SC-8 (Transmission Confidentiality and Integrity) | Moderate/High | Storage data plane reachable over private networking |
| `audit-private-endpoint-key-vault` | AuditIfNotExists | SC-7, SC-12 (Cryptographic Key Establishment and Management) | Moderate/High | Key material not reachable from public networks |
| `audit-private-endpoint-sql` | AuditIfNotExists | SC-7, SC-8 | Moderate/High | Database traffic stays on private networking |
| `enforce-minimum-tls` | Audit → Deny | SC-8, SC-13 (Cryptographic Protection), IA-5 (Authenticator Management) | All baselines | TLS 1.2+ only; no legacy protocol downgrade |
| `allowed-locations` | Audit → Deny | CM-6 (Configuration Settings), SC-7 | Data-residency / sovereignty evidence | Workloads only in approved regions |
| `require-tag` | Audit → Deny | CM-8 (System Component Inventory), PM-5 (System Inventory) | Inventory accuracy | Every resource has an owner, environment, and data classification |
| `disable-public-network-access-paas` | Audit → Deny | SC-7, AC-3 (Access Enforcement) | Moderate/High | PaaS data services not reachable from public networks |
| `require-defender-plan` | AuditIfNotExists → DeployIfNotExists | SI-4 (System Monitoring), CA-7 (Continuous Monitoring), RA-5 (Vulnerability Monitoring and Scanning) | Continuous monitoring (POA&M / ConMon) | Threat protection and vulnerability scanning actually enabled |
| `aks-disable-local-accounts` | Audit → Deny | AC-2 (Account Management), IA-2 (Identification and Authentication) | Moderate/High | No identity path that bypasses Entra ID / Conditional Access |
| `aks-require-azure-rbac` | Audit → Deny | AC-3, AC-6 (Least Privilege) | Moderate/High | Kubernetes authorization governed by Azure RBAC assignments |
| `storage-secure-transfer` | Audit → Deny | SC-8, AC-3, SI-12 (Information Handling and Retention) | All baselines | HTTPS-only storage; no anonymous public blob access |

## How to use this in an assessment

1. Assign the initiative in audit mode and export compliance state with
   `queries/compliance-summary.kql` — that export is *evidence*, dated and
   scoped to the assignment.
2. For each control above, cite the policy definition (this repo, versioned)
   plus the compliance export plus the exemption list
   (`queries/exemptions.kql`). An exemption without an owner and expiry is a
   finding, not evidence.
3. Keep the mapping honest: where a control needs more than policy (IR
   process for SI-4, inventory reconciliation for CM-8), say so in the SSP
   rather than letting the policy imply coverage it does not provide.

## Alias notes — verify before enforcing

Azure Policy field aliases change as resource providers evolve. The aliases
below are the ones this repo depends on; confirm each in your subscription
before moving any policy to Deny (`az provider show` / the Policy portal's
alias picker, or a test assignment in audit mode against known resources):

- `Microsoft.Storage/storageAccounts/minimumTlsVersion`,
  `.../publicNetworkAccess`, `.../supportsHttpsTrafficOnly`,
  `.../allowBlobPublicAccess` — stable, widely used in built-in policies.
- `Microsoft.Sql/servers/minimalTlsVersion`, `.../publicNetworkAccess` —
  stable. Note the spelling difference: SQL uses `minimalTlsVersion`,
  storage uses `minimumTlsVersion`. Getting this wrong makes a policy
  silently match nothing.
- `Microsoft.KeyVault/vaults/publicNetworkAccess`,
  `Microsoft.DocumentDB/databaseAccounts/publicNetworkAccess`,
  `Microsoft.ContainerRegistry/registries/publicNetworkAccess` — stable.
- `Microsoft.Network/privateEndpoints/privateLinkServiceConnections[*].privateLinkServiceId`
  — used in the `auditIfNotExists` existence condition. **Verify**: if the
  private endpoint lives in a different resource group than the target
  resource, `existenceScope: resourceGroup` will report false
  non-compliance. Widen the scope or standardize PE placement.
- `Microsoft.ContainerService/managedClusters/disableLocalAccounts` and
  `Microsoft.ContainerService/managedClusters/aadProfile.enableAzureRBAC` —
  **verify in your tenant**: AKS alias coverage has historically lagged the
  API, and boolean aliases can compare as strings. Test in audit mode
  against a known-good and a known-bad cluster before denying.
- `Microsoft.Security/pricings/pricingTier` — stable; plan names
  (`VirtualMachines`, `StorageAccounts`, `Containers`, `KeyVaults`) must
  match the pricing resource names in your cloud (commercial vs. Azure
  Government plan availability differs — check before assigning in Gov).

A policy whose alias does not resolve does not error loudly — it evaluates
nothing and reports compliant. Audit-mode testing against resources you
*know* are non-compliant is how you catch that.
