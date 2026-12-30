# Azure Policy guardrails

Azure governance as code: custom Azure Policy definitions and an initiative
that keep an Azure estate inside guardrails — no public IPs, private
connectivity for data services, TLS 1.2+, approved regions, required tags,
Defender plans on, and AKS identity done right — each mapped to the NIST
800-53 / FedRAMP controls it supports.

> **Reference implementation — audit first.** Every deny-capable policy
> defaults to `Audit`. Assign in audit mode, remediate, and only then move
> to `Deny`, following [docs/safe-rollout.md](docs/safe-rollout.md). Nothing
> in this repo has been deployed to a live subscription; it costs $0 to
> review, validate, and test in a sandbox subscription.

## Architecture

```
policies/definitions/     12 custom policy definitions (JSON, policyRule schema)
policies/initiative/      Initiative (policy set) grouping them — 17 references
infra/assignment.bicep    Subscription-scope deployment: definitions +
                          initiative + assignment (managed identity included)
queries/                  Azure Resource Graph KQL: non-compliant resources,
                          compliance summary, exemption expiry
docs/                     Control mapping, safe rollout, exemptions, remediation
scripts/ + tests/         Offline validation (JSON, effects, mapping coverage)
```

The assignment carries a system-assigned managed identity because the
Defender policy can use `deployIfNotExists`; the identity gets no role
unless you explicitly opt in (`assignRemediationRole=true`). See
[docs/remediation.md](docs/remediation.md).

## Policies

| Policy | What it does | Default → target effect |
|---|---|---|
| `deny-public-ip-addresses` | No direct public IPs; ingress via controlled entry points | Audit → Deny |
| `audit-private-endpoint-storage` | Storage accounts should have a private endpoint | AuditIfNotExists |
| `audit-private-endpoint-key-vault` | Key Vaults should have a private endpoint | AuditIfNotExists |
| `audit-private-endpoint-sql` | Azure SQL servers should have a private endpoint | AuditIfNotExists |
| `enforce-minimum-tls` | TLS 1.2+ on storage and Azure SQL | Audit → Deny |
| `allowed-locations` | Resources only in approved regions (parameterized) | Audit → Deny |
| `require-tag` | Required tag present (initiative references it for owner, environment, data-classification) | Audit → Deny |
| `disable-public-network-access-paas` | Public network access off for storage, Key Vault, SQL, Cosmos DB, ACR | Audit → Deny (last) |
| `require-defender-plan` | Defender plan on Standard tier (initiative: VMs, Storage, Containers, Key Vaults) | AuditIfNotExists → DeployIfNotExists |
| `aks-disable-local-accounts` | AKS local accounts off; Entra ID only | Audit → Deny |
| `aks-require-azure-rbac` | AKS authorization via Azure RBAC | Audit → Deny |
| `storage-secure-transfer` | HTTPS-only storage, no public blob access | Audit → Deny |

Private-endpoint policies are audit-only by design: a private endpoint is a
separate resource created after its target, so it cannot be denied into
existence. The deny-side companion is `disable-public-network-access-paas`,
applied once private connectivity is proven.

## Control mapping

[docs/control-mapping.md](docs/control-mapping.md) maps every policy to the
NIST 800-53 Rev. 5 controls it supports (SC-7 boundary protection, SC-8
transmission confidentiality, AC-2/AC-3/AC-6 access control, CM-8
inventory, SI-4/CA-7 monitoring, and more) and notes FedRAMP relevance. It
is an illustrative mapping, not a compliance claim — and it includes alias
notes flagging which field aliases to verify in your tenant before
enforcing, because a policy with a wrong alias fails silently.

## Rollout order

1. **Test** in a sandbox subscription with deliberately non-compliant
   resources — prove each policy actually matches.
2. **Audit** in production; triage with the Resource Graph queries.
3. **Remediate** in IaC first, then existing resources; document
   exemptions with owners and expiry dates
   ([docs/exemptions.md](docs/exemptions.md)).
4. **Deny** one policy at a time, lowest blast radius first;
   `disable-public-network-access-paas` goes last.

Full procedure, including rollback: [docs/safe-rollout.md](docs/safe-rollout.md).

## Try it

```bash
# Offline validation — no Azure access needed
python3 scripts/validate_policies.py
python3 -m unittest discover -s tests -v

# Preview the deployment against a test subscription (audit mode defaults)
az deployment sub what-if --location eastus --template-file infra/assignment.bicep
```

## Author

Gil Silva, former Microsoft Cloud Security Engineer (Azure Government Cloud).
Background in FedRAMP/NIST/STIG-aligned security and Azure governance.
