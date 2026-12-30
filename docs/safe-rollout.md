# Safe rollout: audit → remediate → deny

**This is a reference implementation. Assign it in audit mode first and test
it before any deny enforcement.** A deny policy deployed blind will break
deployments, and a public-network-access deny deployed before private
connectivity exists will take applications down. The order below is the
whole point.

## Phase 0 — Test subscription

1. Deploy `infra/assignment.bicep` to a non-production subscription with the
   defaults (`guardrailEffect=Audit`, `defenderEffect=AuditIfNotExists`).
2. Create deliberately non-compliant resources (a public IP, a storage
   account with TLS 1.0 allowed, an untagged resource) and confirm each one
   shows as non-compliant. This proves the aliases resolve — see the alias
   notes in `control-mapping.md`. A policy that matches nothing looks
   "compliant" and protects no one.
3. Confirm compliant resources show compliant (no false positives), paying
   attention to private endpoints in a different resource group than their
   target.

## Phase 1 — Audit in production

1. Assign at the narrowest scope that covers the estate (management group
   for an organization, subscription for a single workload).
2. Wait for a full compliance evaluation cycle (up to ~24 hours for
   existing resources) and export `queries/compliance-summary.kql` and
   `queries/non-compliant-resources.kql`.
3. Triage every non-compliant resource into: fix it, exempt it
   (`exemptions.md`), or fix the policy (wrong alias, wrong scope).

## Phase 2 — Remediate

- **Tags / TLS / secure transfer**: fix in IaC first so new deployments are
  born compliant, then fix existing resources. Deny on tags breaks any
  pipeline that does not set them yet.
- **Private endpoints + public network access**: build private endpoints
  and private DNS, prove application connectivity over the private path,
  *then* disable public access resource by resource. Only after that is
  `disable-public-network-access-paas` safe to deny.
- **Public IPs**: inventory what each one fronts; move ingress behind
  Firewall / Application Gateway / Front Door before denying new ones.
- **Defender plans**: decide which plans you are willing to pay for before
  `DeployIfNotExists` — see `remediation.md`.
- **AKS**: disable local accounts only after confirming Entra ID access
  works for every operator and break-glass path; there is no local-account
  fallback once it is off.

## Phase 3 — Deny, one policy at a time

Move policies to Deny individually (split the initiative or use per-policy
assignments if you need finer control than the single `guardrailEffect`
parameter), lowest blast radius first:

1. `require-tag`, `allowed-locations`, `enforce-minimum-tls`,
   `storage-secure-transfer`
2. `deny-public-ip-addresses`, `aks-disable-local-accounts`,
   `aks-require-azure-rbac`
3. `disable-public-network-access-paas` — last, and only with private
   connectivity proven

After each switch, watch deployment failures for a full release cycle
before moving the next policy. Keep the audit-mode compliance exports: they
are your before/after evidence.

## Rollback

Setting `guardrailEffect` back to `Audit` (or the assignment's
`enforcementMode` to `DoNotEnforce`) immediately stops denial without
deleting history. Know this command before you need it:

```bash
az policy assignment update --name azure-policy-guardrails \
  --enforcement-mode DoNotEnforce
```
