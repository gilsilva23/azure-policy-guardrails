# Remediation tasks and the Defender deployIfNotExists design

Most policies in this repo are audit/deny: they report or block, and humans
or IaC fix the resource. `require-defender-plan` is the exception — it can
fix itself with `deployIfNotExists`. That power needs three things set up
correctly, and one cost decision made first.

## The cost decision (make it before enabling)

Defender plans are billable per protected resource. `DeployIfNotExists`
will turn a plan on for the whole subscription. Decide which plans you
want (`VirtualMachines`, `StorageAccounts`, `Containers`, `KeyVaults` in
the initiative) and get budget sign-off before switching
`defenderEffect` from `AuditIfNotExists`. Audit mode tells you exactly
which plans are off today; it costs nothing.

## Managed identity requirements

`deployIfNotExists` runs a deployment as the **policy assignment's managed
identity**. For the remediation to succeed:

1. The assignment must have a managed identity (system-assigned in
   `infra/assignment.bicep`).
2. That identity needs permission to write the target resource —
   `Microsoft.Security/pricings/*` for Defender plans. The policy
   definition declares `roleDefinitionIds` (Contributor,
   `b24988ac-6180-42a0-ab88-20f7382dd24c`) as the role Azure Policy
   suggests granting. Contributor at subscription scope is broader than
   this task needs: in production, prefer a custom role with only
   `Microsoft.Security/pricings/read` and `.../write`.
3. `infra/assignment.bicep` only creates the role assignment when
   `assignRemediationRole=true` — deliberately opt-in, so audit-mode
   deployments grant nothing.

If the identity lacks permission, remediation tasks fail with an
authorization error and the subscription stays non-compliant. Check the
remediation task's deployment errors before assuming the policy is broken.

## Remediation tasks: existing resources

`deployIfNotExists` fires automatically for *new or updated* resources. For
resources that already exist and are non-compliant, you must create a
**remediation task** explicitly:

```bash
az policy remediation create \
  --name enable-defender-containers \
  --policy-assignment <assignment-id> \
  --definition-reference-id require-defender-plan-containers
```

Guidance:

- Remediate one plan (one `policyDefinitionReferenceId`) at a time and
  watch the task complete before starting the next.
- Use `--resource-discovery-mode ReEvaluateCompliance` if compliance state
  may be stale, so the task works from current data.
- A remediation task is not a substitute for the audit phase: it will
  happily enable a billable plan everywhere the assignment reaches.

## What remediation does not cover here

Deny/audit policies (`require-tag`, `enforce-minimum-tls`, public network
access, etc.) have no remediation task in this repo by design. Fixing
those means changing the resource — usually through the IaC that owns it —
so the fix survives the next deployment. Policy-driven mutation of
application resources (the `modify` effect) is powerful but easy to make
surprising; if you add it, scope it narrowly and document it like an
exemption.
