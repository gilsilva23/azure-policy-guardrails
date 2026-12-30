# Exemption process

Exemptions are how a guardrail stays credible: a documented, time-boxed
exception beats a policy everyone routes around. Every exemption must have
an owner, a reason, a compensating control, and an expiry date.

## When an exemption is appropriate

- **Waiver** — the risk is understood and accepted for a defined period
  (e.g. a legacy client that cannot negotiate TLS 1.2, with a migration
  date).
- **Mitigated** — a compensating control covers the risk another way
  (e.g. a storage account with public network access restricted by
  firewall rules to one partner IP range, pending a private endpoint).

An exemption is not appropriate for "the deployment failed and we were in a
hurry." That is what audit mode and the rollout order are for.

## Required fields

| Field | Rule |
|---|---|
| Scope | Narrowest possible: a single resource, not a resource group, unless every resource in it shares the reason |
| Policy references | Only the specific `policyDefinitionReferenceId`(s) being exempted, never the whole initiative by default |
| Category | `Waiver` or `Mitigated` |
| Description | Why, what compensates, and the ticket/POA&M reference |
| Owner | A named team (tag or description), accountable for the expiry |
| Expiry | Required. 90 days maximum without re-approval; no open-ended exemptions |

## Creating one (example)

```bash
az policy exemption create \
  --name legacy-tls-waiver-<resource> \
  --scope <resource-id> \
  --policy-assignment <assignment-id> \
  --policy-definition-reference-ids enforce-minimum-tls \
  --exemption-category Waiver \
  --expires-on 2027-03-31T00:00:00Z \
  --description "Owner: platform-team. Legacy client X cannot negotiate TLS 1.2; migration tracked in TICKET-123, due 2027-03-15."
```

## Review cadence

- Run `queries/exemptions.kql` weekly. Anything expiring within 30 days
  gets an owner check-in: remediate, or re-approve with a new date and an
  updated reason.
- Expired exemptions silently stop exempting — the resource goes
  non-compliant and, in deny mode, future updates to it can be blocked.
  Expiry is a deadline, not a formality.
- Report exemption count alongside compliance percentage. "98% compliant"
  with 200 exemptions is not 98% compliant in any sense an assessor
  accepts.
