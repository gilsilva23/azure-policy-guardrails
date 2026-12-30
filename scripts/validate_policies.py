#!/usr/bin/env python3
"""Validate the Azure Policy definitions, initiative, and control mapping.

Checks (no Azure access, no third-party dependencies):
- every definition JSON parses and has the required policy fields
- every effect parameter only allows valid Azure Policy effects, with a
  safe (non-denying) default for rollout
- policyRule has if/then, and deployIfNotExists/auditIfNotExists policies
  carry the details block Azure requires
- the initiative references only definitions that exist in this repo, with
  unique reference IDs, and covers every definition at least once
- docs/control-mapping.md mentions every policy by name
- compliance queries exist and are non-empty

Exit code 0 means all checks passed.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

VALID_EFFECTS = {
    "Audit",
    "AuditIfNotExists",
    "Deny",
    "DenyAction",
    "DeployIfNotExists",
    "Disabled",
    "Modify",
    "Append",
}
# Defaults must never deny or deploy on first assignment: audit first.
SAFE_DEFAULT_EFFECTS = {"Audit", "AuditIfNotExists", "Disabled"}


def load_json(path: Path) -> dict:
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def validate_definition(path: Path, doc: dict) -> list[str]:
    errors: list[str] = []
    name = doc.get("name")
    if not name:
        errors.append(f"{path.name}: missing top-level 'name'")
    props = doc.get("properties") or {}
    for field in ("displayName", "policyType", "mode", "description",
                  "parameters", "policyRule"):
        if field not in props:
            errors.append(f"{path.name}: properties missing '{field}'")
    if props.get("policyType") != "Custom":
        errors.append(f"{path.name}: policyType must be 'Custom'")
    if props.get("mode") not in ("All", "Indexed"):
        errors.append(f"{path.name}: mode must be 'All' or 'Indexed'")

    effect_param = (props.get("parameters") or {}).get("effect")
    if not effect_param:
        errors.append(f"{path.name}: no 'effect' parameter")
    else:
        allowed = effect_param.get("allowedValues") or []
        invalid = [e for e in allowed if e not in VALID_EFFECTS]
        if invalid:
            errors.append(f"{path.name}: invalid effects {invalid}")
        default = effect_param.get("defaultValue")
        if default not in allowed:
            errors.append(f"{path.name}: default effect {default!r} not in allowedValues")
        if default not in SAFE_DEFAULT_EFFECTS:
            errors.append(
                f"{path.name}: default effect {default!r} is not audit-safe; "
                "policies must default to audit for safe rollout"
            )

    rule = props.get("policyRule") or {}
    if "if" not in rule or "then" not in rule:
        errors.append(f"{path.name}: policyRule must have 'if' and 'then'")
    then = rule.get("then") or {}
    if then.get("effect") != "[parameters('effect')]":
        errors.append(f"{path.name}: then.effect must be [parameters('effect')]")
    allowed = (effect_param or {}).get("allowedValues") or []
    if any(e in ("AuditIfNotExists", "DeployIfNotExists") for e in allowed):
        details = then.get("details") or {}
        if "type" not in details:
            errors.append(f"{path.name}: *IfNotExists effect requires details.type")
        if "existenceCondition" not in details:
            errors.append(f"{path.name}: *IfNotExists effect requires details.existenceCondition")
        if "DeployIfNotExists" in allowed:
            if not details.get("roleDefinitionIds"):
                errors.append(f"{path.name}: DeployIfNotExists requires details.roleDefinitionIds")
            if "deployment" not in details:
                errors.append(f"{path.name}: DeployIfNotExists requires details.deployment")
    return errors


def validate_repo(root: Path) -> list[str]:
    errors: list[str] = []
    definitions_dir = root / "policies" / "definitions"
    definition_files = sorted(definitions_dir.glob("*.json"))
    if not definition_files:
        return [f"no policy definitions found under {definitions_dir}"]

    policy_names: set[str] = set()
    for path in definition_files:
        try:
            doc = load_json(path)
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{path.name}: cannot parse JSON: {exc}")
            continue
        errors.extend(validate_definition(path, doc))
        if doc.get("name"):
            if doc["name"] in policy_names:
                errors.append(f"{path.name}: duplicate policy name {doc['name']!r}")
            policy_names.add(doc["name"])

    initiative_path = root / "policies" / "initiative" / "azure-policy-guardrails-initiative.json"
    try:
        initiative = load_json(initiative_path)
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"initiative: cannot parse JSON: {exc}")
        initiative = {}
    refs = (initiative.get("properties") or {}).get("policyDefinitions") or []
    if not refs:
        errors.append("initiative: no policyDefinitions references")
    reference_ids: set[str] = set()
    referenced_policies: set[str] = set()
    for ref in refs:
        ref_id = ref.get("policyDefinitionReferenceId")
        if not ref_id:
            errors.append("initiative: reference missing policyDefinitionReferenceId")
            continue
        if ref_id in reference_ids:
            errors.append(f"initiative: duplicate reference id {ref_id!r}")
        reference_ids.add(ref_id)
        definition_name = (ref.get("policyDefinitionId") or "").rsplit("/", 1)[-1]
        if definition_name not in policy_names:
            errors.append(
                f"initiative: {ref_id!r} references unknown policy {definition_name!r}"
            )
        referenced_policies.add(definition_name)
    for name in sorted(policy_names - referenced_policies):
        errors.append(f"initiative: policy {name!r} is not referenced")

    mapping_path = root / "docs" / "control-mapping.md"
    try:
        mapping = mapping_path.read_text(encoding="utf-8")
    except OSError as exc:
        errors.append(f"control mapping: cannot read: {exc}")
        mapping = ""
    for name in sorted(policy_names):
        if name not in mapping:
            errors.append(f"control mapping: policy {name!r} not covered")

    queries_dir = root / "queries"
    query_files = sorted(queries_dir.glob("*.kql"))
    if not query_files:
        errors.append("queries: no .kql compliance queries found")
    for path in query_files:
        if not path.read_text(encoding="utf-8").strip():
            errors.append(f"queries: {path.name} is empty")

    return errors


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    root = Path(argv[0]) if argv else Path(__file__).resolve().parent.parent
    errors = validate_repo(root)
    if errors:
        print(f"FAILED: {len(errors)} problem(s) in {root}")
        for error in errors:
            print(f"  - {error}")
        return 1
    count = len(list((root / "policies" / "definitions").glob("*.json")))
    print(f"OK: {count} policy definitions, initiative, mapping, and queries validated")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
