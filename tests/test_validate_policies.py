"""Tests for scripts/validate_policies.py (stdlib unittest, no Azure access)."""

import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import validate_policies as vp  # noqa: E402


class TestRepoValidation(unittest.TestCase):
    def test_repo_is_valid(self):
        self.assertEqual(vp.validate_repo(ROOT), [])

    def test_main_returns_zero(self):
        self.assertEqual(vp.main([str(ROOT)]), 0)


class TestDefinitionValidation(unittest.TestCase):
    def setUp(self):
        path = ROOT / "policies" / "definitions" / "01-deny-public-ip-addresses.json"
        self.doc = json.loads(path.read_text(encoding="utf-8"))
        self.path = path

    def test_valid_definition_passes(self):
        self.assertEqual(vp.validate_definition(self.path, self.doc), [])

    def test_deny_default_is_rejected(self):
        doc = copy.deepcopy(self.doc)
        doc["properties"]["parameters"]["effect"]["defaultValue"] = "Deny"
        errors = vp.validate_definition(self.path, doc)
        self.assertTrue(any("audit-safe" in e for e in errors), errors)

    def test_invalid_effect_is_rejected(self):
        doc = copy.deepcopy(self.doc)
        doc["properties"]["parameters"]["effect"]["allowedValues"].append("BlockEverything")
        errors = vp.validate_definition(self.path, doc)
        self.assertTrue(any("invalid effects" in e for e in errors), errors)

    def test_missing_policy_rule_is_rejected(self):
        doc = copy.deepcopy(self.doc)
        del doc["properties"]["policyRule"]
        errors = vp.validate_definition(self.path, doc)
        self.assertTrue(any("policyRule" in e for e in errors), errors)

    def test_deploy_if_not_exists_requires_role_and_deployment(self):
        path = ROOT / "policies" / "definitions" / "09-require-defender-plan.json"
        doc = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(vp.validate_definition(path, doc), [])
        broken = copy.deepcopy(doc)
        del broken["properties"]["policyRule"]["then"]["details"]["roleDefinitionIds"]
        del broken["properties"]["policyRule"]["then"]["details"]["deployment"]
        errors = vp.validate_definition(path, broken)
        self.assertTrue(any("roleDefinitionIds" in e for e in errors), errors)
        self.assertTrue(any("deployment" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
