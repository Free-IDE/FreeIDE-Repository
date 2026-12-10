"""Commissioning readiness uses public metadata and never changes GitHub state."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from commissioning_readiness import evaluate


class CommissioningTest(unittest.TestCase):
    def fixtures(self, root):
        (root / "policy").mkdir()
        (root / "keys").mkdir()
        (root / "keys/freeide.asc").write_text("public-test-fixture")
        signing = {"enabled": True, "test_only": False, "fingerprint": "A" * 40}
        (root / "policy/signing-key.json").write_text(json.dumps(signing))
        (root / "policy/supported-platforms.json").write_text(json.dumps({"platforms": [
            {"id": "ubuntu", "version": "24.04", "architecture": "amd64", "status": "tested", "enabled": True}]}))
        environment = {"can_admins_bypass": False, "deployment_branch_policy": {
            "protected_branches": True, "custom_branch_policies": False}, "protection_rules": [
                {"type": "required_reviewers", "prevent_self_review": True,
                 "reviewers": [{"type": "User", "reviewer": {"id": 123}}]}]}
        protection = {"enforce_admins": {"enabled": True}, "required_pull_request_reviews": {
            "required_approving_review_count": 1, "dismiss_stale_reviews": True},
            "required_status_checks": {"contexts": ["validate"]}}
        secrets = {"secrets": [{"name": name} for name in
                   ("REPOSITORY_GPG_PRIVATE_KEY", "REPOSITORY_GPG_PASSPHRASE")]}
        return environment, protection, secrets

    @patch("commissioning_readiness.inspect_key")
    def test_all_metadata_gates_and_missing_guards(self, inspect):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env, protection, secrets = self.fixtures(root)
            self.assertTrue(evaluate(root, env, protection, secrets)["ready"])
            for data in ((None, protection, secrets), (env, None, secrets), (env, protection, None)):
                self.assertFalse(evaluate(root, *data)["ready"])
            unprotected = dict(protection, enforce_admins={"enabled": False})
            self.assertFalse(evaluate(root, env, unprotected, secrets)["ready"])
            no_ci = dict(protection, required_status_checks={"contexts": []})
            self.assertFalse(evaluate(root, env, no_ci, secrets)["ready"])
            inspect.side_effect = ValueError("invalid public key")
            self.assertFalse(evaluate(root, env, protection, secrets)["ready"])

    def test_current_repository_is_disabled_without_public_key(self):
        root = Path(__file__).resolve().parents[1]
        report = evaluate(root, None, None, None)
        self.assertFalse(report["ready"])
        self.assertFalse(any(entry["ready"] for entry in report["gates"]))
        self.assertNotIn("PRIVATE KEY BLOCK", json.dumps(report))


if __name__ == "__main__":
    unittest.main()
