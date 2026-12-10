"""Trust policy, protected environment and verified Release failure paths."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_environment import check
import fetch_release
from key_policy import load_policy
from build_production import validate_secret_listing


class PolicyAndFetchTest(unittest.TestCase):
    def test_protected_environment_rejects_missing_guards(self):
        valid = {"can_admins_bypass": False, "deployment_branch_policy": {
            "protected_branches": True, "custom_branch_policies": False},
            "protection_rules": [{"type": "required_reviewers", "prevent_self_review": True,
                                  "reviewers": [{"type": "User", "reviewer": {"id": 123}}]}]}
        check(valid)
        for name, value in (("can_admins_bypass", True), ("deployment_branch_policy", None),
                            ("protection_rules", [])):
            with self.subTest(name=name), self.assertRaises(ValueError):
                check(dict(valid, **{name: value}))

    def test_release_checksum_and_incomplete_assets(self):
        release = {"tag_name": "v0.1.0", "draft": False, "prerelease": False,
                   "assets": [{"name": "SHA256SUMS"}, {"name": "FreeIDE-0.1.0-linux-amd64.deb"}]}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with self.assertRaisesRegex(ValueError, "Incomplete"):
                fetch_release.collect_releases("Free-IDE/FreeIDE", [release], root)
            package = root / "fixture.deb"
            package.write_bytes(b"inert")
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                fetch_release.verify_package(package, "0" * 64)
            package.unlink()
            package.symlink_to(root / "absent")
            with self.assertRaises(ValueError):
                fetch_release.verify_package(package, "0" * 64)

    def test_production_refuses_primary_secret_and_requires_local_signing_subkey(self):
        fingerprint = "A" * 40
        def record(kind, capability="c", marker="#", validity="u"):
            fields = [""] * 18
            fields[0], fields[1], fields[11], fields[14] = kind, validity, capability, marker
            return ":".join(fields)
        fpr = "fpr:::::::::" + fingerprint + ":"
        good = "\n".join([record("sec"), fpr, record("ssb", "s", "+")])
        validate_secret_listing(good, fingerprint)
        invalid = [good.replace("#", "+"), "\n".join([record("sec"), fpr]),
                   "\n".join([record("sec"), fpr, record("ssb", "s", "#")]),
                   "\n".join([record("sec"), fpr, record("ssb", "s", "+", "r")])]
        for listing in invalid:
            with self.assertRaises(ValueError):
                validate_secret_listing(listing, fingerprint)

    def test_missing_trust_files_fail(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(OSError):
                load_policy(Path(temp))
