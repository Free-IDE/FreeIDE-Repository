"""Acceptance TEST signing uses inert packages and temporary keys only."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from fixtures import create_packages
from prepare_acceptance_rpm import prepare


class NativeAcceptanceSigningTest(unittest.TestCase):
    def test_derived_repository_signatures_and_original_pins(self):
        with tempfile.TemporaryDirectory(prefix="freeide-native-signing-test-") as temporary:
            work = Path(temporary)
            assets = create_packages(work)
            hashes = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in assets.iterdir()}
            (assets / "SHA256SUMS").write_text("".join(f"{digest}  {name}\n" for name, digest in hashes.items()))
            policy = {"version": "0.1.0", "assets": hashes}
            site = work / "testsite"
            # An unrelated caller signing configuration must never be used or lost.
            with patch.dict(os.environ, {"REPOSITORY_GPG_FINGERPRINT": "BAD-CALLER-KEY",
                                         "REPOSITORY_GPG_PASSPHRASE": "not-a-test-secret"}):
                prepare(assets, site, policy)
                self.assertEqual(os.environ["REPOSITORY_GPG_FINGERPRINT"], "BAD-CALLER-KEY")
                self.assertEqual(os.environ["REPOSITORY_GPG_PASSPHRASE"], "not-a-test-secret")
            for name, digest in hashes.items():
                self.assertEqual(hashlib.sha256((assets / name).read_bytes()).hexdigest(), digest)
            signed = site / "rpm/x86_64/FreeIDE-0.1.0-linux-x86_64.rpm"
            self.assertNotEqual(hashlib.sha256(signed.read_bytes()).hexdigest(), hashes[signed.name])
            database = work / "verify-rpmdb"
            database.mkdir()
            public = site / "rpm/freeide.asc"
            subprocess.run(["rpm", "--dbpath", str(database), "--import", str(public)], check=True)
            report = subprocess.check_output(["rpm", "--dbpath", str(database), "--checksig", "--verbose", str(signed)], text=True)
            self.assertRegex(report, r"Signature.*: OK")
            keyring = work / "verify-keyring"
            keyring.mkdir(mode=0o700)
            subprocess.run(["gpg", "--homedir", str(keyring), "--batch", "--import", str(public)], check=True, capture_output=True)
            metadata = site / "rpm/x86_64/repodata/repomd.xml"
            subprocess.run(["gpg", "--homedir", str(keyring), "--batch", "--verify",
                            str(metadata) + ".asc", str(metadata)], check=True, capture_output=True)
            config = (site / "rpm/freeide.repo").read_text()
            self.assertIn("enabled=0\ngpgcheck=1\nrepo_gpgcheck=1\n", config)
            self.assertIn("baseurl=file:///testsite/rpm/x86_64/", config)
            self.assertFalse(list(work.glob("freeide-native-TEST-*")))
            self.assertFalse(list(site.rglob("*private*")))
            with self.assertRaisesRegex(ValueError, "must not already exist"):
                prepare(assets, site, policy)
            (assets / signed.name).write_bytes(b"tampered")
            with self.assertRaises((ValueError, RuntimeError)):
                prepare(assets, work / "rejected-site", policy)
            self.assertFalse((work / "rejected-site").exists())
