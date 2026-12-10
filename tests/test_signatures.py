"""Real local tools and temporary test keys; never imports a production key."""
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_repositories as builder
from verify_repositories import verify
from fixtures import create_key, create_packages, stop_agent
from build_production import validate_secret_listing

ROOT = Path(__file__).resolve().parents[1]


class SignatureIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="freeide-signature-test-")
        cls.work = Path(cls.temp.name)
        cls.env, cls.fingerprint, cls.public = create_key(cls.work)
        cls.wrong_env, cls.wrong_fingerprint, cls.wrong_public = create_key(cls.work, "wrong-key")
        cls.assets = create_packages(cls.work)
        cls.original = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in cls.assets.iterdir()}
        cls.site = cls.work / "site"
        cls.env["REPOSITORY_GPG_FINGERPRINT"] = cls.fingerprint
        subprocess.run([sys.executable, str(ROOT / "scripts/build_repositories.py"),
                        "--input", str(cls.assets), "--output", str(cls.site),
                        "--base-url", "https://example.invalid/test"], check=True, env=cls.env,
                       capture_output=True)

    @classmethod
    def tearDownClass(cls):
        stop_agent(cls.env)
        stop_agent(cls.wrong_env)
        cls.temp.cleanup()

    def test_real_signatures_indexes_hashes_and_original_assets(self):
        self.assertTrue(verify(self.site, self.public, self.fingerprint))
        self.assertEqual(self.original, {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in self.assets.iterdir()})
        self.assertFalse((self.site / "passphrase").exists())
        release = (self.site / "apt/dists/stable/Release").read_text()
        fields = dict(line.split(": ", 1) for line in release.splitlines() if ": " in line)
        self.assertEqual((parsedate_to_datetime(fields["Valid-Until"]) - parsedate_to_datetime(fields["Date"])).days, 7)
        self.assertNotIn("by-hash/", release)

    def test_actual_gpg_primary_secret_and_subkey_only_markers(self):
        # Exercise actual GnuPG colon fields, not only synthetic policy records.
        listing = subprocess.check_output(["gpg", "--batch", "--with-colons", "--list-secret-keys"], env=self.env, text=True)
        with self.assertRaisesRegex(ValueError, "primary secret"):
            validate_secret_listing(listing, self.fingerprint)
        subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                        "--quick-add-key", self.fingerprint, "rsa2048", "sign", "1d"],
                       env=self.env, check=True, capture_output=True)
        exported = subprocess.check_output(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                                            "--export-secret-subkeys", self.fingerprint], env=self.env)
        with tempfile.TemporaryDirectory(dir=self.work) as temp:
            home = Path(temp) / "keyring"
            home.mkdir(mode=0o700)
            env = dict(os.environ, GNUPGHOME=str(home))
            try:
                subprocess.run(["gpg", "--batch", "--import"], input=exported, env=env, check=True, capture_output=True)
                listing = subprocess.check_output(["gpg", "--batch", "--with-colons", "--list-secret-keys"], env=env, text=True)
                validate_secret_listing(listing, self.fingerprint)
            finally:
                stop_agent(env)

    def test_wrong_key_rejects_repository(self):
        with self.assertRaises(subprocess.CalledProcessError):
            verify(self.site, self.wrong_public, self.wrong_fingerprint)

    def test_tampered_signatures_and_packages_rejected(self):
        for name in ("apt/dists/stable/InRelease", "apt/dists/stable/Release.gpg",
                     "rpm/x86_64/repodata/repomd.xml", "apt/dists/stable/main/binary-amd64/Packages",
                     "apt/pool/main/f/freeide/FreeIDE-0.1.0-linux-amd64.deb",
                     "rpm/x86_64/FreeIDE-0.1.0-linux-x86_64.rpm"):
            with self.subTest(path=name), tempfile.TemporaryDirectory(dir=self.work) as temp:
                site = Path(temp) / "site"
                shutil.copytree(self.site, site)
                path = site / name
                path.write_bytes(path.read_bytes() + b"TAMPERED\n")
                with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                    verify(site, self.public, self.fingerprint)

    def test_apt_fixed_time_and_by_hash(self):
        with tempfile.TemporaryDirectory(dir=self.work) as temp, patch.object(builder, "gpg_sign"):
            root = Path(temp)
            (root / "pool").mkdir()
            builder.build_apt(root, self.fingerprint, now=datetime(2026, 1, 1, tzinfo=timezone.utc))
            release = (root / "dists/stable/Release").read_text()
            self.assertIn("Valid-Until: Thu, 08 Jan 2026 00:00:00 GMT", release)
            index = root / "dists/stable/main/binary-amd64/Packages.gz"
            self.assertEqual((index.parent / "by-hash/SHA256" / builder.digest(index)).read_bytes(), index.read_bytes())
        with self.assertRaises(RuntimeError):
            builder.build_apt(Path("unused"), self.fingerprint, validity_days=0)

    def test_failed_build_preserves_output(self):
        with tempfile.TemporaryDirectory(dir=self.work) as temp:
            out = Path(temp) / "site"
            out.mkdir()
            (out / "old-pages").write_text("keep")
            result = subprocess.run([sys.executable, str(ROOT / "scripts/build_repositories.py"),
                                     "--input", str(self.assets), "--output", str(out),
                                     "--base-url", "https://example.invalid/test"],
                                    env=dict(self.env, REPOSITORY_GPG_FINGERPRINT="0" * 40), capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((out / "old-pages").read_text(), "keep")
