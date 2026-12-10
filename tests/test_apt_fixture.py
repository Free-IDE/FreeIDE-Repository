"""TEST fixtures and read-only native APT transport; package installation is Docker CI only."""

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from functools import partial
import hashlib
import http.server
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_repositories
import prepare_apt_fixture

TOOLS = ("gpg", "gpgv", "gpgconf", "dpkg-deb", "dpkg-scanpackages", "apt-ftparchive", "apt-get")


@unittest.skipUnless(all(shutil.which(tool) for tool in TOOLS), "APT fixture tooling required")
class AptFixtureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="test-apt-fixture-")
        cls.work = Path(cls.temporary.name)
        cls.work.chmod(0o755)
        cls.fixture = cls.work / "fixture"
        cls.manifest = prepare_apt_fixture.prepare(cls.fixture)
        cls.requests = []

        class Handler(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                cls.requests.append(self.path)
                super().do_GET()

        cls.server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), partial(Handler, directory=str(cls.fixture / "repos")))
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        # Fixture repositories are deliberately read-only, even during tests.
        for path in (cls.fixture / "repos", *(cls.fixture / "repos").rglob("*")):
            if path.is_dir():
                path.chmod(0o755)
        cls.temporary.cleanup()

    def test_inert_packages_validate_without_maintainer_scripts(self):
        self.assertTrue(self.manifest["test_only"])
        self.assertEqual(self.manifest["versions"], ["0.1.0-1", "0.1.1-1"])
        self.assertNotEqual(self.manifest["signer_fingerprint"], self.manifest["wrong_fingerprint"])
        for version in prepare_apt_fixture.VERSIONS:
            package = self.fixture / "packages" / f"FreeIDE-{version}-linux-amd64.deb"
            build_repositories.validate_deb(package, version)
            control = self.work / f"control-{version}"
            subprocess.run(["dpkg-deb", "--control", str(package), str(control)], check=True, capture_output=True)
            self.assertEqual([p.name for p in control.iterdir()], ["control"])
            self.assertIn("TEST ONLY", (control / "control").read_text())
            self.assertNotIn("Depends:", (control / "control").read_text())

    def test_signed_expiry_and_by_hash(self):
        for generation in ("old", "new", "expired"):
            root = self.fixture / "repos" / generation
            release = (root / "dists/stable/Release").read_text()
            expiry = parsedate_to_datetime(next(line[13:] for line in release.splitlines()
                                                if line.startswith("Valid-Until: ")))
            self.assertEqual(expiry < datetime.now(timezone.utc), generation == "expired")
            self.assertIn("Acquire-By-Hash: yes", release)
            binary = root / "dists/stable/main/binary-amd64"
            for name in ("Packages", "Packages.gz"):
                index = binary / name
                for algorithm in ("sha256", "sha512"):
                    checksum = hashlib.new(algorithm, index.read_bytes()).hexdigest()
                    alias = binary / "by-hash" / algorithm.upper() / checksum
                    self.assertEqual(alias.read_bytes(), index.read_bytes())
                    self.assertEqual(alias.stat().st_mode & 0o222, 0)
            keyring = self.work / f"{generation}.gpg"
            subprocess.run(["gpg", "--batch", "--yes", "--dearmor", "--output", str(keyring),
                            str(self.fixture / "keys/signer.asc")], check=True, capture_output=True)
            subprocess.run(["gpgv", "--keyring", str(keyring), str(root / "dists/stable/InRelease")],
                           check=True, capture_output=True)

    def test_output_reuse_and_unreviewed_version_refused(self):
        with self.assertRaises(FileExistsError):
            prepare_apt_fixture.prepare(self.fixture)
        link = self.work / "output-link"
        link.symlink_to(self.work / "missing-output", target_is_directory=True)
        with self.assertRaises(FileExistsError):
            prepare_apt_fixture.prepare(link)
        self.assertFalse((self.work / "missing-output").exists())
        with self.assertRaises(ValueError):
            prepare_apt_fixture.create_package(self.work / "bad.deb", "9.9.9")

    def apt_client(self, case, key="signer"):
        client = self.work / ("client-" + case)
        client.mkdir(mode=0o755)
        for relative in ("etc/empty", "state/lists/partial", "cache/archives/partial", "log"):
            (client / relative).mkdir(parents=True)
        (client / "state/status").touch()
        (client / "bootstrap.conf").write_text('Dir::Etc::parts "-";\nDir::Etc::main "-";\n')
        (client / "etc/sources.list").write_text(
            f"deb [arch=amd64 by-hash=force signed-by={self.fixture}/keys/{key}.asc] "
            f"http://127.0.0.1:{self.server.server_port}/{case} stable main\n")
        options = {
            "Dir": str(client), "Dir::Etc": str(client / "etc"),
            "Dir::Etc::main": "-", "Dir::Etc::parts": "-", "Dir::Etc::sourceparts": "-",
            "Dir::Etc::sourcelist": str(client / "etc/sources.list"),
            "Dir::Etc::trusted": str(client / "etc/missing.gpg"),
            "Dir::Etc::trustedparts": str(client / "etc/empty"),
            "Dir::State": str(client / "state"), "Dir::State::status": str(client / "state/status"),
            "Dir::Cache": str(client / "cache"), "Dir::Log": str(client / "log"),
            "APT::Architecture": "amd64", "Acquire::Languages": "none", "Acquire::Retries": "0",
            "Acquire::http::Timeout": "5", "Acquire::http::Proxy": "DIRECT",
            "Acquire::Check-Date": "true", "Acquire::Check-Valid-Until": "true",
            "Acquire::AllowInsecureRepositories": "false", "APT::Get::AllowUnauthenticated": "false",
            "APT::Update::Error-Mode": "any",
        }
        command = ["apt-get"]
        for name, value in options.items():
            command.extend(["-o", name + "=" + value])
        return command, dict(os.environ, APT_CONFIG=str(client / "bootstrap.conf"), LC_ALL="C")

    def test_actual_apt_fetch_authentication_and_rejection(self):
        # No install command is used on the host. Each case has empty lists/cache.
        for case, key, reason in (
            ("old", "wrong", r"NO_PUBKEY|public key is not available|signatures couldn.t be verified"),
            ("expired", "signer", r"Release file .*expired|is expired"),
            ("tampered-release", "signer", r"BADSIG|invalid signature|signatures were invalid"),
            ("tampered-index", "signer", r"Hash Sum mismatch|File has unexpected size"),
            ("new", "signer", None),
            ("tampered-package", "signer", None),
        ):
            with self.subTest(case=case):
                command, env = self.apt_client(case, key)
                result = subprocess.run(command + ["update"], env=env, capture_output=True, text=True, timeout=30)
                output = result.stdout + result.stderr
                if reason:
                    self.assertNotEqual(result.returncode, 0, output)
                    self.assertRegex(output, reason)
                else:
                    self.assertEqual(result.returncode, 0, output)
                    if case == "tampered-package":
                        result = subprocess.run(command + ["--download-only", "-y", "install", "freeide=0.1.0-1"],
                                                env=env, capture_output=True, text=True, timeout=30)
                        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                        self.assertRegex(result.stdout + result.stderr, r"Hash Sum mismatch|File has unexpected size")
        self.assertTrue(any(path.startswith("/new/dists/stable/main/binary-amd64/by-hash/")
                            for path in self.requests), self.requests)
        self.assertFalse(any(path.endswith("/Packages.gz") or path.endswith("/Packages")
                             for path in self.requests if path.startswith("/new/")), self.requests)


if __name__ == "__main__":
    unittest.main()
