"""Shell harness uses isolated roots, mocked host tools and real test-key parsing."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from generate_installer import generate, UNAVAILABLE
from fixtures import create_key, stop_agent

ROOT = Path(__file__).resolve().parents[1]


class InstallerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="freeide-installer-test-")
        cls.work = Path(cls.temp.name)
        cls.env_key, cls.fingerprint, cls.public = create_key(cls.work)
        cls.policy = cls.work / "configuration"
        (cls.policy / "policy").mkdir(parents=True)
        (cls.policy / "keys").mkdir()
        shutil.copyfile(cls.public, cls.policy / "keys/freeide.asc")
        (cls.policy / "policy/signing-key.json").write_text(json.dumps({"enabled": True, "test_only": True,
            "fingerprint": cls.fingerprint, "public_key": "keys/freeide.asc",
            "base_url": "https://free-ide.github.io/FreeIDE-Repository"}))
        (cls.policy / "policy/supported-platforms.json").write_text(json.dumps({"platforms": [
            {"id": "ubuntu", "version": "24.04", "architecture": "amd64", "status": "tested", "enabled": True}]}))
        cls.installer = cls.work / "install-test.sh"
        generate(cls.policy, cls.installer, test_only=True)

    @classmethod
    def tearDownClass(cls):
        stop_agent(cls.env_key)
        cls.temp.cleanup()

    def setUp(self):
        self.temp_case = tempfile.TemporaryDirectory(dir=self.work)
        self.addCleanup(self.temp_case.cleanup)
        self.case = Path(self.temp_case.name)
        self.root = self.case / "root"
        (self.root / "etc/apt/sources.list.d").mkdir(parents=True)
        (self.root / "etc/os-release").write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
        self.bin = self.case / "bin"
        self.bin.mkdir()
        self.log = self.case / "calls"
        self.env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}", FREEIDE_TEST_ROOT=str(self.root),
                        MOCK_KEY=str(self.public), MOCK_LOG=str(self.log))
        self.command("id", 'printf "%s\\n" "${MOCK_UID:-0}"')
        self.command("dpkg", 'printf "%s\\n" "${MOCK_ARCH:-amd64}"')
        self.command("apt-get", 'printf "%s\\n" "$*" >> "$MOCK_LOG"; exit "${MOCK_APT_ERROR:-0}"')
        self.command("curl", 'printf "curl\\n" >> "$MOCK_LOG"; [[ ${MOCK_NETWORK_ERROR:-0} == 0 ]] || exit 22; cp "$MOCK_KEY" "${@: -1}"')

    def command(self, name, body):
        path = self.bin / name
        path.write_text("#!/usr/bin/env bash\nset -eu\n" + body + "\n")
        path.chmod(0o755)

    def execute(self, **env):
        return subprocess.run(["bash", str(self.installer)], env=dict(self.env, **env), capture_output=True, text=True)

    def assert_no_config(self):
        self.assertFalse((self.root / "etc/apt/keyrings/freeide.gpg").exists())
        self.assertFalse((self.root / "etc/apt/sources.list.d/freeide.sources").exists())

    def test_production_unavailable_and_generator_fails_closed(self):
        result = subprocess.run(["bash", str(ROOT / "install.sh")], env=self.env, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unavailable", result.stderr)
        self.assert_no_config()
        self.assertFalse(self.log.exists())
        output = self.case / "generated.sh"
        output.write_text("stale unsafe installer")
        with self.assertRaises(ValueError):
            generate(ROOT, output)
        self.assertEqual(output.read_text(), UNAVAILABLE)
        # A valid temporary key/support fixture cannot unlock the production API.
        with self.assertRaises(ValueError):
            generate(self.policy, output)

    def test_uncommitted_production_anchor_cannot_enable_installer(self):
        configuration = self.case / "production-policy"
        shutil.copytree(self.policy, configuration)
        signing = configuration / "policy/signing-key.json"
        policy = json.loads(signing.read_text())
        policy["test_only"] = False
        signing.write_text(json.dumps(policy))
        output = self.case / "production.sh"
        with self.assertRaises(ValueError):
            generate(configuration, output)
        self.assertEqual(output.read_text(), UNAVAILABLE)

    def test_root_arch_distribution_errors(self):
        for env, message in (({"MOCK_UID": "1000"}, "root"), ({"MOCK_ARCH": "arm64"}, "architecture")):
            with self.subTest(env=env):
                result = self.execute(**env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assert_no_config()
        (self.root / "etc/os-release").write_text('ID=debian\nVERSION_ID="13"\n')
        result = self.execute()
        self.assertIn("Untested distribution", result.stderr)
        self.assert_no_config()
        self.assertFalse(self.log.exists())

    def test_missing_tool_fails_before_network(self):
        isolated = self.case / "limited-tools"
        isolated.mkdir()
        for tool in ("id", "curl", "awk", "dpkg", "apt-get", "cmp", "install", "mktemp", "sha256sum", "bash"):
            executable = self.bin / tool if (self.bin / tool).exists() else Path(shutil.which(tool))
            (isolated / tool).symlink_to(executable)
        # gpg is deliberately absent; bash itself is invoked by absolute path.
        result = subprocess.run([shutil.which("bash"), str(self.installer)],
                                env=dict(self.env, PATH=str(isolated)), capture_output=True, text=True)
        self.assertIn("Required tool missing: gpg", result.stderr)
        self.assert_no_config()
        self.assertFalse(self.log.exists())

    def test_network_and_wrong_key_fail_before_config_writes(self):
        result = self.execute(MOCK_NETWORK_ERROR="1")
        self.assertIn("download failed", result.stderr)
        self.assert_no_config()
        wrong = self.case / "wrong.asc"
        wrong.write_text("not the pinned public key")
        result = self.execute(MOCK_KEY=str(wrong))
        self.assertIn("checksum mismatch", result.stderr)
        self.assert_no_config()

    def test_install_and_idempotence(self):
        first = self.execute()
        self.assertEqual(first.returncode, 0, first.stderr)
        key = self.root / "etc/apt/keyrings/freeide.gpg"
        source = self.root / "etc/apt/sources.list.d/freeide.sources"
        snapshot = [(p.read_bytes(), p.stat().st_mtime_ns) for p in (key, source)]
        second = self.execute()
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(snapshot, [(p.read_bytes(), p.stat().st_mtime_ns) for p in (key, source)])
        self.assertIn("Signed-By: /etc/apt/keyrings/freeide.gpg", source.read_text())
        self.assertEqual(self.log.read_text().splitlines(), ["curl", "update", "install --yes freeide"] * 2)

    def test_conflicting_source_key_and_alternate_config(self):
        for name in ("etc/apt/sources.list.d/freeide.sources", "etc/apt/keyrings/freeide.gpg",
                     "etc/apt/sources.list.d/legacy.list"):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("administrator config freeide\n")
            result = self.execute()
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Conflicting", result.stderr)
            self.assertEqual(path.read_text(), "administrator config freeide\n")
            path.unlink()
            self.assert_no_config()

    def test_symlink_parent_and_apt_failure(self):
        (self.root / "etc/apt/keyrings").symlink_to(self.case / "outside")
        result = self.execute()
        self.assertIn("Unsafe parent", result.stderr)
        self.assert_no_config()
        (self.root / "etc/apt/keyrings").unlink()
        result = self.execute(MOCK_APT_ERROR="1")
        self.assertIn("APT update failed", result.stderr)
        self.assertTrue((self.root / "etc/apt/sources.list.d/freeide.sources").exists())
