"""Offline tests: one reviewed PR artifact, bounded ZIPs, no cross-host auth."""
import copy
import hashlib
import io
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import warnings
from unittest.mock import Mock, patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import prepare_candidate as candidate
from prepare_acceptance import verify_acceptance


class CandidateTest(unittest.TestCase):
    def metadata(self):
        repository = {"id": candidate.REPOSITORY_ID, "full_name": candidate.REPOSITORY}
        run = {"id": candidate.RUN_ID, "name": "CI", "event": "pull_request",
               "head_sha": candidate.HEAD_SHA, "status": "completed", "conclusion": "success",
               "path": ".github/workflows/ci.yml", "repository": repository,
               "head_repository": repository}
        artifact = {"id": candidate.ARTIFACT_ID, "name": candidate.ARTIFACT_NAME,
                    "size_in_bytes": candidate.ARTIFACT_SIZE, "digest": "sha256:" + candidate.ARTIFACT_DIGEST,
                    "expired": False, "workflow_run": {"id": candidate.RUN_ID,
                    "head_sha": candidate.HEAD_SHA, "repository_id": candidate.REPOSITORY_ID,
                    "head_repository_id": candidate.REPOSITORY_ID}}
        return run, artifact

    def archive(self, work, extras=(), packages=None):
        archive = work / "input.zip"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
                for name, data in (packages if packages is not None else [(name, name.encode()) for name in candidate.PACKAGES]):
                    bundle.writestr(name, data)
                for member, data in extras:
                    bundle.writestr(member, data)
        return archive

    def test_only_fixed_reviewed_success_metadata(self):
        run, artifact = self.metadata()
        candidate.verify_metadata(run, artifact)
        for key, value in {"id": 1, "head_sha": "0" * 40, "event": "push", "name": "Other",
                           "status": "in_progress", "conclusion": "failure", "path": "unreviewed.yml"}.items():
            with self.subTest(run_field=key), self.assertRaises(ValueError):
                candidate.verify_metadata(dict(run, **{key: value}), artifact)
        for key, value in {"id": 1, "name": "Other", "size_in_bytes": 1,
                           "digest": "sha256:" + "0" * 64, "expired": True}.items():
            with self.subTest(artifact_field=key), self.assertRaises(ValueError):
                candidate.verify_metadata(run, dict(artifact, **{key: value}))
        for field in ("repository", "head_repository"):
            tampered = copy.deepcopy(run)
            tampered[field]["full_name"] = "attacker/FreeIDE"
            with self.assertRaises(ValueError):
                candidate.verify_metadata(tampered, artifact)
        for key in ("id", "head_sha", "repository_id", "head_repository_id"):
            tampered = copy.deepcopy(artifact)
            tampered["workflow_run"][key] = "unreviewed"
            with self.assertRaises(ValueError):
                candidate.verify_metadata(run, tampered)

    def test_only_exact_nonempty_packages_are_written(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            archive = self.archive(work, [("unneeded.AppImage", b"not extracted"), ("nested/", b"")])
            output = work / "assets"
            output.mkdir()
            hashes = candidate.unpack_packages(archive, output)
            self.assertEqual(set(path.name for path in output.iterdir()), set(candidate.PACKAGES))
            for name in candidate.PACKAGES:
                self.assertEqual(hashes[name], hashlib.sha256(name.encode()).hexdigest())

    def test_reject_unsafe_duplicate_encrypted_and_oversized_members(self):
        link = zipfile.ZipInfo("link")
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        fifo = zipfile.ZipInfo("fifo")
        fifo.external_attr = (stat.S_IFIFO | 0o600) << 16
        extras = ["../escape", "/absolute", "nested/../../escape", "a\\b", "a/./b", "a//b", "C:drive", candidate.PACKAGES[0], link, fifo]
        for member in extras:
            with self.subTest(member=str(member)), tempfile.TemporaryDirectory() as temporary:
                work = Path(temporary)
                archive = self.archive(work, [(member, b"bad")])
                output = work / "assets"
                output.mkdir()
                with self.assertRaises(ValueError):
                    candidate.unpack_packages(archive, output)
                self.assertEqual(list(output.iterdir()), [])
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            archive = self.archive(work)
            output = work / "assets"
            output.mkdir()
            with patch.object(candidate, "MAX_MEMBER", 1), self.assertRaises(ValueError):
                candidate.unpack_packages(archive, output)
            with patch.object(candidate, "MAX_TOTAL", 1), self.assertRaises(ValueError):
                candidate.unpack_packages(archive, output)
            with patch.object(zipfile.ZipFile, "infolist", return_value=[zipfile.ZipInfo("x")] * 257), self.assertRaises(ValueError):
                candidate.unpack_packages(archive, output)
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            archive = self.archive(work)
            data = archive.read_bytes()
            # Set the encrypted flag in both local and central headers.
            for signature, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
                index = data.index(signature) + offset
                data = data[:index] + bytes([data[index] | 1]) + data[index + 1:]
            archive.write_bytes(data)
            output = work / "assets"
            output.mkdir()
            with self.assertRaises(ValueError):
                candidate.unpack_packages(archive, output)

    def test_reject_missing_or_empty_exact_package(self):
        variants = [[(candidate.PACKAGES[0], b"deb")],
                    [(candidate.PACKAGES[0], b""), (candidate.PACKAGES[1], b"rpm")],
                    [("nested/" + name, b"data") for name in candidate.PACKAGES]]
        for packages in variants:
            with self.subTest(packages=packages), tempfile.TemporaryDirectory() as temporary:
                work = Path(temporary)
                archive = self.archive(work, packages=packages)
                output = work / "assets"
                output.mkdir()
                with self.assertRaises(ValueError):
                    candidate.unpack_packages(archive, output)

    def download_opener(self, blob=b"reviewed ZIP bytes", location="https://example.blob.core.windows.net/artifact?sig=secret"):
        redirect = urllib.error.HTTPError("https://api.github.com/fixed", 302, "Found", {"Location": location}, io.BytesIO())
        return Mock(open=Mock(side_effect=[redirect, io.BytesIO(blob)]))

    def test_redirect_never_forwards_token_and_archive_is_pinned(self):
        blob = b"reviewed ZIP bytes"
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "artifact.zip"
            opener = self.download_opener(blob)
            with patch.object(candidate, "ARTIFACT_SIZE", len(blob)), patch.object(candidate, "ARTIFACT_DIGEST", hashlib.sha256(blob).hexdigest()):
                candidate.download_archive(opener, "test-token", output)
            first = opener.open.call_args_list[0].args[0]
            second = opener.open.call_args_list[1].args[0]
            self.assertEqual(first.get_method(), "GET")
            self.assertEqual(first.get_header("Authorization"), "Bearer test-token")
            self.assertIsNone(second.get_header("Authorization"))
            self.assertEqual(second.get_method(), "GET")
            self.assertEqual(output.read_bytes(), blob)
        for changed in ({"ARTIFACT_SIZE": len(blob) + 1}, {"ARTIFACT_DIGEST": "0" * 64}, {"MAX_ARCHIVE": 1}):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as temporary:
                with patch.multiple(candidate, **changed), self.assertRaises(ValueError):
                    candidate.download_archive(self.download_opener(blob), "token", Path(temporary) / "artifact.zip")

    def test_redirect_is_strictly_https_blob_without_userinfo(self):
        for url in ("http://example.blob.core.windows.net/a", "https://evil.test/a",
                    "https://blob.core.windows.net.evil.test/a", "https://user:secret@example.blob.core.windows.net/a",
                    "https://example.blob.core.windows.net:443/a", "https://example.blob.core.windows.net/a#fragment"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                candidate.validate_download_url(url)
        candidate.validate_download_url("https://productionresultssa1.blob.core.windows.net/actions-results/a?sig=x")
        candidate.validate_download_url("https://results.actions.githubusercontent.com/a?sig=x")
        handler = candidate.NoRedirect()
        self.assertIsNone(handler.redirect_request(None, None, 302, "Found", {}, "https://elsewhere.test"))

    def test_prepare_writes_only_test_policy_after_verified_download(self):
        run, artifact = self.metadata()
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            archive = self.archive(work)
            output = work / "candidate"
            def downloaded(opener, token, destination):
                destination.write_bytes(archive.read_bytes())
            with patch.object(candidate, "api_json", side_effect=[run, artifact]), patch.object(candidate, "download_archive", side_effect=downloaded):
                candidate.prepare(output, "token")
            policy = json.loads((output / "candidate-policy.json").read_text())
            self.assertIs(policy["candidate_only"], True)
            self.assertEqual(policy["head_sha"], candidate.HEAD_SHA)
            self.assertEqual(policy["artifact_sha256"], candidate.ARTIFACT_DIGEST)
            verify_acceptance(output, policy)
            self.assertFalse(list(work.glob("freeide-reviewed-candidate-*")))
            with self.assertRaises(ValueError):
                candidate.prepare(output, "token")
            with self.assertRaises(ValueError):
                candidate.prepare(work / "no-token", "")

    def test_verify_existing_policy_opt_in_and_default_unchanged(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            hashes = {}
            for name in candidate.PACKAGES:
                (work / name).write_bytes(name.encode())
                hashes[name] = hashlib.sha256(name.encode()).hexdigest()
            (work / "SHA256SUMS").write_text("".join(f"{digest}  {name}\n" for name, digest in hashes.items()))
            policy = work / "candidate-policy.json"
            policy.write_text(json.dumps({"tag": "candidate-reviewed-pr13", "version": "0.1.0", "assets": hashes}))
            script = root / "scripts/prepare_acceptance.py"
            result = subprocess.run([sys.executable, str(script), "--verify-existing", str(work), "--policy", str(policy)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            result = subprocess.run([sys.executable, str(script), "--verify-existing", str(work)], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            result = subprocess.run([sys.executable, str(script), "--output", str(work / "unused"), "--policy", str(policy)], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("only allowed with --verify-existing", result.stderr)


if __name__ == "__main__":
    unittest.main()
