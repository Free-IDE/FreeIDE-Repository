"""Fetch one reviewed PR13 artifact for disposable candidate tests, never production.

This is an explicit SHA allowlist, not a general PR-artifact trust mechanism. Only
GET requests are made; no Release, tag, signing identity or repository is changed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile

REPOSITORY = "Free-IDE/FreeIDE"
REPOSITORY_ID = 1483332122
RUN_ID = 48475189741
HEAD_SHA = "12ef698c9c727da66ed957af2124007687cc0cd2"
ARTIFACT_ID = 16368460288
ARTIFACT_NAME = "FreeIDE-linux-x86_64"
ARTIFACT_SIZE = 22039794
ARTIFACT_DIGEST = "b6ffad2147b60f6d5e2eba8b0e47667dc26c382b952f3dcfc7319289a7b052de"
MAX_ARCHIVE = 32 * 1024 * 1024
MAX_MEMBER = 64 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024
PACKAGES = ("FreeIDE-0.1.0-linux-amd64.deb", "FreeIDE-0.1.0-linux-x86_64.rpm")
API_ROOT = f"https://api.github.com/repos/{REPOSITORY}"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def api_request(path, token):
    # The path is always constructed from constants, never supplied by a caller.
    return urllib.request.Request(API_ROOT + path, headers={
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "Authorization": "Bearer " + token,
        "User-Agent": "FreeIDE-reviewed-candidate-test",
    }, method="GET")


def read_bounded(stream, maximum):
    data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("Response exceeds the candidate size limit")
    return data


def api_json(opener, path, token):
    with opener.open(api_request(path, token), timeout=30) as response:
        return json.loads(read_bounded(response, 1024 * 1024))


def verify_metadata(run, artifact):
    expected_run = {"id": RUN_ID, "name": "CI", "event": "pull_request",
                    "head_sha": HEAD_SHA, "status": "completed", "conclusion": "success",
                    "path": ".github/workflows/ci.yml"}
    if any(run.get(key) != value for key, value in expected_run.items()):
        raise ValueError("Run does not match the reviewed successful PR13 run")
    for key in ("repository", "head_repository"):
        repository = run.get(key) or {}
        if repository.get("full_name") != REPOSITORY or repository.get("id") != REPOSITORY_ID:
            raise ValueError("Unexpected run repository")
    expected_artifact = {"id": ARTIFACT_ID, "name": ARTIFACT_NAME,
                         "size_in_bytes": ARTIFACT_SIZE, "digest": "sha256:" + ARTIFACT_DIGEST,
                         "expired": False}
    if any(artifact.get(key) != value for key, value in expected_artifact.items()):
        raise ValueError("Artifact differs from the reviewed PR13 artifact")
    workflow = artifact.get("workflow_run") or {}
    if (workflow.get("id") != RUN_ID or workflow.get("head_sha") != HEAD_SHA
            or workflow.get("repository_id") != REPOSITORY_ID
            or workflow.get("head_repository_id") != REPOSITORY_ID):
        raise ValueError("Artifact is not attached to the reviewed run")


def validate_download_url(url):
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    if (parsed.scheme != "https" or parsed.username or parsed.password or parsed.port
            or parsed.fragment or not (host.endswith(".blob.core.windows.net")
                                      or host.endswith(".actions.githubusercontent.com"))):
        raise ValueError("Unexpected artifact download redirect")


def download_archive(opener, token, destination):
    # Do not let urllib forward Authorization to the signed blob host. A second
    # request, with no credentials and with redirects disabled, fetches the ZIP.
    try:
        response = opener.open(api_request(f"/actions/artifacts/{ARTIFACT_ID}/zip", token), timeout=30)
    except urllib.error.HTTPError as error:
        try:
            if error.code != 302:
                raise ValueError("GitHub artifact endpoint did not return its expected redirect") from None
            location = error.headers.get("Location", "")
        finally:
            error.close()
    else:
        response.close()
        raise ValueError("GitHub artifact endpoint did not return its expected redirect")
    validate_download_url(location)
    request = urllib.request.Request(location, headers={"User-Agent": "FreeIDE-reviewed-candidate-test"}, method="GET")
    digest = hashlib.sha256()
    size = 0
    with opener.open(request, timeout=60) as response, destination.open("xb") as target:
        while chunk := response.read(1024 * 1024):
            size += len(chunk)
            if size > MAX_ARCHIVE:
                raise ValueError("Artifact ZIP exceeds 32 MiB limit")
            digest.update(chunk)
            target.write(chunk)
    if size != ARTIFACT_SIZE or digest.hexdigest() != ARTIFACT_DIGEST:
        raise ValueError("Artifact ZIP size or SHA256 differs from the reviewed pin")


def unpack_packages(archive, destination):
    """Inspect every member, then stream only the two exact root package names."""
    hashes = {}
    with zipfile.ZipFile(archive) as bundle:
        members = bundle.infolist()
        if len(members) > 256:
            raise ValueError("Too many artifact ZIP members")
        names = set()
        total = 0
        for member in members:
            name = member.filename
            path = PurePosixPath(name)
            mode = member.external_attr >> 16
            if (not name or "\x00" in name or "\\" in name or ":" in name
                    or path.is_absolute() or ".." in path.parts
                    or name.rstrip("/") != path.as_posix() or name in names
                    or (stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR))
                    or member.flag_bits & 1):
                raise ValueError("Unsafe or duplicate artifact ZIP member")
            names.add(name)
            total += member.file_size
            if member.file_size > MAX_MEMBER or total > MAX_TOTAL:
                raise ValueError("Artifact ZIP expanded size exceeds limit")
        if not set(PACKAGES) <= names:
            raise ValueError("Artifact is missing the exact reviewed package filenames")
        for name in PACKAGES:
            member = bundle.getinfo(name)
            if member.is_dir() or member.file_size == 0:
                raise ValueError("Candidate package is empty or not a file")
            digest = hashlib.sha256()
            size = 0
            with bundle.open(member) as source, (destination / name).open("xb") as target:
                while chunk := source.read(1024 * 1024):
                    size += len(chunk)
                    if size > MAX_MEMBER:
                        raise ValueError("Candidate package exceeds size limit")
                    digest.update(chunk)
                    target.write(chunk)
            if size != member.file_size:
                raise ValueError("Candidate package size mismatch")
            hashes[name] = digest.hexdigest()
    return hashes


def prepare(output, token):
    if not token:
        raise ValueError("GH_TOKEN is required for the read-only artifact API")
    output = output.resolve()
    if output.exists():
        raise ValueError("Candidate output must be a new separate directory")
    output.parent.mkdir(parents=True, exist_ok=True)
    opener = urllib.request.build_opener(NoRedirect())
    run = api_json(opener, f"/actions/runs/{RUN_ID}", token)
    artifact = api_json(opener, f"/actions/artifacts/{ARTIFACT_ID}", token)
    verify_metadata(run, artifact)
    with tempfile.TemporaryDirectory(prefix="freeide-reviewed-candidate-", dir=output.parent) as temporary:
        work = Path(temporary)
        archive = work / "artifact.zip"
        download_archive(opener, token, archive)
        assets = work / "assets"
        assets.mkdir()
        hashes = unpack_packages(archive, assets)
        (assets / "SHA256SUMS").write_text("".join(f"{hashes[name]}  {name}\n" for name in PACKAGES), encoding="utf-8")
        policy = {"repository": REPOSITORY, "tag": "candidate-reviewed-pr13", "version": "0.1.0",
                  "candidate_only": True, "run_id": RUN_ID, "head_sha": HEAD_SHA,
                  "artifact_id": ARTIFACT_ID, "artifact_sha256": ARTIFACT_DIGEST, "assets": hashes}
        (assets / "candidate-policy.json").write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")
        shutil.copytree(assets, output)
    print(f"Verified reviewed PR13 artifact; TEST-only candidate inputs: {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="New temporary candidate directory")
    args = parser.parse_args()
    try:
        prepare(args.output, os.environ.get("GH_TOKEN", ""))
    except Exception as error:
        # HTTP exceptions can contain signed URLs; never echo them or credentials.
        print(f"Candidate preparation failed ({type(error).__name__}); no credentials or signed URLs logged.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
