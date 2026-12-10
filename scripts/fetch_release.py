"""Fetch checksum-verified stable native Release assets; SHA256SUMS is integrity, not provenance."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

STABLE_VERSION = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
LABELS = {"linux-amd64.deb": "DEB", "linux-x86_64.rpm": "RPM"}

def stable_releases(releases):
    selected = []
    tags = set()
    for release in releases:
        if release.get("draft") or release.get("prerelease"):
            continue
        tag = release["tag_name"]
        if not STABLE_VERSION.fullmatch(tag):
            continue
        if tag in tags:
            raise ValueError(f"Duplicate stable release: {tag}")
        tags.add(tag)
        selected.append(release)
    return sorted(selected, key=lambda item: tuple(map(int, item["tag_name"][1:].split("."))), reverse=True)


def parse_checksums(text):
    sums = {}
    for line in text.splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]*)", line)
        if match is None or match[2] in sums:
            raise ValueError("Malformed or duplicate SHA256SUMS entry")
        sums[match[2]] = match[1]
    if not sums:
        raise ValueError("Empty SHA256SUMS")
    return sums


def verify_package(path, expected):
    if not path.is_file() or path.is_symlink() or path.stat().st_size == 0:
        raise ValueError(f"Missing, empty or symlinked release asset: {path}")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != expected:
        raise ValueError(f"Release checksum mismatch: {path.name}")


def download_assets(repository, release, destination, names):
    command = ["gh", "release", "download", release["tag_name"], "--repo", repository, "--dir", str(destination)]
    for name in names:
        command += ["--pattern", name]
    subprocess.run(command, check=True)


def collect_releases(repository, releases, directory):
    """Download only repository packages; leave large portable/mobile binaries on Releases."""
    selected = stable_releases(releases)
    for release in selected:
        version = release["tag_name"][1:]
        assets = {asset["name"] for asset in release["assets"]}
        if len(assets) != len(release["assets"]):
            raise ValueError(f"Duplicate assets in {release['tag_name']}")
        expected = {f"FreeIDE-{version}-{suffix}" for suffix in LABELS}
        visible = sorted(assets & expected)
        if not visible:
            raise ValueError(f"Stable release has no recognized FreeIDE assets: {version}")
        native = {f"FreeIDE-{version}-linux-amd64.deb", f"FreeIDE-{version}-linux-x86_64.rpm"}
        if assets & native and not native <= assets:
            raise ValueError(f"Incomplete deb/rpm release: {version}")
        if "SHA256SUMS" not in assets:
            raise ValueError(f"Missing SHA256SUMS for stable release: {version}")
        folder = directory / version
        folder.mkdir(parents=True)
        download_assets(repository, release, folder, ["SHA256SUMS", *sorted(assets & native)])
        sums = parse_checksums((folder / "SHA256SUMS").read_text(encoding="utf-8"))
        if not set(visible) <= sums.keys():
            raise ValueError(f"Release assets are missing checksums: {version}")
        for name in sorted(assets & native):
            verify_package(folder / name, sums[name])
        release["downloads"] = visible
    return selected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True, help="Explicit stable vMAJOR.MINOR.PATCH")
    parser.add_argument("--output", type=Path, required=True, help="Must not exist")
    args = parser.parse_args()
    if not STABLE_VERSION.fullmatch(args.tag):
        parser.error("Only explicit stable vMAJOR.MINOR.PATCH tags are allowed")
    repository = "Free-IDE/FreeIDE"
    raw = subprocess.check_output(["gh", "api", f"repos/{repository}/releases/tags/{args.tag}"], text=True)
    release = json.loads(raw)
    if release.get("tag_name") != args.tag or not stable_releases([release]):
        raise ValueError("Requested Release is draft, prerelease, or has an unexpected tag")
    args.output.mkdir(parents=True, exist_ok=False)
    if not collect_releases(repository, [release], args.output):
        raise ValueError("No verified stable releases")
    print(f"Verified checksum integrity of stable assets from {repository} {args.tag}")


if __name__ == "__main__":
    main()
