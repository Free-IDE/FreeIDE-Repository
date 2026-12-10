"""Build signed stable APT and RPM repositories from verified FreeIDE Release assets.

The caller must download only nondraft stable Releases and verify SHA256SUMS
before invoking this script. RPM copies are signed before metadata is generated;
the original downloaded assets are never changed. Python 3.12+, dpkg-deb,
dpkg-scanpackages, apt-ftparchive, rpm, rpm2cpio, cpio, rpmsign, createrepo_c
and gpg are required.
"""

import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
import gzip
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import shutil
import stat
import tarfile
import tempfile
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET


ASSET = re.compile(r"FreeIDE-(.+)-linux-(amd64\.deb|x86_64\.rpm)\Z")
SEMVER = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z"
)


def parse_version(version):
    match = SEMVER.fullmatch(version)
    if not match or any(part.isdigit() and len(part) > 1 and part[0] == "0"
                        for part in (match[4] or "").split(".")):
        raise RuntimeError(f"Invalid manifest SemVer: {version!r}")
    return ".".join(match.group(1, 2, 3)), match[4] or "", match[5] or ""


def package_versions(version):
    base, prerelease, metadata = parse_version(version)
    debian = base + ("~" + prerelease if prerelease else "") + ("+" + metadata if metadata else "")
    rpm = base + ("~" + prerelease.replace("-", "_") if prerelease else "")
    rpm += "+" + metadata.replace("-", "_") if metadata else ""
    return debian + "-1", rpm, "1"


def run(argv, **kwargs):
    return subprocess.run(argv, check=True, **kwargs)


def text(argv, **kwargs):
    return run(argv, stdout=subprocess.PIPE, text=True, **kwargs).stdout


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


@dataclass(frozen=True)
class PayloadMember:
    name: str
    mode: int
    size: int
    link: str = ""
    hardlink: bool = False


def payload_path(name, source, *, archive=False):
    # Strip only the conventional tar prefix, never arbitrary dots or traversal.
    if archive and name == "./":
        name = "."
    elif archive and name.startswith("./"):
        name = name[2:]
    if not name or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise RuntimeError(f"Unsafe payload path in {source}: {name!r}")
    path = PurePosixPath(name)
    if ".." in path.parts or (not archive and not path.is_absolute()) or (archive and path.is_absolute()):
        raise RuntimeError(f"Unsafe payload path in {source}: {name!r}")
    return "/" + str(path).lstrip("/") if str(path) != "." else "/"


def check_payload_paths(members, source):
    entries = {}
    for member in members:
        name = payload_path(member.name, source)
        kind = stat.S_IFMT(member.mode)
        if (name in entries or member.size < 0
                or kind not in {stat.S_IFREG, stat.S_IFDIR, stat.S_IFLNK}
                or (member.hardlink and kind != stat.S_IFREG)
                or (bool(member.link) != (kind == stat.S_IFLNK or member.hardlink))):
            raise RuntimeError(f"Invalid or duplicate payload member in {source}: {name!r}")
        entries[name] = member

    directories = {"/"}
    for name in entries:
        for parent in PurePosixPath(name).parents:
            parent_name = str(parent)
            if parent_name in entries and not stat.S_ISDIR(entries[parent_name].mode):
                raise RuntimeError(f"Payload path has a non-directory parent in {source}: {name!r}")
            directories.add(parent_name)

    def resolve_link(name, seen):
        if name in seen:
            raise RuntimeError(f"Payload link cycle in {source}: {name!r}")
        member = entries.get(name)
        if member is None:
            if name in directories:
                return
            raise RuntimeError(f"Payload link target is outside the package in {source}: {name!r}")
        if not member.link:
            return
        target = member.link
        if any(ord(c) < 32 or ord(c) == 127 for c in target):
            raise RuntimeError(f"Unsafe payload link in {source}: {target!r}")
        # Tar hardlink names are archive-root relative; symlinks are parent relative.
        parts = [] if target.startswith("/") or member.hardlink else list(PurePosixPath(name).parent.parts[1:])
        for part in target.split("/"):
            if part in {"", "."}:
                continue
            parent = entries.get("/" + "/".join(parts))
            if parent is not None and not stat.S_ISDIR(parent.mode):
                raise RuntimeError(f"Payload link traverses a non-directory in {source}: {target!r}")
            if part == "..":
                if not parts:
                    raise RuntimeError(f"Payload link escapes package root in {source}: {target!r}")
                parts.pop()
            else:
                parts.append(part)
        resolve_link("/" + "/".join(parts), seen | {name})

    for name, member in entries.items():
        if member.link:
            resolve_link(name, set())
    binary = entries.get("/usr/lib/freeide/bin/FreeIDE")
    resources = entries.get("/usr/lib/freeide/bin/FreeIDE.resources/huxerui/resources.bin")
    if (binary is None or not stat.S_ISREG(binary.mode) or binary.link or binary.size <= 0 or not binary.mode & 0o111
            or resources is None or not stat.S_ISREG(resources.mode) or resources.link or resources.size <= 0):
        raise RuntimeError(f"Package {source} is missing regular executable FreeIDE or matching nonempty resources.bin")


def validate_deb(path, version):
    fields = text(["dpkg-deb", "--field", str(path), "Package", "Architecture", "Version"])
    parsed = {}
    for line in fields.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            parsed[k.strip()] = v.strip()
    expected_version, _, _ = package_versions(version)
    if parsed != {"Package": "freeide", "Architecture": "amd64", "Version": expected_version}:
        raise RuntimeError(f"Unexpected deb name, architecture, or version in {path}: {parsed!r}")
    members = []
    with subprocess.Popen(["dpkg-deb", "--fsys-tarfile", str(path)], stdout=subprocess.PIPE) as process:
        try:
            with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
                for member in archive:
                    if member.isfile() or member.islnk():
                        kind = stat.S_IFREG
                    elif member.isdir():
                        kind = stat.S_IFDIR
                    elif member.issym():
                        kind = stat.S_IFLNK
                    else:
                        raise RuntimeError(f"Unsupported payload member in {path}: {member.name!r}")
                    members.append(PayloadMember(payload_path(member.name, path, archive=True),
                                                 kind | (member.mode & 0o7777), member.size,
                                                 member.linkname, member.islnk()))
            # Consume tar padding too, and require decompression to succeed.
            while process.stdout.read(1024 * 1024):
                pass
            if process.wait():
                raise RuntimeError(f"Could not read deb payload in {path}")
        except (tarfile.TarError, OSError) as error:
            raise RuntimeError(f"Malformed deb payload in {path}: {error}") from error
        finally:
            if process.poll() is None:
                process.kill()
            process.stdout.close()
    check_payload_paths(members, path)


def validate_rpm(path, version):
    _, expected_version, expected_release = package_versions(version)
    identity = text(["rpm", "-qp", "--qf", "%{NAME}\t%{ARCH}\t%{VERSION}\t%{RELEASE}", str(path)]).strip().split("\t")
    if identity != ["freeide", "x86_64", expected_version, expected_release]:
        raise RuntimeError(f"Unexpected rpm name, architecture, or version in {path}: {identity!r}")
    # RPM's XML formatter escapes filenames and links, so delimiters in names
    # cannot masquerade as additional records in a human-readable listing.
    query = "<files>[<file>%{FILENAMES:xml}%{FILEMODES:xml}%{FILESIZES:xml}%{FILELINKTOS:xml}</file>]</files>"
    listing = text(["rpm", "-qp", "--qf", query, str(path)])
    try:
        root = ET.fromstring(listing)
        if root.tag != "files":
            raise ValueError("unexpected root")
        members = []
        for row in root:
            if row.tag != "file" or [child.tag for child in row] != ["string", "integer", "integer", "string"]:
                raise ValueError("unexpected file metadata")
            members.append(PayloadMember(row[0].text or "", int(row[1].text), int(row[2].text), row[3].text or ""))
    except (ET.ParseError, TypeError, ValueError) as error:
        raise RuntimeError(f"Malformed rpm payload metadata in {path}: {error}") from error
    check_payload_paths(members, path)


def collect_assets(root):
    assets = []
    identities = {}
    filenames = {}
    for path in sorted(root.rglob("*")):
        if path.suffix.lower() not in {".deb", ".rpm"}:
            continue
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            raise RuntimeError(f"Not a nonempty regular package: {path}")
        match = ASSET.fullmatch(path.name)
        if not match:
            raise RuntimeError(f"Unsafe or unexpected Release package filename: {path.name!r}")
        version = match[1]
        _, prerelease, _ = parse_version(version)
        if prerelease:
            raise RuntimeError(f"Prerelease cannot enter the stable repositories: {path.name}")
        kind = path.suffix[1:]
        versions = package_versions(version)
        identity = (kind, versions[0] if kind == "deb" else versions[1:])
        checksum = digest(path)
        previous = identities.get(identity)
        if previous is not None:
            if previous != (path.name, checksum):
                raise RuntimeError(f"Conflicting package identity: {path.name}")
            continue
        if path.name in filenames and filenames[path.name] != checksum:
            raise RuntimeError(f"Release asset changed content: {path.name}")
        (validate_deb if kind == "deb" else validate_rpm)(path, version)
        identities[identity] = (path.name, checksum)
        filenames[path.name] = checksum
        assets.append((path, kind))
    return assets


def gpg_sign(source, destination, fingerprint, clear=False):
    command = [
        "gpg", "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase-fd", "0",
        "--local-user", fingerprint, "--digest-algo", "SHA256", "--armor",
        "--output", str(destination), "--clearsign" if clear else "--detach-sign", str(source),
    ]
    run(command, input=os.environ.get("REPOSITORY_GPG_PASSPHRASE", "").encode() + b"\n")


def build_apt(root, fingerprint, *, now=None, validity_days=7):
    if not 1 <= validity_days <= 14:
        raise RuntimeError("APT validity must be between 1 and 14 days")
    now = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    if now.tzinfo is None:
        raise RuntimeError("APT generation time must be timezone-aware")
    pool = root / "pool/main/f/freeide"
    pool.mkdir(parents=True, exist_ok=True)
    binary = root / "dists/stable/main/binary-amd64"
    binary.mkdir(parents=True)
    packages = run(["dpkg-scanpackages", "--multiversion", "pool", "/dev/null"],
                   cwd=root, stdout=subprocess.PIPE).stdout
    (binary / "Packages").write_bytes(packages)
    (binary / "Packages.gz").write_bytes(gzip.compress(packages, mtime=0))
    suite = root / "dists/stable"
    release = run([
        "apt-ftparchive", "-o", "APT::FTPArchive::Release::Origin=FreeIDE",
        "-o", "APT::FTPArchive::Release::Label=FreeIDE",
        "-o", "APT::FTPArchive::Release::Suite=stable",
        "-o", "APT::FTPArchive::Release::Codename=stable",
        "-o", "APT::FTPArchive::Release::Architectures=amd64",
        "-o", "APT::FTPArchive::Release::Components=main",
        "-o", "APT::FTPArchive::Release::Description=FreeIDE stable packages",
        "release", ".",
    ], cwd=suite, stdout=subprocess.PIPE).stdout
    # Generate checksums before creating by-hash aliases; aliases must not be
    # recursively indexed. Static Pages publishes a complete artifact at once.
    release = b"\n".join(line for line in release.splitlines() if not line.startswith(b"Date:")) + b"\n"
    release = (f"Date: {format_datetime(now, usegmt=True)}\n"
               f"Valid-Until: {format_datetime(now + timedelta(days=validity_days), usegmt=True)}\n"
               "Acquire-By-Hash: yes\n").encode() + release
    for index in (binary / "Packages", binary / "Packages.gz"):
        data = index.read_bytes()
        # APT prefers SHA512 when apt-ftparchive advertises both strong hashes.
        for algorithm in ("sha256", "sha512"):
            checksum = hashlib.new(algorithm, data).hexdigest()
            alias = binary / "by-hash" / algorithm.upper() / checksum
            alias.parent.mkdir(parents=True, exist_ok=True)
            alias.write_bytes(data)
    (suite / "Release").write_bytes(release)
    gpg_sign(suite / "Release", suite / "InRelease", fingerprint, clear=True)
    gpg_sign(suite / "Release", suite / "Release.gpg", fingerprint)


def build_rpm(root, fingerprint, public_key, base_url, work):
    architecture = root / "x86_64"
    architecture.mkdir(parents=True, exist_ok=True)
    passphrase = work / "passphrase"
    fd = os.open(passphrase, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(os.environ.get("REPOSITORY_GPG_PASSPHRASE", "") + "\n")
    database = work / "rpmdb"
    database.mkdir()
    run(["rpm", "--dbpath", str(database), "--import", str(public_key)])
    for path in sorted(architecture.glob("*.rpm")):
        command = [
            "rpmsign", "--define", f"__gpg {shutil.which('gpg') or 'gpg'}",
            "--define", f"_gpg_name {fingerprint}",
            "--define", f"_openpgp_sign_id {fingerprint}",
            "--define", "_gpg_digest_algo sha256", "--define", "_openpgp_sign gpg",
            "--define", f"_gpg_sign_cmd_extra_args --batch --pinentry-mode loopback --passphrase-file {passphrase}",
        ]
        if os.environ.get("GNUPGHOME"):
            command += ["--define", f"_gpg_path {os.environ['GNUPGHOME']}"]
        run(command + ["--resign", str(path)])
        report = text(["rpm", "--dbpath", str(database), "--checksig", "--verbose", str(path)])
        if not re.search(r"(?im)^.*signature.*: OK\s*$", report):
            raise RuntimeError(f"RPM signature was not verified: {path.name}\n{report}")
    run(["createrepo_c", "--checksum", "sha256", "--general-compress-type", "gz", str(architecture)])
    metadata = architecture / "repodata/repomd.xml"
    gpg_sign(metadata, metadata.with_suffix(".xml.asc"), fingerprint)
    (root / "freeide.repo").write_text(
        "[freeide]\nname=FreeIDE stable\n"
        f"baseurl={base_url}/rpm/x86_64/\n"
        "enabled=1\ngpgcheck=1\nrepo_gpgcheck=1\n"
        f"gpgkey={base_url}/rpm/freeide.asc\n",
        encoding="utf-8",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="Recursively scanned, checksum-verified stable Release downloads")
    parser.add_argument("--output", type=Path, required=True, help="Site root; replaces only apt/ and rpm/ after successful generation")
    parser.add_argument("--base-url", required=True, help="Public HTTPS Pages site URL, including its project path")
    args = parser.parse_args()
    fingerprint = os.environ.get("REPOSITORY_GPG_FINGERPRINT", "").upper()
    if not re.fullmatch(r"[0-9A-F]{40}", fingerprint):
        raise RuntimeError("REPOSITORY_GPG_FINGERPRINT must identify the imported signing key by its full fingerprint")
    if "\n" in os.environ.get("REPOSITORY_GPG_PASSPHRASE", "") or "\r" in os.environ.get("REPOSITORY_GPG_PASSPHRASE", ""):
        raise RuntimeError("Repository signing passphrase must be a single line")
    base_url = args.base_url.rstrip("/")
    url = urlsplit(base_url)
    if (url.scheme != "https" or not url.netloc or url.username or url.password or url.query or url.fragment
            or any(character.isspace() for character in base_url) or "$" in base_url):
        raise RuntimeError("--base-url must be an HTTPS site URL without credentials, query, fragment or whitespace")
    source = args.input.resolve(strict=True)
    output = args.output.resolve()
    if not source.is_dir() or source == output or source.is_relative_to(output) or output.is_relative_to(source):
        raise RuntimeError("Input and site output must be separate, non-overlapping directories")
    assets = collect_assets(source)
    if {kind for _, kind in assets} != {"deb", "rpm"}:
        raise RuntimeError("At least one complete stable DEB/RPM release is required")
    versions = {}
    for path, kind in assets:
        versions.setdefault(ASSET.fullmatch(path.name)[1], set()).add(kind)
    if any(kinds != {"deb", "rpm"} for kinds in versions.values()):
        raise RuntimeError("Each stable version must have both DEB and RPM assets")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="freeide-repositories-", dir=output.parent) as temporary:
        work = Path(temporary)
        site = work / "site"
        apt = site / "apt"
        rpm = site / "rpm"
        (apt / "pool/main/f/freeide").mkdir(parents=True)
        (rpm / "x86_64").mkdir(parents=True)
        public_key = run(["gpg", "--batch", "--armor", "--export", fingerprint], stdout=subprocess.PIPE).stdout
        if not public_key:
            raise RuntimeError("Signing public key is not available in the GPG keyring")
        (apt / "freeide.asc").write_bytes(public_key)
        (rpm / "freeide.asc").write_bytes(public_key)
        for path, kind in assets:
            destination = apt / "pool/main/f/freeide" if kind == "deb" else rpm / "x86_64"
            shutil.copyfile(path, destination / path.name)
        build_apt(apt, fingerprint)
        build_rpm(rpm, fingerprint, rpm / "freeide.asc", base_url, work)
        output.mkdir(parents=True, exist_ok=True)
        for name in ("apt", "rpm"):
            destination = output / name
            if destination.is_symlink() or (destination.exists() and not destination.is_dir()):
                raise RuntimeError(f"Refusing to replace non-directory site entry: {destination}")
        for name in ("apt", "rpm"):
            destination = output / name
            if destination.exists():
                shutil.rmtree(destination)
            shutil.move(site / name, destination)
    print(f"Published {len(assets)} validated native packages under {output / 'apt'} and {output / 'rpm'}")


if __name__ == "__main__":
    main()
