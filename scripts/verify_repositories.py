"""Independently verify signatures, expiry, indexes and package hashes before publication."""
import argparse
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import gzip
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from key_policy import inspect_key


def run(argv, **kw):
    return subprocess.run(argv, check=True, capture_output=True, **kw)


def checked_path(root, name):
    path = root / name
    if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root.resolve()):
        raise ValueError(f"Unsafe or missing repository path: {name}")
    return path


def verify_hash(root, name, checksum, size=None):
    path = checked_path(root, name)
    if hashlib.sha256(path.read_bytes()).hexdigest() != checksum:
        raise ValueError(f"Repository checksum mismatch: {name}")
    if size is not None and path.stat().st_size != int(size):
        raise ValueError(f"Repository size mismatch: {name}")
    return path


def verify(site, public_key, fingerprint):
    inspect_key(public_key, fingerprint)
    with tempfile.TemporaryDirectory(prefix="freeide-verify-") as temp:
        work = Path(temp)
        keyring = work / "trusted.gpg"
        run(["gpg", "--batch", "--yes", "--dearmor", "--output", str(keyring), str(public_key)])
        suite = site / "apt/dists/stable"
        common = ["gpgv", "--homedir", str(work), "--keyring", str(keyring)]
        # GnuPG accepts trailing unsigned bytes after armor. Repository artifacts
        # are canonical single armor objects; reject extra unsigned content.
        for signature in (suite / "InRelease", suite / "Release.gpg",
                          site / "rpm/x86_64/repodata/repomd.xml.asc"):
            armor = signature.read_bytes()
            if (not armor.endswith(b"-----END PGP SIGNATURE-----\n")
                    or armor.count(b"-----END PGP SIGNATURE-----") != 1):
                raise ValueError("Unexpected trailing data or multiple signature objects")
        clear = work / "Release"
        run([*common, "--output", str(clear), str(suite / "InRelease")])
        if clear.read_bytes() != (suite / "Release").read_bytes():
            raise ValueError("InRelease does not contain Release")
        run([*common, str(suite / "Release.gpg"), str(suite / "Release")])
        metadata = site / "rpm/x86_64/repodata/repomd.xml"
        run([*common, str(metadata.with_suffix(".xml.asc")), str(metadata)])
        for key in (site / "apt/freeide.asc", site / "rpm/freeide.asc"):
            if key.read_bytes() != public_key.read_bytes():
                raise ValueError("Published public key differs from pinned key")
        release = (suite / "Release").read_text()
        fields = dict(line.split(": ", 1) for line in release.splitlines() if ": " in line)
        now = datetime.now(timezone.utc)
        date, expiry = [parsedate_to_datetime(fields[name]) for name in ("Date", "Valid-Until")]
        if not date <= now < expiry or not 0 < (expiry - date).total_seconds() <= 14 * 86400:
            raise ValueError("APT metadata is not within its allowed validity window")
        if fields.get("Acquire-By-Hash") != "yes":
            raise ValueError("APT by-hash is required")
        section = release.split("\nSHA256:\n", 1)[1].split("\nSHA", 1)[0]
        indexed = set()
        for line in section.splitlines():
            match = re.fullmatch(r"\s+([a-f0-9]{64})\s+(\d+)\s+(\S+)", line)
            if not match:
                break
            checksum, size, name = match.groups()
            index = verify_hash(suite, name, checksum, size)
            if name.endswith(("/Packages", "/Packages.gz")):
                indexed.add(name)
                alias = index.parent / "by-hash/SHA256" / checksum
                data = index.read_bytes()
                if alias.read_bytes() != data:
                    raise ValueError("APT by-hash alias differs from index")
                sha512 = hashlib.sha512(data).hexdigest()
                if (index.parent / "by-hash/SHA512" / sha512).read_bytes() != data:
                    raise ValueError("APT SHA512 by-hash alias differs from index")
        required = {"main/binary-amd64/Packages", "main/binary-amd64/Packages.gz"}
        if not required <= indexed:
            raise ValueError("Missing signed APT package indexes")
        packages = suite / "main/binary-amd64/Packages"
        if gzip.decompress(packages.with_suffix(".gz").read_bytes()) != packages.read_bytes():
            raise ValueError("Compressed APT index differs")
        for block in packages.read_text().strip().split("\n\n"):
            values = dict(line.split(": ", 1) for line in block.splitlines() if ": " in line)
            verify_hash(site / "apt", values["Filename"], values["SHA256"], values["Size"])
        ns = {"r": "http://linux.duke.edu/metadata/repo"}
        for data in ET.parse(metadata).findall("r:data", ns):
            checksum = data.find("r:checksum", ns)
            if checksum.get("type") != "sha256":
                raise ValueError("RPM metadata must use SHA256")
            verify_hash(site / "rpm/x86_64", data.find("r:location", ns).get("href"),
                        checksum.text, data.find("r:size", ns).text)
        database = work / "rpmdb"
        database.mkdir()
        run(["rpm", "--dbpath", str(database), "--import", str(public_key)])
        rpms = list((site / "rpm/x86_64").glob("*.rpm"))
        if not rpms:
            raise ValueError("No RPM packages")
        for rpm in rpms:
            report = run(["rpm", "--dbpath", str(database), "--checksig", "--verbose", str(rpm)], text=True).stdout
            if not re.search(r"(?im)^.*signature.*: OK\s*$", report):
                raise ValueError("RPM signature was not independently verified")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", type=Path, required=True)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--fingerprint", required=True)
    args = parser.parse_args()
    verify(args.site, args.key, args.fingerprint)
    print("Verified APT and RPM signatures, expiry, indexes and package checksums")


if __name__ == "__main__":
    main()
