"""Build disposable TEST ONLY APT fixtures; never use these packages or keys in production."""

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import build_repositories

VERSIONS = ("0.1.0", "0.1.1")
BINARY = Path("usr/lib/freeide/bin/FreeIDE")
RESOURCES = Path("usr/lib/freeide/bin/FreeIDE.resources/huxerui/resources.bin")


def run(command, **kwargs):
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)
    if result.returncode:
        raise RuntimeError(f"Fixture command failed ({result.returncode}): {command!r}\n"
                           + result.stderr.decode(errors="replace"))
    return result


def create_package(output, version):
    """Produce inert regular files, no dependencies or maintainer scripts."""
    if version not in VERSIONS:
        raise ValueError("Only the two reviewed TEST fixture versions are allowed")
    with tempfile.TemporaryDirectory(prefix="apt-payload-", dir=output.parent) as temporary:
        payload = Path(temporary)
        for relative in (BINARY, RESOURCES):
            target = payload / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(f"INERT APT TEST FIXTURE {version} - DO NOT EXECUTE\n", encoding="utf-8")
        (payload / BINARY).chmod(0o755)
        control = payload / "DEBIAN/control"
        control.parent.mkdir(mode=0o755)
        control.parent.chmod(0o755)
        control.write_text(
            f"Package: freeide\nVersion: {version}-1\nArchitecture: amd64\n"
            "Maintainer: Temporary TEST ONLY <test@example.invalid>\n"
            "Section: misc\nPriority: optional\n"
            "Description: Inert TEST ONLY APT client fixture, not the FreeIDE application\n",
            encoding="utf-8",
        )
        payload.chmod(0o755)
        for path in payload.rglob("*"):
            path.chmod(0o755 if path.is_dir() or path == payload / BINARY else 0o644)
        run(["dpkg-deb", "--root-owner-group", "--build", str(payload), str(output)],
            env=dict(os.environ, SOURCE_DATE_EPOCH="1700000000"))
    build_repositories.validate_deb(output, version)


def create_key(output, name):
    home = output / f"gnupg-{name}"
    home.mkdir(mode=0o700)
    env = dict(os.environ, GNUPGHOME=str(home))
    try:
        run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
             "--quick-generate-key", f"FreeIDE TEMPORARY TEST ONLY <{name}@example.invalid>",
             "rsa2048", "sign", "1d"], env=env)
        listing = run(["gpg", "--batch", "--with-colons", "--list-keys"], env=env).stdout.decode()
        fingerprint = next(line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:"))
        public = output / "keys" / f"{name}.asc"
        public.parent.mkdir(exist_ok=True)
        public.parent.chmod(0o755)
        public.write_bytes(run(["gpg", "--batch", "--armor", "--export", fingerprint], env=env).stdout)
        public.chmod(0o644)
        return home, fingerprint
    finally:
        # No persistent agent is needed; gpg will start one again for signing.
        subprocess.run(["gpgconf", "--kill", "gpg-agent"], env=env, capture_output=True, check=False)


def prepare(output):
    if output.is_symlink():
        raise FileExistsError(f"Refusing symlink fixture output: {output}")
    output = output.resolve()
    # Refuse reuse, including symlinks: never replace an existing output tree.
    output.mkdir(mode=0o755)
    output.chmod(0o755)
    for tool in ("dpkg-deb", "dpkg-scanpackages", "apt-ftparchive", "gpg", "gpgconf"):
        if not shutil.which(tool):
            raise RuntimeError(f"Required fixture tool unavailable: {tool}")
    packages = output / "packages"
    packages.mkdir()
    for version in VERSIONS:
        create_package(packages / f"FreeIDE-{version}-linux-amd64.deb", version)
    home, fingerprint = create_key(output, "signer")
    _, wrong_fingerprint = create_key(output, "wrong")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    try:
        # Only build_apt is used: the production CLI intentionally requires HTTPS
        # and a complete real DEB/RPM set. This isolated TEST fixture is neither.
        from unittest.mock import patch
        with patch.dict(os.environ, GNUPGHOME=str(home), REPOSITORY_GPG_PASSPHRASE=""):
            for name, versions, generation in (
                ("old", VERSIONS[:1], now),
                ("new", VERSIONS, now),
                ("expired", VERSIONS[:1], now - timedelta(days=3)),
            ):
                root = output / "repos" / name
                pool = root / "pool/main/f/freeide"
                pool.mkdir(parents=True)
                for version in versions:
                    source = packages / f"FreeIDE-{version}-linux-amd64.deb"
                    shutil.copyfile(source, pool / source.name)
                build_repositories.build_apt(root, fingerprint, now=generation, validity_days=1)
    finally:
        subprocess.run(["gpgconf", "--kill", "gpg-agent"],
                       env=dict(os.environ, GNUPGHOME=str(home)), capture_output=True, check=False)
    for name in ("tampered-release", "tampered-index", "tampered-package"):
        root = output / "repos" / name
        shutil.copytree(output / "repos/old", root)
        if name == "tampered-release":
            signed = root / "dists/stable/InRelease"
            data = signed.read_bytes()
            if b"Origin: FreeIDE\n" not in data:
                raise RuntimeError("Expected signed Origin field missing")
            signed.write_bytes(data.replace(b"Origin: FreeIDE\n", b"Origin: Tampered\n", 1))
        elif name == "tampered-index":
            binary = root / "dists/stable/main/binary-amd64"
            # Corrupt canonical AND by-hash files, preventing a valid fallback.
            for index in (binary / "Packages", binary / "Packages.gz",
                          *(p for p in sorted((binary / "by-hash").rglob("*")) if p.is_file())):
                index.write_bytes(index.read_bytes() + b"TAMPERED TEST INDEX\n")
        else:
            package = next((root / "pool").rglob("*.deb"))
            package.write_bytes(package.read_bytes() + b"TAMPERED TEST PACKAGE\n")
    manifest = {
        "test_only": True, "versions": [v + "-1" for v in VERSIONS],
        "signer_fingerprint": fingerprint, "wrong_fingerprint": wrong_fingerprint,
        "generated_at": now.isoformat(),
        "package_sha256": {p.name: build_repositories.digest(p) for p in sorted(packages.iterdir())},
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    # HTTP's document root contains only public repo bytes. Private keys stay outside.
    for path in sorted((output / "repos").rglob("*"), reverse=True):
        path.chmod(0o555 if path.is_dir() else 0o444)
    (output / "repos").chmod(0o555)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="New disposable directory; must not exist")
    args = parser.parse_args()
    print(json.dumps(prepare(args.output), indent=2))


if __name__ == "__main__":
    main()
