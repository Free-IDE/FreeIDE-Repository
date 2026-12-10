"""Inert fixtures only: no maintainer scripts, dependencies, or executable payload behavior."""
import os
from pathlib import Path
import shutil
import subprocess

TOOLS = ["gpg", "gpgv", "dpkg-deb", "dpkg-scanpackages", "apt-ftparchive", "rpm", "rpmbuild", "rpmsign", "createrepo_c"]


def run(args, **kwargs):
    result = subprocess.run(args, capture_output=True, **kwargs)
    if result.returncode:
        raise RuntimeError(f"Fixture command failed: {args!r}\n{result.stderr!r}")
    return result


def create_key(root, name="key"):
    home = root / name
    home.mkdir(mode=0o700)
    env = dict(os.environ, GNUPGHOME=str(home))
    run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
         "--quick-generate-key", f"FreeIDE TEMPORARY TEST ONLY <{name}@example.invalid>",
         "rsa2048", "sign", "1d"], env=env)
    listing = run(["gpg", "--batch", "--with-colons", "--list-keys"], env=env, text=True).stdout
    fingerprint = next(line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:"))
    public = root / f"{name}.asc"
    public.write_bytes(run(["gpg", "--batch", "--armor", "--export", fingerprint], env=env).stdout)
    return env, fingerprint, public


def stop_agent(env):
    subprocess.run(["gpgconf", "--kill", "gpg-agent"], env=env, capture_output=True)


def create_packages(root):
    missing = [tool for tool in TOOLS if not shutil.which(tool)]
    if missing:
        raise RuntimeError(f"Signature integration requires tools (not skipped): {missing}")
    assets = root / "assets"
    assets.mkdir()
    payload = root / "payload"
    binary = payload / "usr/lib/freeide/bin/FreeIDE"
    resources = payload / "usr/lib/freeide/bin/FreeIDE.resources/huxerui/resources.bin"
    binary.parent.mkdir(parents=True)
    # Executable mode satisfies packaging validation, but bytes are inert text.
    binary.write_text("INERT TEST FIXTURE - DO NOT EXECUTE\n")
    binary.chmod(0o755)
    resources.parent.mkdir(parents=True)
    resources.write_bytes(b"inert-test-resources\n")
    control = payload / "DEBIAN/control"
    control.parent.mkdir()
    control.parent.chmod(0o755)
    control.write_text("Package: freeide\nVersion: 0.1.0-1\nArchitecture: amd64\nMaintainer: Test <test@example.invalid>\nDescription: Inert signature integration fixture\n")
    env = dict(os.environ, SOURCE_DATE_EPOCH="1700000000")
    run(["dpkg-deb", "--root-owner-group", "--build", str(payload), str(assets / "FreeIDE-0.1.0-linux-amd64.deb")], env=env)
    top = root / "rpmbuild"
    for name in ("BUILD", "BUILDROOT", "RPMS", "SOURCES", "SPECS", "SRPMS"):
        (top / name).mkdir(parents=True, exist_ok=True)
    spec = top / "SPECS/freeide.spec"
    spec.write_text(f"""Name: freeide
Version: 0.1.0
Release: 1
Summary: Inert signature integration fixture
License: MIT
AutoReqProv: no
%description
Temporary test fixture only.
%install
mkdir -p %{{buildroot}}/usr/lib/freeide/bin
cp -a {payload}/usr/lib/freeide/bin/. %{{buildroot}}/usr/lib/freeide/bin/
%files
/usr/lib/freeide/bin/FreeIDE
/usr/lib/freeide/bin/FreeIDE.resources/huxerui/resources.bin
""")
    run(["rpmbuild", "--target", "x86_64", "--define", f"_topdir {top}", "--define", "_build_id_links none", "-bb", str(spec)], env=env)
    rpm = next((top / "RPMS").rglob("*.rpm"))
    shutil.copyfile(rpm, assets / "FreeIDE-0.1.0-linux-x86_64.rpm")
    return assets
