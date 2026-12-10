"""Build a Fedora acceptance-only signed RPM repository with an ephemeral TEST key.

Upstream pinned inputs are verified before any copy is signed. No caller keyring,
production signing identity, passphrase or secret is used. Only public material
and the derived signed copy survive preparation; original downloads stay intact.
"""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from build_repositories import build_rpm, validate_rpm
from prepare_acceptance import verify_acceptance


@contextmanager
def test_signing_environment(home):
    names = ("GNUPGHOME", "REPOSITORY_GPG_PASSPHRASE", "REPOSITORY_GPG_FINGERPRINT")
    previous = {name: os.environ.get(name) for name in names}
    os.environ["GNUPGHOME"] = str(home)
    os.environ["REPOSITORY_GPG_PASSPHRASE"] = ""
    os.environ.pop("REPOSITORY_GPG_FINGERPRINT", None)
    try:
        yield
    finally:
        subprocess.run(["gpgconf", "--kill", "gpg-agent"], capture_output=True, check=False)
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def prepare(source, output, policy):
    source = source.resolve(strict=True)
    output = output.resolve()
    if source == output or source.is_relative_to(output) or output.is_relative_to(source):
        raise ValueError("Acceptance inputs and TEST site must be separate, non-overlapping directories")
    if output.exists():
        raise ValueError("TEST site output must not already exist")
    # Enforce the original reviewed upstream bytes before generating any test key.
    verify_acceptance(source, policy)
    filename = f"FreeIDE-{policy['version']}-linux-x86_64.rpm"
    original = source / filename
    validate_rpm(original, policy["version"])
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="freeide-native-TEST-", dir=output.parent) as temporary:
        work = Path(temporary)
        home = work / "gnupg"
        home.mkdir(mode=0o700)
        with test_signing_environment(home):
            subprocess.run([
                "gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                "--quick-generate-key", "FreeIDE EPHEMERAL NATIVE TEST ONLY <native-test@example.invalid>",
                "rsa2048", "sign", "1d",
            ], check=True)
            listing = subprocess.check_output(["gpg", "--batch", "--with-colons", "--list-keys"], text=True)
            fingerprint = next(line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:"))
            site = work / "site"
            rpm = site / "rpm"
            (rpm / "x86_64").mkdir(parents=True)
            public = rpm / "freeide.asc"
            public.write_bytes(subprocess.check_output(["gpg", "--batch", "--armor", "--export", fingerprint]))
            shutil.copyfile(original, rpm / "x86_64" / filename)
            build_rpm(rpm, fingerprint, public, "file:///testsite", work)
            # This source is meaningful only inside the disposable acceptance container.
            (rpm / "freeide.repo").write_text(
                "[freeide-native-test]\nname=FreeIDE EPHEMERAL TEST ONLY\n"
                "baseurl=file:///testsite/rpm/x86_64/\n"
                "enabled=0\ngpgcheck=1\nrepo_gpgcheck=1\n"
                "gpgkey=file:///testsite/rpm/freeide.asc\n", encoding="utf-8")
            (site / "TEST-ONLY.txt").write_text(
                f"Ephemeral acceptance trust anchor; never publish or trust in production.\n"
                f"TEST fingerprint: {fingerprint}\nUpstream version: {policy['version']}\n",
                encoding="utf-8")
            # Signing must never replace or mutate the reviewed originals.
            verify_acceptance(source, policy)
            shutil.copytree(site, output)
    print(f"Prepared TEST-only signed RPM repository: {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="Pinned upstream assets directory")
    parser.add_argument("--output", type=Path, required=True, help="New, separate TEST site directory")
    parser.add_argument("--policy", type=Path, help="Explicit TEST-only candidate policy; never production")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    policy = json.loads((args.policy or root / "policy/acceptance-release.json").read_text())
    prepare(args.input, args.output, policy)


if __name__ == "__main__":
    main()
