"""Protected-environment entrypoint; never creates production keys or deploys."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from generate_installer import generate
from key_policy import load_policy
from verify_repositories import verify


def validate_secret_listing(listing, fingerprint):
    primaries = []
    pending = False
    signing_subkey = False
    for line in listing.splitlines():
        fields = line.split(":")
        if fields[0] == "sec":
            if len(fields) <= 14 or fields[14] != "#":
                raise ValueError("Offline primary secret must not be imported into CI")
            pending = True
        elif fields[0] == "ssb":
            if len(fields) > 14 and "s" in fields[11] and fields[14] == "+" and fields[1] not in {"r", "e", "d", "i"}:
                signing_subkey = True
        elif fields[0] == "fpr" and pending:
            primaries.append(fields[9])
            pending = False
    if primaries != [fingerprint] or not signing_subkey:
        raise ValueError("Imported secret fingerprint/count or signing subkey is not pinned/usable")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="Must not exist")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    policy = load_policy(root)
    if args.output.exists() or args.output.is_symlink():
        raise ValueError("Production output must be a fresh isolated directory")
    private_key = os.environ.get("REPOSITORY_GPG_PRIVATE_KEY", "")
    if not private_key:
        raise ValueError("Production signing secret is absent")
    with tempfile.TemporaryDirectory(prefix="freeide-production-") as temporary:
        home = Path(temporary) / "gnupg"
        home.mkdir(mode=0o700)
        env = dict(os.environ, GNUPGHOME=str(home), REPOSITORY_GPG_FINGERPRINT=policy["fingerprint"])
        env.pop("REPOSITORY_GPG_PRIVATE_KEY", None)
        try:
            # GnuPG diagnostics during private-key import never reach CI logs.
            subprocess.run(["gpg", "--batch", "--import"], input=private_key.encode(),
                           env=env, capture_output=True, check=True)
            del private_key
            public = subprocess.check_output(["gpg", "--batch", "--armor", "--export", policy["fingerprint"]], env=env)
            exported = Path(temporary) / "exported.asc"
            exported.write_bytes(public)
            # Compare canonical binary export, independent of ASCII armor comments.
            def dearmor(path):
                return subprocess.check_output(["gpg", "--batch", "--dearmor", "--output", "-", str(path)], env=env)
            if dearmor(exported) != dearmor(root / policy["public_key"]):
                raise ValueError("Imported secret key does not match committed production public key")
            listing = subprocess.check_output(["gpg", "--batch", "--with-colons", "--list-secret-keys"], env=env, text=True)
            validate_secret_listing(listing, policy["fingerprint"])
            # Build in private temporary staging; no partial artifact on failure.
            stage = Path(temporary) / "site"
            subprocess.run([sys.executable, str(root / "scripts/build_repositories.py"),
                            "--input", str(args.input.resolve()), "--output", str(stage),
                            "--base-url", policy["base_url"]], check=True, env=env)
            verify(stage, root / policy["public_key"], policy["fingerprint"])
            generate(root, stage / "install.sh")
            (stage / "index.html").write_text("<!doctype html><meta charset=utf-8><title>FreeIDE repository</title><h1>FreeIDE signed repository</h1><p>See the reviewed source repository for support policy and key fingerprint.</p>")
            args.output.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(stage, args.output)
        finally:
            subprocess.run(["gpgconf", "--kill", "gpg-agent"], env=env, capture_output=True)


if __name__ == "__main__":
    main()
