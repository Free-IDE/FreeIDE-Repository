"""Validate a reviewed trust anchor without importing it into the user's keyring."""
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

BASE_URL = "https://free-ide.github.io/FreeIDE-Repository"


def inspect_key(path, fingerprint):
    if not re.fullmatch(r"[A-F0-9]{40}", fingerprint):
        raise ValueError("A full uppercase primary fingerprint is required")
    if path.is_symlink() or not path.is_file():
        raise ValueError("Public key must be a regular file")
    with tempfile.TemporaryDirectory(prefix="freeide-key-check-") as home:
        result = subprocess.run(["gpg", "--batch", "--no-options", "--homedir", home,
                                 "--with-colons", "--show-keys", str(path)],
                                check=True, capture_output=True, text=True)
    primary = []
    pending = None
    signing = False
    now = int(time.time())
    for line in result.stdout.splitlines():
        fields = line.split(":")
        if fields[0] in {"pub", "sub"}:
            usable = fields[1] not in {"r", "e", "d", "i"} and (not fields[6] or int(fields[6]) > now)
            if fields[0] == "pub":
                if not usable:
                    raise ValueError("Primary public key is expired, revoked or disabled")
                pending = "primary"
            else:
                pending = "sub"
            # Lowercase s denotes this key's capability; uppercase S aggregates subkeys.
            signing |= usable and "s" in fields[11]
        elif fields[0] == "fpr" and pending:
            if pending == "primary":
                primary.append(fields[9])
            pending = None
    if primary != [fingerprint] or not signing:
        raise ValueError("Public key fingerprint/count/signing capability does not match policy")
    return fingerprint


def load_policy(root, *, test_only=False):
    policy_paths = [root / "policy/signing-key.json", root / "policy/supported-platforms.json"]
    signing, support = [json.loads(path.read_text()) for path in policy_paths]
    if signing.get("test_only", False) != test_only:
        raise ValueError("Test and production trust policies cannot be interchanged")
    if signing.get("enabled") is not True:
        raise ValueError("Production repository is unavailable: signing policy is disabled")
    if signing.get("base_url") != BASE_URL:
        raise ValueError("Unexpected repository URL")
    if signing.get("public_key") != "keys/freeide.asc":
        raise ValueError("Public key must be pinned at keys/freeide.asc")
    enabled = [p for p in support.get("platforms", []) if p.get("enabled") is True]
    if enabled != [{"id": "ubuntu", "version": "24.04", "architecture": "amd64",
                    "status": "tested", "enabled": True}]:
        raise ValueError("No reviewed tested Ubuntu 24.04 amd64 support policy")
    key = root / signing["public_key"]
    if not test_only:
        # Only reviewed tracked policy/key files can unlock the production generator.
        for path in [*policy_paths, key]:
            relative = str(path.relative_to(root))
            subprocess.run(["git", "-C", str(root), "cat-file", "-e", f"HEAD:{relative}"],
                           check=True, capture_output=True)
            committed = subprocess.check_output(["git", "-C", str(root), "show", f"HEAD:{relative}"])
            if committed != path.read_bytes():
                raise ValueError(f"Uncommitted production trust configuration: {relative}")
    inspect_key(key, signing.get("fingerprint", ""))
    return signing
