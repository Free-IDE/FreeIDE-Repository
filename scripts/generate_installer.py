"""Generate an installer only from a committed production trust/support policy."""
import argparse
import hashlib
from pathlib import Path
import sys
from key_policy import load_policy

UNAVAILABLE = """#!/usr/bin/env bash
printf '%s\\n' 'FreeIDE signed repository installation is unavailable: no reviewed production signing key and enabled tested support policy.' >&2
exit 1
"""


def generate(root, output, *, test_only=False):
    try:
        policy = load_policy(root, test_only=test_only)
    except Exception as error:
        # Always replace a stale enabled installer with the safe unavailable stub.
        output.write_text(UNAVAILABLE)
        output.chmod(0o755)
        raise ValueError(f"Installer unavailable: {error}") from error
    template = (Path(__file__).parent / "install.sh.in").read_text()
    replacements = {"BASE_URL": policy["base_url"], "FINGERPRINT": policy["fingerprint"],
                    "KEY_SHA256": hashlib.sha256((root / policy["public_key"]).read_bytes()).hexdigest(),
                    "TEST_ONLY": "yes" if test_only else "no"}
    for name, value in replacements.items():
        template = template.replace(f"@{name}@", value)
    output.write_text(template)
    output.chmod(0o755)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        generate(args.root, args.output)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
