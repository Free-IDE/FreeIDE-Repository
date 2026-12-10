"""Download the fixed upstream stable Release and enforce reviewed acceptance hashes."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from fetch_release import parse_checksums, verify_package


def verify_acceptance(directory, policy):
    sums = parse_checksums((directory / "SHA256SUMS").read_text())
    for name, expected in policy["assets"].items():
        if sums.get(name) != expected:
            raise ValueError(f"Upstream manifest differs from reviewed acceptance pin: {name}")
        verify_package(directory / name, expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path, help="Fresh downloads directory")
    mode.add_argument("--verify-existing", type=Path, help="Verify mounted assets without network")
    parser.add_argument("--policy", type=Path, help="Explicit TEST-only candidate policy; verify-existing only")
    args = parser.parse_args()
    if args.policy and not args.verify_existing:
        parser.error("--policy is only allowed with --verify-existing")
    root = Path(__file__).resolve().parents[1]
    policy = json.loads((args.policy or root / "policy/acceptance-release.json").read_text())
    if args.verify_existing:
        verify_acceptance(args.verify_existing, policy)
    else:
        subprocess.run([sys.executable, str(root / "scripts/fetch_release.py"), "--tag", policy["tag"],
                        "--output", str(args.output)], check=True, timeout=300)
        verify_acceptance(args.output / policy["version"], policy)
    print(f"Acceptance inputs verified against upstream and committed {policy['tag']} hashes")


if __name__ == "__main__":
    main()
