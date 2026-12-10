"""Fail before downloading assets, importing secrets or constructing a Pages artifact."""
from pathlib import Path
from key_policy import load_policy

if __name__ == "__main__":
    policy = load_policy(Path(__file__).resolve().parents[1])
    print(f"Reviewed production trust anchor: {policy['fingerprint']}")
