"""Read-only production commissioning report. Never reads private keys or secret values."""
import argparse
import json
import os
import subprocess
from pathlib import Path
import urllib.error
import urllib.request

from check_environment import check
from key_policy import inspect_key

REPOSITORY = "Free-IDE/FreeIDE-Repository"
API = "https://api.github.com/repos/" + REPOSITORY


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def github(path, token):
    headers = {"User-Agent": "FreeIDE-commissioning-readiness", "Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(API + path, headers=headers, method="GET")
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=15) as response:
            raw = response.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise ValueError("GitHub metadata exceeds limit")
            return json.loads(raw)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        # Do not print request headers, credentials, bodies or signed URLs.
        raise RuntimeError(f"GitHub metadata unavailable (HTTP {error.code})") from None


def evaluate(root, environment, protection, secrets):
    result = []

    def add(name, ready, detail):
        result.append({"gate": name, "ready": ready, "detail": detail})

    signing = json.loads((root / "policy/signing-key.json").read_text())
    support = json.loads((root / "policy/supported-platforms.json").read_text())
    public = root / "keys/freeide.asc"
    valid_public = False
    if public.is_file() and not public.is_symlink():
        try:
            inspect_key(public, signing.get("fingerprint") or "")
            valid_public = True
        except (ValueError, OSError, subprocess.CalledProcessError):
            pass
    add("public_trust_anchor", valid_public, "Requires reviewed public key and full primary fingerprint; no private material.")
    add("signing_policy", signing.get("enabled") is True and signing.get("test_only") is False,
        "Enable only in a reviewed commissioning change after the trust anchor is accepted.")
    enabled = [entry for entry in support.get("platforms", []) if entry.get("enabled") is True]
    add("supported_platform", enabled == [{"id": "ubuntu", "version": "24.04", "architecture": "amd64",
                                           "status": "tested", "enabled": True}],
        "Current installer commissioning supports only reviewed Ubuntu 24.04 amd64 policy.")
    environment_ready = False
    try:
        if environment is not None:
            check(environment)
            environment_ready = True
    except (ValueError, TypeError, AttributeError):
        pass
    add("signing_environment", environment_ready,
        "Requires independent reviewer, prevent_self_review, no admin bypass and protected-branch restriction.")
    reviews = (protection or {}).get("required_pull_request_reviews") or {}
    statuses = (protection or {}).get("required_status_checks") or {}
    protected = bool(protection and protection.get("enforce_admins", {}).get("enabled") is True
                     and reviews.get("required_approving_review_count", 0) >= 1
                     and reviews.get("dismiss_stale_reviews") is True
                     and (statuses.get("contexts") or statuses.get("checks")))
    add("main_branch_protection", protected,
        "Requires enforced administrator protection, approval, stale-review dismissal and required CI checks.")
    names = {entry.get("name") for entry in (secrets or {}).get("secrets", [])}
    required = {"REPOSITORY_GPG_PRIVATE_KEY", "REPOSITORY_GPG_PASSPHRASE"}
    add("environment_secret_names", required <= names,
        "Checks environment secret NAMES only. Their values and key usability are verified during protected signing.")
    return {"repository": REPOSITORY, "ready": all(item["ready"] for item in result), "gates": result,
            "limitations": "Readiness metadata is not deployment approval, signature verification or proof of secret contents."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=Path, help="Read local public GitHub metadata instead of contacting the API")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    if args.snapshot:
        data = json.loads(args.snapshot.read_text())
    else:
        token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
        data = {"environment": github("/environments/repository-signing", token),
                "protection": github("/branches/main/protection", token),
                "secrets": github("/environments/repository-signing/secrets?per_page=100", token)}
    report = evaluate(root, data.get("environment"), data.get("protection"), data.get("secrets"))
    print(json.dumps(report, indent=2))
    return 0 if report["ready"] else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError) as error:
        print(f"Readiness check failed ({type(error).__name__}); review API access or input files.")
        raise SystemExit(2)
