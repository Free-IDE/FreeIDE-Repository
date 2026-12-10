"""Refuse signing unless GitHub reports actual reviewer and branch protections."""
import json
from pathlib import Path
import sys


def check(environment):
    rules = environment.get("protection_rules", [])
    reviewers = [r for r in rules if r.get("type") == "required_reviewers"]
    if not reviewers or not reviewers[0].get("reviewers") or reviewers[0].get("prevent_self_review") is not True:
        raise ValueError("Signing environment requires reviewers and prevention of self-review")
    if environment.get("can_admins_bypass") is not False:
        raise ValueError("Signing environment must disable administrator bypass")
    branch = environment.get("deployment_branch_policy") or {}
    if branch.get("protected_branches") is not True or branch.get("custom_branch_policies") is not False:
        raise ValueError("Signing environment must restrict deployments to protected branches")


if __name__ == "__main__":
    check(json.loads(Path(sys.argv[1]).read_text()))
    print("Signing environment protection checks passed")
