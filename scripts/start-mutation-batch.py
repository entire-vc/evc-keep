#!/usr/bin/env python3
"""Start a branch batch with an explicit stable consumer purpose.

Uses the operator's existing glab identity. Never reads credentials itself.
This command starts a real batch; it does not poll, retry or cancel pipelines.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import urllib.parse

ROOT = Path(__file__).resolve().parent.parent
PROJECT = 70
PROJECT_PATH = "entire-vc/evc-keep"


class Refused(Exception):
    """Value-free diagnostic; no CLI output or HTTP bodies."""


def require(ok, reason):
    if not ok:
        raise Refused(reason)


def api(path, payload=None):
    command = ["glab", "api", path]
    data = None
    if payload is not None:
        command += ["--method", "POST", "--header", "Content-Type: application/json", "--input", "-"]
        data = json.dumps(payload)
    result = subprocess.run(command, input=data, capture_output=True, text=True, cwd=ROOT, timeout=60)
    require(result.returncode == 0, "GitLab API command failed")
    result = json.loads(result.stdout)
    require(isinstance(result, dict), "GitLab response shape")
    return result


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ref", required=True, help="Full branch name; main and tags are refused")
    parser.add_argument("--head", required=True, help="Expected full branch commit SHA")
    parser.add_argument("--purpose", required=True, help="Stable consumer purpose, not a request/run ID")
    parser.add_argument("--required", action="store_true",
                        help="State that this exact batch is agreed on the owner card, even during nightly FULL")
    parser.add_argument("--owner-card", help="Full UUID of the card carrying the agreement; UUID alone is not approval")
    parser.add_argument("--reason", help="Public operator statement explaining why this agreed batch is required")
    args = parser.parse_args(argv)
    try:
        require(re.fullmatch(r"[0-9a-f]{40}", args.head), "Expected a full commit SHA")
        require(re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", args.purpose), "Invalid consumer purpose")
        require(args.required or (args.owner_card is None and args.reason is None),
                "Owner card and reason require --required")
        if args.required:
            require(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", args.owner_card or ""),
                    "Required owner-card UUID")
            require(args.reason and args.reason.strip() and len(args.reason) <= 256
                    and all(c.isprintable() for c in args.reason), "Required nonblank printable reason (at most 256 characters)")
        project = api(f"projects/{PROJECT}")
        require(project.get("id") == PROJECT and project.get("path_with_namespace") == PROJECT_PATH,
                "Canonical project mismatch")
        require(project.get("default_branch") and args.ref != project["default_branch"], "Branch batch only")
        branch = api(f"projects/{PROJECT}/repository/branches/{urllib.parse.quote(args.ref, safe='')}")
        require(branch.get("name") == args.ref and branch.get("commit", {}).get("id") == args.head,
                "Branch moved or expected commit differs; no batch started")
        variables = [
            {"key": "KEEP_MUTATION_BATCH", "value": "true", "variable_type": "env_var"},
            {"key": "KEEP_MUTATION_PURPOSE", "value": args.purpose, "variable_type": "env_var"},
            {"key": "KEEP_MUTATION_EXPECTED_SHA", "value": args.head, "variable_type": "env_var"}]
        if args.required:
            variables += [{"key": key, "value": value, "variable_type": "env_var"} for key, value in (
                ("KEEP_MUTATION_REQUIRED", "true"), ("KEEP_MUTATION_OWNER_CARD", args.owner_card),
                ("KEEP_MUTATION_REASON", args.reason), ("KEEP_MUTATION_EXPECTED_REF", args.ref))]
        result = api(f"projects/{PROJECT}/pipeline", {"ref": args.ref, "variables": variables})
        require(result.get("project_id") == PROJECT and result.get("sha") == args.head
                and result.get("ref") == args.ref and type(result.get("id")) is int,
                "Created pipeline identity differs; inspect it before consuming its result")
        print(f"branch batch: pipeline {result['id']}; head {args.head}; purpose {args.purpose}")
        if args.required:
            print("required batch: operator attests agreement on the owner card for this exact ref, commit and purpose")
        return 0
    except Exception as error:
        reason = str(error) if isinstance(error, Refused) else type(error).__name__
        print(f"branch batch refused: {reason}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
