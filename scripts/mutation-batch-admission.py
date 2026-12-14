#!/usr/bin/env python3
"""Reuse a completed branch batch under the parent's trigger resource lock.

prepare wraps manual batches in an admission child. The parent trigger
holds its resource_group until that child AND its mutation child finish. Thus
concurrent requests cannot both observe an unfinished producer and start suites.
No lock is held by a runner. Manual batches share one bridge lock and optional
batches yield to active nightly FULL pipelines before creating suite jobs.
Unavailable policy evidence fails closed; unavailable reuse proof only falls
back to execution after policy admission. Nightly and release stay independent.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import itertools
import json
import os
from pathlib import Path
import re
import shlex
import sys
import urllib.error
import urllib.parse
import urllib.request

import yaml

ROOT = Path(__file__).resolve().parent.parent
PROJECT = 70
PROJECT_PATH = "entire-vc/evc-keep"
SCHEMA = "keep-batch-admission-v1"
PLAN = "mutation-admission-plan.json"
RECEIPT = "mutation-admission.json"
FULL = "mutations.full.yml"
ADMITTED = "mutations.admitted.yml"
SCRIPT = "python3 scripts/mutation-batch-admission.py"
MAX_AGE = 24 * 60 * 60
MAX_PAGES = 10


class Unavailable(Exception):
    """Safe diagnostic: never contains HTTP bodies, headers, URLs or tokens."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        # Never forward the job token to a redirect target.
        return None


def read_api(path, raw=False):
    try:
        request = urllib.request.Request(os.environ["CI_API_V4_URL"].rstrip("/") + "/" + path,
                                         headers={"JOB-TOKEN": os.environ["CI_JOB_TOKEN"]})
        with urllib.request.build_opener(NoRedirect).open(request, timeout=30) as response:
            body = response.read(1024 * 1024 + 1)
        if len(body) > 1024 * 1024:
            raise Unavailable("API response too large")
        return body if raw else json.loads(body)
    except urllib.error.HTTPError as error:
        error.close()
        raise Unavailable(f"HTTP {error.code}") from None
    except Unavailable:
        raise
    except Exception as error:
        raise Unavailable(type(error).__name__) from None


def pages(path):
    sep = "&" if "?" in path else "?"
    for page in range(1, MAX_PAGES + 1):
        rows = read_api(f"{path}{sep}per_page=100&page={page}")
        require(isinstance(rows, list), "API list shape")
        yield from rows
        if len(rows) < 100:
            return
    raise Unavailable("API page limit")


def require(ok, reason):
    if not ok:
        raise Unavailable(reason)


def controlled(env):
    return (env.get("KEEP_MUTATION_BATCH") == "true"
            and env.get("CI_PROJECT_ID") == str(PROJECT)
            and env.get("CI_PROJECT_PATH") == PROJECT_PATH
            and env.get("CI_PIPELINE_SOURCE") in ("web", "api")
            and env.get("CI_COMMIT_BRANCH") and not env.get("CI_COMMIT_TAG"))


def policy_request(env):
    """An operator's statement of agreement on the owner card for this tuple."""
    mode = env.get("KEEP_MUTATION_REQUIRED", "false")
    require(mode in ("true", "false"), "invalid required mode")
    purpose = env.get("KEEP_MUTATION_PURPOSE", "")
    require(not purpose or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", purpose), "invalid purpose")
    result = {"mode": "required" if mode == "true" else "optional"}
    if mode == "true":
        card, reason = env.get("KEEP_MUTATION_OWNER_CARD", ""), env.get("KEEP_MUTATION_REASON", "")
        require(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", card), "required owner-card UUID")
        require(reason.strip() and len(reason) <= 256 and all(c.isprintable() for c in reason), "required reason")
        require(purpose and env.get("KEEP_MUTATION_EXPECTED_SHA") == env.get("CI_COMMIT_SHA")
                and re.fullmatch(r"[0-9a-f]{40}", env.get("CI_COMMIT_SHA", ""))
                and env.get("KEEP_MUTATION_EXPECTED_REF") == env.get("CI_COMMIT_REF_NAME"),
                "required exact ref, commit and purpose")
        result.update(owner_card=card, reason=reason, ref=env["KEEP_MUTATION_EXPECTED_REF"],
                      sha=env["KEEP_MUTATION_EXPECTED_SHA"], purpose=purpose)
    return result


def policy_admit(plan, current):
    request = plan["policy"]
    require(request.get("mode") in ("optional", "required"), "missing policy mode")
    if request["mode"] == "required":
        # The successful root job artifact was checked before this function.
        # This is an auditable operator statement, not an approval/membership API.
        env = {"KEEP_MUTATION_REQUIRED": "true", "KEEP_MUTATION_OWNER_CARD": request.get("owner_card", ""),
               "KEEP_MUTATION_REASON": request.get("reason", ""), "KEEP_MUTATION_EXPECTED_REF": request.get("ref", ""),
               "KEEP_MUTATION_EXPECTED_SHA": request.get("sha", ""), "KEEP_MUTATION_PURPOSE": request.get("purpose", "")}
        env.update(CI_COMMIT_SHA=current["sha"], CI_COMMIT_REF_NAME=current["ref"])
        require(policy_request(env) == request and request["purpose"] == plan["key"]["purpose"],
                "required root attestation mismatch")
        user = current.get("user", {})
        require(type(user.get("id")) is int and user.get("state") == "active", "required publisher identity")
        return {"publisher_id": user["id"], "source": "root-job operator attestation"}
    branch = urllib.parse.quote(os.environ["CI_DEFAULT_BRANCH"], safe="")
    active = {"created", "waiting_for_resource", "preparing", "pending", "running", "scheduled", "manual"}
    terminal = {"success", "failed", "canceled", "skipped"}
    for row in pages(f"projects/{PROJECT}/pipelines?ref={branch}&source=schedule"):
        require(isinstance(row, dict) and type(row.get("id")) is int
                and row.get("source") == "schedule" and row.get("ref") == os.environ["CI_DEFAULT_BRANCH"]
                and re.fullmatch(r"[0-9a-f]{40}", row.get("sha", ""))
                and row.get("status") in active | terminal, "incomplete nightly data")
        if row.get("name") != "mutation-batch":
            require(row["status"] not in active, f"optional batch yields to nightly {row['id']}")
    return {"nightly": "no active FULL"}


def guard_head():
    env = os.environ
    if (env.get("KEEP_MUTATION_BATCH") == "true" and env.get("KEEP_MUTATION_PURPOSE")
            and env.get("CI_PIPELINE_SOURCE") in ("web", "api")
            and env.get("CI_COMMIT_BRANCH")
            and env.get("CI_COMMIT_BRANCH") != env.get("CI_DEFAULT_BRANCH")
            and not env.get("CI_COMMIT_TAG")):
        expected = env.get("KEEP_MUTATION_EXPECTED_SHA", "")
        require(re.fullmatch(r"[0-9a-f]{40}", expected) and expected == env.get("CI_COMMIT_SHA"),
                "branch differs from expected commit; no mutation child admitted")


def expanded_jobs(config):
    spec = importlib.util.spec_from_file_location("batch_selector", ROOT / "scripts/mutation-select.py")
    selector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(selector)
    names = []
    for name, job in config.items():
        if not selector.is_job(name, job):
            continue
        job = selector.resolve_job(config, name)
        parallel = job.get("parallel")
        if parallel is None:
            names.append(name)
        elif type(parallel) is int and 1 <= parallel <= 200:
            names.extend(f"{name} {i}/{parallel}" for i in range(1, parallel + 1))
        elif isinstance(parallel, dict) and set(parallel) == {"matrix"}:
            for row in parallel["matrix"]:
                values = [v if isinstance(v, list) else [v] for v in row.values()]
                names.extend(name + ": [" + ", ".join(map(str, v)) + "]" for v in itertools.product(*values))
        else:
            raise Unavailable("unsupported job expansion")
    require(names and len(names) == len(set(names)), "empty or duplicate job plan")
    return sorted(names)


def dump(path, data):
    Path(path).write_text(json.dumps(data, sort_keys=True) + "\n")


def original_jobs(config):
    """Bind each expanded job to its publisher inputs; consumers cannot publish."""
    expected = {}
    pattern = r"python3 scripts/mutation-job-receipt\.py publish --job ([a-zA-Z0-9._-]+) --digest ([0-9a-f]{64})$"
    for name, job in config.items():
        if name.startswith(".") or not isinstance(job, dict):
            continue
        script = job.get("script", [])
        script = [script] if isinstance(script, str) else script
        match = re.search(pattern, script[-1]) if script and isinstance(script[-1], str) else None
        if not match or match[1] != name:
            continue
        parallel = job.get("parallel")
        if parallel is None:
            expected[name] = [name, 0, 1, match[2]]
        elif type(parallel) is int and 1 <= parallel <= 200:
            expected.update({f"{name} {i}/{parallel}": [name, i, parallel, match[2]] for i in range(1, parallel + 1)})
    return expected


def original_receipts(plan, results):
    require(set(plan.get("original_jobs", {})) == set(plan["jobs"]), "batch includes consumer or unproved job")
    spec = importlib.util.spec_from_file_location("original_job_receipts", ROOT / "scripts/mutation-job-receipt.py")
    receipts = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(receipts)
    try:
        api = receipts.API()
        return [receipts.validate(api, job, plan["original_jobs"][job["name"]]) for job in results]
    except Exception as error:
        reason = str(error) if isinstance(error, receipts.Unavailable) else type(error).__name__
        raise Unavailable("original job receipt: " + reason) from None


def prepare(child, summary):
    if not controlled(os.environ):
        print("batch admission: original child (outside manual batch policy)")
        return
    policy = policy_request(os.environ)
    require(os.environ.get("CI_COMMIT_BRANCH") == os.environ.get("CI_COMMIT_REF_NAME")
            and os.environ.get("CI_DEFAULT_BRANCH")
            and re.fullmatch(r"[0-9a-f]{40}", os.environ.get("CI_COMMIT_SHA", "")), "batch identity")
    text = Path(child).read_bytes()
    jobs = expanded_jobs(yaml.safe_load(text))
    if jobs == ["no-mutations"]:
        print("batch admission: original no-mutations child")
        return
    root = int(os.environ["CI_PIPELINE_ID"])
    plan = {"schema": SCHEMA, "root_pipeline_id": root, "root_job_id": int(os.environ["CI_JOB_ID"]),
            "key": {"project_id": PROJECT, "project_path": PROJECT_PATH,
                    "ref": os.environ["CI_COMMIT_REF_NAME"], "sha": os.environ["CI_COMMIT_SHA"],
                    "purpose": os.environ.get("KEEP_MUTATION_PURPOSE", "")},
            "policy": policy,
            "digest": hashlib.sha256(text).hexdigest(), "jobs": jobs,
            "original_jobs": original_jobs(yaml.safe_load(text))}
    # Write the wrapper last; the parent must fail if preparation fails.
    Path(FULL).write_bytes(text)
    dump(PLAN, plan)
    wrapper = {
        "workflow": {"auto_cancel": {"on_new_commit": "none"}, "rules": [{"when": "always"}]},
        "stages": ["admit", "execute"],
        "batch-admission": {
            "stage": "admit", "tags": ["ci-fast"], "image": "alpine:3.22",
            "interruptible": False, "timeout": "5m", "allow_failure": False,
            "needs": [{"pipeline": str(root), "job": "mutation-range", "artifacts": True}],
            "before_script": ["apk add --no-cache python3 py3-yaml"],
            "script": [f"/usr/bin/python3 scripts/mutation-batch-admission.py admit"],
            "artifacts": {"when": "always", "paths": [ADMITTED, RECEIPT], "expire_in": "30 days"}},
        "batch-execute": {"stage": "execute", "interruptible": False,
            "trigger": {"include": [{"artifact": ADMITTED, "job": "batch-admission"}], "strategy": "depend"},
            "variables": {"PARENT_PIPELINE_ID": str(root),
                          # Nested triggers do not forward incoming pipeline
                          # variables again. Bind receipts to the prepared key.
                          "KEEP_MUTATION_BATCH": "true", "KEEP_MUTATION_PURPOSE": plan["key"]["purpose"]}}}
    with Path(summary).open("a") as out:
        out.write(f"branch admission: {policy['mode']}; {len(plan['jobs'])} planned jobs; {plan['digest']}\n")
    pending = Path(child).with_suffix(".admission-tmp")
    pending.write_text(yaml.safe_dump(wrapper, sort_keys=False))
    pending.replace(child)
    print(f"batch admission: prepared {len(plan['jobs'])} jobs")


def pipeline(pid, key, source, statuses):
    require(type(pid) is int and pid > 0, "pipeline id")
    data = read_api(f"projects/{PROJECT}/pipelines/{pid}")
    require(isinstance(data, dict) and data.get("id") == pid
            and data.get("project_id") == PROJECT and data.get("ref") == key["ref"]
            and data.get("sha") == key["sha"] and data.get("source") in source
            and data.get("status") in statuses, "pipeline identity or result")
    return data


def bridge(pid, name):
    matches = [b for b in pages(f"projects/{PROJECT}/pipelines/{pid}/bridges") if b.get("name") == name]
    require(len(matches) == 1, "bridge missing or ambiguous")
    return matches[0]


def root_origin(plan, current):
    """Bind downloaded inputs to the successful root job and actual CI chain."""
    env, key, root = os.environ, plan["key"], plan["root_pipeline_id"]
    require(env.get("CI_PROJECT_ID") == str(PROJECT) and env.get("CI_PROJECT_PATH") == PROJECT_PATH
            and env.get("CI_PIPELINE_SOURCE") == "parent_pipeline"
            and env.get("PARENT_PIPELINE_ID") == str(root)
            and key["ref"] == env.get("CI_COMMIT_REF_NAME") and key["sha"] == env.get("CI_COMMIT_SHA"),
            "actual admission identity")
    wrapper = pipeline(int(env["CI_PIPELINE_ID"]), key, ("parent_pipeline",), ("running",))
    user = current.get("user", {})
    require(type(user.get("id")) is int and user.get("state") == "active"
            and wrapper.get("user", {}).get("id") == user["id"]
            and wrapper.get("user", {}).get("state") == "active", "admission publisher")
    jobs = [job for job in pages(f"projects/{PROJECT}/pipelines/{root}/jobs")
            if isinstance(job, dict) and job.get("name") == "mutation-range"]
    require(len(jobs) == 1, "root range job missing or ambiguous")
    job = jobs[0]
    require(type(plan.get("root_job_id")) is int and plan["root_job_id"] > 0
            and job.get("id") == plan["root_job_id"] and job.get("status") == "success"
            and job.get("allow_failure") is False
            and job.get("pipeline", {}).get("id") == root
            and job.get("pipeline", {}).get("ref") == key["ref"]
            and job.get("pipeline", {}).get("sha") == key["sha"]
            and job.get("user", {}).get("id") == user["id"]
            and job.get("user", {}).get("state") == "active", "root range provenance")
    original = read_api(f"projects/{PROJECT}/jobs/{job['id']}/artifacts/{PLAN}")
    require(original == plan, "root range artifact mismatch")


def fresh(data):
    try:
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(data["created_at"].replace("Z", "+00:00"))).total_seconds()
        return 0 <= age <= MAX_AGE
    except (KeyError, TypeError, ValueError):
        return False


def producer(plan, root, only=None):
    """Return a verified original producer, never a consumer of another result."""
    key = plan["key"]
    parent = pipeline(root, key, ("web", "api"), ("success", "running"))
    require(parent.get("name") == "mutation-batch" and fresh(parent), "not a recent branch batch")
    outer = bridge(root, "mutations-batch")
    require(outer.get("status") == "success" and not outer.get("allow_failure", False), "batch not successful")
    wrapper_id = outer.get("downstream_pipeline", {}).get("id")
    pipeline(wrapper_id, key, ("parent_pipeline",), ("success",))
    jobs = list(pages(f"projects/{PROJECT}/pipelines/{wrapper_id}/jobs"))
    admission = [j for j in jobs if j.get("name") == "batch-admission" and j.get("status") == "success"
                 and not j.get("allow_failure", False)]
    require(len(admission) == 1, "admission job not successful")
    jid = admission[0]["id"]
    record = json.loads(read_api(f"projects/{PROJECT}/jobs/{jid}/artifacts/{RECEIPT}", raw=True))
    require(isinstance(record, dict) and record.get("action") == "run"
            and record.get("schema") == SCHEMA and record.get("key") == key
            and record.get("digest") == plan["digest"] and record.get("jobs") == plan["jobs"]
            and record.get("original_jobs") == plan.get("original_jobs")
            and record.get("root_pipeline_id") == root
            and record.get("admission_pipeline_id") == wrapper_id
            and record.get("admission_job_id") == jid, "producer receipt mismatch")
    inner = bridge(wrapper_id, "batch-execute")
    require(inner.get("status") == "success" and not inner.get("allow_failure", False), "suite bridge not successful")
    child_id = inner.get("downstream_pipeline", {}).get("id")
    pipeline(child_id, key, ("parent_pipeline",), ("success",))
    results = list(pages(f"projects/{PROJECT}/pipelines/{child_id}/jobs"))
    require(sorted(j.get("name", "") for j in results) == plan["jobs"]
            and all(j.get("status") == "success" and not j.get("allow_failure", False) for j in results),
            "mandatory suite result missing or not successful")
    if only is not None:
        require(only in plan["jobs"], "unknown named consumer")
        results = [job for job in results if job["name"] == only]
    executed = original_receipts(plan, results)
    return {"root_pipeline_id": root, "child_pipeline_id": child_id, "job_receipts": executed,
            "jobs": [{"id": j["id"], "name": j["name"]} for j in results]}


def admit():
    Path(ADMITTED).unlink(missing_ok=True)
    # Never leave a stale generated child on retry, including on corrupt input.
    dump(RECEIPT, {"schema": SCHEMA, "action": "denied"})
    text = Path(FULL).read_bytes()
    record = {"schema": SCHEMA, "action": "run", "admission_pipeline_id": int(os.environ["CI_PIPELINE_ID"]),
              "admission_job_id": int(os.environ["CI_JOB_ID"])}
    output = text
    plan = json.loads(Path(PLAN).read_text())
    require(isinstance(plan, dict), "plan shape")
    require(plan["schema"] == SCHEMA and plan["key"]["project_id"] == PROJECT
            and plan["key"]["project_path"] == PROJECT_PATH
            and plan["digest"] == hashlib.sha256(text).hexdigest()
            and plan["jobs"] == expanded_jobs(yaml.safe_load(text))
            and plan["original_jobs"] == original_jobs(yaml.safe_load(text)), "plan mismatch")
    current = pipeline(plan["root_pipeline_id"], plan["key"], ("web", "api"), ("running",))
    require(current.get("name") == "mutation-batch", "current batch identity")
    ours = bridge(plan["root_pipeline_id"], "mutations-batch")
    require(ours.get("downstream_pipeline", {}).get("id") == record["admission_pipeline_id"]
            and ours.get("allow_failure") is False, "current bridge identity")
    root_origin(plan, current)
    authorization = policy_admit(plan, current)
    record = {**plan, **record, "authorization": authorization}
    try:
        # This fallback handles result reuse only, after the policy was admitted.
        query = urllib.parse.urlencode({"sha": plan["key"]["sha"], "ref": plan["key"]["ref"],
                                        "order_by": "id", "sort": "desc", "per_page": 100})
        candidates = read_api(f"projects/{PROJECT}/pipelines?{query}")
        require(isinstance(candidates, list), "pipeline list shape")
        for candidate in candidates:
            if candidate.get("id") == plan["root_pipeline_id"] or candidate.get("source") not in ("web", "api"):
                continue
            if candidate.get("status") not in ("success", "running") or candidate.get("name") != "mutation-batch":
                continue
            try:
                proof = producer(plan, candidate["id"])
            except (Unavailable, ValueError, KeyError, TypeError):
                continue
            record.update(action="reuse", producer=proof)
            wrapper_id = record["admission_pipeline_id"]
            reuse = {"workflow": {"auto_cancel": {"on_new_commit": "none"}, "rules": [{"when": "always"}]},
                     "stages": ["post-review"]}
            for name in plan["jobs"]:
                reuse[name] = {"stage": "post-review", "tags": ["ci-fast"], "image": "alpine:3.22",
                         "interruptible": False, "allow_failure": False, "timeout": "5m",
                         "cache": [], "services": [],
                         "needs": [{"pipeline": str(wrapper_id), "job": "batch-admission", "artifacts": True}],
                         "before_script": ["apk add --no-cache python3 py3-yaml"],
                         "script": [f"{SCRIPT} verify --job {shlex.quote(name)}"],
                         "artifacts": {"paths": ["mutation-reuse.json"], "expire_in": "30 days"}}
            output = yaml.safe_dump(reuse, sort_keys=False).encode()
            print(f"batch admission: reuse producer {proof['root_pipeline_id']}; {len(plan['jobs'])} verified jobs")
            break
        else:
            print("batch admission: original child (no verified matching producer)")
    except (Unavailable, ValueError, KeyError, TypeError, OSError) as error:
        reason = str(error) if isinstance(error, Unavailable) else type(error).__name__
        print(f"batch admission: original child ({reason})")
    # Reuse I/O may outlive the first snapshot. Recheck outside its fallback,
    # immediately before publication; denial must leave no generated child.
    record["authorization"] = policy_admit(plan, current)
    Path(ADMITTED).write_bytes(output)
    dump(RECEIPT, record)


def verify(name=None):
    Path("mutation-reuse.json").unlink(missing_ok=True)
    record = json.loads(Path(RECEIPT).read_text())
    require(record["action"] == "reuse", "not a consumer receipt")
    if name is not None:
        require(os.environ.get("CI_JOB_NAME") == name, "named consumer identity")
    proof = producer(record, record["producer"]["root_pipeline_id"], name)
    expected = record["producer"]
    if name is not None:
        selected = [job for job in expected["jobs"] if job["name"] == name]
        require(len(selected) == 1, "named consumer proof missing")
        expected = {**expected, "jobs": selected,
                    "job_receipts": [r for r in expected["job_receipts"] if r["job_id"] == selected[0]["id"]]}
    require(proof == expected, "producer changed")
    dump("mutation-reuse.json", {"schema": SCHEMA, "key": record["key"], "digest": record["digest"],
                                 "consumer_pipeline_id": int(os.environ["CI_PIPELINE_ID"]), "producer": proof})
    print(f"batch reuse verified: producer {proof['root_pipeline_id']}; {len(proof['jobs'])} successful jobs")


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("guard-head", "prepare", "admit", "verify", "probe"))
    parser.add_argument("--child", default="mutations.generated.yml")
    parser.add_argument("--summary", default="mutation-select.txt")
    parser.add_argument("--job")
    args = parser.parse_args(argv)
    try:
        if args.command == "guard-head":
            guard_head()
        elif args.command == "prepare":
            prepare(args.child, args.summary)
        elif args.command == "admit":
            admit()
        elif args.command == "verify":
            verify(args.job)
        else:
            paths = {"pipelines": f"projects/{PROJECT}/pipelines?per_page=1"}
            if os.environ.get("CI_PIPELINE_ID", "").isdigit():
                for kind in ("jobs", "bridges"):
                    paths[kind] = f"projects/{PROJECT}/pipelines/{os.environ['CI_PIPELINE_ID']}/{kind}?per_page=1"
            for name, path in paths.items():
                try:
                    require(isinstance(read_api(path), list), "API list shape")
                    print(f"batch admission job-token probe: {name} readable")
                except Unavailable as error:
                    print(f"batch admission job-token probe: {name} {error}")
            for name, ref in (("branch", os.environ.get("CI_COMMIT_REF_NAME")),
                              ("main control", os.environ.get("CI_DEFAULT_BRANCH"))):
                if not ref:
                    continue
                path = f"projects/{PROJECT}/jobs/artifacts/{urllib.parse.quote(ref, safe='')}/raw/mutation-green.sha?job=mutation-green"
                try:
                    sha = read_api(path, raw=True).decode("ascii").strip()
                    require(re.fullmatch(r"[0-9a-f]{40}", sha), "artifact shape")
                    print(f"batch admission job-token probe: {name} artifact readable")
                except (Unavailable, UnicodeError) as error:
                    reason = str(error) if isinstance(error, Unavailable) else type(error).__name__
                    print(f"batch admission job-token probe: {name} artifact {reason}")
            spec = importlib.util.spec_from_file_location("job_receipt_probe", ROOT / "scripts/mutation-job-receipt.py")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            module.probe()
        return 0
    except Exception as error:
        reason = str(error) if isinstance(error, Unavailable) else type(error).__name__
        print(f"batch admission {args.command}: {reason}")
        return 0 if args.command == "probe" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
