#!/usr/bin/env python3
"""Transfer executed job/shard receipts through GitLab artifacts, registry or cache.

Discovery is optional and fails closed to the original suites. A generated
consumer is mandatory: losing its producer proof cannot make a batch green.
Only the standard library is needed in the suite and verification images.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

PROJECT, PROJECT_PATH = 70, "entire-vc/evc-keep"
SCHEMA = "keep-mutation-job-result-v1"
PLAN = "mutation-job-reuse-plan.json"
PROOF = "mutation-job-reuse.json"
MAX_AGE = 24 * 3600
NATIVE_SCHEMA = "keep-mutation-native-cache-v1"
# Exact server-protected package name; never supplied by a batch variable.
# Publication requires Maintainer. File provenance and the original artifact
# remain mandatory because Generic packages allow duplicate uploads.
REGISTRY = "keep-ci-mutation-receipt-v1"


class Unavailable(Exception):
    pass


def require(value, reason):
    if not value:
        raise Unavailable(reason)


def scope(child=False):
    e = os.environ
    return (e.get("CI_PROJECT_ID") == str(PROJECT) and e.get("CI_PROJECT_PATH") == PROJECT_PATH
            and e.get("KEEP_MUTATION_BATCH") == "true"
            and e.get("CI_PIPELINE_SOURCE") in (("parent_pipeline",) if child else ("api", "web"))
            and e.get("CI_COMMIT_BRANCH") and e.get("CI_COMMIT_BRANCH") == e.get("CI_COMMIT_REF_NAME")
            and e.get("CI_DEFAULT_BRANCH") and e["CI_COMMIT_BRANCH"] != e["CI_DEFAULT_BRANCH"]
            and not e.get("CI_COMMIT_TAG")
            and re.fullmatch(r"[0-9a-f]{40}", e.get("CI_COMMIT_SHA", ""))
            and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", e.get("KEEP_MUTATION_PURPOSE", "")))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class API:
    def __init__(self):
        self.deadline = time.monotonic() + 45
        self.cache = {}

    def raw(self, path, data=None):
        remaining = self.deadline - time.monotonic()
        require(remaining > 0, "discovery budget")
        base, token = os.environ.get("CI_API_V4_URL"), os.environ.get("CI_JOB_TOKEN")
        require(base and token, "job-token API unavailable")
        request = Request(base.rstrip("/") + f"/projects/{PROJECT}" + ("/" + path if path else ""),
                          headers={"JOB-TOKEN": token}, data=data,
                          method="GET" if data is None else "PUT")
        try:
            with build_opener(NoRedirect()).open(request, timeout=min(5, remaining)) as response:
                data = response.read(1024 * 1024 + 1)
                require(len(data) <= 1024 * 1024, "response limit")
                require(response.status == (200 if request.method == "GET" else 201), "API response status")
        except HTTPError as error:
            code = error.code
            error.close()
            raise Unavailable(f"HTTP {code}") from None
        except Unavailable:
            raise
        except Exception as error:
            # Neither the response body nor a credential-bearing URL is logged.
            raise Unavailable(type(error).__name__) from None
        return data

    def get(self, path):
        if path not in self.cache:
            try:
                self.cache[path] = json.loads(self.raw(path))
            except (ValueError, UnicodeError):
                raise Unavailable("API JSON shape") from None
        return self.cache[path]

    def rows(self, path):
        separator = "&" if "?" in path else "?"
        for page in range(1, 4):
            rows = self.get(f"{path}{separator}per_page=100&page={page}")
            require(isinstance(rows, list), "API list shape")
            yield from rows
            if len(rows) < 100:
                return
        raise Unavailable("API page limit")


def job_name(name, shard, total):
    return f"{name} {shard}/{total}" if shard else name


def pipeline(api, pid, sha, source):
    result = api.get(f"pipelines/{pid}")
    require(isinstance(result, dict) and result.get("id") == pid and result.get("project_id") == PROJECT
            and result.get("ref") == os.environ["CI_COMMIT_REF_NAME"] and result.get("sha") == sha
            and result.get("source") in source, "pipeline origin")
    return result


def bridge(api, pid, name, target=None):
    matches = [b for b in api.rows(f"pipelines/{pid}/bridges")
               if b.get("name") == name and b.get("allow_failure") is False
               and isinstance(b.get("downstream_pipeline"), dict)]
    require(len(matches) == 1, "producer child link")
    downstream = matches[0]["downstream_pipeline"].get("id")
    require(type(downstream) is int and (target is None or downstream == target), "producer child identity")
    return downstream


def publisher(data):
    user = data.get("user") if isinstance(data, dict) else None
    require(isinstance(user, dict) and type(user.get("id")) is int and user["id"] > 0
            and user.get("state") == "active", "publisher metadata")
    return user["id"]


def trust_scope(api):
    """Snapshot server metadata, never infer cache protection from a trace suffix."""
    e = os.environ
    root_id = int(e["PARENT_PIPELINE_ID"] if e["CI_PIPELINE_SOURCE"] == "parent_pipeline" else e["CI_PIPELINE_ID"])
    root = pipeline(api, root_id, e["CI_COMMIT_SHA"], ("api", "web"))
    require(root.get("name") == "mutation-batch", "consumer batch identity")
    uid = publisher(root)
    current = api.get(f"jobs/{int(e['CI_JOB_ID'])}")
    require(publisher(current) == uid and isinstance(current.get("pipeline"), dict)
            and current["pipeline"].get("id") == int(e["CI_PIPELINE_ID"])
            and current["pipeline"].get("sha") == e["CI_COMMIT_SHA"]
            and current["pipeline"].get("ref") == e["CI_COMMIT_REF_NAME"], "current publisher identity")
    project = api.get("")
    require(project.get("id") == PROJECT and project.get("path_with_namespace") == PROJECT_PATH
            and project.get("ci_separated_caches") is True, "project cache separation")
    member = api.get(f"members/all/{uid}")
    level = member.get("access_level")
    require(member.get("id") == uid and member.get("state") == "active"
            and type(level) is int and level in (40, 50), "publisher membership")
    branch = api.get("repository/branches/" + quote(e["CI_COMMIT_REF_NAME"], safe=""))
    protected = branch.get("protected")
    require(branch.get("name") == e["CI_COMMIT_REF_NAME"] and type(protected) is bool,
            "branch protection metadata")
    return {"publisher_id": uid, "access_level": level, "ref_protected": protected,
            "cache_scope": "protected"}


def probe():
    """Report job-token API capabilities without printing metadata or bodies."""
    api = API()
    uid = None
    paths = [("project cache metadata", ""),
             ("current pipeline", "pipelines/" + os.environ.get("CI_PIPELINE_ID", "0")),
             ("current job", "jobs/" + os.environ.get("CI_JOB_ID", "0")),
             ("branch protection", "repository/branches/" + quote(os.environ.get("CI_COMMIT_REF_NAME", ""), safe=""))]
    for label, path in paths:
        try:
            data = api.get(path)
            require(isinstance(data, dict), "API object shape")
            if label == "project cache metadata":
                require(data.get("id") == PROJECT and data.get("path_with_namespace") == PROJECT_PATH
                        and type(data.get("ci_separated_caches")) is bool, "cache metadata unavailable")
            if label == "current pipeline":
                uid = publisher(data)
            if label == "current job":
                require(data.get("id") == int(os.environ.get("CI_JOB_ID", "0")), "job identity unavailable")
                publisher(data)
            if label == "branch protection":
                require(data.get("name") == os.environ.get("CI_COMMIT_REF_NAME")
                        and type(data.get("protected")) is bool, "protection metadata unavailable")
            print(f"job receipt job-token probe: {label} readable")
        except Unavailable as error:
            print(f"job receipt job-token probe: {label} {error}")
    if uid is not None:
        try:
            member = api.get(f"members/all/{uid}")
            require(isinstance(member, dict) and member.get("id") == uid
                    and member.get("state") == "active" and type(member.get("access_level")) is int,
                    "membership metadata unavailable")
            print("job receipt job-token probe: publisher membership readable")
        except Unavailable as error:
            print(f"job receipt job-token probe: publisher membership {error}")


def validate(api, job, expected):
    name, shard, total, digest = expected
    require(isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9._-]+", name)
            and isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)
            and type(shard) is int and type(total) is int
            and ((shard == 0 and total == 1) or 1 <= shard <= total <= 200), "receipt input shape")
    require(isinstance(job, dict) and type(job.get("id")) is int and job["id"] > 0 and job.get("status") == "success"
            and job.get("allow_failure") is False and job.get("name") == job_name(name, shard, total),
            "mandatory successful producer job")
    actual = api.get(f"jobs/{job['id']}")
    require(isinstance(actual, dict) and actual.get("id") == job["id"] and actual.get("status") == "success"
            and actual.get("allow_failure") is False and actual.get("name") == job["name"],
            "producer job identity")
    try:
        finished = datetime.fromisoformat(job["finished_at"].replace("Z", "+00:00"))
        age = (datetime.now(timezone.utc) - finished).total_seconds()
        require(0 <= age <= MAX_AGE, "producer freshness")
    except (KeyError, TypeError, ValueError):
        raise Unavailable("producer timestamp") from None
    path = quote(f".mutation-receipt/{name}-{shard}.json", safe="/")
    record = api.get(f"jobs/{job['id']}/artifacts/{path}")
    require(isinstance(record, dict), "receipt shape")
    expected_fields = {"schema": SCHEMA, "action": "executed", "project_id": PROJECT,
                       "project_path": PROJECT_PATH, "ref": os.environ["CI_COMMIT_REF_NAME"],
                       "purpose": os.environ["KEEP_MUTATION_PURPOSE"], "job": name, "shard": shard,
                       "total": total, "digest": digest, "job_id": job["id"]}
    require(all(record.get(k) == v for k, v in expected_fields.items()), "receipt inputs or scope")
    require(set(record) == set(expected_fields) | {"sha", "root_pipeline_id", "pipeline_id", "trust"}
            and all(type(record.get(k)) is int for k in ("project_id", "job_id", "shard", "total")), "receipt schema")
    require(re.fullmatch(r"[0-9a-f]{40}", record.get("sha", "")), "producer commit")
    root, child = record.get("root_pipeline_id"), record.get("pipeline_id")
    require(type(root) is int and root > 0 and type(child) is int and child > 0, "producer pipeline IDs")
    require(isinstance(job.get("pipeline"), dict) and job["pipeline"].get("id") == child
            and job["pipeline"].get("sha") == record["sha"]
            and job["pipeline"].get("ref") == record["ref"], "job pipeline identity")
    child_meta = pipeline(api, child, record["sha"], ("parent_pipeline",))
    parent = pipeline(api, root, record["sha"], ("api", "web"))
    require(parent.get("name") == "mutation-batch", "producer batch purpose")
    trust = trust_scope(api)
    require(record.get("trust") == trust and type(record["trust"].get("ref_protected")) is bool
            and all(publisher(item) == trust["publisher_id"] for item in (job, actual, child_meta, parent)),
            "producer publisher or cache trust scope")
    # The successful range job's immutable plan binds the purpose to this
    # root and its real expanded jobs. This uses the existing job-artifact
    # permission, without requiring access to a pipeline's variable values.
    ranges = [j for j in api.rows(f"pipelines/{root}/jobs?scope[]=success")
              if j.get("name") == "mutation-range" and j.get("status") == "success"
              and j.get("allow_failure") is False and type(j.get("id")) is int]
    require(len(ranges) == 1, "producer range job")
    plan = api.get(f"jobs/{ranges[0]['id']}/artifacts/mutation-admission-plan.json")
    require(isinstance(plan, dict) and plan.get("schema") == "keep-batch-admission-v1"
            and plan.get("root_pipeline_id") == root
            and plan.get("key") == {k: record[k] for k in ("project_id", "project_path", "ref", "sha", "purpose")}
            and isinstance(plan.get("jobs"), list) and job["name"] in plan["jobs"], "producer purpose or plan")
    first = bridge(api, root, "mutations-batch")
    if first != child:
        wrapper = pipeline(api, first, record["sha"], ("parent_pipeline",))
        require(publisher(wrapper) == trust["publisher_id"], "wrapper publisher")
        bridge(api, first, "batch-execute", child)
    return record


def lookup(needs, child=False):
    """Only verified original producers can remove heavy jobs from the child."""
    if not scope(child=child) or not needs:
        return {}
    api, found = API(), registry_lookup(needs, child)
    wanted = {job_name(name, shard, need["total"]): (name, shard, need["total"], need["digest"])
              for name, need in needs.items() for shard in need["shards"] if shard not in found.get(name, {})}
    if not wanted:
        return found
    try:
        roots = api.rows("pipelines?" + urlencode({"ref": os.environ["CI_COMMIT_REF_NAME"],
                                                  "name": "mutation-batch", "order_by": "id", "sort": "desc"}))
        count = 0
        for root in roots:
            current = os.environ.get("PARENT_PIPELINE_ID") if child else os.environ.get("CI_PIPELINE_ID")
            if root.get("source") not in ("api", "web") or root.get("id") == int(current or "0"):
                continue
            count += 1
            if count > 10:
                break
            try:
                child_id = bridge(api, root["id"], "mutations-batch")
                children = [child_id]
                for b in api.rows(f"pipelines/{child_id}/bridges"):
                    if b.get("name") == "batch-execute" and b.get("allow_failure") is False:
                        children.append(b["downstream_pipeline"]["id"])
                for pid in children:
                    for job in api.rows(f"pipelines/{pid}/jobs?scope[]=success"):
                        expected = wanted.get(job.get("name"))
                        if not expected:
                            continue
                        try:
                            record = validate(api, job, expected)
                        except Unavailable:
                            continue  # this shard still runs unless another original producer proves it
                        name, shard, _, _ = expected
                        found.setdefault(name, {})[shard] = record
                        del wanted[job["name"]]
                        if not wanted:
                            return found
            except Unavailable:
                continue
        return found
    except Exception as error:
        reason = str(error) if isinstance(error, Unavailable) else type(error).__name__
        print("job receipts: original suites retained (" + reason + ")")
        return found


def listed_job(api, pid, jid):
    """Job-token supported endpoint; GET /jobs/:id requires different rights."""
    jobs = [j for j in api.rows(f"pipelines/{pid}/jobs") if j.get("id") == jid]
    require(len(jobs) == 1, "listed job identity")
    return jobs[0]


def native_context(api):
    e = os.environ
    root_id, pid, jid = (int(e[k]) for k in ("PARENT_PIPELINE_ID", "CI_PIPELINE_ID", "CI_JOB_ID"))
    root = pipeline(api, root_id, e["CI_COMMIT_SHA"], ("api", "web"))
    child = pipeline(api, pid, e["CI_COMMIT_SHA"], ("parent_pipeline",))
    job = listed_job(api, pid, jid)
    uid = publisher(root)
    require(root.get("name") == "mutation-batch" and publisher(child) == uid and publisher(job) == uid
            and job.get("name") == e.get("CI_JOB_NAME") and job.get("allow_failure") is False
            and job.get("pipeline", {}).get("id") == pid
            and job["pipeline"].get("sha") == e["CI_COMMIT_SHA"]
            and job["pipeline"].get("ref") == e["CI_COMMIT_REF_NAME"], "native consumer identity")
    return uid


def validate_native(api, record, expected):
    """The runner restores only this project's server-separated native cache.

    Never import this record from artifacts or infer its cache scope from an
    environment variable or trace suffix. Metadata verifies the original job;
    GitLab's cache namespace supplies the protection boundary independently.
    """
    validate_execution(api, record, expected, native_context(api))


def validate_execution(api, record, expected, uid):
    """Verify original execution, independently of the transport's trust gate."""
    name, shard, total, digest = expected
    fields = {"schema": NATIVE_SCHEMA, "action": "executed", "project_id": PROJECT,
              "project_path": PROJECT_PATH, "ref": os.environ["CI_COMMIT_REF_NAME"],
              "purpose": os.environ["KEEP_MUTATION_PURPOSE"], "job": name,
              "shard": shard, "total": total, "digest": digest}
    require(isinstance(record, dict) and set(record) == set(fields) | {
                "sha", "root_pipeline_id", "pipeline_id", "job_id", "publisher_id"}
            and all(record.get(k) == v for k, v in fields.items())
            and all(type(record[k]) is int for k in ("project_id", "shard", "total")), "native receipt inputs")
    require(all(type(record[k]) is int and record[k] > 0 for k in
                ("root_pipeline_id", "pipeline_id", "job_id", "publisher_id"))
            and re.fullmatch(r"[0-9a-f]{40}", record["sha"]), "native receipt identity")
    require(record["publisher_id"] == uid, "native publisher boundary")
    pid, root = record["pipeline_id"], record["root_pipeline_id"]
    job = listed_job(api, pid, record["job_id"])
    require(job.get("name") == job_name(name, shard, total) and job.get("status") == "success"
            and job.get("allow_failure") is False and publisher(job) == uid
            and job.get("pipeline", {}).get("id") == pid
            and job["pipeline"].get("sha") == record["sha"]
            and job["pipeline"].get("ref") == record["ref"], "native successful producer")
    finished = datetime.fromisoformat(job["finished_at"].replace("Z", "+00:00"))
    require(0 <= (datetime.now(timezone.utc) - finished).total_seconds() <= MAX_AGE, "native freshness")
    child = pipeline(api, pid, record["sha"], ("parent_pipeline",))
    parent = pipeline(api, root, record["sha"], ("api", "web"))
    require(parent.get("name") == "mutation-batch" and publisher(child) == publisher(parent) == uid,
            "native pipeline publisher")
    ranges = [j for j in api.rows(f"pipelines/{root}/jobs?scope[]=success")
              if j.get("name") == "mutation-range" and j.get("status") == "success"
              and j.get("allow_failure") is False and type(j.get("id")) is int]
    require(len(ranges) == 1, "native range producer")
    plan = api.get(f"jobs/{ranges[0]['id']}/artifacts/mutation-admission-plan.json")
    require(plan.get("schema") == "keep-batch-admission-v1" and plan.get("root_pipeline_id") == root
            and plan.get("key") == {k: record[k] for k in ("project_id", "project_path", "ref", "sha", "purpose")}
            and job["name"] in plan.get("jobs", [])
            and plan.get("original_jobs", {}).get(job["name"]) == list(expected), "native original inputs")
    first = bridge(api, root, "mutations-batch")
    if first != pid:
        wrapper = pipeline(api, first, record["sha"], ("parent_pipeline",))
        require(publisher(wrapper) == uid, "native wrapper publisher")
        bridge(api, first, "batch-execute", pid)


def consume_native(name, digest):
    if not scope(child=True):
        return False
    e = os.environ
    shard, total = int(e.get("CI_NODE_INDEX", "0")), int(e.get("CI_NODE_TOTAL", "1"))
    require(re.fullmatch(r"[a-zA-Z0-9._-]+", name) and re.fullmatch(r"[0-9a-f]{64}", digest)
            and ((shard == 0 and total == 1) or 1 <= shard <= total <= 200), "native inputs")
    target = Path(e["CI_PROJECT_DIR"], ".mutation-receipt/native", f"{name}-{shard}.json")
    proof = Path(e["CI_PROJECT_DIR"], ".mutation-receipt", f"consumer-{name}-{shard}.json")
    proof.unlink(missing_ok=True)
    try:
        with target.open("rb") as source:
            data = source.read(16385)
        require(len(data) <= 16384, "native record size")
        record = json.loads(data)
        require(e.get("CI_JOB_NAME") == job_name(name, shard, total), "native named consumer")
        validate_native(API(), record, (name, shard, total, digest))
        proof.parent.mkdir(parents=True, exist_ok=True)
        proof.write_text(json.dumps({"schema": "keep-mutation-job-consumer-v1", "project_id": PROJECT,
                                    "pipeline_id": int(e["CI_PIPELINE_ID"]), "job_id": int(e["CI_JOB_ID"]),
                                    "sha": e["CI_COMMIT_SHA"], "producers": [record]}, sort_keys=True) + "\n")
        print(f"job receipt: verified native cache producer job {record['job_id']}; suite body reused")
        return True
    except Exception:
        target.unlink(missing_ok=True)
        return False  # Missing cache or any unproved field retains the real suite.


def publish_native(record):
    target = Path(os.environ["CI_PROJECT_DIR"], ".mutation-receipt/native", f"{record['job']}-{record['shard']}.json")
    target.unlink(missing_ok=True)
    try:
        record = {**record, "schema": NATIVE_SCHEMA, "publisher_id": native_context(API())}
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(record, sort_keys=True) + "\n")
    except Exception:
        print("job receipt: native cache publication unavailable; passed suite retained")


def registry_version(record):
    scope_key = {k: record[k] for k in ("project_id", "project_path", "ref", "purpose", "job", "shard", "total", "digest")}
    digest = hashlib.sha256(json.dumps(scope_key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return f"{digest}.{record['job_id']}"


def registry_context(api, child):
    if child:
        uid = native_context(api)
    else:
        e = os.environ
        pid, jid = int(e["CI_PIPELINE_ID"]), int(e["CI_JOB_ID"])
        root = pipeline(api, pid, e["CI_COMMIT_SHA"], ("api", "web"))
        job = listed_job(api, pid, jid)
        uid = publisher(root)
        require(root.get("name") == "mutation-batch" and job.get("name") == "mutation-range"
                and job.get("allow_failure") is False and publisher(job) == uid
                and job.get("pipeline", {}).get("id") == pid
                and job["pipeline"].get("sha") == e["CI_COMMIT_SHA"]
                and job["pipeline"].get("ref") == e["CI_COMMIT_REF_NAME"], "registry consumer identity")
    # Check the consumer's present writer privilege as well. A former Maintainer
    # downgraded to Developer must not consume across the protected boundary.
    # One non-receipt version avoids a package per authorization check. Its
    # content/provenance is never consumed as evidence of suite execution.
    api.raw(f"packages/generic/{REGISTRY}/access/access.json", b'{"schema":"keep-mutation-registry-access-v1"}\n')
    return uid


def registry_packages(api, version=None):
    query = {"package_name": REGISTRY, "package_type": "generic", "order_by": "created_at", "sort": "desc"}
    if version is not None:
        query["package_version"] = version
    path = "packages?" + urlencode(query)
    if version is not None:
        packages = list(api.rows(path))
    else:
        packages = []
        for page in range(1, 4):
            rows = api.get(f"{path}&per_page=100&page={page}")
            require(isinstance(rows, list), "registry package list")
            packages.extend(rows)
            if len(rows) < 100:
                break
    return [p for p in packages if p.get("name") == REGISTRY and p.get("package_type") == "generic"
            and (version is None or p.get("version") == version)]


def registry_read(api, package, expected, uid):
    require(type(package.get("id")) is int and package["id"] > 0, "registry package identity")
    exact = registry_packages(api, package.get("version"))
    require(len(exact) == 1 and exact[0].get("id") == package["id"], "unique registry package version")
    files = list(api.rows(f"packages/{package['id']}/package_files"))
    require(len(files) == 1 and files[0].get("file_name") == "receipt.json", "unique registry file")
    version = package["version"]
    require(re.fullmatch(r"[0-9a-f]{64}\.[1-9][0-9]*", version), "registry version shape")
    raw = api.raw(f"packages/generic/{REGISTRY}/{version}/receipt.json")
    require(len(raw) <= 16384 and hashlib.sha256(raw).hexdigest() == files[0].get("file_sha256"), "registry file hash")
    record = json.loads(raw)
    validate_execution(api, record, expected, uid)
    require(registry_version(record) == version, "registry scope key")
    origins = files[0].get("pipelines")
    require(isinstance(origins, list) and len(origins) == 1, "unique registry file pipeline")
    origin = origins[0]
    require(origin.get("project_id") == PROJECT and origin.get("id") == record["pipeline_id"] and origin.get("sha") == record["sha"]
            and origin.get("ref") == record["ref"] and publisher(origin) == uid, "registry file provenance")
    artifact = api.raw(f"jobs/{record['job_id']}/artifacts/.mutation-receipt/native/{record['job']}-{record['shard']}.json")
    require(raw == artifact, "registry immutable original artifact")
    return {**record, "registry": {"package_id": package["id"], "version": version}}


def registry_lookup(needs, child=False):
    if not scope(child=child) or not needs:
        return {}
    api, found = API(), {}
    try:
        uid = registry_context(api, child)
        packages = registry_packages(api)
        # Reject ambiguous versions even when their first file looks valid.
        versions = [p.get("version") for p in packages]
        for name, need in needs.items():
            for shard in need["shards"]:
                expected = (name, shard, need["total"], need["digest"])
                key = {"project_id": PROJECT, "project_path": PROJECT_PATH, "ref": os.environ["CI_COMMIT_REF_NAME"],
                       "purpose": os.environ["KEEP_MUTATION_PURPOSE"], "job": name, "shard": shard,
                       "total": need["total"], "digest": need["digest"], "job_id": 1}
                prefix = registry_version(key).split(".", 1)[0] + "."
                for package in packages:
                    version = package.get("version")
                    if not isinstance(version, str) or not version.startswith(prefix) or versions.count(version) != 1:
                        continue
                    try:
                        found.setdefault(name, {})[shard] = registry_read(api, package, expected, uid)
                        break
                    except Exception:
                        continue
        return {name: shards for name, shards in found.items() if shards}
    except Exception:
        return {}  # No response payload or credentials enter diagnostics.


def verify_registry(api, record, expected):
    binding = record.get("registry")
    require(isinstance(binding, dict) and set(binding) == {"package_id", "version"}, "registry plan binding")
    uid = registry_context(api, True)
    packages = registry_packages(api, binding["version"])
    require(len(packages) == 1 and packages[0].get("id") == binding["package_id"], "registry package changed")
    require(registry_read(api, packages[0], expected, uid) == record, "registry producer proof changed")


def publish_registry(record):
    try:
        api = API()
        original = {**record, "schema": NATIVE_SCHEMA, "publisher_id": native_context(api)}
        raw = (json.dumps(original, sort_keys=True) + "\n").encode()
        api.raw(f"packages/generic/{REGISTRY}/{registry_version(original)}/receipt.json", raw)
        print(f"job receipt: registry original job {original['job_id']} published; success still required")
    except Exception:
        print("job receipt: registry publication unavailable; passed suite retained")


def publish(name, digest):
    if not scope(child=True):
        return
    require(re.fullmatch(r"[a-zA-Z0-9._-]+", name) and re.fullmatch(r"[0-9a-f]{64}", digest), "receipt arguments")
    e = os.environ
    shard, total = int(e.get("CI_NODE_INDEX", "0")), int(e.get("CI_NODE_TOTAL", "1"))
    require((shard == 0 and total == 1) or 1 <= shard <= total <= 200, "shard identity")
    require(e.get("CI_JOB_NAME") == job_name(name, shard, total), "executed job name")
    record = {"schema": SCHEMA, "action": "executed", "project_id": PROJECT, "project_path": PROJECT_PATH,
              "ref": e["CI_COMMIT_REF_NAME"], "purpose": e["KEEP_MUTATION_PURPOSE"], "sha": e["CI_COMMIT_SHA"],
              "job": name, "shard": shard, "total": total, "digest": digest,
              "root_pipeline_id": int(e["PARENT_PIPELINE_ID"]), "pipeline_id": int(e["CI_PIPELINE_ID"]),
              "job_id": int(e["CI_JOB_ID"])}
    publish_native(record)
    publish_registry(record)
    directory = Path(e["CI_PROJECT_DIR"], ".mutation-receipt")
    target = directory / f"{name}-{shard}.json"
    target.unlink(missing_ok=True)
    try:
        record["trust"] = trust_scope(API())
    except Exception as error:
        # The real suite passed; unavailable metadata prevents publication/reuse.
        reason = str(error) if isinstance(error, Unavailable) else type(error).__name__
        print("job receipt: not published (" + reason + ")")
        return
    directory.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(record, sort_keys=True) + "\n")


def verify(plan, expected=None):
    path = f".mutation-receipt/consumer-{expected[0]}-{expected[1]}.json" if expected else PROOF
    proof = Path(os.environ["CI_PROJECT_DIR"], path)
    proof.unlink(missing_ok=True)
    require(scope(child=True), "consumer scope")
    data = Path(plan).read_bytes()
    require(len(data) <= 1024 * 1024, "plan size")
    records = json.loads(data)
    require(isinstance(records, list) and 0 < len(records) <= 200, "plan shape")
    if expected:
        name, shard, total, digest = expected
        require(re.fullmatch(r"[a-zA-Z0-9._-]+", name) and re.fullmatch(r"[0-9a-f]{64}", digest)
                and ((shard == 0 and total == 1) or 1 <= shard <= total <= 200), "consumer inputs")
        require(os.environ.get("CI_JOB_NAME") == job_name(name, shard, total), "named consumer identity")
        records = [r for r in records if isinstance(r, dict)
                   and tuple(r.get(k) for k in ("job", "shard", "total", "digest")) == expected]
        require(len(records) == 1, "named consumer proof missing or duplicate")
    api = API()
    unique = set()
    for record in records:
        expected = (record["job"], record["shard"], record["total"], record["digest"])
        require(expected not in unique, "duplicate producer")
        unique.add(expected)
        if "registry" in record:
            verify_registry(api, record, expected)
        else:
            job = api.get(f"jobs/{int(record['job_id'])}")
            require(validate(api, job, expected) == record, "producer proof changed")
    proof.parent.mkdir(parents=True, exist_ok=True)
    proof.write_text(json.dumps({"schema": "keep-mutation-job-consumer-v1", "project_id": PROJECT,
                                 "pipeline_id": int(os.environ["CI_PIPELINE_ID"]),
                                 "job_id": int(os.environ["CI_JOB_ID"]), "sha": os.environ["CI_COMMIT_SHA"],
                                 "producers": records}, sort_keys=True) + "\n")


def consume(name, digest):
    """Recheck at execution, since the producer may finish while this job queues."""
    if not scope(child=True):
        return False
    if consume_native(name, digest):
        return True
    shard, total = int(os.environ.get("CI_NODE_INDEX", "0")), int(os.environ.get("CI_NODE_TOTAL", "1"))
    path = Path(os.environ["CI_PROJECT_DIR"], ".mutation-receipt", f"consumer-{name}-{shard}.json")
    path.unlink(missing_ok=True)
    found = lookup({name: {"digest": digest, "total": total, "shards": [shard]}}, child=True)
    record = found.get(name, {}).get(shard)
    if not record:
        return False
    api = API()
    if "registry" in record:
        verify_registry(api, record, (name, shard, total, digest))
    else:
        require(validate(api, api.get(f"jobs/{record['job_id']}"), (name, shard, total, digest)) == record,
                "late producer proof changed")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"schema": "keep-mutation-job-consumer-v1", "project_id": PROJECT,
                                "pipeline_id": int(os.environ["CI_PIPELINE_ID"]),
                                "job_id": int(os.environ["CI_JOB_ID"]), "sha": os.environ["CI_COMMIT_SHA"],
                                "producers": [record]}, sort_keys=True) + "\n")
    print(f"job receipt: verified original producer job {record['job_id']}; suite body reused")
    return True


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    publisher = commands.add_parser("publish")
    publisher.add_argument("--job", required=True)
    publisher.add_argument("--digest", required=True)
    late = commands.add_parser("consume")
    late.add_argument("--job", required=True)
    late.add_argument("--digest", required=True)
    consumer = commands.add_parser("verify")
    consumer.add_argument("--plan", required=True)
    consumer.add_argument("--job")
    consumer.add_argument("--shard", type=int)
    consumer.add_argument("--total", type=int)
    consumer.add_argument("--digest")
    args = parser.parse_args(argv)
    try:
        if args.command == "publish":
            publish(args.job, args.digest)
        elif args.command == "verify":
            values = (args.job, args.shard, args.total, args.digest)
            require(all(v is None for v in values) or all(v is not None for v in values), "consumer arguments")
            verify(args.plan, values if args.job is not None else None)
        else:
            return 0 if consume(args.job, args.digest) else 1
        return 0
    except Exception as error:
        print("job receipt unavailable: " + type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
