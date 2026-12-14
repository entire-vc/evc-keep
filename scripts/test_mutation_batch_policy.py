#!/usr/bin/env python3
"""Cheap GitLab HTTP controls: inspect generated children, never run suites."""
import copy
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import yaml
import test_mutation_batch_admission as fixtures
from test_mutation_batch_admission import ENV, FULL, SHA, admission, gitlab, metadata

NIGHTLIES = "/projects/70/pipelines?ref=main&source=schedule&per_page=100&page=1"
CARD = "12345678-1234-4234-8234-123456789abc"
REQUIRED = {"KEEP_MUTATION_REQUIRED": "true", "KEEP_MUTATION_OWNER_CARD": CARD,
            "KEEP_MUTATION_REASON": "Required runtime evidence for the owning change",
            "KEEP_MUTATION_EXPECTED_REF": ENV["CI_COMMIT_REF_NAME"],
            "KEEP_MUTATION_EXPECTED_SHA": SHA}


class PolicyTests(unittest.TestCase):
    setUp = fixtures.AdmissionTests.setUp
    prepare = fixtures.AdmissionTests.prepare

    def routes(self, plan, nightlies=()):
        routes = fixtures.AdmissionTests.routes(self, plan)
        routes[NIGHTLIES] = list(nightlies)
        return routes

    def invoke(self, routes, expected):
        with patch.dict(os.environ, {"CI_PIPELINE_ID": "21", "CI_JOB_ID": "202",
                                    "CI_PIPELINE_SOURCE": "parent_pipeline", "PARENT_PIPELINE_ID": "20"}), gitlab(routes) as seen:
            self.assertEqual(admission.main(["admit"]), expected)
        self.assertFalse(any("/variables" in path for path in seen))
        if expected:
            self.assertFalse(Path(admission.ADMITTED).exists(), "denial must not leave a heavy child")
            self.assertEqual(json.loads(Path(admission.RECEIPT).read_text())["action"], "denied")
        return seen

    def nightly(self, status="waiting_for_resource"):
        return {**metadata(30, "schedule", status), "ref": "main", "name": None}

    def test_optional_yields_to_every_active_or_queued_full_even_with_reuse(self):
        plan = self.prepare()
        for status in ("created", "waiting_for_resource", "preparing", "pending", "running", "scheduled", "manual"):
            with self.subTest(status=status):
                # A stale output from the previous retry must not survive a denial.
                Path(admission.ADMITTED).write_bytes(FULL)
                self.invoke(self.routes(plan, [self.nightly(status)]), 1)

    def test_finished_nightly_allows_original_selection(self):
        plan = self.prepare()
        for status in ("success", "failed", "canceled", "skipped"):
            routes = self.routes(plan, [self.nightly(status)])
            routes["/projects/70/pipelines"] = [metadata(20, "api", "running")]
            with self.subTest(status=status):
                self.invoke(routes, 0)
                self.assertEqual(Path(admission.ADMITTED).read_bytes(), FULL)

    def test_nightly_or_policy_error_during_reuse_search_denies_before_publication(self):
        plan = self.prepare()
        for outcome in ("original", "reuse", "unavailable"):
            for late_policy in ([self.nightly()], (503, b"private-body")):
                with self.subTest(outcome=outcome, late_policy=late_policy):
                    routes = self.routes(plan)
                    candidates = routes["/projects/70/pipelines"]

                    def search():
                        # The first policy snapshot allowed this request. A nightly
                        # starts (or its API becomes unavailable) during reuse I/O.
                        routes[NIGHTLIES] = late_policy
                        if outcome == "original":
                            return [metadata(20, "api", "running")]
                        if outcome == "unavailable":
                            return (503, b"private-body")
                        return candidates

                    routes["/projects/70/pipelines"] = search
                    Path(admission.ADMITTED).write_bytes(FULL)
                    seen = self.invoke(routes, 1)
                    self.assertEqual(seen.count(NIGHTLIES), 2)
                    self.assertTrue(any("order_by=id" in path for path in seen))

    def test_no_purpose_still_wraps_and_yields(self):
        with patch.dict(os.environ, {"KEEP_MUTATION_PURPOSE": ""}):
            plan = self.prepare()
        self.assertIn("batch-admission", yaml.safe_load(Path("mutations.generated.yml").read_text()))
        self.invoke(self.routes(plan, [self.nightly()]), 1)

    def test_next_serialized_admission_rechecks_overlap_instead_of_inheriting_permission(self):
        plan = self.prepare()
        first = self.routes(plan)
        self.invoke(first, 0)
        self.assertEqual(json.loads(Path(admission.RECEIPT).read_text())["action"], "reuse")
        # A queued second request enters after the bridge lock is released.
        # The same inputs or previous green admission do not bypass a new FULL.
        self.invoke(self.routes(plan, [self.nightly()]), 1)
        with patch.dict(os.environ, REQUIRED):
            required = self.prepare()
        self.invoke(self.routes(required, [self.nightly()]), 0)

    def test_pagination_must_finish_and_batch_schedule_is_not_full(self):
        plan = self.prepare()
        routes = self.routes(plan, [{**self.nightly(), "name": "mutation-batch"}])
        self.invoke(routes, 0)
        rows = [self.nightly("success") for _ in range(100)]
        routes[NIGHTLIES] = rows
        routes[NIGHTLIES.replace("&page=1", "&page=2")] = (403, b"private-body")
        self.invoke(routes, 1)

    def test_api_errors_incomplete_and_unknown_data_never_restore_full_child(self):
        plan = self.prepare()
        for value in ((403, b"private-body"), (500, b"private-body"), {}, [self.nightly("unknown")],
                      [{"id": 30, "status": "running"}], [{**self.nightly(), "sha": ""}]):
            with self.subTest(value=value):
                routes = self.routes(plan)
                routes[NIGHTLIES] = value
                self.invoke(routes, 1)

    def test_required_attestation_survives_overlap_and_is_bound_to_root(self):
        with patch.dict(os.environ, REQUIRED):
            plan = self.prepare()
        routes = self.routes(plan, [self.nightly()])
        routes["/projects/70/pipelines"] = [metadata(20, "api", "running")]
        self.invoke(routes, 0)
        self.assertEqual(Path(admission.ADMITTED).read_bytes(), FULL)
        record = json.loads(Path(admission.RECEIPT).read_text())
        self.assertEqual(record["policy"]["owner_card"], CARD)
        self.assertEqual(record["authorization"]["publisher_id"], 53)
        # Membership is not an admission dependency (reuse may still require it).
        routes["/projects/70/members/all/53"] = (401, b"private-body")
        self.invoke(routes, 0)
        for field in ("owner_card", "reason", "ref", "sha", "purpose"):
            bad = copy.deepcopy(routes)
            del bad["/projects/70/jobs/201/artifacts/mutation-admission-plan.json"]["policy"][field]
            with self.subTest(field=field):
                self.invoke(bad, 1)

    def test_artifact_origin_publisher_and_every_bound_field_are_mandatory(self):
        with patch.dict(os.environ, REQUIRED):
            plan = self.prepare()
        routes = self.routes(plan, [self.nightly()])
        artifact = "/projects/70/jobs/201/artifacts/mutation-admission-plan.json"
        changes = [(artifact, (404, b"missing")), ("/projects/70/pipelines/20/jobs", []),
                   ("/projects/70/pipelines/20/jobs", (403, b"private-body"))]
        for key in ("root_pipeline_id", "root_job_id", "key", "policy", "digest", "jobs", "original_jobs"):
            foreign = copy.deepcopy(plan)
            del foreign[key]
            changes.append((artifact, foreign))
        for delta in ({"id": 301}, {"status": "failed"}, {"allow_failure": True},
                      {"user": {"id": 54, "state": "active"}}, {"user": {"id": 53, "state": "blocked"}}):
            changes.append(("/projects/70/pipelines/20/jobs", [{**routes["/projects/70/pipelines/20/jobs"][0], **delta}]))
        for delta in ({"user": {"id": 54, "state": "active"}}, {"sha": "b" * 40}, {"ref": "foreign"}):
            changes.append(("/projects/70/pipelines/21", {**metadata(21, "parent_pipeline", "running"), **delta}))
        for path, value in changes:
            with self.subTest(path=path, value=value):
                self.invoke({**routes, path: value}, 1)

    def test_invalid_required_request_fails_before_wrapper(self):
        for delta in ({"KEEP_MUTATION_REASON": ""}, {"KEEP_MUTATION_REASON": "  "},
                      {"KEEP_MUTATION_REASON": " " * 256 + "x"},
                      {"KEEP_MUTATION_REASON": "unsafe\nreason"}, {"KEEP_MUTATION_OWNER_CARD": ""},
                      {"KEEP_MUTATION_EXPECTED_REF": "other/ref"}, {"KEEP_MUTATION_EXPECTED_SHA": "b" * 40},
                      {"KEEP_MUTATION_PURPOSE": ""}, {"KEEP_MUTATION_REQUIRED": "yes"}):
            with self.subTest(delta=delta), patch.dict(os.environ, {**REQUIRED, **delta}):
                Path("mutations.generated.yml").write_bytes(FULL)
                self.assertEqual(admission.main(["prepare"]), 1)

    def test_malformed_optional_identity_fails_instead_of_bypassing_policy(self):
        for delta in ({"KEEP_MUTATION_PURPOSE": "untrusted\nvalue"}, {"CI_COMMIT_SHA": "short"},
                      {"CI_COMMIT_REF_NAME": "another/ref"}):
            with self.subTest(delta=delta), patch.dict(os.environ, delta):
                self.assertEqual(admission.main(["prepare"]), 1)

    def test_retry_reuses_but_new_head_or_purpose_cannot_inherit_override(self):
        with patch.dict(os.environ, REQUIRED):
            plan = self.prepare()
        routes = self.routes(plan, [self.nightly()])
        self.invoke(routes, 0)
        self.assertEqual(json.loads(Path(admission.RECEIPT).read_text())["action"], "reuse")
        # A retry rechecks the same server attestation; a changed tuple is denied.
        self.invoke(routes, 0)
        for field, value in (("sha", "b" * 40), ("purpose", "fresh-runtime")):
            bad = copy.deepcopy(plan)
            bad["key"][field] = value
            Path(admission.PLAN).write_text(json.dumps(bad))
            self.invoke(routes, 1)


if __name__ == "__main__":
    unittest.main()
