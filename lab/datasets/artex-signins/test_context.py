"""An independent synthetic timeline. Expected outcomes are fixed before replay."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import replay
from context_review import Context, approvals, read_coverage


EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
HEADER = "tenant_id,category,hour_utc,events,sha256\n"
QUIET = (HEADER
         + f"tenant,AuditLogs,2026-01-02T03:00:00Z,0,{EMPTY}\n"
         + f"tenant,AuditLogs,2026-01-02T04:00:00Z,0,{EMPTY}\n"
         + f"tenant,MicrosoftGraphActivityLogs,2026-01-02T03:00:00Z,0,{EMPTY}\n"
         + f"tenant,MicrosoftGraphActivityLogs,2026-01-02T04:00:00Z,0,{EMPTY}\n")


class TimelineTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.coverage = self.root / "coverage.csv"
        self.coverage.write_text(QUIET, encoding="utf-8")
        self.approvals = self.root / "approvals.csv"
        self.approvals.write_text(
            "tenant_id,user_id,app_id,valid_from,valid_until\n"
            "tenant,worker,reporting,2025-12-01T00:00:00Z,2026-02-01T00:00:00Z\n", encoding="utf-8")
        self.verdicts = self.root / "verdicts.csv"
        self.verdicts.write_text(
            "record_key,ts_utc,verdict\n"
            "job,2026-01-02T03:00:00Z,routine\n"
            "browser,2026-01-02T03:00:00Z,review\n", encoding="utf-8")
        self.history = [self.signin(str(h), f"2026-01-01T0{h}:00:00Z") for h in (1, 2, 3)]
        self.job = self.signin("job", "2026-01-02T03:00:00Z")
        self.browser = self.signin("browser", "2026-01-02T03:00:00Z", interactive=True)
        self.audit = [{"time": t, "tenantId": "tenant", "category": "AuditLogs",
                       "properties": {"category": "RoleManagement", "result": "success",
                                      "initiatedBy": {"user": {"id": "other"}}}}
                      for t in ("2026-01-02T02:00:00Z", "2026-01-02T05:00:00Z")]
        self.graph = [{"time": t, "tenantId": "tenant", "category": "MicrosoftGraphActivityLogs",
                       "properties": {"signInActivityId": "other", "responseStatusCode": 200}}
                      for t in ("2026-01-02T02:00:00Z", "2026-01-02T05:00:00Z")]

    def signin(self, key, time, interactive=False):
        return {"category": "SignInLogs" if interactive else "NonInteractiveUserSignInLogs",
                "tenantId": "tenant", "time": time, "resultType": "0",
                "properties": {"id": key, "userId": "worker", "userPrincipalName": "job@example.invalid",
                               "ipAddress": "192.0.2.18", "userAgent": "curl/8", "appDisplayName": "Reports",
                               "appId": "reporting", "uniqueTokenIdentifier": "token-" + key,
                               "deviceDetail": {"deviceId": "device", "isManaged": True, "isCompliant": True}}}

    def run_lab(self, approvals=True, coverage=True):
        for category, rows in [("signinlogs", [self.browser]),
                               ("noninteractiveusersigninlogs", [self.job] + self.history),
                               ("auditlogs", self.audit), ("microsoftgraphactivitylogs", self.graph)]:
            path = self.root / ("insights-logs-" + category) / "PT1H.json"
            path.parent.mkdir(exist_ok=True)
            path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        args = [sys.executable, replay.__file__, "--logs", str(self.root), "--adjudications",
                str(self.verdicts), "--since", "2026-01-02T00:00:00Z"]
        if approvals:
            args += ["--approvals", str(self.approvals)]
        if coverage:
            args += ["--coverage", str(self.coverage)]
        result = subprocess.run(args, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("job@example.invalid", result.stdout)
        self.assertNotIn("token-job", result.stdout)
        return json.loads(result.stdout)

    def test_outer_timestamps_do_not_prove_complete_followup(self):
        self.verdicts.write_text("record_key,ts_utc,verdict\njob,2026-01-02T03:00:00Z,review\n", encoding="utf-8")
        self.audit.append({"time": "2026-01-02T03:15:00Z", "tenantId": "tenant", "category": "AuditLogs",
                           "properties": {"category": "RoleManagement", "result": "success",
                                          "initiatedBy": {"user": {"id": "worker"}}}})
        self.graph.append({"time": "2026-01-02T03:09:00Z", "tenantId": "tenant",
                           "category": "MicrosoftGraphActivityLogs",
                           "properties": {"signInActivityId": "token-job", "responseStatusCode": 200}})
        # Fixed source digests are independent of the local rows removed below.
        self.coverage.write_text(
            HEADER + "tenant,AuditLogs,2026-01-02T03:00:00Z,1,"
            "d203955ebb5af436d87f6c0abe106ca5e8e0790703155e121b33b8ec83685f6e\n"
            f"tenant,AuditLogs,2026-01-02T04:00:00Z,0,{EMPTY}\n"
            "tenant,MicrosoftGraphActivityLogs,2026-01-02T03:00:00Z,1,"
            "eece5695ccdd89314f2fb07da0dafc3087f6d93ddeebbdda98f88cb52fefaab2\n"
            f"tenant,MicrosoftGraphActivityLogs,2026-01-02T04:00:00Z,0,{EMPTY}\n", encoding="utf-8")
        intact = self.run_lab()["by_stream"]["NonInteractiveUserSignInLogs"]["context"]
        self.assertEqual(intact["priority"], {"review": 1})
        self.assertNotIn("unverified_followup", intact["signals"])
        unverified = self.run_lab(coverage=False)["by_stream"]["NonInteractiveUserSignInLogs"]["context"]
        self.assertEqual(unverified["priority"], {"review": 1})
        self.audit.pop()
        self.graph.pop()
        ctx = self.run_lab()["by_stream"]["NonInteractiveUserSignInLogs"]["context"]
        self.assertEqual(ctx["lower"], {})
        self.assertEqual(ctx["standard"], {"review": 1})
        self.assertEqual(ctx["signals"]["unverified_followup"], 1)

    def test_missing_or_incomplete_coverage_never_lowers(self):
        ctx = self.run_lab(coverage=False)["by_stream"]["NonInteractiveUserSignInLogs"]["context"]
        self.assertEqual(ctx["standard"], {"routine": 1})
        self.assertEqual(ctx["signals"]["unverified_followup"], 1)
        for text in (HEADER, QUIET.rsplit("tenant,", 1)[0], QUIET.replace("tenant,", "other,", 1),
                     QUIET.replace(",0,", ",1,", 1), QUIET.replace("T04:", "T05:", 1)):
            with self.subTest(text=text):
                self.coverage.write_text(text, encoding="utf-8")
                ctx = self.run_lab()["by_stream"]["NonInteractiveUserSignInLogs"]["context"]
                self.assertEqual(ctx["standard"], {"routine": 1})
                self.assertEqual(ctx["lower"], {})

    def test_every_sign_in_in_the_group_needs_verified_hours(self):
        history = [replay.sign_in(r) for r in self.history]
        ctx = Context(history, approvals(self.approvals), self.audit + self.graph, self.coverage)
        first = replay.sign_in(self.job)
        later = replay.sign_in(self.signin("later", "2026-01-02T04:00:00Z"))
        self.assertEqual(ctx.rank([first]), ("lower", set()))
        self.assertEqual(ctx.rank([first, later]), ("standard", {"unverified_followup"}))

    def test_nonempty_coverage_checks_content_independently_of_row_order(self):
        self.audit.extend([dict(self.audit[0], time="2026-01-02T03:18:00Z"),
                           dict(self.audit[0], time="2026-01-02T03:12:00Z")])
        digest = "67c666e18d2969dd2e6958a6433fa817e083569a84bf4a92c526e4b47f82bbf0"
        self.coverage.write_text(QUIET.replace("0," + EMPTY, "2," + digest, 1), encoding="utf-8")
        for _ in range(2):
            self.assertEqual(self.run_lab()["by_stream"]["NonInteractiveUserSignInLogs"]["context"]["lower"],
                             {"routine": 1})
            self.audit.reverse()
        self.audit[-1] = self.audit[-2]
        ctx = self.run_lab()["by_stream"]["NonInteractiveUserSignInLogs"]["context"]
        self.assertEqual(ctx["signals"]["unverified_followup"], 1)
        self.assertEqual(ctx["standard"], {"routine": 1})

    def test_bad_coverage_is_rejected(self):
        for text in (QUIET + QUIET.splitlines()[1], QUIET.replace("T03:00", "T03:01"),
                     QUIET.replace(EMPTY, "x" * 64), QUIET.replace(",0,", ",-1,"),
                     QUIET.replace("AuditLogs", "SignInLogs"), QUIET.replace("sha256", "other")):
            with self.subTest(text=text):
                self.coverage.write_text(text, encoding="utf-8")
                with self.assertRaises(ValueError):
                    read_coverage(self.coverage)

    def test_holdout_separates_streams_and_does_not_learn_from_verdicts(self):
        report = self.run_lab()
        self.assertEqual(report["history_rows"], 3)
        self.assertEqual(report["groups"], {"mixed": 1})
        self.assertEqual(report["records"]["routine"], {"matched": 1, "with_ua": 1, "total": 1})
        streams = report["by_stream"]
        self.assertEqual(streams["SignInLogs"]["context"]["standard"], {"review": 1})
        self.assertEqual(streams["NonInteractiveUserSignInLogs"]["context"]["lower"], {"routine": 1})
        self.verdicts.write_text("record_key,ts_utc,verdict\njob,2026-01-02T03:00:00Z,review\n", encoding="utf-8")
        actual = self.run_lab()["by_stream"]["NonInteractiveUserSignInLogs"]["context"]
        self.assertEqual(actual["lower"], {"review": 1})

    def test_approval_must_cover_the_sign_in(self):
        def lower():
            return self.run_lab()["by_stream"]["NonInteractiveUserSignInLogs"]["context"]["lower"]
        original = self.approvals.read_text(encoding="utf-8")
        for old, new in [("2026-02-01T00", "2026-01-02T03"), ("reporting", "other"),
                         ("tenant,", "other,"), ("worker", "other"), ("2025-12-01", "2026-01-03")]:
            self.approvals.write_text(original.replace(old, new), encoding="utf-8")
            self.assertEqual(lower(), {})
        self.assertEqual(self.run_lab(False)["by_stream"]["NonInteractiveUserSignInLogs"]["context"]["lower"], {})

    def test_unseen_source_missing_device_or_partial_logs_keep_review(self):
        props = self.job["properties"]
        props["ipAddress"] = "192.0.2.77"
        ctx = self.run_lab()["by_stream"]["NonInteractiveUserSignInLogs"]["context"]
        self.assertEqual(ctx["signals"]["new_source"], 1)
        self.assertEqual(ctx["lower"], {})
        props["ipAddress"] = "192.0.2.18"
        props["deviceDetail"]["isCompliant"] = "true"
        self.assertEqual(self.run_lab()["by_stream"]["NonInteractiveUserSignInLogs"]["context"]["lower"], {})
        props["deviceDetail"]["isCompliant"] = True
        self.graph.pop()
        self.assertEqual(self.run_lab()["by_stream"]["NonInteractiveUserSignInLogs"]["context"]["lower"], {})

    def test_correlations_are_bounded_and_scoped(self):
        self.audit.append({"time": "2026-01-02T03:20:00Z", "tenantId": "tenant", "category": "AuditLogs",
                           "properties": {"category": "RoleManagement", "result": "success",
                                          "initiatedBy": {"user": {"id": "worker"}}}})
        self.graph.append({"time": "2026-01-02T04:00:00Z", "tenantId": "tenant",
                           "category": "MicrosoftGraphActivityLogs",
                           "properties": {"signInActivityId": "token-job", "responseStatusCode": 200}})
        report = self.run_lab()["by_stream"]
        job = report["NonInteractiveUserSignInLogs"]["context"]
        self.assertEqual(job["priority"], {"routine": 1})
        self.assertEqual(job["signals"]["directory_change"], 1)
        self.assertEqual(job["signals"]["graph_access"], 1)
        self.assertEqual(job["activity_by_label"], {"directory_change": {"routine": 1},
                                                    "graph_access": {"routine": 1}})
        self.assertNotIn("graph_access", report["SignInLogs"]["context"]["signals"])
        self.assertEqual(report["SignInLogs"]["context"]["priority"], {})
        self.assertEqual(report["SignInLogs"]["context"]["standard"], {"review": 1})
        self.graph[-1]["tenantId"] = "elsewhere"
        self.assertEqual(self.run_lab()["by_stream"]["NonInteractiveUserSignInLogs"]["context"]["priority"], {})
        self.graph[-1]["tenantId"] = "tenant"
        self.audit[-1]["tenantId"] = "elsewhere"
        for t in ("2026-01-02T02:59:59Z", "2026-01-02T04:00:01Z"):
            self.graph[-1]["time"] = t
            if t == "2026-01-02T04:00:01Z":
                self.coverage.write_text(QUIET.rsplit("0,", 1)[0] + "1,"
                                         "c1c9544352b85e5b9f924269a25da384f17e609f38f296a288c3b18328846aac\n",
                                         encoding="utf-8")
            ctx = self.run_lab()["by_stream"]["NonInteractiveUserSignInLogs"]["context"]
            self.assertEqual(ctx["lower"], {"routine": 1})

    def test_current_activity_never_populates_history(self):
        self.history[2]["time"] = "2026-01-02T00:00:00Z"
        report = self.run_lab()
        self.assertEqual(report["history_rows"], 2)
        self.assertEqual(report["by_stream"]["NonInteractiveUserSignInLogs"]["context"]["lower"], {})

    def test_conflicting_grants_fail_closed(self):
        with self.approvals.open("a", encoding="utf-8") as f:
            f.write("tenant,worker,reporting,2025-12-01T00:00:00Z,2026-01-02T01:00:00Z\n")
        with self.assertRaises(ValueError):
            approvals(self.approvals)

    def test_graph_access_and_new_source_must_belong_to_one_sign_in(self):
        self.graph.append({"time": "2026-01-02T03:12:00Z", "tenantId": "tenant",
                           "category": "MicrosoftGraphActivityLogs",
                           "properties": {"signInActivityId": "token-job", "responseStatusCode": 200}})
        first = replay.sign_in(self.job)
        second = first._replace(user="replacement", token="different")
        history = [replay.sign_in(r) for r in self.history] + [second._replace(address="192.0.2.80", time=0)]
        ctx = Context(history, approvals(self.approvals), self.graph + self.audit)
        self.assertEqual(ctx.rank([first, second])[0], "standard")
        self.assertEqual(ctx.rank([first._replace(address="192.0.2.88")])[0], "priority")

    def test_wrong_label_file_and_empty_holdout_are_rejected(self):
        with self.assertRaises(ValueError):
            replay.read_labels(self.approvals, True)
        with self.assertRaises(ValueError):
            replay.replay([replay.sign_in(self.job)], self.root, since=0)

    def test_untrusted_history_does_not_establish_a_device_profile(self):
        for row in self.history:
            row["properties"]["deviceDetail"]["isManaged"] = False
        self.assertEqual(self.run_lab()["by_stream"]["NonInteractiveUserSignInLogs"]["context"]["lower"], {})

    def test_failed_sign_in_cannot_inherit_activity(self):
        self.graph.append({"time": "2026-01-02T03:10:00Z", "tenantId": "tenant",
                           "category": "MicrosoftGraphActivityLogs",
                           "properties": {"signInActivityId": "token-job", "responseStatusCode": 200}})
        self.job["resultType"] = "50076"
        self.job["properties"]["ipAddress"] = "192.0.2.88"
        ctx = self.run_lab()["by_stream"]["NonInteractiveUserSignInLogs"]["context"]
        self.assertNotIn("graph_access", ctx["signals"])
        self.assertEqual(ctx["standard"], {"routine": 1})
