"""Offline checks. The real hunt runs against the same synthetic cases in tests/kql."""
import tempfile
import unittest
from pathlib import Path

import replay


class ReplayTests(unittest.TestCase):
    def test_synthetic_cases(self):
        result = replay.evaluate(replay.cases())
        self.assertEqual(result["records"]["unknown"], {"total": 2, "with_ua": 1, "matched": 1})
        self.assertEqual(result["groups"], {"routine": 2, "review": 3, "unknown": 1})
        self.assertEqual(result["review_all"], {"queued": 6, "set_aside": {}})
        self.assertEqual(result["baseline"], {"queued": 4, "set_aside": {"routine": 1, "review": 1}})

    def test_client_filter(self):
        for ua in ("python-requests/2", "PYTHON-URLLIB/3", "curl/8", "norma/0.4", "HeadlessChrome/99"):
            self.assertTrue(replay.matches(ua), ua)
        for ua in ("", "Mozilla/5.0", "xHeadlessChrome", "norma/0.42", "app curl/8"):
            self.assertFalse(replay.matches(ua), ua)

    def test_counts_and_unknowns(self):
        rows = [
            replay.Event("job", "addr", "curl/8", 0, "0", "a", "routine"),
            replay.Event("job", "addr", "curl/8", 3600, "0", "a", "routine"),
            replay.Event("job", "addr", "curl/8", 7200, "0", "a", "routine"),
            replay.Event("job", "other", "curl/8", 7200, "1", "b", "review"),
            replay.Event("x", "addr", "curl/8", 300, "0", "a", "unknown"),
            replay.Event("y", "addr", "", 300, "0", "a", "routine"),
            replay.Event("z", "addr", "Mozilla/5.0", 300, "0", "a", "review"),
        ]
        result = replay.evaluate(rows)
        self.assertEqual(result["records"]["routine"], {"total": 4, "with_ua": 3, "matched": 3})
        self.assertEqual(result["records"]["review"], {"total": 2, "with_ua": 2, "matched": 1})
        self.assertEqual(result["groups"], {"routine": 1, "review": 1, "unknown": 1})
        self.assertEqual(result["baseline"], {"queued": 2, "set_aside": {"routine": 1}})
        self.assertEqual(result["review_all"]["queued"], 3)

    def test_identical_activity_counts_separately_per_account(self):
        rows = [replay.Event(user, "addr", "curl/8", t, "0", "a", label)
                for user, label in [("one", "routine"), ("two", "review")]
                for t in (0, 3600, 7200)]
        result = replay.evaluate(rows)
        self.assertEqual(result["groups"], {"routine": 1, "review": 1})
        self.assertEqual(result["baseline"], {"queued": 0, "set_aside": {"routine": 1, "review": 1}})

    def test_mixed_groups_keep_agent_evidence(self):
        rows = [replay.Event("job", "addr", "curl/8", t, "0", "a", label)
                for t, label in [(0, "agent"), (3600, "agent"), (7200, "unmatched")]]
        result = replay.evaluate(rows)
        self.assertEqual(result["groups"], {"mixed": 1})
        self.assertEqual(result["baseline"], {"queued": 0, "set_aside": {"mixed": 1},
                                              "mixed_set_aside_containing": {"agent": 1, "unmatched": 1}})

    def test_baseline_requires_three_distinct_hours_and_one_app(self):
        first = [replay.Event("job", "addr", "curl/8", t, "0", "a", "routine")
                 for t in (0, 3600)]
        for time, app, result in [(7199, "a", "0"), (7200, "b", "0"), (7200, "", "0"), (7200, "a", "50076")]:
            with self.subTest(time=time, app=app, result=result):
                rows = first + [replay.Event("job", "addr", "curl/8", time, result, app, "routine")]
                self.assertEqual(replay.evaluate(rows)["baseline"], {"queued": 1, "set_aside": {}})

    def test_missing_keys_and_results(self):
        events = [replay.Event("", "addr", "curl/8", 0, "0", "a", "unknown"),
                  replay.Event("user", "", "curl/8", 0, "0", "a", "unknown")]
        events.extend(replay.Event("job", "addr", "curl/8", t, "", "a", "routine")
                      for t in (0, 3600, 7200))
        result = replay.evaluate(events)
        self.assertEqual(result["records"]["unknown"]["missing_group_key"], 2)
        self.assertEqual(result["baseline"], {"queued": 1, "set_aside": {}})
        self.assertEqual(result["groups"], {"routine": 1})


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.csv = self.root / "events.csv"
        self.csv.write_text(
            "source,record_key,ts_utc,actor_class\n"
            "entra-signIns,A,2026-01-01T00:00:01Z,agent\n"
            "entra-signIns,b,2026-01-01T00:00:02Z,lab-operator\n"
            "other,c,2026-01-01T00:00:00Z,agent\n", encoding="utf-8")
        self.interactive = self.root / "insights-logs-signinlogs/hour/PT1H.json"
        self.background = self.root / "insights-logs-noninteractiveusersigninlogs/hour/PT1H.json"
        self.interactive.parent.mkdir(parents=True)
        self.background.parent.mkdir(parents=True)
        self.event = ('{"category":"SignInLogs","time":"2026-01-01T00:00:00Z","resultType":null,'
                      '"properties":{"id":"a","userAgent":"curl/8"}}\n')
        self.interactive.write_text(self.event * 2 + self.event.replace('"a"', '"b"'), encoding="utf-8")
        self.background.write_text(
            '{"records":[{"category":"NonInteractiveUserSignInLogs","time":"2026-01-01T00:00:00Z",'
            '"properties":{"id":"c","status":{"errorCode":0}}}]}', encoding="utf-8")

    def test_join_by_source_id_and_second(self):
        events, counts = replay.air_events(self.root, self.csv)
        self.assertEqual(counts, {"files": 2, "SignInLogs": 3, "NonInteractiveUserSignInLogs": 1,
                                  "duplicates": 1, "conflicting_ids": 0})
        self.assertEqual([(e.label, e.result) for e in events],
                         [("agent", ""), ("time_mismatch", ""), ("unmatched", "0")])

    def test_conflicting_ids_drop_all_copies(self):
        with self.interactive.open("a", encoding="utf-8") as f:
            f.write(self.event.replace("curl/8", "curl/7"))
        events, counts = replay.air_events(self.root, self.csv)
        self.assertEqual(counts["conflicting_ids"], 1)
        self.assertEqual([e.label for e in events], ["time_mismatch", "unmatched"])

    def test_incomplete_or_overlong_input(self):
        for invalid in ("", self.event.replace("01-01", "01-15")):
            self.interactive.write_text(invalid, encoding="utf-8")
            with self.assertRaises(ValueError):
                replay.air_events(self.root, self.csv)
        self.background.unlink()
        self.interactive.write_text(self.event, encoding="utf-8")
        with self.assertRaises(ValueError):
            replay.air_events(self.root, self.csv)

    def test_ambiguous_labels(self):
        for line in ["entra-signIns,a,2026-01-01T00:00:00Z,unknown", "entra-signIns,d,2026-01-01T00:00:00Z,routine"]:
            original = self.csv.read_text(encoding="utf-8")
            self.csv.write_text(original + line, encoding="utf-8")
            with self.assertRaises(ValueError):
                replay.air_events(self.root, self.csv)
            self.csv.write_text(original, encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
