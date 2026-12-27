"""Offline priorities for a fixed sign-in holdout. Verdicts are used only for reporting."""
import csv
import hashlib
import json
import re
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import datetime

HOUR = 3600
INTERACTIVE = "SignInLogs"
BACKGROUND = "NonInteractiveUserSignInLogs"
AUDIT = "AuditLogs"
GRAPH = "MicrosoftGraphActivityLogs"


def timestamp(value):
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("Expected a timestamp with a time zone")
    return dt.timestamp()


def approvals(path):
    grants = defaultdict(list)
    if path is None:
        return grants
    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames != ["tenant_id", "user_id", "app_id", "valid_from", "valid_until"]:
            raise ValueError("Unexpected approval columns")
        for row in reader:
            key = row["tenant_id"], row["user_id"], row["app_id"]
            start, end = timestamp(row["valid_from"]), timestamp(row["valid_until"])
            if None in row or not all(value and value.strip() for value in key) or start >= end:
                raise ValueError("Invalid approval scope or interval")
            grants[key].append((start, end))
    for intervals in grants.values():
        intervals.sort()
        if any(a[1] > b[0] for a, b in zip(intervals, intervals[1:])):
            raise ValueError("Overlapping approvals for the same tenant, user and application")
    return grants


def read_coverage(path):
    """Independent source totals and digests, including explicitly empty hours."""
    expected = {}
    if path is None:
        return expected
    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f, strict=True)
        if next(reader, None) != ["tenant_id", "category", "hour_utc", "events", "sha256"]:
            raise ValueError("Unexpected coverage columns")
        for tenant, category, hour, count, digest in reader:
            if (not tenant.strip() or category not in (AUDIT, GRAPH)
                    or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:00:00Z", hour)
                    or not re.fullmatch(r"[0-9]+", count) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
                raise ValueError("Invalid hourly coverage entry")
            key = category, tenant, int(timestamp(hour) // HOUR)
            if key in expected:
                raise ValueError("Duplicate hourly coverage entry")
            expected[key] = int(count), digest
    return expected


class Context:
    """Keep the observation period separate from subsequent activity and scoring."""

    def __init__(self, history, grants, activity, coverage=None):
        self.grants = grants
        self.sources = defaultdict(set)
        self.hours = defaultdict(set)
        for e in history:
            if e.result == "0" and e.tenant and e.user and e.address:
                self.sources[e.tenant, e.user, e.stream].add(e.address)
                if e.trusted and e.device and e.app_id and e.ua:
                    self.hours[self.profile(e)].add(e.time // HOUR)

        self.activity = defaultdict(list)
        self.bounds = {}
        expected = read_coverage(coverage)
        observed = {key: [] for key in expected}
        for row in activity:
            p = row["properties"]
            tenant = row.get("tenantId") or p.get("tenantId")
            if not tenant:
                continue
            category = row["category"]
            if category == AUDIT:
                t = timestamp(p.get("activityDateTime") or row["time"])
                subject = ((p.get("initiatedBy") or {}).get("user") or {}).get("id")
                related = (p.get("result") == "success"
                           and p.get("category") in ("RoleManagement", "GroupManagement", "ApplicationManagement"))
            elif category == GRAPH:
                t = timestamp(p.get("timeGenerated") or row["time"])
                subject = p.get("signInActivityId")
                related = 200 <= int(p.get("responseStatusCode") or 0) < 300
            else:
                raise ValueError("Unexpected activity stream")
            lo, hi = self.bounds.get((category, tenant), (t, t))
            self.bounds[category, tenant] = min(lo, t), max(hi, t)
            # Check every row from the same pass used for correlation, before filtering.
            bucket = observed.get((category, tenant, int(t // HOUR)))
            if bucket is not None:
                data = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
                bucket.append(hashlib.sha256(data.encode("utf-8")).digest())
            if subject and related:
                self.activity[category, tenant, subject].append(t)
        for times in self.activity.values():
            times.sort()
        self.verified = set()
        for key, hashes in observed.items():
            count, digest = expected[key]
            if len(hashes) == count and hashlib.sha256(b"".join(sorted(hashes))).hexdigest() == digest:
                self.verified.add(key)

    @staticmethod
    def profile(e):
        return e.tenant, e.user, e.stream, e.address, e.ua, e.app_id, e.device

    def signals(self, e):
        flags = set()
        sources = self.sources.get((e.tenant, e.user, e.stream))
        if not sources:
            flags.add("no_history")
        elif e.address not in sources:
            flags.add("new_source")
        if len(self.hours.get(self.profile(e), ())) < 3:
            flags.add("unfamiliar_profile")
        if not e.device or not e.trusted:
            flags.add("device_unverified")
        if not any(start <= e.time < end for start, end in self.grants.get((e.tenant, e.user, e.app_id), ())):
            flags.add("no_approval")
        if e.result != "0":
            flags.add("unsuccessful_or_missing_result")
            return flags
        # The inclusive one-hour window touches two UTC buckets, even on the hour.
        hour = int(e.time // HOUR)
        for category, subject, signal in ((AUDIT, e.user, "directory_change"), (GRAPH, e.token, "graph_access")):
            window = self.bounds.get((category, e.tenant))
            if not subject or not window or window[0] > e.time or window[1] < e.time + HOUR:
                flags.add("limited_followup")
            if (category, e.tenant, hour) not in self.verified or (category, e.tenant, hour + 1) not in self.verified:
                flags.add("unverified_followup")
            times = self.activity.get((category, e.tenant, subject), ())
            i = bisect_left(times, e.time)
            if i < len(times) and times[i] <= e.time + HOUR:
                flags.add(signal)
        return flags

    def rank(self, rows):
        flags = set()
        priority = False
        for e in rows:
            signals = self.signals(e)
            # A directory operation by the same account may belong to another session.
            if "graph_access" in signals and signals.intersection({"directory_change", "new_source"}):
                priority = True
            flags.update(signals)
        if len({self.profile(e) for e in rows}) > 1:
            flags.add("multiple_profiles")
        if priority:
            return "priority", flags
        if rows[0].stream == BACKGROUND and not flags:
            return "lower", flags
        return "standard", flags

    def report(self, groups):
        result = {key: Counter() for key in ("priority", "standard", "lower", "signals")}
        activity = {"directory_change": Counter(), "graph_access": Counter()}
        for rows in groups:
            tier, flags = self.rank(rows)
            result["signals"].update(flags)
            labels = {e.label for e in rows}
            label = next(iter(labels)) if len(labels) == 1 else "mixed"
            for signal in activity.keys() & flags:
                activity[signal][label] += 1
            result[tier][label] += 1
            if label == "mixed":
                result.setdefault(tier + "_mixed_containing", Counter()).update(labels)
        result["activity_by_label"] = activity
        return result
