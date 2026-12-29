#!/usr/bin/env python3
"""Measure candidate groups from the client filter in ARTEX hunt 26. Local files only."""
import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from itertools import chain
from pathlib import Path
from typing import NamedTuple

from context_review import AUDIT, BACKGROUND, GRAPH, INTERACTIVE, Context, approvals, timestamp

ROOT = Path(__file__).resolve().parents[3]
HUNT = "26-headless-browser-and-agent-clients-signing-in"
QUERY = ROOT / "frameworks" / "artex" / "sentinel" / "hunting" / (HUNT + ".kql")
CASES = ROOT / "tests" / "kql" / "fixtures" / "artex" / "hunting" / (HUNT + ".jsonl")


class Event(NamedTuple):
    account: str
    address: str
    ua: str
    time: float
    result: str
    app: str
    label: str
    stream: str = INTERACTIVE
    tenant: str = ""
    user: str = ""
    app_id: str = ""
    device: str = ""
    trusted: bool = False
    token: str = ""


def client_tests():
    """Read only the simple OR list in the hunt. Stop if its form changes."""
    query = QUERY.read_text(encoding="utf-8")
    body = re.search(r"let AgentClient = \(ua:string\) \{([^{}]+)\};", query)
    if not body:
        raise ValueError("AgentClient changed. Check the offline filter against the hunt.")
    for term in re.split(r"\s+or\s+", body[1].strip()):
        part = re.fullmatch(r'ua\s+(has|==|startswith)\s+"([^"\\]+)"', term)
        if not part:
            raise ValueError("Unsupported AgentClient condition")
        op, value = part.groups()
        if op == "==":
            yield re.compile(re.escape(value)).fullmatch
        elif op == "startswith":
            yield re.compile("^" + re.escape(value), re.I).search
        else:
            yield re.compile(r"(?<![^\W_])" + re.escape(value) + r"(?![^\W_])", re.I).search


TESTS = tuple(client_tests())


def matches(ua):
    return any(test(ua) for test in TESTS)


def cases():
    for i, line in enumerate(CASES.read_text(encoding="utf-8").splitlines()):
        case = json.loads(line)
        events = []
        for table, rows in case["rows"].items():
            stream = {"SigninLogs": INTERACTIVE, "AADNonInteractiveUserSignInLogs": BACKGROUND}[table]
            for row in rows:
                age = row["_ago"]
                seconds = int(age[:-1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[age[-1]]
                events.append(Event(row["UserPrincipalName"].replace("{case}", str(i)), row["IPAddress"],
                                    row.get("UserAgent", ""), -seconds, row.get("ResultType", ""),
                                    row.get("AppDisplayName", ""), case["triage"], stream))
        if any(matches(e.ua) for e in events) != case["expected"]:
            raise ValueError(f"Client filter and fixture disagree on case {i + 1}")
        yield from events


def sign_in(row):
    p = row["properties"]
    device = p.get("deviceDetail") or {}
    result = row.get("resultType")
    if result is None:
        result = (p.get("status") or {}).get("errorCode")
    return Event(
        p.get("userPrincipalName") or "",
        p.get("ipAddress") or row.get("callerIpAddress") or "",
        p.get("userAgent") or "",
        timestamp(p.get("createdDateTime") or row["time"]),
        "" if result is None else str(result),
        p.get("appDisplayName") or "",
        "",
        row["category"],
        row.get("tenantId") or p.get("tenantId") or "",
        p.get("userId") or "",
        p.get("appId") or "",
        device.get("deviceId") or "",
        device.get("isManaged") is True and device.get("isCompliant") is True,
        p.get("uniqueTokenIdentifier") or "",
    )


def read_labels(labels, adjudicated):
    actors = {}
    with labels.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if adjudicated and reader.fieldnames != ["record_key", "ts_utc", "verdict"]:
            raise ValueError("Unexpected adjudication columns")
        for r in reader:
            if not adjudicated and r["source"] != "entra-signIns":
                continue
            key = r["record_key"].lower()
            if not key or key in actors:
                raise ValueError("Missing or repeated sign-in label ID")
            if adjudicated:
                label = r["verdict"]
                if None in r or label not in ("review", "routine", "unknown"):
                    raise ValueError("Unexpected review verdict")
            else:
                label = r["actor_class"]
                if label not in ("agent", "lab-operator", "unknown", "benign-automation"):
                    raise ValueError("Unexpected actor class")
            actors[key] = timestamp(r["ts_utc"]), label
    if not actors:
        raise ValueError("No sign-in labels")
    return actors


def stream_rows(folder, category, counts):
    files = sorted((folder / ("insights-logs-" + category.lower())).rglob("PT1H.json"))
    counts["files"] += len(files)
    for path in files:
        with path.open(encoding="utf-8-sig") as f:
            for line in f:
                if not line.strip():
                    continue
                obj = json.loads(line)
                for row in obj.get("records", [obj]):
                    if row["category"] != category:
                        raise ValueError("Unexpected log category")
                    counts[category] += 1
                    yield row


def air_events(folder, labels, adjudicated=False):
    """Read the two Azure diagnostic streams and join labels by source ID and time."""
    actors = read_labels(labels, adjudicated)
    counts = Counter()
    unique, conflicts = {}, set()
    for category in (INTERACTIVE, BACKGROUND):
        for row in stream_rows(folder, category, counts):
            key = row["properties"]["id"].lower()
            if not key:
                raise ValueError("Missing sign-in ID")
            event = sign_in(row)
            if key in unique:
                counts["duplicates"] += 1
                if unique[key] != event:
                    conflicts.add(key)
            else:
                unique[key] = event
        if not counts[category]:
            raise ValueError(f"No rows for {category}")

    counts["conflicting_ids"] = len(conflicts)
    events = []
    for key, event in unique.items():
        if key in conflicts:
            continue
        label = "unmatched"
        if key in actors:
            when, label = actors[key]
            if abs(event.time - when) > 1:
                label = "time_mismatch"
        events.append(event._replace(label=label))
    if not events:
        raise ValueError("No usable sign-ins")
    times = [e.time for e in events]
    if max(times) - min(times) >= 14 * 86400:
        raise ValueError("Supply a single window shorter than 14 days")
    return events, counts


def meets_baseline(rows):
    """Set aside only successful activity in one app across at least three UTC hours."""
    return (all(e.result == "0" and e.app for e in rows)
            and len({e.app for e in rows}) == 1
            and len({e.time // 3600 for e in rows}) >= 3)


def evaluate(events, context=None):
    counts = defaultdict(lambda: Counter(total=0, with_ua=0, matched=0))
    hits = defaultdict(list)
    for e in events:
        counts[e.label]["total"] += 1
        if e.ua:
            counts[e.label]["with_ua"] += 1
        if matches(e.ua):
            counts[e.label]["matched"] += 1
            if not (e.account and e.address):
                counts[e.label]["missing_group_key"] += 1
                continue
            hits[e.account, e.address, e.ua].append(e)

    groups, skipped, mixed = Counter(), Counter(), Counter()
    for rows in hits.values():
        labels = {e.label for e in rows}
        label = next(iter(labels)) if len(labels) == 1 else "mixed"
        groups[label] += 1
        if meets_baseline(rows):
            skipped[label] += 1
            if label == "mixed":
                mixed.update(labels)

    baseline = {"queued": len(hits) - sum(skipped.values()), "set_aside": skipped}
    if mixed:
        baseline["mixed_set_aside_containing"] = mixed
    result = {
        "records": dict(counts),
        "groups": groups,
        "review_all": {"queued": len(hits), "set_aside": {}},
        "baseline": baseline,
    }
    if context is not None:
        result["context"] = context.report(hits.values())
    return result


def replay(events, folder=None, since=None, grants=None, coverage=None):
    events = list(events)
    context = None
    if since is not None:
        history = [e for e in events if e.time < since]
        events = [e for e in events if e.time >= since]
        if not history or not events:
            raise ValueError("The cutoff needs sign-ins on both sides")
        counts = Counter()
        activity = chain(stream_rows(folder, AUDIT, counts), stream_rows(folder, GRAPH, counts))
        context = Context(history, approvals(grants), activity, coverage)
    result = evaluate(events)
    result["by_stream"] = {s: evaluate([e for e in events if e.stream == s], context)
                           for s in (INTERACTIVE, BACKGROUND)}
    if context is not None:
        result["history_rows"] = len(history)
        result["activity_input"] = counts
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path, help="directory containing both insights-logs-* streams")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--labels", type=Path, help="community events.csv")
    source.add_argument("--adjudications", type=Path, help="independent review verdicts CSV")
    parser.add_argument("--since", help="start of holdout with time zone, earlier rows form the history")
    parser.add_argument("--approvals", type=Path, help="time-bounded application approvals CSV")
    parser.add_argument("--coverage", type=Path, help="independent hourly activity counts and digests CSV")
    args = parser.parse_args()
    labels = args.labels or args.adjudications
    if bool(args.logs) != bool(labels):
        parser.error("supply --logs with --labels or --adjudications")
    if args.since is not None and not args.logs:
        parser.error("--since requires --logs")
    if (args.approvals or args.adjudications or args.coverage) and args.since is None:
        parser.error("--approvals, --adjudications and --coverage require --since")
    try:
        cutoff = timestamp(args.since) if args.since is not None else None
        events, counts = air_events(args.logs, labels, bool(args.adjudications)) if args.logs else (cases(), None)
        result = replay(events, args.logs, cutoff, args.approvals, args.coverage)
        if counts is not None:
            result["input"] = counts
        print(json.dumps(result, indent=2, sort_keys=True))
    except (TypeError, AttributeError, OverflowError):
        parser.error("Unexpected input field type")
    except (OSError, KeyError, ValueError, csv.Error) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
