#!/usr/bin/env python3
"""Run the Kubernetes decoy rules for Microsoft Sentinel in the Kusto emulator and check what they find.

    docker run -d --name kusto -e ACCEPT_EULA=Y -p 8080:8080 mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest
    python3 decoys/tests/run_kql.py

The audit events and decoys are those of decoys/tests/siem_events.py, which the Splunk, Elastic and ElastAlert tests also
use. Each event goes to the rules twice over: as a row of AKSAudit, and as the text in AzureDiagnostics.log_s that a
cluster without resource-specific tables writes. Each way must return exactly the expected decoys. The emulator keeps no
ingestion time for sample rows, so the test reads TimeGenerated in its place.

Without an emulator the test is skipped. Pass --require to fail instead, and --wait SECONDS to wait for one to start.
"""
import argparse
import datetime as dt
import importlib.util
import json
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import siem_events as S  # noqa: E402

spec = importlib.util.spec_from_file_location("kql_tests", ROOT / "tests" / "kql" / "run_tests.py")
kql = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kql)

COLUMNS = ["SearchKey", "Kind", "DecoyId", "ChainId", "DisplayName", "PlantedOn", "PlantedBy"]


def aks_audit(e):
    return {"_ResourceId": "/subscriptions/s/aks", "User": e["user"], "Verb": e["verb"], "ObjectRef": e.get("objectRef"), "UserAgent": e["userAgent"],
            "ResponseStatus": e["responseStatus"], "SourceIps": e["sourceIPs"], "RequestUri": e["requestURI"], "_ago": "5m"}


def diagnostics(e):
    return {"ResourceId": "/SUBSCRIPTIONS/S/AKS", "Category": "kube-audit", "log_s": json.dumps(e), "_ago": "5m"}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--require", action="store_true", help="fail when no emulator answers, instead of skipping")
    ap.add_argument("--wait", type=int, default=0, metavar="SECONDS")
    args = ap.parse_args()
    if not kql.emulator_ready(args.wait):
        print(f"decoy kql tests: {'FAIL' if args.require else 'skipped'} (no Kusto emulator at {kql.URL})")
        return 1 if args.require else 0
    tables = json.loads((ROOT / "tools" / "kqlcheck" / "schema.json").read_text(encoding="utf-8"))["tables"]
    schema = {"AKSAudit": tables["AKSAudit"], "AzureDiagnostics": {**tables["AzureDiagnostics"], "log_s": "string"}}
    rows, records, expected = S.cases(dt.datetime.now(dt.timezone.utc))
    events = [r for src, r in records if src == "kubernetes"]
    cells = ",\n".join(", ".join(json.dumps(c) for c in row) for row in rows)
    watchlist = f"let _GetWatchlist = (name:string) {{ datatable({', '.join(c + ':string' for c in COLUMNS)})[\n{cells}\n] }};\n"
    failed = 0
    for path in sorted((ROOT / "decoys" / "sentinel" / "analytics").glob("honey-k8s-*.yaml")):
        query = yaml.safe_load(path.read_text(encoding="utf-8"))["query"].replace("ingestion_time()", "TimeGenerated")
        for table, form in (("AKSAudit", aks_audit), ("AzureDiagnostics", diagnostics)):
            data = {t: [form(e) for e in events] if t == table else [] for t in schema}
            prefix = "".join(kql.table_statement(t, schema[t], data[t]) for t in schema)
            try:
                found = kql.run_query(prefix + watchlist + query)
            except RuntimeError as e:
                failed += 1
                print(f"FAIL {path.stem} over {table}: {e}")
                continue
            got, want = sorted(r["DecoyId"] for r in found), sorted(expected[path.stem])
            failed += got != want
            print(f"{'ok  ' if got == want else 'FAIL'} {path.stem} over {table}: decoys {got}" + ("" if got == want else f", expected {want}: {found}"))
    print(f"\n{failed} failures" if failed else "\nall decoy KQL checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
