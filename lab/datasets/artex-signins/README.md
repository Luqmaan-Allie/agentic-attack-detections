# How many scripted sign-ins need a second look?

[ARTEX hunt 26](../../../frameworks/artex/sentinel/hunting/26-headless-browser-and-agent-clients-signing-in.kql) deliberately finds scripted clients. An approved export can match just as an intrusion can. This lab measures how many reviews a frequency rule saves and which groups it would hide. It never changes the hunt or suppresses alerts.

Run from the repository root with Python 3.11 or later. The default run uses only the standard library and [synthetic cases](../../../tests/kql/fixtures/artex/hunting/26-headless-browser-and-agent-clients-signing-in.jsonl).

```sh
python3 lab/datasets/artex-signins/replay.py
python3 -m unittest discover -s lab/datasets/artex-signins
```

## Read the result

Each case has two independent annotations. `expected` says whether the KQL should return the case. `triage` says whether the scenario warrants review. For example, both the approved export and the unapproved hourly access match. Their counts are identical.

| Policy | Groups queued | Routine groups set aside | Review cases missed |
| --- | ---: | ---: | ---: |
| Review all matches | 6 | 0 | 0 |
| Frequency baseline | 4 | 1 | 1 |

The baseline sets aside groups with one application, complete results and application names, no failures and activity in at least three distinct UTC hour buckets. Every nonzero result counts as a failure, including an MFA interruption. The baseline misses the unapproved access. The sixth group has unknown intent and stays in the queue.

`records` counts all records, those with a user agent and those that match, by label. The top level groups the exact account, IP address and user agent across both streams, as the hunt does. `by_stream` repeats the calculation separately for interactive and non-interactive sign-ins. A group seen in both streams counts once in the combined result and once in each stream. Matches missing an account or address appear under `missing_group_key` and require separate review. They do not enter the group totals.

`set_aside` breaks down the groups removed from the queue by label. A group with several labels counts once under `mixed`. If skipped, it also appears once per distinct label under `mixed_set_aside_containing` so a missed review case stays visible. These latter counts overlap.

## Optional AIR-DS-2026-001 replay

Use local copies of [Renzon Cruz's Azure logs](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) and [m0nkspade's preliminary labels](https://huggingface.co/datasets/m0nkspade/air-ds-2026-001-labels). Both datasets are licensed separately under CC BY-NC 4.0. Keep them out of the repository. Point `logs` at the parent of `insights-logs-signinlogs` and `insights-logs-noninteractiveusersigninlogs`, and `labels` at the community `events.csv`.

```sh
python3 lab/datasets/artex-signins/replay.py --logs "$logs" --labels "$labels"
```

The reader looks for `PT1H.json` files in both streams. Check the file and row totals against the archive before calling a run complete. Within one window shorter than 14 days, the reader counts repeated IDs as duplicates and excludes every copy if the stream or replay fields disagree. It joins `entra-signIns` labels by ID and creation time within one second, falling back to the event time when creation time is absent. Unknown, unmatched and time-mismatched records stay separate.

These labels identify actors. An operator match alone cannot establish a false positive. The hunt already used this exercise for tuning, so use an independent, adjudicated sample before estimating production accuracy.

The offline replay reads the `AgentClient` conditions from the query and approximates Kusto `has` with alphanumeric boundaries. It counts unique sign-ins before the MFA relay join. For native query behavior, the [Kusto test suite](../../../tests/kql/README.md) runs the full hunt on the same synthetic cases and checks which cases appear.

## Try a time split

Choose a cutoff with a time zone before scoring. Use an earlier period for history and score only sign-ins at or after the cutoff. The two streams learn separate source addresses and device profiles. Neither updates its history during scoring. For example, this split of the public exercise is useful for development.

```sh
python3 lab/datasets/artex-signins/replay.py --logs "$logs" --labels "$labels" \
  --since 2026-12-06T12:00:00Z
```

The replay also looks for `PT1H.json` under `insights-logs-auditlogs` and `insights-logs-microsoftgraphactivitylogs`. It reports offline review order under each stream's `context`. **All groups stay in the queue.** The frequency baseline remains a separate comparison.

- `priority` requires a successful sign-in followed within one hour by a successful Microsoft Graph request using the [same token identifier](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-interactive-sign-ins). The sign-in must also use a new source for an established account or coincide with a successful role, group or application management operation by the same user in that hour. Both joins require the same tenant. A directory operation alone can belong to another session.
- `lower` is reserved for successful non-interactive jobs with explicit approval and verified follow-up for every event. The same tenant, user ID, source, client, application ID and managed, compliant device must have succeeded in at least three distinct UTC hours in the history. A change of profile, any related activity or a missing token keeps the group out of this tier.
- `standard` holds the remaining groups. Each tier counts groups by label. Check the corresponding `*_mixed_containing` counts for labels inside mixed groups. `signals` counts each condition once per group. `activity_by_label` shows what each separate association would have selected. These counts can overlap.

## Verify follow-up before lowering priority

Two events can bracket an hour even when rows in the middle went missing. **Without independent coverage evidence, the replay never lowers priority.** It can still raise priority on positive evidence. Both activity streams must span the observation window, and each hour touched by that window must match a trusted source inventory.

Use `--coverage "$coverage"` with `--since` to supply a UTF-8 CSV from the source after collection has closed. Keep it separate from the logs under test. For a sign-in at 03:00 UTC, include 03:00 and 04:00 for both `AuditLogs` and `MicrosoftGraphActivityLogs` in the same tenant. The end of the one-hour window is inclusive. An empty hour needs an explicit entry like this one.

```csv
tenant_id,category,hour_utc,events,sha256
sample-tenant,AuditLogs,2026-01-02T03:00:00Z,0,e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

1. Count all records before filtering, including duplicates. Group by tenant, category and UTC hour of `properties.activityDateTime` for directory audit or `properties.timeGenerated` for Graph, falling back to `time`.
2. Encode each full record inside any `records` wrapper as UTF-8 using Python's `json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)`. Hash each record with SHA-256, without a newline.
3. Sort the raw 32-byte digests in byte order, concatenate them, then take the lower-case hex SHA-256 of the result. Record order and file boundaries can vary.

If an entry is missing or either value differs, the replay sets `unverified_followup` for every successful sign-in that depends on that tenant and hour. This prevents lowering the entire group. Duplicate or malformed inventory entries stop the run. The comparison only establishes agreement with the supplied inventory. It cannot detect omissions already present at the source or in an inventory rebuilt from the replay copy.

## Evaluate on independent data

Freeze the rules and cutoff before looking at a separate exercise. Include approved automation as well as activity requiring investigation. Have a reviewer assess sign-in IDs without seeing the ranking. Supply the verdicts and the historical inventory of approvals as separate local CSV files with these exact headers.

```csv
record_key,ts_utc,verdict
sample-event,2026-01-02T03:00:00Z,routine
```

```csv
tenant_id,user_id,app_id,valid_from,valid_until
sample-tenant,sample-user,sample-app,2026-01-01T00:00:00Z,2026-01-05T00:00:00Z
```

```sh
python3 lab/datasets/artex-signins/replay.py --logs "$logs" --since 2026-01-02T00:00:00Z \
  --approvals "$approvals" --adjudications "$verdicts"
```

Approvals start at `valid_from` and end just before `valid_until`. Use the actual revocation time if an approval ended early. Overlapping intervals for the same scope are rejected. Without an inventory no group can receive lower priority. Verdicts (`review`, `routine`, `unknown`) replace the actor labels for scoring only. Inspect routine groups promoted to priority and review groups demoted to lower priority together. A time split of a previously examined exercise still needs independent validation.
