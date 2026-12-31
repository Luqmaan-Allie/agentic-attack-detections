# BountyForge Detection Rules and IOCs

Part of [Agentic Attack Detections](../../README.md). Shared indicators and feeds live at the repository root; the rules for behaviors that every agentic framework shows are in [`behaviors/`](../../behaviors).

**BountyForge** ([Gabson0x/bountyforge](https://github.com/Gabson0x/bountyforge), version 4.2.0, reviewed at `4c967324`, December 20, 2026). A bug bounty and security-audit skill for Claude Code: several hundred markdown files of method for web, API and smart-contract testing, about 19,000 lines of Python helper tools in `tools/`, and an MCP server over stdio in `mcp/`. The coding agent is the operator's own; the repository gives it prompts and scripts. It has no web console, no listener that is on by default and no container. Its README also advertises a hosted sandbox, which was not reviewed.

Most of what reaches a target is a command the model writes itself (`curl`, `ffuf`, `nuclei`), which carries only those tools' own fingerprints. The fixed strings are in the helper tools: one hardcoded user agent, the paths and probes of `hunt.py`, the banner of the operator's callback catcher and the author line of the proofs of concept it writes. No vendor or CERT report of BountyForge in a real intrusion was found on December 29, 2026.

| | |
|---|---|
| Tool | [Gabson0x/bountyforge](https://github.com/Gabson0x/bountyforge), reviewed at `4c967324` |
| Platforms | Sigma, Suricata, YARA |
| Docs | [What BountyForge leaves behind](source-code-signals.md), [where to start](hunting-order.md) and the [coverage matrix](coverage.md) |
| Status | Experimental. Written from the source code, not from captured runs. Suricata rules tested against flows written from the source, YARA against the source tree. Baseline every rule on your own data before alerting |

## What BountyForge leaves behind

The short version. The full list is in [source-code-signals.md](source-code-signals.md).

| Signal | What it looks like | Code |
|---|---|---|
| Helper tool user agent | `BountyForge/2.1` on `GET /` and on `/changelog`, `/releases`, `/whats-new`, `/updates`; on the operator's side, on requests to NVD, Exploit-DB, Packet Storm, the GitHub API and HackerOne | `tools/patch_gap.py:281`, `tools/threat_intel.py:321-331` |
| IDOR check paths | `GET`, `PUT` and `DELETE /api/v1/users/id`, `GET /api/v1/orders/id`: the list holds `{id}` and curl expands the braces | `tools/hunt.py:349-360,443` |
| Active SQL injection probe | `?id=1'%20AND%20SLEEP(0)--`, only with `--active` | `tools/hunt.py:524,645-649` |
| Callback catcher | Answers every `GET` with `BountyForge Callback Server v2.1.0`, on `0.0.0.0:8080` by default, only when the operator starts it | `tools/infra_deploy.py:83-89,115` |
| Generated proofs of concept | `author: BountyForge-Exploit-Engine` in nuclei templates; `BountyForge Exploit Engine` in Metasploit modules, Foundry tests and scripts | `tools/exploit_gen.py:79,231,302,342` |

## What is in this folder

| Folder | Contents |
|---|---|
| [`sigma/`](sigma) | 3 Sigma rules: its user agent in web server logs and in proxy logs, and the `hunt.py` probes in web server logs |
| [`suricata/`](suricata) | 5 rules: the user agent, the two IDOR check paths, the active SQL injection probe and the callback server banner |
| [`yara/`](yara) | Rules for the tool tree and for a generated proof of concept |

There are no KQL hunts or Sentinel analytics rules in this folder yet. Model traffic and the tools the model runs through its shell look like any agent; the cross-framework rules in [`behaviors/`](../../behaviors) cover them.

Indicators go in [`../../iocs/indicators.csv`](../../iocs/indicators.csv) with `framework` set to `bountyforge`.

## Limits

- `hunt.py` sends a rotated browser user agent unless the operator passes `--no-opsec`, so its requests do not name BountyForge. Only the paths and the probe text identify it.
- The IDOR check paths are ordinary API paths. The literal `id` is the signal, and an application can own a path of that name.
- Five network tools (`ssrf_engine.py`, `smuggle_engine.py`, `race_engine.py`, `waf_detector.py`, `auth_manager.py`) import modules that are not in the repository, so they do not start from a clean clone. Their markers are listed in [source-code-signals.md](source-code-signals.md) and have no rules.
- A match means BountyForge, not an attacker: it is published for bug bounty work. Check who ran it and whether the target is in a program's scope.
