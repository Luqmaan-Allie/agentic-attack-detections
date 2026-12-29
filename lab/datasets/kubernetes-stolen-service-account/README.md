# Kubernetes intrusion with a stolen service-account token: labelled audit sample

1,597 Kubernetes API audit events from one cluster, with an operator's activity through a stolen pod
service-account token and the ordinary activity around it. Every event carries a `label`, so a rule run
over the file shows both what it catches and what it fires on that it should not. The Kubernetes rules in
[`general/sigma/cloud/kubernetes/`](../../../general/sigma/cloud/kubernetes) and the two correlations in
[`behaviors/sigma/correlations/`](../../../behaviors/sigma/correlations) that came from this intrusion are
checked against it.

```bash
python3 lab/datasets/kubernetes-stolen-service-account/replay.py       # hits per rule, split by label
python3 lab/datasets/kubernetes-stolen-service-account/replay.py -v    # and the first five events each rule matched
```

`replay.py` flattens each event to the dotted field names the rules use, runs every Kubernetes Sigma rule in
the repository through the CI evaluator in [`tests/sigma/run_tests.py`](../../../tests/sigma/run_tests.py), and
evaluates the `value_count` correlations over a sliding window per group.

## The cluster

A k3s v1.31 cluster running a deliberately over-permissioned workload and the kind of controllers a real
cluster runs, so the benign side is busy and looks like an attacker in places:

- a **web** Deployment (3 replicas) whose service account `shop/web` is bound to a ClusterRole that can read
  secrets, pods, namespaces and service accounts cluster-wide and create pods, exec, tokens and bindings — far
  more than it needs. This is the account the operator steals;
- a **CI deployer** (`ci/deployer`) that runs every minute: it checks its own rights, reads and writes the
  secrets of the `shop` namespace, rolls the Deployment and execs a smoke test into a pod. It reads secrets and
  execs into pods, like the attacker, but only ever in its own namespace;
- **Argo CD** reconciling a guestbook Application, and the **external-secrets** operator syncing secrets from a
  store every 30 seconds — controllers that read secrets and watch across the cluster;
- the Kubernetes controllers, scheduler and kubelet.

## What happened

An operator who has landed in a `shop/web` pod reads the mounted service-account token and drives it, first with
`kubectl`, then with raw `curl` against the API, then again slowly by hand. They:

- enumerated what the token could do (`kubectl auth can-i --list`, a SelfSubjectRulesReview);
- read the `shop` namespace's secrets, the `default` namespace's `payments-key`, and listed secrets in
  `kube-system` and cluster-wide — reaching into namespaces the workload never touches;
- minted a token for the `kube-system/coredns` service account (TokenRequest);
- exec'd into a sibling pod;
- created a privileged pod with `hostPID`, `hostNetwork` and the node root mounted at `/host`;
- bound their own service account to `cluster-admin` with a new ClusterRoleBinding;
- and, while probing, were refused (403) on nodes, cluster roles and deleting a secret.

The benign CI deployer, Argo CD and external-secrets ran throughout.

## Labels

| `label` | Events | What it is |
|---|---:|---|
| `platform` | 1,257 | The API server, controllers, scheduler, kubelet, Argo CD and external-secrets |
| `ci` | 234 | The CI deployer: rights checks, secret reads and writes, deployment rollouts and a smoke-test exec, all in `shop` |
| `workload` | 54 | The web pods reading their own ConfigMap every 30s — the same `shop/web` identity the attacker stole |
| `attacker` | 52 | The operator driving the stolen token: 42 `kubectl` calls and 10 raw `curl` calls, 5 of them refused |

The attacker and the benign `workload` share the identity `system:serviceaccount:shop:web`; they are told apart
by what they do, not by who they are.

## Replay result

```
rule                                                                        hits  by label
general/sigma/cloud/kubernetes/k8s_cluster_admin_binding_created.yml           1  {'attacker': 1}
general/sigma/cloud/kubernetes/k8s_forbidden_response.yml                      5  {'attacker': 5}
general/sigma/cloud/kubernetes/k8s_pod_exec_by_serviceaccount.yml             22  {'ci': 18, 'attacker': 4}
general/sigma/cloud/kubernetes/k8s_privileged_or_host_pod_created.yml          1  {'attacker': 1}
general/sigma/cloud/kubernetes/k8s_sa_permission_enumeration.yml               3  {'attacker': 3}
general/sigma/cloud/kubernetes/k8s_secret_accessed_by_serviceaccount.yml      64  {'ci': 27, 'platform': 26, 'attacker': 11}
general/sigma/cloud/kubernetes/k8s_serviceaccount_token_minted.yml             4  {'attacker': 4}

correlation                                                                groups  labels in firing windows
behaviors/sigma/correlations/k8s_forbidden_sweep.yml                            1  {'attacker': 3}
behaviors/sigma/correlations/k8s_secret_access_across_namespaces.yml            1  {'attacker': 2}
```

Five of the single-event rules fire on the attacker and nothing else. Two are deliberately broad base events for
the correlations: `k8s_secret_accessed_by_serviceaccount` fires on every account that reads a secret (the CI
deployer, Argo CD and the attacker), and the across-namespaces correlation then picks out the one account that
reaches into several namespaces. `k8s_pod_exec_by_serviceaccount` fires on the CI deployer as well as the
attacker — exec is what a deploy pipeline does too, so the rule says so in its false positives and asks you to
allowlist CI. Both correlations fire on the attacker only.

## How it was recorded and anonymised

The cluster ran with an audit policy at `Request` level for pod, binding and token writes and `Metadata` for
everything else. The attacker, CI, Argo CD and external-secrets activity are real API traffic; the attacker was
driven by `kubectl` and `curl` with the pod's own mounted token.

Each event is cut to the fields the rules use (verb, user, objectRef, responseStatus, userAgent, sourceIPs, the
authorization decision, and the parts of a pod, binding or token request the rules read). Request and response
bodies are otherwise dropped — at `Request` level the audit log never holds a secret's value, and the only secret
payload in the cluster was the literal `lab-only-value`. Pod-name suffixes, node and credential UIDs and source
addresses are rewritten to stable synthetic values; the user agent keeps the client name without its version.

Not covered: this is one cluster over a short window, the attacker used `kubectl` and `curl` rather than a
dedicated Kubernetes attack tool, and the audit policy records writes in full but reads at metadata level.
