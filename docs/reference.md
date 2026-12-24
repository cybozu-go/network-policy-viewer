Command reference
=================

This document describes the `npv` commands and `cilium-agent-proxy`. For installation, see the [README](../README.md#installation).

- [Common concepts](#common-concepts)
  - [Cilium concepts](#cilium-concepts)
  - [Selecting pods](#selecting-pods)
  - [Grouping results](#grouping-results)
  - [Reading the rule table](#reading-the-rule-table)
  - [Recognizing default deny](#recognizing-default-deny)
  - [Filtering by CIDR](#filtering-by-cidr)
  - [Global flags](#global-flags)
  - [Errors and exit status](#errors-and-exit-status)
- [Commands](#commands)
  - [npv inspect](#npv-inspect)
  - [npv reach](#npv-reach)
  - [npv list](#npv-list)
  - [npv lookup](#npv-lookup)
  - [npv summary](#npv-summary)
  - [npv subject](#npv-subject)
  - [npv id tree](#npv-id-tree)
  - [npv manifest generate](#npv-manifest-generate)
  - [npv manifest range](#npv-manifest-range)
  - [npv dump](#npv-dump)
  - [npv agent node](#npv-agent-node)
  - [npv agent pod](#npv-agent-pod)
  - [npv completion](#npv-completion)
- [cilium-agent-proxy](#cilium-agent-proxy)

The examples assume that any proxy settings you need are given by [environment variables](#global-flags).

## Common concepts

### Cilium concepts

`npv` shows how Cilium enforces policies, so its output uses Cilium's terms. The links lead to the Cilium documentation.

| Term | In short |
|-|-|
| [Identity][] | Pods with the same security-relevant labels share one identity. Rules apply to identities, not to individual pods |
| [CIDR identity][] | An identity for a range of external addresses. Its number is local to a node, so the same range can have another number on another node |
| [Reserved identity][] | A fixed identity for a special peer, such as `host` or `world` |
| [Policy map][] | The rules that Cilium has programmed for a pod on its node. One policy can create many rules |
| [Default deny][] | Once a policy selects a pod, traffic in the direction of that policy is dropped unless a rule allows it |
| [Deny policy][] | A policy that blocks traffic. It takes precedence over policies that allow the same traffic |

### Selecting pods

`inspect`, `list`, `lookup`, `summary` and `subject` work on one pod or on many.

To select **one pod**, give its name and namespace. `-n` is required in this case.

```bash
npv inspect -n test self-5c5485fdc4-m8dn9
```

To select **many pods**, omit the pod name and use these flags:

| Flag | Selects |
|-|-|
| `-n`, `--namespace NAMESPACE` | Pods in a namespace |
| `-N`, `--namespace-selector SELECTOR` | Pods in the namespaces that match a [label selector][] |
| `-A`, `--all-namespaces` | Pods in all namespaces |
| `--node NODE` | Pods on a node, in all namespaces |
| `-l`, `--selector SELECTOR` | Pods that match a label selector. Can be combined with any flag above |

- Only one of `-n`, `-N`, `-A` and `--node` can be used at a time.
- Without any of them, `npv` selects pods in the `default` namespace. The namespace in your kubeconfig is not used.
- Pods that use the host network and pods that are not running are skipped.
- A pod name cannot be combined with `-N`, `-A`, `--node` or `-l`.

[`npv subject`](#npv-subject) shows which pods a set of flags selects.

### Grouping results

When many pods are selected, `inspect`, `list`, `lookup` and `subject` can merge their results with `-g` (`--group`):

| Value | Result |
|-|-|
| `pod`, `p` (default) | One set of rows for each pod |
| `ns`, `n` | One set of rows for each namespace |
| `all`, `a` | One set of rows for all selected pods |

Identical rows in a group are merged into one, and their traffic counters are added up. The `SUBJECT` column shows the pod or namespace that a row belongs to. It is omitted when there is only one possible subject.

### Reading the rule table

`inspect` and `reach` print one row for each rule in the policy map of a pod.

| Column | Meaning |
|-|-|
| `POLICY` | `Allow` or `Deny` |
| `DIRECTION` | `Ingress` (to the pod) or `Egress` (from the pod) |
| `IDENTITY` | Identity of the peer |
| `NAMESPACE` | Namespace of the peer, or `-` if the peer is not a pod |
| `EXAMPLE-ENDPOINT` | The peer. See below |
| `PROTOCOL`, `PORT` | Protocol and destination port, or `ANY` |
| `BYTES`, `REQUESTS` | Bytes and packets that matched the rule |
| `AVERAGE` | Average bytes per packet |

`EXAMPLE-ENDPOINT` takes one of these forms:

| Form | Peer |
|-|-|
| Pod name | All pods with this identity. The name is one of them, chosen at random, so it can change each time |
| `cidr:10.140.0.0/24` | Addresses outside the cluster. `+` adds a range and `-` excludes one |
| `reserved:unknown` | Any peer. In a policy map, identity 0 matches every peer |
| `reserved:host` and others | A reserved identity |

Some details to be aware of:

- When rows for the same CIDR are merged from nodes that use different identities, `IDENTITY` shows `2`, the identity for `world`.
- Cilium keeps the traffic counters in a map of limited size and may discard old ones. A count of 0 means that no traffic is currently recorded, not that there has never been any.

### Recognizing default deny

`npv` shows only the rules that exist, and default deny is not a rule. If traffic matches no row, it is dropped, but no row tells you so.

A pod without default deny has an `Allow` rule for `reserved:unknown` with `ANY` protocol and port, which means that everything is allowed. This pod has no policies, so it has that rule in both directions:

```console
$ npv inspect -n default
SUBJECT                 | POLICY DIRECTION | IDENTITY NAMESPACE EXAMPLE-ENDPOINT | PROTOCOL PORT |   BYTES REQUESTS AVERAGE
ubuntu-6c89bf68fb-h8dl8 | Allow  Ingress   | 1        -         reserved:host    | ANY      ANY  |       0        0     0.0
ubuntu-6c89bf68fb-h8dl8 | Allow  Ingress   | 0        -         reserved:unknown | ANY      ANY  |       0        0     0.0
ubuntu-6c89bf68fb-h8dl8 | Allow  Egress    | 0        -         reserved:unknown | ANY      ANY  | 1824803    12218   149.4
```

With default deny, that rule is missing unless a policy allows everything. This pod accepts traffic only from its host and cannot send anything:

```console
$ npv inspect -n test-l3 l3-ingress-implicit-deny-all-f9d5768f7-srwmh
POLICY DIRECTION | IDENTITY NAMESPACE EXAMPLE-ENDPOINT | PROTOCOL PORT | BYTES REQUESTS AVERAGE
Allow  Ingress   | 1        -         reserved:host    | ANY      ANY  |     0        0     0.0
```

### Filtering by CIDR

`inspect` and `reach` have flags that take a CIDR expression, which is a comma-separated list of CIDRs. `!` excludes a CIDR. Quote the expression, because shells treat `!` specially.

```bash
npv inspect -n test self-5c5485fdc4-m8dn9 --with-cidrs '10.0.0.0/8,!10.140.0.0/16'
```

- At least one CIDR must be given without `!`.
- A single address needs a prefix length, as in `1.1.1.1/32`.
- A rule is shown if any part of its CIDR is in the range you specify.
- Rules that apply to any peer or to the whole `world` are also shown, because they affect external addresses too.

The `private` and `public` variants of the flags are shorthand for these expressions. They cover IPv4 only.

| Variant | Expression |
|-|-|
| `private` | `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16` |
| `public` | `0.0.0.0/0,!10.0.0.0/8,!172.16.0.0/12,!192.168.0.0/16` |

`--mask-cidrs` hides the addresses of external peers, which may be sensitive. Use it when you share the result with others. Each CIDR is replaced with one of the categories below, its identity is replaced with `2` (`world`), and rows that become identical are merged. Pod names and namespaces are not hidden.

| Category | Meaning |
|-|-|
| `cidr:private` | Contains only private IPv4 addresses |
| `cidr:public` | Contains only public IPv4 addresses |
| `cidr:unknown` | Contains both |

### Global flags

All commands accept these flags. Each one can also be set by an environment variable, and a flag takes precedence over the variable. Other flags cannot be set by environment variables.

| Flag | Environment variable | Default | Description |
|-|-|-|-|
| `-o`, `--output` | `NPV_OUTPUT` | `simple` | Output format: `simple` or `json` |
| `--no-headers` | `NPV_NO_HEADERS` | `false` | Omit the header row |
| `-u`, `--units` | `NPV_UNITS` | `false` | Show `BYTES` and `REQUESTS` with units (powers of 1024) |
| `-j`, `--jobs` | `NPV_JOBS` | `4` | Number of parallel queries. Each node handles one query at a time |
| `--proxy-namespace` | `NPV_PROXY_NAMESPACE` | `cilium-agent-proxy` | Namespace of the proxy pods |
| `--proxy-selector` | `NPV_PROXY_SELECTOR` | `app.kubernetes.io/name=cilium-agent-proxy` | Label selector of the proxy pods |
| `--proxy-port` | `NPV_PROXY_PORT` | `8080`, or `8443` with TLS | Port of the proxy |
| `--proxy-tls` | `NPV_PROXY_TLS` | `false` | Connect to the proxy with HTTPS |
| `--proxy-tls-server-name` | `NPV_PROXY_TLS_SERVER_NAME` | | Server name to verify. Required with `--proxy-tls` |
| `--proxy-tls-ca-file` | `NPV_PROXY_TLS_CA_FILE` | System CA certificates | CA certificate file to verify the proxy |
| `--proxy-tls-insecure-skip-verify` | `NPV_PROXY_TLS_INSECURE_SKIP_VERIFY` | `false` | Do not verify the proxy's certificate |

The other `--proxy-tls-*` flags can be used only with `--proxy-tls`.

`-o json` works with `inspect`, `reach`, `list`, `lookup`, `summary` and `manifest range`. Other commands, and `-m` (`--manifests`), always use their own format.

`npv` has no flags to choose a cluster. It uses the file in the `KUBECONFIG` environment variable, then the service account if it runs in a pod, and then `~/.kube/config`. It always uses the [current context][].

### Errors and exit status

`npv` exits with status 1 if a command fails.

However, if `inspect`, `list` or `summary` cannot get the information of a pod, they print a warning to the standard error, leave the pod out of the result, and exit with status 0. In scripts, also check the standard error to make sure that the result is complete.

```console
$ npv summary -n test
Warning: failed to send HTTP request: Get "http://10.244.1.155:8080/version": dial tcp 10.244.1.155:8080: connect: connection refused
Warning: failed to send HTTP request: Get "http://10.244.2.72:8080/version": dial tcp 10.244.2.72:8080: connect: connection refused
NAMESPACE NAME INGRESS-ALLOW INGRESS-DENY EGRESS-ALLOW EGRESS-DENY
```

## Commands

`inspect`, `reach`, `list`, `summary` and `dump` connect to `cilium-agent-proxy`. The other commands need only the Kubernetes API.

### npv inspect

Shows the rules in the policy maps of pods.

```
npv inspect [POD] [flags]
```

| Flag | Description |
|-|-|
| `--ingress`, `--egress` | Show only rules in this direction |
| `--allowed`, `--denied` | Show only `Allow` or `Deny` rules |
| `--active`, `--inactive` | Show only rules with or without recorded traffic |
| `--with-cidrs EXPRESSION` | Show only rules that affect [these CIDRs](#filtering-by-cidr) |
| `--with-private-cidrs`, `--with-public-cidrs` | Show only rules that affect private or public CIDRs |
| `--mask-cidrs` | Hide external addresses by replacing CIDRs with [categories](#filtering-by-cidr) |
| `-g`, `--group` | [Group results](#grouping-results) |
| `-n`, `-N`, `-A`, `--node`, `-l` | [Select pods](#selecting-pods) |

Show the rules that have carried traffic:

```console
$ npv inspect -n test self-5c5485fdc4-m8dn9 --active
POLICY DIRECTION | IDENTITY NAMESPACE EXAMPLE-ENDPOINT                               | PROTOCOL PORT | BYTES REQUESTS AVERAGE
Allow  Egress    | 16777225 -         cidr:1.1.1.1/32                                | UDP      53   |    93        1    93.0
Allow  Egress    | 32889    test-l3   l3-ingress-explicit-allow-all-7f95ddf945-qnmbv | ANY      ANY  |   483        6    80.5
Allow  Egress    | 62875    test-l4   l4-ingress-explicit-allow-tcp-bfd957d68-spm65  | TCP      8000 |   483        6    80.5
```

Show the rules that affect a range of external addresses. The second rule covers `10.120.0.0/16` except `10.120.0.0/24`:

```console
$ npv inspect -n test self-5c5485fdc4-m8dn9 --with-cidrs '10.0.0.0/8,!10.140.0.0/16'
POLICY DIRECTION | IDENTITY NAMESPACE EXAMPLE-ENDPOINT   | PROTOCOL PORT | BYTES REQUESTS AVERAGE
Allow  Ingress   | 16777219 -         cidr:10.100.0.0/16 | ANY      ANY  |     0        0     0.0
Allow  Ingress   | 16777222 -         cidr:10.120.0.0/16 | ANY      ANY  |     0        0     0.0
                 |                        -10.120.0.0/24 |               |
```

Show the rules of many pods:

```console
$ npv inspect -n test-l3 -l test=l3-ingress-explicit-allow-all
SUBJECT                                        | POLICY DIRECTION | IDENTITY NAMESPACE EXAMPLE-ENDPOINT      | PROTOCOL PORT | BYTES REQUESTS AVERAGE
l3-ingress-explicit-allow-all-7f95ddf945-fqr85 | Allow  Ingress   | 1        -         reserved:host         | ANY      ANY  |     0        0     0.0
l3-ingress-explicit-allow-all-7f95ddf945-fqr85 | Allow  Ingress   | 10234    test      self-5c5485fdc4-m8dn9 | ANY      ANY  |   966       12    80.5
l3-ingress-explicit-allow-all-7f95ddf945-qnmbv | Allow  Ingress   | 1        -         reserved:host         | ANY      ANY  |     0        0     0.0
l3-ingress-explicit-allow-all-7f95ddf945-qnmbv | Allow  Ingress   | 10234    test      self-5c5485fdc4-m8dn9 | ANY      ANY  |     0        0     0.0
```

With `-o json`, each rule looks like this:

```json
{
  "subject": "self-5c5485fdc4-m8dn9",
  "node": "kind-worker",
  "policy": "Allow",
  "direction": "Egress",
  "namespace": "test-l4",
  "example_endpoint": "l4-ingress-explicit-allow-tcp-bfd957d68-spm65",
  "identity": 62875,
  "wildcard_protocol": false,
  "wildcard_port": false,
  "protocol": 6,
  "port": 8000,
  "bytes": 483,
  "requests": 6
}
```

- `protocol` is an [IP protocol number][protocol], such as 6 for TCP, 17 for UDP and 132 for SCTP.
- For `ANY`, `protocol` or `port` is 0 and `wildcard_protocol` or `wildcard_port` is `true`.
- `node` is empty if the row was merged from pods on different nodes.

### npv reach

Shows the rules that apply to traffic from a source to a destination.

```
npv reach --from NAMESPACE/POD --to NAMESPACE/POD
npv reach --from NAMESPACE/POD --to-cidrs EXPRESSION
npv reach --from-cidrs EXPRESSION --to NAMESPACE/POD
```

| Flag | Description |
|-|-|
| `--from NAMESPACE/POD` | Source pod |
| `--from-cidrs EXPRESSION` | Source [CIDRs](#filtering-by-cidr) |
| `--from-private-cidrs`, `--from-public-cidrs` | Use private or public CIDRs as the source |
| `--to NAMESPACE/POD` | Destination pod |
| `--to-cidrs EXPRESSION` | Destination [CIDRs](#filtering-by-cidr) |
| `--to-private-cidrs`, `--to-public-cidrs` | Use private or public CIDRs as the destination |
| `--mask-cidrs` | Hide external addresses by replacing CIDRs with [categories](#filtering-by-cidr) |

At least one side must be a pod. If you specify both a pod and CIDRs for the same side, the pod is used.

Between two pods, the sender's egress rules and the receiver's ingress rules must **both** allow the traffic. In this example the sender allows it, but the receiver denies it:

```console
$ npv reach --from test/self-5c5485fdc4-m8dn9 --to test-l3/l3-ingress-explicit-deny-all-79f8d8d8fd-wcmzw
ROLE     DIRECTION POLICY | IDENTITY NAMESPACE EXAMPLE-ENDPOINT                              | PROTOCOL PORT | BYTES REQUESTS AVERAGE
Sender   Egress    Allow  | 6901     test-l3   l3-ingress-explicit-deny-all-79f8d8d8fd-wcmzw | ANY      ANY  |     0        0     0.0
Receiver Ingress   Deny   | 10234    test      self-5c5485fdc4-q7jjx                         | ANY      ANY  |     0        0     0.0
```

If a pod's side has no rows, that pod drops the traffic by [default deny](#recognizing-default-deny). Here the receiver has no rule for the sender:

```console
$ npv reach --from test/self-5c5485fdc4-m8dn9 --to test-l3/l3-ingress-implicit-deny-all-f9d5768f7-srwmh
ROLE   DIRECTION POLICY | IDENTITY NAMESPACE EXAMPLE-ENDPOINT                             | PROTOCOL PORT | BYTES REQUESTS AVERAGE
Sender Egress    Allow  | 25092    test-l3   l3-ingress-implicit-deny-all-f9d5768f7-srwmh | ANY      ANY  |     0        0     0.0
```

A row can name another pod with the same identity as the one you specified. The counters include the traffic of all pods with that identity.

Check the traffic from a pod to external addresses:

```console
$ npv reach --from test/self-5c5485fdc4-m8dn9 --to-cidrs 8.8.0.0/16
ROLE   DIRECTION POLICY | IDENTITY NAMESPACE EXAMPLE-ENDPOINT | PROTOCOL PORT | BYTES REQUESTS AVERAGE
Sender Egress    Deny   | 16777224 -         cidr:8.8.4.4/32  | TCP      53   |     0        0     0.0
Sender Egress    Deny   | 16777224 -         cidr:8.8.4.4/32  | UDP      53   |     0        0     0.0
Sender Egress    Deny   | 16777224 -         cidr:8.8.4.4/32  | SCTP     53   |     0        0     0.0
Sender Egress    Allow  | 16777223 -         cidr:8.8.8.8/32  | TCP      53   |     0        0     0.0
Sender Egress    Allow  | 16777223 -         cidr:8.8.8.8/32  | UDP      53   |     0        0     0.0
Sender Egress    Allow  | 16777223 -         cidr:8.8.8.8/32  | SCTP     53   |     0        0     0.0
```

With `-o json`, each rule has the same fields as in [`npv inspect`](#npv-inspect), and `role`, which is `Sender` or `Receiver`.

### npv list

Lists the policies that are applied to pods.

```
npv list [POD] [flags]
```

| Flag | Description |
|-|-|
| `--ingress`, `--egress` | Show only policies in this direction |
| `-m`, `--manifests` | Print the policy manifests |
| `-g`, `--group` | [Group results](#grouping-results) |
| `-n`, `-N`, `-A`, `--node`, `-l` | [Select pods](#selecting-pods) |

```console
$ npv list -n test-l3 l3-ingress-explicit-deny-all-79f8d8d8fd-wcmzw
DIRECTION | KIND                           NAMESPACE NAME
Egress    | CiliumClusterwideNetworkPolicy -         l3-baseline
Egress    | CiliumClusterwideNetworkPolicy -         l3-baseline-specs
Ingress   | CiliumClusterwideNetworkPolicy -         l3-baseline
Ingress   | CiliumClusterwideNetworkPolicy -         l3-baseline-specs
Ingress   | CiliumNetworkPolicy            test-l3   l3-ingress-explicit-deny-all
Ingress   | CiliumNetworkPolicy            test-l3   l3-ingress-explicit-deny-all-specs
```

`-m` prints the manifests as YAML, without the status and the metadata that the server adds. Each policy is printed once, even if it applies to many pods, and `-g` is ignored.

With `-o json`, each policy has `subject`, `direction`, `kind`, `namespace` and `name`. `namespace` is `-` for a [CiliumClusterwideNetworkPolicy][].

### npv lookup

Lists the policies that refer to pods, either by selecting them or by naming them as a peer.

```
npv lookup [POD] [flags]
```

| Flag | Description |
|-|-|
| `-m`, `--manifests` | Print the policy manifests |
| `-g`, `--group` | [Group results](#grouping-results) |
| `-n`, `-N`, `-A`, `--node`, `-l` | [Select pods](#selecting-pods) |

`list` and `lookup` answer different questions:

| | `npv list` | `npv lookup` |
|-|-|-|
| Finds | Policies applied to the pod | Policies applied to the pod, and policies of other pods that name it as a peer |
| Reads | The Cilium agent, so it shows what is in effect | The policies in the Kubernetes API |
| Useful for | Finding out why a pod's traffic is allowed or denied | Finding what may be affected when you change or remove the pod |

For the same pod as in the previous section, `lookup` also finds the `l3-self` policies in the `test` namespace. They select other pods and allow them to connect to this one:

```console
$ npv lookup -n test-l3 l3-ingress-explicit-deny-all-79f8d8d8fd-wcmzw
KIND                           NAMESPACE NAME
CiliumClusterwideNetworkPolicy -         l3-baseline
CiliumClusterwideNetworkPolicy -         l3-baseline-specs
CiliumNetworkPolicy            test      l3-self
CiliumNetworkPolicy            test      l3-self-specs
CiliumNetworkPolicy            test-l3   l3-ingress-explicit-deny-all
CiliumNetworkPolicy            test-l3   l3-ingress-explicit-deny-all-specs
```

`lookup` does not find these policies:

- Kubernetes [NetworkPolicy][] resources. It reads only CiliumNetworkPolicy and CiliumClusterwideNetworkPolicy.
- Policies that name the pod as a peer in a way other than [`fromEndpoints` or `toEndpoints`][endpoints], such as by [`fromEntities`][entities].

With `-o json`, each policy has `subject`, `kind`, `namespace` and `name`.

### npv summary

Shows the number of rules in the policy map of each pod.

```
npv summary [POD] [flags]
```

| Flag | Description |
|-|-|
| `-n`, `-N`, `-A`, `--node`, `-l` | [Select pods](#selecting-pods) |

```console
$ npv summary -N group=test
NAMESPACE NAME                                           INGRESS-ALLOW INGRESS-DENY EGRESS-ALLOW EGRESS-DENY
test      self-5c5485fdc4-m8dn9                          5             1            19           8
test      self-5c5485fdc4-q7jjx                          5             1            19           8
test-l3   l3-egress-explicit-deny-all-6765d54f4-blqs4    1             0            0            0
test-l3   l3-egress-implicit-deny-all-7b58969c7-pf8rh    1             0            0            0
test-l3   l3-ingress-explicit-allow-all-7f95ddf945-fqr85 2             0            0            0
(some rows omitted)
```

These are the numbers of rules in the policy map, not the numbers of policies.

With `-o json`, each pod has `namespace`, `name`, `ingress_allow`, `ingress_deny`, `egress_allow` and `egress_deny`.

### npv subject

Lists the pods, or groups of pods, that a set of flags selects. Use it to check the flags before you run another command.

```
npv subject [POD] [flags]
```

| Flag | Description |
|-|-|
| `-g`, `--group` | [Group results](#grouping-results) |
| `-n`, `-N`, `-A`, `--node`, `-l` | [Select pods](#selecting-pods) |

```console
$ npv subject -n test-l3 -l test=l3-ingress-explicit-allow-all
l3-ingress-explicit-allow-all-7f95ddf945-fqr85
l3-ingress-explicit-allow-all-7f95ddf945-qnmbv

$ npv subject -N group=test -g ns
test
test-l3
test-l4
```

### npv id tree

Shows how labels divide pods into Cilium identities. Use it to find labels that create more identities than necessary. To exclude such labels, see [Limiting Identity-Relevant Labels][] in the Cilium documentation.

```
npv id tree [flags]
```

| Flag | Description |
|-|-|
| `-n`, `-N`, `-A` | Select identities by [namespace](#selecting-pods) |
| `-l`, `--selector` | Select identities by label |

`--node` is accepted but does not filter the result.

```console
$ npv id tree -n test-l3
k8s:io.cilium.k8s.policy.cluster: default
k8s:io.kubernetes.pod.namespace: test-l3
k8s:group: test
k8s:io.cilium.k8s.namespace.labels.group: test
k8s:io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name: test-l3
k8s:io.cilium.k8s.policy.serviceaccount: default
k8s:test
├── l3-egress-explicit-deny-all
│   └── [Pod] l3-egress-explicit-deny-all-6765d54f4-blqs4
├── l3-egress-implicit-deny-all
│   └── [Pod] l3-egress-implicit-deny-all-7b58969c7-pf8rh
├── l3-ingress-explicit-allow-all
│   ├── [Pod] l3-ingress-explicit-allow-all-7f95ddf945-fqr85
│   └── [Pod] l3-ingress-explicit-allow-all-7f95ddf945-qnmbv
├── l3-ingress-explicit-deny-all
│   └── [Pod] l3-ingress-explicit-deny-all-79f8d8d8fd-wcmzw
└── l3-ingress-implicit-deny-all
    └── [Pod] l3-ingress-implicit-deny-all-f9d5768f7-srwmh
```

A label with one value is shown on one line. A label with many values splits the tree, with a branch for each value. `(null)` means that the label is not set. A branch without pods is an identity that no pod currently uses.

### npv manifest generate

Prints a [CiliumNetworkPolicy][] that allows or denies traffic between a pair of pods. It does not apply the policy.

```
npv manifest generate {--egress|--ingress} {--allow|--deny} --from NAMESPACE/POD --to NAMESPACE/POD [--name NAME]
```

| Flag | Description |
|-|-|
| `--from NAMESPACE/POD` | Source pod |
| `--to NAMESPACE/POD` | Destination pod |
| `--egress`, `--ingress` | Create a rule for the source pod's egress, or for the destination pod's ingress |
| `--allow`, `--deny` | Allow or deny the traffic |
| `--name NAME` | Name of the policy. The default is made from the options and identities, such as `egress-allow-10234-32889` |

```console
$ npv manifest generate --ingress --deny --name deny-from-self --from test/self-5c5485fdc4-m8dn9 --to test-l3/l3-ingress-explicit-allow-all-7f95ddf945-fqr85
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: deny-from-self
  namespace: test-l3
spec:
  endpointSelector:
    matchLabels:
      k8s:group: test
      k8s:io.cilium.k8s.namespace.labels.group: test
      k8s:io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name: test-l3
      k8s:io.cilium.k8s.policy.cluster: default
      k8s:io.cilium.k8s.policy.serviceaccount: default
      k8s:io.kubernetes.pod.namespace: test-l3
      k8s:test: l3-ingress-explicit-allow-all
  ingressDeny:
  - fromEndpoints:
    - matchLabels:
        k8s:group: test
        k8s:io.cilium.k8s.namespace.labels.group: test
        k8s:io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name: test
        k8s:io.cilium.k8s.policy.cluster: default
        k8s:io.cilium.k8s.policy.serviceaccount: default
        k8s:io.kubernetes.pod.namespace: test
        k8s:test: self
```

Before you apply the policy:

- The policy uses all labels of the identities and covers all protocols and ports. Remove labels or add ports as necessary.
- The policy affects all pods with the same identities as the ones you specified. List them with [`npv manifest range`](#npv-manifest-range).
- If this is the first policy for a pod in that direction, it turns on default deny, and all other traffic in that direction is dropped. This also happens with `--deny`.

### npv manifest range

Lists the pods with the same identities as the pair of pods. These are the pods that a policy from [`npv manifest generate`](#npv-manifest-generate) affects.

```
npv manifest range --from NAMESPACE/POD --to NAMESPACE/POD
```

```console
$ npv manifest range --from test/self-5c5485fdc4-m8dn9 --to test-l3/l3-ingress-explicit-allow-all-7f95ddf945-fqr85
PART NAMESPACE NAME
From test      self-5c5485fdc4-m8dn9
From test      self-5c5485fdc4-q7jjx
To   test-l3   l3-ingress-explicit-allow-all-7f95ddf945-fqr85
To   test-l3   l3-ingress-explicit-allow-all-7f95ddf945-qnmbv
```

With `-o json`, each pod has `part`, `namespace` and `name`.

### npv dump

Prints everything that the Cilium agent knows about a pod's endpoint, as JSON. The output is the response of the agent's `/v1/endpoint/{id}` [API][], so its format depends on the Cilium version.

```
npv dump -n NAMESPACE POD
```

```console
$ npv dump -n test self-5c5485fdc4-m8dn9
{
  "id": 2931,
  "spec": {
    "label-configuration": {},
    "options": {
      "ConntrackAccounting": "Disabled",
(the rest is omitted)
```

### npv agent node

Prints the name of the Cilium agent pod on a node.

```
npv agent node NODE
```

```console
$ npv agent node kind-worker
cilium-tbnpd
```

The agent must be in the `kube-system` namespace and have the label `k8s-app=cilium`.

### npv agent pod

Prints the name of the Cilium agent pod on the node where a pod runs. You can then run commands in the agent with `kubectl exec`.

```
npv agent pod -n NAMESPACE POD
```

```console
$ npv agent pod -n test self-5c5485fdc4-m8dn9
cilium-tbnpd
```

The requirements for the agent are the same as for [`npv agent node`](#npv-agent-node).

### npv completion

Prints a completion script for `bash`, `zsh`, `fish` or `powershell`.

```bash
. <(npv completion bash)
```

Besides commands and flags, it completes the names of namespaces, nodes and pods. To see how to install the script permanently, run `npv completion SHELL --help`.

## cilium-agent-proxy

`cilium-agent-proxy` runs on each node as a DaemonSet and answers requests from `npv`. For a manifest, see the [README](../README.md#1-deploy-cilium-agent-proxy).

| Flag | Description |
|-|-|
| `--tls-cert-file FILE` | TLS certificate file |
| `--tls-private-key-file FILE` | TLS private key file |

With both flags, the proxy serves HTTPS on port 8443. With neither, it serves HTTP on port 8080. The ports cannot be changed.

The proxy reloads the certificate files every 10 minutes. If that fails, it logs an error and keeps using the current certificate. v0.11.0 and earlier read the files only at startup, so restart the proxy pods after you renew the certificate.

The proxy serves these read-only endpoints:

| Path | Response |
|-|-|
| `/v1/endpoint/{id}` | Details of an endpoint, from the Cilium agent |
| `/policy/{id}` | Policy map of an endpoint |
| `/cidr-identities` | Identities on the node that represent CIDRs |
| `/version` | Version of the Cilium agent |

The proxy does not authenticate clients. See the [note in the README](../README.md#1-deploy-cilium-agent-proxy).

[API]: https://docs.cilium.io/en/stable/api/
[CIDR identity]: https://docs.cilium.io/en/stable/internals/security-identities/#cidr-based-identity
[CiliumClusterwideNetworkPolicy]: https://docs.cilium.io/en/stable/network/kubernetes/policy/#ciliumclusterwidenetworkpolicy
[CiliumNetworkPolicy]: https://docs.cilium.io/en/stable/network/kubernetes/policy/#ciliumnetworkpolicy
[current context]: https://kubernetes.io/docs/concepts/configuration/organize-cluster-access-kubeconfig/
[Default deny]: https://docs.cilium.io/en/stable/security/policy/intro/#endpoint-default-policy
[Deny policy]: https://docs.cilium.io/en/stable/security/policy/deny/
[endpoints]: https://docs.cilium.io/en/stable/security/policy/layer3/#endpoints-based
[entities]: https://docs.cilium.io/en/stable/security/policy/layer3/#entities-based
[Identity]: https://docs.cilium.io/en/stable/gettingstarted/terminology/#identity
[label selector]: https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/#label-selectors
[Limiting Identity-Relevant Labels]: https://docs.cilium.io/en/stable/operations/performance/scalability/identity-relevant-labels/
[NetworkPolicy]: https://kubernetes.io/docs/concepts/services-networking/network-policies/
[Policy map]: https://docs.cilium.io/en/stable/network/ebpf/maps/
[protocol]: https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml
[Reserved identity]: https://docs.cilium.io/en/stable/gettingstarted/terminology/#special-identities
