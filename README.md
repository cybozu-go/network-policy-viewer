[![CI](https://github.com/cybozu-go/network-policy-viewer/actions/workflows/ci.yaml/badge.svg)](https://github.com/cybozu-go/network-policy-viewer/actions/workflows/ci.yaml)
[![PkgGoDev](https://pkg.go.dev/badge/github.com/cybozu-go/network-policy-viewer?tab=overview)](https://pkg.go.dev/github.com/cybozu-go/network-policy-viewer?tab=overview)

Network Policy Viewer
=====================

Network Policy Viewer is a command-line tool, `npv`, that shows which network policies are in effect on the pods of a [Cilium][] cluster.

`npv` reads the policy maps that Cilium has actually programmed on each node, not just the policy manifests. It shows what each pod can send and receive, which rules have carried traffic, and which policies are applied to each pod.

```console
$ npv inspect -n test self-5c5485fdc4-m8dn9
POLICY DIRECTION | IDENTITY NAMESPACE EXAMPLE-ENDPOINT                               | PROTOCOL PORT | BYTES REQUESTS AVERAGE
Deny   Ingress   | 16777226 -         cidr:192.168.100.0/24                          | TCP      8080 |     0        0     0.0
Deny   Egress    | 42134    test-l3   l3-egress-explicit-deny-all-6765d54f4-blqs4    | ANY      ANY  |     0        0     0.0
Allow  Ingress   | 1        -         reserved:host                                  | ANY      ANY  |     0        0     0.0
Allow  Egress    | 16777225 -         cidr:1.1.1.1/32                                | UDP      53   |    93        1    93.0
Allow  Egress    | 32889    test-l3   l3-ingress-explicit-allow-all-7f95ddf945-fqr85 | ANY      ANY  |   483        6    80.5
Allow  Egress    | 62875    test-l4   l4-ingress-explicit-allow-tcp-bfd957d68-spm65  | TCP      8000 |   483        6    80.5
(some rows omitted)
```

**Project Status**: Active development

> [!WARNING]
> The results of `npv` may be incorrect or incomplete. Do not rely on them alone when you make decisions about security or change network policies. You are responsible for all outcomes of using this tool.

## Features

| To find out | Use |
|-|-|
| What a pod can send and receive, and how much traffic each rule has carried | [`npv inspect`](docs/reference.md#npv-inspect) |
| Whether one pod can reach another pod or a CIDR | [`npv reach`](docs/reference.md#npv-reach) |
| Which policies are applied to a pod | [`npv list`](docs/reference.md#npv-list) |
| Which policies select a pod or name it as a peer | [`npv lookup`](docs/reference.md#npv-lookup) |
| How many allow and deny rules each pod has | [`npv summary`](docs/reference.md#npv-summary) |
| How pods are grouped into [Cilium identities][] | [`npv id tree`](docs/reference.md#npv-id-tree) |

`npv` can also [generate a policy](docs/reference.md#npv-manifest-generate) (a [CiliumNetworkPolicy][]) for a pair of pods and [list the pods it would affect](docs/reference.md#npv-manifest-range). `npv` never changes the cluster.

## How it works

There are two components:

- **`npv`** is the command you run. It reads pods, policies and identities from the Kubernetes API.
- **`cilium-agent-proxy`** is a DaemonSet that gives `npv` read-only access to part of the Cilium agent's API and to the BPF policy maps on each node.

![npv reads the Kubernetes API and connects to cilium-agent-proxy, which reads cilium-agent and the BPF maps on each node](docs/architecture.drawio.svg)

`npv` connects directly to the **pod IP address** of the proxy on the target pod's node. You therefore need to run `npv` somewhere that can reach pod IP addresses, such as in a pod.

## Compatibility

Use an `npv` version built for your cluster's Cilium version, and the same version of `cilium-agent-proxy`.

| Network Policy Viewer | Cilium |
|-|-|
| v0.11.0 | 1.18 |
| v0.9.0 - v0.10.1 | 1.17 |

If the versions differ, `npv` prints a warning and continues, but the result may be incorrect.

## Installation

### 1. Deploy cilium-agent-proxy

Apply this manifest, setting the image tag to the version you want to use. Image tags have no `v` prefix.

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: cilium-agent-proxy
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  namespace: cilium-agent-proxy
  name: cilium-agent-proxy
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: cilium-agent-proxy
  template:
    metadata:
      labels:
        app.kubernetes.io/name: cilium-agent-proxy
    spec:
      securityContext:
        fsGroup: 0
      containers:
        - image: ghcr.io/cybozu-go/cilium-agent-proxy:0.11.0
          name: proxy
          volumeMounts:
            - name: cilium-socket
              mountPath: /var/run/cilium
            - name: bpf
              mountPath: /sys/fs/bpf
          securityContext:
            capabilities:
              add:
                - BPF
              drop:
                - ALL
      tolerations:
        - operator: Exists
      volumes:
        - name: cilium-socket
          hostPath:
            path: /var/run/cilium
        - name: bpf
          hostPath:
            path: /sys/fs/bpf
            type: DirectoryOrCreate
```

> [!IMPORTANT]
> `cilium-agent-proxy` does not authenticate its clients. Anyone who can connect to it can read the policies, identities and endpoint details of the node. Use a network policy to allow connections only from the pods that run `npv`. TLS encrypts the connection and lets `npv` verify the proxy, but it does not restrict who can connect.

### 2. Enable TLS (optional)

By default, the proxy serves plain HTTP on port 8080. To serve HTTPS on port 8443 instead, mount a certificate and pass it to the proxy:

```yaml
      containers:
        - name: proxy
          args:
            - --tls-cert-file=/tls/tls.crt
            - --tls-private-key-file=/tls/tls.key
          volumeMounts:
            - name: proxy-tls
              mountPath: /tls
              readOnly: true
      volumes:
        - name: proxy-tls
          secret:
            secretName: cilium-agent-proxy-tls
```

Then tell `npv` to use TLS. The server name must match a DNS name in the certificate.

```bash
export NPV_PROXY_TLS=true
export NPV_PROXY_TLS_CA_FILE=/etc/cluster-ca/ca.crt
export NPV_PROXY_TLS_SERVER_NAME=cilium-agent-proxy
```

[e2e/testdata](e2e/testdata/) has a complete example that issues the certificate with [cert-manager][] and distributes the CA certificate with [trust-manager][].

### 3. Install npv

Download the Linux (amd64) binary from the [releases][] page:

```bash
VERSION=v0.11.0
curl -fsSL "https://github.com/cybozu-go/network-policy-viewer/releases/download/${VERSION}/npv_${VERSION}_amd64.tar.gz" | tar -xz npv
```

To build it from source instead, run `make build`, which creates `bin/npv`.

`npv` uses the current context of your kubeconfig, or the service account when it runs in a pod. It needs these permissions:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: npv
rules:
  - apiGroups:
      - ""
    resources:
      - namespaces
      - nodes
      - pods
    verbs:
      - get
      - list
  - apiGroups:
      - cilium.io
    resources:
      - ciliumendpoints
      - ciliumidentities
      - ciliumnetworkpolicies
      - ciliumclusterwidenetworkpolicies
      - ciliumcidrgroups
    verbs:
      - get
      - list
```

## Quick start

```bash
# Show the rules of a pod
npv inspect -n NAMESPACE POD

# Show only the rules that have carried traffic, with human-readable units
npv inspect -n NAMESPACE POD --active -u

# Check the traffic between two pods, on both the sending and receiving side
npv reach --from NAMESPACE/POD --to NAMESPACE/POD

# List the policies applied to a pod, or print their manifests
npv list -n NAMESPACE POD
npv list -n NAMESPACE POD -m

# Count the rules of every pod in the cluster
npv summary -A
```

If traffic is blocked and no `Deny` rule explains it, see [Recognizing default deny](docs/reference.md#recognizing-default-deny).

To enable completion of flags, namespaces and pod names in bash:

```bash
. <(npv completion bash)
```

## Development

The end-to-end tests run on a [kind][] cluster. You need Docker, Go and [aqua][], which installs the other tools.

```bash
make setup download-cilium-cli     # Install tools and get cilium-dbg for the proxy image
make -C e2e start                  # Create a cluster with Cilium and cilium-agent-proxy
make -C e2e install-test-pod       # Deploy test pods and policies
make -C e2e install-policy-viewer  # Build npv and copy it into a pod
make -C e2e test                   # Run the tests
make -C e2e pilot                  # Open a shell where you can try npv
make -C e2e stop                   # Delete the cluster
```

## Documentation

- [Command reference](docs/reference.md)
- [Release procedure](docs/release.md)

[aqua]: https://aquaproj.github.io/
[cert-manager]: https://cert-manager.io/docs/
[Cilium]: https://cilium.io/
[Cilium identities]: https://docs.cilium.io/en/stable/gettingstarted/terminology/#identity
[CiliumNetworkPolicy]: https://docs.cilium.io/en/stable/network/kubernetes/policy/#ciliumnetworkpolicy
[kind]: https://kind.sigs.k8s.io/
[releases]: https://github.com/cybozu-go/network-policy-viewer/releases
[trust-manager]: https://cert-manager.io/docs/trust/trust-manager/
