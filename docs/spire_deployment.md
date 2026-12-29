# SPIRE Deployment for Ferrum Edge

This guide is for operators standing up SPIFFE-based workload identity for a
production Ferrum Edge mesh deployment. Ferrum is an **identity consumer**, not
a SPIFFE control plane: it delegates SVID issuance and trust-bundle
distribution to a separately operated [SPIRE](https://spiffe.io/docs/latest/spire-about/spire-concepts/)
installation, then watches the local SPIRE Agent's Workload API socket (or, for
the gateway-to-mesh transport, mounted SVID files) to pick up rotated
credentials.

Everything Ferrum needs from SPIRE is well-defined and small:

- An X.509-SVID for the workload (mesh sidecar, ambient node-agent / waypoint,
  egress gateway, or north-south gateway).
- The trust bundle for the local trust domain.
- Optionally, federated trust bundles for cross-cluster mTLS verification.

This document describes how to wire that up, what Ferrum does when SPIRE is
unavailable, and the operational signals to alert on.

## Table of Contents

1. [Why SPIRE for production](#why-spire-for-production)
2. [Topology options](#topology-options)
3. [Step-by-step install](#step-by-step-install)
4. [Ferrum configuration](#ferrum-configuration)
5. [SVID rotation cadence](#svid-rotation-cadence)
6. [Multi-cluster federation](#multi-cluster-federation)
7. [Failure recovery runbook](#failure-recovery-runbook)
8. [Pre-prod checklist](#pre-prod-checklist)

## Why SPIRE for production

[SPIFFE](https://spiffe.io/docs/latest/spiffe-about/overview/) is the open
specification for workload identity. A SPIFFE ID like
`spiffe://cluster.local/ns/payments/sa/checkout` names a workload independently
of its IP, hostname, or session — every SVID (SPIFFE Verifiable Identity
Document) is bound to that ID via an X.509 URI SAN or a JWT `sub` claim.
[SPIRE](https://spiffe.io/docs/latest/spire-about/) is the reference
implementation: a control-plane Server that signs SVIDs after a workload has
been *attested* (proven by a per-platform plugin to be the workload claiming
that ID), plus per-node Agents that expose a local
[Workload API](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md)
Unix-domain socket so workloads can fetch their identity without storing
long-lived secrets.

Ferrum supports two CA backends selected by [`FERRUM_MESH_CA_BACKEND`](configuration.md):

| Backend | Use it for | What it does |
|---|---|---|
| `internal` | **Development, single-process tests, demos.** Ferrum generates a throwaway self-signed root at startup (`bootstrap_dev_root`) and self-issues SVIDs from it. | Gated behind `FERRUM_MESH_CA_BOOTSTRAP_DEV=true` and refused under `FERRUM_MESH_PRODUCTION_MODE=true`. The root key and certificate exist only in that process's memory. They are never read from or written to disk, so every restart mints a **new** root, and two `internal` processes never share trust and cannot mTLS each other. There is no operator-supplied root and no rotation beyond the restart that replaces it. For a multi-process local mesh use [file-based SVIDs](mesh.md#file-based-svids-two-process-local-mesh). |
| `spire` (aliases `spire_agent`, `spire-agent`) | **Production.** | Delegates issuance and rotation to a separately-operated SPIRE Agent over its Workload API UDS. Ferrum never sees a CA private key. |

Production deployments should always use `spire`. The wired mesh runtime path
is `start_spire_agent_mesh_svid_source` in
[`src/modes/mesh/mod.rs`](../src/modes/mesh/mod.rs), backed by the long-lived
[`workload_api::fetch_loop`](../src/identity/workload_api/fetch_loop.rs). It
opens the streaming `FetchX509SVID` RPC against the agent socket and
continuously refreshes a lock-free `ArcSwap` snapshot of the current SVID and
trust bundles. All identity reads (TLS resolvers, backend-pool key derivation)
come from that snapshot. `SpireAgentCa` in `src/identity/ca/spire.rs` remains a
library CA implementation and is not constructed by the production mesh
runtime. When a caller does construct it, its X.509 stream is the same
`workload_api::fetch_loop` with the `spire_agent` metrics source, so its
CA-health and rotation-failure telemetry match the mesh runtime's.

For the **gateway-to-mesh** path (a north-south `database`/`file`/`dp`-mode
gateway that originates HBONE traffic into the mesh), Ferrum reads SVID
material from mounted files instead of the Workload API. See
[Step 4. Ferrum configuration](#ferrum-configuration) for the file paths and
SPIFFE ID derivation.

## Topology options

### Single-cluster SPIRE

The default and simplest option. One SPIRE Server (highly available behind a
Service in `spire-system` or similar) plus a SPIRE Agent DaemonSet running on
every node that needs to host Ferrum workloads.

```
              +---------------------+
              |  SPIRE Server (HA)  |   <-- attests Agents, signs Agent SVIDs,
              +----------+----------+        signs workload SVIDs at Agent request
                         |
            +------------+------------+
            |                         |
     +------+------+           +------+------+
     | SPIRE Agent |  (node 1) | SPIRE Agent | (node 2)
     +------+------+           +------+------+
            |  (UDS)                   |  (UDS)
     +------+------+           +------+------+
     | Ferrum pod  |           | Ferrum pod  |   <-- reads /run/spire/sockets/agent.sock
     +-------------+           +-------------+
```

Each cluster gets one trust domain (for example `cluster.local`,
`production.example.com`, or `us-east-1.prod`). Pick a trust domain name that
is stable, unique across all clusters you may ever federate, and matches
whatever you set for [`FERRUM_INJECTOR_TRUST_DOMAIN`](configuration.md) (default
`cluster.local`) so injected sidecars derive matching SPIFFE IDs.

### Multi-cluster federated SPIRE

Each cluster runs its own SPIRE Server + Agent DaemonSet under its own trust
domain. Trust bundles are exchanged so workloads in cluster A can verify peer
SVIDs from cluster B during cross-cluster mTLS.

Ferrum consumes federated bundles two ways:

1. **CP-pushed via mesh slice**: the control plane delivers
   `MeshSlice.trust_bundles` (a `TrustBundleSet` carrying `local` plus a
   `federated: Vec<TrustBundle>`) to data planes. Each entry in `federated`
   names its `trust_domain` and the X.509/JWT authorities for that remote
   cluster. This is the bootstrap path.
2. **Pull-based federation poller** ([`src/modes/mesh/federation.rs`](../src/modes/mesh/federation.rs)):
   a background task hits each `RemoteCluster.federation_endpoint` over HTTPS
   on [`FERRUM_MESH_FEDERATION_POLL_INTERVAL_SECONDS`](configuration.md)
   (default 300s) and overlays the fetched bundle onto `TrustBundleSet.federated`
   without a CP push. Endpoints can serve either the native Ferrum
   `TrustBundle` JSON shape or the SPIFFE Trust Domain and Bundle JWKS profile
   (`{"keys": [{"use": "x509-svid", "x5c": [...]}], "spiffe_refresh_hint": 60}`)
   that SPIRE Server exposes at `/.well-known/spiffe`.

See [Multi-cluster federation](#multi-cluster-federation) below for the full
wiring.

```
   trust domain: us.example.com                  trust domain: eu.example.com
   +----------------------+                       +----------------------+
   | SPIRE Server (us)    |  <-- federation -->   | SPIRE Server (eu)    |
   +----------+-----------+   bundle exchange     +----------+-----------+
              |                                              |
   +----------+-----------+                       +----------+-----------+
   | SPIRE Agent + Ferrum |                       | SPIRE Agent + Ferrum |
   +----------------------+                       +----------------------+
                  \                              /
                   \--- HBONE / mTLS (peer SVID verified -+
                                      against federated   |
                                      bundle pulled by    |
                                      Ferrum's poller)   <+
```

## Step-by-step install

### 1. Choose a trust domain

- **One trust domain per cluster.** Federation breaks if two clusters share a
  trust domain — peer SVID verification cannot tell same-named identities in
  different clusters apart.
- Use a DNS-style name (`cluster.local`, `eu-west-1.prod.example.com`) that
  matches what Ferrum's injector derives. Ferrum's injector builds SPIFFE IDs
  as `spiffe://{trust_domain}/ns/{namespace}/sa/{serviceaccount}`
  ([`docs/mesh.md` SPIFFE ID derivation](mesh.md)).
- If you anticipate federation, write the trust-domain name into your
  cluster-naming standard so you do not need to re-issue every SVID later.

### 2. Install SPIRE Server

Do **not** fork or vendor SPIRE. Install the upstream chart that the SPIFFE
community publishes:

- Helm chart: [`spiffe/spire`](https://artifacthub.io/packages/helm/spiffe/spire)
  (the `spire` umbrella chart includes Server, Agent, and the SPIFFE CSI driver).
- Reference docs:
  [SPIRE quick start for Kubernetes](https://spiffe.io/docs/latest/try/getting-started-k8s/),
  [SPIRE Helm chart](https://github.com/spiffe/helm-charts-hardened).

A minimal `values.yaml` override for production, written against the
`spiffe/spire` chart **0.31.1** and its `spiffe/spire-crds` **0.6.1** CRDs. The
chart's keys are camelCase; snake_case spellings such as `ca_key_type` are
silently ignored and leave the chart defaults (`rsa-2048`, 4h X.509-SVIDs, 1h
JWT-SVIDs) in place:

```yaml
global:
  spire:
    clusterName: prod-us-east-1
    trustDomain: us-east-1.prod.example.com   # match what Ferrum will use
    recommendations:
      enabled: true                            # turn on production defaults
    namespaces:
      create: true                             # creates spire-server and spire-system

spire-server:
  caKeyType: ec-p256
  caTTL: 24h                                   # CA cert lifetime
  defaultX509SvidTTL: 1h                       # workload SVID lifetime
  defaultJwtSvidTTL: 5m
  caSubject:                                   # required with recommendations.enabled
    country: US
    organization: Example Corp
    commonName: us-east-1.prod.example.com
  controllerManager:
    enabled: true                              # CRD-driven registration
    className: ferrum-spire                    # ClusterSPIFFEIDs below set the same className

spire-agent:
  socketPath: /run/spire/sockets/agent.sock    # Ferrum's default
  workloadAttestors:
    k8s:
      enabled: true                            # required for Ferrum pod attestation

spiffe-csi-driver:
  agentSocketPath: /run/spire/sockets/agent.sock   # keep the CSI driver on the same socket
```

`recommendations.enabled` makes the chart require `spire-server.caSubject`
(`country`, `organization`, `commonName`); without it `helm template` fails
with `caSubject.country must be set`. The chart's own default agent socket is
`/run/spire/agent-sockets/spire-agent.sock`, for the agent and the SPIFFE CSI
driver alike. This example moves both to `/run/spire/sockets/agent.sock`,
Ferrum's `FERRUM_MESH_SPIRE_AGENT_SOCKET` default and the path the ferrum-mesh
chart's `ambient.spire` values assume. If you change `spire-agent.socketPath`,
change `spiffe-csi-driver.agentSocketPath` with it, or CSI-mounted workloads
(Ferrum included) see no socket. The controller manager only acts on
`ClusterSPIFFEID`s whose `className` matches its own (`watchClassless`
defaults to `false`), so every `ClusterSPIFFEID` below sets
`className: ferrum-spire`.

With `recommendations.enabled` the chart places the SPIRE Server (StatefulSet
`spire-server`, pod `spire-server-0`) in the `spire-server` namespace and the
Agent and CSI driver in `spire-system`. It does not create those namespaces
unless `global.spire.namespaces.create` is `true`, and then it owns them, so
install the releases into a separate management namespace rather than into
`spire-server` itself:

```bash
helm upgrade --install spire-crds spire-crds \
  --repo https://spiffe.github.io/helm-charts-hardened/ --version 0.6.1 \
  -n spire-mgmt --create-namespace
helm upgrade --install spire spire \
  --repo https://spiffe.github.io/helm-charts-hardened/ --version 0.31.1 \
  -n spire-mgmt -f values.yaml
```

The chart also installs its own default `ClusterSPIFFEID`
(`controllerManager.identities.clusterSPIFFEIDs.default`, `fallback: true`).
It issues the same `spiffe://<trust-domain>/ns/<namespace>/sa/<serviceaccount>`
ID to every pod outside the SPIRE namespaces that no other `ClusterSPIFFEID`
matches, with the server's default TTL and no federation. The Ferrum entries
below take precedence for the pods they select. To issue SVIDs only to the
workloads you register explicitly, set
`spire-server.controllerManager.identities.clusterSPIFFEIDs.default.enabled: false`.

Neither entry reaches a pod in a namespace the controller manager ignores:
`spire-server.controllerManager.ignoreNamespaces` defaults to `kube-system`,
`kube-public`, `local-path-storage`, `openshift-.*` and `ibm-.*` (regular
expressions). A Ferrum workload in one of those namespaces (for example an
OpenShift router namespace) gets no SVID from any `ClusterSPIFFEID` and its mesh
startup fails on the missing identity. Run Ferrum outside them, or override the
list (it replaces the default, so keep the entries you still want ignored).

Pin the chart version. CRDs in the controller-manager change between minor
releases; mixing chart versions across clusters in a federation is the easiest
way to get a "looks installed but doesn't issue" failure mode.

### 3. Install SPIRE Agent DaemonSet

The SPIRE Agent is bundled in the same chart (`spire-agent` sub-chart). It must
run on every node where a Ferrum workload (mesh sidecar, ambient node-agent,
waypoint, gateway, egress gateway) will be scheduled.

The Agent exposes the Workload API socket at the path you set above
(`/run/spire/sockets/agent.sock` in the example; the chart's own default is
`/run/spire/agent-sockets/spire-agent.sock`). Pods reach it via a `hostPath` mount or the
[SPIFFE CSI driver](https://github.com/spiffe/spiffe-csi); the CSI approach is
preferred because it avoids granting `hostPath` to every Ferrum pod.

### 4. Register Ferrum workloads

A registration entry tells SPIRE "this attested workload should be issued
SVIDs for this SPIFFE ID". You write one entry per workload-shaped thing
(per ServiceAccount, typically).

#### 4a. North-south gateway entry (one per gateway deployment)

```yaml
apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterSPIFFEID
metadata:
  name: ferrum-gateway
spec:
  spiffeIDTemplate: spiffe://{{ .TrustDomain }}/ns/{{ .PodMeta.Namespace }}/sa/{{ .PodSpec.ServiceAccountName }}
  podSelector:
    matchLabels:
      app.kubernetes.io/name: ferrum-edge
      ferrum.io/role: gateway
  workloadSelectorTemplates:
    - "k8s:ns:{{ .PodMeta.Namespace }}"
    - "k8s:sa:{{ .PodSpec.ServiceAccountName }}"
  className: ferrum-spire                  # must match controllerManager.className
  ttl: 1h                                  # X.509-SVID lifetime
  federatesWith: []                        # add federated trust domains here
```

`ttl` caps the X.509-SVID lifetime and `jwtTtl` the JWT-SVID lifetime on the
`ClusterSPIFFEID` CRD (`spire-crds` 0.6.1). There is no `x509SVIDTTL` field on
`ClusterSPIFFEID` (that spelling belongs to `ClusterStaticEntry` and the
`entry create -x509SVIDTTL` CLI flag), and the API
server rejects it as an unknown field. Without a matching `className` the
controller manager ignores the entry. With the chart's default fallback entry
enabled the pods then still receive the same SPIFFE ID, but from the fallback,
without this entry's `ttl` or `federatesWith`; with the fallback disabled they
receive no SVID. Check which entry issued an SVID with `spire-server entry show`
before relying on these settings.

For one-off gateways (no controller-manager), the equivalent CLI is:

```bash
kubectl exec -n spire-server spire-server-0 -- \
  spire-server entry create \
    -spiffeID    spiffe://us-east-1.prod.example.com/ns/gateway/sa/ferrum-edge \
    -parentID    spiffe://us-east-1.prod.example.com/spire/agent/k8s_psat/prod-us-east-1/<agent-node-uuid> \
    -selector    k8s:ns:gateway \
    -selector    k8s:sa:ferrum-edge \
    -x509SVIDTTL 3600
```

#### 4b. Mesh workload entry (per ServiceAccount)

Use a `ClusterSPIFFEID` keyed by namespace + ServiceAccount, scoped by
namespace selector. One entry covers every pod that runs as that SA:

```yaml
apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterSPIFFEID
metadata:
  name: ferrum-mesh-workloads
spec:
  spiffeIDTemplate: spiffe://{{ .TrustDomain }}/ns/{{ .PodMeta.Namespace }}/sa/{{ .PodSpec.ServiceAccountName }}
  podSelector:
    matchExpressions:
      - key: ferrum.io/mesh
        operator: In
        values: ["enabled"]
  namespaceSelector:
    matchExpressions:
      - key: kubernetes.io/metadata.name
        operator: NotIn
        values: [kube-system, kube-public, kube-node-lease, spire-system, spire-server, spire-mgmt]
  workloadSelectorTemplates:
    - "k8s:ns:{{ .PodMeta.Namespace }}"
    - "k8s:sa:{{ .PodSpec.ServiceAccountName }}"
  className: ferrum-spire
  ttl: 1h
```

The Ferrum injector accepts two opt-in markers
([`docs/mesh.md` injector section](mesh.md)): the `ferrum.io/inject=true`
*annotation* and the `ferrum.io/mesh=enabled` *label*. SPIRE's
`ClusterSPIFFEID` `podSelector.matchExpressions` matches Kubernetes labels
only — so the registration entry MUST key off the label, not the annotation.
Operators that drive injection exclusively via the annotation should also
stamp `ferrum.io/mesh: enabled` (or some other agreed label) on the same
pods so SPIRE can pick them up. Alternatively, broaden `podSelector` to
match an `app.kubernetes.io/part-of` or per-ServiceAccount label that you
already set on workload pods.

#### 4c. Verify issuance

The default published Ferrum images (and the `-ebpf` variant) are distroless.
They contain the Ferrum binaries only: no shell, no `ls`/`stat`/`curl`, and no
`spire-agent` CLI. The tools-capable `-ebpf-tools` variant adds a shell and
networking tools, but it does not include `spire-agent` either. So
`kubectl exec ... spire-agent api fetch` inside a Ferrum container cannot work.
Verify issuance on the SPIRE side, then through Ferrum's own diagnostics on the
target pod:

```bash
# 1. The registration entry exists (runs in the SPIRE Server image, which ships its CLI)
kubectl exec -n spire-server spire-server-0 -- \
  spire-server entry show -spiffeID spiffe://us-east-1.prod.example.com/ns/gateway/sa/ferrum-edge

# 2. The target mesh pod received its SVID. Ferrum's admin listener binds
#    loopback by default, and kubectl port-forward reaches the pod's loopback.
kubectl port-forward -n <namespace> pod/<ferrum-pod> 9000:<admin-port> &
curl -fsS -H "Authorization: Bearer $FERRUM_ADMIN_JWT" http://127.0.0.1:9000/metrics \
  | grep -E 'ferrum_mesh_(cert_expiry_seconds|ca_health)'
```

These are the signals that prove the **target workload** was attested:

- **Mesh pods** (`FERRUM_MESH_CA_BACKEND=spire`, with **no**
  `FERRUM_GATEWAY_SVID_*` material configured): Ferrum refuses to bind mesh
  listeners until the first SVID arrives from the agent, and exits after 30s
  without one (see
  [Mesh-mode pods](#mesh-mode-pods-sidecar-ambient-waypoint-egress)). Explicit
  `FERRUM_GATEWAY_SVID_*` material takes precedence and skips SPIRE issuance
  entirely, so a pod with that override can be Ready while the agent is
  unreachable. Readiness alone is therefore not the evidence. The evidence is
  `ferrum_mesh_cert_expiry_seconds{source="spire_agent"}` carrying the
  expected `spiffe_id` with a positive remaining lifetime, together with
  `ferrum_mesh_ca_health{ca_type="spire_agent"}` at `1`.
- **Gateway pods** (file SVIDs written by a helper): the helper container runs
  in the same pod under the same ServiceAccount, so its logs are the
  attestation evidence. Check them with `kubectl logs <ferrum-pod> -c <helper>`
  for successful fetch/renewal. On the Ferrum side, Ferrum refuses to start
  with incomplete or invalid SVID material, so a running gateway has installed
  a complete SVID. `GET /admin/tls/inventory` (operator/admin token, through
  the same port-forward) shows the URI SANs and validity window of what the
  configured **source files** currently hold. That is source metadata, not
  proof of what Ferrum is serving.

If the pod never becomes Ready and logs `failed to connect to Workload API
agent` or a first-SVID timeout, or the helper never writes files, the workload
is not being attested. Check that the ServiceAccount and namespace labels line
up with the `ClusterSPIFFEID` selectors and that the SPIRE Agent on that node is
healthy.

To run `spire-agent api fetch` by hand, run it from a container **inside the
target pod**: a debugging sidecar built from an image that actually contains
the `spire-agent` binary (such as the SPIRE Agent image), with the same agent
socket volume mounted. The SPIFFE Helper image does not ship the `spire-agent`
CLI, so it cannot run this command. The agent then attests that pod's own
namespace, ServiceAccount, and pod identity. A separate debug pod
receives the SVID for *its* own identity (or none), so its output proves nothing
about the Ferrum workload. Do not use it as issuance evidence.

## Ferrum configuration

### Mesh-mode pods (sidecar, ambient, waypoint, egress)

These consume the Workload API directly:

```bash
FERRUM_MODE=mesh
FERRUM_MESH_CA_BACKEND=spire
FERRUM_MESH_SPIRE_AGENT_SOCKET=/run/spire/sockets/agent.sock
FERRUM_MESH_WORKLOAD_SPIFFE_ID=spiffe://<trust-domain>/ns/<ns>/sa/<sa>   # required; the fetched SVID is pinned to it
```

SPIRE controls SVID lifetime through its registration-entry TTL (`ClusterSPIFFEID` `ttl` / `entry create -x509SVIDTTL`), server defaults, and issuance policy; `FERRUM_MESH_CERT_TTL_SECONDS` applies only to Ferrum's `internal` CA.

Mount the agent socket into the pod. Two equivalent options:

```yaml
# Option A: hostPath mount (simplest, requires hostPath PSP/PSA allowance)
volumes:
  - name: spire-agent-socket
    hostPath:
      path: /run/spire/sockets
      type: DirectoryOrCreate
volumeMounts:
  - name: spire-agent-socket
    mountPath: /run/spire/sockets
    readOnly: true

# Option B: SPIFFE CSI driver (preferred when available)
volumes:
  - name: spire-agent-socket
    csi:
      driver: csi.spiffe.io
      readOnly: true
volumeMounts:
  - name: spire-agent-socket
    mountPath: /run/spire/sockets
    readOnly: true
```

For the bundled ambient / NodeWaypoint Helm chart path, enable the managed
Workload API mount instead of hand-writing the volume:

```yaml
ambient:
  spire:
    enabled: true
    workloadSpiffeId: spiffe://cluster.local/ns/ferrum/sa/ferrum-mesh-ambient/node/$(FERRUM_K8S_NODE_NAME)
    socketHostPath: /run/spire/sockets
    socketMountPath: /run/spire/sockets
    socketFileName: agent.sock
    productionMode: true
```

When enabled, the chart renders the `spire-agent-socket` hostPath mount and
sets `FERRUM_MESH_CA_BACKEND=spire_agent` (an alias of `spire`),
`FERRUM_MESH_SPIRE_AGENT_SOCKET`, `FERRUM_MESH_WORKLOAD_SPIFFE_ID`, and
`FERRUM_MESH_PRODUCTION_MODE` for the ambient mesh proxy. Those env vars are
chart-managed in this mode; set the `ambient.spire` values instead of also
overriding them under `ambient.env`, including external-secret suffix forms
such as `_FILE`, `_VAULT`, `_AWS`, `_AZURE`, or `_GCP`.
For NodeWaypoint, `workloadSpiffeId` must include the chart-managed
`$(FERRUM_K8S_NODE_NAME)` downward-API token so every DaemonSet Pod receives a
distinct SPIFFE ID and downstream policy can pin the exact node waypoint peer.
The Kubernetes discovery path resolves that token from `spec.nodeName` when it
publishes `Workload.node_waypoint.spiffe_id`.
The ambient DaemonSet runs as the `ferrum-mesh-ambient` ServiceAccount, so SPIRE
registration entries select `k8s:sa:ferrum-mesh-ambient`, and the conventional
SPIFFE path segment is `sa/ferrum-mesh-ambient`.

The chart's east-west gateway has no managed mount. Set the variables above in
`eastWest.env` and add either volume with `eastWest.extraVolumes` and
`eastWest.extraVolumeMounts`; the
[chart README](../charts/ferrum-mesh/README.md#workload-identity) has an example.
It runs as the `ferrum-mesh-east-west` ServiceAccount.

The startup contract is implemented by `start_spire_agent_mesh_svid_source` in
[`src/modes/mesh/mod.rs`](../src/modes/mesh/mod.rs): Ferrum waits up to 30s for
the first matching SVID to arrive from the agent. If it does not arrive in
time, startup returns an error and refuses to bind mesh listeners without a
runtime identity. The deployment supervisor must restart or reschedule the
pod after the SPIRE Agent path recovers; Ferrum does not start in a degraded
identity state.

### North-south gateway pods (database / file / dp / cp modes)

The gateway reads its SVID from files that a SPIRE helper writes to disk.
Ferrum polls the files for atomic content changes once per second (see
`run_gateway_svid_source_rotation_loop` in
[`src/identity/svid_source_watch.rs`](../src/identity/svid_source_watch.rs)).

```bash
FERRUM_GATEWAY_SVID_CERT_PATH=/etc/ferrum/svid/gateway-chain.pem
FERRUM_GATEWAY_SVID_KEY_PATH=/etc/ferrum/svid/gateway-key.pem
FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH=/etc/ferrum/svid/trust-bundle.pem
# Fallback only when the leaf cert has no SPIFFE URI SAN:
# FERRUM_GATEWAY_SPIFFE_ID=spiffe://us-east-1.prod.example.com/ns/gateway/sa/ferrum-edge
```

Cert chain must be leaf-first PEM. Key must be unencrypted PKCS#8
(`BEGIN PRIVATE KEY`) — legacy `BEGIN RSA PRIVATE KEY` and
`BEGIN EC PRIVATE KEY` are rejected. Use the SPIFFE Helper sidecar
([github.com/spiffe/spiffe-helper](https://github.com/spiffe/spiffe-helper))
to write the agent-supplied SVID into these paths on rotation. The helper's
`add_intermediates_to_bundle = true` option is recommended so intermediates are
included in the trust bundle.

Alternative: a small init/sidecar container that runs `spire-agent api fetch
x509 -write /etc/ferrum/svid/` is simpler if you do not need long-running
helpers.

#### External-source SVIDs (secret manager, Kubernetes Secret, managed store)

The same three settings accept `_SOURCE` overrides, so a gateway can take its
SVID from a secret manager or a Kubernetes Secret instead of a mounted file:

```bash
FERRUM_GATEWAY_SVID_CERT_SOURCE=vault://secret/data/gateway/svid#cert
FERRUM_GATEWAY_SVID_KEY_SOURCE=vault://secret/data/gateway/svid#key
FERRUM_GATEWAY_SVID_TRUST_BUNDLE_SOURCE=vault://secret/data/gateway/svid#bundle
```

These are re-fetched automatically. Each source keeps its own cadence:
provider URIs (`vault://`, `aws://`, `azure://`, `gcp://`, `k8s://`, `acme://`,
`managed://`) are re-fetched every
[`FERRUM_SECRET_REFRESH_INTERVAL_SECONDS`](configuration.md) (default 300s)
unless the URI sets its own `?poll=` — for a 1h SVID TTL, `?poll=5m` or the
default 300s both refresh well inside the SPIFFE half-life rotation window.
File-backed sources stay on the 1s cadence above. A `k8s://` source uses the
same provider polling cadence; it does not register a separate Kubernetes
Secret watch.

Comparison is by configured source identity plus material byte fingerprint
(and stable kind/scheme); provider version metadata alone does not churn the
SVID slot or backend pools. A change to any one source reloads all
three together, so cert, key, and trust bundle never mix generations; a torn
update fails the key-match check and is refused. A refused reload or an
unreachable provider keeps the last known-good SVID and does not advance the
backend SVID generation.

**Inline PEM** (`-----BEGIN ...` supplied directly in the setting) is the one
static form: it is only re-read on a configuration reload, so rotating an
inline SVID triple requires updating the configured literal and reloading
configuration or restarting. Prefer a file or provider source for short-lived
SVIDs.

### JWT-SVIDs

Ferrum's current SPIRE Agent client only consumes **X.509-SVIDs** — see
[`fetch_x509_svid_stream` in `src/identity/workload_api/client.rs`](../src/identity/workload_api/client.rs)
which leaves `jwt_authorities: Vec::new()` on the bundle it returns. The
`jwks_auth` plugin used by mesh `RequestAuthentication` does its own JWKS fetch
via plugin HTTP, independent of SPIRE. There is therefore no JWT-SVID
registration entry you need to add for Ferrum, and the Server's `defaultJwtSvidTTL`
(`default_jwt_svid_ttl`) is irrelevant for Ferrum's identity consumption today.

When Ferrum itself exposes the in-process SPIFFE Workload API server
(`src/identity/workload_api/server.rs`), that surface can be served only on
`FERRUM_MESH_CA_BACKEND=internal`, where all three JWT RPCs (`FetchJWTSVID`,
`FetchJWTBundles`, `ValidateJWTSVID`) are implemented — see
[docs/mesh.md](mesh.md#workload-api-jwt-svid) for the exact contract.

**With `FERRUM_MESH_CA_BACKEND=spire`, serving a Workload API is refused
outright** ([#3617](https://github.com/ferrum-edge/ferrum-edge/issues/3617)).
`FERRUM_MESH_WORKLOAD_API_ENABLED=true` together with that backend **fails
startup**, with a diagnostic naming both settings.

This is a terminal capability boundary, not a deferral, and it covers the whole
surface rather than the JWT RPCs alone. A SPIRE agent issues only the **calling
process's own** attested identity, so Ferrum's `SpireAgentCa` fetches Ferrum's
agent SVID and refuses every other subject — while a Workload API server exists
precisely to issue for a *different*, locally attested downstream workload.
`FetchX509SVID` would ask that CA for an identity it cannot produce, and
`FetchJWTSVID` is authorized by SPIRE against the calling process too, so
proxying the agent's own mint RPC would return a token whose `sub` is Ferrum's
SPIFFE ID rather than the workload's. A silent identity substitution is strictly
worse for a relying party than a refusal, so Ferrum does not do it and must not
be changed to. Minting for a delegated subject requires SPIRE's delegated
identity / admin API: an explicitly authorized integration outside the Workload
API surface Ferrum consumes.

**X.509 consumption is a different capability, and it still works.** Under
`spire` the active mesh runtime consumes the agent's X.509 SVID and trust
bundles through its dedicated fetch loop, retains the last good identity across
reconnects, and publishes rotations to the live TLS slots. The reusable
`SpireAgentCa` / `WorkloadApiClient` adapter can decode a bounded
`FetchJWTBundles` stream when explicitly constructed, but mesh startup does not
construct that adapter or start its JWT stream, so SPIRE JWT authorities do not
back Ferrum validation. Consuming X.509 SVIDs is not issuance and does not make
a Workload API servable here.

Workloads that need SVID **mint** under a SPIRE deployment should call their
local SPIRE agent's Workload API directly (that is the socket SPIRE authorizes
them on), or use `FERRUM_MESH_CA_BACKEND=internal` with configured JWT signing
material — see [docs/mesh.md](mesh.md#jwt-signing-material-restart-and-ha) for
the signing-key, restart, and HA contract.

If you also issue JWT-SVIDs to non-Ferrum workloads in the same SPIRE
deployment, that is unaffected.

## SVID rotation cadence

The defaults are conservative and match SPIFFE community guidance:

| Material | SPIRE default TTL | SPIRE rotation trigger | Ferrum behavior |
|---|---|---|---|
| Agent SVID | 1h | Agent rotates at half-life (~30m) | Transparent to Ferrum — the Workload API stream continues across rotation |
| Workload X.509-SVID | 1h (configurable per entry) | Agent pushes a fresh SVID over the streaming `FetchX509SVID` RPC roughly halfway through the TTL | The production Workload API fetch loop publishes the new snapshot through `SvidFetchHandle`; reads are lock-free |
| Trust bundle | rotates with CA TTL (24h default) | Pushed in the same stream when it changes | Ferrum re-validates and stores; mTLS verifiers pick it up via the same `ArcSwap` |
| Gateway file SVID | matches the file producer (SPIFFE Helper TTL, typically 1h) | File producer writes new content | Ferrum's 1s file-fingerprint poll detects change → bundle reloaded → `backend_svid_rotation_tx` revision bumped → backend TLS configs drained, active HTTP health probes restarted, optional pool drain after [`FERRUM_MESH_SVID_ROTATION_DRAIN_SECONDS`](configuration.md) |
| Gateway provider SVID (`vault://`, `aws://`, `azure://`, `gcp://`, `k8s://`, `acme://`, `managed://`) | matches the issuing provider (often 1h or shorter) | Provider stores new material | Re-fetched every [`FERRUM_SECRET_REFRESH_INTERVAL_SECONDS`](configuration.md) (default 300s) or the source's `?poll=`; changed bytes take the identical reload path as the file SVID row |
| Gateway inline-PEM SVID | matches whatever produced the literal | Config change only | **Not auto-refreshed.** Update the configured literal and reload configuration or restart |

Gateway SVID material and the live-reload carve-out documented under "TLS
Rotation Model" in `.claude/rules/tls-security.md` are the TLS materials Ferrum
hot-reloads. Other TLS
files (frontend cert, frontend key, backend CA bundle outside the gateway SVID
flow) remain restart-required unless their own opt-in watcher is enabled.

### Monitoring

Ferrum exposes these mesh identity series on the Prometheus endpoint
([`src/plugins/mesh/prometheus_helpers.rs`](../src/plugins/mesh/prometheus_helpers.rs)):

| Metric | What it tracks |
|---|---|
| `ferrum_mesh_cert_expiry_seconds{spiffe_id,source}` | Seconds until the observed X.509-SVID expires. `source="spire_agent"` identifies the production SPIRE mesh path, `source="internal"` identifies Ferrum's internal CA, and `source="workload_api"` identifies generic Workload API fetch-loop consumers. File-based SVIDs are not recorded here; watch `ferrum_tls_cert_expiry_seconds{surface="gateway_svid"}` for them. |
| `ferrum_mesh_cert_rotation_failures_total{spiffe_id,source}` | Counter of failed SVID fetches or rotation attempts. |
| `ferrum_mesh_ca_health{ca_type}` | `1` healthy, `0` unhealthy. `ca_type="spire_agent"` flips to `0` on stream disconnect or fetch failure. |
| `ferrum_mesh_trust_bundle_version{trust_domain,source}` | Monotonic version incremented when the observed trust bundle roots change. |

The Helm chart's
[`PrometheusRule`](../charts/ferrum-mesh/templates/alerts-prometheusrule.yaml)
adds alerts on cert-expiring-soon, rotation failures, CA unhealthy, and
critical SVID expiry out of the box — see
[Alerting reference](#alerting-reference) below. The bundled Grafana dashboard
`charts/ferrum-mesh/dashboards/certificate-posture.json` renders all four
series with variable selectors.

## Multi-cluster federation

This uses the pull-based federation poller described under
[Topology options](#multi-cluster-federated-spire).

### 1. Choose distinct trust domains per cluster

Already covered in [Step 1](#1-choose-a-trust-domain). The names you choose
here flow into all of (a) SPIFFE IDs minted in each cluster, (b)
`MeshConfig.trustDomain` for each Ferrum mesh deployment, (c)
`MultiClusterConfig.remote_clusters[].trust_domain` entries that name the peer
clusters.

### 2. Expose each cluster's federation endpoint

The SPIRE Server can expose its trust bundle in the SPIFFE Trust Domain JWKS
profile. The Ferrum federation poller accepts both that format and Ferrum's
native `TrustBundle` JSON shape. Common deployment patterns:

- **SPIRE Server `federation.bundle_endpoint`** — built into SPIRE Server,
  serves the JWKS at the configured address. Documented in
  [SPIRE Federation](https://github.com/spiffe/spire/blob/main/doc/spire_server.md#federation-configuration).
- **Custom HTTPS endpoint** — a small ingress in front of SPIRE that exposes
  the trust bundle via `spire-server bundle list -format spiffe -output json`.

Both must be reachable from the *consuming* clusters' Ferrum pods over HTTPS.
At slice apply the poller drops an endpoint whose host is an IP literal in the
gateway's dangerous-range baseline (cloud metadata hosts such as
`169.254.169.254`, `100.100.100.200` and `fd20:ce::254`, link-local,
unspecified, broadcast, or multicast), for SSRF safety. Loopback IP literals are
deliberately accepted (local development and integration setups). Hostnames are
not screened at apply time; their resolved addresses face the backend egress
policy on every poll. See [mesh.md → Trust Federation](mesh.md#trust-federation).

### 3. Configure each Ferrum mesh deployment

Declare the remote clusters in `MultiClusterConfig.remote_clusters` (CP-pushed
config or native MeshSubscribe):

```yaml
multi_cluster:
  local_cluster: us-east-1
  remote_clusters:
    - name: eu-west-1
      trust_domain: eu-west-1.prod.example.com
      network: network-eu
      control_plane_url: https://cp.eu-west-1.internal:50051
      # Required for endpoint discovery: names this cluster's secret in
      # FERRUM_MESH_REMOTE_DISCOVERY_CREDENTIALS. Without it the cluster is not polled.
      discovery_credential_ref: eu-west-1
      federation_endpoint: https://spire-server.eu-west-1.example.com/.well-known/spiffe
```

Set the poller env knobs (defaults are usually fine):

```bash
FERRUM_MESH_FEDERATION_POLL_INTERVAL_SECONDS=300   # 5 min; 0 disables the poller
FERRUM_MESH_FEDERATION_POLL_TIMEOUT_SECONDS=30
# FERRUM_MESH_FEDERATION_FAIL_OPEN=false           # false blocks CP fallback until a bundle is polled; true allows bootstrap fallback
```

If your federation requires alias trust domains during a migration (for
example, two SPIRE servers transitionally issuing under both `legacy.example`
and `us-east-1.prod.example.com`), set:

```bash
FERRUM_MESH_TRUST_DOMAIN_ALIASES=legacy.example
```

The aliases and the local trust domain (`us-east-1.prod.example.com` here)
count as one for HBONE baggage `source.principal`: a waypoint or ztunnel in one
of them may assert identities of the other. `eu-west-1.prod.example.com` is
federated but not an alias, so its waypoints assert identities of their own
trust domain only. Do not list a trust domain that someone else issues for.

Aliases do not change peer-cert verification, which still needs a matching root
in the federated bundle set.

### 4. Verify

```bash
# JWT-auth admin endpoint exposing the cached federated bundles
curl -H "Authorization: Bearer $FERRUM_ADMIN_JWT" \
  https://ferrum-admin.us-east-1.internal:9443/mesh/federation
```

Expected: each declared remote cluster appears with a `bundle_age_seconds`
below your poll interval and a non-empty `x509_authorities` count.

Watch the Prometheus series:

- `ferrum_mesh_federation_last_success_timestamp_seconds{trust_domain="eu-west-1.prod.example.com"}` should advance every `FERRUM_MESH_FEDERATION_POLL_INTERVAL_SECONDS`.
- `ferrum_mesh_federation_bundle_age_seconds{trust_domain="..."}` should stay below `2 * FERRUM_MESH_FEDERATION_POLL_INTERVAL_SECONDS` under healthy operation.
- `ferrum_mesh_federation_poll_failures_total{trust_domain}` should stay flat.

End-to-end test: drive a request from a workload in cluster `us-east-1` to a
service in `eu-west-1` through HBONE; if the cross-cluster mTLS handshake
succeeds and `ferrum_mesh_mtls_handshake_failures_total` does not increment,
the federated bundle is being honored.

## Failure recovery runbook

### SPIRE Agent UDS unreachable

**Symptoms**: `ferrum_mesh_ca_health{ca_type="spire_agent"} == 0`,
`ferrum_mesh_cert_rotation_failures_total` increasing,
`"failed to connect to Workload API agent"`, `"Workload API stream RPC failed"`,
or `"SVID fetch stream error"` log lines. An agent that accepts the connection
and stays silent logs `"Workload API stream RPC failed"` with
`agent did not answer FetchX509SVID within 60s`.

**Ferrum behavior after startup**: the production
[`workload_api::fetch_loop`](../src/identity/workload_api/fetch_loop.rs) keeps
the last-good SVID snapshot serving for as long as the leaf certificate
remains valid, while it reconnects with exponential backoff (1s → 30s cap).
The health gauge stays at `0` during the outage and returns to `1` only after a
valid bundle is installed. Once the cached SVID expires and the agent is still
unreachable, new mTLS handshakes fail closed because there is no usable chain.
During initial startup, no last-good snapshot exists, so the 30-second timeout
described above aborts startup before mesh listeners bind.

**When a silent agent is noticed**: a Unix socket accepts connections even while
the process behind it is frozen, so Ferrum limits the waits after the connect.
The agent has 60 seconds to send its first message on a new stream; this leaves
room for workload attestation, which can take SPIRE 30 seconds. On an open
stream Ferrum sends an HTTP/2 keepalive ping every 330 seconds and waits 20
seconds for the answer. The interval is above the 5-minute minimum that SPIRE's
gRPC server accepts. An agent that freezes after it has delivered an SVID is
therefore reported within about 6 minutes. SPIRE replaces a 1-hour SVID after
about 30 minutes, so more than 20 minutes of its lifetime are left at that point.

**Recovery**:

1. Check the agent pod on the same node — `kubectl get pod -n spire-system -l app.kubernetes.io/name=agent --field-selector spec.nodeName=<node>`.
2. Check the socket mount of the Ferrum pod. The default and `-ebpf` images are distroless and have no `ls`, so inspect it from Kubernetes: `kubectl describe pod <ferrum-pod>` shows volume/CSI mount events and errors, and `kubectl get pod <ferrum-pod> -o jsonpath='{.spec.volumes}'` shows the `spire-agent-socket` source. A missing socket file surfaces in Ferrum's own logs as `failed to connect to Workload API agent`.
3. Verify the registration entry is still present — `spire-server entry show -spiffeID <ferrum-spiffe-id>`. If a recent SPIRE Server failover dropped the entry, recreate via your controller-manager `ClusterSPIFFEID` or CLI.
4. Watch `ferrum_mesh_ca_health` flip back to `1` once the stream re-establishes.

### Trust bundle rotation failure

**Symptoms (local CA)**: `ferrum_mesh_trust_bundle_version` is stale,
`ferrum_mesh_cert_rotation_failures_total{source="spire_agent"}` is
increasing.

**Symptoms (federated bundles)**: `ferrum_mesh_federation_bundle_age_seconds`
climbs past `2 * FERRUM_MESH_FEDERATION_POLL_INTERVAL_SECONDS`,
`ferrum_mesh_federation_poll_failures_total{trust_domain}` is
increasing.

**Impact**: cross-cluster mTLS continues to verify against the last-good
cached bundle until it is older than
[`FERRUM_MESH_FEDERATION_MAX_STALE_SECONDS`](configuration.md) (default 3600s);
after that the bundle is withdrawn and cross-cluster verification fails
closed. New peer SVIDs minted under a rotated *remote* CA will not validate
until the bundle refreshes. Same-cluster traffic is unaffected.

**Recovery**:

1. For local bundle staleness: chase the same SPIRE-Agent path as above —
   the Workload API stream delivers bundle updates inline with SVID updates.
2. For federated bundle staleness: check what Ferrum itself observed with
   `GET /mesh/federation` (see [Verify](#4-verify)) and the
   `ferrum_mesh_federation_poll_failures_total{trust_domain}` counter. The
   Ferrum image has no `curl`, and this check needs no workload identity. To
   test whether the remote endpoint is reachable at all from the consuming
   cluster, use a throwaway pod, for example
   `kubectl run -n <namespace> fed-check --rm -i --restart=Never --image=curlimages/curl:8.10.1 -- -fsS https://spire-server.eu-west-1.example.com/.well-known/spiffe`.
   Expect a JSON body containing `keys` or `x509_svid` material. A separate pod
   does not carry the Ferrum pod's labels, so NetworkPolicies that select
   Ferrum's pods may not apply to it. A success there does not prove the
   Ferrum pod can reach the endpoint. To test the Ferrum pod's own effective
   egress, attach an ephemeral debug container to it, which shares the pod's
   network namespace:
   `kubectl debug -n <namespace> <ferrum-pod> -it --image=curlimages/curl:8.10.1 -- curl -fsS https://spire-server.eu-west-1.example.com/.well-known/spiffe`.
3. If the endpoint is reachable but returns a malformed body, the poller logs
   a structured warning naming the offending field and rejects the bundle (the
   last-good snapshot stays in service).
4. Once the upstream is healthy, the next poll tick fetches the fresh bundle
   automatically.

### SVID expiration

**Symptoms**: `ferrum_mesh_cert_expiry_seconds{spiffe_id=<self>}` trending to
zero, `FerrumMeshSvidExpiringCritical` firing
([alert below](#alerting-reference)).

**Impact**: when the leaf SVID expires and no replacement has arrived, mTLS
handshakes for that identity start failing closed (rustls cannot present an
expired chain).

**Recovery**:

1. Check `ferrum_mesh_cert_rotation_failures_total` — if non-zero, the agent
   stream is unhealthy (run the [SPIRE Agent UDS unreachable](#spire-agent-uds-unreachable)
   runbook).
2. If `ca_type=spire_agent` is healthy but no fresh SVID arrived, the SPIRE
   Server's *server-side* TTL math may be the issue. Check
   `spire-server entry show -spiffeID <ferrum-spiffe-id>` and verify the
   X509-SVID TTL matches your operational target — an accidentally large TTL combined with
   server-side rate limiting can stall rotation.
3. For the gateway file path: confirm whatever process writes the SVID files
   (`spiffe-helper` sidecar, init job, custom controller) is still running and
   logging successful renewals (`kubectl logs <gateway-pod> -c <helper>`). The default and `-ebpf` Ferrum images are distroless and have no `stat`, and file mtimes would not show what Ferrum installed anyway, so read freshness from Ferrum instead. `GET /admin/tls/events?surface=gateway_svid` is the evidence that Ferrum **installed** a renewal: each accepted renewal records a successful rotation event with a new revision, roughly every `ttl/2`, while a refused candidate (for example a renewed certificate with a mismatched key) records a rebuild error and Ferrum keeps serving the previous SVID. `GET /admin/tls/inventory` and `ferrum_tls_cert_expiry_seconds` only describe what the source files currently hold. They can show a renewed validity window even when Ferrum refused that candidate, so do not treat them alone as proof that rotation recovered.

## Alerting reference

The Helm chart at [`charts/ferrum-mesh`](../charts/ferrum-mesh) ships a
`PrometheusRule` ([alerts-prometheusrule.yaml](../charts/ferrum-mesh/templates/alerts-prometheusrule.yaml))
that includes the identity / federation alerts when `observability.enabled=true`
(and `observability.alerts.enabled`, default `true`). The defaults shipped are:

| Alert | Severity | Expression |
|---|---|---|
| `FerrumMeshCertificateExpiringSoon` | warning | `min by (spiffe_id, source) (ferrum_mesh_cert_expiry_seconds) < observability.alerts.certExpiringSeconds` (default 1200s, i.e. 20m) |
| `FerrumMeshSvidExpiringCritical` | critical | `min by (spiffe_id, source) (ferrum_mesh_cert_expiry_seconds) < observability.alerts.svidExpiringCriticalSeconds` (default 10m) |
| `FerrumMeshCertificateRotationFailures` | critical | `sum by (spiffe_id, source) (increase(ferrum_mesh_cert_rotation_failures_total[10m])) > 0` |
| `FerrumMeshCaUnhealthy` | critical | `min by (ca_type) (ferrum_mesh_ca_health) == 0` |
| `FerrumMeshFederationBundleStale` | warning | `max by (trust_domain) (ferrum_mesh_federation_bundle_age_seconds) > observability.alerts.federationBundleStaleSeconds` (default 600s, i.e. `2 * poll_interval`) |
| `FerrumMeshFederationPollFailures` | warning | `sum by (trust_domain) (increase(ferrum_mesh_federation_poll_failures_total[10m])) > 0` |

The two expiry thresholds are sized for 1-hour SVIDs. An SVID is replaced at
about half its lifetime, so keep both thresholds clearly below half of yours. The
warning must also hold for 5 minutes and the critical alert for 2 minutes, so
each alert fires with that much less than its threshold left, and a threshold
must be longer than its hold time:

| SVID lifetime | `certExpiringSeconds` | `svidExpiringCriticalSeconds` | Time left when they fire |
|---|---|---|---|
| 15 minutes | 400 | 180 | 100 s, 60 s |
| 1 hour (default) | 1200 | 600 | 15 min, 8 min |
| 24 hours | 28800 | 14400 | about 8 h, about 4 h |

With longer-lived SVIDs the defaults still warn only 15 minutes before expiry, so
raise them. With shorter ones, the hold times set a lower bound:

- **10 minutes or less:** no warning threshold satisfies both conditions. Set
  `certExpiringSeconds` to `0`, which turns the warning off, and rely on the
  critical alert, with a threshold between 120 seconds and half the lifetime.
- **4 minutes or less:** no critical threshold does either. Set
  `svidExpiringCriticalSeconds` to `0` as well, and alert on
  `ferrum_mesh_cert_expiry_seconds` with your own rule and a shorter hold time.

The `certificate-posture.json` dashboard has the default values in its panels;
edit them to match.

`FerrumMeshCaUnhealthy` is your single-best signal that the SPIRE Agent UDS
is unreachable — it derives from the same `ferrum_mesh_ca_health{ca_type="spire_agent"}`
gauge that the [SPIRE Agent UDS unreachable](#spire-agent-uds-unreachable)
runbook references.

## Pre-prod checklist

Before declaring a cluster ready for production mesh traffic:

- [ ] **Trust domain pinned** in your standards doc and matches across SPIRE
      Server, SPIRE Agent, `FERRUM_INJECTOR_TRUST_DOMAIN`, and every
      `MultiClusterConfig.remote_clusters[].trust_domain` that names this
      cluster.
- [ ] **SPIRE Agent DaemonSet** runs on every node that will host Ferrum
      workloads. `kubectl get ds -n spire-system spire-agent` shows
      `DESIRED == READY` and matches your node count.
- [ ] **Registration entries** exist for: each Ferrum gateway deployment, the
      mesh ServiceAccounts the injector covers, and every ambient
      node-agent / waypoint ServiceAccount. `spire-server entry count` should
      match your inventory.
- [ ] **SVID issuance verified** for at least one pod of each Ferrum role,
      using the target-pod signals in [Verify issuance](#4c-verify-issuance)
      (`ferrum_mesh_cert_expiry_seconds{source="spire_agent"}` for mesh pods,
      helper logs plus a `gateway_svid` rotation event for gateway pods), not a
      separate debug pod.
- [ ] **Ferrum env vars** set: `FERRUM_MESH_CA_BACKEND=spire`,
      `FERRUM_MESH_SPIRE_AGENT_SOCKET` matches the Agent's socket path,
      `FERRUM_MESH_WORKLOAD_SPIFFE_ID` matches the registration entry's
      `-spiffeID`. For
      gateways: all three `FERRUM_GATEWAY_SVID_*_PATH` vars and a working
      file-writer sidecar.
- [ ] **Federation reachable** (multi-cluster only) — `GET /mesh/federation`
      returns a populated entry for every remote cluster, with
      `bundle_age_seconds < 2 * poll_interval`.
- [ ] **Monitoring alerts wired**: Prometheus is scraping Ferrum, the
      `PrometheusRule` is loaded, and Alertmanager has a route for the
      `severity: warning` / `severity: critical` Ferrum mesh labels.
- [ ] **Dashboards imported**: import the Grafana JSON under
      `charts/ferrum-mesh/dashboards/` (including
      `certificate-posture.json`, plus `mesh-overview`, `gateway-overview`,
      `egress-scope`, and `policy-deny`). Confirm the certificate-posture
      dashboard shows data for the new cluster, or plot
      `ferrum_mesh_cert_expiry_seconds`, `ferrum_mesh_cert_rotation_failures_total`,
      `ferrum_mesh_ca_health`, and `ferrum_mesh_federation_bundle_age_seconds`
      in your existing Grafana / Prometheus UI.
- [ ] **Runbook in your on-call wiki** links to the
      [Failure recovery runbook](#failure-recovery-runbook) section above (or
      a copy of it).

Once these check out, you are ready for production mesh traffic with a
SPIRE-backed identity story.

## References

- [SPIFFE specifications](https://github.com/spiffe/spiffe)
- [SPIRE concepts](https://spiffe.io/docs/latest/spire-about/spire-concepts/)
- [SPIRE Kubernetes quick start](https://spiffe.io/docs/latest/try/getting-started-k8s/)
- [SPIRE Helm charts (community)](https://github.com/spiffe/helm-charts-hardened)
- [SPIFFE CSI driver](https://github.com/spiffe/spiffe-csi)
- [SPIFFE Helper](https://github.com/spiffe/spiffe-helper) — file-based SVID delivery for non-Workload-API workloads
- [Ferrum mesh architecture](mesh.md)
- [Ferrum Kubernetes deployment guide](kubernetes_deployment.md)
- [Ferrum configuration reference](configuration.md)
