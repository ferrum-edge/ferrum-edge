# ferrum-mesh Helm chart

Deploys Ferrum Edge service-mesh components: control plane, sidecar injector,
east-west gateway, ambient/node-agent DaemonSets, and optional
observability assets. Core gateway modes (`database`, `file`, `cp`, `dp`) belong
in the sibling [`ferrum-gateway`](../ferrum-gateway) chart — the two charts share
naming, labelling, secret, and validation conventions.

| Component | Values key | Default | Notes |
|-----------|------------|---------|-------|
| Control plane | `controlPlane.enabled` | `false` | Requires DB + JWT secrets |
| Injector webhook | `injector.enabled` | `false` | Requires TLS Secret **and** exactly one CA trust source (`injector.caBundle` or `injector.certManager.injectCaFrom`) |
| East-west gateway | `eastWest.enabled` | `false` | Cross-cluster SNI passthrough |
| Ambient proxy | `ambient.enabled` | `false` | Requires `nodeAgent.enabled` |
| Node agent | `nodeAgent.enabled` | `false` | eBPF capture manager |

Example value overlays live under [`examples/`](examples/).

Every namespaced object renders into the Helm release namespace; select it with
`helm install --namespace <ns>` (the chart has no `namespace` value).

`controlPlane.grpcPort` (default `50051`) sets the control-plane container port,
its Service port, and the listener itself: the chart renders
`FERRUM_CP_GRPC_LISTEN_ADDR=0.0.0.0:<grpcPort>` unless `controlPlane.env` sets
`FERRUM_CP_GRPC_LISTEN_ADDR`, in which case that value is used unchanged and must
listen on the same port.

## Workload identity

The chart deploys no certificate authority. Mesh data planes (sidecars, the
ambient NodeWaypoint, the east-west gateway) get their SPIFFE identity from one
of the supported sources, set through the component's `env`:

- `FERRUM_MESH_CA_BACKEND=spire`: fetch the SVID from a SPIRE Agent over the
  Workload API (`FERRUM_MESH_SPIRE_AGENT_SOCKET`). This is the production path;
  see `docs/spire_deployment.md`.
- File SVIDs: `FERRUM_GATEWAY_SVID_CERT_PATH`, `FERRUM_GATEWAY_SVID_KEY_PATH` and
  `FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH` from mounted Secrets.
- `FERRUM_MESH_CA_BACKEND=internal`: Ferrum's in-process CA. It is dev-only
  (`FERRUM_MESH_CA_BOOTSTRAP_DEV=true`, refused under
  `FERRUM_MESH_PRODUCTION_MODE=true`) and process-local, so two processes using
  it cannot mTLS each other.

The first two also need a volume. `ambient.spire` mounts the SPIRE Agent socket
and sets the `env` entries for the ambient DaemonSet. The injector mounts the
socket into sidecars when `injector.env` sets
`FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_HOST_PATH` or
`FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_CSI_DRIVER`. For the east-west gateway, add
the volume with `eastWest.extraVolumes` and `eastWest.extraVolumeMounts`:

```yaml
eastWest:
  enabled: true
  env:
    FERRUM_MESH_CA_BACKEND: spire
    FERRUM_MESH_SPIRE_AGENT_SOCKET: /run/spire/sockets/agent.sock
    FERRUM_MESH_WORKLOAD_SPIFFE_ID: spiffe://<trust-domain>/ns/<release namespace>/sa/ferrum-mesh-east-west
  extraVolumes:
    - name: spire-agent-socket
      csi:                        # or hostPath: {path: /run/spire/sockets, type: Directory}
        driver: csi.spiffe.io
        readOnly: true
  extraVolumeMounts:
    - name: spire-agent-socket
      mountPath: /run/spire/sockets
      readOnly: true
```

The earlier standalone `ca` component (`ca.enabled`) was removed: it ran a
second `FERRUM_MODE=cp` process and issued no certificates. See
`docs/upgrade_guide.md`.

The control plane refuses a plaintext non-loopback CP gRPC bind at startup, and
the chart fails the render in the same case: set
`controlPlane.env.FERRUM_CP_GRPC_TLS_CERT_PATH` and
`controlPlane.env.FERRUM_CP_GRPC_TLS_KEY_PATH` (mounted, as
`examples/production-existing-secrets-values.yaml` does), or set
`controlPlane.env.FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT: "true"` (development and
test only; `examples/development-values.yaml` does this). Binding the listener
to loopback also satisfies the check, but then the control-plane Service and
the data planes cannot reach it.

## Container image tag

The current `appVersion` is **1.6.0**, the v1.6.0 release (until `v1.6.0`
images are published, pin a published tag from the container registry). The
shared tag feeds mesh/control-plane, injector sidecar/capture-init and
CNI/node-agent images; explicit node-agent or injector overrides must match the same release.
Existing `-ebpf` and `-ebpf-tools` selection still applies to capture paths.

When `image.tag` is empty the chart defaults to `Chart.appVersion`. That tag
must exist in the container registry before install. Override with a published
tag from `docker.io/ferrumedge/ferrum-edge` or `ghcr.io/ferrum-edge/ferrum-edge`
(for example `--set image.tag=<published-tag>`). The registry's `latest` tag is
a moving development build of the newest built `main` commit that passed CI
(intermediate commits may be skipped; only built commits get a `main-<sha>`
tag), not a release; the mesh injector refuses it for
`FERRUM_INJECTOR_SIDECAR_IMAGE`.

### Pinning a digest

`image.tag` and `nodeAgent.image.tag` accept a digest after the tag, as
`<tag>@sha256:<digest>`. `injector.env.FERRUM_INJECTOR_SIDECAR_IMAGE` takes a
full image reference and accepts a digest too. A digest names one image, so the
chart renders a pinned value unchanged and never adds a variant suffix to it. A
workload that needs a variant fails the render when the pinned tag does not name
it:

| Workload | Variant the pin must name | Values key |
|----------|---------------------------|------------|
| Node agent with `nodeAgent.captureMode: ebpf` (the default), and the CNI uninstall hook | `-ebpf` or `-ebpf-tools` | `nodeAgent.image.tag`, else `image.tag` |
| Ambient DaemonSet in the `ambient` topology (the default), or with NodeWaypoint UDP/DTLS listeners (also when their flag comes from an external source) | `-ebpf-tools` | `image.tag` |
| Ambient DaemonSet in the `node_waypoint` topology without those listeners, or in another topology with `ambient.captureMode: ebpf` | `-ebpf` or `-ebpf-tools` | `image.tag` |
| Injected sidecar with `injector.env.FERRUM_MESH_CAPTURE_MODE: iptables` | `-ebpf-tools` | `injector.env.FERRUM_INJECTOR_SIDECAR_IMAGE`, else `image.tag` |

Every variant has its own digest. A shared `-ebpf-tools` pin also reaches the
node agent. With `nodeAgent.fallbackMode: fail` (the default) the node agent
needs only the distroless `-ebpf` image. The deprecated `fallbackMode: iptables`
needs `-ebpf-tools` to remove stale host rules. To pin the node agent on its own:

```bash
helm install ferrum ./charts/ferrum-mesh --namespace ferrum \
  --set nodeAgent.enabled=true \
  --set-string 'nodeAgent.image.tag=<tag>-ebpf@sha256:<digest of that image>'
```

## Private registries

`image.pullSecrets` is a list of Secret **names** in the release namespace —
each must already exist as a `kubernetes.io/dockerconfigjson` Secret, the chart
never creates one:

```bash
helm install ferrum ./charts/ferrum-mesh --namespace ferrum \
  --set image.repository=registry.internal.example/ferrum-edge \
  --set image.tag=<published-tag> \
  --set 'image.pullSecrets[0]=regcred'
```

The names are attached to **every** mesh pod spec — control plane,
east-west gateway, injector, ambient DaemonSet, node agent, and both CNI
uninstall-hook pods — including workloads that use the `nodeAgent.image` tag
override. The uninstall-hook pods matter: they run the Ferrum image, so without
the pull secret `helm uninstall` hangs in `ImagePullBackOff` on the node whose
CNI chain is being removed. The default is `[]`, which renders no
`imagePullSecrets` key at all.

## Gateway API CRDs (required)

When `controlPlane.enabled=true` and `controlPlane.rbac.gatewayApi=true` (the
default), this chart renders a cluster-scoped `GatewayClass` and Gateway API
and related RBAC (see `templates/control-plane-rbac.yaml`). The upstream
Gateway API CRDs (`GatewayClass`, `Gateway`, `HTTPRoute`, `GRPCRoute`,
`TCPRoute`, `TLSRoute`, `UDPRoute`, `ReferenceGrant`, `BackendTLSPolicy`,
`BackendLBPolicy`, `ListenerSet`, and `XBackendTrafficPolicy`) are **not**
shipped in this chart.

Ferrum-owned `UDPResponseAmplificationPolicy` is rendered from
`templates/crds-udpresponseamplificationpolicy.yaml` when `crds.install=true`
(the default) so `helm upgrade` applies schema changes. Helm's special `crds/`
directory is install-once and is **not** used for this CRD. Uninstall keeps the
CRD (`helm.sh/resource-policy: keep`) so policy objects are not cascade-deleted.

Compare the live CRD to the chart (expected `v1alpha1-1`):

```bash
kubectl get crd udpresponseamplificationpolicies.gateway.ferrum.io \
  -o jsonpath='{.metadata.annotations.gateway\.ferrum\.io/crd-schema-version}'
```

A mismatch is an operator failure. Either leave `crds.install=true` so the
next upgrade applies the template, or set `crds.skipInstallAcknowledged=true`
and apply the rendered CRD yourself (the template file is a Helm template, not
plain YAML):

```bash
helm template <release> ./charts/ferrum-mesh -n <namespace> \
  --show-only templates/crds-udpresponseamplificationpolicy.yaml \
  --set crds.install=true | kubectl apply --server-side -f -
```

`crds.install=false` without that acknowledgement fails render.

Existing clusters that installed this CRD from the former `crds/` directory
must let Helm take ownership of it once (a plain `helm upgrade` fails on Helm's
own ownership check). **Operator action** (`--take-ownership` needs a Helm
3.17+ client):

```bash
helm upgrade <release> ./charts/ferrum-mesh -n <namespace> \
  --take-ownership
```

Independent `ferrum-mesh` releases in one cluster share this cluster-scoped
CRD. The first Helm-managed release owns it; later releases skip it.

Install the **experimental** Gateway API channel at Ferrum's pinned version
**before** `helm install`:

```bash
kubectl apply --server-side=true \
  -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.5.1/experimental-install.yaml
```

Ferrum requires the experimental channel, not `standard-install.yaml`. The mesh
control plane watches L4 route kinds (`TCPRoute`, `UDPRoute`) and
`XBackendTrafficPolicy` (`gateway.networking.x-k8s.io`) that the standard
channel does not install at v1.5.1. Upstream rejects mixing channels — do not
apply `standard-install.yaml` and then add standalone experimental CRDs.

**Opt out.** Set `controlPlane.rbac.gatewayApi=false` to skip the `GatewayClass`
and Gateway API RBAC. For an Istio-only control plane, also set
`controlPlane.env.FERRUM_K8S_WATCH_GATEWAY_API_CRDS: "false"` and skip the CRD
install. To keep Gateway API watching but supply your own `GatewayClass`, leave
`controlPlane.rbac.gatewayApi=true`, install the experimental bundle, and set
`gatewayClass.create=false`.

See [`docs/kubernetes_deployment.md`](../../docs/kubernetes_deployment.md#gateway-api-crds-required)
for the full deployment guide section.

## Sidecar injector webhook self-exclusion

The mutating webhook uses `failurePolicy: Fail` so a broken admission path
cannot silently skip mesh injection. That fail-closed posture creates a
well-known bootstrap deadlock when the webhook intercepts its own replacement
pods: if every injector replica is unavailable, pod `CREATE` in the release
namespace is rejected and the injector cannot recover without manual
`MutatingWebhookConfiguration` deletion.

Three factors contribute to that outage:

| Factor | Mitigation in this chart |
| --- | --- |
| Single injector replica | `injector.replicas: 2` default plus PDB and topology spread (see [High availability and disruption](#high-availability-and-disruption)) |
| `failurePolicy: Fail` | Intentional; kept for fail-closed injection |
| No self-exclusion | **This chart** — release namespace + injector pod label exclusions |

When `injector.enabled=true`, the rendered `MutatingWebhookConfiguration`:

1. **Always** appends `kubernetes.io/metadata.name NotIn [<release namespace>]`
   to `namespaceSelector`, even when `injector.namespaceSelector` is overridden.
   Pods in the release namespace (injector, control plane, east-west
   gateway) are therefore never gated on the webhook.
2. Sets `objectSelector` to `app.kubernetes.io/name NotIn [ferrum-mesh-injector]`
   so injector pods are excluded by label regardless of namespace.

Workloads in other namespaces still receive admission calls; opt-in/out behavior
is unchanged (`requireAnnotation`, pod annotations, and `ferrum.io/injection`
labels). Extend `injector.namespaceSelector` for platform namespaces such as
`gke-managed-system` or `openshift-*` before enabling broader injection.

## Injector webhook CA trust

`injector.enabled=true` defaults to `failurePolicy: Fail`. Kubernetes authenticates
the webhook with `clientConfig.caBundle`. An empty bundle falls through to system
roots, which do not trust a typical in-cluster serving certificate, so admission
for the matched scope fails closed.

The chart requires **exactly one** trust source when the injector is enabled:

1. `injector.caBundle` — a single-line base64-encoded PEM CA that validates the
   serving certificate in `injector.tls.secretName`; or
2. `injector.certManager.injectCaFrom` — `namespace/certificate-name`, rendered as
   `cert-manager.io/inject-ca-from` on the `MutatingWebhookConfiguration`.

Render fails with an actionable message when neither or both are set, when
`caBundle` is not single-line base64 whose decoded value contains
`BEGIN CERTIFICATE`, or when `injectCaFrom` is not `namespace/name`. These are
lexical checks only: the chart does not verify a complete PEM envelope or parse
an X.509 CA certificate, so operators must separately provide a valid PEM CA
certificate appropriate for the serving certificate. The chart never changes
`failurePolicy` to `Ignore` to make a broken configuration render.

## NodeWaypoint outbound capture port

With `nodeAgent.proxyMode: node_waypoint` the chart passes a plain
`ambient.env.FERRUM_MESH_OUTBOUND_LISTEN_ADDR` to the node agent too, unless
`nodeAgent.env` sets the variable. Port `0` turns outbound capture off.

Port `0` does not work together with the NodeWaypoint UDP/DTLS listeners, which
need outbound capture in the node agent. When
`ambient.env.FERRUM_MESH_NODE_WAYPOINT_UDP_LISTENERS_ENABLED` is on, or comes
from an external source such as `_FILE`, the chart does not pass port `0` to the
node agent. Captured outbound TCP connections then go to port `15001`, where the
proxy does not listen, and fail. Set a nonzero port, or remove the UDP listener
setting.

## Injected pod capture

With `injector.env.FERRUM_MESH_CAPTURE_MODE: iptables`, injected pods capture
IPv4 and IPv6. A pod that has a routable IPv6 address fails its init container
when the IPv6 rules cannot be installed; pods and nodes without IPv6 are
unaffected. `injector.env.FERRUM_MESH_IP6TABLES_ENABLED: "false"` opts out: IPv6
traffic to and from those pods then bypasses mesh mTLS and authorization.
`FERRUM_MESH_CAPTURE_INCLUDE_CIDRS` scopes outbound capture only. See
[docs/mesh.md](../../docs/mesh.md#port-and-ip-range-capture-overrides).

## High availability and disruption

Data-path Deployments default to **two replicas** where the chart ships an HA
posture out of the box:

- `injector.replicas: 2` — mutating webhook; a drain must not take admission to zero.
- `eastWest.replicas: 2` — cross-cluster east-west SNI passthrough on port 15443.

Each enabled workload with `replicas >= 2` gets a PodDisruptionBudget when
`podDisruptionBudget.enabled` is true (the default), using `minAvailable: 1`.
When `replicas >= 2` and `topologySpreadConstraints` is unset, the chart also
spreads pods across `kubernetes.io/hostname` (`ScheduleAnyway`). Set
`topologySpreadConstraints: []` on a workload to disable the default spread.

**Explicit non-HA defaults** (PDB skipped — `minAvailable: 1` would block drains):

- `controlPlane.replicas: 1` — single-node lab installs (`examples/development-values.yaml`). Raise to `>= 2` before production control planes.

Set any data-path workload to `replicas: 1` only as a deliberate lab choice; the
PDB is omitted automatically.

## Graceful shutdown

Serving workloads (`controlPlane`, `eastWest`, `ambient`) ship the same
additive drain contract as `ferrum-gateway` (`docs/graceful_shutdown.md`):

- `FERRUM_SHUTDOWN_DRAIN_SECONDS` / `FERRUM_SHUTDOWN_PREDRAIN_SECONDS`
- native `lifecycle.preStop.sleep` (Kubernetes 1.29+ SleepAction; distroless has no shell)
- `terminationGracePeriodSeconds: 110` covering preStop 30s + the 78s post-SIGTERM budget

Render fails when the grace period is under budget. On Kubernetes &lt;1.29 set
`shutdownPreStopSeconds: 0` and raise `shutdownPreDrainSeconds` to at least
readiness `failureThreshold × periodSeconds`. That remediation is real for every
serving workload here, `controlPlane` included: `cp` mode honors
`FERRUM_SHUTDOWN_PREDRAIN_SECONDS` (its admin and CP-gRPC accept loops close on
the same broadcast the window delays, while `/health` already reports
`ready: false`). One-shot hooks/jobs (CNI uninstall) do not receive this
contract. East-west readiness is drain-aware `ferrum-edge health` against the
loopback admin listener — not `tcpSocket` on `tls-passthru`.

The **injector** gets the same three fields with a smaller, differently
computed budget, because `FERRUM_MODE=injector` runs none of the serving
shutdown stages — it waits up to `FERRUM_SHUTDOWN_DRAIN_SECONDS` for in-flight
admission connections and then exits:

- `injector.shutdownPreStopSeconds: 30` — readiness `periodSeconds` (10) × the
  Kubernetes default `failureThreshold` (3), the endpoint-removal budget
- `injector.shutdownDrainSeconds: 30` — rendered as `FERRUM_SHUTDOWN_DRAIN_SECONDS`
- `injector.terminationGracePeriodSeconds: 65` — preStop 30 + drain 30 + 5s
  process-exit slack; render fails below that sum

This matters more than for any other workload: the injector is a
`failurePolicy: Fail` mutating webhook, so a `/mutate` call that lands on a
terminating replica is connection-refused and the apiserver rejects the pod
CREATE in every namespace the `namespaceSelector` admits.

The **node agent** gets `nodeAgent.terminationGracePeriodSeconds: 30` (the
Kubernetes default, made explicit and validated `>= 1`) and nothing else. There
is deliberately no `nodeAgent.shutdownDrainSeconds` and no node-agent preStop:
`node_agent` mode never reads `FERRUM_SHUTDOWN_DRAIN_SECONDS`, and the DaemonSet
sits behind no Service, so a preStop sleep would delay node drains with no
endpoint-propagation benefit.

Every **enabled** computed probe must have a usable handler. Setting a
workload's `admin.httpPort: 0` while a computed probe stays enabled fails render
instead of silently omitting the probe — including ambient, where a missing
readiness probe would leave the host-network datapath unprobed. Supply
`probes.<probe>.override` or set `probes.<probe>.enabled: false` instead.
`probes.startup.override` is classified independently of liveness on every
workload (controlPlane, eastWest, ambient, injector, node-agent).

## Kubernetes version

The chart itself carries no `kubeVersion:` constraint, so it installs on older
clusters. `injector.enabled=true` does have a floor: the webhook injects Ferrum
as a Kubernetes **native sidecar** (`spec.initContainers[].restartPolicy: Always`)
and there is no ordinary-container fallback, so it requires **Kubernetes 1.29+**
(1.28 works only with the `SidecarContainers` feature gate enabled). Below that,
the apiserver rejects the mutated pod and `failurePolicy: Fail` turns it into a
rejected pod CREATE in every selected namespace, so the chart fails at render
time instead. Set `injector.enabled=false` to install everything else on an
older cluster.

## Admin listener validation

`<workload>.admin.bindAddress` and `<workload>.admin.allowedCidrs` are validated
against the same rules the binary applies, so a typo fails `helm template`
instead of CrashLooping the pod:

- `bindAddress` must be an IP literal. Hostnames (`localhost`, a Service name)
  are rejected — `EnvConfig::validate()` exits on them.
- `allowedCidrs` is parsed entry-for-entry like `CidrSet::parse_strict`: bare
  IPv4/IPv6 addresses or CIDRs, no brackets, prefixes in family range.
- For `controlPlane` (which runs `cp` mode and hard-fails on a
  non-loopback plaintext admin listener), a **full-family** allowlist —
  `0.0.0.0/0`, `::/0`, an IPv4-mapped `/96`, or a union that covers a whole
  family — does not count as protection. Use a narrower allowlist, keep the
  loopback default, or set `admin.allowInsecureHttp: true` (insecure development
  only).
- While the computed exec probes are enabled, a non-empty allowlist must cover
  the **exact** source the admin accept loop observes: `127.0.0.1` for an IPv4
  or `0.0.0.0` bind (including a concrete 127/8 or IPv4-mapped 127/8 dest such
  as `::ffff:127.0.0.2`), `::1` for an IPv6 wildcard bind. An IPv4-only
  allowlist in front of an IPv6 wildcard bind renders cleanly and then
  restart-loops the pod, so the chart refuses it.

`observability.metrics.allowedCidrs` is validated the same way; the runtime
parses `FERRUM_METRICS_ALLOWED_CIDRS` with the same strict parser.

## Pod security and resources

`controlPlane` and `eastWest` default to restricted-compatible
PodSecurity (non-root 65532, drop ALL, no privilege escalation, read-only root,
RuntimeDefault seccomp, `/tmp` emptyDir) with non-empty CPU/memory requests and
limits. Their `podSecurityContext` / `securityContext` are free-form and
rendered verbatim.

Ambient is different and its schema says so. It keeps `hostNetwork` and datapath
capabilities (`NET_ADMIN` / `NET_RAW`, plus `SYS_ADMIN`/`SYS_PTRACE` only for
in-netns capture and `BPF`/`PERFMON` for NodeWaypoint) after dropping ALL, and it
assembles its container `securityContext` field by field rather than rendering
the operator's map verbatim. `ambient.securityContext` therefore accepts only the
keys the template actually reads — `allowPrivilegeEscalation`,
`readOnlyRootFilesystem`, `capabilities.drop`, `capabilities.add` — and rejects
anything else at lint time rather than silently ignoring it (`runAsUser` /
`runAsGroup` are decided by the capture mode; `allowPrivilegeEscalation`
defaults to `false` so the steady-state proxy satisfies Restricted).
`capabilities.drop` must stay `["ALL"]`, and `capabilities.add` **merges on top
of** the datapath minimum: it can add named capabilities but can never remove a
required one. `ALL` and `CAP_ALL` are rejected in `capabilities.add` — they
would re-grant the complete Linux capability set after `drop: ["ALL"]`. Capability names are validated
against `^(CAP_)?[A-Z][A-Z0-9_]*$` and rendered unquoted so NodeWaypoint and
Ambient UDP live/CI greps keep matching the datapath set. An explicit `drop: []`
is rejected — it is not silently rewritten to `[ALL]`; omit the key to keep the
default.

`priorityClassName` is optional; only ambient and node-agent default to
`system-node-critical`. Empty `priorityClassName` omits the field.

## Metrics scrape

`observability.enabled` (default `false`) does **not** change admin bind
addresses. When enabled, the chart renders `FERRUM_METRICS_*` auth env,
dedicated ClusterIP metrics Services for Deployments (the main CP/east-west
Services stay gRPC / tls-passthru), a `ServiceMonitor`, and `PodMonitor`s for
host-network DaemonSets. Alerts and monitors fail render without a scrape
credential (`observability.metrics.allowedCidrs` or
`bearerToken.existingSecret.name`). Inline `bearerToken.value` wires pod env
only. Optional Prometheus Operator CRDs stay gated on `observability.enabled`.
`FerrumMeshControlPlaneConfigStale` fires when
`ferrum_mesh_config_stream_connected` stays `0` for
`observability.alerts.cpStaleConfigSeconds` (default `300`). It does not use
`absent()`: it stays silent for a data plane that does not export the gauge.
Images up to 1.5.0 do not export it, so upgrade every data plane, injected
sidecars included, before you rely on the alert. With
`FERRUM_MESH_CONFIG_PROTOCOL=file` there is no stream and no gauge. This query
lists the instances that export it:

```promql
group by (instance) (ferrum_mesh_config_stream_connected)
```

Scraping alone does not record mesh request traffic. The mesh request, latency
and mTLS families behind the bundled dashboards and the policy-deny alert are
recorded only by a process-global `prometheus_metrics` exporter, which mesh
config sources cannot carry. Set `observability.metrics.meshExporter.enabled=true`
to render `FERRUM_MESH_PROMETHEUS_METRICS_ENABLED=true` on the ambient and
east-west workloads and on the injector (which forwards it to injected
sidecars); mesh preparation then installs one exporter. It is off by default
and independent of `observability.enabled`. Injected sidecars record the
families too, but by default a sidecar's admin listener stays on loopback and
the chart renders no scrape target for application pods.

To scrape Sidecar pods, set `observability.metrics.podMonitor.sidecars.enabled=true`
and `observability.metrics.podMonitor.sidecars.allowedCidrs` to the Prometheus
source ranges. The chart sets `FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS`
on the injector, so sidecars injected from then on bind admin on the pod
address, admit only those sources plus loopback, serve them `/metrics` without
a token, declare a `ferrum-admin` port, leave it out of iptables inbound
capture in the address families of `allowedCidrs` only, and carry a
`ferrum.io/sidecar-metrics` label naming this release.
With `observability.enabled` the chart also renders the
`ferrum-mesh-sidecar-metrics` PodMonitor, which scrapes `ferrum-admin` on pods
carrying this release's label value in every namespace
(`namespaceSelector.any: true`), so two releases sharing one Prometheus never
scrape the same sidecar. These sidecar targets need neither
`observability.metrics.allowedCidrs` nor a bearer token. It is plaintext and never carries
the metrics bearer token: the source allowlist is the access control, so keep
it to the Prometheus ranges and pair it with a NetworkPolicy where other
workloads share them. Render fails without `allowedCidrs`, with a `/0` entry,
without `injector.enabled`, or without `meshExporter.enabled`. Re-create
already-injected pods to pick it up.

Every mesh request series and the four TCP lifecycle and byte counters carry
`reporter="source"` or `reporter="destination"` (the side of the hop that
recorded it); `ferrum_mesh_tcp_egress_connections_total` does not. A Sidecar
mesh records each call on both sides, so the bundled dashboards never sum the
two: mesh-overview has a `Reporter` variable (default `source`), and the
policy-deny panels and alert take the larger side per SPIFFE principal pair
(the workload labels differ between the two sides of a Sidecar hop). Queries written
against these families before the label existed double-count Sidecar traffic
once sidecars are scraped; add a `reporter` matcher to them.

A **bearer credential is only ever attached to a verified HTTPS scrape.**
`FERRUM_METRICS_BEARER_TOKEN` is not scrape-only: a match also unlocks full
`/health`, `/status`, and `/overload` diagnostic detail, and both DaemonSets run
on the host network, so a plaintext scrape would put that credential on the node
network on every interval. When
`observability.metrics.bearerToken.existingSecret.name` is set, the monitors
select `port: admin-https` with `scheme: https` and the monitor's `tlsConfig`,
and the chart **fails render** when:

- a scraped component has no usable HTTPS admin listener
  (`<component>.admin.httpsPort > 0` with `<component>.admin.tls` configured, or
  `nodeAgent.admin.httpsPort`/`nodeAgent.admin.tls`);
- an HTTPS scrape is selected while `serviceMonitor.tlsConfig` /
  `podMonitor.tlsConfig` is empty — set for example `ca.secret` + `serverName`
  so the scrape verifies the admin certificate;
- `tlsConfig.insecureSkipVerify: true` is combined with a bearer credential.

Admin HTTPS is available on `controlPlane`, `eastWest`, `ambient`, and
`nodeAgent` through the same shape: `admin.httpsPort` (default `0`, so existing
HTTP-only installs are unchanged) plus `admin.tls`
(`enabled`, `secretName`, `mountPath`, `certKey`, `keyKey`, optional
`clientCaKey` / `crlKey`). The chart mounts that Secret read-only and renders
`FERRUM_ADMIN_HTTPS_PORT` and the `FERRUM_ADMIN_TLS_*` paths. A component may
run HTTPS-only by also setting `admin.httpPort: 0`; the monitors then select
`admin-https` even without a bearer credential.

An `observability.metrics.allowedCidrs`-only scrape (no bearer Secret) is
unauthenticated at the credential level and may stay on plaintext
`port: admin-http`, which is what the default observability path renders.

See [`values.yaml`](values.yaml) for the fully commented value surface and
[`docs/kubernetes_deployment.md`](../../docs/kubernetes_deployment.md) for the
deployment guide.
