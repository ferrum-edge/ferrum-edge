# Kubernetes Deployment Guide

This guide assumes a standard Kubernetes environment with `Deployment`, `Service`, `Ingress`, `ConfigMap`, and `Secret` support.

## Port Layout

| Container Port | Purpose | Recommended Exposure |
|---|---|---|
| `8000` | Proxy HTTP listener | Public or internal |
| `8443` | Proxy HTTPS listener | Public or internal |
| `9000` | Admin HTTP listener | Cluster-internal only |
| `9443` | Admin HTTPS listener | Cluster-internal only |
| `50051` | Control Plane gRPC | Cluster-internal only |
| Custom `listen_port` | TCP/UDP stream proxy listeners | Explicit per-port `Service` entries |

Recommended pattern:

- Expose `8000` and `8443` through an `Ingress` or public `LoadBalancer`.
- Keep `9000` and `9443` on a private `ClusterIP` service.
- Expose `50051` only to Data Plane pods.
- For raw TCP/UDP proxy listeners, add each configured `listen_port` to the pod and service spec explicitly.

> **Admin bind address (safe-by-default).** The admin listeners bind to loopback
> (`127.0.0.1`) by default, so admin is not reachable through the pod IP. This
> affects two things:
>
> 1. **Health probes.** A kubelet `httpGet` probe connects to the pod IP and
>    cannot reach a loopback-bound admin listener. Use the **exec** probe
>    (`["/app/ferrum-edge","health","-p","9000","--host","127.0.0.1"]`), shown in
>    the example below, which runs inside the pod and works with the loopback
>    default. (Distroless has no shell, but the `ferrum-edge health` subcommand is
>    a real exec target.)
> 2. **Cluster-internal admin/metrics access.** To reach admin through a
>    `ClusterIP` Service or scrape `/metrics` from another pod, set
>    `FERRUM_ADMIN_BIND_ADDRESS=0.0.0.0` (or `::`). In the writable `database`/`cp`
>    modes a non-loopback **plaintext** admin bind additionally requires one of:
>    `FERRUM_ADMIN_ALLOWED_CIDRS` (an allowlist that must include the probe/scrape
>    source ranges), admin TLS (`FERRUM_ADMIN_TLS_CERT_PATH`/`KEY_PATH`, and set
>    `FERRUM_ADMIN_HTTP_PORT=0` to drop plaintext), or — when network isolation is
>    enforced by a `NetworkPolicy` — the explicit `FERRUM_ALLOW_INSECURE_ADMIN_HTTP=true`
>    opt-in. Otherwise the gateway refuses to start. Always pair a `0.0.0.0` admin
>    bind with a `NetworkPolicy` restricting access to the admin port.
>    >
>    > A catch-all allowlist (`0.0.0.0/0`, `::/0`, or an equivalent permit-all
>    > union) is unrestricted and does not satisfy the startup guard; Ferrum's
>    > runtime CIDR canonicalization is authoritative.
>    >
>    > **Allowlist + exec probe.** If you set `FERRUM_ADMIN_ALLOWED_CIDRS`, it
>    > **must also include `127.0.0.1/32`**: the exec `ferrum-edge health`
>    > probe connects from loopback inside the pod, and the admin IP filter
>    > (checked before `/health` is served) drops any source outside the
>    > allowlist — so an allowlist scoped only to pod/scrape ranges would fail the
>    > probe and leave the pod permanently `NotReady`. Loopback alone is never
>    > network-reachable, so allowing it does not widen exposure.

## Core Gateway Helm Chart (recommended)

The `charts/ferrum-gateway` chart is the recommended way to run the core gateway
operating modes on Kubernetes. It encodes the ports, probes, env, TLS mounts,
graceful-shutdown wiring, and admin-bind safety checks described in this guide
so you do not have to assemble the raw manifests by hand. The raw manifests
later in this document remain valid and are kept as an [appendix](#appendix-raw-manifests)
for operators who cannot use Helm.

`mode` is a first-class value; supported values are `database`, `file`, `cp`,
and `dp`. The mesh, injector, and node_agent modes live in the separate
`charts/ferrum-mesh` chart. Explicit `migrate` mode is **not** deployed by
either chart — see [Explicit migrate mode (external Job)](#explicit-migrate-mode-external-job).
The chart validates configuration at `helm template`/`helm install` time and
fails early with a helpful message when, for example, a database/cp install
is missing its `>=32`-char admin JWT secret, a dp install is missing
`dp.cpGrpcUrls`, or an admin Service is requested without a non-loopback admin
bind (which the binary hard-fails on in database/cp modes).

Both `charts/ferrum-gateway` and `charts/ferrum-mesh` default an empty
`image.tag` to `Chart.appVersion`. That tag must exist in the container
registry before install. Override with a published tag on the command line or in
your values file (for example `--set image.tag=<published-tag>`). The registry's
`latest` tag is a moving development build of the newest `main` commit that
passed CI, not a release. Always use a published version or digest.

For mirrored or private registries, both charts expose `image.pullSecrets` as a
list of Secret **names** in the release namespace; each Secret must already exist (type
`kubernetes.io/dockerconfigjson`) — neither chart creates one:

```bash
kubectl -n ferrum create secret docker-registry regcred \
  --docker-server=registry.internal.example \
  --docker-username=<user> --docker-password=<token>

helm install ferrum ./charts/ferrum-gateway -n ferrum \
  --set image.repository=registry.internal.example/ferrum-edge \
  --set image.tag=<published-tag> \
  --set 'image.pullSecrets[0]=regcred'
```

The names are rendered as `imagePullSecrets` on every pod spec the chart owns —
for `charts/ferrum-mesh` that includes both CNI uninstall-hook pods, which run
the Ferrum image and would otherwise strand `helm uninstall` in
`ImagePullBackOff`. The default is `[]`, which renders no `imagePullSecrets`
key at all.

Per-mode quickstarts. The three blocks are alternatives: pick the one for your
mode. Each creates the `ferrum` namespace if it does not exist. The file and
database blocks both install release `ferrum` in namespace `ferrum`, so to try
a second mode afterwards run `helm uninstall ferrum -n ferrum` first or pick
another release name. The database and CP + DP blocks also need a PostgreSQL
the pods can reach: replace `postgres.ferrum.svc:5432` and the placeholder
credentials in the URL with your own (percent-encode special characters in the
password), or the gateway or CP fails at startup.

```bash
# File mode (inline config, no Secrets needed)
helm install ferrum ./charts/ferrum-gateway -n ferrum --create-namespace \
  -f charts/ferrum-gateway/examples/file-values.yaml

# Database mode (PostgreSQL via existing Secrets)
kubectl create namespace ferrum --dry-run=client -o yaml | kubectl apply -f -
kubectl -n ferrum create secret generic ferrum-gateway-db \
  --from-literal=url='postgres://ferrum:<percent-encoded-pw>@postgres.ferrum.svc:5432/ferrum'
kubectl -n ferrum create secret generic ferrum-gateway-credentials \
  --from-literal=admin-jwt-secret="$(openssl rand -hex 32)"
helm install ferrum ./charts/ferrum-gateway -n ferrum \
  -f charts/ferrum-gateway/examples/database-values.yaml

# Control plane + data plane pair (shared gRPC JWT Secret; the admin JWT
# secret stays with the CP: data planes must never receive it)
kubectl create namespace ferrum --dry-run=client -o yaml | kubectl apply -f -
kubectl -n ferrum create secret generic ferrum-cp-db \
  --from-literal=url='postgres://ferrum:<pw>@postgres.ferrum.svc:5432/ferrum'
kubectl -n ferrum create secret generic ferrum-cp-admin-credentials \
  --from-literal=admin-jwt-secret="$(openssl rand -hex 32)"
kubectl -n ferrum create secret generic ferrum-grpc-credentials \
  --from-literal=cp-dp-grpc-jwt-secret="$(openssl rand -hex 32)"
helm install ferrum-cp ./charts/ferrum-gateway -n ferrum \
  -f charts/ferrum-gateway/examples/cp-values.yaml
helm install ferrum-dp ./charts/ferrum-gateway -n ferrum \
  -f charts/ferrum-gateway/examples/dp-values.yaml
```

The DP example's `dp.cpGrpcUrls` names the CP's gRPC Service for release
`ferrum-cp` in namespace `ferrum`
(`http://ferrum-cp-ferrum-gateway-grpc.ferrum.svc:50051`); if you install the
CP under another release name or namespace, set `dp.cpGrpcUrls` to match (see
[Control plane + data plane pair](../charts/ferrum-gateway/README.md#control-plane--data-plane-pair)
in the chart README).

The DP's proxy Service also publishes HTTPS (443), because a DP binds its HTTPS
port whenever it is nonzero. It completes TLS handshakes only once it has a
certificate, and a database-backed CP delivers none (CP-delivered frontend TLS
comes from Kubernetes Gateway listeners). Until you configure `tls.frontend` on
the DP release, HTTPS handshakes fail; add `--set ports.proxyHttps=0` to the DP
install to serve plain HTTP only.

The paired example explicitly opts into plaintext CP/DP gRPC on its ClusterIP
for development. Remove that opt-in and configure `tls.cpGrpc`/`tls.dpGrpc` for
production.

`mode=cp` on this chart is a **database-backed config distributor**, not a
Kubernetes CRD controller. The binary defaults `FERRUM_K8S_CONTROLLER_ENABLED`
(and pod discovery) to true inside a pod, but `ferrum-gateway` renders no
ClusterRole — those core watches would 403-retry for the life of the process.
The chart therefore emits `FERRUM_K8S_CONTROLLER_ENABLED=false` and
`FERRUM_K8S_POD_DISCOVERY_ENABLED=false` for `mode=cp` (`k8sController.enabled`
defaults to `false`; setting it `true` fails render). Watch Gateway API / Istio
CRDs with [`charts/ferrum-mesh`](../charts/ferrum-mesh) (`controlPlane.rbac`).

A `ferrum-gateway` `mode=dp` data plane that serves Gateway API TLS listeners
from such a control plane reads each listener's certificate Secret with its own
ServiceAccount, and withdraws a listener whose Secret it cannot `get`. Set
`gatewayApi.secretReaderRbac.enabled=true` (with the Secret names in
`resourceNames`) to have the chart render that namespaced grant, and alert on
`ferrum_frontend_tls_withdrawn_listeners`; see the chart README and
[frontend_tls.md](frontend_tls.md) (Data plane Secret access).

Multi-tenant control planes should set **`cp.requireNamespaceClaim: true`**
and **`admin.requireNamespaceClaim: true`** together on `charts/ferrum-gateway`
so CP↔DP gRPC JWTs and namespace-scoped admin routes both require an `ns` claim.
Enabling only the CP value does not constrain admin JWTs. See
[docs/cp_namespace_tenancy.md](cp_namespace_tenancy.md) and the chart README
multi-tenant section.

Secrets are never generated by the chart or rendered into ConfigMaps. Admin
binds to loopback by default, and the chart's readiness/liveness probes use the
in-pod `ferrum-edge health` exec check that works with that default. See
`charts/ferrum-gateway/README.md` and the fully commented
`charts/ferrum-gateway/values.yaml` for the complete value surface (ports,
`streamPorts` for raw TCP/UDP, `tls.*` mounts, HPA, PodDisruptionBudget, and the
external-secret `_FILE` mount pattern). TLS and `_FILE` Secret projections
default to group-readable `0440` with the distroless nonroot group supplied by
the pod security context; both settings remain overridable.

### Metrics and Prometheus (optional)

The chart's `metrics` subtree is **off by default** (`metrics.enabled=false`).
When enabled it can render `FERRUM_METRICS_BEARER_TOKEN` /
`FERRUM_METRICS_ALLOWED_CIDRS`, an optional Prometheus Operator `ServiceMonitor`
that scrapes `/metrics` on the admin Service, and a `PrometheusRule` with core
gateway alerts. Enabling metrics does not change `admin.bindAddress` — expose
admin explicitly (`admin.bindAddress` + `admin.service.enabled`) and restrict
access with a `NetworkPolicy`. Scrapers must be authorized via metrics bearer
token or allowed CIDR; see [`charts/ferrum-gateway/README.md`](../charts/ferrum-gateway/README.md#metrics-and-prometheus).

Every rendered alert carries a `runbook_url` annotation pointing at its section
in [`docs/runbooks/gateway.md`](runbooks/gateway.md) — symptom, first checks
against `/live`, `/health`, `/status`, `/overload`, `/metrics`,
`/backend-capabilities`, and `/cluster`, likely causes, remediation, and
escalation for each shipped alert. Repoint the whole set at an internal mirror
with `metrics.alerts.runbookBaseUrl`.

Setting `metrics.dashboards.enabled=true` additionally renders a `ConfigMap`
containing the bundled Grafana dashboards from
`charts/ferrum-gateway/dashboards/`, labeled `grafana_dashboard: "1"` for the
Grafana sidecar (`kiwigrid/k8s-sidecar`) and the Grafana Operator. Override the
label with `metrics.dashboards.sidecarLabel` /
`metrics.dashboards.sidecarLabelValue`.

Per-request metrics need a globally scoped `prometheus_metrics` plugin in the
gateway configuration. Without it `/metrics` still serves the always-on core
families (process, connection pool, TLS, overload, config source and others),
but the families the plugin records, such as `ferrum_requests_total`,
`ferrum_request_duration_ms` and `ferrum_backend_duration_ms`, are declared
with no samples, so request dashboards and alerts stay empty. The
[family inventory](prometheus_metrics.md#complete-family-inventory) lists every
family; its `subsystem` column names the owning emitter, not whether a family
needs the plugin (`ferrum_unmatched_requests_total`, for example, is recorded
on every route miss with or without it). Enable the plugin with:

```yaml
plugin_configs:
  - id: prometheus
    plugin_name: prometheus_metrics
    scope: global
    enabled: true
    config: {}
```

In file mode add this under `file.inlineConfig`; in database/cp/dp modes add it
through the admin API or your config-distribution workflow.

### Binary operating-mode Kubernetes contract

Every `FERRUM_MODE` value maps to exactly one supported Kubernetes contract:

| Mode | Kubernetes contract |
|------|---------------------|
| `database` | `charts/ferrum-gateway` (`mode=database`) |
| `file` | `charts/ferrum-gateway` (`mode=file`) |
| `cp` | `charts/ferrum-gateway` (`mode=cp`) |
| `dp` | `charts/ferrum-gateway` (`mode=dp`) |
| `mesh` | `charts/ferrum-mesh` (mesh data-plane components) |
| `injector` | `charts/ferrum-mesh` (injector webhook) |
| `node_agent` | `charts/ferrum-mesh` (node-agent DaemonSet) |
| `migrate` | **External pre-deploy Job** — neither chart accepts `mode=migrate`; use [`charts/ferrum-gateway/examples/migrate-job-*.yaml`](../charts/ferrum-gateway/examples/) |

### Explicit migrate mode (external Job)

`FERRUM_MODE=migrate` is a one-shot CLI mode (apply / status / config, plus
optional dry-run). It is intentionally **not** a Helm chart `mode` value:

- Setting `mode=migrate` on `ferrum-gateway` fails at template time with a
  pointer to the Job examples below (not to another chart).
- `ferrum-mesh` also does not deploy migrate mode.

Keep automatic startup migration separate from this workflow:

- **Automatic:** `database` and `cp` chart installs still run pending **core**
  schema migrations on process startup (normal day-2 operation).
- **Explicit:** use a Job when you need `status`, dry-run preflight, or
  operator-controlled `up` / `config` before cutover. See
  [docs/migrations.md](migrations.md#running-migrations-explicitly).

Supported Job examples (pin `image` to the same tag as the gateway Deployment
and reuse the same DB Secret / ServiceAccount / security context):

```bash
# Read-only status
kubectl -n ferrum apply -f charts/ferrum-gateway/examples/migrate-job-status.yaml
kubectl -n ferrum logs job/ferrum-migrate-status

# Dry-run pending DB migrations (no schema changes)
kubectl -n ferrum apply -f charts/ferrum-gateway/examples/migrate-job-up-dry-run.yaml
kubectl -n ferrum logs job/ferrum-migrate-up-dry-run

# Apply pending DB migrations
kubectl -n ferrum apply -f charts/ferrum-gateway/examples/migrate-job-up.yaml
kubectl -n ferrum logs job/ferrum-migrate-up

# Persist a file-config version migration. First populate a ReadWriteOnce PVC
# named ferrum-file-config-migration with config.yaml at its root.
kubectl -n ferrum apply -f charts/ferrum-gateway/examples/migrate-job-config.yaml
kubectl -n ferrum logs job/ferrum-migrate-config
```

Do not run overlapping `up` Jobs against the same database. The binary takes a
cross-process migration lock, but one operator-owned Job at a time is the
supported concurrency contract. Delete or rename finished Jobs before
re-applying the same manifest name. The config-migration example intentionally
uses a writable PVC rather than a ConfigMap or `emptyDir`: ConfigMaps are
read-only, while an ephemeral volume would lose the only migrated copy when the
Pod is removed.

### SQLite storage

The gateway chart runs as UID/GID `65532:65532` with `fsGroup: 65532` and
`fsGroupChangePolicy: OnRootMismatch`. Its container root filesystem is
read-only, so SQLite requires an explicitly mounted writable PVC. Kubernetes
does not use Docker's image-directory ownership copy-up for mounted storage.
The storage driver must honor `fsGroup`, or the operator must provision the
volume with permissions allowing UID/GID 65532 to write the database and its
journal files. Keep the default non-root security contexts.

For a single gateway replica, add these values alongside the normal database
mode admin JWT Secret configuration, using a pre-created PVC `ferrum-data`:

```yaml
mode: database
replicaCount: 1
updateStrategy:
  type: Recreate
  rollingUpdate: null
database:
  type: sqlite
  sqlite:
    path: ////data/ferrum.db
    mode: rwc
extraVolumes:
  - name: data
    persistentVolumeClaim:
      claimName: ferrum-data
extraVolumeMounts:
  - name: data
    mountPath: /data
```

Use this as the sole database URL source; do not also set `database.url` or a
database URL Secret. `Recreate` avoids overlapping replicas using the same
SQLite file during upgrades. Use an external database for multi-replica
deployments. Any SQLite migration Job must mount the same PVC and use the same
UID/GID and `fsGroup`; an `emptyDir` loses the database when its Pod is deleted.

## Ferrum Mesh Helm Chart Contract

The `charts/ferrum-mesh` chart defaults to scaffolding only. It renders only the
Ferrum-owned CRD (each component's ServiceAccount is created with that
component), and runtime components that need external material are
disabled by default:

- `controlPlane.enabled=false`
- `injector.enabled=false`

This is intentional. In `cp` mode the runtime refuses to start without all of:

- `FERRUM_DB_TYPE`
- `FERRUM_DB_URL`
- `FERRUM_ADMIN_JWT_SECRET`

`FERRUM_CP_DP_GRPC_JWT_SECRET` is required **unless**
`FERRUM_CP_DP_GRPC_TRUST_BUNDLE_PATH` is configured: a successfully loaded
CP/DP trust bundle (namespace-bound verification credentials, see
[docs/cp_namespace_tenancy.md](cp_namespace_tenancy.md)) replaces the legacy
shared secret as the CP/DP admission source, and the bundle load failure is
fatal rather than falling back to a lesser verifier. Whenever a secret *is*
configured it must still clear the 32-character minimum on every mode.

The Helm chart separately requires its two credential sources —
`controlPlane.credentials.adminJwtSecret` and
`controlPlane.credentials.cpDpGrpcJwtSecret` (each exactly one of `value`,
`existingSecret.name`, or `valueFrom`, minimum 32 characters) — whenever
`controlPlane.enabled=true`. A runtime trust-bundle
alternative to the legacy secret does not let the chart omit those credential
fields. The chart validates these requirements during `helm template` and `helm
install`. When
`controlPlane.enabled=true` and Gateway API RBAC is enabled, the chart also
creates the cluster-scoped `GatewayClass` Ferrum owns (`gatewayClass.create`,
default name `ferrum`, `controllerName: ferrum.io/gateway-controller`). Ferrum
does not infer controller ownership from the class name spelling; disable
`gatewayClass.create` only when you manage that object out of band. A second
independent `ferrum-mesh` release in the same cluster must set a unique
`gatewayClass.name`; Helm ownership of the cluster-scoped object is
intentional, and a later release must not force-import or skip-create to share
another release's class. A unique class name only avoids that Helm ownership
conflict; it does not isolate the releases. Every Ferrum control plane accepts
every `GatewayClass` whose `controllerName` is `ferrum.io/gateway-controller`,
whatever its name, and programs the Gateways of any such class in the
namespaces it watches. Separate releases by giving their control planes
non-overlapping control-plane namespace scopes that cover their own Gateways:
`FERRUM_NAMESPACE` (which defaults to `ferrum` in every release, not the
release namespace) or `FERRUM_CP_NAMESPACES`. That scope is what a control
plane serves its data planes; a data plane subscribing to a namespace outside it
is refused. Leave `FERRUM_K8S_WATCH_NAMESPACES` unset so the controller watches
exactly that scope. Setting it only changes which namespaces the controller
watches, not which namespaces the control plane serves, so it cannot separate
releases on its own. Running two Gateway API control planes over the same
namespace is unsupported, because both would program and status-write the same
Gateways and routes.

The control plane is held to the CP gRPC transport check at render time: a
non-loopback, non-zero `FERRUM_CP_GRPC_LISTEN_ADDR` (default
`0.0.0.0:<controlPlane.grpcPort>`) fails `helm template` unless
`controlPlane.env` sets both `FERRUM_CP_GRPC_TLS_CERT_PATH` and
`FERRUM_CP_GRPC_TLS_KEY_PATH` or `FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT: "true"`
(the development example sets the opt-in). The binary refuses the same
configuration at startup.

The chart ships no certificate authority (the standalone `ca` component was
removed): mesh workload identity comes from SPIRE (`FERRUM_MESH_CA_BACKEND=spire`),
file SVIDs, or the dev-only in-process `internal` CA.

### Gateway API CRDs (required)

Ferrum does **not** ship upstream Gateway API CRDs in the Helm chart. Upstream
Gateway API definitions are large, versioned independently, and must be
installed from the experimental channel below.

Ferrum-owned `UDPResponseAmplificationPolicy` is **not** in Helm's install-once
`crds/` directory. It is rendered from
`charts/ferrum-mesh/templates/crds-udpresponseamplificationpolicy.yaml` when
`crds.install=true` (the default) so `helm upgrade` applies schema changes.
Uninstall keeps the CRD (`helm.sh/resource-policy: keep`) so policy objects are
not cascade-deleted.

The chart stamps the shipped schema onto the CRD as the annotation
`gateway.ferrum.io/crd-schema-version`. Compare the live CRD to the chart
(expected `v1alpha1-1`) — the jsonpath below escapes the dots in the key:

```bash
kubectl get crd udpresponseamplificationpolicies.gateway.ferrum.io \
  -o jsonpath='{.metadata.annotations.gateway\.ferrum\.io/crd-schema-version}'
```

A mismatch is an operator failure. Leave `crds.install=true`, or set
`crds.skipInstallAcknowledged=true` and apply the rendered CRD yourself (the
template file is a Helm template, not plain YAML):

```bash
helm template <release> ./charts/ferrum-mesh -n <namespace> \
  --show-only templates/crds-udpresponseamplificationpolicy.yaml \
  --set crds.install=true | kubectl apply --server-side -f -
```

`crds.install=false` without that acknowledgement fails `helm template` /
`helm upgrade`.

Existing clusters that installed this CRD from the former
`charts/ferrum-mesh/crds/` directory must let Helm take ownership of it once so
Helm can update it; a plain `helm upgrade` fails on Helm's own ownership check.
**Operator action** (`--take-ownership` needs a Helm 3.17+ client):

```bash
helm upgrade <release> ./charts/ferrum-mesh -n <namespace> \
  --take-ownership
```

Independent `ferrum-mesh` releases in one cluster share this cluster-scoped CRD.
The first Helm-managed release owns it; later releases skip creating it.

When `controlPlane.enabled=true` and `controlPlane.rbac.gatewayApi=true` (the
default), the chart renders a cluster-scoped `GatewayClass` and a `ClusterRole`
that watches `HTTPRoute`, `GRPCRoute`, `TCPRoute`, `TLSRoute`, `UDPRoute`,
`ListenerSet`, and `XBackendTrafficPolicy` (`gateway.networking.x-k8s.io`).
Those kinds require the **experimental** Gateway API channel at the pin Ferrum
CI and conformance labs use — **`v1.5.1`** (`GATEWAY_API_VERSION` in
`.github/workflows/ci.yml` and `scripts/gateway_api_conformance_lab_setup.sh`).

Install the experimental bundle **once per cluster** before `helm install`:

```bash
kubectl apply --server-side=true \
  -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.5.1/experimental-install.yaml
```

Do **not** install `standard-install.yaml` for Ferrum mesh control planes. The
standard channel at v1.5.1 does not include `TCPRoute`, `UDPRoute`, or
`XBackendTrafficPolicy`, yet Ferrum's control-plane RBAC and reconciler expect
them. Upstream rejects mixing channels — applying `standard-install.yaml` and
then adding a standalone experimental L4 CRD fails with
`multiple gateway API CRDs channels detected` (see
`scripts/gateway_api_conformance_lab_setup.sh`).

**Opt out of Gateway API entirely.** Set `controlPlane.rbac.gatewayApi=false`
so the chart does not render the `GatewayClass` or Gateway API RBAC. For an
Istio-only control plane that should not watch Gateway API resources at all,
also set `controlPlane.env.FERRUM_K8S_WATCH_GATEWAY_API_CRDS: "false"`. You do
not need to install the Gateway API CRD bundle in that posture.

**Keep Gateway API watching but manage `GatewayClass` yourself.** Leave
`controlPlane.rbac.gatewayApi=true`, install the experimental CRD bundle above,
and set `gatewayClass.create=false`.

Do not put the reserved DB/JWT variables under `controlPlane.env`; use the
first-class chart values so the rendered Deployment has a clear secret contract:

```yaml
controlPlane:
  enabled: true
  database:
    type: postgres
    existingSecret:
      name: ferrum-mesh-production-db
      urlKey: url
  credentials:
    adminJwtSecret:
      existingSecret:
        name: ferrum-mesh-production-credentials
        key: admin-jwt-secret
    cpDpGrpcJwtSecret:
      existingSecret:
        name: ferrum-mesh-production-credentials
        key: cp-dp-grpc-jwt-secret
```

Development installs can use SQLite with operator-generated random JWT
secrets:

```bash
kubectl apply --server-side=true \
  -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.5.1/experimental-install.yaml

kubectl create namespace ferrum --dry-run=client -o yaml | kubectl apply -f -
kubectl -n ferrum create secret generic ferrum-mesh-dev-credentials \
  --from-literal=admin-jwt-secret="$(openssl rand -hex 32)" \
  --from-literal=cp-dp-grpc-jwt-secret="$(openssl rand -hex 32)"

helm install ferrum ./charts/ferrum-mesh -n ferrum --create-namespace \
  -f charts/ferrum-mesh/examples/development-values.yaml
```

Production-style installs should use existing Secrets for both JWT material and
the database URL. Before running the install below, also provision the
`ferrum-mesh-production-trust-bundle` Secret in namespace `ferrum` with the
`cp-dp-trust-bundle.json` key, using the setup documented in the comments of
[`production-existing-secrets-values.yaml`](../charts/ferrum-mesh/examples/production-existing-secrets-values.yaml)
— those values mount it through a non-optional Secret volume, and the block
below does not create it. CP/DP gRPC TLS must likewise be configured before
the `helm install` step (see the paragraph after the block); treat these
commands as a scaffold to customize, not a complete production setup:

```bash
kubectl apply --server-side=true \
  -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.5.1/experimental-install.yaml

kubectl create namespace ferrum --dry-run=client -o yaml | kubectl apply -f -
kubectl -n ferrum create secret generic ferrum-mesh-production-db \
  --from-literal=url='postgres://ferrum:<percent-encoded-password>@postgres.ferrum.svc:5432/ferrum'
kubectl -n ferrum create secret generic ferrum-mesh-production-credentials \
  --from-literal=admin-jwt-secret="$(openssl rand -hex 32)" \
  --from-literal=cp-dp-grpc-jwt-secret="$(openssl rand -hex 32)"

helm install ferrum ./charts/ferrum-mesh -n ferrum \
  -f charts/ferrum-mesh/examples/production-existing-secrets-values.yaml
```

Production control planes also need CP/DP gRPC TLS configured before serving on
the in-cluster non-loopback listener. Mount the certificate/key material and set
`FERRUM_CP_GRPC_TLS_CERT_PATH` and `FERRUM_CP_GRPC_TLS_KEY_PATH` in the values
file (and configure DP trust) rather than enabling
`FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT`, which is only appropriate for isolated
local-development smoke tests.

The chart never generates JWT secrets. That avoids predictable credentials and
also avoids Helm upgrade churn from random template functions. If you need
structured database settings instead of a single URL Secret, `controlPlane.database`
also supports `host`, `port`, `name`, direct `username` / `password`, and
`params`; direct credentials are percent-encoded into `FERRUM_DB_URL`. For
Secret-backed database credentials, store the fully percent-encoded URL in a
Secret and reference it through `controlPlane.database.existingSecret` or
`controlPlane.database.urlFrom`.

## Mesh Injector Chart Defaults

When `injector.enabled=true`, the `charts/ferrum-mesh` injector Deployment runs
with a non-root, read-only runtime, `allowPrivilegeEscalation: false`, all Linux
capabilities dropped, `RuntimeDefault` seccomp, and CPU/memory requests and
limits. Override `injector.podSecurityContext`, `injector.securityContext`, or
`injector.resources` only when your custom image or cluster policy requires it.

The injector webhook also ships with a default `namespaceSelector` that excludes
`kube-system`, `kube-public`, `kube-node-lease`, `istio-system`, and namespaces
labelled `ferrum.io/injection=disabled`. The injector still requires per-pod
opt-in by default through `FERRUM_INJECTOR_REQUIRE_ANNOTATION=true`.
Managed clusters may expose additional platform namespaces such as
`gke-managed-system`, `openshift-*`, or other `kube-*` names; add those to
`injector.namespaceSelector` or label them `ferrum.io/injection=disabled` before
enabling broader injection.

Pods with `spec.hostNetwork: true` are **never** injected, regardless of
namespace selection, `injector.requireAnnotation`, or a per-pod opt-in
annotation. Such a pod shares the node's network namespace, so the iptables
init container would install the mesh capture rules in the node's own nat table
(blackholing kubelet, CNI, DNS, and every other host-network pod, with no
cleanup after the pod is deleted) and the sidecar's `15001`/`15006`/`15008`
listeners would bind node-wide. The pod is admitted unmodified — not denied —
and the webhook logs one `WARN` per skipped pod naming the pod, namespace, and
capture mode. `hostPID` / `hostIPC` are not skip conditions: they share no
namespace that an injected surface writes to. See
[docs/mesh.md](mesh.md#host-network-pods-are-never-injected).

**Injected sidecar lifecycle (issues [#4430](https://github.com/ferrum-edge/ferrum-edge/issues/4430) /
[#4431](https://github.com/ferrum-edge/ferrum-edge/issues/4431)).** The webhook
emits Ferrum as a Kubernetes **native sidecar** (`spec.initContainers` with
`restartPolicy: Always`), with exec startup/readiness probes against loopback
`/health`. That is the Job-completion shape and the startup-ordering contract:
application containers wait until the proxy is serving, and an injected Job can
finish without an operator killing Ferrum. **Minimum Kubernetes version is
1.29** (native sidecars enabled by default; 1.28 needs the `SidecarContainers`
feature gate). There is no ordinary-container fallback, so with
`injector.enabled=true` the `charts/ferrum-mesh` chart refuses to render below
1.29 (`ferrum-mesh.validateInjectorKubeVersion`) rather than let a
`failurePolicy: Fail` webhook mutate pods the apiserver will then reject. The
chart carries no `Chart.yaml: kubeVersion:` constraint, so everything else still
installs on an older cluster with `injector.enabled=false`. Kubelet
application probes — `httpGet`, `tcpSocket`, and `grpc` — are **rewritten by
default** to an `httpGet` against the sidecar's own probe port, where the
sidecar re-runs the original handler against loopback; `exec` probes are not
rewritten. The original application ports stay captured: only the sidecar's own
probe port is added to the inbound capture exclusion set (a TCP-only rule), and
only when the rewrite produced (or recovered) at least one probe the sidecar
will serve; unprobed pods get no automatic exclusion. Operator port exclusions
(`excludeInboundPorts` annotations or the injector-level default) remain
additive. Opting out
(`ferrum.io/rewriteAppProbes: "false"` or
`sidecar.istio.io/rewriteAppHTTPProbers: "false"`) leaves probes pointing at the
application ports **and** leaves those ports captured, so under strict mesh
mTLS such probes fail; the opt-out does not exempt the original application
port. Unresolved named probe ports fail admission. See
[docs/mesh.md](mesh.md#sidecar-container).

The chart mounts the injector serving certificate through a Secret volume when
the injector is enabled; the injector process does not read Kubernetes Secrets
through the API, so the default service account does not need Secret RBAC for
that mount.

The API server authenticates the mutating webhook with `clientConfig.caBundle`.
`injector.enabled=true` therefore requires **exactly one** trust source:
`injector.caBundle` (single-line base64 PEM) or
`injector.certManager.injectCaFrom` (`namespace/certificate-name`, rendered as
`cert-manager.io/inject-ca-from`). Render fails when neither or both are set.
The chart never changes `failurePolicy` from `Fail` to `Ignore` to make a
webhook without a CA render.

## Mesh Workload Health Probes

Every first-class `charts/ferrum-mesh` workload exposes independently configurable
`startup` / `liveness` / `readiness` probes under its own values subtree
(`controlPlane.probes`, `injector.probes`, `eastWest.probes`,
`ambient.probes`, `nodeAgent.probes`). Defaults leave enough startup budget for
certificate materialization and mesh/config convergence (`failureThreshold: 36`
× `periodSeconds: 5` ≈ three minutes) without pointing liveness at
dependency-aware readiness.

| Workload | Liveness / startup default | Readiness default |
| --- | --- | --- |
| `controlPlane` | `ferrum-edge health --live` against the admin listener | `ferrum-edge health` (503 while starting/unavailable; ready-but-degraded stays HTTP 200 with JSON `status: "degraded"`) |
| `ambient` | same admin `--live` exec against the ambient admin port | same admin `/health` exec. With the ambient admin HTTP port set to `0` there is no computed handler, so every **enabled** ambient probe fails render: supply `ambient.probes.<probe>.override` or set `ambient.probes.<probe>.enabled=false`. NodeWaypoint additionally refuses a `0` ambient admin port outright |
| `nodeAgent` | same admin `--live` exec when `nodeAgent.admin.enabled` and an admin port is available (the plaintext port, or the HTTPS port with `--tls` when plaintext is `0`) | same admin `/health` exec. The computed probe is omitted (not refused) when node-agent admin is disabled or has no usable port, unless an `override` handler is set. An HTTPS-only admin that requires client certificates (`tls.clientCaKey`) fails render while any enabled probe still uses the computed handler |
| `injector` | `tcpSocket` on the `webhook` port | `tcpSocket` on the `webhook` port |
| `eastWest` | `ferrum-edge health --live` against the east-west admin listener | `ferrum-edge health` (drain-aware `/health`; `tcpSocket` on `tls-passthru` is not used because it stays ready after SIGTERM) |

Liveness and startup share the process-only handler so an alive-but-degraded
workload is not restart-looped. Readiness uses dependency-aware `/health`:
starting/unavailable fail readiness (HTTP 503), while ready-but-degraded
remains HTTP 200 / Ready with degradation observable in the JSON body (the
built-in `ferrum-edge health` command evaluates HTTP status). Per-probe
`override` maps replace only that probe's handler; a shared `probes.override`
is rejected by `values.schema.json`.

Serving mesh workloads (`controlPlane`, `eastWest`, `ambient`) also render
the gateway chart's graceful-shutdown contract: `FERRUM_SHUTDOWN_DRAIN_SECONDS`,
optional `FERRUM_SHUTDOWN_PREDRAIN_SECONDS`, native `preStop.sleep`, and
`terminationGracePeriodSeconds` sized for the full additive budget in
[graceful_shutdown.md](graceful_shutdown.md). `controlPlane` runs `cp`
mode, which honors the pre-drain window on its admin and CP-gRPC accept loops,
so the `<1.29` remediation (`shutdownPreStopSeconds: 0` plus a raised
`shutdownPreDrainSeconds`) is a real contract there and not just a rendered env.
One-shot CNI uninstall hooks receive none of it.
The **injector** receives its own smaller version: `FERRUM_SHUTDOWN_DRAIN_SECONDS`
(30), `preStop.sleep` (30s, the readiness `failureThreshold × periodSeconds`
endpoint-removal budget), and `terminationGracePeriodSeconds: 65` — preStop +
drain + 5s process-exit slack, validated at render. `injector` mode runs none of
the serving shutdown stages, so the additive serving budget does not apply; the
window matters because a `/mutate` call landing on a terminating replica is
connection-refused and fails pod CREATE cluster-wide. The **node-agent** renders
`terminationGracePeriodSeconds` (30) only: `node_agent` mode never reads
`FERRUM_SHUTDOWN_DRAIN_SECONDS` and the DaemonSet sits behind no Service, so a
preStop sleep would only delay node drains.

Restricted-compatible `securityContext` and non-empty `resources` defaults
apply to control plane and east-west. Ambient keeps its host-network
datapath capabilities after dropping ALL; its `securityContext` accepts only
`allowPrivilegeEscalation`, `readOnlyRootFilesystem`, `capabilities.drop`, and
`capabilities.add`, so an unsupported key is rejected rather than ignored.
`allowPrivilegeEscalation` defaults to `false` on the steady-state proxy
container, not only on the UDP preflight.

Each workload's `admin.bindAddress` must be an IP literal and its
`admin.allowedCidrs` (and `observability.metrics.allowedCidrs`) is validated
entry-for-entry against the runtime's strict CIDR parser. For `controlPlane` a
full-family allowlist (`0.0.0.0/0`, `::/0`, an IPv4-mapped `/96`, or a
covering union) is not accepted as plaintext-admin protection. While the
computed exec probes are enabled, the chart predicts the probe's source address
from the bind: wildcard and loopback IPv4 binds (`""`, `*`, `0.0.0.0`, and any
`127/8` address) are predicted as `127.0.0.1`, a wildcard IPv6 bind `::` as
`::1`, but a specific non-loopback IPv4 bind (for example `10.0.0.5`) is
predicted as that exact address, not loopback. The allowlist must cover the
predicted source (or a CIDR covering it); this is chart-side prediction, not an
observed OS source address, and overriding or disabling every computed probe
handler — or disabling plaintext admin — drops the source-address tie-in. An
enabled computed probe with no usable handler — for example `admin.httpPort: 0`
with readiness still enabled — fails render instead of silently omitting the
probe.

### Mesh metrics scrape

`charts/ferrum-mesh` `observability.enabled` (default `false`) does not change
admin bind addresses. When enabled it renders `FERRUM_METRICS_ALLOWED_CIDRS` /
`FERRUM_METRICS_BEARER_TOKEN`, dedicated metrics Services for Deployments (the
main control-plane Service stays gRPC-only; east-west stays `tls-passthru`), a
Prometheus Operator `ServiceMonitor`, and `PodMonitor`s for the host-network
ambient and node-agent DaemonSets. Alerts and monitors fail render without a
scrape credential. `FerrumMeshControlPlaneConfigStale` does not use `absent()`
for optional mesh emitters.

A metrics bearer credential is only ever attached to a **verified HTTPS**
scrape. `FERRUM_METRICS_BEARER_TOKEN` also unlocks full `/health`, `/status`,
and `/overload` diagnostic detail, and both mesh DaemonSets run on the host
network, so a plaintext scrape would put the credential on the node network on
every interval. With `observability.metrics.bearerToken.existingSecret.name`
set, the `ServiceMonitor` and both `PodMonitor` endpoints select
`port: admin-https` with `scheme: https` and the monitor's `tlsConfig`, and the
chart fails render when a scraped component has no usable HTTPS admin listener,
when the selected `tlsConfig` is empty, or when `tlsConfig.insecureSkipVerify`
is `true` alongside the credential. An `observability.metrics.allowedCidrs`-only
scrape carries no credential and may stay on plaintext `admin-http`.

Admin HTTPS uses one shape on every mesh workload —
`<component>.admin.httpsPort` (default `0`) plus `<component>.admin.tls`
(`enabled`, `secretName`, `mountPath`, `certKey`, `keyKey`, optional
`clientCaKey` / `crlKey`) for `controlPlane`, `eastWest`, and `ambient`,
and the pre-existing `nodeAgent.admin.httpsPort` / `nodeAgent.admin.tls`. The
chart mounts the Secret read-only and renders `FERRUM_ADMIN_HTTPS_PORT` with the
matching `FERRUM_ADMIN_TLS_*` paths; setting `admin.httpPort: 0` alongside it
makes the component HTTPS-only.

```yaml
observability:
  enabled: true
  metrics:
    bearerToken:
      existingSecret:
        name: mesh-metrics-bearer
    serviceMonitor:
      tlsConfig:
        ca:
          secret:
            name: mesh-scrape-ca
            key: ca.crt
        serverName: ferrum-mesh-control-plane-metrics.ferrum.svc
    podMonitor:
      tlsConfig:
        ca:
          secret:
            name: mesh-scrape-ca
            key: ca.crt

controlPlane:
  admin:
    bindAddress: 0.0.0.0
    httpsPort: 9443
    tls:
      enabled: true
      secretName: cp-admin-tls
```

Example: disable control-plane probes, and set the injector readiness handler
explicitly. An `httpGet` probe always fails there: plain HTTP does not get past
the TLS handshake, and with `scheme: HTTPS` the injector answers `404`, because
it serves only `POST /mutate`. Use `tcpSocket`, which is also the default:

```yaml
controlPlane:
  probes:
    startup:
      enabled: false
    liveness:
      enabled: false
    readiness:
      enabled: false

injector:
  probes:
    readiness:
      override:
        tcpSocket:
          port: webhook
```

## Liveness and Readiness Probes

Ferrum Edge serves unauthenticated `/live`, `/health`, and `/status` on the admin listener. The unauthenticated `/health` response includes only `status` and `ready`. Authenticated detail (admin JWT, metrics bearer token, or an allowed metrics CIDR) additionally includes fields such as `mode`, `database`, `cached_config`, and `admin_writes_enabled`.

Important behavior:

- `/live` returns HTTP `200` whenever the process and admin listener are up.
- `/health` returns HTTP `200` once the gateway is ready, and HTTP `503` while it is `"starting"`, `"unavailable"` (a lost dependency such as a stale DP config), or `"draining"` after SIGTERM.
- A ready gateway with a degraded dependency (for example a disconnected database while serving cached config) still returns `200`, with JSON `status: "degraded"`.

### Startup Timing

At startup, the gateway runs DNS warmup followed by optional connection pool warmup (`FERRUM_POOL_WARMUP_ENABLED=true` by default) before accepting traffic. With many backends, this can add a few seconds to startup. If your startup probe is too aggressive, increase `failureThreshold` or `initialDelaySeconds` to accommodate warmup time. See [connection_pooling.md](connection_pooling.md#connection-pool-warmup) for details.

### Default Probe Strategy

Use this when cached config is acceptable and you mainly want to know whether the process and admin listener are alive. The probes use the **exec** `ferrum-edge health` check, which connects to `127.0.0.1` inside the pod and therefore works with the safe loopback admin default (an `httpGet` probe targets the pod IP and would miss a loopback-bound listener — see "Admin bind address" above).

Liveness and startup add `--live` so they probe `GET /live` (200 whenever the process and admin listener are up); readiness omits it to probe `GET /health` (503 until the gateway is ready). Do **not** point liveness at `/health` — an alive-but-unready pod (e.g. a `dp` that has lost its `cp`) would fail liveness and restart-loop instead of merely being dropped from Service endpoints:

```yaml
livenessProbe:
  exec:
    command: ["/app/ferrum-edge", "health", "--live", "-p", "9000", "--host", "127.0.0.1"]
  initialDelaySeconds: 10
  periodSeconds: 15

readinessProbe:
  exec:
    command: ["/app/ferrum-edge", "health", "-p", "9000", "--host", "127.0.0.1"]
  initialDelaySeconds: 5
  periodSeconds: 10

startupProbe:
  exec:
    command: ["/app/ferrum-edge", "health", "--live", "-p", "9000", "--host", "127.0.0.1"]
  failureThreshold: 30
  periodSeconds: 5
```

### Strict Readiness

An `httpGet` probe returns success for any 2xx status from `/health`. However, `httpGet` probes connect to the **pod IP**, so they only work when admin is bound non-loopback (`FERRUM_ADMIN_BIND_ADDRESS=0.0.0.0`) — which in `database`/`cp` modes also requires an allowlist, admin TLS, or the explicit insecure opt-in (see "Admin bind address" above). With the loopback default, use the **exec** `ferrum-edge health` probe shown above instead.

> **Note**: The distroless image has no shell or curl, so exec probes using `/bin/sh` or `curl` are not available. Use `httpGet` probes or the built-in `ferrum-edge health` subcommand.

`ferrum-edge health` passes only on HTTP `200`; it does not parse the response body. Without `-p`/`--host` it reads `FERRUM_ADMIN_HTTP_PORT` (default `9000`) and `FERRUM_ADMIN_BIND_ADDRESS` from the container environment (or `ferrum.conf`), connecting to `127.0.0.1` (or `::1`) when the bind address is a wildcard, so a bare command also works:

```yaml
readinessProbe:
  exec:
    command: ["/app/ferrum-edge", "health"]
  initialDelaySeconds: 5
  periodSeconds: 10
```

### Data Plane Readiness After Config Sync

In DP mode, `/health` stays `503` (`"starting"`) until the first Control Plane snapshot has been applied, so a new DP pod does not receive Service traffic before it has config.

#### Bounded stale config while every CP is lost

A data plane keeps serving its last **applied** CP snapshot during control-plane outages, but that window is bounded. When **every** CP is unreachable and the applied snapshot reaches `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` (default **3600**), `/health` reports `ready: false` with `status: "unavailable"` so Kubernetes stops steering new traffic to the pod. Under the default `FERRUM_DP_CONFIG_STALE_ACTION=fail_closed`, new HTTP/1.1, HTTP/2, HTTP/3, TCP, UDP-session, and DTLS-session admissions are refused at the proxy boundary while already-accepted connections and in-flight requests drain normally. Partial CP loss (another CP remains authoritative) and successful multi-CP failover do **not** trigger the fence — only total CP authority loss combined with an aged applied snapshot does. Setting the bound to `0` restores unbounded serving as an explicit, deliberately unsafe opt-in.

The `ferrum-gateway` chart exposes these as `dp.configMaxStaleSeconds` and `dp.configStaleAction` (omitted values keep the binary defaults above). Authenticated `/health` includes a fixed-cardinality `dp_config` object for operators who need the live reason and counters. See [cp_dp_mode.md](cp_dp_mode.md#bounded-last-known-good-configuration-age) for the full semantics, recovery requirements, and metrics.

In authenticated `/health` detail, `proxy_count` is reported inside `cached_config`, not as a top-level field. It is not exposed to unauthenticated probes.

If you enable admin TLS and want probes over HTTPS, point the probe at `9443` with `scheme: HTTPS`:

```yaml
readinessProbe:
  httpGet:
    path: /health
    port: admin-https
    scheme: HTTPS
```

For TLS-only deployments where `FERRUM_ADMIN_HTTP_PORT=0` (plaintext admin disabled), you **must** use either `scheme: HTTPS` probes or the `ferrum-edge health --tls` exec probe:

```yaml
readinessProbe:
  exec:
    command: ["/app/ferrum-edge", "health", "--tls", "--tls-no-verify"]
  initialDelaySeconds: 5
  periodSeconds: 10
```

> **Auto-detection**: When `FERRUM_ADMIN_HTTP_PORT=0` is set in the container environment, `ferrum-edge health` automatically uses TLS + port 9443 without needing the `--tls` flag. Certificate verification still applies: with a private or self-signed admin certificate, keep `--tls-no-verify` as in the example above, or the probe always fails with a certificate-trust error. Auto-detection applies only when `-p` is omitted: with an explicit port (for example `-p 9443`), pass `--tls` as well, or the check speaks plaintext to the HTTPS listener.

## Appendix: Raw Manifests

The examples below are the hand-written manifests that the
[`charts/ferrum-gateway`](#core-gateway-helm-chart-recommended) chart renders
for you. Prefer the chart for new deployments; these remain useful as a
reference for the exact ports, probes, env, and Services the chart produces, and
for environments that cannot use Helm.

### Single-Node Database Mode Example

This example exposes proxy traffic publicly and keeps the admin API private.

Generate your own admin JWT secret (at least 32 characters; for example
`openssl rand -hex 32`) and substitute it for the
`change-me-to-a-32-character-admin-secret` placeholder below before applying
the manifest — startup rejects a shorter `FERRUM_ADMIN_JWT_SECRET`.

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: ferrum-edge-secrets
type: Opaque
stringData:
  db-url: postgres://ferrum:change-me@postgres.default.svc.cluster.local:5432/ferrum
  admin-jwt-secret: change-me-to-a-32-character-admin-secret
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ferrum-edge
spec:
  replicas: 2
  selector:
    matchLabels:
      app: ferrum-edge
  template:
    metadata:
      labels:
        app: ferrum-edge
    spec:
      # preStop sleep + the full post-SIGTERM shutdown budget must fit inside
      # this window: Kubernetes starts the grace clock at pod deletion, preStop
      # included. See docs/graceful_shutdown.md.
      terminationGracePeriodSeconds: 110
      containers:
        - name: ferrum-edge
          image: docker.io/ferrumedge/ferrum-edge:1.6.0
          imagePullPolicy: IfNotPresent
          args: ["run"]
          env:
            - name: FERRUM_MODE
              value: database
            - name: FERRUM_DB_TYPE
              value: postgres
            - name: FERRUM_DB_URL
              valueFrom:
                secretKeyRef:
                  name: ferrum-edge-secrets
                  key: db-url
            - name: FERRUM_ADMIN_JWT_SECRET
              valueFrom:
                secretKeyRef:
                  name: ferrum-edge-secrets
                  key: admin-jwt-secret
            - name: FERRUM_LOG_LEVEL
              value: info
          # Only the plaintext listeners run here: the HTTPS proxy listener
          # (8443) starts only with frontend TLS (FERRUM_FRONTEND_TLS_CERT_PATH /
          # FERRUM_FRONTEND_TLS_KEY_PATH, or the _SOURCE pair) and admin HTTPS
          # (9443) only with admin TLS. When you configure them, add these
          # entries here and the matching Service ports below, as the chart
          # does:
          #   - name: proxy-https
          #     containerPort: 8443
          #   - name: admin-https
          #     containerPort: 9443
          ports:
            - name: proxy-http
              containerPort: 8000
            - name: admin-http
              containerPort: 9000
          # Admin binds to loopback by default, so probes use the in-pod exec
          # health check (the kubelet's httpGet would target the pod IP and miss
          # a loopback listener). See "Admin bind address" above before switching
          # to httpGet probes. Liveness/startup use --live (GET /live: up != ready)
          # so an alive-but-unready pod is not restart-looped; readiness omits it
          # (GET /health: 503 until ready).
          startupProbe:
            exec:
              command: ["/app/ferrum-edge", "health", "--live", "-p", "9000", "--host", "127.0.0.1"]
            failureThreshold: 30
            periodSeconds: 5
          livenessProbe:
            exec:
              command: ["/app/ferrum-edge", "health", "--live", "-p", "9000", "--host", "127.0.0.1"]
            initialDelaySeconds: 10
            periodSeconds: 15
          readinessProbe:
            exec:
              command: ["/app/ferrum-edge", "health", "-p", "9000", "--host", "127.0.0.1"]
            initialDelaySeconds: 5
            periodSeconds: 10
            # Rendered explicitly (the Kubernetes default is also 3) because
            # failureThreshold x periodSeconds is the probe-driven
            # endpoint-removal latency the preStop window below is sized from.
            failureThreshold: 3
          # Endpoint-removal lag. Kubernetes removes the pod from the Service
          # concurrently with stopping it, so without a preStop hook the gateway
          # closes its accept loops while kube-proxy is still steering new
          # connections at it. `sleep` is a native SleepAction (Kubernetes 1.29+,
          # GA in 1.30) and needs NO shell, so it works on the distroless image.
          # On older clusters drop this block and set
          # FERRUM_SHUTDOWN_PREDRAIN_SECONDS instead, which holds the accept
          # loops open after SIGTERM while readiness already reports 503.
          lifecycle:
            preStop:
              sleep:
                seconds: 30
          resources:
            requests:
              cpu: 250m
              memory: 64Mi
            limits:
              cpu: "2"
              memory: 256Mi
---
apiVersion: v1
kind: Service
metadata:
  name: ferrum-edge-proxy
spec:
  type: ClusterIP
  selector:
    app: ferrum-edge
  ports:
    - name: http
      port: 80
      targetPort: proxy-http
    # With frontend TLS configured (see the Deployment comment), also publish:
    # - name: https
    #   port: 443
    #   targetPort: proxy-https
---
# Optional cluster-internal admin Service. This only works if the gateway binds
# admin to the pod IP — the Deployment above uses the safe loopback default, so
# this Service would route to a port where nothing is listening. To use it, add
# to the Deployment env: FERRUM_ADMIN_BIND_ADDRESS=0.0.0.0 plus a protection
# control (FERRUM_ADMIN_ALLOWED_CIDRS including the consumer ranges, admin TLS,
# or FERRUM_ALLOW_INSECURE_ADMIN_HTTP=true with a NetworkPolicy), per the
# "Admin bind address" note above. Otherwise omit this Service and reach admin
# in-pod (exec health check / `kubectl exec`). Always pair it with a
# NetworkPolicy restricting access to the admin port.
apiVersion: v1
kind: Service
metadata:
  name: ferrum-edge-admin
spec:
  type: ClusterIP
  selector:
    app: ferrum-edge
  ports:
    - name: http
      port: 9000
      targetPort: admin-http
    # With admin TLS configured, also publish:
    # - name: https
    #   port: 9443
    #   targetPort: admin-https
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: ferrum-edge
  annotations:
    # Add ingress-controller-specific annotations here if needed.
spec:
  rules:
    - host: edge.example.internal
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: ferrum-edge-proxy
                port:
                  name: http
```

If your cluster publishes services directly instead of using ingress, change `ferrum-edge-proxy` to `type: LoadBalancer`. Publish port 443 there only after configuring frontend TLS; without it nothing listens on 8443 and the port refuses connections.

### MongoDB Variant

For MongoDB, replace the Secret and Deployment `env` section:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: ferrum-edge-secrets
type: Opaque
stringData:
  # For Atlas: mongodb+srv://user:pass@cluster0.abc123.mongodb.net/ferrum
  db-url: mongodb://ferrum:change-me@mongodb.default.svc.cluster.local:27017/ferrum?replicaSet=rs0
  admin-jwt-secret: change-me-to-a-32-character-admin-secret
```

Key `env` changes in the Deployment:

```yaml
env:
  - name: FERRUM_DB_TYPE
    value: mongodb
  - name: FERRUM_DB_URL
    valueFrom:
      secretKeyRef:
        name: ferrum-edge-secrets
        key: db-url
  - name: FERRUM_MONGO_DATABASE
    value: ferrum
  - name: FERRUM_MONGO_REPLICA_SET
    value: rs0
```

**Notes:**
- `FERRUM_DB_READ_REPLICA_URL` is SQL-only and not used by MongoDB; Ferrum's MongoDB config store forces primary reads
- `FERRUM_DB_POOL_*` settings are ignored for MongoDB
- For MongoDB on Kubernetes, consider the [MongoDB Community Kubernetes Operator](https://github.com/mongodb/mongodb-kubernetes-operator)
- See [docs/mongodb.md](mongodb.md) for the full deployment guide

## Control Plane / Data Plane Layout

For CP/DP mode, keep the Control Plane private and expose only the Data Plane proxy service.

The Control Plane and Data Plane manifests below read `cp-dp-grpc-jwt-secret` from
the `ferrum-edge-secrets` Secret. Add that key (at least 32 characters, distinct
from `admin-jwt-secret`) to the Secret shown in the single-node example before
applying them.

> **Admin bind for CP/DP admin Services.** The admin Services below publish ports
> `9000`/`9443`, but admin binds to loopback by default (see "Admin bind address"
> above), so these Services only work if the pod sets
> `FERRUM_ADMIN_BIND_ADDRESS=0.0.0.0`. The Control Plane is a **writable** admin
> (`cp` mode), so a non-loopback plaintext bind also needs `FERRUM_ADMIN_ALLOWED_CIDRS`
> (including `127.0.0.1`/`::1` for the exec probe), admin TLS, or
> `FERRUM_ALLOW_INSECURE_ADMIN_HTTP=true` + a `NetworkPolicy` — both shown below.
> Omit the admin Service entirely if you only need in-pod (`kubectl exec`) admin
> access; the gRPC Service (`50051`) is independent.

With the Helm chart, set `networkPolicy.enabled=true` and configure
`networkPolicy.allowedNamespaceSelectors` / `networkPolicy.allowedPodSelectors`
to restrict admin and CP gRPC ingress while leaving proxy ports open (`cp` mode
has no proxy listeners, so a CP policy only has the restricted rule). Example
manifest for the Control Plane (adjust selectors to your DP, scrape, and admin
clients):

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: ferrum-edge-cp
spec:
  podSelector:
    matchLabels:
      app: ferrum-edge-cp
  policyTypes: ["Ingress"]
  ingress:
    # Admin + CP gRPC: only from trusted namespaces/pods.
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: ferrum
          podSelector:
            matchLabels:
              app.kubernetes.io/name: prometheus
      ports:
        - protocol: TCP
          port: 9000
        - protocol: TCP
          port: 9443
        - protocol: TCP
          port: 50051
```

### CP configuration-stream budgets (size them per workload)

`ConfigSync.Subscribe`, `MeshConfigSync.MeshSubscribe`, and both ADS methods
draw from one layered CP admission controller. **The sizing unit is one stream
per DP *or per mesh workload***: every injected sidecar and every ambient node
proxy holds one `MeshSubscribe` stream for its whole life, so on a mesh install
these budgets count pods, not control-plane clients.

| Budget | Env var | Default |
|---|---|---|
| Total streams per CP process | `FERRUM_XDS_MAX_TOTAL_STREAMS` | `8192` |
| Streams per namespace/tenant | `FERRUM_XDS_MAX_STREAMS_PER_NAMESPACE` | `4096` |
| Streams per authenticated principal (JWT `sub`) | `FERRUM_XDS_MAX_STREAMS_PER_PRINCIPAL` | `2048` |
| Streams per node state key | `FERRUM_XDS_MAX_STREAMS_PER_NODE` | `4` |
| Distinct active node state keys | `FERRUM_XDS_MAX_ACTIVE_NODES` | `16384` |

Size each at **≥ fleet ÷ CP replicas**, with headroom for reconnect overlap: a
rolling update surges new pods that take new streams while the pods they replace
still hold theirs. Two shapes deserve explicit attention:

- **Shared ServiceAccount.** Native mesh subscribers must present
  `node_id == JWT sub`, so every workload projecting the same ServiceAccount
  token presents ONE principal to the CP. `FERRUM_XDS_MAX_STREAMS_PER_PRINCIPAL`
  is then a fleet bound, not a tenancy bound — size it from the fleet.
- **NAT / `externalTrafficPolicy: Cluster`.** The *connection* caps
  (`FERRUM_CP_GRPC_MAX_CONNECTIONS`, default `1024`, and
  `FERRUM_CP_GRPC_MAX_CONNECTIONS_PER_IP`, default `64`) are separate DoS bounds
  and are deliberately not raised with the stream budgets. Behind a NAT gateway
  or a Service that rewrites the source address, every subscriber appears to the
  CP as one IP, so a fleet larger than `64` is refused at the connection layer
  before admission is consulted. Preserve the client address
  (`externalTrafficPolicy: Local`, a direct pod-to-pod CP Service, or per-node
  egress) rather than raising a per-IP DoS bound by reflex.

Each layer emits a rate-limited `warn!` (at most once per 60s per layer) naming
the layer, its `FERRUM_XDS_MAX_*` variable, and the current/limit values once
occupancy reaches 80% of the ceiling; alert on
`ferrum_cp_grpc_active_streams` / `ferrum_cp_grpc_active_node_ids` approaching
the configured limits and on
`ferrum_cp_grpc_stream_admission_rejections_total`.

A refused subscriber is **not** a data-plane outage: a `RESOURCE_EXHAUSTED`
refusal proves the CP is alive, so the DP records it as *reconnecting*, keeps
serving last-known-good configuration, keeps retrying, and does not latch
`FERRUM_DP_CONFIG_MAX_STALE_SECONDS` / trip
`FERRUM_DP_CONFIG_STALE_ACTION=fail_closed`. Watch
`ferrum_dp_cp_admission_refused_total` for it. A native sidecar that has never
received a slice is the exception that still hurts immediately: its
`startupProbe` cannot pass, and because the sidecar is `initContainers[0]` the
pod wedges in `Init:0/2` — which is what an undersized per-namespace budget
looks like during a rollout. See
[cp_dp_mode.md](cp_dp_mode.md) and [mesh.md](mesh.md#xds-ads-admission-budgets).

### Mesh config ordering across CP replicas

Mesh data planes list several control planes in `FERRUM_DP_CP_GRPC_URLS` and fail
over between them. To stop a failover from applying an **older** control plane's
slice — resurrecting withdrawn authorization policies, trust bundles, or
workloads — every mesh slice carries an authoritative
`(authority, sequence)` revision and the data plane refuses one that is not newer
than the revision it already accepted. Both control-plane shapes publish one:

| CP shape | authority | sequence |
|---|---|---|
| database-backed (`FERRUM_K8S_CONTROLLER_ENABLED=false`) | `FERRUM_MESH_CONFIG_AUTHORITY_ID` (default `db`) | the store's `config_changes` cursor |
| Kubernetes CRD controller (`FERRUM_K8S_CONTROLLER_ENABLED=true`, the in-pod default) | `k8s`, or `k8s:<FERRUM_MESH_CONFIG_K8S_AUTHORITY_ID>` | a Kubernetes `resourceVersion` convergence watermark |

Nothing needs to be configured for the ordinary case: replicas of one control
plane deployment watching one cluster already share the domain and derive the
sequence from cluster state, so the gate engages by default. The operator-visible
behaviour is:

- **Every replica of a control plane deployment must agree on the authority.**
  Set `FERRUM_MESH_CONFIG_K8S_AUTHORITY_ID` (if you set it at all) on the
  Deployment, never per pod. Two control planes watching *different* clusters
  must use *different* values, or their sequences claim a comparability they do
  not have.
- **A restarted or freshly rolled replica is safe.** It re-derives the watermark
  from a current cluster revision, which is at or above anything the previous
  process observed, so a rollout cannot rewind the published revision.
- **A replica whose watch is behind holds itself back.** The sequence is the
  minimum over every watched scope, so a stalled or still-listing watcher stops
  the revision advancing rather than overstating freshness. A data plane failing
  over to such a replica quarantines its slice (`stale_revision` on
  `GET /mesh/config-drift`), keeps serving its last-good configuration, and
  recovers when that replica catches up — within about one
  `FERRUM_K8S_WATCH_IDLE_RELIST_SECS` window (default 300 s) at worst, and
  immediately on the next cluster change. Lower that interval if you want a
  tighter bound. **Alert on `quarantine_active`**, not on individual
  quarantines.
- **A replica holding back its own mesh recovers on its own.** Because the
  sequence is a minimum over scopes, a change in one busy scope while the rest
  are quiet cannot advance it; the control plane keeps sending mesh data planes
  the last accepted mesh configuration and mesh routes rather than stamping new
  content with the old sequence (`dp` data planes are not affected). Instead of
  waiting out the relist window, it immediately asks every watch scope for a
  fresh authoritative boundary (at most once per 5 s per scope), so the withheld
  mesh is released after one relist round trip. A scope that cannot relist still
  blocks the sequence from advancing.
- **After an etcd restore-from-backup**, Kubernetes `resourceVersion` can rewind.
  That is never auto-adopted inside one authority (it is indistinguishable from a
  rollback attack). Set `FERRUM_MESH_CONFIG_K8S_AUTHORITY_ID` to a new value and
  roll the control plane: data planes see a new ordering domain and adopt it
  after `FERRUM_MESH_CONFIG_REVISION_ADOPT_SECS`.
  `POST /mesh/config-revision/reset?confirm=true` on each data plane is the
  per-DP alternative (without `?confirm=true` it is refused `400`; see
  [admin_api.md](admin_api.md#mesh-config-revision-reset-mesh-mode)).
- **`FERRUM_MESH_CONFIG_AUTHORITY_ID=`** (empty) disables revision publication
  entirely, on either shape. Data planes then apply no cross-CP ordering — only
  do this deliberately.

The Kubernetes control plane costs one extra one-item list request per watch
scope per relist window for this (the authoritative boundary read), plus a
relist sweep — at most one per 5 s — while a reconcile is actively withholding
mesh content; it adds no request-path work and no per-object state. See
[`docs/mesh.md`](mesh.md#authoritative-config-revisions-and-stale-fallback-rejection)
for the full contract.

### Control Plane

- Container ports: `9000` and `50051`, plus `9443` only with admin TLS
  (`FERRUM_ADMIN_TLS_CERT_PATH`/`FERRUM_ADMIN_TLS_KEY_PATH`); a CP runs no proxy
  listeners
- Service type: `ClusterIP`
- Key env vars:

```yaml
env:
  - name: FERRUM_MODE
    value: cp
  # Inside a pod the binary defaults both of these to true. This CP is a
  # database-backed config distributor with no Kubernetes RBAC, so its
  # Gateway API / Istio / core watches would 403-retry for the life of the
  # process. The chart sets both to false for mode=cp; do the same here.
  - name: FERRUM_K8S_CONTROLLER_ENABLED
    value: "false"
  - name: FERRUM_K8S_POD_DISCOVERY_ENABLED
    value: "false"
  - name: FERRUM_DB_TYPE
    value: postgres
  - name: FERRUM_DB_URL
    valueFrom:
      secretKeyRef:
        name: ferrum-edge-secrets
        key: db-url
  - name: FERRUM_ADMIN_JWT_SECRET
    valueFrom:
      secretKeyRef:
        name: ferrum-edge-secrets
        key: admin-jwt-secret
  # Bind admin to the pod IP so the ferrum-edge-cp ClusterIP Service can reach it
  # (admin defaults to loopback). cp is writable, so a non-loopback plaintext
  # admin bind also requires the allowlist below (or admin TLS / the insecure
  # opt-in). Include 127.0.0.1/::1 so the exec health probe is not dropped.
  - name: FERRUM_ADMIN_BIND_ADDRESS
    value: "0.0.0.0"
  - name: FERRUM_ADMIN_ALLOWED_CIDRS
    value: "127.0.0.1/32,::1/128,10.0.0.0/8" # replace 10.0.0.0/8 with your scrape/CP-admin source ranges
  - name: FERRUM_CP_GRPC_LISTEN_ADDR
    value: 0.0.0.0:50051
  # A non-loopback CP gRPC bind requires CP server TLS (or the development-only
  # FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true on both sides). Mount the cert/key
  # (for example from a TLS Secret) at these paths; see the paired TLS examples
  # in cp_dp_mode.md#transport-security-tlsmtls.
  - name: FERRUM_CP_GRPC_TLS_CERT_PATH
    value: /certs/server.pem
  - name: FERRUM_CP_GRPC_TLS_KEY_PATH
    value: /certs/server-key.pem
  - name: FERRUM_CP_DP_GRPC_JWT_SECRET
    valueFrom:
      secretKeyRef:
        name: ferrum-edge-secrets
        key: cp-dp-grpc-jwt-secret
```

Control Plane service example:

```yaml
apiVersion: v1
kind: Service
metadata:
  name: ferrum-edge-cp
spec:
  type: ClusterIP
  selector:
    app: ferrum-edge-cp
  ports:
    - name: admin-http
      port: 9000
      targetPort: 9000
    - name: grpc
      port: 50051
      targetPort: 50051
```

### Data Plane

- Container ports: `8000`, `8443`, `9000`, plus `9443` only with admin TLS.
  A DP binds 8443 whenever the port is nonzero but refuses TLS handshakes
  until it has a certificate: either its own frontend TLS
  (`FERRUM_FRONTEND_TLS_CERT_PATH`/`FERRUM_FRONTEND_TLS_KEY_PATH`) or Gateway
  TLS delivered by a Kubernetes-controller CP. The database-backed CP above
  delivers no Gateway TLS, so configure frontend TLS on the DP before
  publishing 443, or set `FERRUM_PROXY_HTTPS_PORT=0`
- Public service: proxy ports only
- Private service: admin ports only
- Key env vars:

```yaml
env:
  - name: FERRUM_MODE
    value: dp
  # Single CP (simple): https with the CA that issued the CP server cert
  # (mounted like the CP cert above). A non-loopback http:// URL is rejected
  # unless both sides set FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true (development
  # only). See cp_dp_mode.md#transport-security-tlsmtls.
  - name: FERRUM_DP_CP_GRPC_URLS
    value: https://ferrum-edge-cp:50051
  - name: FERRUM_DP_GRPC_TLS_CA_CERT_PATH
    value: /certs/ca.pem
  # Multi-CP failover (recommended for HA):
  # - name: FERRUM_DP_CP_GRPC_URLS
  #   value: "https://cp-east:50051,https://cp-west:50051,https://cp-central:50051"
  # - name: FERRUM_DP_CP_FAILOVER_PRIMARY_RETRY_SECS
  #   value: "300"
  # Stale-config fence (chart: dp.configMaxStaleSeconds / dp.configStaleAction):
  # - name: FERRUM_DP_CONFIG_MAX_STALE_SECONDS
  #   value: "3600"
  # - name: FERRUM_DP_CONFIG_STALE_ACTION
  #   value: "fail_closed"
  - name: FERRUM_CP_DP_GRPC_JWT_SECRET
    valueFrom:
      secretKeyRef:
        name: ferrum-edge-secrets
        key: cp-dp-grpc-jwt-secret
  # No FERRUM_ADMIN_JWT_SECRET: a DP must never hold the CP's admin-jwt-secret,
  # which mints fleet-global admin tokens the CP accepts. The DP's read-only
  # admin API generates a random key; to query it, add a DP-only
  # FERRUM_ADMIN_JWT_VIEWER_SECRET from a Secret the CP does not use.
  # Bind admin to the pod IP so the private admin Service can reach it (admin
  # defaults to loopback). dp admin is read-only, so a non-loopback plaintext
  # bind only warns (no hard error), but still pair it with a NetworkPolicy — and
  # if you also set FERRUM_ADMIN_ALLOWED_CIDRS, include 127.0.0.1/::1 for the exec
  # health probe. Omit this and the admin Service to keep admin in-pod only.
  - name: FERRUM_ADMIN_BIND_ADDRESS
    value: "0.0.0.0"
```

For multi-region Kubernetes deployments with CP failover across clusters, see [multi_region_ha.md](multi_region_ha.md).

Data Plane proxy service example:

```yaml
apiVersion: v1
kind: Service
metadata:
  name: ferrum-edge-dp-proxy
spec:
  type: LoadBalancer
  selector:
    app: ferrum-edge-dp
  ports:
    - name: http
      port: 80
      targetPort: 8000
    # Publish HTTPS only once the DP has a certificate (see "Container ports"
    # above); without one, 8443 accepts TCP but refuses every TLS handshake.
    # - name: https
    #   port: 443
    #   targetPort: 8443
```

Data Plane admin service example:

```yaml
apiVersion: v1
kind: Service
metadata:
  name: ferrum-edge-dp-admin
spec:
  type: ClusterIP
  selector:
    app: ferrum-edge-dp
  ports:
    - name: http
      port: 9000
      targetPort: 9000
```

## Managing Stream Proxy Port Exposure

Ferrum Edge can bind dedicated TCP or UDP ports through `listen_port`. Kubernetes will only route traffic to those listeners if you publish matching service ports.

Example: exposing a TCP proxy on `15432`:

```yaml
ports:
  - name: tcp-15432
    containerPort: 15432
    protocol: TCP
---
apiVersion: v1
kind: Service
metadata:
  name: ferrum-edge-stream
spec:
  type: LoadBalancer
  selector:
    app: ferrum-edge
  ports:
    - name: tcp-15432
      port: 15432
      targetPort: 15432
      protocol: TCP
```

For UDP, keep the same pattern but set `protocol: UDP` on both the container port and the service port.

## File Mode on Kubernetes

File mode works well with a `ConfigMap`, but Kubernetes does not send `SIGHUP` automatically when the mounted config changes.

Recommended options:

- Roll the `Deployment` after updating the `ConfigMap`. The
  `charts/ferrum-gateway` chart does this for you when the config comes from
  `file.inlineConfig`: the pod template carries a `checksum/config` annotation,
  so `helm upgrade` with changed inline config rolls the pods. With
  `file.existingConfigMap` the chart cannot see the content; roll the
  Deployment yourself (`kubectl rollout restart`) or use a reloader controller.
- Use a reloader controller that rolls the pods when the `ConfigMap` changes,
  or, with raw manifests, a sidecar that sends `SIGHUP`. A sidecar can only
  signal the gateway when the pod shares a process namespace
  (`shareProcessNamespace: true`); without it the gateway PID is not visible
  to the sidecar and the signal never arrives. The `ferrum-gateway` chart does
  not render sidecar containers or `shareProcessNamespace`, so this option
  needs raw manifests.
- Keep readiness on `/health` so pods stay in rotation during a clean rolling restart.

## TLS Certificate Rotation on Kubernetes

Ferrum Edge can hot-reload frontend/admin TLS sources that are configured as
`k8s://<namespace>/<secret>#<key>` and
`FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED=true`. This is the recommended path
for cert-manager-managed frontend/admin certificates because Ferrum watches the
named `Secret` directly and queues a validated reload when the Secret changes.

Ferrum Edge does **not** hot-reload arbitrary file-based TLS certificates or
keys outside the frontend/admin live-reload surface.

This applies to:

- frontend TLS / admin TLS certs and keys unless live reload is enabled and the
  fields are configured as paths, `file://`, `k8s://`, provider, or managed
  sources
- DTLS certs and keys unless frontend TLS live reload is enabled
- backend TLS CA bundles and backend mTLS client certs/keys unless backend TLS
  live reload is enabled
- database TLS CA bundles and client certs/keys unless database TLS live reload
  is enabled in database or CP mode
- CP gRPC TLS cert/key/client-CA material unless the CP is configured with
  file/provider/Kubernetes-backed sources
- DP gRPC TLS CA/client cert/client key material unless the DP is configured
  with file/provider/Kubernetes-backed sources

Important Kubernetes nuance:

- Kubernetes can update mounted `Secret` and projected volume contents in a running Pod.
- Ferrum Edge only rebuilds TLS state for surfaces with live reload enabled. Updating a Secret at the same mount path is therefore **not sufficient by itself** for static TLS surfaces.

Operational recommendation:

- For frontend/admin TLS and frontend DTLS, prefer `k8s://` sources with live reload enabled so a Secret update applies without a pod restart.
- For backend HTTP-family TLS, keep `FERRUM_BACKEND_TLS_LIVE_RELOAD_ENABLED=true` and prefer `k8s://` sources so a Secret update applies without a pod restart.
- For database TLS in database/CP modes, set `FERRUM_DB_TLS_LIVE_RELOAD_ENABLED=true` and prefer `k8s://` sources so a Secret update reconnects DB pools/clients without a pod restart.
- For CP gRPC server TLS, prefer `k8s://` sources; a Secret update swaps the active server TLS slot for new gRPC handshakes without a pod restart.
- For DP gRPC TLS, prefer `k8s://` sources; a Secret update forces the CP stream to reconnect with rotated CA/client cert/key material.
- Keep readiness probes enabled so traffic stays on healthy Pods during the rollout.

If you use `subPath` mounts for cert files, note that Kubernetes does not propagate Secret updates to those paths in running Pods. In that setup, a restart is required even to get the new file content into the container filesystem.

## Database Outage Restart Protection

If you run database mode and want pods to restart cleanly while the database is temporarily unavailable, mount a backup config and set:

```yaml
env:
  - name: FERRUM_DB_CONFIG_BACKUP_PATH
    value: /etc/ferrum/backup-config.json
```

Provision the unmodified JSON returned by an authenticated `GET /backup` request for the intended namespace. Raw `GatewayConfig` JSON is also accepted. Publish the file by atomic replacement and protect it as an unredacted credential backup. The stable regular-file limit is 64 MiB. This lets Ferrum Edge start with the exported runtime configuration while database polling keeps retrying in the background. On healthy database starts, an unusable configured backup produces a warning without blocking startup.

The file is filtered to the pod's `FERRUM_NAMESPACE` before it is validated or served, so a multi-namespace
(or all-namespace) export is safe to mount here: the pod loads only its own namespace's proxies, consumers,
credentials, plugin configs and upstreams, and a `listen_path` or resource name reused in
another namespace does not reject the file. Administrative API specs and gateway trust bundles are
ignored; gateway-to-mesh identity remains refused until an authoritative database reload settles trust.

## Kubernetes Service Discovery

Ferrum Edge can discover upstream targets directly from Kubernetes `EndpointSlice` objects. When you use that feature, the service account needs permission to list EndpointSlices in the target namespace.

The gateway calls the in-cluster API server (`KUBERNETES_SERVICE_HOST` / `KUBERNETES_SERVICE_PORT`, else `https://kubernetes.default.svc`) with the pod's projected service-account token and verifies the API server certificate against the mounted service-account CA, `/var/run/secrets/kubernetes.io/serviceaccount/ca.crt`, as Kubernetes client libraries do in-cluster (plus `FERRUM_TLS_CA_BUNDLE_PATH` when that is configured, so an API endpoint it already verified keeps working). All Kubernetes upstreams share one such client and connection pool. No extra TLS configuration is needed, and you should not point `FERRUM_TLS_CA_BUNDLE_PATH` at the cluster CA for discovery: that setting replaces the trust roots of the outbound plugin and backend TLS calls that inherit it. The CA file is re-read on each poll, so a cluster CA rotation is picked up without a restart. If the file is absent (service-account automount disabled), discovery falls back to the gateway's shared outbound trust store; an unreadable or invalid file fails the poll and keeps the last-known targets. `FERRUM_TLS_NO_VERIFY=true` disables this verification too. A failed poll logs the transport cause (for example the certificate verification error) without the request URL.

Discovery does not read a kubeconfig: `KUBECONFIG`, `~/.kube/config` and `FERRUM_K8S_KUBECONFIG_PATH` (which configures only the Gateway API / Istio CRD controller) are ignored. To run a gateway outside the cluster against a cluster whose pod IPs it can route to, set:

- `KUBERNETES_SERVICE_HOST` and `KUBERNETES_SERVICE_PORT` to the API server's address. Without both, discovery dials `https://kubernetes.default.svc`.
- `KUBE_TOKEN` to a bearer token allowed to list EndpointSlices, for example from `kubectl create token <serviceaccount>`. It is read from the process environment, not from `ferrum.conf`, and only when the service-account token file (`/var/run/secrets/kubernetes.io/serviceaccount/token`) does not exist. A token file that exists but cannot be read fails the poll instead. The environment cannot change after the gateway starts, so the token must stay valid for the life of the process: `kubectl create token` issues a one-hour token by default, after which every poll fails with `401` and the upstream keeps its last-known targets until a restart. Ask for a longer `--duration` (the API server may cap it), or use the token file below. The external-secret suffixes (`_FILE`, `_VAULT`, `_AWS`, `_AZURE`, `_GCP`) do not apply, because only `FERRUM_*` variables are resolved; treat the process environment as holding a credential.
- `FERRUM_TLS_CA_BUNDLE_PATH` to a bundle containing the API server's CA, since there is no mounted `ca.crt` outside a pod. That bundle replaces the trust roots of the outbound plugin and backend TLS calls that inherit it, so include any public roots those calls need.

Where you can write to that path (for example a container run outside the cluster), prefer placing a `token` and `ca.crt` at `/var/run/secrets/kubernetes.io/serviceaccount/` instead of `KUBE_TOKEN` and `FERRUM_TLS_CA_BUNDLE_PATH`. Both files are re-read on every poll, so a token you rotate there is picked up without a restart, and the `ca.crt` is trusted for discovery only, leaving every other outbound call's trust roots unchanged.

Eligibility matches the Kubernetes controller path: endpoints with `conditions.terminating=true` are never routable (including `publishNotReadyAddresses`-style `ready=true` while terminating), explicitly non-serving endpoints are skipped, and omitted `ready`/`serving` fields follow Kubernetes tri-state defaults (missing `conditions` is eligible). Snapshot ingestion recomputes the published load-balancer target set, so an endpoint that transitions to terminating or non-serving is removed atomically on the next successful poll without affecting healthy peers.

RBAC example:

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: ferrum-edge
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: ferrum-edge-endpointslices
rules:
  - apiGroups: ["discovery.k8s.io"]
    resources: ["endpointslices"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: ferrum-edge-endpointslices
subjects:
  - kind: ServiceAccount
    name: ferrum-edge
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: ferrum-edge-endpointslices
```

Ferrum config example:

```yaml
upstreams:
  - id: users
    targets: []
    algorithm: round_robin
    service_discovery:
      provider: kubernetes
      kubernetes:
        namespace: default
        service_name: users-api
        port_name: http
        poll_interval_seconds: 15
```
