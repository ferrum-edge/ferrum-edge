# Prometheus Metrics Contract (DOC-10)

This page is the checked-in operator reference for Ferrum Edge Prometheus families exported on authenticated `GET /metrics`, plus the `api_chargeback` billing families exported only by authenticated `GET /charges` in Prometheus format (see each row's `export_surface` in the inventory JSON).
The canonical machine-readable inventory is [`docs/prometheus_metric_contract.json`](prometheus_metric_contract.json).
Hosted CI and unit tests fail closed when exposition name/type/label drift is undocumented, when this reference diverges from the inventory, or when bundled PrometheusRule/Grafana queries reference unknown Ferrum families.

## Contract model

| Field | Meaning |
|-------|---------|
| `name` | Exact Prometheus metric family name. Histogram/summary samples use `_bucket`/`_sum`/`_count`; those suffixes are normalized to the base family only when the exact name is not itself an inventoried family and the stripped candidate is an inventoried histogram/summary. |
| `type` | Prometheus type: `counter`, `gauge`, `histogram`, or `summary` |
| `help` | HELP text emitted on scrape |
| `labels` | Stable label keys the family may emit (optional `namespace` / `gateway_namespace` appear when the gateway namespace is configured) |
| `subsystem` | Owning emitter / operational area |
| `export_surface` | Admin endpoint that renders the family: `/metrics`, or `/charges` for the `api_chargeback` billing families, which are never folded into `/metrics` |
| `bundled` | `alert`, `dashboard`, `alert_and_dashboard`, or `documented_only` (explicitly no bundled alert/dashboard yet) |
| `emission` | `always`, `conditional`, `when_series_present`, `when_plugin_enabled`, or `when_process_initialized` |

Dynamic families (AI token counters, mesh BPF prefix overrides, request_mirror lifecycle counters, chargeback sink series) are inventoried explicitly — CI does not rediscover them with brittle source regex alone. Hosted CI also scans production Rust string-literal `# TYPE` declarations and rejects any literal exported family absent from this inventory (or any type mismatch). The mesh BPF plugin defaults to prefix `ferrum_mesh_bpf`; inventory names use that default, and `name_template` records `{prefix}_…` for overrides.

Scrape rendering stays allocation-light: the inventory is a documentation/CI contract only and is **not** scanned on the `/metrics` hot path.

Ferrum accepts exactly one enabled, process-global `prometheus_metrics` plugin. Mesh mode auto-injects `workload_metrics` only to supply identity labels and Telemetry policy; mesh RED/lifecycle registry updates and gRPC message scanners activate only after the Prometheus plugin's `on_request_received` / `on_stream_connect` hooks observe the transaction (counters complete later in `log` / `on_stream_disconnect`). Without that exporter, the mesh metric families remain silent. The raw TCP lifecycle families cover stream-plugin paths; Ambient destination HBONE CONNECT relays use the HTTP request/response families and `ferrum_mesh_hbone_relay_failures_total` instead.

## Operator runbooks for newly documented families

### Database rejected-delta polling

| Family | Type | Labels | Guidance |
|--------|------|--------|----------|
| `ferrum_database_delta_rejections_total` | counter | `resource_category`, `namespace` | Rising rejections mean incremental DB deltas failed validation; last-known-good config keeps serving. Inspect Admin `/health` `database_polling` and the rejected resource category. |
| `ferrum_database_delta_consecutive_identical_rejections` | gauge | `namespace` | Counts identical rejected deltas currently being retried. Alert when this stays elevated: the poller is stuck on a bad delta and will eventually force a full reload. |
| `ferrum_database_delta_backoff_bucket` | gauge | `bucket`, `namespace` | Exactly one backoff bucket is `1`. Movement toward `gte_5m` / `max` indicates prolonged rejection pressure. |
| `ferrum_database_delta_forced_full_reloads_total` | counter | `namespace` | Authoritative full reloads triggered by repeated rejections. Correlate with recoveries. |
| `ferrum_database_delta_recoveries_total` | counter | `namespace` | Recovery after an accepted incremental apply or full reload. |
| `ferrum_database_poll_last_completed_timestamp_seconds` | gauge | `namespace` | Poll-**task** freshness. Advances on every normally completed poll outcome, *including a handled error*, so it detects poll-task death (panic/abort/cancel/wedge) and **not** a database outage. Alert when `time() - metric` exceeds your poll SLO. |
| `ferrum_database_config_source_connected` | gauge | `namespace` | `1` when the configuration database (database mode) or the CP's backing database (cp mode) is reachable and usable, `0` otherwise. This is the outage signal: it is the same shared flag the admin API uses to gate writes. `/health` `database.status` is a separate cached live probe (15 s) and can change before this gauge does. Alert on `min by (namespace) (…) == 0` for 5m (`FerrumGatewayDatabaseUnavailable`). |
| `ferrum_database_poll_failures_total` | counter | `reason`, `namespace` | Poll failures recorded by emitting paths, using the closed reason set `connectivity`, `validation_rejected`, `migration_gate`. Reasons are compile-time labels, never derived from a backend error string. `migration_gate` is not incremented by every migration-reconciliation failure: CP reconnect/failover reconciliation can mark the source unavailable without recording that reason. Read this alongside `ferrum_database_config_source_connected`; absence of a reason does not mean recovery succeeded. |

**Detection latency on SQL backends.** In a database-mode connectivity outage, `ferrum_database_config_source_connected` flips to `0` when a poll tick's recovery fails (the primary reload fails, and then the failover reconnect or the reload after it fails too), and `ferrum_database_poll_last_completed_timestamp_seconds` advances only when a tick finishes. Both therefore move no faster than the tick's database calls fail. When a SQL configuration database stops answering (network partition, security-group drop, frozen host), each new connection acquisition waits for the client-side pool timeouts. The SQL pool also retries a refused connection until its acquire timeout. Measured on PostgreSQL with a frozen database (incremental-poll path; other reload paths differ), the flag flipped after about 100 s with the default `FERRUM_DB_POOL_ACQUIRE_TIMEOUT_SECONDS=30` and `FERRUM_DB_POOL_CONNECT_TIMEOUT_SECONDS=10`, and after about 25 s with an acquire timeout of 5. During that time the freshness gauge advanced once per tick rather than once per poll interval. A query already in flight on an open connection is not bounded by those timeouts and can stretch a tick further. Each additional unreachable `FERRUM_DB_FAILOVER_URLS` entry adds its own connect attempt. A `== 0 for 5m` alert therefore fires that much later than the outage start. Lower the pool acquire timeout to shorten detection, and keep a poll-staleness threshold above the tick duration.

**Suggested alert:** `ferrum_database_delta_consecutive_identical_rejections > 0` for 10m, or backoff bucket in `{gte_5m,max}` for 5m, while serving last-known-good. Mitigations: fix the rejected config mutation, confirm DB connectivity, and watch for a forced full reload + recovery.

### Mesh remote-cluster endpoint discovery

| Family | Type | Labels | Guidance |
|--------|------|--------|----------|
| `ferrum_mesh_remote_discovery_poll_failures_total` | counter | `cluster`, `trust_domain`, `gateway_namespace` | Failures against a remote control plane. The control-plane URL is never a label. |
| `ferrum_mesh_remote_discovery_poll_successes_total` | counter | `cluster`, `trust_domain`, `gateway_namespace` | Successful discovery polls. |
| `ferrum_mesh_remote_discovery_last_success_timestamp_seconds` | gauge | `cluster`, `trust_domain`, `gateway_namespace` | Unix timestamp of last successful poll. |
| `ferrum_mesh_remote_discovery_endpoint_age_seconds` | gauge | `cluster`, `trust_domain`, `gateway_namespace` | Age of cached remote endpoints. Increases while pollers preserve last-good data. |

**Poll-failure runbook:** on `increase(ferrum_mesh_remote_discovery_poll_failures_total[10m]) > 0`, check peer CP reachability, JWT/audience, and TLS trust for that `cluster`/`trust_domain`. Last-good endpoints remain until a successful poll or explicit withdrawal — confirm with authenticated `GET /mesh/remote-clusters`. See also [mesh_multicluster_federation_runbook.md](mesh_multicluster_federation_runbook.md).

**Endpoint-age runbook:** alert when `ferrum_mesh_remote_discovery_endpoint_age_seconds` exceeds your freshness window (for example 10–15m). Rising age with flat successes means polls are failing or stalled; rising age after cluster removal should resolve once metrics are withdrawn. Do not force-fail data-plane traffic solely on age — fail closed only when policy requires fresh endpoints.

### Raw-TCP mesh egress

| Family | Type | Labels | Guidance |
|--------|------|--------|----------|
| `ferrum_mesh_tcp_connections_closed_total` | counter | Mesh identity, protocol, response flags, security policy, namespace | Closed TCP connections. |
| `ferrum_mesh_tcp_connections_opened_total` | counter | Mesh identity, protocol, response flags, security policy, namespace | Opened TCP connections. |
| `ferrum_mesh_tcp_egress_connections_total` | counter | `transport`, `result`, `namespace` | Raw-TCP mesh egress relays by transport and outcome. |
| `ferrum_mesh_mtls_tunnel_pool_active_streams` | gauge | `namespace` | Sidecar raw-TCP CONNECT streams currently multiplexed over pooled mesh-mTLS connections. Divide by `ferrum_connection_pool_entries{pool="mesh_mtls_tunnel"}` for streams per connection. |
| `ferrum_mesh_mtls_tunnel_pool_connections_opened_total` | counter | `namespace` | Sidecar tunnel connections dialed. A rate close to the tunnel open rate means tunnels are not being multiplexed (short idle timeout, frequent SVID rotation, or a stream cap of 1). |
| `ferrum_mesh_mtls_tunnel_pool_streams_total` | counter | `carrier`, `namespace` | Sidecar raw-TCP tunnels by `carrier="reused"` (an existing pooled connection) or `carrier="new"` (a connection dialed for the tunnel). |
| `ferrum_mesh_mtls_tunnel_pool_saturation_waits_total` | counter | `result`, `namespace` | Tunnels that found every pooled connection at its stream cap with the pool at `FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST`; `result="timed_out"` closed the captured connection after the connect timeout. |
| `ferrum_mesh_tcp_received_bytes_total` | counter | Mesh identity, protocol, response flags, security policy, namespace | Request bytes received client->backend on closed connections (Istio `TCP_RECEIVED_BYTES` semantics). |
| `ferrum_mesh_tcp_sent_bytes_total` | counter | Mesh identity, protocol, response flags, security policy, namespace | Response bytes sent backend->client on closed connections (Istio `TCP_SENT_BYTES` semantics). |

**Suggested alert:** `sum(rate(ferrum_mesh_tcp_egress_connections_total{result="failure"}[5m]))` above baseline. Investigate orig-dst capture, outbound registry admits, and HBONE/mTLS dial failures for stream-family ports.

**Sidecar tunnel saturation:** a nonzero `rate(ferrum_mesh_mtls_tunnel_pool_saturation_waits_total{result="timed_out"}[5m])` means raw-TCP tunnels to one destination exceeded `maxConcurrentStreams × FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST`; raise either, or the destination's `connectTimeout` if the overflow is short-lived.

### Mesh stream listeners not opened

`ferrum_mesh_stream_listeners_unopened` counts, for the generation a mesh data plane serves now, the TCP, TLS and UDP routes it opens no listener for. Every other route keeps serving. A generation that opens all of its listeners reports `0` for each `reason`; a data plane that has not accepted a generation yet reports nothing.

| `reason` | Meaning | What to do |
|----------|---------|------------|
| `own_port` | The route asks for a port this data plane listens on or reserves (proxy, admin, mesh capture, DNS, east-west). | Move the route to another port, or move the gateway's own port. |
| `workload_port` | A VirtualService `tcp[]`/`tls[]` route asks for a port the sidecar's own application uses. | Nothing, when the route is meant for clients: their sidecars still open it. Otherwise pick another port. When the application does not use the port, see [which ports are the workload's own](mesh.md#routes-on-a-port-that-is-taken). |
| `shared_port` | A VirtualService `tcp[]`/`tls[]` route asks for a port another source already serves here. | Keep one of the two. |
| `mixed_kinds` | A `tcp[]` and a `tls[]` route ask for one port, and the other kind came first. | Move one of them to another port. Upgrade the control plane if it is older than the data plane: a current one refuses the second VirtualService. |
| `invalid_route` | No stream listener can serve the VirtualService `tcp[]`/`tls[]` route as it was published: its id, port, TLS settings or match are not valid. | Upgrade the control plane if it is older than the data plane, or fix the slice source. |
| `dtls_unservable` | A NodeWaypoint DTLS Service needs a server identity, client CA or authentication mode this node does not have. | Set `FERRUM_DTLS_CERT_PATH` / `FERRUM_DTLS_KEY_PATH` or `FERRUM_DTLS_CLIENT_CA_CERT_PATH`, or change the Service's PeerAuthentication. |
| `bind_failed` | The listener could not start: something else holds the port, the process may not bind it, or its backend TLS configuration is invalid. It is retried in the background. | Free the port, grant the capability or fix the TLS configuration. `/overload` lists the listener under `stream_listeners.bind_failures`. |

All but `bind_failed` are logged as `Not opening a stream listener for this route`, with the route, port and reason, each time a generation is prepared. A UDP or DTLS Service that a NodeWaypoint skips before it becomes a route (for example because its port is taken) is logged as `Skipping NodeWaypoint UDP/DTLS listener` and not counted here.

**Suggested alert:** `ferrum_mesh_stream_listeners_unopened{reason!="workload_port"} > 0` for 10m.

### NodeWaypoint asserted source identities

`ferrum_mesh_node_waypoint_asserted_identity_total` counts the source-identity decisions on requests that reach a NodeWaypoint over HBONE. `result="accepted"` always has `reason="honored"`. A rejected assertion is judged on the peer's own identity or denied, as [Trusted HBONE Assertors](mesh.md#trusted-hbone-assertors) describes.

| `reason` with `result="rejected"` | Meaning |
|----------|---------|
| `untrusted_assertor` | The peer matches no trusted assertor entry. |
| `trust_domain_mismatch` | The asserted identity is in a trust domain that is neither the peer's nor an alias of it. |
| `assertion_out_of_scope` | The peer is a trusted assertor, but not for the asserted identity. |
| `unauthenticated_hbone` | The request had a `baggage` header, whatever its content, but no authenticated HBONE peer. |
| `malformed`, `stale_or_unknown` | Reserved. Always `0`; do not alert on them. |

For `untrusted_assertor` and `assertion_out_of_scope`, check that the waypoint's control-plane scope (`FERRUM_CP_NAMESPACES`) and bearer `ns` claim cover the source pod's namespace. `GET /mesh/policy-denies/recent` lists the recent denials.

### Admin audit delivery

| Family | Type | Labels | Guidance |
|--------|------|--------|----------|
| `ferrum_admin_audit_available` | gauge | `namespace` | `0` means an audited admin mutation currently has no durable pre-mutation handoff. Under `FERRUM_ADMIN_AUDIT_UNAVAILABLE_POLICY=fail_closed` such mutations are refused with `503` before they run. |
| `ferrum_admin_audit_degraded` | gauge | `namespace` | Sticky: durable records were corrupted, retained as unrecoverable, or discarded. A later successful delivery does **not** clear it — only resolving `<spool>/failed/` does. |
| `ferrum_admin_audit_evidence_lost` | gauge | `namespace` | Permanent: audit evidence was discarded (retained capacity exhausted, or a memory-only drop). Never clears while the process runs. |
| `ferrum_admin_audit_spool_prepared_records` | gauge | `namespace` | Pre-mutation intents awaiting finalization. A steady non-zero floor means mutations are in flight; a growing value means finalization is failing. |
| `ferrum_admin_audit_spool_pending_records` | gauge | `namespace` | Durable backlog awaiting insertion into `audit_events`. A steadily rising value means the configured database is rejecting or slow-walking audit inserts. |
| `ferrum_admin_audit_retained_records` | gauge | `namespace` | Records that exhausted `FERRUM_ADMIN_AUDIT_MAX_DELIVERY_ATTEMPTS`, were corrupt, or targeted a different audit destination. These are held under `<spool>/failed/` for manual reconciliation and are never replayed automatically. |
| `ferrum_admin_audit_unknown_outcome_total` | counter | `namespace` | Intents whose trustworthy outcome observer was lost because a prior process exited or a request/settlement task was cancelled before an outcome was observed. The mutation may or may not have taken effect; the event is stored with `outcome = unknown_outcome` and must be reconciled by hand. |
| `ferrum_admin_audit_destination_mismatch_total` | counter | `namespace` | Durable records bound to a different audit destination (database/namespace) were quarantined rather than delivered. Expect this after repointing a gateway at a new database while a backlog existed. |
| `ferrum_admin_audit_fail_open_unaudited_mutations_total` | counter | `namespace` | Mutations that proceeded with no durable pre-mutation evidence under `fail_open`. Any non-zero value is an audit gap by policy choice. |
| `ferrum_admin_audit_events_dropped_total` | counter | `reason`, `namespace` | Any non-zero value is an audit gap. `durable_handoff_failed` = the spool write of a finalized event failed after its action ran (a failed pre-mutation intent is not counted here: under `fail_closed` the mutation is refused and counted by `ferrum_admin_audit_fail_closed_rejections_total`, under `fail_open` it proceeds and is counted by `ferrum_admin_audit_fail_open_unaudited_mutations_total`); `no_durable_spool` = the deployment runs memory-only; `retained_capacity` = retained storage is full. Foreign-destination records are still durable in quarantine and are reported only by `ferrum_admin_audit_destination_mismatch_total`, not as dropped. |

**Suggested alerts:** `min_over_time(ferrum_admin_audit_available[5m]) == 0`;
`ferrum_admin_audit_degraded == 1`;
`increase(ferrum_admin_audit_events_dropped_total[15m]) > 0`;
`increase(ferrum_admin_audit_unknown_outcome_total[15m]) > 0`;
`increase(ferrum_admin_audit_fail_open_unaudited_mutations_total[15m]) > 0`;
`ferrum_admin_audit_retained_records > 0`.

**Reconciliation:** when durable intent admission succeeds, the intent is
fsynced before the mutation runs and the same stable id is finalized after it
returns. Under the explicit `fail_open` policy, a failed intent preparation can
allow the mutation to proceed without durable pre-mutation evidence; the
dedicated warning and `ferrum_admin_audit_fail_open_unaudited_mutations_total`
record that gap. A `fail_closed` policy refuses the mutation instead. Delivery
is at-least-once on the admitted intent's id and every backend insert is
insert-only and idempotent, so a replayed record converges to exactly one
immutable `audit_events` row — a duplicate delivery is success, never
replacement. To reconcile a gap, compare
`ferrum_admin_audit_intents_prepared_total` against
`ferrum_admin_audit_events_delivered_total`, query `audit_events` for
`outcome = 'unknown_outcome'`, and inspect
`<FERRUM_ADMIN_AUDIT_SPOOL_DIR>/failed/`.

### Dynamic Gateway API listener realization

Emitted in `file`, `database`, and `dp` modes — the modes that bind a socket per
Gateway API listener port. A listener port that cannot be bound is refused fail
closed for routing and retried every 30s; the process deliberately stays alive
and every healthy listener keeps serving, so these families (and the
authenticated `/health` `gateway_listeners` detail) are the durable signal that
part of the configuration is not realized.

| Family | Type | Labels | Guidance |
|--------|------|--------|----------|
| `ferrum_gateway_listeners_desired` | gauge | `namespace` | Gateway listener ports the published configuration asks this process to bind. Ports already served by a process-global proxy frontend of the same class are excluded — no dynamic socket is wanted for them. |
| `ferrum_gateway_listeners_active` | gauge | `namespace` | Gateway listener ports with an open accept gate, sampled when the last accepted reconcile published status (on config change and on the 30s retry tick). It is not re-sampled between reconciles, so a listener task that ends in between is reflected at the next reconcile. `desired - active` is the unrealized listener count as of that reconcile. |
| `ferrum_gateway_listener_failed_ports` | gauge | `namespace` | Distinct ports with at least one active failure. |
| `ferrum_gateway_listener_failures_active` | gauge | `protocol`, `reason`, `namespace` | Currently-failing listener halves. `protocol` is `tcp` or `quic`; a QUIC-only failure means HTTP/1.1 and HTTP/2 are still served on that port and `Alt-Svc` simply stops advertising HTTP/3. |
| `ferrum_gateway_listener_failures_total` | counter | `protocol`, `reason`, `namespace` | Failure onsets since process start. A retry that keeps failing does not re-increment; it raises `observations` on the `/health` entry instead. This holds for every active identity, including ones the authenticated `/health` detail dropped at its 64-entry cap — the onset/recovery ledger behind the counters is separate from that cap and tracks up to 4096 identities. |
| `ferrum_gateway_listener_recoveries_total` | counter | `protocol`, `reason`, `namespace` | Tracked failure identities cleared, counted once per `(port, protocol half, reason)` identity — including identities that were never shown in the bounded `/health` detail. An identity clears when a later accepted reconcile no longer reports it, which includes a reason change or the listener being withdrawn, not only a restored socket. A transient failure that settles within one reconcile pass (for example a dead task rebound in the same pass) increments both this counter and `ferrum_gateway_listener_failures_total`. Pairs with the active gauge returning to `0`. |

`reason` is a closed set: `port_reserved`, `process_global_class_mismatch`,
`stream_port_collision`, `udp_stream_collision`, `class_conflict`,
`dedicated_bind_conflict`, `dedicated_bind_tls_unsupported`,
`frontend_tls_missing`, `bind_failed`, `listener_task_ended`,
`class_flip_deferred`, `retirement_pending`. The first eight are admission
refusals repaired in the configuration; the last four are runtime failures
repaired in the environment.
Port, listener name, host, config generation, and error text are **never**
labels — they are authenticated `/health` detail only, so listener cardinality
can never reach the time-series store.

**Suggested alerts:** `sum(ferrum_gateway_listener_failures_active) > 0` for
more than two retry intervals (about 60s), which distinguishes a real outage
from a listener being rebound across a config change; and
`ferrum_gateway_listeners_desired - ferrum_gateway_listeners_active > 0`
sustained.

**Runbook.** Read authenticated `/health` for the affected port and reason.

- `bind_failed` on `:80`/`:443` is usually a missing `CAP_NET_BIND_SERVICE` or a
  port already owned by another process.
- `port_reserved`, `stream_port_collision`, `udp_stream_collision`,
  `class_conflict`, and `process_global_class_mismatch` are configuration
  conflicts inside Ferrum's own port map.
- `dedicated_bind_conflict` and `dedicated_bind_tls_unsupported` identify
  Sidecar ingress bind declarations that cannot be realized without widening or
  misclassifying the listener.
- `listener_task_ended` means an accept loop died after a successful bind and
  is being rebound. A rebind in the same pass increments the failure and
  recovery counters once each, and the active gauge returns to `0` once the
  half is live again. On the `quic` half only the HTTP/3 listener is reaped and
  retried, so HTTP/1.1 and HTTP/2 keep serving that port and its routes stay
  admitted. The QUIC rebind retries `Address already in use` while the dead
  endpoint, or a UDP/DTLS stream proxy handing the port back, releases its UDP
  socket, so that brief release is not reported as `bind_failed`. Each pass
  has two independent 2-second budgets for this: one for sockets Ferrum's UDP
  port ledger shows held or just closed, started by the first such collision,
  and one from the start of the pass for retired QUIC halves the ledger has no
  entry for. One pass can therefore wait up to about 4 seconds in total.
- `class_flip_deferred` means a frontend TLS-class change is waiting for the
  previous accept sockets to close; `retirement_pending` is the same fail-closed
  wait for another bind-identity change.

No manual action clears these: the supervisor retries on its own, and the
metrics clear when it succeeds.

### Istio status CAS

Emitted after `FERRUM_K8S_CONTROLLER_ENABLED=true` starts the Kubernetes controller and registers its shared `ControllerMetrics` `Arc` with the Prometheus registry. These families have no labels. Object names, UIDs, resourceVersions, condition text, and API error strings are never labels.

| Family | Type | Labels | Guidance |
|--------|------|--------|----------|
| `ferrum_k8s_controller_istio_status_conflicts_total` | counter | — | JSON Merge Patch 409s while applying Ferrum-owned Istio conditions. A rise during reconcile is expected when another controller writes status concurrently. |
| `ferrum_k8s_controller_istio_status_retries_total` | counter | — | Writes that succeeded after at least one resourceVersion conflict retry. Pair with conflicts: retries should track resolved races. |
| `ferrum_k8s_controller_istio_status_retry_exhausted_total` | counter | — | Bounded retry budget exhausted with no unversioned fallback. The newer foreign status is left intact. Alert on any sustained increase. |
| `ferrum_k8s_controller_istio_status_recreated_total` | counter | — | Live UID no longer matched the watch-snapshot plan (delete/recreate under the same name). The stale plan is abandoned. |
| `ferrum_k8s_controller_istio_status_missing_uid_total` | counter | — | Planned watch-snapshot UID was empty, so the write was refused before GET/PATCH. Production planning filters identity-less objects before constructing an update; a non-zero value indicates a direct invalid writer input or invariant violation. |
| `ferrum_k8s_controller_istio_status_not_found_total` | counter | — | The status read or write returned HTTP 404. Kubernetes answers a CRD that declares no `status` subresource with the same ordinary object-not-found response it uses for a deleted object, so a steady rise on resources that still exist means the CRD manifest is missing `subresources: { status: {} }` — it does **not** appear under `unsupported`. |
| `ferrum_k8s_controller_istio_status_unsupported_total` | counter | — | The API server does not serve the resource at all: HTTP 405, or a 404 whose body says the requested resource could not be found (Istio CRDs absent or the watched version no longer served). |

**Suggested alert:** `increase(ferrum_k8s_controller_istio_status_retry_exhausted_total[15m]) > 0`. Confirm a competing status writer and that Ferrum still merges only `Ferrum*` conditions. See [Istio CRD Status](mesh.md#istio-crd-status).

### Kubernetes controller reconcile and route status

Emitted with the Istio status CAS families after `FERRUM_K8S_CONTROLLER_ENABLED=true` registers the shared `ControllerMetrics` `Arc`. No labels. These answer whether Gateway API parent status is slow because reconcile is busy, because a watch scope went idle long enough to relist, or because route status writes themselves are delayed.

| Family | Type | Labels | Guidance |
|--------|------|--------|----------|
| `ferrum_k8s_controller_reconciliations_total` | counter | — | Every reconcile pass, including the 15s lab full-sync. If this is frozen while HTTPRoutes exist without Ferrum parents, the reconciler is not running. |
| `ferrum_k8s_controller_full_syncs_total` | counter | — | Periodic re-reconciles of the current reflector store. These cannot recover objects a stalled watch never delivered. |
| `ferrum_k8s_controller_errors_total` | counter | — | Translation skips plus hard translation failures. |
| `ferrum_k8s_controller_translations_abandoned_total` | counter | — | Reconciles that published nothing because the snapshot could not be translated within the pass limit, or the translation did not finish. The last published configuration keeps serving, so any increase means cluster changes are not being applied; read the matching error-level log line. Each one also counts in `errors_total`. |
| `ferrum_k8s_controller_last_reconcile_duration_milliseconds` | gauge | — | Wall-clock length of the last completed reconcile, including status-patch I/O. Sustained values near the 60s Gateway API wait mean the controller is not keeping up. |
| `ferrum_k8s_controller_config_publications_total` | counter | — | Reconciles that actually committed a changed configuration snapshot. `reconciliations_total` counts passes started, so only this one proves an observed cluster change became newly served config. Frozen here while `reconciliations_total` climbs means every pass found nothing to swap. |
| `ferrum_k8s_controller_watch_deletes_total` | counter | — | Watch `Delete` events observed across every scope. A withdrawn object that never bumps this, and never shows up as a relist, was never observed — that is a stalled watch, not a slow reconcile. A relist that drops the object delivers no `Delete`, so read this next to `watch_idle_relists_total`. |
| `ferrum_k8s_controller_watch_idle_relists_total` | counter | — | Relist *rate*, not error rate: a healthy quiet scope also relists on every `FERRUM_K8S_WATCH_IDLE_RELIST_SECS` window (default 300s). A rising count while the cluster is changing is the stall-recovery signal. |
| `ferrum_k8s_controller_watch_evidence_refresh_relists_total` | counter | — | Reflector rebuilds a demand-driven revision-evidence refresh started (issues #3611, #7399): the reconciler withheld changed mesh content under a sequence it could not advance and asked every scope for fresh convergence evidence. Counted apart from `watch_idle_relists_total`. The scope's live watch keeps delivering while the replacement lists, so a `Delete` that arrives during a refresh still advances `watch_deletes_total`; if the live watch delivers anything before the replacement finishes, the replacement is abandoned and the live watch is kept. |
| `ferrum_k8s_controller_watch_relist_missed_deletes_total` | counter | — | Objects an idle relist found missing from the store it replaced: withdrawals no `Delete` event delivered. The direct proof of a missed delete; the accompanying `warn` names the objects. The window it covers runs from the moment the retiring generation's stream was dropped to the successful list that replaced it, including every replacement attempt that timed out in between, so a small count on a churning scope can be an object deleted during that window rather than a stalled watch. |
| `ferrum_k8s_controller_watch_relist_missed_adds_total` | counter | — | Objects an idle relist found that the store it replaced never held: creations no `Apply` event delivered. Same warning, same caveat. |
| `ferrum_k8s_controller_watch_errors_total` | counter | — | Watch stream errors, one per attempt. A scope refused with HTTP 403 is held two minutes between attempts and any other failed initial list for a doubling interval up to 30 s (kube-rs's own backoff cannot space a failed list), so a steady climb is a scope that cannot succeed — usually an RBAC gap on a served kind. The scope is named by the `watch error` log line — at error level when the failure streak begins or changes class, at debug while it repeats — not by a label. |
| `ferrum_k8s_controller_route_status_publications_total` | counter | — | Successful HTTPRoute/GRPCRoute/TCPRoute/TLSRoute/UDPRoute parent-status patches. Zero during a conformance parent-status timeout means Ferrum never published. |
| `ferrum_k8s_controller_last_route_status_publish_latency_milliseconds` | gauge | — | Age of the route (`creationTimestamp` → successful patch). This is the wait the conformance suite observes. kube-rs does not expose a watch-event timestamp. Zero until the first parseable publication. |
| `ferrum_k8s_controller_status_request_timeouts_total` | counter | — | Status reads/writes abandoned on their own budget. Each one is an object left for the next reconcile, not a lost write. A sustained rise means the API server's status path is degrading before it costs whole reconcile rounds. |
| `ferrum_k8s_controller_status_batch_timeouts_total` | counter | — | Status patch batches that blew past the reconciler's defensive backstop. Batches bound themselves, so this should stay at zero; any increase means a patch path escaped its budget. |

**Deleted route still served:** scrape `watch_deletes_total` and `config_publications_total` around the deletion. Neither advancing means the control plane never observed the withdrawal (a stalled watch; recovery is bounded by `FERRUM_K8S_WATCH_IDLE_RELIST_SECS`). Both advancing while traffic continues means the control plane published and the fault is downstream — CP→DP distribution or listener rebuild — not the watch. If `watch_relist_missed_deletes_total` then advances on the next relist, the missed delete is proven and the accompanying warning names the object.

**Suggested investigation:** on a Gateway API parent-status timeout, scrape these together. High last-reconcile duration with climbing reconciliations points at CPU/API contention. Frozen reconciliations point at a wedged reconciler. `watch_idle_relists` still zero inside one idle window is expected and does not by itself prove a dead watch.

A single reconcile whose `last_reconcile_duration_milliseconds` dwarfs its neighbours, paired with a rise in `status_request_timeouts_total`, means a stalled Kubernetes status write (issue #4239): the status patch batch is awaited inline on the serialized reconcile loop, so one slow write delays every other object's status. The controller bounds every status request (5s), every object (10s), and every batch (15s), so that delay cannot reach the conformance suite's 60s parent-status wait. The stalled object is logged with its kind, namespace, name, and phase and is replanned on the next reconcile.

### Data-path load shedding, upstream health, and pool saturation

Sampled on the authenticated `/metrics` scrape from state the gateway already maintains — the `OverloadState` atomics, the two-layer `HealthChecker` maps, the shared circuit-breaker cache, and each pool's own resident count. Nothing is added to the proxy hot path to publish them, and no series is keyed by a resolved endpoint address, peer IP, SNI, or certificate field.

Everything except `ferrum_backend_retry_attempts_total`, `ferrum_frontend_tls_handshake_failures_total`, and `ferrum_backend_tls_reload_validation_failures_total` requires a running data path, so `cp` and `node_agent` scrapes stay silent rather than reporting zeros for listeners they never bind.

#### Load shedding

| Family | Type | Labels | Guidance |
|--------|------|--------|----------|
| `ferrum_overload_level` | gauge | `namespace` | `0` normal, `1` pressure (keepalive shedding), `2` critical (rejecting new connections or requests). The single series to graph next to 5xx rate. |
| `ferrum_overload_shedding_active` | gauge | `action`, `namespace` | One series per progressive action (`disable_keepalive`, `reject_new_connections`, `reject_new_requests`), `1` while engaged. All three are emitted every scrape so recovery is a value change, not a vanishing series. |
| `ferrum_overload_red_drop_probability_ratio` | gauge | `namespace` | RED probabilistic keepalive shedding between the pressure and critical thresholds, as a ratio in `[0,1]`. A sustained non-zero value means the gateway is already shedding before any hard reject. |
| `ferrum_overload_resource_current` / `ferrum_overload_resource_limit` | gauge | `resource`, `namespace` | The overload monitor's own view of `fd`, `connections`, and `requests`. Alert on `current / limit`, which is exactly what drives the 80/85/95% thresholds. |
| `ferrum_overload_active_connections` / `ferrum_overload_active_requests` | gauge | `namespace` | Live RAII-guard counters, updated per connection/stream rather than per monitor tick. Use these for sub-tick resolution; use `resource_current` to reason about the thresholds. |
| `ferrum_overload_port_exhaustion_events_total` | counter | `namespace` | Ephemeral-port exhaustion (`EADDRNOTAVAIL`). Any sustained increase means backend dials are failing before reaching the network. |
| `ferrum_overload_draining` | gauge | `namespace` | `1` after listener and stream shutdown, when the instance has entered the active request-drain phase. This latch is set during graceful shutdown and can also be set by error-triggered shutdown; it is not the exact SIGTERM-to-process-exit interval. |
| `ferrum_overload_event_loop_latency_seconds` | gauge | `namespace` | Most recent tokio scheduling delay. The 500ms critical threshold trips connection rejection. |

**Suggested alert:** `max by (namespace) (ferrum_overload_level) >= 2` for 2m, or `ferrum_overload_resource_current / ferrum_overload_resource_limit > 0.85` for 5m. Both answer "why are requests being shed?" without polling a JWT-gated JSON endpoint.

#### Upstream health and circuit breakers

| Family | Type | Labels | Guidance |
|--------|------|--------|----------|
| `ferrum_upstream_targets` | gauge | `upstream_id`, `upstream_namespace`, `namespace` | Targets the load balancer currently serves for the upstream: configured static targets merged with the service-discovery resolved endpoints installed by the last published snapshot (static targets only while a stale withdrawal is in force). It counts the same target set active health probes run against, so it is the denominator for the ejection ratio on discovery-only and mixed upstreams too. |
| `ferrum_upstream_unhealthy_targets` | gauge | `upstream_id`, `upstream_namespace`, `namespace` | Targets an **active** probe has ejected. Active ejection is upstream-scoped and shared by every proxy using that upstream. |
| `ferrum_proxy_passive_unhealthy_targets` | gauge | `proxy_id`, `proxy_namespace`, `namespace` | Targets this proxy has ejected from **passive** (traffic-based) health checking. Passive state is per proxy by design: proxy A's failures never eject targets for proxy B, even on a shared upstream. |
| `ferrum_circuit_breakers` | gauge | `proxy_id`, `proxy_namespace`, `state`, `namespace` | Breakers resident for the proxy, counted per state (`closed`, `open`, `half_open`). Per-target breakers are aggregated into this count deliberately — see cardinality below. |
| `ferrum_circuit_breaker_cache_entries` / `ferrum_circuit_breaker_cache_max_entries` | gauge | `namespace` | Shared breaker-cache occupancy against its admission ceiling. At the ceiling, new proxy/target breakers stop being admitted. |
| `ferrum_circuit_breaker_cache_admission_refused_total` | counter | `namespace` | Requests that could not be given a cached breaker because the cache was at its ceiling. Each one ran on a transient breaker whose failures never accumulate, so circuit breaking is silently degraded for that key. A rising value means raise `FERRUM_CIRCUIT_BREAKER_CACHE_MAX_ENTRIES`. |

**Suggested alert:** `ferrum_upstream_unhealthy_targets / ferrum_upstream_targets > 0.5` for 5m (an upstream is more than half ejected), and `max by (proxy_id) (ferrum_circuit_breakers{state="open"}) > 0` for 5m. To identify *which* target, read authenticated `GET /admin/metrics` — `health_check.unhealthy_targets[]` and `circuit_breakers[]` carry the `host:port` that the metric surface deliberately omits.

#### Backend retries, pools, and frontend TLS admission

| Family | Type | Labels | Guidance |
|--------|------|--------|----------|
| `ferrum_backend_retry_attempts_total` | counter | `namespace` | Retries scheduled by the retry policy across every dispatch transport (HTTP/1.1, HTTP/2, HTTP/3, gRPC, WebSocket, raw TCP). Compare against `ferrum_requests_total` to measure retry amplification. |
| `ferrum_connection_pool_entries` | gauge | `pool`, `namespace` | Resident entries per backend pool. `pool="http"` counts cached reqwest clients (one per distinct pool key); `grpc`, `http2`, `http3`, `hbone`, and `mesh_mtls` count resident multiplexed-connection entries, and `mesh_mtls_tunnel` counts the pooled Sidecar raw-TCP tunnel connections. The scrape counts stored entries without a health filter; unhealthy and idle entries are screened at lookup and removed by cleanup, which can lag the scrape. |
| `ferrum_connection_pool_max_idle_per_host` | gauge | `namespace` | Configured idle ceiling per backend host for the reqwest pool. |
| `ferrum_connection_pool_h1_idle_connections` | gauge | `namespace` | Idle connections in the direct HTTP/1.1 backend pool at scrape time. Bounded by each backend's recent peak concurrency, not by the idle ceiling. |
| `ferrum_connection_pool_h1_connections_opened_total` | counter | `namespace` | Direct HTTP/1.1 backend dials, including fresh dials that replay an idle keep-alive race. Compare its rate with `ferrum_connection_pool_h1_connections_reused_total`: under steady load almost every checkout should reuse. |
| `ferrum_connection_pool_h1_connections_reused_total` | counter | `namespace` | Direct HTTP/1.1 checkouts served from the idle set, counted before the request is sent. |
| `ferrum_connection_pool_h1_idle_evictions_total` | counter | `reason`, `namespace` | Idle direct HTTP/1.1 connections discarded. A steady `reason="ceiling"` rate means a backend's concurrency exceeds `FERRUM_POOL_MAX_IDLE_PER_HOST` and connections are being redialed: raise the ceiling. `expired` is the normal shrink after a burst; `retired` counts idle connections closed when a reload, certificate rotation or pool clear withdrew their backend. |
| `ferrum_frontend_tls_handshake_failures_total` | counter | `reason`, `namespace` | Frontend TLS handshakes refused before any HTTP work, `reason` in `{timeout, error}`. Covers every rustls-terminating listener that routes through the shared frontend admission helper: HTTPS/H2 proxy, TCP+TLS stream proxies, admin TLS, CP gRPC TLS, and the injector webhook. HTTP/3 (QUIC) and DTLS use their own handshake machinery and are **not** counted here. |
| `ferrum_frontend_tls_withdrawn_listeners` | gauge | `reason`, `namespace` | Gateway API listeners the data plane's committed certificate resolver withdrew, so their hostnames refuse TLS handshakes while every other listener serves. `reason="retrying"`: the certificate could not be read (for example a forbidden Secret `get`), its read was skipped because failed reads spent the snapshot's budget, or it is not valid yet; a background retry restores the listener once it loads, whether or not a control plane is connected. `reason="invalid"`: the material was read but cannot be served; only a new snapshot changes it. Present on a data plane once it has applied control-plane frontend TLS. No listener, hostname or Secret is a label: the data plane's warning log names each listener. Gateway status does not reflect a withdrawal. Alerted on by `FerrumGatewayListenerCertificateWithdrawn`. |

**Suggested alert:** `increase(ferrum_frontend_tls_handshake_failures_total{reason="error"}[10m]) > 0` after a client-CA or CRL rollout. Frontend TLS material is static per process by default and for inline-only sources. When live reload is explicitly enabled and at least one watched source is refreshable, a coherent accepted candidate can replace the active material; refused candidates leave the previous configuration active. Handshake failures occur before HTTP work, so this family is not counted in `ferrum_requests_total`.

#### Cardinality

Label sets are bounded by *configuration*, never by traffic or endpoint churn:

- `action`, `resource`, `state`, `pool`, and `reason` are closed compiled-in sets.
- `upstream_id` and `proxy_id` are configured resource identities — the same cardinality tier `ferrum_requests_total` already uses.
- Per-target health and per-target breaker state are reduced to a **count** per upstream / per proxy. A resolved endpoint address is never a label, so pod churn cannot grow the series count. Per-target detail stays on authenticated `GET /admin/metrics`.

### Backend TLS refusals and live-reload validation

| Family | Type | Labels | Guidance |
|--------|------|--------|----------|
| `ferrum_backend_tls_refusals_total` | counter | `surface`, `gateway_namespace` | Mesh only. Builds refused for a destination whose DestinationRule TLS material this node refused. `slice_apply` counts once per refused upstream per slice apply, so it tracks how many destinations are refused. `client_build` counts refused build **attempts**: the reqwest, direct HTTP/2, gRPC, HTTP/3, and `wss://` WebSocket pools refuse at their entry point, before any pool lookup or TLS build queue work, and capability probes and TCP+TLS stream listeners refuse inside the shared builder. It therefore scales with traffic to refused destinations; read it as a rate, not as a destination count. `dtls_build` and `health_probe` count refused DTLS builds and health-probe client builds. |
| `ferrum_backend_tls_reload_validation_failures_total` | counter | `kind`, `namespace` | Destinations skipped by a backend TLS live reload (`FERRUM_BACKEND_TLS_LIVE_RELOAD_ENABLED`) because their material no longer builds. `kind` is the closed set `proxy` (a TLS-scheme proxy), `route_dispatch_rule` (a `mesh_route_dispatch` rule-level `destination.backend_tls`), and `route_dispatch_config` (a `mesh_route_dispatch` config that did not parse, so none of its rules were validated). Refused destinations are not counted here. Every other destination still reloads; a skipped destination fails closed until its material is fixed (see [backend_mtls.md](backend_mtls.md#operational-contract-for-backend-tls-sources)). Rendered in every mode; it stays at zero where no backend TLS live reload runs. |

**Suggested alert:** `increase(ferrum_backend_tls_reload_validation_failures_total[15m]) > 0` after a certificate rotation. The per-destination `WARN` lines name the proxy or plugin; the metric deliberately carries no destination label.

### TLS certificate gauge `surface` values

`ferrum_tls_cert_expiry_seconds` and `ferrum_tls_cert_not_before_seconds` take
`surface` from the TLS inventory's usage records, a closed set (each `_PATH`
setting below also covers its `_SOURCE` form):

| `surface` | Material |
|-----------|----------|
| `frontend_tls` | `FERRUM_FRONTEND_TLS_CERT_PATH`, `FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH` |
| `admin_tls` | `FERRUM_ADMIN_TLS_CERT_PATH`, `FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH` |
| `dtls` | `FERRUM_DTLS_CERT_PATH`, `FERRUM_DTLS_CLIENT_CA_CERT_PATH` |
| `backend_tls` | `FERRUM_TLS_CA_BUNDLE_PATH`, `FERRUM_BACKEND_TLS_CLIENT_CERT_PATH`, and proxy/upstream `backend_tls_client_cert_path` / `backend_tls_server_ca_cert_path` |
| `mesh_route_dispatch` | `destination.backend_tls` client certificate and server CA of `mesh_route_dispatch` rules |
| `gateway_svid` | `FERRUM_GATEWAY_SVID_CERT_PATH`, `FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH` |
| `database_tls` | `FERRUM_DB_TLS_CA_CERT_PATH`, `FERRUM_DB_TLS_CLIENT_CERT_PATH` |
| `cp_grpc_tls` | `FERRUM_CP_GRPC_TLS_CERT_PATH`, `FERRUM_CP_GRPC_TLS_CLIENT_CA_PATH` |
| `dp_grpc_tls` | `FERRUM_DP_GRPC_TLS_CA_CERT_PATH`, `FERRUM_DP_GRPC_TLS_CLIENT_CERT_PATH` |
| `unknown` | Defensive fallback for an inventory entry with no usage record |

A CA bundle reports its first certificate. A certificate used on several
surfaces gets one series per surface. Keys, CRLs, OCSP responses and JWKS
sources carry no certificate validity and produce no series here (revocation
deadlines are `ferrum_tls_revocation_expiry_seconds`).

### `error_class` on request and stream counters

`ferrum_requests_total{error_class}` is optional and closed. When an
`ErrorClass` exists on a 5xx, the label is that class's `as_str`
(`dns_lookup_error`, `connection_refused`, `tls_error`, `read_write_timeout`,
…). When a gateway-authored 5xx has no `ErrorClass`, the label is one of
`circuit_breaker_open` / `overload` / `config_stale` / `concurrency_limit` /
`loop_detected`. `loop_detected` is reserved in the closed set: the proxy hop
limit `508` is a frontend admission fence that emits no transaction summary,
so it records no `ferrum_requests_total` row today, and an outer Ferrum hop
that relays that `508` labels its own row `backend_error` (see
[Proxy hop limit](routing.md#proxy-hop-limit)).
A backend 5xx with neither a class nor a gateway phase carries
`backend_error`, matching its `X-Gateway-Error` header so the two can be
joined. 2xx/3xx/4xx omit the label. Cardinality bound is **27** compiled-in
tokens.

`X-Gateway-Error` stays on the coarser nine-token header vocabulary
(`connection_failure` / `backend_timeout` / `backend_error` plus the five
gateway tokens and the header-only `request_timeout`; a route-deadline `504`
that token covers is labelled `dispatch_policy_rejected` here). Access-log
`error_class` stays granular `ErrorClass::as_str` on every status. Mapping: [error_classification.md](error_classification.md#http-observability-vocabulary-x-gateway-error).

`ferrum_stream_disconnects_total{error_class}` uses the same 21
`ErrorClass::as_str` values as stream logs and omits the label when unset.

### Per-plugin logging-sink record loss

`ferrum_plugin_log_sink_records_dropped_total{plugin,reason}` and
`ferrum_plugin_log_sink_records_accepted_total{plugin}` publish the record
accounting of the per-plugin observability sinks (`http_logging`,
`tcp_logging`, `udp_logging`, `ws_logging`, `statsd_logging`, `loki_logging`,
`kafka_logging`, `ai_transcript_audit`, `api_chargeback_sink`,
`stdout_logging`, and the `otel_tracing` span exporter), so a truncated audit
trail or a lossy trace pipeline is visible on `/metrics` rather than only in
logs. `stdout_logging` counts its access records' outcomes at the shared
process stdout queue (`queue_full` is that queue's saturation), so
access-record loss is attributable apart from runtime tracing records;
`ferrum_log_sink_*{sink="stdout"}` counts both together.

These are **not** the same as `ferrum_log_sink_*{sink}`, which covers only the
process-global stdout/stderr writers, and not the same as
`ferrum_observability_*`, which counts the shared retained-byte ceiling and
batch-materialization layer for the process as a whole.

Both label values come from fixed compile-time sets and never carry an
endpoint, topic, namespace, policy id, or record content:

| `plugin` | one of the eleven sinks above, or `other` for a sink identity outside the closed set |
| --- | --- |
| `reason` | `batch_discard`, `byte_budget`, `queue_full`, `record_too_large`, `shutdown`, `sink_error` |

- `byte_budget` — a per-instance `buffer_max_bytes` budget or the process-wide
  `FERRUM_LOG_DELIVERY_MAX_RETAINED_BYTES` ceiling refused the admission.
- `record_too_large` — the serialized record exceeded `max_entry_bytes` or its
  own retained-byte reservation. The access-log sinks
  [shorten](plugins.md#long-records) such a record instead, and report this
  only when even the shortened record does not fit.
- `queue_full` — the bounded in-memory queue was full and no overflow handoff
  took ownership.
- `batch_discard` — a whole batch was discarded after its retry budget was
  exhausted, or a non-retryable HTTP 4xx permanently rejected it, with no
  durable fallback. Counts records, not batches. `ai_transcript_audit` counts a
  permanently rejected batch at its classification point rather than letting
  the shared retry loop see the discard as a delivery.
- `shutdown` — the flush worker was closed, or had not started yet.
- `sink_error` — a per-record delivery or serialization failure that retrying
  could not fix.

Counters are process-cumulative and are **not** reset by a plugin-cache
reload: a configuration change is not evidence that lost records came back.
Every plugin/reason series is emitted on every scrape, including zero-valued
ones, so `rate(ferrum_plugin_log_sink_records_dropped_total[5m]) > 0` is a
usable alert expression without waiting for a series to appear. No alert rule
is bundled — the acceptable loss rate is deployment-specific.

`byte_budget`, `record_too_large`, `queue_full`, and `shutdown` are
admission-time refusals, so `accepted` plus those four accounts for every
record the sinks were offered — the property that makes the loss counter
trustworthy. `batch_discard` is a post-admission loss of records that were
already counted as accepted, and `sink_error` covers a per-record delivery or
serialization failure that may occur on either side of admission; neither is
part of that identity.

Both totals, plus the non-zero per-plugin reason breakdown, are also projected
onto the authenticated `/status` payload under `log_sink_record_loss`, so a
loss is visible without a metrics backend.

## Complete family inventory

Sorted by family name. Optional namespace labels are listed when the emitter supports them.

| Name | Type | Labels | Subsystem | Bundled | Emission | Help |
|------|------|--------|-----------|---------|----------|------|
| `chargeback_sink_events_enqueued_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Chargeback sink events admitted to the in-memory channel or accepted by a durable overflow handoff. |
| `chargeback_sink_events_exported_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Chargeback sink events successfully exported to ClickHouse. |
| `chargeback_sink_export_failures_total` | counter | `reason` | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Chargeback sink export failures by bounded reason. |
| `chargeback_sink_export_latency_seconds` | histogram | `le` | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Chargeback sink ClickHouse export latency in seconds. |
| `chargeback_sink_per_event_dropped_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | New per-event rows whose last memory owner was lost before acknowledgement or spooling. |
| `chargeback_sink_per_event_pending` | gauge | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | New per-event rows still awaiting acknowledgement or spooling, including retired workers. |
| `chargeback_sink_per_event_persisted_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | New per-event rows acknowledged by ClickHouse or written to spool at least once. |
| `chargeback_sink_per_event_received_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | New per-event rows presented to bounded sink admission, including refusals. |
| `chargeback_sink_queue_byte_budget_exhausted_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Chargeback sink export admissions rejected by the retained-byte budget. |
| `chargeback_sink_queue_depth` | gauge | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Chargeback sink in-memory queue depth. |
| `chargeback_sink_queue_full_drops_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Chargeback sink events dropped because the bounded in-memory queue was full and no durable overflow path accepted ownership. Shutdown/unavailable admission is not counted here. |
| `chargeback_sink_queue_high_water_diversions_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Chargeback sink events whose high-water durable spool-delivery handoff was accepted. Spool delivery saturation/closure is counted by spool loss metrics, not this counter. |
| `chargeback_sink_queue_high_water_hits_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Chargeback sink enqueue attempts observed at or above the queue high-water mark (telemetry only). |
| `chargeback_sink_queue_outstanding` | gauge | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Current accepted generations' queued, batched, and exporting rows. |
| `chargeback_sink_queue_retained_bytes` | gauge | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Chargeback sink retained export and spool-delivery bytes under the configured buffer_max_bytes budget. |
| `chargeback_sink_snapshot_cardinality_rejections_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_plugin_enabled` | Snapshot charges that could not be accumulated or overflow-spooled under hard budgets. |
| `chargeback_sink_snapshot_emits_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_plugin_enabled` | Chargeback sink snapshot delta events emitted. |
| `chargeback_sink_snapshot_entries` | gauge | — | `api_chargeback_sink` | `documented_only` | `when_plugin_enabled` | Snapshot accumulator identities retained in memory. |
| `chargeback_sink_snapshot_finalizations_oldest_age_seconds` | gauge | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Age in seconds of the oldest pending snapshot finalization recovery. |
| `chargeback_sink_snapshot_finalizations_pending` | gauge | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Snapshot generations retaining unspooled terminal deltas after admission closed. |
| `chargeback_sink_snapshot_finalizations_pending_bytes` | gauge | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Estimated retained bytes for pending snapshot finalization recovery state. |
| `chargeback_sink_snapshot_late_charges_dropped_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_plugin_enabled` | Snapshot charges dropped because their record hook ran after the generation closed snapshot admission (reload retirement or shutdown). |
| `chargeback_sink_snapshot_overflow_pending_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_plugin_enabled` | Snapshot overflow charges staged for the next durable emission when async spool handoff was unavailable or its write failed. |
| `chargeback_sink_snapshot_overflow_spooled_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_plugin_enabled` | Snapshot charges durably spooled through the bounded async delivery worker after accumulator cardinality or byte budget overflow. |
| `chargeback_sink_snapshot_retained_bytes` | gauge | — | `api_chargeback_sink` | `documented_only` | `when_plugin_enabled` | Estimated snapshot accumulator retained bytes under configured max_retained_bytes. |
| `chargeback_sink_spool_available` | gauge | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Whether committed spool storage is currently writable (1) or unavailable (0). Aggregate is 1 only when every spool-enabled live instance is available. |
| `chargeback_sink_spool_bytes` | gauge | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Chargeback sink on-disk owned spool bytes (active, temp, in-flight claim, corrupt, and dead-lettered files). |
| `chargeback_sink_spool_dead_letter_rows_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Permanently rejected rows durably handed to the private dead-letter payload store. |
| `chargeback_sink_spool_drops_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Chargeback sink spool files dropped to enforce max_bytes. |
| `chargeback_sink_spool_events_lost_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Chargeback sink events lost with dropped spool delivery jobs. |
| `chargeback_sink_spool_files` | gauge | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Chargeback sink on-disk owned spool file count (active, temp, in-flight claim, corrupt, and dead-lettered files). |
| `chargeback_sink_spool_jobs_enqueued_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Chargeback sink jobs accepted by the async spool delivery worker. |
| `chargeback_sink_spool_jobs_lost_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Chargeback sink spool delivery jobs dropped under saturation or write failure. |
| `chargeback_sink_spool_jobs_written_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Chargeback sink jobs successfully written by the async spool delivery worker. |
| `chargeback_sink_spool_prepare_failures_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Chargeback sink committed spool storage preparation failures. |
| `chargeback_sink_spool_replay_attempts_total` | counter | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | ClickHouse HTTP attempts made by bounded spool replay, including permanent-failure isolation children. |
| `chargeback_sink_spool_unbound_files` | gauge | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Retained spool records not bound to a live destination identity. Never replayed or deleted; an observed lower bound when the bounded aggregate scan is truncated. |
| `chargeback_sink_spool_unbound_namespaces` | gauge | — | `api_chargeback_sink` | `documented_only` | `when_process_initialized` | Managed spool namespaces still holding records for a destination identity no live instance owns; an observed lower bound when the bounded aggregate scan is truncated. |
| `ferrum_adaptive_concurrency_decisions_total` | counter | `proxy_id`, `decision`, `namespace` | `adaptive_concurrency` | `documented_only` | `conditional` | adaptive_concurrency admission decisions other than an ordinary within-limit admit, by proxy and decision. |
| `ferrum_admin_active_connections` | gauge | `namespace` | `admin` | `documented_only` | `conditional` | Admin/management-plane connections currently in flight. |
| `ferrum_admin_audit_available` | gauge | `namespace` | `admin_audit` | `documented_only` | `always` | Whether the admin audit pipeline can durably record committed mutations (1) or not (0). |
| `ferrum_admin_audit_corrupt_records_total` | counter | `namespace` | `admin_audit` | `documented_only` | `always` | Durable admin audit records quarantined as corrupt (bad version, unparseable, oversized, or id mismatch). |
| `ferrum_admin_audit_degraded` | gauge | `namespace` | `admin_audit` | `documented_only` | `always` | Sticky evidence that admin audit records were corrupted, retained as unrecoverable, or permanently discarded (1) or not (0). A later successful delivery does not clear it. |
| `ferrum_admin_audit_delivery_failures_total` | counter | `namespace` | `admin_audit` | `documented_only` | `always` | Admin audit delivery attempts that returned an error from the database backend. |
| `ferrum_admin_audit_delivery_in_flight` | gauge | `namespace` | `admin_audit` | `documented_only` | `always` | Admin audit delivery attempts currently in flight. |
| `ferrum_admin_audit_delivery_retries_total` | counter | `namespace` | `admin_audit` | `documented_only` | `always` | Bounded-backoff retries scheduled after a transient admin audit delivery failure. |
| `ferrum_admin_audit_destination_mismatch_total` | counter | `namespace` | `admin_audit` | `documented_only` | `always` | Durable admin audit records quarantined because they target a different database or namespace destination. |
| `ferrum_admin_audit_events_accepted_total` | counter | `namespace` | `admin_audit` | `documented_only` | `always` | Admin audit events accepted from a committed admin mutation. |
| `ferrum_admin_audit_events_delivered_total` | counter | `namespace` | `admin_audit` | `documented_only` | `always` | Admin audit events accepted by the configured database backend. |
| `ferrum_admin_audit_events_dropped_total` | counter | `reason`, `namespace` | `admin_audit` | `documented_only` | `always` | Admin audit events lost without a durable record, by reason. |
| `ferrum_admin_audit_events_enqueued_total` | counter | `namespace` | `admin_audit` | `documented_only` | `always` | Admin audit events admitted to the bounded in-memory delivery queue. |
| `ferrum_admin_audit_events_finalized_total` | counter | `namespace` | `admin_audit` | `documented_only` | `always` | Admin audit intents durably finalized with the mutation's known outcome. |
| `ferrum_admin_audit_events_replayed_total` | counter | `namespace` | `admin_audit` | `documented_only` | `always` | Durable admin audit records re-read from the spool for delivery (restart, queue overflow, or an expired shutdown drain). |
| `ferrum_admin_audit_events_retained_total` | counter | `namespace` | `admin_audit` | `documented_only` | `always` | Admin audit events that exhausted the delivery-attempt budget and were retained for operator remediation. |
| `ferrum_admin_audit_evidence_lost` | gauge | `namespace` | `admin_audit` | `documented_only` | `always` | Whether admin audit evidence has been permanently discarded (1) or not (0). Never clears. |
| `ferrum_admin_audit_fail_closed_rejections_total` | counter | `namespace` | `admin_audit` | `documented_only` | `always` | Admin mutations refused up front because the audit pipeline is unavailable under the fail_closed policy. |
| `ferrum_admin_audit_fail_open_unaudited_mutations_total` | counter | `namespace` | `admin_audit` | `documented_only` | `always` | Admin mutations allowed to proceed without durable pre-mutation audit evidence under the fail_open policy. |
| `ferrum_admin_audit_intents_prepared_total` | counter | `namespace` | `admin_audit` | `documented_only` | `always` | Pre-mutation admin audit intents made durable (fsynced) before the configuration mutation was invoked. |
| `ferrum_admin_audit_queue_capacity` | gauge | `namespace` | `admin_audit` | `documented_only` | `always` | Configured depth of the bounded in-memory admin audit delivery queue. |
| `ferrum_admin_audit_queue_depth` | gauge | `namespace` | `admin_audit` | `documented_only` | `always` | Admin audit events currently waiting in the bounded in-memory delivery queue. |
| `ferrum_admin_audit_retained_records` | gauge | `namespace` | `admin_audit` | `documented_only` | `always` | Durable admin audit records retained as unrecoverable for operator remediation. |
| `ferrum_admin_audit_spool_pending_records` | gauge | `namespace` | `admin_audit` | `documented_only` | `always` | Durable admin audit records awaiting delivery (O(1) admission counter; a saturated background scan reports a floor). |
| `ferrum_admin_audit_spool_prepared_records` | gauge | `namespace` | `admin_audit` | `documented_only` | `always` | Durable pre-mutation admin audit intents awaiting finalization. |
| `ferrum_admin_audit_truncated_diffs_total` | counter | `namespace` | `admin_audit` | `documented_only` | `always` | Admin audit events whose diff was replaced by a redacted marker because it exceeded the durable record ceiling. |
| `ferrum_admin_audit_unknown_outcome_total` | counter | `namespace` | `admin_audit` | `documented_only` | `always` | Prepared admin audit records whose trustworthy outcome observer was lost to process exit or request cancellation. |
| `ferrum_admin_max_connections` | gauge | `namespace` | `admin` | `documented_only` | `conditional` | Configured admin connection cap (0 = unlimited). |
| `ferrum_admin_max_connections_per_ip` | gauge | `namespace` | `admin` | `documented_only` | `conditional` | Configured per-source-IP admin connection cap (0 = unlimited). |
| `ferrum_admin_read_only_rejected_mutations_total` | counter | `namespace` | `admin` | `documented_only` | `always` | Admin configuration mutations refused because the Admin API is in read-only mode. |
| `ferrum_admin_rejected_connections_total` | counter | `reason`, `namespace` | `admin` | `documented_only` | `conditional` | Admin connections rejected by the connection limiter, by reason. |
| `ferrum_ai_completion_tokens_total` | counter | `proxy_id`, `provider`, `namespace` | `ai` | `documented_only` | `when_series_present` | Completion tokens reported by AI providers. |
| `ferrum_ai_estimated_cost_currency_units_total` | counter | `proxy_id`, `provider`, `namespace` | `ai` | `documented_only` | `when_series_present` | Estimated AI cost in the configured currency units, retaining sub-micro precision and rounding the aggregate to six decimals. |
| `ferrum_ai_federation_circuit_half_open_probes_total` | counter | `namespace` | `ai` | `documented_only` | `always` | ai_federation provider half-open probes admitted. |
| `ferrum_ai_federation_circuit_open_skips_total` | counter | `namespace` | `ai` | `documented_only` | `always` | ai_federation provider attempts skipped by an open circuit. |
| `ferrum_ai_federation_circuits_closed_total` | counter | `namespace` | `ai` | `documented_only` | `always` | ai_federation provider circuit half-open recoveries. |
| `ferrum_ai_federation_circuits_open` | gauge | `namespace` | `ai` | `documented_only` | `always` | Current ai_federation provider circuits in open or half-open recovery state. |
| `ferrum_ai_federation_circuits_opened_total` | counter | `namespace` | `ai` | `documented_only` | `always` | ai_federation provider circuit closed-to-open transitions. |
| `ferrum_ai_federation_provider_circuits_closed_total` | counter | `provider`, `namespace` | `ai` | `documented_only` | `when_series_present` | ai_federation circuit half-open recoveries, by configured provider name. |
| `ferrum_ai_federation_provider_circuits_open` | gauge | `provider`, `namespace` | `ai` | `documented_only` | `when_series_present` | Current ai_federation circuits in open or half-open recovery state, by configured provider name. |
| `ferrum_ai_federation_provider_circuits_opened_total` | counter | `provider`, `namespace` | `ai` | `documented_only` | `when_series_present` | ai_federation circuit closed-to-open transitions, by configured provider name. |
| `ferrum_ai_prompt_tokens_total` | counter | `proxy_id`, `provider`, `namespace` | `ai` | `documented_only` | `when_series_present` | Prompt tokens reported by AI providers. |
| `ferrum_ai_rate_limit_local_accounting_tokens_total` | counter | `namespace` | `ai` | `documented_only` | `always` | AI tokens charged locally after centralized reconciliation failed. |
| `ferrum_ai_rate_limit_unaccounted_tokens_total` | counter | `namespace` | `ai` | `documented_only` | `always` | AI tokens not charged because local reconciliation capacity was exhausted. |
| `ferrum_ai_tokens_total` | counter | `proxy_id`, `provider`, `namespace` | `ai` | `documented_only` | `when_series_present` | Total tokens reported by AI providers. |
| `ferrum_api_bandwidth_charges_total` | counter | `consumer`, `proxy_id`, `proxy_name`, `direction`, `currency`, `protocol_family`, `namespace` | `api_chargeback` | `documented_only` | `when_plugin_enabled` | Total bandwidth charges per consumer, split by direction. |
| `ferrum_api_bytes_received_total` | counter | `consumer`, `proxy_id`, `proxy_name`, `currency`, `protocol_family`, `namespace` | `api_chargeback` | `documented_only` | `when_plugin_enabled` | Total bytes the gateway received backend->client and forwarded to this consumer. |
| `ferrum_api_bytes_sent_total` | counter | `consumer`, `proxy_id`, `proxy_name`, `currency`, `protocol_family`, `namespace` | `api_chargeback` | `documented_only` | `when_plugin_enabled` | Total bytes the gateway sent client->backend on this consumer's behalf. |
| `ferrum_api_chargeable_calls_total` | counter | `consumer`, `proxy_id`, `proxy_name`, `status_code`, `currency`, `namespace` | `api_chargeback` | `documented_only` | `when_plugin_enabled` | Total chargeable HTTP-family API calls per consumer by billable status. |
| `ferrum_api_chargeback_dropped_charges_total` | counter | — | `api_chargeback` | `documented_only` | `when_plugin_enabled` | Charges lost because neither an ordinary billing row nor the aggregate row could be admitted. |
| `ferrum_api_chargeback_identity_overflow_total` | counter | — | `api_chargeback` | `documented_only` | `when_plugin_enabled` | Charges folded into the aggregate overflow row because a new billing row could not be admitted under max_entries (per-identity attribution lost). |
| `ferrum_api_chargeback_registry_entries` | gauge | — | `api_chargeback` | `documented_only` | `when_plugin_enabled` | Billing rows (complete registry entry keys) currently retained against max_entries. |
| `ferrum_api_chargeback_registry_max_entries` | gauge | — | `api_chargeback` | `documented_only` | `when_plugin_enabled` | Configured ceiling on retained billing rows (complete registry entry keys). |
| `ferrum_api_chargeback_registry_max_retained_bytes` | gauge | — | `api_chargeback` | `documented_only` | `when_plugin_enabled` | Configured ceiling on retained registry bytes. |
| `ferrum_api_chargeback_registry_retained_bytes` | gauge | — | `api_chargeback` | `documented_only` | `when_plugin_enabled` | Estimated bytes retained by the shared registry. |
| `ferrum_api_chargeback_uncollected_retained_entries` | gauge | — | `api_chargeback` | `documented_only` | `when_plugin_enabled` | Billing rows the last eviction pass kept past stale_entry_ttl_seconds because no /charges delivery to a charges:collect-scoped collector has collected their current counters. |
| `ferrum_api_charges_total` | counter | `consumer`, `proxy_id`, `proxy_name`, `status_code`, `currency`, `namespace` | `api_chargeback` | `documented_only` | `when_plugin_enabled` | Total per-call charges accumulated per consumer. |
| `ferrum_api_stream_connection_charges_total` | counter | `consumer`, `proxy_id`, `proxy_name`, `currency`, `namespace` | `api_chargeback` | `documented_only` | `when_plugin_enabled` | Total per-connection charges for stream sessions. |
| `ferrum_api_stream_connections_total` | counter | `consumer`, `proxy_id`, `proxy_name`, `currency`, `namespace` | `api_chargeback` | `documented_only` | `when_plugin_enabled` | Total stream sessions (TCP/UDP/DTLS) per consumer. |
| `ferrum_backend_duration_ms` | histogram | `proxy_id`, `le`, `namespace` | `prometheus_metrics` | `dashboard` | `always` | Backend response time in milliseconds. |
| `ferrum_backend_retry_attempts_total` | counter | `namespace` | `backend_retry` | `documented_only` | `always` | Backend request retries scheduled by the retry policy across every dispatch transport. |
| `ferrum_backend_tls_refusals_total` | counter | `surface`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Backend TLS refusals for destinations whose DestinationRule TLS material this node refused, by surface. |
| `ferrum_backend_tls_reload_validation_failures_total` | counter | `kind`, `namespace` | `tls` | `documented_only` | `always` | Backend TLS destinations skipped by a backend TLS live reload because their material failed validation, by bounded kind. |
| `ferrum_circuit_breaker_cache_admission_refused_total` | counter | `namespace` | `circuit_breaker` | `documented_only` | `conditional` | Requests refused a cached breaker because the shared breaker cache was at its admission ceiling; each one ran on a transient breaker whose failures never accumulate. |
| `ferrum_circuit_breaker_cache_entries` | gauge | `namespace` | `circuit_breaker` | `documented_only` | `conditional` | Circuit breakers resident in the shared breaker cache. |
| `ferrum_circuit_breaker_cache_max_entries` | gauge | `namespace` | `circuit_breaker` | `documented_only` | `conditional` | Admission ceiling for the shared breaker cache; new keys are refused at this count. |
| `ferrum_circuit_breakers` | gauge | `proxy_id`, `proxy_namespace`, `state`, `namespace` | `circuit_breaker` | `alert_and_dashboard` | `when_series_present` | Upstream circuit breakers resident for this proxy, counted by breaker state. |
| `ferrum_client_disconnects_total` | counter | `proxy_id`, `namespace` | `prometheus_metrics` | `dashboard` | `conditional` | Requests where the client disconnected before receiving the full response. |
| `ferrum_compression_codec_admitted_total` | counter | `namespace` | `compression` | `documented_only` | `always` | Compression codec jobs admitted to the bounded spawn_blocking pool. |
| `ferrum_compression_codec_join_failures_total` | counter | `namespace` | `compression` | `documented_only` | `always` | Compression codec spawn_blocking tasks that failed to join. |
| `ferrum_compression_codec_saturated_total` | counter | `namespace` | `compression` | `documented_only` | `always` | Compression codec admission refusals when the bounded pool is saturated. |
| `ferrum_compression_codec_worker_failures_total` | counter | `namespace` | `compression` | `documented_only` | `always` | Compression codec worker errors (encode/decode failures inside spawn_blocking). |
| `ferrum_compression_response_buffer_admitted_total` | counter | `namespace` | `compression` | `documented_only` | `always` | Response-compression buffer admissions granted (bounds bodies collected for compression). |
| `ferrum_compression_response_buffer_saturated_total` | counter | `namespace` | `compression` | `documented_only` | `always` | Response-compression buffer admission refusals; the response streams identity (or 406) instead. |
| `ferrum_configsync_delta_rejections_total` | counter | `namespace` | `configsync` | `documented_only` | `conditional` | Non-empty ConfigSync deltas rejected by the DP, forcing an authoritative FULL_SNAPSHOT resync. |
| `ferrum_configsync_diverged` | gauge | `namespace` | `configsync` | `alert` | `conditional` | Whether the DP is currently sticky-diverged after a rejected ConfigSync delta (1) or converged (0). |
| `ferrum_configsync_divergence_recoveries_total` | counter | `namespace` | `configsync` | `documented_only` | `conditional` | ConfigSync divergence recoveries after an accepted authoritative FULL_SNAPSHOT. |
| `ferrum_configsync_fenced_full_snapshots_total` | counter | `namespace` | `configsync` | `documented_only` | `conditional` | ConfigSync FULL_SNAPSHOTs the DP fenced without applying (stale/older, unorderable/inconsistent, or an implausibly-future CP clock stamp); last-known-good config keeps serving. |
| `ferrum_connection_pool_entries` | gauge | `pool`, `namespace` | `connection_pool` | `dashboard` | `conditional` | Resident entries per gateway backend pool, counted at scrape without a health filter: cached reqwest clients for http, resident multiplexed-connection entries for the others. Health and idle cleanup can lag the scrape. |
| `ferrum_connection_pool_h1_connections_opened_total` | counter | `namespace` | `connection_pool` | `documented_only` | `conditional` | Connections the direct HTTP/1.1 backend pool dialed, on an empty idle set or fresh to replay an idle keep-alive race. |
| `ferrum_connection_pool_h1_connections_reused_total` | counter | `namespace` | `connection_pool` | `documented_only` | `conditional` | Checkouts the direct HTTP/1.1 backend pool served from its idle set, counted before the request is sent. |
| `ferrum_connection_pool_h1_idle_connections` | gauge | `namespace` | `connection_pool` | `documented_only` | `conditional` | Idle connections in the direct HTTP/1.1 backend pool across every backend, at scrape time. |
| `ferrum_connection_pool_h1_idle_evictions_total` | counter | `reason`, `namespace` | `connection_pool` | `documented_only` | `conditional` | Idle direct HTTP/1.1 backend connections the pool discarded: ceiling (dropped at check-in because the backend's idle set was full), expired (idle past the idle timeout), closed (closed by the backend while idle), retired (closed because a reload, certificate rotation or pool clear withdrew the backend). |
| `ferrum_connection_pool_max_idle_per_host` | gauge | `namespace` | `connection_pool` | `dashboard` | `conditional` | Configured idle-connection ceiling per backend host for the HTTP/1.1 and HTTP/2 reqwest pool. |
| `ferrum_cp_dp_trust_degraded` | gauge | `namespace` | `cp_dp_trust` | `documented_only` | `conditional` | Whether the CP is authorizing with a trust generation it could not revalidate, or the reload worker is stalled or failed (1) or not (0). |
| `ferrum_cp_dp_trust_last_acceptance_age_seconds` | gauge | `namespace` | `cp_dp_trust` | `documented_only` | `conditional` | Seconds since the CP last accepted (replaced or confirmed) its trust source, on a monotonic clock. |
| `ferrum_cp_dp_trust_max_stale_seconds` | gauge | `namespace` | `cp_dp_trust` | `documented_only` | `conditional` | Configured maximum unrevalidated trust-generation age before admission fails closed (0 = unbounded, explicit opt-in). |
| `ferrum_cp_dp_trust_reload_acceptances_total` | counter | `namespace` | `cp_dp_trust` | `documented_only` | `conditional` | Reload attempts that produced a usable trust generation (replaced or confirmed unchanged). |
| `ferrum_cp_dp_trust_reload_attempts_total` | counter | `namespace` | `cp_dp_trust` | `documented_only` | `conditional` | CP/DP trust-bundle reload attempts started since process start. A wedged in-flight read is counted here before it produces an acceptance or rejection. |
| `ferrum_cp_dp_trust_reload_consecutive_failures` | gauge | `namespace` | `cp_dp_trust` | `documented_only` | `conditional` | Consecutive refused reload candidates or fatal worker exits since the last accepted generation. |
| `ferrum_cp_dp_trust_reload_recoveries_total` | counter | `namespace` | `cp_dp_trust` | `documented_only` | `conditional` | Failure episodes ended by a later valid candidate. |
| `ferrum_cp_dp_trust_reload_rejections_total` | counter | `reason`, `namespace` | `cp_dp_trust` | `documented_only` | `conditional` | Reload candidates refused or reload workers exited unexpectedly, by closed reason. The previous verifier was retained when applicable. |
| `ferrum_cp_dp_trust_reload_worker_running` | gauge | `namespace` | `cp_dp_trust` | `documented_only` | `conditional` | Whether the trust-bundle reload worker is alive (1) or stopped/failed (0). A stalled worker is still alive. |
| `ferrum_cp_dp_trust_reload_worker_stalled` | gauge | `namespace` | `cp_dp_trust` | `documented_only` | `conditional` | Whether the trust-bundle reload worker is alive but has not completed an attempt inside the stall window (1) or not (0). |
| `ferrum_cp_dp_trust_stale` | gauge | `namespace` | `cp_dp_trust` | `documented_only` | `conditional` | Whether the active trust generation has aged past its bound, refusing new configuration streams (1) or not (0). |
| `ferrum_cp_grpc_active_connections` | gauge | `namespace` | `cp_grpc` | `documented_only` | `conditional` | CP gRPC listener connections currently admitted (pre-handshake through served HTTP/2 session). |
| `ferrum_cp_grpc_active_node_ids` | gauge | `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Distinct admitted CP configuration-stream node state keys. |
| `ferrum_cp_grpc_active_streams` | gauge | `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Currently active long-lived CP configuration streams across ConfigSync, MeshSubscribe, and ADS. |
| `ferrum_cp_grpc_max_connections` | gauge | `namespace` | `cp_grpc` | `documented_only` | `conditional` | Configured CP gRPC connection cap (0 = unlimited). |
| `ferrum_cp_grpc_max_connections_per_ip` | gauge | `namespace` | `cp_grpc` | `documented_only` | `conditional` | Configured per-source-IP CP gRPC connection cap (0 = unlimited). |
| `ferrum_cp_grpc_rejected_connections_total` | counter | `reason`, `namespace` | `cp_grpc` | `documented_only` | `conditional` | CP gRPC connections rejected before any handshake work was allocated, by reason. |
| `ferrum_cp_grpc_stream_admission_rejections_total` | counter | `surface`, `reason`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Long-lived CP configuration streams rejected at admission, by bounded surface and reason. |
| `ferrum_database_change_stream_connected` | gauge | `namespace` | `database_polling` | `documented_only` | `conditional` | Whether the backend config-change watcher currently has an open stream (1) or is degraded (0). Periodic polling stays authoritative either way. |
| `ferrum_database_change_stream_degraded_reason` | gauge | `reason`, `namespace` | `database_polling` | `documented_only` | `conditional` | Current bounded degraded reason for the backend config-change watcher. Exactly one reason is 1. |
| `ferrum_database_change_stream_events_total` | counter | `namespace` | `database_polling` | `documented_only` | `conditional` | Config-change notifications observed by the backend watcher. Each one only triggers the authoritative cursor poll; it never advances the accepted sequence. |
| `ferrum_database_change_stream_history_losses_total` | counter | `namespace` | `database_polling` | `documented_only` | `conditional` | Times the retained watch resume point fell out of the backend's history and was dropped. |
| `ferrum_database_change_stream_invalidations_total` | counter | `namespace` | `database_polling` | `documented_only` | `conditional` | Backend config-change watch invalidations (watched collection dropped, renamed, or database dropped). |
| `ferrum_database_change_stream_reconnects_total` | counter | `namespace` | `database_polling` | `documented_only` | `conditional` | Times the backend config-change watcher (re)established a stream. |
| `ferrum_database_config_source_connected` | gauge | `namespace` | `database_polling` | `alert_and_dashboard` | `conditional` | Whether the configuration database (database mode) or the control plane's backing database (cp mode) is currently reachable and usable: 1 connected, 0 unavailable. |
| `ferrum_database_delta_backoff_bucket` | gauge | `bucket`, `namespace` | `database_polling` | `documented_only` | `conditional` | Current rejected-delta retry backoff bucket. Exactly one bucket is 1. |
| `ferrum_database_delta_consecutive_identical_rejections` | gauge | `namespace` | `database_polling` | `documented_only` | `conditional` | Consecutive identical rejected database deltas currently being retried. |
| `ferrum_database_delta_forced_full_reloads_total` | counter | `namespace` | `database_polling` | `documented_only` | `conditional` | Authoritative full reload attempts triggered by repeated rejected database deltas. |
| `ferrum_database_delta_recoveries_total` | counter | `namespace` | `database_polling` | `documented_only` | `conditional` | Rejected database delta recovery events after an accepted incremental apply or full reload. |
| `ferrum_database_delta_rejections_total` | counter | `resource_category`, `namespace` | `database_polling` | `documented_only` | `conditional` | Database incremental deltas rejected by validation, bucketed by bounded resource category. |
| `ferrum_database_mtls_dns_admission_fences_retained` | gauge | `namespace` | `admin` | `documented_only` | `always` | mTLS DNS admission fences retained in this process after an uncertain protected config-store mutation outcome. Admissions for a fenced namespace fail closed; reconnect and failover are not blocked. |
| `ferrum_database_poll_failures_total` | counter | `reason`, `namespace` | `database_polling` | `dashboard` | `conditional` | Database/CP config poll failures by bounded reason. |
| `ferrum_database_poll_last_completed_timestamp_seconds` | gauge | `namespace` | `database_polling` | `alert` | `conditional` | Unix timestamp of the most recently completed database/CP config poll attempt (including empty success). |
| `ferrum_destination_active_requests` | gauge | `gateway_namespace` | `destination_breaker` | `documented_only` | `always` | Active upstream requests currently holding a DestinationRule http2MaxRequests permit. |
| `ferrum_destination_active_requests_admitted_total` | counter | `gateway_namespace` | `destination_breaker` | `documented_only` | `always` | Upstream requests admitted through the DestinationRule http2MaxRequests breaker. |
| `ferrum_destination_active_requests_rejected_total` | counter | `gateway_namespace` | `destination_breaker` | `documented_only` | `always` | Upstream requests shed because their destination was at its http2MaxRequests ceiling. |
| `ferrum_diagnostic_ref_lookups_total` | counter | `result` | `diagnostic_refs` | `documented_only` | `conditional` | Authenticated admin diagnostic reference lookups, by bounded result. |
| `ferrum_diagnostic_ref_replica_info` | gauge | `replica_id` | `diagnostic_refs` | `documented_only` | `conditional` | Replica id this gateway process embeds in its diagnostic references (value is always 1). |
| `ferrum_diagnostic_refs_entries` | gauge | — | `diagnostic_refs` | `documented_only` | `conditional` | Diagnostic references currently retained in the bounded in-memory store. |
| `ferrum_diagnostic_refs_evicted_total` | counter | `reason` | `diagnostic_refs` | `documented_only` | `conditional` | Diagnostic references removed from the store before lookup, by bounded reason. |
| `ferrum_diagnostic_refs_minted_total` | counter | — | `diagnostic_refs` | `documented_only` | `conditional` | Diagnostic references minted on gateway-authored error responses. |
| `ferrum_dp_config_cp_connected` | gauge | `namespace` | `dp_config` | `documented_only` | `conditional` | Whether the DP currently has a ConfigSync stream to some control plane (1) or none (0). |
| `ferrum_dp_config_max_stale_seconds` | gauge | `namespace` | `dp_config` | `dashboard` | `conditional` | Configured maximum applied-snapshot age before the DP degrades readiness (0 = bound disabled). |
| `ferrum_dp_config_new_traffic_blocked` | gauge | `namespace` | `dp_config` | `documented_only` | `conditional` | Whether the DP is refusing new HTTP/TCP/UDP-session/DTLS-session admissions because its configuration is stale (1) or not (0). |
| `ferrum_dp_config_snapshot_age_seconds` | gauge | `namespace` | `dp_config` | `dashboard` | `conditional` | Age of the DP's last validated and successfully applied CP configuration snapshot, on a monotonic clock. |
| `ferrum_dp_config_snapshot_apply_failures_total` | counter | `namespace` | `dp_config` | `documented_only` | `conditional` | CP snapshots that were admitted and then failed to apply since process start. |
| `ferrum_dp_config_snapshots_applied_total` | counter | `namespace` | `dp_config` | `documented_only` | `conditional` | CP snapshots/deltas validated and successfully applied since process start. |
| `ferrum_dp_config_snapshots_rejected_total` | counter | `namespace` | `dp_config` | `documented_only` | `conditional` | CP payloads refused before apply since process start. |
| `ferrum_dp_config_stale` | gauge | `namespace` | `dp_config` | `alert` | `conditional` | Whether the DP's applied configuration is past its bound with no authoritative CP (1) or not (0). |
| `ferrum_dp_config_stale_transitions_total` | counter | `namespace` | `dp_config` | `documented_only` | `conditional` | Transitions into the stale state since process start. |
| `ferrum_dp_cp_admission_refused_total` | counter | `namespace` | `dp_config` | `documented_only` | `conditional` | ConfigSync subscriptions the control plane refused with RESOURCE_EXHAUSTED because a CP gRPC stream admission budget is saturated. The CP is alive, so a refusal is recorded as reconnecting and never latches the stale-config bound. |
| `ferrum_edge_overhead_ms` | histogram | `proxy_id`, `le`, `namespace` | `prometheus_metrics` | `dashboard` | `always` | Gateway overhead (excluding backend and plugins) in milliseconds. |
| `ferrum_frontend_client_trust_fenced_total` | counter | `scope`, `namespace` | `tls` | `documented_only` | `conditional` | Requests or streams refused before routing because the transport's client-certificate trust was withdrawn. |
| `ferrum_frontend_client_trust_generation` | gauge | `scope`, `namespace` | `tls` | `documented_only` | `conditional` | Monotonic frontend client-CA/CRL trust generation currently in force for a listener scope. |
| `ferrum_frontend_client_trust_publications_total` | counter | `scope`, `outcome`, `namespace` | `tls` | `documented_only` | `conditional` | Accepted frontend client-trust reload publications by bounded outcome. |
| `ferrum_frontend_client_trust_rejected_candidates_total` | counter | `scope`, `namespace` | `tls` | `documented_only` | `conditional` | Frontend client-trust reload candidates refused; the last accepted generation and its sessions are retained. |
| `ferrum_frontend_client_trust_retired_connections_total` | counter | `scope`, `reason`, `namespace` | `tls` | `documented_only` | `conditional` | Established frontend transports retired because their client-certificate trust decision was withdrawn. |
| `ferrum_frontend_client_trust_tracked_connections` | gauge | `scope`, `namespace` | `tls` | `documented_only` | `conditional` | Established client-certificate-authenticated frontend transports currently tracked for retirement. |
| `ferrum_frontend_client_trust_withdrawal_generation` | gauge | `scope`, `namespace` | `tls` | `documented_only` | `conditional` | Generation at which frontend client-certificate authority was last narrowed for a listener scope (0 = never). |
| `ferrum_frontend_tls_handshake_failures_total` | counter | `reason`, `namespace` | `tls` | `alert` | `always` | Frontend TLS handshakes refused before any HTTP work, by bounded reason. |
| `ferrum_frontend_tls_withdrawn_listeners` | gauge | `reason`, `namespace` | `tls` | `alert` | `conditional` | Gateway API listeners whose certificate this data plane does not serve, by bounded reason. |
| `ferrum_gateway_listener_failed_ports` | gauge | `namespace` | `gateway_listener` | `documented_only` | `when_process_initialized` | Distinct dynamic Gateway API listener ports with at least one active failure. |
| `ferrum_gateway_listener_failures_active` | gauge | `protocol`, `reason`, `namespace` | `gateway_listener` | `documented_only` | `when_process_initialized` | Dynamic Gateway API listener halves currently failing, by protocol half and bounded reason. |
| `ferrum_gateway_listener_failures_total` | counter | `protocol`, `reason`, `namespace` | `gateway_listener` | `documented_only` | `when_process_initialized` | Dynamic Gateway API listener failures observed since process start, by protocol half and bounded reason. |
| `ferrum_gateway_listener_recoveries_total` | counter | `protocol`, `reason`, `namespace` | `gateway_listener` | `documented_only` | `when_process_initialized` | Dynamic Gateway API listener failure identities cleared since process start, by protocol half and bounded reason: tracked failures absent at a later accepted reconcile (including a reason change or listener withdrawal, not only a restored socket), plus transient failures settled within the same reconcile pass. |
| `ferrum_gateway_listeners_active` | gauge | `namespace` | `gateway_listener` | `documented_only` | `when_process_initialized` | Dynamic Gateway API listener ports with an open accept gate at the last accepted reconcile; not re-sampled between reconciles, so a listener task that ends in between is reflected at the next reconcile. |
| `ferrum_gateway_listeners_desired` | gauge | `namespace` | `gateway_listener` | `documented_only` | `when_process_initialized` | Dynamic Gateway API listener ports the published configuration asks this process to bind. |
| `ferrum_gateway_trust_accepted_generation` | gauge | `namespace` | `gateway_trust` | `documented_only` | `always` | Monotonic accepted gateway-to-mesh trust generation. It advances only when an accepted publication withdraws an authority. |
| `ferrum_gateway_trust_admission_refusals_total` | counter | `transport`, `namespace` | `gateway_trust` | `documented_only` | `always` | Gateway-to-mesh connections refused because the accepted trust generation advanced while they were being established, by transport class. |
| `ferrum_gateway_trust_bundle_ambiguous_authority_total` | counter | — | `gateway_trust` | `documented_only` | `always` | Publications that found both a database record and a file-sourced trust value and kept the previously accepted trust. |
| `ferrum_gateway_trust_bundle_last_published_unix_seconds` | gauge | — | `gateway_trust` | `documented_only` | `always` | Unix time of the most recently published gateway trust-bundle generation; 0 when none. |
| `ferrum_gateway_trust_bundle_load_rejections_total` | counter | — | `gateway_trust` | `documented_only` | `always` | Gateway trust-bundle candidates refused before the live swap; the previous valid generation stays active. |
| `ferrum_gateway_trust_bundle_published_generations_total` | counter | — | `gateway_trust` | `documented_only` | `always` | Gateway trust-bundle generations carrying a database-sourced record that reached the live configuration swap; a generation refused by the ambiguous-authority rule is not counted. |
| `ferrum_gateway_trust_retired_transports_total` | counter | `transport`, `namespace` | `gateway_trust` | `documented_only` | `always` | Live gateway-to-mesh transports terminated by a trust withdrawal, by transport class. Counts connections, not requests or streams. |
| `ferrum_gateway_trust_withdrawals_total` | counter | `reason`, `namespace` | `gateway_trust` | `documented_only` | `always` | Accepted gateway trust publications that removed an authority and retired the outgoing generation, by closed reason. |
| `ferrum_grpc_config_stream_terminations_total` | counter | `surface`, `reason`, `gateway_namespace` | `grpc_config` | `documented_only` | `always` | Authenticated configuration streams ended by fixed surface and reason. |
| `ferrum_jwks_consecutive_failures` | gauge | `class` | `jwks` | `documented_only` | `always` | Maximum current consecutive failures among active remote and admin-managed JWKS stores by fixed failure class. |
| `ferrum_jwks_refresh_failures_total` | counter | `class` | `jwks` | `documented_only` | `always` | Remote and admin-managed JWKS refresh failures by fixed failure class. |
| `ferrum_jwks_trust_age_seconds` | gauge | `state` | `jwks` | `documented_only` | `always` | Maximum age of the last validated non-empty JWKS among active remote and admin-managed stores in each trust state. |
| `ferrum_jwks_trust_stores` | gauge | `state` | `jwks` | `documented_only` | `always` | Active remote and admin-managed JWKS stores by bounded trust state. |
| `ferrum_k8s_controller_config_publications_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Kubernetes reconciles that committed a changed gateway configuration snapshot. |
| `ferrum_k8s_controller_errors_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Kubernetes translation skips and hard translation failures observed during reconcile. |
| `ferrum_k8s_controller_full_syncs_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Periodic Kubernetes controller full-sync reconcile passes. |
| `ferrum_k8s_controller_istio_status_conflicts_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Istio status JSON Merge Patch 409 conflicts observed while applying Ferrum-owned conditions. |
| `ferrum_k8s_controller_istio_status_missing_uid_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Istio status writes refused because the planned watch-snapshot UID was missing. |
| `ferrum_k8s_controller_istio_status_not_found_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Istio status writes aborted because the status read or write returned HTTP 404. |
| `ferrum_k8s_controller_istio_status_recreated_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Istio status writes aborted because the live UID no longer matched the planned object. |
| `ferrum_k8s_controller_istio_status_retries_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Istio status writes that succeeded after at least one resourceVersion conflict retry. |
| `ferrum_k8s_controller_istio_status_retry_exhausted_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Istio status writes that exhausted the bounded conflict retry budget without an unversioned fallback. |
| `ferrum_k8s_controller_istio_status_unsupported_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Istio status writes aborted because the API server does not serve the Istio resource or its status subresource. |
| `ferrum_k8s_controller_last_reconcile_duration_milliseconds` | gauge | — | `k8s_controller` | `documented_only` | `conditional` | Wall-clock duration of the most recently completed Kubernetes controller reconcile, in milliseconds. |
| `ferrum_k8s_controller_last_route_status_publish_latency_milliseconds` | gauge | — | `k8s_controller` | `documented_only` | `conditional` | Milliseconds from the route object's Kubernetes creationTimestamp to a successful Ferrum parent-status patch. Zero until the first successful publication. |
| `ferrum_k8s_controller_reconciliations_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Kubernetes controller reconcile passes started, including periodic full-syncs and watch-driven reconciles. |
| `ferrum_k8s_controller_route_status_publications_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Successful Gateway API route parent-status patches (HTTPRoute, GRPCRoute, TCPRoute, TLSRoute, UDPRoute). |
| `ferrum_k8s_controller_status_batch_timeouts_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Kubernetes status patch batches abandoned by the reconciler's defensive outer timeout after the batch failed to bound itself. |
| `ferrum_k8s_controller_status_request_timeouts_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Kubernetes status reads and writes abandoned because they exceeded their wall-clock budget on the serialized reconcile loop. |
| `ferrum_k8s_controller_translations_abandoned_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Kubernetes reconciles that published nothing because translating the snapshot reached its pass limit or did not finish; the last published configuration stays in place. |
| `ferrum_k8s_controller_watch_deletes_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Kubernetes watch Delete events observed across every watched scope. |
| `ferrum_k8s_controller_watch_errors_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Kubernetes watch stream errors observed across every watched scope, including refused initial lists and failed watch starts. |
| `ferrum_k8s_controller_watch_evidence_refresh_relists_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Watch-scope reflector rebuilds started by a demand-driven revision-evidence refresh; the scope's live watch keeps delivering while the replacement lists. |
| `ferrum_k8s_controller_watch_idle_relists_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Watch-scope reflector rebuilds triggered because a scope delivered no event for the configured idle window, or because a replacement generation never finished its initial list. |
| `ferrum_k8s_controller_watch_relist_missed_adds_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Objects an authoritative Kubernetes relist found that the watch scope's previous store never held: creations no Apply event delivered. |
| `ferrum_k8s_controller_watch_relist_missed_deletes_total` | counter | — | `k8s_controller` | `documented_only` | `conditional` | Objects an authoritative Kubernetes relist found missing from the watch scope's previous store: withdrawals no Delete event delivered. |
| `ferrum_kafka_logging_accepting` | gauge | `generation` | `kafka_logging` | `documented_only` | `when_plugin_enabled` | Whether the Kafka logging generation still admits new records. |
| `ferrum_kafka_logging_healthy` | gauge | `generation` | `kafka_logging` | `documented_only` | `when_plugin_enabled` | Whether the Kafka logging generation recovered from its latest failure. |
| `ferrum_kafka_logging_in_flight` | gauge | `generation` | `kafka_logging` | `documented_only` | `when_plugin_enabled` | Records waiting in librdkafka for terminal delivery. |
| `ferrum_kafka_logging_records_total` | counter | `generation`, `outcome` | `kafka_logging` | `documented_only` | `when_plugin_enabled` | Kafka logging record outcomes. |
| `ferrum_kafka_logging_retained_bytes` | gauge | `generation` | `kafka_logging` | `documented_only` | `when_plugin_enabled` | Ferrum-charged retained payload+key bytes, held from admission through librdkafka's own copy of the record until terminal delivery, terminal failure, purge, or immediate rejection. |
| `ferrum_log_sink_accepted_records_total` | counter | `sink` | `logging` | `documented_only` | `when_process_initialized` | Records accepted by the bounded process log sink. |
| `ferrum_log_sink_dropped_records_total` | counter | `sink`, `reason` | `logging` | `documented_only` | `when_process_initialized` | Log records dropped by bounded admission. |
| `ferrum_log_sink_healthy` | gauge | `sink` | `logging` | `documented_only` | `when_process_initialized` | Whether the process log sink has recovered from its latest I/O or drain failure. |
| `ferrum_log_sink_io_failures_total` | counter | `sink`, `operation` | `logging` | `documented_only` | `when_process_initialized` | Underlying writer and flush failures. |
| `ferrum_log_sink_queued_bytes` | gauge | `sink` | `logging` | `documented_only` | `when_process_initialized` | Serialized bytes admitted but not yet completed. |
| `ferrum_log_sink_queued_records` | gauge | `sink` | `logging` | `documented_only` | `when_process_initialized` | Records admitted but not yet completed. |
| `ferrum_log_sink_reserved_bytes` | gauge | `sink` | `logging` | `documented_only` | `when_process_initialized` | Byte budget reserved by admitted records. |
| `ferrum_log_sink_shutdown_incomplete_records_total` | counter | `sink` | `logging` | `documented_only` | `when_process_initialized` | Records still outstanding when a bounded drain deadline was reached. |
| `ferrum_log_sink_shutdown_timeouts_total` | counter | `sink` | `logging` | `documented_only` | `when_process_initialized` | Bounded process log drain deadlines reached. |
| `ferrum_mesh_app_probe_active_connections` | gauge | `gateway_namespace` | `mesh_app_probe` | `documented_only` | `conditional` | Application-probe listener connections currently admitted. |
| `ferrum_mesh_app_probe_active_probes` | gauge | `gateway_namespace` | `mesh_app_probe` | `documented_only` | `conditional` | Loopback application probes executing right now. |
| `ferrum_mesh_app_probe_max_active_probes` | gauge | `gateway_namespace` | `mesh_app_probe` | `documented_only` | `conditional` | Configured concurrent loopback application-probe budget (0 = unlimited). |
| `ferrum_mesh_app_probe_max_connections` | gauge | `gateway_namespace` | `mesh_app_probe` | `documented_only` | `conditional` | Configured application-probe listener connection cap (0 = unlimited). |
| `ferrum_mesh_app_probe_max_connections_per_ip` | gauge | `gateway_namespace` | `mesh_app_probe` | `documented_only` | `conditional` | Configured per-source-IP application-probe connection cap (0 = unlimited). |
| `ferrum_mesh_app_probe_rejected_connections_total` | counter | `reason`, `gateway_namespace` | `mesh_app_probe` | `documented_only` | `conditional` | Application-probe connections refused in the accept loop before any task or HTTP state was allocated, by reason. |
| `ferrum_mesh_app_probe_rejected_probes_total` | counter | `gateway_namespace` | `mesh_app_probe` | `documented_only` | `conditional` | Probe requests refused because the active-probe budget was full. |
| `ferrum_mesh_app_probe_total` | counter | `container`, `probe`, `outcome`, `gateway_namespace` | `mesh_app_probe` | `documented_only` | `conditional` | Rewritten kubelet application probes performed by the sidecar against the application over loopback, by bounded outcome. |
| `ferrum_mesh_bpf_accept_to_first_byte_microseconds` | histogram | `le` | `mesh_bpf` | `documented_only` | `when_plugin_enabled` | Time from captured TCP passive-established accept to the first inbound application-data byte on the same accepted socket, in microseconds. Missing, raced, stale, reversed, or corrupt correlation evidence emits no sample; fixed le buckets plus sum/count; sum overflow or counter saturation drops the sample. |
| `ferrum_mesh_bpf_drop_reasons` | gauge | `reason` | `mesh_bpf` | `documented_only` | `when_plugin_enabled` | Well-known BPF drop reason labels (gauge=1 to make the label set self-documenting). |
| `ferrum_mesh_bpf_drops_total` | counter | `reason` | `mesh_bpf` | `documented_only` | `when_plugin_enabled` | Connection-bypass decisions by reason, produced by the connect4/connect6 capture hooks and counted on per-CPU kernel counters, so an overrun of the event ringbuf cannot silently lose a decision. |
| `ferrum_mesh_bpf_ringbuf_events_total` | counter | — | `mesh_bpf` | `documented_only` | `when_plugin_enabled` | Total events drained from the SOCK_OPS ringbuf. |
| `ferrum_mesh_bpf_ringbuf_in_overrun_regime` | gauge | — | `mesh_bpf` | `documented_only` | `when_plugin_enabled` | 1 while the consumer is in an overrun regime, 0 after recovery. Pair with `_overruns_total` for alerting. |
| `ferrum_mesh_bpf_ringbuf_overruns_total` | counter | — | `mesh_bpf` | `documented_only` | `when_plugin_enabled` | Ringbuf overrun episodes. Incremented when the kernel dropped-events counter advances between polls, and once when attaching (or re-attaching after pin rotation) to a map generation that already reports a nonzero dropped total. Non-zero = userspace fell behind and the kernel dropped events. Set FERRUM_BPF_SOCK_OPS_RINGBUF_BYTES higher. |
| `ferrum_mesh_bpf_srtt_microseconds` | histogram | `le` | `mesh_bpf` | `documented_only` | `when_plugin_enabled` | TCP smoothed RTT samples in microseconds. Fixed le buckets plus sum/count; zero samples are ignored and sum overflow or counter saturation drops the sample. |
| `ferrum_mesh_bpf_syn_to_ack_microseconds` | histogram | `le` | `mesh_bpf` | `documented_only` | `when_plugin_enabled` | Time between SYN send and ACK observation in microseconds. Fixed le buckets plus sum/count; zero samples are ignored and sum overflow or counter saturation drops the sample. |
| `ferrum_mesh_bpf_tcp_events_total` | counter | `event` | `mesh_bpf` | `documented_only` | `when_plugin_enabled` | TCP-layer events captured by the BPF SOCK_OPS program. event="rst" counts abnormal ESTABLISHED→CLOSE transitions without sent/received attribution (SOCK_OPS state callbacks cannot distinguish direction). |
| `ferrum_mesh_ca_health` | gauge | `ca_type`, `gateway_namespace` | `mesh` | `alert_and_dashboard` | `conditional` | Mesh CA backend health, 1 healthy and 0 unhealthy. |
| `ferrum_mesh_cert_expiry_seconds` | gauge | `spiffe_id`, `source`, `gateway_namespace` | `mesh` | `alert_and_dashboard` | `conditional` | Seconds until mesh X.509-SVID expiry. |
| `ferrum_mesh_cert_rotation_failures_total` | counter | `spiffe_id`, `source`, `gateway_namespace` | `mesh` | `alert_and_dashboard` | `conditional` | Mesh certificate rotation failures. |
| `ferrum_mesh_config_last_received_timestamp_seconds` | gauge | `namespace`, `gateway_namespace` | `mesh` | `dashboard` | `conditional` | Unix timestamp of the last installed mesh config slice. |
| `ferrum_mesh_config_revision_adoptions_total` | counter | `gateway_namespace` | `mesh` | `documented_only` | `always` | Foreign mesh config authorities adopted after the configured grace period. |
| `ferrum_mesh_config_revision_rejections_total` | counter | `reason`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Mesh slices quarantined by the config-revision freshness gate before replacing live state, by reason. |
| `ferrum_mesh_config_stream_attempts_total` | counter | `protocol`, `outcome`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Completed mesh configuration-stream attempts by consumer protocol (native/xds/stock_xds) and closed-set outcome. A remote clean EOF is an endpoint failure, not a success. Local retirements (shutdown, tls_reload, credential_rotated, credential_source_invalid, credential_deadline, primary_retry) never rotate the endpoint or grow backoff. transport_failure is a pre-establishment attempt failure, such as a dial failure or an RPC-open refusal (xds and stock_xds count every RPC-open refusal here, RESOURCE_EXHAUSTED included), while established_transport_failure is an already-open stream going dark; heartbeat_silence_timeout is the native application-silence bound, not an HTTP/2 keepalive timeout. admission_refused is emitted only by the native consumer, for a CP stream-admission capacity/tenancy refusal (RESOURCE_EXHAUSTED): the control plane is alive and answering, so it is deliberately not a transport failure. auth_rejected is emitted only by the native consumer, for a CP refusal of the data plane's credential (UNAUTHENTICATED or PERMISSION_DENIED), likewise not a transport failure. |
| `ferrum_mesh_config_stream_connected` | gauge | `gateway_namespace` | `mesh` | `alert` | `conditional` | 1 while config_stream.state on the authenticated /health is connected, 0 otherwise. Absent when the mesh is configured from a file. |
| `ferrum_mesh_config_update_rejections_total` | counter | `consumer`, `reason`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | MeshSubscribe responses refused before apply, by consumer and reason. |
| `ferrum_mesh_dns_upstream_id_exhaustions_total` | counter | — | `mesh` | `documented_only` | `always` | Mesh DNS upstream transaction ID exhaustion events. |
| `ferrum_mesh_ext_authz_check_duration_seconds` | histogram | `provider`, `le`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Time from dispatching a CUSTOM external authorization check to the provider's response headers (or the failure that ended it), per admitted extension provider. |
| `ferrum_mesh_ext_authz_check_failures_total` | counter | `disposition`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Failed CUSTOM external authorization checks by how the failure was resolved. |
| `ferrum_mesh_ext_authz_checks_total` | counter | `outcome`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Istio AuthorizationPolicy CUSTOM external authorization check outcomes. |
| `ferrum_mesh_ext_authz_provider_checks_total` | counter | `provider`, `outcome`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | CUSTOM external authorization check outcomes per admitted extension provider. |
| `ferrum_mesh_federation_bundle_age_seconds` | gauge | `trust_domain`, `gateway_namespace` | `mesh_federation` | `alert_and_dashboard` | `conditional` | Age of the cached federated trust bundle, in seconds. |
| `ferrum_mesh_federation_last_success_timestamp_seconds` | gauge | `trust_domain`, `gateway_namespace` | `mesh_federation` | `documented_only` | `conditional` | Unix timestamp of last successful SPIFFE federation poll. |
| `ferrum_mesh_federation_poll_failures_total` | counter | `trust_domain`, `gateway_namespace` | `mesh_federation` | `alert_and_dashboard` | `conditional` | SPIFFE federation trust-bundle poll failures. |
| `ferrum_mesh_hbone_inner_pool_events_total` | counter | `protocol`, `event`, `namespace` | `mesh` | `documented_only` | `conditional` | Inner application connections reused inside fenced HBONE tunnels, by inner wire protocol and outcome (hit, miss, eviction, discard, fenced). |
| `ferrum_mesh_hbone_relay_failures_total` | counter | `proxy_id`, `direction`, `error_class`, `namespace` | `mesh` | `documented_only` | `conditional` | HBONE CONNECT tunnel relay failures after the 200 response has been sent. |
| `ferrum_mesh_hbone_tunnel_revocations_total` | counter | `proxy_id`, `reason`, `namespace` | `mesh` | `documented_only` | `conditional` | Live HBONE tunnels revoked by the admission fence because the current policy generation, peer credential, or enforced revocation list would no longer admit their CONNECT, or would no longer let it carry later application operations, or because the tunnel reached its authenticated-stream maximum lifetime. |
| `ferrum_mesh_inbound_plaintext_allowed` | gauge | `gateway_namespace` | `mesh` | `documented_only` | `always` | 1 when the mesh inbound listener was allowed to come up without enforced mTLS (dev opt-out posture; production mode refuses this). 0 otherwise. |
| `ferrum_mesh_metric_series_overflow_total` | counter | `family`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Mesh metric series admissions dropped because the per-family live-series budget (prometheus_metrics.mesh_series_budget_per_family) was exhausted. The budget is shared by ordinary identity series and CEL-derived keys; overflow has fixed family labels only. |
| `ferrum_mesh_mtls_handshake_failures_total` | counter | `reason`, `gateway_namespace` | `mesh` | `alert_and_dashboard` | `conditional` | Frontend mesh TLS/mTLS handshake failures. |
| `ferrum_mesh_mtls_tunnel_pool_active_streams` | gauge | `namespace` | `mesh` | `documented_only` | `conditional` | Raw-TCP CONNECT streams open on pooled Sidecar mesh-mTLS tunnel connections, at scrape time. |
| `ferrum_mesh_mtls_tunnel_pool_connections_opened_total` | counter | `namespace` | `mesh` | `documented_only` | `conditional` | SVID-mTLS HTTP/2 connections the Sidecar raw-TCP tunnel pool dialed. |
| `ferrum_mesh_mtls_tunnel_pool_saturation_waits_total` | counter | `result`, `namespace` | `mesh` | `documented_only` | `conditional` | Sidecar raw-TCP tunnels that waited for a stream slot because every pooled connection was at its stream cap and the pool was at its connection limit, by outcome. |
| `ferrum_mesh_mtls_tunnel_pool_streams_total` | counter | `carrier`, `namespace` | `mesh` | `documented_only` | `conditional` | Sidecar raw-TCP CONNECT tunnels opened, by whether they rode an already-pooled connection (reused) or one dialed for them (new). |
| `ferrum_mesh_node_topology_degraded` | gauge | `reason`, `namespace` | `mesh` | `documented_only` | `conditional` | Node-agent detected missing eBPF prerequisites or a build without eBPF capture. 1 with a reason label means degraded, 0 with reason="none" means nominal. |
| `ferrum_mesh_node_waypoint_asserted_identity_total` | counter | `result`, `reason`, `gateway_namespace` | `mesh_node_waypoint` | `dashboard` | `conditional` | Asserted source-identity decisions on inbound NodeWaypoint HBONE. Rejection reasons are compile-time-bounded; SPIFFE IDs never appear as labels. |
| `ferrum_mesh_node_waypoint_capture_active_connections` | gauge | `gateway_namespace` | `mesh_node_waypoint` | `documented_only` | `conditional` | Captured inbound connections currently holding an admission permit. |
| `ferrum_mesh_node_waypoint_capture_max_connections` | gauge | `gateway_namespace` | `mesh_node_waypoint` | `documented_only` | `conditional` | Configured capture-listener connection cap (0 = unlimited). |
| `ferrum_mesh_node_waypoint_capture_max_connections_per_ip` | gauge | `gateway_namespace` | `mesh_node_waypoint` | `documented_only` | `conditional` | Configured per-source-IP capture-listener connection cap (0 = unlimited). |
| `ferrum_mesh_node_waypoint_capture_rejected_connections_total` | counter | `reason`, `gateway_namespace` | `mesh_node_waypoint` | `documented_only` | `conditional` | Captured inbound connections refused in the accept loop before a task was allocated, by bounded reason. |
| `ferrum_mesh_node_waypoint_destination_policy_rejections_total` | counter | `reason`, `gateway_namespace` | `mesh_node_waypoint` | `dashboard` | `conditional` | Destination-side AuthorizationPolicy / scope / open-relay rejections on NodeWaypoint. Distinct from asserted-identity rejections. |
| `ferrum_mesh_node_waypoint_hbone_handshakes_total` | counter | `phase`, `result`, `gateway_namespace` | `mesh_node_waypoint` | `alert_and_dashboard` | `conditional` | NodeWaypoint HBONE handshake outcomes by phase. One failed session increments exactly one phase (inbound_tls XOR inbound_connect on the destination; outbound_dial is independent on the source). |
| `ferrum_mesh_node_waypoint_missing_destination_metadata_total` | counter | `gateway_namespace` | `mesh_node_waypoint` | `dashboard` | `conditional` | Secured NodeWaypoint service targets skipped because Workload.node_waypoint metadata was absent. |
| `ferrum_mesh_node_waypoint_outbound_capture_port_conflicts` | gauge | `family`, `gateway_namespace` | `mesh_node_waypoint` | `documented_only` | `conditional` | Enrolled pods in which another socket holds the outbound capture port, so the gateway cannot listen there, by address family. |
| `ferrum_mesh_node_waypoint_plaintext_fallback_attempts_total` | counter | `gateway_namespace` | `mesh_node_waypoint` | `dashboard` | `conditional` | Prohibited plaintext fallback attempts blocked under identity-backed NodeWaypoint (fail-closed instead of retaining a plaintext backend). |
| `ferrum_mesh_outbound_registry_decisions_total` | counter | `mesh_namespace`, `host`, `decision`, `namespace` | `mesh` | `dashboard` | `conditional` | Mesh outbound registry decisions with bounded host buckets (<admit_explicit>, <admit_wildcard>, <denied>). |
| `ferrum_mesh_outbound_registry_stream_decisions_total` | counter | `mesh_namespace`, `protocol`, `decision`, `namespace` | `mesh` | `documented_only` | `conditional` | Mesh outbound registry decisions for stream-family egress (TCP/UDP/TCP+TLS/UDP+DTLS) by protocol. |
| `ferrum_mesh_remote_discovery_endpoint_age_seconds` | gauge | `cluster`, `trust_domain`, `gateway_namespace` | `mesh_remote_discovery` | `documented_only` | `conditional` | Age of the cached remote-cluster endpoints, in seconds. |
| `ferrum_mesh_remote_discovery_last_success_timestamp_seconds` | gauge | `cluster`, `trust_domain`, `gateway_namespace` | `mesh_remote_discovery` | `documented_only` | `conditional` | Unix timestamp of last successful remote-cluster endpoint discovery poll. |
| `ferrum_mesh_remote_discovery_poll_failures_total` | counter | `cluster`, `trust_domain`, `gateway_namespace` | `mesh_remote_discovery` | `documented_only` | `conditional` | Remote-cluster endpoint discovery poll failures. |
| `ferrum_mesh_remote_discovery_poll_successes_total` | counter | `cluster`, `trust_domain`, `gateway_namespace` | `mesh_remote_discovery` | `documented_only` | `conditional` | Successful remote-cluster endpoint discovery polls. |
| `ferrum_mesh_request_bytes` | histogram | `reporter`, `source_workload`, `source_namespace`, `source_principal`, `source_app`, `source_service`, `destination_workload`, `destination_namespace`, `destination_principal`, `destination_app`, `destination_service`, `request_protocol`, `response_code`, `grpc_response_status`, `response_flags`, `connection_security_policy`, `gateway_namespace`, `le` | `mesh` | `documented_only` | `conditional` | Mesh HTTP/gRPC request body size in bytes. |
| `ferrum_mesh_request_duration_ms` | histogram | `reporter`, `source_workload`, `source_namespace`, `source_principal`, `source_app`, `source_service`, `destination_workload`, `destination_namespace`, `destination_principal`, `destination_app`, `destination_service`, `request_protocol`, `response_code`, `grpc_response_status`, `response_flags`, `connection_security_policy`, `gateway_namespace`, `le` | `mesh` | `dashboard` | `conditional` | Mesh request duration in milliseconds. |
| `ferrum_mesh_request_messages_total` | counter | `reporter`, `source_workload`, `source_namespace`, `source_principal`, `source_app`, `source_service`, `destination_workload`, `destination_namespace`, `destination_principal`, `destination_app`, `destination_service`, `request_protocol`, `response_code`, `grpc_response_status`, `response_flags`, `connection_security_policy`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Mesh gRPC request messages. |
| `ferrum_mesh_requests_total` | counter | `reporter`, `source_workload`, `source_namespace`, `source_principal`, `source_app`, `source_service`, `destination_workload`, `destination_namespace`, `destination_principal`, `destination_app`, `destination_service`, `request_protocol`, `response_code`, `grpc_response_status`, `response_flags`, `connection_security_policy`, `gateway_namespace` | `mesh` | `alert_and_dashboard` | `conditional` | Mesh requests by Istio/GAMMA identity labels. |
| `ferrum_mesh_response_bytes` | histogram | `reporter`, `source_workload`, `source_namespace`, `source_principal`, `source_app`, `source_service`, `destination_workload`, `destination_namespace`, `destination_principal`, `destination_app`, `destination_service`, `request_protocol`, `response_code`, `grpc_response_status`, `response_flags`, `connection_security_policy`, `gateway_namespace`, `le` | `mesh` | `documented_only` | `conditional` | Mesh HTTP/gRPC response body size in bytes. |
| `ferrum_mesh_response_messages_total` | counter | `reporter`, `source_workload`, `source_namespace`, `source_principal`, `source_app`, `source_service`, `destination_workload`, `destination_namespace`, `destination_principal`, `destination_app`, `destination_service`, `request_protocol`, `response_code`, `grpc_response_status`, `response_flags`, `connection_security_policy`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Mesh gRPC response messages. |
| `ferrum_mesh_service_waypoint_l7_tunnel_terminations_total` | counter | `reason`, `namespace` | `mesh` | `documented_only` | `conditional` | L7-terminated ServiceWaypoint HBONE tunnels ended, by closed reason. |
| `ferrum_mesh_service_waypoint_l7_tunnels_active` | gauge | `namespace` | `mesh` | `documented_only` | `conditional` | Concurrent L7-terminated ServiceWaypoint HBONE CONNECT tunnels. |
| `ferrum_mesh_service_waypoint_route_refusals_total` | counter | `reason`, `namespace` | `mesh` | `documented_only` | `conditional` | ServiceWaypoint inner requests and carried VirtualService routes refused, by closed reason. |
| `ferrum_mesh_slice_drift_data_planes` | gauge | `state`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Tracked mesh data planes by CP-side slice convergence state. |
| `ferrum_mesh_slice_drift_tracked_data_planes` | gauge | `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Total mesh data planes retained in the CP slice-drift registry. |
| `ferrum_mesh_stream_listeners_unopened` | gauge | `reason`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Stream routes this mesh data plane currently serves no listener for, by bounded reason. |
| `ferrum_mesh_subscribe_audience_rejections_total` | counter | `subscription`, `reason`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | MeshSubscribe subscriptions refused by the control plane because the bearer JWT audience does not match the required subscription purpose, by subscription class and reason. |
| `ferrum_mesh_tcp_connections_closed_total` | counter | `reporter`, `source_workload`, `source_namespace`, `source_principal`, `source_app`, `source_service`, `destination_workload`, `destination_namespace`, `destination_principal`, `destination_app`, `destination_service`, `request_protocol`, `response_flags`, `connection_security_policy`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Mesh TCP connections closed. |
| `ferrum_mesh_tcp_connections_opened_total` | counter | `reporter`, `source_workload`, `source_namespace`, `source_principal`, `source_app`, `source_service`, `destination_workload`, `destination_namespace`, `destination_principal`, `destination_app`, `destination_service`, `request_protocol`, `response_flags`, `connection_security_policy`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Mesh TCP connections opened. |
| `ferrum_mesh_tcp_egress_connections_total` | counter | `transport`, `result`, `namespace` | `mesh` | `documented_only` | `conditional` | Raw-TCP mesh egress relay connections by transport and outcome. |
| `ferrum_mesh_tcp_received_bytes_total` | counter | `reporter`, `source_workload`, `source_namespace`, `source_principal`, `source_app`, `source_service`, `destination_workload`, `destination_namespace`, `destination_principal`, `destination_app`, `destination_service`, `request_protocol`, `response_flags`, `connection_security_policy`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Mesh TCP request bytes received client->backend on closed connections. |
| `ferrum_mesh_tcp_sent_bytes_total` | counter | `reporter`, `source_workload`, `source_namespace`, `source_principal`, `source_app`, `source_service`, `destination_workload`, `destination_namespace`, `destination_principal`, `destination_app`, `destination_service`, `request_protocol`, `response_flags`, `connection_security_policy`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Mesh TCP response bytes sent backend->client on closed connections. |
| `ferrum_mesh_tracing_spans_dropped_total` | counter | `provider`, `reason`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Finished mesh telemetry spans a workload_metrics exporter dropped, refused at enqueue or discarded at delivery, by provider and reason. |
| `ferrum_mesh_trust_bundle_version` | gauge | `trust_domain`, `source`, `gateway_namespace` | `mesh` | `dashboard` | `conditional` | Monotonic version of observed mesh trust bundles. |
| `ferrum_mesh_udp_placement_migration_adoption_proof` | gauge | `proof`, `gateway_namespace` | `mesh_udp_migration` | `documented_only` | `conditional` | Node-specific proof of the last Ambient UDP placement adoption recorded by this process without a same-incarnation durable ownership record (no record, or a record from an earlier boot of this node UID); one bounded proof is 1, and none is 1 until this process records an adoption. |
| `ferrum_mesh_udp_placement_migration_adoptions_total` | counter | `proof`, `gateway_namespace` | `mesh_udp_migration` | `documented_only` | `conditional` | Ambient UDP placement adoptions recorded by this process without a same-incarnation durable ownership record (no record, or a record from an earlier boot of this node UID), by bounded node-specific proof; process-local, not durable adoption history. |
| `ferrum_mesh_udp_placement_migration_failures_total` | counter | `reason`, `gateway_namespace` | `mesh_udp_migration` | `documented_only` | `conditional` | Ambient UDP placement migration failures by bounded reason. |
| `ferrum_mesh_udp_placement_migration_outstanding` | gauge | `gateway_namespace` | `mesh_udp_migration` | `documented_only` | `conditional` | Outstanding pod netns or gate acknowledgements in the current node-local migration. |
| `ferrum_mesh_udp_placement_migration_phase` | gauge | `phase`, `gateway_namespace` | `mesh_udp_migration` | `documented_only` | `conditional` | Ambient UDP placement migration phase (one bounded phase is 1). |
| `ferrum_mesh_workload_api_active_connections` | gauge | `gateway_namespace` | `mesh` | `documented_only` | `conditional` | SPIFFE Workload API connections currently admitted by the transport admission boundary. |
| `ferrum_mesh_workload_api_active_rpcs` | gauge | `gateway_namespace` | `mesh` | `documented_only` | `conditional` | SPIFFE Workload API RPCs currently admitted by RPC admission (service-wide ceiling and per-peer-UID quota); counts service-dispatched RPC streams only — each occupies one HTTP/2 stream, but streams refused inside HTTP/2 or rejected before service dispatch are not observable here. |
| `ferrum_mesh_workload_api_connections_closed_total` | counter | `reason`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Established SPIFFE Workload API connections closed by a transport deadline or the bounded shutdown force-close, by fixed reason. |
| `ferrum_mesh_workload_api_connections_rejected_total` | counter | `reason`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | SPIFFE Workload API connections refused before any tonic allocation, by fixed admission reason. |
| `ferrum_mesh_workload_api_rpcs_rejected_total` | counter | `gateway_namespace` | `mesh` | `documented_only` | `conditional` | SPIFFE Workload API RPCs refused by RPC admission before any producer work was spawned: shed by the service-wide concurrency ceiling or the per-peer-UID quota (RESOURCE_EXHAUSTED), or refused for missing kernel-attested peer credentials (PERMISSION_DENIED, defence in depth behind the connection gate). The HTTP/2 stream is already open, so this is not a protocol-level stream refusal. |
| `ferrum_node_agent_attach_errors_total` | counter | `namespace` | `node_agent` | `documented_only` | `conditional` | Node-agent BPF attachment or map update errors. |
| `ferrum_node_agent_capture_state` | gauge | `state`, `namespace` | `node_agent` | `documented_only` | `conditional` | Node-agent capture backend condition. Exactly one state label is 1. |
| `ferrum_node_agent_cni_calls_total` | counter | `verb`, `outcome`, `namespace` | `node_agent` | `documented_only` | `conditional` | Node-agent CNI plugin RPC outcomes by verb. |
| `ferrum_node_agent_cni_socket_lifecycle_total` | counter | `reason`, `namespace` | `node_agent` | `documented_only` | `conditional` | Node-agent CNI socket lifecycle failures by bounded reason. |
| `ferrum_node_agent_ingress_interface_configured_interfaces` | gauge | `namespace` | `node_agent` | `documented_only` | `conditional` | Number of explicitly configured ingress interfaces (names are never labels). |
| `ferrum_node_agent_ingress_interface_expected_interfaces` | gauge | `namespace` | `node_agent` | `documented_only` | `conditional` | Ingress interfaces established for the node/CNI route topology (names are never labels): the complete required set only when topology validation succeeds; while topology is unavailable, the partial count reached before validation stopped, not readiness or complete route coverage. |
| `ferrum_node_agent_ingress_interface_family_covered` | gauge | `family`, `namespace` | `node_agent` | `documented_only` | `conditional` | Whether the required route family is currently proved complete. |
| `ferrum_node_agent_ingress_interface_family_required` | gauge | `family`, `namespace` | `node_agent` | `documented_only` | `conditional` | Whether a route family must be covered by the configured interface set. |
| `ferrum_node_agent_ingress_interface_topology` | gauge | `state`, `reason`, `namespace` | `node_agent` | `documented_only` | `conditional` | NodeWaypoint ingress-interface topology validation state and bounded reason. |
| `ferrum_node_agent_pod_annotation_updates_applied_total` | counter | `namespace` | `node_agent` | `documented_only` | `conditional` | Mid-life pod includeOutboundPorts annotation changes re-applied to the BPF map. |
| `ferrum_node_agent_pod_annotation_updates_failed_total` | counter | `namespace` | `node_agent` | `documented_only` | `conditional` | Mid-life pod includeOutboundPorts annotation changes that failed to re-apply (annotation parse error or BPF map write error). Cgroup-id-unavailable retries are intentionally not counted here because they are routinely observed during early pod startup and are retried on the next Apply event. |
| `ferrum_node_agent_pods_enrolled_total` | counter | `namespace` | `node_agent` | `documented_only` | `conditional` | Pods enrolled for node-agent capture. |
| `ferrum_node_agent_pods_unenrolled_total` | counter | `namespace` | `node_agent` | `documented_only` | `conditional` | Pods unenrolled from node-agent capture. |
| `ferrum_notification_delivery_abandoned_at_deadline_total` | counter | `channel_type` | `notifications` | `documented_only` | `always` | Notification deliveries hard-aborted because the global observability shutdown drain deadline expired; the shutdown_deadline slice of ferrum_notification_delivery_abandoned_total. |
| `ferrum_notification_delivery_abandoned_total` | counter | `channel_type`, `reason` | `notifications` | `documented_only` | `always` | Notification delivery tasks whose body started executing but settled without a committed outcome, by fixed reason (generation_retired = producer reload/Drop, shutdown_deadline = hard abort at the global drain deadline, task_dropped = dispatch task dropped without settling). |
| `ferrum_notification_delivery_attempted_total` | counter | `channel_type` | `notifications` | `documented_only` | `always` | Notification delivery tasks whose registry-owned delivery body started executing (counted once per admitted task, not once per bounded retry; may advance before any channel transport call). |
| `ferrum_notification_delivery_backpressure_dropped_total` | counter | `channel_type` | `notifications` | `documented_only` | `always` | Notification deliveries dropped because the bounded dispatch semaphore was exhausted. |
| `ferrum_notification_delivery_failed_permanent_total` | counter | `channel_type` | `notifications` | `documented_only` | `always` | Notification deliveries that failed with a permanent (non-retryable) outcome. |
| `ferrum_notification_delivery_failed_transient_total` | counter | `channel_type` | `notifications` | `documented_only` | `always` | Notification deliveries that exhausted retries on transient transport/HTTP failures. |
| `ferrum_notification_delivery_in_flight` | gauge | `channel_type` | `notifications` | `documented_only` | `always` | Notification deliveries currently executing (including bounded retry backoff). |
| `ferrum_notification_delivery_rejected_total` | counter | `channel_type`, `reason` | `notifications` | `documented_only` | `always` | Notification deliveries rejected before the registry-owned delivery body started, by fixed reason (generation_closed = producer reload/Drop closed admission, registry_rejected = process delivery registry refused the task). |
| `ferrum_notification_delivery_succeeded_total` | counter | `channel_type` | `notifications` | `documented_only` | `always` | Notification deliveries that completed successfully (after any bounded retries). |
| `ferrum_oauth2_introspection_cache_admission_skips_total` | counter | `class`, `reason`, `namespace` | `oauth2_introspection` | `documented_only` | `always` | OAuth2 introspection results not retained because a bounded cache admission could not complete. |
| `ferrum_oauth2_introspection_cache_cleanup_work_total` | counter | `namespace` | `oauth2_introspection` | `documented_only` | `always` | Bounded OAuth2 introspection eviction-index tickets examined. |
| `ferrum_oauth2_introspection_cache_entries` | gauge | `class`, `namespace` | `oauth2_introspection` | `documented_only` | `always` | OAuth2 introspection cache entries retained across live plugin generations. |
| `ferrum_oauth2_introspection_cache_evictions_total` | counter | `class`, `reason`, `namespace` | `oauth2_introspection` | `documented_only` | `always` | OAuth2 introspection cache entries evicted by bounded cleanup or capacity admission. |
| `ferrum_oauth2_introspection_cache_retained_bytes` | gauge | `class`, `namespace` | `oauth2_introspection` | `documented_only` | `always` | OAuth2 introspection cache bytes retained across live plugin generations, including fixed eviction indexes. |
| `ferrum_observability_batch_materialization_fallbacks_total` | counter | — | `observability_delivery` | `documented_only` | `always` | Batches delivered complete but in a degraded representation, such as uncompressed because the compressed copy could not be reserved. No record loss. |
| `ferrum_observability_batch_materialization_losses_total` | counter | — | `observability_delivery` | `documented_only` | `always` | Discard events, each of which lost one or more records. |
| `ferrum_observability_batch_materialization_lost_records_total` | counter | — | `observability_delivery` | `documented_only` | `always` | Log entries, spans, and rows discarded because their batch representation could not be materialized under the retained-byte ceiling. Counts records, not reservations. |
| `ferrum_observability_delivery_active_tasks` | gauge | — | `observability_delivery` | `documented_only` | `always` | Deferred observability tasks currently owned by the shutdown lifecycle. |
| `ferrum_observability_delivery_active_workers` | gauge | — | `observability_delivery` | `documented_only` | `always` | Queue workers currently owned by the shutdown lifecycle. |
| `ferrum_observability_delivery_admitted_tasks` | gauge | — | `observability_delivery` | `documented_only` | `always` | Deferred observability tasks holding an admission permit (registry plus in-flight spawn handoff). |
| `ferrum_observability_delivery_cancelled_tasks_total` | counter | — | `observability_delivery` | `documented_only` | `always` | Delivery tasks cancelled on shutdown-budget expiry or during spawn/cancel handoff races. |
| `ferrum_observability_delivery_capacity_rejected_tasks_total` | counter | — | `observability_delivery` | `documented_only` | `always` | Delivery tasks rejected specifically because the aggregate task budget was exhausted. |
| `ferrum_observability_delivery_drain_timeouts_total` | counter | — | `observability_delivery` | `documented_only` | `always` | Observability shutdown drains that exhausted their shared deadline. |
| `ferrum_observability_delivery_generation` | gauge | — | `observability_delivery` | `documented_only` | `always` | Current delivery lifecycle generation; increments when a serving cycle reopens delivery after a drain. |
| `ferrum_observability_delivery_lost_worker_records_total` | counter | — | `observability_delivery` | `documented_only` | `always` | Queued records abandoned when worker drain exceeded the shutdown budget. |
| `ferrum_observability_delivery_max_tasks` | gauge | — | `observability_delivery` | `documented_only` | `always` | Configured aggregate admission budget for terminal, mirror, and deadline-cleanup tasks. |
| `ferrum_observability_delivery_rejected_tasks_total` | counter | — | `observability_delivery` | `documented_only` | `always` | Delivery tasks rejected after lifecycle admission closed, task-budget exhaustion, or without a runtime. |
| `ferrum_observability_max_retained_bytes` | gauge | — | `observability_delivery` | `documented_only` | `always` | Configured process-wide retained-byte ceiling shared by all observability sink instances. |
| `ferrum_observability_process_ceiling_rejections_total` | counter | — | `observability_delivery` | `documented_only` | `always` | Sink admissions refused specifically by the process-wide retained-byte ceiling rather than a per-instance budget. |
| `ferrum_observability_retained_bytes` | gauge | — | `observability_delivery` | `documented_only` | `always` | Bytes currently retained across every observability sink instance in this process. |
| `ferrum_observability_retained_bytes_high_water` | gauge | — | `observability_delivery` | `documented_only` | `always` | Peak process-wide observability retention observed since startup. |
| `ferrum_overload_active_connections` | gauge | `namespace` | `overload` | `documented_only` | `conditional` | Live in-flight connections tracked by the accept-path RAII guard. |
| `ferrum_overload_active_requests` | gauge | `namespace` | `overload` | `documented_only` | `conditional` | Live in-flight requests and multiplexed streams tracked by the request RAII guard. |
| `ferrum_overload_draining` | gauge | `namespace` | `overload` | `documented_only` | `conditional` | Whether the gateway is draining for shutdown (1) or serving normally (0). |
| `ferrum_overload_event_loop_latency_seconds` | gauge | `namespace` | `overload` | `documented_only` | `conditional` | Most recent tokio event-loop scheduling delay sampled by the overload monitor. |
| `ferrum_overload_level` | gauge | `namespace` | `overload` | `dashboard` | `conditional` | Current overload pressure level: 0 normal, 1 pressure, 2 critical. |
| `ferrum_overload_port_exhaustion_events_total` | counter | `namespace` | `overload` | `documented_only` | `conditional` | Ephemeral port exhaustion (EADDRNOTAVAIL) events observed since process start. |
| `ferrum_overload_red_drop_probability_ratio` | gauge | `namespace` | `overload` | `documented_only` | `conditional` | RED probabilistic keepalive-shedding probability between the pressure and critical thresholds, as a ratio in [0,1]. |
| `ferrum_overload_resource_current` | gauge | `resource`, `namespace` | `overload` | `documented_only` | `conditional` | Most recent overload-monitor sample of a tracked resource. |
| `ferrum_overload_resource_limit` | gauge | `resource`, `namespace` | `overload` | `documented_only` | `conditional` | Ceiling the overload monitor compares each tracked resource against. |
| `ferrum_overload_shedding_active` | gauge | `action`, `namespace` | `overload` | `alert_and_dashboard` | `conditional` | Whether a progressive load-shedding action is currently engaged (1) or not (0). |
| `ferrum_plugin_log_sink_records_accepted_total` | counter | `plugin` | `logging_sinks` | `documented_only` | `always` | Observability records admitted to a per-plugin logging sink's bounded queue. Process-cumulative; not reset by a plugin-cache reload. |
| `ferrum_plugin_log_sink_records_dropped_total` | counter | `plugin`, `reason` | `logging_sinks` | `documented_only` | `always` | Observability records discarded by a per-plugin logging sink, by bounded reason. Process-cumulative; not reset by a plugin-cache reload. |
| `ferrum_proxy_passive_unhealthy_targets` | gauge | `proxy_id`, `proxy_namespace`, `namespace` | `upstream_health` | `documented_only` | `when_series_present` | Targets this proxy has ejected from traffic-based passive health checking. |
| `ferrum_rate_limit_enforcement_unavailable_total` | counter | `namespace` | `prometheus_metrics` | `documented_only` | `always` | Requests refused because centralized rate-limit enforcement was unavailable. |
| `ferrum_rate_limit_exceeded_total` | counter | `namespace` | `prometheus_metrics` | `dashboard` | `always` | Total rate limit rejections. |
| `ferrum_rate_limit_local_fallback_decisions_total` | counter | `namespace` | `prometheus_metrics` | `documented_only` | `always` | Rate-limit decisions taken on the per-process fallback budget. |
| `ferrum_request_body_bytes_total` | counter | `proxy_id`, `namespace` | `prometheus_metrics` | `documented_only` | `conditional` | HTTP-family request body bytes relayed from clients to backends. |
| `ferrum_request_duration_ms` | histogram | `proxy_id`, `le`, `namespace` | `prometheus_metrics` | `alert_and_dashboard` | `always` | Request duration in milliseconds. |
| `ferrum_request_mirror_budget_drops_total` | counter | `namespace` | `request_mirror` | `documented_only` | `always` | request_mirror attempts dropped because max_retained_request_body_bytes was exhausted. |
| `ferrum_request_mirror_cancellations_total` | counter | `namespace` | `request_mirror` | `documented_only` | `always` | request_mirror dispatched tasks dropped before a terminal outcome, including tasks dropped before their first poll (shutdown/panic/cancellation). |
| `ferrum_request_mirror_completed_total` | counter | `namespace` | `request_mirror` | `documented_only` | `always` | request_mirror tasks that obtained a response of any HTTP status (including a locally synthesized 502) and fully drained it within byte and time bounds. |
| `ferrum_request_mirror_concurrency_drops_total` | counter | `namespace` | `request_mirror` | `documented_only` | `always` | request_mirror attempts dropped because max_in_flight was saturated. |
| `ferrum_request_mirror_dispatched_total` | counter | `namespace` | `request_mirror` | `documented_only` | `always` | request_mirror detached tasks admitted past concurrency and retained-body budgets. |
| `ferrum_request_mirror_drain_failures_total` | counter | `namespace` | `request_mirror` | `documented_only` | `always` | request_mirror response-body drain transport failures. |
| `ferrum_request_mirror_drain_timeouts_total` | counter | `namespace` | `request_mirror` | `documented_only` | `always` | request_mirror response-body drain deadline expiries. |
| `ferrum_request_mirror_drain_truncations_total` | counter | `namespace` | `request_mirror` | `documented_only` | `always` | request_mirror responses truncated at max_response_body_bytes during bounded drain. |
| `ferrum_request_mirror_request_failures_total` | counter | `namespace` | `request_mirror` | `documented_only` | `always` | request_mirror non-timeout failures before a response was obtained: local client or request construction failures and transport errors (DNS, refused, reset, TLS). |
| `ferrum_request_mirror_request_timeouts_total` | counter | `namespace` | `request_mirror` | `documented_only` | `always` | request_mirror request-phase deadline expiries (connect/headers/body). |
| `ferrum_requests_total` | counter | `proxy_id`, `method`, `status_code`, `grpc_status`, `error_class`, `namespace` | `prometheus_metrics` | `alert_and_dashboard` | `always` | Total number of requests processed. |
| `ferrum_response_body_bytes_total` | counter | `proxy_id`, `namespace` | `prometheus_metrics` | `documented_only` | `conditional` | HTTP-family response body bytes relayed from backends to clients. |
| `ferrum_response_cache_lookups_total` | counter | `status`, `namespace` | `response_caching` | `documented_only` | `always` | response_caching lookup outcomes by X-Cache-Status class, across every plugin instance in this process. |
| `ferrum_service_discovery_body_budget_rejected_total` | counter | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery HTTP responses rejected because the concurrent body budget was exhausted. |
| `ferrum_service_discovery_cursor_advance_total` | counter | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery blocking-query cursor advances after an admitted higher-index snapshot. |
| `ferrum_service_discovery_cursor_rollback_total` | counter | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery blocking-query cursor rollbacks after an admitted lower-index snapshot. |
| `ferrum_service_discovery_last_success_age_seconds_max` | gauge | `namespace` | `service_discovery` | `documented_only` | `always` | Maximum age in seconds of the staleness anchor across service-discovery tasks (task start when no snapshot has ever been published). |
| `ferrum_service_discovery_malformed_envelope_total` | counter | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery Kubernetes EndpointSliceList envelopes rejected as malformed. |
| `ferrum_service_discovery_provider_normalization_rejected_total` | counter | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery snapshots rejected because every provider catalog entry failed provider normalization. |
| `ferrum_service_discovery_response_oversized_total` | counter | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery HTTP responses rejected for oversized or ambiguous body bounds. |
| `ferrum_service_discovery_shared_admission_rejected_total` | counter | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery snapshots rejected by shared host/egress target admission. |
| `ferrum_service_discovery_stale_expiries_total` | counter | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery stale episodes whose expiry was claimed: the staleness anchor (last published snapshot, or task start before any) reached the effective bound (configured window floored at three poll intervals), then the episode was claimed after lifecycle checks (retain policy) or a successful withdrawal publication (withdrawing policies). |
| `ferrum_service_discovery_stale_recoveries_total` | counter | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery stale episodes cleared by a freshly admitted and published snapshot. |
| `ferrum_service_discovery_stale_withdrawals_total` | counter | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery stale episodes whose expiry policy withdrew discovered targets and retained static targets. |
| `ferrum_service_discovery_task_panics_total` | counter | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery poller or supervisor unwind panics: a poller JoinError observed by its supervisor, or a non-cancelled supervisor JoinError during teardown. Reachable only in panic=unwind builds. |
| `ferrum_service_discovery_task_restarts_total` | counter | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery poller restarts scheduled by their supervisor after an unexpected exit; counted before the cancellable restart backoff, so a reconcile or shutdown during backoff can prevent the respawn. |
| `ferrum_service_discovery_tasks` | gauge | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery tasks currently supervised. |
| `ferrum_service_discovery_tasks_crash_looping` | gauge | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery tasks whose retained health state is crash-looping after repeated unexpected exits without an intervening published snapshot; the state persists through respawn until a snapshot is published. |
| `ferrum_service_discovery_tasks_kept_total` | counter | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery tasks kept running across a config reconcile because their effective specification was unchanged. |
| `ferrum_service_discovery_tasks_never_succeeded` | gauge | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery tasks that have never published an admitted snapshot. |
| `ferrum_service_discovery_tasks_readiness_failing` | gauge | `namespace` | `service_discovery` | `documented_only` | `always` | Stale service-discovery tasks failing readiness by policy or because withdrawal publication is still retrying. |
| `ferrum_service_discovery_tasks_replaced_total` | counter | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery tasks replaced across a config reconcile because their effective specification changed or their previous task had already finished; counted even when the replacement provider fails to start. |
| `ferrum_service_discovery_tasks_restarting` | gauge | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery tasks whose retained health state is restarting after an unexpected poller exit; the state persists through backoff and respawn until a snapshot is published. |
| `ferrum_service_discovery_tasks_running` | gauge | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery tasks whose retained health state is starting or running; a recorded lifecycle state, not a live poller-handle census. |
| `ferrum_service_discovery_tasks_stale` | gauge | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery tasks whose staleness anchor (last published snapshot, or task start before any) has reached the effective staleness bound (configured window floored at three poll intervals). |
| `ferrum_service_discovery_tasks_started_total` | counter | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery tasks started for newly configured upstreams. |
| `ferrum_service_discovery_tasks_stopped_total` | counter | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery stop decisions for tasks whose upstream no longer configures service discovery; counted when the stop is signalled, before the detached join completes. |
| `ferrum_service_discovery_tasks_withdrawn` | gauge | `namespace` | `service_discovery` | `documented_only` | `always` | Service-discovery tasks whose discovered targets are currently withdrawn by the staleness policy. |
| `ferrum_stream_connections_total` | counter | `proxy_id`, `protocol`, `namespace` | `stream` | `dashboard` | `conditional` | Total stream connections (TCP/UDP). |
| `ferrum_stream_disconnects_total` | counter | `proxy_id`, `protocol`, `cause`, `direction`, `error_class`, `namespace` | `stream` | `dashboard` | `conditional` | Stream disconnects (TCP/UDP) by cause, direction, and optional error_class. |
| `ferrum_stream_duration_ms` | histogram | `proxy_id`, `le`, `namespace` | `stream` | `documented_only` | `conditional` | Stream connection duration in milliseconds. |
| `ferrum_tcp_connection_throttle_rejections_total` | counter | `proxy_id`, `namespace` | `tcp_connection_throttle` | `documented_only` | `conditional` | TCP connections refused by tcp_connection_throttle because the connection's Consumer or client-IP key was at max_connections_per_key. |
| `ferrum_tls_cert_expiry_seconds` | gauge | `cert_id`, `surface`, `source_kind`, `namespace` | `tls` | `alert` | `conditional` | Seconds until the certificate leaf not_after timestamp. Negative means expired. |
| `ferrum_tls_cert_not_before_seconds` | gauge | `cert_id`, `surface`, `source_kind`, `namespace` | `tls` | `documented_only` | `conditional` | Certificate leaf not_before timestamp as Unix seconds. |
| `ferrum_tls_cert_rotations_total` | counter | `cert_id`, `reason`, `outcome`, `namespace` | `tls` | `documented_only` | `conditional` | TLS certificate rotation outcomes by cert ID, reason, and outcome. |
| `ferrum_tls_inventory_snapshot_max_age_seconds` | gauge | `namespace` | `tls` | `documented_only` | `conditional` | Configured maximum snapshot age (FERRUM_TLS_INVENTORY_SNAPSHOT_TTL_SECONDS) before a scrape schedules a background refresh. |
| `ferrum_tls_inventory_snapshot_timestamp_seconds` | gauge | `namespace` | `tls` | `documented_only` | `conditional` | Unix timestamp of the cached, non-secret TLS inventory snapshot backing the certificate gauges. |
| `ferrum_tls_revocation_expiry_seconds` | gauge | `material_id`, `kind`, `source_kind`, `namespace` | `tls` | `alert` | `conditional` | Seconds until the revocation material nextUpdate. Negative means expired; expired material is refused at reload and at startup. |
| `ferrum_tls_source_fetch_duration_seconds` | histogram | `scheme`, `kind`, `le`, `namespace` | `tls` | `documented_only` | `conditional` | TLS material source fetch duration in seconds. |
| `ferrum_tls_source_fetch_failures_total` | counter | `scheme`, `kind`, `reason`, `namespace` | `tls` | `documented_only` | `conditional` | TLS material source fetch failures by scheme, kind, and bounded reason. |
| `ferrum_tls_source_refresh_total` | counter | `scheme`, `kind`, `surface`, `outcome`, `namespace` | `tls` | `documented_only` | `conditional` | TLS material source refresh attempts by scheme, kind, surface, and outcome. |
| `ferrum_tls_store_admission_rejected_total` | counter | `store`, `reason`, `namespace` | `tls` | `documented_only` | `always` | Logical persistent TLS store admission refusals by store and reason. |
| `ferrum_tls_store_document_bytes` | gauge | `store`, `namespace` | `tls` | `documented_only` | `always` | Current serialized byte length of a persistent TLS store document. |
| `ferrum_tls_store_oversized_total` | counter | `store`, `direction`, `namespace` | `tls` | `documented_only` | `always` | Oversized persistent TLS store document refusals by store and direction. |
| `ferrum_tls_store_pruned_total` | counter | `namespace` | `tls` | `documented_only` | `always` | Terminal ACME order history entries pruned under the exclusive mutation lock. |
| `ferrum_tls_store_record_count` | gauge | `store`, `namespace` | `tls` | `documented_only` | `always` | Current logical record count in a persistent TLS store. |
| `ferrum_udp_amplification_policy_invalid_total` | counter | `namespace` | `udp` | `documented_only` | `always` | UDPResponseAmplificationPolicy admission refusals: one per invalid, unauthorized, or unresolved policy object in each translation pass (repeats across passes); otherwise-valid policies that lose a conflict are not counted. |
| `ferrum_udp_amplification_responses_allowed_total` | counter | `namespace` | `udp` | `documented_only` | `always` | UDP backend responses admitted by the per-request amplification budget. |
| `ferrum_udp_amplification_responses_dropped_total` | counter | `namespace` | `udp` | `documented_only` | `always` | UDP backend responses dropped for exceeding the per-request amplification budget. |
| `ferrum_udp_amplification_unlimited_total` | counter | `namespace` | `udp` | `documented_only` | `always` | UDP/DTLS sessions admitted without a response-amplification limit. |
| `ferrum_unmatched_requests_total` | counter | `reason`, `status_code`, `namespace` | `prometheus_metrics` | `documented_only` | `conditional` | Requests refused before routing because no proxy matched or the mesh REGISTRY_ONLY policy refused an outbound route miss, by closed reason and response status. |
| `ferrum_upstream_targets` | gauge | `upstream_id`, `upstream_namespace`, `namespace` | `upstream_health` | `alert_and_dashboard` | `when_series_present` | Targets the load balancer currently serves for an upstream: configured static targets merged with service-discovery resolved endpoints. |
| `ferrum_upstream_unhealthy_targets` | gauge | `upstream_id`, `upstream_namespace`, `namespace` | `upstream_health` | `alert_and_dashboard` | `when_series_present` | Targets an active health probe has ejected for this upstream; shared across every proxy using it. |
| `ferrum_websocket_bytes_total` | counter | `proxy_id`, `direction`, `namespace` | `websocket` | `documented_only` | `conditional` | WebSocket bytes relayed by direction: frame payload bytes in framed mode, raw copied bytes under FERRUM_WEBSOCKET_TUNNEL_MODE; a tunnel-mode session stopped by gateway policy reports only its pre-relay residual bytes. |
| `ferrum_websocket_frames_total` | counter | `proxy_id`, `direction`, `namespace` | `websocket` | `documented_only` | `conditional` | WebSocket frames relayed by direction in framed mode; FERRUM_WEBSOCKET_TUNNEL_MODE sessions do not parse frames and add 0, so zero frames does not mean an empty session. |
| `ferrum_websocket_session_duration_ms` | histogram | `proxy_id`, `result`, `direction`, `io_side`, `error_class`, `termination_reason`, `le`, `namespace` | `websocket` | `documented_only` | `conditional` | WebSocket session duration in milliseconds. |
| `ferrum_websocket_sessions_total` | counter | `proxy_id`, `result`, `direction`, `io_side`, `error_class`, `termination_reason`, `namespace` | `websocket` | `documented_only` | `conditional` | Completed WebSocket sessions by bounded terminal classification. |
| `ferrum_ws_message_size_limit_rejected_total` | counter | `direction`, `namespace` | `ws_message_size_limiting` | `documented_only` | `always` | WebSocket sessions closed with 1009 because a ws_message_size_limiting frame or message ceiling was exceeded, by direction of the rejected input. |
| `ferrum_xds_active_node_ids` | gauge | `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Distinct node state keys with at least one active ADS stream. |
| `ferrum_xds_active_streams` | gauge | `gateway_namespace` | `mesh` | `documented_only` | `conditional` | Currently active ADS streams (SotW plus Delta) admitted by the control plane. |
| `ferrum_xds_first_slice_nacks_total` | counter | `namespace`, `type_url`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | xDS NACKs counted while the consumer's accumulator is incomplete, by protocol-specific predicate: xds counts a required mesh-slice type while a required type is absent (recorded before the NACK is enqueued); stock_xds counts any supported type while CDS or a subscribed EDS is missing (recorded after the NACK is enqueued). Not runtime first-slice state: a control-plane reset can re-arm it after a slice exists, and version skew among present types is not counted. |
| `ferrum_xds_stream_admission_rejections_total` | counter | `reason`, `gateway_namespace` | `mesh` | `documented_only` | `conditional` | ADS streams rejected at admission, by bounded reason. |
| `ferrum_xds_streams_rejected_total` | counter | `gateway_namespace` | `mesh` | `documented_only` | `conditional` | ADS streams rejected at admission by any scope (total, namespace, principal, node, node cardinality, invalid Node.id, or initial-request deadline). |

## Bundled observability surfaces

- PrometheusRule: `charts/ferrum-mesh/templates/alerts-prometheusrule.yaml`
- PrometheusRule (core gateway): `charts/ferrum-gateway/templates/metrics-prometheusrule.yaml`
- Grafana dashboards: `charts/ferrum-mesh/dashboards/*.json` and `charts/ferrum-gateway/dashboards/*.json`
- Operator runbook (core gateway): [`docs/runbooks/gateway.md`](runbooks/gateway.md), linked from every core-gateway alert's `runbook_url` annotation
- Families with `bundled: documented_only` are intentionally exported without a chart alert/dashboard yet; adding a query requires updating both the chart artifact and this inventory classification.

Chart-reference validation scans Ferrum-owned tokens (`ferrum_…`, `chargeback_sink_…`) plus an explicit allowlist of external (non-Ferrum) metrics referenced by bundled alerts — currently `apiserver_admission_webhook_rejection_count`. Allowlisted names are outside this inventory, and CI fails closed on a stale entry (allowlisted but no longer referenced by the charts) or on an entry that shadows an inventoried family. Other non-Ferrum metric names in bundled queries are not scanned; adding one requires an allowlist entry to keep this record complete.

Hosted CI validates chart metric references with `.github/scripts/validate_prometheus_metric_contract.py`, renders the enabled Helm `PrometheusRule`, extracts its rule groups, and runs `promtool check rules` against the exact rendered expressions. Operators may run the same check against a rendered PrometheusRule in their own cluster tooling.
