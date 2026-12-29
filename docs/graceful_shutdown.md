# Graceful Shutdown & Connection Draining

When the gateway receives SIGTERM or SIGINT, it performs a graceful shutdown that allows in-flight proxy requests to complete before the process exits. Running Admin API requests are [not waited for](#admin-api-requests).

## Shutdown Sequence

Serving modes (database, file, cp, dp, mesh) run these phases **sequentially**, each with its own bounded budget. The worst-case total is the sum of every phase below, not just `FERRUM_SHUTDOWN_DRAIN_SECONDS`.

1. **Signal received** — the process publishes its draining verdict *before* anything else: `/health` and `/status` immediately report `{"status": "draining", "ready": false}` with HTTP 503, while `/live` keeps returning 200 for as long as the admin listener accepts connections. That is only the optional pre-drain window (step 2): from the shutdown broadcast on (step 3), the admin listener stops accepting together with the proxy listeners, so a probe on a new connection (every `ferrum-edge health --live` run, and a typical kubelet HTTP probe) is refused and exits non-zero for the rest of the drain. With the default `FERRUM_SHUTDOWN_PREDRAIN_SECONDS=0`, that starts right after the signal. Only an admin connection that was already open (HTTP keep-alive or HTTP/2) can still be answered during the drain
2. **Pre-drain window (optional)** — for `FERRUM_SHUTDOWN_PREDRAIN_SECONDS` (default `0`) every listener keeps accepting normally while readiness already reports not-ready. In `database`/`file`/`dp`/`mesh` that is the proxy **and** admin listeners; in `cp` (the mesh chart's `controlPlane` workload) it is the admin HTTP/HTTPS plus CP gRPC / xDS listeners, all of which close on the same broadcast this window delays. This is the window in which a load balancer or orchestrator can withdraw the replica from its endpoint set before a single new connection is refused. At the default `0` the shutdown broadcast fires immediately
3. **Shutdown broadcast** — the broadcaster publishes one absolute drain deadline and fires the shutdown watch for all components. Its deadline starts here, after the optional pre-drain window. Listener-failure shutdowns use this same broadcaster without requiring a signal announcement. Repeated broadcasts retain the first deadline
4. **Accept loops exit** — no new connections are accepted on any listener (HTTP, HTTPS, H3, TCP, UDP). Each open HTTP/1.1 and HTTP/2 proxy connection is told to shut down gracefully on the same broadcast: HTTP/1.1 keep-alive is turned off and HTTP/2 clients receive GOAWAY. The mode then waits for every listener task to return, including the HTTP/3 listener's own bounded GOAWAY drain and endpoint close. That HTTP/3 wait and the later in-flight drain share one `FERRUM_SHUTDOWN_DRAIN_SECONDS` budget, so together they never exceed it
5. **Drain phase begins** — once every listener task has returned, the per-instance `draining` flag is set and database, file, dp and mesh modes log `Shutdown drain begun: Connection: close hint and new-request rejection are active` at `info`. The `cp` mode has no proxy and does not enter this phase. A proxy port that is already closed does **not** mean this step has run. The flag is set after the listener join on purpose: setting it earlier would reject already-accepted H3 streams that have not yet passed admission and end accepted CONNECT-UDP tunnels during the HTTP/3 listener's drain window (see [HTTP/3](http3.md)). Setting the flag causes:
   - All HTTP/1.1 responses include `Connection: close` (clients disconnect after their current request)
   - New requests/streams on existing connections are rejected (503 / gRPC `UNAVAILABLE`); H1/H2 WebSocket sessions end when drain starts
   - The gateway waits only until the shared deadline for all in-flight connections to complete
6. **Connection tracking** — an accepted proxy connection holds a `ConnectionGuard` (RAII) that increments an atomic counter and decrements it on drop. The drain waiter monitors this counter and the number of active requests. Admin API connections are not counted
7. **Drain timeout** — if connections remain after the drain period, they are force-closed and the gateway proceeds with shutdown. Each HTTP/1.1 and HTTP/2 connection still serving a request closes when the drain wait ends, including one already settling an authorization-lifetime or client-trust close (or immediately, with `FERRUM_SHUTDOWN_DRAIN_SECONDS=0`), and the mode waits at most 250ms for those requests to release, so each one's terminal transaction record (`444`, rejection phase `gateway_close_shutdown`) reaches observability delivery before it closes in step 11. That bounded wait is spent only when requests outlived the drain and fits in the finalizer slack below (issue #6768)
8. **Transport pool drain** — sidecar-ingress Unix backend pools release held file descriptors under a bounded tail (5s driver drain + 1s reap; see `src/proxy/unix_backend_pool.rs`)
9. **Background task cleanup** — DNS refresh, config polling, overload monitor, health checks, and other background tasks get 5 seconds to clean up
10. **Audit flush** (every mode) — bounded by `clamp(FERRUM_SHUTDOWN_DRAIN_SECONDS, 5, 60)` seconds. Database and cp modes drain accepted audit events to the database while the database handle is still alive; file and dp modes deliver the events their local retention worker holds (a no-op when no worker was started), and anything undelivered stays in the durable spool for the next process
11. **Observability delivery** — deferred logging/notification workers drain for `FERRUM_LOG_SHUTDOWN_DRAIN_TIMEOUT_MS` (default 2s)
12. **Plugin finalizers** — chargeback snapshot and Kafka logging generations finalize (best-effort; allow headroom in the pod grace period)
13. **Process exit**

Gateway API H3 listener retirements have their own full drain budget and never publish or consume the process budget, including during pre-drain. A retirement already waiting when process shutdown is broadcast observes the new deadline and caps both its connection drain and endpoint-close tail by the earlier deadline.

`FERRUM_SHUTDOWN_DRAIN_SECONDS=0` still disables the drain **wait**; the close hint and the request-admission rejection in step 5 are unconditional, and the pre-drain window in step 2 is independent of it.

## Admin API requests

The drain covers proxy traffic only. A running Admin API request (a `POST /restore`, a batch write, a spec import) does not hold the shutdown open in any mode, `cp` included, and an open admin connection gets neither `Connection: close` nor GOAWAY. Such a request can still finish while the remaining steps run. If the process exits first, the client sees a closed connection and cannot tell what was committed. Raising `FERRUM_SHUTDOWN_DRAIN_SECONDS` does not change this.

Let restores and bulk imports finish before you restart the replica that serves them. An unconditional restore is the worst case, because it deletes and imports in separate steps (see [Restore](admin_backup_restore.md#restore--post-restoreconfirmtrue)).

## Repeated signals

A second `SIGTERM`/`SIGINT` is an escalation, not a duplicate. The gateway keeps listening for signals for its whole lifetime, so:

- **First signal** — the ordinary sequence above.
- **Second signal** — logged at `warn`, and the process **skips whatever remains of the pre-drain window and the drain wait** (steps 2 and 5-7). Everything after that runs unchanged: the transport pool tail, background-task cleanup, audit flush, observability delivery, and plugin finalizers. The escalation means "stop waiting for peers", not "abandon cleanup".
- **Third and later** — logged at `warn` with a reminder that `SIGKILL` is the only stronger step, and that it skips the cleanup phases entirely.

This is the behavior operators expect from pressing Ctrl-C twice, and it gives an orchestrator an escalation path short of `SIGKILL`. In-flight requests are force-closed at the point of escalation exactly as they are on a drain timeout.

## Bounds on the drain knobs

Both knobs are refused at the configuration boundary — at startup and by the non-serving `ferrum-edge validate` command — rather than clamped, so a typo surfaces before an incident rather than during one:

| Variable | Minimum | Maximum |
|---|---|---|
| `FERRUM_SHUTDOWN_DRAIN_SECONDS` | `0` (skip the wait) | `86400` (24h) |
| `FERRUM_SHUTDOWN_PREDRAIN_SECONDS` | `0` (no window) | `3600` (1h) |

The pre-drain ceiling is the tighter of the two because that window keeps every listener **accepting new connections** while readiness already reports not-ready; it exists to bridge a load balancer's endpoint-withdrawal latency, which is at most a few health-check intervals.

## Configuration

```bash
# Seconds to wait for in-flight connections to drain (default: 30)
# Set to 0 to skip draining (immediate shutdown)
FERRUM_SHUTDOWN_DRAIN_SECONDS=30

# Seconds every listener (proxy AND admin) keeps accepting after the signal,
# while readiness already reports ready:false / 503 (default: 0 = disabled).
# Listener-serving modes only (database, file, cp, dp, mesh); injector,
# node_agent, and migrate ignore it.
FERRUM_SHUTDOWN_PREDRAIN_SECONDS=0

# Shared observability shutdown budget in milliseconds (default: 2000)
FERRUM_LOG_SHUTDOWN_DRAIN_TIMEOUT_MS=2000
```

### Worst-case budget (defaults)

With `FERRUM_SHUTDOWN_DRAIN_SECONDS=30` and the binary defaults above:

| Phase | Budget |
|---|---|
| In-flight drain (HTTP/3 listener drain and close + global drain, one shared budget) | 30s |
| Transport pool tail | 6s |
| Background tasks | 5s |
| Audit flush (every mode) | 30s (`clamp(30, 5, 60)`) |
| Observability delivery | 2s |
| Recommended finalizer slack (also covers the ≤250ms force-close settle in step 7) | 5s |
| **Total** | **78s** |

## Deployment Recommendations

### Kubernetes

Kubernetes removes a terminating pod from its Service endpoints *concurrently with* stopping it. The deletion has to reach the EndpointSlice controller and then every node's kube-proxy, so for a short period kube-proxy is still steering **new** connections at a pod that has already been told to stop. `terminationGracePeriodSeconds` does not delay the accept-loop close by a single millisecond — it only bounds how long the pod may take once SIGTERM has been sent.

The mitigation is a `preStop` hook, which Kubernetes runs **before** SIGTERM. Kubernetes 1.29+ ships a native `SleepAction` (GA in 1.30) that needs no shell and therefore works on the distroless image.

The grace period must cover the WHOLE sequence — `preStop` included, because Kubernetes starts that clock at pod deletion:

```
terminationGracePeriodSeconds >= preStop + preDrain + drain
  + 6   # transport pool tail
  + 5   # background tasks
  + clamp(drain, 5, 60)   # audit flush (every mode)
  + 2   # observability delivery (default)
  + 5   # finalizer slack
```

With the default 30s drain the post-SIGTERM budget is **78s**, and the chart's default 30s `preStop` brings the minimum to **108s**. The Ferrum gateway and mesh Helm charts default to **110s** and validate this at render time:

```yaml
spec:
  # preStop sleep + the full post-SIGTERM budget must fit inside the grace
  # period: Kubernetes starts this clock at pod deletion, preStop included.
  terminationGracePeriodSeconds: 110
  containers:
    - name: ferrum-edge
      lifecycle:
        preStop:
          sleep:
            seconds: 30
      env:
        - name: FERRUM_SHUTDOWN_DRAIN_SECONDS
          value: "30"
      readinessProbe:
        exec:
          command: ["/app/ferrum-edge", "health"]
        periodSeconds: 10
        failureThreshold: 3
      livenessProbe:
        exec:
          command: ["/app/ferrum-edge", "health", "--live"]
```

The readiness probe is drain-aware: `ferrum-edge health` exits non-zero as soon as termination begins, because `/health` reports `{"status": "draining", "ready": false}` with HTTP 503. Point liveness at `/live` (`--live`) rather than `/health`, which turns 503 at the signal. `/live` stays 200 only until the admin listener closes at the shutdown broadcast (immediately, unless `FERRUM_SHUTDOWN_PREDRAIN_SECONDS` delays it); during the rest of the drain a liveness probe that still runs fails with connection refused. Do not count on `/live` answering for the whole `FERRUM_SHUTDOWN_DRAIN_SECONDS`.

On clusters older than 1.29 there is no `SleepAction`. Use `FERRUM_SHUTDOWN_PREDRAIN_SECONDS` instead: it holds the accept loops (proxy and admin) open *after* SIGTERM while readiness already reports not-ready, so kubelet's `failureThreshold x periodSeconds` removal path completes before any connection is refused. Set it to at least `failureThreshold x periodSeconds` and add it to the grace period.

The Ferrum gateway and mesh Helm charts wire all of this from per-workload `shutdownPreStopSeconds`, `shutdownPreDrainSeconds`, `shutdownDrainSeconds`, and `probes.readiness.failureThreshold`, and fail `helm template` when the grace period cannot cover the sum. On Kubernetes older than 1.29, `ferrum-mesh` refuses a non-zero SleepAction `preStop` (except the unversioned `helm template` 1.20.0 sentinel) and tells operators to set `shutdownPreStopSeconds=0` and raise `shutdownPreDrainSeconds`.

### Load Balancer Integration

Preferred sequence, when the orchestrator can drive it:

1. Remove the gateway from the load balancer's target group
2. Wait for the LB to stop sending traffic (typically 1-2 health check intervals)
3. Send SIGTERM to the gateway
4. The gateway drains existing connections for up to `FERRUM_SHUTDOWN_DRAIN_SECONDS`

When the LB is health-check driven and cannot be told to withdraw the target first — which is the normal case, and always the case under Kubernetes — set `FERRUM_SHUTDOWN_PREDRAIN_SECONDS` to at least two health-check intervals. During that window the listeners keep accepting while `/health` already returns 503, so the LB observes the failure and withdraws the target before anything is refused. Without it, `/health` stops answering the moment the listeners close and the LB withdraws the target on a *connection refusal* it has already been serving traffic into.

### Rolling Deploys

The drain period protects **in-flight** requests. It says nothing about **new**
connection admission, which is what a rolling deploy actually races: between the
moment an instance is told to stop and the moment the load balancer stops
steering at it, every new connection lands on a closing accept loop.

For rolling deploys that do not refuse connections:
- Run multiple gateway instances behind a load balancer
- Deploy one instance at a time, and keep the old instance accepting until the
  balancer has withdrawn it — a `preStop` sleep on Kubernetes, or
  `FERRUM_SHUTDOWN_PREDRAIN_SECONDS` elsewhere
- Size that window against the balancer's endpoint-removal latency, not against
  the drain period
- The drain period then ensures no in-flight request is dropped during the
  switchover

With neither window configured, a rolling upgrade refuses new connections for as
long as the balancer's removal takes — on Kubernetes that is up to
`failureThreshold x periodSeconds` of readiness probing.

## Interaction with Overload Manager

During the drain phase, the overload manager's `draining` flag is set, which causes `Connection: close` on all responses. This is independent of the overload manager's `disable_keepalive` action (which is pressure-triggered). Both flags produce the same `Connection: close` behavior — they are OR'd together.

During the drain phase, authenticated `GET /overload` detail reports `draining: true`. Unauthenticated callers still receive only `{"level": ...}` and must not be used for drain-state alerting.
