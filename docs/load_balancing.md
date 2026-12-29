# Load Balancing

Ferrum Edge provides built-in load balancing to distribute traffic across multiple backend targets. This feature allows you to define **upstreams** — groups of backend servers — and attach them to proxy routes for automatic traffic distribution, health checking, and failover.

## Table of Contents

- [Overview](#overview)
- [Quick Start](#quick-start)
- [Upstreams](#upstreams)
- [Targets](#targets)
- [Subset Routing](#subset-routing)
- [Load Balancing Algorithms](#load-balancing-algorithms)
  - [Round Robin](#round-robin)
  - [Weighted Round Robin](#weighted-round-robin)
  - [Least Connections](#least-connections)
  - [Least Latency](#least-latency)
  - [Consistent Hashing](#consistent-hashing)
  - [Random](#random)
  - [Passthrough](#passthrough)
- [Health Checks](#health-checks)
  - [Active Health Checks](#active-health-checks)
  - [Passive Health Checks](#passive-health-checks)
  - [Combined Health Checks](#combined-health-checks)
  - [Fallback When All Unhealthy](#fallback-when-all-unhealthy)
- [Client Observability Headers](#client-observability-headers)
- [Retry Logic](#retry-logic)
- [Circuit Breaker](#circuit-breaker)
- [Configuration Reference](#configuration-reference)
- [Examples](#examples)

## Overview

The load balancing architecture consists of:

1. **Upstreams** — Named groups of backend targets with a load balancing algorithm.
2. **Targets** — Individual backend servers within an upstream, each with a host, port, optional weight, and optional path override. Stored internally as `Arc<UpstreamTarget>` so that per-request target selection is a cheap pointer bump (~5ns atomic increment) instead of cloning the full struct.
3. **Health Checks** — Active (periodic probes) and passive (response monitoring) checks that automatically exclude unhealthy targets.
4. **Retry Logic** — Automatic retries to alternative targets when a request fails.
5. **Circuit Breaker** — Prevents cascading failures by temporarily stopping requests to failing backends.

Load balancers are rebuilt atomically on configuration changes (file reload via SIGHUP, database polling, or control plane push) — no requests are dropped during reconfiguration. `TargetSelection.target` is `Arc<UpstreamTarget>`, so callers access fields via auto-deref without cloning.

### Runtime State Across Rebuilds

An upstream whose configuration did not change keeps its balancer instance, and with it every counter and the targets that service discovery last published for it, whatever else the reload changes. An upstream that is rebuilt gets a new balancer. That happens when service discovery publishes a changed target set, when the upstream is modified, or on a full rebuild. The new balancer still keeps the **live per-target state** of every target that survives the change:

- the active-connection count (`least_connections`, and the per-target connection metrics),
- the latency EWMA and its sample count (`least_latency`).

A target is the same target when it has the same `host:port` in the same namespace-qualified upstream. Two entries of one upstream that share a `host:port` (the same endpoint under different Services, subsets, or port-policy lanes) share one count. The same endpoint listed in two different upstreams has separate state in each.

The new balancer shares these counters with the old one; nothing is copied. An open connection holds its target's counter directly, not the balancer, so when it closes it decrements the counter the new balancer reads. For example, if target `A` holds 1,000 long-lived WebSocket sessions and a scale-up adds target `C`, `A` still shows 1,000 connections and new connections go to the idle targets. A known-slow target also keeps its EWMA, so the upstream does not go back to round-robin warm-up.

Because a rebuild does not reset a surviving target's count, every proxy path (HTTP/1.1, HTTP/2, gRPC, WebSocket, every HTTP/3 path, TCP, and UDP) releases its connection count through one RAII guard that ends the count exactly once on every exit, including early returns, cancellation, and panics.

**`least_latency` does not re-warm on scale events.** After a service-discovery update, only newly added targets are explored. Once all healthy targets are warmed, selection is pure lowest-EWMA, and a target that gets no traffic records no passive samples. A target whose EWMA was inflated by a past slow period, and that has no health transitions, therefore keeps receiving no traffic until it is removed from the set or recovers through a health check (recovery reseeds its EWMA; see [Recovery](#least-latency)). There is no time-based EWMA decay or exploration for warmed targets. Configure **active health checks** on `least_latency` upstreams to avoid this: every successful probe records its round-trip time into the target's EWMA, so a target that receives no traffic still tracks its real latency.

Round-robin counters, weighted round-robin schedules, and consistent-hash rings are rebuilt from the new target set. A removed target's state is dropped with the old balancer, so state does not grow over time. If the target is added again later, it starts clean: zero connections and no latency samples. Connections that were opened to it before it was removed close against their old, detached counter and never change the count of the re-added target. Counts saturate at zero and never go negative.

### DNS Integration

Upstream target hostnames are automatically resolved through the gateway's [central DNS cache](dns_resolver.md). This means:

- **Startup warmup**: All upstream target hostnames are pre-resolved alongside proxy backend hostnames before the gateway accepts traffic — no cold-cache DNS lookups on the first request. After DNS warmup, [connection pool warmup](connection_pooling.md#connection-pool-warmup) pre-establishes backend connections to each upstream target for HTTP-family pools.
- **Hot-path efficiency**: DNS lookups almost never block the request path, because startup warmup, proactive background refresh, and stale-while-revalidate serve the vast majority of resolutions from the in-memory cache. All HTTP clients use a custom `DnsCacheResolver` that transparently routes lookups through the cache. The exception is a cold, evicted, or fully expired hostname — one past both the caller's effective TTL and its stale window: that caller performs a synchronous foreground lookup and awaits it rather than being served from cache. See [Stale-While-Revalidate](dns_resolver.md#stale-while-revalidate).
- **Background refresh**: DNS entries for upstream targets are proactively refreshed at a configurable TTL threshold (default 90%, tunable via `FERRUM_DNS_REFRESH_THRESHOLD_PERCENT`), just like proxy backend hostnames.

## Quick Start

Add an `upstreams` section to your configuration and reference it from a proxy via `upstream_id`:

```yaml
proxies:
  - id: "my-api"
    listen_path: "/api"
    backend_scheme: http
    backend_host: "10.0.1.1"
    backend_port: 8080
    strip_listen_path: true
    upstream_id: "api-servers"  # links to the upstream below

upstreams:
  - id: "api-servers"
    name: "API Server Pool"
    algorithm: round_robin
    targets:
      - host: "10.0.1.1"
        port: 8080
      - host: "10.0.1.2"
        port: 8080
      - host: "10.0.1.3"
        port: 8080
```

When `upstream_id` is set on a proxy, the gateway selects a target from the upstream instead of using `backend_host`/`backend_port` directly. A proxy whose `upstream_id` names no upstream in its namespace is rejected at config load and by the Admin API. The proxy's own `backend_host`/`backend_port` are never dialed: when the upstream has no target to select (for example a service-discovery upstream whose registry returned an empty set, whose discovered targets were withdrawn by `stale_policy: withdraw`, or whose discovery has not succeeded yet), HTTP, HTTP/2, WebSocket and HTTP/3 requests and mesh HBONE CONNECT tunnels are refused with `503` (`{"error":"Service unavailable (no upstream target available)"}`, log phase `no_upstream_target`), as TCP and UDP stream proxies already refuse the connection. gRPC and gRPC-Web calls get the same refusal as `grpc-status: 14` (`UNAVAILABLE`) with HTTP status 200. The refusal reaches no backend, so it charges neither passive health nor the circuit breaker. HTTP/3 CONNECT-UDP selects no target and answers `403`, because the upstream then lists no [destination to admit](http3.md#routing-policy-and-destination-admission).

## Upstreams

An upstream defines a group of backend targets with load balancing configuration.

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `id` | string | Yes | — | Unique identifier for the upstream |
| `name` | string | No | — | Human-readable name |
| `targets` | array | Yes | — | List of backend targets |
| `algorithm` | string | No | `round_robin` | Load balancing algorithm |
| `hash_on` | string | No | `ip` | Hash key source for consistent hashing: `ip`, `header:<name>`, or `cookie:<name>` |
| `hash_on_cookie_config` | object | No | — | Cookie attributes for `cookie:<name>` sticky sessions (see [Consistent Hashing](#consistent-hashing)) |
| `health_checks` | object | No | — | Health check configuration |
| `subsets` | array | No | — | Named target subsets selected by a proxy's `upstream_subset` |

## Targets

Each target represents a single backend server within an upstream.

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `host` | string | Yes | — | Backend server hostname or IP |
| `port` | integer | Yes | — | Backend server port |
| `weight` | integer | No | `1` | Relative weight for weighted algorithms |
| `tags` | object | No | `{}` | Key-value metadata tags |
| `path` | string | No | — | Path prefix that overrides the proxy's `backend_path` when this target is selected |

### Weight

The `weight` field controls how much traffic a target receives relative to others in weighted algorithms. In the example below, where the two targets are the whole eligible set on a stable `weighted_round_robin` schedule, the `weight: 5` target receives five of every six picks over the long run; short runs vary (see [Weighted Round Robin](#weighted-round-robin)). Ratios are not guaranteed in every mix: when the schedule's period would exceed 8192 entries it is apportioned, so very small weights beside very large ones can round to the same share. Among endpoint algorithms `weighted_round_robin` and `consistent_hashing` use weights (see [Consistent Hashing](#consistent-hashing) for how weights size the hash ring). Locality distribution reads weights too, before the endpoint algorithm runs, and can leave out a target whose apportioned share rounds to zero, even with `round_robin`.

```yaml
targets:
  - host: "10.0.1.1"
    port: 8080
    weight: 5    # long-run reference share: 5/6 of picks
  - host: "10.0.1.2"
    port: 8080
    weight: 1    # long-run reference share: 1/6 of picks
```

### Path

The optional `path` field on a target overrides the proxy's `backend_path` when that target is selected by the load balancer. This allows different targets within the same upstream to serve different backend path prefixes.

```yaml
upstreams:
  - id: "versioned-api"
    algorithm: weighted_round_robin
    targets:
      - host: "10.0.1.1"
        port: 8080
        path: "/v2/api"    # requests to this target use /v2/api as the path prefix
        weight: 9
      - host: "10.0.1.2"
        port: 8080
        path: "/v1/api"    # requests to this target use /v1/api as the path prefix
        weight: 1
```

When `path` is not set on a target, the proxy's `backend_path` is used as the path prefix (or no prefix if `backend_path` is also unset). When `path` is set, it fully replaces `backend_path` — the two are not concatenated.

## Subset Routing

Upstreams can define named `subsets` for Istio DestinationRule-style routing. A proxy selects a subset with `upstream_subset`; the referenced name must exist on the proxy's `upstream_id`, and the gateway rejects invalid references during config/admin validation.

Subset matching is exact label matching: a target belongs to a subset when its `tags` contain every key/value pair from the subset's `labels`. Subsets can optionally override the parent upstream's load-balancing algorithm with `traffic_policy.load_balancer_algorithm`, and subset-scoped consistent hashing can set `traffic_policy.hash_on` using the same `ip`, `header:<name>`, or `cookie:<name>` syntax as upstream-level `hash_on`. Subset picks never use the parent upstream's weighted round-robin state or consistent-hash ring. A subset-only pick, or a port-plus-subset pick that inherits the subset's consistent hashing, uses the subset's ring; when a `port_overrides` entry explicitly sets consistent hashing, a port-plus-subset pick uses the port's ring instead, filtered to the subset's eligible members. Sibling subsets can still share WRR state through a port override: on a port whose `port_overrides` entry explicitly sets weighted round robin, every subset's port pick uses the port's WRR state, so two subsets whose eligible targets match advance the same counters (see the sharing rules under [Weighted Round Robin](#weighted-round-robin)).

If the selected subset has no healthy targets, selection fails **within** the subset: the load balancer stays in the configured subset and returns no target, and the parent upstream is not consulted or substituted. Unknown subset names never silently fall through to the full upstream. A passive ejection does not necessarily eliminate a member — an effective ejection cap can keep a passively-marked member eligible inside the subset.

The subset also bounds [CONNECT-UDP](http3.md#routing-policy-and-destination-admission) tunnels, where the client names the target: a route with `upstream_subset` admits only targets of that subset. An open tunnel ends when its target [leaves the pool](http3.md#when-a-destination-is-withdrawn).

```yaml
proxies:
  - id: "reviews-canary"
    listen_path: "/reviews"
    upstream_id: "reviews"
    upstream_subset: "v2"

upstreams:
  - id: "reviews"
    algorithm: round_robin
    targets:
      - host: "reviews-v1.default.svc"
        port: 8080
        tags: {version: "v1"}
      - host: "reviews-v2.default.svc"
        port: 8080
        tags: {version: "v2"}
    subsets:
      - name: "v2"
        labels: {version: "v2"}
        traffic_policy:
          load_balancer_algorithm: consistent_hashing
          hash_on: "header:x-session"
```

## Load Balancing Algorithms

### Round Robin

**Algorithm:** `round_robin` (default)

Rotates requests in sequential order across the final candidate list for the pick, ignoring weight. That list is normally the healthy targets after any narrowing that runs first (locality preference can leave only the closest targets, and a locality-distribute pick rotates inside its chosen bucket), but it can include unhealthy targets: when no target eligible for an initial pick passes health filtering, the selector falls back to those targets, still applying locality preference first, so it can rotate over only the closest unhealthy targets; and strict locality can keep unhealthy local candidates when only remote ones pass health checks. The list is drawn from the targets the pick is scoped to: the upstream's, a port override's, a subset's members, or for a pick with both a port override and a subset the port's targets that belong to the subset (for destination-aware UDP, without literal addresses of the other family). Only upstream and port-override picks use the all-unhealthy fallback (strict locality can still keep an unhealthy local target in any of these scopes, subsets included, while a remote one in the same scope is healthy); see [Fallback When All Unhealthy](#fallback-when-all-unhealthy) for the exact rule and the subset and retry exceptions. While that list stays the same, its targets' shares approach equality over the long run under the ticket-sharing conditions in the concurrency model below; short runs vary, as the example shows.

**Concurrency model:** Parent, port-override, and locality-distribute selection counters reuse the same 16 cache-line-padded per-thread shards as WRR (`wrr_counter_shard`). Each worker thread advances the shard assigned to it, so small healthy sets do not bounce a single shared cache line on every pick; shards are assigned to threads in turn, so with more than 16 threads several threads share a shard. Shards are initialized with distinct golden-ratio phase offsets (same stride family as non-zero WRR schedules) which reduces how often a synchronized first wave lands on one RR target, random seed, or distribute bucket; with few targets, several shards can still start on the same target. Workers do not share one global interleaving; each shard's tickets are themselves a full round-robin (or random / warm-up RR) walk, so long-run ratios stay even when every ticket on a shard is used by the same round-robin rotation over the same ordered candidate list. Which tickets any one thread gets depends on how it interleaves with other threads on the same shard. Any other pick that takes a ticket from the same counter with a different algorithm or a different ordered candidate list can skew the parent's share even over the long run: for example a retry that excludes the target already tried, or a subset pick that uses `random` or warms up `least_latency`.

```yaml
upstreams:
  - id: "my-upstream"
    algorithm: round_robin
    targets:
      - host: "10.0.1.1"
        port: 8080
      - host: "10.0.1.2"
        port: 8080
      - host: "10.0.1.3"
        port: 8080
```

With 3 healthy targets, when every ticket on these counters is a round-robin pick over the same three targets, picks approach one third per target over the long run (retries and other picks that share the counters can change this; see the concurrency model above). A short run can differ from the proportional reference: for 30 requests, 10 per target is that reference, and a result such as 11/10/9 is normal. Requests can be handled by different worker threads, which may advance different counter shards, and shards start their walks at different positions (see the concurrency model above), so a short run can end partway through one or more shard walks. This applies even to sequential requests on one keep-alive connection, because the worker thread that handles a request can change between requests. How far a short run deviates depends on how its picks land on shards and on any other traffic that advances the same counters, so one client's own sample can be skewed much further.

**Best for:** Homogeneous backends with equal capacity.

### Weighted Round Robin

**Algorithm:** `weighted_round_robin`

Uses the smooth weighted round-robin algorithm (the same algorithm used by NGINX) to distribute traffic proportionally based on target weights. It spreads each target's picks through the cycle of the cached order rather than grouping them, but runs of consecutive picks of the heavier target still occur within a period, across a period boundary, and across concurrent workers (see the example below).

```yaml
upstreams:
  - id: "my-upstream"
    algorithm: weighted_round_robin
    targets:
      - host: "large-server.example.com"
        port: 8080
        weight: 5
      - host: "small-server.example.com"
        port: 8080
        weight: 1
```

With weights 5:1, when both targets stay healthy and every pick's final candidate set is this pair (no locality bucket or preference separates them, so the lane walks one stable schedule), `large-server` gets five out of every six picks over the long run. If locality puts the two targets in different buckets, the bucket is chosen first and each target is then the only candidate in its bucket, so the locality distribution, not this 5:1 schedule, sets the split. For 60 requests, 50 and 10 is the proportional reference, and a result such as 51/9 is normal, because each worker shard walks the weighted order independently from its own position (see the concurrency model below). As with round robin, one client's own sample can be skewed further by other traffic on the same counters. Picks made through a subset or port override use the effective algorithm and eligible targets of that pick. Depending on configuration they can share schedule counters with other picks or keep their own, so this example does not describe their share.

Smooth WRR spreads each target's picks through the period of its cached order rather than grouping them, while still allowing runs of consecutive picks of the heavier target within a period, at its boundary, and across shards. With weights 5:1 (large server listed first), one period of the order is `L, L, L, S, L, L`, which each shard repeats: it starts with three consecutive large-server picks, the last two join the next period's first three into a run of five, and the small server gets every sixth pick of a shard. The interleaving shows with weights 3:2 (`A` listed first): one period is `A, B, A, B, A`, rather than the burst `A, A, A, B, B`.

**Concurrency model:** Each WRR lane (parent upstream, subset, or port override) caches precomputed smooth-WRR orders for a bounded number of healthy sets, and steady-state picks are lock-free (an `ArcSwap` slot scan plus sharded atomic counters). Each worker shard walks the same order, so uncapped periods match configured weights, but workers intentionally do **not** share one global interleaving. A cache miss, contended publish, or schedule whose construction would exceed the work budget falls back to an allocation-free weighted lottery (or all-zero round-robin) over eligible targets; that fallback preserves reachability and unhealthy/excluded-target safety but not exact smooth interleaving. Exact periods up to 8192 entries are retained; larger periods are apportioned into 8192 entries that keep every positive-weight target, so extreme schedules approximate rather than exactly match configured ratios.

Subset and port WRR state is kept apart from the parent lane. Port and subset picks can share one another's WRR state: with an explicit WRR port override, port-only and port-plus-subset picks use the port's state (and advance the same counters when their eligible targets match), while with an inherited port algorithm a port-plus-subset pick uses the subset's state.

**Best for:** Backends with unequal capacity (e.g., different hardware, different resources).

### Least Connections

**Algorithm:** `least_connections`

Routes each request to the target with the fewest active connections. Connection counts are tracked per target and updated atomically as connections open and close. A target's count survives service-discovery updates and upstream changes as long as the target stays in the set (see [Runtime State Across Rebuilds](#runtime-state-across-rebuilds)).

```yaml
upstreams:
  - id: "my-upstream"
    algorithm: least_connections
    targets:
      - host: "10.0.1.1"
        port: 8080
      - host: "10.0.1.2"
        port: 8080
```

**Best for:** Long-lived connections or backends with variable response times.

#### Stream-family proxies (TCP / UDP / DTLS)

`least_connections` is fully accounted on the stream family. A `tcp` / `tcps`
connection holds the balancer's active-connection guard from backend selection
until the relay ends (including across connect-phase retry rotation, which moves
the count to the new target rather than leaving a residue on the abandoned one),
and a `udp` / `dtls` session holds it for the session lifetime, releasing it on
idle expiry, authorization-lifetime expiry, and listener shutdown.

One consequence of the strict lowest-index tie-break: a cold upstream whose
connections are opened and closed strictly one at a time sees every target at
zero active connections at selection time, so it keeps starting from the first
healthy target. Concurrent or long-lived connections — the workload this
algorithm exists for — distribute normally.

`least_latency` on stream proxies is fed by active health-check probe RTT and,
on TCP, by the backend connect RTT (a failed dial records the same synthetic
penalty sample the HTTP path uses). Connect RTT is a **passive** sample and
follows the same precedence rule as HTTP TTFB: when active health-check probes
are running for the upstream, their controlled RTTs win and passive samples are
not recorded. UDP/DTLS has no per-request round-trip
sample, so per-port DestinationRule `LEAST_LATENCY` overrides remain refused on
stream proxies with an explicit `UnsupportedStreamPolicy` error rather than
degrading silently. Per-port `LEAST_CONN` overrides are supported.

### Least Latency

**Algorithm:** `least_latency`

Routes each request to the target with the lowest observed response latency, using an Exponentially Weighted Moving Average (EWMA) to smooth out noise and adapt to changing conditions. This algorithm automatically discovers which backend is "closest" (lowest round-trip time) and sends the majority of traffic there, while keeping other targets as fallbacks.

```yaml
upstreams:
  - id: "my-upstream"
    algorithm: least_latency
    targets:
      - host: "us-east.backend.internal"
        port: 8080
      - host: "us-west.backend.internal"
        port: 8080
      - host: "eu-west.backend.internal"
        port: 8080
```

**How it works:**

1. **Warm-up phase**: When the upstream is first loaded, the algorithm uses round-robin to distribute traffic evenly across all healthy targets. A config reload or service-discovery update does not restart warm-up: targets that stay in the set keep their EWMA and sample count (see [Runtime State Across Rebuilds](#runtime-state-across-rebuilds)), and only newly added targets start unsampled, as late joiners (step 4). Each healthy target must accumulate at least 5 latency samples before latency-based selection begins for that target. Successful responses record real TTFB/probe RTT; **failed dispatches** (connection errors and 5xx, when passive latency recording is active) also count toward the warm-up threshold using a synthetic high-latency penalty sample so a target that fails every request exits warm-up instead of remaining permanently preferred. If a target is unhealthy at startup, warm-up proceeds with the healthy targets only — the unhealthy target does not block the algorithm from advancing.

2. **Steady-state**: After warm-up, each request is routed to the target with the lowest EWMA latency. The EWMA is updated after every successful backend response using the formula:

   ```
   ewma = 0.3 × new_sample + 0.7 × previous_ewma
   ```

   The smoothing factor (alpha = 0.3) means recent measurements account for ~30% of the average, providing a good balance between responsiveness to latency changes and stability against transient spikes.

3. **Latency sources**: Latency is measured from one of two sources, with active taking precedence:
   - **Active (health check probes)**: When active health checks are configured, the RTT of each successful probe is used as the latency signal. Active probes provide consistent, controlled measurements that reflect pure network round-trip time without variable application processing overhead. **When active health checks are configured, passive latency recording is disabled.**
   - **Passive (proxy traffic)**: When no active health checks are configured, time-to-first-byte (TTFB) from each proxied request is used instead. This requires no configuration but includes application processing time in the measurement.

   Successful, non-error responses record real TTFB. Connection errors, timeouts, and 5xx responses do not record real TTFB (they would skew the EWMA toward fast-failing backends) but **do** count as warm-up samples with a penalty latency so persistently failing targets cannot monopolize selection.

4. **Mixed warm-up / late joiners**: When some healthy targets are warmed and others are not (late joiners, or targets that have not yet reached 5 samples), the algorithm **bounds exploration** of sub-threshold targets to a fixed fraction of selections (round-robin among unwarmed peers) instead of giving every unsampled target an unconditional score better than every warmed peer. This preserves fair warm-up for healthy late joiners without pinning all traffic onto a never-sampled or persistently failing target. Once every healthy candidate is warmed, selection is pure lowest-EWMA.

5. **Recovery**: When a target recovers from unhealthy status (via active or passive health checks), its EWMA is reset to the current minimum across all healthy targets and its sample count is set to the warm-up threshold. This means the recovered target immediately participates in latency-based selection (with an optimistic starting point) rather than forcing the entire upstream back into round-robin warm-up mode — and rather than re-entering the biased unsampled state. As real latency samples arrive, the EWMA converges to the target's true latency. The same seeding applies to passive timer recovery and active-probe recovery.

**Example: multi-region with automatic proximity routing**

```yaml
upstreams:
  - id: "global-api"
    algorithm: least_latency
    targets:
      - host: "api-us-east.internal"
        port: 8080
      - host: "api-us-west.internal"
        port: 8080
      - host: "api-eu.internal"
        port: 8080
    health_checks:
      active:
        http_path: "/health"
        interval_seconds: 5
        unhealthy_threshold: 3
      passive:
        unhealthy_status_codes: [500, 502, 503]
        unhealthy_threshold: 3
        unhealthy_window_seconds: 30
```

In this setup, a gateway deployed in `us-east` will naturally route most traffic to `api-us-east.internal` (lowest latency), with `us-west` and `eu` as fallbacks. If `us-east` becomes slow or unhealthy, traffic automatically shifts to the next-lowest-latency target.

**Best for:** Multi-region deployments, backends with heterogeneous performance, latency-sensitive APIs, and scenarios where you want automatic proximity-based routing without manual weight tuning.

### Consistent Hashing

**Algorithm:** `consistent_hashing`

Routes requests to a target determined by a hash of a configurable key. The same key always maps to the same target, providing session affinity without server-side session state.

Places weighted virtual nodes on a hash ring, so new keys are spread across targets in proportion to `weight`:

- The lowest positive weight on the ring gets 150 virtual nodes, and every other target gets `round(150 × weight / lowest_weight)`. With weights 9 and 1 (or 90 and 10) the ring holds 1350 and 150 points, and about 90% / 10% of keys land on each. When every target has the same weight, each target gets 150 points, the same ring as earlier releases.
- A target with weight 0 gets no ring points and receives no new keys while any positive-weight candidate for the pick is eligible. If every positive-weight candidate is unhealthy or excluded, keys spread over the remaining weight-0 candidates by unweighted rendezvous (HRW) hashing. If every target on the ring has weight 0, all targets get equal shares, as with weighted round robin. Configured targets (file, database, Admin API) must have a weight from 1 to 65535; weight 0 reaches the balancer only from discovery sources that publish it, such as Istio `ServiceEntry` / `WorkloadEntry` endpoint weights. Gateway API drops zero-weight `backendRefs` before they become targets.
- A ring is capped at 16,384 points, or 150 points per positive-weight target if that is larger. When the proportional size would exceed the cap (ratios beyond about 100:1, such as 65535:1), every positive-weight target keeps one point and the rest of the cap is apportioned by weight, so such ratios are approximate. The lightest targets then hold only a few points each, so the split among them is coarse while the heavy targets are unhealthy or excluded.
- For an upstream discovered from DNS SRV records with several priority tiers, weights are compared only within a tier: each RFC 2782 priority tier is sized on its own, together with the unprioritized (static) targets that stay eligible beside it, so a heavy standby tier does not shrink the serving tier's points. Unprioritized targets keep the point counts sized with the primary (lowest-numbered) tier.
- When a key's own point belongs to an ineligible target (unhealthy, excluded, outside the serving SRV tier, or outside the active locality group), selection continues clockwise to the next eligible target's point. After 128 ring positions without one, it falls back to weighted rendezvous (highest-random-weight) hashing over the eligible candidates, preserving both target weights and minimal remapping when eligible targets are added or removed. Either way the choice is deterministic for a given key and eligible set, and keys whose own target stays eligible never move.
- Targets that share one `host:port` (for example two `backendRefs` that resolve to the same endpoint through different Services) get distinct points, so each receives its own weighted share.
- Each target's points are fixed positions, so a weight change only adds or removes that target's own extra points: keys whose point survives keep their target. Changing the lowest weight rescales every other target's point count, which can move more keys than the change in shares alone.

Subset rings and per-port rings are weighted over their own targets. A key's share is a statistical property of many keys: a small number of distinct clients (for example, a few client IPs with `hash_on: ip`) can land far from the configured ratio. Weight only steers keys that are not already pinned: a `cookie:<name>` session whose cookie names a target stays on it after that target's weight changes, including to `0` (see [Cookie-based (sticky sessions)](#cookie-based-sticky-sessions)).

#### Hash Key Sources

The `hash_on` field controls what value is used as the hash key. Header and
cookie names must use ASCII HTTP token syntax; whitespace, control bytes, and
separators such as `;`, `=`, and `:` are rejected at config admission.

| `hash_on` value | Description | Cookie injection |
|---|---|---|
| `ip` (default) | Hash on the client IP address | No |
| `header:<name>` | Hash on the value of a request header (e.g., `header:x-user-id`) | No |
| `cookie:<name>` | Hash on the value of a request cookie (e.g., `cookie:session`) | Yes — `Set-Cookie` is injected when the cookie is absent |

When the specified header or cookie is not present in the request, the gateway falls back to the client IP.

#### IP-based (default)

```yaml
upstreams:
  - id: "my-upstream"
    algorithm: consistent_hashing
    hash_on: "ip"
    targets:
      - host: "10.0.1.1"
        port: 8080
      - host: "10.0.1.2"
        port: 8080
```

#### Header-based

Route based on an arbitrary request header — useful for tenant-aware routing or gRPC metadata:

```yaml
upstreams:
  - id: "tenant-pool"
    algorithm: consistent_hashing
    hash_on: "header:x-tenant-id"
    targets:
      - host: "10.0.1.1"
        port: 8080
      - host: "10.0.1.2"
        port: 8080
```

#### Cookie-based (sticky sessions)

When `hash_on` is `cookie:<name>`, the gateway establishes sticky sessions automatically:

1. **First request** (no cookie): The gateway selects a target using the client IP as a fallback key, then injects a `Set-Cookie` response header carrying an **opaque token bound to the target that served that response**. The token is an HMAC-SHA-256 authentication tag over the namespace-qualified upstream identity and the selected target's **sticky identity** (below), so predictable route and endpoint metadata cannot be used to forge a backend binding. The key is process-local and survives config reloads. After a process restart, or when a request reaches another replica, an old token is treated as stale and the client is transparently re-pinned through ordinary selection.
2. **Subsequent requests** (cookie present): The token is resolved through a per-upstream binding index that is materialized at config reload, returning the client to that **exact** target — not merely to a deterministic one.
3. **Fallback**: a cookie value that is malformed, oversized, scoped to another upstream (Gateway API materializes one route-scoped upstream per persistent route rule, so a token cannot steer across routes, Services, namespaces, or policies), stale after the backend was removed, outside the selected subset/port lane, or currently unhealthy is treated as **no session**: the request falls through to ordinary load-balanced selection and a fresh, correctly bound cookie is issued on the response. Health, subset, port, TLS, authorization, retry, and connection-limit semantics are never bypassed.
4. **Selected-port policy precedence**: the binding is resolved before the target is known, so it is validated against the initial dispatch port's lane. If the resolved target's own `dispatch_policy_port()` lane is a *different* policy lane whose effective algorithm is not consistent hashing, or whose `hash_on` names a different cookie, the binding **fails closed** to ordinary selection and reissue — a token can never reach past the per-port policy that governs the endpoint it names.
5. **Retry rotation**: an honored binding is normally not re-issued. But retry may rotate off the bound backend after selection already decided, and rotation does not necessarily eject the failed endpoint. Whenever the backend that actually served the response is not the one the request was bound to, the response carries a **fresh cookie for the serving backend**, so the next request does not go back to the endpoint that just failed. Gateway-synthesized rejections that dialed no backend (mesh-transport or egress screens on a rotated candidate) issue no cookie at all. This holds on HTTP/1.1 and HTTP/2, direct gRPC, WebSocket (including HTTP/2 extended CONNECT), native HTTP/3, the HTTP/3→HTTP and HTTP/3→gRPC cross-protocol bridges, and HTTP/3 WebSocket.

If the configured cryptographic provider cannot initialize the process-local authentication key, Ferrum fails closed for persistence: it builds no token bindings and emits no sticky `Set-Cookie`, while requests continue through ordinary load-balanced selection. The gateway emits one fixed `sticky_session_auth_disabled` diagnostic without key material or client-controlled values.

##### Sticky target identity

One route Upstream can legitimately contain the same network endpoint more than once — Gateway API fans several `backendRefs` into a single rule, so two entries can share a pod IP and dial port while naming **different Services**, **different declared Service ports** (and therefore different per-port policy lanes), or different subset labels. The binding must not collapse those, so the digest covers every stable target field that can change routing, policy, authorization, TLS selection, or target meaning:

| Field | Why it is part of the identity |
|-------|-------------------------------|
| `host`, `port` | The dial destination |
| declared Service port (internal `service_port_policy_key`) | Selects the per-port policy lane — its algorithm, `hash_on`, passive-health policy and TLS overlay — and records which Service port owns the target |
| `tags` | Subset membership (`subsets[].labels`), Service identity, and mesh provenance / HBONE dial facts |
| `locality` | Locality-LB tier and cross-cluster provenance |
| `path` | Per-target override of the proxy's `backend_path` |

`weight` is deliberately **not** part of the identity: it only sizes a target's share of *unbound* selections, so two entries differing solely in weight are interchangeable for an already-pinned session — and including it would make an ordinary canary weight shift invalidate every outstanding session cookie on the route. Transient health, ejection, and counter state are excluded so routine runtime state changes do not invalidate bindings within the serving process.

The encoding is canonical — tags are sorted by key, variable-length fields are length-prefixed, and optional fields carry a presence marker — so it never depends on map iteration order and no rearrangement of two fields can produce the same digest. Two targets that are identical in *all* of the above fields share one binding, which is safe because dispatching to either is indistinguishable. Digests are materialized when the balancer is built (config reload / service-discovery update), not per request.

##### Wildcard-hosted targets: configured identity vs. dial target

A target may be configured with a wildcard host (`*.example.com`) — mesh egress wildcard `ServiceEntry`s with `DNS`/`NONE` resolution are the common case. Such a target is **dialed** through a per-request copy whose host is the concrete request authority that matched the route, because connection, DNS resolution, SNI, and pool keying all need the real name. That per-request copy is a *dial target*, not an identity: it exists for one request and is not an entry the balancer was built from.

Session persistence is expressed in the **configured** selection identity. A response served through a wildcard target's dial copy mints the cookie for the configured `*.example.com` entry, so a returning client resolves that entry through the binding index and the request is re-concretized for its own dial. (Minting from the dial copy instead would emit a token that is not an index key at all: the client would miss on every return and be issued a new cookie forever, with no stickiness.)

Retry selection uses the same configured-vs-dial distinction for HTTP/H3. After a failed attempt the shared retry helper reconciles the just-tried dial clone back to its configured identity for exclusion (full routing/policy field set, not merely `host:port`), selects the next configured candidate, and re-concretizes it with the same validated inbound authority before returning — so callers receive a dial-ready target and never attempt DNS/SNI/pool use of a literal `*.example.com`. Missing or non-matching authority fails closed (no retry) rather than inventing a host. This mapping is independent of whether the upstream mints sticky cookies. TCP/stream connect-retry is separate: it never retained the selected `UpstreamTarget`, so it excludes by effective `(host, dial port, policy lane)` and drops every configured entry on that lane.

The mapping back to the configured entry matches the served target's host against configured wildcard patterns and requires **every other identity field above to be equal**, so two `backendRefs` sharing a wildcard suffix but naming different Services, policy lanes, subsets, localities, or path overrides keep separate bindings. A concrete configured entry always wins over a wildcard that also matches it, and a request authority that matches no configured wildcard is never handed another target's binding. Upstreams with no wildcard target — that is, nearly all of them — skip this entirely on the ordinary path.

```yaml
upstreams:
  - id: "session-pool"
    algorithm: consistent_hashing
    hash_on: "cookie:srv"
    hash_on_cookie_config:
      path: "/"
      ttl_seconds: 3600
      http_only: true
      secure: true
      same_site: "Lax"
    targets:
      - host: "app-1.internal"
        port: 8080
      - host: "app-2.internal"
        port: 8080
```

##### `hash_on_cookie_config` fields

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `path` | string | `"/"` | Cookie `Path` attribute; must start with `/` and cannot contain control bytes or `;` |
| `ttl_seconds` | integer | `3600` | Cookie `Max-Age` in seconds (1 hour default). Ignored when `session_cookie` is true |
| `session_cookie` | boolean | `false` | Omit `Max-Age` so the cookie is a browser session cookie (Gateway API `lifetimeType: Session`) |
| `domain` | string | — | Optional ASCII domain name (an optional leading dot is accepted) |
| `http_only` | boolean | `true` | Set the `HttpOnly` flag |
| `secure` | boolean | `false` | Set the `Secure` flag |
| `same_site` | string | — | `SameSite` attribute: `Strict`, `Lax`, or `None` |

If `hash_on_cookie_config` is omitted, sensible defaults are used (path `/`, 1 hour TTL, `HttpOnly` enabled).

The sticky session cookie is injected on HTTP, gRPC, and WebSocket (101 Upgrade) responses. For gRPC this covers both the buffered response path and the fully-streaming fast path (a server-streaming RPC with no response-body-buffering plugin), where the cookie is written into the initial HEADERS frame before it is committed.

When a target is removed or added, only a fraction of *unbound* keys are remapped — this minimizes cache invalidation across backends. Sessions already bound to a surviving target keep their exact target; sessions bound to the removed target re-select and are re-issued a cookie.

**Best for:** Session affinity, caching backends, stateful applications, multi-tenant routing.

### Random

**Algorithm:** `random`

Selects a target pseudo-randomly for each request using a counter-based hash. Provides statistical uniformity over large request volumes without requiring any state.

```yaml
upstreams:
  - id: "my-upstream"
    algorithm: random
    targets:
      - host: "10.0.1.1"
        port: 8080
      - host: "10.0.1.2"
        port: 8080
```

**Best for:** Simple use cases where no specific distribution pattern is needed.

### Passthrough

**Algorithm:** `passthrough`

Dials the request's captured original destination instead of load balancing, mirroring Istio's `loadBalancer.simple=PASSTHROUGH`. This is only meaningful on the **service-mesh capture data path**, where the original destination is captured via `SO_ORIGINAL_DST` (TCP REDIRECT). When the captured destination matches a target in the upstream's pool, that target is dialed directly (bypassing the load balancer); the selected target still respects active and passive health, so an ejected original-destination target falls back to round-robin among healthy targets. When no original destination is available (any non-mesh / non-captured path, including HTTP/3) or it matches no pool target, selection falls back to round-robin (with a warning).

```yaml
upstreams:
  - id: "my-upstream"
    algorithm: passthrough
    targets:
      - host: "10.0.1.1"
        port: 8080
      - host: "10.0.1.2"
        port: 8080
```

**Best for:** Mesh upstreams whose clients address concrete pod IPs and expect the proxy to preserve that destination. Outside the mesh capture path it behaves as `round_robin`. See [mesh DestinationRule translation](mesh.md) for the Istio `PASSTHROUGH` mapping.

## Health Checks

Health checks automatically detect and exclude unhealthy targets so traffic is only routed to healthy backends. Ferrum Edge supports both active and passive health checks, which can be used independently or together.

### Active Health Checks

Active health checks periodically send HTTP probes to each target and track consecutive successes/failures against configurable thresholds.

```yaml
upstreams:
  - id: "my-upstream"
    algorithm: round_robin
    targets:
      - host: "10.0.1.1"
        port: 8080
      - host: "10.0.1.2"
        port: 8080
    health_checks:
      active:
        http_path: "/health"
        interval_seconds: 10
        timeout_ms: 5000
        healthy_threshold: 3
        unhealthy_threshold: 3
        healthy_status_codes: [200, 302]
        use_tls: false
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `http_path` | string | `/health` | HTTP path for health probe requests |
| `interval_seconds` | integer | `10` | Seconds between health check probes |
| `timeout_ms` | integer | `5000` | Per-probe timeout in milliseconds |
| `healthy_threshold` | integer | `3` | Consecutive successes before marking healthy |
| `unhealthy_threshold` | integer | `3` | Consecutive failures before marking unhealthy |
| `healthy_status_codes` | array | `[200, 302]` | HTTP status codes considered healthy |
| `use_tls` | boolean | `false` | Use HTTPS for health probe requests instead of HTTP |
| `probe_type` | string | `http` | Probe kind: `http` (GET `http_path`, check status), `tcp` (a successful connect is healthy), `udp` (send `udp_probe_payload`; any reply within the timeout is healthy), or `grpc` (`grpc.health.v1.Health/Check`) |
| `udp_probe_payload` | string | — | Hex-encoded payload for `udp` probes |
| `grpc_service_name` | string | — | Service name for `grpc` probes; empty checks overall server health |

**How it works:**

1. A background task is spawned for each target in the upstream.
2. Every `interval_seconds`, the task probes the target. For the default `http` probe that is an HTTP GET to `http://<host>:<port><http_path>` (or `https://` when `use_tls: true`).
3. For `http` probes, a response status code in `healthy_status_codes` counts as a success.
4. After `unhealthy_threshold` consecutive failures (bad status code, timeout, or connection error), the target is marked **unhealthy** and excluded from load balancing.
5. After `healthy_threshold` consecutive successes, the target is marked **healthy** again and re-included.

**Connection pooling:** Active health check probes share a single HTTP client configured with the gateway's global connection pool settings (keep-alive, idle timeout, HTTP/2, TCP keep-alive). This means health check connections behave like regular proxy traffic and benefit from connection reuse. The verdict and least-latency sample come from the response headers. The probe then drains up to 64 KiB of response body in the background for at most 1 second (further capped by the remaining probe timeout) so the connection can return to the idle pool. A larger, stalled, or failing body is abandoned without changing the verdict or delaying the next probe.

**TLS:** Health probes **verify** the backend certificate by default; skipping TLS verification is an explicit opt-out (`backend_tls_verify_server_cert: false` or the global `FERRUM_TLS_NO_VERIFY`), never the default. HTTPS probes build a real trust store from the upstream's CA (`backend_tls_server_ca_cert_path`), falling back to the global `FERRUM_TLS_CA_BUNDLE_PATH`, then the system/webpki roots, and verify the chain and server identity. A self-signed or private certificate is therefore accepted only when the configured trust store trusts it (for example, by adding the backend's CA to the probe's CA bundle), or when the operator explicitly disables verification — not merely because the certificate is self-signed. Deployments with internal or private CAs should add them to the probe trust store rather than relying on no-verify. HTTPS and TLS gRPC probes read their TLS material (trust store, client identity, CRL snapshot) once when the upstream's probes are spawned — at startup and whenever a reload or service-discovery change restarts them — and reuse it for every tick and resolved address. Rotated probe material therefore takes effect on the next probe restart for both probe types. A gRPC probe whose TLS client cannot be built logs one error and reports every probe unhealthy without dialing.

### Passive Health Checks

Full configuration reloads and incremental updates preserve passive ejections
and accumulated failure history for endpoints still in the live, merged
static-plus-discovery target set. Passive health and circuit-breaker cleanup
resolve that set from the same load-balancer snapshot, rather than treating the
authored static seed as the discovery result. Discovery retirement removes the
withdrawn endpoints' state; an installed empty target set is authoritative and
is also pruned. This does not re-admit endpoints that remain ejected or change
the configured recovery policy.

Passive health checks monitor the HTTP response status codes from actual proxied requests. No additional probe traffic is generated.

Every backend attempt counts, including a failed attempt that the proxy's `retry` policy absorbs by retrying on another target: the client sees the retried response, but the target that failed is still charged (and, with `least_latency` and no active checks, takes the failure penalty). A failed attempt is reported once, whether or not a retry follows it.

```yaml
upstreams:
  - id: "my-upstream"
    algorithm: round_robin
    targets:
      - host: "10.0.1.1"
        port: 8080
      - host: "10.0.1.2"
        port: 8080
    health_checks:
      passive:
        unhealthy_status_codes: [500, 502, 503, 504]
        unhealthy_threshold: 3
        unhealthy_window_seconds: 30
        healthy_after_seconds: 30
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `unhealthy_status_codes` | array | `[500, 502, 503, 504]` | Status codes that count as failures |
| `unhealthy_threshold` | integer | `3` | Windowed failures, or consecutive failures when `consecutive_error_mode=true`, required to mark unhealthy |
| `unhealthy_window_seconds` | integer | `30` | Time window for windowed failure counting; not consulted in consecutive mode |
| `healthy_after_seconds` | integer | `30` | Seconds before an unhealthy target is automatically restored (0 to disable) |
| `max_ejection_percent` | integer/null | `null` | Maximum percentage of targets that may remain passively ejected; uses Envoy's integer prospective-ejection gate, which can permit zero ejections in a small pool; null is uncapped |
| `min_health_percent` | integer/null | `null` | Minimum percentage of targets (0–100) that must remain healthy for passive outlier detection to stay active (`0` or `null` disables). Evaluated priority-aware: if a healthy SRV or locality failover tier still satisfies the floor, traffic fails over instead of panic-readmitting failed primaries |
| `consecutive_error_mode` | boolean | `false` | Evaluate `unhealthy_threshold` against a consecutive failure streak; one success resets it |
| `consecutive_5xx_ejection_disabled` | boolean | `false` | Disable the 5xx detector (Istio `consecutive5xxErrors: 0` sentinel), leaving gateway and split local-origin detectors independent |
| `consecutive_gateway_errors` | integer/null | `null` | Consecutive gateway errors (`502`, `503`, `504`, plus connection errors when `split_external_local_origin_errors=false`) before ejection (`0` or `null` disables; max `16777215`) |
| `consecutive_local_origin_failures` | integer/null | `null` | Consecutive locally originated connection errors before ejection when `split_external_local_origin_errors=true` (`0` or `null` disables; max `16777215`) |
| `split_external_local_origin_errors` | boolean | `false` | Track locally originated connection errors exclusively in `consecutive_local_origin_failures` instead of counting them in the external 5xx/gateway buckets |

The `passive` object rejects unknown keys, so a misspelled field fails
validation instead of being ignored. By default (`split_external_local_origin_errors=false`),
HTTP status failures and connection errors share the external 5xx (and optional
gateway-error) buckets; enabling `split_external_local_origin_errors=true`
isolates connection errors into `consecutive_local_origin_failures`.

**How it works:**

1. After each proxied request, the response status code is reported to the health checker.
2. Unless `consecutive_5xx_ejection_disabled=true`, a failure is recorded when
   **either** condition is true:
   - The status code is in `unhealthy_status_codes` (e.g., backend returned 500)
   - The request was a **connection error** — TCP connection refused, read timeout, DNS resolution failure, or TLS handshake error. These always count as failures regardless of `unhealthy_status_codes`.
3. In the default windowed mode, old failures outside
   `unhealthy_window_seconds` are cleaned up. With
   `consecutive_error_mode=true`, the timestamp ring is not touched; the
   consecutive streak resets to zero on one success.
4. The target is marked **unhealthy** when the active mode's count reaches
   `unhealthy_threshold`. If `max_ejection_percent` is set, selection keeps
   a prospective next ejection only when
   `(currently_ejected + 1) × 100 / total_targets <= max_ejection_percent`
   (integer division), and re-admits the earliest excess ejections first.
   Active-health failures are never re-admitted by this passive cap.
5. Recovery happens via two mechanisms:
   - **Automatic recovery timer**: After `healthy_after_seconds`, the target is automatically restored to the rotation with a clean slate — similar to a circuit breaker's half-open state. If it immediately fails again, passive checks will re-mark it unhealthy. The recovery deadline is captured on the **ejection entry itself** from the **effective** passive policy that caused the ejection (per-port override, then subset overlay, then upstream). That deadline is honored across config reloads, applies only to the owning proxy's map (two proxies sharing one `host:port` keep independent cooldowns), and covers targets introduced only through service discovery — not merely the static `upstream.targets` list at timer spawn.
   - **On-success recovery**: When the owning proxy reports a passive-health success for the target and the passive checker accepts it, that proxy's passive mark is removed immediately (for example after a request through the all-unhealthy fallback path). An active-health mark is separate: it keeps the target out of the healthy rotation until active probes recover it. HTTP-family responses are reported, including WebSocket upgrades on the HTTP/1.1, HTTP/2 and HTTP/3 frontends (a failed or refused upgrade is a failure, a completed one a success and a `least_latency` sample); UDP session setup and relayed replies are not, so an existing passive mark stays in place when UDP traffic to the target succeeds. A mark recorded before a reload that switched the passive mode (windowed to consecutive) may not be cleared by a success under the new mode.

> **Connection errors vs. status codes:** Connection-level failures (TCP refused, timeout, DNS failure) are **always** counted as passive health check failures, even if you customize `unhealthy_status_codes`. You don't need to add 502 to your list to catch connection failures — they are handled separately.

> **Why `healthy_after_seconds` matters:** A passive ejection recorded while the timer is `0` has no recovery deadline (a deadline already recorded stays in effect after a reload to `0`). While that record stands, its passive mark is removed only when the owning proxy reports a passive-health success for it and the passive checker accepts it (an active-health mark, if any, is recovered separately by probes). A later ejection that replaces the record under a nonzero timer, for example consecutive-mode failures reaching the threshold after a reload from windowed mode, carries a deadline of its own, and the timer can then restore the target without a success. HTTP-family responses are reported; UDP session setup and relayed replies are not, so successful UDP traffic leaves the mark in place. The success can come from a request already in flight when the target was ejected, or from new traffic that still reaches it — for example through the all-unhealthy fallback, the passive ejection cap, or strict locality keeping an unhealthy local target. A mark recorded before a reload that switched the passive mode (windowed to consecutive) may not be cleared by a success under the new mode. While healthy targets cover every pick, a target whose record has no deadline normally receives no new traffic and stays ejected. The automatic recovery timer prevents this "stuck unhealthy" scenario.

**Trade-offs vs. active checks:**

| | Active | Passive |
|---|---|---|
| Extra network traffic | Yes (probes) | No |
| Detects failures before user impact | Yes | No (requires user traffic) |
| Can detect connectivity issues | Yes | Only for in-flight requests |
| Works with no traffic | Yes | No |

### Combined Health Checks

You can enable both active and passive health checks simultaneously for the most robust health monitoring:

```yaml
health_checks:
  active:
    http_path: "/health"
    interval_seconds: 5
    unhealthy_threshold: 3
    healthy_threshold: 2
  passive:
    unhealthy_status_codes: [500, 502, 503]
    unhealthy_threshold: 3
    unhealthy_window_seconds: 30
```

Active and passive checks keep **independent state**, and target selection excludes a target when it is unhealthy in **either** layer:

- **Active** state is shared per upstream (`upstream_id::host:port`): when a probe marks a target unhealthy, every proxy using that upstream sees it as unavailable.
- **Passive** state is isolated per proxy (`proxy_id` → its own `host:port` map): a failure observed through one proxy's requests affects only that proxy's selection.

Each layer is marked and recovered independently — a probe result never clears a proxy's passive ejection, and a successful proxied response never clears the active mark:

- **Active layer**: probes mark a target unhealthy after `unhealthy_threshold` consecutive failures, and recover it after `healthy_threshold` consecutive probe successes. Both act only on the active (upstream-wide) state.
- **Passive layer (marking)**: passive failures mark the calling proxy's target unhealthy.
- **Passive layer (on-success recovery)**: a passive-health success that the calling proxy reports for the target, and that the passive checker accepts, removes only that proxy's passive mark. HTTP-family responses are reported; UDP sessions are not, so successful UDP traffic leaves the mark in place, and a mark recorded before a windowed-to-consecutive mode reload may survive the success (see the note above).
- **Passive layer (timer)**: the passive recovery timer (`healthy_after_seconds`) scans only passive ejections; it does not touch active marks.

> **Best practice:** When using passive-only health checks, always keep `healthy_after_seconds` enabled (the default is 30s). With combined checks, active probes recover the *active* layer — they do not replace a disabled passive timer, and they do not clear a proxy's passive ejection. An ejection recorded while `healthy_after_seconds` was `0` has no recovery deadline. Such a target normally receives no new traffic while other eligible targets are healthy, so on-success recovery rarely fires. Its passive mark is removed when the passive checker accepts a reported success for it (see the note above for which traffic reports one; an active mark still needs probe recovery), for example a request already in flight when it was ejected, or new traffic that still reaches it: the passive ejection cap re-admits it (`max_ejection_percent` re-admits the earliest excess ejections first, without clearing the mark), the all-unhealthy fallback selects it, or strict locality keeps it as an unhealthy local target while a remote target is healthy.

### Fallback When All Unhealthy

If a pick has eligible targets but none of them is left after health filtering, the load balancer **falls back to routing to those targets** rather than returning errors. A pick with no eligible targets at all selects nothing, and the request is refused (see above). Health filtering already includes the passive ejection cap: targets that `max_ejection_percent` re-admits stay in normal rotation, so every target can carry a passive unhealthy mark without fallback starting. Fallback keeps the gateway serving traffic in degraded conditions, because some targets may still be partially functional. A fallback request that the owning proxy reports as a passive-health success (HTTP-family responses are reported; successful UDP traffic leaves the mark in place) can clear only that proxy's passive ejection of the target; a target that active health checks marked unhealthy stays out of the healthy rotation until an active probe recovers it (the two layers are independent, see above).

The eligible targets depend on the pick:

- **Upstream:** all of the upstream's targets.
- **Port override:** the port's own targets. A port enters fallback when none of its targets is left after health filtering (including the passive ejection cap), even if targets on another port are healthy.
- **Destination-aware UDP:** the upstream's (or port's) targets whose literal IP address is in the destination's address family. A target configured by hostname stays eligible at this stage and its DNS answers are filtered by family later, when the session is set up. So an IPv4 pick can fall back to an unhealthy IPv4 target while an IPv6 target in the same upstream is healthy; an IPv4 pick whose upstream has only literal IPv6 targets has no eligible targets and selects nothing; and a healthy hostname target keeps an IPv4 pick out of fallback even if it resolves only to IPv6 addresses (if that hostname is selected, the session then fails the DNS family check).

Fallback still applies locality preference first, so with locality-aware routing it can rotate over only the closest unhealthy targets rather than all of them.

For subset routing, if the selected subset has no healthy targets, selection fails **within** the subset: the load balancer returns no target and the request is not dispatched through the parent upstream. The all-unhealthy degraded fallback does not apply to a per-subset outage. Unknown subset names are still rejected at config/admin validation — they never silently fall through to the full upstream.

A retry selection removes the immediately preceding attempt from its ordinary candidate pool — its target identity, or for TCP connect retries every target sharing its host, dial port and policy lane (see [Retry Logic](#retry-logic)) — so with two targets, retries can alternate between them. HTTP/3 retries also drop candidates the transport cannot use. A retry never uses the all-unhealthy fallback: when nothing is left in that pool after health filtering, it finds no alternative target. Strict locality decides from the transport-eligible pool before the previous-attempt exclusion, so it can reselect the previous target, healthy or not, as the only local target while a healthy remote target remains.

The `X-Gateway-Upstream-Status: degraded` response header lets clients and monitoring systems detect degraded routing. When present, it means the request's initial target selection used the all-unhealthy fallback, or strict locality kept an unhealthy local target while a remote target was healthy. It reflects that initial selection: it stays on the response when a retry was served by another target, and it can accompany a successful response. It is added by the ordinary HTTP response path (HTTP/1.1, HTTP/2 and HTTP/3); responses built elsewhere, such as buffered native gRPC responses, WebSocket upgrades, and gateway-local refusals after selection (for example an open circuit breaker), can omit it, and stream (TCP/UDP) proxying has no response headers to carry it. See [Client Observability Headers](#client-observability-headers) for details.

## Client Observability Headers

When proxying to upstream targets, the gateway adds response headers that help clients and ops teams distinguish between different failure modes. `X-Gateway-Error` is normally set only on 5xx error responses (see the exception below). `X-Gateway-Upstream-Status: degraded`, where the response path adds it, reflects a degraded initial target selection whatever the final status, so it can appear on a successful response.

### `X-Gateway-Error`

Set on 5xx responses to categorize the failure. This is the **stable
client-facing contract** — a closed set of nine `&'static str` tokens.
Access-log `error_class` and `ferrum_requests_total{error_class}` use the
**granular** `ErrorClass::as_str` spelling when a class exists
(`dns_lookup_error`, `connection_refused`, `tls_error`, …) plus six
gateway-authored tokens when there is no `ErrorClass` (`circuit_breaker_open`,
`overload`, `config_stale`, `concurrency_limit`, `loop_detected`, and
`backend_error` for an unclassified backend 5xx). Map
each granular class to its header token in
[error_classification.md](error_classification.md#http-observability-vocabulary-x-gateway-error).
The header is normally omitted on 2xx/3xx/4xx. One exception: the header follows the original dispatch outcome, so when an `after_proxy` plugin replaces a connection-failure response with another status (for example a 4xx, but a 2xx or 3xx too), the original connection failure still classifies the response and the replacement can carry `connection_failure`.

| Value | Meaning |
|-------|---------|
| `connection_failure` | TCP connection refused, DNS resolution failure, TLS handshake error (`502`), connect timeout (`504`), or a pooled-transport (direct H2, native H3, HBONE, sidecar mTLS) DestinationRule `maxConnections` refusal before dialing (`503`) — the gateway could not reach the backend at all |
| `backend_timeout` | The backend dispatch attempt did not produce an answer before its deadline (504 Gateway Timeout). The attempt counts as dispatched once the gateway begins the send, which can include TCP/TLS connection setup, so this does not prove the backend accepted the connection or received the request |
| `backend_error` | The backend returned a 5xx error response (500, 502, 503, etc.) |
| `circuit_breaker_open` | The circuit breaker is open; the gateway returned 503 without contacting a backend |
| `overload` | Overload manager or drain `reject_new_requests`; the gateway returned 503 without contacting a backend |
| `config_stale` | Data-plane stale-config fence; the gateway returned 503 without contacting a backend |
| `concurrency_limit` | `adaptive_concurrency` admission shed; the gateway returned 503 without contacting a backend |
| `request_timeout` | A matched route rule's total request deadline expired before any backend held the request (client upload, gateway-local phases, admission, or retry backoff); the gateway returned 504 |
| `loop_detected` | The request already crossed `FERRUM_MAX_PROXY_HOPS` Ferrum gateway hops (`X-Ferrum-Hops`), so the gateway returned 508 Loop Detected before routing; usually a route whose upstream resolves back to the gateway. Only the refusing hop writes this token: an outer Ferrum hop that relays the `508` labels it `backend_error`, so a client at the far end of a loop sees `508` with `backend_error`. See [Proxy hop limit](routing.md#proxy-hop-limit) |

`request_timeout` is distinct from `backend_timeout`: no backend saw the
request, so on-call should not look for it in backend logs.

`circuit_breaker_open`, `overload`, `config_stale`, and `concurrency_limit` are
distinct from `backend_error`. Those 503s never reached a backend, so reusing
`backend_error` would make alert rules unable to tell a local shed from a
backend that actually returned 5xx. HTTP/1.1, HTTP/2, HTTP/3 (native and
H3→HTTP cross-protocol), and HBONE all emit the same vocabulary on HTTP-family
JSON 5xx. gRPC H1/H2 UNAVAILABLE trailers-only siblings of the overload and
stale-config fences are unchanged (they do not carry `X-Gateway-Error`).

### `X-Gateway-Upstream-Status`

| Value | Meaning |
|-------|---------|
| `degraded` | When present: the initial target selection picked a target marked unhealthy, either because none of the pick's eligible targets (the upstream's, or a port override's) was left after health filtering and the all-unhealthy fallback was used, or because strict locality kept an unhealthy local target while a remote target was healthy. The header stays when a retry is served by another target, and can accompany a successful response. Some response paths do not add it (see [Fallback When All Unhealthy](#fallback-when-all-unhealthy)). The selected target may still be failing |

HTTP/3 responses carry `X-Gateway-Upstream-Status: degraded` under the same
condition. With `FERRUM_ADD_VIA_HEADER=true`, HTTP/3 responses append the
configured Via pseudonym using the backend hop's protocol (`1.1`, `2.0`, or
`3.0`), including cross-protocol bridges and buffered responses. Existing Via
hops are retained. Buffered mesh responses report `1.1`, like H1/H2, when their
retained body has no wire version metadata.

Both headers are gateway-owned. On every protocol and dispatch path, the
gateway strips a backend-supplied copy (header or trailer) before it writes its
own value, so a backend cannot forge either one. They are not authenticated,
so trust them only on a response from a gateway you authenticated. See
[error_classification.md](error_classification.md#http-observability-vocabulary-x-gateway-error).

**Example: connection failure**
```
HTTP/1.1 502 Bad Gateway
X-Gateway-Error: connection_failure
```

**Example: backend timeout during degraded routing**
```
HTTP/1.1 504 Gateway Timeout
X-Gateway-Error: backend_timeout
X-Gateway-Upstream-Status: degraded
```

**Example: circuit breaker open**
```
HTTP/1.1 503 Service Unavailable
X-Gateway-Error: circuit_breaker_open
```

**Example: overload / drain reject**
```
HTTP/1.1 503 Service Unavailable
X-Gateway-Error: overload
```

**Example: stale configuration**
```
HTTP/1.1 503 Service Unavailable
X-Gateway-Error: config_stale
```

**Example: adaptive concurrency shed**
```
HTTP/1.1 503 Service Unavailable
X-Gateway-Error: concurrency_limit
```

**Example: route request deadline spent before any backend held the request**
```
HTTP/1.1 504 Gateway Timeout
X-Gateway-Error: request_timeout
```

**Example: successful response (no error headers)**
```
HTTP/1.1 200 OK
```

### Use Cases

- **Alerting**: Alert on `X-Gateway-Error: connection_failure` to detect backends that are completely down vs. backends that are slow (`backend_timeout`). Alert on `circuit_breaker_open` to detect a tripped breaker rather than a live backend 5xx (`backend_error`). Alert on `overload`, `config_stale`, and `concurrency_limit` to distinguish gateway-authored sheds from backend 503s. PromQL on `ferrum_requests_total{error_class}` uses the granular spelling (`dns_lookup_error` vs `connection_refused` vs `read_write_timeout`) plus the six gateway-authored tokens; it does **not** emit `connection_failure` or `backend_timeout`, and it emits `backend_error` only for a backend 5xx the gateway never classified.
- **Client-side retry**: Clients can decide whether to retry based on the error type — connection failures may resolve quickly, while backend errors suggest the service itself is unhealthy.
- **Dashboards**: Track `X-Gateway-Upstream-Status: degraded` to monitor when upstreams are operating in fallback mode.
- **Distinguishing gateway vs. backend issues**: A `backend_error` means the backend returned a 5xx — the issue is with the backend. A `connection_failure` means the gateway couldn't reach the backend — the issue may be network, DNS, or the backend process is down. A `circuit_breaker_open`, `overload`, `config_stale`, or `concurrency_limit` means the gateway short-circuited the request locally. A `request_timeout` means the route's total deadline ran out before any backend held the request.

## Retry Logic

When a request to a backend target fails, the retry system can automatically retry, preferring a **different** healthy target in the upstream. This provides automatic failover without client-side retry logic. Configuration fields, defaults, backoff strategies, and examples live in [Retry Logic](retry.md).

### Key Behaviors

- **Connection failures** (TCP refused, DNS, TLS, timeout) are retried for **all HTTP methods**; **status-code retries** are opt-in (`retryable_status_codes` is empty by default) and apply only to `retryable_methods` (`POST` and `PATCH` are excluded by default).
- **A backend `508 Loop Detected` is never retried**, even when listed in `retryable_status_codes`: it is the deterministic [proxy hop limit](routing.md#proxy-hop-limit) refusal of a downstream Ferrum gateway, and retrying it at every hop of a chain would amplify traffic geometrically.
- When combined with an upstream, retries **prefer a different healthy target**. HTTP/H3 exclusion uses the full configured routing/policy identity (`host`, `port`, declared Service port / policy lane, tags, locality, path) — not merely `host:port` — so two `backendRefs` that share a network endpoint but differ by Service, subset, or path stay distinct; wildcard-hosted targets are re-concretized with the request's validated authority (failing closed if it is missing or unmatched). When no healthy alternate exists, HTTP-family retries re-attempt the previously tried target.
- TCP/stream connect-retry uses a separate **endpoint-lane** exclude contract: every configured entry on the failed `(host, dial port, policy lane)` is dropped, and ambiguous same-lane identity siblings are not reselected.
- Retries apply to HTTP/1.1, HTTP/2, HTTP/3, gRPC, and WebSocket protocols. TCP stream proxies rotate to an alternate target only for connection-phase failures when `retry_on_connect_failure` is enabled; UDP stream proxies do not use retry logic.

## Circuit Breaker

The circuit breaker pattern prevents cascading failures by temporarily stopping requests to a backend that is experiencing high failure rates. When a proxy uses an upstream with multiple targets, each target gets its own independent circuit breaker — a failing target's breaker opens without affecting healthy targets in the same upstream group. For proxies without an upstream, see [Breaker keys](#breaker-keys).

```yaml
proxies:
  - id: "my-api"
    listen_path: "/api"
    backend_scheme: http
    backend_host: "10.0.1.1"
    backend_port: 8080
    upstream_id: "api-servers"
    circuit_breaker:
      failure_threshold: 5
      success_threshold: 3
      timeout_seconds: 30
      failure_status_codes: [500, 502, 503, 504]
      half_open_max_requests: 1
      trip_on_connection_errors: true
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `failure_threshold` | integer | `5` | Failures before opening the circuit |
| `success_threshold` | integer | `3` | Successes in half-open to close the circuit |
| `timeout_seconds` | integer | `30` | How long the circuit stays open before half-open. `cooldown_seconds` is accepted as an input alias and is never returned; supplying both spellings in one object is rejected. |
| `failure_status_codes` | array | `[500, 502, 503, 504]` | HTTP status codes from real backend responses that count as failures |
| `half_open_max_requests` | integer | `1` | Max concurrent requests in half-open state |
| `trip_on_connection_errors` | boolean | `true` | Whether connection-level errors trip the breaker independently of `failure_status_codes` |

**States:**

- **Closed** (normal) — Requests pass through. Responses with status codes in `failure_status_codes` increment the failure counter; connection-level errors also increment it when `trip_on_connection_errors` is enabled. All other responses reset the counter to zero. When the failure counter reaches `failure_threshold`, the circuit opens.
- **Open** — All requests immediately return `503 Service Unavailable` with `X-Gateway-Error: circuit_breaker_open` without contacting the backend. After `timeout_seconds`, the circuit transitions to Half-Open.
- **Half-Open** — The circuit allows up to `half_open_max_requests` concurrent probe requests. Successful responses count toward `success_threshold`; when reached, the circuit closes (recovered). Any probe failure immediately reopens the circuit. Only the cycle's own probes decide it: a request admitted while the circuit was still Closed that completes during Half-Open is dropped — its success does not count toward `success_threshold` and its failure does not reopen the circuit (issue #7030). A streaming probe whose slot is returned when response headers arrive still decides its cycle when its body completes.

The success and failure counters are tagged with the open cycle they count, and every increment checks that cycle in the same atomic step, so a completion that raced a reopen can never add a count to the next cycle (issue #7030).

**Probe-slot release:**

A half-open probe holds one of the `half_open_max_requests` slots for the whole
request. There is no timer out of Half-Open, so every admitted probe must return
its slot or the breaker stops admitting probes and keeps shedding traffic with
`503 circuit_breaker_open`. A slot is returned whenever the request reaches a
terminal outcome, including outcomes that are not backend results:

- **Gateway-side refusals** before any backend dial (plugin rejects, an oversized
  or timed-out request body, a connection or admission ceiling, a fail-closed
  mesh-transport refusal) return the slot **neutrally** — no success, no failure.
  A gateway refusal is not evidence about the backend, so it neither heals nor
  reopens the circuit.
- **A client that disconnects mid-probe** — including a WebSocket upgrade
  abandoned before the backend handshake completes — also returns the slot
  neutrally. The next probe is admitted normally once the client goes away.
- **Backend outcomes** (success, failure, connection error) settle the slot and
  move breaker health as described above.

HTTP/1.1, HTTP/2, WebSocket, gRPC, HTTP/3, the HBONE relay, UDP/DTLS session
setup, and TCP passthrough and terminating connections own their probe slots
through the shared `HalfOpenProbeGuard`. Dropping TCP or UDP/DTLS setup during
DNS resolution or backend connect/handshake, or returning early before a backend
outcome, releases the slot neutrally. A neutral release is bound to the
open-circuit cycle that admitted the probe: if the breaker has since reopened and
started a new HALF_OPEN cycle, the reopen already discarded the old slot, so the
late release is a no-op and cannot free a slot a newer probe holds.
TCP keeps the guard through relay completion
and rearms it on each retry admission; dropping the connection future also releases
an unsettled slot. UDP/DTLS still records success when backend setup completes,
and TCP still records its connection outcome at relay completion; the
guard does not change those boundaries. A TCP relay that ends on the idle window
or the half-close cap records a success, as HBONE does for the same tunnel; see
[TCP/UDP proxy → circuit breaker](tcp_udp_proxy.md).

**Failure detection:**

The circuit breaker counts failures from two independent sources:

1. **HTTP response status codes** — backend responses with a status code in `failure_status_codes` are counted as failures. These are real HTTP responses from the backend.
2. **Connection-level errors** — TCP connection refused, connection timeout, DNS resolution failure, and TLS handshake errors. These are controlled by `trip_on_connection_errors` (default: `true`) independently of `failure_status_codes`.

This separation means you can configure the breaker to trip on connection errors only, status code errors only, or both:

- **Both (default)**: `trip_on_connection_errors: true` with `failure_status_codes: [500, 502, 503, 504]`
- **Connection errors only**: `trip_on_connection_errors: true` with `failure_status_codes: []`
- **Status codes only**: `trip_on_connection_errors: false` with `failure_status_codes: [500, 503]`

**Cache bound (`FERRUM_CIRCUIT_BREAKER_CACHE_MAX_ENTRIES`):**

Breakers are cached by [key](#breaker-keys). Concurrent callers for the same key and config share one breaker instance. When the cache is at capacity, requests for **new** keys still proceed with a transient (uncached) breaker that does not retain state across requests and does not grow the map; entries already in the cache remain replaceable when their config changes.

Entries are reclaimed on config reload **and** on every service-discovery publication: when a discovery provider retires a target, the breakers for that target are released for every proxy routing to the discovered upstream, in the same pass that reclaims its health-check state. Pod/endpoint churn therefore does not accumulate dead entries between config changes.

A transient breaker never accumulates failures, so it can never open. `ferrum_circuit_breaker_cache_admission_refused_total` (see [Prometheus metrics](prometheus_metrics.md)) counts every request that was handed one; a non-zero and rising value means circuit breaking is silently degraded for newly seen keys and `FERRUM_CIRCUIT_BREAKER_CACHE_MAX_ENTRIES` should be raised.

### Breaker keys

Every breaker has one of two keys. Both start with the namespace, so equal proxy IDs in different namespaces never share a breaker.

- `namespace|proxy_id::host:port` is created when a proxy with an upstream dispatches to a target, and when an HTTP-family proxy (`backend_scheme` `http` or `https`, including its gRPC and WebSocket traffic) without an upstream dispatches to its backend (normally `backend_host:backend_port`).
- `namespace|proxy_id` is created only when a stream proxy (`tcp`, `tcps`, `udp`, `dtls`) without an upstream dispatches. A config reload keeps this entry until the proxy is deleted, so it can remain after the proxy gets an upstream.

## Configuration Reference

### Complete YAML Example

```yaml
version: "1"
proxies:
  - id: "api-proxy"
    listen_path: "/api"
    backend_scheme: http
    backend_host: "10.0.1.1"
    backend_port: 8080
    strip_listen_path: true
    upstream_id: "api-pool"
    retry:
      max_retries: 3
      retryable_status_codes: [502, 503, 504]
      retry_on_connect_failure: true
      backoff: !exponential
        base_ms: 100
        max_ms: 5000
    circuit_breaker:
      failure_threshold: 10
      success_threshold: 3
      timeout_seconds: 30
      failure_status_codes: [500, 502, 503, 504]
      trip_on_connection_errors: true

  - id: "static-proxy"
    listen_path: "/static"
    backend_scheme: http
    backend_host: "10.0.2.1"
    backend_port: 80
    strip_listen_path: true
    upstream_id: "static-pool"

upstreams:
  - id: "api-pool"
    name: "API Server Pool"
    algorithm: weighted_round_robin
    targets:
      - host: "10.0.1.1"
        port: 8080
        weight: 5
        tags:
          region: "us-east"
          tier: "primary"
      - host: "10.0.1.2"
        port: 8080
        weight: 3
        tags:
          region: "us-east"
          tier: "secondary"
      - host: "10.0.1.3"
        port: 8080
        weight: 1
        tags:
          region: "us-west"
          tier: "fallback"
    health_checks:
      active:
        http_path: "/healthz"
        interval_seconds: 5
        timeout_ms: 3000
        healthy_threshold: 2
        unhealthy_threshold: 3
        healthy_status_codes: [200]
      passive:
        unhealthy_status_codes: [500, 502, 503, 504]
        unhealthy_threshold: 5
        unhealthy_window_seconds: 60

  - id: "static-pool"
    name: "Static Content Servers"
    algorithm: round_robin
    targets:
      - host: "10.0.2.1"
        port: 80
      - host: "10.0.2.2"
        port: 80
    health_checks:
      active:
        http_path: "/health"
        interval_seconds: 10
        unhealthy_threshold: 3

consumers: []
plugin_configs: []
```

### Upstream Configuration via Config Reload

Upstream targets can be updated at runtime by modifying the configuration file and sending a `SIGHUP` signal to the gateway process (in file mode), or by updating the database (in database mode). The load balancer cache is rebuilt atomically on config changes — no requests are dropped.

```bash
# Update the config file with new targets
vim /etc/ferrum/config.yaml

# Reload configuration without restart
kill -HUP $(pidof ferrum-edge)
```

## Examples

### Blue-Green Deployment

Use weighted round robin to gradually shift traffic from old to new deployment:

```yaml
upstreams:
  - id: "app-pool"
    algorithm: weighted_round_robin
    targets:
      - host: "blue-server.internal"
        port: 8080
        weight: 9     # 90% of traffic
        tags:
          version: "v1.2.0"
      - host: "green-server.internal"
        port: 8080
        weight: 1     # 10% of traffic (canary)
        tags:
          version: "v1.3.0"
```

Gradually increase the green weight and decrease the blue weight as confidence grows.

### Session Affinity with Consistent Hashing

Route the same client to the same backend for session-based applications. Three approaches are available:

**IP-based** — simplest, no cookies, works behind a single NAT/proxy:

```yaml
upstreams:
  - id: "session-pool"
    algorithm: consistent_hashing
    hash_on: "ip"
    targets:
      - host: "app-1.internal"
        port: 8080
      - host: "app-2.internal"
        port: 8080
      - host: "app-3.internal"
        port: 8080
    health_checks:
      active:
        http_path: "/health"
        interval_seconds: 5
        unhealthy_threshold: 3
```

**Cookie-based** — true sticky sessions that survive NAT/proxy changes:

```yaml
upstreams:
  - id: "session-pool"
    algorithm: consistent_hashing
    hash_on: "cookie:srv"
    hash_on_cookie_config:
      path: "/"
      ttl_seconds: 7200
      http_only: true
      secure: true
      same_site: "Lax"
    targets:
      - host: "app-1.internal"
        port: 8080
      - host: "app-2.internal"
        port: 8080
      - host: "app-3.internal"
        port: 8080
    health_checks:
      active:
        http_path: "/health"
        interval_seconds: 5
        unhealthy_threshold: 3
```

**Header-based** — route by tenant, user ID, or any custom header:

```yaml
upstreams:
  - id: "tenant-pool"
    algorithm: consistent_hashing
    hash_on: "header:x-tenant-id"
    targets:
      - host: "app-1.internal"
        port: 8080
      - host: "app-2.internal"
        port: 8080
    health_checks:
      active:
        http_path: "/health"
        interval_seconds: 5
        unhealthy_threshold: 3
```

### High-Availability with Full Protection

Combine load balancing, health checks, retry, and circuit breaker for maximum resilience:

```yaml
proxies:
  - id: "critical-api"
    listen_path: "/critical"
    backend_scheme: http
    backend_host: "10.0.1.1"
    backend_port: 8080
    upstream_id: "critical-pool"
    retry:
      max_retries: 2
      retryable_status_codes: [502, 503]
      retry_on_connect_failure: true
      backoff: !exponential
        base_ms: 50
        max_ms: 1000
    circuit_breaker:
      failure_threshold: 10
      success_threshold: 3
      timeout_seconds: 15

upstreams:
  - id: "critical-pool"
    algorithm: least_connections
    targets:
      - host: "10.0.1.1"
        port: 8080
      - host: "10.0.1.2"
        port: 8080
      - host: "10.0.1.3"
        port: 8080
    health_checks:
      active:
        http_path: "/healthz"
        interval_seconds: 3
        timeout_ms: 2000
        healthy_threshold: 2
        unhealthy_threshold: 2
      passive:
        unhealthy_status_codes: [500, 502, 503]
        unhealthy_threshold: 3
        unhealthy_window_seconds: 30
```

### Multiple Upstream Groups

Route different paths to different server pools:

```yaml
proxies:
  - id: "api-v1"
    listen_path: "/api/v1"
    backend_scheme: http
    backend_host: "10.0.1.1"
    backend_port: 8080
    upstream_id: "api-v1-pool"

  - id: "api-v2"
    listen_path: "/api/v2"
    backend_scheme: http
    backend_host: "10.0.2.1"
    backend_port: 8080
    upstream_id: "api-v2-pool"

upstreams:
  - id: "api-v1-pool"
    algorithm: round_robin
    targets:
      - host: "10.0.1.1"
        port: 8080
      - host: "10.0.1.2"
        port: 8080

  - id: "api-v2-pool"
    algorithm: weighted_round_robin
    targets:
      - host: "10.0.2.1"
        port: 8080
        weight: 3
      - host: "10.0.2.2"
        port: 8080
        weight: 1
```
