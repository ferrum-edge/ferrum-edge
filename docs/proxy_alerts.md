# proxy_alerts plugin

Watches primary proxy traffic and dispatches notifications when configured rules breach their thresholds. Hooks into the `log()`, `on_stream_disconnect()`, and selected WebSocket disconnect lifecycle phases (priority `9250`, after every logging sink). Works across all protocols (HTTP/1.1, HTTP/2, HTTP/3, gRPC, WebSocket, TCP, UDP/DTLS). Shadow summaries emitted by `request_mirror` are ignored so mirror-target failures do not page the live proxy owner.

The channel layer (Slack, Microsoft Teams, Discord, PagerDuty, Opsgenie, generic Webhook, SMTP email) lives in [`docs/notifications.md`](notifications.md) and is reusable from any subsystem.

## When to use it

This plugin is a lightweight in-gateway alerting surface — useful when you want each proxy/team to be paged on its own anomalies without having to set up separate Alertmanager / Datadog monitors. It is **not** a substitute for a real metrics-based alerting platform; use `prometheus_metrics` + a dedicated alerting stack for everything else.

## Configuration

```jsonc
{
  "enabled": true,
  "default_cooldown_seconds": 300,
  "default_min_request_count": 50,
  "default_window_seconds": 60,
  "default_resolved_window_seconds": 300,
  "max_concurrent_dispatches": 8,
  "max_delivery_retries": 2,
  "delivery_retry_base_ms": 100,
  "delivery_retry_max_ms": 2000,

  "quiet_hours_utc": [
    { "from": "23:00", "to": "06:00", "weekdays": [0, 6] }
  ],

  "channels": {
    "ops_slack": {
      "type": "slack",
      "webhook_url": "https://hooks.slack.com/services/T/B/X",
      "channel_override": "#alerts-prod",
      "username": "ferrum-edge",
      "icon_emoji": ":rotating_light:"
    },
    "ops_teams":   { "type": "teams",   "webhook_url": "https://outlook.office.com/webhook/..." },
    "ops_discord": { "type": "discord", "webhook_url": "https://discord.com/api/webhooks/..." },
    "ops_pagerduty": {
      "type": "pagerduty",
      "routing_key_env": "FERRUM_PLUGIN_SECRET_PAGERDUTY_ROUTING_KEY",
      "region": "us"
    },
    "ops_opsgenie": {
      "type": "opsgenie",
      "api_key_env": "FERRUM_PLUGIN_SECRET_OPSGENIE_API_KEY",
      "region": "us",
      "tags": ["edge", "prod"]
    }
  },

  "rules": [
    {
      "name": "proxy_5xx_spike",
      "enabled": true,
      "type": "error_rate",
      "status_codes": [500, 501, 502, 503, 504],
      "window_seconds": 60,
      "threshold_percent": 5.0,
      "min_request_count": 100,
      "channels": ["ops_slack", "ops_pagerduty", "ops_opsgenie"],
      "cooldown_seconds": 300,
      "recovery": { "resolved_window_seconds": 300 },
      "severity": "high"
    }
  ]
}
```

See [docs/notifications.md](notifications.md#channel-json-schema) for the full per-channel field reference (including `*_env` secret-resolver forms).

Native `pagerduty` and `opsgenie` channels automatically correlate Trigger, reminders, and Resolve using the plugin's per-policy `incident_key` (sent as PagerDuty `dedup_key` and Opsgenie `alias`) and map Ferrum severities (`info`/`low`/`medium`/`high`/`critical`) onto each vendor's native severity/priority enum.

#### Custom webhook correlation example

If you forward alerts through a custom `webhook` channel instead of a native integration, pass `${incident_key}` as the receiver's correlation key (for example `"dedup_key":"${incident_key}"` for a PagerDuty-compatible relay) and inject credentials via `url_env` or `headers` (remember PagerDuty Events v2 only accepts `critical`/`error`/`warning`/`info` severities, not Ferrum's `high`/`medium`/`low`):

```jsonc
{
  "pagerduty_relay": {
    "type": "webhook",
    "url_env": "FERRUM_PLUGIN_SECRET_PAGERDUTY_RELAY_URL",
    "method": "POST",
    "headers": {
      "Content-Type": "application/json",
      "X-Relay-Token": "..."
    },
    "body_template": "{\"event_action\":\"${event_action}\",\"dedup_key\":\"${incident_key}\",\"payload\":{\"summary\":\"${rule_name}: ${reason}\",\"source\":\"${proxy_name}\",\"severity\":\"error\"}}"
  }
}
```

Without `dedup_key` (or Opsgenie `alias`), a Trigger opens an incident under a receiver-generated key the gateway never learns, and the later Resolve cannot close it.

Unknown properties are rejected at the top level and within quiet-hours, recovery, each selected rule variant, and each selected notification channel. The `channels` map stays open for arbitrary channel names, and generic webhook `headers` stay open for arbitrary header names.

The constructor is the admission source of truth. `ProxyAlertsConfig` in `openapi.yaml` encodes the closed objects, integer ranges (including the uint32 ceiling on `max_concurrent_dispatches`), nonempty URL / `*_env` strings, HTTP(S) URL shape with no userinfo, case-insensitive webhook methods, SMTP credential pairing, nonempty email templates, and ASCII addr-spec pattern. The following remain constructor-only because standard JSON Schema cannot express them:

- `delivery_retry_max_ms >= delivery_retry_base_ms`
- Balanced `${…}` template syntax (unbalanced `${` is rejected at construction)
- UTF-8 **byte** ceilings on email `subject_template` (1024) and `body_template` (65536); schema `maxLength` is a character ceiling for tooling and is not that byte bound
- Named `*_env` variables must be set and nonempty in the process environment at construction

### Top-level options

| Field | Default | Notes |
|-------|---------|-------|
| `enabled` | `true` | Master runtime switch. Must be a boolean when present; strings/null are rejected. |
| `default_cooldown_seconds` | `300` | Per-rule fallback if `cooldown_seconds` is omitted; must be in `[1, 86400]`. Applied per `(rule, proxy, channel)` so one proxy's incident does not suppress another proxy that shares a global/group rule, while each channel still throttles independently. |
| `default_min_request_count` | `50` | Per-rule fallback for `min_request_count` (used by `error_rate`, `latency_percentile`, and `grpc_status_rate`); must be at least `1`. Avoids noisy alerts from low-traffic windows. |
| `default_window_seconds` | `60` | Per-rule fallback for `window_seconds`; must be in `[5, 3600]`. |
| `default_resolved_window_seconds` | `300` | Per-rule fallback for `recovery.resolved_window_seconds`; must be in `[5, 86400]`. |
| `max_concurrent_dispatches` | `8` | Bounded-concurrency semaphore for outbound notifications (`1..=4294967295`). When exhausted, alerts are dropped with a `warn!` rather than queued. |
| `max_delivery_retries` | `2` | Re-attempts after the initial send for **transient** failures only (`0..=8`). Retries hold the dispatch permit and never enqueue extra work. |
| `delivery_retry_base_ms` | `100` | Initial jittered backoff between transient retries (`[10, 60000]`). |
| `delivery_retry_max_ms` | `2000` | Cap for exponential jittered backoff (`[10, 60000]`, must be `>= delivery_retry_base_ms`). |
| `quiet_hours_utc` | `[]` | Optional UTC time-of-day windows where `Trigger` alerts are suppressed (without consuming the cooldown). Omit the field for no quiet hours; `null` is rejected. `Resolve` events still fire so operators don't miss recovery during off hours. |

### Quiet hours

```json
"quiet_hours_utc": [
  { "from": "23:00", "to": "06:00", "weekdays": [0, 6] }
]
```

- `from` / `to` are `HH:MM` (UTC). `from > to` wraps past midnight. The end minute is exclusive, and `from == to` is a zero-length window that suppresses nothing (not a 24-hour window). For continuous all-day suppression, use two adjacent windows such as `"00:00"`→`"12:00"` and `"12:00"`→`"00:00"`.
- `weekdays` is `0..=6` with `0 = Sunday` … `6 = Saturday`. Empty/omitted = every day. For wrapped windows (`from > to`), the after-midnight segment belongs to the weekday on which the window started.

### Rule types

#### `error_rate`

```jsonc
{
  "name": "proxy_5xx_spike",
  "type": "error_rate",
  "status_codes": [500, 501, 502, 503, 504],
  "window_seconds": 60,
  "threshold_percent": 5.0,
  "min_request_count": 100,
  "channels": ["ops_slack"]
}
```

Fires when ≥ `threshold_percent` of the last `window_seconds` of HTTP requests had a status in `status_codes`, provided the window saw at least `min_request_count` requests. `threshold_percent` must be > 0 and ≤ 100. HTTP-only.

#### `status_code_count`

```jsonc
{
  "name": "auth_failures_spike",
  "type": "status_code_count",
  "status_codes": [401, 403],
  "window_seconds": 120,
  "threshold_count": 200,
  "channels": ["secops_teams"]
}
```

Fires when at least `threshold_count` requests with a status in `status_codes` occurred within `window_seconds`. HTTP-only. Useful for security signals (4xx auth-failure spikes). HTTP transport status stays independent of gRPC application outcome — use `grpc_status_count` / `grpc_status_rate` for terminal `grpc-status`.

#### `grpc_status_count`

```jsonc
{
  "name": "grpc_unavailable_burst",
  "type": "grpc_status_count",
  "grpc_statuses": [14, 13, "OTHER"],
  "window_seconds": 60,
  "threshold_count": 25,
  "channels": ["ops_slack"],
  "recovery": { "resolved_window_seconds": 300 },
  "severity": "high"
}
```

Fires when at least `threshold_count` completed gRPC transactions carried a terminal application status matching `grpc_statuses` within `window_seconds`. Entries are standard numeric codes `0..=16`, or the string `"OTHER"` for malformed / future out-of-range codes (the same bounded bucket used by StatsD/Prometheus). HTTP `response_status_code` is never consulted — an RPC that finishes HTTP 200 with `grpc-status: 14` counts as a match.

Evaluation runs from the terminal `log()` summary after buffered, trailers-only, and streamed bodies finish (including deferred trailer completion on H2/H3 native and bridge paths, plus gateway-generated gRPC rejections). Streaming RPCs therefore cannot trigger until the client-visible terminal status is known.

#### `grpc_status_rate`

```jsonc
{
  "name": "grpc_error_rate",
  "type": "grpc_status_rate",
  "grpc_statuses": [1, 2, 4, 8, 13, 14, 16, "OTHER"],
  "window_seconds": 60,
  "threshold_percent": 5.0,
  "min_request_count": 50,
  "channels": ["ops_slack"]
}
```

Fires when ≥ `threshold_percent` of gRPC transactions in the window matched `grpc_statuses`, provided the window saw at least `min_request_count` gRPC transactions. The denominator is gRPC-only (`TransactionSummary::grpc_status()` present); plain HTTP samples neither match nor dilute the rate, but still allow recovery/resolve observation against the existing window. Status `0` (OK) may be selected explicitly when operators want an inverted success-rate style signal.

#### `latency_percentile`

```jsonc
{
  "name": "p95_backend_latency",
  "type": "latency_percentile",
  "metric": "backend_total_ms",
  "percentile": 95,
  "threshold_ms": 1500,
  "window_seconds": 60,
  "min_request_count": 50,
  "channels": ["ops_slack"]
}
```

`metric` is one of:
- `backend_total_ms` — HTTP only; `latency_backend_total_ms` from the transaction summary
- `backend_ttfb_ms` — HTTP only
- `total_ms` — HTTP only
- `stream_duration_ms` — TCP/UDP/DTLS/WebSocket session summaries. Duration is measured on a monotonic clock, so it is unaffected by wall-clock corrections (the RFC 3339 connect/disconnect timestamps in logs are wall-clock values and may disagree with `duration_ms` after an NTP step).

Percentiles are estimated with fixed log-scale buckets (boundaries 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000, 60000, 120000, 300000 ms). The estimate is the upper bound of the bucket containing the percentile rank; the rule fires when that bound is strictly greater than `threshold_ms` and alert messages show that bound. A threshold set exactly on a boundary therefore never fires on samples in the bucket below it, while a threshold inside a bucket fires once the percentile lands in that bucket. Adequate for alerting; not a precise histogram. `threshold_ms` must be at most 300000 so only the overflow bucket can breach the largest finite threshold. Negative latency values (sentinel `-1.0` used during streaming responses) are ignored without clearing an already-breached latency window.

#### `error_class`

```jsonc
{
  "name": "backend_connect_errors",
  "type": "error_class",
  "classes": ["connection_refused", "connection_timeout", "dns_lookup_error", "tls_error"],
  "window_seconds": 60,
  "threshold_count": 25,
  "channels": ["ops_slack"]
}
```

Counts transactions whose `error_class` (or HTTP `body_error_class`) matches one of `classes`. Applies to both HTTP/gRPC/WebSocket and stream protocols (TCP/UDP) — both share the same `ErrorClass` enum (`src/retry.rs`). See [docs/error_classification.md](error_classification.md) for the full enum.

#### `stream_disconnect_cause`

```jsonc
{
  "name": "backend_disconnect_burst",
  "type": "stream_disconnect_cause",
  "causes": ["backend_error", "recv_error"],
  "window_seconds": 60,
  "threshold_count": 50,
  "channels": ["infra_discord"]
}
```

Counts stream disconnects whose `disconnect_cause` matches one of `causes`. Stream-only (TCP / UDP / DTLS / WebSocket). Causes: `idle_timeout`, `recv_error`, `backend_error`, `graceful_shutdown`, `gateway_policy`. A UDP or DTLS session that ends because its [target was withdrawn](tcp_udp_proxy.md#when-a-sessions-target-is-withdrawn) counts as `gateway_policy`. WebSocket sessions derive the cause from their disconnect summary: gateway policy closes (the core-published `websocket.termination_reason` is `credential_expired`, `trust_withdrawn`, or `max_lifetime`) map to `gateway_policy` even though they carry no relay error, clean peer closes and gateway drain map to `graceful_shutdown`, read-write / close-grace timeouts map to `idle_timeout`, backend-to-client failures map to `backend_error`, and client-side/unknown failures map to `recv_error`.

### Cooldown and recovery

- Sliding-window aging, cooldowns, recovery durations, and background eviction use process-monotonic elapsed time. NTP synchronization, administrator wall-clock corrections, and daylight-saving changes therefore cannot freeze or prematurely advance alert lifecycle state. UTC wall time is used only for quiet-hour matching and rendered notification timestamps.
- The monotonic epoch is process-local. A process restart or full plugin-instance rebuild resets windows, cooldowns, and recovery state; ordinary in-process clock corrections do not. Incremental reload preservation follows the instance-ownership rules in [Operational notes](#operational-notes).
- **Cooldown** is per `(rule, proxy, channel)`. After a `Trigger` dispatch for proxy P on channel X, subsequent triggers from the same rule/proxy/channel are suppressed for `cooldown_seconds`. Other proxies and other channels remain free to fire.
- **Incident lifecycle is per `(rule, proxy, channel)`** too. Each channel tracks its own Trigger → Active → Recovering → Resolve progression, so a channel that missed an event — its dispatch was dropped for backpressure, or its delivery failed — keeps owing it and retries on the next eligible evaluation, even when a sibling channel delivered the same event. A rule fanning out to Slack and PagerDuty therefore cannot leave the PagerDuty incident open because the Slack Resolve succeeded.
- While an incident stays breached, each Trigger that cooldown re-admits is a **reminder**. A reminder holds the incident's recovery until it settles (success, failure, or abandonment), so a slow reminder can never reach the receiver after the Resolve and reopen a recovered incident. Recovery therefore starts once the reminder settles, at most one delivery budget later.
- **Recovery** is opt-in via `recovery: { "resolved_window_seconds": N }`. After a rule transitions Active → Recovering (window dropped below threshold), the rule must remain below threshold for `resolved_window_seconds` before a single `Resolve` event is dispatched. A re-breach inside the window quietly returns to Active without re-firing.
- **Recovery does not need traffic.** A background task re-evaluates every Active / Recovering incident against its window every 5 seconds without recording a sample. A proxy whose traffic stops entirely (upstream removed, DNS or load-balancer shift, drained listener) therefore ages out of breach, enters recovery, and sends its Resolve within roughly one to two 5-second ticks of `resolved_window_seconds` elapsing (one tick to notice the window cleared, one to notice the recovery window elapsed) — close to the schedule of a proxy that keeps receiving healthy requests. A window can also re-breach without new traffic, because a rate or percentile rises when older healthy samples age out first; re-evaluation applies that breach too, returning a Recovering incident to Active so the next clear starts a fresh `resolved_window_seconds` interval. Re-evaluation never sends a Trigger or reminder; those stay with the traffic path.
- Without `recovery`, dropping below threshold immediately resets that proxy/rule incident; the next breach can fire a fresh `Trigger` subject to cooldown.
- `Resolve` dispatches are NOT subject to cooldown — they are always one-shot.
- Quiet hours suppress `Trigger` events without consuming the cooldown, so the next eligible window re-evaluates fresh. `Resolve` events still fire during quiet hours.

### Webhook template variables

In addition to the [generic notification template variables](notifications.md#template-variables-provided-by-the-notifications-layer), the proxy_alerts plugin exposes these to the operator-templated channels — the `webhook` channel's `body_template` and the `email` channel's `subject_template` / `body_template`:

| Variable | Value |
|----------|-------|
| `${rule_name}` | The rule's `name`. |
| `${proxy_id}` | Proxy id from the transaction summary. |
| `${proxy_name}` | Human-friendly proxy name. |
| `${namespace}` | Namespace from the transaction summary. |
| `${incident_key}` | Stable receiver-side incident key for this `(plugin config, namespace, proxy_id, rule_name)`: `pa1-` followed by 64 lowercase hex characters (a SHA-256 digest). The plugin config is the `proxy_alerts` plugin-config resource id, so two `proxy_alerts` instances on one proxy that reuse a rule name never share a receiver incident; the key survives reloads that keep that id. Identical for the Trigger, every reminder, and the Resolve of one rule/proxy, so it is the value to send as PagerDuty `dedup_key` or Opsgenie `alias`. It does not include the gateway node, so replicas alerting on the same instance/rule/proxy share one receiver incident (see [Scopes](#scopes)). |
| `${fired_at}` | RFC 3339 timestamp. |
| `${observed}` | Pre-formatted observed value, e.g. `"6.7%"`, `"1873ms"`, `"204"`. For count rules this is the matched count. |
| `${threshold}` | Pre-formatted threshold value. |
| `${sample_count}` | Total samples in the window: every recorded request/disconnect for the rule, matched or not (gRPC transactions only for the gRPC rule types), and total observations for latency rules. For count rules the matched count is `${observed}`. The Slack/Teams/Discord/email "Samples" field carries the same value. |
| `${window_seconds}` | Rule window. |
| `${severity}` | `info` / `low` / `medium` / `high` / `critical`. |
| `${reason}` | Concise summary string suitable for a notification body. |
| `${event_action}` | `trigger` or `resolve`. |

Use `$$` for a literal `$`. Unknown placeholders are passed through unchanged.

## Scopes

`proxy_alerts` may be configured at any scope:
- `proxy` — the rule observes only that proxy's traffic.
- `proxy_group` — shared instance observes traffic across the group; per-proxy bucket keys ensure the alert identifies the offending proxy.
- `global` — observes traffic across every proxy; per-proxy bucket keys still apply (a global "5xx > 5%" rule alerts per offending proxy, never as one mashed aggregate).

**Evaluation is per gateway node.** Windows, cooldowns, and incident state live in each gateway process and are never shared, so in a multi-replica deployment (several data planes behind a load balancer, or several database/file-mode nodes) every node evaluates only the traffic it served:

- **Count thresholds divide across replicas.** `threshold_count` (and `min_request_count` on rate/latency rules) is compared against one node's share of traffic. A 200-request burst spread across 10 replicas is roughly 20 per node and never fires a `threshold_count: 200` rule. Divide count thresholds by the expected replica count, or prefer the rate rules (`error_rate`, `grpc_status_rate`), whose ratios survive load balancing.
- **Each node alerts independently**, with its own cooldown. N breaching replicas can send up to N Triggers per channel. `${incident_key}` does not include a node identity, so receivers that deduplicate on it (PagerDuty `dedup_key`) fold those into one incident — and the first replica to recover resolves it even if another is still breaching.
- For fleet-wide thresholds and cross-node deduplication, alert on `prometheus_metrics` through a central Alertmanager instead.

## Operational notes

- **Admission / failure policy.** The constructor always returns an error for invalid config (unknown keys, wrong types, empty URLs, out-of-range integers, malformed templates, incomplete SMTP credentials, and the other checks on this page and in [docs/notifications.md](notifications.md)). What happens next depends on the admission surface — `proxy_alerts` is registered `OptionalFailOpen`, and that posture is deliberate:
  - **Admin API create/update** still performs that construction and returns HTTP 400 for an invalid enabled config before storing it.
  - **File-mode load and `ferrum-edge validate`** warn (`Optional plugin config validation warning: …`) and admit the surrounding snapshot. `validate` can therefore exit 0 even when this plugin cannot be constructed. Inspect those warnings; a successful validation or startup does not prove the alert instance is active.
  - **Plugin-cache construction / reload** logs `Optional plugin omitted after validation failure: …` and omits this instance from the published cache rather than blocking publication.
  - **CP snapshot/delta admission** skips OptionalFailOpen construction failures instead of rejecting the generation (a serving data plane then omits the instance with a warning).
  - **Database serving-mode full load** quarantines an unconstructible OptionalFailOpen row: the process still starts, the instance is omitted from the cache, `config_rejected` is raised, and the stored row remains readable and deletable through the admin API. FailClosed / KeepLastKnownGood / unknown plugin names are never quarantined.
- **State lifetime.** Sliding-window counters, cooldown timestamps, and recovery state are per instance and are not persisted.
  - **Full rebuilds** (plugin definition changes, global rebuilds, cascade-deleted proxy-group instances) construct a fresh instance and reset state, so an alert may re-fire immediately if the anomaly is still active. Rule IDs come from rule order, so reordering or renaming rules also resets state.
  - **Incremental plugin-cache updates** keep unchanged global and proxy-group instances so live counters survive unrelated proxy edits. Each proxy carries an ownership generation, captured when the request/stream/WebSocket is admitted and advanced when the proxy is deleted, renamed, leaves or rejoins a proxy group, is deleted and recreated with the same ID, or its set of `proxy_alerts` instances changes. After each commit, preserved instances drop state for proxies that left or whose generation advanced, and because state is keyed by generation, a late in-flight sample cannot write into the replacement proxy's state. Proxy-scoped instances are simply dropped with their proxy.
  - **Background eviction** (every 60 seconds) re-applies the ownership map on every sweep (catching a stale write that landed just after commit), removes window samples and expired cooldowns older than `max(1h, max rule window/cooldown/recovery)`, and drops resolved `Healthy` recovery rows. Active/Recovering incidents for the current generation are kept, and the 5-second lifecycle re-evaluation (see [Cooldown and recovery](#cooldown-and-recovery)) keeps resolving them while their proxy is idle. The task holds only a weak handle to the instance and is stopped when the instance is dropped.
- Per-rule `enabled: false` entries are skipped before rule validation, so operators can keep draft/disabled rules alongside at least one active rule without breaking the active alert set. Configurations with no active rules are rejected. Present non-boolean `enabled` values (plugin or rule scope) and wrongly typed optional scalars such as `min_request_count` are rejected rather than coerced to active defaults.
- `*_env` channel fields read `std::env::var()` at construction so the gateway's secret resolver (`_FILE`, `_VAULT`, `_AWS`, `_AZURE`, `_GCP`) handles materialization without ever placing secrets in DB/file config. They may only name a `FERRUM_PLUGIN_SECRET_<NAME>` variable; any other process variable, including every other `FERRUM_*` setting, is refused at admission. Reference the unsuffixed variable in plugin config: for example set `FERRUM_PLUGIN_SECRET_ALERTS_SLACK_WEBHOOK_VAULT=secret/data/ferrum/slack#url`, then configure `"webhook_url_env": "FERRUM_PLUGIN_SECRET_ALERTS_SLACK_WEBHOOK"` after startup materializes the base env var.
- Sensitive metadata (`Authorization`, `Cookie`, etc.) is auto-redacted at `TransactionSummary` serialize time per the standard logger redaction. Notification template variables only expose named scalars (`${observed}`, `${rule_name}`, …) — there is no raw `${metadata}` hook, so the redaction layer cannot be bypassed via a template.
- When the dispatch semaphore (`max_concurrent_dispatches`) is exhausted, alerts are dropped with a `warn!` rather than queued, the rule/proxy/channel cooldown is not consumed, and `ferrum_notification_delivery_backpressure_dropped_total{channel_type=…}` increments (or grep `plugin=proxy_alerts` in logs).
- **Delivery outcomes**: each admitted send is classified as success, transient failure (408/429/5xx, connect/timeout), or permanent failure (other 4xx / config faults). The `email` channel classifies SMTP outcomes instead: for example, a `4yz` reply is transient and a `5yz` reply permanent (see [Dispatch helper](notifications.md#dispatch-helper)). Transient failures retry inside the same task with jittered exponential backoff up to `max_delivery_retries` while holding the semaphore permit — never an unbounded queue, never blocking the `log()` hook.
- **Cooldown / incident state**: each channel's Trigger and Resolve reserve a `PendingTrigger` / `PendingResolve` seat when that channel's dispatch is admitted, and a reminder reserves `PendingReminder`. Cooldown is armed at admission and **released on failure/abandon**; that channel's incident state commits to `Active` / `Healthy` only after its own delivery settles successfully. A failed Trigger therefore does not silently consume cooldown or permanently mark Active; a failed Resolve returns that channel to `Recovering` so the next healthy evaluation (a sample or the 5-second re-evaluation) retries it. A channel whose dispatch was dropped for backpressure commits nothing and is retried the same way.
- **Re-breach while a Resolve is externally in flight**: a Resolve already on the wire cannot be unsent, and cancelling or retiring its local future is not a rollback — the endpoint may have received it and marked the incident closed. If observations breach again in that window the incident parks in `ResolveInFlightRebreached` and emits nothing yet, because a Trigger dispatched now could overtake the Resolve on the wire and leave "resolved" as the operator's last view. When the Resolve settles — **success, failure, or abandonment alike**, since none of those distinguishes "the peer acted on it" from "it never arrived" — the incident converges to `CompensatingTrigger`, and the next breaching sample re-alerts through the ordinary cooldown gate. A possibly-delivered Resolve therefore can never leave a genuinely breached incident silently suppressed. If the rule is no longer breaching by then, the Resolve was accurate and the state returns to `Healthy` with no phantom alert. The compensating Trigger is bounded by the same cooldown as any other Trigger and never queues: a cooldown-suppressed compensation stays pending and is retried on the next sample.
- **Generation drain**: every `proxy_alerts` instance owns a dispatch generation. On reload or drop it stops admitting sends and cancels in-flight ones, including a transport attempt stalled on a slow endpoint (bytes already transmitted may still arrive). A retired send never commits a delivery outcome or incident state and never retries; it settles once as `Abandoned(generation_retired)`, which rolls back its reserved cooldown/incident seat. Sends are also registered with the process `observability_delivery` registry, so graceful shutdown drains them within `FERRUM_LOG_SHUTDOWN_DRAIN_TIMEOUT_MS`; only sends hard-aborted at that deadline increment `ferrum_notification_delivery_abandoned_at_deadline_total`. Reload retirement, pre-task admission rejection, and registry rejection use their own `reason` labels on `ferrum_notification_delivery_abandoned_total` / `ferrum_notification_delivery_rejected_total` — see [docs/notifications.md](notifications.md).
- **Best-effort / duplicate delivery**: alert delivery is bounded and non-durable. Backpressure, permanent failure, or an exhausted retry budget can produce zero endpoint copies; transport timeouts, post-write connection errors, and cancellation after bytes left the process can instead produce duplicates because the endpoint may have acted before Ferrum observed failure/abandonment. **Webhook and email consumers must be idempotent or duplicate-tolerant.** Retries within one admitted task preserve `fired_at`, but rollback followed by re-admission creates a new timestamp and Ferrum supplies no per-delivery idempotency key. For incident-level deduplication and Trigger/Resolve correlation, key the receiver on `${incident_key}` (stable per plugin config + namespace + proxy + rule) together with `${event_action}` rather than relying on `fired_at`. Read `abandoned_total` as "delivery state unknown", not "not delivered". Full contract in [docs/notifications.md](notifications.md).
- **Delivery SLO / alerting guidance**: treat notification delivery as a best-effort side channel with a soft SLO of “≥ 99% of admitted Trigger/Resolve sends succeed within the retry budget under healthy channel endpoints.” Alert when `rate(ferrum_notification_delivery_failed_transient_total[5m])` or `failed_permanent` stays elevated, when `backpressure_dropped` or `rejected_total{reason="registry_rejected"}` is non-zero during an incident window, or when `abandoned_at_deadline` increments on shutdown. A persistently non-zero `abandoned_total{reason="generation_retired"}` points at config churn retiring generations mid-send rather than at a broken endpoint. Prefer paging on the underlying proxy anomaly (`prometheus_metrics` / external Alertmanager) and use these counters to detect “alerting is itself broken.”
- **Tuning `max_concurrent_dispatches`**: default `8` is conservative — alert storms during a partial channel outage should be visible (drops trigger warnings) rather than buffered. Deployments fanning out to many channels (e.g., Slack + Teams + PagerDuty + Discord simultaneously breaching) may want to bump this to 16-32.
