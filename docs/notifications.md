# Notifications

Reusable, plugin-agnostic notification infrastructure in `src/notifications/`. The only current consumer is the [`proxy_alerts` plugin](proxy_alerts.md); other subsystems (overload manager, mesh policy enforcement, custom plugins) can dispatch to the same channels without re-implementing the transports.

## What's in the module

| Item | Path | Purpose |
|------|------|---------|
| `Notification` | `src/notifications/notification.rs` | Generic payload: title, body, severity, k/v fields, lifecycle action. No alert-specific fields. |
| `NotificationChannel` | `src/notifications/channels/mod.rs` | Enum over Slack / Teams / Discord / Webhook / Email / PagerDuty / Opsgenie. Uniform `dispatch` surface. |
| `parse_channels(egress_policy, json)` | `src/notifications/channels/mod.rs` | JSON → typed channel map with validation. |
| `dispatch_one(...)` | `src/notifications/dispatch.rs` | Bounded-concurrency delivery of one notification to one channel, with classified retries. |
| `templating::render_template` | `src/notifications/templating.rs` | `${var}` substitution + dry-run validation. |

## Channel JSON schema

`channels` is a `{ name -> definition }` map. Each definition picks a transport via `"type"` and supplies its required fields.

### Common rules
- Channel name matches `[A-Za-z0-9_-]+`.
- Unknown properties on a selected channel variant are rejected (including fields that belong only to a different channel type). Generic webhook `headers` remain an open string map.
- `webhook_url` (Slack/Teams/Discord), `url` (generic webhook), and optional `api_url` (PagerDuty/Opsgenie) MUST be nonempty `http://` or `https://` with a host and no `user:pass@` userinfo segment (Opsgenie `api_url` is a base URL and additionally rejects query strings and fragments). Empty strings, `ftp://`, and other schemes are rejected. The `email` channel takes a bare nonempty `smtp_host` instead — no scheme, port, path, or credentials in that field.
- For credential and URL fields there is a sibling `*_env` form (`webhook_url_env: "FERRUM_PLUGIN_SECRET_SLACK_WEBHOOK"`, `routing_key_env`, `api_key_env`, `api_url_env`) that resolves via `std::env::var()` at construction. The env-var **name** must be a `FERRUM_PLUGIN_SECRET_<NAME>` variable (`<NAME>` uppercase `[A-Z_][A-Z0-9_]*`): channel configs are plugin configs, so any other process variable — including every other `FERRUM_*` setting — is refused before it is read. The named variable must be set and nonempty at construction. Combine with the gateway's secret resolver (`_FILE`, `_VAULT`, `_AWS`, `_AZURE`, `_GCP` env-var suffixes) to keep credentials out of config files.
- OpenAPI `ProxyAlertsConfig` encodes those nonempty / HTTP(S) / no-userinfo constraints with `minLength` and a URL pattern. `format: uri` / `format: email` are Draft 2020-12 annotations and are not by themselves the constructor grammar.
- Dispatch slow-call/error logs redact endpoint paths, query strings, and userinfo because incoming webhook credentials commonly live inside the URL.
- Response bodies are discarded after successful dispatches with a 1 MiB cap: responses advertising `Content-Length > 1 MiB` are rejected before any bytes are read, and otherwise the body is streamed and aborted once the running total crosses 1 MiB. Either path fails the send without buffering the whole body.
- Non-success responses are reported by status only; their bodies are neither surfaced nor drained. Whenever the body is not fully drained (non-success status, oversize body, transport error) the response is simply dropped: HTTP/1.x closes the connection and HTTP/2 resets the stream. That cost is acceptable at alert cadence (a few notifications per second per channel at most).

### Slack (Incoming Webhook)

```json
{
  "type": "slack",
  "webhook_url": "https://hooks.slack.com/services/T/B/X",
  "channel_override": "#alerts",     // optional
  "username": "ferrum-edge",         // optional
  "icon_emoji": ":rotating_light:"   // optional
}
```

Posts a JSON payload using the legacy `attachments` schema (color side-bar + field grid). `Notification.fields` become `attachments[].fields` (`{title, value, short}`). `Notification.severity` maps to a hex color.

### Microsoft Teams (Office 365 connector)

```json
{
  "type": "teams",
  "webhook_url": "https://outlook.office.com/webhook/..."
}
```

Posts a `MessageCard` payload. `Notification.fields` become `sections[0].facts` (`{name, value}`). Teams `facts` always render full-width — `NotificationField.short` is ignored.

### Discord (webhook)

```json
{
  "type": "discord",
  "webhook_url": "https://discord.com/api/webhooks/...",
  "username": "ferrum-edge"          // optional
}
```

Posts an `embeds` payload. `Notification.fields` become `embeds[0].fields` (`{name, value, inline}`); `inline` mirrors `short`.

### PagerDuty (Events API v2)

```json
{
  "type": "pagerduty",
  "routing_key_env": "FERRUM_PLUGIN_SECRET_PAGERDUTY_ROUTING_KEY",
  "region": "us",                     // optional; "us" (default) | "eu"
  "source": "edge-gateway",           // optional; defaults to subject_id -> source -> "ferrum-edge"
  "component": "api-proxy",           // optional
  "group": "edge",                    // optional
  "class": "availability"             // optional
}
```

Posts PagerDuty Events API v2 JSON to `https://events.pagerduty.com/v2/enqueue` (`region: "us"`) or `https://events.eu.pagerduty.com/v2/enqueue` (`region: "eu"`), or to a custom `api_url` / `api_url_env` override. Exactly one of `routing_key` or `routing_key_env` is required, and `api_url` / `api_url_env` are mutually exclusive. For native US/EU endpoints, the resolved routing key must be a 32-character hexadecimal integration key; custom `api_url` / `api_url_env` relays accept any printable non-whitespace ASCII token.

- `EventAction::Trigger` and `EventAction::Info` emit `event_action: "trigger"` with `payload.summary` (truncated safely to 1024 characters), `payload.source` (<= 512 chars), `payload.severity` (`Critical -> "critical"`, `High -> "error"`, `Medium | Low -> "warning"`, `Info -> "info"`), `payload.timestamp`, optional `component`/`group`/`class` (<= 512 chars), and bounded `payload.custom_details` (keeping total serialized JSON under PagerDuty's 512 KiB payload ceiling while always preserving required fields and `dedup_key`).
- `EventAction::Resolve` emits `event_action: "resolve"` with `dedup_key` (required by PagerDuty; fails permanently if `Notification.dedup_key` is absent or empty). `proxy_alerts` populates `Notification.dedup_key` from its stable per-policy `incident_key`, so Trigger, reminders, and Resolve correlate on the same incident. Keys longer than PagerDuty's 255-character limit are deterministically hashed (`pd1-<sha256>`) across both Trigger and Resolve.
- `routing_key` is redacted in `Debug` output and Admin API config projection (`[REDACTED]`), and `api_url` is structurally projected.

### Opsgenie (Alert API v2)

```json
{
  "type": "opsgenie",
  "api_key_env": "FERRUM_PLUGIN_SECRET_OPSGENIE_API_KEY",
  "region": "us",                     // optional; "us" (default) | "eu"
  "source": "edge-gateway",           // optional; defaults to notification source -> "ferrum-edge"
  "entity": "api-proxy",              // optional; defaults to subject_id
  "tags": ["edge", "prod"],           // optional; up to 20 nonempty tags, <= 50 chars each
  "priority": "P2"                    // optional; P1..P5 override (defaults to severity -> P1..P5)
}
```

Authenticates with `Authorization: GenieKey <api_key>` (marked sensitive; `api_key` must be printable non-whitespace ASCII). Defaults to `https://api.opsgenie.com` (`region: "us"`) or `https://api.eu.opsgenie.com` (`region: "eu"`), or a custom `api_url` / `api_url_env` base URL (query strings and fragments are rejected). Exactly one of `api_key` or `api_key_env` is required, and `api_url` / `api_url_env` are mutually exclusive.

- `EventAction::Trigger` and `EventAction::Info` send `POST <base>/v2/alerts` with `message` (truncated safely to 130 characters), optional `alias` (`Notification.dedup_key`, hashed as `og1-<sha256>` if > 512 characters), `description` (<= 15000 chars), `priority` (`Critical -> P1` .. `Info -> P5`, or static `priority` override), `source` (<= 100 chars), optional `entity` (<= 512 chars), optional `tags`, and a bounded string-valued `details` map.
- `EventAction::Resolve` sends `POST <base>/v2/alerts/{percent_encoded_alias}/close?identifierType=alias` with `source` and optional `note` (<= 25000 chars). Requires a non-empty `Notification.dedup_key` (fails permanently if missing).
- `api_key` is redacted in `Debug` output and Admin API config projection (`[REDACTED]`), and `api_url` is structurally projected.

### Generic webhook

```json
{
  "type": "webhook",
  "url": "https://events.pagerduty.com/v2/enqueue",
  "method": "POST",                   // optional; POST | PUT | PATCH, case-insensitive (default POST)
  "headers": {                        // optional
    "Content-Type": "application/json",
    "X-Auth-Token": "..."
  },
  "body_template": "{\"r\":\"${rule_name}\",\"sev\":\"${severity}\"}"
}
```

Renders `body_template` after `${var}` substitution and sends it with the configured `method`. `method` is case-insensitive (`post`, `POST`, and `pAtCh` all work); the constructor normalizes to POST, PUT, or PATCH. `body_template` is required and may be empty; unbalanced `${` is rejected at construction (JSON Schema cannot express balanced-placeholder syntax). The default `Content-Type: application/json` is added if the operator does not supply their own. For JSON content types (`application/json` or `*+json`), substituted values are escaped as JSON string content so quotes, backslashes, and control characters inside alert fields cannot break the body; place variables inside JSON strings unless the value is intentionally numeric/boolean text. Non-JSON content types keep raw substitution.

### Email (SMTP)

```json
{
  "type": "email",
  "smtp_host": "smtp.example.com",
  "smtp_port": 587,                    // optional; default 587 (starttls) / 465 (implicit_tls)
  "tls_mode": "starttls",              // optional; "starttls" | "implicit_tls" (default "starttls")
  "tls_server_name": "smtp.example.com", // optional; verified identity override, default smtp_host
  "username_env": "FERRUM_PLUGIN_SECRET_ALERT_SMTP_USERNAME",  // optional; must be paired with password / password_env
  "password_env": "FERRUM_PLUGIN_SECRET_ALERT_SMTP_PASSWORD",  // optional; must be paired with username / username_env
  "from": "ferrum@example.com",
  "to": ["oncall@example.com"],
  "subject_template": "[${severity}] ${title}",  // optional
  "body_template": "${body}\n\n${fields}",       // optional
  "helo_name": "example.com",          // optional; defaults to the domain of `from`
  "connect_timeout_ms": 5000,          // optional; 100..60000
  "command_timeout_ms": 10000          // optional; 100..120000
}
```

Sends a single-part `text/plain; charset=utf-8` message, base64 transfer-encoded, with `Date`, `From`, `To`, `Subject`, `Message-ID`, `MIME-Version`, `Auto-Submitted: auto-generated`, and `X-Ferrum-Notification-{Severity,Event-Action}` headers.

**TLS is mandatory and there is no downgrade path.**

- `starttls` connects in the clear, sends `EHLO`, requires an advertised `STARTTLS`, upgrades, and re-sends `EHLO` inside TLS (pre-TLS capabilities are discarded per RFC 3207 §4.2). A relay that does not advertise `STARTTLS` fails the send; the message is never delivered in cleartext. Any bytes the peer pipelines ahead of the handshake abort the session (command-injection defense).
- `implicit_tls` handshakes immediately after TCP connect (SMTPS, port 465).
- `AUTH` is only reachable inside a completed handshake — the authenticated phase requires a token minted at handshake completion, so credentials cannot precede TLS.
- Certificate verification is **always** enforced. Unlike the log-shipping sinks, this channel deliberately ignores `FERRUM_TLS_NO_VERIFY`: skipping verification here would hand the SMTP password to whatever answered the connect. Private CAs go through `FERRUM_TLS_CA_BUNDLE_PATH`, and `FERRUM_TLS_CRL_FILE_PATH` revocation applies. The rustls config is built once per channel on a blocking thread and reused.
- Plaintext SMTP is not offered at all; `tls_mode: "none"` is rejected at admission.
- Supported AUTH mechanisms are `PLAIN` and `LOGIN`. If credentials are configured and the server advertises neither, the send fails rather than proceeding unauthenticated.
- SMTP AUTH is optional, but when any username form (`username` / `username_env`) is set a password form (`password` / `password_env`) is required, and vice versa. Empty `smtp_host`, empty templates, and addresses such as `a..b@example.test` (repeated local-part dots) are rejected. `from` / `to` use a conservative ASCII addr-spec; JSON Schema `format: email` is an annotation and is not that grammar.

Bounds (all enforced, all fail closed or truncate visibly):

| Bound | Value |
|-------|-------|
| Recipients (`to`) | 1–32, duplicates collapsed |
| Address length | 254 bytes; local part ≤ 64, domain ≤ 255, ASCII addr-spec only |
| `subject_template` / `body_template` | 1 KiB / 64 KiB UTF-8 **bytes** (empty strings rejected). OpenAPI `maxLength` is a character ceiling for schema tooling, not this byte bound |
| Rendered subject / body | 512 B / 32 KiB, enforced during template substitution; truncated with `...` / `[truncated]` |
| `${fields}` block | 8 KiB hard ceiling (names, values, separators, truncation marker); 512 B per value |
| SMTP reply | 1 KiB per line, 64 lines, 16 KiB total |
| Concurrent SMTP sessions per channel | 4 (a further attempt fails immediately rather than queues, and counts as a transient failure, so it is retried) |
| Timeouts | `connect_timeout_ms` applies independently to DNS resolution, TCP connect, and the TLS handshake (so a stalled connect can take up to 3× the configured value before it fails); `command_timeout_ms` is a per-phase budget, not a total wall-clock bound for the exchange — it applies independently to each write+flush and then to each reply read (a single command/reply exchange can therefore take up to 2× the value), and the `DATA` body write, terminator write, and final reply read each carry their own independent budget |

Security notes:

- Credentials resolve through the same inline / `*_env` convention as the other channels (`*_env` names are confined to `FERRUM_PLUGIN_SECRET_<NAME>`), so the gateway secret resolver (`_FILE`, `_VAULT`, `_AWS`, `_AZURE`, `_GCP`) materializes them. They are never logged, never `Debug`-printed (the channel has a hand-written `Debug` impl), and never appear in an error.
- Delivery errors are structured and carry only a phase plus the numeric SMTP reply code — server reply text is always withheld because it is untrusted and can be attacker-influenced. A reply that echoes the configured password, or either credential in its on-the-wire base64 form, aborts the session with a dedicated error. The plaintext AUTH username is deliberately not watched: it is usually the mailbox address and relays legitimately echo addresses in `MAIL FROM` / `RCPT TO` replies.
- Multiline replies are parsed strictly: every line must repeat the same 3-digit code with a `-`/space separator, and a malformed, oversized, or truncated reply fails the send.
- Every templated value that reaches a header has its control characters folded to spaces, and the body is base64-encoded, so neither header injection nor premature `DATA` termination is reachable from template variables.
- Literal `smtp_host` addresses are screened at construction/admission against the same resolved backend egress policy used for delivery and socket log sinks: `FERRUM_BACKEND_ALLOW_IPS`, `FERRUM_BACKEND_ALLOW_CIDRS`, `FERRUM_BACKEND_DENY_CIDRS`, and `FERRUM_BACKEND_BLOCK_DANGEROUS_RANGES`. Explicit allowlists and baseline overrides retain their normal precedence. Construction performs no DNS lookups. Every send still resolves and rechecks the resulting IP before connecting, so hostnames cannot bypass the policy. Direct channel/parser callers must supply the resolved policy used by their delivery client.
- `smtp_host` participates in startup warmup/preflight DNS resolution (`NotificationChannel::warmup_hostnames`).

### Template variables provided by the notifications layer

These are always available to the operator-templated channels (generic `webhook` body, `email` subject/body), derived from the supplied `Notification`:

- `${title}` — notification title
- `${body}` — notification body
- `${severity}` — `info` / `low` / `medium` / `high` / `critical`
- `${event_action}` — `trigger` / `resolve` / `info`
- `${fired_at}` — RFC 3339 timestamp
- `${source}` — caller-defined identifier (e.g., `proxy_alerts:proxy_5xx`)
- `${subject_id}` — caller-defined subject (e.g., proxy name)
- `${namespace}` — caller-defined namespace

The `email` channel adds one more: `${fields}` — the notification's key/value rows rendered as `Name: value` lines.

Callers can supply additional variables via the `extras` argument of `dispatch_one`. The [`proxy_alerts` plugin](proxy_alerts.md#webhook-template-variables) adds `${rule_name}`, `${proxy_id}`, `${incident_key}`, `${observed}`, `${threshold}`, etc. Extra variables are consumed only by the `webhook` and `email` channels because Slack, Teams, Discord, PagerDuty, and Opsgenie use fixed native payload shapes. Generic notification variables win on key collisions, so a caller cannot shadow `${title}` or `${severity}`.

Special characters:
- `${name}` — variable substitution.
- `$$` — literal `$`.
- Unknown variables are passed through unmodified (`${typo}` stays as `${typo}` in the output) so misconfigured templates remain auditable. Unbalanced `${` is rejected at construction; JSON Schema cannot express that syntax check.
- `${metadata}`-style raw map injection is NOT supported; this would bypass the gateway's metadata-redaction layer.

## Dispatch helper

```rust
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Semaphore;
use ferrum_edge::notifications::{DeliveryRetryPolicy, DispatchGeneration, dispatch_one};

// Create these once per caller and reuse them for every notification.
let sem = Arc::new(Semaphore::new(8));
let generation = DispatchGeneration::new();

let admitted = dispatch_one(
    Arc::new(my_notification),
    Arc::new(HashMap::new()), // extra template variables
    Arc::clone(&channel),
    Arc::clone(&sem),
    http_client.clone(),
    Arc::clone(&generation),
    DeliveryRetryPolicy::DEFAULT,
    "my_subsystem",
    None, // optional settle callback
);
```

`dispatch_one` sends to one channel; to fan out, call it once per channel. It returns `false` when the send was not admitted. The settle callback runs exactly once with the final `DispatchSettle`, including for a send that was not admitted. Call `generation.cancel()` when the caller is torn down to stop admission and cancel its in-flight sends.

`dispatch_one` is fire-and-forget: each channel send runs on a detached task admitted through the process observability delivery registry under the supplied semaphore. When permits are exhausted alerts are dropped with a `warn!` (and `ferrum_notification_delivery_backpressure_dropped_total`) rather than queued — alert storms during a partial channel outage should be visible, not buffered. Each caller owns its own `Semaphore` so dispatch budgets do not interact across subsystems.

Transient transport/HTTP failures (408/429/5xx, connect/timeout) retry inside the same task with a bounded, jittered backoff while holding the permit. Permanent failures (other 4xx, egress denials) fail immediately. The `email` channel applies the same policy to SMTP outcomes: a `4yz` reply, a DNS, connect, or TLS-handshake failure, a timeout, a dropped connection, and a full session cap are transient, while any other unexpected reply (such as `5yz`), missing `STARTTLS` or `AUTH` support, a local TLS setup fault, a malformed or oversized reply, a reply that echoes a credential, and an egress denial are permanent. An untrusted relay certificate fails the TLS handshake, so it is retried too. Process shutdown drains in-flight sends under the shared observability budget; sends still outstanding when that deadline expires are hard-aborted and increment `ferrum_notification_delivery_abandoned_at_deadline_total{channel_type=…}`.

Retiring a generation (reload / `Drop`) cancels its sends promptly: both the in-flight transport call and the backoff between attempts yield to the cancel signal, so an endpoint that accepts a connection and then stalls cannot pin a retired generation until the 60s HTTP client timeout. Cancellation is a **commit boundary, not an undo** — bytes already written may still reach and be acted on by the endpoint. It does guarantee that a retired send never commits `Succeeded`, `FailedTransient`, or `FailedPermanent`, never retries, and settles exactly once as `Abandoned`, invoking the producer callback once so reserved/pending producer state is rolled back.

### Delivery metrics (bounded cardinality)

Authenticated `/metrics` exports these families, labeled only by the fixed `channel_type` set (`slack` / `teams` / `discord` / `webhook` / `email` / `pagerduty` / `opsgenie`) — never by operator channel name:

| Metric | Type | Meaning |
|--------|------|---------|
| `ferrum_notification_delivery_attempted_total` | counter | Tasks whose registry-owned delivery body started executing (one count per delivery task, not per retry). Advances at body start — before any channel transport call — so an admit-then-cancel race can increment it with no bytes on the wire. |
| `ferrum_notification_delivery_succeeded_total` | counter | Final success (after retries) |
| `ferrum_notification_delivery_failed_transient_total` | counter | Exhausted retries on transient failures |
| `ferrum_notification_delivery_failed_permanent_total` | counter | Permanent failures |
| `ferrum_notification_delivery_backpressure_dropped_total` | counter | Semaphore exhaustion drops (delivery body never started) |
| `ferrum_notification_delivery_rejected_total` | counter | Rejected before the delivery body started, by `reason` |
| `ferrum_notification_delivery_abandoned_total` | counter | Delivery body started but settled with no committed outcome, by `reason` (transport may or may not have been polled) |
| `ferrum_notification_delivery_abandoned_at_deadline_total` | counter | Hard-aborted at the global shutdown drain deadline |
| `ferrum_notification_delivery_in_flight` | gauge | Currently executing sends (including backoff) |

Two families carry a second label, `reason`. Its values are compiled-in discriminants — never a channel name, endpoint URL, or peer-supplied string — so total cardinality stays at 7 × 2 and 7 × 3 series respectively:

| Family | `reason` | Meaning |
|--------|----------|---------|
| `rejected_total` | `generation_closed` | The producer stopped admitting (reload / plugin `Drop`) before the dispatch task was created. |
| `rejected_total` | `registry_rejected` | The process delivery registry refused the task (shutting down, or `FERRUM_LOG_DELIVERY_MAX_TASKS` exhausted). |
| `abandoned_total` | `generation_retired` | Reload / `Drop` cancelled a delivery after its body started (before, during, or between transport calls). |
| `abandoned_total` | `shutdown_deadline` | Hard-aborted when the global observability drain deadline expired. |
| `abandoned_total` | `task_dropped` | The dispatch task was dropped without settling for any other reason. |

`abandoned_at_deadline_total` is exactly the `shutdown_deadline` slice of `abandoned_total`, kept as its own family because it is the signal operators page on. Nothing else increments it.

The accounting identity, per `channel_type`, is:

```text
attempted == succeeded + failed_transient + failed_permanent
           + sum(abandoned_total) + in_flight
```

`backpressure_dropped_total` and `rejected_total` sit deliberately outside it: the delivery body never started, so counting them as attempts would understate the delivery success ratio. Every one of those paths still invokes the producer's settle callback exactly once, so reserved cooldown / pending incident state is always rolled back.

`attempted` is deliberately a **body-start** counter, not a transport-start counter: counting at the first channel call would let a hard shutdown abort drop a running task before `attempted` advanced, misclassifying it as `registry_rejected` and breaking the identity above.

### Best-effort delivery can produce zero, one, or multiple copies

Delivery is bounded and non-durable. Backpressure, permanent failure, or an exhausted retry budget can produce **zero** endpoint copies, while uncertain transport/cancellation boundaries can produce duplicates. Ferrum therefore guarantees neither at-most-once nor at-least-once endpoint delivery; settlement is exactly-once only in Ferrum's own accounting. Three boundaries are indistinguishable from inside the process:

1. **Transport timeout** — the peer may have received and acted on the request; only the response was lost. Classified transient and retried.
2. **Connection error after the request was written** — a reset or early EOF carries no proof the peer did not process the body. Classified transient and retried.
3. **Cancellation after bytes left the process** — reload retirement and the shutdown-deadline abort drop the in-flight transport future, which cannot unsend anything. The send is reported `Abandoned` and producer state is rolled back, so the same logical alert may be dispatched again later.

Conversely, a 2xx followed by a response-body drain failure is classified **permanent** for the mirror-image reason: the peer already committed, so retrying would only duplicate.

Operator expectations for webhook and email consumers:

- Make the receiver idempotent, or tolerant of duplicates. Retries inside one admitted task reuse the same notification (including `fired_at`), but rollback followed by a later re-admission creates a new timestamp and Ferrum does not emit a cross-admission idempotency key. For incident-level deduplication, derive a receiver-owned stable business key/window from rule + proxy + `event_action` — `proxy_alerts` supplies one, scoped to its plugin-config id, as [`${incident_key}`](proxy_alerts.md#webhook-template-variables) — and do not rely on `fired_at` alone across re-admission.
- Treat `abandoned_total{reason="shutdown_deadline"}` and `{reason="generation_retired"}` as **delivery state unknown**, not as "definitely not delivered".
- Setting `max_delivery_retries: 0` narrows duplicate windows 1 and 2, at the cost of dropping recoverable transient failures. It cannot close window 3.

## Reusing the layer from a non-plugin caller

```rust
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Semaphore;
use ferrum_edge::notifications::{
    DeliveryRetryPolicy, DispatchGeneration, EventAction, Notification, Severity,
    channels::parse_channels, dispatch_one,
};
use ferrum_edge::time_compat::UtcTimestamp;

let channels = parse_channels(http_client.backend_allow_ips(), &serde_json::json!({
    "ops": {
        "type": "slack",
        "webhook_url": "https://hooks.slack.com/services/T/B/X"
    }
}))?;

let sem = Arc::new(Semaphore::new(4));
let generation = DispatchGeneration::new();
let n = Notification::builder("Gateway entered draining state")
    .body("FD usage at 96% — overload manager has shed new connections")
    .severity(Severity::High)
    .event_action(EventAction::Trigger)
    .source("overload_manager")
    .fired_at(UtcTimestamp::now())
    .field("FD %", "96")
    .build();

let n = Arc::new(n);
let extras = Arc::new(HashMap::new());
for channel in channels.values() {
    dispatch_one(
        Arc::clone(&n),
        Arc::clone(&extras),
        Arc::clone(channel),
        Arc::clone(&sem),
        http_client.clone(),
        Arc::clone(&generation),
        DeliveryRetryPolicy::DEFAULT,
        "overload_manager",
        None,
    );
}
```

## When to extend this module

Add a new channel under `src/notifications/channels/<name>.rs` with:
- A `NewName::new(name: &str, value: &serde_json::Value) -> Result<Self, String>` constructor. A channel that opens sockets outside `PluginHttpClient` must also take the resolved `BackendEgressPolicy`, admit literal destinations against it, and screen resolved addresses before connecting, as `EmailChannel::new` does; HTTP channels keep the shared `PluginHttpClient` enforcement path.
- A `dispatch(&self, &Notification, &PluginHttpClient) -> Result<(), String>` method.
- A `name(&self) -> &str` accessor.
- A new `NotificationChannel` variant.
- A match arm in `build_channel()` in `src/notifications/channels/mod.rs`.
- A `<NAME>_CHANNEL_KEYS` allowlist enforced with `reject_unknown_keys` in that `build_channel()` arm; any nested channel configuration must be closed the same way.
- Snapshot / parse tests in `tests/unit/notifications/channels_tests.rs`.

Email / SMTP, PagerDuty Events API v2, and Opsgenie Alert API v2 all ship natively (see [Email (SMTP)](#email-smtp), [PagerDuty (Events API v2)](#pagerduty-events-api-v2), and [Opsgenie (Alert API v2)](#opsgenie-alert-api-v2)).
