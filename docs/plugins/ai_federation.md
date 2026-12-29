# ai_federation

Part of the [Plugin Reference](../plugins.md).

**Priority:** 4060 · **Phases:** `before_proxy`, `transform_request_body_with_context`, finalized request egress, `enforce_final_backend_header_policy`, `on_final_request_body_with_context`, origin response-header boundary, `after_proxy`, `response_stream_inspector`, on_response_stream_terminated (HTTP only) · **Protocols:** HTTP · **Failure policy:** `KeepLastKnownGood`

HTTP-family AI gateway that routes OpenAI Chat Completions JSON to supported providers, translates native request/response shapes, and returns an OpenAI-shaped synthetic response. Provider dispatch runs from the finalized-request-egress phase, after request decompression, body transforms, and the complete final request-policy hook pass. Native gRPC is deliberately unsupported rather than advertised with an inert pass-through.

**Streaming (`"stream": true`) is an explicit opt-in.** The buffered terminate-and-respond path cannot relay a stream, so by default a streaming request that matches a configured provider is rejected with HTTP `501` and an OpenAI-shaped error body rather than being silently downgraded to a buffered response. Adding the root `streaming` block turns on a second, non-buffering execution path:

```yaml
plugin_name: ai_federation
config:
  streaming:
    enabled: true
    max_event_bytes: 262144       # optional; 4096–1048576, default 262144
    read_timeout_seconds: 0       # optional; 0–86400, 0 = unbounded.
                                  # Omit to inherit the selected provider's
                                  # own read_timeout_seconds.
  providers:
    - name: openai
      provider_type: openai
      api_key: "sk-..."
      model_patterns: ["gpt-*"]
```

**Credentials can live outside plugin configuration.** `api_key`, `google_service_account_json`, `aws_access_key_id`, `aws_secret_access_key`, and `aws_session_token` accept either a literal value or a whole-value `${FERRUM_PLUGIN_SECRET_<NAME>}` reference (`<NAME>` is uppercase `[A-Z_][A-Z0-9_]*`), resolved from the gateway process environment when the plugin is constructed — exactly like [`ai_stream_router`](../plugins.md#ai_stream_router)'s `api_key`. The `FERRUM_PLUGIN_SECRET_` namespace is itself materializable from `_FILE` / `_VAULT` / `_AWS` / `_AZURE` / `_GCP` sources at startup, so provider keys and a Vertex service-account private key need not be stored or replicated as configuration rows and can rotate without a config write. A `${...}` reference to any variable outside that namespace, or to an unset or empty one, is refused at configuration admission, and diagnostics never echo the reference or its value. The resolved value is screened exactly like a literal (a static credential must be a valid HTTP header value). A referenced AWS key pair counts as provider-config credentials, so it is not subject to the [ambient AWS endpoint scope](serverless_function.md#ambient-aws-credential-scope). Because resolution reads the environment of the process that builds the plugin, the variable must also be set where configuration admission runs (for example the control plane) for that admission to succeed.

With it enabled, `before_proxy` claims the streaming request, commits exactly one provider, and rewrites the routing decision through the request's route-override fields so the **normal proxy dispatch path** relays the provider's SSE incrementally. On a proxy with backend-path policy, this hook runs in the deferred pass only after the effective target path is authorized; provider I/O still waits for finalized request egress after all final-body policy. Time to first token, client-disconnect cancellation, byte budgets, retained-response ceilings, and shutdown accounting all come from the shared streaming response machinery rather than a plugin-private relay; the plugin itself creates no queues, channels, or detached tasks.

**The provider commit boundary is fail-closed.** Fallback across providers happens **only** during pre-commit selection, before a single downstream-visible byte exists — an open circuit breaker, a streaming-ineligible provider, or an unusable endpoint moves to the next matching provider in priority order, and `ai_federation.streaming_provider_attempts` records how many were considered. After the claim is written the provider, credential, destination, backend TLS, DNS decision, and backend-visible query are committed exactly once:

- a **non-2xx** provider response still carries a real status and is relayed as the provider's own error envelope; no second provider is tried;
- a failure once body bytes are committed can only **truncate**, so the stream ends early. When the plugin's stream guard finds the fault, it sends one gateway-authored terminal SSE `error` event; a provider connection that breaks or times out can end the stream without one. A second provider is **never** spliced into the same logical stream.

**Streaming eligibility is narrow by design.** A provider may serve a stream only when its native streaming wire format already **is** the OpenAI Chat Completions SSE contract — `openai`, `mistral`, `xai`, `deepseek`, `meta_llama`, `hugging_face`, `azure_openai` — and its credential is a static request header. `anthropic`, `google_gemini`, `google_vertex`, `aws_bedrock`, and `cohere` need provider-native SSE translation and fail closed with a field-specific `501` (`streaming_provider_representation_unsupported`); use [`ai_stream_router`](../plugins.md#ai_stream_router) for Anthropic/Gemini streaming. AWS SigV4 and Google OAuth2 providers fail closed with `streaming_provider_auth_unsupported`: SigV4 signs the exact final body that only exists *after* the claim, and OAuth2 has no per-attempt refresh boundary at this layer.

**Streaming bounds and contract enforcement.** A claimed stream retains at most one SSE event — the partial event being assembled, or, once the provider frames its completion, the terminal event alone — capped by `streaming.max_event_bytes`, so retention grows with neither stream length nor transport chunk size: the ceiling is checked on every complete and partial event *before* any of its bytes are retained or released, so a hostile multi-megabyte chunk with no event terminator is refused without being buffered. The contract guard forwards ordinary events verbatim and in order, so time to first token is unaffected.

**The terminal `data: [DONE]` event is held back until the provider's body actually ends.** A client following the OpenAI streaming contract is entitled to stop reading at `[DONE]`, so a marker released before upstream EOF could be accepted as a successful completion while the gateway went on to refuse the stream — the client would never see the error. The guard therefore retains the provider's own terminal event (bounded by the same `max_event_bytes` ceiling) and releases it **verbatim** only at a clean EOF with nothing else outstanding. Any provider byte after that retained marker — a second terminal event, a data event, a comment / `id` / `retry` line, an oversized or non-UTF-8 block, or a trailing partial line at EOF — fails the stream closed and the marker is **dropped**: the client receives one gateway-authored terminal SSE `error` event and **no completion marker at all**. "EOF" here is the end of the *response body* — the terminating chunk on HTTP/1.1 or `END_STREAM` on HTTP/2 — not the end of the connection, and providers emit it immediately after `[DONE]`, so the hold costs one read and does not affect time to first token. A provider that emits `[DONE]` and then leaves the body open is bounded by the streaming read timeout.

A truncated stream (clean EOF with no terminal marker, or a trailing partial event) fails closed the same way. Terminal detection follows the SSE field grammar: an event is terminal only when the **concatenation of all its `data` lines** is exactly `[DONE]`, so `data: [DONE]\ndata: …` is ordinary data and cannot smuggle a payload past the post-terminal check. `CR`, `LF`, and `CRLF` line endings and their legal mixed blank-line forms are all recognized. An event that is not valid UTF-8, a **duplicate** terminal marker, and an oversized event fail closed with one gateway-authored terminal SSE `error` event — no invalid or post-terminal provider byte is ever forwarded. A content-coded 2xx, or a 2xx whose `Content-Type` (as the plugin's response-header hook sees it) does not name an event stream, is refused from its response headers, before any response byte is committed, with `502` and `unsupported_content_encoding` or `unsupported_content_type`. Every diagnostic is a fixed-cardinality gateway-authored string; no provider byte, header, model, or URL is ever echoed or logged. Terminal usage is relayed unchanged (usage arrives in its own event *before* `[DONE]`), so OpenAI-compatible clients should send `stream_options.include_usage: true` to receive it.

**Streaming accounting, model resolution, timeouts, and response headers.**

- **Concurrency.** A claimed stream takes one non-queuing `max_concurrent_requests` permit and holds it for the whole life of the response — including a non-2xx provider error body that may still be streaming after response headers. It is returned exactly once on ordinary `[DONE]` completion, non-2xx body termination, client disconnect, a downstream policy cut, a backend error, a pre-header cancellation, or a fail-closed final-body rejection. Exhaustion returns the same `503` (`provider_concurrency_exhausted`) the buffered path returns.
- **Circuit breaking.** Selection reserves a real admission from the provider's circuit, so a half-open circuit still grants exactly **one** concurrent probe no matter how many streams arrive. The reservation resolves exactly once from the complete outcome: a 2xx is a circuit **success** only after the SSE guard proves a valid terminal marker; truncation, an oversized/malformed/post-terminal event, a content-coded or non-event-stream 2xx, a configured `fallback_on_status_codes` status, and a redirect are circuit **failures**; so is any provider **transport fault** — a dispatch that timed out, was reset, or was refused before a provider header arrived (proxy core answers it with a gateway-authored `502`/`504`, scored as a failure whatever `fallback_on_status_codes` lists, so a timed-out half-open probe reopens the circuit instead of closing it), and a body that dies on a read timeout, reset, or protocol error after the headers (even after a non-2xx status that would otherwise score as an answer). The fault is recognized from trusted dispatch and body provenance, never metadata, and the body-phase classes are exactly proxy core's own post-wire backend-failure set (read timeout, reset, close, protocol error, oversized body). Route deadlines are settled exactly as proxy core settles them. A body the route rule's deadline cut — the earlier of its total request deadline and the committed attempt's per-attempt budget — is neutral; it is recognized from the exact fired flag core itself uses (carried on the terminal body outcome by the HTTP/1.1/HTTP/2 body wrapper, the native HTTP/3 relays, and the HTTP/3 cross-protocol bridge), never from a clock, so a provider reset or timeout recorded without that flag scores as a failure however late the termination hook runs. Before the response head, core's own charge decides: a route deadline that expired while the provider held the attempt is charged to the provider (recorded as `read_write_timeout`) and scores a failure, while one that expired before any backend held the request is recorded as the neutral `dispatch_policy_rejected`. Other gateway policy cuts stay neutral too: a client disconnect, an authorization-lifetime termination, and gateway-local refusals (policy, size-limit, buffer-capacity, connection-limit, and trust refusals); an ordinary non-fallback `4xx` the provider chose to return is a success, exactly as the buffered path scores it. A non-2xx verdict is known at response headers but applied only when the error body ends or the claim drops, so a client disconnect after those headers still preserves the provider score rather than treating the exchange as cancelled. Cancellation before headers frees the half-open slot without scoring the circuit at all.
- **Model mapping.** `model_mapping` and `default_model` apply to streams: the claim owner rewrites the final provider-visible top-level `model` to the resolved value and re-asserts `stream: true`. The same rewrite performs the `text_only_with_warning` reduction when the committed provider is configured for it, so the non-text parts never reach the provider. A body with duplicate JSON members is deliberately **not** rewritten (rewriting would collapse the ambiguity) and still fails closed at the final-body hook. A request with a member name in [another letter case](../plugins.md#member-names-in-another-letter-case) is refused with `400`, streamed or not.
- **Timeouts.** The committed provider's `connect_timeout_seconds` and `read_timeout_seconds` become the streaming route's dispatch budgets, replacing the matched proxy's `backend_connect_timeout_ms` / `backend_read_timeout_ms`. **`read_timeout_seconds` is a whole-exchange bound on this path** — the shared reqwest dispatch applies it from connect through the last response body byte, not as a per-chunk inactivity timer — so a generation that legitimately runs longer than the provider's per-call budget needs `streaming.read_timeout_seconds`, where `0` removes the gateway-imposed bound entirely. TLS and DNS policy are unchanged: the claim still commits explicit verifying backend TLS for an `https` provider and revokes any inherited `dns_override`.
- **Response headers.** Provider response headers on a claimed stream are reduced at the origin response-header boundary to the same bounded safe allowlist the buffered path publishes (`retry-after`, provider request-id fields, `x-ratelimit-*` / `ratelimit-*` families and the combined IETF `ratelimit` field), with values length-capped, control characters refused, names lower-cased, and a hard count cap. Provider `Set-Cookie`, `Location`, auth challenges, validators/digests/checksums, `Alt-Svc`/`Link` steering, and unknown custom metadata never reach the client. The gateway then authors `Content-Type: text/event-stream` and `Cache-Control: no-cache` and drops provider framing. Because the reduction runs *before* the `after_proxy` chain, gateway response plugins (CORS, `security_headers`, correlation/tracing, rate-limit headers) add their own headers normally.

**Streaming changes composition.** Enabling `streaming` makes the plugin declare a backend-boundary header policy and request header/destination mutation, so it cannot be composed with `request_deduplication` or `response_caching` on the same proxy — a `before_proxy` fingerprint cannot witness the final provider boundary. A claimed stream mints the same private provider claim `ai_stream_router` uses, so `request_mirror`, `serverless_function`, `mcp_gateway`, and `mesh_route_dispatch` stand down on it identically, and `enforce_final_backend_header_policy` plus `on_final_request_body_with_context` re-assert the credential, destination, and committed model over the finalized backend-visible request. Non-streaming federation behavior is unchanged when the block is absent.

**Streaming destinations are `adaptive_concurrency` route keys.** A claimed stream dispatches through the proxy to the committed provider, so an `adaptive_concurrency` policy on the same proxy limits each streaming-eligible provider's host and port as a route-override destination. A reload that changes one of those destinations, or the provider priority, weight, model patterns, or `multimodal_mode`, or the plugin's `fallback_enabled`, `fail_on_missing_model`, or `fail_on_no_matching_provider` that choose between them, or the plugin config's `trigger` (which decides whether a request reaches the plugin at all), starts a fresh tracking space for that policy instead of carrying learned limits over to a different backend. Edits that leave every destination and its selection unchanged, such as timeouts, `streaming.max_event_bytes`, `fallback_on_status_codes`, or a `base_url` path, keep the learned limits. A provider `circuit_breaker` is deliberately outside this route definition: adding, editing, or removing one keeps the learned limits, because an open breaker moves streams to the next provider by health at request time, and every provider that could take the stream is already a route key. Toggling `streaming` off and back on resets tracking each time, since the plugin stops and then resumes writing route overrides. With `streaming` disabled the plugin never reaches proxy dispatch and is ignored here.

Config fields named `stream`, `streaming_enabled`, or `enable_streaming` are still rejected during plugin validation, and a per-provider `streaming` key is rejected too: streaming is configured once at the root.

**Model routing fails closed by default.** JSON POST requests with no final body, malformed/non-UTF-8 JSON, malformed supported tool/stop shapes, or no top-level string `model` field are rejected with an OpenAI-shaped `400`. Model identifiers are limited to 256 ASCII bytes and the characters used by ordinary provider IDs (`A-Z`, `a-z`, digits, `.`, `_`, `-`, `:`, `/`, `+`); traversal, URL userinfo/query/fragment syntax, whitespace, and controls are rejected. Requests whose valid `model` does not match any provider are rejected with an OpenAI-shaped `404`. Set `fail_on_missing_model: false` or `fail_on_no_matching_provider: false` only when intentional pass-through to the normal backend is required.

**The fail-closed guarantee is scoped to HTTP JSON POSTs.** Other methods and non-JSON content types continue to the backend; native gRPC is outside the plugin's protocol set. `ai_federation` is therefore not an authorization boundary, and the backend must remain independently protected.

**Authentication rejects share the OpenAI error envelope.** When `ai_federation` or `ai_stream_router` is effective on a proxy, gateway-authored authentication `401` responses from the shared authentication phase — missing credentials (`code: missing_api_key`) and invalid or unknown credentials from `key_auth`, `jwt_auth`, `jwks_auth`, `basic_auth`, `hmac_auth`, `ldap_auth`, `mtls_auth`, `oauth2_introspection`, and `oidc_relying_party` (`code: invalid_api_key`) — are rewritten to the same nested `{"error":{"message","type","param","code"}}` shape the AI plugins use for their own rejects. Status codes and `WWW-Authenticate` challenges are unchanged. Authorization rejects (`access_control`, `rate_limiting`, and other `authorize`-phase plugins) and non-`401` authentication outcomes (for example `ldap_auth` dependency `500`s or oversized-principal `403`s) keep Ferrum's flat or plugin-specific bodies.

**Final-body dispatch preserves admission ordering.** All `before_proxy` admission hooks and configured request-body transforms run before federation makes provider I/O. When route-sensitive backend-path policy is active, the gateway first pins the selected target, authorizes and charges its backend-effective method exactly once, and completes deferred `before_proxy` hooks; federation then runs before backend-only admission, circuit breaking, and transport. A `RejectBinary` from the final hook still replaces normal backend dispatch. Mixed-traffic proxies should use the explicit pass-through flags or isolate AI traffic on a dedicated proxy.

**Response guardrails still apply.** Successful synthetic responses returned by `ai_federation` are passed through the normal buffered response-side hooks before reaching the client. This means response-side `ai_semantic_firewall`, `ai_response_guard`, response body transforms, and final-response hooks inspect the normalized provider body. `ai_federation` still writes token metadata directly, and `ai_rate_limiter` records those tokens through its rejection-path `after_proxy` hook.

**Token metering.** Federation's provider dispatch occurs after the normal `before_proxy` admission phase, so an `ai_rate_limiter` on the same proxy can pre-reserve before any provider call without a priority override. Successful provider usage is written to `ai_total_tokens`, `ai_prompt_tokens`, and `ai_completion_tokens`; the rejection-path `after_proxy` hook reconciles that reservation using the original `ai_federation_status`. `charge_estimate` and `warn` work for usage-less federation responses; the synthetic rejection-path limitation for `on_unmetered_response: reject` is documented in [`ai_rate_limiter`](ai_rate_limiter.md).

**Provider usage-metadata expectations.** Metering accuracy depends on the
provider returning a usage object that `ai_federation` / `ai_rate_limiter` can
read: OpenAI-shaped `usage.{prompt,completion,total}_tokens`, Anthropic
`usage.{input,output}_tokens`, Google/Gemini
`usageMetadata.{prompt,candidates,total}TokenCount`, Bedrock Converse
`usage.{input,output,total}Tokens`, and Cohere v2 `usage.tokens.{input,output}`.
When usage is absent, the request falls to `on_unmetered_response`. Streamed
clients are metered by `ai_rate_limiter` from the response stream rather than
from a buffered federation body — `ai_federation`'s streaming path relays
provider events unchanged — so configure OpenAI-compatible callers with
`stream_options.include_usage: true` so a final usage signal is emitted.

**Synthetic-path hook ordering (known divergence).** On the governed synthetic short-circuit path (any plugin-generated 2xx surfaced via `RejectBinary`, including `ai_federation` / `ai_semantic_cache` / `response_mock` bodies, plus final 2xx-5xx `serverless_function` terminate responses) the response-**body** hooks (`on_response_body`, body transforms, `on_final_response_body`) run **before** the `after_proxy` reject hooks, whereas on the normal backend path `after_proxy` runs **before** the body transforms. Provider/protocol normalization is deliberately skipped: a synthetic body is owned by the short-circuiting plugin and is already in its client-visible representation, so request metadata left by an earlier provider router must not reinterpret it as backend-native bytes. This is a deliberate trade-off: the body hooks may *replace* the response when a guardrail rejects the synthetic body, so `after_proxy` must run exactly once and last — over the final response — to preserve one-shot response state (e.g. an `oidc_relying_party` rotated session cookie or a `response_transformer` route override) that would otherwise be consumed against a discarded synthetic response. The consequence is that a body transform which depends on a header/metadata mutation made by an `after_proxy` hook (for example `response_transformer` rewriting `Content-Type` before its JSON body rules) can behave differently on a synthetic response than on an equivalent backend response. If you need such a transform applied identically, drive it from `before_proxy`/body-side configuration rather than from `after_proxy` header mutations on the synthetic path.

**Multimodal content is explicit.** OpenAI Chat Completions content arrays may contain text plus non-text parts such as `image_url`. Provider configs accept `multimodal_mode`:

| Mode | Behavior |
|---|---|
| `reject` | Reject matched requests containing non-text content parts with HTTP `400`. |
| `translate` | Preserve supported non-text parts by converting them to the provider-native request format. Unsupported parts are rejected with HTTP `400`. |
| `text_only_with_warning` | Intentionally drop non-text parts, send only text, log a warning, and set `ai_federation_multimodal_*` metadata. |

Translated providers default to `reject` unless configured otherwise. OpenAI-compatible providers and Cohere default to `translate` because their outbound request shape preserves OpenAI-style content parts instead of flattening them.

Multimodal capability is provider-specific, so a per-provider multimodal rejection (a `reject`-mode provider, or a `translate`-mode provider that cannot translate a specific part — e.g. AWS Bedrock with an HTTP(S) image URL or an unsupported image format) does **not** abort the fallback chain when `fallback_enabled` is set. The request falls through to the next matching provider exactly like a translation failure does, so a mixed list (e.g. a `reject`-mode provider followed by a `translate`-mode one) can still serve the image from the later provider. If **every** matching provider declines the request at the multimodal policy gate and no provider was ever dialed, the caller receives the final HTTP `400`.

**The policy governs streamed requests identically.** With the `streaming` block enabled, `multimodal_mode` is evaluated during pre-commit provider selection, so a `stream: true` request is held to the same provider boundary as a buffered one: a `reject`-mode provider declines it and the next matching provider is considered exactly as above, and a `text_only_with_warning` provider has the non-text parts removed from the provider-visible body before dispatch, with the same `ai_federation_multimodal_*` metadata recorded for the committed provider. Because that path forwards the client's own body rather than building a provider request, the finalized body is re-checked at the egress boundary: non-text content that a later request-body transform reintroduced fails closed with an OpenAI-shaped `400` (`multimodal_policy_violation`) rather than reaching the provider. A provider that cannot stream at all still reports its own `501` first.

**Provider result and fallback contract.** Provider and OAuth response bodies are collected with explicit bounds (8 MiB per provider by default, 64 KiB for OAuth); provider-native request serialization is capped at 64 MiB, and normalized JSON serialization is held to the per-provider response limit so translation/escaping cannot create an unbounded body. Redirects are never followed, and provider `3xx` status codes are preserved when final. Successful `2xx` bodies must match the selected provider's documented shape; a fully received success that cannot be normalized fails with `502` (`response_normalization_failed`) without calling another provider. That generation has already committed, so its original provider/status and non-replayable idempotency tombstone are retained. Neither `fallback_on_protocol_errors` nor the ambiguous-outcome opt-in permits replay of this completed operation, and `2xx` values are rejected in `fallback_on_status_codes`. Safe `Retry-After`, request-ID, and rate-limit headers are forwarded within count/value bounds; cookie, credential, location, hop-by-hop, and unrecognized headers are removed.

Transport fallback is replay-safe by default. DNS, connect, and TLS failures proven to occur before the POST reached the wire may fall through. Timeouts, resets, and response-stream failures are ambiguous and return `502` without another model invocation. `fallback_on_ambiguous_errors: true` is an explicit duplicate-call/duplicate-charge opt-in. Oversized responses are never retried.

**Buffered provider errors use a fixed envelope.** On the buffered path a provider non-2xx response body is never relayed to the client. Whether the status is final or a fallback-eligible status on the last attempt, the client receives `{"error":{"message":"Upstream provider returned status <N>","type":"upstream_error","param":null,"code":"upstream_error"}}` with the provider's real status and the bounded safe provider headers (`Retry-After`, request IDs, rate-limit fields). The provider's own machine-readable error (`context_length_exceeded`, `insufficient_quota`, an Anthropic `invalid_request_error` detail, a Bedrock `ValidationException` message) is deliberately discarded, because provider error bodies can echo request content or internal detail. Clients that branch on `error.code` should branch on the HTTP status (and `Retry-After`) instead behind buffered federation. A claimed stream differs: its non-2xx response is relayed as the provider's own error envelope.

**Error codes.** Every error that the plugin writes itself has the OpenAI shape `{"error":{"message","type","param","code"}}`. The table gives the typical cause of each code. "Stream" means a request claimed by the `streaming` block.

| Status | `error.code` | Meaning |
| --- | --- | --- |
| `400` | `missing_request_body` | There is no final UTF-8 body to route. |
| `400` | `invalid_json` | The body is not valid JSON. |
| `400` | `missing_model` | `model` is missing. For a stream also: `model` is empty or not a string. |
| `400` | `invalid_model` | `model` is not a usable identifier, for example because it is empty, not a string, too long, or has a character that is not allowed. For `google_gemini`, `google_vertex`, and `aws_bedrock` the model is part of the URL, so after `model_mapping` it may have only letters, digits, `.`, `_`, `-`, and `:`. |
| `400` | `invalid_request` | The messages, tools, or another checked field have a wrong shape. |
| `400` | `provider_translation_failed` | No provider was called, because the request cannot be translated for it or its `multimodal_mode` refuses the content. |
| `400` | `model_policy_violation` | Stream: the final body cannot be checked or no longer matches what was selected, for example because a later plugin changed `model` or `stream`. |
| `400` | `multimodal_policy_violation` | Stream: the final body has content that the `multimodal_mode` of the selected provider refuses. |
| `404` | `model_not_found` | No provider matches the model. |
| `500` | `provider_policy_violation` | Stream: the selected provider or its destination changed after the selection. |
| `501` | `streaming_not_supported` | The request has `"stream": true`, but the plugin did not claim it, for example because `streaming` is not enabled. |
| `501` | `streaming_provider_representation_unsupported` | A provider that was tried cannot stream: its native stream is not in the OpenAI format. |
| `501` | `streaming_provider_auth_unsupported` | A provider that was tried cannot stream: it needs request signing or an OAuth2 token. |
| `501` | `streaming_provider_endpoint_unsupported` | A provider that was tried cannot stream: its endpoint cannot be used as a streaming destination. |
| `502` | `provider_request_failed` | The call failed before the provider received the request. |
| `502` | `ambiguous_provider_outcome` | The call failed after the provider may have received it. A retry can run the model twice. |
| `502` | `provider_response_too_large` | The provider response, or its normalized form, is over `max_response_body_bytes`. |
| `502` | `response_normalization_failed` | The provider answered `2xx` with a body that does not have its documented shape. |
| `502` | `response_serialization_failed` | The normalized response could not be written. |
| `502` | `unsupported_content_type` | Stream: the provider answered `2xx` without an event stream. |
| `502` | `unsupported_content_encoding` | Stream: the provider answered `2xx` with a compressed stream. |
| `502` | `provider_error` | No matching provider could serve the request, and no other code applies. |
| `503` | `provider_circuit_open` | The circuit of the selected provider is open and `fallback_enabled` is `false`, or no matching provider could be called because of open circuits. |
| `503` | `provider_concurrency_exhausted` | `max_concurrent_requests` requests are already being served. |
| The provider's status | `upstream_error` | A provider that is called without streaming answered with a status other than `2xx`. |

When several providers were called and all failed, the client gets the error of the last one. `fail_on_missing_model: false` passes a request on when it has no body, no valid JSON, or no string in `model`; a string that is not a usable identifier, the empty string included, still gets `invalid_model`. `fail_on_no_matching_provider: false` passes a request on instead of answering `model_not_found`.

A stream that fails after it has started keeps its status, and no `data: [DONE]` follows. When the plugin's stream guard finds the fault, for example an oversized event or a missing `[DONE]`, the stream ends with one `event: error` whose `error.code` is `provider_stream_failed`. A provider connection that breaks or times out can end the stream without this event.

**Generation-control support matrix.** OpenAI-compatible providers and Cohere receive the client body unchanged, so every OpenAI field reaches them (and the provider validates it). The translating adapters build the native request from an explicit field set, so every other semantic control is either mapped or refused — never silently dropped:

| OpenAI field | `google_gemini` / `google_vertex` | `anthropic` | `aws_bedrock` |
|---|---|---|---|
| `messages`, `max_tokens` / `max_completion_tokens`, `temperature`, `top_p`, `stop`, `tools`, `tool_choice` | mapped | mapped | mapped |
| `response_format` `json_object` | `generationConfig.responseMimeType: application/json` | refused | refused |
| `response_format` `json_schema` (a `schema` object is required) | `responseMimeType: application/json` + `responseJsonSchema` (the client schema unchanged); a `strict: true` schema must stay inside the enforced subset below | refused | refused |
| `n` > 1 | `candidateCount` (every candidate becomes a choice) | refused | refused |
| `seed` | `seed` | refused | refused |
| non-zero `presence_penalty` / `frequency_penalty` | `presencePenalty` / `frequencyPenalty` | refused | refused |
| `parallel_tool_calls: false` (with tools) | refused | `tool_choice.disable_parallel_tool_use: true` | refused |
| `logprobs: true`, `top_logprobs`, non-empty `logit_bias`, `tools[].function.strict: true`, `reasoning_effort`, `reasoning`, `verbosity`, `audio`, `prediction`, `web_search_options`, legacy `functions` / `function_call`, non-text `modalities` | refused | refused | refused |

**Strict schemas on Gemini/Vertex.** Google enforces only a documented JSON Schema subset in `responseJsonSchema` and silently ignores the rest (its structured-output guide lists `minLength`/`maxLength`, `minProperties`/`maxProperties`, `uniqueItems`, `contains`, `minContains`, and `maxContains` as ignored). A `json_schema` with `strict: true` is therefore screened recursively — through `properties`, `$defs`, `items`, `prefixItems`, `anyOf`, and `additionalProperties`, to a depth of 32 — and every keyword must be one of `type`, `title`, `description`, `enum`, `format` (only `date-time`, `date`, `time`), `anyOf`, `$ref`, `$defs`, `properties`, `required`, `additionalProperties`, `items`, `prefixItems`, `minItems`, `maxItems`, `minimum`, `maximum`. References are held to Google's documented restrictions as well: a `$ref` node carries no sibling keyword (only the root may pair its `$ref` with the `$defs` it points into), it must name `#` or an existing root `#/$defs/<name>` entry, `$defs` may appear only at the root (and is screened like any other subschema), and the reference graph must be acyclic — Google honours recursion only through optional properties, so a strict schema with any recursive reference is refused rather than guessed at. Any other keyword or reference shape makes the strict schema unrepresentable and it is refused like any other control (naming the keyword, never a schema value). The list is deliberately conservative; a non-strict schema (`strict` absent or `false`) is guidance and is forwarded unchanged. `ai_stream_router` applies this same screen (one shared implementation), so a strict schema gets the same answer on a buffered and a streaming route. A `json_schema` without a `schema` object is malformed and is refused on every adapter rather than downgraded to JSON-object mode. Reasoning controls are refused rather than mapped because their native equivalents (Gemini `thinkingLevel` / `thinkingBudget`, Anthropic thinking budgets) are model-family specific, so any translation would substitute a setting the client never chose.

Neutral values (`response_format` `text`, `n: 1`, zero penalties, `logprobs: false`, an empty `logit_bias`, `parallel_tool_calls: true`, `strict: false`, `modalities: ["text"]`) are accepted everywhere. A refusal happens during request translation, before any provider I/O, and behaves like any other translation failure: with `fallback_enabled` the next matching provider is tried (so a mixed list falls through to a provider that can represent the control), and when no provider was dialed the caller receives `400` (`provider_translation_failed`) naming the field. Informational fields with no generation effect (`user`, `metadata`, `store`, `service_tier`, `stream_options`, and similar) are not forwarded to the translating adapters.

**Tool calls, candidates, and stop values.** Supported assistant tool calls and tool-result messages are mapped to Anthropic `tool_use`/`tool_result`, Gemini `functionCall`/`functionResponse`, and Bedrock `toolUse`/`toolResult`; native tool responses normalize back to OpenAI `tool_calls`. All supported text blocks are concatenated in provider order, parallel tool calls retain their relative order in `message.tool_calls`, and every Gemini candidate becomes a stable-index OpenAI choice. Cross-type text/tool interleaving is represented by Chat Completions' separate `content` and `tool_calls` fields rather than discarded. Unsupported or malformed blocks fail explicitly. Request tool calls follow the rules `ai_stream_router` uses (one shared implementation): `"tool_calls": null` is treated as absent, a tool-call `id` and a tool message's `tool_call_id` are non-empty and at most 128 bytes, a function name is 1–64 ASCII letters, digits, `_`, or `-`, and each `arguments` string is at most 256 KiB and must encode a JSON object. A scalar OpenAI `stop` becomes a one-element array only in native array-only fields; arrays are preserved, with at most four non-empty sequences of at most 1024 characters. Bedrock has no native disabled tool choice, so `tool_choice: none` is represented by omitting `toolConfig` entirely — the request succeeds with no tool available to the model. Cohere v2 accepts only `REQUIRED` and `NONE` and expresses automatic selection by omission, so `auto` drops the field, `required` and `none` become the native enum (a `none` with no declared tools drops the field too, since there is nothing to disable), and a named function choice — which Cohere cannot represent — is rejected with `400` before dispatch rather than forwarded as a selection the provider would refuse.

**Native request-field naming.** Cohere v2 receives the request under its own field names: an OpenAI `max_completion_tokens` becomes Cohere `max_tokens` (an explicit `max_tokens` wins when a client sends both, exactly as the Bedrock adapter resolves the same pair), and `top_p` becomes `p`. Both values are forwarded unchanged rather than clamped into the provider's documented range, so an out-of-range setting is that provider's own validation error instead of a silently substituted different setting.

**Output bound and sampling numbers.** These follow the rules `ai_stream_router` uses (one shared implementation). A JSON `null` `max_tokens`, `max_completion_tokens`, `temperature`, or `top_p` is treated as absent, so `{"max_tokens": null, "max_completion_tokens": 256}` forwards a bound of 256. A present non-null `max_tokens` / `max_completion_tokens` must be a positive integer, and a present non-null `temperature` / `top_p` must be a number; a string, a float or non-positive output bound, or any other mistyped value is rejected with an OpenAI-shaped `400` rather than forwarded, dropped, or replaced. When a request sets neither output-bound field, Anthropic (which requires one) receives `max_tokens: 4096`; Gemini, Bedrock, and Cohere receive no bound and apply their own model default.

Gemini function calls do not carry an OpenAI call ID in the native response shape, so federation generates a response-local OpenAI ID. A later `role: tool` message is mapped back to the Gemini function name by finding that ID in the assistant transcript supplied by the client. Anthropic, Bedrock, and Cohere preserve provider call IDs directly. Parallel calls are retained for every native adapter.

**Gemini thought signatures survive the tool-call round trip.** Gemini 3 thinking models (Gemini API and Vertex AI) attach an opaque `thoughtSignature` to a `functionCall` part and reject the next function-calling turn with `400` when that signature is missing. Federation exports it on the OpenAI tool call using Google's OpenAI-compatibility convention, `tool_calls[i].extra_content.google.thought_signature`, and when the client sends that assistant message back it restores the exact signature on the reconstructed native `functionCall` part. Clients must send the assistant message back with each tool call's `extra_content` intact (the same requirement Google's own OpenAI-compatible endpoint imposes); a client that rebuilds tool calls from `id`/`function` alone drops the signature. The signature is bounded at 64 KiB, must be a non-empty string (a malformed value is refused with `400` rather than sent unsigned), and is never logged; an explicit `null` at any level of the extension is treated as absent. Signatures Gemini attaches to plain text parts — including the text part of a candidate that also carries function calls — are not carried: Google's thought-signature contract places the enforced signature on the (first) `functionCall` part and states that a signature on a non-function-call part is optional, that omitting it "won't cause an error", and that the API does not strictly enforce validation for it ([Vertex AI thought signatures](https://docs.cloud.google.com/vertex-ai/generative-ai/docs/thought-signatures)). OpenAI Chat Completions has no per-text-part slot to carry it, and moving it onto a different part would change what the provider validates. Other adapters ignore the extension, and OpenAI-compatible providers receive the client body unchanged.

**Supported providers:**
- **OpenAI-compatible** (send OpenAI format directly): OpenAI, Mistral, xAI (Grok), DeepSeek, Meta Llama, Hugging Face, Azure OpenAI
- **Requires translation**: Anthropic (Messages API), Google Gemini, Google Vertex AI (OAuth2), AWS Bedrock (Converse API, SigV4), Cohere v2

**Multimodal support matrix:**

| Provider type | Default mode | `translate` support |
|---|---|---|
| `openai`, `azure_openai`, `mistral`, `xai`, `deepseek`, `meta_llama`, `hugging_face` | `translate` | Sends OpenAI content parts unchanged; provider/model decides whether each part is supported. |
| `cohere` | `translate` | Preserves OpenAI-style content parts in the Cohere v2 Chat request; provider/model decides whether each part is supported. |
| `anthropic` | `reject` | Converts user/assistant `image_url` parts to Anthropic image blocks: HTTP(S) URLs use URL sources and data URLs use base64 sources. Only `jpeg`/`png`/`gif`/`webp` data-URL media types are accepted; other types (e.g. `svg+xml`) are rejected with HTTP `400`. Non-text system/developer parts are rejected. |
| `google_gemini` | `reject` | Converts user/assistant `image_url` parts to Gemini parts: data URLs become `inlineData` blocks and `gs://` GCS URIs / Files API URIs become `fileData` blocks. Only `jpeg`/`png`/`webp`/`heic`/`heif` image media types are accepted (`svg+xml`/`bmp`/`tiff`/`gif` are rejected with HTTP `400`). `fileData.mimeType` is required by Google whenever `fileUri` is set, so it is resolved from the URI extension or an explicit `image_url.mime_type` field; an extensionless Files API URI without `mime_type` is rejected with HTTP `400`. Arbitrary HTTP(S) image URLs are rejected with HTTP `400` because the plugin does not fetch/inline remote images. Non-text system/developer parts are rejected. |
| `google_vertex` | `reject` | Same Gemini `generateContent` request shape, media-type set, and `fileData.mimeType` handling as `google_gemini`; arbitrary HTTP(S) image URLs rejected with HTTP `400`. Non-text system/developer parts are rejected. |
| `aws_bedrock` | `reject` | Converts **user-message** data URL `image_url` parts to Bedrock Converse image blocks; only `png`/`jpeg`/`gif`/`webp` media types are accepted. Images in `assistant` (or system/developer) messages are rejected with HTTP `400` because the Converse `Message` API only allows image content on `user` messages. HTTP(S) image URLs and unsupported formats are rejected with HTTP `400` because Converse requires supported image bytes. |

| Parameter | Type | Default | Description |
|---|---|---|---|
| `providers` | Array | _(required)_ | Array of provider configurations (see below; maximum 128) |
| `fallback_enabled` | Boolean | `true` | Try next provider on failure |
| `fallback_on_status_codes` | Array | `[429, 500, 502, 503]` | Non-2xx HTTP status codes that trigger fallback; success codes are rejected at configuration admission |
| `fallback_on_network_errors` | Boolean | `true` | Proven pre-wire DNS/connect/TLS failures trigger fallback |
| `fallback_on_protocol_errors` | Boolean | `true` | Redirect responses may fall through; completed 2xx normalization failures never replay |
| `fallback_on_ambiguous_errors` | Boolean | `false` | Explicitly allow duplicate-prone replay after an ambiguous POST outcome |
| `fail_on_missing_model` | Boolean | `true` | Reject JSON POST requests whose body cannot be inspected as JSON or lacks a top-level string `model` field. Set to `false` only to explicitly pass such requests through to the normal backend |
| `fail_on_no_matching_provider` | Boolean | `true` | Reject requests whose `model` does not match any provider. Set to `false` only to explicitly pass unsupported models through to the normal backend |
| `max_concurrent_requests` | Integer | `64` | Maximum simultaneous provider chains; excess requests fail with `503` |

**Provider configuration fields:**

| Parameter | Type | Default | Description |
|---|---|---|---|
| `name` | String | _(required)_ | Unique provider name for logging |
| `provider_type` | String | _(required)_ | One of: `openai`, `anthropic`, `google_gemini`, `google_vertex`, `azure_openai`, `aws_bedrock`, `mistral`, `cohere`, `xai`, `deepseek`, `meta_llama`, `hugging_face` |
| `api_key` | String | _(required for most)_ | API key for authentication, as a literal or a whole-value `${FERRUM_PLUGIN_SECRET_<NAME>}` reference. Must be non-empty and a valid HTTP header value — a credential carrying a newline or control character is rejected at configuration admission rather than failing every provider call with a `502` |
| `priority` | Integer | _(index + 1)_ | Lower = tried first. Equal priorities keep configuration order unless a provider in the group sets `weight` |
| `weight` | Integer | _(unset)_ | Optional weighted-selection share, `1`–`1000`. When any provider in the leading equal-`priority` group of a request's matching providers sets it, the **first** attempt is chosen at random in proportion to the weights (an unset weight counts as `1`; a provider whose circuit cannot currently admit gets no share, nor does one whose `multimodal_mode` refuses the request's content parts or, on the streaming path, a streaming-ineligible provider, so its share is spread over the providers that can serve the request), and the remaining attempts keep the deterministic priority/configuration order. A random value is drawn only when at least two providers of that group can take the first attempt. Applies to buffered and streaming selection. With no `weight` anywhere, selection is fully deterministic |
| `model_patterns` | Array | `[]` (catch-all) | Up to 128 model globs, each 1–256 ASCII bytes containing only letters, digits, `.`, `_`, `:`, `/`, `+`, `-`, and `*`, with no `..` sequence (e.g., `["claude-*"]`). `*` is the only wildcard, matches any run of characters except URL-structural separators (`/ ? # & \`) and whitespace, and the pattern is anchored at both ends — so `*mini` matches `model-mini` and `mini-mini` alike, and never matches `mini-pro` |
| `model_mapping` | Object | `{}` | Up to 1024 valid client model IDs mapped to provider-native names |
| `default_model` | String | _(none)_ | Default model when no mapping matches |
| `multimodal_mode` | String | Provider-specific | One of `reject`, `translate`, `text_only_with_warning`; controls handling of non-text OpenAI content parts |
| `connect_timeout_seconds` | Integer | `5` | Per-provider TCP + TLS handshake timeout for outbound provider calls (`1`–`86400`) |
| `read_timeout_seconds` | Integer | `60` | Overall per-request deadline for outbound provider calls (`1`–`86400`; a larger budget would let one hanging provider hold a `max_concurrent_requests` permit indefinitely) |
| `max_response_body_bytes` | Integer | `8388608` | Bounded provider response collection (maximum `67108864`) |
| `base_url` | String | _(provider default)_ | Custom endpoint, used as the **complete request URL**: the plugin appends no provider path or model. Buffered calls go to exactly this URL; a claimed stream uses its scheme, host, port, and path and can add the request's effective query (see **`base_url` is the complete request URL** below the provider-specific fields). Needs an explicit lowercase `https://` or `http://` scheme; userinfo, query, and fragment are rejected |
| `allow_plaintext` | Boolean | `false` | Permit an explicit `http://` base URL; HTTPS remains the safe default |
| `circuit_breaker` | Object | _(disabled)_ | Optional **provider-local** passive circuit with `failure_threshold` (3), `cooldown_seconds` (30), and `success_threshold` (1). This is not the proxy `circuit_breaker` object (`CircuitBreakerConfig`), whose canonical field is `timeout_seconds` (`cooldown_seconds` is only an input alias there). |

**Azure OpenAI additional fields:** `azure_resource`, `azure_deployment`, `azure_api_version` (default `"2024-06-01"`).

**Google Vertex additional fields:** `google_project_id`, `google_region`, `google_service_account_json`.

**AWS Bedrock additional fields:** `aws_region`, `aws_access_key_id`, `aws_secret_access_key`, `aws_session_token`, `allow_custom_endpoint_with_ambient_credentials` (Boolean, default `false`). Credentials fall back to standard AWS environment variables (`AWS_DEFAULT_REGION` / `AWS_REGION`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`). `AWS_SESSION_TOKEN` is used only when the key id and secret also come from the environment. A credential resolved from the process environment may only be signed for an official Amazon Bedrock Runtime endpoint of the configured region (`bedrock-runtime[-fips].<region>.amazonaws.com`, `bedrock-runtime[-fips].<region>.api.aws`, or `vpce-<id>[-<az>].bedrock-runtime[-fips].<region>.vpce.amazonaws.com` for a commercial or GovCloud region; `amazonaws.com.cn` and the dual-stack `api.amazonwebservices.com.cn` for a `cn-*` region); a `base_url` or `aws_region` outside that scope is refused at admission unless `allow_custom_endpoint_with_ambient_credentials: true` is set on the provider, and every provider call re-checks the rendered endpoint. The default endpoint is partition-aware (`bedrock-runtime.<region>.amazonaws.com.cn` for a `cn-*` region). Credentials written into the provider config are not scoped. See [Ambient AWS credential scope](serverless_function.md#ambient-aws-credential-scope).

**`base_url` is the complete request URL.** `base_url` replaces the provider's whole default request URL. It is not a base that the plugin extends, unlike the `base_url` of the OpenAI SDKs: nothing is appended, and the per-model path of `google_gemini`, `google_vertex`, and `aws_bedrock` is not rendered. Set it to the full URL that the provider's API answers on. A buffered call is POSTed to exactly that URL. A claimed stream (the `streaming` block enabled and a streaming-eligible provider) is dispatched through the proxy to the same scheme, host, port, and path, and because `base_url` carries no query, the effective backend query at the time the stream is claimed is forwarded with it. That is the client's query after any earlier plugin changes (for example a `request_transformer` rule that adds, replaces, or removes a parameter) and credential strips. A default URL that carries its own query, such as the `azure_openai` default with `api-version`, replaces the client query instead.

| `provider_type` | Default request URL (no `base_url`) | `base_url` example for a compatible endpoint |
|---|---|---|
| `openai` | `https://api.openai.com/v1/chat/completions` | `https://llm.internal.example/v1/chat/completions` |
| `mistral` | `https://api.mistral.ai/v1/chat/completions` | `https://llm.internal.example/v1/chat/completions` |
| `xai` | `https://api.x.ai/v1/chat/completions` | `https://llm.internal.example/v1/chat/completions` |
| `deepseek` | `https://api.deepseek.com/v1/chat/completions` | `https://llm.internal.example/v1/chat/completions` |
| `meta_llama` | `https://api.llama.com/v1/chat/completions` | `https://llm.internal.example/v1/chat/completions` |
| `hugging_face` | `https://router.huggingface.co/v1/chat/completions` | `https://llm.internal.example/v1/chat/completions` |
| `anthropic` | `https://api.anthropic.com/v1/messages` | `https://llm.internal.example/v1/messages` |
| `cohere` | `https://api.cohere.com/v2/chat` | `https://llm.internal.example/v2/chat` |
| `azure_openai` | `https://<azure_resource>.openai.azure.com/openai/deployments/<azure_deployment>/chat/completions?api-version=<azure_api_version>` | `https://llm.internal.example/openai/deployments/gpt-4o/chat/completions` |
| `google_gemini` | `https://generativelanguage.googleapis.com/v1beta/models/<model>:generateContent` | `https://llm.internal.example/v1beta/models/<model-id>:generateContent` |
| `google_vertex` | `https://<google_region>-aiplatform.googleapis.com/v1/projects/<google_project_id>/locations/<google_region>/publishers/google/models/<model>:generateContent` | `https://llm.internal.example/v1/projects/my-project/locations/us-central1/publishers/google/models/<model-id>:generateContent` |
| `aws_bedrock` | `https://bedrock-runtime.<aws_region>.amazonaws.com/model/<model>/converse` (`.amazonaws.com.cn` for a `cn-*` region) | `https://vpce-0123456789abcdef0.bedrock-runtime.us-east-1.vpce.amazonaws.com/model/<model-id>/converse` |

`<model>` is the model the plugin resolved for the request (after `model_mapping` and `default_model`). In a `base_url`, `<model-id>` is a placeholder you replace with the literal model ID the endpoint serves; the plugin does not substitute it. Consequences of the full-URL rule:

- A `base_url` that stops at a prefix such as `https://llm.internal.example/v1` or `https://llm.internal.example` sends every request to `/v1` or `/`. If the endpoint answers a buffered call on that path with a complete `2xx` response, read within `max_response_body_bytes`, that is not in the provider's format, the plugin returns `502` with `response_normalization_failed`. On a claimed stream, an ordinary `200` with `Content-Type: application/json` from that path is refused with `502` and `unsupported_content_type`. An error status from that path is handled like any other provider error.
- For `google_gemini`, `google_vertex`, and `aws_bedrock` the model is part of the URL, so a `base_url` pins the provider entry to the model named in that URL. Requests that resolve to a different model still go to the same URL. To serve several models through one custom endpoint, configure one provider entry per model, each with its own `base_url` and `model_patterns`.
- The URL-building fields do not affect the request URL once `base_url` is set: `azure_resource`, `azure_deployment`, and `azure_api_version` for `azure_openai`, and `google_region` and `google_project_id` for `google_vertex`. `azure_resource`, `azure_deployment`, `google_project_id`, and `google_region` are still required and validated. Because `base_url` cannot carry a query, a buffered call to an Azure endpoint reached through `base_url` carries no `api-version` query parameter, so the endpoint must accept a request without one. On a claimed stream the effective query is forwarded as described above, so an `api-version` present in it when the stream is claimed reaches the endpoint on streams only. `azure_api_version` is optional (default `2024-06-01`) and is still validated when `base_url` is set, but it is not sent. `aws_region` is still used for SigV4 signing and for the ambient-credential endpoint scope described above.

**Example configuration:**

```yaml
plugin_name: ai_federation
enabled: true
config:
  providers:
    - name: anthropic-primary
      provider_type: anthropic
      api_key: "sk-ant-..."
      priority: 1
      model_patterns: ["claude-*"]
      model_mapping:
        claude-4-sonnet: "claude-sonnet-4-20250514"
      default_model: "claude-sonnet-4-20250514"
      read_timeout_seconds: 90
      max_response_body_bytes: 8388608
      circuit_breaker:
        failure_threshold: 3
        cooldown_seconds: 30
        success_threshold: 1
    - name: openai-fallback
      provider_type: openai
      api_key: "sk-..."
      priority: 2
      model_patterns: ["gpt-*", "o1-*", "o3-*"]
      default_model: "gpt-4o"
    - name: bedrock
      provider_type: aws_bedrock
      aws_region: "us-east-1"
      priority: 3
      model_patterns: ["bedrock-*"]
      model_mapping:
        bedrock-claude: "anthropic.claude-3-sonnet-20240229-v1:0"
  fallback_enabled: true
  fallback_on_status_codes: [429, 500, 502, 503]
  fallback_on_protocol_errors: true
  fallback_on_ambiguous_errors: false
  max_concurrent_requests: 64
  fail_on_missing_model: true
  fail_on_no_matching_provider: true
```

Legacy pass-through is explicit opt-in:

```yaml
plugin_name: ai_federation
enabled: true
config:
  fail_on_missing_model: false
  fail_on_no_matching_provider: false
  providers:
    - name: openai
      provider_type: openai
      api_key: "sk-..."
      model_patterns: ["gpt-*"]
```

Use this only when the normal backend has equivalent authentication, model allow-listing, rate limits, prompt/body validation, and logging. Otherwise a request with an uninspectable body, no valid `model`, or an unsupported `model` can avoid the federated provider path entirely.

**Cross-plugin synergy:** Works with all other AI plugins on the same proxy:
- `ai_transcript_audit` (2740) stages transcript capture before request deduplication and guardrails; `ai_prompt_shield` (2925) scans/redacts PII before federation
- `ai_semantic_firewall` (2968) blocks semantic prompt injection, exfiltration, tool-abuse, and topic-policy violations before semantic cache or federation
- `ai_request_guard` (2975) validates model, tokens, temperature before federation
- `ai_prompt_compressor` (4055) boundedly shortens admitted OpenAI Chat/Text Completions plaintext, stages compatible metadata while limiting private wire-result reuse to 65,536 bytes, records authoritative wire stats after request decompression, and uses a bounded representation-preserving fallback so configured preserve markers cannot bypass sanitation; successful compression rewrites reserialize the complete JSON body
- `ai_federation` (4060) routes that final transformed body to a provider from the finalized-request-egress phase, after the complete final-policy hook pass and before backend dispatch, and writes token metadata to `ctx.metadata`
- `ai_rate_limiter` (4200) records token usage from federation metadata via `applies_after_proxy_on_reject`

**Metadata and metrics:** `ai_total_tokens`, `ai_prompt_tokens`, `ai_completion_tokens`, `ai_model`, `ai_provider`, and `ai_federation_provider` use the same transaction keys as `ai_token_metrics`. Prometheus authorization for token and cost series is carried separately in private typed request state, so backend, serverless, workload-tag, and custom-header metadata cannot mint trusted usage. Federation provider types are normalized to the bounded OpenAI, Anthropic, Google, Cohere, Mistral, or Bedrock metric families without changing the raw `ai_provider` metadata consumed by logs and policy plugins. Circuit observations use `ai_federation_circuit_last_provider`, `ai_federation_circuit_last_state`, `ai_federation_circuit_open_skips`, and `ai_federation_circuit_half_open_probes`. `/metrics` exposes the provider-name-free `ferrum_ai_federation_circuits_open` gauge and `ferrum_ai_federation_circuits_{opened,closed}_total`, `ferrum_ai_federation_circuit_half_open_probes_total`, and `ferrum_ai_federation_circuit_open_skips_total` counters, plus per-provider companions labelled with the configured provider `name`: the `ferrum_ai_federation_provider_circuits_open{provider}` gauge and `ferrum_ai_federation_provider_circuits_{opened,closed}_total{provider}` counters. The `provider` label is the operator-configured name (restricted charset, at most 128 bytes and 128 providers per instance), never a model or request value, so its cardinality is bounded by configuration; instances that reuse a name share its series. The per-provider gauge entry is removed when its circuit closes or is dropped by a reload, and the counters follow the registry's stale-series TTL. Each circuit publishes both gauge families from its current state under a per-circuit lock taken only on open/close transitions, so a half-open close that races a reopen can never leave an open circuit unpublished; a close the circuit already reopened from is still counted in both transition counters. Removing/reloading an open configured circuit decrements both gauges; transition/probe logs carry only the restricted provider name, never an endpoint or credential. When `multimodal_mode: text_only_with_warning` drops non-text parts, the plugin also writes `ai_federation_multimodal_mode`, `ai_federation_multimodal_dropped_parts`, `ai_federation_multimodal_dropped_types`, `ai_federation_multimodal_dropped_roles`, and `ai_federation_multimodal_provider`.

**Metadata of a streamed request.** With `streaming.enabled: true`, a request that the plugin claims typically also writes these keys into the transaction log:

| Key | Value |
| --- | --- |
| `ai_federation.streaming_claimed` | `true` |
| `ai_request_streaming` | `true` |
| `ai_federation_provider` | The configured `name` of the selected provider |
| `ai_federation.streaming_provider_type` | The `provider_type` of the selected provider |
| `ai_federation.streaming_provider_attempts` | How many providers were considered, not counting those skipped because their circuit was open; typically also written when none could serve the stream |
| `ai_federation_status` | The response status before the plugin checks the response. The client can get another one, for example `502` when a `200` response is not an event stream |
| `ai_federation.streaming_outcome` | How the stream ended; see below |

`ai_federation.streaming_outcome` is written when a streamed response body ends. Its values typically mean:

- `succeeded` — a `2xx` stream was complete and ended with a valid `[DONE]`, or the provider answered with a non-`2xx` status that is neither a redirect nor in `fallback_on_status_codes`. Read it together with `ai_federation_status`.
- `failed` — a redirect, a status in `fallback_on_status_codes`, a transport failure, or a stream that broke or ended without a valid `[DONE]`.
- `released` — the stream ended without a verdict about the provider, for example because the client disconnected or a gateway policy cut it.

**TLS trust chain:** Buffered (non-streaming) federation bypasses the normal proxy dispatch and makes outbound HTTP calls via the shared `PluginHttpClient`. An eligible `stream: true` request with the `streaming` block enabled instead commits the selected provider as a route override — scheme, host, port, absolute path, authority, a cleared upstream and DNS override, and a default-verify TLS override with no client certificate or per-proxy CA — and is then sent by the **normal proxy dispatch path**. Either way federation uses **global TLS settings only** — `FERRUM_TLS_CA_BUNDLE_PATH`, `FERRUM_TLS_NO_VERIFY` and `FERRUM_TLS_CRL_FILE_PATH` / `_SOURCE`. Per-proxy backend TLS overrides (`backend_tls_server_ca_cert_path`, `backend_tls_client_cert_path`, `backend_tls_verify_server_cert`) do not apply. With a gateway CRL configured and verification on, provider certificates are checked against it and trust comes from `FERRUM_TLS_CA_BUNDLE_PATH` or, without it, the bundled webpki roots rather than the OS store; a refreshed CRL also retires pooled connections (see [Surfaces CRLs do not reach](../frontend_tls.md#surfaces-crls-do-not-reach)). For providers behind private endpoints (e.g., Azure Private Link, VPC endpoints), add the internal CA to the global CA bundle PEM file. Note that when `FERRUM_TLS_CA_BUNDLE_PATH` is set, webpki/system roots are excluded (CA exclusivity) — include public root CAs in the bundle if some providers are public and others use internal CAs.

`base_url` requires HTTPS by default. Set `allow_plaintext: true` only for an explicitly trusted cleartext endpoint; this does not enable redirect following. URL userinfo, queries, and fragments are rejected so credentials remain in dedicated fields. Azure resource/deployment/API-version, Vertex region/project, AWS region, and request-selected path models use strict component grammars. Google service-account OAuth is pinned to `https://oauth2.googleapis.com/token`. Logs use redacted endpoint placeholders, and every shared-client construction path disables ambient HTTP proxy discovery, including the policy-preserving fallback builders. The repository-wide ambient-proxy advisory remains open for dedicated plugin clients outside this shared client.

Federation parses the authoritative final JSON once and serializes that canonical value into every provider request. Duplicate object names therefore cannot leave one parser-evaluated representation for policy while sending a different raw representation to the provider; malformed provider success shapes are likewise rejected before a client response is committed.
