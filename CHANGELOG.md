# Changelog

All notable changes to Ferrum Edge will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **Small HTTP/2 and gRPC responses cost the gateway less.** Since 1.0.0, each
  response tracked its own bytes inside the HTTP/2 library, and one that ended
  before they were written kept its task, set a timer and was woken once more.
  The connection now does this check, and only after a client takes back
  flow-control window. `FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS` still resets a
  response that waits that long for window.
- **Large configuration writes send fewer statements to a SQL database.** `POST /batch`, a restore, a namespace rename
  and clearing a namespace now record their changes for the gateways in groups of up to 180 rows. Before, most resources
  cost two or more extra statements: clearing a namespace of 30,000 resources sent about 60,000 of them and now sends
  about 170. When several plugins of one batch name the same proxy in `proxy_id`, the proxy is recorded once for each
  group of up to 1,000 plugins, instead of once per plugin. What the gateways load does not change. PostgreSQL, MySQL
  and SQLite only.
- **Large configuration writes to a MongoDB replica set make fewer round trips.** `POST /batch`, a restore, a namespace
  rename, clearing a namespace and a guarded (`deployment-v1`) change of an API spec deployment now record their changes
  for the gateways in a few operations. Before, each resource took two operations of its own, one after the other in
  the same transaction, while the counter that all namespaces share stayed locked. What the gateways load does not
  change. A standalone MongoDB server is not affected.
- **Importing many proxies on one path is faster on a SQL database.** In the write transaction of `POST /batch` and of a
  restore, each new proxy was checked for a route conflict by reading all proxies on the same port and path again, so
  1,000 proxies on `/` with different hosts read about 500,000 rows. Each port and path is now read once for every 1,000
  proxies. The rules for a conflict do not change. `POST /batch` also checks each proxy before the transaction when its
  path is already in use, and that check is as slow as before.
- **A control plane copies its configuration once less for each update.** When a poll applied only the changes, the
  control plane made two full copies of the configuration of all namespaces before it published it. It now makes one, so
  such an update needs less CPU time and less memory at its peak. When the changes of one namespace are refused, the
  control plane still copies the configuration again for each changed namespace. Updates that need a full reload, such as
  a consumer with an `hmac_auth` or `jwt` credential, stay as they were. What data planes receive does not change.
- **Most access log entries no longer copy the request body first.** When a plugin reads the request body as text, as
  the AI plugins do, the gateway kept that text with the request, copied it for the log entry and then removed it from
  the copy. It now leaves the body out of the copy, so such a request with a large body needs less memory and CPU time.
  Streamed HTTP/1.1 and HTTP/2 responses did not make this copy before. A streamed gRPC response to an HTTP/2 client
  still copies the body. The log entries do not change.
- **A load-balanced request copies less of its route.** To dial the selected target, the gateway copied the whole
  route for each request to an upstream over HTTPS, gRPC, WebSocket or the direct HTTP/1.1 path, with its hosts,
  labels, plugin list and retry settings. It now copies only what the connection needs. The more hosts and plugins a
  route has, the more memory allocations each request saves. When a DestinationRule gives the target other connection
  settings than the route has, such as a timeout or TLS, the route is still copied in full. Routing and connection reuse
  do not change.
- **HTTP/2 and gRPC bodies of about 8 to 16 KB cost the gateway less.** A
  connection that receives such bodies now reads several of them at a time,
  into a 32 KB buffer instead of 8 KB. It frees an empty buffer when no stream is
  open. While a stream stays open, this buffer can take up to 24 KB more than
  before. As before, a body that is read slowly keeps the buffers it was read
  into, and these can now be 32 KB each.
- **A WAF scan of a large body no longer delays other requests (issue #8489).** The `waf` plugin scanned every body on
  the thread that also serves other requests, which then waited until the scan was over. A scan of 2 KiB or more now
  runs on a separate thread. The number of these scans at a time is limited to one per CPU, less one for every eight
  CPUs, and to a quarter of `FERRUM_BLOCKING_THREADS`; further scans wait, and their bodies are not refused.
  `scan_budget_ms` does not count this wait. An HTTP body is copied for the scan, and the copy counts against the memory
  budget of buffered bodies. A body whose scan ends without a result is refused with `503` and
  `waf.block_reason=scan_failed`. Rules and decisions do not change. See
  [Scans of large bodies](docs/waf.md#scans-of-large-bodies).
- **Creating an upstream no longer reads every proxy of the namespace (issue #8490).** `POST /upstreams`, and an update
  that removes a subset, check that no proxy names a subset the upstream does not have. This loaded all proxies of the
  namespace, 1,000 at a time. It now asks the database only for the proxies that name this upstream and a subset. A
  stored proxy that cannot be read no longer makes the check fail unless it is one of these. The rules do not change,
  and no index or migration is needed.

### Fixed

- Inbound PROXY protocol: headers that the specification forbids are now refused, and the connection is closed as for any
  other malformed header. For v1 this is a `TCP4` / `TCP6` line with more than one space, a tab or a single CR or LF
  between or after its fields, with data after the destination port, or with a `+` before a port. For v2 it is a `PROXY`
  header with a reserved transport (`0x3` to `0xF`), which was accepted with the load balancer's address as the client
  address. This applies to stream proxies with `stream_proxy_protocol: true` and to
  `FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP` / `_HTTPS`. Headers from HAProxy and nginx are not affected. If you build the
  header yourself, compare it with [the accepted form](docs/tcp_udp_proxy.md#fail-closed-behavior). `UNKNOWN` lines now
  need exactly one space after `PROXY` too; what follows `UNKNOWN` is still ignored. v2 `LOCAL` headers and datagram
  envelopes are handled as before.
- **BREAKING: `POST /restore` refuses routes that the database cannot store before it deletes anything (issue #8503).** A
  payload with an exact host and a wildcard host that covers it on the same `listen_path` (`api.example.com` and `*.example.com`)
  passed validation. The restore then cleared the namespace, failed at the import and had to roll back. It now answers
  `400` and changes nothing, and `ferrum-edge validate --backup` reports the pair too. A backup of a gateway in file mode
  can contain such a pair. Standalone MongoDB stored such a payload until now, although the Admin API refuses the pair in
  every other write. See the [upgrade guide](docs/upgrade_guide.md#restore-refuses-overlapping-hosts-on-one-path-8503).
- **BREAKING: The Admin API checks plugin configs with a log schema like all others before it stores them (issue #6539).**
  It stored a disabled `kafka_logging` config with a `producer_config` key such as `plugin.library.paths`, which it
  refuses otherwise, if the config also had a `schema_ref`. With `FERRUM_FIPS_MODE=enforce` it also stored an enabled
  config that breaks a FIPS rule, if the config had a `schema_ref` or came from an API spec. The gateways refused their
  whole configuration at the next load, so one such write blocked every later change. `POST /restore` now also counts the
  `trigger` regular expressions of configs with a log schema towards the limit of the namespace, so it can refuse the
  backup of a namespace that runs near that limit. These writes now answer `400`, or `422` for an API spec, and store
  nothing. See the [upgrade guide](docs/upgrade_guide.md#plugin-configs-with-a-log-schema-are-checked-like-all-others-6539).
- **Disabled plugin configs no longer count towards the regular expression limit of a namespace in `POST /batch` and
  `POST /restore`.** Gateways and single writes do not count them, so a namespace could run with a configuration that
  `POST /restore` refused.
- **The rollback of a failed restore puts back routes that already conflicted.** Restore is the way to repair a namespace
  with conflicting routes. When its import failed, the rollback refused those same routes, so the namespace stayed
  without proxies until someone recovered it by hand. On MongoDB replica sets a proxy with a reference to a missing
  upstream had the same effect.
- **Mesh updates from a control plane that reads several namespaces from a database.** An update that sent only the changes
  carried the change number of the changed namespace, not the revision of the whole configuration, which is higher. When
  the change was a VirtualService TCP or TLS route stored in the database, the mesh data plane saw new content at a
  revision that it already had, refused it and ended the stream. Control planes with the Kubernetes controller and other
  changes in the database were not affected.
- **A control plane no longer sends the same changes twice after a failed full reload.** When invalid changes of one
  namespace led to a full reload and that reload was refused or failed, the control plane did not remember which changes
  of the other namespaces it had already sent in that poll. It sent them again at the next poll with a higher mesh
  revision, and at every poll with `FERRUM_DB_REJECTED_DELTA_FULL_RELOAD_THRESHOLD` set to `1`.
- **Mesh updates after a full reload that reads only some of the namespaces (issue #8510).** When a control plane reloads
  several namespaces from a database and cannot read one of them, or refuses its content, it keeps that namespace as it
  was. The mesh revision then left out the changes of that namespace, so new content of the other namespaces could go out
  at a revision that the mesh data planes already had. They refused it and ended the stream until the revision grew
  again. The revision now counts the kept namespace at the position of its last accepted content. Control planes that
  serve one namespace, or all of them, were not affected.
- **The change log is trimmed after fenced deployment changes.** Replacing an API spec or removing a proxy with a token from
  `GET /deployment-snapshot` added change records on MongoDB but never started the cleanup that every other write starts.
  PostgreSQL, MySQL and SQLite skipped it when a replaced API spec changed only its document and no resource. In a
  namespace that is changed only this way, the change log grew without limit.
- **A control plane that serves several namespaces no longer keeps one of them on its old configuration.** When a
  namespace had 100,000 or more unread changes, or its position in the change log was already removed, the control
  plane must load the full configuration. It did not when another namespace could still be read: it tried the same read
  again at each poll, so data planes of that namespace got no changes until some other event forced a full load. This
  applies to SQL databases and to MongoDB.
- **A Prometheus scrape no longer runs on a thread that serves requests.** `GET /metrics` built its answer on such a
  thread, so a gateway with many metric series could delay requests during a scrape, and scrapes at the same time
  blocked more of these threads. It now builds the answer on a separate thread, as `GET /charges` does. At most four
  scrapes are built at once, and more of them wait. The metrics do not change.
- SNI routing: a TLS or DTLS ClientHello with a session ID of more than 32 bytes, which TLS forbids, is now refused as
  malformed. It could select a passthrough backend, by its server name or as the default route.
- Conditional restore: `POST /restore` with `If-Match` now names a stored resource that cannot be decoded. It answers the
  same `500` as a restore without `If-Match`, with `failure_class: "data_integrity"` and `restore_error_details`, and
  deletes nothing. `GET /backup?conditional=true`, which issues the tag for such a restore, also answers `500` then and
  names the resource in the new field `backup_error_details`. Both answered `503` before, like an unavailable database. If
  your client retries on `503`, note that a retry does not help here: repair the named resource. An unavailable database
  still answers `503`. See
  [Conditional snapshots and restore](docs/admin_backup_restore.md#conditional-snapshots-and-restore).
- Undecodable stored resources: three more answers now name the resource with `500` and
  `failure_class: "data_integrity"`, where they answered `503` like an unavailable database. `GET /deployment-snapshot`
  and the conditional deployment mutations have `deployment_error_details` beside the acknowledgement fields, with the
  same `durable` value as before. `GET /consumers/{id}/verification` has `verification_error_details`. A corrupt
  namespace registry record is named with the type `namespace`, also by a restore whose body has `namespace_registry`,
  which reported `failure_class: "connectivity"`. A stored value that the SQL driver itself cannot decode, such as text
  in SQLite that is not valid UTF-8, now counts as well, on these answers and on every restore and conditional backup. When
  that fails the whole query, no row gives an id, so only a registry record and a verified consumer have one. An
  unavailable database still answers `503`. See
  [Undecodable stored resources](docs/deployment_mutations.md#undecodable-stored-resources).
- **MongoDB: `PUT` and `DELETE` repair a stored resource that cannot be decoded (issue #8520).** This worked for
  proxies only. For a consumer, an upstream or a plugin config both answered `503`, so the document had to be repaired
  in the database. Now all four types can be repaired, as on the SQL databases, and also a document that the MongoDB
  driver refuses as invalid BSON, such as a string that is not valid UTF-8. The checks of other resources before the
  write no longer fail because of the resource that is being repaired. This also applies to the SQL databases, where the
  repair failed when a plugin config with a policy such as `mtls_auth` with `san_dns` needed the whole namespace. See
  [Repairing a stored resource](docs/admin_api.md#repairing-a-stored-resource-that-cannot-be-decoded).
- **A proxy-scoped `mtls_auth` is refused on a stream proxy without TLS termination.** `POST` and `PUT /plugins/config`
  did not see that the write attaches the plugin config to its proxy. They stored it, and the gateways then refused the
  whole configuration. The answer is now `400`, as when the proxy is written last.
- **MongoDB: invalid BSON in a namespace record or a verified consumer is named (issue #8519).** The conditional backup
  and restore, the deployment answers and `GET /consumers/{id}/verification` answered an unnamed `503` for it, like an
  unavailable database. They now answer `500` with `failure_class: "data_integrity"` and the type and id.
- **MongoDB: a damaged document no longer blocks admin writes as if the database were down.** A poll that cannot decode
  a document now keeps the last good configuration, reports `config_rejected` and leaves the Admin API writable, as on
  the SQL databases.

## [1.7.0] - 2026-12-31

1.7.0 is a minor release of Ferrum Edge on the 1.x line. It changes only AI plugins:
they check text of AI requests and answers that 1.6.0 let through without a check.
Read these points before you upgrade:

- **Your rules can match more.** `ai_response_guard`, `ai_semantic_firewall`,
  `ai_prompt_shield` and `ai_request_guard` now read the sources that an answer cites
  and the input and results of tools that Google runs. A match there has the same
  effect as one in other text.
- **`ai_semantic_firewall` sends this text to its embedding provider.** Check that the
  provider may receive it.
- **Custom tools of the OpenAI Responses API need a key in `ai_tool_governor`.** With
  the default `default_action: deny`, a call without one is refused.

1.7.0 also fixes a security problem of `ai_semantic_firewall` and `ai_semantic_cache` in
1.6.0 and earlier: see "Security" below. Upgrade if you use one of them.

There are no new `FERRUM_*` settings and no database migration, so a 1.6.0 database
is used as is. From 1.4.0 or earlier, the migration of 1.5.0 applies: back up the
database first. ConfigSync revision `12` is unchanged; the build identity becomes
`1.7.0+configsync.r12`, so mixed `1.6.0`/`1.7.0` CP/DP peers refuse to sync and must
be upgraded together. Consumers pair Edge `v1.7.0` with `contracts-edge-1.7.0`. See
[Upgrading to 1.7.0](docs/upgrade_guide.md#upgrading-to-170) for the steps.

### Security

- **One AI request can no longer use up the memory of the gateway**
  ([GHSA-7qw3-mh9h-85g8](https://github.com/ferrum-edge/ferrum-edge/security/advisories/GHSA-7qw3-mh9h-85g8),
  high). `ai_semantic_firewall` and `ai_semantic_cache` copied a text that the client chooses, such as the message `role`,
  once for every part of a message. A request within the body limit could make the gateway allocate many times its own
  size. Affected are 1.6.0 and earlier, on routes with `ai_semantic_cache`, or with `ai_semantic_firewall` and request
  inspection. If you cannot upgrade yet, set a lower request body limit on these routes.

### Changed

- **`ai_response_guard` and `ai_semantic_firewall` read more of a buffered answer (Breaking).** They now read the
  sources that an Anthropic text block cites (`cited_text`, `document_title`, `title` and `source` in `citations[]`), and
  the `functionResponse.response`, `toolCall.args` and `toolResponse.response` of a Gemini part. A match there is refused,
  redacted or reported like one in other text. `max_completion_length` of the guard does not count this text. Affected:
  instances whose rules match text that an answer quotes from a source, or that a tool of Google was given or returned.
  To see what your rules match, use `action: warn` in the guard and `mode: dry_run` in the firewall, in a test
  environment. The firewall sends this text to its embedding provider like any other text, also in `mode: dry_run`, so
  check that the provider may receive it. Each different citation text counts towards the limit of 1024 texts. An
  Anthropic stream whose text block starts with citations is now uninspectable, as one with `citations_delta` events
  already was. See
  [the upgrade guide](docs/upgrade_guide.md#ai-plugins-read-citations-and-the-tool-parts-of-gemini).
- **`ai_response_guard` and `ai_semantic_firewall` read the sources of Bedrock and Gemini answers (Breaking).** In a
  Bedrock Converse block they now read `citationsContent`: the cited parts of the answer, and the `title`, `source` and
  `sourceContent[].text` of each citation. In a Gemini candidate, buffered and streamed, they read the titles, passages
  and searches in `groundingMetadata` and `citationMetadata`. `max_completion_length` of the guard counts the cited parts
  of a Bedrock answer, but no source, so an answer that was within the limit can now be refused with 502. The firewall
  reads the Gemini sources through a new default path, `$.candidates[*].groundingMetadata`. An instance that lists
  `extraction.response_json_paths` itself does not read them until you add it. The firewall sends this text to its
  embedding provider, and in a buffered answer each different text counts towards the limit of 1024 texts. See
  [the upgrade guide](docs/upgrade_guide.md#ai-plugins-read-the-sources-of-bedrock-and-gemini-answers).
- **`ai_prompt_shield`, `ai_semantic_firewall` and `ai_request_guard` read more of an earlier answer in a request
  (Breaking).** They now read `citationsContent` of a Bedrock Converse block, and the `toolCall.args` and
  `toolResponse.response` of a Gemini part. The shield and the firewall also read the `citations[]` of an Anthropic text
  block. `max_prompt_characters` of the request guard does not count those, as Anthropic does not count them as input.
  A request that spells one of these member names in another letter case is handled like one that does so with
  [any other name](docs/plugins.md#member-names-in-another-letter-case) that the plugins read. See
  [the upgrade guide](docs/upgrade_guide.md#ai-plugins-read-what-an-earlier-answer-cites).
- **`ai_tool_governor` refuses input after the end of a streamed call (Breaking).** With `mode: enforce`, a call of an
  Anthropic stream that gets input after its `content_block_stop`, or of a Cohere v2 stream after its `tool-call-end`, is
  refused as unreadable. Streams that follow these APIs are not affected.
- **`ai_tool_governor` governs custom tool calls of the OpenAI Responses API (Breaking).** A `custom_tool_call` item
  follows the tool policy under its `name`, like a `function_call`, in buffered and streamed answers. Argument rules and
  `redact_args` work on its `input`, which is free text: `required_args` and `json_schema` refuse an input that is not
  JSON. Affected: instances with `mode: enforce` that inspect answers of this API, if the clients use custom tools. With
  `default_action: deny` a call of a custom tool without a key is refused: add a key for each tool under its name, as the
  key `custom` is not enough. A tool with a key now follows it, so `require_approval` applies to its calls. An input
  that is JSON with the same member twice is refused, also with `action: allow`. So is a streamed call, of a function
  too, that gets more input after an event gave its finished input, or that is the `item` of an event that has none
  (the latter unless `unknown_shape_action` is `allow`). See
  [the upgrade guide](docs/upgrade_guide.md#ai_tool_governor-governs-custom-tool-calls-of-the-responses-api).
- The page of `ai_tool_governor` lists the calls that it does not govern in an answer: those of tools that OpenAI or
  Google run, and of the built-in tools of the Responses API that the client runs.

### Fixed

- `ai_semantic_firewall`: the metadata key `ai_semantic_firewall.roles` reports a message `role` that no supported API
  defines as `other`, and `ai_semantic_firewall.json_paths` shows a member name of more than 64 bytes as `*`.
- `ai_semantic_cache`: a part of a Gemini request that has `toolCall` or `toolResponse` beside a `text` is compared
  exactly, like one with `functionCall`.
- `ai_response_guard` and `ai_semantic_firewall`: a Bedrock Converse answer that consists of cited parts alone is read. It
  was refused as an answer without readable text.
- `ai_semantic_firewall`: a source that a Responses API stream cites again with other white space around its title is not
  sent to the embedding provider again.
- `ai_semantic_firewall`: with `streaming_response: buffer`, a forwarded event stream (SSE) that has a provider event
  without a verdict now leaves the log line that `inspect` writes, with the reason `unmapped_provider_stream`. In both
  modes that includes a Chat Completions fragment in `delta.tool_calls[]` whose tool input is not a string but an object
  or array with text in it. What is forwarded does not change.
- `ai_tool_governor`: a stream of JSON records with a single event of the OpenAI Responses API is read like a longer
  one, so a tool call in it follows the policy. It was refused as an unknown shape, also for an allowed function.

## [1.6.0] - 2026-12-30

1.6.0 is a minor release of Ferrum Edge on the 1.x line. It fixes security
problems, and it refuses settings that earlier releases accepted but did not
enforce. Read these points before you upgrade:

- **Check your configuration before you upgrade.** Changes marked **Breaking**
  refuse mesh policies, Istio resources, HTTPRoutes, FIPS plugin settings and AI
  requests that Ferrum cannot honour. A refused mesh resource can close the
  workloads or hosts that it covers. The upgrade guide has a table of the changes,
  with a command for each kind of Kubernetes resource.
- **Review your mesh policies.** Method wildcards, single values of `scope` and
  `permission` claims, and ports with a leading zero now match, as in Istio. Some
  ALLOW policies grant more requests than before.
- **Upgrade control planes and data planes together.** The refusals protect you
  only when both run the same build.
- **Two defaults change,** as exceptions to the support policy, because the old values
  did not work in ordinary use. `streaming.max_window_bytes` of `ai_semantic_firewall`
  is `65536` (was `4096`): one event of more than about 1300 bytes cut the stream or
  passed uninspected. `observability.alerts.certExpiringSeconds` of the `ferrum-mesh`
  chart is `1200` (was `604800`): with 1-hour SVIDs the alert fired all the time. If
  your SVIDs live longer, set a higher value.
- AI plugins read more of a request and an answer: tools that Anthropic runs, tool
  results, and `custom` tool calls.

There are no new `FERRUM_*` settings and no database migration, so a 1.5.0 database
is used as is. From 1.4.0 or earlier, the migration of 1.5.0 applies: back up the
database first. ConfigSync revision `12` is unchanged; the build identity becomes
`1.6.0+configsync.r12`, so mixed `1.5.0`/`1.6.0` CP/DP peers refuse to sync and must
be upgraded together. Consumers pair Edge `v1.6.0` with `contracts-edge-1.6.0`. See
[Upgrading to 1.6.0](docs/upgrade_guide.md#upgrading-to-160) for the steps.

### Added

- The `ferrum-mesh` chart accepts `eastWest.extraVolumes` and `eastWest.extraVolumeMounts`, so
  the east-west gateway can mount the SPIRE Agent socket or file-based SVIDs (#8358).
- `ferrum_mesh_config_stream_connected` is `1` while the config stream of a mesh data plane is
  connected and `0` otherwise. It is absent when the mesh is configured from a file (#8355).
- `ai_transcript_audit`: the `redacted_body` excerpt of a reassembled Chat Completions
  stream has a new key, `unread_fields`. It lists, by fixed path and never by value, the
  `delta` members that carried a value the excerpt does not hold, such as
  `choices[].delta.reasoning_content` or `choices[].delta.refusal`.

### Changed

- **BREAKING: an HTTPRoute with a header or query parameter match that Ferrum cannot apply is
  refused (issue #8362).** This is a match whose `type` is not `Exact`, or that has no `name` or
  `value`. The route is refused as a whole on Gateway and Service parents: no rule
  of the route is served. The status is `Accepted=False` with reason `UnsupportedValue` (another
  `type`) or `Invalid` (missing `name` or `value`), and the message names the match. Earlier
  releases dropped such a match on a Gateway without a message and served the other matches of the
  route; they already refused a Service parent. Affected are routes with `type: RegularExpression`
  under `matches[].headers[]` or `matches[].queryParams[]`. To find them, search the HTTPRoute
  manifests for that type. List each value as an `Exact` match of its own, or move the match to
  its own route so that the others stay served. Path matches with `RegularExpression` are not
  affected. A later match for the same header or query parameter name is ignored, as Gateway API
  requires, and refuses nothing. A GRPCRoute on a Gateway still drops a match that Ferrum does not
  support, with a warning.
- **BREAKING: an HTTPRoute with a value of the wrong JSON type under `matches` is refused
  (issue #8362).** It is refused as a
  whole on Gateway and Service parents, with `Accepted=False` / `Invalid` and a message that names
  the field. This covers `matches`, `headers` or `queryParams` that is not an array, a match or
  `path` that is not an object, and a `method`, `type` or `path.value` that is not a string.
  `path: null` still means no path match. Earlier releases read such a value as absent, so the
  route could serve more requests than it describes: a match without its header, query parameter or
  method condition, or every request for the hosts of the route when `matches` was not an array.
  A GRPCRoute `type` that is not a string, `null` included, is no longer read as the default type.
  This applies to `matches[].method`, `matches[].headers[]` and the Ferrum extension
  `matches[].path`. A Gateway drops the match, logs a warning with `dropped fail-closed`, and
  serves the other matches. A Service parent is refused with `Accepted=False` / `UnsupportedValue`
  and serves none of the route.
  The Gateway API CRDs do not allow these values, so only routes that did not pass the Kubernetes
  API server can have them. To find such routes, search the manifests for `null` under `matches`,
  and check them with `kubectl apply --dry-run=server`, which rejects the other wrong types. Write
  the value in the type that Gateway API defines, or remove the field if the default is what you
  want.
- The sidecar injector copies its own `FERRUM_MESH_CLUSTER_DOMAIN` into injected sidecars. In a
  cluster whose DNS domain is not `cluster.local`, set it on the injector to the control plane's
  `FERRUM_K8S_CLUSTER_DOMAIN`. **Before you upgrade:** an injector that already has the variable in
  its environment or in `ferrum.conf` now passes it to newly injected pods, where it overrides a
  value set in the sidecar image. Check that it equals the control plane's domain (#8412).
- `ferrum-mesh` chart: `observability.alerts.certExpiringSeconds` defaults to `1200` (was `604800`)
  and the alert waits 5 minutes (was 15). The old default fired all the time with 1-hour SVIDs. If
  your SVIDs live longer, set a higher value: the new default warns only about 15 minutes before
  expiry. The certificate dashboard shows the default limits and does not follow the setting: if you
  change it, edit the dashboard too (#8353).
- `ferrum-mesh` chart: `FerrumMeshControlPlaneConfigStale` fires when a data plane has had no
  connected config stream for `observability.alerts.cpStaleConfigSeconds`. Before, it fired on the
  age of the last slice, also on a healthy mesh whose configuration did not change. The default
  stays `300`, but the value is now the hold time of the alert: lower it if you had raised it to
  silence a quiet mesh. Images up to 1.5.0 do not export the gauge, so the alert is silent for data
  planes on them: upgrade the data planes before you rely on it (#8355).
- The `ferrum-mesh` install notes warn when `nodeAgent.proxyMode=node_waypoint` is set without a
  trusted node source address (`nodeAgent.trustedKubeletProbeSourceIps`). The node-agent refuses to
  start in that case (#8418).
- With `nodeAgent.proxyMode=node_waypoint` the `ferrum-mesh` install notes warn about a plain
  `nodeAgent.env.FERRUM_MESH_OUTBOUND_LISTEN_ADDR` if its port differs from the port of the proxy and
  neither port is `0`, or if the chart cannot check the address. Captured outbound connections fail
  when the ports differ (#8407).
- The egress dashboard of the `ferrum-mesh` chart shows admits by match type. The panels that
  presented the two metric buckets as destinations are gone (#8359).
- **CockroachDB and YugabyteDB are no longer listed as a multi-region database option.** The
  gateway polls its config change log by sequence, and both databases can hand a later change a
  lower sequence, so a gateway could miss a stored change until its next full reload. Use
  PostgreSQL with one writer; see `docs/multi_region_ha.md`. No runtime behaviour changed (#8361).
- **The MySQL multi-region guidance recommends single-primary mode only.** MySQL does not support
  Ferrum's nested `ON DELETE CASCADE` foreign keys in a multi-primary group. No runtime behaviour
  changed (#8364).
- `ai_semantic_firewall`: the default of `streaming.max_window_bytes` is 65536 instead of 4096 for
  the windows `sentence`, `paragraph` and `tokens`. With `enforcement: block` one stream event can
  use at most a third of it, less the retained overlap (about 21 KiB), so the old default cut
  ordinary OpenAI Responses API streams. Each inspected stream can hold up to 64 KiB of counted
  bytes, and text without a boundary is held longer. Set `max_window_bytes: 4096` to keep the old
  behaviour. The default for `window: bytes` stays 4096 (#8470).
- **BREAKING: `ai_stream_router` refuses request parameters that it cannot translate for Anthropic
  and Gemini (issue #8440).** A request with `tools[].function.strict: true`,
  `reasoning`, `verbosity`, `audio`, `web_search_options`, non-text `modalities`, or top-level
  `functions` / `function_call` is refused with `400` that names the parameter, and so is
  `reasoning_effort` for Gemini. These were dropped without notice. `ai_federation` already
  refuses them.
- **BREAKING: `ai_federation` refuses a message with a legacy `function_call` for Anthropic, Gemini,
  Vertex AI, Bedrock and Cohere (issue #8431).** With `fallback_enabled` the next matching provider
  is tried; otherwise, or if none takes the request, the answer is `400`. It is `503` if a provider
  that would take the request was skipped for its open circuit, or if fallback is off and the circuit
  of the selected provider is open. Earlier releases dropped the member for the first four and sent
  it on to Cohere. To find such requests, search your clients for `function_call` in `messages`. Send
  `tool_calls` instead, or use an OpenAI-compatible provider, which still gets the member.
- `ai_federation`, `ai_stream_router`: values that cannot change the answer are accepted for
  translated providers: `verbosity: "medium"`, `functions: []`, `function_call: "none"`, strict
  tools with `tool_choice: "none"`, and any `prediction`. `ai_federation` refused them (#8440).
- The payload benchmark, `tests/performance/payload_size/run_payload_test.sh`, prints one JSON
  document, `{"results":[...]}`, on stdout with `--json` and sends tables and progress to stderr.
  It ignored the flag before. A run that fails because a measurement is missing prints the document
  too. With and without the flag, a report that is not a JSON object, or that holds a non-finite
  number, is replaced by one with `"valid": false` (#8350).
- The Markdown check that CI requires also refuses a table row with text in more cells than its
  header, because GitHub hides that text. Write a literal `|` inside a cell as `\|` (#8314).
- **Documentation:** The node-agent guide, its security page and the threat model say that the enrolled-pod guard checks
  only the first packet of a TCP connection. A connection opened before the pod was enrolled can stay direct until it
  closes; restart the pod to end it. The guides limit the guarantee for direct inbound connections while no node-agent runs
  to `node_waypoint` mode. No runtime behaviour changed.
- **Documentation:** `docs/load_balancing.md` explains both circuit breaker keys. Only a direct-backend stream proxy creates
  a breaker without `target`, and that entry can remain after the proxy gets an upstream.
- **Documentation:** `docs/configuration.md` says that NodeWaypoint needs an address in `FERRUM_NODE_AGENT_NODE_IP` or
  `FERRUM_NODE_AGENT_NODE_IPS`, not in both.
- **FIPS enforcement refuses the cleartext opt-in of eight more plugins (Breaking).** Under FIPS enforce mode, a
  configuration is refused when an enabled plugin instance has `allow_plaintext: true` in `serverless_function`,
  `request_mirror`, `otel_tracing`, `opa` or `load_testing`, `approval.allow_plaintext: true` in `ai_tool_governor`,
  `provider.allow_plaintext: true` in `ai_semantic_firewall`, or `semantic_embedding_allow_plaintext: true` in
  `ai_semantic_cache` (while `semantic_similarity_enabled` is on). The option is refused also when the endpoint uses
  `https://`. An `ai_tool_governor`, `ai_semantic_firewall` or `ai_stream_router` instance with `config.enabled: false`
  is not refused for it. Affected: only gateways in FIPS enforce mode. How to find it: before the upgrade, search the
  enabled plugin instances for `allow_plaintext`, or run the new release's `ferrum-edge validate` in that mode, for a
  database or control plane with `--backup` on a `GET /backup` export. What to use instead: an `https://` endpoint, and
  remove the option. `workload_metrics` is not included, because mesh injection writes the option itself.
  `kafka_logging` was and is refused as a whole.
- **The Admin API applies the FIPS plugin rules before it stores a plugin instance.** Under FIPS enforce mode, a single
  write, `POST /batch` and `POST /restore` answer `400` for an enabled plugin instance that the next load would refuse,
  and leave the stored configuration as it was. Not checked: an instance with a `schema_ref`, an instance from an API
  spec, and resources other than plugin instances. The next load still refuses one that breaks a rule. In this mode
  `ferrum-edge validate --backup` refuses an export that `POST /restore` would refuse for these rules.
- **`udp_logging` DTLS verifies the collector with the gateway CA bundle (Breaking).** Without `dtls_ca_cert_path`, the
  bundle from `FERRUM_TLS_CA_BUNDLE_PATH` or `FERRUM_TLS_CA_BUNDLE_SOURCE` is now the only trust anchor. The public roots
  are used only when no bundle is set. Affected: a gateway with a bundle whose DTLS collector has a certificate that the
  bundle does not verify, for example one from a public CA. The handshake then fails and the records are lost.
  `FERRUM_TLS_NO_VERIFY=true` does not change this: the sink reads only its own `dtls_no_verify`. How to find it:
  enabled `udp_logging` instances with `dtls: true`, without `dtls_ca_cert_path` and without `dtls_no_verify: true`. What
  to use instead: set `dtls_ca_cert_path` to the CA of the collector, or add that CA to the bundle. `dtls_ca_cert_path`
  does not repair an unreadable gateway bundle; as before, that stops the gateway at startup.
- **Request trailers: the whole `x-forwarded-*` namespace is removed.** HTTP and gRPC request trailers lose every name
  in it, as they already lost `x-forwarded-for`, `x-forwarded-proto` and `x-forwarded-host`. The initial header block is
  not affected.
- **A translated gRPC-Web request with an `x-forwarded-*` request trailer is refused (Breaking).** On a route with the
  `grpc_web` plugin, every such name in the trailer frame of the request body, for example `x-forwarded-port`, now has
  the effect that `x-forwarded-for`, `x-forwarded-proto` and `x-forwarded-host` already had: the request does not reach
  the backend. Affected: gRPC-Web clients that send request trailers with such a name. How to find them: search the
  client code, because `ferrum-edge validate` cannot see requests. With `FERRUM_LOG_LEVEL=debug`, the gateway logs
  `Rejecting gRPC-Web request trailer frame` for each. What to use instead: a trailer name that does not start with
  `x-forwarded-`.
- **`ai_tool_governor` governs the tools that Anthropic runs (Breaking).** A `server_tool_use` or `mcp_tool_use` block
  in an Anthropic answer now follows the tool policy like a `tool_use` block. The key is the `name` in the block.
  Affected: an instance with `mode: enforce` (the default) that inspects answers and whose policy does not allow the
  server tools or tools of the MCP connector that its clients use. With `default_action: deny` (the default), that is
  every such tool without a key, such as `web_search`, `web_fetch`, `code_execution`, `bash_code_execution`,
  `text_editor_code_execution` or the name of the MCP tool without the name of its server. With
  `inspect.response_tool_calls` (on by default), the answer is refused, also one that the client asked to stream. With
  `inspect.streaming_response_tool_calls` (off by default), a live stream is cut at the first held call instead. An
  instance with neither is not affected. To allow a tool, add an entry such as `web_search: {action: allow}`. See
  [Tools that Anthropic runs](docs/plugins/ai_tool_governor.md#tools-that-anthropic-runs).
- **`ai_tool_governor` keys match an A2A method by every name, and a tool only by its own (Breaking).** This applies
  with `inspect.a2a_methods`. A glob now matches as an exact key already did: `Send*` matches `message/send`, whose
  other name is `SendMessage`. The most specific glob over all names of the method decides, so a glob that matched no
  method before can now allow or deny one. An exact key such as `SendMessage` no longer governs an MCP or AI tool that is
  called by the canonical name, `message/send`. Where one policy is enough for the method and the tool, use the name of
  the tool as the only key for both. Otherwise use a separate plugin instance for the tools, because one instance
  refuses two exact keys for one method. See the upgrade guide.
- **`SetTaskPushNotificationConfig` is a name of `tasks/pushNotificationConfig/set` everywhere (Breaking).**
  `a2a_gateway` already read it so in gRPC. It now does in JSON-RPC and in `policy.methods`, and so does
  `ai_tool_governor` with `inspect.a2a_methods`. Affected: an `ai_tool_governor` instance with this surface whose
  `tools` have this key and another exact key for the method (`tasks/pushNotificationConfig/set`,
  `CreateTaskPushNotificationConfig` or `CreateTaskPushNotification`). It is refused at load, as for the other methods.
  How to find it: `ferrum-edge validate` names the method. What to use instead: keep one of the keys, which governs the
  method under every name.
- **`ai_response_guard` and `ai_semantic_firewall` read what a provider-run tool returned in more answers.** In a
  buffered answer, both now read every Anthropic content block whose `type` ends in `tool_result` (for example
  `mcp_tool_result`, `web_search_tool_result`, `code_execution_tool_result`) and the `executableCode` and
  `codeExecutionResult` parts of Gemini. The guard now also reads Bedrock Converse `toolResult` blocks, redacts a match
  in any of these results in place, and does not count them toward `max_completion_length`. With `scan_fields: content`
  it joins adjacent text parts of one tool result, also in a Responses API answer. A match that exists only across them
  cannot be redacted, so `action: redact` answers `502`. The firewall pack `response_leakage` now applies to tool results
  and to documents in them.
- **A Gemini stream part with `text` and other known content is uninspectable (Breaking).** If one part of a stream
  holds `text` and one of `inlineData`, `fileData`, `executableCode`, `codeExecutionResult`, `functionResponse`,
  `toolCall` or `toolResponse`, `ai_semantic_firewall` and `ai_response_guard` treat the stream as they already treat
  one with such content in a part of its own. Affected: clients that stream such answers through an instance that
  refuses an uninspectable stream. That is the firewall with `mode: enforce`, `on_error: reject` (the defaults) and
  `streaming_response: buffer`, or `inspect` with `streaming.enforcement: block`, and the guard with `action: reject` or
  `redact`. How to find them: look for such parts in recorded answers, because `ferrum-edge validate` cannot see them.
  What to use instead: a request without streaming for these answers.
- **A buffered Gemini answer may give `parts` as one object.** `ai_response_guard` now reads and redacts text, function
  calls and tool output in this form, and `ai_semantic_firewall` now also reads function calls in it.
- **Two tool blocks at one content-block index of a streamed Anthropic answer are refused (Breaking).**
  `ai_tool_governor` treats them as an unreadable batch: enforce refuses it, `dry_run` forwards it. Affected: only
  backends that send malformed streams, because each content block of an answer has an index of its own.
  `ferrum-edge validate` cannot see them. What to do: correct the backend, or request these answers without streaming.

### Fixed

- HTTP/3 listeners follow `FERRUM_TLS_PREFER_SERVER_CIPHER_ORDER`. They always used the client's
  order. With the default `true`, HTTP/3 now picks the first TLS 1.3 suite of
  `FERRUM_TLS_CIPHER_SUITES` that the client offers. If the setting names no TLS 1.3 suite, the
  built-in TLS 1.3 suites apply in their order (#8331).
- An HTTP proxy with a `listen_path` and a `listen_port` gets the documented default
  `backend_scheme: https`. It was refused as a stream proxy without a scheme. A proxy with a
  `listen_port` must still set `backend_scheme` when it has no `listen_path` or sets a field that
  only stream proxies use, such as `frontend_tls: true`. The error now names `http` and `https`
  too, and the `Proxy` schema in `openapi.yaml` requires the field in the same cases (#8323).
- `port_exhaustion_events` in `/overload` and `ferrum_overload_port_exhaustion_events_total` also
  count port exhaustion on WebSocket backend connections (HTTP/1.1, HTTP/2 and HTTP/3), on gRPC
  backend connections of HTTP/3 clients, and in gRPC attempts that a retry replaced (#8316).
- A GRPCRoute match with several entries for one header name uses the first and ignores the
  others, as Gateway API requires. A later entry that Ferrum does not support dropped the whole
  match before (#8362).
- When another writer holds a namespace's config admission lease for the whole wait, create,
  update and delete of proxies, consumers, upstreams, plugin configs and gateway trust bundles,
  `POST /batch` and `POST /restore` now answer the documented `503` with `Retry-After: 1` and
  `{"error":"Namespace mutation is temporarily unavailable; retry later"}`. They used to answer as
  if the database was unavailable, without `Retry-After`, and restore added
  `failure_class: "connectivity"`. The answers to a real database failure are unchanged (#8339).
- `database` mode starts again when a refused row of an optional instrumentation plugin (failure
  policy `OptionalFailOpen`) is listed by a proxy. The full load removed the row but kept the
  proxy's association, so the whole configuration was refused. The plugin instance is now left out,
  `config_rejected` is raised, and the row can be repaired or deleted through the Admin API. This
  also covers a refused optional plugin with a `schema_ref`, which was left out without raising
  `config_rejected`, and a refused optional custom plugin on a proxy with
  `websocket_permessage_deflate: passthrough`. Several refused rows with a `schema_ref` can be
  repaired or deleted one at a time; each one used to block the Admin API writes that repair another
  (#8461).
- Proxy writes, API-spec replacement, and API-spec deletion no longer delete `proxy_group` plugin
  configs that no proxy lists yet. Only a config that loses its last association in that write is
  deleted. This applies to SQL and MongoDB config stores (#8460).
- `jwks_auth`: a rejected token sent as `Authorization: Bearer` is answered with
  `DPoP error="invalid_token"` when every provider that could accept it sets `require_dpop`. An
  expired or malformed token got a `Bearer` challenge, which told the client to retry in a way that
  cannot work (#8458).
- `openapi.yaml` allows subset names of up to 255 characters in `Proxy.upstream_subset` and
  `SubsetDefinition.name`, the limit that the gateway enforces (in UTF-8 bytes). It said 128
  (#8325).
- `status.ferrum.translation.deferred_fields` lists more accepted Istio fields that Ferrum does
  not enforce:
  - VirtualService `retries.backoff` and `retries.retryIgnorePreviousHosts`, and
    RequestAuthentication `jwtRules[].timeout` (#8411);
  - DestinationRule `proxyProtocol`, `retryBudget`, `tunnel`,
    `connectionPool.tcp.maxConnectionDuration`, `connectionPool.http.useClientProtocol`,
    `loadBalancer.warmup` and `loadBalancer.warmupDurationSecs` (#8467).
- When CNI ADD refuses a pod because it has more than 64 redirected TCP container ports or more
  than 64 probe ports, the error and the node-agent log name the count and the limit. The node
  agent also logs a warning when it refuses an ADD because the pod UID is missing or does not
  match, or because the attachment's ownership was not recorded (#8466).
- The Ambient UDP identity mismatch warning names the setting to check, `FERRUM_K8S_TRUST_DOMAIN`
  (#8425).
- `ferrum-mesh` chart: an image tag that pins a digest (`<tag>@sha256:<digest>`) is used
  unchanged. Before, the chart appended the variant suffix to the digest. The render fails when
  the pinned tag does not name the variant that a workload needs (#8311).
- In NodeWaypoint mode the `ferrum-mesh` chart passes a plain
  `ambient.env.FERRUM_MESH_OUTBOUND_LISTEN_ADDR` to the node-agent too, unless `nodeAgent.env` sets
  the variable. Before, only the proxy moved to the new port, and the node-agent kept redirecting
  to `15001`. Port `0` is not passed while `FERRUM_MESH_NODE_WAYPOINT_UDP_LISTENERS_ENABLED` is on or
  comes from an external source, because the UDP and DTLS listeners need outbound capture in the
  node-agent. Captured outbound TCP connections still fail in this combination, and the install notes
  warn about it (#8407).
- The startup error of an Ambient node-agent on a node without eBPF support no longer says that
  the node-agent would fall back to host iptables, or that disabling the Ambient topology helps.
  Neither is true. It now names the effect with UDP capture on and with UDP capture off (#8416).
- The metric inventory lists the four `chargeback_sink_per_event_*` families, and says that the
  sink's process totals are exported without a configured sink too (#8371).
- `ws_logging` emits a transformed `request_path` in WebSocket disconnect records. A log schema
  that hashed or truncated `request_path` left the field out of those records (#8405).
- A `graphql` quota refusal (`429`) now counts in `ferrum_rate_limit_exceeded_total`. Only its
  state-capacity `429` counted before (#8374).
- A refusal that a client receives from `graphql`, `grpc_method_router`, or `ai_rate_limiter`
  because centralized rate-limit enforcement is unavailable now counts in
  `ferrum_rate_limit_enforcement_unavailable_total`. No counter recorded it before. HTTP clients
  see it as `503`, gRPC and gRPC-Web clients as `UNAVAILABLE` under HTTP `200` (#8374).
- `chargeback_sink_export_failures_total` now records a failed TLS handshake with ClickHouse as
  `reason="tls"`. It counted as `network` before, and a transport failure other than a timeout
  counted as `tls` when the ClickHouse URL contained text such as `tls` (#8370).
- `ai_rate_limiter`: the transaction log shows the value of
  `ai_ratelimit_locally_accounted#<instance>`. It was written as `[REDACTED]` (#8439).
- `ai_transcript_audit`: with `privacy.path_mode: template`, a record that is exported from the
  `log` hook (for example a call that ended without a response-body hook) has the `listen_path` of
  the proxy in `path` when the proxy has one, by the same rule as every other record. It had the
  proxy name, and no `path` when the proxy has no name. A collector that groups by `path` sees the
  new value for these records (#8428).
- `ai_federation`: a valid provider answer no longer ends in `502`
  (`response_normalization_failed`) when it has `"tool_calls": null` or `[]`, when a forced tool
  call ends with `finish_reason: stop`, when the output limit cut an answer with tool calls, when
  a Cohere answer has tool calls and no `content` or has `thinking` blocks, or when an
  OpenAI-compatible provider returns `custom` calls or a legacy `function_call`. In a buffered
  answer a forced call is reported with `finish_reason: tool_calls` (`function_call` for a legacy
  call), and a null or empty `tool_calls` is left out (#8469).
- `ai_federation`: OpenAI-compatible providers receive content parts such as `file` and `refusal`,
  `custom` tools and calls, `tool_choice` types such as `allowed_tools`, and legacy function
  messages. They were refused with `400`. A provider that cannot translate such a request gets no
  weighted share of it, and with `fallback_enabled` the next matching provider is tried (#8431).
- `ai_federation`: when no provider was called, one refused the request, and one that would accept
  it (and, for a stream, can stream) was skipped for its open circuit, the client gets `503`
  (`provider_circuit_open`). It got the refusal, a `400` or, for a stream, a `501` (#8431).
- `ai_federation`: a `text_only_with_warning` provider drops the same non-text parts from a
  streamed request as from a buffered one. A streamed request with a `file` part was refused
  (#8432).
- `ai_token_metrics`: a JSON answer to a request that asked for a stream (`Accept:
  text/event-stream`, or `stream: true` found by another AI plugin) is metered. It had no usage
  and no `ai_unmetered_reason`. When only a header rule that runs later labels the answer as JSON,
  it is streamed and gets the reason `stream_not_inspected`. Event streams, and Gemini streams
  that `ai_stream_router` claimed, are still delivered live unless `buffer_streaming_responses` is
  set (#8473).
- HTTP/3 clients of a native HTTP/3 backend: a streamed response is also inspected when the
  gateway reads the whole request body first, or waits for the response headers before it decides
  to stream. `ai_token_metrics` and `ai_rate_limiter` did not read the usage of such a stream, and
  `sse` did not add its `retry:` field (#8473).
- HTTP/3 clients: a streamed response now ends at its route deadline (`request_timeout_ms`,
  `attempt_timeout_ms`) or authorization lifetime while a plugin that inspects the stream is still
  waiting. With `ai_semantic_firewall` and no `max_hold_ms`, a slow provider verdict kept the
  stream open past both. HTTP/1.1 and HTTP/2 already ended it; there, a route deadline still waits
  for a client that has stopped reading.
- `ai_rate_limiter`: base64 images and files in tool results (Anthropic, Bedrock Converse, OpenAI
  Responses), in Bedrock Converse blocks, and in Ollama `images` lists are no longer counted as
  prompt text. Each one reserves `media_token_estimate`, and so does a stored file that an OpenAI
  Responses part names by `file_id`. A bare base64 payload shorter than 48 characters still counts
  as text. A document or part whose payload is text no longer reserves `media_token_estimate` on
  top of its text. Media under `parts` in a chat message, or under `content` in a Gemini message,
  counts as text (#8472).
- `ai_response_guard`, `ai_semantic_firewall`: the name and input of OpenAI `custom` tool calls in
  Chat Completions answers are inspected, buffered and streamed, and `ai_response_guard` redacts
  them. The firewall also reads them in the message history (#8431, #8469).
- `ai_request_guard`, `ai_prompt_shield`: the input of OpenAI `custom` tool calls in the message
  history (`messages[].tool_calls[].custom.input`) counts toward `max_prompt_characters`, and the
  `content` scan of the shield reads and redacts it, as for `function` calls. The guard also counts
  the arguments of a legacy `function_call` in a message. A request that spells `custom`, or a
  member name in it, in another letter case is handled as ambiguous, like the other member names.
- `ai_semantic_cache`: with semantic similarity on, a changed `tool` or `function` message
  prevents a semantic hit. The text of these messages is no longer sent to the embedding provider
  (#8471).
- **Documentation.** About 90 statements in the guides, `openapi.yaml`, `ferrum.conf` and the
  chart documentation now match the gateway. The ones most likely to change what an operator does:
  - AI plugins: the record format of `ai_transcript_audit`, the error codes and metadata values of
    the AI plugins, and which streams `ai_tool_governor` does not inspect. A Bedrock binary event
    stream passes uninspected unless `inspect.streaming_response_tool_calls` is on; with it on,
    `enforce` refuses the stream with `502`.
  - `mcp_gateway`: its error codes, metadata keys and limits, and what
    `validation.validate_tool_results` needs from an upstream MCP server.
  - Mesh: which retries a `retryOn` value gives (#8468, #8474), and that
    `FERRUM_K8S_WATCH_MESH_CONFIG=false` alone does not always stop the use of the providers in the
    `istio` ConfigMap (#8424).
  - Limits: `docs/size_limits.md` lists the limits on backend response headers for each transport
    (#8336), and `docs/graceful_shutdown.md` says that a shutdown does not wait for Admin API
    requests such as a restore.
  - Charts: when a certificate needs a rollout (#8315), and that `networkPolicy.enabled=true`
    blocks a stream port without `service: true` (#8365).
- A mesh data plane keeps a VirtualService `redirect` route with an unsupported match predicate, which answers `404`, when a
  wildcard DestinationRule applies.
- **Mesh HBONE CONNECT with an empty upstream is refused (Breaking).** A CONNECT whose proxy, or whose
  `mesh_route_dispatch` destination, names an upstream with no target to select gets `503`
  (`{"error":"Service unavailable (no upstream target available)"}`, log phase `no_upstream_target`), for byte-stream
  and datagram tunnels. The refusal comes before the circuit breaker and creates no breaker entry. Ordinary HTTP,
  gRPC and WebSocket requests already get it (gRPC with `grpc-status: 14`). Affected: mesh data planes where such a
  tunnel is meant to reach the proxy's own `backend_host`/`backend_port` or the address that the CONNECT names. How to
  find it: check the targets of every upstream that a proxy or a `mesh_route_dispatch` destination names. What to do:
  give the upstream a target, or remove the `upstream_id` of a proxy that should dial its own address. See the
  [upgrade guide](docs/upgrade_guide.md#hbone-tunnels-to-an-upstream-without-a-target-are-refused).
- **CNI ownership limits apply per pod.** A pod whose cleanup snapshot is over a limit of the node agent's durable CNI
  ownership store (64 inbound redirect ports, 64 probe ports, 256 cgroup keys per map) does not affect CNI ADD for
  other pods on the node. Only that pod's ADD is refused. The error and the log name the pod, the count and the limit,
  and an existing claim keeps its last committed snapshot. After a node-agent restart, such a pod does not withhold the
  readiness of the node: ADD, CHECK and STATUS keep working. CNI GC also leaves such a pod alone when the ownership store
  could be read only after the pod was enrolled. Every ADD that is refused because its ownership claim cannot
  be recorded now logs a `warn!` that names the pod.
- **WAF: deeply stacked encodings in a query parameter.** `FE-ENCODING-001` now also checks what is left of a query
  parameter name or value after the last decode round, as it already did for a request body. It detects a remaining percent
  or HTML entity layer, a `\u` escape of an ASCII or control character, and a `\x` escape of ASCII punctuation, a space or
  an ASCII control character. The rule only monitors unless it is set to `enforce`; with anomaly scoring the hit counts.
- **WAF: numeric `body_json_path` segments.** A numeric segment (`items.0.name`) now also selects the object member with
  that name, not only the array element. A rule with such a path can match more bodies than before.
- **Documentation:** `docs/plugins.md` has a section that lists which plugins refuse a cleartext destination and which
  accept it. `docs/plugins/a2a_gateway.md` lists the canonical method, the PascalCase names and the REST route of every
  A2A operation, and says that the three Agent Card methods are separate policy entries.
- With `inspect.streaming_response_tool_calls`, `ai_tool_governor` no longer cuts every streamed Anthropic answer that
  uses a server tool or an MCP tool. The answer is released when the policy allows the tool.
- `ai_tool_governor` reads the tool calls of an Anthropic stream also when an event has its type only in the `event:`
  line, and when `message_start` already carries the tool blocks. An allowed `tool_use` call in such a stream was cut.
- `ai_tool_governor` checks a streamed Anthropic call that has an empty `input` and no argument fragments as `{}`, as it
  does in a buffered answer. A `json_schema` that admits an empty object no longer refuses the call.
- `ai_transcript_audit`: a tool call whose arguments `ai_tool_governor` redacted and
  forwarded is now a guardrail signal, so `sampling.always_capture_on_guardrail`
  captures the transcript also when the sampling roll loses. Under the governor's global
  `mode: dry_run` a match in a buffered response has the same effect, although the
  arguments are forwarded unchanged. This needs the governor's `observability.emit_metadata` (on by default).
  More records can reach the sink on routes with `redact_args` rules.
- `ai_transcript_audit`: except in `full_body` mode, the exported
  `ai_tool_governor.tool_names` and `ai_tool_governor.redacted_tools` go through the PII
  patterns name by name, and a name the governor shortened is exported as `[REDACTED]`.
- `ai_transcript_audit`: `response_body_truncated` is now also `true` when a streamed
  response fits the capture limit but its excerpt does not, or when its excerpt is
  withheld.
- `ai_tool_governor`: `ai_tool_governor.redacted_tools` also names a tool whose arguments
  another response transform changed before the governor redacted them, unless an earlier
  stronger decision owns the list.
- `ai_tool_governor`: `ai_tool_governor.policy_ids` names the key of an A2A method as it is
  configured, for example `SendMessage`, not the canonical `message/send`.
- `ai_tool_governor`: a tool name or policy key that contains a comma is recorded as
  `[WITHHELD:comma]` in the comma-separated metadata fields, such as
  `ai_tool_governor.tool_names` and `ai_tool_governor.policy_ids`.
- `ai_semantic_firewall`: with `streaming_response: inspect`, a forwarded event that
  cannot be read (`uninspectable_window`) or that this build does not map
  (`unmapped_provider_stream`) is logged, in `detect` mode when it arrives. This includes
  a Responses API event with a `delta` or finished output this build does not read, which
  never cuts the stream. `detect` also logs windows past `streaming.max_inspections`. In `enforce` mode a
  cut under `on_error: reject` is logged with its reason; an expired hold keeps its own
  line. In `dry_run` the first window that `enforce` would cut has one line instead of
  two. The `warn` line is sampled per source site; the `debug` copy is always written.
- `ai_semantic_firewall`: a stream whose text was fully inspected by exactly
  `streaming.max_inspections` windows is no longer cut or logged as past the cap because
  of the overlap kept from its last window.
- `ai_semantic_firewall`: with `streaming_response: inspect`, an event that waited for an
  earlier window is handled with its own chunk instead of the next one.
- `ai_federation`: the provider `circuit_breaker` no longer counts outcomes that depend on
  the request: a JSON answer object the plugin cannot normalize, a provider body over
  `max_response_body_bytes` unless its status counts as a failure, and a stream event over
  `streaming.max_event_bytes` before the terminal marker. They hand a half-open probe back
  unscored. A `2xx` body that is not a valid JSON object, or is an error envelope, still
  counts. A `2xx` answer that exceeds the limit only after normalization still counts as a
  success.

### Security

The [upgrade guide](docs/upgrade_guide.md#upgrading-to-160) shows how to find the configurations that the
breaking changes below affect, and what to do.

- **Breaking. Mesh authorization policies refuse matchers that Ferrum does not support.** Affected are `AuthorizationPolicy`
  resources, mesh files, and `mesh_authz` plugin configs that contain one of these values. The error names the field.
  - `?`, `[` or `]` in a principal, service account, namespace or trust domain, positive or negated. `*` is the only wildcard:
    use it where it is allowed, or list the exact names.
  - In `methods` / `notMethods`, an empty value, text that is not an HTTP method token (`GET POST`), more than one `*`
    (`**`, `*GET*`), or a `*` in the middle (`P*T`). List each method on its own.
  - An Istio path template (`{*}` or `{**}`) in `paths` / `notPaths`. List the exact paths. `*` is not a
    replacement: it also matches `/`, so it covers more paths. In a Kubernetes policy every `{` and `}` is refused, as in
    Istio; in a native policy any other brace is literal.
  - A signed `destination.port` condition value such as `+443`. Write `443`.
  - In a Kubernetes policy, an invalid `methods`, `paths` or `hosts` value (or its negation) in a `to` entry beside an entry
    without constraints. Correct or remove it.
- **Breaking. `RequestAuthentication` refuses JWT rule fields that Ferrum cannot honour.** Affected are resources with a claim
  other than `scope` or `permission` in `spaceDelimitedClaims`, or with `presence: REQUIRED`. HTTP requests to the selected
  workloads get `503` until the resource is corrected. For another claim, remove the entry; if a policy matches its values one
  by one, issue the claim as a JSON array. To require a token, remove `presence` and add a DENY `AuthorizationPolicy` with
  `notRequestPrincipals: ["*"]`, limited to the HTTP ports. `presence: PERMISSIVE` is accepted and listed in
  `deferred_fields`: an invalid token is still refused.
- **`methods` and `notMethods` take Istio's wildcard forms.** `*`, `<prefix>*` and `*<suffix>` now match. A prefix or suffix is
  compared with case; an exact method still is not. In `methods`, an ALLOW now grants and a DENY now refuses these methods. In
  `notMethods`, an ALLOW does not grant them and a DENY does not refuse them.
- **`scope` and `permission` claims are matched value by value.** A mesh `when: request.auth.claims[scope]` or
  `[permission]` condition matches each space-delimited value of the top-level string claim, as in Istio. For a token with
  several values, an ALLOW with `values: ["admin"]` can now grant, and a DENY with `notValues: ["admin"]` no longer refuses a
  token that carries `admin`. A condition value with a space still matches the whole claim string or an element of an array
  claim. A claim that holds only spaces counts as absent, also for `*`.
- **`destination.port` condition values are read as numbers.** Leading zeros are dropped at load, so `0443` is port 443, in
  `values` and in `notValues`.
- **Relays from operator-trusted assertors are judged as Layer-4 sessions.** On a NodeWaypoint, HTTP-only policy fields are
  left to the relaying peer only when the `node_waypoint_assertors` inventory of the mesh slice also lists that peer as
  fronting the asserted identity. An `asserts` entry in `trusted_hbone_assertors` still trusts the asserted identity. For its
  relays a DENY or CUSTOM rule ignores HTTP-only fields and matches on its other conditions, and an ALLOW rule that reads one
  does not match. See [Layer-4 sessions and CONNECT relays](docs/mesh.md#layer-4-sessions-and-connect-relays).
- **A DestinationRule with `workloadSelector`, `trafficPolicy.tls.caCrl` or `trafficPolicy.tls.credentialName` is refused
  (Breaking).** Ferrum enforces none of these fields. The rule gets `FerrumAccepted=False` with a message that names the field.
  The two `tls` fields count in every `tls` block (top level, ports, subsets and their ports) except one with
  `mode: DISABLE`. If any `tls` block of the refused rule originates TLS, the whole destination is closed wherever the rule
  would have applied: requests get `503` (gRPC `UNAVAILABLE`), stream connections are refused, and status shows
  `enforcement: fail_closed`. Otherwise the rule is left out. Before you upgrade, remove `workloadSelector` if the rule may
  apply to every client that can see it. Replace `credentialName` with `caCertificates` for `SIMPLE`, and also with
  `clientCertificate` and `privateKey` for `MUTUAL`; for `ISTIO_MUTUAL` only remove it. A `k8s://` source may read only Secrets
  of the rule's own namespace, unless the rule is in the mesh root namespace. `FERRUM_TLS_CRL_FILE_PATH` sets one revocation
  list for the whole process.
- **A ServiceEntry with a non-empty `subjectAltNames` is refused (Breaking).** Ferrum does not check server certificates
  against that list. The entry is left out. A host that no other ServiceEntry (also a wildcard one) or Service covers is then
  unknown: `REGISTRY_ONLY` refuses it, `ALLOW_ANY` does not. Before you upgrade, remove the field from the ServiceEntry, and
  set `trafficPolicy.tls.subjectAltNames` in a DestinationRule that applies to the host, with a TLS `mode` other than
  `DISABLE` and without `insecureSkipVerify`.
- **A VirtualService with `directResponse` or `delegate` in any `http[]` entry is refused as a whole (Breaking).** Until it is
  fixed, a catch-all route answers HTTP requests to its hosts with `500` (gRPC `INTERNAL`), and its `tcp[]` and `tls[]` routes
  are not served. [Some hosts](docs/mesh.md#unsupported-actions-and-missing-hosts) get no catch-all route. A route of another
  VirtualService, HTTPRoute or GRPCRoute that conflicts with the catch-all route in that namespace is refused or withdrawn. On
  the same host, exact paths and longer literal prefixes keep serving; `regex` paths and paths with `ignoreUriCase` do not.
  Status names the entry and the field, and once the catch-all routes are published it shows `enforcement: fail_closed` and
  counts the hosts in `closed_hosts`. Before you upgrade, put the routes of a delegate into the VirtualService, and route the
  requests of a `directResponse` to a backend that gives the answer.
- **The status of a rejected VirtualService counts no routes.** `status.ferrum.translation.http_routes_translated` is `0` for
  every VirtualService that Ferrum cannot translate, whatever the reason, and not the number of its `http[]` entries.
- **A VirtualService without `spec.hosts` is refused (Breaking).** In Istio it is only the target of a `delegate`. It gets no
  route. Before you upgrade, set `spec.hosts`, or put its routes into the VirtualService that delegates to it.
- **Rely on these refusals only when the data planes run the same build as the control plane.** Over native `MeshSubscribe`, a
  data plane of another minor version is refused and keeps its last configuration until it is upgraded. Ferrum xDS
  (`FERRUM_MESH_CONFIG_PROTOCOL=xds`) does not compare versions. An older data plane on it, or one of an older patch version,
  can take a refused DestinationRule as an ordinary one that requires the server name `ferrum-refused-client-tls.invalid`, and
  does not close the destination.
- `ai_prompt_shield` with `scan_fields: content` scans and redacts plain strings in a `messages[].content` array, as it
  does text parts. Strings that follow each other in one array are also scanned as one text.

## [1.5.0] - 2026-12-28

1.5.0 is a minor release of Ferrum Edge on the 1.x line. It is the first 1.x
release with a database migration. Read these points before you upgrade:

- **Back up the database before you upgrade.** The first 1.5.0 gateway that
  starts on a database adds an index to `config_changes` (SQL migration `V002`,
  MongoDB index plan version 2). 1.4.0 refuses to start on the migrated database,
  so going back means restoring that backup, not restarting the old binary. File
  mode and data planes have no database and are not affected.
- The admin list endpoints find the revision of a collection in less than 1 ms,
  also with a full change log.
- `request_deduplication` no longer drops stored responses that it should keep.
- The `500` answer of an unconditional `POST /restore` names a stored resource that
  cannot be decoded in the new field `restore_error_details`.

There are no new settings and no default changes, and 1.5.0 refuses no
configuration or backup that 1.4.0 accepted. The frozen `V001` core database schema
is unchanged. ConfigSync
revision `12` is unchanged; the build identity becomes `1.5.0+configsync.r12`, so
mixed `1.4.0`/`1.5.0` CP/DP peers refuse to sync and must be upgraded together.
Consumers pair Edge `v1.5.0` with `contracts-edge-1.5.0`. See
[Upgrading to 1.5.0](docs/upgrade_guide.md#upgrading-to-150) for the steps and
[docs/migrations.md](docs/migrations.md) for the migration.

### Added

- The `500` answer of an unconditional `POST /restore` for a stored resource that
  cannot be decoded has a new field, `restore_error_details`. It names the resource
  as `resource_type` and, when it is known, `resource_id`
  (ferrum-edge/ferrum-edge-git-forge-ops#867).

### Changed

- **Database migration.** SQL migration `V002` (`config_changes_type_index`) and
  version 2 of the MongoDB index plan add one index on `config_changes`. On
  PostgreSQL and SQLite, configuration writes wait while the index is built. That
  takes well under a second for a namespace with a full change log (#8270).
- The ordinary build no longer calls rustls's deprecated `ring` provider
  constructor. It composes the same provider from supported parts, with the same
  cipher suites, key-exchange groups and signature algorithms (#8097).
- `docs/frontend_tls.md` gives the measured handshake cost of the opt-in
  `X25519MLKEM768` group and explains why the default groups stay classical
  (#8097).
- Reloading many local `request_deduplication` policies no longer checks every
  live policy for each one (#8266).

### Fixed

- The revision of the admin list endpoints no longer reads every newer change of
  other resource types. With a full change log the lookup took up to 40 ms on SQL
  and 68 ms on MongoDB in our test; it now takes less than 1 ms (#8270).
- On SQL stores, an unconditional restore that stops because the stored gateway
  trust bundle cannot be decoded answers `500` with
  `failure_class: "data_integrity"` and names the bundle. Before, it answered `503`
  as if the database were unavailable.
- On MongoDB, when an unconditional restore stops because a stored resource cannot
  be decoded, `restore_errors` names the resource by its id. Before, it printed the
  document `_id`: `<namespace>:<id>`, or the namespace for a gateway trust bundle.
- `request_deduplication` keeps the only stored response of a completed external
  operation replayable through a periodic cleanup when only active requests hold
  the cache over `max_entries`, as documented (#8266).
- `request_deduplication` no longer counts a released in-flight marker during
  eviction, which could drop a live replay (#8266).
- A `request_deduplication` in-flight lease no longer starts before a wait for a
  running cleanup (#8266).

### Security

- The test dependency `testcontainers` moves to `0.29.2`, which no longer uses the
  unmaintained `astral-tokio-tar`. The exception for RUSTSEC-2026-0440 is
  retired. Released binaries and images never contained the crate.
- The lockfile of the vendored `h2` copy, used only to run that copy's own tests,
  moves to releases without open advisories. The gateway's lockfile already had
  them.

## [1.4.0] - 2026-12-25

1.4.0 is a minor release of Ferrum Edge on the 1.x line. It lowers the cost of
large configurations, large admin writes and many plugins, and fixes problems
with DTLS and UDP sessions, retries and mesh status. It adds no settings. Read
these points before you upgrade:

- A restore refuses a proxy-scoped plugin on a proxy that does not support it
  (**Breaking**).
- On a MySQL server without strict mode, a write with a value that is too long
  for its column fails instead of being cut (**Breaking**).
- An HTTP/3 backend response that does not match its `Content-Length` is reset
  (**Breaking**).
- `openapi_validator` checks an uploaded file against a schema that describes it,
  also when the part has an `encoding` (**Breaking**).
- A custom plugin that builds `BackendTlsConfig` with every field written out no
  longer compiles (**Breaking**).
- A sidecar sends a request again when the peer refused its stream, if
  `retry_on_connect_failure` allows it.
- Some failures have another class or reason in logs and metrics:
  `response_failed`, `protocol_error` and `connection_pool_error`.
- `ai_semantic_cache` entries in Redis are not used again after the upgrade.

The frozen `V001` core database schema is unchanged and 1.4.0 adds no
migrations. ConfigSync revision `12` is unchanged; the build identity becomes
`1.4.0+configsync.r12`, so mixed `1.3.0`/`1.4.0` CP/DP peers refuse to sync and
must be upgraded together. Consumers pair Edge `v1.4.0` with
`contracts-edge-1.4.0`. See
[Upgrading to 1.4.0](docs/upgrade_guide.md#upgrading-to-140) for who is affected
and what to do.

### Changed

- **A client of a DTLS-terminating listener learns when the gateway ends its
  session.** The gateway now sends a `close_notify` alert, for example after the
  idle timeout or when the target of the session is gone. Before, it sent nothing,
  and the client kept sending into a session that no longer existed until its own
  timeout. As before, nothing is sent once the client's certificate is no longer
  trusted or its authorization has expired.
- **Restore checks the attachment that a proxy-scoped plugin implies.** Restore
  attaches such a plugin to the proxy its `proxy_id` names, also when that
  proxy's `plugins` does not list it, but its first check did not see the
  attachment. A conditional restore then stored an attachment that `POST /batch`
  refuses, for example `tcp_connection_throttle` on a UDP proxy, on MongoDB, and
  answered 503 on SQL. Both kinds of restore and `ferrum-edge validate --backup`
  now refuse such a payload with the other validation errors. **Breaking** for a
  payload that MongoDB accepted: remove the plugin, or attach it to a proxy that
  supports it.
- **AI response plugins read the `error` event of a Responses API stream.**
  `ai_semantic_firewall` and `ai_response_guard` already read the error message of
  a failed response, but not the `message` of the `error` event with which a
  stream can break off. The firewall reads it through `$.output_text`, and
  `max_completion_length` does not count it.
- **MySQL sessions use strict mode.** With a server that does not set it, MySQL
  cut a value that is too long for its column and only warned. A cut JSON column
  cannot be read back, so one accepted write kept every later load of its
  namespace from succeeding. Such a write now fails and stores nothing.
  **Breaking** if you relied on the cut: shorten the value.
- **An HTTP/3 backend response that does not match its `Content-Length` is
  reset.** A body that ended early, or that was longer than declared, was passed
  on to HTTP/3 clients as a complete response. **Breaking** for a backend that
  declares a wrong length: fix the header, or leave it out.
- **The keys of `response_caching` and `ai_semantic_cache` cover more of the
  proxy.** They now include the destination and TLS fields of the proxy that a
  dispatch rule can inherit, and `pool_enable_http2`. An edit of one of them can
  no longer replay an answer that the old backend gave. `ai_semantic_cache`
  entries in Redis are not used again after the upgrade.
- **`openapi_validator` validates a file part by its metadata under every declared
  encoding.** With an `encoding` for the part, a schema that describes the file,
  for example its `size`, was applied to the content instead. A part whose schema
  names other members is read as a value, also when it has a file name.
  **Breaking** for uploads that such a schema does not allow: they passed before
  and are now refused.
- **BREAKING for some custom plugins: `BackendTlsConfig` has a new field (issue
  #8297).** A custom plugin that builds this struct with every field written out no
  longer compiles. Take the remaining fields from a constructor, for example
  `..BackendTlsConfig::default_verify()`, or add
  `inline_key_components: Default::default()`. See the
  [upgrade guide](docs/upgrade_guide.md#custom-plugins-backendtlsconfig-has-a-new-field-issue-8297).
- **A ServiceWaypoint tunnel whose backend breaks off a response has its own
  termination reason (#8254).** When an inner HTTP/1.1 response failed after its
  head, the tunnel was counted as `inner_protocol_error` in
  `ferrum_mesh_service_waypoint_l7_tunnel_terminations_total`, and the warning
  blamed the peer. It is now counted as `response_failed`, and the warning names
  the backend side and an `error_kind`. The reason also covers a response that the
  gateway cut, for example at a size limit. The tunnel is still reset with
  `RST_STREAM(CONNECT_ERROR)`, and a peer that breaks off its own upload still
  counts as `inner_protocol_error`. If you alert on `inner_protocol_error` to
  notice backend failures, add `response_failed`.
- **A change that alters only consumers no longer probes the backends again
  (#8267).** It still does when gateway trust changes with it, when the
  configuration has a mesh block, or when a configuration file omits the
  timestamps of its other resources.
- **The control plane does less work per configuration change (#8260, #8272, #8275,
  #8276, #8280, #8281).** Incremental polls index only the resource kinds that
  changed. A fixed `FERRUM_CP_NAMESPACES` scope no longer reads every resource to
  choose what to poll. MeshSubscribe streams share a delta, xDS streams no longer
  copy the ConfigSync payload to wake up, and Gateway API translation finds the
  EndpointSlices of a backend by index. What data planes receive is unchanged.
- **Large configurations load and route faster (#8264, #8268, #8277, #8282,
  #8283).** The check for route conflicts indexes hosts instead of comparing every
  pair of proxies. A request that misses the route cache no longer tests every
  wildcard host and every prefix of its path. Upstream TLS settings are no longer
  resolved twice in a row. Matching and precedence are unchanged.
- **Requests and connections repeat less work (#8284, #8285, #8286, #8293, #8294,
  #8295, #8296, #8297, #8298, #8299).** This covers shared-port TCP routing, UDP
  session setup, DNS refresh, circuit breakers after service discovery, connection
  pool keys with inline certificates, HTTPS health probes that pin a server name,
  HTTP status metrics, HTTP/3 response buffers, the HTTP/1.1 fallback for HTTPS
  backends, and WebSocket origins. Behavior is unchanged.
- **Plugins repeat less work under load (#8265, #8266, #8273, #8274, #8287, #8288,
  #8289, #8290, #8291, #8292).** This covers `mcp_gateway`, `ai_tool_governor`,
  `ai_semantic_firewall`, `oidc_relying_party`, `request_deduplication`,
  `response_caching`, body rules on absent fields, reloads with many local
  rate-limit policies, and mirror transaction records. Limits, eviction order and
  expiry are unchanged.
- **A failed attempt gives up its response before the replacement request is sent
  (#8300).** Large error bodies and their connections were held until the
  replacement request had its response.
- **Large admin writes need far fewer database round trips (#8262, #8263, #8278).**
  `POST /batch` checks conflicts and upstream references with bulk reads, so a
  large batch blocks other writers for less time. Batch and restore write
  consumers with multi-row inserts on SQL. A proxy whose port and path are already
  in use still needs its own check. Deleting an API spec, or a proxy that
  one owns, reads its plugins in bulk. Errors and their order are unchanged.
- **Creating or replacing an API spec no longer keeps a second copy of it in
  memory** for undoing a late write (#8279).

### Fixed

- **Documentation examples pass validation (#8261, #8269, #8271, #8301).** The
  WebSocket Origin, file-mode testing, custom plugin and mesh service discovery
  examples no longer contain settings that `ferrum-edge validate` refuses.
- **DTLS handshakes recover in more cases.** A damaged handshake message
  that shares a datagram with other messages is now replaced by its
  retransmission, and a retransmitted message is no longer hidden behind another
  one in its datagram. The same holds for a message whose first copy was cut
  short, or that is divided in another way when it is sent again. A first datagram
  that ends before the cipher suite of the ServerHello no longer fixes the version
  to DTLS 1.2, and a ServerHello in several pieces is put together. A client
  repeats its ClientHello after one second also while the version is still open.
  Application data that arrives before the end of the handshake no longer fills the
  receive queue. The changes are part of patch 003 of the vendored `dimpl`.
- **DTLS 1.3 sessions handle tickets and key updates by the protocol.** A session
  ticket or key update that arrives behind application data is acknowledged at
  once. An acknowledgement names only messages that were processed. New send keys
  are used only after the peer acknowledged the key update.
- **The first data of a DTLS backend is delivered when it overtakes the end of the
  handshake.** A greeting that the gateway received before the last handshake
  message was lost.
- **A DTLS client is also told about the end of a session whose queue is full.** A
  failure while a session is set up on a shared port is reported for the proxy
  that the session selected, not for the one that names the listener.
- **UDP sessions end completely.** Datagrams that were kept while a session was
  being set up are no longer sent to a target that is gone, a reply that a plugin
  still held is no longer sent to the client after the session ended, and a
  stopped listener gives up the sessions it is still opening, without counting them
  as failures of their targets.
- **A changed order of proxies on a shared stream port takes effect at a reload.**
  They are tried in the order of the configuration, but the listener kept the
  order it started with.
- **An answer of service discovery to the previous configuration no longer
  replaces the targets of a reload.** An upstream that loses its active health
  check also loses the marks that the check had set.
- **The 60 seconds after which a session leaves an absent target are measured
  exactly.** A target that came back to its upstream or subset and left again
  between two checks started no new wait, and an edit of a `backend_port` that has
  no effect ended the wait at once.
- **A TCP listener takes its backend TLS client from the settings it was checked
  with.** A reload while the listener started could give it other ones, which a
  later reload did not correct.
- **The totals in repeated UDP and DTLS warnings agree with their `suppressed`
  counts.** Sessions that reported at the same moment could separate them.
- **A mesh data plane that uses a fallback control plane reaches it before it
  tries the primary again.** `FERRUM_DP_CP_FAILOVER_PRIMARY_RETRY_SECS` now starts
  when the stream to the fallback is open and the data plane has a first slice. With
  a short value, a fallback that accepted the connection and stayed silent was tried
  again and again, and the control planes after it never.
- **An HTTP/3 CORS preflight is answered when its request stream has ended.** A
  trailer section was taken for the end.
- **HTTP/2 requests are settled by their own stream when the connection closes.** A
  request that was handed over just before a `GOAWAY` was reported as canceled,
  also when its response had already arrived.
- **A buffered gRPC response that the backend cuts off with `RST_STREAM` or
  `GOAWAY` is classed as `protocol_error`,** like a streamed one. It was
  `connection_reset`.
- **AI plugins read a stream like the buffered answer.** Text beside the
  completion in a stream of JSON records no longer counts for
  `max_completion_length` of `ai_response_guard`. Redaction leaves the accepted
  values (`const`, `enum`) in a tool schema alone and does not redact its own
  placeholder. `ai_semantic_firewall` evaluates each source that an answer cites
  as a text of its own, and reads why a stream failed only through
  `$.output_text`.
- **The memory of `ai_semantic_cache` copies that a store replaced is freed by the
  background sweep.** It was held until other work reached them.
  `redis_local_copy_max_bytes` accepts an integer in a decimal spelling such as
  `1024.0`, as the schema says.
- **A relay uses a pooled buffer only when it is at most twice the size it asked
  for.** A relay with a small buffer could hold a much larger one for as long as
  it ran.
- **The sidecar injector starts pods with very long capture scripts.** Linux
  refuses a program argument of 128 KiB, which a pod with hundreds of ports could
  reach. When IPv6 capture is required, its rules are applied first, so a node
  that cannot apply them fails before any IPv4 rule is in place.
- **A FIPS build does not wait without limit for a PostgreSQL password file.** A
  file that cannot be read within 10 seconds is refused at startup.
- **A conditional restore on MongoDB checks plugin attachments and mTLS DNS
  identities again when it writes,** as the SQL stores do.
- **Admin writes read stored policies page by page.** The search for a policy that
  concerns a write loaded every plugin of that name in the namespace.
- **Passthrough proxies on a shared UDP port keep getting the sessions for their
  hosts while one of them is edited into an HTTP proxy.** Until the listener was
  reconciled, the gateway could stop reading the host name of new sessions on that
  port and send them to the proxy without `hosts`.
- **A control plane broadcasts a restore soon also when it answers an error for the
  namespace registry row alone.** The configuration is committed then, but the
  poll loop was not woken and the data planes waited for the next poll tick.
  Admin writes shortly before the first poll after a start no longer push that
  poll back. The same holds for a restore that was committed, but could not
  release its guard, and one poll now covers a write that was pending when a
  periodic poll began.
- **`waf` finds a multipart `_charset_` field in more forms.** A line that starts
  with `--` inside the headers of a part, or a field name in the extended
  `name*=` form, hid the field from `FE-ENCODING-001`. A field whose name only
  ends in `_charset_`, an encoded file name, and a second `=` in a form pair no
  longer match the rule by mistake.
- **A Gateway without routes no longer reports `Programmed=True` for a refused
  configuration.** When the control plane refuses a whole Kubernetes translation,
  it marks the namespaces that keep their last accepted configuration. It left out
  a namespace in which only a Gateway changed, and one in which only the services
  exported to it or the routes of a VirtualService changed.
- **A VirtualService waits only for the namespaces that serve it.** It reports
  `NamespaceHeld` also while a namespace that is held back still serves a route
  that the VirtualService no longer has. It no longer does so for its own
  namespace when it has no route there.
- **A ListenerSet reports `NamespaceHeld` when its new listeners are refused**
  with the whole translation. It stayed `Programmed=True` before.
- **Mesh telemetry names the destination of a request exactly when it reached
  one.** A request that a deadline ended while the gateway was still connecting or
  between two attempts, or whose upload an HTTP/2 connection gave back unsent, was
  recorded with the workload identity of its target and with mutual TLS. It is now
  recorded with an `unknown` destination. A request that the target already had, and
  that the client or a deadline then ended, or whose WebSocket upgrade the target
  refused, now names that target.
- **A peer that closes a ServiceWaypoint HTTP tunnel right after its last response
  no longer counts as a protocol error (#8250).** Such a tunnel sometimes ended as
  `inner_protocol_error` instead of `clean_close` in
  `ferrum_mesh_service_waypoint_l7_tunnel_terminations_total`. The gateway then
  also logged a warning that "the inner bytes are not valid HTTP" and reset the
  tunnel with `RST_STREAM(CONNECT_ERROR)`. It happened when the close arrived
  before the gateway had registered that its last HTTP/1 response was sent. That
  was rare, and more likely under load. The peer already had the whole response,
  so nothing was lost, and no tunnel hung.

  A peer that closes before a request head or a response is complete still counts
  as `inner_protocol_error`. The warning for that case now says that the peer
  closed the tunnel. If you match on the old text, update the match.
- **A retry no longer sends an HTTP/2 upload without its body.** When the name of
  the first target did not resolve, the gateway had not read the body yet. If the
  client had not declared a `Content-Length`, the next target got the request with
  an empty body and accepted it as complete. The client now gets the `502` of the
  first attempt, as it already did for a declared length.
- **A sidecar sends a request again when the peer refused its stream.** With a
  `retry` block, a request that arrived over HTTP/1.1 or HTTP/2 was not replayed
  after `REFUSED_STREAM` or a graceful `GOAWAY` that excluded it, although the peer
  had not processed it and `retryOn: refused-stream` of a VirtualService asks for
  the replay. A gRPC call that arrived over HTTP/3 was. As there,
  `retry_on_connect_failure` alone decides, whatever the method and the
  `retryable_status_codes`: a policy that turns it off and lists `502` no longer
  replays such a request. Logs and metrics now report it as
  `connection_pool_error` instead of `protocol_error`. A request without a body
  whose connection closed before it was sent is treated in the same way.

## [1.3.0] - 2026-12-24

1.3.0 is a minor release of Ferrum Edge on the 1.x line. It fixes several
connection problems, lowers the CPU cost of repeated tokens, large bodies and
large configurations, and adds three settings. Read these points before you
upgrade:

- **DTLS 1.3 to backends.** Releases 1.0.0 to 1.2.1 closed every DTLS 1.3
  session to a backend 40 seconds after it started. 1.3.0 fixes this.
- A response that an HTTP/2 backend cuts short with `RST_STREAM(NO_ERROR)` now
  fails instead of being passed on as complete.
- Some messages that 1.2.1 accepted are refused: a bare LF in HTTP/1.1 trailers,
  HTTP/1.1 response heads above 408 KiB, malformed DTLS handshake messages, a
  DTLS 1.2 key exchange group that was not offered, and, on routes with
  `grpc_method_router`, an HTTP/3 CORS preflight with a body behind an empty DATA
  frame. These changes are marked **Breaking**.
- `POST /batch` can answer `409` until an invalid `udp_rate_limiting` attachment
  that is already stored is repaired (**Breaking**).
- A control plane broadcasts an admin write soon after the commit. Send
  resources that belong together in one request.
- `jwks_auth` keeps the verified claims of repeated tokens in memory. You can
  turn this off.
- `ai_semantic_cache` entries in Redis are not used again after the upgrade.

The new settings are `redis_local_copy_max_bytes` for `ai_semantic_cache`,
`cache_verified_tokens` for `jwks_auth`, and the environment variable
`FERRUM_JWKS_VERIFIED_TOKEN_CACHE_MAX_BYTES`.

The frozen `V001` core database schema is unchanged and 1.3.0 adds no
migrations. ConfigSync revision `12` is unchanged; the build identity becomes
`1.3.0+configsync.r12`, so mixed `1.2.x`/`1.3.0` CP/DP peers refuse to sync and
must be upgraded together. Consumers pair Edge `v1.3.0` with
`contracts-edge-1.3.0`. See
[Upgrading to 1.3.0](docs/upgrade_guide.md#upgrading-to-130) for who is affected
and what to do.

### Added

- **`ai_semantic_cache` can keep in-memory copies of entries read from Redis.**
  The new `redis_local_copy_max_bytes` (default `0`, off; at most 1 GiB) sets a
  memory limit for them, on top of `max_total_size_bytes`. It helps when several
  gateways share one Redis and see the same prompts repeatedly: a repeat of an
  entry another gateway stored then needs no Redis round trip. A copy is served
  until this gateway's `ttl_seconds` after the entry was stored, even if its
  Redis key is deleted or replaced in the meantime.

### Changed

- **`ai_semantic_cache` in Redis mode answers from local memory first.** An
  exact lookup read Redis on every request, even when this process had stored
  the entry itself, and used its local copy only when Redis supplied none. It now
  reads Redis only when there is no fresh local entry. This helps repeats served
  by the gateway that stored the response; an entry stored by another gateway is
  still read from Redis on every hit by default. `ttl_seconds` and the Redis
  format are unchanged; the keys change for another reason, see #8232 below. If
  you replace a key in Redis, the gateway that stored the entry keeps serving
  its own answer until `ttl_seconds` ends, the entry is evicted, a configuration
  change rebuilds the plugin or the gateway restarts.
  Likewise, two gateways that store the same key at about the same time each
  serve their own answer; before, both served the one written to Redis last.
- **HTTP over TLS sends large bodies in fewer write calls.** rustls takes at
  most 64 KiB from one write by default. A full HTTP/2 batch with its frame
  headers is a few bytes larger, so its last bytes left in a write call of their
  own. The limit is now 80 KiB on client-facing HTTPS and on the backend HTTP/2,
  gRPC, direct HTTP/1.1, mesh mTLS and HBONE pools. In the gateway benchmark,
  with HTTP/2 and gRPC bodies of 70 KiB to 5 MiB, that saved about a third of
  the write calls and 3 to 6% of gateway CPU per request. The HTTP/2 peers there
  accept frames of 1 MiB, the gRPC peers the usual 16 KiB. Responses sent in
  small pieces gain nothing. A connection whose
  peer reads more slowly than the gateway sends can hold 16 KiB more unsent
  data.
- **A change to a large configuration is applied faster.** Each database poll or
  control-plane delta compared most configured resources with their previous
  version by converting both to JSON, partly twice. Resources that are equal are
  now recognized without the conversion, and the second comparison is usually
  skipped when nothing else changed the configuration in the meantime. In a benchmark with
  30,000 resources, applying a change to one proxy took 90 to 123 ms instead of
  190 to 234 ms; loading the change is not included. The more rows a change
  touches, the smaller the gain: about a third for 12,000 of 120,000. The set of
  detected changes is the same, including a credential or policy that changed
  under a reused `updated_at`. The time to apply a change still grows with the
  size of the whole configuration.
- **Redis connections set `TCP_NODELAY`.** Requests share a few Redis
  connections. With Nagle's algorithm on, a command written while an earlier
  one on the same connection was unacknowledged could wait for that
  acknowledgement. Every connection a Redis-backed plugin opens now turns it
  off. With a rate limit in Redis 1 ms away and 8 requests in flight, median
  latency fell from about 2.1 ms to 1.2 to 1.3 ms. The cost is gateway CPU when
  the connections are busy: 7 to 9% more per request with 32 in flight, and 6
  to 10% with 64. A gateway already at its CPU limit lost 5 to 9% of its
  throughput in the same test.
- **Batch writes and configuration polls against a large MongoDB config store
  are faster.** A request that writes one proxy gains little from this
  change; see the entry about single Admin API writes below.
  - Creating or updating a consumer with an API key or an mTLS identity, or a
    proxy or upstream with a name, checks that the value is unique. Those
    checks did not use their indexes and read every document of that kind in
    the namespace, so each write became slower as the namespace grew. They now
    read at most one document. No index changes, and no migration is needed.
  - The same applied to creating or updating a proxy that has a `listen_port`
    and `hosts` but no `listen_path`: the route check read every proxy without a
    `listen_path` in the namespace. It can now use the index on the port, which
    helps when such proxies are spread over many ports.
  - On a replica set, an incremental poll read changed resources one at a time.
    It now reads up to 500 per query, in the same snapshot.
- **A control plane broadcasts its own admin writes soon after the commit, not
  at the next poll tick.** A config write through a control plane's admin API
  used to reach the data planes only at the next `FERRUM_DB_POLL_INTERVAL` tick,
  15 seconds later on average at the default of 30. The write now wakes that
  control plane's poll loop. Responses are unchanged and do not wait for the
  poll. Bursts share polls, and a long poll is followed by a longer pause, so a
  bulk load does not turn into back-to-back reloads. Writes taken by another
  control plane, direct database writes, writes sent with `?apply=async`, and
  all writes on a standalone MongoDB still wait for the tick. Each request can
  now reach the data planes on its own: a route created in one request and
  secured in the next is served without its plugin for a couple of seconds. Send
  resources that belong together in one `POST /batch` or API spec, or use
  `?apply=async` on all but the last request. See
  [How soon an admin write reaches the data planes](docs/cp_dp_mode.md#how-soon-an-admin-write-reaches-the-data-planes).
- **Streamed uploads to an HTTP/3 backend use fewer, larger DATA frames.** The
  gateway merges small request chunks that an HTTP/3 or HTTP/2 client has already
  delivered, up to 16 KiB, instead of relaying each QUIC packet or body frame on
  its own. It never waits for more data, so a small interactive message is still
  relayed at once. See [Upload batching](docs/http3.md#upload-batching).
- **TCP relays and HTTP/1.1 WebSocket tunnels with TLS on both sides use copy
  buffers of at most 64 KiB.** A proxy whose connections carry 4 MiB or more used
  to get 256 KiB buffers for each direction. By default the TLS library takes at
  most 64 KiB per write, so the rest mostly cost memory and some CPU. Relays with
  a plaintext side keep the larger buffers, which save them system calls, and so
  do HTTP/2 and HTTP/3 WebSocket clients. A `FERRUM_ADAPTIVE_BUFFER_MIN_SIZE`
  above 64 KiB still applies, a larger `FERRUM_ADAPTIVE_BUFFER_DEFAULT_SIZE`
  applies until a proxy's traffic is known, and nothing changes when adaptive
  sizing is off.
- **Single Admin API writes are faster in a large namespace.** Two checks read
  every proxy and plugin config of the namespace, and one of them every consumer
  too, so each write became slower as the namespace grew. No index changes, and
  no migration is needed.
  - Inside each write, the store checks again for plugins attached to the wrong
    kind of proxy and for ambiguous mTLS DNS identities. It now reads the
    namespace for that only when the namespace holds, or the write adds, an
    enabled `tcp_connection_throttle`, `udp_rate_limiting`, or `mtls_auth` with
    `cert_field: san_dns`.
  - Before a proxy is created or updated, the Admin API checks its `mtls_auth`
    and `spiffe_identity` plugins. It now reads the namespace for that only when
    one of them applies to the proxy.
  - Every write that these checks refused is still refused. One thing changes: a
    stored row that cannot be decoded no longer blocks creating or updating an
    HTTP proxy, or a `proxy` or `proxy_group` scoped plugin config, that needs
    neither check.
  - Some writes still read the whole namespace for other checks: creating or
    updating a stream proxy, a proxy with `mtls_auth`, a `global` plugin config,
    an enabled `transaction_log_schema` or a plugin config with a `schema_ref`,
    deleting a proxy or a plugin config, and writing a Consumer with an mTLS,
    HMAC or JWT credential.
- **`jwks_auth` no longer repeats the signature check for a token that keeps
  coming back.** A token that is used often costs less CPU per request; one that
  is used a few times gains nothing, and a changed JWKS document starts it over.
  What is accepted does not change: a JWKS rotation or withdrawal, a
  key set past `jwks_max_stale_seconds`, `exp`, `nbf`, scopes, roles, the
  certificate binding, and the DPoP proof all still apply to every request.
  The verified claims of such a token, which can include personal data, now
  stay in process memory until the token expires, for at most 15 minutes after
  its last signature check; a sweep once a minute then frees them. Set the new
  `cache_verified_tokens: false` to verify every request in full and keep no new
  claims.
  `FERRUM_JWKS_VERIFIED_TOKEN_CACHE_MAX_BYTES` limits the memory for the whole
  process (default 64 MiB); `0` turns this off for every instance, including
  the one mesh mode generates. See **Repeated tokens** in
  [`jwks_auth`](docs/plugins.md#jwks_auth).
- **The support policy says when a minor release may refuse a configuration.** It
  reserved every tighter check for a major release. A minor release may now refuse
  a value that earlier releases ignored, misread or handled unsafely, or that
  exceeds a new protective limit. A value that worked as documented still keeps
  working until a major release. See
  [Tighter validation](docs/support_policy.md#tighter-validation).
- **The vendored hyper moves from 1.10.0 to 1.13.1.** hyper is the HTTP/1.1 and
  HTTP/2 library of the gateway. The new version contains the fixes of five of
  our own patches, which are gone (hyper 010 to 013 and hyper-util 001). No
  setting changes. You may notice:
  - **Retries through the reqwest client.** A backend can close a fresh HTTP/1.1
    connection while the request still waits to be sent on it. hyper now says
    that the request was never sent, so the gateway logs `connection_pool_error`
    instead of `connection_closed` or `connection_reset`, and
    `retry_on_connect_failure` applies whatever the method. A first write that
    fails keeps its old class. The direct HTTP/1.1
    pool already worked this way. The reqwest client carries retries, requests
    that body plugins still work on, and all HTTP/1.1 backend requests with
    `FERRUM_POOL_HTTP1_DIRECT=false`.
  - **Breaking: strict line ends in HTTP/1.1 trailers.** A chunked body whose
    trailer section contains a bare LF is refused. Before, hyper read past it.
    End every trailer line with CRLF.
  - **Repeated HTTP/1.1 trailer fields.** A trailer field that a message contains
    more than once keeps all its values. Before, only the last one was kept.
  - **Oversized HTTP/1.1 request heads.** The size of the whole head, request
    line included, is checked more strictly against
    `FERRUM_MAX_HEADER_SIZE_BYTES` (at least 8 KiB). A head above it was already
    refused, with `431` or `400` depending on how it arrived. It is now more
    often the `431` without a body. Responses from HTTP/1.1 backends and requests
    to the Admin API have hyper's own limit of 408 KiB instead. A larger head
    could pass there before, depending on how it arrived, and is now refused.
    **Breaking** if you use such heads.
  - **`Content-Length` next to `Transfer-Encoding`.** When an HTTP/1.1 backend
    sends both, `Content-Length` is no longer passed on.

### Fixed

- **A response that an HTTP/2 backend cuts short with `RST_STREAM(NO_ERROR)` is no
  longer passed on as complete.** hyper reported such a reset as the ordinary end
  of the body, so the client could receive a shortened response without an error
  unless `Content-Length` gave it away. The response now fails: the client's
  HTTP/2 stream is reset with `INTERNAL_ERROR`, an HTTP/1.1 connection is closed
  without the final chunk, and a response that the gateway buffers becomes a
  `502`. The log has `body_error_class`
  `protocol_error`, and the failure counts against the backend like any other
  reset during the response. A native gRPC response that the gateway buffers
  has the class `connection_reset` instead and answers `UNAVAILABLE` under HTTP
  `200`. A backend that ends its response first and then
  sends the reset, to say that it does not need the rest of the upload, is not
  affected.
- **DTLS handshakes recover better from lost, repeated and damaged messages.** The
  vendored `dimpl` copy takes over later upstream fixes. A DTLS 1.3 session to a
  backend was closed 40 seconds after it started, because the handshake deadline
  kept running; it now ends with the handshake. A lost handshake message or key
  update is sent again after about one second; before, often nothing was sent again
  until the handshake timed out. A damaged handshake message is replaced by its
  retransmission instead of failing the handshake. Messages far ahead of the
  handshake no longer fill the receive queue, and a gap in a DTLS 1.3 flight no
  longer makes the session timer fire without a pause. Repeated messages trigger a
  resend at most once per retransmission timeout, the rest of a datagram is dropped
  after four records that do not decrypt, and a DTLS 1.2 client refuses a key
  exchange group it did not offer. **Breaking** for two kinds of peers:
  - A DTLS 1.2 backend that picks a group outside `FERRUM_TLS_KEY_EXCHANGE_GROUPS`,
    for example `secp384r1` with the default `X25519,secp256r1`.
  - A DTLS client or backend that sends malformed handshake messages: extra bytes
    at the end of a message, or an empty or malformed list in an extension that
    the gateway reads. Both were ignored before. Such a message is now dropped, so
    the handshake does not complete.

  The changes are part of patch 003 of the vendored copy.
- **A DTLS connection to a backend no longer fails when the backend's first
  datagrams arrive out of order.** The gateway ended the attempt when the first
  datagram it received did not tell which DTLS version the backend speaks, for
  example when a later part of the answer overtook its start. It now ignores such a
  datagram and waits for the rest within the connect timeout. A steady stream of
  datagrams no longer holds back the repetition of a lost ClientHello. A DTLS 1.3
  session ticket from a backend is acknowledged, so that the backend need not send
  it again, and then ignored. The answer to a DTLS 1.3 key update goes out at once
  instead of with the next datagram. The changes to `dimpl` are part of patch 003.
- **An upstream change that keeps its `updated_at` now takes effect when it
  arrives through incremental polling or a control-plane delta (#8224).** The
  poll finds a changed row by its change record, but the apply step then compared
  only `updated_at` for upstreams. A row saved again with the same timestamp was
  dropped, and because the poll moved on, the gateway kept the old targets until
  the next full reload or the next edit of that upstream. If a proxy changed the
  same way in the same poll, the published configuration listed the new targets
  while the load balancer still used the old ones, and a full reload did not
  repair that.
- **`POST /batch` and restore re-check `udp_rate_limiting` attachments under the
  namespace lease (#8226).** The second check, inside the write transaction on
  SQL and before it on MongoDB, already ran for `tcp_connection_throttle` but not
  for a graph whose only reason to run it was a `udp_rate_limiting` plugin. The
  first check already refused an attachment to a TCP or HTTP proxy, so this
  closes a gap in the second check, not in the first. If the namespace already
  holds an invalid attachment, for example from a direct database edit, such a
  batch is now refused with 409 until that is repaired. A batch whose first check
  already sees the attachment, for example because it also writes a `global`
  plugin config, still gets a 400. **Breaking** for such a
  namespace; `ferrum-edge validate --backup` finds the attachment.
- **The caches no longer serve an answer stored before an edit of how its proxy
  reaches the backend (#8232).** A global or proxy-group instance keeps its
  entries when a proxy is edited, and Redis entries outlive any reload:
  - `ai_semantic_cache` keys left out the proxy's `backend_path`,
    `strip_listen_path` and `preserve_host_header`.
  - `ai_semantic_cache` and `response_caching` keys left out `upstream_subset`,
    `dns_override`, the backend TLS settings and, on a proxy with an upstream,
    `backend_scheme`.

  The keys now include all of them. An edit of the upstream's targets still does
  not change them. **After the upgrade, `ai_semantic_cache` entries in Redis are
  not used again** and expire by their TTL, so expect more provider calls until
  the cache is warm. Gateways on the old and the new version do not use each
  other's entries.
- **A TCP or UDP proxy that is edited into an HTTP proxy closes its old port
  (#8234).** The reload looked only at the new version of the proxy and left the
  listener running, on a port the configuration no longer declares, until
  something else made the gateway reconcile its stream listeners, such as an
  edit of another stream proxy. A TCP listener could relay new connections to the
  backend of the new HTTP proxy, past its HTTP plugins. A listener now also
  refuses new connections and sessions in the short time before it closes.
- **An empty DATA frame no longer ends an HTTP/3 body (#8236).** RFC 9114 allows
  a DATA frame of length 0 anywhere in a request or response body. Ferrum read
  it as the end of the body, with these effects when more data followed:
  - An upload with a `content-length` was refused as malformed. For any other
    upload the gateway closed the client's connection with
    `H3_FRAME_UNEXPECTED`, which also failed the other requests on it. A backend
    never received a shortened upload as a complete one.
  - A response from an HTTP/3 backend failed in the same way. Without a
    `content-length`, and when the rest came later than
    `backend_read_timeout_ms`, the client instead received the shortened
    response as a complete one.
  - A WebSocket or CONNECT-UDP tunnel over HTTP/3 ended.
  - A CORS preflight with a body behind the empty frame passed as one without a
    body. On a route with `grpc_method_router`, the `cors` plugin then answered
    it instead of the `403` that a preflight with a body gets. It was not
    forwarded to the backend. **Breaking** for a client that sends such a
    preflight.

  Ferrum now skips these frames and reads on. A single empty DATA frame directly
  before the end of the body or before trailers already worked and still does.
  The fix is in the vendored h3 (patch 007).

## [1.2.1] - 2026-12-23

1.2.1 is a patch release of Ferrum Edge on the 1.2 line, with fixes only. It
fixes both known issues of 1.2.0: a data plane could wait up to 150 seconds
after a dropped control-plane connection before it tried again, and a mesh data
plane had no time limit for a silent control plane or SPIRE agent. Some of the
fixes set a shorter or a new time limit, and the sample `docker-compose.yml`
publishes one port on loopback only; the upgrade guide says who is affected.

The frozen `V001` core database schema is unchanged and 1.2.1 adds no
migrations. ConfigSync revision `12` is unchanged; the build identity becomes
`1.2.1+configsync.r12`, so mixed `1.2.0`/`1.2.1` CP/DP peers refuse to sync and
must be upgraded together. Consumers pair Edge `v1.2.1` with
`contracts-edge-1.2.1`. See
[Upgrading to 1.2.1](docs/upgrade_guide.md#upgrading-to-121).

### Fixed

- **A peer that accepts a connection and then stays silent no longer holds a mesh
  data plane (#8208).** Two waits had no limit:
  - **Mesh configuration.** The native `MeshSubscribe`, `xds` and `stock_xds`
    clients limited only the TCP connect. A control plane, or a load balancer in
    front of it, that accepted TCP and never answered the TLS handshake held the
    client: it did not fail over, did not back off and logged nothing. The
    connection as a whole is now limited to 20 seconds. For `xds` and
    `stock_xds` the limit is `FERRUM_MESH_XDS_CONNECT_TIMEOUT_SECONDS` plus 10
    seconds when that is longer. A timeout counts as an ordinary dial failure. A
    value of `0` still removes the separate TCP limit, but no longer leaves the
    connection without one.
  - **SPIRE agent.** A frozen agent still accepts connections on its socket, and
    nothing limited the wait for its answer, so Ferrum stopped renewing its SVID
    until the agent process ended. An agent that froze on an open stream was not
    reported at all. The agent now has 60 seconds to send its first message, and
    an HTTP/2 keepalive ends an open stream whose agent stopped answering. Each
    failure is logged, increments `ferrum_mesh_cert_rotation_failures_total` and
    sets `ferrum_mesh_ca_health` to `0`. The current SVID keeps serving while
    Ferrum reconnects.
- **The sample `docker-compose.yml` publishes the control plane's gRPC port on
  host loopback only.** The `cp-dp` profile runs configuration sync in
  plaintext and published port `50051` on every host interface. The sample data
  planes use the compose network and are unaffected. To connect a data plane
  from another host, configure TLS on the control plane and publish the port
  explicitly.
- **A request sent while its HTTP/2 connection closes no longer waits for a
  timeout (#8207).** In a narrow race the connection could end just as a request
  was handed to it, and nothing then answered that request:
  - A data plane that reconnected over a path that accepts connections and
    closes them (a load balancer or port forward without a control plane behind
    it) could wait 150 seconds for the answer to `Subscribe` before it tried
    again or failed over. It kept serving its last configuration meanwhile.
  - A proxied HTTP/2 or gRPC request could wait for `backend_read_timeout_ms`,
    or without a limit when that is `0`.

  Such a request now fails at once as a request that never reached the peer. The
  data plane reconnects on its normal backoff, and a proxied request whose body
  can be sent again falls under the route's `retry_on_connect_failure`. The fix
  is a backport of
  [hyperium/hyper#4242](https://github.com/hyperium/hyper/pull/4242) to the
  vendored hyper.

  A data plane now also waits at most 30 seconds, not 150, for a control plane
  that accepts the connection and never answers `Subscribe`. The bound is fixed
  and covers building the snapshot, not transferring it.

## [1.2.0] - 2026-12-22

1.2.0 is a minor release of Ferrum Edge on the 1.x line. It adds an opt-in
Prometheus exporter and a `reporter` label for mesh metrics, opt-in post-quantum
key exchange (`X25519MLKEM768`), WebSocket upgrades to h2c Unix-socket backends,
Gateway API `TLSRoute` Terminate mode, Istio `ServiceEntry` `workloadSelector`,
more `outlierDetection` fields, and PagerDuty and Opsgenie notification channels.
It also checks configurations and requests more strictly. Read these points
before you upgrade:

- Startup and `ferrum-edge validate` refuse some settings that 1.1.1 accepted:
  `FERRUM_ACME_AUTO_RENEW_ENABLED=true` on a build without the `acme` feature
  (all published images and binaries), invalid TLS store limits, a TLS policy
  that DTLS cannot use, and, in FIPS mode, a PostgreSQL or MySQL store with a
  password.
- PostgreSQL and MySQL URLs with TLS parameters the driver does not use are
  refused.
- A `backend_path` or target `path` with `?`, `#` or whitespace is refused.
- Routes with `serverless_function` or `ai_request_guard` refuse WebSocket
  upgrades, and `jwks_auth` refuses OpenID Connect ID tokens by default.
- The AI, MCP and validation plugins read more of each request and response, and
  refuse bodies they cannot read.
- Injected sidecars capture IPv6 by default.
- Ambient pods capture outbound IPv6 by default.
- The Kubernetes controller refuses conflicting and invalid routes one by one
  and reports it in their status.
- `tcp[]` and `tls[]` VirtualService routes apply in fewer places.
- Data planes no longer need the control plane's `FERRUM_ADMIN_JWT_SECRET`.
  Remove it from them and rotate it.

The frozen `V001` core database schema is unchanged and 1.2.0 adds no
migrations. ConfigSync revision `12` replaces revision `10`; the build identity
becomes `1.2.0+configsync.r12`, so mixed `1.1.x`/`1.2.0` CP/DP peers refuse to
sync and must be upgraded together. Consumers pair Edge `v1.2.0` with
`contracts-edge-1.2.0`. See
[Upgrading to 1.2.0](docs/upgrade_guide.md#upgrading-to-120) for every change,
who is affected and what to do.

### Security

- **Update `block-buffer` to `0.12.1` (`0.12.0 -> 0.12.1` in the root
  `Cargo.lock`).** The hashing crates use this buffer. In `0.12.0` a panic that
  is caught while a block is processed could leave the buffer with a wrong
  position. `fuzz/` and `tests/performance/mesh/` already locked `0.12.1`. No
  configuration or API change.
- **`jwks_auth` no longer admits an OpenID Connect ID token as an API access
  token, and can require an access-token shape.** An ID token is signed by the
  same IdP key as an access token and carries `aud = <client id>`, so a provider
  whose `audiences` named that client accepted it like an access token. After
  signature, issuer, audience and expiry checks a provider now refuses a token
  that carries an ID-token marker: a payload `typ` claim of `ID`, a `token_use`
  claim of `id`, an `at_hash` or `c_hash` claim, or a JOSE header `typ` of
  `id_token+jwt`. Two new opt-in provider settings require an access-token shape
  for IdPs whose ID tokens carry none of these markers: `required_token_types`
  (accepted JOSE header `typ` values, for example `["at+jwt"]`) and
  `required_claims` (top-level claim name to accepted string values, for example
  `{"typ": "Bearer"}` for Keycloak or `{"token_use": "access"}` for Amazon
  Cognito). A refused token is tried against the remaining providers and
  otherwise gets the generic `401`; the first refusal by each provider logs one
  warning naming the provider index and the reason. Providers that share one
  exact `issuer` must now agree on `allow_id_tokens`, `required_token_types` and
  `required_claims`.
  **Upgrade notes:**
  - Routes that accept ID tokens as API credentials stop admitting them, as
    do providers whose access tokens carry one of the markers above. Set
    `providers[].allow_id_tokens: true` on each provider concerned to keep the
    earlier behaviour. The warning above identifies the affected provider.
  - Mesh `RequestAuthentication` rules are unchanged: their translated
    providers set `allow_id_tokens: true`, matching Istio, which accepts any
    JWT whose issuer, audience and key match.
  - A configuration that sets `allow_id_tokens`, `required_token_types` or
    `required_claims` is rejected by earlier releases as an unknown provider
    key. Remove those keys before rolling back, and before pushing such a
    configuration from a control plane to data planes that run an earlier
    release.
- **`ai_request_guard`, `ai_prompt_shield` and `ai_semantic_firewall` judge an
  untranslated gRPC-Web request body by its bytes.** On a route without the
  `grpc_web` plugin, a request labelled `application/grpc-web`,
  `application/grpc-web+json`, `application/grpc-web-text` or
  `application/grpc-web-text+json` was treated as framed gRPC and skipped
  without buffering. These labels are now buffered and judged by their bytes,
  like any other non-JSON label: genuine gRPC-Web frames pass through unchanged,
  and a JSON body under the label is evaluated. Routes with `grpc_web` are
  unchanged. Under any sniffed label, `ai_prompt_shield` also recognises a few
  more lenient encodings of a JSON document, so `reject` and `redact` refuse
  such a body when it is not strict JSON.

  Upgrade note: on a route that carries any of these plugins but not
  `grpc_web`, untranslated gRPC-Web uploads change as follows.
  - They are held in memory before dispatch instead of streaming, so they
    count against the buffered-request limits
    (`FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES`, and
    `FERRUM_REQUEST_BUFFER_FALLBACK_MAX_BYTES` when
    `FERRUM_MAX_REQUEST_BODY_SIZE_BYTES` is `0`).
  - `ai_semantic_firewall` in `mode: enforce` with `on_error: reject` and
    `fail_on_uninspectable_body: true` refuses one above its 10 MiB collection
    ceiling (about 7.5 MiB of payload in `-text` mode); such uploads used to
    stream through.
  - `ai_prompt_shield` with `action: reject` or `redact` refuses one whose
    `Content-Encoding` the gateway cannot decode. It also judges one exactly
    as under `text/plain` when the label declares a `charset` other than
    UTF-8, and may refuse a genuine frame, or a body of several frames,
    whose bytes can also be read as a JSON document.

  To keep genuine gRPC-Web traffic out of these plugins' scope, add the
  `grpc_web` plugin to the route: the backend then receives native gRPC,
  which these plugins leave alone (`grpc_web` still buffers each request to
  validate its frames). Otherwise keep large gRPC-Web uploads off routes that
  carry these plugins.

- **eBPF node-agent: per-pod capture and the direct-pod guard stay in place
  while the node-agent is not running.** The per-pod cgroup capture hooks and
  the host-veth direct-pod guard were process-owned links: a node-agent restart,
  SIGKILL, OOM kill, crash, or crash-looping startup removed them until a new
  node-agent re-enrolled the pod. They are now pinned under
  `/sys/fs/bpf/ferrum/pods/<pod uid>/`, a shutdown hands them over instead of
  detaching them, and the next node-agent adopts them and releases each only
  after attaching its own links for that pod, or once the pod is removed. The
  guard is pinned on kernels with TCX (6.6 and newer). Before removing Ferrum
  from a node, un-mesh its workloads while the node-agent runs; see
  `docs/upgrade_guide.md`.
- **An injected sidecar now adopts the stricter inbound mTLS posture its own
  workload's policies select, once, when that workload is published.** Without
  `FERRUM_MESH_PEER_AUTH_LIVE_RELOAD_ENABLED`, a sidecar fixes its inbound
  PeerAuthentication posture from its first mesh slice, and that slice usually
  lacks the sidecar's own workload, because a pod is published only once Ready
  and its sidecar must start first. Selector-scoped policies and `portLevelMtls`
  overrides for the workload were therefore not applied to its inbound listener.
  When the startup slice did not resolve the sidecar's own workload, the first
  slice that does is now applied once through the live-reload rebuild, provided
  the posture it selects is no weaker on any port than the one in force
  (`DISABLE` < `PERMISSIVE` < `STRICT`). Until then the sidecar serves the
  posture resolved without its workload. Workloads that share a service account
  should set `FERRUM_MESH_WORKLOAD_LABELS` or use one service account each; see
  `docs/mesh.md` → "Sidecar: one-time adoption of its own workload's posture".
  **Upgrade note:** sidecars may tighten their inbound posture shortly after
  start without a restart. A relaxing selector policy still needs live reload
  (`FERRUM_MESH_PEER_AUTH_LIVE_RELOAD_ENABLED`). When the stricter inbound
  listener cannot be built, the slice that publishes the sidecar's workload
  is now refused, and so is every later slice that would adopt a posture,
  until the listener can be built. This can happen when the workload's policy
  selects `STRICT` and a non-production sidecar has no TLS server identity or
  nothing to verify client certificates with (no client CA bundle and no
  gateway SVID, which requires `FERRUM_MESH_ALLOW_NO_CA`), or when the startup
  posture was `DISABLE` and the client CA bundle
  (`FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH`) cannot be read or parsed.
  Refused slices are reported to the control plane and the last accepted
  configuration keeps serving. To fix it, give the sidecar a TLS server
  identity or client CA and restart it, or make the client CA bundle readable
  and valid, which the next slice picks up.
- **GRPC-Web translation no longer relays a trailer frame the backend wrote into
  its message stream.** When `grpc_web` translated a native gRPC response,
  backend DATA bytes were forwarded as-is ahead of the gateway's own trailer
  frame. gRPC-Web clients stop at the first trailer frame (flag bit `0x80`), so
  one in the backend's DATA stream ended the response without the gateway's
  trailer rules. Native gRPC never carries that frame in the body. The streaming
  translators (HTTP/1.1, HTTP/2 and the HTTP/3 cross-protocol relay) now relay
  only the whole frames ahead of it and end the response with a gateway
  `grpc-status: 13` (`INTERNAL`) terminal; the buffered translator refuses the
  body through its existing fail-closed path. Other flag values and partial
  frames are relayed as before. Upgrade note: a backend that answers a
  translated (native gRPC) request with gRPC-Web framing now ends in `INTERNAL`
  after the frames ahead of its trailer frame, and the streaming paths count
  that as a backend failure.
- **NodeWaypoint UDP/DTLS sessions are now authorized against the policies of
  their destination.** With
  `FERRUM_MESH_NODE_WAYPOINT_UDP_LISTENERS_ENABLED=true`, `mesh_authz` judges
  each NodeWaypoint UDP/DTLS listener session against the namespace- and
  selector-scoped `AuthorizationPolicy` set of the Service workloads the
  listener relays to on that node, the same rule the TCP capture relay and the
  HTTP path apply. The attributed source pod supplies only the source principal.
  When several same-node workloads back the Service, a refusal by any one of
  them refuses the session, so a source must be allowed by every backend's
  `ALLOW`-list. Ordinary NodeWaypoint TCP stream sessions are unchanged.
  Operator-visible changes:
  - A policy whose `selector` matches only the SOURCE pod no longer applies to
    that pod's outbound NodeWaypoint UDP/DTLS sessions; it governs traffic to
    that pod. Likewise a namespace-wide policy in the source's namespace no
    longer applies to sessions whose destination is in another namespace. To
    restrict what a pod may send over UDP/DTLS, write the policy on the
    destination workload (a `selector` matching it), as a namespace-wide policy
    in the destination's namespace, or as a mesh-wide rule.
  - A listener whose destination workloads cannot be resolved refuses every
    session (403, `mesh_authz.deny_policy=destination_scope_missing`) while any
    enforcing namespace- or selector-scoped policy is loaded, and an unattributed source
    is refused (`scope_missing`) while any such policy, including one carried
    by the NodeWaypoint capture inventory, is loaded.
  - An operator-configured `mesh_authz` with `per_pod_policy_scoping: true` and
    a flat `mesh_policies` list (no `mesh_slice`) has no Service or workload
    inventory, so it cannot resolve any destination: with an enforcing
    namespace- or selector-scoped policy in that list it now refuses every NodeWaypoint
    UDP/DTLS listener session (`destination_scope_missing`). Such an instance
    must carry the destination inventory in a `mesh_slice` (its `services` and
    `workloads`), keep only mesh-wide policies, or leave NodeWaypoint UDP/DTLS
    authorization to the mesh-injected `__mesh_authz`.
- **`ai_tool_governor` no longer forwards a binary Bedrock event stream in
  enforce mode.** With `streaming_response_tool_calls` enabled, a 2xx
  `application/vnd.amazon.eventstream` response (Bedrock `ConverseStream` /
  `InvokeModelWithResponseStream`) stayed on the buffered path and was forwarded
  without inspection. Such a response is now rejected with `502` in enforce mode
  and released unchanged in dry-run, whether or not the request was marked as
  streaming. Event-stream framing is also recognised from its bytes (a valid
  prelude CRC32, after decoding a supported `Content-Encoding`) under any
  `Content-Type`, and a binary body on a stream-marked request gets the same
  treatment under any `Content-Type`. Upgrade note: an enforce-mode route with
  `streaming_response_tool_calls: true` now returns `502` for Bedrock streaming
  responses and for binary bodies (images, audio, non-UTF-8 text) answering a
  stream-marked request; use `dry_run` or disable
  `streaming_response_tool_calls` on that route to keep forwarding them
  ungoverned.
- **A ServiceWaypoint whose binding records no class refuses its configuration
  while an enforcing `GatewayClass`-targeted AuthorizationPolicy is visible to
  it.** An `ALLOW`, `DENY` or `CUSTOM` policy that targets a `GatewayClass` can
  only be judged against the waypoint's class. The slice builder now carries
  such a policy into the slice of a waypoint whose binding has no
  `gateway_class_name`, and `mesh_authz` refuses that generation, as
  `docs/mesh.md` describes. This applies on every configuration source: a file,
  native or embedded binding without the field, and a Kubernetes binding made
  only from Services labelled or annotated `istio.io/use-waypoint` while no
  `istio-waypoint` / `ferrum-waypoint` Gateway of that name exists; an xDS data
  plane rejects the response. A running waypoint keeps its last accepted
  configuration. After a restart or upgrade, an affected waypoint does not serve
  until its binding records a class or the policy is removed or made `AUDIT`.
  `AUDIT`-only policies, a binding with `waypoint_for: none`, and a waypoint
  with no binding at all (which admits no destination) are unchanged. See
  [ServiceWaypoint bindings without a
  class](docs/upgrade_guide.md#servicewaypoint-bindings-without-a-class-refuse-enforcing-gatewayclass-policies)
  for how to find and fix affected waypoints before upgrading.
- **Client-sent underscore spellings of the forwarding headers no longer reach
  the backend.** The always-on strip of `X-Forwarded-For`, `X-Forwarded-Proto`
  and `X-Forwarded-Host` (and of an untrusted peer's `X-Real-IP`) compared exact
  names, so a client `X_Forwarded_For`, `X_Forwarded_Host`, `X_Forwarded_Proto`
  or `X_Real_IP` was forwarded beside the gateway's regenerated values. Some
  backends (Rack, WSGI, PHP-FPM) read both spellings as one variable. These
  names are now matched the way such backends read them (ASCII case-insensitive,
  `_` as `-`) on HTTP/1.1, HTTP/2, HTTP/3, gRPC, WebSocket, the HTTP/3 bridges,
  request trailers and the `request_mirror` / `load_testing` secondaries.
  Non-exact `X-Real-IP` spellings are stripped from trusted peers too; the exact
  `X-Real-IP` from a trusted peer still passes. **Upgrade note:** a backend that
  relied on receiving an underscore spelling of these headers from a client or
  trusted proxy no longer gets it; this includes a `FERRUM_REAL_IP_HEADER`
  configured as an underscore spelling of `X-Real-IP` (client-address resolution
  still reads it, but it is no longer forwarded). A gRPC-Web trailer block
  naming one of these spellings is now refused like the exact names.
- **A Kubernetes `AuthorizationPolicy` `action: CUSTOM` now reaches the data
  plane together with its external authorization provider.** The control plane's
  Kubernetes overlay composition dropped the root-namespace
  `meshConfig.extensionProviders` entries the translator had bound, so the
  published mesh carried the CUSTOM policy without its provider, and every data
  plane it selected refused that slice and kept its previous one. The overlay
  now layers the bound providers keyed by provider name (a Kubernetes provider
  replaces a same-named provider from another source) and withdraws them with
  the policy.
- **The Sidecar SVID-mTLS HTTP pool no longer reuses a connection past its
  credentials' lifetime.** On a `Sidecar`-topology mesh data plane (and the
  Gateway-to-Mesh bridge with `topology: sidecar`), a pooled outbound connection
  to a destination sidecar kept carrying new requests after the destination's
  SVID had expired, for as long as traffic kept it warm, while a fresh dial to
  the same peer was refused. The pool now records the earliest of the peer
  leaf's `notAfter`, the gateway leaf's `notAfter` and the `nextUpdate` of the
  CRLs that cover the peer's certificate chain (#8054) at the handshake, and
  never hands the connection to a new request past it, matching the HBONE pool
  and the raw-TCP tunnel lane. Behaviour change: when such a CRL passes its
  `nextUpdate` without a reload, connections of this pool are no longer reused,
  so each request dials until the CRL is refreshed.
- **Namespace-bounded operators can no longer point a Redis-backed plugin at
  another namespace's keys.** An `operator` token with an `ns` claim (or any
  operator under `FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM=true`) may now only
  introduce an explicit `redis_key_prefix` that is the addressed namespace or
  starts with `<addressed namespace>:`, on every Redis-backed plugin
  (`rate_limiting`, `graphql`, `grpc_method_router`, `ai_rate_limiter`,
  `ws_rate_limiting`, `udp_rate_limiting`, `request_deduplication`,
  `ai_semantic_cache`, and the `jwks_auth` / `hmac_auth` / `soap_ws_security`
  replay stores). Stored values stay admitted on unchanged updates, and `admin`
  tokens are unaffected. A prefix stored before this release that points outside
  its namespace is not removed or reported: review the stored `redis_key_prefix`
  values of namespace-scoped plugin configs after upgrading.
- **Data planes no longer need, and are no longer told to hold, an admin JWT
  signing secret.** `dp` mode now starts without `FERRUM_ADMIN_JWT_SECRET`: its
  always-read-only admin API falls back to a random primary key (plus
  `FERRUM_ADMIN_JWT_VIEWER_SECRET` when set), as `file`/`mesh`/`node_agent`
  already do. A configured DP admin secret must still be at least 32
  characters. The README, `docs/cp_dp_mode.md`, `docs/multi_region_ha.md`,
  `docs/admin_read_only_mode.md`, `docs/kubernetes_deployment.md`, the shipped
  `docker-compose.yml` and the `ferrum-gateway` chart examples no longer hand
  data planes the control plane's admin secret, which signs the admin tokens the
  CP accepts. Existing DPs that set the secret keep working. Operators who
  followed the old examples should remove the CP's value from every DP **and
  rotate `FERRUM_ADMIN_JWT_SECRET` on every CP replica**, reissuing legitimate
  admin tokens: copies already handed to DPs stay valid signing keys until the
  CP secret changes.

### Added

- **Opt-in mesh Prometheus exporter (`FERRUM_MESH_PROMETHEUS_METRICS_ENABLED`, #7635).** Mesh data planes recorded no `ferrum_mesh_requests_total` / `ferrum_mesh_request_duration_ms` samples because those families are written only by a process-global `prometheus_metrics` exporter, and no mesh config source (file, native, xDS) can carry one. The new setting (default `false`) makes mesh preparation install one exporter under the reserved id `__mesh_prometheus_metrics` via the same global-plugin upsert path as the other mesh plugins; an enabled operator-managed exporter keeps precedence and turning it off removes the reserved instance. The `ferrum-mesh` chart exposes it as `observability.metrics.meshExporter.enabled` (ambient, east-west, and injected sidecars via the injector), and its install notes warn when dashboards are installed without it. In Ambient the destination also records one sample per inbound HBONE CONNECT tunnel (`request_protocol="hbone"`, duration = tunnel lifetime), so the bundled mesh-overview RED queries now exclude `request_protocol="hbone"`; the policy-deny 403 panels keep those samples, since Ambient denials are recorded on the destination's CONNECT, and the policy-deny ratio denominator drops only accepted (status `200`) tunnels.
- **Opt-in post-quantum key exchange for TLS and HTTP/3 (#8097).**
  `FERRUM_TLS_KEY_EXCHANGE_GROUPS` now accepts `X25519MLKEM768`, the TLS 1.3
  hybrid of X25519 and ML-KEM-768, on the ordinary and the `fips` build. It is
  off by default and the default groups, their order and the ClientHello are
  unchanged; its cost has not been benchmarked as a default. Listed anywhere,
  it is accepted from clients that prefer it; listed first, it is also the first
  key share Ferrum sends to backends. Keep a classical group in the list: TLS
  1.2 has no hybrid, and neither has DTLS, which uses the classical groups and
  logs that once. Startup and `ferrum-edge validate` refuse a list with only
  the hybrid when TLS 1.3 cannot be negotiated or DTLS is in use. Connections
  built outside the TLS policy (outbound mesh mTLS and HBONE, health probes, log
  sinks, the DP-to-CP client) stay classical on the ordinary build. On the
  `fips` build, check that your module certificate covers ML-KEM first. See
  "Post-quantum key exchange (opt-in)" in `docs/frontend_tls.md`.
- **Mesh `reporter` label and opt-in Sidecar scrape (#8057).** The mesh request families (`ferrum_mesh_requests_total`, `ferrum_mesh_request_duration_ms`, the body-size and gRPC message families) and the four TCP lifecycle and byte counters (`ferrum_mesh_tcp_connections_opened_total`, `ferrum_mesh_tcp_connections_closed_total`, `ferrum_mesh_tcp_sent_bytes_total`, `ferrum_mesh_tcp_received_bytes_total`) now carry `reporter="source"` or `reporter="destination"` (`ferrum_mesh_tcp_egress_connections_total` is unchanged), following Istio: `destination` for a server-side hop (Sidecar inbound, ServiceWaypoint, an Ambient destination's HBONE relay), `source` for everything else, gateways included. The value comes from the hop's mesh direction and cannot be removed or rewritten by Telemetry `tagOverrides`. The bundled mesh-overview dashboard gains a `Reporter` variable (default `source`) applied to every request and latency query, and the policy-deny panels and `FerrumMeshPolicyDenySpike` alert take the larger side per SPIFFE principal pair (the "Denies by destination service" panel becomes "Denies by destination principal"), so a Sidecar hop recorded on both sides is no longer counted twice while Ambient (destination-only) and NodeWaypoint (source-only) denies stay counted. New injector setting `FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS` (chart: `observability.metrics.podMonitor.sidecars.enabled` + `allowedCidrs`) opens each injected sidecar's admin listener to the listed Prometheus sources only (plus loopback for the health probe), grants them `/metrics`, declares a `ferrum-admin` port, leaves it out of inbound capture in the address families of the listed ranges, and labels the pod `ferrum.io/sidecar-metrics` with `FERRUM_INJECTOR_SIDECAR_METRICS_OWNER` (chart: one value per release); the chart renders a matching cross-namespace PodMonitor that selects its own release's label, scrapes over plaintext, and never sends the metrics bearer token. A list admitting a whole address family, or one the sidecar's admin allowlist parser would reject, is refused. EgressGateway samples report `source`. Adding the label changes every mesh series' identity; see the upgrade guide.
- **WebSocket upgrades to `http2`/`grpc` (h2c) Unix-socket backends via RFC 8441 Extended CONNECT**: Sidecar ingress targets tagged `mesh.unix_socket` + `mesh.unix_socket_h2c: "true"` now establish WebSocket sessions over a dedicated, pool-tracked 1:1 h2c `h2` carrier using RFC 8441 Extended CONNECT (`:protocol=websocket`, `:scheme=http`, `sec-websocket-version: 13`) inside a single `backend_connect_timeout_ms` establishment deadline, failing closed with `502` if the peer does not advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL` and relaying backend `3xx`–`5xx` refusals.
- **Istio `ServiceEntry.workloadSelector` endpoint selection.** Implemented `spec.workloadSelector` IP-literal endpoint selection for `resolution: STATIC` with non-empty `labels` across Kubernetes translation (`core::resolve_service_entry_workload_selectors`, running for matching same-namespace `WorkloadEntry` resources even when pod discovery is disabled and adding matching ready non-terminal Pods — including Service-unbacked Pods and KEP-753 restartable sidecar `initContainers` with strict TCP/UDP transport matching that excludes unsupported transports such as SCTP — when pod discovery is enabled), CP `MeshSubscribe` / xDS cross-namespace distribution (`CpGrpcServer`), and native/file/database `MeshSlice::from_gateway_config`. Preserves 1.1.1 / Istio compatibility by keeping non-`STATIC` resolutions, empty `workloadSelector.labels`, and legacy combined `workloadSelector` + explicit `endpoints[]` declarations accepted with a warning and `status.ferrum.translation.deferred_fields` notice (when both are specified, explicit `endpoints[]` remain authoritative during the deprecation window; remove one before the next major release). Preserves legacy numeric `targetPort` precedence for existing explicit `endpoints[]` ServiceEntries while resolving workload port overrides ahead of `targetPort` for `workloadSelector`-selected endpoints across HTTP, TCP stream, and UDP egress. Respects Pod IP ownership/backend checks and Ferrum's `weight: 0` drain convention across HTTP, TCP stream, UDP egress, source-side UDP capture, and Mesh DNS; validates native `Workload.weight` and `MeshEndpoint.weight` against `MAX_TARGET_WEIGHT`; propagates `labels`, `network`, `weight` (selecting `WeightedRoundRobin` when non-uniform), and `locality` onto deterministically serialized `MeshEndpoint`s for HTTP/TCP stream `MESH_EXTERNAL` EgressGateway materialization and DestinationRule subset matching (UDP egress uses its existing unweighted round-robin dial cursor over non-drained endpoints; `MESH_INTERNAL` feeds Mesh DNS and `REGISTRY_ONLY` admission); and reports the resolved endpoint count in ServiceEntry status. Removes the `ServiceEntry.workloadSelector` entry from `docs/known_limitations.md`.
- **Native PagerDuty Events API v2 and Opsgenie Alert API v2 notification channels.** Added `"type": "pagerduty"` (`PagerDutyChannel`) and `"type": "opsgenie"` (`OpsgenieChannel`) to the shared notification layer (`src/notifications/`) and the `proxy_alerts` plugin, with US/EU region selection (`region: "us" | "eu"`), optional custom `api_url` / `api_url_env` overrides, `FERRUM_PLUGIN_SECRET_*` secret-env resolution (`routing_key_env`, `api_key_env`), automatic Trigger/Resolve correlation via `Notification::dedup_key` (populated from `proxy_alerts` `incident_key`), Admin API config-projection redaction (`routing_key`, `api_key`, `api_url`), OpenAPI schema variants (`ProxyAlertsPagerDutyChannel`, `ProxyAlertsOpsgenieChannel`), and bounded-cardinality delivery metrics under `channel_type="pagerduty"` and `channel_type="opsgenie"`. Removes the native PagerDuty/Opsgenie entry from `docs/known_limitations.md`.
- **Gateway API `TLSRoute` Terminate mode (`TLSRouteModeTerminate`).** Added end-to-end support for `protocol: TLS` listeners with `tls.mode: Terminate` (and omitted mode, the Gateway API default) across Gateway and ListenerSet admission, multi-certificate `SniCertResolver` frontend TLS collection (including stream-only DP ingestion when `FERRUM_PROXY_HTTPS_PORT=0` and cross-namespace ListenerSet serving alignment with the owning Gateway's namespace), incremental GEP-1713 same-port `ProtocolConflict` / cross-namespace credential conflict arbitration, `TLSRoute` materialization (`frontend_tls: true, passthrough: false`, including catch-all `hosts: []` normalization), homogeneous terminating-TLS SNI stream proxy validation and grouping (`Proxy::joins_terminating_tls_sni_plane`), a scoped ALPN-free stream `rustls::ServerConfig` in `StreamListenerManager` (preserving existing ALPN negotiation on legacy/mesh terminating TCP listeners), fail-closed transport-posture enforcement across live `Passthrough <-> Terminate` reloads, non-destructive ClientHello SNI routing with plaintext-fallback disabled on terminating listeners, and buffered rustls post-handshake `server_name()` verification before backend relay (declining kTLS handoff on SNI-routed terminating listeners). Bumps `CONFIG_SYNC_PROTOCOL_REVISION` from `10` to `11` for `GatewayConfig.stream_tls_alpn_disabled_ports` (CP and DP peers must run matching builds). Removes the `TLSRoute` Terminate mode entry from `docs/known_limitations.md`.
- **DestinationRule `outlierDetection` extended fields (`consecutiveGatewayErrors`, `consecutiveLocalOriginFailures`, `splitExternalLocalOriginErrors`, `minHealthPercent`).** Passive health checks and Istio `DestinationRule` translation (top-level, `portLevelSettings`, and `subsets`) now enforce independent consecutive gateway-error (`502`/`503`/`504`) and split local-origin connection-failure buckets alongside `consecutive5xxErrors`, plus Envoy-compatible `minHealthPercent` panic-floor re-admission across both bitset (`<= 128`) and vector (`> 128`) load-balancer paths. Native `PassiveHealthCheck` configuration and `openapi.yaml` expose the matching fields, and these fields are no longer reported in `status.ferrum.translation.deferred_fields`.
- **`ServiceEntry` `resolution: DNS` with `endpoints[]` is supported, as in
  Istio.** The declared addresses (DNS names, resolved at dial time, or IPs)
  are dialed instead of the ServiceEntry host, for HTTP, TCP and UDP egress.
- **Injected sidecars can hold a workload identity and present a JWT key id
  (#7860).** The injector derived `FERRUM_MESH_WORKLOAD_SPIFFE_ID` but gave
  the sidecar no identity source, so every injected sidecar exited with "mesh
  mode has no workload identity", and it had no way to pass
  `FERRUM_CP_DP_GRPC_JWT_KEY_ID`, which a trust-bundle (multi-namespace) control
  plane requires. New injector settings
  `FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_HOST_PATH` /
  `FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_CSI_DRIVER` (with `_MOUNT_PATH` and
  `_FILE_NAME`) mount the SPIRE Agent socket read-only into the sidecar and set
  `FERRUM_MESH_CA_BACKEND=spire_agent`; `FERRUM_INJECTOR_JWT_KEY_ID` or
  `FERRUM_INJECTOR_JWT_KEY_ID_REF_KEY` injects the key id, as a value or from the
  signing-secret Secret. All are opt-in; existing injector configurations
  produce the same patch as before.
- **Advertise the public HTTP/3 port in `Alt-Svc` (#7611).** The new
  `FERRUM_HTTP3_ADVERTISED_PORT` (default `0`, the QUIC bind port) sets the port
  named in the process-global `Alt-Svc: h3=":<port>"` header, for deployments
  where clients reach the UDP listener through a different public port. The
  `ferrum-gateway` chart now sets it to `service.httpsPort` whenever its Service
  publishes the QUIC port, so the default install advertises UDP 443 instead of
  the unreachable container port 8443; an `env`/`extraEnv` value overrides it.

### Deprecated

- **A query string or fragment in `api_chargeback_sink` `clickhouse.url`
  (#7660).** The sink replaces the URL query with its own INSERT parameters,
  so settings written there never reached ClickHouse. Such a URL is still
  accepted but now logs a configuration warning; set them in
  `clickhouse.insert_query_params`. A future release will refuse them.
- **The node-agent no longer takes a degraded node offline with
  `FERRUM_NODE_AGENT_FALLBACK_MODE=iptables` (#7851, #7790).** The node-agent
  runs `hostNetwork: true`, and this fallback installed the injector's
  pod-netns TCP capture chains in the host network namespace: every
  host-originated TCP connection (kubelet, container runtime, loopback, the
  agent's own probes) was redirected to `:15001` and every inbound one to
  `:15006`, where no host-netns listener exists. The value is now
  **deprecated**: it still parses, logs a deprecation warning, removes any
  Ferrum host capture rules an earlier release left behind, and then refuses
  startup exactly like `fail`. Its CNI passthrough is gone with it. The
  fallback warning no longer points at an injector "NodeSelector" that does
  not exist; the docs give the supported workaround (keep capture-dependent
  workloads off degraded nodes).

### Changed

- **TCP, UDP and DTLS proxies refuse targets that need a mesh transport.** A
  stream proxy has only a plain socket to dial with, but it dialed the host and
  port of a target that requires HBONE, sidecar mTLS, cross-cluster or
  Unix-socket dispatch as if it were an ordinary one. It now refuses the
  connection or session before it opens a backend socket, as HTTP-family proxies
  already do for a transport that they cannot provide. A TCP connect retry skips
  these targets. The stream summary has `disconnect_cause: gateway_policy` and
  `error_class: dispatch_policy_rejected`, nothing is charged to the circuit
  breaker or passive health, and a rate-limited warning names the proxy. An open
  UDP or DTLS session whose target starts to require such a transport ends with
  `udp.termination_reason: target_transport_changed`. A stream proxy on an
  upstream with `service_discovery.provider: mesh` still loads, with a warning,
  and serves only the upstream's static targets. See the upgrade guide and
  [docs/tcp_udp_proxy.md](docs/tcp_udp_proxy.md#targets-that-need-another-transport).
- **A new ServiceEntry no longer displaces an older one for the same external
  host, TCP port or UDP destination.** An EgressGateway has one route per HTTP
  host, one listener per TCP port and one admission per UDP `(host, port)`, and
  took each from the entry whose namespace sorts first. It now takes it from an
  entry in its own namespace, then from one in the mesh root namespace, then
  from the oldest entry (`creationTimestamp`, then `namespace/name`), and
  source-side external UDP routes follow the same order. The same entry's
  namespace now owns the host for DestinationRule lookup, so a second
  declaration in another namespace no longer turns the owner's rule off. An
  entry that loses a declaration reports it with the `FerrumAccepted` reason
  `Conflicted`. See the [upgrade guide](docs/upgrade_guide.md).
- **One invalid mesh object no longer holds back every other object.** A mesh
  data plane validates its slice as one unit, so a translated Istio object that
  failed those checks (for example a ServiceEntry with `endpoints[]` under a
  `resolution` that cannot use them) made every data plane that could see it
  refuse all of its updates. The Kubernetes translator now runs the data
  plane's checks on each object and refuses only the one that fails, with the
  reason in its `FerrumAccepted=False` condition. On the data plane,
  `trafficPolicy.tls` a node cannot apply now fails closed for that
  destination, port or subset alone, a `ServiceEntry` port that collides with a
  gateway listener is skipped alone, and a `jwksUri` the node's egress policy
  denies leaves only its issuer without a trusted key. See the
  [upgrade guide](docs/upgrade_guide.md).
- **Kubernetes route translation now refuses oversized upstream expansions,
  oversized `mesh_route_dispatch` configs, and inadmissible VirtualService
  listen paths per route.** Istio `VirtualService` HTTP routes now run the
  shared listen-path admission check at translation time (before path collapse
  or route-table admission), and refuse `http[].route[]` lists exceeding
  `MAX_TARGETS_PER_UPSTREAM` (1000). Gateway API `HTTPRoute`, `GRPCRoute`, L4,
  and GAMMA routes now enforce `MAX_TARGETS_PER_UPSTREAM` (counting unique
  `(address, port)` targets across slices for headless Services, selector-less
  Services, and `ServiceImport`s, as well as summed rule `backendRefs`),
  refusing only the offending route (`Accepted=False` / `UnsupportedValue`)
  while keeping the existing Service DNS fallback for session-pinned
  selector-backed ClusterIP Services. Single and merged `mesh_route_dispatch`
  plugin configurations are now bounded to `MAX_PLUGIN_CONFIG_SIZE` (1 MiB,
  1,048,576 bytes): when routes merge onto a shared Gateway listener or GAMMA
  Service proxy, routes are admitted in Gateway API conflict order so older
  routes stay programmed and newer overflowing routes are refused (on a GAMMA
  Service, a GEP-1294 `GRPCRoute` port-precedence and budget cycle is broken
  deterministically by refusing the cycling `GRPCRoute`(s)). Other tenants on a
  shared Gateway
  keep receiving updates without namespace containment; the publish-time gate
  remains as the backstop. See the [upgrade guide](docs/upgrade_guide.md).
- **BREAKING: a TLS policy that leaves DTLS nothing to negotiate now stops
  startup and `validate` (issue #8097).** The documentation promised this, but
  a policy whose TLS 1.2 suites are all `ECDHE-RSA-*`, or that has no suite for
  any enabled version, only logged a warning: the DTLS listener was never
  opened, and a proxy with a `dtls` backend opened its listener and failed every
  session. `file`, `database`, `dp` and `mesh` now refuse to start when
  `FERRUM_DTLS_CERT_PATH` and `FERRUM_DTLS_KEY_PATH` are set with such a policy.
  A `dtls` backend stops `file`, `database` and `mesh` startup, and on a `dp` or
  a reload only that listener is refused (`backend_tls_invalid`). The default
  policy is not affected. See `docs/upgrade_guide.md`.
- **The AI response plugins read the same provider responses and streams.**
  `ai_response_guard`, `ai_semantic_firewall` and `ai_tool_governor` each kept a
  list of response shapes of their own. The framing and message fields they read
  now come from one shared module. `ai_response_guard` reads Cohere v2 and Ollama
  `/api/chat` messages, Cohere v1 tool calls, Bedrock `generation` /
  `outputs[]` / `generations[]`, newline-delimited JSON, and the JSON array that
  Gemini `streamGenerateContent` sends without `alt=sse`, including a value split
  across records or frames, and `redact` rewrites the events that repeat finished
  output. `ai_tool_governor` governs the tool calls in newline-delimited JSON
  (Ollama streams it by default) and in that array under either response setting.
  A stream these plugins cannot read to its end, and a completion whose text is
  in a shape the guard does not know, is refused or reported instead of passing
  as clean. See the [upgrade guide](docs/upgrade_guide.md#ai-response-plugins-read-more-provider-shapes-and-streams).
- **Mesh `federation_endpoint` and `control_plane_url` screens now refuse
  the whole dangerous-range baseline (#8055).** The slice-apply SSRF screen
  for `multi_cluster.remote_clusters[].federation_endpoint` and
  `control_plane_url` kept its own address list, which missed the AWS IPv6
  metadata host `fd00:ec2::254`, the Alibaba Cloud metadata host
  `100.100.100.200`, `0.0.0.0/8` and the IPv4-compatible / NAT64 encodings of
  blocked addresses. Both screens now use the backend egress baseline
  (`is_always_blocked_range`), so such an endpoint is dropped with the
  existing warning instead of starting a poller. Loopback stays accepted.
  The comments and docs now describe how hostnames are screened: federation
  polls apply the backend egress policy to resolved addresses; the
  remote-discovery dial does not.
- **The Kubernetes controller no longer publishes a route table that makes
  data planes refuse a namespace (#8052).** A VirtualService with a host the
  data plane rejects (a literal `*`, more than 100 hosts), two Istio
  VirtualServices with overlapping hosts on one `http` path, two TCPRoutes on one TCP Gateway
  listener, a TCPRoute with several rules on a listener, or a VirtualService
  `tcp[]` route and a passthrough `tls[]` route on one port were all
  published, and every data plane of the namespace then refused the snapshot
  and stopped applying any change to it. The translator now runs the data
  plane's own field, host, listen-path and stream-port checks per namespace: of two
  conflicting route objects the older one keeps its routes and the newer one
  is refused (`FerrumAccepted=False` / `Accepted=False`); a newer TCPRoute on
  a taken listener stays attached but unprogrammed (`Conflicted`), as
  UDPRoutes already did; a multi-rule TCPRoute on a listener is refused as
  `UnsupportedValue`. The publish step also runs the CP's full rejecting
  contract on each namespace the translation changes, and a namespace that
  fails keeps its last accepted Kubernetes resources while the others
  publish. See the [upgrade guide](docs/upgrade_guide.md).
- **Regular expressions in configuration share a compile budget.** Each
  pattern was compiled under the engine's own limit only, so a small config
  could still ask for a very large amount of compile work. Every configured
  pattern, including `~regex` listen paths and patterns inside configured JSON
  Schemas, is now sized before it is compiled and refused when it is over 4 MiB
  compiled, or when the patterns of its plugin config (32 MiB) or namespace
  (128 MiB) together are. The admin API validates plugin configs on a bounded
  number of blocking threads instead of the async workers that carry requests,
  and a control-plane delta validates only the namespaces it changes.
  `ai_transcript_audit` refuses a repeated `redaction.builtins` name. See the
  upgrade guide.
- **`ai_transcript_audit` reads compressed responses.** The response excerpt,
  the outcome of an MCP call and `response_hash` were taken from the response
  as sent, so an answer under `Content-Encoding` had no usable excerpt, no MCP
  outcome, and a digest that depended on the coding. Buffered and streamed
  `gzip`, `br` and `zstd` responses are now decoded first, within
  `limits.max_redaction_scan_bytes`, and only when a record will be emitted or
  an MCP outcome can still cause one. An MCP error inside a compressed answer
  now counts for `always_capture_on_error`. A response that cannot be decoded
  names its reason (`undecodable_content_encoding`, `decoded_size_limit` or
  `decode_capacity`), its MCP calls report `result: undecodable`, which counts
  as an error, and its digest covers the coded bytes under
  `response_hash_scope: coded` or `coded_partial`. See the upgrade guide.
- **The AI body policies share one check for JSON sent without a JSON
  `Content-Type`.** `ai_prompt_shield`, `ai_request_guard`,
  `ai_semantic_firewall`, `ai_tool_governor`, `ai_transcript_audit` and the
  MCP `tools/call` recognizer used by `rate_limiting`, `ai_prompt_shield`
  (`mcp_arguments`) and `ai_transcript_audit` each had their own idea of which
  bodies under a missing or non-JSON label might be JSON. They now share one
  predicate (`plugins::utils::json_sniff`), which also reads UTF-16 / UTF-32
  text that starts with Unicode whitespace. `ai_request_guard` and
  `ai_semantic_firewall` hold such a body to the declared-JSON rules: one the
  strict parser refuses (UTF-16 / UTF-32, NUL-padded, `NaN`, comments,
  trailing commas) is now uninspectable (`malformed_json` / `non_utf8_body`)
  instead of being forwarded unevaluated. `ai_request_guard` also validates
  native gRPC requests: `application/grpc+json` is buffered, requires
  uncompressed gRPC DATA frames (`malformed_grpc_frames` /
  `compressed_grpc_message` otherwise), and evaluates each message like a JSON
  request; other native gRPC labels (`application/grpc`,
  `application/grpc+proto`) decide from a bounded prefix and stream valid
  protobuf frames through without full buffering while checking framing
  incrementally, while bare JSON or strict JSON documents in the first frame
  fail closed. See the upgrade guide.
- **Underscore spellings of hop-by-hop and framing request headers no longer
  reach backends (#8053).** The backend request strip list matched exact
  lowercase names only, so `Content_Length`, `Transfer_Encoding`,
  `Proxy_Authorization`, `Keep_Alive`, `Proxy_Connection`, `X_Grpc_Web_Mode`
  and `X_Ferrum_Original_Content_Encoding` were forwarded while their
  hyphenated spellings were removed. CGI-style backends (Rack, WSGI, PHP-FPM)
  read both spellings as the same variable, so the client's value could stand
  in for, or sit next to, what the gateway framed or removed. The strip set and
  the WebSocket handshake strip set now match ASCII case-insensitively with
  `_` read as `-`, as the forwarding headers already did, on every protocol
  path, request trailers, and `request_mirror` / `load_testing` secondaries.
  HTTP/3 now owns `Early-Data` at ingress: every client spelling
  (`early_data` included) is dropped and `Early-Data: 1` is recorded for a
  0-RTT request, so mesh dispatch, retries rotated onto a non-H3 target and
  `request_mirror` secondaries also carry the gateway's value (they previously
  forwarded the client's copy and omitted the 0-RTT marker), and a plugin can
  no longer remove or contradict the marker of a request classified as early
  data. Lowercase
  hyphenated names still take the exact match; the folded comparison runs only
  for a name of a member's length that carries an uppercase byte or `_`.
- **`consistent_hashing` now splits new keys by target weight (#8058).**
  The hash ring gave every target 150 virtual nodes and never read `weight`,
  so a weighted `consistent_hashing` upstream, including a weighted Gateway
  API `backendRefs` split with `sessionPersistence`, spread new sessions
  about evenly (a 90/10 canary split served about 50/50). The lowest
  positive weight on a ring now gets 150 virtual nodes and every other target
  `round(150 × weight / lowest_weight)`; a weight-0 target gets none and
  receives no new keys while a positive-weight candidate is eligible; an
  all-zero ring keeps equal shares. Rings are capped at 16,384 points (or 150
  per positive-weight target, if larger), so extreme ratios are approximate.
  SRV-discovered upstreams size each priority tier separately, and a key
  whose target is ineligible walks at most 128 ring positions before falling
  back to weighted rendezvous (HRW) hashing over the eligible targets.
  Equal-weight rings keep the same 150-point placement (only keys that cross
  the 128-position walk bound when eligible targets hold a small share of
  the ring take the rendezvous fallback). Targets that share one `host:port`
  now get distinct ring points (before, the first such entry received every
  key). Existing cookie sessions stay on their bound target. See the upgrade
  guide: keys on unequal-weight upstreams remap once on upgrade.
- **Breaking: AI and MCP requests with member names in another letter case are
  refused.** Some backends read the JSON member `Messages` as `messages`, while
  the plugins read exact names and forward the original bytes, so the two could
  read different requests. `ai_request_guard`, `ai_semantic_firewall`,
  `ai_prompt_shield`, `ai_rate_limiter`, and `ai_tool_governor` now treat a
  request that spells a member name they read in another letter case like one with
  duplicate member names. `ai_federation`, `ai_stream_router`, `mcp_gateway`, and
  `rate_limiting` with `mcp_tool_calls` refuse it, and `ai_transcript_audit`
  records it. Names inside tool schemas, tool arguments, and other client data are
  not compared. See the upgrade guide.
- **AI request plugins read answer schemas and template arguments.**
  `ai_semantic_firewall`, `ai_prompt_shield`, and `ai_request_guard` now also read
  the JSON schema of the answer (`response_format`, `text.format`, `format`,
  `output_config.format`, `generationConfig.responseSchema`, and their other
  spellings) and the arguments a self-hosted backend hands to its chat template
  (`chat_template_kwargs`). A request whose template arguments replace its
  messages, its tools, or the model's template cannot be judged by its own
  members; these plugins and `ai_tool_governor` treat it like one with ambiguous
  member names. See the upgrade guide.
- **AI request plugins read whole tool definitions.** `ai_semantic_firewall` and
  `ai_prompt_shield` now read the name, the description, and every schema of a
  tool definition in the shape of each supported API: OpenAI, Anthropic, Gemini,
  Bedrock Converse, Cohere, and the older `functions` list. The built-in
  `indirect_prompt_injection` pack applies to tool definitions, and the shield's
  `redact` action rewrites their descriptions, titles, default values, and
  examples. See the upgrade guide.
- **`ai_tool_governor` checks every name in a tool definition.** With
  `inspect.request_tool_definitions`, the names of Chat Completions custom tools,
  of the tools in a Responses API namespace, and of the tools that
  `mcp_list_tools` and `tool_search_output` input items replay are checked
  against the `tools` policy, and an entry with several names is checked under
  each. A `type` beside a name is checked as well, unless the name belongs to it.
  The keys `custom` and `mcp` govern the tools of their type that have no key of
  their own. Gemini and Vertex AI built-in tools (`googleSearch`,
  `codeExecution`, and others) are governed under their member name, and a
  Bedrock Converse `systemTool` under its `name`; `mode: enforce` refused both
  before, and refused a `cachePoint`, which is now ignored (#8197).
  `ai_transcript_audit` records the names of definitions from the same places as
  `tool_names`. See the upgrade guide.
- **AI output limits apply to Ollama and to more native cap fields.**
  `ai_request_guard` and `ai_rate_limiter` each had their own list of the fields
  that carry an output-token cap. They now share one, and it also names Ollama
  `options.num_predict`, llama.cpp `n_predict`, Llama on Bedrock `max_gen_len`,
  Nova `inferenceConfig.max_new_tokens`, and Vertex `predict`
  `parameters.maxOutputTokens`. A number that the backend reads as "no limit"
  (Ollama: zero or negative) is above every `max_tokens_limit`.
  `default_max_tokens` fills `options.num_predict` for Ollama requests, and the
  field of every provider whose shape the body matches. A completions request
  gets `max_tokens`, the field its endpoint reads, also when it sends
  `max_completion_tokens`, and a body with markers of both the Responses API and
  a chat or completions API gets the cap field of each. The new
  `supported_schema: ollama` binds a route to Ollama, whose OpenAI-compatible API
  reads a zero `max_tokens` as "no limit" too, and `temperature_range` also
  covers the Ollama, TGI, and Titan settings. See the upgrade guide.
- **`ferrum-gateway` chart refuses `streamPorts` that collide with its own
  ports (#7803).** A `streamPorts[]` entry on a built-in port (for example a
  Gateway listener on 9443) rendered a duplicate `containerPort`; `helm
  template` succeeded and the install failed at the API server with an error
  that did not mention `streamPorts`. Render now fails and names the entry when
  a `containerPort` reuses `ports.proxyHttp`, `ports.proxyHttps`,
  `ports.adminHttp`, `ports.adminHttps` or (in `cp` mode) `ports.cpGrpc` for
  either protocol (an omitted port counts as the binary's default; a hand-added
  UDP entry on `ports.proxyHttps` for a `valueFrom`-enabled HTTP/3 stays
  allowed), when a `(containerPort, protocol)` pair or a `name` repeats, or when
  a `name` repeats a built-in container port the chart renders. **Upgrade
  note:** such values never produced a working listener (the gateway reserves
  those ports), but a release whose values carry one now fails `helm upgrade`
  at render.
- **`a2a_gateway` decides gRPC method policy on the method the backend
  executes.** The method is read from the last two path segments, so a listen
  prefix no longer keeps a gRPC call out of `policy` or Agent Card rewriting,
  and the policy is decided again on the backend path after stripping, route
  rewrites and `backend_path`. See `docs/upgrade_guide.md`.
- **Breaking: Gateway API HTTPS listeners under `spec.tls.frontend` client certificate
  validation are refused instead of served without it.** Ferrum does not
  implement Gateway-level frontend client certificate validation. A Gateway
  that set `spec.tls.frontend` (`default` or a `perPort` entry for the
  listener's port) with a `validation` block was reported accepted and
  programmed, and its `HTTPS` / `GRPCS` listeners served every client without
  requesting a certificate. Those listeners, and the parent's ListenerSet
  `HTTPS` listeners, are now refused: no certificate or route is materialized,
  the listener reports `Accepted=False` / `Programmed=False` naming
  `spec.tls.frontend`, and the translator logs a warning. Plaintext,
  Passthrough and `protocol: TLS` listeners are outside the field's scope and
  unaffected.
  Upgrade note: after the control plane is upgraded, every `HTTPS` / `GRPCS`
  listener of a Gateway whose `spec.tls.frontend.default.validation`, or the
  `perPort[].tls.validation` entry for its port, is set stops serving at the
  next reconcile, and routes attached only to those listeners report
  `Accepted=False`. To serve such a listener again, remove the `validation`
  block: it then serves without a client certificate check, which is what it
  did before this release. Ferrum does not check client certificates per
  Gateway; `docs/frontend_tls.md` describes the gateway-wide options.
- **`ai_semantic_firewall` evaluates the text a model response carries beside its
  answer.** Its response paths covered the answer and most tool calls. Refusals,
  reasoning in every spelling OpenAI-compatible servers use, audio transcripts,
  Responses API reasoning summaries and tool names, Anthropic `thinking` blocks,
  Bedrock Converse `toolUse` and reasoning, Cohere v1 tool calls, and the Bedrock
  Llama, Bedrock Mistral, Cohere `/generate` and single TGI documents are now
  evaluated by default, each apart from the answer. OpenAI-compatible and
  Responses API streams are covered like the documents. `ai_response_guard` reads
  those streams through the same code and gains `reasoning_details[]` and the
  input of every Responses API tool kind. See the
  [upgrade guide](docs/upgrade_guide.md#ai_semantic_firewall-evaluates-the-text-beside-the-answer).
- **Kubernetes status and refusal messages say what the controller did not
  apply (#8102).** When the controller keeps a namespace on its last accepted
  Kubernetes configuration, the routes, Gateways, listeners and ListenerSets
  served from it now report `Programmed=False` / `NamespaceHeld`, and
  VirtualServices report `FerrumAccepted=False` / `NamespaceHeld`; they used
  to report a change no data plane had applied as programmed. A route refused
  over a shared stream port names the older resource it conflicts with however
  many share that port, without rescanning them, and a conflict that only
  several older resources cause together names the port. An internal mismatch
  between route admission and the data plane's checks logs its own warning
  instead of blaming routes no object owns. A change to a plugin `config`
  field named `created_at`, `updated_at` or `loaded_at` is now published; it
  was mistaken for record metadata and ignored. See the
  [upgrade guide](docs/upgrade_guide.md).
- **`ferrum-edge validate` now refuses the mesh configurations `run` refuses
  before serving (#7766).** `validate` printed `Validation passed.` for a
  gateway SVID file bundle `run` cannot load (expired or CA leaf, key that does
  not match the leaf), for `FERRUM_MESH_CAPTURE_UDP_HOST_NETNS_ENABLED=true`
  without UDP capture, and for a localized mesh document whose runtime
  preparation fails. It now runs the same SVID loader (in every
  proxy-serving mode), UDP capture parser and slice preparation as `run`,
  without binding anything. **Upgrade note:** `validate` now exits `1` where
  it used to pass for these configurations, including a pipeline that runs
  `validate` without the gateway SVID files mounted; mount them, or leave the
  SVID variables unset in that step, as for frontend TLS paths.
- **Injected sidecars capture IPv6 by default.** The injector rendered
  `ip6tables` rules only when a capture include or exclude range was IPv6, so
  with the default ranges a dual-stack pod was captured on IPv4 alone. Inbound
  capture is now the same in both address families and no longer depends on the
  outbound ranges, and the default outbound range is `0.0.0.0/0` plus `::/0`; an
  explicit IPv4-only list still leaves outbound IPv6 alone.
  `FERRUM_MESH_IP6TABLES_ENABLED=auto` skips the IPv6 rules only in a pod without
  a routable IPv6 address, and otherwise fails the init container when they
  cannot be installed. A sidecar with `FERRUM_MESH_CAPTURE_MODE=iptables` plans
  listeners for both families. **Breaking** for dual-stack and IPv6-only pods;
  `FERRUM_MESH_IP6TABLES_ENABLED=false` opts out. See the upgrade guide.
- **BREAKING: `FERRUM_ACME_AUTO_RENEW_ENABLED=true` is refused on a build
  without the `acme` Cargo feature (issue #7705).** Such a binary has no ACME
  renewal scheduler. In `database`, `file` and `dp` modes the flag used to
  pass `ferrum-edge validate`, start healthy with one startup WARN, and never
  renew, so `acme://` certificates expired silently. Every published 1.x
  release image and binary (including the `-ebpf` and `-ebpf-tools` variants)
  is built without `acme`, so **a `database`, `file` or `dp` deployment that
  sets the flag to `true`, in the environment or in `ferrum.conf`, no longer
  starts after this upgrade.** (The other modes already refused the flag
  since #7251; on a build without `acme` they now report this message.)
  `ferrum-edge validate` fails with ``Validation error: Settings validation
  failed: FERRUM_ACME_AUTO_RENEW_ENABLED=true requires a build with the
  `acme` Cargo feature; this binary was built without it, so it has no
  renewal scheduler and certificates would silently stop renewing``, and
  `ferrum-edge run` logs the same message after `Configuration error:` and
  exits with status 1 before binding any listener. Before upgrading, remove
  the variable or set it to `false` (on the published images it never renewed
  anything) and keep renewing `acme://` certificates out of band. A build
  with `--features acme,cloud-secrets` starts with the flag on, but it renews
  only certificates whose ACME account credentials Ferrum has stored, so keep
  the external renewal until it has renewed each one. See
  [the upgrade guide](docs/upgrade_guide.md#acme-auto-renew-is-refused-on-a-build-without-the-acme-feature-7705).
- **AI and MCP request policies read a body by its bytes and its charset, not
  by its label.** `rate_limiting` (`mcp_tool_calls`), `ai_prompt_shield`
  (`scan_fields: mcp_arguments`) and `ai_tool_governor` now read a `tools/call`
  or tool definition sent under a non-JSON `Content-Type`, and
  `ai_request_guard` no longer skips upload media types. `ai_rate_limiter`
  counts a JSON prompt it cannot read as UTF-8 (UTF-16, UTF-32) against the
  budget whatever its label. A JSON body whose `Content-Type` declares a
  `charset` other than UTF-8 is uninspectable to `ai_request_guard`,
  `ai_semantic_firewall`, `ai_tool_governor`, `ai_rate_limiter`, `a2a_gateway`
  and a fail-closed `ai_transcript_audit`, and `ai_semantic_cache` does not
  cache it. Enforcing instances also decode a `Content-Encoding`d body under a
  non-JSON label before they judge it, and refuse a coding the gateway cannot
  decode with `400`. **Breaking:** send JSON as UTF-8, and keep these plugins
  off routes that carry large or `zstd`-coded uploads; see the
  [upgrade guide](docs/upgrade_guide.md#ai-request-policies-judge-json-sent-without-a-json-content-type).
- **Mesh: `FERRUM_AUTHENTICATED_STREAM_MAX_LIFETIME_SECONDS` now bounds
  inbound HBONE tunnels (#7764).** An SVID-authorized HBONE CONNECT tunnel was
  cut only when the peer SVID expired, so with a long-lived SVID it outlived the
  configured maximum (default `3600`). The HBONE admission fence now ends every
  tunnel that admitted an authenticated principal at the earlier of the peer
  leaf's `notAfter` and CONNECT receipt plus the maximum, as the TCP/UDP stream
  proxies do. A tunnel cut by the maximum is reset with
  `RST_STREAM(CONNECT_ERROR)` and counted on
  `ferrum_mesh_hbone_tunnel_revocations_total` under the new `reason`
  `authenticated_stream_max_lifetime`; an SVID that expires first stays
  `peer_expired`. The peer's next CONNECT is admitted as before.
- **BREAKING: a `backend_path` or upstream target `path` containing `?`, `#`
  or whitespace is refused on operator entry points (issue #7678).** The proxy joins
  the base path and the forwarded request path as text, so on 1.1.1 a `?` in
  the base path moved the forwarded path into the backend query string
  (`/base?k=v` sent `/q/x?c=1` as path `/base`, query `k=v/x?c=1`) and a `#`
  dropped the forwarded path and the client's query (`/base#frag` sent
  `/base`). Now refused: file-mode configs (startup, SIGHUP reload and
  `ferrum-edge validate` fail with ``Configuration validation failed: N
  backend path(s) are not a path prefix: ... backend_path must be a path
  prefix: it must not contain `?`, `#` or whitespace (query strings and
  fragments are not supported)``, or ``targets[N].path must be a path prefix:
  ...`` for a target; a failed SIGHUP reload keeps the previous config); Admin
  API `POST`/`PUT` of proxies and upstreams (`400` ``Invalid proxy fields:
  backend_path must be a path prefix: ...`` / ``Invalid upstream fields:
  targets[N].path must be a path prefix: ...``; a `PUT` of an existing row
  that carries such a path is refused until the path is fixed, whatever else
  it changes), `POST /batch` (`400` `Batch validation failed`, with
  ``Proxy '<id>': backend_path must be a path prefix: ...`` in
  `validation_errors`), `POST`/`PUT /api-specs` (`422`
  `Spec validation failed`); and `POST /restore` /
  `ferrum-edge validate --backup` of a backup that carries one, including in a
  stored API spec document. Rows already stored in a database or received from
  a CP still load and route exactly as on 1.1.1; database, CP and DP loads now
  log a WARN for each affected proxy or upstream, never per request (``stored proxy
  `backend_path` contains `?`, `#` or whitespace ...`` with `proxy_id` or
  `upstream_id`, `namespace` and `field`; the path value is never logged).
  Before upgrading, run the new binary's `ferrum-edge validate` against
  file-mode configs and `ferrum-edge validate -m database --backup <file>`
  against a `GET /backup` export of each namespace taken from the database,
  then percent-encode the character (`%3F`, `%23`, `%20`) when it belongs to
  a path segment, or
  move a query string into the request (for example with a
  `request_transformer` query rule); fix a resource created from an API spec
  with `PUT /api-specs/{id}`. See
  [docs/upgrade_guide.md](docs/upgrade_guide.md#backend-path-with-a-query-fragment-or-whitespace-is-refused-7678).
- **The default egress baseline covers the metadata hosts of more clouds.**
  Outside link-local it listed only the AWS IPv6 and Alibaba Cloud hosts. It now
  also refuses `fd20:ce::254` (Google Cloud), `fd00:c1::a9fe:a9fe` (Oracle
  Cloud), `fd00:42::42` (Scaleway), `fd00:a9fe:a9fe::1` (Akamai), `fd00:ec2::23`
  (EKS Pod Identity Agent) and `168.63.129.16` (Azure WireServer). The
  Kubernetes endpoint checks use the same list, and the WAF rules
  `FE-SSRF-001` and `FE-SSRF-001-Q` name the same hosts. See the upgrade guide.
- **Sidecar admin and probe listeners serve both address families.** A Sidecar
  `FERRUM_ADMIN_BIND_ADDRESS=::` now serves IPv4 and IPv6 whatever
  `net.ipv6.bindv6only` says, and the application-probe listener (15020) falls
  back to IPv4 only on a host without IPv6: when the port is taken in one family
  the sidecar reports the bind error and stops instead of serving the other.
  Re-create injected pods to pick up the new rules.
- **`mcp_gateway` resource denies hold for every spelling of a resource.** A
  `policy.resources` deny and a deny default were compared with the literal
  upstream URI of a `resources/read`. They are now compared with the resource it
  names: percent-encoding, scheme and authority case, dot and empty path
  segments, and a fragment no longer matter. With a deny default, an allowed
  template now covers only the resources below it, so a value such as
  `../private/x` is refused. An allowed read is still forwarded unchanged.
- **Outbound TLS sessions are reused only until the server's certificate chain
  expires.** A resumed handshake carries no certificate, so a server whose
  certificate had expired could keep getting new connections through sessions
  from before the expiration. The gateway now records when each accepted chain
  expires and does a full handshake afterwards: an expired certificate is
  refused, a renewed one is verified and accepted. This covers backend traffic,
  HTTPS and gRPC health probes, `tcp_logging`, `ws_logging`, `ldap_auth`, SMTP
  notifications and plugin HTTP calls. Backends keep resuming while their
  certificates are valid; clients with enforced CRLs still never resume, and
  clients with verification off are unchanged. See
  [Session resumption](docs/backend_mtls.md#session-resumption) and
  [the upgrade guide](docs/upgrade_guide.md#backend-tls-sessions-end-with-the-server-certificate).
- **A client `grpc-timeout` no longer replaces `backend_read_timeout_ms` on
  streamed native gRPC (#7810).** On the fully streamed path (no retry, no body
  plugins) a client RPC deadline disarmed the operator's read bound, so only the
  client's deadline bounded a stalled backend stream. The deadline is now an
  absolute ceiling beside the bound, as on the buffered path:
  - the response-header wait is still bounded by the client deadline alone
    while the request upload is open (a budgeted large upload is not cut), and
    by `backend_read_timeout_ms` as well from the moment the upload ends, on
    the direct pool, sidecar mesh-mTLS / Unix-socket h2c, and HTTP/3 backends;
  - every streamed native gRPC response (direct HTTP/2 pool, sidecar
    mesh-mTLS, the HTTP/3-frontend bridge and native HTTP/3 backends) keeps
    the per-frame idle bound under a client deadline;
  - the operator fallback no longer reads a raw `grpc-timeout` the gateway did
    not accept as the deadline (a repeated header folds to an unparseable
    value, but its first line used to become the bound).

  **Behaviour change:** a streamed gRPC response whose frames are more than
  `backend_read_timeout_ms` apart (default 30 s) is now cut even when the
  client set a longer deadline, as it already was without one. Raise
  `backend_read_timeout_ms` (or set `0`) on routes that carry such idle
  server or bidirectional streams.

- **Another container can no longer take over a sidecar's ports while the sidecar
  restarts (#8115).** The containers of an injected pod share one network
  namespace, so a process that bound `15006` or `15001` while the sidecar was
  down received the redirected connections. The capture init container now adds
  `iptables` and `ip6tables` rules that let only `FERRUM_MESH_PROXY_UID` accept
  connections on `15001`, `15006`, and the probe (`15020`) and metrics (`9000`)
  ports when they are left out of inbound capture. **Breaking** for a pod whose
  application listens on one of these ports. See the upgrade guide.
- **`ai_rate_limiter` and `ai_token_metrics` read usage from every stream form
  the providers document.** Gemini's `streamGenerateContent` without `alt=sse`
  answers with one JSON array of stream frames, Ollama and Cohere v1 stream
  newline-delimited JSON, and none of the three was read, so those calls were
  charged the estimate instead of the reported tokens. All of them are now read
  by the shared usage extractor, and `provider` accepts `ollama`. When a response
  delivers output that no usage report covers (the client left early, or the
  provider reports usage only on request), `ai_rate_limiter` now charges at least
  an estimate of that output, so `count_mode: completion_tokens` no longer
  charges nothing for a request without an output cap. See the
  [upgrade guide](docs/upgrade_guide.md#ai-token-budgets-cover-more-stream-forms-and-unreported-output).
- **CONNECT-UDP routes stay inside their upstream subset and port lane.**
  Destination admission now uses the load balancer's own pool for the route: the
  targets of its `upstream_subset` and, when a port override governs the route,
  the targets on that port. Any other target gets the same `403` as one that is
  not configured, and a subset with no healthy member admits none.
  An open tunnel ends when a reload moves its target out of the route's subset
  or pins the route to another one. See the
  [upgrade guide](docs/upgrade_guide.md#connect-udp-routes-stay-inside-their-upstream-subset-and-port-lane).
- **Request header and query rules cover every spelling of a name.** A
  `request_transformer` header rule, a route-level request header transform, and
  a header returned by a `pre_proxy` `serverless_function` now also remove
  request headers that differ only in `_` versus `-`, which CGI-style backends
  read as the same field. Query `remove`, `update`, and `rename` rules cover a
  parameter behind a raw `;` and a `+` in a name. A `pre_proxy` function no longer
  runs when a `forward_headers` name also arrives in another spelling; the
  request is rejected with `ambiguous_header_spelling`.
- **A request has one `Content-Type` and one `Content-Encoding` spelling, for
  plugins and backends alike.** CGI-style backends (Rack, WSGI, PHP-FPM) can
  read `content_encoding` and `Content-Encoding` as the same field, while the
  gateway reads only the hyphenated name. Every frontend now removes the
  underscore spellings of these two fields before the first plugin runs, so the
  gateway and the backend describe the request body by the same fields. The
  hyphenated fields and every other header with an underscore are forwarded
  unchanged. See the
  [upgrade guide](docs/upgrade_guide.md#underscore-spellings-of-content-type-and-content-encoding-are-no-longer-forwarded).
- **The HTTP/1.1 and HTTP/2 early-data gate reads every form of `Early-Data`.**
  With `FERRUM_TLS_EARLY_DATA_METHODS` set, only a first field line of exactly
  `1` was recognized. The field now marks a request as early data whatever its
  value or spelling and however often it is repeated, as RFC 8470 section 5.1
  asks, and an admitted request reaches the backend with exactly one
  `Early-Data: 1`. A `Connection` header can no longer remove the field. See the
  [upgrade guide](docs/upgrade_guide.md#any-early-data-field-marks-an-http11-or-http2-request-as-early-data).
- **BREAKING: a backend `HEAD` response loses `Content-Length` on routes where
  a `response_transformer` instance has body rules (issue #7652).** Body rules never
  run on a `HEAD` response, so on 1.1.1 it kept the backend's `Content-Length`
  while a `GET` returned the rewritten document with a different length. Now,
  whenever a `response_transformer` instance with body rules applies to the
  request (on the proxy or at global scope), the backend's `Content-Length` is
  removed from the `HEAD` response whatever its `Content-Type`, including
  non-JSON responses (files, images, archives) whose length was correct and
  equal to the `GET` length. Header-only `response_transformer` instances
  (an enabled proxy-scoped instance replaces a global one on that proxy), `GET`
  responses and gateway-generated `HEAD` responses (a `serverless_function`
  terminate response, a plugin rejection, a cache replay of a stored length)
  keep their length. Affected: clients that size or resume
  downloads from `HEAD` (download managers, sync tools, object-storage
  `HeadObject`-style clients) get no length on such routes. Before upgrading,
  list the enabled `response_transformer` plugin configs with a
  `"target": "body"` rule and check which routes they cover; keep body rules off routes that serve
  downloads, or scope the plugin to the JSON routes only. A `response_caching`
  `HEAD` entry stored without `Content-Length` is now replayed without the
  field, on any route, instead of as `Content-Length: 0`. See
  [docs/upgrade_guide.md](docs/upgrade_guide.md#head-responses-lose-content-length-under-response_transformer-body-rules-7652).
- **Cross-cluster mesh calls carry the destination principal on the caller's
  metrics (#8094).** A cross-cluster target names no `mesh.spiffe_id`, so the
  caller recorded `destination_principal="unknown"` and a Prometheus scraping
  both clusters counted one Sidecar deny twice. The caller now reports the
  SPIFFE ID that the peer proved in the mTLS handshake of the connection that
  carried the call (Sidecar mesh-mTLS and HBONE, captured TCP and UDP egress
  included). Pinned targets are unchanged, a relay is never named as the
  destination, and a call that reached no connection stays `unknown`. See the
  [upgrade guide](docs/upgrade_guide.md).
- **BREAKING: `FERRUM_FIPS_MODE=enforce` refuses a PostgreSQL or MySQL config
  store that logs in with a password (issue #8110).** The SQL drivers compute
  SCRAM, MD5, `mysql_native_password` and `caching_sha2_password` outside the
  validated module, but such a store was admitted. Startup and `validate` now
  require every configured store URL (primary, failover, read replica) to have
  a client certificate and key and no password from any source the driver reads:
  the URL, and for PostgreSQL `PGPASSWORD` and the password file.
  `FERRUM_DB_TYPE` must also be exactly `postgres` or `mysql` and match the URL.
  SQLite and `FERRUM_FIPS_MODE=off` are unchanged. See `docs/fips.md` and
  `docs/upgrade_guide.md`.
- **`api_chargeback_sink` charge rows land in ClickHouse 26.8 and later
  (#7643).** `received_at` was serialized as a bare epoch-nanosecond JSON
  integer. ClickHouse 26.8 changed `input_format_read_datetime_number_as_raw_value`
  to `0`, so that integer is read as Unix seconds, overflows `DateTime64(9)`, and
  every INSERT failed with `Code: 407` (HTTP 500, rows retried from the spool
  forever). `received_at` is now a JSON string of decimal Unix seconds with nine
  fractional digits (`"1797217874.424645200"`), which ClickHouse 24.8 through
  26.8+ all parse to the same nanosecond instant. **Wire change:** consumers that
  read the JSONEachRow body or spool artifacts directly, or that insert into a
  non-`DateTime64` `received_at` column, see a string instead of an integer.
  Spool files written by an older build still carry the integer; drain them on
  26.8+ with `insert_query_params: {input_format_read_datetime_number_as_raw_value: "1"}`
  (see the plugin's JSONEachRow wire contract). Service Integration CI now also
  runs the ClickHouse round trip against 26.8.
- **AI request plugins read the text beside a completion prompt.**
  `ai_semantic_firewall`, `ai_prompt_shield`, and `ai_request_guard` read the
  `prompt` of a completion request, but not the other text that the model gets
  with it. They now also read `suffix`, llama.cpp's `input_prefix`,
  `input_suffix`, and `input_extra[]`, and the prompt templates `template`
  (Ollama) and `chat_template` (vLLM), which `block_system_prompts` treats as
  system prompts. `ai_rate_limiter` and `ai_transcript_audit` recognize a request
  by these members too. See the upgrade guide.
- **An unconditional `POST /restore` no longer publishes routes without their
  plugins.** Proxies were committed before their plugin configs and
  proxy↔plugin associations, in separate transactions, so a database-mode
  gateway or control plane that reloaded in between served those routes
  without their authentication and access-control plugins until its next
  reload (data planes received the same intermediate delta). Proxies, plugin
  configs and associations now commit in one transaction on PostgreSQL,
  MySQL, SQLite and replica-set MongoDB, in the import and in its rollback
  replay. Standalone MongoDB has no multi-document transactions, so an
  unconditional restore there is now refused with `409` before anything is
  deleted unless the request passes the new `?confirm_non_atomic=true` query
  parameter. With it, restore keeps the per-family writes, but its clear
  deletes proxies before plugin configs and its import writes global and
  proxy-group plugin configs before proxies. That narrows the window but does
  not close it; a route's proxy-scoped plugins can still trail it. Pass the flag only while no live node polls the
  database, as `docs/admin_backup_restore.md` describes.
- **`request_transformer` body rules apply to every JSON body or refuse it.** A
  JSON body the rules cannot read (a `Content-Encoding` other than `identity`,
  a charset other than UTF-8, or bytes that are not one UTF-8 JSON document) is
  now refused with `400` instead of being forwarded without the configured
  changes. The request labels `text/json` and `application/x-json` count as
  JSON. Add `compression` with `decompress_request: true` to accept
  compressed uploads. A member that differs from the path of a `remove`,
  `update` or `rename` rule only in letter case is refused too, unless a rule
  names that spelling. See `docs/upgrade_guide.md`.
- **`FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS` now covers HTTP/3 clients.** An
  HTTP/3 client that stopped reading a response but kept its QUIC connection
  alive held its request stream, and the backend connection behind it, with no
  limit; the setting bounded HTTP/1.1 and HTTP/2 clients only. An HTTP/3
  response stream that has bytes to write and gets none of them accepted for
  this long (default 60 seconds) is now reset with `H3_REQUEST_CANCELLED` and
  its backend is released. The connection and its other streams continue, a
  client that reads slowly but keeps reading is not cut, and nothing is counted
  against the backend. gRPC, WebSocket and CONNECT-UDP over HTTP/3 are covered
  too. **Upgrade note:** HTTP/3 clients that pause a response for longer than
  the setting need a larger value, or `0`.
- **Ambient captures outbound IPv6 by default.** The node agent and Ambient UDP
  capture used `0.0.0.0/0` when no include range was set, so in `local_pod` mode a
  dual-stack pod's IPv6 connections were not captured. The default is now
  `0.0.0.0/0,::/0` (also in the chart), and the Ambient proxy listens on `[::1]`
  next to `127.0.0.1`. An IPv4 peer dialled through an IPv6 socket follows the
  IPv4 ranges, and loopback connections are never captured. An explicit IPv4-only
  list keeps its meaning, and the node agent warns for each enrolled pod with an
  IPv6 address. **Breaking** for dual-stack and IPv6-only pods; see the upgrade
  guide.
- **Mesh: `meshConfig.outboundTrafficPolicy` in the root-namespace `istio`
  ConfigMap is now enforced (#7808).** The ConfigMap parser read only
  `extensionProviders` and `defaultProviders`, so a mesh-wide
  `outboundTrafficPolicy: {mode: REGISTRY_ONLY}` was silently ignored and
  captured egress to unregistered destinations was still forwarded. The mode
  is now translated onto the mesh-wide policy and carried through the CP's
  Kubernetes overlay merge; an unrepresentable block fails closed to
  `REGISTRY_ONLY` with a warning. **Upgrade note:** while the `istio`
  ConfigMap declares a mode, it overrides the control plane's native/file
  mesh value and the data plane's `FERRUM_MESH_OUTBOUND_TRAFFIC_POLICY` (a
  Sidecar's own `outboundTrafficPolicy` still wins). This works both ways:
  clusters whose ConfigMap sets `REGISTRY_ONLY` start enforcing it, and a
  ConfigMap that explicitly says `ALLOW_ANY` now lifts a stricter
  `registry_only` set on the data plane or control plane, so captured egress
  to unregistered destinations is forwarded again. A ConfigMap block Ferrum
  cannot represent (for example one with an `egressProxy`, or an unknown key)
  fails closed to `REGISTRY_ONLY`, which can start refusing egress after
  upgrade; a warning is logged when that happens.
- **BREAKING: gRPC handling follows the response, not only the request's
  `Content-Type` (issue #8132).** A backend may answer a request sent as gRPC or gRPC-Web with
  an ordinary HTTP response. `api_chargeback` and `api_chargeback_sink` now bill
  that answer at its HTTP status instead of as gRPC `UNKNOWN` (`500`), the
  transaction log marks it with `metadata.non_grpc_response`, and an
  `ai_response_guard` or fail-closed `ai_transcript_audit` with a `grpc` block
  refuses it on a method it does not enroll. `ai_response_guard` (unless
  warn-only) and `ai_transcript_audit` with a `reject` sink policy now also
  refuse native gRPC and WebSocket requests on routes where they cannot run on
  that protocol, as the AI request policies already do. gRPC responses and
  gRPC-Web requests are unaffected. See the
  [upgrade guide](docs/upgrade_guide.md#grpc-handling-follows-the-response-not-only-the-request-label).
- **`api_chargeback_sink` refuses an unusable `spool.dir` at admission
  (#7660).** A `spool.dir` that starts with a `.` component or contains any
  `..` component passed `validate` and the Admin API, then always aborted
  `run` with "managed spool path ... is outside root", because the managed-path
  containment check compares lexically normalized paths with `spool.dir` as
  written. Such a path is now refused by `validate` and plugin-config
  create/update with a message that names the problem; absolute paths and
  plain relative paths such as `spool` are unchanged.
- **`openapi_validator` reads an object form field as that object.** In a
  `multipart/form-data` body, a field with an object schema was parsed only when
  the part declared a JSON or XML content type; any other part was compared
  with the schema through its size and text. The field is now parsed as JSON
  whatever content type the part declares, with the duplicate-member check, and
  text that is not an object is refused unless the schema also admits a scalar.
  The `filename` / `content_type` / `size` / `content` metadata object is kept
  for parts with a file name, and only where the schema names no other member,
  so a JSON `Blob` is validated as the object it holds. See the
  [upgrade guide](docs/upgrade_guide.md#openapi_validator-reads-an-object-form-field-as-that-object)
  and [Object fields and files](docs/openapi_validator.md#object-fields-and-files).
- **`graphql` accepts one request representation: a UTF-8 JSON body.** The
  plugin measures the operation in the JSON body of a `POST`. It now also
  refuses, with its usual HTTP 400, requests whose backend could read the
  operation from somewhere else: a `query`, `operationName`, `variables` or
  `extensions` parameter in the URL, a `Content-Type` that is not
  `application/json` or a `+json` type (it used to be enough that the header
  contained `json`), and a JSON `Content-Type` that declares a charset other
  than UTF-8. The same checks run again on the request the backend receives,
  after header and query transforms. See the
  [upgrade guide](docs/upgrade_guide.md#graphql-accepts-only-a-utf-8-json-body).
- **Request trailers and credential strips match a name the way backends read
  it.** CGI-style backends (Rack, WSGI, PHP-FPM) read `X_Api_Key` and
  `X-API-Key` as the same field. The request-trailer boundary now matches every
  reserved name in any ASCII case and `_` spelling, on every protocol path.
  `hide_credentials` (`key_auth`, `jwt_auth`), `forward_original_token: false`
  (`jwks_auth`, `oauth2_introspection`), the `mcp_gateway` and `request_mirror`
  credential strips, and the removal of `x-ratelimit-identity` and
  `x-grpc-web` use the same comparison. An early-data request reaches the
  backend with exactly one `Early-Data: 1` on every route. `mcp_gateway`
  `servers.*.headers` refuses two names that differ only in `_` versus `-`. See
  the
  [upgrade guide](docs/upgrade_guide.md#underscore-spellings-are-matched-in-request-trailers-and-credential-strips).
- **A Gateway API listener whose certificate cannot be loaded no longer freezes
  the data plane.** A data plane used to refuse a whole configuration snapshot
  when any one HTTPS or TLS-terminate listener certificate could not be read
  (for example a Secret its ServiceAccount may not read), parsed, paired or was
  expired, and then applied no configuration change for any listener, HTTP
  routes included. Behaviour change: such a certificate now withdraws only its
  own listener and the rest of the snapshot applies. A withdrawn listener's
  declared hostname refuses TLS handshakes and is never answered with another
  listener's certificate. A failed Secret re-read for an unchanged,
  digest-pinned reference keeps serving the certificate already accepted for
  that listener when the material it was read from matched that digest (an
  expired one is withdrawn), and failed reads in one snapshot share a bounded
  time budget. A listener withdrawn because its certificate could not be read is
  retried in the background (from 2 seconds, backing off to once a minute) until
  it serves, so a pod that starts while the Kubernetes API is briefly
  unreachable recovers on its own. The pod is Ready while a listener is
  withdrawn. Material that was read but is invalid or expired is not retried;
  only a new snapshot changes it. A configured stapled OCSP response is attached
  when exactly one Gateway certificate actually loads; a staple that cannot be
  read or does not belong to that certificate leaves it served without a staple
  (it no longer refuses the snapshot), and a response reporting that certificate
  revoked withdraws its listener. Removing a data plane's access to a Secret
  does not stop a certificate it already accepted: that certificate is served
  until it expires or the control plane changes the reference. A snapshot whose
  every Gateway certificate is withdrawn refuses those handshakes and does not
  fall back to `FERRUM_FRONTEND_TLS_*` material. The data plane needs only `get`
  on the Secrets its listeners reference. See the upgrade guide (Gateway API
  Listener Certificates Fail Per Listener).
- **Body inspection honours the encoding a body declares.**
  `openapi_validator` and `body_validator` read every body as UTF-8 and ignored
  a different `charset` in `Content-Type` or `encoding` in an XML declaration,
  so they could judge other text than the backend decodes. They now refuse a
  declared encoding that does not read the same as UTF-8, on requests and
  responses, also in a multipart part or a form's `_charset_` field. An
  ASCII-compatible charset such as `ISO-8859-1` stays accepted for ASCII text.
  `waf` records `FE-ENCODING-001` for an encoding it cannot read in all of these
  places, where it looked only at `Content-Type` before, and recognizes more
  spellings and EBCDIC code pages. See the
  [upgrade guide](docs/upgrade_guide.md#validators-refuse-a-body-in-an-encoding-they-cannot-read).
- **Listeners that verify client certificates no longer resume TLS sessions.** A
  resumed session restores the client certificate without running the
  certificate checks, so they now run on every new connection and a client
  whose certificate has expired is refused when it reconnects. This already
  applied to listeners with a CRL, frontend live reload or a SPIFFE verifier; it
  now also covers frontend HTTPS and HTTP/2, terminated TCP+TLS, HTTP/3, admin
  HTTPS, control-plane gRPC and mesh inbound with an operator CA in their
  default configuration. Each new mTLS connection is a full handshake.
  Listeners without client certificates keep resuming. See the
  [upgrade guide](docs/upgrade_guide.md#mtls-listeners-do-a-full-handshake-on-every-connection).
- **Trust-domain aliases apply only between equivalent trust domains.**
  `FERRUM_MESH_TRUST_DOMAIN_ALIASES` was compared with the trust domain of the
  identity in HBONE baggage only, so the aliases also applied to peers from
  federated trust domains that are not listed. The aliases and the data plane's
  own trust domain now form one set, and an assertor may assert an identity of
  another trust domain only when both are in it. `mesh_authz` and
  `workload_metrics` take the local trust domain from the new
  `local_trust_domain` key, which mesh injection sets. See the
  [upgrade guide](docs/upgrade_guide.md).
- **An Istio `ServiceEntry` port declared `protocol: HTTPS` gets TLS at the
  EgressGateway.** The Kubernetes Istio translator classified `HTTPS` as an
  unrecognized protocol, so the EgressGateway dialed such a port in plaintext
  unless a DestinationRule `tls.mode` originated TLS. `HTTPS` now translates
  like `TLS`, as Kubernetes Service `appProtocol: https` and Gateway API
  `HTTPS` already did: the gateway always originates verified TLS to the
  destination, and a DestinationRule still supplies its CA, client
  certificate, SNI and SAN settings. See
  [docs/mesh.md](docs/mesh.md#materialization-rules).
  **Upgrade note:** an `HTTPS` ServiceEntry port with no DestinationRule, or
  with `tls.mode: DISABLE`, now gets TLS to the destination instead of
  plaintext. To send plaintext to a port, declare it `protocol: HTTP`.
  Clients still send plain HTTP to the gateway inside the mesh mTLS hop: the
  gateway has no opaque SNI passthrough on `HTTPS` or `TLS` ports, so a
  workload that originates its own TLS is not relayed through it, as before.
- **The mesh DNS proxy answers a Service's name only from the Service's own
  namespace.** A ServiceEntry host such as `payments.bank.svc.cluster.local`
  was added to the answers wherever the entry was visible, whatever namespace
  declared it. It is now used only from a ServiceEntry in `bank` or in the mesh
  root namespace, and otherwise the query goes to the upstream resolver. The
  same holds for pod names, `clusterset.local` names, wildcards over them, and
  the two-label form of an existing Service. An external host declared in
  several namespaces is answered from one of them (the workload's own, then the
  mesh root namespace, then the oldest entry) instead of from all of them. The
  ServiceEntry's status lists hosts the DNS proxy does not answer. See the
  [upgrade guide](docs/upgrade_guide.md).
- **A streamed upload to an HTTP/3 backend is bounded by
  `backend_read_timeout_ms`.** On HTTP/1.1 and HTTP/2 backends the
  response-header bound already covers the time the client takes to send its
  body. On a native HTTP/3 backend it started only after the upload ended, so
  an upload that stopped arriving held its request stream on the shared
  backend connection with no limit. The upload must now finish within the
  bound, for HTTP/1.1, HTTP/2 and HTTP/3 clients. A client that had not
  finished is answered `408` with `error_class=client_disconnect`, which
  counts for nothing in the circuit breaker, passive health or adaptive
  concurrency; an upload that is still arriving, or that the backend stopped
  taking, is the ordinary `504`. The backend stream is reset and the QUIC
  connection stays pooled. The response head keeps its own full bound after
  the upload. **Upgrade note:** routes to HTTP/3 backends with uploads longer
  than `backend_read_timeout_ms` (default 30 seconds) need a larger value, or
  `0`.
- **A PostgreSQL or MySQL URL with `verify-ca` now needs a CA certificate.**
  `FERRUM_DB_TLS_MODE=verify-ca` was already refused without one, because that
  mode does not check the hostname and the CA is what identifies the server. The
  same mode in `FERRUM_DB_URL`, `FERRUM_DB_FAILOVER_URLS` or
  `FERRUM_DB_READ_REPLICA_URL`, or from `PGSSLMODE`, was accepted. **This refuses
  configurations that used to start**, at startup and in `ferrum-edge validate`.
  Add `sslrootcert` (`ssl-ca` for MySQL), or use `verify-full`. A CA from
  `PGSSLROOTCERT` counts unless `FERRUM_FIPS_MODE=enforce`. An empty CA value
  counts as none, in `FERRUM_DB_TLS_CA_CERT_PATH` too. See the
  [upgrade guide](docs/upgrade_guide.md#postgresql-and-mysql-urls-with-ineffective-tls-parameters-are-refused).
- **HTTP/3 and HTTP/2 backend pools handle draining and early-ended streams.**
  - A native HTTP/3 backend that refuses a request without processing it
    (`H3_REQUEST_REJECTED`) no longer moves the target to TCP until the next
    capability refresh. The failure is now replayable under
    `retry_on_connect_failure`, for every method, when the gateway holds the
    whole request body.
  - When an HTTP/3 backend answers before it has read the whole upload and then
    stops the upload (`STOP_SENDING`), the client now receives that response
    instead of a `502`, and the target stays on HTTP/3.
  - The HTTP/3 pool no longer hands out a connection on which the backend sent
    `GOAWAY`. It uses another live connection or opens a new one, also when the
    destination is at its `maxConnections` limit and the draining connection is
    idle.
  - The HTTP/2 and gRPC capability probes no longer record a verdict from a
    pooled connection that is draining or dead: they probe a connection that
    accepts new streams.
  - HTTP/2 keep-alive pings now also run on idle pooled connections, so a
    connection to a peer that disappeared is closed before a request is sent to
    it. See the upgrade guide for the cost.
- **A request in an HTTP version the backend does not serve is no longer charged
  to the backend.** A gRPC `Content-Type` makes the gateway open HTTP/2 to the
  backend, and every other request, WebSocket upgrades included, is sent as
  HTTP/1.1. When the backend serves only the other version, the failed exchange
  describes the request, but it was recorded as a backend failure. Once a
  connection is accepted, a failure now counts only against a target that has
  shown that it serves the version the request needs. Any other is reported with
  the new `error_class: backend_protocol_mismatch` and leaves the circuit
  breaker, passive health, load-balancer penalties and adaptive concurrency
  alone, for HTTP/1.1, HTTP/2 and HTTP/3 clients and for configured, discovered
  and cross-cluster targets. Refused connections, DNS and certificate failures,
  timeouts, and plain HTTP/1.1 requests that nothing answers still count. A gRPC
  attempt may still move to another target under `retry_on_connect_failure`, and
  its client gets `UNIMPLEMENTED` (12) instead of `UNAVAILABLE` (14) when the
  backend is known not to speak HTTP/2. A gRPC or WebSocket backend that accepts
  connections but has not worked since the gateway started needs an active health
  check to be taken out of rotation. Attempts replaced by a retry, and failed
  WebSocket upgrades, now follow the same class-based accounting as every other
  failure, so a class with no backend-health signal no longer counts there
  either. See `docs/error_classification.md`.
- **An open CONNECT-UDP tunnel follows its target through service discovery.**
  A tunnel was checked again only after a reload. A target that discovery
  withdrew kept its tunnels until their idle or lifetime limit, and after any
  unrelated reload one discovery answer without the target ended them within a
  second. A tunnel now ends when discovery has left its target out for 60
  seconds, and an earlier return keeps it, with or without a reload in between.
  Reloads that remove the target still end the tunnel at once, and so does a
  target that now requires another transport, whichever source changed it. The
  close record has the new reasons `target_withdrawn` and
  `target_transport_changed`. See
  [docs/http3.md](docs/http3.md#when-a-destination-is-withdrawn).
- **`FERRUM_DB_TLS_MODE` now holds for every PostgreSQL and MySQL URL, or startup
  is refused.** Ferrum read and wrote the TLS parameters of a config-store URL by
  its own rules, which were not always the driver's. Now the driver's own parser
  decides, for the primary, failover and read replica URLs and in every mode that
  opens them, `migrate` included. **This refuses configurations that used to
  start**, at startup and in `ferrum-edge validate`: a URL with a `#`, with a TLS
  query parameter the driver does not read (`SSLMode`, `ssl_mode`, `ssl=true`), or,
  while `FERRUM_DB_TLS_MODE` is set, with a scheme that does not match
  `FERRUM_DB_TYPE` or a value the driver cannot read. With
  `FERRUM_FIPS_MODE=enforce` the check of the server uses the same parser. Startup
  also names the parameters the PostgreSQL driver ignores, without their values,
  and the gateway no longer logs the driver's own warnings about such a parameter
  or a malformed password-file line, because they print the value. See the
  [upgrade guide](docs/upgrade_guide.md#postgresql-and-mysql-urls-with-ineffective-tls-parameters-are-refused).
- **BREAKING: a route with `serverless_function` or `ai_request_guard` refuses
  WebSocket upgrades (issue #8149).** Both plugins run on HTTP and gRPC only, and an upgrade
  reached the backend without them. The gateway now answers `403`
  (`route_protocol_admission`), as it already does for the other policies that
  cannot run on a protocol. Serve WebSocket traffic from a separate route. See
  the
  [upgrade guide](docs/upgrade_guide.md#websocket-upgrades-are-refused-on-routes-with-a-serverless-function-or-ai-request-guard).
- **The AI request plugins read the same documents, tool results, and batches.**
  `ai_prompt_shield`, `ai_semantic_firewall`, and `ai_request_guard` each knew
  their own list of request shapes. They now share one: Anthropic document and
  search-result blocks and server-side tool results, Bedrock Converse documents,
  search results, and structured tool results, Gemini function responses and
  code parts, Cohere v2 documents and v1 tool results, and the tool items of the
  OpenAI Responses API. The shield reads and redacts tool arguments at any
  depth. Anthropic Message Batches and Gemini `batchGenerateContent` bodies are
  now read request by request by the shield, by the tool-definition policy of
  `ai_tool_governor`, and by `ai_transcript_audit`. `ai_rate_limiter` reserves
  the sum of a batch, keeps it charged once the provider accepts the batch, and
  refuses a batch that mixes `model_limits` budgets. See the upgrade guide.
- **Kubernetes: a route whose generated plugin configuration cannot be loaded
  is refused on its own.** The controller accepted some route values that the
  plugin generated from them refuses (a `RequestRedirect` path with whitespace
  or non-ASCII characters, a header filter naming `X-Ferrum-Hops`), and the
  namespace that serves the route then stopped updating. The translators now
  apply the generated plugin's own rules, and every configuration generated
  from an `HTTPRoute`, `GRPCRoute`, Service-attached route or VirtualService is
  checked before it is published: only that route is refused, with a status
  that says why. If a generated configuration still fails at publication, only
  its route proxy answers `500` (reason `RouteConfigurationRefused`) and the
  rest of the namespace is published, also right after a control plane restart.
  See the [upgrade guide](docs/upgrade_guide.md#kubernetes-routes-with-values-the-data-plane-refuses-are-refused-one-by-one).
- **Mesh: one TCP, TLS or UDP route on a port that is taken no longer stops the
  data plane or freezes its configuration.** A VirtualService `tcp[]`/`tls[]`
  route opens its port in the data plane that serves it. It was projected into
  every namespace its `exportTo` admits, and a route on a port the sidecar or
  gateway uses failed validation of the complete slice, or the whole startup.
  Such a route is now applied only in the VirtualService's own namespace, or in
  the namespace of the gateway it names, and never displaces that namespace's
  own routes. A route on a port of the data plane, of the sidecar's own
  workload, or of another listener, and one no listener can serve, is left out,
  logged and counted in the new gauge `ferrum_mesh_stream_listeners_unopened`,
  while everything else applies.
  The injector states the workload's ports in the new
  `FERRUM_MESH_WORKLOAD_PORTS`, because a pod is published only once it is Ready.
  A Sidecar binds the listener of a `mesh` route to `127.0.0.1`.
  The same now holds for a TCP ServiceEntry on an egress gateway, a stream
  `Sidecar` `ingress[]` bind on a reserved port, a NodeWaypoint DTLS Service this
  node has no certificate or client CA for, and a socket that cannot be opened,
  which is retried without withdrawing readiness. A route for a gateway other
  than `FERRUM_STREAM_GATEWAY_REF` no longer opens a listener that refuses every
  connection, and no longer takes the port from an HTTP Gateway listener.
  **Breaking** for `tcp[]`/`tls[]` routes that served another namespace, and for
  clients that reached a sidecar's route listener at a pod IP: see the
  [upgrade guide](docs/upgrade_guide.md#tcp-and-tls-virtualservice-routes-apply-in-their-own-namespace).
- **BREAKING: invalid TLS store limits and an invalid
  `FERRUM_TLS_STORE_INSTANCE_ID` now stop `validate` and startup (issue #7710).**
  `FERRUM_TLS_STORE_MAX_DOCUMENT_BYTES`, `FERRUM_TLS_MANAGED_MAX_RECORDS`,
  `FERRUM_TLS_ACME_MAX_CERTIFICATES`, `FERRUM_TLS_ACME_MAX_ACCOUNTS`,
  `FERRUM_TLS_ACME_TERMINAL_ORDER_HISTORY` and `FERRUM_TLS_STORE_INSTANCE_ID`
  were read only when the managed TLS store, the ACME store or a renewal
  lease was first used, so `ferrum-edge validate` printed `Validation
  passed.`, the gateway started healthy, and the bad value surfaced later as
  failing ACME/managed-store requests and renewal scans that warned every
  interval and never renewed. **A deployment in any mode that sets one of
  these keys, in the environment or in `ferrum.conf`, to a value the docs
  already called invalid no longer starts after this upgrade**, even if it
  never uses the managed TLS or ACME stores: a non-number, a negative number
  or a set-but-empty value for any of the five limits; `0` (or, for
  `FERRUM_TLS_STORE_MAX_DOCUMENT_BYTES`, anything below `1024`) for the four
  limits other than `FERRUM_TLS_ACME_TERMINAL_ORDER_HISTORY` (where `0`
  stays valid); and an instance id that is empty, longer than 128
  characters, or contains characters other than ASCII letters, digits, `-`,
  `_`, `.` and `:`. `ferrum-edge validate` fails with `Validation error:
  Settings validation failed:` followed by the reason, and `ferrum-edge run`
  logs the reason after `Configuration error:` and exits with status 1, for
  example `FERRUM_TLS_MANAGED_MAX_RECORDS must be at least 1; 0 is not
  unlimited`, `FERRUM_TLS_ACME_MAX_ACCOUNTS must be a whole number; the
  configured value is not`, or `FERRUM_TLS_STORE_INSTANCE_ID is invalid: must
  not be empty`. The configured value is never echoed. Values above a hard
  maximum still clamp down. Before upgrading, run the new binary's
  `ferrum-edge validate` against the production settings, and remove or
  correct any value it names. See
  [the upgrade guide](docs/upgrade_guide.md#invalid-tls-store-limits-and-instance-ids-stop-startup-7710).
- **UDP and DTLS proxy sessions follow their target.** A session kept the target
  that was selected when it opened until it was idle, also when a reload or
  service discovery had taken that target out of the route's upstream. The
  periodic session check now ends it: at once after a reload that removes the
  target or changes the route's backend or `dns_override`, and after 60 seconds of
  continuous absence when only discovery left it out. These are the rules of
  CONNECT-UDP tunnels. The client's next datagram, or its next DTLS handshake,
  opens a session on a current target. Load-balancer health never ends a session.
  The disconnect summary has `disconnect_cause: gateway_policy` and the reason in
  `udp.termination_reason`. See the upgrade guide and
  [docs/tcp_udp_proxy.md](docs/tcp_udp_proxy.md#when-a-sessions-target-is-withdrawn).
- **AI response plugins read the results of tools a Responses API provider
  runs.** `ai_semantic_firewall` and `ai_response_guard` now read the `output` and
  `error` of an MCP or shell call, the `outputs` of a code interpreter call and
  the `results` of a file search, and the `action`, `operation` or `queries` such
  a call is run with, in a buffered response and in a stream. In a stream, the
  firewall also evaluates a finished copy of a text that differs from its
  fragments, and no longer sends a copy that repeats them to the embedding
  provider. The new extraction path is `$.output[*].output`. See the
  [upgrade guide](docs/upgrade_guide.md#ai-response-plugins-read-hosted-tool-results-of-the-responses-api).
- **AI response plugins read the texts beside a Responses API answer.**
  `ai_semantic_firewall` and `ai_response_guard` now read the titles and file
  names of the sources an answer cites, the `revised_prompt` of an image
  generation, the `pending_safety_checks` of a computer call and the
  `error.message` of a failed response, in a buffered response and in a stream.
  The firewall also reads an output item whose `content` is one string, and the
  guard the descriptions of the tools that an `mcp_list_tools` or
  `tool_search_output` item lists. See the
  [upgrade guide](docs/upgrade_guide.md#ai-response-plugins-read-the-texts-beside-a-responses-api-answer).
- **A response-header timeout on a request whose upload the client has not
  finished is no longer charged to the backend.** When `backend_read_timeout_ms`
  expires before response headers while the backend transport has taken
  everything the client sent and is waiting for the client's next body frame,
  the HTTP/1.1 (direct pool and reqwest), direct HTTP/2 (including the unlimited
  passthrough arm), native gRPC, sidecar mesh-mTLS, HBONE, and Unix-socket
  dispatchers and the HTTP/3 streaming bridges now answer `408` (gRPC:
  client-deadline `DEADLINE_EXCEEDED`) with the `client_disconnect` class
  instead of `504` / `read_write_timeout`, with or without
  `backend_write_timeout_ms` and with or without an authorization lifetime on
  the request. Previously that wait was counted as a backend failure by the
  circuit breaker, passive health checks, adaptive concurrency and
  least-latency, although the backend was correctly waiting for the rest of the
  request; it is now neutral to all four.
  - **Routes with open request streams need active health checks.** The
    gateway cannot tell a client that stopped mid-upload from a client that is
    correctly waiting, request stream still open, on a backend that has hung.
    Both are treated as the client's timeout. On routes carrying bidirectional
    or client-streaming gRPC, or full-duplex HTTP uploads, a backend that
    accepts streams and never answers is therefore no longer detected by the
    circuit breaker, passive health, adaptive concurrency or least-latency;
    configure active health checks for those routes. Requests whose body has
    ended are still charged on a response-header timeout (ordinary requests,
    unary and server-streaming gRPC), and so are connect failures, backend
    resets, and backend write-timeout expiries.
  - A backend that stops reading the upload is still charged (`504`) once it
    has stopped the gateway from sending: its HTTP/2 flow-control window
    (stream or connection) is exhausted, or, over HTTP/1.1, the gateway's
    write buffer and the socket buffers are full. Until then the gateway's
    sample at the bound shows a transport waiting on the client if the client
    has also paused. See
    `backend_read_timeout_ms` in `docs/configuration.md` for how the
    attribution is sampled.
  - Logging and tracing: the HTTP dispatchers and the HTTP/3-to-HTTP bridge
    log this case at DEBUG instead of the WARN "watermark expired before
    response headers" line, and the HTTP/3-to-HTTP bridge's `otel_tracing`
    backend attempt span records it as `client_disconnect` instead of
    `read_write_timeout`.
- **Kubernetes mesh: an Istio `Gateway` now decides which VirtualService `tcp[]`
  and `tls[]` routes its data planes serve.** Such a route opens a listening
  port in the data planes of the gateway it names, and the control plane served
  it without reading the `Gateway`. It now watches `gateways.networking.istio.io`
  and serves a route only when a server of that Gateway declares the port,
  carries that kind of route and lists the route's hosts for the VirtualService's
  namespace. A binding that is not admitted opens no listener and is listed in
  `status.ferrum.translation.gateway_route_refusals`; a VirtualService with no
  route left gets `FerrumAccepted=False`, reason `NoServingGateway`. The chart
  grants the new watch. **Breaking** for `tcp[]`/`tls[]` routes on a named
  gateway without such a `Gateway`: see the
  [upgrade guide](docs/upgrade_guide.md#an-istio-gateway-decides-which-tcp-and-tls-routes-its-data-planes-serve).
- **`openapi_validator` reads multipart and form bodies one way only.** The
  plugin validates a body and forwards the original bytes, and it accepted
  multipart forms that servers read differently. It now refuses them with its
  normal request error: RFC 2231 forms of `boundary` and `name`, a boundary
  anywhere but on its own CRLF-delimited line, text before the first part or
  after the last, bare CR or LF in part headers, escaped or encoded field
  names, `filename=""` on a part with content, `filename*` on a JSON or XML
  part, and a `Content-Transfer-Encoding` other than `7bit`, `8bit` or
  `binary`. A backslash in a file name is now kept, as servers keep it. For
  form and multipart bodies, an object property sent both as a single field and
  as `deepObject` or exploded member fields is refused instead of dropping the
  single field. Bodies from curl, browsers, `requests`, Go and common Java
  clients are unaffected. See the
  [upgrade guide](docs/upgrade_guide.md#openapi_validator-accepts-one-reading-of-a-multipart-or-form-body)
  and [Multipart bodies](docs/openapi_validator.md#multipart-bodies).
- **A hostless and a hostname Gateway API route on one path no longer stop every
  data plane from taking new configuration.** An HTTPRoute or GRPCRoute with no
  hostnames (a default site) and another with a hostname on the same listen path
  and port of one Gateway namespace were both published, but the data plane
  refuses a snapshot holding a catch-all and a specific host on one path, so
  every data plane on the Gateway kept its last configuration while status
  reported both routes programmed. The controller now applies the data plane's
  overlap rule when it resolves route conflicts, per serving namespace: the
  older route (oldest `creationTimestamp`, then namespace/name) keeps the path,
  and the newer one is reported `Conflicted=True` on that parent and not served
  there; its other claims keep serving. A final check over the published route
  proxies also withdraws a route proxy that overlaps an older one or an Istio
  `VirtualService` proxy on the same path. Such a pair was never served before
  (the configuration froze), but operators should know that a hostless default
  route and a hostname route on the same path and port are not both served.
- **Container images no longer preset the listener port variables (#7676).**
  The published images (`Dockerfile.release`, and the `-ebpf` / `-ebpf-tools`
  images) set `FERRUM_PROXY_HTTP_PORT`, `FERRUM_PROXY_HTTPS_PORT`,
  `FERRUM_ADMIN_HTTP_PORT` and `FERRUM_ADMIN_HTTPS_PORT` in their environment.
  As process environment they outranked `ferrum.conf`, conflicted with a
  `FERRUM_<PORT>_FILE` (or `_VAULT` / `_AWS` / `_AZURE` / `_GCP`) source, and
  made the node-agent admin opt-in without TLS fail on the inherited
  `FERRUM_ADMIN_HTTPS_PORT`. The presets are removed; the binary defaults are
  the same ports (`8000`, `8443`, `9000`, `9443`), so a container that sets its
  ports with `-e`, chart values or not at all listens exactly as before.
  **Upgrade note:** a port key in a mounted settings file was ignored up to
  1.1.1 and now takes effect, so published ports, Service `targetPort`s and
  probes must match it. The built-in `HEALTHCHECK` does not see a file passed
  to `run -s`; select the settings file with `FERRUM_CONF_PATH` so the probe
  uses the gateway's admin port. See `docs/upgrade_guide.md`.
- **Applications in an enrolled pod can no longer take the outbound capture port
  (eBPF capture).** The node-agent redirects a pod's outbound TCP to a port
  inside the pod, `15001` by default. An application that bound the port first
  kept the proxy's listener from opening there. The node-agent now also attaches
  `bind4` and `bind6` hooks that refuse a TCP bind to that port with `EPERM`,
  before the redirect becomes active and also while the proxy or the node-agent
  restarts. This extends the rule of #8115 to eBPF capture. The gauge
  `ferrum_mesh_node_waypoint_outbound_capture_port_conflicts` shows pods in which
  another socket already holds the port. **Breaking** for an application that
  listens on the capture port in an enrolled pod. See the upgrade guide.
- **`ferrum-gateway` chart: `admin.allowInsecureHttp=true` needs a NetworkPolicy
  (#7801).** In `database`/`cp` mode a non-loopback plaintext admin bind with
  `admin.allowInsecureHttp=true` and no NetworkPolicy used to render, publishing
  the writable admin API in plaintext to every pod in the cluster, although the
  README, values and render error present the opt-in as paired with
  `networkPolicy.enabled=true`. The chart now fails render with a dedicated
  message unless `networkPolicy.enabled=true` is set or the new
  `admin.externalNetworkPolicy=true` acknowledges a NetworkPolicy managed outside
  the chart. **Upgrade note:** releases that relied on `allowInsecureHttp` alone
  must add one of the two before upgrading.
- **A hostless HTTPRoute keeps serving the Gateway's hostnamed listeners when
  a hostname-less listener is added (#7845).** The translator computed one
  effective hostname set per parentRef and collapsed it to catch-all as soon as
  one attached listener had no hostname, so the route was materialized only on
  the hostname-less listener(s) while status still counted it attached and
  `Programmed` on every listener. Each listener now materializes the route with
  its own effective hostname, and each of those claims goes through the
  per-claim host+path arbitration (#8022), so an overlap withdraws only the
  losing claim (`Conflicted`). On a port that already carries the route's
  catch-all claim, that single catch-all proxy keeps serving both listeners;
  the hostnamed claim then neither wins nor loses arbitration on its own and
  is reported `Conflicted` exactly when the catch-all claim loses. Same-kind
  arbitration now identifies a claim by its resolved listener rather than the
  parentRef spelling, so a whole-Gateway route and a `sectionName` route making
  the same match on one listener contend (the older keeps it) instead of
  merging, which let the younger route's rules take over the older route's
  traffic, and a claim that lost its listener to the other route kind no longer
  keeps a same-kind claim off it. A `RequestRedirect` with no `port` and no
  `scheme` now keeps the port of the listener each proxy serves, a ListenerSet
  listener no longer derives the same proxy id as a same-named Gateway
  listener, and a route proxy id that would pass 234 characters (leaving 20
  characters for derived plugin ids within the 254-character limit) falls back
  to the bounded digest form instead of making data planes refuse the snapshot.
  **Upgrade note:** a hostless route on a Gateway that mixes hostname-less and
  hostnamed listeners now also claims the hostnamed listeners, so it can win or
  lose arbitration against routes already serving them.
- **One failed request can no longer take an HTTP/3-only backend offline until
  the next capability refresh.** A transport-class failure on the native HTTP/3
  path (a single backend stream reset, a backend restart, or a backend
  `H3_MESSAGE_ERROR`) downgraded the target's cached `h3` capability and moved
  every later request onto the TCP bridge. For a backend that serves HTTP/3
  only, that meant `502` on every request until the periodic refresh (24 h by
  default) or a manual `POST /backend-capabilities/refresh`. The request-path
  downgrade now lands only when the target has a proven TCP fallback (`h2_tls`
  or `h1` supported); an HTTP/3-only target stays on HTTP/3. Dual-stack targets
  are unchanged. Behaviour change: a target whose TCP side has not been proven
  by a capability probe stays on HTTP/3 after a request-path failure, also when
  its QUIC listener is what failed, until a refresh proves the TCP side.
- **EgressGateway mTLS listeners require a client certificate under
  PERMISSIVE.** EgressGateway resolves PeerAuthentication PERMISSIVE with a
  trust anchor to required client authentication, but the SPIFFE client
  verifier was built from the raw PERMISSIVE mode and so admitted clients that
  presented no certificate on the `:15090` listener and the stream egress
  listeners. The verifier is now built from the topology-effective (STRICT)
  mode, and the mesh TLS builder refuses a required-client-auth listener whose
  verifier does not mandate a client certificate.
  Upgrade note: a client that connected to an EgressGateway without a
  certificate under PERMISSIVE is now refused at the TLS handshake, as
  `docs/mesh.md` already described.
- **A proxy bound to an empty upstream no longer dials its own `backend_host`
  (#7778).** `backend_host`/`backend_port` are documented as ignored when
  `upstream_id` is set, but on the HTTP-family paths (HTTP/1.1, HTTP/2, gRPC,
  WebSocket, HTTP/3) an upstream with no target to select fell back to them.
  An empty or withdrawn service-discovery upstream (scale to zero,
  `stale_policy: withdraw`, a discovery that never succeeded) therefore failed
  open to whatever `backend_host` the proxy still carried, and a proxy without
  one answered a misleading `502` DNS error. These requests are now refused
  with `503` (`no upstream target available`, log phase `no_upstream_target`)
  before the circuit breaker and any dial, matching the TCP/UDP stream
  proxies; passive health and the breaker are not charged.
- **A control plane that has lost its database no longer keeps its data
  planes fresh indefinitely (#7639).** A CP whose database is unreachable keeps
  its ConfigSync streams up and serves cached configuration, so revocations
  committed through another CP never reached its DPs, and the DP's
  `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` bound never ran because the DP counted
  stream reachability as freshness. Every ConfigSync frame now carries the CP's
  configuration-source staleness (`ConfigUpdate.config_source_stale_ms`, `0`
  while the source is reachable; also non-zero when no poll has completed for
  three poll intervals, and for one namespace's DPs while that namespace's
  loads keep failing). While it is non-zero the DP measures its
  bound from the CP's last successful source sync (authenticated `/health`
  reports `reason: cp_source_unavailable` and `cp_source_stale_seconds`, then
  `stale` at the bound), dates any snapshot that CP serves from cache at that
  sync, and, with several CPs configured, fails over to a CP that can reach its
  source (staying on one, with a 60-second re-probe, when none can). A
  single-CP deployment keeps serving its cached configuration up to the bound;
  the CP never disconnects its DPs for a database outage. Bumps
  `CONFIG_SYNC_PROTOCOL_REVISION` from `11` to `12` (CP and DP peers must run
  matching builds).
- **HTTP/3 moves to h3 0.0.9 and h3-quinn 0.0.12.** The new h3 release
  bounds every buffered frame type at fixed limits. HEADERS and PUSH_PROMISE
  are capped at 1 MiB and SETTINGS at 64 KiB, and unknown frame types are
  skipped without being buffered. It also refuses an over-large header field
  count instead of aborting, and refuses repeated or late pseudo-headers and
  a repeated `host`. Ferrum's vendored copy drops the two patches 0.0.9 now
  covers: frame drain before a QUIC close, and malformed header-section
  refusal (#7679). Four are kept:
  - case-insensitive `:protocol` tokens (RFC 9110 §7.8; h3 0.0.9 resets
    `:protocol = WebSocket`);
  - buffered-trailer peek, which now also reports a trailer read after a
    body interrupted mid-frame as an incomplete stream;
  - the per-stream `STOP_SENDING` watch;
  - the frame ceiling derived from `FERRUM_MAX_HEADER_SIZE_BYTES`. It now
    only narrows h3's fixed limits and no longer applies to unknown frames.

  The h3-quinn `stop_sending` patch is also kept. 0.0.12 defers the code to a
  later read that a halted upload never runs, so the client would see
  `STOP_SENDING(0)` instead of `H3_NO_ERROR`.

  Pooled HTTP/3 backend connections no longer send GREASE frames. Every
  backend request reused the connection's "GREASE once" state and opened
  with a reserved frame. An h3 0.0.9 backend counts those against a limit of
  4096 per connection per second, so a busy connection would have been
  closed. A backend `RESET_STREAM(H3_NO_ERROR)` stays a failed response even
  after the full declared body arrived: h3 0.0.9 started reporting that reset
  as "no error", and Ferrum now excludes it explicitly.

  **Upgrade notes:**
  - An HTTP/3 backend that closes its QUIC connection at the transport layer
    with `NO_ERROR` before sending response headers is now a graceful remote
    close, like an `H3_NO_ERROR` close. The request still gets a `502`, but
    the backend's HTTP/3 capability is no longer downgraded.
  - Unknown HTTP/3 frame types larger than the frame ceiling are now skipped
    instead of closing the connection with `H3_EXCESSIVE_LOAD`.
  - Code that names `h3::ext::Protocol::WEB_SOCKET` must use upstream's
    `Protocol::WEBSOCKET`.

### Fixed

- **gRPC-Web text decodes are charged to the gateway's memory budgets
  (#7811).** The text-mode representation check that response body rules run
  decoded the whole base64 body into a new buffer to answer yes or no; it now
  decodes and parses the frames in fixed-size chunks with no body-sized
  allocation. The request translation and the WAF's message inspection now
  charge the decoded size to the request-decode budget (the WAF's response
  inspection to the retained-response budget) before they allocate it. The
  request translation no longer copies the decoded frames a second time when
  it strips a trailer frame. When the budget cannot admit a decode, the
  request translation, and the WAF under an enforcing body policy, answer
  with the gateway's capacity terminal (`503`, gRPC `RESOURCE_EXHAUSTED`);
  a WAF policy that only observes records `waf.body_uninspected=grpc_decode_capacity`.
- **WebSocket, HTTP/3 and native gRPC callers name the mesh destination
  (#8114).** For a WebSocket upgrade, a request received over HTTP/3 (gRPC
  included), and native gRPC over HBONE, the caller's mesh metrics recorded
  `destination_principal="unknown"` and the client leg's
  `connection_security_policy` (usually `"none"`), whichever mesh target served
  the call.
  They now carry the selected target's labels, or the SPIFFE ID the peer proved
  when the target declares none, as every other call does. A failed dial still
  names nobody, and a retried call names only the attempt that was served. See
  the upgrade guide.
- **DTLS sessions keep going when a record cannot be used.** A record that is
  malformed, repeated, plaintext after the handshake, or larger than the session's
  output buffer is now dropped, and only decrypted application data is relayed.
  Extension lists that are over-full, malformed or repeated are refused with an
  error, and a client that offers key shares for more than two of the supported
  groups can connect. With `FERRUM_DTLS_MAX_PLAINTEXT_BYTES` and
  `FERRUM_DTLS_RECORD_OVERHEAD_BYTES` set very low, the output buffer is now at
  least 2,048 bytes, so that handshake datagrams fit. The changes are patch 003 of
  the vendored `dimpl` copy.
- **Gateway API route conflicts are settled together, and withdraw only what
  collides (#8091, #8085, #8103).** An HTTPRoute that lost all of its claims on
  a listener to an older route no longer keeps a GRPCRoute off that listener,
  and the reverse: cross-kind, identical-match and host-overlap losses are now
  resolved in one pass over the routes, oldest first, instead of one rule after
  the other. Two TCPRoutes, or two UDPRoutes, on one listen port of a serving
  namespace are arbitrated on that port even when different Gateways declare it,
  so the newer route reports `Conflicted` for that port and keeps serving its
  other listeners instead of being refused as a whole. When routes are refused
  because their merged `mesh_route_dispatch` configuration exceeds 1 MiB, a
  refusal that changes a sibling listener on the same port is now taken into
  account before any newer route is refused, and these refusals add at most five
  translations of the snapshot to one reconcile, however many routes there are.
  Gateway API routes that cannot be translated at all are now collected in a
  single pass. See the [upgrade guide](docs/upgrade_guide.md).
- **ServiceWaypoint: `connect-udp` tunnels reach NodeWaypoint-enrolled pods, and live relays
  follow the pod's NodeWaypoint (#8087, #8086).** The datagram relay opened a UDP socket
  straight to the pod, so the CONNECT was answered `200` while the node-agent's direct-pod
  guard dropped every datagram. It now opens a datagram tunnel to the pod's NodeWaypoint with
  the byte-stream relay's rules: the NodeWaypoint's SPIFFE ID is pinned, the caller the
  waypoint authorized is asserted as the source, a hop that cannot be opened is `504` or
  `502`, disagreeing mesh records are `403`, and nothing falls back to a direct dial. The
  admission fence also remembers the NodeWaypoint a live relay was opened through and ends
  the relay (`relay_destination`) when a new configuration moves that NodeWaypoint, changes
  its SPIFFE ID, enrolls or withdraws the pod, or when the gateway loses its mesh identity;
  such relays used to keep running over the old path until they closed on their own.
- **gRPC-Web translation checks now use typed plugin state, buffered framing
  records its emitted `grpc_status`, and HTTP-only custom request plugins warn
  at cache build (#7811).** `grpc_web::request_is_grpc_web_translated`,
  `GrpcWebPlugin::should_buffer_request_body`, and
  `refuse_untranslated_grpc_web_on_assertion_route` now read the typed
  `plugin_state.grpc_web_translated` flag (stamped when `on_request_received`
  claims translation ownership) instead of plugin-writable
  `ctx.metadata["grpc_web_mode"]`, which remains informational for logging.
  `build_streaming_trailer_data` now builds a single `TrailerFramePlan` for
  both the frame bytes and logged status, and
  `GrpcWebPlugin::transform_response_body_with_context` records its emitted
  `TrailerFramePlan` status onto `ctx.metadata["grpc_status"]` (with H3 plain
  buffered rejections clearing and re-recording status on replacement), closing
  remaining non-reframed buffered paths alongside #7986 and #8074. At
  plugin-cache build, Ferrum now emits a one-time structured `WARN` per custom
  request-phase plugin that is neither flagged auth/admission-gating nor
  declares both gRPC and WebSocket support, naming the plugin, omitted
  protocols, and how to opt in without changing which plugins run.
- **The HTTP/3 to HTTP/2 gRPC bridge ends a failed call like the native HTTP/3
  relay (#8104).** When the client's `SETTINGS_MAX_FIELD_SECTION_SIZE` made the
  gateway refuse to send the response trailers, the bridge ended the stream
  with a clean FIN and no `grpc-status`; it now resets it. A malformed request
  body or trailer section refused after the response headers is now logged with
  `grpc_status` `INVALID_ARGUMENT` instead of `UNKNOWN`.
- **Kubernetes mesh: a refused `targetRefs` AuthorizationPolicy no longer cuts
  off every sidecar in its namespace (#7863).** Its fail-closed marker used to
  cover the policy's whole namespace (the whole mesh from the Istio root
  namespace), sidecars included, so deleting a Service an old waypoint policy
  still named, or mistyping a root-namespace `GatewayClass`, denied all mesh
  traffic there. The marker now carries the policy's own targets, so it applies
  at their waypoints only; a target that does not exist matches nothing, as in
  Istio. A policy whose every target names an absent unsupported `GatewayClass`
  (such as a typo) publishes no marker. A targetRefs list that mixes a missing
  Service or Gateway with a valid target stays accepted, as native and file
  validation already allowed; the missing arm matches nothing. Policies whose
  targets Ferrum cannot place (an existing non-waypoint `Gateway` or
  `GatewayClass`, `ServiceEntry`, unsupported kinds, malformed or
  cross-namespace entries) keep the namespace-wide (or mesh-wide from the root
  namespace) marker. Status reports the new reach as `enforcement_scope:
  target_refs`, or `enforcement: none` for a policy that applies to nothing, and
  the status message of every refused AuthorizationPolicy or
  RequestAuthentication now names who its fail-closed marker applies to.
- **An empty `FERRUM_MODE=` environment variable no longer hides the
  configured mode (#7914).** An exported but empty `FERRUM_MODE` counted as
  set, so it overrode the mode in `ferrum.conf` and suppressed the file-mode
  default inferred from a spec path, and startup and `validate` failed with
  "FERRUM_MODE is not set". An empty or whitespace-only value now configures
  nothing at either level, as a blank `FERRUM_MODE` in `ferrum.conf` and an
  empty `FERRUM_CONF_PATH` already did.
- **PostgreSQL and MySQL TLS now use the process-default rustls provider
  (#8098).** The SQL driver built its own crypto provider, so database
  handshakes ignored Ferrum's pinned key-exchange group order (`X25519` first
  on ordinary builds, `secp256r1` first on `fips` builds) and
  `FERRUM_TLS_AEAD_BACKEND`. Vendored `sqlx-core` patch 003 makes it use the
  installed provider. On a `fips` build, a PostgreSQL or MySQL TLS connection
  is refused if an embedding application installed a non-FIPS provider. The
  MongoDB driver has no such option; `docs/database_tls.md` documents what its
  TLS connections use instead.
- **Mesh: buffered gRPC-Web responses translated over a Sidecar mTLS hop now
  record their `grpc_status` (#8060).** When another response policy buffered
  a translated gRPC-Web response on the mesh-mTLS path, the gateway rebuilt the
  body trailer frame from the backend trailers but never recorded the status,
  so transaction logs and the gRPC status metrics carried none. The mesh
  reframe now records the status that trailer frame carries, as the direct
  gRPC and HTTP/3 bridge buffered reframes already did (#7811). When a later
  gateway terminal replaces that response (the gateway deadline, the final
  authorization gate, or a response-phase plugin rejection), logs and metrics
  now record the replacement's status instead of the replaced response's.
- **CP: a multi-namespace full reload that refreshes no namespace now marks the
  namespaces that failed to load as stale (#8059).** When one namespace was
  rejected by validation and the others failed to load (or their change
  boundary could not be read), the reload returned a validation rejection and
  dropped the failed list, so their DPs kept reporting a fresh control-plane
  source while serving cached configuration. Every full-reload rejection path
  (scheduled, fallback, failover, rejected-delta escalation) now records those
  namespaces in `config_source_stale_ms`, as a partially successful reload
  already did (#7639).
- **Oversized request header and trailer sections on native HTTP/3 backends now
  return `431` and stay neutral for backend health.** When a request's header
  section or client-supplied request trailers exceeded an HTTP/3 backend's
  advertised `SETTINGS_MAX_FIELD_SECTION_SIZE`, the HTTP/3 client refused to
  send the field section (`StreamError::HeaderTooBig`), but dispatchers
  classified that error as `RequestError` (`502`) or a halted backend upload
  and charged it against the backend's circuit breaker and passive health.
  Native HTTP/3 dispatch paths (buffered, streaming, HTTP/1.1–HTTP/2-to-HTTP/3
  bridge, retries, and native gRPC over HTTP/3) now classify both cases as the
  typed `ErrorClass::RequestHeaderTooLarge`, answer HTTP `431 Request Header
  Fields Too Large` (or Trailers-Only gRPC `RESOURCE_EXHAUSTED`, or terminal
  `RESOURCE_EXHAUSTED` trailers / stream reset once a full-duplex gRPC response
  has already started) without `X-Gateway-Error`, skip retries and
  sticky-session rebinding, preserve cached HTTP/3 capability and pooled
  connections, and record a neutral outcome for circuit breakers, passive
  health, and adaptive concurrency.
- **Header values with non-ASCII bytes keep working on http 1.6 (#8064).**
  http 1.6 limits `HeaderValue::from_str` and every other string conversion
  to visible ASCII, while RFC 9110 field values may also carry obs-text bytes
  (`0x80`-`0xFF`, which is how UTF-8 such as `café` reaches the wire). Every
  place Ferrum builds a header value from text (forwarded client and backend
  headers, `Host` / `X-Forwarded-*` / `Via` / `Forwarded`, plugin-configured
  headers, and the values plugins send to their own endpoints) now goes
  through one helper over `HeaderValue::from_bytes`, or passes bytes to the
  request builder. A value the gateway accepted before the upgrade is still
  accepted and forwarded byte for byte, and control characters (NUL, CR, LF,
  DEL) are still refused. Ferrum now builds against http 1.6.0, which also
  tightens `HeaderName` validation (rejecting `"` in `from_lowercase` /
  `from_static` and validating long header names), parses `http` and `https`
  URI schemes case-insensitively, and omits asterisk-form (`*`) paths when
  formatting URIs with a scheme and authority.
- **A request-path HTTP/3 failure no longer moves a target onto a TCP path
  that has stopped answering.** The capability refresh carries a target's
  HTTP/2-over-TLS verdict forward when the HTTP/2 probe gets no answer, and
  that carried verdict used to count as a proven TCP fallback. A target that
  had served HTTP/2 earlier and later served only HTTP/3 could then be moved
  onto the TCP bridge by one HTTP/3 stream or protocol error, and every
  request to it failed until the next refresh. A carried verdict is now
  marked `tcp_verdict_unconfirmed` and no longer authorizes that downgrade;
  an HTTP/2 probe that gets an answer, or request-path ALPN evidence, clears
  the mark. Dual-stack targets whose TCP side answers still move to TCP as
  before.
- **rustls 0.23.48 no longer changes the TLS key-exchange order (#8063).**
  rustls 0.23.48 deprecates `rustls::crypto::ring::default_provider` and
  reorders both providers' default groups: `ring` now lists `secp384r1`
  before `X25519`, and AWS-LC lists `X25519MLKEM768` first. Ferrum stays on
  `ring` for the ordinary build (the CPU-selected record-layer backend swaps
  only that provider's cipher suites) and on the AWS-LC FIPS module for the
  `fips` build, and now pins each base provider's group order to the one it
  shipped with: `X25519, secp256r1, secp384r1` on the ordinary build and
  `secp256r1, secp384r1, X25519MLKEM768` on the `fips` build. TLS policy
  defaults and `FERRUM_TLS_KEY_EXCHANGE_GROUPS` are unchanged. The one
  deprecated call lives in `fips::ring_provider()`; rustls is bumped to
  0.23.48.
- **Gateway API listeners withdrawn over an unreadable certificate are
  visible, retried while disconnected, and avoidable with chart RBAC (#8061).**
  A data plane that cannot read a listener's certificate Secret withdraws that
  listener. The `ferrum-gateway` chart rendered no grant for that read, the
  withdrawal showed only in a warning log (Gateway status still reports
  `Programmed=True`), and its background retries stopped whenever the data
  plane lost its control plane. The chart now renders an opt-in, namespaced,
  `get`-only Role and RoleBinding (`gatewayApi.secretReaderRbac`, mode `dp`) for
  the listener Secrets listed in each entry's `resourceNames` (an entry without
  them fails render unless it sets `allowAllSecrets: true`, #8095), and
  `values.schema.json` checks `ferrumNamespace` against the gateway's own
  namespace rule; data planes export
  `ferrum_frontend_tls_withdrawn_listeners{reason}` and the chart alerts on it
  (`FerrumGatewayListenerCertificateWithdrawn`); and retries keep their schedule
  while the data plane is disconnected, between connection attempts. Connecting
  to a control plane for ConfigSync (the TCP connect and the TLS and HTTP/2
  handshakes) now times out after 20s, so a control plane that stalls a
  handshake can no longer hold a data plane in one attempt forever. The
  Subscribe call and the pauses between attempts are not part of that bound.
- **NodeWaypoint: a UDP/DTLS Service on a gateway-reserved port no longer freezes the node's mesh config.** With `FERRUM_MESH_NODE_WAYPOINT_UDP_LISTENERS_ENABLED=true`, a Service on a port the stream-proxy validator reserves for the gateway's own listeners (by default 8000, 8443, 9000, 9443) was materialized and then failed validation, which rejected the whole slice: later policy changes, including new `DENY`s, stopped applying while the NodeWaypoint stayed Ready. The materializer now skips only that Service, with its usual diagnostic. (#7855)
- **A request-scoped failure no longer evicts a pooled HTTP/3 backend
  connection.** The streaming-upload paths to a native HTTP/3 backend dropped
  the shared pooled QUIC connection on any failed request, including a fault
  in the client's own upload (an aborted, malformed or oversized body), and
  every pool entry point did the same when a request's header section was
  larger than the backend's advertised `SETTINGS_MAX_FIELD_SECTION_SIZE`. The
  next request then had to dial a new QUIC and TLS connection. Only a
  connection-level failure (the connection closed, a `GOAWAY`, or a request
  stream that could not be opened) now evicts; see `docs/http3.md`, "Which
  request failures evict a pooled backend connection".
- **Docs: a mesh DP's admin port is closed until its first slice (#7848).**
  `docs/mesh.md` described a pre-first-slice admin surface (`/mesh/config-drift`
  answering 200 with no `last_received_at`, a scrapeable
  `ferrum_xds_first_slice_nacks_total`, a `convergence` block on a starting
  DP). A mesh DP binds its admin listeners only after it accepts its first
  slice, so none of that is observable. The docs now say so and give a
  log-based way to diagnose a DP that has not converged.
- **HTTP/1.1: a stalled upload no longer holds the client connection open
  after the gateway's response (#8062).** With `backend_write_timeout_ms: 0`
  and no authorization lifetime, a streaming upload is forwarded without the
  gateway-owned upload pump, so the backend transport's connection task owns
  the client body. When the client stopped sending mid-body, the gateway
  answered at `backend_read_timeout_ms`, but that task never let go of the
  client body: the client connection and the backend connection stayed open,
  even with `Connection: close`. A dispatcher that leaves the attempt before
  the backend answered now releases the upload and wakes that task, the
  vendored hyper HTTP/1.1 client then finishes the canceled connection and
  drops the body (new hyper patch 012, a backport of hyperium/hyper#4086),
  the response carries `Connection: close`, and the connection closes after
  it (RFC 9112 §9.6). An upload the client finished, and a backend that
  answered first, are unchanged.
- **A stuck backend no longer keeps an unfinished HTTP/1.1 upload's client
  connection open after the gateway's response (#8096).** When the gateway
  answers before the backend did, it releases the client's upload so the
  client connection can close. That release still depended on the backend
  transport in two cases, and the client connection stayed open until the
  backend moved: a TLS HTTP/1.1 backend that stopped reading (with
  `backend_write_timeout_ms: 0`), whose connection could not finish closing,
  and an HTTP/2 backend with no free stream, which left the request queued and
  never read. The gateway now drops the client's upload itself. With no
  request-size limit, the transaction log of such a queued request is also
  written at once instead of when the backend frees a stream. A backend
  response that arrives first, complete or not, is still delivered.
- **`ai_token_metrics` publishes the same model and cost whether an SSE
  response is buffered or observed live (#7733).** A collected SSE body
  (`buffer_streaming_responses: true`, or any sibling that buffers the
  response) took the model from the terminal usage event, while the live
  stream observer keeps the first publishable model the stream carries. A
  provider that names an alias first and a resolved model in its usage event
  therefore reported a different `ai_model` and a different `model_pricing`
  cost depending only on buffering. The buffered parser now selects the first
  publishable model too.
- **One expired CRL for an unrelated CA no longer stops mesh connection reuse
  (#8054).** The HBONE pool bounded every pooled connection by the earliest
  `nextUpdate` across the whole shared CRL list, while the verifier enforces
  only the CRLs that police the peer chain. One stale CRL for another CA made
  every new connection already expired, so each request paid a fresh handshake.
  The HBONE and Sidecar mesh-mTLS pools now bound a connection only by the CRLs
  whose issuer is the issuer of a certificate the peer presented and that were
  current when the dial began, and log a sampled warning when a fresh connection
  is already past its deadline.
- **Buffered gRPC-Web responses log the `grpc_status` and `grpc_message` of the
  same trailer frame (#8099).** The status was read from the final trailer
  frame, but a message recorded earlier could stay beside it. Both now come
  from the frame the client receives, and an absent message clears the earlier
  one. This also means the backend's `grpc-message` is now logged for a
  buffered translated response. A gRPC-Web rejection whose trailer frame cannot
  be read records `grpc_status_unreadable`, and one without a trailer frame
  records no status; neither falls back to a `grpc-status` header the client
  never sees.
- **A multi-CP data plane no longer fails closed while a healthy fallback CP
  is still untried (#7829).** The DP always tries the primary CP first, and
  its first failed connect marked CP authority `lost`. With the applied
  snapshot already older than `FERRUM_DP_CONFIG_MAX_STALE_SECONDS`, every
  failover, primary retry and fallback stream rotation while the primary was
  down answered `503` (and failed readiness) for about a second until the
  fallback's snapshot applied. An attempt that ends without config (a failed
  connect, or a stream that closes or fails before any config) now counts as
  authority loss only once the CP URL the DP tries next has also failed since
  an attempt last delivered config (an admission refusal fails no URL), and
  the wait for a Subscribe response is bounded by the 150 s stream-silence
  budget. A single-CP DP is unchanged.
- **The HTTP/3 frontend refuses malformed requests instead of forwarding them
  (#7679).** RFC 9114 §4.1.2 forbids an intermediary from forwarding a
  malformed request, and the HTTP/2 frontend already refused these. A request
  whose header section repeats a pseudo-header, puts a pseudo-header after a
  regular field, or carries more than one `host` field is now reset with
  `H3_MESSAGE_ERROR` before routing. A request whose DATA adds up to more or
  less than its declared `content-length` is now refused on every HTTP/3
  request-body path (buffered drains, the streamed H3-to-HTTP bridge, native
  HTTP/3 uploads, and both gRPC upload pumps): `STOP_SENDING(H3_MESSAGE_ERROR)`
  and a `400` (gRPC `INVALID_ARGUMENT`), or an `H3_MESSAGE_ERROR` reset of the
  response stream where the path writes no response head. The backend request is
  aborted, never completed. Before, a repeated pseudo-header silently replaced
  the earlier value, an overrun body was forwarded, and a short body was
  forwarded as complete.
- **`request_deduplication` no longer refuses a byte-identical retry when a
  `correlation_id` instance generated a custom correlation header (#7621).**
  A `correlation_id` instance with a custom `header_name` (for example
  `x-billing-id`) mints a fresh value per request when the client sends none.
  The request fingerprint excluded only the standard trace/correlation names
  and the rate limiter's own telemetry, so the generated value made every
  retry with the same idempotency key a "different request" (`409`), and the
  client lost the completed response. The fingerprint now also excludes the
  exact value this request's `correlation_id` instance generated, proven by
  private provenance; a caller-supplied or rewritten value stays bound.
- **A remote cluster that stays ineligible for endpoint discovery is warned
  about once (#7769).** Remote-discovery reconciles run on every discovery
  poll, federation poll and slice change, and each one repeated the WARN for a
  declared cluster with no federated trust bundle, a refused
  `control_plane_url`, or one past the remote-cluster cap. The WARN now fires
  when the refusal first appears (or its trust domain or URL changes) and later
  reconciles log it at DEBUG; a cluster that becomes eligible and is refused
  again, or leaves the config and returns, is warned about again.
- **Ambient UDP host-netns `stable` phase: the node preflight now finds enrolled pods' processes.** The unprivileged `ambient-udp-preflight` init container runs in a private cgroup namespace, where procfs reports other tasks' cgroups as `0::/../../../…pod<uid>.slice/…`. The matcher never accepted that form, so every target stayed unresolvable, the preflight exited after its 300 s ceiling, and the Ambient proxy never started. Leading `..` components are now dropped before the component-aligned match; a `..` after an ordinary component is still refused. (#7854)
- **Transformer docs and the body `rename` diagnostic no longer recommend
  `remove` + `add` to move an array element (#7734).** Body `add` never
  inserts into an array: it skips an occupied index and cannot append past the
  last one, so that composition silently dropped the removed element on both
  `request_transformer` and `response_transformer`. The guide, the
  `TransformerBodyRenamePath` schema description and the load-time error now
  say so and point to replacing a known array whole with `update`. Rule
  semantics are unchanged.
- **The egress-scope diagnostics apply Sidecar identity narrowing (#7841).**
  With Sidecar enforcement and `FERRUM_MESH_SIDECAR_IDENTITY_NARROWING` on,
  `GET /mesh/egress-scope` listed, and `POST /mesh/egress-scope/test` admitted,
  the workload address of a service outside the Sidecar's egress scope, which
  the live `REGISTRY_ONLY` registry refuses. The snapshot now keeps only the
  workloads of admitted services, as the slice does, and the dry-run preview
  shows the narrowing enforcement would apply.
- **File-mode validation no longer summarizes a host-only route overlap as
  duplicate listen paths (#7737).** Two host-only proxies whose hosts overlap
  (`api.test` and `*.test`) were correctly rejected, but the final error read
  `1 duplicate listen_path(s) found`, pointing at a field neither proxy sets.
  The summary now reads `{n} route conflict(s) found (duplicate listen_path,
  overlapping host+listen_path, or overlapping host-only proxies)`; the
  per-conflict lines logged before it are unchanged, and the exit status stays
  nonzero.
- **A gRPC or gRPC-Web route miss on HTTP/3 answers `UNIMPLEMENTED` (12), as
  on HTTP/1.1 and HTTP/2 (#7825).** The HTTP/3 route-miss exits still passed a
  hard-coded `NOT_FOUND` (5) after the shared gateway-authored `404` mapping
  moved to `UNIMPLEMENTED`; they now use the same status.
- **A data plane no longer refuses every FULL_SNAPSHOT because one proxy's
  backend TLS file is unreadable or expired on that node (#7858).** The DP
  applied such a proxy by DELTA with a warning but refused any snapshot that
  carried it, so after the next routine stream rotation it froze on its last
  config, a restarted DP never became ready, and once
  `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` passed every route answered `503`.
  The snapshot pre-filter now refuses only on field errors that are the same
  on every node (inline PEM is still parsed); backend TLS file and provider
  loads, certificate validity dates, PKCS#11 module resolution and this
  node's `FERRUM_BACKEND_ALLOW_IPS` screening are warn-only, as on the DELTA
  path and in database mode, so only the affected proxy is affected.
- **The Kubernetes controller collects every refused object in one pass, and
  translates off the request workers.** A resource that could not be translated
  used to end the pass, so a snapshot with many of them (Istio resources,
  Services, or Pods without a valid workload identity) was translated once per
  resource. Every kind of refusal is now collected in one pass, the number of
  passes per reconcile has one fixed limit for all of them, and the status
  writers report the published translation instead of translating the snapshot
  again. Invalid Gateway API routes that share one proxy are refused together.
  Translation and status planning run on the blocking thread pool, so the Admin
  API, health probes and configuration streams stay responsive during a large
  reconcile. A translation that reaches its limit keeps the last published
  configuration and counts in the new
  `ferrum_k8s_controller_translations_abandoned_total` metric. See
  [Refused objects and translation passes](docs/mesh.md#refused-objects-and-translation-passes).
- **Redis configuration errors name the plugin that was configured (#7665).**
  `ai_semantic_cache`, `hmac_auth`, `jwks_auth`, `request_deduplication`,
  `soap_ws_security` and the rate-limit plugins share one Redis config parser,
  whose errors all started with `redis rate limiter:` — so `ai_semantic_cache`
  with `sync_mode: redis` and no `redis_url` reported a rate-limiter problem.
  The message now starts with the calling plugin's name
  (`ai_semantic_cache: \`redis_url\` is required when \`sync_mode=redis\``).
- **An omitted plugin `config` is the documented empty object, not `null`
  (#7745).** `POST /plugins/config`, `PUT`, batch and file-mode
  `plugin_configs` entries that left out `config` were admitted as
  `config: null`, so every object-only plugin (for example `key_auth`,
  `jwt_auth`, `grpc_web`, `sse`, `response_caching`) answered `400 config must
  be an object` to a body `openapi.yaml` accepts, and null-tolerant plugins
  stored and returned `config: null` instead of the documented `default: {}`.
  An omitted `config` now deserializes to `{}`, except for plugins whose
  schema requires `config` (for example `request_termination`, where `{}`
  means "answer every request with `503`"): those keep refusing the omission.
  An explicit `config: null`, including rows already stored with `null`, keeps
  its meaning and loads as before. The OpenAPI branches of `a2a_gateway`,
  `api_chargeback`, `body_validator`, `cors`, `graphql`, `grpc_deadline`,
  `grpc_method_router`, `request_transformer` and `response_transformer`,
  whose `{}` is not a valid config, and of `mesh_outbound_registry`, whose
  `{}` admits no egress destination, now declare `config` required, so the
  document refuses the omission the gateway refuses.
- **Node-agent logs name the pod and node again.** Pod UIDs, names, namespaces and IPs, the node name, and the NodeWaypoint ingress-redirect interface were all logged as `<redacted scalar>`, so audit events such as "Pod enrolled for eBPF capture" identified nothing. They are now logged as is when they have Kubernetes identifier shape (DNS-1123 subdomain, IP address, or a Linux interface name). Any other value, and every configuration value, path, port and provider error, stays withheld. (#7819)
- **Mesh federation polled without `trust_bundles` now warns (#7767).** A mesh
  slice that declares `RemoteCluster.federation_endpoint` but no
  `mesh.trust_bundles` ran the pollers and logged `Installed federated trust
  bundle`, but the polled bundles had no `TrustBundleSet` to join, so every
  remote stayed `trust_source: none` with no warning. The runtime now logs a
  warning when an applied slice has that shape, and `docs/mesh.md` states that
  polled federation needs `trust_bundles`.
- **WebSocket upgrades now reach passive health and `least_latency` (#7823).**
  The HTTP/1.1, HTTP/2 and HTTP/3 WebSocket handlers settled only the circuit
  breaker for a backend handshake. A target that refused connections, closed
  before answering, or answered every upgrade with `503` was therefore never
  passively ejected on a WebSocket-only route, `least_latency` got neither a
  sample nor a failure penalty, and a successful upgrade could not clear a
  passive mark. Every dispatched handshake attempt (including one a retry
  rotates away from) and every successful upgrade is now reported, as for
  plain HTTP. An upgrade whose backend `permessage-deflate` answer the gateway
  rejects counts as a failure, and gateway-side refusals that dialed nothing
  stay neutral.
- **An unsampled mesh hop forwards its sampling decision (#7779).** With
  `workload_metrics` tracing and `randomSamplingPercentage` below 100, a root
  the client sidecar decided not to sample forwarded no trace context, so the
  destination sidecar drew its own decision. Each hop sampled independently,
  traces were cut, and orphan SERVER-only traces appeared. An unsampled root now
  forwards `traceparent …-00` (and the B3 deny decision `x-b3-sampled: 0`
  where B3 is injected, with B3 trace ids only when the request arrived with
  them) and
  the next hop inherits "not sampled". The forwarded context also appears on
  the response `traceparent` and in transaction-log trace metadata for
  unsampled requests.
- **`ferrum-gateway` chart declares only the container ports a listener binds
  (#7787).** The Deployment declared `proxy-https` (and `proxy-h3-udp` with
  HTTP/3) without frontend TLS, `admin-https` without admin TLS, and
  `proxy-http`/`proxy-https` (and any `streamPorts`) in `cp` mode, which runs no
  proxy; the gateway listens on none of them there. The Deployment and the proxy
  and admin Services now share one set of listener predicates in
  `_helpers.tpl`, so the pod no longer advertises refused ports, and a `cp`
  release's NetworkPolicy no longer opens `streamPorts`. Services render as
  before. When the pod may hand the binary a `ferrum.conf` (`FERRUM_CONF_PATH` or
  one of its resolver suffixes, a `secretFileMounts` entry for it, or a mount
  covering `/etc/ferrum/ferrum.conf` or `/app/ferrum.conf`), the HTTPS container
  ports stay declared as before, since that file can supply TLS the chart
  cannot read.
- **A native mesh data plane reports a control-plane credential refusal as
  `auth_rejected`, not `transport_failure` (#7760).** When the control plane
  answered `MeshSubscribe` with `UNAUTHENTICATED` or `PERMISSION_DENIED` (for
  example a CP/DP JWT signed with the wrong `FERRUM_CP_DP_GRPC_JWT_SECRET`), the
  data plane logged `Native MeshSubscribe connection failed` with
  `outcome: transport_failure`, so a credential problem looked like a network
  outage. It now logs the gRPC code with the credential settings to check and
  records the closed-set outcome `auth_rejected` on
  `ferrum_mesh_config_stream_attempts_total` and the `/health` mesh detail.
  Rotation and backoff are unchanged.
- **Gateway API session persistence pins a Pod behind an ordinary ClusterIP
  Service (#7835, #7846).** A selector-backed ClusterIP Service was always
  dialed through its Service DNS name, so a sticky cookie bound the Service VIP
  and kube-proxy spread one session across Pods per upstream connection. A rule
  with one non-zero-weight backendRef that resolves session persistence
  (route-rule `sessionPersistence` or a Service-targeted `BackendLBPolicy` /
  `XBackendTrafficPolicy`) now expands such a Service onto its ready,
  attribution-checked EndpointSlice Pod endpoints, as headless Services already
  were. Without pod discovery, with no attributed ready endpoint, or with more
  ready endpoints than the per-upstream target limit (1000), the rule keeps the
  Service DNS target and translation warns that the session cannot pin a Pod,
  naming the cause. Routes without persistence and persistent multi-Service
  traffic splits are unchanged. Headless and selector-less Services now expand
  onto the TCP Service port when a UDP or SCTP port shares its number, and a
  Service port with an empty name matches the slice's single unnamed port.
- **A failed Vault read names why it failed (#7711).** Every `_VAULT` /
  `vault://` transport failure reported the client's outer text, "An error
  occurred with the request", so an untrusted server certificate, a refused
  connection and a server that is not Vault looked identical. The diagnostic
  now appends one fixed reason class picked from the typed cause (for example
  `TLS server certificate not trusted (unknown issuer)`, `connection
  refused`, or `the server answered HTTP 404 without a Vault error body`). No text from the underlying error or
  response body is echoed, so the source reference and token stay out of it.
- **Fix intermittent HTTP/1.1 POST stalls (`504` on healthy backends) when `backend_write_timeout_ms > 0` (#7614).** Backported upstream [hyperium/hyper#4143](https://github.com/hyperium/hyper/pull/4143) (shipped in Hyper 1.11.1) as vendored Hyper patch 011 (`docs/upstream-hyper-patches/011-h1-flush-buffered-write-before-yield/`): `proto::h1::dispatch::Dispatcher::poll_loop` now flushes any buffered write bytes (`Conn::has_buffered_write()`) before yielding from its `wants_write_again` write re-check. Previously, when a streaming request body backed by `tokio::sync::mpsc::Receiver` (such as Ferrum's upload pump) delivered its final frame between the two `poll_write` calls of a single `poll_loop` iteration, `poll_write` buffered the final bytes, dropped `body_rx` (clearing `rx_waker` via `Receiver::drop` before the pump ran `rx_waker.wake()`), and returned `Poll::Pending`, stranding those bytes in `write_buf` until `backend_read_timeout_ms` expired and returned `504`.
- Kubernetes mesh: one invalid `meshConfig.extensionProviders` entry now
  refuses only that provider name. Previously it refused the whole Istio
  meshConfig ConfigMap, so every CUSTOM AuthorizationPolicy naming a
  different, valid provider was rejected as "not declared" and published as
  deny-all, and every meshConfig tracing provider was dropped. A CUSTOM policy
  naming the refused provider is still rejected (deny-all), now with the
  entry's own reason (#7864).
- **ServiceWaypoint: stream-family CONNECTs now reach NodeWaypoint-enrolled pods (#7780).** The
  L4 byte-stream relay dialed the CONNECT authority directly, and the node-agent's direct-pod
  guard drops non-relay traffic to an enrolled pod, so the client got `504`
  (`hbone_connect_timeout`) after the connect timeout while the L7 path to the same pod worked.
  The relay now rides HBONE mTLS to the pod's NodeWaypoint, as the L7 path does: the pod's
  address stays the inner CONNECT authority, the NodeWaypoint's SPIFFE ID is pinned, and the
  original client is asserted as the source. There is no direct-dial fallback, and the
  direct-pod guard is unchanged. `connect-udp` tunnels take the same path (#8087).
- **Failed frontend DTLS handshakes share their warnings.** A DTLS listener wrote
  one `WARN` record per session whose opening datagram it could not use, whose first
  reply it could not send, or whose client certificate it refused. Each of these is
  now written at most once per second and listener, with `failures` (the listener's
  total) and `suppressed` (the records withheld since the last one). The messages
  are unchanged.
- **ACME order for a directory name that resolves to a private address now reports the egress policy** (#7706): the public-only ACME connector refused the connection, but hyper wrapped the refusal as `client error (Connect)`, so the order request answered an opaque `502` that looked like an unreachable CA. The connector's refusal is now recognised anywhere in the error's source chain and answered as the existing `400` egress-policy error, with fixed wording that names neither the host nor the address. `docs/admin_api.md` now states that ACME CAs on private or reserved addresses are not supported.
- **Mesh: wildcard ServiceEntry status reports the two refused shapes (#7805).**
  A wildcard host on a UDP/DTLS port (any resolution) and an HTTP-family
  wildcard host under `resolution: STATIC` with no usable endpoint are refused
  by the egress materializers, but the ServiceEntry reported `Accepted` with no
  matching deferred field. For UDP it even showed the "external UDP egress is
  conditional" note, which implies the entry can work. Both shapes now carry a
  `spec.hosts[]` entry in `status.ferrum.translation.deferred_fields`, and the
  conditional UDP note appears only when the entry also has an exact host.
- **An HBONE CONNECT naming the local service's FQDN on an unrouted port is a
  relay refusal, not a pre-plugin `502` (#7755).** On the Sidecar inbound
  listener such a CONNECT matched the local service's inbound route by host and
  failed inbound port selection with
  `502 {"error":"Request port is not a mesh-routable port of the local service"}`,
  with no `mesh.relay.*` metadata and no transaction record. A CONNECT whose
  port matches no inbound route is now a route miss, so relay synthesis decides
  it: an undeclared name gets the documented `403`
  `{"error":"HBONE relay destination not allowed"}` with
  `mesh.relay.denial_reason=unresolvable_authority` and a transaction record.
- **Access records over the size limit are shortened instead of dropped.** A
  served request whose path, `User-Agent` or metadata made its record larger
  than `FERRUM_LOG_MAX_RECORD_BYTES` (`stdout_logging`) or `max_entry_bytes`
  (`http_logging`, `tcp_logging`, `udp_logging`, `ws_logging`,
  `kafka_logging`, `loki_logging`) left no log line. The record is now written
  with long strings cut and, if needed, metadata entries left out; identity,
  route, status and timing are kept, and the new `truncated_fields` list names
  the fields that were cut. `udp_logging` applies the same to a record longer
  than one datagram of its transport, and `kafka_logging` cuts a partition key
  over a quarter of `max_entry_bytes`. Records within the limit are unchanged.
- **The logged gRPC-Web status is the one the client receives (#7811).** The
  gRPC-Web translation recorded the first backend `grpc-status` value that
  parsed after trimming, while the trailer frame forwards only values that pass
  its printable-ASCII check, so a `grpc-status: \t13` / `grpc-status: 0` pair
  was logged as 13 while the client received 0. The recorded status now comes
  from the same check as the frame on streamed responses (including the HTTP/3
  relay's pristine latch) and on buffered ones (a route with retries,
  `response_body_mode: buffer`, or a body plugin) on HTTP/1.1, HTTP/2 and the
  HTTP/3 bridge. `CUSTOM_PLUGINS.md` also documents `gates_request_admission()` and
  that an HTTP-only policy plugin is skipped for gRPC and WebSocket requests.
- **`ai_federation` / `ai_stream_router` diagnostics name the rule that failed
  (#7664).** An invalid `model_patterns` glob was reported as "at most 128
  model globs" and an over-long `tool_calls[].id` / `tool_call_id` as
  "missing". Count and per-entry glob errors (with the index), the
  `model_mapping` count and key errors, and missing versus out-of-range
  (1-128 bytes) tool-call ids are now reported separately.
- **Diagnostic reference records keep sub-millisecond timestamps (#7619).**
  `GET` diagnostic-reference lookups now serialize `created_at` and
  `expires_at` with full RFC 3339 precision (`AutoSi`: 3, 6 or 9 fractional
  digits as needed) instead of truncating to milliseconds, which could place
  `created_at` before the client's own request start and make Alloy reject a
  matching 404/502 record. The `ferrum.diagnostic_ref.v1` schema already types
  both fields as `date-time`, so the shape is unchanged.
- **UDP capture no longer drops cluster DNS.** Enabling Ambient UDP capture (either placement) captured every enrolled pod's DNS queries to the cluster resolver, found no mesh UDP destination for them and dropped them, so enrolled pods could not resolve names while health stayed green. Sidecar UDP capture did the same. Every UDP capture chain and fail-closed guard now lets destination port 53 through uncaptured, and the Sidecar inbound chain lets the replies through. New `FERRUM_MESH_CAPTURE_UDP_DNS_ENABLED=true` (Ambient proxy and injector) keeps DNS captured for a mesh UDP Service on port 53. (#7852)
- **Resource string limits are reported and documented in UTF-8 bytes
  (#7666).** Names, paths, hosts, usernames, tags and similar fields are
  enforced in UTF-8 bytes, but the error said "characters" and
  `docs/size_limits.md` listed "chars", so a 200-character `é` username was
  refused as "must not exceed 255 characters (got 400)". The diagnostics now
  say `bytes (UTF-8)` and the size-limit tables say "UTF-8 bytes"; credential
  values keep their character limits. No limit changed.
- **API spec import: a server URL is bounded after its variables are
  substituted.** `x-ferrum-validate` and `x-ferrum-mcp` replaced each
  `{variable}` of a server URL with its default without a length limit. A server
  URL (or Swagger `basePath`) over 2,048 bytes, before or after substitution, is
  now refused with `400 MalformedExtension`, and all server URLs of a document
  count against the expansion limit `$ref` resolution uses. Import errors quote
  at most 256 bytes of a document location.
- **Mesh config re-applies no longer warn about Ferrum-generated proxies
  (#7770).** The generated plaintext mesh proxies (`__mesh-inbound-…`,
  `__mesh-outbound-…`, east-west passthrough and the HBONE/TCP/UDP relays) set
  `backend_tls_verify_server_cert: false`, so every re-apply of a changed mesh
  config (a SIGHUP with edited content, a federation poll that changed the
  trust set) logged one `Config field validation` WARN per generated proxy,
  naming a field the operator cannot change. The re-apply validator now skips
  that one finding for the mesh-generated proxies the materialization pass
  trusts; operator proxies still get it. The flag stays `false` on the
  generated proxies, so their reqwest clients do not load the backend CA
  bundle for a backend that never speaks TLS.
- **Gateway API: a route whose generated listen path the data plane refuses no
  longer stops configuration for the whole Gateway.** An HTTPRoute or GRPCRoute
  that translates to a listen path longer than 500 bytes, a non-canonical path,
  or a regex that does not compile was published by the control plane and then
  refused by every data plane together with the rest of the snapshot. The
  translator now applies the data plane's own listen-path rules and refuses
  only that route (`Accepted=False`, reason `UnsupportedValue`); every other
  route keeps applying.
- **`waf` form-decodes the `_charset_` field before it reads the charset.**
  `FE-ENCODING-001` compared the field name and the charset label of a form as
  raw bytes. Both are now decoded as a server decodes them. In a multipart form
  the field is also recognized when another part header follows
  `Content-Disposition`. A field whose name only ends in `_charset_`, and a
  value that holds more than a label, are no longer recorded.
- **Undirected mesh stream connections name the real source (#7830).** A
  stream accepted with no mesh direction (EgressGateway stream egress,
  east-west passthrough, NodeWaypoint UDP) reported the gateway's own workload,
  app and service as the source beside an mTLS client's principal, and the
  gateway's own SPIFFE ID as `source_principal` for a client with no identity.
  A verified peer now supplies every source label on any topology; on a
  gateway or waypoint topology, and on a listener bound to a named gateway
  (`FERRUM_STREAM_GATEWAY_REF=namespace/name`), a client without an identity
  is `unknown`, with no source principal. Sidecar and Ambient keep attributing
  a peerless undirected stream on the implicit `mesh` binding to their own
  workload.
- **ferrum-mesh chart: turning CNI off with `helm upgrade` now removes the chain.** Setting `nodeAgent.cni.enabled=false` on an existing release removed the installer and the node-agent's CNI socket but left the Ferrum conflist on every node, so every new pod there failed CNI ADD. While CNI is off, the node-agent now runs `ferrum-cni uninstall` (this release's artifacts only) as the `ferrum-cni-disabled-cleanup` init container, and the `helm uninstall` hook stays rendered. New `nodeAgent.cni.cleanupWhenDisabled` (`auto` default: only when the installed DaemonSet had CNI or this cleanup; `always`; `never`). (#7853)
- **Oversized DTLS datagrams share one warning per second.** `DTLS dropping
  oversized datagram` was written once for every datagram for a client that was
  over `FERRUM_DTLS_MAX_PLAINTEXT_BYTES`. A listener now writes it at most once per
  second, with `drops` (the listener's total) and `suppressed` (the records
  withheld since the last one). The message, with the size and the maximum, is
  unchanged.
- **Kubernetes EndpointSlice discovery now trusts the in-cluster API server's
  cluster CA (#7612).** The Kubernetes provider used the shared plugin HTTP
  client, whose trust store holds only the platform roots (or the operator's
  `FERRUM_TLS_CA_BUNDLE_PATH`), so on a standard cluster such as kind every
  poll failed TLS verification with `error sending request for url` and an
  upstream with `targets: []` never acquired endpoints. Discovery now verifies
  the API server against the mounted service-account CA
  (`/var/run/secrets/kubernetes.io/serviceaccount/ca.crt`, re-read each poll)
  (plus `FERRUM_TLS_CA_BUNDLE_PATH` when configured) on one dedicated client
  shared by all Kubernetes upstreams that keeps the shared DNS resolver /
  egress screen and gateway CRLs; the shared outbound client is unchanged. When the file is
  absent the previous trust store is used. Poll failures now log the transport
  cause chain without the request URL.
- **Backend failures are no longer classified as an egress-policy denial by
  their text (#7811).** The HTTP/1.1 (reqwest), direct HTTP/2, HTTP/3, gRPC and
  WebSocket error classifiers chose `dispatch_policy_rejected` (not retried, not
  charged to the circuit breaker or passive health) whenever the formatted error
  contained "egress policy". That text includes the backend's HTTP/2 GOAWAY
  debug data. The DNS cache now returns a typed `EgressPolicyDenied` error,
  every wrapper keeps it, and the classifiers and the gRPC retry and
  circuit-breaker guards read only that type. The HTTP/3-to-gRPC bridge no
  longer retries an egress denial under `retry_on_connect_failure`, matching the
  HTTP/1.1 and HTTP/2 gRPC paths.
- **Native HTTP/3 backend requests carry `:authority` (#7827).** Requests
  the gateway sends to an HTTP/3 backend had `host` and no `:authority`
  pseudo-header, which Envoy and aioquic / hypercorn origins reject: every
  request to such a backend failed with `502`, and the target then flapped
  between HTTP/3 and HTTP/2. The outbound `Host` value is now sent as
  `:authority` (RFC 9114 §4.3.1) and not repeated as a `host` field.
- **Every rate-limit plugin counts local-fallback decisions (#7663).**
  `ferrum_rate_limit_local_fallback_decisions_total` only counted
  `rate_limiting` decisions. `udp_rate_limiting`, `ws_rate_limiting`, the
  `graphql` and `grpc_method_router` per-operation limits, and `ai_rate_limiter`
  admission now record a decision whenever Redis is unavailable and the local
  limiter decided.
- **Mesh data planes keep their stream when only a VirtualService route
  changes.** A mesh data plane accepts one content per Kubernetes config
  revision. The control plane bound mesh resources and TCP/TLS routes to it but
  not the HTTP routes that sidecars and waypoints serve, so a route edit that
  arrived before the revision advanced was refused as `divergent_content`, and
  the data plane kept reconnecting until the next relist (up to 300 s by
  default). Mesh slices now keep the content the revision was published with,
  the control plane asks for a newer revision, and the edit follows with it.
  The time of a translation no longer counts as content, so an unrelated
  reconcile or a switch to another control plane replica no longer looks like a
  change. `ConfigSync` data planes get every change at once.
- **A namespace held on its last accepted Kubernetes resources follows the
  current `allowedRoutes`, and never holds back another one.** A Gateway API
  route that its Gateway or ListenerSet no longer admits is withdrawn from the
  held resources: its HTTP and gRPC requests get a `500` instead of reaching
  another route, and a TCP, TLS or UDP route connects to nothing. A duplicate
  resource id now holds only the namespace it is in; it used to stop the whole
  Kubernetes publication.
- **HTTP/3 gRPC calls the gateway answers itself after a backend failure are
  logged with the status the client received (#7824).** When the HTTP/3 to
  gRPC bridge answered a refused, timed-out or deadline-expired backend call
  with `UNAVAILABLE` or `DEADLINE_EXCEEDED`, the transaction log recorded
  `grpc_status: 2` (`UNKNOWN`) and `prometheus_metrics` counted the call with
  no `grpc_status` label. Both the streaming and the buffered bridge now record
  the sent status and `metadata.rejection_phase: grpc_backend_error`, as
  HTTP/1.1 and HTTP/2 do.
- **Docs: a Gateway listener class flip closes the old listener's connections
  (#7804).** `docs/gateway_api_conformance.md` said every request on a
  connection the old listener accepted is answered `421 Misdirected Request`.
  Retiring the listener also shuts those connections down gracefully: an idle
  HTTP/1 keep-alive connection is closed with no response, HTTP/2 and HTTP/3
  get `GOAWAY` (HTTP/3 only with a non-zero shutdown drain budget), and an
  in-flight request finishes under its admitted class (HTTP/3 only within that
  budget). Only a request racing that close gets the `421`. No request is
  admitted under the old class after the retirement; only the documented
  client outcome changed.
- **Long VirtualService, TCPRoute, TLSRoute and UDPRoute names get bounded
  ids.** The translator joined a route's namespace and name into the ids of the
  proxies, upstreams and plugin configs it generates without checking their
  length, so a long name could give an id above the 254-character limit. Such an
  id now keeps its readable start and ends in a digest of the full identity, and
  names that differ only in the part that was cut keep separate ids. The
  per-destination upstreams a mesh data plane derives from a weighted split
  follow the same rule. An id that fits is unchanged, with one exception: a
  VirtualService `http[]` proxy id of 235 to 254 characters changes once on
  upgrade, because it now leaves room for the ids of its plugin configs. The
  per-object check also covers ids: an object with an invalid generated id
  reports it in its own status.
- **The `POST /mesh/egress-scope/test` docs name its `operator` role
  (#7773).** `docs/admin_api.md`, `docs/mesh.md` and `openapi.yaml` described
  the egress-scope dry-run as available with "standard admin JWT
  authentication", but the route has always required an `operator` or `admin`
  token (a `viewer` gets `403`), as the role table already said. The docs now
  state the role; behaviour is unchanged.
- **Client-side mesh metrics and the service graph name the destination
  workload (#7768).** After dispatching to a mesh peer, a client reported
  `destination_workload` and `destination_app` as the generated outbound route
  (`mesh outbound __mesh-outbound-…`), so its series never joined the
  destination's own series for the same edge. Both labels now come from the
  selected peer workload's labels and pinned SPIFFE ID, resolved with the same
  precedence the destination uses for itself. Captured TCP egress gets the same
  values once its target is selected.
- **Editing one upstream keeps the discovered targets of the others (#8179).**
  A reload that changed, added or removed an upstream kept the balancers of all
  other upstreams, but reset their service-discovery targets to the authored
  ones everywhere else. Until discovery next reported a change, the reload
  cleared the circuit-breaker, passive-health and active-probe state of
  discovered targets that still got traffic and stopped probing them,
  CONNECT-UDP refused them and closed their open tunnels, and
  `ferrum_upstream_targets` did not count them. A later edit of such an
  upstream could also drop them from its balancer. Every reload now leaves the
  target set of an upstream it does not change exactly as discovery last
  published it.
- **One non-numeric MongoDB `config_changes.sequence` no longer fails every
  Admin write with `503 sequence_unavailable` (#7727).** BSON sorts a string
  (or any non-numeric value) above every number, so a single hand-written row
  became the "newest" change on every read. Each committed Admin write then
  failed its live-apply watermark, and the list revision, deployment snapshot
  and CP boundaries failed the same way. Every newest/oldest `sequence` reader
  now considers numeric rows only; an out-of-contract numeric value still fails
  closed.
- **Mesh: the SPIFFE federation poller rejects a polled bundle whose `x5c` is
  not a certificate (#7850).** An authority that was valid base64 but not DER
  was installed as the remote trust domain's bundle. When the mesh document
  carried `trust_bundles`, the merged trust set was then unusable and every
  slice apply was refused, so local configuration changes stopped applying.
  The poller now runs the per-bundle checks the slice path runs (gateway
  trust validation and the rustls verifier build: authority counts and sizes,
  at least one complete certificate usable as a trust root, usable JWT keys);
  otherwise the poll fails, a poll failure is counted, and the last-good
  bundle stays. A polled bundle carrying only JWT authorities is now rejected
  too: the SPIFFE peer verifier needs a root for every trust domain, so such
  a bundle froze X.509 trust updates.
- **NodeWaypoint matches captured connections per network namespace only.** The
  eBPF bridge that carries a captured connection's original destination and
  source pod from its connect side to its accept side now uses the network
  namespace in every lookup. It also kept a second key without the namespace, so
  two pods on one node that used the same source port could be matched to each
  other's record, and the connection was then refused or handled without its
  recorded destination. Applies to IPv4 and IPv6. The accept side now also
  ignores sockets that were not accepted on the outbound capture port. The docs
  now state that the NodeWaypoint topology needs Linux 5.15 or later, which the
  bridge already required. See `docs/node_agent.md`.
- **A mesh DestinationRule `portLevelSettings` entry for a port the Service does
  not declare now logs the documented warning (#7763).** Every mesh outbound
  upstream is per port, so any `portLevelSettings` key other than an upstream's
  own port took the "belongs to a sibling per-port upstream" DEBUG skip, even
  when no sibling owned it. A mistyped port was dropped with no WARN. A port
  that no per-port upstream of the rule's destination owns is now skipped with
  `DestinationRule portLevelSettings entry references a port not used by any
  target; skipping`, once per rule and port; a real sibling's port stays a
  DEBUG skip.
- **Helm audit-spool overlay no longer crash-loops on a root-owned claim
  (#7610).** `examples/audit-spool-values.yaml` now spools to
  `/var/lib/ferrum/audit-spool/state`, a child of the claim mount, because the
  gateway hardens its spool root to `0700`, which needs ownership, and
  provisioners such as kind's `local-path` leave the mount root owned by root.
  Releases already spooling at the mount root should keep that path or migrate
  while stopped, as documented in the chart README.
- **Bound the HTTP/3 backend stream-credit wait** (#7866). A request whose pooled HTTP/3 backend connection was at the backend's concurrent-stream limit waited with no timeout until another stream ended. That wait is now bounded by the route's `backend_read_timeout_ms` (and the request's authorization lifetime and client deadline) and ends with a 504.
- **A SIGHUP to a `file` or `stock_xds` mesh data plane no longer logs that the
  signal is ignored (#7759).** The process-wide SIGHUP task logged
  `WARN ... This process is ignoring the signal` for every mesh data plane, even
  one whose localized mesh document (`FERRUM_MESH_CONFIG_PROTOCOL=file`) or
  stock xDS policy document (`stock_xds`) reloads on that very signal, so every
  successful reload was preceded by a warning saying it would not happen. Those
  protocols are now treated like file mode (silent; the reload logs its own
  outcome). `native` and Ferrum-private `xds` data planes, which take config
  from the control plane stream, keep a notice that says so.
- **HBONE admission fence: tunnels that expire one by one no longer cost a full registry walk
  and an `info` line each (#8090).** Every authenticated inbound HBONE tunnel has its own
  deadline (the peer SVID's expiry or `FERRUM_AUTHENTICATED_STREAM_MAX_LIFETIME_SECONDS`), and
  the fence woke at each exact deadline, walked all live tunnels twice and logged
  `HBONE admission fence sweep revoked live tunnels` for each one. It now wakes on a 500 ms
  tick, so all deadlines in one tick share a single walk: a tunnel ends at most 500 ms after its
  deadline and never before it. A pass that only ended tunnels at their deadline logs at `debug`;
  revocations caused by a policy, trust or configuration change keep their `info` line, and
  `ferrum_mesh_hbone_tunnel_revocations_total` still counts every one by `reason`.
- **Mesh: a Sidecar `ingress[]` listener now accepts mesh callers that name
  the Service port (#7813).** `ingress[].port.number` is the workload
  (container) port, as in Istio, and a plaintext caller reaching the pod
  through the Service arrives with that port as its original destination. A
  peer sidecar dials the pod directly and names the Service port in `Host`, so
  with Service `80 -> 8080` and `port.number: 8080` every mesh caller sending
  `Host: svc:80` got a 502. The listener now also accepts, as its authority
  port, a local Service port whose `targetPort` resolves to it.
- A client's own upload failure is no longer charged to the backend, on any
  dispatcher. The direct HTTP/1.1 and HTTP/2 pools, reqwest, and native gRPC
  answered `502` (gRPC `UNAVAILABLE`) and counted a circuit-breaker and
  passive-health failure when an HTTP/1.1 client stopped partway through its
  request body. They now follow the sidecar mesh-mTLS, HBONE, and Unix-socket
  dispatchers: a client whose connection is gone is recorded as `499` (gRPC
  `CANCELLED`), and a malformed or shortened upload is answered `400` (gRPC
  `INVALID_ARGUMENT`), both with `error_class: client_disconnect` and no effect
  on backend health. A buffered response cut by the client's upload is settled
  the same way. A complete HTTP/1.1 chunked upload that ends with a trailer
  section now reaches an HTTP/2 backend with its trailers and gets the
  backend's answer; it could be answered `502` and charged to the backend.
- **`openapi_validator` reports an unmatched request once (#7655).** In
  `log_only` with `fail_on_unknown_operation`, a request matching no operation
  was logged on the request side and then again on the response side, which
  overwrote `openapi_validator.action` with `logged_response_mismatch` and added
  a duplicate `response_error`. The response side now records
  `skip_reason=no_match` when the request side already reported it.
- **Interim `1xx` responses from HTTP/3 backends are no longer taken as
  the final response (#7828).** A `103 Early Hints`, `100 Continue` or
  `102 Processing` from a native HTTP/3 backend became the client's response:
  HTTP/1.1 clients got an empty `500`, HTTP/2 and HTTP/3 clients got the `1xx`
  and a reset stream. The gateway now skips interim responses and returns the
  final one, within the same response-header wait.
- **Rebuild the route table when a reload only reorders regex routes.**
  Regex listen paths match first-wins in configuration order, but a file-mode
  reload that only permuted proxies with fixed `updated_at` values produced an
  empty config delta and identical per-proxy content, so it was treated as
  unchanged: the old regex order (and its cached matches) kept routing until a
  restart, which applied the new order. A change in the configuration order of
  regex routes now counts as a route-table change and is applied on reload
  (issue #7606). Reordering only prefix, exact, or host-only routes remains a
  no-op, since their precedence does not depend on configuration order.
- **The admin HTTPS fail-closed error names the setting that requested HTTPS
  (#7784).** With `FERRUM_ADMIN_HTTPS_PORT` unset, a TLS intent setting alone
  (`FERRUM_ADMIN_TLS_NO_VERIFY=true`, `FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH`
  or `FERRUM_ADMIN_TLS_OCSP_RESPONSE_SOURCE`) correctly fails startup without
  server cert/key, but the error claimed "FERRUM_ADMIN_HTTPS_PORT is
  explicitly configured". It now names the setting(s) by name, never value
  (a path setting with a `_SOURCE` spelling is named with both),
  and suggests removing them as well as setting both TLS paths or
  `FERRUM_ADMIN_HTTPS_PORT=0`. An explicitly configured port keeps the
  original message.
- **`serverless_function` `pre_proxy` no longer injects gateway-owned request
  headers (#7650).** Headers a function returned were filtered only for
  hop-by-hop names, so `Host`, `X-Forwarded-Host` / `-For` / `-Proto`, the
  router's `x-path-param-*` captures and consumer assertions reached the
  backend. They are now ignored with the same folded (`_` = `-`,
  case-insensitive) ownership rules `request_transformer` applies to its rules.
- Kubernetes mesh: a VirtualService `http[]` route that names a
  DestinationRule subset (`route[].destination.subset`) is now reported in
  `status.ferrum.translation.deferred_fields` and logged at translation.
  Ferrum does not select subsets from HTTP routes, so such a route is served
  by every endpoint of the destination Service; the status previously reported
  nothing, so a 90/10 subset canary looked applied while traffic split evenly
  across all pods (#7862).
- **An HTTP/3 `413` for an oversized request body is logged and decorated
  (#7744).** A request refused on the HTTP/3 frontend because its declared
  `Content-Length` exceeds `FERRUM_MAX_REQUEST_BODY_SIZE_BYTES`, or because an
  upload buffered for `authenticate`, `authorize` or `before_proxy` outgrew its
  ceiling, now goes through the shared rejection path: the reject-path
  `after_proxy` decorators (CORS, correlation ID) and `response_committed`
  observers run, and the transaction log records it, so log sinks and
  `proxy_alerts` see it as on HTTP/1.1 and HTTP/2. Before, the `413` was
  counted but never logged and carried no CORS header.
- **UDP and DTLS listeners sample the warnings for refused and failed sessions.**
  Each listener now writes at most one record per second for each kind: a failed
  plain-UDP session setup, an open circuit breaker, a destination that mesh
  `REGISTRY_ONLY` refuses, an error on the listening socket, and a reply that
  could not be sent (Linux). Before, each one wrote a record, and a plain-UDP
  session refused by an open breaker wrote two. The messages are the same and now
  carry a running total and `suppressed`, the number of events not logged since
  the previous record. Log alerts that count these lines should use those fields
  instead.
- **The gateway's own `502` / `504` to an HTTP/3 client carry the reject-path
  decorators (#7743, #7857).** A backend dispatch failure answered by the
  gateway (backend refused, backend read timeout, backend closed the
  connection), and the native HTTP/3 path's `502` for a backend response whose
  declared `Content-Length` exceeds the response ceiling, now runs the reject-path `after_proxy` decorators for plain HTTP
  clients on the HTTP/3 frontend, as on HTTP/1.1 and HTTP/2: `cors`,
  `correlation_id` and `security_headers` decorate it on the bridge to
  HTTP/1.1 and HTTP/2 backends and on the native HTTP/3 backend path. Before,
  only gRPC-Web clients (and native HTTP/3 routes with a `retry` block) got
  them, so a browser on HTTP/3 saw a gateway error as an opaque CORS failure.
  Status, body and `X-Gateway-Error` are unchanged.
- **Kubernetes API connections and AWS credential refreshes verify the server
  certificate every time.** Both used clients that a library sets up and that
  kept TLS sessions for as long as they lived. A resumed session does not check
  the certificate again, so a certificate that expired while the gateway ran
  could go unnoticed. Every new connection to a Kubernetes API server, and every
  request of the AWS default credential chain
  (`aws_credentials: default_chain`), now does a full handshake; an expired
  certificate is refused, and a renewed one is accepted. The ACME client follows
  the same expiration rule as backend connections. A kubeconfig that names a
  cluster proxy, which was never supported, is refused with an error that no
  longer prints the proxy URL. See
  [Session resumption](docs/backend_mtls.md#session-resumption); for MongoDB see
  [Server Certificate Expiration](docs/database_tls.md#server-certificate-expiration).
- **Gateway API status and fault bodies no longer blame a ReferenceGrant for an
  EndpointSlice attribution refusal (#7806).** A backendRef Service whose
  EndpointSlice endpoints attribution refuses keeps `ResolvedRefs=False` /
  `RefNotPermitted`, but the condition message now names the backendRef and
  the attribution cause, and the client's `500` body says the Service
  endpoints are not permitted by EndpointSlice attribution. A missing
  cross-namespace ReferenceGrant keeps its body, and its message now names the
  backendRef too. Gateway and GAMMA (Service parent) route status both changed.
- **A mesh data plane lists the namespace it serves (#7822).** On
  `FERRUM_MODE=mesh`, `GET /namespaces` returned an empty list and
  `GET /namespaces/{name}` returned `404` for the namespace the process serves,
  although `/health` reported it and `/proxies` returned its resources. The
  config built from a mesh slice now records the slice's namespace (falling
  back to `FERRUM_NAMESPACE` when a slice carries none), as `file` and `dp`
  mode already did for theirs.
- **Gateway compression no longer hides a response from the plugins that read
  it.** `compression` announces `Content-Encoding` before the body is encoded,
  and some plugins took that header for the state of the bytes they were given.
  `ai_rate_limiter` and `ai_token_metrics` then tried to decode plain JSON, so a
  call was charged its estimate (or refused under `on_unmetered_response:
  reject`) and reported without usage whenever the client accepted gzip, Brotli,
  or Zstandard. `body_validator` in `log_only` mode recorded such a response as
  `uninspected`, and `ai_tool_governor` refused one that was not a single JSON
  document. All of them now go by the coding the origin sent, and the reported
  usage is charged for every `Accept-Encoding`.
- **Mesh sidecars report why a partial `FERRUM_MESH_WORKLOAD_LABELS` leaves
  inbound routes unmaterialized (#7636).** A workload is local only when every
  label on it (on Kubernetes, the Pod's complete label set) matches the
  configured value, so the documented `app=…,version=…` example matched no
  Deployment Pod — the controller adds `pod-template-hash` — and every inbound
  request returned 404 with no diagnostic. The identity rule is unchanged; the
  sidecar now logs a rate-limited `No local workload matches
  FERRUM_MESH_WORKLOAD_LABELS` warning naming the label keys the value omits, and
  `docs/mesh.md`, `docs/configuration.md` and `ferrum.conf` document supplying
  the complete set (with a downward-API `pod-template-hash` example) or leaving
  it unset.
- **Node-agent: the hostNetwork enrollment-skip `WARN` is logged once per pod.** It repeated on every watch event and every relist, and fired for hostNetwork system pods that never opted in. It is now a single `WARN` per opted-in pod (`ferrum.io/mesh` / `ferrum.io/inject`) until the pod is deleted; repeats and pods that never opted in log at `debug!`. (#7818)
- **TLSRoutes that different data planes serve no longer compete for one SNI
  hostname.** Gateway API `TLSRoute` conflicts were decided per listen port
  over the whole cluster, so two Gateways in different namespaces that used the
  same port and hostname left only one of the two routes programmed, although
  each namespace has its own data plane. Conflicts are now decided per listen
  port of a serving namespace. Routes that one data plane serves, through a
  Gateway or a ListenerSet of another namespace, are still arbitrated: the more
  specific listener hostname wins, then the older route.
- **`ferrum-mesh` chart keeps every metrics Service when observability scrapes
  the control plane or east-west gateway (#7638).** The `---` before the
  `ServiceMonitor` in `metrics-servicemonitor.yaml` followed a right-trimmed
  `{{- end -}}`, so it was glued onto the last Service's `protocol: TCP` and
  Kubernetes dropped that Service (no Prometheus target) while `helm template`
  still succeeded. Helm CI now parses the rendered documents and requires one
  metrics Service per scraped Deployment.
- **Bundled Grafana ratio panels report the true ratio at low traffic, and
  the unhealthy-target panel no longer shows the target count (#7623,
  #7626).** Eight `percentunit` panels across the `ferrum-gateway` and
  `ferrum-mesh` dashboards divided by `clamp_min(total, 1)`, which replaced
  any rate below one request per second with 1/s: two failures in six
  requests a minute showed 3.33% instead of 33.33%. They now divide by
  `(total > 0)`, which keeps every positive rate and shows no data for an idle
  selection. The gateway overview's "Unhealthy upstream target ratio" used
  `(total > 0) and (unhealthy / total)`, and `and` keeps its left operand, so a
  healthy two-target upstream showed 200%; it now divides unhealthy by the
  positive total.
- **`request_size_limiting` and `request_mirror` log metadata is no longer
  redacted (#7654).** The value-free fields these plugins document for
  transaction logs (`request_size_limiting.reason` / `.instance` /
  `.limit_bytes` / `.observed_bytes`, `mirror_plugin_id`,
  `response_size_bytes`, `mirror_response_advertised_size_bytes`) are now
  reviewed built-in metadata names, so log sinks emit them instead of
  `[REDACTED]`; the three `request_mirror` names only on the mirror's own
  summary. `ai_token_metrics` with a non-default `metadata_prefix` is
  documented to need `FERRUM_LOG_SAFE_METADATA_KEYS`.
- **Mesh: DestinationRule `consistentHash.maglev`, `ringHash` and
  `minimumRingSize` are reported as deferred (#7815).** Ferrum hashes onto its
  own consistent-hash ring, so these keys were dropped while the rule reported
  `Accepted` with no deferred field. Each key present at top-level,
  `portLevelSettings[]` or subset scope is now listed in
  `status.ferrum.translation.deferred_fields` and logged as a translator
  warning. The rule stays accepted, and the hash key is applied as before.
- **A client-offered WebSocket subprotocol the backend does not select no longer
  fails the backend handshake.** When a client offered a
  `Sec-WebSocket-Protocol` and a direct `ws://`/`wss://` (or Unix-socket)
  backend accepted the upgrade without selecting one, as RFC 6455 allows, the
  gateway refused the backend's valid `101`, answered `502`, and counted the
  attempt as a backend failure, so a few such upgrades could open the route's
  circuit breaker for all of its traffic. The same happened when the backend
  selected a token the client offered on a second `Sec-WebSocket-Protocol` field
  line. The gateway now relays the `101` without a subprotocol (or with the
  selected one); a backend that selects a subprotocol the client did not offer
  is still refused. Carried as vendored tungstenite patch 006. The `ws_logging`
  collector connection uses the same client, so a collector that selects none of
  the offered subprotocols is now accepted too.
- **Mesh: the EgressGateway materializes a STATIC ServiceEntry whose port is
  named and whose endpoints have no `ports` map (#7849, #7844).** The usual
  Istio shape (`ports: [{number: 443, name: https}]`,
  `endpoints: [{address: ...}]`) produced no HTTP route and no TCP listener,
  logged only at DEBUG. An endpoint with no `ports` map now dials the service
  port, as in Istio and as the UDP egress builder already did. An endpoint
  whose map lacks the port's name, or that does not resolve a named
  `targetPort`, or whose port name is shared by another declared port, is
  still skipped, and a host or port left with no usable
  endpoint is now skipped with a WARN naming the ServiceEntry.
- **`waf` body rules match XML text as the parser joins it.** Request bodies
  are also scanned with comments and processing instructions removed and CDATA
  sections replaced by their content, so a rule matches a value that the
  document writes in several pieces. A document that uses these constructs can
  now hit rules it did not hit before. See "Decode / normalization" in
  `docs/waf.md`.
- **Keep HTTP/3 backend connections alive while a request waits** (#7856). Backend QUIC connections now send keep-alive PINGs every `min(FERRUM_HTTP3_IDLE_TIMEOUT / 3, 5 s)`, so a backend that takes longer than the QUIC idle timeout to send its response head, or a streamed body (SSE) that goes quiet that long, is bounded by `backend_read_timeout_ms` instead of failing with a 504 after 30 s. Unused pooled backend connections are now retired by `FERRUM_HTTP3_POOL_IDLE_TIMEOUT_SECONDS` rather than the QUIC idle timer.
- **DestinationRule `h2UpgradePolicy: DO_NOT_UPGRADE` now applies when the same
  rule sets `tls.sni` (#7762).** The dispatch fork let a backend TLS SNI
  override win over `DO_NOT_UPGRADE`, a leftover from before the reqwest/HTTP/1.1
  SNI dial existed (#3276), so the backend was offered `h2` and one whose HTTP/2
  is broken failed with `502`. `DO_NOT_UPGRADE` is now final: the request stays
  on HTTP/1.1 (ALPN `http/1.1`) and the SNI override rides the HTTP/1.1 SNI
  dial, or is refused `502` `backend_tls_sni_requires_direct_h2` when that dial
  cannot be built, as for the other H1-only cases.
- **`tcp_logging` no longer loses the first batch after the collector restarts
  (#7644).** Nothing read from the cached collector connection, so after the
  collector closed it (restart, crash, rolling deploy) the next batch was
  written into the dead socket, accepted locally, counted as delivered and
  never retried, with every dropped-record counter at `0`. Before reusing a
  cached connection the sink now checks it without blocking: it asks the kernel
  (`MSG_PEEK`, so a FIN the runtime has not yet processed still counts), reads
  any buffered bytes through rustls for TLS (so TLS 1.3 session tickets do not
  force reconnects, and a `close_notify` behind application data does), and
  reconnects when the peer has closed it.
- **`a2a_gateway` keeps its final request-body check on a route that rewrites
  the path.** The check now matches `endpoint.path` against the path the client
  addressed, not only against the backend path the route selected. A rewritten
  Agent Card names the client's path too.
- **`mesh_route_dispatch` fault percentage errors state the documented
  range (#7789).** An out-of-range `delay.percentage` / `abort.percentage`
  was refused with "must be in [0.0, 100.0]", although `0.0` is refused too.
  The message now reads `(0.0, 100.0]`, matching
  `docs/plugins/mesh_route_dispatch.md`. The rejected value stays withheld in
  rendered diagnostics, as for every other document value.
- Mesh Sidecar: a canary pod (or the new ReplicaSet of a rolling update) whose
  labels differ only in, for example, `version` no longer removes the inbound
  routes of every pod behind the Service. With `FERRUM_MESH_WORKLOAD_LABELS`
  unset, divergent labels under one service account left the sidecar only the
  shared labels, which matched no workload record exactly, so no sidecar of
  the Service, old or new, built an inbound route and every request got 404.
  Those shared labels now identify the local Service when every candidate
  backs that one Service, resolves its ports to the same container ports and
  selects a Sidecar with the same `ingress[]`; any other ambiguity still
  materializes nothing (#7861).
- **Decorate HTTP/3 gRPC-Web bridge request-side `413` and `408` terminals.**
  The HTTP/3 cross-protocol plain bridge's three remaining direct request-side
  error terminals — `413` for an oversized declared `Content-Length` on a
  streaming dispatch, `413` for a streaming upload that overflows mid-body, and
  `408` for an upload read timeout — now route through
  `boxed_write_plain_gateway_error_terminal`, running reject-path `after_proxy`
  decorators (such as CORS headers) for gRPC-Web clients and running
  `response_committed` observers (releasing pre-wire `request_deduplication`
  in-flight ownership on the two pre-wire refusals).
- **A namespace held on its last accepted Kubernetes resources follows the
  current `ReferenceGrant`s.** The control plane keeps a namespace's last
  accepted resources while a data plane would refuse its new view. It now
  checks the cross-namespace references in those resources against the current
  grants, as it does for every new translation, and withdraws the ones no grant
  permits any more. A withdrawn Gateway API or mesh-bound VirtualService
  backend is not dialed, and an HTTP or gRPC request left without a backend
  gets the same `500` as a `backendRef` without a grant. A TLS listener with a
  withdrawn `certificateRef` does not serve its certificate set. A UDP response
  amplification limit that a policy in another namespace raised returns to the
  default. References a grant still permits keep serving.
- **`mesh_route_dispatch` redirects omit a scheme-default port written into
  `authority` (#7735).** With neither `port` nor `derive_port` set, the
  redirect `authority` (configured, or inherited from the request) was copied
  verbatim, so `authority: reviews.test:443` under `scheme: https` produced
  `Location: https://reviews.test:443/...` while the equivalent `authority:
  reviews.test` + `port: 443` produced `https://reviews.test/...`. An embedded
  port equal to the effective scheme's default is now omitted too (bracketed
  IPv6 included); other ports are kept.
- **A peerless HBONE CONNECT always gets the unauthenticated-peer refusal,
  whatever authorization policy applies (#7756).** The relay handlers refused a
  CONNECT with no verified SPIFFE identity only after the plugin chain, so once
  an ALLOW policy selected the destination, `mesh_authz` answered first with
  `{"error":"Mesh authorization denied"}` and `deny_policy=implicit-deny`. The
  check now runs before the plugin chain: every peerless CONNECT gets
  `403 {"error":"HBONE tunnel requires an authenticated mesh peer"}` with
  `mesh_authz.deny_policy=hbone_unauthenticated_peer`, and the answer no longer
  tells an unauthenticated peer whether the destination carries policy.
- **The published images now ship the default admin audit spool directory
  (#7677).** `/var/lib/ferrum/audit-spool` (the `FERRUM_ADMIN_AUDIT_SPOOL_DIR`
  default) did not exist in `Dockerfile` / `Dockerfile.release` images and the
  non-root user could not create it, so `FERRUM_ADMIN_AUDIT_ENABLED=true` fell
  back to memory-only delivery, and a named volume mounted at that path was
  created root-owned. Both images now pre-create it owned by `65532:65532`
  with mode `0700`, like `/data`. A volume an older image already created
  there keeps its root ownership; see `docs/docker.md`.
- **`body_validator` accepts JSON Schemas up to its documented 32-level depth
  (#7670).** The generic 10-level plugin-config depth check ran first, so any
  `json_schema` / `response_json_schema` deeper than 9 levels (a payload only
  five objects deep) was refused. Those two fields are now bounded by the
  plugin's own schema audit; other `body_validator` fields keep the 10-level
  limit.
- **`GET /api-specs` rejects malformed percent-encoding in its filters
  (#7657).** A recognized filter value (`proxy_id`, `spec_version`,
  `title_contains`, `has_tag`, `limit`, ...) with a `%` that is not followed by
  two hex digits (`%ZZ`, `%`, `a%2`) was decoded leniently and silently matched
  nothing; it now gets the documented `400`, like invalid UTF-8 already did.
  Malformed unknown parameter names are still ignored.
- **A streaming gRPC call the client cancels after the response headers is
  logged `CANCELLED` (1), not `UNKNOWN` (2) (#7826).** On HTTP/1.1 and HTTP/2,
  and on HTTP/3 once the request had ended, a client that cancelled a
  server-streaming or bidirectional call mid-response (a closed watch or
  subscription) was recorded with `grpc_status: 2` beside
  `client_disconnected: true`, so `ferrum_requests_total{grpc_status="2"}`,
  StatsD, `proxy_alerts` and chargeback counted ordinary client cancellations
  as server failures. Such a terminal is now `CANCELLED`, as the HTTP/3 upload
  abort already was and as the client-abort convention documents. A status
  that reached the gateway first is kept (backend trailers, a Trailers-Only
  status, a client deadline, an authorization expiry), and a stream that ends
  without a status while the client is still connected stays `UNKNOWN`.
- **Gateway API: a ListenerSet in another namespace now serves its routes on
  the parent Gateway (#7847).** Routes attached through a ListenerSet listener
  were materialized in the ListenerSet's namespace, which the Gateway's data
  plane (scoped to the Gateway namespace) never loads, so a cross-namespace
  ListenerSet's HTTP, TCP, UDP and TLS Passthrough listeners served nothing
  while the ListenerSet, its listeners and the routes all reported
  `Programmed=True`. Only terminating TLSRoutes were aligned. Every route kind
  now materializes in the parent Gateway's namespace, while the ListenerSet and
  route namespaces still govern attachment, Secret / ReferenceGrant resolution
  and status. Host-overlap arbitration now compares such a route against the
  Gateway namespace's route table, as it already did for a same-namespace
  ListenerSet. A `RequestRedirect` without a port now takes the port of the
  listener each proxy serves, so a route attached to listeners on two ports in
  one namespace no longer drops the port from both redirects.
- **eBPF: `ferrum_mesh_bpf_srtt_microseconds` records correct samples on every supported kernel.** The SOCK_OPS program read the smoothed RTT from the `RTT_CB` callback's second argument. Kernels before 6.10 (for example 6.8), inside the documented >= 5.7 range, pass 0 there, so every sample was dropped and the histogram stayed empty. On 6.10+ that argument is in the kernel's `<< 3` scale and was recorded unshifted, 8x too large. The program now uses the argument when the kernel passes it and otherwise the `bpf_sock_ops.srtt_us` field, shifted to microseconds in both cases. (#7821)
- **Node-agent: NodeWaypoint no longer looks up its Node object every 30 s.** The node UID lookup ran whenever the pod registry was published, which includes NodeWaypoint. The chart grants `get nodes` only to the Ambient topology, so a default NodeWaypoint install got a forbidden GET and a "could not publish this node's Kubernetes UID" warning on every maintenance tick. Only the Ambient topology, the one that consumes the identity, now resolves it. NodeWaypoint just removes a stale identity file at startup. (#7820)
- **Mesh: `FERRUM_MESH_CAPTURE_UDP_ENABLED=true` on a topology with no UDP relay logs its warning.** EgressGateway, EastWestGateway, ServiceWaypoint and NodeWaypoint correctly emitted no UDP capture listener, but the documented one-time warning was never logged, because it sat in a helper only the Sidecar and Ambient arms call. It is now logged once at mesh startup. (#7786)
- **Node-agent: the admin listener's loopback warning is logged.** With `FERRUM_NODE_AGENT_ADMIN_ENABLED=true` and neither `FERRUM_ADMIN_ALLOWED_CIDRS` nor `FERRUM_ADMIN_BIND_ADDRESS`, the listener stayed on loopback without the documented `warn!` naming the two opt-ins, because the warning only fired when a non-loopback bind was pinned back. It now fires for every bind with neither opt-in. (#7785)
- **Concurrent xDS streams of one node no longer take over each other's
  capabilities, identity, or acknowledgements (#8088).** The control plane kept
  the capabilities, workload identity, waypoint name, cached snapshot, and
  nonces of an ADS stream per node, so when an old and a new data plane shared a
  `Node.id` during a rollout, or a reconnect overlapped its predecessor, the
  stream that spoke last decided what both were served: one of them received a
  slice for capabilities, or a workload or waypoint, it had not declared, and
  its ACKs could be ignored as stale. All of this now belongs to the stream.
  Streams of one node that declare the same metadata still share one cached
  snapshot.
- **Mesh: a Telemetry naming an undeclared tracing provider reports it in
  status (#7814).** A tracing provider reference that
  `meshConfig.extensionProviders` does not declare (or an inline provider of
  an unrecognised type) was skipped, so no spans were exported, while the
  Telemetry reported `Accepted` with `deferred_fields: []`. Each skipped
  provider is now listed in `status.ferrum.translation.deferred_fields` and
  summarized in the condition message (at most 8 per Telemetry, then a count
  of the rest), so the affected Telemetry identifies itself even though the
  control-plane log keeps withholding resource and provider names.
- **Failed attempts that a retry absorbs now reach passive health (#7742).**
  The HTTP/1.1 and HTTP/2 retry loop, the native HTTP/3 retry loop and the
  HTTP/3 cross-protocol bridge charged a retried failed attempt only to backend
  admission and the circuit breaker; passive health and the `least_latency`
  failure penalty saw only the final attempt. With `retry` configured, a
  target whose failures were retried elsewhere was never passively ejected
  (nor ejected by the outlier-detection detectors that map onto passive
  health), kept taking first attempts, and cost each of those requests a
  wasted attempt plus the backoff. Every failed attempt is now reported once,
  as `docs/retry.md` already stated; the gRPC loop already did this.
- **Mesh: a sidecar can reach a Service in another namespace that its
  `Sidecar` egress admits (#7859).** With `FERRUM_MESH_SIDECAR_ENFORCED=true`
  and a `Sidecar` whose `egress.hosts` admits another namespace (`*/*`,
  `backend/*`, ...), the slice carried that namespace's Service but none of
  its workloads, so the data plane built no outbound route and the client's
  own capture listener answered every request with `404`. Sidecar and Ambient
  data planes now ask for (`egress_admitted_workload_import`, native
  `MeshSubscribe` field 13 and xDS node metadata) and receive the workloads
  each admitted Service lists, attached to it
  and in its own namespace (never a third-namespace `WorkloadEntry`
  attachment), and `GET /mesh/egress-scope` reports their addresses. The
  imported route claims only namespace-qualified hosts, so it never captures
  a same-named Service of the client's own namespace. A Service an authorized
  cross-namespace VirtualService route (#7499) also names is imported the
  same way, so the grant still changes nothing outside its routes.
  An older data plane, a gateway, a NodeWaypoint or a ServiceWaypoint does
  not ask and keeps the namespace-local view (an older one would also claim
  the bare short name; a waypoint judges the destination's own policy, which
  an egress import does not carry).
- **PKCS#11 token keys no longer crash the gateway during concurrent TLS
  builds (#7647).** Every token signer loaded and initialized its own PKCS#11
  context and unloaded the module when dropped. With a backend mTLS token key
  and mixed HTTP/HTTPS backends, pool warm-up built several signers at once; on
  macOS with SoftHSM the last drop unloaded the initialized module under other
  signers' sessions (SIGSEGV), and the competing contexts made key lookups fail
  spuriously. One context per module path is now shared for the life of the
  process.
- **Node-agent kernel probe: an unmounted `/sys/fs/bpf` now reports `bpffs_missing`.** The probe treated any directory at the bpffs path as bpffs. Where bpffs is not mounted, `/sys/fs/bpf` is still a sysfs directory, so `bpffs_missing` was never reported and startup failed later with a misleading load/attach error (or, in `local_pod`, ran without its pinned maps). The probe now checks the filesystem type (`statfs` `f_type` = `BPF_FS_MAGIC`). (#7817)
- **Backend DTLS (`backend_scheme: dtls`) and the `udp_logging` DTLS sink now
  reach pion/dtls and wolfSSL servers (#7646).** The vendored `dimpl` client
  offered DTLS-SRTP (`use_srtp`) in every ClientHello, which pion/dtls servers
  without SRTP profiles reject (`insufficient_security`) and wolfSSL 5.7.2 with
  library defaults does not complete (the gateway timed out). After a
  HelloVerifyRequest or HelloRetryRequest its auto-sense client also re-sent a
  different ClientHello (a narrower cipher-suite list), which pion/dtls v3.1.16
  and v4 reject with `illegal_parameter` even when SRTP is configured. New vendored dimpl patch
  002 adds `ConfigBuilder::offer_srtp`, which Ferrum's DTLS clients turn off, and
  patch 001 now backports upstream
  [algesten/dimpl#184](https://github.com/algesten/dimpl/pull/184) and
  [#163](https://github.com/algesten/dimpl/pull/163) so a cookie retry re-sends
  the original offer. Frontend DTLS listeners are unchanged.

## [1.1.1] - 2026-12-12

1.1.1 is a patch release of Ferrum Edge on the 1.1 line. It updates
`serde_json` to `1.0.157` for three RustSec advisories and fixes native HTTP/3
backend `Host` synthesis/deduplication and `ferrum-edge health` probing for
IPv4-mapped wildcard admin binds (#7594). The frozen `V001` core database
schema is unchanged and 1.1.1 adds no migrations. ConfigSync revision `10` is
unchanged; the build identity becomes `1.1.1+configsync.r10`, so mixed
`1.1.0`/`1.1.1` CP/DP peers refuse to sync and must be upgraded together.
Consumers pair Edge `v1.1.1` with `contracts-edge-1.1.1`. See
[Upgrading to 1.1.1](docs/upgrade_guide.md#upgrading-to-111).

### Security

- **Update `serde_json` to `1.0.157` (`RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`,
  `RUSTSEC-2026-0659`, #7599).** Bumps `serde_json` to `1.0.157` across the root
  workspace (`1.0.154 -> 1.0.157`), the `ebpf/` workspace (`1.0.149 -> 1.0.157`),
  and every standalone fuzz/benchmark workspace lockfile, resolving:
  - `RUSTSEC-2026-0649`: deserializing `serde_json::value::RawValue` from a
    `Map` skipped JSON validation;
  - `RUSTSEC-2026-0650`: crafted input containing
    `"$serde_json::private::RawValue"` could bypass the 128-level nesting depth
    limit and overflow the stack when parsing `Value`;
  - `RUSTSEC-2026-0659`: deserializing `bool` map keys starting with a
    non-ASCII character could produce a non-UTF-8 error message.

### Fixed

- **Native HTTP/3 backend requests synthesize and deduplicate the outbound
  `Host` header** (#7590, #7594). Both the HTTP/3-to-HTTP/3 path
  (`build_h3_backend_headers`) and the HTTP/1.1/HTTP/2-to-HTTP/3 path
  (`build_http3_backend_headers`) now match `host` and `:authority`
  case-insensitively, emit at most one `Host` header (with exact lowercase
  `host` winning deterministically over other `host` spellings and `:authority`
  when `preserve_host_header: true`), and synthesize the selected backend
  target's normalized authority (default HTTPS port `443` omitted, IPv6
  literals bracketed) whenever `preserve_host_header` is `false` or no
  authority survives the request pipeline (for example, when
  `request_transformer` removes or renames `Host`). Before, removing or
  renaming `Host` left the path-only-URI HTTP/3 backend request with no
  authority, causing the `h3` client to reject it pre-wire
  (`MissingAuthority`), and mixed-case or simultaneous `host` + `:authority`
  headers could emit duplicate `Host` fields or omit `X-Forwarded-Host` /
  `Forwarded` `host=`. Both paths now also reuse the case-insensitively
  resolved original host header for `X-Forwarded-Host` and `Forwarded`.
- **`ferrum-edge health` maps IPv4-mapped unspecified admin bind addresses to
  `127.0.0.1`** (#7591, #7594). When `FERRUM_ADMIN_BIND_ADDRESS` is set to
  `::ffff:0.0.0.0` (or `::ffff:0:0`), `ferrum-edge health` now probes
  `127.0.0.1` instead of trying to connect to the unspecified IPv4-mapped
  address, matching `0.0.0.0`, [docs/docker.md](docs/docker.md), and
  `EnvConfig::local_health_probe_source_for_bind`. Concrete IPv4, IPv6, and
  non-unspecified IPv4-mapped addresses are unchanged.

## [1.1.0] - 2026-12-07

1.1.0 is a minor release of Ferrum Edge on the 1.x line. It refuses repeated
query credentials, changes how `ai_rate_limiter` answers a request larger than
its whole budget and how the sample `docker-compose.yml` starts services, and
carries the fixes below, including data-plane failover to a current fallback
control plane (#7571). The frozen `V001` core database schema is unchanged and
1.1.0 adds no migrations. ConfigSync revision `10` is unchanged; the build
identity becomes `1.1.0+configsync.r10`, so mixed `1.0.1`/`1.1.0` CP/DP peers
refuse to sync and must be upgraded together. Consumers pair Edge `v1.1.0`
with `contracts-edge-1.1.0`. See
[Upgrading to 1.1.0](docs/upgrade_guide.md#upgrading-to-110).

### Security

- **Repeated query credentials are refused.** `key_auth` (`query:<name>`),
  `jwt_auth` (`token_lookup: query:<name>`), `jwks_auth` and
  `oauth2_introspection` (`from_params`) now refuse, with `401`
  (`Ambiguous API key query parameter` / `Ambiguous token query parameter`),
  a request whose configured query credential name occurs in more than one
  `&`-separated pair (matched by raw spelling or any percent/form decoding),
  the same way a `;` sub-parameter alias is already refused. The refusal
  applies to the whole request once it reaches the authentication phase
  (an `oidc_relying_party` callback is answered earlier and is not
  forwarded), in either `auth_mode`, including when the
  owning instance is skipped by its execution trigger: it is returned before
  any mechanism runs, so another plugin cannot authenticate the request or
  supersede the refusal. `oidc_relying_party` refuses a callback that repeats `state`,
  `code` or `error` with `400` (`Repeated callback parameter`) before it
  consumes the pending login. Each of these parameters may appear at most
  once.

### Changed

- **`ai_rate_limiter` refuses a request larger than the whole budget with
  `400`** (#7568). A request whose own reservation (the estimate for the
  configured `count_mode`; by default the prompt estimate plus an output cap
  such as `max_tokens`) is larger than the effective ceiling
  (`token_limit`, or the matching `consumer_limits` / `model_limits` entry) can
  never be admitted. It was refused with a budget `429` that reported
  `Token usage 0 exceeds limit`, `x-ai-ratelimit-remaining: 0` and
  `Retry-After: <window_seconds>`, so a client that honoured `Retry-After`
  waited a full window and failed again indefinitely. It is now refused before
  the budget is consulted with a non-retryable `400` and no `Retry-After`,
  whose body names the estimate and the ceiling. Ordinary budget `429`s are
  unchanged in status and `Retry-After`; when the reservation causes the
  refusal, the body now names it and `x-ai-ratelimit-remaining` reports the
  budget actually left (`0` when a centralized rollback of the refused
  reservation cannot be confirmed). A compressed request whose decoded body
  the limiter can first read only at the final request-body stage no longer
  has its default window checked in `before_proxy`; at that stage it gets the
  oversized check and then the check of the window it is actually charged to,
  so an exhausted default window no longer refuses a call to a separately
  budgeted model. The `400` still counts in
  `ferrum_rate_limit_exceeded_total`. See
  [docs/plugins/ai_rate_limiter.md](docs/plugins/ai_rate_limiter.md).

- **Sample `docker-compose.yml` profiles (#7573)**: every service now belongs to
  a profile (`sqlite`, `postgres`, `mongodb`, `cp-dp`), so each documented
  single-node command starts only its own stack and needs only the variables
  its section of `docs/docker.md` exports. `POSTGRES_PASSWORD` and
  `FERRUM_CP_DP_GRPC_JWT_SECRET` are no longer compose-time `:?` requirements;
  the PostgreSQL container and the CP/DP gateways refuse to start without them
  instead. **Operator action:** a bare `docker-compose up` no longer starts
  `ferrum-sqlite` and `postgres`; run `docker-compose up ferrum-sqlite` (or pass
  `--profile`). `--profile cp-dp up` no longer also starts `ferrum-sqlite`.

### Fixed

- **The repeated query credential check no longer enlarges every request**
  (#7592). The check kept its per-phase scan memo inline in every request
  context and added an async layer to the authentication phase, which grew
  the HTTP/3 request handler's stack use for every request, including routes
  without authentication. The memo is now allocated only while a built-in
  plugin with a configured query credential location scans a request that has
  a query, and the HTTP/3 handler runs the authentication phase out of line.
  Behavior is unchanged.

- **`ferrum-edge reload` finds the gateway in the official container image**
  (#7577). PID auto-detection ran `pgrep`, which the distroless image does not
  ship, so `docker exec <container> ferrum-edge reload` always failed with
  `Failed to run pgrep`. On Linux the CLI now reads `/proc/<pid>/comm` itself
  and falls back to `pgrep -x ferrum-edge` only where `/proc` cannot be listed
  (macOS and other Unix platforms keep using `pgrep`). If neither is available
  the error now suggests `--pid` (the gateway is PID 1 in the official image
  started with its default entrypoint in its own PID namespace, with no init
  wrapper such as `docker run --init`, the daemon's `--init` default or
  Compose `init: true`)
  or `docker kill -s HUP <container>`.

- **DP failover to a current fallback CP no longer fails closed (#7571)**: A
  data plane whose first ConfigSync snapshot was empty kept its startup
  placeholder document (empty `version` and `known_namespaces`) as the base
  for later deltas, because an accepted empty-to-empty snapshot was not
  stored. Its applied config then never matched an equivalent FULL_SNAPSHOT
  from another CP, so when the fallback CP had polled the shared database
  before the primary (an older `loaded_at`) the DP refused it as stale, lost
  CP authority and, once past `FERRUM_DP_CONFIG_MAX_STALE_SECONDS`, returned
  503 while a current CP was up. An accepted empty snapshot is now stored as
  the delta base. An older snapshot from a different CP whose content differs
  from the applied config is still refused. A resource-free update
  that changes only the mesh block now publishes a new request generation
  instead of being dropped. On a DP
  with a gateway SVID, deltas are now merged onto the plugin list as the CP
  sent it and the SVID's `workload_metrics` identity is then applied again,
  and the ConfigSync freshness check compares those CP rows rather than
  the decorated list, so a config built from deltas matches a full snapshot
  that carries the same plugin rows in the same order. A non-empty resource
  delta delivered together with a gateway-trust update now advances the
  freshness watermark like any other accepted delta.

- **A trailing slash on `backend_path` no longer forwards a doubled slash**
  (#7567). `backend_path: /base/` (or a target `path` ending in `/`) joined to a
  forwarded path such as `/x` sent `/base//x` to the backend, the empty-segment
  shape the gateway refuses from clients. The base path and the forwarded path
  are now joined with exactly one `/`, so the backend receives `/base/x`. A
  fully stripped request still forwards `/base/` as written. See
  [docs/routing.md](docs/routing.md#joining-backend_path-and-the-forwarded-path).
  Upgrade notes for a proxy whose `backend_path` or target `path` ends in
  `/`, if your backend answers `/base//x` and `/base/x` differently:
  `ai_semantic_cache` keys do not include the backend path, so Redis entries
  answered by `/base//x` before the upgrade can be served for the same
  request until `ttl_seconds` expires, and while old and upgraded gateways
  share a Redis prefix they serve each other's entries. To start clean,
  rotate only the `ai_semantic_cache` `redis_key_prefix` to an unused value.
  If the upgraded gateways have their own configuration, set it on them as
  part of the upgrade. If every gateway reads the same configuration (a
  control plane, or database mode), rotate it after the last old gateway has
  drained: an old gateway that receives the new prefix writes old-path
  entries under it, and each store restarts an entry's TTL. If cross-version
  hits are unacceptable during that overlap, switch the affected caches to
  `sync_mode: local` before mixing versions and back to Redis, on the new
  prefix, once the old gateways have drained. Redis-backed
  `request_deduplication` records still replay an operation completed before
  the upgrade for a retry with the same idempotency key
  (`X-Idempotent-Replayed: true`); that is the intended protection, and a new
  key reaches `/base/x`. Do not rotate the `request_deduplication` prefix for
  this upgrade: a retry of an operation that already completed would then
  run again. When a route-sensitive plugin has authorized the
  first target's path and a non-empty path is forwarded, a retry to a target
  whose `path` differs only by a trailing slash (`/pkg.Service` and
  `/pkg.Service/`) now assembles the same path and is no longer refused; on
  an exact listen-path match the two bases stay distinct and the retry is
  still refused.

- **A refused data plane logs why** (#7575). When a CP answered a DP's
  ConfigSync connect or `Subscribe` with a gRPC status (other than the
  build-mismatch and capacity refusals, which have their own log lines), the
  DP logged `code: <redacted scalar>, message: <redacted scalar>` or a garbled
  fragment: tonic's status text quotes the code's description, which
  diagnostic redaction withheld. The DP now logs
  `code: <gRPC code name>, reason: <reason>`, where the reason is the CP's
  message when the DP recognises it as one of the CP's fixed, value-free
  refusals (for example
  `Invalid token: authentication failed`), a fixed sentence for refusals that
  name values (an unserved namespace, a non-matching `ns` claim), and
  otherwise a class summary with the CP's message withheld. A run with no mode now reports `FERRUM_MODE is not set` instead of
  `Invalid FERRUM_MODE <redacted scalar>`, matching the README troubleshooting
  table. The CP namespace-tenancy guide now says the startup log prints the
  scope's shape and count, not the namespace names.

- **Admin allowlist guidance no longer leaves Docker containers unhealthy**
  (#7576). README and `docs/docker.md` told Docker users to expose admin with
  `FERRUM_ADMIN_BIND_ADDRESS=0.0.0.0` and `FERRUM_ADMIN_ALLOWED_CIDRS` but did
  not say the allowlist also filters loopback, where the image `HEALTHCHECK`
  (`ferrum-edge health`) connects from, so following them left the container
  `unhealthy`. The docs now say to include `127.0.0.1/32` (or `::1/128` for a
  `::` bind), and, for a wildcard bind, startup logs a warning when the
  allowlist does not admit the loopback address a local `ferrum-edge health`
  connects from and that admin listener is served. The
  `database`/`cp` refusal for a catch-all allowlist (`0.0.0.0/0`, `::/0`, or a
  union covering a family) now says the allowlist covers an entire address
  family instead of claiming none was set.

- **HTTP/3 to HTTP/1.1 and HTTP/2 backends send the target's full authority as
  `Host`** (#7566). A request that arrived over HTTP/3 and was bridged to a
  plain HTTP/1.1 or HTTP/2 backend sent `Host` without the port (for example
  `127.0.0.1` for a backend at `127.0.0.1:19101`), while HTTP/1.1 and HTTP/2
  frontends sent `127.0.0.1:19101`. The bridge now sends the selected target's
  host and port with the scheme's default port omitted, as
  [docs/routing.md](docs/routing.md#outbound-host-header) documents for every
  backend transport. A request that keeps its `Host` under
  `preserve_host_header: true` is unchanged. When a request transform removes
  `Host`, the bridge now sends the selected target's authority as `Host`.
  Before, the HTTP/1.1 client derived `Host` from the dial URL (the SNI server
  name when a backend TLS SNI override rewrote it), and an HTTP/2 backend got
  no `Host` field, only `:authority` from the dial URL. An HTTP/2 backend now
  receives a `Host` field in that case too, naming the selected target's
  normalized host and port. A backend
  TLS SNI override always dials over HTTP/1.1 on this bridge, so only the
  HTTP/1.1 `Host` value changes with it.

## [1.0.1] - 2026-12-04

1.0.1 is the `v1.0.1` release of Ferrum Edge, prepared to publish the first 1.0
binary and container artifacts. The immutable `v1.0.0` tag (`300d8d064e`) did
not publish GitHub Release binaries or container images because all three
release workflow attempts timed out on `macos-26-arm64` runners. Relative to
`v1.0.0`, this patch release carries no configuration, Admin API, database
schema, or data-plane behavior changes; the binary version string bumps from
`1.0.0` to `1.0.1` and the ConfigSync build identity bumps from
`1.0.0+configsync.r10` to `1.0.1+configsync.r10`, so mixed `1.0.0`/`1.0.1`
CP/DP peers refuse to sync and must upgrade together.

### Changed

- **Release CI producer (#7563)**: Keep `[profile.release]` `lto = "fat"`
  intact, move macOS release builds to `macos-15`, pass `--bin ferrum-edge` on
  macOS and Windows (skipping concurrent fat-LTO of the discarded Linux-only
  `ferrum-cni` binary), drop the never-persisted `setup-sccache` wrapper from
  `build-release-binaries`, and raise the `build-release-binaries` job timeout
  to `320` minutes with `300` minutes on the macOS/Windows compile step
  (keeping the Linux x86_64 GNU sysroot compile step at `165` minutes).

## [1.0.0] - 2026-12-02

1.0.0 is the first stable release of Ferrum Edge. It follows published 0.9.21
directly. From this release onward the
[support policy](docs/support_policy.md) applies:

- **Semantic versioning** over the declared public surface: `FERRUM_*`
  environment variables and `ferrum.conf` keys, the file-mode and backup
  document formats, the Admin API in `openapi.yaml`, the built-in plugin
  configuration schemas, the transaction log schema, the Prometheus metric
  contract, the CLI, the Helm chart values and the vocabularies published as
  `contracts-edge-<version>`. Features labelled Beta or Experimental are
  outside the GA promises, as the policy's maturity levels describe.
- **Only the newest release is supported.** Every fix, security fixes of every
  severity included, ships in the next patch or minor release cut from `main`;
  there are no backports. `0.x` releases are unsupported once the first `1.0`
  release (`v1.0.1`) is published.
- **Deprecation before removal.** A removed setting, field or endpoint is
  deprecated for at least one minor release and 90 days and removed only in a
  major release.
- **Frozen schema, forward-only migrations.** The core SQL baseline `V001` is
  frozen, and its identity is now derived from the DDL it executes. Later
  schema changes ship as forward migrations (`V002`+), and MongoDB records a
  versioned, forward-only index plan.

Configuration was closed before the freeze. Unknown keys are refused in the
nested objects of proxies, upstreams, native mesh resources and the remaining
open Admin API request bodies instead of being silently dropped, and settings that were
accepted but never applied are removed: `FERRUM_TLS_OFFLOAD_THREADS`,
`FERRUM_UDP_GRO_ENABLED`, and the passive-health `gateway_error_codes` and
`split_external_local_origin_errors` fields. The release also fixes database
outage detection and SQL and MongoDB store defects, aligns the Admin API with
`openapi.yaml`, speeds up `key_auth`, the built-in plugins and TCP and
WebSocket tunnel relays, and replaces the unmaintained `chrono` crate with
Ferrum's own timestamp layer (custom plugins that use `chrono` now depend on it
themselves).

Upgrading from 0.9.21 is a one-time step. Every PostgreSQL, MySQL, SQLite and
MongoDB database created by a 0.9.x release is rebuilt from a validated logical
backup, and the
[ConfigSync protocol revision is now 10](docs/upgrade_guide.md#configsync-revision-10-and-the-cp-first-upgrade-7520-7524-7499-7500-7501)
(`1.0.0+configsync.r10`), so the control plane and its data planes are upgraded
together, control plane first. Read
[Upgrading to 1.0.0](docs/upgrade_guide.md#upgrading-to-100) before updating
gateways, control planes, mesh data planes, charts or contract consumers.

### Security
- **The `chrono` advisory exception (RUSTSEC-2026-0543, unmaintained, no
  known vulnerability) is removed: `chrono` is no longer a dependency of
  Ferrum Edge** (issue #7419, Phases 2-21 complete). Every timestamp in
  `src/`, `custom_plugins/` and the tests uses `time_compat`. The parity tests
  now compare against chrono 0.4.45 outputs recorded in
  `tests/fixtures/time_compat/`, and `chrono` and sqlx's `chrono` feature are
  gone from `[dev-dependencies]`, so nothing compiles `chrono` and cargo-deny
  no longer reports it. The root `Cargo.lock` still records a `chrono` 0.4.45
  entry that is never compiled: `serde_with` 3.21.0's `std` / `alloc` features
  carry weak `chrono_0_4?/...` references, which Cargo's resolver always locks
  (rust-lang/cargo#10801), even though `serde_with`'s `chrono_0_4` feature is
  off. Those features are enabled by the test-only `testcontainers` and the
  Google Cloud crates behind the optional `secrets-gcp` feature. Because
  cargo-audit reads `Cargo.lock`, the informational cargo-audit step of the
  weekly `dependency-audit` workflow (`|| true`, not blocking) still lists
  RUSTSEC-2026-0543. See the dependency-policy register.
- **Three other advisory exceptions were re-reviewed on 2026-11-27 and
  re-affirmed until 2027-03-31** (#7520): RUSTSEC-2024-0436 (`paste`),
  RUSTSEC-2024-0449 (`unsafe-libyaml`) and RUSTSEC-2026-0440
  (`astral-tokio-tar`, a test-only dependency). All three are informational
  "unmaintained" advisories with no patched release and no released parent
  without them. The `unsafe-libyaml` exception now also describes opt-in
  external `$ref` fetching for API specs as an input path.
- **`kube` is updated to 5.2.0** (`kube-client`, `kube-core`, `kube-derive`,
  `kube-runtime`; from 5.1.0, and from 5.0.0 in `fuzz/`) in the root, `fuzz/`
  and `tests/performance/mesh/` lockfiles for RUSTSEC-2026-0600 (#7498). The
  advisory affects kube's `openssl-tls` connector, which trusted OpenSSL's
  default CA store in addition to the configured cluster CA. Ferrum builds kube
  with `rustls-tls` only, so the affected connector was never compiled in; the
  update keeps the dependency audit clean.
- **`url` is updated from 2.5.8 to 2.5.9** (with `form_urlencoded` 1.2.2 ->
  1.2.3) in the root, `fuzz/`, and `tests/performance/mesh/` lockfiles to fix
  RUSTSEC-2026-0592 (`Url::origin()` stack overflow on nested `blob:` URLs)
  (#7479).

### Removed
- **BREAKING:** `FERRUM_TLS_OFFLOAD_THREADS` and the unwired TLS handshake
  offload runtime are removed (#7520). The variable was reserved and any
  nonzero value already failed startup. A `ferrum.conf` that still sets the key
  now fails with `Unknown ferrum.conf key`; set in the process environment, it
  is ignored like any other unknown variable.
- **BREAKING:** `FERRUM_UDP_GRO_ENABLED` is removed (#7524). It was documented
  as reserved and was a no-op for every value: frontend UDP sockets never
  enabled `UDP_GRO`. A `ferrum.conf` that still sets it now fails with
  `Unknown ferrum.conf key`.
- **BREAKING:** the passive-health fields
  `health_checks.passive.gateway_error_codes` and
  `split_external_local_origin_errors` are removed from the native config
  schema and `openapi.yaml` (#7520). They were accepted and persisted but never
  applied. Passive health keeps one failure bucket for HTTP status failures and
  connection errors, exactly as before.

### Changed
- **Dependencies: `rdkafka` 0.40.0 (`librdkafka` 2.16.0)** (#7559). Updates the
  `kafka_logging` client and removes the fuzz-only `curl-static` workaround
  (fixed upstream in `librdkafka` 2.15.0). Note that `librdkafka` 2.15.1+
  verifies bracketed or scoped IPv6 broker addresses against certificate IP
  subject alternative names (SANs); operators using IPv6 Kafka broker literals
  with TLS verification enabled should ensure broker certificates include a
  matching IP SAN before upgrading.
- **BREAKING (database):** the core SQL baseline `V001` is frozen for 1.0.0,
  and schema changes from 1.0.0 onward ship as forward migrations (`V002`+)
  (#7523). `V001`'s recorded checksum is now derived from the canonical DDL it
  executes instead of Rust source text, so code refactors no longer change it;
  the committed `V001_BASELINE_CHECKSUM` and a golden test pin it. A database
  created by a 0.9.x release records a different `V001` identity and is
  refused with a `checksum_mismatch` integrity error. Upgrade it once by
  backup, fresh 1.0.0 database, and restore. An older binary refuses a
  database that a newer release migrated (`kind=unknown_applied_version`).
- **MongoDB applies a versioned, forward-only index plan** (#7523). `migrate
  up` and startup record the plan version in `_ferrum_migrations`
  (`_id: "core_index_plan"`), refuse a database recorded by a newer plan
  (including an unfinished upgrade), and drop an old index only when a later
  plan version retires it by name. `migrate status` reports the recorded and
  binary plan versions. A database with no record, including one created by a
  0.9.x release, is read as plan version 0 and is not refused;
  rebuild-and-restore is still the only supported upgrade path for a 0.9.x
  MongoDB database, because 1.0.0 rejects stored documents that carry removed or
  unknown keys and no in-place conversion exists.
- **BREAKING:** unknown keys are rejected in every nested object of the
  configuration schema (#7520, #7524). This covers nested proxy and upstream
  objects (`health_checks` and its `active` / `passive` blocks, `targets[]`,
  `service_discovery` and its provider objects, `subsets[]` and their
  `traffic_policy`, `port_overrides`, `locality_lb_setting`,
  `hash_on_cookie_config`, `circuit_breaker`, `retry` and its `backoff` variant
  body, `plugins[]`), every native mesh resource object (including the
  `Workload` and `MeshService` inventory, which used to tolerate unknown
  members, and the gateway trust-bundle objects that reuse them), and the
  managed TLS, ACME, namespace and mesh egress-scope test Admin API request
  bodies. Those request bodies must also be JSON objects: a positional array is
  refused. In 0.9.21 these objects silently dropped unknown keys (top-level
  resources, stream match criteria, plugin triggers and the mesh policy
  objects already refused them), so a typo such as `health_checks.pasive`
  built a resource with that policy missing.
  The Admin API, `/batch`, `POST /restore`, API-spec `x-ferrum-proxy` /
  `x-ferrum-upstream`, file mode, `ferrum-edge validate`, mesh documents and
  the MeshConfig ConfigMap, database and MongoDB loads and CP-to-DP sync
  refuse such a key and name it. One exception: a MongoDB read of a stored
  proxy projects each embedded `plugins[]` association onto its declared
  members (`plugin_config_id`) before the strict decode, because deployment
  mutations keep opaque association metadata in the store; such stored
  metadata does not block a load, while the same member is still refused on
  every write path. `openapi.yaml` marks every such schema
  `additionalProperties: false`, including `Proxy`, `Upstream` and
  `PluginConfigBase`, which were already strict at runtime. Free-form maps
  (`labels`, plugin `config`, consumer `credentials`) stay open; built-in
  plugin configs already rejected unknown keys.
- **BREAKING:** ConfigSync protocol revision 10 (`<version>+configsync.r10`)
  (#7520, #7524, #7499, #7500). Revision 7 removed the two passive-health fields
  and closed the passive object; revision 8 closes the other nested proxy,
  upstream and mesh objects; revision 9 adds cross-namespace VirtualService
  destination metadata; revision 10 adds ServiceWaypoint route projection
  metadata. A 0.9.21 peer (`0.9.21+configsync.r6`) or any peer on an earlier
  revision is refused at `Subscribe`, so the control plane and its data planes
  must be upgraded together.
- **BREAKING:** JSON documents with a repeated object member name are refused
  by file-mode JSON config loading, the offline config backup loader
  (`FERRUM_DB_CONFIG_BACKUP_PATH`) and config migration
  (`FERRUM_MIGRATE_ACTION=config`) (#7487). They match YAML's existing
  duplicate-key refusal instead of keeping the last value.
- **Mesh / Istio:** Sidecar, NodeWaypoint, and ServiceWaypoint data planes now serve
  cross-namespace Istio `VirtualService` `http[]` destinations (direct,
  dispatch-rule, and weighted-split legs, with or without a DestinationRule)
  when authorized by a matching Gateway API `ReferenceGrant` in the target
  Service's namespace (#7499). Unauthorized cross-namespace destinations fail
  closed: admission rejects the entire mesh-bound `VirtualService` (including
  any gateway routes on a dual-bound object) before route translation with
  `FerrumAccepted=False` / `RefNotPermitted`; during data-plane slice
  materialization, any carried route naming a cross-namespace Service
  destination (including a split leg) without route-specific authorization
  metadata is withheld, leaving plain Service routing where it already exists
  (and keeping any already-translated unconditional `404` with the refused
  split detached). Eligible
  authorized cross-namespace destinations are reported in `status.ferrum.translation.cross_namespace_destinations`, judged against
  the controller's cluster domain (`FERRUM_K8S_CLUSTER_DOMAIN`), so keep it
  equal to the data planes' `FERRUM_MESH_CLUSTER_DOMAIN`.
- **Istio DestinationRule `outlierDetection.splitExternalLocalOriginErrors:
  true` is reported as a deferred field** (#7520): a translate-time warning
  plus a tier-scoped `status.ferrum.translation.deferred_fields` entry. Ferrum
  keeps one shared 5xx and local-origin bucket, which matches Istio's `false`
  default, so `false` is not reported.
- **`FERRUM_WORKER_THREADS` also sizes the relay shard pool** (#7506). In
  serving modes, accepted TCP/TLS stream connections and upgraded HTTP/1.1
  WebSocket tunnels are handed to a pool of per-core single-threaded runtimes
  (`ferrum-relay-0..N-1`), sized from `FERRUM_WORKER_THREADS` or the host's
  parallelism and clamped to `1..=64`, so a serving process runs that many
  additional threads. The overload manager's event-loop probe measures the
  relay shards as well as the main runtime workers.
- **Admin API behaviour aligned with `openapi.yaml`** (#7491):
  - `/live`, `/health` and `/status` answer only `GET` and `HEAD`.
  - Role checks run before the `If-Match` / `?conditional=true` refusals on
    `DELETE` and bodyless `POST` routes, so a caller without the write role
    gets `403`, not `400`.
  - `confirm` and `confirm_api_spec_deletion` query flags fail closed when any
    repeated occurrence is not `true`, and query flags are parsed with full
    form-URL decoding.
  - `GET /metrics`, `GET /metrics/runtime` and backup serialization return
    `500` on a serialization failure instead of `200` with `{}`.
  - `POST /batch`'s pre-transaction `409` carries `"rollback": "not_needed"`,
    matching `BatchAtomicFailureResponse`.
  - `/api-specs` returns `503` for a transient database outage instead of
    `500` (#7484).
  - ACME order creation and renewal map an upstream CA or DNS failure to
    `502`.
  - Gateway trust-bundle IDs follow the shared resource-ID rules (at most 254
    bytes).
  - `openapi.yaml` status codes, schemas, headers and examples now match the
    handlers; see #7491 for the list. Contract consumers pick these up from
    the matching `contracts-edge` tag.
- **Raw `^` in request paths is now forwarded to backends as `%5E`.** `url`
  2.5.9 added `^` to the WHATWG path percent-encode set, and Ferrum's direct
  HTTP/1.1 origin-form request-target builder now matches `url` 2.5.9 so
  backends receive `%5E` for a literal `^` in the path on both the direct
  HTTP/1.1 pool and the `reqwest` dispatch path (a `^` in the query string
  remains literal) (#7479).
- **Timestamps no longer use `chrono`; two edge cases change** (issue #7419:
  #7512, #7513, #7514, #7516, #7517, #7527, #7529, #7530). Every timestamp
  parser accepts the same syntax chrono 0.4.45 did, and the rendered text, wire
  text and storage text of in-range, non-leap-second values are byte-identical.
  Two kinds of input behave differently:
  - A leap second (`:60`) is stored as the following second, and a
    leap-second Kubernetes `creationTimestamp` sorts as the following second.
  - An instant whose UTC year is outside -9999..=9999, which chrono accepted
    (for example `9999-12-31T23:59:59-00:01`, which is in year 10000 in UTC),
    takes each site's existing invalid-value path:
    - **Admin API filters:** `GET /admin/tls/events` `since`, the audit
      `start` / `end` filters and the API-spec `updated_since` filter reject it
      with their `400`.
    - **Plugins:** `response_caching` treats such an HTTP date header as
      unparseable, `transaction_debugger` refuses such a `capture_expires_at`,
      and `soap_ws_security` refuses a `9999-12-31T23:59:60Z` leap second as
      out of range.
    - **Config snapshots:** a config document (file, backup, ConfigSync
      snapshot) whose `loaded_at`, or a ConfigSync delta whose
      `poll_timestamp`, is out of range fails to decode; a ConfigSync envelope
      version out of range is refused as unparseable (fail closed); a mesh
      slice version out of range is treated like any unparseable slice version
      (the data plane stamps the slice with its wall clock).
    - **Stored records:** a stored `created_at`, `updated_at` or audit `ts`
      out of range takes the loader's existing undecodable-value path. SQL
      resource and audit rows log a warning and use the current time. MongoDB
      resource and audit documents, namespace and trust-bundle rows, and config
      or backup documents fail to decode, so an audit list that selects such a
      MongoDB row fails with `503`.
    - **Kubernetes:** a `metadata.creationTimestamp` out of range is treated
      like a missing one wherever resources are ordered by creation time
      (Gateway API route conflicts, ListenerSets, Gateway frontend TLS
      certificate precedence, BackendTLSPolicy, `BackendLBPolicy` /
      `XBackendTrafficPolicy` session persistence and UDP amplification
      policies).
  - **Messages:** apart from the out-of-range cases above, no Admin API status
    or envelope changes. The detail text after `invalid since timestamp: `
    (TLS events), after `Invalid audit start timestamp: ` /
    `Invalid audit end timestamp: `, and in a deserializer error for an
    invalid timestamp field (for example in `POST /batch` and `POST /restore`
    `400` bodies and config-load errors) now comes from Ferrum's timestamp
    parser instead of chrono's. The API-spec `updated_since` message is
    unchanged.
- Docs: the support, versioning and deprecation policy
  (`docs/support_policy.md`) is adopted for Ferrum Edge 1.0.0 onward (#7521).
  It also states the compatibility rules for CP/DP versions (identical build
  required), the custom-plugin Rust API (unstable), the gRPC surfaces, the
  ClickHouse charge schema, backup and config documents and the database
  schema, and defines the GA, Beta and Experimental maturity levels.
  `SECURITY.md` lists the supported 1.x releases.
- Docs: the new `docs/known_limitations.md` lists unsupported shapes with
  workarounds (#7521). ServiceWaypoint automatically terminates HTTP/1.1
  and HTTP/2 inside HBONE `:15008` tunnels for bound Service HTTP-family ports
  (#7501), applies VirtualService `http[]` routes (with
  `mesh_http_routes=sidecar_node_and_service_waypoint` status reporting and
  ReferenceGrant-authorized cross-namespace destinations), and keeps stream-
  family ports and unbound destinations on the L4 HBONE relay.
- **Mesh / Gateway API: GAMMA phase 2 data-plane routing** (#7538). Gateway
  API `HTTPRoute` and `GRPCRoute` rules with `Service` `parentRefs` (GEP-1294)
  are supported on Sidecar, NodeWaypoint, and bound ServiceWaypoint data planes.
  - On Sidecar and NodeWaypoint, native MeshSubscribe from a multi-namespace
    control plane projects producer routes to importing namespaces, subject to
    `Sidecar` egress visibility; xDS ADS remains namespace-local. A servable
    namespace-local consumer route takes precedence for its namespace and
    attached Service ports (producer rules still serve uncovered ports), and an
    exported VirtualService `http[]` route for the same Service takes
    precedence when it survives backend binding.
  - Bound ServiceWaypoints serve producer routes over HBONE `:15008`, including
    for IPv4 and IPv6 ClusterIP destinations. Consumer routes are never admitted
    onto a ServiceWaypoint. See the [mesh support matrix](docs/mesh_supported_matrix.md)
    for topology-specific scope and maturity.
- **CI: `Mesh E2E ServiceWaypoint Live` is release-blocking** (#7503). The kind
  suite requires ServiceWaypoint L7 termination on every relevant run (an
  absent L7 build fails instead of skipping) and covers bound-Service
  projection, a 90/10 weighted split, header dispatch, host pinning,
  per-branch authorization, ReferenceGrant admission and withdrawal for a
  cross-namespace VirtualService destination, and GAMMA `HTTPRoute`
  Service-parent dispatch. It is the tenth check in
  `.github/required-publication-checks.json`, and its relevance, live and
  aggregate jobs are frozen by the trusted Cross build policy.

### Fixed
- **Outbound `X-Forwarded-For` follows the resolved client IP** (#7547).
  When a trusted proxy sends a non-UTF-8 or malformed `X-Forwarded-For`,
  `X-Real-IP` or `Forwarded` value, or a rejected `FERRUM_REAL_IP_HEADER`,
  the headers Ferrum forwarded could disagree with the client IP it resolved.
  - When the resolved client IP is the direct peer, outbound
    `X-Forwarded-For` contains only that peer. When a trusted peer forwards a
    different client IP and a right-to-left walk of the chain does not
    reproduce it, Ferrum ensures the chain ends with `client_ip, peer_ip`.
  - If any field line is not UTF-8, Ferrum drops all inbound lines for that
    `X-Real-IP` or `Forwarded` header, rather than only the invalid line.
  - Backend-equivalent aliases of a configured `FERRUM_REAL_IP_HEADER` are
    always stripped. Ferrum also strips the exact name from backend, mirror
    and load-testing requests when the peer is untrusted or the assertion
    is rejected; valid assertions from trusted peers are not unconditionally
    stripped. Configured names are not forwarded in request trailers.
- **Database outage detection and failover recovery** (#7484).
  - A control plane whose every namespace failed to load reported a
    successful full reload and marked the database available, so it skipped
    failover reconnect and the config-source-unavailable signal. It now
    treats that as an outage, while a partial failure still keeps each failed
    namespace's last known good config.
  - `database` and `cp` modes route every full-reload connectivity failure
    through failover reconnect, including the offline-backup bootstrap,
    forced full reloads and rejected-delta escalation.
  - `GET /config/apply-status` no longer reports `unverifiable` when an admin
    write commits on a newer topology epoch before the poll loop observes it,
    and a stale sequence from a replaced topology no longer triggers spurious
    poll nudges after failover.
- **SQL store** (#7485).
  - PostgreSQL `proxies.udp_max_response_amplification_factor` (`REAL`) was
    decoded as absent; it is now read, and a value that cannot be decoded
    fails closed.
  - Incremental config loads read the change log and every changed resource
    in one `REPEATABLE READ` snapshot, so a concurrent delete or update can no
    longer produce a proxy with stripped plugin associations.
  - HTTP route uniqueness in database mode is scoped by `listen_port`, as in
    file mode and runtime validation, so the same `listen_path` on two
    different listen ports is no longer refused with `409`. On MySQL,
    `proxies.listen_path` and `_ferrum_plugin_migrations.plugin_name` use the
    binary `utf8mb4_0900_bin` collation, so paths that differ only in case or
    trailing spaces are distinct.
  - Deleting a gateway trust bundle takes the config-change lock first, like
    create, update, restore and rename, which removes an AB-BA deadlock.
  - MySQL lease renewals in the same millisecond verify ownership instead of
    reading `rows_affected() == 0` as a lost lease.
  - Plugin associations are de-duplicated per namespace, config-change
    compaction keeps its retention per namespace, a deterministic row-decode
    error no longer tears down a healthy read-replica pool, and the consumer
    credential index covers `(namespace, consumer_id)`.
- **MongoDB store** (#7486, #7490).
  - Full consumer loads sort on the `{namespace, _id}` index instead of an
    unindexed field, which avoided MongoDB's 100 MiB in-memory sort limit. Key
    and mTLS-identity uniqueness checks and the latest-sequence lookup now use
    their indexes, and new indexes cover `consumer_identity_index` by consumer
    and `api_specs` by ID.
  - Transient transaction errors keep their retry labels through internal
    error conversion, and a retried API-spec restore no longer appends
    duplicate change-log rows.
  - API-spec submit/replace, `batch_create_proxies` and atomic batch writes
    take the route-bucket locks and apply route uniqueness and upstream
    reference guards in their transaction. Orphan-upstream cleanup is scoped
    by namespace and skips API-spec-owned upstreams. A lost compare-and-swap
    on a trust-bundle update aborts instead of committing a change-log row.
    Large consumer-identity and namespace deletes are chunked under the BSON
    document limit.
  - Change-log compaction is computed per namespace, and a compaction failure
    no longer rolls back the committed write. Replica-set incremental loads
    read in one snapshot transaction.
- **Declarative config and reload** (#7487).
  - A file that is deleted and recreated non-atomically while it is read is
    retried as unstable instead of failing as not found.
  - The offline backup loader strips the `conditional` envelope field that
    `GET /backup?conditional=true` emits, and config migration accepts an
    integer `version` (`version: 1`) like the file loader. Migrated files are
    written atomically and keep their permissions.
  - A reload that changes an HTTP proxy or upstream without changing its
    `updated_at` now reconciles target health, DNS warmup, backend
    capabilities, stream listeners, service discovery and active health
    checks.
  - Combined deltas no longer leave a dangling plugin association on a
    modified proxy, and HMAC credential ownership on reload follows the same
    `(namespace, id)` order as full database loads.
  - `ferrum.conf` parsing strips a leading UTF-8 byte order mark and reads
    `KEY = # comment` as an empty value. The Unix `SIGHUP` reload loop exits
    cleanly instead of spinning when its signal stream closes.
- **Admin API** (#7491).
  - `PUT` on proxies, upstreams, plugin configs, consumers and gateway trust
    bundles keeps the resource's original `created_at`.
  - Failed restores and failed atomic deletes are audited as `failure` (or
    `unknown_outcome`) instead of `success`.
  - `PUT /api-specs/{id}` accepts generated `openapi_validator` /
    `mcp_gateway` specs nested 33 to 64 levels deep instead of failing with
    `500`, and an integer overflow in the capped gzip decoder is fixed.
  - Typed managed-TLS and ACME `PUT` / `DELETE` are atomic against concurrent
    changes. Control-plane and node-agent TLS delete guards and
    `/admin/tls/inventory` see environment-configured TLS sources. Gateway SVID
    rotation returns `404` when no gateway SVID is configured.
  - `GET /admin/tls/acme/accounts` and the TLS inventory no longer block async
    workers.
- The release workflow's SQLite volume smoke (`scripts/smoke_sqlite_volume.sh`) now
  resolves the container's configured `Config.User` (including distroless `nonroot`'s
  bare numeric `65532`) against `/etc/passwd` and `/etc/group` inside the image rather
  than assuming a bare UID or username's primary group, verifies that `/data` (with
  no setgid bit) and the created `/data/ferrum.db` are owned by `65532:65532` across
  migration and restart, and is exercised on pull requests against the published
  image via `.github/workflows/sqlite-volume-smoke.yml` (#7475, #7478).

### Performance
- **`key_auth` and the direct HTTP/1.1 streaming path** (#7471). An
  authenticated request no longer spawns three extra tasks (upload pump,
  response watchdog, deferred transaction logger), authenticated responses
  keep their exact `Content-Length` so headers and body coalesce into one
  write, header-only `key_auth` skips the request-header map copy, and
  response headers are sanitized in place. On the comparison benchmark
  `key_auth` throughput rose by about half, to within a few percent of plain
  HTTP.
- **Built-in plugin hot paths** (#7474). Among built-in plugins only the six
  authorizing ones run the authorize phase, the per-proxy plugin lookup does
  one map lookup instead of five, eleven more audited built-ins take the
  request-header passthrough, and plugins with hooks that do nothing are skipped. Many plugins drop
  per-request allocations, syscalls and lock contention, including
  `compression` (small payloads compress inline), `rate_limiting`,
  `response_caching`, `cors`, `waf`, `prometheus_metrics` and the AI request
  guards. Custom plugins keep the conservative path.
- **TCP/TLS and WebSocket tunnel relays run on per-core relay shards**
  (#7506), so persistent byte relays no longer contend on the main runtime's
  scheduler. On 4-vCPU benchmark runners this lifted 10 KB `tcp-tls` and `wss`
  throughput past Envoy; 70 KB and 500 KB `tcp-tls` transfers trade a few
  percent against the previous build.
- **Admin API hot paths** (#7491). JWT verification keys and validation are
  cached, `/metrics` verifies the token once, drift hashing streams into
  SHA-256, and API-spec format conversion and gzip run off the async workers.
