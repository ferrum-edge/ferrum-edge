# Safe Upgrade Guide

> **Upgrading from a 0.x release rebuilds the database.** Releases before 1.0.0
> folded core schema changes into the editable `V001` baseline, and 1.0.0
> records a new, frozen `V001` identity, so a 1.0.0 binary refuses every
> PostgreSQL, MySQL or SQLite database created by a 0.x release
> ([migration history integrity](migrations.md#migration-history-integrity)).
> A 0.x MongoDB database is rebuilt the same way. There is no in-place path
> from 0.x: populate a **fresh database** from a namespace-complete logical
> export, and keep the **old database intact** as rollback (roll back to the
> old binary on the old database, never to an older binary on the new
> database). See
> [Build-Out database upgrade](#build-out-database-upgrade-postgresql-mysql-sqlite-mongodb)
> and [migrations.md → Build-Out Schema Policy](migrations.md#build-out-schema-policy).
> From 1.0.0 onward the core schema is frozen and later schema changes ship as
> forward-only migrations ([support policy](support_policy.md#database-schema),
> [migrations.md](migrations.md#schema-compatibility-policy)). An older binary
> refuses a database that a newer release migrated, so take a backup before
> every upgrade: rolling back across a migration means restoring that backup.

This guide describes how to upgrade Ferrum Edge without losing configuration
and with a clear rollback path. A full `GET /backup` export carries the resources
of one namespace and, if the namespace is registered, its description. A restore
into the same namespace writes both back. An export without the
`namespace_registry` section has no description: every 0.x export, and exports that
are filtered or served from the cache. Record and recreate the namespace separately
then, and also when you restore into a namespace of another name
([details](admin_backup_restore.md#the-namespace-registry-row-is-part-of-a-full-backup)).
Writes must be frozen from the final export through cutover. The approach varies by operating mode, but the core
principle is the same: **export logical configuration, validate the new binary
against a fresh datastore (or config copy) on non-production ports, then cut
over production traffic.** File mode has no database; its config format is
`version: "1"` with no shipped config transforms, so breaking field changes are
applied by editing the file (see [File Mode](#file-mode-ferrum_modefile)).

Per-release sections below are written when a release is cut. Changes already
on `main` but not yet released, including breaking ones, are listed under
`[Unreleased]` in [CHANGELOG.md](../CHANGELOG.md); review that section before
deploying a build from `main`.

## Unreleased changes

These changes are on `main` and move into the section of the next minor release.

### Restore refuses overlapping hosts on one path (#8503)

**Breaking.** `POST /restore` answers `400` when two proxies of the payload share a `listen_path` and
`listen_port` and one has a wildcard host that covers an exact host of the other, such as
`*.example.com` and `api.example.com`. Nothing is deleted. Before, PostgreSQL, MySQL, SQLite and
MongoDB replica sets cleared the namespace, refused the import and rolled back. Only a standalone
MongoDB stored such a payload.

**You are affected if** you restore a backup of a file-mode gateway, which can serve such a pair, or
one from a standalone MongoDB. Running gateways and stored configurations do not change.

**To find out whether a backup has such pairs,** run this with the environment of the gateway that you
restore on (`-m cp` for a control plane):

```bash
ferrum-edge validate -m database --backup backup.json
```

It reports `Overlapping host+listen_path` for each pair, but it withholds the path and the proxy IDs.
This lists the proxies that share a `listen_path` and `listen_port`, with their hosts:

```bash
jq -c '[.proxies[] | select(.listen_path)] | group_by([.listen_path, .listen_port])[]
  | select(length > 1) | map({id, listen_path, listen_port, hosts})' backup.json
```

Look for a wildcard host that covers a host of another proxy in the same line. Give one of the two
another `listen_path` or `listen_port`, or put the hosts of both into one proxy.

### Plugin configs with a log schema are checked like all others (#6539)

**Breaking.** The Admin API refuses three kinds of plugin config that it stored before.

- A disabled `kafka_logging` config with a `schema_ref` and a `producer_config` key that needs
  [`FERRUM_KAFKA_ALLOW_NATIVE_CONFIG=true`](plugins.md#kafka_logging), such as `plugin.library.paths`. `POST /restore`
  refused it before too.
- With `FERRUM_FIPS_MODE=enforce`, an enabled config that breaks a [FIPS rule](fips.md#what-fips-mode-enforces) and has a
  `schema_ref` or comes from an API spec.
- Only `POST /restore` stored these: enabled configs with a log schema whose `trigger` regular expressions take the
  namespace over its [limit of 128 MiB](plugins.md#regular-expression-budgets).

The gateways already refused to load a configuration with one of the first two, so nothing changes for a gateway that
runs. The limit is different. `POST /restore` adds up the regular expressions of routes and triggers, as the other writes
do, but a gateway counts triggers separately from routes. A namespace near the limit can therefore run today, and the
restore of its backup can be refused. Check such a backup with the command below before you need it.

`POST` and `PUT /plugins/config`, `POST /batch` and `POST /restore` answer `400`, and a write of an API spec answers
`422`. Nothing is stored.

**You are affected if** a tool writes such a config, or a backup contains one.

**To find out whether a backup has such configs,** run this with the environment of the gateway that you restore on
(`-m cp` for a control plane):

```bash
ferrum-edge validate -m database --backup backup.json
```

It reports the rule for each one, but it withholds the ID of the plugin config and the Kafka key. This lists the plugin
configs that the first two points can mean:

```bash
jq -c '.plugin_configs[] | select(.api_spec_id or (.config | type == "object" and has("schema_ref")))
  | {id, plugin_name, enabled, api_spec_id, kafka_keys: [.config | objects.producer_config | objects | keys[]]}' backup.json
```

Remove the key, change the setting or make the regular expressions smaller. If you need the Kafka key, set
`FERRUM_KAFKA_ALLOW_NATIVE_CONFIG=true` on every node. The FIPS rules and the limit do not apply to a disabled plugin
config.

## Upgrading to 1.7.0

1.7.0 is a minor release on the 1.x line. The frozen `V001` core database schema
is unchanged and 1.7.0 adds no forward migrations, so a 1.6.0 database is used as
is. ConfigSync revision `12` is unchanged; the build identity is now
`1.7.0+configsync.r12`. The matching `contracts-edge-1.7.0` release is cut from
the verified `v1.7.0` release commit after the Edge release is published; move
downstream contract pins when each consumer adopts 1.7.0.

**1.7.0 changes only AI plugins.** They read more of a request and an answer, so
your rules can match text that 1.6.0 let through without a check. If you use none
of `ai_response_guard`, `ai_semantic_firewall`, `ai_prompt_shield`,
`ai_request_guard`, `ai_semantic_cache` and `ai_tool_governor`, no change below
needs an action.

**1.7.0 fixes a security problem.** Up to 1.6.0, one AI request can use up the memory of
the gateway on a route with `ai_semantic_firewall` or `ai_semantic_cache`
([GHSA-7qw3-mh9h-85g8](https://github.com/ferrum-edge/ferrum-edge/security/advisories/GHSA-7qw3-mh9h-85g8)).
Upgrade if you use one of them. A rollback to 1.6.0 brings the problem back.

There are no new `FERRUM_*` settings, and their defaults are unchanged. The default
list `extraction.response_json_paths` of `ai_semantic_firewall` has one path more,
`$.candidates[*].groundingMetadata`.

- **Before you upgrade:** Go through the table below. `ferrum-edge validate` cannot
  see these changes, because they concern the text of requests and answers. Try your
  rules in a test environment as the linked sections describe, and check that the
  embedding provider of `ai_semantic_firewall` may receive the additional text.
- **Upgrading from 1.6.0:** In-place binary/image replacement on the same database.
  Rebuild and test custom plugins against 1.7.0. Upgrade every CP first, then every
  DP immediately afterwards, in one maintenance window
  ([support policy](support_policy.md#control-plane--data-plane-version-skew),
  [Upgrade Order](#upgrade-order)). CP/DP require an exact ConfigSync build identity
  match (`1.7.0+configsync.r12`): an upgraded CP refuses a 1.6.0 DP, which keeps
  serving its last applied configuration while it has no authoritative CP (bounded by
  `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` and `FERRUM_DP_CONFIG_STALE_ACTION`; see
  [Bounded last-known-good configuration age](cp_dp_mode.md#bounded-last-known-good-configuration-age)),
  so replace the DPs right after the CPs, behind a load balancer that honours
  readiness. Native mesh data planes are upgraded in the same order: `MeshSubscribe`
  refuses a peer on another major.minor version, so a 1.6.0 mesh data plane does not
  accept a 1.7.0 control plane's slices (it keeps serving its last accepted slice)
  until it is upgraded too. Recreate the pods with injected sidecars.
- **Upgrading from 1.5.0 or earlier:** 1.6.0 refuses more settings than 1.5.0. Read
  [Upgrading to 1.6.0](#upgrading-to-160) first, also for the notes that it names for
  older releases, and follow its steps with the 1.7.0 artifacts. From 1.4.0 or
  earlier, back up the database: the first 1.7.0 gateway also applies the migration
  of 1.5.0.
- **Rolling back to 1.6.0:** The database needs no change. Roll back every CP and DP
  together. 1.6.0 refuses the path `$.candidates[*].groundingMetadata`: if you added it
  to a list of `extraction.response_json_paths`, remove it before you roll back. Keep at
  least one path that 1.6.0 knows in the list, or remove the setting to use the defaults:
  1.6.0 refuses an empty list while response rules are active.

### At a glance: 1.7.0

Each row names one change that can need an action. The rows have a section below; the
other changes are described in the [changelog](../CHANGELOG.md#170---2026-12-31).

| Change | You are affected if |
|---|---|
| [AI plugins read citations and the tool parts of Gemini](#ai-plugins-read-citations-and-the-tool-parts-of-gemini) **Breaking.** | a rule matches text that an Anthropic answer cites, or that a tool of Google was given or returned |
| [AI plugins read the sources of Bedrock and Gemini answers](#ai-plugins-read-the-sources-of-bedrock-and-gemini-answers) **Breaking.** | your routes use citations of Bedrock, or Gemini with search or other sources |
| [AI plugins read what an earlier answer cites](#ai-plugins-read-what-an-earlier-answer-cites) **Breaking.** | clients send earlier answers with citations or Gemini tool results back in a conversation |
| [`ai_tool_governor` governs custom tool calls of the Responses API](#ai_tool_governor-governs-custom-tool-calls-of-the-responses-api) **Breaking.** | clients define tools with `"type": "custom"` |
| [`ai_tool_governor` refuses input after the end of a streamed call](#ai_tool_governor-refuses-input-after-the-end-of-a-streamed-call) **Breaking.** | a proxy or a compatible server of yours sends events in another order than the API |

### AI plugins read citations and the tool parts of Gemini

**Breaking.** In a buffered answer, `ai_response_guard` and `ai_semantic_firewall` also read:

| Provider | Now read |
|---|---|
| Anthropic | `cited_text`, `document_title`, `title` and `source` of each entry in the `citations[]` of a text block |
| Gemini | `functionResponse.response`, `toolCall.args` and `toolResponse.response` of each part |

A match there has the same effect as one in other text.

**You are affected if** a rule matches text that an answer quotes from a source, or text that a
tool of Google was given or returned. `ferrum-edge validate` cannot see this.

`ai_semantic_firewall` sends this text to its embedding provider like any other text, also in
`mode: dry_run`. Before you upgrade, check that the provider may receive passages from cited sources
and the inputs and results of Gemini tools. Each different citation text also counts as one text, and
more than 1024 texts in one answer make it uninspectable, as before.

An Anthropic event stream whose text block starts with citations is now uninspectable, as a stream
with `citations_delta` events already was. `on_error` in `ai_semantic_firewall` and `action` in
`ai_response_guard` decide what happens to it.

**Operator action:** none if your rules should apply to this text. To see first what they match,
use `action: warn` in `ai_response_guard` and `mode: dry_run` in `ai_semantic_firewall`. The
instance then refuses and redacts no match, also in other text, so do this in a test environment.
You cannot leave out this text alone: in `ai_semantic_firewall`, the paths `$.content[*].text` and
`$.candidates[*].content.parts[*].text` select it together with the text of the answer. Do not
remove them from `extraction.response_json_paths` for this purpose. An ordinary answer would then
have no text to inspect, and the defaults (`on_error: reject` and `fail_on_uninspectable_body: true`)
refuse it.

### AI plugins read the sources of Bedrock and Gemini answers

**Breaking.** `ai_response_guard` and `ai_semantic_firewall` also read:

| Provider | Now read | Where |
|---|---|---|
| Bedrock Converse | the cited parts of the answer in `citationsContent.content[]`, and the `title`, `source` and `sourceContent[].text` of each entry in `citationsContent.citations[]` | buffered answers; a Converse stream is still uninspectable |
| Gemini, Vertex | in `groundingMetadata` and `citationMetadata` of each candidate: titles and passages of the sources, the searches that the model ran, and the text of the search suggestions. Links and identifiers are left out | buffered and streamed answers |

A match there has the same effect as one in other text, but `ai_response_guard` does not rewrite the
HTML of the search suggestions: with `action: redact`, a match in it empties `renderedContent`. The
exception is a buffered answer that is one JSON object with `scan_fields: all`: there the plugin reads
`renderedContent` as HTML, as before. It replaces a match in place, and it does not find the phrase
`A & B` in `A &amp; B`.

The `max_completion_length` of this plugin now counts the cited parts of a Bedrock answer. It counts
no source.

**You are affected if** your routes use citations of Bedrock, or Gemini with Google Search, Google
Maps, file search or a Vertex data store, and a rule matches a text of these sources. For example, a
page that Google Search finds can have a telephone number in its title.

You are also affected without a match. If the cited parts take a Bedrock answer over
`max_completion_length`, `ai_response_guard` now refuses it with 502 under `action: reject` and
`action: redact`, where it let the answer through before. The embedding provider of the firewall gets
more text for each answer. `ferrum-edge validate` cannot see this.

`ai_semantic_firewall` sends this text to its embedding provider, also in `mode: dry_run`. Check that
the provider may receive it. In a buffered answer, each different text counts towards the limit of
1024 texts.

**Operator action:**

- If an instance lists `extraction.response_json_paths`, add `$.candidates[*].groundingMetadata` to
  read the Gemini sources. Without the path nothing changes for Gemini. To leave the sources out of an
  instance without a list, list the other default paths.
- The citations of Bedrock belong to `$.output.message.content[*].text`, which also selects the
  answer. Do not remove that path to leave them out.
- If you set `max_completion_length` and use citations of Bedrock, check that the limit fits an
  answer with its cited parts.
- To see first what your rules match, use `action: warn` in `ai_response_guard` and `mode: dry_run`
  in `ai_semantic_firewall`, in a test environment.

A Bedrock answer that consists of cited parts alone was refused before, as an answer without readable
text. It now passes if no rule matches.

### AI plugins read what an earlier answer cites

**Breaking.** A client sends earlier answers back in each request of a conversation. Of these,
`ai_prompt_shield`, `ai_semantic_firewall` and `ai_request_guard` also read:

| Provider | Now read |
|---|---|
| Anthropic | `cited_text`, `document_title`, `title` and `source` of each entry in the `citations[]` of a text block. `ai_request_guard` does not count them, as Anthropic does not count them as input |
| Bedrock Converse | `citationsContent.content[]`, and the `title`, `source` and `sourceContent[].text` of each entry in `citationsContent.citations[]` |
| Gemini | `toolCall.args` and `toolResponse.response`, the input and the result of a tool that Google ran. The firewall also reads `toolCall.toolName` |

**You are affected if** a rule matches this text, or if a conversation is now longer than
`max_prompt_characters`. A match can refuse every later request of a conversation, because the client
sends the same answer again. With `action: redact`, `ai_prompt_shield` rewrites the text. In
`citations[]` of Anthropic that changes a passage that the client sends back, so try this first with
the models that you use. The firewall sends this text to its embedding provider.

A request with one of these member names in another letter case, such as `ToolCall`, is handled like
one with any other name that the plugins read. The plugin and its mode decide whether it is refused:
see [Member names in another letter case](plugins.md#member-names-in-another-letter-case).

**Operator action:** none if your rules should apply to this text. If long conversations are refused,
raise `max_prompt_characters`.

### `ai_tool_governor` refuses input after the end of a streamed call

**Breaking.** In an Anthropic stream, `content_block_stop` ends a tool call, and in a Cohere v2 stream
`tool-call-end` does. With `mode: enforce`, input for a call after its end makes the call unreadable,
and it is refused. Both APIs send all input before that event, so their streams are not affected.

**Operator action:** none. If a proxy or a compatible server of yours is refused, send the events in
the order of the API.

### `ai_tool_governor` governs custom tool calls of the Responses API

**Breaking.** A `custom_tool_call` item in an answer of the OpenAI Responses API follows the tool
policy like a `function_call` item.

**You are affected if** your clients define custom tools and an instance with `mode: enforce` (the
default) inspects the answers of such a route:

- A call that the policy does not allow is refused. With `default_action: deny` (the default), that
  is every call of a custom tool without a key.
- A call of a tool with a key now follows that key. Its limits and argument rules apply to the
  `input`. With `action: require_approval` your approval webhook decides about it, as about a function
  call, and also gets the `input` if `approval.include_arguments` is `true`.
- An `input` that is a JSON document with the same member twice is refused, also with
  `action: allow`, like such arguments of a function.

Two streamed calls that the API does not allow are now refused too, also for a `function_call`: one
that gets more input after an event gave its finished input, and one in the `item` of an event other
than `response.output_item.added` and `response.output_item.done`. With `unknown_shape_action: allow`
the second one is forwarded, as before. Streams that follow the API are not affected.

| Setting under `inspect` | Default | What happens to an answer with a refused call |
|---|---|---|
| `response_tool_calls` | `true` | It is refused. With the setting below off, so is a stream, which the plugin then buffers |
| `streaming_response_tool_calls` | `false` | A live stream is cut at the first held call. A buffered stream, and a JSON answer to a streaming request, are refused. A JSON answer to any other request is checked only with the setting above |

An instance with both set to `false` is not affected. `ferrum-edge validate` cannot see this.

**Operator action:** search your clients for tools with `"type": "custom"`, and add a key for each
under its `name`. The key `custom` is not enough. Do not use `required_args` or `json_schema` for a
tool whose input is not JSON: they refuse it.

For a first list of names, run the instance with `mode: dry_run` in a test environment, as it refuses
nothing in this mode. Keep `inspect.response_tool_calls` and `observability.emit_metadata` on (the
defaults). The transaction log then has names in `ai_tool_governor.tool_names`. Do not rely on this
list alone. The plugin decides about groups of calls, and the list has only the names from the groups
with the most severe decision for a request. Its length is limited, and a call that the plugin cannot
read is not in it. See
[Observability metadata](plugins/ai_tool_governor.md#observability-metadata).

## Upgrading to 1.6.0

1.6.0 is a minor release on the 1.x line. The frozen `V001` core database schema
is unchanged and 1.6.0 adds no forward migrations, so a 1.5.0 database is used as
is. ConfigSync revision `12` is unchanged; the build identity is now
`1.6.0+configsync.r12`. The matching `contracts-edge-1.6.0` release is cut from
the verified `v1.6.0` release commit after the Edge release is published; move
downstream contract pins when each consumer adopts 1.6.0.

**1.6.0 refuses more than 1.5.0 did.** Most of the changes marked **Breaking.**
below refuse a setting that earlier releases ignored or could not enforce, so a
configuration that loaded on 1.5.0 can be refused. Check for them before you
upgrade: a refused mesh resource can close the workloads or hosts that it covers.

There are no new `FERRUM_*` settings, and their defaults are unchanged. One of them
covers more: `FERRUM_TLS_PREFER_SERVER_CIPHER_ORDER` now also applies to HTTP/3
listeners.

**Two other defaults change.** The [support policy](support_policy.md#semantic-versioning)
counts a changed default as a major change. These two are exceptions, because the
old values did not work in ordinary use:

- [`streaming.max_window_bytes` of `ai_semantic_firewall`](#ai_semantic_firewall-inspected-streams-have-a-larger-default-window-8470)
  is `65536` (was `4096`). The old default could cut ordinary provider streams, or
  let them pass uninspected.
- [`observability.alerts.certExpiringSeconds` of the `ferrum-mesh` chart](#mesh-chart-the-svid-expiry-warning-fires-later)
  is `1200` (was `604800`). With 1-hour SVIDs the old default fired all the time.

Set the old value if you need it.

- **Before you upgrade:** Go through the table below. For Kubernetes, run the
  commands in the linked sections against the cluster. Correct what they list
  while 1.5.0 still runs.
- **Upgrading from 1.5.0:** In-place binary/image replacement on the same
  database. First run the 1.6.0 `ferrum-edge validate` with the production
  settings. For a database or control-plane deployment, also run
  `validate --backup` on a `GET /backup` export of every namespace, and keep the
  exports for a rollback. Rebuild and test custom plugins against 1.6.0. Upgrade
  every CP first, then every DP immediately afterwards, in one maintenance window
  ([support policy](support_policy.md#control-plane--data-plane-version-skew),
  [Upgrade Order](#upgrade-order)). CP/DP require an exact ConfigSync build
  identity match (`1.6.0+configsync.r12`): an upgraded CP refuses a 1.5.0 DP,
  which keeps serving its last applied configuration while it has no
  authoritative CP (bounded by `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` and
  `FERRUM_DP_CONFIG_STALE_ACTION`; see
  [Bounded last-known-good configuration age](cp_dp_mode.md#bounded-last-known-good-configuration-age)),
  so replace the DPs right after the CPs, behind a load balancer that honours
  readiness. Native mesh data planes are upgraded in the same order:
  `MeshSubscribe` refuses a peer on another major.minor version, so a 1.5.0 mesh
  data plane does not accept a 1.6.0 control plane's slices (it keeps serving
  its last accepted slice) until it is upgraded too. Recreate the pods with
  injected sidecars.
- **Upgrading from 1.4.0 or earlier:** 1.5.0 added the first database migration,
  and the first 1.6.0 gateway applies it as well. Back up the database itself
  first, and read [Upgrading to 1.5.0](#upgrading-to-150). Then follow these steps
  with the 1.6.0 artifacts. From 1.3.0 or 1.2.x, also review the
  [1.4.0](#upgrading-to-140) notes, from 1.2.x the [1.3.0](#upgrading-to-130)
  notes, and from 1.2.0 the [1.2.1](#upgrading-to-121) notes. From a release
  before 1.2.0, follow [Upgrading to 1.2.0](#upgrading-to-120) with the 1.6.0
  artifacts, and read every `1.2.0`, `v1.2.0`, `1.2.0+configsync.r12` and
  `contracts-edge-1.2.0` in its steps as the 1.6.0 one.
- **After the upgrade:** Check that every DP and mesh data plane is connected
  again, and that it applied the current configuration. In Kubernetes, look for
  routes with `Accepted=False` and mesh resources with `FerrumAccepted=False`.
- **Rolling back to 1.5.0:** The database needs no change. Roll back every CP and
  DP together. Check a configuration file with the 1.5.0 `ferrum-edge validate`
  first: 1.5.0 refuses a proxy with `listen_path` and `listen_port` but no
  `backend_scheme`. The database always stores the scheme. 1.5.0 does not match the
  values under [more values match](#mesh-policies-more-values-match), so a rule
  that relies on them does not apply there, also in a DENY policy. The alert
  `FerrumMeshControlPlaneConfigStale` of the 1.6.0 chart stays silent on 1.5.0
  images: roll the chart back too.

### At a glance: 1.6.0

Each row names one change that can need an action. Linked rows have a section
below; the other changes are described in the [changelog](../CHANGELOG.md#160---2026-12-30).
"In requests or answers" means that no command finds the case beforehand.

| Change | You are affected if | How to find it |
|---|---|---|
| [An HTTPRoute with a match that Ferrum cannot apply is refused](#httproutes-with-a-match-that-ferrum-cannot-apply-are-refused-8362) **Breaking.** | a header or query parameter match has `type: RegularExpression` | The `kubectl` command in the section |
| [Mesh policies and JWT rules that Ferrum cannot honour are refused](#mesh-policies-and-jwt-rules-that-ferrum-cannot-honour-are-refused) **Breaking.** | an `AuthorizationPolicy`, `RequestAuthentication`, mesh file or `mesh_authz` config has one of the listed values | Search the resources; `validate` for files and backups |
| [A VirtualService with `directResponse` or `delegate`, or without `spec.hosts`, is refused](#virtualservices-with-directresponse-or-delegate-are-refused) **Breaking.** | the cluster has such an object | The `kubectl` command in the section |
| [A DestinationRule with `workloadSelector`, `caCrl` or `credentialName` is refused](#destinationrules-with-workloadselector-cacrl-or-credentialname-are-refused) **Breaking.** | the cluster has such a rule | The `kubectl` command in the section |
| [A ServiceEntry with `subjectAltNames` is refused](#serviceentries-with-subjectaltnames-are-refused) **Breaking.** | the cluster has such an entry | The `kubectl` command in the section |
| [An HBONE tunnel to an upstream without a target is refused](#hbone-tunnels-to-an-upstream-without-a-target-are-refused) **Breaking.** | a mesh route names an empty upstream | Check the targets of each upstream |
| [FIPS enforcement refuses `allow_plaintext: true` in eight more plugins](#fips-enforcement-refuses-allow_plaintext-true-in-eight-more-plugins) **Breaking.** | you run with `FERRUM_FIPS_MODE=enforce` | `validate`, with `--backup` for a database |
| [`udp_logging` over DTLS trusts only the gateway CA bundle](#udp_logging-over-dtls-trusts-only-the-gateway-ca-bundle) **Breaking.** | the gateway has a CA bundle that does not verify the collector | Search the `udp_logging` configs with `dtls: true` |
| [A gRPC-Web request with an `x-forwarded-*` trailer is refused](#grpc-web-requests-with-an-x-forwarded--trailer-are-refused) **Breaking.** | gRPC-Web clients send such trailers | In requests or answers |
| [`ai_stream_router` refuses parameters that it cannot translate](#ai_stream_router-refuses-parameters-that-it-cannot-translate-8440) **Breaking.** | clients send them for Anthropic or Gemini | In requests or answers |
| [`ai_federation` refuses a legacy `function_call` in a message](#ai_federation-refuses-a-legacy-function_call-in-a-message-8431) **Breaking.** | clients use the old `functions` API | In requests or answers |
| [`ai_tool_governor` governs the tools that Anthropic runs](#ai_tool_governor-governs-the-tools-that-anthropic-runs) **Breaking.** | clients use server tools or MCP tools of Anthropic | In requests or answers |
| [`ai_tool_governor` keys match an A2A method by every name](#ai_tool_governor-keys-for-a2a-methods) **Breaking.** | an instance has `inspect.a2a_methods: true` | `validate` finds two exact keys for one method; check glob keys by hand |
| [Some Gemini and malformed Anthropic streams are refused](#ai-plugins-read-more-of-a-request-and-an-answer) **Breaking.** | AI plugins inspect such streams | In requests or answers |
| [More method, port and claim values match in mesh policies](#mesh-policies-more-values-match) | a policy uses a wildcard in `methods`, a leading zero in a port, or `scope` / `permission` claims | Review the policies: some admit more requests |
| [Relays between NodeWaypoints are judged as Layer-4 sessions](#relays-between-nodewaypoints-are-judged-as-layer-4-sessions) | you wrote an `asserts` entry for a peer NodeWaypoint | Review the policies with HTTP-only fields |
| [The sidecar injector passes on its cluster domain](#the-sidecar-injector-passes-its-cluster-domain-to-sidecars-8412) | the DNS domain is not `cluster.local`, or the injector has the variable | Look at the injector's environment |
| [The stale-config alert needs upgraded data planes](#mesh-chart-the-stale-config-alert-needs-upgraded-data-planes) | you use the alerts of the `ferrum-mesh` chart | The queries in the section |
| [The SVID expiry warning fires later](#mesh-chart-the-svid-expiry-warning-fires-later) | you use the alerts of the `ferrum-mesh` chart, and your SVIDs live longer than one hour | Look for `certExpiringSeconds` in your chart values |
| HTTP/3 listeners follow `FERRUM_TLS_PREFER_SERVER_CIPHER_ORDER` (#8331). With the default `true`, the gateway's order in `FERRUM_TLS_CIPHER_SUITES` decides the TLS 1.3 suite. 1.5.0 used the client's order for HTTP/3 | you serve HTTP/3 and the order of the suites matters to you | Look at the order in `FERRUM_TLS_CIPHER_SUITES`. `false` uses the client's order on every listener |

### HTTPRoutes with a match that Ferrum cannot apply are refused (#8362)

**Breaking.** An HTTPRoute with one of these values under `matches` is refused as a
whole, on Gateway and Service parents, and none of its rules is served. The route
gets `Accepted=False`, and the message names the field.

| Value | Reason in the status | Before, on a Gateway |
|---|---|---|
| A header or query parameter match whose `type` is not `Exact` | `UnsupportedValue` | The match was dropped without a message; the other matches were served |
| A header or query parameter match without `name` or `value` | `Invalid` | The same |
| A value of the wrong JSON type, for example `headers: null` | `Invalid` | The value was read as absent, so the route could serve more requests than it describes |

A GRPCRoute `type` that is not a string, `null` included, no longer counts as the
default type. A Gateway drops that match, logs a warning with `dropped fail-closed`,
and serves the other matches. A Service parent refuses the route with
`UnsupportedValue`.

**You are affected if** an HTTPRoute has `type: RegularExpression` for a header or a
query parameter, in the first entry for its name in that match. Path matches with
`RegularExpression` still work. The Gateway API CRDs do not allow the other values,
so only routes that did not pass the Kubernetes API server can have them.

**How to find the routes:** this command lists the HTTPRoutes of a cluster with such
a `type`:

```bash
kubectl get httproutes -A -o json | jq -r '.items[]
  | select(any(.spec.rules[]?.matches[]? | .headers[]?, .queryParams[]?; .type != "Exact"))
  | "\(.metadata.namespace)/\(.metadata.name)"'
```

It can also list a route that is still served. Within one match, Ferrum reads only the
first entry for each name and ignores a later one, whatever its `type`. Header names
compare without regard to letter case, so `x-env` after `X-Env` is ignored. Query
parameter names compare exactly, so there both entries count. Check each route before
you change it.

For manifests that do not pass the API server, search for `null` under `matches`, and
run `kubectl apply --dry-run=server`, which rejects the other wrong types.

**Operator action, before the upgrade:** give each value a `matches[]` entry of its
own, with an `Exact` match, or move the match to its own route, so that the other
matches stay served.
Write other values in the type that Gateway API defines, or remove the field if you
want the default.

### `ai_stream_router` refuses parameters that it cannot translate (#8440)

**Breaking.** For providers of type `anthropic` and `google_gemini`, the plugin
dropped some request parameters without notice. It now answers `400` with the code
`unsupported_parameter`, and `error.param` names the parameter:

- `reasoning`, `audio`, `web_search_options`, `functions` and `function_call`;
- `verbosity` other than `medium`, and `modalities` other than text;
- `tools[].function.strict: true` (`error.param` is `tools`);
- `reasoning_effort`, for `google_gemini` only.

`null`, `functions: []`, `function_call: "none"`, and strict tools together with
`tool_choice: "none"` are accepted.

**You are affected if** clients send streaming requests with these parameters for a
model that the plugin routes to such a provider. `ferrum-edge validate` cannot find
them, because they are in the requests. Check what your clients send, for example
strict tool definitions that an SDK can add.

**Operator action:** remove the parameters from these requests; the providers never
received them. If a client depends on one, use a provider of another type for it;
those get the parameters unchanged.

### `ai_federation` refuses a legacy `function_call` in a message (#8431)

**Breaking.** Providers of type `anthropic`, `google_gemini`, `google_vertex`,
`aws_bedrock` and `cohere` no longer take a request in which a message has a
`function_call` that is not `null`. With `fallback_enabled` the plugin tries the next
matching provider. Otherwise, or if none takes the request, the answer is `400` with
the code `invalid_request` or `provider_translation_failed`. It is `503`
(`provider_circuit_open`) if no provider was called and one that would take the
request was skipped for its open circuit, or if `fallback_enabled` is `false` and the
circuit of the selected provider is open. For this refusal the `error.message` of a
`400` says `uses the legacy function_call; use tool_calls`.

Earlier releases dropped the member for the first four types, so the model did not
see the call, and sent it unchanged to Cohere. They already refused a message that has
no `content` and no `tool_calls`. OpenAI-compatible providers still get the member.

**You are affected if** clients that use the old `functions` API send such a message
for a model that matches one of these providers. `ferrum-edge validate` cannot find
them, because they are in the requests. Search your clients for `function_call` in the
messages that they send.

**Operator action:** send the call as `tool_calls` and its result as a message with
`role: tool`, or route the model to an OpenAI-compatible provider.

### Mesh chart: the stale-config alert needs upgraded data planes

`FerrumMeshControlPlaneConfigStale` of the `ferrum-mesh` chart fires on a new
gauge, `ferrum_mesh_config_stream_connected`, and no longer on the age of the last
slice. Images up to 1.5.0 do not export the gauge. The alert stays silent for a data
plane on such an image, also when it loses its control plane.

**Operator action:** upgrade every mesh data plane, injected sidecars included,
before you rely on the alert. This query lists the instances that export the gauge:

```promql
group by (instance) (ferrum_mesh_config_stream_connected)
```

This one lists the scraped data planes that do not. Only data planes with
`FERRUM_MESH_CONFIG_PROTOCOL=file` may remain, because they have no config stream:

```promql
ferrum_mesh_config_last_received_timestamp_seconds
  unless on (instance) ferrum_mesh_config_stream_connected
```

`observability.alerts.cpStaleConfigSeconds` (default `300`) is now the hold time of
the alert. If you raised it to silence a quiet mesh, set it back.

### Mesh chart: the SVID expiry warning fires later

`observability.alerts.certExpiringSeconds` of the `ferrum-mesh` chart defaults to
`1200` (was `604800`), which fits 1-hour SVIDs.

**Operator action:** if your SVIDs live longer and you use the default, set a higher
value. The [alerting reference](spire_deployment.md#alerting-reference) has examples.

### The sidecar injector passes its cluster domain to sidecars (#8412)

The injector copies its own `FERRUM_MESH_CLUSTER_DOMAIN` into the sidecars that it
injects. Before, it ignored the variable, and sidecars used `cluster.local` unless
their image set another value. Sidecars read Service host names with this domain, so
it must equal `FERRUM_K8S_CLUSTER_DOMAIN` of the control plane.

**You are affected if** the DNS domain of your cluster is not `cluster.local`, or if
the injector already has the variable. Look for it in the environment of the injector
(`injector.env` in the `ferrum-mesh` chart) and in its `ferrum.conf`.

**Operator action:** before you upgrade the injector, set the variable there to the
value of the control plane. If that is `cluster.local`, you can also leave it out.
Pods get the value when they are injected, so recreate existing pods if their
sidecars need another one.

### `ai_semantic_firewall`: inspected streams have a larger default window (#8470)

`streaming.max_window_bytes` defaults to `65536` (was `4096`) for the windows
`sentence`, `paragraph` and `tokens`. With the old default and `enforcement: block`,
an event of more than about 1300 bytes could not be inspected: it could cut the
stream (`on_error: reject`) or pass uninspected.

**You are affected if** a plugin config has `streaming_response: inspect` and no
`streaming.max_window_bytes`, and its `streaming.window` is not `bytes`. Each
inspected stream can now hold up to 64 KiB, about 64 MiB for 1000 streams, and text
without a boundary can be held longer before the client gets it.

**Operator action:** none if the gateway has this memory. Otherwise set
`max_window_bytes`; `4096` restores the old behaviour.

### Mesh policies and JWT rules that Ferrum cannot honour are refused

**Breaking.** An `AuthorizationPolicy` or `RequestAuthentication` with a value that Ferrum
does not support is refused, and the message names the field. The release notes list the
values. In place of a refused ALLOW policy nothing is granted. In place of a refused
DENY or CUSTOM policy the selected workloads deny every request. A refused AUDIT policy
is only left out. For a refused `RequestAuthentication` the selected workloads answer
HTTP requests with `503`.

**How to find them, before the upgrade:**

- In Kubernetes, search the `AuthorizationPolicy` resources for `principals`,
  `serviceAccounts`, `namespaces`, `trustDomains`, `methods`, `paths`, `hosts` and their
  negations (`notPrincipals` and so on), and for `when` conditions on
  `destination.port`. Search the `RequestAuthentication` resources for
  `spaceDelimitedClaims` and `presence`.
- For a mesh file or a gateway config file, run the new release's `ferrum-edge validate`.

After the upgrade, a refused resource has `FerrumAccepted=False` with the reason; the
other resources stay in effect.

**Operator action:** correct the values. Run the same build on the control plane and its
data planes: a data plane that receives such a value in a native mesh slice refuses the
whole slice. A running data plane keeps its last applied configuration, and a new one
waits for a valid slice. Check that the data planes applied the current slice.

### Mesh policies: more values match

These values now match: a wildcard in `methods`, a leading zero in a `destination.port`
value, and one value of a `scope` or `permission` claim.

**Operator action:** review the policies that use them. Two groups can admit more requests
than before:

- ALLOW policies with such a value in `methods` or `values`.
- DENY and CUSTOM policies with such a value in `notMethods` or `notValues`, which exempt
  the matching requests.

The opposite cases can refuse more requests than before. A `scope` or `permission` claim
that holds only spaces counts as absent: a DENY with `values: ["*"]` does not refuse it,
and an ALLOW with `notValues: ["*"]` can grant.

### Relays between NodeWaypoints are judged as Layer-4 sessions

**You are affected if** a NodeWaypoint trusts a peer only through an `asserts` entry that
you wrote, and policies for the destination read HTTP-only fields. For that peer's relays:

- A DENY or CUSTOM rule ignores its HTTP-only fields. It refuses the relay when its other
  conditions, such as source identity, IP address and port, match.
- An ALLOW rule that reads an HTTP-only field does not match. If ALLOW policies apply and
  no other rule of theirs matches, the relay is refused.

See [Layer-4 sessions and CONNECT relays](mesh.md#layer-4-sessions-and-connect-relays).

**Operator action:** do not just move such a rule to another port: the relayed port is then
without it, and where no ALLOW policy applies every request is admitted. A Sidecar's
outbound capture does not replace the rule, because it applies no `AuthorizationPolicy`.
Narrow or remove the rule only when a source NodeWaypoint that serves the Service as an
HTTP route, or another enforcement point that inspects HTTP, applies it on every route to
the workload. Otherwise keep a Layer-4 rule (source identity and port) for the relayed
port.

### VirtualServices with `directResponse` or `delegate` are refused

**Breaking.** Ferrum does not support `http[].directResponse` and `http[].delegate`. A VirtualService with one of them in any
`http[]` entry is now refused as a whole. Until you change it, a route on `/` answers requests to its hosts with `500`
(gRPC `INTERNAL`), unless a more specific route serves them. Its `tcp[]` and `tls[]` routes are not served. Some hosts get
no such route: see the [limits](mesh.md#unsupported-actions-and-missing-hosts). A VirtualService without `spec.hosts`, the
usual target of a `delegate`, is refused too and gets no route.

**Who is affected.** Every deployment that reads Istio VirtualServices from Kubernetes and has such an object. Other
VirtualServices, HTTPRoutes and GRPCRoutes of the same namespace are affected if they serve the same host: a route on `/` is
refused or withdrawn, and `regex` paths and paths with `ignoreUriCase` get the `500` as well. Exact paths and longer literal
prefixes keep serving.

**How to check before upgrading.** This lists the VirtualServices that will be refused, and marks those with more than 100
hosts, which get no route for any of them:

```bash
kubectl get virtualservices.networking.istio.io -A -o json | jq -r '
  .items[]
  | select((.spec.hosts // []) == []
      or any(.spec.http[]?; .directResponse != null or .delegate != null))
  | "\(.metadata.namespace)/\(.metadata.name)"
    + (if ([.spec.hosts[]? | ascii_downcase] | unique | length) > 100
        then "\tmore than 100 hosts" else "" end)'
```

After the upgrade they report `FerrumAccepted=False`, and the message names the entry and the field.

**What to do.** Copy the routes of a delegate into the VirtualService that names it, in the place of the `delegate` entry and
with its `match` conditions, and delete the target. Route the requests of a `directResponse` to a backend that gives the answer. See
[Unsupported actions and missing hosts](mesh.md#unsupported-actions-and-missing-hosts).

### DestinationRules with `workloadSelector`, `caCrl` or `credentialName` are refused

**Breaking.** Ferrum enforces none of these fields: it applies a rule to every client that can see it, checks no per-rule
revocation list, and loads no TLS material from `credentialName`. A DestinationRule with `workloadSelector`, or with
`tls.caCrl` or `tls.credentialName` in a `tls` block whose `mode` is not `DISABLE`, is now refused. If any of its `tls` blocks
originates TLS, the whole destination is closed, every port and subset, wherever the rule would have applied: requests get
`503` (gRPC `UNAVAILABLE`), and stream connections are refused. Otherwise the rule is left out.

**Who is affected.** Every deployment that reads Istio DestinationRules from Kubernetes and has such a rule.

**How to check before upgrading.** This lists the rules that will be refused, the fields, and whether the rule closes its
destination or is left out:

```bash
kubectl get destinationrules.networking.istio.io -A -o json | jq -r '
  .items[]
  | [.spec | .. | objects | .tls? | objects | select(.mode != "DISABLE")] as $tls
  | [(select(.spec.workloadSelector != null) | "workloadSelector"),
     ($tls[] | to_entries[]
      | select((.key == "caCrl" or .key == "credentialName")
          and (.value // "") != "")
      | .key)] as $fields
  | select($fields != [])
  | "\(.metadata.namespace)/\(.metadata.name)\t\($fields | unique | join(","))\t"
    + (if $tls == [] then "left out" else "closed" end)'
```

After the upgrade they report `FerrumAccepted=False`, and the message names the field.

**What to do.** Remove `workloadSelector` if the rule may apply to every client that can see it. Replace `caCrl` with
`FERRUM_TLS_CRL_FILE_PATH`, which sets one revocation list for the whole process. Replace `credentialName` as the `mode` of its
`tls` block needs:

| `mode` | Replacement |
|---|---|
| `SIMPLE`, or not set | `caCertificates` |
| `MUTUAL` | `clientCertificate` and `privateKey`, and `caCertificates` for the CA |
| `ISTIO_MUTUAL` | None, only remove it: the workload's own identity is used, and the three fields are refused |

The fields take a source such as `k8s://<namespace>/<secret>#<key>`, which the data plane reads with its own service account. A
rule may name only Secrets of its own namespace, except a rule in the mesh root namespace, which may name any.

Upgrade the data planes together with the control plane, as for every release: do not rely on a closed destination before they
run the same build. See [Where a refused resource applies](mesh.md#where-a-refused-resource-applies).

### ServiceEntries with `subjectAltNames` are refused

**Breaking.** Ferrum does not check server certificates against this list, so a
ServiceEntry with a non-empty one is refused and left out. A host that no other
ServiceEntry or Service covers is then unknown: `REGISTRY_ONLY` refuses it, `ALLOW_ANY`
does not.

**How to find them, before the upgrade:**

```bash
kubectl get serviceentries.networking.istio.io -A -o json | jq -r '
  .items[] | select((.spec.subjectAltNames // []) != [])
  | "\(.metadata.namespace)/\(.metadata.name)"'
```

**Operator action:** remove the field from the ServiceEntry, and set
`trafficPolicy.tls.subjectAltNames` in a DestinationRule that applies to the host, with a
TLS `mode` other than `DISABLE` and without `insecureSkipVerify`.

### HBONE tunnels to an upstream without a target are refused

**Breaking.** A mesh data plane answers an HBONE CONNECT with `503` when the tunnel's route, or the `mesh_route_dispatch` rule
that it matches, names an upstream with [no target to select](load_balancing.md#quick-start). The log phase is
`no_upstream_target`. HTTP, gRPC and WebSocket requests already get this refusal.

**Who is affected.** Mesh data planes with such a route, if its tunnels are meant to reach the proxy's own `backend_host` and
`backend_port`, or the address that the CONNECT names. A tunnel whose route names no upstream is not affected.

**How to check before upgrading.** Look for each `upstream_id` of a proxy or of a `mesh_route_dispatch` destination, and check
that its upstream has `targets` or that its service discovery finds some. After the upgrade, search the logs for
`no_upstream_target`.

**What to do.** Give the upstream a target that serves the tunnel. If the proxy should dial its own address, remove its
`upstream_id`.

### FIPS enforcement refuses `allow_plaintext: true` in eight more plugins

**Breaking.** With `FERRUM_FIPS_MODE=enforce`, a configuration is refused when an enabled
instance of one of these plugins has the option set to `true`, also when the endpoint
uses `https://`:

| Plugin | Option |
|---|---|
| `serverless_function`, `request_mirror`, `otel_tracing`, `opa`, `load_testing` | `allow_plaintext` |
| `ai_tool_governor` | `approval.allow_plaintext` |
| `ai_semantic_firewall` | `provider.allow_plaintext` |
| `ai_semantic_cache`, while `semantic_similarity_enabled` is on | `semantic_embedding_allow_plaintext` |

An `ai_tool_governor` or `ai_semantic_firewall` instance with `enabled: false` in its
`config` is not refused.

**Operator action, before the upgrade:** search the enabled plugin instances for
`allow_plaintext`, use an `https://` endpoint, and remove the option. The new release finds
them too: run its `ferrum-edge validate` with the production settings and
`FERRUM_FIPS_MODE=enforce` in the environment. For a database or control plane, run
[`validate --backup`](cli.md#backup-export-check) on a `GET /backup` export of every
namespace.

The Admin API now applies the FIPS plugin rules before it stores an enabled plugin
instance: a single write, `POST /batch` and `POST /restore` answer `400`. It does not check
an instance with a `schema_ref`, an instance from an API spec, or other resources. The next
load still refuses those. See [What FIPS mode enforces](fips.md#what-fips-mode-enforces).

### `udp_logging` over DTLS trusts only the gateway CA bundle

**Breaking.** Without `dtls_ca_cert_path`, a sink with `dtls: true` verifies its collector
with the bundle from `FERRUM_TLS_CA_BUNDLE_PATH` or `FERRUM_TLS_CA_BUNDLE_SOURCE`. The
public roots are used only when no bundle is set.

**You are affected if** the gateway has a bundle that does not verify the collector's
certificate, for example one from a public CA. The handshake fails and the records are
lost. `FERRUM_TLS_NO_VERIFY=true` does not change this: the sink reads only its own
`dtls_no_verify`.

**Operator action:** set `dtls_ca_cert_path` to the CA of the collector, or add that CA to
the bundle.

### gRPC-Web requests with an `x-forwarded-*` trailer are refused

**Breaking.** On a route with the `grpc_web` plugin, a request is refused before it reaches
the backend when the trailer frame in its body has a name that starts with `x-forwarded-`,
such as `x-forwarded-port`. Case does not matter, and `_` counts as `-`. Until now this held
for `x-forwarded-for`, `x-forwarded-proto` and `x-forwarded-host`. Native gRPC and HTTP
requests are not refused: they lose such trailers. Request headers are not affected.

**You are affected if** a gRPC-Web client sends request trailers with such a name.
`ferrum-edge validate` cannot see this, so search the code of your clients. With
`FERRUM_LOG_LEVEL=debug`, the new release logs `Rejecting gRPC-Web request trailer frame`
for each such request, with the `reason` `gRPC-Web request trailer name is not allowed at
end of stream`.

**Operator action:** send the value under a trailer name that does not start with
`x-forwarded-`, and read that name in the backend.

### `ai_tool_governor` governs the tools that Anthropic runs

**Breaking.** A `server_tool_use` or `mcp_tool_use` block in an Anthropic answer follows the
tool policy like a `tool_use` block.

**You are affected if** an instance with `mode: enforce` (the default) inspects the answers
of an Anthropic route, and its policy does not allow the server tools, such as `web_search`,
or the tools of the MCP connector that your clients use. With `default_action: deny` (the
default), that is every such tool without a key.

| Setting under `inspect` | Default | What happens to such an answer |
|---|---|---|
| `response_tool_calls` | `true` | It is refused. With the setting below off, so is a stream, which the plugin then buffers |
| `streaming_response_tool_calls` | `false` | A live stream is cut at the first held call. A buffered stream, and a JSON answer to a streaming request, are refused. A JSON answer to any other request is checked only with the setting above |

An instance with both set to `false` is not affected.

**Operator action:** add a key for each tool that your clients may use, under the `name` in
the block. For an MCP tool, that is the name without its server. To see the names first, run
the instance with `mode: dry_run` and one of the two settings on: the transaction log then
has them in `ai_tool_governor.tool_names`. The instance refuses nothing in this mode, so do
this in a test environment.

### `ai_tool_governor` keys for A2A methods

**Breaking.** Three rules change for instances with `inspect.a2a_methods: true` (the default
is `false`):

- A glob key matches a method by each of its names. `Send*` now governs `message/send`,
  whose other name is `SendMessage`.
- An exact key such as `SendMessage` governs the method, but no longer an MCP or AI tool that
  is called `message/send`.
- `SetTaskPushNotificationConfig` is a name of `tasks/pushNotificationConfig/set`. An instance
  with exact keys for two names of this method is refused at load, as for the other methods.

**Operator action, before the upgrade:**

- Check each glob key against every name of each method. The names are in the method table of
  [a2a_gateway](plugins/a2a_gateway.md).
- Run the new release's `ferrum-edge validate`, for a database or control plane with
  `--backup`. It refuses two exact keys for one method. Keep one of them: it governs the
  method under every name.
- If your clients use a tool that is called like a method, and one policy is enough for both,
  use the name of the tool as the only key. For different policies, use two instances of the
  same scope: one that inspects only `a2a_methods` (set `response_tool_calls: false`), and one
  for the tools without `a2a_methods`.

### AI plugins read more of a request and an answer

In a buffered answer, `ai_response_guard` and `ai_semantic_firewall` read the results of
tools that a provider runs itself. `ai_prompt_shield` with `scan_fields: content` (the
default) reads plain strings in content arrays. A match there has the same effect as one in
other text. An answer with long tool results sends more text to the embedding provider of
`ai_semantic_firewall`.

**Operator action:** none if your rules should apply to this text. To see first what they
match, use `mode: dry_run` in `ai_semantic_firewall` and `action: warn` in
`ai_response_guard` and `ai_prompt_shield`. The instance then refuses and redacts no match,
also in other text, so do this in a test environment.

**Breaking** for Gemini streams: `ai_response_guard` and `ai_semantic_firewall` cannot
inspect a stream in which one part holds `text` and other known content, such as
`inlineData`. The guard refuses it with `action: reject` or `redact`. The firewall with
`mode: enforce` and `on_error: reject` (the defaults) refuses or cuts it if
`streaming_response` is `buffer`, or `inspect` with `streaming.enforcement: block`.
`ferrum-edge validate` cannot see this. For such answers, let the client send the request
without streaming.

**Breaking** for malformed Anthropic streams: `ai_tool_governor` with `mode: enforce`
refuses an answer in which two tool blocks have the same content-block index. In a
well-formed answer each block has its own. `ferrum-edge validate` cannot see this. Correct
the backend that sends such an answer.

## Upgrading to 1.5.0

1.5.0 is a minor release on the 1.x line and the first 1.x release with a
database migration. The frozen `V001` core database schema is unchanged; the
forward migration `V002` (on MongoDB: index plan version 2) adds one index to
`config_changes`. ConfigSync revision `12` is unchanged; the build identity is now
`1.5.0+configsync.r12`. The matching `contracts-edge-1.5.0` release is cut from
the verified `v1.5.0` release commit after the Edge release is published; move
downstream contract pins when each consumer adopts 1.5.0.

**There are no new settings, and no default changes.** 1.5.0 refuses no
configuration or backup that 1.4.0 accepted. As with every minor release, control
planes, data planes and native mesh peers (`MeshSubscribe`) of the two versions refuse each
other, so upgrade them together.

- **Before you upgrade a database or control-plane deployment:** Back up the
  database itself, with the tools of your database, and test that you can restore
  it. Also export every namespace with `GET /backup`. File-mode gateways and data
  planes have no database and need no backup for this migration.
- **Upgrading from 1.4.0:** In-place binary/image replacement on the same
  database. First run the 1.5.0 `ferrum-edge validate` with the production
  settings. The first 1.5.0 gateway in `database` or `cp` mode applies the
  migration when it starts; `migrate up` applies it without starting a gateway.
  See [The database migration](#the-database-migration-v002). Rebuild and test
  custom plugins against 1.5.0. Upgrade every CP first, then every DP immediately
  afterwards, in one maintenance window
  ([support policy](support_policy.md#control-plane--data-plane-version-skew),
  [Upgrade Order](#upgrade-order)). CP/DP require an exact ConfigSync build
  identity match (`1.5.0+configsync.r12`): an upgraded CP refuses a 1.4.0 DP,
  which keeps serving its last applied configuration while it has no
  authoritative CP (bounded by `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` and
  `FERRUM_DP_CONFIG_STALE_ACTION`; see
  [Bounded last-known-good configuration age](cp_dp_mode.md#bounded-last-known-good-configuration-age)),
  so replace the DPs right after the CPs, behind a load balancer that honours
  readiness. Native mesh data planes are upgraded in the same order:
  `MeshSubscribe` refuses a peer on another major.minor version, so a 1.4.0 mesh
  data plane does not accept a 1.5.0 control plane's slices (it keeps serving
  its last accepted slice) until it is upgraded too.
- **Upgrading from 1.3.0 or 1.2.x:** Follow these steps with the 1.5.0 artifacts,
  and review the [1.4.0](#upgrading-to-140) notes as well. From 1.2.x, also review
  the [1.3.0](#upgrading-to-130) notes, and from 1.2.0 the
  [1.2.1](#upgrading-to-121) notes.
- **Upgrading from an earlier release:** Follow
  [Upgrading to 1.2.0](#upgrading-to-120) with the 1.5.0 artifacts. Read every
  `1.2.0`, `v1.2.0`, `1.2.0+configsync.r12` and `contracts-edge-1.2.0` in its
  steps as the 1.5.0 one. Then review the [1.2.1](#upgrading-to-121),
  [1.3.0](#upgrading-to-130) and [1.4.0](#upgrading-to-140) notes and the changes
  below.
- **After the upgrade:** Check that every DP and mesh data plane is connected
  again. `migrate status` lists `V2: config_changes_type_index` as applied.
- **Rolling back to 1.4.0:** Stop every 1.5.0 gateway, restore the database backup
  from before the upgrade, and start 1.4.0 on it. Configuration changes made after
  the backup are lost unless you apply them again. Do not start 1.4.0 on the
  migrated database: it refuses it. Roll back every CP and DP together. File-mode
  gateways only need the old binary.

### The database migration (`V002`)

The migration adds the index `idx_config_changes_ns_type_sequence` on
`config_changes (namespace, resource_type, sequence)`. It changes no column, row or
document. The admin list endpoints use the index to find the revision of a
collection.

**How long it takes.** Ferrum keeps about 100,000 change records per namespace, so
the table is small: in our test the index took well under a second for one full
namespace, and up to 0.8 seconds for ten. On PostgreSQL and SQLite, configuration
writes wait during that time. Proxy traffic does not wait.
[migrations.md](migrations.md#when-v002-migrations-start-the-schema-freeze) has the
details for each database.

**With many namespaces or a slow disk on PostgreSQL,** run `migrate up` before you
start the new gateways. On PostgreSQL, at `database` and `cp` startup,
`FERRUM_DB_POOL_STATEMENT_TIMEOUT_SECONDS` (default 30) also limits the index build,
and startup fails when the build takes longer. `migrate up` has no such limit. On
MySQL and SQLite the setting does not limit the index build, so a gateway waits at
startup until the index is there.

**1.4.0 gateways that share the database.** A 1.4.0 gateway that is already running
goes on working, because the index changes no data that it reads or writes. It cannot
start again on the migrated database: on SQL databases it stops with
`kind=unknown_applied_version`. On MongoDB, a running 1.4.0 gateway also does not
reconnect to a database that 1.5.0 has migrated. It keeps its current connection.
Replace all gateways that share a database in one maintenance window.

### Other changes: 1.5.0

| Change | You are affected if | What to do |
|---|---|---|
| The `500` answer of an unconditional `POST /restore` for a stored resource that cannot be decoded has the new field `restore_error_details`. A conditional restore (`If-Match`) still answers `503` and names no resource | your client refuses unknown fields in this answer | Accept the field. It names the resource, so the client no longer has to parse `restore_errors` |
| On SQL stores, an unconditional restore that stops because the stored gateway trust bundle cannot be decoded answers `500` with `failure_class: "data_integrity"`. 1.4.0 answered `503`, and a conditional restore still does | your client retries a restore on `503` | Repair the bundle that the answer names; a retry does not help |
| On MongoDB, `restore_errors` in that `500` answer names a resource by its id. 1.4.0 printed the document `_id` | a script reads the text of `restore_errors` | Read `restore_error_details` instead |
| `request_deduplication` keeps stored responses that 1.4.0 could drop during a cleanup | you use the plugin with a cache close to `max_entries` | Nothing. Repeated requests get the stored response more reliably |

## Upgrading to 1.4.0

1.4.0 is a minor release on the 1.x line. The frozen `V001` core database schema
is unchanged and 1.4.0 adds no forward migrations, so a 1.3.0 database is used as
is. ConfigSync revision `12` is unchanged; the build identity is now
`1.4.0+configsync.r12`. The matching `contracts-edge-1.4.0` release is cut from
the verified `v1.4.0` release commit after the Edge release is published; move
downstream contract pins when each consumer adopts 1.4.0.

**There are no new settings, and no default changes.** A file-mode configuration
that 1.3.0 accepts still loads. The changes marked **Breaking.** below refuse
restore payloads, database writes, requests or backend responses that 1.3.0
accepted, or stop a custom plugin from compiling.

- **Upgrading from 1.3.0:** In-place binary/image replacement on the same
  database. First run the 1.4.0 `ferrum-edge validate` with the production
  settings. For a database or control-plane deployment, also run
  `validate --backup` on a `GET /backup` export of every namespace, and keep the
  exports for a rollback. Rebuild and test custom plugins against 1.4.0. Upgrade
  every CP first, then every DP immediately afterwards, in one maintenance window
  ([support policy](support_policy.md#control-plane--data-plane-version-skew),
  [Upgrade Order](#upgrade-order)). CP/DP require an exact ConfigSync build
  identity match (`1.4.0+configsync.r12`): an upgraded CP refuses a 1.3.0 DP,
  which keeps serving its last applied configuration while it has no
  authoritative CP (bounded by `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` and
  `FERRUM_DP_CONFIG_STALE_ACTION`; see
  [Bounded last-known-good configuration age](cp_dp_mode.md#bounded-last-known-good-configuration-age)),
  so replace the DPs right after the CPs, behind a load balancer that honours
  readiness. Native mesh data planes are upgraded in the same order:
  `MeshSubscribe` refuses a peer on another major.minor version, so a 1.3.0 mesh
  data plane does not accept a 1.4.0 control plane's slices (it keeps serving
  its last accepted slice) until it is upgraded too.
- **Upgrading from 1.2.x:** Follow these steps with the 1.4.0 artifacts, and
  review the [1.3.0](#upgrading-to-130) notes as well. From 1.2.0, also review
  the [1.2.1](#upgrading-to-121) notes.
- **Upgrading from an earlier release:** Follow
  [Upgrading to 1.2.0](#upgrading-to-120) with the 1.4.0 artifacts. Read every
  `1.2.0`, `v1.2.0`, `1.2.0+configsync.r12` and `contracts-edge-1.2.0` in its
  steps as the 1.4.0 one. Then review the [1.2.1](#upgrading-to-121) and
  [1.3.0](#upgrading-to-130) notes and the changes below.
- **After the upgrade:** Check that every DP and mesh data plane is connected
  again. Update alerts that use the error classes and tunnel termination reasons
  in the table below.
- **Rolling back to 1.3.0:** The database needs no change, and 1.4.0 adds no
  configuration keys. One spelling must be changed first: 1.3.0 refuses
  `redis_local_copy_max_bytes` of `ai_semantic_cache` when it is written with a
  decimal point or an exponent, such as `1024.0`. Write it as a plain integer.
  Roll back every CP and DP together. A custom plugin that sets
  `inline_key_components` by name does not compile against 1.3.0; one that takes
  the remaining fields from a constructor compiles against both.

### At a glance: 1.4.0

Each row names one change that can need an action. Linked rows have a section
below; the other rows are described in the [changelog](../CHANGELOG.md#140---2026-12-25).
Of these cases, `validate --backup` finds only the plugin attachments. The others
depend on traffic, on the database server, or on how you use the gateway.

| Change | You are affected if | What to do |
|---|---|---|
| [A restore refuses a proxy-scoped plugin on a proxy that does not support it](#restore-refuses-plugins-on-proxies-that-do-not-support-them) **Breaking.** | a backup has, for example, `tcp_connection_throttle` on a UDP proxy | Run `validate --backup`. Remove the plugin, or attach it to a proxy that supports it |
| [MySQL refuses values that are too long](#mysql-refuses-values-that-are-too-long) **Breaking.** | your MySQL server does not set strict mode | Shorten the value if a write fails |
| [A custom plugin that writes out every field of `BackendTlsConfig` does not compile](#custom-plugins-backendtlsconfig-has-a-new-field-issue-8297) **Breaking.** | you build such a plugin | Take the remaining fields from a constructor |
| An HTTP/3 backend response whose body is shorter or longer than its `Content-Length` is reset for HTTP/3 clients **Breaking.** 1.3.0 passed it on as complete. | an HTTP/3 backend declares a wrong length | Fix the backend. The warning "HTTP/3 backend response body does not match its Content-Length" names the proxy |
| `openapi_validator` validates an uploaded file by its metadata, such as `size`, also when the part has an `encoding` **Breaking.** 1.3.0 applied the schema to the content of the file. A part whose schema names other members is read as a value, also when it has a file name. | a multipart schema describes a file part as an object | Check the uploads against the schema with `enforcement_mode: log_only` first |
| `waf` finds a multipart `_charset_` field in more forms, and no longer matches some fields that only look like one | rule `FE-ENCODING-001` is on for routes with form uploads | Check the matches of this rule after the upgrade |
| `ai_semantic_firewall` and `ai_response_guard` read the `message` of the `error` event in a Responses API stream | you inspect streamed responses | Nothing if your rules should apply to this text. Otherwise try `mode: dry_run` or `action: warn` first |
| [A sidecar sends a request again when the peer refused its stream](#sidecars-retry-requests-that-the-peer-refused) | mesh sidecars use a `retry` block or VirtualService retries | Set `retry_on_connect_failure` as you want it; expect `connection_pool_error` instead of `protocol_error` |
| An HTTP/2 upload without a `Content-Length` is not sent again when the name of its first target did not resolve. 1.3.0 sent it to the next target without its body. | you use retries on routes with such uploads | Expect the `502` of the first attempt; let the client send the upload again |
| A buffered gRPC response that the backend cuts off with `RST_STREAM` or `GOAWAY` has the class `protocol_error`, no longer `connection_reset` | you alert on `connection_reset` | Add `protocol_error` to the alerts |
| `ferrum_mesh_service_waypoint_l7_tunnel_terminations_total` has the new `reason` `response_failed` (#8254). 1.3.0 counted these tunnels as `inner_protocol_error`. | you alert on `inner_protocol_error` to notice backend failures, or match the text of the tunnel warnings | Add `response_failed`; update the text match |
| Mesh telemetry names the destination `unknown` for a request that never reached it, and names the target for one that it already had | dashboards or alerts group failed mesh requests by destination | Expect some failed requests under another destination |
| Gateways, ListenerSets and VirtualServices report `NamespaceHeld` in more cases in which their last change is not served | automation waits for `Programmed=True` or `FerrumAccepted=True` | Read the control plane's log for the refused configuration and fix it |
| `ai_semantic_cache` entries in Redis are not used again | you use `sync_mode: redis` | Expect more provider calls until the cache is warm. Old entries expire by their TTL. Gateways on 1.3.0 and 1.4.0 do not share entries |

### Restore refuses plugins on proxies that do not support them

**Breaking.** A plugin config with `scope: proxy` is attached to the proxy that
its `proxy_id` names, also when the `plugins` list of that proxy does not contain
it. In 1.3.0 the first check of `POST /restore` did not see this attachment. A
conditional restore (with `If-Match`) of a payload with, for example,
`tcp_connection_throttle` on a UDP proxy was therefore stored on MongoDB, and
answered `503` on PostgreSQL, MySQL and SQLite.

In 1.4.0 every restore refuses such a payload with `400` and lists the attachment
in `validation_errors`. `ferrum-edge validate --backup` reports the same.

**What to do.** Run the 1.4.0 `validate --backup` on an export of every namespace
before the upgrade. If it names an attachment, remove the plugin config or point
it to a proxy that supports the plugin, and take a new backup: the old one can no
longer be restored unchanged.

### MySQL refuses values that are too long

**Breaking.** Without strict mode, MySQL cuts a value that does not fit its column
and only warns. A cut JSON column cannot be read back, and then the whole
namespace no longer loads. 1.4.0 adds `STRICT_TRANS_TABLES` to the SQL mode of
its own sessions, so such a write fails and stores nothing.

**What to do.** Nothing if `SELECT @@GLOBAL.sql_mode` contains
`STRICT_TRANS_TABLES` or `STRICT_ALL_TABLES`, which is the default of MySQL 8.
Otherwise a write that seemed to work in 1.3.0 can now fail: shorten the value.
The server setting itself does not change. PostgreSQL, SQLite and MongoDB are not
affected.

### Sidecars retry requests that the peer refused

A mesh sidecar sends requests to a peer over HTTP/2 with mutual TLS. The peer can
refuse a stream with `REFUSED_STREAM`, or exclude it from a graceful `GOAWAY`. It
has then not processed the request. For requests that arrived over HTTP/1.1 or
HTTP/2, 1.3.0 did not treat this as a failure before the request was sent. 1.4.0
does:

- `retry_on_connect_failure` alone decides whether the request is sent again,
  whatever its method, `POST` included. The request must have no body, or the
  gateway must still hold all of it.
- A policy that turns `retry_on_connect_failure` off and lists `502` in
  `retryable_status_codes` no longer repeats such a request.
- Logs and metrics report `connection_pool_error` instead of `protocol_error`.

`retryOn: refused-stream` of a VirtualService asks for this retry. See
[retry.md](retry.md#sidecar-mtls-protocol-nacks).

### Custom plugins: `BackendTlsConfig` has a new field (issue #8297)

**Breaking** for some custom plugins.
`ferrum_edge::config::types::BackendTlsConfig` has a new public field,
`inline_key_components`. It caches values that the gateway derives from inline
PEM material. A custom plugin that builds the struct with every field written
out no longer compiles (`missing field inline_key_components`). Plugins that
only read the struct, or start from one of its constructors, are not affected.

**Operator action:** none, unless you build such a custom plugin. Then take the
remaining fields from a constructor, which also covers fields added later:

```rust
let tls = BackendTlsConfig {
    server_ca_cert_path: Some(ca),
    sni: Some(server_name),
    ..BackendTlsConfig::default_verify()
};
```

In a full literal, add `inline_key_components: Default::default()`. The value
never needs an update when you change the material.

## Upgrading to 1.3.0

1.3.0 is a minor release on the 1.x line. The frozen `V001` core database schema
is unchanged and 1.3.0 adds no forward migrations, so a 1.2.1 database is used as
is. ConfigSync revision `12` is unchanged; the build identity is now
`1.3.0+configsync.r12`. The matching `contracts-edge-1.3.0` release is cut from
the verified `v1.3.0` release commit after the Edge release is published; move
downstream contract pins when each consumer adopts 1.3.0.

**Upgrade if you use DTLS to backends.** Releases 1.0.0 to 1.2.1 closed every
DTLS 1.3 session to a backend 40 seconds after it started, even when it was in
use. 1.3.0 fixes this; there is nothing to configure. DTLS 1.2 sessions were not
affected.

**No setting that 1.2.1 accepts is refused.** The changes marked **Breaking.**
below refuse requests, responses or handshakes that 1.2.1 accepted. Most of them
concern malformed messages, which common clients and servers do not send.

- **Upgrading from 1.2.1 (or 1.2.0):** In-place binary/image replacement on the
  same database. First run the 1.3.0 `ferrum-edge validate` with the production
  settings. For a database or control-plane deployment, also run
  `validate --backup` on a `GET /backup` export of every namespace, and keep the
  exports for a rollback. Upgrade every CP first, then every DP immediately
  afterwards, in one maintenance window
  ([support policy](support_policy.md#control-plane--data-plane-version-skew),
  [Upgrade Order](#upgrade-order)). CP/DP require an exact ConfigSync build
  identity match (`1.3.0+configsync.r12`): an upgraded CP refuses a 1.2.x DP,
  which keeps serving its last applied configuration while it has no
  authoritative CP (bounded by `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` and
  `FERRUM_DP_CONFIG_STALE_ACTION`; see
  [Bounded last-known-good configuration age](cp_dp_mode.md#bounded-last-known-good-configuration-age)),
  so replace the DPs right after the CPs, behind a load balancer that honours
  readiness. Native mesh data planes are upgraded in the same order:
  `MeshSubscribe` refuses a peer on another major.minor version, so a 1.2.x mesh
  data plane does not accept a 1.3.0 control plane's slices (it keeps serving
  its last accepted slice) until it is upgraded too. From 1.2.0, review the
  [1.2.1](#upgrading-to-121) notes as well.
- **Upgrading from an earlier release:** Follow
  [Upgrading to 1.2.0](#upgrading-to-120) with the 1.3.0 artifacts. Read every
  `1.2.0`, `v1.2.0`, `1.2.0+configsync.r12` and `contracts-edge-1.2.0` in its
  steps as the 1.3.0 one. Then review the [1.2.1](#upgrading-to-121) notes and
  the changes below.
- **Rolling back to 1.2.1:** The database needs no change. First remove
  `cache_verified_tokens` from every `jwks_auth` config and
  `redis_local_copy_max_bytes` from every `ai_semantic_cache` config: 1.2.1
  refuses keys it does not know, on a disabled plugin config once it is
  enabled. `FERRUM_JWKS_VERIFIED_TOKEN_CACHE_MAX_BYTES` can stay; 1.2.1 ignores
  it. Roll back every CP and DP together.

### At a glance: 1.3.0

Each row names one change that can need an action. Linked rows have a section
below; the other rows are described in the [changelog](../CHANGELOG.md#130---2026-12-24).
Apart from the stored `udp_rate_limiting` attachment, `ferrum-edge validate`
cannot find these cases, because they depend on traffic or on how you use the
gateway. Test clients and backends that build protocol messages by hand, or use
an uncommon DTLS library, against 1.3.0 before the upgrade.

| Change | You are affected if | What to do |
|---|---|---|
| [A response cut short with `RST_STREAM(NO_ERROR)` fails](#responses-cut-short-with-rst_streamno_error-fail) | an HTTP/2 or gRPC backend sends this reset before it has ended its response | Fix the backend; look for `body_error_class` `protocol_error` after the upgrade |
| A chunked HTTP/1.1 body with a bare LF in its trailer section is refused **Breaking.** | a client or an HTTP/1.1 backend that builds messages by hand sends trailers and ends their lines with LF only | End every line with CRLF, as RFC 9112 requires |
| An HTTP/1.1 request head above `FERRUM_MAX_HEADER_SIZE_BYTES` (default 32 KiB, at least 8 KiB) is refused with `431` and no body more often. The limit covers the request line and all headers. 1.2.1 also refused such a head, with `431` or `400`. | a client or a monitor reads the status or the JSON body of that answer | Expect `431`, possibly without a body. Raise the limit if real requests come close to it |
| An HTTP/1.1 response head above 408 KiB is refused **Breaking.** The same holds for a request head to the Admin API. In 1.2.1 it could pass, depending on how it arrived. The limit has no setting. | a backend sends several hundred KiB of response headers | Send the data in the body, or use fewer and smaller headers |
| An HTTP/3 CORS preflight with a body behind an empty DATA frame gets `403` on a route with `grpc_method_router` (#8236) **Breaking.** In 1.2.1 the `cors` plugin answered it. | a client that is not a browser sends a body with its preflight over HTTP/3 | Send the preflight without a body |
| A DTLS 1.2 backend must pick a key exchange group that the gateway offered **Breaking.** | the backend ignores the offered groups and picks another one, for example `secp384r1` with the default `FERRUM_TLS_KEY_EXCHANGE_GROUPS` (`X25519,secp256r1`). The handshake then does not complete | Fix the backend, or add its group to `FERRUM_TLS_KEY_EXCHANGE_GROUPS`, which applies to TLS as well |
| A malformed DTLS handshake message is dropped **Breaking.** This covers extra bytes at the end of a message and an empty or malformed list in an extension that the gateway reads, such as `supported_groups`, `ec_point_formats` or `use_srtp`. 1.2.1 ignored both. | a DTLS client or backend sends such messages. The handshake then does not complete | Update or fix the DTLS library of the peer |
| `Content-Length` next to `Transfer-Encoding` is dropped from an HTTP/1.1 backend's response | a client or a response plugin reads the `Content-Length` of such a response | Let the backend send only one of the two |
| [Connections that a backend closes before the request is sent](#connections-closed-before-the-request-is-sent) have the class `connection_pool_error`, and `retry_on_connect_failure` applies | you alert on `connection_closed` or `connection_reset`, or use retries | Add `connection_pool_error` to the alerts |
| [Control planes broadcast admin writes soon](#control-planes-broadcast-admin-writes-soon) | you create resources that belong together in several requests, or load many resources one by one | Use one `POST /batch` or API spec, or `?apply=async` |
| `POST /batch` with a `udp_rate_limiting` plugin config answers `409` when the namespace already holds an invalid `udp_rate_limiting` attachment **Breaking.** It is a `400`, as before, when the first check already sees the attachment, for example because the batch also writes a `global` plugin config | the plugin is attached to a TCP or HTTP proxy in the database, for example after a direct edit | `validate --backup` finds the attachment. Attach the plugin to UDP or DTLS proxies only, or remove it |
| [Verified JWT claims stay in memory](#verified-jwt-claims-stay-in-memory) | you use `jwks_auth`, or mesh `RequestAuthentication`, and claims must not be kept | Set `cache_verified_tokens: false`, or `FERRUM_JWKS_VERIFIED_TOKEN_CACHE_MAX_BYTES=0` |
| `ai_semantic_cache` entries in Redis are not used again (#8232) | you use `sync_mode: redis` | Expect more provider calls until the cache is warm. Old entries expire by their TTL. Gateways on 1.2.1 and 1.3.0 do not share entries |
| `ai_semantic_cache` in Redis mode answers from local memory first | you delete or replace keys in Redis to change answers | Change `redis_key_prefix`, or restart the gateways; otherwise an entry is served until its `ttl_seconds` ends |
| Redis connections send commands at once (`TCP_NODELAY`) | a gateway with Redis-backed plugins runs near its CPU limit | Plan for up to 10% more gateway CPU per request on busy Redis connections |

### Responses cut short with `RST_STREAM(NO_ERROR)` fail

An HTTP/2 backend can reset a stream with the code `NO_ERROR`. When it does so
before the end of its response, the response is incomplete. 1.2.1 passed it on as
complete. 1.3.0 treats it as a failure:

- an HTTP/2 client sees its stream reset with `INTERNAL_ERROR`;
- an HTTP/1.1 connection is closed without the final chunk;
- a response that the gateway buffers becomes a `502`;
- the log has `body_error_class` `protocol_error`, and the failure counts against
  the backend, like any other reset during the response;
- a native gRPC response that the gateway buffers has the class
  `connection_reset` instead and answers `UNAVAILABLE` under HTTP `200`.

A backend that ends its response first and then sends the reset, because it does
not need the rest of the upload, is not affected.

### Connections closed before the request is sent

A backend can close a fresh HTTP/1.1 connection while the request still waits to
be sent on it. On the reqwest path, the gateway logged this as
`connection_closed` or `connection_reset`. It now logs `connection_pool_error`,
as the direct HTTP/1.1 pool already did. A first write that fails keeps its old
class. The reqwest path carries retries,
requests that body plugins still work on, and all HTTP/1.1 backend requests with
`FERRUM_POOL_HTTP1_DIRECT=false`.

Because the backend never received the request, `retry_on_connect_failure` applies
to it whatever the method, `POST` included. See [retry.md](retry.md).

### Control planes broadcast admin writes soon

In 1.2.1 an admin write on a control plane reached the data planes at the next
`FERRUM_DB_POLL_INTERVAL` tick. In 1.3.0 the write wakes the control plane's poll
loop, so the change is normally broadcast within a second.

Each request can therefore reach the data planes on its own. A route that you
create in one request and secure with a plugin in the next one is served without
that plugin for a couple of seconds. Before you upgrade, check your provisioning
scripts:

- Send resources that belong together in one
  [`POST /batch`](admin_batch_api.md) or [API spec](api_specs.md).
- For a bulk load, add `?apply=async` to every request but the last. This also
  avoids many polls and broadcasts. It narrows the gap between related requests,
  but a tick or another write can still fall between them.

A standalone MongoDB (without a configured replica set name) keeps the old timing. See
[How soon an admin write reaches the data planes](cp_dp_mode.md#how-soon-an-admin-write-reaches-the-data-planes)
for the other writes that wait for the tick.

### Verified JWT claims stay in memory

`jwks_auth` no longer repeats the signature check for a token that is used
repeatedly. This is on by default. What is accepted does not change: expiry,
key rotation and withdrawal, scopes, roles, the certificate binding and the DPoP
proof still apply to every request.

For this, the gateway keeps the verified claims in process memory. They can
include personal data, such as an email address. The token itself is not kept,
only its SHA-256. The claims stay until the token expires (`exp` plus the clock
skew), and for at most 15 minutes after the last signature check. A sweep once a
minute frees expired claims. This includes
correctly signed tokens whose request was then refused, for example for a missing
scope.

| Setting | Effect |
|---|---|
| `cache_verified_tokens: false` in a `jwks_auth` config | This instance verifies every request in full and keeps no new claims. Claims kept before the change stay until the deadlines above |
| `FERRUM_JWKS_VERIFIED_TOKEN_CACHE_MAX_BYTES=0` | The same for every instance in the process, also for the one that mesh mode generates from `RequestAuthentication`. It wins over `cache_verified_tokens: true` |
| `FERRUM_JWKS_VERIFIED_TOKEN_CACHE_MAX_BYTES` from `32768` to `1073741824` | Memory limit for the whole process; the default is `67108864` (64 MiB). Another value stops startup |

A change of the variable needs a restart. For injected sidecars, set it on the
injector, which copies it into every sidecar it injects from then on. If the
sidecars have a tight memory limit (`FERRUM_INJECTOR_SIDECAR_MEMORY_LIMIT`), lower
the cache limit as well.

### New settings

All three are optional. In 1.2.1 the two plugin options are unknown keys and the
plugin config is refused (a disabled one once it is enabled), so add them only
when every gateway and control plane that reads the configuration runs 1.3.0.

| Setting | Default | Purpose |
|---|---|---|
| `jwks_auth`: `cache_verified_tokens` | `true` | See [above](#verified-jwt-claims-stay-in-memory) |
| `FERRUM_JWKS_VERIFIED_TOKEN_CACHE_MAX_BYTES` | `67108864` | See [above](#verified-jwt-claims-stay-in-memory) |
| `ai_semantic_cache`: `redis_local_copy_max_bytes` | `0` (off) | Memory limit, at most 1 GiB per plugin instance, for copies of entries that another gateway stored in Redis. The memory comes on top of `max_total_size_bytes`. See [ai_semantic_cache.md](plugins/ai_semantic_cache.md) |

## Upgrading to 1.2.1

1.2.1 is a patch release on the 1.2 line. The frozen `V001` core database
schema is unchanged and 1.2.1 adds no forward migrations, so a 1.2.0 database is
used as is. No configuration that 1.2.0 accepts is refused. ConfigSync revision
`12` is unchanged; the build identity is now `1.2.1+configsync.r12`. The matching
`contracts-edge-1.2.1` release is cut from the verified `v1.2.1` release commit
after the Edge release is published; move downstream contract pins when each
consumer adopts 1.2.1.

- **Upgrading from 1.2.0:** In-place binary/image replacement on the same
  database. Take a `GET /backup` export first, as for every upgrade. Upgrade
  every CP first, then every DP immediately afterwards, in one maintenance
  window ([support policy](support_policy.md#control-plane--data-plane-version-skew),
  [Upgrade Order](#upgrade-order)). CP/DP require an exact ConfigSync build
  identity match (`1.2.1+configsync.r12`): an upgraded CP refuses a 1.2.0 DP,
  which keeps serving its last applied configuration while it has no
  authoritative CP (bounded by `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` and
  `FERRUM_DP_CONFIG_STALE_ACTION`; see
  [Bounded last-known-good configuration age](cp_dp_mode.md#bounded-last-known-good-configuration-age)),
  so replace the DPs right after the CPs, behind a load balancer that honours
  readiness. Native mesh data planes are upgraded in the same order (CPs before
  mesh data planes); `MeshSubscribe` checks major.minor compatibility, so
  `1.2.0` and `1.2.1` mesh peers accept each other during the rollout.
- **Upgrading from an earlier release:** Follow
  [Upgrading to 1.2.0](#upgrading-to-120) with the 1.2.1 artifacts. Read every
  `1.2.0`, `v1.2.0`, `1.2.0+configsync.r12` and `contracts-edge-1.2.0` in its
  steps as the 1.2.1 one. Then review the changes below.
- **Rolling back to 1.2.0:** Neither the database nor the configuration needs a
  change. Roll back every CP and DP together.

These fixes change a limit or a default. Apart from
`FERRUM_MESH_XDS_CONNECT_TIMEOUT_SECONDS`, the limits have no setting.

| Change | You are affected if | What to do |
|---|---|---|
| The sample `docker-compose.yml` publishes the control plane's gRPC port `50051` on `127.0.0.1` only. 1.2.0 published it on every host interface. | you run the `cp-dp` profile of the sample and a data plane on another host connects to that port | Configure [TLS on the control plane](cp_dp_mode.md) and publish the port explicitly. The control plane has one listener, so also change the URL of every data plane to `https://`, both of the sample's included, with a name the certificate covers and, if needed, the CA to trust |
| `FERRUM_MESH_XDS_CONNECT_TIMEOUT_SECONDS=0` no longer means that connecting has no limit. It removes only the separate TCP limit. The whole connection (name resolution, TCP, TLS, sending the HTTP/2 preface) is limited to 20 seconds, or to the value plus 10 seconds when that is longer. | you set `0`, or connecting to the mesh control plane over `xds` or `stock_xds` takes longer than 20 seconds | Set the value to the longest connect time you expect; the limit is then 10 seconds longer |
| A native `MeshSubscribe` connection is limited to 20 seconds in the same way. | connecting to the control plane takes longer than that | Check the network path and the control plane |
| A data plane waits at most 30 seconds, not 150, for the control plane's answer to `Subscribe`. The control plane builds the snapshot before it answers; the transfer is not part of the limit. | your control plane needs longer than 30 seconds to build a snapshot. The data plane then logs `ConfigSync Subscribe was not answered within 30s`, retries and fails over, and keeps serving its last configuration | Check the load on the control plane |
| A SPIRE agent has 60 seconds to send its first message on a stream, and an open stream ends when the agent does not answer a keepalive (sent every 330 seconds, 20 seconds to answer). Before, neither had a limit. | you use SPIRE and the agent stalls or needs longer than that. Ferrum now logs the failure, increments `ferrum_mesh_cert_rotation_failures_total`, sets `ferrum_mesh_ca_health` to `0` and reconnects; the current SVID keeps serving. At startup the first SVID must still arrive within 30 seconds, as before | Check the SPIRE agent. An alert on these metrics can now fire where 1.2.0 reported nothing |

The other fix needs no action: a request that is handed to an HTTP/2 connection
while that connection closes now fails at once instead of waiting for a timeout.
This is the known issue of 1.2.0 that could delay a data plane's reconnect by up
to 150 seconds. All details are in the [changelog](../CHANGELOG.md#121---2026-12-23).

## Upgrading to 1.2.0

1.2.0 is a minor release on the 1.x line. The frozen `V001` core database
schema is unchanged and 1.2.0 adds no forward migrations, so a 1.1.1 database is
used as is. ConfigSync revision `12` replaces revision `10`; the build identity
is now `1.2.0+configsync.r12`. The matching `contracts-edge-1.2.0` release is cut
from the verified `v1.2.0` release commit after the Edge release is published;
move downstream contract pins when each consumer adopts 1.2.0.

**This release refuses some configurations that 1.1 accepted.** When 1.2.0 was
released, the support policy reserved that for a major release. 1.2.0 made an
exception because the earlier reading of these values was unsafe or wrong; the
policy now [has a rule for this case](support_policy.md#tighter-validation). The table [At a glance](#at-a-glance) and the sections below name
every such value, how to find it and how to fix it.

- **Upgrading from 1.1.1 (or 1.1.0):** In-place binary/image replacement on the
  same database. Some configurations that 1.1.1 accepted are now refused, so
  first run the 1.2.0 `ferrum-edge validate` with the production settings, and
  `validate --backup` on a `GET /backup` export of every namespace for a
  database or control-plane deployment. Keep the exports for a rollback. Upgrade
  every CP first, then every DP immediately afterwards, in one maintenance
  window ([support policy](support_policy.md#control-plane--data-plane-version-skew),
  [Upgrade Order](#upgrade-order)). CP/DP require an exact ConfigSync build
  identity match (`1.2.0+configsync.r12`): an upgraded CP refuses a 1.1.x DP,
  which keeps serving its last applied configuration while it has no
  authoritative CP (bounded by `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` and
  `FERRUM_DP_CONFIG_STALE_ACTION`; see
  [Bounded last-known-good configuration age](cp_dp_mode.md#bounded-last-known-good-configuration-age)),
  so replace the DPs right after the CPs, behind a load balancer that honours
  readiness. Native mesh data planes are upgraded in the same order:
  `MeshSubscribe` refuses a peer on another major.minor version, so a 1.1.x mesh
  data plane does not accept a 1.2.0 control plane's slices (it keeps serving
  its last accepted slice) until it is upgraded too.
- **Upgrading from 1.0.1:** The same steps. Review the
  [1.1.0](#upgrading-to-110) and [1.1.1](#upgrading-to-111) notes below as well.
- **Upgrading from 0.9.21:** Follow the full [Upgrading to 1.0.0](#upgrading-to-100)
  procedure below with the 1.2.0 artifacts. Read every `1.0.1` and `v1.0.1` in it
  as `1.2.0` and `v1.2.0`, including custom-plugin rebuilds, `openapi.yaml`, Helm
  `appVersion` images, the `1.2.0+configsync.r12` build identity, and
  `contracts-edge-1.2.0`. Then review the 1.1.0, 1.1.1 and 1.2.0 notes.
- **Rolling back to 1.1.1:** The database needs no change. First remove
  configuration that 1.1.1 does not know, for example the `jwks_auth` provider keys
  `allow_id_tokens`, `required_token_types` and `required_claims`. Roll back every
  CP and DP together. A 1.1.1 data plane does not start without
  `FERRUM_ADMIN_JWT_SECRET`: if you removed it, first give every data plane a random
  value of at least 32 characters that no control plane uses. On nodes with eBPF
  capture, follow
  [Downgrading below this release](#ebpf-node-agent-per-pod-capture-and-guard-survive-the-node-agent).

### At a glance

Each row names one change that can need an action. Linked rows have a section below; the
other rows are described in the [changelog](../CHANGELOG.md#120---2026-12-22).

**Startup, settings and the config database**

| Change | You are affected if | What to do |
|---|---|---|
| [ACME auto-renew needs an `acme` build](#acme-auto-renew-is-refused-on-a-build-without-the-acme-feature-7705) **Breaking.** | you set `FERRUM_ACME_AUTO_RENEW_ENABLED=true` on a published image or binary | Remove the setting or set it to `false`; keep renewing certificates out of band |
| [TLS store limits and instance id are checked](#invalid-tls-store-limits-and-instance-ids-stop-startup-7710) **Breaking.** | you set a `FERRUM_TLS_STORE_*`, `FERRUM_TLS_MANAGED_*` or `FERRUM_TLS_ACME_*` limit to an invalid value | Run the new `ferrum-edge validate`; fix or unset the key |
| [DTLS must fit the TLS policy](#a-tls-policy-that-dtls-cannot-use-stops-startup-8097) **Breaking.** | you use DTLS and changed `FERRUM_TLS_CIPHER_SUITES` | Keep an `ECDHE-ECDSA-*` suite, or TLS 1.3 only with a TLS 1.3 suite |
| [FIPS mode refuses database passwords](#fips-mode-refuses-password-login-to-postgresql-and-mysql-8110) **Breaking.** | you run `FERRUM_FIPS_MODE=enforce` with PostgreSQL or MySQL | Switch the database login to a client certificate before the upgrade |
| [Database URLs with TLS parameters the driver does not use](#postgresql-and-mysql-urls-with-ineffective-tls-parameters-are-refused) **Breaking.** | your PostgreSQL or MySQL URL carries TLS parameters, or selects `verify-ca` without a CA | Run the new `ferrum-edge validate` with the production settings; correct the URL |
| [`backend_path` and target `path` are paths only](#backend-path-with-a-query-fragment-or-whitespace-is-refused-7678) **Breaking.** | one of them contains `?`, `#` or whitespace | Run the check in the section before the upgrade; percent-encode or remove the characters |
| [Regular expressions have size limits](#configured-regular-expressions-have-size-limits) **Breaking.** | you configure very large patterns, or very many | Run the new `ferrum-edge validate`, or `validate --backup` for a database |
| `validate` refuses what a mesh `run` refuses (#7766) | you run `validate` without the gateway SVID files, or with a mesh document `run` cannot prepare | Mount the files, or leave the SVID variables unset in that step |
| [Container images preset no listener ports](#container-images-no-longer-preset-listener-ports-issue-7676) **Breaking.** | you mount a settings file that sets a proxy or admin port | Remove the key, or update published ports, Service ports and probes |
| Data planes count the age of the control plane's data (#7639) | a control plane can lose its database for longer than `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` (default 3600) | Configure more than one control plane, or raise the bound |
| `POST /restore` on a standalone MongoDB answers `409` | you restore without conditions on MongoDB without a replica set | Use a replica set, or stop the gateways that poll the database and pass `?confirm_non_atomic=true` |

**Sign-in, certificates and tenants**

| Change | You are affected if | What to do |
|---|---|---|
| `jwks_auth` refuses OpenID Connect ID tokens **Breaking.** | clients send ID tokens as API credentials | Send access tokens, or set `providers[].allow_id_tokens: true`. Data planes on 1.1.1 refuse the new keys, so add them after the upgrade |
| Data planes need no admin secret | your data planes hold the control plane's `FERRUM_ADMIN_JWT_SECRET` | Remove it from every data plane, then rotate it on every control plane replica |
| `redis_key_prefix` must stay inside the namespace | namespace-bounded operators configure Redis-backed plugins | Omit the key, or set it to the namespace or to a value that starts with `<namespace>:`; review the stored prefixes after the upgrade |
| [mTLS listeners do not resume sessions](#mtls-listeners-do-a-full-handshake-on-every-connection) | clients present certificates and open many short connections | Keep connections open; renew client certificates before they expire |
| [Backend sessions end with the certificate](#backend-tls-sessions-end-with-the-server-certificate) | a backend serves an expired certificate | Renew it before the upgrade |
| Gateway `spec.tls.frontend` validation is refused **Breaking.** | a Gateway sets `spec.tls.frontend` with a `validation` block | Remove the block (the listener then checks no client certificate), or use the gateway-wide client CA options in [frontend_tls.md](frontend_tls.md) |
| [Listener certificates fail per listener](#gateway-api-listener-certificates-fail-per-listener) | your data planes serve Gateway API TLS listeners | Grant `get` on the listener Secrets; renew certificates before they expire |
| [Chart RBAC and metric for listener certificates](#gateway-api-data-planes-secret-rbac-a-withdrawn-listener-metric-and-retries-while-disconnected-8061) | you use the `ferrum-gateway` chart with Gateway API TLS listeners | Enable `gatewayApi.secretReaderRbac` and list the Secrets; alert on the new metric |

**Requests, headers and HTTP plugins**

| Change | You are affected if | What to do |
|---|---|---|
| An omitted plugin `config` is stored as `{}` (#7745) | tools create plugin configs without `config`, or validate against `openapi.yaml` | Send `config`; the schema now requires it for ten more plugins that always refused its omission, such as `cors` and `request_transformer` |
| [WebSocket beside `serverless_function` or `ai_request_guard`](#websocket-upgrades-are-refused-on-routes-with-a-serverless-function-or-ai-request-guard) **Breaking.** | such a route also serves WebSocket | Move WebSocket traffic to its own route |
| [`HEAD` loses `Content-Length`](#head-responses-lose-content-length-under-response_transformer-body-rules-7652) **Breaking.** | downloads share a route with `response_transformer` body rules | Keep body rules off download routes |
| [gRPC handling follows the response](#grpc-handling-follows-the-response-not-only-the-request-label) **Breaking.** | a gRPC route answers plain HTTP, or carries AI response plugins | Serve native gRPC and WebSocket from routes without those plugins, or enroll the methods |
| [New error class `backend_protocol_mismatch`](#requests-in-an-http-version-the-backend-does-not-serve-have-their-own-error-class) | you alert on `error_class`, or rely on passive health for backends that never worked | Update alerts; add active health checks |
| Timeout during an open upload answers `408` | routes carry open request streams (client-streaming or bidirectional gRPC, duplex uploads) | Configure active health checks on their upstreams |
| `backend_read_timeout_ms` holds beside a gRPC deadline (#7810) | gRPC streams are idle for longer than `backend_read_timeout_ms` (default 30 s) | Raise it, or set `0`, on those routes |
| An empty upstream answers `503` (#7778) | a proxy with `upstream_id` relied on its own `backend_host` as a fallback | Put the fallback target in the upstream |
| [Consistent hashing follows weights](#consistent-hashing-honours-target-weights-8058) | targets of a `consistent_hashing` upstream have different weights | Expect one remap of hashed keys at the upgrade |
| [More metadata addresses are refused](#more-metadata-addresses-are-refused-as-backends-by-default) | you use one of these addresses, such as `168.63.129.16`, as a backend | Add the exact address to `FERRUM_BACKEND_ALLOW_CIDRS` |
| [`content_type` and `content_encoding` are removed](#underscore-spellings-of-content-type-and-content-encoding-are-no-longer-forwarded) | clients send these spellings | Send the hyphenated names |
| [Underscore spellings of hop-by-hop headers are removed](#underscore-spellings-of-hop-by-hop-request-headers-are-no-longer-forwarded-8053) | clients, plugins or `mcp_gateway` headers use such names | Use application-specific names; rename the `mcp_gateway` header |
| [The same rule for trailers and credentials](#underscore-spellings-are-matched-in-request-trailers-and-credential-strips) | a backend reads such a trailer or credential header | Use application-specific names |
| Underscore spellings of `X-Forwarded-*` are removed | a backend relies on receiving `X_Forwarded_For`, `X_Real_IP` or a similar name | Read the hyphenated headers the gateway sends |
| [Header and query rules cover every spelling](#request-header-and-query-rules-cover-every-spelling-of-a-name) | a rule names a header that clients also send with `_` | Name that spelling in a rule if the backend needs it |
| [Any `Early-Data` field means early data](#any-early-data-field-marks-an-http11-or-http2-request-as-early-data) | you set `FERRUM_TLS_EARLY_DATA_METHODS` and a proxy in front sends `Early-Data: 0` | Let that proxy omit the field |
| [Validators accept UTF-8 only](#validators-refuse-a-body-in-an-encoding-they-cannot-read) **Breaking.** | `openapi_validator` or `body_validator` see other charsets | Send UTF-8; try `enforcement_mode: log_only` first |
| [Strict multipart and form bodies](#openapi_validator-accepts-one-reading-of-a-multipart-or-form-body) **Breaking.** | clients build multipart bodies by hand | Try `enforcement_mode: log_only` first |
| [Object form fields are read as objects](#openapi_validator-reads-an-object-form-field-as-that-object) **Breaking.** | a multipart schema has object properties | Check the schema against the new rule in `log_only` mode |
| [`graphql` accepts one UTF-8 JSON body](#graphql-accepts-only-a-utf-8-json-body) | clients put the query in the URL or use another `Content-Type` | Send the whole request as `application/json` |
| [`request_transformer` refuses bodies it cannot read](#request_transformer-body-rules-refuse-a-json-body-they-cannot-read) | clients send compressed or non-UTF-8 JSON to a route with body rules | Add `compression` with `decompress_request: true`; send UTF-8 |
| [`grpc_message` is logged for buffered gRPC-Web](#buffered-grpc-web-responses-log-the-backends-grpc-message-8099) | backend messages must not reach your logs | Drop the metadata key in the log pipeline |
| gRPC-Web framing from a backend ends in `INTERNAL` | a backend behind `grpc_web` answers native gRPC with gRPC-Web frames | Let the backend answer in native gRPC |
| Oversized headers to HTTP/3 backends answer `431` | you alert on `error_class` | Add `request_header_too_large` |
| Chargeback `received_at` is a string (#7643) | you read the sink's rows or spool files yourself | Accept a decimal string of seconds; drain old spool files as the plugin documentation describes |
| Chargeback `spool.dir` is checked (#7660) | `spool.dir` starts with `./`, or has a `..` component, also in an absolute path | Remove the leading `./` and write the path without `..` |
| Query string in `clickhouse.url` is deprecated (#7660) | your `clickhouse.url` has `?` or `#` | Move the settings to `clickhouse.insert_query_params` |
| Custom plugins | you build custom plugins | Rebuild against 1.2.0. A new warning at startup names each request-phase plugin that gRPC or WebSocket requests skip; see [CUSTOM_PLUGINS.md](../CUSTOM_PLUGINS.md) |

**AI, MCP and A2A plugins**

| Change | You are affected if | What to do |
|---|---|---|
| [The body decides, not the `Content-Type`](#ai-request-policies-judge-json-sent-without-a-json-content-type) | clients send JSON under another label, or not in UTF-8 | Send `application/json` in UTF-8; keep these plugins off upload routes |
| [Member names in another letter case are refused](#ai-and-mcp-requests-with-member-names-in-another-letter-case-are-refused) **Breaking.** | clients send `Messages` or `Model` | Send the provider's exact names |
| gRPC-Web bodies are read without `grpc_web` | such uploads pass a route with one of these plugins and without `grpc_web` | Add `grpc_web`, or keep large uploads off the route |
| `ai_tool_governor` refuses Bedrock event streams | `streaming_response_tool_calls` is on in enforce mode | Use `dry_run` or turn the option off on that route |
| [Documents, tool results and batches are read](#ai-request-plugins-read-attached-documents-tool-results-and-batches) | requests carry documents, or are batches | Check `token_limit` against the largest batch; try warn or `dry_run` first |
| [Text beside a completion prompt is read](#ai-request-plugins-read-the-text-beside-a-completion-prompt) | clients send `suffix` or templates | Raise `max_prompt_characters` if needed; extend a configured `request_json_paths` |
| [Answer schemas and template arguments are read](#ai-request-plugins-read-answer-schemas-and-template-arguments) | clients send answer schemas or `chat_template_kwargs` | Raise `max_prompt_characters` if needed; extend a configured `request_json_paths` |
| [Whole tool definitions are read](#ai-request-plugins-read-whole-tool-definitions) | clients send tool definitions | Watch the decisions in warn mode first; extend a configured `request_json_paths` |
| [`ai_tool_governor` checks every tool name](#ai_tool_governor-checks-every-name-in-a-tool-definition) | `inspect.request_tool_definitions` is on | Try `mode: dry_run` first; add the missing keys or globs |
| [Output limits cover more fields](#ai-output-limits-read-ollama-and-other-native-cap-fields) | you limit output tokens for Ollama, llama.cpp, Bedrock or Vertex | Raise `max_tokens_limit` where clients need more; set `supported_schema: ollama` on renamed paths |
| [Token budgets count more output](#ai-token-budgets-cover-more-stream-forms-and-unreported-output) | you use `ai_rate_limiter` with streams that report no usage | Send `stream_options.include_usage: true` and an output cap |
| [More response shapes are read](#ai-response-plugins-read-more-provider-shapes-and-streams) | you enforce rules on AI responses | Try warn or `dry_run` first; scope the plugins to AI routes |
| [The firewall reads reasoning and refusals](#ai_semantic_firewall-evaluates-the-text-beside-the-answer) | response inspection is on | Try `dry_run` first; list `response_json_paths` to leave a text out |
| [Hosted-tool results are read](#ai-response-plugins-read-hosted-tool-results-of-the-responses-api) | you use the Responses API with provider-run tools | Try `dry_run` or warn first; extend a configured `response_json_paths` |
| [Sources, image prompts and errors are read](#ai-response-plugins-read-the-texts-beside-a-responses-api-answer) | you use the Responses API | Try `dry_run` or warn first |
| [Transcript hashes cover decoded text](#ai_transcript_audit-hashes-the-decoded-text-of-a-compressed-response) | a collector checks `response_hash` | Teach it the new values; decompress before you recompute |
| [MCP resource denies cover every spelling](#mcp_gateway-resource-denies-cover-every-spelling-of-a-resource) | you deny MCP resources | Add an `allow` for a resource that must stay readable |
| [A2A method policy uses the backend path](#a2a_gateway-decides-grpc-methods-on-the-backend-path) | clients reach A2A over gRPC through a prefixed route | Add the methods to `policy.methods` |
| [A2A checks the final body on rewritten routes](#a2a_gateway-checks-the-final-json-rpc-body-on-rewritten-routes) | a transform changes the JSON-RPC method | Allow the resulting method |

**HTTP/2, HTTP/3, TCP and UDP**

| Change | You are affected if | What to do |
|---|---|---|
| [CONNECT-UDP follows subset and port rules](#connect-udp-routes-stay-inside-their-upstream-subset-and-port-lane) **Breaking.** | clients open tunnels to targets outside the route's subset or port | Label the target into the subset, or add a route |
| [CONNECT-UDP tunnels end with their target](#connect-udp-tunnels-end-when-service-discovery-withdraws-their-target) | tunnels stay open while discovery changes targets | Let clients open a new tunnel |
| [UDP and DTLS sessions end with their target](#udp-and-dtls-proxy-sessions-end-when-their-target-is-withdrawn) | long-lived flows outlive their target | Expect a new session; check alerts on `gateway_policy` |
| [Stream proxies refuse mesh-only targets](#tcp-udp-and-dtls-proxies-refuse-targets-that-need-a-mesh-transport) **Breaking.** | a stream proxy uses `service_discovery.provider: mesh` | Give it another discovery provider or static `targets` |
| [HTTP/3 backend uploads are bounded](#streamed-uploads-to-an-http3-backend-are-bounded-by-backend_read_timeout_ms) | uploads take longer than `backend_read_timeout_ms` (default 30 s) | Raise it on those routes, or set `0` |
| [HTTP/3 clients must keep reading](#http3-clients-that-stop-reading-are-cut-off) | HTTP/3 clients pause a response for 60 seconds or more | Raise `FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS` |
| A failed HTTP/3 request keeps the target on HTTP/3 | the target's TCP side was never proven by a probe | After fixing the backend, run `POST /backend-capabilities/refresh` if it should use TCP |
| [Idle HTTP/2 connections are pinged](#idle-pooled-http2-connections-are-pinged) | you raised the pool idle timeout for a gRPC backend that limits PINGs | Raise the keep-alive interval on its proxies |

**Kubernetes routes and Helm charts**

| Change | You are affected if | What to do |
|---|---|---|
| [Conflicting routes are refused](#conflicting-kubernetes-routes-are-refused-instead-of-published-8052) **Breaking.** | two routes claim one host and path, or one port | After the upgrade look for `Accepted=False` and `FerrumAccepted=False`, and for `Conflicted=True` on TCPRoutes and UDPRoutes; separate the routes |
| [Oversized routes are refused one by one](#per-route-admission-for-oversized-kubernetes-route-expansions-and-dispatch-configs) | a route has more than 1000 targets, a path above 500 bytes, or very many rules | Split the route |
| [Routes with invalid values are refused one by one](#kubernetes-routes-with-values-the-data-plane-refuses-are-refused-one-by-one) | a redirect, rewrite, CORS or header filter has an unusual value | Correct the value the condition names |
| [Status `NamespaceHeld`](#kubernetes-status-reports-a-namespace-the-controller-did-not-publish-8102) | automation waits for `Programmed` or `FerrumAccepted` | Fix the resource named in the control plane's log |
| [Hostless routes serve every listener](#a-hostless-httproute-is-served-on-every-listener-it-attaches-to-7845) | a Gateway mixes listeners with and without a hostname | Set `sectionName` or `port` to limit a route; update dashboards that name proxy ids |
| Hostless and hostname routes on one path conflict | both exist on one path and port of a Gateway's namespace | Keep one, or use distinct paths; the older route serves |
| Long VirtualService names change one id | a proxy id of an `http[]` route has 235 to 254 characters | Update dashboards that name the id |
| Chart: `streamPorts` must not collide (#7803) | `streamPorts` repeats a built-in port or name | Remove the entry before `helm upgrade` |
| Chart: plaintext admin needs a NetworkPolicy (#7801) | you set `admin.allowInsecureHttp=true` | Set `networkPolicy.enabled=true`, or `admin.externalNetworkPolicy=true` for your own policy |
| A kubeconfig with a cluster proxy is refused | your kubeconfig sets `proxy-url` for the cluster | Remove it; Ferrum never supported it |

**Mesh**

| Change | You are affected if | What to do |
|---|---|---|
| [Injected sidecars capture IPv6](#injected-sidecars-capture-ipv6-by-default) **Breaking.** | injected pods have IPv6 addresses | Check IPv6 clients and egress; re-create the pods |
| [Ambient captures outbound IPv6](#ambient-captures-outbound-ipv6-by-default) **Breaking.** | pods enrolled by the node agent have IPv6 addresses | Upgrade the Ambient proxy before the node agent |
| [Only the sidecar uses its ports](#only-the-sidecar-accepts-connections-on-its-ports-8115) **Breaking.** | an application container listens on `15001`, `15006`, `15020` or `9000` | Move the listener; re-create injected pods |
| [eBPF: port `15001` belongs to the proxy](#ebpf-capture-keeps-the-outbound-capture-port-for-the-proxy) **Breaking.** | an application in an enrolled pod listens on it | Move the listener before the upgrade |
| [eBPF: capture stays while the agent restarts](#ebpf-node-agent-per-pod-capture-and-guard-survive-the-node-agent) | you run the node agent with `captureMode: ebpf` | Un-mesh pods before you remove Ferrum from a node; delete the pins after a downgrade |
| Node-agent `iptables` fallback is deprecated (#7851) | you set `FERRUM_NODE_AGENT_FALLBACK_MODE=iptables` | Use `fail`; keep workloads that need capture off nodes without eBPF support |
| [Sidecar admin and probe ports serve both families](#sidecar-admin-and-probe-listeners-serve-both-address-families) | a sidecar relied on `net.ipv6.bindv6only=1`, or another process holds port `15020` | Bind a specific address; move the other listener |
| Sidecars adopt a stricter mTLS mode once | a selector policy makes a workload `STRICT` | Give the sidecar a TLS identity and a client CA; use one service account per workload |
| EgressGateway requires client certificates | clients without a certificate use an EgressGateway under `PERMISSIVE` | Give the clients a mesh identity |
| `outboundTrafficPolicy` in the `istio` ConfigMap applies (#7808) | your `istio` ConfigMap sets it | Check the mode before the upgrade: it overrides `FERRUM_MESH_OUTBOUND_TRAFFIC_POLICY`, in both directions |
| `protocol: HTTPS` in a ServiceEntry gets TLS | an EgressGateway serves such a port in plaintext today | Declare the port `HTTP` if the destination expects plaintext |
| NodeWaypoint UDP uses the destination's policies | `FERRUM_MESH_NODE_WAYPOINT_UDP_LISTENERS_ENABLED=true` with AuthorizationPolicies | Write UDP policies on the destination workload or its namespace |
| [ServiceWaypoint bindings need a class](#servicewaypoint-bindings-without-a-class-refuse-enforcing-gatewayclass-policies) | an enforcing policy targets a `GatewayClass` | Record the class on each binding before you upgrade the control plane |
| [TCP and TLS routes stay in their namespace](#tcp-and-tls-virtualservice-routes-apply-in-their-own-namespace) **Breaking.** | a VirtualService with `tcp[]` or `tls[]` serves clients in other namespaces | Add a VirtualService in each client namespace |
| [The Istio Gateway decides about TCP and TLS routes](#an-istio-gateway-decides-which-tcp-and-tls-routes-its-data-planes-serve) **Breaking.** | `tcp[]` or `tls[]` routes name a gateway | Declare the port and hosts in the Gateway; extend self-managed RBAC first |
| [One ServiceEntry owns a host](#the-oldest-serviceentry-supplies-a-contested-external-host): the gateway's namespace first, then the root namespace, then the oldest | namespaces declare the same external host | Keep one entry per host, or restrict `exportTo` |
| [Trust-domain aliases form one set](#trust-domain-aliases-apply-only-between-equivalent-trust-domains) | you set `FERRUM_MESH_TRUST_DOMAIN_ALIASES` | List every trust domain of your own mesh |
| [Mesh DNS keeps names in their namespace](#mesh-dns-answers-a-services-name-only-from-its-own-namespace) | a ServiceEntry declares a cluster name of another namespace | Declare it in that namespace or in the mesh root namespace |
| [Invalid mesh objects are refused one by one](#invalid-mesh-objects-are-refused-one-by-one) | you use Istio resources | After the upgrade look for `FerrumAccepted=False` |
| [Remote-cluster URLs are screened](#mesh-federation-and-remote-discovery-urls-wider-ssrf-screen-8055) **Breaking.** | a federation or discovery URL names a reserved address | Use a hostname or a unicast address |
| [HBONE tunnels end after one hour](#inbound-hbone-tunnels-end-at-the-authenticated-stream-maximum-lifetime-7764) | connections through the mesh stay open for more than an hour | Let clients reconnect, or raise `FERRUM_AUTHENTICATED_STREAM_MAX_LIFETIME_SECONDS` |
| [Sidecars reach admitted namespaces](#sidecars-reach-services-their-egress-admits-in-another-namespace-7859) | `Sidecar` egress admits another namespace that must stay unreachable | Narrow the egress hosts |
| [Mesh metrics have a `reporter` label](#mesh-metrics-gain-a-reporter-label-8057) **Breaking.** | you query mesh metrics in your own rules or dashboards | Add `reporter="source"` or `reporter="destination"` |
| [Cross-cluster calls name the destination](#cross-cluster-callers-name-the-destination-principal-8094) | a query selects `destination_principal="unknown"` | Select by trust domain or `destination_service` |

### ACME auto-renew is refused on a build without the `acme` feature (#7705)

**Who is affected:** every `database`, `file` or `dp` deployment that sets
`FERRUM_ACME_AUTO_RENEW_ENABLED=true` (in the environment, a chart value or
`ferrum.conf`) and runs a binary built without the optional `acme` Cargo
feature. Every published release image and binary, including the `-ebpf` and
`-ebpf-tools` variants, is built without it. Such a binary has no ACME renewal
scheduler: up to 1.1.1 it logged one WARN at startup and renewed nothing. It
now **refuses to start**. `ferrum-edge validate` exits non-zero with:

```text
Validation error: Settings validation failed: FERRUM_ACME_AUTO_RENEW_ENABLED=true requires a build with the `acme` Cargo feature; this binary was built without it, so it has no renewal scheduler and certificates would silently stop renewing
```

and `ferrum-edge run` logs the same message after `Configuration error:` and
exits with status `1` before binding any listener. Other modes already refused
the flag (#7251);
on a build without `acme` they now report this message instead.

**How to check before upgrading:** look for the flag wherever the gateway's
settings come from, for example:

```bash
env | grep FERRUM_ACME_AUTO_RENEW_ENABLED
grep -n FERRUM_ACME_AUTO_RENEW_ENABLED /path/to/ferrum.conf
kubectl get deploy,sts,ds,configmap -A -o yaml | grep -n -A1 FERRUM_ACME_AUTO_RENEW_ENABLED
```

or run the new binary's `ferrum-edge validate` with the production settings
(same environment and `-s`/`FERRUM_CONF_PATH` file) and look for the message
above.

**How to fix:** on a published image, remove `FERRUM_ACME_AUTO_RENEW_ENABLED`
or set it to `false`. Nothing changes at runtime, because those images never
renewed anything with it; keep renewing `acme://` certificates out of band and
re-import them. A build with the feature
(`docker build --build-arg FEATURES=acme,cloud-secrets .` or
`cargo build --release --features acme,cloud-secrets`; see
[configuration.md](configuration.md#tls-material-sources)) accepts the flag and
runs the scheduler, but the scheduler renews only certificates that carry an
ACME account whose credentials Ferrum has stored (in `acme-accounts.json` or on
a previous order for that certificate) and skips the rest, for example
certificates imported without their account. Keep the external renewal in
place until the acme build has renewed each certificate (see
[admin_api.md → ACME-Issued Certificates](admin_api.md#acme-issued-certificates)).

### Invalid TLS store limits and instance ids stop startup (#7710)

**Who is affected:** a deployment in any mode that sets one of these keys (in
the environment, a chart value or `ferrum.conf`) to a value the documentation
already called invalid. Up to 1.1.1 these keys were read only when the managed
TLS store, the ACME store or a renewal lease was first used, so the bad value
passed `ferrum-edge validate` and startup and failed later (ACME and
managed-store requests failed, and renewal scans warned every interval and
never renewed). They are now checked with the other settings, so the process
**refuses to start**, even if it never uses those stores:

| Key | Now refused |
|-----|-------------|
| `FERRUM_TLS_STORE_MAX_DOCUMENT_BYTES` | not a whole number (including empty or negative); below `1024` (including `0`) |
| `FERRUM_TLS_MANAGED_MAX_RECORDS` | not a whole number (including empty or negative); `0` |
| `FERRUM_TLS_ACME_MAX_CERTIFICATES` | not a whole number (including empty or negative); `0` |
| `FERRUM_TLS_ACME_MAX_ACCOUNTS` | not a whole number (including empty or negative); `0` |
| `FERRUM_TLS_ACME_TERMINAL_ORDER_HISTORY` | not a whole number (including empty or negative); `0` stays valid |
| `FERRUM_TLS_STORE_INSTANCE_ID` | set but empty; longer than 128 characters; any character other than ASCII letters, digits, `-`, `_`, `.`, `:` |

Values above a key's hard maximum still clamp down, and an unset key keeps its
default. `ferrum-edge validate` exits non-zero with `Validation error: Settings
validation failed:` followed by the reason, and `ferrum-edge run` logs the
reason after `Configuration error:` and exits with status `1` before binding
any listener. The reason names the key and never the value, for example:

```text
Validation error: Settings validation failed: FERRUM_TLS_MANAGED_MAX_RECORDS must be at least 1; 0 is not unlimited
Validation error: Settings validation failed: FERRUM_TLS_ACME_MAX_ACCOUNTS must be a whole number; the configured value is not
Validation error: Settings validation failed: FERRUM_TLS_STORE_INSTANCE_ID is invalid: must not be empty
```

**How to check before upgrading:** run the new binary's `ferrum-edge validate`
with the production settings (same environment and `-s`/`FERRUM_CONF_PATH`
file), or list where the keys are set and compare each value with the table:

```bash
env | grep -E 'FERRUM_TLS_(STORE_MAX_DOCUMENT_BYTES|MANAGED_MAX_RECORDS|ACME_MAX_CERTIFICATES|ACME_MAX_ACCOUNTS|ACME_TERMINAL_ORDER_HISTORY|STORE_INSTANCE_ID)='
grep -nE 'FERRUM_TLS_(STORE_MAX_DOCUMENT_BYTES|MANAGED_MAX_RECORDS|ACME_MAX_CERTIFICATES|ACME_MAX_ACCOUNTS|ACME_TERMINAL_ORDER_HISTORY|STORE_INSTANCE_ID)' /path/to/ferrum.conf
```

**How to fix:** remove the key to use its default, or set a valid value (see
the rows in [configuration.md](configuration.md)). A set-but-empty variable
counts as set: unset it rather than exporting it empty.

### A TLS policy that DTLS cannot use stops startup (#8097)

**Breaking.** The DTLS stack signs with ECDSA certificates only and has no
post-quantum group, so some `FERRUM_TLS_*` policies leave DTLS with nothing to
negotiate. The documentation already called that a startup failure, but 1.1.1
started anyway: a DTLS listener was never opened (one warning, and a
`frontend_dtls_build_failed` entry in `/overload`), and a proxy with a `dtls`
backend opened its listener and then failed every session.

**Who is affected.** A deployment that uses DTLS, and either

- enables TLS 1.2 while every TLS 1.2 suite in `FERRUM_TLS_CIPHER_SUITES` is
  `ECDHE-RSA-*`, or
- has no suite in `FERRUM_TLS_CIPHER_SUITES` for any enabled version.

The defaults are not affected. Whether DTLS is in use is decided like this:

| DTLS use | What happens now |
|----------|------------------|
| `FERRUM_DTLS_CERT_PATH` and `FERRUM_DTLS_KEY_PATH` are both set, with or without a DTLS proxy | `file`, `database`, `dp` and `mesh` refuse to start with ``Invalid TLS policy for DTLS`` |
| A `udp` proxy has a `dtls` backend | `file`, `database` and `mesh` refuse to start. A `dp` logs the failure and does not open that listener. A config reload reports `backend_tls_invalid` for it |

**How to check before upgrading.** Run the new binary's `ferrum-edge validate`
with the production settings. It covers the certificate case in every mode, and
the backend case for a file-mode config. For `database` and `dp` with `dtls`
backends, compare `FERRUM_TLS_CIPHER_SUITES` with the two conditions above.

**How to fix.** Add the matching `ECDHE-ECDSA-*` suite, set
`FERRUM_TLS_MIN_VERSION=1.3` with a TLS 1.3 suite in the list, or unset the DTLS
certificate if nothing uses it. See
[DTLS and the TLS policy](tcp_udp_proxy.md#dtls-and-the-tls-policy).

The same check covers the new opt-in group: a list with only `X25519MLKEM768`
is refused where DTLS is in use.

### FIPS mode refuses password login to PostgreSQL and MySQL (#8110)

**Breaking with `FERRUM_FIPS_MODE=enforce`.** The PostgreSQL and MySQL drivers
compute password authentication outside the validated module. 1.1.1 admitted
such a config store; now startup and `ferrum-edge validate` refuse it.

**Who is affected.** A deployment that sets `FERRUM_FIPS_MODE=enforce` and has a
PostgreSQL or MySQL URL in `FERRUM_DB_URL`, `FERRUM_DB_FAILOVER_URLS` or
`FERRUM_DB_READ_REPLICA_URL`, when any of these is true:

- the URL has a password, or for PostgreSQL the driver finds one in `PGPASSWORD`
  or in the password file (`PGPASSFILE`, or `.pgpass` in the home directory);
- the gateway has no client certificate and key for that URL; or
- `FERRUM_DB_TYPE` is not exactly `postgres` or `mysql` (`POSTGRES`, for
  example), or does not match the scheme of the URL.

SQLite, MongoDB (refused as before) and deployments with FIPS mode `off` are not
affected.

**How to fix, before upgrading.** 1.1.1 already supports certificate login, so
switch first and upgrade afterwards:

1. On every database server, primary, failover and replica, let the gateway's
   role log in with a client certificate and no password. For PostgreSQL that is
   the `cert` method in `pg_hba.conf`; for MySQL an account with an empty
   password and a `REQUIRE` clause. The statements, and what an empty MySQL
   password means, are in
   [SQL config stores](fips.md#sql-config-stores-client-certificate-no-password).
2. Set `FERRUM_DB_TLS_CLIENT_CERT_PATH` and `FERRUM_DB_TLS_CLIENT_KEY_PATH`, or
   the certificate parameters of each URL if `FERRUM_DB_TLS_MODE` is unset.
3. Remove the password from every URL, and unset `PGPASSWORD`. Changing
   `FERRUM_DB_URL` changes the destination that spooled audit records are bound
   to, so let the audit spool drain before the restart.
4. For PostgreSQL, remove every line that matches one of the URLs, wildcard lines
   included, from the password file that `PGPASSFILE` names **and** from
   `.pgpass` in the home directory of the gateway's account. The driver reads the
   second file when the first has no match, and it uses either only when nothing
   else sets a password, so a line that was not used before can take effect now.
5. Run the new binary's `ferrum-edge validate` with the production settings, in
   the gateway's own environment, so that it sees the same environment variables
   and password file.

### PostgreSQL and MySQL URLs with ineffective TLS parameters are refused

**Breaking.** Startup and `ferrum-edge validate` now refuse a PostgreSQL or MySQL
URL when the driver would not use the TLS settings that the URL or
`FERRUM_DB_TLS_MODE` asks for. Earlier releases started, and the connection used
the driver's default for the setting that was missing. A URL that selects
`verify-ca` without a CA certificate is refused as well, as
`FERRUM_DB_TLS_MODE=verify-ca` already was: that mode does not check the
hostname, so the CA is what identifies the server.

**Who is affected.** A deployment that uses `FERRUM_DB_TYPE=postgres` or `mysql`
and has one of these in `FERRUM_DB_URL`, `FERRUM_DB_FAILOVER_URLS` or
`FERRUM_DB_READ_REPLICA_URL`:

- a TLS query parameter under a name the driver does not read, for example
  `SSLMode`, `ssl_mode`, `ssl_ca`, `ssl=true` or `sslcrl`;
- a `#`;
- with `FERRUM_DB_TLS_MODE` unset, `sslmode=verify-ca` (PostgreSQL) or
  `ssl-mode=VERIFY_CA` (MySQL) and no CA parameter, or an empty one; or
- with `FERRUM_DB_TLS_MODE` set, a scheme that does not match `FERRUM_DB_TYPE`, a
  `FERRUM_DB_TYPE` in other letters (`POSTGRES`), or a query parameter with a
  value the driver cannot read.

`PGSSLMODE=verify-ca` in the gateway's environment counts for a PostgreSQL URL
without a TLS mode. A CA from `PGSSLROOTCERT` is accepted, because the driver
uses it, but not with `FERRUM_FIPS_MODE=enforce`.

SQLite and MongoDB URLs are not affected.

**How to check before upgrading.** Run the new binary's `ferrum-edge validate`
with the production settings, in the gateway's own environment. The message names
the setting and the parameter.

**How to fix.** Use the spelling from the message, or remove the parameter if the
driver has no equivalent. [How the drivers read the
URL](database_tls.md#how-the-drivers-read-the-url) lists the names. Write a `#`
that belongs to a value as `%23`. Set `FERRUM_DB_TYPE` to `postgres` or `mysql`.
For `verify-ca`, add the CA that issued the database certificate (`sslrootcert`,
or `ssl-ca` for MySQL), or switch to `verify-full` (`VERIFY_IDENTITY`) if the
certificate comes from a public CA and matches the hostname in the URL.
From then on the connection uses the TLS mode you configured, so check first that
the database server supports it and, for `verify-ca` and `verify-full`, that its
certificate is one the gateway accepts.

**Also changed.** Startup logs a warning with the PostgreSQL URL parameters that
the driver ignores, such as `connect_timeout`. The driver's own warnings about
such a parameter, and about a malformed line in the password file, are no longer
logged at any level, because they contain the value.

### Backend path with a query, fragment or whitespace is refused (#7678)

**Breaking.** A proxy `backend_path` or an upstream target `path` that
contains `?`, `#` or a whitespace character (including non-ASCII whitespace
such as a no-break space) is now refused on every operator entry point.

**Who is affected.** Any deployment with such a value in a file-mode config,
in a database (database and CP modes), in a `GET /backup` export it may
restore, or in the `x-ferrum-proxy` / `x-ferrum-upstream` extension of a
stored API spec.

**What 1.1.1 does with such a path.** The proxy appends the forwarded request
path to the base path as text and then parses the result as a URL, so the
value never worked as a base path:

- `?`: everything after it, including the forwarded path, becomes the backend
  query string. `backend_path: /base?k=v` sends a request for `/q/x?c=1` to
  path `/base` with query `k=v/x?c=1`.
- `#`: everything after it, including the forwarded path and the client's
  query string, is a fragment and is not sent. `backend_path: /base#frag`
  sends `/base`.
- Whitespace: the HTTP/1.1 backend client removes an ASCII tab, CR or LF
  (`/a<TAB>b` sends `/ab/...`), trims a space at the very end of the URL (a
  trailing space on a fully stripped request with no query), and
  percent-encodes any other space or non-ASCII whitespace (`%20`, ...). The
  direct HTTP/2 and Unix-socket backend clients refuse an ASCII space, tab, CR
  or LF in the URL and answer `502`.

**What changes on upgrade.**

- File mode: startup, SIGHUP reload and `ferrum-edge validate` fail with
  ``Configuration validation failed: N backend path(s) are not a path prefix:
  Proxy <redacted scalar>: backend_path must be a path prefix: it must not
  contain `?`, `#` or whitespace (query strings and fragments are not
  supported)`` (for a target: ``Upstream <redacted scalar>: targets[N].path
  must be a path prefix: ...``). The startup diagnostic withholds the resource
  id; the field name and rule are shown. A failed SIGHUP reload keeps serving
  the previous config. No stored-row warning is logged for a refused file.
- Admin API: `POST` / `PUT` of a proxy or upstream return `400` with
  ``Invalid proxy fields: backend_path must be a path prefix: ...`` or
  ``Invalid upstream fields: targets[N].path must be a path prefix: ...``.
  A `PUT` of an existing row that still carries such a path is refused even
  when it changes another field, so fix the path in the same request.
  `POST /batch` returns `400` with `"error": "Batch validation failed"` and
  the bare field error (without the `Invalid proxy fields:` /
  `Invalid upstream fields:` prefix), prefixed ``Proxy '<id>':`` or
  ``Upstream '<id>':``, in `validation_errors`. `POST /api-specs` and `PUT /api-specs/{id}` return
  `422` with `"error": "Spec validation failed"` and the refusal in
  `failures`.
- `POST /restore` and `ferrum-edge validate -m database --backup <file>` (or
  `-m cp`) refuse a backup that carries such a path, including inside a stored
  API spec document.
- Rows already stored in a database or received from a CP keep loading and
  route exactly as on 1.1.1. Each database, CP and DP config load logs a WARN
  for each affected proxy or upstream (never per request), for example
  ``stored proxy `backend_path` contains `?`, `#` or whitespace, which is not a
  path prefix (issue #7678); the stored value is still loaded, but the next
  Admin API write to this proxy is refused until `backend_path` is fixed ...``
  with `proxy_id` (or `upstream_id`, plus the first affected
  `targets[N].path` and an `affected_targets` count), `namespace` and `field`.
  The path value is not logged.

**How to check before upgrading.**

- File mode: run the new binary's `ferrum-edge validate -m file -c <config
  file>` with the deployment's settings (`-s`) or environment.
- Database and CP modes: take a `GET /backup` export and run the new binary's
  `ferrum-edge validate -m database --backup backup.json` (`-m cp` on a control
  plane) with the deployment's environment. This applies the `POST /restore`
  admission checks that do not need the target database, which include this
  one for proxies, upstream targets and stored API spec documents, with any
  whitespace. `GET /backup` exports one namespace (the `X-Ferrum-Namespace`
  header, default `ferrum`), so take and check one export per namespace in
  use. Take each export while the database is reachable and without a
  `resources` filter: an export served from the cached config during a
  database outage has no `api_specs` section, so it cannot check stored specs.
- Or query the database directly. These find `?`, `#` and ASCII whitespace
  (space, tab, CR, LF) in proxy and upstream rows only. They do not look
  inside stored API spec documents, which `POST /restore` also checks (a spec
  can still carry the old path after its proxy was fixed directly), so use the
  backup check above for every namespace that has API specs:

  PostgreSQL:

  ```sql
  SELECT namespace, id FROM proxies WHERE backend_path ~ '[?#[:space:]]';
  SELECT DISTINCT u.namespace, u.id
    FROM upstreams u, json_array_elements(u.targets::json) AS t
   WHERE t->>'path' ~ '[?#[:space:]]';
  ```

  MySQL:

  ```sql
  SELECT namespace, id FROM proxies WHERE backend_path REGEXP '[?#[:space:]]';
  SELECT DISTINCT u.namespace, u.id
    FROM upstreams u,
         JSON_TABLE(u.targets, '$[*]' COLUMNS (path TEXT PATH '$.path')) AS t
   WHERE t.path REGEXP '[?#[:space:]]';
  ```

  SQLite:

  ```sql
  SELECT namespace, id FROM proxies
   WHERE backend_path GLOB '*[?#' || char(9, 10, 13, 32) || ']*';
  SELECT DISTINCT u.namespace, u.id
    FROM upstreams u, json_each(u.targets) AS t
   WHERE json_extract(t.value, '$.path') GLOB '*[?#' || char(9, 10, 13, 32) || ']*';
  ```

  MongoDB (`mongosh`):

  ```js
  db.proxies.find({ backend_path: { $regex: "[?#\\s]" } }, { _id: 0, namespace: 1, id: 1 })
  db.upstreams.find({ "targets.path": { $regex: "[?#\\s]" } }, { _id: 0, namespace: 1, id: 1 })
  ```

**How to fix.** A base path is a path only. If the character belongs to a path
segment, percent-encode it (`%3F`, `%23`; `%20` for a space inside the path,
which is what the HTTP/1.1 client already sent). A trailing space was sent as
`%20` when a forwarded path followed it (`/base ` + `/x` sent `/base%20/x`)
and trimmed only on a fully stripped request with no query: encode it as
`%20` to keep the first behaviour, or remove it to keep the second. Remove any
tab, CR or LF: the HTTP/1.1 client already dropped them. If you relied on a query string in the base path, add the
parameter to the request instead (for example with a `request_transformer`
query rule) and keep only the path in `backend_path` / `path`. Drop a
fragment: it was never sent. Update the row with `PUT` (database/CP) or edit
the file (file mode) before you upgrade, or right after it; a stored row keeps
routing as before until you change it. A proxy or upstream created from an
API spec (`api_spec_id` set) is fixed in the spec document's `x-ferrum-proxy`
/ `x-ferrum-upstream` with `PUT /api-specs/{id}`, which recreates the
spec-owned resources; fixing only the resource leaves the stored spec
document, which `POST /restore` and `validate --backup` still refuse.

### Configured regular expressions have size limits

**Who is affected:** a configuration with very large regular expressions, for
example a long counted repetition of a Unicode class (`\w{200}`), or very many
large ones in one plugin config or namespace. Ordinary patterns are far below
every limit. Up to 1.1.1 only the regex engine's own limit on a single pattern
applied.

**What changes on upgrade:** such a pattern, plugin config or namespace is
refused by the Admin API, `ferrum-edge validate` and every config load, with an
error that names the limit. The same limits apply to `~regex` listen paths and
to the patterns inside configured JSON Schemas. `ai_transcript_audit` also
refuses a name listed twice in `redaction.builtins`, as `ai_prompt_shield` and
`ai_response_guard` already did for their lists.

**How to prepare:** run `ferrum-edge validate` (or `validate --backup`) with the
new binary before upgrading. Replace Unicode classes in large repetitions with
ASCII ones; see
[Regular-expression budgets](plugins.md#regular-expression-budgets).

### mTLS listeners do a full handshake on every connection

A listener that verifies client certificates no longer resumes TLS sessions. A
resumed session restores the client certificate without running the certificate
checks. Every new connection is now a full handshake that runs all of them,
including the certificate's validity period, so a client whose certificate has
expired is refused when it reconnects. Listeners with a CRL, frontend TLS live
reload or a SPIFFE verifier already worked this way.

**Who is affected.** Frontend HTTPS and HTTP/2, terminated TCP+TLS, HTTP/3,
admin HTTPS, control-plane gRPC and mesh inbound listeners that have a client CA
configured. Listeners without client certificates keep resuming sessions.

**Operator action:** renew client certificates before they expire. If mTLS
clients open many short connections, let them keep connections open (HTTP
keep-alive, HTTP/2 or HTTP/3), because each new connection now costs a full
handshake. See
[Session Resumption](frontend_tls.md#session-resumption).

### Backend TLS sessions end with the server certificate

**Behaviour change.** A TLS session with a backend is now reused only until the
certificate chain the gateway accepted for it expires (see
[Session resumption](backend_mtls.md#session-resumption)). On 1.1.1 a session
could be resumed after that, and a resumed handshake does not check the
certificate again.

**Who is affected.** Backends and other TLS servers (health-check targets, log
sinks, LDAP, SMTP and plugin HTTP endpoints) that keep serving an expired
certificate while verification is on. New connections to them now fail as soon
as the certificate expires; before, they could keep working until the sessions
ran out or the gateway restarted. Established connections are not closed.

**What else changes.** When a server renews its certificate, new connections to
it do full handshakes from the moment the old certificate expires until the
gateway rebuilds that client's TLS config (a backend TLS reload, a change of
the backend's TLS settings, or a restart).

**Operator action:** renew server certificates before they expire. None if they
already are.

### Gateway API data planes: Secret RBAC, a withdrawn-listener metric, and retries while disconnected (#8061)

Not breaking. Three changes for data planes that serve Kubernetes Gateway API
TLS listeners from a Kubernetes-controller control plane:

- **Chart RBAC.** The `ferrum-gateway` chart can now render the `get` grant a
  data plane needs on its listener certificate Secrets:
  `gatewayApi.secretReaderRbac.enabled=true` (mode `dp` only, off by default)
  renders one `Role` and `RoleBinding` per `gatewayApi.secretReaderRbac.secrets`
  entry. List the listener Secrets in each entry's `resourceNames`. An entry
  without them fails render unless it sets `allowAllSecrets: true`, which grants
  `get` on every Secret in that namespace (#8095). If you added this RBAC by
  hand, you can keep it or move it to the chart; delete the hand-made objects
  after the chart's are in place. The chart refuses the grant for the shared
  `default` ServiceAccount, and an entry without a namespace while
  `ferrumNamespace` is unset (it cannot see a `FERRUM_NAMESPACE` set through a
  `ferrum.conf`) or is not a valid Kubernetes namespace name.
- **Withdrawn listeners are visible.** A data plane exports
  `ferrum_frontend_tls_withdrawn_listeners{reason="retrying"|"invalid"}`, and
  the chart's PrometheusRule adds `FerrumGatewayListenerCertificateWithdrawn`
  (fires after 10 minutes above 0;
  [runbook](runbooks/gateway.md#ferrumgatewaylistenercertificatewithdrawn)).
  Gateway and listener status still report a withdrawn listener
  `Programmed=True`: the control plane writes status, every control plane
  replica writes the same status from the cluster objects it watches, and a
  withdrawal belongs to one data plane pod.
- **Retries continue while disconnected.** Background retries of a listener
  withdrawn over a failed read used to stop when the data plane lost its
  control plane and resume only with the next snapshot after it reconnected.
  They now keep their schedule (about 2 seconds, backing off to once a minute)
  while the data plane is disconnected, in the pause between connection
  attempts, so a listener whose Secret becomes readable again recovers during
  a control-plane outage.
- **ConfigSync connection setup is bounded.** Establishing a connection to a
  control plane (TCP, TLS and HTTP/2 handshakes) now fails after 20 seconds,
  so a control plane that stalls a handshake makes the data plane fail over
  instead of waiting forever. No configuration change is needed.

The chart also checks `ferrumNamespace` against the gateway's own namespace rule
(at most 254 letters, digits, `.`, `_` and `-`, starting with a letter or digit)
(#8095). A value outside it now fails `helm upgrade`; before, it was rendered and
the pod refused to start.

### WebSocket upgrades are refused on routes with a serverless function or AI request guard

**Breaking for routes that serve WebSocket traffic beside one of these
plugins (#8149).** `serverless_function` and `ai_request_guard` run on HTTP and gRPC
only. A WebSocket upgrade on their routes used to reach the backend without
them. It is now refused before any plugin runs, with `403` and
`{"error":"Request protocol not permitted on this route"}`, logged with
`rejection_phase: "route_protocol_admission"`. This applies to every
configuration of both plugins, and a global instance applies it to every
HTTP-family route. HTTP and gRPC requests are unaffected.

**What to do.** Serve WebSocket traffic from a separate route that does not
carry these plugins, and attach a policy that supports WebSocket there (an
authentication plugin, `opa`, `access_control`). Replace a global instance with
proxy or proxy-group instances if some routes serve WebSocket.

### HEAD responses lose Content-Length under response_transformer body rules (#7652)

**Breaking.** When an enabled `response_transformer` instance that has body
rules (a rule with `"target": "body"`) applies to a request, a backend `HEAD`
response is now sent without `Content-Length`. (A mesh instance whose
`runtime_overlay_scope` gate resolves to off runs no rules and keeps the
length.) This happens whatever the response
`Content-Type`, so it also covers non-JSON responses (files, images, archives)
whose `HEAD` length was correct and equal to the `GET` length on 1.1.1. Body
rules only ever rewrite JSON, but the length is removed on every backend
`HEAD` once such an instance is in the chain, because a later header rule can
still change the `Content-Type` before a `GET`'s body rules decide.

Unchanged: `GET` responses, instances with header rules only, and `HEAD`
responses the gateway generates itself (a `serverless_function` terminate
response, a plugin rejection, a `response_caching` replay), which keep the
length the gateway derived from the body it holds, or the stored length for a
cache replay. A `response_caching` `HEAD` entry stored without
`Content-Length` (the origin omitted it, or body rules removed it on the miss)
is now replayed without the field, on any route, instead of as
`Content-Length: 0`.

**Who is affected.** Routes covered by an enabled `response_transformer`
plugin config with body rules, either at `global` scope or attached to a proxy
(`proxy` / `proxy_group` scope, listed in the proxy's `plugins`), that also
serve downloads or other non-JSON content to clients
that read the length from `HEAD`: download managers, sync tools, resumable
uploaders/downloaders, and object-storage `HeadObject`-style clients. Those
clients get no length on such routes after the upgrade.

**How to check before upgrading.** Find `response_transformer` plugin configs
with a body rule:

- `GET /backup` export (any database or CP deployment):

  ```bash
  jq -r '.plugin_configs[]
         | select(.plugin_name == "response_transformer" and .enabled
                  and any(.config.rules[]?; .target == "body"))
         | [.namespace, .id, .scope, (.proxy_id // "-")] | @tsv' backup.json
  ```

- PostgreSQL:

  ```sql
  SELECT namespace, id, scope, proxy_id FROM plugin_configs
   WHERE plugin_name = 'response_transformer' AND enabled = 1
     AND config::jsonb -> 'rules' @> '[{"target": "body"}]';
  ```

- MySQL:

  ```sql
  SELECT namespace, id, scope, proxy_id FROM plugin_configs
   WHERE plugin_name = 'response_transformer' AND enabled = 1
     AND JSON_CONTAINS(config, '{"target": "body"}', '$.rules');
  ```

- SQLite:

  ```sql
  SELECT namespace, id, scope, proxy_id FROM plugin_configs
   WHERE plugin_name = 'response_transformer' AND enabled = 1
     AND EXISTS (SELECT 1 FROM json_each(config, '$.rules') AS r
                  WHERE json_extract(r.value, '$.target') = 'body');
  ```

- MongoDB (`mongosh`):

  ```js
  db.plugin_configs.find(
    { plugin_name: "response_transformer", enabled: true, "config.rules.target": "body" },
    { _id: 0, namespace: 1, id: 1, scope: 1, proxy_id: 1 })
  ```

- File mode: look for `plugin_name: response_transformer` entries under
  `plugin_configs` whose `rules` contain `target: body`.

A `proxy` or `proxy_group` result covers the proxies whose `plugins` list
names its `id`. A `global` result covers every proxy in its namespace except
those that attach their own enabled `response_transformer`: an enabled
proxy-scoped instance of the same plugin replaces the global one on that
proxy, so such a proxy is affected only if its own instance has body rules. A
disabled attached instance, or a mesh-generated Istio route-transform instance
(`istio-vs-resp-xform-*`), does not replace the global one. Check whether any affected
proxy serves downloads.

**How to fix.** Keep `response_transformer` body rules off routes that serve
downloads: scope the plugin to the JSON routes (`proxy` or `proxy_group`
scope on those proxies only) instead of `global`, give a download proxy its
own enabled header-only `response_transformer` (it replaces the global
instance there), or move the download paths to a proxy that does not carry the body
rules. Header-only
`response_transformer` instances are not affected.

### gRPC handling follows the response, not only the request label

**Behavior change (#8132).** A backend that ignores the request's `Content-Type` can
answer a request sent as gRPC or gRPC-Web with an ordinary HTTP response. That
answer is now treated as the HTTP response it is:

- `api_chargeback` and `api_chargeback_sink` bill it at its HTTP status. It used
  to be priced as gRPC `UNKNOWN` (`500`), so a delivered `200` could go
  uncharged. A gRPC response, including one that lost its status, is billed as
  before.
- The transaction log marks it with `metadata.non_grpc_response: "true"`.
  `grpc_status` stays `2`.
- `ai_response_guard` with a `grpc` block refuses such an answer (`502`, or the
  gRPC equivalent) on a method it does not enroll, and records it under
  `action: warn`.

**Native gRPC and WebSocket on guarded routes.** `ai_response_guard` (unless it
is warn-only) and `ai_transcript_audit` with `on_buffer_full: reject` or
`on_sink_error: reject` now refuse a native gRPC or WebSocket request that they
cannot run on, with `PERMISSION_DENIED` or `403`, as the AI request policies
already do. They used to let it through without inspection or a record. gRPC-Web
is not affected.

**What to do.** Serve native gRPC and WebSocket traffic from routes that do not
carry these plugins (a global instance reaches every route), or add a `grpc`
block that enrolls the gRPC methods they should inspect.

### Requests in an HTTP version the backend does not serve have their own error class

The client's request picks the HTTP version the gateway speaks to the backend: a
gRPC `Content-Type` needs HTTP/2, and other requests and WebSocket upgrades are
sent as HTTP/1.1. When the backend accepts the connection but has never shown
that it serves that version, the failure is now recorded as a property of the
request:

- `error_class` in transaction logs, alert rules and
  `ferrum_requests_total{error_class}` is `backend_protocol_mismatch`. These
  failures were `connection_refused` or `tls_error` for gRPC, and
  `protocol_error` or another transport class for HTTP/1.1. The set of possible
  values grows by one.
- They no longer count toward the circuit breaker, passive health checks,
  load-balancer penalties or adaptive concurrency.
- A gRPC client gets `grpc-status` 12 (`UNIMPLEMENTED`) instead of 14
  (`UNAVAILABLE`) when the backend is known not to speak HTTP/2. It stays 14
  when the backend dropped the connection and has shown nothing so far. The HTTP
  status of every other request is unchanged.

Refused connections, DNS and certificate failures, timeouts, and plain HTTP/1.1
requests that a backend drops without an answer are accounted for as before.
There are two exceptions, both for a target that has only ever spoken the other
version: an HTTP/2-only target that drops a plain request, and an HTTP/1.1-only
target that lets a gRPC connection attempt time out. When a target starts to
answer in another protocol than it did before, that counts as one failure, not
one per request. [Error classification](error_classification.md#http-version-mismatch)
has the whole rule.

**What to do:**

- Exhaustive `error_class` lists in log pipelines need the new value. If an alert
  or dashboard matched the old classes to find a route whose backend does not
  serve the protocol its clients use, add `backend_protocol_mismatch`. The
  circuit breaker no longer opens for such a route; fix the route.
- A gRPC or WebSocket backend that has been broken since the gateway started, but
  still accepts connections, is no longer charged for the connections it drops
  until it has worked once. If you relied on the circuit breaker or passive
  health for that case, configure an
  [active health check](load_balancing.md#active-health-checks) on the upstream.
- Clients that retry on 14 do not retry on 12. That is intended: the same call
  cannot succeed against that backend.

### Consistent hashing honours target weights (#8058)

**Behaviour change.** `consistent_hashing` now sizes each target's share of
the hash ring by its `weight` (see
[Consistent Hashing](load_balancing.md#consistent-hashing)). On 1.1.1 every
target got 150 ring points whatever its weight, so new keys were spread about
evenly.

**Who is affected.** Upstreams (or subsets / port overrides) whose effective
algorithm is `consistent_hashing` and whose targets do not all have the same
weight. That includes Gateway API routes with `sessionPersistence` and a
weighted `backendRefs` split, mesh upstreams with endpoint weights, and any
target with `weight: 0`. Upstreams whose targets all share one weight build
the same 150-point-per-target ring as 1.1.1; selection only differs for keys
that cross the 128-position walk bound when eligible targets hold a small
share of the ring (for example during wide outages or narrow locality
groups), which now fall back to weighted rendezvous (HRW) hashing.

**What changes on upgrade.**

- New keys follow the configured weights: a 90/10 split now sends about 90% /
  10% of new keys instead of about 50% / 50%.
- Because the ring changes, some keys that hash (`hash_on: ip`,
  `header:<name>`, or a `cookie:<name>` request without a valid session
  token) map to a different target once, at the upgrade. Clients with a valid
  sticky `cookie:<name>` session token stay on their bound target.
- A weight-0 target (only discovery sources such as Istio `ServiceEntry` /
  `WorkloadEntry` endpoints publish one; configured targets need 1 to 65535)
  receives no new keys while any positive-weight candidate is eligible. It
  keeps existing cookie sessions, and it still serves keys when every
  positive-weight candidate is unhealthy.
- Targets that share one `host:port` in the same upstream (for example two
  `backendRefs` that resolve to one endpoint through different Services) now
  each receive their share; on 1.1.1 the first such entry received every key.
- Very uneven weights (beyond about 100:1) are approximated because each ring
  is capped at 16,384 points (or 150 per positive-weight target, if larger).

**How to prepare.** If an application depends on IP- or header-hashed
affinity for unequal-weight upstreams, expect one remap at the upgrade, or
set equal weights before upgrading and shift them afterwards. To keep a
discovered endpoint in rotation for new keys, publish a positive weight for it
instead of `0`.

### More metadata addresses are refused as backends by default

**Who is affected:** a gateway that uses `168.63.129.16` (Azure), or one of the
IPv6 metadata or credential hosts of Google Cloud, Oracle Cloud, Scaleway,
Akamai or the EKS Pod Identity Agent, as a backend. One example is a UDP or TCP
proxy that forwards DNS to `168.63.129.16`.

**What changes on upgrade:** `FERRUM_BACKEND_BLOCK_DANGEROUS_RANGES` (on by
default) refuses these exact addresses, as it already refused the AWS and
Alibaba Cloud ones. `FERRUM_BACKEND_ALLOW_IPS=public` treats `168.63.129.16` as
private. Neighbouring addresses are not affected. The list is in
[Backend Egress / SSRF Protection](configuration.md#backend-egress--ssrf-protection).

**How to prepare:** if you need such a backend, add its exact address to
`FERRUM_BACKEND_ALLOW_CIDRS`, for example `168.63.129.16/32`.

### Underscore spellings of `Content-Type` and `Content-Encoding` are no longer forwarded

**Behaviour change.** A client request field named `content_type` or
`content_encoding`, in any case, is now removed on every frontend (HTTP/1.1,
HTTP/2, HTTP/3, WebSocket and gRPC) before the first plugin runs. CGI-style
backends (Rack, WSGI, PHP-FPM) can read these names as `Content-Type` and
`Content-Encoding`, while the gateway and its plugins read only the hyphenated
names, so the two could describe one request body differently. The value is not moved to the hyphenated field: a request that sent
only `content_type` now reaches plugins and the backend with no content type.

**Who is affected.** Only a client that sends one of these two underscore names
and a backend that reads it. `Content-Type` and `Content-Encoding`, including
repeated `Content-Encoding` lines, and all other underscore fields
(`X_Request_Id`, `content_digest`) are forwarded as before. Headers that an
operator's own rules add to the backend request are not changed.

**How to fix:** send `Content-Type` and `Content-Encoding`. There is no setting
that restores the old behaviour.

### Underscore spellings of hop-by-hop request headers are no longer forwarded (#8053)

**Behaviour change.** A request field whose name is a non-exact spelling of a
field the gateway strips before the backend (`Content_Length`,
`Transfer_Encoding`, `Proxy_Authorization`, `Keep_Alive`, `Proxy_Connection`,
`TE` in any case, `X_Grpc_Web_Mode`, `X_Ferrum_Original_Content_Encoding`,
and the other hop-by-hop and framing names) is now removed too, on every
protocol path, the request-trailer boundary and `request_mirror` /
`load_testing` secondaries. On HTTP/3 every client `Early-Data` spelling
(`early_data`, any case) is removed at ingress, and a 0-RTT request now carries
`Early-Data: 1` on mesh dispatch, rotated retries and mirrors as well as the
native and bridge paths. On every protocol, a plugin can no longer remove or
contradict the `Early-Data: 1` marker of a request classified as early data. A
backend WebSocket handshake drops `Sec_WebSocket_Key`-style spellings of the
handshake fields.

**Configuration that is now refused.** `mcp_gateway` `servers.*.headers`
refuses these spellings as it already refused the hyphenated names, so a
configuration with, for example, a `proxy_authorization` or `transfer_encoding`
upstream header now fails plugin construction (the OpenAPI bridge already
refused them). Headers that a `serverless_function` `pre_proxy` response asks to
add to the backend request are dropped under such names, as the hyphenated names
already were.

**Who is affected.** Only a client or plugin that relied on sending such a field
to the backend. CGI-style backends (Rack, WSGI, PHP-FPM) read these spellings as
the same variable as the hyphenated field. Ordinary underscore fields
(`X_Request_Id`) are unaffected.

**How to fix:** for traffic, nothing to configure. Rename an `mcp_gateway`
upstream header that uses one of these names to an application-specific name.
If an application genuinely needs one of these values, send it under an
application-specific name.

### Underscore spellings are matched in request trailers and credential strips

**Behaviour change.** The comparison described in the previous section (any
ASCII case, `_` read as `-`) now also covers:

- **Request trailers.** Every name the trailer boundary refuses is refused in
  those spellings (for example `x_api_key`, `content_type` and `grpc_*`). A
  native trailer is dropped; a gRPC-Web request whose trailer frame carries one
  is refused, as it already was for the hyphenated name. Other application
  trailers are unaffected.
- **Credential headers a plugin removes from the backend request.** `key_auth`
  and `jwt_auth` with `hide_credentials`, `jwks_auth` and
  `oauth2_introspection` with `forward_original_token: false`, the credential
  strip of `mcp_gateway` and the route credentials `request_mirror` withholds.
  `X_Api_Key` is now removed together with `X-API-Key`.
- **Gateway-owned request headers.** `x-ratelimit-identity` (`rate_limiting`)
  and `x-grpc-web` (`grpc_web` translation).

An HTTP/1.1 or HTTP/2 request accepted as early data
(`FERRUM_TLS_EARLY_DATA_METHODS`) reaches the backend with exactly one
`Early-Data: 1` on every route, whichever spellings it arrived with.

**Configuration that is now refused.** `mcp_gateway` `servers.*.headers`
refuses two names that differ only in `_` versus `-` (`x-key` and `x_key`), and
a session header name in either spelling (`mcp_session_id`).

**Who is affected.** Only a client or backend that relied on one of these
underscore spellings, or an `mcp_gateway` server that configures such a pair.

**How to fix:** for traffic, nothing to configure. Send an application value
under an application-specific name, and keep one spelling per `mcp_gateway`
upstream header.

### Request header and query rules cover every spelling of a name

`request_transformer` header rules and route-level request header transforms now
also remove request headers that differ from a configured name only in `_`
versus `-`. A rule for `X-Tenant` removes a client's `X_Tenant`, whatever the
operation. If a backend needs such a header, name that spelling in a rule or
rename the client's header. Query `remove`, `update`, and `rename` rules drop an
`&` segment that carries the parameter behind a raw `;` (`a=1;tenant=x`), and
match `+` in a name as a space.

`serverless_function` in `pre_proxy` mode rejects a request that carries another
`_` / `-` spelling of a `forward_headers` name (code `ambiguous_header_spelling`).
A header the function returns replaces every such spelling.

### Any `Early-Data` field marks an HTTP/1.1 or HTTP/2 request as early data

**Behaviour change, only with `FERRUM_TLS_EARLY_DATA_METHODS` set.** On HTTP/1.1
and HTTP/2 the gateway learns about 0-RTT from the `Early-Data` field an
upstream proxy or CDN adds. It used to recognize only a first field line whose
value was exactly `1`. Now the presence of the field decides: `Early-Data: 0`, an
empty value, a comma-joined list, repeated lines and the spelling `early_data`
all mean early data. `1` is the only valid value, and RFC 8470 section 5.1 has a
server read several instances or an invalid one as `1`. Such a request with a
method outside the list is answered `425 Too Early`; an admitted one reaches the
backend with exactly one `Early-Data: 1`.

A `Connection` header that lists `Early-Data` no longer removes the field,
whether or not the setting is on. Without the setting, the field is otherwise
forwarded as the client sent it, as before.

**Who is affected.** A client or upstream proxy that sends `Early-Data: 0` to
say that a request is *not* early data. RFC 8470 has no such form: a request
that is not early data carries no `Early-Data` field.

**How to fix:** make the upstream omit the field on requests that did not arrive
in early data, or add the method to `FERRUM_TLS_EARLY_DATA_METHODS` if it is
safe to replay.

### Validators refuse a body in an encoding they cannot read

**Breaking for clients that declare another charset.** `openapi_validator` and
`body_validator` read bodies as UTF-8 and forward the original bytes. They now
refuse a request (`400`) or response (`502`) that declares an encoding with a
different reading, in the `Content-Type` `charset`, an XML declaration, a
multipart part, or a form's `_charset_` field. These forms were accepted and are
now refused:

- `charset=` UTF-16, UTF-7, ISO-2022, EBCDIC, Shift_JIS, or a label the gateway
  does not know;
- `charset=ISO-8859-1` (or another ASCII-compatible charset) when the body holds
  non-ASCII text that happens to be valid UTF-8, or `%80` to `%FF` in a form;
- an XML declaration such as `encoding="UTF-16"` on a document sent as UTF-8.
  .NET code that writes XML through a `StringWriter` produces this; set the
  writer's encoding to UTF-8;
- `charset*=`, or two `charset` parameters of which one is not accepted.

No `charset`, `charset=utf-8`, and ASCII bodies labelled `ISO-8859-1`,
`US-ASCII` or `windows-1252` work as before.

`waf` records `FE-ENCODING-001` for an encoding it cannot read in the same
places, not only in `Content-Type`. The rule still monitors by default. If it is
set to `enforce`, expect it to block XML documents and multipart parts that
declare one.

**How to check.** Run the validators with `enforcement_mode: log_only`, and
`FE-ENCODING-001` in `monitor`, before enforcing.

### `openapi_validator` accepts one reading of a multipart or form body

**Breaking for unusual clients.** On an operation with a `multipart/form-data`
request schema, `openapi_validator` now refuses (`400` by default in `block`
mode) forms that servers read differently. Some of them are legal MIME:

- a body that uses LF line ends, padding after a boundary, or a boundary string
  that also occurs in the content;
- a preamble or an epilogue (line breaks alone are fine);
- a part sent as `quoted-printable` or `base64`;
- a field name written as `name*=`, with a backslash, `%22`, or as an RFC 2047
  encoded word;
- `filename=""` on a part that has content, and `filename*` on a part whose
  content type is JSON or XML;
- `boundary*=`, or a comma in the boundary.

On form and multipart operations, an object property with `deepObject` or
exploded `form` encoding must arrive in that one serialization. A body that also
carries a single field of the property's own name is refused.

**How to check.** Bodies from curl, browsers, Python `requests`, Go
`mime/multipart` and common Java clients are not affected.
For a client that builds multipart bodies by hand, set
`enforcement_mode: log_only` first and look for
`openapi_validator.request_error` in the transaction log. The accepted form is
described in [Multipart bodies](openapi_validator.md#multipart-bodies).

### `openapi_validator` reads an object form field as that object

**Breaking for some schemas.** In a `multipart/form-data` schema, a property
with an object schema was compared with the field's own JSON only when the part
declared a JSON or XML content type, and through a metadata object
(`content_type`, `size`, `content`) otherwise. The field is now always read as
the object, and text that is not a JSON object is refused with the normal
request error. The metadata object is kept for parts that have a file name.

A part with a file name is also read as the object when its schema names a
member that file metadata does not have. Browsers put a file name on every
`Blob`, so `formData.append("profile", new Blob([json]))` is now validated as
`profile`.

**Who is affected.**

- Schemas that describe `size`, `content` or `content_type` for a field that
  clients send without a file name. Describe the field as a string, or let the
  client send a file name.
- Schemas that describe an uploaded file as an object with members of the
  application's own, such as `url`. Name only `filename`, `content_type`,
  `size` and `content`, or use `type: string` with `format: binary`.

**How to check.** Set `enforcement_mode: log_only` first and look for
`openapi_validator.request_error` in the transaction log. The rules are in
[Object fields and files](openapi_validator.md#object-fields-and-files).

### `graphql` accepts only a UTF-8 JSON body

**Behavior change.** On a route with the `graphql` plugin, these `POST` requests
now get HTTP 400 with a GraphQL-style error:

- a URL query that names `query`, `operationName`, `variables` or `extensions`,
  in any ASCII case or percent-encoding, including a bracketed form such as
  `variables[id]`. Servers disagree on whether the URL or the body wins, so the
  body alone does not say which operation runs. A parameter name with a broken
  percent-encoding is refused too;
- a `Content-Type` other than `application/json` or a `+json` type. The plugin
  used to accept any value that contained `json`, such as `text/json` or
  `application/x-json`;
- `application/json` with a charset other than UTF-8.

The checks also apply after `request_transformer` and other plugins have changed
the request, so a rule that adds one of these query parameters or rewrites
`Content-Type` on such a route makes every request fail.

**What to do.** Send the whole GraphQL request in the body with
`Content-Type: application/json`. Other URL parameters, such as `?op=GetUser`,
are unaffected.

### `request_transformer` body rules refuse a JSON body they cannot read

**Change.** An instance with `target: "body"` rules used to forward a body unchanged when it could not parse it. It now answers `400` when the body's `Content-Type` is JSON or absent and the body has a `Content-Encoding` other than `identity`, declares a charset other than UTF-8, or does not parse as one UTF-8 JSON document. Bytes with no `Content-Type` that are not JSON-shaped, bodies with a declared non-JSON type, empty bodies and genuine gRPC frames are still forwarded. Instances with only header or query rules are not affected.

Request body rules now also apply to the labels `text/json` and `application/x-json`. Such a body used to be forwarded unchanged.

A request is also refused when its JSON has a member that differs from the path of a `remove`, `update` or `rename` rule only in letter case, such as `Role` with a rule for `role`. The rule used to leave that member in place.

**Action.** If clients send compressed JSON to such a route, add `compression` with `decompress_request: true` to the same proxy, so the body is decoded before the rules run. Clients that send UTF-16 or UTF-32 JSON must send UTF-8. If clients spell a member in more than one way, add a rule for each spelling.

### Buffered gRPC-Web responses log the backend's `grpc-message` (#8099)

`metadata.grpc_message` of a buffered response translated by the `grpc_web`
plugin is now the `grpc-message` of the trailer frame the client receives,
recorded together with `metadata.grpc_status`. Before, it was absent or held an
earlier message that did not belong to that status.

**Operator action:** none, unless backend `grpc-message` text must not reach
your log sinks. In that case drop the `grpc_message` metadata key in the log
pipeline.

### AI request policies judge JSON sent without a JSON `Content-Type`

**Behavior change.** `ai_request_guard`, `ai_semantic_firewall`,
`ai_prompt_shield`, `ai_tool_governor`, `ai_transcript_audit` and the MCP
tool-call detection used by `rate_limiting`, `ai_prompt_shield` and
`ai_transcript_audit` now share one check for "this body may be a JSON
document" when the request carries no JSON `Content-Type`. The check recognizes
UTF-8 JSON with any leading JSON or Unicode whitespace, NUL bytes, a
byte-order mark, comments, root arrays, strings and scalars, and UTF-16 /
UTF-32 documents (with or without a byte-order mark, including ones led by
Unicode whitespace).

**Who is affected.** Routes with `ai_request_guard` or `ai_semantic_firewall`
whose clients send JSON-shaped bodies under `text/plain`, a form label, or no
`Content-Type`:

- A body the check flags that does not parse as strict UTF-8 JSON is now
  refused as uninspectable (`malformed_json`, or `non_utf8_body` for a wide or
  otherwise non-UTF-8 body) instead of passing uninspected. 1.1.1's
  `ai_semantic_firewall` let such a body through when the label was not JSON;
  it now applies its `on_error` disposition (`reject`, the `enforce` default,
  refuses; `warn` / `allow` record the reason and pass).
- `ai_request_guard` now evaluates root arrays, strings and scalars it sniffs,
  as it already did for a declared JSON body, so a sniffed `["o3"]` on a route
  that requires `model` is refused.
- Text bodies that start with `{`, `[`, `"`, `/` or `#` under a non-JSON label
  are judged as JSON and refused when they do not parse.

**The label no longer narrows what is read.** The same check now also decides
for the policies that still trusted a non-JSON `Content-Type`:

- `rate_limiting` with `mcp_tool_calls`, and `ai_prompt_shield` with
  `scan_fields: mcp_arguments`, buffer every in-scope `POST` but native gRPC. A
  body under a label `mcp_gateway` does not admit is counted, scanned or refused
  like a declared one when it may be a JSON document that could carry a
  `tools/call`.
- `ai_tool_governor` buffers and governs every `POST` whose body may be a JSON
  document, not only JSON labels.
- `ai_request_guard` buffers `multipart/*`, `application/octet-stream`,
  `audio/*`, `image/*` and `video/*` bodies too and evaluates one that may be a
  JSON document. Ordinary uploads still pass.
- `ai_rate_limiter` treats a body that may be a JSON document but is not
  readable UTF-8 JSON (UTF-16 or UTF-32, for example) as an AI call it cannot
  inspect, whatever its label: it is admitted against the budget and settled
  after the response, or refused with `400` when `model_limits` is set.
- `ai_transcript_audit` captures AI requests under every label when
  `sink.on_buffer_full` or `sink.on_sink_error` is `reject`.

**Only UTF-8 JSON is read.** A JSON body whose `Content-Type` declares any other
`charset` (`utf-7`, `utf-16`, `iso-8859-1`, `us-ascii`, or an RFC 2231
`charset*` form) is uninspectable, even when it parses:

- `ai_request_guard` and `ai_semantic_firewall` refuse it as
  `unsupported_charset` unless they are configured to forward uninspectable
  bodies; `ai_tool_governor` refuses it in `mode: enforce`; `a2a_gateway`
  treats it as a request whose method is unknown.
- `ai_rate_limiter` counts it as a call it cannot inspect, `ai_semantic_cache`
  neither looks it up nor stores it, and a fail-closed `ai_transcript_audit`
  records it with its excerpt withheld.

**Compressed bodies under a non-JSON label.** An enforcing instance of these
plugins (and `ai_rate_limiter` always) has the gateway decode such a `POST` to
tell an AI call from an upload. The original bytes are forwarded when it is not
one. A coding the gateway cannot decode (`zstd`, `deflate`) is refused with
`400`.

**Native gRPC.** On a route with `ai_request_guard`, native gRPC `POST`
requests are no longer skipped. Under `application/grpc+json`, the guard
buffers the request, requires a complete sequence of uncompressed gRPC DATA
frames (`malformed_grpc_frames` / `compressed_grpc_message` otherwise,
returned to gRPC clients as `INVALID_ARGUMENT`), evaluates each message as a
JSON request, and refuses a message that needs a `clamp` or `default` rewrite
instead of rewriting it. Under `application/grpc` and `application/grpc+proto`,
the guard decides from a bounded prefix (the first 5-byte frame header and, for
valid first frames up to 64 KiB, a strict JSON check) and streams valid gRPC
requests through without full buffering while checking framing incrementally
(a malformed or truncated frame ends the stream with `INVALID_ARGUMENT`).
Genuine protobuf frames pass untouched while bare JSON or strictly decoded
JSON documents in the first frame fail closed.

**What to do.** Send JSON with `Content-Type: application/json` and in UTF-8,
without a `charset` or with `charset=utf-8`. Keep these plugins off routes that
carry large or `zstd`-coded uploads (`mcp_tool_calls.endpoint_path` narrows
`rate_limiting` to the MCP endpoint). To keep passing bodies the plugins cannot
inspect, set `fail_on_uninspectable_body: false` on `ai_request_guard` or
`ai_semantic_firewall` (the request is then not inspected).

### AI and MCP requests with member names in another letter case are refused

**Breaking.** Some backends, servers written in Go for example, read the JSON
member `Messages` as `messages`. The AI and MCP plugins read exact names. They
now refuse a request that spells a member name they read in another letter case,
because they cannot know which value the backend would use.

**Who is affected.** Clients that send such names to a route with one of these
plugins. The usual provider SDKs send the exact names. The table in
[Member names in another letter case](plugins.md#member-names-in-another-letter-case)
lists the plugins and what each one does. In short:

- `ai_request_guard`, `ai_semantic_firewall`, and `ai_prompt_shield` refuse the
  request with `400` and the reason `ambiguous_json`, under the same settings as
  a body with duplicate member names.
- `ai_tool_governor` refuses it in `mode: enforce`.
- `ai_rate_limiter` refuses it when `model_limits` is set. Otherwise the request
  is charged from its response.
- `ai_federation` and `ai_stream_router` refuse it with `400`.
- `mcp_gateway`, and `rate_limiting` with `mcp_tool_calls`, refuse a JSON-RPC
  message with such a name with `-32600`.

Names inside tool schemas, tool arguments, the JSON that a tool returned,
retrieval documents, and `metadata` are not compared.

**What to do.** Before the upgrade, look for clients that build request JSON with
their own types and serialize the type's field names, such as `Model` or
`Messages`, and let them send the provider's exact names.

### AI request plugins read attached documents, tool results, and batches

**Behavior change.** `ai_prompt_shield`, `ai_semantic_firewall`, and
`ai_request_guard` now share one description of provider requests (see
[Attached and tool text](plugins.md#attached-and-tool-text)), so a rule applies
to text it did not see before, and more requests can be refused or redacted.

- Text in attached documents, search results, structured tool results, and
  replayed tool calls counts toward `max_prompt_characters`, is scanned by the
  shield, and is scored by the firewall as a document or a tool result.
- The firewall sends each of those texts to the embedding provider. If the
  provider refuses a long document, `on_error` decides.
- The shield scans every request of a batch, and `ai_tool_governor` checks the
  tool definitions of every request of a batch. One match refuses the batch.
- `ai_rate_limiter` reserves the sum of all requests in a batch. The reservation
  stays charged when the provider accepts the batch, under every
  `on_unmetered_response` setting. A batch whose sum exceeds the limit is refused
  with `400`, and so is one whose requests belong to different `model_limits`
  budgets.

**What to do.** If clients send batches through a route with `ai_rate_limiter`,
check that `token_limit` is larger than the largest batch, and split batches by
model budget. To see what the shield or the firewall now matches before it
refuses anything, use `action: warn` in the shield or `mode: dry_run` in the
firewall first.

### AI request plugins read the text beside a completion prompt

**Behavior change.** `ai_semantic_firewall`, `ai_prompt_shield`, and
`ai_request_guard` now also read the text that a completion request carries
beside its `prompt`: `suffix`, llama.cpp's `input_prefix`, `input_suffix`, and
`input_extra[]`, and the prompt templates `template` (Ollama) and
`chat_template` (vLLM). `ai_rate_limiter` and `ai_transcript_audit` treat a
request with one of these texts as an AI request.

**Who is affected.**

- `ai_semantic_firewall` and `ai_prompt_shield`: code before and after the
  insertion point of a completion request is now evaluated, and redacted under
  `action: redact`.
- `ai_request_guard`: these texts count toward `max_prompt_characters`, and
  `block_system_prompts` refuses a request that brings its own prompt template.
- An `extraction.request_json_paths` list in `ai_semantic_firewall` replaces the
  defaults, so it does not gain the new paths by itself.

**What to do.** Raise `max_prompt_characters` where completion clients send long
suffixes. Add `$.suffix` and `$.template` to a configured
`extraction.request_json_paths` list.

### AI request plugins read answer schemas and template arguments

**Behavior change.** `ai_semantic_firewall`, `ai_prompt_shield`, and
`ai_request_guard` now also read the JSON schema of the answer
(`response_format`, `text.format`, `format`, `output_config.format`,
`generationConfig.responseSchema`, and their other spellings) and the template
arguments of self-hosted backends (`chat_template_kwargs`). See
[Schemas and template arguments](plugins.md#schemas-and-template-arguments).

**Who is affected.**

- `ai_request_guard`: the string values of an answer schema count toward
  `max_prompt_characters`, as those of a tool definition already did.
- `ai_prompt_shield`: a sample value in a schema, such as an email address in
  `examples` or in a `default`, now matches a pattern. Under `action: redact`, a
  match in a property name, an `enum`, or a `const` refuses the request, because
  a rewrite would change what the schema accepts.
- `ai_semantic_firewall`: each schema is one more text for the embedding
  provider. An `extraction.request_json_paths` list replaces the defaults, so it
  does not gain the new paths by itself.
- A request whose template arguments contain `messages`, `tools`, or
  `chat_template` is refused with `400` by these three plugins, and by
  `ai_tool_governor` with `inspect.request_tool_definitions` in `mode: enforce`.
  Those arguments take the place of the members that the plugins judge. The
  settings for a body that cannot be inspected decide, as usual.

**What to do.** Raise `max_prompt_characters` where clients send large answer
schemas. Add `$.response_format.json_schema` and `$.chat_template_kwargs` to a
configured `extraction.request_json_paths` list. Let clients send messages,
tools, and a template in the request's own members.

### AI request plugins read whole tool definitions

**Behavior change.** `ai_semantic_firewall` and `ai_prompt_shield` (in its
default `content` mode) now read the name, the description, and every schema of a
tool definition in the shape of each supported API, and `ai_request_guard` also
counts the definitions in `mcp_list_tools` and `tool_search_output` items. See
[Tool definitions](plugins.md#tool-definitions).

**Who is affected.**

- `ai_prompt_shield`: a sample value in a tool definition, such as an email
  address in a description or in `examples`, now matches a pattern. Under
  `action: redact`, a match in a tool name, a property name, an `enum`, or a
  `const` refuses the request, because a rewrite would change what the tool
  accepts.
- `ai_semantic_firewall`: every schema is one more text for the embedding
  provider, and the built-in pack `indirect_prompt_injection` now applies to tool
  definitions. A schema is read as its plain strings, one per line, and no longer
  as JSON, so its similarity to an example can change slightly. An
  `extraction.request_json_paths` list replaces the defaults, so it does not gain
  the new paths by itself.
- Your custom rules and deny topics judge the added text too.

**What to do.** Watch the decisions of both plugins on tool-heavy routes, in
`warn` mode at first. Remove real personal data from tool descriptions and
examples. Add `$.tools[*].input_schema`, `$.tools[*].functionDeclarations[*]`,
`$.toolConfig.tools[*].toolSpec`, and `$.functions[*]` to a configured
`extraction.request_json_paths` list.

### `ai_tool_governor` checks every name in a tool definition

**Behavior change.** With `inspect.request_tool_definitions: true`,
`ai_tool_governor` now also checks:

- the name of a Chat Completions custom tool (`tools[].custom.name`), which was
  governed under the type `custom` alone;
- the names of the tools in a Responses API namespace, besides the name of the
  namespace;
- the names in `mcp_list_tools` and `tool_search_output` input items, which a
  client replays on later turns;
- every name of an entry that has more than one;
- the `type` of an entry that also has a name, unless the name belongs to the type
  as with Anthropic's `web_search_20250305`. An exact key applies to such a type
  as well;
- the built-in tools of Gemini and Vertex AI (`googleSearch`, `codeExecution`, and
  others) beside other definitions in the same entry.

Entries that were refused in `mode: enforce` because they have no name now pass
under the policy: a Gemini built-in tool is governed under its member name, and a
Bedrock Converse `systemTool` under its `name`. A Bedrock `cachePoint` is no tool
and is ignored.

`ai_transcript_audit` records the names from the same places as `tool_names`.
See
[Names in tool definitions](plugins/ai_tool_governor.md#names-in-tool-definitions).

**Who is affected.**

- Policies with `default_action: deny` whose clients use namespaces: each tool in
  a namespace needs a key, as its calls already do.
- Policies with `default_action: deny` whose clients send a name beside a provider
  type, such as `{"type": "mcp_server", "name": "weather"}` in the Gemini
  Interactions API: the type needs a key too.
- Policies with `default_action: deny` whose clients combine
  `functionDeclarations` with a Gemini built-in tool: the built-in tool needs a
  key.
- Policies with a `custom` or `mcp` key: the key still governs every tool of that
  type that has no key of its own. A key that denies the name of a tool now
  applies to it too, and `ai_tool_governor.tool_names` has the name of the tool
  in place of `custom`.
- Conversations with an MCP server that offers a denied tool: a turn that replays
  the list is refused in `mode: enforce`.
- `ai_transcript_audit`: a request that replays a long list can exceed the limit
  of 64 names, and its record then has `tool_names_truncated`.

**What to do.** Run the policy with `mode: dry_run` first and read
`ai_tool_governor.tool_names`. Add keys or globs for the tools in namespaces, for
the provider types, and for the built-in tools that your clients may use. Let
clients set `allowed_tools` on their `mcp` entries, so that a server's list has
only the tools that the policy admits.

### AI output limits read Ollama and other native cap fields

**Behavior change.** `ai_request_guard` and `ai_rate_limiter` now share one list
of output-cap fields. It adds Ollama's `options.num_predict`, llama.cpp's
`n_predict`, `max_gen_len` (Llama on Bedrock), `inferenceConfig.max_new_tokens`,
and the Vertex `predict` field `parameters.maxOutputTokens`.

**Who is affected.**

- `max_tokens_limit`: a request above the limit in one of these fields is now
  refused or clamped. That includes an Ollama request that sends `num_predict: 0`
  or a negative number, which Ollama reads as "no limit".
- `default_max_tokens`: Ollama requests now receive `options.num_predict`. A body
  that matches several provider shapes receives the default in the field of each.
  A completions request (one with a `prompt`) receives `max_tokens` also when it
  sends `max_completion_tokens`, which only chat endpoints read. A body with
  markers of the Responses API (`input`, `instructions`, `previous_response_id`)
  beside `messages` or `prompt` receives both `max_tokens` and
  `max_output_tokens`.
- `max_tokens_limit: 0` or `default_max_tokens: 0` in front of Ollama: zero means
  "no limit" there, so a request that would need it is refused.
- `supported_schema: ollama`, and other requests known to go to Ollama (an
  `options` object, or a path that ends in `/api/chat` or `/api/generate`): a
  zero or negative `max_tokens`, `max_completion_tokens`, or `max_output_tokens`
  is "no limit" as well, because Ollama's OpenAI-compatible API reads it so.
- `temperature_range`: the range now also covers `options.temperature`,
  `parameters.temperature`, and `textGenerationConfig.temperature`.
- `ai_rate_limiter`: these caps are reserved before the request is sent, so a
  request whose cap does not fit the remaining budget now gets the `429` up front.

**What to do.** If the client path of an Ollama route does not end in `/api/chat`
or `/api/generate`, set `supported_schema: ollama` in `ai_request_guard`, so that
requests without an `options` object receive the default cap too. Do the same for
routes to Ollama's OpenAI-compatible API under `/v1`, so that the caps apply. Raise
`max_tokens_limit` where clients rely on a larger or unlimited `num_predict`.

### AI token budgets cover more stream forms and unreported output

**Behavior change.** `ai_rate_limiter` and `ai_token_metrics` now read token
usage from Gemini's `streamGenerateContent` without `alt=sse` (one JSON array of
stream frames), Ollama's native responses and `application/x-ndjson` streams, and
Cohere v1 streams. `ai_rate_limiter` also charges for output that no usage report
covers.

**Who is affected.**

- Routes to those providers. Calls that used to be charged the pre-request
  estimate, or refused under `on_unmetered_response: reject`, are now charged the
  tokens the provider reports. `application/stream+json` responses are no longer
  collected for these plugins; they are read as they stream.
- `count_mode: completion_tokens` and `total_tokens` under `charge_estimate` (the
  default) or `reject`. When a response ends without a usage report for the
  output it delivered, the charge is now the larger of the previous charge and an
  estimate of that output. In `completion_tokens` mode a request without an
  output cap reserves nothing, so such a response used to cost nothing.
- `charge_estimate` in `completion_tokens` mode, when the upstream content-codes
  a model stream or 4,096 streams are already being read. The stream cannot be
  read, so a request that reserved nothing now gets a `502` before the response
  headers are sent.

**What to do.** For exact counts, have OpenAI-compatible clients send
`stream_options.include_usage: true`. To avoid the `502`, send an output cap
(`max_tokens`, or `default_max_tokens` in `ai_request_guard`), or stop the
upstream from compressing streams. `on_unmetered_response: warn` still charges
reported usage only.

### AI response plugins read more provider shapes and streams

**Behavior change.** `ai_response_guard`, `ai_semantic_firewall` and
`ai_tool_governor` now share one description of provider responses, so
responses that one of them passed without reading are now inspected, and one it
cannot read is refused by an enforcing configuration.

- `ai_response_guard` in content mode reads Cohere v2 and Ollama `/api/chat`
  messages, Ollama `thinking`, Cohere v1 tool calls, Bedrock InvokeModel
  results, newline-delimited JSON, and the JSON array of frames that Gemini
  `streamGenerateContent` sends without `alt=sse`. `max_completion_length`
  counts the assembled text of such a stream. A match in newline-delimited JSON
  cannot be redacted in content mode and answers `502`.
- `ai_response_guard` answers `502` under `reject` and `redact` for a completion
  that holds text in a shape it does not know. The recorded reason is
  `unrecognized_completion_shape`; `warn` records it and passes the response.
- `ai_tool_governor` governs newline-delimited JSON and Gemini's JSON array under
  either `response_tool_calls` or `streaming_response_tool_calls`, whether or not
  the request asked for a stream. In `enforce`, such a stream that cannot be
  read to its end answers `502`.
- `ai_semantic_firewall` treats a Cohere v1 event stream as uninspectable, as it
  already did the newline-delimited form.

**What to do.** Nothing if your backends answer in these shapes and your rules
should apply to them. To see what a rule now matches before it refuses anything,
run `ai_response_guard` with `action: warn` or `ai_tool_governor` with
`mode: dry_run` and read the plugin's metadata in the transaction log. Scope the
plugins to AI routes: a governed route that also serves newline-delimited JSON
of another kind now has that body inspected.

### `ai_semantic_firewall` evaluates the text beside the answer

**Behavior change.** With response inspection on, the default
`extraction.response_json_paths` now also cover:

- refusals, reasoning, and audio transcripts of OpenAI-compatible, Responses API,
  Anthropic, Bedrock Converse, Ollama, and Cohere v2 responses;
- the name and input of a Bedrock Converse `toolUse` block, a Cohere v1 tool
  call, and every Responses API tool kind;
- the Bedrock InvokeModel `generation` and `outputs[].text`, Cohere
  `generations[].text`, and single Hugging Face TGI `generated_text` documents.

Streams are covered like documents. A rule such as `response_leakage` can
therefore match in reasoning that the answer does not repeat, and a response with
long reasoning sends more text to the embedding provider. A stream of
`generation`, `outputs[]`, or `generations[]` fragments cannot be joined and
follows `on_error`.

**What to do.** Nothing if your rules should apply to this text. To see what they
match first, run the plugin with `mode: dry_run`. To leave a kind of text out,
list `extraction.response_json_paths` without its path; the
[path table](plugins/ai_semantic_firewall.md) names one path per kind. A
configuration that already sets `response_json_paths` keeps exactly the paths it
lists, so add the new ones there if you want them. On a proxy that also serves
other JSON, note that `generation`, `generated_text`, `outputs[].text`,
`generations[].text`, `output[].name`, and `tool_calls[]` are read whatever the
rest of the document looks like.

### AI response plugins read hosted-tool results of the Responses API

**Behavior change.** `ai_semantic_firewall` and `ai_response_guard` now also read:

- what a tool the provider ran returned: the `output` and `error` of an MCP or
  shell call, the `outputs` of a code interpreter call, and the `results` of a
  file search;
- the `action` or `actions` of a shell, computer, or web search call, the
  `operation` of a patch call, and the `queries` of a file search.

Both read them in a buffered response and in every event of a stream that
carries them whole. In a stream, `ai_semantic_firewall` also evaluates a finished
copy of a text that differs from the fragments it was streamed in; a copy that
repeats them is not sent to the embedding provider again.

**What to do.** Nothing if your rules should apply to this text. A response with
long tool results sends more text to the embedding provider. To see what your
rules match first, run `ai_semantic_firewall` with `mode: dry_run` and
`ai_response_guard` with `action: warn`. To leave the results out of
`ai_semantic_firewall`, list `extraction.response_json_paths` without
`$.output[*].output`. A configuration that already sets `response_json_paths`
keeps exactly the paths it lists, so add `$.output[*].output` there if you want
the results evaluated.

### AI response plugins read the texts beside a Responses API answer

**Behavior change.** `ai_semantic_firewall` and `ai_response_guard` now also read:

- the `title` and `filename` of each source in a content part's `annotations[]`;
- the `revised_prompt` of an image generation;
- the `pending_safety_checks` of a computer call;
- the `error.message` of a failed response.

`ai_semantic_firewall` also reads an output item's `content` or `summary` that is
one string instead of a list of parts, and `ai_response_guard` the `description`
and `title` of each tool that an `mcp_list_tools` or `tool_search_output` item
lists. All of them are read in a buffered response and in a stream.
`max_completion_length` counts none of the texts that `ai_response_guard` now
reads.

**What to do.** Nothing if your rules should apply to this text. With
`action: redact`, a match is replaced in the title, file name, or description that
the client receives. To see what your rules match first, run
`ai_semantic_firewall` with `mode: dry_run` and `ai_response_guard` with
`action: warn`. A configuration that sets `extraction.response_json_paths` reads
the sources, image prompts, and safety checks through `$.output[*].output`, and
the error message through `$.output_text`.

### `ai_transcript_audit` hashes the decoded text of a compressed response

**Behavior change.** `response_hash` and `response_hash_bytes` of a response
under `Content-Encoding: gzip`, `br` or `zstd` now cover the decoded text, for
buffered and streamed responses. They used to cover the compressed bytes, so
the same answer had one digest per coding, and the excerpt and the MCP outcome
of a compressed answer were unusable. Uncompressed responses keep their
digests.

Records can carry new values:

- `response_hash_scope`: `coded` or `coded_partial` when the response could not
  be decoded; the digest then covers the compressed bytes.
- `response_body_omitted_reason`: `undecodable_content_encoding`,
  `decoded_size_limit` or `decode_capacity`.
- `mcp.calls[].result`: `undecodable`. It counts as an error for
  `sampling.always_capture_on_error`, as does an MCP error inside a compressed
  answer, so routes that compress MCP answers can emit more records.

**What to do.** Teach collectors that validate these fields the new values. If
one recomputes `response_hash` from a stored compressed response, decompress it
first unless the scope starts with `coded`.

### `mcp_gateway` resource denies cover every spelling of a resource

In `aggregate_router` mode, a `policy.resources` deny, or a deny default, now
covers every spelling of the resource it names. A `resources/read` is refused
with `-32001` when its upstream URI names a denied resource after
percent-decoding, dot-segment resolution, or lowercasing of the scheme and
authority. Before, only the literal upstream URI was compared.

If two resources of one server differ only in one of these ways and just one of
them is denied, both are now refused. Add an `allow` entry for the exact public
URI of the one that must stay readable. A deny key with more than 8 levels of
nested percent-encoding is rejected at load.

With a deny default, an allowed template no longer allows a value that leads out
of it: `../private/x` in `file:///srv/public/{path}` is refused. Allow the
resource it names, or a template that covers it, if clients need it.

### `a2a_gateway` decides gRPC methods on the backend path

**Change.** The A2A method of a gRPC request is now the last two path segments, so a listen prefix in front of `/<service>/<method>` no longer keeps the request out of method policy and Agent Card rewriting. The decision is repeated on the path the backend receives, after `strip_listen_path`, route rewrites, `backend_path` and the target's path. A call that is an Agent Card call on only one of the two paths is refused while `discovery.rewrite_agent_card_urls` is on.

**Action.** Check `policy.methods` for gRPC methods that clients reach through a prefixed route: they now need an `allow` under `default_action: deny`. On a proxy where the instance can deny a method or rewrites gRPC Agent Cards (the default), a retry moves to another upstream target only when that target has the same backend path.

### `a2a_gateway` checks the final JSON-RPC body on rewritten routes

**Change.** When a route rewrites the request path, `a2a_gateway` now applies its final request-body check as it does without a rewrite. A request whose method changes after admission, or whose final body can no longer be classified, is refused with the responses described in [`docs/plugins/a2a_gateway.md`](plugins/a2a_gateway.md). The card URL in a rewritten Agent Card now uses the path the client requested.

**Action.** None, unless a body transform on such a route changes the JSON-RPC method on purpose. Allow the resulting method in `policy.methods`.

### CONNECT-UDP routes stay inside their upstream subset and port lane

**Breaking.** With `FERRUM_HTTP3_CONNECT_UDP_ENABLED=true`, a CONNECT-UDP
request on an upstream-backed route now reaches only the targets that ordinary
requests on the route are balanced over:

- A route with `upstream_subset` admits only the targets of that subset. While
  the subset has no healthy member, it admits none.
- A route whose first pick is governed by a port override (`port_overrides` for
  its `backend_port`) admits only the targets on that port.

**What 1.1.1 did.** Admission considered the upstream's whole target list.

**Who is affected.** Clients that open tunnels to a target outside the route's
subset or port lane. They now get `403`, logged with the reason
`connect_udp_target_not_allowed`. Routes without a subset or such an override
do not change. After a reload that moves a target out of the subset, or pins the
route to another one, open tunnels to that target end.

**How to fix.** Label the target into the route's subset, or give the clients a
route on the subset that holds it.

### CONNECT-UDP tunnels end when service discovery withdraws their target

An open CONNECT-UDP tunnel now ends when service discovery has left its target
out of the route's pool for 60 seconds, or as soon as the target requires another
transport. Before, such a tunnel stayed open until its idle or lifetime limit,
unless a reload happened: from then on, a single discovery answer without the
target ended it within a second. An unrelated reload no longer has that effect.
Clients that keep tunnels open for a long time should open a new one when a
tunnel ends. If the provider's `poll_interval_seconds` is 60 or more, one answer
without the target is enough. See
[When a destination is withdrawn](http3.md#when-a-destination-is-withdrawn).

### UDP and DTLS proxy sessions end when their target is withdrawn

A session of a UDP or DTLS proxy now follows its target, like a CONNECT-UDP
tunnel. It ends at the next session check (every
`FERRUM_UDP_CLEANUP_INTERVAL_SECONDS`, 10 seconds by default) after a reload that
takes the target out of the route's upstream or changes the route's
`backend_host`, `backend_port`, or `dns_override`, and after service discovery has
left the target out for 60 seconds. Before, a session kept its target until it was
idle.

**Who is affected.** Long-lived UDP and DTLS flows whose targets change. The next
datagram of a plain UDP client opens a session on a current target, which has no
state of the old one. A DTLS client has to handshake again. Load-balancer health
does not end a session.

**What to check.** Such a session ends with `disconnect_cause: gateway_policy` and
the metadata key `udp.termination_reason`. A `stream_disconnect_cause` alert on
`gateway_policy` now counts it. See
[When a session's target is withdrawn](tcp_udp_proxy.md#when-a-sessions-target-is-withdrawn).

### TCP, UDP and DTLS proxies refuse targets that need a mesh transport

A TCP, UDP or DTLS proxy now refuses a connection or session when the selected
upstream target requires HBONE, sidecar mTLS, cross-cluster or Unix-socket
dispatch. Before, it dialed the target's host and port directly. The gateway does
not tunnel stream proxies over a mesh transport.

**Who is affected.** A gateway with a stream proxy whose upstream uses
`service_discovery.provider: mesh`. Every target of that provider requires a mesh
transport, so such a proxy now serves only the static `targets` that its upstream
also lists. HTTP-family proxies on the same upstream do not change, and neither do
the routes that Ferrum generates from Kubernetes or mesh configuration, or the
TCP and UDP traffic that a mesh node captures.

**What to check.** After the upgrade, each such proxy logs a warning when the
configuration loads:
``stream proxy uses an upstream with `service_discovery.provider: mesh` ``. Give
it an upstream with another discovery provider (`kubernetes`, `dns_sd`, or
`consul`) or with static `targets`. The configuration still loads, so no other
proxy is affected.

A refused connection has `disconnect_cause: gateway_policy` and
`error_class: dispatch_policy_rejected`. An open UDP or DTLS session ends with
`udp.termination_reason: target_transport_changed` when its target starts to
require such a transport. See
[Targets that need another transport](tcp_udp_proxy.md#targets-that-need-another-transport).

### Streamed uploads to an HTTP/3 backend are bounded by `backend_read_timeout_ms`

**Behaviour change.** A streamed request body forwarded to a native HTTP/3
backend must now finish within the route's `backend_read_timeout_ms` (default
`30000`), as it already had to on HTTP/1.1 and HTTP/2 backends. Up to 1.1.1
only the wait for the response head was bounded, so a route could behave
differently once the capability probe moved its backend to HTTP/3.

**Who is affected.** Routes whose backend is reached over HTTP/3 and whose
clients need longer than `backend_read_timeout_ms` to send a request body. An
upload that runs into the bound is answered `408` when the gateway is waiting
for the client, and `504` when the client is still sending or the backend has
stopped reading.

**How to adjust.** Raise `backend_read_timeout_ms` on those routes above the
longest upload you expect, or set it to `0` to remove the bound. The response
head keeps its own full `backend_read_timeout_ms` after the upload ends.

### HTTP/3 clients that stop reading are cut off

**Behaviour change.** `FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS` (default `60`)
now applies to HTTP/3 clients too. Up to 1.1.1 it covered HTTP/1.1 and HTTP/2
only, and an HTTP/3 client that stopped reading a response held its stream and
the backend connection behind it for as long as it kept its QUIC connection
alive.

**Who is affected.** HTTP/3 clients that accept no response bytes for the whole
window: a paused download, or an HTTP/3 WebSocket or CONNECT-UDP client that
leaves its receive window full. Their stream is reset with
`H3_REQUEST_CANCELLED`; the QUIC connection and its other streams continue.
Clients that read slowly but keep granting flow-control credit are not affected.

**How to adjust.** Raise `FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS`, or set it to
`0` to remove the bound. The setting is shared with HTTP/1.1 and HTTP/2.

### Idle pooled HTTP/2 connections are pinged

HTTP/2 keep-alive (`FERRUM_POOL_HTTP2_KEEP_ALIVE_INTERVAL_SECONDS`, default 30 s)
now also runs on idle pooled backend connections, so a peer that disappeared is
detected before a request is sent to it. Each idle connection costs one PING and
one acknowledgement per interval until it is evicted.

**Who is affected.** Deployments with a very large number of idle backend
connections, and backends that close a connection for receiving PINGs while no
stream is open. Some gRPC servers do this with `ENHANCE_YOUR_CALM`
(`too_many_pings`), but with the default 90 s idle timeout the gateway evicts
the connection before it reaches their usual limit.

**What to do.** Usually nothing. If you raised the pool idle timeout for such a
backend, raise `pool_http2_keep_alive_interval_seconds` on its proxies as well,
or permit keep-alive without calls on the server. An interval of `0`
(`FERRUM_POOL_HTTP2_KEEP_ALIVE_INTERVAL_SECONDS=0`) never pings an idle
connection. See
[connection_pooling.md](connection_pooling.md#http2-keep-alive-application-layer).

### Conflicting Kubernetes routes are refused instead of published (#8052)

**Breaking.** The Kubernetes controller now refuses route objects whose
routes a data plane would refuse, instead of publishing them:

- A VirtualService whose own routes a data plane refuses, such as a literal
  `*` in `hosts` or more than 100 hosts, is refused with
  `FerrumAccepted=False`.
- Of two Istio VirtualServices whose `http` routes share a host and listen
  path in one namespace, the newer one is refused with
  `FerrumAccepted=False`. The same applies to a VirtualService
  `tcp[]` route and another VirtualService's passthrough `tls[]` route on one
  port, and to a VirtualService `tcp[]`/`tls[]` route and a TCPRoute or
  TLSRoute on one port (a refused route reports `Accepted=False`).
- Of two TCPRoutes on one listen port of a serving namespace, the newer one
  stays attached but opens nothing there: `Programmed=False` / `Conflicted`.
  This applies to one TCP Gateway listener and to listeners of two Gateways that
  declare the same port, and the newer route's listeners on other ports keep
  serving (#8085). Two UDPRoutes on one Gateway listener were already
  arbitrated this way; two on one port of different Gateways now are too.
- A TCPRoute with more than one rule on a Gateway listener is refused with
  `Accepted=False` / `UnsupportedValue`.

"Newer" means a later `metadata.creationTimestamp`, then namespace/name.

**What 1.1.1 did.** It published these routes, and every data plane of the
namespace refused the snapshot: it kept serving its previous configuration and
applied no later change to that namespace, Kubernetes or not, until the
conflict was removed. A namespace affected today is frozen already.

**Who is affected.** Clusters where such a pair or a multi-rule TCPRoute
exists. After the upgrade the older resource keeps serving, the newer one
reports the refusal in its status, and the namespace's data planes apply
changes again.

**How to check.** Look for VirtualServices and routes that report
`FerrumAccepted=False` or `Accepted=False` after the upgrade, for TCPRoutes and
UDPRoutes that report `Conflicted=True` (they can stay `Accepted=True`; one that
lost all its listeners also has `Programmed=False` / `Conflicted`), and for CP
errors containing `Kubernetes configuration rejected for namespace`.

**How to fix.** Give the newer resource a distinct host, path or port, merge
the two resources, or give each rule of a multi-rule TCPRoute its own
TCPRoute and listener.

### Per-route admission for oversized Kubernetes route expansions and dispatch configs

The Kubernetes translator now refuses individual routes that exceed Ferrum's
data-plane size and path bounds at translation time, instead of letting them
reach the publish-time namespace containment gate or data-plane snapshot
validation:

- **Istio `VirtualService` HTTP `match[].uri` paths.** VirtualService HTTP
  routes now run the same listen-path admission check as Gateway API routes at
  translation time (maximum 500 bytes, no control characters, canonical policy
  path, compilable regex), including on guarded routes that collapse onto a
  broader `listen_path`. An inadmissible VirtualService is refused per object
  with `FerrumAccepted=False` / `Invalid` naming the failing match and limit.
- **Per-upstream target limit (`MAX_TARGETS_PER_UPSTREAM`, 1000).** A route
  whose headless Service, selector-less Service (counting unique `(address,
  port)` endpoints across slices), `ServiceImport`, combined rule
  `backendRefs`, or VirtualService `http[].route[]` expands to more than 1000
  targets is refused per object (`Accepted=False` / `UnsupportedValue` on
  Gateway API routes; `FerrumAccepted=False` / `Invalid` on VirtualServices)
  rather than being silently truncated or containing a shared Gateway's entire
  namespace. Selector-backed ClusterIP Services with session persistence keep
  their existing Service DNS fallback and warning.
- **`mesh_route_dispatch` plugin config size limit (`MAX_PLUGIN_CONFIG_SIZE`,
  1 MiB).** A single route (`HTTPRoute`, `GRPCRoute`, or `VirtualService`)
  whose generated `mesh_route_dispatch` plugin config exceeds 1,048,576 bytes
  is refused at translation time. When multiple `HTTPRoute`, `GRPCRoute`, or
  GAMMA routes merge onto one shared proxy whose combined
  `mesh_route_dispatch` config exceeds 1 MiB, routes are admitted in Gateway API
  conflict order (by `metadata.creationTimestamp`, then `{namespace}/{name}`,
  then kind) so older routes stay programmed and newer overflowing route(s) are
  refused with `Accepted=False` / `UnsupportedValue`; on a GAMMA Service where
  GEP-1294 `GRPCRoute` port precedence and the 1 MiB budget form a cycle, the
  cycle is broken deterministically by refusing the cycling `GRPCRoute`(s) on
  those ports. A refused route no longer keeps other routes off a host and
  path, so refusing one can uncover another. The controller follows that for
  five rounds in one reconcile, whatever the routes are refused for. In the
  fifth it decides everything that is left: claims that conflicted with a route
  refused there stay withdrawn, with `Conflicted=True`, until the refused route
  is fixed or removed. See
  [Refused objects and translation passes](mesh.md#refused-objects-and-translation-passes).

**What changed.** Previously, oversized upstreams and merged
`mesh_route_dispatch` configs were not checked per route. One of them made data
planes refuse the snapshot, or held the whole namespace of a shared Gateway,
which stopped updates for the other routes on that Gateway. Now only the
offending route is refused and every other route keeps updating.

**How to check.** Inspect route status conditions for `Accepted=False`
(`UnsupportedValue`) or `FerrumAccepted=False` (`Invalid`) messages naming the
500-byte listen-path limit, the 1000-target per-upstream limit, or the
1,048,576-byte plugin config size limit.

**How to fix.** Shorten or canonicalize the VirtualService URI match, route to
a ClusterIP Service (or split large endpoint sets across Services/routes so
each upstream has at most 1000 targets), or split large merged rule sets across
distinct hostnames or listen paths so each proxy's `mesh_route_dispatch` config
stays within 1 MiB.

### Kubernetes routes with values the data plane refuses are refused one by one

**What changed.** The controller accepted some route values that the plugin
configuration generated from them does not, which stopped configuration updates
for the whole namespace. It now refuses the route itself. Newly refused:

- `RequestRedirect` replacement paths with whitespace, control characters or
  characters outside ASCII (`Accepted=False`, reason `Invalid`).
- `RequestHeaderModifier` entries that set, add or remove `X-Ferrum-Hops`
  (`Accepted=False`, reason `UnsupportedValue`), and the same operations in a
  VirtualService's `headers.request` (`FerrumAccepted=False`, reason
  `Invalid`).
- VirtualService `rewrite.uri` values that are not an absolute, canonical path,
  and `redirect.scheme` values other than `http` and `https`.
- A VirtualService whose credentialed `corsPolicy` has an origin regex that
  does not pin a host.
- Any other route that generates a configuration a data plane cannot load.

If a generated configuration still fails when it is published, only the route
proxy it belongs to answers `500`. Its routes report `Programmed=False`, or
`FerrumAccepted=False` on a VirtualService, with reason
`RouteConfigurationRefused`.

**Who is affected.** Clusters with such a route. It did not work before: its
namespace kept serving its last accepted configuration, or nothing after a
control plane restart.

**How to check.** Look for `Accepted=False` or `FerrumAccepted=False` on routes
after the upgrade. The message names the field or quotes the failed check.

**How to fix.** Correct the value the message names.

### Kubernetes status reports a namespace the controller did not publish (#8102)

**What changed.** The controller keeps a namespace on its last accepted
Kubernetes configuration when a data plane would refuse the current one (for
example, a route that collides with a proxy created through the Admin API).
Status did not show it: routes in such a namespace still reported that they
were programmed. Now, for as long as the namespace is held:

- Gateway API routes, Gateways, listeners and ListenerSets served from it
  report `Programmed=False` with reason `NamespaceHeld`. `Accepted` stays
  `True`. While the Service named by
  `FERRUM_GATEWAY_API_DATA_PLANE_SERVICE_NAME` has no ready endpoint, a
  Gateway, listener or ListenerSet reports `DataPlaneNotReady` instead.
- A VirtualService that serves in it reports `FerrumAccepted=False` with
  reason `NamespaceHeld`.

Traffic is unchanged: the last accepted configuration keeps serving.

**Who is affected.** Automation that waits for these conditions, such as a
deployment check on `Programmed` or `FerrumAccepted`. It now waits (or fails)
where it used to pass for a change that was not applied.

**How to fix.** The condition message names the namespace, and the control
plane logs an error starting with `Kubernetes configuration rejected` that
names the failed check. Fix that resource; the next reconcile publishes the
namespace and clears the condition.

### A hostless HTTPRoute is served on every listener it attaches to (#7845)

**Behaviour change.** An HTTPRoute or GRPCRoute with no `hostnames` whose
parentRef selects a whole Gateway attaches to every listener of that Gateway.
In 1.1.1, when the Gateway also had a hostname-less listener, the route was
served only on the hostname-less listener(s), while status reported it
attached and `Programmed` on every listener. It is now served on each
listener with that listener's own hostname: any host on a hostname-less
listener, the listener hostname on a hostnamed one.

**Who is affected.** Gateways that mix hostname-less and hostnamed listeners
on different ports, such as a plain `http` listener next to an `https`
listener with a hostname, with hostless routes attached to the whole Gateway.

**What changes.** Those routes start serving the hostnamed listeners' ports.
Each new claim is arbitrated against the routes already on that port and
path in the same namespace: the older route (oldest `creationTimestamp`, then
`{namespace}/{name}`) keeps the overlapping host+path, and the newer one is
reported `Conflicted=True` for that claim only. A route that served a
hostnamed port alone in 1.1.1 can therefore lose that path to an older
hostless route on the same Gateway, and a GRPCRoute on such a listener can
lose it to an older hostless HTTPRoute (the Gateway API cross-kind rule), as
long as that HTTPRoute still serves something on the listener (#8091). Two
routes of one kind making the same match on one listener now contend whatever
their parentRef spelling (whole Gateway or `sectionName`): the older one keeps
it, where 1.1.1 could merge them. To keep a route off a listener, give its
parentRef a `sectionName` or `port`.

**Proxy IDs change.** Such a route also gets a new proxy ID on the listener it
already served. A route served on one listener uses the short ID
`gwapi-route-<ns>-<name>-httproute-<rule>` (`grpcroute` for a GRPCRoute, plus
the match index when a rule has several matches). A route served on several
listeners adds `-host<n>-listener-<digest>` for each one, including the first.
Dashboards, alerts and log queries that name the old ID (the `proxy_id` metric
label and log field) need the new one, and per-proxy runtime state such as
circuit breakers and passive health starts fresh under it.

### Injected sidecars capture IPv6 by default

**Breaking for dual-stack and IPv6-only pods.** With `iptables` capture the
injector rendered IPv6 rules only when a capture include or exclude range was
IPv6. Now it always does:

- Inbound IPv6 TCP, and UDP when UDP capture is on, is captured like IPv4,
  whatever the outbound ranges say. A `STRICT` pod refuses plaintext on its IPv6
  address too, and `mesh_authz` applies there.
- With no include range configured, outbound IPv6 is captured as well
  (`0.0.0.0/0` and `::/0`). An explicit IPv4-only list still leaves outbound
  IPv6 alone.
- `FERRUM_MESH_IP6TABLES_ENABLED=auto` skips the IPv6 rules only in a pod without
  a routable IPv6 address. If the pod has one and the rules cannot be installed,
  the init container fails and says why. Ambient per-pod UDP capture applies the
  same test when one of its ranges is IPv6.
- `FERRUM_MESH_IP6TABLES_ENABLED=true` now needs working `ip6tables` for every
  iptables-captured pod, not only for those with an IPv6 range.

Pods and nodes without IPv6 keep starting under the default `auto`.

**Who is affected.**

- Clients that reach an injected pod in plaintext over IPv6: under `STRICT` they
  are refused, and under `PERMISSIVE` the pod's authorization policies now apply
  to them.
- Injected pods that call out over IPv6: the sidecar now applies its outbound
  policy, so `outboundTrafficPolicy: REGISTRY_ONLY` refuses destinations outside
  the registry.
- Clusters that give pods IPv6 addresses on nodes whose kernel has no IPv6 `nat`
  table: injected pods stay in init until it is available.
- Hand-rolled sidecars that set `FERRUM_MESH_CAPTURE_MODE=iptables`: they now
  serve captured IPv6 without an IPv6 range. If
  `FERRUM_MESH_INBOUND_LISTEN_ADDR` or `FERRUM_MESH_OUTBOUND_LISTEN_ADDR` is a
  specific address (neither a wildcard nor loopback), or
  `FERRUM_MESH_CAPTURE_IPV6_ENABLED=false` is set, startup fails until you change
  it or opt out. The rules you install yourself are not changed: add the
  `ip6tables` half.

**Operator action:** re-create injected pods to apply the new rules. To keep only
outbound IPv6 uncaptured, set `FERRUM_MESH_CAPTURE_INCLUDE_CIDRS=0.0.0.0/0` on the
injector. To opt out of IPv6 capture entirely, set
`FERRUM_MESH_IP6TABLES_ENABLED=false` on the injector (and on hand-rolled
sidecars): IPv6 traffic then reaches and leaves the pod without mesh mTLS or
authorization, so do this only where pods have no routable IPv6 address or
another control covers it.

### Ambient captures outbound IPv6 by default

**Breaking for dual-stack and IPv6-only pods enrolled by the node agent.** The
default of `FERRUM_MESH_CAPTURE_INCLUDE_CIDRS` for the node agent and for Ambient
UDP capture (chart: `nodeAgent.capture.includeCidrs`) is now `0.0.0.0/0,::/0`; it
was `0.0.0.0/0`. A NodeWaypoint node agent already captured IPv6.

- Outbound IPv6 TCP connections of `local_pod` pods are captured. The Ambient
  proxy listens on `[::1]` next to `127.0.0.1` for them, and a wildcard
  `FERRUM_MESH_OUTBOUND_LISTEN_ADDR` is served as one dual-stack `[::]` listener.
- An application that reaches an IPv4 peer through an IPv6 socket
  (`::ffff:a.b.c.d`) follows the IPv4 include and exclude ranges, in both proxy
  modes. In `local_pod` mode such connections were not captured. In
  `node_waypoint` mode they followed the IPv6 ranges, so a list of specific IPv4
  ranges now narrows them.
- Connections to `127.0.0.0/8` and `::1` are never captured.
- With Ambient UDP capture on, IPv6 datagrams are captured like IPv4 ones, and
  one whose destination is not a mesh UDP Service is dropped.
  `FERRUM_MESH_IP6TABLES_ENABLED=true` then needs working `ip6tables`.

**Who is affected.** Pods that call out over IPv6, or to IPv4 peers through IPv6
sockets: the proxy now applies its outbound policy to them, so
`outboundTrafficPolicy: REGISTRY_ONLY` refuses destinations outside the registry.
IPv4-only clusters keep starting; a proxy without IPv6 serves IPv4 alone.

**Operator action:** upgrade the Ambient proxy before the node agent, or together
with it. An older proxy has no `[::1]` listener, so captured IPv6 connections are
refused until it is upgraded. An explicit range list keeps its meaning: with IPv4
ranges only, IPv6 stays uncaptured in `local_pod` mode, and the node agent now
warns for each pod that has an IPv6 address. Add `::/0` to capture it, or put
`::/0` in `FERRUM_MESH_CAPTURE_EXCLUDE_CIDRS` to keep it out without the warning.

### Only the sidecar accepts connections on its ports (#8115)

With `iptables` capture, the init container now also installs `filter` rules, in
both address families, that let only the proxy UID (`FERRUM_MESH_PROXY_UID`,
default `1337`) accept TCP connections on the sidecar's ports: `15001`, `15006`,
`15020` when application probes are rewritten, and `9000` when the metrics scrape
is on. Before, another container of the pod could take one of these ports while
the sidecar restarted, and receive the redirected connections.

**Who is affected.**

- A pod with an application container that listens on one of these ports:
  connections to it time out.
- A pod that sets the sysctl `net.ipv4.tcp_syncookies=2`: captured outbound TCP
  connections time out. The default `1` works.
- Nodes whose kernel has no iptables `filter` table or no `owner` match in it:
  the init container fails, as it does for the `nat` rules.

**Operator action:** move application listeners to other ports, do not run
application containers as the proxy UID, and re-create injected pods to apply the
new rules. If you write the capture rules of a sidecar yourself, see
[Port and IP-Range Capture Overrides](mesh.md#port-and-ip-range-capture-overrides)
for the rules to add.

### eBPF capture keeps the outbound capture port for the proxy

**Breaking for an application that listens on the outbound capture port** (the
port of `FERRUM_MESH_OUTBOUND_LISTEN_ADDR`, default `15001`) in a pod enrolled by
the node-agent with `captureMode: ebpf`. Its TCP `bind()` to that port, on any
address, now fails with `EPERM` ("Operation not permitted"). Before, it succeeded
or failed depending on whether the proxy already had the port. This extends the
rule that injected sidecars with `iptables` capture follow (#8115) to eBPF
capture.

**Action.** Before upgrading, look for containers in enrolled pods that listen on
the port, and move them to another one, or change the capture port on the
node-agent and the proxy together. Do not run an application container as
`FERRUM_MESH_PROXY_UID` (default `1337`). If a pod sets
`net.ipv4.ip_local_port_range` to a range that contains the capture port, add the
port to the pod's `net.ipv4.ip_local_reserved_ports`.

Running pods get the rule when the upgraded node-agent enrolls them again. An
application that already listens on the port keeps it until the pod is recreated;
in NodeWaypoint, alert on
`ferrum_mesh_node_waypoint_outbound_capture_port_conflicts` staying above zero to
find such pods. See "The outbound capture port belongs to the proxy" in
`docs/mesh.md`.

### eBPF node-agent: per-pod capture and guard survive the node-agent

The eBPF node-agent now pins each enrolled pod's cgroup capture hooks and
host-veth direct-pod guard under `/sys/fs/bpf/ferrum/pods/` on the host bpffs,
and a shutdown no longer detaches them. Earlier releases removed them on every
node-agent restart, SIGKILL, or crash. Now enrolled pods stay captured and
guarded while no node-agent runs: in `node_waypoint` mode, new direct inbound
connections other than kubelet probes are dropped, and on a graceful restart a
pod's outbound TCP connects are refused until the new node-agent re-enrolls it,
where they previously left the pod uncaptured.

**Who is affected.** Clusters running the node-agent with `captureMode: ebpf`.
The guard part needs kernel 6.6 or newer (TCX links); on older kernels a
graceful restart still removes the guard, as before.

**Action.** The upgrade itself needs none: the first restart onto this release
still detaches (the old binary does), and from then on restarts hand over.
Before removing Ferrum from a node (`helm uninstall`, `nodeAgent.enabled=false`,
or leaving eBPF capture), un-mesh the pods while the node-agent still runs
(drop the pod-level `ferrum.io/mesh` label and `ferrum.io/inject` annotation
from the pod template or the running pods; a namespace label does not
un-enroll running pods), or delete `/sys/fs/bpf/ferrum/pods` on the node
afterwards: a stopped agent no longer releases them, so they would keep
refusing outbound connects and, in `node_waypoint` mode, dropping new direct
inbound ones other than kubelet probes. Restarting the
workloads also restores their connectivity, but leaves the old pods' pins (and
their inert links) in bpffs until that directory is deleted, the node reboots,
or a later node-agent releases them. Alert on node-agent readiness: while it is not ready, new
pods are not enrolled and enrollment changes are not applied.

**Downgrading below this release.** An older node-agent does not know the
pins: it attaches its own links next to them and never releases them, and the
two stacked capture hooks break the enrolled pods' outbound connections. After
rolling back, delete `/sys/fs/bpf/ferrum/pods` on each node (restarting the
enrolled workloads also restores outbound, but leaves the stale pins behind).

### Sidecar admin and probe listeners serve both address families

Inbound capture leaves out the ports the sidecar itself answers on: the
application-probe port (15020), and the admin port (9000) when the opt-in
metrics scrape is on. The sidecar now owns those ports in every address family
that is left out:

- `FERRUM_ADMIN_BIND_ADDRESS=::` in a mesh Sidecar accepts IPv4 and IPv6 even
  where the pod sets `net.ipv6.bindv6only=1`. Before, that sysctl limited it to
  IPv6. Other modes and topologies still follow the sysctl.
- The application-probe listener falls back to `0.0.0.0` only on a host without
  IPv6. When another socket holds the port in one address family, the sidecar
  now stops with the bind error; before, it served IPv4 only.

**Operator action:** if a manually configured Sidecar relied on
`net.ipv6.bindv6only=1` to keep admin off IPv4, bind a specific IPv6 address or
set `FERRUM_ADMIN_ALLOWED_CIDRS`. If a sidecar reports port 15020 in use, move
the application container that binds it to another port. Re-create injected pods
to apply the new capture rules.

### TCP and TLS VirtualService routes apply in their own namespace

**Breaking.** A VirtualService `tcp[]` or `tls[]` route opens a listening port
in the data plane that serves it. 1.1.1 applied such a route in every namespace
its `exportTo` admits, which is every namespace when `exportTo` is omitted. It
now applies:

- on the `mesh` gateway (the default): only in the VirtualService's own
  namespace. `exportTo` can still withhold it, but no longer extends it.
- on a named gateway (`gateways: [infra/edge]`): only in that gateway's
  namespace, on data planes with `FERRUM_STREAM_GATEWAY_REF=infra/edge`. When it
  cannot share a port with a route of that namespace, that namespace's route is
  kept, whichever is older. The Istio `Gateway` must also admit the route; see
  the next section.

A route to a destination in another namespace is unaffected; what matters is
where the clients are. `http[]` routes are unaffected.

A Sidecar now binds the listener of a `mesh` route to `127.0.0.1` instead of
`FERRUM_STREAM_PROXY_BIND_ADDRESS`, because it serves the application in its own
pod:

- an application that dials its own pod IP, or another pod that dials this
  listener, no longer reaches it. Dial `127.0.0.1:<port>` from the application;
- `sourceSubnets` on such a route is matched against `127.0.0.1`.

A process bound to a named gateway keeps the configured bind address.

A stream route that cannot be served no longer affects the rest of a mesh data
plane. These routes are left out one by one, where 1.1.1 refused the complete
configuration or did not start:

- a route on a port the data plane uses or reserves. This includes `8000`,
  `8443`, `9000` and `9443` unless you moved `FERRUM_PROXY_HTTP_PORT`,
  `FERRUM_PROXY_HTTPS_PORT`, `FERRUM_ADMIN_HTTP_PORT` or
  `FERRUM_ADMIN_HTTPS_PORT`;
- a `mesh` VirtualService route on a port of the sidecar's own workload, on that
  workload's sidecar only. The other sidecars of the namespace still open a route
  on `3306` for their applications, and it no longer competes with mysql for its
  port. The injector now tells the sidecar its workload's ports in the new
  `FERRUM_MESH_WORKLOAD_PORTS`, because the mesh configuration describes a pod
  only once it is Ready;
- a VirtualService route on a port another listener of the data plane serves,
  a `tcp[]` route beside a `tls[]` route on one port included;
- a VirtualService route no listener can serve, such as one that an older
  control plane published with an id over the length limit;
- a NodeWaypoint DTLS Service while the node has no DTLS certificate, or while
  its PeerAuthentication is `STRICT` and the node has no DTLS client CA. A
  listener that was running for it stops;
- a route whose port cannot be opened. It is retried in the background, and
  the pod is ready without it. An east-west gateway still needs its own
  listener to be ready. A `dp` mode gateway is also ready without a
  VirtualService `tcp[]`/`tls[]` listener it cannot open; every other listener
  still decides its readiness.

A route whose `gateways` do not include the process's
`FERRUM_STREAM_GATEWAY_REF` used to open a port and refuse every connection. It
now opens none, in every mode.

**Who is affected.** Clusters with a VirtualService that has `tcp[]` or `tls[]`
routes and clients in another namespace, or clients that reach a sidecar's route
listener at a pod IP; sidecars that the injector does not manage; and monitoring
that relied on a mesh pod being unready while a stream port could not be opened.

**How to check.** Before the upgrade, list VirtualServices with `spec.tcp` or
`spec.tls` and look for clients in other namespaces. After it,
`status.ferrum.translation.mesh_l4_routes` says where the `mesh` routes apply
(`own_namespace`, or `none` when `exportTo` names only other namespaces), and
`ferrum_mesh_stream_listeners_unopened` counts, by reason, the routes a data
plane opens no listener for; each is named in its log.

**How to fix.** Create the VirtualService in each namespace whose workloads use
the route. Declare your workloads' `containerPort`s and restart injected
workloads, so that their sidecars know which ports are theirs. Set
`FERRUM_MESH_WORKLOAD_PORTS` yourself on a sidecar the injector does not manage
(`none` when its workload serves no port). Move a route that is refused with
`own_port` to another port. Where several workloads share a service account, or
a client needs a route before it is Ready, see
[which ports are the workload's own](mesh.md#routes-on-a-port-that-is-taken).

**Upgrade order.** Where a route applies is decided by the control plane, so
that part changes when the control plane is upgraded. Leaving out a route that
cannot be served is decided by each data plane, with any control plane version.

### An Istio Gateway decides which TCP and TLS routes its data planes serve

**Breaking.** A VirtualService `tcp[]` or `tls[]` route on a named gateway
(`gateways: [infra/edge]`) opens a listening port in that gateway's data planes.
1.1.1 served such a route on the VirtualService's word alone and did not read
the `Gateway`. The control plane now reads the `networking.istio.io` `Gateway`
of that name and serves the route only when one of its `spec.servers[]` declares
the port, carries that kind of route, and lists the route's hosts for the
VirtualService's namespace. This holds for a gateway in the VirtualService's own
namespace too. The full rule is in
[mesh.md](mesh.md#which-routes-a-named-gateway-serves).

`mesh` routes, `http[]` routes and Gateway API resources are unaffected.

**Who is affected.** Clusters with a VirtualService that has `tcp[]` or `tls[]`
routes on a named gateway, when no Istio `Gateway` object of that name exists,
or when its `servers[]` do not match the routes. In particular:

- a `Gateway` name that was only a label shared with `FERRUM_STREAM_GATEWAY_REF`;
- a server that terminates TLS (`tls.mode: SIMPLE` or `MUTUAL`) in front of a
  `tcp[]` route. Ferrum never terminated TLS for these routes. Its clients spoke
  plain TCP to the port, or TLS to the destination itself;
- a server with a `bind` address.

**How to check.** Before the upgrade, list the VirtualServices with `spec.tcp`
or `spec.tls` whose `gateways` name anything but `mesh`, and compare each with
its `Gateway`. After it, a route that is not served is listed in the
VirtualService's `status.ferrum.translation.gateway_route_refusals` with a
reason. `FerrumAccepted` is `False` with reason `NoServingGateway` when nothing
else of the VirtualService is served.

**How to fix.** Create or extend the `Gateway` in the gateway's namespace before
the upgrade. The Istio CRD has to be installed for that; earlier versions ignore
the object.

```yaml
apiVersion: networking.istio.io/v1
kind: Gateway
metadata: {name: edge, namespace: infra}
spec:
  selector: {app: ferrum-edge-gateway}
  servers:
    - port: {number: 5432, name: tcp-db, protocol: TCP}
      hosts: ["team-a/db.example.com"]
```

If `FERRUM_K8S_WATCH_NAMESPACES` is set, it must include the gateway's namespace.

**Upgrade order.** The control plane needs `get/list/watch` on
`gateways.networking.istio.io`. The Helm chart grants it in the same upgrade. If
you maintain the RBAC yourself, extend it before you upgrade the control plane:
where the CRD is installed and the grant is missing, the control plane logs the
rejected watch and retries it. Until the watch succeeds it serves no `tcp[]` or
`tls[]` route on a named gateway, and it cannot give the mesh configuration a new
revision. Data planes need no change.

### The oldest ServiceEntry supplies a contested external host

An EgressGateway has one route per HTTP-family host, one listener per TCP port
and one admission per UDP `(host, port)`. When ServiceEntries in several
namespaces declared the same one, the gateway took the entry whose namespace
sorts first. It now uses this order:

1. an entry in the gateway's own namespace;
2. an entry in the mesh root namespace (`istio-system` by default);
3. the oldest entry (`metadata.creationTimestamp`, then `namespace/name`; file
   and native configuration use the listed order).

The entry that comes first also owns the host for DestinationRule lookup. A
host declared in two namespaces used to have no owner, so a rule from either
namespace was ignored; the first entry's namespace now keeps its rules, and the
other namespace's rules stay ignored.

**How to check.** Look for ServiceEntries with the `FerrumAccepted` reason
`Conflicted`. `status.ferrum.translation.conflicts` names each contested
declaration and the entry that supplies it. A host whose entries sit in several
namespaces may be routed to a different entry's endpoints after the upgrade.

**How to fix.** Keep one entry per external host and TCP port, or declare it in
the gateway's own namespace or the mesh root namespace. Restrict
`spec.exportTo` on entries that only one team uses.

### Trust-domain aliases apply only between equivalent trust domains

`FERRUM_MESH_TRUST_DOMAIN_ALIASES` now joins the listed trust domains and the
data plane's own into one set. A trusted HBONE assertor (`ztunnel`, `waypoint`,
or an entry of `FERRUM_MESH_TRUSTED_HBONE_ASSERTORS`) may assert a
`source.principal` of another trust domain only when its own trust domain and
the asserted one are both in the set. Before, only the asserted trust domain was
checked. Assertions within one trust domain do not change, and nothing changes
when no aliases are set.

**How to check.** Assertions that are no longer honored are logged with
`mesh_authz.ignored_baggage=trust_domain_mismatch`, and the request is
authorized as the peer itself.

**How to fix.** List every trust domain your own mesh issues under. The local
one is taken from `FERRUM_MESH_WORKLOAD_SPIFFE_ID`, or from the local trust
bundle. A `mesh_authz` or `workload_metrics` instance you configure yourself
needs the new `local_trust_domain` key, or every member of the set in
`trust_domain_aliases`: a single alias with no `local_trust_domain` joins
nothing.

### Mesh DNS answers a Service's name only from its own namespace

With `FERRUM_MESH_DNS_PROXY_ENABLED=true`, a ServiceEntry host that is a name in
the cluster domain is answered only when the ServiceEntry is in the namespace
the name belongs to, or in the mesh root namespace. `payments.bank.svc.cluster.local`
declared in another namespace is left to the upstream resolver, which answers
the real Service. This covers Service and pod names, `clusterset.local` names,
wildcards over them, and `payments.bank` when that Service exists. A wildcard
over a single label (`*.internal`) declared outside the namespace of that name
answers only for workloads in the ServiceEntry's own namespace.

An external host declared in several namespaces used to be answered with the
endpoints of all of them. It is now answered from one namespace: the workload's
own, then the mesh root namespace, then the one with the oldest entry.

**How to check.** Look for `mesh DNS proxy` in
`status.ferrum.translation.deferred_fields` of your ServiceEntries. The data
plane also logs a warning that names the ServiceEntry.

**How to fix.** Declare the ServiceEntry in the namespace the name belongs to,
or in the mesh root namespace when it should answer for the whole mesh.

### Invalid mesh objects are refused one by one

A mesh data plane refuses its whole slice when one object in it fails
validation. The Kubernetes translator now applies those checks per object, so
an object that used to be reported `FerrumAccepted=True` while data planes
refused everything delivered with it is now `FerrumAccepted=False` with the
reason, and every other object keeps updating. A refused AuthorizationPolicy,
PeerAuthentication, RequestAuthentication or Sidecar is published as its
fail-closed marker, as before.

**What changed.**

- `ServiceEntry`: a blank endpoint address, or `endpoints[]` under
  `resolution: NONE` (the default when `resolution` is omitted), refuses that
  ServiceEntry. `endpoints[]` under `resolution: DNS` is now supported: the
  gateway dials the declared addresses and no longer resolves the host.
- `AuthorizationPolicy` patterns that are not valid globs,
  `RequestAuthentication` keys or URLs that `jwks_auth` cannot load, `Sidecar`
  egress hosts that are not `namespace/host` patterns, and a `VirtualService`
  whose derived route ids exceed 254 characters refuse that object.
- `DestinationRule` `trafficPolicy.tls` that a node cannot apply (for example
  `ISTIO_MUTUAL` on a node without a file-based SVID) used to refuse the slice.
  The slice now applies, and only the destination, port or subset the setting
  covers fails closed.
- A `RequestAuthentication` whose `jwksUri` names an address the node's backend
  egress policy denies used to refuse the slice. The slice now applies, and
  every token of that issuer is rejected.

**How to check.** Look for `FerrumAccepted=False` on Istio objects after the
control plane is upgraded, for `ferrum_backend_tls_refusals_total{surface="slice_apply"}`,
and for data-plane warnings that name a refused `trafficPolicy.tls` or a denied
`jwksUri`.

**How to fix.** Correct the field the condition names. For `ISTIO_MUTUAL` on an
external destination, use `MUTUAL` with an explicit client certificate or give
the node a file-based SVID.

### Mesh federation and remote-discovery URLs: wider SSRF screen (#8055)

**Breaking (narrow).** A mesh `multi_cluster.remote_clusters[]`
`federation_endpoint` or `control_plane_url` whose host is an IP literal in
the backend dangerous-range baseline is now dropped at slice apply with a
`WARN`. 1.1.1 already refused link-local, unspecified, broadcast and
multicast literals; the screen now also refuses `100.100.100.200`,
`fd00:ec2::254`, the rest of `0.0.0.0/8`, and the IPv4-compatible and NAT64
encodings of any blocked address. The screen does not follow
`FERRUM_BACKEND_BLOCK_DANGEROUS_RANGES` or `FERRUM_BACKEND_ALLOW_CIDRS`.

**Who is affected.** Only a mesh deployment that points a remote cluster's
federation or discovery URL at one of those addresses. With the default
baseline on, a federation poll to such an address was already refused when it
dialed, so only the log line changes (`Dropping federation_endpoint that failed
SSRF/scheme validation` instead of a repeated poll failure).

**How to fix.** Point the URL at the real federation bundle endpoint or remote
control plane, by hostname or by a unicast address. Loopback stays accepted.

### Inbound HBONE tunnels end at the authenticated-stream maximum lifetime (#7764)

**Behaviour change.** `FERRUM_AUTHENTICATED_STREAM_MAX_LIFETIME_SECONDS`
(default `3600`) now bounds inbound mesh HBONE tunnels (byte-stream, datagram
and ServiceWaypoint L7) that admitted an authenticated principal, such as a
peer SVID. Up to 1.1.1 such a tunnel ended only when the peer SVID expired, so
it could outlive the configured maximum.

**Who is affected.** Mesh deployments (Sidecar, Ambient, waypoints) that keep
one HBONE tunnel open longer than the maximum: long-lived database, message
broker or streaming connections carried through the mesh. With the default,
such a tunnel is now reset with `RST_STREAM(CONNECT_ERROR)` one hour after its
CONNECT, or earlier when the peer SVID expires first. The application sees its
connection closed and must reconnect; the next CONNECT is admitted with a fresh
lifetime.

**How to check.** After upgrading, watch
`ferrum_mesh_hbone_tunnel_revocations_total{reason="authenticated_stream_max_lifetime"}`.
A steady rate means tunnels are reaching the maximum.

**How to adjust.** Make sure clients reconnect after a dropped connection
(most connection pools do), or raise
`FERRUM_AUTHENTICATED_STREAM_MAX_LIFETIME_SECONDS` (up to `86400`). The
setting also bounds every other authenticated stream, so raising it lengthens
those as well. There is no setting that leaves HBONE tunnels unbounded.

### Sidecars reach Services their egress admits in another namespace (#7859)

With `FERRUM_MESH_SIDECAR_ENFORCED=true`, a Sidecar or Ambient data plane whose
`Sidecar` egress admits another namespace (`*/*`, `backend/*`, ...) now
receives the workloads of the admitted Services there, so requests to them are
routed instead of answered `404`. The data plane asks for them with the new
`egress_admitted_workload_import` capability (native `MeshSubscribe` field 13,
xDS `Node.metadata`). An older data plane does not ask and keeps the previous
namespace-local view (still `404`), so a control-plane-first upgrade changes
nothing until each data plane is upgraded. The imported route answers only to
namespace-qualified names (`server.backend`, `server.backend.svc`, the FQDN);
the bare short name keeps meaning the client's own namespace. With
`FERRUM_MESH_DNS_PROXY_ENABLED=true`, the qualified names of an imported
Service now resolve to its workload addresses, as for a Service in the
client's own namespace, instead of being forwarded to the upstream resolver
(which answered the ClusterIP).

**Operator action:** none. Clients that relied on the `404` to keep a
cross-namespace Service unreachable should narrow the `Sidecar` egress hosts or
use an AuthorizationPolicy on the destination.

### Mesh metrics gain a `reporter` label (#8057)

**Breaking for saved queries.** Ten mesh families now carry
`reporter="source"` or `reporter="destination"`:
`ferrum_mesh_requests_total`, `ferrum_mesh_request_duration_ms`,
`ferrum_mesh_request_bytes`, `ferrum_mesh_response_bytes`,
`ferrum_mesh_request_messages_total`, `ferrum_mesh_response_messages_total`,
`ferrum_mesh_tcp_connections_opened_total`,
`ferrum_mesh_tcp_connections_closed_total`, `ferrum_mesh_tcp_sent_bytes_total`
and `ferrum_mesh_tcp_received_bytes_total`. Other mesh families are unchanged:
`ferrum_mesh_tcp_egress_connections_total` in particular still carries only
`transport`, `result` and `namespace`, so leave queries over it as they are.

**Who is affected.** Anyone with recording rules, alerts or dashboards of their
own over these families, and anyone whose Prometheus keeps history across the
upgrade.

**What changes.** Each series gains a label, so it becomes a new series: a
`rate()` across the upgrade boundary sees the old series stop and the new one
start, exactly as after a restart. A query that sums without naming `reporter`
keeps working while only one side is scraped (the chart's ambient and
east-west monitors), but double-counts a Sidecar hop once sidecars are
scraped, because the caller's and the callee's sidecar each record the call.

**What to do.** Add `reporter="source"` to queries that count calls (it is the
only side Ambient application traffic is recorded on, and gateways report as
`source`), or `reporter="destination"` to look at what a server saw. For a
count that must include denies decided on either side, take the larger side
per SPIFFE principal pair, as the bundled policy-deny panels do:
`max by (source_principal, destination_principal) (sum by (reporter, source_principal, destination_principal) (rate(ferrum_mesh_requests_total{response_code="403"}[5m])))`.
Do not key that on workload labels: the caller's sidecar names the workloads by
its app label and the matched route, the callee's by the caller's service
account and its own workload, so a workload-keyed edge counts a Sidecar deny
twice. The policy-deny "Denies by destination service" panel is now "Denies by
destination principal" for the same reason.
A Telemetry `tagOverrides` entry naming `reporter` is rejected. The bundled
dashboards and the `FerrumMeshPolicyDenySpike` alert are already updated.

Sidecar pods are still not scraped by default. To have the chart open sidecars
and render their PodMonitor, set all of `injector.enabled=true`,
`observability.metrics.meshExporter.enabled=true` (without the exporter a
sidecar records no mesh metrics, and render fails), `observability.enabled=true`,
`observability.metrics.podMonitor.sidecars.enabled=true` and
`observability.metrics.podMonitor.sidecars.allowedCidrs`, and keep
`observability.metrics.podMonitor.enabled` at its default `true`. Without
`observability.enabled` (or with `podMonitor.enabled=false`) the chart still
opens the sidecars but renders no PodMonitor, for a scrape configuration you
manage yourself. Outside the chart, set
`FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS` (and optionally
`FERRUM_INJECTOR_SIDECAR_METRICS_OWNER`) on the injector and
`FERRUM_MESH_PROMETHEUS_METRICS_ENABLED=true` for the sidecars. Then re-create
the injected pods. The chart's Sidecar PodMonitor selects pods by the
`ferrum.io/sidecar-metrics` label the injector stamps with this release's owner
value, so pods injected before the setting was enabled are not scraped until
they are re-created.

### Cross-cluster callers name the destination principal (#8094)

A caller used to record `destination_principal="unknown"` for a call to a mesh
target that carries no `mesh.spiffe_id`, which is every cross-cluster target.
It now records the SPIFFE ID the remote workload proved in the mTLS handshake,
on the request families and on the captured-egress TCP families, and
`GET /mesh/service-graph` shows that edge under the same ID.

WebSocket upgrades, calls received over HTTP/3, and native gRPC over HBONE used
to record no destination principal for any mesh target. Their caller samples now
carry the same `destination_*` labels as other calls, and
`connection_security_policy="mutual_tls"` (#8114).

**Who is affected.** Anyone with queries, recording rules or alerts that select
`destination_principal="unknown"` to find cross-cluster calls. Each such series
becomes one series per remote service account the caller reached. The same holds
for queries that select `destination_principal="unknown"` or
`connection_security_policy="none"` to find WebSocket, HTTP/3 or gRPC calls.

**What to do.** Select cross-cluster calls by the remote trust domain or by
`destination_service` instead. The bundled dashboards and alerts need no change:
a cross-cluster Sidecar deny now counts once even when one Prometheus scrapes
both clusters.

## Upgrading to 1.1.1

1.1.1 is a patch release on the 1.1 line. The frozen `V001` core database
schema is unchanged and 1.1.1 adds no forward migrations, so a 1.1.0 (or 1.0.1)
database is used as is. ConfigSync revision `10` is unchanged; the build
identity is now `1.1.1+configsync.r10`. The matching `contracts-edge-1.1.1`
release is cut from the verified `v1.1.1` release commit after the Edge release
is published; move downstream contract pins when each consumer adopts 1.1.1.

- **Upgrading from 1.1.0:** In-place binary/image replacement on the same
  database. Take a `GET /backup` export first, as for every upgrade. Upgrade
  every CP first, then every DP immediately afterwards, in one maintenance
  window ([support policy](support_policy.md#control-plane--data-plane-version-skew),
  [Upgrade Order](#upgrade-order)). CP/DP require an exact ConfigSync build
  identity match (`1.1.1+configsync.r10`): an upgraded CP refuses a 1.1.0 DP,
  which keeps serving its last applied configuration while it has no
  authoritative CP (bounded by `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` and
  `FERRUM_DP_CONFIG_STALE_ACTION`; see
  [Bounded last-known-good configuration age](cp_dp_mode.md#bounded-last-known-good-configuration-age)),
  so replace the DPs right after the CPs, behind a load balancer that honours
  readiness. Native mesh data planes are upgraded in the same order (CPs before
  mesh data planes); `MeshSubscribe` checks major.minor compatibility, so
  `1.1.0` and `1.1.1` mesh peers remain compatible during the rolling upgrade.
- **Upgrading from 1.0.1:** In-place binary/image replacement on the same
  database, following the same CP-first then DP upgrade order above. Review the
  [1.1.0 behavior changes](#upgrading-to-110) below as well as the 1.1.1 fixes,
  and note that `MeshSubscribe` refuses cross-minor peers (`1.0.x` vs `1.1.1`)
  until both sides are upgraded.
- **Upgrading from 0.9.21:** Follow the full [Upgrading to 1.0.0](#upgrading-to-100)
  procedure below with the 1.1.1 artifacts (reading every `1.0.1` / `v1.0.1` as
  `1.1.1` / `v1.1.1`, including custom-plugin rebuilds, `openapi.yaml`, Helm
  `appVersion` images, the `1.1.1+configsync.r10` build identity, and
  `contracts-edge-1.1.1`), then review the [1.1.0](#upgrading-to-110) and 1.1.1
  notes.

Review these 1.1.1 fixes and security updates (details in
[CHANGELOG.md](../CHANGELOG.md#111---2026-12-12)):

1. **`serde_json` updated to `1.0.157`** (`RUSTSEC-2026-0649`,
   `RUSTSEC-2026-0650`, `RUSTSEC-2026-0659`). No configuration or API changes;
   upgrades the JSON parser across the shipped binary and auxiliary workspaces.
2. **Native HTTP/3 backend `Host` synthesis and deduplication** (#7590, #7594).
   Both H3→H3 and H1/H2→H3 backend dispatch now match `host` / `:authority`
   case-insensitively, emit a single `Host` header, and synthesize the selected
   backend target's normalized authority (omitting default HTTPS port `443`)
   whenever `preserve_host_header` is `false` or a request plugin (such as
   `request_transformer`) removes or renames `Host`. Mixed-case `Host` headers
   are also propagated consistently to `X-Forwarded-Host` and `Forwarded`.
3. **`ferrum-edge health` with IPv4-mapped wildcard admin binds** (#7591,
   #7594). Configuring `FERRUM_ADMIN_BIND_ADDRESS=::ffff:0.0.0.0` (or
   `::ffff:0:0`) now probes `127.0.0.1` instead of failing against the
   unspecified IPv4-mapped address.

## Upgrading to 1.1.0

1.1.0 is a minor release on the 1.x line. The frozen `V001` core database
schema is unchanged and 1.1.0 adds no forward migrations, so a 1.0.1 database
is used as is. ConfigSync revision `10` is unchanged; the build identity is now
`1.1.0+configsync.r10`. The matching `contracts-edge-1.1.0` release is cut from
the verified `v1.1.0` release commit after the Edge release is published; move
downstream contract pins when each consumer adopts 1.1.0.

- **Upgrading from 1.0.1:** In-place binary/image replacement on the same
  database. Take a `GET /backup` export first, as for every upgrade. Upgrade
  every CP first, then every DP immediately afterwards, in one maintenance
  window ([support policy](support_policy.md#control-plane--data-plane-version-skew),
  [Upgrade Order](#upgrade-order)). CP/DP require an exact ConfigSync build
  identity match (`1.1.0+configsync.r10`): an upgraded CP refuses a 1.0.1 DP,
  which keeps serving its last applied configuration while it has no
  authoritative CP. How long it keeps admitting new traffic depends on
  `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` and `FERRUM_DP_CONFIG_STALE_ACTION`, and
  the bound can already have elapsed when the last 1.0.1 CP goes away (see
  [Bounded last-known-good configuration age](cp_dp_mode.md#bounded-last-known-good-configuration-age)),
  so replace the DPs right after the CPs, behind a load balancer that honours
  readiness. Native mesh data planes are upgraded in the same order:
  `MeshSubscribe` refuses a peer on another major.minor version, so a 1.0.x mesh
  data plane does not accept a 1.1.0 control plane's slices (it keeps serving
  its last accepted slice) until it is upgraded too.
- **Upgrading from 0.9.21:** Follow the full [Upgrading to 1.0.0](#upgrading-to-100)
  procedure below with the 1.1.0 artifacts. That procedure was written for
  1.0.1: read every `1.0.1` and `v1.0.1` in it as `1.1.0` and `v1.1.0`. This
  covers the binary that checks documents and restores the database, the
  Edge source that custom plugins are rebuilt against (a custom binary built
  from 1.0.1 carries the 1.0.1 ConfigSync identity and cannot sync with a 1.1.0
  CP), the `openapi.yaml` that generated clients are regenerated from, Helm
  `appVersion` images, the `1.1.0+configsync.r10` build identity, and
  `contracts-edge-1.1.0`. Then review the 1.1.0 behavior changes below.

Review these behavior changes before upgrading (details in
[CHANGELOG.md](../CHANGELOG.md#110---2026-12-07)):

1. **Repeated query credentials are refused.** A request whose configured
   `key_auth`, `jwt_auth`, `jwks_auth` or `oauth2_introspection` query
   credential name occurs in more than one `&`-separated pair is refused with
   `401` for the whole request once it reaches the authentication phase. An
   `oidc_relying_party` callback is answered earlier, when the request is
   received: one that repeats `state`, `code` or `error` gets `400` before the
   authentication phase runs. Clients that send a query credential twice must
   send it once.
2. **`ai_rate_limiter` answers an oversized request with `400`** (#7568). A
   request whose own reservation is larger than the whole effective ceiling is
   refused before the budget is consulted with a non-retryable `400` and no
   `Retry-After`, instead of a `429`. Clients that treated that `429` as
   retryable now see a terminal error.
3. **Sample `docker-compose.yml` profiles** (#7573). A bare
   `docker-compose up` no longer starts `ferrum-sqlite` and `postgres`; run
   `docker-compose up ferrum-sqlite` or pass `--profile`.
4. **`backend_path` and target `path` ending in `/`** (#7567). The forwarded
   path is joined with exactly one `/` (`/base/x`, not `/base//x`). If your
   backend answers the two differently, read the `ai_semantic_cache` prefix
   rotation note in the changelog entry before mixing versions.
5. **HTTP/3 requests bridged to HTTP/1.1 and HTTP/2 backends send the target's
   full authority as `Host`** (#7566), the same as the HTTP/1.1 and HTTP/2
   frontends. With `preserve_host_header: true` the client's `Host` is still
   forwarded as before. If a request transform removes `Host`, the bridge now
   sends the selected target's authority as `Host`. Before, an HTTP/1.1 backend
   got a `Host` derived from the dial URL (the SNI server name when a backend
   TLS SNI override rewrote it), and an HTTP/2 backend got no `Host` field at
   all, only `:authority` from the dial URL. An HTTP/2 backend in that setup now
   also receives a `Host` field naming the selected target's normalized host
   and port, with the scheme's default port omitted. A backend TLS SNI
   override always dials over HTTP/1.1 on this bridge, so only an HTTP/1.1
   backend's `Host` value changes with it (SNI name before, target authority
   now).

## Upgrading to 1.0.1

1.0.1 is the `v1.0.1` release of Ferrum Edge, prepared to publish the first 1.0
binary and container artifacts (`v1.0.0` was tagged at `300d8d064e` without
published binaries or container images due to macOS runner timeouts fixed in
#7563). Configuration surfaces, the frozen `V001` core database schema,
data-plane behavior, and ConfigSync revision `10` are unchanged from 1.0.0,
while the binary version string bumps from `1.0.0` to `1.0.1` and the
ConfigSync build identity bumps from `1.0.0+configsync.r10` to
`1.0.1+configsync.r10` (so mixed `1.0.0`/`1.0.1` CP/DP peers refuse to sync).

- **Upgrading from 0.9.21:** Follow the full [Upgrading to 1.0.0](#upgrading-to-100)
  procedure below using the `v1.0.1` binary, Helm `appVersion: 1.0.1` images,
  and the matching `contracts-edge-1.0.1` release once published.
- **Upgrading from a source build of `v1.0.0`:** In-place binary/image
  replacement on the same frozen `V001` database; replace CP and DP together in
  one maintenance window because CP/DP require an exact ConfigSync build
  identity match (`1.0.1+configsync.r10`).

## Upgrading to 1.0.0

1.0.0 is the first stable release from `main` and follows published 0.9.21
directly. It is the first stable release: from 1.0.0 onward the
[support policy](support_policy.md) applies (semantic versioning over the
declared public surface, support for the newest release only, deprecation
before removal, forward-only schema migrations). The upgrade from 0.9.21 is
the last one that uses the build-out rules, and several sections below refuse
configuration that 0.9.21 accepted, so review every section before upgrading.
Every PostgreSQL, MySQL, SQLite and MongoDB database created by a 0.9.x
release is rebuilt from a logical backup
([Database rebuild-and-restore](#every-09x-database-is-rebuilt-and-restored-7523)).
CP/DP must run the same build, and the ConfigSync revision is now `10`
(`1.0.1+configsync.r10` on `v1.0.1`; `1.0.0+configsync.r10` on source builds of
`v1.0.0`;
[ConfigSync revision 10](#configsync-revision-10-and-the-cp-first-upgrade-7520-7524-7499-7500-7501)).
The matching `contracts-edge-1.0.1` release must be cut from the verified
`v1.0.1` release commit after the Edge release is published; move downstream
contract pins when each consumer adopts 1.0.1.

### Upgrade order for 0.9.21 deployments

Do these in order; each step links to the section that explains it.

1. **On 0.9.21, remove what 1.0.0 refuses.** Delete
   `FERRUM_TLS_OFFLOAD_THREADS` and `FERRUM_UDP_GRO_ENABLED` from
   `ferrum.conf` and manifests, and remove `gateway_error_codes` and
   `split_external_local_origin_errors` from every
   `health_checks.passive` block in config files, stored upstreams and API-spec
   `x-ferrum-upstream` extensions
   ([Removed settings](#removed-settings-and-passive-health-fields-7520-7524)).
2. **Check every document with the 1.0.1 binary** before any production
   change: file-mode configs, mesh documents, and a rehearsal `GET /backup`
   export per namespace, which you also restore into a scratch 1.0.1 database
   ([Unknown configuration keys](#unknown-configuration-keys-are-rejected-7520-7524)).
   Fix what they name on 0.9.21.
3. **If you build Ferrum Edge with custom plugins, rebuild them against
   1.0.1** before staging: public timestamp types are now `UtcTimestamp`, and
   a plugin that still uses `chrono` must depend on it itself
   ([Custom plugins](#custom-plugins-timestamps-use-utctimestamp-instead-of-chrono-issue-7419)).
4. **Rebuild each database under a configuration-write freeze**: record the
   namespace registry, freeze writes, take the final exports, recreate the
   namespaces and restore with the 1.0.1 binary on staging ports, and cut over
   before lifting the freeze, keeping the 0.9.21 database untouched for
   rollback
   ([Database rebuild-and-restore](#every-09x-database-is-rebuilt-and-restored-7523)).
5. **Upgrade the control plane, then every data plane, in one window**
   ([ConfigSync revision 10](#configsync-revision-10-and-the-cp-first-upgrade-7520-7524-7499-7500-7501)),
   including native mesh data planes.
6. **Move contract pins** to `contracts-edge-1.0.1` once it is published and
   each consumer adopts Edge `v1.0.1`.

### Every 0.9.x database is rebuilt and restored (#7523)

1.0.0 freezes the core SQL baseline `V001` and records a new identity for it:
the checksum is now derived from the canonical DDL `V001` executes rather than
from Rust source text, and is pinned by the committed `V001_BASELINE_CHECKSUM`.
The baseline itself also changed after 0.9.21 (#7485 added
`config_change_locks.changes_since_compaction` and a binary MySQL `listen_path`
collation). Every identity a 0.9.x release recorded therefore differs, and a
1.0.0 binary refuses a PostgreSQL, MySQL or SQLite database created by any
0.9.x release, at startup and in `FERRUM_MODE=migrate`, with
`migration history integrity check failed: kind=checksum_mismatch ...
namespace=core version=1`. This is by design and cannot be bypassed.

Upgrade each database once by rebuild-and-restore, following
[Build-Out Database Upgrade](#build-out-database-upgrade-postgresql-mysql-sqlite-mongodb)
and [admin_backup_restore.md](admin_backup_restore.md):

1. **Rehearse.** With the 0.9.21 binary still serving, export an unfiltered
   `GET /backup` per namespace, check each export with the 1.0.1 binary (see
   [Unknown configuration keys](#unknown-configuration-keys-are-rejected-7520-7524)
   and its limitations), restore it into a scratch 1.0.1 database, and fix what
   either step names on 0.9.21. Rehearsal exports are not the cutover data.
2. **Record the namespace registry.** A 0.9.x backup carries only namespace-scoped
   resources, never the namespace registry row
   ([admin_backup_restore.md](admin_backup_restore.md#the-namespace-registry-row-is-part-of-a-full-backup)).
   Record every registered namespace and its `description` with
   `GET /namespaces` and `GET /namespaces/{name}`.
3. **Freeze configuration writes** from the final exports through cutover: stop
   every Admin API writer, including people, automation and API-spec
   pipelines, against the 0.9.21 database. A write made after a namespace's
   final export is lost at cutover, and comparing counts does not detect an
   in-place edit such as a disabled route.
4. **Under the freeze, repeat the export, check and restore.** Initialize an
   empty database with 1.0.1 (`FERRUM_MODE=migrate
   FERRUM_MIGRATE_ACTION=up`), start 1.0.1 on staging ports against it,
   recreate each recorded namespace with `POST /namespaces`
   (`{"name": ..., "description": ...}`; use `PUT /namespaces/{name}` for one
   that already exists, such as the default `ferrum` namespace),
   `POST /restore?confirm=true` each final export, and compare the restored
   counts. Registry timestamps are assigned anew, and a registered namespace
   that holds no resources comes back only through this recreate step:
   restore does not create it.
5. **Cut over** while the freeze still holds, then lift it on the 1.0.1
   deployment. Keep the 0.9.21 database unchanged until rollback is no longer
   needed. Roll back by returning the 0.9.21 binary to the 0.9.21 database;
   writes made on 1.0.1 after cutover are not carried back.

**MongoDB** takes the same path. 1.0.0 applies a versioned, forward-only index
plan and records the plan version it applied in `_ferrum_migrations`
(`_id: "core_index_plan"`); `migrate status` reports the recorded and binary
plan versions. 1.0.0 does **not** refuse a 0.9.x MongoDB database: a database
with no plan record is read as plan version 0. Rebuild-and-restore is still the
only supported upgrade path for MongoDB, because 1.0.0 rejects stored documents
that carry removed or unknown keys (see the sections below) and no in-place
conversion exists. Do not rely on an un-rebuilt 0.9.x MongoDB database.
A standalone MongoDB target (no `FERRUM_MONGO_REPLICA_SET`) refuses the
unconditional restore with `409` unless it also carries
`&confirm_non_atomic=true`; under the freeze no live node polls it, which is
what that flag asserts.

From 1.0.0 onward, later releases ship schema changes as forward migrations
(`V002`+) and MongoDB index changes as new index-plan versions, and each
release's upgrade section says when it ships one; see
[migrations.md](migrations.md#schema-compatibility-policy). An older binary
refuses a database that a newer release migrated
(`kind=unknown_applied_version` for SQL; a newer recorded or in-progress index
plan for MongoDB), so take a backup before every upgrade: rolling back across a
migration means restoring that backup, not restarting the old binary.

### Removed settings and passive-health fields (#7520, #7524)

These were accepted and then ignored. 1.0.0 removes them so that they do not
become part of the frozen configuration surface.

- **`FERRUM_TLS_OFFLOAD_THREADS`** (#7520). TLS handshake offload was never
  implemented, and any nonzero value has failed startup since #4294.
- **`FERRUM_UDP_GRO_ENABLED`** (#7524). Frontend UDP sockets never enabled
  `UDP_GRO` whatever the value; on Linux, `true` only produced a misleading
  probe log line.

Both keys are no longer recognized: a `ferrum.conf` that still sets either
fails startup and `ferrum-edge validate` with `Unknown ferrum.conf key`. Set in
the process environment, either is ignored like any other unknown variable;
remove it from manifests and Helm `extraEnv` anyway.

- **`health_checks.passive.gateway_error_codes` and
  `split_external_local_origin_errors`** (#7520). Both were stored but never
  changed passive-health behaviour, and both are gone from the schema and
  `openapi.yaml`. Passive health behaves exactly as before: HTTP status
  failures and connection errors share one bucket. For an Istio-style
  consecutive detector, use `consecutive_error_mode: true`. An Istio
  DestinationRule with `outlierDetection.splitExternalLocalOriginErrors: true`
  still translates; the field is now reported in
  `status.ferrum.translation.deferred_fields`.

**Operator action, before upgrading:**
- Delete both env keys from `ferrum.conf`, manifests and chart values.
- Remove both passive-health fields from config files and backups. For
  database and CP deployments, re-`PUT` each affected upstream without them
  while still on 0.9.21; a stored upstream that still carries either field
  fails to load on 1.0.0, and `POST /restore` refuses a backup that carries it.
- If an API spec owns the upstream, remove the fields from
  `x-ferrum-upstream.health_checks.passive` in the source spec document and
  re-submit the spec (`PUT /api-specs/{id}`). Restore copies stored spec
  documents without re-extracting them, so an unchanged old spec document is
  only refused the next time it is submitted, which can be long after the
  upgrade.

### Unknown configuration keys are rejected (#7520, #7524)

In 0.9.21 the top-level resources (`GatewayConfig`, `Proxy`, `Upstream`,
`Consumer`, `PluginConfig`, `ApiSpec`, `FrontendTlsCertificateSource`) and some
nested objects (stream `stream_match` criteria and arms, plugin trigger
objects, and the mesh policy, authentication, telemetry and VirtualService
route objects) already refused unknown keys, but the nested objects listed
below dropped them silently, so a misspelled `health_checks.pasive` or
`circuit_breaker.failure_treshold` produced a resource with that policy
missing. 1.0.0 closes these nested objects:

- in proxies and upstreams: `health_checks` and its `active` / `passive`
  blocks, `targets[]`, `service_discovery` and its `dns_sd`, `kubernetes`,
  `consul` and mesh provider objects, `subsets[]` and their `traffic_policy`,
  `port_overrides`, `locality_lb_setting`, `hash_on_cookie_config`, backend
  TLS and TCP keepalive settings, `circuit_breaker`, `retry` and its `backoff`
  variant body, and `plugins[]` associations;
- every native mesh resource object (`MeshConfig`, workloads, services,
  service entries, endpoints, trust bundles, JWT authorities, Sidecars,
  DestinationRules and their traffic policies and subsets, and the gateway
  trust-bundle objects that reuse them);
- the managed TLS, ACME, namespace (`POST /namespaces`,
  `PUT /namespaces/{name}`), `/admin/tls/validate` and
  `/mesh/egress-scope/test` Admin API request bodies, which must also be JSON
  objects: a positional array is refused.

Free-form maps stay open: `labels` and other operator-named string maps,
plugin `config` (each built-in plugin already rejects unknown keys at every
depth), and consumer `credentials`.

A key that 0.9.21 ignored now fails with an error that names it:
- Admin API `POST` / `PUT` and `/batch` return `400`.
- File mode and `ferrum-edge validate` fail to load the file.
- A mesh file document or a MeshConfig ConfigMap is refused. The mesh
  `Workload` and `MeshService` inventory types used to tolerate unknown members
  so that an older data plane could read a newer control plane's inventory;
  they are closed too, so control planes and mesh data planes must run the same
  build.
- `POST /restore` refuses a backup that carries such a key.
- In database and CP mode, a stored row that carries such a key fails to load.
  One exception: when MongoDB reads a stored proxy, it projects each embedded
  `plugins[]` association onto the members `PluginAssociation` declares
  (`plugin_config_id`) before the strict decode, because deployment mutations
  keep opaque association metadata in the store. Such stored metadata does not
  block a load; the same member sent through the Admin API, `/batch`, a restore
  or a file is still refused.
- `POST` / `PUT /api-specs` refuses a spec whose `x-ferrum-proxy` or
  `x-ferrum-upstream` carries one.

**Operator action, before upgrading.** Run the 1.0.1 binary with the
deployment's `ferrum.conf` and environment. `validate` makes no database or
control-plane connection, but it first resolves external secret sources
(`_FILE`, `_VAULT`, `_AWS`, `_AZURE`, `_GCP`) exactly as `run` does, so the host
needs access to any secret provider the deployment uses.
- File mode: `ferrum-edge validate -m file -c resources.yaml`, and fix every
  key it names.
- Mesh: check each localized `{version?, mesh}` document with
  `FERRUM_MESH_CONFIG_PROTOCOL=file ferrum-edge validate -m mesh -c slice.yaml`.
  A native or xDS data plane's environment sets
  `FERRUM_MESH_CONFIG_PROTOCOL=native` or `xds`, which refuses a localized
  document from `-c`, so override it for this check, and unset
  `FERRUM_MESH_FILE_CONFIG_PATH` unless it names the same file. The workload
  identity and CA settings are still required.
- Database and CP: save `GET /backup` per namespace from 0.9.21 and confirm the
  file is readable (for example `test -r /path/to/backup.json`), then check it
  through the database-mode backup loader:
  `FERRUM_DB_CONFIG_BACKUP_PATH=/path/to/backup.json FERRUM_NAMESPACE=<ns> ferrum-edge validate -m database`,
  with the deployment's usual database environment. Correct each resource it
  names through the 0.9.21 Admin API, then export again.
- API specs: fix the same keys in `x-ferrum-proxy` / `x-ferrum-upstream`
  extensions in your source spec documents and re-submit the owning specs.

**Limitations of these checks.** The staging `POST /restore` on 1.0.1 is the
check of the full backup payload; the backup loader is a partial preflight:
- It deserializes and validates the namespace's `proxies`, `consumers`,
  `plugin_configs` and `upstreams`. It strips the envelope fields and the
  `api_specs` and `gateway_trust_bundles` sections without checking them, so
  an invalid trust-bundle record or API-spec item passes it and is refused
  only by the restore.
- A path that does not exist is not an error: the loader logs a warning, checks
  nothing, and the command still prints `Validation passed.` (an existing file
  it cannot read fails). Confirm the file is readable before trusting a pass.
- It reads at most 64 MiB, while `POST /restore` accepts up to
  `FERRUM_ADMIN_RESTORE_MAX_BODY_SIZE_MIB` (default `100`). Send a larger
  export straight to the staging restore, with that limit raised to fit it.
- `POST /restore` copies stored API-spec documents without re-extracting them.
  A spec document whose `x-ferrum-proxy` or `x-ferrum-upstream` still carries an
  unknown or removed key restores successfully, and is refused only the next
  time it is submitted with `POST` / `PUT /api-specs`. Neither check finds such
  a key; review the source spec documents themselves.

### ConfigSync revision 10 and the CP-first upgrade (#7520, #7524, #7499, #7500, #7501)

The ConfigSync build identity is now `1.0.1+configsync.r10` (revision `10`,
same wire revision as `1.0.0+configsync.r10`). Revision 7 (#7520)
removed the two passive-health fields and closed the passive object; revision
8 (#7524) closes the other nested proxy, upstream and mesh objects; revision 9
(#7499) adds cross-namespace VirtualService destination metadata; revision 10
(#7500, #7501) adds ServiceWaypoint route projection and automatic L7
termination metadata (advertising the `service_waypoint_l7_termination`
capability so #7500 peers never decode #7501 cross-namespace grant fields).
ServiceWaypoints now automatically terminate HTTP/1.1 and HTTP/2 inside HBONE
`:15008` tunnels for bound Service HTTP-family ports (applying VirtualService
`http[]` routes and reporting
`mesh_http_routes=sidecar_node_and_service_waypoint` in VirtualService status),
while keeping stream-family ports and unbound destinations on the L4 relay.
Because Kubernetes ports classified as HTTP-family (including ports hinted as
`ws` or `wss`) are now terminated at L7—where inner HTTP/1.1 `Upgrade` /
WebSocket requests are refused with `405 Method Not Allowed` and HTTP/2 Extended
CONNECT is disabled (resetting the stream), whereas prior L4 tunnels could carry
WebSocket upgrades transparently—any WebSocket-only bound Service port that must
stay on the L4 relay should set `appProtocol: tcp` explicitly on the Service
port (a recognized HTTP `appProtocol` overrides the port name, and some `tcp-*`
port names still match HTTP-family hints). A
0.9.21 peer (`0.9.21+configsync.r6`) or any peer on an earlier 1.0.0 revision
is refused at `Subscribe` with `ConfigSync build mismatch` (see
[Build Identity Gate](#build-identity-gate)). Native mesh data planes subscribe
with `MeshSubscribe`, which refuses a peer with a different major.minor version,
so a 0.9.x mesh data plane is refused by a 1.0.0 control plane as well.

**Operator action:** follow [Upgrade Order](#upgrade-order): upgrade every
control plane first (on its rebuilt database), then every data plane and mesh
data plane, in one maintenance window. A refused 0.9.21 data plane keeps
serving its last applied configuration only until
`FERRUM_DP_CONFIG_MAX_STALE_SECONDS` (default `3600`) after it last applied a
snapshot, and under the default `FERRUM_DP_CONFIG_STALE_ACTION=fail_closed`
it then stops admitting new traffic, so replace the data planes immediately
after the control plane
([support policy](support_policy.md#control-plane--data-plane-version-skew)).

### Duplicate JSON member names are refused in config files and backups (#7487)

File-mode JSON configuration, the offline backup loader
(`FERRUM_DB_CONFIG_BACKUP_PATH`) and config migration
(`FERRUM_MODE=migrate FERRUM_MIGRATE_ACTION=config`) now refuse a JSON document
in which an object repeats a member name, at any depth, instead of keeping the
last value. YAML documents were already refused this way.

**Operator action:** run `ferrum-edge validate` on JSON config files and remove
repeated members. A `GET /backup` export never contains them.

### Cross-namespace VirtualService destinations require a ReferenceGrant (#7499)

Sidecar, NodeWaypoint, and ServiceWaypoint mesh data planes now serve cross-namespace Istio
`VirtualService` `http[]` destinations (direct, dispatch-rule, and weighted-split
legs) when authorized by a matching Gateway API `ReferenceGrant` in the target
Service's namespace (`from: networking.istio.io/VirtualService` in the route's
namespace, `to: ""/Service` matching the target Service or namespace-wide).
Every destination without a matching `ReferenceGrant` is refused fail-closed:
admission runs before route translation and rejects the entire mesh-bound
`VirtualService` (including any gateway routes on a dual-bound object) with
`FerrumAccepted=False` / `RefNotPermitted`, emitting no routes for it. If a
previously translated carried route arrives at a data plane without
authorization metadata during slice materialization, the data plane withholds
routes naming the unauthorized destination or split, leaving plain Service
routing where one exists (and keeping any already-translated unconditional
`404` with the refused split detached).

Authorized cross-namespace destinations are reported under
`status.ferrum.translation.cross_namespace_destinations` (rather than
`deferred_fields`). The controller judges fully qualified hosts against its own
cluster domain (`FERRUM_K8S_CLUSTER_DOMAIN`), so the status matches data-plane
enforcement only when that equals the data planes' `FERRUM_MESH_CLUSTER_DOMAIN`.

**Operator action:** create a `ReferenceGrant` in each target Service's
namespace authorizing the `VirtualService`'s namespace (or move split legs into
the route's own namespace). Keep `FERRUM_K8S_CLUSTER_DOMAIN` and
`FERRUM_MESH_CLUSTER_DOMAIN` equal. Inspect `FerrumAccepted=False` /
`RefNotPermitted` and `status.ferrum.translation.cross_namespace_destinations`
on mesh-bound VirtualServices after upgrading.

### Admin API behaviour changes (#7491, #7484)

- `/live`, `/health` and `/status` answer only `GET` and `HEAD`. Point any
  probe that used another method at `GET`.
- On `DELETE` and bodyless `POST` routes, the role check runs before the
  `If-Match` / `?conditional=true` refusals, so a caller without the write role
  now gets `403` instead of `400`.
- `confirm` and `confirm_api_spec_deletion` fail closed when any repeated
  occurrence is not `true` (for example `?confirm=true&confirm=false`).
- `GET /metrics`, `GET /metrics/runtime` and backup serialization return `500`
  on a serialization failure instead of `200` with an empty object.
- `/api-specs` returns `503` for a transient database outage instead of `500`,
  and ACME order creation and renewal return `502` for an upstream CA or DNS
  failure.
- Gateway trust-bundle IDs follow the shared resource-ID rules (at most 254
  bytes).

**Operator action:** none for clients that follow `openapi.yaml`. Generated
clients should be regenerated from the 1.0.1 `openapi.yaml`, which also marks
every closed schema `additionalProperties: false`.

### Custom plugins: timestamps use `UtcTimestamp` instead of chrono (issue #7419)

Ferrum Edge no longer depends on `chrono`. Every timestamp in its public Rust
types is now `ferrum_edge::time_compat::UtcTimestamp`, and durations passed to
its APIs are `time::SignedDuration`. A custom plugin that touches any of the
following must be updated:

- **Request and notifications:** `RequestContext::timestamp_received`;
  `Notification::fired_at` and its builder setter.
- **Config model and records** (#7527, #7529): `GatewayConfig.loaded_at`;
  `created_at` / `updated_at` on `Proxy`, `Consumer`, `PluginConfig`,
  `Upstream`, `ApiSpec`, `NamespaceRecord` and `GatewayTrustBundleRecord`
  (and `updated_at` on `GatewayTrustBundleSummary`); `AuditEvent.ts`;
  `ApiSpecSnapshotView`'s `created_at` / `updated_at`; and the
  `ApiSpecListFilter.updated_since` and `AuditListFilter.start` / `end` list
  filters.
- **CP/DP and mesh status** (#7530): `DpNodeInfo` (`connected_at`,
  `last_update_at`), `MeshNodeInfo` (`connected_at`, `last_heartbeat_at`,
  `last_update_at`), `DpCpConnectionState` (`last_config_received_at`,
  `connected_since`, `config_diverged_since`), mesh policy-deny events and
  aggregates, the mesh slice-drift registry types
  (`MeshSliceDriftSnapshot.generated_at`, and
  `MeshSliceDriftEntry.session_connected_at` / `disconnected_at` with the `at`
  stamps of its nested version and rejection records), the Admin drift view
  (`MeshSliceDriftView`, `MeshConfigDriftInputs`), and the mesh revision gate
  and runtime install/apply stamps. `mesh_node_registry_stale_ttl()` returns a
  `time::SignedDuration`, and `MeshNodeRegistry::remove_stale_heartbeats` /
  `MeshSliceDriftRegistry::reap_expired` take `now: UtcTimestamp` and a
  `time::SignedDuration`.

**Converting.** `UtcTimestamp::now()` replaces `Utc::now()`. `to_rfc3339()`,
`to_rfc3339_opts(..)` and serde produce the same text as chrono for in-range,
non-leap-second values. `unix_timestamp()` / `unix_timestamp_millis()` replace
`timestamp()` / `timestamp_millis()`. `checked_add` / `checked_sub` take a
`time::SignedDuration`. `"...".parse::<UtcTimestamp>()` or
`UtcTimestamp::from_unix_timestamp(secs)` builds one from text or epoch
seconds. A `chrono::DateTime<Utc>` you still hold converts with
`dt.to_rfc3339().parse::<UtcTimestamp>()`. Two edge cases differ from chrono:
an instant outside years -9999..=9999 is rejected
(`TimestampError::OutOfRange`) rather than represented, and a leap second
(`:60`) is stored as the following second.

Plugins also gain an optional `ON_RESPONSE_STREAM_TERMINATED` lifecycle hook
bit (#7471); custom plugins keep the conservative dispatch path whether or not
they declare it.

**Operator action:** rebuild custom plugins against 1.0.1 and replace chrono
types on these fields with the `UtcTimestamp` equivalents. A custom plugin that
still calls `chrono` itself must add it to `[dependencies]` in its own
`Cargo.toml`, because Ferrum Edge no longer brings it in
([Adding Dependencies](../CUSTOM_PLUGINS.md#adding-dependencies)). The
custom-plugin Rust API stays unstable after 1.0.0
([support policy](support_policy.md#custom-plugin-rust-api)).

### Other behaviour changes

- **Relay shard threads (#7506).** Serving modes hand accepted TCP/TLS stream
  connections and upgraded HTTP/1.1 WebSocket tunnels to a pool of
  single-threaded runtimes (`ferrum-relay-0..N-1`), sized from
  `FERRUM_WORKER_THREADS` or the host's parallelism and clamped to `1..=64`.
  A serving process therefore runs up to that many more threads; raise a
  container PID or thread limit that was sized to the old count.
- **`^` in request paths (#7479).** A literal `^` in the request path reaches
  the backend as `%5E`, matching `url` 2.5.9's WHATWG path encoding; `^` in the
  query string is unchanged. A backend that matched the raw byte must accept
  the encoded form.
- **Timestamp edge cases (issue #7419).** Timestamps parse with the same
  syntax chrono accepted, with two differences. A leap second (`:60`) is stored
  as the following second. An instant outside years -9999..=9999 that chrono
  accepted is now invalid and takes each site's existing invalid-value path:
  - the `GET /admin/tls/events` `since`, audit `start` / `end` and API-spec
    `updated_since` filters return their `400`;
  - `transaction_debugger` `capture_expires_at`, `response_caching` HTTP dates
    and `soap_ws_security` instants are treated as invalid;
  - a file-mode config or backup whose `loaded_at` is out of range fails to
    load (#7527);
  - a stored `created_at`, `updated_at` or audit `ts` out of range is read with
    the current time and a warning from SQL, but fails to decode from MongoDB,
    where an audit list that selects such a row returns `503` (#7529);
  - a Kubernetes `metadata.creationTimestamp` out of range is treated like a
    missing one wherever resources are ordered by creation time (#7530).

  The detail text after `invalid since timestamp: ` and
  `Invalid audit start timestamp: ` / `Invalid audit end timestamp: ` changed;
  the status codes and envelopes did not. See the CHANGELOG for the full
  list.
- **Charts.** Both charts' `appVersion` is `1.0.1`, which is the default image
  tag whenever `image.tag` is empty (until `v1.0.1` images are published, pin a
  published tag from the container registry). Pin a published release tag when
  you override `image.tag`, and keep the migration Job and gateway pins on the
  same build.

## Operational Notes (Helm & Compose)

### Ferrum-owned UDP policy CRD now upgrades with the mesh chart (issue [#4443](https://github.com/ferrum-edge/ferrum-edge/issues/4443))

`UDPResponseAmplificationPolicy` moved out of Helm's install-once `crds/`
directory into `charts/ferrum-mesh/templates/crds-udpresponseamplificationpolicy.yaml`
gated by `crds.install` (default `true`). A cluster installed at an older chart
version kept the obsolete schema through every successful `helm upgrade`
because Helm never updates `crds/`. The live CRD is stamped with
`gateway.ferrum.io/crd-schema-version: v1alpha1-1`. Compare:

```bash
kubectl get crd udpresponseamplificationpolicies.gateway.ferrum.io \
  -o jsonpath='{.metadata.annotations.gateway\.ferrum\.io/crd-schema-version}'
```

Uninstall keeps the CRD (`helm.sh/resource-policy: keep`) so policy objects are
not cascade-deleted. `crds.install=false` without
`crds.skipInstallAcknowledged=true` fails render.

A CRD that already exists from the former `crds/` directory is not in the Helm
release. The first upgrade to this chart fails on Helm's ownership check unless
Helm takes ownership of it.

**Operator action:** before the first `helm upgrade` to this chart version on a
cluster that already has `udpresponseamplificationpolicies.gateway.ferrum.io`,
remove any removed chart keys from values files, `--set` flags, and saved
release overrides so the chart schema accepts them:

- Delete any former `crds.adoptExisting` key (removed in #7299).
- Delete any former `ambient.inboundPort`, `ambient.outboundPort`, or
  `ambient.hbonePort` keys (removed in #7297) and move any non-default ports
  into `ambient.env` as `FERRUM_MESH_INBOUND_LISTEN_ADDR` (default
  `0.0.0.0:15006`), `FERRUM_MESH_OUTBOUND_LISTEN_ADDR` (default
  `127.0.0.1:15001`), or `FERRUM_MESH_HBONE_LISTEN_ADDR` (default
  `0.0.0.0:15008`).

Export your saved overrides, clean those keys out of `values.yaml`, and pass
the cleaned file with `--reset-values -f` alongside `--take-ownership`:

```bash
helm get values <release> -n <namespace> -o yaml > values.yaml
# Edit values.yaml to remove crds.adoptExisting and migrate any
# ambient.{inboundPort,outboundPort,hbonePort} keys into ambient.env.
helm upgrade <release> ./charts/ferrum-mesh -n <namespace> \
  --reset-values -f values.yaml --take-ownership
```

`--take-ownership` was added in Helm 3.17.0, so this adoption step needs a
Helm 3.17+ client; older clients reject the flag. Upgrade the Helm client
before this upgrade rather than editing Helm ownership metadata on the CRD by
hand.

Adoption keeps the CRD in the cluster and leaves its existing policy
objects untouched. The chart renders the CRD with
`helm.sh/resource-policy: keep`, so a later uninstall still does not delete
it. After adoption, leave `crds.install=true`. Do not set `crds.install=false`
to silence the error. (The chart's former `crds.adoptExisting` confirmation
value was removed; removed in #7299.)

### Container images no longer preset listener ports (issue [#7676](https://github.com/ferrum-edge/ferrum-edge/issues/7676))

Images up to 1.1.1 (`Dockerfile.release` and the `-ebpf` / `-ebpf-tools`
images) set `FERRUM_PROXY_HTTP_PORT=8000`, `FERRUM_PROXY_HTTPS_PORT=8443`,
`FERRUM_ADMIN_HTTP_PORT=9000` and `FERRUM_ADMIN_HTTPS_PORT=9443` in their
environment. Environment variables outrank `ferrum.conf`, so a port key in a
mounted settings file was ignored and the container still listened on the
default ports. Images from 1.2.0 on no longer preset these keys. The binary
defaults are the same four ports, so a container that sets its ports with `-e`,
chart values or not at all listens exactly as before.

A port key in a mounted settings file now takes effect, unless the container
environment (`-e`, chart values) sets the same key, which still outranks the
file. A `0` in the file now disables that listener. A deployment that
mounts a `ferrum.conf` with, for example, `FERRUM_PROXY_HTTP_PORT = 8080` and
still publishes `-p 80:8000` (or points a Service `targetPort` or probe at
`8000`) stops receiving traffic after the image upgrade, with no startup error.
A port from the file can also collide with another listener's default, for
example `FERRUM_PROXY_HTTP_PORT = 9000` against the default admin HTTP port,
which now stops startup. With HTTP/3 enabled, the QUIC (UDP) listener and the
default `Alt-Svc` advertisement follow `FERRUM_PROXY_HTTPS_PORT`; when clients
reach it on a different public port, set `FERRUM_HTTP3_ADVERTISED_PORT`.

The built-in `HEALTHCHECK` runs `ferrum-edge health` as a separate process. It
reads the container environment and `FERRUM_CONF_PATH` (or a default location:
`/app/ferrum.conf`, `/app/config/ferrum.conf`, `/etc/ferrum/ferrum.conf`), not
a settings file passed to `run -s`. If that `-s` file sets
`FERRUM_ADMIN_HTTP_PORT` (or sets it to `0` with an admin HTTPS port), the
gateway now listens on the new admin port while the health check still probes
`9000`, and the container reports unhealthy.

A settings file that sets `FERRUM_ADMIN_HTTP_PORT = 0` without admin TLS
(`FERRUM_ADMIN_TLS_CERT_PATH` and `FERRUM_ADMIN_TLS_KEY_PATH`) now leaves the
gateway with no admin listener at all. The health check, which then tries
HTTPS on the admin HTTPS port, finds nothing listening, so the container reports unhealthy even when the file
is selected with `FERRUM_CONF_PATH`.

**Operator action:** before upgrading, check every mounted settings file for
`FERRUM_PROXY_HTTP_PORT`, `FERRUM_PROXY_HTTPS_PORT`, `FERRUM_ADMIN_HTTP_PORT` and
`FERRUM_ADMIN_HTTPS_PORT`. Either remove those keys to keep the default ports,
or update published ports, Service `targetPort`s and probes to the configured
values. If a file sets `FERRUM_ADMIN_HTTP_PORT = 0`, configure admin TLS and
override the built-in health check with one that can verify the admin
certificate for its probe address, or use `ferrum-edge health --tls
--tls-no-verify` for a self-signed certificate (see
[docker.md](docker.md#health-check)). Select the settings file with
`FERRUM_CONF_PATH` rather than `run -s` so the health check uses the same admin
port as the gateway. Setting the ports with `-e` keeps the old behaviour,
because the environment still outranks the settings file. See [docker.md → Variables the image presets](docker.md#variables-the-image-presets).

### Enabled mesh injector requires a webhook CA trust source (issue [#4433](https://github.com/ferrum-edge/ferrum-edge/issues/4433))

`injector.enabled=true` with empty `injector.caBundle` previously omitted
`clientConfig.caBundle` while keeping `failurePolicy: Fail`. Kubernetes could
not authenticate the webhook, so admission for the matched scope failed closed.
Helm now requires exactly one of `injector.caBundle` (base64 PEM) or
`injector.certManager.injectCaFrom` (`namespace/certificate-name`). The chart
never changes `failurePolicy` to `Ignore` to make a broken webhook render.

**Operator action:** set `injector.caBundle` or
`injector.certManager.injectCaFrom` before enabling the injector. `helm
template` / `helm upgrade` fail until one trust source is set.

### Development Compose fixtures

These changes affect only the sample `docker-compose.yml`, the SQL TLS test
stack (`docker-compose.tls-test.yml`, `scripts/setup_db_tls.sh`) and local
functional tests. Images, Helm charts and binaries are unchanged. Advisories:
GHSA-wq9h-xxp4-7r2m and GHSA-x87v-w7p2-77f4; see issue #6002.

**MongoDB sample profile.** `docker compose up` no longer starts MongoDB, and
there is no default password. Start it explicitly:

```bash
export MONGO_PASSWORD="$(openssl rand -hex 32)"   # >= 32 chars of A-Z a-z 0-9 . _ ~ -
export FERRUM_ADMIN_JWT_SECRET="change-me-to-a-32-character-admin-secret"
docker compose --profile mongodb up -d mongodb ferrum-mongodb
```

The container refuses to start when `MONGO_PASSWORD` is missing, shorter than
32 characters, or contains other characters. This also rejects long passwords
that use `+`, `/`, `=` or other URI-reserved characters; for example, generate
one with `openssl rand -hex 32` instead of `openssl rand -base64`.

**Remove MongoDB started by an earlier plain `docker compose up`.** In v0.9.0–v0.9.12,
plain `docker compose up` started MongoDB with the default password
`dev-password-change-in-production`, even if you never used the database. The
new MongoDB profile leaves that old container running. If its data is
disposable, remove the old container and its volume:

```bash
docker compose --profile mongodb rm -sf mongodb ferrum-mongodb
docker volume rm <project>_mongodb_data
```

Find the volume name with `docker volume ls --filter name=mongodb_data`; it is
normally `<project>_mongodb_data`. If you need the data, rotate the password
using the steps below.

**Rotate an existing MongoDB volume.** `MONGO_INITDB_ROOT_PASSWORD` is applied
only when the volume is first initialized. A `mongodb_data` volume created by
v0.9.0–v0.9.12 without `MONGO_PASSWORD` still accepts
`dev-password-change-in-production`, and anything that can reach the container
(for example, other services on the Compose network) can use it until you
rotate it. The gateway authenticates with the new `MONGO_PASSWORD`, so it fails
until the stored password matches. Run the steps in one shell with
`FERRUM_ADMIN_JWT_SECRET` set and `POSTGRES_PASSWORD` set if required by your
Compose environment; step 1 sets the new `MONGO_PASSWORD`. To rotate without
putting either MongoDB password on a command line:

```bash
# 1. Choose the new password and start only the database. The stored password
#    is still the old one.
export MONGO_PASSWORD="$(openssl rand -hex 32)"
docker compose --profile mongodb up -d mongodb

# 2. Authenticate with the OLD password at the prompt. The new value is read
#    from the container environment, which Compose set from MONGO_PASSWORD.
docker compose --profile mongodb exec mongodb mongosh --quiet \
  --authenticationDatabase admin -u ferrum \
  --eval "db.getSiblingDB('admin').changeUserPassword('ferrum', process.env.MONGO_INITDB_ROOT_PASSWORD)"

# 3. Check that the old password is refused ("Authentication failed") and the
#    new one is accepted (prints 1). Enter each at the prompt.
docker compose --profile mongodb exec mongodb mongosh --quiet \
  --authenticationDatabase admin -u ferrum --eval "db.runCommand({ping: 1}).ok"

# 4. Start the gateway with the new password.
docker compose --profile mongodb up -d ferrum-mongodb
```

If the data is disposable, delete the volume instead. Find its name with
`docker volume ls --filter name=mongodb_data` (normally `<project>_mongodb_data`),
stop the Mongo services with `docker compose --profile mongodb rm -sf mongodb ferrum-mongodb`,
then run `docker volume rm <project>_mongodb_data`. Do not use `down -v` for this:
depending on the Compose version it can also delete the PostgreSQL and SQLite volumes
of the same project, even when only the `mongodb` profile is selected.

**SQL TLS test stack.** `scripts/setup_db_tls.sh` (still reachable as
`tests/scripts/setup_db_tls.sh`) now:

- requires Docker Compose v2 (`docker compose ... --wait`);
- publishes PostgreSQL and MySQL on `127.0.0.1:15432` and `127.0.0.1:13306` only;
- generates fresh PostgreSQL, MySQL and MySQL root passwords on every run and
  writes the client URLs to `<dir>/connections.env` (default directory
  `/tmp/ferrum-db-tls-certs`), instead of using `test-password`;
- refuses to reuse an existing directory or container, and refuses a directory
  inside the repository checkout unless you pass `--allow-repo-dir`.

Before the first run, remove what the old helper left behind:

```bash
docker rm -f ferrum-test-pg-tls ferrum-test-mysql-tls
rm -rf /tmp/ferrum-db-tls-certs   # or the directory you passed to the old helper
./scripts/setup_db_tls.sh
```

The SQL TLS functional tests now read `connections.env` from
`FERRUM_TEST_CERT_DIR` (default `/tmp/ferrum-db-tls-certs`). Tooling that
hard-coded `test-password` for ports 15432 or 13306 must read that file instead.
Tear down with `./scripts/setup_db_tls.sh --cleanup [dir]`.

## Build-Out Database Upgrade (PostgreSQL, MySQL, SQLite, MongoDB)

Use this procedure for every database created by a 0.x release, including the
upgrade to 1.0.0: the 1.0.0 `V001` identity differs from every identity a 0.x
release recorded. It moves **logical configuration** (not raw SQL rows) through
the Admin API backup format documented in
[admin_backup_restore.md](admin_backup_restore.md).

A namespace-complete export includes, per authenticated namespace:

| Resource | In `GET /backup` | Restored by `POST /restore` |
|----------|------------------|-----------------------------|
| Proxies (with plugin associations) | `proxies` | yes |
| Consumers (credentials unredacted) | `consumers` | yes |
| Plugin configs | `plugin_configs` | yes |
| Upstreams | `upstreams` | yes |
| API specs (compressed documents + ownership metadata) | `api_specs` | yes |
| Gateway trust bundles | `gateway_trust_bundles` (full export only) | yes |

Partial `?resources=` exports are **not** sufficient for a rebuild;
use an unfiltered `GET /backup` per namespace. Multi-tenant deployments repeat
the export/import pair for every namespace (set `X-Ferrum-Namespace` on both
calls). Backup files contain live secrets — store them like database dumps.

Two things are **not** carried by the export, and the steps below handle them:

- **The namespace registry.** A backup of a 0.x release never contains the namespace
  registry row (its `description` and timestamps), so its restore does not create one
  ([details](admin_backup_restore.md#the-namespace-registry-row-is-part-of-a-full-backup)).
  Record each registered namespace and description with `GET /namespaces` and
  `GET /namespaces/{name}` before exporting, and recreate them on the fresh
  database with `POST /namespaces` (or `PUT /namespaces/{name}` for one that
  already exists there, such as the default `ferrum` namespace). Registry
  timestamps are assigned anew, and a registered namespace that holds no
  resources exists on the new database only if you recreate it.
- **Writes after the export.** Anything written to the old database after a
  namespace's final export is lost at cutover, and comparing counts does not
  detect an in-place edit. Exports taken while writes continue are rehearsal
  only: before the final export, **freeze configuration writes** (stop every
  Admin API writer, including people, automation and API-spec pipelines), then
  repeat the export, validation and restore under the freeze and keep it in
  place through cutover.

### Step-by-Step (all SQL backends and MongoDB)

#### 1. Export a namespace-complete logical backup

With the **current** binary still serving production and configuration
writes frozen (see above; an export taken without the freeze is a rehearsal),
capture one full backup per namespace from the Admin API (database mode or CP).
Do **not** delete or mutate the production database; it becomes the rollback
artifact.

```bash
TOKEN="your-jwt-token"
NS="production"   # omit the header when using the default namespace
curl -s -H "Authorization: Bearer $TOKEN" \
  -H "X-Ferrum-Namespace: $NS" \
  http://localhost:9000/backup > "ferrum-backup-${NS}.json"

# Record counts now — no secrets in this object
jq '.counts' "ferrum-backup-${NS}.json"
```

The `counts` object reports `proxies`, `consumers`, `plugin_configs`,
`upstreams`, `api_specs`, and `gateway_trust_bundles`. Confirm, per namespace,
before continuing:

- the export request succeeded and the payload's `source` is `"database"`, not
  `"cached"` — after an authoritative config-load failure the gateway can serve
  a labeled cached fallback that omits `api_specs` and
  `gateway_trust_bundles` entirely;
- the `api_specs` and `gateway_trust_bundles` sections are present, not just
  non-zero `counts`;
- every resource class you expect is non-zero (or intentionally empty), and the
  counts match the source database's independently observed resource counts.

#### 2. Provision a fresh database from the current baseline

Create an **empty** database (or MongoDB database name) that has never run
Ferrum Edge. Point only a staging process at it while validating.

```bash
# PostgreSQL
createdb -h db-host -U ferrum ferrum_db_new

# MySQL
mysql -h db-host -u ferrum -p -e "CREATE DATABASE ferrum_db_new"

# SQLite
rm -f /path/to/ferrum_staging.db   # or use a new path

# MongoDB — use a new database name (for example ferrum_new)
```

Initialize the current binary's `V001` baseline on the empty store. On SQL
backends this creates `_ferrum_migrations` and applies the baseline schema; on
MongoDB it creates indexes from the canonical plan.

```bash
FERRUM_MODE=migrate \
  FERRUM_MIGRATE_ACTION=up \
  FERRUM_DB_TYPE=postgres \
  FERRUM_DB_URL=postgres://ferrum:pass@db-host/ferrum_db_new \
  ./ferrum-edge-new run
```

For MongoDB, set `FERRUM_DB_TYPE=mongodb`, `FERRUM_DB_URL`, and
`FERRUM_MONGO_DATABASE`. If this step fails with a migration history integrity
error, the target is not empty or not fresh — provision a new database name and
retry. Do not attempt to "migrate" the production database in place.

#### 3. Import, validate on staging ports, then cut over

Start the new binary against the **fresh** database on non-production ports,
import each backup, and exercise the gateway before switching production
`FERRUM_DB_URL`.

```bash
FERRUM_MODE=database \
  FERRUM_DB_TYPE=postgres \
  FERRUM_DB_URL=postgres://ferrum:pass@db-host/ferrum_db_new \
  FERRUM_PROXY_HTTP_PORT=8100 \
  FERRUM_PROXY_HTTPS_PORT=8543 \
  FERRUM_ADMIN_HTTP_PORT=9100 \
  FERRUM_ADMIN_JWT_SECRET=change-me-to-a-32-character-admin-secret \
  ./ferrum-edge-new run
```

```bash
# Import (destructive within the namespace — runs against the staging DB only)
curl -s -X POST "http://localhost:9100/restore?confirm=true" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Ferrum-Namespace: $NS" \
  -H "Content-Type: application/json" \
  -d @"ferrum-backup-${NS}.json" | jq .
```

Verify import **without logging secrets**:

- Compare `jq '.counts'` on the backup file to the `restored` object in the
  restore response (`proxies`, `consumers`, `plugin_configs`, `upstreams`,
  `api_specs`, `gateway_trust_bundles`).
- Optionally cross-check list totals (pagination only, no credential bodies):
  `curl -s -H "Authorization: Bearer $TOKEN" -H "X-Ferrum-Namespace: $NS" \
  'http://localhost:9100/proxies?limit=1' | jq '.pagination.total'` (repeat for
  `/consumers`, `/plugins/config`, `/upstreams`, and `GET /api-specs` as
  needed).
- Run `ferrum-edge validate` with the same env contract when validating file
  overlays or sidecar config.
- **Health**: `curl http://localhost:9100/health` — confirm `status: ok` and
  `ready: true`.
- **Proxy traffic**: send test requests through port 8100.
- **Logs**: check for warnings or errors at `FERRUM_LOG_LEVEL=info`.

Repeat export/import for every namespace, and recreate the recorded namespace
registry entries on the fresh database. When staging validation passes, and
with the write freeze still in place, stop the production binary, point `FERRUM_DB_URL` at the validated fresh database (or
swap connection strings / DNS), and start the new binary on production ports.
Leave the **old database files or instance unchanged** — do not drop them until
rollback is no longer required.

#### 4. Rollback path

If issues arise after cutover:

1. **Stop** the new binary.
2. **Repoint** the old binary at the **original, untouched production database**
   (the one you exported from in step 1). Do not point the old binary at
   `ferrum_db_new` / the fresh MongoDB database — its `V001` checksum and rows
   belong to the new baseline only.
3. **Restart** the old binary against the old database.

The old binary + old database is a consistent pair. The backup JSON from step 1
is a secondary recovery copy if the old database were damaged independently.
Configuration written through the new binary after cutover is not carried back
to the old database.

> **Unsupported for a 0.x database:** running `FERRUM_MODE=migrate` against the
> production database to apply "pending" core schema changes, relying on startup
> to convert an existing 0.x `V001` row, or swapping only the binary while
> keeping the same database.

---

## Database Mode (`FERRUM_MODE=database`)

Database-mode upgrades from a 0.x release, including the upgrade to 1.0.0, follow
[Build-Out Database Upgrade](#build-out-database-upgrade-postgresql-mysql-sqlite-mongodb)
above. The subsections below are **staging validation checks** to run on the
fresh database after import and before production cutover.

### Protocol Hardening Checks

Recent proxy-boundary hardening intentionally rejects several malformed request
forms that older builds could tolerate:

- `Content-Length` lists with empty elements, such as `42,`, `,42`, or `4,,2`
- HTTP/2 or HTTP/3 `TE` lists with empty elements or values other than `trailers`
- HTTP/2 or HTTP/3 requests whose `Host` header disagrees with `:authority`
- unbracketed IPv6 literals in `Host` or `:authority`; use `[2001:db8::1]` form
- TLS or DTLS clients that do not complete the frontend handshake within `FERRUM_FRONTEND_TLS_HANDSHAKE_TIMEOUT_SECONDS` (default 10s)
- HTTP/1.1-or-HTTP/2 clients that complete TCP accept (or the frontend TLS handshake) and then never deliver a request head within `FERRUM_HTTP_HEADER_READ_TIMEOUT_SECONDS` (default 10s). This covers the version sniff and an HTTP/2 SETTINGS/header exchange that never reaches the service. Idle HTTP/2 keep-alive *after* the first request is unchanged.

During staged validation, scan access/error logs for unexpected 400s or frontend
TLS/DTLS handshake timeout warnings. Legacy clients that emit these malformed
headers should be fixed rather than allowlisted, since the stricter behavior
prevents request-smuggling and authority-confusion parser differentials.

The per-proxy `backend_connect_timeout_ms` budget also now covers the full
backend connection setup pipeline for direct TLS/H2/gRPC/H3 paths, including
TLS and HTTP/2 or HTTP/3 handshakes. Operators who previously sized this field
assuming it applied only to the TCP SYN phase should validate cold-connection
latency during rollout.

### TCP Connection Throttle Validation Hardening

Upgrades now fail closed when persisted `tcp_connection_throttle` configuration
would claim protection that the runtime cannot provide or contains an invalid
plugin shape. In particular, config load is rejected when:

- an enabled global throttle has a nonempty effective target set containing
  only HTTP-family, UDP, or DTLS proxies (a mixed target set remains valid when
  it includes at least one TCP/TCP+TLS proxy)
- a proxy- or proxy-group-scoped throttle is attached to a non-TCP protocol
- the plugin `config` contains fields other than `max_connections_per_key` and
  `ipv6_prefix` (an obsolete `cleanup_interval_seconds` key is rejected as an
  unknown configuration key)
- `max_connections_per_key` is missing or `0`, or `ipv6_prefix` is outside
  `1..=128`

This is intentional fail-closed behavior; the upgrade does not ignore unknown
fields or preserve unsupported attachments through a compatibility shim.
Database, control-plane, and data-plane publication rejects invalid attachment
graphs, and a DP keeps its last accepted snapshot. Runtime plugin-cache staging
also rejects the invalid plugin shape. File-mode startup or
reload likewise rejects the invalid file.

Before cutover, inspect every enabled `tcp_connection_throttle` in the cloned
database or staging config. Remove misspelled/obsolete fields (including
`cleanup_interval_seconds`), keep `ipv6_prefix` within `1..=128` if set, and
either attach scoped policies only to TCP/TCP+TLS
proxies or add a supported TCP target for an enabled global policy. If the new
binary cannot accept the initial database snapshot, repair the row through the
old version's Admin API (preferably against the cloned database first), then
restart validation. For file mode, edit the YAML/JSON copy and run the staged
validation step again. Do not bypass the check by adding placeholder HTTP/UDP
targets; disable or remove a policy that has no TCP listener to protect.

### `kafka_logging` Fails Closed Under a Restrictive Egress Policy

`kafka_logging` is now refused at config admission whenever the backend egress
policy is able to deny any address — which includes the **default** posture
(`FERRUM_BACKEND_ALLOW_IPS=both` plus the dangerous-range baseline) — unless
the node operator attests the cluster's brokers with
`FERRUM_KAFKA_ALLOWED_BROKERS`. librdkafka
resolves bootstrap hostnames itself and dials brokers advertised by cluster
metadata, and the pinned `rdkafka 0.39` exposes no connect/resolve callback, so
Ferrum cannot screen the addresses it actually connects to. The gateway refuses
the configuration rather than leaving an unenforced egress path.

Symptoms on upgrade: file mode fails startup; database/CP admin writes return
400; a data plane refuses the update and keeps its last accepted generation
(`kafka_logging` is `KeepLastKnownGood`).

Before cutover, inventory every enabled `kafka_logging` plugin row and choose
one of:

- **Recommended.** Move log shipping to a sink that dials through Ferrum's
  policy-aware path (`http_logging`, `tcp_logging`, `ws_logging`,
  `loki_logging`) and bridge to Kafka outside the gateway.
- Remove or disable the `kafka_logging` rows.
- List every broker the cluster advertises in `FERRUM_KAFKA_ALLOWED_BROKERS` on
  every node that admits or runs the plugin, which keeps the backend egress
  policy on (see [`kafka_logging` and restrictive egress
  policies](configuration.md#kafka_logging-and-restrictive-egress-policies)).
- Accept an unrestricted backend egress policy for the whole gateway
  (`FERRUM_BACKEND_ALLOW_IPS=both`, no `FERRUM_BACKEND_DENY_CIDRS`,
  `FERRUM_BACKEND_BLOCK_DANGEROUS_RANGES=false`). This weakens every other
  outbound path — proxy backends, service discovery, and all other plugin
  endpoints — and the gateway logs an unrestricted-egress warning at startup.

Separately, `broker_list` is now parsed with librdkafka's exact
`[proto://]host[:port]` grammar. Two shapes that were previously accepted are
now rejected even under a fully-open policy: an unsupported or malformed
protocol prefix, and a protocol prefix that disagrees with `security_protocol`
(librdkafka would have discarded that entry and stopped parsing the rest of the
list, silently shrinking the broker set).

### Ambient Proxy Environment Is Ignored by Plugin Clients

Plugin outbound HTTP no longer honours `HTTP_PROXY`, `HTTPS_PROXY`,
`ALL_PROXY`, or `NO_PROXY` inherited from the process environment. Deployments
that relied on an ambient proxy to reach a log sink, AI provider, JWKS/OIDC
endpoint, webhook, or ClickHouse chargeback sink must point the plugin's
configured endpoint directly at the reachable destination instead.

### Body Validator Enforcement Hardening

`body_validator` now enforces the policy it advertises, which makes several
previously-accepted configurations fail closed. Because the plugin is
fail-closed, a rejected configuration keeps the last known-good generation:
database and control-plane publication rejects the row, a DP keeps its last
accepted snapshot, and file-mode startup or reload rejects the file. Audit every
`body_validator` config in the cloned database or staging config before cutover.

Configuration is now rejected when:

- an unknown top-level key is present (previously ignored), or a
  `protobuf_method_messages` entry contains any key other than `request` /
  `response`. Typos such as `response_json_scheam` or `respones` used to be
  silently dropped while the remaining valid rule kept admission succeeding.
- `json_schema` / `response_json_schema` is not a valid JSON Schema under the
  configured draft. Schemas are now compiled with the `jsonschema` crate at
  plugin construction instead of being interpreted by a partial evaluator, so
  malformed keyword shapes, invalid type names (`"type": "objcet"`), and invalid
  `pattern` regexes are configuration errors rather than no-ops.
- an actual schema position uses a non-local `$ref`/`$dynamicRef` (anything not
  starting with `#`), a non-fragment `$id` / `id`, a `$vocabulary` declaration,
  or a `$schema` naming a draft other than the configured one. Property and
  definition names with those spellings, and literal objects under `enum`,
  `const`, `default`, or `examples`, are not schema keywords unless a supported
  local URI-fragment JSON Pointer actually targets that object. Pointer targets
  are audited with percent-decoding and JSON Pointer escaping before compile,
  including targets under otherwise literal/unknown containers. No external
  reference is ever fetched: the dependency is built without HTTP or file
  retrievers.
- the complete supplied schema value nests deeper than 32 levels or contains
  more than 20000 JSON nodes. Literal and annotation data counts toward both
  budgets.
- `json_schema_draft` (new, default `draft2020-12`, also accepts `draft7`) has
  any other value. Draft-4 spellings such as a boolean `exclusiveMinimum` are
  rejected; convert them to the numeric draft-7/2020-12 form.

Runtime behavior also tightens:

- Standard keywords the old evaluator ignored are now enforced. `$ref`/`$defs`,
  array `type` unions, conditionals, and dependent keywords all take effect, so
  traffic a schema was always meant to reject now actually gets rejected.
  Draft 7 treats `definitions` as its ordinary definition container; `$defs`
  remains an unknown/literal value there unless a local pointer explicitly
  targets it. Draft 2020-12 follows both `$defs` and the validator library's
  compatible `definitions` map. `$dynamicRef` has reference semantics under
  Draft 2020-12 and remains an unknown, inert keyword under Draft 7.
- XML bodies are parsed by a real XML parser instead of a tag-balancing scan.
  Documents with multiple roots, text outside the root, invalid element or
  attribute names, unquoted or duplicated attributes, undeclared entity
  references, invalid characters, or non-XML Unicode whitespace outside the
  document are now rejected. The original body is parsed without trimming;
  legal XML space (`SP`, `TAB`, `CR`, `LF`) around the root remains accepted.
  `required_xml_elements` matches parsed element names: a bare name matches that
  local name in any namespace, `{uri}local` requires both, and `{}local`
  requires no namespace. A configured entry that previously relied on a raw
  `prefix:local` source match must be rewritten as `local` or `{uri}local`.
- External XML identifiers (`SYSTEM` / `PUBLIC`) on the DOCTYPE external subset
  or an entity declaration are always rejected. Internal DTD subsets remain
  supported under the entity count/nesting policy.
- Decoded gRPC protobuf messages must satisfy proto2 required-field
  initialization, recursively through present nested, repeated, map, and
  extension message values. proto3 descriptors are unaffected. Clients that
  relied on sending an uninitialized proto2 message must be fixed before
  upgrade.

### Retained-Response Replay Partition (breaking)

`response_caching`, `request_deduplication`, and `ai_semantic_cache` now share
one fail-closed replay-partition contract
(`plugins::utils::replay_partition`). Plan for four operational changes:

- **All three caches start cold after upgrade.** Key derivation changed in every
  plugin, so entries and idempotency records written by an earlier build are
  unreachable. That is deliberate: anything keyed under the weaker partition
  must not be replayable. Expect a transient origin-load spike proportional to
  your cache hit rate, and expect idempotency keys that were mid-flight across
  the upgrade to be re-executable exactly once.
- **`response_caching` accepts only bodyless retrieval methods.** A
  `cacheable_methods` list containing `POST`, `PUT`, `PATCH`, `DELETE`, or any
  other body-bearing method now fails admission in database, control-plane,
  data-plane, and file modes. Audit every enabled `response_caching` plugin row
  before cutover and reduce the list to `GET` / `HEAD`. At runtime, any request
  that declares a body (`Transfer-Encoding`, or a non-zero/unparsable
  `Content-Length`) bypasses lookup and storage.
- **By default, every caller is partitioned by canonical peer address.** The
  origin observes it through Ferrum's regenerated `X-Forwarded-For`, for
  authenticated callers as much as anonymous ones. The new
  `anonymous_caller_scope` option (default `caller_address`) lets you attest that
  a route's origin does not vary by caller address and restore the previous
  sharing with `anonymous_caller_scope: "shared"` — but that attestation covers
  **anonymous** callers only. In `response_caching` and `ai_semantic_cache`,
  authenticated callers always bind their address, and there is no opt-out.
  `request_deduplication` can bind the verified principal alone, without
  credentials or address, with `caller_partition: authenticated_identity`; see
  its [parameters](plugins.md#request_deduplication). A caller whose canonical
  address is needed but cannot be derived bypasses the cache and is not
  deduplicated; with `enforce_required: true`, `request_deduplication` refuses
  it with `503`.
- **`request_deduplication` moved from priority `2750` to `3010`.** It now runs
  after route dispatch and request-transformer header/query rules, so its
  logical key binds the effective destination and its fingerprint binds the
  outbound headers/query. It remains before terminate-mode
  `serverless_function`, preserving ownership before that external operation.
  Audit compositions and priority overrides: every same-protocol header/query
  mutator at or after deduplication is rejected. A deferred request-body
  transformer is also rejected because `before_proxy` cannot witness its final
  wire bytes; the exception is a transformer that proves its final output is
  exactly the body already produced by pre-`before_proxy` normalization. A
  plugin that still changes headers later remains incompatible even when its
  body normalization is observable. `mcp_gateway` remains incompatible because
  its skipped response rewrite depends on mutable live discovery state.
- **`ai_semantic_cache` lookup moved to the final-request-body stage, priority
  `2996` → `4057`.** Lookup previously ran in `before_proxy`, ahead of
  `request_transformer` (3000) and every `transform_request_body` hook, so the
  headers, query, and prompt bytes it keyed were *pre-transform* — not what the
  provider would receive — and a hit could bypass a fail-closed final-body
  validator. It now runs in `on_final_request_body_with_context`, after
  `ai_prompt_compressor` (4055) enforces its staged marker-sanitization
  rejection and before `ai_federation` (4060) performs provider I/O. Practical
  consequences:
  - keys change; every previously retained entry is unreachable (intended
    fail-closed outcome);
  - a request whose headers, query, or body a transform rewrites now keys on the
    rewritten form, so deployments running `request_transformer`,
    `compression` request decode, or `ai_prompt_compressor` alongside the cache
    will see a one-time key change and possibly a different hit distribution;
  - a `before_proxy` short-circuit that previously lost to a cache hit
    (`serverless_function` 3025, `response_mock` 3030) now wins, because it runs
    first;
  - a priority override that places an `ai_semantic_cache` instance at or before
    a co-located `ai_prompt_compressor` re-opens the bypass and should not be
    used.
- **`ai_semantic_cache` keys bind more of the request.** They now use the shared
  destination contract (which includes the proxy **namespace**, previously
  omitted) plus a backend-visible request-context digest covering the original
  client authority, the effective outbound query, and every non-credential
  request header. Deployments that varied only by header or query parameter and
  were previously sharing one completion will now miss. Apart from the
  gateway-generated values described below, only framing and body-coding fields
  are excluded; `Host`/authority is bound as its own field.
- **`response_caching` now binds the complete request context too.** The
  backend-effective query and every origin-visible request header are mandatory
  base-key dimensions, even when the origin omits a header from `Vary`.
  The `cache_key_include_query` and `cache_key_include_consumer` keys were
  removed. A config that still sets either one is refused with
  `unknown configuration key`, so delete both before the upgrade. Apart from the
  gateway-generated values described below, the only header exemptions are
  operations this cache actually implements: `If-None-Match` /
  `If-Modified-Since`, zero-length `Content-Length`, and a pure bare,
  argument-free `no-cache` / `no-store` refresh while `respect_no_cache` is
  enabled. `Range`, unsupported
  preconditions, `Pragma`, mixed/arbitrary/argument-bearing request
  `Cache-Control`, and all request `Cache-Control` when `respect_no_cache` is
  disabled remain bound. The complete `Vary` tuple (backend-nominated
  dimensions, `vary_by_headers`, and mandatory credential/session auto-Vary)
  is an additional digest. Header/query priority overrides that run at or after
  `response_caching` and deferred request-body transformers now fail
  configuration admission. Expect a one-time key rotation and more conservative
  misses for requests whose headers previously shared one Vary-only partition.
  `Authorization`, `Proxy-Authorization`, and `Cookie` are mandatory Vary
  dimensions even when absent, so anonymous cache HITs now include those names
  in `Vary`; present values remain hashed.
  Authorization storage admission also checks both the pristine inbound and
  live backend-visible header views, so a transformer that removes or adds the
  field cannot bypass the origin shared-cache opt-in requirement.
- **GET/HEAD cache lookup now requires an observed empty upload.** Ferrum drains
  the complete H1/H2/H3 request body before cache lookup and bypasses when it is
  non-empty or cannot be proven empty. This closes H2/H3 GET-with-DATA replay
  even when no `Content-Length` is present. Expect those requests to reach the
  origin instead of receiving or populating a cached response.
- **Client-supplied tracing and correlation request headers are now
  retained-cache key dimensions.** `traceparent`, `tracestate`, `b3`, `X-B3-*`,
  `X-Request-Id`, `X-Correlation-Id` and similar headers reach the origin, so
  they are bound like any other backend-visible header (they were previously
  excluded). A client that varies such a header per request will now miss per
  request when the header reaches the backend unchanged; `response_caching` binds
  it in its base partition even when the origin does not nominate it in `Vary`.
  Values that the gateway generated for the request are left out of the keys of
  both caches: the `traceparent` that `otel_tracing` or `workload_metrics`
  forwards, an identifier that `correlation_id` generated, and the
  `x-ratelimit-*` values that `rate_limiting` forwards, as long as no later
  plugin rewrites them. A cached route can therefore keep these plugins. When a
  client, CDN, or load balancer stamps an identifier on every request, name that
  header in `ignore_request_headers` of
  [`response_caching`](plugins.md#response_caching), or remove it with a
  `request_transformer` header rule in front of `ai_semantic_cache`. Both also
  remove it from what the backend receives. Response-header replay sanitation
  still strips trace identifiers from a retained response; that contract is
  unchanged.
- **`scope_by_consumer: false` no longer disables caller isolation.** By default,
  every key now binds an authorization-context fingerprint (mechanism, identity,
  consumer, peer SPIFFE identity, and digests of the credentials presented), so
  two credentials that render as one display subject with different scopes never
  share a retained result. The credential registry includes configured custom
  header locations for `key_auth`,
  `jwt_auth`, `jwks_auth`, and `oauth2_introspection`; credential-bearing query
  parameters are privately digested before authentication or transformer
  stripping. Routes that intentionally shared entries across distinct
  credentials will see a lower hit rate; `response_caching` and
  `ai_semantic_cache` have no opt-out, because that sharing was the
  vulnerability. For `request_deduplication`, see `caller_partition` above.

### Response Cache Shared-Storage Hardening

`response_caching` now applies RFC 9111 shared-cache rules that earlier
versions only applied partially. Three behaviors change:

- **Authorized requests need an explicit opt-in.** A request carrying an
  `Authorization` header is treated as authorized even when Ferrum itself
  performs no authentication (the common "forward the bearer token to a backend
  that validates it" topology). Such responses are stored only when the origin
  sends `Cache-Control: public`, `must-revalidate`, or `s-maxage`.
  The removed `cache_key_include_consumer` key has no replacement that overrides
  this origin policy. Deployments that relied on caching
  backend-authenticated responses under a plain `max-age` will see those routes
  go to the origin every time. Restore caching by adding an appropriate origin
  directive so backend revocation and scope changes remain authoritative.
- **Qualified `private` / `no-cache` field lists are enforced.** Fields named by
  `private="x-account"` / `no-cache="x-secret"` are dropped from the stored
  entry, and a malformed qualified argument (unquoted, unterminated, empty, or
  not a valid field name) refuses the whole response. Origins that emit such
  headers will see those routes become uncacheable until the header is
  well-formed.
- **`cacheable_status_codes` no longer accepts `1xx`, `206`, or `304`.** Config
  load fails closed on those values in database, control-plane, data-plane, and
  file modes. Before cutover, inspect every enabled `response_caching` plugin
  row and remove them; a `206` or `304` entry could previously be replayed to
  later unconditional requests as a truncated or empty representation. A `2xx`
  response carrying `Content-Range` is now refused at store time as well.

### Chargeback Scrape Authentication

`GET /charges` now requires an admin JWT. Update Prometheus or external billing
collectors that scrape this endpoint to send `Authorization: Bearer <token>`
(for example, Prometheus `bearer_token_file`) before upgrading. Observability
endpoints are also tiered by default now: `/metrics` returns `401` unless the
caller presents an admin JWT, a matching `FERRUM_METRICS_BEARER_TOKEN`, or a
source IP in `FERRUM_METRICS_ALLOWED_CIDRS`; `/health`, `/status`, and
`/overload` return only a coarse status/level summary unauthenticated and full
diagnostics only to an authenticated caller; `/live` stays unauthenticated and
minimal. Update any collector that scrapes `/metrics` (or that relies on full
`/health` / `/status` / `/overload` detail) to authenticate before upgrading.

---

## Control Plane / Data Plane Mode (`FERRUM_MODE=cp` / `dp`)

CP/DP upgrades from a 0.x release use the same
[database rebuild](#build-out-database-upgrade-postgresql-mysql-sqlite-mongodb)
for the CP datastore, with the added consideration of rolling out DP nodes. The
key property that makes this safe: **DPs cache their config in memory and
continue serving traffic while the CP is temporarily unavailable** — up to
`FERRUM_DP_CONFIG_MAX_STALE_SECONDS` (default `3600`), after which the default
`fail_closed` action refuses new traffic (see
[bounded last-known-good age](cp_dp_mode.md#bounded-last-known-good-configuration-age)).
Keep each CP outage well inside that window.

### Helm Chart Runtime Defaults

The `charts/ferrum-mesh` chart no longer enables CP, injector, or CA runtime
Deployments by default. A default install is scaffolding-only until you opt into
the desired component. This prevents a fresh default Helm install from rendering
a CP pod that immediately fails startup because `FERRUM_DB_TYPE`,
`FERRUM_DB_URL`, `FERRUM_ADMIN_JWT_SECRET`, and
`FERRUM_CP_DP_GRPC_JWT_SECRET` are absent.

Before upgrading an existing Helm install that relied on the old defaults, set
the component switches and move reserved CP settings into the new structured
values:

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

Do not keep `FERRUM_DB_TYPE`, `FERRUM_DB_URL`, `FERRUM_ADMIN_JWT_SECRET`, or
`FERRUM_CP_DP_GRPC_JWT_SECRET` under `controlPlane.env`; Helm validation now
rejects those reserved entries with a template-time error.

### CP/DP Trust-Bundle Path Coherence (Breaking)

CP startup and trust-bundle reload now require every `secret_path` or
`public_key_path` to belong to the same pinned Kubernetes projected-volume
generation as `FERRUM_CP_DP_GRPC_TRUST_BUNDLE_PATH`. A reference outside that
generation—including an ordinary file next to the projected entries—must carry
the exact lowercase SHA-256 of its bytes in `material_sha256`. An existing CP
whose path-backed references do not meet either condition will fail startup
rather than independently re-resolving material from a potentially different
generation.

Before upgrading, either move the document and all referenced files into one
projected volume or bind each external reference in the document. For example:

```bash
digest=$(sha256sum /etc/ferrum/trust/tenant-a.pub | cut -d' ' -f1)
jq --arg d "$digest" '.keys[0].material_sha256 = $d' \
  /etc/ferrum/cp-dp-trust.json > /etc/ferrum/cp-dp-trust.json.new
mv /etc/ferrum/cp-dp-trust.json.new /etc/ferrum/cp-dp-trust.json
```

Repeat that binding for every external path before starting the new CP. Inline
`secret`, `secret_env`, and `public_key_pem` sources must not declare
`material_sha256`; they are already read atomically with their source. Each
path-backed file and their aggregate material in one candidate are limited to 1
MiB, so split oversized trust inventories across control planes before the
upgrade.

### Build Identity Gate

**CP and DP must run the same build.** The ConfigSync wire contract (the protobuf messages and the JSON config bodies they carry) is only guaranteed between identical builds; there is no mixed-version compatibility layer, including between patch versions.

CP and DP enforce this with a ConfigSync **build identity**, `<crate version>+configsync.r<revision>` (for example `0.9.8+configsync.r1`). The revision is the `CONFIG_SYNC_PROTOCOL_REVISION` constant in `src/grpc/configsync_lifecycle.rs`. Builds do not embed a git commit, so two builds that share a crate version are told apart only by the revision: it is bumped on every change to the ConfigSync messages, frame semantics, or snapshot/delta JSON contract, even when the crate version stays the same.

- The DP sends its identity on `SubscribeRequest` / `FullConfigRequest` (`config_sync_build`). The CP compares it with its own and refuses any difference — a different crate version (patch, prerelease, and build metadata included), a different revision, or a missing identity — with `FAILED_PRECONDITION` before any config is streamed.
- The CP stamps its identity on every `ConfigUpdate`, heartbeats included, and on `FullConfigResponse`. The DP terminates the stream on any frame from another build without applying it.

| CP build | DP build | Result |
|----------|----------|--------|
| `0.9.8+configsync.r1` | `0.9.8+configsync.r1` | Allowed |
| `0.9.8+configsync.r1` | `0.9.8+configsync.r2` | **Rejected** — same crate version, different build |
| `0.9.8+configsync.r1` | `0.9.9+configsync.r1` | **Rejected** — different crate version |
| `0.9.8+configsync.r1` | (none) | **Rejected** — the DP build predates the field |

What happens on rejection:
- The **CP** returns a gRPC `FAILED_PRECONDITION` status starting with `ConfigSync build mismatch` that names both build identities, and records a failed tenant-subscription audit event.
- The **DP** logs the refusal with both identities and backs off on the standard exponential-backoff/failover schedule instead of reconnecting in a tight loop. It keeps failing until CP and DP run the same build.
- **No config is exchanged** — the DP continues serving traffic with whatever config it had cached before the connection attempt, subject to the `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` bound.

This prevents a scenario where a CP pushes config containing fields or structures that a DP from another build cannot deserialize, which could cause silent data loss or deserialization failures.

You can verify versions via the authenticated `GET /admin/metrics` endpoint on any node — the `gateway.ferrum_version` field reports the running binary version.

### Gateway API Listener Certificates Fail Per Listener

A data plane serving Kubernetes Gateway API HTTPS or TLS-terminate listeners
no longer refuses a whole configuration snapshot because one listener's
certificate cannot be loaded. Previously, one unreadable, unparseable,
mismatched or expired listener certificate rejected the snapshot and the data
plane kept serving its previous configuration for every listener; while that
lasted it applied no configuration change at all. Now only that listener is
withdrawn: its declared hostname refuses TLS handshakes (and, if it was the
fallback listener, handshakes without a matching SNI name are refused), while
every other listener and the rest of the snapshot apply. A warning names the
withdrawn listener.

What to check before upgrading:

- **Data plane Secret access.** Each data plane reads listener Secrets with its
  own ServiceAccount, with `get` requests only. A data plane that cannot read a
  Secret now withdraws that listener instead of freezing; grant `get` on the
  referenced Secrets (see
  [frontend_tls.md → Data plane Secret access](frontend_tls.md)). `list` and
  `watch` are not needed for listener certificates.
- **Expired certificates take their hostname offline.** An expired listener
  certificate is withdrawn at the next snapshot rather than leaving the
  previous configuration serving it. Rotate certificates before they expire.
- **Transient read failures.** When a Secret re-read fails and the listener's
  digest-pinned reference is unchanged, the certificate the data plane already
  accepted keeps serving. A listener withdrawn because its certificate could not
  be read (including one that was never accepted, such as on a new pod, or one
  whose reference just changed with a certificate renewal) is retried in the
  background: first after about 2 seconds, then backing off to once a minute,
  until the read succeeds, and every configuration snapshot also tries it again.
  A certificate that is not valid yet is retried the same way. Material that was
  read but is invalid, expired or does not pair is not retried; it changes only
  with a new snapshot. Retries also run while the data plane is disconnected
  from its control plane (#8061). A background retry never withdraws a serving
  listener over a failed read.
- **Readiness.** A data plane becomes Ready once it applies a snapshot, even
  while a listener is withdrawn: one listener's unreadable Secret no longer
  keeps a pod out of service. Until a retry succeeds, that listener's handshakes
  are refused on a Ready pod. Watch data plane warnings for withdrawn listeners.
- **Removing Secret access does not stop a served certificate.** Revoking the
  data plane's RBAC on a Secret makes its reads fail, and a failed re-read of an
  unchanged reference keeps the certificate already accepted. That certificate
  is served until it expires or the control plane changes the reference (for
  example by deleting the listener, its Secret or its ReferenceGrant). To stop
  serving a certificate, change the Gateway configuration, not the RBAC.
- **No fallback to operator certificates.** A snapshot that carries Gateway
  certificates replaces any operator `FERRUM_FRONTEND_TLS_*` material. If every
  Gateway certificate in it is withdrawn, its handshakes are refused; the
  operator material is served again only when the control plane removes the
  last Gateway certificate.
- **Stapled OCSP.** With `FERRUM_FRONTEND_TLS_OCSP_RESPONSE_SOURCE` configured,
  the staple is attached when exactly one Gateway certificate actually loads,
  and bound to that certificate. If it cannot be read or does not belong to
  that certificate, the certificate is served without a staple and a warning
  is logged; this now also applies when the snapshot holds only one Gateway
  certificate, which used to refuse the snapshot. If it is authenticated for
  that certificate and reports it revoked, that listener is withdrawn.
- **Status.** Gateway and listener status are written by the control plane and
  still report `Programmed=True` for a listener a data plane withdrew; watch
  data plane warnings for withdrawn listeners.

### Upgrade Order

Always upgrade in this order: **CP first, then DPs.** The CP owns the
configuration database; a database created by a 0.x release is rebuilt with
`GET /backup` / `POST /restore`, not migrated in place. DPs are
stateless proxies that receive config via gRPC. Upgrade CP and DP together;
mixed builds are rejected at subscribe. Until a DP is upgraded, the new CP
refuses its `Subscribe` and the DP keeps serving its last-known-good config
while it backs off (see [Build Identity Gate](#build-identity-gate)).

### Step-by-Step

#### 1. Export and rebuild the CP database

Follow
[Build-Out Database Upgrade](#build-out-database-upgrade-postgresql-mysql-sqlite-mongodb):
`GET /backup` from the running CP (per namespace), provision a fresh database
with the new binary's `V001` baseline, `POST /restore` on staging, and keep the
original CP database untouched for rollback.

#### 2. Validate new CP against the fresh database

Run the new CP binary against the validated fresh database on staging ports:

```bash
FERRUM_MODE=cp \
  FERRUM_DB_TYPE=postgres \
  FERRUM_DB_URL=postgres://ferrum:pass@db-host/ferrum_db_new \
  FERRUM_CP_GRPC_LISTEN_ADDR=0.0.0.0:50052 \
  FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true \
  FERRUM_ADMIN_HTTP_PORT=9100 \
  FERRUM_ADMIN_JWT_SECRET=change-me-to-a-32-character-admin-secret \
  FERRUM_CP_DP_GRPC_JWT_SECRET=change-me-to-a-32-character-grpc-secret \
  ./ferrum-edge-new run
```

The staging examples use plaintext CP/DP config sync on a non-loopback
address, so both sides must set `FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true` as an
explicit opt-in; without it the new CP refuses a plaintext bind on
`0.0.0.0:` and the new DP refuses a plaintext `http://` CP URL. This is
staging-validation only — restrict it to a test network and do not run it in
the same shape against production. For real deployments, give the CP
`FERRUM_CP_GRPC_TLS_CERT_PATH` / `FERRUM_CP_GRPC_TLS_KEY_PATH`, point the DP at
an `https://` URL with `FERRUM_DP_GRPC_TLS_CA_CERT_PATH` (or mTLS), or keep
both sides on a loopback address, and omit the plaintext opt-in flag.

Optionally connect a test DP to the staging CP to verify the full gRPC config sync pipeline:

```bash
FERRUM_MODE=dp \
  FERRUM_DP_CP_GRPC_URLS=http://cp-host:50052 \
  FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true \
  FERRUM_CP_DP_GRPC_JWT_SECRET=change-me-to-a-32-character-grpc-secret \
  FERRUM_PROXY_HTTP_PORT=8100 \
  FERRUM_ADMIN_HTTP_PORT=9200 \
  ./ferrum-edge-new run
```

Verify the test DP receives the full config snapshot and proxies traffic correctly.

The DP examples here set no `FERRUM_ADMIN_JWT_SECRET`: a data plane's admin
API is read-only and generates a random primary key when the secret is unset.
Never give a DP the control plane's admin secret, which signs admin tokens the
CP accepts. A build that still requires the variable in `dp` mode needs a
DP-only random value instead (see
[cp_dp_mode.md](cp_dp_mode.md#dp-admin-credentials)).

#### 3. Upgrade the production CP

Stop the old CP, repoint `FERRUM_DB_URL` at the validated fresh database (or
swap DNS/connection strings), and start the new CP. Do **not** run in-place
`FERRUM_MODE=migrate` against a 0.x production CP database.

During the CP restart window, existing DPs keep serving their last applied
config, but only while its age is below `FERRUM_DP_CONFIG_MAX_STALE_SECONDS`.
The age is measured from the DP's last applied snapshot, not from the start of
the restart: a DP whose config has not changed for longer than the bound
degrades readiness and, under the default `fail_closed`, refuses new traffic as
soon as its subscribe to the restarting CP fails (see
[cp_dp_mode.md](cp_dp_mode.md#bounded-last-known-good-configuration-age)).

```bash
# Stop old CP, then:
FERRUM_MODE=cp \
  FERRUM_DB_TYPE=postgres \
  FERRUM_DB_URL=postgres://ferrum:pass@db-host/ferrum_db_new \
  FERRUM_CP_GRPC_LISTEN_ADDR=0.0.0.0:50051 \
  FERRUM_CP_GRPC_TLS_CERT_PATH=/certs/server.pem \
  FERRUM_CP_GRPC_TLS_KEY_PATH=/certs/server-key.pem \
  FERRUM_ADMIN_JWT_SECRET=change-me-to-a-32-character-admin-secret \
  FERRUM_CP_DP_GRPC_JWT_SECRET=change-me-to-a-32-character-grpc-secret \
  ./ferrum-edge-new run
```

#### 4. Upgrade the DPs

Upgrade CP and DP together; mixed builds are rejected at subscribe. Replace every DP right after the CP: an old DP cannot receive config from the new CP, so it serves its last applied config and backs off until it is replaced. `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` keeps counting from that DP's last applied snapshot, so its remaining time can already be zero. Each upgraded DP connects to the CP and receives a fresh config snapshot.

```bash
# On each DP node, stop old binary and start new:
FERRUM_MODE=dp \
  FERRUM_DP_CP_GRPC_URLS=https://cp-host:50051 \
  FERRUM_DP_GRPC_TLS_CA_CERT_PATH=/certs/ca.pem \
  FERRUM_CP_DP_GRPC_JWT_SECRET=change-me-to-a-32-character-grpc-secret \
  ./ferrum-edge-new run
```

The production commands above carry their CP/DP transport configuration
explicitly: the CP presents a TLS certificate/key and each DP connects over
`https://` with the matching CA trust. Reuse your already-configured TLS (or
mTLS) setup and certificate paths instead of the placeholders shown; a
non-loopback plaintext CP bind or `http://` DP URL is rejected at startup
unless both sides set `FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true`, which is a
development-only opt-in (see the staging examples above). See
[cp_dp_mode.md](cp_dp_mode.md#transport-security-tlsmtls).

If a load balancer sits in front of the DP fleet, drain each node before restarting to avoid dropping in-flight requests.

#### Multi-CP Failover Deployments

When DPs are configured with `FERRUM_DP_CP_GRPC_URLS` (multiple CPs), every CP must run the same build as the DPs. Upgrade CP and DP together; mixed builds are rejected at subscribe. Upgrade all CPs, then all DPs, in one maintenance window. Failover does not bridge builds: a DP refuses a CP on another build, and a CP refuses a DP on another build.

```bash
# DP configured for multi-CP failover:
FERRUM_MODE=dp \
  FERRUM_DP_CP_GRPC_URLS=https://cp1:50051,https://cp2:50051 \
  FERRUM_DP_GRPC_TLS_CA_CERT_PATH=/certs/ca.pem \
  FERRUM_CP_DP_GRPC_JWT_SECRET=change-me-to-a-32-character-grpc-secret \
  ./ferrum-edge-new run
```

#### 5. Rollback path

Rollback is a coordinated, matching-build operation, like the upgrade. The
[Build Identity Gate](#build-identity-gate) has no compatibility window. A DP
on the old build is refused by a CP on the new build, and the reverse, whatever
config generation either side holds. Binary or config-shape compatibility
does not admit a mismatched peer.

- **CP rollback**: Stop the new CP, repoint the **old** CP binary at the
  **original, untouched CP database** (the one exported in step 1), and restart.
  Do not point the old CP at the fresh `ferrum_db_new` database. In a multi-CP
  deployment, roll back every CP.
- **DP rollback**: Replace every DP with the old binary as well. A DP rolled
  back on its own, while the CP still runs the new build, is refused at
  subscribe and receives no config. Any upgraded DP left running is refused by
  the rolled-back CP in the same way.

While builds differ, a refused DP that is still running keeps serving the
config it last applied, but that config only lasts so long. Its age keeps
growing, and once it passes `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` the DP
degrades readiness. With the default `FERRUM_DP_CONFIG_STALE_ACTION=fail_closed`
it also refuses new traffic (see
[cp_dp_mode.md](cp_dp_mode.md#bounded-last-known-good-configuration-age)).
Finish the rollback inside that window.

> **Note**: A DP holds no on-disk config cache. A DP restarted on the old build
> starts empty, stays not-ready until it applies its first snapshot, and takes
> that snapshot from the rolled-back CP once both run the same build. Rolling
> back the CP database to the pre-upgrade instance therefore re-establishes the
> prior config shape on the DP fleet. That is the supported rollback path, not
> binary-only rollback against a changed or migrated database.

---

## File Mode (`FERRUM_MODE=file`)

File mode is the simplest to upgrade because there's no database. The config file is read at startup and on SIGHUP reload (Unix). Both reads require a stable regular-file snapshot (byte-identical consecutive probes with matching path identity) and fail closed on torn in-place writes; SIGHUP keeps the last known-good generation. Publish config updates with atomic rename (or ConfigMap symlink swap), not save-in-place / shell redirection onto the live path — see [configuration.md](configuration.md#file-mode). The risk on version upgrades is that a new Ferrum version might interpret existing config fields differently or require new fields.

### Step-by-Step

#### 1. Backup Your Config File

```bash
cp config.yaml config.yaml.backup-v1
```

#### 2. Update the Config Shape

The current config format is `version: "1"`; no config migration transforms are
shipped. Apply the documented breaking field changes to your config and keep
the backup until validation succeeds. No config transforms ship for format
version `1`, so `FERRUM_MIGRATE_ACTION=config` does not convert older field
shapes.

#### 3. Validate the New Version

Start the new binary on non-production ports pointing at the updated config file:

```bash
FERRUM_MODE=file \
  FERRUM_FILE_CONFIG_PATH=./config.yaml \
  FERRUM_PROXY_HTTP_PORT=8100 \
  FERRUM_PROXY_HTTPS_PORT=8543 \
  FERRUM_ADMIN_HTTP_PORT=9100 \
  FERRUM_ADMIN_JWT_SECRET=change-me-to-a-32-character-admin-secret \
  FERRUM_LOG_LEVEL=info \
  ./ferrum-edge-new run
```

Without `FERRUM_ADMIN_JWT_SECRET`, file mode generates a random admin secret and
externally minted tokens cannot read the Admin API. Validate:

- **Health check**: `curl http://localhost:9100/health`
- **Config loaded**: `curl -H "Authorization: Bearer $TOKEN" http://localhost:9100/proxies` — verify all routes are present
- **Proxy traffic**: send test requests through port 8100
- **Logs**: look for config parsing errors or warnings

#### 4. Cut Over

Stop the old binary, start the new one on production ports:

```bash
FERRUM_MODE=file \
  FERRUM_FILE_CONFIG_PATH=./config.yaml \
  ./ferrum-edge-new run
```

#### 5. Rollback Path

1. Stop the new binary
2. Restore the config backup: `cp config.yaml.backup-v1 config.yaml`
3. Restart the old binary

---

## Mesh Mode (`FERRUM_MODE=mesh`)

### ServiceWaypoint bindings without a class refuse enforcing GatewayClass policies

An AuthorizationPolicy that targets a `GatewayClass` with an `ALLOW`, `DENY` or
`CUSTOM` action applies to every waypoint of that class, so a waypoint can only
judge it when its binding records its class. From 1.2.0, a ServiceWaypoint whose
binding has no `gateway_class_name` refuses its configuration while such a
policy is visible to it, on every configuration source (file, native
`MeshSubscribe`, embedded `mesh_slice`, Kubernetes, and xDS). `AUDIT`-only
policies, a binding with `waypoint_for: none`, and a waypoint with no binding at
all (which admits no destination) are unchanged. See [docs/mesh.md](mesh.md)
(AuthorizationPolicy `targetRefs`, "Missing evidence never becomes
allow-by-default").

**What an affected waypoint does.**

- A running waypoint keeps serving its last accepted configuration and logs
  the refusal (`no authoritative waypoint gateway class`, or `no authoritative
  WaypointGatewayClass carrier` over xDS).
- After a restart or an upgrade it does not serve until the binding records a
  class or the policy is removed or made `AUDIT`: the file source refuses
  startup, a native `MeshSubscribe` data plane exits at startup (Kubernetes
  restarts it with back-off), and an xDS data plane rejects each response and
  stays not ready. Once the class is recorded, an xDS data plane accepts the
  next response, a native data plane recovers on its next restart (Kubernetes
  restarts it on its own), and a file-source waypoint needs a reload (`SIGHUP`
  on Unix, otherwise a restart) or, if it refused startup, a restart.
- With a control plane, the control plane builds the waypoint's configuration,
  so the change takes effect when the control plane is upgraded. Data planes of
  the previous release already refuse the resulting configuration, so fix
  affected waypoints before upgrading the control plane.

**Find affected waypoints before upgrading.** A waypoint is affected when both
of these hold:

1. An enforcing `GatewayClass`-targeted policy exists.
   - Kubernetes: an Istio `AuthorizationPolicy` (normally in the mesh root
     namespace, `istio-system` by default) whose `spec.targetRef` or
     `spec.targetRefs` names `kind: GatewayClass` and whose `spec.action` is
     `ALLOW` (or omitted), `DENY` or `CUSTOM`:

     ```bash
     kubectl get authorizationpolicies.security.istio.io -A -o json | jq -r '
       .items[]
       | select([.spec.targetRef?, .spec.targetRefs[]?] | any(.kind? == "GatewayClass"))
       | select((.spec.action // "ALLOW") != "AUDIT")
       | "\(.metadata.namespace)/\(.metadata.name)"'
     ```

   - File, native or embedded configuration: a `mesh.mesh_policies[]` entry
     whose `scope` is `target_refs` with an `attachments[]` entry of
     `kind: gateway_class`, and with any rule whose action is not `audit`.
2. The ServiceWaypoint's binding records no class.
   - Kubernetes: a Service labelled or annotated `istio.io/use-waypoint: <name>`
     (not `None`) where no Gateway `<name>` with `spec.gatewayClassName`
     `istio-waypoint` or `ferrum-waypoint` exists in the waypoint namespace
     (`istio.io/use-waypoint-namespace`, or the Service's own namespace). This
     covers a Gateway that was deleted, not created yet, or created with a
     different class. Compare:

     ```bash
     # Each key is read from the label first, then the annotation.
     kubectl get svc -A -o json | jq -r '.items[]
       | (.metadata.labels // {}) as $l | (.metadata.annotations // {}) as $a
       | ($l["istio.io/use-waypoint"] // $a["istio.io/use-waypoint"]) as $wp
       | select($wp != null and ($wp | ascii_downcase) != "none")
       | ($l["istio.io/use-waypoint-namespace"] // $a["istio.io/use-waypoint-namespace"]
          // .metadata.namespace) as $wpns
       | "\(.metadata.namespace)/\(.metadata.name) -> \($wpns)/\($wp)"'
     kubectl get gateways.gateway.networking.k8s.io -A \
       -o custom-columns=NAMESPACE:.metadata.namespace,NAME:.metadata.name,CLASS:.spec.gatewayClassName
     ```

   - File, native or embedded configuration: a `mesh.waypoint_bindings[]`
     entry with no `gateway_class_name` and a `waypoint_for` other than `none`,
     whose `name` and `namespace` are a ServiceWaypoint's
     `FERRUM_MESH_WAYPOINT_NAME` and namespace.

**Fix each shape.**

- File, native or embedded binding: add `gateway_class_name` with the
  waypoint's class (`istio-waypoint` or `ferrum-waypoint`).
- Kubernetes binding made only from Services: create the waypoint `Gateway`
  (`gatewayClassName: istio-waypoint` or `ferrum-waypoint`) under the name and
  namespace the Services name, point the Services at an existing waypoint
  Gateway, or set `istio.io/use-waypoint: None` on Services that should not use
  a waypoint.
- A policy that should not govern that waypoint: record the waypoint's real
  class with one of the fixes above (a class the policy does not name stops
  matching it), or replace the policy's `GatewayClass` reference with
  `kind: Gateway` references to the waypoints it is meant for (a `Gateway`
  reference must be in the policy's own namespace). Removing the policy or
  changing it to `AUDIT` also clears the refusal, but drops its enforcement on
  every waypoint of that class.

---

## General Recommendations

### Pre-Upgrade Checklist

- [ ] Read the section for your target release above (for example [Upgrading to 1.0.1](#upgrading-to-101)) and the release notes for breaking changes, deprecated fields, and new required fields
- [ ] For database/CP modes upgrading from a 0.x release: plan a
      [fresh-database rebuild](#build-out-database-upgrade-postgresql-mysql-sqlite-mongodb)
      (`GET /backup` → fresh `V001` baseline → `POST /restore`); keep the old
      database for rollback
- [ ] Back up your config file (file mode) or export every namespace with
      `GET /backup` (database/CP modes)
- [ ] Back up your `ferrum.conf` if you use one — new versions may add env vars with different defaults
- [ ] Validate the new version on non-production ports before cutting over

### Version Compatibility

Releases before 1.0.0 carry no compatibility commitment. From 1.0.0 onward, the
[support policy](support_policy.md) defines what each interface promises.

| Component | Upgrade (older data, newer binary) | Downgrade (newer data, older binary) |
|-----------|-------------------|---------------------|
| Database schema, `0.x` releases and `0.x` → 1.0.0 | No — rebuild a fresh DB + `POST /restore` | No — old binary + old DB only |
| Database schema, from 1.0.0 onward | Yes — forward-only migrations ([support policy](support_policy.md#database-schema)) | No — restore the pre-upgrade database |
| Config file and backup documents | `0.x`: no guarantee; update the config shape and validate. From 1.0.0: a document written by a 1.x release loads on every later 1.x release, apart from values refused under [Tighter validation](support_policy.md#tighter-validation), such as those listed in [Upgrading to 1.2.0](#upgrading-to-120) ([support policy](support_policy.md#backup-export-and-file-config-format)) | No guarantee |
| gRPC protocol (CP↔DP) | No — CP and DP must run the same build in every release; any other ConfigSync wire identity (`<crate version>+configsync.r<revision>`) is rejected at Subscribe ([support policy](support_policy.md#control-plane--data-plane-version-skew)) | No — same build required |
| Admin API | `0.x`: no guarantee; changes are visible through the `openapi.yaml` parity gate. From 1.0.0: SemVer and the deprecation notice period ([support policy](support_policy.md#deprecation-notice-period)) | Check release notes |

### Downtime Expectations

| Mode | Upgrade Downtime | With Load Balancer |
|------|-----------------|-------------------|
| Database (single instance) | Brief (cutover to fresh DB) | Near-zero (drain + restart) |
| CP/DP | Zero for API consumers | Zero (rolling DP restart) |
| File (single instance) | Brief (binary restart) | Near-zero (drain + restart) |

### Environment Variable Changes

New Ferrum versions may introduce new `FERRUM_*` environment variables. Review `ferrum.conf` in the release for new defaults.

### Process Logging Buffer Bounds

The process logging writer now defaults to 4,096 admitted records per sink
instead of the former 128,000-line channel and adds a 32 MiB aggregate byte
budget plus a 64 KiB per-record limit. Stdout runtime events and
`stdout_logging` access records share one sink; stderr has an independent sink
with the same bounds. Existing `FERRUM_LOG_BUFFER_CAPACITY=128000` settings are
applied as 65,536, the current maximum, and emit a startup warning rather than
being changed silently.

Admission still reserves the maximum record size before serializing untrusted
data. After serialization succeeds, the reservation shrinks to the actual
record length and remains charged until the worker finishes writing it. Size
`FERRUM_LOG_BUFFER_CAPACITY` and `FERRUM_LOG_BUFFER_BYTES` together: raising the
record limit is ineffective if actual outstanding bytes plus the provisional
maximum-record reservation reach the byte budget first. Monitor the
authenticated log-sink diagnostics and `ferrum_log_sink_*` metrics before and
after rollout for saturation, oversize, writer, flush, and drain failures.

### Logging Metadata Redaction

Transaction metadata is redacted at serialization time before any built-in logger sink writes it, and redaction fails closed: a value is logged only under a reviewed built-in key or a name listed in `FERRUM_LOG_SAFE_METADATA_KEYS`; every other value serializes as `[REDACTED]`. Built-in sensitive substrings such as `authorization`, `cookie`, `password`, `secret`, or `token`, and any operator-specific substrings in `FERRUM_LOG_REDACT_METADATA_KEYS`, always win over the allowlist. The in-memory metadata map is unchanged for plugin logic.
