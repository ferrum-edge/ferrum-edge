# Client IP And Original Scheme Resolution

When Ferrum Edge sits behind load balancers, CDNs, or reverse proxies, the TCP socket address and transport scheme describe the nearest proxy hop rather than necessarily describing the browser-facing request. This guide explains how to configure the gateway to resolve the originating client IP and original HTTP-family scheme accurately and securely.

## Table of Contents

- [How It Works](#how-it-works)
- [Canonical Client Identity](#canonical-client-identity)
- [Original Request Scheme](#original-request-scheme)
- [Configuration](#configuration)
- [Inbound PROXY Protocol On HTTP/HTTPS Listeners](#inbound-proxy-protocol-on-httphttps-listeners)
- [Security Model](#security-model)
- [Deployment Examples](#deployment-examples)
- [How Client IP Is Used](#how-client-ip-is-used)
- [Troubleshooting](#troubleshooting)

## How It Works

The gateway uses a three-step process to resolve the real client IP:

1. **Check authoritative header** (optional): If `FERRUM_REAL_IP_HEADER` is set (e.g., `CF-Connecting-IP`), the gateway checks that header first. This is only trusted when the direct connection comes from a trusted proxy. The header is read as **all of its field-lines**, and exactly one field-line holding exactly one value is accepted. Accepted values are parsed as a single `IpAddr`, or as an `ip:source-port` socket address for headers such as CloudFront's `CloudFront-Viewer-Address`, and normalized before use.

2. **Walk `X-Forwarded-For` right-to-left**: If the configured real-IP header is absent, parse the XFF header into a list of IPs. Every field-line is read as raw bytes and repeated field-lines are one chain in wire order. Starting from the rightmost entry, skip any IP that matches a trusted proxy CIDR. The first non-trusted IP is the real client.

3. **Fall back to socket IP**: If the configured real-IP header is present but empty, duplicated across field-lines, not valid UTF-8, malformed, comma-separated, or sent by an untrusted peer, the TCP socket address is used — and `X-Forwarded-For` is **not** consulted as a fallback, because it is the weaker source the operator chose to override. The socket address is also used when no XFF header is present, all XFF entries are trusted proxies, the first non-trusted entry (walking right-to-left) is unparseable, or no trusted proxies are configured.

### The authoritative header must be overwritten, not appended

`FERRUM_REAL_IP_HEADER` names an **overwrite-only** contract. A proxy that preserves the client's copy of the header and appends its own leaves two field-lines on the wire:

```
X-Real-IP: 203.0.113.50      <- attacker-supplied, preserved by the proxy
X-Real-IP: 198.51.100.23     <- appended by your proxy
```

Ferrum refuses to guess which line is authoritative: when the header is present, any count other than exactly one is rejected in either field order, identical duplicates included, and the request is accounted to the direct socket address (when zero exact field-lines are present on a trusted peer, resolution proceeds to the `X-Forwarded-For` walk). This is a fail-closed guard, not a substitute for correct upstream configuration — configure the hop in front of Ferrum to **overwrite** (nginx `proxy_set_header X-Real-IP $remote_addr;`, or the CDN's own authoritative header, which CDNs overwrite by contract). If you cannot guarantee overwrite behavior, leave `FERRUM_REAL_IP_HEADER` unset and rely on the `X-Forwarded-For` walk, which is append-aware by design.

The same verdict holds on HTTP/1.1, HTTP/2, and HTTP/3, and whether or not request headers have been materialized for plugins.

### Why right-to-left?

A malicious client can prepend arbitrary IPs to the `X-Forwarded-For` header:

```
X-Forwarded-For: 1.1.1.1, <real-client-ip>
                 ^^^^^^^   ^^^^^^^^^^^^^^^^
                 attacker   added by your
                 injected   load balancer
```

Only the **rightmost** entries -- those appended by your own infrastructure -- are trustworthy. Walking right-to-left and skipping known proxies ensures you find the first IP that wasn't added by your own infrastructure.

### A field-line is never discarded whole

HTTP allows a header value to carry `obs-text` -- any byte outside visible ASCII, space, and tab -- and the sender chooses those bytes. Ferrum therefore reads `X-Forwarded-For` as **raw field-line bytes** and evaluates the chain one element at a time. An element that is not a valid address is an invalid hop; it is never a reason to drop the elements next to it, and no field-line is ever accepted or discarded as a unit.

This is what keeps the trust boundary intact behind an **appending** proxy. Most proxies add their address to the line they received rather than writing a new one (nginx `$proxy_add_x_forwarded_for`, Envoy's default `use_remote_address`, and most cloud load balancers; HAProxy `option forwardfor` writes a separate line). The address your infrastructure vouches for therefore shares a field-line with whatever the previous hop sent, and the right-to-left walk must be able to reach it regardless of what precedes it on that line:

```
X-Forwarded-For: <whatever the previous hop sent>, 203.0.113.50
                                                   ^^^^^^^^^^^^
                                                   appended by your proxy
```

Repeated field-lines are read as one chain in wire order, so a proxy that writes its own line and one that appends to an existing line resolve identically. Only the rightmost non-trusted element decides, and when that element is unparseable the walk still fails closed to the socket address.

This behavior is identical on HTTP/1.1, HTTP/2, and HTTP/3.

## Canonical Client Identity

A client is **one security principal regardless of how its address is represented on the wire**. A dual-stack listener (bound to `[::]` or `::`) reports an IPv4 peer as the IPv4-mapped IPv6 form `::ffff:a.b.c.d`, and a trusted proxy can assert the same host in either form through `X-Forwarded-For`, the configured real-IP header, or a PROXY v2 `AF_INET6` address block. Ferrum folds IPv4-mapped IPv6 addresses to their native IPv4 form **once, at the ingress boundary**, before any plugin, policy key, log field, metric label, or GeoIP lookup sees the value.

The fold is applied at every boundary that can supply a client identity:

| Boundary | Notes |
|---|---|
| HTTP/1.1 and HTTP/2 sockets | Applied at accept, before the request context is built |
| HTTP/3 (QUIC) | Applied per connection and refreshed on every observed connection migration, so a migrated client keeps one identity |
| WebSocket handshakes | Inherit the canonical identity of the H1/H2/H3 request that upgraded |
| Trusted `X-Forwarded-For` / real-IP header | The resolved forwarded address is folded before it replaces the socket identity |
| PROXY protocol v1 / v2 | Both the forwarded source and the direct socket peer are folded |
| Plain TCP and TCP+TLS | Applied at accept, before the stream plugin chain runs |
| UDP and DTLS | Applied at session admission, before rate-limit and session keys are built |
| Mesh capture (inbound, egress, UDP) and node-agent restored source IPs | Applied when the captured or restored address becomes the connection identity |

Consequently `192.0.2.10` and `::ffff:192.0.2.10` share one per-IP request/connection/datagram/byte budget, receive one `ip_restriction` and `geo_restriction` decision, produce one consistent-hash load-balancing key, and appear as one value in transaction logs and metric labels.

**True IPv6 semantics are preserved.** Only the `::ffff:0:0/96` mapped range is folded. A genuine IPv6 client keeps its own identity, and so do the deprecated IPv4-*compatible* form (`::a.b.c.d`) and NAT64 translation addresses (`64:ff9b::/96`) — those denote different network identities than the IPv4 address whose bits they embed, and treating them as the same host would let an attacker inherit another client's policy decision.

For GeoIP specifically, the fold is what makes a mapped client's lookup descend the MaxMind database's IPv4 tree. Without it, an IPv4-only database rejects the query and a combined database searches the mapped IPv6 range instead of the IPv4 country record; either outcome falls through to `geo_restriction`'s `on_lookup_failure` policy, whose default is `allow`.

CIDR configuration is unaffected and continues to accept mapped notation: `::ffff:10.0.0.0/104` in `FERRUM_TRUSTED_PROXIES` matches the equivalent IPv4 rule.

## Original Request Scheme

Ferrum also accepts an original browser-facing `http` or `https` scheme from `X-Forwarded-Proto`, but only when the direct peer is in `FERRUM_TRUSTED_PROXIES`:

- A singleton value is an overwrite-only assertion from the direct trusted proxy.
- A comma-separated or multi-field value is a safely appended chain. Ferrum accepts it only when its entry count matches `X-Forwarded-For`, validates the trusted XFF suffix, and selects the scheme aligned with the first untrusted XFF entry. This chooses the browser-facing value rather than the scheme of the hop nearest Ferrum.
- A missing, malformed, unrecognized, or misaligned chain is ignored, preserving the scheme of Ferrum's accepted frontend transport.

For example, `X-Forwarded-For: 203.0.113.50, 172.16.1.1` and `X-Forwarded-Proto: http, https` received from trusted `10.0.0.1` resolve to original scheme `http`: the rightmost `https` describes the CDN-to-LB hop, not the browser request. The accepted original scheme drives authentication URLs, secure-cookie ownership, request-authority default-port normalization, and the canonical `X-Forwarded-Proto` and RFC 7239 `Forwarded` metadata regenerated for backends.

## Configuration

| Environment Variable | Default | Description |
|---|---|---|
| `FERRUM_TRUSTED_PROXIES` | *(empty)* | Comma-separated trusted proxy CIDRs/IPs for client IP and original-scheme resolution |
| `FERRUM_REAL_IP_HEADER` | *(none)* | Optional authoritative header name for client IP |

### `FERRUM_TRUSTED_PROXIES`

A comma-separated list of IP addresses and CIDR ranges that represent your trusted proxy infrastructure. Supports IPv4, IPv6, and IPv4-mapped IPv6 forms (`::ffff:10.0.0.0/104`, which matches the equivalent IPv4 rule).

**The list is parsed strictly.** Every entry must be a valid IP or CIDR, and empty, trailing, or doubled comma segments are rejected:

```bash
FERRUM_TRUSTED_PROXIES="10.0.0.0/8,192.168.0.0/33"   # rejected: /33 is not a valid IPv4 prefix
FERRUM_TRUSTED_PROXIES="10.0.0.0/8,"                 # rejected: trailing comma
FERRUM_TRUSTED_PROXIES=""                            # valid: the secure default
```

A malformed entry fails `ferrum-edge validate` and fails startup **before any listener binds**; a partially parsed trust set is never installed, and a running gateway keeps its last-known-good boundary. Skipping the bad entry would be a silent security change, not a lenient one: the mistyped hop stops being trusted, so every client behind it collapses onto that hop's socket address for `ip_restriction`, GeoIP, bot/client attribution, per-IP rate and concurrency keys, and logs. A deny-only IP policy then stops seeing the abusive client addresses entirely.

```bash
# Private network ranges (common for internal load balancers)
FERRUM_TRUSTED_PROXIES="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"

# Specific proxy IPs
FERRUM_TRUSTED_PROXIES="10.0.1.50,10.0.1.51"

# Mixed IPv4 and IPv6
FERRUM_TRUSTED_PROXIES="10.0.0.0/8,fd00::/8,::1"
```

**When this is empty (default)**, `X-Forwarded-For` and `X-Forwarded-Proto` are ignored. The TCP socket IP and Ferrum's accepted frontend transport remain authoritative. This is the secure default for edge deployments where the gateway faces the internet directly.

### `FERRUM_REAL_IP_HEADER`

Some CDNs and proxies set a single authoritative header containing the real client IP. When configured, this header is checked first; if the header is absent, the gateway falls back to the XFF walk.

```bash
# Cloudflare
FERRUM_REAL_IP_HEADER="CF-Connecting-IP"

# nginx (with realip module)
FERRUM_REAL_IP_HEADER="X-Real-IP"

# AWS CloudFront
FERRUM_REAL_IP_HEADER="CloudFront-Viewer-Address"

# Akamai
FERRUM_REAL_IP_HEADER="True-Client-IP"
```

**Security note**: This header is only trusted when the direct TCP connection comes from a trusted proxy (as defined by `FERRUM_TRUSTED_PROXIES`). If a client connects directly and sends this header, the socket IP is kept rather than falling through to `X-Forwarded-For`.

The effective header name is gateway-owned client-attribution state. Ferrum rejects any `correlation_id.header_name` (including a custom plugin correlation-capability claim) that matches it case-insensitively, preventing correlation processing from replacing the backend-visible attribution header. In CP/DP deployments this is an enforced cluster setting: every DP advertises its effective value during config subscription, and the CP refuses to distribute configuration when the value is missing or differs. Configure the same value (or no value) on every CP and DP.

Values must contain exactly one parseable IP address or one parseable socket address whose host is an IP. Whitespace is trimmed, accepted values are normalized with Rust's `IpAddr` formatter, and any source port is discarded before the value is used in plugin context, rate-limit keys, and logs. For example, `2001:0db8:0000::0001` is stored as `2001:db8::1`, and CloudFront's `198.51.100.10:46532` is stored as `198.51.100.10`.

## Inbound PROXY Protocol On HTTP/HTTPS Listeners

An L4 load balancer (AWS NLB, GCP TCP/SSL proxy, HAProxy in `mode tcp`, MetalLB behind a TCP proxy) forwards the client's TCP stream without terminating it, so it cannot add `X-Forwarded-For` — least of all to TLS it cannot decrypt. It carries the client address in a [PROXY protocol](https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt) v1/v2 header written before the first application byte instead. Ferrum reads that header on the process-global proxy listeners when you opt in per listener:

```bash
FERRUM_FRONTEND_PROXY_PROTOCOL_HTTPS=v2          # off | v1 | v2 | auto
FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP=off           # plaintext listener left unchanged
FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS=10.0.0.0/16   # the NLB's subnets
```

On an enabled listener the header is **required** — there is no optional mode:

| Connection | Result |
|---|---|
| Socket peer outside `FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS` | Dropped at accept, before any byte is read |
| Trusted peer, valid header of an accepted version | Header consumed; its source address becomes the connection's client address |
| Trusted peer, `LOCAL` command or `UNKNOWN` / `AF_UNSPEC` / `AF_UNIX` family (load-balancer health checks) | Header consumed; the load balancer's socket address stays the client address |
| Trusted peer, no header, malformed header, header of the other version (`v1` / `v2` modes), or header not complete within 5 seconds | Closed with no response |

The header is consumed before the TLS ClientHello on the HTTPS listener and before HTTP parsing on the plaintext one; the frontend TLS handshake timeout and the HTTP header-read timeout start only afterwards. Header size is capped by the shared stream-proxy parser (a 107-byte v1 line, a 512-byte v2 address block).

The two windows run back to back per connection, not as one shared deadline: a trusted peer gets up to 5 seconds to finish the PROXY header, and then the full `FERRUM_FRONTEND_TLS_HANDSHAKE_TIMEOUT_SECONDS` (HTTPS) or `FERRUM_HTTP_HEADER_READ_TIMEOUT_SECONDS` (plaintext) window. With the 10-second defaults, one HTTPS connection can therefore stay open for up to 15 seconds before its TLS handshake completes. Only peers in `FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS` get the first window; everyone else is dropped at accept.

### Precedence with `FERRUM_TRUSTED_PROXIES`

The PROXY source address **replaces the socket peer** for the whole connection. Everything that would have used the socket peer uses it instead: the three-step resolution in [How It Works](#how-it-works), the outbound `X-Forwarded-For` hop, per-IP limits, IP plugins, and logs. In particular:

1. `FERRUM_TRUSTED_PROXIES` is evaluated against the **PROXY source**, exactly as if the client had connected directly. An inbound `X-Forwarded-For` / `FERRUM_REAL_IP_HEADER` / `X-Forwarded-Proto` is believed only when that source is itself trusted — for example a CDN whose egress ranges you list in `FERRUM_TRUSTED_PROXIES`, sitting in front of the L4 load balancer.
2. The load balancer's own address is never the forwarding peer. Listing it in `FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS` only authorizes its PROXY header; it does not make any `X-Forwarded-For` believable, and it does not need to be in `FERRUM_TRUSTED_PROXIES`. (For a `LOCAL` health check the load balancer remains the peer, so `FERRUM_TRUSTED_PROXIES` applies to it as usual.)
3. An IPv4-mapped IPv6 source (`::ffff:a.b.c.d`) is folded to native IPv4, like every other [canonical identity](#canonical-client-identity).

```
Client (203.0.113.50) → AWS NLB (10.0.4.17, PROXY v2) → Gateway HTTPS listener
FERRUM_FRONTEND_PROXY_PROTOCOL_HTTPS=v2
FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS=10.0.0.0/16
```

Result: the header names `203.0.113.50`, which becomes the client IP. A client-supplied `X-Forwarded-For: 198.51.100.1` is discarded because `203.0.113.50` is not in `FERRUM_TRUSTED_PROXIES`, and the backend receives `X-Forwarded-For: 203.0.113.50`.

### Scope

- Only the global `FERRUM_PROXY_HTTP_PORT` / `FERRUM_PROXY_HTTPS_PORT` listeners in `database`, `file`, and `dp` modes; enabling it in another mode fails startup. Gateway API listener ports (`listen_port` on HTTP-family proxies) and mesh listeners never read a PROXY header, and the per-proxy `stream_proxy_protocol` field stays stream-only.
- HTTP/1.1 and HTTP/2 over TCP only. HTTP/3 (QUIC) has no standard PROXY carriage; the QUIC listener on the HTTPS port keeps using its UDP socket peer. With `FERRUM_FRONTEND_PROXY_PROTOCOL_HTTPS` and `FERRUM_ENABLE_HTTP3` both enabled, HTTPS responses still advertise `h3` in `Alt-Svc`, so clients that switch to QUIC are identified by the UDP peer — the load balancer's address, unless it preserves the client IP for UDP. Either disable HTTP/3, or make sure the load balancer preserves the client source address on the UDP path (for example an AWS NLB UDP listener with client IP preservation).
- Stream proxies keep their own per-proxy `stream_proxy_protocol` setting, trusted through `FERRUM_TRUSTED_PROXIES` (see [tcp_udp_proxy.md](tcp_udp_proxy.md)).

## Security Model

The client IP resolution follows these security principles:

1. **Secure by default**: With no configuration, XFF headers are ignored entirely. The socket IP is the only source of truth.

2. **Direct connections ignore XFF**: If the TCP connection does NOT come from a trusted proxy CIDR, the `X-Forwarded-For` header is ignored regardless of its contents. This prevents IP spoofing by clients connecting directly.

3. **Right-to-left walk prevents injection**: Even when XFF is trusted, the algorithm walks from right to left, skipping only known proxy IPs. An attacker who prepends fake IPs cannot influence the resolved client IP.

   The walk sees every field-line byte the peer sent. Which bytes a peer puts in the header cannot change whether Ferrum considers that field-line at all, so a sender cannot remove its own hop from the chain.

4. **Authoritative header gated on trust and singular**: The `FERRUM_REAL_IP_HEADER` is only honored when the connection comes from a trusted proxy **and** the request carries exactly one field-line with exactly one value. If the configured header is present but rejected, the socket IP remains the source of truth and `X-Forwarded-For` is not consulted.

5. **Forwarded scheme is correlated or overwritten**: A trusted proxy may overwrite `X-Forwarded-Proto` with one original value. If proxies append values, the scheme list must align with the validated XFF chain; Ferrum rejects malformed or misaligned chains instead of guessing from the nearest hop.

6. **The trust list itself is strict**: `FERRUM_TRUSTED_PROXIES` must parse in full. Invalid configuration fails validation and startup rather than installing a partial trust boundary.

7. **Secondary requests honor the same verdict**: the peer-trust decision is latched once per request at ingress and reused by every outbound boundary, primary and secondary alike. A client-supplied `X-Real-IP` from an untrusted peer is stripped from the primary backend request *and* from the requests `request_mirror` and `load_testing` build, so a shadow target or a synthetic replay can never be told a source address the real backend refused. A trusted peer's assertion still reaches both. The reserved gateway-assertion family (`x-consumer-username`, `x-consumer-custom-id`, `x-geo-country`, `x-path-param-*`) is never accepted from client input at all, on any boundary.

8. **Outbound forwarding consistency**: Ferrum's client-IP resolver reads only `FERRUM_REAL_IP_HEADER` (when configured) and `X-Forwarded-For` — it does not parse RFC 7239 `Forwarded`, and it does not parse `X-Real-IP` unless `FERRUM_REAL_IP_HEADER=X-Real-IP`. Across HTTP/1.1, HTTP/2, HTTP/3, gRPC, WebSocket upgrade, and HBONE dispatch, the gateway never forwards a half-dropped or misleading client chain:
   - Whenever Ferrum resolves the direct peer (`client_ip == peer_ip` — untrusted peer, non-UTF-8 `X-Forwarded-For` field-line dropped during materialization, ASCII malformed boundary, all-trusted chain, or rejected `FERRUM_REAL_IP_HEADER`), Ferrum **replaces** any inbound `X-Forwarded-For` chain with the direct peer alone so outbound `X-Forwarded-For` never preserves malformed or discarded untrusted entries (and contains only trusted hops whenever the ingress peer is trusted). When the direct peer is trusted and `client_ip != peer_ip`, Ferrum checks whether a right-to-left trusted-proxy walk of the materialized chain yields `client_ip`: if it matches, `peer_ip` is appended; otherwise Ferrum seeds `client, peer` (or replaces the chain with `client, peer` if `client` itself is inside `FERRUM_TRUSTED_PROXIES` or the inbound value is blank/not wire-forwardable). A downstream proxy that trusts Ferrum's egress address and shares `FERRUM_TRUSTED_PROXIES` therefore resolves `client_ip` verbatim whenever `client_ip` is outside `FERRUM_TRUSTED_PROXIES`, and sees only trusted hops (failing closed to its own immediate peer, by definition of right-to-left XFF walking) when `client_ip` itself is trusted; a downstream trusting only Ferrum's egress address resolves `peer_ip` verbatim. Enable `FERRUM_ADD_FORWARDED_HEADER=true` when a downstream sharing `FERRUM_TRUSTED_PROXIES` needs the exact trusted-hop `client_ip` verbatim in `for=`.
   - Whenever `FERRUM_REAL_IP_HEADER` is configured, non-exact backend-equivalent spellings (such as underscore aliases) are always stripped at ingress and sealed across primary and secondary (`request_mirror`, `load_testing`) egress. Whenever the peer is untrusted or the configured header is rejected (empty trust list, duplicate lines, non-UTF-8 bytes, comma list, or unparseable value), Ferrum strips the exact header and all backend-equivalent aliases at ingress across passthrough, materialized, and secondary boundaries and seals their absence through final backend egress (preventing plugin reintroduction). Any configured `FERRUM_REAL_IP_HEADER` is stripped from native H1/H2/H3/gRPC request trailers; in translated gRPC-Web request trailer blocks, otherwise permitted configured names are stripped while `X-Real-IP` is rejected during trailer-frame parsing (`ERR_TRAILER_NAME_FORBIDDEN`).
   - The regenerated `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` are stripped in every spelling a CGI-style backend (Rack, WSGI, PHP-FPM) reads as the same variable, ASCII case-insensitive with `_` read as `-`, so a client `X_Forwarded_For` never arrives beside the gateway's value. Every non-exact `X-Real-IP` spelling (`X_Real_IP`, `x-real_ip`) is stripped from every peer, trusted or not: an overwrite-only proxy asserts only the exact name. The same folding applies to request trailers and to `request_mirror` / `load_testing` secondaries.
   - `X-Real-IP` is stripped from untrusted peers on primary and secondary requests, stripped from native request trailers, and rejected (`ERR_TRAILER_NAME_FORBIDDEN`, matching `X-Forwarded-*` and `Forwarded`) in translated gRPC-Web request trailer blocks. From trusted peers, valid UTF-8 `X-Real-IP` passes through when not rejected as `FERRUM_REAL_IP_HEADER`. When `FERRUM_ADD_FORWARDED_HEADER` is enabled, inbound `Forwarded` lines are discarded and replaced with a single gateway-owned `for=<client_ip>` element on every path; when disabled, valid UTF-8 `Forwarded` passes through on H1/H2/native-H3 and H3 WebSocket, and is stripped on H3-to-H1/H2 and H3-to-gRPC bridges. On both `X-Real-IP` and `Forwarded`, if any raw field-line is not valid UTF-8, Ferrum omits the entire header during materialization instead of dropping only the non-UTF-8 line and forwarding surviving UTF-8 siblings.

### Attack Scenarios Handled

| Scenario | Behavior |
|---|---|
| Client connects directly (no proxy), sends fake XFF | XFF ignored; socket IP used |
| Client behind proxy prepends fake IP to XFF | Right-to-left walk returns the real client IP (added by your proxy) |
| Client behind proxy sends fake `CF-Connecting-IP` | Header ignored because the direct connection isn't from a trusted proxy; socket IP used |
| CloudFront sends `CloudFront-Viewer-Address: 198.51.100.10:46532` | Source port is discarded; client IP is `198.51.100.10` |
| Trusted proxy sends empty, malformed, non-UTF-8, or comma-separated real-IP header | Socket IP used; XFF not consulted |
| Proxy preserves the client's real-IP header and appends its own (two field-lines) | Both lines rejected in either order; socket IP used; XFF not consulted |
| Typo in `FERRUM_TRUSTED_PROXIES` (e.g. `/33`, junk, stray comma) | Configuration rejected; `validate` and startup fail before listeners bind |
| All XFF entries are trusted proxy IPs | Falls back to socket IP |
| XFF contains unparseable garbage entries | Walk stops at the first unparseable entry left of the trusted suffix; socket IP used and outbound XFF is replaced with the socket peer alone |
| XFF field-line carries `obs-text` alongside the address the proxy appended | Field-line preserved byte for byte; the appended address is resolved |
| Repeated XFF field-lines, one of them not representable as text | All lines walked as one chain in wire order; only the rightmost hop decides. If a non-UTF-8 line causes fallback to the socket address, outbound `X-Forwarded-For` is replaced with the socket peer alone (never surfacing discarded untrusted entries; enable `FERRUM_ADD_FORWARDED_HEADER=true` if a downstream sharing `FERRUM_TRUSTED_PROXIES` needs the exact upstream trusted-hop address in `for=`) |
| Trusted proxy sends a rejected `FERRUM_REAL_IP_HEADER` (duplicate, non-UTF-8, malformed) alongside `X-Forwarded-For` | Configured real-IP header and backend-equivalent aliases are stripped, gateway falls back to socket IP, and outbound `X-Forwarded-For` is replaced with the socket peer alone |
| Trusted proxy sends `X-Real-IP` or `Forwarded` with a non-UTF-8 sibling line | Entire header is omitted fail-closed rather than forwarding only the UTF-8 sibling line |
| Trusted proxy overwrites XFP with one `http` or `https` value | Value becomes the original request scheme |
| Trusted proxies append aligned XFF `client, proxy` and XFP `http, https` | Original scheme resolves to `http` at the client boundary |
| Appended XFP is malformed or does not align with XFF | Forwarded scheme ignored; accepted frontend transport scheme retained |
| Untrusted client sends `X-Real-IP` on a proxy running `request_mirror` | Stripped from both the primary backend request and the mirrored shadow request |
| `load_testing` trigger holder sends a spoofed `X-Real-IP` | Stripped from the synthetic/fan-out header snapshot, so loopback replays cannot re-assert it through a trusted peer |
| Client sends `X_Forwarded_For`, `X_Forwarded_Host`, `X_Forwarded_Proto` or `X_Real_IP` | Stripped on every peer and every protocol path; only the gateway's regenerated `X-Forwarded-*` reaches the backend, so a backend that folds `_` onto `-` cannot read a client value instead |

## Deployment Examples

### Edge Deployment (No Proxy)

The gateway faces the internet directly. No configuration needed.

```bash
# Socket IP is always the real client IP
# (default behavior)
```

### Behind a Single Load Balancer

```
Client (203.0.113.50) → AWS ALB (10.0.1.100) → Gateway
```

```bash
FERRUM_TRUSTED_PROXIES="10.0.0.0/8"
```

Result: The gateway sees socket IP `10.0.1.100` (trusted), reads XFF `203.0.113.50`, and resolves client IP as `203.0.113.50`.

### Behind Cloudflare + Internal Load Balancer

```
Client (198.51.100.23) → Cloudflare (173.245.49.1) → Internal LB (10.0.0.1) → Gateway
```

```bash
# Cloudflare IP ranges + internal network
FERRUM_TRUSTED_PROXIES="173.245.48.0/20,103.21.244.0/22,103.22.200.0/22,103.31.4.0/22,141.101.64.0/18,108.162.192.0/18,190.93.240.0/20,188.114.96.0/20,197.234.240.0/22,198.41.128.0/17,162.158.0.0/15,104.16.0.0/13,104.24.0.0/14,172.64.0.0/13,131.0.72.0/22,10.0.0.0/8"

# Use Cloudflare's authoritative header for best accuracy
FERRUM_REAL_IP_HEADER="CF-Connecting-IP"
```

Result: Gateway checks `CF-Connecting-IP: 198.51.100.23` (connection is from trusted `10.0.0.1`), resolves client IP as `198.51.100.23`.

### Behind nginx Reverse Proxy

```
Client (192.0.2.10) → nginx (172.16.0.5) → Gateway
```

```bash
FERRUM_TRUSTED_PROXIES="172.16.0.0/12"
FERRUM_REAL_IP_HEADER="X-Real-IP"
```

### Kubernetes with Ingress Controller

```
Client → Cloud LB → Ingress Controller (Pod Network) → Gateway (Pod)
```

```bash
# Trust the pod network and cloud LB ranges
FERRUM_TRUSTED_PROXIES="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
```

### Docker Compose Example

```yaml
services:
  gateway:
    image: docker.io/ferrumedge/ferrum-edge:1.3.0
    environment:
      FERRUM_MODE: file
      FERRUM_FILE_CONFIG_PATH: /config/gateway.yaml
      # Trust the Docker bridge network
      FERRUM_TRUSTED_PROXIES: "172.17.0.0/16,10.0.0.0/8"
      FERRUM_REAL_IP_HEADER: "X-Real-IP"
```

## How Client IP Is Used

The resolved client IP (`ctx.client_ip`) is used throughout the gateway. It is always the [canonical identity](#canonical-client-identity), so every consumer below keys on one value per client host:

| Feature | How IP Is Used |
|---|---|
| **IP Restriction** | `ip_restriction` plugin checks `client_ip` against its allow/deny lists (allow-first or deny-first) |
| **Rate Limiting** | When `limit_by="ip"` (default), rate limit key is `ip:{client_ip}`. `consumer` and `spiffe_identity` modes fall back to this IP key when their identity is absent |
| **Load Balancer Hashing** | `client_ip` used as hash key for consistent upstream selection |
| **Transaction Logging** | `client_ip` included in all log entries and transaction summaries |
| **X-Forwarded-For (outbound)** | Immediate socket peer, or the inbound chain plus the peer when that peer is in `FERRUM_TRUSTED_PROXIES` (see below) |
| **Forwarded (outbound, RFC 7239)** | `for=` carries the resolved client IP when `FERRUM_ADD_FORWARDED_HEADER` is enabled; client-supplied `Forwarded` is discarded so only the gateway-owned element reaches backends |

## Troubleshooting

### Every connection is closed after enabling inbound PROXY protocol

**Cause**: The load balancer's header is rejected. Look for the sampled warning `Closing connection: inbound PROXY protocol is required on this listener but the connection did not start with an accepted PROXY header` and read its `error` field. A common case is a v2 header whose address block exceeds the 512-byte cap (the `V2LengthExceeded` error, logged as `PROXY v2 address block length <N> exceeds safety cap`): large TLVs such as HAProxy `send-proxy-v2-ssl` / `send-proxy-v2-ssl-cn` with a long client-certificate subject push every header past it, so every connection is closed. Other `error` values name a wrong version (`v1` / `v2` mode), a malformed header, or a header that did not arrive within 5 seconds. A warning saying the socket peer is not in `FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS` means the load balancer's own source address is missing from that list.

**Fix**: Configure the load balancer to send a plain PROXY header without the SSL/certificate TLVs (for example HAProxy `send-proxy-v2` instead of `send-proxy-v2-ssl*`), match the version to the configured mode (or use `auto`), and list the load balancer's source addresses in `FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS`.

### Client IP is always the load balancer's IP

**Cause**: `FERRUM_TRUSTED_PROXIES` is not set.

**Fix**: Set it to include your load balancer's IP/CIDR range.

### Client IP is wrong / shows an attacker-injected IP

**Cause**: Your proxy infrastructure IPs are not in the trusted list, so the XFF walk stops at the wrong position.

**Fix**: Ensure ALL proxy hops between the client and the gateway are listed in `FERRUM_TRUSTED_PROXIES`.

### Rate limiting doesn't work correctly behind a proxy

**Cause**: Without trusted proxy configuration, all requests appear to come from the same IP (the proxy), so rate limits apply to the proxy IP rather than individual clients.

**Fix**: Configure `FERRUM_TRUSTED_PROXIES` so each client gets its own rate limit bucket.

### XFF header is not being set on backend requests

The gateway always sets the `X-Forwarded-For` header when proxying to backends. The inbound chain is honored — and the immediate socket peer appended — only when that peer is in `FERRUM_TRUSTED_PROXIES`. An empty trust list (the default) matches nothing, so every peer is untrusted and outbound XFF is the socket peer alone; a client-supplied chain is dropped rather than forwarded. When there is no inbound XFF but trusted-proxy resolution produced a real client IP that differs from the peer (a trusted proxy supplied `FERRUM_REAL_IP_HEADER`), the generated chain is seeded with the resolved client first. The same chain shape is produced on the HTTP/1.1, HTTP/2, and HTTP/3 frontends, and on gRPC and WebSocket dispatch:

| Deployment shape | Inbound XFF | Outbound XFF |
|---|---|---|
| No proxy in front | — | `client-peer` |
| Trusted LB forwarding agreeing XFF | `…, client` | `…, client, lb-peer` |
| Trusted LB fallback (e.g. non-UTF-8 XFF line or rejected `FERRUM_REAL_IP_HEADER`) | inconsistent with peer | `lb-peer` |
| Trusted LB sending only a real-IP header | — | `resolved-client, lb-peer` |
| Untrusted peer (headers ignored) | any | `peer` |

The resolved client IP itself always travels in the RFC 7239 `Forwarded` header (`for=`) when `FERRUM_ADD_FORWARDED_HEADER` is enabled, and in `ctx.client_ip` for plugins, rate limiting, and logging.
