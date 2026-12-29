# Frontend TLS Configuration

This guide explains how to configure TLS (HTTPS) and mutual TLS (mTLS) for client connections to the Ferrum Edge.

## Overview

Ferrum Edge supports three modes of operation for client connections:

1. **HTTP** - Plain text connections (default)
2. **HTTPS** - Encrypted connections with server authentication
3. **mTLS** - Encrypted connections with mutual (server + client) authentication

## Environment Variables

### Server TLS (HTTPS)

Required for HTTPS mode:

```bash
# Server certificate (PEM format)
export FERRUM_FRONTEND_TLS_CERT_PATH="/path/to/server.crt"

# Server private key (PEM format)
export FERRUM_FRONTEND_TLS_KEY_PATH="/path/to/server.key"

# Optional source overrides. These accept a path, file:// URI, or inline PEM.
export FERRUM_FRONTEND_TLS_CERT_SOURCE="file:///path/to/server.crt"
export FERRUM_FRONTEND_TLS_KEY_SOURCE="file:///path/to/server.key"
```

### Client Certificate Verification (mTLS)

Optional for mTLS mode:

```bash
# Client CA bundle for verifying client certificates
export FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH="/path/to/client-ca-bundle.pem"

# Optional source override for the client CA bundle
export FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_SOURCE="file:///path/to/client-ca-bundle.pem"
```

`*_SOURCE` values override their matching `*_PATH` values when both are set. They can be ordinary filesystem paths, `file://` URIs, inline PEM beginning with `-----BEGIN `, provider URIs, Kubernetes Secret URIs such as `k8s://edge/frontend#tls.crt`, ACME-issued records such as `acme://certificates/edge-cert#cert`, or admin-managed URIs such as `managed://certificates/edge-cert#cert` and `managed://ocsp-responses/edge-ocsp#ocsp`. Managed TLS record IDs are globally unique across certificates, CA bundles, CRLs, OCSP responses, and JWKS (not namespaced by collection); typed admin overwrite paths reject cross-kind ID collisions with `409 Conflict`. Frontend/admin server key sources can also use non-extractable RSA PKCS#11 keys when the binary is built with the `pkcs11` Cargo feature. Inline PEM is redacted in debug output. File/external-source-backed frontend/admin cert, key, client-CA, OCSP response, and CRL sources can be live-reloaded when `FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED=true`; inline PEM remains static until config reload.

PKCS#11 key sources use the token for TLS signing without exporting the private key:

```bash
export FERRUM_PKCS11_MODULE_PATH="/usr/lib/softhsm/libsofthsm2.so"
export FERRUM_PKCS11_PIN="token-user-pin"
export FERRUM_FRONTEND_TLS_CERT_SOURCE="file:///etc/ferrum/certs/frontend.crt"
export FERRUM_FRONTEND_TLS_KEY_SOURCE="pkcs11://edge-rsa?pin_env=FERRUM_PKCS11_PIN"
```

Set `FERRUM_PKCS11_MODULE_ALLOWED_PATHS` to a comma-separated list of absolute existing module files or directories before using any URI module override. Unset permits only the operator default `FERRUM_PKCS11_MODULE_PATH` with all module options omitted. Admission and runtime loading enforce canonical paths, including the DP’s own policy for CP-distributed references. Use `?module=/path/to/pkcs11.so` or `?module_env=FERRUM_PKCS11_MODULE_PATH` to override the default module path per source, `?slot=` to pin a slot id, `?label=` to override the URI path selector, and `?id_hex=` to refine selection by key id. PKCS#11 support is currently RSA-only and available for frontend/Admin API server TLS keys plus backend mTLS client keys. See [pkcs11_tls.md](pkcs11_tls.md) for HSM deployment notes and the token-backed smoke test.

### Handshake Timeout

```bash
# Seconds allowed for a client to complete frontend TLS or DTLS negotiation.
# Default: 10. Set to 0 only when an upstream load balancer enforces an
# equivalent pre-handshake deadline.
export FERRUM_FRONTEND_TLS_HANDSHAKE_TIMEOUT_SECONDS=10
```

This timeout applies before HTTP header parsing begins, so it protects HTTPS,
WSS, gRPC-over-TLS, TCP+TLS stream listeners, and UDP+DTLS listeners from slow
or stalled handshakes. After TLS completes, HTTP requests are governed by
`FERRUM_HTTP_HEADER_READ_TIMEOUT_SECONDS`.

### Frontend Before Backend

For TLS/DTLS-terminating client-facing protocols, Ferrum completes frontend
crypto and admission before backend dispatch:

- HTTPS, HTTP/2-over-TLS, WSS, and gRPC-over-TLS complete the frontend TLS
  handshake before HTTP request routing or backend connection selection.
- Normal HTTP/3 completes the QUIC/TLS handshake before request routing.
- TCP+TLS stream proxies complete the frontend TLS handshake, then run
  `on_stream_connect`, before opening the backend TCP or TLS connection.
- UDP+DTLS stream proxies complete the frontend DTLS handshake, then run
  `on_stream_connect`, before creating the backend UDP or DTLS session.

Frontend handshake failures and stream plugin rejections are frontend setup
failures. They close the client side without dialing the backend or recording a
backend circuit-breaker failure.

The deliberate exception is operator-enabled HTTP/3 0-RTT early data
(`FERRUM_TLS_EARLY_DATA_METHODS`), which is disabled by default. When enabled
for HTTP/3 without frontend mTLS, Ferrum sets the QUIC TLS early-data size to
`u32::MAX` (quinn/rustls require `0` or `2^32-1`; a finite TLS byte cap is not
available on QUIC), permits only configured replay-safe methods, and forwards
`Early-Data: 1` so backends can apply their own replay policy. HTTPS/H1/H2
currently keep rustls 0-RTT disabled until per-request early-data state is
available, so the method allowlist does not enable a TCP TLS early-data byte cap
either.

On HTTP/1.1 and HTTP/2 the allowlist gates requests that an upstream proxy or CDN
terminated in 0-RTT and marked with the `Early-Data` field. The presence of the
field decides. RFC 8470 section 5.1 defines one valid value, `1`, and has a
server read several instances, or an invalid one, as that value, so `0`, an
empty value, a joined list, repeated lines and the spelling `early_data` all
count as early data. A request whose method is not listed gets
`425 Too Early`; an admitted one is forwarded with exactly one `Early-Data: 1`.
The upstream must omit the field on requests that did not arrive in early data.

0-RTT and frontend mTLS are mutually exclusive on the HTTP/3 listener. When
`FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH` is set, the H3 listener sets QUIC
rustls `max_early_data_size` to `0` and never takes quinn's 0.5-RTT accept path.
Accepting the connection before the peer's `Certificate` flight would leave
`peer_identity()` unknowable for the connection's lifetime, while accepting
client early data only after the full handshake would lose the replay-state
signal needed by the method gate. `FERRUM_TLS_EARLY_DATA_METHODS` is therefore
inert for HTTP/3 on such a listener (a startup warning says so); ordinary 1-RTT
H3 mTLS keeps working and `mtls_auth` / `spiffe_identity` receive the presented
client certificate.

## Configuration Scenarios

### 1. HTTP Only (Default)

No TLS configuration needed:

```bash
# Gateway starts with:
# - HTTP listener on port 8000 (configurable via FERRUM_PROXY_HTTP_PORT)
# - No HTTPS listener
./ferrum-edge run
```

### 2. HTTPS + HTTP (Dual Listeners)

Enable server TLS:

```bash
export FERRUM_FRONTEND_TLS_CERT_PATH="/etc/ssl/certs/gateway.crt"
export FERRUM_FRONTEND_TLS_KEY_PATH="/etc/ssl/private/gateway.key"

./ferrum-edge run
```

**What happens:**
- **HTTP listener** on port 8000 (configurable)
- **HTTPS listener** on port 8443 (configurable via FERRUM_PROXY_HTTPS_PORT)
- Gateway presents server certificate to HTTPS clients
- Clients verify server certificate using system trust store
- All HTTPS traffic is encrypted
- No client certificate required

### 3. mTLS + HTTP (Dual Listeners with Mutual Auth)

Enable server TLS + client verification:

```bash
export FERRUM_FRONTEND_TLS_CERT_PATH="/etc/ssl/certs/gateway.crt"
export FERRUM_FRONTEND_TLS_KEY_PATH="/etc/ssl/private/gateway.key"
export FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH="/etc/ssl/certs/client-ca-bundle.pem"

./ferrum-edge run
```

**What happens:**
- **HTTP listener** on port 8000 (configurable)
- **HTTPS/mTLS listener** on port 8443 (configurable)
- Gateway presents server certificate to HTTPS clients
- Gateway requires and verifies client certificates on HTTPS port
- Only clients with certificates from trusted CAs can connect to HTTPS port
- HTTP port remains unencrypted (can be blocked by firewall if needed)

### 4. TLS Only (No Plaintext)

```bash
# Disable all plaintext listeners at the gateway level
export FERRUM_PROXY_HTTP_PORT=0      # Disable plaintext proxy
export FERRUM_ADMIN_HTTP_PORT=0      # Disable plaintext admin API

# TLS for proxy traffic
export FERRUM_FRONTEND_TLS_CERT_PATH="/prod/certs/gateway.crt"
export FERRUM_FRONTEND_TLS_KEY_PATH="/prod/certs/gateway.key"
export FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH="/prod/certs/client-ca.pem"

# TLS for admin API
export FERRUM_ADMIN_TLS_CERT_PATH="/prod/certs/admin.crt"
export FERRUM_ADMIN_TLS_KEY_PATH="/prod/certs/admin.key"

./ferrum-edge run
# Proxy: https://localhost:8443 only (mTLS required)
# Admin: https://localhost:9443 only
# No plaintext listeners bound — nothing to firewall
```

> **Tip**: Setting port to `0` prevents the listener from binding at all, which is more secure than relying on a firewall to block the port. The gateway logs `FERRUM_PROXY_HTTP_PORT=0 — plaintext HTTP proxy listener disabled` and `FERRUM_ADMIN_HTTP_PORT=0 — plaintext admin HTTP listener disabled` at startup to confirm.
> The same disable behavior applies to `FERRUM_PROXY_HTTPS_PORT=0` and `FERRUM_ADMIN_HTTPS_PORT=0` in every serving mode (database, file, CP, DP, and mesh) when TLS material is configured. See the `FERRUM_ADMIN_HTTPS_PORT` row in [configuration.md](configuration.md) for the full port-0 contract, including the config-level scope and the file-mode `ServeOptions` pre-bound exception.

### Separate Listeners

HTTP and HTTPS are served on separate listeners (defaults: HTTP `8000`, HTTPS
`8443`, both configurable) rather than one port with protocol detection:

- Each listener handles one protocol, so plaintext clients never hit a TLS
  handshake failure.
- The plaintext port can be disabled (`0`) or firewalled in production.
- Load balancers and clients get a distinct endpoint per protocol.

## Certificate Requirements

### Server Certificate
- Must be in PEM format
- Should include the full certificate chain
- For frontend DTLS, certificates must be leaf-first. Ferrum transmits every
  configured certificate in order in DTLS 1.2 and 1.3 and validates the first
  certificate against the configured ECDSA P-256/P-384 private key.
- Subject Alternative Name (SAN) should contain the gateway hostname. Many TLS clients, including rustls, ignore the common name (CN)
- Private key must be unencrypted (or gateway must have access to decryption key)

### Client CA Bundle
- Must be in PEM format
- Can contain one or multiple CA certificates
- All certificates in the bundle are trusted for client verification
- Bundle admission is atomic: every declared `CERTIFICATE` record must parse
  and be accepted as a trust root, or startup/reload rejects the complete
  candidate and keeps the last-known-good TLS configuration
- Clients must present certificates signed by one of these CAs

### Frontend DTLS Client-Certificate Refusal

When `FERRUM_DTLS_CLIENT_CA_CERT_PATH` / `_SOURCE` is configured, a UDP+DTLS
listener refuses two cases: a client chain the verifier cannot validate, and a
client that completes the handshake without presenting a verified certificate at
all (DTLS permits an empty `Certificate` message in response to a
`CertificateRequest`, so this is a distinct case, not the same one).

The DTLS 1.3 `CertificateRequest` carries no CA-name hints: it omits the
optional `certificate_authorities` extension rather than sending it with an
empty list, which RFC 8446 §4.2.4 forbids and strict clients reject. Omitting
the hints does not broaden trust, because the presented chain is still verified
by the configured client CA verifier.

Both refusals happen **before the server's final flight is committed to the
wire**. Ferrum discards every record the DTLS engine has queued for that session
and only then emits the refusal alert, so under DTLS 1.2 the client never
receives the server `ChangeCipherSpec`+`Finished` and its handshake does not
complete — `openssl s_client -dtls1_2` reports a failed connection rather than an
established session that is dropped a moment later. Under DTLS 1.3 the server's
`Finished` belongs to a flight that necessarily precedes the client's
certificate, so that handshake cannot be made incomplete by the server; there the
alert is what tears the peer down. In both versions the refused session is never
delivered to the proxy, no application data is relayed, and no backend session is
created.

On a Ferrum-generated `MeshNodeWaypoint` DTLS listener the refusal alert leaves
from the same pinned reply source as the rest of the handshake, so a client that
addressed a Service ClusterIP sees it instead of discarding a record sourced from
a node address.

## Admin API TLS Configuration

The Admin API also supports separate HTTP and HTTPS listeners with the same architecture as the proxy listeners.

### Admin API Environment Variables

```bash
# Admin server certificates (for HTTPS)
export FERRUM_ADMIN_TLS_CERT_PATH="/etc/ssl/certs/admin.crt"
export FERRUM_ADMIN_TLS_KEY_PATH="/etc/ssl/private/admin.key"
export FERRUM_ADMIN_TLS_CERT_SOURCE="file:///etc/ssl/certs/admin.crt"
export FERRUM_ADMIN_TLS_KEY_SOURCE="file:///etc/ssl/private/admin.key"

# Admin client CA bundle (for mTLS)
export FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH="/etc/ssl/certs/admin-client-ca.pem"
export FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_SOURCE="file:///etc/ssl/certs/admin-client-ca.pem"

# Admin ports (configurable)
export FERRUM_ADMIN_HTTP_PORT="9000"
export FERRUM_ADMIN_HTTPS_PORT="9443"

# Admin TLS no-verify (testing only)
export FERRUM_ADMIN_TLS_NO_VERIFY="true"

# Backend TLS no-verify (testing only)
export FERRUM_TLS_NO_VERIFY="true"

# JWT verification secret (required in database and CP modes, at least 32 characters)
export FERRUM_ADMIN_JWT_SECRET="change-me-to-a-32-character-admin-secret"
```

### Admin API Configuration Scenarios

The admin listeners follow the proxy scenarios above: with no admin TLS material only
admin HTTP (`9000`) is served; setting `FERRUM_ADMIN_TLS_CERT_PATH` /
`FERRUM_ADMIN_TLS_KEY_PATH` adds admin HTTPS (`9443`); adding
`FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH` requires client certificates on it; and
`FERRUM_ADMIN_HTTP_PORT=0` leaves admin HTTPS as the only admin listener:

```bash
export FERRUM_ADMIN_HTTP_PORT=0  # Disable plaintext admin
export FERRUM_ADMIN_TLS_CERT_PATH="/etc/ssl/certs/admin.crt"
export FERRUM_ADMIN_TLS_KEY_PATH="/etc/ssl/private/admin.key"
export FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH="/etc/ssl/certs/admin-client-ca.pem"
./ferrum-edge run
# Admin HTTPS/mTLS only: https://localhost:9443 (client certs required)
```

### Admin API Security Notes

- **mTLS Support**: The admin HTTPS listener can require and verify client certificates
- **Custom CA Bundle**: Can use internal/private CAs for admin client verification
- **No-Verify Mode**: Available for testing (NEVER use in production)
- **JWT Required for Management Routes**: Management routes require an admin JWT on both the HTTP and HTTPS listeners
- **Tiered Observability**: `/live` and the minimal `/health`, `/status`, and `/overload` tiers are unauthenticated. Detail and `/metrics` need a non-namespace-bounded admin JWT, a matching `FERRUM_METRICS_BEARER_TOKEN`, or a source IP in `FERRUM_METRICS_ALLOWED_CIDRS`; a namespace-bounded JWT gets the tenant tier and is refused (`403`) on `/metrics`. See [Hardening → Observability endpoints](hardening.md#2-observability-endpoints)
- **Operating Modes**: The Admin API is read-write in database and CP modes and read-only in file and DP modes

### No-Verify Mode (Testing Only)

#### **Purpose**
The no-verify mode is designed for development, testing, and isolated environments where certificate verification is not practical. `FERRUM_TLS_NO_VERIFY` disables verification of backend server certificates; `FERRUM_ADMIN_TLS_NO_VERIFY` makes the admin HTTPS listener neither require nor verify client certificates, and cannot be combined with `FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH`. Outside production each remains an explicit opt-in that logs a loud warning. In `mesh` mode under `FERRUM_MESH_PRODUCTION_MODE=true`, both `FERRUM_TLS_NO_VERIFY` and `FERRUM_ADMIN_TLS_NO_VERIFY` are **refused** by the shared `EnvConfig` validation path used by `ferrum-edge validate` and runtime startup (every mesh topology); `file`, `database`, `cp` and `dp` mode do not consult that flag for these switches. FIPS enforce independently refuses them in every mode.

#### **Risks**
- **Security Risk**: Disables ALL certificate verification
- **Man-in-the-Middle**: Vulnerable to certificate spoofing attacks
- **Production Warning**: NEVER use in production environments — mesh production mode and FIPS enforce fail closed rather than warning

#### **Warnings**
The gateway logs warnings at startup when no-verify is enabled, for example:
```
WARNING: FERRUM_ADMIN_TLS_NO_VERIFY=true — the admin listener does not require or verify client certificates. Do not use in production.
WARNING: FERRUM_TLS_NO_VERIFY=true — outbound TLS certificate verification is DISABLED. Do not use in production.
```

## Example Certificate Setup

### Generate Self-Signed Certificates (Testing)

```bash
# Generate CA private key
openssl genrsa -out ca.key 4096

# Generate CA certificate
openssl req -new -x509 -days 365 -key ca.key -out ca.crt -subj "/CN=Test CA"

# Generate server private key
openssl genrsa -out server.key 2048

# Generate server CSR
openssl req -new -key server.key -out server.csr -subj "/CN=localhost"

# Sign server certificate with CA. TLS clients check the hostname against the
# subjectAltName; many, including rustls, ignore the CN.
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > server.ext
openssl x509 -req -days 365 -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -extfile server.ext -out server.crt

# Generate client private key
openssl genrsa -out client.key 2048

# Generate client CSR
openssl req -new -key client.key -out client.csr -subj "/CN=Test Client"

# Sign client certificate with CA
printf 'extendedKeyUsage=clientAuth\n' > client.ext
openssl x509 -req -days 365 -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -extfile client.ext -out client.crt

# Create client CA bundle (same as CA cert for self-signed)
cp ca.crt client-ca-bundle.pem
```

### Configure Gateway

```bash
export FERRUM_FRONTEND_TLS_CERT_PATH="./server.crt"
export FERRUM_FRONTEND_TLS_KEY_PATH="./server.key"
export FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH="./client-ca-bundle.pem"

./ferrum-edge run
```

### Test with Client Certificate

Both requests trust the test CA with `--cacert ca.crt`, so server-certificate
verification succeeds in each and the only difference is the client
certificate. Do not substitute `-k`/`--insecure`: that skips server
verification and no longer tests the TLS setup you configured.

```bash
# With a client certificate: the TLS handshake succeeds and the request
# reaches the gateway
curl --cacert ca.crt --cert client.crt --key client.key https://localhost:8443/api/v1

# Without a client certificate: the server trusts the CA, but the gateway
# refuses the handshake because no client certificate was presented
# (curl reports a TLS alert such as "certificate required", not a
# server-verification error)
curl --cacert ca.crt https://localhost:8443/api/v1
```

## CRL Policy

`FERRUM_TLS_CRL_FILE_PATH` / `_SOURCE` supplies one PEM file that may hold many
`-----BEGIN X509 CRL-----` blocks. One policy governs every verifier that
consumes them — frontend and admin mTLS (HTTP/1.1, HTTP/2, HTTP/3, and TCP+TLS),
frontend DTLS, the mesh operator-CA and SPIFFE peer verifiers, rustls backend
server verification on the proxy data path, active HTTPS and gRPC health-check
probes, the rustls LDAP / TCP / UDP / WebSocket logging sinks, and the shared
plugin HTTP clients (JWKS, OIDC discovery, token introspection, webhooks and
HTTP logging sinks). Across those
surfaces there is no per-surface CRL setting and no way for one of them to run a
weaker posture than another. The surfaces the CRL source does not reach at all
are listed at the end of this section.

### What the verifier enforces

- **Full-chain revocation.** Every certificate in the chain rustls builds is
  checked, excluding the trust anchor itself. Revoking an issuing intermediate
  in a CRL signed by its own issuer stops the certificates that intermediate
  signed; it is not necessary to remove the intermediate's root from the trust
  bundle to make the revocation take effect.
- **Unknown revocation status is accepted.** A chain that no configured CRL is
  authoritative for still verifies. This is deliberate: a configured CRL list is
  the operator's list of issuers to police, not a completeness claim about every
  trusted anchor, and refusing uncovered chains would break every public-CA path
  the moment one private CRL is configured. If you need a chain policed, supply
  a CRL from its issuer.
- **CRL validity windows are enforced at handshake time.** A CRL whose
  `nextUpdate` has passed is an error, not a fallback to "no revocation data".
  A CRL that expires while the gateway is running therefore stops authorizing
  **new** handshakes on every surface it is installed on, without a reload and
  without a restart. Keep the CRL refreshed ahead of its own `nextUpdate`.
- **Every handshake reaches the CRL check.** A resumed TLS session would skip
  the client-certificate verifier, including its `nextUpdate` check, so no
  listener that verifies client certificates resumes sessions. A client admitted
  before a CRL expired therefore cannot keep reconnecting after it
  (issue #6538). See [Session Resumption](#session-resumption).
- **CRL refresh is a restart-blocking dependency.** The same refusal applies at
  **startup**, not only at reload: `FERRUM_TLS_CRL_FILE_PATH` /
  `FERRUM_TLS_CRL_SOURCE` is loaded during startup in every serving mode
  that brings up a governed TLS surface (database, file, cp, dp, mesh, and
  node_agent with an active or explicitly requested admin HTTPS surface) and
  an expired record fails that load, so the process exits instead of
  booting. A `node_agent` whose admin surface is disabled or HTTP-only loads
  no TLS policy or CRL at startup, so an unrelated CRL path does not block
  it; every surface that does load the CRL keeps this refusal. A pod that restarts after
  `nextUpdate` — rolling deploy, node drain, OOM kill — does not come back, and
  a forgotten CRL refresh job is therefore a fleet-wide outage rather than a
  single-pod incident. This is deliberate (see
  [deliberate_decisions.md](deliberate_decisions.md)): booting with an expired CRL would serve without revocation
  enforcement for that issuer, which is fail-open. Refresh the CRL before
  `nextUpdate`, and set `FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED=true` (backend
  surfaces use `FERRUM_BACKEND_TLS_LIVE_RELOAD_ENABLED`, which defaults to
  `true`) so a refreshed copy is adopted without a restart. Frontend live
  reload is **off by default**, so without it the only way to pick up a new CRL
  on frontend surfaces is a restart — which the expired one blocks.
- **A lead-time warning is the advance signal.** Every accepted CRL source
  whose soonest `nextUpdate` falls within `FERRUM_TLS_CRL_EXPIRY_WARNING_DAYS`
  (default `30`, `0` disables) logs a `warn!` naming the redacted source id and
  the remaining days. The same knob covers stapled OCSP responses — one refresh
  loop, one deadline. The recurring signal is the Prometheus gauge
  `ferrum_tls_revocation_expiry_seconds{material_id,kind,source_kind}`, which
  the bundled chart alerts on as `FerrumGatewayRevocationMaterialExpiringSoon`
  (`metrics.alerts.revocationExpiringSeconds`, default 7 days).

### What admission enforces

Every path that loads CRLs — startup, `ferrum-edge validate`, config load, each
live reload, `POST /admin/tls/validate`, and managed CRL create/update — applies
the same temporal check before any candidate is published:

| Candidate | Result |
|-----------|--------|
| `thisUpdate` in the future | refused, "is not yet valid" |
| `thisUpdate` exactly now | admitted |
| `nextUpdate` absent | refused, "omits the required nextUpdate field" |
| `nextUpdate` in the future | admitted |
| `nextUpdate` exactly now, or in the past | refused, "has expired" |
| Not a parseable X.509 CRL | refused |

The boundaries are chosen to match rustls exactly (`now >= nextUpdate` is
expired), so a CRL that admission accepts is always one the handshake path can
still use. A missing `nextUpdate` is refused rather than treated as "never
expires": RFC 5280 §5.1.2.5 requires conforming issuers to emit it, and a record
that declares no expiry cannot have one enforced.

Admission is **atomic** over the whole source. If any record in a multi-CRL file
is malformed or outside its validity window, the entire candidate is refused;
Ferrum never publishes the usable subset, because doing so would silently drop
revocations the operator declared. At startup that is a hard failure. On a live
reload the refusal keeps the complete previous generation — verifier, generation
counter, semantic material, and every established session — in service, and is
counted as a rejected candidate so the refusal is observable rather than silent.

Refusal diagnostics carry the record index and the already-redacted source
display id only. CRL contents, issuer names, revoked serials, validity
timestamps, and secret source URIs are never logged.

### Surfaces CRLs do not reach

CRLs are not applied to the DP gRPC client’s verification of CP server
certificates; that stack does not expose a compatible CRL configuration.
Plugin HTTP egress applies them through a preconfigured rustls verifier (issue
#6621): with `FERRUM_TLS_CRL_FILE_PATH` set and verification on, the shared
plugin clients trust `FERRUM_TLS_CA_BUNDLE_PATH` exclusively or, without it,
the bundled webpki roots (not the OS trust store), refuse revoked chains,
disable session resumption, and follow the backend CRL generation that backend
TLS live reload publishes. A CA bundle or verifier that cannot be built fails
closed with an empty trust store. Whether plugin egress enforces CRLs is
decided at startup: a CRL source first configured later needs a restart. When
the CRL generation changes, the plugin clients are rebuilt on their next use,
so keep-alive connections pooled under the previous generation are retired
rather than reused, like the backend pools backend TLS reload drains (issue
#6651); a request already in flight finishes on its connection. The plugins
that build their own reqwest clients apply the same verifier and retirement
while they verify the server: `spec_expose` (unless its `tls_no_verify` is
set), `api_chargeback_sink` with ClickHouse custom TLS (`clickhouse.tls.*`,
unless `insecure_skip_verify` or `verify_hostname: false`; a configured
`ca_file` and client identity are kept), and `load_testing` loopback traffic
with `gateway_tls: true` and `gateway_tls_no_verify: false`. A `load_testing`
run keeps the client generation it started with. The CP gRPC server does enforce the configured
CRL when verifying DP client certificates, including on live reload.
`kafka_logging` uses librdkafka/OpenSSL and maps the CRL source to `ssl.crl.location` instead.
Skip-verify health probes (`backend_tls_verify_server_cert: false` or
`FERRUM_TLS_NO_VERIFY`) skip CRL enforcement, matching the data-path skip-verify
contract. TCP and UDP probes perform no TLS handshake and are unaffected.

Verified **HTTPS and gRPC health-check probes** share this policy. They snapshot
the same admitted `SharedCrlList` generation backend data-path pools use when
each probe task is spawned. Backend TLS live reload stores a new generation
first, then restarts probes so replacement tasks load that exact snapshot. A
refused candidate keeps the previous generation, verifiers, and probe tasks in
service. See [backend_mtls.md](backend_mtls.md) for the backend-side reload
contract.

## Certificate Reload Behavior

Frontend proxy, Admin API, and frontend DTLS cert/key/client-CA/OCSP/CRL sources can opt in to live reload with `FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED=true`. Sources supplied as paths or `file://` URIs are polled by material byte fingerprint using `FERRUM_FRONTEND_TLS_WATCH_INTERVAL_SECONDS`. Provider URI sources (`vault://`, `aws://`, `azure://`, `gcp://`) are fetched through the matching secret-provider backend and polled with `FERRUM_SECRET_REFRESH_INTERVAL_SECONDS` unless the URI includes `?poll=` (for example, `vault://secret/data/edge#cert?poll=60s`). Kubernetes Secret URI sources (`k8s://namespace/secret#key`) also register a Kubernetes watch on the named Secret and queue an immediate reload when cert-manager or another controller updates it; polling remains the fallback and debounce. A `pkcs11://` frontend/admin key source is tracked by stable selector fingerprint so adjacent cert, client-CA, OCSP, and CRL rotations still reload; changing the HSM key behind the same URI requires a config/source change or restart. Each rebuild re-proves that the token key pairs with the rotated leaf certificate, so a rotation onto a mismatched pair fails the rebuild and the previous known-good `ServerConfig` stays published. Inline PEM remains static until config reload. Provider URI sources require the matching secret-provider Cargo feature and use the same credentials/configuration as the existing `_VAULT`, `_AWS`, `_AZURE`, and `_GCP` env-var suffixes.

Runtime source reads and provider resolutions for every TLS watcher share one
process-wide blocking executor. `FERRUM_TLS_SOURCE_MAX_BLOCKING_CONCURRENCY`
bounds admitted filesystem/provider work, and
`FERRUM_TLS_SOURCE_LOAD_TIMEOUT_SECONDS` bounds admission plus resolution. The
deadline cannot exceed the five-second shutdown cleanup budget. Expiry keeps
the last accepted generation; an unchanged outage increments refresh/failure
counters on every poll but records only its first fixed-class event, a changed
failure class, recovery, and a later regression. Event identities are bounded
digests and never contain source URIs, credentials, or provider payloads.

| Category | Environment Variables |
|----------|---------------------|
| **Frontend proxy live reload** | `FERRUM_FRONTEND_TLS_CERT_PATH` / `_SOURCE`, `FERRUM_FRONTEND_TLS_KEY_PATH` / `_SOURCE`, `FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH` / `_SOURCE`, `FERRUM_FRONTEND_TLS_OCSP_RESPONSE_SOURCE`, `FERRUM_TLS_CRL_FILE_PATH` / `_SOURCE` when any active source is file/provider/Kubernetes/managed-backed |
| **Admin API live reload** | `FERRUM_ADMIN_TLS_CERT_PATH` / `_SOURCE`, `FERRUM_ADMIN_TLS_KEY_PATH` / `_SOURCE`, `FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH` / `_SOURCE`, `FERRUM_ADMIN_TLS_OCSP_RESPONSE_SOURCE`, `FERRUM_TLS_CRL_FILE_PATH` / `_SOURCE` when any active source is file/provider/Kubernetes/managed-backed |
| **Frontend DTLS live reload** | `FERRUM_DTLS_CERT_PATH` / `_SOURCE`, `FERRUM_DTLS_KEY_PATH` / `_SOURCE`, `FERRUM_DTLS_CLIENT_CA_CERT_PATH` / `_SOURCE`, `FERRUM_TLS_CRL_FILE_PATH` / `_SOURCE` when any active source is file/provider/Kubernetes/managed-backed |
| **Backend TLS live reload** | `FERRUM_BACKEND_TLS_CLIENT_CERT_PATH` / `_SOURCE`, `FERRUM_BACKEND_TLS_CLIENT_KEY_PATH` / `_SOURCE`, `FERRUM_TLS_CA_BUNDLE_PATH` / `_SOURCE`, per-proxy/per-upstream backend TLS source fields, and `FERRUM_TLS_CRL_FILE_PATH` / `_SOURCE` |
| **Database TLS live reload** | `FERRUM_DB_TLS_CA_CERT_PATH` / `_SOURCE`, `FERRUM_DB_TLS_CLIENT_CERT_PATH` / `_SOURCE`, and `FERRUM_DB_TLS_CLIENT_KEY_PATH` / `_SOURCE` in database/CP modes when `FERRUM_DB_TLS_LIVE_RELOAD_ENABLED=true` |
| **CP gRPC TLS live reload** | `FERRUM_CP_GRPC_TLS_CERT_PATH` / `_SOURCE`, `FERRUM_CP_GRPC_TLS_KEY_PATH` / `_SOURCE`, and `FERRUM_CP_GRPC_TLS_CLIENT_CA_PATH` / `_SOURCE`, plus `FERRUM_TLS_CRL_FILE_PATH` / `_SOURCE` in CP mode |
| **DP gRPC TLS live reload** | `FERRUM_DP_GRPC_TLS_CA_CERT_PATH` / `_SOURCE`, `FERRUM_DP_GRPC_TLS_CLIENT_CERT_PATH` / `_SOURCE`, and `FERRUM_DP_GRPC_TLS_CLIENT_KEY_PATH` / `_SOURCE` in DP mode |
| **Loaded but static** | Inline frontend/admin/DTLS/backend/database/CP-gRPC/DP-gRPC sources |
| **Gateway SVID rotation** | `FERRUM_GATEWAY_SVID_*_PATH` / `_SOURCE`: file-backed sources are re-read once per second, provider URIs are re-fetched on `FERRUM_SECRET_REFRESH_INTERVAL_SECONDS` or the source's `?poll=`, and inline PEM stays static until config reload |

All TLS sources are validated at startup and config load time when their owning runtime is built. Certificate and CA bundles are atomic: Ferrum rejects the complete candidate if any declared `CERTIFICATE` record is malformed or any CA record cannot be admitted as a trust root; it never installs a usable subset. CRL sources are atomic on the same terms and are additionally checked against their own declared validity window — see [CRL Policy](#crl-policy). If any configured certificate, key, CA bundle, OCSP response, or CRL source is missing, unreadable, expired, not-yet-valid, mismatched, or contains invalid PEM data where PEM is expected, the gateway refuses to start or rejects the config reload. OCSP response sources must resolve to a DER response that passes the certificate-bound validation described in [Stapled OCSP Responses](#stapled-ocsp-responses). There is no silent fallback to unauthenticated or unencrypted connections. Client cert and key sources must always be configured as a pair.

Certificate/key PEM parsing is capped at 4 MiB per source and certificate
bundles at 4096 records. A configured client-CA is still fully admitted when a
testing-only no-verify mode disables use of its verifier. DTLS server identity
sources accept a complete leaf-first certificate chain. Ferrum admits every
declared record atomically, verifies the leaf against the configured private
key, and transmits the complete chain; it never publishes only a usable prefix.

The frontend/admin live-reload poller atomically swaps a validated `rustls::ServerConfig` for new handshakes. The frontend DTLS poller validates cert/key/optional client-CA/CRL inputs as one immutable generation, publishes that generation into shared reconcile state, and live-swaps it into every active DTLS server without rebinding the UDP socket. Stream-listener reconciliation resolves and fingerprints all TLS source material before it takes the listener-state lock; it compares and swaps only prepared keys/configs while locked and never awaits with that guard held. Cert/key-only rotation and additive client-trust changes leave established TLS/DTLS sessions on the config they negotiated with; an accepted client-trust narrowing retires the affected scope's client-certificate-authenticated sessions as described below. Subsequent sessions use the accepted generation. A failed or timed-out candidate keeps the complete previous generation in service on every listener and logs a warning without exposing PEM contents, secret URIs, or private material. The failed candidate is not treated as applied: the watcher retries it on every later poll, so a transient failure (a source deadline, a provider blip, a rotated-in certificate whose `notBefore` is still a few minutes ahead) is picked up without another source change. The `tls::events` record and the warning are emitted once per distinct failing candidate; `ferrum_tls_source_refresh_total{outcome="rebuild_error"}` counts every attempt. Disabling `FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED` preserves static-until-restart behavior for all of these surfaces.

For backend HTTP-family TLS, keep `FERRUM_BACKEND_TLS_LIVE_RELOAD_ENABLED=true` to pick up in-place cert/key/CA/CRL source changes and to watch backend TLS sources added by later config reloads. Database TLS can opt in with `FERRUM_DB_TLS_LIVE_RELOAD_ENABLED=true` in database and CP modes. CP gRPC TLS swaps the server TLS slot for new handshakes when watched source bytes change. Every candidate reloads the configured CRL source; malformed, expired, or unavailable CRL material rejects the candidate and retains the last accepted slot. Existing CP gRPC streams are not retired by this reload; DP gRPC TLS reconnects the CP stream with fresh client-side TLS material.

### Stapled OCSP Responses

`FERRUM_FRONTEND_TLS_OCSP_RESPONSE_SOURCE` and
`FERRUM_ADMIN_TLS_OCSP_RESPONSE_SOURCE` supply DER bytes that Ferrum staples to
the served certificate. Those bytes are **validated against the certificate they
will be stapled to** before they are attached — for file, `file://`, inline,
provider URI, Kubernetes Secret, and `managed://` sources alike, and for both
the single-certificate frontend and the Gateway API multi-certificate frontend.
For the single-certificate frontend an invalid response fails the whole TLS
load: the gateway refuses to start, or the reload is rejected and the previous
known-good `ServerConfig` keeps serving. Gateway API certificates delivered by
the control plane are different: a response that cannot be read or does not
belong to the one served certificate leaves it served without a staple, and
one reporting it revoked withdraws its listener (see "Stapled OCSP with Gateway
certificates" below). Either way Ferrum never staples a response it could not
validate and never serves a partially applied generation.

A response is admitted only when all of the following hold.

| Check | Rejected when |
|---|---|
| Size | The DER exceeds 64 KiB. The bound is enforced before parsing. |
| Envelope | `responseStatus` is not `successful(0)`, or `responseType` is not `id-pkix-ocsp-basic`. |
| Encoding | The response violates the strict DER grammar in [OCSP encoding rules](#ocsp-encoding-rules), including more than 64 `SingleResponse` entries. |
| Extensions | An `Extensions` container is not a non-empty `SEQUENCE` of at most 32 well-formed `Extension`s (DER omits `critical` when `FALSE`), it repeats one extension OID (X.509 forbids a duplicate extension type, and Ferrum ignores supported non-critical extensions), or it carries a **critical** extension. Ferrum implements no OCSP response extension, so RFC 6960 §4.4 does not let it ignore a critical one; non-critical extensions are ignored after that strict parse. |
| Certificate binding | No `SingleResponse` `CertID` matches the served leaf's serial number together with the `issuerNameHash` and `issuerKeyHash` of the configured issuer, recomputed under the `CertID` hash algorithm (SHA-1, SHA-256, SHA-384, or SHA-512); a serial-matching entry uses an unsupported hash algorithm (the whole response fails closed even when another entry would match); or **more than one** entry matches, including duplicates that use different supported hash algorithms, because the status a strict client would select is then ambiguous. |
| Issuer availability | No certificate in the served chain is proven to have signed the leaf. A matching subject name is not enough: same-name candidates are scanned until one verifies the leaf's signature, and a self-issued leaf is accepted as its own issuer only when it is genuinely self-signed. |
| Carried certificates | The optional `certs` field carries more than 16 certificates or an entry that is not one complete, parseable X.509 `Certificate`. A malformed entry is refused even when it is unused — that is, even when the issuing CA signed the response directly or another carried certificate would authorize it. |
| Responder authorization | The signature does not verify against the issuing CA, and no certificate carried in the response is simultaneously named by the `ResponderID`, issued by that CA, currently valid, marked specifically with the `id-kp-OCSPSigning` extended key usage (`anyExtendedKeyUsage` does not substitute), permitted to sign by any `KeyUsage` it carries (an absent `KeyUsage` is accepted; a present one must include `digitalSignature`), and able to verify the signature. |
| Signature | `tbsResponseData` does not verify under the authorized responder's public key. |
| Validity window | `nextUpdate` is absent, `nextUpdate` is not after `thisUpdate`, `thisUpdate` is in the future, or `nextUpdate` is in the past. |
| Status | `certStatus` is `revoked` or `unknown`. |

**Clock-skew policy.** The two time bounds are widened by a fixed **5 minutes**
in the permissive direction, so the accepted window is
`thisUpdate - 5m <= now <= nextUpdate + 5m`. The allowance is not configurable:
it exists to absorb ordinary NTP drift between the responder and the gateway,
not to extend the life of a stale staple.

**`nextUpdate` is required.** RFC 6960 §2.4 makes an absent `nextUpdate` mean
"newer information is available at all times", which a cached, re-served staple
cannot satisfy, so such a response has no usable validity window and is refused.

**Revoked and unknown fail closed.** Ferrum refuses to serve them rather than
stapling them. A client that honours the staple would refuse the connection
anyway, and a reload must not be able to publish that state silently.

**Admin-managed records.** `POST`/`PUT /admin/tls/ocsp-responses` stores a
record before any certificate context exists, so it performs the
certificate-independent half only: the size bound, a successful
`id-pkix-ocsp-basic` envelope, and a well-formed `BasicOCSPResponse`. Storing a
record is therefore not a promise it can be served. The certificate-bound half
above runs when a frontend TLS configuration referencing
`managed://ocsp-responses/<id>#ocsp` is built, and a mismatch is refused there.

**Multi-certificate frontends.** A stapled response is bound to one
certificate, so a Gateway data plane staples it only when it serves exactly one
certificate; with several it is stapled to none and a warning is logged.

**Serving.** An accepted response is attached to the `CertifiedKey` the
listener serves, so a client receives it in the certificate message. The
single-certificate frontend and the single-entry SNI frontend share one
`rustls::ServerConfig` for HTTP/1.1 and HTTP/2, and the HTTP/3 listener rebuilds
a TLS 1.3-only config around **the same certificate resolver** rather than
reloading the material, so all three protocols serve the same validated bytes.
An `admin` HTTPS listener behaves identically.

**FIPS mode.** With `FERRUM_FIPS_MODE=enforce`, admission is narrower: the
`BasicOCSPResponse` signature, the served leaf's own signature, and every
certificate carried in `certs` must use `sha256/384/512WithRSAEncryption`,
`rsassa-pss` with SHA-256/384/512, `ecdsa-with-SHA256`, or `ecdsa-with-SHA384`
— `sha1WithRSAEncryption` and Ed25519 are refused — and every carried responder
certificate plus the issuer selected from the served chain must carry an
approved key (RSA 2048–8192, or ECDSA over P-256/P-384/P-521). The refusal is at
the response grammar, so a non-approved response cannot be stored through the
admin API either. `CertID` and `ResponderID` **key identifier** digests are
unaffected: RFC 6960 defines them over public issuer/responder material as a
selection key, and SHA-1 remains admitted there. See
[`docs/fips.md`](fips.md). Outside enforcement nothing changes, so ordinary
deployments keep interoperating with responders that still sign with SHA-1.

**Certificate binding is checked when the material is loaded, not per
handshake; freshness is re-checked hourly.** The full validity window above is
evaluated while the `ServerConfig` candidate is being built — at startup, at
config reload, and when a watched OCSP source's bytes change. In addition, a
background task re-evaluates the accepted `nextUpdate` of every served staple
**once an hour**, and retires a staple that has reached it.

The re-check interval is a fixed constant, not an environment variable. It is
not a policy choice — it is a bound on how long an expired staple could keep
being served — and an hour is far inside the shortest window any responder
issues, so a knob there would only be a way to disable the protection.

**Dropping is the safe state, not a fallback.** Serving a response past its
`nextUpdate` is strictly worse than serving none: a client that enforces staple
validity — a browser with OCSP checking on, or a peer honouring a must-staple
certificate — aborts the handshake outright on an expired response, whereas an
absent staple falls back to that client's own revocation behaviour. The
retirement is applied to the certificate resolver the listener already serves,
so it takes effect on the next handshake for HTTP/1.1, HTTP/2, HTTP/3 and
TCP+TLS at once, **whether or not `FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED` is
set**, and without rebuilding or re-reading anything. An `admin` HTTPS listener
behaves identically. The drop is logged as a `warn!` naming the redacted source,
and the TLS inventory entry for that source reports the retirement instead of
its stale `nextUpdate`, so the
`ferrum_tls_revocation_expiry_seconds{kind="ocsp"}` row for it stops being
exported rather than counting further and further negative for material nothing
staples.

The process tracks at most **64 live resolver generations**. Dead generations
are pruned first. If registration still reaches the bound, Ferrum retires the
oldest tracked resolver's staple immediately, logs a capacity warning, and
then removes that tracking entry. A pinned old configuration therefore serves
no untracked staple, even before its original deadline. This can make a
must-staple certificate unusable on that resolver until a fresh configuration
is adopted. Retirement and registration are serialized; an older generation
cannot overwrite the inventory state of a newer accepted generation from the
same source. Source-level retirement history is also bounded to 64 entries.

**Every certificate source is enrolled, including the Gateway-API frontend.**
The operator-configured single-certificate listener and the Gateway-API
multi-certificate frontend accept a staple through one shared code path that
validates it against the chain that will serve it, logs the acceptance, fires
the lead-time warning, and enrols it in the hourly re-check — a certificate
source cannot admit a staple without also arming its retirement. For the
SNI-selecting Gateway resolver the retirement republishes the whole name index
without the staple in a single atomic store, so every name the certificate is
reachable under — its declared listener hostname, its certificate SAN aliases,
and the fallback slot — stops offering the expired response on the same
handshake.

**Refresh is still the operator's job.** Ferrum has **no OCSP responder
client**: nothing inside the gateway fetches a fresh response, so re-attaching
one is the operator's own fetch loop plus live reload. Refresh the OCSP source
before `nextUpdate` elapses: with
`FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED=true` a file or provider source is
re-read and re-validated as soon as its bytes change — including after a drop,
which the ordinary reload path repairs by building a new resolver carrying the
new response — and rewriting the source with a stale or otherwise invalid
response is rejected while the previous known-good material keeps serving.
Without live reload the only way to adopt a refreshed staple is a restart — and
a restart after `nextUpdate` is refused by the same admission check, exactly as
for CRLs above. A must-staple certificate has no working posture between the
drop and one of those two events; the drop does not create that gap, it only
stops hiding it behind a handshake failure the client blames on the response.

A staple inside `FERRUM_TLS_CRL_EXPIRY_WARNING_DAYS` of its `nextUpdate` logs a
`warn!` at load, re-logs it on **every hourly re-check** while it stays inside
the window — so the signal is not load-time only — and is exported as
`ferrum_tls_revocation_expiry_seconds{kind="ocsp"}` on the authenticated
`/metrics` surface.

**Diagnostics.** Rejections name the redacted source identifier and the
structural reason. They never contain certificate bytes, response bytes, private
material, or a secret source reference.

#### OCSP encoding rules

A response is refused at the encoding check when any of the following holds:

- The `BasicOCSPResponse`, `ResponseData`, `SingleResponse`, or `CertID` is malformed, carries trailing bytes, or uses non-minimal DER length octets at an OCSP grammar boundary.
- `ResponseData.version` explicitly encodes the DEFAULT `v1` (DER omits a `DEFAULT` value) or declares any other version.
- It contains no `SingleResponse`, or more than 64 `SingleResponse` entries.
- `ResponseData` and `SingleResponse` are not consumed to their last byte, or a `GeneralizedTime` (including `producedAt` and `revocationTime`) does not use DER's exact `YYYYMMDDHHMMSSZ` form or fails to decode; timezone-less, explicit-offset, and fractional-second forms are refused.
- `nextUpdate [0]` or `singleExtensions [1]` appears more than once or out of that order, `responseExtensions [1]` appears more than once or before `responses`, or any unknown, duplicate, misordered, or trailing element is present.
- The `certStatus` CHOICE is malformed as an encoding, not just a tag: `good [0]` and `unknown [2]` must be primitive and empty, and `revoked [1]` must be a well-formed `RevokedInfo`.
- A field boundary has the wrong ASN.1 class or primitive/constructed form as well as tag number, so a context-specific element reusing a universal tag number, a primitive `SEQUENCE`, or a constructed `OCTET STRING` is refused rather than decoded as the field it imitates.
- A primitive value breaks its type-specific DER rule: OBJECT IDENTIFIER values (including ignored extension OIDs) must be a complete canonical encoding (nonempty, terminated base-128, no redundant leading `0x80` group); INTEGER and ENUMERATED values must be nonempty and minimal (one sign-protection `0x00` only when the next byte has its high bit set); a CertID serial must be nonnegative; `successful(0)` is the single content octet `0x00`; the signature BIT STRING must be octet-aligned (`unused_bits == 0`) and nonempty.
- `AlgorithmIdentifier` parameters break their field- and algorithm-specific profile:
  - `CertID.hashAlgorithm` accepts absent or canonical NULL for digest identifiers (the two encodings RFC 4055 / RFC 5754 require receivers to handle), including unknown hash OIDs at the certificate-independent admin boundary — full certificate-bound validation still refuses an unsupported hash.
  - `BasicOCSPResponse.signatureAlgorithm` applies the verifier-supported family instead of that digest rule: `ecdsa-with-SHA256` / `ecdsa-with-SHA384` and Ed25519 require absent parameters (RFC 5758 / RFC 8410), so a NULL that `x509_parser::verify_signature` would ignore is refused; RSA PKCS#1 (`sha*WithRSAEncryption`) requires the canonical NULL RFC 3279 and RFC 5754 specify when generating, so this strict-stapling policy rejects an omitted NULL that some receivers still accept; `rsassa-pss` requires present parameters parseable on the verification path (SHA-256/384/512, MGF1 with the same hash, saltLength equal to the hash output length, trailerField omitted, no trailing fields).
  - An unknown signature OID is refused at this grammar so it cannot be stored or served.

This is not a complete RFC 4055 strictness claim.

### Client-Trust Generations and Established-Transport Retirement

Live-reloading a CRL or a client-CA bundle rebuilds the verifier used for **new**
handshakes. That alone does not reach a connection that is already established:
without the mechanism described here, the holder of a pre-reload TLS connection
could keep opening new HTTP/2 and HTTP/3 request streams and new HTTP/1.1
keep-alive requests, and keep an active WebSocket, TCP+TLS, or UDP+DTLS session
running, under the trust decision the operator had just withdrawn.

Under `FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED=true`, Ferrum attaches a
**client-trust generation** to every established transport that authenticated
with a client certificate, and retires those transports when authority is
withdrawn.

**This is not certificate expiry.** A certificate reaching its own `notAfter` is
a different control with a different lifecycle. This section is about an operator
explicitly revoking a certificate or removing an issuing CA.

#### Trust domains

A generation is scoped to a listener family, never process-global, so one
listener's rotation cannot tear down another's sessions:

| Scope | Listeners | Material |
|-------|-----------|----------|
| `proxy_frontend` | Proxy HTTPS / HTTP-2 **and** TCP+TLS stream listeners | `FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH` + `FERRUM_TLS_CRL_FILE_PATH` |
| `proxy_h3` | The QUIC / HTTP-3 listener | the same operator material, published separately (see below) |
| `admin_https` | The Admin API HTTPS listener | `FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH` + `FERRUM_TLS_CRL_FILE_PATH` |
| `frontend_dtls` | Operator-owned UDP + DTLS listeners only | `FERRUM_DTLS_CLIENT_CA_CERT_PATH` + `FERRUM_TLS_CRL_FILE_PATH` |

Ferrum-generated mesh `NodeWaypoint` DTLS listeners deliberately join **no**
trust scope. Their identity and client-CA policy are published by the mesh
slice, not by the `FERRUM_DTLS_*` generation, and the live-swap path already
skips them for the same reason. An operator CRL or client-CA edit therefore
retires operator DTLS sessions only; it never tears down mesh datapath
sessions or counts them under `scope="frontend_dtls"`.

HTTP/3 keeps its own generation even though it serves the same material: the
QUIC endpoint applies a reload asynchronously (`Endpoint::set_server_config`
after the revision watch fires), so only the HTTP/3 listener can publish a
generation that is not already ahead of the verifier QUIC is handshaking with.

Because it applies reloads out of band, the HTTP/3 listener adopts **one whole
accepted candidate**: the reload pipeline publishes the `rustls::ServerConfig`,
the client-certificate verifier compiled into it, and the semantic identity of
exactly the client-CA bytes and CRLs behind that verifier as a single value, and
the listener installs and publishes both halves of it. The generation HTTP/3
reports therefore always describes the anchors and revocations its endpoint is
actually enforcing: an accepted CRL addition both retires the established HTTP/3
connections *and* is present in the verifier a reconnecting client meets. The
startup baseline works the same way — it is the identity of the load whose
config the endpoint was built with, not of a later re-read of the same sources.

In DP mode the control plane owns the active **server certificate** when it has
delivered Gateway TLS material, and the operator still owns **client trust**
(the client-CA bundle and CRL). An accepted operator CRL or client-CA reload
never substitutes the operator server certificate into the H1/H2/TCP slot while
that CP material is present. CP-delivered H1/H2/TCP (and TCP+TLS stream) configs
keep the CP server certificate and bind `ClientTrustScope::ProxyFrontend`'s live
handshake verifier ([`src/tls/client_trust.rs`](../src/tls/client_trust.rs)), so
a new connection after the accepted reload uses only the new operator verifier —
including an additive CA overlap or a CRL unrevocation. That verifier's
CertificateRequest carries no CA-name hints; empty hints do not broaden trust,
because the presented chain is verified only by the published fail-closed
operator verifier. HTTP/3 installs the same accepted verifier paired with the
live CP server config through its asynchronous endpoint apply. A refused
operator candidate never replaces the live verifier, so every family keeps its
last-good verifier, config, generation, and sessions. Clearing CP material
restores the latest accepted operator candidate, not a startup snapshot. This
does not add CP-delivered client-CA support.

A data plane may have **no operator server certificate at all**: with
`FERRUM_PROXY_HTTPS_PORT` enabled and no `FERRUM_FRONTEND_TLS_CERT_PATH` /
`FERRUM_FRONTEND_TLS_KEY_PATH`, the listener starts with an empty TLS slot and
CP-delivered Gateway material is the only server certificate it will ever serve.
Client trust is still operator-owned on that shape, so
`FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH` (plus `FERRUM_TLS_CRL_FILE_PATH`) is
loaded once at startup, arms `proxy_frontend` before the first accept, and is
live-reloaded under `FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED=true` exactly as it
is on an operator-certificate data plane. The verifier and the published
identity come from that one load, so what the listener enforces and what it
reports can never describe different material. An accepted client-CA or CRL
change installs the live verifier CP-delivered H1/H2 and TCP+TLS configs consult
on new handshakes, advances the generation that retires established
client-certificate transports, and re-pairs the live CP server config with the
new trust for HTTP/3 — all under one publication that a concurrent CP update
cannot interleave with. No operator server certificate is ever synthesized: the
server half of every published candidate is the CP's, and when CP withdraws its
material a node with no operator certificate clears the listener slot and
disables HTTP/3 rather than inventing one. The scope stays unarmed when no
client-CA source is configured (nothing on that listener can hold a withdrawable
credential, and an unrelated CRL must not make it fail or export protection
metrics) and when every configured client-trust source is inline material that
can never change. A configured-but-unloadable client-CA bundle fails startup
closed rather than serving CP material under an unknown trust baseline;
`ferrum-edge validate` exercises the same trust-only load as `run`. After the
watcher establishes its first source fingerprint, it reconciles once before
normal polling so a rotation between the accepted startup load and watcher
registration cannot be mistaken for already-applied material. A refused reload
keeps the complete last-good verifier, identity, generation, paired config, and
sessions.

The `frontend_dtls` scope reads its declared client-CA source **once** through
the shared `CertSource` abstraction, and derives both the DTLS trust anchors and
the published identity from those exact bytes. A `file://` path, inline PEM, or
a provider URI therefore all work for `FERRUM_DTLS_CLIENT_CA_CERT_PATH` /
`FERRUM_DTLS_CLIENT_CA_CERT_SOURCE`, the shared
`FERRUM_TLS_MAX_MATERIAL_SIZE_BYTES` ceiling applies, and diagnostics carry only
the redacted source label — never the configured value, which for an inline
source is itself certificate material.

Mesh inbound mTLS is deliberately **out of scope**. Its verifier is owned by
PeerAuthentication / SPIFFE trust-bundle reload, which is a separate trust plane
with its own rotation contract.

#### When a scope is armed

A scope is armed **only when the exact accepted candidate that listener family
installed actually performs verified client-certificate authentication**.
Concretely, `proxy_frontend` and `proxy_h3` arm only when
`FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH` is set (there is no frontend
no-verify switch; without that client-CA source the listener does not request
a client certificate). `admin_https` arms only with
`FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH` set and admin no-verify
(`FERRUM_ADMIN_TLS_NO_VERIFY`) off, and `frontend_dtls` only with
`FERRUM_DTLS_CLIENT_CA_CERT_PATH` set.

A listener that does no client-certificate authentication can never hold a
credential an operator could withdraw. It therefore:

- publishes no baseline and exports **none** of the series below, rather than
  reporting a protection with nothing to protect;
- tracks nothing per connection;
- keeps its existing kTLS and HTTP/3 0-RTT eligibility exactly as it is without
  live reload — arming is what declines the TCP+TLS kTLS handoff, and an unarmed
  listener never does.

The one rustls-level change this control makes to a `ServerConfig` — the live
handshake verifier wrapper, whose CertificateRequest CA-name hints are
deliberately empty — is likewise applied **only where a client-trust generation
can actually be published**: an mTLS listener built without
`FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED` keeps its `certificate_authorities`
hints. The one exception is HTTP/3 under a data plane, whose reload channel is
CP-delivered rather than operator-file-driven: there the QUIC listener binds the
wrapper whenever it has a reload channel at all, which is the same condition
under which it arms `proxy_h3`. A withdrawal also relies on every new connection
reaching the verifier, which holds because no mTLS listener resumes sessions,
with or without live reload (see [Session Resumption](#session-resumption)).

Certificate/key-only live reload is unaffected on such a listener: it rotates
normally, simply without a trust generation. A listener's authentication mode is
fixed configuration and is not something live reload may change, so a reload
candidate that would drop client-certificate authentication on an armed surface
is refused outright and the complete last-good generation, verifier, and
sessions are retained.

#### What advances a generation, and what retires a connection

A candidate is summarized into a *semantic* identity — the set of client-CA
trust anchors, and the set of `(signer-key, serial)` revocations across every
CRL — rather than a byte hash of the source material. Each revoked serial is
scoped by a stable identity of the **CRL signing key**, not the issuer
distinguished name: two CA keys can share a subject DN and a leaf serial, and
hashing issuer DN with that serial would let a revocation under the second key
collide with the first and suppress `CrlChanged`. The signer is the uniquely
verified SubjectPublicKeyInfo from the accepted client-CA bundle (signature
verified; matching a DN is not enough; identical SPKIs are deduplicated). When
the signer is not in the accepted bundle, issuer DN and Authority Key
Identifier cannot prove its key identity: distinct keys can deliberately reuse
both. Ferrum therefore conservatively includes the complete signed CRL in that
issuer identity. A CRL without AKI can be summarized this way, including a CRL
in the global list whose signer belongs only to a backend trust domain. A
present malformed or duplicate AKI remains invalid. A reissue from such an
outside-bundle signer retires established sessions; this availability cost
prevents colliding issuer metadata from suppressing a new revocation. A CRL
whose issuer cannot be identified conservatively is refused and the last-good
generation is retained. For signers whose SPKI is verified from the bundle, a
routine reissue with a fresh `thisUpdate` / `nextUpdate` / `crlNumber` and an
unchanged revocation set remains unchanged and does not churn sessions.

| Change | Generation | Established sessions |
|--------|-----------|----------------------|
| Server cert/key rotation only | unchanged | untouched |
| CRL re-issued, same revocation set, signer SPKI verified from bundle | unchanged | untouched |
| CRL re-issued, signer outside bundle | advances, fence moves | retired conservatively |
| CA **added** to the bundle (additive overlap rotation) | advances | untouched |
| Revocation **removed** from a CRL | advances | untouched |
| CA **removed** from the bundle | advances, fence moves | retired |
| Revocation **added** by a CRL | advances, fence moves | retired |
| Malformed / truncated / unreadable candidate | unchanged | untouched |

A refused candidate keeps the previous verifier, the previous generation, the
previous semantic material, and every live session, and is counted as a rejected
candidate so the refusal is observable rather than silent.

##### Revoking an intermediate CA stops the leaves it issued

Revocation is checked on **every non-trust-anchor certificate in the built
chain**, not only on the leaf a client presents. Revoking an intermediate CA in
a CRL its issuer signed therefore retires the scope's established
client-certificate sessions *and* refuses their reconnect: the retirement and
the enforcement agree.

The semantic identity above is still a superset of what the verifier rejects. It
summarizes *every* revoked serial in every CRL, because a CRL entry is an issuer
key plus a serial number and carries nothing that distinguishes an end-entity
serial from a CA serial. An entry naming a serial that no presented chain
contains therefore still retires sessions. That direction is the fail-closed
one: it can only end sessions that would have survived, never keep alive a
session that should have ended.

Removing the intermediate (or its issuing root) from the client-CA bundle
remains available and is still the broader instrument — it invalidates every
chain terminating at that anchor, including branches a CRL does not name. It
shows up in the table above as "CA **removed** from the bundle".

#### Retirement scope

When authority narrows, **every client-certificate-authenticated transport in
the changed scope** is retired — not only those whose chain or serial is
provably affected. This is deliberate and conservative: deciding per-connection
impact would mean re-running path building against each retained chain at
publish time, and an error there fails *open*. Precision is applied instead in
the semantic diff above, which refuses to retire anything unless authority
actually narrowed.

Anonymous TLS connections are never registered and never retired: with no
gateway-verified client certificate they hold no trust decision a CRL or
client-CA change can revoke. Plaintext listeners are untouched.

#### What retirement does, per protocol

| Transport | Behaviour |
|-----------|-----------|
| HTTP/1.1 keep-alive | The next request is refused with a fixed `401` before routing and plugins; the connection is closed at end of keep-alive via hyper's graceful shutdown. |
| HTTP/2 | New streams are refused with the same fixed `401` before routing and plugins, and the connection receives a `GOAWAY`. |
| Admin HTTPS (HTTP/1.1 or HTTP/2) | Identical: a request already buffered on the connection is refused with a fixed `401` JSON body before it enters admin routing, and the connection ends through hyper's graceful shutdown. The admin connection permit and the slowloris activity accounting release exactly once, on the paths that already own them. |
| HTTP/3 | The QUIC connection is closed with `H3_REQUEST_REJECTED` (`0x010B`); a request stream that was already ready is refused before its task is spawned. |
| gRPC | The pre-routing refusal is a `grpc-status: 16` (`UNAUTHENTICATED`) trailers-only response. |
| WebSocket (H1/H2/H3) | The session's stop arbiter terminates it with the bounded reason `trust_withdrawn`, through the same teardown as drain and maximum-lifetime stops. |
| TCP+TLS | The client leg fails with a bounded transport error, so byte counters, first-failure attribution, circuit-breaker classification, `on_stream_disconnect`, and the stream summary all complete exactly once through the existing relay paths. Between registration and the first relayed byte the client leg is not polled at all, so every post-admission wait — the `on_stream_connect` chain, the decrypted first-bytes read, DNS resolution, retry backoff, the backend dial with its TLS handshake and outbound PROXY framing, and the forward of an already-consumed decrypted prefix — additionally races the retirement fence and is **dropped** rather than finished. The `on_stream_connect` chain is interrupted promptly and lifecycle-balanced: an already-retired session starts no further hook, an in-flight hook future is dropped mid-poll, no later hook and no backend work runs, and the chain then releases every admission permit it took and settles the mesh opened/closed finalizer exactly once under the metadata the completed hooks left — the same bookkeeping a plugin rejection and the fault-injection peer-reset cancellation already perform, and that cancellation is unchanged. The buffered prefix is written through the same fence, so a withdrawal landing before the forward writes nothing and one racing a write parked on a full backend buffer abandons the remainder. The refusal is client-side and health-neutral: any claimed half-open probe slot is released neutrally and no circuit-breaker or passive-health failure is charged to the upstream. Its message is fixed and redacted — *frontend client trust withdrawn during setup, with no further backend bytes written* — because a withdrawal can land after a partially written outbound PROXY header or after the prefix forward already delivered its pre-withdrawal bytes; what the fence guarantees is that nothing further is written on the retired session's behalf. |
| UDP+DTLS | The session driver ends through the same break the shutdown path uses; the demux entry, the active-session counter, and its mirror all release exactly once. Queued application data is **not** flushed — the peer is no longer authorized. After a client-certificate session is registered, plaintext delivery to the proxy, the accepted-connection handoff, and UDP writes observe the same fail-closed retirement fence so a full channel cannot pin the session past withdrawal. The driver's fences stop the **driver**; the accepted connection carries the registered session with it, so the detached proxy handler is bound by the same decision. The accepted-session `on_stream_connect` chain is interrupted exactly as the TCP+TLS chain is — an already-retired session starts no hook, an in-flight hook future is dropped mid-poll, no later hook and no backend work runs, and the chain hands back every admission permit it took before releasing the session slot (there is no mesh opened/closed lifecycle on this path to finalize). Every post-admission backend-setup wait — DNS resolution, the backend UDP connect, and the backend DTLS handshake — additionally races the fence and is **dropped** rather than finished, and the fence is re-read synchronously immediately before backend success is recorded and before either relay task is spawned. Both relay directions carry the fence too: the client receive, every awaited per-datagram hook in either direction, the backend commit, the backend receive, and the client-facing send are each bounded, so a datagram received while the decision still stood cannot be committed from inside a hook that was pending when it was withdrawn. On retirement the supervisor aborts **and joins** both relay tasks through the existing bounded teardown; nothing is detached. The refusal is client-side and health-neutral: any claimed half-open probe slot is released neutrally, no circuit-breaker or passive-health failure is charged to the upstream, and the connection's fixed-cardinality fence counter is recorded exactly once however many of these boundaries observe the same withdrawal. Its message is fixed and redacted — *frontend client trust withdrawn during setup (DTLS session), with no further backend datagram forwarded* — because a withdrawal can land after datagrams already forwarded under the decision that was still standing. |

Because retirement runs through each transport's existing bounded teardown,
request guards, connection guards, permits, load-balancer and circuit-breaker
state, and accounting all complete exactly once.

**kTLS interaction.** A kernel-terminated TCP+TLS leg is spliced, so it has no
userspace poll seam at which a withdrawal could end the session. When a
listener's client-trust domain is armed, the optional kTLS handoff is therefore
declined **before the handshake**, while the socket is still pristine, and the
connection is relayed on the fence-aware buffered `rustls` path. Nothing is
refused and no authentication is skipped; only the optimization is declined, and
only in deployments that enabled frontend TLS live reload.

#### Race behaviour

Each accepted candidate is published as one transaction per scope, and only
after every fallible rebuild has succeeded. On rustls surfaces the live
handshake verifier, the config swap (or `Endpoint::set_server_config` for
HTTP/3), and the candidate's material, generation, fence, and session sweep are
applied under one publication lock, so a listener never serves one candidate's
verifier with another's config. A refused candidate never replaces the live
verifier. HTTP/3 publishes only its own `ProxyH3` scope; its reload wakeups can
coalesce, but the endpoint always installs and reports one whole candidate.

DTLS has no rustls live verifier: it publishes the new config into every active
`DtlsServer` before advancing the generation. A DTLS session handed to the proxy
before the driver drains its final flight is still bound by the fence its
accepted connection carries, and a refused peer never receives that flight.

Admission captures the generation before loading the configuration, so a
connection racing a withdrawal can at worst be retired unnecessarily, never
escape the fence. The TCP+TLS accept path is the exception: it snapshots the TLS
configuration before reading the generation, so it can pair a post-withdrawal
generation with a pre-withdrawal configuration. Its outcome is unchanged because
every rustls surface re-verifies the presented chain against the live published
verifier once the handshake completes, and that verifier is installed before the
generation advances. A connection registered while a publication sweeps is
caught by a post-registration re-check. Implementation:
[`src/tls/client_trust.rs`](../src/tls/client_trust.rs).

#### Observability

All series are fixed-cardinality. Trust-specific dimensions (`scope`,
`outcome`, `reason`) use closed vocabularies: the scope set above, publication
outcomes `armed` / `unchanged` / `advanced` / `withdrawn`, and retirement
reasons `client_ca_withdrawn` and `crl_changed`. The rendered registry also
appends the standard configured `namespace` label — the same process-wide
namespace fragment every other Ferrum family carries, not a per-listener or
per-certificate dimension. No serial, subject, SAN, issuer name, key
identifier, SPKI digest, fingerprint, certificate path, or generation of any
secret appears in a metric label, a log line, or a client-visible error.

| Metric | Type | Meaning |
|--------|------|---------|
| `ferrum_frontend_client_trust_generation{scope}` | gauge | Generation currently in force |
| `ferrum_frontend_client_trust_withdrawal_generation{scope}` | gauge | Generation at which authority was last narrowed (`0` = never) |
| `ferrum_frontend_client_trust_tracked_connections{scope}` | gauge | Established client-certificate transports tracked for retirement |
| `ferrum_frontend_client_trust_publications_total{scope,outcome}` | counter | `armed` / `unchanged` / `advanced` / `withdrawn` |
| `ferrum_frontend_client_trust_rejected_candidates_total{scope}` | counter | Candidates refused; previous generation retained |
| `ferrum_frontend_client_trust_retired_connections_total{scope,reason}` | counter | Transports retired, by bounded reason |
| `ferrum_frontend_client_trust_fenced_total{scope}` | counter | Requests / streams refused at the admission fence |

`GET /metrics/runtime` carries the same state as `frontend_client_trust`, one
entry per armed scope.

Nothing is emitted, and nothing is tracked per connection, when no scope has
accepted client-trust material — which is the default posture with
`FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED` unset, and also the posture of any
listener family that does no client-certificate authentication (see
"When a scope is armed").

### Gateway API Multi-Certificate Serving (SNI)

A data plane that receives its frontend TLS material from a Kubernetes Gateway (`spec.listeners[].tls.certificateRefs`) can serve **many** certificates at once, including:

- one listener naming several `certificateRefs` (for example an RSA and an ECDSA leaf, or several hostnames);
- several Gateways in the **same namespace**, each owning its own Secret.

Every authorized certificate for the data plane's namespace is installed into one SNI-aware `rustls` certificate resolver:

1. **Declared listener match.** Exact listener `hostname` claims win first, followed by declared one-label wildcards. A declared name is authoritative: certificate-derived aliases from other listeners are never added as alternative signing candidates for it.
2. **Certificate SAN alias.** When no listener hostname claims the SNI, exact DNS SANs win over one-label wildcard SANs. `*.example.com` answers `a.example.com`, but not `a.b.example.com` and not bare `example.com` (RFC 6125).
3. **Fallback listener.** A ClientHello with no SNI, or an SNI no certificate covers, is answered from the namespace's deterministic default — the first catch-all listener (one with no `hostname`) when there is one, otherwise the first admitted listener. Gateway owners precede ListenerSet extensions, then older resources and complete listener-key order decide ties. Selection never fails a handshake merely for lack of a name match; it uses the fallback exactly as a single-certificate listener would. The decision is order-independent end to end: the Kubernetes controller's reconcile snapshot is deduplicated across served-version aliases (the preferred served version of one object wins: GA, then beta, then alpha, by Kubernetes version priority) and sorted by group, kind, namespace, and name before translation, so the same cluster state — including a stale watch store that still holds a deleted Gateway — always yields the same fallback winner. Such a stale Gateway is retired by the idle relist (`FERRUM_K8S_WATCH_IDLE_RELIST_SECS`) — but only once EACH served-version scope that held it (`Gateway` is watched under `v1` and `v1beta1`, each relisting on its own schedule) has relisted; every relist logs the objects it found missing, so the first such warning can precede the slot's retirement by up to one more window.

Each exact, wildcard, or fallback listener retains all of its certificate candidates in declared order and chooses the first signing key compatible with the ClientHello's offered signature schemes. This makes an RSA/ECDSA `certificateRefs` pair effective instead of silently pinning the first algorithm. If a name is claimed but none of its candidates is cryptographically compatible, the handshake fails closed rather than falling through to an unrelated listener's certificate.

ACME TLS-ALPN-01 validation still takes precedence over SNI selection, so `acme://` order validation is unaffected.

**Ownership and tenancy.** A certificate is owned by its **Gateway's** namespace, never the Secret's — a `ReferenceGrant` may authorize a Secret from elsewhere. The control plane filters the certificate set to the subscribing namespace before it leaves the CP, and the data plane re-applies the same filter on receipt, so a data plane can never observe or serve another namespace's certificate.

**Collision behavior.** Two listeners in one physical Gateway namespace that declare the **same** `hostname` with **different** certificates are a conflict. The winner is deterministic — Gateway owners precede ListenerSet extensions, then the older resource (by `creationTimestamp`), then complete listener-key order — and the loser fails closed: it serves no route traffic, so a hostname is never answered by an ambiguous certificate. Gateway losers keep their `Accepted`/`ResolvedRefs` status and report `Conflicted=True` with reason `HostnameConflict`; ListenerSet conflicts follow their attachment-status contract. Several `certificateRefs` on one listener are not a conflict, and two catch-all listeners are not either — they claim no name, so both stay served and selection falls back to each certificate's own SANs.

**Fail-closed loading.** A listener whose `certificateRefs` contains any reference that is missing, malformed, not a `kubernetes.io/tls` Secret, or not authorized by a `ReferenceGrant` is left entirely unmaterialized — never partially. At the data plane, a certificate that fails to load (including a Secret the data plane cannot read), parse, pair, or is expired withdraws only its own listener, as a whole: that listener's declared `hostname` refuses TLS handshakes instead of being answered with another listener's certificate, and if it was the fallback listener, ClientHellos with no SNI or an unmatched SNI are refused. Every other listener keeps serving and the rest of the snapshot (routes, plugins, other listeners) still applies, so one listener's unloadable certificate can never freeze configuration for the rest of the Gateway. A warning names the withdrawn listener. A malformed explicit listener hostname or two listeners claiming one hostname with different certificates (a control-plane contract violation) still rejects the whole snapshot and the previous configuration keeps serving.

**Failed re-reads.** The data plane re-reads every listener's Secret each time it materializes a snapshot. When a re-read fails but the listener's certificate reference is unchanged — the reference carries the `sha256` digest of the Secret's TLS material, so an unchanged reference means unchanged content — the data plane keeps serving the certificate it had already accepted for that listener and logs a warning, so a transient API error never takes a working hostname offline. A certificate is kept this way only if the material the data plane read for it matched the reference's digest, so a read that raced a Secret rotation is never kept. The kept certificate's validity is checked again on every snapshot, and an expired one is withdrawn. Nothing is kept for a listener whose reference changed (the Secret's content changed) or that the control plane removed: such a listener is withdrawn if its new material cannot be loaded. A listener withdrawn because its certificate could not be read, was not read because the budget below was spent, or is not valid yet (a renewal whose `notBefore` is just ahead of the data plane's clock), is retried in the background: the data plane stages the applied snapshot's frontend TLS again through the same path a snapshot takes (the same keep-last-accepted rule, budget and atomic swap), first after about 2 seconds and then with capped exponential backoff (±25% jitter) up to once a minute, until no listener remains withdrawn for that reason. A retry does not read again a certificate the data plane already serves for an unchanged digest-pinned reference, so it reads only the listeners that are not serving. A retry never takes a serving listener down over a failed read: if it cannot read a certificate the data plane already serves (for example a file or secret-manager reference that fails to read at that moment), its result is not applied and the current resolver keeps serving; a served certificate it finds expired or invalid is withdrawn, as a snapshot would do. A retry reads the listeners withdrawn over a failed read last, starting at a different one each time, so listeners whose reads stall cannot spend the budget ahead of the same readable listener every time; and every read of a retry, successful or not, counts against the budget below, so one retry takes at most that budget plus one listener's reads. Like a snapshot's, a retry's reads run before the data plane handles the next configuration message, so they delay it by at most that bound. A new snapshot replaces a pending retry, and every snapshot also reads every listener again. Retries belong to the applied snapshot, not to the ConfigSync stream that delivered it, so they keep running while the data plane is disconnected from every control plane and backing off between connection attempts: a listener withdrawn over a transient read error comes back as soon as its Secret reads again, during a control-plane outage too. A retry that falls due during a connection attempt runs once the attempt ends (a connection attempt is bounded, by the connect timeout and the Subscribe silence budget), so a retry never holds back a connection failure and the max-stale boundary it can trip; a retry that has started always finishes, and only shutdown cuts it short. The first snapshot after the data plane reconnects reads every listener again and replaces the pending retry. A retry that has started reading a listener with several certificate references reads all of them, even past the budget, since a listener is only served whole. A listener withdrawn over material that was read but is invalid, expired or does not pair, or over a revoked staple, is not retried: retries keep it withdrawn without reading it, and only a new snapshot can change it. Retries never hold back readiness, so a pod can be Ready with a listener withdrawn until a retry succeeds. Removing the data plane's RBAC on a Secret does not stop a certificate it already accepted for an unchanged reference: that certificate keeps serving until it expires or the control plane changes the reference. This keep-last-accepted rule applies only to the control plane's digest-pinned Secret references, not to file paths or secret-manager references. Failed reads in one snapshot share one time budget (three times `FERRUM_TLS_SOURCE_LOAD_TIMEOUT_SECONDS`): once it is spent, the remaining Kubernetes or secret-manager reads of that snapshot are not attempted and count as failed, so an unresponsive API delays a snapshot by a bounded amount rather than one timeout per certificate. The budget is checked before each certificate is read, so the read in progress when it runs out still completes or times out: failed reads can take up to the budget plus one certificate's two reads (five times `FERRUM_TLS_SOURCE_LOAD_TIMEOUT_SECONDS` in all).

**Stapled OCSP with Gateway certificates.** A configured `FERRUM_FRONTEND_TLS_OCSP_RESPONSE_SOURCE` response is bound to one certificate, so it is stapled only while the data plane serves exactly one Gateway certificate, counted from the certificates that actually loaded. If withdrawals leave one certificate serving, the response is bound to that certificate and stapled when it belongs to it; when it does not belong to it, or cannot be read, that certificate is served without a staple and a warning is logged, exactly as when several certificates are served. This holds for a snapshot that delivers only one Gateway certificate too: an operator staple that cannot be read or does not belong to it never rejects the snapshot. When the response is authenticated for that certificate and reports it revoked, the certificate is not served at all: its listener is withdrawn like any other listener whose certificate cannot be served.

**Data plane Secret access.** The control plane ships Gateway certificates as `k8s://<namespace>/<secret>#tls.crt?sha256=…` references, not as key material, and each data plane reads those Secrets from the Kubernetes API with its own ServiceAccount, issuing `get` requests on each referenced Secret (one for the certificate and one for the key) when it materializes a snapshot or retries a withdrawn listener; it does not list or watch them. Grant a Gateway API data plane `get` on exactly the Secrets its listeners reference (a namespaced `Role` per Secret namespace, naming them in `resourceNames`); `list` and `watch` are not needed for listener certificates. The `ferrum-gateway` chart renders this RBAC when `gatewayApi.secretReaderRbac.enabled=true` (mode `dp` only; off by default): one `Role` and `RoleBinding` per `gatewayApi.secretReaderRbac.secrets` entry, in that entry's namespace (empty means `ferrumNamespace`, the namespace the data plane serves; with `ferrumNamespace` unset the chart refuses an empty namespace rather than guess, since it cannot see a `FERRUM_NAMESPACE` set through a `ferrum.conf`), granting the release's ServiceAccount `get` on the listed `resourceNames`. An entry without `resourceNames` fails render unless it sets `allowAllSecrets: true`, which grants `get` on every Secret in that namespace. List each namespace a `ReferenceGrant` lends a listener Secret from as its own entry. The chart refuses to grant the namespace's shared `default` ServiceAccount. A Secret the data plane cannot read withdraws only the listener that references it (see above).

**Seeing withdrawn listeners.** A data plane exports `ferrum_frontend_tls_withdrawn_listeners{reason}`, the number of Gateway listeners the resolver it serves has withdrawn: `reason="retrying"` for listeners withdrawn over a failed or skipped read, or a certificate that is not valid yet, which the background retry above can restore, and `reason="invalid"` for listeners withdrawn over material that was read but cannot be served, which only a new snapshot changes. The family is fixed-cardinality (no listener, hostname or Secret label), present once the data plane has applied control-plane frontend TLS, and alerted on by the `ferrum-gateway` chart's `FerrumGatewayListenerCertificateWithdrawn` rule ([runbook](runbooks/gateway.md#ferrumgatewaylistenercertificatewithdrawn)). The data plane's warning log names each withdrawn listener. Gateway and listener status do not reflect a data plane's withdrawal: the control plane writes them from the cluster objects it watches, every control plane replica writes the same status, and a withdrawal is per data plane pod (one pod can lack a read another has), so a listener a data plane withdrew still reports `Programmed=True`. Alert on the metric instead.

**Rotation and deletion.** Each source carries a content digest (`k8s://<ns>/<secret>#tls.crt?sha256=…`), so a Secret update changes the snapshot and the control plane broadcasts it; the data plane rebuilds the resolver and swaps it atomically for new handshakes. In-flight sessions keep the configuration they negotiated. Deleting a Gateway or listener withdraws exactly its own certificates; when the last Gateway certificate for the namespace goes away, the data plane restores the operator's `FERRUM_FRONTEND_TLS_*` material if any was configured. A snapshot that still carries Gateway certificates, all of them withdrawn, does not fall back to that operator material: its handshakes are refused until a certificate serves or the control plane removes the last one.

**Bounds.** At most 256 Gateway certificates are admitted per configuration snapshot and at most 4096 SNI names are indexed. Certificate admission is listener-atomic: if every `certificateRef` on one listener cannot fit, none of that listener's certificates or routes are materialized. The runtime indexes every explicit listener hostname before adding certificate-derived SAN aliases, so SAN-heavy certificates cannot displace a later listener's declared SNI mapping; only surplus SAN aliases are omitted at the name bound. A stapled OCSP response (`FERRUM_FRONTEND_TLS_OCSP_RESPONSE_SOURCE`) is bound to one certificate, so it is stapled only when the data plane serves exactly one Gateway certificate; with several it is not stapled to any and a warning is logged. When it is stapled, it is enrolled in the hourly freshness re-check on the same terms as a single-certificate listener and is retired once it reaches its `nextUpdate` — see [Stapled OCSP Responses](#stapled-ocsp-responses).

### TLS Inventory Visibility and Metrics

`GET /admin/tls/inventory` collects live: it loads every configured source on each request, including private keys (parse-checked and dropped immediately), so an operator request may reach the filesystem, the Kubernetes API, and secret managers.

Prometheus `/metrics` deliberately does not. Its `ferrum_tls_cert_expiry_seconds` / `ferrum_tls_cert_not_before_seconds` gauges are rendered from a cached, non-secret inventory snapshot, so a scrape performs **zero** certificate, private-key, Kubernetes, HSM, or cloud-secret I/O and never blocks on a secret provider (a Prometheus fleet cannot amplify a secret-backend incident, and an allowed scraper cannot drive private-key materialization outside the reload lifecycle).

The snapshot is produced off the request path by a bounded, single-flight background refresh:

- It reads only public certificate-family material — certificate, CA bundle, CRL, OCSP response. Private-key and JWKS sources are never materialized for metrics; those entries report health from the owning validated config/reload state (startup and every reload validate a source before adopting it, and a recorded watcher load/rebuild failure downgrades the entry without re-reading a byte).
- A scrape refreshes nothing itself. When the snapshot is older than `FERRUM_TLS_INVENTORY_SNAPSHOT_TTL_SECONDS` (default 300; `0` disables the refresh and leaves the gauges absent) the scrape only schedules the refresh, and at most one refresh runs process-wide at a time.
- Validated rotation and reload outcomes mark the snapshot stale, so a rotated certificate is picked up on the next scrape instead of at the end of the TTL window.
- Freshness is explicit: `ferrum_tls_inventory_snapshot_timestamp_seconds` carries the snapshot's collection time and `ferrum_tls_inventory_snapshot_max_age_seconds` carries the configured bound. Alert on `time() - ferrum_tls_inventory_snapshot_timestamp_seconds` exceeding that bound rather than assuming scrape-time collection.

### Backend Connection Pool and TLS Paths

Each unique combination of `backend_tls_client_cert_path`,
`backend_tls_client_key_path`, and `backend_tls_server_ca_cert_path` gets its
own backend pool entry / TLS config, so two proxies with different TLS sources
targeting the same backend host never share connections. See
[backend_mtls.md → Connection Pool Behavior](backend_mtls.md#connection-pool-behavior)
for the per-protocol details.

## Security Best Practices

For production frontend TLS settings, see [Hardening → Frontend TLS](hardening.md#3-frontend-tls).

### Client-Certificate Authorization Lifetime

The TLS handshake proves the client certificate was valid **at handshake time**;
an mTLS listener never resumes a session, so this holds for every connection.
That is necessary but not sufficient for the gateway's authorization contract:
HTTP/2 and HTTP/3 multiplex new request streams over one transport connection
for a long time without repeating the handshake, HTTP/1.1 reuses a connection
for keep-alive requests, and a TCP+TLS stream session can stay open
continuously.

`mtls_auth` therefore enforces the leaf certificate's validity interval itself:

- **Unconditional leaf validity.** Every request re-checks the leaf's
  `notBefore` / `notAfter` window, independently of whether the optional
  `allowed_issuers` / `allowed_ca_fingerprints_sha256` constraints are
  configured. The default configuration (`cert_field` only) is covered. The
  existing CA/intermediate validity checks inside the issuer-constraint paths
  remain as defense in depth and cannot bypass this check.
- **Fail closed on unusable times.** A certificate whose validity interval
  cannot be represented as a coherent window — a malformed or overflowing ASN.1
  time, or an inverted `notAfter < notBefore` — is rejected outright, before any
  identity is extracted.
- **Boundaries are inclusive.** `notBefore` and `notAfter` themselves are inside
  the window, matching RFC 5280 "valid at" semantics. One second past `notAfter`
  is outside it.
- **A far-future expiry is not an unusable time.** A leaf carrying RFC 5280's
  "no well-defined expiration" value `99991231235959Z`, or any `notAfter`
  further out than the host's monotonic clock can represent, is a valid
  certificate and authenticates. It simply carries no credential deadline of its
  own, and the finite `FERRUM_AUTHENTICATED_STREAM_MAX_LIFETIME_SECONDS` bounds
  the admitted stream instead. Where that boundary sits is platform dependent —
  a nanosecond-based `Instant` saturates centuries before a `timespec`-based one
  — so this can never be allowed to decide whether a credential is valid.
- **The connection cache stays, but never caches a time-dependent decision.**
  HTTP/3 memoizes the expensive X.509 parse, path verification, and identity
  extraction once per plugin instance and transport connection. What is cached
  is the certificate-*invariant* result — the identity plus the validity window
  — never "this was valid". Every request re-checks the Unix window, and the
  first successful evaluation converts `notAfter` once to a monotonic Instant
  that later cache hits must return unchanged, so a wall-clock rollback cannot
  recreate a later deadline. A cached success becomes a fixed `401` the moment
  that retained Instant elapses. `ConsumerIndex` lookup likewise stays per
  request, so a consumer removed by a config reload stops being authorized
  immediately.
- **The client learns nothing.** The rejection body is a fixed
  `{"error":"Client certificate is not currently valid"}`. `notBefore`,
  `notAfter`, the observed time, the subject, the SAN, the serial, the
  fingerprint, and the DER are never echoed to the client and never logged or
  exported as a metric label.
- **The accepted issuer path bounds the decision too.** A pinned CA and the
  presented issuing CAs are themselves valid only for a finite time, and the
  connection cache retains the accepted `allowed_issuers` /
  `allowed_ca_fingerprints_sha256` decision. The **earliest `notAfter` on the
  path that actually satisfied the constraint** is therefore composed into the
  retained window, so an issuer expiring before the leaf ends the authorization
  at its own expiry. Within one path every certificate must still be valid
  (earliest wins); across alternatives — several filters, or several verified
  paths through cross-signed intermediates — the longest-lived matching path
  wins, since refusing it would shorten an authorization the configuration
  allows. With both constraint kinds configured, both must pass and the earlier
  of their two bounds applies. An issuing CA already outside its own validity
  window contributes no verified path, and the certificate is refused.

A successful `mtls_auth` verification also publishes the leaf's `notAfter` as
the request's authoritative **credential deadline** on the shared,
protocol-neutral contract. That single value is what bounds:

- the WebSocket session deadline arbiter (earlier of certificate expiry and
  `FERRUM_WEBSOCKET_MAX_LIFETIME_SECONDS`), on H1 Upgrade, H2 Extended CONNECT,
  and H3 Extended CONNECT;
- generic HTTP/SSE, native gRPC, and gRPC-Web streaming bodies (see
  [Authorization Lifetime of an Admitted Stream](stream_authorization_lifetime.md));
- TCP+TLS and UDP+DTLS stream sessions, whose `on_stream_connect` admission runs
  exactly once and would otherwise leave a continuously active relay unbounded.

The deadline is converted to a **monotonic** instant once, at the first
successful evaluation, and that Instant is retained on the cached evaluation so
a wall-clock rollback cannot lengthen a later request on the same connection.
Relay traffic never refreshes it.

#### Kernel TLS and the stream authorization deadline

The optional Linux kernel-TLS (kTLS) fast path for TLS-terminating TCP
listeners (`tcp` with `frontend_tls: true`) hands the socket to the kernel and relays with `splice(2)`. The
gateway no longer owns the byte stream at that point, so the userspace
authorization-deadline wrapper that bounds an admitted TCP+TLS session cannot be
installed — and once `dangerous_into_kernel_connection` has run there is no safe
conversion back to a userspace rustls session.

Eligibility is therefore decided **before the frontend handshake starts**, while
the socket is still pristine. A TLS-terminating TCP listener whose plugin chain
can admit an authenticated stream principal — today `mtls_auth` and
`spiffe_identity`, which admits a certificate-derived SPIFFE principal with the
leaf's `notAfter` as its deadline — does not take the kTLS handoff at all. Such a connection stays on the ordinary
buffered rustls path, is relayed normally, and is bounded by the certificate
deadline exactly as described above. Nothing is refused and no authentication is
skipped; only the optional fast path is declined.

Listeners that cannot admit such a principal keep kTLS unchanged, alongside the
pre-existing refusals (opt-in off, TLS backend, decrypted first-bytes
inspection, TLS 1.3, and the cipher/kernel probes inside the handoff itself).

#### Expiry is not revocation

These are two different mechanisms and this document does not conflate them:

| Event | Effect on a NEW handshake | Effect on an ALREADY-ESTABLISHED session |
|-------|---------------------------|------------------------------------------|
| Client certificate reaches `notAfter` | Rejected at TLS verification | **Enforced.** New H1 keep-alive requests, new H2/H3 streams, and admitted HTTP/SSE/gRPC/gRPC-Web/WebSocket/TCP+TLS relays are terminated at the certificate deadline |
| `FERRUM_TLS_CRL_FILE_PATH` live-reloaded with a new revocation list | Applied — the rebuilt verifier rejects revoked certificates | **Enforced** when live reload is enabled and the accepted candidate actually adds a revocation. See [Client-Trust Generations](#client-trust-generations-and-established-transport-retirement). |
| `FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH` live-reloaded (CA rotation/removal) | Applied to new handshakes | **Enforced** on withdrawal (a CA disappeared). Additive CA overlap does not retire sessions. Same client-trust generation contract. |

Certificate expiry is a time bound on an admitted credential. Trust retirement is an operator withdrawing authority. They compose: a session can be ended by whichever fires first. A refused reload candidate keeps the previous verifier, generation, and live sessions.

The two "Enforced" trust rows above apply to the gateway's own proxy frontends. Mesh inbound listeners (Sidecar inbound, waypoint HTTP) are a separate trust plane: a mesh trust-bundle withdrawal or mesh inbound CRL publication applies to new handshakes and to HBONE CONNECTs and tunnels, but an already-established ordinary inbound HTTP connection keeps its admitted SPIFFE principal until the leaf's `notAfter`. See [mesh.md — SPIFFE Identity](mesh.md#spiffe-identity).

### Per-Proxy CA Filtering with `mtls_auth`

The global `FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH` applies to all connections on the HTTPS listener — the TLS handshake happens before routing, so the gateway cannot know which proxy a request targets until after the handshake completes. The same source controls terminated TCP+TLS; UDP+DTLS uses the separate `FERRUM_DTLS_CLIENT_CA_CERT_PATH` / `_SOURCE`. When the client-CA source for a frontend is configured, Ferrum requires every client to present a certificate that validates to it. Without that source, the frontend does not request a client certificate, so an `mtls_auth` plugin will not have a certificate to authenticate.

For per-proxy CA restrictions, use the `mtls_auth` plugin's `allowed_issuers` and `allowed_ca_fingerprints_sha256` options. This gives you a two-layer approach:

1. **TLS layer (global)** — accepts any client cert signed by any CA in the truststore
2. **Plugin layer (per-proxy)** — verifies a cryptographic CA pin and/or a verified chain CA fingerprint matches the proxy's policy

```yaml
version: "1"
proxies:
  - id: "proxy-a"
    listen_path: "/internal/"
    backend_scheme: "https"
    backend_host: "internal-api.example.com"
    backend_port: 443
    auth_mode: "single"
    plugins:
      - plugin_config_id: "mtls-internal-only"
  - id: "proxy-b"
    listen_path: "/partner/"
    backend_scheme: "https"
    backend_host: "partner-api.example.com"
    backend_port: 443
    auth_mode: "single"
    plugins:
      - plugin_config_id: "mtls-partner-only"
consumers:
  - id: "internal-client"
    username: "internal-client"
    credentials:
      mtls_auth:
        - identity: "internal-client.example.com"
  - id: "partner-client"
    username: "partner-client"
    credentials:
      mtls_auth:
        - identity: "partner-client.example.com"
plugin_configs:
  - id: "mtls-internal-only"
    plugin_name: "mtls_auth"
    scope: "proxy"
    proxy_id: "proxy-a"
    enabled: true
    config:
      cert_field: "subject_cn"
      # Replace with the SHA-256 fingerprint of a verified intermediate/CA
      # certificate that clients present in their TLS chain.
      allowed_ca_fingerprints_sha256:
        - "0000000000000000000000000000000000000000000000000000000000000000"
  - id: "mtls-partner-only"
    plugin_name: "mtls_auth"
    scope: "proxy"
    proxy_id: "proxy-b"
    enabled: true
    config:
      cert_field: "subject_cn"
      allowed_ca_fingerprints_sha256:
        - "1111111111111111111111111111111111111111111111111111111111111111"
upstreams: []
```

For an issuer pin that also works with UDP+DTLS, use an `allowed_issuers` entry with descriptive `cn`/`o`/`ou` fields and a `ca_certificate_pem` containing exactly one CA certificate. Ferrum verifies the leaf signature path to that pinned key; issuer DN text alone is never trusted. DTLS exposes the complete presented chain to plugins, so this may pin a higher-level root when the client transmits the needed intermediates, matching HTTP/TCP TLS behavior.

`auth_mode: multi` does not provide a fallback for TLS handshake failures. A missing or untrusted client certificate is rejected before routing when the frontend client-CA bundle is configured. Multi-auth fallback applies only after a successful certificate-bearing handshake reaches the plugin pipeline.

## Troubleshooting

### Common Issues

#### TLS Handshake Failed
```bash
# Check certificate validity
openssl x509 -in server.crt -text -noout

# Check certificate chain
openssl s_client -connect localhost:8443 -showcerts
```

#### Client Certificate Rejected
```bash
# Verify client certificate is signed by trusted CA
openssl verify -CAfile client-ca-bundle.pem client.crt

# Check client certificate details
openssl x509 -in client.crt -text -noout
```

#### Certificate File Permissions
```bash
# Set appropriate permissions
chmod 600 server.key
chmod 644 server.crt
chmod 644 client-ca-bundle.pem
```

### Debug Logging

Enable debug logging to troubleshoot TLS issues:

```bash
export RUST_LOG=debug
./ferrum-edge run
```

Look for messages like:
- "TLS configuration loaded with client certificate verification (HTTPS with mTLS available)"
- "TLS not configured - HTTPS listener disabled"
- "TLS policy: ..." (the startup policy summary described in [Verifying TLS Policy](#verifying-tls-policy))

## TLS Policy Hardening

The gateway supports fine-grained control over TLS protocol versions, cipher suites, key exchange groups, and cipher order negotiation. These settings apply uniformly to **both inbound (frontend) and outbound (backend)** TLS connections across **all protocols**:

| Direction | Protocols |
|-----------|-----------|
| **Inbound** | Proxy HTTPS, Admin HTTPS, HTTP/3 (QUIC) listeners |
| **Outbound** | HTTP/1.1 and HTTP/2 backends (reqwest), hyper HTTP/2 pool, gRPC (grpcs://) backends, WebSocket (wss://) backends, TCP-TLS stream backends, HTTP/3 QUIC backends |

> **Note:** DTLS (UDP-TLS) uses `dimpl`, which has its own cipher negotiation independent of rustls. The version, cipher-suite and key-exchange-group settings are translated into that vocabulary and applied to every DTLS surface (frontend listener, live-reload rebuild, generated NodeWaypoint listeners, backend client) — see [DTLS and the TLS policy](tcp_udp_proxy.md#dtls-and-the-tls-policy) for the mapping and for the two values that do not carry over (`ECDHE-RSA-*` suites, which DTLS cannot authenticate, and the `X25519MLKEM768` group, which the DTLS stack does not implement). `FERRUM_TLS_PREFER_SERVER_CIPHER_ORDER` and `FERRUM_TLS_SESSION_CACHE_SIZE` remain rustls-only: they apply to inbound TCP/QUIC listeners and have no DTLS equivalent.

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `FERRUM_TLS_MIN_VERSION` | `1.2` | Minimum TLS version (inbound + outbound). Allowed: `1.2`, `1.3` |
| `FERRUM_TLS_MAX_VERSION` | `1.3` | Maximum TLS version (inbound + outbound). Allowed: `1.2`, `1.3` |
| `FERRUM_TLS_CIPHER_SUITES` | *(see defaults below)* | Comma-separated cipher suites (inbound + outbound) |
| `FERRUM_TLS_KEY_EXCHANGE_GROUPS` | *(see defaults below)* | Comma-separated key exchange groups (inbound + outbound) |
| `FERRUM_TLS_PREFER_SERVER_CIPHER_ORDER` | `true` | Server cipher-suite preference (inbound only; TLS 1.2 and 1.3) |
| `FERRUM_TLS_SESSION_CACHE_SIZE` | `4096` | Inbound stateful session cache for TLS 1.2 session IDs and HTTP/3 server 0-RTT sessions. Not used by listeners that verify client certificates, which do not resume sessions. Also the session cache of each backend client config (see [Session resumption](backend_mtls.md#session-resumption)) |

### Protocol Version Examples

```bash
# TLS 1.2 and 1.3 (default)
export FERRUM_TLS_MIN_VERSION="1.2"
export FERRUM_TLS_MAX_VERSION="1.3"

# TLS 1.3 only (strictest)
export FERRUM_TLS_MIN_VERSION="1.3"
export FERRUM_TLS_MAX_VERSION="1.3"

# TLS 1.2 only
export FERRUM_TLS_MIN_VERSION="1.2"
export FERRUM_TLS_MAX_VERSION="1.2"
```

**Note:** Setting `FERRUM_TLS_MIN_VERSION` higher than `FERRUM_TLS_MAX_VERSION` is an error and the gateway will refuse to start.

### Supported Cipher Suites

When `FERRUM_TLS_CIPHER_SUITES` is not set, the gateway uses secure AEAD-only defaults:

The default preference starts with AES-128-GCM. Operators that set `FERRUM_TLS_CIPHER_SUITES` keep their explicit order, so pinned cipher configurations are not affected by default-order changes.

**TLS 1.3 (always AEAD):**
| Name | Description |
|------|-------------|
| `TLS_AES_128_GCM_SHA256` | AES-128-GCM (default preference; secure and cheaper on the record path) |
| `TLS_AES_256_GCM_SHA384` | AES-256-GCM |
| `TLS_CHACHA20_POLY1305_SHA256` | ChaCha20-Poly1305 (fast on non-AES-NI hardware) |

**TLS 1.2 (ECDHE + AEAD only):**
| Name | Description |
|------|-------------|
| `ECDHE-ECDSA-AES128-GCM-SHA256` | ECDSA key exchange, AES-128-GCM (default preference) |
| `ECDHE-RSA-AES128-GCM-SHA256` | RSA key exchange, AES-128-GCM (default preference) |
| `ECDHE-ECDSA-CHACHA20-POLY1305` | ECDSA key exchange, ChaCha20-Poly1305 |
| `ECDHE-RSA-CHACHA20-POLY1305` | RSA key exchange, ChaCha20-Poly1305 |
| `ECDHE-ECDSA-AES256-GCM-SHA384` | ECDSA key exchange, AES-256-GCM |
| `ECDHE-RSA-AES256-GCM-SHA384` | RSA key exchange, AES-256-GCM |

No CBC or non-AEAD cipher suites are supported.

**Example — restrict to AES-256 only:**
```bash
export FERRUM_TLS_CIPHER_SUITES="TLS_AES_256_GCM_SHA384,ECDHE-ECDSA-AES256-GCM-SHA384,ECDHE-RSA-AES256-GCM-SHA384"
```

### Supported Key Exchange Groups (Curves)

When `FERRUM_TLS_KEY_EXCHANGE_GROUPS` is not set, the gateway uses `X25519` and `secp256r1`.

| Name | Aliases | Description |
|------|---------|-------------|
| `X25519` | — | Curve25519 (modern, fast, recommended) |
| `secp256r1` | `P-256`, `P256` | NIST P-256 (widely compatible) |
| `secp384r1` | `P-384`, `P384` | NIST P-384 (stronger, slower) |
| `X25519MLKEM768` | — | Post-quantum hybrid of X25519 and ML-KEM-768. Opt-in, TLS 1.3 only, see [below](#post-quantum-key-exchange-opt-in) |

Curve names are case-insensitive.

Only the groups above are accepted; any other name, including the pre-standard `X25519Kyber768Draft00`, stops startup and `ferrum-edge validate`. The `fips` build has no `X25519`.

Configurations Ferrum builds outside the TLS policy (and the provider installed as the process default) take the build's base provider, whose group order is pinned rather than inherited from rustls: `X25519`, `secp256r1`, `secp384r1` on the ordinary build, and `secp256r1`, `secp384r1`, `X25519MLKEM768` on the `fips` build (the hybrid last, so it is never the first key share). rustls 0.23.48 reordered both providers' defaults (`secp384r1` ahead of `X25519` for `ring`, `X25519MLKEM768` first for AWS-LC); the pin keeps a dependency update from changing the ClientHello. The ordinary build keeps `ring` as its provider, although rustls 0.23.48 deprecates its ready-made constructor because `ring` has no post-quantum key exchange. Ferrum composes the same provider from the parts that stay supported: the [record-layer selection](#record-layer-cipher-suite-backend) swaps only that provider's cipher suites, and its measurements were taken against it. The hybrid stays out of the ordinary build's base provider, so only the operator's own list can select it.

With `FERRUM_FIPS_MODE=enforce`, the default cipher suites and groups narrow to the FIPS-approved set (no ChaCha20-Poly1305, no X25519); see [fips.md](fips.md).

**Example — X25519 only:**
```bash
export FERRUM_TLS_KEY_EXCHANGE_GROUPS="X25519"
```

**Example — all supported curves:**
```bash
export FERRUM_TLS_KEY_EXCHANGE_GROUPS="X25519,secp256r1,secp384r1"
```

### Post-quantum key exchange (opt-in)

`X25519MLKEM768` protects recorded traffic against a later quantum computer: an attacker has to break both X25519 and ML-KEM-768 to recover the session keys. It covers key exchange only. Certificates and signatures stay classical.

**It is off by default and the defaults are unchanged.** The TLS policy offers and accepts it only when `FERRUM_TLS_KEY_EXCHANGE_GROUPS` names it. The handshake cost is small and [measured below](#handshake-cost-and-the-default); the larger ClientHello is what to plan for.

```bash
# Ordinary build: prefer the hybrid, keep classical groups for other peers
export FERRUM_TLS_KEY_EXCHANGE_GROUPS="X25519MLKEM768,X25519,secp256r1"

# fips build (no X25519; read the validation caveat in fips.md first)
export FERRUM_TLS_KEY_EXCHANGE_GROUPS="X25519MLKEM768,secp256r1"
```

What the position in the list does:

| List | Clients connecting to Ferrum | Ferrum connecting to backends |
|------|------------------------------|-------------------------------|
| Hybrid first | The hybrid is used when the client prefers it | The hybrid key share is in the first ClientHello (with an `X25519` share beside it when `X25519` is also listed) |
| Hybrid after a classical group | Same as above: a server follows the client's preference, not its own order | The first ClientHello is classical and only advertises the hybrid. A backend that insists on it costs one extra round trip |

**Keep a classical group in the list.** Peers without the hybrid need one, and so does every TLS 1.2 peer, because the hybrid exists only in TLS 1.3. A list with nothing but the hybrid is refused when the version and suite settings leave only TLS 1.2; with TLS 1.3 enabled it is accepted and TLS 1.2 handshakes fail.

**Where it applies.** Every surface that takes the TLS policy: proxy and admin HTTPS, HTTP/3, Gateway listeners, TCP+TLS listeners, mesh inbound listeners, the CP gRPC server, the injector webhook, and proxy backends over HTTP/1.1, HTTP/2, gRPC, WebSocket, TCP+TLS and HTTP/3.

**Where it does not apply.**

- DTLS. The DTLS stack has no post-quantum group. Listeners and backends use the classical groups in the list, and the gateway logs that once per process. A list with no classical group is refused; see [DTLS and the TLS policy](tcp_udp_proxy.md#dtls-and-the-tls-policy).
- Connections that Ferrum builds outside the TLS policy, such as outbound mesh mTLS and HBONE, active health probes, the DP-to-CP gRPC client, log sinks, LDAP, ACME and database clients. On the ordinary build these stay classical whatever the list says, so traffic between two Ferrum mesh proxies is classical too. The `fips` build advertises the hybrid last on them, whatever the list says.

**Larger handshake messages.** The hybrid adds a 1216-byte key share to the ClientHello and 1120 bytes to the ServerHello. A hybrid-first ClientHello is usually larger than one TCP segment, and it does not fit a 1200-byte QUIC Initial packet. Ferrum reads split ClientHellos on every listener, SNI passthrough included, but an old middlebox or backend that expects the whole message in one packet can drop it. If a backend stops answering after you put the hybrid first, move it behind a classical group.

These sizes describe a new TLS 1.3 connection to a backend whose choice is not known yet. rustls remembers the group a backend chose last, wherever Ferrum keeps sessions for that backend, and leads with that group on the next handshake whatever the list order says.

#### Handshake cost and the default

CPU time for one full TLS 1.3 handshake, median with the 10th to 90th percentile in brackets:

| Key exchange | x86-64 client (µs) | x86-64 server (µs) | Arm client (µs) | Arm server (µs) | Client flight (bytes) | Server flight (bytes) |
|--------------|--------------------|--------------------|-----------------|-----------------|---------------------|-----------------------------|
| `X25519` from `ring` (the ordinary build's default) | 180 [179–189] | 90 [90–98] | 154 [154–156] | 80 [80–80] | 230 | 667 |
| `X25519` from AWS-LC (for comparison, not selectable) | 157 [155–165] | 67 [66–71] | 138 [137–139] | 63 [63–64] | 230 | 667 |
| `X25519MLKEM768` from AWS-LC, hybrid key share sent first | 187 [185–196] | 83 [82–89] | 165 [165–167] | 78 [78–79] | 1452 | 1755 |
| `X25519MLKEM768` after a HelloRetryRequest (the client sent only an `X25519` share) | 210 [207–220] | 87 [86–93] | 183 [183–185] | 81 [80–82] | 232 + 1422 | 99 + 1749 |

Measured in memory on 2026-12-26 in three runs of 6,000 handshakes per row on each machine; the medians of the runs agree within 1%. Setup: the dependency versions of Ferrum's `Cargo.lock` (rustls 0.23.48, ring 0.17.14, aws-lc-rs 1.19.0), one ECDSA P-256 certificate below a private CA, no client certificate, no ALPN, no session tickets, one thread. The x86-64 machine is an Intel Xeon 6975P-C and the Arm machine a Neoverse-V3, both GitHub-hosted Linux runners. The first two rows offer `X25519,secp256r1`, the hybrid rows `X25519MLKEM768,X25519,secp256r1`. The byte columns count what each side sends before the client's Finished, including the 5-byte record headers and the 6-byte ChangeCipherSpec record that TLS 1.3 adds for compatibility. A client's first flight is its ClientHello alone; in the last row the second ClientHello is 1416 of the 1422 bytes. The numbers contain no network time and no gateway work, so use them to compare the rows, not to predict a handshake rate. The `fips` build uses a different AWS-LC module and was not measured. A HelloRetryRequest also costs one network round trip.

**Why the default stays classical.** The CPU cost is not the reason: next to today's default the hybrid adds 4 to 7% on the client side and nothing on the server side, because AWS-LC's X25519 is faster than `ring`'s. The size is. One list serves inbound and outbound connections, so a hybrid-first default would also enlarge the first ClientHello to every backend, before its group is remembered, from 230 to 1452 bytes plus ALPN and longer server names. That no longer fits one packet on common networks, and an old backend or middlebox may drop it. Listing the hybrid last by default would keep that ClientHello at 232 bytes, but a backend that insists on the hybrid would then cost an extra round trip until its group is remembered. Neither default would make a deployment post-quantum throughout, because DTLS and the connections built outside the TLS policy stay classical on the ordinary build. Separate inbound and outbound lists would change this decision: a listener could then accept the hybrid by default without any effect on backend connections.

### Server Cipher Order

When `FERRUM_TLS_PREFER_SERVER_CIPHER_ORDER` is `true` (the default), the gateway's configured suite order wins over the client's for both TLS 1.2 and TLS 1.3; when `false`, the client's order wins.

```bash
# Let server choose (recommended, default)
export FERRUM_TLS_PREFER_SERVER_CIPHER_ORDER="true"

# Let client choose
export FERRUM_TLS_PREFER_SERVER_CIPHER_ORDER="false"
```

### Verifying TLS Policy

The gateway logs selection counts and configuration field names at startup.
Supplied selections, protocol versions and the cipher-order flag are withheld.
For example, a policy selecting two versions, one cipher suite and one group
emits:

```
TLS policy: version_count=2 (`FERRUM_TLS_MIN_VERSION`, `FERRUM_TLS_MAX_VERSION`), cipher_suite_count=1 (`FERRUM_TLS_CIPHER_SUITES`), group_count=1 (`FERRUM_TLS_KEY_EXCHANGE_GROUPS`); `FERRUM_TLS_PREFER_SERVER_CIPHER_ORDER` value withheld
```

You can also verify externally:

```bash
# Check negotiated protocol and cipher
openssl s_client -connect localhost:8443 -tls1_3

# List supported ciphers
openssl s_client -connect localhost:8443 -cipher 'ALL' -tls1_2
```

### Record-layer cipher-suite backend

The ordinary (non-FIPS) build links two implementations of every TLS cipher
suite, `ring`'s and AWS-LC's, and picks one of them for TLS over TCP once per
process. The choice is about speed only: the suites, their order, the
negotiated protocol and everything on the wire are identical either way, and
the settings above apply unchanged. QUIC packet protection is not part of the
choice: it always runs on `ring` (see [QUIC stays on `ring`](#quic-stays-on-ring)).

The selection covers every TLS-over-TCP configuration Ferrum builds (proxy and
admin listeners, backend connections, health probes, CP/DP and mesh, log
sinks) and every library client that takes rustls's process-default provider.
HTTP/3 is built from the same provider, but its packets are not protected by
the selected implementation.
PostgreSQL and MySQL config-database connections are among those clients.
A dependency that names its own provider keeps `ring`'s suites regardless; the
MongoDB config-database driver is one
([details](database_tls.md#rustls-cryptoprovider-and-key-exchange-order)).

Only the record layer of TLS over TCP moves: the AEAD and the HKDF/PRF hash a
suite carries. Key exchange, signature verification, the private-key provider,
the random source and the session ticketer stay on `ring`, and so do the QUIC
packet and header-protection keys HTTP/3 uses. DTLS is unaffected (it runs on
`dimpl`), and so is a kTLS-offloaded TCP+TLS leg after its handshake, because
the kernel then does the record layer.

**Why it is chosen per CPU.** `ring` implements AES-GCM on x86-64 with VAES
over 256-bit (AVX2) vectors. AWS-LC has an AVX-512 implementation instead and
no AVX2 VAES one, so without AVX-512 it falls back to plain AES-NI. AWS-LC is
therefore faster on some CPUs and clearly slower on others.

`FERRUM_TLS_AEAD_BACKEND` selects the backend:

| Value | Behaviour |
|-------|-----------|
| `auto` (default) | AWS-LC when **all** of these hold, `ring` otherwise: the target is x86-64 and neither Windows nor macOS (AWS-LC does not use its AVX-512 AES-GCM on either); the CPU and OS expose VAES, VPCLMULQDQ and AVX-512 F, DQ, BW and VL (the features AWS-LC itself requires before it uses that code); and the CPU is on the allow-list: AMD family 19h with those features (Zen 4) and family 1Ah (Zen 5), Intel Sapphire Rapids, Emerald Rapids, Granite Rapids and Granite Rapids-D |
| `ring` | Always `ring` |
| `aws-lc` | Always AWS-LC for TLS over TCP. Honoured even where `auto` keeps `ring`, with a startup `WARN`, because it is expected to be slower there. It does not move QUIC, which stays on `ring` |

The feature bits alone are not enough, which is why there is an allow-list.
Intel Ice Lake reports every feature above and showed no net gain when measured
(see the table below). BoringSSL avoids 512-bit registers on Ice Lake and Tiger
Lake because of downclocking and allows them again from Sapphire Rapids, and
`auto` follows the same line. Rocket Lake also has the features and has not
been measured, so it keeps `ring` too, as does any other CPU that is not on the
list.

The allow-list is the CPUs with hosted measurements behind them (AMD Zen 4 and
Zen 5, Intel Emerald Rapids and Granite Rapids; see the table below) plus two
close relatives that have none of their own: Sapphire Rapids, which shares
Emerald Rapids' core design, and Granite Rapids-D, which uses Granite Rapids'
cores. If one of those two turns out not to benefit,
`FERRUM_TLS_AEAD_BACKEND=ring` restores the previous behaviour.

**Where it helps and where it does not.** Hosted benchmark, TLS on both legs.
Each row is one job that ran the same binary on one runner with `ring` forced
and with `aws-lc` forced. The figures are AWS-LC relative to `ring`, for gateway
CPU per request and for throughput, at 10 KiB / 70 KiB / 512 KiB / 1 MiB / 5 MiB
payloads. In the rows where `auto` keeps `ring`, they are what forcing `aws-lc`
would cost. The HTTP/3 measurements are in their own table under
[QUIC stays on `ring`](#quic-stays-on-ring), because they describe a build in
which QUIC still followed the selection.

| Runner CPU | `auto` | Protocol | CPU per request | Throughput |
|------------|--------|----------|-----------------|------------|
| AMD EPYC 9V45 (Zen 5) | AWS-LC | TCP+TLS | −10% / −13% / −13% / −16% / −15% | +7% / +13% / +8% / +10% / +8% |
| AMD EPYC 9V45 (Zen 5) | AWS-LC | HTTP/2 | −5% / −7% / −8% / −7% / −9% | +8% / +3% / +4% / 0% / +2% |
| AMD EPYC 9V45 (Zen 5) | AWS-LC | gRPC | −2% / −6% / −8% / −9% / −7% | +6% / +2% / +3% / +3% / +1% |
| AMD EPYC 9V45 (Zen 5) | AWS-LC | gRPC | −1% / −6% / −7% / −9% / −11% | +4% / +3% / +2% / +4% / +6% |
| AMD EPYC 9V74 (Zen 4) | AWS-LC | gRPC | +1% / −3% / −5% / −6% / −7% | +3% / +1% / 0% / +1% / +2% |
| Intel Xeon 6975P-C (Granite Rapids) | AWS-LC | TCP+TLS | −4% / −6% / −8% / −8% / −9% | +2% / +7% / +3% / +2% / +3% |
| Intel Xeon 8573C (Emerald Rapids) | AWS-LC | HTTP/1.1 over TLS | −1% / −4% / −7% / −7% / −9% | +6% / +2% / +3% / +2% / +3% |
| Intel Xeon 8573C (Emerald Rapids) | AWS-LC | HTTP/2 | +1% / −1% / −4% / −4% / −4% | −1% / +4% / +1% / +1% / +3% |
| AMD EPYC 7763 (Zen 3, no AVX-512) | `ring` | TCP+TLS | +17% / +28% / +30% / +33% / +40% | +1% / −14% / −10% / −12% / −11% |
| AMD EPYC 7763 (Zen 3, no AVX-512) | `ring` | HTTP/1.1 over TLS | +8% / +18% / +30% / +36% / +39% | +2% / −9% / −12% / −17% / −13% |
| AMD EPYC 7763 (Zen 3, no AVX-512) | `ring` | HTTP/1.1 over TLS | +8% / +17% / +32% / +32% / +35% | 0% / −8% / −13% / −12% / −11% |
| AMD EPYC 7763 (Zen 3, no AVX-512) | `ring` | HTTP/2 | +11% / +19% / +26% / +28% / +30% | −1% / −9% / −10% / −13% / −12% |
| Intel Xeon 8370C (Ice Lake) | `ring` | TCP+TLS (earlier run) | +4% / −6% / −5% / −4% / −3% | −5% / +5% / −1% / −2% / −4% |

Every job except the Ice Lake one also ran a third arm with `auto`. It selected
the backend shown and tracked the faster of the two forced arms. Two arms
running the same code differed by up to about 5% in single cells of these runs
(7% in one), so a smaller difference in the table is not evidence either way.

- It helps bulk transfer most on Zen 5: 10–16% less gateway CPU per request and
  7–13% more throughput for TCP+TLS, and 6–11% less CPU for HTTP/2 and gRPC from
  70 KiB up. The gain is smaller on Zen 4 (3–7% for gRPC from 70 KiB up),
  Emerald Rapids (4–9% for HTTP/1.1 over TLS from 70 KiB up, about 4% for HTTP/2
  from 512 KiB up) and Granite Rapids (4–9% for TCP+TLS).
- It does little for small responses. On the CPUs where `auto` selects AWS-LC,
  the 10 KiB HTTP and gRPC results are within noise except on Zen 5, where
  HTTP/2 used about 5% less CPU. The handshake, framing and syscalls dominate at
  that size and those do not move.
- It does not apply to HTTP/3. QUIC packet protection stays on `ring` on every
  CPU, because AWS-LC's measured slower there even where it wins for TCP (next
  section).
- On Ice Lake the CPU saving did not turn into throughput, which was lower at
  four of the five sizes, so `auto` keeps `ring` there.
- Without AVX-512 AWS-LC is slower at every size and on every TCP protocol:
  8–40% more gateway CPU per request and up to 17% less throughput on Zen 3.
  That is the case `auto` exists to avoid and the reason `aws-lc` logs a
  warning there.
- The CPU model is not enough on its own. One runner reported an EPYC 9V74 with
  the AVX-512 features absent, because the VM did not expose them, and AWS-LC
  cost 9–14% more CPU per request there (an HTTP/3 job, from when QUIC followed
  the selection). `auto` reads the features the process can actually use, so it
  kept `ring` on that machine and chose AWS-LC on the other 9V74s.
- Nothing changes on non-x86-64 targets, on Windows or on macOS.

The selection is made once, when the crypto provider is installed, and cannot
change without a restart. It is recorded at startup at INFO:

```
TLS record-layer cipher suites: backend=aws-lc, requested=auto, reason=cpu-qualified, target=x86_64, cpu_vendor=amd, cpu_family=26, cpu_model=2, avx512_aes_gcm_features=present, quic_packet_protection=ring
```

`backend` is what serves TLS over TCP. `quic_packet_protection` is what
protects QUIC packets: `ring` on the ordinary build whatever `backend` says,
and `aws-lc-fips` on a FIPS build. `reason` is one of `cpu-qualified`, `cpu-features-missing`,
`intel-pre-sapphire-rapids`, `cpu-not-listed`, `not-x86-64`, `windows-target`,
`apple-target`, `operator-override` or `fips-build`. INFO is hidden at the default
`FERRUM_LOG_LEVEL=warn`; `FERRUM_LOG_LEVEL=warn,ferrum_edge::fips::aead_backend=info`
shows this record alone. A process that never ran the gateway's provider
bootstrap, such as a test or an embedding, writes no record; on the ordinary
build its selection reads `not-bootstrapped` and its provider is ring's, and on
a FIPS build it reads `fips-build` as it always does.

Because the provider is installed before `ferrum.conf` is read, the variable
must be set in the process environment. `ring` or `aws-lc` that appears only in
`ferrum.conf`, or only through an external secret source, is refused at startup
and by `ferrum-edge validate` with a message that says so; it is never silently
ignored. `auto` there is accepted, because it asks for what the process already
did.

`ferrum-edge health` is the one command that does not read the variable. It
exits before the provider is bootstrapped and builds its probe client on the
build's baseline provider (`ring` on the ordinary build), so the variable,
valid or not, has no effect on it.

On a FIPS build every cipher suite comes from the AWS-LC FIPS module, QUIC
packet protection included, and `ring` is not linked. `auto` and `aws-lc`
change nothing there, and `ring` is refused. See [FIPS mode](fips.md).

#### QUIC stays on `ring`

On the ordinary build QUIC packets are always protected by `ring`: the packet
AEAD and the header-protection cipher. `FERRUM_TLS_AEAD_BACKEND` does not
change that, and neither does an explicit `aws-lc`; no setting moves QUIC to
AWS-LC. It covers every QUIC connection the gateway makes or accepts:

- the HTTP/3 frontend listener: proxied requests, the CONNECT-UDP tunnels that
  ride it, and the QUIC configuration a certificate reload rebuilds;
- HTTP/3 backend connections: proxied requests, pool warmup and backend
  capability probes, in every mode that proxies, mesh included.

The UDP stream proxy forwards QUIC datagrams without decrypting them, so it is
not affected either way.

The reason is a measurement. QUIC packets are about 1.2 KiB, and on the CPUs
where `auto` selects AWS-LC, HTTP/3 was slower with AWS-LC's packet protection
than with `ring`'s, while every TCP protocol was faster. The first HTTP/3 job
(two paired samples, Zen 4) read as no change; two jobs with six paired
samples each resolved it. Each row is one job on one runner, the same binary
with `auto` (QUIC on AWS-LC at the time) against `ring`, mean of the paired
ratio at 10 KiB / 70 KiB / 512 KiB / 1 MiB / 5 MiB:

| Runner CPU | QUIC packet protection compared | CPU per request | Throughput |
|------------|---------------------------------|-----------------|------------|
| AMD EPYC 9V74 (Zen 4) | AWS-LC against `ring` | +5.3% / +4.0% / +3.8% / +3.4% / +2.8% | −3.8% / −2.8% / −3.0% / −2.6% / −1.8% |
| AMD EPYC 9V45 (Zen 5) | AWS-LC against `ring` | +2.3% / +1.7% / +3.6% / +4.5% / +3.9% | −1.9% / −0.9% / −3.0% / −3.9% / −3.1% |
| AMD EPYC 9V74, AVX-512 hidden from the VM | `ring` against `ring` (control) | within ±1.3% | within ±0.6% |
| AMD EPYC 7763 (Zen 3, no AVX-512) | `ring` against `ring` (control) | within ±1.3% | within ±0.6% |

The standard error of each cell in the first two rows is 0.5 to 1.3 points.
Earlier two-pair jobs with `aws-lc` forced showed the same direction on
CPUs without AVX-512: 9–19% more CPU per request on a Zen 3 and on a Zen 4
whose VM hid AVX-512. Intel CPUs on the allow-list were not measured for
HTTP/3. Where in QUIC the extra cost arises was not profiled.

With QUIC kept on `ring`, the same comparison (`auto` against `ring`, six
paired samples per job) shows no HTTP/3 loss, and TCP keeps its gain. The
figures are means of the per-job results, ± their standard error, at the same
five sizes:

| Jobs | Protocol | CPU per request | Throughput |
|------|----------|-----------------|------------|
| 5 (two Zen 4, three Zen 5) | HTTP/3 | −1.2% / −0.9% / −1.1% / −1.0% / −0.5% (±0.4 to 1.4) | +1.5% / +1.0% / +1.5% / +1.0% / +0.4% (±0.5 to 1.7) |
| 3 (Zen 4) | TCP+TLS | −2.6% / −5.9% / −7.4% / −7.7% / −8.8% (±0.0 to 0.9) | +1.0% / +2.4% / +3.0% / +2.8% / +2.9% (±0.2 to 1.2) |

The largest HTTP/3 difference, about 1% in `auto`'s favour at 10 and 70 KiB, is
about two standard errors from zero and is not claimed as a gain.

What still follows the selection inside a QUIC connection is the TLS 1.3
handshake's key schedule and transcript hash, which run once per connection
and per key update, not per packet.

## Integration with Load Balancers

When using load balancers:

1. **TLS Termination at Load Balancer**: Configure HTTP mode on the gateway and include the load balancer in `FERRUM_TRUSTED_PROXIES` so its `X-Forwarded-Proto: https` preserves the browser-facing secure scheme
2. **TLS Pass-Through**: Configure HTTPS/mTLS mode on gateway
3. **Health Checks**: Ensure health checks work with your TLS configuration

## Session Resumption

Session resumption saves one round trip when a client reconnects. Whether an
inbound listener offers it depends on client-certificate verification:

| Listener | Resumption |
|---|---|
| Does not verify client certificates | Enabled |
| Verifies client certificates (required, or optional on a permissive mesh listener) | Disabled; every new connection is a full handshake |

A resumed TLS 1.2 or TLS 1.3 session restores the client certificate from the
session and never runs the client-certificate verifier. That verifier is what
checks, for each new connection, the validity period of the client certificate
and its intermediates, the enforced CRLs and their `nextUpdate`, and the
currently accepted client CA. Every listener that verifies client certificates
therefore disables TLS 1.3 tickets, TLS 1.2 session tickets and the TLS 1.2
session-ID cache, whatever its CRL and live-reload settings: frontend HTTPS and
HTTP/2, terminated TCP+TLS, HTTP/3, admin HTTPS, control-plane gRPC, and mesh
inbound with either a SPIFFE or an operator CA. DTLS listeners do not implement
resumption at all.

The cost is one full handshake for each new mTLS connection. Requests on an
established connection do not pay it, so keep connections open (HTTP keep-alive,
HTTP/2, HTTP/3) where clients connect often.
[Client-Certificate Authorization Lifetime](#client-certificate-authorization-lifetime)
describes how authorization on a long-lived connection is bounded.

Where resumption is enabled:

- TLS 1.3 uses stateless tickets whose keys rotate automatically.
- TLS 1.2 uses the same tickets and a stateful session-ID cache bounded by
  `FERRUM_TLS_SESSION_CACHE_SIZE`.
- HTTP/3 with server 0-RTT enabled uses the bounded stateful cache instead of
  tickets, because rustls requires stateful resumption for early data. 0-RTT is
  disabled by default because of replay risk, and is never used on an mTLS
  listener.

## Migration Guide

### From HTTP to HTTPS

1. Obtain server certificate and private key
2. Set `FERRUM_FRONTEND_TLS_CERT_PATH` and `FERRUM_FRONTEND_TLS_KEY_PATH`
3. Update client applications to use HTTPS URLs
4. Test thoroughly before production deployment

### From HTTPS to mTLS

1. Obtain or create client CA certificate
2. Set `FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH`
3. Issue client certificates to authorized clients
4. Update client applications to present certificates
5. Enable mTLS once clients are ready: with a client CA bundle configured, every HTTPS client must present a valid certificate (there is no optional-certificate mode), so roll it out on a separate listener or gateway first if some clients are not yet ready

## ACME Auto-Renewal Requires Frontend TLS Live Reload

`FERRUM_ACME_AUTO_RENEW_ENABLED=true` renews certificates **into the ACME
certificate store**. Renewal needs a binary built with the optional `acme`
Cargo feature. Published release images and binaries are built with
`--features cloud-secrets` only, so they can import ACME certificates and serve
`acme://` sources but cannot order or renew them; build with
`docker build --build-arg FEATURES=acme,cloud-secrets .` or `cargo build --release --features acme,cloud-secrets` (to replace an `-ebpf` or `-ebpf-tools` image, build the matching Dockerfile target, `runtime-ebpf` or `runtime-ebpf-tools`, with `--build-arg FEATURES=acme,cloud-secrets,ebpf`)
to use renewal. Only `database`, `file`, and `dp` modes run the renewal
scheduler; every other mode (`mesh`, `cp`, `injector`, `node_agent`, `migrate`)
refuses the flag at startup and in `ferrum-edge validate` rather than accepting
it and never renewing. Mesh mode treats operator frontend TLS as static input
with no live reload, so it renews out of band. Getting the renewed leaf in
front of clients is a separate step, and it is not automatic:

1. A successful renewal commits the new material under the lease fence and then
   asks every TLS surface that registered a *force-reload sender* to rebuild.
2. Only surfaces with a registered sender are notified; an unregistered surface
   is silently skipped.
3. The proxy HTTPS/H2/H3 and admin HTTPS surfaces register their sender
   **exclusively from inside the frontend live-reload watcher**, and that watcher
   is not built at all when `FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED` is `false`
   (its default).

With auto-renew on and live reload off, renewals therefore succeed in the logs
and in `acme-certificates.json` while every client keeps receiving the previous
leaf — until it expires and HTTPS fails with the correct certificate already on
disk.

Ferrum **refuses to start** in that configuration rather than serving it. When
`FERRUM_ACME_AUTO_RENEW_ENABLED=true` and any of `FERRUM_FRONTEND_TLS_CERT_SOURCE`,
`FERRUM_FRONTEND_TLS_KEY_SOURCE`, `FERRUM_ADMIN_TLS_CERT_SOURCE`, or
`FERRUM_ADMIN_TLS_KEY_SOURCE` resolves to an `acme://` URI, startup and
`ferrum-edge validate` fail unless `FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED=true`.
The message names both variables and the offending source. Either set the
live-reload flag, or turn auto-renew off and renew out of band. The admin HTTPS
listener has no live-reload flag of its own: it shares
`FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED` with the proxy frontend.

A file-backed, `managed://`, or provider-URI serving source is unaffected — the
ACME scheduler does not renew it — and so is a deployment that simply leaves
`FERRUM_ACME_AUTO_RENEW_ENABLED=false`.

Gateway-API multi-certificate listeners are outside this check: their
certificates arrive in the control-plane config snapshot and the data plane
rebuilds the whole SNI resolver on each delivery, so they never depend on the
force-reload registry.

As a residual safety net for anything the startup check cannot see (a surface
registered later, or a sender that has since closed), a renewal that commits new
material but reaches no surface logs a `warn!` naming the certificate; a renewal
that does reach one logs the accepted surfaces at `info!`.

## Managed TLS And ACME Across Multiple Replicas

Admin-managed TLS records (`managed://`), ACME certificates/orders/accounts
(`acme://`), and the ACME renewal claims all live as JSON documents under
`FERRUM_TLS_MANAGED_STORE_PATH`. Several gateway instances may share that
directory.

### Deployment contract

- **Shared writable volume — supported.** Point every replica's
  `FERRUM_TLS_MANAGED_STORE_PATH` at the same directory on a filesystem that
  supports POSIX advisory locks (`flock`) — a local volume, a
  `ReadWriteMany` block/POSIX volume, or a host path shared by co-located
  pods. Reads are revalidated against the file on every access and writes are
  serialized read-modify-writes, so replicas see each other's records and
  interleaved updates never overwrite one another.
- **Per-replica (unshared) storage — single-writer only.** With per-pod
  volumes there is no shared state to coordinate: a record uploaded through
  replica A simply does not exist on replica B, and B can reject a config that
  A can serve. Run exactly one instance with admin mutations and auto-renew
  enabled, or move to a shared volume.
- **Network filesystems without working advisory locks** (some NFS setups)
  are not supported: mutual exclusion depends on `flock`, and without it the
  store degrades to the unsafe whole-file-rewrite behaviour.

### What is coordinated

| Concern | Mechanism |
| --- | --- |
| Cross-instance visibility | Every read revalidates the document against the file's replacement identity and re-reads on change. `managed://` / `acme://` source polling (`FERRUM_SECRET_REFRESH_INTERVAL_SECONDS`, or a per-source `?poll=`) therefore picks up another replica's rotation through the ordinary reload path. |
| Managed JWKS consumers | `jwks_auth` / `oidc_relying_party` providers with `jwks_source: managed://jwks/<id>#jwks` re-read the record every `jwks_refresh_interval_secs` (900 seconds for `oidc_relying_party`) and on an unknown `kid`, not at `FERRUM_SECRET_REFRESH_INTERVAL_SECONDS`; the replica that served a `/admin/tls/jwks` write re-reads before the write returns. A record the store no longer holds withdraws every key on every replica that reads it; a store a replica cannot read keeps its last-read keys for at most `jwks_max_stale_seconds`. See [plugins.md](plugins.md#managed-jwks-records). |
| Read availability | Reads never wait on the writer lock. Publication is fsync + atomic replacement of the destination (`rename(2)` on Unix; `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH` on Windows), so a reader observes one complete generation or the other and its next read detects the newer one. The destination is never unlinked first, so it is never observably absent — an absent store document reads as an empty one. Challenge lookups and admin reads cannot be stalled by a slow writer. |
| Runtime isolation of blocking work | Every mutation is a synchronous read-modify-write that can wait on the advisory lock for up to `FERRUM_TLS_STORE_LOCK_TIMEOUT_SECONDS`. Admin managed-TLS/ACME writes, account-credential mirroring, failed-order persistence, and every lease operation (acquire, heartbeat, fenced commit, refresh, release) therefore run on the blocking pool, never on a Tokio worker, so a contended or wedged shared volume cannot stall request serving. A write that cannot be driven to a conclusion is reported as a server error, never as success. Reads stay on the runtime because they take no lock. |
| Lost-update prevention | Each mutation takes an exclusive advisory lock on a sidecar `.<file>.lock`, re-reads the authoritative document under that lock, applies the change, and republishes atomically. Create-without-overwrite and cross-kind ID conflicts are evaluated against authoritative state, so a concurrent create returns `409` rather than silently replacing another instance's record. An Admin API `If-Match` on a managed or ACME certificate record write is evaluated in the same locked read-modify-write, so of two operators rotating one record from the same read exactly one commits and the other gets `412` (see [Conditional managed TLS writes](admin_api.md#conditional-managed-tls-writes)). |
| Single renewer | Before renewing a certificate, an instance must win that certificate's claim in `tls-leases.json`. Exactly one holder is granted at a time — a live claim excludes *every* other acquirer, including one presenting the same instance identity — so two replicas cannot create duplicate orders or collide on challenge state. The claim is what excludes a second renewer; a persisted in-flight order never is. Every due certificate goes through the claim attempt first, and the authoritative order is read only by the winner. |
| Ownership for the whole operation | The winner heartbeats its claim at a third of the TTL for as long as the renewal runs, and every stretch of external work (account/order calls, the DNS-01 publication hook, the propagation wait, authorization polling, finalization, certificate download, and the DNS-01 *cleanup* hook) is cancelled if the claim is lost — so a superseded instance never retracts `_acme-challenge` records the new owner is about to revalidate. The cleanup hook additionally *refreshes* the claim under the lease store's own lock before it starts, rather than relying on the heartbeat having already published the loss: a takeover lands in the table before any beat has had a reason to notice it, and a retraction that is ready to run would otherwise complete inside that gap. Refreshing rather than merely re-reading also means the hook starts on a full TTL — a claim confirmed with a sliver of lifetime left could legally expire and be taken over between the check and the hook's first poll. A refresh that cannot be granted (taken over, expired, or a store error) abandons the renewal. |
| Fenced store commits | Each account/order/certificate write runs *while the lease table's exclusive lock is held*, after re-verifying holder, fence, and liveness under that lock. Acquisition and takeover block on the same lock, so a superseded instance cannot land a stale write alongside the new owner's — a before/after ownership check would detect that race but could not undo it. Final renewal publication persists the already-CA-valid order as `Valid` first and always attempts the certificate store second inside that same lease fence, even when the order write fails or is refused. The `Valid` write is a compare-and-set on the order exactly as the renewal read or created it, through the same order lifecycle table as Admin finalize: the lease fences other renewers but not the Admin API, so an order an operator deleted, overwrote, or finalized mid-renewal, one that is already terminal, or one a newer active order for the certificate now supersedes is left exactly as it is — never recreated or overwritten. The lease document itself is never rewritten by a commit, so a target-store error propagates without disturbing any holder's claim. The lock is held only across the synchronous write(s), never across a network call, hook, or sleep. Both writes succeed: reload is requested and the renewal counts as renewed. Order succeeds and certificate fails: no reload; prior material remains due; the now-`Valid` order does not block a later retry. Order fails and certificate succeeds: new material is authoritative and reload is requested, but the renewal is still reported as failed; the published certificate's exact non-empty `order_url` is durable completion evidence so a matching stale `Pending`/`Ready`/`Processing` order is not treated as active on a later scan. Both fail: no reload and an explicit combined failure (that storage-outage case may remain fail-closed). Order no longer current (refused, nothing written) and certificate succeeds: the CA has issued and nothing failed, so new material is authoritative, reload is requested, and the renewal counts as renewed (with a warning); a still-active order carrying the same `order_url` is cleared by the published certificate as above, while a replacement order for a different CA order stays active. Order no longer current and certificate fails: no reload and an explicit failure; prior material remains due. Lease loss before entering the fence performs neither write. |
| Crash recovery | A claim carries `expires_at` (`FERRUM_ACME_RENEWAL_LEASE_TTL_SECONDS`) and a monotonic fence. A dead holder runs no heartbeat, so the claim expires and another replica takes over; the dead holder's fence is stale, so it can no longer renew or release the claim if it comes back. The successor then **resumes that holder's authoritative persisted order** rather than skipping the certificate or ordering it again, including the window after the prior holder's finalize request already landed: the certificate key and CSR are generated during preparation and persisted with the order, so a `processing` or `valid` order is retrieved and paired with that key instead of being finalized a second time — see "Resuming a crashed renewer's order" below. |
| Fail-closed ambiguity | A lock that cannot be taken within `FERRUM_TLS_STORE_LOCK_TIMEOUT_SECONDS`, a malformed value for that setting, an unreadable, unparseable, or **oversized** document, an unreadable lease table, or any heartbeat error is an error. Admin mutations fail, HTTP-01/TLS-ALPN-01 challenges are not served from stale state, and the renewal is abandoned rather than run twice. A store that is merely *missing* is a successful empty store — that is a real answer, not a failure — but a store that cannot be opened or parsed is never reported as an empty one. Oversized candidate writes fail before rename and leave the previous authoritative generation intact. |
| Durable-state bounds | Each shared JSON document is capped by `FERRUM_TLS_STORE_MAX_DOCUMENT_BYTES` (bounded read through `limit+1`, serialize-then-reject before publication). Managed creates stop at `FERRUM_TLS_MANAGED_MAX_RECORDS`; ACME certificate/account creates stop at `FERRUM_TLS_ACME_MAX_CERTIFICATES` / `FERRUM_TLS_ACME_MAX_ACCOUNTS` while overwrite/delete remain available. Terminal ACME order history is pruned under the exclusive mutation to `FERRUM_TLS_ACME_TERMINAL_ORDER_HISTORY` per certificate and never removes pending/ready/processing orders (and so the finalization material crash recovery needs), current certificates, or active account credentials. `tls-events.json` is bounded before buffering/parsing and compacted atomically to its configured capacity. Leases keep their existing expiry retention under the common byte ceiling. Fixed-cardinality metrics (`ferrum_tls_store_*`) expose bytes/counts/prunes/refusals without IDs, domains, paths, or accounts. |
| Oversized-file recovery | Quarantine or replace the oversized document with a known-good backup from the shared volume. Do not truncate live material in place and do not empty a store that still holds active certificates or recoverable ACME finalization packages. Diagnostics and metrics stay secret-safe. |

### Resuming a crashed renewer's order

An ACME renewal persists its order before it can finish it. A holder that dies
after that fenced write — but before the final certificate/order publication —
leaves an authoritative order behind in `pending_challenges`, `ready`, or
`processing`. Its claim then expires and a successor takes over.

If the CA reports the order itself as terminally `invalid`, the scheduler marks
that unchanged active order `failed` inside the still-held renewal lease fence.
Admin finalize applies the same rule and the same compare-and-set: it records
`failed` only for an observed `invalid` order, and its `valid` write lands only
on the exact order snapshot it read before its CA I/O, so a renewal that
completed the order, an operator delete, or any other write in that window wins.
The next due scan plans a new order; normal terminal-history pruning applies.
Timeouts, network errors and other failures without an observed invalid order
leave the existing order resumable. A lost claim, operator update, deletion or
newer order prevents the stale failure write. Certificate material is retained
and no reload is requested on this failure path. Fix the validation problem
(such as HTTP-01 reachability or DNS-01 publication) so the next order can pass.

The successor **finishes that same order**. It never treats the leftover record
as a reason to skip the certificate (which would wedge renewal permanently,
since the record outlives the claim that produced it) and never creates a second
order with the CA while the original remains active:

- **The finalization material is generated first and persisted with the order.**
  The certificate private key and the CSR are produced during *preparation* —
  before the order is created with the CA and before the fenced order upsert —
  and are stored in the order record. This is what makes the post-finalize crash
  window recoverable at all. The ACME client's own convenience finalization
  generates a key *inside* the finalize call and only hands it back after the
  finalize POST has already succeeded, so a renewer that dies in that window
  would leave the CA issuing a certificate whose only matching key died with the
  process — and RFC 8555 does not allow a second finalize for an order that has
  left `ready`, so the successor could not re-key it either. Ferrum therefore
  finalizes with the persisted CSR and publishes against the persisted key.
- **Completion follows the CA's current state, not Ferrum's last-persisted one.**
  The order is re-fetched from the directory after the account is restored, and:
  - `pending` — each challenge endpoint is validated; a challenge that is still
    `pending` is notified ready once, while a challenge already `processing` or
    `valid` is left alone (a crashed holder can leave the order pending with a
    challenge already in flight), an `invalid` challenge fails closed, and the
    order is polled to `ready` under `FERRUM_ACME_RENEW_POLL_TIMEOUT_SECONDS`,
    then finalized once. An authorization that is already `valid` (the CA
    reused it, RFC 8555 §7.1.3, possibly validated with a different challenge
    type) needs no challenge and is skipped, at preparation and at completion;
    an `invalid`, `expired`, `revoked` or `deactivated` authorization fails
    closed. An order whose authorizations were all valid when it was prepared
    records no challenge and resumes without one; meeting a pending
    authorization on such an order fails closed;
  - `ready` — exactly one finalize request is sent, carrying the persisted CSR;
    no key or CSR is ever generated at this point;
  - `processing` — the crashed renewer's finalize already landed, so **no second
    finalize is sent**; the certificate is polled for and paired with the
    persisted key;
  - `valid` — likewise no finalize; the certificate is retrieved and paired with
    the persisted key;
  - `invalid`, or an unusable/malformed state, fails closed.
- **Missing or corrupt material fails closed.** A resumable order that no longer
  carries a usable key/CSR is not completed, not replaced with a second CA
  order, and never re-keyed after the fact. Usability is checked before any
  directory request: the package must contain exactly one parseable private key;
  multiple keys or malformed trailing PEM input are rejected. The CSR DER must
  consume its entire input and verify its proof-of-possession signature, the
  private-key public SPKI must match the CSR SPKI, and the CSR DNS SAN set must
  exactly match the order's normalized domains (including wildcards; non-DNS
  SANs and duplicate/ambiguous names fail closed). It fails before the DNS-01
  hook or any directory request runs, and the record is left intact for
  inspection. Renewal diagnostics may identify the order, while the Admin API
  uses a fixed `400`; neither describes the material. The
  persisted finalization key and CSR never appear in a log, an error, a `Debug`
  rendering, or an Admin response: the material is deliberately absent from
  `AcmeOrderSummary` (so the Admin order shape and `openapi.yaml` are unchanged
  by it) and its `Debug` is a fixed placeholder. Existing authenticated order
  summaries continue to expose the documented challenge-setup fields; account
  credentials remain excluded.
- **Retention is tied to resumability.** The material is dropped in the same
  write that sets the order `Valid` or `failed`, which is exactly when the order
  stops being resumable (both are terminal, so a later scan plans a fresh order
  with fresh material, and a terminal order can never be finalized again). Every partial-publication outcome stays recoverable: those
  where the order write lands reach `Valid` and no longer need it, and those
  where the order write fails or is refused as no longer current never touch
  the stored record, so whatever order is stored — the still-active original
  or an operator's replacement — keeps the material its successor needs.

- **Claim first, decide second.** The per-certificate claim is attempted for
  every due certificate. Only after winning it is the latest authoritative order
  re-read. A replica that is not the renewer is turned away by lease denial and
  never selects an order at all.
- **Completed work is still recognised.** If the published certificate's exact,
  non-empty `order_url` matches the leftover order, that order is finished work
  (the material-published-but-`Valid`-write-failed case above) and a fresh order
  is planned instead. A different URL, an empty URL, a missing URL, or a missing
  certificate record is not completion evidence.
- **The order's own challenge type is used**, inferred from the challenge
  records it actually carries — not from whatever
  `FERRUM_ACME_RENEW_CHALLENGE_TYPE` is set to now. Exactly one non-empty
  challenge family is required; no families or more than one is an explicit
  failure and the order is left untouched. Diagnostics name the order id only,
  never a token, key authorization, or account credential.
- **HTTP-01 and TLS-ALPN-01 need nothing republished.** The shared challenge
  resolvers answer out of the order store for any order still in an active
  status, so the prior renewer's tokens keep being served while the successor
  polls for completion.
- **DNS-01 is re-presented through the hook.** Those records live in the
  operator's DNS provider, so the successor republishes the stored challenges
  with `FERRUM_ACME_DNS01_HOOK_COMMAND`, honours
  `FERRUM_ACME_DNS01_PROPAGATION_SECONDS`, and runs the same lease-guarded
  cleanup afterwards. **A resumed DNS-01 order therefore requires the DNS hook
  to still be configured.** If it is not, the order is skipped explicitly — it
  is not deleted, not marked complete, and not counted as renewed — and the
  certificate stays due until a hook is configured again.
- **Losing the claim mid-resume abandons the work** at exactly the points a
  newly prepared renewal does: no further store writes, no DNS cleanup, no
  reload.

Order age is deliberately not consulted. Lease ownership plus persisted state is
the whole recovery authority.

### Operational notes

- Store files (including `tls-leases.json` and the `.lock` sidecars) are
  created with owner-only permissions on Unix. The lease table holds only
  instance identities and timestamps — no certificates, keys, or account
  credentials.
- Managed TLS, ACME certificate/order/account, lease, and event stores create
  missing Unix directories, including missing parents, with mode `0700` in the
  creation syscall. Ferrum never changes the process umask or chmods a directory
  afterward. A stricter umask may cause creation to fail; it never causes Ferrum
  to widen permissions. Failed creation may leave empty private parents for the
  operator to inspect; Ferrum does not sweep or remove unrelated files.
- The configured store-directory leaf must be a real directory, not a symlink
  (including dangling links or links written with a trailing slash/dot). New
  directories are opened relative to their parent descriptor with `O_NOFOLLOW`,
  checked for effective-user ownership and mode `0700`, and compared with the
  named directory's device/inode. Detected replacement, unreadable metadata,
  and unsafe concurrent creation fail closed without modifying the replacement.
  An already-existing legitimate permissive leaf remains **warning-only** and
  is left unchanged, as are all pre-existing ancestors.
- **Operators own the existing ancestor chain and filesystem policy.** Keep
  store paths beneath directories that untrusted users cannot rename or modify;
  tighten existing leaf/ancestor modes and review ACLs, inherited ACLs, mount
  semantics, and shared-volume ownership. Existing ancestor symlinks are allowed
  and must be trusted. These checks secure creation and detect observed
  substitution; they do not pin the path for the store's lifetime. Stores still
  use pathnames after the helper returns, so subsequent replacement by an actor
  with ancestor write access is outside this guarantee. A same-UID or privileged
  actor can also substitute an indistinguishable private directory before it is
  opened. Unix mode checks are not an ACL audit, and non-Unix directory creation
  retains the platform's ordinary permission behavior.
- `FERRUM_TLS_STORE_INSTANCE_ID` pins a stable, attributable identity for this
  replica's claims (for example the pod name). It does **not** let a restarting
  replica reclaim its own still-live claim: a live claim excludes every
  acquirer, because two processes can legitimately present the same identity
  (a duplicated setting, or an overlapping rolling replacement) and letting the
  newcomer in would start a second renewal while the first is still mid-ACME.
  A restarted replica waits out the previous claim's expiry, which is the same
  path a crash takes. The value is validated, never sanitized: an empty,
  overlong (>128 characters), or otherwise disallowed value fails startup of
  the store rather than being silently folded onto another identity. Permitted
  characters are `A-Z a-z 0-9 - _ . :`. Leave the setting unset for a generated
  per-process identity, which is always valid and always distinct.
- `FERRUM_ACME_RENEWAL_LEASE_TTL_SECONDS` does not have to cover a whole ACME
  cycle, because the heartbeat extends the claim while the renewal runs; it has
  to cover one heartbeat interval (a third of the TTL) plus scheduling slack,
  and it is how long a *crashed* holder's certificate stays unrenewable. The
  TTL alone guarantees nothing, because ACME does not fence side effects for
  Ferrum; the heartbeat plus cancel-on-loss is what bounds overlap between
  renewers.
- **DNS-01 hook cancellation stops the process Ferrum started, not its
  descendants.** A DNS-01 hook is a child process, and cancelling the renewal
  cancels it: the hook is spawned with kill-on-drop, so losing the claim
  terminates the running hook instead of leaving it free to publish or retract
  `_acme-challenge` records the new owner depends on. That guarantee covers the
  **direct child**. A hook that forks detached descendants — a backgrounded
  provider client, a shell wrapper that returns before its work finishes — is
  outside Ferrum's reach on every supported platform, because only the hook
  itself can put that work in a process group or job object. Write hooks that
  do their work in the foreground; if a hook must spawn background work, make
  it idempotent and safe to interleave with another replica performing the same
  publication.
- **An abandoned renewal releases its claim off the runtime.** Normal
  completion settles the heartbeat and then awaits the release, so the claim is
  observably free when the renewal returns. An *abandoned* renewal — an early
  return, a panic, a cancelled scheduler — cannot await anything, so the release
  is handed to the blocking pool instead of running inline; a lock-taking
  release on a Tokio worker would park that worker for up to
  `FERRUM_TLS_STORE_LOCK_TIMEOUT_SECONDS`. If it cannot be scheduled at all the
  claim is simply not released and lapses at `expires_at`, which is the same
  path a crash takes. Never releasing is safe; stalling the runtime is not.
- Managed TLS and ACME admin endpoints use the non-topology admin write gate
  (read-only mode and database-unavailable) only. They deliberately do not
  acquire a config-database write-topology pin and are not gated by
  `FERRUM_DB_FAILOVER_ALLOW_WRITES`: these stores are independent of the
  configuration database, and slow ACME network work must not defer database
  failover or failback.
