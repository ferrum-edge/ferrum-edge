# Backend mTLS Configuration

This document explains how to configure backend TLS verification and backend mutual TLS (mTLS) in Ferrum Edge.

## Overview

Backend mTLS lets the gateway authenticate itself to backend services with a client certificate, for backends that require certificate-based authentication.

## Configuration

### Global Environment Variables

Set these environment variables to configure client certificates and CA verification for all backend connections:

```bash
# Path to CA bundle for backend TLS verification (overrides system trust store)
export FERRUM_TLS_CA_BUNDLE_PATH="/path/to/ca-bundle.pem"

# Optional source override for the CA bundle. Source values accept a path,
# file:// URI, or inline PEM beginning with -----BEGIN .
export FERRUM_TLS_CA_BUNDLE_SOURCE="file:///path/to/ca-bundle.pem"

# Path to client certificate file (PEM format)
export FERRUM_BACKEND_TLS_CLIENT_CERT_PATH="/path/to/client-cert.pem"

# Optional source override for the client certificate
export FERRUM_BACKEND_TLS_CLIENT_CERT_SOURCE="file:///path/to/client-cert.pem"

# Path to client private key file (PEM format)
export FERRUM_BACKEND_TLS_CLIENT_KEY_PATH="/path/to/client-key.pem"

# Optional source override for the client private key. With the pkcs11 Cargo
# feature, this may be a non-extractable RSA token key.
export FERRUM_BACKEND_TLS_CLIENT_KEY_SOURCE="file:///path/to/client-key.pem"
# export FERRUM_BACKEND_TLS_CLIENT_KEY_SOURCE="pkcs11://backend-rsa?pin_env=FERRUM_PKCS11_PIN"

# Disable backend TLS certificate verification (testing only)
export FERRUM_TLS_NO_VERIFY="true"
```

When both a `_PATH` and `_SOURCE` variable are set, `_SOURCE` wins and the startup warning names only the variable names, not the material. Inline PEM is redacted in debug output and hashed in backend pool keys so private-key bytes are not logged or embedded in cache identifiers.

### Custom CA Bundles

The `FERRUM_TLS_CA_BUNDLE_PATH` allows you to specify custom Certificate Authority (CA) bundles for backend TLS verification.

**How it works:**
- The CA bundle is loaded when a connection pool entry is first created for a proxy
- Works with all backend protocols: HTTP/1.1, H2, HTTP/3, gRPC, WebSocket (wss://), and TCP/TLS
- Per-proxy `backend_tls_server_ca_cert_path` takes priority over the global `FERRUM_TLS_CA_BUNDLE_PATH` / `FERRUM_TLS_CA_BUNDLE_SOURCE`

**CA Trust Fallback Chain:**

The gateway resolves backend CA trust in the following order:

1. **Explicit system roots** (`backend_tls_server_ca_cert_path: "system://"`) — verify with **only** the bundled webpki/system trust anchors. This is a *pin*, not an absence: step 3 (the global CA bundle) and the global `FERRUM_TLS_NO_VERIFY` opt-out in step 5 never apply (see below).
2. **Proxy-specific CA** (`backend_tls_server_ca_cert_path`) — verify with **only** that CA. Webpki/system roots are excluded to prevent public CAs from being trusted alongside your internal CA.
3. **Global CA bundle** (`FERRUM_TLS_CA_BUNDLE_PATH` / `FERRUM_TLS_CA_BUNDLE_SOURCE`) — verify with **only** the global CA. Same exclusivity as proxy-specific.
4. **Neither set** — verify with **bundled webpki roots** (secure default). The gateway does **not** skip verification when no CA is configured.
5. **Explicit opt-out** — `backend_tls_verify_server_cert: false` on a per-proxy basis, or `FERRUM_TLS_NO_VERIFY=true` globally, skips all certificate verification. These are the **only** ways to disable verification and should never be used in production. In `mesh` mode under `FERRUM_MESH_PRODUCTION_MODE=true`, the global `FERRUM_TLS_NO_VERIFY` / `FERRUM_ADMIN_TLS_NO_VERIFY` switches are **refused at startup/validate** (shared `EnvConfig` path, every mesh topology); other modes do not consult that flag for them. FIPS enforce independently refuses them as well.

### `system://` — pinning the built-in trust anchors

`system://` is a reserved, first-class value for `backend_tls_server_ca_cert_path`
(and `Upstream.backend_tls_server_ca_cert_path`). It differs from leaving the
field unset in three ways that matter:

- It **does not fall back to `FERRUM_TLS_CA_BUNDLE_PATH`**. Leaving the field
  unset means "no per-backend CA configured", which the chain above resolves to
  the cluster-global bundle when one is set — so a cluster-wide private CA would
  become the sole trust anchor. `system://` refuses that substitution.
- It **never inherits `FERRUM_TLS_NO_VERIFY`**. Pairing it with
  `backend_tls_verify_server_cert: false` is a config validation error.
- It **partitions backend connection pools** like any other trust identity, so a
  `system://` backend never shares a pooled connection with one verified against
  a custom CA.

It must be spelled exactly `system://`, with no path or query options, and is
only valid on a CA-bundle field — `system://corp-ca.pem` and `system://` on a
client cert/key field are both rejected at config load. It is what Gateway API
`BackendTLSPolicy` `wellKnownCACertificates: System` translates to. For Gateway API
conformance status, see [gateway_api_conformance.md](gateway_api_conformance.md).

Ferrum supports exactly one `BackendTLSPolicy.spec.targetRefs` entry, following
the Gateway API v1.5.1 recommendation while multi-target conflict/status
semantics remain undefined. Non-empty `spec.options` are not supported. These
and malformed optional field shapes are rejected fail closed rather than
silently broadening a targeted backend to plaintext.

`targetRefs[].sectionName` names a Service **port name**, and Ferrum resolves it
against the Service's actual `spec.ports`. A `sectionName` that matches no port
makes the policy fail to attach (`Accepted=False`, `reason: TargetNotFound`); it
does not silently apply elsewhere, and it does not fault the Service's other
valid ports, because the port the operator meant cannot be inferred.

BackendTLSPolicy applies only to TCP traffic (Gateway API GEP-1897). Eligibility
is decided on the **port's transport**, and a port is eligible only when its
`spec.ports[].protocol` is proven to be `TCP` — omitted counts as TCP, since
Kubernetes defaults the field, and the comparison is case-insensitive. `UDP`,
`SCTP`, and any protocol value Ferrum does not recognize are all ineligible:
GEP-1897 names UDP in its examples, but the rule it states is that the policy
configures TLS for TCP traffic, and no TLS handshake can be originated on an
SCTP or unknown-transport port.

* A policy that explicitly attaches to an ineligible port — a `sectionName`
  naming a `UDP`, `SCTP`, or unrecognized-protocol port — is rejected with
  `Accepted=False`, `reason: Invalid`. The rejection stays scoped to the port the
  `sectionName` named; sibling TCP ports keep their pre-policy behaviour.
* A Service-wide policy on a Service with **no** TCP port is rejected the same
  way: it would govern nothing, so reporting it Accepted would be a misreport.
* A Service that mixes TCP and non-TCP ports is accepted with a warning in the
  `Accepted` condition message, and the policy takes effect only on its TCP
  ports. The non-TCP ports keep their pre-policy behaviour.
* A Service declaring more than 64 ports exceeds Ferrum's bounded port index, so
  the transport of the targeted port cannot be proven and every policy targeting
  that Service is rejected fail closed.

In every rejection case, a route backend that actually selects the policy fails
closed with an HTTP 500 fault rather than originating TLS onto an ineligible
transport or falling back to plaintext. Status condition messages name the
transport from a fixed set (`TCP` / `UDP` / `SCTP` / "not a recognized Kubernetes
protocol") and never echo the raw, cluster-supplied `protocol` string.

Health probes follow the same trust policy **and the same identity** as proxy
traffic, and both are fail-closed on explicitly configured material:

* A configured backend CA is the **sole** trust anchor, so when it cannot be
  loaded or parsed — including a `caCertificateRefs` Secret whose
  `k8s://…#ca.crt` source becomes unreadable after translation accepted it — the
  probe client is not built and probes report unhealthy. Ferrum never falls back
  to the system roots for a backend pinned to a private CA, because that would
  let any publicly-trusted certificate keep a target marked healthy.
* A configured backend mTLS client certificate/key pair that cannot be loaded or
  parsed also fails the probe. Continuing anonymously would measure a different
  handshake than real requests perform: a backend that merely *prefers* client
  certificates answers the anonymous probe while refusing proxy traffic, marking
  a target healthy that no request can use. A **half-configured** pair (a
  certificate without a key, or a key without a certificate) fails for the same
  reason instead of being silently ignored.
* Both rules hold **regardless of verification mode**. Disabling verification
  (`backend_tls_verify_server_cert: false` or `FERRUM_TLS_NO_VERIFY=true`) is a
  statement about whether the peer certificate is *checked*; it is not a licence
  to ignore material the operator explicitly named. An unloadable CA or identity
  is a configuration fault and surfaces as one in both modes. This applies to the
  HTTP and gRPC probe paths alike, in their verified and no-verify branches.
* Probe diagnostics carry the material's source identifier and a failure class
  only — never certificate or key bytes.
* A backend TLS **server-name override** (`backend_tls_sni`, which
  `BackendTLSPolicy` `validation.hostname` and a DestinationRule
  `trafficPolicy.tls.sni` both project onto) is enforced by direct HTTP/2,
  gRPC over H2, native H3, reqwest HTTP/1.1, and `tcps` stream paths that
  originate backend TLS. It sets both ClientHello SNI and
  the certificate verification name while the selected target controls the
  socket destination. The override partitions HTTP-family backend pools;
  stream proxies do not pool connections. See
  [Server-name override (SNI) transport](#server-name-override-sni-transport)
  for the HTTP/1.1 dial. It is applied by **HTTP and gRPC probes** as well. A backend whose certificate is valid only for the override
  name would otherwise serve requests successfully while every probe failed name
  verification against the target host and ejected it. The probe still dials
  only the already-resolved, egress-screened target candidate, and the backend
  still sees its own authority:
  * the **HTTP** probe puts the override in the probe URL's authority — reqwest
    derives the rustls server name from the URL and exposes no per-request hook,
    the same constraint the proxy HTTP/1.1 path works around — while pinning
    that client's DNS resolver to the **real target host**, so the override
    hostname is never resolved and the socket cannot leave that target's
    screened candidate set. `Host` is sent explicitly as the real target
    authority, and that client's ALPN is restricted to `http/1.1` so the
    explicit `Host` stays authoritative — over HTTP/2 the authority is rebuilt
    from the URI, i.e. from the server name, which would show the backend the
    override instead of the target being probed. Because the pin names one
    target, an HTTPS probe with an override builds one client per target instead
    of one per upstream, and fails closed — never degrading to an unpinned,
    h2-capable client — if no DNS cache is available to pin with.
  * the **gRPC** probe sets the override as the TLS `domain_name` (verified
    branch) and as the rustls `ServerName` (no-verify branch), while tonic's
    `origin` keeps the real target authority for `:authority`.
  * **TCP** and **UDP** probes perform no TLS handshake and are unaffected.

**CA exclusivity**: When a custom CA is configured, it is the sole trust anchor. This prevents a backend pinned to an internal CA from being MITMed via any publicly-trusted certificate. If you need both internal and public CAs trusted, combine them into a single PEM bundle file.

No-verify changes handshake verification only. Ferrum still materializes and
atomically validates any explicitly declared custom CA for HTTP-family, gRPC
health-probe, DTLS, LDAP, TCP logging, and WebSocket logging clients. An empty,
malformed, or unusable selected bundle is therefore a configuration error even
when verification is disabled.

> **Trust roots — backend proxy path.**
> The proxy backend path (HTTP/1.1, H2, HTTP/3, gRPC, WebSocket, TCP/TLS) builds its trust store in-house from `webpki-roots`'s `TLS_SERVER_ROOTS` and hands the resulting `rustls::ClientConfig` to reqwest via `use_preconfigured_tls(...)`. That means the "no custom CA" fallback always uses bundled webpki on every platform — Linux, macOS, and Windows — regardless of OS keychain contents. Only the `FERRUM_TLS_CA_BUNDLE_PATH` / `_SOURCE` or per-proxy CA paths can change which roots the gateway trusts for backend traffic.

> **Trust roots — internal helper clients.**
> A few internal-helper reqwest clients (plugin outbound HTTP via `PluginHttpClient` and the plugins with their own client such as `spec_expose`, when no gateway CRL is enforced, and skip-verify health-check probes) do not take their trust roots from the proxy backend path. When `FERRUM_TLS_CRL_FILE_PATH` is configured and verification is on, `PluginHttpClient` and those plugin-owned clients instead use the shared CRL verifier over `FERRUM_TLS_CA_BUNDLE_PATH` exclusively or, without it, the bundled webpki roots: an OS-installed private CA is then **not** trusted for plugin egress, so configure it in `FERRUM_TLS_CA_BUNDLE_PATH`. Those clients use `rustls-platform-verifier`, which resolves trust roots from the **OS keychain on macOS/Windows** and from the host CA bundle on Linux (`rustls-native-certs`, typically `/etc/ssl/certs` via `ca-certificates`). Linux does **not** fall through to bundled webpki when that host bundle is missing or empty: verifier construction fails instead. `PluginHttpClient` then constructs a fail-closed client — native/built-in roots disabled, empty trust store, certificate verification still enabled — so the gateway stays up and plugin HTTPS calls fail at handshake rather than aborting the process. If even that bounded empty-trust construction fails, the shared client stays inert and outbound plugin HTTP fails closed without hanging, panicking, or restoring ambient proxy, redirects, or an unapproved crypto provider. Ambient proxy environment and redirect following stay disabled on that fallback. When the gateway DNS resolver is present, every fallback retains it so hostname resolution cannot bypass `FERRUM_BACKEND_ALLOW_IPS`; the HTTP/2 companion likewise retains prior-knowledge mode instead of downgrading h2c. Operators running the gateway locally on macOS/Windows will see helper-client TLS verified against their OS keychain unless a `FERRUM_TLS_CA_BUNDLE_PATH` / `_SOURCE` or per-plugin CA is configured (in which case the custom CA replaces the trust store wholesale, per the exclusivity rule above). Production images should still ship CA certificates so ordinary plugin HTTPS can authenticate public peers.
>
> Verified HTTPS and gRPC health-check probes are not in that helper-client group: they preconfigure rustls with the same server verifier and shared CRL snapshot as proxy backend traffic.

Backends using certificates from public CAs work out of the box with no CA configuration. Backends using internal or self-signed certificates require either a proxy-specific or global CA bundle.

**CA Bundle Format:**
```bash
# Multiple CAs can be combined in one file
cat ca1.pem ca2.pem ca3.pem > ca-bundle.pem

# Or create a single file with multiple certificates
cat > ca-bundle.pem << EOF
-----BEGIN CERTIFICATE-----
# First CA certificate
-----END CERTIFICATE-----

-----BEGIN CERTIFICATE-----
# Second CA certificate
-----END CERTIFICATE-----
EOF
```

Custom CA and client-certificate bundles are admitted atomically. Every
declared `CERTIFICATE` record must parse, every custom CA record must be usable
as a trust root, and a selected custom bundle must contain at least one
certificate. A failure rejects the complete startup/reload candidate; Ferrum
never installs only the surviving subset. That last-good retention is scoped
to this atomic candidate admission — and to a CRL candidate that fails
admission, which likewise refuses the reload before any pool is drained. It
is not a blanket guarantee for backend live reload of in-place source
changes: there, a destination whose client cert/key material no longer
builds is skipped while the reload proceeds for the rest, backend caches and
pools are cleared, and that destination's **new** connections fail until the
material is fixed (existing in-flight connections are unaffected; see the
per-destination contract under "Operational Contract for Backend TLS
Sources" below). Shared PEM admission limits each
certificate/key source to 4 MiB and each certificate bundle to 4096 records so
provider- or file-controlled input cannot drive unbounded parsing work.

### Per-Proxy Configuration

You can also configure mTLS on a per-proxy basis in your configuration files:

```yaml
proxies:
  - id: "secure-api"
    listen_path: "/api"
    backend_scheme: "https"
    backend_host: "secure-backend.example.com"
    backend_port: 443
    # Proxy-specific mTLS configuration (overrides global)
    backend_tls_client_cert_path: "/path/to/proxy-specific-cert.pem"
    backend_tls_client_key_path: "/path/to/proxy-specific-key.pem"
```

## Configuration Priority

1. **Proxy-specific configuration** takes priority over global settings
2. **Global environment variables** are used when proxy doesn't have specific mTLS config
3. **No mTLS** is applied when neither is configured

## Certificate Requirements

- **Format**: PEM encoded
- **Certificate**: X.509 certificate chain in leaf-first order. DTLS 1.2 and
  1.3 transmit the complete configured client chain.
- **Private Key**: Unencrypted private key (RSA or ECDSA), or a `pkcs11://` RSA signer URI when Ferrum is built with the `pkcs11` feature
- **Sources**: File paths and `file://` URIs must be readable by the gateway process; inline PEM must contain the full PEM block

## Usage Examples

### Example 1: Global mTLS Configuration

```bash
# Set global mTLS certificates
export FERRUM_BACKEND_TLS_CLIENT_CERT_PATH="/etc/ssl/certs/gateway-client.pem"
export FERRUM_BACKEND_TLS_CLIENT_KEY_PATH="/etc/ssl/private/gateway-client-key.pem"

# Start gateway
./ferrum-edge run
```

### Example 2: Mixed Configuration

```bash
# Set global mTLS for most backends
export FERRUM_BACKEND_TLS_CLIENT_CERT_PATH="/etc/ssl/certs/default-client.pem"
export FERRUM_BACKEND_TLS_CLIENT_KEY_PATH="/etc/ssl/private/default-client-key.pem"

# Configure specific proxy with different certificates
# A complete file-mode config: `version` and `plugin_configs` are required
cat > config.yaml << EOF
version: "1"
proxies:
  - id: "public-api"
    listen_path: "/public"
    backend_scheme: "https"
    backend_host: "public-api.example.com"
    backend_port: 443
    # Uses global mTLS settings

  - id: "secure-api"
    listen_path: "/secure"
    backend_scheme: "https"
    backend_host: "secure-api.example.com"
    backend_port: 443
    # Override with specific certificates
    backend_tls_client_cert_path: "/etc/ssl/certs/secure-client.pem"
    backend_tls_client_key_path: "/etc/ssl/private/secure-client-key.pem"
plugin_configs: []
EOF

./ferrum-edge run --mode file --spec config.yaml
```

## Testing

The gateway includes comprehensive tests for mTLS functionality:

```bash
# Run the backend mTLS integration tests
cargo test --test integration_tests backend_mtls

# Run a specific test
cargo test --test integration_tests test_backend_mtls_global_config -- --nocapture
```

Functional coverage (a real gateway presenting a client certificate) lives in
`tests/functional/functional_mtls_test.rs`.

## Troubleshooting

### Common Issues

1. **Certificate File Not Found**
   A representative rendered configuration-validation cause is:
   ```
   `backend_tls_client_cert_path`: failed to load certificate source <redacted scalar>: failed to read TLS material from <redacted scalar>: <redacted scalar>
   ```
   **Solution**: Check the source configured in `backend_tls_client_cert_path`
   (or `FERRUM_BACKEND_TLS_CLIENT_CERT_PATH` / `_SOURCE` for global settings).
   Ensure the file exists and is readable by the gateway process. Supplied
   paths and opaque I/O detail are withheld as `<redacted scalar>`. The shared
   expiry-check loader instead reports the field followed by
   `failed to read TLS material or resolve its source (io)`, omitting the source
   position entirely.

2. **Invalid Certificate Format**
   For a malformed first PEM certificate record, the rendered cause is:
   ```
   `backend_tls_client_cert_path`: certificate record #1 in <redacted scalar> is malformed: malformed PEM certificate record
   ```
   **Solution**: Verify certificates are in PEM format and not corrupted.

3. **Certificate/Key Mismatch**
   Backend client construction reports `rustls: Invalid client certificate/key pair:`
   followed by the TLS library's failure reason.
   **Solution**: Ensure the private key matches the certificate.

4. **Backend Certificate Verification**
   A handshake failure can indicate that the gateway rejected the backend
   certificate or the backend rejected the gateway's client certificate.
   **Solution**: Check the configured backend CA trust and server identity,
   and ensure the backend trusts the gateway's client certificate.

### Debug Tips

TCP and WebSocket logging-sink CA failures name `FERRUM_TLS_CA_BUNDLE_PATH`
and distinguish material-source classes such as `io`, `invalid_source` and
`oversized`. UDP logging identifies `dtls_cert_path`, `dtls_key_path` or
`dtls_ca_cert_path`, or `FERRUM_TLS_CA_BUNDLE_PATH` when `dtls_ca_cert_path` is
unset; DTLS key mismatch (`key_mismatch`) and unsupported key
algorithm (`unsupported_key`, requiring ECDSA P-256 or P-384) have separate
diagnostics. Malformed certificate and CA bundles retain one-based record
numbers, including failures after a valid first record. Rendered diagnostics
withhold source paths, credentials and material bytes. These diagnostics do
not relax material admission when verification is disabled.

1. **Enable Debug Logging**
   ```bash
   RUST_LOG=debug ./ferrum-edge run
   ```

2. **Test Certificate Loading**
   ```bash
   # Test if certificates can be loaded
   openssl x509 -in /path/to/cert.pem -text -noout
   openssl rsa -in /path/to/key.pem -check
   ```

3. **Verify Backend mTLS Configuration**
   Use tools like `openssl s_client` to test mTLS against the backend:
   ```bash
   openssl s_client -connect backend.example.com:443 \
     -cert /path/to/cert.pem \
     -key /path/to/key.pem
   ```

## Security Considerations

1. **File Permissions**: Protect private key files with appropriate permissions (600 or 400).
2. **Key Storage**: Consider using hardware security modules (HSMs) for production environments. Backend mTLS client keys can use `pkcs11://` RSA signer URIs when Ferrum is built with the `pkcs11` feature; see [pkcs11_tls.md](pkcs11_tls.md).
3. **Certificate Rotation**: Keep `FERRUM_BACKEND_TLS_LIVE_RELOAD_ENABLED=true` so backend cert/key/CA/CRL source changes are validated, backend CRLs are refreshed, HTTP-family backend pools are cleared, and active health checks restart with the rotated material.
4. **Monitoring**: Monitor certificate expiration and renewal.

### Backend CRL Policy

`FERRUM_TLS_CRL_FILE_PATH` / `_SOURCE` is the same gateway-wide CRL source the
frontend uses, and backend server verification applies the same shared policy.
The full contract, including the admission table and boundary semantics, is in
[frontend_tls.md → CRL Policy](frontend_tls.md#crl-policy). What matters
outbound:

- **Every certificate in the backend chain is checked, not just the leaf.** A
  backend server whose issuing intermediate has been revoked by its own issuer
  is refused, even when the leaf itself is not listed.
- **A chain no configured CRL covers is still accepted.** Configuring a private
  CRL does not turn every public-CA backend into a failure.
- **An expired CRL is an error, not a fallback.** Once a loaded CRL passes its
  `nextUpdate`, new backend connections that would be policed by it fail. In-flight
  requests on already-established connections are unaffected; the refusal applies
  to new handshakes. Refresh the CRL ahead of its own `nextUpdate`.
- **CRL-enforcing outbound clients do full handshakes on reconnect.** TLS 1.2
  session IDs/tickets and TLS 1.3 PSK resumption bypass certificate
  reverification, so resumption is disabled for every cached rustls client
  config with a nonempty CRL set: backend data paths, verified HTTPS/gRPC
  probes, the `tcp_logging` and `ws_logging` sinks, `ldap_auth`, SMTP
  notifications, and mesh SPIFFE outbound configs. This also adds
  full-handshake latency and cryptographic work for uncovered issuers sharing
  those configs; their chains remain accepted. Connection reuse and established
  in-flight traffic are unaffected. Without an enforced CRL, clients resume
  until the server certificate expires (see
  [Session resumption](#session-resumption)). DTLS clients (`udp_logging`,
  backend DTLS) never resume sessions.
- **A candidate CRL outside its validity window is refused whole.** Startup
  fails; a live reload keeps the previously accepted CRL slot, backend pools, and
  health checks exactly as they were, and logs a redacted warning.
- **CRL refresh is therefore a restart-blocking dependency.** "Startup fails"
  above is literal in every serving mode whose startup loads the CRL: a process that restarts
  after the CRL's `nextUpdate` does not come back, so a forgotten refresh job
  becomes a fleet-wide outage rather than one degraded pod. This is deliberate
  — booting with an expired CRL would serve without revocation enforcement for
  that issuer, which is fail-open. The one scoped exception is `node_agent`
  with no active or explicitly requested admin HTTPS surface (admin disabled
  or HTTP-only): that mode loads no TLS policy or CRL at startup, so an
  unrelated CRL path cannot block it. Every surface that does load the CRL
  keeps the refusal above. Keep `FERRUM_BACKEND_TLS_LIVE_RELOAD_ENABLED=true`
  (the default) so a refreshed CRL is adopted without a restart, and refresh
  the CRL before `nextUpdate`. Frontend surfaces need
  `FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED=true`, which is **off** by default;
  see [frontend_tls.md → CRL Policy](frontend_tls.md#crl-policy).
- **Advance warning.** An accepted CRL whose soonest `nextUpdate` is within
  `FERRUM_TLS_CRL_EXPIRY_WARNING_DAYS` (default `30`, `0` disables) logs a
  redacted `warn!`, and the deadline is exported as
  `ferrum_tls_revocation_expiry_seconds` for alerting.
- **Active HTTPS and gRPC health-check probes share this policy.** Probe tasks
  snapshot the same admitted `SharedCrlList` generation backend data-path
  pools use. Backend TLS live reload stores the new generation first, then
  restarts probes so replacement tasks load that exact snapshot. A refused
  candidate retains the previous verifier, generation, and probe tasks.
  Skip-verify probes skip CRL enforcement, matching the data-path skip-verify
  contract. TCP and UDP probes perform no TLS handshake.
- The same policy covers the rustls logging sinks (`tcp_logging` TLS,
  `ws_logging` wss, `udp_logging` DTLS) and `ldap_auth` over `ldaps://` /
  StartTLS. `kafka_logging` maps the source to librdkafka's `ssl.crl.location`
  instead. Plugin HTTP egress (JWKS, OIDC, introspection, webhooks, HTTP
  logging sinks) applies the same policy through a preconfigured rustls
  verifier that follows the live backend CRL generation; see
  [CRL Policy](frontend_tls.md#surfaces-crls-do-not-reach).

### Operational Contract for Backend TLS Sources

Ferrum Edge loads backend TLS material from the configured sources and can refresh the HTTP-family backend pools when watched source bytes change:

- **Backend client certs, backend client keys, backend CA bundles, and CRLs** are validated at config load time and then loaded into protocol-specific backend TLS configs when those connection pools are created.
- **Config reload** updates routing and resources. Backend TLS live reload is the mechanism for in-place source byte changes at the same path or URI.

This matters in Kubernetes and similar environments:

- A mounted `Secret`, `ConfigMap`, CSI certificate volume, or sidecar-managed shared volume can update files at the same path while the Pod is still running.
- With `FERRUM_BACKEND_TLS_LIVE_RELOAD_ENABLED=true` (default), Ferrum watches backend TLS cert/key/CA/CRL sources, validates the active backend TLS configs on changed bytes (one destination at a time: a destination whose material no longer builds is logged, counted on `ferrum_backend_tls_reload_validation_failures_total{kind}`, and skipped while every other destination reloads; its new HTTP-family, `wss://`, and DTLS backend connections fail until the material is fixed. A TCP+TLS stream listener whose own cert/key/CA content was rewritten in place to invalid content keeps its previous listener and material (`/overload` `bind_failures` kind `backend_tls_rotation_invalid`) only when its TLS sources, backend routing, and the gateway CRL are unchanged; when the same reload changed the CRL, the listener stops and its port stays closed until the material is fixed (`backend_tls_invalid`), so it never keeps checking against the replaced CRL), refreshes the backend CRL slot, clears HTTP-family backend client pools and the cached HTTP-family and `wss://` WebSocket backend TLS configs, and restarts active health checks. Existing in-flight backend requests and established WebSocket tunnels keep their current connections; new backend connections and WebSocket upgrades rebuild from the rotated material.
- Filesystem and provider work for backend pools, stream listeners, and active health checks uses the same process-wide bounded TLS source executor as every other TLS watcher. `FERRUM_TLS_SOURCE_MAX_BLOCKING_CONCURRENCY` limits concurrent blocking work and `FERRUM_TLS_SOURCE_LOAD_TIMEOUT_SECONDS` applies to admission plus resolution. A timeout keeps the last accepted backend config, listener, pools, and probe generation; it never tears down a working listener.
- Persistent source failures continue incrementing attempt/failure counters on every poll, but the bounded TLS event ring records transitions only: first fixed failure class, changed class, recovery, and later regression. Event source identities are digests and contain no source URI, credentials, or provider response.
- The backend watcher recollects sources from the current gateway config on each pass. After a file-mode SIGHUP reload, database poll, or CP/DP config push adds or replaces backend TLS source URIs, those new sources are watched without restarting Ferrum.
- Watched backend TLS sources include global backend mTLS env vars, per-proxy settings, per-upstream settings, and direct-backend `mesh_route_dispatch.rules[].destination.backend_tls` overrides.
- The backend watcher polls its current source set at the shortest selected interval: file sources default to `FERRUM_BACKEND_TLS_WATCH_INTERVAL_SECONDS` (30 seconds, clamped to 1–3600), and provider sources to `FERRUM_SECRET_REFRESH_INTERVAL_SECONDS`. A URI `?poll=` overrides that source's default, including `file://`; mixed sources are polled together at the shortest interval.
- If you disable backend TLS live reload, treat in-place backend certificate rotation as requiring a **rolling redeploy / rolling restart** of Ferrum pods.

Recommended practice:

- Store TLS materials in Kubernetes `Secret` objects or your preferred cert delivery mechanism.
- Update the Secret or mounted files as usual.
- Keep backend TLS live reload enabled for file/provider/Kubernetes/managed-backed sources, or trigger a **rolling restart** of the Deployment/StatefulSet after rotation if you intentionally disable it.

Admin-managed backend certificate resources can be referenced with `managed://` source URIs. Managed TLS IDs are globally unique across material kinds; typed admin create-with-overwrite and PUT reject cross-kind collisions with `409 Conflict`. Same-kind updates request active TLS source reload watchers immediately and keep existing `managed://` references valid. The source URI returned for a CA bundle (`managed://ca-bundles/<id>`) can be used directly in a backend CA field without a fragment; explicit `#ca` / `#ca-bundle` fragments are also accepted. A fragment selecting a material part the referenced record does not hold is rejected.

Every part of a source reference that names material must agree with the field it is configured in. `backend_tls_server_ca_cert_path` (and every other CA field) accepts only CA selectors: a `#ca` / `#ca-bundle` fragment, the `ca-bundles/` collection, a Kubernetes `ca.crt` data key, and `?kind=ca-bundle`. `backend_tls_client_cert_path` accepts only certificate selectors (`#cert` / `#chain`, `certificates/`, `tls.crt`, `?kind=cert`), and `backend_tls_client_key_path` only key selectors (`#key`, `certificates/`, `tls.key`, `?kind=key`). So `managed://certificates/<id>#cert`, `managed://certificates/<ca-id>`, `acme://certificates/<id>#cert`, `k8s://<ns>/<secret>#tls.crt`, and any `?kind=cert` in a CA field are refused. A leaf certificate and its chain can no longer be loaded as trust anchors. The same applies to well-known `vault://` / `aws://` secret fields, so `vault://secret/data/edge#tls.crt` is refused in a CA field. A Kubernetes data key or provider secret field that does not name a material kind (for example `#custom-ca.pem`) is your own naming and is accepted. The check reads only the reference, so a mismatch is reported when the proxy or upstream is validated, before any material is loaded or any handshake happens: `ferrum-edge validate` and file-mode startup fail, Admin API writes return the existing `400` validation error with an `invalid TLS material source …` message, and a DP rejects the update and keeps its cached config. In database mode, a row that already holds such a reference is reported as a warning at config load, and the reference still fails when its material is loaded. See [configuration.md → TLS Material Sources](configuration.md#tls-material-sources).

## Implementation Details

Backend TLS is built on rustls. HTTP/1.1 (and reqwest-negotiated HTTP/2) uses
reqwest with a preconfigured rustls `ClientConfig`; the direct HTTP/2, gRPC,
HTTP/3, TCP/TLS, and WebSocket paths use rustls directly. Clients are pooled per
TLS identity, and proxy-specific settings override the global environment
variables.

### Connection Pool Behavior

- **Fail-fast on bad certificates**: All backend TLS certificate sources — both global env vars (`FERRUM_BACKEND_TLS_CLIENT_CERT_PATH` / `_SOURCE`, `FERRUM_BACKEND_TLS_CLIENT_KEY_PATH` / `_SOURCE`, `FERRUM_TLS_CA_BUNDLE_PATH` / `_SOURCE`, `FERRUM_TLS_CRL_FILE_PATH` / `_SOURCE`) and per-proxy fields (`backend_tls_client_cert_path`, `backend_tls_client_key_path`, `backend_tls_server_ca_cert_path`) — are validated at startup and config load time when they are file-backed, inline PEM, provider-backed (`vault://`, `aws://`, `azure://`, `gcp://`), Kubernetes Secret-backed (`k8s://namespace/secret#key`), admin-managed (`managed://certificates/id#cert`, `managed://certificates/id#key`, `managed://ca-bundles/id`, `managed://crls/id`), or PKCS#11-backed (`pkcs11://label?...`) for client keys. Provider URI sources require the matching secret-provider Cargo feature and use the same credentials/configuration as the existing `_VAULT`, `_AWS`, `_AZURE`, and `_GCP` env-var suffixes. Kubernetes sources use the default `kube` client environment. Managed sources are stored under `FERRUM_TLS_MANAGED_STORE_PATH`. PKCS#11 key sources require the `pkcs11` Cargo feature and a token RSA key matching the configured selector, and that key must also be proven to pair with the configured client certificate before the backend client identity is published; see [pkcs11_tls.md](pkcs11_tls.md). If any configured source is missing, unreadable, unsupported by the current build, unreachable, or contains invalid/corrupt material, the gateway **refuses to start** or rejects the config reload. The exception is a per-proxy or per-upstream source in a stored or distributed config (database mode, the CP, and a DP receiving full snapshots or deltas): a source that is missing or unreadable on that node, or a certificate that has expired since the resource was admitted, is logged as a warning and the rest of the config loads. While the source stays missing or unreadable, the backend TLS build for that proxy fails per request (see below); an expired certificate is only reported, as on every stored-config load, and the TLS handshake decides the outcome (rustls does not enforce validity dates on trust anchors). A PKCS#11 client key's module is likewise resolved against each node's own PKCS#11 policy at use. A DP therefore keeps accepting full snapshots from its CP when one proxy's backend TLS file goes bad, instead of freezing on its last config. There is no silent fallback to unauthenticated connections or to webpki-only verification when a configured CA source fails to load. Cert and key sources must always be configured as a pair; setting one without the other is a validation error. CA and CRL sources are independent — you can set just a CA to verify a server without presenting client identity.
- **TLS source deduplication**: When multiple proxies share the same cert/key/CA/CRL source values, each unique source is parsed only once during validation. This avoids redundant disk I/O and PEM parsing at config load time.
- **Pool-per-cert-source**: Each unique combination of `backend_tls_client_cert_path`, `backend_tls_client_key_path`, and `backend_tls_server_ca_cert_path` produces a **separate connection pool entry** per protocol. Inline PEM values are represented by a SHA-256 source component instead of the raw PEM; PKCS#11 values use the URI selector as the non-secret pool key component:
  - **HTTP/1.1 + H2** (`ConnectionPool`): separate `reqwest::Client` instances keyed by destination, protocol, DNS override, subset, CA, client cert/key, SNI, SAN allow-list digest, verify flag, SVID generation, and client-behavior (`rcfg=`) settings
  - **HTTP/3** (`Http3ConnectionPool`): separate `rustls::ClientConfig` + QUIC endpoints per proxy
  - **gRPC** (`GrpcConnectionPool`): separate `rustls::ClientConfig` + H2 senders per target
  - **HTTP/2 direct** (`Http2ConnectionPool`): separate `rustls::ClientConfig` + H2 senders per target
  - **TCP/TLS**: separate `rustls::ClientConfig` cached per listener lifecycle
  - **WebSocket (wss://)**: `rustls::ClientConfig` cached per TLS identity (no ALPN) and built on the bounded TLS source executor; the upgraded connection itself is not pooled. Built from the **target-effective** proxy — the CA, client cert/key, `verify_server_cert`, and SAN allow-list of the load-balancer-selected target's DestinationRule policy port, re-resolved before every connect attempt including retry rotations. A backend TLS **SNI override** is the one field this transport cannot apply: the WebSocket dial derives both the `Host` header and the TLS server name from the request URI, so an upgrade whose effective backend TLS carries an `sni` value is **refused before dialing** (`502`, non-retryable, no circuit-breaker or passive-health impact) rather than silently verifying the URI host. Configure the backend URI with the intended TLS server-name hostname (and use `dns_override` when that hostname must resolve to a specific address); a distinct SNI override is unsupported on direct WebSocket transport.

  Two proxies pointing at the same backend host but with different cert sources will **not** share connections. This is required because `reqwest::Client` and `rustls::ClientConfig` bake TLS identity and root certificates in at build time. Changing a proxy's cert sources in a config reload creates a new pool entry on the next request; the old pool entry is eventually evicted by idle timeout.
- File-backed sources are read at validation time (startup/config load) and when a backend TLS config is first built for a TLS identity; that config is shared by every pool entry with the same identity. Inline PEM sources are materialized directly from the configured value. Subsequent requests reuse the cached client.
- **Cold builds run off the request worker.** The first build of a backend TLS config (a new TLS identity, or the first request after a cache clear or SVID rotation) never runs on the Tokio worker serving the request. On the reqwest, direct HTTP/2, gRPC, HTTP/3, and `wss://` WebSocket paths, source reads, provider resolution, and rustls construction run on the bounded TLS source executor (`FERRUM_TLS_SOURCE_MAX_BLOCKING_CONCURRENCY`, `FERRUM_TLS_SOURCE_LOAD_TIMEOUT_SECONDS`), so a slow file system or secret provider cannot stall unrelated requests or timers on that worker. `wss://` configs are cached one per TLS identity (no ALPN) and follow CRL reloads like the other backend paths.
  - **Single flight.** Concurrent first requests for the same TLS identity share one build on the direct HTTP/2, gRPC, and HTTP/3 pools; on the reqwest pool, concurrent first requests for one pool key share one client build.
  - **Timeouts.** A request waits at most `FERRUM_TLS_SOURCE_LOAD_TIMEOUT_SECONDS` for a cold build, executor queue time included, and fails closed when that runs out. The build itself keeps running under a larger but still bounded budget: each remote source wait inside it keeps the full `FERRUM_TLS_SOURCE_LOAD_TIMEOUT_SECONDS`, and the whole build is capped at three times that value from when it starts executing. A late success is cached so the next request hits it.
  - **Failures.** Fast failures (a missing file, a malformed PEM) are never cached, so the next request retries the build. A build that fails only after holding its executor slot for the full `FERRUM_TLS_SOURCE_LOAD_TIMEOUT_SECONDS` (typically a remote secret provider that is down) backs that TLS identity off for one more budget: requests in that window fail closed at once with the same error instead of tying up another executor slot. A backend TLS / CRL reload drops the backoff.
  - **Prebuild after config load.** After every config load or reload, the gateway prebuilds in the background the reqwest backend TLS config of every HTTPS proxy whose TLS identity is not cached yet, so the first request after a load normally hits the cache. Direct HTTP/2, gRPC, HTTP/3, and WebSocket configs still build on first use (or during pool warmup).
  - **Executor slot reservation.** A quarter of `FERRUM_TLS_SOURCE_MAX_BLOCKING_CONCURRENCY` (at least one slot when it is 2 or more) is reserved for request-path builds; runtime TLS refreshes, reconcile work, and prebuilds cannot occupy those slots. Prebuilds are the lowest class: at most two run at a time, each only in idle executor capacity that still leaves a background slot free, so a prebuild never waits in line ahead of a refresh, reconcile pass, or request. With `FERRUM_TLS_SOURCE_MAX_BLOCKING_CONCURRENCY` of `2` or less there is no spare slot and prebuilds are skipped. Once admitted, a prebuild keeps its slot until its build ends (up to 3× `FERRUM_TLS_SOURCE_LOAD_TIMEOUT_SECONDS`), so with a small concurrency limit two running prebuilds can leave refreshes and reconcile work with less capacity for that long.
  - **Prebuild scheduling.** Only the newest config load's prebuild pass stays alive: a newer load cancels the older pass's prebuilds that have not started, so a stale config never warms identities it no longer has. A prebuild claims a TLS identity only once it starts running, so a request for an identity whose prebuild is still waiting builds it on the request path instead of waiting behind it. An identity whose prebuild failed is not prebuilt again by later config loads until a request builds it successfully or a backend TLS / CRL reload runs.
- Replacing the contents of a watched cert/key/CA/CRL file at the **same path** refreshes already-built HTTP-family backend TLS configs (reqwest, direct HTTP/2, gRPC, and HTTP/3) and cached `wss://` WebSocket backend TLS configs when backend TLS live reload is enabled; a gateway SVID rotation likewise drains the WebSocket configs built from the rotated SVID, so the next upgrade uses the new material. If you disable it, use a process restart, Kubernetes rolling redeploy, or a config change that produces a new backend TLS identity (a different CA, client certificate or key source, SNI, SAN allow-list, or verify setting) to pick up in-place rotations; a new pool entry that shares an existing TLS identity reuses that identity's cached config.
- If certificate source loading or parsing fails at request time (e.g., file deleted after startup), the request fails with an error. This behavior is consistent across all backend protocols (HTTP/1.1, H2, and HTTP/3). The gateway continues running and serves other proxies normally.
- Connection reuse respects the original mTLS configuration

### Session resumption

A new connection to a backend resumes an earlier TLS session when it can. A
resumed handshake carries no certificate, so nothing about the server
certificate is checked again. Ferrum therefore reuses a session only while the
certificate chain it accepted for that server is valid:

- **The first expiration in the chain ends reuse.** The leaf and every
  certificate the server sent with it count. Afterwards the next connection does
  a full handshake, so a backend that keeps serving an expired certificate is
  refused, and one that renewed its certificate is verified again and accepted.
- **The bound is kept per server name.** Backends that share one client config
  and differ only in server name do not affect each other. When several backends
  answer for one server name with different certificates, the earliest expiration
  applies to that name.
- **After a renewal, reuse resumes with the next client config.** Old and new
  sessions of a server cannot be told apart, so once the first certificate has
  expired, new connections to that server name do full handshakes until the
  client config is rebuilt: by a backend TLS reload, a change of the backend's TLS
  settings, or a restart. This costs handshake time only; pooled connections are
  reused as before.

The rule covers every client that verifies its server and resumes sessions:
backend traffic, HTTPS and gRPC health probes, the `tcp_logging` and
`ws_logging` sinks, `ldap_auth`, SMTP notifications, and plugin HTTP calls.
Enforced CRLs disable resumption altogether ([Backend CRL Policy](#backend-crl-policy)).
With verification turned off there is no certificate check to repeat, and
sessions are reused for as long as the backend accepts them.

Clients whose TLS a library sets up:

- **Kubernetes API and AWS default credential chain:** sessions are never
  reused; every new connection verifies the server in full.
- **PostgreSQL and MySQL:** every pooled connection has its own TLS
  configuration, so there is no earlier session to reuse.
- **ACME:** the rule above applies. A client also serves only one step of an
  order.
- **MongoDB:** the driver has no setting for session reuse, so the rule does not
  apply; see [Database TLS](database_tls.md#server-certificate-expiration).

Established connections are never closed by an expiration.

### Server-name override (SNI) transport

Plain HTTPS requests with a `backend_tls_sni` override prefer the direct HTTP/2
pool, which sets the TLS server name natively. When that pool is unavailable or
the backend speaks only HTTP/1.1, the request uses a reqwest HTTP/1.1 dial.
reqwest exposes no per-request server-name hook — its connector derives the
rustls server name from the request URL's host — so this dial puts the override
in the URL **authority** while the pooled client's `DnsCacheResolver` is pinned
to the load-balancer-selected target's already-resolved, already-egress-screened
address. The resolver answers every name with the pinned address, so the
override hostname is never itself resolved. `backend_tls_sni` is validated to be
a DNS hostname and never an IP literal, so it cannot become a URL-literal dial
that bypasses the resolver.

* **ALPN is restricted to `http/1.1`** on that client. HTTP/2 derives
  `:authority` from the URL, which carries the server name, so the backend
  instead reads its authority from the explicit `Host` header dispatch sets from
  the effective target host. H2-capable targets keep using the direct-H2 pool.
* **Pool identity** carries the pinned address and a force-H1 discriminator
  alongside the SNI / CA / SAN-digest / mTLS / verification components, so an
  SNI dial shares a client neither with a default h2-capable client nor with
  another target's pin. An SNI-override route therefore partitions its reqwest
  client per target (up to one per endpoint) and gives up in-client
  multi-address failover for that dial.
* **Retries, timeouts, and streaming bodies** behave as on any other reqwest
  dial. A retry builds the same dial against the newly selected target under the
  same server name.
* **HTTP/3 frontend requests** bridged to a non-H3 backend use the same H1 SNI
  dial on both the buffered and streaming legs. The bridge keeps the real target
  for circuit-breaker, load-balancer, and `backend_target` accounting, and
  resolves the dial as a local dispatch-policy decision before backend
  admission, the least-connections connection-start record, and any client
  fetch.
* Nonzero global body-size limits (`FERRUM_MAX_REQUEST_BODY_SIZE_BYTES` /
  `FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES`, including the default 10 MiB response
  cap) do **not** disqualify direct-H2: that path enforces them in-path (413 on
  oversized requests, 502 on oversized responses) with the same `ErrorClass` /
  `connection_error` contracts as the reqwest path.

`ferrum-edge validate` and the Admin API admit proxy-level and DestinationRule /
`BackendTLSPolicy` per-port SNI overrides combined with effective retry,
request-body-buffering plugins, `pool_enable_http2: false`, or all three,
because the H1 dial serves them (issue #3276). What stays fail-closed is decided
at runtime:

* On every dispatch path (HTTP/1.1 and HTTP/2 frontends, the retry path, and the
  HTTP/3 bridge), a dial that cannot be constructed — no resolved target address
  to pin, or a backend URL whose authority does not carry the selected target
  host — answers `502` with
  `gateway-error-reason: backend_tls_sni_requires_direct_h2`, so the override is
  never silently dropped and the handshake is never made under the wrong server
  name.
* On the HTTP/3 bridge that decision is made before backend admission, so the
  `502` is sent without dialing the backend or relaying a request body.
* A `wss://` WebSocket upgrade with an override is refused before dialing, as
  described under [Connection Pool Behavior](#connection-pool-behavior).

## Testing with Self-Signed Certificates

### No-Verify Mode (Testing Only)

For development and testing environments where certificate verification is not practical, you can disable backend TLS verification:

```bash
export FERRUM_TLS_NO_VERIFY="true"
```

**⚠️ Security Warning**: No-verify mode disables ALL certificate verification and should NEVER be used in production environments.

**Gateway Behavior:**
- Logs a startup warning: `WARNING: FERRUM_TLS_NO_VERIFY=true — outbound TLS certificate verification is DISABLED. Do not use in production.`
- Accepts any certificate (including self-signed and expired)
- Still uses TLS encryption, just skips verification
- Refused at startup in `mesh` mode under `FERRUM_MESH_PRODUCTION_MODE=true`, and in every mode under FIPS enforce

For development and testing, you can generate self-signed certificates:

```bash
# Generate private key
openssl genrsa -out client-key.pem 2048

# Generate certificate signing request
openssl req -new -key client-key.pem -out client.csr

# Generate self-signed certificate
openssl x509 -req -days 365 -in client.csr -signkey client-key.pem -out client-cert.pem

# Clean up CSR
rm client.csr
```
