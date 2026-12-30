# Database TLS Configuration

Ferrum Edge supports TLS-encrypted connections to PostgreSQL, MySQL, and MongoDB databases. SQLite is an embedded database with no network layer, so TLS does not apply.

## Quick Reference

| Database   | TLS Support | `FERRUM_DB_TLS_MODE` Values | mTLS (Client Certs) |
|------------|-------------|-----------------------------|----------------------|
| PostgreSQL | Yes         | `disable`, `allow`, `prefer`, `require`, `verify-ca`, `verify-full` | Yes |
| MySQL      | Yes         | `disable`, `prefer`, `require`, `verify-ca`, `verify-full` | Yes |
| MongoDB    | Yes         | `disable`, `require`, `verify-full` | Yes |
| SQLite     | N/A         | Unset or `disable` only; `disable` is a no-op | N/A |

## Canonical Environment Variables

Ferrum Edge uses one database TLS env family for every database backend that has a network connection:

| Environment Variable | Description | Example |
|----------------------|-------------|---------|
| `FERRUM_DB_TLS_MODE` | Database TLS policy | `verify-full` |
| `FERRUM_DB_TLS_CA_CERT_PATH` | CA certificate for server verification | `/etc/ferrum/certs/ca.crt` |
| `FERRUM_DB_TLS_CLIENT_CERT_PATH` | Client certificate for mutual TLS | `/etc/ferrum/certs/client.crt` |
| `FERRUM_DB_TLS_CLIENT_KEY_PATH` | Client private key for mutual TLS | `/etc/ferrum/certs/client.key` |
| `FERRUM_DB_TLS_LIVE_RELOAD_ENABLED` | Reconnect DB pools/clients after DB TLS source rotation in database/CP modes | `true` |
| `FERRUM_DB_TLS_WATCH_INTERVAL_SECONDS` | Poll interval for file-backed DB TLS source watching | `30` |

When `FERRUM_DB_TLS_MODE` is unset, Ferrum does not add or force database TLS settings. For production network databases, set `FERRUM_DB_TLS_MODE=verify-full` and provide the CA bundle needed to validate the database server certificate.

For PostgreSQL and MySQL, [How the drivers read the URL](#how-the-drivers-read-the-url) lists what a URL may contain and what startup refuses.

Under enforced FIPS mode (`FERRUM_FIPS_MODE=enforce`), a PostgreSQL or MySQL config database may not be reached over an unauthenticated connection. An explicitly configured `FERRUM_DB_TLS_MODE` of `disable`, `allow`, `prefer`, or `require` refuses startup, because none of those modes validate the server certificate chain; only `verify-ca` and `verify-full` are admitted. When `FERRUM_DB_TLS_MODE` is unset, each configured `FERRUM_DB_URL`, `FERRUM_DB_FAILOVER_URLS` entry, and `FERRUM_DB_READ_REPLICA_URL` must itself select a verifying mode (`sslmode=verify-ca` or `sslmode=verify-full` for PostgreSQL; `ssl-mode=VERIFY_CA` or `ssl-mode=VERIFY_IDENTITY` for MySQL) — absent or weaker URL parameters are refused the same way. What counts is the mode the driver reads from the URL; a mode from `PGSSLMODE` does not. A URL with `verify-ca` must also name its CA (`sslrootcert`, or `ssl-ca` for MySQL); a CA from `PGSSLROOTCERT` does not count. See [FIPS mode](fips.md) for the full admission boundary.

Enforced FIPS mode also decides how the gateway logs in to PostgreSQL and MySQL: every configured URL needs a client certificate and key and must have no password from any source, including `PGPASSWORD` and `.pgpass`. The docker examples on this page use passwords, so they do not apply there. [SQL config stores](fips.md#sql-config-stores-client-certificate-no-password) lists the rules and the server setup.

Startup validation rules:

- Setting any `FERRUM_DB_TLS_*` certificate path requires `FERRUM_DB_TLS_MODE`, and certificate paths are rejected with `FERRUM_DB_TLS_MODE=disable`.
- `FERRUM_DB_TLS_CA_CERT_PATH` requires `verify-ca` or `verify-full`.
- For PostgreSQL and MySQL mTLS, `FERRUM_DB_TLS_CLIENT_CERT_PATH` and `FERRUM_DB_TLS_CLIENT_KEY_PATH` must be set together. For MongoDB, `FERRUM_DB_TLS_CLIENT_CERT_PATH` may point to an already-combined client cert+key PEM when `FERRUM_DB_TLS_CLIENT_KEY_PATH` is omitted. A client key without a client certificate is always rejected.

For PostgreSQL and MySQL, Ferrum appends TLS query parameters to `FERRUM_DB_URL`, `FERRUM_DB_READ_REPLICA_URL`, and each URL in `FERRUM_DB_FAILOVER_URLS`. Startup and `ferrum-edge validate` then check that the driver opens each of them with exactly the configured mode, and refuse the configuration otherwise. For MongoDB, Ferrum configures the MongoDB driver `TlsOptions`; MongoDB URI TLS options can also be used directly.

`FERRUM_DB_TLS_MODE` supports the following backend-specific values:

| Ferrum value | PostgreSQL query parameter | MySQL query parameter | MongoDB driver behavior | Encryption | CA validation | Hostname validation | Under-the-hood behavior |
|--------------|----------------------------|-----------------------|-------------------------|------------|---------------|---------------------|-------------------------|
| `disable` | `sslmode=disable` | `ssl-mode=DISABLED` | TLS disabled | No | No | No | Opens only plaintext connections for network databases. For SQLite, this value is accepted as a no-op for templated configs. |
| `allow` | `sslmode=allow` | N/A | N/A | No | No | No | PostgreSQL-only. The pinned SQLx driver implements this mode as plaintext only and never retries TLS, even when the server refuses plaintext. Not a production-safe setting. |
| `prefer` | `sslmode=prefer` | `ssl-mode=PREFERRED` | N/A | Maybe | No | No | Tries TLS first, but may fall back to plaintext when the server does not support TLS. |
| `require` | `sslmode=require` | `ssl-mode=REQUIRED` | TLS enabled with invalid certificates allowed | Yes | No | No | Requires encryption but does not verify the server certificate or hostname. Use only for testing or separately authenticated private networks. |
| `verify-ca` | `sslmode=verify-ca` | `ssl-mode=VERIFY_CA` | N/A | Yes | Yes | No | Requires TLS and verifies that the certificate chain ends at the configured CA only, but does not verify the requested hostname. `FERRUM_DB_TLS_CA_CERT_PATH` (or `FERRUM_DB_TLS_CA_CERT_SOURCE`) is mandatory for this mode. |
| `verify-full` | `sslmode=verify-full` | `ssl-mode=VERIFY_IDENTITY` | TLS enabled with certificate validation | Yes | Yes | Yes | Requires TLS, validates the CA chain, and verifies the requested hostname. A configured CA is the only trust anchor; with no configured CA the platform's bundled public roots are used. This is the recommended production mode. |

For PostgreSQL, client certificate parameters can be present with `allow` or `prefer`, but `allow` opens plaintext only in the pinned driver and `prefer` may fall back to plaintext, so certificate parameters may be inert in both. Client-certificate authentication effectively requires `require`, `verify-ca`, or `verify-full`; use `verify-full` for production.

A configured CA is **exclusive**. When `FERRUM_DB_TLS_CA_CERT_PATH` (or its
`FERRUM_DB_TLS_CA_CERT_SOURCE` override) is set, that CA *replaces* the
platform's bundled public root store for PostgreSQL and MySQL connections
under both `verify-ca` and `verify-full`; it is never added to it, which is the
same meaning libpq gives `sslrootcert`. When no CA is configured, the bundled
public roots are used unchanged — which is valid only for `verify-full`, where
the hostname check still binds the certificate to the database host.
`FERRUM_DB_TLS_MODE=verify-ca` with no configured CA is refused at startup,
because a name-waived mode over a public root store authenticates nothing. The
same goes for a URL that selects `verify-ca` itself and has no CA.

For PostgreSQL and MySQL, `verify-ca` accepts a certificate issued by the
configured CA whose DNS or IP SAN does not match the database URL host. It
still rejects a chain that does not end at the configured CA, an expired or
not-yet-valid server certificate, and invalid TLS handshake signatures.
`verify-full` adds the hostname check. These semantics share the same SQL
connection path in database, CP, and migrate modes, including failover and
admin-read replica connections. MongoDB's supported modes remain `disable`,
`require`, and `verify-full`; it does not support `verify-ca`.

SQLite is an embedded, file-based database. Because there is no network connection to secure, `FERRUM_DB_TLS_MODE=disable` is accepted as a no-op, while certificate paths and every other TLS mode are rejected when `FERRUM_DB_TYPE=sqlite`.

### How the drivers read the URL

The PostgreSQL and MySQL drivers match query parameter names exactly, and the
last value of a parameter wins. They read these TLS parameters:

| Sets | PostgreSQL | MySQL |
|------|------------|-------|
| TLS mode | `sslmode`, `ssl-mode` | `ssl-mode`, `sslmode` |
| CA certificate | `sslrootcert`, `ssl-root-cert`, `ssl-ca` | `ssl-ca`, `sslca` |
| Client certificate | `sslcert`, `ssl-cert` | `ssl-cert`, `sslcert` |
| Client key | `sslkey`, `ssl-key` | `ssl-key`, `sslkey` |
| Server name for SNI and the hostname check | none | `tls-sni-servername` |

`tls-sni-servername` replaces the URL host in the TLS handshake. Use it with
`verify-full` when the URL reaches MySQL through a proxy, a tunnel or an IP
address and the certificate carries another name.

A driver skips a name it does not know. For a TLS parameter that would leave the
connection without the setting the URL asks for, so startup and
`ferrum-edge validate` refuse a PostgreSQL or MySQL URL in these cases, for the
primary, failover and read replica URLs alike:

- It has a TLS parameter that the driver does not read, such as `SSLMode`,
  `ssl_mode`, `ssl=true` or `sslcrl`. The message names the parameter and the
  spelling to use.
- It has a `#`. The driver ignores the `#` and everything after it, query
  parameters included. Write a `#` that belongs to a value as `%23`.
- `FERRUM_DB_TLS_MODE` is set and the driver would not open the URL with that
  mode. That is the case when `FERRUM_DB_TYPE` is not exactly the type the URL
  scheme stands for (`postgres` for `postgres://` and `postgresql://`, `mysql`
  for `mysql://` and `mariadb://`), or when the driver cannot read the URL, for
  example because of `sslmode=verify_full`.
- The driver would open it with `verify-ca` and without a CA certificate. An
  empty CA value counts as none. Set `sslrootcert` (`ssl-ca` for MySQL), or use
  `verify-full` (`VERIFY_IDENTITY`), which checks the hostname.

The PostgreSQL driver also reads environment variables: `PGSSLMODE` for a URL
without a TLS mode, and `PGSSLROOTCERT` for a URL without a CA parameter. Both
are used for the last check, so `PGSSLMODE=verify-ca` needs a CA as well. With
`FERRUM_FIPS_MODE=enforce`, neither one can satisfy a requirement.

Other parameters that the PostgreSQL driver does not know, such as
`connect_timeout` or `channel_binding`, have no effect. Startup logs a warning
with the setting and the parameters. A name that is not a known PostgreSQL
parameter is given by its position, because an unescaped `&` in a password also
starts a new parameter.

These messages never contain a value. The PostgreSQL driver has two warnings of
its own that do: one prints an unknown parameter with its value, the other a
malformed line of the password file. The gateway drops both at every log level.
If a login fails although the password file (`PGPASSFILE`, or `.pgpass` in the
home directory) has an entry for it, check that the entry has five fields
separated by `:`.

### Rustls CryptoProvider and Key-Exchange Order

PostgreSQL and MySQL TLS handshakes (`sqlx-core` vendored patch 003) resolve
their rustls `CryptoProvider` from `CryptoProvider::get_default()`, so they
inherit Ferrum's bootstrapped provider:

- **Ordinary (`crypto-ring`) builds:** Ferrum's pinned key-exchange group order
  (`X25519`, `secp256r1`, `secp384r1`) and CPU-selected TLS record-layer cipher
  suites (`FERRUM_TLS_AEAD_BACKEND`).
- **`fips` builds:** Ferrum's pinned FIPS key-exchange group order
  (`secp256r1`, `secp384r1`, `X25519MLKEM768`) over the AWS-LC FIPS module. If
  an embedding application installed a non-FIPS process-default provider first,
  a PostgreSQL or MySQL TLS connection fails with an error instead of leaving
  the module, whatever `FERRUM_FIPS_MODE` says.

**MongoDB driver limitation:** the Rust `mongodb` driver (checked in 3.10.2 and
3.11.0) accepts no rustls `ClientConfig` or `CryptoProvider` and never reads the
process default; it calls the `default_provider()` its Cargo feature selects.
MongoDB TLS handshakes therefore do not follow Ferrum's pinned key-exchange
group order or `FERRUM_TLS_AEAD_BACKEND`:

- **Ordinary builds:** the driver uses `ring` with rustls's own order, which
  since rustls 0.23.48 puts `secp384r1` ahead of `X25519`. A server that prefers
  another group can then add one round trip to each new connection.
- **`fips` builds:** the driver's TLS uses the AWS-LC FIPS module, never `ring`,
  but in rustls's own order, with `X25519MLKEM768` first.
  `FERRUM_FIPS_MODE=enforce` refuses MongoDB config stores outright
  ([`docs/fips.md`](fips.md)), so this applies only with FIPS mode off.

## Live Reload

Database and CP modes can opt in to DB TLS live reload:

```bash
export FERRUM_DB_TLS_LIVE_RELOAD_ENABLED=true
export FERRUM_DB_TLS_WATCH_INTERVAL_SECONDS=30
```

When enabled, Ferrum fingerprints `FERRUM_DB_TLS_CA_CERT_PATH`, `FERRUM_DB_TLS_CLIENT_CERT_PATH`, and `FERRUM_DB_TLS_CLIENT_KEY_PATH` after `_SOURCE` overrides are applied. File-backed sources use `FERRUM_DB_TLS_WATCH_INTERVAL_SECONDS`; provider and Kubernetes sources use `FERRUM_SECRET_REFRESH_INTERVAL_SECONDS` unless their source URI includes `?poll=`.

On changed bytes, Ferrum rebuilds the effective database URLs and reconnects the active SQL pool or MongoDB client. SQL admin-read replica pools are reconnected when `FERRUM_DB_READ_REPLICA_URL` is configured. Existing in-flight DB queries keep their current connection; new DB work uses the reconnected pool/client.

Each PostgreSQL/MySQL pool owns immutable, private PEM snapshots of its CA,
client certificate, and client key. This applies at initial connection and
reconnection, including failover, replica, and migrate pools, whether paths
come from the canonical env settings or SQL URL options. Pool replacement
connections never reread the operator's mutable pathname. A rejected CA or
identity reload retains the previously accepted material even after the
database closes sessions or the pool evicts idle connections. New connections
still perform the configured certificate verification using that material.

URL construction itself performs no secret fetches or filesystem writes.
The `EnvConfig::effective_db_*` helpers preserve and query-encode source
references, including provider selectors and inline PEM, until the pool
constructor resolves them directly into its owned snapshot. There is no
intermediate persisted `ferrum-db-*` copy or process-wide material cache.
Custom SQL consumers must use `EffectiveSqlBackend::connect_lazy` (or the
`DatabaseStore` constructors), rather than handing an unresolved source URL
to SQLx; the example audit plugin
([`custom_plugins/examples/example_audit_plugin.rs`](../custom_plugins/examples/example_audit_plugin.rs))
does this on first background use. These URLs may
contain credentials or inline PEM and must never be logged; database URL
redaction withholds all SQL TLS material option values.

Each snapshot is a private temporary file, so PostgreSQL/MySQL pools
require a writable temporary directory (`TMPDIR`, or `/tmp` when it is unset)
even when all TLS material is file-backed; the files are created mode `0600`,
overwritten with zeros before they are unlinked, and the in-memory PEM buffer
is zeroizing. Partial snapshots and failed or abandoned candidates use the
same scrub-and-unlink ownership as accepted snapshots. Cleanup only touches
files created by that owner, never a directory sweep or another process's
files. Abrupt termination (such as SIGKILL) cannot run destructors; this is
best-effort cleanup, not secure erasure on every filesystem. Container images
with a read-only root filesystem must mount a writable `/tmp` (the shipped
charts already do).

SQL reloads stage the primary and any configured replica before publishing
either candidate. If either fails, both live pools keep their accepted
snapshots and the watcher retains its existing rejection logging, metrics,
and retry cadence. An accepted reload publishes the replacement pools under
the reconnect transition guard; private PEM copies are removed after their
owning pools are dropped. With live reload disabled, changing the source file
does not change an existing pool's material. Migrate snapshots its material for
the command and does not start a watcher. URL-only paths are snapshotted but
are not added to the env-source watcher.

SQL snapshot reads run on detached OS threads behind one process-wide permit.
The permit remains with a blocked reader after its caller times out, so retry
loops cannot accumulate blocked threads and runtime shutdown does not wait for
Tokio's blocking pool. The configured pool-connect timeout includes waiting
for this permit and loading provider or file material.

The offline backup-bootstrap constructor is asynchronous and uses that same
fence. Its snapshot attempt has the configured
`FERRUM_DB_POOL_CONNECT_TIMEOUT_SECONDS` budget; when network connect timeouts
are disabled with `0`, this backup-only attempt still uses the default 10-second
budget. On snapshot failure or timeout, only this documented degraded-bootstrap
path warns and creates a lazy pool from the unresolved URL so cached config
can start serving. It does not weaken the configured TLS verification mode.
A subsequent successful reconnect must snapshot material normally before
publication; provider references in the fallback URL become usable only after
that reconnect. Normal startup, reload, failover, replica, migrate, and custom
SQL snapshot failures remain errors and cannot publish a partial generation.

You can force an immediate source poll with:

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  http://localhost:9000/admin/tls/rotate/database_tls
```

Inline PEM DB TLS sources remain static until config reload. CP/DP gRPC TLS is not covered by this watcher.

## PostgreSQL TLS Setup

### Server-Side Setup

Enable SSL in PostgreSQL by configuring `postgresql.conf`:

```conf
ssl = on
ssl_cert_file = '/path/to/server.crt'
ssl_key_file = '/path/to/server.key'
ssl_ca_file = '/path/to/ca.crt'
```

The server key must have restrictive permissions (`chmod 600`) and be owned by the postgres user.

### Gateway Configuration

#### Encrypted + Full Verification (Production)

```bash
export FERRUM_MODE=database
export FERRUM_DB_TYPE=postgres
export FERRUM_DB_URL="postgres://ferrum:password@db-host:5432/ferrum"
export FERRUM_DB_TLS_MODE=verify-full
export FERRUM_DB_TLS_CA_CERT_PATH=/etc/ferrum/certs/ca.crt
```

This verifies:
1. The connection is encrypted (TLS)
2. The server certificate is signed by a trusted CA
3. The server hostname or IP address is in the certificate's SAN (a CN alone is not accepted)

#### Encrypted + CA Verification (No Hostname Check)

```bash
export FERRUM_DB_TLS_MODE=verify-ca
export FERRUM_DB_TLS_CA_CERT_PATH=/etc/ferrum/certs/ca.crt
```

#### Encrypted Only (No Verification)

```bash
export FERRUM_DB_TLS_MODE=require
```

Encrypts the connection but does not verify the server certificate. Suitable for development or when using private networks.

#### Mutual TLS (Client Certificate Authentication)

```bash
export FERRUM_DB_TLS_MODE=verify-full
export FERRUM_DB_TLS_CA_CERT_PATH=/etc/ferrum/certs/ca.crt
export FERRUM_DB_TLS_CLIENT_CERT_PATH=/etc/ferrum/certs/client.crt
export FERRUM_DB_TLS_CLIENT_KEY_PATH=/etc/ferrum/certs/client.key
```

Requires PostgreSQL to be configured with `ssl_ca_file` pointing to a CA that signed the client certificate, and `pg_hba.conf` entries using `hostssl ... cert` authentication.

With the `cert` method the server never asks for a password, so leave it out of `FERRUM_DB_URL`. The common name of the certificate must equal the database user name, or be mapped to it in `pg_ident.conf`.

Use `FERRUM_DB_TLS_MODE=require` or stricter for PostgreSQL client-certificate authentication. `allow` is plaintext only in the pinned driver, and `prefer` can fall back to plaintext, making client certificate parameters inert in both.

### Docker Example

The database joins a private Docker network with the gateway and publishes no
host port. Passwords stay in private files and env files, never on a command
line.

```bash
# Generate test certificates; the server certificate names the container host
mkdir -p certs
openssl genrsa -out certs/ca.key 4096
openssl req -new -x509 -days 365 -key certs/ca.key -out certs/ca.crt -subj "/CN=Test CA"
openssl genrsa -out certs/server.key 2048
openssl req -new -key certs/server.key -out certs/server.csr -subj "/CN=pg-tls"
printf 'subjectAltName=DNS:pg-tls\n' > certs/server.ext
openssl x509 -req -in certs/server.csr -CA certs/ca.crt -CAkey certs/ca.key \
  -CAcreateserial -days 365 -extfile certs/server.ext -out certs/server.crt

# Generate a private password file
(umask 077 && openssl rand -hex 32 > certs/pg-password)

docker network create ferrum-db

# Start PostgreSQL with TLS
docker run -d \
  --name pg-tls \
  --network ferrum-db \
  -e POSTGRES_DB=ferrum \
  -e POSTGRES_USER=ferrum \
  -e POSTGRES_PASSWORD_FILE=/certs-src/pg-password \
  -v $(pwd)/certs:/certs-src:ro \
  --entrypoint sh \
  postgres:16 \
  -c 'cp /certs-src/server.crt /var/lib/postgresql/ &&
      cp /certs-src/server.key /var/lib/postgresql/ &&
      cp /certs-src/ca.crt /var/lib/postgresql/ &&
      chown postgres:postgres /var/lib/postgresql/server.* /var/lib/postgresql/ca.crt &&
      chmod 600 /var/lib/postgresql/server.key &&
      exec docker-entrypoint.sh postgres \
        -c ssl=on \
        -c ssl_cert_file=/var/lib/postgresql/server.crt \
        -c ssl_key_file=/var/lib/postgresql/server.key \
        -c ssl_ca_file=/var/lib/postgresql/ca.crt'

# Start gateway with TLS verification; the credential-bearing URL is in a private env file
(umask 077 && printf 'FERRUM_DB_URL=postgres://ferrum:%s@pg-tls:5432/ferrum\n' \
  "$(cat certs/pg-password)" > gateway.env)
docker run -d \
  --network ferrum-db \
  --env-file gateway.env \
  -e FERRUM_MODE=database \
  -e FERRUM_DB_TYPE=postgres \
  -e FERRUM_DB_TLS_MODE=verify-full \
  -e FERRUM_DB_TLS_CA_CERT_PATH=/certs/ca.crt \
  -e FERRUM_ADMIN_JWT_SECRET=change-me-to-a-32-character-admin-secret \
  -v $(pwd)/certs:/certs:ro \
  ferrum-edge
```

## MySQL TLS Setup

### Server-Side Setup

Enable SSL in MySQL by setting system variables:

```sql
-- my.cnf or command-line flags
[mysqld]
require_secure_transport = ON
ssl-cert = /path/to/server-cert.pem
ssl-key = /path/to/server-key.pem
ssl-ca = /path/to/ca.pem
```

### Gateway Configuration

#### Encrypted + Identity Verification (Production)

```bash
export FERRUM_MODE=database
export FERRUM_DB_TYPE=mysql
export FERRUM_DB_URL="mysql://ferrum:password@db-host:3306/ferrum"
export FERRUM_DB_TLS_MODE=verify-full
export FERRUM_DB_TLS_CA_CERT_PATH=/etc/ferrum/certs/ca.crt
```

`verify-full` is automatically translated to MySQL's `VERIFY_IDENTITY`, which verifies the server certificate and checks that the hostname matches.

#### Encrypted + CA Verification Only

```bash
export FERRUM_DB_TLS_MODE=verify-ca
export FERRUM_DB_TLS_CA_CERT_PATH=/etc/ferrum/certs/ca.crt
```

Translated to MySQL's `VERIFY_CA`.

#### Encrypted Only

```bash
export FERRUM_DB_TLS_MODE=require
```

Translated to MySQL's `REQUIRED`.

#### Mutual TLS

```bash
export FERRUM_DB_TLS_MODE=verify-full
export FERRUM_DB_TLS_CA_CERT_PATH=/etc/ferrum/certs/ca.crt
export FERRUM_DB_TLS_CLIENT_CERT_PATH=/etc/ferrum/certs/client.crt
export FERRUM_DB_TLS_CLIENT_KEY_PATH=/etc/ferrum/certs/client.key
```

MySQL checks the certificate only when the account asks for it (`REQUIRE X509`, or `REQUIRE SUBJECT ... AND ISSUER ...`), and always in addition to the password. To log in with the certificate alone, the account needs an empty password; read [the FIPS mode setup](fips.md#sql-config-stores-client-certificate-no-password) first, because the `REQUIRE` clause is then its only protection.

### Docker Example

```bash
# Same private-network pattern as PostgreSQL. server-cert.pem must carry
# subjectAltName=DNS:mysql-tls, and the mounted key must be readable by the
# container's mysql user.
(umask 077 && openssl rand -hex 32 > certs/mysql-password \
  && openssl rand -hex 32 > certs/mysql-root-password)

docker network create ferrum-db   # skip if it already exists

# Start MySQL with TLS
docker run -d \
  --name mysql-tls \
  --network ferrum-db \
  -e MYSQL_DATABASE=ferrum \
  -e MYSQL_USER=ferrum \
  -e MYSQL_PASSWORD_FILE=/run/secrets/mysql-password \
  -e MYSQL_ROOT_PASSWORD_FILE=/run/secrets/mysql-root-password \
  -v $(pwd)/certs/mysql-password:/run/secrets/mysql-password:ro \
  -v $(pwd)/certs/mysql-root-password:/run/secrets/mysql-root-password:ro \
  -v $(pwd)/certs/server-cert.pem:/etc/mysql/ssl/server-cert.pem:ro \
  -v $(pwd)/certs/server-key.pem:/etc/mysql/ssl/server-key.pem:ro \
  -v $(pwd)/certs/ca.pem:/etc/mysql/ssl/ca.pem:ro \
  mysql:8 \
  --require-secure-transport=ON \
  --ssl-cert=/etc/mysql/ssl/server-cert.pem \
  --ssl-key=/etc/mysql/ssl/server-key.pem \
  --ssl-ca=/etc/mysql/ssl/ca.pem

# Start gateway; the credential-bearing URL is in a private env file
(umask 077 && printf 'FERRUM_DB_URL=mysql://ferrum:%s@mysql-tls:3306/ferrum\n' \
  "$(cat certs/mysql-password)" > gateway.env)
docker run -d \
  --network ferrum-db \
  --env-file gateway.env \
  -e FERRUM_MODE=database \
  -e FERRUM_DB_TYPE=mysql \
  -e FERRUM_DB_TLS_MODE=verify-full \
  -e FERRUM_DB_TLS_CA_CERT_PATH=/certs/ca.pem \
  -e FERRUM_ADMIN_JWT_SECRET=change-me-to-a-32-character-admin-secret \
  -v $(pwd)/certs:/certs:ro \
  ferrum-edge
```

The gateway trusts the same `certs/ca.pem` that MySQL loads with `--ssl-ca`;
that CA must be the one that signed `server-cert.pem`.

## MongoDB

MongoDB TLS is configured through the `FERRUM_DB_TLS_*` environment variables (same as PostgreSQL/MySQL) or directly via connection string options. The `FERRUM_DB_TLS_*` approach is recommended for consistency with SQL backends.

### Using FERRUM_DB_TLS_* Environment Variables (Recommended)

```bash
export FERRUM_MODE=database
export FERRUM_DB_TYPE=mongodb
export FERRUM_DB_URL="mongodb://user:pass@mongo.example.com:27017/ferrum?authSource=admin"
export FERRUM_MONGO_DATABASE=ferrum

# Enable TLS with CA verification
export FERRUM_DB_TLS_MODE=verify-full
export FERRUM_DB_TLS_CA_CERT_PATH=/path/to/ca.pem

# Client certificate authentication (mTLS)
export FERRUM_DB_TLS_CLIENT_CERT_PATH=/path/to/client.crt
export FERRUM_DB_TLS_CLIENT_KEY_PATH=/path/to/client.key
```

**Note:** MongoDB requires client cert + key in a single PEM file. Set only `FERRUM_DB_TLS_CLIENT_CERT_PATH` when it already points to a combined PEM, or provide separate `FERRUM_DB_TLS_CLIENT_CERT_PATH` and `FERRUM_DB_TLS_CLIENT_KEY_PATH` files and the gateway will combine them into an owner-scoped temporary PEM. Generated PEMs use restrictive permissions, remain available while the active MongoDB driver client may need them, and are removed automatically after the owning connection bundle is dropped.

#### Encrypted Only (No Server Certificate Verification)

```bash
export FERRUM_DB_TLS_MODE=require
```

`require` still enables TLS, but intentionally skips CA and hostname verification. Use it only for testing or separately authenticated private networks; production MongoDB deployments should use `verify-full`.

#### Server Certificate Expiration

Under `verify-full`, the driver verifies a server's certificate on its first
connection to that server. Later connections to the same server can resume the
earlier TLS session when the server supports it, and a resumed session does not
check the certificate again. The driver has no setting for this. A server
certificate that expires while the gateway runs can therefore go unnoticed until
the gateway creates a new client: at a restart, a failover to another configured
URL, or a [live reload](#live-reload) of changed TLS material. Renew MongoDB
server certificates before they expire, and monitor their expiration on the
server. PostgreSQL and MySQL are not affected: in `verify-full` mode every
connection verifies the server certificate.

### Using Connection String Options

TLS can also be configured directly in the MongoDB connection string. Configure MongoDB TLS in exactly one source: either the `FERRUM_DB_TLS_*` environment variables **or** connection-string TLS options — not both. If `FERRUM_DB_TLS_MODE` is set and any configured MongoDB URI (`FERRUM_DB_URL` or a `FERRUM_DB_FAILOVER_URLS` entry) also carries TLS options (a `tls`/`ssl` query parameter or the implicit-TLS `mongodb+srv://` scheme), the gateway fails startup with a conflict error rather than silently letting one source win. Unset `FERRUM_DB_TLS_MODE` when you want the connection string to be authoritative.

```bash
# TLS with CA verification
export FERRUM_DB_URL="mongodb://user:pass@mongo.example.com:27017/ferrum?tls=true&tlsCAFile=/path/to/ca.pem"

# mTLS (client cert auth) — cert+key must be in a single combined PEM file
export FERRUM_DB_URL="mongodb://user:pass@mongo.example.com:27017/ferrum?tls=true&tlsCAFile=/path/to/ca.pem&tlsCertificateKeyFile=/path/to/client-combined.pem"

# Skip cert validation (testing only)
export FERRUM_DB_URL="mongodb://user:pass@mongo.example.com:27017/ferrum?tlsAllowInvalidCertificates=true"

# MongoDB Atlas (SRV DNS with automatic TLS)
export FERRUM_DB_URL="mongodb+srv://user:pass@cluster0.abc123.mongodb.net/ferrum"
```

### MONGODB-X509 Authentication

For X.509 certificate-based authentication (no password), use the `FERRUM_MONGO_AUTH_MECHANISM` env var:

```bash
export FERRUM_DB_TYPE=mongodb
export FERRUM_DB_URL="mongodb://mongo.example.com:27017/ferrum"
export FERRUM_MONGO_AUTH_MECHANISM=MONGODB-X509
export FERRUM_DB_TLS_MODE=verify-full
export FERRUM_DB_TLS_CA_CERT_PATH=/path/to/ca.pem
export FERRUM_DB_TLS_CLIENT_CERT_PATH=/path/to/client.crt
export FERRUM_DB_TLS_CLIENT_KEY_PATH=/path/to/client.key
```

### Docker Example

```bash
docker run -d --name ferrum-edge \
  -p 8000:8000 \
  -e FERRUM_MODE=database \
  -e FERRUM_DB_TYPE=mongodb \
  -e FERRUM_DB_URL="mongodb://user:pass@mongo:27017/?authSource=admin" \
  -e FERRUM_MONGO_DATABASE=ferrum \
  -e FERRUM_DB_TLS_MODE=verify-full \
  -e FERRUM_DB_TLS_CA_CERT_PATH=/certs/ca.pem \
  -e FERRUM_DB_TLS_CLIENT_CERT_PATH=/certs/client.crt \
  -e FERRUM_DB_TLS_CLIENT_KEY_PATH=/certs/client.key \
  -e FERRUM_ADMIN_JWT_SECRET="change-me-to-a-32-character-admin-secret" \
  -v /path/to/certs:/certs:ro \
  docker.io/ferrumedge/ferrum-edge:1.6.0
```

The example publishes only the proxy port. The Admin API binds to loopback
(`127.0.0.1`) inside the container by default, so publishing `9000` alone would
forward to a port nothing answers on. Check the gateway from inside the
container (`docker exec ferrum-edge /app/ferrum-edge health`), or expose admin
deliberately as described in [Docker: Basic Usage](docker.md#basic-usage):
`FERRUM_ADMIN_BIND_ADDRESS=0.0.0.0`, published to host loopback, plus one of
the protections database mode requires for a non-loopback admin bind: admin TLS
(`FERRUM_ADMIN_TLS_CERT_PATH`/`FERRUM_ADMIN_TLS_KEY_PATH`) with plaintext
disabled (`FERRUM_ADMIN_HTTP_PORT=0`, then publish `9443`), a
`FERRUM_ADMIN_ALLOWED_CIDRS` allowlist, or the development-only
`FERRUM_ALLOW_INSECURE_ADMIN_HTTP=true`. Without one of them the gateway refuses
to start.

**Note on MongoDB URL path vs `FERRUM_MONGO_DATABASE`:** The database name in the URL path (e.g., `mongodb://host/mydb`) is the **auth database** — where MongoDB looks up credentials. `FERRUM_MONGO_DATABASE` controls which database the gateway stores config in. For authenticated connections, use `?authSource=admin` (or your auth DB) and set `FERRUM_MONGO_DATABASE` separately. For no-auth dev setups, the URL path is ignored.

## SQLite

SQLite is an embedded, file-based database. It does not use network connections, so TLS is not applicable. Ferrum accepts `FERRUM_DB_TLS_MODE=disable` as a no-op for templated configs, but rejects database TLS certificate paths and every non-disable TLS mode when `FERRUM_DB_TYPE=sqlite`.

```bash
export FERRUM_MODE=database
export FERRUM_DB_TYPE=sqlite
# mode=rwc creates the file, but not its directory: /data must exist and be writable
export FERRUM_DB_URL="sqlite:///data/ferrum.db?mode=rwc"
# Optional no-op for shared templates:
# export FERRUM_DB_TLS_MODE=disable
# Do not set database TLS certificate paths for SQLite.
```

## TLS Mode Reference

| Mode          | PostgreSQL | MySQL | MongoDB | Encrypted | Server Cert Verified | Hostname Verified | Use Case |
|---------------|------------|-------|---------|-----------|----------------------|-------------------|----------|
| `disable`     | Yes        | Yes   | Yes     | No        | No                   | No                | Development / SQLite no-op in shared templates |
| `allow`       | Yes        | No    | No      | No        | No                   | No                | PostgreSQL-only; the pinned driver opens plaintext only and never retries TLS |
| `prefer`      | Yes        | Yes   | No      | Maybe     | No                   | No                | Opportunistic TLS, not production-safe |
| `require`     | Yes        | Yes   | Yes     | Yes       | No                   | No                | Testing or separately authenticated private networks |
| `verify-ca`   | Yes        | Yes   | No      | Yes       | Yes                  | No                | SQL databases with trusted CA but dynamic hostnames |
| `verify-full` | Yes        | Yes   | Yes     | Yes       | Yes                  | Yes               | **Production (recommended)** |

`require` has the same security posture across supported network databases: it requires encryption but skips server certificate and hostname verification. For MongoDB specifically, Ferrum implements this as the driver's `allow_invalid_certificates=true` TLS option. Use `verify-full` for production.

## Managed Database Services

Most managed database services (AWS RDS, Azure Database, Google Cloud SQL) provide TLS by default. Use the CA certificate bundle provided by the cloud provider.

### AWS RDS PostgreSQL

```bash
export FERRUM_DB_TYPE=postgres
export FERRUM_DB_URL="postgres://ferrum:password@mydb.xxxx.us-east-1.rds.amazonaws.com:5432/ferrum"
export FERRUM_DB_TLS_MODE=verify-full
export FERRUM_DB_TLS_CA_CERT_PATH=/etc/ferrum/rds-combined-ca-bundle.pem
```

### AWS RDS MySQL

```bash
export FERRUM_DB_TYPE=mysql
export FERRUM_DB_URL="mysql://ferrum:password@mydb.xxxx.us-east-1.rds.amazonaws.com:3306/ferrum"
export FERRUM_DB_TLS_MODE=verify-full
export FERRUM_DB_TLS_CA_CERT_PATH=/etc/ferrum/rds-combined-ca-bundle.pem
```

### Azure Database for PostgreSQL

```bash
export FERRUM_DB_TYPE=postgres
export FERRUM_DB_URL="postgres://ferrum:password@mydb.postgres.database.azure.com:5432/ferrum"
export FERRUM_DB_TLS_MODE=verify-full
export FERRUM_DB_TLS_CA_CERT_PATH=/etc/ferrum/DigiCertGlobalRootCA.crt.pem
```

### MongoDB Atlas

TLS is enabled by default when using `mongodb+srv://` URLs:

```bash
export FERRUM_DB_TYPE=mongodb
export FERRUM_DB_URL="mongodb+srv://ferrum:password@cluster0.abc123.mongodb.net/ferrum?retryWrites=true&w=majority"
export FERRUM_MONGO_DATABASE=ferrum
# No FERRUM_DB_TLS_MODE needed — Atlas enables TLS by default via mongodb+srv://
```

### AWS DocumentDB

```bash
export FERRUM_DB_TYPE=mongodb
export FERRUM_DB_URL="mongodb://ferrum:password@docdb-cluster.xxxx.us-east-1.docdb.amazonaws.com:27017/ferrum?retryWrites=false"
export FERRUM_MONGO_DATABASE=ferrum
export FERRUM_DB_TLS_MODE=verify-full
export FERRUM_DB_TLS_CA_CERT_PATH=/etc/ferrum/rds-combined-ca-bundle.pem
```

**Note:** DocumentDB requires `retryWrites=false` (retryable writes not supported).

## Functional Testing

Hosted unit tests in `tests/unit/config/db_tls_snapshot_tests.rs` cover source
URL encoding/redaction, pool-clone ownership, failed generation cleanup, and
FIFO timeout/teardown fencing. The Secret Backends lane exercises real Vault
fetches, repeated generations, failed candidates, mode `0600`, and final-drop
scrubbing in `vault_database_tls_snapshots_follow_pool_lifetime`. Existing
PostgreSQL/MySQL service tests exercise retained trust across real connection
churn and rejected primary/replica reloads; offline-bootstrap integration tests
cover deferred migrations and failover recovery.

The project includes functional tests that verify TLS database connectivity end-to-end.
Hosted CI provisions PostgreSQL/MySQL TLS and MongoDB TLS/require/mTLS fixtures
inline in the `data_services` functional shards (`.github/workflows/ci.yml`) and sets
`FERRUM_DB_TLS_REQUIRED=1` so a missing TLS fixture fails the job instead of
silently skipping. Local developers keep the opt-out by leaving that flag unset
when the containers are not running.

### Setup

`scripts/setup_db_tls.sh` (also reachable as `tests/scripts/setup_db_tls.sh`)
creates a disposable PostgreSQL/MySQL TLS stack from `docker-compose.tls-test.yml`.
It needs Docker Compose v2 and OpenSSL. Each run generates a fresh CA,
seven-day certificates, and random PostgreSQL, MySQL and MySQL root passwords
in a new private directory (default `/tmp/ferrum-db-tls-certs`; pass another
path whose parent exists). Never point it at real database data.

```bash
# Generate certificates and start TLS-enabled PostgreSQL/MySQL containers
./scripts/setup_db_tls.sh

# MongoDB TLS/mTLS fixtures are owned by hosted data-plane CI. Local Mongo TLS
# cells skip unless FERRUM_TEST_MONGO_CERT_DIR / 27018 / 27019 are already present.

# Build the gateway
cargo build
```

What the helper guarantees:

- **Loopback only.** PostgreSQL publishes `127.0.0.1:15432` and MySQL
  `127.0.0.1:13306`; nothing listens on other host interfaces.
- **TLS required.** PostgreSQL rejects every non-TLS TCP connection
  (`hostnossl ... reject`) and MySQL runs with `require_secure_transport=ON`.
  The healthchecks run an authenticated `SELECT 1` with CA and hostname
  verification.
- **No fixed credentials.** Passwords are generated per run and reach the
  containers as Compose file secrets (`*_PASSWORD_FILE`) and MySQL option files.
  They never appear on a command line, in the healthcheck configuration, or in
  setup output, and setup failures do not dump container logs. When Compose
  itself cannot start the fixtures (a host port already allocated, a bind
  source the Docker host cannot see, an unreachable daemon), setup prints only
  the matching Compose error lines, which carry no credentials; "readiness
  failed" is reserved for containers that started but never passed their
  `SELECT 1` healthcheck. A missing `docker compose` plugin is reported before
  anything is generated.
- **Private files.** The directory is mode `0700`; keys, passwords, option files
  and `connections.env` are `0600`. These are plain bind-mounted files, not
  encrypted secret storage, so anyone with Docker or root access on the host can
  still read them (including from the database processes' environment).
- **Safe reruns.** Setup refuses an existing directory or an existing
  `ferrum-test-pg-tls` / `ferrum-test-mysql-tls` container rather than replacing
  it, and refuses a directory inside the repository checkout unless you pass
  `--allow-repo-dir` (the default name and `connections.env` are gitignored).
  Remove containers or directories left by older versions of the helper
  manually: `docker rm -f ferrum-test-pg-tls ferrum-test-mysql-tls` and delete
  the old directory.

`connections.env` holds two lines for clients on the host:

```text
PG_TLS_URL=postgres://ferrum:<generated>@localhost:15432/ferrum?sslmode=verify-full&sslrootcert=<dir>/ca.crt
MYSQL_TLS_URL=mysql://ferrum:<generated>@localhost:13306/ferrum?ssl-mode=VERIFY_IDENTITY&ssl-ca=<dir>/ca.crt
```

Generated passwords are hexadecimal and the directory path is limited to
`A-Z a-z 0-9 . _ - /`, so the URLs need no escaping. Load them into a client's
environment instead of printing them or passing them as command-line arguments.
The functional tests read this file from `FERRUM_TEST_CERT_DIR` (default
`/tmp/ferrum-db-tls-certs`); they strip the URL's TLS query and set
`FERRUM_DB_TLS_MODE` per test instead. There is no fallback password: a running
fixture without `connections.env` fails the SQL TLS tests.

Hosted data-plane CI provisions its own SQL TLS containers inline in
`.github/workflows/ci.yml` with the same contract: loopback-only ports,
generated file-based credentials, and `connections.env` under
`FERRUM_TEST_CERT_DIR`. It also sets `FERRUM_DB_TLS_REQUIRED=1`.

The files are owned by your user with mode `0600` and are read inside the
containers by root. Under Docker user-namespace remapping, container root
cannot read them and the fixture fails to start; run it on a daemon without
`userns-remap`.

#### MongoDB sample profile

The MongoDB services in `docker-compose.yml` are opt-in and have no default
password:

```bash
export MONGO_PASSWORD="$(openssl rand -hex 32)"
export FERRUM_ADMIN_JWT_SECRET="change-me-to-a-32-character-admin-secret"
docker compose --profile mongodb up -d mongodb ferrum-mongodb
```

The Mongo container refuses to start when `MONGO_PASSWORD` is missing, shorter
than 32 characters, or contains characters outside `A-Z a-z 0-9 . _ ~ -` (the
gateway embeds it in its `mongodb://` URL without escaping). Port `27017` is not
published to the host. Changing `MONGO_PASSWORD` does not change the password
stored in an existing volume; see
[the upgrade guide](upgrade_guide.md#development-compose-fixtures) to
rotate it.

### Run Tests

```bash
# Run all database TLS tests (PostgreSQL/MySQL/SQLite)
cargo test --test functional_tests functional_db_tls -- --ignored --nocapture

# Run individual SQL TLS tests
cargo test --test functional_tests test_postgresql_tls_verify_full -- --ignored --nocapture
cargo test --test functional_tests test_mysql_tls_verify_identity -- --ignored --nocapture
cargo test --test functional_tests test_sqlite_without_tls_settings -- --ignored --nocapture

# Run MongoDB TLS/mTLS tests (hosted CI provisions fixtures; local skips by default)
cargo test --test functional_tests test_mongodb_tls_connection -- --ignored --nocapture
cargo test --test functional_tests test_mongodb_tls_require_connection -- --ignored --nocapture
cargo test --test functional_tests test_mongodb_mtls_connection -- --ignored --nocapture
```

### Test Coverage

| Test                                   | Database   | TLS Mode        | What It Verifies                                |
|----------------------------------------|------------|-----------------|------------------------------------------------|
| `test_postgresql_tls_verify_full`      | PostgreSQL | verify-full     | Full cert verification + CRUD + proxy routing   |
| `test_postgresql_tls_require`          | PostgreSQL | require         | Encrypted connection + CRUD + proxy routing     |
| `test_mysql_tls_verify_identity`       | MySQL      | verify-full     | Full cert verification + CRUD + proxy routing   |
| `test_mysql_tls_required`              | MySQL      | require         | Encrypted connection + CRUD + proxy routing     |
| `test_sqlite_without_tls_settings`     | SQLite     | N/A             | SQLite starts with no database TLS settings     |
| `test_health_endpoint_shows_db_status` | PostgreSQL | require         | Health endpoint works with TLS database         |
| `test_mongodb_tls_connection`          | MongoDB    | verify-full     | Full cert verification + CRUD + proxy routing   |
| `test_mongodb_tls_require_connection`  | MongoDB    | require         | Encrypted connection + CRUD + proxy routing     |
| `test_mongodb_mtls_connection`         | MongoDB    | verify-full+mTLS| Client cert auth + CRUD + proxy routing         |

Per-helper coverage:

- The SQL helper (`run_crud_and_proxy_tests` in
  `tests/functional/functional_db_tls_test.rs`), used by the PostgreSQL, MySQL,
  and SQLite TLS tests, creates an upstream, proxy, consumer, and plugin config
  via the Admin API, reads back the proxy, consumer, and plugin config, waits
  for database polling to load the proxy into the routing table, sends an HTTP
  request through the proxy to verify end-to-end routing, updates and verifies
  the proxy, lists proxies, consumers, upstreams, and plugin configs, and
  deletes all created resources. The upstream is created but never read back
  individually, and cleanup DELETE responses are not asserted.
- The MongoDB helper (`run_crud_and_proxy_tests` in
  `tests/functional/functional_mongodb_test.rs`), used by the MongoDB
  TLS/mTLS tests, creates a proxy, consumer, and plugin config via the Admin
  API, reads back the proxy and consumer (the plugin config is not read back),
  waits for database polling, sends an HTTP request through the proxy, updates
  the proxy, deletes all three resources and asserts each DELETE succeeds, and
  verifies the deleted proxy returns `404`. It creates no upstream and performs
  no list operation.
- `test_health_endpoint_shows_db_status` starts the gateway against a TLS
  PostgreSQL database and checks `GET /health` only; it does not run the CRUD
  cycle. The table above already separates this health scenario.

### Cleanup

```bash
# Stop and remove the PostgreSQL/MySQL TLS test containers
./scripts/setup_db_tls.sh --cleanup
```

Pass the same custom directory after `--cleanup` if you used one at setup.
Cleanup checks the directory's ownership marker and the containers' path labels,
then removes the containers, their volumes and network, and the private
directory. A failed setup runs the same cleanup. Deleting files is not secure
erasure. If cleanup is interrupted, remove the containers and directory by hand.
Directories created by older versions of the helper have no ownership marker, so
cleanup refuses them; delete them manually.

## Troubleshooting

### "certificate verify failed" / "ssl_ca_file not found"

- Verify the CA cert path exists and is readable by the gateway process
- Ensure the CA cert was used to sign the server's certificate
- For `verify-full`: ensure the server hostname or IP address is in the certificate's SAN. A matching CN alone is not enough

### "SSL required" from MySQL

MySQL's `require_secure_transport=ON` rejects non-TLS connections. Set at least `FERRUM_DB_TLS_MODE=require`.

### PostgreSQL key permission errors

PostgreSQL requires the server key file to have `chmod 600` and be owned by the postgres user. The setup script handles this via a copy-and-chown step.

### Connection works without TLS env vars

If the database URL already contains TLS parameters (for example, `?sslmode=verify-full`), avoid also setting `FERRUM_DB_TLS_MODE` for that connection. For SQL backends (PostgreSQL/MySQL) the gateway logs a startup warning when it detects both sources: the `FERRUM_DB_TLS_*` parameters are appended to the URL, and where both set the same thing the driver uses the last value, which is Ferrum's. For MongoDB the two sources are mutually exclusive: setting `FERRUM_DB_TLS_MODE` alongside a URI that carries TLS options (a `tls`/`ssl` query parameter or the `mongodb+srv://` implicit-TLS scheme) is a hard startup error, so configure MongoDB TLS in exactly one place.

Under enforced FIPS mode, URL-owned TLS is the supported alternative when `FERRUM_DB_TLS_MODE` is unset: every PostgreSQL/MySQL primary, failover, and read-replica URL must carry a verifying mode (`sslmode=verify-ca` / `sslmode=verify-full`, or MySQL `ssl-mode=VERIFY_CA` / `ssl-mode=VERIFY_IDENTITY`), and with `verify-ca` a CA (`sslrootcert`, or MySQL `ssl-ca`). A plain `postgres://…` / `mysql://…` URL, or one with a weaker mode such as `sslmode=require`, is refused at FIPS admission. Each URL must then also carry its own client certificate and key (`sslcert` and `sslkey`, or MySQL `ssl-cert` and `ssl-key`) and no password.

## Failover and Read Replica URLs

### SQL Databases (PostgreSQL, MySQL)

When using `FERRUM_DB_FAILOVER_URLS` or `FERRUM_DB_READ_REPLICA_URL`, the same
`FERRUM_DB_TLS_MODE` and certificate path settings apply to all SQL database connections. With `FERRUM_DB_TLS_LIVE_RELOAD_ENABLED=true`, primary and admin-read replica SQL pools are reconnected after watched database TLS source bytes change.
Where a URL sets the same thing, `FERRUM_DB_TLS_*` wins. If your failover or
replica databases require different TLS parameters, leave `FERRUM_DB_TLS_MODE`
unset and put the parameters of every database, the primary included, in its URL:

```
FERRUM_DB_URL=postgres://primary:5432/ferrum?sslmode=verify-full&sslrootcert=/certs/ca.pem
FERRUM_DB_FAILOVER_URLS=postgres://standby1:5432/ferrum?sslmode=verify-full&sslrootcert=/certs/ca.pem,postgres://standby2:5432/ferrum?sslmode=require
```

### MongoDB

MongoDB handles failover differently from SQL backends:

- **`FERRUM_DB_READ_REPLICA_URL` does not apply to MongoDB.** Ferrum's MongoDB config store forces primary reads for authoritative polling consistency and ignores URI `readPreference`.

- **`FERRUM_DB_FAILOVER_URLS` is typically unnecessary for MongoDB replica sets.** List all members directly in `FERRUM_DB_URL` and the driver handles failover natively:

```
FERRUM_DB_URL=mongodb://mongo1:27017,mongo2:27017,mongo3:27017/ferrum?replicaSet=rs0&tls=true&tlsCAFile=/certs/ca.pem
```

See [docs/mongodb.md](mongodb.md) for the full MongoDB deployment guide including Atlas, DocumentDB, and Kubernetes examples.
