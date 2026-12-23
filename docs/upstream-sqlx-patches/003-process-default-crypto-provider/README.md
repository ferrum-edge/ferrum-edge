# SQLx rustls connector: prefer the process-default `CryptoProvider`

> Governance: tracked in [docs/dependency-policy.md](../../dependency-policy.md).
> Any change to `vendor/sqlx-core-0.9.1-ferrum-patched/` must regenerate the drift
> manifest (`scripts/update_vendor_integrity.sh`).

## Status

Deliberate fork — re-affirmed 2026-12-23 by @jeremyjpj0916: SQLx 0.9.1 is still the newest release and still builds its own rustls provider; transact-rs/sqlx#4553 (merged 2026-12-17, not released) adds `AnyConnectOptions::rustls_config`, which can replace this patch, so the fork stays until the next SQLx release.

Owner: Ferrum Edge maintainers. This patch resolves Ferrum issue #8098 and
follows the weekly review and stable-release checkpoint in [dependency
policy](../../dependency-policy.md#deliberate-fork-policy-and-sla).

Upstream will not take it in this form.
[transact-rs/sqlx#4553](https://github.com/transact-rs/sqlx/pull/4553) (merged
2026-12-17, in no release as of 2026-12-23; the newest is 0.9.1) deliberately
keeps ignoring `CryptoProvider::get_default()`, because rustls 0.24 deletes that
function. It adds explicit options instead: `rustls_crypto_provider` on the
PostgreSQL and MySQL connect options, and `rustls_config` (a whole
`rustls::ClientConfig`) on those and on `AnyConnectOptions`. Ferrum connects
through SQLx `Any`, so `AnyConnectOptions::rustls_config` is the replacement
for this patch; see [Retirement](#retirement).

Backporting that option was considered and rejected: it changes `sqlx-postgres`
and `sqlx-mysql` as well, so it would mean vendoring two more crates for a
provider choice that one function in `sqlx-core` can make.

## The problem

Upstream `sqlx-core` 0.9.1 (`src/net/tls/tls_rustls.rs`) constructs a fresh
`rustls::crypto::ring::default_provider()` or
`rustls::crypto::aws_lc_rs::default_provider()` on every `connector()` call and
never consults `rustls::crypto::CryptoProvider::get_default()`.

On `rustls` 0.23.48:

- `ring::default_provider()` orders `secp384r1` ahead of `X25519`, bypassing
  Ferrum's pinned ordinary-profile order (`X25519, secp256r1, secp384r1`) and
  bypassing Ferrum's CPU-selected record-layer cipher suites
  (`FERRUM_TLS_AEAD_BACKEND`) on PostgreSQL and MySQL TLS connections.
- `aws_lc_rs::default_provider()` orders `X25519MLKEM768` ahead of `secp384r1`
  and `secp256r1`, bypassing Ferrum's pinned FIPS-profile order
  (`secp256r1, secp384r1, X25519MLKEM768`) on `fips` builds.

## Patch

[`sqlx-core-process-default-crypto-provider.patch`](sqlx-core-process-default-crypto-provider.patch)
applies on top of `sqlx-core` 0.9.1 plus
[patch 001](../001-verify-ca-name-context/README.md) in
`vendor/sqlx-core-0.9.1-ferrum-patched/src/net/tls/tls_rustls.rs`.

- `connector()` resolves its provider through `resolve_crypto_provider()`:
  - When `CryptoProvider::get_default()` is installed, it reuses
    `Arc::clone(installed)` across the `ClientConfig` builder, `DummyTlsVerifier`,
    and `NoHostnameTlsVerifier` (`verify-ca`).
  - Fail-closed FIPS check: when `sqlx-core` is compiled on its `aws-lc-rs` arm
    and `rustls/fips` is unified into the build graph
    (`rustls::crypto::aws_lc_rs::default_provider().fips() == true`), an
    installed process-default provider whose `.fips()` is `false` is refused
    with `Error::Tls` instead of silently downgrading SQL TLS outside the
    validated module.
  - When no process default has been installed (for example in standalone
    library/unit tests), `fallback_crypto_provider()` preserves the compile-time
    feature-selected default (`aws_lc_rs` or `ring`).
- `ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions()`
  maps errors with `.map_err(Error::tls)?` rather than `.unwrap()`, so a custom
  installed provider with an unusable suite set returns a clean `Error::Tls`
  instead of panicking.

## Regression coverage

Three subprocess-isolated unit tests appended to `net::tls::tls_rustls::tests`
in `vendor/sqlx-core-0.9.1-ferrum-patched/src/net/tls/tls_rustls.rs` (run by the
hosted `test-vendor-patches` job via `--lib tls_rustls::tests`):

- `connector_falls_back_to_feature_provider_when_no_default_is_installed` —
  confirms `connector()` still succeeds with the compile-time feature provider
  when no process default is installed.
- `connector_prefers_installed_process_default_provider` — installs a provider
  with a reversed key-exchange group order and proves `connector()` reuses that
  exact `Arc<CryptoProvider>` (`Arc::ptr_eq`) and preserves its group order
  across `verify-full`, `verify-ca`, and `require`.
- `connector_errors_without_panicking_when_installed_provider_has_no_suites` —
  confirms an installed provider with empty `cipher_suites` returns `Error::Tls`
  rather than panicking.

Gateway-level end-to-end coverage lives in
`tests/unit/tls/fips_kx_group_order_tests.rs` (run on both ordinary CI and the
`FIPS Build & Test` lane's `tls::fips_` filter):

- `sqlx_postgres_and_mysql_tls_use_process_default_provider_order` — captures
  real PostgreSQL and MySQL `ClientHello` `supported_groups` after
  `fips::install_crypto_provider()` and asserts exact equality with
  `ORDINARY_PROFILE_KX_GROUP_ORDER` (ordinary build) or
  `FIPS_PROFILE_KX_GROUP_ORDER` (`fips` build).
- `sqlx_lazy_pool_installs_pinned_provider_when_bootstrap_did_not_run` —
  proves library callers using `EffectiveSqlBackend::connect_lazy` without
  gateway bootstrap still install `fips::base_crypto_provider()` and advertise
  the pinned order.
- `fips_sqlx_tls_refuses_non_fips_process_default_provider` (`#[cfg(feature = "fips")]`) —
  installs a non-FIPS (`ring`) process default on a `fips` build and proves both
  PostgreSQL and MySQL fail closed with `Error::Tls` before sending a
  `ClientHello`.

## Retirement

Retire on the next SQLx release, the first that contains
[transact-rs/sqlx#4553](https://github.com/transact-rs/sqlx/pull/4553). Do not
wait for SQLx to read `CryptoProvider::get_default()`; it will not. Instead,
pass a `rustls::ClientConfig` built from `fips::base_crypto_provider()` through
`AnyConnectOptions::rustls_config` wherever Ferrum opens a SQL pool. That config
replaces SQLx's own TLS setup, so Ferrum then has to build the root store, the
client certificate, and the `require` / `verify-ca` / `verify-full` verifiers
itself. The gateway key-exchange tests above must keep passing. The FIPS refusal
test then becomes one that shows the connection stays in the FIPS module whatever
the process default is.
The patch also has to go before Ferrum moves to rustls 0.24, which has no
process-default provider to read.

The same release makes a configured root CA exclusive, which is most of
[patch 001](../001-verify-ca-name-context/README.md), so evaluate both together.

Remove this entry from `docs/dependency-policy.md`,
`docs/vendored-patch-lifecycle.json`, and `docs/README.md`, and regenerate
`vendor/VENDOR_INTEGRITY.sha256`. Drop `vendor/sqlx-core-0.9.1-ferrum-patched/`
and the `[patch.crates-io]` entries only once
[patch 001](../001-verify-ca-name-context/README.md) is also retired.
