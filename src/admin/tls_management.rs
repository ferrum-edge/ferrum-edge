use std::sync::{Arc, OnceLock};
#[cfg(feature = "acme")]
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http_body_util::Full;
use hyper::{Response, StatusCode};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use serde::Deserialize;
use serde_json::{Value, json};
#[cfg(feature = "acme")]
use tracing::warn;
use uuid::Uuid;

use super::preconditions::{self, IfMatch};
use super::{AdminState, PaginationParams};
use crate::admin::jwt_auth::AdminKeyTier;
use crate::tls::acme::{AcmeCertificateRecord, AcmeError, AcmeIssuedCertificateInput};
#[cfg(feature = "acme")]
use crate::tls::acme::{
    AcmeDns01ChallengeRecord, AcmeHttp01ChallengeRecord, AcmeOrderFinalization, AcmeOrderInput,
    AcmeOrderRecord, AcmeOrderStatus, AcmeTlsAlpn01ChallengeRecord,
};
use crate::tls::managed::{ManagedTlsError, ManagedTlsMaterialKind, ManagedTlsRecord};

/// Process-level fallback `EnvConfig` for modes that run an Admin API without a
/// `ProxyState` (`cp` and `node_agent`), so `GET /admin/tls/inventory`,
/// `/metrics` TLS inventory, and `DELETE /admin/tls/*` reference guards see the
/// process's own `FERRUM_*_TLS_*` sources instead of treating `env_config` as
/// absent.
static PROCESS_ENV_CONFIG: OnceLock<ArcSwap<Option<Arc<crate::config::EnvConfig>>>> =
    OnceLock::new();

fn process_env_config_slot() -> &'static ArcSwap<Option<Arc<crate::config::EnvConfig>>> {
    PROCESS_ENV_CONFIG.get_or_init(|| ArcSwap::new(Arc::new(None)))
}

/// Register the running process's resolved `EnvConfig` for modes without a
/// `ProxyState` (`cp`, `node_agent`).
pub(crate) fn set_process_env_config(env_config: Arc<crate::config::EnvConfig>) {
    process_env_config_slot().store(Arc::new(Some(env_config)));
}

fn effective_env_config(state: &AdminState) -> Option<Arc<crate::config::EnvConfig>> {
    if let Some(proxy) = state.proxy_state.as_ref() {
        return Some(Arc::clone(&proxy.env_config));
    }
    if state.mode == "cp" || state.mode == "node_agent" {
        return process_env_config_slot().load().as_ref().clone();
    }
    None
}

/// Concurrent live `GET /admin/tls/inventory` collections admitted onto the
/// blocking pool process-wide so bursts of slow remote/filesystem inventory
/// probes cannot saturate the shared blocking pool and delay TLS mutations or
/// spec writes.
const MAX_CONCURRENT_TLS_INVENTORY_JOBS: usize = 4;

static TLS_INVENTORY_SLOTS: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| {
        Arc::new(tokio::sync::Semaphore::new(
            MAX_CONCURRENT_TLS_INVENTORY_JOBS,
        ))
    });

pub(super) async fn handle_inventory(
    state: &AdminState,
    pagination: &PaginationParams,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let env_config = effective_env_config(state);
    let config = state
        .proxy_state
        .as_ref()
        .map(|proxy| proxy.config.load_full())
        .or_else(|| {
            state
                .cached_config
                .as_ref()
                .map(|cached| cached.load_full())
        });
    let Ok(permit) = Arc::clone(&TLS_INVENTORY_SLOTS).acquire_owned().await else {
        return Ok(super::json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({"error": "TLS inventory worker admission unavailable"}),
        ));
    };
    // `TlsInventory::collect` performs blocking filesystem/remote-secret I/O
    // and X.509/CRL parsing; run it off the Tokio async worker threads while
    // holding the bounded inventory permit until collection exits.
    let inventory = match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        crate::tls::inventory::TlsInventory::collect(env_config.as_deref(), config.as_deref())
    })
    .await
    {
        Ok(inventory) => inventory,
        Err(error) => {
            tracing::error!("TLS inventory worker failed: {error}");
            return Ok(super::json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "TLS inventory collection failed"}),
            ));
        }
    };
    let body = super::paginate_response(&inventory.entries, pagination);
    Ok(super::json_response(StatusCode::OK, &body))
}

/// Metrics-safe inventory producer for the cached snapshot (issue #2410).
///
/// Holds the resolved `EnvConfig` and the *live* gateway-config `ArcSwap`, so a
/// background refresh always collects against the currently published config
/// without the admin state having to re-register on every reload.
struct AdminTlsInventoryCollector {
    env_config: Option<Arc<crate::config::EnvConfig>>,
    config: Option<Arc<arc_swap::ArcSwap<crate::config::types::GatewayConfig>>>,
    /// Every clone of one `AdminState` shares this allocation. Retaining it
    /// also prevents allocator address reuse while this collector remains
    /// registered, making the pointer a stable serving-cycle identity.
    serving_cycle_guard: Arc<arc_swap::ArcSwap<Option<crate::admin::CachedDbHealthResult>>>,
}

impl crate::tls::inventory_cache::TlsInventoryCollector for AdminTlsInventoryCollector {
    fn collect_public_metadata(&self) -> crate::tls::inventory::TlsInventory {
        let config = self.config.as_ref().map(|config| config.load_full());
        crate::tls::inventory::TlsInventory::collect_public_metadata(
            self.env_config.as_deref(),
            config.as_deref(),
        )
    }

    fn serving_cycle_key(&self) -> Option<usize> {
        Some(Arc::as_ptr(&self.serving_cycle_guard) as usize)
    }
}

fn metrics_inventory_collector(
    state: &AdminState,
) -> Arc<dyn crate::tls::inventory_cache::TlsInventoryCollector> {
    let env_config = effective_env_config(state);
    let config = state
        .proxy_state
        .as_ref()
        .map(|proxy| Arc::clone(&proxy.config))
        .or_else(|| state.cached_config.clone());
    Arc::new(AdminTlsInventoryCollector {
        env_config,
        config,
        serving_cycle_guard: Arc::clone(&state.cached_db_health),
    })
}

/// Ensure the selected cache's collector exists for direct metrics-handler callers
/// that did not start through an admin serving path.
pub(super) fn install_metrics_inventory_collector(state: &AdminState) {
    let cache = super::tls_inventory_cache(state);
    if cache.collector_installed() {
        return;
    }
    cache.install_collector(metrics_inventory_collector(state));
}

/// Install the collector owned by this admin serving cycle.
///
/// Unlike scrape-time installation, a sequential in-process restart must
/// replace the prior cycle's captured config handles. The cache marks its
/// current snapshot stale so the warmup refresh publishes the new cycle.
pub(super) fn replace_metrics_inventory_collector_for_serving_cycle(state: &AdminState) {
    super::tls_inventory_cache(state)
        .replace_collector_for_serving_cycle(metrics_inventory_collector(state));
}

pub(super) async fn handle_events(
    pagination: &PaginationParams,
    query: Option<&str>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let filter = match parse_event_filter(query) {
        Ok(filter) => filter,
        Err(error) => {
            return Ok(super::json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": error}),
            ));
        }
    };
    let events = crate::tls::events::global_event_log().list(&filter);
    let body = super::paginate_response(&events, pagination);
    Ok(super::json_response(StatusCode::OK, &body))
}

pub(super) async fn handle_list_managed(
    kind: ManagedTlsMaterialKind,
    pagination: &PaginationParams,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let store = match managed_store_response() {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    let records = match store.list(kind) {
        Ok(records) => records,
        Err(error) => return Ok(managed_error_response(error)),
    };
    let body = super::paginate_response(&records, pagination);
    Ok(super::json_response(StatusCode::OK, &body))
}

pub(super) async fn handle_list_acme_certificates(
    pagination: &PaginationParams,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let store = match acme_certificate_store_response() {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    let records = match store.list_certificates() {
        Ok(records) => records,
        Err(error) => return Ok(acme_error_response(error)),
    };
    let body = super::paginate_response(&records, pagination);
    Ok(super::json_response(StatusCode::OK, &body))
}

pub(super) async fn handle_get_acme_certificate(
    state: &AdminState,
    key_tier: AdminKeyTier,
    id: &str,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let store = match acme_certificate_store_response() {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    match store.get_certificate(id) {
        Ok(record) => Ok(with_tls_record_etag(
            super::json_response(StatusCode::OK, &json!(record.summary())),
            state,
            key_tier,
            ACME_CERTIFICATE_ETAG_KIND,
            &record.id,
            &record,
        )),
        Err(error) => Ok(acme_error_response(error)),
    }
}

pub(super) async fn handle_list_acme_orders(
    pagination: &PaginationParams,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let store = match acme_order_store_response() {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    let records = match store.list_orders() {
        Ok(records) => records,
        Err(error) => return Ok(acme_error_response(error)),
    };
    let body = super::paginate_response(&records, pagination);
    Ok(super::json_response(StatusCode::OK, &body))
}

pub(super) async fn handle_get_acme_order(id: &str) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let store = match acme_order_store_response() {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    match store.get_order(id) {
        Ok(record) => Ok(super::json_response(
            StatusCode::OK,
            &json!(record.summary()),
        )),
        Err(error) => Ok(acme_error_response(error)),
    }
}

pub(super) async fn handle_list_acme_accounts(
    pagination: &PaginationParams,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let certificate_store = match acme_certificate_store_response() {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    let order_store = match acme_order_store_response() {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    let certificate_refs = match certificate_store.list_certificate_account_refs() {
        Ok(refs) => refs,
        Err(error) => return Ok(acme_error_response(error)),
    };
    // A *missing* account store file is already a successful empty read inside
    // the shared store — accounts are also derivable from orders, so an empty
    // credential set is a legitimate answer. An `Err` from opening the store is
    // something else entirely: an invalid store path, an unreadable or corrupt
    // document, a malformed lock-timeout setting. Reporting any of those as
    // "no persisted credentials" tells an operator their accounts are gone when
    // in fact they are unreachable, so it fails closed here instead.
    let persisted_account_metas = match acme_account_store_response() {
        Ok(store) => match store.list_account_meta() {
            Ok(accounts) => accounts,
            Err(error) => return Ok(acme_error_response(error)),
        },
        Err(response) => return Ok(*response),
    };
    let accounts =
        match order_store.list_accounts_from_meta(&certificate_refs, &persisted_account_metas) {
            Ok(accounts) => accounts,
            Err(error) => return Ok(acme_error_response(error)),
        };
    let body = super::paginate_response(&accounts, pagination);
    Ok(super::json_response(StatusCode::OK, &body))
}

pub(super) async fn handle_get_managed(
    state: &AdminState,
    key_tier: AdminKeyTier,
    kind: ManagedTlsMaterialKind,
    id: &str,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let store = match managed_store_response() {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    match store.get(id) {
        Ok(record) if record.kind == kind => Ok(with_tls_record_etag(
            super::json_response(StatusCode::OK, &json!(record.summary())),
            state,
            key_tier,
            MANAGED_TLS_ETAG_KIND,
            &record.id,
            &record,
        )),
        Ok(record) => Ok(super::json_response(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!(
                    "managed TLS record '{}' has kind {}, expected {}",
                    id,
                    record.kind.as_str(),
                    kind.as_str()
                )
            }),
        )),
        Err(error) => Ok(managed_error_response(error)),
    }
}

pub(super) async fn handle_create_certificate(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    body_bytes: &[u8],
    if_match: Option<&IfMatch>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(response) = state.admit_non_config_db_write().await {
        return Ok(response);
    }
    let request = match parse_json::<ManagedCertificateRequest>(body_bytes) {
        Ok(request) => request,
        Err(response) => return Ok(*response),
    };
    let store = match managed_store_response_async().await {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    let (record, overwrite) = match certificate_record_from_request(None, request, false) {
        Ok(value) => value,
        Err(error) => {
            return Ok(super::json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": error}),
            ));
        }
    };
    Ok(respond_managed_upsert(
        state,
        actor,
        store,
        record,
        overwrite,
        TlsWritePrecondition::new(state, if_match),
        StatusCode::CREATED,
    )
    .await)
}

pub(super) async fn handle_update_certificate(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    id: &str,
    body_bytes: &[u8],
    if_match: Option<&IfMatch>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(response) = state.admit_non_config_db_write().await {
        return Ok(response);
    }
    let request = match parse_json::<ManagedCertificateRequest>(body_bytes) {
        Ok(request) => request,
        Err(response) => return Ok(*response),
    };
    let store =
        match preflight_managed_store_kind(id, ManagedTlsMaterialKind::Certificate, true).await {
            Ok(store) => store,
            Err(response) => return Ok(*response),
        };
    let (record, _) = match certificate_record_from_request(Some(id), request, true) {
        Ok(value) => value,
        Err(error) => {
            return Ok(super::json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": error}),
            ));
        }
    };
    Ok(respond_managed_update(
        state,
        actor,
        store,
        record,
        TlsWritePrecondition::new(state, if_match),
    )
    .await)
}

pub(super) async fn handle_create_ca_bundle(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    body_bytes: &[u8],
    if_match: Option<&IfMatch>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(response) = state.admit_non_config_db_write().await {
        return Ok(response);
    }
    let request = match parse_json::<ManagedCaBundleRequest>(body_bytes) {
        Ok(request) => request,
        Err(response) => return Ok(*response),
    };
    let store = match managed_store_response_async().await {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    let (record, overwrite) = match ca_bundle_record_from_request(None, request, false) {
        Ok(value) => value,
        Err(error) => {
            return Ok(super::json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": error}),
            ));
        }
    };
    Ok(respond_managed_upsert(
        state,
        actor,
        store,
        record,
        overwrite,
        TlsWritePrecondition::new(state, if_match),
        StatusCode::CREATED,
    )
    .await)
}

pub(super) async fn handle_update_ca_bundle(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    id: &str,
    body_bytes: &[u8],
    if_match: Option<&IfMatch>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(response) = state.admit_non_config_db_write().await {
        return Ok(response);
    }
    let request = match parse_json::<ManagedCaBundleRequest>(body_bytes) {
        Ok(request) => request,
        Err(response) => return Ok(*response),
    };
    let store = match preflight_managed_store_kind(id, ManagedTlsMaterialKind::CaBundle, true).await
    {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    let (record, _) = match ca_bundle_record_from_request(Some(id), request, true) {
        Ok(value) => value,
        Err(error) => {
            return Ok(super::json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": error}),
            ));
        }
    };
    Ok(respond_managed_update(
        state,
        actor,
        store,
        record,
        TlsWritePrecondition::new(state, if_match),
    )
    .await)
}

pub(super) async fn handle_create_crl(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    body_bytes: &[u8],
    if_match: Option<&IfMatch>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(response) = state.admit_non_config_db_write().await {
        return Ok(response);
    }
    let request = match parse_json::<ManagedCrlRequest>(body_bytes) {
        Ok(request) => request,
        Err(response) => return Ok(*response),
    };
    let store = match managed_store_response_async().await {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    let (record, overwrite) = match crl_record_from_request(None, request, false) {
        Ok(value) => value,
        Err(error) => {
            return Ok(super::json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": error}),
            ));
        }
    };
    Ok(respond_managed_upsert(
        state,
        actor,
        store,
        record,
        overwrite,
        TlsWritePrecondition::new(state, if_match),
        StatusCode::CREATED,
    )
    .await)
}

pub(super) async fn handle_update_crl(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    id: &str,
    body_bytes: &[u8],
    if_match: Option<&IfMatch>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(response) = state.admit_non_config_db_write().await {
        return Ok(response);
    }
    let request = match parse_json::<ManagedCrlRequest>(body_bytes) {
        Ok(request) => request,
        Err(response) => return Ok(*response),
    };
    let store = match preflight_managed_store_kind(id, ManagedTlsMaterialKind::Crl, true).await {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    let (record, _) = match crl_record_from_request(Some(id), request, true) {
        Ok(value) => value,
        Err(error) => {
            return Ok(super::json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": error}),
            ));
        }
    };
    Ok(respond_managed_update(
        state,
        actor,
        store,
        record,
        TlsWritePrecondition::new(state, if_match),
    )
    .await)
}

pub(super) async fn handle_create_ocsp_response(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    body_bytes: &[u8],
    if_match: Option<&IfMatch>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(response) = state.admit_non_config_db_write().await {
        return Ok(response);
    }
    let request = match parse_json::<ManagedOcspResponseRequest>(body_bytes) {
        Ok(request) => request,
        Err(response) => return Ok(*response),
    };
    let store = match managed_store_response_async().await {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    let (record, overwrite) = match ocsp_response_record_from_request(None, request, false) {
        Ok(value) => value,
        Err(error) => {
            return Ok(super::json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": error}),
            ));
        }
    };
    Ok(respond_managed_upsert(
        state,
        actor,
        store,
        record,
        overwrite,
        TlsWritePrecondition::new(state, if_match),
        StatusCode::CREATED,
    )
    .await)
}

pub(super) async fn handle_update_ocsp_response(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    id: &str,
    body_bytes: &[u8],
    if_match: Option<&IfMatch>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(response) = state.admit_non_config_db_write().await {
        return Ok(response);
    }
    let request = match parse_json::<ManagedOcspResponseRequest>(body_bytes) {
        Ok(request) => request,
        Err(response) => return Ok(*response),
    };
    let store =
        match preflight_managed_store_kind(id, ManagedTlsMaterialKind::OcspResponse, true).await {
            Ok(store) => store,
            Err(response) => return Ok(*response),
        };
    let (record, _) = match ocsp_response_record_from_request(Some(id), request, true) {
        Ok(value) => value,
        Err(error) => {
            return Ok(super::json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": error}),
            ));
        }
    };
    Ok(respond_managed_update(
        state,
        actor,
        store,
        record,
        TlsWritePrecondition::new(state, if_match),
    )
    .await)
}

pub(super) async fn handle_create_jwks(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    body_bytes: &[u8],
    if_match: Option<&IfMatch>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(response) = state.admit_non_config_db_write().await {
        return Ok(response);
    }
    let request = match parse_json::<ManagedJwksRequest>(body_bytes) {
        Ok(request) => request,
        Err(response) => return Ok(*response),
    };
    let store = match managed_store_response_async().await {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    let (record, overwrite) = match jwks_record_from_request(None, request, false) {
        Ok(value) => value,
        Err(error) => {
            return Ok(super::json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": error}),
            ));
        }
    };
    Ok(respond_managed_upsert(
        state,
        actor,
        store,
        record,
        overwrite,
        TlsWritePrecondition::new(state, if_match),
        StatusCode::CREATED,
    )
    .await)
}

pub(super) async fn handle_create_acme_certificate(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    body_bytes: &[u8],
    if_match: Option<&IfMatch>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(response) = state.admit_non_config_db_write().await {
        return Ok(response);
    }
    let request = match parse_json::<AcmeCertificateRequest>(body_bytes) {
        Ok(request) => request,
        Err(response) => return Ok(*response),
    };
    let store = match acme_certificate_store_response_async().await {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    let (record, overwrite) = match acme_certificate_record_from_request(None, request, false) {
        Ok(value) => value,
        Err(error) => {
            return Ok(super::json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": error}),
            ));
        }
    };
    Ok(respond_acme_certificate_upsert(
        state,
        actor,
        store,
        record,
        overwrite,
        TlsWritePrecondition::new(state, if_match),
        StatusCode::CREATED,
    )
    .await)
}

pub(super) async fn handle_create_acme_order(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    body_bytes: &[u8],
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(response) = state.admit_non_config_db_write().await {
        return Ok(response);
    }
    #[cfg(not(feature = "acme"))]
    {
        let _ = (actor, body_bytes);
        Ok(super::json_response(
            StatusCode::NOT_IMPLEMENTED,
            &json!({"error": "ACME order creation requires the 'acme' Cargo feature"}),
        ))
    }

    #[cfg(feature = "acme")]
    {
        let request = match parse_json::<AcmeOrderRequest>(body_bytes) {
            Ok(request) => request,
            Err(response) => return Ok(*response),
        };
        let store = match acme_order_store_response() {
            Ok(store) => store,
            Err(response) => return Ok(*response),
        };
        if let Some(response) =
            acme_order_replacement_precheck(&store, request.id.as_deref(), request.allow_overwrite)
        {
            return Ok(response);
        }
        let (record, overwrite) = match acme_order_record_from_request(state, request).await {
            Ok(value) => value,
            Err((status, error)) => {
                return Ok(super::json_response(status, &json!({"error": error})));
            }
        };
        let settlement_state = state.clone();
        let settlement_actor = actor.clone();
        let settlement = crate::admin::audit::spawn_with_request_slot(async move {
            let stored = match offload_store_write("acme_order_upsert", move || {
                store.upsert_order(record, overwrite)
            })
            .await
            {
                Ok(stored) => stored,
                Err(response) => return *response,
            };
            match stored {
                Ok(record) => {
                    persist_acme_account_credentials(&record).await;
                    if settlement_state.admin_audit_enabled {
                        let event = crate::admin::audit::AuditEvent::new(
                            &settlement_actor,
                            "create",
                            "tls_acme",
                            &record.id,
                            crate::config::types::DEFAULT_NAMESPACE,
                            json!({"path": "/admin/tls/acme/orders"}),
                        );
                        super::record_operation_audit(&settlement_state, event).await;
                    }
                    super::json_response(StatusCode::CREATED, &json!(record.summary()))
                }
                Err(error) => acme_error_response(error),
            }
        });
        match settlement.await {
            Ok(response) => Ok(response),
            Err(error) => {
                tracing::error!("ACME order create settlement task failed: {error}");
                Ok(super::json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({"error": "ACME order create settlement failed"}),
                ))
            }
        }
    }
}

pub(super) async fn handle_delete_acme_order(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    id: &str,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(response) = state.admit_non_config_db_write().await {
        return Ok(response);
    }
    let store = match acme_order_store_response() {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    let owned_id = id.to_string();
    let settlement_state = state.clone();
    let settlement_actor = actor.clone();
    let settlement = crate::admin::audit::spawn_with_request_slot(async move {
        let delete_id = owned_id.clone();
        let deleted =
            match offload_store_write("acme_order_delete", move || store.delete_order(&delete_id))
                .await
            {
                Ok(deleted) => deleted,
                Err(response) => return *response,
            };
        match deleted {
            Ok(record) => {
                if settlement_state.admin_audit_enabled {
                    let event = crate::admin::audit::AuditEvent::new(
                        &settlement_actor,
                        "delete",
                        "tls_acme",
                        &owned_id,
                        crate::config::types::DEFAULT_NAMESPACE,
                        json!({"path": format!("/admin/tls/acme/orders/{owned_id}")}),
                    );
                    super::record_operation_audit(&settlement_state, event).await;
                }
                super::json_response(
                    StatusCode::OK,
                    &json!({"deleted": true, "record": record.summary()}),
                )
            }
            Err(error) => acme_error_response(error),
        }
    });
    match settlement.await {
        Ok(response) => Ok(response),
        Err(error) => {
            tracing::error!("ACME order delete settlement task failed: {error}");
            Ok(super::json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "ACME order delete settlement failed"}),
            ))
        }
    }
}

pub(super) async fn handle_finalize_acme_order(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    id: &str,
    body_bytes: &[u8],
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(response) = state.admit_non_config_db_write().await {
        return Ok(response);
    }
    #[cfg(not(feature = "acme"))]
    {
        let _ = (actor, id, body_bytes);
        Ok(super::json_response(
            StatusCode::NOT_IMPLEMENTED,
            &json!({"error": "ACME order finalization requires the 'acme' Cargo feature"}),
        ))
    }

    #[cfg(feature = "acme")]
    {
        let request = match parse_json_or_default::<AcmeOrderFinalizeRequest>(body_bytes) {
            Ok(request) => request,
            Err(response) => return Ok(*response),
        };
        let order_store = match acme_order_store_response() {
            Ok(store) => store,
            Err(response) => return Ok(*response),
        };
        let certificate_store = match acme_certificate_store_response() {
            Ok(store) => store,
            Err(response) => return Ok(*response),
        };
        let order = match order_store.get_order(id) {
            Ok(order) => order,
            Err(error) => return Ok(acme_error_response(error)),
        };
        // Only an active order can be finalized. `valid`, `failed` and
        // `cancelled` are terminal (`AcmeOrderStatus::transition_to`), so this
        // is refused before any CA I/O rather than turning a terminal order
        // back into `valid`. The one exception is a repeat of a finalize that
        // already happened: a `valid` order whose certificate is the one it
        // produced is answered as the success it already was.
        if !order.status.is_active() {
            if let Ok(certificate_id) = acme_finalize_certificate_id(&order, &request) {
                match crate::tls::acme::completed_finalize(
                    &order_store,
                    &certificate_store,
                    &order.id,
                    &certificate_id,
                    order.order_url.as_deref(),
                ) {
                    Ok(Some((current, certificate))) => {
                        return Ok(acme_finalize_success_response(&current, &certificate));
                    }
                    Ok(None) => {}
                    Err(error) => return Ok(acme_error_response(error)),
                }
            }
            return Ok(super::json_response(
                StatusCode::CONFLICT,
                &json!({"error": format!(
                    "ACME order '{}' is no longer active and cannot be finalized; create a new order",
                    order.id
                )}),
            ));
        }
        let certificate_id = match acme_finalize_certificate_id(&order, &request) {
            Ok(certificate_id) => certificate_id,
            Err(error) => {
                return Ok(super::json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({"error": error}),
                ));
            }
        };
        // The final write would stamp this order as the newest one for the
        // certificate it is persisted under, hiding another active order there
        // from the renewal planner; the store's compare-and-set refuses that.
        // Refuse the predictable case here, before CA I/O and before the
        // certificate record is written; the compare-and-set stays authoritative
        // for anything that changes in between.
        match order_store.latest_order_for_certificate(&certificate_id) {
            Ok(Some(latest)) if latest.id != order.id && latest.status.is_active() => {
                return Ok(super::json_response(
                    StatusCode::CONFLICT,
                    &json!({"error": format!(
                        "ACME certificate '{certificate_id}' has another active order '{}'; \
                         finalize or delete that order first",
                        latest.id
                    )}),
                ));
            }
            Ok(_) => {}
            Err(error) => return Ok(acme_error_response(error)),
        }
        // A certificate record already stored under the target id is replaced
        // only when this order re-issues it (the order `/renew` creates, issue
        // #7689) or the caller sent `allow_overwrite`. Anything else is refused
        // here, before CA I/O, so a finalize that cannot publish never makes
        // the CA issue (and count) a certificate. A record this same CA order
        // already published is answered as that success after CA I/O below.
        let requested_certificate_id =
            optional_resource_id(request.certificate_id.as_deref(), "certificate_id")
                .ok()
                .flatten();
        let existing_certificate = match certificate_store.get_certificate(&certificate_id) {
            Ok(existing) => Some(existing),
            Err(AcmeError::NotFound(_)) => None,
            Err(error) => return Ok(acme_error_response(error)),
        };
        let certificate_write = crate::tls::acme::acme_finalize_certificate_write(
            &order,
            requested_certificate_id.as_deref(),
            request.allow_overwrite,
            existing_certificate.as_ref(),
        );
        if certificate_write == crate::tls::acme::AcmeFinalizeCertificateWrite::Conflict {
            return Ok(acme_error_response(AcmeError::AlreadyExists(
                certificate_id,
            )));
        }
        let reissues_existing_certificate =
            certificate_write == crate::tls::acme::AcmeFinalizeCertificateWrite::Reissue;
        // Only consult the shared account store when the order does not already
        // carry credentials, and treat a store failure as a store failure: an
        // unreachable account store must not be reported as "this order has no
        // credentials", which reads as a client mistake.
        let persisted_credentials = match order.account_credentials_json.clone() {
            Some(credentials) => Some(credentials),
            None => match acme_account_credentials_for_order(&order) {
                Ok(credentials) => credentials,
                Err(error) => return Ok(acme_error_response(error)),
            },
        };
        let account_credentials_json = match persisted_credentials {
            Some(account_credentials_json) => account_credentials_json,
            None => {
                return Ok(super::json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({"error": "ACME order does not have persisted account credentials"}),
                ));
            }
        };
        let Some(order_url) = order.order_url.clone() else {
            return Ok(super::json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": "ACME order does not have an order_url"}),
            ));
        };
        // Fail closed before any ACME request. The diagnostic is the fixed,
        // content-free one: this is private-key/CSR material, so the response
        // must not describe what was found. Nothing here regenerates material —
        // a replacement key cannot match a certificate the CA may already be
        // issuing against the original CSR. Structurally corrupt `Some(...)`
        // is the same 400 as missing material, and both stop before dns-cache,
        // account restore, or directory work.
        let finalization = match acme_order_finalization_for_finalize(&order) {
            Ok(finalization) => finalization,
            Err(message) => {
                return Ok(super::json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({"error": message}),
                ));
            }
        };

        let dns_cache = match acme_dns_cache(state) {
            Ok(dns_cache) => dns_cache,
            Err(error) => {
                return Ok(super::json_response(
                    StatusCode::BAD_GATEWAY,
                    &json!({"error": error}),
                ));
            }
        };
        let complete_config = crate::tls::acme::client::CompleteAcmeOrderConfig {
            directory_url: order.directory_url.clone(),
            account_credentials_json: crate::tls::source::SecretString::new(
                account_credentials_json,
            ),
            order_url: order_url.clone(),
            domains: order.domains.clone(),
            poll_timeout: Duration::from_secs(
                request.poll_timeout_seconds.unwrap_or(60).clamp(1, 600),
            ),
            dns_cache,
            finalization,
            no_challenges_provisioned: !order.has_challenge_records(),
        };
        let challenge_type = match acme_order_challenge_type(&order) {
            Ok(challenge_type) => challenge_type,
            Err(error) => {
                return Ok(super::json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({"error": error}),
                ));
            }
        };
        let completed = match match challenge_type {
            AcmeChallengeType::Http01 => {
                crate::tls::acme::client::complete_http01_order(complete_config).await
            }
            AcmeChallengeType::TlsAlpn01 => {
                crate::tls::acme::client::complete_tls_alpn01_order(complete_config).await
            }
            AcmeChallengeType::Dns01 => {
                crate::tls::acme::client::complete_dns01_order(complete_config).await
            }
        } {
            Ok(completed) => completed,
            Err(error) => {
                // Same rule as the renewal path: only the CA's authoritative
                // `invalid` order state makes the order terminal. A transient
                // failure (network, poll timeout) leaves it active, so this
                // endpoint can resume it from the CA's current state.
                if matches!(
                    error,
                    crate::tls::acme::client::AcmeClientError::TerminalInvalidOrder
                ) {
                    persist_ca_invalid_acme_order(Arc::clone(&order_store), order.clone()).await;
                }
                return Ok(super::json_response(
                    StatusCode::BAD_GATEWAY,
                    &json!({"error": error.to_string()}),
                ));
            }
        };

        if let Err(error) = validate_cert_key_pair(
            &completed.cert_pem,
            &completed.key_pem,
            request.allow_expired,
            request
                .cert_expiry_warning_days
                .unwrap_or(crate::tls::DEFAULT_CERT_EXPIRY_WARNING_DAYS),
        ) {
            // The CA order itself is fine; the order stays active so a retry
            // (for example with `allow_expired`) can retrieve the certificate.
            return Ok(super::json_response(
                StatusCode::BAD_GATEWAY,
                &json!({"error": error}),
            ));
        }

        let certificate = match AcmeCertificateRecord::new_issued(AcmeIssuedCertificateInput {
            id: certificate_id.clone(),
            domains: order.domains.clone(),
            directory_url: order.directory_url.clone(),
            account_id: order.account_id.clone(),
            order_url: Some(order_url),
            cert_pem: completed.cert_pem,
            key_pem: completed.key_pem,
            chain_pem: None,
        }) {
            Ok(record) => record,
            Err(error) => {
                return Ok(super::json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({"error": error.to_string()}),
                ));
            }
        };
        let allow_overwrite = request.allow_overwrite;
        // Re-check the re-issue under the store's write lock: the record read
        // above may have been replaced or deleted during CA I/O.
        // The replacement is also pinned to the revision read then, so a newer
        // certificate another renewal published meanwhile is never replaced
        // by this (older) one.
        let implicit_reissue_check =
            (reissues_existing_certificate && !allow_overwrite).then(|| {
                (
                    order.clone(),
                    requested_certificate_id.clone(),
                    existing_certificate
                        .as_ref()
                        .map(|existing| existing.revision),
                )
            });
        let settlement_state = state.clone();
        let settlement_actor = actor.clone();
        let settlement = crate::admin::audit::spawn_with_request_slot(async move {
            let order_id = order.id.clone();
            let audit_path = format!("/admin/tls/acme/orders/{order_id}/finalize");
            let finalized_order_url = order.order_url.clone();
            let published_certificate_id = certificate_id.clone();
            let completed_certificate_store = Arc::clone(&certificate_store);
            let stored_certificate =
                match offload_store_write("acme_certificate_upsert", move || {
                    match implicit_reissue_check {
                        Some((reissue_order, requested_certificate_id, preflight_revision)) => {
                            certificate_store
                                .upsert_certificate_if(certificate, true, move |existing| {
                                    // Only a free id or the very record this order
                                    // re-issues, unchanged since the pre-flight
                                    // read; a record this same CA order already
                                    // published, or one rewritten meanwhile, is
                                    // left as it is and answered by the
                                    // `AlreadyExists` path below.
                                    existing.is_none_or(|existing| {
                                        Some(existing.revision) == preflight_revision
                                    }) && matches!(
                                    crate::tls::acme::acme_finalize_certificate_write(
                                        &reissue_order,
                                        requested_certificate_id.as_deref(),
                                        false,
                                        existing,
                                    ),
                                    crate::tls::acme::AcmeFinalizeCertificateWrite::Create
                                        | crate::tls::acme::AcmeFinalizeCertificateWrite::Reissue
                                )
                                })
                                .map_err(|error| match error {
                                    // The record is no longer one this order
                                    // re-issues, or this order already published
                                    // it: the same answer as without
                                    // `allow_overwrite`.
                                    AcmeError::CertificatePreconditionFailed(id) => {
                                        AcmeError::AlreadyExists(id)
                                    }
                                    other => other,
                                })
                        }
                        None => certificate_store.upsert_certificate(certificate, allow_overwrite),
                    }
                })
                .await
                {
                    Ok(stored) => stored,
                    Err(response) => return *response,
                };
            let certificate = match stored_certificate {
                Ok(record) => record,
                Err(AcmeError::AlreadyExists(existing_id)) => {
                    // Without `allow_overwrite` a certificate record that is already
                    // there is a conflict — unless it is this very CA order's
                    // certificate: a renewal (or a concurrent finalize) completed
                    // the same order and published it while this request was in
                    // CA I/O. That is the outcome this request asked for, so it is
                    // answered as the same success; unrelated material stays `409`.
                    return match crate::tls::acme::completed_finalize(
                        &order_store,
                        &completed_certificate_store,
                        &order_id,
                        &published_certificate_id,
                        finalized_order_url.as_deref(),
                    ) {
                        Ok(Some((current, certificate))) => {
                            persist_acme_account_credentials(&current).await;
                            if settlement_state.admin_audit_enabled {
                                let event = crate::admin::audit::AuditEvent::new(
                                    &settlement_actor,
                                    "finalize",
                                    "tls_acme",
                                    &order_id,
                                    crate::config::types::DEFAULT_NAMESPACE,
                                    json!({"path": audit_path}),
                                );
                                super::record_operation_audit(&settlement_state, event).await;
                            }
                            acme_finalize_success_response(&current, &certificate)
                        }
                        Ok(None) => acme_error_response(AcmeError::AlreadyExists(existing_id)),
                        Err(error) => acme_error_response(error),
                    };
                }
                Err(error) => return acme_error_response(error),
            };

            // Compare-and-set against the snapshot read before the CA I/O: a
            // renewal that completed this order meanwhile, an operator delete, or
            // any other write wins, and the order is left as it is. The store
            // clears the finalization material in the same `valid` write, the same
            // retention rule as the renewal path.
            let completed_order_store = Arc::clone(&order_store);
            let stored_order = match offload_store_write("acme_order_upsert", move || {
                order_store.complete_order_if_current(&order, certificate_id)
            })
            .await
            {
                Ok(stored) => stored,
                Err(response) => {
                    // The certificate above was already persisted, so watchers
                    // must re-pull it and the audit record must reflect that
                    // partial completion / uncertain order-update state.
                    request_managed_source_reloads();
                    if settlement_state.admin_audit_enabled {
                        let event = crate::admin::audit::AuditEvent::new(
                            &settlement_actor,
                            "finalize",
                            "tls_acme",
                            &order_id,
                            crate::config::types::DEFAULT_NAMESPACE,
                            json!({
                                "path": audit_path,
                                "certificate_persisted": true,
                                "certificate_id": published_certificate_id,
                                "order_update_outcome": "worker_failed",
                            }),
                        )
                        .with_outcome(crate::admin::audit::AuditOutcome::UnknownOutcome);
                        super::record_operation_audit(&settlement_state, event).await;
                    }
                    return *response;
                }
            };
            let updated_order = match stored_order {
                Ok(Some(record)) => record,
                Ok(None) => {
                    // The certificate above is published, so watchers must still
                    // re-pull it; only the order record was left untouched.
                    request_managed_source_reloads();
                    // A renewal that completed this same CA order while this
                    // request was in flight is the outcome this request asked for:
                    // the order is `valid` with the `order_url` finalized here, and
                    // the stored certificate is the one it produced. Anything else
                    // (a delete, a rewrite, a different order) stays a conflict.
                    match crate::tls::acme::completed_finalize(
                        &completed_order_store,
                        &completed_certificate_store,
                        &order_id,
                        &published_certificate_id,
                        finalized_order_url.as_deref(),
                    ) {
                        Ok(Some((current, certificate))) => {
                            persist_acme_account_credentials(&current).await;
                            if settlement_state.admin_audit_enabled {
                                let event = crate::admin::audit::AuditEvent::new(
                                    &settlement_actor,
                                    "finalize",
                                    "tls_acme",
                                    &order_id,
                                    crate::config::types::DEFAULT_NAMESPACE,
                                    json!({"path": audit_path}),
                                );
                                super::record_operation_audit(&settlement_state, event).await;
                            }
                            return acme_finalize_success_response(&current, &certificate);
                        }
                        Ok(None) => {}
                        Err(error) => {
                            if settlement_state.admin_audit_enabled {
                                let event = crate::admin::audit::AuditEvent::new(
                                    &settlement_actor,
                                    "finalize",
                                    "tls_acme",
                                    &order_id,
                                    crate::config::types::DEFAULT_NAMESPACE,
                                    json!({
                                        "path": audit_path,
                                        "certificate_persisted": true,
                                        "certificate_id": published_certificate_id,
                                        "order_update_outcome": "verification_failed",
                                    }),
                                )
                                .with_outcome(crate::admin::audit::AuditOutcome::UnknownOutcome);
                                super::record_operation_audit(&settlement_state, event).await;
                            }
                            return acme_error_response(error);
                        }
                    }
                    if settlement_state.admin_audit_enabled {
                        let event = crate::admin::audit::AuditEvent::new(
                            &settlement_actor,
                            "finalize",
                            "tls_acme",
                            &order_id,
                            crate::config::types::DEFAULT_NAMESPACE,
                            json!({
                                "path": audit_path,
                                "certificate_persisted": true,
                                "certificate_id": published_certificate_id,
                                "order_update_outcome": "conflict_unchanged",
                            }),
                        )
                        .with_outcome(crate::admin::audit::AuditOutcome::Failure);
                        super::record_operation_audit(&settlement_state, event).await;
                    }
                    return super::json_response(
                        StatusCode::CONFLICT,
                        &json!({"error": format!(
                            "ACME order '{order_id}' changed, or certificate \
                             '{published_certificate_id}' gained another active order, while \
                             finalization was in flight; the certificate was stored, but the order \
                             record was left unchanged"
                        )}),
                    );
                }
                Err(error) => {
                    // The certificate above was already persisted, so watchers
                    // must still re-pull it even though the order record update
                    // failed, and the audit record must note the partial publish.
                    request_managed_source_reloads();
                    if settlement_state.admin_audit_enabled {
                        let event = crate::admin::audit::AuditEvent::new(
                            &settlement_actor,
                            "finalize",
                            "tls_acme",
                            &order_id,
                            crate::config::types::DEFAULT_NAMESPACE,
                            json!({
                                "path": audit_path,
                                "certificate_persisted": true,
                                "certificate_id": published_certificate_id,
                                "order_update_outcome": "store_error",
                            }),
                        )
                        .with_outcome(crate::admin::audit::AuditOutcome::UnknownOutcome);
                        super::record_operation_audit(&settlement_state, event).await;
                    }
                    return acme_error_response(error);
                }
            };
            persist_acme_account_credentials(&updated_order).await;
            request_managed_source_reloads();
            if settlement_state.admin_audit_enabled {
                let event = crate::admin::audit::AuditEvent::new(
                    &settlement_actor,
                    "finalize",
                    "tls_acme",
                    &order_id,
                    crate::config::types::DEFAULT_NAMESPACE,
                    json!({"path": audit_path}),
                );
                super::record_operation_audit(&settlement_state, event).await;
            }
            acme_finalize_success_response(&updated_order, &certificate)
        });
        match settlement.await {
            Ok(response) => Ok(response),
            Err(error) => {
                tracing::error!("ACME order finalization settlement task failed: {error}");
                Ok(super::json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({"error": "ACME order finalization settlement failed"}),
                ))
            }
        }
    }
}

pub(super) async fn handle_update_acme_certificate(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    id: &str,
    body_bytes: &[u8],
    if_match: Option<&IfMatch>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(response) = state.admit_non_config_db_write().await {
        return Ok(response);
    }
    let request = match parse_json::<AcmeCertificateRequest>(body_bytes) {
        Ok(request) => request,
        Err(response) => return Ok(*response),
    };
    let store = match preflight_acme_certificate_store_exists(id).await {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    let (record, _) = match acme_certificate_record_from_request(Some(id), request, true) {
        Ok(value) => value,
        Err(error) => {
            return Ok(super::json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": error}),
            ));
        }
    };
    Ok(respond_acme_certificate_update(
        state,
        actor,
        store,
        record,
        TlsWritePrecondition::new(state, if_match),
    )
    .await)
}

pub(super) async fn handle_delete_acme_certificate(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    id: &str,
    if_match: Option<&IfMatch>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(response) = state.admit_non_config_db_write().await {
        return Ok(response);
    }
    // Validate `id` and confirm the record exists (metadata-only, offloaded
    // from Tokio workers without cloning private keys) before acquiring
    // fleet-wide namespace config admission leases and scanning every
    // namespace. The authoritative existence check remains inside the locked
    // delete below.
    let store = match preflight_acme_certificate_store_exists(id).await {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    // `fence` moves into the detached settlement task and then into the
    // blocking delete below, owning it until persistence concludes even if
    // this request is cancelled.
    let (usage, fence) = match tls_record_usage(state, "acme", id).await {
        Ok(found) => found,
        Err(response) => return Ok(*response),
    };
    // Carried into the locked delete so the authoritative existence check
    // answers before the reference conflict.
    let referenced = !usage.is_empty();
    let precondition = TlsWritePrecondition::new(state, if_match);
    let owned_id = id.to_string();
    let settlement_state = state.clone();
    let settlement_actor = actor.clone();
    let settlement = crate::admin::audit::spawn_with_request_slot(async move {
        let delete_id = owned_id.clone();
        let deleted = match offload_store_write("acme_certificate_delete", move || {
            tls_store_delete_hook(&delete_id);
            let deleted = store.delete_certificate_if_authorized_and(
                &delete_id,
                referenced,
                |current| {
                    precondition.holds(
                        ACME_CERTIFICATE_ETAG_KIND,
                        Some((current.id.as_str(), current)),
                    )
                },
                tls_reference_fence_check(&fence),
            );
            drop(fence);
            deleted
        })
        .await
        {
            Ok(deleted) => deleted,
            Err(response) => return *response,
        };
        match deleted {
            Err(AcmeError::CertificateStillReferenced(_)) => super::json_response(
                StatusCode::CONFLICT,
                &json!({
                    "error": "ACME certificate is still referenced",
                    "id": owned_id,
                    "used_by": usage,
                }),
            ),
            Ok(None) => tls_reference_fence_lost_response(),
            Ok(Some(record)) => {
                request_managed_source_reloads();
                if settlement_state.admin_audit_enabled {
                    let event = crate::admin::audit::AuditEvent::new(
                        &settlement_actor,
                        "delete",
                        "tls_acme",
                        &owned_id,
                        crate::config::types::DEFAULT_NAMESPACE,
                        json!({"path": format!("/admin/tls/acme/certificates/{owned_id}")}),
                    );
                    super::record_operation_audit(&settlement_state, event).await;
                }
                super::json_response(
                    StatusCode::OK,
                    &json!({"deleted": true, "record": record.summary()}),
                )
            }
            Err(error) => acme_error_response(error),
        }
    });
    match settlement.await {
        Ok(response) => Ok(response),
        Err(error) => {
            tracing::error!("ACME certificate delete settlement task failed: {error}");
            Ok(super::json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "ACME certificate delete settlement failed"}),
            ))
        }
    }
}

pub(super) async fn handle_renew_acme_certificate(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    certificate_id: &str,
    body_bytes: &[u8],
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(response) = state.admit_non_config_db_write().await {
        return Ok(response);
    }
    #[cfg(not(feature = "acme"))]
    {
        let _ = (actor, certificate_id, body_bytes);
        Ok(super::json_response(
            StatusCode::NOT_IMPLEMENTED,
            &json!({"error": "ACME renewal requires the 'acme' Cargo feature"}),
        ))
    }

    #[cfg(feature = "acme")]
    {
        let request = match parse_json_or_default::<AcmeRenewRequest>(body_bytes) {
            Ok(request) => request,
            Err(response) => return Ok(*response),
        };
        let certificate_store = match acme_certificate_store_response() {
            Ok(store) => store,
            Err(response) => return Ok(*response),
        };
        let order_store = match acme_order_store_response() {
            Ok(store) => store,
            Err(response) => return Ok(*response),
        };
        let certificate = match certificate_store.get_certificate(certificate_id) {
            Ok(record) => record,
            Err(error) => return Ok(acme_error_response(error)),
        };
        let existing_order = match order_store.latest_order_for_certificate(certificate_id) {
            Ok(order) => order,
            Err(error) => return Ok(acme_error_response(error)),
        };
        let requested_or_order_credentials = request
            .existing_account_credentials_json
            .or_else(|| existing_order.and_then(|order| order.account_credentials_json));
        // Fall back to the shared account store only when nothing nearer
        // supplied credentials, and surface a store failure rather than
        // silently continuing as if no account had ever been persisted.
        let existing_account_credentials_json = match requested_or_order_credentials {
            Some(credentials) => Some(credentials),
            None => match certificate.account_id.as_deref() {
                Some(account_id) => {
                    match acme_account_credentials(&certificate.directory_url, account_id) {
                        Ok(credentials) => credentials,
                        Err(error) => return Ok(acme_error_response(error)),
                    }
                }
                None => None,
            },
        };
        let renewal_order_id = match request.id {
            Some(id) => optional_resource_id(Some(&id), "id").and_then(|value| {
                value.ok_or_else(|| "id must not be empty when provided".to_string())
            }),
            None => Ok(format!("renew-{}", Uuid::new_v4().simple())),
        };
        let renewal_order_id = match renewal_order_id {
            Ok(id) => id,
            Err(error) => {
                return Ok(super::json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({"error": error}),
                ));
            }
        };
        if let Some(response) = acme_order_replacement_precheck(
            &order_store,
            Some(renewal_order_id.as_str()),
            request.allow_overwrite,
        ) {
            return Ok(response);
        }
        let (record, overwrite) = match acme_order_record_from_request(
            state,
            AcmeOrderRequest {
                id: Some(renewal_order_id),
                certificate_id: Some(certificate_id.to_string()),
                domains: certificate.domains,
                directory_url: certificate.directory_url,
                contact: request.contact,
                terms_of_service_agreed: request.terms_of_service_agreed,
                challenge_type: request.challenge_type,
                existing_account_credentials_json,
                allow_overwrite: request.allow_overwrite,
            },
        )
        .await
        {
            Ok(value) => value,
            Err((status, error)) => {
                return Ok(super::json_response(status, &json!({"error": error})));
            }
        };
        let owned_certificate_id = certificate_id.to_string();
        let settlement_state = state.clone();
        let settlement_actor = actor.clone();
        let settlement = crate::admin::audit::spawn_with_request_slot(async move {
            let stored = match offload_store_write("acme_order_upsert", move || {
                order_store.upsert_order(record, overwrite)
            })
            .await
            {
                Ok(stored) => stored,
                Err(response) => return *response,
            };
            match stored {
                Ok(record) => {
                    persist_acme_account_credentials(&record).await;
                    if settlement_state.admin_audit_enabled {
                        let event = crate::admin::audit::AuditEvent::new(
                            &settlement_actor,
                            "renew",
                            "tls_acme",
                            &owned_certificate_id,
                            crate::config::types::DEFAULT_NAMESPACE,
                            json!({"path": format!("/admin/tls/acme/renew/{owned_certificate_id}")}),
                        );
                        super::record_operation_audit(&settlement_state, event).await;
                    }
                    super::json_response(StatusCode::CREATED, &json!(record.summary()))
                }
                Err(error) => acme_error_response(error),
            }
        });
        match settlement.await {
            Ok(response) => Ok(response),
            Err(error) => {
                tracing::error!("ACME renewal settlement task failed: {error}");
                Ok(super::json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({"error": "ACME renewal settlement failed"}),
                ))
            }
        }
    }
}

pub(super) async fn handle_update_jwks(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    id: &str,
    body_bytes: &[u8],
    if_match: Option<&IfMatch>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(response) = state.admit_non_config_db_write().await {
        return Ok(response);
    }
    let request = match parse_json::<ManagedJwksRequest>(body_bytes) {
        Ok(request) => request,
        Err(response) => return Ok(*response),
    };
    let store = match preflight_managed_store_kind(id, ManagedTlsMaterialKind::Jwks, true).await {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    let (record, _) = match jwks_record_from_request(Some(id), request, true) {
        Ok(value) => value,
        Err(error) => {
            return Ok(super::json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": error}),
            ));
        }
    };
    Ok(respond_managed_update(
        state,
        actor,
        store,
        record,
        TlsWritePrecondition::new(state, if_match),
    )
    .await)
}

pub(super) async fn handle_delete_managed(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    kind: ManagedTlsMaterialKind,
    id: &str,
    if_match: Option<&IfMatch>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(response) = state.admit_non_config_db_write().await {
        return Ok(response);
    }
    // Validate `id`, existence, and kind (metadata-only, offloaded from Tokio
    // workers without cloning PEM/DER/private-key material) BEFORE acquiring
    // fleet-wide DB namespace admission leases and scanning every namespace.
    // The kind and existence are re-checked atomically under the store lock below.
    let store = match preflight_managed_store_kind(id, kind, false).await {
        Ok(store) => store,
        Err(response) => return Ok(*response),
    };
    // `fence` moves into the detached settlement task and then into the
    // blocking delete below, owning it until persistence concludes even if
    // this request is cancelled.
    let (usage, fence) = match tls_record_usage(state, "managed", id).await {
        Ok(found) => found,
        Err(response) => return Ok(*response),
    };
    // The scan verdict is carried into the locked delete rather than answered
    // here: the scan matches the id under any kind, so the authoritative
    // existence and kind checks must answer first (a record replaced under
    // another kind is a kind mismatch, not this route's reference conflict).
    let referenced = !usage.is_empty();
    let (resource_type, path_segment, refresh_jwks) = managed_tls_audit_metadata(kind);
    let precondition = TlsWritePrecondition::new(state, if_match);
    let owned_id = id.to_string();
    let settlement_state = state.clone();
    let settlement_actor = actor.clone();
    let settlement = crate::admin::audit::spawn_with_request_slot(async move {
        let delete_id = owned_id.clone();
        let deleted = match offload_store_write("managed_tls_delete", move || {
            tls_store_delete_hook(&delete_id);
            let deleted = store.delete_kind_if_authorized_and(
                &delete_id,
                kind,
                referenced,
                |current| {
                    precondition.holds(MANAGED_TLS_ETAG_KIND, Some((current.id.as_str(), current)))
                },
                tls_reference_fence_check(&fence),
            );
            drop(fence);
            deleted
        })
        .await
        {
            Ok(deleted) => deleted,
            Err(response) => return *response,
        };
        match deleted {
            Err(ManagedTlsError::StillReferenced(_)) => super::json_response(
                StatusCode::CONFLICT,
                &json!({
                    "error": "managed TLS record is still referenced",
                    "id": owned_id,
                    "used_by": usage,
                }),
            ),
            Ok(None) => tls_reference_fence_lost_response(),
            Ok(Some(record)) => {
                request_managed_source_reloads();
                if refresh_jwks {
                    refresh_managed_jwks_consumers().await;
                }
                if settlement_state.admin_audit_enabled {
                    let event = crate::admin::audit::AuditEvent::new(
                        &settlement_actor,
                        "delete",
                        resource_type,
                        &owned_id,
                        crate::config::types::DEFAULT_NAMESPACE,
                        json!({"path": format!("/admin/tls/{path_segment}/{owned_id}")}),
                    );
                    super::record_operation_audit(&settlement_state, event).await;
                }
                super::json_response(
                    StatusCode::OK,
                    &json!({"deleted": true, "record": record.summary()}),
                )
            }
            Err(error) => managed_error_response(error),
        }
    });
    match settlement.await {
        Ok(response) => Ok(response),
        Err(error) => {
            tracing::error!("managed TLS delete settlement task failed: {error}");
            Ok(super::json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "managed TLS delete settlement failed"}),
            ))
        }
    }
}

fn parse_event_filter(query: Option<&str>) -> Result<crate::tls::events::TlsEventFilter, String> {
    let mut filter = crate::tls::events::TlsEventFilter::default();
    let Some(query) = query else {
        return Ok(filter);
    };

    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        let value = value.into_owned();
        validate_filter_value(&key, &value)?;
        match key.as_ref() {
            "cert_id" => filter.cert_id = Some(value),
            "source_id" => filter.source_id = Some(value),
            "surface" => filter.surface = Some(value),
            "outcome" => filter.outcome = Some(value),
            "since" => {
                // chrono-compatible parse (issue #7419): the same inputs are
                // accepted; a leap second normalizes and an instant outside
                // UtcTimestamp's range is rejected like any invalid value.
                let parsed = crate::time_compat::parse_rfc3339_chrono(&value)
                    .and_then(|parsed| parsed.to_utc_timestamp())
                    .map_err(|error| format!("invalid since timestamp: {error}"))?;
                filter.since = Some(parsed);
            }
            _ => {}
        }
    }
    Ok(filter)
}

fn validate_filter_value(key: &str, value: &str) -> Result<(), String> {
    if value.len() > 512 {
        return Err(format!("{key} must not exceed 512 bytes"));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{key} must not contain control characters"));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsValidateRequest {
    #[serde(default)]
    cert_pem: Option<String>,
    #[serde(default)]
    key_pem: Option<String>,
    #[serde(default)]
    ca_bundle_pem: Option<String>,
    #[serde(default)]
    crl_pem: Option<String>,
    #[serde(default)]
    allow_expired: bool,
    #[serde(default)]
    cert_expiry_warning_days: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedCertificateRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    cert_pem: String,
    key_pem: String,
    #[serde(default)]
    chain_pem: Option<String>,
    #[serde(default)]
    allow_overwrite: bool,
    #[serde(default)]
    allow_expired: bool,
    #[serde(default)]
    cert_expiry_warning_days: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedCaBundleRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    ca_bundle_pem: String,
    #[serde(default)]
    allow_overwrite: bool,
    #[serde(default)]
    allow_expired: bool,
    #[serde(default)]
    cert_expiry_warning_days: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedCrlRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    crl_pem: String,
    #[serde(default)]
    allow_overwrite: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedOcspResponseRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    ocsp_der_base64: String,
    #[serde(default)]
    allow_overwrite: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedJwksRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    jwks_json: String,
    #[serde(default)]
    allow_overwrite: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcmeCertificateRequest {
    #[serde(default)]
    id: Option<String>,
    domains: Vec<String>,
    directory_url: String,
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default)]
    order_url: Option<String>,
    cert_pem: String,
    key_pem: String,
    #[serde(default)]
    chain_pem: Option<String>,
    #[serde(default)]
    allow_overwrite: bool,
    #[serde(default)]
    allow_expired: bool,
    #[serde(default)]
    cert_expiry_warning_days: Option<u64>,
}

#[cfg(feature = "acme")]
#[derive(Debug, Clone, Copy, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
enum AcmeChallengeType {
    #[default]
    Http01,
    TlsAlpn01,
    Dns01,
}

#[cfg(feature = "acme")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcmeOrderRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    certificate_id: Option<String>,
    domains: Vec<String>,
    directory_url: String,
    #[serde(default)]
    contact: Vec<String>,
    #[serde(default)]
    terms_of_service_agreed: bool,
    #[serde(default)]
    challenge_type: AcmeChallengeType,
    #[serde(default)]
    existing_account_credentials_json: Option<String>,
    #[serde(default)]
    allow_overwrite: bool,
}

#[cfg(feature = "acme")]
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct AcmeOrderFinalizeRequest {
    #[serde(default)]
    certificate_id: Option<String>,
    #[serde(default)]
    poll_timeout_seconds: Option<u64>,
    #[serde(default)]
    allow_overwrite: bool,
    #[serde(default)]
    allow_expired: bool,
    #[serde(default)]
    cert_expiry_warning_days: Option<u64>,
}

#[cfg(feature = "acme")]
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct AcmeRenewRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    contact: Vec<String>,
    #[serde(default)]
    terms_of_service_agreed: bool,
    #[serde(default)]
    challenge_type: AcmeChallengeType,
    #[serde(default)]
    existing_account_credentials_json: Option<String>,
    #[serde(default)]
    allow_overwrite: bool,
}

pub(super) async fn handle_validate(
    body_bytes: &[u8],
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let request: TlsValidateRequest =
        match crate::util::json_object::from_json_object_slice(body_bytes) {
            Ok(request) => request,
            Err(error) => {
                return Ok(super::json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({"valid": false, "error": format!("Invalid JSON body: {error}")}),
                ));
            }
        };

    match validate_tls_material(&request) {
        Ok(response) => Ok(super::json_response(StatusCode::OK, &response)),
        Err(error) => Ok(super::json_response(
            StatusCode::BAD_REQUEST,
            &json!({"valid": false, "error": error}),
        )),
    }
}

pub(super) async fn handle_rotate(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    surface: &str,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(response) = state.admit_audited_operation().await {
        return Ok(response);
    }
    match requested_surfaces(surface) {
        Ok(RotateTarget::All) => {
            if gateway_svid_is_configured(state) {
                // Reload SVID and trigger all watcher reloads inside a detached
                // settlement task so client cancellation cannot leave a newly
                // installed SVID audited as a generic cancellation.
                let settlement_state = state.clone();
                let settlement_actor = actor.clone();
                let requested_surface = surface.to_string();
                let audit_path = format!("/admin/tls/rotate/{surface}");
                let settlement = crate::admin::audit::spawn_with_request_slot(async move {
                    // Queue independent certificate/trust-material watcher
                    // reloads immediately before awaiting gateway SVID reload
                    // so a failed or stalled SVID refresh cannot block
                    // unrelated TLS surfaces.
                    let accepted =
                        crate::tls::source::subscription::request_all_material_set_reloads();
                    let svid_revision =
                        match force_reload_gateway_svid_result(&settlement_state).await {
                            Ok(revision) => Some(revision),
                            Err((status, error)) => {
                                if settlement_state.admin_audit_enabled {
                                    let event = crate::admin::audit::AuditEvent::new(
                                        &settlement_actor,
                                        "rotate",
                                        "tls_rotation",
                                        &requested_surface,
                                        crate::config::types::DEFAULT_NAMESPACE,
                                        json!({
                                            "path": audit_path,
                                            "accepted_surfaces": &accepted,
                                            "svid_reload_failed": true,
                                        }),
                                    )
                                    .with_outcome(crate::admin::audit::AuditOutcome::Failure);
                                    super::record_operation_audit(&settlement_state, event).await;
                                }
                                let mut body = json!({"error": error});
                                if !accepted.is_empty() {
                                    body["accepted_surfaces"] = json!(accepted);
                                }
                                return super::json_response(status, &body);
                            }
                        };
                    if settlement_state.admin_audit_enabled {
                        let event = crate::admin::audit::AuditEvent::new(
                            &settlement_actor,
                            "rotate",
                            "tls_rotation",
                            &requested_surface,
                            crate::config::types::DEFAULT_NAMESPACE,
                            json!({"path": audit_path}),
                        );
                        super::record_operation_audit(&settlement_state, event).await;
                    }
                    super::json_response(
                        StatusCode::ACCEPTED,
                        &json!({
                            "accepted": true,
                            "requested_surface": requested_surface,
                            "surfaces": accepted,
                            "gateway_svid_revision": svid_revision,
                        }),
                    )
                });
                return match settlement.await {
                    Ok(response) => Ok(response),
                    Err(error) => {
                        tracing::error!("TLS rotation settlement task failed: {error}");
                        Ok(super::json_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            &json!({"error": "TLS rotation settlement task failed"}),
                        ))
                    }
                };
            }
            let accepted = crate::tls::source::subscription::request_all_material_set_reloads();
            if accepted.is_empty() {
                return Ok(super::json_response(
                    StatusCode::NOT_FOUND,
                    &json!({
                        "error": "No active TLS source reload watchers are registered and gateway SVID sources are not configured",
                        "available_surfaces": crate::tls::source::subscription::registered_material_set_reload_surfaces(),
                    }),
                ));
            }
            Ok(super::json_response(
                StatusCode::ACCEPTED,
                &json!({
                    "accepted": true,
                    "requested_surface": surface,
                    "surfaces": accepted,
                    "gateway_svid_revision": Option::<u64>::None,
                }),
            ))
        }
        Ok(RotateTarget::Watcher(normalized)) => {
            if crate::tls::source::subscription::request_material_set_reload(normalized) {
                return Ok(super::json_response(
                    StatusCode::ACCEPTED,
                    &json!({
                        "accepted": true,
                        "requested_surface": surface,
                        "surface": normalized,
                    }),
                ));
            }
            Ok(super::json_response(
                StatusCode::NOT_FOUND,
                &json!({
                    "error": format!("No active TLS source reload watcher is registered for surface '{surface}'"),
                    "requested_surface": surface,
                    "normalized_surface": normalized,
                    "available_surfaces": crate::tls::source::subscription::registered_material_set_reload_surfaces(),
                }),
            ))
        }
        Ok(RotateTarget::GatewaySvid) => {
            if state.proxy_state.is_none() {
                return Ok(super::json_response(
                    StatusCode::NOT_FOUND,
                    &json!({"error": "proxy state is unavailable in this mode; gateway SVID cannot be reloaded"}),
                ));
            }
            if !gateway_svid_is_configured(state) {
                return Ok(super::json_response(
                    StatusCode::NOT_FOUND,
                    &json!({"error": "gateway SVID sources are not configured"}),
                ));
            }
            let settlement_state = state.clone();
            let settlement_actor = actor.clone();
            let requested_surface = surface.to_string();
            let audit_path = format!("/admin/tls/rotate/{surface}");
            let settlement = crate::admin::audit::spawn_with_request_slot(async move {
                match force_reload_gateway_svid(&settlement_state).await {
                    Ok(revision) => {
                        if settlement_state.admin_audit_enabled {
                            let event = crate::admin::audit::AuditEvent::new(
                                &settlement_actor,
                                "rotate",
                                "tls_rotation",
                                "svid",
                                crate::config::types::DEFAULT_NAMESPACE,
                                json!({"path": audit_path}),
                            );
                            super::record_operation_audit(&settlement_state, event).await;
                        }
                        super::json_response(
                            StatusCode::ACCEPTED,
                            &json!({
                                "accepted": true,
                                "requested_surface": requested_surface,
                                "surface": "svid",
                                "gateway_svid_revision": revision,
                            }),
                        )
                    }
                    Err(response) => *response,
                }
            });
            match settlement.await {
                Ok(response) => Ok(response),
                Err(error) => {
                    tracing::error!("gateway SVID rotation settlement task failed: {error}");
                    Ok(super::json_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        &json!({"error": "gateway SVID rotation settlement task failed"}),
                    ))
                }
            }
        }
        Err(error) => Ok(super::json_response(
            StatusCode::BAD_REQUEST,
            &json!({"error": error}),
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RotateTarget {
    All,
    Watcher(&'static str),
    GatewaySvid,
}

fn requested_surfaces(surface: &str) -> Result<RotateTarget, String> {
    match surface {
        "all" => Ok(RotateTarget::All),
        "frontend" | "proxy_https" => Ok(RotateTarget::Watcher("proxy_https")),
        "backend" | "backend_tls" => Ok(RotateTarget::Watcher("backend_tls")),
        "admin" | "admin_https" => Ok(RotateTarget::Watcher("admin_https")),
        "dtls" | "frontend_dtls" => Ok(RotateTarget::Watcher("dtls")),
        "db" | "database" | "database_tls" => Ok(RotateTarget::Watcher("database_tls")),
        "cp_grpc" | "cp_grpc_tls" => Ok(RotateTarget::Watcher("cp_grpc")),
        "dp_grpc" | "dp_grpc_tls" => Ok(RotateTarget::Watcher("dp_grpc")),
        "gateway_svid" | "svid" => Ok(RotateTarget::GatewaySvid),
        _ => Err(format!(
            "unsupported TLS rotation surface '{surface}'; use proxy_https, backend_tls, admin_https, dtls, database_tls, cp_grpc, dp_grpc, svid, or all"
        )),
    }
}

fn gateway_svid_is_configured(state: &AdminState) -> bool {
    state.proxy_state.as_ref().is_some_and(|proxy_state| {
        proxy_state.env_config.gateway_svid_cert_path.is_some()
            && proxy_state.env_config.gateway_svid_key_path.is_some()
            && proxy_state
                .env_config
                .gateway_svid_trust_bundle_path
                .is_some()
    })
}

async fn force_reload_gateway_svid_result(state: &AdminState) -> Result<u64, (StatusCode, String)> {
    let Some(proxy_state) = state.proxy_state.as_ref() else {
        return Err((
            StatusCode::NOT_FOUND,
            "proxy state is unavailable in this mode; gateway SVID cannot be reloaded".to_string(),
        ));
    };
    if !gateway_svid_is_configured(state) {
        return Err((
            StatusCode::NOT_FOUND,
            "gateway SVID sources are not configured".to_string(),
        ));
    }
    let proxy_state = proxy_state.clone();
    // `force_reload_gateway_svid` performs blocking filesystem/remote-secret
    // I/O and X.509/SPIFFE verification; offload from Tokio async workers.
    match tokio::task::spawn_blocking(move || proxy_state.force_reload_gateway_svid()).await {
        Ok(Ok(revision)) => Ok(revision),
        Ok(Err(error)) => Err((StatusCode::BAD_REQUEST, error.to_string())),
        Err(error) => {
            tracing::error!("gateway SVID reload worker failed: {error}");
            Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "gateway SVID reload worker failed".to_string(),
            ))
        }
    }
}

async fn force_reload_gateway_svid(state: &AdminState) -> Result<u64, Box<Response<Full<Bytes>>>> {
    force_reload_gateway_svid_result(state)
        .await
        .map_err(|(status, error)| Box::new(super::json_response(status, &json!({"error": error}))))
}

fn validate_tls_material(request: &TlsValidateRequest) -> Result<Value, String> {
    if request.cert_pem.is_none()
        && request.key_pem.is_none()
        && request.ca_bundle_pem.is_none()
        && request.crl_pem.is_none()
    {
        return Err(
            "at least one of cert_pem/key_pem, ca_bundle_pem, or crl_pem must be provided"
                .to_string(),
        );
    }

    let warning_days = request
        .cert_expiry_warning_days
        .unwrap_or(crate::tls::DEFAULT_CERT_EXPIRY_WARNING_DAYS);
    let mut validated = serde_json::Map::new();

    match (&request.cert_pem, &request.key_pem) {
        (Some(cert_pem), Some(key_pem)) => {
            let cert_count =
                validate_cert_key_pair(cert_pem, key_pem, request.allow_expired, warning_days)?;
            validated.insert(
                "cert_key_pair".to_string(),
                json!({"valid": true, "certificate_count": cert_count}),
            );
        }
        (Some(_), None) => {
            return Err("key_pem is required when cert_pem is provided".to_string());
        }
        (None, Some(_)) => {
            return Err("cert_pem is required when key_pem is provided".to_string());
        }
        (None, None) => {}
    }

    if let Some(ca_bundle_pem) = request.ca_bundle_pem.as_deref() {
        let cert_count = validate_ca_bundle(ca_bundle_pem, request.allow_expired, warning_days)?;
        validated.insert(
            "ca_bundle".to_string(),
            json!({"valid": true, "certificate_count": cert_count}),
        );
    }

    if let Some(crl_pem) = request.crl_pem.as_deref() {
        let crl_count = validate_crl_bundle(crl_pem)?;
        validated.insert(
            "crl".to_string(),
            json!({"valid": true, "crl_count": crl_count}),
        );
    }

    Ok(json!({
        "valid": true,
        "validated": validated,
    }))
}

fn validate_cert_key_pair(
    cert_pem: &str,
    key_pem: &str,
    allow_expired: bool,
    warning_days: u64,
) -> Result<usize, String> {
    let cert_chain = parse_cert_chain("cert_pem", cert_pem)?;
    let key = parse_private_key("key_pem", key_pem)?;

    if !allow_expired {
        crate::tls::check_cert_expiry_from_pem_bytes(
            cert_pem.as_bytes(),
            "cert_pem",
            "inline-pem:<redacted>",
            warning_days,
        )
        .map_err(|error| error.to_string())?;
    }

    let versions = [&rustls::version::TLS13, &rustls::version::TLS12];
    let builder =
        ServerConfig::builder_with_provider(Arc::new(crate::fips::base_crypto_provider()))
            .with_protocol_versions(&versions)
            .map_err(|error| format!("failed to set TLS protocol versions: {error}"))?;
    let cert_count = cert_chain.len();
    builder
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .map_err(|error| format!("cert_pem and key_pem do not form a valid pair: {error}"))?;

    Ok(cert_count)
}

fn validate_ca_bundle(
    ca_bundle_pem: &str,
    allow_expired: bool,
    warning_days: u64,
) -> Result<usize, String> {
    let certs = parse_cert_chain("ca_bundle_pem", ca_bundle_pem)?;
    if !allow_expired {
        crate::tls::check_cert_expiry_from_pem_bytes(
            ca_bundle_pem.as_bytes(),
            "ca_bundle_pem",
            "inline-pem:<redacted>",
            warning_days,
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(certs.len())
}

/// Validate a managed-CRL candidate.
///
/// Shares [`crate::tls::crl_policy::validate_crl_windows`] with the file/config
/// admission path, so `POST /admin/tls/validate` and managed CRL create/update
/// apply exactly the temporal rule the handshake path enforces (issue #4297).
/// The first unusable record refuses the whole candidate: a partially usable
/// multi-CRL body is never stored as its usable subset. There is no
/// `allow_expired` escape for CRLs — an expired revocation list is not a stale
/// credential an operator can knowingly stage, it is a list that has stopped
/// describing the revocations it claims to.
fn validate_crl_bundle(crl_pem: &str) -> Result<usize, String> {
    let crls = CertificateRevocationListDer::pem_slice_iter(crl_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("crl_pem: failed to parse PEM CRLs: {error}"))?;
    if crls.is_empty() {
        return Err("crl_pem: no PEM CRLs found".to_string());
    }
    crate::tls::crl_policy::validate_crl_windows(&crls, "inline-pem:<redacted>")
        .map_err(|error| format!("crl_pem: {error}"))?;
    Ok(crls.len())
}

/// Admin-boundary validation of a stored OCSP response (issue #4300).
///
/// A managed OCSP record is stored before anyone has said which certificate it
/// belongs to, so this is the certificate-*independent* half of the contract:
/// the size bound, a successful `id-pkix-ocsp-basic` envelope, and a
/// well-formed `BasicOCSPResponse`. It deliberately does not — and cannot —
/// prove the response is servable. The mandatory certificate-bound half
/// (`CertID` binding, responder authorization, signature, time bounds, status)
/// runs in [`crate::tls::ocsp::validate_stapled_response`] on the frontend and
/// multi-certificate load paths before the bytes are ever attached to a served
/// `CertifiedKey`, so storing a structurally valid response that turns out to
/// be for another certificate fails at activation instead of reaching a client.
fn validate_ocsp_response_base64(value: &str) -> Result<usize, String> {
    use base64::Engine as _;

    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .map_err(|error| format!("ocsp_der_base64 must be valid base64: {error}"))?;
    let structure = crate::tls::ocsp::validate_structure(&bytes)
        .map_err(|error| format!("ocsp_der_base64: {error}"))?;
    Ok(structure.der_len)
}

fn parse_cert_chain(
    field: &'static str,
    pem: &str,
) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("{field}: failed to parse PEM certificates: {error}"))?;
    if certs.is_empty() {
        return Err(format!("{field}: no PEM certificates found"));
    }
    Ok(certs)
}

fn parse_private_key(field: &'static str, pem: &str) -> Result<PrivateKeyDer<'static>, String> {
    crate::tls::first_pem_private_key(pem.as_bytes())
        .map_err(|error| format!("{field}: failed to parse PEM private key: {error}"))?
        .ok_or_else(|| format!("{field}: no PEM private key found"))
}

/// Run a shared-TLS-store mutation off the runtime worker.
///
/// Every managed-TLS / ACME mutation is a synchronous read-modify-write that
/// takes the store's *cross-process* advisory lock, and that lock is bounded
/// only by `FERRUM_TLS_STORE_LOCK_TIMEOUT_SECONDS` — up to 120 seconds if an
/// operator raises it. Running one inline on a Tokio worker parks that worker
/// for the whole wait, so a single wedged shared volume plus a handful of admin
/// requests can starve the runtime the proxy is also served from. The store's
/// *reads* are deliberately lock-free (see `tls::shared_store`) and stay on the
/// runtime; only the locking mutations move here.
///
/// A join failure — the blocking task panicked, or the pool is shutting down —
/// is fail-closed: the caller cannot know whether the mutation landed, so it is
/// reported as a server error rather than as success. The diagnostic is fixed
/// text; store contents and record identities never reach it.
async fn offload_store_write<T, F>(
    operation: &'static str,
    work: F,
) -> Result<T, Box<Response<Full<Bytes>>>>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    match tokio::task::spawn_blocking(work).await {
        Ok(outcome) => Ok(outcome),
        Err(error) => {
            tracing::warn!(
                operation = operation,
                error = %error,
                "TLS store write could not be driven to a conclusion"
            );
            Err(Box::new(super::json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "TLS store write could not be completed"}),
            )))
        }
    }
}

/// [`offload_store_write`] for a best-effort *secondary* persistence step.
///
/// Secondary persistence (account credentials alongside an order, a failed
/// order's terminal status) must not fail the primary response, but it must not
/// be silently dropped either. Returns whether the work ran to a conclusion; the
/// caller accounts for a failure through the redacted persistence-failure
/// warning rather than by putting store detail in a response.
#[cfg(feature = "acme")]
async fn offload_secondary_store_write<F>(operation: &'static str, work: F) -> bool
where
    F: FnOnce() -> bool + Send + 'static,
{
    match tokio::task::spawn_blocking(work).await {
        Ok(persisted) => persisted,
        Err(error) => {
            tracing::warn!(
                operation = operation,
                error = %error,
                "best-effort TLS store write could not be driven to a conclusion"
            );
            false
        }
    }
}

fn managed_tls_audit_metadata(kind: ManagedTlsMaterialKind) -> (&'static str, &'static str, bool) {
    match kind {
        ManagedTlsMaterialKind::Certificate => ("tls_certificate", "certificates", false),
        ManagedTlsMaterialKind::CaBundle => ("tls_ca_bundle", "ca-bundles", false),
        ManagedTlsMaterialKind::Crl => ("tls_crl", "crls", false),
        ManagedTlsMaterialKind::OcspResponse => ("tls_ocsp_response", "ocsp-responses", false),
        ManagedTlsMaterialKind::Jwks => ("tls_jwks", "jwks", true),
    }
}

/// Resource kind bound into the `ETag` MAC of a managed TLS record
/// (certificates, CA bundles, CRLs, OCSP responses, JWKS share one id space).
const MANAGED_TLS_ETAG_KIND: &str = "managed_tls_record";

/// Resource kind bound into the `ETag` MAC of an ACME certificate record.
const ACME_CERTIFICATE_ETAG_KIND: &str = "acme_certificate";

/// The strong `ETag` of a stored TLS record, using the same derivation as the
/// configuration resources (`preconditions::resource_etag`): an HMAC keyed
/// from `FERRUM_ADMIN_JWT_SECRET` over the canonical rendering of the whole
/// stored record. The record holds private key and other secret material, so
/// the tag is keyed rather than a plain digest — an unkeyed digest would be an
/// offline oracle for guessing that material. The TLS stores are global, so
/// the tag is bound to the default namespace.
fn tls_record_etag<T: serde::Serialize>(
    key: &crate::fips::approved::HmacSha256Key,
    resource_kind: &str,
    id: &str,
    record: &T,
) -> Option<String> {
    let representation = serde_json::to_value(record).ok()?;
    Some(preconditions::resource_etag(
        key,
        resource_kind,
        crate::config::types::DEFAULT_NAMESPACE,
        id,
        &representation,
    ))
}

/// Attach the record's `ETag` to a `GET` response.
///
/// As on `GET /proxies/{id}` and the other conditional resources, the tag is
/// issued only to a token the primary admin key verified: it is keyed by that
/// secret, and a viewer-key token (which can never write) has no use for it
/// (GHSA-crqx-mp2f-v8c8).
fn with_tls_record_etag<T: serde::Serialize>(
    mut response: Response<Full<Bytes>>,
    state: &AdminState,
    key_tier: AdminKeyTier,
    resource_kind: &str,
    id: &str,
    record: &T,
) -> Response<Full<Bytes>> {
    if key_tier != AdminKeyTier::Primary {
        return response;
    }
    if let Some(key) = state.jwt_manager.resource_etag_key()
        && let Some(tag) = tls_record_etag(&key, resource_kind, id, record)
        && let Ok(value) = hyper::header::HeaderValue::from_str(&preconditions::quoted(&tag))
    {
        response.headers_mut().insert(hyper::header::ETAG, value);
    }
    response
}

/// An `If-Match` precondition carried into a TLS store mutation.
///
/// It is evaluated by the store against the authoritative record *inside*
/// the exclusive cross-process lock that commits the write
/// (`tls::shared_store::SharedStoreFile::mutate`), never by a read in the
/// handler, so no writer on this or any other instance sharing the store can
/// commit between the comparison and the write. With no `If-Match` the write
/// is unconditional, exactly as before.
struct TlsWritePrecondition {
    if_match: Option<IfMatch>,
    key: Option<crate::fips::approved::HmacSha256Key>,
}

impl TlsWritePrecondition {
    fn new(state: &AdminState, if_match: Option<&IfMatch>) -> Self {
        let if_match = if_match.cloned();
        let key = if if_match.is_some() {
            state.jwt_manager.resource_etag_key()
        } else {
            None
        };
        Self { if_match, key }
    }

    /// Whether the write may proceed against `current` (the id and the
    /// authoritative stored record, `None` when the id is free).
    ///
    /// Absent `If-Match` always holds. A present one never holds without a
    /// current record (RFC 9110 §13.1.1, `*` included), and a specific tag
    /// cannot be verified when no tag key is configured.
    fn holds<T: serde::Serialize>(&self, resource_kind: &str, current: Option<(&str, &T)>) -> bool {
        let Some(if_match) = self.if_match.as_ref() else {
            return true;
        };
        let Some((id, current)) = current else {
            return false;
        };
        let tag = self
            .key
            .as_ref()
            .and_then(|key| tls_record_etag(key, resource_kind, id, current));
        if_match.matches(tag.as_deref())
    }
}

/// Persist a managed TLS record off the runtime worker inside a detached
/// settlement task so client cancellation cannot drop watcher reload
/// notification, JWKS consumer refresh, or the success audit.
async fn respond_managed_upsert(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    store: Arc<crate::tls::managed::ManagedTlsStore>,
    record: ManagedTlsRecord,
    overwrite: bool,
    precondition: TlsWritePrecondition,
    success: StatusCode,
) -> Response<Full<Bytes>> {
    let (resource_type, path_segment, refresh_jwks) = managed_tls_audit_metadata(record.kind);
    let settlement_state = state.clone();
    let settlement_actor = actor.clone();
    let settlement = crate::admin::audit::spawn_with_request_slot(async move {
        let outcome = match offload_store_write("managed_tls_upsert", move || {
            store.upsert_if(record, overwrite, |current| {
                precondition.holds(
                    MANAGED_TLS_ETAG_KIND,
                    current.map(|current| (current.id.as_str(), current)),
                )
            })
        })
        .await
        {
            Ok(outcome) => outcome,
            Err(response) => return *response,
        };
        match outcome {
            Ok(record) => {
                request_managed_source_reloads();
                if refresh_jwks {
                    refresh_managed_jwks_consumers().await;
                }
                if settlement_state.admin_audit_enabled {
                    let event = crate::admin::audit::AuditEvent::new(
                        &settlement_actor,
                        "create",
                        resource_type,
                        &record.id,
                        crate::config::types::DEFAULT_NAMESPACE,
                        json!({"path": format!("/admin/tls/{path_segment}")}),
                    );
                    super::record_operation_audit(&settlement_state, event).await;
                }
                super::json_response(success, &json!(record.summary()))
            }
            Err(error) => managed_error_response(error),
        }
    });
    match settlement.await {
        Ok(response) => response,
        Err(error) => {
            tracing::error!("managed TLS upsert settlement task failed: {error}");
            super::json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "managed TLS upsert settlement failed"}),
            )
        }
    }
}

/// Atomically update an existing managed TLS record off the runtime worker
/// inside a detached settlement task so client cancellation cannot drop
/// watcher reload notification, JWKS consumer refresh, or the success audit.
async fn respond_managed_update(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    store: Arc<crate::tls::managed::ManagedTlsStore>,
    record: ManagedTlsRecord,
    precondition: TlsWritePrecondition,
) -> Response<Full<Bytes>> {
    let (resource_type, path_segment, refresh_jwks) = managed_tls_audit_metadata(record.kind);
    let settlement_state = state.clone();
    let settlement_actor = actor.clone();
    let settlement = crate::admin::audit::spawn_with_request_slot(async move {
        let outcome = match offload_store_write("managed_tls_update", move || {
            store.update_existing_if(record, |current| {
                precondition.holds(MANAGED_TLS_ETAG_KIND, Some((current.id.as_str(), current)))
            })
        })
        .await
        {
            Ok(outcome) => outcome,
            Err(response) => return *response,
        };
        match outcome {
            Ok(record) => {
                request_managed_source_reloads();
                if refresh_jwks {
                    refresh_managed_jwks_consumers().await;
                }
                if settlement_state.admin_audit_enabled {
                    let event = crate::admin::audit::AuditEvent::new(
                        &settlement_actor,
                        "update",
                        resource_type,
                        &record.id,
                        crate::config::types::DEFAULT_NAMESPACE,
                        json!({"path": format!("/admin/tls/{path_segment}/{}", record.id)}),
                    );
                    super::record_operation_audit(&settlement_state, event).await;
                }
                super::json_response(StatusCode::OK, &json!(record.summary()))
            }
            Err(error) => managed_error_response(error),
        }
    });
    match settlement.await {
        Ok(response) => response,
        Err(error) => {
            tracing::error!("managed TLS update settlement task failed: {error}");
            super::json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "managed TLS update settlement failed"}),
            )
        }
    }
}

/// Persist an ACME certificate record off the runtime worker inside a detached
/// settlement task so client cancellation cannot drop watcher reload
/// notification or the success audit.
async fn respond_acme_certificate_upsert(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    store: Arc<crate::tls::acme::AcmeCertificateStore>,
    record: AcmeCertificateRecord,
    overwrite: bool,
    precondition: TlsWritePrecondition,
    success: StatusCode,
) -> Response<Full<Bytes>> {
    let settlement_state = state.clone();
    let settlement_actor = actor.clone();
    let settlement = crate::admin::audit::spawn_with_request_slot(async move {
        let outcome = match offload_store_write("acme_certificate_upsert", move || {
            store.upsert_certificate_if(record, overwrite, |current| {
                precondition.holds(
                    ACME_CERTIFICATE_ETAG_KIND,
                    current.map(|current| (current.id.as_str(), current)),
                )
            })
        })
        .await
        {
            Ok(outcome) => outcome,
            Err(response) => return *response,
        };
        match outcome {
            Ok(record) => {
                request_managed_source_reloads();
                if settlement_state.admin_audit_enabled {
                    let event = crate::admin::audit::AuditEvent::new(
                        &settlement_actor,
                        "create",
                        "tls_acme",
                        &record.id,
                        crate::config::types::DEFAULT_NAMESPACE,
                        json!({"path": "/admin/tls/acme/certificates"}),
                    );
                    super::record_operation_audit(&settlement_state, event).await;
                }
                super::json_response(success, &json!(record.summary()))
            }
            Err(error) => acme_error_response(error),
        }
    });
    match settlement.await {
        Ok(response) => response,
        Err(error) => {
            tracing::error!("ACME certificate upsert settlement task failed: {error}");
            super::json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "ACME certificate upsert settlement failed"}),
            )
        }
    }
}

/// Atomically update an existing ACME certificate record off the runtime worker
/// inside a detached settlement task so client cancellation cannot drop
/// watcher reload notification or the success audit.
async fn respond_acme_certificate_update(
    state: &AdminState,
    actor: &crate::admin::audit::AuditActor,
    store: Arc<crate::tls::acme::AcmeCertificateStore>,
    record: AcmeCertificateRecord,
    precondition: TlsWritePrecondition,
) -> Response<Full<Bytes>> {
    let settlement_state = state.clone();
    let settlement_actor = actor.clone();
    let settlement = crate::admin::audit::spawn_with_request_slot(async move {
        let outcome = match offload_store_write("acme_certificate_update", move || {
            store.update_existing_certificate_if(record, |current| {
                precondition.holds(
                    ACME_CERTIFICATE_ETAG_KIND,
                    Some((current.id.as_str(), current)),
                )
            })
        })
        .await
        {
            Ok(outcome) => outcome,
            Err(response) => return *response,
        };
        match outcome {
            Ok(record) => {
                request_managed_source_reloads();
                if settlement_state.admin_audit_enabled {
                    let event = crate::admin::audit::AuditEvent::new(
                        &settlement_actor,
                        "update",
                        "tls_acme",
                        &record.id,
                        crate::config::types::DEFAULT_NAMESPACE,
                        json!({"path": format!("/admin/tls/acme/certificates/{}", record.id)}),
                    );
                    super::record_operation_audit(&settlement_state, event).await;
                }
                super::json_response(StatusCode::OK, &json!(record.summary()))
            }
            Err(error) => acme_error_response(error),
        }
    });
    match settlement.await {
        Ok(response) => response,
        Err(error) => {
            tracing::error!("ACME certificate update settlement task failed: {error}");
            super::json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "ACME certificate update settlement failed"}),
            )
        }
    }
}

fn managed_store_response()
-> Result<Arc<crate::tls::managed::ManagedTlsStore>, Box<Response<Full<Bytes>>>> {
    crate::tls::managed::global_store().map_err(|error| {
        Box::new(super::json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({"error": format!("managed TLS store is unavailable: {error}")}),
        ))
    })
}

/// Acquire the managed TLS store off the Tokio runtime worker so cold store
/// initialization or backing I/O cannot stall async workers.
async fn managed_store_response_async()
-> Result<Arc<crate::tls::managed::ManagedTlsStore>, Box<Response<Full<Bytes>>>> {
    match tokio::task::spawn_blocking(crate::tls::managed::global_store).await {
        Ok(Ok(store)) => Ok(store),
        Ok(Err(error)) => Err(Box::new(super::json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({"error": format!("managed TLS store is unavailable: {error}")}),
        ))),
        Err(error) => {
            tracing::error!("managed TLS store worker failed: {error}");
            Err(Box::new(super::json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "managed TLS store initialization failed"}),
            )))
        }
    }
}

/// Acquire the managed TLS store and confirm `id` exists with matching `kind`
/// in one `spawn_blocking` call.
///
/// Typed PUT passes `conflict_on_mismatch = true` so a cross-kind ID returns
/// `409 Conflict` (`KindConflict`); typed DELETE passes `false` to preserve
/// its `400 Bad Request` kind-mismatch response.
async fn preflight_managed_store_kind(
    id: &str,
    kind: ManagedTlsMaterialKind,
    conflict_on_mismatch: bool,
) -> Result<Arc<crate::tls::managed::ManagedTlsStore>, Box<Response<Full<Bytes>>>> {
    let owned_id = id.to_string();
    match tokio::task::spawn_blocking(move || {
        let store = match crate::tls::managed::global_store() {
            Ok(store) => store,
            Err(error) => {
                return Err(Box::new(super::json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({"error": format!("managed TLS store is unavailable: {error}")}),
                )));
            }
        };
        match store.record_kind(&owned_id) {
            Ok(existing_kind) if existing_kind != kind => {
                if conflict_on_mismatch {
                    Err(Box::new(managed_error_response(
                        ManagedTlsError::KindConflict {
                            id: owned_id,
                            existing_kind: existing_kind.as_str(),
                            requested_kind: kind.as_str(),
                        },
                    )))
                } else {
                    Err(Box::new(super::json_response(
                        StatusCode::BAD_REQUEST,
                        &json!({
                            "error": format!(
                                "managed TLS record '{}' has kind {}, expected {}",
                                owned_id,
                                existing_kind.as_str(),
                                kind.as_str()
                            )
                        }),
                    )))
                }
            }
            Ok(_) => Ok(store),
            Err(error) => Err(Box::new(managed_error_response(error))),
        }
    })
    .await
    {
        Ok(result) => result,
        Err(error) => {
            tracing::error!("managed TLS preflight worker failed: {error}");
            Err(Box::new(super::json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "managed TLS store preflight failed"}),
            )))
        }
    }
}

fn acme_certificate_store_response()
-> Result<Arc<crate::tls::acme::AcmeCertificateStore>, Box<Response<Full<Bytes>>>> {
    crate::tls::acme::global_certificate_store().map_err(|error| {
        Box::new(super::json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({"error": format!("ACME certificate store is unavailable: {error}")}),
        ))
    })
}

/// Acquire the ACME certificate store off the Tokio runtime worker.
async fn acme_certificate_store_response_async()
-> Result<Arc<crate::tls::acme::AcmeCertificateStore>, Box<Response<Full<Bytes>>>> {
    match tokio::task::spawn_blocking(crate::tls::acme::global_certificate_store).await {
        Ok(Ok(store)) => Ok(store),
        Ok(Err(error)) => Err(Box::new(super::json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({"error": format!("ACME certificate store is unavailable: {error}")}),
        ))),
        Err(error) => {
            tracing::error!("ACME certificate store worker failed: {error}");
            Err(Box::new(super::json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "ACME certificate store initialization failed"}),
            )))
        }
    }
}

/// Acquire the ACME certificate store and verify `id` exists (metadata-only)
/// in one `spawn_blocking` call.
async fn preflight_acme_certificate_store_exists(
    id: &str,
) -> Result<Arc<crate::tls::acme::AcmeCertificateStore>, Box<Response<Full<Bytes>>>> {
    let owned_id = id.to_string();
    match tokio::task::spawn_blocking(move || {
        let store = match crate::tls::acme::global_certificate_store() {
            Ok(store) => store,
            Err(error) => {
                return Err(Box::new(super::json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({"error": format!("ACME certificate store is unavailable: {error}")}),
                )));
            }
        };
        match store.certificate_exists(&owned_id) {
            Ok(()) => Ok(store),
            Err(error) => Err(Box::new(acme_error_response(error))),
        }
    })
    .await
    {
        Ok(result) => result,
        Err(error) => {
            tracing::error!("ACME certificate preflight worker failed: {error}");
            Err(Box::new(super::json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "ACME certificate store preflight failed"}),
            )))
        }
    }
}

fn acme_order_store_response()
-> Result<Arc<crate::tls::acme::AcmeOrderStore>, Box<Response<Full<Bytes>>>> {
    crate::tls::acme::global_order_store().map_err(|error| {
        Box::new(super::json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({"error": format!("ACME order store is unavailable: {error}")}),
        ))
    })
}

fn acme_account_store_response()
-> Result<Arc<crate::tls::acme::AcmeAccountStore>, Box<Response<Full<Bytes>>>> {
    crate::tls::acme::global_account_store().map_err(|error| {
        Box::new(super::json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({"error": format!("ACME account store is unavailable: {error}")}),
        ))
    })
}

fn managed_error_response(error: ManagedTlsError) -> Response<Full<Bytes>> {
    let status = match &error {
        ManagedTlsError::NotFound(_) => StatusCode::NOT_FOUND,
        ManagedTlsError::AlreadyExists(_) | ManagedTlsError::KindConflict { .. } => {
            StatusCode::CONFLICT
        }
        // Same status and envelope as a stale `If-Match` on `/proxies/{id}`;
        // the rendering names only the record id, never its material.
        ManagedTlsError::PreconditionFailed(_) => StatusCode::PRECONDITION_FAILED,
        // The delete handler renders this with its `used_by` list; this
        // mapping is the fallback for any other caller.
        ManagedTlsError::StillReferenced(_) => StatusCode::CONFLICT,
        ManagedTlsError::InvalidId(_)
        | ManagedTlsError::InvalidPath(_)
        | ManagedTlsError::MissingMaterial { .. }
        | ManagedTlsError::WrongKind { .. }
        | ManagedTlsError::IncompatibleReference(_) => StatusCode::BAD_REQUEST,
        // Bounded admitted material and an oversized candidate document are
        // write-side admission decisions, so they stay caller-facing 413s. An
        // authoritative document that is already oversized is unreachable
        // shared state and maps to 500 below.
        ManagedTlsError::MaterialTooLarge
        | ManagedTlsError::DocumentTooLarge {
            direction: crate::tls::shared_store::TlsStoreIoDirection::Write,
        } => StatusCode::PAYLOAD_TOO_LARGE,
        ManagedTlsError::RecordLimitReached => StatusCode::CONFLICT,
        ManagedTlsError::Read(_)
        | ManagedTlsError::Write(_)
        | ManagedTlsError::Parse(_)
        // An oversized store document is unreachable shared state, reported the
        // same way as an unreadable or unparseable one.
        | ManagedTlsError::DocumentTooLarge {
            direction: crate::tls::shared_store::TlsStoreIoDirection::Read,
        }
        // A misconfigured store is a server-side operator failure; reporting it
        // as a 4xx would blame the caller for something no request can fix.
        | ManagedTlsError::InvalidConfiguration(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    super::json_response(status, &json!({"error": error.to_string()}))
}

fn acme_error_response(error: AcmeError) -> Response<Full<Bytes>> {
    let status = match &error {
        AcmeError::NotFound(_) => StatusCode::NOT_FOUND,
        AcmeError::OrderNotFound(_) => StatusCode::NOT_FOUND,
        AcmeError::AlreadyExists(_) => StatusCode::CONFLICT,
        AcmeError::OrderAlreadyExists(_) => StatusCode::CONFLICT,
        AcmeError::CertificatePreconditionFailed(_) => StatusCode::PRECONDITION_FAILED,
        AcmeError::CertificateStillReferenced(_) => StatusCode::CONFLICT,
        // The request is well-formed but the stored order's lifecycle state
        // forbids it (a terminal order cannot be reopened).
        AcmeError::IllegalOrderTransition { .. } => StatusCode::CONFLICT,
        AcmeError::InvalidId(_)
        | AcmeError::InvalidDomain(_)
        | AcmeError::InvalidPath(_)
        | AcmeError::InvalidChallengeToken(_)
        | AcmeError::BlockedDirectoryUrl(_)
        | AcmeError::MissingMaterial { .. }
        | AcmeError::IncompatibleReference(_) => StatusCode::BAD_REQUEST,
        // Admitted material and an oversized candidate document are write-side
        // admission decisions, so they stay caller-facing 413s. An
        // authoritative document that is already oversized maps to 500 below.
        AcmeError::MaterialTooLarge
        | AcmeError::DocumentTooLarge {
            direction: crate::tls::shared_store::TlsStoreIoDirection::Write,
        } => StatusCode::PAYLOAD_TOO_LARGE,
        AcmeError::RecordLimitReached => StatusCode::CONFLICT,
        // The stored order cannot be finalized; no retry of this request can
        // change that, so it is reported to the caller rather than as an outage.
        // The rendering names the order and nothing about the material itself.
        AcmeError::UnusableFinalizationMaterial(_) => StatusCode::BAD_REQUEST,
        AcmeError::Read(_)
        | AcmeError::Write(_)
        | AcmeError::Parse(_)
        // An oversized store document is unreachable shared state, reported the
        // same way as an unreadable or unparseable one. `GET /acme/accounts`
        // documents exactly that contract.
        | AcmeError::DocumentTooLarge {
            direction: crate::tls::shared_store::TlsStoreIoDirection::Read,
        }
        // A misconfigured store is a server-side operator failure; reporting it
        // as a 4xx would blame the caller for something no request can fix.
        | AcmeError::InvalidConfiguration(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    super::json_response(status, &json!({"error": error.to_string()}))
}

/// Re-read every managed-JWKS-backed key store on this node before the admin
/// response is sent (issue #7277), so a create, rotation, or delete is in
/// effect for this node's `jwks_auth` / `oidc_relying_party` consumers when the
/// write returns. A failed write leaves the record unchanged, so re-reading is
/// a no-op then. Other nodes sharing the store re-read on their own cadence.
async fn refresh_managed_jwks_consumers() {
    let _ = crate::plugins::utils::jwks_cache::refresh_managed_jwks_stores().await;
}

fn request_managed_source_reloads() {
    // Same-kind replacement keeps `managed://{collection}/{id}` references valid.
    // Admission already validated PEM/DER/JWKS before the store write; watchers
    // rebuild from the new fingerprint and retain the previous runtime config on
    // failed activation (TLS live-reload contract).
    let _ = crate::tls::source::subscription::request_all_material_set_reloads();
}

/// Admin request bodies are JSON objects: the shared object guard refuses a
/// positional array (which serde would otherwise map onto struct fields in
/// declaration order) as well as unknown members of the closed request types.
fn parse_json<T>(body_bytes: &[u8]) -> Result<T, Box<Response<Full<Bytes>>>>
where
    T: for<'de> Deserialize<'de>,
{
    crate::util::json_object::from_json_object_slice(body_bytes).map_err(|error| {
        Box::new(super::json_response(
            StatusCode::BAD_REQUEST,
            &json!({"error": format!("Invalid JSON body: {error}")}),
        ))
    })
}

#[cfg(feature = "acme")]
fn parse_json_or_default<T>(body_bytes: &[u8]) -> Result<T, Box<Response<Full<Bytes>>>>
where
    T: for<'de> Deserialize<'de> + Default,
{
    if body_bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }
    parse_json(body_bytes)
}

fn certificate_record_from_request(
    path_id: Option<&str>,
    request: ManagedCertificateRequest,
    force_overwrite: bool,
) -> Result<(ManagedTlsRecord, bool), String> {
    let id = managed_request_id(path_id, request.id.as_deref())?;
    let name = managed_name(request.name.as_deref(), &id)?;
    let description = managed_description(request.description)?;
    let cert_pem = combine_cert_and_chain(&request.cert_pem, request.chain_pem.as_deref());
    validate_cert_key_pair(
        &cert_pem,
        &request.key_pem,
        request.allow_expired,
        request
            .cert_expiry_warning_days
            .unwrap_or(crate::tls::DEFAULT_CERT_EXPIRY_WARNING_DAYS),
    )?;
    Ok((
        ManagedTlsRecord::new_certificate(
            id,
            name,
            description,
            request.cert_pem,
            request.key_pem,
            request.chain_pem,
        ),
        force_overwrite || request.allow_overwrite,
    ))
}

fn ca_bundle_record_from_request(
    path_id: Option<&str>,
    request: ManagedCaBundleRequest,
    force_overwrite: bool,
) -> Result<(ManagedTlsRecord, bool), String> {
    let id = managed_request_id(path_id, request.id.as_deref())?;
    let name = managed_name(request.name.as_deref(), &id)?;
    let description = managed_description(request.description)?;
    validate_ca_bundle(
        &request.ca_bundle_pem,
        request.allow_expired,
        request
            .cert_expiry_warning_days
            .unwrap_or(crate::tls::DEFAULT_CERT_EXPIRY_WARNING_DAYS),
    )?;
    Ok((
        ManagedTlsRecord::new_ca_bundle(id, name, description, request.ca_bundle_pem),
        force_overwrite || request.allow_overwrite,
    ))
}

fn crl_record_from_request(
    path_id: Option<&str>,
    request: ManagedCrlRequest,
    force_overwrite: bool,
) -> Result<(ManagedTlsRecord, bool), String> {
    let id = managed_request_id(path_id, request.id.as_deref())?;
    let name = managed_name(request.name.as_deref(), &id)?;
    let description = managed_description(request.description)?;
    validate_crl_bundle(&request.crl_pem)?;
    Ok((
        ManagedTlsRecord::new_crl(id, name, description, request.crl_pem),
        force_overwrite || request.allow_overwrite,
    ))
}

fn ocsp_response_record_from_request(
    path_id: Option<&str>,
    request: ManagedOcspResponseRequest,
    force_overwrite: bool,
) -> Result<(ManagedTlsRecord, bool), String> {
    let id = managed_request_id(path_id, request.id.as_deref())?;
    let name = managed_name(request.name.as_deref(), &id)?;
    let description = managed_description(request.description)?;
    validate_ocsp_response_base64(&request.ocsp_der_base64)?;
    Ok((
        ManagedTlsRecord::new_ocsp_response(id, name, description, request.ocsp_der_base64),
        force_overwrite || request.allow_overwrite,
    ))
}

fn jwks_record_from_request(
    path_id: Option<&str>,
    request: ManagedJwksRequest,
    force_overwrite: bool,
) -> Result<(ManagedTlsRecord, bool), String> {
    let id = managed_request_id(path_id, request.id.as_deref())?;
    let name = managed_name(request.name.as_deref(), &id)?;
    let description = managed_description(request.description)?;
    validate_jwks_json(&request.jwks_json)?;
    Ok((
        ManagedTlsRecord::new_jwks(id, name, description, request.jwks_json),
        force_overwrite || request.allow_overwrite,
    ))
}

fn acme_certificate_record_from_request(
    path_id: Option<&str>,
    request: AcmeCertificateRequest,
    force_overwrite: bool,
) -> Result<(AcmeCertificateRecord, bool), String> {
    let id = managed_request_id(path_id, request.id.as_deref())?;
    let domains = normalize_acme_domains(request.domains)?;
    let directory_url =
        validated_optional_acme_string(Some(request.directory_url), "directory_url")?
            .ok_or_else(|| "directory_url must not be empty".to_string())?;
    // Validate the directory URL at the import boundary so the persisted value is
    // already trusted by the time the renewal scheduler reads it (defense in depth;
    // outbound order prep re-validates at the ACME client chokepoint).
    crate::tls::acme::validate_acme_directory_url_ssrf_policy(&directory_url)
        .map_err(|error| error.to_string())?;
    let account_id = validated_optional_acme_string(request.account_id, "account_id")?;
    let order_url = validated_optional_acme_string(request.order_url, "order_url")?;
    let cert_pem = combine_cert_and_chain(&request.cert_pem, request.chain_pem.as_deref());
    validate_cert_key_pair(
        &cert_pem,
        &request.key_pem,
        request.allow_expired,
        request
            .cert_expiry_warning_days
            .unwrap_or(crate::tls::DEFAULT_CERT_EXPIRY_WARNING_DAYS),
    )?;
    Ok((
        AcmeCertificateRecord::new_issued(AcmeIssuedCertificateInput {
            id,
            domains,
            directory_url,
            account_id,
            order_url,
            cert_pem: request.cert_pem,
            key_pem: request.key_pem,
            chain_pem: request.chain_pem,
        })
        .map_err(|error| error.to_string())?,
        force_overwrite || request.allow_overwrite,
    ))
}

#[cfg(feature = "acme")]
fn acme_dns_cache(state: &AdminState) -> Result<crate::dns::DnsCache, String> {
    if let Some(proxy) = state.proxy_state.as_ref() {
        return Ok(proxy.dns_cache.clone());
    }
    crate::tls::acme::client::configured_acme_dns_cache().map_err(|error| error.to_string())
}

#[cfg(feature = "acme")]
fn classify_acme_prepare_error(
    error: crate::tls::acme::client::AcmeClientError,
) -> (StatusCode, String) {
    use crate::tls::acme::client::AcmeClientError;
    match error {
        AcmeClientError::InvalidRequest(_) | AcmeClientError::EgressPolicy(_) => {
            (StatusCode::BAD_REQUEST, error.to_string())
        }
        AcmeClientError::DeserializeCredentials(_) => (
            StatusCode::BAD_REQUEST,
            "failed to deserialize ACME account credentials".to_string(),
        ),
        AcmeClientError::SerializeCredentials(_)
        | AcmeClientError::Client(_)
        | AcmeClientError::UnusableFinalizationMaterial
        | AcmeClientError::TerminalInvalidOrder => (StatusCode::BAD_GATEWAY, error.to_string()),
    }
}

#[cfg(feature = "acme")]
async fn acme_order_record_from_request(
    state: &AdminState,
    request: AcmeOrderRequest,
) -> Result<(AcmeOrderRecord, bool), (StatusCode, String)> {
    let bad_req = |msg: String| (StatusCode::BAD_REQUEST, msg);
    let id = managed_request_id(None, request.id.as_deref()).map_err(bad_req)?;
    let certificate_id = optional_resource_id(request.certificate_id.as_deref(), "certificate_id")
        .map_err(bad_req)?;
    let domains = normalize_acme_domains(request.domains).map_err(bad_req)?;
    let directory_url =
        validated_optional_acme_string(Some(request.directory_url), "directory_url")
            .map_err(bad_req)?
            .ok_or_else(|| bad_req("directory_url must not be empty".to_string()))?;
    // The ACME client (`client::prepare_order`) validates the directory URL against
    // SSRF policy at the outbound chokepoint below, so no separate check is needed here.
    let contact = normalize_acme_contact(request.contact).map_err(bad_req)?;
    let existing_account_credentials_json = request
        .existing_account_credentials_json
        .map(crate::tls::source::SecretString::new);
    let challenge_type = request.challenge_type;
    let allow_overwrite = request.allow_overwrite;
    let order_config = crate::tls::acme::client::AcmeOrderConfig {
        account: crate::tls::acme::client::AcmeAccountConfig {
            directory_url: directory_url.clone(),
            contact,
            terms_of_service_agreed: request.terms_of_service_agreed,
            existing_credentials_json: existing_account_credentials_json,
        },
        domains: domains.clone(),
        dns_cache: acme_dns_cache(state).map_err(|error| (StatusCode::BAD_GATEWAY, error))?,
    };

    let prepared = match challenge_type {
        AcmeChallengeType::Http01 => crate::tls::acme::client::prepare_http01_order(order_config)
            .await
            .map_err(classify_acme_prepare_error)?,
        AcmeChallengeType::TlsAlpn01 => {
            crate::tls::acme::client::prepare_tls_alpn01_order(order_config)
                .await
                .map_err(classify_acme_prepare_error)?
        }
        AcmeChallengeType::Dns01 => crate::tls::acme::client::prepare_dns01_order(order_config)
            .await
            .map_err(classify_acme_prepare_error)?,
    };

    let mut http01_challenges = Vec::new();
    let mut tls_alpn01_challenges = Vec::new();
    let mut dns01_challenges = Vec::new();
    for challenge in prepared.challenges {
        match challenge_type {
            AcmeChallengeType::Http01 => http01_challenges.push(AcmeHttp01ChallengeRecord {
                identifier: challenge.identifier,
                token: challenge.token,
                key_authorization: challenge.key_authorization,
            }),
            AcmeChallengeType::TlsAlpn01 => {
                tls_alpn01_challenges.push(AcmeTlsAlpn01ChallengeRecord {
                    identifier: challenge.identifier,
                    token: challenge.token,
                    key_authorization: challenge.key_authorization,
                });
            }
            AcmeChallengeType::Dns01 => dns01_challenges.push(AcmeDns01ChallengeRecord {
                identifier: challenge.identifier,
                token: challenge.token,
                key_authorization: challenge.key_authorization,
            }),
        }
    }

    Ok((
        AcmeOrderRecord::new(AcmeOrderInput {
            id,
            certificate_id,
            domains: prepared.domains,
            directory_url,
            account_id: Some(prepared.account_id),
            account_credentials_json: Some(
                prepared
                    .account_credentials_json
                    .expose_secret()
                    .to_string(),
            ),
            order_url: Some(prepared.order_url),
            status: AcmeOrderStatus::PendingChallenges,
            http01_challenges,
            tls_alpn01_challenges,
            dns01_challenges,
            // Same prepared order type as the renewal path, so an admin-created
            // order is retryable through the finalize step too.
            finalization: Some(prepared.finalization),
            error: None,
        })
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?,
        allow_overwrite,
    ))
}

/// The `200` body of a successful finalize, shared by the idempotent replies so
/// a repeated finalize is indistinguishable from the first one.
#[cfg(feature = "acme")]
fn acme_finalize_success_response(
    order: &AcmeOrderRecord,
    certificate: &AcmeCertificateRecord,
) -> Response<Full<Bytes>> {
    super::json_response(
        StatusCode::OK,
        &json!({
            "order": order.summary(),
            "certificate": certificate.summary(),
        }),
    )
}

/// Refuse an order create/replace that the store would refuse, before the
/// directory request that prepares the new order
/// (`crate::tls::acme::order_replacement_refusal`, the decision itself).
///
/// Every order this API writes is a freshly prepared `pending_challenges`
/// one, so an existing id without `allow_overwrite`, a `ready`/`processing`
/// order (backwards), or a `valid`/`failed`/`cancelled` one (reopening it) is
/// refused here, before a CA order is created that could not be stored. With
/// no `id` the order id is generated and cannot collide.
#[cfg(feature = "acme")]
fn acme_order_replacement_precheck(
    store: &crate::tls::acme::AcmeOrderStore,
    id: Option<&str>,
    allow_overwrite: bool,
) -> Option<Response<Full<Bytes>>> {
    match crate::tls::acme::order_replacement_refusal(
        store,
        id?,
        allow_overwrite,
        AcmeOrderStatus::PendingChallenges,
    ) {
        Ok(None) => None,
        Ok(Some(refusal)) => Some(acme_error_response(refusal)),
        Err(error) => Some(acme_error_response(error)),
    }
}

#[cfg(feature = "acme")]
fn acme_order_challenge_type(order: &AcmeOrderRecord) -> Result<AcmeChallengeType, String> {
    let mut challenge_type = None;
    if !order.http01_challenges.is_empty() {
        challenge_type = Some(AcmeChallengeType::Http01);
    }
    if !order.tls_alpn01_challenges.is_empty() {
        if challenge_type.is_some() {
            return Err("ACME order contains multiple challenge types".to_string());
        }
        challenge_type = Some(AcmeChallengeType::TlsAlpn01);
    }
    if !order.dns01_challenges.is_empty() {
        if challenge_type.is_some() {
            return Err("ACME order contains multiple challenge types".to_string());
        }
        challenge_type = Some(AcmeChallengeType::Dns01);
    }
    // No challenge records: every authorization was already valid when the
    // order was prepared (issue #7195), so none needs answering and the
    // completion type is immaterial — completion refuses any pending
    // authorization for such an order.
    Ok(challenge_type.unwrap_or(AcmeChallengeType::Http01))
}

/// Mirror an order's account credentials into the shared account store.
///
/// Deliberately best effort: the order already carries the credentials, so a
/// failure here degrades renewal convenience rather than losing the primary
/// mutation the caller asked for. It is still a locking shared-store write, so
/// it runs on a blocking thread like every other one, and a failure is
/// *accounted for* through the redacted persistence-failure warning rather than
/// discarded — the credentials themselves never reach a log or a response.
#[cfg(feature = "acme")]
async fn persist_acme_account_credentials(order: &AcmeOrderRecord) {
    let (Some(account_id), Some(credentials_json)) = (
        order.account_id.as_deref(),
        order.account_credentials_json.as_deref(),
    ) else {
        return;
    };
    let Ok(store) = crate::tls::acme::global_account_store() else {
        warn!("ACME account store is unavailable; renewal will rely on order credentials");
        return;
    };
    let account_id = account_id.to_string();
    let directory_url = order.directory_url.clone();
    let credentials_json = credentials_json.to_string();
    let persisted = offload_secondary_store_write("acme_account_credentials_persist", move || {
        store
            .upsert_account(account_id, directory_url, credentials_json)
            .is_ok()
    })
    .await;
    if !persisted {
        super::warn_persistence_failure_redacted("acme_account_credentials_persist");
    }
}

#[cfg(feature = "acme")]
fn acme_account_credentials_for_order(
    order: &AcmeOrderRecord,
) -> Result<Option<String>, AcmeError> {
    let Some(account_id) = order.account_id.as_deref() else {
        return Ok(None);
    };
    acme_account_credentials(&order.directory_url, account_id)
}

/// Look up persisted credentials for one account.
///
/// `Ok(None)` means the shared account store is readable and simply holds no
/// credentials for this account — a legitimate answer, since credentials also
/// live on the order. An unreachable, corrupt, or misconfigured store is an
/// `Err`, so the caller reports a store failure instead of telling the operator
/// their credentials are absent.
#[cfg(feature = "acme")]
fn acme_account_credentials(
    directory_url: &str,
    account_id: &str,
) -> Result<Option<String>, AcmeError> {
    let store = crate::tls::acme::global_account_store()
        .map_err(|error| AcmeError::Read(format!("ACME account store is unavailable: {error}")))?;
    store.get_credentials(directory_url, account_id)
}

fn normalize_acme_domains(domains: Vec<String>) -> Result<Vec<String>, String> {
    let mut normalized = Vec::new();
    for domain in domains {
        let domain = domain.trim().to_ascii_lowercase();
        if domain.is_empty() {
            return Err("domains must not contain empty entries".to_string());
        }
        if domain.len() > 253 {
            return Err(format!("domain '{domain}' exceeds 253 bytes"));
        }
        if domain
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(format!(
                "domain '{domain}' must not contain whitespace or control characters"
            ));
        }
        if !normalized.contains(&domain) {
            normalized.push(domain);
        }
    }
    if normalized.is_empty() {
        return Err("domains must contain at least one entry".to_string());
    }
    Ok(normalized)
}

#[cfg(feature = "acme")]
fn normalize_acme_contact(contact: Vec<String>) -> Result<Vec<String>, String> {
    let mut normalized = Vec::new();
    for value in contact {
        let value = value.trim().to_string();
        if value.is_empty() {
            continue;
        }
        if value.len() > 2048 {
            return Err("contact entries must not exceed 2048 bytes".to_string());
        }
        if value.chars().any(char::is_control) {
            return Err("contact entries must not contain control characters".to_string());
        }
        if !normalized.contains(&value) {
            normalized.push(value);
        }
    }
    Ok(normalized)
}

#[cfg(feature = "acme")]
fn optional_resource_id(
    value: Option<&str>,
    field: &'static str,
) -> Result<Option<String>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    crate::config::types::validate_resource_id(value)
        .map_err(|error| format!("{field}: {error}"))?;
    Ok(Some(value.to_string()))
}

#[cfg(feature = "acme")]
fn acme_finalize_certificate_id(
    order: &AcmeOrderRecord,
    request: &AcmeOrderFinalizeRequest,
) -> Result<String, String> {
    let requested = optional_resource_id(request.certificate_id.as_deref(), "certificate_id")?;
    if let Some(id) = requested {
        return Ok(id);
    }
    if let Some(id) = order.certificate_id.clone() {
        return Ok(id);
    }
    Ok(order.id.clone())
}

/// Resolve usable finalization material for Admin finalize, or the fixed
/// content-free 400 diagnostic used for both missing and corrupt packages.
///
/// Runs before dns-cache / account / directory work so a structurally corrupt
/// `Some(...)` cannot become a 502 from a later network step.
#[cfg(feature = "acme")]
fn acme_order_finalization_for_finalize(
    order: &AcmeOrderRecord,
) -> Result<AcmeOrderFinalization, &'static str> {
    const MESSAGE: &str = "ACME order finalization material is missing or unusable";
    let Some(finalization) = order.finalization.as_ref() else {
        return Err(MESSAGE);
    };
    finalization.validate(&order.domains).map_err(|_| MESSAGE)?;
    Ok(finalization.clone())
}

/// Record the CA's terminal `invalid` verdict on the order snapshot admin
/// finalize read. Best effort: the caller is already returning the underlying
/// failure to the operator, so a store problem here must not replace that
/// diagnostic — but it is offloaded like every other locking store write, and a
/// failure is accounted for rather than dropped.
///
/// Goes through the same compare-and-set as the renewal path, so an order that
/// a renewal completed, an operator deleted, or anything else rewrote during
/// the CA I/O is left as it is rather than overwritten from the stale snapshot.
#[cfg(feature = "acme")]
async fn persist_ca_invalid_acme_order(
    store: Arc<crate::tls::acme::AcmeOrderStore>,
    expected: AcmeOrderRecord,
) {
    let persisted = offload_secondary_store_write("acme_failed_order_persist", move || match store
        .fail_ca_invalid_order_if_current(&expected)
    {
        Ok(failed) => {
            if !failed {
                warn!(
                    order_id = %expected.id,
                    "CA-invalid ACME order changed during admin finalize; left unchanged"
                );
            }
            true
        }
        Err(_) => false,
    })
    .await;
    if !persisted {
        super::warn_persistence_failure_redacted("acme_failed_order_persist");
    }
}

fn validated_optional_acme_string(
    value: Option<String>,
    field: &'static str,
) -> Result<Option<String>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    let value = value.trim().to_string();
    if value.is_empty() {
        return Ok(None);
    }
    if value.len() > 2048 {
        return Err(format!("{field} must not exceed 2048 bytes"));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{field} must not contain control characters"));
    }
    Ok(Some(value))
}

fn managed_request_id(path_id: Option<&str>, body_id: Option<&str>) -> Result<String, String> {
    let id = match (path_id, body_id) {
        (Some(path), Some(body)) if path != body => {
            return Err("body id must match path id".to_string());
        }
        (Some(path), _) => path.to_string(),
        (None, Some(body)) => body.to_string(),
        (None, None) => Uuid::new_v4().to_string(),
    };
    crate::config::types::validate_resource_id(&id)?;
    Ok(id)
}

fn managed_name(raw: Option<&str>, id: &str) -> Result<String, String> {
    let name = raw.unwrap_or(id).trim();
    if name.is_empty() {
        return Err("name must not be empty".to_string());
    }
    if name.len() > 256 {
        return Err("name must not exceed 256 bytes".to_string());
    }
    if name.chars().any(char::is_control) {
        return Err("name must not contain control characters".to_string());
    }
    Ok(name.to_string())
}

fn managed_description(raw: Option<String>) -> Result<Option<String>, String> {
    let Some(description) = raw else {
        return Ok(None);
    };
    let description = description.trim().to_string();
    if description.is_empty() {
        return Ok(None);
    }
    if description.len() > 2048 {
        return Err("description must not exceed 2048 bytes".to_string());
    }
    if description.chars().any(char::is_control) {
        return Err("description must not contain control characters".to_string());
    }
    Ok(Some(description))
}

fn combine_cert_and_chain(cert_pem: &str, chain_pem: Option<&str>) -> String {
    let Some(chain_pem) = chain_pem else {
        return cert_pem.to_string();
    };
    let mut combined = cert_pem.to_string();
    if !combined.ends_with('\n') {
        combined.push('\n');
    }
    combined.push_str(chain_pem);
    combined
}

/// Admit a managed JWKS document only when a JWKS consumer could verify with
/// it (issue #7277): the same bounds and key rules `jwks_auth` and
/// `oidc_relying_party` apply to every key set, so an accepted record is never
/// one its consumers would read as "no usable keys" and fail closed on.
fn validate_jwks_json(jwks_json: &str) -> Result<(), String> {
    crate::plugins::utils::jwks_store::validate_jwks_document(jwks_json.as_bytes())
        .map(|_| ())
        .map_err(|error| format!("jwks_json is not a usable key set: {error}"))
}

/// Whether an inventory source identifier names the record `id`.
///
/// `managed://` and `acme://` references have the shape
/// `<scheme>://[<collection>/]<id>[#<part>]`, and their loaders
/// (`ManagedSourceReference::parse`, `AcmeSourceReference::parse`) take the
/// record id as the last path segment before the fragment. Match it exactly:
/// a substring match made `prod` look referenced by `prod-2` (issue #7199).
fn source_identifier_names_record(identifier: &str, id: &str) -> bool {
    let reference = identifier
        .split_once("://")
        .map_or(identifier, |(_, reference)| reference);
    let path = reference
        .split_once('#')
        .map_or(reference, |(path, _)| path);
    let record = path.rsplit_once('/').map_or(path, |(_, record)| record);
    record == id
}

/// One resource that references a managed TLS or ACME record, as reported in
/// the `used_by` of a refused delete.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
struct TlsRecordUsage {
    #[serde(flatten)]
    usage: crate::tls::inventory::TlsInventoryUsage,
    /// Namespace of the referencing resource when it was found in the
    /// configuration store. Absent for this process's environment and for
    /// a reference seen only in the configuration it serves.
    #[serde(skip_serializing_if = "Option::is_none")]
    namespace: Option<String>,
}

/// The config admission leases a managed TLS / ACME delete holds from its
/// reference scan through the store delete (issue #7394, review sol F1).
///
/// It is the global namespace-registry lease plus every namespace's config
/// admission lease. Every admin writer that can add a reference (CRUD,
/// `/batch`, `/restore`, API-spec import) holds its namespace's lease from
/// validation to commit, so while the fence is held no such write can commit
/// in any namespace the scan covered, and no namespace can be created or
/// renamed in the registry. A write that waited then fails admission only if
/// its admission resolves the record (managed JWKS references); backend TLS
/// paths are not resolved at admission (review dsf F1, documented in
/// `docs/admin_api.md`).
///
/// It also holds the config store's write-topology pin, taken before the
/// leases (the order every config writer uses), so a reconnect cannot move
/// the scan, the leases and their renewal onto a different database partway
/// through (review sol F3). It does not apply the sticky failover-write
/// policy: the record lives in the independent TLS store.
///
/// The fence moves into the blocking store delete, so a cancelled request
/// cannot release it while that delete is still pending (review sol F1),
/// and the store re-validates it under its exclusive lock, immediately before
/// removing the record (review sol F2).
struct TlsReferenceFence {
    admission: super::crud::NamespaceRegistryAdmission,
    db: Arc<dyn crate::config::db_backend::DatabaseBackend>,
    topology: crate::config::db_backend::DbWriteTopologyPermit,
    /// Test-only: invalidate the leases once the store has persisted the
    /// removal, as a renewal that lapsed during persistence I/O would.
    #[cfg(feature = "test-support")]
    lose_after_persist: bool,
}

impl TlsReferenceFence {
    fn ensure_held(&self) -> Result<(), anyhow::Error> {
        if self.db.config_topology_epoch() != self.topology.topology_epoch() {
            anyhow::bail!("config store topology changed under the TLS reference fence");
        }
        self.admission.ensure_all_held()
    }
}

/// How many times the scan restarts because a namespace appeared while it ran.
const TLS_REFERENCE_SCAN_ATTEMPTS: usize = 3;

/// Every resource that references the `scheme://` record `id` (issue #7394),
/// and, on a node with a configuration store, the fence that keeps that answer
/// true until the caller has deleted the record.
///
/// Every gateway that shares the managed TLS / ACME store reads the record,
/// but a node serves only its own namespace(s) (`FERRUM_NAMESPACE` in
/// database mode, `FERRUM_CP_NAMESPACES` on a control plane) while its Admin
/// API writes any namespace through `X-Ferrum-Namespace`. The configuration
/// this process serves is therefore not enough to decide that a record is
/// unused. When a configuration store is attached (database and CP modes):
///
/// 1. the registry lease and every listed namespace's admission lease are
///    taken ([`TlsReferenceFence`]);
/// 2. each namespace's proxies, upstreams and plugin configs are read under
///    that fence;
/// 3. the namespace list is read again. A namespace that appeared meanwhile
///    (a first write into a name with no rows, which takes only its own
///    lease) restarts the scan with that namespace fenced too, up to
///    [`TLS_REFERENCE_SCAN_ATTEMPTS`] times, then `503`.
///
/// The caller keeps the fence until the store delete has returned. A store or
/// lease that cannot be read or held refuses the delete with `503` rather than
/// guessing. Residual window: a first write into a namespace that has no rows
/// at step 3 can still commit between step 3 and the store delete, because no
/// lease the fence holds covers a name that does not exist yet.
///
/// Only references are read: no TLS material is loaded on this request path.
async fn tls_record_usage(
    state: &AdminState,
    scheme: &str,
    id: &str,
) -> Result<(Vec<TlsRecordUsage>, Option<TlsReferenceFence>), Box<Response<Full<Bytes>>>> {
    use crate::tls::inventory::{
        TlsSourceReference, env_source_references, gateway_source_references,
    };

    let names_record = |reference: &TlsSourceReference| {
        reference.source_kind == scheme && source_identifier_names_record(&reference.identifier, id)
    };
    let mut usages = std::collections::BTreeSet::new();
    let mut fence = None;
    if let Some(db) = state.db.as_ref() {
        // Pinned before any lease and before the first read, so every step
        // below runs against one topology.
        let topology = db.acquire_write_topology_permit().await;
        let mut namespaces = match db.list_namespaces_authoritative().await {
            Ok(namespaces) => namespaces,
            Err(_error) => {
                super::warn_persistence_failure_redacted("tls_record_usage_namespaces");
                return Err(Box::new(tls_record_usage_unavailable_response()));
            }
        };
        let mut attempt = 0;
        loop {
            attempt += 1;
            namespaces.sort_unstable();
            namespaces.dedup();
            let names: Vec<&str> = namespaces.iter().map(String::as_str).collect();
            let admission =
                match super::crud::lock_namespace_registry_admission(db.clone(), &names).await {
                    Ok(admission) => admission,
                    Err(_error) => {
                        super::warn_persistence_failure_redacted("tls_record_usage_fence");
                        return Err(Box::new(tls_record_usage_unavailable_response()));
                    }
                };
            usages.clear();
            for namespace in &namespaces {
                let config = match db.load_namespace_tls_reference_graph(namespace).await {
                    Ok(config) => config,
                    Err(_error) => {
                        super::warn_persistence_failure_redacted("tls_record_usage_namespace_load");
                        return Err(Box::new(tls_record_usage_unavailable_response()));
                    }
                };
                for reference in gateway_source_references(&config) {
                    if names_record(&reference) {
                        usages.insert(TlsRecordUsage {
                            usage: reference.usage,
                            namespace: Some(namespace.clone()),
                        });
                    }
                }
            }
            let lose_after_persist = run_tls_reference_scan_hook(id, &admission).await;
            let current = match db.list_namespaces_authoritative().await {
                Ok(current) => current,
                Err(_error) => {
                    super::warn_persistence_failure_redacted("tls_record_usage_namespaces");
                    return Err(Box::new(tls_record_usage_unavailable_response()));
                }
            };
            if current
                .iter()
                .all(|name| namespaces.binary_search(name).is_ok())
            {
                #[cfg(not(feature = "test-support"))]
                let _ = lose_after_persist;
                fence = Some(TlsReferenceFence {
                    admission,
                    db: db.clone(),
                    topology,
                    #[cfg(feature = "test-support")]
                    lose_after_persist,
                });
                break;
            }
            drop(admission);
            if attempt >= TLS_REFERENCE_SCAN_ATTEMPTS {
                super::warn_persistence_failure_redacted("tls_record_usage_namespaces_churn");
                return Err(Box::new(tls_record_usage_unavailable_response()));
            }
            namespaces.extend(current);
        }
    }

    // This process's environment, and the configuration it serves: the only
    // view in file and DP modes, and in database mode a reference the
    // running gateway still holds after it was removed from the store.
    let mut local = Vec::new();
    if let Some(env_config) = effective_env_config(state) {
        local.extend(env_source_references(&env_config));
    }
    let served = state
        .proxy_state
        .as_ref()
        .map(|proxy| proxy.config.load_full())
        .or_else(|| {
            state
                .cached_config
                .as_ref()
                .map(|cached| cached.load_full())
        });
    if let Some(served) = served {
        local.extend(gateway_source_references(&served));
    }
    for reference in local {
        if names_record(&reference)
            && !usages
                .iter()
                .any(|known: &TlsRecordUsage| known.usage == reference.usage)
        {
            usages.insert(TlsRecordUsage {
                usage: reference.usage,
                namespace: None,
            });
        }
    }
    Ok((usages.into_iter().collect(), fence))
}

/// Whether the delete may still proceed: true without a fence (no
/// configuration store), else the fence's topology and leases must hold.
/// Called by the store under its exclusive lock.
fn tls_reference_fence_held(fence: &Option<TlsReferenceFence>) -> bool {
    match fence {
        None => true,
        Some(fence) => fence.ensure_held().is_ok(),
    }
}

/// The check the TLS store runs before removing the record and again after
/// persisting the removal (review round 3, sol F1).
fn tls_reference_fence_check(fence: &Option<TlsReferenceFence>) -> impl Fn() -> bool + '_ {
    let checks = std::cell::Cell::new(0_u32);
    move || {
        checks.set(checks.get().saturating_add(1));
        apply_test_fence_loss_after_persist(fence, checks.get());
        tls_reference_fence_held(fence)
    }
}

#[cfg(feature = "test-support")]
fn apply_test_fence_loss_after_persist(fence: &Option<TlsReferenceFence>, check: u32) {
    if check > 1
        && let Some(fence) = fence
        && fence.lose_after_persist
    {
        fence.admission.force_lose_for_test();
    }
}

#[cfg(not(feature = "test-support"))]
fn apply_test_fence_loss_after_persist(_fence: &Option<TlsReferenceFence>, _check: u32) {}

/// The store refused the delete because the fence lapsed after the scan: its
/// answer may no longer hold, so nothing was removed.
fn tls_reference_fence_lost_response() -> Response<Full<Bytes>> {
    super::warn_persistence_failure_redacted("tls_record_usage_fence_lost");
    tls_record_usage_unavailable_response()
}

/// What a test hook asks the delete to do after its reference scan.
#[cfg(feature = "test-support")]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsReferenceScanHookAction {
    /// Carry on with the namespace re-check and the delete.
    Continue,
    /// Invalidate the fence's leases, as a lapsed renewal would.
    LoseFence,
    /// Keep the fence through the pre-removal check, then invalidate it once
    /// the store has persisted the removal.
    LoseFenceAfterPersist,
}

/// Test hook awaited between the reference scan and the namespace re-check.
#[cfg(feature = "test-support")]
type TlsReferenceScanHookForTests = std::sync::Arc<
    dyn Fn() -> std::pin::Pin<
            Box<dyn std::future::Future<Output = TlsReferenceScanHookAction> + Send>,
        > + Send
        + Sync,
>;

/// Hooks keyed by record id, so concurrent tests never replace or clear each
/// other's (review sol F4).
#[cfg(feature = "test-support")]
fn tls_reference_scan_hook_slot()
-> &'static std::sync::Mutex<std::collections::HashMap<String, TlsReferenceScanHookForTests>> {
    static HOOKS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, TlsReferenceScanHookForTests>>,
    > = std::sync::OnceLock::new();
    HOOKS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Install (`Some`) or remove (`None`) the hook a managed TLS / ACME delete
/// of `record_id` awaits after its cross-namespace reference scan.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn set_tls_reference_scan_hook_for_tests(
    record_id: &str,
    hook: Option<TlsReferenceScanHookForTests>,
) {
    if let Ok(mut hooks) = tls_reference_scan_hook_slot().lock() {
        match hook {
            Some(hook) => {
                hooks.insert(record_id.to_string(), hook);
            }
            None => {
                hooks.remove(record_id);
            }
        }
    }
}

/// Await this record's test hook, if any, and apply what it asks. Returns
/// whether the fence should lapse after the store persists the removal.
#[cfg(feature = "test-support")]
async fn run_tls_reference_scan_hook(
    id: &str,
    admission: &super::crud::NamespaceRegistryAdmission,
) -> bool {
    match tls_reference_scan_hook(id).await {
        TlsReferenceScanHookAction::Continue => false,
        TlsReferenceScanHookAction::LoseFence => {
            admission.force_lose_for_test();
            false
        }
        TlsReferenceScanHookAction::LoseFenceAfterPersist => true,
    }
}

/// Without `test-support` no hook can be installed.
#[cfg(not(feature = "test-support"))]
async fn run_tls_reference_scan_hook(
    _id: &str,
    _admission: &super::crud::NamespaceRegistryAdmission,
) -> bool {
    false
}

/// Test hook run on the blocking thread at the start of the store delete,
/// with the fence already moved there. Keyed by record id.
#[cfg(feature = "test-support")]
type TlsStoreDeleteHookForTests = std::sync::Arc<dyn Fn() + Send + Sync>;

#[cfg(feature = "test-support")]
fn tls_store_delete_hook_slot()
-> &'static std::sync::Mutex<std::collections::HashMap<String, TlsStoreDeleteHookForTests>> {
    static HOOKS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, TlsStoreDeleteHookForTests>>,
    > = std::sync::OnceLock::new();
    HOOKS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Install (`Some`) or remove (`None`) the hook the blocking store delete of
/// `record_id` runs before it touches the store. A hook may block (it runs on
/// a blocking thread) to hold the delete while the test cancels the request.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn set_tls_store_delete_hook_for_tests(
    record_id: &str,
    hook: Option<TlsStoreDeleteHookForTests>,
) {
    if let Ok(mut hooks) = tls_store_delete_hook_slot().lock() {
        match hook {
            Some(hook) => {
                hooks.insert(record_id.to_string(), hook);
            }
            None => {
                hooks.remove(record_id);
            }
        }
    }
}

#[cfg(feature = "test-support")]
fn tls_store_delete_hook(id: &str) {
    let hook = tls_store_delete_hook_slot()
        .lock()
        .ok()
        .and_then(|hooks| hooks.get(id).cloned());
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(not(feature = "test-support"))]
fn tls_store_delete_hook(_id: &str) {}

#[cfg(feature = "test-support")]
async fn tls_reference_scan_hook(id: &str) -> TlsReferenceScanHookAction {
    let hook = tls_reference_scan_hook_slot()
        .lock()
        .ok()
        .and_then(|hooks| hooks.get(id).cloned());
    match hook {
        Some(hook) => hook().await,
        None => TlsReferenceScanHookAction::Continue,
    }
}

fn tls_record_usage_unavailable_response() -> Response<Full<Bytes>> {
    super::json_response(
        StatusCode::SERVICE_UNAVAILABLE,
        &json!({
            "error": "cannot verify that no namespace still references the record; \
                      the configuration store is unavailable"
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The production tag helper must tell apart two records that differ
    /// only by their store revision — same material, same clock-derived
    /// timestamps — so no write can leave an earlier tag valid, and the
    /// precondition must honour exactly that distinction.
    #[test]
    fn tls_record_tag_changes_with_the_revision_alone() {
        let key = preconditions::etag_key("tls-record-tag-test-secret-0123456789abcdef")
            .expect("tag key");
        let mut first = ManagedTlsRecord::new_ca_bundle(
            "rev-ca".to_string(),
            "rev-ca".to_string(),
            None,
            "pem".to_string(),
        );
        first.revision = 3;
        let mut second = first.clone();
        second.revision = 4;
        let first_tag =
            tls_record_etag(&key, MANAGED_TLS_ETAG_KIND, "rev-ca", &first).expect("tag");
        assert_eq!(
            Some(first_tag.clone()),
            tls_record_etag(&key, MANAGED_TLS_ETAG_KIND, "rev-ca", &first.clone()),
            "one representation, one tag"
        );
        assert_ne!(
            Some(first_tag.clone()),
            tls_record_etag(&key, MANAGED_TLS_ETAG_KIND, "rev-ca", &second),
            "a revision bump alone must change the tag"
        );
        let precondition = TlsWritePrecondition {
            if_match: Some(IfMatch::Tags(vec![preconditions::EntityTag {
                weak: false,
                opaque: first_tag,
            }])),
            key: Some(key.clone()),
        };
        assert!(precondition.holds(MANAGED_TLS_ETAG_KIND, Some(("rev-ca", &first))));
        assert!(!precondition.holds(MANAGED_TLS_ETAG_KIND, Some(("rev-ca", &second))));

        let mut certificate = AcmeCertificateRecord::new_issued(AcmeIssuedCertificateInput {
            id: "rev-cert".to_string(),
            domains: vec!["example.com".to_string()],
            directory_url: "https://acme.example/directory".to_string(),
            account_id: None,
            order_url: None,
            cert_pem: "cert".to_string(),
            key_pem: "key".to_string(),
            chain_pem: None,
        })
        .expect("record");
        certificate.revision = 1;
        let mut renewed = certificate.clone();
        renewed.revision = 2;
        assert_ne!(
            tls_record_etag(&key, ACME_CERTIFICATE_ETAG_KIND, "rev-cert", &certificate),
            tls_record_etag(&key, ACME_CERTIFICATE_ETAG_KIND, "rev-cert", &renewed)
        );
    }

    /// Issue #3737: a read-side whole-document refusal is shared-state
    /// unavailability and returns `500`; a candidate document rejected before
    /// publication is write-side admission and returns `413`, like admitted
    /// material. `GET /admin/tls/acme/accounts` documents the read contract.
    #[test]
    fn store_document_refusals_follow_io_direction_and_material_refusals_stay_413() {
        assert_eq!(
            managed_error_response(ManagedTlsError::DocumentTooLarge {
                direction: crate::tls::shared_store::TlsStoreIoDirection::Read,
            })
            .status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            acme_error_response(AcmeError::DocumentTooLarge {
                direction: crate::tls::shared_store::TlsStoreIoDirection::Read,
            })
            .status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            managed_error_response(ManagedTlsError::DocumentTooLarge {
                direction: crate::tls::shared_store::TlsStoreIoDirection::Write,
            })
            .status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            acme_error_response(AcmeError::DocumentTooLarge {
                direction: crate::tls::shared_store::TlsStoreIoDirection::Write,
            })
            .status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            managed_error_response(ManagedTlsError::MaterialTooLarge).status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            acme_error_response(AcmeError::MaterialTooLarge).status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    /// A logical create ceiling *is* caller-facing: overwrite and delete remain
    /// available, and every create/`PUT` route that can raise it already
    /// declares `409` in `openapi.yaml`.
    #[test]
    fn logical_record_limit_refusals_are_conflicts() {
        assert_eq!(
            managed_error_response(ManagedTlsError::RecordLimitReached).status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            acme_error_response(AcmeError::RecordLimitReached).status(),
            StatusCode::CONFLICT
        );
    }

    /// Issue #7028: an order write the lifecycle forbids (reopening a terminal
    /// order through `allow_overwrite`) is a conflict with the stored state,
    /// not a malformed request or an outage.
    #[test]
    fn illegal_order_transitions_are_conflicts() {
        assert_eq!(
            acme_error_response(AcmeError::IllegalOrderTransition {
                id: "edge-order".to_string(),
                from: crate::tls::acme::AcmeOrderStatus::Valid,
                to: crate::tls::acme::AcmeOrderStatus::PendingChallenges,
            })
            .status(),
            StatusCode::CONFLICT
        );
    }

    fn generated_cert_and_key() -> (String, String) {
        let key_pair =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate key");
        let params =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("cert params");
        let cert = params.self_signed(&key_pair).expect("self-sign cert");
        (cert.pem(), key_pair.serialize_pem())
    }

    #[test]
    fn validate_accepts_matching_cert_and_key() {
        let (cert_pem, key_pem) = generated_cert_and_key();
        let request = TlsValidateRequest {
            cert_pem: Some(cert_pem),
            key_pem: Some(key_pem),
            ca_bundle_pem: None,
            crl_pem: None,
            allow_expired: false,
            cert_expiry_warning_days: Some(30),
        };

        let result = validate_tls_material(&request).expect("valid material");
        assert_eq!(result["valid"].as_bool(), Some(true));
        assert_eq!(
            result["validated"]["cert_key_pair"]["certificate_count"].as_u64(),
            Some(1)
        );
    }

    #[test]
    fn validate_rejects_missing_key_for_cert() {
        let (cert_pem, _) = generated_cert_and_key();
        let request = TlsValidateRequest {
            cert_pem: Some(cert_pem),
            key_pem: None,
            ca_bundle_pem: None,
            crl_pem: None,
            allow_expired: false,
            cert_expiry_warning_days: None,
        };

        let error = validate_tls_material(&request).expect_err("missing key rejected");
        assert!(error.contains("key_pem is required"));
    }

    #[test]
    fn requested_surfaces_normalizes_supported_aliases() {
        assert_eq!(
            requested_surfaces("frontend").unwrap(),
            RotateTarget::Watcher("proxy_https")
        );
        assert_eq!(
            requested_surfaces("admin").unwrap(),
            RotateTarget::Watcher("admin_https")
        );
        assert_eq!(
            requested_surfaces("backend").unwrap(),
            RotateTarget::Watcher("backend_tls")
        );
        assert_eq!(
            requested_surfaces("backend_tls").unwrap(),
            RotateTarget::Watcher("backend_tls")
        );
        assert_eq!(
            requested_surfaces("dtls").unwrap(),
            RotateTarget::Watcher("dtls")
        );
        assert_eq!(
            requested_surfaces("frontend_dtls").unwrap(),
            RotateTarget::Watcher("dtls")
        );
        assert_eq!(
            requested_surfaces("db").unwrap(),
            RotateTarget::Watcher("database_tls")
        );
        assert_eq!(
            requested_surfaces("database_tls").unwrap(),
            RotateTarget::Watcher("database_tls")
        );
        assert_eq!(
            requested_surfaces("cp_grpc").unwrap(),
            RotateTarget::Watcher("cp_grpc")
        );
        assert_eq!(
            requested_surfaces("cp_grpc_tls").unwrap(),
            RotateTarget::Watcher("cp_grpc")
        );
        assert_eq!(
            requested_surfaces("dp_grpc").unwrap(),
            RotateTarget::Watcher("dp_grpc")
        );
        assert_eq!(
            requested_surfaces("svid").unwrap(),
            RotateTarget::GatewaySvid
        );
        assert_eq!(
            requested_surfaces("gateway_svid").unwrap(),
            RotateTarget::GatewaySvid
        );
        assert_eq!(requested_surfaces("all").unwrap(), RotateTarget::All);
        assert!(requested_surfaces("bogus").is_err());
        // Issue #7216: `proxy` was never in the OpenAPI enum or the docs.
        assert!(requested_surfaces("proxy").is_err());
    }

    #[test]
    fn jwks_validation_requires_a_usable_signing_key() {
        // A key with no public components, a symmetric key, an empty set, and
        // a document without `keys` all leave a consumer with nothing to
        // verify against. The accepted shape is covered by the external
        // managed-JWKS admission tests.
        assert!(validate_jwks_json(r#"{"keys":[{"kid":"one","kty":"RSA"}]}"#).is_err());
        assert!(
            validate_jwks_json(r#"{"keys":[{"kid":"one","kty":"oct","k":"dGVzdA"}]}"#).is_err()
        );
        assert!(validate_jwks_json(r#"{"keys":[]}"#).is_err());
        assert!(validate_jwks_json(r#"{"not_keys":[]}"#).is_err());
    }

    /// Encode one DER TLV, short or long form.
    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let bytes = len.to_be_bytes();
            let first = bytes
                .iter()
                .position(|byte| *byte != 0)
                .unwrap_or(bytes.len() - 1);
            let significant = &bytes[first..];
            out.push(0x80 | significant.len() as u8);
            out.extend_from_slice(significant);
        }
        out.extend_from_slice(content);
        out
    }

    /// A structurally well-formed `id-pkix-ocsp-basic` response.
    ///
    /// The signature bytes are arbitrary on purpose: the admin boundary is the
    /// certificate-*independent* half of the contract, so it must accept this
    /// and the certificate-bound half must still be the thing that decides
    /// whether it can be served. Real signed fixtures, including the
    /// signature/responder/CertID/time cases, live in
    /// `tests/unit/tls/ocsp_validation_tests.rs`.
    fn structurally_valid_ocsp_der() -> Vec<u8> {
        let name = der_tlv(0x30, &[]);
        let cert_id = der_tlv(
            0x30,
            &[
                der_tlv(0x30, &der_tlv(0x06, &[0x2b, 0x0e, 0x03, 0x02, 0x1a])),
                der_tlv(0x04, &[0u8; 20]),
                der_tlv(0x04, &[1u8; 20]),
                der_tlv(0x02, &[0x43, 0x00]),
            ]
            .concat(),
        );
        let time = der_tlv(0x18, b"20260101000000Z");
        let single = der_tlv(
            0x30,
            &[
                cert_id,
                der_tlv(0x80, &[]),
                time.clone(),
                der_tlv(0xa0, &time),
            ]
            .concat(),
        );
        let response_data = der_tlv(
            0x30,
            &[der_tlv(0xa1, &name), time, der_tlv(0x30, &single)].concat(),
        );
        let basic = der_tlv(
            0x30,
            &[
                response_data,
                der_tlv(
                    0x30,
                    &der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
                ),
                der_tlv(0x03, &[0x00, 0xde, 0xad, 0xbe, 0xef]),
            ]
            .concat(),
        );
        der_tlv(
            0x30,
            &[
                der_tlv(0x0a, &[0x00]),
                der_tlv(
                    0xa0,
                    &der_tlv(
                        0x30,
                        &[
                            der_tlv(
                                0x06,
                                &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01],
                            ),
                            der_tlv(0x04, &basic),
                        ]
                        .concat(),
                    ),
                ),
            ]
            .concat(),
        )
    }

    /// Issue #4300: the admin boundary used to call `[1, 2, 3]` a valid OCSP
    /// response, which is how wrong-certificate and malformed staples reached
    /// the TLS layer with a success log behind them.
    #[test]
    fn ocsp_response_validation_requires_a_parseable_basic_response() {
        use base64::Engine as _;

        let engine = base64::engine::general_purpose::STANDARD;

        let valid = structurally_valid_ocsp_der();
        assert_eq!(
            validate_ocsp_response_base64(&engine.encode(&valid)),
            Ok(valid.len())
        );

        assert!(validate_ocsp_response_base64(&engine.encode([1_u8, 2, 3])).is_err());
        assert!(validate_ocsp_response_base64("").is_err());
        assert!(validate_ocsp_response_base64("not-base64!!").is_err());

        let oversized = vec![0x30_u8; crate::tls::ocsp::MAX_OCSP_RESPONSE_BYTES + 1];
        assert!(validate_ocsp_response_base64(&engine.encode(&oversized)).is_err());
    }

    #[test]
    fn acme_certificate_request_normalizes_domains_and_validates_material() {
        let (cert_pem, key_pem) = generated_cert_and_key();
        let request = AcmeCertificateRequest {
            id: Some("edge-cert".to_string()),
            domains: vec![" Localhost ".to_string(), "localhost".to_string()],
            directory_url: " https://acme-staging-v02.api.letsencrypt.org/directory ".to_string(),
            account_id: Some(" account-1 ".to_string()),
            order_url: None,
            cert_pem,
            key_pem,
            chain_pem: None,
            allow_overwrite: true,
            allow_expired: false,
            cert_expiry_warning_days: Some(30),
        };

        let (record, overwrite) =
            acme_certificate_record_from_request(None, request, false).expect("record");

        assert_eq!(record.id, "edge-cert");
        assert_eq!(record.domains, vec!["localhost".to_string()]);
        assert_eq!(
            record.directory_url,
            "https://acme-staging-v02.api.letsencrypt.org/directory"
        );
        assert_eq!(record.account_id.as_deref(), Some("account-1"));
        assert!(overwrite);
    }

    #[cfg(feature = "acme")]
    fn sample_finalize_order(
        finalization: Option<AcmeOrderFinalization>,
        domains: Vec<String>,
    ) -> AcmeOrderRecord {
        let mut order = AcmeOrderRecord::new(AcmeOrderInput {
            id: "edge-order".to_string(),
            certificate_id: Some("edge-cert".to_string()),
            domains: domains.clone(),
            directory_url: "https://acme.example/directory".to_string(),
            account_id: None,
            account_credentials_json: None,
            order_url: Some("https://acme.example/order/1".to_string()),
            status: AcmeOrderStatus::PendingChallenges,
            http01_challenges: Vec::new(),
            tls_alpn01_challenges: Vec::new(),
            dns01_challenges: Vec::new(),
            finalization: None,
            error: None,
        })
        .expect("order");
        order.finalization = finalization;
        order.domains = domains;
        order
    }

    #[cfg(feature = "acme")]
    #[test]
    fn acme_finalize_preflight_accepts_usable_material_and_rejects_missing_or_corrupt() {
        let domains = vec!["example.com".to_string()];
        let usable = AcmeOrderFinalization::generate(&domains).expect("generate");
        let accepted = acme_order_finalization_for_finalize(&sample_finalize_order(
            Some(usable.clone()),
            domains.clone(),
        ))
        .expect("usable material");
        assert_eq!(accepted.key_pem(), usable.key_pem());

        let missing =
            acme_order_finalization_for_finalize(&sample_finalize_order(None, domains.clone()))
                .expect_err("missing material");
        assert_eq!(
            missing,
            "ACME order finalization material is missing or unusable"
        );

        let corrupt: AcmeOrderFinalization = serde_json::from_value(serde_json::json!({
            "key_pem": "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n",
            "csr_der_base64": "!!!not-base64!!!",
        }))
        .expect("deserialize");
        // Bypass store validation: build the record field directly.
        let mut order = sample_finalize_order(Some(usable), domains);
        order.finalization = Some(corrupt);
        let rejected = acme_order_finalization_for_finalize(&order).expect_err("corrupt");
        assert_eq!(rejected, missing);
        assert!(
            !rejected.contains("PRIVATE KEY") && !rejected.contains("not-base64"),
            "admin preflight must stay content-free: {rejected}"
        );
    }

    /// Unusable finalization material is one content-free failure with one
    /// status wherever it surfaces: the store refuses to write it with
    /// `UnusableFinalizationMaterial`, which the Admin API reports as 400,
    /// the same status as Admin finalize of a stored order.
    #[cfg(feature = "acme")]
    #[test]
    fn unusable_finalization_material_is_one_content_free_400() {
        let domains = vec!["example.com".to_string()];
        let corrupt: AcmeOrderFinalization = serde_json::from_value(serde_json::json!({
            "key_pem": "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n",
            "csr_der_base64": "!!!not-base64!!!",
        }))
        .expect("deserialize");
        let mut order = sample_finalize_order(None, domains);
        order.finalization = Some(corrupt);
        let dir = tempfile::tempdir().expect("tempdir");
        let store = crate::tls::acme::AcmeOrderStore::open(dir.path()).expect("order store");
        let error = store
            .upsert_order(order, true)
            .expect_err("corrupt material must not be storable");
        assert!(matches!(error, AcmeError::UnusableFinalizationMaterial(_)));
        let rendered = error.to_string();
        assert!(rendered.contains("finalization material is missing or unusable"));
        assert!(
            !rendered.contains("PRIVATE KEY") && !rendered.contains("not-base64"),
            "the diagnostic must stay content-free"
        );
        assert_eq!(acme_error_response(error).status(), StatusCode::BAD_REQUEST);
    }

    /// Issue #7199: the delete guard matches the referenced record id exactly,
    /// never as a substring of a longer id or of a collection segment.
    #[test]
    fn source_identifier_names_record_matches_the_exact_record_id() {
        for (identifier, id) in [
            ("managed://certificates/prod#cert", "prod"),
            ("managed://certificates/prod", "prod"),
            ("managed://prod#key", "prod"),
            ("managed://prod", "prod"),
            ("managed://ca-bundles/api.v2#ca-bundle", "api.v2"),
            ("acme://certificates/edge-cert#cert", "edge-cert"),
            ("acme://edge-cert", "edge-cert"),
        ] {
            assert!(
                source_identifier_names_record(identifier, id),
                "{identifier} must name {id}"
            );
        }
        for (identifier, id) in [
            ("managed://certificates/prod-2#cert", "prod"),
            ("managed://prod-2", "prod"),
            ("managed://certificates/edge-eu#cert", "edge"),
            ("managed://ca-bundles/api.v2#ca-bundle", "api"),
            ("managed://certificates/prod#cert", "cert"),
            ("managed://certificates/prod#cert", "certificates"),
            ("managed://ca-bundles/root#ca", "ca"),
            ("acme://certificates/edge-cert#cert", "edge"),
        ] {
            assert!(
                !source_identifier_names_record(identifier, id),
                "{identifier} must not name {id}"
            );
        }
    }
}
