//! File-backed managed TLS material store.
//!
//! Managed records are used by the admin TLS lifecycle endpoints and by the
//! `managed://` source loader. Record IDs are globally unique across
//! certificates, CA bundles, CRLs, OCSP responses, and JWKS. Private key PEM is
//! persisted because rustls needs it to rebuild configs, but API summaries never
//! serialize it.
//!
//! The document is shared, not process-local (issue #2409): every read
//! revalidates against the file so a record another replica wrote is visible
//! without a restart, and every mutation runs as an exclusive-lock
//! read-modify-write against authoritative state so interleaved writes from
//! several instances cannot erase one another. See [`crate::tls::shared_store`].

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use crate::fips::approved::Sha256;
use crate::time_compat::UtcTimestamp;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use x509_parser::prelude::*;

use crate::config::types::validate_resource_id;
use crate::tls::shared_store::{
    SharedStoreError, SharedStoreFile, TlsPersistentStoreKind, TlsStoreAdmissionReason,
    TlsStoreIoDirection, VersionedStoreFile, record_store_admission_rejected,
};
use crate::tls::source::MaterialKind;

const STORE_FILE_NAME: &str = "managed-tls.json";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ManagedTlsMaterialKind {
    Certificate,
    CaBundle,
    Crl,
    OcspResponse,
    Jwks,
}

impl ManagedTlsMaterialKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Certificate => "certificate",
            Self::CaBundle => "ca_bundle",
            Self::Crl => "crl",
            Self::OcspResponse => "ocsp_response",
            Self::Jwks => "jwks",
        }
    }

    pub fn collection_path(self) -> &'static str {
        match self {
            Self::Certificate => "certificates",
            Self::CaBundle => "ca-bundles",
            Self::Crl => "crls",
            Self::OcspResponse => "ocsp-responses",
            Self::Jwks => "jwks",
        }
    }

    /// Inverse of [`Self::collection_path`].
    fn from_collection_path(collection: &str) -> Option<Self> {
        match collection {
            "certificates" => Some(Self::Certificate),
            "ca-bundles" => Some(Self::CaBundle),
            "crls" => Some(Self::Crl),
            "ocsp-responses" => Some(Self::OcspResponse),
            "jwks" => Some(Self::Jwks),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedTlsRecord {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub kind: ManagedTlsMaterialKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_bundle_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocsp_der_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_json: Option<String>,
    pub created_at: UtcTimestamp,
    pub updated_at: UtcTimestamp,
    /// Store version of the commit that last wrote this record (`0` for a
    /// record not yet written through a store that stamps it).
    ///
    /// Stamped under the exclusive lock from the document's monotonic
    /// `store_version`, so every successful create or replacement — including
    /// a same-material rotation, a write whose clock repeats `updated_at`, and
    /// a delete-then-recreate — gives the record a value it never had before.
    /// The Admin API `ETag` covers it, so every write invalidates every tag
    /// issued earlier.
    #[serde(
        default,
        skip_serializing_if = "crate::tls::shared_store::revision_is_unset"
    )]
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ManagedTlsRecordSummary {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub kind: ManagedTlsMaterialKind,
    pub source_uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sans: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_before: Option<UtcTimestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after: Option<UtcTimestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crl_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_length: Option<usize>,
    pub created_at: UtcTimestamp,
    pub updated_at: UtcTimestamp,
}

#[derive(Debug, Clone)]
pub struct ManagedMaterial {
    pub bytes: Vec<u8>,
    pub kind: MaterialKind,
    pub source_id: String,
    pub version: Option<String>,
}

#[derive(Debug, Error)]
pub enum ManagedTlsError {
    #[error("managed TLS store path is invalid: {0}")]
    InvalidPath(String),
    #[error("invalid managed TLS id: {0}")]
    InvalidId(String),
    #[error("managed TLS record '{0}' was not found")]
    NotFound(String),
    #[error("managed TLS record '{0}' already exists")]
    AlreadyExists(String),
    /// The caller's write precondition (`If-Match` at the Admin API) did not
    /// hold against the authoritative record under the exclusive store lock,
    /// so nothing was written. Carries only the record id.
    #[error(
        "managed TLS record '{0}' has changed since the supplied If-Match entity-tag was issued; \
         re-read it and reapply your changes"
    )]
    PreconditionFailed(String),
    /// The caller's reference scan found the record still referenced. Raised
    /// under the exclusive lock only after the authoritative existence and
    /// kind checks, so a record replaced under another kind reports that
    /// mismatch instead of the replacement's references. Carries only the id.
    #[error("managed TLS record '{0}' is still referenced")]
    StillReferenced(String),
    /// Cross-kind ID collision on create-with-overwrite or typed update.
    ///
    /// Managed TLS IDs are globally unique across certificates, CA bundles,
    /// CRLs, OCSP responses, and JWKS records. Overwriting an existing ID
    /// requires the existing material kind to match the requested kind.
    #[error(
        "managed TLS record '{id}' already exists with kind {existing_kind}, cannot overwrite with kind {requested_kind}"
    )]
    KindConflict {
        id: String,
        existing_kind: &'static str,
        requested_kind: &'static str,
    },
    #[error("managed TLS record '{id}' does not contain {kind} material")]
    MissingMaterial { id: String, kind: &'static str },
    #[error("managed TLS record '{id}' has kind {actual}, expected {expected}")]
    WrongKind {
        id: String,
        actual: &'static str,
        expected: &'static str,
    },
    /// A source reference's fragment or collection contradicts the material
    /// kind its field expects, or names a collection that does not exist.
    /// Raised from the reference alone, before any record is read.
    #[error("incompatible managed TLS source reference: {0}")]
    IncompatibleReference(String),
    /// Material bytes exceeded `FERRUM_TLS_MAX_MATERIAL_SIZE_BYTES`.
    ///
    /// Deliberately content-free: diagnostics must not echo PEM, JWKS, paths,
    /// or record payloads.
    #[error("managed TLS material exceeds the configured byte ceiling")]
    MaterialTooLarge,
    /// Whole-document serialized size exceeded `FERRUM_TLS_STORE_MAX_DOCUMENT_BYTES`.
    ///
    /// Deliberately content-free: diagnostics must not echo store payloads.
    #[error("managed TLS store document exceeds the configured byte ceiling")]
    DocumentTooLarge { direction: TlsStoreIoDirection },
    /// Creating a new record would exceed `FERRUM_TLS_MANAGED_MAX_RECORDS`.
    ///
    /// Overwrite and delete remain available. Never echoes record payloads.
    #[error("managed TLS store has reached the configured record limit")]
    RecordLimitReached,
    #[error("failed to read managed TLS store: {0}")]
    Read(String),
    #[error("failed to write managed TLS store: {0}")]
    Write(String),
    #[error("failed to parse managed TLS store: {0}")]
    Parse(String),
    /// A gateway setting the store depends on is present but unusable. This is
    /// an operator configuration failure on the server, not a bad request, and
    /// is reported as such. Carries only the rule that was broken.
    #[error("managed TLS store is misconfigured: {0}")]
    InvalidConfiguration(String),
}

impl From<SharedStoreError> for ManagedTlsError {
    fn from(error: SharedStoreError) -> Self {
        match &error {
            SharedStoreError::Read { .. } => Self::Read(error.to_string()),
            SharedStoreError::Parse { .. } => Self::Parse(error.to_string()),
            // A lock timeout is a write-side ambiguity: the mutation did not
            // land, and the caller must not treat it as applied.
            SharedStoreError::Write { .. } | SharedStoreError::LockTimeout { .. } => {
                Self::Write(error.to_string())
            }
            // A store that cannot be opened on the configured settings is a
            // configuration failure, not a missing record: fail closed with the
            // rule that was broken so the operator can see it.
            SharedStoreError::InvalidConfig { .. } => Self::InvalidConfiguration(error.to_string()),
            SharedStoreError::Oversized { direction, .. } => Self::DocumentTooLarge {
                direction: *direction,
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ManagedTlsStoreFile {
    /// Monotonic version stamped by every committed shared-store write.
    #[serde(default)]
    store_version: u64,
    #[serde(default)]
    records: BTreeMap<String, ManagedTlsRecord>,
}

impl VersionedStoreFile for ManagedTlsStoreFile {
    fn store_version(&self) -> u64 {
        self.store_version
    }

    fn set_store_version(&mut self, version: u64) {
        self.store_version = version;
    }

    fn logical_record_count(&self) -> u64 {
        self.records.len() as u64
    }
}

/// The store version the commit in progress will publish, used as the
/// written record's [`ManagedTlsRecord::revision`]. `SharedStoreFile::mutate`
/// publishes exactly `store_version + 1` of the document it handed to the
/// mutation, and that version only ever grows.
fn next_record_revision(document: &ManagedTlsStoreFile) -> u64 {
    document.store_version.saturating_add(1)
}

#[derive(Debug)]
pub struct ManagedTlsStore {
    file: SharedStoreFile<ManagedTlsStoreFile>,
    max_material_bytes: usize,
    max_records: usize,
}

impl ManagedTlsStore {
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, ManagedTlsError> {
        let max_material_bytes = managed_material_max_bytes()?;
        let max_records = crate::config::env_config::tls_managed_max_records_from_env()
            .map_err(ManagedTlsError::InvalidConfiguration)?;
        Self::open_with_limits(dir, max_material_bytes, max_records, None)
    }

    /// As [`Self::open`], with an explicit material ceiling (the record ceiling
    /// still comes from the environment).
    pub fn open_with_material_limit(
        dir: impl Into<PathBuf>,
        max_material_bytes: usize,
    ) -> Result<Self, ManagedTlsError> {
        let max_records = crate::config::env_config::tls_managed_max_records_from_env()
            .map_err(ManagedTlsError::InvalidConfiguration)?;
        Self::open_with_limits(dir, max_material_bytes, max_records, None)
    }

    /// Open a managed store with explicit material, record, and optional
    /// document ceilings.
    ///
    /// Production callers should prefer [`Self::open`], which snapshots the
    /// validated runtime policy. Tests inject small finite limits here instead
    /// of mutating process-global policy state. Rejects `0` material bytes and
    /// caps values above the hard maxima before any store I/O.
    ///
    /// `max_document_bytes` of `None` uses `FERRUM_TLS_STORE_MAX_DOCUMENT_BYTES`.
    pub fn open_with_limits(
        dir: impl Into<PathBuf>,
        max_material_bytes: usize,
        max_records: usize,
        max_document_bytes: Option<usize>,
    ) -> Result<Self, ManagedTlsError> {
        let max_material_bytes = validate_managed_material_limit(max_material_bytes)?;
        let max_records = validate_managed_record_limit(max_records)?;
        let dir = dir.into();
        if dir.as_os_str().is_empty() {
            return Err(ManagedTlsError::InvalidPath(
                "store directory must not be empty".to_string(),
            ));
        }
        crate::tls::store_dir::create_private_store_dir(&dir)
            .map_err(|error| ManagedTlsError::Write(error.to_string()))?;
        let path = dir.join(STORE_FILE_NAME);
        let file = match max_document_bytes {
            Some(max_document_bytes) => SharedStoreFile::open_with_limits(
                path,
                crate::tls::shared_store::StoreIdentityMode::platform_default(),
                TlsPersistentStoreKind::Managed,
                max_document_bytes,
            )?,
            None => SharedStoreFile::open(path, TlsPersistentStoreKind::Managed)?,
        };
        let store = Self {
            file,
            max_material_bytes,
            max_records,
        };
        Ok(store)
    }

    /// Configured logical record admission ceiling.
    pub fn max_records(&self) -> usize {
        self.max_records
    }

    /// Version of the authoritative document behind the last read.
    ///
    /// Non-secret; exposed so operators and tests can observe that a write
    /// committed and that another instance's write became visible.
    pub fn store_version(&self) -> Result<u64, ManagedTlsError> {
        Ok(self.file.version()?)
    }

    pub fn list(
        &self,
        kind: ManagedTlsMaterialKind,
    ) -> Result<Vec<ManagedTlsRecordSummary>, ManagedTlsError> {
        let document = self.file.snapshot()?;
        let matching = document
            .records
            .values()
            .filter(|record| record.kind == kind)
            .map(ManagedTlsRecord::summary);
        Ok(matching.collect())
    }

    pub fn get(&self, id: &str) -> Result<ManagedTlsRecord, ManagedTlsError> {
        validate_managed_id(id)?;
        let document = self.file.snapshot()?;
        let record = document.records.get(id).cloned();
        record.ok_or_else(|| ManagedTlsError::NotFound(id.to_string()))
    }

    /// Lightweight metadata-only lookup for route preflights that validates
    /// `id` and returns only the stored material kind without cloning PEM/DER
    /// or private-key bytes.
    pub fn record_kind(&self, id: &str) -> Result<ManagedTlsMaterialKind, ManagedTlsError> {
        validate_managed_id(id)?;
        let document = self.file.snapshot()?;
        document
            .records
            .get(id)
            .map(|record| record.kind)
            .ok_or_else(|| ManagedTlsError::NotFound(id.to_string()))
    }

    pub fn upsert(
        &self,
        record: ManagedTlsRecord,
        allow_overwrite: bool,
    ) -> Result<ManagedTlsRecord, ManagedTlsError> {
        self.upsert_if(record, allow_overwrite, |_| true)
    }

    /// [`Self::upsert`] guarded by a caller precondition.
    ///
    /// `precondition` receives the authoritative stored record (or `None` when
    /// the id is free) under the same exclusive cross-process lock that
    /// commits the write, after the overwrite and kind rules (so their `409`s
    /// keep precedence). Returning `false` refuses the write with
    /// [`ManagedTlsError::PreconditionFailed`] and changes nothing, so a
    /// conditional overwrite can never commit over a record another writer
    /// (on this or another instance sharing the store) replaced in between.
    pub fn upsert_if(
        &self,
        record: ManagedTlsRecord,
        allow_overwrite: bool,
        precondition: impl FnOnce(Option<&ManagedTlsRecord>) -> bool,
    ) -> Result<ManagedTlsRecord, ManagedTlsError> {
        validate_managed_id(&record.id)?;
        validate_managed_record_material_size(&record, self.max_material_bytes)?;
        let max_records = self.max_records;
        // Existence, kind conflicts, and `created_at` preservation are all
        // decided under the exclusive lock against the authoritative document,
        // so a record another instance committed is neither invisible nor
        // silently overwritten. Creates are admitted against the logical record
        // ceiling; overwrite and delete remain available at the limit.
        let outcome = self.file.mutate(move |document| {
            let mut record = record;
            let now = UtcTimestamp::now();
            // The overwrite and cross-kind rules answer first; the caller's
            // precondition is evaluated only against a record this write
            // could legitimately replace (or against a free id, which a
            // conditional precondition never accepts).
            let preserved_created_at = match document.records.get(&record.id) {
                Some(existing) => {
                    if !allow_overwrite {
                        return Err(ManagedTlsError::AlreadyExists(record.id));
                    }
                    if existing.kind != record.kind {
                        return Err(ManagedTlsError::KindConflict {
                            id: record.id,
                            existing_kind: existing.kind.as_str(),
                            requested_kind: record.kind.as_str(),
                        });
                    }
                    if !precondition(Some(existing)) {
                        return Err(ManagedTlsError::PreconditionFailed(record.id));
                    }
                    Some(existing.created_at)
                }
                None => {
                    if !precondition(None) {
                        return Err(ManagedTlsError::PreconditionFailed(record.id));
                    }
                    None
                }
            };
            match preserved_created_at {
                Some(created_at) => record.created_at = created_at,
                None => {
                    if document.records.len() >= max_records {
                        record_store_admission_rejected(
                            TlsPersistentStoreKind::Managed,
                            TlsStoreAdmissionReason::RecordLimit,
                        );
                        return Err(ManagedTlsError::RecordLimitReached);
                    }
                    record.created_at = now;
                }
            }
            record.updated_at = now;
            record.revision = next_record_revision(document);
            document.records.insert(record.id.clone(), record.clone());
            Ok(record)
        })?;
        Ok(outcome)
    }

    /// Atomically replace an existing managed TLS record of the same kind.
    ///
    /// Unlike `upsert(..., true)`, this checks both existence (`NotFound`) and
    /// matching kind (`KindConflict`) under the exclusive store lock so a
    /// concurrent delete cannot turn `PUT` into a silent create.
    pub fn update_existing(
        &self,
        record: ManagedTlsRecord,
    ) -> Result<ManagedTlsRecord, ManagedTlsError> {
        self.update_existing_if(record, |_| true)
    }

    /// [`Self::update_existing`] guarded by a caller precondition, evaluated
    /// against the authoritative existing record (after the existence and
    /// kind checks) under the exclusive lock that commits the replacement.
    /// `false` refuses with [`ManagedTlsError::PreconditionFailed`].
    pub fn update_existing_if(
        &self,
        record: ManagedTlsRecord,
        precondition: impl FnOnce(&ManagedTlsRecord) -> bool,
    ) -> Result<ManagedTlsRecord, ManagedTlsError> {
        validate_managed_id(&record.id)?;
        validate_managed_record_material_size(&record, self.max_material_bytes)?;
        let outcome = self.file.mutate(move |document| {
            let mut record = record;
            let now = UtcTimestamp::now();
            let Some(existing) = document.records.get(&record.id) else {
                return Err(ManagedTlsError::NotFound(record.id));
            };
            if existing.kind != record.kind {
                return Err(ManagedTlsError::KindConflict {
                    id: record.id,
                    existing_kind: existing.kind.as_str(),
                    requested_kind: record.kind.as_str(),
                });
            }
            if !precondition(existing) {
                return Err(ManagedTlsError::PreconditionFailed(record.id));
            }
            record.created_at = existing.created_at;
            record.updated_at = now;
            record.revision = next_record_revision(document);
            document.records.insert(record.id.clone(), record.clone());
            Ok(record)
        })?;
        Ok(outcome)
    }

    pub fn delete(&self, id: &str) -> Result<ManagedTlsRecord, ManagedTlsError> {
        validate_managed_id(id)?;
        let id = id.to_string();
        self.file.mutate(move |document| {
            let removed = document.records.remove(&id);
            match removed {
                Some(record) => Ok(record),
                None => Err(ManagedTlsError::NotFound(id)),
            }
        })
    }

    /// Delete `id` only while `still_authorized` holds (issue #7394).
    ///
    /// The check runs under the store's exclusive lock immediately before the
    /// record is removed, and again after the removal has been persisted. If
    /// it fails before, nothing changes; if it fails after (the caller's lease
    /// lapsed while persistence I/O stalled), the record is restored before
    /// the lock is released. Either way the result is `Ok(None)`, so a delete
    /// made without authority is never left in place or reported as done.
    pub fn delete_if_authorized(
        &self,
        id: &str,
        still_authorized: impl Fn() -> bool,
    ) -> Result<Option<ManagedTlsRecord>, ManagedTlsError> {
        self.delete_if_authorized_inner(id, None, false, |_| true, still_authorized)
    }

    /// Delete `id` only when its stored kind matches `expected_kind` and
    /// `still_authorized` holds, checked atomically under the exclusive store
    /// lock so a concurrent delete+recreate with a different kind cannot be
    /// removed through the wrong collection route.
    pub fn delete_kind_if_authorized(
        &self,
        id: &str,
        expected_kind: ManagedTlsMaterialKind,
        still_authorized: impl Fn() -> bool,
    ) -> Result<Option<ManagedTlsRecord>, ManagedTlsError> {
        self.delete_if_authorized_inner(id, Some(expected_kind), false, |_| true, still_authorized)
    }

    /// [`Self::delete_kind_if_authorized`] with the caller's reference-scan
    /// verdict and precondition, decided under the exclusive lock that
    /// commits the removal in one fixed order: existence (`NotFound`), kind
    /// (`WrongKind`), `referenced` ([`ManagedTlsError::StillReferenced`]),
    /// the authorization fence (`Ok(None)`), then `precondition`
    /// ([`ManagedTlsError::PreconditionFailed`]). Any refusal removes
    /// nothing.
    pub fn delete_kind_if_authorized_and(
        &self,
        id: &str,
        expected_kind: ManagedTlsMaterialKind,
        referenced: bool,
        precondition: impl FnOnce(&ManagedTlsRecord) -> bool,
        still_authorized: impl Fn() -> bool,
    ) -> Result<Option<ManagedTlsRecord>, ManagedTlsError> {
        self.delete_if_authorized_inner(
            id,
            Some(expected_kind),
            referenced,
            precondition,
            still_authorized,
        )
    }

    fn delete_if_authorized_inner(
        &self,
        id: &str,
        expected_kind: Option<ManagedTlsMaterialKind>,
        referenced: bool,
        precondition: impl FnOnce(&ManagedTlsRecord) -> bool,
        still_authorized: impl Fn() -> bool,
    ) -> Result<Option<ManagedTlsRecord>, ManagedTlsError> {
        validate_managed_id(id)?;
        let id = id.to_string();
        let outcome = self.file.mutate_if_confirmed(
            |document| {
                let Some(existing) = document.records.get(&id) else {
                    return Err(ManagedTlsError::NotFound(id.clone()));
                };
                if let Some(expected) = expected_kind
                    && existing.kind != expected
                {
                    return Err(ManagedTlsError::WrongKind {
                        id: id.clone(),
                        expected: expected.as_str(),
                        actual: existing.kind.as_str(),
                    });
                }
                if referenced {
                    return Err(ManagedTlsError::StillReferenced(id.clone()));
                }
                // A lapsed authorization fence answers before the caller's
                // precondition, so a delete that lost its fence always reports
                // that (and never a stale tag that would hide it).
                if !still_authorized() {
                    return Ok((false, None));
                }
                if !precondition(existing) {
                    return Err(ManagedTlsError::PreconditionFailed(id.clone()));
                }
                match document.records.remove(&id) {
                    Some(record) => Ok((true, Some(record))),
                    None => Err(ManagedTlsError::NotFound(id.clone())),
                }
            },
            &still_authorized,
        )?;
        Ok(outcome.flatten())
    }

    pub fn material(
        &self,
        identifier: &str,
        fallback_kind: MaterialKind,
    ) -> Result<ManagedMaterial, ManagedTlsError> {
        self.material_with_limit(identifier, fallback_kind, self.max_material_bytes)
    }

    /// Load material while applying an explicit byte ceiling.
    ///
    /// Used by the common TLS source loader so a caller-held snapshot cannot
    /// diverge from store admission, and by tests that inject a finite limit.
    /// Snapshots the authoritative document, borrows the selected record,
    /// validates the requested material, and clones only the selected bounded
    /// output after the check.
    pub fn material_with_limit(
        &self,
        identifier: &str,
        fallback_kind: MaterialKind,
        max_bytes: usize,
    ) -> Result<ManagedMaterial, ManagedTlsError> {
        let max_bytes = validate_managed_material_limit(max_bytes)?;
        let reference = ManagedSourceReference::parse(identifier, fallback_kind)?;
        validate_managed_id(&reference.id)?;
        let document = self.file.snapshot()?;
        let record = document
            .records
            .get(&reference.id)
            .ok_or_else(|| ManagedTlsError::NotFound(reference.id.clone()))?;
        reference.material_from(record, max_bytes)
    }
}

impl ManagedTlsRecord {
    pub fn new_certificate(
        id: String,
        name: String,
        description: Option<String>,
        cert_pem: String,
        key_pem: String,
        chain_pem: Option<String>,
    ) -> Self {
        let now = UtcTimestamp::now();
        Self {
            id,
            name,
            description,
            kind: ManagedTlsMaterialKind::Certificate,
            cert_pem: Some(cert_pem),
            key_pem: Some(key_pem),
            chain_pem,
            ca_bundle_pem: None,
            crl_pem: None,
            ocsp_der_base64: None,
            jwks_json: None,
            created_at: now,
            updated_at: now,
            revision: 0,
        }
    }

    pub fn new_ca_bundle(
        id: String,
        name: String,
        description: Option<String>,
        ca_bundle_pem: String,
    ) -> Self {
        let now = UtcTimestamp::now();
        Self {
            id,
            name,
            description,
            kind: ManagedTlsMaterialKind::CaBundle,
            cert_pem: None,
            key_pem: None,
            chain_pem: None,
            ca_bundle_pem: Some(ca_bundle_pem),
            crl_pem: None,
            ocsp_der_base64: None,
            jwks_json: None,
            created_at: now,
            updated_at: now,
            revision: 0,
        }
    }

    pub fn new_crl(id: String, name: String, description: Option<String>, crl_pem: String) -> Self {
        let now = UtcTimestamp::now();
        Self {
            id,
            name,
            description,
            kind: ManagedTlsMaterialKind::Crl,
            cert_pem: None,
            key_pem: None,
            chain_pem: None,
            ca_bundle_pem: None,
            crl_pem: Some(crl_pem),
            ocsp_der_base64: None,
            jwks_json: None,
            created_at: now,
            updated_at: now,
            revision: 0,
        }
    }

    pub fn new_ocsp_response(
        id: String,
        name: String,
        description: Option<String>,
        ocsp_der_base64: String,
    ) -> Self {
        let now = UtcTimestamp::now();
        Self {
            id,
            name,
            description,
            kind: ManagedTlsMaterialKind::OcspResponse,
            cert_pem: None,
            key_pem: None,
            chain_pem: None,
            ca_bundle_pem: None,
            crl_pem: None,
            ocsp_der_base64: Some(ocsp_der_base64),
            jwks_json: None,
            created_at: now,
            updated_at: now,
            revision: 0,
        }
    }

    pub fn new_jwks(
        id: String,
        name: String,
        description: Option<String>,
        jwks_json: String,
    ) -> Self {
        let now = UtcTimestamp::now();
        Self {
            id,
            name,
            description,
            kind: ManagedTlsMaterialKind::Jwks,
            cert_pem: None,
            key_pem: None,
            chain_pem: None,
            ca_bundle_pem: None,
            crl_pem: None,
            ocsp_der_base64: None,
            jwks_json: Some(jwks_json),
            created_at: now,
            updated_at: now,
            revision: 0,
        }
    }

    pub fn summary(&self) -> ManagedTlsRecordSummary {
        let public_bytes = self.public_material_bytes();
        let mut summary = ManagedTlsRecordSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            description: self.description.clone(),
            kind: self.kind,
            source_uri: format!("managed://{}/{}", self.kind.collection_path(), self.id),
            subject: None,
            issuer: None,
            sans: Vec::new(),
            not_before: None,
            not_after: None,
            fingerprint_sha256: public_bytes.as_deref().map(fingerprint_hex),
            certificate_count: None,
            crl_count: None,
            byte_length: public_bytes.as_ref().map(Vec::len),
            created_at: self.created_at,
            updated_at: self.updated_at,
        };
        match self.kind {
            ManagedTlsMaterialKind::Certificate | ManagedTlsMaterialKind::CaBundle => {
                if let Some(bytes) = public_bytes
                    && let Ok(metadata) = certificate_metadata(&bytes)
                {
                    summary.subject = metadata.subject;
                    summary.issuer = metadata.issuer;
                    summary.sans = metadata.sans;
                    summary.not_before = metadata.not_before;
                    summary.not_after = metadata.not_after;
                    summary.certificate_count = Some(metadata.count);
                }
            }
            ManagedTlsMaterialKind::Crl => {
                if let Some(bytes) = public_bytes
                    && let Ok(count) = count_crls(&bytes)
                {
                    summary.crl_count = Some(count);
                }
            }
            ManagedTlsMaterialKind::OcspResponse | ManagedTlsMaterialKind::Jwks => {}
        }
        summary
    }

    fn public_material_bytes(&self) -> Option<Vec<u8>> {
        match self.kind {
            ManagedTlsMaterialKind::Certificate => {
                let cert = self.cert_pem.as_deref()?;
                Some(combine_cert_and_chain(cert, self.chain_pem.as_deref()).into_bytes())
            }
            ManagedTlsMaterialKind::CaBundle => self
                .ca_bundle_pem
                .as_ref()
                .map(|value| value.as_bytes().to_vec()),
            ManagedTlsMaterialKind::Crl => {
                self.crl_pem.as_ref().map(|value| value.as_bytes().to_vec())
            }
            ManagedTlsMaterialKind::OcspResponse => self
                .ocsp_der_base64
                .as_deref()
                .and_then(|value| decode_base64(value).ok()),
            ManagedTlsMaterialKind::Jwks => self
                .jwks_json
                .as_ref()
                .map(|value| value.as_bytes().to_vec()),
        }
    }
}

#[derive(Debug)]
struct ManagedSourceReference {
    id: String,
    part: ManagedMaterialPart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ManagedMaterialPart {
    Cert,
    Key,
    CaBundle,
    Crl,
    Ocsp,
    Jwks,
}

impl ManagedMaterialPart {
    fn source_suffix(self) -> &'static str {
        match self {
            Self::Cert => "cert",
            Self::Key => "key",
            Self::CaBundle => "ca-bundle",
            Self::Crl => "crl",
            Self::Ocsp => "ocsp",
            Self::Jwks => "jwks",
        }
    }

    fn material_kind(self) -> MaterialKind {
        match self {
            Self::Cert => MaterialKind::Cert,
            Self::Key => MaterialKind::Key,
            Self::CaBundle => MaterialKind::CaBundle,
            Self::Crl => MaterialKind::Crl,
            Self::Ocsp => MaterialKind::Ocsp,
            Self::Jwks => MaterialKind::Jwks,
        }
    }

    /// The record kind that holds this part.
    fn record_kind(self) -> ManagedTlsMaterialKind {
        match self {
            Self::Cert | Self::Key => ManagedTlsMaterialKind::Certificate,
            Self::CaBundle => ManagedTlsMaterialKind::CaBundle,
            Self::Crl => ManagedTlsMaterialKind::Crl,
            Self::Ocsp => ManagedTlsMaterialKind::OcspResponse,
            Self::Jwks => ManagedTlsMaterialKind::Jwks,
        }
    }
}

/// Check a `managed://` identifier's fragment and collection against the
/// material kind its field expects, without reading the store.
///
/// Used by [`crate::tls::source::validate_source_field_kind`] so config
/// validation rejects an incompatible reference at admission time; loads
/// enforce the same rules through `ManagedSourceReference::parse`.
pub(crate) fn validate_source_reference_kind(
    identifier: &str,
    field_kind: MaterialKind,
) -> Result<(), ManagedTlsError> {
    ManagedSourceReference::parse(identifier, field_kind).map(|_| ())
}

/// The record id a `managed://` JWKS reference names (the identifier after the
/// scheme, for example `jwks/<id>#jwks`), after the same grammar and kind
/// checks every managed load applies. Reads nothing from the store.
///
/// Used by the JWKS consumers (`jwks_auth`, `oidc_relying_party`) to refuse a
/// non-JWKS fragment or collection at config load and to canonicalize every
/// accepted spelling onto one shared key store (issue #7277).
pub fn jwks_reference_record_id(identifier: &str) -> Result<String, ManagedTlsError> {
    ManagedSourceReference::parse(identifier, MaterialKind::Jwks).map(|reference| reference.id)
}

impl ManagedSourceReference {
    /// Parse `[<collection>/]<id>[#<part>]`.
    ///
    /// `fallback_kind` is the material kind the owning field expects. When it
    /// is known, an explicit fragment must select that kind, and a collection
    /// segment must name the collection whose records hold the selected part:
    /// a CA field accepts only `ca`/`ca-bundle` parts from `ca-bundles/`, a
    /// certificate field only certificate parts from `certificates/`, and so
    /// on. Without that check `managed://certificates/<id>#cert` in a CA field
    /// loaded a leaf certificate and its chain as trust anchors (issue #5959).
    fn parse(identifier: &str, fallback_kind: MaterialKind) -> Result<Self, ManagedTlsError> {
        let (path, fragment) = match identifier.split_once('#') {
            Some((path, fragment)) => (path, Some(fragment)),
            None => (identifier, None),
        };
        let (collection, id) = match path.rsplit_once('/') {
            Some((collection, id)) => (Some(collection), id),
            None => (None, path),
        };
        if id.is_empty() {
            return Err(ManagedTlsError::InvalidId(identifier.to_string()));
        }
        let id = id.to_string();
        validate_managed_id(&id)?;
        let part = match fragment {
            Some("cert" | "certificate" | "chain") => ManagedMaterialPart::Cert,
            Some("key" | "private-key" | "private_key") => ManagedMaterialPart::Key,
            Some("ca" | "ca-bundle" | "ca_bundle") => ManagedMaterialPart::CaBundle,
            Some("crl") => ManagedMaterialPart::Crl,
            Some("ocsp" | "ocsp-response" | "ocsp_response") => ManagedMaterialPart::Ocsp,
            Some("jwks" | "jwks-json" | "jwks_json") => ManagedMaterialPart::Jwks,
            Some(other) => return Err(ManagedTlsError::InvalidId(format!("unknown managed TLS material part '{other}'"))),
            None => match fallback_kind {
                MaterialKind::Cert => ManagedMaterialPart::Cert,
                MaterialKind::Key => ManagedMaterialPart::Key,
                MaterialKind::CaBundle => ManagedMaterialPart::CaBundle,
                MaterialKind::Crl => ManagedMaterialPart::Crl,
                MaterialKind::Jwks => ManagedMaterialPart::Jwks,
                MaterialKind::Ocsp => ManagedMaterialPart::Ocsp,
                MaterialKind::Unknown => return Err(ManagedTlsError::IncompatibleReference("managed TLS source must include #cert, #key, #ca-bundle, #crl, #ocsp, or #jwks for unknown material kind".to_string())),
            },
        };
        if fallback_kind != MaterialKind::Unknown && part.material_kind() != fallback_kind {
            return Err(ManagedTlsError::IncompatibleReference(format!(
                "fragment selects {} material, but this field expects {fallback_kind} material",
                part.material_kind()
            )));
        }
        if let Some(collection) = collection {
            let record_kind = ManagedTlsMaterialKind::from_collection_path(collection);
            let Some(record_kind) = record_kind else {
                return Err(ManagedTlsError::IncompatibleReference(
                    "collection must be one of `certificates`, `ca-bundles`, `crls`, \
                     `ocsp-responses`, or `jwks`"
                        .to_string(),
                ));
            };
            if record_kind != part.record_kind() {
                return Err(ManagedTlsError::IncompatibleReference(format!(
                    "collection `{}` holds {} records, which cannot supply {} material",
                    record_kind.collection_path(),
                    record_kind.as_str(),
                    part.material_kind()
                )));
            }
        }
        Ok(Self { id, part })
    }

    fn material_from(
        &self,
        record: &ManagedTlsRecord,
        max_bytes: usize,
    ) -> Result<ManagedMaterial, ManagedTlsError> {
        let expected_kind = self.part.record_kind();
        if record.kind != expected_kind {
            return Err(ManagedTlsError::WrongKind {
                id: record.id.clone(),
                actual: record.kind.as_str(),
                expected: expected_kind.as_str(),
            });
        }

        let bytes =
            match self.part {
                ManagedMaterialPart::Cert => {
                    let cert = record.cert_pem.as_deref().ok_or_else(|| {
                        ManagedTlsError::MissingMaterial {
                            id: record.id.clone(),
                            kind: self.part.source_suffix(),
                        }
                    })?;
                    combine_cert_and_chain_checked(cert, record.chain_pem.as_deref(), max_bytes)?
                }
                ManagedMaterialPart::Key => {
                    let pem = record.key_pem.as_ref().ok_or_else(|| {
                        ManagedTlsError::MissingMaterial {
                            id: record.id.clone(),
                            kind: self.part.source_suffix(),
                        }
                    })?;
                    ensure_managed_bytes_within_limit(pem.len(), max_bytes)?;
                    pem.as_bytes().to_vec()
                }
                ManagedMaterialPart::CaBundle => {
                    let pem = record.ca_bundle_pem.as_ref().ok_or_else(|| {
                        ManagedTlsError::MissingMaterial {
                            id: record.id.clone(),
                            kind: self.part.source_suffix(),
                        }
                    })?;
                    ensure_managed_bytes_within_limit(pem.len(), max_bytes)?;
                    pem.as_bytes().to_vec()
                }
                ManagedMaterialPart::Crl => {
                    let pem = record.crl_pem.as_ref().ok_or_else(|| {
                        ManagedTlsError::MissingMaterial {
                            id: record.id.clone(),
                            kind: self.part.source_suffix(),
                        }
                    })?;
                    ensure_managed_bytes_within_limit(pem.len(), max_bytes)?;
                    pem.as_bytes().to_vec()
                }
                ManagedMaterialPart::Ocsp => {
                    let encoded = record.ocsp_der_base64.as_deref().ok_or_else(|| {
                        ManagedTlsError::MissingMaterial {
                            id: record.id.clone(),
                            kind: self.part.source_suffix(),
                        }
                    })?;
                    // Encoded length is an upper bound; also check decoded size.
                    ensure_managed_bytes_within_limit(encoded.len(), max_bytes)?;
                    let bytes =
                        decode_base64(encoded).map_err(|_| ManagedTlsError::MissingMaterial {
                            id: record.id.clone(),
                            kind: self.part.source_suffix(),
                        })?;
                    ensure_managed_bytes_within_limit(bytes.len(), max_bytes)?;
                    bytes
                }
                ManagedMaterialPart::Jwks => {
                    let json = record.jwks_json.as_ref().ok_or_else(|| {
                        ManagedTlsError::MissingMaterial {
                            id: record.id.clone(),
                            kind: self.part.source_suffix(),
                        }
                    })?;
                    ensure_managed_bytes_within_limit(json.len(), max_bytes)?;
                    json.as_bytes().to_vec()
                }
            };

        Ok(ManagedMaterial {
            bytes,
            kind: self.part.material_kind(),
            source_id: format!(
                "managed://{}/{}#{}",
                record.kind.collection_path(),
                record.id,
                self.part.source_suffix()
            ),
            version: Some(record.updated_at.to_rfc3339()),
        })
    }
}

#[derive(Debug)]
struct CertificateMetadata {
    subject: Option<String>,
    issuer: Option<String>,
    sans: Vec<String>,
    not_before: Option<UtcTimestamp>,
    not_after: Option<UtcTimestamp>,
    count: usize,
}

fn certificate_metadata(bytes: &[u8]) -> Result<CertificateMetadata, String> {
    let certs = CertificateDer::pem_slice_iter(bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("failed to parse PEM certificates: {error}"))?;
    let first = certs
        .first()
        .ok_or_else(|| "no PEM certificates found".to_string())?;
    let (_, parsed) =
        X509Certificate::from_der(first.as_ref()).map_err(|error| error.to_string())?;
    let subject = Some(parsed.subject().to_string());
    let issuer = Some(parsed.issuer().to_string());
    let not_before =
        UtcTimestamp::from_unix_timestamp(parsed.validity().not_before.timestamp()).ok();
    let not_after = UtcTimestamp::from_unix_timestamp(parsed.validity().not_after.timestamp()).ok();
    let sans = crate::tls::san::certificate_san_strings(&parsed);
    Ok(CertificateMetadata {
        subject,
        issuer,
        sans,
        not_before,
        not_after,
        count: certs.len(),
    })
}

fn count_crls(bytes: &[u8]) -> Result<usize, String> {
    let crls = CertificateRevocationListDer::pem_slice_iter(bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("failed to parse PEM CRLs: {error}"))?;
    if crls.is_empty() {
        return Err("no PEM CRLs found".to_string());
    }
    Ok(crls.len())
}

fn fingerprint_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn decode_base64(value: &str) -> Result<Vec<u8>, String> {
    use base64::Engine as _;

    base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .map_err(|error| format!("invalid base64 material: {error}"))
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

fn combined_cert_chain_len(
    cert_pem: &str,
    chain_pem: Option<&str>,
) -> Result<usize, ManagedTlsError> {
    let Some(chain_pem) = chain_pem else {
        return Ok(cert_pem.len());
    };
    let newline = usize::from(!cert_pem.ends_with('\n'));
    cert_pem
        .len()
        .checked_add(newline)
        .and_then(|n| n.checked_add(chain_pem.len()))
        .ok_or(ManagedTlsError::MaterialTooLarge)
}

fn combine_cert_and_chain_checked(
    cert_pem: &str,
    chain_pem: Option<&str>,
    max_bytes: usize,
) -> Result<Vec<u8>, ManagedTlsError> {
    let total = combined_cert_chain_len(cert_pem, chain_pem)?;
    ensure_managed_bytes_within_limit(total, max_bytes)?;
    Ok(combine_cert_and_chain(cert_pem, chain_pem).into_bytes())
}

fn managed_material_max_bytes() -> Result<usize, ManagedTlsError> {
    // Honor the same effective ceiling as `load_material_blocking` so admission
    // and load cannot disagree for a process/config generation.
    crate::tls::source::effective_tls_max_material_size_bytes().map_err(|error| match error {
        crate::tls::source::MaterialError::InvalidSource { details, .. } => {
            ManagedTlsError::InvalidConfiguration(details)
        }
        other => ManagedTlsError::InvalidConfiguration(other.to_string()),
    })
}

fn validate_managed_material_limit(max_bytes: usize) -> Result<usize, ManagedTlsError> {
    crate::tls::source::validate_explicit_tls_max_material_size_bytes(max_bytes).map_err(|error| {
        match error {
            crate::tls::source::MaterialError::InvalidSource { details, .. } => {
                ManagedTlsError::InvalidConfiguration(details)
            }
            other => ManagedTlsError::InvalidConfiguration(other.to_string()),
        }
    })
}

fn validate_managed_record_limit(max_records: usize) -> Result<usize, ManagedTlsError> {
    if max_records < crate::config::env_config::MIN_TLS_MANAGED_MAX_RECORDS {
        return Err(ManagedTlsError::InvalidConfiguration(format!(
            "{} must be at least {}; 0 is not unlimited",
            crate::config::env_config::TLS_MANAGED_MAX_RECORDS_KEY,
            crate::config::env_config::MIN_TLS_MANAGED_MAX_RECORDS
        )));
    }
    Ok(max_records.min(crate::config::env_config::HARD_MAX_TLS_MANAGED_MAX_RECORDS))
}

fn ensure_managed_bytes_within_limit(len: usize, max_bytes: usize) -> Result<(), ManagedTlsError> {
    if len > max_bytes {
        return Err(ManagedTlsError::MaterialTooLarge);
    }
    Ok(())
}

fn validate_managed_record_material_size(
    record: &ManagedTlsRecord,
    max_bytes: usize,
) -> Result<(), ManagedTlsError> {
    ensure_managed_field_within_limit(record.cert_pem.as_deref(), max_bytes)?;
    ensure_managed_field_within_limit(record.key_pem.as_deref(), max_bytes)?;
    ensure_managed_field_within_limit(record.chain_pem.as_deref(), max_bytes)?;
    ensure_managed_field_within_limit(record.ca_bundle_pem.as_deref(), max_bytes)?;
    ensure_managed_field_within_limit(record.crl_pem.as_deref(), max_bytes)?;
    ensure_managed_field_within_limit(record.jwks_json.as_deref(), max_bytes)?;
    if let Some(encoded) = record.ocsp_der_base64.as_deref() {
        // Encoded length is an upper bound; also check decoded size when valid.
        ensure_managed_bytes_within_limit(encoded.len(), max_bytes)?;
        if let Ok(decoded) = decode_base64(encoded) {
            ensure_managed_bytes_within_limit(decoded.len(), max_bytes)?;
        }
    }
    if record.kind == ManagedTlsMaterialKind::Certificate
        && let Some(cert) = record.cert_pem.as_deref()
    {
        // Checked combined length before constructing cert+chain bytes.
        let total = combined_cert_chain_len(cert, record.chain_pem.as_deref())?;
        ensure_managed_bytes_within_limit(total, max_bytes)?;
    } else if let Some(combined) = record.public_material_bytes() {
        ensure_managed_bytes_within_limit(combined.len(), max_bytes)?;
    }
    Ok(())
}

fn ensure_managed_field_within_limit(
    value: Option<&str>,
    max_bytes: usize,
) -> Result<(), ManagedTlsError> {
    if let Some(value) = value {
        ensure_managed_bytes_within_limit(value.len(), max_bytes)?;
    }
    Ok(())
}

fn validate_managed_id(id: &str) -> Result<(), ManagedTlsError> {
    validate_resource_id(id).map_err(ManagedTlsError::InvalidId)
}

/// Only a successfully opened store is cached. Opening reads and parses the
/// authoritative document, so a failure (unreadable, torn, or oversized
/// `managed-tls.json`, an unwritable store directory) must not be latched for
/// the process lifetime: every consumer (managed JWKS key stores, `managed://`
/// TLS sources, `/admin/tls/*`) would otherwise stay unavailable after the
/// store is repaired, until a restart.
static GLOBAL_MANAGED_TLS_STORE: OnceLock<Arc<ManagedTlsStore>> = OnceLock::new();
/// Serializes open attempts so concurrent first callers open the store once.
static GLOBAL_MANAGED_TLS_STORE_OPEN: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The process managed TLS store (`FERRUM_TLS_MANAGED_STORE_PATH`).
///
/// The first successful open is cached; a failed open is retried by the next
/// call, so a store that is repaired after a failure is picked up without a
/// restart. Blocking: an open reads the store document.
pub fn global_store() -> Result<Arc<ManagedTlsStore>, String> {
    if let Some(store) = GLOBAL_MANAGED_TLS_STORE.get() {
        return Ok(Arc::clone(store));
    }
    let _open = GLOBAL_MANAGED_TLS_STORE_OPEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(store) = GLOBAL_MANAGED_TLS_STORE.get() {
        return Ok(Arc::clone(store));
    }
    let store = Arc::new(
        ManagedTlsStore::open(crate::tls::store_dir::managed_store_dir())
            .map_err(|error| error.to_string())?,
    );
    Ok(Arc::clone(GLOBAL_MANAGED_TLS_STORE.get_or_init(|| store)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generated_cert_and_key() -> (String, String) {
        let key_pair =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate key");
        let params =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("cert params");
        let cert = params.self_signed(&key_pair).expect("self-sign cert");
        (cert.pem(), key_pair.serialize_pem())
    }

    #[test]
    fn store_persists_and_loads_certificate_parts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ManagedTlsStore::open(dir.path()).expect("open store");
        let (cert_pem, key_pem) = generated_cert_and_key();
        let record = ManagedTlsRecord::new_certificate(
            "edge-cert".to_string(),
            "Edge Cert".to_string(),
            None,
            cert_pem.clone(),
            key_pem.clone(),
            None,
        );

        store.upsert(record, false).expect("upsert");

        let cert = store
            .material("certificates/edge-cert#cert", MaterialKind::Cert)
            .expect("cert material");
        let key = store
            .material("certificates/edge-cert#key", MaterialKind::Key)
            .expect("key material");
        assert_eq!(cert.bytes, cert_pem.into_bytes());
        assert_eq!(key.bytes, key_pem.into_bytes());

        let reopened = ManagedTlsStore::open(dir.path()).expect("reopen store");
        assert_eq!(
            reopened
                .list(ManagedTlsMaterialKind::Certificate)
                .expect("list certificates")
                .len(),
            1
        );
    }

    #[test]
    fn store_rejects_duplicate_without_overwrite() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ManagedTlsStore::open(dir.path()).expect("open store");
        let (cert_pem, key_pem) = generated_cert_and_key();
        let record = ManagedTlsRecord::new_certificate(
            "edge-cert".to_string(),
            "Edge Cert".to_string(),
            None,
            cert_pem,
            key_pem,
            None,
        );
        store.upsert(record.clone(), false).expect("first upsert");
        let error = store.upsert(record, false).expect_err("duplicate rejected");
        assert!(matches!(error, ManagedTlsError::AlreadyExists(_)));
    }

    #[test]
    fn store_loads_ocsp_response_material() {
        use base64::Engine as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let store = ManagedTlsStore::open(dir.path()).expect("open store");
        let ocsp_der = vec![0x30, 0x03, 0x0a, 0x01, 0x00];
        let record = ManagedTlsRecord::new_ocsp_response(
            "edge-ocsp".to_string(),
            "Edge OCSP".to_string(),
            None,
            base64::engine::general_purpose::STANDARD.encode(&ocsp_der),
        );
        store.upsert(record, false).expect("upsert");

        let material = store
            .material("ocsp-responses/edge-ocsp#ocsp", MaterialKind::Ocsp)
            .expect("ocsp material");
        assert_eq!(material.bytes, ocsp_der);
        assert_eq!(material.kind, MaterialKind::Ocsp);

        let summaries = store
            .list(ManagedTlsMaterialKind::OcspResponse)
            .expect("list ocsp responses");
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].byte_length, Some(5));
    }

    fn sample_record(kind: ManagedTlsMaterialKind, id: &str) -> ManagedTlsRecord {
        match kind {
            ManagedTlsMaterialKind::Certificate => ManagedTlsRecord::new_certificate(
                id.to_string(),
                id.to_string(),
                None,
                "cert".to_string(),
                "key".to_string(),
                None,
            ),
            ManagedTlsMaterialKind::CaBundle => ManagedTlsRecord::new_ca_bundle(
                id.to_string(),
                id.to_string(),
                None,
                "ca".to_string(),
            ),
            ManagedTlsMaterialKind::Crl => {
                ManagedTlsRecord::new_crl(id.to_string(), id.to_string(), None, "crl".to_string())
            }
            ManagedTlsMaterialKind::OcspResponse => ManagedTlsRecord::new_ocsp_response(
                id.to_string(),
                id.to_string(),
                None,
                "b2NzcA==".to_string(),
            ),
            ManagedTlsMaterialKind::Jwks => ManagedTlsRecord::new_jwks(
                id.to_string(),
                id.to_string(),
                None,
                r#"{"keys":[{"kty":"oct","k":"dGVzdA"}]}"#.to_string(),
            ),
        }
    }

    const ALL_KINDS: [ManagedTlsMaterialKind; 5] = [
        ManagedTlsMaterialKind::Certificate,
        ManagedTlsMaterialKind::CaBundle,
        ManagedTlsMaterialKind::Crl,
        ManagedTlsMaterialKind::OcspResponse,
        ManagedTlsMaterialKind::Jwks,
    ];

    #[test]
    fn store_rejects_cross_kind_overwrite_for_all_kind_pairs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ManagedTlsStore::open(dir.path()).expect("open store");

        for existing_kind in ALL_KINDS {
            for requested_kind in ALL_KINDS {
                if existing_kind == requested_kind {
                    continue;
                }
                let id = format!(
                    "pair-{}-{}",
                    existing_kind.as_str(),
                    requested_kind.as_str()
                );
                store
                    .upsert(sample_record(existing_kind, &id), false)
                    .expect("seed existing");
                let error = store
                    .upsert(sample_record(requested_kind, &id), true)
                    .expect_err("cross-kind overwrite must fail");
                match error {
                    ManagedTlsError::KindConflict {
                        id: conflict_id,
                        existing_kind: actual,
                        requested_kind: requested,
                    } => {
                        assert_eq!(conflict_id, id);
                        assert_eq!(actual, existing_kind.as_str());
                        assert_eq!(requested, requested_kind.as_str());
                    }
                    other => panic!("expected KindConflict, got {other:?}"),
                }
                let kept = store.get(&id).expect("original retained");
                assert_eq!(kept.kind, existing_kind);
                store.delete(&id).expect("cleanup");
            }
        }
    }

    #[test]
    fn store_allows_same_kind_overwrite_and_keeps_material_resolvable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ManagedTlsStore::open(dir.path()).expect("open store");
        let first = ManagedTlsRecord::new_ca_bundle(
            "shared-ca".to_string(),
            "shared".to_string(),
            None,
            "first-ca".to_string(),
        );
        store.upsert(first, false).expect("create");
        let second = ManagedTlsRecord::new_ca_bundle(
            "shared-ca".to_string(),
            "shared".to_string(),
            None,
            "second-ca".to_string(),
        );
        store.upsert(second, true).expect("same-kind replace");
        let material = store
            .material("ca-bundles/shared-ca", MaterialKind::CaBundle)
            .expect("resolves after same-kind replacement");
        assert_eq!(material.bytes, b"second-ca");
        assert_eq!(material.kind, MaterialKind::CaBundle);
    }

    #[cfg(unix)]
    #[test]
    fn failed_upsert_persist_does_not_leave_mutation_visible() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let store = ManagedTlsStore::open(dir.path()).expect("open store");
        let original = sample_record(ManagedTlsMaterialKind::CaBundle, "persist-ca");
        store.upsert(original, false).expect("seed");

        let mut perms = std::fs::metadata(dir.path())
            .expect("metadata")
            .permissions();
        perms.set_mode(0o555);
        std::fs::set_permissions(dir.path(), perms).expect("chmod read-only");

        let replacement = ManagedTlsRecord::new_ca_bundle(
            "persist-ca".to_string(),
            "persist-ca".to_string(),
            None,
            "replaced-ca".to_string(),
        );
        let error = store
            .upsert(replacement, true)
            .expect_err("persist should fail on read-only dir");
        assert!(matches!(error, ManagedTlsError::Write(_)));

        let mut perms = std::fs::metadata(dir.path())
            .expect("metadata")
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(dir.path(), perms).expect("chmod restore");

        let kept = store
            .get("persist-ca")
            .expect("in-memory original retained");
        assert_eq!(kept.kind, ManagedTlsMaterialKind::CaBundle);
        assert_eq!(kept.ca_bundle_pem.as_deref(), Some("ca"));
        let reopened = ManagedTlsStore::open(dir.path()).expect("reopen");
        let on_disk = reopened.get("persist-ca").expect("disk original retained");
        assert_eq!(on_disk.ca_bundle_pem.as_deref(), Some("ca"));
        assert!(
            crate::tls::private_file::private_temp_artifacts_for_tests(dir.path())
                .expect("list temps")
                .is_empty()
        );
    }

    #[cfg(unix)]
    #[test]
    fn failed_delete_persist_does_not_leave_removal_visible() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let store = ManagedTlsStore::open(dir.path()).expect("open store");
        store
            .upsert(
                sample_record(ManagedTlsMaterialKind::Jwks, "persist-jwks"),
                false,
            )
            .expect("seed");

        let mut perms = std::fs::metadata(dir.path())
            .expect("metadata")
            .permissions();
        perms.set_mode(0o555);
        std::fs::set_permissions(dir.path(), perms).expect("chmod read-only");

        let error = store
            .delete("persist-jwks")
            .expect_err("persist should fail on read-only dir");
        assert!(matches!(error, ManagedTlsError::Write(_)));

        let mut perms = std::fs::metadata(dir.path())
            .expect("metadata")
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(dir.path(), perms).expect("chmod restore");

        assert!(store.get("persist-jwks").is_ok());
        let reopened = ManagedTlsStore::open(dir.path()).expect("reopen");
        assert!(reopened.get("persist-jwks").is_ok());
        assert!(
            crate::tls::private_file::private_temp_artifacts_for_tests(dir.path())
                .expect("list temps")
                .is_empty()
        );
    }
}
