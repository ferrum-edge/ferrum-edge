//! External coverage for the canonical MongoDB index plan.
//!
//! Pins plan parity across `up` / dry-run / status wiring and exercises
//! present / missing / mismatched classification without a live MongoDB.

use ferrum_edge::config::mongo_index_plan::{
    HMAC_SECRET_HASHES_FIELD, IndexPresence, MONGO_INDEX_PLAN_VERSION, MongoIndexPlan,
    MongoIndexPlanError, REQUIRED_GUARD_COLLECTIONS, RETIRED_MONGO_INDEXES, RecordedIndexPlanState,
    RequiredMongoIndex, RetiredMongoIndex, classify_guard_collections, classify_plan_against_live,
    classify_required_index, default_index_name, dry_run_lines, planned_index_name,
    recorded_plan_state_from_document, recorded_plan_version_from_document, required_mongo_indexes,
    summarize_index,
};
use mongodb::IndexModel;
use mongodb::bson::doc;
use mongodb::options::IndexOptions;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

const MONGO_STORE_SOURCE: &str = include_str!("../../../src/config/mongo_store.rs");
const MIGRATE_SOURCE: &str = include_str!("../../../src/modes/migrate.rs");
const PLAN_SOURCE: &str = include_str!("../../../src/config/mongo_index_plan.rs");

#[test]
fn canonical_plan_is_non_empty_and_covers_core_collections() {
    let plan = required_mongo_indexes();
    assert!(
        plan.len() >= 40,
        "baseline plan unexpectedly small ({})",
        plan.len()
    );

    let collections: std::collections::HashSet<&str> =
        plan.iter().map(|entry| entry.collection).collect();
    for required in [
        "proxies",
        "consumers",
        "consumer_identity_index",
        "plugin_configs",
        "upstreams",
        "api_specs",
        "audit_events",
        "config_changes",
    ] {
        assert!(
            collections.contains(required),
            "canonical plan missing collection {required}"
        );
    }

    assert_eq!(
        REQUIRED_GUARD_COLLECTIONS,
        &[
            "proxy_route_locks",
            "upstream_ref_guards",
            "mtls_dns_admission_locks",
            "config_change_counters",
        ]
    );

    assert!(
        plan.iter().any(|entry| {
            entry.collection == "consumer_identity_index"
                && entry.model.keys == doc! { "namespace": 1, "consumer_id": 1 }
        }),
        "consumer_identity_index must index (namespace, consumer_id) for delete_consumer"
    );
    assert!(
        plan.iter().any(|entry| {
            entry.collection == "api_specs" && entry.model.keys == doc! { "namespace": 1, "_id": 1 }
        }),
        "api_specs must index (namespace, _id) to avoid blocking in-memory sorts"
    );

    let api_specs_unique = plan
        .iter()
        .find(|entry| {
            entry.collection == "api_specs"
                && entry.model.keys == doc! { "namespace": 1, "proxy_id": 1 }
        })
        .expect("api_specs (namespace, proxy_id) index");
    let options = api_specs_unique.model.options.as_ref().unwrap();
    assert_eq!(options.unique, Some(true));
    assert_eq!(
        options.partial_filter_expression,
        Some(doc! { "proxy_id": { "$type": "string" } })
    );

    // Issue #2999: upstream (namespace, name) uniqueness is a durable Mongo
    // invariant (partial unique on string names), matching the SQL baseline.
    let upstream_name_unique = plan
        .iter()
        .find(|entry| {
            entry.collection == "upstreams"
                && entry.model.keys == doc! { "namespace": 1, "name": 1 }
        })
        .expect("upstreams (namespace, name) index");
    let upstream_opts = upstream_name_unique
        .model
        .options
        .as_ref()
        .expect("upstreams name index options");
    assert_eq!(upstream_opts.unique, Some(true));
    assert_eq!(
        upstream_opts.partial_filter_expression.as_ref(),
        Some(&doc! { "name": { "$type": "string" } })
    );

    let listen_port_index = plan
        .iter()
        .find(|entry| {
            entry.collection == "proxies"
                && entry.model.keys == doc! { "namespace": 1, "listen_port": 1 }
        })
        .expect("proxies (namespace, listen_port) index");
    let listen_port_opts = listen_port_index
        .model
        .options
        .as_ref()
        .expect("listen_port partial index options");
    assert_ne!(
        listen_port_opts.unique,
        Some(true),
        "validated SNI/L4 listener groups must be persistable"
    );

    let listen_path_index = plan
        .iter()
        .find(|entry| {
            entry.collection == "proxies"
                && entry.model.keys == doc! { "namespace": 1, "listen_path": 1 }
        })
        .expect("proxies (namespace, listen_path) covering index");
    let listen_path_unique = listen_path_index
        .model
        .options
        .as_ref()
        .and_then(|opts| opts.unique);
    assert_ne!(
        listen_path_unique,
        Some(true),
        "listen_path uniqueness is host-overlap, not a unique index"
    );
}

#[test]
fn dry_run_lines_are_generated_from_canonical_plan() {
    let plan = required_mongo_indexes();
    let lines = dry_run_lines();
    let joined = lines.join("\n");

    assert!(
        joined.contains("canonical plan"),
        "dry-run must identify the canonical plan source"
    );
    for entry in &plan {
        let summary = summarize_index(&entry.model);
        assert!(
            joined.contains(&summary),
            "dry-run missing plan entry {}.{}",
            entry.collection,
            summary
        );
    }
    for collection in REQUIRED_GUARD_COLLECTIONS {
        assert!(
            joined.contains(collection),
            "dry-run missing guard collection {collection}"
        );
    }

    // No separately maintained four-line summary left in migrate.rs.
    assert!(
        !MIGRATE_SOURCE.contains("proxies: name (unique), updated_at, upstream_id, listen_port"),
        "migrate.rs must not keep a hard-coded Mongo dry-run summary"
    );
    assert!(
        MIGRATE_SOURCE.contains("mongo_index_plan::dry_run_lines"),
        "migrate dry-run must call mongo_index_plan::dry_run_lines"
    );
}

#[test]
fn run_migrations_and_status_consume_canonical_plan() {
    assert!(
        MONGO_STORE_SOURCE.contains("required_mongo_indexes()"),
        "run_migrations must iterate required_mongo_indexes()"
    );
    assert!(
        MONGO_STORE_SOURCE.contains("ensure_planned_index"),
        "run_migrations must apply indexes through ensure_planned_index"
    );
    assert!(
        MONGO_STORE_SOURCE.contains("migration_status"),
        "MongoStore must expose non-mutating migration_status"
    );
    assert!(
        MONGO_STORE_SOURCE.contains("list_indexes"),
        "status path must use list_indexes"
    );
    assert!(
        MIGRATE_SOURCE.contains("migration_status"),
        "migrate status must call migration_status"
    );

    let status_arm = MIGRATE_SOURCE
        .find("// MongoDB: connect and non-mutatingly compare")
        .expect("mongodb status arm");
    let status_body = &MIGRATE_SOURCE[status_arm..];
    let status_end = status_body
        .find("sqlx::any::install_default_drivers()")
        .unwrap_or(status_body.len());
    let status_body = &status_body[..status_end];
    assert!(
        status_body.contains("MongoStore::connect"),
        "mongodb status must connect before reporting"
    );
    assert!(
        status_body.contains("listIndexes only") || status_body.contains("migration_status"),
        "mongodb status must compare via migration_status"
    );
    assert!(
        MONGO_STORE_SOURCE.contains("classify_guard_collections"),
        "MongoDB status must classify the canonical guard-collection plan"
    );

    // Orphan-reconcile documentation stays on the migration path.
    let migrations_start = MONGO_STORE_SOURCE
        .find("pub(crate) async fn apply_index_plan(")
        .expect("apply_index_plan");
    let migrations = &MONGO_STORE_SOURCE[migrations_start..];
    let migrations_end = migrations
        .find("\n        async fn ensure_migration_lease_held")
        .expect("apply_index_plan body end");
    let migrations = &migrations[..migrations_end];
    assert!(
        migrations.contains("Intentionally no automatic orphan reconcile"),
        "migrations must document why automatic orphan reclaim is omitted"
    );
    assert!(
        !migrations.contains("reconcile_orphaned_consumer_identity_reservations"),
        "startup migrations must not reclaim reservations from point-read consumer absence"
    );
}

#[test]
fn guard_collection_status_uses_the_canonical_collection_plan() {
    let live = HashSet::from([
        "proxy_route_locks".to_string(),
        "mtls_dns_admission_locks".to_string(),
    ]);

    let status = classify_guard_collections(&live);
    assert_eq!(status.len(), REQUIRED_GUARD_COLLECTIONS.len());
    assert!(
        status
            .iter()
            .any(|entry| entry.collection == "proxy_route_locks" && entry.present)
    );
    assert!(
        status
            .iter()
            .any(|entry| entry.collection == "upstream_ref_guards" && !entry.present)
    );
    assert!(
        status
            .iter()
            .any(|entry| entry.collection == "mtls_dns_admission_locks" && entry.present)
    );
}

#[test]
fn classify_required_index_present_missing_mismatched() {
    let required = IndexModel::builder()
        .keys(doc! { "namespace": 1, "proxy_id": 1 })
        .options(
            IndexOptions::builder()
                .unique(true)
                .partial_filter_expression(doc! { "proxy_id": { "$type": "string" } })
                .build(),
        )
        .build();

    assert_eq!(
        classify_required_index(&required, &[]),
        IndexPresence::Missing
    );

    let matching = IndexModel::builder()
        .keys(doc! { "namespace": 1, "proxy_id": 1 })
        .options(
            IndexOptions::builder()
                .name("namespace_1_proxy_id_1".to_string())
                .unique(true)
                .partial_filter_expression(doc! { "proxy_id": { "$type": "string" } })
                .build(),
        )
        .build();
    assert_eq!(
        classify_required_index(&required, std::slice::from_ref(&matching)),
        IndexPresence::Present
    );

    let legacy_unique_only = IndexModel::builder()
        .keys(doc! { "namespace": 1, "proxy_id": 1 })
        .options(IndexOptions::builder().unique(true).build())
        .build();
    match classify_required_index(&required, &[legacy_unique_only]) {
        IndexPresence::Mismatched { detail } => {
            assert!(
                detail.contains("partialFilterExpression"),
                "mismatch detail should mention partial filter: {detail}"
            );
        }
        other => panic!("expected mismatched for legacy unique-only index, got {other:?}"),
    }

    let matching_after_mismatch = IndexModel::builder()
        .keys(doc! { "namespace": 1, "proxy_id": 1 })
        .options(
            IndexOptions::builder()
                .unique(true)
                .partial_filter_expression(doc! { "proxy_id": { "$type": "string" } })
                .build(),
        )
        .build();
    let mismatched_first = IndexModel::builder()
        .keys(doc! { "namespace": 1, "proxy_id": 1 })
        .options(IndexOptions::builder().unique(true).build())
        .build();
    assert_eq!(
        classify_required_index(&required, &[mismatched_first, matching_after_mismatch]),
        IndexPresence::Present,
        "any exact same-key candidate must satisfy the canonical plan"
    );

    let unexpected_ttl = IndexModel::builder()
        .keys(doc! { "namespace": 1, "proxy_id": 1 })
        .options(
            IndexOptions::builder()
                .unique(true)
                .partial_filter_expression(doc! { "proxy_id": { "$type": "string" } })
                .expire_after(Duration::from_secs(60))
                .build(),
        )
        .build();
    match classify_required_index(&required, &[unexpected_ttl]) {
        IndexPresence::Mismatched { detail } => {
            assert!(
                detail.contains("expireAfterSeconds"),
                "semantic TTL drift must be reported: {detail}"
            );
        }
        other => panic!("expected mismatched for unexpected TTL index, got {other:?}"),
    }

    let wrong_keys = IndexModel::builder()
        .keys(doc! { "proxy_id": 1 })
        .options(IndexOptions::builder().unique(true).build())
        .build();
    assert_eq!(
        classify_required_index(&required, &[wrong_keys]),
        IndexPresence::Missing
    );
}

#[test]
fn classify_plan_against_live_reports_mixed_presence() {
    let plan = required_mongo_indexes();
    let sample = plan
        .iter()
        .find(|entry| entry.collection == "proxies")
        .expect("proxies entry");

    let mut live = HashMap::new();
    live.insert(
        "proxies".to_string(),
        vec![
            IndexModel::builder()
                .keys(sample.model.keys.clone())
                .options(sample.model.options.clone())
                .build(),
        ],
    );

    let report = classify_plan_against_live(&live);
    assert_eq!(report.len(), plan.len());

    let present = report
        .iter()
        .filter(|e| e.presence == IndexPresence::Present)
        .count();
    let missing = report
        .iter()
        .filter(|e| matches!(e.presence, IndexPresence::Missing))
        .count();
    assert_eq!(present, 1);
    assert_eq!(missing, plan.len() - 1);
}

#[test]
fn default_index_name_matches_mongo_driver_convention() {
    assert_eq!(
        default_index_name(&doc! { "namespace": 1, "proxy_id": 1 }),
        "namespace_1_proxy_id_1"
    );
    assert_eq!(
        default_index_name(&doc! { "namespace": 1, "created_at": -1 }),
        "namespace_1_created_at_-1"
    );
}

#[test]
fn plan_module_is_the_sole_index_definition_home() {
    // `up` must not re-declare IndexModel builders inline once the plan module
    // owns definitions — keep the migration body as an apply loop.
    let migrations_start = MONGO_STORE_SOURCE
        .find("pub(crate) async fn apply_index_plan(")
        .expect("apply_index_plan");
    let migrations = &MONGO_STORE_SOURCE[migrations_start..];
    let migrations_end = migrations
        .find("\n        async fn ensure_migration_lease_held")
        .expect("apply_index_plan body end");
    let migrations = &migrations[..migrations_end];
    assert!(
        !migrations.contains("IndexModel::builder()"),
        "run_migrations must not embed IndexModel builders; use the canonical plan"
    );
    assert!(
        PLAN_SOURCE.contains("pub fn required_mongo_indexes"),
        "plan module must export required_mongo_indexes"
    );
}

/// Orphan and `proxy_group` cleanup rely on these indexes. Asserted against
/// the plan `up` ensures rather than string searches over `mongo_store.rs`,
/// which matched their own literals (issue #7222).
#[test]
fn plan_declares_proxy_plugin_cleanup_indexes() {
    let plan = required_mongo_indexes();
    let has = |collection: &str, keys: mongodb::bson::Document| {
        plan.iter()
            .any(|entry| entry.collection == collection && entry.model.keys == keys)
    };
    assert!(
        has("proxies", doc! { "plugins.plugin_config_id": 1 }),
        "MongoDB must index proxy plugin associations for orphan cleanup"
    );
    assert!(
        has("plugin_configs", doc! { "scope": 1, "_id": 1 }),
        "MongoDB must have a scope-leading plugin_configs index for proxy_group cleanup"
    );
}

#[test]
fn plan_declares_unique_consumer_credential_indexes() {
    let plan = required_mongo_indexes();
    for field in [
        "credentials.keyauth.key",
        "credentials.mtls_auth.identity",
        HMAC_SECRET_HASHES_FIELD,
    ] {
        let keys = doc! { "namespace": 1, field: 1 };
        let entry = plan
            .iter()
            .find(|entry| entry.collection == "consumers" && entry.model.keys == keys)
            .unwrap_or_else(|| panic!("consumers (namespace, {field}) index"));
        assert_eq!(
            entry
                .model
                .options
                .as_ref()
                .and_then(|options| options.unique),
            Some(true),
            "MongoDB must enforce {field} uniqueness with an index"
        );
    }
    // The only index drop in the store is the retirement step, which drops
    // exactly the names a later plan version lists. None of the credential
    // uniqueness backstops may ever be retired.
    assert_eq!(
        MONGO_STORE_SOURCE.matches("drop_index(").count(),
        1,
        "MongoDB index setup must drop indexes only through declared retirements"
    );
    for retired in RETIRED_MONGO_INDEXES {
        assert!(
            !(retired.collection == "consumers"
                && (retired.name.contains("credentials")
                    || retired.name.contains(HMAC_SECRET_HASHES_FIELD))),
            "a credential uniqueness backstop must never be retired: {retired:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Versioned, forward-only index plan
// ---------------------------------------------------------------------------

#[test]
fn current_plan_is_the_shipped_versioned_plan() {
    let plan = MongoIndexPlan::current();
    assert_eq!(plan.version, MONGO_INDEX_PLAN_VERSION);
    assert_eq!(plan.indexes.len(), required_mongo_indexes().len());
    assert_eq!(plan.retired, RETIRED_MONGO_INDEXES.to_vec());
    // A fresh or pre-versioning database and an up-to-date one both upgrade
    // cleanly. `upgrade_from` also rejects a plan version below 1 and any
    // retirement outside `2..=version`, so this proves the shipped plan is
    // well formed.
    plan.upgrade_from(None).expect("fresh database");
    assert!(
        plan.upgrade_from(Some(MONGO_INDEX_PLAN_VERSION))
            .expect("current database")
            .is_empty()
    );
}

/// Plan version 2 only adds the index the admin list revision seeks on, so a
/// database at version 1 upgrades without dropping or rebuilding any index.
#[test]
fn plan_version_2_adds_the_config_change_type_index() {
    let plan = MongoIndexPlan::current();
    let keys = doc! { "namespace": 1, "resource_type": 1, "sequence": 1 };
    let entry = plan
        .indexes
        .iter()
        .find(|entry| entry.collection == "config_changes" && entry.model.keys == keys)
        .expect("config_changes (namespace, resource_type, sequence) index");
    assert_eq!(
        planned_index_name(&entry.model),
        "namespace_1_resource_type_1_sequence_1"
    );
    assert!(plan.version >= 2);
    assert!(
        plan.retired.iter().all(|retired| retired.retired_in != 2),
        "version 2 drops no index"
    );
    // Polling and the fallback to the oldest retained change keep theirs.
    let namespace_only = doc! { "namespace": 1, "sequence": 1 };
    assert!(
        plan.indexes
            .iter()
            .any(|entry| entry.collection == "config_changes"
                && entry.model.keys == namespace_only)
    );
}

fn later_plan() -> MongoIndexPlan {
    MongoIndexPlan {
        version: 3,
        indexes: Vec::new(),
        retired: vec![
            RetiredMongoIndex {
                retired_in: 2,
                collection: "proxies",
                name: "legacy_v1_index",
            },
            RetiredMongoIndex {
                retired_in: 3,
                collection: "upstreams",
                name: "legacy_v2_index",
            },
        ],
    }
}

#[test]
fn upgrade_drops_only_retirements_after_the_recorded_version() {
    let plan = later_plan();
    let names = |recorded| {
        plan.upgrade_from(recorded)
            .unwrap()
            .into_iter()
            .map(|retired| retired.name)
            .collect::<Vec<_>>()
    };
    assert_eq!(names(None), ["legacy_v1_index", "legacy_v2_index"]);
    assert_eq!(names(Some(1)), ["legacy_v1_index", "legacy_v2_index"]);
    assert_eq!(names(Some(2)), ["legacy_v2_index"]);
    assert!(names(Some(3)).is_empty());
}

#[test]
fn upgrade_refuses_a_newer_recorded_version_and_bad_declarations() {
    let plan = later_plan();
    let error = plan.upgrade_from(Some(4)).unwrap_err();
    assert_eq!(
        error,
        MongoIndexPlanError::RecordedVersionNewer {
            recorded: 4,
            supported: 3
        }
    );
    let rendered = error.to_string();
    assert!(rendered.contains("\"4\" recorded in this database is newer"));
    assert!(rendered.contains("binary against a database a newer release upgraded"));
    assert!(rendered.contains("docs/admin_backup_restore.md"));

    assert_eq!(
        plan.upgrade_from(Some(0)).unwrap_err(),
        MongoIndexPlanError::InvalidRecordedVersion
    );

    let mut bad = later_plan();
    bad.retired[0].retired_in = 1;
    assert!(matches!(
        bad.upgrade_from(None),
        Err(MongoIndexPlanError::InvalidRetirement {
            retired_in: 1,
            version: 3
        })
    ));
    let mut ahead = later_plan();
    ahead.retired[1].retired_in = 4;
    assert!(matches!(
        ahead.upgrade_from(Some(3)),
        Err(MongoIndexPlanError::InvalidRetirement {
            retired_in: 4,
            version: 3
        })
    ));
}

#[test]
fn recorded_plan_version_parsing_fails_closed() {
    assert_eq!(recorded_plan_version_from_document(None), Ok(None));
    assert_eq!(
        recorded_plan_version_from_document(Some(&doc! { "version": 2_i64 })),
        Ok(Some(2))
    );
    assert_eq!(
        recorded_plan_version_from_document(Some(&doc! { "version": 1_i32 })),
        Ok(Some(1))
    );
    for invalid in [
        doc! {},
        doc! { "version": "1" },
        doc! { "version": 1.0_f64 },
        doc! { "version": 0_i64 },
        doc! { "version": -1_i32 },
    ] {
        assert_eq!(
            recorded_plan_version_from_document(Some(&invalid)),
            Err(MongoIndexPlanError::InvalidRecordedVersion),
            "{invalid:?}"
        );
    }
}

#[test]
fn run_migrations_applies_the_current_versioned_plan() {
    let start = MONGO_STORE_SOURCE
        .find("async fn run_migrations(&self)")
        .expect("run_migrations");
    let body = &MONGO_STORE_SOURCE[start..];
    let body = &body[..body
        .find("\n        async fn list_namespaces")
        .expect("run_migrations body end")];
    assert!(
        body.contains("self.apply_index_plan(&MongoIndexPlan::current())"),
        "startup and migrate up must apply the shipped versioned plan"
    );
    let apply_start = MONGO_STORE_SOURCE
        .find("pub(crate) async fn apply_index_plan(")
        .expect("apply_index_plan");
    let apply = &MONGO_STORE_SOURCE[apply_start..];
    let apply = &apply[..apply
        .find("\n        async fn ensure_migration_lease_held")
        .expect("apply_index_plan body end")];
    let position = |needle: &str| {
        apply
            .find(needle)
            .unwrap_or_else(|| panic!("apply_index_plan must contain {needle:?}"))
    };
    // The downgrade refusal is read-only: it precedes even the lease upsert.
    assert!(position("plan.upgrade_from_state(") < position("self.acquire_migration_lease()"));
    // The in-progress marker precedes the first schema change, and the
    // version record (which clears it) follows the complete plan.
    assert!(position("self.mark_index_plan_in_progress(") < position("create_collection"));
    assert!(
        position("self.ensure_planned_index(entry)") < position("self.record_index_plan_version(")
    );
    // Every drop and the version record first prove lease ownership.
    let drop = position("self.retire_planned_index(retired)");
    let guard_before_drop = apply[..drop]
        .rfind("self.ensure_migration_lease_held(")
        .expect("lease check before retirement");
    assert_eq!(
        apply[guard_before_drop..drop].matches(';').count(),
        1,
        "the lease check must immediately precede each retirement"
    );
    let record = position("self.record_index_plan_version(");
    assert!(
        apply[..record]
            .rfind("self.ensure_migration_lease_held(")
            .is_some_and(|guard| apply[guard..record].matches(';').count() == 1),
        "the lease check must immediately precede the version record"
    );
}

#[test]
fn reconnect_paths_check_the_candidate_plan_version_before_publishing() {
    for (marker, publish) in [
        (
            "async fn reconnect_failover(&self, db_url: &str)",
            "self.publish_reconnected_bundle(",
        ),
        (
            "async fn reconnect(&self, db_url: &str)",
            "self.install_reconnected_bundle(",
        ),
    ] {
        let start = MONGO_STORE_SOURCE.find(marker).expect(marker);
        let body = &MONGO_STORE_SOURCE[start..];
        let check = body
            .find("ensure_candidate_index_plan_compatible(&new_connection.db)")
            .unwrap_or_else(|| panic!("{marker} must check the candidate plan version"));
        let publish = body.find(publish).expect(publish);
        assert!(check < publish, "{marker} must check before publishing");
    }
}

#[test]
fn plan_rejects_reusing_a_retired_index_name() {
    let mut plan = MongoIndexPlan {
        version: 2,
        indexes: vec![RequiredMongoIndex {
            collection: "proxies",
            model: IndexModel::builder()
                .keys(doc! { "legacy_field": 1 })
                .options(IndexOptions::builder().unique(true).build())
                .build(),
        }],
        retired: vec![RetiredMongoIndex {
            retired_in: 2,
            collection: "proxies",
            name: "legacy_field_1",
        }],
    };
    // The replacement keeps the old keys and therefore the old default name.
    assert_eq!(
        plan.upgrade_from(Some(1)).unwrap_err(),
        MongoIndexPlanError::RetiredNameReused {
            collection: "proxies",
            name: "legacy_field_1",
        }
    );
    // An explicit new name makes the replacement valid.
    plan.indexes[0].model = IndexModel::builder()
        .keys(doc! { "legacy_field": 1 })
        .options(
            IndexOptions::builder()
                .unique(true)
                .name("legacy_field_unique_v2".to_string())
                .build(),
        )
        .build();
    assert_eq!(
        planned_index_name(&plan.indexes[0].model),
        "legacy_field_unique_v2"
    );
    assert_eq!(plan.upgrade_from(Some(1)).unwrap().len(), 1);
    // The same name on another collection is unrelated.
    plan.indexes[0].collection = "upstreams";
    plan.indexes[0].model = IndexModel::builder()
        .keys(doc! { "legacy_field": 1 })
        .build();
    assert!(plan.upgrade_from(Some(1)).is_ok());
}

#[test]
fn in_progress_upgrades_are_refused_by_older_plans_and_resumed_by_their_own() {
    let plan = later_plan();
    let state = |version, in_progress| RecordedIndexPlanState {
        version,
        in_progress,
    };
    let error = plan
        .upgrade_from_state(&state(Some(3), Some(4)))
        .unwrap_err();
    assert_eq!(
        error,
        MongoIndexPlanError::InProgressVersionNewer {
            in_progress: 4,
            supported: 3
        }
    );
    assert!(error.to_string().contains("has not finished"));
    // The interrupted run's own version (or an older one) resumes from the
    // last applied version: retirements after it are still pending.
    let resumed = plan.upgrade_from_state(&state(Some(1), Some(3))).unwrap();
    assert_eq!(resumed.len(), 2);
    assert_eq!(
        plan.upgrade_from_state(&state(None, Some(2)))
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn recorded_plan_state_parsing_reads_the_in_progress_marker() {
    assert_eq!(
        recorded_plan_state_from_document(Some(
            &doc! { "version": 1_i64, "in_progress_version": 2_i64 }
        )),
        Ok(RecordedIndexPlanState {
            version: Some(1),
            in_progress: Some(2)
        })
    );
    // A first upgrade interrupted after its marker records no version yet.
    assert_eq!(
        recorded_plan_state_from_document(Some(&doc! { "in_progress_version": 1_i32 })),
        Ok(RecordedIndexPlanState {
            version: None,
            in_progress: Some(1)
        })
    );
    assert_eq!(
        recorded_plan_state_from_document(Some(
            &doc! { "version": 1_i64, "in_progress_version": "2" }
        )),
        Err(MongoIndexPlanError::InvalidRecordedVersion)
    );
}

#[test]
fn dry_run_lists_the_plan_version_and_destructive_steps() {
    let joined = dry_run_lines().join("\n");
    assert!(joined.contains(&format!(
        "index plan version applied and recorded: {MONGO_INDEX_PLAN_VERSION}"
    )));
    if RETIRED_MONGO_INDEXES.is_empty() {
        assert!(joined.contains("indexes dropped (retired by a later plan version): none"));
    }
    for retired in RETIRED_MONGO_INDEXES {
        assert!(joined.contains(&format!(
            "{}.{} (retired in plan version {})",
            retired.collection, retired.name, retired.retired_in
        )));
    }
}

/// A populated database with no `core_index_plan` record was initialized by a
/// 0.9.x release and is refused with the rebuild-and-restore instruction; a
/// database with a plan record, or with no Ferrum document, is never refused.
#[test]
fn pre_release_database_marker_is_exact() {
    use ferrum_edge::config::mongo_index_plan::{
        PRE_RELEASE_MARKER_COLLECTIONS, refuse_pre_release_database,
    };

    let unrecorded = RecordedIndexPlanState::default();
    assert!(refuse_pre_release_database(&unrecorded, None).is_ok());
    for &collection in PRE_RELEASE_MARKER_COLLECTIONS {
        let error = refuse_pre_release_database(&unrecorded, Some(collection))
            .expect_err("a populated unrecorded database is a 0.9.x database");
        assert_eq!(
            error,
            MongoIndexPlanError::PreReleaseDatabase { collection }
        );
        let rendered = error.to_string();
        assert!(rendered.contains("kind=pre_release_database"), "{rendered}");
        assert!(rendered.contains(collection), "{rendered}");
        assert!(rendered.contains("rebuild the database"), "{rendered}");
        assert!(rendered.contains("admin_backup_restore.md"), "{rendered}");
    }
    for recorded in [
        RecordedIndexPlanState {
            version: Some(MONGO_INDEX_PLAN_VERSION),
            in_progress: None,
        },
        RecordedIndexPlanState {
            version: None,
            in_progress: Some(MONGO_INDEX_PLAN_VERSION),
        },
    ] {
        assert!(refuse_pre_release_database(&recorded, Some("proxies")).is_ok());
    }
    for collection in ["proxies", "consumers", "namespaces", "config_changes"] {
        assert!(PRE_RELEASE_MARKER_COLLECTIONS.contains(&collection));
    }
}

/// `up`, `status` and reconnect all run the same refusal.
#[test]
fn pre_release_refusal_is_wired_into_up_status_and_reconnect() {
    assert!(
        MONGO_STORE_SOURCE
            .matches("ensure_not_pre_release_database(")
            .count()
            >= 4,
        "definition plus up, status and reconnect call sites"
    );
    // A concurrent 1.x initializer records its in-progress marker before it
    // writes any marker document, so a populated scan re-reads the plan record
    // and refuses only a database that is still unrecorded.
    let guard = MONGO_STORE_SOURCE
        .split("async fn ensure_not_pre_release_database(")
        .nth(1)
        .and_then(|tail| tail.split("\n    }\n").next())
        .expect("the refusal is inspectable");
    let scan = guard
        .find("PRE_RELEASE_MARKER_COLLECTIONS")
        .expect("the guard scans the marker collections");
    let reread = guard
        .find("let recorded_after_scan = read_recorded_index_plan_state(db).await?;")
        .expect("a populated scan re-reads the plan record");
    assert!(scan < reread, "the plan record is re-read after the scan");
    assert!(guard.contains("refuse_pre_release_database(&recorded_after_scan, populated)"));
}

/// The fresh-database initialization race: no plan record before the scan, a
/// recorded (or in-progress) plan after it. Refusal is decided on the state
/// read after the scan, so the losing replica is admitted.
#[test]
fn pre_release_refusal_uses_the_plan_state_read_after_the_scan() {
    use ferrum_edge::config::mongo_index_plan::refuse_pre_release_database;

    let before_scan = RecordedIndexPlanState::default();
    assert!(refuse_pre_release_database(&before_scan, Some("namespaces")).is_err());
    for after_scan in [
        RecordedIndexPlanState {
            version: None,
            in_progress: Some(MONGO_INDEX_PLAN_VERSION),
        },
        RecordedIndexPlanState {
            version: Some(MONGO_INDEX_PLAN_VERSION),
            in_progress: None,
        },
    ] {
        assert!(refuse_pre_release_database(&after_scan, Some("namespaces")).is_ok());
    }
}
