use super::SqlMigration;

/// V2: index `config_changes` by resource type within a namespace.
///
/// The admin list revision is the newest retained change of the collection's
/// resource types. The baseline's `(namespace, sequence)` index finds it only
/// by walking back over every newer change of other types; with this index it
/// is one seek per type (see `config_collection_revision_from_pool`).
///
/// PostgreSQL gets a plain `CREATE INDEX`, which holds back writes to
/// `config_changes` while it builds. Compaction keeps that table near 100,000
/// rows per namespace, so the pause is short. `CONCURRENTLY` would wait for
/// every older transaction, and a build that fails leaves an invalid index
/// under this name, which `IF NOT EXISTS` would then accept.
pub const V002_CONFIG_CHANGES_TYPE_INDEX: SqlMigration = SqlMigration {
    version: 2,
    name: "config_changes_type_index",
    postgres: &[
        "CREATE INDEX IF NOT EXISTS idx_config_changes_ns_type_sequence ON config_changes (namespace, resource_type, sequence)",
    ],
    mysql: &[
        "DROP INDEX idx_config_changes_ns_type_sequence ON config_changes",
        "CREATE INDEX idx_config_changes_ns_type_sequence ON config_changes (namespace, resource_type, sequence)",
    ],
    sqlite: &[
        "CREATE INDEX IF NOT EXISTS idx_config_changes_ns_type_sequence ON config_changes (namespace, resource_type, sequence)",
    ],
};
