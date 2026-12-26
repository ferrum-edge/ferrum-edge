//! Forward-only core schema migrations on every supported SQL backend.
//!
//! From 1.0.0 onward the `V001` baseline is frozen and schema changes ship as
//! `V002`+ forward migrations. These tests apply the shipped `V002` to a
//! database at `V001`, then register a test-only `V003`, the next version,
//! through the `test-support` seam and drive it through the production
//! `MigrationRunner` and the exact `migrate status` / `migrate up` report
//! code, against SQLite (in memory), PostgreSQL 17, and MySQL 8.4 containers:
//!
//! - a database at `V001` records the committed golden `V001` identity;
//! - the shipped `V002` upgrades a `V001` database that holds change rows, and
//!   re-runs over an index that exists or, on MySQL, has a wrong definition;
//! - `status` reports `V003` pending, `up` applies it, `status` then reports it
//!   applied, and a second `up` is a no-op;
//! - a `V003` whose tracking row is lost re-runs idempotently, and on MySQL
//!   its drop-then-create rebuilds a same-name index with a wrong definition;
//! - a plain `CREATE INDEX` whose name is taken fails and is not recorded;
//! - an edited `V003` (checksum drift on an applied migration) is fatal;
//! - a binary that does not know `V003` (a downgrade) refuses the database;
//! - drift on the frozen `V001` row remains fatal.
//!
//! The module name contains `mysql` so the Service Integration job's
//! exhaustive filter list (whose `mysql` entry matches test paths by
//! substring) runs all three backends.

use std::time::Duration;

use ferrum_edge::_test_support::{
    migration_runner_with_test_migrations_for_test, sql_migrate_status_report_for_test,
    sql_migrate_up_report_for_test,
};
use ferrum_edge::config::migrations::v001_initial_schema::V001_BASELINE_CHECKSUM;
use ferrum_edge::config::migrations::v002_config_changes_type_index::V002_CONFIG_CHANGES_TYPE_INDEX;
use ferrum_edge::config::migrations::{
    MigrationHistoryIntegrityError, MigrationHistoryIntegrityReason, MigrationRunner, SqlMigration,
};
use sqlx::Row;
use testcontainers::core::IntoContainerPort;
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, GenericImage, ImageExt};

use super::common::containers::{BoxError, fail_in_ci_else_skip, start_within_deadline};
use super::common::host_ports::{allocate_host_port, retry_on_host_port_collision};

/// The test-only forward migration. Re-runnable on every dialect.
const TEST_V003: SqlMigration = SqlMigration {
    version: 3,
    name: "test_forward_v003",
    postgres: &[
        "CREATE TABLE IF NOT EXISTS ferrum_test_forward_v003 (id TEXT PRIMARY KEY, note TEXT NOT NULL)",
        "CREATE INDEX IF NOT EXISTS idx_ferrum_test_forward_v003_note ON ferrum_test_forward_v003 (note)",
    ],
    mysql: &[
        "CREATE TABLE IF NOT EXISTS ferrum_test_forward_v003 (id VARCHAR(64) NOT NULL PRIMARY KEY, note VARCHAR(255) NOT NULL)",
        // MySQL has no `CREATE INDEX IF NOT EXISTS`: drop-then-create so a
        // retry always rebuilds the intended definition.
        "DROP INDEX idx_ferrum_test_forward_v003_note ON ferrum_test_forward_v003",
        "CREATE INDEX idx_ferrum_test_forward_v003_note ON ferrum_test_forward_v003 (note)",
    ],
    sqlite: &[
        "CREATE TABLE IF NOT EXISTS ferrum_test_forward_v003 (id TEXT PRIMARY KEY, note TEXT NOT NULL)",
        "CREATE INDEX IF NOT EXISTS idx_ferrum_test_forward_v003_note ON ferrum_test_forward_v003 (note)",
    ],
};

/// The same version with edited SQL: what an in-place edit of a shipped
/// migration looks like to a database that already applied the original.
const TEST_V003_EDITED: SqlMigration = SqlMigration {
    postgres: &[
        "CREATE TABLE IF NOT EXISTS ferrum_test_forward_v003 (id TEXT PRIMARY KEY, note TEXT)",
    ],
    mysql: &[
        "CREATE TABLE IF NOT EXISTS ferrum_test_forward_v003 (id VARCHAR(64) NOT NULL PRIMARY KEY, note VARCHAR(255))",
    ],
    sqlite: &[
        "CREATE TABLE IF NOT EXISTS ferrum_test_forward_v003 (id TEXT PRIMARY KEY, note TEXT)",
    ],
    ..TEST_V003
};

/// A later migration whose plain `CREATE INDEX` collides with V003's index
/// name. It must fail on every dialect and never be recorded: a taken name
/// does not prove the existing index has the intended definition.
const TEST_V004_COLLIDING: SqlMigration = SqlMigration {
    version: 4,
    name: "test_colliding_v004",
    postgres: &["CREATE INDEX idx_ferrum_test_forward_v003_note ON ferrum_test_forward_v003 (id)"],
    mysql: &["CREATE INDEX idx_ferrum_test_forward_v003_note ON ferrum_test_forward_v003 (id)"],
    sqlite: &["CREATE INDEX idx_ferrum_test_forward_v003_note ON ferrum_test_forward_v003 (id)"],
};

/// MySQL definition of V003's index: `(column, non_unique)` in key order.
async fn mysql_v003_index_definition(pool: &sqlx::AnyPool) -> Vec<(String, i64)> {
    sqlx::query(
        "SELECT COLUMN_NAME, CAST(NON_UNIQUE AS SIGNED) \
         FROM information_schema.statistics \
         WHERE table_schema = DATABASE() AND table_name = 'ferrum_test_forward_v003' \
           AND index_name = 'idx_ferrum_test_forward_v003_note' \
         ORDER BY SEQ_IN_INDEX",
    )
    .fetch_all(pool)
    .await
    .expect("inspect V003 index definition")
    .into_iter()
    .map(|row| {
        (
            row.try_get(0).expect("index column name"),
            row.try_get(1).expect("index uniqueness"),
        )
    })
    .collect()
}

fn integrity_reason(error: &anyhow::Error) -> MigrationHistoryIntegrityReason {
    error
        .downcast_ref::<MigrationHistoryIntegrityError>()
        .unwrap_or_else(|| panic!("expected a migration-history integrity error, got: {error:#}"))
        .reason
        .clone()
}

async fn tracked_checksum(pool: &sqlx::AnyPool, version: i32) -> Option<String> {
    let sql = match version {
        1 => "SELECT checksum FROM _ferrum_migrations WHERE version = 1",
        2 => "SELECT checksum FROM _ferrum_migrations WHERE version = 2",
        _ => "SELECT checksum FROM _ferrum_migrations WHERE version = 3",
    };
    sqlx::query(sql)
        .fetch_optional(pool)
        .await
        .expect("read tracking row")
        .map(|row| row.try_get::<String, _>("checksum").expect("checksum text"))
}

async fn forward_table_ids(pool: &sqlx::AnyPool) -> Vec<String> {
    sqlx::query("SELECT id FROM ferrum_test_forward_v003 ORDER BY id")
        .fetch_all(pool)
        .await
        .expect("V003 table must exist")
        .iter()
        .map(|row| row.try_get::<String, _>("id").expect("id text"))
        .collect()
}

/// The columns of the shipped `V002` index, in key order.
async fn shipped_v002_index_columns(pool: &sqlx::AnyPool, db_type: &str) -> Vec<String> {
    let sql = match db_type {
        "mysql" => {
            "SELECT COLUMN_NAME FROM information_schema.statistics \
             WHERE table_schema = DATABASE() AND table_name = 'config_changes' \
               AND index_name = 'idx_config_changes_ns_type_sequence' \
             ORDER BY SEQ_IN_INDEX"
        }
        "postgres" => {
            "SELECT CAST(a.attname AS TEXT) FROM pg_index i \
             JOIN pg_attribute a ON a.attrelid = i.indexrelid \
             WHERE i.indexrelid = to_regclass('idx_config_changes_ns_type_sequence') \
             ORDER BY a.attnum"
        }
        _ => {
            "SELECT name FROM pragma_index_info('idx_config_changes_ns_type_sequence') \
             ORDER BY seqno"
        }
    };
    sqlx::query(sql)
        .fetch_all(pool)
        .await
        .expect("inspect the shipped V002 index")
        .into_iter()
        .map(|row| row.try_get(0).expect("index column name"))
        .collect()
}

/// The shipped `V002` on a database the previous release left at `V001`.
async fn exercise_shipped_v002(pool: &sqlx::AnyPool, db_type: &str, shipped: &MigrationRunner) {
    let intended = ["namespace", "resource_type", "sequence"];
    assert_eq!(
        tracked_checksum(pool, 2).await,
        Some(V002_CONFIG_CHANGES_TYPE_INDEX.checksum())
    );
    assert_eq!(shipped_v002_index_columns(pool, db_type).await, intended);

    let drop_index = if db_type == "mysql" {
        "DROP INDEX idx_config_changes_ns_type_sequence ON config_changes"
    } else {
        "DROP INDEX idx_config_changes_ns_type_sequence"
    };
    for sql in [
        drop_index,
        "DELETE FROM _ferrum_migrations WHERE version = 2",
        "INSERT INTO config_changes \
         (namespace, resource_type, resource_id, operation, created_at) \
         VALUES ('ferrum', 'proxy', 'p-1', 'upsert', '2026-01-01T00:00:00Z')",
    ] {
        sqlx::query(sql)
            .execute(pool)
            .await
            .expect("return the database to V001");
    }
    assert!(shipped_v002_index_columns(pool, db_type).await.is_empty());
    let applied = shipped.run_pending().await.expect("V002 upgrades V001");
    assert_eq!(applied.len(), 1, "{db_type}");
    assert_eq!(applied[0].version, 2, "{db_type}");
    assert_eq!(shipped_v002_index_columns(pool, db_type).await, intended);

    // The tracking row was lost after the index was built.
    if db_type == "mysql" {
        for sql in [
            drop_index,
            "CREATE INDEX idx_config_changes_ns_type_sequence ON config_changes (resource_id)",
        ] {
            sqlx::query(sql)
                .execute(pool)
                .await
                .expect("plant a wrong same-name index");
        }
    }
    sqlx::query("DELETE FROM _ferrum_migrations WHERE version = 2")
        .execute(pool)
        .await
        .expect("drop V002 tracking row");
    shipped.run_pending().await.expect("V002 re-runs");
    assert_eq!(shipped_v002_index_columns(pool, db_type).await, intended);
}

/// The complete forward-path contract for one backend. `pool` must point at an
/// empty database.
async fn exercise_forward_path(pool: &sqlx::AnyPool, db_type: &str) {
    // This release: only the shipped declarations.
    let shipped = MigrationRunner::new(pool.clone(), db_type.to_string());
    let applied = shipped
        .run_pending()
        .await
        .expect("shipped migrations apply");
    assert_eq!(
        applied.len(),
        2,
        "{db_type}: a fresh database applies V001 and V002"
    );
    assert_eq!(
        tracked_checksum(pool, 1).await.as_deref(),
        Some(V001_BASELINE_CHECKSUM),
        "{db_type}: V001 must record the committed golden identity"
    );

    exercise_shipped_v002(pool, db_type, &shipped).await;

    // A later binary that adds V003.
    let forward =
        migration_runner_with_test_migrations_for_test(pool.clone(), db_type, vec![TEST_V003]);
    let status = sql_migrate_status_report_for_test(&forward, &[])
        .await
        .expect("status before V003");
    assert!(
        status.contains("  V1: initial_schema (applied: ")
            && status.contains(&format!("checksum: {V001_BASELINE_CHECKSUM})")),
        "{db_type}: status must list V001 as applied:\n{status}"
    );
    assert!(
        status.contains("Pending migrations:\n  V3: test_forward_v003"),
        "{db_type}: status must report V003 pending:\n{status}"
    );

    let up = sql_migrate_up_report_for_test(&forward, &[])
        .await
        .expect("up applies V003");
    assert!(
        up.starts_with("Applied 1 migration(s):\n  V3: test_forward_v003 ("),
        "{db_type}: up must apply exactly V003:\n{up}"
    );
    assert_eq!(
        tracked_checksum(pool, 3).await,
        Some(TEST_V003.checksum()),
        "{db_type}: V003 records its canonical checksum"
    );
    sqlx::query("INSERT INTO ferrum_test_forward_v003 (id, note) VALUES ('row-1', 'forward')")
        .execute(pool)
        .await
        .expect("V003 schema is usable");

    let status = sql_migrate_status_report_for_test(&forward, &[])
        .await
        .expect("status after V003");
    assert!(
        status.contains("  V3: test_forward_v003 (applied: ")
            && status.contains("Pending migrations: (none — schema is up to date)"),
        "{db_type}: status must report V003 applied and nothing pending:\n{status}"
    );
    let up_again = sql_migrate_up_report_for_test(&forward, &[])
        .await
        .expect("second up");
    assert_eq!(
        up_again, "Database schema is up to date. No migrations applied.",
        "{db_type}: a second up is a no-op"
    );

    // A lost tracking row (crash between DDL and the insert) re-runs V003.
    sqlx::query("DELETE FROM _ferrum_migrations WHERE version = 3")
        .execute(pool)
        .await
        .expect("drop V003 tracking row");
    let rerun = forward
        .run_pending()
        .await
        .expect("V003 re-runs idempotently");
    assert_eq!(rerun.len(), 1, "{db_type}: V003 re-applied once");
    assert_eq!(
        forward_table_ids(pool).await,
        vec!["row-1".to_string()],
        "{db_type}: the re-run must not touch existing data"
    );

    if db_type == "mysql" {
        // A same-name index with a different definition (left by anything
        // other than V003) is rebuilt by the re-run, never accepted as-is.
        let intended = vec![("note".to_string(), 1_i64)];
        assert_eq!(mysql_v003_index_definition(pool).await, intended);
        sqlx::query("DROP INDEX idx_ferrum_test_forward_v003_note ON ferrum_test_forward_v003")
            .execute(pool)
            .await
            .expect("drop V003 index");
        sqlx::query(
            "CREATE UNIQUE INDEX idx_ferrum_test_forward_v003_note ON ferrum_test_forward_v003 (id)",
        )
        .execute(pool)
        .await
        .expect("plant a wrong same-name index");
        sqlx::query("DELETE FROM _ferrum_migrations WHERE version = 3")
            .execute(pool)
            .await
            .expect("drop V003 tracking row again");
        forward
            .run_pending()
            .await
            .expect("V003 re-runs over a wrong same-name index");
        assert_eq!(
            mysql_v003_index_definition(pool).await,
            intended,
            "mysql: the re-run must rebuild the intended index definition"
        );
    }

    // A plain CREATE INDEX whose name is taken fails and is not recorded.
    let colliding = migration_runner_with_test_migrations_for_test(
        pool.clone(),
        db_type,
        vec![TEST_V003, TEST_V004_COLLIDING],
    );
    colliding
        .run_pending()
        .await
        .expect_err("a colliding CREATE INDEX must fail");
    let v4_rows: Vec<sqlx::any::AnyRow> =
        sqlx::query("SELECT version FROM _ferrum_migrations WHERE version = 4")
            .fetch_all(pool)
            .await
            .expect("read V4 tracking row");
    assert!(
        v4_rows.is_empty(),
        "{db_type}: a failed V004 is never recorded"
    );

    // Editing an applied migration is checksum drift: fatal for status and up.
    let edited = migration_runner_with_test_migrations_for_test(
        pool.clone(),
        db_type,
        vec![TEST_V003_EDITED],
    );
    for error in [
        sql_migrate_status_report_for_test(&edited, &[])
            .await
            .expect_err("edited V003 must fail status"),
        sql_migrate_up_report_for_test(&edited, &[])
            .await
            .expect_err("edited V003 must fail up"),
    ] {
        match integrity_reason(&error) {
            MigrationHistoryIntegrityReason::ChecksumMismatch {
                version,
                stored_checksum,
                expected_checksum,
            } => {
                assert_eq!(version, 3);
                assert_eq!(stored_checksum, TEST_V003.checksum());
                assert_eq!(expected_checksum, TEST_V003_EDITED.checksum());
            }
            other => panic!("{db_type}: expected V003 checksum drift, got {other:?}"),
        }
    }

    // An older binary that does not know V003 (binary downgrade) is refused by
    // status, explicit up, and the startup path, with a clear diagnostic.
    for error in [
        shipped.status().await.expect_err("downgrade status"),
        shipped.run_pending().await.expect_err("downgrade up"),
        shipped
            .run_pending_with_plugin_history(&[])
            .await
            .expect_err("downgrade startup"),
    ] {
        assert_eq!(
            integrity_reason(&error),
            MigrationHistoryIntegrityReason::UnknownAppliedVersion { version: 3 },
            "{db_type}: an unknown future migration must be refused"
        );
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("kind=unknown_applied_version")
                && rendered.contains("namespace=core")
                && rendered.contains("version=3"),
            "{db_type}: downgrade refusal must name the unknown version: {rendered}"
        );
    }
    assert_eq!(
        tracked_checksum(pool, 3).await,
        Some(TEST_V003.checksum()),
        "{db_type}: refusals never rewrite history"
    );

    // Drift on the frozen baseline row stays fatal for the forward binary too.
    sqlx::query("UPDATE _ferrum_migrations SET checksum = 'sha256:tampered' WHERE version = 1")
        .execute(pool)
        .await
        .expect("tamper V001 row");
    let error = sql_migrate_status_report_for_test(&forward, &[])
        .await
        .expect_err("V001 drift must fail");
    match integrity_reason(&error) {
        MigrationHistoryIntegrityReason::ChecksumMismatch {
            version,
            expected_checksum,
            ..
        } => {
            assert_eq!(version, 1);
            assert_eq!(expected_checksum, V001_BASELINE_CHECKSUM);
        }
        other => panic!("{db_type}: expected V001 checksum drift, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_schema_forward_migration_contract() {
    sqlx::any::install_default_drivers();
    // One connection: every in-memory SQLite connection is its own database.
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .expect("sqlite pool");
    exercise_forward_path(&pool, "sqlite").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn mysql_schema_forward_migration_contract() {
    let fixture = match super::mysql::start_mysql().await {
        Ok(fixture) => fixture,
        Err(error) => {
            fail_in_ci_else_skip(
                "mysql_schema_forward_migration_contract",
                "MySQL 8.4",
                &error,
            );
            return;
        }
    };
    exercise_forward_path(&fixture.pool, "mysql").await;
}

struct PostgresFixture {
    _container: ContainerAsync<GenericImage>,
    pool: sqlx::AnyPool,
}

async fn start_postgres() -> Result<PostgresFixture, BoxError> {
    const PASSWORD: &str = "ferrum-postgres-test-password";
    let (container, port) = retry_on_host_port_collision(|| async {
        let host_port = allocate_host_port()?;
        let container = start_within_deadline("PostgreSQL", || {
            GenericImage::new("postgres", "17")
                .with_exposed_port(5432.tcp())
                .with_mapped_port(host_port, 5432.tcp())
                .with_env_var("POSTGRES_USER", "ferrum")
                .with_env_var("POSTGRES_PASSWORD", PASSWORD)
                .with_env_var("POSTGRES_DB", "ferrum")
                .start()
        })
        .await?;
        Ok((container, host_port))
    })
    .await?;
    let url = format!("postgres://ferrum:{PASSWORD}@127.0.0.1:{port}/ferrum");

    sqlx::any::install_default_drivers();
    // Prove the published mapping from the host before any assertion. The
    // image's init server restarts once, so require a working query.
    let started = tokio::time::Instant::now();
    let mut last_error = String::new();
    for _ in 0..120 {
        match sqlx::any::AnyPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_secs(2))
            .connect(&url)
            .await
        {
            Ok(pool) => match sqlx::query("SELECT 1").fetch_one(&pool).await {
                Ok(_) => {
                    return Ok(PostgresFixture {
                        _container: container,
                        pool,
                    });
                }
                Err(error) => last_error = error.to_string(),
            },
            Err(error) => last_error = error.to_string(),
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err(format!(
        "PostgreSQL connect readiness not reached (elapsed {:.1}s): {last_error}",
        started.elapsed().as_secs_f64()
    )
    .into())
}

#[tokio::test(flavor = "multi_thread")]
async fn postgres_schema_forward_migration_contract() {
    let fixture = match start_postgres().await {
        Ok(fixture) => fixture,
        Err(error) => {
            fail_in_ci_else_skip(
                "postgres_schema_forward_migration_contract",
                "PostgreSQL 17",
                &error,
            );
            return;
        }
    };
    exercise_forward_path(&fixture.pool, "postgres").await;
}
