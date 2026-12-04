//! Миграции, резервная копия и восстановление (spec `version-compatibility`).

use hrg_core::ErrorCode;
use hrg_store::{Migration, Store, StoreError};
use rusqlite::Connection;

/// Временный каталог в `target/`: тест не зависит от прав на системный `%TEMP%`.
fn tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("hrg-store-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("временный каталог")
}

fn migration(name: &str, sql: &str) -> Migration {
    Migration::unapplied(name, sql).expect("миграция разбирается")
}

fn v1() -> Migration {
    migration(
        "V1__settings",
        "CREATE TABLE settings (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL);",
    )
}

fn v2() -> Migration {
    migration(
        "V2__profiles",
        "CREATE TABLE profiles (id TEXT PRIMARY KEY NOT NULL);",
    )
}

fn v3_broken() -> Migration {
    migration(
        "V3__names",
        "ALTER TABLE no_such_table ADD COLUMN name TEXT;",
    )
}

fn v3_fixed() -> Migration {
    migration("V3__names", "ALTER TABLE profiles ADD COLUMN name TEXT;")
}

fn table_exists(conn: &Connection, table: &str) -> bool {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [table],
        |row| row.get(0),
    )
    .expect("запрос к sqlite_master")
}

fn setting(conn: &Connection, key: &str) -> Option<String> {
    conn.query_row("SELECT value FROM settings WHERE key = ?1", [key], |row| {
        row.get(0)
    })
    .ok()
}

/// База версии 1 с одной записью.
fn seeded(dir: &tempfile::TempDir) -> std::path::PathBuf {
    let path = dir.path().join("hermes-rg.db");
    let mut store = Store::open_with_migrations(&path, &[v1()]).expect("база создана");
    store
        .writer()
        .expect("запись разрешена")
        .execute(
            "INSERT INTO settings (key, value) VALUES ('theme', 'dark')",
            [],
        )
        .expect("запись");
    path
}

#[test]
fn app_migrations_create_writable_store() {
    let dir = tempdir();
    let path = dir.path().join("hermes-rg.db");
    let mut store = Store::open(&path).expect("база открыта");
    assert!(!store.is_read_only());
    let latest = hrg_store::migrations()
        .expect("миграции")
        .iter()
        .map(|m| i64::from(m.version()))
        .max();
    assert_eq!(store.schema_version().expect("версия"), latest);
    assert_eq!(latest, Some(4));
    store
        .writer()
        .expect("запись разрешена")
        .execute(
            "INSERT INTO settings (key, value) VALUES ('lang', 'ru')",
            [],
        )
        .expect("запись");
    drop(store);

    let store = Store::open(&path).expect("база открыта повторно");
    assert_eq!(setting(store.reader(), "lang").as_deref(), Some("ru"));
    let backups = std::fs::read_dir(dir.path())
        .expect("каталог")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".bak"))
        .count();
    assert_eq!(backups, 0, "без новых миграций копия не нужна");
}

#[test]
fn backup_is_created_before_migration() {
    let dir = tempdir();
    let path = seeded(&dir);

    let store = Store::open_with_migrations(&path, &[v1(), v2()]).expect("миграция");
    assert!(!store.is_read_only());
    assert_eq!(store.schema_version().expect("версия"), Some(2));
    assert!(table_exists(store.reader(), "profiles"));

    let backup = dir.path().join("hermes-rg.db.v1.bak");
    let copy = Connection::open(&backup).expect("копия открывается");
    assert_eq!(setting(&copy, "theme").as_deref(), Some("dark"));
    assert!(
        !table_exists(&copy, "profiles"),
        "копия сделана до миграции"
    );
}

#[test]
fn failed_migration_restores_backup_and_opens_read_only() {
    let dir = tempdir();
    let path = seeded(&dir);

    let mut store = Store::open_with_migrations(&path, &[v1(), v2(), v3_broken()])
        .expect("после ошибки хранилище открыто на прежних данных");

    assert!(store.is_read_only());
    let failure = store.migration_failure().expect("причина ошибки").clone();
    assert_eq!(failure.from_version, Some(1));
    assert_eq!(failure.target_version, 3);
    assert!(
        failure.message.contains("no_such_table"),
        "{}",
        failure.message
    );
    let backup = failure.backup.expect("копия");
    assert_eq!(backup, dir.path().join("hermes-rg.db.v1.bak"));
    assert!(backup.exists(), "копия не удаляется");

    // Успешная V2 тоже откатилась: база восстановлена из копии.
    assert_eq!(store.schema_version().expect("версия"), Some(1));
    assert!(!table_exists(store.reader(), "profiles"));
    assert_eq!(setting(store.reader(), "theme").as_deref(), Some("dark"));

    let error = store.writer().expect_err("запись запрещена");
    assert!(matches!(error, StoreError::ReadOnly(_)));
    assert_eq!(error.code(), ErrorCode::StorageFailed);
    let raw = store
        .reader()
        .execute("INSERT INTO settings (key, value) VALUES ('x', 'y')", []);
    assert!(raw.is_err(), "подключение тоже только для чтения");
    drop(store);

    // Исправленная миграция в следующей версии приложения проходит.
    let store = Store::open_with_migrations(&path, &[v1(), v2(), v3_fixed()])
        .expect("исправленная миграция");
    assert!(!store.is_read_only());
    assert_eq!(store.schema_version().expect("версия"), Some(3));
    assert_eq!(setting(store.reader(), "theme").as_deref(), Some("dark"));
}

#[test]
fn failed_migration_of_new_database_is_an_error() {
    let dir = tempdir();
    let path = dir.path().join("hermes-rg.db");
    let error = Store::open_with_migrations(&path, &[v1(), v3_broken()])
        .expect_err("без прежних данных открывать нечего");
    assert!(matches!(error, StoreError::Migration(_)), "{error}");
    assert_eq!(error.code(), ErrorCode::StorageFailed);
}

#[test]
fn newer_schema_opens_read_only() {
    let dir = tempdir();
    let path = seeded(&dir);
    drop(Store::open_with_migrations(&path, &[v1(), v2()]).expect("версия 2"));

    let store = Store::open_with_migrations(&path, &[v1()]).expect("база открыта");
    assert!(
        store.is_read_only(),
        "старое приложение не пишет в новую схему"
    );
    let failure = store.migration_failure().expect("причина");
    assert_eq!(failure.from_version, Some(2));
    assert_eq!(failure.target_version, 1);
    assert_eq!(setting(store.reader(), "theme").as_deref(), Some("dark"));
}
