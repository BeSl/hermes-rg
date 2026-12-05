//! SQLite: профили, история, аудит, миграции (design.md D7).
//!
//! [`Store::open`] применяет миграции `refinery`. Перед миграцией существующей
//! базы создаётся резервная копия. Если миграция завершилась ошибкой, база
//! восстанавливается из копии, а хранилище открывается только для чтения на
//! прежних данных (spec `version-compatibility`, «Миграции локальных данных»).

#![forbid(unsafe_code)]

mod audit;
mod profiles;

pub use audit::{AuditEntry, AuditRecord, GENESIS_HASH, PARAM_FIELDS, record_hash};
pub use hrg_core::profile::ProfileUpdate;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use hrg_core::ErrorCode;
pub use refinery::Migration;
use refinery::Runner;
use rusqlite::backup::Progress;
use rusqlite::{Connection, MAIN_DB};

/// Таблица истории миграций `refinery`.
const HISTORY_TABLE: &str = "refinery_schema_history";

/// Текущее время в RFC 3339 (UTC, миллисекунды) для SQL.
pub(crate) const NOW: &str = "strftime('%Y-%m-%dT%H:%M:%fZ', 'now')";

/// Ожидание блокировки базы другим подключением.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Миграции схемы данных приложения в порядке версий.
///
/// # Errors
///
/// [`StoreError::Migration`], если имя встроенной миграции некорректно.
pub fn migrations() -> Result<Vec<Migration>, StoreError> {
    [
        ("V1__initial", include_str!("../migrations/V1__initial.sql")),
        (
            "V2__profiles",
            include_str!("../migrations/V2__profiles.sql"),
        ),
        ("V3__audit", include_str!("../migrations/V3__audit.sql")),
        (
            "V4__connect_on_launch",
            include_str!("../migrations/V4__connect_on_launch.sql"),
        ),
        (
            "V5__login_required",
            include_str!("../migrations/V5__login_required.sql"),
        ),
    ]
    .into_iter()
    .map(|(name, sql)| {
        Migration::unapplied(name, sql).map_err(|e| StoreError::Migration(e.to_string()))
    })
    .collect()
}

/// Ошибка хранилища.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Ошибка SQLite.
    #[error("ошибка базы данных: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Миграция новой базы не выполнена, прежних данных нет.
    #[error("миграция схемы данных не выполнена: {0}")]
    Migration(String),
    /// Хранилище открыто только для чтения после неудачной миграции.
    #[error("хранилище открыто только для чтения: {0}")]
    ReadOnly(String),
}

impl StoreError {
    /// Код ошибки для UI (design.md D14).
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        ErrorCode::StorageFailed
    }
}

/// Почему хранилище открыто только для чтения.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationFailure {
    /// Версия схемы до миграции.
    pub from_version: Option<i64>,
    /// Версия, до которой приложение пыталось мигрировать.
    pub target_version: i64,
    /// Резервная копия, из которой восстановлена база.
    pub backup: Option<PathBuf>,
    /// Описание ошибки.
    pub message: String,
}

/// Открытая база данных приложения.
#[derive(Debug)]
pub struct Store {
    conn: Connection,
    path: PathBuf,
    failure: Option<MigrationFailure>,
}

impl Store {
    /// Открывает базу и применяет миграции приложения.
    ///
    /// # Errors
    ///
    /// См. [`Store::open_with_migrations`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_with_migrations(path, &migrations()?)
    }

    /// Открывает базу и применяет переданные миграции.
    ///
    /// Если миграция существующей базы не удалась, возвращает `Ok` с хранилищем
    /// только для чтения: см. [`Store::migration_failure`]. То же — если схема
    /// базы новее поддерживаемой.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlite`], если базу не удалось открыть, сделать копию или
    /// восстановить; [`StoreError::Migration`], если не удалась миграция новой
    /// базы.
    pub fn open_with_migrations(
        path: impl AsRef<Path>,
        migrations: &[Migration],
    ) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        let target = migrations
            .iter()
            .map(|m| i64::from(m.version()))
            .max()
            .unwrap_or(0);
        let mut conn = connect(&path)?;
        let current = schema_version(&conn)?;

        if let Some(current) = current.filter(|&c| c > target) {
            let failure = MigrationFailure {
                from_version: Some(current),
                target_version: target,
                backup: None,
                message: format!("версия схемы данных {current} новее поддерживаемой {target}"),
            };
            return Self::read_only(conn, path, failure);
        }

        let pending = migrations
            .iter()
            .any(|m| current.is_none_or(|c| i64::from(m.version()) > c));
        if !pending {
            return Ok(Self::writable(conn, path));
        }

        let backup = match current {
            Some(version) => {
                let backup = backup_path(&path, version);
                conn.backup(MAIN_DB, &backup, None::<fn(Progress)>)?;
                Some(backup)
            }
            None => None,
        };

        let result = Runner::new(migrations)
            .set_grouped(false)
            .set_abort_divergent(true)
            .set_abort_missing(true)
            .run(&mut conn);
        let error = match result {
            Ok(_) => return Ok(Self::writable(conn, path)),
            Err(error) => error.to_string(),
        };
        let Some(backup) = backup else {
            return Err(StoreError::Migration(error));
        };

        drop(conn);
        let mut conn = connect(&path)?;
        conn.restore(MAIN_DB, &backup, None::<fn(Progress)>)?;
        let failure = MigrationFailure {
            from_version: current,
            target_version: target,
            backup: Some(backup),
            message: error,
        };
        Self::read_only(conn, path, failure)
    }

    fn writable(conn: Connection, path: PathBuf) -> Self {
        Self {
            conn,
            path,
            failure: None,
        }
    }

    fn read_only(
        conn: Connection,
        path: PathBuf,
        failure: MigrationFailure,
    ) -> Result<Self, StoreError> {
        conn.pragma_update(None, "query_only", true)?;
        Ok(Self {
            conn,
            path,
            failure: Some(failure),
        })
    }

    /// Путь к файлу базы.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Открыто ли хранилище только для чтения.
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.failure.is_some()
    }

    /// Причина режима только для чтения.
    #[must_use]
    pub const fn migration_failure(&self) -> Option<&MigrationFailure> {
        self.failure.as_ref()
    }

    /// Текущая версия схемы (`None` — миграции не применялись).
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlite`] при ошибке запроса.
    pub fn schema_version(&self) -> Result<Option<i64>, StoreError> {
        schema_version(&self.conn)
    }

    /// Подключение для чтения.
    #[must_use]
    pub const fn reader(&self) -> &Connection {
        &self.conn
    }

    /// Подключение для записи.
    ///
    /// # Errors
    ///
    /// [`StoreError::ReadOnly`], если миграция не удалась.
    pub fn writer(&mut self) -> Result<&mut Connection, StoreError> {
        match &self.failure {
            Some(failure) => Err(StoreError::ReadOnly(failure.message.clone())),
            None => Ok(&mut self.conn),
        }
    }
}

fn connect(path: &Path) -> Result<Connection, StoreError> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    conn.pragma_update(None, "foreign_keys", true)?;
    Ok(conn)
}

fn schema_version(conn: &Connection) -> Result<Option<i64>, StoreError> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [HISTORY_TABLE],
        |row| row.get(0),
    )?;
    if !exists {
        return Ok(None);
    }
    Ok(conn.query_row(
        &format!("SELECT MAX(version) FROM {HISTORY_TABLE}"),
        [],
        |row| row.get(0),
    )?)
}

/// `<файл>.v<версия>.bak` рядом с базой.
fn backup_path(path: &Path, version: i64) -> PathBuf {
    let mut name = OsString::from(path.as_os_str());
    name.push(format!(".v{version}.bak"));
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_path_appends_version() {
        assert_eq!(
            backup_path(Path::new("data/hermes-rg.db"), 3),
            PathBuf::from("data/hermes-rg.db.v3.bak")
        );
    }

    #[test]
    fn embedded_migrations_are_ordered() {
        let migrations = migrations().expect("миграции разбираются");
        let versions: Vec<i64> = migrations.iter().map(|m| i64::from(m.version())).collect();
        let mut sorted = versions.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(versions, sorted);
        assert_eq!(versions.first(), Some(&1));
    }
}
