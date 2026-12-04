//! Журнал аудита: дописывание записей с hash chain (spec `audit-log`, design.md D7).
//!
//! Здесь — запись событий (задача 4.2). Проверка целостности, ротация и экран
//! аудита — задачи 7.1–7.3.

use std::fmt::Write as _;

use hrg_core::audit::{AuditOutcome, INITIATOR_USER};
use hrg_redact::{BASE_FIELDS, Redactor};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{NOW, Store, StoreError};

/// `prev_hash` первой записи журнала.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Параметры записей, которые сохраняются как есть (после шаблонов секретов);
/// остальные поля заменяются на `[REDACTED]`.
pub const PARAM_FIELDS: &[&str] = &["name", "url", "authMethod", "connectionChanged"];

const COLUMNS: &str = "seq, ts, action, initiator, profile_id, request_id, capability, params, \
                       outcome, prev_hash, hash";

/// Событие для записи в журнал.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEntry {
    /// Тип действия (`hrg_core::audit::action`).
    pub action: String,
    /// `user` или ID плагина.
    pub initiator: String,
    /// Профиль шлюза.
    pub profile_id: Option<String>,
    /// Request ID / correlation ID.
    pub request_id: Option<String>,
    /// Capability плагина.
    pub capability: Option<String>,
    /// Параметры; обезличиваются при записи.
    pub params: Value,
    /// Итог.
    pub outcome: AuditOutcome,
}

impl AuditEntry {
    /// Действие оператора.
    #[must_use]
    pub fn user(
        action: &str,
        profile_id: Option<&str>,
        outcome: AuditOutcome,
        params: Value,
    ) -> Self {
        Self {
            action: action.to_owned(),
            initiator: INITIATOR_USER.to_owned(),
            profile_id: profile_id.map(str::to_owned),
            request_id: None,
            capability: None,
            params,
            outcome,
        }
    }
}

/// Запись журнала.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// Номер записи.
    pub seq: i64,
    /// Время (RFC 3339, UTC).
    pub ts: String,
    /// Тип действия.
    pub action: String,
    /// `user` или ID плагина.
    pub initiator: String,
    /// Профиль шлюза.
    pub profile_id: Option<String>,
    /// Request ID / correlation ID.
    pub request_id: Option<String>,
    /// Capability плагина.
    pub capability: Option<String>,
    /// Обезличенные параметры (JSON-текст).
    pub params: String,
    /// Итог.
    pub outcome: AuditOutcome,
    /// Хеш предыдущей записи.
    pub prev_hash: String,
    /// Хеш записи.
    pub hash: String,
}

/// Поля записи, которые входят в хеш, в фиксированном порядке.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Canonical<'a> {
    seq: i64,
    ts: &'a str,
    action: &'a str,
    initiator: &'a str,
    profile_id: Option<&'a str>,
    request_id: Option<&'a str>,
    capability: Option<&'a str>,
    params: &'a str,
    outcome: &'a str,
}

/// `SHA-256(prev_hash ‖ canonical_json(record))` в hex.
#[must_use]
pub fn record_hash(record: &AuditRecord) -> String {
    let canonical = Canonical {
        seq: record.seq,
        ts: &record.ts,
        action: &record.action,
        initiator: &record.initiator,
        profile_id: record.profile_id.as_deref(),
        request_id: record.request_id.as_deref(),
        capability: record.capability.as_deref(),
        params: &record.params,
        outcome: record.outcome.as_str(),
    };
    // Сериализация структуры из строк и чисел не завершается ошибкой.
    let json = serde_json::to_string(&canonical).unwrap_or_default();
    let digest = Sha256::new()
        .chain_update(record.prev_hash.as_bytes())
        .chain_update(json.as_bytes())
        .finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest.iter() {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn redacted_params(params: &Value) -> rusqlite::Result<String> {
    let mut params = params.clone();
    Redactor::new(BASE_FIELDS.iter().chain(PARAM_FIELDS).copied()).redact_json(&mut params);
    serde_json::to_string(&params).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
}

/// Дописывает запись в рамках транзакции вызывающего кода.
pub(crate) fn append(conn: &Connection, entry: &AuditEntry) -> rusqlite::Result<AuditRecord> {
    let last: Option<(i64, String)> = conn
        .query_row(
            "SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let (seq, prev_hash) = last.map_or_else(
        || (1, GENESIS_HASH.to_owned()),
        |(seq, hash)| (seq + 1, hash),
    );
    let ts: String = conn.query_row(&format!("SELECT {NOW}"), [], |row| row.get(0))?;
    let mut record = AuditRecord {
        seq,
        ts,
        action: entry.action.clone(),
        initiator: entry.initiator.clone(),
        profile_id: entry.profile_id.clone(),
        request_id: entry.request_id.clone(),
        capability: entry.capability.clone(),
        params: redacted_params(&entry.params)?,
        outcome: entry.outcome,
        prev_hash,
        hash: String::new(),
    };
    record.hash = record_hash(&record);
    conn.execute(
        &format!(
            "INSERT INTO audit_log ({COLUMNS}) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"
        ),
        params![
            record.seq,
            record.ts,
            record.action,
            record.initiator,
            record.profile_id,
            record.request_id,
            record.capability,
            record.params,
            record.outcome.as_str(),
            record.prev_hash,
            record.hash,
        ],
    )?;
    Ok(record)
}

fn read_record(row: &Row<'_>) -> rusqlite::Result<AuditRecord> {
    let outcome: String = row.get(8)?;
    let outcome = AuditOutcome::parse(&outcome).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            8,
            rusqlite::types::Type::Text,
            format!("неизвестный итог {outcome:?}").into(),
        )
    })?;
    Ok(AuditRecord {
        seq: row.get(0)?,
        ts: row.get(1)?,
        action: row.get(2)?,
        initiator: row.get(3)?,
        profile_id: row.get(4)?,
        request_id: row.get(5)?,
        capability: row.get(6)?,
        params: row.get(7)?,
        outcome,
        prev_hash: row.get(9)?,
        hash: row.get(10)?,
    })
}

impl Store {
    /// Дописывает запись в журнал аудита.
    ///
    /// # Errors
    ///
    /// [`StoreError`] при ошибке базы или в режиме только для чтения.
    pub fn append_audit(&mut self, entry: &AuditEntry) -> Result<AuditRecord, StoreError> {
        let tx = self.writer()?.transaction()?;
        let record = append(&tx, entry)?;
        tx.commit()?;
        Ok(record)
    }

    /// Все записи журнала по порядку.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlite`] при ошибке базы.
    pub fn audit_records(&self) -> Result<Vec<AuditRecord>, StoreError> {
        let mut stmt = self
            .reader()
            .prepare(&format!("SELECT {COLUMNS} FROM audit_log ORDER BY seq"))?;
        let records = stmt
            .query_map([], read_record)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(records)
    }
}
