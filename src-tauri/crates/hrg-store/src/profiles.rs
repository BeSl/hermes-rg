//! Профили шлюзов и выбор активного профиля (spec `gateway-profiles`).

use hrg_core::audit::{AuditOutcome, action};
use hrg_core::hermes::{self, ImportResult};
use hrg_core::profile::{AuthMethod, Profile, ProfileDraft, ProfileError, ProfileUpdate};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::audit::{AuditEntry, append};
use crate::{NOW, Store, StoreError};

/// Ключ настройки с ID активного профиля.
const ACTIVE_PROFILE_KEY: &str = "active_profile_id";

const COLUMNS: &str = "id, name, url, auth_method, tags, note, created_at, updated_at, connect_on_launch, login_required";

impl From<StoreError> for ProfileError {
    fn from(error: StoreError) -> Self {
        Self::storage(error.to_string())
    }
}

fn db_error(error: rusqlite::Error) -> ProfileError {
    // Единственное ограничение UNIQUE в таблице — `name_key`.
    if let rusqlite::Error::SqliteFailure(failure, _) = &error
        && failure.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
    {
        return ProfileError::duplicate_name();
    }
    ProfileError::storage(error.to_string())
}

fn conversion(column: usize, message: String) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(column, rusqlite::types::Type::Text, message.into())
}

fn read_profile(row: &Row<'_>) -> rusqlite::Result<Profile> {
    let auth: String = row.get(3)?;
    let auth_method = AuthMethod::parse(&auth)
        .ok_or_else(|| conversion(3, format!("неизвестный метод входа {auth:?}")))?;
    let tags: String = row.get(4)?;
    let tags = serde_json::from_str(&tags).map_err(|e| conversion(4, e.to_string()))?;
    Ok(Profile {
        id: row.get(0)?,
        name: row.get(1)?,
        url: row.get(2)?,
        auth_method,
        tags,
        note: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
        connect_on_launch: row.get(8)?,
        login_required: row.get(9)?,
    })
}

fn select_profile(conn: &Connection, id: &str) -> Result<Option<Profile>, ProfileError> {
    conn.query_row(
        &format!("SELECT {COLUMNS} FROM profiles WHERE id = ?1"),
        [id],
        read_profile,
    )
    .optional()
    .map_err(db_error)
}

/// Параметры записи аудита о профиле: без тегов и заметки.
fn audit_params(profile: &Profile) -> Value {
    json!({
        "name": profile.name,
        "url": profile.url,
        "authMethod": profile.auth_method.as_str(),
        "connectOnLaunch": profile.connect_on_launch,
    })
}

fn audit(
    conn: &Connection,
    act: &str,
    profile: &Profile,
    params: Value,
) -> Result<(), ProfileError> {
    append(
        conn,
        &AuditEntry::user(act, Some(&profile.id), AuditOutcome::Succeeded, params),
    )
    .map(drop)
    .map_err(db_error)
}

fn tags_json(tags: &[String]) -> Result<String, ProfileError> {
    serde_json::to_string(tags).map_err(|e| ProfileError::storage(e.to_string()))
}

fn select_all(conn: &Connection) -> Result<Vec<Profile>, ProfileError> {
    let mut stmt = conn
        .prepare(&format!(
            "SELECT {COLUMNS} FROM profiles ORDER BY name_key, id"
        ))
        .map_err(db_error)?;
    let profiles = stmt
        .query_map([], read_profile)
        .map_err(db_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_error)?;
    Ok(profiles)
}

impl Store {
    /// Все профили по имени без учёта регистра.
    ///
    /// # Errors
    ///
    /// `STORAGE_FAILED` при ошибке базы.
    pub fn list_profiles(&self) -> Result<Vec<Profile>, ProfileError> {
        select_all(self.reader())
    }

    /// Dry-run импорта профилей Hermes: отчёт по тексту файла. Ничего не сохраняет.
    ///
    /// # Errors
    ///
    /// `VALIDATION_FAILED`, если файл не распознан; `STORAGE_FAILED` при ошибке базы.
    pub fn preview_hermes_import(
        &self,
        content: &str,
    ) -> Result<hermes::ImportReport, ProfileError> {
        let existing = select_all(self.reader())?;
        Ok(hermes::plan(content, &existing)?.report)
    }

    /// Импортирует профили Hermes в одной транзакции: план строится заново по
    /// текущему списку профилей, профили создаются с отметкой «Требуется вход»,
    /// каждое создание пишется в аудит как `profile.import`. Если хотя бы одна
    /// вставка не удалась, не создаётся ни один профиль.
    ///
    /// # Errors
    ///
    /// Как у [`Store::preview_hermes_import`]; `STORAGE_FAILED` в режиме только
    /// для чтения.
    pub fn import_hermes(&mut self, content: &str) -> Result<ImportResult, ProfileError> {
        let tx = self.writer()?.transaction().map_err(db_error)?;
        let existing = select_all(&tx)?;
        let plan = hermes::plan(content, &existing)?;
        let mut profiles = Vec::with_capacity(plan.profiles.len());
        for valid in &plan.profiles {
            let tags = tags_json(&valid.tags)?;
            let profile = tx
                .query_row(
                    &format!(
                        "INSERT INTO profiles \
                         (id, name, name_key, url, auth_method, tags, note, connect_on_launch, \
                         login_required, created_at, updated_at) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 1, {NOW}, {NOW}) \
                         RETURNING {COLUMNS}"
                    ),
                    params![
                        Uuid::new_v4().to_string(),
                        valid.name,
                        valid.name_key,
                        valid.url,
                        valid.auth_method.as_str(),
                        tags,
                        valid.note,
                    ],
                    read_profile,
                )
                .map_err(db_error)?;
            audit(
                &tx,
                action::PROFILE_IMPORT,
                &profile,
                audit_params(&profile),
            )?;
            profiles.push(profile);
        }
        tx.commit().map_err(db_error)?;
        Ok(ImportResult {
            report: plan.report,
            profiles,
        })
    }

    /// Профиль по ID.
    ///
    /// # Errors
    ///
    /// `STORAGE_FAILED` при ошибке базы.
    pub fn profile(&self, id: &str) -> Result<Option<Profile>, ProfileError> {
        select_profile(self.reader(), id)
    }

    /// Создаёт профиль с новым UUID.
    ///
    /// # Errors
    ///
    /// `VALIDATION_FAILED` с ошибками полей, в том числе при совпадении имени
    /// с другим профилем без учёта регистра; `STORAGE_FAILED` при ошибке базы
    /// или в режиме только для чтения.
    pub fn create_profile(&mut self, draft: &ProfileDraft) -> Result<Profile, ProfileError> {
        let valid = draft.validate()?;
        let tags = tags_json(&valid.tags)?;
        let id = Uuid::new_v4().to_string();
        let tx = self.writer()?.transaction().map_err(db_error)?;
        let profile = tx
            .query_row(
                &format!(
                    "INSERT INTO profiles \
                     (id, name, name_key, url, auth_method, tags, note, connect_on_launch, \
                     created_at, updated_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, {NOW}, {NOW}) RETURNING {COLUMNS}"
                ),
                params![
                    id,
                    valid.name,
                    valid.name_key,
                    valid.url,
                    valid.auth_method.as_str(),
                    tags,
                    valid.note,
                    valid.connect_on_launch,
                ],
                read_profile,
            )
            .map_err(db_error)?;
        audit(
            &tx,
            action::PROFILE_CREATE,
            &profile,
            audit_params(&profile),
        )?;
        tx.commit().map_err(db_error)?;
        Ok(profile)
    }

    /// Изменяет поля профиля; ID не меняется.
    ///
    /// # Errors
    ///
    /// `NOT_FOUND`, если профиля нет; остальные — как у
    /// [`Store::create_profile`].
    pub fn update_profile(
        &mut self,
        id: &str,
        draft: &ProfileDraft,
    ) -> Result<ProfileUpdate, ProfileError> {
        let valid = draft.validate()?;
        let tags = tags_json(&valid.tags)?;
        let tx = self.writer()?.transaction().map_err(db_error)?;
        let before = select_profile(&tx, id)?.ok_or_else(|| ProfileError::not_found(id))?;
        let profile = tx
            .query_row(
                &format!(
                    "UPDATE profiles SET name = ?2, name_key = ?3, url = ?4, auth_method = ?5, \
                     tags = ?6, note = ?7, connect_on_launch = ?8, updated_at = {NOW} \
                     WHERE id = ?1 RETURNING {COLUMNS}"
                ),
                params![
                    id,
                    valid.name,
                    valid.name_key,
                    valid.url,
                    valid.auth_method.as_str(),
                    tags,
                    valid.note,
                    valid.connect_on_launch,
                ],
                read_profile,
            )
            .map_err(db_error)?;
        let connection_changed =
            before.url != profile.url || before.auth_method != profile.auth_method;
        let mut params = audit_params(&profile);
        params["connectionChanged"] = Value::Bool(connection_changed);
        audit(&tx, action::PROFILE_UPDATE, &profile, params)?;
        tx.commit().map_err(db_error)?;
        Ok(ProfileUpdate {
            connection_changed,
            profile,
        })
    }

    /// Удаляет профиль, снимает его выбор как активного и пишет в аудит
    /// событие `profile.delete` в той же транзакции.
    ///
    /// Секреты профиля удаляет вызывающий код (`hrg-secrets`) до этого вызова.
    ///
    /// # Errors
    ///
    /// `NOT_FOUND`, если профиля нет; `STORAGE_FAILED` при ошибке базы.
    pub fn delete_profile(&mut self, id: &str) -> Result<Profile, ProfileError> {
        let tx = self.writer()?.transaction().map_err(db_error)?;
        let profile = tx
            .query_row(
                &format!("DELETE FROM profiles WHERE id = ?1 RETURNING {COLUMNS}"),
                [id],
                read_profile,
            )
            .optional()
            .map_err(db_error)?
            .ok_or_else(|| ProfileError::not_found(id))?;
        tx.execute(
            "DELETE FROM settings WHERE key = ?1 AND value = ?2",
            params![ACTIVE_PROFILE_KEY, id],
        )
        .map_err(db_error)?;
        audit(
            &tx,
            action::PROFILE_DELETE,
            &profile,
            audit_params(&profile),
        )?;
        tx.commit().map_err(db_error)?;
        Ok(profile)
    }

    /// Профили с включённой опцией «Подключаться при запуске», по имени.
    ///
    /// Остальные профили, в том числе активный, при запуске не подключаются
    /// (spec `gateway-profiles`, «Восстановление выбора после перезапуска»).
    ///
    /// # Errors
    ///
    /// `STORAGE_FAILED` при ошибке базы.
    pub fn launch_profiles(&self) -> Result<Vec<Profile>, ProfileError> {
        let mut stmt = self
            .reader()
            .prepare(&format!(
                "SELECT {COLUMNS} FROM profiles WHERE connect_on_launch = 1 ORDER BY name_key, id"
            ))
            .map_err(db_error)?;
        let profiles = stmt
            .query_map([], read_profile)
            .map_err(db_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db_error)?;
        Ok(profiles)
    }

    /// ID активного профиля, если он выбран и существует.
    ///
    /// # Errors
    ///
    /// `STORAGE_FAILED` при ошибке базы.
    pub fn active_profile_id(&self) -> Result<Option<String>, ProfileError> {
        self.reader()
            .query_row(
                "SELECT p.id FROM settings s JOIN profiles p ON p.id = s.value WHERE s.key = ?1",
                [ACTIVE_PROFILE_KEY],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_error)
    }

    /// Выбирает активный профиль (`None` — снять выбор). Выбор сохраняется
    /// между запусками.
    ///
    /// # Errors
    ///
    /// `NOT_FOUND`, если профиля нет; `STORAGE_FAILED` при ошибке базы.
    pub fn set_active_profile(&mut self, id: Option<&str>) -> Result<(), ProfileError> {
        let tx = self.writer()?.transaction().map_err(db_error)?;
        match id {
            Some(id) => {
                if select_profile(&tx, id)?.is_none() {
                    return Err(ProfileError::not_found(id));
                }
                tx.execute(
                    "INSERT INTO settings (key, value) VALUES (?1, ?2) \
                     ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                    params![ACTIVE_PROFILE_KEY, id],
                )
                .map_err(db_error)?;
            }
            None => {
                tx.execute("DELETE FROM settings WHERE key = ?1", [ACTIVE_PROFILE_KEY])
                    .map_err(db_error)?;
            }
        }
        tx.commit().map_err(db_error)
    }
}
