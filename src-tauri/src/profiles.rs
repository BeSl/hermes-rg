//! Операции с профилями, которые затрагивают несколько хранилищ (spec `gateway-profiles`).

use hrg_core::audit::{AuditOutcome, action};
use hrg_core::profile::{Profile, ProfileError};
use hrg_secrets::{SecretStore, SessionSecrets};
use hrg_store::{AuditEntry, Store};
use serde_json::json;

/// Удаляет профиль вместе с его секретами (задача 4.2).
///
/// Порядок: секреты в памяти → секреты в хранилище ОС → профиль и запись
/// аудита `profile.delete` (одна транзакция). Если секреты не удалось удалить
/// из хранилища ОС, профиль остаётся (иначе секреты остались бы без владельца),
/// а в аудит пишется событие с итогом `failed`.
///
/// Подтверждение оператора запрашивает UI до вызова. Закрытие активной сессии
/// профиля добавит группа 5 (сессии ещё не реализованы).
///
/// # Errors
///
/// `NOT_FOUND`, если профиля нет; код ошибки хранилища секретов
/// (`SECRET_STORE_UNAVAILABLE`, `STORAGE_FAILED`); `STORAGE_FAILED` при ошибке базы.
pub fn delete_profile(
    store: &mut Store,
    secrets: Result<&SecretStore, &str>,
    session: &SessionSecrets,
    id: &str,
) -> Result<Profile, ProfileError> {
    let profile = store
        .profile(id)?
        .ok_or_else(|| ProfileError::not_found(id))?;
    session.remove_profile(id);

    let cleanup = match secrets {
        Ok(secrets) => secrets
            .delete_profile(id)
            .map_err(|e| ProfileError::new(e.code(), e.to_string())),
        Err(reason) => Err(ProfileError::new(
            hrg_core::ErrorCode::SecretStoreUnavailable,
            reason.to_owned(),
        )),
    };
    if let Err(error) = cleanup {
        let entry = AuditEntry::user(
            action::PROFILE_DELETE,
            Some(id),
            AuditOutcome::Failed,
            json!({
                "name": profile.name,
                "url": profile.url,
                "authMethod": profile.auth_method.as_str(),
                "code": error.code.as_str(),
            }),
        );
        // Ошибка записи аудита не скрывает исходную причину.
        let _ = store.append_audit(&entry);
        return Err(error);
    }

    store.delete_profile(id)
}
