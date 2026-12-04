//! Секреты только в памяти текущего сеанса (design.md D6, spec `credential-storage`).
//!
//! Используется, когда хранилище ОС недоступно и оператор согласился работать с
//! токеном «только в текущей сессии», и как кэш расшифрованных токенов. Значения
//! хранятся в [`SecretString`]: память затирается при удалении, а `Debug` не
//! показывает значение. Тип не реализует `Serialize`, поэтому значение нельзя
//! случайно вернуть из Tauri-команды.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};

use secrecy::SecretString;

use crate::SecretKey;

/// Секреты сеанса в памяти.
#[derive(Default)]
pub struct SessionSecrets {
    inner: Mutex<HashMap<SecretKey, SecretString>>,
}

impl fmt::Debug for SessionSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionSecrets")
            .field("len", &self.lock().len())
            .finish_non_exhaustive()
    }
}

impl SessionSecrets {
    /// Пустое хранилище.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<SecretKey, SecretString>> {
        // Отравление не портит данные: значения заменяются целиком.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Сохраняет секрет; прежнее значение затирается.
    pub fn put(&self, key: SecretKey, secret: SecretString) {
        self.lock().insert(key, secret);
    }

    /// Даёт доступ к секрету на время `use_secret`, не копируя его наружу.
    pub fn with<R>(
        &self,
        key: &SecretKey,
        use_secret: impl FnOnce(&SecretString) -> R,
    ) -> Option<R> {
        self.lock().get(key).map(use_secret)
    }

    /// Есть ли секрет.
    #[must_use]
    pub fn contains(&self, key: &SecretKey) -> bool {
        self.lock().contains_key(key)
    }

    /// Удаляет секрет и затирает его.
    pub fn remove(&self, key: &SecretKey) -> bool {
        self.lock().remove(key).is_some()
    }

    /// Удаляет все секреты профиля («Выйти», удаление профиля).
    pub fn remove_profile(&self, profile: &str) -> usize {
        let mut map = self.lock();
        let before = map.len();
        map.retain(|key, _| key.profile() != profile);
        before - map.len()
    }

    /// Затирает все секреты (завершение приложения).
    pub fn clear(&self) {
        self.lock().clear();
    }
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    fn key(profile: &str, name: &str) -> SecretKey {
        SecretKey::new(profile, name).expect("имя секрета")
    }

    #[test]
    fn secrets_are_used_in_place_and_removed_per_profile() {
        let secrets = SessionSecrets::new();
        secrets.put(key("p1", "access-token"), SecretString::from("tok-1"));
        secrets.put(key("p1", "refresh-token"), SecretString::from("ref-1"));
        secrets.put(key("p2", "access-token"), SecretString::from("tok-2"));

        let len = secrets.with(&key("p1", "access-token"), |s| s.expose_secret().len());
        assert_eq!(len, Some(5));
        assert!(secrets.with(&key("p3", "access-token"), |_| ()).is_none());

        assert_eq!(secrets.remove_profile("p1"), 2);
        assert!(!secrets.contains(&key("p1", "access-token")));
        assert!(secrets.contains(&key("p2", "access-token")));
        assert!(secrets.remove(&key("p2", "access-token")));
        assert!(!secrets.remove(&key("p2", "access-token")));
    }

    #[test]
    fn debug_output_has_no_secret_values() {
        let secrets = SessionSecrets::new();
        secrets.put(
            key("p1", "access-token"),
            SecretString::from("tok-SENSITIVE"),
        );
        let debug = format!("{secrets:?}");
        assert!(!debug.contains("SENSITIVE"), "{debug}");
        assert!(debug.contains("len: 1"), "{debug}");

        let one = SecretString::from("tok-SENSITIVE");
        assert!(!format!("{one:?}").contains("SENSITIVE"));
    }
}
