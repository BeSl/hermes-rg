//! Хранение секретов (spec `credential-storage`, design.md D6).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use hrg_core::ErrorCode;
use hrg_secrets::{
    ExposeSecret, INLINE_LIMIT, KeyStore, KeyStoreError, KeyringStore, SecretError, SecretKey,
    SecretStore,
};
use keyring_core::CredentialStore;
use zeroize::Zeroizing;

/// Временный каталог в `target/`: тест не зависит от прав на системный `%TEMP%`.
fn tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("hrg-secrets-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("временный каталог")
}

fn mock_keys() -> Arc<KeyringStore> {
    let store: Arc<CredentialStore> = keyring_core::mock::Store::new().expect("mock-хранилище");
    Arc::new(KeyringStore::new(store))
}

fn files(dir: &Path) -> Vec<PathBuf> {
    match std::fs::read_dir(dir) {
        Ok(entries) => entries.filter_map(Result::ok).map(|e| e.path()).collect(),
        Err(_) => Vec::new(),
    }
}

fn key() -> SecretKey {
    SecretKey::new("0b7d1c2e-profile", "access-token").expect("имя секрета")
}

/// Токен с refresh-токеном больше лимита Credential Manager.
fn large_token() -> Vec<u8> {
    let token = "SECRET-PAYLOAD-".repeat(300).into_bytes();
    assert!(token.len() > INLINE_LIMIT, "токен больше 2,5 КБ");
    token
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn small_secret_is_stored_in_os_store() {
    let dir = tempdir();
    let keys = mock_keys();
    let store = SecretStore::new(keys.clone(), dir.path().join("secrets"));

    store.put(&key(), b"pat-123").expect("сохранение");

    let record = keys.get(&key().account()).expect("чтение").expect("запись");
    assert_eq!(record.as_slice(), b"Ipat-123");
    assert!(files(&dir.path().join("secrets")).is_empty(), "файлов нет");
    let secret = store.get(&key()).expect("чтение").expect("секрет");
    assert_eq!(secret.expose_secret(), b"pat-123");
    assert!(store.contains(&key()).expect("наличие"));
}

#[test]
fn large_token_is_encrypted_with_key_in_os_store() {
    let dir = tempdir();
    let secrets_dir = dir.path().join("secrets");
    let keys = mock_keys();
    let store = SecretStore::new(keys.clone(), &secrets_dir);
    let token = large_token();

    store.put(&key(), &token).expect("сохранение");

    // В хранилище ОС только ключ: метка + 32 байта.
    let record = keys.get(&key().account()).expect("чтение").expect("запись");
    assert_eq!(record.len(), 33);
    assert_eq!(record[0], b'K');

    let saved = files(&secrets_dir);
    assert_eq!(saved.len(), 1, "{saved:?}");
    let sealed = std::fs::read(&saved[0]).expect("файл");
    assert!(!contains(&sealed, b"SECRET-PAYLOAD-"), "файл зашифрован");
    assert!(sealed.len() > token.len());

    let secret = store.get(&key()).expect("чтение").expect("секрет");
    assert_eq!(secret.expose_secret(), token.as_slice());

    // Короткий секрет на месте большого удаляет файл.
    store.put(&key(), b"short").expect("замена");
    assert!(files(&secrets_dir).is_empty());
    assert_eq!(
        store
            .get(&key())
            .expect("чтение")
            .expect("секрет")
            .expose_secret(),
        b"short"
    );
}

#[test]
fn delete_removes_record_and_file() {
    let dir = tempdir();
    let secrets_dir = dir.path().join("secrets");
    let keys = mock_keys();
    let store = SecretStore::new(keys.clone(), &secrets_dir);
    store.put(&key(), &large_token()).expect("сохранение");

    store.delete(&key()).expect("удаление");

    assert!(keys.get(&key().account()).expect("чтение").is_none());
    assert!(files(&secrets_dir).is_empty());
    assert!(store.get(&key()).expect("чтение").is_none());
    store.delete(&key()).expect("повторное удаление не ошибка");
}

#[test]
fn tampered_file_is_rejected() {
    let dir = tempdir();
    let secrets_dir = dir.path().join("secrets");
    let store = SecretStore::new(mock_keys(), &secrets_dir);
    store.put(&key(), &large_token()).expect("сохранение");

    let path = files(&secrets_dir).remove(0);
    let mut sealed = std::fs::read(&path).expect("файл");
    let last = sealed.len() - 1;
    sealed[last] ^= 0x01;
    std::fs::write(&path, &sealed).expect("запись");

    let error = store.get(&key()).expect_err("подмена обнаружена");
    assert!(matches!(error, SecretError::Storage(_)), "{error}");
    assert_eq!(error.code(), ErrorCode::StorageFailed);

    std::fs::remove_file(&path).expect("удаление");
    let error = store.get(&key()).expect_err("файла нет");
    assert_eq!(error.code(), ErrorCode::StorageFailed);
}

/// Credential Manager запрещён групповой политикой.
#[derive(Debug)]
struct DeniedKeyStore;

impl KeyStore for DeniedKeyStore {
    fn set(&self, _: &str, _: &[u8]) -> Result<(), KeyStoreError> {
        Err(KeyStoreError::Unavailable("запрещено политикой".to_owned()))
    }

    fn get(&self, _: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
        Err(KeyStoreError::Unavailable("запрещено политикой".to_owned()))
    }

    fn delete(&self, _: &str) -> Result<(), KeyStoreError> {
        Err(KeyStoreError::Unavailable("запрещено политикой".to_owned()))
    }
}

#[test]
fn unavailable_os_store_saves_nothing_to_disk() {
    let dir = tempdir();
    let secrets_dir = dir.path().join("secrets");
    let store = SecretStore::new(Arc::new(DeniedKeyStore), &secrets_dir);

    for secret in [b"pat-123".to_vec(), large_token()] {
        let error = store
            .put(&key(), &secret)
            .expect_err("хранилище недоступно");
        assert!(matches!(error, SecretError::Unavailable(_)), "{error}");
        assert_eq!(error.code(), ErrorCode::SecretStoreUnavailable);
        assert!(!error.to_string().contains("SECRET-PAYLOAD"));
    }
    assert!(files(&secrets_dir).is_empty(), "секрет не попал на диск");

    let error = store.get(&key()).expect_err("чтение недоступно");
    assert_eq!(error.code(), ErrorCode::SecretStoreUnavailable);
}

/// Реальный Windows Credential Manager: `cargo test -p hrg-secrets -- --ignored`.
#[cfg(windows)]
#[test]
#[ignore = "пишет в Credential Manager текущего пользователя"]
fn windows_credential_manager_round_trip() {
    let dir = tempdir();
    let keys = Arc::new(KeyringStore::windows().expect("Credential Manager"));
    let store = SecretStore::new(keys, dir.path());
    let key = SecretKey::new("hrg-secrets-test", "access-token").expect("имя");

    for secret in [b"pat-123".to_vec(), large_token()] {
        store.put(&key, &secret).expect("сохранение");
        let read = store.get(&key).expect("чтение").expect("секрет");
        assert_eq!(read.expose_secret(), secret.as_slice());
    }
    store.delete(&key).expect("удаление");
    assert!(store.get(&key).expect("чтение").is_none());
}
