//! Хранение секретов в Windows Credential Manager с зашифрованным fallback (design.md D6).
//!
//! Секрет, который помещается в запись Credential Manager (лимит
//! [`INLINE_LIMIT`]), хранится в ней целиком. Больший секрет шифруется
//! XChaCha20-Poly1305 случайным 256-битным ключом: ключ записывается в
//! Credential Manager, шифротекст — в файл каталога данных приложения. Имя
//! записи входит в AAD, поэтому файл нельзя подставить другой записи.
//!
//! Если хранилище ОС недоступно, секрет не сохраняется никуда, в том числе на
//! диск: ошибка [`SecretError::Unavailable`] (`SECRET_STORE_UNAVAILABLE`,
//! spec `credential-storage`).

#![forbid(unsafe_code)]

mod memory;

pub use memory::SessionSecrets;

use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chacha20poly1305::aead::{Aead, OsRng, Payload};
use chacha20poly1305::{AeadCore, Key, KeyInit, XChaCha20Poly1305, XNonce};
use hrg_core::ErrorCode;
use keyring_core::CredentialStore;
pub use secrecy::{ExposeSecret, SecretSlice, SecretString};
use zeroize::{Zeroize, Zeroizing};

/// Имя сервиса записей Hermes RG в хранилище ОС.
pub const SERVICE: &str = "HermesRG";

/// Виды секретов профиля. Хранилище ОС не перечисляет записи, поэтому
/// очистка профиля ([`SecretStore::delete_profile`]) удаляет все виды из списка;
/// новый вид секрета нужно добавить сюда.
pub const PROFILE_SECRETS: &[&str] = &["access-token", "refresh-token", "id-token"];

/// Лимит значения записи Credential Manager (`CRED_MAX_CREDENTIAL_BLOB_SIZE`).
pub const INLINE_LIMIT: usize = 2560;

/// Секрет целиком в записи хранилища ОС.
const TAG_INLINE: u8 = b'I';
/// В записи — ключ шифрования, секрет — в файле.
const TAG_FILE: u8 = b'K';
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const FILE_MAGIC: &[u8] = b"HRGS1\n";
const FILE_EXTENSION: &str = "hrgsecret";
const MAX_ID_LEN: usize = 64;

/// Хранилище секретов ОС: значения записей по имени.
pub trait KeyStore: fmt::Debug + Send + Sync {
    /// Записывает значение.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError`] при отказе хранилища.
    fn set(&self, account: &str, value: &[u8]) -> Result<(), KeyStoreError>;

    /// Читает значение; `None`, если записи нет.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError`] при отказе хранилища.
    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError>;

    /// Удаляет запись; отсутствие записи не ошибка.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError`] при отказе хранилища.
    fn delete(&self, account: &str) -> Result<(), KeyStoreError>;
}

/// Ошибка хранилища секретов ОС.
#[derive(Debug, thiserror::Error)]
pub enum KeyStoreError {
    /// Хранилище недоступно: запрещено политикой, заблокировано, не настроено.
    #[error("хранилище секретов ОС недоступно: {0}")]
    Unavailable(String),
    /// Значение больше лимита записи.
    #[error("значение превышает лимит записи хранилища секретов ОС")]
    TooLong,
    /// Прочая ошибка.
    #[error("ошибка хранилища секретов ОС: {0}")]
    Other(String),
}

/// [`KeyStore`] поверх хранилища `keyring-core` (Windows Credential Manager,
/// mock в тестах).
#[derive(Debug, Clone)]
pub struct KeyringStore {
    store: Arc<CredentialStore>,
}

impl KeyringStore {
    /// Адаптер к произвольному хранилищу `keyring-core`.
    #[must_use]
    pub fn new(store: Arc<CredentialStore>) -> Self {
        Self { store }
    }

    /// Windows Credential Manager текущего пользователя.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError`], если хранилище не открывается.
    #[cfg(windows)]
    pub fn windows() -> Result<Self, KeyStoreError> {
        let store: Arc<CredentialStore> =
            windows_native_keyring_store::Store::new().map_err(map_keyring_error)?;
        Ok(Self::new(store))
    }

    fn entry(&self, account: &str) -> Result<keyring_core::Entry, KeyStoreError> {
        self.store
            .build(SERVICE, account, None)
            .map_err(map_keyring_error)
    }
}

impl KeyStore for KeyringStore {
    fn set(&self, account: &str, value: &[u8]) -> Result<(), KeyStoreError> {
        self.entry(account)?
            .set_secret(value)
            .map_err(map_keyring_error)
    }

    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
        match self.entry(account)?.get_secret() {
            Ok(value) => Ok(Some(Zeroizing::new(value))),
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(error) => Err(map_keyring_error(error)),
        }
    }

    fn delete(&self, account: &str) -> Result<(), KeyStoreError> {
        match self.entry(account)?.delete_credential() {
            Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
            Err(error) => Err(map_keyring_error(error)),
        }
    }
}

/// Ошибки `keyring-core` без содержимого записей.
fn map_keyring_error(error: keyring_core::Error) -> KeyStoreError {
    use keyring_core::Error as E;
    match error {
        E::NoStorageAccess(cause) | E::PlatformFailure(cause) => {
            KeyStoreError::Unavailable(cause.to_string())
        }
        E::NoDefaultStore => KeyStoreError::Unavailable("хранилище не настроено".to_owned()),
        E::NotSupportedByStore(reason) => KeyStoreError::Unavailable(reason),
        E::TooLong(..) => KeyStoreError::TooLong,
        E::BadEncoding(_) | E::BadDataFormat(..) => {
            KeyStoreError::Other("запись в неожиданном формате".to_owned())
        }
        other => KeyStoreError::Other(other.to_string()),
    }
}

/// Имя секрета: профиль и вид секрета (`access-token`, `refresh-token`, …).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SecretKey {
    profile: String,
    name: String,
}

impl SecretKey {
    /// Имя секрета. Части — 1–64 символа `A-Z a-z 0-9 - _`.
    ///
    /// # Errors
    ///
    /// [`SecretError::InvalidKey`] при недопустимых символах или длине.
    pub fn new(profile: &str, name: &str) -> Result<Self, SecretError> {
        for part in [profile, name] {
            let valid = (1..=MAX_ID_LEN).contains(&part.len())
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            if !valid {
                return Err(SecretError::InvalidKey(part.to_owned()));
            }
        }
        Ok(Self {
            profile: profile.to_owned(),
            name: name.to_owned(),
        })
    }

    /// Профиль, которому принадлежит секрет.
    #[must_use]
    pub fn profile(&self) -> &str {
        &self.profile
    }

    /// Имя записи в хранилище ОС.
    #[must_use]
    pub fn account(&self) -> String {
        format!("{}/{}", self.profile, self.name)
    }

    fn file_name(&self) -> String {
        format!("{}.{}.{FILE_EXTENSION}", self.profile, self.name)
    }
}

/// Ошибка работы с секретами.
#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    /// Недопустимое имя секрета.
    #[error("недопустимый идентификатор секрета: {0}")]
    InvalidKey(String),
    /// Хранилище секретов ОС недоступно; секрет не сохранён.
    #[error("хранилище секретов ОС недоступно: {0}")]
    Unavailable(String),
    /// Секрет не записан или не прочитан.
    #[error("ошибка хранилища секретов: {0}")]
    Storage(String),
}

impl SecretError {
    /// Код ошибки для UI (design.md D14).
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::Unavailable(_) => ErrorCode::SecretStoreUnavailable,
            Self::InvalidKey(_) | Self::Storage(_) => ErrorCode::StorageFailed,
        }
    }
}

impl From<KeyStoreError> for SecretError {
    fn from(error: KeyStoreError) -> Self {
        match error {
            KeyStoreError::Unavailable(reason) => Self::Unavailable(reason),
            KeyStoreError::TooLong | KeyStoreError::Other(_) => Self::Storage(error.to_string()),
        }
    }
}

/// Хранилище секретов Hermes RG.
#[derive(Debug, Clone)]
pub struct SecretStore {
    keys: Arc<dyn KeyStore>,
    dir: PathBuf,
}

impl SecretStore {
    /// `dir` — каталог зашифрованных файлов (`%LOCALAPPDATA%\HermesRG\secrets`).
    #[must_use]
    pub fn new(keys: Arc<dyn KeyStore>, dir: impl Into<PathBuf>) -> Self {
        Self {
            keys,
            dir: dir.into(),
        }
    }

    /// Сохраняет секрет, заменяя прежний.
    ///
    /// # Errors
    ///
    /// [`SecretError::Unavailable`], если хранилище ОС недоступно: тогда на
    /// диск ничего не записано. [`SecretError::Storage`] при прочих ошибках.
    pub fn put(&self, key: &SecretKey, secret: &[u8]) -> Result<(), SecretError> {
        let account = key.account();
        let mut record = Zeroizing::new(Vec::with_capacity(1 + secret.len().max(KEY_LEN)));

        if secret.len() < INLINE_LIMIT {
            record.push(TAG_INLINE);
            record.extend_from_slice(secret);
            self.keys.set(&account, &record)?;
            return self.remove_file(key);
        }

        let data_key = new_data_key();
        let sealed = seal(&data_key, &account, secret)?;
        record.push(TAG_FILE);
        record.extend_from_slice(data_key.as_ref());
        // Сначала ключ: если хранилище ОС недоступно, файл не создаётся.
        self.keys.set(&account, &record)?;
        if let Err(error) = self.write_file(key, &sealed) {
            let _ = self.keys.delete(&account);
            return Err(SecretError::Storage(format!(
                "не записан зашифрованный файл: {error}"
            )));
        }
        Ok(())
    }

    /// Читает секрет; `None`, если его нет.
    ///
    /// # Errors
    ///
    /// [`SecretError::Unavailable`], если хранилище ОС недоступно;
    /// [`SecretError::Storage`], если файл потерян или повреждён.
    pub fn get(&self, key: &SecretKey) -> Result<Option<SecretSlice<u8>>, SecretError> {
        let account = key.account();
        let Some(record) = self.keys.get(&account)? else {
            return Ok(None);
        };
        match record.split_first() {
            Some((&TAG_INLINE, secret)) => Ok(Some(SecretSlice::from(secret.to_vec()))),
            Some((&TAG_FILE, data_key)) if data_key.len() == KEY_LEN => {
                let sealed = fs::read(self.file_path(key)).map_err(|error| {
                    SecretError::Storage(format!("не прочитан зашифрованный файл: {error}"))
                })?;
                open(data_key, &account, &sealed).map(|secret| Some(SecretSlice::from(secret)))
            }
            _ => Err(SecretError::Storage(
                "запись хранилища ОС в неизвестном формате".to_owned(),
            )),
        }
    }

    /// Есть ли сохранённый секрет (без чтения файла).
    ///
    /// # Errors
    ///
    /// [`SecretError::Unavailable`], если хранилище ОС недоступно.
    pub fn contains(&self, key: &SecretKey) -> Result<bool, SecretError> {
        Ok(self.keys.get(&key.account())?.is_some())
    }

    /// Удаляет секрет из хранилища ОС и файл, если он есть.
    ///
    /// Файл удаляется, даже если хранилище ОС ответило ошибкой.
    ///
    /// # Errors
    ///
    /// Ошибка хранилища ОС или удаления файла.
    pub fn delete(&self, key: &SecretKey) -> Result<(), SecretError> {
        let entry = self.keys.delete(&key.account());
        let file = self.remove_file(key);
        entry?;
        file
    }

    /// Удаляет все секреты профиля ([`PROFILE_SECRETS`]) и все его
    /// зашифрованные файлы.
    ///
    /// Удаление продолжается после ошибки отдельной записи; возвращается
    /// первая ошибка.
    ///
    /// # Errors
    ///
    /// [`SecretError::InvalidKey`] при недопустимом ID профиля;
    /// [`SecretError::Unavailable`], если хранилище ОС недоступно;
    /// [`SecretError::Storage`] при прочих ошибках.
    pub fn delete_profile(&self, profile: &str) -> Result<(), SecretError> {
        let mut first_error = None;
        for name in PROFILE_SECRETS {
            if let Err(error) = SecretKey::new(profile, name).and_then(|key| self.delete(&key)) {
                first_error.get_or_insert(error);
            }
        }
        if let Err(error) = self.remove_profile_files(profile) {
            first_error.get_or_insert(error);
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Файлы `<профиль>.<вид>.hrgsecret`, в том числе видов вне списка.
    fn remove_profile_files(&self, profile: &str) -> Result<(), SecretError> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(SecretError::Storage(format!(
                    "не прочитан каталог секретов: {error}"
                )));
            }
        };
        let prefix = format!("{profile}.");
        let suffix = format!(".{FILE_EXTENSION}");
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.starts_with(&prefix) && name.ends_with(&suffix) {
                fs::remove_file(entry.path()).map_err(|error| {
                    SecretError::Storage(format!("не удалён зашифрованный файл: {error}"))
                })?;
            }
        }
        Ok(())
    }

    fn file_path(&self, key: &SecretKey) -> PathBuf {
        self.dir.join(key.file_name())
    }

    fn write_file(&self, key: &SecretKey, data: &[u8]) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        let path = self.file_path(key);
        let tmp = path.with_extension(format!("{FILE_EXTENSION}.tmp"));
        let result = write_synced(&tmp, data).and_then(|()| fs::rename(&tmp, &path));
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    fn remove_file(&self, key: &SecretKey) -> Result<(), SecretError> {
        match fs::remove_file(self.file_path(key)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(SecretError::Storage(
                format!("не удалён зашифрованный файл: {error}"),
            )),
            _ => Ok(()),
        }
    }
}

fn write_synced(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = fs::File::create(path)?;
    file.write_all(data)?;
    file.sync_all()
}

fn new_data_key() -> Zeroizing<[u8; KEY_LEN]> {
    let mut generated = XChaCha20Poly1305::generate_key(&mut OsRng);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&generated);
    generated.as_mut_slice().zeroize();
    key
}

/// `FILE_MAGIC ‖ nonce ‖ ciphertext`.
fn seal(key: &[u8; KEY_LEN], account: &str, secret: &[u8]) -> Result<Vec<u8>, SecretError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: secret,
                aad: account.as_bytes(),
            },
        )
        .map_err(|_| SecretError::Storage("секрет не зашифрован".to_owned()))?;
    let mut sealed = Vec::with_capacity(FILE_MAGIC.len() + NONCE_LEN + ciphertext.len());
    sealed.extend_from_slice(FILE_MAGIC);
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

fn open(key: &[u8], account: &str, sealed: &[u8]) -> Result<Vec<u8>, SecretError> {
    let corrupted = || SecretError::Storage("зашифрованный файл повреждён".to_owned());
    let body = sealed.strip_prefix(FILE_MAGIC).ok_or_else(corrupted)?;
    if body.len() < NONCE_LEN {
        return Err(corrupted());
    }
    let (nonce, ciphertext) = body.split_at(NONCE_LEN);
    XChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: account.as_bytes(),
            },
        )
        .map_err(|_| corrupted())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_key_rejects_path_characters() {
        assert!(SecretKey::new("0f8c-profile", "access_token").is_ok());
        for (profile, name) in [
            ("", "token"),
            ("p", ""),
            ("../x", "token"),
            ("p", "a.b"),
            ("p", "a/b"),
            ("p", "токен"),
        ] {
            let error = SecretKey::new(profile, name).expect_err("недопустимое имя");
            assert_eq!(error.code(), ErrorCode::StorageFailed);
        }
        assert!(SecretKey::new(&"a".repeat(65), "t").is_err());
    }

    #[test]
    fn storage_access_errors_map_to_unavailable() {
        let denied = keyring_core::Error::NoStorageAccess(Box::new(io::Error::other("policy")));
        let error = SecretError::from(map_keyring_error(denied));
        assert_eq!(error.code(), ErrorCode::SecretStoreUnavailable);

        let too_long = keyring_core::Error::TooLong("secret".to_owned(), 2560);
        let error = SecretError::from(map_keyring_error(too_long));
        assert_eq!(error.code(), ErrorCode::StorageFailed);
    }

    #[test]
    fn sealed_secret_is_bound_to_account() {
        let key = new_data_key();
        let sealed = seal(&key, "p/a", b"secret").expect("шифрование");
        assert_eq!(
            open(key.as_ref(), "p/a", &sealed).expect("расшифровка"),
            b"secret"
        );
        assert!(open(key.as_ref(), "p/b", &sealed).is_err());
    }
}
