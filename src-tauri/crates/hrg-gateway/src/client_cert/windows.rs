//! Хранилище сертификатов Windows (`CurrentUser\My`) и ключи CNG.
//!
//! Подпись в рукопожатии — `rustls-cng`. Импорт PKCS#12 и удаление —
//! собственные вызовы CryptoAPI: `rustls_cng::store::CertStore::from_pkcs12`
//! всегда добавляет `CRYPT_EXPORTABLE`, а ключ должен быть неэкспортируемым.

#![allow(unsafe_code)]

use std::ptr;
use std::sync::Arc;

use hrg_core::ErrorCode;
use rustls::pki_types::CertificateDer;
use rustls::sign::CertifiedKey;
use rustls_cng::signer::CngSigningKey;
use rustls_cng::store::{CertStore, CertStoreType};
use secrecy::zeroize::Zeroize;
use secrecy::{ExposeSecret, SecretString};
use windows_sys::Win32::Foundation::{ERROR_INVALID_PASSWORD, GetLastError};
use windows_sys::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_FIND_SHA1_HASH, CERT_KEY_PROV_INFO_PROP_ID, CERT_STORE_ADD_REPLACE_EXISTING,
    CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_CURRENT_USER,
    CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG, CRYPT_ACQUIRE_SILENT_FLAG, CRYPT_INTEGER_BLOB,
    CRYPT_USER_KEYSET, CertAddCertificateContextToStore, CertCloseStore,
    CertDeleteCertificateFromStore, CertEnumCertificatesInStore, CertFindCertificateInStore,
    CertFreeCertificateContext, CertGetCertificateContextProperty, CertOpenStore,
    CryptAcquireCertificatePrivateKey, HCERTSTORE, NCRYPT_ALLOW_EXPORT_FLAG,
    NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG, NCRYPT_EXPORT_POLICY_PROPERTY, NCRYPT_IMPL_HARDWARE_FLAG,
    NCRYPT_IMPL_REMOVABLE_FLAG, NCRYPT_IMPL_SOFTWARE_FLAG, NCRYPT_IMPL_TYPE_PROPERTY,
    NCRYPT_KEY_HANDLE, NCryptDeleteKey, NCryptFreeObject, NCryptGetProperty, PFXImportCertStore,
    PKCS_7_ASN_ENCODING, PKCS12_ALWAYS_CNG_KSP, X509_ASN_ENCODING,
};
use windows_sys::core::PCWSTR;

use super::{CertificateSummary, Thumbprint, ensure_usable, invalid};
use crate::{GatewayError, Result};

const ENCODING: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

fn internal(context: &str, code: u32) -> GatewayError {
    GatewayError::new(
        ErrorCode::Internal,
        format!("хранилище сертификатов: {context} (код {code:#010x})"),
    )
}

fn last_error() -> u32 {
    // SAFETY: без аргументов, читает код ошибки потока.
    unsafe { GetLastError() }
}

fn not_found(thumbprint: &Thumbprint) -> GatewayError {
    GatewayError::new(
        ErrorCode::NotFound,
        format!("сертификата {thumbprint} нет в хранилище CurrentUser\\My"),
    )
}

/// Сертификат с ключом CNG для рукопожатия.
pub(super) fn certified_key(thumbprint: &Thumbprint) -> Result<Arc<CertifiedKey>> {
    let store = CertStore::open(CertStoreType::CurrentUser, "My")
        .map_err(|e| GatewayError::new(ErrorCode::Internal, format!("хранилище My: {e}")))?;
    let cert = store
        .find_by_sha1(thumbprint.0)
        .map_err(|e| GatewayError::new(ErrorCode::Internal, format!("поиск сертификата: {e}")))?
        .into_iter()
        .next()
        .ok_or_else(|| not_found(thumbprint))?;
    ensure_usable(cert.as_der())?;
    // Не «тихо»: провайдер смарт-карты должен иметь возможность спросить PIN.
    let key = cert
        .acquire_key(false)
        .map_err(|e| invalid(format!("нет доступа к закрытому ключу сертификата: {e}")))?;
    let signer = CngSigningKey::new(key)
        .map_err(|e| invalid(format!("алгоритм ключа сертификата не поддерживается: {e}")))?;
    let chain = cert
        .as_chain_der()
        .ok()
        .filter(|chain| !chain.is_empty())
        .unwrap_or_else(|| vec![cert.as_der().to_vec()]);
    let chain = chain.into_iter().map(CertificateDer::from).collect();
    Ok(Arc::new(CertifiedKey::new(chain, Arc::new(signer))))
}

/// Хранилище сертификатов; закрывается при удалении.
struct Store(HCERTSTORE);

impl Store {
    fn my() -> Result<Self> {
        let name: Vec<u16> = "My\0".encode_utf16().collect();
        // Без OPEN_EXISTING функция пытается создать хранилище и получает
        // ERROR_ACCESS_DENIED, хотя существующее открывается на запись.
        // SAFETY: имя — строка UTF-16 с NUL, живёт до конца вызова.
        let handle = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG,
                name.as_ptr().cast(),
            )
        };
        if handle.is_null() {
            return Err(internal("не открывается CurrentUser\\My", last_error()));
        }
        Ok(Self(handle))
    }

    /// Сертификаты хранилища по порядку.
    fn contexts(&self) -> Vec<Context> {
        let mut out = Vec::new();
        let mut previous: *const CERT_CONTEXT = ptr::null();
        loop {
            // SAFETY: `previous` — NULL или контекст из этого хранилища;
            // функция освобождает его и возвращает следующий.
            let next = unsafe { CertEnumCertificatesInStore(self.0, previous) };
            if next.is_null() {
                return out;
            }
            // SAFETY: `next` — действительный контекст; дубликат принадлежит нам.
            let owned = unsafe {
                windows_sys::Win32::Security::Cryptography::CertDuplicateCertificateContext(next)
            };
            out.push(Context(owned));
            previous = next;
        }
    }

    fn find(&self, thumbprint: &Thumbprint) -> Option<Context> {
        let blob = CRYPT_INTEGER_BLOB {
            cbData: 20,
            pbData: thumbprint.0.as_ptr().cast_mut(),
        };
        // SAFETY: `blob` указывает на 20 байт отпечатка, живущих до конца вызова.
        let found = unsafe {
            CertFindCertificateInStore(
                self.0,
                ENCODING,
                0,
                CERT_FIND_SHA1_HASH,
                (&raw const blob).cast(),
                ptr::null(),
            )
        };
        (!found.is_null()).then_some(Context(found))
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: дескриптор открыт и закрывается один раз.
        unsafe { CertCloseStore(self.0, 0) };
    }
}

/// Контекст сертификата; освобождается при удалении.
struct Context(*const CERT_CONTEXT);

impl Context {
    fn der(&self) -> &[u8] {
        // SAFETY: контекст действителен, пока жив `self`; `pbCertEncoded`
        // указывает на `cbCertEncoded` байт.
        unsafe {
            let ctx = &*self.0;
            std::slice::from_raw_parts(ctx.pbCertEncoded, ctx.cbCertEncoded as usize)
        }
    }

    /// Есть ли у сертификата связанный закрытый ключ (свойство провайдера).
    fn has_private_key(&self) -> bool {
        let mut size = 0u32;
        // SAFETY: запрашивается только размер свойства.
        unsafe {
            CertGetCertificateContextProperty(
                self.0,
                CERT_KEY_PROV_INFO_PROP_ID,
                ptr::null_mut(),
                &raw mut size,
            ) != 0
        }
    }

    /// Ключ CNG без запросов к пользователю.
    fn key(&self) -> Option<Key> {
        let mut handle = 0usize;
        let mut spec = 0u32;
        let mut caller_free = 0;
        // SAFETY: выходные параметры инициализированы; без CACHE-флага
        // дескриптор принадлежит вызывающему.
        let ok = unsafe {
            CryptAcquireCertificatePrivateKey(
                self.0,
                CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG,
                ptr::null(),
                &raw mut handle,
                &raw mut spec,
                &raw mut caller_free,
            )
        } != 0;
        ok.then_some(Key {
            handle,
            owned: caller_free != 0,
        })
    }

    /// Удаляет сертификат из его хранилища (контекст освобождается).
    fn delete(self) -> Result<()> {
        let raw = self.0;
        std::mem::forget(self);
        // SAFETY: функция освобождает контекст даже при ошибке.
        let ok = unsafe { CertDeleteCertificateFromStore(raw) } != 0;
        if ok {
            Ok(())
        } else {
            Err(internal("сертификат не удаляется", last_error()))
        }
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: контекст принадлежит нам и освобождается один раз.
        unsafe { CertFreeCertificateContext(self.0) };
    }
}

/// Дескриптор ключа CNG.
struct Key {
    handle: NCRYPT_KEY_HANDLE,
    owned: bool,
}

impl Key {
    fn property_u32(&self, name: PCWSTR) -> Option<u32> {
        let mut value = 0u32;
        let mut size = 0u32;
        // SAFETY: буфер — 4 байта `value`, размер результата пишется в `size`.
        let status = unsafe {
            NCryptGetProperty(
                self.handle,
                name,
                (&raw mut value).cast(),
                4,
                &raw mut size,
                0,
            )
        };
        (status == 0 && size == 4).then_some(value)
    }

    /// Ключ в программном KSP (не смарт-карта, не TPM).
    fn is_software(&self) -> bool {
        self.property_u32(NCRYPT_IMPL_TYPE_PROPERTY)
            .is_some_and(|flags| {
                flags & NCRYPT_IMPL_SOFTWARE_FLAG != 0
                    && flags & (NCRYPT_IMPL_HARDWARE_FLAG | NCRYPT_IMPL_REMOVABLE_FLAG) == 0
            })
    }

    /// Удаляет ключ из провайдера (дескриптор освобождается).
    fn delete(self) -> Result<()> {
        let handle = self.handle;
        let owned = self.owned;
        std::mem::forget(self);
        // SAFETY: при успехе функция освобождает дескриптор.
        let status = unsafe { NCryptDeleteKey(handle, 0) };
        if status == 0 {
            return Ok(());
        }
        if owned {
            // SAFETY: при ошибке дескриптор остаётся нашим.
            unsafe { NCryptFreeObject(handle) };
        }
        Err(internal("ключ не удаляется", status.cast_unsigned()))
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        if self.owned {
            // SAFETY: дескриптор принадлежит нам и освобождается один раз.
            unsafe { NCryptFreeObject(self.handle) };
        }
    }
}

pub(super) fn list() -> Result<Vec<CertificateSummary>> {
    let store = Store::my()?;
    Ok(store
        .contexts()
        .iter()
        .filter_map(|ctx| CertificateSummary::from_der(ctx.der(), ctx.has_private_key()))
        .collect())
}

pub(super) fn import_pkcs12(data: &[u8], password: &SecretString) -> Result<CertificateSummary> {
    let size = u32::try_from(data.len()).map_err(|_| {
        GatewayError::new(ErrorCode::ValidationFailed, "файл PKCS#12 слишком большой")
    })?;
    let blob = CRYPT_INTEGER_BLOB {
        cbData: size,
        pbData: data.as_ptr().cast_mut(),
    };
    let mut wide: Vec<u16> = password
        .expose_secret()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // Без CRYPT_EXPORTABLE: ключ создаётся неэкспортируемым.
    // SAFETY: `blob` и пароль живут до конца вызова; функция их не сохраняет.
    let handle = unsafe {
        PFXImportCertStore(
            &raw const blob,
            wide.as_ptr(),
            CRYPT_USER_KEYSET | PKCS12_ALWAYS_CNG_KSP,
        )
    };
    let code = last_error();
    wide.zeroize();
    if handle.is_null() {
        // ERROR_ACCESS_DENIED и NTE_PERM: нет права записать ключ в профиль
        // пользователя — это не ошибка файла.
        if code == 5 || code == 0x8009_0010 {
            return Err(internal("ключ не сохраняется в профиле пользователя", code));
        }
        return Err(GatewayError::new(
            ErrorCode::ValidationFailed,
            if code == ERROR_INVALID_PASSWORD {
                "неверный пароль PKCS#12".to_owned()
            } else {
                format!("файл не является PKCS#12 или повреждён (код {code:#010x})")
            },
        ));
    }
    let imported = Store(handle);
    let contexts = imported.contexts();
    let mut chosen = None;
    for ctx in contexts {
        if !ctx.has_private_key() {
            continue;
        }
        if chosen.is_none() {
            chosen = Some(ctx);
        } else if let Some(key) = ctx.key() {
            // Лишние ключи из файла не оставляем в провайдере.
            let _ = key.delete();
        }
    }
    let Some(ctx) = chosen else {
        return Err(invalid("в файле PKCS#12 нет сертификата с закрытым ключом"));
    };
    let summary = CertificateSummary::from_der(ctx.der(), true)
        .ok_or_else(|| invalid("сертификат из PKCS#12 не разбирается"))?;
    let my = Store::my()?;
    // SAFETY: оба дескриптора действительны; копия в хранилище не возвращается.
    let ok = unsafe {
        CertAddCertificateContextToStore(
            my.0,
            ctx.0,
            CERT_STORE_ADD_REPLACE_EXISTING,
            ptr::null_mut(),
        )
    } != 0;
    if !ok {
        let code = last_error();
        if let Some(key) = ctx.key() {
            let _ = key.delete();
        }
        return Err(internal(
            "сертификат не добавляется в CurrentUser\\My",
            code,
        ));
    }
    Ok(summary)
}

pub(super) fn remove(thumbprint: &Thumbprint) -> Result<()> {
    let store = Store::my()?;
    let ctx = store
        .find(thumbprint)
        .ok_or_else(|| not_found(thumbprint))?;
    // Ключи смарт-карт и TPM не удаляем: они принадлежат носителю.
    if let Some(key) = ctx.key().filter(Key::is_software) {
        key.delete()?;
    }
    ctx.delete()
}

pub(super) fn key_exportable(thumbprint: &Thumbprint) -> Result<bool> {
    let store = Store::my()?;
    let ctx = store
        .find(thumbprint)
        .ok_or_else(|| not_found(thumbprint))?;
    let key = ctx
        .key()
        .ok_or_else(|| invalid("у сертификата нет закрытого ключа"))?;
    let policy = key
        .property_u32(NCRYPT_EXPORT_POLICY_PROPERTY)
        .ok_or_else(|| internal("политика экспорта не читается", 0))?;
    Ok(policy & (NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG) != 0)
}
