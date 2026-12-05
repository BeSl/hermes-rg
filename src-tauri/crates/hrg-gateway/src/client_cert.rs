//! Клиентский сертификат для mTLS (задача 5.4, spec `credential-storage`).
//!
//! Сертификат выбирается в хранилище Windows `CurrentUser\My` по SHA-1
//! отпечатку. Туда же попадают сертификаты смарт-карт (служба распространения
//! сертификатов), поэтому отдельного пути для них нет: подпись в рукопожатии
//! выполняет CNG, и PIN, если нужен, запрашивает провайдер карты.
//!
//! PKCS#12 импортируется в `CurrentUser\My` с неэкспортируемым ключом
//! (Microsoft Software KSP, без `CRYPT_EXPORTABLE`). Пароль используется
//! однократно, затирается и нигде не сохраняется; профиль хранит только
//! отпечаток.
//!
//! Функции этого модуля блокирующие (CryptoAPI/CNG): из асинхронного кода
//! вызывайте их через `spawn_blocking`.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hrg_core::ErrorCode;
use rustls::SignatureScheme;
use rustls::client::ResolvesClientCert;
use rustls::sign::CertifiedKey;
use secrecy::SecretString;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{GatewayError, Result};

#[cfg(windows)]
mod windows;

/// SHA-1 отпечаток сертификата — тот же, что показывает `certmgr.msc`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Thumbprint(pub [u8; 20]);

impl Thumbprint {
    /// Отпечаток сертификата в DER.
    #[must_use]
    pub fn of(der: &[u8]) -> Self {
        let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, der);
        let mut out = [0; 20];
        out.copy_from_slice(digest.as_ref());
        Self(out)
    }
}

impl fmt::Display for Thumbprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02X}"))
    }
}

impl fmt::Debug for Thumbprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Thumbprint({self})")
    }
}

impl FromStr for Thumbprint {
    type Err = GatewayError;

    /// 40 шестнадцатеричных цифр; пробелы и двоеточия допускаются (как при
    /// копировании из `certmgr.msc`).
    fn from_str(value: &str) -> Result<Self> {
        let invalid = || {
            GatewayError::new(
                ErrorCode::ValidationFailed,
                format!("отпечаток сертификата — 40 шестнадцатеричных цифр: {value:?}"),
            )
        };
        // U+200E попадает в начало строки при копировании из `certmgr.msc`.
        let digits: Vec<u8> = value
            .chars()
            .filter(|c| !matches!(c, ' ' | ':' | '\u{200e}'))
            .map(|c| u8::try_from(c).unwrap_or(b'?'))
            .collect();
        if digits.len() != 40 {
            return Err(invalid());
        }
        let mut out = [0; 20];
        for (byte, pair) in out.iter_mut().zip(digits.chunks(2)) {
            let text = std::str::from_utf8(pair).map_err(|_| invalid())?;
            *byte = u8::from_str_radix(text, 16).map_err(|_| invalid())?;
        }
        Ok(Self(out))
    }
}

impl Serialize for Thumbprint {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Thumbprint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// Сертификат из хранилища — для выбора в UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateSummary {
    /// SHA-1 отпечаток; по нему профиль ссылается на сертификат.
    pub thumbprint: Thumbprint,
    /// Субъект (RFC 4514).
    pub subject: String,
    /// Издатель (RFC 4514).
    pub issuer: String,
    /// Начало срока действия (RFC 3339).
    pub not_before: String,
    /// Окончание срока действия (RFC 3339).
    pub not_after: String,
    /// С сертификатом связан закрытый ключ (в том числе на смарт-карте).
    pub has_private_key: bool,
    /// Назначение (EKU) допускает аутентификацию клиента.
    pub client_auth: bool,
}

impl CertificateSummary {
    /// Сведения из сертификата в DER; `None` — не разбирается.
    #[must_use]
    pub fn from_der(der: &[u8], has_private_key: bool) -> Option<Self> {
        let (_, cert) = X509Certificate::from_der(der).ok()?;
        let validity = cert.validity();
        Some(Self {
            thumbprint: Thumbprint::of(der),
            subject: cert.subject().to_string(),
            issuer: cert.issuer().to_string(),
            not_before: rfc3339(validity.not_before.timestamp()),
            not_after: rfc3339(validity.not_after.timestamp()),
            has_private_key,
            client_auth: allows_client_auth(&cert),
        })
    }
}

fn rfc3339(unix: i64) -> String {
    OffsetDateTime::from_unix_timestamp(unix)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_else(|| unix.to_string())
}

/// Без EKU сертификат пригоден для любой цели (RFC 5280, 4.2.1.12).
fn allows_client_auth(cert: &X509Certificate<'_>) -> bool {
    match cert.extended_key_usage() {
        Ok(Some(eku)) => eku.value.any || eku.value.client_auth,
        Ok(None) => true,
        Err(_) => false,
    }
}

pub(crate) fn invalid(message: impl Into<String>) -> GatewayError {
    GatewayError::new(ErrorCode::AuthCertificateInvalid, message)
}

/// Пригоден ли сертификат для входа сейчас: срок действия и назначение.
///
/// # Errors
/// `AUTH_CERTIFICATE_INVALID` с датой истечения или начала действия.
pub(crate) fn ensure_usable(der: &[u8]) -> Result<()> {
    let (_, cert) =
        X509Certificate::from_der(der).map_err(|_| invalid("сертификат не разбирается"))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let validity = cert.validity();
    let not_after = validity.not_after.timestamp();
    if now > not_after {
        return Err(invalid(format!(
            "срок действия сертификата истёк {}; выберите другой сертификат",
            rfc3339(not_after)
        )));
    }
    let not_before = validity.not_before.timestamp();
    if now < not_before {
        return Err(invalid(format!(
            "сертификат начнёт действовать {}",
            rfc3339(not_before)
        )));
    }
    if !allows_client_auth(&cert) {
        return Err(invalid(
            "назначение сертификата (EKU) не допускает аутентификацию клиента",
        ));
    }
    Ok(())
}

/// Отдаёт в рукопожатии один и тот же сертификат с ключом CNG.
#[derive(Debug)]
pub(crate) struct FixedClientCert(Arc<CertifiedKey>);

impl ResolvesClientCert for FixedClientCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.0
            .key
            .choose_scheme(sigschemes)
            .is_some()
            .then(|| Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Сертификат для рукопожатия: срок и назначение проверены, ключ открыт в CNG.
///
/// # Errors
/// `NOT_FOUND` — сертификата нет в `CurrentUser\My`; `AUTH_CERTIFICATE_INVALID` —
/// истёк, ещё не действует, не для входа или нет доступа к ключу;
/// `AUTH_METHOD_UNSUPPORTED` — не Windows.
pub(crate) fn resolver(thumbprint: &Thumbprint) -> Result<Arc<dyn ResolvesClientCert>> {
    #[cfg(windows)]
    {
        Ok(Arc::new(FixedClientCert(windows::certified_key(
            thumbprint,
        )?)))
    }
    #[cfg(not(windows))]
    {
        let _ = thumbprint;
        Err(unsupported())
    }
}

#[cfg(not(windows))]
fn unsupported() -> GatewayError {
    GatewayError::new(
        ErrorCode::AuthMethodUnsupported,
        "вход по клиентскому сертификату доступен только в Windows",
    )
}

/// Сертификаты из `CurrentUser\My` (включая сертификаты смарт-карт).
///
/// # Errors
/// `INTERNAL` — хранилище не открывается; не Windows — `AUTH_METHOD_UNSUPPORTED`.
pub fn list_client_certificates() -> Result<Vec<CertificateSummary>> {
    #[cfg(windows)]
    {
        windows::list()
    }
    #[cfg(not(windows))]
    {
        Err(unsupported())
    }
}

/// Импортирует PKCS#12 в `CurrentUser\My` с неэкспортируемым ключом.
///
/// Пароль используется однократно и затирается. Импортируется сертификат,
/// у которого в файле есть закрытый ключ; сертификаты УЦ из файла не
/// добавляются.
///
/// # Errors
/// `VALIDATION_FAILED` — неверный пароль или файл не PKCS#12;
/// `AUTH_CERTIFICATE_INVALID` — в файле нет сертификата с закрытым ключом;
/// `INTERNAL` — не удалось записать в хранилище.
pub fn import_pkcs12(data: &[u8], password: SecretString) -> Result<CertificateSummary> {
    #[cfg(windows)]
    {
        windows::import_pkcs12(data, &password)
    }
    #[cfg(not(windows))]
    {
        let _ = (data, password);
        Err(unsupported())
    }
}

/// Удаляет сертификат из `CurrentUser\My`. Ключ удаляется, только если он
/// хранится в программном KSP (так импортируется PKCS#12); ключи смарт-карт
/// и других провайдеров не трогаются.
///
/// # Errors
/// `NOT_FOUND` — сертификата нет; `INTERNAL` — отказ CryptoAPI.
pub fn remove_client_certificate(thumbprint: Thumbprint) -> Result<()> {
    #[cfg(windows)]
    {
        windows::remove(&thumbprint)
    }
    #[cfg(not(windows))]
    {
        let _ = thumbprint;
        Err(unsupported())
    }
}

/// Разрешает ли политика ключа сертификата экспорт (для проверки импорта).
///
/// # Errors
/// `NOT_FOUND` — сертификата нет; `AUTH_CERTIFICATE_INVALID` — нет ключа.
#[doc(hidden)]
pub fn key_exportable(thumbprint: Thumbprint) -> Result<bool> {
    #[cfg(windows)]
    {
        windows::key_exportable(&thumbprint)
    }
    #[cfg(not(windows))]
    {
        let _ = thumbprint;
        Err(unsupported())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thumbprint_round_trips_through_text() {
        let thumbprint = Thumbprint([0xAB; 20]);
        let text = thumbprint.to_string();
        assert_eq!(text.len(), 40);
        assert_eq!(text.parse::<Thumbprint>().expect("отпечаток"), thumbprint);
        let spaced = "ab ab ab ab ab ab ab ab ab ab ab ab ab ab ab ab ab ab ab ab";
        assert_eq!(
            spaced.parse::<Thumbprint>().expect("с пробелами"),
            thumbprint
        );
    }

    #[test]
    fn malformed_thumbprint_is_validation_failed() {
        for value in ["", "AB", &"Z".repeat(40), &"A".repeat(42)] {
            let error = value.parse::<Thumbprint>().expect_err("ошибка");
            assert_eq!(error.code, ErrorCode::ValidationFailed, "{value}");
        }
    }

    #[test]
    fn garbage_is_not_a_certificate() {
        assert!(CertificateSummary::from_der(b"garbage", false).is_none());
        let error = ensure_usable(b"garbage").expect_err("ошибка");
        assert_eq!(error.code, ErrorCode::AuthCertificateInvalid);
    }
}
