//! Конфигурация rustls для REST и WSS (design.md D5).
//!
//! Сертификат шлюза проверяется системным верификатором
//! (`rustls-platform-verifier`: хранилище Windows, включая корпоративные CA из
//! GPO). Дополнительные корни профиля добавляются поверх системных. Отключить
//! проверку нельзя.
//!
//! Поверх стандартной проверки [`PinningVerifier`] сверяет SHA-256 SPKI
//! цепочки с закреплёнными в профиле ([`SpkiPin`]): при несовпадении —
//! `TLS_PIN_MISMATCH`. Любой отказ несёт [`CertificateInfo`] (отпечаток,
//! субъект, издатель) для показа пользователю.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hrg_core::ErrorCode;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, OtherError,
    SignatureScheme,
};
use rustls_platform_verifier::Verifier;
use serde::{Deserialize, Serialize};

use crate::GatewayError;

fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, data);
    let mut out = [0; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Закреплённый ключ: SHA-256 от `SubjectPublicKeyInfo` (DER) сертификата.
///
/// Текстовая форма — `sha256/<base64>` (префикс при разборе необязателен).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpkiPin([u8; 32]);

impl SpkiPin {
    /// Пин ключа сертификата; `None` — сертификат не разбирается.
    #[must_use]
    pub fn from_certificate(der: &[u8]) -> Option<Self> {
        let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
        Some(Self(sha256(cert.public_key().raw)))
    }
}

impl fmt::Display for SpkiPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256/{}", STANDARD.encode(self.0))
    }
}

impl fmt::Debug for SpkiPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SpkiPin({self})")
    }
}

impl FromStr for SpkiPin {
    type Err = GatewayError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim();
        let value = value.strip_prefix("sha256/").unwrap_or(value);
        let invalid = || {
            GatewayError::new(
                ErrorCode::ValidationFailed,
                "пин должен быть SHA-256 SPKI в base64 (sha256/…)",
            )
        };
        let bytes = STANDARD.decode(value).map_err(|_| invalid())?;
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| invalid())?;
        Ok(Self(bytes))
    }
}

/// Сведения о сертификате шлюза для экрана ошибки TLS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateInfo {
    /// Субъект (RFC 4514).
    pub subject: String,
    /// Издатель (RFC 4514).
    pub issuer: String,
    /// SHA-256 всего сертификата, `AA:BB:…`.
    pub sha256_fingerprint: String,
    /// Пин ключа сертификата (`sha256/<base64>`).
    pub spki_sha256: String,
}

impl CertificateInfo {
    /// Сведения из DER; `None` — сертификат не разбирается.
    #[must_use]
    pub fn from_der(der: &[u8]) -> Option<Self> {
        let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
        let fingerprint = sha256(der)
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        Some(Self {
            subject: cert.subject().to_string(),
            issuer: cert.issuer().to_string(),
            sha256_fingerprint: fingerprint,
            spki_sha256: SpkiPin(sha256(cert.public_key().raw)).to_string(),
        })
    }
}

/// Отказ в сертификате; передаётся через `CertificateError::Other`.
#[derive(Debug)]
pub(crate) struct CertificateRejected {
    pub(crate) code: ErrorCode,
    pub(crate) reason: String,
    pub(crate) certificate: Option<CertificateInfo>,
}

impl fmt::Display for CertificateRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for CertificateRejected {}

impl CertificateRejected {
    fn error(code: ErrorCode, reason: String, end_entity: &CertificateDer<'_>) -> rustls::Error {
        let rejected = Self {
            code,
            reason,
            certificate: CertificateInfo::from_der(end_entity),
        };
        rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(rejected))))
    }

    /// Отказ внутри ошибки rustls.
    pub(crate) fn find(error: &rustls::Error) -> Option<&Self> {
        match error {
            rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(inner))) => {
                inner.downcast_ref()
            }
            _ => None,
        }
    }
}

/// Стандартная проверка, затем сверка SPKI с пинами.
#[derive(Debug)]
pub(crate) struct PinningVerifier {
    inner: Verifier,
    pins: Vec<SpkiPin>,
}

impl ServerCertVerifier for PinningVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
            .map_err(|e| match e {
                rustls::Error::InvalidCertificate(reason) => CertificateRejected::error(
                    ErrorCode::TlsUntrusted,
                    format!("сертификат не прошёл проверку: {reason}"),
                    end_entity,
                ),
                other => other,
            })?;
        if self.pins.is_empty() {
            return Ok(verified);
        }
        // Цепочка уже проверена, поэтому пин может относиться к любому её звену.
        let pinned = std::iter::once(end_entity)
            .chain(intermediates)
            .filter_map(|cert| SpkiPin::from_certificate(cert))
            .any(|pin| self.pins.contains(&pin));
        if pinned {
            Ok(verified)
        } else {
            Err(CertificateRejected::error(
                ErrorCode::TlsPinMismatch,
                "ключ сертификата не совпадает с закреплённым в профиле".to_owned(),
                end_entity,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}

/// Общая конфигурация TLS-клиента (TLS 1.2+), с клиентским сертификатом,
/// если он задан.
///
/// # Errors
/// Не удалось открыть системное хранилище сертификатов или собрать конфигурацию;
/// ошибки выбора клиентского сертификата — см. `client_cert::resolver`.
pub(crate) fn client_config(
    extra_roots: &[CertificateDer<'static>],
    pins: &[SpkiPin],
    client_cert: Option<&crate::Thumbprint>,
) -> Result<Arc<ClientConfig>, GatewayError> {
    // ring устарел в rustls 0.23.48 из-за отсутствия постквантовых алгоритмов,
    // но aws-lc на Windows требует CMake и NASM.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let internal = |e: rustls::Error| GatewayError::new(ErrorCode::Internal, format!("TLS: {e}"));
    let inner = if extra_roots.is_empty() {
        Verifier::new(Arc::clone(&provider))
    } else {
        Verifier::new_with_extra_roots(extra_roots.iter().cloned(), Arc::clone(&provider))
    }
    .map_err(internal)?;
    let verifier = PinningVerifier {
        inner,
        pins: pins.to_vec(),
    };
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(internal)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier));
    let config = match client_cert {
        Some(thumbprint) => {
            config.with_client_cert_resolver(crate::client_cert::resolver(thumbprint)?)
        }
        None => config.with_no_client_auth(),
    };
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_round_trips_through_text() {
        let pin = SpkiPin([7; 32]);
        let text = pin.to_string();
        assert!(text.starts_with("sha256/"));
        assert_eq!(text.parse::<SpkiPin>().expect("пин"), pin);
        let bare = text.trim_start_matches("sha256/");
        assert_eq!(bare.parse::<SpkiPin>().expect("пин без префикса"), pin);
    }

    #[test]
    fn malformed_pin_is_validation_failed() {
        for value in ["", "sha256/не-base64", "sha256/AAAA"] {
            let error = value.parse::<SpkiPin>().expect_err("ошибка");
            assert_eq!(error.code, ErrorCode::ValidationFailed, "{value}");
        }
    }

    #[test]
    fn garbage_is_not_a_certificate() {
        assert!(SpkiPin::from_certificate(b"not a certificate").is_none());
        assert!(CertificateInfo::from_der(b"not a certificate").is_none());
    }
}
