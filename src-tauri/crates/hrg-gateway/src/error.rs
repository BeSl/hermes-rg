//! Ошибки адаптера: код из единого перечня (design.md D14) и подробности.
//!
//! Ответы шлюза с `Problem` (`contracts/gateway.openapi.yaml`) переносят `code`
//! как есть; сбои транспорта (DNS, TCP, TLS, обрыв, таймаут) классифицируются
//! по цепочке причин.

use std::error::Error as StdError;
use std::io;

use hrg_core::ErrorCode;
use serde::{Deserialize, Serialize};

use crate::tls::{CertificateInfo, CertificateRejected};
use crate::types::{VersionRange, VersionRequirement};

/// Ошибка поля из `ValidationProblem`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldError {
    /// JSON Pointer поля.
    pub path: String,
    /// Описание ошибки.
    pub message: String,
}

/// Ошибка обращения к шлюзу.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {message}")]
pub struct GatewayError {
    /// Код ошибки.
    pub code: ErrorCode,
    /// Описание для журнала диагностики (без секретов).
    pub message: String,
    /// `X-Request-Id` запроса, если запрос был отправлен.
    pub request_id: Option<String>,
    /// HTTP-статус ответа шлюза.
    pub status: Option<u16>,
    /// Через сколько секунд можно повторить (`retryAfter` / `Retry-After`).
    pub retry_after: Option<u64>,
    /// Ошибки полей (`VALIDATION_FAILED`).
    pub fields: Vec<FieldError>,
    /// Сертификат шлюза при `TLS_UNTRUSTED` и `TLS_PIN_MISMATCH`.
    pub certificate: Option<Box<CertificateInfo>>,
    /// Требования шлюза при `VERSION_INCOMPATIBLE`.
    pub requirement: Option<Box<VersionRequirement>>,
}

impl GatewayError {
    /// Ошибка с кодом и описанием.
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            request_id: None,
            status: None,
            retry_after: None,
            fields: Vec::new(),
            certificate: None,
            requirement: None,
        }
    }

    /// Ошибка транспорта: код по цепочке причин (или `fallback`) и сведения о
    /// сертификате, если в нём отказано.
    pub(crate) fn transport(
        error: &(dyn StdError + 'static),
        fallback: ErrorCode,
        request_id: &str,
    ) -> Self {
        let mut result = Self::new(classify(error).unwrap_or(fallback), describe(error))
            .with_request_id(request_id);
        result.certificate = certificate(error).map(Box::new);
        result
    }

    /// Добавляет request ID.
    #[must_use]
    pub fn with_request_id(mut self, request_id: &str) -> Self {
        self.request_id = Some(request_id.to_owned());
        self
    }

    /// Можно ли повторить операцию (spec `gateway-session`).
    #[must_use]
    pub const fn retryable(&self) -> bool {
        self.code.retryable()
    }

    /// Ошибка из ответа шлюза с неуспешным статусом.
    ///
    /// Тело — `Problem`; если его нет или код незнаком клиенту, код выбирается
    /// по HTTP-статусу.
    pub(crate) fn from_response(
        status: u16,
        retry_after_header: Option<u64>,
        body: &[u8],
        request_id: &str,
    ) -> Self {
        let problem = serde_json::from_slice::<ProblemBody>(body).ok();
        let code = problem
            .as_ref()
            .and_then(|p| code_by_name(&p.code))
            .unwrap_or_else(|| code_by_status(status));
        let message = problem
            .as_ref()
            .map_or_else(|| format!("HTTP {status}"), |p| p.message.clone());
        let mut error = Self::new(code, message);
        error.status = Some(status);
        error.request_id = Some(
            problem
                .as_ref()
                .and_then(|p| p.request_id.clone())
                .unwrap_or_else(|| request_id.to_owned()),
        );
        error.retry_after = problem
            .as_ref()
            .and_then(|p| p.retry_after)
            .or(retry_after_header);
        if let Some(problem) = problem {
            if let (Some(min_client_version), Some(api_versions)) =
                (problem.min_client_version, problem.api_versions)
            {
                error.requirement = Some(Box::new(VersionRequirement {
                    min_client_version,
                    api_versions,
                }));
            }
            error.fields = problem.fields;
        }
        error
    }

    /// Нарушение протокола: ответ не соответствует контракту.
    pub(crate) fn protocol(message: impl Into<String>, request_id: &str) -> Self {
        Self::new(ErrorCode::ProtocolViolation, message).with_request_id(request_id)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProblemBody {
    code: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    retry_after: Option<u64>,
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    fields: Vec<FieldError>,
    #[serde(default)]
    min_client_version: Option<String>,
    #[serde(default)]
    api_versions: Option<VersionRange>,
}

fn code_by_name(name: &str) -> Option<ErrorCode> {
    ErrorCode::ALL.iter().copied().find(|c| c.as_str() == name)
}

const fn code_by_status(status: u16) -> ErrorCode {
    match status {
        400 | 422 => ErrorCode::ValidationFailed,
        401 => ErrorCode::AuthRequired,
        403 => ErrorCode::PermissionDenied,
        404 => ErrorCode::NotFound,
        407 => ErrorCode::ProxyFailed,
        408 | 504 => ErrorCode::NetworkTimeout,
        429 => ErrorCode::RateLimited,
        502 | 503 => ErrorCode::GatewayUnavailable,
        _ => ErrorCode::ProtocolViolation,
    }
}

/// Код сбоя транспорта по цепочке причин; `None` — причина не распознана.
pub(crate) fn classify(error: &(dyn StdError + 'static)) -> Option<ErrorCode> {
    let mut current = Some(error);
    while let Some(e) = current {
        if let Some(code) = classify_one(e) {
            return Some(code);
        }
        current = e.source();
    }
    None
}

fn classify_one(error: &(dyn StdError + 'static)) -> Option<ErrorCode> {
    if let Some(e) = error.downcast_ref::<rustls::Error>() {
        if let Some(rejected) = CertificateRejected::find(e) {
            return Some(rejected.code);
        }
        return Some(match e {
            rustls::Error::InvalidCertificate(_)
            | rustls::Error::NoCertificatesPresented
            | rustls::Error::UnsupportedNameType => ErrorCode::TlsUntrusted,
            // Алерты о сертификате сервер шлёт только про клиентский (mTLS).
            rustls::Error::AlertReceived(alert) => match alert {
                rustls::AlertDescription::CertificateRequired => ErrorCode::AuthRequired,
                rustls::AlertDescription::BadCertificate
                | rustls::AlertDescription::UnsupportedCertificate
                | rustls::AlertDescription::CertificateRevoked
                | rustls::AlertDescription::CertificateExpired
                | rustls::AlertDescription::CertificateUnknown
                | rustls::AlertDescription::UnknownCA
                | rustls::AlertDescription::AccessDenied => ErrorCode::AuthCertificateInvalid,
                _ => ErrorCode::ConnectionLost,
            },
            _ => ErrorCode::ConnectionLost,
        });
    }
    if let Some(e) = error.downcast_ref::<io::Error>() {
        // `io::Error::source` пропускает вложенную ошибку, поэтому смотрим её явно.
        if let Some(code) = e.get_ref().and_then(|inner| classify(inner)) {
            return Some(code);
        }
        return match e.kind() {
            io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::AddrNotAvailable => Some(ErrorCode::NetworkUnreachable),
            io::ErrorKind::TimedOut => Some(ErrorCode::NetworkTimeout),
            io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof => Some(ErrorCode::ConnectionLost),
            _ => None,
        };
    }
    // hyper-util не экспортирует типы ошибок резолвера и туннеля, только текст.
    let text = error.to_string();
    if text.starts_with("dns error") {
        return Some(ErrorCode::NetworkDns);
    }
    text.starts_with("tunnel error")
        .then_some(ErrorCode::ProxyFailed)
}

/// Сертификат, в котором отказала проверка (из цепочки причин).
pub(crate) fn certificate(error: &(dyn StdError + 'static)) -> Option<CertificateInfo> {
    let mut current = Some(error);
    while let Some(e) = current {
        if let Some(rejected) = e
            .downcast_ref::<rustls::Error>()
            .and_then(CertificateRejected::find)
        {
            return rejected.certificate.clone();
        }
        if let Some(inner) = e.downcast_ref::<io::Error>().and_then(io::Error::get_ref)
            && let Some(found) = certificate(inner)
        {
            return Some(found);
        }
        current = e.source();
    }
    None
}

/// Текст ошибки со всей цепочкой причин.
pub(crate) fn describe(error: &(dyn StdError + 'static)) -> String {
    let mut text = error.to_string();
    let mut current = error.source();
    while let Some(e) = current {
        let part = e.to_string();
        if !text.contains(&part) {
            text.push_str(": ");
            text.push_str(&part);
        }
        current = e.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn problem_code_is_taken_from_body() {
        let body = br#"{"code":"RATE_LIMITED","message":"slow down","retryable":true,
            "retryAfter":3,"requestId":"0b5f3c1e-2d4a-4e8f-9a1b-6c7d8e9f0a1b"}"#;
        let error = GatewayError::from_response(429, None, body, "local");
        assert_eq!(error.code, ErrorCode::RateLimited);
        assert_eq!(error.retry_after, Some(3));
        assert_eq!(
            error.request_id.as_deref(),
            Some("0b5f3c1e-2d4a-4e8f-9a1b-6c7d8e9f0a1b")
        );
        assert!(error.retryable());
    }

    #[test]
    fn unknown_code_falls_back_to_status() {
        let body = br#"{"code":"SOMETHING_NEW","message":"?","retryable":false,"requestId":"x"}"#;
        let error = GatewayError::from_response(503, Some(7), body, "local");
        assert_eq!(error.code, ErrorCode::GatewayUnavailable);
        assert_eq!(error.retry_after, Some(7));
    }

    #[test]
    fn non_json_body_uses_status_and_local_request_id() {
        let error = GatewayError::from_response(401, None, b"<html>", "local-id");
        assert_eq!(error.code, ErrorCode::AuthRequired);
        assert_eq!(error.request_id.as_deref(), Some("local-id"));
    }

    #[test]
    fn io_errors_are_classified() {
        let refused = io::Error::from(io::ErrorKind::ConnectionRefused);
        assert_eq!(classify(&refused), Some(ErrorCode::NetworkUnreachable));
        let tls = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
        );
        assert_eq!(classify(&tls), Some(ErrorCode::TlsUntrusted));
    }
}
