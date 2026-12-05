//! Конфигурация rustls для REST и WSS (design.md D5).
//!
//! Сертификат шлюза проверяется системным верификатором
//! (`rustls-platform-verifier`: хранилище Windows, включая корпоративные CA из
//! GPO). Дополнительные корни профиля добавляются поверх системных.
//! SPKI pinning и прокси — задача 5.2.

use std::sync::Arc;

use hrg_core::ErrorCode;
use rustls::ClientConfig;
use rustls::pki_types::CertificateDer;
use rustls_platform_verifier::Verifier;

use crate::GatewayError;

/// Общая конфигурация TLS-клиента.
///
/// # Errors
/// Не удалось открыть системное хранилище сертификатов или собрать конфигурацию.
pub(crate) fn client_config(
    extra_roots: &[CertificateDer<'static>],
) -> Result<Arc<ClientConfig>, GatewayError> {
    // ring устарел в rustls 0.23.48 из-за отсутствия постквантовых алгоритмов,
    // но aws-lc на Windows требует CMake и NASM.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let internal = |e: rustls::Error| GatewayError::new(ErrorCode::Internal, format!("TLS: {e}"));
    let verifier = if extra_roots.is_empty() {
        Verifier::new(Arc::clone(&provider))
    } else {
        Verifier::new_with_extra_roots(extra_roots.iter().cloned(), Arc::clone(&provider))
    }
    .map_err(internal)?;
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(internal)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Ok(Arc::new(config))
}
