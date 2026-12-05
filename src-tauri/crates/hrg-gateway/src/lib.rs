//! `GatewayAdapter` и реализация REST/WSS (design.md D4).
//!
//! Трейт отделяет сессию и UI от транспорта: первая реализация —
//! [`RestGateway`] (HTTPS через `reqwest`, поток событий по WSS через
//! `tokio-tungstenite`) по контрактам `contracts/gateway.openapi.yaml` и
//! `contracts/gateway.asyncapi.yaml`. При утверждении gRPC добавляется ещё
//! одна реализация трейта без изменения UI.
//!
//! TLS (системные корни, SPKI pinning) и прокси (системный с PAC/WPAD или
//! явный) — design.md D5, модули `tls` и `proxy`.
//!
//! Корпоративный SSO (OIDC + PKCE, loopback-redirect) — модуль `oidc`;
//! клиентский сертификат (mTLS, хранилище Windows и PKCS#12) — `client_cert`.
//!
//! Машина состояний сессии — `hrg_core::session`, actor сессии — крейт
//! `hrg-session`. Вне этого модуля (задачи 5.6–5.9): heartbeat и
//! переподключение, обновление токена, дедупликация событий и буфер.

// `unsafe` разрешён только в FFI Windows: `proxy::winhttp` и `client_cert::windows`.
#![deny(unsafe_code)]

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use url::Url;

mod client_cert;
mod error;
mod oidc;
mod proxy;
mod rest;
mod stream;
mod tls;
pub mod types;

#[cfg(test)]
mod contract;

pub use client_cert::{
    CertificateSummary, Thumbprint, import_pkcs12, key_exportable, list_client_certificates,
    remove_client_certificate,
};
pub use error::{FieldError, GatewayError};
pub use oidc::{OidcLogin, OidcRefresher, OidcTokens, oidc_parameters};
pub use proxy::{ProxyCredentials, ProxyMode};
pub use rest::RestGateway;
pub use rustls::pki_types::CertificateDer;
pub use tls::{CertificateInfo, SpkiPin};
pub use types::*;

/// Результат операций адаптера.
pub type Result<T, E = GatewayError> = std::result::Result<T, E>;

/// Имя клиента в рукопожатии.
pub const CLIENT_NAME: &str = "hermes-rg";
/// Минимальная поддерживаемая версия протокола шлюза.
pub const API_VERSION_MIN: &str = "1.0";
/// Максимальная поддерживаемая версия протокола шлюза.
pub const API_VERSION_MAX: &str = "1.0";
/// Таймаут установления соединения по умолчанию.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Таймаут запроса по умолчанию.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Параметры подключения к шлюзу.
#[derive(Debug, Clone)]
pub struct GatewayConfig {
    /// Базовый URL шлюза (`https://…`; `http://…` — только для разработки).
    pub base_url: Url,
    /// Версия клиента (SemVer) для рукопожатия.
    pub client_version: String,
    /// Таймаут TCP- и TLS-соединения.
    pub connect_timeout: Duration,
    /// Таймаут запроса и ожидания подтверждения подписки.
    pub request_timeout: Duration,
    /// Дополнительные доверенные корневые сертификаты (поверх системных).
    pub extra_roots: Vec<CertificateDer<'static>>,
    /// Закреплённые ключи (SPKI SHA-256); пусто — без pinning. Ключ любого
    /// звена проверенной цепочки должен совпасть хотя бы с одним пином.
    pub pins: Vec<SpkiPin>,
    /// Прокси; по умолчанию — системные настройки.
    pub proxy: ProxyMode,
    /// Клиентский сертификат (mTLS) из `CurrentUser\My`; `None` — без него.
    pub client_certificate: Option<Thumbprint>,
}

impl GatewayConfig {
    /// Параметры с таймаутами по умолчанию, системными корнями и системным прокси.
    #[must_use]
    pub fn new(base_url: Url, client_version: impl Into<String>) -> Self {
        Self {
            base_url,
            client_version: client_version.into(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            extra_roots: Vec::new(),
            pins: Vec::new(),
            proxy: ProxyMode::default(),
            client_certificate: None,
        }
    }
}

/// Итог подписки на темы.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscribeOutcome {
    /// Подтверждённые темы и их текущий `sequence`.
    pub confirmed: Vec<TopicSequence>,
    /// Отклонённые темы (ошибки с `replyTo` запроса подписки).
    pub rejected: Vec<StreamError>,
}

/// Открытый поток событий с первой подпиской.
#[derive(Debug)]
pub struct Subscription {
    /// Итог первой подписки.
    pub outcome: SubscribeOutcome,
    /// Поток.
    pub stream: Box<dyn EventStream>,
}

/// Поток событий шлюза.
#[async_trait]
pub trait EventStream: Send + fmt::Debug {
    /// Следующее сообщение. `None` — шлюз закрыл поток штатно; ошибка
    /// `CONNECTION_LOST` — обрыв.
    async fn next(&mut self) -> Option<Result<StreamMessage>>;

    /// Добавляет темы в подписку и ждёт подтверждения.
    ///
    /// Сообщения, пришедшие до подтверждения, возвращает [`EventStream::next`].
    ///
    /// # Errors
    /// Обрыв, таймаут или нарушение протокола.
    async fn subscribe(&mut self, topics: &[TopicCursor]) -> Result<SubscribeOutcome>;

    /// Отписывается от тем (без подтверждения).
    ///
    /// # Errors
    /// Обрыв.
    async fn unsubscribe(&mut self, topics: &[String]) -> Result<()>;

    /// Отправляет heartbeat и возвращает его ID; ответ — [`StreamMessage::Pong`].
    ///
    /// # Errors
    /// Обрыв.
    async fn ping(&mut self) -> Result<String>;

    /// Закрывает поток штатно.
    ///
    /// # Errors
    /// Обрыв.
    async fn close(&mut self) -> Result<()>;
}

/// Адаптер шлюза (design.md D4).
///
/// Порядок использования: [`capabilities`](GatewayAdapter::capabilities) →
/// [`authenticate`](GatewayAdapter::authenticate) →
/// [`connect`](GatewayAdapter::connect) (согласование версии) → остальные вызовы.
#[async_trait]
pub trait GatewayAdapter: Send + Sync + fmt::Debug {
    /// Возможности шлюза; не требует входа.
    ///
    /// # Errors
    /// Сеть, TLS или ответ не по контракту.
    async fn capabilities(&self) -> Result<Capabilities>;

    /// Запоминает учётные данные для следующих запросов.
    ///
    /// # Errors
    /// Метод входа не поддерживается реализацией.
    async fn authenticate(&self, credentials: Credentials) -> Result<()>;

    /// Рукопожатие: согласует версию протокола (spec `version-compatibility`).
    ///
    /// # Errors
    /// `VERSION_INCOMPATIBLE`, ошибки входа, сеть.
    async fn connect(&self) -> Result<Handshake>;

    /// Текущий пользователь и его права.
    ///
    /// # Errors
    /// Ошибки входа, сеть.
    async fn current_user(&self) -> Result<CurrentUser>;

    /// Выход: шлюз отзывает токен, адаптер забывает учётные данные.
    ///
    /// # Errors
    /// Сеть; учётные данные забываются в любом случае.
    async fn logout(&self) -> Result<()>;

    /// Каталог команд.
    ///
    /// # Errors
    /// Ошибки входа, сеть.
    async fn commands(&self) -> Result<CommandCatalog>;

    /// Выполняет команду с idempotency key и request ID из запроса.
    ///
    /// # Errors
    /// Ошибки шлюза (`VALIDATION_FAILED`, `PERMISSION_DENIED`,
    /// `IDEMPOTENCY_CONFLICT`…) или обрыв, после которого итог неизвестен.
    async fn execute(&self, request: ExecuteCommand) -> Result<Execution>;

    /// Статус выполнения по ID.
    ///
    /// # Errors
    /// `NOT_FOUND`, сеть.
    async fn command_status(&self, execution_id: &str) -> Result<Execution>;

    /// Выполнение по idempotency key; `None` — шлюз его не получал.
    ///
    /// # Errors
    /// Сеть.
    async fn find_execution(&self, idempotency_key: &str) -> Result<Option<Execution>>;

    /// Отменяет выполнение.
    ///
    /// # Errors
    /// `COMMAND_NOT_CANCELLABLE`, `NOT_FOUND`, сеть.
    async fn cancel(&self, execution_id: &str) -> Result<Execution>;

    /// Открывает поток событий без подписок (heartbeat работает сразу).
    ///
    /// # Errors
    /// Ошибки входа, сеть, TLS.
    async fn open_stream(&self) -> Result<Box<dyn EventStream>>;

    /// Открывает поток событий и подписывается на темы.
    ///
    /// # Errors
    /// Ошибки входа, сеть, TLS.
    async fn subscribe(&self, topics: &[TopicCursor]) -> Result<Subscription>;

    /// Диагностика шлюза.
    ///
    /// # Errors
    /// Ошибки входа, сеть.
    async fn diagnostics(&self) -> Result<Diagnostics>;
}

/// Обновление токенов корпоративного SSO по refresh-токену.
///
/// Реализация — [`OidcRefresher`]; трейт позволяет сессии не зависеть от IdP.
#[async_trait]
pub trait TokenRefresher: Send + Sync + fmt::Debug {
    /// Новые токены вместо `tokens`.
    ///
    /// # Errors
    /// `AUTH_TOKEN_EXPIRED` — обновить нечем; `AUTH_FAILED` — IdP отклонил
    /// обновление; сетевые коды — IdP недоступен.
    async fn refresh(&self, tokens: &OidcTokens) -> Result<OidcTokens>;
}

/// Новый request ID (UUID v4).
#[must_use]
pub fn new_request_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Версия протокола `MAJOR.MINOR`.
fn parse_api_version(value: &str) -> Option<(u32, u32)> {
    let (major, minor) = value.split_once('.')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// Версия SemVer `MAJOR.MINOR.PATCH` (суффиксы `-…`/`+…` не учитываются).
fn parse_semver(value: &str) -> Option<(u64, u64, u64)> {
    let core = value.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let version = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    parts.next().is_none().then_some(version)
}

/// Диапазон версий протокола, который поддерживает клиент.
#[must_use]
pub fn client_api_versions() -> VersionRange {
    VersionRange {
        min: API_VERSION_MIN.to_owned(),
        max: API_VERSION_MAX.to_owned(),
    }
}

/// Наибольшая общая версия протокола двух диапазонов; `None` — общей нет
/// (spec `version-compatibility`, «Согласование версий»).
#[must_use]
pub fn highest_common_api_version(a: &VersionRange, b: &VersionRange) -> Option<String> {
    let (a_min, a_max) = (parse_api_version(&a.min)?, parse_api_version(&a.max)?);
    let (b_min, b_max) = (parse_api_version(&b.min)?, parse_api_version(&b.max)?);
    let high = a_max.min(b_max);
    (high >= a_min.max(b_min)).then(|| format!("{}.{}", high.0, high.1))
}

/// Понятная оператору причина несовместимости: нужная версия и что делать.
#[must_use]
pub fn incompatibility_message(client_version: &str, requirement: &VersionRequirement) -> String {
    let required = &requirement.min_client_version;
    let outdated = match (parse_semver(client_version), parse_semver(required)) {
        (Some(installed), Some(required)) => installed < required,
        _ => false,
    };
    if outdated {
        return format!(
            "Шлюз требует Hermes RG версии {required} или новее, установлена {client_version}. \
             Обновите приложение."
        );
    }
    let gateway = &requirement.api_versions;
    let gateway_older = matches!(
        (parse_api_version(&gateway.max), parse_api_version(API_VERSION_MIN)),
        (Some(theirs), Some(ours)) if theirs < ours
    );
    let advice = if gateway_older {
        "Обновите шлюз или используйте совместимую версию Hermes RG."
    } else {
        "Обновите Hermes RG."
    };
    format!(
        "Нет общей версии протокола: шлюз поддерживает {}–{}, Hermes RG — \
         {API_VERSION_MIN}–{API_VERSION_MAX}. {advice}",
        gateway.min, gateway.max
    )
}

/// Поддерживает ли клиент версию протокола, выбранную шлюзом.
fn api_version_supported(value: &str) -> bool {
    match (
        parse_api_version(value),
        parse_api_version(API_VERSION_MIN),
        parse_api_version(API_VERSION_MAX),
    ) {
        (Some(v), Some(min), Some(max)) => min <= v && v <= max,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_version_range_is_checked() {
        assert!(api_version_supported("1.0"));
        assert!(!api_version_supported("2.0"));
        assert!(!api_version_supported("0.9"));
        assert!(!api_version_supported("1"));
    }

    fn range(min: &str, max: &str) -> VersionRange {
        VersionRange {
            min: min.to_owned(),
            max: max.to_owned(),
        }
    }

    #[test]
    fn highest_common_version_is_chosen() {
        assert_eq!(
            highest_common_api_version(&range("1.0", "1.4"), &range("1.2", "2.0")).as_deref(),
            Some("1.4")
        );
        assert_eq!(
            highest_common_api_version(&range("1.0", "1.10"), &range("1.9", "1.12")).as_deref(),
            Some("1.10")
        );
        assert_eq!(
            highest_common_api_version(&range("1.0", "1.0"), &range("2.0", "2.1")),
            None
        );
        assert_eq!(
            highest_common_api_version(&range("x", "1.0"), &range("1.0", "1.0")),
            None
        );
    }

    #[test]
    fn outdated_client_message_names_required_version() {
        let requirement = VersionRequirement {
            min_client_version: "1.4.0".to_owned(),
            api_versions: range("1.0", "1.0"),
        };
        let message = incompatibility_message("1.2.0", &requirement);
        assert!(message.contains("1.4.0"), "{message}");
        assert!(message.contains("1.2.0"), "{message}");
        assert!(message.contains("Обновите приложение"), "{message}");
    }

    #[test]
    fn no_common_protocol_message_names_ranges() {
        let newer = VersionRequirement {
            min_client_version: "0.1.0".to_owned(),
            api_versions: range("2.0", "2.1"),
        };
        let message = incompatibility_message("0.1.0", &newer);
        assert!(message.contains("2.0–2.1"), "{message}");
        assert!(message.contains("Обновите Hermes RG"), "{message}");
        let older = VersionRequirement {
            api_versions: range("0.5", "0.9"),
            ..newer
        };
        assert!(incompatibility_message("0.1.0", &older).contains("Обновите шлюз"));
    }

    #[test]
    fn request_id_is_uuid() {
        assert!(uuid::Uuid::parse_str(&new_request_id()).is_ok());
    }
}
