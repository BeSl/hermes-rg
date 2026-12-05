//! Типы протокола шлюза по `contracts/gateway.openapi.yaml` и
//! `contracts/gateway.asyncapi.yaml`.
//!
//! Неизвестные поля ответов игнорируются: шлюз может добавлять поля в рамках
//! минорной версии протокола.

use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Диапазон версий протокола `MAJOR.MINOR`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionRange {
    /// Минимальная версия.
    pub min: String,
    /// Максимальная версия.
    pub max: String,
}

/// Требования шлюза из ответа `409 VERSION_INCOMPATIBLE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionRequirement {
    /// Минимальная версия клиента (SemVer).
    pub min_client_version: String,
    /// Версии протокола, которые поддерживает шлюз.
    pub api_versions: VersionRange,
}

/// Метод входа.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    /// Токен доступа.
    Token,
    /// Корпоративный SSO (OIDC).
    Oidc,
    /// Клиентский сертификат.
    Mtls,
}

/// Сведения о шлюзе из capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayInfo {
    /// Имя шлюза.
    pub name: String,
    /// Версия шлюза (SemVer).
    pub version: String,
}

/// Параметры IdP для корпоративного SSO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OidcParameters {
    /// Issuer.
    pub issuer: String,
    /// Client ID.
    pub client_id: String,
    /// Scopes.
    pub scopes: Vec<String>,
    /// Audience.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
}

/// Поддерживаемые методы входа.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthCapabilities {
    /// Методы входа.
    pub methods: Vec<AuthMethod>,
    /// Параметры OIDC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<OidcParameters>,
}

/// Функции шлюза.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Features {
    /// Отмена команд.
    pub cancel: bool,
    /// Восстановление потока по cursor.
    pub cursor: bool,
    /// Idempotency key.
    pub idempotency: bool,
}

/// Параметры heartbeat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Heartbeat {
    /// Интервал ping, с.
    pub interval_seconds: u32,
    /// Задержка, после которой сессия считается `degraded`, мс.
    pub degraded_latency_ms: u32,
}

/// Лимиты шлюза.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Limits {
    /// Запросов в секунду.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requests_per_second: Option<u32>,
}

/// `GET /v1/capabilities`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    /// Шлюз.
    pub gateway: GatewayInfo,
    /// Поддерживаемые версии протокола.
    pub api_versions: VersionRange,
    /// Минимальная версия клиента.
    pub min_client_version: String,
    /// Методы входа.
    pub auth: AuthCapabilities,
    /// Функции.
    pub features: Features,
    /// Heartbeat.
    pub heartbeat: Heartbeat,
    /// Темы потока.
    pub topics: Vec<String>,
    /// Лимиты.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<Limits>,
}

/// `POST /v1/handshake`: итог согласования версии.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Handshake {
    /// Выбранная версия протокола.
    pub api_version: String,
    /// Версия шлюза.
    pub gateway_version: String,
    /// ID сессии на шлюзе.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

/// `GET /v1/me`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CurrentUser {
    /// Субъект.
    pub subject: String,
    /// Отображаемое имя.
    pub display_name: String,
    /// Права.
    pub permissions: Vec<String>,
    /// Срок действия токена (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_expires_at: Option<String>,
}

/// Учётные данные для входа.
///
/// Клиентский сертификат (mTLS) задаётся в `GatewayConfig::client_certificate`:
/// он нужен уже в TLS-рукопожатии; если шлюз дополнительно требует токен,
/// он передаётся здесь.
#[derive(Debug, Clone)]
pub enum Credentials {
    /// Токен доступа (Bearer).
    Token(SecretString),
    /// Токены корпоративного SSO (OIDC); на шлюз отправляется access-токен.
    Oidc(crate::OidcTokens),
}

/// Уровень риска команды.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    /// Только чтение.
    Read,
    /// Изменение.
    Write,
    /// Необратимое изменение.
    Destructive,
}

/// Описание команды из каталога.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandDescriptor {
    /// Имя команды.
    pub name: String,
    /// Заголовок.
    pub title: String,
    /// Описание.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Категория.
    pub category: String,
    /// Уровень риска.
    pub risk: RiskLevel,
    /// Можно ли повторять без последствий.
    pub idempotent: bool,
    /// Поддерживает ли отмену.
    pub cancellable: bool,
    /// Выполняется ли асинхронно.
    #[serde(rename = "async")]
    pub asynchronous: bool,
    /// Разрешена ли текущему пользователю.
    pub allowed: bool,
    /// Почему запрещена.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied_reason: Option<String>,
    /// Нужные права.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_permissions: Vec<String>,
    /// Параметр для подтверждения `destructive`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_target: Option<String>,
    /// JSON Schema параметров.
    pub parameters: Value,
}

/// `GET /v1/commands`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandCatalog {
    /// Ревизия каталога.
    pub revision: String,
    /// Команды.
    pub commands: Vec<CommandDescriptor>,
}

/// Запрос выполнения команды.
#[derive(Debug, Clone, PartialEq)]
pub struct ExecuteCommand {
    /// Имя команды.
    pub command: String,
    /// Параметры.
    pub parameters: Map<String, Value>,
    /// Idempotency key (16–128 символов `[A-Za-z0-9_-]`).
    pub idempotency_key: String,
    /// `X-Request-Id`: тот же ID записывается в аудит (spec `audit-log`).
    pub request_id: String,
}

/// Статус выполнения.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecutionStatus {
    /// Принято.
    Accepted,
    /// Выполняется.
    Running,
    /// Успешно.
    Succeeded,
    /// Ошибка.
    Failed,
    /// Отменено.
    Cancelled,
    /// Итог неизвестен: шлюз прислал статус, которого клиент не знает.
    #[serde(other)]
    Unknown,
}

impl ExecutionStatus {
    /// Итоговый ли статус.
    #[must_use]
    pub const fn is_final(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }
}

/// Прогресс длительной команды.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Progress {
    /// Процент выполнения.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent: Option<f64>,
    /// Сообщение.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Выполнение команды.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Execution {
    /// ID выполнения.
    pub execution_id: String,
    /// Команда.
    pub command: String,
    /// Idempotency key.
    pub idempotency_key: String,
    /// Request ID исходного запроса.
    pub request_id: String,
    /// Статус.
    pub status: ExecutionStatus,
    /// Время создания.
    pub created_at: String,
    /// Время завершения.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    /// Прогресс.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<Progress>,
    /// Результат.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Ошибка выполнения (`Problem`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
}

/// Состояние компонента шлюза.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ComponentStatus {
    /// Работает.
    Ok,
    /// Работает с ограничениями.
    Degraded,
    /// Не работает.
    Down,
}

/// Компонент в диагностике.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    /// Имя.
    pub name: String,
    /// Состояние.
    pub status: ComponentStatus,
    /// Подробности.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// `GET /v1/diagnostics`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Diagnostics {
    /// Версия шлюза.
    pub gateway_version: String,
    /// Время работы, с.
    pub uptime_seconds: u64,
    /// Компоненты.
    pub components: Vec<Component>,
}

/// Тема и позиция, с которой продолжить поток.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopicCursor {
    /// Тема.
    pub topic: String,
    /// Последний полученный `sequence`; `None` — с текущей позиции.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<u64>,
}

impl TopicCursor {
    /// Тема с текущей позиции.
    #[must_use]
    pub fn live(topic: impl Into<String>) -> Self {
        Self {
            topic: topic.into(),
            cursor: None,
        }
    }

    /// Тема после `cursor`.
    #[must_use]
    pub fn after(topic: impl Into<String>, cursor: u64) -> Self {
        Self {
            topic: topic.into(),
            cursor: Some(cursor),
        }
    }
}

/// Подтверждённая подписка на тему.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopicSequence {
    /// Тема.
    pub topic: String,
    /// Текущий `sequence` темы на момент подписки.
    pub sequence: u64,
}

/// Уровень события.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Трассировка.
    Trace,
    /// Отладка.
    Debug,
    /// Информация.
    Info,
    /// Предупреждение.
    Warn,
    /// Ошибка.
    Error,
}

/// Событие темы.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    /// Тема.
    pub topic: String,
    /// Номер в пределах темы.
    pub sequence: u64,
    /// Время (RFC 3339).
    pub time: String,
    /// Источник.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Уровень.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<Level>,
    /// Связанный request ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Данные (не обезличены).
    #[serde(default)]
    pub data: Value,
}

/// Пропуск событий (`CURSOR_EXPIRED`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Gap {
    /// Тема.
    pub topic: String,
    /// Первый недоступный `sequence`.
    pub from_sequence: u64,
    /// Последний недоступный `sequence`.
    pub to_sequence: u64,
}

/// Ошибка, присланная в потоке.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamError {
    /// Код ошибки (строкой: шлюз может прислать незнакомый код).
    pub code: String,
    /// Описание.
    #[serde(default)]
    pub message: String,
    /// Можно ли повторить.
    #[serde(default)]
    pub retryable: bool,
    /// ID сообщения клиента, к которому относится ошибка.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
}

/// Сообщение потока для клиента.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum StreamMessage {
    /// Подписка подтверждена.
    #[serde(rename_all = "camelCase")]
    Subscribed {
        /// ID запроса подписки.
        reply_to: String,
        /// Темы.
        topics: Vec<TopicSequence>,
    },
    /// Событие.
    Event(Event),
    /// Пропуск событий.
    Gap(Gap),
    /// Ответ на heartbeat.
    #[serde(rename_all = "camelCase")]
    Pong {
        /// ID ping.
        reply_to: String,
    },
    /// Ошибка.
    Error(StreamError),
    /// Сообщение неизвестного типа (новая минорная версия протокола).
    #[serde(other)]
    Unknown,
}
