//! Машина состояний сессии со шлюзом (spec `gateway-session`, design.md D2).
//!
//! Машина чистая: время перехода передаёт вызывающий, поэтому все переходы
//! проверяются unit-тестами без сети и часов. Actor сессии (крейт
//! `hrg-session`) переводит результаты обращений к шлюзу в [`SessionEvent`].
//!
//! UI получает [`SessionSnapshot`] с ревизией, затем [`SessionDelta`] — по
//! одной на переход. Ревизия растёт на 1 с каждым переходом; если UI видит
//! пропуск ([`RevisionGap`]), он запрашивает снимок заново.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ErrorCode;

/// Состояние сессии.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    /// Соединения нет, попыток нет.
    Disconnected,
    /// Устанавливается соединение (TCP, TLS, возможности шлюза).
    Connecting,
    /// Вход и согласование версии протокола.
    Authenticating,
    /// Сессия работает.
    Connected,
    /// Сессия работает, но задержка выше порога шлюза.
    Degraded,
    /// Соединение потеряно, ждём следующей попытки.
    Reconnecting,
    /// Нужен повторный вход; автоматических повторов нет.
    AuthRequired,
    /// Версия протокола не согласована; автоматических повторов нет.
    Incompatible,
    /// Ошибка подключения; автоматических повторов нет.
    Failed,
}

impl SessionState {
    /// Все состояния.
    pub const ALL: [Self; 9] = [
        Self::Disconnected,
        Self::Connecting,
        Self::Authenticating,
        Self::Connected,
        Self::Degraded,
        Self::Reconnecting,
        Self::AuthRequired,
        Self::Incompatible,
        Self::Failed,
    ];

    /// Имя состояния (как в JSON).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::Authenticating => "authenticating",
            Self::Connected => "connected",
            Self::Degraded => "degraded",
            Self::Reconnecting => "reconnecting",
            Self::AuthRequired => "auth_required",
            Self::Incompatible => "incompatible",
            Self::Failed => "failed",
        }
    }

    /// Есть соединение или идёт попытка его установить. Такая сессия
    /// занимает место в лимите одновременных сессий.
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(
            self,
            Self::Connecting
                | Self::Authenticating
                | Self::Connected
                | Self::Degraded
                | Self::Reconnecting
        )
    }

    /// Можно ли начать подключение оператором из этого состояния.
    #[must_use]
    pub const fn can_connect(self) -> bool {
        matches!(
            self,
            Self::Disconnected | Self::AuthRequired | Self::Incompatible | Self::Failed
        )
    }
}

impl fmt::Display for SessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Конечное состояние для ошибки, после которой автоматических повторов нет.
#[must_use]
pub const fn terminal_state_for(code: ErrorCode) -> SessionState {
    match code {
        ErrorCode::AuthRequired
        | ErrorCode::AuthTokenExpired
        | ErrorCode::AuthFailed
        | ErrorCode::AuthCertificateInvalid => SessionState::AuthRequired,
        ErrorCode::VersionIncompatible => SessionState::Incompatible,
        _ => SessionState::Failed,
    }
}

/// Функция шлюза, которой может не быть в согласованной версии протокола
/// (spec `version-compatibility`, «Учёт возможностей шлюза»).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayFeature {
    /// Отмена команд.
    Cancel,
    /// Продолжение потока событий по cursor после обрыва.
    Cursor,
    /// Защита от повторного выполнения команд (idempotency key).
    Idempotency,
}

impl GatewayFeature {
    /// Все функции.
    pub const ALL: [Self; 3] = [Self::Cancel, Self::Cursor, Self::Idempotency];

    /// Пояснение для отключённого элемента интерфейса.
    #[must_use]
    pub const fn unsupported_hint(self) -> &'static str {
        match self {
            Self::Cancel => "Шлюз не поддерживает отмену",
            Self::Cursor => "Шлюз не поддерживает продолжение потока событий после обрыва",
            Self::Idempotency => "Шлюз не поддерживает защиту от повторного выполнения команд",
        }
    }
}

/// Функции шлюза в согласованной версии протокола.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayFeatures {
    /// Отмена команд.
    pub cancel: bool,
    /// Продолжение потока по cursor.
    pub cursor: bool,
    /// Idempotency key.
    pub idempotency: bool,
}

impl GatewayFeatures {
    /// Поддерживает ли шлюз функцию.
    #[must_use]
    pub const fn supports(self, feature: GatewayFeature) -> bool {
        match feature {
            GatewayFeature::Cancel => self.cancel,
            GatewayFeature::Cursor => self.cursor,
            GatewayFeature::Idempotency => self.idempotency,
        }
    }

    /// Проверка перед использованием функции.
    ///
    /// # Errors
    /// Функции нет — пояснение для оператора
    /// ([`GatewayFeature::unsupported_hint`]).
    pub const fn require(self, feature: GatewayFeature) -> Result<(), &'static str> {
        if self.supports(feature) {
            Ok(())
        } else {
            Err(feature.unsupported_hint())
        }
    }
}

/// Событие, меняющее состояние сессии.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// Оператор нажал «Подключить» (или автоподключение при запуске).
    Connect,
    /// Шлюз доступен: TLS установлен, возможности получены.
    TransportReady,
    /// Вход и согласование версии выполнены.
    Authenticated {
        /// Версия шлюза из рукопожатия.
        gateway_version: String,
        /// Согласованная версия протокола (наибольшая общая).
        api_version: String,
        /// Функции шлюза в согласованной версии.
        features: GatewayFeatures,
    },
    /// Попытка подключения не удалась.
    ConnectFailed {
        /// Код ошибки.
        code: ErrorCode,
        /// Понятный текст причины.
        message: String,
        /// Задержка до следующей попытки, мс; учитывается, только если
        /// ошибка ведёт в `reconnecting`.
        retry_delay_ms: u64,
    },
    /// Задержка heartbeat выше порога шлюза.
    LatencyHigh,
    /// Задержка вернулась в норму.
    LatencyNormal,
    /// Установленное соединение потеряно (обрыв, `HEARTBEAT_TIMEOUT`,
    /// истёкший токен).
    ConnectionLost {
        /// Код ошибки.
        code: ErrorCode,
        /// Понятный текст причины.
        message: String,
        /// Задержка до следующей попытки, мс; учитывается, только если
        /// ошибка ведёт в `reconnecting`.
        retry_delay_ms: u64,
    },
    /// Началась очередная попытка переподключения (по таймеру или по
    /// кнопке «Повторить сейчас»).
    RetryStarted,
    /// Оператор нажал «Отключить» или «Отменить» переподключение.
    Disconnect,
}

impl SessionEvent {
    /// Имя события для сообщений об ошибках.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::TransportReady => "transport_ready",
            Self::Authenticated { .. } => "authenticated",
            Self::ConnectFailed { .. } => "connect_failed",
            Self::LatencyHigh => "latency_high",
            Self::LatencyNormal => "latency_normal",
            Self::ConnectionLost { .. } => "connection_lost",
            Self::RetryStarted => "retry_started",
            Self::Disconnect => "disconnect",
        }
    }
}

/// Причина перехода, которую видит интерфейс.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransitionCause {
    /// Оператор начал подключение.
    OperatorConnect,
    /// Оператор отключил сессию или отменил переподключение.
    OperatorDisconnect,
    /// Шлюз доступен.
    TransportReady,
    /// Вход выполнен.
    Authenticated,
    /// Задержка выше порога.
    LatencyHigh,
    /// Задержка в норме.
    LatencyNormal,
    /// Очередная попытка переподключения.
    Retry,
    /// Ошибка; код — в [`SessionSnapshot::error`] и [`SessionDelta::error`].
    Error,
}

/// Снимок состояния сессии.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSnapshot {
    /// ID профиля сессии.
    pub profile_id: String,
    /// Номер ревизии: 0 у новой сессии, +1 за каждый переход.
    pub revision: u64,
    /// Состояние.
    pub state: SessionState,
    /// Причина последнего перехода.
    pub cause: Option<TransitionCause>,
    /// Код ошибки последнего перехода (для `failed`, `auth_required`,
    /// `incompatible`, `reconnecting`).
    pub error: Option<ErrorCode>,
    /// Понятный текст причины ошибки.
    pub message: Option<String>,
    /// Время последнего перехода (мс с начала эпохи Unix).
    pub changed_at_ms: u64,
    /// Время подключения (мс с начала эпохи Unix); есть в `connected` и `degraded`.
    pub connected_at_ms: Option<u64>,
    /// Версия шлюза из последнего успешного рукопожатия.
    pub gateway_version: Option<String>,
    /// Версия протокола, согласованная в последнем успешном рукопожатии.
    pub api_version: Option<String>,
    /// Функции шлюза в согласованной версии протокола.
    pub features: Option<GatewayFeatures>,
    /// Номер текущей попытки переподключения; 0 вне переподключения.
    pub reconnect_attempt: u32,
    /// Время следующей попытки (мс с начала эпохи Unix); есть в `reconnecting`.
    pub next_retry_at_ms: Option<u64>,
}

impl SessionSnapshot {
    /// Снимок новой сессии.
    #[must_use]
    pub fn new(profile_id: impl Into<String>, at_ms: u64) -> Self {
        Self {
            profile_id: profile_id.into(),
            revision: 0,
            state: SessionState::Disconnected,
            cause: None,
            error: None,
            message: None,
            changed_at_ms: at_ms,
            connected_at_ms: None,
            gateway_version: None,
            api_version: None,
            features: None,
            reconnect_attempt: 0,
            next_retry_at_ms: None,
        }
    }

    /// Применяет дельту, полученную после этого снимка.
    ///
    /// Возвращает `false` для уже учтённой дельты (ревизия не больше
    /// текущей) — её можно пропустить.
    ///
    /// # Errors
    /// [`RevisionGap`], если пропущена хотя бы одна ревизия или дельта
    /// относится к другой сессии: нужен новый снимок.
    pub fn apply_delta(&mut self, delta: &SessionDelta) -> Result<bool, RevisionGap> {
        if delta.profile_id != self.profile_id {
            return Err(RevisionGap {
                expected: self.revision + 1,
                received: delta.revision,
            });
        }
        if delta.revision <= self.revision {
            return Ok(false);
        }
        if delta.revision != self.revision + 1 {
            return Err(RevisionGap {
                expected: self.revision + 1,
                received: delta.revision,
            });
        }
        self.revision = delta.revision;
        self.state = delta.to;
        self.cause = Some(delta.cause);
        self.error = delta.error;
        self.message.clone_from(&delta.message);
        self.changed_at_ms = delta.at_ms;
        self.connected_at_ms = delta.connected_at_ms;
        self.gateway_version.clone_from(&delta.gateway_version);
        self.api_version.clone_from(&delta.api_version);
        self.features = delta.features;
        self.reconnect_attempt = delta.reconnect_attempt;
        self.next_retry_at_ms = delta.next_retry_at_ms;
        Ok(true)
    }
}

/// Дельта: один переход состояния.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionDelta {
    /// ID профиля сессии.
    pub profile_id: String,
    /// Ревизия после перехода.
    pub revision: u64,
    /// Состояние до перехода.
    pub from: SessionState,
    /// Состояние после перехода.
    pub to: SessionState,
    /// Причина перехода.
    pub cause: TransitionCause,
    /// Код ошибки (если причина — ошибка).
    pub error: Option<ErrorCode>,
    /// Понятный текст причины ошибки.
    pub message: Option<String>,
    /// Время перехода (мс с начала эпохи Unix).
    pub at_ms: u64,
    /// Время подключения после перехода.
    pub connected_at_ms: Option<u64>,
    /// Версия шлюза после перехода.
    pub gateway_version: Option<String>,
    /// Согласованная версия протокола после перехода.
    pub api_version: Option<String>,
    /// Функции шлюза после перехода.
    pub features: Option<GatewayFeatures>,
    /// Номер попытки переподключения после перехода.
    pub reconnect_attempt: u32,
    /// Время следующей попытки после перехода.
    pub next_retry_at_ms: Option<u64>,
}

/// Пропуск ревизии: UI должен запросить снимок заново.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevisionGap {
    /// Ожидаемая ревизия.
    pub expected: u64,
    /// Полученная ревизия.
    pub received: u64,
}

impl fmt::Display for RevisionGap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "пропуск ревизии сессии: ожидалась {}, получена {}",
            self.expected, self.received
        )
    }
}

impl std::error::Error for RevisionGap {}

/// Событие недопустимо в текущем состоянии; состояние не меняется.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTransition {
    /// Текущее состояние.
    pub state: SessionState,
    /// Имя события.
    pub event: &'static str,
}

impl fmt::Display for InvalidTransition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "событие {} недопустимо в состоянии {}",
            self.event, self.state
        )
    }
}

impl std::error::Error for InvalidTransition {}

/// Машина состояний одной сессии.
#[derive(Debug, Clone)]
pub struct SessionMachine {
    snapshot: SessionSnapshot,
}

impl SessionMachine {
    /// Новая сессия в состоянии `disconnected`.
    #[must_use]
    pub fn new(profile_id: impl Into<String>, at_ms: u64) -> Self {
        Self {
            snapshot: SessionSnapshot::new(profile_id, at_ms),
        }
    }

    /// Текущий снимок.
    #[must_use]
    pub const fn snapshot(&self) -> &SessionSnapshot {
        &self.snapshot
    }

    /// Текущее состояние.
    #[must_use]
    pub const fn state(&self) -> SessionState {
        self.snapshot.state
    }

    /// Применяет событие и возвращает дельту перехода.
    ///
    /// # Errors
    /// [`InvalidTransition`], если событие недопустимо в текущем состоянии;
    /// снимок и ревизия при этом не меняются.
    pub fn apply(
        &mut self,
        event: SessionEvent,
        at_ms: u64,
    ) -> Result<SessionDelta, InvalidTransition> {
        use SessionState as S;

        let from = self.snapshot.state;
        let invalid = InvalidTransition {
            state: from,
            event: event.name(),
        };
        let retrying = self.snapshot.reconnect_attempt > 0;
        let mut next = self.snapshot.clone();
        next.error = None;
        next.message = None;
        next.next_retry_at_ms = None;
        let cause = match (from, event) {
            (state, SessionEvent::Connect) if state.can_connect() => {
                next.state = S::Connecting;
                next.reconnect_attempt = 0;
                next.connected_at_ms = None;
                TransitionCause::OperatorConnect
            }
            (S::Connecting, SessionEvent::TransportReady) => {
                next.state = S::Authenticating;
                TransitionCause::TransportReady
            }
            (
                S::Authenticating,
                SessionEvent::Authenticated {
                    gateway_version,
                    api_version,
                    features,
                },
            ) => {
                next.state = S::Connected;
                next.connected_at_ms = Some(at_ms);
                next.gateway_version = Some(gateway_version);
                next.api_version = Some(api_version);
                next.features = Some(features);
                next.reconnect_attempt = 0;
                TransitionCause::Authenticated
            }
            (
                S::Connecting | S::Authenticating,
                SessionEvent::ConnectFailed {
                    code,
                    message,
                    retry_delay_ms,
                },
            ) => {
                // Во время переподключения повторяемая ошибка возвращает в
                // ожидание следующей попытки; первое подключение не повторяется.
                next.state = if retrying && code.retryable() {
                    next.next_retry_at_ms = Some(at_ms.saturating_add(retry_delay_ms));
                    S::Reconnecting
                } else {
                    next.reconnect_attempt = 0;
                    terminal_state_for(code)
                };
                next.error = Some(code);
                next.message = Some(message);
                TransitionCause::Error
            }
            (S::Connected, SessionEvent::LatencyHigh) => {
                next.state = S::Degraded;
                TransitionCause::LatencyHigh
            }
            (S::Degraded, SessionEvent::LatencyNormal) => {
                next.state = S::Connected;
                TransitionCause::LatencyNormal
            }
            (
                S::Connected | S::Degraded,
                SessionEvent::ConnectionLost {
                    code,
                    message,
                    retry_delay_ms,
                },
            ) => {
                next.state = if code.retryable() {
                    next.next_retry_at_ms = Some(at_ms.saturating_add(retry_delay_ms));
                    S::Reconnecting
                } else {
                    terminal_state_for(code)
                };
                next.connected_at_ms = None;
                next.reconnect_attempt = 0;
                next.error = Some(code);
                next.message = Some(message);
                TransitionCause::Error
            }
            (S::Reconnecting, SessionEvent::RetryStarted) => {
                next.state = S::Connecting;
                next.reconnect_attempt = self.snapshot.reconnect_attempt.saturating_add(1);
                TransitionCause::Retry
            }
            (state, SessionEvent::Disconnect) if state != S::Disconnected => {
                next.state = S::Disconnected;
                next.connected_at_ms = None;
                next.reconnect_attempt = 0;
                TransitionCause::OperatorDisconnect
            }
            _ => return Err(invalid),
        };
        next.revision = self.snapshot.revision + 1;
        next.cause = Some(cause);
        next.changed_at_ms = at_ms;
        let delta = SessionDelta {
            profile_id: next.profile_id.clone(),
            revision: next.revision,
            from,
            to: next.state,
            cause,
            error: next.error,
            message: next.message.clone(),
            at_ms,
            connected_at_ms: next.connected_at_ms,
            gateway_version: next.gateway_version.clone(),
            api_version: next.api_version.clone(),
            features: next.features,
            reconnect_attempt: next.reconnect_attempt,
            next_retry_at_ms: next.next_retry_at_ms,
        };
        self.snapshot = next;
        Ok(delta)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use SessionState as S;

    /// Отправная точка перехода: состояние и то, как в него пришли.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Setup {
        Disconnected,
        Connecting,
        Authenticating,
        Connected,
        Degraded,
        Reconnecting,
        /// `connecting` во время переподключения.
        RetryConnecting,
        /// `authenticating` во время переподключения.
        RetryAuthenticating,
        AuthRequired,
        Incompatible,
        Failed,
    }

    const SETUPS: [Setup; 11] = [
        Setup::Disconnected,
        Setup::Connecting,
        Setup::Authenticating,
        Setup::Connected,
        Setup::Degraded,
        Setup::Reconnecting,
        Setup::RetryConnecting,
        Setup::RetryAuthenticating,
        Setup::AuthRequired,
        Setup::Incompatible,
        Setup::Failed,
    ];

    fn failed(code: ErrorCode) -> SessionEvent {
        SessionEvent::ConnectFailed {
            code,
            message: code.as_str().to_owned(),
            retry_delay_ms: 1000,
        }
    }

    fn lost(code: ErrorCode) -> SessionEvent {
        SessionEvent::ConnectionLost {
            code,
            message: code.as_str().to_owned(),
            retry_delay_ms: 1000,
        }
    }

    fn authenticated() -> SessionEvent {
        SessionEvent::Authenticated {
            gateway_version: "1.4.2".to_owned(),
            api_version: "1.0".to_owned(),
            features: GatewayFeatures {
                cancel: false,
                cursor: true,
                idempotency: true,
            },
        }
    }

    /// Все события, включая ошибки каждого класса.
    fn events() -> Vec<SessionEvent> {
        vec![
            SessionEvent::Connect,
            SessionEvent::TransportReady,
            authenticated(),
            failed(ErrorCode::NetworkTimeout),
            failed(ErrorCode::AuthRequired),
            failed(ErrorCode::AuthTokenExpired),
            failed(ErrorCode::VersionIncompatible),
            failed(ErrorCode::TlsUntrusted),
            SessionEvent::LatencyHigh,
            SessionEvent::LatencyNormal,
            lost(ErrorCode::ConnectionLost),
            lost(ErrorCode::HeartbeatTimeout),
            lost(ErrorCode::AuthTokenExpired),
            lost(ErrorCode::TlsPinMismatch),
            SessionEvent::RetryStarted,
            SessionEvent::Disconnect,
        ]
    }

    fn drive(machine: &mut SessionMachine, events: Vec<SessionEvent>) {
        for (at, event) in (1..).zip(events) {
            machine.apply(event, at).expect("подготовка состояния");
        }
    }

    fn machine_in(setup: Setup) -> SessionMachine {
        let mut m = SessionMachine::new("p1", 0);
        let connected = || {
            vec![
                SessionEvent::Connect,
                SessionEvent::TransportReady,
                authenticated(),
            ]
        };
        let path = match setup {
            Setup::Disconnected => vec![],
            Setup::Connecting => vec![SessionEvent::Connect],
            Setup::Authenticating => vec![SessionEvent::Connect, SessionEvent::TransportReady],
            Setup::Connected => connected(),
            Setup::Degraded => [connected(), vec![SessionEvent::LatencyHigh]].concat(),
            Setup::Reconnecting => [connected(), vec![lost(ErrorCode::ConnectionLost)]].concat(),
            Setup::RetryConnecting => [
                connected(),
                vec![lost(ErrorCode::ConnectionLost), SessionEvent::RetryStarted],
            ]
            .concat(),
            Setup::RetryAuthenticating => [
                connected(),
                vec![
                    lost(ErrorCode::ConnectionLost),
                    SessionEvent::RetryStarted,
                    SessionEvent::TransportReady,
                ],
            ]
            .concat(),
            Setup::AuthRequired => vec![SessionEvent::Connect, failed(ErrorCode::AuthRequired)],
            Setup::Incompatible => vec![
                SessionEvent::Connect,
                SessionEvent::TransportReady,
                failed(ErrorCode::VersionIncompatible),
            ],
            Setup::Failed => vec![SessionEvent::Connect, failed(ErrorCode::NetworkDns)],
        };
        drive(&mut m, path);
        m
    }

    /// Таблица переходов из spec `gateway-session`, записанная независимо
    /// от реализации. `None` — событие недопустимо.
    fn expected(setup: Setup, event: &SessionEvent) -> Option<SessionState> {
        use SessionEvent as E;
        let retrying = matches!(setup, Setup::RetryConnecting | Setup::RetryAuthenticating);
        match (setup, event) {
            (
                Setup::Disconnected | Setup::AuthRequired | Setup::Incompatible | Setup::Failed,
                E::Connect,
            ) => Some(S::Connecting),
            (Setup::Connecting | Setup::RetryConnecting, E::TransportReady) => {
                Some(S::Authenticating)
            }
            (Setup::Authenticating | Setup::RetryAuthenticating, E::Authenticated { .. }) => {
                Some(S::Connected)
            }
            (
                Setup::Connecting
                | Setup::Authenticating
                | Setup::RetryConnecting
                | Setup::RetryAuthenticating,
                E::ConnectFailed { code, .. },
            ) => Some(match code {
                ErrorCode::NetworkTimeout if retrying => S::Reconnecting,
                ErrorCode::NetworkTimeout | ErrorCode::TlsUntrusted => S::Failed,
                ErrorCode::AuthRequired | ErrorCode::AuthTokenExpired => S::AuthRequired,
                ErrorCode::VersionIncompatible => S::Incompatible,
                other => panic!("нет ожидания для {other}"),
            }),
            (Setup::Connected, E::LatencyHigh) => Some(S::Degraded),
            (Setup::Degraded, E::LatencyNormal) => Some(S::Connected),
            (Setup::Connected | Setup::Degraded, E::ConnectionLost { code, .. }) => {
                Some(match code {
                    ErrorCode::ConnectionLost | ErrorCode::HeartbeatTimeout => S::Reconnecting,
                    ErrorCode::AuthTokenExpired => S::AuthRequired,
                    ErrorCode::TlsPinMismatch => S::Failed,
                    other => panic!("нет ожидания для {other}"),
                })
            }
            (Setup::Reconnecting, E::RetryStarted) => Some(S::Connecting),
            (setup, E::Disconnect) if setup != Setup::Disconnected => Some(S::Disconnected),
            _ => None,
        }
    }

    #[test]
    fn every_state_event_pair_follows_transition_table() {
        let mut checked = 0;
        for setup in SETUPS {
            for event in events() {
                let mut m = machine_in(setup);
                let before = m.snapshot().clone();
                let result = m.apply(event.clone(), 1000);
                match expected(setup, &event) {
                    Some(to) => {
                        let delta = result.unwrap_or_else(|e| panic!("{setup:?} + {event:?}: {e}"));
                        assert_eq!(delta.from, before.state, "{setup:?} + {event:?}");
                        assert_eq!(delta.to, to, "{setup:?} + {event:?}");
                        assert_eq!(m.state(), to, "{setup:?} + {event:?}");
                        assert_eq!(delta.revision, before.revision + 1);
                        assert_eq!(m.snapshot().revision, delta.revision);
                        assert_eq!(delta.at_ms, 1000);
                        assert_eq!(m.snapshot().changed_at_ms, 1000);
                    }
                    None => {
                        let error = result.expect_err(&format!("{setup:?} + {event:?}"));
                        assert_eq!(error.state, before.state);
                        assert_eq!(error.event, event.name());
                        assert_eq!(m.snapshot(), &before, "{setup:?} + {event:?}");
                    }
                }
                checked += 1;
            }
        }
        assert_eq!(checked, SETUPS.len() * events().len());
    }

    #[test]
    fn every_state_is_reachable() {
        for state in SessionState::ALL {
            assert!(
                SETUPS.iter().any(|s| machine_in(*s).state() == state),
                "{state}"
            );
        }
    }

    #[test]
    fn successful_connect_goes_through_connecting_and_authenticating() {
        let mut m = SessionMachine::new("p1", 0);
        let states: Vec<_> = [
            SessionEvent::Connect,
            SessionEvent::TransportReady,
            authenticated(),
        ]
        .into_iter()
        .zip(10..)
        .map(|(event, at)| m.apply(event, at).expect("переход").to)
        .collect();
        assert_eq!(states, [S::Connecting, S::Authenticating, S::Connected]);
        let snapshot = m.snapshot();
        assert_eq!(snapshot.connected_at_ms, Some(12));
        assert_eq!(snapshot.gateway_version.as_deref(), Some("1.4.2"));
        assert_eq!(snapshot.api_version.as_deref(), Some("1.0"));
        let features = snapshot.features.expect("функции шлюза");
        assert_eq!(
            features.require(GatewayFeature::Cancel),
            Err("Шлюз не поддерживает отмену")
        );
        assert_eq!(features.require(GatewayFeature::Cursor), Ok(()));
        assert_eq!(snapshot.cause, Some(TransitionCause::Authenticated));
        assert_eq!(snapshot.error, None);
        assert_eq!(snapshot.revision, 3);
    }

    #[test]
    fn dns_failure_is_failed_with_code_and_message() {
        let mut m = SessionMachine::new("p1", 0);
        m.apply(SessionEvent::Connect, 1).expect("connect");
        let delta = m
            .apply(
                SessionEvent::ConnectFailed {
                    code: ErrorCode::NetworkDns,
                    message: "имя gw.corp не найдено".to_owned(),
                    retry_delay_ms: 1000,
                },
                2,
            )
            .expect("ошибка");
        assert_eq!(delta.to, S::Failed);
        assert_eq!(delta.cause, TransitionCause::Error);
        assert_eq!(delta.error, Some(ErrorCode::NetworkDns));
        assert_eq!(delta.message.as_deref(), Some("имя gw.corp не найдено"));
        assert_eq!(m.snapshot().error, Some(ErrorCode::NetworkDns));
    }

    #[test]
    fn reconnect_counts_attempts_and_resets_on_success() {
        let mut m = machine_in(Setup::Connected);
        m.apply(lost(ErrorCode::ConnectionLost), 1).expect("обрыв");
        assert_eq!(m.snapshot().connected_at_ms, None);
        assert_eq!(m.snapshot().reconnect_attempt, 0);
        for attempt in 1..=3 {
            m.apply(SessionEvent::RetryStarted, 2).expect("попытка");
            assert_eq!(m.snapshot().reconnect_attempt, attempt);
            m.apply(failed(ErrorCode::NetworkUnreachable), 3)
                .expect("неудача");
            assert_eq!(m.state(), S::Reconnecting);
            assert_eq!(m.snapshot().reconnect_attempt, attempt);
            assert_eq!(m.snapshot().error, Some(ErrorCode::NetworkUnreachable));
        }
        m.apply(SessionEvent::RetryStarted, 4).expect("попытка");
        m.apply(SessionEvent::TransportReady, 5).expect("транспорт");
        m.apply(authenticated(), 6).expect("вход");
        assert_eq!(m.state(), S::Connected);
        assert_eq!(m.snapshot().reconnect_attempt, 0);
        assert_eq!(m.snapshot().connected_at_ms, Some(6));
    }

    #[test]
    fn next_retry_time_is_set_only_while_reconnecting() {
        let mut m = machine_in(Setup::Connected);
        let delta = m
            .apply(
                SessionEvent::ConnectionLost {
                    code: ErrorCode::HeartbeatTimeout,
                    message: "нет ответа".to_owned(),
                    retry_delay_ms: 1200,
                },
                5000,
            )
            .expect("обрыв");
        assert_eq!(delta.to, S::Reconnecting);
        assert_eq!(delta.next_retry_at_ms, Some(6200));
        assert_eq!(m.snapshot().next_retry_at_ms, Some(6200));

        m.apply(SessionEvent::RetryStarted, 6200).expect("попытка");
        assert_eq!(m.snapshot().next_retry_at_ms, None);
        let delta = m
            .apply(
                SessionEvent::ConnectFailed {
                    code: ErrorCode::NetworkUnreachable,
                    message: "нет маршрута".to_owned(),
                    retry_delay_ms: 2300,
                },
                6300,
            )
            .expect("неудача");
        assert_eq!(delta.next_retry_at_ms, Some(8600));

        // Неповторяемая ошибка: следующей попытки нет.
        m.apply(SessionEvent::RetryStarted, 8600).expect("попытка");
        let delta = m.apply(failed(ErrorCode::TlsUntrusted), 8700).expect("TLS");
        assert_eq!(delta.to, S::Failed);
        assert_eq!(delta.next_retry_at_ms, None);

        // Первое подключение не повторяется: времени попытки нет.
        let mut m = machine_in(Setup::Connecting);
        let delta = m
            .apply(failed(ErrorCode::NetworkTimeout), 1)
            .expect("ошибка");
        assert_eq!(delta.to, S::Failed);
        assert_eq!(delta.next_retry_at_ms, None);

        // Отмена переподключения сбрасывает время попытки.
        let mut m = machine_in(Setup::Reconnecting);
        assert!(m.snapshot().next_retry_at_ms.is_some());
        let delta = m.apply(SessionEvent::Disconnect, 2).expect("отмена");
        assert_eq!(delta.next_retry_at_ms, None);
    }

    #[test]
    fn non_retryable_error_during_reconnect_stops_retries() {
        let mut m = machine_in(Setup::RetryConnecting);
        m.apply(failed(ErrorCode::TlsUntrusted), 1).expect("TLS");
        assert_eq!(m.state(), S::Failed);
        assert_eq!(m.snapshot().reconnect_attempt, 0);
        assert!(m.apply(SessionEvent::RetryStarted, 2).is_err());
    }

    #[test]
    fn cancel_reconnect_goes_to_disconnected() {
        let mut m = machine_in(Setup::Reconnecting);
        let delta = m.apply(SessionEvent::Disconnect, 1).expect("отмена");
        assert_eq!(delta.to, S::Disconnected);
        assert_eq!(delta.cause, TransitionCause::OperatorDisconnect);
        assert!(m.apply(SessionEvent::RetryStarted, 2).is_err());
    }

    #[test]
    fn reconnect_after_failure_clears_error() {
        let mut m = machine_in(Setup::Failed);
        assert_eq!(m.snapshot().error, Some(ErrorCode::NetworkDns));
        m.apply(SessionEvent::Connect, 1).expect("снова");
        assert_eq!(m.snapshot().error, None);
        assert_eq!(m.snapshot().message, None);
    }

    #[test]
    fn deltas_rebuild_snapshot_and_gap_is_detected() {
        let mut m = SessionMachine::new("p1", 0);
        let mut ui = m.snapshot().clone();
        let mut deltas = Vec::new();
        for (at, event) in (1..).zip([
            SessionEvent::Connect,
            SessionEvent::TransportReady,
            authenticated(),
            SessionEvent::LatencyHigh,
            lost(ErrorCode::HeartbeatTimeout),
        ]) {
            deltas.push(m.apply(event, at).expect("переход"));
        }
        for delta in &deltas {
            assert_eq!(ui.apply_delta(delta), Ok(true));
        }
        assert_eq!(&ui, m.snapshot());
        // Повтор уже учтённой дельты пропускается.
        assert_eq!(ui.apply_delta(&deltas[2]), Ok(false));
        assert_eq!(&ui, m.snapshot());

        // Пропуск ревизии: нужен новый снимок.
        let mut stale = SessionSnapshot::new("p1", 0);
        assert_eq!(stale.apply_delta(&deltas[0]), Ok(true));
        assert_eq!(
            stale.apply_delta(&deltas[2]),
            Err(RevisionGap {
                expected: 2,
                received: 3
            })
        );
        assert_eq!(stale.revision, 1);

        // Дельта чужой сессии не применяется.
        let mut other = SessionSnapshot::new("p2", 0);
        assert!(other.apply_delta(&deltas[0]).is_err());
    }

    #[test]
    fn snapshot_serializes_for_ui() {
        let m = machine_in(Setup::AuthRequired);
        let json = serde_json::to_value(m.snapshot()).expect("JSON");
        assert_eq!(json["profileId"], "p1");
        assert_eq!(json["state"], "auth_required");
        assert_eq!(json["error"], "AUTH_REQUIRED");
        assert_eq!(json["cause"], "error");
        assert_eq!(json["revision"], 2);
        for state in SessionState::ALL {
            assert_eq!(
                serde_json::to_value(state).expect("JSON"),
                state.as_str(),
                "{state}"
            );
        }
    }

    #[test]
    fn terminal_states_by_error_class() {
        assert_eq!(terminal_state_for(ErrorCode::AuthRequired), S::AuthRequired);
        assert_eq!(terminal_state_for(ErrorCode::AuthFailed), S::AuthRequired);
        assert_eq!(
            terminal_state_for(ErrorCode::AuthCertificateInvalid),
            S::AuthRequired
        );
        assert_eq!(
            terminal_state_for(ErrorCode::VersionIncompatible),
            S::Incompatible
        );
        assert_eq!(terminal_state_for(ErrorCode::TlsUntrusted), S::Failed);
        assert_eq!(terminal_state_for(ErrorCode::NetworkDns), S::Failed);
    }
}
