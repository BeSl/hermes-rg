//! Mock-шлюз Hermes (задача 2.5, design.md «Тестирование»).
//!
//! Реализует `contracts/gateway.openapi.yaml` (REST) и
//! `contracts/gateway.asyncapi.yaml` (WSS) в объёме, нужном клиенту и тестам,
//! и умеет вносить сбои ([`Faults`]): задержку, `401`, `RATE_LIMITED`, обрыв
//! ответа, обрыв потока, `CURSOR_EXPIRED`. Недоверенный TLS — запуск с
//! самоподписанным сертификатом ([`spawn_tls`], модуль [`tls`]). Вход по
//! клиентскому сертификату (mTLS) — [`tls::TlsMaterial::self_signed_mtls`] и
//! [`Config::client_auth`].
//!
//! Для входа через SSO рядом запускается mock-IdP (модуль [`idp`]), а шлюз
//! сообщает его параметры в capabilities ([`Config::oidc`]).
//!
//! Служебные маршруты `/__mock/*` (сбои и публикация событий) работают без
//! аутентификации и предназначены только для разработки и тестов.

#![forbid(unsafe_code)]

mod commands;
mod control;
pub mod idp;
mod problem;
mod rest;
mod state;
mod stream;
pub mod tls;

use std::io;
use std::net::SocketAddr;

use axum::Router;
use axum::routing::{get, post};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

pub use commands::{Execution, ExecutionStatus, Progress};
pub use state::{Config, EventSpec, Faults, Features, Gateway, Level, StreamEvent, TOPICS};

/// Версия протокола, которую mock-шлюз поддерживает по умолчанию
/// ([`Config::api_versions`]).
pub const API_VERSION: &str = "1.0";

/// Минимальная версия клиента по умолчанию ([`Config::min_client_version`]).
pub const MIN_CLIENT_VERSION: &str = "0.1.0";

/// Маршруты mock-шлюза поверх общего состояния.
pub fn router(gateway: Gateway) -> Router {
    Router::new()
        .route("/v1/capabilities", get(rest::capabilities))
        .route("/v1/handshake", post(rest::handshake))
        .route("/v1/me", get(rest::me))
        .route("/v1/auth/logout", post(rest::logout))
        .route("/v1/commands", get(rest::list_commands))
        .route("/v1/commands/{command}/executions", post(rest::execute))
        .route("/v1/executions", get(rest::find_execution))
        .route("/v1/executions/{id}", get(rest::get_execution))
        .route("/v1/executions/{id}/cancel", post(rest::cancel_execution))
        .route("/v1/diagnostics", get(rest::diagnostics))
        .route("/v1/stream", get(stream::upgrade))
        .route(
            "/__mock/faults",
            get(control::get_faults).put(control::put_faults),
        )
        .route("/__mock/events", post(control::publish))
        .fallback(rest::not_found)
        .with_state(gateway)
}

/// Запущенный mock-шлюз. При удалении перестаёт принимать соединения.
#[derive(Debug)]
pub struct RunningGateway {
    addr: SocketAddr,
    scheme: &'static str,
    gateway: Gateway,
    task: JoinHandle<io::Result<()>>,
}

impl RunningGateway {
    /// Адрес, на котором слушает шлюз.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Состояние шлюза: сбои, события, выполнения.
    #[must_use]
    pub const fn gateway(&self) -> &Gateway {
        &self.gateway
    }

    /// Базовый URL REST (`http://…` или `https://…`).
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("{}://{}", self.scheme, self.addr)
    }

    /// URL потока событий (`ws://…/v1/stream` или `wss://…/v1/stream`).
    #[must_use]
    pub fn stream_url(&self) -> String {
        let scheme = if self.scheme == "https" { "wss" } else { "ws" };
        format!("{scheme}://{}/v1/stream", self.addr)
    }

    /// Ждёт завершения сервера (до ошибки ввода-вывода или остановки задачи).
    ///
    /// # Errors
    /// Ошибка сервера или остановка задачи.
    pub async fn wait(mut self) -> io::Result<()> {
        (&mut self.task).await.map_err(io::Error::other)?
    }
}

impl Drop for RunningGateway {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Запускает mock-шлюз по HTTP/WS на `addr` (порт `0` — свободный порт).
///
/// # Errors
/// Не удалось открыть порт.
pub async fn spawn(addr: SocketAddr, config: Config) -> io::Result<RunningGateway> {
    let listener = TcpListener::bind(addr).await?;
    let addr = listener.local_addr()?;
    let gateway = Gateway::new(config);
    let app = router(gateway.clone());
    let task = tokio::spawn(async move { axum::serve(listener, app).await });
    Ok(RunningGateway {
        addr,
        scheme: "http",
        gateway,
        task,
    })
}

/// Запускает mock-шлюз по HTTPS/WSS с сертификатом из `material`.
///
/// Клиент, который не доверяет сертификату, получает отказ в рукопожатии —
/// так проверяется сценарий `TLS_UNTRUSTED`.
///
/// # Errors
/// Не удалось открыть порт.
pub async fn spawn_tls(
    addr: SocketAddr,
    config: Config,
    material: &tls::TlsMaterial,
) -> io::Result<RunningGateway> {
    let listener = tls::TlsListener::bind(addr, material).await?;
    let addr = listener.addr();
    let gateway = Gateway::new(config);
    let app = router(gateway.clone());
    let task = tokio::spawn(async move { axum::serve(listener, app).await });
    Ok(RunningGateway {
        addr,
        scheme: "https",
        gateway,
        task,
    })
}

/// Текущее время в RFC 3339 (UTC).
pub(crate) fn now_rfc3339() -> String {
    format_time(OffsetDateTime::now_utc())
}

/// Время в RFC 3339.
pub(crate) fn format_time(value: OffsetDateTime) -> String {
    value.format(&Rfc3339).unwrap_or_default()
}
