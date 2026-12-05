//! REST-часть адаптера (`contracts/gateway.openapi.yaml`).

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use hrg_core::ErrorCode;
use reqwest::Method;
use secrecy::{ExposeSecret, SecretString};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use url::Url;

use crate::error::describe;
use crate::proxy::{self, Route};
use crate::stream::WsEventStream;
use crate::types::{
    Capabilities, CommandCatalog, Credentials, CurrentUser, Diagnostics, ExecuteCommand, Execution,
    Handshake, TopicCursor,
};
use crate::{
    API_VERSION_MAX, API_VERSION_MIN, CLIENT_NAME, GatewayAdapter, GatewayConfig, GatewayError,
    Result, Subscription, api_version_supported, incompatibility_message, new_request_id, tls,
};

pub(crate) const REQUEST_ID: &str = "X-Request-Id";
pub(crate) const API_VERSION: &str = "Hermes-Api-Version";
const IDEMPOTENCY_KEY: &str = "Idempotency-Key";

#[derive(Debug, Default)]
struct State {
    token: Option<SecretString>,
    api_version: Option<String>,
}

/// Адаптер шлюза по HTTPS и WSS.
#[derive(Debug)]
pub struct RestGateway {
    config: GatewayConfig,
    /// Маршрут до шлюза и HTTP-клиент; определяются при первом обращении
    /// (системный прокси может требовать PAC/WPAD).
    transport: tokio::sync::OnceCell<(Route, reqwest::Client)>,
    tls: Arc<rustls::ClientConfig>,
    state: Mutex<State>,
}

struct Call<'a> {
    method: Method,
    url: Url,
    request_id: &'a str,
    body: Option<Value>,
    idempotency_key: Option<&'a str>,
}

impl<'a> Call<'a> {
    const fn new(method: Method, url: Url, request_id: &'a str) -> Self {
        Self {
            method,
            url,
            request_id,
            body: None,
            idempotency_key: None,
        }
    }
}

impl RestGateway {
    /// Создаёт адаптер.
    ///
    /// # Errors
    /// `VALIDATION_FAILED` — URL не `http(s)` или явный прокси задан неверно;
    /// `INTERNAL` — не собрана конфигурация TLS.
    pub fn new(config: GatewayConfig) -> Result<Self> {
        let url = &config.base_url;
        if !matches!(url.scheme(), "http" | "https") || url.cannot_be_a_base() {
            return Err(GatewayError::new(
                ErrorCode::ValidationFailed,
                format!("адрес шлюза должен быть http(s): {url}"),
            ));
        }
        config.proxy.validate()?;
        let tls = tls::client_config(
            &config.extra_roots,
            &config.pins,
            config.client_certificate.as_ref(),
        )?;
        Ok(Self {
            config,
            transport: tokio::sync::OnceCell::new(),
            tls,
            state: Mutex::new(State::default()),
        })
    }

    /// Маршрут и HTTP-клиент (определяются один раз).
    async fn transport(&self) -> Result<&(Route, reqwest::Client)> {
        self.transport
            .get_or_try_init(|| async {
                let route = proxy::resolve(&self.config).await?;
                let http = client_builder(&self.config, &self.tls, &route)?
                    .build()
                    .map_err(|e| GatewayError::new(ErrorCode::Internal, describe(&e)))?;
                Ok((route, http))
            })
            .await
    }

    /// Прокси, через который идут соединения; `None` — напрямую.
    ///
    /// # Errors
    /// Не удалось определить системный прокси.
    pub async fn proxy_url(&self) -> Result<Option<Url>> {
        Ok(match &self.transport().await?.0 {
            Route::Direct => None,
            Route::Proxy(endpoint) => Some(endpoint.url().clone()),
        })
    }

    /// Параметры подключения.
    #[must_use]
    pub const fn config(&self) -> &GatewayConfig {
        &self.config
    }

    /// Версия протокола, согласованная в рукопожатии.
    #[must_use]
    pub fn api_version(&self) -> Option<String> {
        self.state().api_version.clone()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn endpoint(&self, segments: &[&str]) -> Url {
        let mut url = self.config.base_url.clone();
        if let Ok(mut path) = url.path_segments_mut() {
            path.pop_if_empty().extend(segments);
        }
        url
    }

    /// Отправляет запрос; тело успешного ответа или ошибка шлюза/транспорта.
    async fn send(&self, call: Call<'_>) -> Result<Vec<u8>> {
        let (token, version) = {
            let state = self.state();
            (state.token.clone(), state.api_version.clone())
        };
        let request_id = call.request_id;
        let (route, http) = self
            .transport()
            .await
            .map_err(|e| e.with_request_id(request_id))?;
        let via_proxy = matches!(route, Route::Proxy(_));
        let mut request = http
            .request(call.method, call.url)
            .header(REQUEST_ID, request_id);
        if let Some(token) = &token {
            request = request.bearer_auth(token.expose_secret());
        }
        if let Some(version) = &version {
            request = request.header(API_VERSION, version);
        }
        if let Some(key) = call.idempotency_key {
            request = request.header(IDEMPOTENCY_KEY, key);
        }
        if let Some(body) = &call.body {
            request = request.json(body);
        }
        let response = request
            .send()
            .await
            .map_err(|e| transport(&e, request_id, via_proxy))?;
        let status = response.status();
        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse().ok());
        let body = response
            .bytes()
            .await
            .map_err(|e| transport(&e, request_id, false))?;
        if status.is_success() {
            Ok(body.to_vec())
        } else {
            Err(GatewayError::from_response(
                status.as_u16(),
                retry_after,
                &body,
                request_id,
            ))
        }
    }

    async fn get<T: DeserializeOwned>(&self, segments: &[&str]) -> Result<T> {
        let request_id = new_request_id();
        let body = self
            .send(Call::new(Method::GET, self.endpoint(segments), &request_id))
            .await?;
        parse(&body, &request_id)
    }
}

/// HTTP-клиент с общей конфигурацией TLS, таймаутами профиля и маршрутом.
pub(crate) fn client_builder(
    config: &GatewayConfig,
    tls: &Arc<rustls::ClientConfig>,
    route: &Route,
) -> Result<reqwest::ClientBuilder> {
    let builder = reqwest::Client::builder()
        .tls_backend_preconfigured((**tls).clone())
        .connect_timeout(config.connect_timeout)
        .timeout(config.request_timeout)
        .user_agent(format!("{CLIENT_NAME}/{}", config.client_version));
    Ok(match route {
        Route::Direct => builder.no_proxy(),
        Route::Proxy(endpoint) => builder.proxy(endpoint.reqwest_proxy()?),
    })
}

/// Тело `POST /v1/handshake`.
pub(crate) fn handshake_request(client_version: &str) -> Value {
    json!({
        "clientName": CLIENT_NAME,
        "clientVersion": client_version,
        "apiVersions": { "min": API_VERSION_MIN, "max": API_VERSION_MAX },
    })
}

fn parse<T: DeserializeOwned>(body: &[u8], request_id: &str) -> Result<T> {
    serde_json::from_slice(body).map_err(|e| {
        GatewayError::protocol(format!("ответ не соответствует контракту: {e}"), request_id)
    })
}

/// Сбой транспорта. Через прокси недоступность сети означает недоступность
/// самого прокси (имя шлюза разрешает прокси) — `PROXY_FAILED`.
pub(crate) fn transport(error: &reqwest::Error, request_id: &str, via_proxy: bool) -> GatewayError {
    let fallback = if error.is_connect() {
        ErrorCode::NetworkUnreachable
    } else {
        ErrorCode::ConnectionLost
    };
    let mut result = GatewayError::transport(error, fallback, request_id);
    if error.is_timeout() {
        result.code = ErrorCode::NetworkTimeout;
    } else if via_proxy
        && error.is_connect()
        && matches!(
            result.code,
            ErrorCode::NetworkUnreachable | ErrorCode::NetworkDns
        )
    {
        result.code = ErrorCode::ProxyFailed;
    }
    result
}

#[async_trait]
impl GatewayAdapter for RestGateway {
    async fn capabilities(&self) -> Result<Capabilities> {
        self.get(&["v1", "capabilities"]).await
    }

    async fn authenticate(&self, credentials: Credentials) -> Result<()> {
        let mut state = self.state();
        match credentials {
            Credentials::Token(token) => state.token = Some(token),
            Credentials::Oidc(tokens) => state.token = Some(tokens.access_token),
        }
        Ok(())
    }

    async fn connect(&self) -> Result<Handshake> {
        self.state().api_version = None;
        let request_id = new_request_id();
        let mut call = Call::new(
            Method::POST,
            self.endpoint(&["v1", "handshake"]),
            &request_id,
        );
        call.body = Some(handshake_request(&self.config.client_version));
        let body = self.send(call).await.map_err(|mut error| {
            // Шлюз сообщил свои требования: объясняем их оператору.
            if error.code == ErrorCode::VersionIncompatible
                && let Some(requirement) = &error.requirement
            {
                error.message = incompatibility_message(&self.config.client_version, requirement);
            }
            error
        })?;
        let handshake: Handshake = parse(&body, &request_id)?;
        if !api_version_supported(&handshake.api_version) {
            return Err(GatewayError::new(
                ErrorCode::VersionIncompatible,
                format!(
                    "шлюз выбрал неподдерживаемую версию {}",
                    handshake.api_version
                ),
            )
            .with_request_id(&request_id));
        }
        self.state().api_version = Some(handshake.api_version.clone());
        Ok(handshake)
    }

    async fn current_user(&self) -> Result<CurrentUser> {
        self.get(&["v1", "me"]).await
    }

    async fn logout(&self) -> Result<()> {
        let request_id = new_request_id();
        let result = self
            .send(Call::new(
                Method::POST,
                self.endpoint(&["v1", "auth", "logout"]),
                &request_id,
            ))
            .await;
        let mut state = self.state();
        state.token = None;
        state.api_version = None;
        result.map(|_| ())
    }

    async fn commands(&self) -> Result<CommandCatalog> {
        self.get(&["v1", "commands"]).await
    }

    async fn execute(&self, request: ExecuteCommand) -> Result<Execution> {
        let url = self.endpoint(&["v1", "commands", &request.command, "executions"]);
        let mut call = Call::new(Method::POST, url, &request.request_id);
        call.body = Some(json!({ "parameters": request.parameters }));
        call.idempotency_key = Some(&request.idempotency_key);
        let body = self.send(call).await?;
        parse(&body, &request.request_id)
    }

    async fn command_status(&self, execution_id: &str) -> Result<Execution> {
        self.get(&["v1", "executions", execution_id]).await
    }

    async fn find_execution(&self, idempotency_key: &str) -> Result<Option<Execution>> {
        let request_id = new_request_id();
        let mut url = self.endpoint(&["v1", "executions"]);
        url.query_pairs_mut()
            .append_pair("idempotencyKey", idempotency_key);
        match self.send(Call::new(Method::GET, url, &request_id)).await {
            Ok(body) => parse(&body, &request_id).map(Some),
            Err(e) if e.code == ErrorCode::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn cancel(&self, execution_id: &str) -> Result<Execution> {
        let request_id = new_request_id();
        let url = self.endpoint(&["v1", "executions", execution_id, "cancel"]);
        let body = self.send(Call::new(Method::POST, url, &request_id)).await?;
        parse(&body, &request_id)
    }

    async fn open_stream(&self) -> Result<Box<dyn crate::EventStream>> {
        let (token, version) = {
            let state = self.state();
            (state.token.clone(), state.api_version.clone())
        };
        let (route, _) = self.transport().await?;
        let stream = WsEventStream::open(
            &self.config,
            &self.tls,
            route,
            self.endpoint(&["v1", "stream"]),
            token.as_ref(),
            version.as_deref(),
        )
        .await?;
        Ok(Box::new(stream))
    }

    async fn subscribe(&self, topics: &[TopicCursor]) -> Result<Subscription> {
        let mut stream = self.open_stream().await?;
        let outcome = stream.subscribe(topics).await?;
        Ok(Subscription { outcome, stream })
    }

    async fn diagnostics(&self) -> Result<Diagnostics> {
        self.get(&["v1", "diagnostics"]).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gateway(base: &str) -> RestGateway {
        let url = Url::parse(base).expect("URL");
        RestGateway::new(GatewayConfig::new(url, "0.1.0")).expect("адаптер")
    }

    #[test]
    fn endpoint_keeps_base_path_and_encodes_segments() {
        let gw = gateway("https://gw.example.com/hermes/");
        assert_eq!(
            gw.endpoint(&["v1", "commands", "a b", "executions"])
                .as_str(),
            "https://gw.example.com/hermes/v1/commands/a%20b/executions"
        );
        let gw = gateway("https://gw.example.com");
        assert_eq!(
            gw.endpoint(&["v1", "me"]).as_str(),
            "https://gw.example.com/v1/me"
        );
    }

    #[test]
    fn non_http_url_is_rejected() {
        let url = Url::parse("ftp://gw.example.com").expect("URL");
        let error = RestGateway::new(GatewayConfig::new(url, "0.1.0")).expect_err("ошибка");
        assert_eq!(error.code, ErrorCode::ValidationFailed);
    }
}
