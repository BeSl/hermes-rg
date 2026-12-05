//! Поток событий по WSS (`contracts/gateway.asyncapi.yaml`).
//!
//! TCP и TLS открывает адаптер (та же конфигурация rustls, что у REST),
//! `tokio-tungstenite` выполняет только рукопожатие WebSocket.

use std::collections::VecDeque;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use hrg_core::ErrorCode;
use rustls::pki_types::ServerName;
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use url::{Host, Url};

use crate::error::classify;
use crate::proxy::{self, Route};
use crate::rest::{API_VERSION, REQUEST_ID};
use crate::types::{StreamMessage, TopicCursor};
use crate::{EventStream, GatewayConfig, GatewayError, Result, SubscribeOutcome, new_request_id};

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// Поток событий одного соединения.
pub(crate) struct WsEventStream {
    ws: WebSocketStream<Box<dyn Io>>,
    /// Сообщения, прочитанные во время ожидания подтверждения подписки.
    pending: VecDeque<StreamMessage>,
    request_id: String,
    timeout: Duration,
    closed: bool,
}

impl fmt::Debug for WsEventStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsEventStream")
            .field("request_id", &self.request_id)
            .field("pending", &self.pending.len())
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

/// Сообщение `subscribe`.
pub(crate) fn subscribe_message(id: &str, topics: &[TopicCursor]) -> Value {
    json!({ "type": "subscribe", "id": id, "topics": topics })
}

/// Сообщение `unsubscribe`.
pub(crate) fn unsubscribe_message(id: &str, topics: &[String]) -> Value {
    json!({ "type": "unsubscribe", "id": id, "topics": topics })
}

/// Сообщение `ping`.
pub(crate) fn ping_message(id: &str) -> Value {
    json!({ "type": "ping", "id": id })
}

impl WsEventStream {
    /// Открывает соединение `url` (`http(s)://…/v1/stream`, схема меняется на `ws(s)`).
    pub(crate) async fn open(
        config: &GatewayConfig,
        tls: &Arc<rustls::ClientConfig>,
        route: &Route,
        mut url: Url,
        token: Option<&SecretString>,
        api_version: Option<&str>,
    ) -> Result<Self> {
        let request_id = new_request_id();
        let fail = |code: ErrorCode, message: String| {
            GatewayError::new(code, message).with_request_id(&request_id)
        };
        let secure = url.scheme() == "https";
        url.set_scheme(if secure { "wss" } else { "ws" })
            .map_err(|()| fail(ErrorCode::ValidationFailed, format!("адрес потока: {url}")))?;
        let host = url
            .host()
            .map(|h| h.to_owned())
            .ok_or_else(|| fail(ErrorCode::ValidationFailed, format!("нет хоста: {url}")))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| fail(ErrorCode::ValidationFailed, format!("нет порта: {url}")))?;

        let connect = async {
            match route {
                Route::Direct => connect_tcp(&host, port).await,
                Route::Proxy(endpoint) => proxy::tunnel(endpoint, &host, port).await,
            }
        };
        let tcp = tokio::time::timeout(config.connect_timeout, connect)
            .await
            .map_err(|_| {
                fail(
                    ErrorCode::NetworkTimeout,
                    "таймаут TCP-соединения".to_owned(),
                )
            })?
            .map_err(|e| e.with_request_id(&request_id))?;
        let io: Box<dyn Io> = if secure {
            let name = match &host {
                Host::Domain(d) => ServerName::try_from(d.clone())
                    .map_err(|e| fail(ErrorCode::ValidationFailed, e.to_string()))?,
                Host::Ipv4(ip) => ServerName::from(std::net::IpAddr::V4(*ip)),
                Host::Ipv6(ip) => ServerName::from(std::net::IpAddr::V6(*ip)),
            };
            let connect = TlsConnector::from(Arc::clone(tls)).connect(name, tcp);
            let stream = tokio::time::timeout(config.connect_timeout, connect)
                .await
                .map_err(|_| fail(ErrorCode::NetworkTimeout, "таймаут TLS".to_owned()))?
                .map_err(|e| GatewayError::transport(&e, ErrorCode::ConnectionLost, &request_id))?;
            Box::new(stream)
        } else {
            Box::new(tcp)
        };

        let mut request = url
            .as_str()
            .into_client_request()
            .map_err(|e| ws_error(e, &request_id))?;
        let headers = request.headers_mut();
        let value = |v: &str| {
            HeaderValue::from_str(v).map_err(|e| fail(ErrorCode::ValidationFailed, e.to_string()))
        };
        headers.insert(REQUEST_ID, value(&request_id)?);
        if let Some(token) = token {
            let mut auth = value(&format!("Bearer {}", token.expose_secret()))?;
            auth.set_sensitive(true);
            headers.insert("Authorization", auth);
        }
        if let Some(version) = api_version {
            headers.insert(API_VERSION, value(version)?);
        }
        let (ws, _response) = tokio::time::timeout(
            config.request_timeout,
            tokio_tungstenite::client_async(request, io),
        )
        .await
        .map_err(|_| {
            fail(
                ErrorCode::NetworkTimeout,
                "таймаут рукопожатия WebSocket".to_owned(),
            )
        })?
        .map_err(|e| ws_error(e, &request_id))?;
        Ok(Self {
            ws,
            pending: VecDeque::new(),
            request_id,
            timeout: config.request_timeout,
            closed: false,
        })
    }

    async fn send(&mut self, message: &Value) -> Result<()> {
        if self.closed {
            return Err(self.lost("поток закрыт"));
        }
        let result = self.ws.send(Message::text(message.to_string())).await;
        result.map_err(|e| {
            self.closed = true;
            ws_error(e, &self.request_id)
        })
    }

    fn lost(&self, message: &str) -> GatewayError {
        GatewayError::new(ErrorCode::ConnectionLost, message).with_request_id(&self.request_id)
    }

    /// Следующее сообщение из соединения (без очереди `pending`).
    async fn read(&mut self) -> Option<Result<StreamMessage>> {
        if self.closed {
            return None;
        }
        loop {
            let Some(frame) = self.ws.next().await else {
                self.closed = true;
                return Some(Err(self.lost("поток оборвался")));
            };
            match frame {
                Ok(Message::Text(text)) => {
                    return Some(serde_json::from_str(text.as_str()).map_err(|e| {
                        GatewayError::protocol(
                            format!("сообщение потока не по контракту: {e}"),
                            &self.request_id,
                        )
                    }));
                }
                Ok(Message::Close(_)) => {
                    self.closed = true;
                    return None;
                }
                Ok(_) => {}
                Err(e) => {
                    self.closed = true;
                    return Some(Err(ws_error(e, &self.request_id)));
                }
            }
        }
    }

    async fn await_subscribed(&mut self, id: &str) -> Result<SubscribeOutcome> {
        let mut rejected = Vec::new();
        loop {
            match self.read().await {
                None => return Err(self.lost("поток закрыт до подтверждения подписки")),
                Some(Err(e)) => return Err(e),
                Some(Ok(StreamMessage::Subscribed { reply_to, topics })) if reply_to == id => {
                    return Ok(SubscribeOutcome {
                        confirmed: topics,
                        rejected,
                    });
                }
                Some(Ok(StreamMessage::Error(e))) if e.reply_to.as_deref() == Some(id) => {
                    rejected.push(e);
                }
                Some(Ok(other)) => self.pending.push_back(other),
            }
        }
    }
}

#[async_trait]
impl EventStream for WsEventStream {
    async fn next(&mut self) -> Option<Result<StreamMessage>> {
        if let Some(message) = self.pending.pop_front() {
            return Some(Ok(message));
        }
        self.read().await
    }

    async fn subscribe(&mut self, topics: &[TopicCursor]) -> Result<SubscribeOutcome> {
        if topics.is_empty() {
            return Err(GatewayError::new(
                ErrorCode::ValidationFailed,
                "нужна хотя бы одна тема",
            ));
        }
        let id = new_request_id();
        self.send(&subscribe_message(&id, topics)).await?;
        let timeout = self.timeout;
        tokio::time::timeout(timeout, self.await_subscribed(&id))
            .await
            .map_err(|_| {
                GatewayError::new(ErrorCode::NetworkTimeout, "нет подтверждения подписки")
                    .with_request_id(&self.request_id)
            })?
    }

    async fn unsubscribe(&mut self, topics: &[String]) -> Result<()> {
        if topics.is_empty() {
            return Ok(());
        }
        self.send(&unsubscribe_message(&new_request_id(), topics))
            .await
    }

    async fn ping(&mut self) -> Result<String> {
        let id = new_request_id();
        self.send(&ping_message(&id)).await?;
        Ok(id)
    }

    async fn close(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        self.ws
            .close(None)
            .await
            .map_err(|e| ws_error(e, &self.request_id))
    }
}

pub(crate) async fn connect_tcp(host: &Host<String>, port: u16) -> Result<TcpStream> {
    let addrs: Vec<SocketAddr> = match host {
        Host::Domain(domain) => tokio::net::lookup_host((domain.as_str(), port))
            .await
            .map_err(|e| GatewayError::new(ErrorCode::NetworkDns, format!("{domain}: {e}")))?
            .collect(),
        Host::Ipv4(ip) => vec![(*ip, port).into()],
        Host::Ipv6(ip) => vec![(*ip, port).into()],
    };
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last = Some(e),
        }
    }
    Err(last.map_or_else(
        || GatewayError::new(ErrorCode::NetworkDns, "имя не разрешилось ни в один адрес"),
        |e| {
            let code = classify(&e).unwrap_or(ErrorCode::NetworkUnreachable);
            GatewayError::new(code, e.to_string())
        },
    ))
}

fn ws_error(error: WsError, request_id: &str) -> GatewayError {
    match error {
        WsError::Http(response) => {
            let retry_after = response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse().ok());
            let body = response.body().as_deref().unwrap_or_default();
            GatewayError::from_response(response.status().as_u16(), retry_after, body, request_id)
        }
        WsError::ConnectionClosed | WsError::AlreadyClosed => {
            GatewayError::new(ErrorCode::ConnectionLost, "поток закрыт").with_request_id(request_id)
        }
        other => GatewayError::transport(&other, ErrorCode::ConnectionLost, request_id),
    }
}
