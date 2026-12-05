//! Mock-шлюз против контрактов: ответы REST и сообщения потока проверяются
//! схемами из `contracts/gateway.openapi.yaml` и `contracts/gateway.asyncapi.yaml`,
//! плюс каждый режим сбоя и TLS.

use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use jsonschema::{Registry, Validator};
use mock_gateway::tls::TlsMaterial;
use mock_gateway::{Config, Faults, RunningGateway};
use reqwest::{Method, RequestBuilder, Response, StatusCode};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{self, ClientConfig, RootCertStore};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

const OPENAPI: &str = "https://contracts.hermes.invalid/gateway.openapi.yaml";
const ASYNCAPI: &str = "https://contracts.hermes.invalid/gateway.asyncapi.yaml";

fn load(name: &str) -> Value {
    let path = format!("{}/../../contracts/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).expect("контракт читается");
    serde_norway::from_str(&text).expect("контракт — корректный YAML")
}

static REGISTRY: LazyLock<Registry<'static>> = LazyLock::new(|| {
    Registry::new()
        .add(OPENAPI, load("gateway.openapi.yaml"))
        .expect("OpenAPI добавлен")
        .add(ASYNCAPI, load("gateway.asyncapi.yaml"))
        .expect("AsyncAPI добавлен")
        .prepare()
        .expect("реестр схем собран")
});

fn validator(document: &str, pointer: &str) -> Validator {
    jsonschema::options()
        .with_registry(&REGISTRY)
        .should_validate_formats(true)
        .build(&json!({ "$ref": format!("{document}#{pointer}") }))
        .expect("схема контракта компилируется")
}

fn assert_matches(document: &str, pointer: &str, value: &Value) {
    let validator = validator(document, pointer);
    let errors: Vec<String> = validator
        .iter_errors(value)
        .map(|e| format!("{}: {e}", e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{pointer}: {errors:#?}\n{value:#}");
}

fn assert_schema(name: &str, value: &Value) {
    assert_matches(OPENAPI, &format!("/components/schemas/{name}"), value);
}

fn assert_message(name: &str, value: &Value) {
    assert_matches(
        ASYNCAPI,
        &format!("/components/messages/{name}/payload"),
        value,
    );
}

fn local() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn fast_config() -> Config {
    Config {
        async_command_duration: Duration::from_millis(300),
        ..Config::default()
    }
}

struct Client {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl Client {
    fn new(running: &RunningGateway) -> Self {
        // В общей сборке workspace reqwest получает `rustls-no-provider` от
        // hrg-gateway и без установленного провайдера паникует при создании клиента.
        // ring устарел в rustls 0.23.48, но aws-lc на Windows требует CMake и NASM.
        #[allow(deprecated)]
        let provider = tokio_rustls::rustls::crypto::ring::default_provider();
        let _ = provider.install_default();
        Self {
            http: reqwest::Client::new(),
            base: running.base_url(),
            token: Config::default().token,
        }
    }

    /// Запрос с `X-Request-Id`, токеном и версией протокола.
    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.http
            .request(method, format!("{}{path}", self.base))
            .header("X-Request-Id", uuid::Uuid::new_v4().to_string())
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Hermes-Api-Version", "1.0")
    }

    async fn get(&self, path: &str) -> Response {
        self.request(Method::GET, path)
            .send()
            .await
            .expect("ответ получен")
    }

    async fn execute(&self, command: &str, key: &str, parameters: &Value) -> Response {
        self.request(Method::POST, &format!("/v1/commands/{command}/executions"))
            .header("Idempotency-Key", key)
            .json(&json!({ "parameters": parameters }))
            .send()
            .await
            .expect("ответ получен")
    }

    async fn set_faults(&self, faults: &Faults) {
        let response = self
            .http
            .put(format!("{}/__mock/faults", self.base))
            .json(faults)
            .send()
            .await
            .expect("сбои установлены");
        assert_eq!(response.status(), StatusCode::OK);
    }

    async fn publish(&self, topic: &str, data: Value) -> Value {
        self.http
            .post(format!("{}/__mock/events", self.base))
            .json(&json!({ "topic": topic, "level": "info", "source": "test", "data": data }))
            .send()
            .await
            .expect("событие опубликовано")
            .json()
            .await
            .expect("событие в JSON")
    }
}

async fn body(response: Response) -> Value {
    response.json().await.expect("тело в JSON")
}

/// Проверяет ошибку: статус, `application/problem+json`, схема, код.
async fn assert_problem(response: Response, status: StatusCode, code: &str) -> Value {
    assert_eq!(response.status(), status);
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    assert_eq!(content_type, "application/problem+json");
    let problem = body(response).await;
    assert_schema("Problem", &problem);
    assert_eq!(problem["code"], code, "{problem:#}");
    problem
}

fn key(suffix: &str) -> String {
    format!("test-key-{suffix}-{}", uuid::Uuid::new_v4().simple())
}

async fn start() -> (RunningGateway, Client) {
    let running = mock_gateway::spawn(local(), fast_config())
        .await
        .expect("mock-шлюз запущен");
    let client = Client::new(&running);
    (running, client)
}

#[tokio::test]
async fn public_and_session_endpoints_match_contract() {
    let (_running, client) = start().await;

    let request_id = uuid::Uuid::new_v4().to_string();
    let response = client
        .http
        .get(format!("{}/v1/capabilities", client.base))
        .header("X-Request-Id", &request_id)
        .send()
        .await
        .expect("ответ получен");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok()),
        Some(request_id.as_str()),
        "шлюз возвращает тот же X-Request-Id"
    );
    assert_schema("Capabilities", &body(response).await);

    let handshake = client
        .request(Method::POST, "/v1/handshake")
        .json(&json!({
            "clientName": "hermes-rg",
            "clientVersion": "0.1.0",
            "apiVersions": { "min": "1.0", "max": "1.0" },
        }))
        .send()
        .await
        .expect("ответ получен");
    assert_eq!(handshake.status(), StatusCode::OK);
    assert_schema("HandshakeResponse", &body(handshake).await);

    let me = client.get("/v1/me").await;
    assert_eq!(me.status(), StatusCode::OK);
    assert_schema("CurrentUser", &body(me).await);

    let catalog = client.get("/v1/commands").await;
    assert_eq!(catalog.status(), StatusCode::OK);
    let catalog = body(catalog).await;
    assert_schema("CommandCatalog", &catalog);
    for command in catalog["commands"].as_array().expect("список команд") {
        jsonschema::validator_for(&command["parameters"])
            .unwrap_or_else(|e| panic!("{}: схема параметров: {e}", command["name"]));
    }

    let diagnostics = client.get("/v1/diagnostics").await;
    assert_eq!(diagnostics.status(), StatusCode::OK);
    assert_schema("Diagnostics", &body(diagnostics).await);

    let logout = client
        .request(Method::POST, "/v1/auth/logout")
        .send()
        .await
        .expect("ответ получен");
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn version_and_request_checks() {
    let (_running, client) = start().await;

    let incompatible = client
        .request(Method::POST, "/v1/handshake")
        .json(&json!({
            "clientName": "hermes-rg",
            "clientVersion": "0.1.0",
            "apiVersions": { "min": "2.0", "max": "2.1" },
        }))
        .send()
        .await
        .expect("ответ получен");
    assert_eq!(incompatible.status(), StatusCode::CONFLICT);
    assert_schema("VersionIncompatible", &body(incompatible).await);

    // Не через client.request(): .header() добавляет второй Hermes-Api-Version, а не заменяет.
    let wrong_version = client
        .http
        .get(format!("{}/v1/me", client.base))
        .header("X-Request-Id", uuid::Uuid::new_v4().to_string())
        .header("Authorization", format!("Bearer {}", client.token))
        .header("Hermes-Api-Version", "2.0")
        .send()
        .await
        .expect("ответ получен");
    assert_problem(wrong_version, StatusCode::CONFLICT, "VERSION_INCOMPATIBLE").await;

    let no_request_id = client
        .http
        .get(format!("{}/v1/capabilities", client.base))
        .send()
        .await
        .expect("ответ получен");
    let problem = assert_problem(no_request_id, StatusCode::BAD_REQUEST, "VALIDATION_FAILED").await;
    assert_schema("ValidationProblem", &problem);

    let no_token = client
        .http
        .get(format!("{}/v1/me", client.base))
        .header("X-Request-Id", uuid::Uuid::new_v4().to_string())
        .header("Hermes-Api-Version", "1.0")
        .send()
        .await
        .expect("ответ получен");
    assert_problem(no_token, StatusCode::UNAUTHORIZED, "AUTH_REQUIRED").await;

    let unknown = client.get("/v1/unknown").await;
    assert_problem(unknown, StatusCode::NOT_FOUND, "NOT_FOUND").await;
}

#[tokio::test]
async fn sync_command_is_idempotent() {
    let (_running, client) = start().await;
    let purge_key = key("purge");
    let parameters = json!({ "queue": "orders" });

    let first = client.execute("queue.purge", &purge_key, &parameters).await;
    assert_eq!(first.status(), StatusCode::OK);
    let first = body(first).await;
    assert_schema("Execution", &first);
    assert_eq!(first["status"], "succeeded");
    assert_eq!(first["result"]["queue"], "orders");

    let repeat = body(client.execute("queue.purge", &purge_key, &parameters).await).await;
    assert_eq!(
        repeat["executionId"], first["executionId"],
        "повтор с тем же ключом не запускает команду заново"
    );

    let conflict = client
        .execute("queue.purge", &purge_key, &json!({ "queue": "billing" }))
        .await;
    assert_problem(conflict, StatusCode::CONFLICT, "IDEMPOTENCY_CONFLICT").await;

    let invalid = client
        .execute(
            "node.restart",
            &key("invalid"),
            &json!({ "nodeId": "server-1" }),
        )
        .await;
    let problem = assert_problem(invalid, StatusCode::BAD_REQUEST, "VALIDATION_FAILED").await;
    assert_schema("ValidationProblem", &problem);
    assert_eq!(problem["fields"][0]["path"], "/nodeId");

    let short_key = client.execute("system.ping", "short", &json!({})).await;
    assert_problem(short_key, StatusCode::BAD_REQUEST, "VALIDATION_FAILED").await;

    let denied = client
        .execute("admin.reset", &key("denied"), &json!({}))
        .await;
    assert_problem(denied, StatusCode::FORBIDDEN, "PERMISSION_DENIED").await;

    let missing = client.execute("no.such", &key("missing"), &json!({})).await;
    assert_problem(missing, StatusCode::NOT_FOUND, "NOT_FOUND").await;
}

async fn wait_final(client: &Client, id: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let execution = body(client.get(&format!("/v1/executions/{id}")).await).await;
        assert_schema("Execution", &execution);
        let status = execution["status"].as_str().unwrap_or_default();
        if matches!(status, "succeeded" | "failed" | "cancelled") {
            return execution;
        }
        assert!(
            Instant::now() < deadline,
            "выполнение не завершилось: {execution:#}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn async_command_completes_and_cancels() {
    let (_running, client) = start().await;

    let started = client
        .execute(
            "node.restart",
            &key("restart"),
            &json!({ "nodeId": "node-1" }),
        )
        .await;
    assert_eq!(started.status(), StatusCode::ACCEPTED);
    let location = started
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let started = body(started).await;
    assert_schema("Execution", &started);
    let id = started["executionId"]
        .as_str()
        .expect("executionId")
        .to_owned();
    assert_eq!(location, Some(format!("/v1/executions/{id}")));

    let finished = wait_final(&client, &id).await;
    assert_eq!(finished["status"], "succeeded");
    assert_eq!(finished["progress"]["percent"], 100.0);

    let late_cancel = client
        .request(Method::POST, &format!("/v1/executions/{id}/cancel"))
        .send()
        .await
        .expect("ответ получен");
    assert_problem(late_cancel, StatusCode::CONFLICT, "COMMAND_NOT_CANCELLABLE").await;

    let second = body(
        client
            .execute(
                "node.restart",
                &key("cancel"),
                &json!({ "nodeId": "node-2" }),
            )
            .await,
    )
    .await;
    let second_id = second["executionId"]
        .as_str()
        .expect("executionId")
        .to_owned();
    let cancel = client
        .request(Method::POST, &format!("/v1/executions/{second_id}/cancel"))
        .send()
        .await
        .expect("ответ получен");
    assert_eq!(cancel.status(), StatusCode::ACCEPTED);
    assert_eq!(body(cancel).await["status"], "cancelled");
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        wait_final(&client, &second_id).await["status"],
        "cancelled",
        "отменённое выполнение не завершается успехом"
    );

    let unknown = client.get("/v1/executions/no-such").await;
    assert_problem(unknown, StatusCode::NOT_FOUND, "NOT_FOUND").await;
}

#[tokio::test]
async fn fault_auth_rate_limit_and_delay() {
    let (_running, client) = start().await;

    client
        .set_faults(&Faults {
            unauthorized: true,
            ..Faults::default()
        })
        .await;
    assert_problem(
        client.get("/v1/me").await,
        StatusCode::UNAUTHORIZED,
        "AUTH_TOKEN_EXPIRED",
    )
    .await;

    client
        .set_faults(&Faults {
            rate_limited: true,
            ..Faults::default()
        })
        .await;
    let limited = client.get("/v1/me").await;
    assert_eq!(
        limited
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    let problem = assert_problem(limited, StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED").await;
    assert_eq!(problem["retryable"], true);
    assert_eq!(problem["retryAfter"], 1);

    client
        .set_faults(&Faults {
            delay_ms: 300,
            ..Faults::default()
        })
        .await;
    let started = Instant::now();
    assert_eq!(client.get("/v1/me").await.status(), StatusCode::OK);
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "задержка применяется"
    );

    client.set_faults(&Faults::default()).await;
    assert_eq!(client.get("/v1/me").await.status(), StatusCode::OK);
}

#[tokio::test]
async fn fault_dropped_response_is_recoverable_by_key() {
    let (_running, client) = start().await;
    client
        .set_faults(&Faults {
            drop_responses: true,
            ..Faults::default()
        })
        .await;
    let purge_key = key("dropped");
    let parameters = json!({ "queue": "orders" });
    let lost = client
        .request(Method::POST, "/v1/commands/queue.purge/executions")
        .header("Idempotency-Key", &purge_key)
        .json(&json!({ "parameters": parameters }))
        .send()
        .await;
    let delivered = match lost {
        Ok(response) => response.json::<Value>().await.is_ok(),
        Err(_) => false,
    };
    assert!(!delivered, "при обрыве клиент не получает итог");

    client.set_faults(&Faults::default()).await;
    let found = client
        .get(&format!("/v1/executions?idempotencyKey={purge_key}"))
        .await;
    assert_eq!(found.status(), StatusCode::OK);
    let found = body(found).await;
    assert_schema("Execution", &found);
    assert_eq!(
        found["status"], "succeeded",
        "команда выполнилась до обрыва"
    );

    let repeat = body(client.execute("queue.purge", &purge_key, &parameters).await).await;
    assert_eq!(repeat["executionId"], found["executionId"]);

    let absent = client
        .get(&format!("/v1/executions?idempotencyKey={}", key("absent")))
        .await;
    assert_problem(absent, StatusCode::NOT_FOUND, "NOT_FOUND").await;
}

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn connect(running: &RunningGateway) -> Ws {
    let mut request = running
        .stream_url()
        .into_client_request()
        .expect("URL потока");
    let headers = request.headers_mut();
    let token = format!("Bearer {}", Config::default().token);
    headers.insert(
        "authorization",
        HeaderValue::from_str(&token).expect("токен"),
    );
    headers.insert(
        "x-request-id",
        HeaderValue::from_str(&uuid::Uuid::new_v4().to_string()).expect("UUID"),
    );
    headers.insert("hermes-api-version", HeaderValue::from_static("1.0"));
    let (ws, _) = tokio_tungstenite::connect_async(request)
        .await
        .expect("поток подключён");
    ws
}

async fn send(ws: &mut Ws, message: &Value) {
    ws.send(Message::Text(message.to_string().into()))
        .await
        .expect("сообщение отправлено");
}

async fn next_json(ws: &mut Ws) -> Value {
    loop {
        let message = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("сообщение пришло вовремя")
            .expect("поток открыт")
            .expect("сообщение без ошибки");
        if let Message::Text(text) = message {
            return serde_json::from_str(text.as_str()).expect("сообщение в JSON");
        }
    }
}

async fn subscribe(ws: &mut Ws, topics: Value) -> Value {
    let id = uuid::Uuid::new_v4().to_string();
    let request = json!({ "type": "subscribe", "id": id, "topics": topics });
    assert_message("Subscribe", &request);
    send(ws, &request).await;
    let reply = next_json(ws).await;
    assert_message("Subscribed", &reply);
    assert_eq!(reply["replyTo"], id);
    reply
}

#[tokio::test]
async fn stream_events_ping_and_command_updates() {
    let (running, client) = start().await;
    let mut ws = connect(&running).await;

    let subscribed = subscribe(
        &mut ws,
        json!([{ "topic": "logs" }, { "topic": "commands" }]),
    )
    .await;
    assert_eq!(subscribed["topics"][0]["sequence"], 0);

    let published = client.publish("logs", json!({ "message": "one" })).await;
    let event = next_json(&mut ws).await;
    assert_message("Event", &event);
    assert_eq!(event, published);
    assert_eq!(event["sequence"], 1);

    let ping = json!({ "type": "ping", "id": uuid::Uuid::new_v4().to_string() });
    assert_message("Ping", &ping);
    send(&mut ws, &ping).await;
    let pong = next_json(&mut ws).await;
    assert_message("Pong", &pong);
    assert_eq!(pong["replyTo"], ping["id"]);

    client
        .execute("system.ping", &key("stream"), &json!({}))
        .await;
    let mut seen = Vec::new();
    while seen.len() < 2 {
        let event = next_json(&mut ws).await;
        assert_message("Event", &event);
        seen.push((event["topic"].clone(), event["sequence"].clone()));
    }
    assert!(seen.contains(&(json!("commands"), json!(1))), "{seen:?}");
    assert!(seen.contains(&(json!("logs"), json!(2))), "{seen:?}");

    send(&mut ws, &json!({ "type": "bogus" })).await;
    let error = next_json(&mut ws).await;
    assert_message("StreamError", &error);
    assert_eq!(error["code"], "VALIDATION_FAILED");
}

#[tokio::test]
async fn stream_resumes_from_cursor_and_reports_gaps() {
    let running = mock_gateway::spawn(
        local(),
        Config {
            retained_events: 3,
            ..fast_config()
        },
    )
    .await
    .expect("mock-шлюз запущен");
    let client = Client::new(&running);
    for n in 1..=5 {
        client.publish("logs", json!({ "n": n })).await;
    }

    // cursor внутри хранимого окна: только повтор пропущенного.
    let mut ws = connect(&running).await;
    let subscribed = subscribe(&mut ws, json!([{ "topic": "logs", "cursor": 3 }])).await;
    assert_eq!(subscribed["topics"][0]["sequence"], 5);
    for expected in 4..=5 {
        let event = next_json(&mut ws).await;
        assert_message("Event", &event);
        assert_eq!(event["sequence"], expected);
    }

    // cursor старше окна: gap, затем то, что хранится.
    let mut ws = connect(&running).await;
    subscribe(&mut ws, json!([{ "topic": "logs", "cursor": 0 }])).await;
    let gap = next_json(&mut ws).await;
    assert_message("Gap", &gap);
    assert_eq!(
        (gap["fromSequence"].clone(), gap["toSequence"].clone()),
        (json!(1), json!(2))
    );
    for expected in 3..=5 {
        assert_eq!(next_json(&mut ws).await["sequence"], expected);
    }

    // Сбой cursorExpired: любой cursor устарел.
    client
        .set_faults(&Faults {
            cursor_expired: true,
            ..Faults::default()
        })
        .await;
    let mut ws = connect(&running).await;
    subscribe(&mut ws, json!([{ "topic": "logs", "cursor": 4 }])).await;
    let gap = next_json(&mut ws).await;
    assert_message("Gap", &gap);
    assert_eq!(gap["code"], "CURSOR_EXPIRED");
    assert_eq!(
        (gap["fromSequence"].clone(), gap["toSequence"].clone()),
        (json!(5), json!(5))
    );
    let next = client.publish("logs", json!({ "n": 6 })).await;
    assert_eq!(
        next_json(&mut ws).await,
        next,
        "после gap поток продолжается"
    );

    // Неизвестная тема — ошибка с replyTo, подписка на остальные подтверждается.
    let mut ws = connect(&running).await;
    let id = uuid::Uuid::new_v4().to_string();
    send(
        &mut ws,
        &json!({ "type": "subscribe", "id": id, "topics": [{ "topic": "nope" }, { "topic": "health" }] }),
    )
    .await;
    let error = next_json(&mut ws).await;
    assert_message("StreamError", &error);
    assert_eq!(error["replyTo"], id);
    assert_message("Subscribed", &next_json(&mut ws).await);
}

#[tokio::test]
async fn fault_stream_drops_without_close_frame() {
    let (running, client) = start().await;
    client
        .set_faults(&Faults {
            drop_stream_after: Some(2),
            ..Faults::default()
        })
        .await;
    let mut ws = connect(&running).await;
    subscribe(&mut ws, json!([{ "topic": "logs" }])).await;
    for n in 1..=3 {
        client.publish("logs", json!({ "n": n })).await;
    }
    assert_eq!(next_json(&mut ws).await["sequence"], 1);
    assert_eq!(next_json(&mut ws).await["sequence"], 2);
    let end = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("обрыв вовремя");
    assert!(
        !matches!(end, Some(Ok(Message::Close(_) | Message::Text(_)))),
        "поток обрывается без close-фрейма и без лишних событий: {end:?}"
    );
}

#[tokio::test]
async fn stream_upgrade_requires_auth() {
    let (running, client) = start().await;
    let request = running
        .stream_url()
        .into_client_request()
        .expect("URL потока");
    let refused = tokio_tungstenite::connect_async(request).await;
    assert!(refused.is_err(), "без токена upgrade отклоняется");

    client
        .set_faults(&Faults {
            rate_limited: true,
            ..Faults::default()
        })
        .await;
    let mut request = running
        .stream_url()
        .into_client_request()
        .expect("URL потока");
    request.headers_mut().insert(
        "x-request-id",
        HeaderValue::from_str(&uuid::Uuid::new_v4().to_string()).expect("UUID"),
    );
    match tokio_tungstenite::connect_async(request).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
            assert_eq!(response.status().as_u16(), 429);
        }
        other => panic!("ожидался HTTP 429: {other:?}"),
    }
}

fn tls_connector(roots: RootCertStore) -> TlsConnector {
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("версии TLS")
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

#[tokio::test]
async fn tls_untrusted_certificate_is_rejected_and_trusted_works() {
    let material = TlsMaterial::self_signed(&["localhost", "127.0.0.1"]).expect("сертификат");
    assert!(
        material
            .cert_pem()
            .starts_with("-----BEGIN CERTIFICATE-----")
    );
    let running = mock_gateway::spawn_tls(local(), fast_config(), &material)
        .await
        .expect("mock-шлюз TLS запущен");
    assert!(running.base_url().starts_with("https://"));
    assert!(running.stream_url().starts_with("wss://"));
    let server_name = ServerName::try_from("localhost").expect("имя сервера");

    let tcp = TcpStream::connect(running.addr()).await.expect("TCP");
    let error = tls_connector(RootCertStore::empty())
        .connect(server_name.clone(), tcp)
        .await
        .expect_err("недоверенный сертификат отклоняется");
    let reason = error
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>())
        .cloned();
    assert!(
        matches!(
            reason,
            Some(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer
            ))
        ),
        "{error}"
    );

    let mut roots = RootCertStore::empty();
    roots
        .add(material.cert_der().clone())
        .expect("корень добавлен");
    let tcp = TcpStream::connect(running.addr()).await.expect("TCP");
    let mut tls = tls_connector(roots)
        .connect(server_name, tcp)
        .await
        .expect("доверенный сертификат принят");
    let request = format!(
        "GET /v1/capabilities HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: {}\r\nConnection: close\r\n\r\n",
        uuid::Uuid::new_v4()
    );
    tls.write_all(request.as_bytes()).await.expect("запрос");
    let mut response = Vec::new();
    let _ = tls.read_to_end(&mut response).await;
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
}
