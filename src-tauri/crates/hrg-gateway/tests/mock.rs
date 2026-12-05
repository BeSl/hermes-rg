//! `RestGateway` против mock-шлюза (`tools/mock-gateway`).

use std::net::SocketAddr;
use std::time::Duration;

use hrg_core::ErrorCode;
use hrg_gateway::{
    Credentials, EventStream, ExecuteCommand, ExecutionStatus, GatewayAdapter, GatewayConfig,
    RestGateway, StreamMessage, TopicCursor, new_request_id,
};
use mock_gateway::tls::TlsMaterial;
use mock_gateway::{Config, EventSpec, Faults, RunningGateway};
use secrecy::SecretString;
use serde_json::{Map, Value, json};
use url::Url;

const TIMEOUT: Duration = Duration::from_secs(10);

fn local() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn config(base: &str) -> GatewayConfig {
    let mut config = GatewayConfig::new(Url::parse(base).expect("URL"), "0.1.0");
    config.connect_timeout = Duration::from_secs(3);
    config.request_timeout = Duration::from_secs(5);
    config
}

async fn mock(config: Config) -> RunningGateway {
    mock_gateway::spawn(local(), config)
        .await
        .expect("mock-шлюз")
}

/// Адаптер после входа и рукопожатия.
async fn connected(mock: &RunningGateway) -> RestGateway {
    let gw = RestGateway::new(config(&mock.base_url())).expect("адаптер");
    gw.authenticate(Credentials::Token(SecretString::from("mock-token")))
        .await
        .expect("вход");
    let handshake = gw.connect().await.expect("рукопожатие");
    assert_eq!(handshake.api_version, "1.0");
    gw
}

fn params(value: Value) -> Map<String, Value> {
    value.as_object().cloned().expect("объект")
}

fn execute(command: &str, parameters: Value, key: &str) -> ExecuteCommand {
    ExecuteCommand {
        command: command.to_owned(),
        parameters: params(parameters),
        idempotency_key: key.to_owned(),
        request_id: new_request_id(),
    }
}

async fn next(stream: &mut Box<dyn EventStream>) -> StreamMessage {
    tokio::time::timeout(TIMEOUT, stream.next())
        .await
        .expect("сообщение вовремя")
        .expect("поток открыт")
        .expect("сообщение без ошибки")
}

fn log(text: &str) -> EventSpec {
    EventSpec {
        source: Some("test".to_owned()),
        data: json!({ "text": text }),
        ..EventSpec::default()
    }
}

#[tokio::test]
async fn capabilities_without_login() {
    let mock = mock(Config::default()).await;
    let gw = RestGateway::new(config(&mock.base_url())).expect("адаптер");
    let caps = gw.capabilities().await.expect("capabilities");
    assert_eq!(caps.api_versions.min, "1.0");
    assert!(caps.topics.iter().any(|t| t == "logs"));
    assert!(caps.features.cancel);
}

#[tokio::test]
async fn session_calls_after_handshake() {
    let mock = mock(Config::default()).await;
    let gw = connected(&mock).await;
    assert_eq!(gw.api_version().as_deref(), Some("1.0"));

    let me = gw.current_user().await.expect("me");
    assert_eq!(me.subject, "mock-user");

    let catalog = gw.commands().await.expect("каталог");
    let purge = catalog
        .commands
        .iter()
        .find(|c| c.name == "queue.purge")
        .expect("queue.purge");
    assert_eq!(purge.confirm_target.as_deref(), Some("queue"));
    let reset = catalog
        .commands
        .iter()
        .find(|c| c.name == "admin.reset")
        .expect("admin.reset");
    assert!(!reset.allowed);

    let diagnostics = gw.diagnostics().await.expect("диагностика");
    assert!(!diagnostics.components.is_empty());

    gw.logout().await.expect("выход");
    let error = gw.current_user().await.expect_err("после выхода");
    assert_eq!(error.code, ErrorCode::AuthRequired);
}

#[tokio::test]
async fn wrong_token_is_auth_required() {
    let mock = mock(Config::default()).await;
    let gw = RestGateway::new(config(&mock.base_url())).expect("адаптер");
    gw.authenticate(Credentials::Token(SecretString::from("wrong")))
        .await
        .expect("вход");
    let error = gw.connect().await.expect_err("отказ");
    assert_eq!(error.code, ErrorCode::AuthRequired);
    assert_eq!(error.status, Some(401));
    assert!(error.request_id.is_some());
}

#[tokio::test]
async fn calls_without_handshake_are_version_incompatible() {
    let mock = mock(Config::default()).await;
    let gw = RestGateway::new(config(&mock.base_url())).expect("адаптер");
    gw.authenticate(Credentials::Token(SecretString::from("mock-token")))
        .await
        .expect("вход");
    let error = gw.commands().await.expect_err("без версии");
    assert_eq!(error.code, ErrorCode::VersionIncompatible);
}

#[tokio::test]
async fn sync_command_keeps_request_id_and_idempotency() {
    let mock = mock(Config::default()).await;
    let gw = connected(&mock).await;
    let request = execute(
        "queue.purge",
        json!({ "queue": "orders" }),
        "key-purge-0000001",
    );
    let request_id = request.request_id.clone();
    let execution = gw.execute(request).await.expect("выполнение");
    assert_eq!(execution.status, ExecutionStatus::Succeeded);
    assert_eq!(execution.request_id, request_id);
    assert_eq!(
        execution.result,
        Some(json!({ "queue": "orders", "purged": 42 }))
    );

    // Повтор с тем же ключом возвращает то же выполнение.
    let again = gw
        .execute(execute(
            "queue.purge",
            json!({ "queue": "orders" }),
            "key-purge-0000001",
        ))
        .await
        .expect("повтор");
    assert_eq!(again.execution_id, execution.execution_id);

    let conflict = gw
        .execute(execute(
            "queue.purge",
            json!({ "queue": "other" }),
            "key-purge-0000001",
        ))
        .await
        .expect_err("конфликт");
    assert_eq!(conflict.code, ErrorCode::IdempotencyConflict);

    let found = gw.find_execution("key-purge-0000001").await.expect("поиск");
    assert_eq!(found.map(|e| e.execution_id), Some(execution.execution_id));
    assert_eq!(
        gw.find_execution("key-missing-000001")
            .await
            .expect("поиск"),
        None
    );
}

#[tokio::test]
async fn validation_and_permission_errors() {
    let mock = mock(Config::default()).await;
    let gw = connected(&mock).await;
    let invalid = gw
        .execute(execute(
            "node.restart",
            json!({ "nodeId": "bad" }),
            "key-invalid-000001",
        ))
        .await
        .expect_err("валидация");
    assert_eq!(invalid.code, ErrorCode::ValidationFailed);
    assert!(
        invalid.fields.iter().any(|f| f.path == "/nodeId"),
        "{invalid:?}"
    );

    let denied = gw
        .execute(execute("admin.reset", json!({}), "key-denied-0000001"))
        .await
        .expect_err("запрет");
    assert_eq!(denied.code, ErrorCode::PermissionDenied);

    let missing = gw
        .command_status("no-such-execution")
        .await
        .expect_err("нет");
    assert_eq!(missing.code, ErrorCode::NotFound);
}

#[tokio::test]
async fn async_command_status_and_cancel() {
    let mock = mock(Config {
        async_command_duration: Duration::from_secs(4),
        ..Config::default()
    })
    .await;
    let gw = connected(&mock).await;
    let started = gw
        .execute(execute(
            "node.restart",
            json!({ "nodeId": "node-1" }),
            "key-restart-000001",
        ))
        .await
        .expect("запуск");
    assert!(!started.status.is_final());
    let status = gw
        .command_status(&started.execution_id)
        .await
        .expect("статус");
    assert_eq!(status.execution_id, started.execution_id);
    let cancelled = gw.cancel(&started.execution_id).await.expect("отмена");
    assert_eq!(cancelled.status, ExecutionStatus::Cancelled);

    let sync = gw
        .execute(execute("system.ping", json!({}), "key-ping-000000001"))
        .await
        .expect("ping");
    let error = gw
        .cancel(&sync.execution_id)
        .await
        .expect_err("не отменяется");
    assert_eq!(error.code, ErrorCode::CommandNotCancellable);
}

#[tokio::test]
async fn faults_map_to_error_codes() {
    let mock = mock(Config::default()).await;
    let gw = connected(&mock).await;

    mock.gateway().set_faults(Faults {
        rate_limited: true,
        ..Faults::default()
    });
    let limited = gw.commands().await.expect_err("лимит");
    assert_eq!(limited.code, ErrorCode::RateLimited);
    assert_eq!(limited.retry_after, Some(1));
    assert!(limited.retryable());

    mock.gateway().set_faults(Faults {
        unauthorized: true,
        ..Faults::default()
    });
    let expired = gw.commands().await.expect_err("токен истёк");
    assert_eq!(expired.code, ErrorCode::AuthTokenExpired);

    mock.gateway().set_faults(Faults {
        drop_responses: true,
        ..Faults::default()
    });
    let dropped = gw
        .execute(execute(
            "queue.purge",
            json!({ "queue": "q" }),
            "key-dropped-000001",
        ))
        .await
        .expect_err("обрыв");
    assert_eq!(dropped.code, ErrorCode::ConnectionLost, "{dropped:?}");
    mock.gateway().set_faults(Faults::default());
    // Итог восстанавливается по idempotency key.
    let found = gw
        .find_execution("key-dropped-000001")
        .await
        .expect("поиск");
    assert!(found.is_some());
}

#[tokio::test]
async fn request_timeout_is_network_timeout() {
    let mock = mock(Config::default()).await;
    let mut cfg = config(&mock.base_url());
    cfg.request_timeout = Duration::from_millis(300);
    let gw = RestGateway::new(cfg).expect("адаптер");
    mock.gateway().set_faults(Faults {
        delay_ms: 2000,
        ..Faults::default()
    });
    let error = gw.capabilities().await.expect_err("таймаут");
    assert_eq!(error.code, ErrorCode::NetworkTimeout);
}

#[tokio::test]
async fn closed_port_is_network_unreachable() {
    let addr = {
        let listener = std::net::TcpListener::bind(local()).expect("порт");
        listener.local_addr().expect("адрес")
    };
    let gw = RestGateway::new(config(&format!("http://{addr}"))).expect("адаптер");
    let error = gw.capabilities().await.expect_err("закрытый порт");
    assert_eq!(error.code, ErrorCode::NetworkUnreachable, "{error:?}");
    assert!(error.retryable());
}

#[tokio::test]
async fn stream_subscribe_events_ping_and_cursor() {
    let mock = mock(Config::default()).await;
    let gw = connected(&mock).await;
    for i in 0..3 {
        mock.gateway().publish("logs", log(&format!("old {i}")));
    }

    let mut subscription = gw
        .subscribe(&[TopicCursor::after("logs", 1), TopicCursor::live("health")])
        .await
        .expect("подписка");
    assert!(subscription.outcome.rejected.is_empty());
    let logs = subscription
        .outcome
        .confirmed
        .iter()
        .find(|t| t.topic == "logs")
        .expect("logs");
    assert_eq!(logs.sequence, 3);
    let stream = &mut subscription.stream;

    // Повтор после cursor = 1: события 2 и 3.
    for expected in [2, 3] {
        match next(stream).await {
            StreamMessage::Event(e) => {
                assert_eq!((e.topic.as_str(), e.sequence), ("logs", expected));
            }
            other => panic!("ожидалось событие: {other:?}"),
        }
    }

    mock.gateway().publish("logs", log("live"));
    match next(stream).await {
        StreamMessage::Event(e) => {
            assert_eq!(e.sequence, 4);
            assert_eq!(e.data["text"], "live");
            assert_eq!(e.source.as_deref(), Some("test"));
        }
        other => panic!("ожидалось событие: {other:?}"),
    }

    let id = stream.ping().await.expect("ping");
    loop {
        match next(stream).await {
            StreamMessage::Pong { reply_to } => {
                assert_eq!(reply_to, id);
                break;
            }
            StreamMessage::Event(_) => {}
            other => panic!("ожидался pong: {other:?}"),
        }
    }

    // Неизвестная тема отклоняется, известная подтверждается.
    let outcome = stream
        .subscribe(&[TopicCursor::live("commands"), TopicCursor::live("nope")])
        .await
        .expect("подписка");
    assert!(outcome.confirmed.iter().any(|t| t.topic == "commands"));
    assert_eq!(outcome.rejected.len(), 1, "{outcome:?}");

    stream
        .unsubscribe(&["logs".to_owned()])
        .await
        .expect("отписка");
    stream.close().await.expect("закрытие");
}

#[tokio::test]
async fn stream_reports_gap_and_drop() {
    let mock = mock(Config::default()).await;
    let gw = connected(&mock).await;
    for i in 0..5 {
        mock.gateway().publish("logs", log(&format!("e{i}")));
    }
    mock.gateway().set_faults(Faults {
        cursor_expired: true,
        drop_stream_after: Some(1),
        ..Faults::default()
    });
    let mut subscription = gw
        .subscribe(&[TopicCursor::after("logs", 2)])
        .await
        .expect("подписка");
    let stream = &mut subscription.stream;
    match next(stream).await {
        StreamMessage::Gap(gap) => {
            assert_eq!((gap.from_sequence, gap.to_sequence), (3, 5));
        }
        other => panic!("ожидался gap: {other:?}"),
    }
    mock.gateway().publish("logs", log("after gap"));
    assert!(matches!(next(stream).await, StreamMessage::Event(_)));
    // После одного события mock закрывает соединение без close-фрейма.
    let end = tokio::time::timeout(TIMEOUT, stream.next())
        .await
        .expect("вовремя");
    match end {
        Some(Err(e)) => assert_eq!(e.code, ErrorCode::ConnectionLost),
        None => {}
        Some(Ok(other)) => panic!("ожидался обрыв: {other:?}"),
    }
}

#[tokio::test]
async fn stream_upgrade_errors_carry_codes() {
    let mock = mock(Config::default()).await;
    let gw = RestGateway::new(config(&mock.base_url())).expect("адаптер");
    let error = gw
        .subscribe(&[TopicCursor::live("logs")])
        .await
        .expect_err("без входа");
    assert_eq!(error.code, ErrorCode::AuthRequired);

    let gw = connected(&mock).await;
    mock.gateway().set_faults(Faults {
        rate_limited: true,
        ..Faults::default()
    });
    let error = gw
        .subscribe(&[TopicCursor::live("logs")])
        .await
        .expect_err("лимит");
    assert_eq!(error.code, ErrorCode::RateLimited);
    assert_eq!(error.retry_after, Some(1));
}

#[tokio::test]
async fn untrusted_certificate_is_tls_untrusted() {
    let material = TlsMaterial::self_signed(&["localhost", "127.0.0.1"]).expect("сертификат");
    let mock = mock_gateway::spawn_tls(local(), Config::default(), &material)
        .await
        .expect("mock-шлюз TLS");
    let base = format!("https://localhost:{}", mock.addr().port());

    let gw = RestGateway::new(config(&base)).expect("адаптер");
    let error = gw
        .capabilities()
        .await
        .expect_err("недоверенный сертификат");
    assert_eq!(error.code, ErrorCode::TlsUntrusted, "{error:?}");
    assert!(!error.retryable());

    gw.authenticate(Credentials::Token(SecretString::from("mock-token")))
        .await
        .expect("вход");
    let error = gw
        .subscribe(&[TopicCursor::live("logs")])
        .await
        .expect_err("WSS с недоверенным сертификатом");
    assert_eq!(error.code, ErrorCode::TlsUntrusted, "{error:?}");
}

#[tokio::test]
async fn trusted_extra_root_connects_over_https_and_wss() {
    let material = TlsMaterial::self_signed(&["localhost", "127.0.0.1"]).expect("сертификат");
    let mock = mock_gateway::spawn_tls(local(), Config::default(), &material)
        .await
        .expect("mock-шлюз TLS");
    let mut cfg = config(&format!("https://localhost:{}", mock.addr().port()));
    cfg.extra_roots = vec![material.cert_der().clone()];
    let gw = RestGateway::new(cfg).expect("адаптер");
    gw.authenticate(Credentials::Token(SecretString::from("mock-token")))
        .await
        .expect("вход");
    gw.connect().await.expect("рукопожатие по HTTPS");
    let mut subscription = gw
        .subscribe(&[TopicCursor::live("logs")])
        .await
        .expect("подписка по WSS");
    mock.gateway().publish("logs", log("tls"));
    assert!(matches!(
        next(&mut subscription.stream).await,
        StreamMessage::Event(_)
    ));
}
