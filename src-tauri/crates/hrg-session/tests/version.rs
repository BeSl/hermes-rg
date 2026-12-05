//! Согласование версий с mock-шлюзом (spec `version-compatibility`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hrg_core::ErrorCode;
use hrg_core::session::{GatewayFeature, SessionSnapshot, SessionState};
use hrg_gateway::{Credentials, GatewayConfig, RestGateway};
use hrg_session::SessionHandle;
use mock_gateway::{Config, Features, RunningGateway};
use secrecy::SecretString;
use url::Url;

const TIMEOUT: Duration = Duration::from_secs(10);

async fn mock(config: Config) -> RunningGateway {
    mock_gateway::spawn(SocketAddr::from(([127, 0, 0, 1], 0)), config)
        .await
        .expect("mock-шлюз")
}

fn session(mock: &RunningGateway, client_version: &str) -> SessionHandle {
    let mut config = GatewayConfig::new(Url::parse(&mock.base_url()).expect("URL"), client_version);
    config.connect_timeout = Duration::from_secs(3);
    config.request_timeout = Duration::from_secs(5);
    let adapter = Arc::new(RestGateway::new(config).expect("адаптер"));
    SessionHandle::spawn(
        "prod",
        adapter,
        Some(Credentials::Token(SecretString::from("mock-token"))),
    )
}

/// Подключает сессию и ждёт состояния, в котором попытка завершилась.
async fn connect(session: &SessionHandle) -> SessionSnapshot {
    let mut sub = session.subscribe().await.expect("подписка");
    session.connect().await.expect("подключить");
    tokio::time::timeout(TIMEOUT, async {
        loop {
            let delta = sub.deltas.recv().await.expect("дельта");
            sub.snapshot.apply_delta(&delta).expect("ревизии подряд");
            if !matches!(
                delta.to,
                SessionState::Connecting | SessionState::Authenticating
            ) {
                return sub.snapshot.clone();
            }
        }
    })
    .await
    .expect("попытка завершилась вовремя")
}

fn range(min: &str, max: &str) -> (String, String) {
    (min.to_owned(), max.to_owned())
}

#[tokio::test]
async fn outdated_client_is_incompatible_with_required_version() {
    let mock = mock(Config {
        min_client_version: "1.4.0".to_owned(),
        ..Config::default()
    })
    .await;
    let session = session(&mock, "1.2.0");
    let snapshot = connect(&session).await;
    assert_eq!(snapshot.state, SessionState::Incompatible);
    assert_eq!(snapshot.error, Some(ErrorCode::VersionIncompatible));
    let message = snapshot.message.expect("причина");
    assert!(message.contains("1.4.0"), "{message}");
    assert!(message.contains("Обновите приложение"), "{message}");
    assert_eq!(snapshot.api_version, None);
    assert_eq!(snapshot.features, None);

    // `incompatible` — без автоматических повторов.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let later = session.snapshot().await.expect("снимок");
    assert_eq!(later.state, SessionState::Incompatible);
    assert_eq!(later.revision, snapshot.revision);
}

#[tokio::test]
async fn no_common_protocol_is_incompatible_before_handshake() {
    let mock = mock(Config {
        api_versions: range("2.0", "2.3"),
        ..Config::default()
    })
    .await;
    let session = session(&mock, "0.1.0");
    let mut sub = session.subscribe().await.expect("подписка");
    session.connect().await.expect("подключить");
    let first = tokio::time::timeout(TIMEOUT, sub.deltas.recv())
        .await
        .expect("вовремя")
        .expect("дельта");
    assert_eq!(first.to, SessionState::Connecting);
    let second = tokio::time::timeout(TIMEOUT, sub.deltas.recv())
        .await
        .expect("вовремя")
        .expect("дельта");
    // Несовместимость видна по capabilities: до входа и рукопожатия.
    assert_eq!(second.from, SessionState::Connecting);
    assert_eq!(second.to, SessionState::Incompatible);
    assert_eq!(second.error, Some(ErrorCode::VersionIncompatible));
    let message = second.message.expect("причина");
    assert!(message.contains("2.0–2.3"), "{message}");
}

#[tokio::test]
async fn compatible_versions_expose_negotiated_version_and_features() {
    let mock = mock(Config {
        api_versions: range("0.9", "1.0"),
        features: Features {
            cancel: false,
            ..Features::default()
        },
        ..Config::default()
    })
    .await;
    let session = session(&mock, "0.1.0");
    let snapshot = connect(&session).await;
    assert_eq!(snapshot.state, SessionState::Connected);
    assert_eq!(snapshot.api_version.as_deref(), Some("1.0"));
    let features = snapshot.features.expect("функции шлюза");
    assert_eq!(
        features.require(GatewayFeature::Cancel),
        Err("Шлюз не поддерживает отмену")
    );
    assert_eq!(features.require(GatewayFeature::Cursor), Ok(()));
    assert_eq!(features.require(GatewayFeature::Idempotency), Ok(()));
    session.disconnect().await.expect("отключить");
}
