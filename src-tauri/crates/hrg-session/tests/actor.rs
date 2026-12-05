//! Actor сессии против mock-шлюза (`tools/mock-gateway`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hrg_core::ErrorCode;
use hrg_core::session::{SessionDelta, SessionSnapshot, SessionState, TransitionCause};
use hrg_gateway::{Credentials, GatewayConfig, RestGateway};
use hrg_session::{SessionError, SessionHandle, StateSubscription};
use mock_gateway::{Config, Faults, RunningGateway};
use secrecy::SecretString;
use tokio::sync::broadcast::error::TryRecvError;
use url::Url;

const TIMEOUT: Duration = Duration::from_secs(10);

async fn mock() -> RunningGateway {
    mock_gateway::spawn(SocketAddr::from(([127, 0, 0, 1], 0)), Config::default())
        .await
        .expect("mock-шлюз")
}

fn adapter(base: &str) -> Arc<RestGateway> {
    let mut config = GatewayConfig::new(Url::parse(base).expect("URL"), "0.1.0");
    config.connect_timeout = Duration::from_secs(3);
    config.request_timeout = Duration::from_secs(5);
    Arc::new(RestGateway::new(config).expect("адаптер"))
}

fn token(value: &str) -> Option<Credentials> {
    Some(Credentials::Token(SecretString::from(value)))
}

async fn next(sub: &mut StateSubscription) -> SessionDelta {
    tokio::time::timeout(TIMEOUT, sub.deltas.recv())
        .await
        .expect("дельта вовремя")
        .expect("дельта")
}

/// Дельты до состояния `until` включительно; снимок подписки применяет их подряд.
async fn until(sub: &mut StateSubscription, until: SessionState) -> Vec<SessionDelta> {
    let mut deltas = Vec::new();
    loop {
        let delta = next(sub).await;
        assert_eq!(
            sub.snapshot.apply_delta(&delta),
            Ok(true),
            "ревизии подряд: {delta:?}"
        );
        let done = delta.to == until;
        deltas.push(delta);
        if done {
            return deltas;
        }
    }
}

fn states(deltas: &[SessionDelta]) -> Vec<SessionState> {
    deltas.iter().map(|d| d.to).collect()
}

#[tokio::test]
async fn connect_goes_through_authenticating_to_connected() {
    let mock = mock().await;
    let session = SessionHandle::spawn("prod", adapter(&mock.base_url()), token("mock-token"));
    let mut sub = session.subscribe().await.expect("подписка");
    assert_eq!(sub.snapshot.state, SessionState::Disconnected);
    assert_eq!(sub.snapshot.revision, 0);

    session.connect().await.expect("подключить");
    let deltas = until(&mut sub, SessionState::Connected).await;
    assert_eq!(
        states(&deltas),
        [
            SessionState::Connecting,
            SessionState::Authenticating,
            SessionState::Connected
        ]
    );
    let snapshot = session.snapshot().await.expect("снимок");
    assert_eq!(snapshot, sub.snapshot);
    assert_eq!(snapshot.revision, 3);
    assert!(snapshot.connected_at_ms.is_some());
    assert!(
        snapshot
            .gateway_version
            .as_deref()
            .is_some_and(|v| !v.is_empty())
    );
    assert_eq!(snapshot.cause, Some(TransitionCause::Authenticated));

    // Повторное «Подключить» в `connected` отклоняется без перехода.
    let error = session.connect().await.expect_err("уже подключена");
    assert!(matches!(error, SessionError::InvalidTransition(_)));
    assert!(matches!(sub.deltas.try_recv(), Err(TryRecvError::Empty)));

    session.disconnect().await.expect("отключить");
    let delta = next(&mut sub).await;
    assert_eq!(delta.to, SessionState::Disconnected);
    assert_eq!(delta.cause, TransitionCause::OperatorDisconnect);
    assert_eq!(delta.connected_at_ms, None);
}

#[tokio::test]
async fn wrong_token_is_auth_required_without_retries() {
    let mock = mock().await;
    let session = SessionHandle::spawn("prod", adapter(&mock.base_url()), token("wrong"));
    let mut sub = session.subscribe().await.expect("подписка");
    session.connect().await.expect("подключить");
    let deltas = until(&mut sub, SessionState::AuthRequired).await;
    let last = deltas.last().expect("дельта");
    assert_eq!(last.error, Some(ErrorCode::AuthRequired));
    assert_eq!(last.cause, TransitionCause::Error);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(matches!(sub.deltas.try_recv(), Err(TryRecvError::Empty)));

    // Новые учётные данные и «Подключить» из `auth_required`.
    session
        .set_credentials(token("mock-token"))
        .await
        .expect("токен");
    session.connect().await.expect("подключить снова");
    let deltas = until(&mut sub, SessionState::Connected).await;
    assert_eq!(deltas[0].error, None);
}

#[tokio::test]
async fn dns_failure_is_failed_with_network_dns() {
    let session = SessionHandle::spawn(
        "prod",
        adapter("http://hermes-rg-no-such-host.invalid:8443"),
        token("mock-token"),
    );
    let mut sub = session.subscribe().await.expect("подписка");
    session.connect().await.expect("подключить");
    let deltas = until(&mut sub, SessionState::Failed).await;
    assert_eq!(
        states(&deltas),
        [SessionState::Connecting, SessionState::Failed]
    );
    let last = deltas.last().expect("дельта");
    assert_eq!(last.error, Some(ErrorCode::NetworkDns));
    assert!(last.message.as_deref().is_some_and(|m| !m.is_empty()));
}

#[tokio::test]
async fn disconnect_cancels_attempt_in_progress() {
    let mock = mock().await;
    mock.gateway().set_faults(Faults {
        delay_ms: 1500,
        ..Faults::default()
    });
    let session = SessionHandle::spawn("prod", adapter(&mock.base_url()), token("mock-token"));
    let mut sub = session.subscribe().await.expect("подписка");
    session.connect().await.expect("подключить");
    assert_eq!(next(&mut sub).await.to, SessionState::Connecting);

    session.disconnect().await.expect("отключить");
    let delta = next(&mut sub).await;
    assert_eq!(delta.from, SessionState::Connecting);
    assert_eq!(delta.to, SessionState::Disconnected);

    // Поздний ответ прерванной попытки не меняет состояние.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(matches!(sub.deltas.try_recv(), Err(TryRecvError::Empty)));
    let snapshot = session.snapshot().await.expect("снимок");
    assert_eq!(snapshot.state, SessionState::Disconnected);
    assert_eq!(snapshot.revision, 2);

    // Повторное «Отключить» в `disconnected` отклоняется.
    assert!(session.disconnect().await.is_err());
}

#[tokio::test]
async fn late_subscriber_gets_snapshot_and_following_deltas_only() {
    let mock = mock().await;
    let session = SessionHandle::spawn("prod", adapter(&mock.base_url()), token("mock-token"));
    let mut first = session.subscribe().await.expect("подписка");
    session.connect().await.expect("подключить");
    until(&mut first, SessionState::Connected).await;

    let mut late = session.subscribe().await.expect("поздняя подписка");
    assert_eq!(late.snapshot.state, SessionState::Connected);
    assert_eq!(late.snapshot.revision, 3);
    assert!(matches!(late.deltas.try_recv(), Err(TryRecvError::Empty)));

    session.disconnect().await.expect("отключить");
    let delta = next(&mut late).await;
    assert_eq!(delta.revision, 4);
    let mut ui: SessionSnapshot = late.snapshot.clone();
    assert_eq!(ui.apply_delta(&delta), Ok(true));
    assert_eq!(ui, session.snapshot().await.expect("снимок"));
}

#[tokio::test]
async fn sessions_are_isolated() {
    let prod = mock().await;
    let stage = mock().await;
    let a = SessionHandle::spawn("prod", adapter(&prod.base_url()), token("mock-token"));
    let b = SessionHandle::spawn("stage", adapter(&stage.base_url()), token("wrong"));
    let mut sub_a = a.subscribe().await.expect("подписка");
    let mut sub_b = b.subscribe().await.expect("подписка");
    a.connect().await.expect("prod");
    b.connect().await.expect("stage");
    until(&mut sub_a, SessionState::Connected).await;
    until(&mut sub_b, SessionState::AuthRequired).await;
    assert_eq!(
        a.snapshot().await.expect("prod").state,
        SessionState::Connected
    );
    assert_eq!(a.profile_id(), "prod");
    assert_eq!(sub_b.snapshot.profile_id, "stage");
}

#[tokio::test]
async fn clone_of_handle_keeps_actor_alive() {
    let session = SessionHandle::spawn("prod", adapter("http://127.0.0.1:9"), None);
    let clone = session.clone();
    drop(session);
    // Клон держит actor живым.
    assert_eq!(
        clone.snapshot().await.expect("снимок").state,
        SessionState::Disconnected
    );
}
