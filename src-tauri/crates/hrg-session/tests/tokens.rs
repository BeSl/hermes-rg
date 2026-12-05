//! Обновление токена SSO и выход с отзывом против mock-шлюза и mock-IdP
//! (spec `credential-storage`: «Автоматическое обновление токена», «Выход и
//! очистка»; задача 5.7). Браузер имитируется HTTP-запросами.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use hrg_core::ErrorCode;
use hrg_core::session::{SessionDelta, SessionState};
use hrg_gateway::{
    GatewayAdapter, GatewayConfig, OidcLogin, OidcRefresher, OidcTokens, RestGateway,
    oidc_parameters,
};
use hrg_session::{
    REFRESH_MARGIN, Revocation, SessionHandle, SessionOptions, StateSubscription, TokenManager,
};
use mock_gateway::idp::{IdpConfig, IdpFaults, RunningIdp, spawn_idp};
use mock_gateway::{Config, RunningGateway};
use secrecy::ExposeSecret;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

const TIMEOUT: Duration = Duration::from_secs(20);

fn local() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn config(base: &str) -> GatewayConfig {
    let mut config = GatewayConfig::new(Url::parse(base).expect("URL"), "0.1.0");
    config.connect_timeout = Duration::from_secs(3);
    config.request_timeout = Duration::from_secs(5);
    config
}

struct Setup {
    idp: RunningIdp,
    gateway: RunningGateway,
    adapter: Arc<RestGateway>,
    refresher: Arc<OidcRefresher>,
    tokens: OidcTokens,
}

/// GET без следования redirect: статус и `Location`.
async fn get(url: &Url) -> (u16, Option<String>) {
    let host = url.host_str().expect("host");
    let port = url.port_or_known_default().expect("порт");
    let mut socket = TcpStream::connect((host, port)).await.expect("соединение");
    let target = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    };
    let request =
        format!("GET {target} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
    socket.write_all(request.as_bytes()).await.expect("запрос");
    let mut response = Vec::new();
    socket.read_to_end(&mut response).await.expect("ответ");
    let text = String::from_utf8_lossy(&response);
    let mut lines = text.lines();
    let status = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .expect("статус");
    let location = lines.take_while(|line| !line.is_empty()).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("location")
            .then(|| value.trim().to_owned())
    });
    (status, location)
}

/// IdP, шлюз, вход через SSO и `OidcRefresher`.
async fn setup() -> Setup {
    let idp = spawn_idp(local(), IdpConfig::default())
        .await
        .expect("mock-IdP");
    let gateway = mock_gateway::spawn(
        local(),
        Config {
            oidc: Some(idp.idp().parameters()),
            ..Config::default()
        },
    )
    .await
    .expect("mock-шлюз");
    let config = config(&gateway.base_url());
    let adapter = Arc::new(RestGateway::new(config.clone()).expect("адаптер"));
    let capabilities = adapter.capabilities().await.expect("capabilities");
    let params = oidc_parameters(&capabilities, None).expect("параметры IdP");

    let login = OidcLogin::start(&config, &params).await.expect("discovery");
    let authorize = login.authorize_url().clone();
    let browser = tokio::spawn(async move {
        let (status, location) = get(&authorize).await;
        assert_eq!(status, 302, "IdP отвечает redirect");
        get(&Url::parse(&location.expect("Location")).expect("URL"))
            .await
            .0
    });
    let tokens = login.finish(TIMEOUT).await.expect("вход");
    assert_eq!(browser.await.expect("браузер"), 200);
    let refresher = Arc::new(
        OidcRefresher::start(&config, &params)
            .await
            .expect("discovery для обновления"),
    );
    Setup {
        idp,
        gateway,
        adapter,
        refresher,
        tokens,
    }
}

/// Токены, истекающие через `left`.
fn expiring(tokens: &OidcTokens, left: Duration) -> OidcTokens {
    let mut tokens = tokens.clone();
    tokens.expires_at = Some(SystemTime::now() + left);
    tokens
}

fn session(setup: &Setup, manager: &Arc<TokenManager>) -> SessionHandle {
    SessionHandle::spawn_sso(
        "prod",
        setup.adapter.clone(),
        Arc::clone(manager),
        SessionOptions::default(),
    )
}

async fn next(sub: &mut StateSubscription) -> SessionDelta {
    let delta = tokio::time::timeout(TIMEOUT, sub.deltas.recv())
        .await
        .expect("дельта вовремя")
        .expect("дельта");
    assert_eq!(sub.snapshot.apply_delta(&delta), Ok(true), "{delta:?}");
    delta
}

async fn until(sub: &mut StateSubscription, state: SessionState) -> SessionDelta {
    loop {
        let delta = next(sub).await;
        if delta.to == state {
            return delta;
        }
    }
}

/// Нет дельт за `period`.
async fn quiet(sub: &mut StateSubscription, period: Duration) {
    if let Ok(delta) = tokio::time::timeout(period, sub.deltas.recv()).await {
        panic!("неожиданная дельта: {delta:?}");
    }
}

#[tokio::test]
async fn planned_refresh_keeps_session() {
    let setup = setup().await;
    // Плановое обновление — через 2 с после подключения.
    let tokens = expiring(&setup.tokens, REFRESH_MARGIN + Duration::from_secs(2));
    let manager = Arc::new(TokenManager::new(tokens, setup.refresher.clone()));
    let mut updates = manager.subscribe();
    let session = session(&setup, &manager);
    let mut sub = session.subscribe().await.expect("подписка");
    session.connect().await.expect("подключить");
    until(&mut sub, SessionState::Connected).await;
    assert_eq!(setup.idp.idp().refresh_count(), 0, "рано обновлять");

    tokio::time::timeout(TIMEOUT, updates.changed())
        .await
        .expect("обновление вовремя")
        .expect("обновление");
    let renewed = updates.borrow_and_update().clone();
    assert_eq!(renewed.access_token.expose_secret(), "mock-token-1");
    assert_ne!(
        renewed
            .refresh_token
            .as_ref()
            .map(|t| t.expose_secret().to_owned()),
        setup
            .tokens
            .refresh_token
            .as_ref()
            .map(|t| t.expose_secret().to_owned()),
        "refresh-токен ротирован"
    );
    assert_eq!(setup.idp.idp().refresh_count(), 1);

    // Старый токен больше не действует, а сессия работает с новым.
    setup.gateway.gateway().expire_token("mock-token");
    setup
        .adapter
        .current_user()
        .await
        .expect("запрос с новым токеном");
    quiet(&mut sub, Duration::from_secs(1)).await;
    assert_eq!(sub.snapshot.state, SessionState::Connected);
}

#[tokio::test]
async fn parallel_requests_share_one_refresh() {
    let setup = setup().await;
    setup.idp.idp().set_faults(IdpFaults {
        refresh_delay_ms: 300,
        ..IdpFaults::default()
    });
    let manager = Arc::new(TokenManager::new(
        setup.tokens.clone(),
        setup.refresher.clone(),
    ));
    let (_, generation) = manager.tokens().await;
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let manager = Arc::clone(&manager);
            tokio::spawn(async move { manager.refresh(generation).await })
        })
        .collect();
    for task in tasks {
        let (tokens, renewed) = task.await.expect("задача").expect("обновление");
        assert_eq!(renewed, generation + 1);
        assert_eq!(tokens.access_token.expose_secret(), "mock-token-1");
    }
    assert_eq!(setup.idp.idp().refresh_count(), 1, "одно обновление");
}

#[tokio::test]
async fn expired_token_response_triggers_refresh() {
    let setup = setup().await;
    // Часы клиента считают токен действующим, шлюз — нет.
    setup.gateway.gateway().expire_token("mock-token");
    let manager = Arc::new(TokenManager::new(
        setup.tokens.clone(),
        setup.refresher.clone(),
    ));
    let session = session(&setup, &manager);
    let mut sub = session.subscribe().await.expect("подписка");
    session.connect().await.expect("подключить");
    until(&mut sub, SessionState::Connected).await;
    assert_eq!(setup.idp.idp().refresh_count(), 1);
}

#[tokio::test]
async fn rejected_refresh_requires_login_without_loop() {
    let setup = setup().await;
    setup.idp.idp().set_faults(IdpFaults {
        deny_refresh: true,
        ..IdpFaults::default()
    });
    // До истечения 45 с: обновлять нужно сразу.
    let tokens = expiring(&setup.tokens, Duration::from_secs(45));
    let manager = Arc::new(TokenManager::new(tokens, setup.refresher.clone()));
    let session = session(&setup, &manager);
    let mut sub = session.subscribe().await.expect("подписка");
    session.connect().await.expect("подключить");
    let delta = until(&mut sub, SessionState::AuthRequired).await;
    assert_eq!(delta.error, Some(ErrorCode::AuthFailed));
    let message = sub.snapshot.message.clone().unwrap_or_default();
    assert!(message.contains("нужен вход"), "{message}");
    assert!(!message.contains("mock-refresh"), "без секретов: {message}");

    // Повторов нет; запомненный отказ не повторяет запрос к IdP.
    quiet(&mut sub, Duration::from_secs(2)).await;
    setup.idp.idp().set_faults(IdpFaults::default());
    let (_, generation) = manager.tokens().await;
    let again = manager
        .refresh(generation)
        .await
        .expect_err("отказ запомнен");
    assert_eq!(again.code, ErrorCode::AuthFailed);
    assert_eq!(setup.idp.idp().refresh_count(), 0);
}

#[tokio::test]
async fn logout_revokes_token() {
    let setup = setup().await;
    let manager = Arc::new(TokenManager::new(
        setup.tokens.clone(),
        setup.refresher.clone(),
    ));
    let session = session(&setup, &manager);
    let mut sub = session.subscribe().await.expect("подписка");
    session.connect().await.expect("подключить");
    until(&mut sub, SessionState::Connected).await;

    let revocation = session.logout().await.expect("выход");
    assert_eq!(revocation, Revocation::Revoked);
    assert_eq!(setup.gateway.gateway().logouts(), 1);
    until(&mut sub, SessionState::Disconnected).await;

    // Учётные данные забыты: новое подключение требует входа.
    session.connect().await.expect("подключить");
    let delta = until(&mut sub, SessionState::AuthRequired).await;
    assert_eq!(delta.error, Some(ErrorCode::AuthRequired));
}

#[tokio::test]
async fn logout_with_unreachable_gateway_warns() {
    // Порт, на котором никто не слушает.
    let port = std::net::TcpListener::bind(local())
        .expect("порт")
        .local_addr()
        .expect("адрес")
        .port();
    let adapter =
        Arc::new(RestGateway::new(config(&format!("http://127.0.0.1:{port}/"))).expect("адаптер"));
    let session = SessionHandle::spawn("prod", adapter, None);
    let revocation = session.logout().await.expect("выход");
    let Revocation::NotRevoked(error) = revocation else {
        panic!("отзыв невозможен: {revocation:?}");
    };
    assert!(error.code.retryable(), "сетевая ошибка: {error:?}");
    let snapshot = session.snapshot().await.expect("снимок");
    assert_eq!(snapshot.state, SessionState::Disconnected);
}
