//! Вход через корпоративный SSO против mock-IdP и mock-шлюза
//! (`tools/mock-gateway`, модуль `idp`). Браузер имитируется HTTP-запросами:
//! страница входа IdP сразу отвечает redirect (активная SSO-сессия).

use std::net::SocketAddr;
use std::time::Duration;

use hrg_core::ErrorCode;
use hrg_gateway::{
    Credentials, GatewayAdapter, GatewayConfig, GatewayError, OidcLogin, OidcParameters,
    OidcTokens, RestGateway, oidc_parameters,
};
use mock_gateway::idp::{IdpConfig, IdpFaults, RunningIdp, spawn_idp};
use mock_gateway::{Config, RunningGateway};
use secrecy::ExposeSecret;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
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

struct Setup {
    idp: RunningIdp,
    gateway: RunningGateway,
    adapter: RestGateway,
    params: OidcParameters,
}

/// IdP, шлюз с параметрами IdP в capabilities и адаптер.
async fn setup(faults: IdpFaults) -> Setup {
    let idp = spawn_idp(local(), IdpConfig::default())
        .await
        .expect("mock-IdP");
    idp.idp().set_faults(faults);
    let gateway = mock_gateway::spawn(
        local(),
        Config {
            oidc: Some(idp.idp().parameters()),
            ..Config::default()
        },
    )
    .await
    .expect("mock-шлюз");
    let adapter = RestGateway::new(config(&gateway.base_url())).expect("адаптер");
    let capabilities = adapter.capabilities().await.expect("capabilities");
    let params = oidc_parameters(&capabilities, None).expect("параметры IdP");
    assert_eq!(params.issuer, idp.idp().issuer());
    Setup {
        idp,
        gateway,
        adapter,
        params,
    }
}

/// Ответ на `GET`: статус и `Location`.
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

/// Браузер: страница входа IdP → redirect на loopback; статус loopback.
async fn browse(authorize: Url) -> u16 {
    let (status, location) = get(&authorize).await;
    assert_eq!(status, 302, "IdP отвечает redirect");
    let callback = Url::parse(&location.expect("Location")).expect("URL redirect");
    get(&callback).await.0
}

/// Полный вход: discovery, браузер, обмен кода. Возвращает итог и статус,
/// который увидел браузер.
async fn login(setup: &Setup) -> (Result<OidcTokens, GatewayError>, u16) {
    let config = config(&setup.gateway.base_url());
    let login = OidcLogin::start(&config, &setup.params)
        .await
        .expect("discovery");
    let browser = tokio::spawn(browse(login.authorize_url().clone()));
    let result = login.finish(TIMEOUT).await;
    let status = tokio::time::timeout(TIMEOUT, browser)
        .await
        .expect("браузер вовремя")
        .expect("браузер");
    (result, status)
}

async fn rejected(faults: IdpFaults) -> GatewayError {
    let setup = setup(faults).await;
    let (result, status) = login(&setup).await;
    assert_eq!(status, 400, "браузер видит отказ");
    result.expect_err("вход отклонён")
}

#[tokio::test]
async fn sso_login_connects_gateway() {
    let setup = setup(IdpFaults::default()).await;
    let (result, status) = login(&setup).await;
    assert_eq!(status, 200);
    let tokens = result.expect("вход");
    assert_eq!(tokens.access_token.expose_secret(), "mock-token");
    assert!(tokens.refresh_token.is_some());
    assert_eq!(tokens.subject, "operator");
    assert_eq!(tokens.issuer, setup.idp.idp().issuer());
    assert!(tokens.expires_at.is_some());
    // `Debug` не раскрывает токены.
    let debug = format!("{tokens:?}");
    assert!(!debug.contains("mock-token"), "{debug}");

    setup
        .adapter
        .authenticate(Credentials::Oidc(tokens))
        .await
        .expect("вход в шлюз");
    setup.adapter.connect().await.expect("рукопожатие");
    setup.adapter.current_user().await.expect("пользователь");
}

#[tokio::test]
async fn foreign_state_is_ignored() {
    let setup = setup(IdpFaults::default()).await;
    let config = config(&setup.gateway.base_url());
    let login = OidcLogin::start(&config, &setup.params)
        .await
        .expect("discovery");
    let mut forged = Url::parse(login.redirect_url()).expect("redirect");
    forged
        .query_pairs_mut()
        .append_pair("code", "stolen")
        .append_pair("state", "forged");
    let authorize = login.authorize_url().clone();
    let browser = tokio::spawn(async move {
        let (status, _) = get(&forged).await;
        assert_eq!(status, 400, "чужой state отклонён");
        let mut other = forged.clone();
        other.set_path("/favicon.ico");
        assert_eq!(get(&other).await.0, 404);
        browse(authorize).await
    });
    let tokens = login
        .finish(TIMEOUT)
        .await
        .expect("вход после чужого запроса");
    assert_eq!(tokens.access_token.expose_secret(), "mock-token");
    assert_eq!(browser.await.expect("браузер"), 200);
}

#[tokio::test]
async fn discovery_issuer_mismatch() {
    let setup = setup(IdpFaults {
        discovery_issuer: Some("https://evil.example.com".to_owned()),
        ..IdpFaults::default()
    })
    .await;
    let config = config(&setup.gateway.base_url());
    let error = OidcLogin::start(&config, &setup.params)
        .await
        .expect_err("discovery отклонён");
    assert_eq!(
        error.code,
        ErrorCode::AuthIssuerMismatch,
        "{}",
        error.message
    );
}

#[tokio::test]
async fn id_token_issuer_mismatch() {
    let error = rejected(IdpFaults {
        token_issuer: Some("https://evil.example.com".to_owned()),
        ..IdpFaults::default()
    })
    .await;
    assert_eq!(
        error.code,
        ErrorCode::AuthIssuerMismatch,
        "{}",
        error.message
    );
}

#[tokio::test]
async fn callback_issuer_mismatch() {
    let error = rejected(IdpFaults {
        callback_issuer: Some("https://evil.example.com".to_owned()),
        ..IdpFaults::default()
    })
    .await;
    assert_eq!(
        error.code,
        ErrorCode::AuthIssuerMismatch,
        "{}",
        error.message
    );
}

#[tokio::test]
async fn id_token_checks_fail_login() {
    let cases = [
        (
            "audience",
            IdpFaults {
                audience: Some("other-client".to_owned()),
                ..IdpFaults::default()
            },
        ),
        (
            "nonce",
            IdpFaults {
                nonce: Some("replayed".to_owned()),
                ..IdpFaults::default()
            },
        ),
        (
            "подпись",
            IdpFaults {
                foreign_key: true,
                ..IdpFaults::default()
            },
        ),
        (
            "at_hash",
            IdpFaults {
                wrong_at_hash: true,
                ..IdpFaults::default()
            },
        ),
        (
            "отказ IdP",
            IdpFaults {
                deny: true,
                ..IdpFaults::default()
            },
        ),
    ];
    for (name, faults) in cases {
        let error = rejected(faults).await;
        assert_eq!(
            error.code,
            ErrorCode::AuthFailed,
            "{name}: {}",
            error.message
        );
    }
}

#[tokio::test]
async fn audience_without_client_id_is_rejected() {
    let mut setup = setup(IdpFaults {
        audience: Some("hermes-gateway".to_owned()),
        ..IdpFaults::default()
    })
    .await;
    // `aud` ID-токена — только `hermes-gateway`, без client ID: отклоняется
    // даже при ожидаемой audience (client ID обязан быть в `aud`).
    setup.params.audience = Some("hermes-gateway".to_owned());
    let (result, _) = login(&setup).await;
    assert_eq!(
        result.expect_err("нет client ID в aud").code,
        ErrorCode::AuthFailed
    );
}

#[tokio::test]
async fn browser_timeout_fails_login() {
    let setup = setup(IdpFaults::default()).await;
    let config = config(&setup.gateway.base_url());
    let login = OidcLogin::start(&config, &setup.params)
        .await
        .expect("discovery");
    let error = login
        .finish(Duration::from_millis(200))
        .await
        .expect_err("время истекло");
    assert_eq!(error.code, ErrorCode::AuthFailed);
}

#[tokio::test]
async fn gateway_without_sso_lists_methods() {
    let gateway = mock_gateway::spawn(local(), Config::default())
        .await
        .expect("mock-шлюз");
    let adapter = RestGateway::new(config(&gateway.base_url())).expect("адаптер");
    let capabilities = adapter.capabilities().await.expect("capabilities");
    let error = oidc_parameters(&capabilities, None).expect_err("SSO не поддерживается");
    assert_eq!(error.code, ErrorCode::AuthMethodUnsupported);
    assert!(error.message.contains("token"), "{}", error.message);
}
