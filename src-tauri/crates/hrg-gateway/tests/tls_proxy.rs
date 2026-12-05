//! TLS pinning и прокси (задача 5.2, design.md D5) против mock-шлюза по HTTPS/WSS.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hrg_core::ErrorCode;
use hrg_gateway::{
    Credentials, GatewayAdapter, GatewayConfig, ProxyCredentials, ProxyMode, RestGateway, SpkiPin,
    TopicCursor,
};
use mock_gateway::tls::TlsMaterial;
use mock_gateway::{Config, RunningGateway};
use secrecy::SecretString;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use url::Url;

fn local() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

async fn tls_mock() -> (TlsMaterial, RunningGateway) {
    let material = TlsMaterial::self_signed(&["localhost", "127.0.0.1"]).expect("сертификат");
    let mock = mock_gateway::spawn_tls(local(), Config::default(), &material)
        .await
        .expect("mock-шлюз TLS");
    (material, mock)
}

/// Конфигурация с доверенным сертификатом mock-шлюза.
fn trusted(material: &TlsMaterial, mock: &RunningGateway) -> GatewayConfig {
    let base = format!("https://localhost:{}", mock.addr().port());
    let mut config = GatewayConfig::new(Url::parse(&base).expect("URL"), "0.1.0");
    config.connect_timeout = Duration::from_secs(3);
    config.request_timeout = Duration::from_secs(5);
    config.extra_roots = vec![material.cert_der().clone()];
    config.proxy = ProxyMode::None;
    config
}

fn token() -> Credentials {
    Credentials::Token(SecretString::from("mock-token"))
}

/// Тестовый HTTP-прокси: только `CONNECT`, по желанию с Basic-аутентификацией.
struct TestProxy {
    addr: SocketAddr,
    /// Цели успешных `CONNECT`.
    tunnels: Arc<Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}

impl Drop for TestProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TestProxy {
    async fn start(required: Option<(&str, &str)>) -> Self {
        let listener = TcpListener::bind(local()).await.expect("порт прокси");
        let addr = listener.local_addr().expect("адрес прокси");
        let expected =
            required.map(|(u, p)| format!("Basic {}", STANDARD.encode(format!("{u}:{p}"))));
        let tunnels = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&tunnels);
        let task = tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let expected = expected.clone();
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let _ = serve(client, expected, log).await;
                });
            }
        });
        Self {
            addr,
            tunnels,
            task,
        }
    }

    fn url(&self) -> Url {
        Url::parse(&format!("http://{}", self.addr)).expect("URL прокси")
    }

    fn tunnels(&self) -> Vec<String> {
        self.tunnels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

async fn serve(
    mut client: TcpStream,
    expected: Option<String>,
    log: Arc<Mutex<Vec<String>>>,
) -> std::io::Result<()> {
    let mut head = Vec::new();
    let mut chunk = [0_u8; 512];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        head.extend_from_slice(&chunk[..n]);
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.split("\r\n");
    let request = lines.next().unwrap_or_default();
    let mut parts = request.split_whitespace();
    let (Some("CONNECT"), Some(target)) = (parts.next(), parts.next()) else {
        client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Ok(());
    };
    let authorization = lines.find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("proxy-authorization")
            .then(|| value.trim().to_owned())
    });
    if let Some(expected) = expected
        && authorization.as_deref() != Some(expected.as_str())
    {
        client
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                  Proxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\n\r\n",
            )
            .await?;
        return Ok(());
    }
    let mut upstream = TcpStream::connect(target).await?;
    log.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(target.to_owned());
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

#[tokio::test]
async fn pin_mismatch_is_reported_with_certificate_details() {
    let (material, mock) = tls_mock().await;
    let mut config = trusted(&material, &mock);
    let other = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    config.pins = vec![other.parse().expect("пин")];
    let gw = RestGateway::new(config).expect("адаптер");

    let error = gw.capabilities().await.expect_err("чужой пин");
    assert_eq!(error.code, ErrorCode::TlsPinMismatch, "{error:?}");
    assert!(!error.retryable());
    let certificate = error
        .certificate
        .as_deref()
        .expect("сведения о сертификате");
    let actual = SpkiPin::from_certificate(material.cert_der()).expect("пин сертификата");
    assert_eq!(certificate.spki_sha256, actual.to_string());
    assert_eq!(certificate.sha256_fingerprint.len(), 32 * 3 - 1);

    gw.authenticate(token()).await.expect("вход");
    let error = gw
        .subscribe(&[TopicCursor::live("logs")])
        .await
        .expect_err("WSS с чужим пином");
    assert_eq!(error.code, ErrorCode::TlsPinMismatch, "{error:?}");
    assert!(error.certificate.is_some());
}

#[tokio::test]
async fn matching_pin_connects_over_https_and_wss() {
    let (material, mock) = tls_mock().await;
    let mut config = trusted(&material, &mock);
    let pin = SpkiPin::from_certificate(material.cert_der()).expect("пин");
    config.pins = vec![
        "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            .parse()
            .expect("пин"),
        pin,
    ];
    let gw = RestGateway::new(config).expect("адаптер");
    gw.authenticate(token()).await.expect("вход");
    gw.connect().await.expect("рукопожатие с верным пином");
    gw.subscribe(&[TopicCursor::live("logs")])
        .await
        .expect("подписка с верным пином");
}

#[tokio::test]
async fn pin_does_not_replace_chain_validation() {
    let (material, mock) = tls_mock().await;
    let mut config = trusted(&material, &mock);
    // Пин совпадает, но корень не доверен — отказ по цепочке, а не успех.
    config.extra_roots.clear();
    config.pins = vec![SpkiPin::from_certificate(material.cert_der()).expect("пин")];
    let gw = RestGateway::new(config).expect("адаптер");
    let error = gw.capabilities().await.expect_err("недоверенный корень");
    assert_eq!(error.code, ErrorCode::TlsUntrusted, "{error:?}");
    assert!(error.certificate.is_some());
}

#[tokio::test]
async fn explicit_proxy_carries_rest_and_wss() {
    let (material, mock) = tls_mock().await;
    let proxy = TestProxy::start(None).await;
    let mut config = trusted(&material, &mock);
    config.proxy = ProxyMode::Explicit {
        url: proxy.url(),
        credentials: None,
    };
    let gw = RestGateway::new(config).expect("адаптер");
    assert_eq!(gw.proxy_url().await.expect("маршрут"), Some(proxy.url()));

    gw.authenticate(token()).await.expect("вход");
    gw.connect().await.expect("рукопожатие через прокси");
    gw.subscribe(&[TopicCursor::live("logs")])
        .await
        .expect("подписка через прокси");

    let target = format!("localhost:{}", mock.addr().port());
    let tunnels = proxy.tunnels();
    assert!(tunnels.len() >= 2, "{tunnels:?}");
    assert!(tunnels.iter().all(|t| *t == target), "{tunnels:?}");
}

#[tokio::test]
async fn proxy_basic_auth_is_sent_and_required() {
    let (material, mock) = tls_mock().await;
    let proxy = TestProxy::start(Some(("svc", "p@ss"))).await;

    let mut config = trusted(&material, &mock);
    config.proxy = ProxyMode::Explicit {
        url: proxy.url(),
        credentials: None,
    };
    let gw = RestGateway::new(config).expect("адаптер");
    let error = gw.capabilities().await.expect_err("без учётных данных");
    assert_eq!(error.code, ErrorCode::ProxyFailed, "{error:?}");
    gw.authenticate(token()).await.expect("вход");
    let error = gw
        .subscribe(&[TopicCursor::live("logs")])
        .await
        .expect_err("WSS без учётных данных");
    assert_eq!(error.code, ErrorCode::ProxyFailed, "{error:?}");
    assert!(proxy.tunnels().is_empty());

    let mut config = trusted(&material, &mock);
    config.proxy = ProxyMode::Explicit {
        url: proxy.url(),
        credentials: Some(ProxyCredentials {
            username: "svc".to_owned(),
            password: SecretString::from("p@ss"),
        }),
    };
    let gw = RestGateway::new(config).expect("адаптер");
    gw.authenticate(token()).await.expect("вход");
    gw.connect().await.expect("рукопожатие с аутентификацией");
    gw.subscribe(&[TopicCursor::live("logs")])
        .await
        .expect("подписка с аутентификацией");
    assert!(proxy.tunnels().len() >= 2);
}

#[tokio::test]
async fn unreachable_proxy_is_proxy_failed() {
    let (material, mock) = tls_mock().await;
    let closed = {
        let listener = std::net::TcpListener::bind(local()).expect("порт");
        listener.local_addr().expect("адрес")
    };
    let mut config = trusted(&material, &mock);
    config.proxy = ProxyMode::Explicit {
        url: Url::parse(&format!("http://{closed}")).expect("URL"),
        credentials: None,
    };
    let gw = RestGateway::new(config).expect("адаптер");
    let error = gw.capabilities().await.expect_err("прокси недоступен");
    assert_eq!(error.code, ErrorCode::ProxyFailed, "{error:?}");
    gw.authenticate(token()).await.expect("вход");
    let error = gw
        .subscribe(&[TopicCursor::live("logs")])
        .await
        .expect_err("WSS: прокси недоступен");
    assert_eq!(error.code, ErrorCode::ProxyFailed, "{error:?}");
}

#[test]
fn invalid_explicit_proxy_is_rejected_at_construction() {
    let mut config =
        GatewayConfig::new(Url::parse("https://gw.example.com").expect("URL"), "0.1.0");
    config.proxy = ProxyMode::Explicit {
        url: Url::parse("socks5://proxy.corp:1080").expect("URL"),
        credentials: None,
    };
    let error = RestGateway::new(config).expect_err("неподдерживаемый прокси");
    assert_eq!(error.code, ErrorCode::ValidationFailed);
}
