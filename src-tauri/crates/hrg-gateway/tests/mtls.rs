//! Вход по клиентскому сертификату (задача 5.4, spec `credential-storage`)
//! против mock-шлюза с mTLS.
//!
//! Тесты импортируют PKCS#12 в настоящее хранилище `CurrentUser\My` текущего
//! пользователя и удаляют сертификат с ключом по завершении (даже при падении).
//! Тесты с импортом ключа помечены `#[ignore]`: в песочнице, где процессу
//! запрещена запись в `%APPDATA%`, CNG не может сохранить ключ. CI запускает
//! их отдельным шагом с `--ignored`.

#![cfg(windows)]

use std::net::SocketAddr;
use std::time::Duration;

use hrg_core::ErrorCode;
use hrg_gateway::{
    AuthMethod, Credentials, GatewayAdapter, GatewayConfig, ProxyMode, RestGateway, Thumbprint,
    TopicCursor, import_pkcs12, key_exportable, list_client_certificates,
    remove_client_certificate,
};
use mock_gateway::tls::{ClientCa, ClientCertificate, TlsMaterial};
use mock_gateway::{Config, RunningGateway};
use secrecy::SecretString;
use time::OffsetDateTime;
use url::Url;

const PASSWORD: &str = "pa55-w0rd";

fn local() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

/// Сертификат в `CurrentUser\My`; удаляется вместе с ключом при удалении.
struct Imported(Thumbprint);

impl Drop for Imported {
    fn drop(&mut self) {
        let _ = remove_client_certificate(self.0);
    }
}

fn import(cert: &ClientCertificate) -> Imported {
    let pfx = cert.to_pkcs12(PASSWORD).expect("PKCS#12");
    let summary = import_pkcs12(&pfx, SecretString::from(PASSWORD)).expect("импорт PKCS#12");
    assert_eq!(summary.thumbprint, Thumbprint::of(cert.cert_der()));
    Imported(summary.thumbprint)
}

async fn mtls_mock(ca: &ClientCa) -> (TlsMaterial, RunningGateway) {
    let material =
        TlsMaterial::self_signed_mtls(&["localhost", "127.0.0.1"], ca).expect("сертификат");
    let config = Config {
        client_auth: true,
        ..Config::default()
    };
    let mock = mock_gateway::spawn_tls(local(), config, &material)
        .await
        .expect("mock-шлюз mTLS");
    (material, mock)
}

fn config(
    material: &TlsMaterial,
    mock: &RunningGateway,
    client_certificate: Option<Thumbprint>,
) -> GatewayConfig {
    let base = format!("https://localhost:{}", mock.addr().port());
    let mut config = GatewayConfig::new(Url::parse(&base).expect("URL"), "0.1.0");
    config.connect_timeout = Duration::from_secs(3);
    config.request_timeout = Duration::from_secs(5);
    config.extra_roots = vec![material.cert_der().clone()];
    config.proxy = ProxyMode::None;
    config.client_certificate = client_certificate;
    config
}

/// Уникальный CN: у каждого теста свой сертификат и ключ, поэтому тесты
/// не мешают друг другу в общем хранилище и могут идти параллельно.
fn unique(name: &str) -> String {
    format!("hermes-rg-test-{name}-{}", uuid_like())
}

fn uuid_like() -> String {
    let nanos = OffsetDateTime::now_utc().unix_timestamp_nanos();
    format!("{nanos:x}")
}

#[tokio::test]
#[ignore = "импорт ключа в профиль пользователя; запуск: --ignored (CI, обычный терминал)"]
async fn pkcs12_certificate_signs_in_over_https_and_wss() {
    let ca = ClientCa::new("Hermes Test Client CA").expect("УЦ");
    let cn = unique("ok");
    let cert = ca.issue(&cn).expect("клиентский сертификат");
    let imported = import(&cert);

    let listed = list_client_certificates().expect("список сертификатов");
    let entry = listed
        .iter()
        .find(|c| c.thumbprint == imported.0)
        .expect("импортированный сертификат в CurrentUser\\My");
    assert!(entry.has_private_key);
    assert!(entry.client_auth);
    assert!(entry.subject.contains(&cn), "{}", entry.subject);

    // Закрытый ключ не экспортируется (spec credential-storage).
    assert!(!key_exportable(imported.0).expect("политика экспорта"));

    let (material, mock) = mtls_mock(&ca).await;
    let gw = RestGateway::new(config(&material, &mock, Some(imported.0))).expect("адаптер");
    let capabilities = gw.capabilities().await.expect("capabilities");
    assert_eq!(capabilities.auth.methods, vec![AuthMethod::Mtls]);
    gw.connect().await.expect("рукопожатие по сертификату");
    gw.current_user().await.expect("текущий пользователь");
    gw.subscribe(&[TopicCursor::live("logs")])
        .await
        .expect("подписка WSS по сертификату");
    assert!(
        material.client_subjects().iter().all(|s| *s == cn),
        "{:?}",
        material.client_subjects()
    );
    assert!(!material.client_subjects().is_empty());
}

#[tokio::test]
async fn token_still_works_alongside_certificate() {
    // Метод «токен» не зависит от mTLS: обычный шлюз принимает bearer-токен.
    let material = TlsMaterial::self_signed(&["localhost", "127.0.0.1"]).expect("сертификат");
    let mock = mock_gateway::spawn_tls(local(), Config::default(), &material)
        .await
        .expect("mock-шлюз TLS");
    let gw = RestGateway::new(config(&material, &mock, None)).expect("адаптер");
    gw.authenticate(Credentials::Token(SecretString::from("mock-token")))
        .await
        .expect("вход");
    gw.connect().await.expect("рукопожатие по токену");
    gw.current_user().await.expect("текущий пользователь");
}

#[tokio::test]
async fn missing_certificate_is_rejected_in_handshake() {
    let ca = ClientCa::new("Hermes Test Client CA").expect("УЦ");
    let (material, mock) = mtls_mock(&ca).await;
    let gw = RestGateway::new(config(&material, &mock, None)).expect("адаптер");
    let error = gw.connect().await.expect_err("без сертификата");
    assert!(
        matches!(
            error.code,
            ErrorCode::AuthRequired | ErrorCode::AuthCertificateInvalid
        ),
        "{error:?}"
    );
    assert!(!error.retryable());
}

#[tokio::test]
#[ignore = "импорт ключа в профиль пользователя; запуск: --ignored (CI, обычный терминал)"]
async fn certificate_from_foreign_ca_is_rejected_by_gateway() {
    let trusted = ClientCa::new("Hermes Test Client CA").expect("УЦ шлюза");
    let foreign = ClientCa::new("Hermes Foreign CA").expect("чужой УЦ");
    let cert = foreign.issue(&unique("foreign")).expect("сертификат");
    let imported = import(&cert);
    let (material, mock) = mtls_mock(&trusted).await;
    let gw = RestGateway::new(config(&material, &mock, Some(imported.0))).expect("адаптер");
    let error = gw.connect().await.expect_err("сертификат чужого УЦ");
    assert_eq!(error.code, ErrorCode::AuthCertificateInvalid, "{error:?}");
    assert!(material.client_subjects().is_empty());
}

#[tokio::test]
#[ignore = "импорт ключа в профиль пользователя; запуск: --ignored (CI, обычный терминал)"]
async fn expired_certificate_is_refused_before_connecting() {
    let ca = ClientCa::new("Hermes Test Client CA").expect("УЦ");
    let now = OffsetDateTime::now_utc();
    let cert = ca
        .issue_valid(
            &unique("expired"),
            now - time::Duration::days(30),
            now - time::Duration::days(1),
        )
        .expect("сертификат");
    let imported = import(&cert);
    let (material, mock) = mtls_mock(&ca).await;
    let error = RestGateway::new(config(&material, &mock, Some(imported.0)))
        .expect_err("истёкший сертификат");
    assert_eq!(error.code, ErrorCode::AuthCertificateInvalid, "{error:?}");
    assert!(error.message.contains("истёк"), "{}", error.message);
    assert!(material.client_subjects().is_empty());
}

#[tokio::test]
async fn unknown_thumbprint_is_not_found() {
    let ca = ClientCa::new("Hermes Test Client CA").expect("УЦ");
    let (material, mock) = mtls_mock(&ca).await;
    let error = RestGateway::new(config(&material, &mock, Some(Thumbprint([0x5A; 20]))))
        .expect_err("нет сертификата");
    assert_eq!(error.code, ErrorCode::NotFound, "{error:?}");
}

#[test]
fn wrong_pkcs12_password_is_validation_failed_and_nothing_is_imported() {
    let ca = ClientCa::new("Hermes Test Client CA").expect("УЦ");
    let cert = ca.issue(&unique("password")).expect("сертификат");
    let pfx = cert.to_pkcs12(PASSWORD).expect("PKCS#12");
    let error = import_pkcs12(&pfx, SecretString::from("wrong")).expect_err("неверный пароль");
    assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
    let thumbprint = Thumbprint::of(cert.cert_der());
    let listed = list_client_certificates().expect("список");
    assert!(listed.iter().all(|c| c.thumbprint != thumbprint));

    let error = import_pkcs12(b"not a pkcs12", SecretString::from(PASSWORD)).expect_err("мусор");
    assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
}

#[test]
#[ignore = "импорт ключа в профиль пользователя; запуск: --ignored (CI, обычный терминал)"]
fn removing_certificate_deletes_it_from_store() {
    let ca = ClientCa::new("Hermes Test Client CA").expect("УЦ");
    let cert = ca.issue(&unique("remove")).expect("сертификат");
    let imported = import(&cert);
    let thumbprint = imported.0;
    remove_client_certificate(thumbprint).expect("удаление");
    std::mem::forget(imported);
    let listed = list_client_certificates().expect("список");
    assert!(listed.iter().all(|c| c.thumbprint != thumbprint));
    let error = remove_client_certificate(thumbprint).expect_err("повторное удаление");
    assert_eq!(error.code, ErrorCode::NotFound);
}
