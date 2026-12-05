//! Корпоративный SSO: OIDC Authorization Code + PKCE через системный браузер
//! с loopback-redirect (RFC 8252) и проверкой `state`, `nonce`, `iss`, `aud`,
//! подписи ID-токена по JWKS и `at_hash` (spec `credential-storage`).
//!
//! Порядок: [`oidc_parameters`] → [`OidcLogin::start`] (discovery и JWKS) →
//! приложение открывает [`OidcLogin::authorize_url`] в браузере по умолчанию →
//! [`OidcLogin::finish`] ждёт redirect и обменивает код на токены →
//! [`Credentials::Oidc`](crate::Credentials::Oidc). Браузер открывает
//! приложение: крейт не зависит от Tauri.
//!
//! Обновление access-токена по refresh-токену — [`OidcRefresher`] (реализация
//! [`TokenRefresher`](crate::TokenRefresher)); когда обновлять и как делить
//! одно обновление между параллельными запросами, решает сессия.
//!
//! Запросы к IdP идут через тот же прокси, что и к шлюзу (маршрут выбирается
//! для адреса IdP), с доверенными корнями профиля; пины шлюза к IdP не
//! применяются. Редиректы не выполняются: discovery и token endpoint обязаны
//! отвечать сами.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

use hrg_core::ErrorCode;
use openidconnect::core::{
    CoreAuthDisplay, CoreAuthenticationFlow, CoreClaimName, CoreClaimType, CoreClient,
    CoreClientAuthMethod, CoreErrorResponseType, CoreGrantType, CoreIdToken, CoreJsonWebKey,
    CoreJweContentEncryptionAlgorithm, CoreJweKeyManagementAlgorithm, CoreJwsSigningAlgorithm,
    CoreResponseMode, CoreResponseType, CoreSubjectIdentifierType, CoreTokenResponse,
};
use openidconnect::{
    AccessTokenHash, AdditionalProviderMetadata, AuthorizationCode, ClaimsVerificationError,
    ClientId, CsrfToken, DiscoveryError, EndpointMaybeSet, EndpointNotSet, EndpointSet,
    HttpRequest, HttpResponse, IssuerUrl, Nonce, NonceVerifier, OAuth2TokenResponse,
    PkceCodeChallenge, PkceCodeVerifier, ProviderMetadata, RedirectUrl, RefreshToken,
    RequestTokenError, Scope, StandardErrorResponse, TokenResponse,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use url::Url;

use crate::error::describe;
use crate::proxy::{self, Route};
use crate::rest::{client_builder, transport};
use crate::types::{AuthMethod, Capabilities, OidcParameters};
use crate::{GatewayConfig, GatewayError, Result, tls};

/// Путь loopback-redirect.
const CALLBACK_PATH: &str = "/callback";
/// Предел заголовков запроса браузера к loopback-redirect.
const MAX_REQUEST_BYTES: usize = 16 * 1024;
/// Сколько ждать запрос на принятом соединении (браузеры открывают
/// соединения заранее и могут ничего не прислать).
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Алгоритмы подписи ID-токена. HMAC исключён (у публичного клиента нет
/// секрета), `none` — тем более.
const ALLOWED_ALGS: [CoreJwsSigningAlgorithm; 9] = [
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha384,
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha512,
    CoreJwsSigningAlgorithm::RsaSsaPssSha256,
    CoreJwsSigningAlgorithm::RsaSsaPssSha384,
    CoreJwsSigningAlgorithm::RsaSsaPssSha512,
    CoreJwsSigningAlgorithm::EcdsaP256Sha256,
    CoreJwsSigningAlgorithm::EcdsaP384Sha384,
    CoreJwsSigningAlgorithm::EdDsa,
];

const PAGE_SUCCESS: &str = "<!doctype html><meta charset=\"utf-8\"><title>Hermes RG</title>\
<p>Вход выполнен. Вернитесь в приложение Hermes RG — эту вкладку можно закрыть.</p>";
const PAGE_FAILURE: &str = "<!doctype html><meta charset=\"utf-8\"><title>Hermes RG</title>\
<p>Вход не выполнен. Подробности — в приложении Hermes RG.</p>";
const PAGE_IGNORED: &str = "<!doctype html><meta charset=\"utf-8\"><title>Hermes RG</title>\
<p>Неверный запрос.</p>";

/// Поля discovery сверх OIDC Discovery 1.0 (RFC 8414).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ExtraMetadata {
    /// Методы PKCE; отсутствие поля не означает отказ от PKCE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code_challenge_methods_supported: Option<Vec<String>>,
}

impl AdditionalProviderMetadata for ExtraMetadata {}

type Metadata = ProviderMetadata<
    ExtraMetadata,
    CoreAuthDisplay,
    CoreClientAuthMethod,
    CoreClaimName,
    CoreClaimType,
    CoreGrantType,
    CoreJweContentEncryptionAlgorithm,
    CoreJweKeyManagementAlgorithm,
    CoreJsonWebKey,
    CoreResponseMode,
    CoreResponseType,
    CoreSubjectIdentifierType,
>;

type Client = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

/// Токены, полученные от IdP. `Debug` не раскрывает значения.
#[derive(Debug, Clone)]
pub struct OidcTokens {
    /// Access-токен для шлюза.
    pub access_token: SecretString,
    /// Refresh-токен, если IdP его выдал.
    pub refresh_token: Option<SecretString>,
    /// ID-токен (JWT) — для `id_token_hint` при выходе.
    pub id_token: SecretString,
    /// Когда истекает access-токен (по `expires_in`).
    pub expires_at: Option<SystemTime>,
    /// `sub` ID-токена.
    pub subject: String,
    /// `iss` ID-токена.
    pub issuer: String,
}

/// Параметры IdP для профиля: политика администратора имеет приоритет над
/// capabilities шлюза (`OidcParameters` в `contracts/gateway.openapi.yaml`).
///
/// # Errors
/// `AUTH_METHOD_UNSUPPORTED` — шлюз не разрешает вход через SSO (в описании —
/// доступные методы) или параметры IdP неизвестны.
pub fn oidc_parameters(
    capabilities: &Capabilities,
    policy: Option<&OidcParameters>,
) -> Result<OidcParameters> {
    let methods = &capabilities.auth.methods;
    if !methods.contains(&AuthMethod::Oidc) {
        let available: Vec<&str> = methods.iter().map(|m| method_name(*m)).collect();
        return Err(GatewayError::new(
            ErrorCode::AuthMethodUnsupported,
            format!(
                "шлюз не поддерживает вход через SSO; доступные методы: {}",
                available.join(", ")
            ),
        ));
    }
    policy
        .or(capabilities.auth.oidc.as_ref())
        .cloned()
        .ok_or_else(|| {
            GatewayError::new(
                ErrorCode::AuthMethodUnsupported,
                "шлюз не сообщил параметры IdP, и политика их не задаёт",
            )
        })
}

const fn method_name(method: AuthMethod) -> &'static str {
    match method {
        AuthMethod::Token => "token",
        AuthMethod::Oidc => "oidc",
        AuthMethod::Mtls => "mtls",
    }
}

/// Начатый вход через SSO: discovery выполнен, loopback-порт открыт.
///
/// При удалении порт закрывается, а вход прерывается.
#[derive(Debug)]
pub struct OidcLogin {
    params: OidcParameters,
    metadata: Metadata,
    http: reqwest::Client,
    via_proxy: bool,
    listener: TcpListener,
    redirect: RedirectUrl,
    authorize_url: Url,
    state: CsrfToken,
    nonce: Nonce,
    pkce_verifier: PkceCodeVerifier,
}

impl OidcLogin {
    /// Discovery IdP, загрузка JWKS, loopback-порт и адрес страницы входа.
    ///
    /// # Errors
    /// `VALIDATION_FAILED` — неверные параметры (issuer не `https`, кроме
    /// loopback для разработки); `AUTH_ISSUER_MISMATCH` — discovery вернул
    /// другой issuer; `AUTH_METHOD_UNSUPPORTED` — IdP не поддерживает PKCE
    /// S256; сетевые и TLS-коды — IdP недоступен; `AUTH_FAILED` — ответ IdP
    /// неверен.
    pub async fn start(config: &GatewayConfig, params: &OidcParameters) -> Result<Self> {
        let Idp {
            metadata,
            http,
            via_proxy,
        } = Idp::discover(config, params).await?;
        if let Some(methods) = &metadata
            .additional_metadata()
            .code_challenge_methods_supported
            && !methods.iter().any(|m| m == "S256")
        {
            return Err(GatewayError::new(
                ErrorCode::AuthMethodUnsupported,
                "IdP не поддерживает PKCE S256",
            ));
        }

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| GatewayError::new(ErrorCode::Internal, format!("loopback-порт: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| GatewayError::new(ErrorCode::Internal, format!("loopback-порт: {e}")))?
            .port();
        let redirect = RedirectUrl::new(format!("http://127.0.0.1:{port}{CALLBACK_PATH}"))
            .map_err(|e| GatewayError::new(ErrorCode::Internal, describe(&e)))?;

        let (challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
        let scopes = params
            .scopes
            .iter()
            // `openid` клиент добавляет сам.
            .filter(|s| s.as_str() != "openid")
            .map(|s| Scope::new(s.clone()));
        let (authorize_url, state, nonce) = oidc_client(&metadata, params, &redirect)
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .add_scopes(scopes)
            .set_pkce_challenge(challenge)
            .url();

        Ok(Self {
            params: params.clone(),
            metadata,
            http,
            via_proxy,
            listener,
            redirect,
            authorize_url,
            state,
            nonce,
            pkce_verifier,
        })
    }

    /// Страница входа IdP — открыть в браузере по умолчанию.
    #[must_use]
    pub const fn authorize_url(&self) -> &Url {
        &self.authorize_url
    }

    /// Адрес loopback-redirect (`http://127.0.0.1:<порт>/callback`).
    #[must_use]
    pub fn redirect_url(&self) -> &str {
        self.redirect.as_str()
    }

    /// Ждёт redirect из браузера (не дольше `timeout`), обменивает код на
    /// токены и проверяет ID-токен. Запросы с неверным `state` отклоняются
    /// и не прерывают ожидание.
    ///
    /// # Errors
    /// `AUTH_ISSUER_MISMATCH` — `iss` ID-токена или redirect не совпадает с
    /// issuer; `AUTH_FAILED` — IdP отклонил вход, истекло ожидание, ID-токен
    /// не прошёл проверку; сетевые и TLS-коды — IdP недоступен.
    pub async fn finish(self, timeout: Duration) -> Result<OidcTokens> {
        let (code, mut socket) = tokio::time::timeout(timeout, self.callback())
            .await
            .map_err(|_| failed("истекло время ожидания входа в браузере"))??;
        // Браузер узнаёт итог только после обмена кода и проверки ID-токена.
        let result = self.exchange(code).await;
        let (status, page) = if result.is_ok() {
            ("200 OK", PAGE_SUCCESS)
        } else {
            ("400 Bad Request", PAGE_FAILURE)
        };
        respond(&mut socket, status, page).await;
        result
    }

    /// Принимает соединения до redirect с верным `state`; возвращает код и
    /// соединение браузера, которому ещё не ответили.
    async fn callback(&self) -> Result<(AuthorizationCode, TcpStream)> {
        let mut pending = JoinSet::new();
        loop {
            tokio::select! {
                accepted = self.listener.accept() => {
                    let (socket, _) = accepted.map_err(|e| {
                        GatewayError::new(ErrorCode::Internal, format!("loopback-redirect: {e}"))
                    })?;
                    pending.spawn(async move {
                        let mut socket = socket;
                        let target = tokio::time::timeout(READ_TIMEOUT, read_target(&mut socket))
                            .await
                            .ok()?
                            .ok()?;
                        Some((socket, target))
                    });
                }
                Some(done) = pending.join_next() => {
                    let Ok(Some((mut socket, target))) = done else { continue };
                    match self.check(&target) {
                        Callback::Code(code) => return Ok((code, socket)),
                        Callback::Rejected(error) => {
                            respond(&mut socket, "400 Bad Request", PAGE_FAILURE).await;
                            return Err(error);
                        }
                        Callback::Ignored(status) => {
                            respond(&mut socket, status, PAGE_IGNORED).await;
                        }
                    }
                }
            }
        }
    }

    /// Разбирает запрос браузера к loopback-redirect.
    fn check(&self, target: &str) -> Callback {
        let Ok(url) = Url::parse("http://127.0.0.1/").and_then(|base| base.join(target)) else {
            return Callback::Ignored("400 Bad Request");
        };
        if url.path() != CALLBACK_PATH {
            return Callback::Ignored("404 Not Found");
        }
        let mut query: HashMap<String, String> = url.query_pairs().into_owned().collect();
        if query.get("state").map(String::as_str) != Some(self.state.secret().as_str()) {
            return Callback::Ignored("400 Bad Request");
        }
        // RFC 9207: issuer в redirect защищает от подмены IdP.
        if let Some(iss) = query.get("iss")
            && iss != self.metadata.issuer().as_str()
        {
            return Callback::Rejected(GatewayError::new(
                ErrorCode::AuthIssuerMismatch,
                format!("redirect от другого issuer: {iss}"),
            ));
        }
        if let Some(error) = query.get("error") {
            let description = query
                .get("error_description")
                .map(|d| format!(" ({d})"))
                .unwrap_or_default();
            return Callback::Rejected(failed(format!("IdP отклонил вход: {error}{description}")));
        }
        match query.remove("code") {
            Some(code) if !code.is_empty() => Callback::Code(AuthorizationCode::new(code)),
            _ => Callback::Ignored("400 Bad Request"),
        }
    }

    /// Обмен кода на токены и проверка ID-токена.
    async fn exchange(self, code: AuthorizationCode) -> Result<OidcTokens> {
        let client = oidc_client(&self.metadata, &self.params, &self.redirect);
        let http = |request: HttpRequest| execute(self.http.clone(), request);
        let token: CoreTokenResponse = client
            .exchange_code(code)
            .map_err(|e| failed(describe(&e)))?
            .set_pkce_verifier(self.pkce_verifier)
            .request_async(&http)
            .await
            .map_err(|e| token_error(e, self.via_proxy))?;

        let id_token = token
            .id_token()
            .ok_or_else(|| failed("IdP не вернул ID-токен"))?;
        let (subject, issuer) =
            verify_id_token(&client, &self.params, &token, id_token, &self.nonce)?;

        Ok(OidcTokens {
            access_token: SecretString::from(token.access_token().secret().clone()),
            refresh_token: token
                .refresh_token()
                .map(|t| SecretString::from(t.secret().clone())),
            id_token: SecretString::from(id_token.to_string()),
            expires_at: token.expires_in().map(|d| SystemTime::now() + d),
            subject,
            issuer,
        })
    }
}

/// Связь с IdP: метаданные discovery (с JWKS) и HTTP-клиент.
#[derive(Debug)]
struct Idp {
    metadata: Metadata,
    http: reqwest::Client,
    via_proxy: bool,
}

impl Idp {
    /// Discovery и JWKS через маршрут (прокси) для адреса IdP.
    async fn discover(config: &GatewayConfig, params: &OidcParameters) -> Result<Self> {
        let issuer = validate(params)?;
        let route = proxy::resolve_for(config, issuer.url()).await?;
        let via_proxy = matches!(route, Route::Proxy(_));
        let tls = tls::client_config(&config.extra_roots, &[], None)?;
        let http = client_builder(config, &tls, &route)?
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| GatewayError::new(ErrorCode::Internal, describe(&e)))?;

        let client = |request: HttpRequest| execute(http.clone(), request);
        let metadata = Metadata::discover_async(issuer, &client)
            .await
            .map_err(|e| discovery_error(e, via_proxy))?;
        if metadata.token_endpoint().is_none() {
            return Err(failed("IdP не сообщил token endpoint"));
        }
        Ok(Self {
            metadata,
            http,
            via_proxy,
        })
    }
}

/// Обновление access-токена по refresh-токену (`grant_type=refresh_token`).
///
/// Discovery и JWKS выполняются один раз при создании. Если IdP вместе с
/// новым access-токеном выдаёт ID-токен, он проверяется так же, как при
/// входе (кроме `nonce`), и `sub` должен совпасть с прежним.
#[derive(Debug)]
pub struct OidcRefresher {
    params: OidcParameters,
    idp: Idp,
}

impl OidcRefresher {
    /// Discovery IdP и загрузка JWKS.
    ///
    /// # Errors
    /// Те же, что у [`OidcLogin::start`], кроме проверки PKCE.
    pub async fn start(config: &GatewayConfig, params: &OidcParameters) -> Result<Self> {
        Ok(Self {
            params: params.clone(),
            idp: Idp::discover(config, params).await?,
        })
    }

    /// Новые токены по refresh-токену из `tokens`. Если IdP не выдал новый
    /// refresh-токен или ID-токен, остаются прежние.
    ///
    /// # Errors
    /// `AUTH_TOKEN_EXPIRED` — refresh-токена нет; `AUTH_FAILED` — IdP отклонил
    /// обновление (refresh-токен отозван или истёк) или ответ IdP неверен;
    /// `AUTH_ISSUER_MISMATCH` — ID-токен от другого issuer; сетевые и
    /// TLS-коды — IdP недоступен (повторяемые).
    pub async fn refresh(&self, tokens: &OidcTokens) -> Result<OidcTokens> {
        let presented = tokens.refresh_token.as_ref().ok_or_else(|| {
            GatewayError::new(
                ErrorCode::AuthTokenExpired,
                "срок действия токена истёк, а refresh-токена нет — нужен вход",
            )
        })?;
        let client = base_client(&self.idp.metadata, &self.params);
        let http = |request: HttpRequest| execute(self.idp.http.clone(), request);
        let presented = RefreshToken::new(presented.expose_secret().to_owned());
        let token: CoreTokenResponse = client
            .exchange_refresh_token(&presented)
            .map_err(|e| failed(describe(&e)))?
            .request_async(&http)
            .await
            .map_err(|e| refresh_error(e, self.idp.via_proxy))?;

        let (id_token, subject, issuer) = match token.id_token() {
            Some(id_token) => {
                // При обновлении `nonce` не передаётся (OIDC Core 12.2).
                let any_nonce = |_: Option<&Nonce>| Ok::<(), String>(());
                let (subject, issuer) =
                    verify_id_token(&client, &self.params, &token, id_token, any_nonce)?;
                if subject != tokens.subject {
                    return Err(failed(
                        "обновление токена: ID-токен выдан другому пользователю",
                    ));
                }
                (SecretString::from(id_token.to_string()), subject, issuer)
            }
            None => (
                tokens.id_token.clone(),
                tokens.subject.clone(),
                tokens.issuer.clone(),
            ),
        };
        Ok(OidcTokens {
            access_token: SecretString::from(token.access_token().secret().clone()),
            refresh_token: token
                .refresh_token()
                .map(|t| SecretString::from(t.secret().clone()))
                .or_else(|| tokens.refresh_token.clone()),
            id_token,
            expires_at: token.expires_in().map(|d| SystemTime::now() + d),
            subject,
            issuer,
        })
    }
}

#[async_trait::async_trait]
impl crate::TokenRefresher for OidcRefresher {
    async fn refresh(&self, tokens: &OidcTokens) -> Result<OidcTokens> {
        Self::refresh(self, tokens).await
    }
}

/// Проверка ID-токена: подпись по JWKS, `iss`, `aud`, срок, `nonce` и
/// `at_hash`. Возвращает `sub` и `iss`.
fn verify_id_token<N: NonceVerifier>(
    client: &Client,
    params: &OidcParameters,
    token: &CoreTokenResponse,
    id_token: &CoreIdToken,
    nonce: N,
) -> Result<(String, String)> {
    let audience = params.audience.clone();
    let verifier = client
        .id_token_verifier()
        .set_allowed_algs(ALLOWED_ALGS)
        .set_other_audience_verifier_fn(move |aud| audience.as_deref() == Some(aud.as_str()));
    let claims = id_token.claims(&verifier, nonce).map_err(claims_error)?;
    if let Some(expected) = claims.access_token_hash() {
        let alg = id_token.signing_alg().map_err(|e| failed(describe(&e)))?;
        let key = id_token
            .signing_key(&verifier)
            .map_err(|e| failed(describe(&e)))?;
        let actual = AccessTokenHash::from_token(token.access_token(), alg, key)
            .map_err(|e| failed(describe(&e)))?;
        if actual != *expected {
            return Err(failed("at_hash ID-токена не совпадает с access-токеном"));
        }
    }
    Ok((
        claims.subject().as_str().to_owned(),
        claims.issuer().as_str().to_owned(),
    ))
}

/// Итог разбора запроса к loopback-redirect.
#[derive(Debug)]
enum Callback {
    /// Код авторизации с верным `state`.
    Code(AuthorizationCode),
    /// Ответ IdP с верным `state`, но с отказом: вход прерывается.
    Rejected(GatewayError),
    /// Посторонний запрос: ответить статусом и ждать дальше.
    Ignored(&'static str),
}

/// Проверяет параметры IdP и возвращает issuer.
fn validate(params: &OidcParameters) -> Result<IssuerUrl> {
    let invalid = |message: String| GatewayError::new(ErrorCode::ValidationFailed, message);
    if params.client_id.trim().is_empty() {
        return Err(invalid("client ID IdP не задан".to_owned()));
    }
    if params.scopes.is_empty() {
        return Err(invalid("scopes IdP не заданы".to_owned()));
    }
    let issuer =
        IssuerUrl::new(params.issuer.clone()).map_err(|e| invalid(format!("issuer IdP: {e}")))?;
    let url = issuer.url();
    let secure = url.scheme() == "https";
    let local = url.scheme() == "http" && proxy::is_loopback(url);
    if !secure && !local {
        return Err(invalid(format!("issuer IdP должен быть https: {url}")));
    }
    Ok(issuer)
}

fn base_client(metadata: &Metadata, params: &OidcParameters) -> Client {
    CoreClient::from_provider_metadata(
        metadata.clone(),
        ClientId::new(params.client_id.clone()),
        None,
    )
}

fn oidc_client(metadata: &Metadata, params: &OidcParameters, redirect: &RedirectUrl) -> Client {
    base_client(metadata, params).set_redirect_uri(redirect.clone())
}

/// HTTP-клиент для `openidconnect` поверх общего `reqwest` (у `oauth2` 5
/// встроена интеграция только с `reqwest` 0.12).
async fn execute(
    http: reqwest::Client,
    request: HttpRequest,
) -> std::result::Result<HttpResponse, reqwest::Error> {
    let response = http.execute(reqwest::Request::try_from(request)?).await?;
    let mut result = HttpResponse::new(Vec::new());
    *result.status_mut() = response.status();
    *result.headers_mut() = response.headers().clone();
    *result.body_mut() = response.bytes().await?.to_vec();
    Ok(result)
}

/// Цель запроса (`GET <target> HTTP/1.1`); другие методы не принимаются.
async fn read_target(socket: &mut TcpStream) -> std::io::Result<String> {
    let invalid = || std::io::Error::from(std::io::ErrorKind::InvalidData);
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 1024];
    while !buffer.windows(4).any(|w| w == b"\r\n\r\n") {
        let read = socket.read(&mut chunk).await?;
        if read == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > MAX_REQUEST_BYTES {
            return Err(invalid());
        }
    }
    let line = buffer.split(|b| *b == b'\n').next().unwrap_or_default();
    let line = std::str::from_utf8(line).map_err(|_| invalid())?.trim_end();
    let mut parts = line.split(' ');
    match (parts.next(), parts.next()) {
        (Some("GET"), Some(target)) if target.starts_with('/') => Ok(target.to_owned()),
        _ => Err(invalid()),
    }
}

async fn respond(socket: &mut TcpStream, status: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    // Браузер мог уже закрыть вкладку: результат входа от этого не зависит.
    let _ = socket.write_all(response.as_bytes()).await;
    let _ = socket.shutdown().await;
}

fn failed(message: impl Into<String>) -> GatewayError {
    GatewayError::new(ErrorCode::AuthFailed, message)
}

/// Сбой транспорта до IdP (классификация та же, что для шлюза).
fn idp_transport(error: &reqwest::Error, via_proxy: bool) -> GatewayError {
    let mut result = transport(error, "", via_proxy);
    result.request_id = None;
    result.message = format!("IdP: {}", result.message);
    result
}

fn discovery_error(error: DiscoveryError<reqwest::Error>, via_proxy: bool) -> GatewayError {
    match error {
        DiscoveryError::Request(e) => idp_transport(&e, via_proxy),
        // Единственная проверка discovery — совпадение issuer.
        DiscoveryError::Validation(message) => GatewayError::new(
            ErrorCode::AuthIssuerMismatch,
            format!("discovery IdP: {message}"),
        ),
        other => failed(format!("discovery IdP: {}", describe(&other))),
    }
}

fn token_error(
    error: RequestTokenError<reqwest::Error, StandardErrorResponse<CoreErrorResponseType>>,
    via_proxy: bool,
) -> GatewayError {
    match error {
        RequestTokenError::Request(e) => idp_transport(&e, via_proxy),
        other => failed(format!("обмен кода на токены: {}", describe(&other))),
    }
}

fn refresh_error(
    error: RequestTokenError<reqwest::Error, StandardErrorResponse<CoreErrorResponseType>>,
    via_proxy: bool,
) -> GatewayError {
    match error {
        RequestTokenError::Request(e) => idp_transport(&e, via_proxy),
        RequestTokenError::ServerResponse(response) => {
            let description = response
                .error_description()
                .map(|d| format!(" ({d})"))
                .unwrap_or_default();
            failed(format!(
                "IdP отклонил обновление токена: {}{description} — нужен вход",
                response.error().as_ref()
            ))
        }
        other => failed(format!("обновление токена: {}", describe(&other))),
    }
}

fn claims_error(error: ClaimsVerificationError) -> GatewayError {
    let code = if matches!(error, ClaimsVerificationError::InvalidIssuer(_)) {
        ErrorCode::AuthIssuerMismatch
    } else {
        ErrorCode::AuthFailed
    };
    GatewayError::new(code, format!("ID-токен отклонён: {}", describe(&error)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AuthCapabilities, Features, GatewayInfo, Heartbeat, VersionRange};

    fn params(issuer: &str) -> OidcParameters {
        OidcParameters {
            issuer: issuer.to_owned(),
            client_id: "hermes-rg".to_owned(),
            scopes: vec!["openid".to_owned()],
            audience: None,
        }
    }

    fn capabilities(methods: Vec<AuthMethod>, oidc: Option<OidcParameters>) -> Capabilities {
        Capabilities {
            gateway: GatewayInfo {
                name: "gw".to_owned(),
                version: "1.0.0".to_owned(),
            },
            api_versions: VersionRange {
                min: "1.0".to_owned(),
                max: "1.0".to_owned(),
            },
            min_client_version: "0.1.0".to_owned(),
            auth: AuthCapabilities { methods, oidc },
            features: Features {
                cancel: true,
                cursor: true,
                idempotency: true,
            },
            heartbeat: Heartbeat {
                interval_seconds: 15,
                degraded_latency_ms: 1000,
            },
            topics: Vec::new(),
            limits: None,
        }
    }

    #[test]
    fn policy_overrides_gateway_parameters() {
        let gateway = params("https://idp.example.com");
        let policy = params("https://sso.corp.example.com");
        let caps = capabilities(vec![AuthMethod::Oidc], Some(gateway.clone()));
        assert_eq!(oidc_parameters(&caps, None).expect("шлюз"), gateway);
        assert_eq!(
            oidc_parameters(&caps, Some(&policy)).expect("политика"),
            policy
        );
    }

    #[test]
    fn unsupported_method_lists_available() {
        let caps = capabilities(
            vec![AuthMethod::Mtls],
            Some(params("https://idp.example.com")),
        );
        let error = oidc_parameters(&caps, None).expect_err("ошибка");
        assert_eq!(error.code, ErrorCode::AuthMethodUnsupported);
        assert!(error.message.contains("mtls"), "{}", error.message);

        let caps = capabilities(vec![AuthMethod::Oidc], None);
        let error = oidc_parameters(&caps, None).expect_err("ошибка");
        assert_eq!(error.code, ErrorCode::AuthMethodUnsupported);
    }

    #[test]
    fn issuer_must_be_https_except_loopback() {
        assert!(validate(&params("https://idp.example.com/realms/corp")).is_ok());
        assert!(validate(&params("http://127.0.0.1:8080")).is_ok());
        let error = validate(&params("http://idp.example.com")).expect_err("http");
        assert_eq!(error.code, ErrorCode::ValidationFailed);
        let mut empty = params("https://idp.example.com");
        empty.scopes.clear();
        assert_eq!(
            validate(&empty).expect_err("scopes").code,
            ErrorCode::ValidationFailed
        );
    }
}
