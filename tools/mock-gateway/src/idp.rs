//! Mock-IdP (OIDC) для проверки входа через корпоративный SSO (задача 5.3).
//!
//! Discovery, JWKS (Ed25519), `/authorize` без страницы входа (сразу redirect
//! с кодом — как при активной SSO-сессии в браузере) и `/token` с проверкой
//! PKCE S256, `client_id` и `redirect_uri`; код одноразовый. Сбои
//! ([`IdpFaults`]) подменяют issuer, audience, nonce, подпись и `at_hash`
//! ID-токена или отклоняют вход. `grant_type=refresh_token` выдаёт новый
//! access-токен `<access_token>-<n>` и новый refresh-токен (ротация: старый
//! больше не принимается); ID-токен при обновлении не выдаётся.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use url::Url;

/// Идентификатор ключа подписи в JWKS.
const KID: &str = "mock-idp-1";

/// Параметры IdP для capabilities шлюза (`OidcParameters` контракта).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OidcParams {
    /// Issuer.
    pub issuer: String,
    /// Client ID.
    pub client_id: String,
    /// Scopes.
    pub scopes: Vec<String>,
}

/// Настройки mock-IdP.
#[derive(Debug, Clone)]
pub struct IdpConfig {
    /// Client ID единственного клиента (публичного, без секрета).
    pub client_id: String,
    /// Выдаваемый access-токен (тот, что принимает mock-шлюз).
    pub access_token: String,
    /// `sub` ID-токена.
    pub subject: String,
    /// Срок действия токенов, с.
    pub expires_in: u64,
}

impl Default for IdpConfig {
    fn default() -> Self {
        Self {
            client_id: "hermes-rg".to_owned(),
            access_token: "mock-token".to_owned(),
            subject: "operator".to_owned(),
            expires_in: 300,
        }
    }
}

/// Сбои IdP. Меняются на лету: [`Idp::set_faults`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct IdpFaults {
    /// Отказ во входе: redirect с `error=access_denied`.
    pub deny: bool,
    /// `issuer` в discovery вместо настоящего.
    pub discovery_issuer: Option<String>,
    /// `iss` в redirect (RFC 9207) вместо настоящего.
    pub callback_issuer: Option<String>,
    /// `iss` ID-токена вместо настоящего.
    pub token_issuer: Option<String>,
    /// `aud` ID-токена вместо client ID.
    pub audience: Option<String>,
    /// `nonce` ID-токена вместо nonce запроса.
    pub nonce: Option<String>,
    /// Подпись ID-токена ключом, которого нет в JWKS.
    pub foreign_key: bool,
    /// `at_hash`, не соответствующий выданному access-токену.
    pub wrong_at_hash: bool,
    /// Отказ в обновлении токена: `invalid_grant`.
    pub deny_refresh: bool,
    /// Задержка ответа на обновление токена, мс.
    pub refresh_delay_ms: u64,
}

#[derive(Debug)]
struct Grant {
    client_id: String,
    redirect_uri: String,
    challenge: String,
    nonce: Option<String>,
}

#[derive(Debug)]
struct Inner {
    issuer: String,
    config: IdpConfig,
    key: Ed25519KeyPair,
    foreign: Ed25519KeyPair,
    faults: Mutex<IdpFaults>,
    grants: Mutex<HashMap<String, Grant>>,
    /// Действующие refresh-токены и их client ID.
    refreshes: Mutex<HashMap<String, String>>,
    /// Сколько раз токен успешно обновлён.
    refreshed: AtomicU64,
}

/// Состояние mock-IdP (дешёвое клонирование).
#[derive(Debug, Clone)]
pub struct Idp {
    inner: Arc<Inner>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Idp {
    /// Issuer (`http://127.0.0.1:<порт>`).
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.inner.issuer
    }

    /// Параметры для capabilities шлюза: issuer, client ID и scopes.
    #[must_use]
    pub fn parameters(&self) -> OidcParams {
        OidcParams {
            issuer: self.inner.issuer.clone(),
            client_id: self.inner.config.client_id.clone(),
            scopes: ["openid", "profile", "offline_access"]
                .map(str::to_owned)
                .to_vec(),
        }
    }

    /// Текущие сбои.
    #[must_use]
    pub fn faults(&self) -> IdpFaults {
        lock(&self.inner.faults).clone()
    }

    /// Устанавливает сбои.
    pub fn set_faults(&self, faults: IdpFaults) {
        *lock(&self.inner.faults) = faults;
    }

    /// Сколько раз токен успешно обновлён (`grant_type=refresh_token`).
    #[must_use]
    pub fn refresh_count(&self) -> u64 {
        self.inner.refreshed.load(Ordering::SeqCst)
    }

    /// Новый refresh-токен для клиента.
    fn issue_refresh(&self, client_id: &str) -> String {
        let token = format!("mock-refresh-{}", uuid::Uuid::new_v4());
        lock(&self.inner.refreshes).insert(token.clone(), client_id.to_owned());
        token
    }

    /// ID-токен (JWS, EdDSA) для выданного кода.
    fn id_token(&self, grant: &Grant, access_token: &str, faults: &IdpFaults) -> String {
        let inner = &self.inner;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        // `at_hash` для Ed25519 — левая половина SHA-512 (OIDC Core 3.1.3.6).
        let at_hash = if faults.wrong_at_hash {
            URL_SAFE_NO_PAD.encode([0_u8; 32])
        } else {
            let hash = digest::digest(&digest::SHA512, access_token.as_bytes());
            URL_SAFE_NO_PAD.encode(&hash.as_ref()[..32])
        };
        let mut claims = json!({
            "iss": faults.token_issuer.clone().unwrap_or_else(|| inner.issuer.clone()),
            "sub": inner.config.subject,
            "aud": faults.audience.clone().unwrap_or_else(|| grant.client_id.clone()),
            "iat": now,
            "exp": now + inner.config.expires_in,
            "at_hash": at_hash,
        });
        if let Some(nonce) = faults.nonce.clone().or_else(|| grant.nonce.clone()) {
            claims["nonce"] = json!(nonce);
        }
        let header = json!({ "alg": "EdDSA", "kid": KID });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let key = if faults.foreign_key {
            &inner.foreign
        } else {
            &inner.key
        };
        let signature = key.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
    }
}

/// Запущенный mock-IdP. При удалении перестаёт принимать соединения.
#[derive(Debug)]
pub struct RunningIdp {
    addr: SocketAddr,
    idp: Idp,
    task: JoinHandle<io::Result<()>>,
}

impl RunningIdp {
    /// Адрес, на котором слушает IdP.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Состояние IdP: параметры и сбои.
    #[must_use]
    pub const fn idp(&self) -> &Idp {
        &self.idp
    }
}

impl Drop for RunningIdp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Запускает mock-IdP по HTTP на `addr` (порт `0` — свободный порт).
///
/// # Errors
/// Не удалось открыть порт или создать ключ подписи.
pub async fn spawn_idp(addr: SocketAddr, config: IdpConfig) -> io::Result<RunningIdp> {
    let listener = TcpListener::bind(addr).await?;
    let addr = listener.local_addr()?;
    let rng = SystemRandom::new();
    let idp = Idp {
        inner: Arc::new(Inner {
            issuer: format!("http://{addr}"),
            config,
            key: generate(&rng)?,
            foreign: generate(&rng)?,
            faults: Mutex::new(IdpFaults::default()),
            grants: Mutex::new(HashMap::new()),
            refreshes: Mutex::new(HashMap::new()),
            refreshed: AtomicU64::new(0),
        }),
    };
    let app = idp_router(idp.clone());
    let task = tokio::spawn(async move { axum::serve(listener, app).await });
    Ok(RunningIdp { addr, idp, task })
}

fn generate(rng: &SystemRandom) -> io::Result<Ed25519KeyPair> {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(rng)
        .map_err(|_| io::Error::other("не создан ключ Ed25519"))?;
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|e| io::Error::other(e.to_string()))
}

/// Маршруты mock-IdP.
pub fn idp_router(idp: Idp) -> Router {
    Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(jwks))
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .with_state(idp)
}

async fn discovery(State(idp): State<Idp>) -> Json<Value> {
    let issuer = idp.issuer();
    let advertised = idp
        .faults()
        .discovery_issuer
        .unwrap_or_else(|| issuer.to_owned());
    Json(json!({
        "issuer": advertised,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "authorization_response_iss_parameter_supported": true,
        "scopes_supported": ["openid", "profile", "offline_access"],
    }))
}

async fn jwks(State(idp): State<Idp>) -> Json<Value> {
    let x = URL_SAFE_NO_PAD.encode(idp.inner.key.public_key().as_ref());
    Json(json!({
        "keys": [{ "kty": "OKP", "crv": "Ed25519", "x": x, "kid": KID, "use": "sig", "alg": "EdDSA" }]
    }))
}

fn bad_request(message: &str) -> Response {
    (StatusCode::BAD_REQUEST, message.to_owned()).into_response()
}

fn redirect(mut target: Url, pairs: &[(&str, &str)]) -> Response {
    target.query_pairs_mut().extend_pairs(pairs);
    (StatusCode::FOUND, [(header::LOCATION, target.to_string())]).into_response()
}

/// Loopback-redirect нативного приложения (RFC 8252 §7.3).
fn loopback(redirect_uri: &str) -> Option<Url> {
    let url = Url::parse(redirect_uri).ok()?;
    let host = url.host_str()?;
    (url.scheme() == "http" && matches!(host, "127.0.0.1" | "[::1]" | "localhost")).then_some(url)
}

/// `GET /authorize`: без страницы входа, сразу redirect.
async fn authorize(
    State(idp): State<Idp>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let param = |name: &str| query.get(name).map(String::as_str).unwrap_or_default();
    if param("client_id") != idp.inner.config.client_id {
        return bad_request("неизвестный client_id");
    }
    let Some(target) = loopback(param("redirect_uri")) else {
        return bad_request("redirect_uri должен быть loopback (http://127.0.0.1:<порт>/…)");
    };
    let faults = idp.faults();
    let issuer = faults
        .callback_issuer
        .clone()
        .unwrap_or_else(|| idp.issuer().to_owned());
    let state = param("state");
    let error = |code: &str, description: &str| {
        redirect(
            target.clone(),
            &[
                ("error", code),
                ("error_description", description),
                ("state", state),
                ("iss", &issuer),
            ],
        )
    };
    if param("response_type") != "code" {
        return error("unsupported_response_type", "нужен response_type=code");
    }
    if !param("scope").split(' ').any(|s| s == "openid") {
        return error("invalid_scope", "нет scope openid");
    }
    if param("code_challenge_method") != "S256" || param("code_challenge").is_empty() {
        return error("invalid_request", "нужен PKCE S256");
    }
    if faults.deny {
        return error("access_denied", "пользователь отклонил вход");
    }
    let code = uuid::Uuid::new_v4().to_string();
    lock(&idp.inner.grants).insert(
        code.clone(),
        Grant {
            client_id: param("client_id").to_owned(),
            redirect_uri: param("redirect_uri").to_owned(),
            challenge: param("code_challenge").to_owned(),
            nonce: query.get("nonce").cloned(),
        },
    );
    redirect(
        target,
        &[("code", &code), ("state", state), ("iss", &issuer)],
    )
}

#[derive(Deserialize)]
struct TokenRequest {
    grant_type: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    redirect_uri: String,
    client_id: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
}

fn oauth_error(code: &str, description: &str) -> Response {
    let body = json!({ "error": code, "error_description": description });
    (
        StatusCode::BAD_REQUEST,
        [(header::CACHE_CONTROL, "no-store")],
        Json(body),
    )
        .into_response()
}

/// `S256`-преобразование PKCE (RFC 7636 §4.2).
fn s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, verifier.as_bytes()))
}

/// `POST /token`: обмен кода (одноразового) на токены или обновление токена.
async fn token(State(idp): State<Idp>, Form(request): Form<TokenRequest>) -> Response {
    match request.grant_type.as_str() {
        "authorization_code" => exchange_code(&idp, &request),
        "refresh_token" => refresh(&idp, &request).await,
        _ => oauth_error(
            "unsupported_grant_type",
            "нужен authorization_code или refresh_token",
        ),
    }
}

/// `grant_type=authorization_code`.
fn exchange_code(idp: &Idp, request: &TokenRequest) -> Response {
    let Some(grant) = lock(&idp.inner.grants).remove(&request.code) else {
        return oauth_error("invalid_grant", "код неизвестен или уже использован");
    };
    if request.client_id.as_deref() != Some(grant.client_id.as_str()) {
        return oauth_error("invalid_client", "client_id не совпадает");
    }
    if request.redirect_uri != grant.redirect_uri {
        return oauth_error("invalid_grant", "redirect_uri не совпадает");
    }
    let Some(verifier) = request.code_verifier.as_deref() else {
        return oauth_error("invalid_grant", "нет code_verifier");
    };
    if s256(verifier) != grant.challenge {
        return oauth_error(
            "invalid_grant",
            "code_verifier не соответствует code_challenge",
        );
    }
    let config = &idp.inner.config;
    let id_token = idp.id_token(&grant, &config.access_token, &idp.faults());
    let body = json!({
        "access_token": config.access_token,
        "token_type": "Bearer",
        "expires_in": config.expires_in,
        "refresh_token": idp.issue_refresh(&grant.client_id),
        "id_token": id_token,
    });
    ([(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

/// `grant_type=refresh_token`: ротация refresh-токена, новый access-токен.
async fn refresh(idp: &Idp, request: &TokenRequest) -> Response {
    let faults = idp.faults();
    if faults.refresh_delay_ms > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(faults.refresh_delay_ms)).await;
    }
    let Some(presented) = request.refresh_token.as_deref() else {
        return oauth_error("invalid_request", "нет refresh_token");
    };
    if faults.deny_refresh {
        return oauth_error("invalid_grant", "сессия IdP завершена");
    }
    let Some(client_id) = lock(&idp.inner.refreshes).remove(presented) else {
        return oauth_error(
            "invalid_grant",
            "refresh-токен неизвестен или уже использован",
        );
    };
    if request.client_id.as_deref() != Some(client_id.as_str()) {
        return oauth_error("invalid_client", "client_id не совпадает");
    }
    let n = idp.inner.refreshed.fetch_add(1, Ordering::SeqCst) + 1;
    let config = &idp.inner.config;
    let body = json!({
        "access_token": format!("{}-{n}", config.access_token),
        "token_type": "Bearer",
        "expires_in": config.expires_in,
        "refresh_token": idp.issue_refresh(&client_id),
    });
    ([(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s256_matches_rfc7636_example() {
        assert_eq!(
            s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn only_loopback_redirects() {
        assert!(loopback("http://127.0.0.1:5000/callback").is_some());
        assert!(loopback("http://localhost:5000/callback").is_some());
        assert!(loopback("https://127.0.0.1:5000/callback").is_none());
        assert!(loopback("http://evil.example.com/callback").is_none());
    }
}
