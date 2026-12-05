//! Прокси (design.md D5, spec `gateway-session` «Прокси»).
//!
//! Режим задаётся [`ProxyMode`]. Системный режим (по умолчанию):
//! 1. адреса loopback — напрямую;
//! 2. переменные окружения `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`/`NO_PROXY`;
//! 3. Windows: настройки пользователя через WinHTTP — PAC (`AutoConfigURL`),
//!    WPAD (автоопределение), затем статический прокси со списком исключений.
//!
//! Маршрут определяется один раз на адаптер (адрес шлюза не меняется) и общий
//! для REST и WSS. REST идёт через прокси средствами `reqwest`, WSS — через
//! туннель `CONNECT` ([`tunnel`]). Поддерживаются HTTP-прокси с Basic-
//! аутентификацией; NTLM/Kerberos — вне MVP (design.md Risks).

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hrg_core::ErrorCode;
use percent_encoding::percent_decode_str;
use secrecy::{ExposeSecret, SecretString};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::{Host, Url};

use crate::error::describe;
use crate::stream::connect_tcp;
use crate::{GatewayConfig, GatewayError, Result};

#[cfg(windows)]
mod winhttp;

/// Наибольший размер заголовков ответа прокси на `CONNECT`.
const MAX_CONNECT_RESPONSE: usize = 8 * 1024;

/// Учётные данные прокси (Basic).
///
/// Хранятся по правилам `credential-storage`; адаптер получает их готовыми.
#[derive(Debug, Clone)]
pub struct ProxyCredentials {
    /// Имя пользователя.
    pub username: String,
    /// Пароль.
    pub password: SecretString,
}

/// Режим прокси.
#[derive(Debug, Clone, Default)]
pub enum ProxyMode {
    /// Системные настройки: окружение, затем PAC/WPAD и прокси Windows.
    #[default]
    System,
    /// Без прокси.
    None,
    /// Явный HTTP-прокси из настроек приложения.
    Explicit {
        /// Адрес прокси (`http://host:port`).
        url: Url,
        /// Учётные данные; `None` — без аутентификации (или из `url`).
        credentials: Option<ProxyCredentials>,
    },
}

/// Прокси, через который идёт соединение.
#[derive(Debug, Clone)]
pub(crate) struct ProxyEndpoint {
    /// `http://host:port` без учётных данных.
    url: Url,
    credentials: Option<ProxyCredentials>,
}

impl ProxyEndpoint {
    /// Проверяет адрес; учётные данные из `url` используются, если не заданы явно.
    pub(crate) fn new(mut url: Url, credentials: Option<ProxyCredentials>) -> Result<Self> {
        let invalid = |message: String| GatewayError::new(ErrorCode::ValidationFailed, message);
        if url.scheme() != "http" {
            return Err(invalid(format!(
                "поддерживаются только HTTP-прокси (http://host:port), задан {}://",
                url.scheme()
            )));
        }
        if url.host().is_none() {
            return Err(invalid(format!("в адресе прокси нет хоста: {url}")));
        }
        let from_url = (!url.username().is_empty()).then(|| ProxyCredentials {
            username: decode(url.username()),
            password: SecretString::from(decode(url.password().unwrap_or_default())),
        });
        // Url без хоста здесь невозможен, поэтому сброс учётных данных не падает.
        let _ = url.set_username("");
        let _ = url.set_password(None);
        url.set_path("");
        url.set_query(None);
        url.set_fragment(None);
        Ok(Self {
            url,
            credentials: credentials.or(from_url),
        })
    }

    /// Адрес прокси без учётных данных.
    pub(crate) const fn url(&self) -> &Url {
        &self.url
    }

    /// Значение `Proxy-Authorization`.
    fn authorization(&self) -> Option<SecretString> {
        self.credentials.as_ref().map(|c| {
            let pair = format!("{}:{}", c.username, c.password.expose_secret());
            SecretString::from(format!("Basic {}", STANDARD.encode(pair)))
        })
    }

    /// Прокси для `reqwest` (все схемы, HTTPS — через `CONNECT`).
    pub(crate) fn reqwest_proxy(&self) -> Result<reqwest::Proxy> {
        let mut proxy = reqwest::Proxy::all(self.url.as_str())
            .map_err(|e| GatewayError::new(ErrorCode::ValidationFailed, describe(&e)))?;
        if let Some(c) = &self.credentials {
            proxy = proxy.basic_auth(&c.username, c.password.expose_secret());
        }
        Ok(proxy)
    }
}

fn decode(value: &str) -> String {
    percent_decode_str(value).decode_utf8_lossy().into_owned()
}

/// Маршрут до шлюза.
#[derive(Debug, Clone)]
pub(crate) enum Route {
    /// Напрямую.
    Direct,
    /// Через HTTP-прокси.
    Proxy(ProxyEndpoint),
}

impl ProxyMode {
    /// Проверяет явный прокси заранее, чтобы ошибка настроек была видна сразу.
    pub(crate) fn validate(&self) -> Result<()> {
        if let Self::Explicit { url, credentials } = self {
            ProxyEndpoint::new(url.clone(), credentials.clone())?;
        }
        Ok(())
    }
}

/// Маршрут до `config.base_url`.
pub(crate) async fn resolve(config: &GatewayConfig) -> Result<Route> {
    resolve_for(config, &config.base_url).await
}

/// Маршрут до произвольного адреса (например, IdP) по настройкам прокси профиля.
pub(crate) async fn resolve_for(config: &GatewayConfig, target: &Url) -> Result<Route> {
    match &config.proxy {
        ProxyMode::None => Ok(Route::Direct),
        ProxyMode::Explicit { url, credentials } => {
            ProxyEndpoint::new(url.clone(), credentials.clone()).map(Route::Proxy)
        }
        ProxyMode::System => system(config, target).await,
    }
}

async fn system(config: &GatewayConfig, target: &Url) -> Result<Route> {
    if is_loopback(target) {
        return Ok(Route::Direct);
    }
    if let Some(route) = from_env(target)? {
        return Ok(route);
    }
    #[cfg(windows)]
    {
        let url = target.to_string();
        let timeout = config.connect_timeout;
        let found = tokio::task::spawn_blocking(move || winhttp::proxy_for_url(&url, timeout))
            .await
            .map_err(|e| GatewayError::new(ErrorCode::Internal, format!("WinHTTP: {e}")))?;
        if let Some(found) = found {
            let host = target.host_str().unwrap_or_default();
            let bypass = found.bypass.as_deref().is_some_and(|b| bypassed(b, host));
            if !bypass && let Some(entry) = pick_proxy(&found.proxy, target.scheme() == "https") {
                return system_entry(&entry).map(Route::Proxy);
            }
        }
    }
    Ok(Route::Direct)
}

pub(crate) fn is_loopback(target: &Url) -> bool {
    match target.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Прокси из переменных окружения (тот же разбор, что у `reqwest`).
fn from_env(target: &Url) -> Result<Option<Route>> {
    let Ok(uri) = target.as_str().parse::<http::Uri>() else {
        return Ok(None);
    };
    let matcher = hyper_util::client::proxy::matcher::Matcher::from_env();
    let Some(intercept) = matcher.intercept(&uri) else {
        return Ok(None);
    };
    let url = Url::parse(&intercept.uri().to_string()).map_err(|e| {
        GatewayError::new(
            ErrorCode::ValidationFailed,
            format!("прокси из окружения: {e}"),
        )
    })?;
    let credentials = intercept
        .raw_auth()
        .map(|(user, password)| ProxyCredentials {
            username: user.to_owned(),
            password: SecretString::from(password.to_owned()),
        });
    ProxyEndpoint::new(url, credentials).map(|p| Some(Route::Proxy(p)))
}

/// Запись системного списка (`host:port` или `http://host:port`).
fn system_entry(entry: &str) -> Result<ProxyEndpoint> {
    let text = if entry.contains("://") {
        entry.to_owned()
    } else {
        format!("http://{entry}")
    };
    let url = Url::parse(&text).map_err(|e| {
        GatewayError::new(
            ErrorCode::ValidationFailed,
            format!("системный прокси {entry}: {e}"),
        )
    })?;
    ProxyEndpoint::new(url, None)
}

/// Прокси из списка WinHTTP для схемы цели.
///
/// Формат: `host:port`, `http=host:port;https=host:port`, несколько записей
/// через `;` или пробел. Запись для схемы предпочтительнее общей.
pub(crate) fn pick_proxy(list: &str, secure: bool) -> Option<String> {
    let wanted = if secure { "https" } else { "http" };
    let mut generic = None;
    for entry in list
        .split([';', ' ', '\t', '\r', '\n'])
        .map(str::trim)
        .filter(|e| !e.is_empty())
    {
        match entry.split_once('=') {
            Some((scheme, value)) if scheme.trim().eq_ignore_ascii_case(wanted) => {
                return Some(value.trim().to_owned());
            }
            Some(_) => {}
            None => {
                if generic.is_none() {
                    generic = Some(entry.to_owned());
                }
            }
        }
    }
    generic
}

/// Попадает ли хост в список исключений Windows (`<local>`, шаблоны с `*`).
pub(crate) fn bypassed(list: &str, host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    list.split([';', ',', ' ', '\t', '\r', '\n'])
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .any(|pattern| {
            if pattern.eq_ignore_ascii_case("<local>") {
                !host.contains('.') && !host.contains(':')
            } else {
                glob(&pattern.to_ascii_lowercase(), &host)
            }
        })
}

/// Сопоставление с шаблоном, где `*` — любая подстрока.
fn glob(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    let parts: Vec<&str> = parts.collect();
    let Some((last, middle)) = parts.split_last() else {
        return rest.is_empty();
    };
    for part in middle {
        match rest.find(part) {
            Some(i) => rest = &rest[i + part.len()..],
            None => return false,
        }
    }
    rest.len() >= last.len() && rest.ends_with(last)
}

/// Туннель `CONNECT host:port` через прокси.
pub(crate) async fn tunnel(
    proxy: &ProxyEndpoint,
    host: &Host<String>,
    port: u16,
) -> Result<TcpStream> {
    let failed = |message: String| GatewayError::new(ErrorCode::ProxyFailed, message);
    let proxy_host = proxy
        .url
        .host()
        .map(|h| h.to_owned())
        .ok_or_else(|| failed(format!("в адресе прокси нет хоста: {}", proxy.url)))?;
    let proxy_port = proxy.url.port_or_known_default().unwrap_or(80);
    let mut tcp = connect_tcp(&proxy_host, proxy_port)
        .await
        .map_err(|e| failed(format!("прокси {} недоступен: {}", proxy.url, e.message)))?;

    let authority = format!("{host}:{port}");
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = proxy.authorization() {
        request.push_str("Proxy-Authorization: ");
        request.push_str(auth.expose_secret());
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    let io = |e: std::io::Error| failed(format!("обмен с прокси {}: {e}", proxy.url));
    tcp.write_all(request.as_bytes()).await.map_err(io)?;

    let mut response = Vec::with_capacity(256);
    let mut chunk = [0_u8; 512];
    loop {
        let n = tcp.read(&mut chunk).await.map_err(io)?;
        if n == 0 {
            return Err(failed(format!(
                "прокси {} закрыл соединение до ответа на CONNECT",
                proxy.url
            )));
        }
        response.extend_from_slice(&chunk[..n]);
        if let Some(end) = response.windows(4).position(|w| w == b"\r\n\r\n") {
            if end + 4 != response.len() {
                return Err(failed(
                    "прокси прислал данные до установки туннеля".to_owned(),
                ));
            }
            break;
        }
        if response.len() > MAX_CONNECT_RESPONSE {
            return Err(failed("слишком длинный ответ прокси на CONNECT".to_owned()));
        }
    }
    let text = String::from_utf8_lossy(&response);
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok());
    match status {
        Some(200..=299) => Ok(tcp),
        Some(407) => Err(failed(format!(
            "прокси {} требует аутентификации (HTTP 407)",
            proxy.url
        ))),
        Some(code) => Err(failed(format!(
            "прокси {} отклонил CONNECT {authority}: HTTP {code}",
            proxy.url
        ))),
        None => Err(failed(format!(
            "прокси {} ответил не по HTTP на CONNECT",
            proxy.url
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheme_specific_entry_wins() {
        let list = "http=a:1;https=b:2;socks=c:3";
        assert_eq!(pick_proxy(list, true).as_deref(), Some("b:2"));
        assert_eq!(pick_proxy(list, false).as_deref(), Some("a:1"));
        assert_eq!(pick_proxy("socks=c:3", true), None);
        assert_eq!(
            pick_proxy("p:8080; q:8080", true).as_deref(),
            Some("p:8080")
        );
    }

    #[test]
    fn bypass_list_matches_local_and_wildcards() {
        let list = "<local>;*.corp.example;10.*;gw.example.com";
        assert!(bypassed(list, "intranet"));
        assert!(bypassed(list, "api.corp.example"));
        assert!(bypassed(list, "10.1.2.3"));
        assert!(bypassed(list, "GW.example.com"));
        assert!(!bypassed(list, "gw.example.org"));
        assert!(!bypassed(list, "corp.example"));
    }

    #[test]
    fn glob_handles_middle_and_edges() {
        assert!(glob("a*b*c", "axxbyyc"));
        assert!(!glob("a*b*c", "axxbyy"));
        assert!(glob("*", "anything"));
        assert!(glob("exact", "exact"));
        assert!(!glob("exact", "exactly"));
    }

    #[test]
    fn endpoint_takes_credentials_from_url_and_strips_them() {
        let url = Url::parse("http://us%40er:p%3Ass@proxy.corp:3128/path").expect("URL");
        let endpoint = ProxyEndpoint::new(url, None).expect("прокси");
        assert_eq!(endpoint.url().as_str(), "http://proxy.corp:3128/");
        let credentials = endpoint.credentials.as_ref().expect("учётные данные");
        assert_eq!(credentials.username, "us@er");
        assert_eq!(credentials.password.expose_secret(), "p:ss");
        let auth = endpoint.authorization().expect("заголовок");
        assert_eq!(
            auth.expose_secret(),
            format!("Basic {}", STANDARD.encode("us@er:p:ss"))
        );
    }

    #[test]
    fn non_http_proxy_is_rejected() {
        for value in ["https://proxy.corp:443", "socks5://proxy.corp:1080"] {
            let url = Url::parse(value).expect("URL");
            let error = ProxyEndpoint::new(url, None).expect_err("ошибка");
            assert_eq!(error.code, ErrorCode::ValidationFailed, "{value}");
        }
    }

    #[test]
    fn system_entry_accepts_bare_host_port() {
        let endpoint = system_entry("proxy.corp:3128").expect("прокси");
        assert_eq!(endpoint.url().as_str(), "http://proxy.corp:3128/");
    }

    #[tokio::test]
    async fn loopback_target_goes_direct_in_system_mode() {
        let config =
            GatewayConfig::new(Url::parse("https://127.0.0.1:8443").expect("URL"), "0.1.0");
        assert!(matches!(
            resolve(&config).await.expect("маршрут"),
            Route::Direct
        ));
    }
}
