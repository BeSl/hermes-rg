//! Раздача файлов плагина по схеме `hrgplugin` (design.md D8, ADR 0001).
//!
//! WebView2 обслуживает пользовательские схемы как `http://<схема>.localhost`,
//! поэтому у всех плагинов один общий URL-origin. Изоляцию даёт не он, а:
//! - директива CSP `sandbox allow-scripts`: документ плагина получает
//!   непрозрачный origin, даже если хост забудет атрибут `sandbox` у iframe;
//! - источники скриптов, стилей и картинок ограничены каталогом своего плагина;
//! - `connect-src 'none'`: у плагина нет сети и HTTP-IPC Tauri;
//! - `frame-ancestors`: страницу плагина может встроить только окно приложения.

use std::fs;
use std::path::{Path, PathBuf};

use crate::id::PluginId;
use crate::registry::Registry;

/// Имя пользовательской схемы.
pub const SCHEME: &str = "hrgplugin";

/// Максимальная длина одного сегмента пути.
const MAX_SEGMENT_LEN: usize = 128;

/// Origin, под которым WebView отдаёт схему (без `/` в конце).
#[must_use]
pub fn scheme_origin() -> String {
    if cfg!(windows) {
        format!("http://{SCHEME}.localhost")
    } else {
        format!("{SCHEME}://localhost")
    }
}

/// Настройки обработчика схемы.
#[derive(Debug, Clone)]
pub struct ProtocolConfig {
    /// Каталог установленных плагинов: файлы плагина лежат в `<root>/<id>/`.
    pub root: PathBuf,
    /// Origin схемы, см. [`scheme_origin`].
    pub origin: String,
    /// Origin'ы окна приложения, которым разрешено встраивать плагины.
    pub frame_ancestors: Vec<String>,
}

/// Ответ обработчика без привязки к HTTP-типам Tauri.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// HTTP-статус.
    pub status: u16,
    /// Заголовки ответа.
    pub headers: Vec<(&'static str, String)>,
    /// Тело ответа.
    pub body: Vec<u8>,
}

/// CSP документа плагина `id`.
#[must_use]
pub fn plugin_csp(origin: &str, id: &PluginId, frame_ancestors: &[String]) -> String {
    let own = format!("{origin}/{id}/");
    let ancestors = if frame_ancestors.is_empty() {
        "'none'".to_owned()
    } else {
        frame_ancestors.join(" ")
    };
    format!(
        "sandbox allow-scripts; default-src 'none'; script-src {own}; style-src {own}; \
         img-src {own} data:; font-src {own}; connect-src 'none'; frame-src 'none'; \
         worker-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; \
         frame-ancestors {ancestors}"
    )
}

/// Обрабатывает запрос `method` к пути `path` (часть URL после origin, с ведущим `/`).
#[must_use]
pub fn handle(config: &ProtocolConfig, registry: &Registry, method: &str, path: &str) -> Response {
    if method != "GET" {
        return error(405, "метод не поддерживается", None, config);
    }

    let mut segments = path.trim_start_matches('/').split('/');
    let Some(id) = segments.next().and_then(|s| PluginId::parse(s).ok()) else {
        return error(404, "плагин не найден", None, config);
    };
    if !registry.get(&id).is_some_and(|e| e.enabled) {
        return error(404, "плагин не найден", None, config);
    }

    let mut rest: Vec<&str> = segments.collect();
    if rest.is_empty() || rest == [""] {
        rest = vec!["index.html"];
    }
    if !rest.iter().all(|s| is_safe_segment(s)) {
        return error(400, "недопустимый путь", Some(&id), config);
    }
    let Some(content_type) = rest.last().and_then(|name| content_type(name)) else {
        return error(403, "тип файла не разрешён", Some(&id), config);
    };

    let plugin_dir = config.root.join(id.as_str());
    let Some(file) = resolve_inside(&plugin_dir, &rest) else {
        return error(404, "файл не найден", Some(&id), config);
    };
    match fs::read(&file) {
        Ok(body) => Response {
            status: 200,
            headers: headers(content_type, Some(&id), config),
            body,
        },
        Err(_) => error(404, "файл не найден", Some(&id), config),
    }
}

/// Сегмент пути: `A-Z a-z 0-9 . _ -`, не начинается с точки.
///
/// Исключает `..`, скрытые файлы, `%`-кодирование, `\`, `:` (потоки NTFS, диски).
fn is_safe_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SEGMENT_LEN
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Разрешённые типы файлов плагина.
fn content_type(name: &str) -> Option<&'static str> {
    let ext = Path::new(name).extension()?.to_str()?.to_ascii_lowercase();
    Some(match ext.as_str() {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "woff2" => "font/woff2",
        _ => return None,
    })
}

/// Путь к обычному файлу внутри `dir`; ссылки, ведущие наружу, отклоняются.
fn resolve_inside(dir: &Path, segments: &[&str]) -> Option<PathBuf> {
    let base = dir.canonicalize().ok()?;
    let file = segments
        .iter()
        .fold(dir.to_path_buf(), |p, s| p.join(s))
        .canonicalize()
        .ok()?;
    (file.starts_with(&base) && file.is_file()).then_some(file)
}

fn headers(
    content_type: &str,
    id: Option<&PluginId>,
    config: &ProtocolConfig,
) -> Vec<(&'static str, String)> {
    let csp = id.map_or_else(
        || "sandbox; default-src 'none'; frame-ancestors 'none'".to_owned(),
        |id| plugin_csp(&config.origin, id, &config.frame_ancestors),
    );
    vec![
        ("Content-Type", content_type.to_owned()),
        ("Content-Security-Policy", csp),
        ("X-Content-Type-Options", "nosniff".to_owned()),
        ("Referrer-Policy", "no-referrer".to_owned()),
        ("Cache-Control", "no-store".to_owned()),
    ]
}

fn error(status: u16, text: &str, id: Option<&PluginId>, config: &ProtocolConfig) -> Response {
    Response {
        status,
        headers: headers("text/plain; charset=utf-8", id, config),
        body: text.as_bytes().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{Capability, PluginEntry};

    struct Fixture {
        dir: PathBuf,
        config: ProtocolConfig,
        registry: Registry,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let dir = std::env::current_dir()
                .expect("cwd")
                .join("target")
                .join(format!("hrg-protocol-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let plugins = dir.join("plugins");
            fs::create_dir_all(plugins.join("probe").join("assets")).expect("mkdir");
            fs::create_dir_all(plugins.join("other")).expect("mkdir");
            fs::create_dir_all(plugins.join("off")).expect("mkdir");
            fs::write(plugins.join("probe").join("index.html"), "<p>probe</p>").expect("write");
            fs::write(plugins.join("probe").join("assets").join("a.js"), "1").expect("write");
            fs::write(plugins.join("probe").join("tool.exe"), "MZ").expect("write");
            fs::write(plugins.join("probe").join(".env"), "SECRET").expect("write");
            fs::write(plugins.join("other").join("index.html"), "<p>other</p>").expect("write");
            fs::write(plugins.join("off").join("index.html"), "<p>off</p>").expect("write");
            fs::write(dir.join("outside.html"), "outside").expect("write");

            let mut registry = Registry::new();
            for (id, enabled) in [("probe", true), ("other", true), ("off", false)] {
                registry.insert(PluginEntry {
                    id: PluginId::parse(id).expect("id"),
                    capabilities: [Capability::GatewayRead].into_iter().collect(),
                    enabled,
                });
            }
            let config = ProtocolConfig {
                root: plugins,
                origin: "http://hrgplugin.localhost".to_owned(),
                frame_ancestors: vec!["http://tauri.localhost".to_owned()],
            };
            Self {
                dir,
                config,
                registry,
            }
        }

        fn get(&self, path: &str) -> Response {
            handle(&self.config, &self.registry, "GET", path)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn header<'a>(r: &'a Response, name: &str) -> &'a str {
        r.headers
            .iter()
            .find(|(n, _)| *n == name)
            .map_or("", |(_, v)| v.as_str())
    }

    #[test]
    fn serves_index_and_nested_files_with_strict_csp() {
        let f = Fixture::new("serve");
        for path in ["/probe", "/probe/", "/probe/index.html"] {
            let r = f.get(path);
            assert_eq!(r.status, 200, "{path}");
            assert_eq!(r.body, b"<p>probe</p>");
            assert_eq!(header(&r, "Content-Type"), "text/html; charset=utf-8");
        }
        let r = f.get("/probe/assets/a.js");
        assert_eq!(r.status, 200);
        let csp = header(&r, "Content-Security-Policy");
        assert!(csp.starts_with("sandbox allow-scripts;"), "{csp}");
        assert!(!csp.contains("allow-same-origin"), "{csp}");
        assert!(
            csp.contains("script-src http://hrgplugin.localhost/probe/;"),
            "{csp}"
        );
        assert!(csp.contains("connect-src 'none'"), "{csp}");
        assert!(
            csp.ends_with("frame-ancestors http://tauri.localhost"),
            "{csp}"
        );
        assert_eq!(header(&r, "X-Content-Type-Options"), "nosniff");
    }

    #[test]
    fn rejects_path_traversal_and_hidden_files() {
        let f = Fixture::new("traversal");
        for path in [
            "/probe/../outside.html",
            "/probe/..%2F..%2Foutside.html",
            "/probe/%2e%2e/outside.html",
            "/probe/..\\outside.html",
            "/probe/C:/Windows/win.ini",
            "/probe/index.html::$DATA",
            "/probe//index.html",
            "/probe/.env",
            "/probe/assets/../index.html",
        ] {
            let r = f.get(path);
            assert_ne!(r.status, 200, "{path}");
            assert!(
                !r.body.starts_with(b"outside") && !r.body.starts_with(b"SECRET"),
                "{path}"
            );
        }
    }

    #[test]
    fn rejects_unknown_disabled_and_malformed_plugins() {
        let f = Fixture::new("plugins");
        for path in [
            "/",
            "/missing/index.html",
            "/off/index.html",
            "/Probe/index.html",
            "/../x",
        ] {
            assert_eq!(f.get(path).status, 404, "{path}");
        }
    }

    #[test]
    fn rejects_disallowed_file_types_and_methods() {
        let f = Fixture::new("types");
        assert_eq!(f.get("/probe/tool.exe").status, 403);
        assert_eq!(
            handle(&f.config, &f.registry, "POST", "/probe/index.html").status,
            405
        );
    }

    #[test]
    fn csp_is_scoped_to_own_plugin() {
        let f = Fixture::new("scope");
        let csp = header(&f.get("/other/"), "Content-Security-Policy").to_owned();
        assert!(
            csp.contains("script-src http://hrgplugin.localhost/other/;"),
            "{csp}"
        );
        assert!(!csp.contains("/probe/"), "{csp}");
    }

    #[test]
    fn csp_without_ancestors_forbids_embedding() {
        let id = PluginId::parse("probe").expect("id");
        let csp = plugin_csp("http://hrgplugin.localhost", &id, &[]);
        assert!(csp.ends_with("frame-ancestors 'none'"), "{csp}");
    }
}
