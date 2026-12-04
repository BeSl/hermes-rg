//! Tauri-хост Hermes RG: регистрация IPC-команд и запуск приложения.
//!
//! Доменная логика живёт в крейтах `crates/hrg-*`; здесь только тонкий слой
//! команд, которые UI вызывает через сгенерированные привязки `src/bindings.ts`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use hrg_core::{AppInfo, ErrorCode};
use hrg_plugins::protocol::{self, ProtocolConfig};
use hrg_plugins::{Broker, BrokerError, Registry};
use serde_json::Value;
use specta_typescript::Typescript;
use tauri::{Manager, State};
use tauri_specta::{Builder, collect_commands};

/// Путь к сгенерированным TS-привязкам относительно `src-tauri/`.
pub const BINDINGS_PATH: &str = "../src/bindings.ts";

const BINDINGS_HEADER: &str = "// Сгенерировано tauri-specta. Не редактировать вручную.\n\
// Обновление: pnpm gen:bindings";

/// Origin окна приложения в сборке (WebView2 отдаёт `tauri://` как `http://tauri.localhost`).
const APP_ORIGIN: &str = "http://tauri.localhost";

/// Сведения о приложении для экрана «О программе» и диагностики.
#[tauri::command]
#[specta::specta]
fn app_info() -> AppInfo {
    AppInfo::current(env!("CARGO_PKG_VERSION"))
}

/// Вызов Plugin API от плагина (design.md D8, ADR 0001).
///
/// `plugin_id` — ID, который хост знает по `MessagePort` плагина, а не из сообщения.
/// `message` — тело сообщения плагина как есть (JSON-текст).
/// Результат — JSON-текст: хост передаёт его плагину без разбора, а числа
/// произвольной разрядности не теряют точность при экспорте типов в TS.
#[tauri::command]
#[specta::specta]
fn plugin_call(
    broker: State<'_, Broker>,
    plugin_id: String,
    message: String,
) -> Result<String, BrokerError> {
    broker
        .call(&plugin_id, &message)
        .map(|value: Value| value.to_string())
}

/// Набор IPC-команд, общий для запуска приложения и генерации привязок.
#[must_use]
pub fn specta_builder() -> Builder<tauri::Wry> {
    Builder::<tauri::Wry>::new()
        .commands(collect_commands![app_info, plugin_call])
        // Единый перечень кодов ошибок (design.md D14) и признак `retryable`
        // для UI: тип `ErrorCode` и константа `ERROR_CODE_RETRYABLE`.
        .typ::<ErrorCode>()
        .constant("ERROR_CODE_RETRYABLE", error_code_retryable())
}

/// Признак `retryable` для каждого кода ошибки.
fn error_code_retryable() -> BTreeMap<&'static str, bool> {
    ErrorCode::ALL
        .iter()
        .map(|code| (code.as_str(), code.retryable()))
        .collect()
}

/// Записывает TS-привязки IPC-команд в `path`.
///
/// # Errors
/// Возвращает описание ошибки, если типы не удалось экспортировать или записать файл.
pub fn export_bindings(path: impl AsRef<Path>) -> Result<(), String> {
    specta_builder()
        .export(Typescript::default().header(BINDINGS_HEADER), path)
        .map_err(|e| format!("{e:?}"))
}

/// Настройки схемы `hrgplugin` для этого запуска.
#[derive(Debug)]
struct PluginHost {
    config: ProtocolConfig,
}

impl PluginHost {
    fn new(app: &tauri::App) -> tauri::Result<Self> {
        let (root, frame_ancestors) = if tauri::is_dev() {
            // Прототип (задача 1.6): плагины-зонды из репозитория.
            let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../plugins");
            let dev_origin = app
                .config()
                .build
                .dev_url
                .as_ref()
                .map(|u| u.origin().ascii_serialization());
            (root, dev_origin.into_iter().collect())
        } else {
            // Установка плагинов в этот каталог — задача 8.3.
            let root = app.path().app_local_data_dir()?.join("plugins");
            (root, vec![APP_ORIGIN.to_owned()])
        };
        Ok(Self {
            config: ProtocolConfig {
                root,
                origin: protocol::scheme_origin(),
                frame_ancestors,
            },
        })
    }
}

fn plugin_response(
    ctx: &tauri::UriSchemeContext<'_, tauri::Wry>,
    request: &tauri::http::Request<Vec<u8>>,
) -> tauri::http::Response<Vec<u8>> {
    let app = ctx.app_handle();
    let response = match (app.try_state::<PluginHost>(), app.try_state::<Broker>()) {
        (Some(host), Some(broker)) => protocol::handle(
            &host.config,
            broker.registry(),
            request.method().as_str(),
            request.uri().path(),
        ),
        _ => protocol::Response {
            status: 503,
            headers: Vec::new(),
            body: Vec::new(),
        },
    };
    let mut builder = tauri::http::Response::builder().status(response.status);
    for (name, value) in response.headers {
        builder = builder.header(name, value);
    }
    builder.body(response.body).unwrap_or_else(|_| {
        let mut fallback = tauri::http::Response::new(Vec::new());
        *fallback.status_mut() = tauri::http::StatusCode::INTERNAL_SERVER_ERROR;
        fallback
    })
}

/// Точка входа приложения.
///
/// # Panics
/// Паникует, если Tauri не смог запустить цикл событий (например, нет WebView2 Runtime).
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = specta_builder();

    tauri::Builder::default()
        .manage(Broker::new(Registry::prototype()))
        .register_uri_scheme_protocol(protocol::SCHEME, |ctx, request| {
            plugin_response(&ctx, &request)
        })
        .invoke_handler(builder.invoke_handler())
        .setup(move |app| {
            builder.mount_events(app);
            let host = PluginHost::new(app)?;
            app.manage(host);
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("не удалось запустить приложение Tauri");
}
