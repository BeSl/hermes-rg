//! Tauri-хост Hermes RG: регистрация IPC-команд и запуск приложения.
//!
//! Доменная логика живёт в крейтах `crates/hrg-*`; здесь только тонкий слой
//! команд, которые UI вызывает через сгенерированные привязки `src/bindings.ts`.

pub mod feed;
pub mod profiles;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use hrg_core::hermes::{ImportReport, ImportResult};
use hrg_core::profile::{Profile, ProfileDraft, ProfileError, ProfileUpdate};
use hrg_core::{AppInfo, ErrorCode};
use hrg_plugins::protocol::{self, ProtocolConfig};
use hrg_plugins::{Broker, BrokerError, Registry};
use hrg_secrets::{SecretStore, SessionSecrets};
use hrg_store::Store;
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

/// Файл базы данных в каталоге данных приложения (design.md D7).
const DATABASE_FILE: &str = "hermes-rg.db";

/// Каталог зашифрованных файлов секретов в каталоге данных приложения.
const SECRETS_DIR: &str = "secrets";

/// Хранилище секретов ОС; `Err` — причина, по которой оно недоступно.
#[derive(Debug)]
pub struct AppSecrets(Result<SecretStore, String>);

impl AppSecrets {
    /// Хранилище из результата открытия.
    #[must_use]
    pub const fn new(secrets: Result<SecretStore, String>) -> Self {
        Self(secrets)
    }

    fn get(&self) -> Result<&SecretStore, &str> {
        self.0.as_ref().map_err(String::as_str)
    }
}

#[cfg(windows)]
fn open_secrets(dir: &Path) -> Result<SecretStore, String> {
    let keys = hrg_secrets::KeyringStore::windows().map_err(|e| e.to_string())?;
    Ok(SecretStore::new(
        std::sync::Arc::new(keys),
        dir.join(SECRETS_DIR),
    ))
}

#[cfg(not(windows))]
fn open_secrets(_dir: &Path) -> Result<SecretStore, String> {
    Err("хранилище секретов поддерживается только в Windows".to_owned())
}

/// Локальное хранилище приложения.
///
/// Если базу не удалось открыть, команды возвращают `STORAGE_FAILED` с
/// причиной, а приложение продолжает работу.
#[derive(Debug)]
pub struct AppStore(Mutex<Result<Store, String>>);

impl AppStore {
    /// Хранилище из результата открытия базы.
    #[must_use]
    pub fn new(store: Result<Store, String>) -> Self {
        Self(Mutex::new(store))
    }

    fn with<T>(
        &self,
        f: impl FnOnce(&mut Store) -> Result<T, ProfileError>,
    ) -> Result<T, ProfileError> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| ProfileError::storage("хранилище недоступно после сбоя"))?;
        match guard.as_mut() {
            Ok(store) => f(store),
            Err(message) => Err(ProfileError::storage(message.clone())),
        }
    }
}

/// Список профилей шлюзов.
#[tauri::command]
#[specta::specta]
fn profiles_list(store: State<'_, AppStore>) -> Result<Vec<Profile>, ProfileError> {
    store.with(|s| s.list_profiles())
}

/// Создаёт профиль шлюза.
#[tauri::command]
#[specta::specta]
fn profile_create(
    store: State<'_, AppStore>,
    draft: ProfileDraft,
) -> Result<Profile, ProfileError> {
    store.with(|s| s.create_profile(&draft))
}

/// Изменяет профиль шлюза.
///
/// `connectionChanged` в ответе означает, что изменились URL или метод входа.
/// Подтверждение такого изменения при активной сессии — задача 4.4.
#[tauri::command]
#[specta::specta]
fn profile_update(
    store: State<'_, AppStore>,
    id: String,
    draft: ProfileDraft,
) -> Result<ProfileUpdate, ProfileError> {
    store.with(|s| s.update_profile(&id, &draft))
}

/// Удаляет профиль шлюза вместе с его секретами и пишет событие в аудит.
/// UI вызывает команду после подтверждения оператора.
#[tauri::command]
#[specta::specta]
fn profile_delete(
    store: State<'_, AppStore>,
    secrets: State<'_, AppSecrets>,
    session: State<'_, SessionSecrets>,
    id: String,
) -> Result<Profile, ProfileError> {
    store.with(|s| profiles::delete_profile(s, secrets.get(), &session, &id))
}

/// ID активного профиля.
#[tauri::command]
#[specta::specta]
fn profile_active(store: State<'_, AppStore>) -> Result<Option<String>, ProfileError> {
    store.with(|s| s.active_profile_id())
}

/// Выбирает активный профиль (`null` — снять выбор).
#[tauri::command]
#[specta::specta]
fn profile_set_active(store: State<'_, AppStore>, id: Option<String>) -> Result<(), ProfileError> {
    store.with(|s| s.set_active_profile(id.as_deref()))
}

/// Dry-run импорта профилей Hermes Desktop: отчёт по тексту файла
/// конфигурации. Ничего не сохраняет.
///
/// UI читает выбранный оператором файл сам и передаёт только его текст: путь к
/// файлу Hermes в бэкенд не попадает, поэтому изменить файл невозможно.
#[tauri::command]
#[specta::specta]
fn profiles_import_preview(
    store: State<'_, AppStore>,
    content: String,
) -> Result<ImportReport, ProfileError> {
    store.with(|s| s.preview_hermes_import(&content))
}

/// Импортирует профили Hermes Desktop после подтверждения dry-run отчёта.
/// Профили создаются с отметкой «Требуется вход», секреты не переносятся.
#[tauri::command]
#[specta::specta]
fn profiles_import(
    store: State<'_, AppStore>,
    content: String,
) -> Result<ImportResult, ProfileError> {
    store.with(|s| s.import_hermes(&content))
}

/// Набор IPC-команд, общий для запуска приложения и генерации привязок.
#[must_use]
pub fn specta_builder() -> Builder<tauri::Wry> {
    Builder::<tauri::Wry>::new()
        .commands(collect_commands![
            app_info,
            plugin_call,
            profiles_list,
            profile_create,
            profile_update,
            profile_delete,
            profile_active,
            profile_set_active,
            profiles_import_preview,
            profiles_import,
        ])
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
            let data_dir = app
                .path()
                .app_local_data_dir()
                .map_err(|e| e.to_string())
                .and_then(|dir| {
                    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
                    Ok(dir)
                });
            let store = data_dir
                .as_ref()
                .map_err(Clone::clone)
                .and_then(|dir| Store::open(dir.join(DATABASE_FILE)).map_err(|e| e.to_string()));
            let secrets = data_dir
                .as_ref()
                .map_err(Clone::clone)
                .and_then(|dir| open_secrets(dir));
            app.manage(AppStore::new(store));
            app.manage(AppSecrets::new(secrets));
            app.manage(SessionSecrets::new());
            app.manage(host);
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("не удалось запустить приложение Tauri");
}
