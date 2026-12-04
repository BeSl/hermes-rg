//! Tauri-хост Hermes RG: регистрация IPC-команд и запуск приложения.
//!
//! Доменная логика живёт в крейтах `crates/hrg-*`; здесь только тонкий слой
//! команд, которые UI вызывает через сгенерированные привязки `src/bindings.ts`.

use std::path::Path;

use hrg_core::AppInfo;
use specta_typescript::Typescript;
use tauri_specta::{Builder, collect_commands};

/// Путь к сгенерированным TS-привязкам относительно `src-tauri/`.
pub const BINDINGS_PATH: &str = "../src/bindings.ts";

const BINDINGS_HEADER: &str = "// Сгенерировано tauri-specta. Не редактировать вручную.\n\
// Обновление: pnpm gen:bindings";

/// Сведения о приложении для экрана «О программе» и диагностики.
#[tauri::command]
#[specta::specta]
fn app_info() -> AppInfo {
    AppInfo::current(env!("CARGO_PKG_VERSION"))
}

/// Набор IPC-команд, общий для запуска приложения и генерации привязок.
#[must_use]
pub fn specta_builder() -> Builder<tauri::Wry> {
    Builder::<tauri::Wry>::new().commands(collect_commands![app_info])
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

/// Точка входа приложения.
///
/// # Panics
/// Паникует, если Tauri не смог запустить цикл событий (например, нет WebView2 Runtime).
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = specta_builder();

    tauri::Builder::default()
        .invoke_handler(builder.invoke_handler())
        .setup(move |app| {
            builder.mount_events(app);
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("не удалось запустить приложение Tauri");
}
