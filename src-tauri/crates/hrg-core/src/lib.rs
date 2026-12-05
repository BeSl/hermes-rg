//! Доменная модель Hermes RG.
//!
//! Крейт не зависит от Tauri, чтобы логику можно было тестировать без WebView.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use specta::Type;

pub mod audit;
pub mod error;
pub mod hermes;
pub mod profile;
pub mod session;

pub use error::ErrorCode;

/// Отображаемое имя продукта.
pub const PRODUCT_NAME: &str = "Hermes RG";

/// Максимум одновременных сессий со шлюзами (spec `gateway-session`).
pub const MAX_SESSIONS: u32 = 5;

/// Поддерживаемые версии Plugin API (spec `version-compatibility`).
pub const PLUGIN_API_VERSIONS: &[u32] = &[1];

/// Сведения о приложении, которые UI показывает в «О программе» и диагностике.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    /// Имя продукта.
    pub name: String,
    /// Версия приложения (SemVer).
    pub version: String,
    /// Поддерживаемые версии Plugin API.
    pub plugin_api_versions: Vec<u32>,
    /// Максимум одновременных сессий со шлюзами.
    pub max_sessions: u32,
}

impl AppInfo {
    /// Сведения о текущей сборке с переданной версией.
    #[must_use]
    pub fn current(version: &str) -> Self {
        Self {
            name: PRODUCT_NAME.to_owned(),
            version: version.to_owned(),
            plugin_api_versions: PLUGIN_API_VERSIONS.to_vec(),
            max_sessions: MAX_SESSIONS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_app_info_uses_product_limits() {
        let info = AppInfo::current("1.2.3");
        assert_eq!(info.name, "Hermes RG");
        assert_eq!(info.version, "1.2.3");
        assert_eq!(info.max_sessions, 5);
        assert_eq!(info.plugin_api_versions, vec![1]);
    }

    #[test]
    fn app_info_serializes_in_camel_case() {
        let json = serde_json::to_value(AppInfo::current("0.1.0")).expect("serialize");
        assert_eq!(json["maxSessions"], 5);
        assert_eq!(json["pluginApiVersions"][0], 1);
    }
}
