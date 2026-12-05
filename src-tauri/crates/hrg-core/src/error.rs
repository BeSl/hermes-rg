//! Единый перечень кодов ошибок (design.md D14).
//!
//! Код — машиночитаемый ключ: он передаётся в UI и плагины, служит ключом i18n
//! (`errors.<CODE>`) и совпадает с `code` в ответах шлюза
//! (`contracts/gateway.openapi.yaml`). Признак `retryable` говорит, можно ли
//! повторить операцию автоматически или по кнопке «Повторить»
//! (spec `gateway-session`: ошибки аутентификации, TLS и несовместимость версий
//! не повторяются).

use serde::{Deserialize, Serialize};
use specta::Type;

macro_rules! error_codes {
    ($(
        $(#[doc = $doc:literal])+
        $variant:ident = $name:literal, retryable: $retryable:literal;
    )+) => {
        /// Код ошибки Hermes RG.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Type)]
        pub enum ErrorCode {
            $(
                $(#[doc = $doc])+
                #[serde(rename = $name)]
                $variant,
            )+
        }

        impl ErrorCode {
            /// Все коды в порядке объявления.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// Строковое имя кода (как в JSON и ключах i18n).
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                }
            }

            /// Можно ли повторить операцию после этой ошибки.
            #[must_use]
            pub const fn retryable(self) -> bool {
                match self {
                    $(Self::$variant => $retryable,)+
                }
            }
        }
    };
}

error_codes! {
    // --- Сеть и соединение ---
    /// Имя шлюза не разрешается в DNS.
    NetworkDns = "NETWORK_DNS", retryable: true;
    /// Шлюз недоступен по сети (соединение отклонено, нет маршрута).
    NetworkUnreachable = "NETWORK_UNREACHABLE", retryable: true;
    /// Истекло время ожидания ответа.
    NetworkTimeout = "NETWORK_TIMEOUT", retryable: true;
    /// Соединение оборвалось.
    ConnectionLost = "CONNECTION_LOST", retryable: true;
    /// Два heartbeat подряд остались без ответа.
    HeartbeatTimeout = "HEARTBEAT_TIMEOUT", retryable: true;
    /// Прокси отклонил соединение или требует неподдерживаемую аутентификацию.
    ProxyFailed = "PROXY_FAILED", retryable: false;
    /// Шлюз временно недоступен (`503`).
    GatewayUnavailable = "GATEWAY_UNAVAILABLE", retryable: true;

    // --- TLS ---
    /// Сертификат шлюза не связан с доверенным корнем.
    TlsUntrusted = "TLS_UNTRUSTED", retryable: false;
    /// Ключ шлюза не совпадает с закреплённым в профиле.
    TlsPinMismatch = "TLS_PIN_MISMATCH", retryable: false;

    // --- Аутентификация и права ---
    /// Нужен вход.
    AuthRequired = "AUTH_REQUIRED", retryable: false;
    /// Срок действия токена истёк, обновить не удалось.
    AuthTokenExpired = "AUTH_TOKEN_EXPIRED", retryable: false;
    /// Шлюз не поддерживает выбранный метод входа.
    AuthMethodUnsupported = "AUTH_METHOD_UNSUPPORTED", retryable: false;
    /// ID-токен выдан не тем issuer.
    AuthIssuerMismatch = "AUTH_ISSUER_MISMATCH", retryable: false;
    /// Вход отменён пользователем или IdP вернул ошибку.
    AuthFailed = "AUTH_FAILED", retryable: false;
    /// Клиентский сертификат (mTLS) не подходит: срок истёк или не наступил,
    /// нет закрытого ключа, не предназначен для входа или отклонён шлюзом.
    AuthCertificateInvalid = "AUTH_CERTIFICATE_INVALID", retryable: false;
    /// Недостаточно прав.
    PermissionDenied = "PERMISSION_DENIED", retryable: false;

    // --- Протокол и версии ---
    /// Нет общей версии протокола или клиент устарел.
    VersionIncompatible = "VERSION_INCOMPATIBLE", retryable: false;
    /// Ответ шлюза не соответствует контракту.
    ProtocolViolation = "PROTOCOL_VIOLATION", retryable: false;
    /// Превышен лимит запросов; см. `retryAfter`.
    RateLimited = "RATE_LIMITED", retryable: true;
    /// Cursor устарел, часть событий недоступна.
    CursorExpired = "CURSOR_EXPIRED", retryable: false;

    // --- Сессии и команды ---
    /// Открыто максимальное число сессий.
    SessionLimitReached = "SESSION_LIMIT_REACHED", retryable: false;
    /// Объект не найден.
    NotFound = "NOT_FOUND", retryable: false;
    /// Параметры не прошли проверку.
    ValidationFailed = "VALIDATION_FAILED", retryable: false;
    /// Idempotency key уже использован с другими параметрами.
    IdempotencyConflict = "IDEMPOTENCY_CONFLICT", retryable: false;
    /// Команда не поддерживает отмену или уже завершена.
    CommandNotCancellable = "COMMAND_NOT_CANCELLABLE", retryable: false;
    /// Итог команды неизвестен: ответ не получен, шлюз не знает статус.
    CommandResultUnknown = "COMMAND_RESULT_UNKNOWN", retryable: false;

    // --- Локальное хранилище ---
    /// Хранилище учётных данных ОС недоступно.
    SecretStoreUnavailable = "SECRET_STORE_UNAVAILABLE", retryable: false;
    /// Ошибка локальной базы данных или миграции.
    StorageFailed = "STORAGE_FAILED", retryable: false;

    // --- Плагины ---
    /// У плагина нет нужного разрешения.
    CapabilityDenied = "CAPABILITY_DENIED", retryable: false;
    /// Плагин не установлен или отключён.
    PluginNotFound = "PLUGIN_NOT_FOUND", retryable: false;
    /// Сообщение плагина не соответствует протоколу.
    PluginMessageInvalid = "PLUGIN_MESSAGE_INVALID", retryable: false;
    /// В сообщении плагина указан ID плагина: попытка подмены.
    PluginIdSpoofed = "PLUGIN_ID_SPOOFED", retryable: false;
    /// Метод Plugin API не существует.
    PluginMethodUnknown = "PLUGIN_METHOD_UNKNOWN", retryable: false;
    /// В manifest нет файла `entry`.
    PluginEntryMissing = "PLUGIN_ENTRY_MISSING", retryable: false;
    /// В manifest запрошено неизвестное разрешение.
    PluginUnknownPermission = "PLUGIN_UNKNOWN_PERMISSION", retryable: false;
    /// В пакете плагина есть нативный код.
    PluginNativeCodeForbidden = "PLUGIN_NATIVE_CODE_FORBIDDEN", retryable: false;
    /// Политика требует подпись, а плагин не подписан.
    PluginSignatureRequired = "PLUGIN_SIGNATURE_REQUIRED", retryable: false;
    /// Файлы плагина не совпадают с подписью.
    PluginIntegrityFailed = "PLUGIN_INTEGRITY_FAILED", retryable: false;
    /// `apiVersion` плагина не поддерживается.
    PluginApiIncompatible = "PLUGIN_API_INCOMPATIBLE", retryable: false;

    // --- Прочее ---
    /// Внутренняя ошибка.
    Internal = "INTERNAL", retryable: false;
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn every_code_round_trips_through_json_by_name() {
        for &code in ErrorCode::ALL {
            let json = serde_json::to_value(code).expect("serialize");
            assert_eq!(json, serde_json::Value::String(code.as_str().to_owned()));
            let back: ErrorCode = serde_json::from_value(json).expect("deserialize");
            assert_eq!(back, code);
        }
    }

    #[test]
    fn names_are_unique_screaming_snake_case() {
        let mut seen = HashSet::new();
        for &code in ErrorCode::ALL {
            let name = code.as_str();
            assert!(seen.insert(name), "повтор {name}");
            assert!(
                name.chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                    && !name.starts_with('_')
                    && !name.ends_with('_'),
                "{name}"
            );
        }
    }

    #[test]
    fn non_retryable_classes_follow_gateway_session_spec() {
        // TLS, аутентификация и несовместимость версий не повторяются автоматически.
        for code in [
            ErrorCode::TlsUntrusted,
            ErrorCode::TlsPinMismatch,
            ErrorCode::AuthRequired,
            ErrorCode::AuthTokenExpired,
            ErrorCode::AuthMethodUnsupported,
            ErrorCode::AuthIssuerMismatch,
            ErrorCode::VersionIncompatible,
        ] {
            assert!(!code.retryable(), "{code}");
        }
        for code in [
            ErrorCode::NetworkDns,
            ErrorCode::ConnectionLost,
            ErrorCode::RateLimited,
        ] {
            assert!(code.retryable(), "{code}");
        }
    }

    #[test]
    fn unknown_code_is_rejected() {
        assert!(serde_json::from_str::<ErrorCode>("\"NO_SUCH_CODE\"").is_err());
    }
}
