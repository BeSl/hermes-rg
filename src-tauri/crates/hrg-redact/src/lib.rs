//! Обезличивание данных по allowlist и шаблонам секретов.
//!
//! Перед показом, хранением, экспортом и передачей плагинам события и логи
//! проходят два шага (spec `event-stream`, «Обезличивание»):
//!
//! 1. [`Redactor::redact_json`] — значения полей вне разрешённого списка
//!    заменяются на [`REDACTED`]. Поле с именем секрета ([`is_secret_field`])
//!    закрывается, даже если попало в список.
//! 2. [`redact_text`] — в строках разрешённых полей и в тексте логов
//!    заменяются совпадения с шаблонами секретов: заголовки `Authorization` и
//!    cookie, пары `password=…`, пароли в URL, `Bearer`-токены, JWT, закрытые
//!    ключи PEM и известные форматы токенов.
//!
//! Обезличивание идемпотентно: повторный проход не меняет результат.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::LazyLock;

use regex::{Captures, Regex, Replacer};
use serde_json::Value;

/// Замена скрытого значения.
pub const REDACTED: &str = "[REDACTED]";

/// Поля событий и логов, которые не содержат секретов и персональных данных.
pub const BASE_FIELDS: &[&str] = &[
    "ts",
    "timestamp",
    "time",
    "level",
    "source",
    "target",
    "module",
    "message",
    "msg",
    "requestId",
    "request_id",
    "sessionId",
    "session_id",
    "profileId",
    "commandId",
    "topic",
    "type",
    "kind",
    "code",
    "status",
    "durationMs",
    "seq",
    "id",
];

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("шаблон обезличивания компилируется")
}

/// Закрытый ключ PEM целиком (в том числе обрезанный без `END`).
static PRIVATE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)")
});

/// Пароль в URL: `scheme://user:password@host`.
static URL_PASSWORD: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\b([a-z][a-z0-9+.-]*://[^/\s:@]*:)[^/\s@]+@"));

/// Заголовки авторизации и cookie: значение до конца строки.
static HEADER: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\b((?:proxy-)?authorization|(?:set-)?cookie|x-api-key|x-auth-token)([ \t]*:[ \t]*)[^\r\n]+",
    )
});

/// `password=…`, `"accessToken": "…"`, `client_secret: …`.
static KEY_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r"(?i)\b([a-z0-9_.-]*(?:authorization|cookie|password|passwd|passphrase|secret|token",
        r"|api[-_]?key|access[-_]?key|private[-_]?key|client[-_]?assertion|code[-_]?verifier",
        r"|credential)s?)",
        r#"(["']?[ \t]*[:=][ \t]*)"#,
        r#"("(?:[^"\\]|\\.)*"|'[^']*'|[^\s&,;"'}\]]+)"#,
    ))
});

/// `Bearer <токен>` вне заголовка.
static BEARER: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\b(bearer)([ \t]+)[A-Za-z0-9\-._~+/]{8,}=*"));

/// JWT: `header.payload.signature` в base64url, заголовок начинается с `{"`.
static JWT: LazyLock<Regex> =
    LazyLock::new(|| re(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"));

/// Токены с узнаваемым префиксом: GitHub, GitLab, Slack, ключи доступа AWS.
static KNOWN_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}",
        r"|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b",
    ))
});

fn apply<'a>(text: Cow<'a, str>, regex: &Regex, replacer: impl Replacer) -> Cow<'a, str> {
    let replaced = match regex.replace_all(&text, replacer) {
        Cow::Owned(result) => Some(result),
        Cow::Borrowed(_) => None,
    };
    replaced.map_or(text, Cow::Owned)
}

fn redact_key_value(caps: &Captures<'_>) -> String {
    let value = &caps[3];
    let unquoted = value.trim_start_matches(['"', '\'']);
    if unquoted.starts_with("[REDACTED") || matches!(value, "null" | "true" | "false") {
        return caps[0].to_owned();
    }
    let quote = match value.chars().next() {
        Some(q @ ('"' | '\'')) => q.to_string(),
        _ => String::new(),
    };
    format!("{}{}{quote}{REDACTED}{quote}", &caps[1], &caps[2])
}

/// Заменяет в тексте совпадения с шаблонами секретов на [`REDACTED`].
///
/// Текст без секретов возвращается без копирования.
#[must_use]
pub fn redact_text(text: &str) -> Cow<'_, str> {
    let mut out = Cow::Borrowed(text);
    out = apply(out, &PRIVATE_KEY, REDACTED);
    out = apply(out, &URL_PASSWORD, "${1}[REDACTED]@");
    out = apply(out, &HEADER, "${1}${2}[REDACTED]");
    out = apply(out, &KEY_VALUE, redact_key_value);
    out = apply(out, &BEARER, "${1}${2}[REDACTED]");
    out = apply(out, &JWT, REDACTED);
    apply(out, &KNOWN_TOKEN, REDACTED)
}

/// Корни имён полей, которые означают значение секрета.
const SECRET_STEMS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "passphrase",
    "privatekey",
    "apikey",
    "accesskey",
    "cookie",
    "authorization",
    "credential",
    "pkcs12",
    "bearer",
];

/// Окончания, которые описывают секрет, не раскрывая его (`tokenExpiresAt`).
const METADATA_SUFFIXES: &[&str] = &[
    "present",
    "kind",
    "type",
    "expiresat",
    "expires",
    "status",
    "state",
    "id",
    "ids",
    "count",
    "source",
    "storage",
    "error",
];

/// Имя поля означает значение секрета (`accessToken`, `client_secret`,
/// `Set-Cookie`), а не сведения о нём (`tokenPresent`, `credentialKind`).
#[must_use]
pub fn is_secret_field(name: &str) -> bool {
    let lower: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    SECRET_STEMS.iter().any(|stem| {
        lower.match_indices(stem).any(|(at, _)| {
            let rest = &lower[at + stem.len()..];
            let rest = rest.strip_prefix('s').unwrap_or(rest);
            !METADATA_SUFFIXES.contains(&rest)
        })
    })
}

/// Обезличивание JSON по разрешённому списку полей.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    allowed: HashSet<String>,
}

impl Redactor {
    /// Разрешённый список из `fields`.
    #[must_use]
    pub fn new<I, S>(fields: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            allowed: fields.into_iter().map(Into::into).collect(),
        }
    }

    /// Разрешённый список [`BASE_FIELDS`].
    #[must_use]
    pub fn with_base_fields() -> Self {
        Self::new(BASE_FIELDS.iter().copied())
    }

    /// Добавляет поле в разрешённый список.
    #[must_use]
    pub fn allow(mut self, field: impl Into<String>) -> Self {
        self.allowed.insert(field.into());
        self
    }

    /// Значение поля сохраняется: поле разрешено и не является секретом.
    #[must_use]
    pub fn is_allowed(&self, field: &str) -> bool {
        self.allowed.contains(field) && !is_secret_field(field)
    }

    /// Обезличивает значение на месте.
    ///
    /// Значения неразрешённых полей (кроме `null`) заменяются на [`REDACTED`]
    /// целиком; строки разрешённых полей, элементы массивов и строка верхнего
    /// уровня проходят [`redact_text`].
    pub fn redact_json(&self, value: &mut Value) {
        match value {
            Value::String(text) => {
                let redacted = match redact_text(text) {
                    Cow::Owned(result) => Some(result),
                    Cow::Borrowed(_) => None,
                };
                if let Some(result) = redacted {
                    *text = result;
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.redact_json(item);
                }
            }
            Value::Object(fields) => {
                for (name, field) in fields.iter_mut() {
                    if self.is_allowed(name) {
                        self.redact_json(field);
                    } else if !field.is_null() {
                        *field = Value::String(REDACTED.to_owned());
                    }
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}
