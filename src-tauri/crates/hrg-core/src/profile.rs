//! Профиль шлюза (spec `gateway-profiles`).
//!
//! Профиль хранит только адрес шлюза, метод входа и описательные поля. Секреты
//! лежат в хранилище ОС под ключом из ID профиля (крейт `hrg-secrets`), поэтому
//! в профиле нет ни значений, ни отдельной ссылки на них.

use std::collections::HashSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use specta::Type;
use url::Url;

use crate::ErrorCode;

/// Максимальная длина имени профиля в символах.
pub const NAME_MAX_CHARS: usize = 100;
/// Максимальная длина URL шлюза в символах.
pub const URL_MAX_CHARS: usize = 2048;
/// Максимальное число тегов профиля.
pub const TAGS_MAX: usize = 20;
/// Максимальная длина тега в символах.
pub const TAG_MAX_CHARS: usize = 32;
/// Максимальная длина заметки в символах.
pub const NOTE_MAX_CHARS: usize = 2000;

/// Ошибка поля URL с недопустимой схемой (spec `gateway-profiles`).
pub const URL_SCHEME_MESSAGE: &str = "Разрешены только https:// и wss://";
/// Ошибка поля имени при совпадении с другим профилем.
pub const DUPLICATE_NAME_MESSAGE: &str = "Профиль с таким именем уже существует";

/// Метод входа на шлюз (`AuthMethod` в `contracts/gateway.openapi.yaml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    /// Bearer-токен (PAT).
    Token,
    /// OAuth 2.0 / OIDC Authorization Code + PKCE через системный браузер.
    Oidc,
    /// Клиентский сертификат (mTLS).
    Mtls,
}

impl AuthMethod {
    /// Все методы.
    pub const ALL: &'static [Self] = &[Self::Token, Self::Oidc, Self::Mtls];

    /// Имя метода в контракте шлюза и в базе.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Token => "token",
            Self::Oidc => "oidc",
            Self::Mtls => "mtls",
        }
    }

    /// Метод по имени из контракта.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|m| m.as_str() == name)
    }
}

/// Поля формы профиля, как их ввёл оператор.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ProfileDraft {
    /// Отображаемое имя.
    pub name: String,
    /// URL шлюза.
    pub url: String,
    /// Метод входа.
    pub auth_method: AuthMethod,
    /// Теги.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Заметка.
    #[serde(default)]
    pub note: Option<String>,
    /// «Подключаться при запуске» (spec `gateway-session`); по умолчанию выключено.
    #[serde(default)]
    pub connect_on_launch: bool,
}

/// Сохранённый профиль шлюза.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    /// Неизменяемый идентификатор (UUID).
    pub id: String,
    /// Отображаемое имя.
    pub name: String,
    /// URL шлюза (`https://` или `wss://`).
    pub url: String,
    /// Метод входа.
    pub auth_method: AuthMethod,
    /// Теги.
    pub tags: Vec<String>,
    /// Заметка.
    pub note: Option<String>,
    /// «Подключаться при запуске».
    pub connect_on_launch: bool,
    /// «Требуется вход»: профиль импортирован без учётных данных
    /// (spec `gateway-profiles`, «Импорт профилей Hermes»). Снимается после
    /// успешного входа (группа задач 5).
    pub login_required: bool,
    /// Время создания (RFC 3339, UTC).
    pub created_at: String,
    /// Время последнего изменения (RFC 3339, UTC).
    pub updated_at: String,
}

/// Результат изменения профиля.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ProfileUpdate {
    /// Профиль после изменения.
    pub profile: Profile,
    /// Изменились URL или метод входа: активную сессию нужно отключить.
    pub connection_changed: bool,
}

/// Поле формы профиля.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum ProfileField {
    /// Имя.
    Name,
    /// URL.
    Url,
    /// Метод входа.
    AuthMethod,
    /// Теги.
    Tags,
    /// Заметка.
    Note,
}

/// Ошибка поля, которую форма показывает рядом с полем.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct FieldError {
    /// Поле.
    pub field: ProfileField,
    /// Текст для оператора.
    pub message: String,
}

impl FieldError {
    fn new(field: ProfileField, message: impl Into<String>) -> Self {
        Self {
            field,
            message: message.into(),
        }
    }
}

/// Отказ операции с профилем.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ProfileError {
    /// Код ошибки (design.md D14).
    pub code: ErrorCode,
    /// Пояснение.
    pub message: String,
    /// Ошибки полей формы; пусто, если ошибка не относится к полям.
    pub fields: Vec<FieldError>,
}

impl ProfileError {
    /// Поля формы не прошли проверку.
    #[must_use]
    pub fn invalid(fields: Vec<FieldError>) -> Self {
        Self {
            code: ErrorCode::ValidationFailed,
            message: "Проверьте поля профиля".to_owned(),
            fields,
        }
    }

    /// Имя совпадает с именем другого профиля без учёта регистра.
    #[must_use]
    pub fn duplicate_name() -> Self {
        Self {
            code: ErrorCode::ValidationFailed,
            message: DUPLICATE_NAME_MESSAGE.to_owned(),
            fields: vec![FieldError::new(ProfileField::Name, DUPLICATE_NAME_MESSAGE)],
        }
    }

    /// Ошибка с произвольным кодом (например, `SECRET_STORE_UNAVAILABLE`).
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            fields: Vec::new(),
        }
    }

    /// Профиль не найден.
    #[must_use]
    pub fn not_found(id: &str) -> Self {
        Self {
            code: ErrorCode::NotFound,
            message: format!("профиль {id} не найден"),
            fields: Vec::new(),
        }
    }

    /// Ошибка локального хранилища.
    #[must_use]
    pub fn storage(message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::StorageFailed,
            message: message.into(),
            fields: Vec::new(),
        }
    }
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for ProfileError {}

/// Проверенные и нормализованные поля профиля.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidProfile {
    /// Имя без лишних пробелов.
    pub name: String,
    /// Ключ уникальности имени: [`name_key`].
    pub name_key: String,
    /// Нормализованный URL.
    pub url: String,
    /// Метод входа.
    pub auth_method: AuthMethod,
    /// Теги без пустых и повторов.
    pub tags: Vec<String>,
    /// Заметка без пробелов по краям; `None`, если пустая.
    pub note: Option<String>,
    /// «Подключаться при запуске».
    pub connect_on_launch: bool,
}

impl ProfileDraft {
    /// Проверяет и нормализует поля формы.
    ///
    /// # Errors
    ///
    /// [`ProfileError::invalid`] со всеми ошибками полей сразу.
    pub fn validate(&self) -> Result<ValidProfile, ProfileError> {
        let mut errors = Vec::new();
        let name = check(&mut errors, ProfileField::Name, normalize_name(&self.name));
        let url = check(&mut errors, ProfileField::Url, normalize_url(&self.url));
        let tags = check(&mut errors, ProfileField::Tags, normalize_tags(&self.tags));
        let note = check(
            &mut errors,
            ProfileField::Note,
            normalize_note(self.note.as_deref()),
        );
        match (name, url, tags, note) {
            (Some(name), Some(url), Some(tags), Some(note)) => Ok(ValidProfile {
                name_key: name_key(&name),
                name,
                url,
                auth_method: self.auth_method,
                tags,
                note,
                connect_on_launch: self.connect_on_launch,
            }),
            _ => Err(ProfileError::invalid(errors)),
        }
    }
}

fn check<T>(
    errors: &mut Vec<FieldError>,
    field: ProfileField,
    result: Result<T, String>,
) -> Option<T> {
    result
        .map_err(|message| errors.push(FieldError::new(field, message)))
        .ok()
}

/// Ключ уникальности имени: пробелы схлопнуты, регистр Unicode не учитывается
/// («Prod EU» = «prod  eu», «Прод» = «ПРОД»).
#[must_use]
pub fn name_key(name: &str) -> String {
    collapse_whitespace(name).to_lowercase()
}

fn collapse_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn has_control(text: &str) -> bool {
    text.chars().any(|c| c.is_control() && !c.is_whitespace())
}

fn normalize_name(raw: &str) -> Result<String, String> {
    if has_control(raw) {
        return Err("Имя не должно содержать управляющие символы".to_owned());
    }
    let name = collapse_whitespace(raw);
    if name.is_empty() {
        return Err("Укажите имя профиля".to_owned());
    }
    if name.chars().count() > NAME_MAX_CHARS {
        return Err(format!("Имя не длиннее {NAME_MAX_CHARS} символов"));
    }
    Ok(name)
}

fn normalize_url(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("Укажите URL шлюза".to_owned());
    }
    if raw.chars().count() > URL_MAX_CHARS {
        return Err(format!("URL не длиннее {URL_MAX_CHARS} символов"));
    }
    let url = match Url::parse(raw) {
        Ok(url) => url,
        Err(url::ParseError::RelativeUrlWithoutBase) => return Err(URL_SCHEME_MESSAGE.to_owned()),
        Err(_) => return Err("Некорректный URL, пример: https://gw.example.com".to_owned()),
    };
    if !matches!(url.scheme(), "https" | "wss") {
        return Err(URL_SCHEME_MESSAGE.to_owned());
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("В URL нет имени хоста".to_owned());
    }
    // Учётные данные в URL оказались бы в базе профилей открытым текстом.
    if !url.username().is_empty() || url.password().is_some() {
        return Err("URL не должен содержать имя пользователя или пароль".to_owned());
    }
    if url.fragment().is_some() {
        return Err("URL не должен содержать фрагмент (#…)".to_owned());
    }
    let bare_root = url.path() == "/" && url.query().is_none();
    let mut normalized = String::from(url);
    if bare_root {
        normalized.pop();
    }
    Ok(normalized)
}

fn normalize_tags(raw: &[String]) -> Result<Vec<String>, String> {
    let mut tags = Vec::new();
    let mut seen = HashSet::new();
    for tag in raw {
        if has_control(tag) {
            return Err("Тег не должен содержать управляющие символы".to_owned());
        }
        let tag = collapse_whitespace(tag);
        if tag.is_empty() {
            continue;
        }
        if tag.chars().count() > TAG_MAX_CHARS {
            return Err(format!("Тег не длиннее {TAG_MAX_CHARS} символов"));
        }
        if seen.insert(tag.to_lowercase()) {
            tags.push(tag);
        }
    }
    if tags.len() > TAGS_MAX {
        return Err(format!("Не больше {TAGS_MAX} тегов"));
    }
    Ok(tags)
}

fn normalize_note(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(note) = raw.map(str::trim).filter(|n| !n.is_empty()) else {
        return Ok(None);
    };
    if has_control(note) {
        return Err("Заметка не должна содержать управляющие символы".to_owned());
    }
    if note.chars().count() > NOTE_MAX_CHARS {
        return Err(format!("Заметка не длиннее {NOTE_MAX_CHARS} символов"));
    }
    Ok(Some(note.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft(name: &str, url: &str) -> ProfileDraft {
        ProfileDraft {
            name: name.to_owned(),
            url: url.to_owned(),
            auth_method: AuthMethod::Token,
            tags: Vec::new(),
            note: None,
            connect_on_launch: false,
        }
    }

    fn url_result(url: &str) -> Result<String, String> {
        normalize_url(url)
    }

    #[test]
    fn spec_example_is_valid() {
        let valid = draft("Prod EU", "https://gw-eu.example.com")
            .validate()
            .expect("профиль из сценария spec");
        assert_eq!(valid.name, "Prod EU");
        assert_eq!(valid.name_key, "prod eu");
        assert_eq!(valid.url, "https://gw-eu.example.com");
        assert_eq!(valid.auth_method, AuthMethod::Token);
    }

    #[test]
    fn url_rules() {
        let ok = [
            ("https://gw-eu.example.com", "https://gw-eu.example.com"),
            ("  https://GW.Example.com/  ", "https://gw.example.com"),
            ("https://gw.example.com:443", "https://gw.example.com"),
            (
                "https://gw.example.com:8443/api/",
                "https://gw.example.com:8443/api/",
            ),
            ("wss://gw.example.com/ws?v=1", "wss://gw.example.com/ws?v=1"),
            ("https://10.0.0.5:9443", "https://10.0.0.5:9443"),
        ];
        for (input, expected) in ok {
            assert_eq!(url_result(input).as_deref(), Ok(expected), "{input}");
        }
        let scheme = [
            "http://gw.example.com",
            "ws://gw.example.com",
            "ftp://gw.example.com",
            "gw.example.com",
        ];
        for input in scheme {
            assert_eq!(
                url_result(input),
                Err(URL_SCHEME_MESSAGE.to_owned()),
                "{input}"
            );
        }
        for input in [
            "",
            "https://",
            "https://admin:pass@gw.example.com",
            "https://admin@gw.example.com",
            "https://gw.example.com/#x",
            "https://gw example.com",
        ] {
            let result = url_result(input);
            assert!(result.is_err(), "{input}: {result:?}");
            assert_ne!(result, Err(URL_SCHEME_MESSAGE.to_owned()), "{input}");
        }
    }

    #[test]
    fn name_key_ignores_case_and_spacing() {
        assert_eq!(name_key("Prod EU"), name_key("  prod   eu "));
        assert_eq!(name_key("Прод ЕС"), name_key("прод ес"));
        assert_ne!(name_key("Prod EU"), name_key("Prod EU 2"));
    }

    #[test]
    fn name_rules() {
        assert_eq!(normalize_name("  Prod \t EU "), Ok("Prod EU".to_owned()));
        assert!(normalize_name("   ").is_err());
        assert!(normalize_name("bad\u{0}name").is_err());
        assert!(normalize_name(&"я".repeat(NAME_MAX_CHARS)).is_ok());
        assert!(normalize_name(&"я".repeat(NAME_MAX_CHARS + 1)).is_err());
    }

    #[test]
    fn tags_are_trimmed_and_deduplicated() {
        let tags = ["prod", " Prod ", "", "eu  west", "PROD"].map(str::to_owned);
        assert_eq!(
            normalize_tags(&tags),
            Ok(vec!["prod".to_owned(), "eu west".to_owned()])
        );
        let many: Vec<String> = (0..=TAGS_MAX).map(|i| format!("t{i}")).collect();
        assert!(normalize_tags(&many).is_err());
        assert!(normalize_tags(&["x".repeat(TAG_MAX_CHARS + 1)]).is_err());
    }

    #[test]
    fn note_is_optional() {
        assert_eq!(normalize_note(None), Ok(None));
        assert_eq!(normalize_note(Some("  \n ")), Ok(None));
        assert_eq!(
            normalize_note(Some(" дежурный: Иванов\nтел. 123 ")),
            Ok(Some("дежурный: Иванов\nтел. 123".to_owned()))
        );
        assert!(normalize_note(Some(&"x".repeat(NOTE_MAX_CHARS + 1))).is_err());
    }

    #[test]
    fn all_field_errors_are_reported_at_once() {
        let mut bad = draft(" ", "http://gw.example.com");
        bad.tags = vec!["x".repeat(TAG_MAX_CHARS + 1)];
        let error = bad.validate().expect_err("форма с ошибками");
        assert_eq!(error.code, ErrorCode::ValidationFailed);
        let fields: Vec<ProfileField> = error.fields.iter().map(|f| f.field).collect();
        assert_eq!(
            fields,
            [ProfileField::Name, ProfileField::Url, ProfileField::Tags]
        );
        assert_eq!(error.fields[1].message, URL_SCHEME_MESSAGE);
    }

    #[test]
    fn wire_format_is_camel_case() {
        assert_eq!(AuthMethod::parse("mtls"), Some(AuthMethod::Mtls));
        assert_eq!(AuthMethod::parse("basic"), None);
        let json = serde_json::to_value(ProfileError::duplicate_name()).expect("serialize");
        assert_eq!(json["code"], "VALIDATION_FAILED");
        assert_eq!(json["fields"][0]["field"], "name");
        let draft: ProfileDraft = serde_json::from_value(serde_json::json!({
            "name": "Prod EU",
            "url": "https://gw-eu.example.com",
            "authMethod": "oidc",
        }))
        .expect("deserialize");
        assert_eq!(draft.auth_method, AuthMethod::Oidc);
        assert!(draft.tags.is_empty());
        assert!(
            !draft.connect_on_launch,
            "«Подключаться при запуске» выключено по умолчанию"
        );
    }
}
