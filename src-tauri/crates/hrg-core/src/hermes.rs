//! Импорт профилей Hermes Desktop (spec `gateway-profiles`, «Импорт профилей Hermes»).
//!
//! Модуль получает только текст файла конфигурации Hermes. Путь к файлу сюда не
//! попадает, поэтому исходный файл измениться не может. Секреты не переносятся:
//! поля с токенами не читаются, а импортированные профили помечаются
//! «Требуется вход».
//!
//! Поддерживаемые форматы (образцы — `tests/fixtures/hermes/`):
//! - реестр подключений (`connections.json`, `gateway-connections.json`):
//!   `{ "version", "primary", "connections": [{ "id", "kind", "label", "url", "authMode" }] }`;
//! - старый файл одного подключения (`connection.json`):
//!   `{ "mode": "remote", "remote": { "url", "authMode" } }`.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use specta::Type;
use url::Url;

use crate::ErrorCode;
use crate::profile::{
    AuthMethod, NAME_MAX_CHARS, Profile, ProfileDraft, ProfileError, ProfileField, ValidProfile,
    name_key,
};

/// Максимальный размер файла конфигурации Hermes.
pub const MAX_FILE_BYTES: usize = 1024 * 1024;
/// Суффикс имени профиля при конфликте имён.
pub const CONFLICT_SUFFIX: &str = " (Hermes)";
/// Тег импортированных профилей.
pub const IMPORT_TAG: &str = "hermes";
/// Имя профиля, если в файле нет ни подписи, ни хоста.
const FALLBACK_NAME: &str = "Hermes";
/// Длина значений из файла, которые попадают в тексты отчёта.
const QUOTE_MAX_CHARS: usize = 32;

/// Формат файла Hermes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum HermesFormat {
    /// Реестр подключений (`connections.json`, `gateway-connections.json`).
    Registry,
    /// Старый файл одного подключения (`connection.json`).
    Legacy,
}

/// Что произойдёт с записью файла при импорте.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum ImportStatus {
    /// Профиль будет создан под исходным именем.
    Create,
    /// Имя занято: профиль будет создан с суффиксом « (Hermes)».
    Conflict,
    /// Запись не импортируется; причина — в `reason`.
    Skip,
}

/// Строка dry-run отчёта.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ImportItem {
    /// Имя подключения в Hermes (подпись или хост).
    pub source_name: String,
    /// URL шлюза после нормализации или как в файле, если он некорректен.
    pub url: Option<String>,
    /// Метод входа.
    pub auth_method: Option<AuthMethod>,
    /// Итог.
    pub status: ImportStatus,
    /// Имя создаваемого профиля (для `create` и `conflict`).
    pub target_name: Option<String>,
    /// Причина пропуска или предупреждение.
    pub reason: Option<String>,
}

/// Dry-run отчёт импорта.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    /// Распознанный формат файла.
    pub format: HermesFormat,
    /// Записи файла в исходном порядке.
    pub items: Vec<ImportItem>,
    /// Число профилей, которые будут созданы под исходным именем.
    pub create: u32,
    /// Число пропущенных записей.
    pub skip: u32,
    /// Число конфликтов имён.
    pub conflict: u32,
}

/// Итог импорта.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    /// Отчёт на момент импорта.
    pub report: ImportReport,
    /// Созданные профили.
    pub profiles: Vec<Profile>,
}

/// Отчёт и профили к созданию в порядке строк отчёта.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportPlan {
    /// Dry-run отчёт.
    pub report: ImportReport,
    /// Профили для `create` и `conflict`.
    pub profiles: Vec<ValidProfile>,
}

#[derive(Debug, PartialEq, Eq)]
enum Kind {
    Local,
    Remote,
    Unknown(String),
    Malformed,
}

#[derive(Debug)]
struct Entry {
    label: Option<String>,
    kind: Kind,
    url: Option<String>,
    auth: Option<String>,
}

fn invalid_file(message: impl Into<String>) -> ProfileError {
    ProfileError::new(ErrorCode::ValidationFailed, message)
}

fn text(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Значение из файла для текста отчёта: без управляющих символов и не длиннее
/// [`QUOTE_MAX_CHARS`].
fn quote(raw: &str) -> String {
    let clean: String = raw.chars().filter(|c| !c.is_control()).collect();
    if clean.chars().count() > QUOTE_MAX_CHARS {
        let cut: String = clean.chars().take(QUOTE_MAX_CHARS).collect();
        format!("{cut}…")
    } else {
        clean
    }
}

fn parse(content: &str) -> Result<(HermesFormat, Vec<Entry>), ProfileError> {
    if content.len() > MAX_FILE_BYTES {
        return Err(invalid_file(format!(
            "Файл больше {} КиБ: это не конфигурация подключений Hermes",
            MAX_FILE_BYTES / 1024
        )));
    }
    let root: Value = serde_json::from_str(content.trim_start_matches('\u{feff}'))
        .map_err(|_| invalid_file("Файл не является JSON-файлом конфигурации Hermes"))?;
    let Some(root) = root.as_object() else {
        return Err(unrecognized());
    };
    if let Some(connections) = root.get("connections") {
        let list = connections.as_array().ok_or_else(unrecognized)?;
        let entries = list.iter().map(registry_entry).collect();
        return Ok((HermesFormat::Registry, entries));
    }
    if root.contains_key("remote") || root.contains_key("mode") {
        return Ok((HermesFormat::Legacy, vec![legacy_entry(root)]));
    }
    Err(unrecognized())
}

fn unrecognized() -> ProfileError {
    invalid_file(
        "Формат файла не распознан: ожидается connections.json, \
         gateway-connections.json или connection.json из Hermes Desktop",
    )
}

fn registry_entry(value: &Value) -> Entry {
    let Some(obj) = value.as_object() else {
        return Entry {
            label: None,
            kind: Kind::Malformed,
            url: None,
            auth: None,
        };
    };
    let url = text(obj, "url");
    let kind = match text(obj, "kind").as_deref() {
        Some("remote") => Kind::Remote,
        Some("local") => Kind::Local,
        Some(other) => Kind::Unknown(other.to_owned()),
        None if url.is_some() => Kind::Remote,
        None => Kind::Local,
    };
    Entry {
        label: text(obj, "label").or_else(|| text(obj, "name")),
        kind,
        url,
        auth: text(obj, "authMode"),
    }
}

fn legacy_entry(root: &Map<String, Value>) -> Entry {
    let remote = root.get("remote").and_then(Value::as_object);
    let kind = match text(root, "mode").as_deref() {
        Some("local") => Kind::Local,
        Some("remote") | None => Kind::Remote,
        Some(other) => Kind::Unknown(other.to_owned()),
    };
    Entry {
        label: remote.and_then(|r| text(r, "label")),
        kind,
        url: remote.and_then(|r| text(r, "url")),
        auth: remote.and_then(|r| text(r, "authMode")),
    }
}

/// Метод входа по `authMode` Hermes и предупреждение, если метод выбран по умолчанию.
fn auth_method(raw: Option<&str>) -> Result<(AuthMethod, Option<String>), String> {
    let Some(raw) = raw else {
        return Ok((
            AuthMethod::Token,
            Some("Метод входа в файле не указан, выбран «Токен»".to_owned()),
        ));
    };
    match raw.to_ascii_lowercase().as_str() {
        "oauth" | "oidc" | "sso" => Ok((AuthMethod::Oidc, None)),
        "token" | "pat" | "bearer" => Ok((AuthMethod::Token, None)),
        "mtls" | "certificate" | "cert" | "client-certificate" => Ok((AuthMethod::Mtls, None)),
        _ => Err(format!("Неизвестный метод входа «{}»", quote(raw))),
    }
}

/// Имя профиля из подписи Hermes: без управляющих символов, пробелы схлопнуты,
/// не длиннее [`NAME_MAX_CHARS`]. Без подписи — хост из URL.
fn source_name(entry: &Entry) -> String {
    let label = entry.label.as_deref().map(|label| {
        let clean: String = label
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let clean = clean.split_whitespace().collect::<Vec<_>>().join(" ");
        clean.chars().take(NAME_MAX_CHARS).collect::<String>()
    });
    label
        .filter(|l| !l.is_empty())
        .or_else(|| {
            entry
                .url
                .as_deref()
                .and_then(|u| Url::parse(u).ok())
                .and_then(|u| u.host_str().map(str::to_owned))
                .map(|host| host.chars().take(NAME_MAX_CHARS).collect())
        })
        .unwrap_or_else(|| FALLBACK_NAME.to_owned())
}

/// `name` с суффиксом « (Hermes)», « (Hermes 2)»…; основа укорачивается, чтобы
/// имя уложилось в [`NAME_MAX_CHARS`].
fn with_suffix(name: &str, attempt: u32) -> String {
    let suffix = if attempt <= 1 {
        CONFLICT_SUFFIX.to_owned()
    } else {
        format!(" (Hermes {attempt})")
    };
    let room = NAME_MAX_CHARS.saturating_sub(suffix.chars().count());
    let base: String = name.chars().take(room).collect();
    format!("{}{suffix}", base.trim_end())
}

fn count(items: &[ImportItem], status: ImportStatus) -> u32 {
    let n = items.iter().filter(|i| i.status == status).count();
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn skip(name: String, url: Option<String>, auth: Option<AuthMethod>, reason: String) -> ImportItem {
    ImportItem {
        source_name: name,
        url,
        auth_method: auth,
        status: ImportStatus::Skip,
        target_name: None,
        reason: Some(reason),
    }
}

/// Dry-run импорта: разбирает файл Hermes и сопоставляет его записи с
/// существующими профилями. Ничего не сохраняет.
///
/// Правила:
/// - локальный режим Hermes, записи без URL, с недопустимым URL или неизвестным
///   методом входа пропускаются с причиной;
/// - запись с тем же URL и методом входа, что у существующего профиля или у
///   записи выше в файле, пропускается: повторный импорт не создаёт дублей;
/// - если имя занято (без учёта регистра), профиль создаётся с суффиксом
///   « (Hermes)», а при повторном конфликте — « (Hermes 2)» и далее.
///
/// # Errors
///
/// `VALIDATION_FAILED`, если файл не JSON, слишком большой или формат не распознан.
pub fn plan(content: &str, existing: &[Profile]) -> Result<ImportPlan, ProfileError> {
    let (format, entries) = parse(content)?;
    let mut taken: HashSet<String> = existing.iter().map(|p| name_key(&p.name)).collect();
    let mut known: HashSet<(String, AuthMethod)> = existing
        .iter()
        .map(|p| (p.url.clone(), p.auth_method))
        .collect();
    let mut items = Vec::with_capacity(entries.len());
    let mut profiles = Vec::new();

    for entry in entries {
        let name = source_name(&entry);
        let raw_url = entry.url.clone();
        match &entry.kind {
            Kind::Remote => {}
            Kind::Local => {
                items.push(skip(
                    name,
                    raw_url,
                    None,
                    "Локальный режим Hermes не переносится".to_owned(),
                ));
                continue;
            }
            Kind::Unknown(kind) => {
                items.push(skip(
                    name,
                    raw_url,
                    None,
                    format!("Неизвестный тип подключения «{}»", quote(kind)),
                ));
                continue;
            }
            Kind::Malformed => {
                items.push(skip(
                    name,
                    None,
                    None,
                    "Запись подключения повреждена".to_owned(),
                ));
                continue;
            }
        }
        let Some(url) = raw_url else {
            items.push(skip(name, None, None, "В записи нет URL шлюза".to_owned()));
            continue;
        };
        let (auth, warning) = match auth_method(entry.auth.as_deref()) {
            Ok(found) => found,
            Err(reason) => {
                items.push(skip(name, Some(url), None, reason));
                continue;
            }
        };
        let draft = ProfileDraft {
            name: name.clone(),
            url: url.clone(),
            auth_method: auth,
            tags: vec![IMPORT_TAG.to_owned()],
            note: None,
            connect_on_launch: false,
        };
        let mut valid = match draft.validate() {
            Ok(valid) => valid,
            Err(error) => {
                let reason = error
                    .fields
                    .iter()
                    .find(|f| f.field == ProfileField::Url)
                    .or_else(|| error.fields.first())
                    .map_or(error.message, |f| f.message.clone());
                items.push(skip(name, Some(url), Some(auth), reason));
                continue;
            }
        };
        if !known.insert((valid.url.clone(), auth)) {
            items.push(skip(
                name,
                Some(valid.url),
                Some(auth),
                "Шлюз с этим URL и методом входа уже есть".to_owned(),
            ));
            continue;
        }
        let mut status = ImportStatus::Create;
        let mut target = valid.name.clone();
        let mut attempt = 0;
        while taken.contains(&name_key(&target)) {
            status = ImportStatus::Conflict;
            attempt += 1;
            target = with_suffix(&valid.name, attempt);
        }
        taken.insert(name_key(&target));
        valid.name_key = name_key(&target);
        valid.name.clone_from(&target);
        items.push(ImportItem {
            source_name: name,
            url: Some(valid.url.clone()),
            auth_method: Some(auth),
            status,
            target_name: Some(target),
            reason: warning,
        });
        profiles.push(valid);
    }

    let report = ImportReport {
        format,
        create: count(&items, ImportStatus::Create),
        skip: count(&items, ImportStatus::Skip),
        conflict: count(&items, ImportStatus::Conflict),
        items,
    };
    Ok(ImportPlan { report, profiles })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn existing(name: &str, url: &str, auth: AuthMethod) -> Profile {
        Profile {
            id: format!("id-{name}"),
            name: name.to_owned(),
            url: url.to_owned(),
            auth_method: auth,
            tags: Vec::new(),
            note: None,
            connect_on_launch: false,
            login_required: false,
            created_at: "2026-12-01T10:00:00Z".to_owned(),
            updated_at: "2026-12-01T10:00:00Z".to_owned(),
        }
    }

    fn statuses(plan: &ImportPlan) -> Vec<(ImportStatus, Option<&str>)> {
        plan.report
            .items
            .iter()
            .map(|i| (i.status, i.target_name.as_deref()))
            .collect()
    }

    #[test]
    fn registry_skips_local_and_maps_oauth_to_oidc() {
        let file = r#"{
            "version": 2, "primary": "gw", "launchMode": "primary", "lastUsed": "gw",
            "connections": [
                { "id": "local", "kind": "local", "label": "Этот ПК" },
                { "id": "gw", "kind": "remote", "label": "Prod EU",
                  "url": "https://gw-eu.example.com/", "authMode": "oauth" }
            ]
        }"#;
        let plan = plan(file, &[]).expect("файл разобран");
        assert_eq!(plan.report.format, HermesFormat::Registry);
        assert_eq!(
            statuses(&plan),
            [
                (ImportStatus::Skip, None),
                (ImportStatus::Create, Some("Prod EU"))
            ]
        );
        assert_eq!(
            (plan.report.create, plan.report.skip, plan.report.conflict),
            (1, 1, 0)
        );
        let profile = &plan.profiles[0];
        assert_eq!(profile.url, "https://gw-eu.example.com");
        assert_eq!(profile.auth_method, AuthMethod::Oidc);
        assert_eq!(profile.tags, [IMPORT_TAG]);
        assert!(!profile.connect_on_launch);
    }

    #[test]
    fn name_conflict_gets_hermes_suffix() {
        let file = r#"{ "connections": [
            { "kind": "remote", "label": "Prod EU", "url": "https://other.example.com", "authMode": "oauth" },
            { "kind": "remote", "label": "prod eu", "url": "https://third.example.com", "authMode": "oauth" }
        ] }"#;
        let have = [existing(
            "Prod EU",
            "https://gw-eu.example.com",
            AuthMethod::Token,
        )];
        let plan = plan(file, &have).expect("файл разобран");
        assert_eq!(
            statuses(&plan),
            [
                (ImportStatus::Conflict, Some("Prod EU (Hermes)")),
                (ImportStatus::Conflict, Some("prod eu (Hermes 2)")),
            ]
        );
        assert_eq!(plan.report.conflict, 2);
        assert_eq!(plan.profiles[0].name_key, "prod eu (hermes)");
    }

    #[test]
    fn same_gateway_is_not_imported_twice() {
        let file = r#"{ "connections": [
            { "kind": "remote", "label": "Prod EU", "url": "https://gw-eu.example.com", "authMode": "oauth" },
            { "kind": "remote", "label": "Копия", "url": "https://GW-EU.example.com/", "authMode": "oauth" }
        ] }"#;
        let have = [existing(
            "Prod EU",
            "https://gw-eu.example.com",
            AuthMethod::Oidc,
        )];
        let plan = plan(file, &have).expect("файл разобран");
        assert_eq!(plan.report.skip, 2);
        assert!(plan.profiles.is_empty());

        let fresh = super::plan(file, &[]).expect("файл разобран");
        assert_eq!(
            statuses(&fresh),
            [
                (ImportStatus::Create, Some("Prod EU")),
                (ImportStatus::Skip, None)
            ]
        );
    }

    #[test]
    fn invalid_entries_are_skipped_with_reason() {
        let file = r#"{ "connections": [
            { "kind": "remote", "label": "Plain", "url": "http://gw.example.com", "authMode": "oauth" },
            { "kind": "remote", "label": "Basic", "url": "https://b.example.com", "authMode": "basic" },
            { "kind": "remote", "label": "Без URL" },
            { "kind": "tunnel", "label": "Туннель", "url": "https://t.example.com" },
            42
        ] }"#;
        let plan = plan(file, &[]).expect("файл разобран");
        let reasons: Vec<&str> = plan
            .report
            .items
            .iter()
            .map(|i| i.reason.as_deref().unwrap_or_default())
            .collect();
        assert_eq!(
            reasons,
            [
                crate::profile::URL_SCHEME_MESSAGE,
                "Неизвестный метод входа «basic»",
                "В записи нет URL шлюза",
                "Неизвестный тип подключения «tunnel»",
                "Запись подключения повреждена",
            ]
        );
        assert_eq!(plan.report.skip, 5);
    }

    #[test]
    fn missing_auth_mode_defaults_to_token_with_warning() {
        let file = r#"{ "connections": [ { "label": "GW", "url": "wss://gw.example.com/ws" } ] }"#;
        let plan = plan(file, &[]).expect("файл разобран");
        let item = &plan.report.items[0];
        assert_eq!(item.status, ImportStatus::Create);
        assert_eq!(item.auth_method, Some(AuthMethod::Token));
        assert!(item.reason.as_deref().is_some_and(|r| r.contains("Токен")));
    }

    #[test]
    fn legacy_file_uses_host_as_name() {
        let file = "\u{feff}{ \"mode\": \"remote\", \"remote\": { \"url\": \"https://10.0.0.5:9443\", \"authMode\": \"oauth\" }, \"profiles\": {} }";
        let plan = plan(file, &[]).expect("файл разобран");
        assert_eq!(plan.report.format, HermesFormat::Legacy);
        assert_eq!(statuses(&plan), [(ImportStatus::Create, Some("10.0.0.5"))]);

        let local = super::plan(r#"{ "mode": "local" }"#, &[]).expect("файл разобран");
        assert_eq!(local.report.skip, 1);
    }

    #[test]
    fn long_names_fit_with_suffix() {
        let long = "Ш".repeat(NAME_MAX_CHARS + 20);
        let file = format!(
            r#"{{ "connections": [ {{ "label": "{long}", "url": "https://a.example.com", "authMode": "oauth" }} ] }}"#
        );
        let have = [existing(
            &"Ш".repeat(NAME_MAX_CHARS),
            "https://x.example.com",
            AuthMethod::Oidc,
        )];
        let plan = plan(&file, &have).expect("файл разобран");
        let target = plan.report.items[0].target_name.clone().expect("имя");
        assert!(target.ends_with(CONFLICT_SUFFIX));
        assert_eq!(target.chars().count(), NAME_MAX_CHARS);
    }

    #[test]
    fn unrecognized_files_are_rejected() {
        for file in [
            "",
            "not json",
            "[]",
            r#"{ "theme": "dark" }"#,
            r#"{ "connections": {} }"#,
        ] {
            let error = plan(file, &[]).expect_err(file);
            assert_eq!(error.code, ErrorCode::ValidationFailed, "{file}");
        }
        let huge = format!(
            r#"{{ "connections": [], "pad": "{}" }}"#,
            "x".repeat(MAX_FILE_BYTES)
        );
        assert!(plan(&huge, &[]).is_err());
    }

    #[test]
    fn secrets_in_file_are_ignored() {
        let file = r#"{ "connections": [ { "label": "GW", "url": "https://gw.example.com",
            "authMode": "token", "token": "hrg_pat_SECRET", "password": "p@ss" } ] }"#;
        let plan = plan(file, &[]).expect("файл разобран");
        let json = serde_json::to_string(&plan.report).expect("serialize");
        assert!(!json.contains("SECRET") && !json.contains("p@ss"));
        assert_eq!(plan.profiles[0].note, None);
    }
}
