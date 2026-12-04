//! Ни одна Tauri-команда не возвращает значение секрета (spec `credential-storage`,
//! «Секреты недоступны интерфейсу»; задача 3.3).
//!
//! Тест экспортирует TS-привязки всех команд и проверяет поля всех типов и
//! возвращаемые типы команд. Ответы ядра могут сообщать только факт наличия
//! секрета, его тип и срок действия: поля вида `tokenPresent`, `secretKind`,
//! `credentialExpiresAt` допустимы, `token`, `accessToken`, `password` — нет.
//!
//! Компилятор дополнительно не даёт вернуть `secrecy::SecretString`: тип не
//! реализует ни `Serialize`, ни `specta::Type`.

use std::fs;
use std::path::PathBuf;

/// Корни имён, которые означают значение секрета.
const SECRET_STEMS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passphrase",
    "privatekey",
    "apikey",
    "cookie",
    "authorization",
    "credential",
    "pkcs12",
    "bearer",
];

/// Окончания, которые описывают секрет, не раскрывая его.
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

/// Имя похоже на поле со значением секрета.
fn is_secret_name(name: &str) -> bool {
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

/// Нарушения в тексте TS-привязок: поля типов и возвращаемые типы команд.
fn violations(bindings: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut current_type: Option<String> = None;
    for line in bindings.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("export type ") {
            current_type = rest.split([' ', '=', '<']).next().map(str::to_owned);
            if let Some(name) = &current_type
                && is_secret_name(name)
            {
                found.push(format!("тип {name}"));
            }
            continue;
        }
        if trimmed.starts_with("/*") || trimmed.starts_with('*') || trimmed.starts_with("//") {
            continue;
        }
        if let Some(at) = trimmed.find("__TAURI_INVOKE<") {
            let ret = &trimmed[at + "__TAURI_INVOKE<".len()..];
            let ret = ret.split('>').next().unwrap_or_default();
            if is_secret_name(ret) {
                found.push(format!("команда возвращает {ret}: {trimmed}"));
            }
            continue;
        }
        if let (Some(ty), Some((field, _))) = (&current_type, trimmed.split_once(':')) {
            let field = field.trim_end_matches('?').trim_matches('"');
            if !field.is_empty()
                && field.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && is_secret_name(field)
            {
                found.push(format!("{ty}.{field}"));
            }
        }
    }
    found
}

#[test]
fn commands_do_not_return_secret_values() {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("hrg-no-secrets-{}.ts", std::process::id()));
    hermes_rg_lib::export_bindings(&path).expect("экспорт привязок");
    let bindings = fs::read_to_string(&path).expect("чтение привязок");
    let _ = fs::remove_file(&path);

    assert!(
        bindings.contains("__TAURI_INVOKE<"),
        "в привязках есть команды"
    );
    let found = violations(&bindings);
    assert!(
        found.is_empty(),
        "ответы команд содержат поля со значениями секретов: {found:?}"
    );
}

#[test]
fn checker_detects_secret_fields() {
    let bad = "\
export type Session = {
\tprofileId: string,
\taccessToken: string,
\trefresh_token?: string | null,
\tclientCertPassword: string,
};
export type Status = {
\ttokenPresent: boolean,
\tcredentialKind: string,
\tsecretExpiresAt: string | null,
\ttokens_count: number,
};
\tgetToken: (options?: InvokeOptions) => __TAURI_INVOKE<SecretToken>(\"get_token\", undefined, options),
\tstatus: (options?: InvokeOptions) => __TAURI_INVOKE<Status>(\"status\", undefined, options),
";
    assert_eq!(
        violations(bad),
        vec![
            "Session.accessToken".to_owned(),
            "Session.refresh_token".to_owned(),
            "Session.clientCertPassword".to_owned(),
            "команда возвращает SecretToken: getToken: (options?: InvokeOptions) => __TAURI_INVOKE<SecretToken>(\"get_token\", undefined, options),".to_owned(),
        ]
    );
}

#[test]
fn secret_names_are_classified() {
    for name in [
        "token",
        "accessToken",
        "PASSWORD",
        "apiKey",
        "cookies",
        "pkcs12",
    ] {
        assert!(is_secret_name(name), "{name}");
    }
    for name in [
        "tokenPresent",
        "credentialKind",
        "secretExpiresAt",
        "pluginId",
        "message",
        "maxSessions",
    ] {
        assert!(!is_secret_name(name), "{name}");
    }
}
