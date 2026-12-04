//! Табличные тесты обезличивания (задача 3.4; spec `event-stream`,
//! `diagnostics-export`, `plugin-capabilities`).

use hrg_redact::{REDACTED, Redactor, is_secret_field, redact_text};
use serde_json::json;

/// (описание, вход, ожидаемый результат)
const TEXT_CASES: &[(&str, &str, &str)] = &[
    (
        "Authorization: Bearer (сценарий spec event-stream)",
        "Authorization: Bearer eyJhbGci...",
        "Authorization: [REDACTED]",
    ),
    (
        "Authorization: Basic без пробела",
        "authorization:Basic dXNlcjpwYXNz",
        "authorization:[REDACTED]",
    ),
    (
        "Proxy-Authorization в середине строки",
        "upstream rejected, Proxy-Authorization: Negotiate YIIGhgYJKoZI",
        "upstream rejected, Proxy-Authorization: [REDACTED]",
    ),
    (
        "Cookie в HTTP-запросе: следующая строка сохраняется",
        "GET /x HTTP/1.1\r\nCookie: sid=abc; theme=dark\r\nHost: gw",
        "GET /x HTTP/1.1\r\nCookie: [REDACTED]\r\nHost: gw",
    ),
    (
        "Set-Cookie",
        "Set-Cookie: sid=abc123; HttpOnly; Secure",
        "Set-Cookie: [REDACTED]",
    ),
    (
        "X-Api-Key",
        "X-Api-Key: 9f8e7d6c5b4a",
        "X-Api-Key: [REDACTED]",
    ),
    (
        "заголовок в JSON-логе",
        r#"{"authorization":"Bearer abc.def","level":"info"}"#,
        r#"{"authorization":"[REDACTED]","level":"info"}"#,
    ),
    (
        "cookie в JSON-логе",
        r#"{"cookie": "sid=1; x=2", "path": "/"}"#,
        r#"{"cookie": "[REDACTED]", "path": "/"}"#,
    ),
    (
        "JWT в тексте",
        "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl here",
        "token [REDACTED] here",
    ),
    (
        "JWT в access_token",
        r#"{"access_token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"}"#,
        r#"{"access_token":"[REDACTED]"}"#,
    ),
    (
        "Bearer вне заголовка",
        "retry with Bearer abcdefgh12345678",
        "retry with Bearer [REDACTED]",
    ),
    (
        "пароль в URL",
        "connect https://admin:s3cr%40t@gw.example.com:8443/api",
        "connect https://admin:[REDACTED]@gw.example.com:8443/api",
    ),
    (
        "пароль в URL и в параметре запроса",
        "postgres://svc:pa55@db/x?sslmode=require&password=hunter2",
        "postgres://svc:[REDACTED]@db/x?sslmode=require&password=[REDACTED]",
    ),
    (
        "пароль в кавычках",
        r#"login password = "hunter 2" ok"#,
        r#"login password = "[REDACTED]" ok"#,
    ),
    (
        "пароль в YAML",
        "db:\n  password: hunter2\n  host: db",
        "db:\n  password: [REDACTED]\n  host: db",
    ),
    (
        "параметры OAuth: grant_type сохраняется",
        "client_secret=abc123&grant_type=refresh_token&refresh_token=r-1",
        "client_secret=[REDACTED]&grant_type=refresh_token&refresh_token=[REDACTED]",
    ),
    (
        "закрытый ключ PEM",
        "before -----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY----- after",
        "before [REDACTED] after",
    ),
    (
        "обрезанный закрытый ключ PEM",
        "key: -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg",
        "key: [REDACTED]",
    ),
    (
        "токен GitHub",
        "push with ghp_0123456789abcdefghijABCDEFGHIJ0123 ok",
        "push with [REDACTED] ok",
    ),
    (
        "ключ доступа AWS",
        "aws AKIAIOSFODNN7EXAMPLE used",
        "aws [REDACTED] used",
    ),
    (
        "метаданные секретов сохраняются",
        "tokenPresent: true, tokens_count=3, token: null",
        "tokenPresent: true, tokens_count=3, token: null",
    ),
    (
        "URL без пароля сохраняется",
        "connect https://gw.example.com:8443/api?u=a@b",
        "connect https://gw.example.com:8443/api?u=a@b",
    ),
    (
        "обычный текст сохраняется",
        "user=alice level=info basic setup done",
        "user=alice level=info basic setup done",
    ),
];

#[test]
fn text_patterns_are_redacted() {
    let mut failures = Vec::new();
    for (name, input, expected) in TEXT_CASES {
        let actual = redact_text(input);
        if actual != *expected {
            failures.push(format!(
                "{name}\n  вход:     {input:?}\n  ожидание: {expected:?}\n  факт:     {actual:?}"
            ));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn redaction_is_idempotent() {
    for (name, input, _) in TEXT_CASES {
        let once = redact_text(input).into_owned();
        let twice = redact_text(&once).into_owned();
        assert_eq!(once, twice, "{name}");
    }
}

#[test]
fn clean_text_is_not_copied() {
    assert!(matches!(
        redact_text("session connected in 120 ms"),
        std::borrow::Cow::Borrowed(_)
    ));
}

#[test]
fn json_fields_outside_allowlist_are_redacted() {
    let redactor = Redactor::new([
        "level",
        "message",
        "requestId",
        "data",
        "items",
        "accessToken",
    ]);
    let mut event = json!({
        "level": "info",
        "message": "Authorization: Bearer abcdefgh123",
        "requestId": "r-1",
        "user": "alice",
        "note": null,
        "data": {
            "durationMs": 5,
            "accessToken": "t-1",
            "items": [{ "message": "password=x" }, "Cookie: a=b"],
        },
    });

    redactor.redact_json(&mut event);

    assert_eq!(
        event,
        json!({
            "level": "info",
            "message": "Authorization: [REDACTED]",
            "requestId": "r-1",
            "user": REDACTED,
            "note": null,
            "data": {
                "durationMs": REDACTED,
                // Имя секрета закрывается, даже если поле в списке.
                "accessToken": REDACTED,
                "items": [{ "message": "password=[REDACTED]" }, "Cookie: [REDACTED]"],
            },
        })
    );
}

#[test]
fn plugin_reading_logs_gets_redacted_headers() {
    // spec plugin-capabilities, «Чтение логов плагином».
    let redactor = Redactor::with_base_fields();
    let mut log = json!({
        "ts": "2026-12-04T17:00:00Z",
        "level": "debug",
        "message": "request headers",
        "headers": { "Authorization": "Bearer abcdefgh123" },
    });
    redactor.redact_json(&mut log);
    assert_eq!(log["headers"], json!(REDACTED));
    assert_eq!(log["message"], json!("request headers"));

    let allowed = redactor.allow("headers");
    let mut log = json!({ "headers": { "Authorization": "Bearer abcdefgh123", "Accept": "*/*" } });
    allowed.redact_json(&mut log);
    assert_eq!(log["headers"]["Authorization"], json!(REDACTED));
    assert_eq!(log["headers"]["Accept"], json!(REDACTED));
}

#[test]
fn secret_field_names_are_classified() {
    for name in [
        "token",
        "accessToken",
        "refresh_token",
        "PASSWORD",
        "client_secret",
        "apiKey",
        "Set-Cookie",
        "Authorization",
        "privateKey",
        "pkcs12",
    ] {
        assert!(is_secret_field(name), "{name}");
    }
    for name in [
        "tokenPresent",
        "credentialKind",
        "secretExpiresAt",
        "tokens_count",
        "pluginId",
        "message",
        "level",
    ] {
        assert!(!is_secret_field(name), "{name}");
    }
}
