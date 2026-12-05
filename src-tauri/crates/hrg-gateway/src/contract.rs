//! Исходящие сообщения адаптера против схем контрактов.

use std::sync::LazyLock;

use jsonschema::Registry;
use serde_json::{Value, json};

use crate::rest::handshake_request;
use crate::stream::{ping_message, subscribe_message, unsubscribe_message};
use crate::types::TopicCursor;

const OPENAPI: &str = "https://contracts.hermes.invalid/gateway.openapi.yaml";
const ASYNCAPI: &str = "https://contracts.hermes.invalid/gateway.asyncapi.yaml";

fn load(name: &str) -> Value {
    let path = format!("{}/../../../contracts/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).expect("контракт читается");
    serde_norway::from_str(&text).expect("контракт — корректный YAML")
}

static REGISTRY: LazyLock<Registry<'static>> = LazyLock::new(|| {
    Registry::new()
        .add(OPENAPI, load("gateway.openapi.yaml"))
        .expect("OpenAPI добавлен")
        .add(ASYNCAPI, load("gateway.asyncapi.yaml"))
        .expect("AsyncAPI добавлен")
        .prepare()
        .expect("реестр схем собран")
});

fn assert_matches(document: &str, pointer: &str, value: &Value) {
    let validator = jsonschema::options()
        .with_registry(&REGISTRY)
        .should_validate_formats(true)
        .build(&json!({ "$ref": format!("{document}#{pointer}") }))
        .expect("схема контракта компилируется");
    let errors: Vec<String> = validator
        .iter_errors(value)
        .map(|e| format!("{}: {e}", e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{pointer}: {errors:#?}\n{value:#}");
}

fn assert_message(name: &str, value: &Value) {
    assert_matches(
        ASYNCAPI,
        &format!("/components/messages/{name}/payload"),
        value,
    );
}

const ID: &str = "7c0e8a52-8f0a-4b8e-9d0e-3f4c2b1a0d11";

#[test]
fn handshake_request_matches_openapi() {
    assert_matches(
        OPENAPI,
        "/components/schemas/HandshakeRequest",
        &handshake_request("0.1.0"),
    );
}

#[test]
fn subscribe_with_and_without_cursor_matches_asyncapi() {
    let topics = [
        TopicCursor::after("logs", 1042),
        TopicCursor::live("health"),
    ];
    let message = subscribe_message(ID, &topics);
    assert_message("Subscribe", &message);
    assert!(message["topics"][1].get("cursor").is_none());
}

#[test]
fn unsubscribe_and_ping_match_asyncapi() {
    assert_message(
        "Unsubscribe",
        &unsubscribe_message(ID, &["logs".to_owned()]),
    );
    assert_message("Ping", &ping_message(ID));
}
