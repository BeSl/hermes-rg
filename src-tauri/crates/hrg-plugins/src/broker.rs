//! Брокер вызовов плагинов (design.md D8, ADR 0001).
//!
//! Хост пересылает сообщение из `MessagePort` плагина в Rust вместе с ID,
//! который он знает по самому порту. ID из тела сообщения не используется:
//! - поле `pluginId` (в любом написании) — попытка подмены: вызов отклоняется
//!   с кодом `PLUGIN_ID_SPOOFED` и попадает в аудит;
//! - любые другие поля, кроме `method` и `params`, — `PLUGIN_MESSAGE_INVALID`.
//!
//! Прототип: лимит частоты, постоянный аудит и подтверждения изменяющих
//! команд — задача 8.5.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use specta::Type;

use crate::id::PluginId;
use crate::registry::{Capability, Registry};

/// Максимальный размер тела сообщения плагина в байтах.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;

/// Сколько последних событий аудита хранит прототип в памяти.
pub const AUDIT_CAPACITY: usize = 1000;

/// Код отказа брокера (подмножество `ErrorCode` из design.md D14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BrokerErrorCode {
    /// Плагин не установлен или отключён.
    PluginNotFound,
    /// Сообщение не соответствует протоколу.
    PluginMessageInvalid,
    /// В сообщении указан ID плагина: попытка подмены.
    PluginIdSpoofed,
    /// Метод не существует.
    PluginMethodUnknown,
    /// У плагина нет нужного разрешения.
    CapabilityDenied,
}

/// Отказ брокера.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct BrokerError {
    /// Код отказа.
    pub code: BrokerErrorCode,
    /// Пояснение для журнала (не для показа пользователю).
    pub message: String,
}

impl BrokerError {
    fn new(code: BrokerErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Итог вызова для аудита.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    /// Вызов выполнен.
    Allowed,
    /// Вызов отклонён.
    Denied(BrokerErrorCode),
}

/// Событие аудита брокера.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    /// ID плагина по каналу (как передал хост).
    pub channel_plugin_id: String,
    /// Метод, если сообщение удалось разобрать.
    pub method: Option<String>,
    /// ID, который плагин указал в сообщении (при попытке подмены).
    pub claimed_plugin_id: Option<String>,
    /// Итог.
    pub outcome: AuditOutcome,
}

/// Тело сообщения плагина. Лишние поля запрещены.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginMessage {
    method: String,
    #[serde(default)]
    params: Value,
}

/// Метод Plugin API: имя и нужное разрешение.
struct Method {
    name: &'static str,
    capability: Option<Capability>,
}

/// Методы прототипа.
const METHODS: &[Method] = &[
    Method {
        name: "host.ping",
        capability: None,
    },
    Method {
        name: "gateway.status",
        capability: Some(Capability::GatewayRead),
    },
];

/// Брокер вызовов плагинов.
#[derive(Debug)]
pub struct Broker {
    registry: Registry,
    audit: Mutex<VecDeque<AuditEvent>>,
}

impl Broker {
    /// Брокер над реестром.
    #[must_use]
    pub fn new(registry: Registry) -> Self {
        Self {
            registry,
            audit: Mutex::new(VecDeque::new()),
        }
    }

    /// Реестр брокера.
    #[must_use]
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Снимок журнала аудита (от старых событий к новым).
    #[must_use]
    pub fn audit(&self) -> Vec<AuditEvent> {
        self.audit
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }

    /// Выполняет вызов плагина `channel_plugin_id` с телом `message` (JSON-текст).
    ///
    /// `channel_plugin_id` — ID, который хост сопоставил порту плагина.
    /// Каждый вызов, успешный или нет, записывается в аудит.
    ///
    /// # Errors
    /// [`BrokerError`] с кодом отказа.
    pub fn call(&self, channel_plugin_id: &str, message: &str) -> Result<Value, BrokerError> {
        let mut event = AuditEvent {
            channel_plugin_id: channel_plugin_id.to_owned(),
            method: None,
            claimed_plugin_id: None,
            outcome: AuditOutcome::Allowed,
        };
        let result = self.dispatch(channel_plugin_id, message, &mut event);
        if let Err(e) = &result {
            event.outcome = AuditOutcome::Denied(e.code);
        }
        self.record(event);
        result
    }

    fn dispatch(
        &self,
        channel_plugin_id: &str,
        message: &str,
        event: &mut AuditEvent,
    ) -> Result<Value, BrokerError> {
        let id = PluginId::parse(channel_plugin_id).map_err(|_| {
            BrokerError::new(BrokerErrorCode::PluginNotFound, "неверный ID плагина")
        })?;
        let entry = self
            .registry
            .get(&id)
            .filter(|e| e.enabled)
            .ok_or_else(|| BrokerError::new(BrokerErrorCode::PluginNotFound, "плагин не найден"))?;

        if message.len() > MAX_MESSAGE_BYTES {
            return Err(BrokerError::new(
                BrokerErrorCode::PluginMessageInvalid,
                "сообщение слишком большое",
            ));
        }
        let raw: Value = serde_json::from_str(message).map_err(|e| {
            BrokerError::new(
                BrokerErrorCode::PluginMessageInvalid,
                format!("сообщение: {e}"),
            )
        })?;
        event.method = raw.get("method").and_then(Value::as_str).map(str::to_owned);

        if let Some(claimed) = claimed_plugin_id(&raw) {
            event.claimed_plugin_id = Some(claimed);
            return Err(BrokerError::new(
                BrokerErrorCode::PluginIdSpoofed,
                "ID плагина определяется по каналу; поле pluginId запрещено",
            ));
        }

        let msg: PluginMessage = serde_json::from_value(raw).map_err(|e| {
            BrokerError::new(
                BrokerErrorCode::PluginMessageInvalid,
                format!("сообщение: {e}"),
            )
        })?;
        let method = METHODS
            .iter()
            .find(|m| m.name == msg.method)
            .ok_or_else(|| {
                BrokerError::new(BrokerErrorCode::PluginMethodUnknown, "неизвестный метод")
            })?;
        if let Some(cap) = method.capability
            && !entry.capabilities.contains(&cap)
        {
            return Err(BrokerError::new(
                BrokerErrorCode::CapabilityDenied,
                format!("нет разрешения {}", cap.as_str()),
            ));
        }

        Ok(match method.name {
            "host.ping" => serde_json::json!({ "pluginId": id.as_str(), "params": msg.params }),
            // Заглушка до задач раздела 5: реального состояния шлюза ещё нет.
            _ => serde_json::json!({ "state": "disconnected" }),
        })
    }

    fn record(&self, event: AuditEvent) {
        let mut audit = self.audit.lock().unwrap_or_else(PoisonError::into_inner);
        if audit.len() == AUDIT_CAPACITY {
            audit.pop_front();
        }
        audit.push_back(event);
    }
}

/// ID плагина, указанный в сообщении: ключ вида `pluginId`/`plugin_id`/`plugin-id`
/// в любом регистре на верхнем уровне объекта.
fn claimed_plugin_id(raw: &Value) -> Option<String> {
    let object = raw.as_object()?;
    object.iter().find_map(|(key, value)| {
        let normalized: String = key
            .chars()
            .filter(|c| !matches!(c, '_' | '-'))
            .flat_map(char::to_lowercase)
            .collect();
        (normalized == "pluginid").then(|| match value {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn broker() -> Broker {
        Broker::new(Registry::prototype())
    }

    #[test]
    fn identity_comes_from_channel_not_message() {
        let r = broker()
            .call("probe", r#"{"method":"host.ping","params":{"x":1}}"#)
            .expect("ping");
        assert_eq!(r["pluginId"], "probe");
        assert_eq!(r["params"]["x"], 1);
    }

    #[test]
    fn spoofed_plugin_id_is_rejected_and_audited() {
        // probe пытается выдать себя за sample-audit, у которого есть gateway.read.
        for msg in [
            r#"{"method":"gateway.status","pluginId":"sample-audit"}"#,
            r#"{"pluginId":"sample-audit","method":"host.ping"}"#,
            r#"{"method":"host.ping","plugin_id":"sample-audit"}"#,
            r#"{"method":"host.ping","PluginID":"sample-audit"}"#,
            r#"{"method":"host.ping","plugin-id":"sample-audit"}"#,
        ] {
            let b = broker();
            let e = b.call("probe", msg).expect_err(msg);
            assert_eq!(e.code, BrokerErrorCode::PluginIdSpoofed, "{msg}");
            let audit = b.audit();
            assert_eq!(audit.len(), 1);
            assert_eq!(audit[0].channel_plugin_id, "probe");
            assert_eq!(audit[0].claimed_plugin_id.as_deref(), Some("sample-audit"));
            assert_eq!(
                audit[0].outcome,
                AuditOutcome::Denied(BrokerErrorCode::PluginIdSpoofed)
            );
        }
    }

    #[test]
    fn nested_identity_fields_are_not_trusted() {
        // Вложенный pluginId и __proto__ — неизвестные поля, а не идентификация.
        for msg in [
            r#"{"method":"gateway.status","__proto__":{"pluginId":"sample-audit"}}"#,
            r#"{"method":"gateway.status","caller":{"pluginId":"sample-audit"}}"#,
        ] {
            let e = broker().call("probe", msg).expect_err(msg);
            assert_eq!(e.code, BrokerErrorCode::PluginMessageInvalid, "{msg}");
        }
        // В params pluginId — просто данные: метод выполняется от имени канала.
        let r = broker()
            .call(
                "probe",
                r#"{"method":"host.ping","params":{"pluginId":"sample-audit"}}"#,
            )
            .expect("ping");
        assert_eq!(r["pluginId"], "probe");
    }

    #[test]
    fn capability_is_checked_against_channel_identity() {
        let b = broker();
        let e = b
            .call("probe", r#"{"method":"gateway.status"}"#)
            .expect_err("probe без gateway.read");
        assert_eq!(e.code, BrokerErrorCode::CapabilityDenied);
        assert!(
            b.call("sample-audit", r#"{"method":"gateway.status"}"#)
                .is_ok()
        );

        let audit = b.audit();
        assert_eq!(audit.len(), 2);
        assert_eq!(
            audit[0].outcome,
            AuditOutcome::Denied(BrokerErrorCode::CapabilityDenied)
        );
        assert_eq!(audit[0].method.as_deref(), Some("gateway.status"));
        assert_eq!(audit[1].outcome, AuditOutcome::Allowed);
    }

    #[test]
    fn unknown_or_malformed_plugin_ids_are_rejected() {
        for id in ["", "missing", "Probe", "../probe", "probe\0"] {
            let e = broker()
                .call(id, r#"{"method":"host.ping"}"#)
                .expect_err(id);
            assert_eq!(e.code, BrokerErrorCode::PluginNotFound, "{id:?}");
        }
    }

    #[test]
    fn malformed_messages_are_rejected() {
        let big = format!(
            r#"{{"method":"host.ping","params":"{}"}}"#,
            "x".repeat(MAX_MESSAGE_BYTES)
        );
        for msg in [
            "",
            "null",
            "[]",
            "{}",
            r#"{"method":1}"#,
            "not json",
            big.as_str(),
        ] {
            let e = broker().call("probe", msg).expect_err(msg);
            assert_eq!(e.code, BrokerErrorCode::PluginMessageInvalid);
        }
        let e = broker()
            .call("probe", r#"{"method":"fs.read"}"#)
            .expect_err("неизвестный метод");
        assert_eq!(e.code, BrokerErrorCode::PluginMethodUnknown);
    }

    #[test]
    fn audit_is_bounded() {
        let b = broker();
        for _ in 0..(AUDIT_CAPACITY + 5) {
            let _ = b.call("probe", r#"{"method":"host.ping"}"#);
        }
        assert_eq!(b.audit().len(), AUDIT_CAPACITY);
    }
}
