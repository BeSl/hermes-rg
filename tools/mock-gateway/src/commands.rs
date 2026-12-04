//! Каталог команд mock-шлюза и их выполнение.

use serde::Serialize;
use serde_json::{Value, json};

use crate::now_rfc3339;
use crate::state::{EventSpec, Gateway, Level};

/// Статус выполнения (`ExecutionStatus` контракта).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecutionStatus {
    /// Принято, ещё не начато.
    Accepted,
    /// Выполняется.
    Running,
    /// Успешно завершено.
    Succeeded,
    /// Завершено с ошибкой.
    Failed,
    /// Отменено.
    Cancelled,
}

impl ExecutionStatus {
    /// Итоговый ли статус.
    #[must_use]
    pub const fn is_final(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }
}

/// Прогресс длительной команды.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Progress {
    /// Процент выполнения.
    pub percent: f64,
    /// Пояснение.
    pub message: String,
}

/// Выполнение команды (`Execution` контракта).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Execution {
    /// ID выполнения.
    pub execution_id: String,
    /// Имя команды.
    pub command: String,
    /// Idempotency key запуска.
    pub idempotency_key: String,
    /// Request ID запуска.
    pub request_id: String,
    /// Статус.
    pub status: ExecutionStatus,
    /// Время создания.
    pub created_at: String,
    /// Время завершения.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    /// Прогресс.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<Progress>,
    /// Результат (для `succeeded`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
}

/// Команда каталога.
#[derive(Debug, Clone)]
pub(crate) struct CommandSpec {
    pub name: &'static str,
    pub asynchronous: bool,
    pub cancellable: bool,
    pub allowed: bool,
    pub descriptor: Value,
}

#[allow(clippy::fn_params_excessive_bools)]
fn spec(
    name: &'static str,
    title: &str,
    risk: &str,
    flags: (bool, bool, bool, bool),
    extra: &Value,
    parameters: &Value,
) -> CommandSpec {
    let (idempotent, cancellable, asynchronous, allowed) = flags;
    let mut descriptor = json!({
        "name": name,
        "title": title,
        "category": name.split('.').next().unwrap_or(name),
        "risk": risk,
        "idempotent": idempotent,
        "cancellable": cancellable,
        "async": asynchronous,
        "allowed": allowed,
        "parameters": parameters,
    });
    if let (Some(target), Some(extra)) = (descriptor.as_object_mut(), extra.as_object()) {
        target.extend(extra.clone());
    }
    CommandSpec {
        name,
        asynchronous,
        cancellable,
        allowed,
        descriptor,
    }
}

/// Каталог команд пользователя mock-шлюза.
pub(crate) fn catalog() -> Vec<CommandSpec> {
    vec![
        spec(
            "system.ping",
            "Проверка связи",
            "read",
            (true, false, false, true),
            &json!({ "description": "Отвечает pong и временем шлюза." }),
            &json!({ "type": "object", "additionalProperties": false, "properties": {} }),
        ),
        spec(
            "queue.purge",
            "Очистить очередь",
            "destructive",
            (false, false, false, true),
            &json!({
                "description": "Удаляет все сообщения очереди без возможности восстановления.",
                "confirmTarget": "queue",
                "requiredPermissions": ["queue.admin"],
            }),
            &json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["queue"],
                "properties": {
                    "queue": { "type": "string", "title": "Очередь", "minLength": 1, "maxLength": 64 }
                }
            }),
        ),
        spec(
            "node.restart",
            "Перезапустить узел",
            "write",
            (false, true, true, true),
            &json!({ "requiredPermissions": ["node.operate"] }),
            &json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["nodeId"],
                "properties": {
                    "nodeId": { "type": "string", "title": "Узел", "pattern": "^node-[0-9]+$" },
                    "graceful": { "type": "boolean", "title": "Мягкий перезапуск", "default": true }
                }
            }),
        ),
        spec(
            "admin.reset",
            "Сбросить конфигурацию шлюза",
            "destructive",
            (false, false, false, false),
            &json!({
                "deniedReason": "Требуется роль gateway.admin.",
                "requiredPermissions": ["gateway.admin"],
            }),
            &json!({ "type": "object", "additionalProperties": false, "properties": {} }),
        ),
    ]
}

/// Команда по имени.
pub(crate) fn find(name: &str) -> Option<CommandSpec> {
    catalog().into_iter().find(|c| c.name == name)
}

/// Ошибки параметров по схеме команды: `(JSON Pointer, сообщение)`.
pub(crate) fn validate_parameters(spec: &CommandSpec, parameters: &Value) -> Vec<(String, String)> {
    let schema = &spec.descriptor["parameters"];
    match jsonschema::validator_for(schema) {
        Ok(validator) => validator
            .iter_errors(parameters)
            .map(|e| (e.instance_path().as_str().to_owned(), e.to_string()))
            .collect(),
        Err(e) => vec![(String::new(), format!("схема команды некорректна: {e}"))],
    }
}

/// Результат синхронной команды.
pub(crate) fn run_sync(name: &str, parameters: &Value) -> Value {
    match name {
        "system.ping" => json!({ "pong": true, "gatewayTime": now_rfc3339() }),
        "queue.purge" => json!({ "queue": parameters["queue"], "purged": 42 }),
        _ => json!({}),
    }
}

/// Запускает асинхронную команду: прогресс 50 %, затем успех (если не отменена).
pub(crate) fn spawn_async(gateway: Gateway, execution: Execution, parameters: Value) {
    let half = gateway.config().async_command_duration / 2;
    tokio::spawn(async move {
        let id = execution.execution_id;
        tokio::time::sleep(half).await;
        let Some((current, true)) = gateway.update_execution(&id, |e| {
            let running = !e.status.is_final();
            if running {
                e.progress = Some(Progress {
                    percent: 50.0,
                    message: "Узел останавливается".to_owned(),
                });
            }
            running
        }) else {
            return;
        };
        gateway.publish_execution(&current);

        tokio::time::sleep(half).await;
        let Some((current, true)) = gateway.update_execution(&id, |e| {
            let running = !e.status.is_final();
            if running {
                e.status = ExecutionStatus::Succeeded;
                e.finished_at = Some(now_rfc3339());
                e.progress = Some(Progress {
                    percent: 100.0,
                    message: "Узел перезапущен".to_owned(),
                });
                e.result = Some(json!({ "nodeId": parameters["nodeId"], "restarted": true }));
            }
            running
        }) else {
            return;
        };
        gateway.publish_execution(&current);
    });
}

/// Событие журнала о выполненной команде.
pub(crate) fn log_execution(gateway: &Gateway, execution: &Execution) {
    gateway.publish(
        "logs",
        EventSpec {
            source: Some("command-runner".to_owned()),
            level: Some(Level::Info),
            request_id: Some(execution.request_id.clone()),
            data: json!({ "message": format!("Команда {} выполнена", execution.command) }),
        },
    );
}
