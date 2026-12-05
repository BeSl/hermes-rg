//! Общее состояние mock-шлюза: сбои, темы событий, выполнения команд.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::broadcast;

use crate::commands::Execution;
use crate::now_rfc3339;

/// Темы потока событий.
pub const TOPICS: &[&str] = &["logs", "health", "commands"];

/// Ёмкость канала живых событий на одно соединение.
const LIVE_CAPACITY: usize = 4096;

/// Настройки mock-шлюза.
#[derive(Debug, Clone)]
pub struct Config {
    /// Действующий bearer-токен. Принимаются также токены вида
    /// `<token>-<суффикс>` — их выдаёт mock-IdP при обновлении.
    pub token: String,
    /// Длительность асинхронной команды (`node.restart`).
    pub async_command_duration: Duration,
    /// Сколько последних событий темы доступно для повтора по cursor.
    pub retained_events: usize,
    /// Параметры IdP: если заданы, шлюз сообщает методы `token` и `oidc`.
    pub oidc: Option<crate::idp::OidcParams>,
    /// Вход по клиентскому сертификату: шлюз сообщает только метод `mtls` и
    /// не требует токен (сертификат проверен в рукопожатии, см.
    /// [`crate::tls::TlsMaterial::self_signed_mtls`]).
    pub client_auth: bool,
    /// Диапазон поддерживаемых версий протокола `MAJOR.MINOR` (min, max).
    pub api_versions: (String, String),
    /// Минимальная версия клиента (SemVer).
    pub min_client_version: String,
    /// Функции, которые шлюз сообщает в capabilities.
    pub features: Features,
}

/// Функции шлюза в capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Features {
    /// Отмена команд.
    pub cancel: bool,
    /// Восстановление потока по cursor.
    pub cursor: bool,
    /// Idempotency key.
    pub idempotency: bool,
}

impl Default for Features {
    fn default() -> Self {
        Self {
            cancel: true,
            cursor: true,
            idempotency: true,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            token: "mock-token".to_owned(),
            async_command_duration: Duration::from_secs(2),
            retained_events: 1000,
            oidc: None,
            client_auth: false,
            api_versions: (crate::API_VERSION.to_owned(), crate::API_VERSION.to_owned()),
            min_client_version: crate::MIN_CLIENT_VERSION.to_owned(),
            features: Features::default(),
        }
    }
}

/// Режимы сбоев. Меняются на лету: `PUT /__mock/faults` или [`Gateway::set_faults`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Faults {
    /// Задержка перед ответом на каждый запрос (включая upgrade потока), мс.
    pub delay_ms: u64,
    /// Запросы с токеном получают `401 AUTH_TOKEN_EXPIRED`.
    pub unauthorized: bool,
    /// Запросы получают `429 RATE_LIMITED` с `Retry-After: 1`.
    pub rate_limited: bool,
    /// Запуск команды фиксируется, но ответ обрывается (клиент не узнаёт итог).
    pub drop_responses: bool,
    /// Поток закрывается без close-фрейма после N отправленных событий.
    pub drop_stream_after: Option<u64>,
    /// Любой cursor при подписке считается устаревшим (`gap` с `CURSOR_EXPIRED`).
    pub cursor_expired: bool,
}

/// Уровень события.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Трассировка.
    Trace,
    /// Отладка.
    Debug,
    /// Информация.
    Info,
    /// Предупреждение.
    Warn,
    /// Ошибка.
    Error,
}

/// Содержимое публикуемого события.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventSpec {
    /// Источник события.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Уровень события.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<Level>,
    /// Request ID, с которым связано событие.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Данные события.
    #[serde(default)]
    pub data: Value,
}

/// Событие темы с номером.
#[derive(Debug, Clone, PartialEq)]
pub struct StreamEvent {
    /// Тема.
    pub topic: String,
    /// Монотонный номер в пределах темы (с 1).
    pub sequence: u64,
    /// Время публикации (RFC 3339).
    pub time: String,
    /// Содержимое.
    pub spec: EventSpec,
}

impl StreamEvent {
    /// Сообщение `event` потока (`gateway.asyncapi.yaml`).
    #[must_use]
    pub fn message(&self) -> Value {
        let mut message = json!({
            "type": "event",
            "topic": self.topic,
            "sequence": self.sequence,
            "time": self.time,
            "data": self.spec.data,
        });
        if let Some(source) = &self.spec.source {
            message["source"] = json!(source);
        }
        if let Some(level) = self.spec.level {
            message["level"] = json!(level);
        }
        if let Some(request_id) = &self.spec.request_id {
            message["requestId"] = json!(request_id);
        }
        message
    }
}

/// Позиция темы для подписки с cursor.
#[derive(Debug)]
pub(crate) struct Snapshot {
    /// Текущий номер темы.
    pub current: u64,
    /// Недоступный диапазон номеров (включительно).
    pub gap: Option<(u64, u64)>,
    /// События после cursor, которые ещё хранятся.
    pub replay: Vec<StreamEvent>,
}

/// Запись о выполнении команды.
#[derive(Debug, Clone)]
pub(crate) struct Record {
    pub execution: Execution,
    pub parameters: Value,
    pub asynchronous: bool,
}

/// Итог регистрации выполнения.
#[derive(Debug)]
pub(crate) enum Insert {
    /// Новое выполнение.
    Created(Record),
    /// Тот же ключ и те же параметры: уже существующее выполнение.
    Existing(Record),
    /// Тот же ключ с другой командой или параметрами.
    Conflict,
}

#[derive(Debug, Default)]
struct TopicLog {
    sequence: u64,
    retained: VecDeque<StreamEvent>,
}

#[derive(Debug, Default)]
struct Executions {
    by_id: HashMap<String, Record>,
    by_key: HashMap<String, String>,
}

#[derive(Debug)]
struct Inner {
    config: Config,
    started: Instant,
    faults: Mutex<Faults>,
    topics: Mutex<BTreeMap<String, TopicLog>>,
    executions: Mutex<Executions>,
    live: broadcast::Sender<StreamEvent>,
    /// Токены, срок которых истёк: `401 AUTH_TOKEN_EXPIRED`.
    expired: Mutex<HashSet<String>>,
    /// Сколько раз вызван `POST /v1/auth/logout`.
    logouts: AtomicU64,
}

/// Общее состояние mock-шлюза (дешёвое клонирование).
#[derive(Debug, Clone)]
pub struct Gateway {
    inner: Arc<Inner>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Gateway {
    /// Новое состояние с пустыми темами.
    #[must_use]
    pub fn new(config: Config) -> Self {
        let topics = TOPICS
            .iter()
            .map(|t| ((*t).to_owned(), TopicLog::default()))
            .collect();
        let (live, _) = broadcast::channel(LIVE_CAPACITY);
        Self {
            inner: Arc::new(Inner {
                config,
                started: Instant::now(),
                faults: Mutex::new(Faults::default()),
                topics: Mutex::new(topics),
                executions: Mutex::new(Executions::default()),
                live,
                expired: Mutex::new(HashSet::new()),
                logouts: AtomicU64::new(0),
            }),
        }
    }

    /// Настройки.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.inner.config
    }

    /// Время работы.
    #[must_use]
    pub fn uptime(&self) -> Duration {
        self.inner.started.elapsed()
    }

    /// Текущие режимы сбоев.
    #[must_use]
    pub fn faults(&self) -> Faults {
        lock(&self.inner.faults).clone()
    }

    /// Устанавливает режимы сбоев.
    pub fn set_faults(&self, faults: Faults) {
        *lock(&self.inner.faults) = faults;
    }

    /// Считает токен истёкшим: запросы с ним получают `401 AUTH_TOKEN_EXPIRED`.
    pub fn expire_token(&self, token: &str) {
        lock(&self.inner.expired).insert(token.to_owned());
    }

    /// Истёк ли срок токена ([`Gateway::expire_token`]).
    #[must_use]
    pub fn is_expired(&self, token: &str) -> bool {
        lock(&self.inner.expired).contains(token)
    }

    /// Принимает ли шлюз токен: [`Config::token`] или `<token>-<суффикс>`.
    #[must_use]
    pub fn accepts(&self, token: &str) -> bool {
        let base = &self.inner.config.token;
        token == base
            || token
                .strip_prefix(base.as_str())
                .and_then(|rest| rest.strip_prefix('-'))
                .is_some_and(|suffix| !suffix.is_empty())
    }

    /// Сколько раз вызван выход (`POST /v1/auth/logout`).
    #[must_use]
    pub fn logouts(&self) -> u64 {
        self.inner.logouts.load(Ordering::SeqCst)
    }

    pub(crate) fn record_logout(&self) {
        self.inner.logouts.fetch_add(1, Ordering::SeqCst);
    }

    /// Публикует событие в тему. `None`, если темы нет.
    pub fn publish(&self, topic: &str, spec: EventSpec) -> Option<StreamEvent> {
        let mut topics = lock(&self.inner.topics);
        let log = topics.get_mut(topic)?;
        log.sequence += 1;
        let event = StreamEvent {
            topic: topic.to_owned(),
            sequence: log.sequence,
            time: now_rfc3339(),
            spec,
        };
        log.retained.push_back(event.clone());
        while log.retained.len() > self.inner.config.retained_events {
            log.retained.pop_front();
        }
        // Отправка под блокировкой сохраняет порядок номеров в живом канале.
        let _ = self.inner.live.send(event.clone());
        Some(event)
    }

    /// Текущий номер темы. `None`, если темы нет.
    #[must_use]
    pub fn sequence(&self, topic: &str) -> Option<u64> {
        lock(&self.inner.topics).get(topic).map(|log| log.sequence)
    }

    /// Выполнение по ID.
    #[must_use]
    pub fn execution(&self, id: &str) -> Option<Execution> {
        lock(&self.inner.executions)
            .by_id
            .get(id)
            .map(|r| r.execution.clone())
    }

    /// Выполнение по idempotency key.
    #[must_use]
    pub fn execution_by_key(&self, key: &str) -> Option<Execution> {
        let executions = lock(&self.inner.executions);
        let id = executions.by_key.get(key)?;
        executions.by_id.get(id).map(|r| r.execution.clone())
    }

    pub(crate) fn live(&self) -> broadcast::Receiver<StreamEvent> {
        self.inner.live.subscribe()
    }

    /// Позиция темы для подписки. `force_expired` — режим сбоя `cursorExpired`.
    pub(crate) fn snapshot(
        &self,
        topic: &str,
        cursor: Option<u64>,
        force_expired: bool,
    ) -> Option<Snapshot> {
        let topics = lock(&self.inner.topics);
        let log = topics.get(topic)?;
        let current = log.sequence;
        let Some(cursor) = cursor.filter(|c| *c < current) else {
            return Some(Snapshot {
                current,
                gap: None,
                replay: Vec::new(),
            });
        };
        if force_expired {
            return Some(Snapshot {
                current,
                gap: Some((cursor + 1, current)),
                replay: Vec::new(),
            });
        }
        let oldest = log.retained.front().map_or(current + 1, |e| e.sequence);
        let gap = (cursor + 1 < oldest).then(|| (cursor + 1, oldest - 1));
        let replay = log
            .retained
            .iter()
            .filter(|e| e.sequence > cursor)
            .cloned()
            .collect();
        Some(Snapshot {
            current,
            gap,
            replay,
        })
    }

    pub(crate) fn insert_execution(&self, record: Record) -> Insert {
        let mut executions = lock(&self.inner.executions);
        let key = record.execution.idempotency_key.clone();
        if let Some(existing) = executions
            .by_key
            .get(&key)
            .and_then(|id| executions.by_id.get(id))
        {
            let same = existing.execution.command == record.execution.command
                && existing.parameters == record.parameters;
            return if same {
                Insert::Existing(existing.clone())
            } else {
                Insert::Conflict
            };
        }
        let id = record.execution.execution_id.clone();
        executions.by_key.insert(key, id.clone());
        executions.by_id.insert(id, record.clone());
        Insert::Created(record)
    }

    /// Меняет выполнение под блокировкой; возвращает новое состояние и итог `change`.
    pub(crate) fn update_execution<R>(
        &self,
        id: &str,
        change: impl FnOnce(&mut Execution) -> R,
    ) -> Option<(Execution, R)> {
        let mut executions = lock(&self.inner.executions);
        let record = executions.by_id.get_mut(id)?;
        let outcome = change(&mut record.execution);
        Some((record.execution.clone(), outcome))
    }

    /// Публикует состояние выполнения в тему `commands`.
    pub(crate) fn publish_execution(&self, execution: &Execution) {
        let mut data = json!({
            "executionId": execution.execution_id,
            "command": execution.command,
            "status": execution.status,
        });
        if let Some(progress) = &execution.progress {
            data["progress"] = json!(progress);
        }
        self.publish(
            "commands",
            EventSpec {
                source: Some("mock-gateway".to_owned()),
                level: Some(Level::Info),
                request_id: Some(execution.request_id.clone()),
                data,
            },
        );
    }
}
