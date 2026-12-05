//! Лента событий с mock-шлюзом (spec `event-stream`): подписка на темы,
//! восстановление по cursor без потерь и дублей, маркер разрыва при
//! `CURSOR_EXPIRED`, пачки для UI.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use hrg_core::session::SessionState;
use hrg_gateway::{Credentials, GatewayConfig, RestGateway};
use hrg_session::{Backoff, FEED_BATCH_MAX, FeedEntry, FeedItem, SessionHandle, SessionOptions};
use mock_gateway::{Config, EventSpec, Faults, RunningGateway};
use secrecy::SecretString;
use serde_json::json;
use url::Url;

const TIMEOUT: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_millis(10);
/// Время, за которое остановленная задача подключения закрывает поток.
const SETTLE: Duration = Duration::from_millis(200);

async fn mock() -> RunningGateway {
    mock_gateway::spawn(SocketAddr::from(([127, 0, 0, 1], 0)), Config::default())
        .await
        .expect("mock-шлюз")
}

fn session(mock: &RunningGateway) -> SessionHandle {
    let mut config = GatewayConfig::new(Url::parse(&mock.base_url()).expect("URL"), "0.1.0");
    config.connect_timeout = Duration::from_secs(3);
    config.request_timeout = Duration::from_secs(5);
    let adapter = Arc::new(RestGateway::new(config).expect("адаптер"));
    SessionHandle::spawn_with(
        "prod",
        adapter,
        Some(Credentials::Token(SecretString::from("mock-token"))),
        SessionOptions {
            backoff: Backoff {
                initial: Duration::from_millis(20),
                max: Duration::from_millis(100),
                jitter: 0.0,
            },
            jitter: || 0.0,
        },
    )
}

/// Записи, полученные пачками.
#[derive(Clone, Default)]
struct Received(Arc<Mutex<Vec<FeedEntry>>>);

impl Received {
    fn attach(session: &SessionHandle) -> Self {
        let received = Self::default();
        let sink = received.clone();
        session.attach_feed(Box::new(move |batch| {
            assert!(batch.entries.len() <= FEED_BATCH_MAX, "пачка больше лимита");
            sink.entries().extend(batch.entries.iter().cloned());
            true
        }));
        received
    }

    fn entries(&self) -> std::sync::MutexGuard<'_, Vec<FeedEntry>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Лента в виде строк: номер события или `gap from-to`.
    fn lines(&self) -> Vec<String> {
        self.entries()
            .iter()
            .map(|entry| match &entry.item {
                FeedItem::Event(event) => format!("{} {}", event.topic, event.sequence),
                FeedItem::Gap(gap) => format!(
                    "{} gap {}-{}",
                    gap.topic, gap.from_sequence, gap.to_sequence
                ),
            })
            .collect()
    }

    async fn wait_for(&self, line: &str) {
        let found = tokio::time::timeout(TIMEOUT, async {
            loop {
                if self.lines().iter().any(|l| l == line) {
                    return;
                }
                tokio::time::sleep(POLL).await;
            }
        })
        .await;
        assert!(found.is_ok(), "нет записи «{line}»: {:?}", self.lines());
    }
}

async fn wait_state(session: &SessionHandle, state: SessionState) {
    let reached = tokio::time::timeout(TIMEOUT, async {
        loop {
            if session.snapshot().await.expect("снимок").state == state {
                return;
            }
            tokio::time::sleep(POLL).await;
        }
    })
    .await;
    assert!(reached.is_ok(), "сессия не перешла в {state:?}");
}

/// Ждёт подписку на тему: у неё появилась позиция.
async fn wait_subscribed(session: &SessionHandle, topic: &str) -> u64 {
    tokio::time::timeout(TIMEOUT, async {
        loop {
            if let Some(cursor) = session.feed_cursor(topic) {
                return cursor;
            }
            tokio::time::sleep(POLL).await;
        }
    })
    .await
    .expect("подписка подтверждена")
}

fn publish(mock: &RunningGateway, topic: &str, count: u64) {
    for _ in 0..count {
        mock.gateway()
            .publish(
                topic,
                EventSpec {
                    data: json!({ "message": "событие" }),
                    ..EventSpec::default()
                },
            )
            .expect("тема есть");
    }
}

fn expected(topic: &str, sequences: std::ops::RangeInclusive<u64>) -> Vec<String> {
    sequences.map(|s| format!("{topic} {s}")).collect()
}

#[tokio::test]
async fn subscribes_to_selected_catalog_topics_after_connect() {
    let mock = mock().await;
    let session = session(&mock);
    let received = Received::attach(&session);
    // `alerts` нет в каталоге mock-шлюза — подписки на неё не будет.
    session.set_topics(["logs", "alerts"]);
    session.connect().await.expect("подключить");
    wait_state(&session, SessionState::Connected).await;
    wait_subscribed(&session, "logs").await;
    assert_eq!(session.available_topics(), ["logs", "health", "commands"]);
    assert_eq!(session.feed_cursor("alerts"), None);

    // Выбор темы в установленной сессии — подписка сразу.
    session.set_topics(["logs", "health"]);
    wait_subscribed(&session, "health").await;
    publish(&mock, "logs", 2);
    publish(&mock, "health", 1);
    received.wait_for("logs 2").await;
    received.wait_for("health 1").await;

    // Снятая с выбора тема больше не приходит, её позиция забыта.
    session.set_topics(["health"]);
    tokio::time::sleep(SETTLE).await;
    publish(&mock, "logs", 1);
    publish(&mock, "health", 1);
    received.wait_for("health 2").await;
    assert!(!received.lines().contains(&"logs 3".to_owned()));
    assert_eq!(session.feed_cursor("logs"), None);
}

#[tokio::test]
async fn reconnect_resumes_after_last_sequence() {
    let mock = mock().await;
    publish(&mock, "logs", 1040);
    let session = session(&mock);
    let received = Received::attach(&session);
    session.set_topics(["logs"]);
    session.connect().await.expect("подключить");
    assert_eq!(wait_subscribed(&session, "logs").await, 1040);
    publish(&mock, "logs", 2);
    received.wait_for("logs 1042").await;

    session.disconnect().await.expect("отключить");
    tokio::time::sleep(SETTLE).await;
    publish(&mock, "logs", 3);
    session.connect().await.expect("подключить снова");
    received.wait_for("logs 1045").await;

    assert_eq!(received.lines(), expected("logs", 1041..=1045));
    let stats = session.feed_stats();
    assert_eq!(stats.received, 5);
    assert_eq!(stats.gaps, 0);
}

#[tokio::test]
async fn stream_drops_lose_and_duplicate_nothing() {
    let mock = mock().await;
    let session = session(&mock);
    let received = Received::attach(&session);
    session.set_topics(["logs", "health"]);
    session.connect().await.expect("подключить");
    wait_subscribed(&session, "logs").await;
    wait_subscribed(&session, "health").await;

    // Поток обрывается без close-фрейма каждые 7 событий.
    mock.gateway().set_faults(Faults {
        drop_stream_after: Some(7),
        ..Faults::default()
    });
    for _ in 0..30 {
        publish(&mock, "logs", 4);
        publish(&mock, "health", 1);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    received.wait_for("logs 120").await;
    received.wait_for("health 30").await;

    let lines = received.lines();
    let logs: Vec<String> = lines
        .iter()
        .filter(|l| l.starts_with("logs"))
        .cloned()
        .collect();
    let health: Vec<String> = lines
        .iter()
        .filter(|l| l.starts_with("health"))
        .cloned()
        .collect();
    assert_eq!(logs, expected("logs", 1..=120));
    assert_eq!(health, expected("health", 1..=30));
    let ids: Vec<u64> = received.entries().iter().map(|e| e.id).collect();
    assert_eq!(
        ids,
        (1..=150).collect::<Vec<_>>(),
        "записи пачек по порядку"
    );
    let stats = session.feed_stats();
    assert_eq!(stats.gaps, 0);
    assert_eq!(stats.received, 150);
}

#[tokio::test]
async fn expired_cursor_shows_gap_and_continues_live() {
    let mock = mock().await;
    let session = session(&mock);
    let received = Received::attach(&session);
    session.set_topics(["logs"]);
    session.connect().await.expect("подключить");
    wait_subscribed(&session, "logs").await;
    publish(&mock, "logs", 2);
    received.wait_for("logs 2").await;

    session.disconnect().await.expect("отключить");
    tokio::time::sleep(SETTLE).await;
    publish(&mock, "logs", 3);
    mock.gateway().set_faults(Faults {
        cursor_expired: true,
        ..Faults::default()
    });
    session.connect().await.expect("подключить снова");
    received.wait_for("logs gap 3-5").await;
    publish(&mock, "logs", 1);
    received.wait_for("logs 6").await;

    assert_eq!(
        received.lines(),
        ["logs 1", "logs 2", "logs gap 3-5", "logs 6"]
    );
    assert_eq!(session.feed_stats().gaps, 1);
}

#[tokio::test]
async fn history_page_matches_batches() {
    let mock = mock().await;
    let session = session(&mock);
    let received = Received::attach(&session);
    session.set_topics(["logs"]);
    session.connect().await.expect("подключить");
    wait_subscribed(&session, "logs").await;
    publish(&mock, "logs", 1_200);
    received.wait_for("logs 1200").await;

    let page = session.feed_page(0, 2_000);
    assert_eq!(page.oldest_id, Some(1));
    assert_eq!(page.next_id, 1_201);
    assert_eq!(page.entries, *received.entries());
}
