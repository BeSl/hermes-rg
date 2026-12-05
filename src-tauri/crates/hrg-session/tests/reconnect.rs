//! Heartbeat, `degraded` и переподключение с управляемым временем
//! (`tokio::time::pause`): адаптер в памяти, таймеры идут мгновенно и точно.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use hrg_core::ErrorCode;
use hrg_core::session::{SessionDelta, SessionState, TransitionCause};
use hrg_gateway::{
    Capabilities, CommandCatalog, Credentials, CurrentUser, Diagnostics, EventStream,
    ExecuteCommand, Execution, GatewayAdapter, GatewayError, Handshake, StreamMessage,
    SubscribeOutcome, Subscription, TopicCursor,
};
use hrg_session::{Backoff, SessionHandle, SessionOptions, StateSubscription};
use serde_json::json;
use tokio::sync::broadcast::error::TryRecvError;
use tokio::sync::watch;
use tokio::time::Instant;

type GwResult<T> = hrg_gateway::Result<T>;

/// Ожидание дельты: с паузой времени таймеры heartbeat (15 с) и backoff
/// (до 60 с) проходят мгновенно, поэтому запас большой.
const TIMEOUT: Duration = Duration::from_secs(3600);
const INTERVAL: Duration = Duration::from_secs(15);

/// Поведение поддельного шлюза.
#[derive(Debug, Default)]
struct Plan {
    /// Ошибки следующих попыток подключения по порядку; пусто — успех.
    failures: VecDeque<ErrorCode>,
    /// Не отвечать на heartbeat.
    silent: bool,
    /// Задержка ответа на heartbeat.
    pong_delay: Duration,
    /// Длительность каждой попытки подключения.
    connect_delay: Duration,
    /// Сколько было попыток подключения.
    attempts: u32,
    /// Сколько потоков закрыто штатно.
    closed: u32,
}

#[derive(Debug, Clone)]
struct Fake {
    plan: Arc<Mutex<Plan>>,
    /// Изменение значения рвёт открытые потоки.
    cut: Arc<watch::Sender<u64>>,
}

impl Fake {
    fn new() -> Self {
        Self {
            plan: Arc::default(),
            cut: Arc::new(watch::channel(0).0),
        }
    }

    fn plan(&self) -> MutexGuard<'_, Plan> {
        self.plan.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Обрыв сети: открытые потоки сообщают `CONNECTION_LOST`.
    fn cut(&self) {
        self.cut.send_modify(|n| *n += 1);
    }

    fn fail_next(&self, codes: &[ErrorCode]) {
        self.plan().failures.extend(codes.iter().copied());
    }
}

fn unused<T>() -> GwResult<T> {
    Err(GatewayError::new(
        ErrorCode::ConnectionLost,
        "не используется в тесте",
    ))
}

#[async_trait]
impl GatewayAdapter for Fake {
    async fn capabilities(&self) -> GwResult<Capabilities> {
        let (failure, delay) = {
            let mut plan = self.plan();
            plan.attempts += 1;
            (plan.failures.pop_front(), plan.connect_delay)
        };
        tokio::time::sleep(delay).await;
        if let Some(code) = failure {
            return Err(GatewayError::new(code, code.as_str()));
        }
        let capabilities = json!({
            "gateway": { "name": "fake", "version": "1.4.2" },
            "apiVersions": { "min": "1.0", "max": "1.0" },
            "minClientVersion": "0.1.0",
            "auth": { "methods": ["token"] },
            "features": { "cancel": true, "cursor": true, "idempotency": true },
            "heartbeat": { "intervalSeconds": INTERVAL.as_secs(), "degradedLatencyMs": 1000 },
            "topics": ["health"],
        });
        Ok(serde_json::from_value(capabilities).expect("capabilities"))
    }

    async fn authenticate(&self, _credentials: Credentials) -> GwResult<()> {
        Ok(())
    }

    async fn connect(&self) -> GwResult<Handshake> {
        Ok(Handshake {
            api_version: "1.0".to_owned(),
            gateway_version: "1.4.2".to_owned(),
            session_id: None,
        })
    }

    async fn current_user(&self) -> GwResult<CurrentUser> {
        unused()
    }

    async fn logout(&self) -> GwResult<()> {
        Ok(())
    }

    async fn commands(&self) -> GwResult<CommandCatalog> {
        unused()
    }

    async fn execute(&self, _request: ExecuteCommand) -> GwResult<Execution> {
        unused()
    }

    async fn command_status(&self, _execution_id: &str) -> GwResult<Execution> {
        unused()
    }

    async fn find_execution(&self, _idempotency_key: &str) -> GwResult<Option<Execution>> {
        unused()
    }

    async fn cancel(&self, _execution_id: &str) -> GwResult<Execution> {
        unused()
    }

    async fn open_stream(&self) -> GwResult<Box<dyn EventStream>> {
        Ok(Box::new(FakeStream {
            plan: Arc::clone(&self.plan),
            cut: self.cut.subscribe(),
            outbox: VecDeque::new(),
        }))
    }

    async fn subscribe(&self, _topics: &[TopicCursor]) -> GwResult<Subscription> {
        unused()
    }

    async fn diagnostics(&self) -> GwResult<Diagnostics> {
        unused()
    }
}

#[derive(Debug)]
struct FakeStream {
    plan: Arc<Mutex<Plan>>,
    cut: watch::Receiver<u64>,
    /// Ответы на heartbeat по времени отправки.
    outbox: VecDeque<(Instant, String)>,
}

async fn wait_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

#[async_trait]
impl EventStream for FakeStream {
    async fn next(&mut self) -> Option<GwResult<StreamMessage>> {
        let due = self.outbox.front().map(|(at, _)| *at);
        tokio::select! {
            () = wait_until(due) => {
                let (_, reply_to) = self.outbox.pop_front()?;
                Some(Ok(StreamMessage::Pong { reply_to }))
            }
            _ = self.cut.changed() => {
                Some(Err(GatewayError::new(ErrorCode::ConnectionLost, "обрыв сети")))
            }
        }
    }

    async fn subscribe(&mut self, _topics: &[TopicCursor]) -> GwResult<SubscribeOutcome> {
        unused()
    }

    async fn unsubscribe(&mut self, _topics: &[String]) -> GwResult<()> {
        Ok(())
    }

    async fn ping(&mut self) -> GwResult<String> {
        let id = hrg_gateway::new_request_id();
        let (silent, delay) = {
            let plan = self.plan.lock().unwrap_or_else(PoisonError::into_inner);
            (plan.silent, plan.pong_delay)
        };
        if !silent {
            let at = Instant::now() + delay;
            let index = self.outbox.partition_point(|(due, _)| *due <= at);
            self.outbox.insert(index, (at, id.clone()));
        }
        Ok(id)
    }

    async fn close(&mut self) -> GwResult<()> {
        self.plan
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .closed += 1;
        Ok(())
    }
}

/// Сессия без разброса задержки (`unit` = `jitter()`).
fn session(fake: &Fake, jitter: fn() -> f64) -> SessionHandle {
    SessionHandle::spawn_with(
        "prod",
        Arc::new(fake.clone()),
        None,
        SessionOptions {
            backoff: Backoff::default(),
            jitter,
        },
    )
}

async fn next(sub: &mut StateSubscription) -> SessionDelta {
    let delta = tokio::time::timeout(TIMEOUT, sub.deltas.recv())
        .await
        .expect("дельта вовремя")
        .expect("дельта");
    assert_eq!(
        sub.snapshot.apply_delta(&delta),
        Ok(true),
        "ревизии подряд: {delta:?}"
    );
    delta
}

/// Дельты до состояния `state` включительно.
async fn until(sub: &mut StateSubscription, state: SessionState) -> Vec<SessionDelta> {
    let mut deltas = Vec::new();
    loop {
        let delta = next(sub).await;
        let done = delta.to == state;
        deltas.push(delta);
        if done {
            return deltas;
        }
    }
}

async fn connected(fake: &Fake, jitter: fn() -> f64) -> (SessionHandle, StateSubscription) {
    let session = session(fake, jitter);
    let mut sub = session.subscribe().await.expect("подписка");
    session.connect().await.expect("подключить");
    until(&mut sub, SessionState::Connected).await;
    (session, sub)
}

/// Задержка до следующей попытки, объявленная в дельте.
fn announced_delay(delta: &SessionDelta) -> Duration {
    let at = delta.next_retry_at_ms.expect("время следующей попытки");
    Duration::from_millis(at - delta.at_ms)
}

/// Тишина: за `period` состояние не меняется.
async fn assert_quiet(sub: &mut StateSubscription, period: Duration) {
    tokio::time::sleep(period).await;
    assert!(matches!(sub.deltas.try_recv(), Err(TryRecvError::Empty)));
}

#[tokio::test(start_paused = true)]
async fn two_missed_heartbeats_lead_to_reconnect_and_back() {
    let fake = Fake::new();
    let (session, mut sub) = connected(&fake, || 0.0).await;
    // Ответы приходят: соединение живёт сколько угодно.
    assert_quiet(&mut sub, Duration::from_secs(600)).await;

    fake.plan().silent = true;
    let start = Instant::now();
    let delta = next(&mut sub).await;
    let waited = start.elapsed();
    assert_eq!(delta.to, SessionState::Reconnecting);
    assert_eq!(delta.error, Some(ErrorCode::HeartbeatTimeout));
    assert_eq!(delta.cause, TransitionCause::Error);
    assert_eq!(delta.connected_at_ms, None);
    // Первый ping без ответа уходит на ближайшем такте (через 0–15 с),
    // таймаут — ровно через два интервала после него.
    assert!(
        waited >= 2 * INTERVAL && waited <= 3 * INTERVAL,
        "таймаут через {waited:?}"
    );
    assert_eq!(announced_delay(&delta), Duration::from_secs(1));

    // Шлюз снова отвечает: через 1 с попытка, затем `connected`.
    fake.plan().silent = false;
    let start = Instant::now();
    let deltas = until(&mut sub, SessionState::Connected).await;
    assert_eq!(start.elapsed(), Duration::from_secs(1));
    let states: Vec<_> = deltas.iter().map(|d| d.to).collect();
    assert_eq!(
        states,
        [
            SessionState::Connecting,
            SessionState::Authenticating,
            SessionState::Connected
        ]
    );
    assert_eq!(deltas[0].cause, TransitionCause::Retry);
    assert_eq!(deltas[0].reconnect_attempt, 1);
    assert_eq!(sub.snapshot.reconnect_attempt, 0);
    assert_eq!(sub.snapshot.next_retry_at_ms, None);
    assert_eq!(session.snapshot().await.expect("снимок"), sub.snapshot);
}

#[tokio::test(start_paused = true)]
async fn backoff_doubles_between_attempts_and_resets_after_success() {
    let fake = Fake::new();
    let (_session, mut sub) = connected(&fake, || 0.0).await;
    fake.fail_next(&[
        ErrorCode::NetworkUnreachable,
        ErrorCode::NetworkTimeout,
        ErrorCode::GatewayUnavailable,
        ErrorCode::NetworkUnreachable,
        ErrorCode::NetworkUnreachable,
        ErrorCode::NetworkUnreachable,
        ErrorCode::NetworkUnreachable,
    ]);
    fake.cut();

    let lost = next(&mut sub).await;
    assert_eq!(lost.to, SessionState::Reconnecting);
    assert_eq!(lost.error, Some(ErrorCode::ConnectionLost));
    let mut announced = vec![announced_delay(&lost)];
    let mut waited = Vec::new();
    for attempt in 1..=7 {
        let start = Instant::now();
        let retry = next(&mut sub).await;
        waited.push(start.elapsed());
        assert_eq!(retry.to, SessionState::Connecting);
        assert_eq!(retry.reconnect_attempt, attempt);
        let failed = next(&mut sub).await;
        assert_eq!(failed.to, SessionState::Reconnecting);
        assert_eq!(failed.reconnect_attempt, attempt);
        announced.push(announced_delay(&failed));
    }
    let secs = |v: &[Duration]| v.iter().map(Duration::as_secs).collect::<Vec<_>>();
    assert_eq!(secs(&announced), [1, 2, 4, 8, 16, 32, 60, 60]);
    // Фактические паузы совпадают с объявленными.
    assert_eq!(waited, announced[..7]);

    // Восьмая попытка успешна, счётчик сбрасывается; следующий обрыв
    // снова начинается с 1 с.
    let start = Instant::now();
    until(&mut sub, SessionState::Connected).await;
    assert_eq!(start.elapsed(), Duration::from_secs(60));
    assert_eq!(sub.snapshot.reconnect_attempt, 0);
    assert_eq!(fake.plan().attempts, 9);
    fake.cut();
    let lost = next(&mut sub).await;
    assert_eq!(announced_delay(&lost), Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn jitter_spreads_delay_by_twenty_percent() {
    for (jitter, expected) in [
        ((|| 1.0) as fn() -> f64, Duration::from_millis(1200)),
        (|| -1.0, Duration::from_millis(800)),
    ] {
        let fake = Fake::new();
        let (_session, mut sub) = connected(&fake, jitter).await;
        fake.cut();
        let lost = next(&mut sub).await;
        assert_eq!(announced_delay(&lost), expected);
        let start = Instant::now();
        assert_eq!(next(&mut sub).await.to, SessionState::Connecting);
        assert_eq!(start.elapsed(), expected);
    }
}

#[tokio::test(start_paused = true)]
async fn non_retryable_errors_stop_retries() {
    for (code, state) in [
        (ErrorCode::TlsUntrusted, SessionState::Failed),
        (ErrorCode::AuthRequired, SessionState::AuthRequired),
        (ErrorCode::VersionIncompatible, SessionState::Incompatible),
    ] {
        let fake = Fake::new();
        let (session, mut sub) = connected(&fake, || 0.0).await;
        fake.fail_next(&[ErrorCode::NetworkUnreachable, code]);
        fake.cut();
        let deltas = until(&mut sub, state).await;
        let states: Vec<_> = deltas.iter().map(|d| d.to).collect();
        assert_eq!(
            states,
            [
                SessionState::Reconnecting,
                SessionState::Connecting,
                SessionState::Reconnecting,
                SessionState::Connecting,
                state
            ],
            "{code:?}"
        );
        let last = deltas.last().expect("дельта");
        assert_eq!(last.error, Some(code));
        assert_eq!(last.next_retry_at_ms, None);
        assert_eq!(last.reconnect_attempt, 0);

        // Повторов больше нет, «Повторить сейчас» недоступно.
        assert_quiet(&mut sub, Duration::from_secs(600)).await;
        assert_eq!(fake.plan().attempts, 3, "{code:?}");
        assert!(session.retry_now().await.is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn cancel_during_reconnect_stops_retries() {
    let fake = Fake::new();
    let (session, mut sub) = connected(&fake, || 0.0).await;
    fake.fail_next(&[ErrorCode::NetworkUnreachable; 100]);
    fake.cut();
    assert_eq!(next(&mut sub).await.to, SessionState::Reconnecting);
    // Две неудачные попытки, затем «Отменить» в ожидании третьей.
    for _ in 0..2 {
        assert_eq!(next(&mut sub).await.to, SessionState::Connecting);
        assert_eq!(next(&mut sub).await.to, SessionState::Reconnecting);
    }
    session.disconnect().await.expect("отменить");
    let delta = next(&mut sub).await;
    assert_eq!(delta.from, SessionState::Reconnecting);
    assert_eq!(delta.to, SessionState::Disconnected);
    assert_eq!(delta.cause, TransitionCause::OperatorDisconnect);
    assert_eq!(delta.next_retry_at_ms, None);
    assert_eq!(delta.reconnect_attempt, 0);

    assert_quiet(&mut sub, Duration::from_secs(600)).await;
    assert_eq!(fake.plan().attempts, 3);
    assert!(session.retry_now().await.is_err());
}

#[tokio::test(start_paused = true)]
async fn cancel_during_retry_attempt_discards_its_result() {
    let fake = Fake::new();
    let (session, mut sub) = connected(&fake, || 0.0).await;
    fake.plan().connect_delay = Duration::from_secs(5);
    fake.cut();
    assert_eq!(next(&mut sub).await.to, SessionState::Reconnecting);
    // Попытка началась и ещё идёт; «Отменить» до её итога.
    let retry = next(&mut sub).await;
    assert_eq!(retry.to, SessionState::Connecting);
    tokio::time::sleep(Duration::from_secs(1)).await;
    session.disconnect().await.expect("отменить");
    let delta = next(&mut sub).await;
    assert_eq!(delta.from, SessionState::Connecting);
    assert_eq!(delta.to, SessionState::Disconnected);
    assert_eq!(delta.cause, TransitionCause::OperatorDisconnect);

    // Прерванная попытка не доводит сессию до `connected`, новых нет.
    assert_quiet(&mut sub, Duration::from_secs(600)).await;
    assert_eq!(sub.snapshot.state, SessionState::Disconnected);
    assert_eq!(fake.plan().attempts, 2);
}

#[tokio::test(start_paused = true)]
async fn retry_now_skips_the_wait() {
    let fake = Fake::new();
    let (session, mut sub) = connected(&fake, || 0.0).await;
    // Вне `reconnecting` «Повторить сейчас» недоступно.
    assert!(session.retry_now().await.is_err());

    fake.fail_next(&[ErrorCode::NetworkUnreachable]);
    fake.cut();
    assert_eq!(next(&mut sub).await.to, SessionState::Reconnecting);
    let start = Instant::now();
    session.retry_now().await.expect("повторить");
    let retry = next(&mut sub).await;
    assert_eq!(retry.to, SessionState::Connecting);
    assert_eq!(retry.cause, TransitionCause::Retry);
    let failed = next(&mut sub).await;
    assert_eq!(failed.to, SessionState::Reconnecting);
    assert_eq!(announced_delay(&failed), Duration::from_secs(2));

    session.retry_now().await.expect("повторить");
    until(&mut sub, SessionState::Connected).await;
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(fake.plan().attempts, 3);
    // Отменённые таймеры не запускают лишних попыток.
    assert_quiet(&mut sub, Duration::from_secs(600)).await;
    assert_eq!(fake.plan().attempts, 3);
}

#[tokio::test(start_paused = true)]
async fn slow_heartbeat_degrades_and_recovers() {
    let fake = Fake::new();
    fake.plan().pong_delay = Duration::from_millis(1500);
    let session = session(&fake, || 0.0);
    let mut sub = session.subscribe().await.expect("подписка");
    session.connect().await.expect("подключить");
    until(&mut sub, SessionState::Connected).await;

    let start = Instant::now();
    let delta = next(&mut sub).await;
    assert_eq!(delta.to, SessionState::Degraded);
    assert_eq!(delta.cause, TransitionCause::LatencyHigh);
    // Первый ping через интервал, ответ — через 1,5 с после него.
    assert_eq!(start.elapsed(), INTERVAL + Duration::from_millis(1500));
    assert!(sub.snapshot.connected_at_ms.is_some());
    // Пока задержка высокая, состояние не меняется.
    assert_quiet(&mut sub, Duration::from_secs(120)).await;

    fake.plan().pong_delay = Duration::from_millis(50);
    let delta = next(&mut sub).await;
    assert_eq!(delta.to, SessionState::Connected);
    assert_eq!(delta.cause, TransitionCause::LatencyNormal);

    // Обрыв в `degraded` тоже ведёт к переподключению.
    fake.plan().pong_delay = Duration::from_millis(1500);
    assert_eq!(next(&mut sub).await.to, SessionState::Degraded);
    fake.cut();
    let lost = next(&mut sub).await;
    assert_eq!(lost.from, SessionState::Degraded);
    assert_eq!(lost.to, SessionState::Reconnecting);
}

#[tokio::test(start_paused = true)]
async fn disconnect_closes_stream() {
    let fake = Fake::new();
    let (session, mut sub) = connected(&fake, || 0.0).await;
    session.disconnect().await.expect("отключить");
    assert_eq!(next(&mut sub).await.to, SessionState::Disconnected);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(fake.plan().closed, 1);
    assert_quiet(&mut sub, Duration::from_secs(600)).await;
}
