//! Actor сессии со шлюзом (design.md D2, spec `gateway-session`).
//!
//! Каждая сессия — отдельная задача tokio с собственной очередью команд.
//! Состояние меняет только actor через [`SessionMachine`], поэтому ревизии
//! идут подряд без пропусков. Подписчик получает снимок и приёмник дельт
//! одной командой: дельт до снимка в приёмнике нет, после — нет пропусков
//! (если подписчик не отстал больше чем на [`DELTA_BUFFER`] дельт; тогда
//! приёмник сообщает `Lagged`, и нужен новый снимок).
//!
//! Подключение и контроль активности (heartbeat, `degraded`) выполняет
//! отдельная задача, чтобы «Отключить» срабатывало сразу: actor подаёт ей
//! сигнал остановки, а поздние шаги прерванной попытки отбрасывает по её
//! номеру. После обрыва actor сам переподключается с экспоненциальной
//! задержкой ([`Backoff`]); неповторяемые ошибки (вход, версия, TLS)
//! повторов не вызывают. Оператор может повторить сразу
//! ([`SessionHandle::retry_now`]) или отменить переподключение
//! ([`SessionHandle::disconnect`]).
//!
//! Токены корпоративного SSO ([`SessionHandle::spawn_sso`]) обновляются по
//! refresh-токену за [`REFRESH_MARGIN`] до истечения и после ответа
//! `AUTH_TOKEN_EXPIRED`; параллельные запросы делят одно обновление
//! ([`TokenManager`]). Отказ IdP переводит сессию в `auth_required` без
//! повторов. «Выйти» ([`SessionHandle::logout`]) отключает сессию, забывает
//! учётные данные и отзывает токен на шлюзе; ошибка отзыва возвращается
//! как предупреждение и не мешает локальной очистке.
//!
//! Лента событий ([`feed`], spec `event-stream`): оператор выбирает темы
//! ([SessionHandle::set_topics]); задача подключения подписывается на те из
//! них, что есть в каталоге шлюза, восстанавливает подписки после
//! переподключения с последнего полученного sequence, отбрасывает дубликаты
//! и отмечает разрывы. Новые записи уходят приёмникам пачками
//! ([SessionHandle::attach_feed]), история — страницами
//! ([SessionHandle::feed_page]).

mod backoff;
mod connection;
pub mod feed;
pub mod filter;
mod tokens;

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hrg_core::session::{
    InvalidTransition, SessionDelta, SessionEvent, SessionMachine, SessionSnapshot, SessionState,
};
use hrg_gateway::{Credentials, GatewayAdapter};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::Instant;

pub use backoff::{Backoff, random_unit};
pub use connection::{DEFAULT_HEARTBEAT_INTERVAL, MISSED_HEARTBEATS_LIMIT};
pub use feed::{
    FEED_BATCH_MAX, FEED_CAPACITY, FEED_FLUSH_INTERVAL, FEED_PAGE_MAX, FeedBatch, FeedEntry,
    FeedItem, FeedPage, FeedSink, FeedStats,
};
pub use filter::FeedFilter;
pub use tokens::{REFRESH_MARGIN, REFRESH_RETRY, TokenManager};

use connection::{Attempt, Auth, Progress, Step};
use feed::FeedShared;
use hrg_gateway::GatewayError;

/// Сколько ждать отзыва токена при выходе.
pub const LOGOUT_TIMEOUT: Duration = Duration::from_secs(10);

/// Итог отзыва токена на шлюзе при выходе.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Revocation {
    /// Шлюз отозвал токен.
    Revoked,
    /// Отзыв не выполнен (шлюз недоступен, отказал или не поддерживает
    /// выход); локальная очистка всё равно выполняется.
    NotRevoked(GatewayError),
}

/// Сколько дельт хранится для отстающего подписчика.
pub const DELTA_BUFFER: usize = 256;

/// Параметры сессии.
#[derive(Debug, Clone, Copy)]
pub struct SessionOptions {
    /// Задержка переподключения.
    pub backoff: Backoff,
    /// Источник случайного разброса задержки, значения из `[-1, 1]`.
    pub jitter: fn() -> f64,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            backoff: Backoff::default(),
            jitter: random_unit,
        }
    }
}

/// Ошибка команды сессии.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    /// Команда недопустима в текущем состоянии.
    InvalidTransition(InvalidTransition),
    /// Actor сессии завершён.
    Closed,
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTransition(e) => e.fmt(f),
            Self::Closed => f.write_str("сессия закрыта"),
        }
    }
}

impl std::error::Error for SessionError {}

/// Подписка на состояние: снимок и дельты после него.
#[derive(Debug)]
pub struct StateSubscription {
    /// Снимок на момент подписки.
    pub snapshot: SessionSnapshot,
    /// Дельты с ревизии `snapshot.revision + 1`.
    pub deltas: broadcast::Receiver<SessionDelta>,
}

enum Command {
    Connect(oneshot::Sender<Result<(), InvalidTransition>>),
    Disconnect(oneshot::Sender<Result<(), InvalidTransition>>),
    RetryNow(oneshot::Sender<Result<(), InvalidTransition>>),
    Snapshot(oneshot::Sender<SessionSnapshot>),
    Subscribe(oneshot::Sender<StateSubscription>),
    SetCredentials(Option<Credentials>),
    SetSso(Arc<TokenManager>),
    Logout(oneshot::Sender<Revocation>),
}

/// Ручка сессии; клонируется, actor живёт, пока жива хотя бы одна ручка.
#[derive(Debug, Clone)]
pub struct SessionHandle {
    profile_id: Arc<str>,
    commands: mpsc::Sender<Command>,
    feed: Arc<FeedShared>,
}

impl SessionHandle {
    /// Запускает actor сессии в состоянии `disconnected` с параметрами по
    /// умолчанию.
    ///
    /// `credentials` — учётные данные для входа; `None` — без входа (mTLS:
    /// сертификат уже задан в конфигурации адаптера).
    #[must_use]
    pub fn spawn(
        profile_id: impl Into<String>,
        adapter: Arc<dyn GatewayAdapter>,
        credentials: Option<Credentials>,
    ) -> Self {
        Self::spawn_with(profile_id, adapter, credentials, SessionOptions::default())
    }

    /// Запускает actor сессии с заданными параметрами.
    #[must_use]
    pub fn spawn_with(
        profile_id: impl Into<String>,
        adapter: Arc<dyn GatewayAdapter>,
        credentials: Option<Credentials>,
        options: SessionOptions,
    ) -> Self {
        Self::spawn_auth(profile_id, adapter, Auth::Static(credentials), options)
    }

    /// Запускает actor сессии с токенами SSO, которые обновляет `tokens`.
    #[must_use]
    pub fn spawn_sso(
        profile_id: impl Into<String>,
        adapter: Arc<dyn GatewayAdapter>,
        tokens: Arc<TokenManager>,
        options: SessionOptions,
    ) -> Self {
        Self::spawn_auth(profile_id, adapter, Auth::Sso(tokens), options)
    }

    fn spawn_auth(
        profile_id: impl Into<String>,
        adapter: Arc<dyn GatewayAdapter>,
        auth: Auth,
        options: SessionOptions,
    ) -> Self {
        let profile_id: String = profile_id.into();
        let (commands, inbox) = mpsc::channel(32);
        let (progress_tx, progress) = mpsc::channel(8);
        let (deltas, _) = broadcast::channel(DELTA_BUFFER);
        let feed = Arc::new(FeedShared::new());
        let actor = Actor {
            feed: Arc::clone(&feed),
            machine: SessionMachine::new(profile_id.clone(), now_ms()),
            adapter,
            auth,
            options,
            deltas,
            progress_tx,
            attempt: 0,
            stop: None,
            retry_at: None,
        };
        tokio::spawn(actor.run(inbox, progress));
        Self {
            profile_id: profile_id.into(),
            commands,
            feed,
        }
    }

    /// Выбирает темы ленты (экраны событий и логов). Подписка выполняется
    /// только на темы из каталога шлюза; в установленной сессии — сразу,
    /// иначе после подключения. Позиция снятой с выбора темы забывается.
    pub fn set_topics<I, S>(&self, topics: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.feed
            .set_topics(topics.into_iter().map(Into::into).collect());
    }

    /// Выбранные темы ленты.
    #[must_use]
    pub fn topics(&self) -> BTreeSet<String> {
        self.feed.topics()
    }

    /// Темы из каталога шлюза (по последнему подключению).
    #[must_use]
    pub fn available_topics(&self) -> Vec<String> {
        self.feed.catalog()
    }

    /// Добавляет приёмник пачек новых записей ленты (Tauri-хост — `Channel`).
    /// Приёмник получает записи, пришедшие после добавления; более ранние —
    /// через [`SessionHandle::feed_page`].
    pub fn attach_feed(&self, sink: FeedSink) {
        self.feed.attach(sink);
    }

    /// Страница истории ленты с записи `from_id`.
    #[must_use]
    pub fn feed_page(&self, from_id: u64, limit: usize) -> FeedPage {
        self.feed.feed().page(from_id, limit)
    }

    /// `id` записей буфера ленты, подходящих под фильтр, по порядку. Сами
    /// записи UI читает через [`SessionHandle::feed_entries`] — только видимое окно.
    #[must_use]
    pub fn feed_query(&self, filter: &FeedFilter) -> Vec<u64> {
        self.feed.feed().query(filter)
    }

    /// Записи ленты с данными `id` в порядке запроса; вытесненные пропускаются.
    #[must_use]
    pub fn feed_entries(&self, ids: &[u64]) -> Vec<FeedEntry> {
        self.feed.feed().entries_by_id(ids)
    }

    /// Счётчики ленты.
    #[must_use]
    pub fn feed_stats(&self) -> FeedStats {
        self.feed.feed().stats()
    }

    /// Последний полученный `sequence` темы.
    #[must_use]
    pub fn feed_cursor(&self, topic: &str) -> Option<u64> {
        self.feed.feed().cursor(topic)
    }

    /// ID профиля сессии.
    #[must_use]
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    async fn request<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<T>) -> Command,
    ) -> Result<T, SessionError> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(make(tx))
            .await
            .map_err(|_| SessionError::Closed)?;
        rx.await.map_err(|_| SessionError::Closed)
    }

    /// «Подключить»: начинает подключение; итог — в дельтах.
    ///
    /// # Errors
    /// Сессия уже подключена или подключается; actor завершён.
    pub async fn connect(&self) -> Result<(), SessionError> {
        self.request(Command::Connect)
            .await?
            .map_err(SessionError::InvalidTransition)
    }

    /// «Отключить» или «Отменить» переподключение: закрывает соединение,
    /// отменяет следующие попытки. Учётные данные остаются.
    ///
    /// # Errors
    /// Сессия уже отключена; actor завершён.
    pub async fn disconnect(&self) -> Result<(), SessionError> {
        self.request(Command::Disconnect)
            .await?
            .map_err(SessionError::InvalidTransition)
    }

    /// «Повторить сейчас»: следующая попытка переподключения без ожидания.
    ///
    /// # Errors
    /// Сессия не в `reconnecting`; actor завершён.
    pub async fn retry_now(&self) -> Result<(), SessionError> {
        self.request(Command::RetryNow)
            .await?
            .map_err(SessionError::InvalidTransition)
    }

    /// Текущий снимок (для повторной синхронизации после пропуска ревизии).
    ///
    /// # Errors
    /// Actor завершён.
    pub async fn snapshot(&self) -> Result<SessionSnapshot, SessionError> {
        self.request(Command::Snapshot).await
    }

    /// Снимок и приёмник дельт после него.
    ///
    /// # Errors
    /// Actor завершён.
    pub async fn subscribe(&self) -> Result<StateSubscription, SessionError> {
        self.request(Command::Subscribe).await
    }

    /// Заменяет учётные данные для следующих подключений.
    ///
    /// # Errors
    /// Actor завершён.
    pub async fn set_credentials(
        &self,
        credentials: Option<Credentials>,
    ) -> Result<(), SessionError> {
        self.commands
            .send(Command::SetCredentials(credentials))
            .await
            .map_err(|_| SessionError::Closed)
    }

    /// Заменяет учётные данные токенами SSO (например, после нового входа).
    ///
    /// # Errors
    /// Actor завершён.
    pub async fn set_sso(&self, tokens: Arc<TokenManager>) -> Result<(), SessionError> {
        self.commands
            .send(Command::SetSso(tokens))
            .await
            .map_err(|_| SessionError::Closed)
    }

    /// «Выйти»: отключает сессию, забывает учётные данные и отзывает токен
    /// на шлюзе (не дольше [`LOGOUT_TIMEOUT`]). Секреты профиля в хранилище
    /// ОС удаляет вызывающий — независимо от итога отзыва.
    ///
    /// # Errors
    /// Actor завершён.
    pub async fn logout(&self) -> Result<Revocation, SessionError> {
        self.request(Command::Logout).await
    }
}

struct Actor {
    machine: SessionMachine,
    feed: Arc<FeedShared>,
    adapter: Arc<dyn GatewayAdapter>,
    auth: Auth,
    options: SessionOptions,
    deltas: broadcast::Sender<SessionDelta>,
    progress_tx: mpsc::Sender<Progress>,
    /// Номер текущей попытки подключения; шаги прошлых отбрасываются.
    attempt: u64,
    /// Сигнал остановки задачи текущей попытки.
    stop: Option<oneshot::Sender<()>>,
    /// Время следующей попытки переподключения.
    retry_at: Option<Instant>,
}

impl Actor {
    async fn run(
        mut self,
        mut inbox: mpsc::Receiver<Command>,
        mut progress: mpsc::Receiver<Progress>,
    ) {
        loop {
            let retry_at = self.retry_at;
            tokio::select! {
                command = inbox.recv() => match command {
                    Some(command) => self.handle(command),
                    None => break,
                },
                Some(progress) = progress.recv() => {
                    if progress.attempt == self.attempt {
                        self.on_step(progress.step);
                    }
                }
                () = wait_until(retry_at) => {
                    // Сессия могла уйти из `reconnecting` — тогда попытки нет.
                    let _ = self.retry();
                }
            }
        }
        self.stop_attempt();
    }

    fn handle(&mut self, command: Command) {
        match command {
            Command::Connect(reply) => {
                let result = self.apply(SessionEvent::Connect);
                if result.is_ok() {
                    self.start_attempt();
                }
                let _ = reply.send(result);
            }
            Command::Disconnect(reply) => {
                let result = self.apply(SessionEvent::Disconnect);
                if result.is_ok() {
                    self.stop_attempt();
                    self.retry_at = None;
                }
                let _ = reply.send(result);
            }
            Command::RetryNow(reply) => {
                let _ = reply.send(self.retry());
            }
            Command::Snapshot(reply) => {
                let _ = reply.send(self.machine.snapshot().clone());
            }
            Command::Subscribe(reply) => {
                let _ = reply.send(StateSubscription {
                    snapshot: self.machine.snapshot().clone(),
                    deltas: self.deltas.subscribe(),
                });
            }
            Command::SetCredentials(credentials) => self.auth = Auth::Static(credentials),
            Command::SetSso(tokens) => self.auth = Auth::Sso(tokens),
            Command::Logout(reply) => {
                // Сессия могла быть уже отключена — это не ошибка выхода.
                if self.apply(SessionEvent::Disconnect).is_ok() {
                    self.stop_attempt();
                    self.retry_at = None;
                }
                self.auth = Auth::Static(None);
                let adapter = Arc::clone(&self.adapter);
                tokio::spawn(async move {
                    let revocation =
                        match tokio::time::timeout(LOGOUT_TIMEOUT, adapter.logout()).await {
                            Ok(Ok(())) => Revocation::Revoked,
                            Ok(Err(error)) => Revocation::NotRevoked(error),
                            Err(_) => Revocation::NotRevoked(GatewayError::new(
                                hrg_core::ErrorCode::NetworkTimeout,
                                "шлюз не ответил на запрос выхода",
                            )),
                        };
                    let _ = reply.send(revocation);
                });
            }
        }
    }

    /// Очередная попытка переподключения (по таймеру или по кнопке).
    fn retry(&mut self) -> Result<(), InvalidTransition> {
        self.apply(SessionEvent::RetryStarted)?;
        self.retry_at = None;
        self.start_attempt();
        Ok(())
    }

    fn on_step(&mut self, step: Step) {
        // Шаг текущей попытки допустим в текущем состоянии; ошибку перехода
        // можно только проигнорировать.
        let _ = match step {
            Step::TransportReady => self.apply(SessionEvent::TransportReady),
            Step::Authenticated {
                gateway_version,
                api_version,
                features,
            } => self.apply(SessionEvent::Authenticated {
                gateway_version,
                api_version,
                features,
            }),
            Step::LatencyHigh => self.apply(SessionEvent::LatencyHigh),
            Step::LatencyNormal => self.apply(SessionEvent::LatencyNormal),
            Step::ConnectFailed(error) => {
                self.stop = None;
                let delay = self.retry_delay();
                let result = self.apply(SessionEvent::ConnectFailed {
                    code: error.code,
                    message: error.message,
                    retry_delay_ms: millis(delay),
                });
                self.schedule_retry(delay);
                result
            }
            Step::Lost(error) => {
                self.stop = None;
                let delay = self.retry_delay();
                let result = self.apply(SessionEvent::ConnectionLost {
                    code: error.code,
                    message: error.message,
                    retry_delay_ms: millis(delay),
                });
                self.schedule_retry(delay);
                result
            }
        };
    }

    /// Задержка перед следующей попыткой: растёт с числом неудачных попыток.
    fn retry_delay(&self) -> Duration {
        let attempt = self.machine.snapshot().reconnect_attempt;
        self.options.backoff.delay(attempt, (self.options.jitter)())
    }

    fn schedule_retry(&mut self, delay: Duration) {
        self.retry_at = (self.machine.snapshot().state == SessionState::Reconnecting)
            .then(|| Instant::now() + delay);
    }

    fn apply(&mut self, event: SessionEvent) -> Result<(), InvalidTransition> {
        let delta = self.machine.apply(event, now_ms())?;
        // Нет подписчиков — не ошибка.
        let _ = self.deltas.send(delta);
        Ok(())
    }

    fn start_attempt(&mut self) {
        self.stop_attempt();
        self.attempt += 1;
        let (stop_tx, stop) = oneshot::channel();
        self.stop = Some(stop_tx);
        tokio::spawn(connection::run(Attempt {
            attempt: self.attempt,
            adapter: Arc::clone(&self.adapter),
            auth: self.auth.clone(),
            feed: Arc::clone(&self.feed),
            progress: self.progress_tx.clone(),
            stop,
        }));
    }

    fn stop_attempt(&mut self) {
        // Поздние шаги прерванной попытки отбрасываются по номеру.
        self.attempt += 1;
        if let Some(stop) = self.stop.take() {
            // Задача уже завершилась — останавливать нечего.
            let _ = stop.send(());
        }
    }
}

pub(crate) async fn wait_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, millis)
}
