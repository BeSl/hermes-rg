//! Actor сессии со шлюзом (design.md D2, spec `gateway-session`).
//!
//! Каждая сессия — отдельная задача tokio с собственной очередью команд.
//! Состояние меняет только actor через [`SessionMachine`], поэтому ревизии
//! идут подряд без пропусков. Подписчик получает снимок и приёмник дельт
//! одной командой: дельт до снимка в приёмнике нет, после — нет пропусков
//! (если подписчик не отстал больше чем на [`DELTA_BUFFER`] дельт; тогда
//! приёмник сообщает `Lagged`, и нужен новый снимок).
//!
//! Попытка подключения выполняется отдельной задачей, чтобы «Отключить»
//! срабатывало сразу: задача прерывается, а её поздние результаты
//! отбрасываются по номеру попытки.
//!
//! Вне этого крейта пока (задачи 5.6–5.9): heartbeat и `degraded`,
//! переподключение с backoff, обновление токена, подписки на темы.

use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hrg_core::session::{
    InvalidTransition, SessionDelta, SessionEvent, SessionMachine, SessionSnapshot,
};
use hrg_gateway::{Credentials, GatewayAdapter, GatewayError};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;

/// Сколько дельт хранится для отстающего подписчика.
pub const DELTA_BUFFER: usize = 256;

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
    Snapshot(oneshot::Sender<SessionSnapshot>),
    Subscribe(oneshot::Sender<StateSubscription>),
    SetCredentials(Option<Credentials>),
}

/// Результат шага попытки подключения с её номером.
struct Progress {
    attempt: u64,
    event: SessionEvent,
}

/// Ручка сессии; клонируется, actor живёт, пока жива хотя бы одна ручка.
#[derive(Debug, Clone)]
pub struct SessionHandle {
    profile_id: Arc<str>,
    commands: mpsc::Sender<Command>,
}

impl SessionHandle {
    /// Запускает actor сессии в состоянии `disconnected`.
    ///
    /// `credentials` — учётные данные для входа; `None` — без входа (mTLS:
    /// сертификат уже задан в конфигурации адаптера).
    #[must_use]
    pub fn spawn(
        profile_id: impl Into<String>,
        adapter: Arc<dyn GatewayAdapter>,
        credentials: Option<Credentials>,
    ) -> Self {
        let profile_id: String = profile_id.into();
        let (commands, inbox) = mpsc::channel(32);
        let (progress_tx, progress) = mpsc::channel(8);
        let (deltas, _) = broadcast::channel(DELTA_BUFFER);
        let actor = Actor {
            machine: SessionMachine::new(profile_id.clone(), now_ms()),
            adapter,
            credentials,
            deltas,
            progress_tx,
            attempt: 0,
            task: None,
        };
        tokio::spawn(actor.run(inbox, progress));
        Self {
            profile_id: profile_id.into(),
            commands,
        }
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

    /// «Отключить» или «Отменить» переподключение. Учётные данные остаются.
    ///
    /// # Errors
    /// Сессия уже отключена; actor завершён.
    pub async fn disconnect(&self) -> Result<(), SessionError> {
        self.request(Command::Disconnect)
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
}

struct Actor {
    machine: SessionMachine,
    adapter: Arc<dyn GatewayAdapter>,
    credentials: Option<Credentials>,
    deltas: broadcast::Sender<SessionDelta>,
    progress_tx: mpsc::Sender<Progress>,
    /// Номер текущей попытки подключения; результаты прошлых отбрасываются.
    attempt: u64,
    task: Option<JoinHandle<()>>,
}

impl Actor {
    async fn run(
        mut self,
        mut inbox: mpsc::Receiver<Command>,
        mut progress: mpsc::Receiver<Progress>,
    ) {
        loop {
            tokio::select! {
                command = inbox.recv() => match command {
                    Some(command) => self.handle(command),
                    None => break,
                },
                Some(step) = progress.recv() => {
                    if step.attempt == self.attempt {
                        self.on_progress(step.event);
                    }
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
                }
                let _ = reply.send(result);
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
            Command::SetCredentials(credentials) => self.credentials = credentials,
        }
    }

    fn on_progress(&mut self, event: SessionEvent) {
        let finished = matches!(
            event,
            SessionEvent::Authenticated { .. } | SessionEvent::ConnectFailed { .. }
        );
        // Попытка принадлежит текущему состоянию: переход допустим всегда.
        let _ = self.apply(event);
        if finished {
            self.task = None;
        }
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
        let attempt = self.attempt;
        let adapter = Arc::clone(&self.adapter);
        let credentials = self.credentials.clone();
        let progress = self.progress_tx.clone();
        self.task = Some(tokio::spawn(async move {
            let send = |event| {
                let progress = progress.clone();
                async move {
                    let _ = progress.send(Progress { attempt, event }).await;
                }
            };
            if let Err(error) = adapter.capabilities().await {
                send(failed(&error)).await;
                return;
            }
            send(SessionEvent::TransportReady).await;
            match establish(adapter.as_ref(), credentials).await {
                Ok(gateway_version) => send(SessionEvent::Authenticated { gateway_version }).await,
                Err(error) => send(failed(&error)).await,
            }
        }));
    }

    fn stop_attempt(&mut self) {
        // Поздние результаты прерванной попытки отбрасываются по номеру.
        self.attempt += 1;
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Вход и рукопожатие; возвращает версию шлюза.
async fn establish(
    adapter: &dyn GatewayAdapter,
    credentials: Option<Credentials>,
) -> Result<String, GatewayError> {
    if let Some(credentials) = credentials {
        adapter.authenticate(credentials).await?;
    }
    Ok(adapter.connect().await?.gateway_version)
}

fn failed(error: &GatewayError) -> SessionEvent {
    SessionEvent::ConnectFailed {
        code: error.code,
        message: error.message.clone(),
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
