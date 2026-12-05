//! Попытка подключения и контроль активности установленного соединения.
//!
//! Задача сообщает actor'у шаги через канал с номером попытки; actor
//! отбрасывает шаги прерванных попыток. Остановка — сигналом `stop`:
//! задача прекращает подключение или штатно закрывает поток.
//!
//! С токенами SSO ([`Auth::Sso`]) задача обновляет access-токен: перед входом,
//! если до истечения меньше [`REFRESH_MARGIN`](crate::REFRESH_MARGIN); в
//! установленной сессии — по таймеру, не прерывая соединение; после ответа
//! `AUTH_TOKEN_EXPIRED`. Отказ IdP — потеря соединения с кодом отказа
//! (`AUTH_FAILED` → `auth_required`, без повторов).
//!
//! В установленной сессии задача ведёт ленту ([`crate::feed`]): подписывается
//! на выбранные темы из каталога шлюза (после переподключения — с последнего
//! полученного `sequence`), передаёт ленте события и разрывы и раз в
//! [`FEED_FLUSH_INTERVAL`] отдаёт накопленное пачкой.

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use hrg_core::ErrorCode;
use hrg_core::session::GatewayFeatures;
use hrg_gateway::{
    Capabilities, Credentials, EventStream, GatewayAdapter, GatewayError, Heartbeat, StreamMessage,
    TopicCursor, client_api_versions, highest_common_api_version,
};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, MissedTickBehavior};

use crate::feed::{FEED_BATCH_MAX, FEED_FLUSH_INTERVAL, FeedShared};
use crate::tokens::{Deadlines, REFRESH_RETRY, TokenManager};
use crate::wait_until;

/// Учётные данные сессии.
#[derive(Debug, Clone)]
pub(crate) enum Auth {
    /// Постоянные (токен доступа) или никаких (mTLS).
    Static(Option<Credentials>),
    /// Токены SSO с обновлением.
    Sso(Arc<TokenManager>),
}

/// Интервал heartbeat, если шлюз его не задал (spec `gateway-session`).
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
/// Сколько heartbeat подряд без ответа означает потерю соединения.
pub const MISSED_HEARTBEATS_LIMIT: u32 = 2;
/// Сколько ждать штатного закрытия потока при отключении.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Шаг попытки подключения.
#[derive(Debug)]
pub(crate) enum Step {
    TransportReady,
    Authenticated {
        gateway_version: String,
        api_version: String,
        features: GatewayFeatures,
    },
    ConnectFailed(GatewayError),
    LatencyHigh,
    LatencyNormal,
    Lost(GatewayError),
}

/// Шаг с номером попытки.
#[derive(Debug)]
pub(crate) struct Progress {
    pub attempt: u64,
    pub step: Step,
}

/// Параметры задачи подключения.
pub(crate) struct Attempt {
    pub attempt: u64,
    pub adapter: Arc<dyn GatewayAdapter>,
    pub auth: Auth,
    pub feed: Arc<FeedShared>,
    pub progress: mpsc::Sender<Progress>,
    pub stop: oneshot::Receiver<()>,
}

struct Reporter {
    attempt: u64,
    tx: mpsc::Sender<Progress>,
}

impl Reporter {
    async fn send(&self, step: Step) {
        // Actor завершён — сообщать некому.
        let _ = self
            .tx
            .send(Progress {
                attempt: self.attempt,
                step,
            })
            .await;
    }
}

/// Подключается и следит за соединением до обрыва или остановки.
pub(crate) async fn run(attempt: Attempt) {
    let Attempt {
        attempt,
        adapter,
        auth,
        feed,
        progress,
        mut stop,
    } = attempt;
    let reporter = Reporter {
        attempt,
        tx: progress,
    };
    let establish = async {
        let capabilities = adapter.capabilities().await?;
        check_versions(&capabilities)?;
        reporter.send(Step::TransportReady).await;
        let mut sso = match auth {
            Auth::Static(Some(credentials)) => {
                adapter.authenticate(credentials).await?;
                None
            }
            Auth::Static(None) => None,
            Auth::Sso(manager) => Some(Sso::start(manager, adapter.as_ref()).await?),
        };
        let handshake = match (adapter.connect().await, sso.as_mut()) {
            // Токен истёк раньше срока по часам клиента: одно обновление.
            (Err(error), Some(sso)) if error.code == ErrorCode::AuthTokenExpired => {
                sso.renew(adapter.as_ref()).await?;
                adapter.connect().await?
            }
            (result, _) => result?,
        };
        let stream = adapter.open_stream().await?;
        let features = capabilities.features;
        let negotiated = Negotiated {
            gateway_version: handshake.gateway_version,
            api_version: handshake.api_version,
            features: GatewayFeatures {
                cancel: features.cancel,
                cursor: features.cursor,
                idempotency: features.idempotency,
            },
        };
        feed.set_catalog(capabilities.topics);
        Ok::<_, GatewayError>((capabilities.heartbeat, negotiated, stream, sso))
    };
    let (heartbeat, negotiated, mut stream, mut sso) = tokio::select! {
        // Сигнал или завершённый actor: подключение больше не нужно.
        _ = &mut stop => return,
        result = establish => match result {
            Ok(established) => established,
            Err(error) => {
                reporter.send(Step::ConnectFailed(error)).await;
                return;
            }
        },
    };
    reporter
        .send(Step::Authenticated {
            gateway_version: negotiated.gateway_version,
            api_version: negotiated.api_version,
            features: negotiated.features,
        })
        .await;
    let link = Link {
        adapter: adapter.as_ref(),
        reporter: &reporter,
        sso: sso.as_mut(),
        feed: &feed,
        cursor: negotiated.features.cursor,
    };
    let exit = watch(stream.as_mut(), heartbeat, link, &mut stop).await;
    // Подписки восстанавливаются в следующем потоке; полученное уходит в UI.
    feed.feed().disconnected();
    feed.flush();
    match exit {
        Exit::Stopped => {
            // Обрыв при закрытии не важен: сессия уже `disconnected`.
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, stream.close()).await;
        }
        Exit::Lost(error) => reporter.send(Step::Lost(error)).await,
    }
}

/// Итог рукопожатия для снимка сессии.
struct Negotiated {
    gateway_version: String,
    api_version: String,
    features: GatewayFeatures,
}

/// Есть ли общая версия протокола с шлюзом (spec `version-compatibility`):
/// без неё сессия становится `incompatible` до рукопожатия и команд.
/// Минимальную версию клиента проверяет шлюз в рукопожатии.
fn check_versions(capabilities: &Capabilities) -> Result<(), GatewayError> {
    let ours = client_api_versions();
    let theirs = &capabilities.api_versions;
    if highest_common_api_version(&ours, theirs).is_some() {
        return Ok(());
    }
    Err(GatewayError::new(
        ErrorCode::VersionIncompatible,
        format!(
            "Нет общей версии протокола: шлюз поддерживает {}–{}, Hermes RG — {}–{}. \
             Обновите Hermes RG или шлюз.",
            theirs.min, theirs.max, ours.min, ours.max
        ),
    ))
}

enum Exit {
    Stopped,
    Lost(GatewayError),
}

/// Токены SSO попытки: поколение и сроки текущего access-токена.
struct Sso {
    manager: Arc<TokenManager>,
    generation: u64,
    deadlines: Option<Deadlines>,
}

impl Sso {
    /// Текущие токены; если пора обновлять — сначала обновление. Если IdP
    /// временно недоступен, а токен ещё действует, вход с прежним токеном.
    async fn start(
        manager: Arc<TokenManager>,
        adapter: &dyn GatewayAdapter,
    ) -> Result<Self, GatewayError> {
        let (tokens, generation) = manager.tokens().await;
        let mut sso = Self {
            manager,
            generation,
            deadlines: Deadlines::of(&tokens),
        };
        let now = Instant::now();
        match sso.deadlines {
            Some(d) if d.refresh_at <= now => match sso.renew(adapter).await {
                Err(error) if error.code.retryable() && d.expires_at > now => {
                    adapter.authenticate(Credentials::Oidc(tokens)).await?;
                }
                result => result?,
            },
            _ => adapter.authenticate(Credentials::Oidc(tokens)).await?,
        }
        Ok(sso)
    }

    /// Обновляет токены (одно обновление на все параллельные вызовы) и
    /// передаёт новый access-токен адаптеру.
    async fn renew(&mut self, adapter: &dyn GatewayAdapter) -> Result<(), GatewayError> {
        let (tokens, generation) = self.manager.refresh(self.generation).await?;
        self.generation = generation;
        self.deadlines = Deadlines::of(&tokens);
        adapter.authenticate(Credentials::Oidc(tokens)).await
    }
}

/// Что нужно контролю соединения помимо потока.
struct Link<'a> {
    adapter: &'a dyn GatewayAdapter,
    reporter: &'a Reporter,
    sso: Option<&'a mut Sso>,
    feed: &'a FeedShared,
    /// Шлюз поддерживает продолжение потока по cursor.
    cursor: bool,
}

/// Приводит подписки потока к выбранным оператором темам из каталога шлюза.
/// Новые темы запрашиваются с последнего полученного `sequence`.
async fn sync_topics(
    stream: &mut dyn EventStream,
    feed: &FeedShared,
    cursor: bool,
) -> Result<(), GatewayError> {
    let catalog = feed.catalog();
    let desired: BTreeSet<String> = feed
        .topics()
        .into_iter()
        .filter(|topic| catalog.contains(topic))
        .collect();
    let (removed, requests) = {
        let mut state = feed.feed();
        let removed = state.retain(&desired);
        let requests: Vec<TopicCursor> = desired
            .iter()
            .filter(|topic| !state.active().contains(*topic))
            .map(|topic| state.resume(topic, cursor))
            .collect();
        (removed, requests)
    };
    if !removed.is_empty() {
        stream.unsubscribe(&removed).await?;
    }
    if requests.is_empty() {
        return Ok(());
    }
    // Отклонённые темы остаются без подписки до следующего изменения выбора.
    let outcome = stream.subscribe(&requests).await?;
    feed.feed().subscribed(&outcome.confirmed, &requests);
    Ok(())
}

/// [`sync_topics`] под сигналом остановки: `None` — сессию остановили.
async fn sync_or_stop(
    stream: &mut dyn EventStream,
    feed: &FeedShared,
    cursor: bool,
    stop: &mut oneshot::Receiver<()>,
) -> Option<Result<(), GatewayError>> {
    tokio::select! {
        _ = &mut *stop => None,
        result = sync_topics(stream, feed, cursor) => Some(result),
    }
}

/// Обновление токена под сигналом остановки: `None` — сессию остановили.
async fn renew_or_stop(
    sso: &mut Sso,
    adapter: &dyn GatewayAdapter,
    stop: &mut oneshot::Receiver<()>,
) -> Option<Result<(), GatewayError>> {
    tokio::select! {
        _ = &mut *stop => None,
        result = sso.renew(adapter) => Some(result),
    }
}

/// Heartbeat и чтение потока: задержка ответа выше порога шлюза — `degraded`,
/// [`MISSED_HEARTBEATS_LIMIT`] ping подряд без ответа — `HEARTBEAT_TIMEOUT`.
/// С токенами SSO — плановое обновление access-токена.
async fn watch(
    stream: &mut dyn EventStream,
    params: Heartbeat,
    link: Link<'_>,
    stop: &mut oneshot::Receiver<()>,
) -> Exit {
    let Link {
        adapter,
        reporter,
        mut sso,
        feed,
        cursor,
    } = link;
    let mut selected = feed.watch_topics();
    selected.mark_unchanged();
    match sync_or_stop(stream, feed, cursor, stop).await {
        None => return Exit::Stopped,
        Some(Err(error)) => return Exit::Lost(error),
        Some(Ok(())) => {}
    }
    let mut flush = tokio::time::interval(FEED_FLUSH_INTERVAL);
    flush.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut refresh_at = sso.as_ref().and_then(|s| s.deadlines).map(|d| d.refresh_at);
    let interval = match params.interval_seconds {
        0 => DEFAULT_HEARTBEAT_INTERVAL,
        seconds => Duration::from_secs(u64::from(seconds)),
    };
    // Порог 0 — шлюз не задал порог задержки.
    let threshold = (params.degraded_latency_ms > 0)
        .then(|| Duration::from_millis(u64::from(params.degraded_latency_ms)));
    let mut ticker = tokio::time::interval_at(Instant::now() + interval, interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // Отправленные ping без ответа: ID и время отправки.
    let mut pending: VecDeque<(String, Instant)> = VecDeque::new();
    let mut missed = 0_u32;
    let mut degraded = false;
    loop {
        tokio::select! {
            _ = &mut *stop => return Exit::Stopped,
            _ = flush.tick() => feed.flush(),
            Ok(()) = selected.changed() => {
                selected.mark_unchanged();
                match sync_or_stop(stream, feed, cursor, stop).await {
                    None => return Exit::Stopped,
                    Some(Err(error)) => return Exit::Lost(error),
                    Some(Ok(())) => {}
                }
            }
            () = wait_until(refresh_at) => {
                let Some(sso) = sso.as_deref_mut() else {
                    refresh_at = None;
                    continue;
                };
                let expires_at = sso.deadlines.map(|d| d.expires_at);
                match renew_or_stop(sso, adapter, stop).await {
                    None => return Exit::Stopped,
                    Some(Ok(())) => refresh_at = sso.deadlines.map(|d| d.refresh_at),
                    Some(Err(error)) if error.code.retryable() => {
                        let retry = Instant::now() + REFRESH_RETRY;
                        if expires_at.is_some_and(|at| retry < at) {
                            refresh_at = Some(retry);
                        } else {
                            return Exit::Lost(GatewayError::new(
                                ErrorCode::AuthTokenExpired,
                                format!(
                                    "срок действия токена истёк: обновить не удалось ({})",
                                    error.message
                                ),
                            ));
                        }
                    }
                    Some(Err(error)) => return Exit::Lost(error),
                }
            }
            _ = ticker.tick() => {
                missed = if pending.is_empty() { 0 } else { missed + 1 };
                if missed >= MISSED_HEARTBEATS_LIMIT {
                    return Exit::Lost(GatewayError::new(
                        ErrorCode::HeartbeatTimeout,
                        format!(
                            "{MISSED_HEARTBEATS_LIMIT} heartbeat подряд без ответа \
                             (интервал {} с)",
                            interval.as_secs()
                        ),
                    ));
                }
                match stream.ping().await {
                    Ok(id) => pending.push_back((id, Instant::now())),
                    Err(error) => return Exit::Lost(error),
                }
            }
            message = stream.next() => match message {
                None => {
                    return Exit::Lost(GatewayError::new(
                        ErrorCode::ConnectionLost,
                        "шлюз закрыл поток событий",
                    ));
                }
                Some(Err(error)) if error.code == ErrorCode::AuthTokenExpired => {
                    // Шлюз закрыл поток из-за истёкшего токена: обновить и
                    // переоткрыть поток повторным подключением.
                    let Some(sso) = sso.as_deref_mut() else {
                        return Exit::Lost(error);
                    };
                    return match renew_or_stop(sso, adapter, stop).await {
                        None => Exit::Stopped,
                        Some(Ok(())) => Exit::Lost(GatewayError::new(
                            ErrorCode::ConnectionLost,
                            "токен обновлён после ответа AUTH_TOKEN_EXPIRED, поток переоткрывается",
                        )),
                        Some(Err(refresh)) => Exit::Lost(refresh),
                    };
                }
                Some(Err(error)) => return Exit::Lost(error),
                Some(Ok(StreamMessage::Pong { reply_to })) => {
                    // Ответ на любой из ожидающих ping подтверждает и более ранние.
                    let Some(index) = pending.iter().position(|(id, _)| *id == reply_to) else {
                        continue;
                    };
                    let sent = pending[index].1;
                    pending.drain(..=index);
                    missed = 0;
                    let high = threshold.is_some_and(|limit| sent.elapsed() > limit);
                    if high != degraded {
                        degraded = high;
                        let step = if high { Step::LatencyHigh } else { Step::LatencyNormal };
                        reporter.send(step).await;
                    }
                }
                Some(Ok(StreamMessage::Event(event))) => {
                    let full = {
                        let mut state = feed.feed();
                        state.event(event);
                        state.pending() >= FEED_BATCH_MAX
                    };
                    if full {
                        feed.flush();
                    }
                }
                Some(Ok(StreamMessage::Gap(gap))) => feed.feed().gap(&gap),
                // Подтверждения подписок обрабатывает `sync_topics`; ошибки без
                // `replyTo` и неизвестные сообщения поток не прерывают.
                Some(Ok(_)) => {}
            },
        }
    }
}
