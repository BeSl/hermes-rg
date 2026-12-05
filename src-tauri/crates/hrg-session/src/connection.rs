//! Попытка подключения и контроль активности установленного соединения.
//!
//! Задача сообщает actor'у шаги через канал с номером попытки; actor
//! отбрасывает шаги прерванных попыток. Остановка — сигналом `stop`:
//! задача прекращает подключение или штатно закрывает поток.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use hrg_core::ErrorCode;
use hrg_gateway::{
    Credentials, EventStream, GatewayAdapter, GatewayError, Heartbeat, StreamMessage,
};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, MissedTickBehavior};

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
    Authenticated { gateway_version: String },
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
    pub credentials: Option<Credentials>,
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
        credentials,
        progress,
        mut stop,
    } = attempt;
    let reporter = Reporter {
        attempt,
        tx: progress,
    };
    let establish = async {
        let capabilities = adapter.capabilities().await?;
        reporter.send(Step::TransportReady).await;
        if let Some(credentials) = credentials {
            adapter.authenticate(credentials).await?;
        }
        let handshake = adapter.connect().await?;
        let stream = adapter.open_stream().await?;
        Ok::<_, GatewayError>((capabilities.heartbeat, handshake.gateway_version, stream))
    };
    let (heartbeat, gateway_version, mut stream) = tokio::select! {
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
    reporter.send(Step::Authenticated { gateway_version }).await;
    match watch(stream.as_mut(), heartbeat, &reporter, &mut stop).await {
        Exit::Stopped => {
            // Обрыв при закрытии не важен: сессия уже `disconnected`.
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, stream.close()).await;
        }
        Exit::Lost(error) => reporter.send(Step::Lost(error)).await,
    }
}

enum Exit {
    Stopped,
    Lost(GatewayError),
}

/// Heartbeat и чтение потока: задержка ответа выше порога шлюза — `degraded`,
/// [`MISSED_HEARTBEATS_LIMIT`] ping подряд без ответа — `HEARTBEAT_TIMEOUT`.
async fn watch(
    stream: &mut dyn EventStream,
    params: Heartbeat,
    reporter: &Reporter,
    stop: &mut oneshot::Receiver<()>,
) -> Exit {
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
                // События и подписки на темы — задача 5.8.
                Some(Ok(_)) => {}
            },
        }
    }
}
