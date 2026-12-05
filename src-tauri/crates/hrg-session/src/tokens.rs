//! Токены корпоративного SSO сессии и их обновление (spec `credential-storage`,
//! «Автоматическое обновление токена»).
//!
//! [`TokenManager`] хранит текущие токены профиля и выполняет обновление по
//! refresh-токену. Параллельные вызовы [`TokenManager::refresh`] с одним и
//! тем же поколением токенов получают результат одного обновления: первый
//! вызов обновляет под блокировкой, остальные видят новое поколение и
//! возвращают его без запроса к IdP. Отказ IdP запоминается: повторные
//! вызовы возвращают ту же ошибку без запросов, пока оператор не войдёт
//! заново ([`TokenManager::reset`]) — зацикливания нет.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use hrg_gateway::{GatewayError, OidcTokens, TokenRefresher};
use tokio::sync::{Mutex, watch};
use tokio::time::Instant;

/// За сколько до истечения access-токена его обновлять.
pub const REFRESH_MARGIN: Duration = Duration::from_secs(60);
/// Через сколько повторить обновление, если IdP был недоступен.
pub const REFRESH_RETRY: Duration = Duration::from_secs(10);

/// Текущие токены и их поколение.
#[derive(Debug)]
struct Current {
    tokens: OidcTokens,
    /// Растёт с каждым обновлением и новым входом.
    generation: u64,
    /// Неповторяемый отказ обновления; сбрасывается новым входом.
    failure: Option<GatewayError>,
}

/// Токены SSO профиля с единым обновлением для параллельных запросов.
#[derive(Debug)]
pub struct TokenManager {
    refresher: Arc<dyn TokenRefresher>,
    current: Mutex<Current>,
    updates: watch::Sender<OidcTokens>,
}

impl TokenManager {
    /// Токены после входа и способ их обновления.
    #[must_use]
    pub fn new(tokens: OidcTokens, refresher: Arc<dyn TokenRefresher>) -> Self {
        let (updates, _) = watch::channel(tokens.clone());
        Self {
            refresher,
            current: Mutex::new(Current {
                tokens,
                generation: 0,
                failure: None,
            }),
            updates,
        }
    }

    /// Текущие токены и их поколение.
    pub async fn tokens(&self) -> (OidcTokens, u64) {
        let current = self.current.lock().await;
        (current.tokens.clone(), current.generation)
    }

    /// Новые токены после каждого обновления и входа — чтобы приложение
    /// сохранило их в хранилище секретов.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<OidcTokens> {
        self.updates.subscribe()
    }

    /// Токены нового входа: сбрасывает запомненный отказ.
    pub async fn reset(&self, tokens: OidcTokens) {
        let mut current = self.current.lock().await;
        current.tokens = tokens.clone();
        current.generation += 1;
        current.failure = None;
        self.updates.send_replace(tokens);
    }

    /// Обновляет токены поколения `seen`. Если их уже обновил другой вызов,
    /// возвращает новые без запроса к IdP.
    ///
    /// # Errors
    /// Ошибка [`TokenRefresher::refresh`]; неповторяемая запоминается и
    /// возвращается следующим вызовам до [`TokenManager::reset`].
    pub async fn refresh(&self, seen: u64) -> Result<(OidcTokens, u64), GatewayError> {
        // Блокировка удерживается на время запроса к IdP: параллельные вызовы
        // ждут его итога.
        let mut current = self.current.lock().await;
        if let Some(failure) = &current.failure {
            return Err(failure.clone());
        }
        if current.generation != seen {
            return Ok((current.tokens.clone(), current.generation));
        }
        match self.refresher.refresh(&current.tokens).await {
            Ok(tokens) => {
                current.tokens = tokens.clone();
                current.generation += 1;
                self.updates.send_replace(tokens.clone());
                Ok((tokens, current.generation))
            }
            Err(error) => {
                if !error.code.retryable() {
                    current.failure = Some(error.clone());
                }
                Err(error)
            }
        }
    }
}

/// Сроки токенов в часах tokio (их можно остановить в тестах).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Deadlines {
    /// Когда обновлять: за [`REFRESH_MARGIN`] до истечения.
    pub refresh_at: Instant,
    /// Когда access-токен истекает.
    pub expires_at: Instant,
}

impl Deadlines {
    /// `None` — срок токена неизвестен, плановое обновление не нужно.
    pub fn of(tokens: &OidcTokens) -> Option<Self> {
        let left = tokens
            .expires_at?
            .duration_since(SystemTime::now())
            .unwrap_or(Duration::ZERO);
        let now = Instant::now();
        Some(Self {
            refresh_at: now + left.saturating_sub(REFRESH_MARGIN),
            expires_at: now + left,
        })
    }
}
