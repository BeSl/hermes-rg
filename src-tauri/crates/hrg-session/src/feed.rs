//! Лента событий сессии (spec `event-stream`, design.md D3).
//!
//! [`Feed`] — чистая логика без ввода-вывода: последний полученный `sequence`
//! каждой темы (cursor), отбрасывание дубликатов, маркеры разрыва, кольцевой
//! буфер на [`FEED_CAPACITY`] записей и накопление пачки для UI.
//!
//! Правила:
//! - подписка без cursor начинается с текущей позиции шлюза (`sequence` из
//!   подтверждения);
//! - после переподключения тема запрашивается с последнего полученного
//!   `sequence` (если шлюз поддерживает cursor); пришедшее повторно
//!   отбрасывается;
//! - `gap` шлюза (`CURSOR_EXPIRED`) становится записью-маркером «Пропущены
//!   события с … по …»; так же отмечается дыра в номерах, о которой шлюз не
//!   сообщил, и пропуск при переподписке к шлюзу без cursor;
//! - данные события обезличиваются до попадания в буфер (`hrg-redact`).
//!
//! [`FeedShared`] — общая для ручки сессии и задачи подключения обёртка:
//! выбранные оператором темы и приёмники пачек ([`FeedSink`]). Пачка уходит
//! раз в [`FEED_FLUSH_INTERVAL`] или по [`FEED_BATCH_MAX`] записей; Tauri-хост
//! передаёт её в `tauri::ipc::Channel`, а историю UI читает страницами
//! ([`Feed::page`]).

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

pub use hrg_gateway::{Event, Gap};
use hrg_gateway::{TopicCursor, TopicSequence};
use hrg_redact::Redactor;
use serde::Serialize;
use tokio::sync::watch;

use crate::filter::{FeedFilter, SearchIndex};

/// Сколько последних записей хранит лента сессии.
pub const FEED_CAPACITY: usize = 100_000;
/// Наибольший размер пачки для UI.
pub const FEED_BATCH_MAX: usize = 500;
/// Как часто неполная пачка уходит в UI.
pub const FEED_FLUSH_INTERVAL: Duration = Duration::from_millis(75);
/// Наибольший размер страницы истории.
pub const FEED_PAGE_MAX: usize = 5_000;

/// Содержимое записи ленты.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum FeedItem {
    /// Событие шлюза (данные обезличены).
    Event(Event),
    /// Маркер разрыва: события темы с `fromSequence` по `toSequence` недоступны.
    Gap(Gap),
}

/// Запись ленты.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FeedEntry {
    /// Номер записи в ленте сессии: растёт на 1, не повторяется.
    pub id: u64,
    /// Содержимое.
    #[serde(flatten)]
    pub item: FeedItem,
}

/// Счётчики ленты.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedStats {
    /// Принято событий.
    pub received: u64,
    /// Отброшено дубликатов.
    pub duplicates: u64,
    /// Маркеров разрыва.
    pub gaps: u64,
    /// Записей в буфере.
    pub buffered: usize,
    /// Вытеснено из буфера.
    pub evicted: u64,
}

/// Пачка новых записей для UI.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedBatch {
    /// Записи по порядку `id`.
    pub entries: Vec<FeedEntry>,
    /// Счётчики после пачки.
    pub stats: FeedStats,
}

/// Страница истории ленты.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedPage {
    /// Записи по порядку `id`.
    pub entries: Vec<FeedEntry>,
    /// `id` самой старой записи в буфере; `None` — буфер пуст.
    pub oldest_id: Option<u64>,
    /// `id`, который получит следующая запись.
    pub next_id: u64,
}

/// Лента сессии.
#[derive(Debug)]
pub struct Feed {
    capacity: usize,
    entries: VecDeque<FeedEntry>,
    /// Данные для фильтра; `index[i]` относится к `entries[i]`.
    index: VecDeque<SearchIndex>,
    pending: Vec<FeedEntry>,
    next_id: u64,
    /// Тема → последний полученный (или пропущенный) `sequence`.
    cursors: HashMap<String, u64>,
    /// Темы, подписка на которые подтверждена в текущем потоке.
    active: BTreeSet<String>,
    stats: FeedStats,
    redactor: Redactor,
}

impl Default for Feed {
    fn default() -> Self {
        Self::new(FEED_CAPACITY)
    }
}

impl Feed {
    /// Пустая лента на `capacity` записей (не меньше одной).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: VecDeque::new(),
            index: VecDeque::new(),
            pending: Vec::new(),
            next_id: 1,
            cursors: HashMap::new(),
            active: BTreeSet::new(),
            stats: FeedStats::default(),
            redactor: Redactor::with_base_fields(),
        }
    }

    /// Последний полученный `sequence` темы.
    #[must_use]
    pub fn cursor(&self, topic: &str) -> Option<u64> {
        self.cursors.get(topic).copied()
    }

    /// Темы, подписка на которые подтверждена в текущем потоке.
    #[must_use]
    pub const fn active(&self) -> &BTreeSet<String> {
        &self.active
    }

    /// Позиция для подписки на тему: после последнего полученного `sequence`,
    /// если он есть и шлюз поддерживает cursor, иначе текущая позиция.
    #[must_use]
    pub fn resume(&self, topic: &str, cursor_supported: bool) -> TopicCursor {
        match self.cursors.get(topic) {
            Some(&last) if cursor_supported => TopicCursor::after(topic, last),
            _ => TopicCursor::live(topic),
        }
    }

    /// Шлюз подтвердил подписку. `requested` — запрос подписки.
    pub fn subscribed(&mut self, confirmed: &[TopicSequence], requested: &[TopicCursor]) {
        for TopicSequence { topic, sequence } in confirmed {
            let with_cursor = requested
                .iter()
                .any(|r| r.topic == *topic && r.cursor.is_some());
            self.active.insert(topic.clone());
            match self.cursors.get(topic).copied() {
                // Повтор или `gap` придут следом.
                Some(_) if with_cursor => {}
                // Шлюз без cursor: всё между прошлым и текущим потеряно.
                Some(last) if *sequence > last => {
                    self.push_gap(topic, last + 1, *sequence);
                    self.cursors.insert(topic.clone(), *sequence);
                }
                Some(_) => {}
                None => {
                    self.cursors.insert(topic.clone(), *sequence);
                }
            }
        }
    }

    /// Оставляет только темы `keep`: позиции остальных забываются (оператор
    /// снял выбор или темы нет в каталоге шлюза). Возвращает темы с
    /// подтверждённой подпиской, от которых нужно отписаться в потоке.
    pub fn retain(&mut self, keep: &BTreeSet<String>) -> Vec<String> {
        self.cursors.retain(|topic, _| keep.contains(topic));
        let removed: Vec<String> = self
            .active
            .iter()
            .filter(|topic| !keep.contains(*topic))
            .cloned()
            .collect();
        for topic in &removed {
            self.active.remove(topic);
        }
        removed
    }

    /// Поток закрыт: подписки нужно восстановить, позиции сохраняются.
    pub fn disconnected(&mut self) {
        self.active.clear();
    }

    /// Событие потока. `false` — отброшено (дубликат или тема без подписки).
    pub fn event(&mut self, mut event: Event) -> bool {
        if !self.active.contains(&event.topic) {
            return false;
        }
        let Some(last) = self.cursors.get(&event.topic).copied() else {
            return false;
        };
        if event.sequence <= last {
            self.stats.duplicates += 1;
            return false;
        }
        if event.sequence > last + 1 {
            // Шлюз пропустил номера, не прислав `gap`.
            self.push_gap(&event.topic, last + 1, event.sequence - 1);
        }
        self.cursors.insert(event.topic.clone(), event.sequence);
        self.redactor.redact_json(&mut event.data);
        if let Some(request_id) = &mut event.request_id {
            *request_id = hrg_redact::redact_text(request_id).into_owned();
        }
        self.stats.received += 1;
        self.push(FeedItem::Event(event));
        true
    }

    /// Пропуск событий от шлюза (`CURSOR_EXPIRED`).
    pub fn gap(&mut self, gap: &Gap) {
        if !self.active.contains(&gap.topic) {
            return;
        }
        let last = self.cursors.get(&gap.topic).copied().unwrap_or(0);
        if gap.to_sequence <= last {
            return;
        }
        let from = gap.from_sequence.max(last + 1);
        self.push_gap(&gap.topic, from, gap.to_sequence);
        self.cursors.insert(gap.topic.clone(), gap.to_sequence);
    }

    fn push_gap(&mut self, topic: &str, from_sequence: u64, to_sequence: u64) {
        self.stats.gaps += 1;
        self.push(FeedItem::Gap(Gap {
            topic: topic.to_owned(),
            from_sequence,
            to_sequence,
        }));
    }

    fn push(&mut self, item: FeedItem) {
        let entry = FeedEntry {
            id: self.next_id,
            item,
        };
        self.next_id += 1;
        self.index.push_back(SearchIndex::of(&entry.item));
        self.pending.push(entry.clone());
        self.entries.push_back(entry);
        while self.entries.len() > self.capacity {
            self.entries.pop_front();
            self.index.pop_front();
            self.stats.evicted += 1;
        }
    }

    /// `id` записей буфера, подходящих под фильтр, по порядку.
    #[must_use]
    pub fn query(&self, filter: &FeedFilter) -> Vec<u64> {
        if filter.is_empty() {
            return self.entries.iter().map(|e| e.id).collect();
        }
        let matcher = filter.matcher();
        self.entries
            .iter()
            .zip(&self.index)
            .filter(|(entry, index)| matcher.matches(&entry.item, index))
            .map(|(entry, _)| entry.id)
            .collect()
    }

    /// Записи с данными `id` в порядке запроса (не больше [`FEED_PAGE_MAX`]);
    /// вытесненные и несуществующие пропускаются.
    #[must_use]
    pub fn entries_by_id(&self, ids: &[u64]) -> Vec<FeedEntry> {
        let Some(oldest) = self.entries.front().map(|e| e.id) else {
            return Vec::new();
        };
        ids.iter()
            .take(FEED_PAGE_MAX)
            .filter_map(|&id| {
                let offset = usize::try_from(id.checked_sub(oldest)?).ok()?;
                self.entries.get(offset).cloned()
            })
            .collect()
    }

    /// Записей, ещё не отданных пачкой.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Забирает накопленные записи пачкой (до [`FEED_BATCH_MAX`]).
    pub fn take_batch(&mut self) -> Option<FeedBatch> {
        if self.pending.is_empty() {
            return None;
        }
        let count = self.pending.len().min(FEED_BATCH_MAX);
        let entries = self.pending.drain(..count).collect();
        Some(FeedBatch {
            entries,
            stats: self.stats(),
        })
    }

    /// Счётчики.
    #[must_use]
    pub fn stats(&self) -> FeedStats {
        FeedStats {
            buffered: self.entries.len(),
            ..self.stats
        }
    }

    /// До `limit` (не больше [`FEED_PAGE_MAX`]) записей начиная с `from_id`;
    /// вытесненные пропускаются.
    #[must_use]
    pub fn page(&self, from_id: u64, limit: usize) -> FeedPage {
        let oldest_id = self.entries.front().map(|e| e.id);
        let skip = oldest_id.map_or(0, |oldest| {
            usize::try_from(from_id.saturating_sub(oldest)).unwrap_or(usize::MAX)
        });
        FeedPage {
            entries: self
                .entries
                .iter()
                .skip(skip)
                .take(limit.min(FEED_PAGE_MAX))
                .cloned()
                .collect(),
            oldest_id,
            next_id: self.next_id,
        }
    }
}

/// Приёмник пачек; `false` — приёмник закрыт и удаляется.
pub type FeedSink = Box<dyn FnMut(&FeedBatch) -> bool + Send>;

/// Лента, выбранные темы и приёмники пачек одной сессии.
pub(crate) struct FeedShared {
    feed: Mutex<Feed>,
    sinks: Mutex<Vec<FeedSink>>,
    topics: watch::Sender<BTreeSet<String>>,
    /// Темы из каталога шлюза (последнее подключение).
    catalog: Mutex<Vec<String>>,
}

impl fmt::Debug for FeedShared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FeedShared")
            .field("feed", &self.feed)
            .field("sinks", &lock(&self.sinks).len())
            .field("topics", &*self.topics.borrow())
            .finish()
    }
}

impl FeedShared {
    pub(crate) fn new() -> Self {
        Self {
            feed: Mutex::new(Feed::default()),
            sinks: Mutex::new(Vec::new()),
            topics: watch::Sender::new(BTreeSet::new()),
            catalog: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn set_catalog(&self, topics: Vec<String>) {
        *lock(&self.catalog) = topics;
    }

    pub(crate) fn catalog(&self) -> Vec<String> {
        lock(&self.catalog).clone()
    }

    pub(crate) fn feed(&self) -> MutexGuard<'_, Feed> {
        lock(&self.feed)
    }

    pub(crate) fn set_topics(&self, topics: BTreeSet<String>) {
        self.topics.send_if_modified(|current| {
            let changed = *current != topics;
            *current = topics;
            changed
        });
    }

    pub(crate) fn topics(&self) -> BTreeSet<String> {
        self.topics.borrow().clone()
    }

    pub(crate) fn watch_topics(&self) -> watch::Receiver<BTreeSet<String>> {
        self.topics.subscribe()
    }

    pub(crate) fn attach(&self, sink: FeedSink) {
        lock(&self.sinks).push(sink);
    }

    /// Отдаёт накопленное приёмникам пачками по порядку.
    pub(crate) fn flush(&self) {
        // Приёмники заблокированы на всё время, чтобы пачки не обгоняли друг друга.
        let mut sinks = lock(&self.sinks);
        while let Some(batch) = self.feed().take_batch() {
            sinks.retain_mut(|sink| sink(&batch));
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn event(topic: &str, sequence: u64) -> Event {
        Event {
            topic: topic.to_owned(),
            sequence,
            time: "2026-12-05T00:00:00Z".to_owned(),
            source: None,
            level: None,
            request_id: None,
            data: json!({ "message": format!("#{sequence}") }),
        }
    }

    fn sequences(feed: &Feed) -> Vec<String> {
        feed.page(0, FEED_PAGE_MAX)
            .entries
            .iter()
            .map(|e| match &e.item {
                FeedItem::Event(ev) => ev.sequence.to_string(),
                FeedItem::Gap(g) => format!("gap {}-{}", g.from_sequence, g.to_sequence),
            })
            .collect()
    }

    fn live(feed: &mut Feed, topic: &str, current: u64) {
        let request = [feed.resume(topic, true)];
        feed.subscribed(
            &[TopicSequence {
                topic: topic.to_owned(),
                sequence: current,
            }],
            &request,
        );
    }

    #[test]
    fn live_subscription_starts_at_current_position() {
        let mut feed = Feed::new(10);
        assert_eq!(feed.resume("logs", true), TopicCursor::live("logs"));
        live(&mut feed, "logs", 1042);
        assert!(!feed.event(event("logs", 1042)));
        assert!(feed.event(event("logs", 1043)));
        assert_eq!(sequences(&feed), ["1043"]);
        assert_eq!(feed.stats().duplicates, 1);
    }

    #[test]
    fn resume_requests_after_last_and_drops_duplicates() {
        let mut feed = Feed::new(10);
        live(&mut feed, "logs", 1040);
        feed.event(event("logs", 1041));
        feed.event(event("logs", 1042));
        feed.disconnected();
        assert!(!feed.event(event("logs", 1043)), "тема без подписки");

        let request = [feed.resume("logs", true)];
        assert_eq!(request[0], TopicCursor::after("logs", 1042));
        feed.subscribed(
            &[TopicSequence {
                topic: "logs".to_owned(),
                sequence: 1045,
            }],
            &request,
        );
        for sequence in [1042, 1043, 1044, 1043, 1045] {
            feed.event(event("logs", sequence));
        }
        assert_eq!(sequences(&feed), ["1041", "1042", "1043", "1044", "1045"]);
        assert_eq!(feed.stats().duplicates, 2);
        assert_eq!(feed.stats().gaps, 0);
    }

    #[test]
    fn expired_cursor_becomes_gap_marker() {
        let mut feed = Feed::new(10);
        live(&mut feed, "logs", 5);
        feed.event(event("logs", 6));
        feed.disconnected();
        let request = [feed.resume("logs", true)];
        feed.subscribed(
            &[TopicSequence {
                topic: "logs".to_owned(),
                sequence: 9,
            }],
            &request,
        );
        let gap = Gap {
            topic: "logs".to_owned(),
            from_sequence: 7,
            to_sequence: 9,
        };
        feed.gap(&gap);
        feed.gap(&gap);
        feed.event(event("logs", 10));
        assert_eq!(sequences(&feed), ["6", "gap 7-9", "10"]);
        assert_eq!(feed.cursor("logs"), Some(10));
    }

    #[test]
    fn without_cursor_support_resubscription_marks_gap() {
        let mut feed = Feed::new(10);
        live(&mut feed, "logs", 1);
        feed.event(event("logs", 2));
        feed.disconnected();
        let request = [feed.resume("logs", false)];
        assert_eq!(request[0], TopicCursor::live("logs"));
        feed.subscribed(
            &[TopicSequence {
                topic: "logs".to_owned(),
                sequence: 5,
            }],
            &request,
        );
        feed.event(event("logs", 6));
        assert_eq!(sequences(&feed), ["2", "gap 3-5", "6"]);
    }

    #[test]
    fn unannounced_hole_is_marked() {
        let mut feed = Feed::new(10);
        live(&mut feed, "logs", 0);
        feed.event(event("logs", 1));
        feed.event(event("logs", 4));
        assert_eq!(sequences(&feed), ["1", "gap 2-3", "4"]);
    }

    #[test]
    fn unsubscribe_forgets_position() {
        let mut feed = Feed::new(10);
        live(&mut feed, "logs", 3);
        live(&mut feed, "health", 7);
        let keep = BTreeSet::from(["health".to_owned()]);
        assert_eq!(feed.retain(&keep), ["logs"]);
        assert_eq!(feed.cursor("logs"), None);
        assert_eq!(feed.cursor("health"), Some(7));
        assert!(!feed.event(event("logs", 4)));
        assert_eq!(feed.resume("logs", true), TopicCursor::live("logs"));
    }

    #[test]
    fn data_is_redacted() {
        let mut feed = Feed::new(10);
        live(&mut feed, "logs", 0);
        let mut e = event("logs", 1);
        e.data = json!({
            "message": "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.abc",
            "password": "hunter2",
        });
        feed.event(e);
        let page = feed.page(0, 1);
        let FeedItem::Event(stored) = &page.entries[0].item else {
            panic!("ожидалось событие");
        };
        assert_eq!(stored.data["message"], "Authorization: [REDACTED]");
        assert_eq!(stored.data["password"], "[REDACTED]");
    }

    #[test]
    fn ring_buffer_keeps_last_capacity_entries() {
        let mut feed = Feed::default();
        live(&mut feed, "logs", 0);
        let total = FEED_CAPACITY as u64 + 2_500;
        for sequence in 1..=total {
            feed.event(event("logs", sequence));
        }
        let stats = feed.stats();
        assert_eq!(stats.buffered, FEED_CAPACITY);
        assert_eq!(stats.evicted, 2_500);
        assert_eq!(stats.received, total);
        let page = feed.page(0, 2);
        assert_eq!(page.oldest_id, Some(2_501));
        assert_eq!(page.entries[0].id, 2_501);
        assert_eq!(page.next_id, total + 1);
        let tail = feed.page(total, 10);
        assert_eq!(tail.entries.len(), 1);
        assert_eq!(tail.entries[0].id, total);
    }

    #[test]
    fn batches_are_bounded_and_ordered() {
        let mut feed = Feed::new(10_000);
        live(&mut feed, "logs", 0);
        for sequence in 1..=1_200 {
            feed.event(event("logs", sequence));
        }
        let mut ids = Vec::new();
        let mut sizes = Vec::new();
        while let Some(batch) = feed.take_batch() {
            sizes.push(batch.entries.len());
            ids.extend(batch.entries.iter().map(|e| e.id));
        }
        assert_eq!(sizes, [500, 500, 200]);
        assert_eq!(ids, (1..=1_200).collect::<Vec<_>>());
        assert_eq!(feed.pending(), 0);
    }

    #[test]
    fn batch_serializes_for_ui() {
        let mut feed = Feed::new(10);
        live(&mut feed, "logs", 0);
        feed.event(event("logs", 1));
        feed.gap(&Gap {
            topic: "logs".to_owned(),
            from_sequence: 2,
            to_sequence: 3,
        });
        let batch = feed.take_batch().expect("пачка");
        let json = serde_json::to_value(&batch).expect("serialize");
        assert_eq!(json["entries"][0]["kind"], "event");
        assert_eq!(json["entries"][0]["id"], 1);
        assert_eq!(json["entries"][0]["sequence"], 1);
        assert_eq!(json["entries"][1]["kind"], "gap");
        assert_eq!(json["entries"][1]["fromSequence"], 2);
        assert_eq!(json["stats"]["received"], 1);
        assert_eq!(json["stats"]["gaps"], 1);
    }
}
