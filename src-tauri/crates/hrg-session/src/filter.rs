//! Фильтр ленты (spec `event-stream`, «Фильтрация и поиск»; design.md D3).
//!
//! Фильтр применяется в Rust к буферу ленты: тема (экраны событий и логов),
//! уровень, источник, диапазон времени, request ID и подстрока текста без
//! учёта регистра. Пустое условие ничего не ограничивает. Время записи и текст
//! для поиска ([`SearchIndex`]) вычисляются один раз при добавлении записи,
//! после обезличивания: найти скрытое значение поиском нельзя.
//!
//! Маркер разрыва проходит фильтр, если подходит его тема: он сообщает, что
//! часть событий (возможно, искомых) недоступна.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use hrg_gateway::Level;
use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::feed::FeedItem;

/// Условия фильтра ленты.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct FeedFilter {
    /// Темы; пусто — все.
    pub topics: BTreeSet<String>,
    /// Уровни; пусто — все. Событие без уровня проходит только без условия.
    pub levels: BTreeSet<Level>,
    /// Источники (точное совпадение); пусто — все.
    pub sources: BTreeSet<String>,
    /// Не раньше (мс с начала эпохи Unix, включительно).
    pub from_ms: Option<i64>,
    /// Не позже (мс с начала эпохи Unix, включительно).
    pub to_ms: Option<i64>,
    /// Request ID (точное совпадение).
    pub request_id: Option<String>,
    /// Подстрока текста события без учёта регистра.
    pub text: Option<String>,
}

impl FeedFilter {
    /// Фильтр ничего не ограничивает.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.topics.is_empty()
            && self.levels.is_empty()
            && self.sources.is_empty()
            && self.from_ms.is_none()
            && self.to_ms.is_none()
            && non_blank(self.request_id.as_deref()).is_none()
            && non_blank(self.text.as_deref()).is_none()
    }

    pub(crate) fn matcher(&self) -> Matcher<'_> {
        Matcher {
            filter: self,
            request_id: non_blank(self.request_id.as_deref()),
            needle: non_blank(self.text.as_deref()).map(str::to_lowercase),
        }
    }
}

fn non_blank(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|v| !v.is_empty())
}

/// Фильтр, подготовленный к проверке многих записей.
pub(crate) struct Matcher<'a> {
    filter: &'a FeedFilter,
    request_id: Option<&'a str>,
    needle: Option<String>,
}

impl Matcher<'_> {
    pub(crate) fn matches(&self, item: &FeedItem, index: &SearchIndex) -> bool {
        let f = self.filter;
        match item {
            FeedItem::Gap(gap) => f.topics.is_empty() || f.topics.contains(&gap.topic),
            FeedItem::Event(event) => {
                (f.topics.is_empty() || f.topics.contains(&event.topic))
                    && (f.levels.is_empty()
                        || event.level.is_some_and(|level| f.levels.contains(&level)))
                    && (f.sources.is_empty()
                        || event
                            .source
                            .as_ref()
                            .is_some_and(|source| f.sources.contains(source)))
                    && self
                        .request_id
                        .is_none_or(|id| event.request_id.as_deref() == Some(id))
                    && self.in_range(index.time_ms)
                    && self
                        .needle
                        .as_deref()
                        .is_none_or(|needle| index.text.contains(needle))
            }
        }
    }

    fn in_range(&self, time_ms: Option<i64>) -> bool {
        let (from, to) = (self.filter.from_ms, self.filter.to_ms);
        if from.is_none() && to.is_none() {
            return true;
        }
        // Запись без разборчивого времени не попадает ни в какой диапазон.
        time_ms.is_some_and(|t| from.is_none_or(|from| t >= from) && to.is_none_or(|to| t <= to))
    }
}

/// Данные записи для фильтра, вычисленные при добавлении.
#[derive(Debug, Clone, Default)]
pub(crate) struct SearchIndex {
    /// Время события (мс с начала эпохи Unix), если оно в формате RFC 3339.
    time_ms: Option<i64>,
    /// Строки и числа из данных события в нижнем регистре, через перевод строки.
    text: Box<str>,
}

impl SearchIndex {
    pub(crate) fn of(item: &FeedItem) -> Self {
        match item {
            FeedItem::Gap(_) => Self::default(),
            FeedItem::Event(event) => {
                let mut text = String::new();
                collect_text(&event.data, &mut text);
                Self {
                    time_ms: parse_time(&event.time),
                    text: text.to_lowercase().into_boxed_str(),
                }
            }
        }
    }
}

/// Время RFC 3339 в мс с начала эпохи Unix.
pub(crate) fn parse_time(time: &str) -> Option<i64> {
    let parsed = OffsetDateTime::parse(time, &Rfc3339).ok()?;
    i64::try_from(parsed.unix_timestamp_nanos() / 1_000_000).ok()
}

fn collect_text(value: &Value, out: &mut String) {
    match value {
        Value::String(text) => {
            out.push_str(text);
            out.push('\n');
        }
        Value::Number(number) => {
            // Запись в String не завершается ошибкой.
            let _ = writeln!(out, "{number}");
        }
        Value::Array(items) => items.iter().for_each(|item| collect_text(item, out)),
        Value::Object(fields) => fields.values().for_each(|field| collect_text(field, out)),
        Value::Bool(_) | Value::Null => {}
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use hrg_gateway::TopicSequence;
    use serde_json::json;

    use super::*;
    use crate::feed::{Event, Feed, Gap};

    type Row = (
        &'static str,
        Option<Level>,
        Option<&'static str>,
        Option<&'static str>,
        &'static str,
        Value,
    );

    /// Записи 1–4 — события, 5 — маркер разрыва темы `logs`.
    fn feed() -> Feed {
        let mut feed = Feed::new(100);
        feed.subscribed(
            &["logs", "events"].map(|topic| TopicSequence {
                topic: topic.to_owned(),
                sequence: 0,
            }),
            &[],
        );
        let rows: [Row; 4] = [
            (
                "logs",
                Some(Level::Info),
                Some("api"),
                Some("req-1"),
                "2026-12-05T10:00:00Z",
                json!({ "message": "Queue ORDERS purged", "code": 42 }),
            ),
            (
                "logs",
                Some(Level::Error),
                Some("worker"),
                Some("req-2"),
                "2026-12-05T10:05:00+03:00",
                json!({ "message": "Disk full on node-7", "password": "hunter2" }),
            ),
            ("logs", None, None, None, "not a time", json!("plain line")),
            (
                "events",
                Some(Level::Warn),
                Some("api"),
                Some("req-1"),
                "2026-12-05T11:00:00.500Z",
                json!({ "status": ["degraded", true, null], "type": { "nested": 1 } }),
            ),
        ];
        let mut sequences: HashMap<&str, u64> = HashMap::new();
        for (topic, level, source, request_id, time, data) in rows {
            let sequence = sequences.entry(topic).or_default();
            *sequence += 1;
            assert!(feed.event(Event {
                topic: topic.to_owned(),
                sequence: *sequence,
                time: time.to_owned(),
                source: source.map(str::to_owned),
                level,
                request_id: request_id.map(str::to_owned),
                data,
            }));
        }
        feed.gap(&Gap {
            topic: "logs".to_owned(),
            from_sequence: 4,
            to_sequence: 6,
        });
        feed
    }

    fn ms(time: &str) -> i64 {
        parse_time(time).expect("время RFC 3339")
    }

    fn query(filter: FeedFilter) -> Vec<u64> {
        feed().query(&filter)
    }

    #[test]
    fn empty_filter_keeps_everything() {
        let filter = FeedFilter {
            request_id: Some("  ".to_owned()),
            text: Some(String::new()),
            ..FeedFilter::default()
        };
        assert!(filter.is_empty());
        assert_eq!(query(filter), [1, 2, 3, 4, 5]);
    }

    #[test]
    fn filters_by_topic_level_and_source() {
        let topics = FeedFilter {
            topics: BTreeSet::from(["events".to_owned()]),
            ..FeedFilter::default()
        };
        assert_eq!(query(topics), [4]);
        let levels = FeedFilter {
            levels: BTreeSet::from([Level::Warn, Level::Error]),
            ..FeedFilter::default()
        };
        assert_eq!(query(levels), [2, 4, 5]);
        let sources = FeedFilter {
            sources: BTreeSet::from(["api".to_owned()]),
            ..FeedFilter::default()
        };
        assert_eq!(query(sources), [1, 4, 5]);
    }

    #[test]
    fn filters_by_request_id() {
        let filter = FeedFilter {
            request_id: Some(" req-1 ".to_owned()),
            ..FeedFilter::default()
        };
        assert_eq!(query(filter), [1, 4, 5]);
    }

    #[test]
    fn filters_by_time_range_with_offsets() {
        assert_eq!(ms("2026-12-05T10:05:00+03:00"), ms("2026-12-05T07:05:00Z"));
        let range = FeedFilter {
            from_ms: Some(ms("2026-12-05T09:00:00Z")),
            to_ms: Some(ms("2026-12-05T10:30:00Z")),
            ..FeedFilter::default()
        };
        assert_eq!(query(range), [1, 5]);
        let from = FeedFilter {
            from_ms: Some(ms("2026-12-05T11:00:00.500Z")),
            ..FeedFilter::default()
        };
        assert_eq!(query(from), [4, 5]);
        let to = FeedFilter {
            to_ms: Some(ms("2026-12-05T08:00:00Z")),
            ..FeedFilter::default()
        };
        assert_eq!(
            query(to),
            [2, 5],
            "запись без разборчивого времени не подходит"
        );
    }

    #[test]
    fn substring_ignores_case_and_searches_nested_values() {
        let text = |needle: &str| FeedFilter {
            text: Some(needle.to_owned()),
            ..FeedFilter::default()
        };
        assert_eq!(query(text("orders")), [1, 5]);
        assert_eq!(query(text("DISK FULL")), [2, 5]);
        assert_eq!(query(text("42")), [1, 5]);
        assert_eq!(query(text("degraded")), [4, 5]);
        assert_eq!(query(text("PLAIN")), [3, 5]);
        assert_eq!(query(text("no such text")), [5]);
    }

    #[test]
    fn redacted_values_are_not_searchable() {
        let filter = FeedFilter {
            text: Some("hunter2".to_owned()),
            ..FeedFilter::default()
        };
        assert_eq!(query(filter), [5]);
    }

    #[test]
    fn conditions_combine() {
        let filter = FeedFilter {
            topics: BTreeSet::from(["logs".to_owned()]),
            levels: BTreeSet::from([Level::Error, Level::Warn]),
            text: Some("node".to_owned()),
            ..FeedFilter::default()
        };
        assert_eq!(query(filter), [2, 5]);
    }

    #[test]
    fn entries_are_looked_up_by_id() {
        let feed = feed();
        let ids: Vec<u64> = feed
            .entries_by_id(&[4, 99, 2, 0])
            .iter()
            .map(|e| e.id)
            .collect();
        assert_eq!(ids, [4, 2]);
    }

    #[test]
    fn evicted_entries_are_not_found() {
        let mut feed = Feed::new(2);
        feed.subscribed(
            &[TopicSequence {
                topic: "logs".to_owned(),
                sequence: 0,
            }],
            &[],
        );
        for sequence in 1..=4 {
            feed.event(Event {
                topic: "logs".to_owned(),
                sequence,
                time: "2026-12-05T00:00:00Z".to_owned(),
                source: None,
                level: None,
                request_id: None,
                data: json!({ "message": "line" }),
            });
        }
        let filter = FeedFilter {
            text: Some("line".to_owned()),
            ..FeedFilter::default()
        };
        assert_eq!(feed.query(&filter), [3, 4]);
        assert_eq!(feed.entries_by_id(&[1, 3]).len(), 1);
    }

    #[test]
    fn deserializes_from_ui() {
        let filter: FeedFilter = serde_json::from_value(json!({
            "topics": ["logs"],
            "levels": ["warn", "error"],
            "fromMs": 1,
            "requestId": "req-1",
        }))
        .expect("фильтр");
        assert_eq!(filter.levels, BTreeSet::from([Level::Warn, Level::Error]));
        assert_eq!(filter.from_ms, Some(1));
        assert_eq!(filter.request_id.as_deref(), Some("req-1"));
        assert!(serde_json::from_value::<FeedFilter>(json!({ "level": "warn" })).is_err());
    }
}
