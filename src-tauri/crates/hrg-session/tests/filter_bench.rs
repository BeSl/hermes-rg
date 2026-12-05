//! Бенчмарк фильтра ленты (задача 5.10, spec `event-stream`): каждый фильтр
//! на 100 000 записей укладывается в 200 мс.
//!
//! Порог проверяется в release-сборке:
//! `cargo test -p hrg-session --release --test filter_bench -- --nocapture`.
//! В debug-сборке время только печатается.

use std::collections::BTreeSet;
use std::hint::black_box;
use std::time::{Duration, Instant};

use hrg_gateway::{Level, TopicSequence};
use hrg_session::feed::{Event, Feed};
use hrg_session::{FEED_CAPACITY, FeedFilter};
use serde_json::json;

const LIMIT: Duration = Duration::from_millis(200);
const RUNS: usize = 5;

const LEVELS: [Level; 5] = [
    Level::Trace,
    Level::Debug,
    Level::Info,
    Level::Warn,
    Level::Error,
];
const SOURCES: [&str; 8] = [
    "api",
    "worker",
    "scheduler",
    "queue",
    "auth",
    "storage",
    "gateway",
    "metrics",
];

/// Буфер на 100 000 записей: две темы, все уровни, 8 источников, время по
/// 10 мс, сообщения ~100 символов.
fn full_feed() -> Feed {
    let mut feed = Feed::new(FEED_CAPACITY);
    feed.subscribed(
        &["logs", "events"].map(|topic| TopicSequence {
            topic: topic.to_owned(),
            sequence: 0,
        }),
        &[],
    );
    let mut sequences = [0_u64; 2];
    for i in 0..FEED_CAPACITY {
        let topic_index = usize::from(i % 10 == 0);
        sequences[topic_index] += 1;
        let millis = i * 10;
        let time = format!(
            "2026-12-05T{:02}:{:02}:{:02}.{:03}Z",
            millis / 3_600_000,
            millis / 60_000 % 60,
            millis / 1_000 % 60,
            millis % 1_000,
        );
        assert!(feed.event(Event {
            topic: ["logs", "events"][topic_index].to_owned(),
            sequence: sequences[topic_index],
            time,
            source: Some(SOURCES[i % SOURCES.len()].to_owned()),
            level: Some(LEVELS[i % LEVELS.len()]),
            request_id: Some(format!("req-{:06}", i / 4)),
            data: json!({
                "message": format!(
                    "Processed batch {i} for tenant t-{} in queue orders-{}: status ok, retries 0, size {} bytes",
                    i % 97,
                    i % 13,
                    i * 7 % 65_536,
                ),
                "code": i % 600,
                "status": if i % 50 == 0 { "degraded" } else { "ok" },
            }),
        }));
    }
    assert_eq!(feed.stats().buffered, FEED_CAPACITY);
    feed
}

fn filters() -> Vec<(&'static str, FeedFilter)> {
    let ms = |hour: i64| 1_796_428_800_000 + hour * 3_600_000; // 2026-12-05T00:00Z
    vec![
        ("без условий", FeedFilter::default()),
        (
            "уровень warn+error",
            FeedFilter {
                levels: BTreeSet::from([Level::Warn, Level::Error]),
                ..FeedFilter::default()
            },
        ),
        (
            "источник",
            FeedFilter {
                sources: BTreeSet::from(["queue".to_owned(), "auth".to_owned()]),
                ..FeedFilter::default()
            },
        ),
        (
            "диапазон времени",
            FeedFilter {
                from_ms: Some(ms(0) + 120_000),
                to_ms: Some(ms(0) + 600_000),
                ..FeedFilter::default()
            },
        ),
        (
            "request ID",
            FeedFilter {
                request_id: Some("req-012345".to_owned()),
                ..FeedFilter::default()
            },
        ),
        (
            "подстрока (нет совпадений)",
            FeedFilter {
                text: Some("NO SUCH TEXT ANYWHERE".to_owned()),
                ..FeedFilter::default()
            },
        ),
        (
            "подстрока (часть совпадений)",
            FeedFilter {
                text: Some("Tenant T-42 IN".to_owned()),
                ..FeedFilter::default()
            },
        ),
        (
            "все условия",
            FeedFilter {
                topics: BTreeSet::from(["logs".to_owned()]),
                levels: BTreeSet::from([Level::Info, Level::Error]),
                sources: BTreeSet::from(["api".to_owned(), "worker".to_owned()]),
                from_ms: Some(ms(0)),
                to_ms: Some(ms(1)),
                text: Some("orders-3".to_owned()),
                ..FeedFilter::default()
            },
        ),
    ]
}

#[test]
fn filter_on_100k_entries_fits_200_ms() {
    let feed = full_feed();
    let mut slowest = Duration::ZERO;
    for (name, filter) in filters() {
        let mut best = Duration::MAX;
        let mut found = 0;
        for _ in 0..RUNS {
            let started = Instant::now();
            let ids = black_box(feed.query(black_box(&filter)));
            best = best.min(started.elapsed());
            found = ids.len();
        }
        println!("{name:<30} {found:>7} записей  {best:>10.2?}");
        slowest = slowest.max(best);
    }
    println!("худший фильтр: {slowest:.2?} (порог {LIMIT:?})");
    if cfg!(debug_assertions) {
        println!("debug-сборка: порог проверяется только с --release");
    } else {
        assert!(slowest <= LIMIT, "фильтр дольше {LIMIT:?}: {slowest:?}");
    }
}

#[test]
fn filter_results_are_correct_on_full_buffer() {
    let feed = full_feed();
    let by_request = FeedFilter {
        request_id: Some("req-012345".to_owned()),
        ..FeedFilter::default()
    };
    // По 4 записи на request ID; id записи = i + 1.
    assert_eq!(feed.query(&by_request), [49_381, 49_382, 49_383, 49_384]);

    let errors = FeedFilter {
        levels: BTreeSet::from([Level::Error]),
        ..FeedFilter::default()
    };
    assert_eq!(feed.query(&errors).len(), FEED_CAPACITY / LEVELS.len());

    let tenant = FeedFilter {
        text: Some("TENANT T-42 IN".to_owned()),
        ..FeedFilter::default()
    };
    let ids = feed.query(&tenant);
    assert!(!ids.is_empty());
    let entries = feed.entries_by_id(&ids[..ids.len().min(50)]);
    assert!(entries.iter().all(|e| {
        let hrg_session::FeedItem::Event(event) = &e.item else {
            return false;
        };
        event.data["message"]
            .as_str()
            .is_some_and(|m| m.contains("tenant t-42 in"))
    }));
}
