//! Передача ленты событий сессии в UI через `tauri::ipc::Channel` (design.md D3).
//!
//! Лента ([`hrg_session::feed`]) копит новые записи и отдаёт их пачками раз в
//! [`hrg_session::FEED_FLUSH_INTERVAL`] или по [`hrg_session::FEED_BATCH_MAX`]
//! записей. Здесь пачка сериализуется один раз и уходит в канал, который UI
//! передал аргументом команды. Закрытый канал (окно перезагружено или закрыто)
//! снимается с ленты.

use hrg_session::{FeedBatch, FeedSink};
use tauri::ipc::Channel;

/// Приёмник пачек ленты, который пишет в `channel`.
pub fn channel_sink(channel: Channel<FeedBatch>) -> FeedSink {
    Box::new(move |batch: &FeedBatch| channel.send(batch.clone()).is_ok())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex, PoisonError};

    use hrg_session::{FeedEntry, FeedItem, FeedStats};
    use tauri::ipc::InvokeResponseBody;

    use super::*;

    fn batch(ids: std::ops::RangeInclusive<u64>) -> FeedBatch {
        FeedBatch {
            entries: ids
                .map(|id| FeedEntry {
                    id,
                    item: FeedItem::Gap(hrg_gateway_gap(id)),
                })
                .collect(),
            stats: FeedStats::default(),
        }
    }

    fn hrg_gateway_gap(id: u64) -> hrg_session::feed::Gap {
        hrg_session::feed::Gap {
            topic: "logs".to_owned(),
            from_sequence: id,
            to_sequence: id,
        }
    }

    #[test]
    fn batches_are_sent_as_json_in_order() {
        let sent = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let log = Arc::clone(&sent);
        let channel = Channel::new(move |body| {
            let InvokeResponseBody::Json(json) = body else {
                panic!("ожидался JSON");
            };
            log.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(serde_json::from_str(&json).expect("JSON"));
            Ok(())
        });
        let mut sink = channel_sink(channel);
        assert!(sink(&batch(1..=2)));
        assert!(sink(&batch(3..=3)));

        let sent = sent.lock().unwrap_or_else(PoisonError::into_inner);
        let ids: Vec<u64> = sent
            .iter()
            .flat_map(|b| b["entries"].as_array().expect("entries").clone())
            .map(|e| e["id"].as_u64().expect("id"))
            .collect();
        assert_eq!(ids, [1, 2, 3]);
        assert_eq!(sent[0]["entries"][0]["kind"], "gap");
        assert_eq!(sent[0]["entries"][0]["fromSequence"], 1);
        assert_eq!(sent[0]["stats"]["received"], 0);
    }

    #[test]
    fn closed_channel_detaches_sink() {
        let channel: Channel<FeedBatch> = Channel::new(|_| Err(tauri::Error::WebviewNotFound));
        let mut sink = channel_sink(channel);
        assert!(!sink(&batch(1..=1)));
    }
}
