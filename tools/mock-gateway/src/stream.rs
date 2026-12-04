//! Поток событий по WSS (`contracts/gateway.asyncapi.yaml`).

use std::collections::HashMap;

use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use hrg_core::ErrorCode;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::broadcast::error::RecvError;

use crate::rest::{Need, guard};
use crate::state::{Gateway, StreamEvent};

/// `GET /v1/stream`: проверки как у REST, затем upgrade.
pub(crate) async fn upgrade(
    State(gw): State<Gateway>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    match guard(&gw, &headers, Need::FULL).await {
        Ok(_) => ws.on_upgrade(move |socket| session(gw, socket)),
        Err(problem) => problem.into_response(),
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum ClientMessage {
    Subscribe {
        id: String,
        topics: Vec<TopicCursor>,
    },
    Unsubscribe {
        topics: Vec<String>,
    },
    Ping {
        id: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TopicCursor {
    topic: String,
    cursor: Option<u64>,
}

/// Одно соединение: подписки, повтор по cursor, живые события, heartbeat.
async fn session(gw: Gateway, mut socket: WebSocket) {
    let mut live = gw.live();
    // Тема → последний отправленный номер: защищает от дублей между повтором и живыми событиями.
    let mut topics: HashMap<String, u64> = HashMap::new();
    let drop_after = gw.faults().drop_stream_after;
    let mut sent_events = 0_u64;
    loop {
        let outgoing = tokio::select! {
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Text(text))) => handle(&gw, text.as_str(), &mut topics),
                Some(Ok(Message::Close(_)) | Err(_)) | None => return,
                Some(Ok(_)) => Vec::new(),
            },
            event = live.recv() => match event {
                Ok(event) => forward(&event, &mut topics).into_iter().collect(),
                // Отставший клиент переподключится с cursor и получит пропущенное.
                Err(RecvError::Lagged(_) | RecvError::Closed) => return,
            },
        };
        for message in outgoing {
            let is_event = message["type"] == "event";
            if socket
                .send(Message::Text(message.to_string().into()))
                .await
                .is_err()
            {
                return;
            }
            if is_event {
                sent_events += 1;
                // Сбой: обрыв без close-фрейма.
                if drop_after.is_some_and(|n| sent_events >= n) {
                    return;
                }
            }
        }
    }
}

fn forward(event: &StreamEvent, topics: &mut HashMap<String, u64>) -> Option<Value> {
    let last = topics.get_mut(&event.topic)?;
    if event.sequence <= *last {
        return None;
    }
    *last = event.sequence;
    Some(event.message())
}

fn error_message(reply_to: Option<&str>, code: ErrorCode, message: String) -> Value {
    let mut value = json!({
        "type": "error",
        "code": code.as_str(),
        "message": message,
        "retryable": code.retryable(),
    });
    if let Some(id) = reply_to {
        value["replyTo"] = json!(id);
    }
    value
}

fn handle(gw: &Gateway, text: &str, topics: &mut HashMap<String, u64>) -> Vec<Value> {
    let message: ClientMessage = match serde_json::from_str(text) {
        Ok(message) => message,
        Err(e) => {
            let id = serde_json::from_str::<Value>(text)
                .ok()
                .and_then(|v| v["id"].as_str().map(str::to_owned));
            return vec![error_message(
                id.as_deref(),
                ErrorCode::ValidationFailed,
                e.to_string(),
            )];
        }
    };
    match message {
        ClientMessage::Subscribe {
            id,
            topics: requested,
        } => {
            let expired = gw.faults().cursor_expired;
            let mut out = Vec::new();
            let mut confirmed = Vec::new();
            let mut tail = Vec::new();
            for TopicCursor { topic, cursor } in requested {
                let Some(snapshot) = gw.snapshot(&topic, cursor, expired) else {
                    out.push(error_message(
                        Some(&id),
                        ErrorCode::NotFound,
                        format!("темы {topic} нет"),
                    ));
                    continue;
                };
                if let Some((from, to)) = snapshot.gap {
                    tail.push(json!({
                        "type": "gap",
                        "topic": topic,
                        "code": ErrorCode::CursorExpired.as_str(),
                        "fromSequence": from,
                        "toSequence": to,
                    }));
                }
                tail.extend(snapshot.replay.iter().map(StreamEvent::message));
                confirmed.push(json!({ "topic": topic, "sequence": snapshot.current }));
                topics.insert(topic, snapshot.current);
            }
            out.push(json!({ "type": "subscribed", "replyTo": id, "topics": confirmed }));
            out.extend(tail);
            out
        }
        ClientMessage::Unsubscribe { topics: removed } => {
            for topic in removed {
                topics.remove(&topic);
            }
            Vec::new()
        }
        ClientMessage::Ping { id } => vec![json!({ "type": "pong", "replyTo": id })],
    }
}
