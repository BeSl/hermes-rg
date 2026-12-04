//! Служебные маршруты `/__mock/*`: сбои и публикация событий (только для тестов).

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::state::{EventSpec, Faults, Gateway};

/// `GET /__mock/faults`.
pub(crate) async fn get_faults(State(gw): State<Gateway>) -> Json<Faults> {
    Json(gw.faults())
}

/// `PUT /__mock/faults`.
pub(crate) async fn put_faults(
    State(gw): State<Gateway>,
    Json(faults): Json<Faults>,
) -> Json<Faults> {
    gw.set_faults(faults);
    Json(gw.faults())
}

#[derive(Deserialize)]
pub(crate) struct PublishRequest {
    topic: String,
    #[serde(flatten)]
    spec: EventSpec,
}

/// `POST /__mock/events`: публикует событие и возвращает его сообщение.
pub(crate) async fn publish(
    State(gw): State<Gateway>,
    Json(request): Json<PublishRequest>,
) -> Response {
    match gw.publish(&request.topic, request.spec) {
        Some(event) => Json(event.message()).into_response(),
        None => (
            StatusCode::BAD_REQUEST,
            format!("темы {} нет", request.topic),
        )
            .into_response(),
    }
}
