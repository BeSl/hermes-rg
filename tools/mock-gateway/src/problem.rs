//! Ошибки в формате RFC 9457 с машиночитаемым кодом (design.md D14).

use axum::Json;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use hrg_core::ErrorCode;
use serde::Serialize;
use serde_json::{Map, Value, json};

pub(crate) const REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// Ответ-ошибка `application/problem+json`.
#[derive(Debug, Clone)]
pub(crate) struct Problem {
    status: StatusCode,
    code: ErrorCode,
    message: String,
    request_id: String,
    retry_after: Option<u64>,
    extra: Map<String, Value>,
}

impl Problem {
    pub(crate) fn new(
        status: StatusCode,
        code: ErrorCode,
        message: impl Into<String>,
        request_id: &str,
    ) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            request_id: request_id.to_owned(),
            retry_after: None,
            extra: Map::new(),
        }
    }

    /// `400 VALIDATION_FAILED` с ошибками полей (`path` — JSON Pointer).
    pub(crate) fn validation(request_id: &str, fields: Vec<(String, String)>) -> Self {
        let fields = fields
            .into_iter()
            .map(|(path, message)| json!({ "path": path, "message": message }))
            .collect();
        Self::new(
            StatusCode::BAD_REQUEST,
            ErrorCode::ValidationFailed,
            "параметры не прошли проверку",
            request_id,
        )
        .with("fields", Value::Array(fields))
    }

    pub(crate) fn with(mut self, key: &str, value: Value) -> Self {
        self.extra.insert(key.to_owned(), value);
        self
    }

    pub(crate) const fn retry_after(mut self, seconds: u64) -> Self {
        self.retry_after = Some(seconds);
        self
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Body<'a> {
    title: &'a str,
    status: u16,
    code: &'static str,
    message: &'a str,
    retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after: Option<u64>,
    request_id: &'a str,
    #[serde(flatten)]
    extra: &'a Map<String, Value>,
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let body = Body {
            title: self.status.canonical_reason().unwrap_or("Error"),
            status: self.status.as_u16(),
            code: self.code.as_str(),
            message: &self.message,
            retryable: self.code.retryable(),
            retry_after: self.retry_after,
            request_id: &self.request_id,
            extra: &self.extra,
        };
        let mut response = (self.status, Json(&body)).into_response();
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        set_request_id(headers, &self.request_id);
        if let Some(seconds) = self.retry_after {
            headers.insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        response
    }
}

/// Записывает `X-Request-Id` в заголовки ответа.
pub(crate) fn set_request_id(headers: &mut HeaderMap, request_id: &str) {
    if let Ok(value) = HeaderValue::from_str(request_id) {
        headers.insert(REQUEST_ID, value);
    }
}

/// JSON-ответ с `X-Request-Id`.
pub(crate) fn json_response(
    status: StatusCode,
    request_id: &str,
    body: &impl Serialize,
) -> Response {
    let mut response = (status, Json(body)).into_response();
    set_request_id(response.headers_mut(), request_id);
    response
}
