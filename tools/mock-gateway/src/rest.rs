//! REST-часть контракта (`contracts/gateway.openapi.yaml`).

use std::collections::HashMap;
use std::io;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use hrg_core::ErrorCode;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use time::OffsetDateTime;

use crate::commands::{self, Execution, ExecutionStatus};
use crate::problem::{Problem, REQUEST_ID, json_response, set_request_id};
use crate::state::{Gateway, Insert, Record, TOPICS};
use crate::{format_time, now_rfc3339};

/// Какие проверки нужны маршруту.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Need {
    auth: bool,
    version: bool,
}

impl Need {
    /// Без аутентификации (`/v1/capabilities`).
    pub(crate) const PUBLIC: Self = Self {
        auth: false,
        version: false,
    };
    /// Аутентификация без версии (`/v1/handshake`).
    pub(crate) const AUTH: Self = Self {
        auth: true,
        version: false,
    };
    /// Аутентификация и согласованная версия.
    pub(crate) const FULL: Self = Self {
        auth: true,
        version: true,
    };
}

/// Общие проверки запроса; возвращает `X-Request-Id`.
///
/// Порядок: задержка → request ID → лимит → аутентификация → версия.
pub(crate) async fn guard(
    gw: &Gateway,
    headers: &HeaderMap,
    need: Need,
) -> Result<String, Problem> {
    let faults = gw.faults();
    if faults.delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(faults.delay_ms)).await;
    }
    let request_id = request_id(headers)?;
    if faults.rate_limited {
        return Err(Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::RateLimited,
            "превышен лимит запросов",
            &request_id,
        )
        .retry_after(1));
    }
    // При mTLS клиент уже аутентифицирован сертификатом в рукопожатии.
    if need.auth && !gw.config().client_auth {
        if faults.unauthorized {
            return Err(Problem::new(
                StatusCode::UNAUTHORIZED,
                ErrorCode::AuthTokenExpired,
                "срок действия токена истёк",
                &request_id,
            ));
        }
        let actual = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        match actual {
            Some(token) if gw.is_expired(token) => {
                return Err(Problem::new(
                    StatusCode::UNAUTHORIZED,
                    ErrorCode::AuthTokenExpired,
                    "срок действия токена истёк",
                    &request_id,
                ));
            }
            Some(token) if gw.accepts(token) => {}
            _ => {
                return Err(Problem::new(
                    StatusCode::UNAUTHORIZED,
                    ErrorCode::AuthRequired,
                    "нужен вход",
                    &request_id,
                ));
            }
        }
    }
    if need.version {
        let version = headers
            .get("hermes-api-version")
            .and_then(|v| v.to_str().ok())
            .and_then(parse_api_version);
        let (min, max) = supported(gw);
        if !version.is_some_and(|v| min <= v && v <= max) {
            return Err(version_incompatible(gw, &request_id));
        }
    }
    Ok(request_id)
}

fn request_id(headers: &HeaderMap) -> Result<String, Problem> {
    let value = headers.get(REQUEST_ID).and_then(|v| v.to_str().ok());
    match value.map(uuid::Uuid::parse_str) {
        Some(Ok(id)) => Ok(id.to_string()),
        _ => Err(Problem::validation(
            &uuid::Uuid::new_v4().to_string(),
            vec![(
                "/headers/X-Request-Id".to_owned(),
                "нужен UUID запроса".to_owned(),
            )],
        )),
    }
}

/// Диапазон версий протокола шлюза.
fn supported(gw: &Gateway) -> ((u64, u64), (u64, u64)) {
    let (min, max) = &gw.config().api_versions;
    (
        parse_api_version(min).unwrap_or((1, 0)),
        parse_api_version(max).unwrap_or((1, 0)),
    )
}

fn version_incompatible(gw: &Gateway, request_id: &str) -> Problem {
    version_problem(gw, "нет общей версии протокола", request_id)
}

fn version_problem(gw: &Gateway, message: &str, request_id: &str) -> Problem {
    let config = gw.config();
    Problem::new(
        StatusCode::CONFLICT,
        ErrorCode::VersionIncompatible,
        message,
        request_id,
    )
    .with("minClientVersion", json!(config.min_client_version))
    .with(
        "apiVersions",
        json!({ "min": config.api_versions.0, "max": config.api_versions.1 }),
    )
}

fn parse_api_version(value: &str) -> Option<(u64, u64)> {
    let (major, minor) = value.split_once('.')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

fn parse_semver(value: &str) -> Option<(u64, u64, u64)> {
    let core = value.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let version = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    parts.next().is_none().then_some(version)
}

/// `GET /v1/capabilities`.
pub(crate) async fn capabilities(
    State(gw): State<Gateway>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let request_id = guard(&gw, &headers, Need::PUBLIC).await?;
    let auth = match &gw.config().oidc {
        _ if gw.config().client_auth => json!({ "methods": ["mtls"] }),
        Some(oidc) => json!({ "methods": ["token", "oidc"], "oidc": oidc }),
        None => json!({ "methods": ["token"] }),
    };
    let body = json!({
        "gateway": { "name": "hermes-mock-gateway", "version": env!("CARGO_PKG_VERSION") },
        "apiVersions": { "min": gw.config().api_versions.0, "max": gw.config().api_versions.1 },
        "minClientVersion": gw.config().min_client_version,
        "auth": auth,
        "features": gw.config().features,
        "heartbeat": { "intervalSeconds": 15, "degradedLatencyMs": 1000 },
        "topics": TOPICS,
        "limits": { "requestsPerSecond": 50 },
    });
    Ok(json_response(StatusCode::OK, &request_id, &body))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HandshakeRequest {
    client_name: String,
    client_version: String,
    api_versions: VersionRange,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VersionRange {
    min: String,
    max: String,
}

/// `POST /v1/handshake`.
pub(crate) async fn handshake(
    State(gw): State<Gateway>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Problem> {
    let request_id = guard(&gw, &headers, Need::AUTH).await?;
    let invalid = |path: &str, message: String| {
        Problem::validation(&request_id, vec![(path.to_owned(), message)])
    };
    let request: HandshakeRequest =
        serde_json::from_slice(&body).map_err(|e| invalid("", e.to_string()))?;
    if request.client_name != "hermes-rg" {
        return Err(invalid("/clientName", "ожидается hermes-rg".to_owned()));
    }
    let client = parse_semver(&request.client_version)
        .ok_or_else(|| invalid("/clientVersion", "ожидается SemVer".to_owned()))?;
    let min = parse_api_version(&request.api_versions.min)
        .ok_or_else(|| invalid("/apiVersions/min", "ожидается MAJOR.MINOR".to_owned()))?;
    let max = parse_api_version(&request.api_versions.max)
        .ok_or_else(|| invalid("/apiVersions/max", "ожидается MAJOR.MINOR".to_owned()))?;
    let min_client = parse_semver(&gw.config().min_client_version).unwrap_or((0, 0, 0));
    if client < min_client {
        return Err(version_problem(&gw, "клиент устарел", &request_id));
    }
    // Наибольшая общая версия протокола.
    let (ours_min, ours_max) = supported(&gw);
    let chosen = max.min(ours_max);
    if chosen < min.max(ours_min) {
        return Err(version_incompatible(&gw, &request_id));
    }
    let body = json!({
        "apiVersion": format!("{}.{}", chosen.0, chosen.1),
        "gatewayVersion": env!("CARGO_PKG_VERSION"),
        "sessionId": uuid::Uuid::new_v4().to_string(),
    });
    Ok(json_response(StatusCode::OK, &request_id, &body))
}

/// `GET /v1/me`.
pub(crate) async fn me(State(gw): State<Gateway>, headers: HeaderMap) -> Result<Response, Problem> {
    let request_id = guard(&gw, &headers, Need::FULL).await?;
    let expires = format_time(OffsetDateTime::now_utc() + time::Duration::hours(1));
    let body = json!({
        "subject": "mock-user",
        "displayName": "Оператор (mock)",
        "permissions": ["queue.admin", "node.operate"],
        "tokenExpiresAt": expires,
    });
    Ok(json_response(StatusCode::OK, &request_id, &body))
}

/// `POST /v1/auth/logout`. Вызов учитывается ([`Gateway::logouts`]), но токен
/// не отзывается: mock-шлюз остаётся доступным с тем же токеном.
pub(crate) async fn logout(
    State(gw): State<Gateway>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let request_id = guard(&gw, &headers, Need::FULL).await?;
    gw.record_logout();
    let mut response = StatusCode::NO_CONTENT.into_response();
    set_request_id(response.headers_mut(), &request_id);
    Ok(response)
}

/// `GET /v1/commands`.
pub(crate) async fn list_commands(
    State(gw): State<Gateway>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let request_id = guard(&gw, &headers, Need::FULL).await?;
    let commands: Vec<Value> = commands::catalog()
        .into_iter()
        .map(|c| c.descriptor)
        .collect();
    let body = json!({ "revision": "mock-1", "commands": commands });
    Ok(json_response(StatusCode::OK, &request_id, &body))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecuteRequest {
    parameters: Map<String, Value>,
}

fn idempotency_key(headers: &HeaderMap) -> Option<String> {
    let key = headers.get("idempotency-key")?.to_str().ok()?;
    let valid = (16..=128).contains(&key.len())
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    valid.then(|| key.to_owned())
}

/// Ответ, который обрывается вместо тела: клиент не получает итог.
fn broken_response() -> Response {
    let stream = futures_util::stream::once(async {
        Err::<Bytes, io::Error>(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "mock-gateway: обрыв ответа",
        ))
    });
    let mut response = Response::new(Body::from_stream(stream));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

/// `POST /v1/commands/{command}/executions`.
pub(crate) async fn execute(
    State(gw): State<Gateway>,
    Path(command): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Problem> {
    let request_id = guard(&gw, &headers, Need::FULL).await?;
    let key = idempotency_key(&headers).ok_or_else(|| {
        Problem::validation(
            &request_id,
            vec![(
                "/headers/Idempotency-Key".to_owned(),
                "нужен ключ 16–128 символов [A-Za-z0-9_-]".to_owned(),
            )],
        )
    })?;
    let spec = commands::find(&command).ok_or_else(|| {
        Problem::new(
            StatusCode::NOT_FOUND,
            ErrorCode::NotFound,
            format!("команда {command} не найдена"),
            &request_id,
        )
    })?;
    if !spec.allowed {
        return Err(Problem::new(
            StatusCode::FORBIDDEN,
            ErrorCode::PermissionDenied,
            format!("нет прав на команду {command}"),
            &request_id,
        ));
    }
    let request: ExecuteRequest = serde_json::from_slice(&body)
        .map_err(|e| Problem::validation(&request_id, vec![(String::new(), e.to_string())]))?;
    let parameters = Value::Object(request.parameters);
    let errors = commands::validate_parameters(&spec, &parameters);
    if !errors.is_empty() {
        return Err(Problem::validation(&request_id, errors));
    }

    let now = now_rfc3339();
    let mut execution = Execution {
        execution_id: uuid::Uuid::new_v4().to_string(),
        command: spec.name.to_owned(),
        idempotency_key: key,
        request_id: request_id.clone(),
        status: ExecutionStatus::Running,
        created_at: now.clone(),
        finished_at: None,
        progress: None,
        result: None,
    };
    if !spec.asynchronous {
        execution.status = ExecutionStatus::Succeeded;
        execution.finished_at = Some(now);
        execution.result = Some(commands::run_sync(spec.name, &parameters));
    }
    let record = Record {
        execution,
        parameters: parameters.clone(),
        asynchronous: spec.asynchronous,
    };
    let record = match gw.insert_execution(record) {
        Insert::Created(record) => {
            gw.publish_execution(&record.execution);
            if record.asynchronous {
                commands::spawn_async(gw.clone(), record.execution.clone(), parameters);
            } else {
                commands::log_execution(&gw, &record.execution);
            }
            record
        }
        Insert::Existing(record) => record,
        Insert::Conflict => {
            return Err(Problem::new(
                StatusCode::CONFLICT,
                ErrorCode::IdempotencyConflict,
                "ключ уже использован с другими параметрами",
                &request_id,
            ));
        }
    };
    if gw.faults().drop_responses {
        return Ok(broken_response());
    }
    let status = if record.asynchronous {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    let mut response = json_response(status, &request_id, &record.execution);
    if record.asynchronous {
        let location = format!("/v1/executions/{}", record.execution.execution_id);
        if let Ok(value) = HeaderValue::from_str(&location) {
            response.headers_mut().insert(header::LOCATION, value);
        }
    }
    Ok(response)
}

fn execution_not_found(request_id: &str) -> Problem {
    Problem::new(
        StatusCode::NOT_FOUND,
        ErrorCode::NotFound,
        "выполнение не найдено",
        request_id,
    )
}

/// `GET /v1/executions?idempotencyKey=…`.
pub(crate) async fn find_execution(
    State(gw): State<Gateway>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let request_id = guard(&gw, &headers, Need::FULL).await?;
    let key = query.get("idempotencyKey").ok_or_else(|| {
        Problem::validation(
            &request_id,
            vec![(
                "/query/idempotencyKey".to_owned(),
                "нужен idempotencyKey".to_owned(),
            )],
        )
    })?;
    let execution = gw
        .execution_by_key(key)
        .ok_or_else(|| execution_not_found(&request_id))?;
    Ok(json_response(StatusCode::OK, &request_id, &execution))
}

/// `GET /v1/executions/{id}`.
pub(crate) async fn get_execution(
    State(gw): State<Gateway>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let request_id = guard(&gw, &headers, Need::FULL).await?;
    let execution = gw
        .execution(&id)
        .ok_or_else(|| execution_not_found(&request_id))?;
    Ok(json_response(StatusCode::OK, &request_id, &execution))
}

/// `POST /v1/executions/{id}/cancel`.
pub(crate) async fn cancel_execution(
    State(gw): State<Gateway>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let request_id = guard(&gw, &headers, Need::FULL).await?;
    let current = gw
        .execution(&id)
        .ok_or_else(|| execution_not_found(&request_id))?;
    let cancellable = commands::find(&current.command).is_some_and(|c| c.cancellable);
    let (execution, cancelled) = gw
        .update_execution(&id, |e| {
            let can = cancellable && !e.status.is_final();
            if can {
                e.status = ExecutionStatus::Cancelled;
                e.finished_at = Some(now_rfc3339());
            }
            can
        })
        .ok_or_else(|| execution_not_found(&request_id))?;
    if !cancelled {
        return Err(Problem::new(
            StatusCode::CONFLICT,
            ErrorCode::CommandNotCancellable,
            "выполнение завершено или не поддерживает отмену",
            &request_id,
        ));
    }
    gw.publish_execution(&execution);
    Ok(json_response(StatusCode::ACCEPTED, &request_id, &execution))
}

/// `GET /v1/diagnostics`.
pub(crate) async fn diagnostics(
    State(gw): State<Gateway>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let request_id = guard(&gw, &headers, Need::FULL).await?;
    let faults = gw.faults();
    let stream = if faults.drop_stream_after.is_some() || faults.cursor_expired {
        "degraded"
    } else {
        "ok"
    };
    let body = json!({
        "gatewayVersion": env!("CARGO_PKG_VERSION"),
        "uptimeSeconds": gw.uptime().as_secs(),
        "components": [
            { "name": "api", "status": "ok" },
            { "name": "event-stream", "status": stream },
        ],
    });
    Ok(json_response(StatusCode::OK, &request_id, &body))
}

/// Неизвестный маршрут: `404 NOT_FOUND`.
pub(crate) async fn not_found(headers: HeaderMap) -> Problem {
    let request_id = request_id(&headers).unwrap_or_else(|_| uuid::Uuid::new_v4().to_string());
    Problem::new(
        StatusCode::NOT_FOUND,
        ErrorCode::NotFound,
        "маршрут не найден",
        &request_id,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_parse() {
        assert_eq!(parse_api_version("1.0"), Some((1, 0)));
        assert_eq!(parse_api_version("1"), None);
        assert_eq!(parse_semver("1.4.0-rc.1"), Some((1, 4, 0)));
        assert_eq!(parse_semver("1.4"), None);
        assert_eq!(parse_semver("1.4.0.1"), None);
    }
}
