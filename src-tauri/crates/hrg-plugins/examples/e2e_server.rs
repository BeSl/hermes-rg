//! HTTP-стенд для e2e-проверки изоляции плагинов (задача 1.6, ADR 0001).
//!
//! Playwright перенаправляет на него запросы к хостам WebView2, сохраняя имя
//! хоста в заголовке `x-hrg-host`:
//! - `hrgplugin.localhost` — настоящий [`protocol::handle`] со строгой CSP;
//! - `ipc.localhost` — модель IPC-протокола Tauri: принимает вызов с верным
//!   ключом из любого origin (CORS `*`), как настоящий `ipc.localhost`;
//!   `plugin_call` идёт в настоящий [`Broker`];
//! - прочее — служебные `/__health` и `/__audit`.
//!
//! В приложении не используется.
//!
//! Запуск: `cargo run -p hrg-plugins --example e2e_server -- <port> <app-origin> <invoke-key>`.

use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

use hrg_plugins::broker::AuditOutcome;
use hrg_plugins::protocol::{self, ProtocolConfig};
use hrg_plugins::{Broker, Registry};
use serde_json::{Value, json};

/// Origin схемы в WebView2 на Windows (как `PLUGIN_ORIGIN` в `src/plugins/host.ts`).
const PLUGIN_ORIGIN: &str = "http://hrgplugin.localhost";
/// Предел размера тела запроса.
const MAX_BODY: usize = 1024 * 1024;

struct State {
    config: ProtocolConfig,
    broker: Broker,
    invoke_key: String,
}

struct Request {
    method: String,
    path: String,
    host: String,
    invoke_key: Option<String>,
    body: Vec<u8>,
}

type Headers = Vec<(String, String)>;

fn main() {
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().and_then(|p| p.parse().ok()).unwrap_or(14710);
    let app_origin = args
        .next()
        .unwrap_or_else(|| "http://localhost:1420".to_owned());
    let invoke_key = args.next().unwrap_or_else(|| "e2e-invoke-key".to_owned());

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../plugins");
    let state = Arc::new(State {
        config: ProtocolConfig {
            root,
            origin: PLUGIN_ORIGIN.to_owned(),
            frame_ancestors: vec![app_origin],
        },
        broker: Broker::new(Registry::prototype()),
        invoke_key,
    });

    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("e2e_server: порт {port}: {e}");
            std::process::exit(1);
        }
    };
    eprintln!("e2e_server: http://127.0.0.1:{port}");
    for stream in listener.incoming().flatten() {
        let state = Arc::clone(&state);
        thread::spawn(move || {
            if let Err(e) = serve(&state, stream) {
                eprintln!("e2e_server: {e}");
            }
        });
    }
}

fn serve(state: &State, stream: TcpStream) -> io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let Some(request) = read_request(&mut reader)? else {
        return Ok(());
    };
    let (status, headers, body) = route(state, &request);

    let mut out = stream;
    write!(out, "HTTP/1.1 {status} {}\r\n", reason(status))?;
    for (name, value) in &headers {
        write!(out, "{name}: {value}\r\n")?;
    }
    write!(
        out,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    out.write_all(&body)?;
    out.flush()
}

fn read_request(reader: &mut impl BufRead) -> io::Result<Option<Request>> {
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let target = parts.next().unwrap_or("/");
    let path = target.split(['?', '#']).next().unwrap_or("/").to_owned();

    let mut host = String::new();
    let mut forwarded_host = None;
    let mut invoke_key = None;
    let mut length = 0usize;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 || header.trim().is_empty() {
            break;
        }
        let Some((name, value)) = header.split_once(':') else {
            continue;
        };
        let value = value.trim().to_owned();
        match name.trim().to_ascii_lowercase().as_str() {
            "host" => host = value.split(':').next().unwrap_or_default().to_owned(),
            "x-hrg-host" => forwarded_host = Some(value),
            "tauri-invoke-key" => invoke_key = Some(value),
            "content-length" => length = value.parse().unwrap_or(0),
            _ => {}
        }
    }
    if length > MAX_BODY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "тело слишком большое",
        ));
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;

    Ok(Some(Request {
        method,
        path,
        host: forwarded_host.unwrap_or(host),
        invoke_key,
        body,
    }))
}

fn route(state: &State, request: &Request) -> (u16, Headers, Vec<u8>) {
    match request.host.as_str() {
        "hrgplugin.localhost" => {
            let r = protocol::handle(
                &state.config,
                state.broker.registry(),
                &request.method,
                &request.path,
            );
            let headers = r
                .headers
                .into_iter()
                .map(|(n, v)| (n.to_owned(), v))
                .collect();
            (r.status, headers, r.body)
        }
        "ipc.localhost" => ipc(state, request),
        _ => control(state, request),
    }
}

/// Модель `ipc.localhost`: ключ вызова — единственная проверка, как в Tauri.
fn ipc(state: &State, request: &Request) -> (u16, Headers, Vec<u8>) {
    let mut headers: Headers = vec![
        ("Access-Control-Allow-Origin".into(), "*".into()),
        ("Access-Control-Allow-Headers".into(), "*".into()),
        (
            "Access-Control-Allow-Methods".into(),
            "POST, OPTIONS".into(),
        ),
    ];
    if request.method == "OPTIONS" {
        return (204, headers, Vec::new());
    }
    headers.push(("Content-Type".into(), "application/json".into()));
    if request.invoke_key.as_deref() != Some(state.invoke_key.as_str()) {
        return (403, headers, br#""invalid invoke key""#.to_vec());
    }

    let args: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
    match request.path.as_str() {
        "/app_info" => (200, headers, br#"{"name":"Hermes RG (e2e)"}"#.to_vec()),
        "/plugin_call" => {
            let plugin_id = args["pluginId"].as_str().unwrap_or_default();
            let message = args["message"].as_str().unwrap_or_default();
            match state.broker.call(plugin_id, message) {
                Ok(value) => (
                    200,
                    headers,
                    json!(value.to_string()).to_string().into_bytes(),
                ),
                Err(e) => (400, headers, serde_json::to_vec(&e).unwrap_or_default()),
            }
        }
        _ => (404, headers, br#""unknown command""#.to_vec()),
    }
}

fn control(state: &State, request: &Request) -> (u16, Headers, Vec<u8>) {
    let json_headers = vec![("Content-Type".to_owned(), "application/json".to_owned())];
    match request.path.as_str() {
        "/__health" => (200, Vec::new(), b"ok".to_vec()),
        "/__audit" => {
            let events: Vec<Value> = state
                .broker
                .audit()
                .into_iter()
                .map(|e| {
                    let outcome = match e.outcome {
                        AuditOutcome::Allowed => Value::from("ALLOWED"),
                        AuditOutcome::Denied(code) => {
                            serde_json::to_value(code).unwrap_or(Value::Null)
                        }
                    };
                    json!({
                        "channelPluginId": e.channel_plugin_id,
                        "method": e.method,
                        "claimedPluginId": e.claimed_plugin_id,
                        "outcome": outcome,
                    })
                })
                .collect();
            (
                200,
                json_headers,
                Value::from(events).to_string().into_bytes(),
            )
        }
        _ => (404, Vec::new(), Vec::new()),
    }
}

const fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Status",
    }
}
