//! Запуск mock-шлюза Hermes из командной строки.
//!
//! ```text
//! mock-gateway [--addr 127.0.0.1:8787] [--token mock-token] [--demo]
//!              [--tls --cert-out <файл.pem>] [--faults '<JSON>']
//! ```

use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

use mock_gateway::tls::TlsMaterial;
use mock_gateway::{Config, EventSpec, Faults, Gateway, Level, RunningGateway};
use serde_json::json;

const USAGE: &str = "mock-gateway [--addr 127.0.0.1:8787] [--token <токен>] [--demo] \
[--tls --cert-out <файл.pem>] [--faults '<JSON>']";

#[derive(Debug)]
struct Args {
    addr: SocketAddr,
    config: Config,
    tls: bool,
    cert_out: Option<String>,
    demo: bool,
    faults: Faults,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        addr: SocketAddr::from(([127, 0, 0, 1], 8787)),
        config: Config::default(),
        tls: false,
        cert_out: None,
        demo: false,
        faults: Faults::default(),
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut value = |name: &str| it.next().ok_or_else(|| format!("{name}: нужно значение"));
        match arg.as_str() {
            "--addr" => {
                args.addr = value("--addr")?
                    .parse()
                    .map_err(|e| format!("--addr: {e}"))?;
            }
            "--token" => args.config.token = value("--token")?,
            "--tls" => args.tls = true,
            "--cert-out" => args.cert_out = Some(value("--cert-out")?),
            "--demo" => args.demo = true,
            "--faults" => {
                args.faults = serde_json::from_str(&value("--faults")?)
                    .map_err(|e| format!("--faults: {e}"))?;
            }
            "-h" | "--help" => return Err(USAGE.to_owned()),
            other => return Err(format!("неизвестный аргумент {other}\n{USAGE}")),
        }
    }
    Ok(args)
}

/// Демонстрационные события: журнал раз в секунду, состояние раз в 5 секунд.
fn spawn_demo(gateway: Gateway) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut n = 0_u64;
        loop {
            tick.tick().await;
            n = n.wrapping_add(1);
            let level = if n % 10 == 9 {
                Level::Warn
            } else {
                Level::Info
            };
            gateway.publish(
                "logs",
                EventSpec {
                    source: Some("queue-worker".to_owned()),
                    level: Some(level),
                    request_id: None,
                    data: json!({ "message": format!("Обработано сообщений: {}", n * 7) }),
                },
            );
            if n.is_multiple_of(5) {
                gateway.publish(
                    "health",
                    EventSpec {
                        source: Some("mock-gateway".to_owned()),
                        level: Some(Level::Info),
                        request_id: None,
                        data: json!({ "status": "ok", "uptimeSeconds": gateway.uptime().as_secs() }),
                    },
                );
            }
        }
    });
}

async fn start(args: &Args) -> Result<RunningGateway, String> {
    if args.tls {
        let material =
            TlsMaterial::self_signed(&["localhost", "127.0.0.1"]).map_err(|e| e.to_string())?;
        if let Some(path) = &args.cert_out {
            std::fs::write(path, material.cert_pem()).map_err(|e| format!("{path}: {e}"))?;
            println!("сертификат записан: {path}");
        }
        mock_gateway::spawn_tls(args.addr, args.config.clone(), &material)
            .await
            .map_err(|e| e.to_string())
    } else {
        mock_gateway::spawn(args.addr, args.config.clone())
            .await
            .map_err(|e| e.to_string())
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    let running = match start(&args).await {
        Ok(running) => running,
        Err(message) => {
            eprintln!("mock-gateway: {message}");
            return ExitCode::FAILURE;
        }
    };
    running.gateway().set_faults(args.faults.clone());
    if args.demo {
        spawn_demo(running.gateway().clone());
    }
    println!(
        "mock-gateway: {} (поток {})",
        running.base_url(),
        running.stream_url()
    );
    println!("токен: {}", args.config.token);
    tokio::select! {
        result = running.wait() => match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("mock-gateway: {e}");
                ExitCode::FAILURE
            }
        },
        _ = tokio::signal::ctrl_c() => ExitCode::SUCCESS,
    }
}
