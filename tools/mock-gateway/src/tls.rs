//! TLS mock-шлюза: самоподписанный сертификат и слушатель для `axum::serve`.
//!
//! Клиент без этого сертификата в доверенных отказывает в рукопожатии
//! (сценарий `TLS_UNTRUSTED`); клиент, которому сертификат передали, подключается.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::serve::Listener;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::{self, ServerConfig};
use tokio_rustls::server::TlsStream;

/// Ошибка подготовки TLS.
#[derive(Debug)]
pub enum TlsError {
    /// Не удалось выпустить сертификат.
    Certificate(rcgen::Error),
    /// Не удалось собрать конфигурацию rustls.
    Config(rustls::Error),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Certificate(e) => write!(f, "сертификат: {e}"),
            Self::Config(e) => write!(f, "конфигурация TLS: {e}"),
        }
    }
}

impl std::error::Error for TlsError {}

/// Сертификат и ключ сервера.
#[derive(Clone)]
pub struct TlsMaterial {
    cert_der: CertificateDer<'static>,
    cert_pem: String,
    acceptor: TlsAcceptor,
}

impl fmt::Debug for TlsMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsMaterial").finish_non_exhaustive()
    }
}

impl TlsMaterial {
    /// Самоподписанный сертификат для имён `names` (DNS-имена и IP-адреса).
    ///
    /// # Errors
    /// Не удалось выпустить сертификат или собрать конфигурацию.
    pub fn self_signed(names: &[&str]) -> Result<Self, TlsError> {
        let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
        let certified = rcgen::generate_simple_self_signed(names).map_err(TlsError::Certificate)?;
        let cert_der = certified.cert.der().clone();
        let cert_pem = certified.cert.pem();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        // ring устарел в rustls 0.23.48 из-за отсутствия постквантовых алгоритмов.
        // Локальному mock-шлюзу они не нужны, а aws-lc на Windows требует CMake и NASM.
        #[allow(deprecated)]
        let provider = ring::default_provider();
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(TlsError::Config)?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key)
            .map_err(TlsError::Config)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            cert_der,
            cert_pem,
            acceptor: TlsAcceptor::from(Arc::new(config)),
        })
    }

    /// Сертификат в DER (для доверенных корней тестового клиента).
    #[must_use]
    pub const fn cert_der(&self) -> &CertificateDer<'static> {
        &self.cert_der
    }

    /// Сертификат в PEM.
    #[must_use]
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    pub(crate) fn acceptor(&self) -> TlsAcceptor {
        self.acceptor.clone()
    }
}

/// Слушатель TLS: рукопожатия идут в отдельных задачах, неудачные отбрасываются.
#[derive(Debug)]
pub struct TlsListener {
    addr: SocketAddr,
    ready: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
}

impl TlsListener {
    /// Открывает порт и начинает принимать соединения.
    ///
    /// # Errors
    /// Не удалось открыть порт.
    pub async fn bind(addr: SocketAddr, acceptor: TlsAcceptor) -> io::Result<Self> {
        let tcp = TcpListener::bind(addr).await?;
        let addr = tcp.local_addr()?;
        let (tx, ready) = mpsc::channel(64);
        tokio::spawn(async move {
            while !tx.is_closed() {
                let (stream, peer) = match tcp.accept().await {
                    Ok(accepted) => accepted,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    if let Ok(Ok(tls)) =
                        tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await
                    {
                        let _ = tx.send((tls, peer)).await;
                    }
                });
            }
        });
        Ok(Self { addr, ready })
    }

    /// Адрес, на котором слушает сервер.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.ready.recv().await {
            Some(accepted) => accepted,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.addr)
    }
}
