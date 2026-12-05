//! TLS mock-шлюза: самоподписанный сертификат и слушатель для `axum::serve`.
//!
//! Клиент без этого сертификата в доверенных отказывает в рукопожатии
//! (сценарий `TLS_UNTRUSTED`); клиент, которому сертификат передали, подключается.
//!
//! Для mTLS ([`TlsMaterial::self_signed_mtls`]) слушатель требует клиентский
//! сертификат, выпущенный [`ClientCa`]; субъекты принятых клиентов доступны
//! через [`TlsMaterial::client_subjects`].

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::serve::Listener;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use time::OffsetDateTime;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::crypto::{CryptoProvider, ring};
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::{self, RootCertStore, ServerConfig};
use tokio_rustls::server::TlsStream;

/// Ошибка подготовки TLS.
#[derive(Debug)]
pub enum TlsError {
    /// Не удалось выпустить сертификат.
    Certificate(rcgen::Error),
    /// Не удалось собрать конфигурацию rustls.
    Config(rustls::Error),
    /// Не удалось собрать проверку клиентских сертификатов.
    Verifier(String),
    /// Не удалось упаковать PKCS#12.
    Pkcs12,
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Certificate(e) => write!(f, "сертификат: {e}"),
            Self::Config(e) => write!(f, "конфигурация TLS: {e}"),
            Self::Verifier(e) => write!(f, "проверка клиентских сертификатов: {e}"),
            Self::Pkcs12 => f.write_str("PKCS#12 не собирается"),
        }
    }
}

impl std::error::Error for TlsError {}

fn provider() -> Arc<CryptoProvider> {
    // ring устарел в rustls 0.23.48 из-за отсутствия постквантовых алгоритмов.
    // Локальному mock-шлюзу они не нужны, а aws-lc на Windows требует CMake и NASM.
    #[allow(deprecated)]
    Arc::new(ring::default_provider())
}

/// Субъекты клиентских сертификатов принятых соединений.
type Subjects = Arc<Mutex<Vec<String>>>;

/// Сертификат и ключ сервера.
#[derive(Clone)]
pub struct TlsMaterial {
    cert_der: CertificateDer<'static>,
    cert_pem: String,
    acceptor: TlsAcceptor,
    client_subjects: Subjects,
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
        Self::build(names, None)
    }

    /// Как [`Self::self_signed`], но рукопожатие требует клиентский
    /// сертификат, выпущенный `client_ca` (mTLS).
    ///
    /// # Errors
    /// Не удалось выпустить сертификат или собрать конфигурацию.
    pub fn self_signed_mtls(names: &[&str], client_ca: &ClientCa) -> Result<Self, TlsError> {
        Self::build(names, Some(client_ca.cert_der()))
    }

    fn build(
        names: &[&str],
        client_ca: Option<&CertificateDer<'static>>,
    ) -> Result<Self, TlsError> {
        let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
        let certified = rcgen::generate_simple_self_signed(names).map_err(TlsError::Certificate)?;
        let cert_der = certified.cert.der().clone();
        let cert_pem = certified.cert.pem();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let provider = provider();
        let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(TlsError::Config)?;
        let builder = match client_ca {
            Some(ca) => {
                let mut roots = RootCertStore::empty();
                roots.add(ca.clone()).map_err(TlsError::Config)?;
                let verifier =
                    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                        .build()
                        .map_err(|e| TlsError::Verifier(e.to_string()))?;
                builder.with_client_cert_verifier(verifier)
            }
            None => builder.with_no_client_auth(),
        };
        let mut config = builder
            .with_single_cert(vec![cert_der.clone()], key)
            .map_err(TlsError::Config)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            cert_der,
            cert_pem,
            acceptor: TlsAcceptor::from(Arc::new(config)),
            client_subjects: Subjects::default(),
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

    /// CN клиентских сертификатов принятых соединений (mTLS), по порядку.
    #[must_use]
    pub fn client_subjects(&self) -> Vec<String> {
        self.client_subjects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn acceptor(&self) -> TlsAcceptor {
        self.acceptor.clone()
    }

    pub(crate) fn subjects(&self) -> Subjects {
        Arc::clone(&self.client_subjects)
    }
}

/// Удостоверяющий центр клиентских сертификатов mock-шлюза.
pub struct ClientCa {
    cert_der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

impl fmt::Debug for ClientCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCa").finish_non_exhaustive()
    }
}

impl ClientCa {
    /// Новый УЦ с именем `name`.
    ///
    /// # Errors
    /// Не удалось выпустить сертификат.
    pub fn new(name: &str) -> Result<Self, TlsError> {
        let mut params =
            CertificateParams::new(Vec::<String>::new()).map_err(TlsError::Certificate)?;
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let key = KeyPair::generate().map_err(TlsError::Certificate)?;
        let cert = params.self_signed(&key).map_err(TlsError::Certificate)?;
        Ok(Self {
            cert_der: cert.der().clone(),
            issuer: Issuer::new(params, key),
        })
    }

    /// Сертификат УЦ в DER.
    #[must_use]
    pub const fn cert_der(&self) -> &CertificateDer<'static> {
        &self.cert_der
    }

    /// Клиентский сертификат с CN `common_name`, действующий сутки.
    ///
    /// # Errors
    /// Не удалось выпустить сертификат.
    pub fn issue(&self, common_name: &str) -> Result<ClientCertificate, TlsError> {
        let now = OffsetDateTime::now_utc();
        self.issue_valid(
            common_name,
            now - time::Duration::hours(1),
            now + time::Duration::days(1),
        )
    }

    /// Клиентский сертификат с заданным сроком действия.
    ///
    /// # Errors
    /// Не удалось выпустить сертификат.
    pub fn issue_valid(
        &self,
        common_name: &str,
        not_before: OffsetDateTime,
        not_after: OffsetDateTime,
    ) -> Result<ClientCertificate, TlsError> {
        let mut params =
            CertificateParams::new(Vec::<String>::new()).map_err(TlsError::Certificate)?;
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.use_authority_key_identifier_extension = true;
        params.not_before = not_before;
        params.not_after = not_after;
        let key = KeyPair::generate().map_err(TlsError::Certificate)?;
        let cert = params
            .signed_by(&key, &self.issuer)
            .map_err(TlsError::Certificate)?;
        Ok(ClientCertificate {
            cert_der: cert.der().to_vec(),
            key_pkcs8: key.serialize_der(),
            ca_der: self.cert_der.to_vec(),
        })
    }
}

/// Выпущенный клиентский сертификат с ключом.
#[derive(Clone)]
pub struct ClientCertificate {
    cert_der: Vec<u8>,
    key_pkcs8: Vec<u8>,
    ca_der: Vec<u8>,
}

impl fmt::Debug for ClientCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCertificate").finish_non_exhaustive()
    }
}

impl ClientCertificate {
    /// Сертификат в DER.
    #[must_use]
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// Сертификат, ключ и сертификат УЦ в PKCS#12 с паролем `password`.
    ///
    /// # Errors
    /// Не удалось упаковать.
    pub fn to_pkcs12(&self, password: &str) -> Result<Vec<u8>, TlsError> {
        p12::PFX::new(
            &self.cert_der,
            &self.key_pkcs8,
            Some(&self.ca_der),
            password,
            "hermes-mock-client",
        )
        .map(|pfx| pfx.to_der())
        .ok_or(TlsError::Pkcs12)
    }
}

/// CN первого сертификата клиента; `None` — сертификата нет.
fn client_subject(stream: &TlsStream<TcpStream>) -> Option<String> {
    let der = stream.get_ref().1.peer_certificates()?.first()?;
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let cn = cert.subject().iter_common_name().next()?;
    cn.as_str().ok().map(str::to_owned)
}

/// Слушатель TLS: рукопожатия идут в отдельных задачах, неудачные отбрасываются.
#[derive(Debug)]
pub struct TlsListener {
    addr: SocketAddr,
    ready: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
}

impl TlsListener {
    /// Открывает порт и начинает принимать соединения. Субъекты клиентских
    /// сертификатов записываются в `material`.
    ///
    /// # Errors
    /// Не удалось открыть порт.
    pub async fn bind(addr: SocketAddr, material: &TlsMaterial) -> io::Result<Self> {
        let acceptor = material.acceptor();
        let subjects = material.subjects();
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
                let subjects = Arc::clone(&subjects);
                let tx = tx.clone();
                tokio::spawn(async move {
                    if let Ok(Ok(tls)) =
                        tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await
                    {
                        if let Some(subject) = client_subject(&tls) {
                            subjects
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .push(subject);
                        }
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
