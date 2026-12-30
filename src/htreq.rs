#[cfg(test)]
mod test {
    use {
        std::time::Duration,
        super::Limits,
    };

    #[test]
    fn limits_chain() {
        let l = Limits::default().with_connect_time(Duration::from_secs(1)).with_read_body_size(5);
        assert_eq!(l.connect_time, Duration::from_secs(1));
        assert_eq!(l.read_body_size, 5);
    }
}

use {
    crate::constants::HEADER_BEARER_PREFIX,
    flowcontrol::shed,
    futures::FutureExt,
    hickory_resolver::{
        Hosts,
        TokioResolver,
        config::LookupIpStrategy,
        proto::{
            op::Query,
            rr::{
                Name,
                RData,
                RecordType,
            },
        },
    },
    http::{
        HeaderValue,
        Version,
        header::{
            AUTHORIZATION,
            HOST,
        },
        uri::{
            Authority,
            PathAndQuery,
            Scheme,
        },
    },
    http_body_util::{
        BodyExt,
        Full,
        LengthLimitError,
        Limited,
    },
    hyper::{
        HeaderMap,
        Request,
        Response,
        StatusCode,
        Uri,
        body::{
            Bytes,
            Incoming,
        },
        client::conn::{
            http1,
            http2,
        },
    },
    hyper_util::rt::{
        TokioExecutor,
        TokioIo,
    },
    loga::{
        DebugDisplay,
        Log,
        ea,
    },
    rand::{
        rng,
        seq::SliceRandom,
    },
    rustls::{
        ClientConfig,
        pki_types::ServerName,
    },
    serde::{
        Serialize,
        de::DeserializeOwned,
    },
    std::{
        fmt::Display,
        net::{
            IpAddr,
            Ipv4Addr,
            Ipv6Addr,
            SocketAddr,
        },
        pin::{
            Pin,
            pin,
        },
        str::FromStr,
        sync::{
            Arc,
            LazyLock,
        },
        time::Duration,
    },
    tokio::{
        io::{
            AsyncRead,
            AsyncWrite,
            AsyncWriteExt,
        },
        net::TcpStream,
        select,
        time::{
            sleep,
            timeout,
        },
    },
    tokio_rustls::TlsConnector,
};

/// Any transport usable as the underlying stream of a `Conn`.
pub trait AsyncStream: AsyncRead + AsyncWrite + Send { }

impl<T: AsyncRead + AsyncWrite + Send + ?Sized> AsyncStream for T { }

/// The bounds hyper requires of a request body type, bundled. Implemented for
/// anything that satisfies them (ex: `Full<Bytes>`, `BoxBody<Bytes, E>`).
pub trait ReqBody: 'static + Send + Unpin + http_body::Body<Data: Send, Error: Into<BoxError>> { }

impl<T: 'static + Send + Unpin + http_body::Body<Data: Send, Error: Into<BoxError>>> ReqBody for T { }

pub fn auth_token_headers(token: &str) -> HeaderMap {
    let mut out = HeaderMap::new();
    out.insert(
        AUTHORIZATION,
        HeaderValue::from_str(
            &format!("{}{}", HEADER_BEARER_PREFIX, token),
        ).expect("Token has invalid header characters"),
    );
    return out;
}

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

fn build_request(method: &str, url: &Uri, headers: &HeaderMap, body: Vec<u8>) -> Request<Full<Bytes>> {
    let mut req = Request::builder().method(method).uri(url.clone()).body(Full::new(Bytes::from(body))).unwrap();
    for (k, v) in headers {
        req.headers_mut().append(k, v.clone());
    }
    return req;
}

/// A client connection. Requests are sent on it sequentially via `send` and
/// friends (which take `&mut Conn`); the hyper background task is driven while a
/// request is in flight. If a request fails or a response body isn't consumed the
/// connection is dropped and further use returns `Error::ConnectionLost`.
pub struct Conn<B: ReqBody = Full<Bytes>> {
    /// The hyper connection halves. `None` once the connection has been lost. Exposed
    /// for uses the helpers don't cover (proxying, cloning an HTTP/2 `SendRequest`,
    /// etc). If you take it out you're responsible for driving `bg`.
    pub inner: Option<ConnInner<B>>,
    /// Whether the transport is encrypted; used to pick the default scheme for
    /// relative urls on HTTP/2.
    pub tls: bool,
}

impl<B: ReqBody> Conn<B> {
    /// Perform an HTTP handshake over an arbitrary already-established transport (a
    /// unix socket, an in-memory pipe, a custom TLS stream, etc). `http2` selects the
    /// protocol; this is normally decided by ALPN or prior knowledge. `tls` indicates
    /// whether the transport is encrypted and is only used to pick the default scheme
    /// when an HTTP/2 request has a relative url.
    pub async fn handshake(io: impl AsyncStream + 'static, http2: bool, tls: bool) -> Result<Self, hyper::Error> {
        let io: Io = TokioIo::new(Box::pin(io));
        let inner = if http2 {
            let (send, bg) = http2::handshake(TokioExecutor::new(), io).await?;
            ConnInner::Http2 {
                send: send,
                bg: bg,
            }
        } else {
            let (send, bg) = http1::handshake(io).await?;
            ConnInner::Http1 {
                send: send,
                bg: bg,
            }
        };
        return Ok(Conn {
            inner: Some(inner),
            tls: tls,
        });
    }

    /// True if the connection has been lost (to an error or unconsumed body) or hyper
    /// reports it closed (ex: the server disconnected during the previous request).
    /// Note that a server closing an idle connection isn't detected until the next
    /// request is attempted.
    pub fn is_closed(&self) -> bool {
        match &self.inner {
            Some(i) => return i.is_closed(),
            None => return true,
        }
    }

    /// The negotiated HTTP version, or `None` if the connection has been lost.
    pub fn version(&self) -> Option<Version> {
        return self.inner.as_ref().map(|i| i.version());
    }
}

/// Creates a new HTTPS/HTTP connection with default settings.  `base_uri` is just
/// used for schema, host, and port.
pub async fn connect<B: ReqBody>(limits: Limits, base_url: &Uri) -> Result<Conn<B>, Error> {
    return connect_with_tls(limits, base_url, default_tls()).await;
}

/// Create a connection to a host. This does something like "happy eyeballs" where
/// ipv4 and ipv6 connections are attempted in parallel with the first to succeed
/// returned. Within each address family, addresses are tried sequentially.
///
/// `scheme` must be `http` or `https`. For `https`, if `tls.alpn_protocols` is
/// empty both `h2` and `http/1.1` are offered and the HTTP version follows the
/// negotiation; set `alpn_protocols` yourself to constrain it (ex: only
/// `http/1.1`). `host` is used only as the TLS server name; the `Host` header is
/// derived from each request's url.
pub async fn connect_ips<
    B: ReqBody,
>(
    limits: Limits,
    ips: Ips,
    mut tls: rustls::ClientConfig,
    scheme: String,
    host: Host,
    port: u16,
) -> Result<Conn<B>, Error> {
    let tls = match scheme.as_str() {
        "http" => None,
        "https" => {
            if tls.alpn_protocols.is_empty() {
                tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            }
            let server_name = match &host {
                Host::Ip(ip) => ServerName::IpAddress((*ip).into()),
                Host::Name(name) => ServerName::try_from(name.clone()).map_err(Error::ServerName)?,
            };
            Some((TlsConnector::from(Arc::new(tls)), server_name))
        },
        _ => return Err(Error::Url {
            url: format!("{}://{}:{}", scheme, host, port),
            reason: "only http and https schemes are supported".to_string(),
        }),
    };
    if ips.is_empty() {
        return Err(Error::NoAddresses);
    }
    let tls = tls.as_ref().map(|(c, n)| (c, n));
    let lane = |ips: Vec<IpAddr>| async move {
        let mut errs = vec![];
        for ip in ips {
            match connect_one(limits, SocketAddr::new(ip, port), tls).await {
                Ok(c) => return Ok(c),
                Err(e) => errs.push(e),
            }
        }
        return Err(errs);
    };
    let mut lane6 = pin!(lane(ips.ipv6s.into_iter().map(IpAddr::V6).collect()));
    let mut lane4 = pin!(lane(ips.ipv4s.into_iter().map(IpAddr::V4).collect()));
    let mut done6 = false;
    let mut done4 = false;
    let mut errs = vec![];
    loop {
        select!{
            res = &mut lane6,
            if ! done6 => {
                done6 = true;
                match res {
                    Ok(c) => return Ok(c),
                    Err(e) => errs.extend(e),
                }
            },
            res = &mut lane4,
            if ! done4 => {
                done4 = true;
                match res {
                    Ok(c) => return Ok(c),
                    Err(e) => errs.extend(e),
                }
            },
            else => break,
        }
    }
    return Err(Error::Connect(errs));
}

async fn connect_one<
    B: ReqBody,
>(
    limits: Limits,
    addr: SocketAddr,
    tls: Option<(&TlsConnector, &ServerName<'static>)>,
) -> Result<Conn<B>, ConnectError> {
    let err = |kind| ConnectError {
        addr: addr,
        kind: kind,
    };
    let transport = async {
        let tcp = TcpStream::connect(addr).await?;
        match tls {
            Some((connector, server_name)) => {
                let stream = connector.connect(server_name.clone(), tcp).await?;
                let http2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                return Ok((Box::pin(stream) as IoStream, http2, true));
            },
            None => {
                return Ok((Box::pin(tcp) as IoStream, false, false));
            },
        }
    };
    let (stream, http2, is_tls) = match timeout(limits.connect_time, transport).await {
        Ok(Ok(x)) => x,
        Ok(Err(e)) => return Err(err(ConnectErrorKind::Io(e))),
        Err(_) => return Err(err(ConnectErrorKind::Timeout)),
    };
    return Ok(Conn::handshake(stream, http2, is_tls).await.map_err(|e| err(ConnectErrorKind::Handshake(e)))?);
}

/// Like `connect` but with a specified tls config.
pub async fn connect_with_tls<
    B: ReqBody,
>(limits: Limits, base_url: &Uri, tls: rustls::ClientConfig) -> Result<Conn<B>, Error> {
    let (scheme, host, port) = uri_parts(base_url)?;
    let ips = resolve(limits, &host).await?;
    return connect_ips(limits, ips, tls, scheme, host, port).await;
}

#[derive(Debug)]
pub struct ConnectError {
    pub addr: SocketAddr,
    pub kind: ConnectErrorKind,
}

impl Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: ", self.addr)?;
        match &self.kind {
            ConnectErrorKind::Timeout => "timeout".fmt(f),
            ConnectErrorKind::Io(e) => e.fmt(f),
            ConnectErrorKind::Handshake(e) => write!(f, "http handshake failed: {}", e),
        }
    }
}

impl std::error::Error for ConnectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.kind {
            ConnectErrorKind::Timeout => None,
            ConnectErrorKind::Io(e) => Some(e),
            ConnectErrorKind::Handshake(e) => Some(e),
        }
    }
}

/// Why connecting to a single address failed.
#[derive(Debug)]
pub enum ConnectErrorKind {
    /// The HTTP handshake failed after the transport was established.
    Handshake(hyper::Error),
    /// TCP or TLS error.
    Io(std::io::Error),
    Timeout,
}

/// The protocol-specific hyper connection halves. `send` issues requests; `bg`
/// must be polled for the connection to make progress.
pub enum ConnInner<B: ReqBody> {
    Http1 {
        send: http1::SendRequest<B>,
        bg: http1::Connection<Io, B>,
    },
    Http2 {
        send: http2::SendRequest<B>,
        bg: http2::Connection<Io, B, TokioExecutor>,
    },
}

impl<B: ReqBody> ConnInner<B> {
    /// Drive the connection's background task. Resolves when the connection ends.
    pub async fn drive(&mut self) -> Result<(), hyper::Error> {
        match self {
            ConnInner::Http1 { bg, .. } => return bg.await,
            ConnInner::Http2 { bg, .. } => return bg.await,
        }
    }

    pub fn is_closed(&self) -> bool {
        match self {
            ConnInner::Http1 { send, .. } => return send.is_closed(),
            ConnInner::Http2 { send, .. } => return send.is_closed(),
        }
    }

    /// Issue a request. The returned future doesn't borrow `self`, so `drive` can be
    /// polled concurrently.
    pub fn send_request(
        &mut self,
        req: Request<B>,
    ) -> Pin<Box<dyn Send + std::future::Future<Output = Result<Response<Incoming>, hyper::Error>>>> {
        match self {
            ConnInner::Http1 { send, .. } => return Box::pin(send.send_request(req)),
            ConnInner::Http2 { send, .. } => return Box::pin(send.send_request(req)),
        }
    }

    pub fn version(&self) -> Version {
        match self {
            ConnInner::Http1 { .. } => return Version::HTTP_11,
            ConnInner::Http2 { .. } => return Version::HTTP_2,
        }
    }
}

#[must_use]
pub struct ContinueSend<'a, B: ReqBody> {
    alive: bool,
    body: Incoming,
    conn: &'a mut Conn<B>,
    inner: ConnInner<B>,
}

impl<'a, B: ReqBody> ContinueSend<'a, B> {
    /// Access the response body directly, for cases not covered by `receive` and
    /// `receive_stream`. The connection isn't driven while you hold this, so the body
    /// will not make progress - this is mainly useful for inspecting `Incoming` or
    /// taking it apart. Consuming the `ContinueSend` without finishing the body loses
    /// the connection.
    pub fn body(&mut self) -> &mut Incoming {
        return &mut self.body;
    }
}

/// Default port for a scheme, used to omit redundant ports in `Host`.
fn default_port(scheme: &Scheme) -> Option<u16> {
    if *scheme == Scheme::HTTP {
        return Some(80);
    } else if *scheme == Scheme::HTTPS {
        return Some(443);
    } else {
        return None;
    }
}

/// The process-wide DNS resolver, built once from the system configuration
/// (`/etc/resolv.conf` or equivalent). Use `resolve_with` to supply your own.
pub fn default_resolver() -> Result<TokioResolver, Error> {
    static S: LazyLock<Result<TokioResolver, Arc<dyn std::error::Error + Send + Sync>>> = LazyLock::new(|| {
        let (config, mut options) =
            hickory_resolver::system_conf::read_system_conf().map_err(|e| Arc::new(e) as Arc<_>)?;
        options.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        return Ok(
            TokioResolver::builder_with_config(config, Default::default())
                .with_options(options)
                .build()
                .map_err(|e| Arc::new(e) as Arc<_>)?,
        );
    });
    return S.clone().map_err(Error::ResolverConfig);
}

/// Get a once-initialized rustls native roots client config, avoiding scanning the
/// filesystem multiple times.
pub fn default_tls() -> rustls::ClientConfig {
    static S: LazyLock<rustls::ClientConfig> = LazyLock::new(|| {
        let mut store = rustls::RootCertStore::empty();
        for c in rustls_native_certs::load_native_certs().certs {
            // Skip individual unparseable certs rather than failing entirely
            _ = store.add(c);
        }
        ClientConfig::builder_with_provider(crate::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(store)
            .with_no_client_auth()
    });
    return S.clone();
}

/// Make a `DELETE` request, return body as `Vec<u8>`.
pub async fn delete(
    log: &Log,
    limits: Limits,
    conn: &mut Conn,
    url: &Uri,
    headers: &HeaderMap,
) -> Result<Vec<u8>, Error> {
    return send_simple(log, limits, conn, build_request("DELETE", url, headers, vec![])).await;
}

async fn drive_with<
    B: ReqBody,
    T,
>(inner: &mut ConnInner<B>, alive: &mut bool, work: impl std::future::Future<Output = T>) -> Result<T, Error> {
    let mut work = pin!(work);
    if *alive {
        select!{
            r = inner.drive() => {
                *alive = false;
                if let Err(e) = r {
                    return Err(Error::ConnectionClosed(Some(e)));
                }
            }
            r = work.as_mut() => {
                return Ok(r);
            }
        }
    }
    match work.as_mut().now_or_never() {
        Some(r) => return Ok(r),
        None => return Err(Error::ConnectionClosed(None)),
    }
}

#[derive(Debug)]
pub enum Error {
    /// The body exceeded `Limits::read_body_size`.
    BodyTooLarge(usize),
    /// Every address failed; one entry per attempted address.
    Connect(Vec<ConnectError>),
    /// The connection's background task ended while a request was in progress.
    ConnectionClosed(Option<hyper::Error>),
    /// The connection was previously consumed by a failed request or an unconsumed
    /// response body.
    ConnectionLost,
    Http(hyper::Error),
    /// The request couldn't be sent on this connection as constructed (for example a
    /// relative url on an HTTP/2 connection, or an invalid header value).
    InvalidRequest(String),
    /// Error writing to the output in `receive_stream`.
    Io(std::io::Error),
    Json(serde_json::Error),
    /// Resolution succeeded but produced no addresses.
    NoAddresses,
    Resolve(hickory_resolver::net::NetError),
    /// Couldn't create the system DNS resolver.
    ResolverConfig(Arc<dyn std::error::Error + Send + Sync>),
    /// The host name isn't a valid TLS server name.
    ServerName(rustls::pki_types::InvalidDnsNameError),
    /// A non-2xx response from the server (only returned from the `send_simple`
    /// family, `send` returns all statuses).
    Status {
        status: StatusCode,
        headers: HeaderMap,
        body: Vec<u8>,
    },
    Timeout(Stage),
    /// The url is missing a scheme or host, or has an unsupported scheme.
    Url {
        url: String,
        reason: String,
    },
    Utf8(std::string::FromUtf8Error),
}

impl Error {
    /// The HTTP status, if this error is a `Status` error.
    pub fn status(&self) -> Option<StatusCode> {
        match self {
            Error::Status { status, .. } => Some(*status),
            _ => None,
        }
    }
}

impl Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Url { url, reason } => write!(f, "Invalid url [{}]: {}", url, reason),
            Error::ServerName(e) => write!(f, "Invalid TLS server name: {}", e),
            Error::ResolverConfig(e) => write!(f, "Error setting up DNS resolver: {}", e),
            Error::Resolve(e) => write!(f, "Error resolving host: {}", e),
            Error::NoAddresses => "No addresses found for host".fmt(f),
            Error::Connect(errs) => {
                "Unable to connect to any address:".fmt(f)?;
                for e in errs {
                    write!(f, " [{}]", e)?;
                }
                return Ok(());
            },
            Error::Timeout(stage) => write!(f, "Timeout while {}", stage),
            Error::ConnectionLost => "Connection already lost".fmt(f),
            Error::ConnectionClosed(None) => "Connection closed during request".fmt(f),
            Error::ConnectionClosed(Some(e)) => write!(f, "Connection failed during request: {}", e),
            Error::InvalidRequest(e) => write!(f, "Invalid request: {}", e),
            Error::Http(e) => write!(f, "HTTP error: {}", e),
            Error::Status { status, body, .. } => {
                write!(f, "Server returned status {}: {}", status, String::from_utf8_lossy(body))
            },
            Error::BodyTooLarge(limit) => write!(f, "Response body exceeded size limit of {} bytes", limit),
            Error::Io(e) => write!(f, "IO error: {}", e),
            Error::Utf8(e) => write!(f, "Response isn't valid UTF-8: {}", e),
            Error::Json(e) => write!(f, "Error deserializing response JSON: {}", e),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::ServerName(e) => Some(e),
            Error::ResolverConfig(e) => Some(e.as_ref()),
            Error::Resolve(e) => Some(e),
            Error::ConnectionClosed(Some(e)) => Some(e),
            Error::Http(e) => Some(e),
            Error::Io(e) => Some(e),
            Error::Utf8(e) => Some(e),
            Error::Json(e) => Some(e),
            _ => None,
        }
    }
}

/// Make a GET request, return body as `Vec<u8>`.
pub async fn get(
    log: &Log,
    limits: Limits,
    conn: &mut Conn,
    url: &Uri,
    headers: &HeaderMap,
) -> Result<Vec<u8>, Error> {
    return send_simple(log, limits, conn, build_request("GET", url, headers, vec![])).await;
}

/// Make a GET request and decode body as JSON before returning.
pub async fn get_json<
    T: DeserializeOwned,
>(log: &Log, limits: Limits, conn: &mut Conn, url: &Uri, headers: &HeaderMap) -> Result<T, Error> {
    return serde_json::from_slice(&get(log, limits, conn, url, headers).await?).map_err(Error::Json);
}

/// Make a GET request, return body as String.
pub async fn get_text(
    log: &Log,
    limits: Limits,
    conn: &mut Conn,
    url: &Uri,
    headers: &HeaderMap,
) -> Result<String, Error> {
    return String::from_utf8(get(log, limits, conn, url, headers).await?).map_err(Error::Utf8);
}

#[derive(Clone)]
pub enum Host {
    Ip(IpAddr),
    Name(String),
}

impl std::fmt::Display for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Host::Ip(i) => return i.fmt(f),
            Host::Name(i) => return i.fmt(f),
        }
    }
}

/// The transport type as seen by hyper.
pub type Io = TokioIo<IoStream>;

/// The boxed transport type used by `Conn`.
pub type IoStream = Pin<Box<dyn AsyncStream>>;

#[derive(Clone, Debug, Default)]
pub struct Ips {
    pub ipv4s: Vec<Ipv4Addr>,
    pub ipv6s: Vec<Ipv6Addr>,
}

impl Ips {
    pub fn is_empty(&self) -> bool {
        return self.ipv4s.is_empty() && self.ipv6s.is_empty();
    }

    pub fn push(&mut self, addr: IpAddr) {
        match addr {
            IpAddr::V4(a) => self.ipv4s.push(a),
            IpAddr::V6(a) => self.ipv6s.push(a),
        }
    }
}

impl From<IpAddr> for Ips {
    fn from(value: IpAddr) -> Self {
        let mut out = Ips::default();
        out.push(value);
        return out;
    }
}

#[derive(Clone, Copy)]
pub struct Limits {
    /// Maximum time to open a tcp connection and complete the TLS handshake, per
    /// address attempted
    pub connect_time: Duration,
    /// Maximum size of body to read (`receive`)
    pub read_body_size: usize,
    /// Maximum time to read full body (`receive`)
    pub read_body_time: Duration,
    /// Maximum time to send message and receive headers
    pub read_header_time: Duration,
    /// Maximum time between body frames when streaming (`receive_stream`)
    pub read_idle_time: Duration,
    /// Maximum time to resolve host names to IPs
    pub resolve_time: Duration,
}

impl Limits {
    pub fn with_connect_time(self, time: Duration) -> Self {
        return Self {
            connect_time: time,
            ..self
        };
    }

    pub fn with_read_body_size(self, size: usize) -> Self {
        return Self {
            read_body_size: size,
            ..self
        };
    }

    pub fn with_read_body_time(self, time: Duration) -> Self {
        return Self {
            read_body_time: time,
            ..self
        };
    }

    pub fn with_read_header_time(self, time: Duration) -> Self {
        return Self {
            read_header_time: time,
            ..self
        };
    }

    pub fn with_read_idle_time(self, time: Duration) -> Self {
        return Self {
            read_idle_time: time,
            ..self
        };
    }

    pub fn with_resolve_time(self, time: Duration) -> Self {
        return Self {
            resolve_time: time,
            ..self
        };
    }
}

impl Default for Limits {
    fn default() -> Self {
        return Self {
            resolve_time: Duration::from_secs(10),
            connect_time: Duration::from_secs(10),
            read_header_time: Duration::from_secs(10),
            read_body_time: Duration::from_secs(30),
            read_idle_time: Duration::from_secs(30),
            read_body_size: 16 * 1024 * 1024,
        };
    }
}

/// Send a `POST` request, return body as `Vec<u8>`.
pub async fn post(
    log: &Log,
    limits: Limits,
    conn: &mut Conn,
    url: &Uri,
    headers: &HeaderMap,
    body: Vec<u8>,
) -> Result<Vec<u8>, Error> {
    log.log_with(
        loga::DEBUG,
        "Send",
        ea!(method = "POST", url = url, headers = headers.dbg_str(), body = String::from_utf8_lossy(&body)),
    );
    return send_simple(log, limits, conn, build_request("POST", url, headers, body)).await;
}

/// Send a JSON-serializable object and parse a JSON-deserializable object from the
/// response.
pub async fn post_json<
    T: DeserializeOwned,
>(
    log: &Log,
    limits: Limits,
    conn: &mut Conn,
    url: &Uri,
    headers: &HeaderMap,
    body: impl Serialize,
) -> Result<T, Error> {
    let res = post(log, limits, conn, url, headers, serde_json::to_vec(&body).map_err(Error::Json)?).await?;
    return serde_json::from_slice(&res).map_err(Error::Json);
}

/// Fix up the request for the connection's protocol: HTTP/1 wants origin-form
/// (`/path?query`) with a `Host` header; HTTP/2 wants an absolute url.
fn prepare_request<B>(req: &mut Request<B>, version: Version, tls: bool) -> Result<(), Error> {
    match version {
        Version::HTTP_2 => {
            if req.uri().scheme().is_none() || req.uri().authority().is_none() {
                let mut parts = req.uri().clone().into_parts();
                if parts.scheme.is_none() {
                    parts.scheme = Some(if tls {
                        Scheme::HTTPS
                    } else {
                        Scheme::HTTP
                    });
                }
                if parts.authority.is_none() {
                    let host =
                        req
                            .headers()
                            .get(HOST)
                            .ok_or_else(
                                || Error::InvalidRequest(
                                    "HTTP/2 requires an absolute url or a Host header".to_string(),
                                ),
                            )?;
                    parts.authority =
                        Some(
                            Authority::try_from(
                                host.as_bytes(),
                            ).map_err(|e| Error::InvalidRequest(format!("Invalid Host header: {}", e)))?,
                        );
                }
                if parts.path_and_query.is_none() {
                    parts.path_and_query = Some(PathAndQuery::from_static("/"));
                }
                *req.uri_mut() =
                    Uri::from_parts(parts).map_err(|e| Error::InvalidRequest(format!("Invalid url: {}", e)))?;
            }
        },
        _ => {
            if !req.headers().contains_key(HOST) {
                if let Some(authority) = req.uri().authority() {
                    let host = authority.host();
                    let host = match authority.port_u16() {
                        Some(port) if Some(port) != req.uri().scheme().and_then(default_port) => {
                            format!("{}:{}", host, port)
                        },
                        _ => host.to_string(),
                    };
                    req
                        .headers_mut()
                        .insert(
                            HOST,
                            HeaderValue::from_str(
                                &host,
                            ).map_err(|e| Error::InvalidRequest(format!("Invalid Host header: {}", e)))?,
                        );
                }
            }
            if req.uri().scheme().is_some() || req.uri().authority().is_some() {
                let pq = req.uri().path_and_query().cloned().unwrap_or_else(|| PathAndQuery::from_static("/"));
                *req.uri_mut() = Uri::from(pq);
            }
        },
    }
    return Ok(());
}

/// Read the entire body into memory, return as a byte vec. Bounded by
/// `Limits::read_body_time` and `Limits::read_body_size`.
pub async fn receive<
    'a,
    B: ReqBody,
>(limits: Limits, mut continue_send: ContinueSend<'a, B>) -> Result<Vec<u8>, Error> {
    let read = async {
        let work = Limited::new(&mut continue_send.body, limits.read_body_size).collect();
        let body = drive_with(&mut continue_send.inner, &mut continue_send.alive, work).await?.map_err(|e| {
            if e.is::<LengthLimitError>() {
                return Error::BodyTooLarge(limits.read_body_size);
            }
            match e.downcast::<hyper::Error>() {
                Ok(e) => return Error::Http(*e),
                Err(e) => return Error::InvalidRequest(format!("Unexpected body error: {}", e)),
            }
        })?.to_bytes().to_vec();
        return Ok(body);
    };
    let body = select!{
        _ = sleep(limits.read_body_time) => {
            return Err(Error::Timeout(Stage::ReadBody));
        }
        x = read => x ?,
    };
    if continue_send.alive {
        continue_send.conn.inner = Some(continue_send.inner);
    }
    return Ok(body);
}

/// Stream the response body (returned by `send`) to the provided writer. There's
/// no size limit or total deadline; `Limits::read_idle_time` bounds the gap
/// between frames. Trailers are ignored.
pub async fn receive_stream<
    'a,
    B: ReqBody,
>(limits: Limits, mut continue_send: ContinueSend<'a, B>, mut writer: impl Unpin + AsyncWrite) -> Result<(), Error> {
    loop {
        let frame = select!{
            _ = sleep(limits.read_idle_time) => {
                return Err(Error::Timeout(Stage::ReadBodyIdle));
            }
            r = drive_with(&mut continue_send.inner, &mut continue_send.alive, continue_send.body.frame()) => r ?,
        };
        let Some(frame) = frame else {
            break;
        };
        let frame = frame.map_err(Error::Http)?;
        let Ok(data) = frame.into_data() else {
            // Trailers
            continue;
        };
        writer.write_all(&data).await.map_err(Error::Io)?;
    }
    if continue_send.alive {
        continue_send.conn.inner = Some(continue_send.inner);
    }
    return Ok(());
}

/// Resolve ipv4 and ipv6 addresses for a host using the default system resolver.
pub async fn resolve(limits: Limits, host: &Host) -> Result<Ips, Error> {
    return resolve_inner(default_resolver, limits, host).await;
}

async fn resolve_inner<
    R: std::borrow::Borrow<TokioResolver>,
>(get_resolver: impl FnOnce() -> Result<R, Error>, limits: Limits, host: &Host) -> Result<Ips, Error> {
    let mut out = Ips::default();
    match host {
        Host::Ip(i) => {
            out.push(*i);
        },
        Host::Name(host) => {
            let host = format!("{}.", host);
            static HOSTS: LazyLock<Hosts> = LazyLock::new(|| Hosts::from_system().unwrap_or_default());
            shed!{
                'found_hosts _;
                // Check /etc/hosts
                shed!{
                    let Ok(name) = Name::from_utf8(&host) else {
                        break;
                    };
                    let mut found_etc_hosts = false;
                    if let Some(res) = HOSTS.lookup_static_host(&Query::query(name.clone(), RecordType::A)) {
                        for rec in res.answers() {
                            let RData::A(rec) = &rec.data else {
                                continue;
                            };
                            out.ipv4s.push(rec.0);
                            found_etc_hosts = true;
                        }
                    };
                    if let Some(res) = HOSTS.lookup_static_host(&Query::query(name.clone(), RecordType::AAAA)) {
                        for rec in res.answers() {
                            let RData::AAAA(rec) = &rec.data else {
                                continue;
                            };
                            out.ipv6s.push(rec.0);
                            found_etc_hosts = true;
                        }
                    };
                    if found_etc_hosts {
                        break 'found_hosts;
                    }
                }
                // Do actual internet search
                let resolver = get_resolver()?;
                let lookup =
                    timeout(limits.resolve_time, resolver.borrow().lookup_ip(&host))
                        .await
                        .map_err(|_| Error::Timeout(Stage::Resolve))?
                        .map_err(Error::Resolve)?;
                for ip in lookup {
                    out.push(ip);
                }
            }
        },
    };
    {
        let mut r = rng();
        out.ipv4s.shuffle(&mut r);
        out.ipv6s.shuffle(&mut r);
    }
    return Ok(out);
}

/// Resolve ipv4 and ipv6 addresses for a host. `/etc/hosts` is consulted first,
/// then the given resolver. Results are shuffled.
pub async fn resolve_with(resolver: &TokioResolver, limits: Limits, host: &Host) -> Result<Ips, Error> {
    return resolve_inner(|| Ok(resolver), limits, host).await;
}

/// Send a request on a connection, return the status, headers and a `ContinueSend`
/// object to continue receiving the response body. All statuses are returned
/// (including errors, redirects, etc). If the body isn't consumed, the connection
/// will be closed.
pub async fn send<
    'a,
    B: ReqBody,
>(
    log: &Log,
    limits: Limits,
    conn: &'a mut Conn<B>,
    mut req: Request<B>,
) -> Result<(StatusCode, HeaderMap, ContinueSend<'a, B>), Error> {
    let Some(mut inner) = conn.inner.take() else {
        return Err(Error::ConnectionLost);
    };
    let version = inner.version();
    let tls = conn.tls;
    if let Err(e) = prepare_request(&mut req, version, tls) {
        // Request was never sent, connection is still fine
        conn.inner = Some(inner);
        return Err(e);
    }
    let method = req.method().to_string();
    let url = req.uri().to_string();
    let mut alive = true;
    let read = async {
        let work = inner.send_request(req);
        let resp = drive_with(&mut inner, &mut alive, work).await?.map_err(Error::Http)?;
        return Ok(resp);
    };
    let resp = select!{
        _ = sleep(limits.read_header_time) => {
            return Err(Error::Timeout(Stage::ReadHeaders));
        }
        x = read => x ?,
    };
    let status = resp.status();
    let headers = resp.headers().clone();
    log.log_with(
        loga::DEBUG,
        "Receive (streamed)",
        ea!(method = method, url = url, status = status, headers = headers.dbg_str()),
    );
    return Ok((status, headers, ContinueSend {
        body: resp.into_body(),
        inner: inner,
        conn: conn,
        alive: alive,
    }));
}

/// Send and read the response body into memory as a single call. Non-2xx statuses
/// are returned as `Error::Status`.
pub async fn send_simple<
    B: ReqBody,
>(log: &Log, limits: Limits, conn: &mut Conn<B>, req: Request<B>) -> Result<Vec<u8>, Error> {
    let (status, headers, continue_send) = send(log, limits, conn, req).await?;
    let body = receive(limits, continue_send).await?;
    if !status.is_success() {
        return Err(Error::Status {
            status: status,
            headers: headers,
            body: body,
        });
    }
    return Ok(body);
}

/// Which stage of a request timed out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Connect,
    ReadBody,
    /// No body data arrived within `Limits::read_idle_time` while streaming.
    ReadBodyIdle,
    ReadHeaders,
    Resolve,
}

impl Display for Stage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Stage::Resolve => "resolving host".fmt(f),
            Stage::Connect => "connecting".fmt(f),
            Stage::ReadHeaders => "sending request and reading response headers".fmt(f),
            Stage::ReadBody => "reading response body".fmt(f),
            Stage::ReadBodyIdle => "waiting for response body data".fmt(f),
        }
    }
}

/// Return the scheme, host, and numeric port from a URI. This should be simple,
/// but it unexpectedly needs some parsing due to the Uri interface.
pub fn uri_parts(url: &Uri) -> Result<(String, Host, u16), Error> {
    let err = |reason: &str| Error::Url {
        url: url.to_string(),
        reason: reason.to_string(),
    };
    let host = url.host().ok_or_else(|| err("missing host"))?;
    if host.is_empty() {
        return Err(err("host is empty"));
    }
    let host = if let Some(v6) = host.strip_prefix('[') {
        let v6 = v6.strip_suffix(']').ok_or_else(|| err("ipv6 host missing closing ]"))?;
        Host::Ip(IpAddr::V6(Ipv6Addr::from_str(v6).map_err(|_| err("invalid ipv6 address"))?))
    } else if let Ok(v4) = Ipv4Addr::from_str(host) {
        Host::Ip(IpAddr::V4(v4))
    } else {
        Host::Name(host.to_string())
    };
    let scheme = url.scheme().ok_or_else(|| err("missing scheme"))?.to_string();
    let port = match url.port_u16() {
        Some(p) => p,
        None => match scheme.as_str() {
            "http" => 80,
            "https" => 443,
            _ => return Err(err("only http and https schemes are supported")),
        },
    };
    return Ok((scheme, host, port));
}
