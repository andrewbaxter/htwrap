use {
    flowcontrol::superif,
    http::{
        header::HOST,
        uri::{
            Authority,
            Scheme,
        },
        Response,
        StatusCode,
        Uri,
    },
    hyper::{
        body::{
            Buf,
            Incoming,
        },
        service::service_fn,
    },
    hyper_util::rt::{
        TokioExecutor,
        TokioIo,
        TokioTimer,
    },
    loga::Log,
    rustls::{
        server::ResolvesServerCert,
        ServerConfig,
    },
    std::{
        collections::HashMap,
        error::Error,
        net::SocketAddr,
        sync::Arc,
        time::Duration,
    },
    tokio::{
        io::{
            AsyncRead,
            AsyncWrite,
        },
        net::TcpStream,
        time::timeout,
    },
    tokio_rustls::TlsAcceptor,
};

#[derive(Clone, Copy)]
pub struct Limits {
    /// Maximum time for a client to complete the TLS handshake after connecting.
    pub tls_handshake_time: Duration,
    /// Maximum time for a client to send the request headers (HTTP/1 only; HTTP/2 uses
    /// hyper's keep-alive settings).
    pub header_read_time: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        return Self {
            tls_handshake_time: Duration::from_secs(10),
            header_read_time: Duration::from_secs(30),
        };
    }
}

pub struct HandlerArgs<'a> {
    pub peer_addr: SocketAddr,
    /// Zero or more segments preceeded by `/`. Never ends with `/`. Not
    /// percent-decoded.
    pub subpath: &'a str,
    /// The query string not including `?`.
    pub query: &'a str,
    pub url: Uri,
    pub head: &'a http::request::Parts,
    pub body: Incoming,
}

/// A generic http request handler trait to ease composition.
#[async_trait::async_trait]
pub trait Handler<O>: 'static + Send + Sync {
    async fn handle(&self, args: HandlerArgs<'_>) -> Response<O>;
}

/// Republish for `handler` macro
pub use async_trait;

/// Build a handler from captured values and a body.
#[macro_export]
macro_rules! handler{
    (($($i: ident: $it: ty), *)($r: ident -> $o: ty) $b: expr) => {
        {
            struct Impl {
                $($i: $it,) *
            };
            #[
                $crate:: htserve:: handler:: async_trait:: async_trait
            ] impl $crate:: htserve:: handler:: Handler < $o > for Impl {
                async fn handle(
                    &self,
                    $r: $crate:: htserve:: handler:: HandlerArgs < '_ >
                ) -> http:: response:: Response < $o > {
                    $(let $i =& self.$i;) *
                    //. .
                    $b
                }
            }
            Impl {
                $($i: $i.clone()),
                *
            }
        }
    };
}

fn check_path_router_key(k: &str) -> Result<(), String> {
    if k == "" || (k.starts_with("/") && !k.ends_with("/")) {
        return Ok(());
    } else {
        return Err(
            format!(
                "Router path [{}] doesn't match expected format: it must be an empty string, or else start with / and end with no /",
                k
            ),
        );
    }
}

/// A minimal path-based request router using the `Handler` trait.
pub struct PathRouter<O>(HashMap<String, Box<dyn Handler<O>>>);

impl<O> Default for PathRouter<O> {
    fn default() -> Self {
        return Self(Default::default());
    }
}

impl<O> PathRouter<O> {
    pub fn new(routes: HashMap<String, Box<dyn Handler<O>>>) -> Result<Self, Vec<String>> {
        let mut errors = vec![];
        for key in routes.keys() {
            if let Err(e) = check_path_router_key(&key) {
                errors.push(e);
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        return Ok(Self(routes));
    }

    pub fn insert(&mut self, key: impl AsRef<str>, handler: Box<dyn Handler<O>>) -> Result<(), String> {
        let key = key.as_ref().to_string();
        if let Err(e) = check_path_router_key(&key) {
            return Err(e)
        }
        self.0.insert(key, handler);
        return Ok(());
    }
}

#[async_trait::async_trait]
impl<O: 'static + Send + Default> Handler<O> for PathRouter<O> {
    async fn handle(&self, args: HandlerArgs<'_>) -> Response<O> {
        let mut prefix = args.subpath;
        let subhandler = loop {
            if let Some(subhandler) = self.0.get(prefix) {
                break subhandler;
            }
            let Some(sep) = prefix.rfind('/') else {
                return Response::builder().status(StatusCode::NOT_FOUND).body(Default::default()).unwrap();
            };
            prefix = &prefix[..sep];
        };
        let subpath = &args.subpath[prefix.len()..];
        return subhandler.handle(HandlerArgs {
            peer_addr: args.peer_addr,
            subpath: subpath,
            query: args.query,
            url: args.url,
            head: args.head,
            body: args.body,
        }).await;
    }
}

/// Serve http on an already-established stream (plain tcp, tls, unix socket, etc)
/// in a new task. Protocol (HTTP/1 or /2) is detected automatically.
pub fn root_handle_http_inner<
    I: 'static + Send + AsyncRead + AsyncWrite + Unpin,
    OD: 'static + Send + Buf,
    OE: 'static + Send + Sync + std::error::Error,
    O: 'static + Send + Default + http_body::Body<Data = OD, Error = OE>,
>(log: &Log, limits: Limits, https: bool, peer_addr: SocketAddr, stream: I, handler: Arc<dyn Handler<O>>) {
    let log = log.clone();
    tokio::task::spawn(async move {
        let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
        builder.http1().timer(TokioTimer::new()).header_read_timeout(limits.header_read_time);
        builder.http2().timer(TokioTimer::new());
        match async {
            match builder.serve_connection_with_upgrades(TokioIo::new(stream), service_fn({
                move |req| {
                    let handler = handler.clone();
                    async move {
                        let (head, body) = req.into_parts();

                        // Fix up missing url parts...
                        let mut parts = head.uri.clone().into_parts();
                        if parts.scheme.is_none() {
                            parts.scheme = Some(if https {
                                Scheme::HTTPS
                            } else {
                                Scheme::HTTP
                            });
                        }
                        let authority = if let Some(host1) = head.headers.get(HOST) {
                            Authority::try_from(host1.as_bytes())
                        } else if let Some(a) = &parts.authority {
                            Authority::try_from(a.as_str().rsplit('@').next().unwrap())
                        } else {
                            Authority::try_from("")
                        };
                        let url = match authority.map(|a| {
                            parts.authority = Some(a);
                            Uri::from_parts(parts)
                        }) {
                            Ok(Ok(u)) => u,
                            _ => {
                                return Ok(
                                    Response::builder().status(StatusCode::BAD_REQUEST).body(O::default()).unwrap(),
                                ) as
                                    Result<_, std::convert::Infallible>;
                            },
                        };

                        // Grab and normalize path/query
                        let path;
                        let query;
                        match head.uri.path_and_query() {
                            Some(pq) => {
                                path = pq.path().trim_end_matches('/');
                                query = pq.query().unwrap_or_default();
                            },
                            None => {
                                path = "";
                                query = "";
                            },
                        }

                        // Assemble args
                        return Ok(handler.handle(HandlerArgs {
                            peer_addr: peer_addr,
                            subpath: path,
                            query: query,
                            url: url,
                            head: &head,
                            body: body,
                        }).await);
                    }
                }
            })).await {
                Ok(_) => { },
                Err(e) => superif!({
                    // Please, hyper, just because you've erased the type doesn't mean you've
                    // magically avoided breaking changes
                    let Some(e) = e.downcast_ref::<hyper::Error>() else {
                        break 'bad;
                    };
                    let Some(e) = e.source() else {
                        break 'bad;
                    };
                    let Some(e) = e.downcast_ref::<std::io::Error>() else {
                        break 'bad;
                    };
                    match e.kind() {
                        std::io::ErrorKind::NotConnected => {
                            // nop
                        },
                        _ => {
                            break 'bad;
                        },
                    }
                } 'bad {
                    return Err(loga::err(format!("Error serving connection: {:?}", e)));
                }),
            };
            return Ok(()) as Result<(), loga::Error>;
        }.await {
            Ok(_) => (),
            Err(e) => {
                log.log_err(loga::DEBUG, e.context("Error serving connection"));
            },
        }
    });
}

/// Serve plain http on a tcp connection, in a new task. Returns immediately.
pub fn root_handle_http<
    OD: 'static + Send + Buf,
    OE: 'static + Send + Sync + std::error::Error,
    O: 'static + Send + Default + http_body::Body<Data = OD, Error = OE>,
>(log: &Log, limits: Limits, handler: Arc<dyn Handler<O>>, stream: TcpStream) {
    let peer_addr = match stream.peer_addr() {
        Ok(a) => a,
        Err(e) => {
            log.log_err(loga::DEBUG, loga::err(e).context("Error getting connection peer address"));
            return;
        },
    };
    root_handle_http_inner(log, limits, false, peer_addr, stream, handler);
}

/// Build a TLS acceptor with ALPN for HTTP/2 and HTTP/1.1 and no client
/// authentication. For other configurations (client certs, etc), build a
/// `TlsAcceptor` yourself.
pub fn tls_acceptor(certs: Arc<dyn ResolvesServerCert>) -> TlsAcceptor {
    return TlsAcceptor::from(Arc::new({
        let mut server_config =
            ServerConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(certs);
        server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        server_config
    }));
}

/// Serve https on a tcp connection, in a new task. Returns immediately; the TLS
/// handshake happens in the task, bounded by `Limits::tls_handshake_time`.
pub fn root_handle_https<
    OD: 'static + Send + Buf,
    OE: 'static + Send + Sync + std::error::Error,
    O: 'static + Send + Default + http_body::Body<Data = OD, Error = OE>,
>(log: &Log, limits: Limits, tls_acceptor: TlsAcceptor, handler: Arc<dyn Handler<O>>, stream: TcpStream) {
    let peer_addr = match stream.peer_addr() {
        Ok(a) => a,
        Err(e) => {
            log.log_err(loga::DEBUG, loga::err(e).context("Error getting connection peer address"));
            return;
        },
    };
    let log = log.clone();
    tokio::task::spawn(async move {
        let stream = match timeout(limits.tls_handshake_time, tls_acceptor.accept(stream)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                log.log_err(loga::DEBUG, loga::err(e).context("Error establishing TLS connection"));
                return;
            },
            Err(_) => {
                log.log_err(loga::DEBUG, loga::err("Timeout establishing TLS connection"));
                return;
            },
        };
        root_handle_http_inner(&log, limits, true, peer_addr, stream, handler);
    });
}
