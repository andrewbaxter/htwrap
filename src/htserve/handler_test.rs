#![cfg(test)]

use {
    crate::htreq::{
        Error,
        self,
    },
    http::{
        Response,
        Uri,
        Version,
    },
    http_body_util::Full,
    hyper::body::Bytes,
    loga::Log,
    rustls::{
        DigitallySignedStruct,
        SignatureScheme,
        client::danger::{
            HandshakeSignatureValid,
            ServerCertVerified,
            ServerCertVerifier,
        },
        pki_types::{
            CertificateDer,
            PrivateKeyDer,
            ServerName,
            UnixTime,
        },
    },
    std::{
        str::FromStr,
        sync::Arc,
        time::Duration,
    },
    super::handler::{
        Handler,
        HandlerArgs,
        PathRouter,
    },
    tokio::{
        net::TcpListener,
        sync::{
            Notify,
            oneshot,
        },
        time::timeout,
    },
};

type Body = Full<Bytes>;

#[tokio::test]
async fn conn_reuse_and_send_returns_errors() {
    let port = serve(&["/a"]).await;
    let base = Uri::from_str(&format!("http://127.0.0.1:{}", port)).unwrap();
    let log = Log::new();
    let mut conn = htreq::connect(Default::default(), &base).await.unwrap();
    for _ in 0 .. 3 {
        let url = Uri::from_str(&format!("http://127.0.0.1:{}/a/x", port)).unwrap();
        assert_eq!(
            htreq::get_text(&log, Default::default(), &mut conn, &url, &Default::default()).await.unwrap(),
            "/a /x"
        );
        assert!(!conn.is_closed());
    }

    // Low level send returns the status rather than erroring
    let url = Uri::from_str(&format!("http://127.0.0.1:{}/nope", port)).unwrap();
    let req = http::Request::builder().uri(url).body(Body::new(Bytes::new())).unwrap();
    let (status, _, cont) = htreq::send(&log, Default::default(), &mut conn, req).await.unwrap();
    assert_eq!(status, 404);
    htreq::receive(Default::default(), cont).await.unwrap();
    assert!(!conn.is_closed());
}

#[tokio::test]
async fn custom_transport_handshake() {
    // Serve over an in-memory duplex to exercise Conn::handshake with a non-tcp
    // transport
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let handler = router(&["/a"]);
    tokio::spawn(
        crate::htserve::handler::serve_http(
            &Log::new(),
            Default::default(),
            false,
            "127.0.0.1:1".parse().unwrap(),
            server_io,
            handler,
            std::future::pending(),
        ),
    );
    let mut conn = htreq::Conn::<Body>::handshake(client_io, false, false).await.unwrap();
    let url = Uri::from_static("http://anything/a/b");
    assert_eq!(
        htreq::get_text(&Log::new(), Default::default(), &mut conn, &url, &Default::default()).await.unwrap(),
        "/a /b"
    );
}

struct Echo {
    route: String,
}

#[async_trait::async_trait]
impl Handler<Body> for Echo {
    async fn handle(&self, args: HandlerArgs<'_>) -> Response<Body> {
        return Response::builder()
            .body(Body::new(Bytes::from(format!("{} {}", self.route, args.subpath))))
            .unwrap();
    }
}

struct Gate {
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

#[async_trait::async_trait]
impl Handler<Body> for Gate {
    async fn handle(&self, _args: HandlerArgs<'_>) -> Response<Body> {
        self.entered.notify_one();
        self.release.notified().await;
        return Response::builder().body(Body::new(Bytes::from("done"))).unwrap();
    }
}

async fn graceful_shutdown_drains(http2: bool) {
    let log = Log::new();
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let handler: Arc<dyn Handler<Body>> = Arc::new(Gate {
        entered: entered.clone(),
        release: release.clone(),
    });
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server =
        tokio::spawn(
            crate::htserve::handler::serve_http(
                &log,
                Default::default(),
                false,
                "127.0.0.1:1".parse().unwrap(),
                server_io,
                handler,
                async move {
                    _ = shutdown_rx.await;
                },
            ),
        );
    let mut conn = htreq::Conn::<Body>::handshake(client_io, http2, false).await.unwrap();
    let url = Uri::from_static("http://anything/x");
    let req = tokio::spawn({
        let log = log.clone();
        let url = url.clone();
        async move {
            let res = htreq::get_text(&log, Default::default(), &mut conn, &url, &Default::default()).await;
            (conn, res)
        }
    });
    entered.notified().await;
    shutdown_tx.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!server.is_finished());
    release.notify_one();
    let (mut conn, res) = req.await.unwrap();
    assert_eq!(res.unwrap(), "done");
    timeout(Duration::from_secs(5), server).await.unwrap().unwrap();
    assert!(
        timeout(
            Duration::from_secs(5),
            htreq::get_text(&log, Default::default(), &mut conn, &url, &Default::default()),
        )
            .await
            .unwrap()
            .is_err()
    );
}

#[tokio::test]
async fn graceful_shutdown_drains_http1() {
    graceful_shutdown_drains(false).await;
}

#[tokio::test]
async fn graceful_shutdown_drains_http2() {
    graceful_shutdown_drains(true).await;
}

#[tokio::test]
async fn graceful_shutdown_during_tls_handshake() {
    let (_client_io, server_io) = tokio::io::duplex(64 * 1024);
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let certified_key =
        rustls::sign::CertifiedKey::from_der(
            vec![cert.cert.der().clone()],
            PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
            &crate::tls::crypto_provider(),
        ).unwrap();
    let acceptor =
        crate::htserve::handler::tls_acceptor(Arc::new(rustls::sign::SingleCertAndKey::from(certified_key)));
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server =
        tokio::spawn(
            crate::htserve::handler::serve_https(
                &Log::new(),
                Default::default(),
                acceptor,
                "127.0.0.1:1".parse().unwrap(),
                server_io,
                router(&["/a"]),
                async move {
                    _ = shutdown_rx.await;
                },
            ),
        );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!server.is_finished());
    shutdown_tx.send(()).unwrap();
    timeout(Duration::from_secs(5), server).await.unwrap().unwrap();
}

#[tokio::test]
async fn graceful_shutdown_idle() {
    let (_client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server =
        tokio::spawn(
            crate::htserve::handler::serve_http(
                &Log::new(),
                Default::default(),
                false,
                "127.0.0.1:1".parse().unwrap(),
                server_io,
                router(&["/a"]),
                async move {
                    _ = shutdown_rx.await;
                },
            ),
        );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!server.is_finished());
    shutdown_tx.send(()).unwrap();
    timeout(Duration::from_secs(5), server).await.unwrap().unwrap();
}

fn insecure_tls(alpn: Vec<Vec<u8>>) -> rustls::ClientConfig {
    let mut c =
        rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
    c.alpn_protocols = alpn;
    return c;
}

/// Accepts any certificate - for tests only.
#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        return crate::tls::crypto_provider().signature_verification_algorithms.supported_schemes();
    }

    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        return Ok(ServerCertVerified::assertion());
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        return Ok(HandshakeSignatureValid::assertion());
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        return Ok(HandshakeSignatureValid::assertion());
    }
}

async fn route(routes: &[&str], path: &str) -> Option<String> {
    let port = serve(routes).await;
    let url = Uri::from_str(&format!("http://127.0.0.1:{}{}", port, path)).unwrap();
    let mut conn = htreq::connect(Default::default(), &url).await.unwrap();
    assert_eq!(conn.version(), Some(Version::HTTP_11));
    match htreq::get_text(&Log::new(), Default::default(), &mut conn, &url, &Default::default()).await {
        Ok(body) => return Some(body),
        Err(Error::Status { status, .. }) if status == 404 => return None,
        Err(e) => panic!("Unexpected request failure: {}", e),
    }
}

#[tokio::test]
async fn route_exact() {
    assert_eq!(route(&["", "/a", "/a/b"], "/a/b").await.as_deref(), Some("/a/b "));
}

#[tokio::test]
async fn route_fall_back_past_near_miss() {
    assert_eq!(route(&["", "/foo"], "/fop").await.as_deref(), Some(" /fop"));
    assert_eq!(route(&["/a", "/a/bb"], "/a/b").await.as_deref(), Some("/a /b"));
    assert_eq!(route(&["/a", "/a/b/c"], "/a/b/d").await.as_deref(), Some("/a /b/d"));
}

#[tokio::test]
async fn route_longest_prefix() {
    assert_eq!(route(&["", "/a", "/a/b"], "/a/b/c/d").await.as_deref(), Some("/a/b /c/d"));
}

#[tokio::test]
async fn route_no_match() {
    assert_eq!(route(&["/a"], "/b").await, None);
    assert_eq!(route(&["/a"], "").await, None);
}

#[test]
fn route_rejects_bad_keys() {
    let mut router = PathRouter::<Body>::default();
    assert!(router.insert("a", Box::new(Echo { route: "a".to_string() })).is_err());
    assert!(router.insert("/a/", Box::new(Echo { route: "/a/".to_string() })).is_err());
}

#[tokio::test]
async fn route_root_fallback() {
    assert_eq!(route(&[""], "/a/b").await.as_deref(), Some(" /a/b"));
    assert_eq!(route(&[""], "").await.as_deref(), Some(" "));
}

#[tokio::test]
async fn route_segment_boundary() {
    assert_eq!(route(&["/a"], "/ab").await, None);
    assert_eq!(route(&["/a"], "/ab/c").await, None);
    assert_eq!(route(&["", "/a"], "/ab/c").await.as_deref(), Some(" /ab/c"));
}

fn router(routes: &[&str]) -> Arc<dyn Handler<Body>> {
    let mut router = PathRouter::<Body>::default();
    for route in routes {
        router.insert(route, Box::new(Echo { route: route.to_string() })).unwrap();
    }
    return Arc::new(router);
}

async fn serve(routes: &[&str]) -> u16 {
    let handler = router(routes);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            crate::htserve::handler::root_handle_http(&Log::new(), Default::default(), handler.clone(), stream);
        }
    });
    return port;
}

async fn serve_tls(routes: &[&str]) -> u16 {
    let handler = router(routes);
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let certified_key =
        rustls::sign::CertifiedKey::from_der(
            vec![cert.cert.der().clone()],
            PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
            &crate::tls::crypto_provider(),
        ).unwrap();
    let acceptor =
        crate::htserve::handler::tls_acceptor(Arc::new(rustls::sign::SingleCertAndKey::from(certified_key)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            crate::htserve::handler::root_handle_https(
                &Log::new(),
                Default::default(),
                acceptor.clone(),
                handler.clone(),
                stream,
            );
        }
    });
    return port;
}

#[tokio::test]
async fn tls_http1_forced() {
    let port = serve_tls(&["/a"]).await;
    let url = Uri::from_str(&format!("https://localhost:{}/a/b", port)).unwrap();
    let mut conn =
        htreq::connect_with_tls(Default::default(), &url, insecure_tls(vec![b"http/1.1".to_vec()])).await.unwrap();
    assert_eq!(conn.version(), Some(Version::HTTP_11));
    assert_eq!(
        htreq::get_text(&Log::new(), Default::default(), &mut conn, &url, &Default::default()).await.unwrap(),
        "/a /b"
    );
}

#[tokio::test]
async fn tls_http2() {
    let port = serve_tls(&["/a"]).await;
    let url = Uri::from_str(&format!("https://localhost:{}/a/b", port)).unwrap();
    let log = Log::new();
    let mut conn = htreq::connect_with_tls(Default::default(), &url, insecure_tls(vec![])).await.unwrap();
    assert_eq!(conn.version(), Some(Version::HTTP_2));
    for _ in 0 .. 3 {
        assert_eq!(
            htreq::get_text(&log, Default::default(), &mut conn, &url, &Default::default()).await.unwrap(),
            "/a /b"
        );
    }

    // Relative url works via Host header
    let req =
        http::Request::builder()
            .uri("/a/c")
            .header(http::header::HOST, format!("localhost:{}", port))
            .body(Body::new(Bytes::new()))
            .unwrap();
    assert_eq!(
        String::from_utf8(htreq::send_simple(&log, Default::default(), &mut conn, req).await.unwrap()).unwrap(),
        "/a /c"
    );
}
