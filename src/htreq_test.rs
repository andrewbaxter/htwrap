//! Tests for the client against misbehaving servers, exercising `Limits`.
#![cfg(test)]

use {
    crate::htreq::{
        Error,
        Limits,
        Stage,
        self,
    },
    http::Uri,
    http_body_util::Full,
    hyper::body::Bytes,
    loga::Log,
    std::{
        future::Future,
        str::FromStr,
        time::Duration,
    },
    tokio::{
        io::{
            AsyncReadExt,
            AsyncWriteExt,
        },
        net::{
            TcpListener,
            TcpStream,
        },
    },
};

type Body = Full<Bytes>;

#[tokio::test]
async fn body_exactly_at_limit() {
    let url = raw_server(|mut s| async move {
        read_request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789").await.unwrap();
        s.flush().await.unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
    }).await;
    let mut conn = htreq::connect::<Body>(limits(), &url).await.unwrap();
    let r = htreq::get(&Log::new(), limits(), &mut conn, &url, &Default::default()).await.unwrap();
    assert_eq!(r, b"0123456789");
}

#[tokio::test]
async fn body_timeout() {
    let url = raw_server(|mut s| async move {
        read_request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n012").await.unwrap();
        s.flush().await.unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
    }).await;
    let mut conn = htreq::connect::<Body>(limits(), &url).await.unwrap();
    let r = htreq::get(&Log::new(), limits(), &mut conn, &url, &Default::default()).await;
    assert!(matches!(r, Err(Error::Timeout(Stage::ReadBody))), "{:?}", r);
}

#[tokio::test]
async fn body_timeout_is_total_not_idle() {
    // Dribble one byte every 100ms; total 300ms limit should fire even though no
    // single gap exceeds it
    let url = raw_server(|mut s| async move {
        read_request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n").await.unwrap();
        for _ in 0 .. 10 {
            s.write_all(b"x").await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }).await;
    let mut conn = htreq::connect::<Body>(limits(), &url).await.unwrap();
    let r = htreq::get(&Log::new(), limits(), &mut conn, &url, &Default::default()).await;
    assert!(matches!(r, Err(Error::Timeout(Stage::ReadBody))), "{:?}", r);
}

#[tokio::test]
async fn body_too_large() {
    let url = raw_server(|mut s| async move {
        read_request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n01234567890123456789").await.unwrap();
        s.flush().await.unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
    }).await;
    let mut conn = htreq::connect::<Body>(limits(), &url).await.unwrap();
    let r = htreq::get(&Log::new(), limits(), &mut conn, &url, &Default::default()).await;
    assert!(matches!(r, Err(Error::BodyTooLarge(10))), "{:?}", r);
}

#[tokio::test]
async fn connect_refused() {
    // Bind then drop to get a port that's (very likely) closed
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let url = Uri::from_str(&format!("http://127.0.0.1:{}/", port)).unwrap();
    let r = htreq::connect::<Body>(limits(), &url).await;
    assert!(matches!(r, Err(Error::Connect(_))), "{:?}", r.err());
}

#[tokio::test]
async fn garbage_response() {
    let url = raw_server(|mut s| async move {
        read_request(&mut s).await;
        s.write_all(b"\x00\xff not http at all\r\n\r\n").await.unwrap();
        s.flush().await.unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
    }).await;
    let mut conn = htreq::connect::<Body>(limits(), &url).await.unwrap();
    let r = htreq::get(&Log::new(), limits(), &mut conn, &url, &Default::default()).await;
    assert!(matches!(r, Err(Error::Http(_)) | Err(Error::ConnectionClosed(_))), "{:?}", r);
}

#[tokio::test]
async fn header_timeout() {
    let url = raw_server(|mut s| async move {
        read_request(&mut s).await;
        tokio::time::sleep(Duration::from_secs(10)).await;
    }).await;
    let mut conn = htreq::connect::<Body>(limits(), &url).await.unwrap();
    let r = htreq::get(&Log::new(), limits(), &mut conn, &url, &Default::default()).await;
    assert!(matches!(r, Err(Error::Timeout(Stage::ReadHeaders))), "{:?}", r);
    let r = htreq::get(&Log::new(), limits(), &mut conn, &url, &Default::default()).await;
    assert!(matches!(r, Err(Error::ConnectionLost)), "{:?}", r);
}

fn limits() -> Limits {
    return Limits::default()
        .with_read_header_time(Duration::from_millis(300))
        .with_read_body_time(Duration::from_millis(300))
        .with_read_idle_time(Duration::from_millis(300))
        .with_read_body_size(10);
}

/// Start a raw tcp server that runs `f` on each accepted connection, return the
/// url.
async fn raw_server<
    F: Future<Output = ()> + Send + 'static,
>(f: impl Fn(TcpStream) -> F + Send + Sync + 'static) -> Uri {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(f(stream));
        }
    });
    return Uri::from_str(&format!("http://127.0.0.1:{}/", port)).unwrap();
}

/// Read until the end of the request headers.
async fn read_request(stream: &mut TcpStream) {
    let mut buf = vec![];
    let mut b = [0u8; 1];
    loop {
        if stream.read(&mut b).await.unwrap() == 0 {
            return;
        }
        buf.push(b[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return;
        }
    }
}

#[tokio::test]
async fn response_then_close() {
    let url = raw_server(|mut s| async move {
        read_request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 5\r\n\r\nhello").await.unwrap();
        s.shutdown().await.unwrap();
    }).await;
    let log = Log::new();
    for _ in 0 .. 20 {
        let mut conn = htreq::connect::<Body>(limits(), &url).await.unwrap();
        assert_eq!(htreq::get_text(&log, limits(), &mut conn, &url, &Default::default()).await.unwrap(), "hello");
        assert!(conn.is_closed());
        let r = htreq::get(&log, limits(), &mut conn, &url, &Default::default()).await;
        assert!(matches!(r, Err(Error::ConnectionLost)), "{:?}", r);
    }
}

#[tokio::test]
async fn server_closes_mid_body() {
    let url = raw_server(|mut s| async move {
        read_request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n012").await.unwrap();
        s.flush().await.unwrap();
        drop(s);
    }).await;
    let mut conn = htreq::connect::<Body>(limits(), &url).await.unwrap();
    let r = htreq::get(&Log::new(), limits(), &mut conn, &url, &Default::default()).await;
    assert!(matches!(r, Err(Error::Http(_)) | Err(Error::ConnectionClosed(_))), "{:?}", r);
}

#[tokio::test]
async fn server_closes_mid_headers() {
    let url = raw_server(|mut s| async move {
        read_request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Le").await.unwrap();
        s.flush().await.unwrap();
        drop(s);
    }).await;
    let mut conn = htreq::connect::<Body>(limits(), &url).await.unwrap();
    let r = htreq::get(&Log::new(), limits(), &mut conn, &url, &Default::default()).await;
    assert!(matches!(r, Err(Error::Http(_)) | Err(Error::ConnectionClosed(_))), "{:?}", r);
}

#[tokio::test]
async fn stream_idle_timeout() {
    let url = raw_server(|mut s| async move {
        read_request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n012").await.unwrap();
        s.flush().await.unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
    }).await;
    let log = Log::new();
    let mut conn = htreq::connect::<Body>(limits(), &url).await.unwrap();
    let req = http::Request::builder().uri(url.clone()).body(Body::new(Bytes::new())).unwrap();
    let (status, _, cont) = htreq::send(&log, limits(), &mut conn, req).await.unwrap();
    assert_eq!(status, 200);
    let mut out = vec![];
    let r = htreq::receive_stream(limits(), cont, &mut out).await;
    assert!(matches!(r, Err(Error::Timeout(Stage::ReadBodyIdle))), "{:?}", r);

    // Data received before the stall was delivered
    assert_eq!(out, b"012");
}

#[tokio::test]
async fn stream_slow_but_not_idle() {
    // Streaming has no total limit, only an idle limit; a slow but steady body
    // (longer than read_body_time in total) completes.
    let url = raw_server(|mut s| async move {
        read_request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n").await.unwrap();
        for _ in 0 .. 20 {
            s.write_all(b"x").await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }).await;
    let log = Log::new();
    let mut conn = htreq::connect::<Body>(limits(), &url).await.unwrap();
    let req = http::Request::builder().uri(url.clone()).body(Body::new(Bytes::new())).unwrap();
    let (_, _, cont) = htreq::send(&log, limits(), &mut conn, req).await.unwrap();
    let mut out = vec![];
    htreq::receive_stream(limits(), cont, &mut out).await.unwrap();
    assert_eq!(out.len(), 20);

    // Streaming isn't bounded by read_body_size either
    assert!(out.len() > limits().read_body_size);
    assert!(!conn.is_closed());
}

#[tokio::test]
async fn unconsumed_body_closes_connection() {
    let url = raw_server(|mut s| async move {
        read_request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789").await.unwrap();
        s.flush().await.unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
    }).await;
    let log = Log::new();
    let mut conn = htreq::connect::<Body>(limits(), &url).await.unwrap();
    let req = http::Request::builder().uri(url.clone()).body(Body::new(Bytes::new())).unwrap();
    let (status, _, cont) = htreq::send(&log, limits(), &mut conn, req).await.unwrap();
    assert_eq!(status, 200);
    drop(cont);
    assert!(conn.is_closed());
    let r = htreq::get(&log, limits(), &mut conn, &url, &Default::default()).await;
    assert!(matches!(r, Err(Error::ConnectionLost)), "{:?}", r);
}
