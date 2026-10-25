Minimal wrappers and common utilities for using `hyper` as an http client or server.

## Server

Using `hyper` as a http server directly is easy, so there's not much here, mostly:

- Utilities for generating common responses and
- A static file serving method that supports range access (tested with http audio/video media serving in Chrome and Firefox)

In my experience the main thing missing vs a larger http server framework is a router, i.e. an efficient prefix-based map so that dynamic paths can be matched.

### Example

```rust
async fn handle_req(state: Arc<State>, req: Request<Incoming>) -> Result<Response<Body>, Infallible> {
    return Ok(response_200());
}

let listener = TcpListener::bind(&addr).await?;
let handler: Arc<dyn Handler<Body>> = Arc::new(my_router);
loop {
    let (conn, _) = listener.accept().await?;
    root_handle_http(&log, Limits::default(), handler.clone(), conn);
}
```

## Client

Requests are split in to three stages and there are functions for each:

1. Establish a connection (`connect`, `connect_with_tls`, `connect_ips` if you resolve addresses yourself, or `Conn::handshake`).

   This does address resolution including "happy eyeballs" for ipv4/ipv6 resolution. For `https`, HTTP/2 is negotiated via ALPN when the server supports it, otherwise HTTP/1.1.

   You can reuse this connection, or create your own connection pool. There's no connection management beyond this.

2. Send a request and wait for the headers (`send`).
3. Read the body (`receive` or `receive_stream`)

There are helper methods that combine 2 and 3 above:

- `send_simple`
- `get`, `get_text`, `get_json`
- `post`, `post_json`
- `delete`

## Why

Various interfaces of popular libraries weren't type safe and made various edge case custom behaviors hard or impossible to implement. The implementations were large and internally tightly coupled, and the maintainers weren't amenable to uncommon use cases.

This library is primarily for my own consumption, but I'd like it to be useful to other people with a similar vision (composable, minimal abstraction, minimal generic usage, minimal macro usage).

## Testing

`cargo test` runs unit, integration and property (proptest) tests. Property test
failures are recorded in `proptest-regressions/` and replayed on later runs.

Coverage-guided fuzzing of the parsers (`Forwarded`/`X-Forwarded-*`, `Range`,
url joining) lives in `fuzz/` and needs a nightly toolchain and `cargo-fuzz`:

```
cargo +nightly fuzz list
cargo +nightly fuzz run forwarded -- -max_total_time=300
```
