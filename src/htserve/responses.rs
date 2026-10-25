#[cfg(test)]
mod test {
    use super::{
        parse_ranges,
        RangeError,
    };

    #[test]
    fn ranges_basic() {
        assert_eq!(parse_ranges("bytes=0-9", 100), Ok(vec![(0, 10)]));
        assert_eq!(parse_ranges("bytes=10-", 100), Ok(vec![(10, 100)]));
        assert_eq!(parse_ranges("bytes=-10", 100), Ok(vec![(90, 100)]));
        assert_eq!(parse_ranges("bytes=0-9, 20-29", 100), Ok(vec![(0, 10), (20, 30)]));
    }

    #[test]
    fn ranges_clamped() {
        assert_eq!(parse_ranges("bytes=90-200", 100), Ok(vec![(90, 100)]));
        assert_eq!(parse_ranges("bytes=-200", 100), Ok(vec![(0, 100)]));
    }

    #[test]
    fn ranges_invalid() {
        assert!(matches!(parse_ranges("bytes=500-100", 1000), Err(RangeError::Invalid(_))));
        assert!(matches!(parse_ranges("bytes=-", 1000), Err(RangeError::Invalid(_))));
        assert!(matches!(parse_ranges("bytes=-0", 1000), Err(RangeError::Invalid(_))));
        assert!(matches!(parse_ranges("items=0-1", 1000), Err(RangeError::Invalid(_))));
        assert!(matches!(parse_ranges("bytes=x-1", 1000), Err(RangeError::Invalid(_))));
        let many =
            format!("bytes={}", (0 .. 40).map(|i| format!("{}-{}", i * 2, i * 2)).collect::<Vec<_>>().join(","));
        assert!(matches!(parse_ranges(&many, 1000), Err(RangeError::Invalid(_))));
    }

    #[test]
    fn ranges_unsatisfiable() {
        assert_eq!(parse_ranges("bytes=100-", 100), Err(RangeError::Unsatisfiable));
        assert_eq!(parse_ranges("bytes=500-600", 100), Err(RangeError::Unsatisfiable));

        // One satisfiable range keeps the request valid
        assert_eq!(parse_ranges("bytes=500-600, 0-0", 100), Ok(vec![(0, 1)]));
    }
}

use {
    futures::TryStreamExt,
    http::{
        HeaderMap,
        HeaderValue,
        Response,
        StatusCode,
        Uri,
        header::{
            ACCEPT_RANGES,
            CACHE_CONTROL,
            CONTENT_LENGTH,
            CONTENT_RANGE,
            CONTENT_TYPE,
            LOCATION,
            RANGE,
        },
    },
    http_body::Frame,
    http_body_util::{
        BodyExt,
        combinators::BoxBody,
    },
    hyper::body::Bytes,
    serde::Serialize,
    std::path::Path,
    tokio::{
        fs::File,
        io::{
            AsyncReadExt,
            AsyncSeekExt,
        },
    },
};

/// Maximum number of ranges accepted in a single request. Many small ranges are a
/// classic amplification vector.
pub const MAX_RANGES: usize = 32;

pub fn add_header_cache_immutable(headers: &mut HeaderMap) {
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=2147483648,immutable"));
}

pub type Body = BoxBody<Bytes, std::io::Error>;

pub fn body_empty() -> Body {
    return http_body_util::Full::new(Bytes::new())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::Other, ""))
        .boxed();
}

pub fn body_full(data: Vec<u8>) -> Body {
    return http_body_util::Full::new(Bytes::from(data))
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::Other, ""))
        .boxed();
}

pub fn body_json(data: impl Serialize) -> Body {
    return body_full(serde_json::to_vec(&data).unwrap());
}

/// Parse a `Range` header value into `(start, end)` pairs with exclusive `end`,
/// clamped to `total_len`. Per RFC 9110, individually unsatisfiable ranges are
/// dropped and only if none remain is the result `Unsatisfiable`.
pub fn parse_ranges(header: &str, total_len: u64) -> Result<Vec<(u64, u64)>, RangeError> {
    let Some(ranges_text) = header.strip_prefix("bytes=") else {
        return Err(RangeError::Invalid("Range missing bytes= prefix"));
    };
    let mut ranges = vec![];
    let mut count = 0;
    for range in ranges_text.split(',') {
        count += 1;
        if count > MAX_RANGES {
            return Err(RangeError::Invalid("Too many ranges"));
        }
        let Some((start, end)) = range.trim().split_once('-') else {
            return Err(RangeError::Invalid("Range missing -"));
        };
        let start = if start.is_empty() {
            None
        } else {
            Some(u64::from_str_radix(start, 10).map_err(|_| RangeError::Invalid("Invalid range start"))?)
        };
        let end = if end.is_empty() {
            None
        } else {
            Some(u64::from_str_radix(end, 10).map_err(|_| RangeError::Invalid("Invalid range end"))?)
        };
        let (actual_start, actual_end) = match (start, end) {
            (Some(start), Some(end)) => {
                if end < start {
                    return Err(RangeError::Invalid("Range end before start"));
                }
                (start, end.saturating_add(1).min(total_len))
            },
            (Some(start), None) => (start, total_len),
            (None, Some(suffix_len)) => {
                if suffix_len == 0 {
                    return Err(RangeError::Invalid("Zero-length suffix range"));
                }
                (total_len.saturating_sub(suffix_len), total_len)
            },
            (None, None) => {
                return Err(RangeError::Invalid("Range unbounded on both sides"));
            },
        };
        if actual_start >= actual_end {
            // Unsatisfiable (start past end of resource), skip
            continue;
        }
        ranges.push((actual_start, actual_end));
    }
    if ranges.is_empty() {
        return Err(RangeError::Unsatisfiable);
    }
    return Ok(ranges);
}

#[derive(Debug, PartialEq, Eq)]
pub enum RangeError {
    /// Malformed header; respond 400.
    Invalid(&'static str),
    /// Well-formed but no range overlaps the resource; respond 416.
    Unsatisfiable,
}

pub fn response_200() -> Response<Body> {
    return Response::builder().status(200).body(body_empty()).unwrap();
}

pub fn response_200_html(body: Vec<u8>) -> Response<Body> {
    return Response::builder().status(200).header(CONTENT_TYPE, "text/html").body(body_full(body)).unwrap();
}

pub fn response_200_json(v: impl Serialize) -> Response<Body> {
    return Response::builder().status(200).header(CONTENT_TYPE, "application/json").body(body_json(v)).unwrap();
}

pub fn response_301(url: &Uri) -> Response<Body> {
    return Response::builder()
        .status(StatusCode::MOVED_PERMANENTLY)
        .header(LOCATION, url.to_string())
        .body(body_empty())
        .unwrap();
}

pub fn response_302(url: &Uri) -> Response<Body> {
    return Response::builder()
        .status(StatusCode::FOUND)
        .header(LOCATION, url.to_string())
        .body(body_empty())
        .unwrap();
}

pub fn response_400(message: impl ToString) -> Response<Body> {
    return Response::builder().status(400).body(body_full(message.to_string().into_bytes())).unwrap();
}

pub fn response_401() -> Response<Body> {
    return Response::builder().status(401).body(body_empty()).unwrap();
}

pub fn response_403() -> Response<Body> {
    return Response::builder().status(403).body(body_empty()).unwrap();
}

pub fn response_404() -> Response<Body> {
    return Response::builder().status(404).body(body_empty()).unwrap();
}

pub fn response_416(total_len: u64) -> Response<Body> {
    return Response::builder()
        .status(StatusCode::RANGE_NOT_SATISFIABLE)
        .header(CONTENT_RANGE, format!("bytes */{}", total_len))
        .body(body_empty())
        .unwrap();
}

pub fn response_429() -> Response<Body> {
    return Response::builder().status(429).body(body_empty()).unwrap();
}

pub fn response_503() -> Response<Body> {
    return Response::builder().status(503).body(body_empty()).unwrap();
}

pub fn response_503_text(message: impl ToString) -> Response<Body> {
    return Response::builder().status(503).body(body_full(message.to_string().into_bytes())).unwrap();
}

/// Serve a file, with support for `Range` requests (single and multipart). Returns
/// 404 if the path doesn't exist or isn't a file, 400/416 for bad ranges. IO
/// errors other than not-found are returned as errors.
pub async fn response_file(
    req_headers: &HeaderMap,
    mimetype: &str,
    local_path: &Path,
    immutable: bool,
    add_headers: &HeaderMap,
) -> Result<Response<Body>, std::io::Error> {
    let meta1 = match tokio::fs::metadata(local_path).await {
        Ok(m) => m,
        Err(e) => {
            match e.kind() {
                std::io::ErrorKind::NotFound => {
                    return Ok(response_404());
                },
                _ => {
                    return Err(e);
                },
            }
        },
    };
    if !meta1.is_file() {
        return Ok(response_404());
    }
    let total_len = meta1.len();
    let mut file = File::open(&local_path).await?;
    let common_headers = |resp: http::response::Builder| {
        let mut resp = resp;
        for (k, v) in add_headers {
            resp = resp.header(k, v);
        }
        resp = resp.header(ACCEPT_RANGES, "bytes");
        if immutable {
            add_header_cache_immutable(resp.headers_mut().unwrap());
        }
        return resp;
    };
    if let Some(ranges) = req_headers.get(RANGE) {
        let Ok(ranges) = ranges.to_str() else {
            return Ok(response_400("Range header isn't valid text"));
        };
        let mut ranges = match parse_ranges(ranges, total_len) {
            Ok(r) => r,
            Err(RangeError::Invalid(m)) => return Ok(response_400(m)),
            Err(RangeError::Unsatisfiable) => return Ok(response_416(total_len)),
        };
        if ranges.len() == 1 {
            let (start, end) = ranges.pop().unwrap();
            file.seek(tokio::io::SeekFrom::Start(start)).await?;
            let resp =
                common_headers(Response::builder().status(StatusCode::PARTIAL_CONTENT))
                    .header(CONTENT_TYPE, mimetype)
                    .header(CONTENT_RANGE, format!("bytes {}-{}/{}", start, end - 1, total_len))
                    .header(CONTENT_LENGTH, end - start);
            return Ok(
                resp
                    .body(
                        http_body_util::StreamBody::new(
                            tokio_util::io::ReaderStream::new(file.take(end - start)).map_ok(Frame::data),
                        ).boxed(),
                    )
                    .unwrap(),
            );
        } else {
            let boundary = "3d6b6a416f9b5";
            let mut content_len = 0u64;
            let mut ranges2 = vec![];
            for (i, (start, end)) in ranges.into_iter().enumerate() {
                let subheader =
                    format!("{}--{}\r\nContent-Type: {}\r\nContent-Range: bytes {}-{}/{}\r\n\r\n", if i == 0 {
                        ""
                    } else {
                        "\r\n"
                    }, boundary, mimetype, start, end - 1, total_len).into_bytes();
                content_len += subheader.len() as u64 + (end - start);
                ranges2.push((start, end, subheader));
            }
            let ranges = ranges2;
            let footer = format!("\r\n--{}--\r\n", boundary).into_bytes();
            content_len += footer.len() as u64;
            let resp =
                common_headers(Response::builder().status(StatusCode::PARTIAL_CONTENT))
                    .header(CONTENT_TYPE, format!("multipart/byteranges; boundary={boundary}"))
                    .header(CONTENT_LENGTH, content_len);
            return Ok(resp.body(BoxBody::new(http_body_util::StreamBody::new(async_stream::try_stream!{
                for (start, end, subheader) in ranges {
                    yield Frame::data(Bytes::from(subheader));
                    file.seek(tokio::io::SeekFrom::Start(start)).await?;
                    let mut remaining = end - start;
                    while remaining > 0 {
                        let chunk_len = (1u64 << 20).min(remaining) as usize;
                        let mut buf = vec![
                            0u8;
                            chunk_len
                        ];
                        file.read_exact(&mut buf).await?;
                        remaining -= chunk_len as u64;
                        yield Frame::data(Bytes::from(buf));
                    }
                }
                yield Frame::data(Bytes::from(footer));
            }))).unwrap());
        }
    } else {
        let resp =
            common_headers(Response::builder().status(StatusCode::OK))
                .header(CONTENT_TYPE, mimetype)
                .header(CONTENT_LENGTH, total_len);
        return Ok(
            resp
                .body(
                    http_body_util::StreamBody::new(
                        tokio_util::io::ReaderStream::new(file).map_ok(Frame::data),
                    ).boxed(),
                )
                .unwrap(),
        );
    }
}
