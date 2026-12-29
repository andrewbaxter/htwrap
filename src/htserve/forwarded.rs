use {
    flowcontrol::shed,
    http::{
        HeaderMap,
        HeaderValue,
        Uri,
    },
    std::{
        borrow::Cow,
        fmt::Display,
        net::{
            IpAddr,
            SocketAddr,
        },
        str::FromStr,
    },
};

pub const FORWARDED_FOR: &str = "X-Forwarded-For";
pub const FORWARDED_HOST: &str = "X-Forwarded-Host";
pub const FORWARDED_PATH: &str = "X-Forwarded-Path";
pub const FORWARDED_PROTO: &str = "X-Forwarded-Proto";

#[derive(Debug)]
pub enum Error {
    /// A header value wasn't valid UTF-8. The first element is the header name.
    HeaderInvalidUtf8(&'static str, Vec<u8>),
    HeaderInvalidValue(http::header::InvalidHeaderValue),
    /// A `for` node isn't an ip, `unknown`, or obfuscated identifier (each with an
    /// optional port).
    InvalidNode(String),
    /// A `Forwarded` element wasn't `key=value`.
    InvalidPair(String),
    /// `X-Forwarded-*` headers present but with inconsistent numbers of values.
    MismatchedCounts,
    MissingHost,
    /// Can't build a url because a hop is missing `proto` or `host`.
    MissingProto,
    /// A `Forwarded` hop repeated a parameter. The element is the parameter name.
    Repeated(&'static str),
    UriInvalid(http::uri::InvalidUri),
}

impl Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::HeaderInvalidUtf8(h, v) => write!(
                f,
                "Invalid UTF-8 in {} header: {}",
                h,
                String::from_utf8_lossy(v)
            ),
            Error::InvalidPair(p) => write!(f, "Invalid Forwarded key=value pair: {}", p),
            Error::Repeated(k) => write!(f, "Forwarded hop repeats parameter {}", k),
            Error::InvalidNode(n) => write!(f, "Invalid forwarded node (ip/port): {}", n),
            Error::MismatchedCounts => "Mismatched X-Forwarded-* header value counts".fmt(f),
            Error::MissingProto => "Forwarded hop is missing proto".fmt(f),
            Error::MissingHost => "Forwarded hop is missing host".fmt(f),
            Error::UriInvalid(e) => write!(f, "Forwarded hop produces invalid url: {}", e),
            Error::HeaderInvalidValue(e) => write!(f, "Forwarded value isn't valid in a header: {}", e),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::UriInvalid(e) => Some(e),
            Error::HeaderInvalidValue(e) => Some(e),
            _ => None,
        }
    }
}

pub type Forwarded<'a> = Vec<ForwardedHop<'a>>;

#[derive(PartialEq, Eq, Debug, Clone)]
pub struct ForwardedHop<'a> {
    pub for_: Option<Node>,
    pub host: Option<Cow<'a, [u8]>>,
    pub path: Option<Cow<'a, [u8]>>,
    pub proto: Option<Cow<'a, [u8]>>,
}

impl<'a> ForwardedHop<'a> {
    pub fn to_owned(&self) -> ForwardedHop<'static> {
        return ForwardedHop {
            for_: self.for_.clone(),
            proto: self.proto.as_ref().map(|x| Cow::Owned(x.to_vec())),
            host: self.host.as_ref().map(|x| Cow::Owned(x.to_vec())),
            path: self.path.as_ref().map(|x| Cow::Owned(x.to_vec())),
        };
    }

    /// The absolute base url (`proto://host/path`) this hop received.
    pub fn uri(&self) -> Result<Uri, Error> {
        let proto = self.proto.as_ref().ok_or(Error::MissingProto)?;
        let host = self.host.as_ref().ok_or(Error::MissingHost)?;
        let path = self.path.as_deref().unwrap_or(b"");
        let uri_str =
            format!(
                "{}://{}{}",
                utf8("Forwarded proto", proto)?,
                utf8("Forwarded host", host)?,
                utf8("Forwarded path", path)?
            );
        return Uri::from_str(&uri_str).map_err(Error::UriInvalid);
    }
}

/// Prepare the current header into a new forwarded hop in order to continue to
/// forward a message.
pub fn get_forwarded_current<'a>(req_uri: &'a Uri, peer: SocketAddr) -> ForwardedHop<'a> {
    let host;
    match req_uri.authority() {
        Some(authority) => {
            host = authority.as_str().rsplit("@").next();
        },
        None => {
            host = None;
        },
    }
    return ForwardedHop {
        for_: Some(Node::new(peer.ip(), Some(peer.port()))),
        proto: req_uri.scheme_str().map(|x| Cow::Borrowed(x.as_bytes())),
        host: host.map(|x| Cow::Borrowed(x.as_bytes())),
        path: Some(Cow::Borrowed(req_uri.path().as_bytes())),
    };
}

/// Get the absolute base url the client initially sent the request to, before
/// rewrites due to forwarding. This uses the first hop from `Forwarded` or the
/// `X-Forwarded` headers. If empty just returns the directly provided url with the
/// path removed.
pub fn get_original_base_url(direct: &Uri, forwarded: &[ForwardedHop]) -> Result<Uri, Error> {
    let out = shed!{
        let Some(first) = forwarded.first() else {
            let mut parts = direct.clone().into_parts();
            parts.path_and_query = Some(http::uri::PathAndQuery::from_static("/"));
            break Uri::from_parts(parts).map_err(|_| Error::MissingHost)?;
        };
        break first.uri()?;
    };
    if out.host().unwrap_or_default() == "" {
        return Err(Error::MissingHost);
    }
    return Ok(out);
}

/// This gets the IP of the client that initially sent the request, i.e. the `for`
/// of the first hop. Falls back to `current_peer` if the first hop has no `for` or
/// it isn't an address (`unknown`/obfuscated).
pub fn get_original_peer_ip(forwarded: &[ForwardedHop], current_peer: IpAddr) -> IpAddr {
    shed!{
        let Some(v) = forwarded.iter().next() else {
            break;
        };
        let Some(addr) = v.for_.as_ref().and_then(|n| n.ip()) else {
            break;
        };
        return addr;
    };
    return current_peer;
}

fn is_obfuscated(s: &str) -> bool {
    return s.starts_with('_') && s.len() > 1 &&
        s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-');
}

fn is_tchar(b: u8) -> bool {
    return b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
}

#[derive(PartialEq, Eq, Debug, Clone)]
pub struct Node {
    pub name: NodeName,
    pub port: Option<NodePort>,
}

impl Node {
    pub fn ip(&self) -> Option<IpAddr> {
        match &self.name {
            NodeName::Ip(ip) => return Some(*ip),
            _ => return None,
        }
    }

    pub fn new(ip: IpAddr, port: Option<u16>) -> Self {
        return Node {
            name: NodeName::Ip(ip),
            port: port.map(NodePort::Port),
        };
    }

    /// Render in `Forwarded` syntax (without quotes).
    pub fn to_string(&self) -> String {
        let mut out = match &self.name {
            NodeName::Ip(IpAddr::V4(a)) => a.to_string(),
            NodeName::Ip(IpAddr::V6(a)) => format!("[{}]", a),
            NodeName::Unknown => "unknown".to_string(),
            NodeName::Obfuscated(s) => s.clone(),
        };
        match &self.port {
            Some(NodePort::Port(p)) => out.push_str(&format!(":{}", p)),
            Some(NodePort::Obfuscated(s)) => out.push_str(&format!(":{}", s)),
            None => { },
        }
        return out;
    }
}

/// A node identifier.
#[derive(PartialEq, Eq, Debug, Clone)]
pub enum NodeName {
    Ip(IpAddr),
    /// An opaque identifier generated by the proxy, starting with `_`.
    Obfuscated(String),
    /// The proxy declined to identify the node (`unknown`).
    Unknown,
}

/// A node port.
#[derive(PartialEq, Eq, Debug, Clone)]
pub enum NodePort {
    /// An opaque identifier generated by the proxy, starting with `_`.
    Obfuscated(String),
    Port(u16),
}

/// Parses all `X-Forwarded-*` or `Forwarded` headers into a list of hops, first
/// hop (closest to the original client) first. If `Forwarded` is present the
/// `X-Forwarded-*` headers are ignored.
///
/// For `X-Forwarded-*`, each header is expected to have one value per hop, except
/// that a single `X-Forwarded-Proto`/`Host`/`Path` value is accepted alongside
/// multiple `X-Forwarded-For` entries (the common proxy configuration) and
/// attributed to the first hop.
pub fn parse_all_forwarded<'a>(headers: &'a HeaderMap) -> Result<Forwarded<'a>, Error> {
    if headers.contains_key(http::header::FORWARDED) {
        let mut out = vec![];
        for v in headers.get_all(http::header::FORWARDED) {
            out.extend(parse_forwarded(&v)?);
        }
        return Ok(out);
    }
    let mut separate_for = vec![];
    for v in headers.get_all(FORWARDED_FOR) {
        separate_for.extend(parse_forwarded_for(&v)?);
    }
    let separate_proto = headers.get_all(FORWARDED_PROTO).iter().collect::<Vec<_>>();
    let separate_host = headers.get_all(FORWARDED_HOST).iter().collect::<Vec<_>>();
    let separate_path = headers.get_all(FORWARDED_PATH).iter().collect::<Vec<_>>();
    let want_len =
        [separate_for.len(), separate_proto.len(), separate_host.len(), separate_path.len()]
            .into_iter()
            .max()
            .unwrap();
    if want_len == 0 {
        return Ok(vec![]);
    }
    let check = |len: usize| {
        return len == 0 || len == 1 || len == want_len;
    };
    if !check(separate_proto.len()) || !check(separate_host.len()) || !check(separate_path.len()) ||
        !(separate_for.len() == 0 || separate_for.len() == want_len) {
        return Err(Error::MismatchedCounts);
    }
    let pick = |v: &Vec<&'a HeaderValue>, i: usize| -> Option<Cow<'a, [u8]>> {
        if v.len() == want_len {
            return Some(Cow::Borrowed(v[i].as_bytes()));
        } else if v.len() == 1 && i == 0 {
            return Some(Cow::Borrowed(v[0].as_bytes()));
        } else {
            return None;
        }
    };
    let mut out = vec![];
    for i in 0 .. want_len {
        out.push(ForwardedHop {
            for_: separate_for.get(i).cloned(),
            proto: pick(&separate_proto, i),
            host: pick(&separate_host, i),
            path: pick(&separate_path, i),
        });
    }
    return Ok(out);
}

/// Parse a `Forwarded` header value.
pub fn parse_forwarded<'a>(v: &'a HeaderValue) -> Result<Forwarded<'a>, Error> {
    let mut out = vec![];
    for hop in split_unquoted(v.as_bytes(), b',') {
        let mut r#for = None;
        let mut proto = None;
        let mut host = None;
        let mut path = None;
        for kv in split_unquoted(hop, b';') {
            let kv = kv.trim_ascii();
            if kv.is_empty() {
                continue;
            }
            let mut kv_splits = kv.splitn(2, |x| *x == b'=');
            let k = kv_splits.next().unwrap().trim_ascii().to_ascii_lowercase();
            let Some(v) = kv_splits.next() else {
                return Err(Error::InvalidPair(String::from_utf8_lossy(kv).into_owned()));
            };
            let v = unquote(v);
            match k.as_slice() {
                b"for" => {
                    if r#for.is_some() {
                        return Err(Error::Repeated("for"));
                    }
                    r#for = Some(parse_node(utf8("Forwarded for", &v)?)?);
                },
                b"proto" => {
                    if proto.is_some() {
                        return Err(Error::Repeated("proto"));
                    }
                    proto = Some(v);
                },
                b"host" => {
                    if host.is_some() {
                        return Err(Error::Repeated("host"));
                    }
                    host = Some(v);
                },
                b"path" => {
                    if path.is_some() {
                        return Err(Error::Repeated("path"));
                    }
                    path = Some(v);
                },
                _ => { },
            }
        }
        out.push(ForwardedHop {
            for_: r#for,
            proto: proto,
            host: host,
            path: path,
        });
    }
    return Ok(out);
}

/// Parse an `X-Forwarded-For`
pub fn parse_forwarded_for(v: &HeaderValue) -> Result<Vec<Node>, Error> {
    let v = utf8(FORWARDED_FOR, v.as_bytes())?;
    let mut out = vec![];
    for addr in v.split(',') {
        out.push(parse_node(addr.trim())?);
    }
    return Ok(out);
}

pub fn parse_node(v: &str) -> Result<Node, Error> {
    let err = || Error::InvalidNode(v.to_string());
    let (name_str, port_str) = if let Some(rest) = v.strip_prefix('[') {
        let Some((ip, after)) = rest.split_once(']') else {
            return Err(err());
        };
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or_else(err)?),
        };
        (ip, port)
    } else if v.matches(':').count() > 1 {
        // Bare ipv6 (as written by common proxies in `X-Forwarded-For`), can't have a port
        (v, None)
    } else {
        match v.split_once(':') {
            Some((ip, port)) => (ip, Some(port)),
            None => (v, None),
        }
    };
    let name = if name_str == "unknown" {
        NodeName::Unknown
    } else if is_obfuscated(name_str) {
        NodeName::Obfuscated(name_str.to_string())
    } else {
        NodeName::Ip(IpAddr::from_str(name_str).map_err(|_| err())?)
    };
    let port = match port_str {
        Some(p) if is_obfuscated(p) => Some(NodePort::Obfuscated(p.to_string())),
        Some(p) => Some(NodePort::Port(u16::from_str(p).map_err(|_| err())?)),
        None => None,
    };
    return Ok(Node {
        name: name,
        port: port,
    });
}

/// Write a `Forwarded` parameter value, quoting it if it isn't a bare token.
fn push_value(out: &mut Vec<u8>, v: &[u8]) {
    if !v.is_empty() && v.iter().all(|b| is_tchar(*b)) {
        out.extend(v);
    } else {
        out.push(b'"');
        for b in v {
            if *b == b'"' || *b == b'\\' {
                out.push(b'\\');
            }
            out.push(*b);
        }
        out.push(b'"');
    }
}

/// Turn a list of forwarded hops into `Forwarded` header, replacing any existing.
pub fn render_to_forwarded(m: &mut HeaderMap, f: &Forwarded) -> Result<(), Error> {
    let mut out = vec![];
    for (hop_i, hop) in f.iter().enumerate() {
        if hop_i > 0 {
            out.extend(b", ");
        }
        let mut params: Vec<(&[u8], Vec<u8>)> = vec![];
        if let Some(node) = &hop.for_ {
            params.push((b"for", node.to_string().into_bytes()));
        }
        if let Some(proto) = &hop.proto {
            params.push((b"proto", proto.to_vec()));
        }
        if let Some(host) = &hop.host {
            params.push((b"host", host.to_vec()));
        }
        if let Some(path) = &hop.path {
            params.push((b"path", path.to_vec()));
        }
        for (i, (k, v)) in params.into_iter().enumerate() {
            if i > 0 {
                out.extend(b"; ");
            }
            out.extend(k);
            out.push(b'=');
            push_value(&mut out, &v);
        }
    }
    m.insert(http::header::FORWARDED, HeaderValue::from_bytes(&out).map_err(Error::HeaderInvalidValue)?);
    return Ok(());
}

/// Turn a list of forwarded hops into a set of `X-Forwarded-*` headers (appended).
pub fn render_to_x_forwarded(m: &mut HeaderMap, f: &Forwarded) -> Result<(), Error> {
    let mut for_out = vec![];
    for hop in f {
        if let Some(node) = &hop.for_ {
            // X-Forwarded-For conventionally carries only addresses
            for_out.push(match &node.name {
                NodeName::Ip(ip) => ip.to_string(),
                NodeName::Unknown => "unknown".to_string(),
                NodeName::Obfuscated(s) => s.clone(),
            });
        }
        if let Some(proto) = &hop.proto {
            m.append(FORWARDED_PROTO, HeaderValue::from_bytes(&proto).map_err(Error::HeaderInvalidValue)?);
        }
        if let Some(host) = &hop.host {
            m.append(FORWARDED_HOST, HeaderValue::from_bytes(&host).map_err(Error::HeaderInvalidValue)?);
        }
        if let Some(path) = &hop.path {
            m.append(FORWARDED_PATH, HeaderValue::from_bytes(&path).map_err(Error::HeaderInvalidValue)?);
        }
    }
    if !for_out.is_empty() {
        let joined = for_out.join(", ");
        m.append(FORWARDED_FOR, HeaderValue::from_str(&joined).map_err(Error::HeaderInvalidValue)?);
    }
    return Ok(());
}

/// Split on `sep`, ignoring separators inside quoted strings.
fn split_unquoted(v: &[u8], sep: u8) -> Vec<&[u8]> {
    let mut out = vec![];
    let mut start = 0;
    let mut in_quote = false;
    let mut i = 0;
    while i < v.len() {
        match v[i] {
            b'\\' if in_quote => {
                i += 1;
            },
            b'"' => {
                in_quote = !in_quote;
            },
            b if b == sep && !in_quote => {
                out.push(&v[start .. i]);
                start = i + 1;
            },
            _ => { },
        }
        i += 1;
    }
    out.push(&v[start..]);
    return out;
}

pub fn strip_all_forwarded(headers: &mut HeaderMap) {
    while let Some(_) = headers.remove(FORWARDED_FOR) { }
    while let Some(_) = headers.remove(FORWARDED_PROTO) { }
    while let Some(_) = headers.remove(FORWARDED_HOST) { }
    while let Some(_) = headers.remove(FORWARDED_PATH) { }
    while let Some(_) = headers.remove(http::header::FORWARDED) { }
}

/// Return the trailing hops that were written by trusted proxies, given the
/// address of the directly connected peer and a predicate for trusted proxy
/// addresses. Walks from the end and stops at the first hop whose `for` isn't a
/// trusted address. Returns an empty slice if the direct peer isn't trusted. The
/// result can be passed to `get_original_peer_ip` and `get_original_base_url`.
pub fn trusted_hops<
    'a,
    'b,
>(forwarded: &'b Forwarded<'a>, direct_peer: IpAddr, trusted: impl Fn(IpAddr) -> bool) -> &'b [ForwardedHop<'a>] {
    if !trusted(direct_peer) {
        return &[];
    }
    let mut start = forwarded.len();
    while start > 0 {
        // The sender of hop `start - 1` is trusted, so keep it
        start -= 1;
        let Some(ip) = forwarded[start].for_.as_ref().and_then(|n| n.ip()) else {
            break;
        };
        if !trusted(ip) {
            break;
        }
    }
    return &forwarded[start..];
}

/// Remove quotes and unescape a parameter value. Unquoted values are accepted
/// as-is, even where the RFC requires quotes.
fn unquote(v: &[u8]) -> Cow<'_, [u8]> {
    let v = v.trim_ascii();
    let Some(inner) = v.strip_prefix(b"\"") else {
        return Cow::Borrowed(v);
    };

    // Anything after the closing quote is ignored; a missing closing quote is
    // tolerated
    let mut end = inner.len();
    let mut i = 0;
    while i < inner.len() {
        match inner[i] {
            b'\\' => i += 1,
            b'"' => {
                end = i;
                break;
            },
            _ => { },
        }
        i += 1;
    }
    let inner = &inner[..end];
    if !inner.contains(&b'\\') {
        return Cow::Borrowed(inner);
    }
    let mut out = Vec::with_capacity(inner.len());
    let mut i = 0;
    while i < inner.len() {
        if inner[i] == b'\\' && i + 1 < inner.len() {
            i += 1;
        }
        out.push(inner[i]);
        i += 1;
    }
    return Cow::Owned(out);
}

fn utf8<'a>(header: &'static str, v: &'a [u8]) -> Result<&'a str, Error> {
    return std::str::from_utf8(v).map_err(|_| Error::HeaderInvalidUtf8(header, v.to_vec()));
}
