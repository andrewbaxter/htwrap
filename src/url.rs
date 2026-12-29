#[cfg(test)]
mod test {
    use crate::url::{
        Error,
        UriJoin,
        new_abs_url,
    };

    #[test]
    fn test_new_abs_url_rejects_degenerate() {
        assert!(matches!(new_abs_url("://:"), Err(Error::MissingSchemeOrAuthority)));
        assert!(matches!(new_abs_url("-://a.b"), Err(Error::MissingSchemeOrAuthority)));
        assert!(matches!(new_abs_url("https://"), Err(_)));
        assert!(matches!(new_abs_url("/a/b"), Err(Error::MissingSchemeOrAuthority)));
        assert!(new_abs_url("https://a.b").is_ok());
    }

    #[test]
    fn test_uri_join_abs() {
        assert_eq!(new_abs_url("https://a.b").unwrap().join("udp://c.d").unwrap(), new_abs_url("udp://c.d").unwrap());
    }

    #[test]
    fn test_uri_join_dotdot() {
        assert_eq!(
            new_abs_url("https://a.b/c/d").unwrap().join("../x").unwrap(),
            new_abs_url("https://a.b/c/x").unwrap()
        );
        assert_eq!(
            new_abs_url("https://a.b/c/d").unwrap().join("../../x").unwrap(),
            new_abs_url("https://a.b/x").unwrap()
        );
        assert!(matches!(new_abs_url("https://a.b/c").unwrap().join("../../x"), Err(Error::PathEscapesRoot)));
    }

    #[test]
    fn test_uri_join_fragment() {
        assert_eq!(
            new_abs_url("https://a.b/c").unwrap().join("x?y#z").unwrap(),
            new_abs_url("https://a.b/c/x?y#z").unwrap()
        );
        assert_eq!(
            new_abs_url("https://a.b/c").unwrap().join(".#z").unwrap(),
            new_abs_url("https://a.b/c#z").unwrap()
        );
    }

    #[test]
    fn test_uri_join_merge_path() {
        assert_eq!(new_abs_url("https://a.b/c").unwrap().join("x").unwrap(), new_abs_url("https://a.b/c/x").unwrap());
    }

    #[test]
    fn test_uri_join_merge_root_path() {
        assert_eq!(new_abs_url("https://a.b/c").unwrap().join("/x").unwrap(), new_abs_url("https://a.b/x").unwrap());
    }

    #[test]
    fn test_uri_join_new_path() {
        assert_eq!(new_abs_url("https://a.b").unwrap().join("x").unwrap(), new_abs_url("https://a.b/x").unwrap());
    }

    #[test]
    fn test_uri_join_new_query() {
        assert_eq!(
            new_abs_url("https://a.b/c").unwrap().join("x?y").unwrap(),
            new_abs_url("https://a.b/c/x?y").unwrap()
        );
    }

    #[test]
    fn test_uri_join_new_root_path() {
        assert_eq!(new_abs_url("https://a.b").unwrap().join("/x").unwrap(), new_abs_url("https://a.b/x").unwrap());
    }

    #[test]
    fn test_uri_join_query_with_url_is_not_abs() {
        assert_eq!(
            new_abs_url("https://a.b").unwrap().join("x?next=https://c.d/e").unwrap(),
            new_abs_url("https://a.b/x?next=https://c.d/e").unwrap()
        );
    }

    #[test]
    fn test_uri_join_replace_query() {
        assert_eq!(
            new_abs_url("https://a.b/c?d").unwrap().join("x?y").unwrap(),
            new_abs_url("https://a.b/c/x?y").unwrap()
        );
    }

    #[test]
    fn test_url_strip_suffix() {
        assert_eq!(
            new_abs_url("https://a.b/c/d").unwrap().trim_suffix("/d").unwrap(),
            Some(new_abs_url("https://a.b/c").unwrap())
        );
        assert_eq!(new_abs_url("https://a.b/c/d").unwrap().trim_suffix("/x").unwrap(), None);
    }
}

use {
    http::{
        Uri,
        uri::{
            InvalidUri,
            InvalidUriParts,
            Parts,
            PathAndQuery,
        },
    },
    std::{
        fmt::Display,
        net::{
            IpAddr,
            Ipv4Addr,
            Ipv6Addr,
        },
        str::FromStr,
    },
};

pub trait IpUrl {
    /// Format the ip for use as the host portion of a url (ipv6 is bracketed).
    fn as_url_host(self) -> String;
}

impl IpUrl for IpAddr {
    fn as_url_host(self) -> String {
        match self {
            IpAddr::V4(i) => return i.as_url_host(),
            IpAddr::V6(i) => return i.as_url_host(),
        }
    }
}

impl IpUrl for Ipv4Addr {
    fn as_url_host(self) -> String {
        return format!("{}", self);
    }
}

impl IpUrl for Ipv6Addr {
    fn as_url_host(self) -> String {
        return format!("[{}]", self);
    }
}

pub trait UriJoin {
    /// Append a path to the url. Unlike RFC 3986 resolution, the base url's path is
    /// treated as a directory: `https://a.b/c` joined with `x` is `https://a.b/c/x`. A
    /// path starting with `/` replaces the base path, an absolute url replaces
    /// everything. `.` and `..` segments are resolved. Any query on the base is
    /// dropped; a query on `other` is kept.
    fn join(&self, other: impl AsRef<str>) -> Result<Uri, Error>;

    /// Remove `other` from the end of the path, if present. The query is dropped.
    fn trim_suffix(&self, other: impl AsRef<str>) -> Result<Option<Uri>, Error>;
}

impl UriJoin for Uri {
    fn join(&self, other: impl AsRef<str>) -> Result<Uri, Error> {
        let other = other.as_ref();

        // Absolute
        if has_scheme(other) {
            return Uri::from_str(other).map_err(Error::Parse);
        }

        // Relative
        let (other, other_fragment) = match other.split_once('#') {
            Some((o, f)) => (o, Some(f)),
            None => (other, None),
        };
        let (other_path, other_query) = match other.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (other, None),
        };
        let (other_abs, other_path) = match other_path.strip_prefix('/') {
            Some(p) => (true, p),
            None => (false, other_path),
        };
        let mut parts = Parts::default();
        parts.scheme = self.scheme().cloned();
        parts.authority = self.authority().cloned();
        let mut path;
        if other_abs || self.path() == "" || self.path() == "/" {
            path = vec![""];
        } else {
            path = self.path().split('/').collect::<Vec<_>>();
        }
        if other_path != "" {
            for part in other_path.split('/') {
                match part {
                    "." => { },
                    ".." => {
                        // Never pop the leading empty segment which represents the root
                        if path.len() <= 1 {
                            return Err(Error::PathEscapesRoot);
                        }
                        path.pop();
                    },
                    seg => {
                        path.push(seg);
                    },
                }
            }
        }
        let mut new_path_and_query = path.join("/");
        if new_path_and_query.is_empty() {
            new_path_and_query.push('/');
        }
        if let Some(query) = other_query {
            new_path_and_query.push('?');
            new_path_and_query.push_str(query);
        }
        if let Some(fragment) = other_fragment {
            new_path_and_query.push('#');
            new_path_and_query.push_str(fragment);
        }
        parts.path_and_query = Some(PathAndQuery::from_str(&new_path_and_query).map_err(Error::Parse)?);
        return Uri::from_parts(parts).map_err(Error::Parts);
    }

    fn trim_suffix(&self, other: impl AsRef<str>) -> Result<Option<Uri>, Error> {
        let other = other.as_ref();
        let mut parts = Parts::default();
        parts.scheme = self.scheme().cloned();
        parts.authority = self.authority().cloned();
        let Some(new_path) = self.path().strip_suffix(other) else {
            return Ok(None);
        };
        let new_path = if new_path.is_empty() {
            "/"
        } else {
            new_path
        };
        parts.path_and_query = Some(PathAndQuery::from_str(new_path).map_err(Error::Parse)?);
        return Ok(Some(Uri::from_parts(parts).map_err(Error::Parts)?));
    }
}

#[derive(Debug)]
pub enum Error {
    MissingSchemeOrAuthority,
    Parse(InvalidUri),
    Parts(InvalidUriParts),
    /// A relative path had more `..` segments than there were path segments to remove.
    PathEscapesRoot,
}

impl Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Parse(e) => write!(f, "Invalid url: {}", e),
            Error::Parts(e) => write!(f, "Invalid url: {}", e),
            Error::MissingSchemeOrAuthority => "Url is missing scheme and/or authority".fmt(f),
            Error::PathEscapesRoot => "Relative path has too many `..` segments".fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Parse(e) => Some(e),
            Error::Parts(e) => Some(e),
            _ => None,
        }
    }
}

/// True if `s` starts with `scheme://` where scheme matches RFC 3986.
fn has_scheme(s: &str) -> bool {
    let Some((scheme, _)) = s.split_once("://") else {
        return false;
    };
    let mut chars = scheme.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    return chars.all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.');
}

/// Parse a url, requiring a scheme and authority.
pub fn new_abs_url(raw: impl AsRef<str>) -> Result<Uri, Error> {
    let raw = raw.as_ref();
    let out = Uri::from_str(raw).map_err(Error::Parse)?;

    // The http crate accepts degenerate urls like `://:` or `-://x` with empty or
    // non-RFC schemes and empty hosts; use the same scheme check as `join` so the two
    // agree on what's absolute
    if !has_scheme(raw) || out.host().map(|h| h.is_empty()).unwrap_or(true) {
        return Err(Error::MissingSchemeOrAuthority);
    }
    return Ok(out);
}
