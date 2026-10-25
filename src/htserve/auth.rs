#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn hash_roundtrip() {
        let h = hash_auth_token("abc");
        assert_eq!(AuthTokenHash::from_hex(&h.to_hex()), Some(h));
        assert!(check_auth_token_hash(&h, "abc"));
        assert!(!check_auth_token_hash(&h, "abd"));
    }
}

use {
    crate::constants::HEADER_BEARER_PREFIX,
    http::{
        HeaderMap,
        header::AUTHORIZATION,
    },
    std::fmt::Display,
};

/// A SHA-256 hash of a bearer token, for storing/comparing tokens without keeping
/// the plaintext around.
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub struct AuthTokenHash([u8; 32]);

impl AuthTokenHash {
    pub fn as_bytes(&self) -> &[u8; 32] {
        return &self.0;
    }

    pub fn from_bytes(b: [u8; 32]) -> Self {
        return Self(b);
    }

    pub fn from_hex(s: &str) -> Option<Self> {
        // `from_str_radix` accepts a leading sign, so check characters explicitly
        if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
            out[i] = u8::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
        }
        return Some(Self(out));
    }

    pub fn to_hex(&self) -> String {
        return self.0.iter().map(|b| format!("{:02x}", b)).collect();
    }
}

impl From<[u8; 32]> for AuthTokenHash {
    fn from(value: [u8; 32]) -> Self {
        return Self(value);
    }
}

/// Constant-time comparison of a presented token against a stored hash.
pub fn check_auth_token_hash(want: &AuthTokenHash, got: &str) -> bool {
    let got = hash_auth_token(got);
    let mut diff = 0u8;
    for (a, b) in want.0.iter().zip(got.0.iter()) {
        diff |= a ^ b;
    }
    return diff == 0;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The header value isn't visible ASCII.
    InvalidHeader,
    MissingBearerPrefix,
    MissingHeader,
}

impl Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::MissingHeader => write!(f, "Missing {} header", AUTHORIZATION),
            Error::InvalidHeader => write!(f, "{} header isn't valid text", AUTHORIZATION),
            Error::MissingBearerPrefix => write!(
                f,
                "{} header is missing {} prefix",
                AUTHORIZATION,
                HEADER_BEARER_PREFIX
            ),
        }
    }
}

impl std::error::Error for Error { }

/// Extract a bearer token from the `Authorization` header.
pub fn get_auth_token(headers: &HeaderMap) -> Result<String, Error> {
    return Ok(
        headers
            .get(AUTHORIZATION)
            .ok_or(Error::MissingHeader)?
            .to_str()
            .map_err(|_| Error::InvalidHeader)?
            .strip_prefix(HEADER_BEARER_PREFIX)
            .ok_or(Error::MissingBearerPrefix)?
            .to_string(),
    );
}

pub fn hash_auth_token(s: &str) -> AuthTokenHash {
    return AuthTokenHash(<sha2::Sha256 as sha2::Digest>::digest(s.as_bytes()).into());
}
