//! The `siteverify` request payload.
//!
//! PHP: `NoCaptcha::sendRequestVerify()` and `RecaptchaV3::verify()` both POST
//! `application/x-www-form-urlencoded` with `secret`, `response`, and optional `remoteip`.

use std::fmt;
use std::net::IpAddr;

use serde::Serialize;
use url::form_urlencoded;
use zeroize::Zeroizing;

use crate::keys::is_printable_ascii;
use crate::{Error, MAX_TOKEN_BYTES, SecretKey};

/// A validated token and optional visitor IP address to submit to `siteverify`.
///
/// [`fmt::Debug`] redacts the token so it never appears in logs.
///
/// ```
/// use std::net::{IpAddr, Ipv4Addr};
/// use laravel_rust_recaptcha_core::SiteverifyRequest;
///
/// let req = SiteverifyRequest::new("valid-token")
///     .unwrap()
///     .with_remote_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)));
/// assert_eq!(req.token(), "valid-token");
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SiteverifyRequest {
    token: String,
    remote_ip: Option<IpAddr>,
}

impl SiteverifyRequest {
    /// Validates and wraps a visitor's reCAPTCHA response token.
    ///
    /// A valid token is 1 to [`MAX_TOKEN_BYTES`] bytes of printable ASCII (no whitespace or
    /// control characters). Unlike PHP's `empty()`, the literal string `"0"` is accepted as a
    /// syntactically valid token.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidToken`] when the token is empty, longer than [`MAX_TOKEN_BYTES`],
    /// or contains whitespace, control characters, or non-ASCII bytes.
    pub fn new(token: impl Into<String>) -> Result<Self, Error> {
        let token = token.into();
        if !is_printable_ascii(&token, MAX_TOKEN_BYTES) {
            return Err(Error::InvalidToken);
        }
        Ok(Self {
            token,
            remote_ip: None,
        })
    }

    /// Attaches the visitor's IP address as `remoteip`.
    #[must_use]
    pub fn with_remote_ip(mut self, remote_ip: IpAddr) -> Self {
        self.remote_ip = Some(remote_ip);
        self
    }

    /// Attaches an optional visitor IP address as `remoteip`.
    #[must_use]
    pub fn with_optional_remote_ip(mut self, remote_ip: Option<IpAddr>) -> Self {
        self.remote_ip = remote_ip;
        self
    }

    /// The validated token.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// The optional visitor IP address.
    #[must_use]
    pub fn remote_ip(&self) -> Option<IpAddr> {
        self.remote_ip
    }

    /// Returns a [`Serialize`] view of the form fields in Google's order: `secret`, `response`,
    /// and optional `remoteip`.
    #[must_use]
    pub fn form<'a>(&'a self, secret: &'a SecretKey) -> SiteverifyForm<'a> {
        SiteverifyForm {
            secret: secret.expose_secret(),
            response: &self.token,
            remoteip: self.remote_ip,
        }
    }

    /// Encodes the request as `application/x-www-form-urlencoded` bytes in a zeroizing buffer.
    #[must_use]
    pub fn encode_form(&self, secret: &SecretKey) -> Zeroizing<Vec<u8>> {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        ser.append_pair("secret", secret.expose_secret());
        ser.append_pair("response", &self.token);
        if let Some(ip) = self.remote_ip {
            let ip_text = ip.to_string();
            ser.append_pair("remoteip", &ip_text);
        }
        let encoded = ser.finish();
        Zeroizing::new(encoded.into_bytes())
    }
}

impl fmt::Debug for SiteverifyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SiteverifyRequest")
            .field("token", &"<redacted>")
            .field("remote_ip", &self.remote_ip)
            .finish()
    }
}

/// Serializable `application/x-www-form-urlencoded` payload for [`SiteverifyRequest`].
///
/// [`fmt::Debug`] redacts both `secret` and `response`.
#[derive(Clone, Copy, Serialize)]
pub struct SiteverifyForm<'a> {
    secret: &'a str,
    response: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    remoteip: Option<IpAddr>,
}

impl fmt::Debug for SiteverifyForm<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SiteverifyForm")
            .field("secret", &"<redacted>")
            .field("response", &"<redacted>")
            .field("remoteip", &self.remoteip)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn encodes_form_fields_in_php_order() {
        let secret = SecretKey::new("synthetic-v2-secret").unwrap();
        let req = SiteverifyRequest::new("token-with-ip")
            .unwrap()
            .with_remote_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)));
        let encoded = req.encode_form(&secret);
        assert_eq!(
            std::str::from_utf8(&encoded).unwrap(),
            "secret=synthetic-v2-secret&response=token-with-ip&remoteip=203.0.113.42"
        );

        let no_ip = SiteverifyRequest::new("token-no-ip").unwrap();
        let encoded_no_ip = no_ip.encode_form(&secret);
        assert_eq!(
            std::str::from_utf8(&encoded_no_ip).unwrap(),
            "secret=synthetic-v2-secret&response=token-no-ip"
        );
    }

    #[test]
    fn rejects_invalid_tokens_and_accepts_zero() {
        assert!(SiteverifyRequest::new("0").is_ok());
        assert_eq!(SiteverifyRequest::new(""), Err(Error::InvalidToken));
        assert_eq!(SiteverifyRequest::new("   "), Err(Error::InvalidToken));
        assert_eq!(SiteverifyRequest::new("tok\n"), Err(Error::InvalidToken));
        assert_eq!(SiteverifyRequest::new("tok\0"), Err(Error::InvalidToken));
        assert_eq!(SiteverifyRequest::new("toké"), Err(Error::InvalidToken));
        assert_eq!(
            SiteverifyRequest::new("a".repeat(MAX_TOKEN_BYTES + 1)),
            Err(Error::InvalidToken)
        );
    }

    #[test]
    fn debug_redacts_secret_and_token() {
        let secret = SecretKey::new("my-super-secret").unwrap();
        let req = SiteverifyRequest::new("my-visitor-token").unwrap();
        let req_dbg = format!("{req:?}");
        assert!(!req_dbg.contains("my-visitor-token"));
        let form = req.form(&secret);
        let form_dbg = format!("{form:?}");
        assert!(!form_dbg.contains("my-super-secret"));
        assert!(!form_dbg.contains("my-visitor-token"));
    }
}
