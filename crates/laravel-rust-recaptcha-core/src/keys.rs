//! Validated keys and reCAPTCHA endpoint origins.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use subtle::ConstantTimeEq as _;
use url::{Host, Url};
use zeroize::{Zeroize as _, Zeroizing};

use crate::{DEFAULT_ORIGIN, Error, MAX_KEY_BYTES};

/// A public reCAPTCHA site key. PHP: `config('captcha.sitekey')` / `config('recaptchav3.sitekey')`.
///
/// Site keys are embedded in client HTML and are public by design.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SiteKey(String);

impl SiteKey {
    /// Validates and wraps a site key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSiteKey`] if the key is empty, longer than [`MAX_KEY_BYTES`], or
    /// contains non-printable ASCII bytes.
    pub fn new(value: impl Into<String>) -> Result<Self, Error> {
        let value = value.into();
        if !is_printable_ascii(&value, MAX_KEY_BYTES) {
            return Err(Error::InvalidSiteKey);
        }
        Ok(Self(value))
    }

    /// The site key string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SiteKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for SiteKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for SiteKey {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl TryFrom<String> for SiteKey {
    type Error = Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<SiteKey> for String {
    fn from(key: SiteKey) -> Self {
        key.0
    }
}

/// A secret key authenticating `siteverify` requests. PHP: `config('captcha.secret')` /
/// `config('recaptchav3.secret')`.
///
/// [`fmt::Debug`] always prints `SecretKey(<redacted>)`. There is no `Display` or `Serialize`
/// implementation, and the inner buffer is zeroed when dropped (including rejected candidates).
#[derive(Clone)]
pub struct SecretKey(Zeroizing<String>);

impl SecretKey {
    /// Validates and wraps a secret key.
    ///
    /// If validation fails, the candidate string is zeroed before returning an error.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSecretKey`] if the key is empty, longer than [`MAX_KEY_BYTES`], or
    /// contains non-printable ASCII bytes.
    pub fn new(value: impl Into<String>) -> Result<Self, Error> {
        let mut value = value.into();
        if !is_printable_ascii(&value, MAX_KEY_BYTES) {
            value.zeroize();
            return Err(Error::InvalidSecretKey);
        }
        Ok(Self(Zeroizing::new(value)))
    }

    /// Exposes the secret key bytes for signing an outbound `siteverify` request.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    /// Constant-time check for whether this secret key equals a public [`SiteKey`].
    #[must_use]
    pub fn matches_site_key(&self, site_key: &SiteKey) -> bool {
        self.0.as_bytes().ct_eq(site_key.as_str().as_bytes()).into()
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

impl FromStr for SecretKey {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl TryFrom<String> for SecretKey {
    type Error = Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

/// A validated base origin for Google reCAPTCHA (`https://www.google.com/recaptcha` by default, or
/// an alternative such as `https://www.recaptcha.net/recaptcha`).
///
/// PHP: `config('recaptchav3.origin')`.
///
/// Only `https://` URLs or `http://` URLs targeting a numeric loopback IP (`127.0.0.0/8` or
/// `[::1]`) are accepted, and credentials, query strings, and fragments are rejected.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Origin(String);

impl Origin {
    /// Validates and normalizes a reCAPTCHA base origin by stripping trailing slashes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidEndpoint`] if the URL is invalid, uses a disallowed scheme or
    /// non-loopback `http` host, or includes userinfo, a query string, or a fragment.
    pub fn new(value: impl Into<String>) -> Result<Self, Error> {
        let raw = value.into();
        let parsed = parse_allowed_url(&raw)?;
        let normalized = parsed.as_str().trim_end_matches('/').to_owned();
        Ok(Self(normalized))
    }

    /// The normalized base origin without a trailing slash.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The client script URL (`{origin}/api.js`).
    #[must_use]
    pub fn script_url(&self) -> String {
        format!("{}/api.js", self.0)
    }

    /// The verification endpoint URL (`{origin}/api/siteverify`).
    #[must_use]
    pub fn verify_url(&self) -> String {
        format!("{}/api/siteverify", self.0)
    }

    /// Whether this origin points to a numeric loopback `http://` server.
    #[must_use]
    pub fn is_loopback(&self) -> bool {
        is_loopback_endpoint(&self.0)
    }
}

impl Default for Origin {
    fn default() -> Self {
        Self(DEFAULT_ORIGIN.to_owned())
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for Origin {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for Origin {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl TryFrom<String> for Origin {
    type Error = Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<Origin> for String {
    fn from(origin: Origin) -> Self {
        origin.0
    }
}

/// Whether `endpoint` is an `http://` URL pointing at a numeric loopback IP (`127.0.0.0/8` or
/// `[::1]`) with no credentials, query, or fragment.
#[must_use]
pub fn is_loopback_endpoint(endpoint: &str) -> bool {
    let Ok(url) = Url::parse(endpoint) else {
        return false;
    };
    if url.scheme() != "http"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return false;
    }
    matches!(
        url.host(),
        Some(Host::Ipv4(addr)) if IpAddr::V4(addr).is_loopback()
    ) || matches!(
        url.host(),
        Some(Host::Ipv6(addr)) if IpAddr::V6(addr).is_loopback()
    )
}

/// Whether `endpoint` is permitted as a reCAPTCHA origin or `siteverify` URL: either `https://`
/// with a host, or `http://` on a numeric loopback address, with no userinfo, query, or fragment.
#[must_use]
pub fn is_allowed_endpoint(endpoint: &str) -> bool {
    parse_allowed_url(endpoint).is_ok()
}

fn parse_allowed_url(raw: &str) -> Result<Url, Error> {
    if raw.is_empty() || raw.len() > 2048 {
        return Err(Error::InvalidEndpoint);
    }
    let url = Url::parse(raw).map_err(|_| Error::InvalidEndpoint)?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.host().is_none()
    {
        return Err(Error::InvalidEndpoint);
    }
    match url.scheme() {
        "https" => Ok(url),
        "http" if is_loopback_endpoint(raw) => Ok(url),
        _ => Err(Error::InvalidEndpoint),
    }
}

pub(crate) fn is_printable_ascii(value: &str, max_bytes: usize) -> bool {
    !value.is_empty() && value.len() <= max_bytes && value.bytes().all(|byte| byte.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_key_debug_is_redacted() {
        let key = SecretKey::new("synthetic-v2-secret").unwrap();
        let rendered = format!("{key:?}");
        assert_eq!(rendered, "SecretKey(<redacted>)");
        assert!(!rendered.contains("synthetic-v2-secret"));
    }

    #[test]
    fn secret_and_site_keys_reject_invalid_values() {
        assert_eq!(SiteKey::new(""), Err(Error::InvalidSiteKey));
        assert_eq!(SiteKey::new("has space"), Err(Error::InvalidSiteKey));
        assert_eq!(SiteKey::new("has\nnewline"), Err(Error::InvalidSiteKey));
        assert_eq!(
            SiteKey::new("a".repeat(MAX_KEY_BYTES + 1)),
            Err(Error::InvalidSiteKey)
        );

        assert_eq!(SecretKey::new("").unwrap_err(), Error::InvalidSecretKey);
        assert_eq!(
            SecretKey::new("has\tcontrol").unwrap_err(),
            Error::InvalidSecretKey
        );
        assert_eq!(SecretKey::new("é").unwrap_err(), Error::InvalidSecretKey);
    }

    #[test]
    fn secret_matches_site_key_detects_reuse() {
        let site = SiteKey::new("same-key").unwrap();
        let same = SecretKey::new("same-key").unwrap();
        let diff = SecretKey::new("other-key").unwrap();
        assert!(same.matches_site_key(&site));
        assert!(!diff.matches_site_key(&site));
    }

    #[test]
    fn origin_allows_https_and_numeric_loopback_only() {
        let default = Origin::default();
        assert_eq!(default.script_url(), "https://www.google.com/recaptcha/api.js");
        assert_eq!(
            default.verify_url(),
            "https://www.google.com/recaptcha/api/siteverify"
        );
        assert!(!default.is_loopback());

        let alt = Origin::new("https://www.recaptcha.net/recaptcha/").unwrap();
        assert_eq!(alt.as_str(), "https://www.recaptcha.net/recaptcha");
        assert_eq!(
            alt.verify_url(),
            "https://www.recaptcha.net/recaptcha/api/siteverify"
        );

        let loop_v4 = Origin::new("http://127.0.0.1:8080/recaptcha").unwrap();
        assert!(loop_v4.is_loopback());

        let loop_v6 = Origin::new("http://[::1]:8080/recaptcha").unwrap();
        assert!(loop_v6.is_loopback());

        // Disallowed: cleartext external, localhost DNS name, userinfo, query, fragment, javascript:
        for bad in [
            "",
            "http://www.google.com/recaptcha",
            "http://localhost:8080/recaptcha",
            "https://user:pass@www.google.com/recaptcha",
            "https://www.google.com/recaptcha?a=1",
            "https://www.google.com/recaptcha#frag",
            "javascript:alert(1)",
            "file:///etc/passwd",
        ] {
            assert_eq!(Origin::new(bad), Err(Error::InvalidEndpoint), "input: {bad}");
        }
    }
}
