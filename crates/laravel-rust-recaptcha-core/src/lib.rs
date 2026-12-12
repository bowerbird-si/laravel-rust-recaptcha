//! Framework-free core for `laravel-rust-recaptcha`, a Rust port of
//! [`anhskohbo/no-captcha`](https://github.com/anhskohbo/no-captcha) (v2) and
//! [`josiasmontag/laravel-recaptchav3`](https://github.com/josiasmontag/laravel-recaptchav3) (v3).
//! Community package, not affiliated with Laravel.
//!
//! This crate holds the verification logic, strict `siteverify` parser, shared transport
//! abstraction, v2 and v3 verifiers, default validation messages, and HTML-escaping helpers:
//!
//! - [`SiteKey`], [`SecretKey`], and [`Origin`] validate configuration inputs and keep secrets out
//!   of logs and `Debug` output.
//! - [`SiteverifyRequest`] validates tokens and encodes the form body; [`SiteverifyResponse::parse`]
//!   reads Google's JSON reply strictly and fails closed on malformed or oversized bodies.
//! - [`SiteverifyClient`] shares one [`Transport`] between [`V2Verifier`] and [`V3Verifier`].
//! - [`html::v2`] and [`html::v3`] render escaped script, widget, submit-button, and hidden-field
//!   markup.
//!
//! ```
//! use laravel_rust_recaptcha_core::{ErrorCode, SiteverifyResponse};
//!
//! let response = SiteverifyResponse::parse(
//!     200,
//!     br#"{"success":false,"error-codes":["invalid-input-response"]}"#,
//! )
//! .unwrap();
//!
//! assert!(!response.is_success());
//! assert_eq!(response.error_codes(), [ErrorCode::InvalidInputResponse]);
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod client;
pub mod html;
mod keys;
mod messages;
mod request;
mod response;
mod transport;

pub use client::{SiteverifyClient, V2Verifier, V3Verifier};
pub use keys::{Origin, SecretKey, SiteKey, is_allowed_endpoint, is_loopback_endpoint};
pub use messages::Messages;
pub use request::{SiteverifyForm, SiteverifyRequest};
pub use response::{
    ErrorCode, SiteverifyResponse, V2Expectations, V2Rejection, V2RejectionKind, V3Expectations, V3Rejection,
    V3RejectionKind, V3Verification, is_valid_score,
};

pub use transport::{HttpRequest, HttpResponse, Transport, TransportError};

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_recaptcha_core::version().is_empty());
/// ```
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Google's default reCAPTCHA origin. PHP: `config('recaptchav3.origin')`.
pub const DEFAULT_ORIGIN: &str = "https://www.google.com/recaptcha";

/// Google's reCAPTCHA client script URL. PHP: `NoCaptcha::CLIENT_API`.
pub const CLIENT_API: &str = "https://www.google.com/recaptcha/api.js";

/// Google's reCAPTCHA `siteverify` endpoint URL. PHP: `NoCaptcha::VERIFY_URL`.
pub const VERIFY_URL: &str = "https://www.google.com/recaptcha/api/siteverify";

/// The default form field name for reCAPTCHA tokens. PHP: `g-recaptcha-response`.
pub const RESPONSE_FIELD: &str = "g-recaptcha-response";

/// The default minimum v3 score threshold. PHP: `RecaptchaV3ServiceProvider` (`0.5`).
pub const DEFAULT_V3_MIN_SCORE: f64 = 0.5;

/// The maximum accepted length of a site key or secret key, in bytes.
pub const MAX_KEY_BYTES: usize = 256;

/// The maximum accepted length of a reCAPTCHA response token, in bytes.
pub const MAX_TOKEN_BYTES: usize = 2048;

/// The maximum `siteverify` response body size read from the wire, in bytes (64 KiB).
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// The maximum accepted length of a v3 action name, form ID, or callback identifier, in bytes.
pub const MAX_IDENTIFIER_BYTES: usize = 128;

/// Google's publicly documented reCAPTCHA v2 test keys.
///
/// These keys always pass verification without solving a challenge and must never be used in
/// production.
pub mod test_keys {
    use subtle::ConstantTimeEq as _;

    use crate::SecretKey;

    /// Google's documented v2 always-pass test site key.
    pub const V2_SITE_KEY: &str = "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI";

    /// Google's documented v2 always-pass test secret key.
    pub const V2_SECRET_KEY: &str = "6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe";

    /// Whether `site_key` is Google's documented v2 test site key.
    #[must_use]
    pub fn is_v2_test_site_key(site_key: &str) -> bool {
        site_key == V2_SITE_KEY
    }

    /// Whether `secret_key` is Google's documented v2 test secret key.
    #[must_use]
    pub fn is_v2_test_secret_key(secret_key: &SecretKey) -> bool {
        secret_key
            .expose_secret()
            .as_bytes()
            .ct_eq(V2_SECRET_KEY.as_bytes())
            .into()
    }
}

/// An invalid key, origin, token, attribute, or wire response.
///
/// Error messages never contain secret keys, tokens, or raw untrusted response bodies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The site key is empty, longer than [`MAX_KEY_BYTES`], or contains non-printable ASCII.
    #[error("site key must be 1 to 256 bytes of printable ASCII")]
    InvalidSiteKey,
    /// The secret key is empty, longer than [`MAX_KEY_BYTES`], or contains non-printable ASCII.
    #[error("secret key must be 1 to 256 bytes of printable ASCII")]
    InvalidSecretKey,
    /// The response token is empty, longer than [`MAX_TOKEN_BYTES`], or contains non-printable ASCII.
    #[error("reCAPTCHA token must be 1 to 2048 bytes of printable ASCII")]
    InvalidToken,
    /// The origin or endpoint URL is not an allowed `https` URL or numeric loopback `http` URL.
    #[error(
        "reCAPTCHA endpoint must be https or http on a numeric loopback address without credentials, query, or fragment"
    )]
    InvalidEndpoint,
    /// The `siteverify` reply carried a status other than HTTP 200.
    #[error("siteverify returned unexpected HTTP status {0}")]
    ResponseStatus(u16),
    /// The `siteverify` reply exceeded [`MAX_RESPONSE_BYTES`].
    #[error("siteverify response exceeded 64 KiB limit")]
    ResponseTooLarge,
    /// The `siteverify` reply was not valid UTF-8 JSON matching Google's schema.
    #[error("siteverify response was malformed")]
    MalformedResponse,
    /// The callback identifier is not a valid ASCII JavaScript identifier.
    #[error("callback name must match ^[A-Za-z_][A-Za-z0-9_]*$ and be at most 128 bytes")]
    InvalidCallbackName,
    /// The language or locale code contains control characters, whitespace, or exceeds 64 bytes.
    #[error("language/locale code must be printable ASCII without whitespace and at most 64 bytes")]
    InvalidLocale,
    /// The HTML attribute name is invalid.
    #[error("invalid HTML attribute name")]
    InvalidAttributeName,
    /// The HTML attribute was provided more than once.
    #[error("duplicate HTML attribute")]
    DuplicateAttribute,
    /// The HTML attribute is owned by the builder and cannot be overridden.
    #[error("reserved HTML attribute cannot be overridden")]
    ReservedAttribute,
    /// The HTML attribute is not permitted by the builder's allowlist.
    #[error("HTML attribute is not permitted")]
    DisallowedAttribute,
    /// The form identifier is empty, too long, or contains characters outside `[A-Za-z0-9_-]`.
    #[error("form identifier must match ^[A-Za-z0-9_-]+$ and be at most 128 bytes")]
    InvalidFormId,
    /// The reCAPTCHA v3 action name is empty, too long, or contains disallowed characters.
    #[error("reCAPTCHA v3 action must match ^[A-Za-z0-9_/]+$ and be at most 128 bytes")]
    InvalidAction,

    /// The HTML input field name is empty, too long, or contains control characters or whitespace.
    #[error("HTML field name must match ^[A-Za-z0-9_.-]+$ and be at most 128 bytes")]
    InvalidFieldName,
    /// The HTML element ID is empty, too long, or contains disallowed characters.
    #[error("HTML element id must match ^[A-Za-z0-9_-]+$ and be at most 128 bytes")]
    InvalidElementId,
    /// A reCAPTCHA v3 score or threshold is non-finite or outside `0.0..=1.0`.
    #[error("reCAPTCHA v3 score must be a finite number between 0.0 and 1.0")]
    InvalidScore,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_set() {
        assert_eq!(version(), env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn constants_match_google_endpoints() {
        assert_eq!(DEFAULT_ORIGIN, "https://www.google.com/recaptcha");
        assert_eq!(CLIENT_API, "https://www.google.com/recaptcha/api.js");
        assert_eq!(VERIFY_URL, "https://www.google.com/recaptcha/api/siteverify");
        assert_eq!(RESPONSE_FIELD, "g-recaptcha-response");
    }

    #[test]
    fn google_test_key_detectors_match() {
        assert!(test_keys::is_v2_test_site_key(test_keys::V2_SITE_KEY));
        assert!(!test_keys::is_v2_test_site_key("synthetic-v2-sitekey"));
        let test_secret = SecretKey::new(test_keys::V2_SECRET_KEY).unwrap();
        assert!(test_keys::is_v2_test_secret_key(&test_secret));
        let other = SecretKey::new("synthetic-v2-secret").unwrap();
        assert!(!test_keys::is_v2_test_secret_key(&other));
    }
}
