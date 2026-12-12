//! Rust port of [`anhskohbo/no-captcha`](https://github.com/anhskohbo/no-captcha) (v2) and
//! [`josiasmontag/laravel-recaptchav3`](https://github.com/josiasmontag/laravel-recaptchav3) (v3):
//! Google reCAPTCHA v2 and v3 verification, validation rules, safe HTML helpers and testing fake
//! for [Laravel for Rust](https://github.com/laravel/rust-framework). Community package, not
//! affiliated with Laravel.
//!
//! ```
//! use laravel::Application;
//! use laravel_rust_recaptcha::RecaptchaServiceProvider;
//!
//! let _builder = Application::configure().with_providers(|providers| {
//!     providers.add(RecaptchaServiceProvider::new());
//! });
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod testing;

mod client;
mod config;
mod http;
mod provider;
mod rule;
#[cfg(feature = "minijinja")]
mod views;

pub use client::RecaptchaClient;
pub use config::{ConfigError, RecaptchaConfig, SecretKeySetting};
pub use http::ReqwestTransport;
pub use provider::RecaptchaServiceProvider;
pub use rule::{Captcha, RecaptchaV3};

pub use laravel_rust_recaptcha_core::{
    CLIENT_API, DEFAULT_ORIGIN, DEFAULT_V3_MIN_SCORE, Error, ErrorCode, HttpRequest, HttpResponse,
    MAX_IDENTIFIER_BYTES, MAX_KEY_BYTES, MAX_RESPONSE_BYTES, MAX_TOKEN_BYTES, Messages, Origin,
    RESPONSE_FIELD, SecretKey, SiteKey, SiteverifyClient, SiteverifyForm, SiteverifyRequest,
    SiteverifyResponse, Transport, TransportError, V2Expectations, V2Rejection, V2RejectionKind, V2Verifier,
    V3Expectations, V3Rejection, V3RejectionKind, V3Verification, V3Verifier, VERIFY_URL, html,
    is_allowed_endpoint, is_loopback_endpoint, is_valid_score, test_keys,
};

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_recaptcha::version().is_empty());
/// ```
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
