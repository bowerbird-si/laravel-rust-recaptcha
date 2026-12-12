//! Rust port of [`anhskohbo/no-captcha`](https://github.com/anhskohbo/no-captcha) and
//! [`josiasmontag/laravel-recaptchav3`](https://github.com/josiasmontag/laravel-recaptchav3):
//! Google reCAPTCHA v2 and v3 verification, validation rules, view helpers and testing fake.
//! Community package, not affiliated with Laravel.

//!
//! ```
//! assert_eq!(laravel_rust_recaptcha::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_recaptcha::version().is_empty());
/// ```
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
