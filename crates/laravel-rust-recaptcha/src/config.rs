//! The `recaptcha` configuration section.
//!
//! PHP equivalents: `config/captcha.php` (`NOCAPTCHA_SECRET`, `NOCAPTCHA_SITEKEY`,
//! `options.timeout = 30`) and `config/recaptchav3.php` (`RECAPTCHAV3_ORIGIN`,
//! `RECAPTCHAV3_SITEKEY`, `RECAPTCHAV3_SECRET`, `RECAPTCHAV3_LOCALE`).

use std::time::Instant;

use laravel::config::{Env, Section};
use laravel::time::ExactDuration;
use laravel_rust_recaptcha_core::{
    DEFAULT_ORIGIN, Messages, Origin, SecretKey, SiteKey, V2Expectations, V3Expectations, test_keys,
};

const V2_SECRET_VAR: &str = "NOCAPTCHA_SECRET";
const V2_SITEKEY_VAR: &str = "NOCAPTCHA_SITEKEY";
const V3_SECRET_VAR: &str = "RECAPTCHAV3_SECRET";
const V3_SITEKEY_VAR: &str = "RECAPTCHAV3_SITEKEY";
const HOSTNAMES_VAR: &str = "RECAPTCHA_HOSTNAMES";

/// A secret key setting: unset, invalid, or ready to use.
///
/// The value of an invalid key is discarded without storing or printing it, so a mistyped secret
/// never appears in startup errors or `Debug` output.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub enum SecretKeySetting {
    /// The environment variable is unset.
    #[default]
    Missing,
    /// The environment variable was set, but its value is empty, over 256 bytes, or not printable
    /// ASCII.
    Invalid,
    /// A validated [`SecretKey`].
    Set(SecretKey),
}

impl SecretKeySetting {
    /// Whether a usable secret key is configured.
    #[must_use]
    pub fn is_set(&self) -> bool {
        matches!(self, Self::Set(_))
    }

    /// Returns the validated [`SecretKey`], if configured.
    #[must_use]
    pub fn key(&self) -> Option<&SecretKey> {
        match self {
            Self::Set(key) => Some(key),
            _ => None,
        }
    }
}

fn read_secret(env: &Env, var: &str) -> Option<SecretKeySetting> {
    let text: String = env.get(var)?;
    Some(match SecretKey::new(text) {
        Ok(key) => SecretKeySetting::Set(key),
        Err(_) => SecretKeySetting::Invalid,
    })
}

fn read_v2_secret(env: &Env) -> Option<SecretKeySetting> {
    read_secret(env, V2_SECRET_VAR)
}

fn read_v3_secret(env: &Env) -> Option<SecretKeySetting> {
    read_secret(env, V3_SECRET_VAR)
}

/// Configuration for both reCAPTCHA v2 (`anhskohbo/no-captcha`) and reCAPTCHA v3
/// (`josiasmontag/laravel-recaptchav3`).
///
/// ```
/// use laravel_rust_recaptcha::{RecaptchaConfig, SecretKeySetting};
///
/// let config = RecaptchaConfig::default();
/// assert!(matches!(config.v2_secret, SecretKeySetting::Missing));
/// assert!(matches!(config.v3_secret, SecretKeySetting::Missing));
/// assert_eq!(config.timeout.as_secs(), 30);
/// ```
#[derive(Clone, Section)]
#[non_exhaustive]
pub struct RecaptchaConfig {
    /// reCAPTCHA v2 site key (`NOCAPTCHA_SITEKEY`). PHP: `config('captcha.sitekey')`.
    #[env("NOCAPTCHA_SITEKEY")]
    pub v2_sitekey: Option<SiteKey>,
    /// reCAPTCHA v2 secret key (`NOCAPTCHA_SECRET`). PHP: `config('captcha.secret')`.
    /// Never printed in `Debug`.
    #[env(with = read_v2_secret)]
    pub v2_secret: SecretKeySetting,
    /// reCAPTCHA v3 site key (`RECAPTCHAV3_SITEKEY`). PHP: `config('recaptchav3.sitekey')`.
    #[env("RECAPTCHAV3_SITEKEY")]
    pub v3_sitekey: Option<SiteKey>,
    /// reCAPTCHA v3 secret key (`RECAPTCHAV3_SECRET`). PHP: `config('recaptchav3.secret')`.
    /// Never printed in `Debug`.
    #[env(with = read_v3_secret)]
    pub v3_secret: SecretKeySetting,
    /// Base reCAPTCHA origin (`RECAPTCHAV3_ORIGIN`). PHP: `config('recaptchav3.origin')`.
    /// Defaults to `https://www.google.com/recaptcha`. Must be `https://` or numeric loopback
    /// `http://`.
    #[env("RECAPTCHAV3_ORIGIN", default = DEFAULT_ORIGIN.to_owned())]
    pub origin: String,
    /// Optional locale code for v3 script loading (`RECAPTCHAV3_LOCALE`). PHP:
    /// `config('recaptchav3.locale')`. Empty string by default.
    #[env("RECAPTCHAV3_LOCALE", default = String::new())]
    pub v3_locale: String,
    /// Optional allowed hostnames, comma-separated (`RECAPTCHA_HOSTNAMES`). Empty accepts any
    /// hostname. Comparisons are ASCII case-insensitive.
    #[env("RECAPTCHA_HOSTNAMES", separator = ",", default = Vec::new())]
    pub hostnames: Vec<String>,
    /// Raw `RECAPTCHA_HOSTNAMES` value, used to detect a setting made solely of separators or
    /// whitespace.
    #[env("RECAPTCHA_HOSTNAMES")]
    pub hostnames_setting: Option<String>,
    /// Whether to forward the visitor IP address as `remoteip` (`RECAPTCHA_SEND_REMOTE_IP`).
    /// Defaults to `true`, matching both `anhskohbo/no-captcha` and
    /// `josiasmontag/laravel-recaptchav3`.
    #[env("RECAPTCHA_SEND_REMOTE_IP", default = true)]
    pub send_remote_ip: bool,
    /// Maximum connection setup time (`RECAPTCHA_CONNECT_TIMEOUT`). Defaults to 5 seconds.
    #[env("RECAPTCHA_CONNECT_TIMEOUT", seconds, default = 5)]
    pub connect_timeout: ExactDuration,
    /// Maximum time for a single `siteverify` request (`RECAPTCHA_TIMEOUT`). Defaults to 30
    /// seconds, matching `anhskohbo/no-captcha`'s `options.timeout => 30`.
    #[env("RECAPTCHA_TIMEOUT", seconds, default = 30)]
    pub timeout: ExactDuration,
    /// Total deadline for verification (`RECAPTCHA_TOTAL_TIMEOUT`). Defaults to 30 seconds.
    #[env("RECAPTCHA_TOTAL_TIMEOUT", seconds, default = 30)]
    pub total_timeout: ExactDuration,
    /// Custom validation messages. `None` uses [`Messages::default`].
    pub messages: Option<Messages>,
}

impl std::fmt::Debug for RecaptchaConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn redact(site: Option<&SiteKey>, is_secret: impl Fn(&SiteKey) -> bool) -> Option<&str> {
            let site = site?;
            if is_secret(site) {
                Some("<redacted: matches secret>")
            } else {
                Some(site.as_str())
            }
        }
        let v2_secret_matches =
            |site: &SiteKey| self.v2_secret.key().is_some_and(|s| s.matches_site_key(site));
        let v3_secret_matches =
            |site: &SiteKey| self.v3_secret.key().is_some_and(|s| s.matches_site_key(site));
        let any_secret = |site: &SiteKey| v2_secret_matches(site) || v3_secret_matches(site);

        f.debug_struct("RecaptchaConfig")
            .field("v2_sitekey", &redact(self.v2_sitekey.as_ref(), any_secret))
            .field("v2_secret", &self.v2_secret)
            .field("v3_sitekey", &redact(self.v3_sitekey.as_ref(), any_secret))
            .field("v3_secret", &self.v3_secret)
            .field("origin", &self.origin)
            .field("v3_locale", &self.v3_locale)
            .field("hostnames", &self.hostnames)
            .field("hostnames_setting", &self.hostnames_setting)
            .field("send_remote_ip", &self.send_remote_ip)
            .field("connect_timeout", &self.connect_timeout)
            .field("timeout", &self.timeout)
            .field("total_timeout", &self.total_timeout)
            .field("messages", &self.messages)
            .finish()
    }
}

impl RecaptchaConfig {
    /// Returns the effective validation messages (configured override or defaults).
    #[must_use]
    pub fn effective_messages(&self) -> Messages {
        if let Some(custom) = &self.messages {
            return custom.clone();
        }
        let mut messages = Messages::default();
        if laravel::context::Context::current().is_some() {
            for text in [
                &mut messages.captcha,
                &mut messages.recaptchav3,
                &mut messages.missing_response,
                &mut messages.invalid_response,
                &mut messages.timeout_or_duplicate,
                &mut messages.internal_error,
                &mut messages.score_too_low,
                &mut messages.action_mismatch,
                &mut messages.hostname_mismatch,
            ] {
                *text = laravel::lang::get!(text.as_ref()).into();
            }
        }
        messages
    }

    /// Parses and returns the validated [`Origin`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `origin` is not an allowed `https://` or numeric loopback
    /// `http://` URL.
    pub fn parsed_origin(&self) -> Result<Origin, ConfigError> {
        Origin::new(self.origin.clone()).map_err(|_| {
            ConfigError::new(
                "`RECAPTCHAV3_ORIGIN` must be an https URL or http on a numeric loopback address without credentials, query, or fragment",
            )
        })
    }

    /// Builds [`V2Expectations`] from the configured hostname allowlist.
    #[must_use]
    pub fn v2_expectations(&self) -> V2Expectations {
        self.hostnames
            .iter()
            .fold(V2Expectations::new(), |acc, h| acc.hostname(h))
    }

    /// Builds [`V3Expectations`] seeded with the configured hostname allowlist.
    #[must_use]
    pub fn v3_expectations(&self) -> V3Expectations {
        self.hostnames
            .iter()
            .fold(V3Expectations::new(), |acc, h| acc.hostname(h))
    }

    /// Validates all configuration invariants.
    ///
    /// Always checks:
    /// - `origin` is an allowed `https://` or numeric loopback `http://` URL;
    /// - `v3_locale` (if non-empty) is valid printable ASCII of at most 64 bytes;
    /// - `0 < connect_timeout <= timeout <= total_timeout`, all representable by `Instant`;
    /// - neither `v2_secret` nor `v3_secret` is [`SecretKeySetting::Invalid`];
    /// - no configured secret equals any configured site key;
    /// - `hostnames` entries are valid and `RECAPTCHA_HOSTNAMES` is not separators/whitespace only.
    ///
    /// When `production` is `true` (`APP_ENV=production`), additionally checks:
    /// - Google's publicly documented v2 always-pass test keys are not used;
    /// - neither v2 nor v3 is half-configured (site key without secret or vice versa);
    /// - at least one of v2 or v3 has both site key and secret configured.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] naming the invalid setting without exposing any secret value.
    pub fn validate(&self, production: bool) -> Result<(), ConfigError> {
        let _ = self.parsed_origin()?;

        if !self.v3_locale.is_empty()
            && (self.v3_locale.len() > 64 || !self.v3_locale.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err(ConfigError::new(
                "`RECAPTCHAV3_LOCALE` must be printable ASCII without whitespace and at most 64 bytes",
            ));
        }

        if self.connect_timeout.is_zero() || self.timeout.is_zero() || self.total_timeout.is_zero() {
            return Err(ConfigError::new(
                "`recaptcha` timeouts (`connect_timeout`, `timeout`, `total_timeout`) must be greater than zero",
            ));
        }
        if self.connect_timeout > self.timeout || self.timeout > self.total_timeout {
            return Err(ConfigError::new(
                "`recaptcha` requires connect_timeout <= timeout <= total_timeout",
            ));
        }
        let now = Instant::now();
        if [self.connect_timeout, self.timeout, self.total_timeout]
            .iter()
            .any(|span| now.checked_add(**span).is_none())
        {
            return Err(ConfigError::new(
                "`recaptcha` timeouts must fit within the system clock range",
            ));
        }

        if matches!(self.v2_secret, SecretKeySetting::Invalid) {
            return Err(ConfigError::new(format!(
                "`{V2_SECRET_VAR}` is set, but it is not a usable key"
            )));
        }
        if matches!(self.v3_secret, SecretKeySetting::Invalid) {
            return Err(ConfigError::new(format!(
                "`{V3_SECRET_VAR}` is set, but it is not a usable key"
            )));
        }

        for hostname in &self.hostnames {
            if hostname.is_empty() || hostname.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(ConfigError::new(
                    "`recaptcha.hostnames` entries must be non-empty hostnames without whitespace",
                ));
            }
        }

        if self.hostnames.is_empty()
            && self
                .hostnames_setting
                .as_deref()
                .is_some_and(|s| s.chars().all(|c| c == ',' || c.is_whitespace()))
        {
            return Err(ConfigError::new(format!(
                "`{HOSTNAMES_VAR}` gives no hostname; provide comma-separated hostnames or unset it"
            )));
        }

        // Prevent a secret key from being accidentally pasted into a public site key setting.
        for (site_var, site) in [
            (V2_SITEKEY_VAR, self.v2_sitekey.as_ref()),
            (V3_SITEKEY_VAR, self.v3_sitekey.as_ref()),
        ] {
            let Some(site) = site else {
                continue;
            };
            for (sec_var, secret) in [
                (V2_SECRET_VAR, self.v2_secret.key()),
                (V3_SECRET_VAR, self.v3_secret.key()),
            ] {
                if let Some(secret) = secret
                    && secret.matches_site_key(site)
                {
                    return Err(ConfigError::new(format!(
                        "`{site_var}` and `{sec_var}` hold the same key; the site key is public"
                    )));
                }
            }
        }

        if !production {
            return Ok(());
        }

        // Refuse Google's publicly documented always-pass v2 test keys in production.
        if self
            .v2_sitekey
            .as_ref()
            .is_some_and(|k| test_keys::is_v2_test_site_key(k.as_str()))
            || self
                .v3_sitekey
                .as_ref()
                .is_some_and(|k| test_keys::is_v2_test_site_key(k.as_str()))
            || self.v2_secret.key().is_some_and(test_keys::is_v2_test_secret_key)
            || self.v3_secret.key().is_some_and(test_keys::is_v2_test_secret_key)
        {
            return Err(ConfigError::new(
                "`recaptcha` uses Google's public always-pass test key in production",
            ));
        }

        let v2_site = self.v2_sitekey.is_some();
        let v2_sec = self.v2_secret.is_set();
        if v2_site != v2_sec {
            return Err(ConfigError::new(format!(
                "`{V2_SITEKEY_VAR}` and `{V2_SECRET_VAR}` must both be set in production when configuring reCAPTCHA v2"
            )));
        }

        let v3_site = self.v3_sitekey.is_some();
        let v3_sec = self.v3_secret.is_set();
        if v3_site != v3_sec {
            return Err(ConfigError::new(format!(
                "`{V3_SITEKEY_VAR}` and `{V3_SECRET_VAR}` must both be set in production when configuring reCAPTCHA v3"
            )));
        }

        if !v2_sec && !v3_sec {
            return Err(ConfigError::new(format!(
                "configure reCAPTCHA v2 (`{V2_SITEKEY_VAR}` + `{V2_SECRET_VAR}`) or v3 (`{V3_SITEKEY_VAR}` + `{V3_SECRET_VAR}`) in production"
            )));
        }

        Ok(())
    }
}

/// A configuration error that stops the client or application from starting.
///
/// The error message never contains any secret key value.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct ConfigError {
    message: String,
    #[source]
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl ConfigError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            source: None,
        }
    }

    pub(crate) fn transport(source: laravel::http::client::reqwest::Error) -> Self {
        Self {
            message: "`recaptcha` could not build its HTTP client".to_owned(),
            source: Some(Box::new(source)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_php_upstreams() {
        let cfg = RecaptchaConfig::default();
        assert_eq!(cfg.v2_sitekey, None);
        assert!(matches!(cfg.v2_secret, SecretKeySetting::Missing));
        assert_eq!(cfg.v3_sitekey, None);
        assert!(matches!(cfg.v3_secret, SecretKeySetting::Missing));
        assert_eq!(cfg.origin, DEFAULT_ORIGIN);
        assert_eq!(cfg.v3_locale, "");
        assert!(cfg.send_remote_ip);
        assert_eq!(cfg.connect_timeout.as_secs(), 5);
        assert_eq!(cfg.timeout.as_secs(), 30);
        assert_eq!(cfg.total_timeout.as_secs(), 30);
        assert!(cfg.validate(false).is_ok());
    }

    #[test]
    fn debug_and_errors_never_leak_secrets() {
        let cfg = RecaptchaConfig {
            v2_sitekey: Some(SiteKey::new("synthetic-v2-sitekey").unwrap()),
            v2_secret: SecretKeySetting::Set(SecretKey::new("top-secret-v2").unwrap()),
            v3_secret: SecretKeySetting::Set(SecretKey::new("top-secret-v3").unwrap()),
            ..RecaptchaConfig::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("top-secret-v2"));
        assert!(!dbg.contains("top-secret-v3"));
        assert!(dbg.contains("synthetic-v2-sitekey"));
    }

    #[test]
    fn validates_key_reuse_and_production_rules() {
        let mut cfg = RecaptchaConfig::default();
        // Production fails when neither v2 nor v3 is configured.
        assert!(cfg.validate(true).is_err());

        // Single-version v2-only passes in production.
        cfg.v2_sitekey = Some(SiteKey::new("synthetic-v2-sitekey").unwrap());
        cfg.v2_secret = SecretKeySetting::Set(SecretKey::new("synthetic-v2-secret").unwrap());
        assert!(cfg.validate(true).is_ok());

        // Secret equal to site key fails even outside production and stays redacted in Debug.
        let reused = RecaptchaConfig {
            v2_sitekey: Some(SiteKey::new("same-key").unwrap()),
            v2_secret: SecretKeySetting::Set(SecretKey::new("same-key").unwrap()),
            ..RecaptchaConfig::default()
        };
        assert!(reused.validate(false).is_err());
        let reused_dbg = format!("{reused:?}");
        assert!(
            !reused_dbg.contains("same-key"),
            "misconfigured secret leaked through sitekey Debug: {reused_dbg}"
        );

        // Google's always-pass test key fails in production.
        let test_cfg = RecaptchaConfig {
            v2_sitekey: Some(SiteKey::new(test_keys::V2_SITE_KEY).unwrap()),
            v2_secret: SecretKeySetting::Set(SecretKey::new(test_keys::V2_SECRET_KEY).unwrap()),
            ..RecaptchaConfig::default()
        };
        assert!(test_cfg.validate(false).is_ok());
        assert!(test_cfg.validate(true).is_err());
    }

    #[test]
    fn validates_timeouts_origin_and_hostnames() {
        let bad_origin = RecaptchaConfig {
            origin: "http://www.google.com/recaptcha".to_owned(),
            ..RecaptchaConfig::default()
        };
        assert!(bad_origin.validate(false).is_err());

        let bad_order = RecaptchaConfig {
            connect_timeout: std::time::Duration::from_secs(10).into(),
            timeout: std::time::Duration::from_secs(5).into(),
            ..RecaptchaConfig::default()
        };
        assert!(bad_order.validate(false).is_err());

        let empty_commas = RecaptchaConfig {
            hostnames_setting: Some(" , , ".to_owned()),
            ..RecaptchaConfig::default()
        };
        assert!(empty_commas.validate(false).is_err());
    }
}
