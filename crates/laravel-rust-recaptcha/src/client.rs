//! The shared reCAPTCHA client backing both v2 (`anhskohbo/no-captcha`) and v3
//! (`josiasmontag/laravel-recaptchav3`) verification over one HTTP client.

use std::net::IpAddr;
use std::sync::Arc;

use laravel_rust_recaptcha_core::{
    Origin, SiteKey, SiteverifyClient, SiteverifyRequest, SiteverifyResponse, V2Expectations, V2Rejection,
    V2Verifier, V3Expectations, V3Rejection, V3Verification, V3Verifier,
};

use crate::{ConfigError, RecaptchaConfig, ReqwestTransport};

/// Shared reCAPTCHA v2 and v3 verification client.
///
/// Builds one isolated [`ReqwestTransport`] and shares it across both [`V2Verifier`] and
/// [`V3Verifier`].
///
/// ```
/// use laravel_rust_recaptcha::{ErrorCode, RecaptchaClient, RecaptchaConfig};
///
/// # async fn example() {
/// let client = RecaptchaClient::new(RecaptchaConfig::default()).unwrap();
/// let err = client.verify_v2("some-token", None).await.unwrap_err();
/// assert_eq!(err.error_code(), Some(&ErrorCode::MissingInputSecret));
/// # }
/// ```
#[derive(Clone)]
pub struct RecaptchaClient {
    inner: Arc<Inner>,
}

struct Inner {
    config: RecaptchaConfig,
    origin: Origin,
    siteverify: SiteverifyClient<ReqwestTransport>,
}

impl std::fmt::Debug for RecaptchaClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecaptchaClient")
            .field("config", &self.inner.config)
            .field("origin", &self.inner.origin)
            .finish_non_exhaustive()
    }
}

impl RecaptchaClient {
    /// Builds a client from `config` after validating all non-production invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `config` is invalid or the HTTP transport cannot be built.
    pub fn new(config: RecaptchaConfig) -> Result<Self, ConfigError> {
        config.validate(false)?;
        let origin = config.parsed_origin()?;
        let transport = Arc::new(ReqwestTransport::from_config(&config, &origin)?);
        let siteverify = SiteverifyClient::new(transport, origin.clone());
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                origin,
                siteverify,
            }),
        })
    }

    /// The client's configuration.
    #[must_use]
    pub fn config(&self) -> &RecaptchaConfig {
        &self.inner.config
    }

    /// The validated reCAPTCHA base origin.
    #[must_use]
    pub fn origin(&self) -> &Origin {
        &self.inner.origin
    }

    /// Configured reCAPTCHA v2 site key, if set.
    #[must_use]
    pub fn v2_sitekey(&self) -> Option<&SiteKey> {
        self.inner.config.v2_sitekey.as_ref()
    }

    /// Configured reCAPTCHA v3 site key, if set. PHP: `RecaptchaV3::sitekey()`.
    #[must_use]
    pub fn v3_sitekey(&self) -> Option<&SiteKey> {
        self.inner.config.v3_sitekey.as_ref()
    }

    /// Returns a [`V2Verifier`] backed by this client's shared HTTP transport.
    #[must_use]
    pub fn v2(&self) -> V2Verifier<ReqwestTransport> {
        self.inner
            .siteverify
            .v2(self.inner.config.v2_secret.key().cloned())
    }

    /// Returns a [`V3Verifier`] backed by this client's shared HTTP transport.
    #[must_use]
    pub fn v3(&self) -> V3Verifier<ReqwestTransport> {
        self.inner
            .siteverify
            .v3(self.inner.config.v3_secret.key().cloned())
    }

    /// Verifies a reCAPTCHA v2 token using the configured hostname expectations.
    ///
    /// PHP: `NoCaptcha::verifyResponse($response, $clientIp = null)`.
    ///
    /// # Errors
    ///
    /// Returns [`V2Rejection`] if verification fails or cannot be completed.
    pub async fn verify_v2(
        &self,
        token: &str,
        remote_ip: Option<IpAddr>,
    ) -> Result<SiteverifyResponse, V2Rejection> {
        let expectations = self.inner.config.v2_expectations();
        self.verify_v2_with(token, remote_ip, &expectations).await
    }

    /// Verifies a reCAPTCHA v2 token with explicit [`V2Expectations`].
    ///
    /// # Errors
    ///
    /// Returns [`V2Rejection`] if verification fails or claims do not match.
    pub async fn verify_v2_with(
        &self,
        token: &str,
        remote_ip: Option<IpAddr>,
        expectations: &V2Expectations,
    ) -> Result<SiteverifyResponse, V2Rejection> {
        let ip = if self.inner.config.send_remote_ip {
            remote_ip
        } else {
            None
        };
        let result = self.v2().verify_response_with(token, ip, expectations).await;
        if let Err(rejection) = &result {
            tracing::debug!(?rejection, "recaptcha v2: token rejected");
        }
        result
    }

    /// Verifies a pre-validated [`SiteverifyRequest`] with reCAPTCHA v2.
    ///
    /// # Errors
    ///
    /// Returns [`V2Rejection`] if verification fails or claims do not match.
    pub async fn verify_v2_request(
        &self,
        request: &SiteverifyRequest,
        expectations: &V2Expectations,
    ) -> Result<SiteverifyResponse, V2Rejection> {
        let result = self.v2().verify_with(request, expectations).await;
        if let Err(rejection) = &result {
            tracing::debug!(?rejection, "recaptcha v2: token rejected");
        }
        result
    }

    /// Verifies a reCAPTCHA v3 token and returns its score and metadata.
    ///
    /// PHP: `RecaptchaV3::verify($token, $action = null)`.
    ///
    /// # Errors
    ///
    /// Returns [`V3Rejection`] if verification fails, the action mismatches, or no valid score is
    /// returned.
    pub async fn verify_v3(
        &self,
        token: &str,
        action: Option<&str>,
        remote_ip: Option<IpAddr>,
    ) -> Result<V3Verification, V3Rejection> {
        let mut expectations = self.inner.config.v3_expectations();
        if let Some(action) = action {
            expectations = expectations.action(action);
        }
        self.verify_v3_with(token, remote_ip, &expectations).await
    }

    /// Verifies a reCAPTCHA v3 token against a required `action` and minimum `min_score`.
    ///
    /// # Errors
    ///
    /// Returns [`V3Rejection`] if verification fails, the action mismatches, or the score is below
    /// `min_score`.
    pub async fn verify_v3_score(
        &self,
        token: &str,
        action: &str,
        min_score: f64,
        remote_ip: Option<IpAddr>,
    ) -> Result<V3Verification, V3Rejection> {
        let expectations = self
            .inner
            .config
            .v3_expectations()
            .action(action)
            .min_score(min_score);
        self.verify_v3_with(token, remote_ip, &expectations).await
    }

    /// Verifies a reCAPTCHA v3 token with explicit [`V3Expectations`].
    ///
    /// # Errors
    ///
    /// Returns [`V3Rejection`] if verification fails or claims do not match.
    pub async fn verify_v3_with(
        &self,
        token: &str,
        remote_ip: Option<IpAddr>,
        expectations: &V3Expectations,
    ) -> Result<V3Verification, V3Rejection> {
        let ip = if self.inner.config.send_remote_ip {
            remote_ip
        } else {
            None
        };
        let result = self.v3().verify_token_with(token, ip, expectations).await;
        if let Err(rejection) = &result {
            tracing::debug!(?rejection, "recaptcha v3: token rejected");
        }

        result
    }

    /// Verifies a pre-validated [`SiteverifyRequest`] with reCAPTCHA v3.
    ///
    /// # Errors
    ///
    /// Returns [`V3Rejection`] if verification fails or claims do not match.
    pub async fn verify_v3_request(
        &self,
        request: &SiteverifyRequest,
        expectations: &V3Expectations,
    ) -> Result<V3Verification, V3Rejection> {
        let result = self.v3().verify_with(request, expectations).await;
        if let Err(rejection) = &result {
            tracing::debug!(?rejection, "recaptcha v3: token rejected");
        }

        result
    }
}
