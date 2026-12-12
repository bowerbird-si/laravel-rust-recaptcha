//! The shared reCAPTCHA client backing both v2 (`anhskohbo/no-captcha`) and v3
//! (`josiasmontag/laravel-recaptchav3`) verification over one HTTP client.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use laravel_rust_recaptcha_core::{
    ErrorCode, Origin, SiteKey, SiteverifyClient, SiteverifyRequest, SiteverifyResponse, V2Expectations,
    V2Rejection, V2Verifier, V3Expectations, V3Rejection, V3Verification, V3Verifier, is_valid_score,
};

use crate::testing::FakeState;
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
    fake: Mutex<Option<FakeState>>,
}

impl std::fmt::Debug for RecaptchaClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecaptchaClient")
            .field("config", &self.inner.config)
            .field("origin", &self.inner.origin)
            .finish_non_exhaustive()
    }
}

#[laravel::input]
struct RecaptchaTokenInput {
    #[serde(rename = "g-recaptcha-response", default)]
    token: Option<String>,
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
                fake: Mutex::new(None),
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

    /// Verifies a reCAPTCHA v2 token extracted from a Laravel HTTP request
    /// (`g-recaptcha-response` and `request.ip()`).
    ///
    /// PHP: `NoCaptcha::verifyRequest(Request $request)`.
    ///
    /// # Errors
    ///
    /// Returns [`V2Rejection`] if `g-recaptcha-response` is missing, invalid, or rejected.
    pub async fn verify_request(
        &self,
        request: &laravel::http::Request,
    ) -> Result<SiteverifyResponse, V2Rejection> {
        let payload = request
            .parse::<RecaptchaTokenInput>()
            .map_err(|_| V2Rejection::with_code(ErrorCode::InvalidInputResponse))?;
        let Some(token) = payload.token else {
            return Err(V2Rejection::with_code(ErrorCode::MissingInputResponse));
        };
        let ip = request.ip();
        let remote_ip = if ip.is_unspecified() { None } else { Some(ip) };
        self.verify_v2(&token, remote_ip).await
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
        if token.trim().is_empty() {
            return Err(V2Rejection::with_code(ErrorCode::MissingInputResponse));
        }
        let ip = if self.inner.config.send_remote_ip {
            remote_ip
        } else {
            None
        };
        let request = SiteverifyRequest::new(token)
            .map_err(|_| V2Rejection::with_code(ErrorCode::InvalidInputResponse))?
            .with_optional_remote_ip(ip);
        self.verify_v2_request(&request, expectations).await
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
        if let Some(fake_response) = self.answer_fake_v2(request) {
            let result = fake_response.check_v2(expectations);
            if let Err(rejection) = &result {
                tracing::debug!(?rejection, "recaptcha v2: fake rejected token");
            }
            return result;
        }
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
        if let Some(min_score) = expectations.expected_min_score()
            && !is_valid_score(min_score)
        {
            return Err(V3Rejection::invalid_threshold());
        }
        if token.trim().is_empty() {
            return Err(V3Rejection::with_code(ErrorCode::MissingInputResponse));
        }
        let ip = if self.inner.config.send_remote_ip {
            remote_ip
        } else {
            None
        };
        let request = SiteverifyRequest::new(token)
            .map_err(|_| V3Rejection::with_code(ErrorCode::InvalidInputResponse))?
            .with_optional_remote_ip(ip);
        self.verify_v3_request(&request, expectations).await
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
        if let Some(min_score) = expectations.expected_min_score()
            && !is_valid_score(min_score)
        {
            return Err(V3Rejection::invalid_threshold());
        }
        if let Some(fake_response) = self.answer_fake_v3(request, expectations.expected_action()) {
            let result = fake_response.check_v3(expectations);
            if let Err(rejection) = &result {
                tracing::debug!(?rejection, "recaptcha v3: fake rejected token");
            }
            return result;
        }
        let result = self.v3().verify_with(request, expectations).await;
        if let Err(rejection) = &result {
            tracing::debug!(?rejection, "recaptcha v3: token rejected");
        }
        result
    }

    pub(crate) fn install_fake(&self, state: FakeState) {
        let mut guard = self
            .inner
            .fake
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(state);
    }

    pub(crate) fn clear_fake(&self) {
        let mut guard = self
            .inner
            .fake
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = None;
    }

    pub(crate) fn retarget_fake(&self, id: u64, update: impl FnOnce(&mut FakeState)) {
        let mut guard = self
            .inner
            .fake
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = guard.as_mut()
            && state.id == id
        {
            update(state);
        }
    }

    pub(crate) fn v2_verified(&self, id: u64) -> Vec<String> {
        let guard = self
            .inner
            .fake
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .as_ref()
            .filter(|s| s.id == id)
            .map(|s| s.v2_verified.clone())
            .unwrap_or_default()
    }

    pub(crate) fn v3_verified(&self, id: u64) -> Vec<(String, Option<String>)> {
        let guard = self
            .inner
            .fake
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .as_ref()
            .filter(|s| s.id == id)
            .map(|s| s.v3_verified.clone())
            .unwrap_or_default()
    }

    fn answer_fake_v2(&self, request: &SiteverifyRequest) -> Option<SiteverifyResponse> {
        let mut guard = self
            .inner
            .fake
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = guard.as_mut()?;
        state.v2_verified.push(request.token().to_owned());
        Some(state.answer_v2(request))
    }

    fn answer_fake_v3(
        &self,
        request: &SiteverifyRequest,
        expected_action: Option<&str>,
    ) -> Option<SiteverifyResponse> {
        let mut guard = self
            .inner
            .fake
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = guard.as_mut()?;
        state
            .v3_verified
            .push((request.token().to_owned(), expected_action.map(str::to_owned)));
        Some(state.answer_v3(request, expected_action))
    }
}
