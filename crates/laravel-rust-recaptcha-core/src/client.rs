//! Shared `siteverify` client and reCAPTCHA v2 / v3 verifiers.
//!
//! [`SiteverifyClient`] owns one shared [`Transport`] that backs both [`V2Verifier`] and
//! [`V3Verifier`]. Every transport error, non-200 status, redirect, oversized body, or malformed
//! JSON reply fails closed as [`ErrorCode::InternalError`].

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use crate::{
    ErrorCode, HttpRequest, Origin, SecretKey, SiteverifyRequest, SiteverifyResponse, Transport,
    V2Expectations, V2Rejection, V3Expectations, V3Rejection, V3Verification,
};

/// Shared `siteverify` HTTP client backing both v2 and v3 verifiers.
pub struct SiteverifyClient<T: Transport + ?Sized> {
    transport: Arc<T>,
    origin: Origin,
}

impl<T: Transport + ?Sized> Clone for SiteverifyClient<T> {
    fn clone(&self) -> Self {
        Self {
            transport: Arc::clone(&self.transport),
            origin: self.origin.clone(),
        }
    }
}

impl<T: Transport + ?Sized> fmt::Debug for SiteverifyClient<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SiteverifyClient")
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

impl<T: Transport> SiteverifyClient<T> {
    /// Creates a `siteverify` client for `origin` using a shared `transport`.
    #[must_use]
    pub fn new(transport: Arc<T>, origin: Origin) -> Self {
        Self { transport, origin }
    }

    /// Creates a `siteverify` client using Google's default origin.
    #[must_use]
    pub fn with_default_origin(transport: Arc<T>) -> Self {
        Self::new(transport, Origin::default())
    }
}

impl<T: Transport + ?Sized> SiteverifyClient<T> {
    /// The configured reCAPTCHA origin.
    #[must_use]
    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    /// The `siteverify` endpoint URL (`{origin}/api/siteverify`).
    #[must_use]
    pub fn verify_url(&self) -> String {
        self.origin.verify_url()
    }

    /// Sends a single `siteverify` request and parses the reply strictly, failing closed on any
    /// transport or schema error.
    pub async fn verify_raw(&self, secret: &SecretKey, request: &SiteverifyRequest) -> SiteverifyResponse {
        let body = request.encode_form(secret);
        let http_request = HttpRequest::post_form(self.origin.verify_url(), body);
        let Ok(response) = self.transport.post_form(http_request).await else {
            return SiteverifyResponse::internal_error();
        };
        SiteverifyResponse::parse(response.status, &response.body)
            .unwrap_or_else(|_| SiteverifyResponse::internal_error())
    }

    /// Builds a reCAPTCHA v2 verifier sharing this client's transport.
    #[must_use]
    pub fn v2(&self, secret: Option<SecretKey>) -> V2Verifier<T> {
        V2Verifier {
            client: self.clone(),
            secret,
        }
    }

    /// Builds a reCAPTCHA v3 verifier sharing this client's transport.
    #[must_use]
    pub fn v3(&self, secret: Option<SecretKey>) -> V3Verifier<T> {
        V3Verifier {
            client: self.clone(),
            secret,
        }
    }
}

/// reCAPTCHA v2 verifier (`anhskohbo/no-captcha`).
///
/// Unlike PHP's `NoCaptcha`, verified tokens are never cached on the verifier so spent tokens
/// cannot be replayed across requests in a long-lived server.
pub struct V2Verifier<T: Transport + ?Sized> {
    client: SiteverifyClient<T>,
    secret: Option<SecretKey>,
}

impl<T: Transport + ?Sized> Clone for V2Verifier<T> {
    fn clone(&self) -> Self {
        Self {
            client: self.client.clone(),
            secret: self.secret.clone(),
        }
    }
}

impl<T: Transport + ?Sized> fmt::Debug for V2Verifier<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("V2Verifier")
            .field("origin", self.client.origin())
            .field("has_secret", &self.secret.is_some())
            .finish()
    }
}

impl<T: Transport + ?Sized> V2Verifier<T> {
    /// Verifies a raw token string and optional visitor IP. PHP: `NoCaptcha::verifyResponse()`.
    ///
    /// Missing/blank/invalid tokens and missing secrets fail closed locally without making an HTTP
    /// request.
    ///
    /// # Errors
    ///
    /// Returns [`V2Rejection`] if the token or secret is missing/invalid, the endpoint fails, or
    /// Google rejects the token.
    pub async fn verify_response(
        &self,
        token: &str,
        remote_ip: Option<IpAddr>,
    ) -> Result<SiteverifyResponse, V2Rejection> {
        self.verify_response_with(token, remote_ip, &V2Expectations::new())
            .await
    }

    /// Verifies a raw token string with [`V2Expectations`].
    ///
    /// # Errors
    ///
    /// Returns [`V2Rejection`] on local validation failure, transport/parse failure, or claim
    /// mismatch.
    pub async fn verify_response_with(
        &self,
        token: &str,
        remote_ip: Option<IpAddr>,
        expectations: &V2Expectations,
    ) -> Result<SiteverifyResponse, V2Rejection> {
        if token.trim().is_empty() {
            return Err(V2Rejection::with_code(ErrorCode::MissingInputResponse));
        }
        let request = SiteverifyRequest::new(token)
            .map_err(|_| V2Rejection::with_code(ErrorCode::InvalidInputResponse))?
            .with_optional_remote_ip(remote_ip);
        self.verify_with(&request, expectations).await
    }

    /// Verifies a pre-validated [`SiteverifyRequest`] against [`V2Expectations`].
    ///
    /// # Errors
    ///
    /// Returns [`V2Rejection`] on missing secret, transport/parse failure, or claim mismatch.
    pub async fn verify_with(
        &self,
        request: &SiteverifyRequest,
        expectations: &V2Expectations,
    ) -> Result<SiteverifyResponse, V2Rejection> {
        let Some(secret) = &self.secret else {
            return Err(V2Rejection::with_code(ErrorCode::MissingInputSecret));
        };
        let response = self.client.verify_raw(secret, request).await;
        response.check_v2(expectations)
    }
}

/// reCAPTCHA v3 verifier (`josiasmontag/laravel-recaptchav3`).
pub struct V3Verifier<T: Transport + ?Sized> {
    client: SiteverifyClient<T>,
    secret: Option<SecretKey>,
}

impl<T: Transport + ?Sized> Clone for V3Verifier<T> {
    fn clone(&self) -> Self {
        Self {
            client: self.client.clone(),
            secret: self.secret.clone(),
        }
    }
}

impl<T: Transport + ?Sized> fmt::Debug for V3Verifier<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("V3Verifier")
            .field("origin", self.client.origin())
            .field("has_secret", &self.secret.is_some())
            .finish()
    }
}

impl<T: Transport + ?Sized> V3Verifier<T> {
    /// Verifies a v3 token with an optional expected action. PHP: `RecaptchaV3::verify($token, $action)`.
    ///
    /// # Errors
    ///
    /// Returns [`V3Rejection`] if the token or secret is missing/invalid, verification fails, no
    /// valid score is returned, or the expected action does not strictly match.
    pub async fn verify(
        &self,
        token: &str,
        action: Option<&str>,
        remote_ip: Option<IpAddr>,
    ) -> Result<V3Verification, V3Rejection> {
        let mut expectations = V3Expectations::new();
        if let Some(action) = action {
            expectations = expectations.action(action);
        }
        self.verify_token_with(token, remote_ip, &expectations).await
    }

    /// Verifies a v3 token against a required `action` and minimum `min_score`.
    ///
    /// PHP: the `recaptchav3:action,score` validation rule.
    ///
    /// # Errors
    ///
    /// Returns [`V3Rejection`] if `min_score` is non-finite or outside `0.0..=1.0`, the token or
    /// secret is invalid, the action does not match, or the returned score is below `min_score`.
    pub async fn verify_score(
        &self,
        token: &str,
        action: &str,
        min_score: f64,
        remote_ip: Option<IpAddr>,
    ) -> Result<V3Verification, V3Rejection> {
        let expectations = V3Expectations::new().action(action).min_score(min_score);
        self.verify_token_with(token, remote_ip, &expectations).await
    }

    /// Verifies a raw token string against [`V3Expectations`].
    ///
    /// # Errors
    ///
    /// Returns [`V3Rejection`] on local validation failure, transport/parse failure, or claim
    /// mismatch.
    pub async fn verify_token_with(
        &self,
        token: &str,
        remote_ip: Option<IpAddr>,
        expectations: &V3Expectations,
    ) -> Result<V3Verification, V3Rejection> {
        if let Some(min_score) = expectations.expected_min_score()
            && !crate::response::is_valid_score(min_score)
        {
            return Err(V3Rejection::invalid_threshold());
        }
        if token.trim().is_empty() {
            return Err(V3Rejection::with_code(ErrorCode::MissingInputResponse));
        }
        let request = SiteverifyRequest::new(token)
            .map_err(|_| V3Rejection::with_code(ErrorCode::InvalidInputResponse))?
            .with_optional_remote_ip(remote_ip);
        self.verify_with(&request, expectations).await
    }

    /// Verifies a pre-validated [`SiteverifyRequest`] against [`V3Expectations`].
    ///
    /// # Errors
    ///
    /// Returns [`V3Rejection`] on invalid threshold, missing secret, transport/parse failure, or
    /// claim mismatch.
    pub async fn verify_with(
        &self,
        request: &SiteverifyRequest,
        expectations: &V3Expectations,
    ) -> Result<V3Verification, V3Rejection> {
        if let Some(min_score) = expectations.expected_min_score()
            && !crate::response::is_valid_score(min_score)
        {
            return Err(V3Rejection::invalid_threshold());
        }
        let Some(secret) = &self.secret else {
            return Err(V3Rejection::with_code(ErrorCode::MissingInputSecret));
        };
        let response = self.client.verify_raw(secret, request).await;
        response.check_v3(expectations)
    }
}
