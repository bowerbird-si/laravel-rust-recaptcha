//! Isolated `reqwest` transport implementing [`laravel_rust_recaptcha_core::Transport`].
//!
//! One [`ReqwestTransport`] wraps one `reqwest::Client` shared across both v2 and v3 verifiers:
//! - redirects are disabled (`redirect::Policy::none()`);
//! - automatic retries are disabled (`retry::never()`);
//! - loopback origins disable environment proxies (`no_proxy()`);
//! - response bodies are streamed with a hard 64 KiB cap;
//! - every attempt is bounded by both per-attempt `timeout` and `total_timeout`;
//! - secrets, tokens, and untrusted response bodies are never logged.

use std::pin::Pin;
use std::time::{Duration, Instant};

use laravel::http::client::reqwest;
use laravel_rust_recaptcha_core::{
    HttpRequest, HttpResponse, MAX_RESPONSE_BYTES, Origin, Transport, TransportError,
};

use crate::{ConfigError, RecaptchaConfig};

/// Isolated HTTP transport backed by one `reqwest::Client`, bound to one validated `siteverify`
/// endpoint URL derived from its configured [`Origin`].
#[derive(Clone)]
pub struct ReqwestTransport {
    client: reqwest::Client,
    verify_url: String,
    timeout: Duration,
    total_timeout: Duration,
}

impl std::fmt::Debug for ReqwestTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReqwestTransport")
            .field("verify_url", &self.verify_url)
            .field("timeout", &self.timeout)
            .field("total_timeout", &self.total_timeout)
            .finish_non_exhaustive()
    }
}

impl ReqwestTransport {
    /// Builds an isolated HTTP client from `config` and `origin`.
    ///
    /// Outbound requests sent through [`Transport::post_form`] must target `origin.verify_url()`;
    /// any other destination is refused before any bytes leave the process.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if the underlying HTTP client cannot be constructed.
    pub fn from_config(config: &RecaptchaConfig, origin: &Origin) -> Result<Self, ConfigError> {
        install_tls_provider();
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(*config.connect_timeout);

        if origin.is_loopback() {
            builder = builder.no_proxy();
        }

        let client = builder.build().map_err(ConfigError::transport)?;
        Ok(Self {
            client,
            verify_url: origin.verify_url(),
            timeout: *config.timeout,
            total_timeout: *config.total_timeout,
        })
    }

    /// The exact `siteverify` URL this transport is bound to.
    #[must_use]
    pub fn verify_url(&self) -> &str {
        &self.verify_url
    }

    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let (url, mut body) = request.into_parts();
        if url != self.verify_url {
            tracing::warn!("recaptcha: refused siteverify request targeting unexpected endpoint");
            return Err(TransportError::DisallowedEndpoint);
        }

        let start = Instant::now();
        let budget = self.timeout.min(self.total_timeout);
        let deadline = start.checked_add(budget).unwrap_or(start);
        let raw_body = std::mem::take(&mut *body);

        let send_fut = async {
            let mut response = self
                .client
                .post(&url)
                .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(reqwest::header::ACCEPT, "application/json")
                .body(raw_body)
                .timeout(budget)
                .send()
                .await
                .map_err(|err| {
                    if err.is_timeout() {
                        tracing::warn!("recaptcha: siteverify attempt timed out");
                        TransportError::Timeout
                    } else {
                        tracing::warn!("recaptcha: siteverify connection failed");
                        TransportError::Connection
                    }
                })?;

            let status = response.status().as_u16();
            if (300..400).contains(&status) {
                tracing::warn!(status, "recaptcha: siteverify redirect refused");
                return Err(TransportError::Redirect);
            }
            if status != 200 {
                tracing::warn!(status, "recaptcha: siteverify returned non-200 status");
                return Ok(HttpResponse {
                    status,
                    body: Vec::new(),
                });
            }

            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|err| {
                if err.is_timeout() {
                    tracing::warn!("recaptcha: siteverify body read timed out");
                    TransportError::Timeout
                } else {
                    tracing::warn!("recaptcha: siteverify body stream failed");
                    TransportError::Connection
                }
            })? {
                if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                    tracing::warn!("recaptcha: siteverify response exceeded 64 KiB cap");
                    return Err(TransportError::ResponseTooLarge);
                }
                bytes.extend_from_slice(&chunk);
            }

            if Instant::now() > deadline {
                tracing::warn!("recaptcha: siteverify response completed past deadline");
                return Err(TransportError::Timeout);
            }

            Ok(HttpResponse { status, body: bytes })
        };

        match tokio::time::timeout(budget, send_fut).await {
            Ok(result) => result,
            Err(_) => {
                tracing::warn!("recaptcha: siteverify request exceeded timeout budget");
                Err(TransportError::Timeout)
            }
        }
    }
}

impl Transport for ReqwestTransport {
    fn post_form<'a>(
        &'a self,
        request: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, TransportError>> + Send + 'a>> {
        Box::pin(self.send(request))
    }
}

/// Installs the framework's `ring` TLS crypto provider if none is installed yet.
fn install_tls_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        #[allow(deprecated, reason = "matches the provider laravel-rust installs")]
        let provider = rustls::crypto::ring::default_provider();
        let _ = provider.install_default();
    }
}
