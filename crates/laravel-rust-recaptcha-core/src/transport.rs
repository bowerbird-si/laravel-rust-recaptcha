//! Transport abstraction for sending `siteverify` POST requests without coupling the core crate
//! to a specific HTTP client or framework.

use std::fmt;
use std::pin::Pin;

use url::Url;
use zeroize::Zeroizing;

/// An outbound `application/x-www-form-urlencoded` POST request to `siteverify`.
///
/// [`fmt::Debug`] prints only the endpoint origin (`scheme://host[:port]`) and body byte length,
/// never the form body (which contains the secret key and response token).
pub struct HttpRequest {
    url: String,
    body: Zeroizing<Vec<u8>>,
}

impl HttpRequest {
    /// Creates an outbound form POST request.
    #[must_use]
    pub fn post_form(url: String, body: Zeroizing<Vec<u8>>) -> Self {
        Self { url, body }
    }

    /// The destination `siteverify` URL.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The encoded `application/x-www-form-urlencoded` request body bytes.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        self.body.as_slice()
    }

    /// Consumes the request and returns `(url, body)`.
    #[must_use]
    pub fn into_parts(self) -> (String, Zeroizing<Vec<u8>>) {
        (self.url, self.body)
    }
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequest")
            .field("origin", &summarize_origin(&self.url))
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// A raw HTTP response returned by a [`Transport`].
///
/// [`fmt::Debug`] reports only the status code and body length, never untrusted body bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response body bytes (implementations must cap reads at [`crate::MAX_RESPONSE_BYTES`]).
    pub body: Vec<u8>,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Transport-level failure before a valid HTTP response was received.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TransportError {
    /// Connection failed, TLS handshake failed, or the stream broke before completion.
    #[error("siteverify transport connection failed")]
    Connection,
    /// The request exceeded its configured timeout budget.
    #[error("siteverify request timed out")]
    Timeout,
    /// The response body exceeded [`crate::MAX_RESPONSE_BYTES`].
    #[error("siteverify response exceeded maximum size")]
    ResponseTooLarge,
    /// An HTTP redirect was encountered and refused.
    #[error("siteverify redirect refused")]
    Redirect,
    /// The request targeted a URL outside the transport's validated destination.
    #[error("siteverify endpoint refused")]
    DisallowedEndpoint,
    /// Another transport-level failure occurred.
    #[error("siteverify transport failed")]
    Other,
}

/// Sends `siteverify` form POST requests to Google reCAPTCHA.
///
/// Implementations must:
/// - never follow HTTP redirects;
/// - enforce request timeouts and cap response reads at [`crate::MAX_RESPONSE_BYTES`] + 1 bytes;
/// - never log the request body (which contains the secret key and response token).
pub trait Transport: Send + Sync {
    /// Sends a form-encoded POST request with `Content-Type: application/x-www-form-urlencoded`
    /// and `Accept: application/json`.
    fn post_form<'a>(
        &'a self,
        request: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, TransportError>> + Send + 'a>>;
}

fn summarize_origin(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(url) => match (url.host_str(), url.port()) {
            (Some(host), Some(port)) => format!("{}://{host}:{port}", url.scheme()),
            (Some(host), None) => format!("{}://{host}", url.scheme()),
            _ => "<invalid>".to_owned(),
        },
        Err(_) => "<invalid>".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_request_and_response_debug_redact_sensitive_content() {
        let req = HttpRequest::post_form(
            "https://www.google.com/recaptcha/api/siteverify".to_owned(),
            Zeroizing::new(b"secret=super-secret&response=tok".to_vec()),
        );
        let req_dbg = format!("{req:?}");
        assert!(!req_dbg.contains("super-secret"));
        assert!(!req_dbg.contains("tok"));
        assert!(req_dbg.contains("https://www.google.com"));

        let resp = HttpResponse {
            status: 200,
            body: br#"{"success":false,"note":"untrusted"}"#.to_vec(),
        };
        let resp_dbg = format!("{resp:?}");
        assert!(!resp_dbg.contains("untrusted"));
        assert!(resp_dbg.contains("200"));
    }
}
