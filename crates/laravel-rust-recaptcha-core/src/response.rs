//! Strict parser for Google reCAPTCHA `siteverify` replies and v2/v3 verdict checks.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::{Error, MAX_RESPONSE_BYTES, Messages};

/// Error codes documented by Google reCAPTCHA's `siteverify` API.
///
/// Unknown codes are preserved via [`ErrorCode::Unknown`] while keeping their text redacted in
/// [`fmt::Debug`] so untrusted server strings are not logged verbatim.
#[derive(Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCode {
    /// `missing-input-secret`: the secret parameter is missing.
    MissingInputSecret,
    /// `invalid-input-secret`: the secret parameter is invalid or malformed.
    InvalidInputSecret,
    /// `missing-input-response`: the response parameter is missing.
    MissingInputResponse,
    /// `invalid-input-response`: the response parameter is invalid or malformed.
    InvalidInputResponse,
    /// `bad-request`: the request is invalid or malformed.
    BadRequest,
    /// `timeout-or-duplicate`: the response is no longer valid (too old or already used).
    TimeoutOrDuplicate,
    /// `internal-error`: synthetic fail-closed code used when no valid verdict could be read.
    InternalError,
    /// An unrecognized error code returned by `siteverify`.
    Unknown(String),
}

impl ErrorCode {
    /// Parses a wire error code string.
    #[must_use]
    pub fn from_code(code: impl Into<String>) -> Self {
        let code = code.into();
        match code.as_str() {
            "missing-input-secret" => Self::MissingInputSecret,
            "invalid-input-secret" => Self::InvalidInputSecret,
            "missing-input-response" => Self::MissingInputResponse,
            "invalid-input-response" => Self::InvalidInputResponse,
            "bad-request" => Self::BadRequest,
            "timeout-or-duplicate" => Self::TimeoutOrDuplicate,
            "internal-error" => Self::InternalError,
            _ => Self::Unknown(code),
        }
    }

    /// The wire string representation of this error code.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::MissingInputSecret => "missing-input-secret",
            Self::InvalidInputSecret => "invalid-input-secret",
            Self::MissingInputResponse => "missing-input-response",
            Self::InvalidInputResponse => "invalid-input-response",
            Self::BadRequest => "bad-request",
            Self::TimeoutOrDuplicate => "timeout-or-duplicate",
            Self::InternalError => "internal-error",
            Self::Unknown(code) => code.as_str(),
        }
    }

    /// Whether this code indicates a server-side secret configuration problem.
    #[must_use]
    pub fn is_configuration_error(&self) -> bool {
        matches!(self, Self::MissingInputSecret | Self::InvalidInputSecret)
    }
}

impl fmt::Debug for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingInputSecret => f.write_str("MissingInputSecret"),
            Self::InvalidInputSecret => f.write_str("InvalidInputSecret"),
            Self::MissingInputResponse => f.write_str("MissingInputResponse"),
            Self::InvalidInputResponse => f.write_str("InvalidInputResponse"),
            Self::BadRequest => f.write_str("BadRequest"),
            Self::TimeoutOrDuplicate => f.write_str("TimeoutOrDuplicate"),
            Self::InternalError => f.write_str("InternalError"),
            Self::Unknown(_) => f.write_str("Unknown(..)"),
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(_) => f.write_str("unknown"),
            _ => f.write_str(self.as_str()),
        }
    }
}

impl From<&str> for ErrorCode {
    fn from(code: &str) -> Self {
        Self::from_code(code)
    }
}

impl From<String> for ErrorCode {
    fn from(code: String) -> Self {
        Self::from_code(code)
    }
}

/// Google's parsed `siteverify` response shared by reCAPTCHA v2 and v3.
///
/// Replies from the network must enter through [`SiteverifyResponse::parse`], which enforces:
/// - HTTP status 200;
/// - body size `<= 64 KiB` and valid UTF-8;
/// - one JSON object with no trailing tokens and no duplicate keys at any depth;
/// - required strict boolean `success`, never `true` alongside non-empty `error-codes`;
/// - `error-codes`, when present, is an array of strings;
/// - `score`, when present, is a finite JSON number in `0.0..=1.0`;
/// - `action`, `hostname`, `challenge_ts`, and `apk_package_name`, when present, are strings or
///   `null`.
#[derive(Clone, PartialEq)]
#[must_use = "a siteverify response carries the verification verdict: check it"]
pub struct SiteverifyResponse {
    success: bool,
    error_codes: Vec<ErrorCode>,
    challenge_ts: Option<String>,
    hostname: Option<String>,
    apk_package_name: Option<String>,
    score: Option<f64>,
    action: Option<String>,
    /// True only for responses built by a test double without claim verification.
    unclaimed: bool,
}

impl fmt::Debug for SiteverifyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SiteverifyResponse")
            .field("success", &self.success)
            .field("error_codes", &self.error_codes)
            .field("has_challenge_ts", &self.challenge_ts.is_some())
            .field("has_hostname", &self.hostname.is_some())
            .field("has_apk_package_name", &self.apk_package_name.is_some())
            .field("score", &self.score)
            .field("has_action", &self.action.is_some())
            .field("unclaimed", &self.unclaimed)
            .finish()
    }
}

impl SiteverifyResponse {
    /// A passing v2 response.
    pub fn success() -> Self {
        Self {
            success: true,
            error_codes: Vec::new(),
            challenge_ts: None,
            hostname: None,
            apk_package_name: None,
            score: None,
            action: None,
            unclaimed: false,
        }
    }

    /// A passing v3 response with a validated score in `0.0..=1.0` and optional action.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidScore`] if `score` is non-finite or outside `0.0..=1.0`.
    pub fn success_v3(score: f64, action: Option<String>) -> Result<Self, Error> {
        if !is_valid_score(score) {
            return Err(Error::InvalidScore);
        }
        Ok(Self {
            score: Some(score),
            action,
            ..Self::success()
        })
    }

    /// A failing response carrying the given error codes in order.
    pub fn failure<I, C>(error_codes: I) -> Self
    where
        I: IntoIterator<Item = C>,
        C: Into<ErrorCode>,
    {
        Self {
            success: false,
            error_codes: error_codes.into_iter().map(Into::into).collect(),
            ..Self::success()
        }
    }

    /// A fail-closed response with [`ErrorCode::InternalError`].
    pub fn internal_error() -> Self {
        Self::failure([ErrorCode::InternalError])
    }

    /// A passing response constructed by a test double (bypasses hostname expectations).
    pub fn unclaimed_pass() -> Self {
        Self {
            unclaimed: true,
            ..Self::success()
        }
    }

    /// A passing v3 response constructed by a test double.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidScore`] if `score` is non-finite or outside `0.0..=1.0`.
    pub fn unclaimed_v3_pass(score: f64, action: Option<String>) -> Result<Self, Error> {
        if !is_valid_score(score) {
            return Err(Error::InvalidScore);
        }
        Ok(Self {
            unclaimed: true,
            score: Some(score),
            action,
            ..Self::success()
        })
    }

    /// Sets `hostname` on this response.
    pub fn with_hostname(mut self, hostname: impl Into<String>) -> Self {
        self.hostname = Some(hostname.into());
        self
    }

    /// Sets `challenge_ts` on this response.
    pub fn with_challenge_ts(mut self, challenge_ts: impl Into<String>) -> Self {
        self.challenge_ts = Some(challenge_ts.into());
        self
    }

    /// Parses a wire `siteverify` reply strictly.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ResponseStatus`], [`Error::ResponseTooLarge`], or
    /// [`Error::MalformedResponse`].
    pub fn parse(status: u16, body: &[u8]) -> Result<Self, Error> {
        if status != 200 {
            return Err(Error::ResponseStatus(status));
        }
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(Error::ResponseTooLarge);
        }
        let text = std::str::from_utf8(body).map_err(|_| Error::MalformedResponse)?;
        let mut de = serde_json::Deserializer::from_str(text);
        let response = de
            .deserialize_map(ResponseVisitor)
            .map_err(|_| Error::MalformedResponse)?;
        de.end().map_err(|_| Error::MalformedResponse)?;
        if response.success && !response.error_codes.is_empty() {
            return Err(Error::MalformedResponse);
        }
        Ok(response)
    }

    /// Whether `success` was `true`.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.success
    }

    /// Error codes returned by Google, in wire order.
    #[must_use]
    pub fn error_codes(&self) -> &[ErrorCode] {
        &self.error_codes
    }

    /// Challenge timestamp (`challenge_ts`), if present.
    #[must_use]
    pub fn challenge_ts(&self) -> Option<&str> {
        self.challenge_ts.as_deref()
    }

    /// Hostname where the challenge was solved, if present.
    #[must_use]
    pub fn hostname(&self) -> Option<&str> {
        self.hostname.as_deref()
    }

    /// Android package name (`apk_package_name`), if present.
    #[must_use]
    pub fn apk_package_name(&self) -> Option<&str> {
        self.apk_package_name.as_deref()
    }

    /// reCAPTCHA v3 score (`0.0..=1.0`), if present.
    #[must_use]
    pub fn score(&self) -> Option<f64> {
        self.score
    }

    /// reCAPTCHA v3 action name, if present.
    #[must_use]
    pub fn action(&self) -> Option<&str> {
        self.action.as_deref()
    }

    /// Checks a v2 response against [`V2Expectations`].
    ///
    /// # Errors
    ///
    /// Returns [`V2Rejection`] if `success` is false or the hostname does not match.
    pub fn check_v2(self, expectations: &V2Expectations) -> Result<Self, V2Rejection> {
        if !self.success {
            let kind = if self.error_codes == [ErrorCode::InternalError] {
                V2RejectionKind::InternalError
            } else {
                V2RejectionKind::Rejected
            };
            return Err(V2Rejection {
                kind,
                error_codes: self.error_codes,
            });
        }
        if !self.unclaimed && !expectations.matches_hostname(self.hostname.as_deref()) {
            return Err(V2Rejection {
                kind: V2RejectionKind::HostnameMismatch,
                error_codes: Vec::new(),
            });
        }
        Ok(self)
    }

    /// Checks a v3 response against [`V3Expectations`] and returns a [`V3Verification`].
    ///
    /// # Errors
    ///
    /// Returns [`V3Rejection`] if `success` is false, the expected threshold is invalid, the score
    /// is missing or out of bounds, the action does not match with strict equality, the score is
    /// below `min_score`, or the hostname does not match.
    pub fn check_v3(self, expectations: &V3Expectations) -> Result<V3Verification, V3Rejection> {
        if let Some(min_score) = expectations.min_score
            && !is_valid_score(min_score)
        {
            return Err(V3Rejection {
                kind: V3RejectionKind::InvalidThreshold,
                error_codes: Vec::new(),
            });
        }
        if !self.success {
            let kind = if self.error_codes == [ErrorCode::InternalError] {
                V3RejectionKind::InternalError
            } else {
                V3RejectionKind::Rejected
            };
            return Err(V3Rejection {
                kind,
                error_codes: self.error_codes,
            });
        }
        let Some(score) = self.score else {
            return Err(V3Rejection {
                kind: V3RejectionKind::MissingScore,
                error_codes: Vec::new(),
            });
        };
        if !is_valid_score(score) {
            return Err(V3Rejection {
                kind: V3RejectionKind::InvalidScore,
                error_codes: Vec::new(),
            });
        }
        if let Some(expected_action) = &expectations.action {
            let actual = self.action.as_deref();
            if actual != Some(expected_action.as_str()) {
                return Err(V3Rejection {
                    kind: V3RejectionKind::ActionMismatch,
                    error_codes: Vec::new(),
                });
            }
        }
        if let Some(min_score) = expectations.min_score
            && score < min_score
        {
            return Err(V3Rejection {
                kind: V3RejectionKind::ScoreTooLow { score, min_score },
                error_codes: Vec::new(),
            });
        }
        if !self.unclaimed && !expectations.matches_hostname(self.hostname.as_deref()) {
            return Err(V3Rejection {
                kind: V3RejectionKind::HostnameMismatch,
                error_codes: Vec::new(),
            });
        }
        Ok(V3Verification {
            score,
            response: self,
        })
    }
}

/// Expected claims for a reCAPTCHA v2 verification.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct V2Expectations {
    hostnames: Vec<String>,
}

impl V2Expectations {
    /// Creates empty expectations (accepts any hostname).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an allowed hostname (compared ASCII case-insensitively).
    ///
    /// Empty or whitespace-containing entries are retained and never match, so an explicitly
    /// supplied invalid hostname fails closed instead of leaving the expectation unrestricted.
    #[must_use]
    pub fn hostname(mut self, hostname: impl Into<String>) -> Self {
        self.hostnames.push(hostname.into());
        self
    }

    /// The configured hostname allowlist.
    #[must_use]
    pub fn hostnames(&self) -> &[String] {
        &self.hostnames
    }

    fn matches_hostname(&self, actual: Option<&str>) -> bool {
        matches_hostname_allowlist(&self.hostnames, actual)
    }
}

/// Why a reCAPTCHA v2 verification failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum V2RejectionKind {
    /// Google returned `success: false` (or local validation failed before a request).
    Rejected,
    /// The verified response hostname did not match the expected allowlist.
    HostnameMismatch,
    /// No valid verdict could be read from the endpoint (fail closed).
    InternalError,
}

/// Details of a failed reCAPTCHA v2 verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2Rejection {
    kind: V2RejectionKind,
    error_codes: Vec<ErrorCode>,
}

impl V2Rejection {
    /// Creates a local rejection carrying a single error code.
    #[must_use]
    pub fn with_code(code: ErrorCode) -> Self {
        let kind = if code == ErrorCode::InternalError {
            V2RejectionKind::InternalError
        } else {
            V2RejectionKind::Rejected
        };
        Self {
            kind,
            error_codes: vec![code],
        }
    }

    /// The rejection category.
    #[must_use]
    pub fn kind(&self) -> &V2RejectionKind {
        &self.kind
    }

    /// The wire error codes, if any.
    #[must_use]
    pub fn error_codes(&self) -> &[ErrorCode] {
        &self.error_codes
    }

    /// The primary error code, if any.
    #[must_use]
    pub fn error_code(&self) -> Option<&ErrorCode> {
        self.error_codes.first()
    }

    /// Selects a user-facing validation message from `messages`.
    #[must_use]
    pub fn message<'a>(&self, messages: &'a Messages) -> &'a str {
        match self.kind {
            V2RejectionKind::HostnameMismatch => messages.hostname_mismatch.as_ref(),
            V2RejectionKind::InternalError => messages.internal_error.as_ref(),
            V2RejectionKind::Rejected => match self.error_code() {
                Some(ErrorCode::MissingInputResponse) => messages.missing_response.as_ref(),
                Some(ErrorCode::InvalidInputResponse) => messages.invalid_response.as_ref(),
                Some(ErrorCode::TimeoutOrDuplicate) => messages.timeout_or_duplicate.as_ref(),
                Some(ErrorCode::InternalError) => messages.internal_error.as_ref(),
                _ => messages.captcha.as_ref(),
            },
        }
    }
}

impl fmt::Display for V2Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message(&Messages::default()))
    }
}

impl std::error::Error for V2Rejection {}

/// Expected claims for a reCAPTCHA v3 verification.
#[derive(Clone, Default, PartialEq)]
pub struct V3Expectations {
    action: Option<String>,
    min_score: Option<f64>,
    hostnames: Vec<String>,
}

impl V3Expectations {
    /// Creates empty expectations (verifies `success: true` and a valid numeric score only).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Requires the response's `action` to equal `action` with strict string equality.
    #[must_use]
    pub fn action(mut self, action: impl Into<String>) -> Self {
        self.action = Some(action.into());
        self
    }

    /// Requires the response's `score` to be at least `min_score`.
    ///
    /// Non-finite or out-of-range thresholds fail closed during verification.
    #[must_use]
    pub fn min_score(mut self, min_score: f64) -> Self {
        self.min_score = Some(min_score);
        self
    }

    /// Adds an allowed hostname (compared ASCII case-insensitively).
    ///
    /// Empty or whitespace-containing entries are retained and never match, so an explicitly
    /// supplied invalid hostname fails closed instead of leaving the expectation unrestricted.
    #[must_use]
    pub fn hostname(mut self, hostname: impl Into<String>) -> Self {
        self.hostnames.push(hostname.into());
        self
    }

    /// The expected action, if any.
    #[must_use]
    pub fn expected_action(&self) -> Option<&str> {
        self.action.as_deref()
    }

    /// The minimum required score, if any.
    #[must_use]
    pub fn expected_min_score(&self) -> Option<f64> {
        self.min_score
    }

    /// The configured hostname allowlist.
    #[must_use]
    pub fn hostnames(&self) -> &[String] {
        &self.hostnames
    }

    fn matches_hostname(&self, actual: Option<&str>) -> bool {
        matches_hostname_allowlist(&self.hostnames, actual)
    }
}

impl fmt::Debug for V3Expectations {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("V3Expectations")
            .field("has_action", &self.action.is_some())
            .field("min_score", &self.min_score)
            .field("hostnames", &self.hostnames)
            .finish()
    }
}

/// A verified reCAPTCHA v3 result carrying the validated score and full response metadata.
#[derive(Debug, Clone, PartialEq)]
#[must_use = "check or use the verified reCAPTCHA v3 score"]
pub struct V3Verification {
    score: f64,
    response: SiteverifyResponse,
}

impl V3Verification {
    /// The verified score in `0.0..=1.0`.
    #[must_use]
    pub fn score(&self) -> f64 {
        self.score
    }

    /// The action returned by Google, if any.
    #[must_use]
    pub fn action(&self) -> Option<&str> {
        self.response.action()
    }

    /// The hostname returned by Google, if any.
    #[must_use]
    pub fn hostname(&self) -> Option<&str> {
        self.response.hostname()
    }

    /// The challenge timestamp returned by Google, if any.
    #[must_use]
    pub fn challenge_ts(&self) -> Option<&str> {
        self.response.challenge_ts()
    }

    /// The underlying [`SiteverifyResponse`].
    #[must_use]
    pub fn response(&self) -> &SiteverifyResponse {
        &self.response
    }
}

/// Why a reCAPTCHA v3 verification failed.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum V3RejectionKind {
    /// Google returned `success: false` (or local validation failed before a request).
    Rejected,
    /// Google returned `success: true` without a `score` field.
    MissingScore,
    /// The response `score` was non-finite or outside `0.0..=1.0`.
    InvalidScore,
    /// The configured minimum score threshold was non-finite or outside `0.0..=1.0`.
    InvalidThreshold,
    /// The response `action` was missing or did not equal the expected action.
    ActionMismatch,
    /// The response `score` was lower than `min_score`.
    ScoreTooLow {
        /// The score returned by Google.
        score: f64,
        /// The minimum required score.
        min_score: f64,
    },
    /// The response `hostname` did not match the expected allowlist.
    HostnameMismatch,
    /// No valid verdict could be read from the endpoint (fail closed).
    InternalError,
}

/// Details of a failed reCAPTCHA v3 verification.
#[derive(Debug, Clone, PartialEq)]
pub struct V3Rejection {
    kind: V3RejectionKind,
    error_codes: Vec<ErrorCode>,
}

impl V3Rejection {
    /// Creates a local rejection carrying a single error code.
    #[must_use]
    pub fn with_code(code: ErrorCode) -> Self {
        let kind = if code == ErrorCode::InternalError {
            V3RejectionKind::InternalError
        } else {
            V3RejectionKind::Rejected
        };
        Self {
            kind,
            error_codes: vec![code],
        }
    }

    /// Creates a rejection for an invalid minimum score threshold.
    #[must_use]
    pub fn invalid_threshold() -> Self {
        Self {
            kind: V3RejectionKind::InvalidThreshold,
            error_codes: Vec::new(),
        }
    }

    /// The rejection category.
    #[must_use]
    pub fn kind(&self) -> &V3RejectionKind {
        &self.kind
    }

    /// The wire error codes, if any.
    #[must_use]
    pub fn error_codes(&self) -> &[ErrorCode] {
        &self.error_codes
    }

    /// The primary error code, if any.
    #[must_use]
    pub fn error_code(&self) -> Option<&ErrorCode> {
        self.error_codes.first()
    }

    /// Selects a user-facing validation message from `messages`.
    #[must_use]
    pub fn message<'a>(&self, messages: &'a Messages) -> &'a str {
        match self.kind {
            V3RejectionKind::ScoreTooLow { .. } => messages.score_too_low.as_ref(),
            V3RejectionKind::ActionMismatch => messages.action_mismatch.as_ref(),
            V3RejectionKind::HostnameMismatch => messages.hostname_mismatch.as_ref(),
            V3RejectionKind::InternalError
            | V3RejectionKind::MissingScore
            | V3RejectionKind::InvalidScore
            | V3RejectionKind::InvalidThreshold => messages.internal_error.as_ref(),
            V3RejectionKind::Rejected => match self.error_code() {
                Some(ErrorCode::MissingInputResponse) => messages.missing_response.as_ref(),
                Some(ErrorCode::InvalidInputResponse) => messages.invalid_response.as_ref(),
                Some(ErrorCode::TimeoutOrDuplicate) => messages.timeout_or_duplicate.as_ref(),
                Some(ErrorCode::InternalError) => messages.internal_error.as_ref(),
                _ => messages.recaptchav3.as_ref(),
            },
        }
    }
}

impl fmt::Display for V3Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message(&Messages::default()))
    }
}

impl std::error::Error for V3Rejection {}

/// Whether `score` is finite, non-negative (rejecting `-0.0`), and within `0.0..=1.0`.
#[must_use]
pub fn is_valid_score(score: f64) -> bool {
    score.is_finite() && !score.is_sign_negative() && (0.0..=1.0).contains(&score)
}

fn matches_hostname_allowlist(allowlist: &[String], actual: Option<&str>) -> bool {
    if allowlist.is_empty() {
        return true;
    }
    let Some(actual) = actual else {
        return false;
    };
    if actual.is_empty() || actual.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    allowlist.iter().any(|expected| {
        !expected.is_empty()
            && !expected.chars().any(|c| c.is_whitespace() || c.is_control())
            && expected.eq_ignore_ascii_case(actual)
    })
}

// ------------------------------------------------------------------ strict serde visitor

struct ResponseVisitor;

impl<'de> Visitor<'de> for ResponseVisitor {
    type Value = SiteverifyResponse;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a siteverify JSON object")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut seen = BTreeSet::new();
        let mut success: Option<bool> = None;
        let mut error_codes: Option<Vec<ErrorCode>> = None;
        let mut challenge_ts: Option<String> = None;
        let mut hostname: Option<String> = None;
        let mut apk_package_name: Option<String> = None;
        let mut score: Option<f64> = None;
        let mut action: Option<String> = None;

        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom("duplicate key"));
            }
            match key.as_str() {
                "success" => {
                    let val: StrictBool = map.next_value()?;
                    success = Some(val.0);
                }
                "error-codes" => {
                    let codes: ErrorCodesList = map.next_value()?;
                    error_codes = Some(codes.0);
                }
                "challenge_ts" => {
                    challenge_ts = map.next_value::<OptionalString>()?.0;
                }
                "hostname" => {
                    hostname = map.next_value::<OptionalString>()?.0;
                }
                "apk_package_name" => {
                    apk_package_name = map.next_value::<OptionalString>()?.0;
                }
                "action" => {
                    action = map.next_value::<OptionalString>()?.0;
                }
                "score" => {
                    score = Some(map.next_value::<StrictScore>()?.0);
                }
                _ => {
                    // Validate unknown JSON values still contain no duplicate keys.
                    let _: StrictAny = map.next_value()?;
                }
            }
        }

        let Some(success) = success else {
            return Err(de::Error::missing_field("success"));
        };

        Ok(SiteverifyResponse {
            success,
            error_codes: error_codes.unwrap_or_default(),
            challenge_ts,
            hostname,
            apk_package_name,
            score,
            action,
            unclaimed: false,
        })
    }
}

struct StrictBool(bool);

impl<'de> serde::Deserialize<'de> for StrictBool {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct V;
        impl Visitor<'_> for V {
            type Value = StrictBool;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON boolean")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictBool(v))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct OptionalString(Option<String>);

impl<'de> serde::Deserialize<'de> for OptionalString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct V;
        impl Visitor<'_> for V {
            type Value = OptionalString;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON string or null")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(OptionalString(None))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(OptionalString(Some(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(OptionalString(Some(v)))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct StrictScore(f64);

impl<'de> serde::Deserialize<'de> for StrictScore {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Box::<serde_json::value::RawValue>::deserialize(deserializer)?;
        let score = parse_exact_wire_score(raw.get())
            .ok_or_else(|| de::Error::custom("score must be a JSON number in [0.0, 1.0]"))?;
        Ok(StrictScore(score))
    }
}

/// Validates a raw JSON number token for exact bounds `[0, 1]` before converting to `f64`,
/// rejecting `null`, strings, negative values (including `-0.0` and `-1e-400`), and values
/// strictly greater than `1` (including `1.00000000000000000001`).
fn parse_exact_wire_score(raw: &str) -> Option<f64> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_digit() {
        return None;
    }
    let (mantissa, exp_part) = match raw.find(['e', 'E']) {
        Some(idx) => (&raw[..idx], Some(&raw[idx + 1..])),
        None => (raw, None),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((i, f)) => {
            if i.is_empty() || f.is_empty() {
                return None;
            }
            (i, f)
        }
        None => (mantissa, ""),
    };
    if !int_part.bytes().all(|b| b.is_ascii_digit()) || !frac_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }

    let exp: i128 = if let Some(exp_str) = exp_part {
        if exp_str.is_empty() {
            return None;
        }
        let (neg, digits) = if let Some(rest) = exp_str.strip_prefix('-') {
            (true, rest)
        } else if let Some(rest) = exp_str.strip_prefix('+') {
            (false, rest)
        } else {
            (false, exp_str)
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        // Saturate absurdly large exponents safely while preserving sign.
        let mut mag: i128 = 0;
        for b in digits.bytes() {
            mag = mag.saturating_mul(10).saturating_add(i128::from(b - b'0'));
            if mag > 1_000_000 {
                mag = 1_000_000;
            }
        }
        if neg { -mag } else { mag }
    } else {
        0
    };

    // Locate first non-zero digit across int_part + frac_part and compute its power of 10.
    let int_len = i128::try_from(int_part.len()).ok()?;
    let mut first_nz: Option<(usize, u8)> = None;
    let mut other_nz = false;
    for (idx, b) in int_part.bytes().chain(frac_part.bytes()).enumerate() {
        if b != b'0' {
            if first_nz.is_none() {
                first_nz = Some((idx, b));
            } else {
                other_nz = true;
            }
        }
    }

    let Some((first_idx, first_digit)) = first_nz else {
        // Exact zero.
        return Some(0.0);
    };

    let first_pos = i128::try_from(first_idx).ok()?;
    // Scientific exponent of the leading non-zero digit: value = d0.(rest) * 10^lead_exp.
    let lead_exp = (int_len - 1 - first_pos).saturating_add(exp);
    if lead_exp > 0 {
        return None;
    }
    if lead_exp == 0 {
        // Exact 1.0 only when leading digit is '1' and all subsequent digits are '0'.
        if first_digit == b'1' && !other_nz {
            return Some(1.0);
        }
        return None;
    }

    // Strictly in (0, 1): parse to finite non-negative f64.
    let parsed = raw.parse::<f64>().ok()?;
    if is_valid_score(parsed) {
        Some(parsed)
    } else {
        None
    }
}

struct ErrorCodesList(Vec<ErrorCode>);

impl<'de> serde::Deserialize<'de> for ErrorCodesList {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ErrorCodesList;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array of error code strings")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut out = Vec::new();
                while let Some(code) = seq.next_element::<StrictString>()? {
                    out.push(ErrorCode::from_code(code.0));
                }
                Ok(ErrorCodesList(out))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct StrictString(String);

impl<'de> serde::Deserialize<'de> for StrictString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct V;
        impl Visitor<'_> for V {
            type Value = StrictString;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON string")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictString(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictString(v))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Discards any JSON value while rejecting duplicate object keys at any depth.
struct StrictAny;

impl<'de> serde::Deserialize<'de> for StrictAny {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = StrictAny;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(StrictAny)
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(StrictAny)
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(StrictAny)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(StrictAny)
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(StrictAny)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictAny)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<StrictAny>()?.is_some() {}
                Ok(StrictAny)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut seen = BTreeSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key) {
                        return Err(de::Error::custom("duplicate key"));
                    }
                    let _: StrictAny = map.next_value()?;
                }
                Ok(StrictAny)
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_v2_and_v3_responses() {
        let v2 = SiteverifyResponse::parse(
            200,
            br#"{"success":true,"challenge_ts":"2026-12-12T00:00:00Z","hostname":"example.test"}"#,
        )
        .unwrap();
        assert!(v2.is_success());
        assert_eq!(v2.hostname(), Some("example.test"));
        assert_eq!(v2.challenge_ts(), Some("2026-12-12T00:00:00Z"));
        assert!(v2.score().is_none());

        let v3 = SiteverifyResponse::parse(
            200,
            br#"{"success":true,"score":0.9,"action":"register","hostname":"example.test"}"#,
        )
        .unwrap();
        assert_eq!(v3.score(), Some(0.9));
        assert_eq!(v3.action(), Some("register"));
    }

    #[test]
    fn rejects_non_200_oversized_malformed_and_duplicate_keys() {
        assert_eq!(
            SiteverifyResponse::parse(500, br#"{"success":true}"#),
            Err(Error::ResponseStatus(500))
        );
        assert_eq!(
            SiteverifyResponse::parse(200, &vec![b' '; MAX_RESPONSE_BYTES + 1]),
            Err(Error::ResponseTooLarge)
        );
        for bad in [
            br#"not json"#.as_slice(),
            br#"{"success":"true"}"#,
            br#"{"success":1}"#,
            br#"{"success":null}"#,
            br#"{}"#,
            br#"{"success":true,"success":false}"#,
            br#"{"success":true,"su\u0063cess":false}"#,
            br#"{"success":true,"extra":{"a":1,"a":2}}"#,
            br#"{"success":true,"error-codes":["bad-request"]}"#,
            br#"{"success":false,"error-codes":"bad-request"}"#,
            br#"{"success":false,"error-codes":[123]}"#,
            br#"{"success":true,"score":"0.9"}"#,
            br#"{"success":true,"score":1.5}"#,
            br#"{"success":true,"score":-0.1}"#,
            br#"{"success":true} trailing"#,
            &[0xff, 0xfe],
        ] {
            assert_eq!(
                SiteverifyResponse::parse(200, bad),
                Err(Error::MalformedResponse),
                "unexpectedly accepted: {:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn deeply_nested_body_fails_closed_without_stack_overflow() {
        let open = "[".repeat(200);
        let close = "]".repeat(200);
        let body = format!(r#"{{"success":true,"x":{open}{close}}}"#);
        assert_eq!(
            SiteverifyResponse::parse(200, body.as_bytes()),
            Err(Error::MalformedResponse)
        );
    }

    #[test]
    fn v3_checks_action_strictly_and_handles_zero_score() {
        let resp = SiteverifyResponse::parse(200, br#"{"success":true,"score":0.0,"action":"0"}"#).unwrap();
        let ok = resp
            .clone()
            .check_v3(&V3Expectations::new().action("0").min_score(0.0))
            .unwrap();
        assert_eq!(ok.score(), 0.0);

        let wrong_zero = resp
            .clone()
            .check_v3(&V3Expectations::new().action("00"))
            .unwrap_err();
        assert_eq!(wrong_zero.kind(), &V3RejectionKind::ActionMismatch);

        let loose = SiteverifyResponse::parse(200, br#"{"success":true,"score":0.8,"action":"1"}"#)
            .unwrap()
            .check_v3(&V3Expectations::new().action("01"))
            .unwrap_err();
        assert_eq!(loose.kind(), &V3RejectionKind::ActionMismatch);

        let nan_threshold = resp
            .check_v3(&V3Expectations::new().min_score(f64::NAN))
            .unwrap_err();
        assert_eq!(nan_threshold.kind(), &V3RejectionKind::InvalidThreshold);
    }

    #[test]
    fn unknown_error_code_and_response_wire_strings_are_redacted() {
        let code = ErrorCode::from_code("secret-leak-candidate");
        assert_eq!(format!("{code:?}"), "Unknown(..)");
        assert_eq!(format!("{code}"), "unknown");
        assert_eq!(code.as_str(), "secret-leak-candidate");

        let resp = SiteverifyResponse::parse(
            200,
            br#"{"success":true,"score":0.8,"action":"ACT_MARKER","hostname":"HOST_MARKER","challenge_ts":"TS_MARKER","apk_package_name":"APK_MARKER"}"#,
        )
        .unwrap();
        let dbg = format!("{resp:?}");
        for marker in ["ACT_MARKER", "HOST_MARKER", "TS_MARKER", "APK_MARKER"] {
            assert!(!dbg.contains(marker), "wire text leaked in Debug: {dbg}");
        }
        assert_eq!(resp.action(), Some("ACT_MARKER"));
        assert_eq!(resp.hostname(), Some("HOST_MARKER"));
        assert_eq!(resp.challenge_ts(), Some("TS_MARKER"));
        assert_eq!(resp.apk_package_name(), Some("APK_MARKER"));

        let verified = resp
            .check_v3(&V3Expectations::new().action("ACT_MARKER"))
            .unwrap();
        let v_dbg = format!("{verified:?}");
        assert!(!v_dbg.contains("ACT_MARKER"));
        assert!(!v_dbg.contains("HOST_MARKER"));
    }

    #[test]
    fn score_parser_rejects_null_negative_underflow_and_above_one_overflow() {
        for bad in [
            br#"{"success":true,"score":null}"#.as_slice(),
            br#"{"success":true,"score":-0.0}"#,
            br#"{"success":true,"score":-1e-400}"#,
            br#"{"success":true,"score":1.00000000000000000001}"#,
            br#"{"success":true,"score":1e1}"#,
        ] {
            assert_eq!(
                SiteverifyResponse::parse(200, bad),
                Err(Error::MalformedResponse),
                "unexpectedly accepted: {}",
                String::from_utf8_lossy(bad)
            );
        }
        // Genuine exact bounds and tiny positive values still pass.
        assert_eq!(
            SiteverifyResponse::parse(200, br#"{"success":true,"score":0}"#)
                .unwrap()
                .score(),
            Some(0.0)
        );
        assert_eq!(
            SiteverifyResponse::parse(200, br#"{"success":true,"score":1.0000}"#)
                .unwrap()
                .score(),
            Some(1.0)
        );
        assert_eq!(
            SiteverifyResponse::parse(200, br#"{"success":true,"score":1e-400}"#)
                .unwrap()
                .score(),
            Some(0.0)
        );
    }

    #[test]
    fn empty_explicit_hostname_expectation_fails_closed() {
        let resp = SiteverifyResponse::parse(
            200,
            br#"{"success":true,"score":0.9,"action":"register","hostname":"example.test"}"#,
        )
        .unwrap();
        assert_eq!(
            resp.clone()
                .check_v2(&V2Expectations::new().hostname(""))
                .unwrap_err()
                .kind(),
            &V2RejectionKind::HostnameMismatch
        );
        assert_eq!(
            resp.clone()
                .check_v3(&V3Expectations::new().hostname(""))
                .unwrap_err()
                .kind(),
            &V3RejectionKind::HostnameMismatch
        );
        let empty_host_resp = SiteverifyResponse::parse(200, br#"{"success":true,"hostname":""}"#).unwrap();
        assert_eq!(
            empty_host_resp
                .check_v2(&V2Expectations::new().hostname(""))
                .unwrap_err()
                .kind(),
            &V2RejectionKind::HostnameMismatch
        );
        // Unicode whitespace (such as NBSP) must also fail closed on both v2 and v3.
        let nbsp_resp = SiteverifyResponse::parse(
            200,
            "{\"success\":true,\"score\":0.9,\"action\":\"register\",\"hostname\":\"example\u{00a0}.test\"}"
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            nbsp_resp
                .clone()
                .check_v2(&V2Expectations::new().hostname("example\u{00a0}.test"))
                .unwrap_err()
                .kind(),
            &V2RejectionKind::HostnameMismatch
        );
        assert_eq!(
            nbsp_resp
                .check_v3(&V3Expectations::new().hostname("example\u{00a0}.test"))
                .unwrap_err()
                .kind(),
            &V3RejectionKind::HostnameMismatch
        );
    }
}
