//! Laravel for Rust 0.3 validation rules: [`Captcha`] (`captcha`) and [`RecaptchaV3`]
//! (`recaptchav3:action,score`).

use laravel::validation::{Field, Rule, RuleError, ValidationRule};
use laravel_http::validation::FieldInternals as _;
use laravel_rust_recaptcha_core::{
    DEFAULT_V3_MIN_SCORE, ErrorCode, Messages, SiteverifyRequest, V2Expectations, V3Expectations,
    is_valid_score,
};

use crate::RecaptchaClient;

/// reCAPTCHA v2 validation rule. PHP: `captcha` (`NoCaptchaServiceProvider`).
///
/// The rule is implicit: missing, blank, or non-string token fields always fail closed, even when
/// `required` is omitted.
///
/// ```
/// use laravel_rust_recaptcha::Captcha;
///
/// #[laravel::input]
/// #[validate(anyone)]
/// struct ContactForm {
///     #[serde(rename = "g-recaptcha-response")]
///     #[validate(Captcha::new())]
///     captcha: String,
/// }
/// ```
#[derive(Debug, Clone, Default)]
pub struct Captcha {
    hostnames: Vec<String>,
    messages: Option<Messages>,
    send_remote_ip: Option<bool>,
}

impl Captcha {
    /// Creates a reCAPTCHA v2 validation rule.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Requires the verified response's `hostname` to match `hostname` (ASCII case-insensitive).
    ///
    /// Replaces `RECAPTCHA_HOSTNAMES` for this rule; call multiple times to allow several
    /// hostnames.
    #[must_use]
    pub fn expect_hostname(mut self, hostname: impl Into<String>) -> Self {
        let host = hostname.into();
        if !host.is_empty() {
            self.hostnames.push(host);
        }
        self
    }

    /// Overrides the validation messages for this rule.
    #[must_use]
    pub fn with_messages(mut self, messages: Messages) -> Self {
        self.messages = Some(messages);
        self
    }

    /// Overrides `RECAPTCHA_SEND_REMOTE_IP` for this rule.
    #[must_use]
    pub fn send_remote_ip(mut self, send: bool) -> Self {
        self.send_remote_ip = Some(send);
        self
    }

    /// Overrides the failure message for this rule.
    #[must_use]
    pub fn message(self, message: impl Into<String>) -> Rule {
        Rule::custom(self).message(message)
    }
}

impl From<Captcha> for Rule {
    fn from(rule: Captcha) -> Self {
        Self::custom(rule)
    }
}

impl ValidationRule for Captcha {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let client = (*laravel::resolve::<RecaptchaClient>().await?).clone();
        let messages = self
            .messages
            .clone()
            .unwrap_or_else(|| client.config().effective_messages());

        let Some(raw) = field.value else {
            return Err(field.reject(messages.missing_response.as_ref()));
        };
        let Some(token) = raw.as_str() else {
            return Err(field.reject(messages.invalid_response.as_ref()));
        };
        if token.trim().is_empty() {
            return Err(field.reject(messages.missing_response.as_ref()));
        }

        let mut request =
            SiteverifyRequest::new(token).map_err(|_| field.reject(messages.invalid_response.as_ref()))?;

        if self.send_remote_ip.unwrap_or(client.config().send_remote_ip)
            && let Ok(http_req) = field.request("captcha")
        {
            let ip = http_req.ip();
            if !ip.is_unspecified() {
                request = request.with_remote_ip(ip);
            }
        }

        let expectations = if self.hostnames.is_empty() {
            client.config().v2_expectations()
        } else {
            self.hostnames
                .iter()
                .fold(V2Expectations::new(), |acc, h| acc.hostname(h))
        };

        match client.verify_v2_request(&request, &expectations).await {
            Ok(_) => Ok(()),
            Err(rejection) => {
                if rejection
                    .error_code()
                    .is_some_and(ErrorCode::is_configuration_error)
                {
                    tracing::error!(
                        code = ?rejection.error_code(),
                        "recaptcha v2: secret key is missing or invalid"
                    );
                }
                Err(field.reject(rejection.message(&messages)))
            }
        }
    }

    fn implicit(&self) -> bool {
        true
    }
}

/// reCAPTCHA v3 validation rule. PHP: `recaptchav3:action,score` (`RecaptchaV3ServiceProvider`).
///
/// The minimum required score defaults to `0.5`, matching `josiasmontag/laravel-recaptchav3`.
/// The rule is implicit: missing, blank, or non-string token fields always fail closed, and a
/// non-finite or out-of-range `min_score` fails closed without sending a request.
///
/// ```
/// use laravel_rust_recaptcha::RecaptchaV3;
///
/// #[laravel::input]
/// #[validate(anyone)]
/// struct RegisterForm {
///     #[serde(rename = "g-recaptcha-response")]
///     #[validate(RecaptchaV3::new("register").min_score(0.7))]
///     captcha: String,
/// }
/// ```
#[derive(Debug, Clone)]
pub struct RecaptchaV3 {
    action: String,
    min_score: f64,
    hostnames: Vec<String>,
    messages: Option<Messages>,
    send_remote_ip: Option<bool>,
}

impl RecaptchaV3 {
    /// Creates a reCAPTCHA v3 validation rule requiring `action` and a default minimum score of
    /// `0.5`.
    #[must_use]
    pub fn new(action: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            min_score: DEFAULT_V3_MIN_SCORE,
            hostnames: Vec::new(),
            messages: None,
            send_remote_ip: None,
        }
    }

    /// Sets the minimum acceptable score in `0.0..=1.0`.
    ///
    /// Values outside `0.0..=1.0` or `NaN` fail closed during validation.
    #[must_use]
    pub fn min_score(mut self, min_score: f64) -> Self {
        self.min_score = min_score;
        self
    }

    /// Requires the verified response's `hostname` to match `hostname` (ASCII case-insensitive).
    ///
    /// Replaces `RECAPTCHA_HOSTNAMES` for this rule; call multiple times to allow several
    /// hostnames.
    #[must_use]
    pub fn expect_hostname(mut self, hostname: impl Into<String>) -> Self {
        let host = hostname.into();
        if !host.is_empty() {
            self.hostnames.push(host);
        }
        self
    }

    /// Overrides the validation messages for this rule.
    #[must_use]
    pub fn with_messages(mut self, messages: Messages) -> Self {
        self.messages = Some(messages);
        self
    }

    /// Overrides `RECAPTCHA_SEND_REMOTE_IP` for this rule.
    #[must_use]
    pub fn send_remote_ip(mut self, send: bool) -> Self {
        self.send_remote_ip = Some(send);
        self
    }

    /// Overrides the failure message for this rule.
    #[must_use]
    pub fn message(self, message: impl Into<String>) -> Rule {
        Rule::custom(self).message(message)
    }
}

impl From<RecaptchaV3> for Rule {
    fn from(rule: RecaptchaV3) -> Self {
        Self::custom(rule)
    }
}

impl ValidationRule for RecaptchaV3 {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let client = (*laravel::resolve::<RecaptchaClient>().await?).clone();
        let messages = self
            .messages
            .clone()
            .unwrap_or_else(|| client.config().effective_messages());

        if !is_valid_score(self.min_score) {
            return Err(field.reject(messages.internal_error.as_ref()));
        }

        let Some(raw) = field.value else {
            return Err(field.reject(messages.missing_response.as_ref()));
        };
        let Some(token) = raw.as_str() else {
            return Err(field.reject(messages.invalid_response.as_ref()));
        };
        if token.trim().is_empty() {
            return Err(field.reject(messages.missing_response.as_ref()));
        }

        let mut request =
            SiteverifyRequest::new(token).map_err(|_| field.reject(messages.invalid_response.as_ref()))?;

        if self.send_remote_ip.unwrap_or(client.config().send_remote_ip)
            && let Ok(http_req) = field.request("recaptchav3")
        {
            let ip = http_req.ip();
            if !ip.is_unspecified() {
                request = request.with_remote_ip(ip);
            }
        }

        let mut expectations = if self.hostnames.is_empty() {
            client.config().v3_expectations()
        } else {
            self.hostnames
                .iter()
                .fold(V3Expectations::new(), |acc, h| acc.hostname(h))
        };
        expectations = expectations.action(self.action.clone()).min_score(self.min_score);

        match client.verify_v3_request(&request, &expectations).await {
            Ok(_) => Ok(()),
            Err(rejection) => {
                if rejection
                    .error_code()
                    .is_some_and(ErrorCode::is_configuration_error)
                {
                    tracing::error!(
                        code = ?rejection.error_code(),
                        "recaptcha v3: secret key is missing or invalid"
                    );
                }
                Err(field.reject(rejection.message(&messages)))
            }
        }
    }

    fn implicit(&self) -> bool {
        true
    }
}
