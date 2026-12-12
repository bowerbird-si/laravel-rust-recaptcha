//! Default validation messages for `captcha` (v2) and `recaptchav3` (v3).

use std::borrow::Cow;

/// Validation error messages returned when reCAPTCHA verification fails.
///
/// PHP's `anhskohbo/no-captcha` and `josiasmontag/laravel-recaptchav3` ship no translation files
/// and fall back to `validation.captcha` and `validation.recaptchav3` unless overridden in the
/// application's `validation` language file. These defaults provide clear English messages out of
/// the box and can be customized per application or per rule.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Messages {
    /// Message used when the v2 `captcha` rule rejects a token.
    pub captcha: Cow<'static, str>,
    /// Message used when the v3 `recaptchav3` rule rejects a token.
    pub recaptchav3: Cow<'static, str>,
    /// Message used when the response token is missing or blank.
    pub missing_response: Cow<'static, str>,
    /// Message used when the response token is malformed or rejected as invalid.
    pub invalid_response: Cow<'static, str>,
    /// Message used when the token expired or was already used (`timeout-or-duplicate`).
    pub timeout_or_duplicate: Cow<'static, str>,
    /// Message used when verification could not be completed (`internal-error`).
    pub internal_error: Cow<'static, str>,
    /// Message used when a v3 response score is below the rule's minimum threshold.
    pub score_too_low: Cow<'static, str>,
    /// Message used when a v3 response action does not match the expected action.
    pub action_mismatch: Cow<'static, str>,
    /// Message used when the response hostname does not match the configured allowlist.
    pub hostname_mismatch: Cow<'static, str>,
}

impl Default for Messages {
    fn default() -> Self {
        Self {
            captcha: Cow::Borrowed("The reCAPTCHA verification failed. Please try again."),
            recaptchav3: Cow::Borrowed("The reCAPTCHA v3 verification failed. Please try again."),
            missing_response: Cow::Borrowed("Please complete the reCAPTCHA verification."),
            invalid_response: Cow::Borrowed("The reCAPTCHA token is invalid."),
            timeout_or_duplicate: Cow::Borrowed("The reCAPTCHA token has expired. Please try again."),
            internal_error: Cow::Borrowed("Unable to verify reCAPTCHA right now. Please try again."),
            score_too_low: Cow::Borrowed("The reCAPTCHA verification score was too low. Please try again."),
            action_mismatch: Cow::Borrowed("The reCAPTCHA verification action did not match."),
            hostname_mismatch: Cow::Borrowed("The reCAPTCHA verification hostname did not match."),
        }
    }
}
