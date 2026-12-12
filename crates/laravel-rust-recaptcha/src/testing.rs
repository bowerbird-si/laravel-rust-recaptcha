//! Testing fake for reCAPTCHA v2 (`NoCaptcha::shouldReceive(...)`) and v3
//! (`RecaptchaV3::shouldReceive('verify')`).
//!
//! Each test application owns its own [`RecaptchaClient`], so installing a fake never affects
//! another test. Installing a fake is only permitted when `APP_ENV=testing`.
//!
//! ```
//! use laravel::validation::Rules;
//! use laravel_rust_recaptcha::{Captcha, RecaptchaV3, testing};
//!
//! # async fn example() -> laravel::Result<()> {
//! let fake = testing::fake().await?;
//! fake.pass_v3(0.9)?;
//!
//! let rules = Rules::new().field("g-recaptcha-response", [Captcha::new()]);
//! let input = serde_json::from_value(serde_json::json!({
//!     "g-recaptcha-response": "test-token"
//! }))?;
//! assert!(rules.validate(&input).await.is_ok());
//! # Ok(())
//! # }
//! ```

use std::sync::atomic::{AtomicU64, Ordering};

use laravel_rust_recaptcha_core::{Error, ErrorCode, SiteverifyRequest, SiteverifyResponse};

use crate::RecaptchaClient;

static NEXT_FAKE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Default, PartialEq)]
enum V2Mode {
    #[default]
    Pass,
    Fail,
    Expired,
    Respond(SiteverifyResponse),
}

#[derive(Debug, Clone, PartialEq)]
enum V3Mode {
    Pass { score: f64, action: Option<String> },
    Fail,
    Respond(SiteverifyResponse),
}

impl Default for V3Mode {
    fn default() -> Self {
        Self::Pass {
            score: 0.9,
            action: None,
        }
    }
}

/// Shared fake state held inside [`RecaptchaClient`].
#[derive(Clone)]
pub(crate) struct FakeState {
    pub(crate) id: u64,
    v2_mode: V2Mode,
    v3_mode: V3Mode,
    pub(crate) v2_verified: Vec<String>,
    pub(crate) v3_verified: Vec<(String, Option<String>)>,
}

impl FakeState {
    pub(crate) fn new(id: u64) -> Self {
        Self {
            id,
            v2_mode: V2Mode::default(),
            v3_mode: V3Mode::default(),
            v2_verified: Vec::new(),
            v3_verified: Vec::new(),
        }
    }
}

impl std::fmt::Debug for FakeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeState")
            .field("id", &self.id)
            .field("v2_verified_count", &self.v2_verified.len())
            .field("v3_verified_count", &self.v3_verified.len())
            .finish_non_exhaustive()
    }
}

impl FakeState {
    pub(crate) fn answer_v2(&self, _request: &SiteverifyRequest) -> SiteverifyResponse {
        match &self.v2_mode {
            V2Mode::Pass => SiteverifyResponse::unclaimed_pass(),
            V2Mode::Fail => SiteverifyResponse::failure([ErrorCode::InvalidInputResponse]),
            V2Mode::Expired => SiteverifyResponse::failure([ErrorCode::TimeoutOrDuplicate]),
            V2Mode::Respond(response) => response.clone(),
        }
    }

    pub(crate) fn answer_v3(
        &self,
        _request: &SiteverifyRequest,
        expected_action: Option<&str>,
    ) -> SiteverifyResponse {
        match &self.v3_mode {
            V3Mode::Pass { score, action } => {
                let effective_action = action.clone().or_else(|| expected_action.map(str::to_owned));
                SiteverifyResponse::unclaimed_v3_pass(*score, effective_action)
                    .unwrap_or_else(|_| SiteverifyResponse::internal_error())
            }
            V3Mode::Fail => SiteverifyResponse::failure([ErrorCode::InvalidInputResponse]),
            V3Mode::Respond(response) => response.clone(),
        }
    }
}

/// Handle to the test fake installed on the active application's [`RecaptchaClient`].
///
/// Mutating a handle after [`restore`] (or after a newer [`fake`] call replaces it) is a no-op
/// and never re-enables a cleared fake.
#[derive(Debug, Clone)]
pub struct RecaptchaFake {
    client: RecaptchaClient,
    id: u64,
}

impl RecaptchaFake {
    /// Configures v2 verification to pass every valid token.
    pub fn pass_v2(&self) -> &Self {
        self.client.retarget_fake(self.id, |state| {
            state.v2_mode = V2Mode::Pass;
        });
        self
    }

    /// Configures v2 verification to fail with `invalid-input-response`.
    pub fn fail_v2(&self) -> &Self {
        self.client.retarget_fake(self.id, |state| {
            state.v2_mode = V2Mode::Fail;
        });
        self
    }

    /// Configures v2 verification to fail with `timeout-or-duplicate`.
    pub fn expired_v2(&self) -> &Self {
        self.client.retarget_fake(self.id, |state| {
            state.v2_mode = V2Mode::Expired;
        });
        self
    }

    /// Configures v2 verification to fail with custom error codes.
    pub fn fail_v2_with<I, C>(&self, error_codes: I) -> &Self
    where
        I: IntoIterator<Item = C>,
        C: Into<ErrorCode>,
    {
        let response = SiteverifyResponse::failure(error_codes);
        self.client.retarget_fake(self.id, |state| {
            state.v2_mode = V2Mode::Respond(response);
        });
        self
    }

    /// Configures v2 verification to return an exact [`SiteverifyResponse`] (claims are checked).
    pub fn respond_v2(&self, response: SiteverifyResponse) -> &Self {
        self.client.retarget_fake(self.id, |state| {
            state.v2_mode = V2Mode::Respond(response);
        });
        self
    }

    /// Configures v3 verification to return `score` for any expected action.
    ///
    /// Threshold checks (`score >= min_score`) still run against `score`, so `pass_v3(0.3)` fails
    /// a rule requiring `0.5`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidScore`] if `score` is non-finite or outside `0.0..=1.0`.
    pub fn pass_v3(&self, score: f64) -> Result<&Self, Error> {
        // Validate score through the core constructor.
        let _ = SiteverifyResponse::unclaimed_v3_pass(score, None)?;
        self.client.retarget_fake(self.id, |state| {
            state.v3_mode = V3Mode::Pass { score, action: None };
        });
        Ok(self)
    }

    /// Configures v3 verification to return `score` with a fixed `action` (so action mismatches
    /// can be tested).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidScore`] if `score` is non-finite or outside `0.0..=1.0`.
    pub fn pass_v3_for(&self, action: impl Into<String>, score: f64) -> Result<&Self, Error> {
        let action = action.into();
        let _ = SiteverifyResponse::unclaimed_v3_pass(score, Some(action.clone()))?;
        self.client.retarget_fake(self.id, |state| {
            state.v3_mode = V3Mode::Pass {
                score,
                action: Some(action),
            };
        });
        Ok(self)
    }

    /// Configures v3 verification to fail with `invalid-input-response`.
    pub fn fail_v3(&self) -> &Self {
        self.client.retarget_fake(self.id, |state| {
            state.v3_mode = V3Mode::Fail;
        });
        self
    }

    /// Configures v3 verification to fail with custom error codes.
    pub fn fail_v3_with<I, C>(&self, error_codes: I) -> &Self
    where
        I: IntoIterator<Item = C>,
        C: Into<ErrorCode>,
    {
        let response = SiteverifyResponse::failure(error_codes);
        self.client.retarget_fake(self.id, |state| {
            state.v3_mode = V3Mode::Respond(response);
        });
        self
    }

    /// Configures v3 verification to return an exact [`SiteverifyResponse`] (claims are checked).
    pub fn respond_v3(&self, response: SiteverifyResponse) -> &Self {
        self.client.retarget_fake(self.id, |state| {
            state.v3_mode = V3Mode::Respond(response);
        });
        self
    }

    /// Configures both v2 and v3 verification to fail with `invalid-input-response`.
    pub fn fail(&self) -> &Self {
        self.fail_v2().fail_v3()
    }

    /// Returns all v2 tokens passed to this fake installation, in order (empty once restored or
    /// replaced by a newer fake).
    #[must_use]
    pub fn v2_verified(&self) -> Vec<String> {
        self.client.v2_verified(self.id)
    }

    /// Returns all `(token, expected_action)` pairs passed to this fake installation, in order
    /// (empty once restored or replaced by a newer fake).
    #[must_use]
    pub fn v3_verified(&self) -> Vec<(String, Option<String>)> {
        self.client.v3_verified(self.id)
    }

    /// Panics unless the fake verified exactly `count` v2 tokens.
    #[track_caller]
    pub fn assert_v2_verified_times(&self, count: usize) -> &Self {
        let actual = self.v2_verified().len();
        assert_eq!(actual, count, "expected {count} v2 verification(s), got {actual}");
        self
    }

    /// Panics unless the fake verified exactly `count` v3 tokens.
    #[track_caller]
    pub fn assert_v3_verified_times(&self, count: usize) -> &Self {
        let actual = self.v3_verified().len();
        assert_eq!(actual, count, "expected {count} v3 verification(s), got {actual}");
        self
    }

    /// Panics unless neither v2 nor v3 received any verification request.
    #[track_caller]
    pub fn assert_nothing_verified(&self) -> &Self {
        self.assert_v2_verified_times(0).assert_v3_verified_times(0)
    }
}

/// Installs a passing fake on the active application's [`RecaptchaClient`].
///
/// Only permitted when `APP_ENV=testing`. Outside `testing`, returns an error so a forgotten test
/// helper cannot disable verification in staging or production.
///
/// # Errors
///
/// Returns an error if `RecaptchaClient` cannot be resolved or `APP_ENV` is not `testing`.
pub async fn fake() -> laravel::Result<RecaptchaFake> {
    let client = (*laravel::resolve::<RecaptchaClient>().await?).clone();
    if !matches!(
        laravel::config().app.env,
        laravel::config::app::Environment::Testing
    ) {
        return Err(laravel::abort_with(
            500,
            "the reCAPTCHA fake can only be installed in the testing environment (APP_ENV=testing)",
        ));
    }
    let id = NEXT_FAKE_ID.fetch_add(1, Ordering::Relaxed);
    client.install_fake(FakeState::new(id));
    Ok(RecaptchaFake { client, id })
}

/// Removes any installed fake so verification requests use the configured HTTP endpoint again.
///
/// # Errors
///
/// Returns an error if `RecaptchaClient` cannot be resolved.
pub async fn restore() -> laravel::Result<()> {
    let client = (*laravel::resolve::<RecaptchaClient>().await?).clone();
    client.clear_fake();
    Ok(())
}
