# Validation

Validate reCAPTCHA v2 and v3 tokens using the implicit `Captcha` and `RecaptchaV3` rules, `RecaptchaClient::verify_request`, or direct verifier calls.

## Implicit validation rules

Both `Captcha` and `RecaptchaV3` implement `ValidationRule::implicit() -> true`. Unlike PHP's non-implicit `Validator::extend`, omitting `required` does not allow missing or blank tokens to slip past validation:

- Missing or whitespace-only token: rejected locally with `messages.missing_response` and zero HTTP calls.
- Non-string input (null, number, array, object) or invalid token syntax (control chars, whitespace, non-ASCII, or >2048 bytes): rejected locally with `messages.invalid_response` and zero HTTP calls.
- Valid token: sent to `{origin}/api/siteverify` via `RecaptchaClient`.

### reCAPTCHA v2 rule (`Captcha`)

Replaces PHP's `captcha` rule:

```rust
use laravel_rust_recaptcha::Captcha;

#[laravel::input]
#[validate(anyone)]
pub struct ContactForm {
    #[serde(rename = "g-recaptcha-response")]
    #[validate(
        Captcha::new()
            .expect_hostname("example.com")
            .send_remote_ip(true)
            .message("Please confirm you are not a robot.")
    )]
    pub captcha: String,
}
```

Methods on `Captcha`:

- `Captcha::new()`: validates using the configured v2 secret and `RECAPTCHA_HOSTNAMES`.
- `.expect_hostname(host)`: overrides `RECAPTCHA_HOSTNAMES` for this rule (repeatable, ASCII case-insensitive).
- `.send_remote_ip(bool)`: overrides `RECAPTCHA_SEND_REMOTE_IP` for this rule.
- `.with_messages(Messages)`: overrides the per-reason messages for this rule.
- `.message(text) -> Rule`: sets one custom failure message for any rejection on this rule.

### reCAPTCHA v3 rule (`RecaptchaV3`)

Replaces PHP's `recaptchav3:action,score` rule:

```rust
use laravel_rust_recaptcha::RecaptchaV3;

#[laravel::input]
#[validate(anyone)]
pub struct RegisterForm {
    #[serde(rename = "g-recaptcha-response")]
    #[validate(
        RecaptchaV3::new("register")
            .min_score(0.7)
            .expect_hostname("example.com")
            .message("Verification failed. Please try again.")
    )]
    pub captcha: String,
}
```

Methods on `RecaptchaV3`:

- `RecaptchaV3::new(action)`: requires exact string equality with the response's `action` field and a default minimum score of `0.5`.
- `.min_score(score)`: overrides the score threshold (`0.0..=1.0`). Non-finite or out-of-range thresholds fail closed with `messages.internal_error` before sending any request.
- `.expect_hostname(host)`, `.send_remote_ip(bool)`, `.with_messages(Messages)`, `.message(text)`: same behavior as `Captcha`.

## Direct verification

Resolve `RecaptchaClient` from the container when you want to inspect the v3 score yourself or verify a token outside form validation:

```rust
use laravel::http::Request;
use laravel_rust_recaptcha::{RecaptchaClient, V3RejectionKind};

pub async fn custom_handler(request: Request) -> laravel::Result<&'static str> {
    let client = laravel::resolve::<RecaptchaClient>().await?;
    let ip = request.ip();
    let remote_ip = if ip.is_unspecified() { None } else { Some(ip) };

    // Inspect v3 score directly (PHP: RecaptchaV3::verify($token, 'checkout'))
    match client.verify_v3("submitted-token", Some("checkout"), remote_ip).await {
        Ok(verified) if verified.score() >= 0.7 => Ok("allow"),
        Ok(verified) if verified.score() >= 0.3 => Ok("step-up-auth"),
        Ok(_) => Err(laravel::abort_with(403, "Score too low.")),
        Err(rejection) => match rejection.kind() {
            V3RejectionKind::ActionMismatch => Err(laravel::abort_with(422, "Action mismatch.")),
            _ => Err(laravel::abort_with(422, "reCAPTCHA verification failed.")),
        },
    }
}
```

To verify a v2 token straight from an HTTP request (PHP: `NoCaptcha::verifyRequest($request)`):

```rust
use laravel::http::Request;
use laravel_rust_recaptcha::RecaptchaClient;

pub async fn verify_from_request(request: Request) -> laravel::Result<&'static str> {
    let client = laravel::resolve::<RecaptchaClient>().await?;
    client
        .verify_request(&request)
        .await
        .map_err(|err| laravel::abort_with(422, err.to_string()))?;
    Ok("verified")
}
```

## Error codes and rejection kinds

- `V2Rejection::kind()` returns `V2RejectionKind::Rejected`, `HostnameMismatch`, or `InternalError`.
- `V3Rejection::kind()` returns `V3RejectionKind::Rejected`, `MissingScore`, `InvalidScore`, `InvalidThreshold`, `ActionMismatch`, `ScoreTooLow { score, min_score }`, `HostnameMismatch`, or `InternalError`.
- `ErrorCode` maps Google's documented codes (`MissingInputSecret`, `InvalidInputSecret`, `MissingInputResponse`, `InvalidInputResponse`, `BadRequest`, `TimeoutOrDuplicate`, `InternalError`, `Unknown(String)`). Unknown wire codes are redacted as `Unknown(..)` in `Debug`.

## Remote IP handling

When `send_remote_ip` is enabled (the default), both rules and `verify_request` read `request.ip()`, which applies Laravel's trusted-proxy settings. When the address is unspecified or no request is active, `remoteip` is omitted from the form body.
