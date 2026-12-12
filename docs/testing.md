# Testing

Fake reCAPTCHA v2 and v3 verification in automated tests with `testing::fake()` without making HTTP requests or storing real keys.

## Installing a fake

Call `testing::fake().await?` inside a test application running with `APP_ENV=testing`:

```rust
use laravel::validation::Rules;
use laravel_rust_recaptcha::{Captcha, RecaptchaV3, testing};

async fn test_forms() -> laravel::Result<()> {
    let fake = testing::fake().await?;

    // By default, v2 passes and v3 passes with score 0.9 for any expected action.
    let v2 = Rules::new().field("g-recaptcha-response", [Captcha::new()]);
    let v3 = Rules::new().field("g-recaptcha-response", [RecaptchaV3::new("register").min_score(0.5)]);
    let input = serde_json::from_value(serde_json::json!({
        "g-recaptcha-response": "synthetic-token"
    }))?;

    assert!(v2.validate(&input).await.is_ok());
    assert!(v3.validate(&input).await.is_ok());
    fake.assert_v2_verified_times(1).assert_v3_verified_times(1);
    Ok(())
}
```

Each `Application` instance holds its own `RecaptchaClient`, so installing a fake in one test never leaks into parallel tests.

## Controlling v2 responses

- `fake.pass_v2()`: passes every syntactically valid token.
- `fake.fail_v2()`: rejects with `ErrorCode::InvalidInputResponse`.
- `fake.expired_v2()`: rejects with `ErrorCode::TimeoutOrDuplicate`.
- `fake.fail_v2_with([ErrorCode::BadRequest])`: rejects with custom error codes.
- `fake.respond_v2(SiteverifyResponse)`: returns an exact response and enforces hostname expectations.

## Controlling v3 responses

- `fake.pass_v3(0.8)?`: returns score `0.8` for any expected action; threshold checks (`score >= min_score`) still run, so `pass_v3(0.3)?` fails a `0.5` rule.
- `fake.pass_v3_for("login", 0.9)?`: returns score `0.9` with a fixed action so you can test `ActionMismatch` failures.
- `fake.fail_v3()` / `fake.fail_v3_with(...)`: rejects v3 verification.
- `fake.respond_v3(SiteverifyResponse)`: returns an exact wire-parsed response and enforces both action and hostname expectations.
- `fake.fail()`: fails both v2 and v3 verification.

## Assertions and restore

- `fake.v2_verified()` returns all v2 tokens sent to the fake in order.
- `fake.v3_verified()` returns all `(token, expected_action)` pairs sent to the v3 fake in order.
- `fake.assert_v2_verified_times(n)`, `fake.assert_v3_verified_times(n)`, and `fake.assert_nothing_verified()` assert call counts.
- `testing::restore().await?` removes the fake so subsequent calls hit the configured HTTP endpoint again. Mutating a retained `RecaptchaFake` handle after `restore()` is a no-op and never re-enables a cleared fake.
- Failed `assert_v2_verified_times` and `assert_v3_verified_times` panics report counts only and never print recorded tokens or actions.


Token syntax validation runs before consulting the fake: missing, blank, non-string, or >2048-byte tokens fail locally and never increment verification counts.

## Environment guard

`testing::fake()` refuses to install whenever `APP_ENV` is anything other than `testing` (including `local`, `staging`, or `production`), returning a `500` error. That prevents an accidental call from disabling verification outside tests.
