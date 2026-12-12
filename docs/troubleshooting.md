# Troubleshooting

Diagnose common startup errors, template rendering errors, unexpected validation rejections, and testing failures in `laravel-rust-recaptcha`.

## Application fails to start in production

**Symptom:** `Application::boot()` fails with a `ConfigError` mentioning `NOCAPTCHA_SITEKEY`, `NOCAPTCHA_SECRET`, `RECAPTCHAV3_SITEKEY`, or `RECAPTCHAV3_SECRET`.

**Cause:** In `APP_ENV=production`, `RecaptchaConfig::validate(true)` requires at least one complete key pair (v2 or v3), rejects half-configured pairs, refuses a secret equal to any site key, and rejects Google's public v2 always-pass test keys.

**Fix:** Set real production keys for every version your application uses, and remove unused half-configured variables from `.env`.

## `RECAPTCHAV3_ORIGIN` rejected at boot

**Symptom:** Startup fails with `` `RECAPTCHAV3_ORIGIN` must be an https URL or http on a numeric loopback address ``.

**Cause:** `Origin::new` refuses `http://` to non-loopback hosts, DNS names like `http://localhost`, userinfo, query strings, and fragments so secrets are never sent in cleartext.

**Fix:** Use `https://www.google.com/recaptcha` or `https://www.recaptcha.net/recaptcha` in deployed environments, or `http://127.0.0.1:<port>/recaptcha` / `http://[::1]:<port>/recaptcha` in local tests.

## Template error: `recaptcha_widget` or `recaptchav3_field` requires a site key

**Symptom:** Rendering a view fails with `recaptcha_widget requires a site key: set NOCAPTCHA_SITEKEY` (or `RECAPTCHAV3_SITEKEY`).

**Cause:** Unlike PHP, which renders an empty `data-sitekey=""` or `render=` attribute, the helpers refuse to render a widget that cannot work.

**Fix:** Set `NOCAPTCHA_SITEKEY` (for v2) or `RECAPTCHAV3_SITEKEY` (for v3) in the environment.

## Template error: disallowed or invalid attribute or identifier

**Symptom:** Rendering fails with `HTML attribute is not permitted`, `reserved HTML attribute cannot be overridden`, `form identifier must match ^[A-Za-z0-9_-]+$`, or `reCAPTCHA v3 action must match ^[A-Za-z0-9_/-]+$`.

**Cause:** The HTML builders enforce strict allowlists and block `on*` event handlers, `data-sitekey` overrides, and characters that could break out of HTML or inline JavaScript.

**Fix:** Use allowlisted `data-*`/`aria-*` attributes, pass valid ASCII identifiers for `form_id`, `action`, and callbacks, and supply custom JS handlers via `data_callback="myHandler"`.

## Every submission fails with `MissingInputSecret`

**Symptom:** `verify_v2` or `verify_v3` returns `ErrorCode::MissingInputSecret` without contacting Google.

**Cause:** The matching secret (`NOCAPTCHA_SECRET` for v2, `RECAPTCHAV3_SECRET` for v3) is unset in a non-production environment.

**Fix:** Set the secret key, or install `testing::fake().await?` in tests running with `APP_ENV=testing`.

## Every submission fails with `InternalError`

**Symptom:** Verification rejects with `V2RejectionKind::InternalError` or `V3RejectionKind::InternalError` and the message `"Unable to verify reCAPTCHA right now. Please try again."`.

**Cause:** No valid HTTP 200 verdict arrived within the configured `timeout` / `total_timeout`. Common triggers include outbound firewall blocks, an HTTP proxy returning a redirect (`3xx`), a response over 64 KiB, malformed JSON, or a `RecaptchaV3` rule given a `min_score` outside `0.0..=1.0` or `NaN`.

**Fix:** Check `tracing` logs at `warn`/`debug` level (which log the fixed failure category without leaking secrets or bodies), verify outbound HTTPS access to `origin`, and confirm `min_score` is in `0.0..=1.0`.

## `testing::fake()` returns a 500 error

**Symptom:** Calling `testing::fake().await` fails with `"the reCAPTCHA fake can only be installed in the testing environment (APP_ENV=testing)"`.

**Cause:** `APP_ENV` is set to `local`, `staging`, or `production`.

**Fix:** Set `APP_ENV=testing` in your test environment configuration.

## Custom token field name flashed back into old input

**Symptom:** Using a field name other than `g-recaptcha-response` echoes the submitted token into session `old()` after a failed form submission.

**Cause:** `RecaptchaServiceProvider` registers `g-recaptcha-response` with `app.errors().dont_flash(...)`, not custom field names.

**Fix:** Register any custom field name passed to `recaptchav3_field("action", "custom_field")` with `app.errors().dont_flash(["custom_field".to_owned()])` in your own service provider.
