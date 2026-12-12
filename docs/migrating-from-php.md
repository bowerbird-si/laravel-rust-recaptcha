# Migrating from PHP

Map every API, configuration key, template helper, and deliberate difference when moving from `anhskohbo/no-captcha` 3.8.0 or `josiasmontag/laravel-recaptchav3` 1.0.5 to Rust.

## `anhskohbo/no-captcha` mapping

| PHP (`anhskohbo/no-captcha` 3.8.0) | Rust (`laravel-rust-recaptcha`) |
| --- | --- |
| `NoCaptcha::CLIENT_API` | `laravel_rust_recaptcha::CLIENT_API` |
| `NoCaptcha::VERIFY_URL` | `laravel_rust_recaptcha::VERIFY_URL` |
| `config('captcha.secret')` / `NOCAPTCHA_SECRET` | `RecaptchaConfig::v2_secret` (`NOCAPTCHA_SECRET`) |
| `config('captcha.sitekey')` / `NOCAPTCHA_SITEKEY` | `RecaptchaConfig::v2_sitekey` (`NOCAPTCHA_SITEKEY`) |
| `config('captcha.options.timeout')` (`30`) | `RecaptchaConfig::timeout` (`RECAPTCHA_TIMEOUT`, default `30`s) |
| `NoCaptcha::getJsLink($lang, $cb, $onload)` | `html::v2::js_link(&origin, lang, onload)` |
| `{!! NoCaptcha::renderJs($lang, $cb, $onload) !!}` | `{{ recaptcha_js(lang=..., callback=..., onload=...) }}` |
| `{!! NoCaptcha::display($attrs) !!}` / `displayWidget($attrs)` | `{{ recaptcha_widget(data_theme="dark") }}` or `html::v2::Widget` |
| `{!! NoCaptcha::displaySubmit($formId, $text, $attrs) !!}` | `{{ recaptcha_submit("form-id", "Send") }}` or `html::v2::SubmitButton` |
| `NoCaptcha::verifyResponse($token, $ip)` | `client.verify_v2(token, remote_ip)` |
| `NoCaptcha::verifyRequest($request)` | `client.verify_request(&request)` |
| `'g-recaptcha-response' => 'required\|captcha'` | `#[validate(Captcha::new())]` |
| `Form::macro('captcha', ...)` | MiniJinja helpers (`recaptcha_widget`, `recaptcha_submit`) |
| `NoCaptcha::shouldReceive('verifyResponse')` | `testing::fake().await?` |

## `josiasmontag/laravel-recaptchav3` mapping

| PHP (`josiasmontag/laravel-recaptchav3` 1.0.5) | Rust (`laravel-rust-recaptcha`) |
| --- | --- |
| `config('recaptchav3.origin')` / `RECAPTCHAV3_ORIGIN` | `RecaptchaConfig::origin` (`RECAPTCHAV3_ORIGIN`) |
| `config('recaptchav3.sitekey')` / `RECAPTCHAV3_SITEKEY` | `RecaptchaConfig::v3_sitekey` (`RECAPTCHAV3_SITEKEY`) |
| `config('recaptchav3.secret')` / `RECAPTCHAV3_SECRET` | `RecaptchaConfig::v3_secret` (`RECAPTCHAV3_SECRET`) |
| `config('recaptchav3.locale')` / `RECAPTCHAV3_LOCALE` | `RecaptchaConfig::v3_locale` (`RECAPTCHAV3_LOCALE`) |
| `RecaptchaV3::sitekey()` | `client.v3_sitekey()` / `{{ recaptchav3_sitekey() }}` |
| `{!! RecaptchaV3::initJs() !!}` | `{{ recaptchav3_js() }}` or `html::v3::Scripts` |
| `{!! RecaptchaV3::field('register', 'name') !!}` | `{{ recaptchav3_field("register", "name") }}` or `html::v3::Field` |
| `RecaptchaV3::verify($token, $action)` | `client.verify_v3(token, Some(action), remote_ip)` |
| `'g-recaptcha-response' => 'required\|recaptchav3:register,0.5'` | `#[validate(RecaptchaV3::new("register").min_score(0.5))]` |
| `RecaptchaV3::shouldReceive('verify')` | `testing::fake().await?.pass_v3(0.9)?` |

## Before and after

PHP (`no-captcha` + `laravel-recaptchav3`):

```php
$request->validate([
    'g-recaptcha-response' => 'required|recaptchav3:register,0.5',
]);
```

Rust (`laravel-rust-recaptcha`):

```rust
use laravel_rust_recaptcha::RecaptchaV3;

#[laravel::input]
#[validate(anyone)]
pub struct RegisterForm {
    #[serde(rename = "g-recaptcha-response")]
    #[validate(RecaptchaV3::new("register").min_score(0.5))]
    pub captcha: String,
}
```

## Deliberate differences and migration traps

Every `diverged` row in `parity.toml` is a deliberate security or framework improvement:

1. **No cross-request verified token cache (`nocaptcha.verify.cache`):** PHP caches verified tokens in memory on the singleton (`$this->verifiedResponses`), allowing replay across requests in long-lived workers. In Rust, each call verifies freshly; validate once per request instead of verifying the same token twice in one handler.
2. **Implicit rules (`nocaptcha.rule.captcha.implicit`, `v3.rule.recaptchav3.implicit`):** PHP skips `captcha` and `recaptchav3` when the field is empty unless `required` is also listed. Both Rust rules fail closed on missing, blank, or non-string input.
3. **Escaped HTML, strict identifiers, and collision-free callbacks (`nocaptcha.js.render`, `nocaptcha.html.display-submit`, `nocaptcha.html.escaping`, `v3.html.init-js`, `v3.html.field`):** `&` in `<script src="...">` is escaped to `&amp;`, `on*` and `data-sitekey` attributes are rejected, form IDs (`[A-Za-z0-9_-]+`), callbacks (`[A-Za-z_][A-Za-z0-9_]*`), field names, and v3 actions (`[A-Za-z0-9_/]+`) are validated, and v2 submit callbacks encode `_` as `__` and `-` as `_d` so `sign-up` and `signup` never collide.
4. **Strict v3 action and score validation (`v3.verify.action`, `v3.verify.score`):** Actions compare with exact string equality (never loose PHP `!=` and never skipping `"0"`). Wire scores must be exact JSON numbers in `[0, 1]` (never `null`, negative underflows like `-1e-400`, or strings), and score `0.0` satisfies a `0.0` threshold.
5. **Fail-closed network and JSON handling (`nocaptcha.verify.fail-closed`, `v3.verify.fail-closed`):** Redirects are never followed, bodies over 64 KiB and duplicate JSON keys fail closed with `ErrorCode::InternalError`, and network errors return a structured rejection instead of throwing exceptions.
6. **Token syntax bounds and body-only `verify_request` (`nocaptcha.verify.empty`, `nocaptcha.verify.request-helper`, `v3.verify.request`):** Both v2 and v3 reject empty, blank, control-character, non-ASCII, and >2048-byte tokens locally (`"0"` is accepted as a token string). `RecaptchaClient::verify_request()` reads `g-recaptcha-response` only from the request body and rejects query-only tokens.
7. **Startup, shared origin, locale, and template validation (`nocaptcha.config.*`, `v3.config.*`):** Missing site keys return template errors instead of rendering empty attributes, missing secrets fail locally with `MissingInputSecret`, `RECAPTCHAV3_ORIGIN` applies to both v2 and v3 and requires `https://` or numeric loopback `http://`, `RECAPTCHAV3_LOCALE` does not fall back to an app locale (Laravel for Rust 0.3 has none), and production boot refuses missing, reused, or Google test keys.
8. **Default validation messages (`nocaptcha.rule.captcha`, `v3.rule.recaptchav3`):** Instead of PHP's unlocalized `validation.captcha` and `validation.recaptchav3` keys, both rules return English messages keyed to the rejection reason and support `.message(...)` and `Messages` overrides.
9. **No `Form::macro` (`nocaptcha.provider.form-macro`):** Replace `Form::captcha()` with `{{ recaptcha_widget() }}` or `{{ recaptcha_submit(...) }}`.

