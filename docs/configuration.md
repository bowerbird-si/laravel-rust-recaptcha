# Configuration

Configure `laravel-rust-recaptcha` through `NOCAPTCHA_*`, `RECAPTCHAV3_*`, and shared `RECAPTCHA_*` environment variables or by mutating `RecaptchaConfig`.

## Widget and message languages

The v2 and v3 scripts use Laravel’s current language when [Google supports it](https://developers.google.com/recaptcha/docs/language).
For example, `fr_CA` becomes `fr-CA`. A regional tag can also use its supported base language.
An unsupported language leaves the choice to Google. A template argument takes priority,
followed by `RECAPTCHAV3_LOCALE` for v3. To translate a validation error, use the English
message as the key in Laravel’s language JSON file. Custom messages still win.

## Environment variables

| Variable | Config field | PHP equivalent | Default | Purpose |
| --- | --- | --- | --- | --- |
| `NOCAPTCHA_SITEKEY` | `v2_sitekey` | `captcha.sitekey` | unset (`None`) | Public v2 site key |
| `NOCAPTCHA_SECRET` | `v2_secret` | `captcha.secret` | `Missing` | Secret v2 key for `siteverify` |
| `RECAPTCHAV3_SITEKEY` | `v3_sitekey` | `recaptchav3.sitekey` | unset (`None`) | Public v3 site key |
| `RECAPTCHAV3_SECRET` | `v3_secret` | `recaptchav3.secret` | `Missing` | Secret v3 key for `siteverify` |
| `RECAPTCHAV3_ORIGIN` | `origin` | `recaptchav3.origin` | `https://www.google.com/recaptcha` | Shared base origin (also accepts `https://www.recaptcha.net/recaptcha`) |
| `RECAPTCHAV3_LOCALE` | `v3_locale` | `recaptchav3.locale` | `""` | Default `hl` query parameter for `recaptchav3_js()` |
| `RECAPTCHA_HOSTNAMES` | `hostnames` | — | empty (any hostname) | Comma-separated allowed `hostname` claims (ASCII case-insensitive) |
| `RECAPTCHA_SEND_REMOTE_IP` | `send_remote_ip` | always sent in PHP | `true` | Forward `request.ip()` as `remoteip` when available |
| `RECAPTCHA_CONNECT_TIMEOUT` | `connect_timeout` | — | `5` seconds | TCP and TLS connect timeout |
| `RECAPTCHA_TIMEOUT` | `timeout` | `captcha.options.timeout` (`30`) | `30` seconds | Per-request timeout |
| `RECAPTCHA_TOTAL_TIMEOUT` | `total_timeout` | — | `30` seconds | Overall deadline for a verification call |

## Overriding in code

Adjust `RecaptchaConfig` during application configuration:

```rust
use std::time::Duration;
use laravel::Application;
use laravel_rust_recaptcha::{Messages, RecaptchaConfig, RecaptchaServiceProvider};

let _builder = Application::configure()
    .with_providers(|providers| {
        providers.add(RecaptchaServiceProvider::new());
    })
    .with_config(|config, _env| {
        let recaptcha = config.section_mut::<RecaptchaConfig>();
        recaptcha.origin = "https://www.recaptcha.net/recaptcha".to_owned();
        recaptcha.connect_timeout = Duration::from_secs(3).into();
        recaptcha.timeout = Duration::from_secs(10).into();
        recaptcha.total_timeout = Duration::from_secs(10).into();
        recaptcha.send_remote_ip = false;

        let mut messages = Messages::default();
        messages.captcha = "Captcha check failed.".into();
        recaptcha.messages = Some(messages);
    });
```

## Checks at boot

`RecaptchaServiceProvider::boot` validates `RecaptchaConfig` before serving traffic and fails startup with `ConfigError` when any invariant breaks. Error messages name the offending variable and never include any key value.

Always checked:

- `origin` must be `https://` with a host, or `http://` targeting a numeric loopback address (`127.0.0.0/8` or `[::1]`) for local test servers, with no credentials, query string, or fragment. Hostnames like `http://localhost` are rejected.
- `v3_locale`, when non-empty, must be printable ASCII without whitespace and at most 64 bytes.
- Timeouts must satisfy `0 < connect_timeout <= timeout <= total_timeout` and fit within the system clock range.
- Any configured secret key (`NOCAPTCHA_SECRET` or `RECAPTCHAV3_SECRET`) must be 1 to 256 bytes of printable ASCII (`SecretKeySetting::Invalid` stops startup).
- No secret key may match any configured site key (checked in constant time) so secrets are never accidentally rendered into HTML.
- `RECAPTCHA_HOSTNAMES` cannot consist solely of commas and whitespace; unset it to accept any hostname.

Additionally checked when `APP_ENV=production`:

- Google's publicly documented v2 always-pass test keys (`test_keys::V2_SITE_KEY` and `test_keys::V2_SECRET_KEY`) are rejected.
- Neither v2 nor v3 may be half-configured (site key set without secret, or secret set without site key).
- At least one of v2 or v3 must have both its site key and secret key configured.

## Secret handling

`v2_secret` and `v3_secret` use `SecretKeySetting`, which reads the environment variable as plain text first so framework parse errors never echo a mistyped secret. `SecretKey` renders as `SecretKey(<redacted>)` in `Debug`, implements neither `Display` nor `Serialize`, and zeroes its memory on drop.
