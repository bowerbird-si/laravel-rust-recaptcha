# laravel-rust-recaptcha

Rust port of [`anhskohbo/no-captcha`](https://github.com/anhskohbo/no-captcha) (v2) and [`josiasmontag/laravel-recaptchav3`](https://github.com/josiasmontag/laravel-recaptchav3) (v3) for Laravel for Rust.

This package renders Google reCAPTCHA v2 checkbox widgets, v2 invisible submit buttons, and v3 hidden token fields in MiniJinja templates, verifies submitted tokens through one shared `siteverify` HTTP client, and validates forms with implicit `Captcha` and `RecaptchaV3` rules. A framework-free core crate (`laravel-rust-recaptcha-core`) holds the verifiers, strict response parser, transport trait, and HTML builders; `laravel-rust-recaptcha` adds the Laravel for Rust 0.3 adapter and re-exports the core.

| If you want to... | Read |
| --- | --- |
| Install the crate and protect your first v2 or v3 form | [Getting started](getting-started.md) |
| Configure keys, custom origins, locales, hostnames, and timeouts | [Configuration](configuration.md) |
| Use the `Captcha` and `RecaptchaV3` rules or verify tokens directly | [Validation](validation.md) |
| Render v2 scripts, widgets, submit buttons, and v3 fields | [Templates and HTML](templates.md) |
| Fake v2 and v3 verification in application tests | [Testing](testing.md) |
| Copy complete end-to-end recipes for forms, APIs, and custom transports | [Cookbook](cookbook.md) |
| Map PHP calls and config keys from `no-captcha` and `laravel-recaptchav3` | [Migrating from PHP](migrating-from-php.md) |
| Diagnose boot errors, template errors, and rejected tokens | [Troubleshooting](troubleshooting.md) |
| Review trust boundaries, escaping guarantees, and fail-closed controls | [Security](security.md) |

See the [README](https://github.com/bowerbird-si/laravel-rust-recaptcha#differences-from-php) for the summary of every deliberate difference from PHP.

Community package, not affiliated with Laravel.
