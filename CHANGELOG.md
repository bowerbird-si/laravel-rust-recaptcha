# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.5.0] - 2026-12-30

### Changed

- **Breaking:** Laravel scripts and validation errors follow the request language by default.

### Migration from 0.4

Before, scripts left the language to Google by default. After upgrading, pass an empty `lang` (v2) or
`locale` (v3) to keep browser selection. Custom messages still take priority.

The v2 and v3 scripts use Laravel’s current language when [Google supports it](https://developers.google.com/recaptcha/docs/language).
For example, `fr_CA` becomes `fr-CA`. A regional tag can also use its supported base language.
An unsupported language leaves the choice to Google. A template argument takes priority,
followed by `RECAPTCHAV3_LOCALE` for v3. To translate a validation error, use the English
message as the key in Laravel’s language JSON file. Custom messages still win.

## [0.4.0] - 2026-12-27

Requires `laravel-rust` 0.7 (was 0.5).

### Changed

- **Breaking:** requires `laravel-rust` 0.7 (was 0.5).

### Migration from 0.3
Update your dependencies in `Cargo.toml`.
Before:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-recaptcha = "0.3"
```

After:

```toml
[dependencies]
laravel-rust = "0.7"
laravel-rust-recaptcha = "0.4"
```

If you use only `laravel-rust-recaptcha-core`, update it to `"0.4"`. The core crate remains independent of Laravel.

## [0.3.0] - 2026-12-23

Requires `laravel-rust` 0.5 (was 0.4).

### Changed

- **Breaking:** requires `laravel-rust` 0.5 (was 0.4).

### Added

- A Discord community badge, a "Questions and help" contact in the issue chooser and `SUPPORT.md`.

### Fixed

- The README's status line no longer calls this the first release.
- The install commands and requirement lines in the README and the guides name the current versions.

### Migration from 0.2

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-recaptcha = "0.2"
```

After:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-recaptcha = "0.3"
```

If you use only `laravel-rust-recaptcha-core`, update it to `"0.3"`. The core crate remains independent of Laravel.

## [0.2.0] - 2026-12-17

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).

### Migration from 0.1

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-recaptcha = "0.1"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-recaptcha = "0.2"
```

If you use only `laravel-rust-recaptcha-core`, update it to `"0.2"`. The core crate remains independent of Laravel.

## [0.1.1] - 2026-12-12

### Changed

- Refresh the published package documentation to describe the verification and rendering behavior directly.

## [0.1.0] - 2026-12-12

Requires `laravel-rust` 0.3.

### Added

- `laravel-rust-recaptcha-core`: framework-free `SiteKey`, redacted zeroizing `SecretKey`, validated `Origin`, `SiteverifyRequest`, strict fail-closed `SiteverifyResponse::parse` (exact decimal v3 score bounds, duplicate-key rejection, 64 KiB cap), `Transport` trait, shared `SiteverifyClient`, `V2Verifier`, `V3Verifier`, `Messages`, and escaped HTML builders (`html::v2`, `html::v3`) with collision-free submit callbacks and unique v3 field IDs.
- `laravel-rust-recaptcha`: Laravel for Rust 0.3 adapter with `RecaptchaConfig` (`NOCAPTCHA_*`, `RECAPTCHAV3_*`, and shared `RECAPTCHA_*` settings), isolated `ReqwestTransport` bound to `origin.verify_url()`, shared `RecaptchaClient` (including body-only `verify_request`), `RecaptchaServiceProvider` (with `dont_flash` for `g-recaptcha-response` and production boot guards), implicit `Captcha` and `RecaptchaV3` validation rules, MiniJinja template helpers with automatic CSP nonce inheritance, and `testing::fake()` scoped to `APP_ENV=testing`.
- PHP parity oracle (`conformance/`) pinning `anhskohbo/no-captcha` 3.8.0 and `josiasmontag/laravel-recaptchav3` 1.0.5 with 105 deterministic fixtures covering all 40 abilities (`nocaptcha.*` and `v3.*`, parity level `full`).
- Threat model (`design/threat-model.md`), five libFuzzer targets with seed corpora (`fuzz/`), and user documentation (`docs/` and `docs/home.toml`).
