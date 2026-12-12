# Getting started

Install `laravel-rust-recaptcha`, configure your Google reCAPTCHA v2 or v3 keys, render the template helpers, and add the validation rule to a form.

## Prerequisites

- Rust 1.99 or newer (edition 2024)
- A [Laravel for Rust](https://github.com/laravel/rust-framework) 0.3 application
- Google reCAPTCHA v2 or v3 site and secret keys (configure whichever version your app uses, or both)

## Install

Add the crate next to `laravel-rust`:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-recaptcha = { git = "https://github.com/bowerbird-si/laravel-rust-recaptcha" }
```

`laravel-rust-recaptcha` re-exports every public type from `laravel-rust-recaptcha-core`, so applications depend on one crate.

## Set your keys

For reCAPTCHA v2 (`anhskohbo/no-captcha`), set:

```shellscript
NOCAPTCHA_SITEKEY=your-v2-site-key
NOCAPTCHA_SECRET=your-v2-secret-key
```

For reCAPTCHA v3 (`josiasmontag/laravel-recaptchav3`), set:

```shellscript
RECAPTCHAV3_SITEKEY=your-v3-site-key
RECAPTCHAV3_SECRET=your-v3-secret-key
```

You can configure only v2, only v3, or both together. In production (`APP_ENV=production`), startup validation checks that every configured version has both keys set and refuses Google's public always-pass v2 test keys. See [Configuration](configuration.md) for all environment variables.

## Register the service provider

Register `RecaptchaServiceProvider` when configuring your application:

```rust
use laravel::Application;
use laravel_rust_recaptcha::RecaptchaServiceProvider;

let _builder = Application::configure().with_providers(|providers| {
    providers.add(RecaptchaServiceProvider::new());
});
```

The provider registers `RecaptchaConfig`, binds one shared `RecaptchaClient` singleton for both v2 and v3, registers `g-recaptcha-response` with `dont_flash` so failed forms never echo tokens back into old input, and registers the MiniJinja template helpers.

## Protect a v2 form

Render the script tag in your page head and the widget inside the form:

```html
<head>
    {{ recaptcha_js(lang="en") }}
</head>
<body>
    <form method="post" action="/contact">
        {{ csrf_field() }}
        <textarea name="message"></textarea>
        {{ recaptcha_widget(data_theme="light") }}
        <button type="submit">Send</button>
    </form>
</body>
```

Validate the submitted `g-recaptcha-response` field with `Captcha`:

```rust
use laravel::prelude::*;
use laravel_rust_recaptcha::Captcha;

#[laravel::input]
#[validate(anyone)]
pub struct ContactForm {
    #[serde(rename = "g-recaptcha-response")]
    #[validate(Captcha::new())]
    pub captcha: String,
    #[validate(required, max_length(2000))]
    pub message: String,
}

pub async fn contact(Valid(form): Valid<ContactForm>) -> &'static str {
    let _message = form.message;
    "Message received."
}
```

## Protect a v3 form

Render the v3 script tag and hidden action field in your template:

```html
<head>
    {{ recaptchav3_js() }}
</head>
<body>
    <form method="post" action="/register">
        {{ csrf_field() }}
        <input type="email" name="email">
        {{ recaptchav3_field("register") }}
        <button type="submit">Register</button>
    </form>
</body>
```

Validate the action and minimum score (default `0.5`) with `RecaptchaV3`:

```rust
use laravel::prelude::*;
use laravel_rust_recaptcha::RecaptchaV3;

#[laravel::input]
#[validate(anyone)]
pub struct RegisterForm {
    #[serde(rename = "g-recaptcha-response")]
    #[validate(RecaptchaV3::new("register").min_score(0.5))]
    pub captcha: String,
    #[validate(required, email)]
    pub email: String,
}

pub async fn register(Valid(form): Valid<RegisterForm>) -> &'static str {
    let _email = form.email;
    "Registration received."
}
```

## Next

- [Configuration](configuration.md) for custom origins, hostnames, timeouts, and boot checks
- [Validation](validation.md) for custom messages, direct verification, and error handling
- [Templates and HTML](templates.md) for invisible submit buttons, attributes, and CSP nonces
- [Testing](testing.md) for faking v2 and v3 verification in automated tests
