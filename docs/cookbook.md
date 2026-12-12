# Cookbook

Task-oriented, end-to-end recipes for invisible v2 submit buttons, tiered v3 scoring, JSON APIs, alternative Google origins, and standalone core usage.

## Recipe 1: Invisible reCAPTCHA v2 submit button

**Goal:** Protect a form without showing a visible checkbox by binding reCAPTCHA v2 to the submit button.

**Template (`resources/views/newsletter.html`):**

```html
<!doctype html>
<html>
<head>
    {{ recaptcha_js(lang="en") }}
</head>
<body>
    <form id="newsletter-form" method="post" action="/subscribe">
        {{ csrf_field() }}
        <input type="email" name="email" required>
        {{ recaptcha_submit("newsletter-form", "Subscribe", class="btn-primary") }}
    </form>
</body>
</html>
```

**Handler:**

```rust
use laravel::prelude::*;
use laravel_rust_recaptcha::Captcha;

#[laravel::input]
#[validate(anyone)]
pub struct SubscribeForm {
    #[serde(rename = "g-recaptcha-response")]
    #[validate(Captcha::new())]
    pub captcha: String,
    #[validate(required, email)]
    pub email: String,
}

pub async fn subscribe(Valid(form): Valid<SubscribeForm>) -> &'static str {
    let _email = form.email;
    "Subscribed."
}
```

**How it works and pitfalls:** The `form_id` argument (`"newsletter-form"`) must match the `<form id="...">` attribute and contain only `[A-Za-z0-9_-]`. When CSP is active, `recaptcha_submit` attaches the request's nonce to the inline submit callback script automatically.

## Recipe 2: Tiered reCAPTCHA v3 scoring with step-up fallback

**Goal:** Allow high-score submissions directly, require extra verification for mid-range scores, and reject low scores.

```rust
use laravel::http::{Request, Response};
use laravel_rust_recaptcha::RecaptchaClient;

#[laravel::input]
pub struct CheckoutPayload {
    #[serde(rename = "g-recaptcha-response")]
    pub captcha: String,
    pub order_id: String,
}

pub async fn checkout(request: Request) -> laravel::Result<Response> {
    let payload: CheckoutPayload = request.parse()?;
    let client = laravel::resolve::<RecaptchaClient>().await?;
    let ip = request.ip();
    let remote_ip = if ip.is_unspecified() { None } else { Some(ip) };

    match client
        .verify_v3(&payload.captcha, Some("checkout"), remote_ip)
        .await
    {
        Ok(verified) if verified.score() >= 0.7 => Ok(Response::new("approved")),
        Ok(verified) if verified.score() >= 0.3 => {
            Ok(Response::new("require_email_challenge").with_status(202))
        }
        Ok(_) => Ok(Response::new("blocked").with_status(403)),
        Err(_) => Ok(Response::new("verification_failed").with_status(422)),
    }
}
```

**How it works and pitfalls:** Always pass `Some("checkout")` (matching the action passed to `recaptchav3_field("checkout")`) so a token minted on a lower-sensitivity page cannot be replayed on checkout.

## Recipe 3: Verify a v2 token in a JSON API endpoint

**Goal:** Accept a JSON body containing `g-recaptcha-response` and verify it using `RecaptchaClient::verify_request`.

```rust
use laravel::http::{Request, Response};
use laravel_rust_recaptcha::RecaptchaClient;

pub async fn api_submit(request: Request) -> laravel::Result<Response> {
    let client = laravel::resolve::<RecaptchaClient>().await?;
    if let Err(rejection) = client.verify_request(&request).await {
        return Ok(Response::new(rejection.to_string()).with_status(422));
    }
    Ok(Response::new("accepted"))
}
```

**How it works and pitfalls:** `verify_request` parses `g-recaptcha-response` from the request body and reads `request.ip()`. Missing or non-string fields fail closed locally without making a network request.

## Recipe 4: Use `recaptcha.net` where `google.com` is blocked

**Goal:** Serve both script tags and `siteverify` calls through `https://www.recaptcha.net/recaptcha`.

Set the environment variable:

```shellscript
RECAPTCHAV3_ORIGIN=https://www.recaptcha.net/recaptcha
```

Both `recaptcha_js()`, `recaptchav3_js()`, and `RecaptchaClient`'s `siteverify` requests use the configured `origin`. Keep the `https://` scheme; plain `http://` is accepted only for numeric loopback addresses (`127.0.0.1`, `[::1]`) in tests.

## Recipe 5: Use the framework-free core crate with a custom `Transport`

**Goal:** Verify v2 and v3 tokens outside a Laravel application using `laravel-rust-recaptcha-core` and your own HTTP transport.

```rust
use std::pin::Pin;
use std::sync::Arc;
use laravel_rust_recaptcha_core::{
    HttpRequest, HttpResponse, Origin, SecretKey, SiteverifyClient, Transport, TransportError,
};

struct StubTransport;

impl Transport for StubTransport {
    fn post_form<'a>(
        &'a self,
        _request: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, TransportError>> + Send + 'a>> {
        Box::pin(async {
            Ok(HttpResponse {
                status: 200,
                body: br#"{"success":true,"score":0.9,"action":"login"}"#.to_vec(),
            })
        })
    }
}

async fn verify_both() {
    let transport = Arc::new(StubTransport);
    let client = SiteverifyClient::new(transport, Origin::default());
    let v2 = client.v2(Some(SecretKey::new("synthetic-v2-secret").unwrap()));
    let v3 = client.v3(Some(SecretKey::new("synthetic-v3-secret").unwrap()));

    assert!(v2.verify_response("valid-token", None).await.is_ok());
    let result = v3.verify_score("valid-token", "login", 0.5, None).await.unwrap();
    assert!(result.score() >= 0.5);
}
```

**How it works and pitfalls:** Any custom `Transport` implementation must disable HTTP redirects, enforce timeouts, cap response reads at `MAX_RESPONSE_BYTES` (64 KiB), and never log `HttpRequest::body()`.
