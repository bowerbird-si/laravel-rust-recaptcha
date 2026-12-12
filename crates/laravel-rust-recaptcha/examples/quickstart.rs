//! Quick start: the README shows this program, and CI builds it.
//!
//! It compiles against Laravel for Rust 0.3 without contacting Google. To serve it, configure
//! `NOCAPTCHA_SITEKEY`/`NOCAPTCHA_SECRET` (v2) or `RECAPTCHAV3_SITEKEY`/`RECAPTCHAV3_SECRET`
//! (v3) and add matching MiniJinja templates.

use laravel::prelude::*;
use laravel_rust_recaptcha::{Captcha, RecaptchaServiceProvider, RecaptchaV3};

/// A form protected with reCAPTCHA v2 (`anhskohbo/no-captcha`).
#[laravel::input]
#[validate(anyone)]
pub struct ContactForm {
    /// Implicit rule: missing, blank, or non-string tokens fail closed.
    #[serde(rename = "g-recaptcha-response")]
    #[validate(Captcha::new())]
    pub captcha: String,
    /// The visitor's message.
    #[validate(required, max_length(2000))]
    pub message: String,
}

/// A form protected with reCAPTCHA v3 (`josiasmontag/laravel-recaptchav3`).
#[laravel::input]
#[validate(anyone)]
pub struct RegisterForm {
    /// Requires action `register` and a score of at least `0.5`.
    #[serde(rename = "g-recaptcha-response")]
    #[validate(RecaptchaV3::new("register").min_score(0.5))]
    pub captcha: String,
    /// The visitor's email address.
    #[validate(required, email)]
    pub email: String,
}

/// Handles a verified v2 form submission.
pub async fn contact(Valid(form): Valid<ContactForm>) -> &'static str {
    let _message = form.message;
    "Message received."
}

/// Handles a verified v3 form submission.
pub async fn register(Valid(form): Valid<RegisterForm>) -> &'static str {
    let _email = form.email;
    "Registration received."
}

/// Registers the example routes.
pub fn routes(route: &mut laravel::routing::Router) {
    route.post("/contact", contact);
    route.post("/register", register);
}

fn main() {
    let _builder = laravel::Application::configure()
        .with_providers(|providers| {
            providers.add(RecaptchaServiceProvider::new());
        })
        .with_routing(|routing, _| {
            routing.web(routes);
        });
}
