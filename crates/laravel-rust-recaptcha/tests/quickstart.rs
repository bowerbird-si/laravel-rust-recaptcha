//! Verifies that `examples/quickstart.rs` compiles and routes both v2 and v3 submissions end to
//! end inside a Laravel for Rust 0.3 application.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

#[path = "../examples/quickstart.rs"]
mod quickstart;

use std::sync::atomic::{AtomicU64, Ordering};

use laravel::config::Env;
use laravel::foundation::Application;
use laravel::testing::prelude::*;
use laravel_rust_recaptcha::{RecaptchaServiceProvider, testing};

static COUNTER: AtomicU64 = AtomicU64::new(0);

#[tokio::test]
async fn quickstart_routes_validate_v2_and_v3_forms() {
    let root = std::env::temp_dir().join(format!(
        "laravel-rust-recaptcha-qs-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let app = Application::configure()
        .replace_env(Env::from_iter([
            ("APP_BASE_PATH", root.to_string_lossy().into_owned()),
            (
                "APP_KEY",
                "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".to_owned(),
            ),
            ("APP_ENV", "testing".to_owned()),
        ]))
        .with_providers(|providers| {
            providers.add(RecaptchaServiceProvider::new());
        })
        .with_routing(|routing, _| {
            routing.api(quickstart::routes);
        })
        .create();

    app.scope(async || {
        let fake = testing::fake().await.unwrap();
        fake.pass_v3(0.8).unwrap();

        app.post("/api/contact")
            .json(serde_json::json!({
                "g-recaptcha-response": "synthetic-v2-token",
                "message": "Hello from quickstart"
            }))
            .await
            .assert_ok()
            .assert_see("Message received.");

        app.post("/api/register")
            .json(serde_json::json!({
                "g-recaptcha-response": "synthetic-v3-token",
                "email": "user@example.test"
            }))
            .await
            .assert_ok()
            .assert_see("Registration received.");

        fake.assert_v2_verified_times(1).assert_v3_verified_times(1);
    })
    .await;
}
