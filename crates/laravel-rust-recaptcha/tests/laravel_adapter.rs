//! End-to-end Laravel for Rust 0.3 adapter and PHP conformance tests.
//!
//! Covers `RecaptchaServiceProvider`, singleton resolution, `Captcha` and `RecaptchaV3` implicit
//! validation rules, `RecaptchaClient::verify_request`, MiniJinja template helpers (including
//! CSP nonce inheritance and missing-sitekey errors), `dont_flash` protection, and `testing::fake()`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use laravel::config::Env;
use laravel::foundation::Application;
use laravel::http::{Request, Response};
use laravel::testing::prelude::*;
use laravel::validation::Rules;
use laravel_rust_recaptcha::{
    Captcha, ErrorCode, RecaptchaClient, RecaptchaConfig, RecaptchaServiceProvider, RecaptchaV3,
    SiteverifyResponse, testing,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn fixture_cases(group: &str) -> Vec<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/fixtures")
        .join(format!("{group}.json"));
    let text = std::fs::read_to_string(&path).unwrap();
    let root: Value = serde_json::from_str(&text).unwrap();
    root["cases"].as_array().unwrap().clone()
}

fn case_by_id<'a>(cases: &'a [Value], id: &str) -> &'a Value {
    cases
        .iter()
        .find(|c| c["id"].as_str() == Some(id))
        .unwrap_or_else(|| panic!("missing fixture case `{id}`"))
}

type RouteSetup = Box<dyn FnOnce(&mut laravel::routing::Router)>;

fn build_app(
    env_name: &str,
    vars: &[(&str, &str)],
    template: Option<&str>,
    routes: Option<RouteSetup>,
) -> Application {
    let root = std::env::temp_dir().join(format!(
        "laravel-rust-recaptcha-test-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    if let Some(tpl) = template {
        let views = root.join("resources/views");
        std::fs::create_dir_all(&views).unwrap();
        std::fs::write(views.join("probe.html"), tpl).unwrap();
    }

    let mut builder = Application::configure()
        .replace_env(Env::from_iter([
            ("APP_BASE_PATH", root.to_string_lossy().into_owned()),
            (
                "APP_KEY",
                "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".to_owned(),
            ),
            ("APP_ENV", env_name.to_owned()),
        ]))
        .with_envs(vars.iter().copied())
        .with_providers(|providers| {
            providers.add(RecaptchaServiceProvider::new());
        });

    if let Some(add_routes) = routes {
        builder = builder.with_routing(move |routing, _cfg| {
            routing.api(add_routes);
        });
    }

    builder.create()
}

async fn spawn_one_shot(status: u16, body: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });
    format!("http://{addr}/recaptcha")
}

#[tokio::test]
async fn provider_registers_shared_singleton_for_v2_and_v3() {
    let v2_cases = fixture_cases("nocaptcha_laravel");
    let v3_cases = fixture_cases("v3_laravel");
    let c2 = case_by_id(&v2_cases, "nocaptcha_provider_singleton");
    let c3 = case_by_id(&v3_cases, "v3_provider_singleton");
    assert_eq!(c2["output"]["same_instance"].as_bool(), Some(true));
    assert_eq!(c3["output"]["same_instance"].as_bool(), Some(true));

    let app = build_app(
        "testing",
        &[
            ("NOCAPTCHA_SITEKEY", "synthetic-v2-sitekey"),
            ("NOCAPTCHA_SECRET", "synthetic-v2-secret"),
            ("RECAPTCHAV3_SITEKEY", "synthetic-v3-sitekey"),
            ("RECAPTCHAV3_SECRET", "synthetic-v3-secret"),
        ],
        None,
        None,
    );

    app.scope(async || {
        let first = laravel::resolve::<RecaptchaClient>().await.unwrap();
        let second = laravel::resolve::<RecaptchaClient>().await.unwrap();
        assert!(std::ptr::eq(&*first, &*second));
        assert_eq!(
            first.v2_sitekey().map(|k| k.as_str()),
            Some("synthetic-v2-sitekey")
        );
        assert_eq!(
            first.v3_sitekey().map(|k| k.as_str()),
            Some("synthetic-v3-sitekey")
        );
    })
    .await;
}

#[tokio::test]
async fn nocaptcha_rule_pass_fail_and_custom_message_match_php() {
    let cases = fixture_cases("nocaptcha_laravel");
    for (id, expected_pass) in [
        ("nocaptcha_rule_pass", true),
        ("nocaptcha_rule_fail_default_message", false),
        ("nocaptcha_rule_fail_custom_message", false),
    ] {
        let c = case_by_id(&cases, id);
        let input_json = &c["case"]["input"];
        let status = u16::try_from(c["case"]["http_status"].as_u64().unwrap()).unwrap();
        let body = c["case"]["http_body"].as_str().unwrap().to_owned();
        let origin = spawn_one_shot(status, body).await;

        let app = build_app(
            "testing",
            &[
                ("NOCAPTCHA_SITEKEY", "synthetic-v2-sitekey"),
                ("NOCAPTCHA_SECRET", "synthetic-v2-secret"),
                ("RECAPTCHAV3_ORIGIN", &origin),
            ],
            None,
            None,
        );

        let custom_msg = c["case"]
            .get("messages")
            .and_then(|m| m.get("g-recaptcha-response.captcha"))
            .and_then(Value::as_str)
            .map(str::to_owned);

        app.scope(async move || {
            let rule = match custom_msg.clone() {
                Some(msg) => Captcha::new().message(msg),
                None => Captcha::new().into(),
            };
            let rules = Rules::new().field("g-recaptcha-response", [rule]);
            let input = serde_json::from_value(input_json.clone()).unwrap();
            let res = rules.validate(&input).await;
            assert_eq!(res.is_ok(), expected_pass, "case {id}");
            if let Some(msg) = custom_msg {
                let err = res.unwrap_err();
                assert!(
                    err.to_string().contains(&msg),
                    "case {id}: expected custom message `{msg}`, got `{err}`"
                );
            } else if !expected_pass {
                let err = res.unwrap_err();
                assert!(
                    err.to_string().contains("The reCAPTCHA token is invalid."),
                    "case {id}: expected default Rust message, got `{err}`"
                );
            }
        })
        .await;
    }
}

#[tokio::test]
async fn nocaptcha_rule_is_implicit_and_fails_on_missing_blank_and_non_string() {
    let cases = fixture_cases("nocaptcha_laravel");
    let _ = case_by_id(&cases, "nocaptcha_rule_missing_without_required");
    let _ = case_by_id(&cases, "nocaptcha_rule_empty_without_required");

    let app = build_app("testing", &[], None, None);
    app.scope(async || {
        let fake = testing::fake().await.unwrap();
        let rules = Rules::new().field("g-recaptcha-response", [Captcha::new()]);

        for payload in [
            serde_json::json!({}),
            serde_json::json!({"g-recaptcha-response": ""}),
            serde_json::json!({"g-recaptcha-response": "   "}),
            serde_json::json!({"g-recaptcha-response": null}),
            serde_json::json!({"g-recaptcha-response": ["arr"]}),
            serde_json::json!({"g-recaptcha-response": 42}),
        ] {
            let input = serde_json::from_value(payload.clone()).unwrap();
            assert!(
                rules.validate(&input).await.is_err(),
                "expected implicit rejection for {payload}"
            );
        }
        // None of those malformed inputs reached the fake or network.
        fake.assert_nothing_verified();
    })
    .await;
}

#[tokio::test]
async fn v3_rule_score_thresholds_action_and_custom_message() {
    let cases = fixture_cases("v3_laravel");

    for (id, action, min_score, expected_pass) in [
        ("v3_rule_pass_custom_score", "register", Some(0.3), true),
        ("v3_rule_pass_default_threshold_boundary", "register", None, true),
        ("v3_rule_fail_below_default_threshold", "register", None, false),
        ("v3_rule_fail_custom_message", "register", Some(0.5), false),
        ("v3_rule_fail_action_mismatch", "register", Some(0.5), false),
        // Rust evaluates 0.0 >= 0.0 cleanly (diverges safely from PHP's falsy $score &&).
        ("v3_rule_zero_score_zero_threshold", "register", Some(0.0), true),
    ] {
        let c = case_by_id(&cases, id);
        let input_json = &c["case"]["input"];
        let status = u16::try_from(c["case"]["http_status"].as_u64().unwrap()).unwrap();
        let body = c["case"]["http_body"].as_str().unwrap().to_owned();
        let origin = spawn_one_shot(status, body).await;

        let app = build_app(
            "testing",
            &[
                ("RECAPTCHAV3_SITEKEY", "synthetic-v3-sitekey"),
                ("RECAPTCHAV3_SECRET", "synthetic-v3-secret"),
                ("RECAPTCHAV3_ORIGIN", &origin),
            ],
            None,
            None,
        );

        let custom_msg = c["case"]
            .get("messages")
            .and_then(|m| m.get("g-recaptcha-response.recaptchav3"))
            .and_then(Value::as_str)
            .map(str::to_owned);

        app.scope(async move || {
            let mut r = RecaptchaV3::new(action);
            if let Some(min) = min_score {
                r = r.min_score(min);
            }
            let rule = match custom_msg.clone() {
                Some(msg) => r.message(msg),
                None => r.into(),
            };
            let rules = Rules::new().field("g-recaptcha-response", [rule]);
            let input = serde_json::from_value(input_json.clone()).unwrap();
            let res = rules.validate(&input).await;
            assert_eq!(res.is_ok(), expected_pass, "case {id}");
            if let Some(msg) = custom_msg {
                let err = res.unwrap_err();
                assert!(
                    err.to_string().contains(&msg),
                    "case {id}: expected custom message `{msg}`, got `{err}`"
                );
            } else if !expected_pass {
                let err = res.unwrap_err();
                let msg = err.to_string();
                assert!(
                    msg.contains("score was too low") || msg.contains("action did not match"),
                    "case {id}: expected default Rust v3 rejection message, got `{msg}`"
                );
            }
        })
        .await;
    }
}

#[tokio::test]
async fn v3_rule_is_implicit_and_fails_closed_on_invalid_threshold() {
    let cases = fixture_cases("v3_laravel");
    let _ = case_by_id(&cases, "v3_rule_missing_without_required");
    let _ = case_by_id(&cases, "v3_rule_empty_without_required");
    let _ = case_by_id(&cases, "v3_rule_non_numeric_threshold");

    let app = build_app("testing", &[], None, None);
    app.scope(async || {
        let fake = testing::fake().await.unwrap();
        let rules = Rules::new().field("g-recaptcha-response", [RecaptchaV3::new("register")]);

        for payload in [
            serde_json::json!({}),
            serde_json::json!({"g-recaptcha-response": ""}),
            serde_json::json!({"g-recaptcha-response": "  "}),
            serde_json::json!({"g-recaptcha-response": null}),
            serde_json::json!({"g-recaptcha-response": 123}),
        ] {
            let input = serde_json::from_value(payload.clone()).unwrap();
            assert!(rules.validate(&input).await.is_err(), "payload: {payload}");
        }

        // Invalid thresholds (NaN, >1.0, <0.0) fail closed without hitting the fake.
        for bad_min in [f64::NAN, f64::INFINITY, -0.1, 1.1] {
            let bad_rules = Rules::new().field(
                "g-recaptcha-response",
                [RecaptchaV3::new("register").min_score(bad_min)],
            );
            let input =
                serde_json::from_value(serde_json::json!({"g-recaptcha-response": "valid-tok"})).unwrap();
            assert!(bad_rules.validate(&input).await.is_err(), "min_score: {bad_min}");
        }

        fake.assert_nothing_verified();
    })
    .await;
}

#[tokio::test]
async fn testing_fake_supports_v2_and_v3_and_refuses_non_testing_env() {
    let v2_cases = fixture_cases("nocaptcha_laravel");
    let v3_cases = fixture_cases("v3_laravel");
    let _ = case_by_id(&v2_cases, "nocaptcha_testing_facade_mock_pass");
    let _ = case_by_id(&v2_cases, "nocaptcha_testing_facade_mock_fail");
    let _ = case_by_id(&v3_cases, "v3_testing_facade_mock_pass");
    let _ = case_by_id(&v3_cases, "v3_testing_facade_mock_fail");

    let app = build_app("testing", &[], None, None);
    app.scope(async || {
        let fake = testing::fake().await.unwrap();
        let v2_rules = Rules::new().field("g-recaptcha-response", [Captcha::new()]);
        let v3_rules = Rules::new().field(
            "g-recaptcha-response",
            [RecaptchaV3::new("register").min_score(0.5)],
        );
        let input =
            serde_json::from_value(serde_json::json!({"g-recaptcha-response": "mock-token"})).unwrap();

        // Default fake passes both v2 and v3 (score 0.9).
        assert!(v2_rules.validate(&input).await.is_ok());
        assert!(v3_rules.validate(&input).await.is_ok());
        fake.assert_v2_verified_times(1).assert_v3_verified_times(1);

        // Failing v2 and low-score v3 reject cleanly.
        fake.fail_v2();
        fake.pass_v3(0.3).unwrap();
        assert!(v2_rules.validate(&input).await.is_err());
        assert!(v3_rules.validate(&input).await.is_err());

        // Action mismatch via pass_v3_for.
        fake.pass_v3_for("login", 0.9).unwrap();
        assert!(v3_rules.validate(&input).await.is_err());

        // Exact response override.
        fake.respond_v2(SiteverifyResponse::failure([ErrorCode::TimeoutOrDuplicate]));
        assert!(v2_rules.validate(&input).await.is_err());

        // Failed fake assertions must report counts only, never submitted tokens or actions.
        let panic_v2 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            fake.assert_v2_verified_times(0);
        }))
        .unwrap_err();
        let panic_v2_msg = panic_v2
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic_v2.downcast_ref::<&str>().copied())
            .unwrap_or("");
        assert!(!panic_v2_msg.contains("mock-token"), "{panic_v2_msg}");

        let panic_v3 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            fake.assert_v3_verified_times(0);
        }))
        .unwrap_err();
        let panic_v3_msg = panic_v3
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic_v3.downcast_ref::<&str>().copied())
            .unwrap_or("");
        assert!(!panic_v3_msg.contains("mock-token"), "{panic_v3_msg}");
        assert!(!panic_v3_msg.contains("register"), "{panic_v3_msg}");

        // Replacing a fake isolates history: the old handle must NOT read the replacement's calls.
        let replacement = testing::fake().await.unwrap();
        assert!(v2_rules.validate(&input).await.is_ok());
        assert!(v3_rules.validate(&input).await.is_ok());
        replacement
            .assert_v2_verified_times(1)
            .assert_v3_verified_times(1);
        assert!(fake.v2_verified().is_empty());
        assert!(fake.v3_verified().is_empty());
        fake.assert_nothing_verified();

        // Restoring clears the fake; mutating a stale handle must NOT re-enable a bypass.
        testing::restore().await.unwrap();
        replacement.fail_v2();
        // With no secrets configured and no fake installed, both v2 and v3 fail closed locally.
        assert!(v2_rules.validate(&input).await.is_err());
        assert!(v3_rules.validate(&input).await.is_err());
    })
    .await;

    // Outside APP_ENV=testing, testing::fake() MUST fail.
    let local_app = build_app("local", &[], None, None);
    local_app
        .scope(async || {
            assert!(testing::fake().await.is_err());
        })
        .await;
}

#[tokio::test]
async fn explicit_empty_rule_hostname_fails_closed() {
    let origin = spawn_one_shot(
        200,
        r#"{"success":true,"score":0.9,"action":"register","hostname":"example.test"}"#.to_owned(),
    )
    .await;
    let origin2 = spawn_one_shot(
        200,
        r#"{"success":true,"score":0.9,"action":"register","hostname":"example.test"}"#.to_owned(),
    )
    .await;

    let app_v2 = build_app(
        "testing",
        &[
            ("NOCAPTCHA_SECRET", "synthetic-v2-secret"),
            ("RECAPTCHAV3_ORIGIN", &origin),
        ],
        None,
        None,
    );
    app_v2
        .scope(async || {
            let rules = Rules::new().field("g-recaptcha-response", [Captcha::new().expect_hostname("")]);
            let input = serde_json::from_value(serde_json::json!({"g-recaptcha-response": "tok"})).unwrap();
            assert!(rules.validate(&input).await.is_err());
        })
        .await;

    let app_v3 = build_app(
        "testing",
        &[
            ("RECAPTCHAV3_SECRET", "synthetic-v3-secret"),
            ("RECAPTCHAV3_ORIGIN", &origin2),
        ],
        None,
        None,
    );
    app_v3
        .scope(async || {
            let rules = Rules::new().field(
                "g-recaptcha-response",
                [RecaptchaV3::new("register").expect_hostname(" ")],
            );
            let input = serde_json::from_value(serde_json::json!({"g-recaptcha-response": "tok"})).unwrap();
            assert!(rules.validate(&input).await.is_err());
        })
        .await;
}

#[tokio::test]
async fn verify_request_extracts_token_and_ip_from_http_request() {
    let cases = fixture_cases("nocaptcha_verify");
    let _ = case_by_id(&cases, "nocaptcha_verify_request_helper");
    let _ = case_by_id(&cases, "nocaptcha_verify_request_helper_missing");

    // Capture the real wire POST body sent to siteverify so we prove both token and remoteip.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured_bodies = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let captured_bg = std::sync::Arc::clone(&captured_bodies);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let captured = std::sync::Arc::clone(&captured_bg);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end;
                loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let header_text = String::from_utf8_lossy(&buf[..header_end - 4]);
                let content_len: usize = header_text
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())?
                    })
                    .unwrap_or(0);
                while buf.len() - header_end < content_len {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = String::from_utf8_lossy(&buf[header_end..header_end + content_len]).into_owned();
                captured.lock().unwrap().push(body);
                let reply = r#"{"success":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    let origin = format!("http://{addr}/recaptcha");

    async fn check(req: Request) -> Response {
        let client = laravel::resolve::<RecaptchaClient>().await.unwrap();
        match client.verify_request(&req).await {
            Ok(_) => Response::new("ok"),
            Err(err) => Response::new(err.to_string()).with_status(422),
        }
    }

    let app = build_app(
        "testing",
        &[
            ("NOCAPTCHA_SITEKEY", "synthetic-v2-sitekey"),
            ("NOCAPTCHA_SECRET", "synthetic-v2-secret"),
            ("RECAPTCHAV3_ORIGIN", &origin),
        ],
        None,
        Some(Box::new(|r| {
            r.post("/verify-req", check);
        })),
    );

    app.scope(async || {
        // Body token passes and forwards secret, response, and remoteip.
        let ok_resp = app
            .post("/api/verify-req")
            .json(serde_json::json!({"g-recaptcha-response": "req-helper-token"}))
            .await;
        ok_resp.assert_status(200);

        // Query-only token is rejected (body-only security policy) with zero HTTP calls.
        let query_only = app
            .post("/api/verify-req?g-recaptcha-response=query-only-token")
            .json(serde_json::json!({}))
            .await;
        query_only.assert_status(422);

        // Missing token is rejected with zero HTTP calls.
        let missing_resp = app.post("/api/verify-req").json(serde_json::json!({})).await;
        missing_resp.assert_status(422);
    })
    .await;

    let bodies = captured_bodies.lock().unwrap();
    assert_eq!(
        bodies.len(),
        1,
        "only body token should reach siteverify: {bodies:?}"
    );
    assert_eq!(
        bodies[0],
        "secret=synthetic-v2-secret&response=req-helper-token&remoteip=127.0.0.1"
    );
}

#[tokio::test]
async fn views_render_v2_and_v3_helpers_and_require_sitekeys() {
    let v2_cases = fixture_cases("nocaptcha_html");
    let v3_cases = fixture_cases("v3_html");
    let _ = case_by_id(&v2_cases, "nocaptcha_display_empty_sitekey");
    let _ = case_by_id(&v3_cases, "v3_sitekey");
    let _ = case_by_id(&v3_cases, "v3_init_js_empty_sitekey");

    let template = "{{ recaptcha_js(lang='vi', nonce='csp1') }}|{{ recaptcha_widget(data_theme='dark') }}|{{ recaptcha_submit('contact-form', 'Send', nonce='csp2') }}|{{ recaptcha_sitekey() }}|{{ recaptchav3_js(nonce='csp3') }}|{{ recaptchav3_field('register', id='tok-id', nonce='csp4') }}|{{ recaptchav3_sitekey() }}";
    let app = build_app(
        "testing",
        &[
            ("NOCAPTCHA_SITEKEY", "synthetic-v2-sitekey"),
            ("RECAPTCHAV3_SITEKEY", "synthetic-v3-sitekey"),
            ("RECAPTCHAV3_LOCALE", "ar"),
        ],
        Some(template),
        None,
    );

    let html = app
        .scope(async || laravel::view::view("probe", ()).render().unwrap().into_string())
        .await;

    assert!(html.contains("https://www.google.com/recaptcha/api.js?hl=vi"));
    assert!(html.contains("nonce=\"csp1\""));
    assert!(html.contains(
        "<div data-theme=\"dark\" data-sitekey=\"synthetic-v2-sitekey\" class=\"g-recaptcha\"></div>"
    ));
    assert!(
        html.contains(
            "function onSubmitcontact_dform(){document.getElementById(\"contact-form\").submit();}"
        )
    );
    assert!(html.contains("nonce=\"csp2\""));
    assert!(html.contains("|synthetic-v2-sitekey|"));
    assert!(html.contains("https://www.google.com/recaptcha/api.js?hl=ar&amp;render=synthetic-v3-sitekey"));
    assert!(html.contains("nonce=\"csp3\""));
    assert!(html.contains(
        "<input type=\"hidden\" name=\"g-recaptcha-response\" id=\"tok-id\"><script nonce=\"csp4\">"
    ));
    assert!(html.ends_with("|synthetic-v3-sitekey"));

    // Missing sitekeys error cleanly instead of rendering broken markup.
    for missing_tpl in [
        "{{ recaptcha_widget() }}",
        "{{ recaptcha_submit('contact-form') }}",
        "{{ recaptchav3_js() }}",
        "{{ recaptchav3_field('register') }}",
    ] {
        let bare = build_app("testing", &[], Some(missing_tpl), None);
        let res = bare
            .scope(async || laravel::view::view("probe", ()).render())
            .await;
        assert!(res.is_err(), "expected error without sitekey for {missing_tpl}");
    }
}

#[tokio::test]
async fn form_macro_replaced_by_minijinja_template_helpers() {
    let cases = fixture_cases("nocaptcha_laravel");
    let c = case_by_id(&cases, "nocaptcha_provider_form_macro_absent");
    assert_eq!(c["output"]["form_bound"].as_bool(), Some(false));

    let app = build_app(
        "testing",
        &[("NOCAPTCHA_SITEKEY", "synthetic-v2-sitekey")],
        Some("{{ recaptcha_widget() }}"),
        None,
    );
    let rendered = app
        .scope(async || laravel::view::view("probe", ()).render().unwrap().into_string())
        .await;
    assert_eq!(
        rendered,
        "<div data-sitekey=\"synthetic-v2-sitekey\" class=\"g-recaptcha\"></div>"
    );
}

#[tokio::test]
async fn production_boot_rejects_unconfigured_or_test_keys() {
    let missing_prod = build_app("production", &[], None, None);
    assert!(missing_prod.boot().await.is_err());

    let valid_prod = build_app(
        "production",
        &[
            ("NOCAPTCHA_SITEKEY", "prod-v2-sitekey"),
            ("NOCAPTCHA_SECRET", "prod-v2-secret"),
        ],
        None,
        None,
    );
    assert!(valid_prod.boot().await.is_ok());

    // Sanity check config defaults also load cleanly via provider discovery.
    valid_prod
        .scope(async || {
            let app_cfg = laravel::config();
            let cfg = app_cfg.section::<RecaptchaConfig>();
            assert_eq!(
                cfg.v2_sitekey.as_ref().map(|k| k.as_str()),
                Some("prod-v2-sitekey")
            );
        })
        .await;
}

#[tokio::test]
async fn token_is_not_flashed_into_old_input_on_validation_failure() {
    #[laravel::input]
    #[validate(anyone)]
    struct ContactForm {
        #[serde(rename = "g-recaptcha-response")]
        #[validate(Captcha::new())]
        captcha: String,
        #[validate(required)]
        message: String,
    }

    async fn show() -> laravel::Result<laravel::view::Html> {
        laravel::view::view("probe", ()).render()
    }

    async fn submit(
        laravel::validation::Valid(_form): laravel::validation::Valid<ContactForm>,
    ) -> &'static str {
        "ok"
    }

    let root = std::env::temp_dir().join(format!(
        "laravel-rust-recaptcha-flash-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let views = root.join("resources/views");
    std::fs::create_dir_all(&views).unwrap();
    std::fs::write(
        views.join("probe.html"),
        "{{ csrf_field() }}|OLD_MSG={{ old('message') }}|OLD_TOK={{ old('g-recaptcha-response') }}",
    )
    .unwrap();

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
            routing.web(|r| {
                r.get("/contact", show);
                r.post("/contact", submit);
            });
        })
        .create();

    app.scope(async || {
        let fake = testing::fake().await.unwrap();
        fake.fail_v2();

        let page = app.get("/contact").await;
        page.assert_ok();
        let body = page.text();
        let marker = "name=\"_token\" value=\"";
        let start = body.find(marker).unwrap() + marker.len();
        let end = body[start..].find('"').unwrap();
        let csrf = body[start..start + end].to_owned();

        let post = app
            .post("/contact")
            .with_cookies_from(&page)
            .from("/contact")
            .form(serde_json::json!({
                "_token": csrf,
                "message": "hello-world",
                "g-recaptcha-response": "SECRET_SENTINEL_TOKEN"
            }))
            .await;
        post.assert_redirect_back_with_errors(&["g-recaptcha-response"]);

        let next = app.get("/contact").with_cookies_from(&post).await;
        next.assert_ok();
        let next_body = next.text();
        assert!(next_body.contains("OLD_MSG=hello-world"), "{next_body}");
        assert!(
            !next_body.contains("SECRET_SENTINEL_TOKEN"),
            "token leaked into flashed old input: {next_body}"
        );
    })
    .await;
}

#[tokio::test]
async fn scripts_follow_supported_request_languages() {
    let app = build_app(
        "testing",
        &[
            ("RECAPTCHAV3_SITEKEY", "synthetic-v3-sitekey"),
            ("NOCAPTCHA_SITEKEY", "synthetic-v2-sitekey"),
        ],
        Some("{{ recaptcha_js() }}|{{ recaptchav3_js() }}"),
        None,
    );
    for (tag, expected) in [("fr_CA", Some("fr-CA")), ("de-DE", Some("de")), ("zz", None)] {
        app.scope(async || {
            laravel::lang::set_locale(tag);
            let html = laravel::view::view("probe", ()).render().unwrap().into_string();
            if let Some(code) = expected {
                assert_eq!(html.matches(&format!("hl={code}")).count(), 2);
            } else {
                assert_eq!(html.matches("hl=").count(), 1);
                assert!(html.contains("hl=&amp;render="));
            }
        })
        .await;
    }
}

#[tokio::test]
async fn validation_translates_only_default_messages() {
    let app = Application::configure()
        .with_env("APP_ENV", "testing")
        .with_services(|services| {
            services.translations(laravel::embed!("tests/lang"));
        })
        .create();
    app.scope(async || {
        laravel::lang::set_locale("fr");
        let mut cfg = laravel_rust_recaptcha::RecaptchaConfig::default();
        assert_eq!(
            cfg.effective_messages().missing_response,
            "Vérifiez le formulaire."
        );
        cfg.messages = Some(Default::default());
        assert_eq!(
            cfg.effective_messages().missing_response,
            "Please complete the reCAPTCHA verification."
        );
    })
    .await;
}
