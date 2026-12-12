//! PHP parity conformance tests for `laravel-rust-recaptcha-core`.
//!
//! Reads the PHP-generated fixtures in `conformance/fixtures/` and checks every core ability
//! against the PHP oracle, reporting the failing fixture case `id` on any mismatch.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use laravel_rust_recaptcha_core::{
    CLIENT_API, Error, ErrorCode, HttpRequest, HttpResponse, Origin, SecretKey, SiteKey, SiteverifyClient,
    Transport, TransportError, V2RejectionKind, V3RejectionKind, VERIFY_URL, html,
};
use serde_json::Value;

/// Extracts key-value string pairs from a fixture case's `attributes` object in JSON source order.
fn ordered_attributes(group: &str, case_id: &str) -> Vec<(String, String)> {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.pop();
    path.push("conformance");
    path.push("cases");
    path.push(format!("{group}.json"));
    let text = std::fs::read_to_string(&path).unwrap();

    #[derive(serde::Deserialize)]
    struct GroupFile {
        cases: Vec<CaseRow>,
    }
    #[derive(serde::Deserialize)]
    struct CaseRow {
        id: String,
        #[serde(default)]
        attributes: OrderedPairs,
    }
    #[derive(Default)]
    struct OrderedPairs(Vec<(String, String)>);
    impl<'de> serde::Deserialize<'de> for OrderedPairs {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = OrderedPairs;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a map of string attributes")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut out = Vec::new();
                    while let Some((k, v)) = map.next_entry::<String, String>()? {
                        out.push((k, v));
                    }
                    Ok(OrderedPairs(out))
                }
            }
            d.deserialize_map(V)
        }
    }

    let parsed: GroupFile = serde_json::from_str(&text).unwrap();
    parsed
        .cases
        .into_iter()
        .find(|c| c.id == case_id)
        .map(|c| c.attributes.0)
        .unwrap_or_default()
}

#[derive(Clone)]
struct Recorded {
    url: String,
    body: String,
}

#[derive(Default)]
struct ScriptedTransport {
    responses: Mutex<Vec<Result<HttpResponse, TransportError>>>,
    recorded: Mutex<Vec<Recorded>>,
}

impl ScriptedTransport {
    fn with_responses(responses: Vec<Result<HttpResponse, TransportError>>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(responses),
            recorded: Mutex::new(Vec::new()),
        })
    }

    fn take_recorded(&self) -> Vec<Recorded> {
        std::mem::take(&mut *self.recorded.lock().unwrap())
    }
}

impl Transport for ScriptedTransport {
    fn post_form<'a>(
        &'a self,
        request: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, TransportError>> + Send + 'a>> {
        let (url, body) = request.into_parts();
        self.recorded.lock().unwrap().push(Recorded {
            url,
            body: String::from_utf8_lossy(&body).into_owned(),
        });
        let next = {
            let mut q = self.responses.lock().unwrap();
            if q.is_empty() {
                Err(TransportError::Connection)
            } else {
                q.remove(0)
            }
        };
        Box::pin(async move { next })
    }
}

fn fixture_cases(group: &str) -> Vec<Value> {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.pop();
    path.push("conformance");
    path.push("fixtures");
    path.push(format!("{group}.json"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path:?}: {e}"));
    let root: Value = serde_json::from_str(&text).unwrap();
    root["cases"].as_array().unwrap().clone()
}

fn case_by_id<'a>(cases: &'a [Value], id: &str) -> &'a Value {
    cases
        .iter()
        .find(|c| c["id"].as_str() == Some(id))
        .unwrap_or_else(|| panic!("missing fixture case id `{id}`"))
}

#[test]
fn nocaptcha_constants_match_php() {
    let cases = fixture_cases("nocaptcha_html");
    let c = case_by_id(&cases, "nocaptcha_constants");
    assert_eq!(
        CLIENT_API,
        c["output"]["client_api"].as_str().unwrap(),
        "case {}",
        c["id"]
    );
    assert_eq!(
        VERIFY_URL,
        c["output"]["verify_url"].as_str().unwrap(),
        "case {}",
        c["id"]
    );
}

#[test]
fn nocaptcha_js_links_match_php() {
    let cases = fixture_cases("nocaptcha_html");
    let origin = Origin::default();
    for id in [
        "nocaptcha_js_link_default",
        "nocaptcha_js_link_lang",
        "nocaptcha_js_link_callback_default_name",
        "nocaptcha_js_link_callback_custom",
        "nocaptcha_js_link_lang_and_callback",
        "nocaptcha_js_link_empty_lang",
    ] {
        let c = case_by_id(&cases, id);
        let input = &c["case"];
        let lang = input.get("lang").and_then(Value::as_str);
        let callback = input.get("callback").and_then(Value::as_bool).unwrap_or(false);
        let onload = if callback {
            Some(
                input
                    .get("onload")
                    .and_then(Value::as_str)
                    .unwrap_or(html::v2::DEFAULT_ONLOAD_CALLBACK),
            )
        } else {
            None
        };
        let actual = html::v2::js_link(&origin, lang, onload).unwrap();
        assert_eq!(actual, c["output"].as_str().unwrap(), "case {id}");
    }
}

#[test]
fn nocaptcha_render_js_escapes_src_and_matches_single_param_cases() {
    let cases = fixture_cases("nocaptcha_html");
    for id in ["nocaptcha_js_render_default", "nocaptcha_js_render_lang"] {
        let c = case_by_id(&cases, id);
        let mut builder = html::v2::Scripts::new();
        if let Some(lang) = c["case"].get("lang").and_then(Value::as_str) {
            builder = builder.lang(lang).unwrap();
        }
        assert_eq!(builder.render(), c["output"].as_str().unwrap(), "case {id}");
    }

    for id in [
        "nocaptcha_js_render_callback",
        "nocaptcha_js_render_lang_and_callback",
    ] {
        let c = case_by_id(&cases, id);
        let input = &c["case"];
        let mut builder = html::v2::Scripts::new()
            .explicit_callback(input["onload"].as_str().unwrap())
            .unwrap();
        if let Some(lang) = input.get("lang").and_then(Value::as_str) {
            builder = builder.lang(lang).unwrap();
        }
        let php_output = c["output"].as_str().unwrap();
        assert!(
            php_output.contains('&') && !php_output.contains("&amp;"),
            "case {id}"
        );
        // Rust HTML-escapes `&` to `&amp;` inside src="...".
        assert_eq!(builder.render(), php_output.replace('&', "&amp;"), "case {id}");
    }
}

#[test]
fn nocaptcha_display_and_widget_match_php() {
    let cases = fixture_cases("nocaptcha_html");
    let site_key = SiteKey::new("synthetic-v2-sitekey").unwrap();

    for id in [
        "nocaptcha_display_default",
        "nocaptcha_display_theme_dark",
        "nocaptcha_display_merges_class",
        "nocaptcha_display_multiple_attrs",
        "nocaptcha_display_widget_alias",
    ] {
        let c = case_by_id(&cases, id);
        let mut widget = html::v2::Widget::new(&site_key);
        for (k, v) in ordered_attributes("nocaptcha_html", id) {
            widget = widget.attr(k, v).unwrap();
        }
        assert_eq!(widget.render(), c["output"].as_str().unwrap(), "case {id}");
    }

    // Overwriting data-sitekey is refused in Rust instead of silently overwritten.
    let overwrite = case_by_id(&cases, "nocaptcha_display_overwrites_sitekey");
    assert!(
        overwrite["output"]
            .as_str()
            .unwrap()
            .contains("data-sitekey=\"synthetic-v2-sitekey\"")
    );
    assert_eq!(
        html::v2::Widget::new(&site_key).attr("data-sitekey", "override"),
        Err(Error::ReservedAttribute),
        "case nocaptcha_display_overwrites_sitekey"
    );
}

#[test]
fn nocaptcha_display_submit_matches_php_for_safe_inputs() {
    let cases = fixture_cases("nocaptcha_html");
    let site_key = SiteKey::new("synthetic-v2-sitekey").unwrap();

    for id in [
        "nocaptcha_submit_default",
        "nocaptcha_submit_with_attrs",
        "nocaptcha_submit_custom_callback",
    ] {
        let c = case_by_id(&cases, id);
        let input = &c["case"];
        let mut submit = html::v2::SubmitButton::new(&site_key, input["form_id"].as_str().unwrap()).unwrap();
        if let Some(text) = input.get("text").and_then(Value::as_str) {
            submit = submit.text(text);
        }
        for (k, v) in ordered_attributes("nocaptcha_html", id) {
            submit = submit.attr(k, v).unwrap();
        }
        assert_eq!(submit.render(), c["output"].as_str().unwrap(), "case {id}");
    }

    // Hyphenated form IDs use collision-free encoding (`-` -> `_d`) so `sign-up` and `signup`
    // cannot overwrite each other's global callback on the same page.
    let hyph = case_by_id(&cases, "nocaptcha_submit_hyphenated_form_id");
    let rendered = html::v2::SubmitButton::new(&site_key, hyph["case"]["form_id"].as_str().unwrap())
        .unwrap()
        .text(hyph["case"]["text"].as_str().unwrap())
        .render();
    assert_eq!(
        rendered,
        hyph["output"]
            .as_str()
            .unwrap()
            .replace("onSubmitmyformid", "onSubmitmy_dform_did"),
        "case nocaptcha_submit_hyphenated_form_id"
    );
}

#[test]
fn nocaptcha_html_escaping_diverges_safely_from_php() {
    let cases = fixture_cases("nocaptcha_html");
    let site_key = SiteKey::new("synthetic-v2-sitekey").unwrap();

    let attr_case = case_by_id(&cases, "nocaptcha_escape_display_attr");
    let val = attr_case["case"]["attributes"]["data-theme"].as_str().unwrap();
    let rendered = html::v2::Widget::new(&site_key)
        .attr("data-theme", val)
        .unwrap()
        .render();
    assert!(
        !rendered.contains("onclick=\"alert(1)\""),
        "case nocaptcha_escape_display_attr"
    );
    assert!(rendered.contains("&quot;"), "case nocaptcha_escape_display_attr");

    let key_case = case_by_id(&cases, "nocaptcha_escape_display_sitekey");
    let special_key = SiteKey::new(key_case["case"]["sitekey"].as_str().unwrap()).unwrap();
    let key_rendered = html::v2::Widget::new(&special_key).render();
    assert!(
        !key_rendered.contains("<script>"),
        "case nocaptcha_escape_display_sitekey"
    );
    assert!(
        key_rendered.contains("&lt;script&gt;"),
        "case nocaptcha_escape_display_sitekey"
    );

    let text_case = case_by_id(&cases, "nocaptcha_escape_submit_text");
    let text_rendered = html::v2::SubmitButton::new(&site_key, "contact-form")
        .unwrap()
        .text(text_case["case"]["text"].as_str().unwrap())
        .render();
    assert!(
        text_rendered.contains("&lt;b&gt;Send &amp; Go&lt;/b&gt;"),
        "case nocaptcha_escape_submit_text"
    );

    let form_case = case_by_id(&cases, "nocaptcha_escape_submit_form_id");
    assert_eq!(
        html::v2::SubmitButton::new(&site_key, form_case["case"]["form_id"].as_str().unwrap()),
        Err(Error::InvalidFormId),
        "case nocaptcha_escape_submit_form_id"
    );

    let event_case = case_by_id(&cases, "nocaptcha_escape_event_attr");
    assert!(event_case["output"].as_str().unwrap().contains("onclick="));
    assert_eq!(
        html::v2::Widget::new(&site_key).attr("onclick", "alert(1)"),
        Err(Error::DisallowedAttribute),
        "case nocaptcha_escape_event_attr"
    );
}

#[tokio::test]
async fn nocaptcha_verify_matches_php_and_hardens_edge_cases() {
    let cases = fixture_cases("nocaptcha_verify");
    let secret = SecretKey::new("synthetic-v2-secret").unwrap();

    for id in [
        "nocaptcha_verify_success",
        "nocaptcha_verify_request_fields_no_ip",
        "nocaptcha_verify_request_fields_with_ip",
        "nocaptcha_verify_failure_codes",
        "nocaptcha_verify_failure_timeout_duplicate",
        "nocaptcha_verify_failure_no_codes",
        "nocaptcha_verify_strict_bool_string_true",
        "nocaptcha_verify_strict_bool_int_one",
        "nocaptcha_verify_strict_bool_null",
        "nocaptcha_verify_strict_bool_missing",
    ] {
        let c = case_by_id(&cases, id);
        let input = &c["case"];
        let status = u16::try_from(input["http_status"].as_u64().unwrap()).unwrap();
        let body = input["http_body"].as_str().unwrap().as_bytes().to_vec();
        let transport = ScriptedTransport::with_responses(vec![Ok(HttpResponse { status, body })]);
        let client = SiteverifyClient::with_default_origin(Arc::clone(&transport));
        let v2 = client.v2(Some(secret.clone()));

        let ip = input
            .get("remote_ip")
            .and_then(Value::as_str)
            .map(|s| s.parse::<IpAddr>().unwrap());
        let res = v2.verify_response(input["token"].as_str().unwrap(), ip).await;
        let php_passed = c["output"]["passed"].as_bool().unwrap();
        assert_eq!(res.is_ok(), php_passed, "case {id}");

        let recorded = transport.take_recorded();
        let php_reqs = c["requests"].as_array().unwrap();
        assert_eq!(recorded.len(), php_reqs.len(), "case {id}");
        assert_eq!(recorded[0].url, php_reqs[0]["uri"].as_str().unwrap(), "case {id}");
        assert_eq!(
            recorded[0].body,
            php_reqs[0]["raw_body"].as_str().unwrap(),
            "case {id}"
        );
    }

    // Empty / whitespace / zero token handling
    let transport = ScriptedTransport::with_responses(vec![Ok(HttpResponse {
        status: 200,
        body: br#"{"success":true}"#.to_vec(),
    })]);
    let v2 = SiteverifyClient::with_default_origin(Arc::clone(&transport)).v2(Some(secret.clone()));
    assert!(
        v2.verify_response("", None).await.is_err(),
        "case nocaptcha_verify_empty_string"
    );
    assert!(
        v2.verify_response("   ", None).await.is_err(),
        "case nocaptcha_verify_whitespace_token"
    );
    assert_eq!(transport.take_recorded().len(), 0);
    // Literal "0" is accepted syntactically and sent to the endpoint (unlike PHP empty('0')).
    assert!(
        v2.verify_response("0", None).await.is_ok(),
        "case nocaptcha_verify_zero_string"
    );
    assert_eq!(transport.take_recorded().len(), 1);

    // Missing secret fails closed locally without HTTP.
    let no_secret_transport = ScriptedTransport::with_responses(vec![]);
    let v2_no_secret = SiteverifyClient::with_default_origin(Arc::clone(&no_secret_transport)).v2(None);
    let err = v2_no_secret
        .verify_response("some-token", None)
        .await
        .unwrap_err();
    assert_eq!(
        err.error_code(),
        Some(&ErrorCode::MissingInputSecret),
        "case nocaptcha_verify_missing_secret"
    );
    assert_eq!(no_secret_transport.take_recorded().len(), 0);

    // Cache divergence: second verify sends a second request instead of replaying from memory.
    let cache_case = case_by_id(&cases, "nocaptcha_verify_cache_replay");
    assert_eq!(cache_case["output"]["http_requests"].as_u64(), Some(1));
    let cache_transport = ScriptedTransport::with_responses(vec![
        Ok(HttpResponse {
            status: 200,
            body: br#"{"success":true}"#.to_vec(),
        }),
        Ok(HttpResponse {
            status: 200,
            body: br#"{"success":false,"error-codes":["timeout-or-duplicate"]}"#.to_vec(),
        }),
    ]);
    let v2_nocache =
        SiteverifyClient::with_default_origin(Arc::clone(&cache_transport)).v2(Some(secret.clone()));
    assert!(v2_nocache.verify_response("cached-token", None).await.is_ok());
    let second = v2_nocache
        .verify_response("cached-token", None)
        .await
        .unwrap_err();
    assert_eq!(
        second.error_code(),
        Some(&ErrorCode::TimeoutOrDuplicate),
        "case nocaptcha_verify_cache_replay"
    );
    assert_eq!(cache_transport.take_recorded().len(), 2);

    // Fail closed on malformed JSON, HTTP 500, HTTP 400, redirect, transport error.
    for (id, resp) in [
        (
            "nocaptcha_verify_malformed_json",
            Ok(HttpResponse {
                status: 200,
                body: b"not json".to_vec(),
            }),
        ),
        (
            "nocaptcha_verify_http_500",
            Ok(HttpResponse {
                status: 500,
                body: br#"{"success":true}"#.to_vec(),
            }),
        ),
        (
            "nocaptcha_verify_http_400",
            Ok(HttpResponse {
                status: 400,
                body: br#"{"success":false}"#.to_vec(),
            }),
        ),
        (
            "nocaptcha_verify_http_302",
            Ok(HttpResponse {
                status: 302,
                body: Vec::new(),
            }),
        ),
        (
            "nocaptcha_verify_connection_error",
            Err(TransportError::Connection),
        ),
    ] {
        let _ = case_by_id(&cases, id);
        let t = ScriptedTransport::with_responses(vec![resp]);
        let v = SiteverifyClient::with_default_origin(t).v2(Some(secret.clone()));
        let err = v.verify_response("tok", None).await.unwrap_err();
        assert_eq!(err.kind(), &V2RejectionKind::InternalError, "case {id}");
        assert_eq!(err.error_code(), Some(&ErrorCode::InternalError), "case {id}");
    }
}

#[test]
fn v3_html_init_js_and_field_match_and_escape() {
    let cases = fixture_cases("v3_html");
    let site_key = SiteKey::new("synthetic-v3-sitekey").unwrap();

    for id in [
        "v3_init_js_default",
        "v3_init_js_custom_locale",
        "v3_init_js_custom_origin",
    ] {
        let c = case_by_id(&cases, id);
        let input = &c["case"];
        let mut builder = html::v3::Scripts::new(&site_key);
        if let Some(origin) = input.get("origin").and_then(Value::as_str) {
            builder = builder.origin(Origin::new(origin).unwrap());
        }
        if let Some(locale) = input.get("locale").and_then(Value::as_str) {
            builder = builder.locale(locale).unwrap();
        }
        let php_html = c["output"].as_str().unwrap();
        assert_eq!(builder.render(), php_html.replace('&', "&amp;"), "case {id}");
    }

    for id in [
        "v3_field_default_name",
        "v3_field_custom_name",
        "v3_field_slash_action",
    ] {
        let c = case_by_id(&cases, id);
        let input = &c["case"];
        let action = input["action"].as_str().unwrap();
        let name = input
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("g-recaptcha-response");
        let fixed_id = format!("{name}-fixedid123456");
        let rendered = html::v3::Field::new(&site_key, action)
            .unwrap()
            .name(name)
            .unwrap()
            .id(&fixed_id)
            .unwrap()
            .render();
        let php_norm = c["output"]["html_normalized"].as_str().unwrap();
        assert_eq!(
            rendered,
            php_norm.replace("<UNIQID>", "fixedid123456"),
            "case {id}"
        );
    }

    let bad_action = case_by_id(&cases, "v3_field_unescaped_action");
    assert_eq!(
        html::v3::Field::new(&site_key, bad_action["case"]["action"].as_str().unwrap()),
        Err(Error::InvalidAction),
        "case v3_field_unescaped_action"
    );

    let bad_name = case_by_id(&cases, "v3_field_unescaped_name");
    assert_eq!(
        html::v3::Field::new(&site_key, "register")
            .unwrap()
            .name(bad_name["case"]["name"].as_str().unwrap()),
        Err(Error::InvalidFieldName),
        "case v3_field_unescaped_name"
    );
}

#[tokio::test]
async fn v3_verify_matches_php_and_enforces_strict_action_and_score() {
    let cases = fixture_cases("v3_verify");
    let secret = SecretKey::new("synthetic-v3-secret").unwrap();
    let ip: IpAddr = "127.0.0.1".parse().unwrap();

    for id in [
        "v3_verify_success_no_action",
        "v3_verify_request_default_origin",
        "v3_verify_request_custom_origin",
        "v3_verify_failure_invalid_token",
        "v3_verify_failure_missing_score",
        "v3_verify_failure_string_true",
        "v3_verify_action_match",
        "v3_verify_action_mismatch",
        "v3_verify_action_missing_in_response",
        "v3_verify_score_zero",
        "v3_verify_score_one",
    ] {
        let c = case_by_id(&cases, id);
        let input = &c["case"];
        let origin = input
            .get("origin")
            .and_then(Value::as_str)
            .map(|o| Origin::new(o).unwrap())
            .unwrap_or_default();
        let status = u16::try_from(input["http_status"].as_u64().unwrap()).unwrap();
        let body = input["http_body"].as_str().unwrap().as_bytes().to_vec();
        let transport = ScriptedTransport::with_responses(vec![Ok(HttpResponse { status, body })]);
        let client = SiteverifyClient::new(Arc::clone(&transport), origin);
        let v3 = client.v3(Some(secret.clone()));

        let action = input.get("action").and_then(Value::as_str);
        let res = v3
            .verify(input["token"].as_str().unwrap(), action, Some(ip))
            .await;
        let php_result = &c["output"]["result"];
        if let Some(expected_score) = php_result.as_f64() {
            let verified = res.unwrap_or_else(|e| panic!("case {id} failed unexpectedly: {e:?}"));
            assert!(
                (verified.score() - expected_score).abs() < f64::EPSILON,
                "case {id}"
            );
        } else {
            assert_eq!(php_result.as_bool(), Some(false), "case {id}");
            assert!(res.is_err(), "case {id}");
        }

        let recorded = transport.take_recorded();
        let php_reqs = c["requests"].as_array().unwrap();
        assert_eq!(recorded.len(), php_reqs.len(), "case {id}");
        assert_eq!(recorded[0].url, php_reqs[0]["uri"].as_str().unwrap(), "case {id}");
        assert_eq!(
            recorded[0].body,
            php_reqs[0]["raw_body"].as_str().unwrap(),
            "case {id}"
        );
    }

    // Strict action equality diverges safely from PHP's loose != and falsy "0".
    for id in ["v3_verify_action_loose_comparison", "v3_verify_action_falsy_zero"] {
        let c = case_by_id(&cases, id);
        let input = &c["case"];
        let t = ScriptedTransport::with_responses(vec![Ok(HttpResponse {
            status: 200,
            body: input["http_body"].as_str().unwrap().as_bytes().to_vec(),
        })]);
        let v3 = SiteverifyClient::with_default_origin(t).v3(Some(secret.clone()));
        let err = v3
            .verify(
                input["token"].as_str().unwrap(),
                input["action"].as_str(),
                Some(ip),
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), &V3RejectionKind::ActionMismatch, "case {id}");
    }

    // Out-of-range and non-numeric scores fail closed.
    for id in ["v3_verify_score_out_of_range", "v3_verify_score_string"] {
        let c = case_by_id(&cases, id);
        let input = &c["case"];
        let t = ScriptedTransport::with_responses(vec![Ok(HttpResponse {
            status: 200,
            body: input["http_body"].as_str().unwrap().as_bytes().to_vec(),
        })]);
        let v3 = SiteverifyClient::with_default_origin(t).v3(Some(secret.clone()));
        let err = v3
            .verify(input["token"].as_str().unwrap(), Some("register"), Some(ip))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), &V3RejectionKind::InternalError, "case {id}");
    }

    // Missing v3 secret fails closed locally.
    let _ = case_by_id(&cases, "v3_verify_empty_secret");
    let no_sec = ScriptedTransport::with_responses(vec![]);
    let v3_no_sec = SiteverifyClient::with_default_origin(Arc::clone(&no_sec)).v3(None);
    let err = v3_no_sec
        .verify("tok-empty-secret", Some("register"), Some(ip))
        .await
        .unwrap_err();
    assert_eq!(
        err.error_code(),
        Some(&ErrorCode::MissingInputSecret),
        "case v3_verify_empty_secret"
    );
    assert_eq!(no_sec.take_recorded().len(), 0);

    // Fail closed on malformed JSON, HTTP 500, redirect, transport error.
    for (id, resp) in [
        (
            "v3_verify_malformed_json",
            Ok(HttpResponse {
                status: 200,
                body: b"not json".to_vec(),
            }),
        ),
        (
            "v3_verify_http_500",
            Ok(HttpResponse {
                status: 500,
                body: br#"{"success":true,"score":0.9}"#.to_vec(),
            }),
        ),
        (
            "v3_verify_http_302",
            Ok(HttpResponse {
                status: 302,
                body: Vec::new(),
            }),
        ),
        ("v3_verify_connection_error", Err(TransportError::Connection)),
    ] {
        let _ = case_by_id(&cases, id);
        let t = ScriptedTransport::with_responses(vec![resp]);
        let v3 = SiteverifyClient::with_default_origin(t).v3(Some(secret.clone()));
        let err = v3.verify("tok", Some("register"), Some(ip)).await.unwrap_err();
        assert_eq!(err.kind(), &V3RejectionKind::InternalError, "case {id}");
    }
}

#[test]
fn shared_siteverify_client_backs_both_v2_and_v3() {
    let transport = ScriptedTransport::with_responses(vec![]);
    let client = SiteverifyClient::with_default_origin(Arc::clone(&transport));
    let _v2 = client.v2(Some(SecretKey::new("synthetic-v2-secret").unwrap()));
    let _v3 = client.v3(Some(SecretKey::new("synthetic-v3-secret").unwrap()));
    // Shared Arc count: local `transport`, `client`, `_v2`, `_v3`.
    assert_eq!(Arc::strong_count(&transport), 4);
}
