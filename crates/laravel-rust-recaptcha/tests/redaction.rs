//! Ensures secrets, tokens, expected actions, and unknown error codes never appear in tracing
//! events or `Debug` output.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use laravel_rust_recaptcha::{RecaptchaClient, RecaptchaConfig, SecretKey, SecretKeySetting, SiteKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

#[derive(Default, Clone)]
struct LogCapture {
    lines: Arc<Mutex<Vec<String>>>,
}

impl LogCapture {
    fn snapshot(&self) -> String {
        self.lines.lock().unwrap().join("\n")
    }
}

struct LineVisitor(String);

impl Visit for LineVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.0.push_str(&format!(" {}={value:?}", field.name()));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.push_str(&format!(" {}={value}", field.name()));
    }
}

impl Subscriber for LogCapture {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut visitor = LineVisitor(event.metadata().target().to_owned());
        event.record(&mut visitor);
        self.lines.lock().unwrap().push(visitor.0);
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

#[tokio::test]
async fn secrets_tokens_and_unknown_codes_never_appear_in_logs() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        for body in [
            r#"{"success":true}"#,
            r#"{"success":false,"error-codes":["secret-unknown-marker"]}"#,
            r#"{"success":true,"score":0.9,"action":"wrong-action"}"#,
        ] {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let capture = LogCapture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());

    let mut cfg = RecaptchaConfig::default();
    cfg.v2_sitekey = Some(SiteKey::new("synthetic-v2-sitekey").unwrap());
    cfg.v2_secret = SecretKeySetting::Set(SecretKey::new("SENTINEL_V2_SECRET").unwrap());
    cfg.v3_sitekey = Some(SiteKey::new("synthetic-v3-sitekey").unwrap());
    cfg.v3_secret = SecretKeySetting::Set(SecretKey::new("SENTINEL_V3_SECRET").unwrap());
    cfg.origin = format!("http://{addr}/recaptcha");
    cfg.connect_timeout = Duration::from_secs(2).into();
    cfg.timeout = Duration::from_secs(2).into();
    cfg.total_timeout = Duration::from_secs(2).into();
    let client = RecaptchaClient::new(cfg).unwrap();

    let _ = client.verify_v2("SENTINEL_V2_TOKEN_PASS", None).await;
    let _ = client.verify_v2("SENTINEL_V2_TOKEN_FAIL", None).await;
    let _ = client
        .verify_v3("SENTINEL_V3_TOKEN", Some("SENTINEL_ACTION"), None)
        .await;

    let logs = capture.snapshot();
    for forbidden in [
        "SENTINEL_V2_SECRET",
        "SENTINEL_V3_SECRET",
        "SENTINEL_V2_TOKEN_PASS",
        "SENTINEL_V2_TOKEN_FAIL",
        "SENTINEL_V3_TOKEN",
        "SENTINEL_ACTION",
        "secret-unknown-marker",
    ] {
        assert!(
            !logs.contains(forbidden),
            "forbidden value `{forbidden}` leaked into logs:\n{logs}"
        );
    }
}
