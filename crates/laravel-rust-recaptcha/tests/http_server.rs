//! Mock HTTP server tests for `RecaptchaClient` and `ReqwestTransport`.
//!
//! Uses a local loopback TCP listener (never contacts Google) with synthetic keys to verify wire
//! formatting, shared HTTP client behavior across v2 and v3, redirect refusal, body size capping,
//! timeouts, truncated connections, and fail-closed JSON parsing.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use laravel_rust_recaptcha::{
    ErrorCode, HttpRequest, MAX_RESPONSE_BYTES, Origin, RecaptchaClient, RecaptchaConfig, ReqwestTransport,
    SecretKey, SecretKeySetting, SiteKey, SiteverifyRequest, Transport, TransportError, V2RejectionKind,
    V3RejectionKind,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct CapturedHttp {
    request_line: String,
    headers: Vec<(String, String)>,
    body: String,
}

enum MockReply {
    Json(u16, String),
    Redirect(String),
    RawBytes(Vec<u8>),
    StallThenClose(Duration),
    TruncatedClose,
    OversizedBody(usize),
}

async fn spawn_mock_server(
    replies: Vec<MockReply>,
) -> (String, Arc<Mutex<Vec<CapturedHttp>>>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let hit_count = Arc::new(AtomicUsize::new(0));
    let queue = Arc::new(Mutex::new(replies));

    let captured_bg = Arc::clone(&captured);
    let hits_bg = Arc::clone(&hit_count);
    let queue_bg = Arc::clone(&queue);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let captured = Arc::clone(&captured_bg);
            let hits = Arc::clone(&hits_bg);
            let queue = Arc::clone(&queue_bg);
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
                let header_text = String::from_utf8_lossy(&buf[..header_end - 4]).into_owned();
                let mut lines = header_text.lines();
                let request_line = lines.next().unwrap_or_default().to_owned();
                let mut headers = Vec::new();
                let mut content_len = 0usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let k_low = k.trim().to_ascii_lowercase();
                        let v_trim = v.trim().to_owned();
                        if k_low == "content-length" {
                            content_len = v_trim.parse().unwrap_or(0);
                        }
                        headers.push((k_low, v_trim));
                    }
                }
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
                captured.lock().unwrap().push(CapturedHttp {
                    request_line,
                    headers,
                    body,
                });
                hits.fetch_add(1, Ordering::SeqCst);

                let reply = {
                    let mut q = queue.lock().unwrap();
                    if q.is_empty() {
                        MockReply::Json(500, r#"{"success":false}"#.to_owned())
                    } else {
                        q.remove(0)
                    }
                };

                match reply {
                    MockReply::Json(status, body) => {
                        let resp = format!(
                            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    MockReply::Redirect(location) => {
                        let resp = format!(
                            "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    MockReply::RawBytes(bytes) => {
                        let _ = stream.write_all(&bytes).await;
                    }
                    MockReply::StallThenClose(delay) => {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{\"succ",
                            )
                            .await;
                        tokio::time::sleep(delay).await;
                    }
                    MockReply::TruncatedClose => {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{\"success\":",
                            )
                            .await;
                    }
                    MockReply::OversizedBody(len) => {
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(header.as_bytes()).await;
                        let prefix = br#"{"success":true,"pad":""#;
                        let _ = stream.write_all(prefix).await;
                        let chunk = vec![b'a'; 4096];
                        let mut sent = prefix.len();
                        while sent < len {
                            let n = chunk.len().min(len - sent);
                            if stream.write_all(&chunk[..n]).await.is_err() {
                                break;
                            }
                            sent += n;
                        }
                    }
                }
            });
        }
    });

    (format!("http://{addr}/recaptcha"), captured, hit_count)
}

fn test_config(origin: String) -> RecaptchaConfig {
    let mut cfg = RecaptchaConfig::default();
    cfg.v2_sitekey = Some(SiteKey::new("synthetic-v2-sitekey").unwrap());
    cfg.v2_secret = SecretKeySetting::Set(SecretKey::new("synthetic-v2-secret").unwrap());
    cfg.v3_sitekey = Some(SiteKey::new("synthetic-v3-sitekey").unwrap());
    cfg.v3_secret = SecretKeySetting::Set(SecretKey::new("synthetic-v3-secret").unwrap());
    cfg.origin = origin;
    cfg.connect_timeout = Duration::from_secs(2).into();
    cfg.timeout = Duration::from_secs(2).into();
    cfg.total_timeout = Duration::from_secs(2).into();
    cfg
}

#[tokio::test]
async fn shared_client_verifies_v2_and_v3_over_loopback_mock_server() {
    let (origin, captured, hits) = spawn_mock_server(vec![
        MockReply::Json(
            200,
            r#"{"success":true,"challenge_ts":"2026-12-12T00:00:00Z","hostname":"example.test"}"#.to_owned(),
        ),
        MockReply::Json(
            200,
            r#"{"success":true,"score":0.85,"action":"register","hostname":"example.test"}"#.to_owned(),
        ),
    ])
    .await;

    let client = RecaptchaClient::new(test_config(origin)).unwrap();
    let ip: IpAddr = "198.51.100.10".parse().unwrap();

    let v2 = client.verify_v2("valid-v2-token", Some(ip)).await.unwrap();
    assert!(v2.is_success());
    assert_eq!(v2.hostname(), Some("example.test"));

    let v3 = client
        .verify_v3_score("valid-v3-token", "register", 0.5, Some(ip))
        .await
        .unwrap();
    assert!((v3.score() - 0.85).abs() < f64::EPSILON);
    assert_eq!(v3.action(), Some("register"));

    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let reqs = captured.lock().unwrap();
    assert_eq!(reqs[0].request_line, "POST /recaptcha/api/siteverify HTTP/1.1");
    assert_eq!(
        reqs[0].body,
        "secret=synthetic-v2-secret&response=valid-v2-token&remoteip=198.51.100.10"
    );
    assert!(
        reqs[0]
            .headers
            .iter()
            .any(|(k, v)| k == "content-type" && v == "application/x-www-form-urlencoded")
    );
    assert!(
        reqs[0]
            .headers
            .iter()
            .any(|(k, v)| k == "accept" && v == "application/json")
    );
    assert_eq!(
        reqs[1].body,
        "secret=synthetic-v3-secret&response=valid-v3-token&remoteip=198.51.100.10"
    );
}

#[tokio::test]
async fn redirect_is_not_followed_and_fails_closed() {
    let (dest_origin, _dest_captured, dest_hits) =
        spawn_mock_server(vec![MockReply::Json(200, r#"{"success":true}"#.to_owned())]).await;
    let dest_url = format!("{dest_origin}/api/siteverify");

    let (origin, _captured, hits) = spawn_mock_server(vec![
        MockReply::Redirect(dest_url),
        MockReply::Json(200, r#"{"success":true}"#.to_owned()),
    ])
    .await;

    let client = RecaptchaClient::new(test_config(origin)).unwrap();
    let err = client.verify_v2("tok-redir", None).await.unwrap_err();
    assert_eq!(err.kind(), &V2RejectionKind::InternalError);
    assert_eq!(err.error_code(), Some(&ErrorCode::InternalError));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        dest_hits.load(Ordering::SeqCst),
        0,
        "redirect target must never receive the secret-bearing request"
    );
}

#[tokio::test]
async fn transport_refuses_requests_outside_its_configured_origin() {
    let (other_origin, _other_captured, other_hits) =
        spawn_mock_server(vec![MockReply::Json(200, r#"{"success":true}"#.to_owned())]).await;
    let cfg = RecaptchaConfig::default();
    let google = Origin::default();
    let transport = ReqwestTransport::from_config(&cfg, &google).unwrap();

    let secret = SecretKey::new("synthetic-v2-secret").unwrap();
    let body = SiteverifyRequest::new("tok-other").unwrap().encode_form(&secret);
    let evil_req = HttpRequest::post_form(format!("{other_origin}/api/siteverify"), body);
    let err = transport.post_form(evil_req).await.unwrap_err();
    assert_eq!(err, TransportError::DisallowedEndpoint);
    assert_eq!(
        other_hits.load(Ordering::SeqCst),
        0,
        "unexpected endpoint must never receive any bytes"
    );
}

#[tokio::test]
async fn non_200_and_truncated_and_oversized_bodies_fail_closed() {
    let (origin, _captured, hits) = spawn_mock_server(vec![
        MockReply::Json(500, r#"{"success":true}"#.to_owned()),
        MockReply::Json(
            400,
            r#"{"success":true,"score":0.9,"action":"register"}"#.to_owned(),
        ),
        MockReply::TruncatedClose,
        MockReply::OversizedBody(MAX_RESPONSE_BYTES + 16 * 1024),
        MockReply::RawBytes(
            b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nnot json".to_vec(),
        ),
    ])
    .await;

    let client = RecaptchaClient::new(test_config(origin)).unwrap();

    assert_eq!(
        client.verify_v2("t1", None).await.unwrap_err().kind(),
        &V2RejectionKind::InternalError
    );
    assert_eq!(
        client
            .verify_v3("t2", Some("register"), None)
            .await
            .unwrap_err()
            .kind(),
        &V3RejectionKind::InternalError
    );
    assert_eq!(
        client.verify_v2("t3", None).await.unwrap_err().kind(),
        &V2RejectionKind::InternalError
    );
    assert_eq!(
        client.verify_v2("t4", None).await.unwrap_err().kind(),
        &V2RejectionKind::InternalError
    );
    assert_eq!(
        client.verify_v2("t5", None).await.unwrap_err().kind(),
        &V2RejectionKind::InternalError
    );
    assert_eq!(hits.load(Ordering::SeqCst), 5);
}

#[tokio::test]
async fn stalled_response_fails_closed_at_timeout_budget() {
    let (origin, _captured, _hits) =
        spawn_mock_server(vec![MockReply::StallThenClose(Duration::from_secs(5))]).await;

    let mut cfg = test_config(origin);
    cfg.connect_timeout = Duration::from_millis(200).into();
    cfg.timeout = Duration::from_millis(250).into();
    cfg.total_timeout = Duration::from_millis(250).into();
    let client = RecaptchaClient::new(cfg).unwrap();

    let started = std::time::Instant::now();
    let err = client.verify_v2("t-stall", None).await.unwrap_err();
    let elapsed = started.elapsed();
    assert_eq!(err.kind(), &V2RejectionKind::InternalError);
    assert!(elapsed < Duration::from_secs(2), "took too long: {elapsed:?}");
}

#[tokio::test]
async fn duplicate_key_and_deeply_nested_replies_fail_closed_over_http() {
    let deep = format!(r#"{{"success":true,"a":{}{}}}"#, "[".repeat(160), "]".repeat(160));
    let (origin, _captured, _hits) = spawn_mock_server(vec![
        MockReply::Json(200, r#"{"success":false,"success":true}"#.to_owned()),
        MockReply::Json(200, deep),
    ])
    .await;

    let client = RecaptchaClient::new(test_config(origin)).unwrap();
    assert_eq!(
        client.verify_v2("t-dup", None).await.unwrap_err().kind(),
        &V2RejectionKind::InternalError
    );
    assert_eq!(
        client.verify_v2("t-deep", None).await.unwrap_err().kind(),
        &V2RejectionKind::InternalError
    );
}
