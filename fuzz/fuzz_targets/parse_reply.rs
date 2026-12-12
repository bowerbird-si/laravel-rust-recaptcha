#![no_main]

use laravel_rust_recaptcha_core::{SiteverifyResponse, V2Expectations, V3Expectations};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(resp) = SiteverifyResponse::parse(200, data) {
        if resp.is_success() {
            assert!(resp.error_codes().is_empty());
        }
        if let Some(score) = resp.score() {
            assert!(score.is_finite() && (0.0..=1.0).contains(&score));
        }
        let _ = resp.clone().check_v2(&V2Expectations::new().hostname("example.test"));
        let _ = resp.check_v3(
            &V3Expectations::new()
                .action("register")
                .min_score(0.5)
                .hostname("example.test"),
        );
    }
});
