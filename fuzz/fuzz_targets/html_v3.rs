#![no_main]

use laravel_rust_recaptcha_core::{SiteKey, html};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let site_key = SiteKey::new(s)
        .unwrap_or_else(|_| SiteKey::new("synthetic-v3-sitekey").expect("valid constant"));
    let _ = html::v3::Scripts::new(&site_key)
        .locale(s)
        .map(|sc| sc.nonce(s).render());
    if let Ok(field) = html::v3::Field::new(&site_key, s) {
        let rendered = field.nonce(s).render();
        assert!(rendered.starts_with("<input type=\"hidden\" "));
    }
});
