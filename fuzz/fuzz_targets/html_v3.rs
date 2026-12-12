#![no_main]

use laravel_rust_recaptcha_core::{SiteKey, html};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut parts = text.split('\0');
    let a = parts.next().unwrap_or("");
    let b = parts.next().unwrap_or(a);
    let c = parts.next().unwrap_or(b);
    let d = parts.next().unwrap_or(c);

    let site_key = SiteKey::new(a)
        .unwrap_or_else(|_| SiteKey::new("synthetic-v3-sitekey").expect("valid constant"));
    let _ = html::v3::Scripts::new(&site_key)
        .locale(b)
        .map(|sc| sc.nonce(c).render());

    // Always exercise inline JS escaping of arbitrary site_key with a valid action.
    let rendered = html::v3::Field::new(&site_key, "auth/register")
        .expect("valid action")
        .nonce(c)
        .render();
    assert!(rendered.starts_with("<input type=\"hidden\" "));
    assert!(!rendered.contains("'</script>"));

    // Also fuzz action, field name, and explicit element ID independently.
    if let Ok(mut field) = html::v3::Field::new(&site_key, b) {
        if let Ok(f) = field.clone().name(c) {
            field = f;
        }
        if let Ok(f) = field.clone().id(d) {
            field = f;
        }
        let out = field.nonce(a).render();
        assert!(out.starts_with("<input type=\"hidden\" "));
    }
});
