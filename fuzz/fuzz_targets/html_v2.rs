#![no_main]

use laravel_rust_recaptcha_core::{Origin, SiteKey, html};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut parts = text.split('\0');
    let a = parts.next().unwrap_or("");
    let b = parts.next().unwrap_or(a);
    let c = parts.next().unwrap_or(b);

    let origin = Origin::default();
    let _ = html::v2::js_link(&origin, Some(a), Some(b));
    let _ = html::v2::Scripts::new().lang(a);
    let _ = html::v2::Scripts::new().explicit_callback(a);
    let _ = html::v2::Scripts::new().nonce(a).render();

    if let Ok(key) = SiteKey::new("synthetic-v2-sitekey") {
        // Independent attribute name/value fuzzing so value escaping is always reached.
        let _ = html::v2::Widget::new(&key).attr(a, b).map(|w| w.render());
        let w = html::v2::Widget::new(&key)
            .attr("data-theme", b)
            .expect("valid attr name")
            .render();
        assert!(!w.contains("<script"));

        // Independent form_id vs button text and nonce so text escaping is always reached.
        if let Ok(btn) = html::v2::SubmitButton::new(&key, a) {
            let rendered = btn.text(b).nonce(c).render();
            assert!(!rendered.contains("<span><script"));
        }
        let fixed_btn = html::v2::SubmitButton::new(&key, "contact-form")
            .expect("valid form id")
            .text(b)
            .nonce(c)
            .render();
        assert!(!fixed_btn.contains("<span><script"));
    }
});
