#![no_main]

use laravel_rust_recaptcha_core::{Origin, SiteKey, html};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let origin = Origin::default();
    let _ = html::v2::js_link(&origin, Some(s), Some(s));
    let _ = html::v2::Scripts::new().lang(s);
    let _ = html::v2::Scripts::new().explicit_callback(s);
    let _ = html::v2::Scripts::new().nonce(s).render();

    if let Ok(key) = SiteKey::new("synthetic-v2-sitekey") {
        let _ = html::v2::Widget::new(&key).attr(s, s).map(|w| w.render());
        if let Ok(btn) = html::v2::SubmitButton::new(&key, s) {
            let rendered = btn.text(s).nonce(s).render();
            assert!(!rendered.contains("<span><script"));
        }
    }
});
