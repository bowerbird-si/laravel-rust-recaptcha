#![no_main]

use laravel_rust_recaptcha_core::{SecretKey, SiteKey, SiteverifyRequest};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = SiteKey::new(s);
        if let Ok(secret) = SecretKey::new(s) {
            let dbg = format!("{secret:?}");
            assert_eq!(dbg, "SecretKey(<redacted>)");
            if let Ok(req) = SiteverifyRequest::new(s) {
                let _ = req.encode_form(&secret);
            }
        }
        let _ = SiteverifyRequest::new(s);
    }
});
