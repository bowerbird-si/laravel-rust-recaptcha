#![no_main]

use laravel_rust_recaptcha_core::{Origin, is_allowed_endpoint, is_loopback_endpoint};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let allowed = is_allowed_endpoint(s);
        let parsed = Origin::new(s);
        assert_eq!(allowed, parsed.is_ok());
        if let Ok(origin) = parsed {
            assert!(origin.as_str().starts_with("https://") || origin.is_loopback());
            if origin.is_loopback() {
                assert!(is_loopback_endpoint(origin.as_str()));
            }
        }
    }
});
