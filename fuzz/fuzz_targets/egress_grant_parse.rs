#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = axp_core::RuntimeCapability::parse_str(s);
        let _ = axp_core::NetConnectTarget::parse(s);
        let _ = axp_core::egress::normalize_request_host(s);
    }
});
