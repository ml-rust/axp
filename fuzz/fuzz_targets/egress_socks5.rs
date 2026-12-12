#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = axp_core::egress::parse_socks5_greeting(data);
    let _ = axp_core::egress::parse_socks5_auth(data);
    let _ = axp_core::egress::parse_socks5_request(data);
});
