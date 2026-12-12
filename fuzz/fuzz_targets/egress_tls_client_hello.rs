#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = axp_core::egress::inspect_tls_client_hello(data);
});
