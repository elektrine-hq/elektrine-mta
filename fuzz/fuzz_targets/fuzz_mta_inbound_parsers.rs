#![no_main]

use std::collections::HashSet;

use libfuzzer_sys::fuzz_target;

use mta_inbound::auth_headers::{
    decode_rfc2047_address_header, decode_rfc2047_header, is_forged_inbound_auth_results,
    strip_forged_auth_results_from_raw_mime,
};
use mta_inbound::smtp_guard::has_bare_cr_in_cmd_line;

fuzz_target!(|data: &[u8]| {
    let _ = has_bare_cr_in_cmd_line(data);

    let mut domains = HashSet::new();
    domains.insert("elektrine.com".to_string());
    let _ = strip_forged_auth_results_from_raw_mime(data, "mx.elektrine.com", &domains);

    let text = String::from_utf8_lossy(data);
    let _ = decode_rfc2047_header(&text);
    let _ = decode_rfc2047_address_header(&text);
    let _ = is_forged_inbound_auth_results(
        "Authentication-Results",
        &text,
        "mx.elektrine.com",
        &domains,
    );
});
