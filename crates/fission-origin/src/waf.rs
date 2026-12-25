//! Local L7 WAF executed strictly AFTER `m-of-m` XOR recombination on the
//! customer's own origin, so edges never inspect plaintext payloads.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WafVerdict {
    pub rule: &'static str,
    pub detail: &'static str,
}

const SQLI_PATTERNS: &[(&str, &str)] = &[
    ("union select", "sqli_union_select"),
    ("union all select", "sqli_union_select"),
    ("' or '1'='1", "sqli_tautology"),
    ("\" or \"1\"=\"1", "sqli_tautology"),
    ("' or 1=1", "sqli_tautology"),
    ("; drop table", "sqli_drop_table"),
    ("; delete from", "sqli_delete"),
    ("information_schema.tables", "sqli_schema_probe"),
    ("pg_sleep(", "sqli_time_blind"),
    ("benchmark(", "sqli_time_blind"),
];

const XSS_PATTERNS: &[(&str, &str)] = &[
    ("<script", "xss_script_tag"),
    ("javascript:", "xss_js_uri"),
    ("onerror=", "xss_event_handler"),
    ("onload=", "xss_event_handler"),
    ("document.cookie", "xss_cookie_theft"),
];

const TRAVERSAL_PATTERNS: &[(&str, &str)] = &[
    ("../", "path_traversal"),
    ("..\\", "path_traversal"),
    ("%2e%2e%2f", "path_traversal_encoded"),
    ("%2e%2e/", "path_traversal_encoded"),
    ("/etc/passwd", "lfi_etc_passwd"),
];

/// Inspect a recombined HTTP request (path, headers, body).
/// Returns `Ok(())` if clean or `Err(WafVerdict)` if blocked.
pub fn inspect_request(
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    max_body_bytes: usize,
) -> Result<(), WafVerdict> {
    if body.len() > max_body_bytes {
        return Err(WafVerdict {
            rule: "body_too_large",
            detail: "recombined request body exceeds configured limit",
        });
    }
    if path.contains('\0') || path.contains('\r') || path.contains('\n') {
        return Err(WafVerdict {
            rule: "invalid_path_control_char",
            detail: "path contains null or CRLF",
        });
    }

    let path_lower = path.to_ascii_lowercase();
    for &(pat, rule) in TRAVERSAL_PATTERNS {
        if path_lower.contains(pat) {
            return Err(WafVerdict {
                rule,
                detail: "path traversal or local file probe detected",
            });
        }
    }
    if let Some(verdict) = scan_text(&path_lower) {
        return Err(verdict);
    }

    for (k, v) in headers {
        if k.contains('\0') || v.contains('\0') {
            return Err(WafVerdict {
                rule: "header_null_byte",
                detail: "null byte in header",
            });
        }
        let lower_k = k.to_ascii_lowercase();
        if matches!(lower_k.as_str(), "referer" | "user-agent" | "x-custom-query") {
            let v_lower = v.to_ascii_lowercase();
            if let Some(verdict) = scan_text(&v_lower) {
                return Err(verdict);
            }
        }
    }

    if !body.is_empty() && body.len() <= 512 * 1024 {
        let body_lower = String::from_utf8_lossy(body).to_ascii_lowercase();
        if let Some(verdict) = scan_text(&body_lower) {
            return Err(verdict);
        }
    }

    Ok(())
}

fn scan_text(lower: &str) -> Option<WafVerdict> {
    for &(pat, rule) in SQLI_PATTERNS {
        if lower.contains(pat) {
            return Some(WafVerdict {
                rule,
                detail: "SQL injection pattern detected after XOR recombination",
            });
        }
    }
    for &(pat, rule) in XSS_PATTERNS {
        if lower.contains(pat) {
            return Some(WafVerdict {
                rule,
                detail: "XSS payload pattern detected after XOR recombination",
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_normal_json_login() {
        let res = inspect_request(
            "/api/login",
            &[("content-type".into(), "application/json".into())],
            br#"{"email":"alice@example.com","password":"correct horse battery staple"}"#,
            1024 * 1024,
        );
        assert!(res.is_ok());
    }

    #[test]
    fn blocks_sqli_xss_and_traversal_after_recombination() {
        let sqli = inspect_request(
            "/api/items?q=1' OR '1'='1",
            &[],
            b"",
            1024 * 1024,
        );
        assert_eq!(sqli.unwrap_err().rule, "sqli_tautology");

        let xss = inspect_request(
            "/api/comment",
            &[],
            br#"{"text":"<script>alert(1)</script>"}"#,
            1024 * 1024,
        );
        assert_eq!(xss.unwrap_err().rule, "xss_script_tag");

        let trav = inspect_request("/api/files/../../etc/passwd", &[], b"", 1024 * 1024);
        assert_eq!(trav.unwrap_err().rule, "path_traversal");
    }
}
