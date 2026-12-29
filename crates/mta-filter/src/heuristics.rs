//! Deterministic structural, authentication, phishing, HTML-obfuscation, and
//! homoglyph/invisible-character heuristics.

use crate::attachments::{parse_unfolded_headers, split_headers_body};
use crate::auth::{AuthSummary, DmarcPolicyKind};
use elektrine_core::canary_trap::scan_text as scan_canary_traps;
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq)]
pub struct HeuristicHit {
    pub symbol: &'static str,
    pub score: f64,
    pub detail: String,
    pub hard_reject: bool,
}

/// Evaluates pre-DATA SMTP envelope heuristics ONLY (SPF verdict, FCrDNS, and
/// HELO/EHLO FQDN sanity). Safe for blind Split-MX before entering `DATA`.
pub fn evaluate_envelope_heuristics(helo: &str, auth: &AuthSummary) -> Vec<HeuristicHit> {
    let mut hits = Vec::new();
    match auth.spf.as_deref() {
        Some("pass") => hits.push(HeuristicHit {
            symbol: "R_SPF_ALLOW",
            score: -0.5,
            detail: "SPF pass".into(),
            hard_reject: false,
        }),
        Some("fail") => hits.push(HeuristicHit {
            symbol: "R_SPF_FAIL",
            score: 4.5,
            detail: "SPF hard fail (-all)".into(),
            hard_reject: false,
        }),
        Some("softfail") => hits.push(HeuristicHit {
            symbol: "R_SPF_SOFTFAIL",
            score: 1.5,
            detail: "SPF softfail (~all)".into(),
            hard_reject: false,
        }),
        _ => {}
    }

    if auth.iprev_pass == Some(false) {
        hits.push(HeuristicHit {
            symbol: "RDNS_NONE",
            score: 2.0,
            detail: "sender IP failed forward-confirmed reverse DNS".into(),
            hard_reject: false,
        });
    }

    let helo_t = helo.trim();
    if helo_t.is_empty()
        || helo_t.eq_ignore_ascii_case("localhost")
        || helo_t.eq_ignore_ascii_case("localhost.localdomain")
        || (!helo_t.contains('.') && !helo_t.starts_with('['))
    {
        hits.push(HeuristicHit {
            symbol: "HFILTER_HELO_BAD",
            score: 2.5,
            detail: format!("invalid or non-FQDN HELO ({helo_t})"),
            hard_reject: false,
        });
    }

    hits
}

/// Evaluates deterministic inbound spam/phishing heuristics using parsed headers,
/// decoded text/HTML content, SMTP metadata, and SPF/DKIM/DMARC verdicts.
pub fn evaluate_inbound_heuristics(
    raw_msg: &[u8],
    helo: &str,
    mail_from: &str,
    auth: &AuthSummary,
    subject_and_body: &str,
    html_snippet: Option<&str>,
) -> Vec<HeuristicHit> {
    let mut hits = Vec::new();
    let (hdr_bytes, _) = split_headers_body(raw_msg);
    let headers = parse_unfolded_headers(hdr_bytes);

    // 1. SPF / DKIM / DMARC policy scoring
    match auth.dmarc.as_deref() {
        Some("pass") => {
            hits.push(HeuristicHit {
                symbol: "DMARC_POLICY_ALLOW",
                score: -1.0,
                detail: "DMARC aligned pass".into(),
                hard_reject: false,
            });
        }
        Some("fail") => match auth.dmarc_policy {
            Some(DmarcPolicyKind::Reject) => {
                hits.push(HeuristicHit {
                    symbol: "DMARC_POLICY_REJECT",
                    score: 15.0,
                    detail: "DMARC alignment failed with p=reject".into(),
                    hard_reject: true,
                });
            }
            Some(DmarcPolicyKind::Quarantine) => {
                hits.push(HeuristicHit {
                    symbol: "DMARC_POLICY_QUARANTINE",
                    score: 6.0,
                    detail: "DMARC alignment failed with p=quarantine".into(),
                    hard_reject: false,
                });
            }
            _ => {
                hits.push(HeuristicHit {
                    symbol: "DMARC_POLICY_SOFTFAIL",
                    score: 2.0,
                    detail: "DMARC alignment failed".into(),
                    hard_reject: false,
                });
            }
        },
        _ => {}
    }

    match auth.spf.as_deref() {
        Some("pass") => hits.push(HeuristicHit {
            symbol: "R_SPF_ALLOW",
            score: -0.5,
            detail: "SPF pass".into(),
            hard_reject: false,
        }),
        Some("fail") => hits.push(HeuristicHit {
            symbol: "R_SPF_FAIL",
            score: 4.5,
            detail: "SPF hard fail (-all)".into(),
            hard_reject: false,
        }),
        Some("softfail") => hits.push(HeuristicHit {
            symbol: "R_SPF_SOFTFAIL",
            score: 1.5,
            detail: "SPF softfail (~all)".into(),
            hard_reject: false,
        }),
        _ => {}
    }

    match auth.dkim.as_deref() {
        Some("pass") => hits.push(HeuristicHit {
            symbol: "R_DKIM_ALLOW",
            score: -0.5,
            detail: "DKIM signature verified".into(),
            hard_reject: false,
        }),
        Some("fail") => hits.push(HeuristicHit {
            symbol: "R_DKIM_REJECT",
            score: 4.0,
            detail: "DKIM signature failed verification".into(),
            hard_reject: false,
        }),
        _ => {}
    }

    if auth.iprev_pass == Some(false) {
        hits.push(HeuristicHit {
            symbol: "RDNS_NONE",
            score: 2.0,
            detail: "sender IP failed forward-confirmed reverse DNS".into(),
            hard_reject: false,
        });
    }

    // 2. HELO sanity
    let helo_t = helo.trim();
    if helo_t.is_empty()
        || helo_t.eq_ignore_ascii_case("localhost")
        || helo_t.eq_ignore_ascii_case("localhost.localdomain")
        || (!helo_t.contains('.') && !helo_t.starts_with('['))
    {
        hits.push(HeuristicHit {
            symbol: "HFILTER_HELO_BAD",
            score: 2.5,
            detail: format!("invalid or non-FQDN HELO ({helo_t})"),
            hard_reject: false,
        });
    }

    // 3. RFC 5322 structural header anomalies
    let from_vals: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k == "from")
        .map(|(_, v)| v.as_str())
        .collect();
    if from_vals.is_empty() {
        hits.push(HeuristicHit {
            symbol: "MISSING_FROM",
            score: 3.5,
            detail: "missing From header".into(),
            hard_reject: false,
        });
    } else if from_vals.len() > 1 {
        hits.push(HeuristicHit {
            symbol: "MULTIPLE_FROM",
            score: 6.0,
            detail: "multiple From headers (RFC 5322 violation)".into(),
            hard_reject: false,
        });
    }

    if !headers.iter().any(|(k, _)| k == "message-id") {
        hits.push(HeuristicHit {
            symbol: "MISSING_MID",
            score: 2.0,
            detail: "missing Message-ID header".into(),
            hard_reject: false,
        });
    }
    if !headers.iter().any(|(k, _)| k == "date") {
        hits.push(HeuristicHit {
            symbol: "MISSING_DATE",
            score: 1.5,
            detail: "missing Date header".into(),
            hard_reject: false,
        });
    }

    // Display-name email spoofing: `From: "ceo@bank.com" <attacker@evil.xyz>`
    if let Some(from_hdr) = from_vals.first()
        && let Some((disp, addr_part)) = from_hdr.split_once('<')
    {
        let disp_lc = disp.to_ascii_lowercase();
        let addr_lc = addr_part
            .split('>')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if disp_lc.contains('@') && !addr_lc.is_empty() && !disp_lc.contains(&addr_lc) {
            hits.push(HeuristicHit {
                symbol: "SPOOF_DISPLAY_NAME_EMAIL",
                score: 5.0,
                detail: "From display name embeds a different email address".into(),
                hard_reject: false,
            });
        }
    }

    // Reply-To domain mismatch when authentication failed or absent
    if auth.dmarc.as_deref() != Some("pass")
        && let (Some(from_dom), Some(reply_dom)) = (
            extract_header_domain(from_vals.first().copied().unwrap_or("")),
            headers
                .iter()
                .find(|(k, _)| k == "reply-to")
                .and_then(|(_, v)| extract_header_domain(v)),
        )
        && from_dom != reply_dom
        && is_freemail_domain(&reply_dom)
    {
        hits.push(HeuristicHit {
            symbol: "FREEMAIL_REPLYTO_MISMATCH",
            score: 3.0,
            detail: format!("Reply-To freemail ({reply_dom}) differs from From ({from_dom})"),
            hard_reject: false,
        });
    }

    // Envelope From vs Header From mismatch without DKIM/DMARC pass
    if auth.dmarc.as_deref() != Some("pass")
        && !mail_from.is_empty()
        && let (Some(env_dom), Some(hdr_dom)) = (
            extract_header_domain(mail_from),
            extract_header_domain(from_vals.first().copied().unwrap_or("")),
        )
        && env_dom != hdr_dom
        && auth.dkim.as_deref() != Some("pass")
    {
        hits.push(HeuristicHit {
            symbol: "FORGED_SENDER",
            score: 2.0,
            detail: format!("envelope sender {env_dom} != From {hdr_dom} without DKIM"),
            hard_reject: false,
        });
    }

    // 4. Homoglyph / invisible Unicode obfuscation (reuses elektrine-core canary_trap!)
    let canary = scan_canary_traps(subject_and_body);
    if canary.invisible_chars >= 12 || canary.homoglyphs >= 4 {
        hits.push(HeuristicHit {
            symbol: "UNICODE_OBFUSCATION_SPOOF",
            score: 4.5,
            detail: format!(
                "obfuscated Unicode ({} invisible, {} mixed-script homoglyphs)",
                canary.invisible_chars, canary.homoglyphs
            ),
            hard_reject: false,
        });
    }

    // 5. HTML obfuscation & phishing anchor-domain mismatch
    if let Some(html) = html_snippet {
        evaluate_html_heuristics(html, &mut hits);
    }

    // 6. IP-literal URLs (`http://203.0.113.5/login`)
    if contains_ip_literal_url(subject_and_body) {
        hits.push(HeuristicHit {
            symbol: "URI_IP_LITERAL",
            score: 4.5,
            detail: "body contains direct IP-address URL".into(),
            hard_reject: false,
        });
    }

    hits
}

/// Evaluates local-only outbound abuse/phishing guardrails (zero DNS lookups).
pub fn evaluate_outbound_heuristics(subject_and_body: &str, html_snippet: Option<&str>) -> Vec<HeuristicHit> {
    let mut hits = Vec::new();
    if contains_ip_literal_url(subject_and_body) {
        hits.push(HeuristicHit {
            symbol: "OUTBOUND_URI_IP_LITERAL",
            score: 5.0,
            detail: "outbound message links directly to raw IP URL".into(),
            hard_reject: false,
        });
    }
    if let Some(html) = html_snippet {
        let end = floor_char_boundary(html, 128 * 1024);
        let lower_html = Zeroizing::new(html[..end].to_ascii_lowercase());
        if has_anchor_domain_mismatch(&lower_html) {
            hits.push(HeuristicHit {
                symbol: "OUTBOUND_PHISH_ANCHOR_MISMATCH",
                score: 6.0,
                detail: "outbound HTML anchor display URL mismatches href target".into(),
                hard_reject: false,
            });
        }
    }
    let lower = Zeroizing::new(subject_and_body.to_ascii_lowercase());
    let phish_signals = [
        "verify your account immediately",
        "your account has been suspended",
        "enter your seed phrase",
        "confirm your wallet recovery phrase",
        "urgent wire transfer",
    ]
    .iter()
    .filter(|p| lower.contains(**p))
    .count();
    if phish_signals >= 2 {
        hits.push(HeuristicHit {
            symbol: "OUTBOUND_PHISHING_TEMPLATE",
            score: 8.0,
            detail: "outbound message matches credential/seed-phrase phishing template".into(),
            hard_reject: false,
        });
    }
    hits
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn evaluate_html_heuristics(html: &str, hits: &mut Vec<HeuristicHit>) {
    let end = floor_char_boundary(html, 128 * 1024);
    let lower = Zeroizing::new(html[..end].to_ascii_lowercase());

    // Hidden text spam-poisoning (`display:none`, `font-size:0`, `opacity:0`)
    let hidden_count = lower.matches("display:none").count()
        + lower.matches("display: none").count()
        + lower.matches("font-size:0").count()
        + lower.matches("font-size: 0").count()
        + lower.matches("visibility:hidden").count();
    if hidden_count >= 3 {
        hits.push(HeuristicHit {
            symbol: "HTML_HIDDEN_TEXT",
            score: 3.0,
            detail: format!("HTML contains {hidden_count} hidden text blocks"),
            hard_reject: false,
        });
    }

    // Embedded `<form action="http...">` credential harvesting inside email
    if lower.contains("<form") && (lower.contains("type=\"password\"") || lower.contains("type='password'")) {
        hits.push(HeuristicHit {
            symbol: "HTML_PASSWORD_FORM",
            score: 7.5,
            detail: "HTML email embeds a password submission form".into(),
            hard_reject: false,
        });
    }

    // Classic phishing: visible link text shows `https://paypal.com` while href goes to `evil.xyz`
    if has_anchor_domain_mismatch(&lower) {
        hits.push(HeuristicHit {
            symbol: "PHISH_ANCHOR_DOMAIN_MISMATCH",
            score: 6.0,
            detail: "HTML link text advertises a different domain than href target".into(),
            hard_reject: false,
        });
    }
}

fn has_anchor_domain_mismatch(lower_html: &str) -> bool {
    let mut pos = 0usize;
    let mut checked = 0usize;
    while let Some(rel) = lower_html[pos..].find("<a ") {
        if checked >= 32 {
            break;
        }
        checked += 1;
        let start = pos + rel;
        let Some(tag_end_rel) = lower_html[start..].find('>') else {
            break;
        };
        let tag = &lower_html[start..start + tag_end_rel];
        let body_start = start + tag_end_rel + 1;
        let Some(close_rel) = lower_html[body_start..].find("</a>") else {
            pos = body_start;
            continue;
        };
        let visible = lower_html[body_start..body_start + close_rel].trim();
        if let Some(href_dom) = extract_href_domain(tag)
            && let Some(vis_dom) = extract_visible_url_domain(visible)
            && !domains_related(&href_dom, &vis_dom)
        {
            return true;
        }
        pos = body_start + close_rel + 4;
    }
    false
}

fn extract_href_domain(tag: &str) -> Option<String> {
    let idx = tag.find("href=")?;
    let rest = tag[idx + 5..].trim_start();
    let quote = rest.as_bytes().first().copied()?;
    let url = if quote == b'"' || quote == b'\'' {
        rest[1..].split(quote as char).next()?
    } else {
        rest.split_whitespace().next()?
    };
    extract_url_host(url)
}

fn extract_visible_url_domain(visible: &str) -> Option<String> {
    let trimmed = visible.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        extract_url_host(trimmed)
    } else {
        None
    }
}

fn extract_url_host(url: &str) -> Option<String> {
    let after = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let host = after
        .split(['/', '?', '#', ':'])
        .next()?
        .trim_end_matches('.');
    if host.contains('.') && host.len() >= 4 {
        Some(host.to_ascii_lowercase())
    } else {
        None
    }
}

fn domains_related(a: &str, b: &str) -> bool {
    a == b || a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}"))
}

fn contains_ip_literal_url(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    for scheme in ["http://", "https://"] {
        let mut pos = 0usize;
        while let Some(rel) = lower[pos..].find(scheme) {
            let start = pos + rel + scheme.len();
            let host = lower[start..]
                .split(['/', '?', '#', ':', ' ', '\t', '\r', '\n', '"', '\'', '<', '>'])
                .next()
                .unwrap_or("");
            if host.parse::<std::net::Ipv4Addr>().is_ok() {
                return true;
            }
            pos = start;
        }
    }
    false
}

fn extract_header_domain(val: &str) -> Option<String> {
    let addr = if let Some((_, after)) = val.rsplit_once('<') {
        after.split('>').next().unwrap_or(after)
    } else {
        val
    };
    let (_, dom) = addr.trim().rsplit_once('@')?;
    let cleaned = dom
        .trim()
        .trim_matches(|c: char| matches!(c, '>' | '"' | '\'' | ';' | ','))
        .to_ascii_lowercase();
    if cleaned.contains('.') {
        Some(cleaned)
    } else {
        None
    }
}

fn is_freemail_domain(dom: &str) -> bool {
    matches!(
        dom,
        "gmail.com"
            | "yahoo.com"
            | "hotmail.com"
            | "outlook.com"
            | "aol.com"
            | "mail.ru"
            | "yandex.ru"
            | "protonmail.com"
            | "proton.me"
            | "icloud.com"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_dmarc_reject_display_spoof_and_phishing_html() {
        let raw = b"From: \"security@paypal.com\" <attacker@evil.xyz>\r\n\
                    Reply-To: dropbox-stealer@gmail.com\r\n\
                    Subject: Urgent account alert\r\n\r\n\
                    Visit http://203.0.113.55/verify\r\n";
        let html = r#"<html><form action="https://evil.xyz/steal"><input type="password"></form><a href="https://evil.xyz/x">https://paypal.com/verify</a></html>"#;
        let auth = AuthSummary {
            spf: Some("fail".into()),
            dkim: Some("fail".into()),
            dmarc: Some("fail".into()),
            dmarc_policy: Some(DmarcPolicyKind::Reject),
            dkim_domains: vec![],
            iprev_pass: Some(false),
        };
        let hits = evaluate_inbound_heuristics(
            raw,
            "localhost",
            "bounce@evil.xyz",
            &auth,
            "Urgent account alert http://203.0.113.55/verify",
            Some(html),
        );
        let syms: Vec<&str> = hits.iter().map(|h| h.symbol).collect();
        assert!(syms.contains(&"DMARC_POLICY_REJECT"));
        assert!(syms.contains(&"SPOOF_DISPLAY_NAME_EMAIL"));
        assert!(syms.contains(&"HTML_PASSWORD_FORM"));
        assert!(syms.contains(&"PHISH_ANCHOR_DOMAIN_MISMATCH"));
        assert!(syms.contains(&"URI_IP_LITERAL"));
        assert!(hits.iter().any(|h| h.hard_reject));
    }

    #[test]
    fn evaluate_html_heuristics_handles_multibyte_utf8_straddling_128kib() {
        let mut html = " ".repeat(128 * 1024 - 1);
        html.push('€'); // 3-byte UTF-8 char straddling the 128 KiB boundary
        html.push_str("<html></html>");
        let mut hits = Vec::new();
        evaluate_html_heuristics(&html, &mut hits);
        assert!(hits.is_empty());
    }

    #[test]
    fn outbound_anchor_domain_mismatch_is_case_insensitive() {
        let html = r#"<HTML><BODY><A HREF="https://evil.example/steal">https://bank.example/login</A></BODY></HTML>"#;
        let hits = evaluate_outbound_heuristics("Please log in", Some(html));
        assert!(
            hits.iter().any(|h| h.symbol == "OUTBOUND_PHISH_ANCHOR_MISMATCH"),
            "uppercase anchor tag must trigger outbound mismatch heuristic, got {hits:?}"
        );
    }
}
