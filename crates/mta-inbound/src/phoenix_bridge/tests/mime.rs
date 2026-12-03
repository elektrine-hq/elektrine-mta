use super::*;

#[test]
fn extracts_multipart_attachments_and_pgp_mime_parts() {
    let raw = b"From: Alice <alice@example.org>\r\n\
To: Bob <bob@elektrine.com>\r\n\
Subject: Quarterly\r\n Report\r\n\
Message-ID: <m1@example.org>\r\n\
X-Originating-IP: [198.51.100.7]\r\n\
Autocrypt: addr=alice@example.org; keydata=AAAA\r\n\
Content-Type: multipart/mixed; boundary=\"bnd123\"\r\n\r\n\
--bnd123\r\n\
Content-Type: text/plain; charset=utf-8\r\n\r\n\
Hello Bob!\r\n\
--bnd123\r\n\
Content-Type: application/pdf; name=\"report.pdf\"\r\n\
Content-Disposition: attachment; filename=\"report.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\n\
JVBERi0xLjQK\r\n\
--bnd123--\r\n";

    let parsed = parse_rfc5322_for_phoenix(raw);
    assert_eq!(parsed.from.as_deref(), Some("Alice <alice@example.org>"));
    assert_eq!(parsed.subject.as_deref(), Some("Quarterly Report"));
    assert!(!parsed.headers_map.contains_key("X-Originating-IP"));
    assert!(parsed.headers_map.contains_key("Autocrypt"));
    assert_eq!(parsed.attachments.len(), 1);
    assert_eq!(parsed.attachments[0].filename, "report.pdf");
    assert_eq!(parsed.attachments[0].content_type, "application/pdf");
    assert_eq!(
        BASE64
            .decode(parsed.attachments[0].data.as_bytes())
            .unwrap(),
        b"%PDF-1.4\n"
    );

    let rfc2231_raw = b"From: Alice <alice@example.org>\r\n\
To: Bob <bob@elektrine.com>\r\n\
Subject: Unicode filenames\r\n\
Content-Type: multipart/mixed; boundary=\"bnd2\"\r\n\r\n\
--bnd2\r\n\
Content-Type: application/octet-stream\r\n\
Content-Disposition: attachment; filename*=utf-8''r%C3%A9sum%C3%A9.bin\r\n\
Content-Transfer-Encoding: base64\r\n\r\n\
AP8BAgMNCg==\r\n\
--bnd2\r\n\
Content-Type: application/octet-stream\r\n\
Content-Disposition: attachment; filename=\"=?UTF-8?B?csOpc3Vtw6kuYmlu?=\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\n\
AP8BAgMNCg==\r\n\
--bnd2--\r\n";

    let parsed_u = parse_rfc5322_for_phoenix(rfc2231_raw);
    assert_eq!(parsed_u.attachments.len(), 2);
    assert_eq!(parsed_u.attachments[0].filename, "r\u{00e9}sum\u{00e9}.bin");
    assert_eq!(parsed_u.attachments[1].filename, "r\u{00e9}sum\u{00e9}.bin");
}

#[test]
fn extracts_qp_and_base64_bodies_and_unicode_snippet() {
    let html_only = b"From: Alice <alice@example.org>\r\n\
From: Second <forged@example.org>\r\n\
To: Bob <bob@elektrine.com>\r\n\
Subject: HTML Snippet\r\n\
Content-Type: text/html; charset=utf-8\r\n\
Content-Transfer-Encoding: quoted-printable\r\n\r\n\
<html><head><style>body{color:red}</style></head><body><p>Hello=20<b>World</b> &amp;=\r\n Friends!</p></body></html>\r\n";

    let parsed = parse_rfc5322_for_phoenix(html_only);
    assert!(parsed.has_multiple_from_headers);
    assert!(parsed.text_body.is_none());
    assert!(
        parsed
            .html_body
            .as_deref()
            .map(|s| s.as_str())
            .unwrap_or("")
            .contains("Hello <b>World</b> &amp; Friends!")
    );
    assert_eq!(parsed.snippet, "Hello World & Friends!");

    let long_utf8 = "é".repeat(250);
    let single_b64 = format!(
        "From: a@example.org\r\nTo: b@elektrine.com\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
        BASE64.encode(long_utf8.as_bytes())
    );
    let parsed2 = parse_rfc5322_for_phoenix(single_b64.as_bytes());
    assert!(!parsed2.has_multiple_from_headers);
    assert_eq!(
        parsed2.text_body.as_deref().map(|s| s.as_str()),
        Some(long_utf8.as_str())
    );
    assert_eq!(parsed2.snippet.chars().count(), 200);
}

#[test]
fn decodes_sloppy_base64_and_iso8859_html_bodies() {
    let html_latin1 = b"<!DOCTYPE html><html><head><title>Namecheap Order Summary</title></head><body><p>Caf\xe9 order #42</p></body></html>";
    let unpadded = BASE64.encode(html_latin1).trim_end_matches('=').to_string();
    let raw = format!(
        "From: support@namecheap.com\r\n\
To: user@elektrine.com\r\n\
Subject: Order Summary\r\n\
Content-Type: text/html; charset=iso-8859-1\r\n\
Content-Transfer-Encoding: BASE64; \r\n\r\n\
{}\r\n.\r\n",
        unpadded
    );
    let parsed = parse_rfc5322_for_phoenix(raw.as_bytes());
    let html = parsed
        .html_body
        .as_deref()
        .map(|s| s.as_str())
        .unwrap_or("");
    assert!(html.contains("<title>Namecheap Order Summary</title>"));
    assert!(html.contains("Café order #42"));

    let mp = format!(
        "From: a@example.org\r\n\
To: b@elektrine.com\r\n\
Content-Type: multipart/alternative; boundary=\"b1\"\r\n\r\n\
--b1   \r\n\
Content-Type: text/html; charset=iso-8859-1\r\n\
Content-Transfer-Encoding: \"base64\" (inline)\r\n\r\n\
{}\r\n\
--b1--  \r\n",
        unpadded
    );
    let parsed_mp = parse_rfc5322_for_phoenix(mp.as_bytes());
    let mp_html = parsed_mp
        .html_body
        .as_deref()
        .map(|s| s.as_str())
        .unwrap_or("");
    assert!(mp_html.contains("Namecheap Order Summary"));
}

#[test]
fn extract_mime_param_handles_quotes_and_escapes() {
    let long_bnd = format!("bnd;semi_{}", "Z".repeat(196));
    let ct = format!("multipart/mixed; boundary=\"{long_bnd}\"; charset=utf-8");
    assert_eq!(
        extract_mime_param(&ct, "boundary").as_deref(),
        Some(long_bnd.as_str())
    );
    assert_eq!(extract_mime_param(&ct, "charset").as_deref(), Some("utf-8"));

    let escaped = r#"multipart/mixed; boundary="a;b\"c\\d"; foo=bar"#;
    assert_eq!(
        extract_mime_param(escaped, "boundary").as_deref(),
        Some(r#"a;b"c\d"#)
    );
    assert_eq!(extract_mime_param(escaped, "foo").as_deref(), Some("bar"));

    let disp = r#"attachment; filename="report;q1 \"final\".pdf"; size=12"#;
    assert_eq!(
        extract_mime_filename(disp, "filename").as_deref(),
        Some(r#"report;q1 "final".pdf"#)
    );
}

#[test]
fn unquote_mime_param_handles_trailing_escaped_quote() {
    assert_eq!(unquote_mime_param_value(r#""abc\""#), r#""abc\""#);
    assert_eq!(unquote_mime_param_value(r#""\""#), r#""\""#);
    assert_eq!(unquote_mime_param_value(r#""abc"#), r#""abc"#);
    assert_eq!(
        extract_mime_param(r#"multipart/mixed; boundary="abc\""#, "boundary").as_deref(),
        Some(r#""abc\""#)
    );

    assert_eq!(unquote_mime_param_value(r#""abc\\\"""#), r#"abc\""#);
    assert_eq!(unquote_mime_param_value(r#""abc\"def""#), r#"abc"def"#);
    assert_eq!(unquote_mime_param_value(r#""abc\\""#), r#"abc\"#);
    assert_eq!(unquote_mime_param_value(r#""""#), "");
    assert_eq!(
        extract_mime_param(
            r#"multipart/mixed; boundary="abc\\\""; charset=utf-8"#,
            "boundary"
        )
        .as_deref(),
        Some(r#"abc\""#)
    );
    assert_eq!(
        extract_mime_param(
            r#"multipart/mixed; boundary="abc\"def"; charset=utf-8"#,
            "boundary"
        )
        .as_deref(),
        Some(r#"abc"def"#)
    );
    assert_eq!(
        extract_mime_param(
            r#"multipart/mixed; boundary="abc\\"; charset=utf-8"#,
            "boundary"
        )
        .as_deref(),
        Some(r#"abc\"#)
    );
}

#[test]
fn decode_rfc2231_handles_unclosed_quotes_and_charset() {
    assert_eq!(
        decode_rfc2231_value(r#""utf-8''abc\""#).as_deref(),
        Some(r#""utf-8''abc\""#)
    );
    assert_eq!(
        extract_mime_filename(r#"attachment; filename*="utf-8''abc\""#, "filename").as_deref(),
        Some(r#""utf-8''abc\""#)
    );

    assert_eq!(
        decode_rfc2231_value(r#""utf-8''hello%20world.txt""#).as_deref(),
        Some("hello world.txt")
    );
    assert_eq!(decode_rfc2231_value("''hello'").as_deref(), Some("hello'"));
    assert_eq!(
        decode_rfc2231_value(r#""''hello'""#).as_deref(),
        Some("hello'")
    );
    assert_eq!(
        decode_rfc2231_value(r#""iso-8859-1''%E9.txt""#).as_deref(),
        Some("é.txt")
    );
    assert_eq!(
        extract_mime_filename(
            r#"attachment; filename*="utf-8''report%20%22final%22.pdf""#,
            "filename"
        )
        .as_deref(),
        Some(r#"report "final".pdf"#)
    );
}

#[test]
fn extract_mime_filename_rfc5322_rfc2231_edge_cases() {
    let cases: &[(&str, &str)] = &[
        (r#"attachment; filename*="utf-8''abc\""#, r#""utf-8''abc\""#),
        (
            r#"attachment; filename*="utf-8''a%20b\"c.txt""#,
            r#"a b"c.txt"#,
        ),
        (
            "attachment; filename*=utf-8''hello%20world.txt",
            "hello world.txt",
        ),
        ("attachment; filename*=''raw'quote.txt", "raw'quote.txt"),
        (r#"attachment; filename*="''hello'"#, r#""''hello'"#),
        (
            r#"attachment;  filename*=  "utf-8''hello%20world.txt"  "#,
            "hello world.txt",
        ),
        (
            "attachment;  filename*=  utf-8''hello%20world.txt  ",
            "hello world.txt",
        ),
        (
            "attachment; filename*0*=utf-8''hello%20; filename*1*=world.txt",
            "hello world.txt",
        ),
        (
            r#"attachment; filename*0*=utf-8''hello%20; filename*1="a b.txt""#,
            "hello a b.txt",
        ),
        (
            r#"attachment; filename*="utf-8''%22hello%22.txt""#,
            r#""hello".txt"#,
        ),
        (r#"attachment; filename*="\"hello\".txt""#, r#""hello".txt"#),
        ("attachment; filename*=''hello'", "hello'"),
        ("attachment; filename*0*=''hello'", "hello'"),
        (r#"attachment; filename*="\"hello\"""#, r#""hello""#),
        (
            r#"attachment; filename*="\"utf-8''hello\"""#,
            r#""utf-8''hello""#,
        ),
        (r#"attachment; filename*0*="\"hello\"""#, r#""hello""#),
        (
            r#"attachment; filename*0*="\"utf-8''hello\"""#,
            r#""utf-8''hello""#,
        ),
        (
            r#"attachment; filename*0="100% "; filename*1*=done%21.txt"#,
            "100% done!.txt",
        ),
        (
            "attachment; filename*0*=utf-8''%E2%82; filename*1*=%AC.txt",
            "€.txt",
        ),
        (
            r#"attachment; filename*="it's a 'test'.txt""#,
            "it's a 'test'.txt",
        ),
    ];

    for &(disp_hdr, expected) in cases {
        assert_eq!(
            extract_mime_filename(disp_hdr, "filename").as_deref(),
            Some(expected),
            "extract_mime_filename mismatch for header: {disp_hdr}"
        );

        let raw_msg = format!(
            "From: alice@example.org\r\n\
             To: bob@elektrine.com\r\n\
             Subject: RFC 2231 edge case\r\n\
             Content-Type: multipart/mixed; boundary=\"bnd\"\r\n\r\n\
             --bnd\r\n\
             Content-Type: application/octet-stream\r\n\
             Content-Disposition: {disp_hdr}\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n\
             AQID\r\n\
             --bnd--\r\n"
        );
        let parsed = parse_rfc5322_for_phoenix(raw_msg.as_bytes());
        assert_eq!(
            parsed.attachments.len(),
            1,
            "expected 1 attachment for header: {disp_hdr}"
        );
        assert_eq!(
            parsed.attachments[0].filename, expected,
            "parse_rfc5322_for_phoenix mismatch for header: {disp_hdr}"
        );
    }

    assert_eq!(unquote_mime_param_value("''hello'"), "''hello'");
    assert_eq!(unquote_mime_param_value("'quoted'"), "'quoted'");
    assert_eq!(
        extract_mime_param("attachment; filename='quoted'.txt", "filename").as_deref(),
        Some("'quoted'.txt")
    );
    assert_eq!(
        extract_mime_param_raw(r#"attachment; filename*="\"hello\"""#, "filename*"),
        Some(r#""\"hello\"""#)
    );

    let single_disp = b"From: alice@example.org\r\n\
        To: bob@elektrine.com\r\n\
        Subject: Single-part RFC 2231\r\n\
        Content-Type: application/pdf\r\n\
        Content-Disposition: attachment; filename*=utf-8''r%C3%A9sum%C3%A9.pdf\r\n\
        Content-Transfer-Encoding: base64\r\n\r\n\
        JVBERi0xLjQK\r\n";
    let parsed_single_disp = parse_rfc5322_for_phoenix(single_disp);
    assert_eq!(parsed_single_disp.attachments.len(), 1);
    assert_eq!(parsed_single_disp.attachments[0].filename, "résumé.pdf");

    let single_ct = b"From: alice@example.org\r\n\
        To: bob@elektrine.com\r\n\
        Subject: Single-part name*=\r\n\
        Content-Type: application/octet-stream; name*=''hello'\r\n\
        Content-Transfer-Encoding: base64\r\n\r\n\
        AQID\r\n";
    let parsed_single_ct = parse_rfc5322_for_phoenix(single_ct);
    assert_eq!(parsed_single_ct.attachments.len(), 1);
    assert_eq!(parsed_single_ct.attachments[0].filename, "hello'");
}

#[test]
fn streaming_preview_snippet_handles_large_inputs_in_o1_memory() {
    let ws_dense = "a ".repeat(1_000_000);
    let snippet = build_preview_snippet(Some(&ws_dense), None);
    assert_eq!(snippet.chars().count(), 200);
    assert!(snippet.starts_with("a a a a "));

    let mut html_large = String::from("<style>body{color:red}</style><script>alert(1)</script>");
    for _ in 0..50_000 {
        html_large.push_str("<p>Hello&nbsp;&amp;&nbsp;World</p>");
    }
    let html_snippet = build_preview_snippet(None, Some(&html_large));
    assert_eq!(html_snippet.chars().count(), 200);
    assert!(html_snippet.starts_with("Hello & World Hello & World"));
    assert!(!html_snippet.contains("alert"));
    assert!(!html_snippet.contains("color:red"));
}
