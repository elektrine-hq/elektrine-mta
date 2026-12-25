use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

/// Structured summary of canary-trap watermarks and hidden tracking artifacts found in text or HTML.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CanaryReport {
    /// Count of zero-width and invisible formatting characters
    /// (`U+200B..=U+200F`, `U+202A..=U+202E`, `U+2060..=U+206F`, `U+FEFF`, `U+034F`, `U+061C`).
    pub invisible_chars: usize,
    /// Count of Unicode Tag block characters (`U+E0000..=U+E007F`).
    pub tag_chars: usize,
    /// Count of Cyrillic/Greek Latin-lookalike homoglyphs mixed into Latin words.
    pub homoglyphs: usize,
    /// Count of lines containing trailing whitespace steganography (mixed tabs/spaces or long runs).
    pub trailing_whitespace_lines: usize,
    /// Count of tracking CSS artifacts (`opacity:0`, `font-size:0`, tiny `display:none` trackers,
    /// external `background:url(...)`).
    pub tracking_css: usize,
    /// Count of canary / tracking URL query parameters.
    pub canary_url_params: usize,
    /// Distinct query parameter names flagged as canary/tracking parameters (in discovery order).
    pub flagged_params: Vec<String>,
}

impl CanaryReport {
    /// Total number of detected hidden tracking markers and canary parameters.
    pub fn total(&self) -> usize {
        self.invisible_chars
            + self.tag_chars
            + self.homoglyphs
            + self.trailing_whitespace_lines
            + self.tracking_css
            + self.canary_url_params
    }

    /// Returns `true` if any canary-trap or hidden-watermark indicator was detected.
    pub fn has_threats(&self) -> bool {
        self.total() > 0
    }
}

/// Returns `true` for zero-width and invisible formatting code points commonly used for watermarks.
#[inline]
pub fn is_invisible_char(c: char) -> bool {
    matches!(
        c as u32,
        0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0xFEFF
            | 0x034F
            | 0x061C
    )
}

/// Returns `true` for code points in the Unicode Tags block (`U+E0000..=U+E007F`).
#[inline]
pub fn is_unicode_tag_char(c: char) -> bool {
    matches!(c as u32, 0xE0000..=0xE007F)
}

/// Maps Cyrillic and Greek Latin-lookalike homoglyphs to their ASCII Latin equivalent.
#[inline]
pub fn homoglyph_to_latin(c: char) -> Option<char> {
    match c {
        // Cyrillic lowercase lookalikes
        '\u{0430}' => Some('a'), // а
        '\u{0441}' => Some('c'), // с
        '\u{0501}' => Some('d'), // ԁ
        '\u{0435}' => Some('e'), // е
        '\u{04BB}' => Some('h'), // һ
        '\u{0456}' => Some('i'), // і
        '\u{0458}' => Some('j'), // ј
        '\u{043E}' => Some('o'), // о
        '\u{0440}' => Some('p'), // р
        '\u{0455}' => Some('s'), // ѕ
        '\u{0475}' => Some('v'), // ѵ
        '\u{051D}' => Some('w'), // ԝ
        '\u{0445}' => Some('x'), // х
        '\u{0443}' => Some('y'), // у
        // Cyrillic uppercase lookalikes
        '\u{0410}' => Some('A'), // А
        '\u{0412}' => Some('B'), // В
        '\u{0421}' => Some('C'), // С
        '\u{0415}' => Some('E'), // Е
        '\u{041D}' => Some('H'), // Н
        '\u{0406}' => Some('I'), // І
        '\u{0408}' => Some('J'), // Ј
        '\u{041A}' => Some('K'), // К
        '\u{041C}' => Some('M'), // М
        '\u{041E}' => Some('O'), // О
        '\u{0420}' => Some('P'), // Р
        '\u{0405}' => Some('S'), // Ѕ
        '\u{0422}' => Some('T'), // Т
        '\u{0425}' => Some('X'), // Х
        '\u{04AE}' => Some('Y'), // Ү
        // Greek lowercase lookalikes
        '\u{03B1}' => Some('a'), // α
        '\u{03B5}' => Some('e'), // ε
        '\u{03B9}' => Some('i'), // ι
        '\u{03BA}' => Some('k'), // κ
        '\u{03BD}' => Some('v'), // ν
        '\u{03BF}' => Some('o'), // ο
        '\u{03C1}' => Some('p'), // ρ
        '\u{03C2}' => Some('c'), // ς
        '\u{03C4}' => Some('t'), // τ
        '\u{03C5}' => Some('u'), // υ
        '\u{03C7}' => Some('x'), // χ
        // Greek uppercase lookalikes
        '\u{0391}' => Some('A'), // Α
        '\u{0392}' => Some('B'), // Β
        '\u{0395}' => Some('E'), // Ε
        '\u{0396}' => Some('Z'), // Ζ
        '\u{0397}' => Some('H'), // Η
        '\u{0399}' => Some('I'), // Ι
        '\u{039A}' => Some('K'), // Κ
        '\u{039C}' => Some('M'), // Μ
        '\u{039D}' => Some('N'), // Ν
        '\u{039F}' => Some('O'), // Ο
        '\u{03A1}' => Some('P'), // Ρ
        '\u{03A4}' => Some('T'), // Τ
        '\u{03A5}' => Some('Y'), // Υ
        '\u{03A7}' => Some('X'), // Χ
        _ => None,
    }
}

#[inline]
fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || is_invisible_char(c) || is_unicode_tag_char(c)
}

fn scan_and_optionally_normalize_homoglyphs(input: &str, build_output: bool) -> (usize, String) {
    let mut count = 0usize;
    let mut out = if build_output {
        String::with_capacity(input.len())
    } else {
        String::new()
    };

    let mut iter = input.char_indices().peekable();
    while let Some(&(start, c)) = iter.peek() {
        if !is_word_char(c) {
            if build_output {
                out.push(c);
            }
            iter.next();
            continue;
        }

        let mut end = start;
        let mut has_latin = false;
        let mut word_homoglyphs = 0usize;

        while let Some(&(idx, ch)) = iter.peek() {
            if !is_word_char(ch) {
                break;
            }
            if ch.is_ascii_alphabetic() {
                has_latin = true;
            } else if homoglyph_to_latin(ch).is_some() {
                word_homoglyphs += 1;
            }
            end = idx + ch.len_utf8();
            iter.next();
        }

        let word = &input[start..end];
        if has_latin && word_homoglyphs > 0 {
            count += word_homoglyphs;
            if build_output {
                for ch in word.chars() {
                    if let Some(latin) = homoglyph_to_latin(ch) {
                        out.push(latin);
                    } else {
                        out.push(ch);
                    }
                }
            }
        } else if build_output {
            out.push_str(word);
        }
    }

    (count, out)
}

fn split_line_trailing_ws(line: &str) -> (&str, &str) {
    let bytes = line.as_bytes();
    let mut cut = bytes.len();
    while cut > 0 && (bytes[cut - 1] == b' ' || bytes[cut - 1] == b'\t') {
        cut -= 1;
    }
    (&line[..cut], &line[cut..])
}

fn scan_and_optionally_strip_trailing_ws(input: &str, build_output: bool) -> (usize, String) {
    let mut doc_has_trailing_space = false;
    let mut doc_has_trailing_tab = false;

    for segment in input.split('\n') {
        let line = segment.strip_suffix('\r').unwrap_or(segment);
        let (content, trailing) = split_line_trailing_ws(line);
        if content.trim().is_empty() || trailing.is_empty() {
            continue;
        }
        if trailing.as_bytes().contains(&b' ') {
            doc_has_trailing_space = true;
        }
        if trailing.as_bytes().contains(&b'\t') {
            doc_has_trailing_tab = true;
        }
    }

    let doc_mixed = doc_has_trailing_space && doc_has_trailing_tab;
    let mut flagged = 0usize;
    let mut out = if build_output {
        String::with_capacity(input.len())
    } else {
        String::new()
    };

    let mut first = true;
    for segment in input.split('\n') {
        if build_output && !first {
            out.push('\n');
        }
        first = false;

        let (line, has_cr) = match segment.strip_suffix('\r') {
            Some(stripped) => (stripped, true),
            None => (segment, false),
        };
        let (content, trailing) = split_line_trailing_ws(line);
        let is_stego = if !content.trim().is_empty() && !trailing.is_empty() {
            let has_space = trailing.as_bytes().contains(&b' ');
            let has_tab = trailing.as_bytes().contains(&b'\t');
            (has_space && has_tab) || trailing.len() >= 8 || (doc_mixed && (has_space || has_tab))
        } else {
            false
        };

        if is_stego {
            flagged += 1;
            if build_output {
                out.push_str(content);
                if has_cr {
                    out.push('\r');
                }
            }
        } else if build_output {
            out.push_str(segment);
        }
    }

    (flagged, out)
}

#[inline]
fn is_css_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

#[inline]
fn is_css_value_end(b: u8) -> bool {
    matches!(
        b,
        b';' | b'}' | b'"' | b'\'' | b')' | b'<' | b'>' | b' ' | b'\t' | b'\r' | b'\n'
    )
}

fn eq_ignore_ascii_case_at(bytes: &[u8], pos: usize, needle: &[u8]) -> bool {
    if pos + needle.len() > bytes.len() {
        return false;
    }
    bytes[pos..pos + needle.len()].eq_ignore_ascii_case(needle)
}

fn skip_ascii_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
        pos += 1;
    }
    pos
}

fn consume_optional_important(bytes: &[u8], pos: usize) -> usize {
    let p = skip_ascii_ws(bytes, pos);
    if eq_ignore_ascii_case_at(bytes, p, b"!important") {
        p + b"!important".len()
    } else {
        pos
    }
}

/// Checks if a zero numeric literal (`0`, `0.0`, `0px`, `0pt`, etc.) starts at `pos`.
/// Returns `Some(end_pos)` if matched, `None` otherwise.
fn match_css_zero(bytes: &[u8], pos: usize, allow_unit: bool) -> Option<usize> {
    if pos >= bytes.len() || bytes[pos] != b'0' {
        return None;
    }
    let mut p = pos + 1;
    while p < bytes.len() && bytes[p] == b'0' {
        p += 1;
    }
    if p < bytes.len() && bytes[p] == b'.' {
        let dot = p;
        p += 1;
        let mut saw_zero = false;
        while p < bytes.len() && bytes[p] == b'0' {
            saw_zero = true;
            p += 1;
        }
        // Reject non-zero fractions like 0.5 or 0.05
        if p < bytes.len() && bytes[p].is_ascii_digit() {
            return None;
        }
        if !saw_zero {
            p = dot;
        }
    } else if p < bytes.len() && bytes[p].is_ascii_digit() {
        return None;
    }

    if allow_unit {
        for unit in [
            &b"px"[..],
            &b"pt"[..],
            &b"em"[..],
            &b"rem"[..],
            &b"%"[..],
            &b"ex"[..],
            &b"ch"[..],
            &b"vw"[..],
            &b"vh"[..],
        ] {
            if eq_ignore_ascii_case_at(bytes, p, unit) {
                p += unit.len();
                break;
            }
        }
    }

    let after_imp = consume_optional_important(bytes, p);
    if after_imp == bytes.len() || is_css_value_end(bytes[after_imp]) {
        Some(after_imp)
    } else {
        None
    }
}

fn find_declaration_end(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && !matches!(bytes[pos], b';' | b'}' | b'"' | b'\'' | b'<') {
        pos += 1;
    }
    if pos < bytes.len() && bytes[pos] == b';' {
        pos + 1
    } else {
        pos
    }
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn has_tiny_tracker_context(bytes: &[u8], prop_start: usize, decl_end: usize) -> bool {
    // Inspect surrounding style/rule context bounded by quote/brace/tag boundaries.
    let mut ctx_start = prop_start;
    while ctx_start > 0 && !matches!(bytes[ctx_start - 1], b'"' | b'\'' | b'{' | b'<') {
        ctx_start -= 1;
    }
    let mut ctx_end = decl_end;
    while ctx_end < bytes.len() && !matches!(bytes[ctx_end], b'"' | b'\'' | b'}' | b'>') {
        ctx_end += 1;
    }
    let style_ctx = &bytes[ctx_start..ctx_end];

    let tiny_css_hints: &[&[u8]] = &[
        b"max-height:0",
        b"max-height: 0",
        b"max-width:0",
        b"max-width: 0",
        b"height:0",
        b"height: 0",
        b"height:1px",
        b"height: 1px",
        b"width:0",
        b"width: 0",
        b"width:1px",
        b"width: 1px",
        b"font-size:0",
        b"font-size: 0",
        b"line-height:0",
        b"line-height: 0",
        b"opacity:0",
        b"opacity: 0",
        b"overflow:hidden",
        b"overflow: hidden",
        b"mso-hide:all",
        b"mso-hide: all",
        b"visibility:hidden",
        b"visibility: hidden",
        b"color:transparent",
        b"color: transparent",
    ];
    if tiny_css_hints
        .iter()
        .any(|hint| contains_ascii_ci(style_ctx, hint))
    {
        return true;
    }

    // Check if inside an HTML opening tag like <img ...> or small leaf tracker <span style="display:none">...</span>
    let mut tag_start = ctx_start;
    while tag_start > 0 && bytes[tag_start] != b'<' && bytes[tag_start] != b'>' {
        tag_start -= 1;
    }
    if tag_start < bytes.len() && bytes[tag_start] == b'<' {
        let mut tag_end = decl_end;
        while tag_end < bytes.len() && bytes[tag_end] != b'>' {
            tag_end += 1;
        }
        let open_tag = &bytes[tag_start..tag_end.min(bytes.len())];
        if eq_ignore_ascii_case_at(open_tag, 0, b"<img")
            || contains_ascii_ci(open_tag, b"width=\"0\"")
            || contains_ascii_ci(open_tag, b"width=\"1\"")
            || contains_ascii_ci(open_tag, b"width='0'")
            || contains_ascii_ci(open_tag, b"width='1'")
            || contains_ascii_ci(open_tag, b"height=\"0\"")
            || contains_ascii_ci(open_tag, b"height=\"1\"")
            || contains_ascii_ci(open_tag, b"height='0'")
            || contains_ascii_ci(open_tag, b"height='1'")
        {
            return true;
        }

        // Leaf inline/block tag with short inner text (<= 200 bytes) and no nested elements
        if tag_end < bytes.len() {
            let after_open = tag_end + 1;
            let name_start = tag_start + 1;
            let mut name_end = name_start;
            while name_end < open_tag.len() + tag_start && bytes[name_end].is_ascii_alphabetic() {
                name_end += 1;
            }
            let tag_name = &bytes[name_start..name_end];
            let is_leaf_candidate = tag_name.eq_ignore_ascii_case(b"span")
                || tag_name.eq_ignore_ascii_case(b"div")
                || tag_name.eq_ignore_ascii_case(b"p")
                || tag_name.eq_ignore_ascii_case(b"font")
                || tag_name.eq_ignore_ascii_case(b"a");
            if is_leaf_candidate {
                let search_limit = (after_open + 200).min(bytes.len());
                if let Some(rel_lt) = bytes[after_open..search_limit]
                    .iter()
                    .position(|&b| b == b'<')
                {
                    let close_pos = after_open + rel_lt;
                    if close_pos + 2 + tag_name.len() <= bytes.len()
                        && bytes[close_pos + 1] == b'/'
                        && bytes[close_pos + 2..close_pos + 2 + tag_name.len()]
                            .eq_ignore_ascii_case(tag_name)
                    {
                        return true;
                    }
                }
            }
        }
    }

    false
}

/// Finds ranges `(start, end)` of tracking CSS declarations in `input`.
fn find_tracking_css_declarations(input: &str) -> Vec<(usize, usize)> {
    let bytes = input.as_bytes();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let prev_is_ident = i > 0 && is_css_ident_byte(bytes[i - 1]);
        if !prev_is_ident {
            // 1. opacity: 0
            if eq_ignore_ascii_case_at(bytes, i, b"opacity") {
                let after_name = i + b"opacity".len();
                let p = skip_ascii_ws(bytes, after_name);
                if p < bytes.len() && bytes[p] == b':' {
                    let val_start = skip_ascii_ws(bytes, p + 1);
                    if let Some(val_end) = match_css_zero(bytes, val_start, false) {
                        let end = find_declaration_end(bytes, val_end);
                        ranges.push((i, end));
                        i = end;
                        continue;
                    }
                }
            }

            // 2. font-size: 0[unit]
            if eq_ignore_ascii_case_at(bytes, i, b"font-size") {
                let after_name = i + b"font-size".len();
                let p = skip_ascii_ws(bytes, after_name);
                if p < bytes.len() && bytes[p] == b':' {
                    let val_start = skip_ascii_ws(bytes, p + 1);
                    if let Some(val_end) = match_css_zero(bytes, val_start, true) {
                        let end = find_declaration_end(bytes, val_end);
                        ranges.push((i, end));
                        i = end;
                        continue;
                    }
                }
            }

            // 3. display: none (tiny trackers)
            if eq_ignore_ascii_case_at(bytes, i, b"display") {
                let after_name = i + b"display".len();
                let p = skip_ascii_ws(bytes, after_name);
                if p < bytes.len() && bytes[p] == b':' {
                    let val_start = skip_ascii_ws(bytes, p + 1);
                    if eq_ignore_ascii_case_at(bytes, val_start, b"none") {
                        let after_none = consume_optional_important(bytes, val_start + 4);
                        if after_none == bytes.len() || is_css_value_end(bytes[after_none]) {
                            let end = find_declaration_end(bytes, after_none);
                            if has_tiny_tracker_context(bytes, i, end) {
                                ranges.push((i, end));
                                i = end;
                                continue;
                            }
                        }
                    }
                }
            }

            // 4. external background: url(https?://...) / background-image: url(https?://...)
            let bg_len = if eq_ignore_ascii_case_at(bytes, i, b"background-image") {
                Some(b"background-image".len())
            } else if eq_ignore_ascii_case_at(bytes, i, b"background")
                && (i + b"background".len() >= bytes.len()
                    || !is_css_ident_byte(bytes[i + b"background".len()]))
            {
                Some(b"background".len())
            } else {
                None
            };

            if let Some(len) = bg_len {
                let p = skip_ascii_ws(bytes, i + len);
                if p < bytes.len() && bytes[p] == b':' {
                    let decl_end = find_declaration_end(bytes, p + 1);
                    let val_slice = &bytes[p + 1..decl_end];
                    if has_external_css_url(val_slice) {
                        ranges.push((i, decl_end));
                        i = decl_end;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    ranges
}

fn has_external_css_url(val_slice: &[u8]) -> bool {
    let mut k = 0usize;
    while k + 4 < val_slice.len() {
        if eq_ignore_ascii_case_at(val_slice, k, b"url(") {
            let mut u = skip_ascii_ws(val_slice, k + 4);
            if u < val_slice.len() && matches!(val_slice[u], b'"' | b'\'') {
                u += 1;
                u = skip_ascii_ws(val_slice, u);
            }
            if eq_ignore_ascii_case_at(val_slice, u, b"http://")
                || eq_ignore_ascii_case_at(val_slice, u, b"https://")
                || eq_ignore_ascii_case_at(val_slice, u, b"//")
            {
                return true;
            }
        }
        k += 1;
    }
    false
}

/// Removes hidden leaf tracking HTML elements (`<span>`, `<div>`, `<p>`, `<font>`, `<img>`)
/// containing `opacity:0`, `font-size:0`, or tiny `display:none`, and strips any remaining
/// tracking CSS declarations.
fn strip_tracking_css_from_text(input: &str) -> String {
    let first_pass = strip_hidden_leaf_elements(input);
    let ranges = find_tracking_css_declarations(&first_pass);
    if ranges.is_empty() {
        return first_pass;
    }
    let mut out = String::with_capacity(first_pass.len());
    let mut cursor = 0usize;
    for (start, end) in ranges {
        if start > cursor {
            out.push_str(&first_pass[cursor..start]);
        }
        cursor = end;
    }
    if cursor < first_pass.len() {
        out.push_str(&first_pass[cursor..]);
    }
    out
}

fn strip_hidden_leaf_elements(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'<' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_alphabetic() {
            let name_start = i + 1;
            let mut name_end = name_start;
            while name_end < bytes.len() && bytes[name_end].is_ascii_alphabetic() {
                name_end += 1;
            }
            let tag_name = &bytes[name_start..name_end];
            if let Some(rel_gt) = bytes[name_end..].iter().position(|&b| b == b'>') {
                let tag_close = name_end + rel_gt;
                let open_tag_str = &input[i..=tag_close];
                let open_has_tracker_css = !find_tracking_css_declarations(open_tag_str).is_empty()
                    && (contains_ascii_ci(open_tag_str.as_bytes(), b"opacity")
                        || contains_ascii_ci(open_tag_str.as_bytes(), b"font-size")
                        || contains_ascii_ci(open_tag_str.as_bytes(), b"display"));

                if open_has_tracker_css {
                    if tag_name.eq_ignore_ascii_case(b"img") {
                        i = tag_close + 1;
                        continue;
                    }
                    let is_leaf_tag = tag_name.eq_ignore_ascii_case(b"span")
                        || tag_name.eq_ignore_ascii_case(b"div")
                        || tag_name.eq_ignore_ascii_case(b"p")
                        || tag_name.eq_ignore_ascii_case(b"font");
                    if is_leaf_tag {
                        let inner_start = tag_close + 1;
                        let limit = (inner_start + 256).min(bytes.len());
                        if let Some(rel_lt) =
                            bytes[inner_start..limit].iter().position(|&b| b == b'<')
                        {
                            let close_start = inner_start + rel_lt;
                            let close_name_start = close_start + 2;
                            if close_name_start + tag_name.len() <= bytes.len()
                                && bytes[close_start + 1] == b'/'
                                && bytes[close_name_start..close_name_start + tag_name.len()]
                                    .eq_ignore_ascii_case(tag_name)
                                && let Some(rel_end) = bytes[close_name_start + tag_name.len()..]
                                    .iter()
                                    .position(|&b| b == b'>')
                            {
                                i = close_name_start + tag_name.len() + rel_end + 1;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Pure `no_std` base-2 logarithm for positive finite `f64`.
fn log2_f64(x: f64) -> f64 {
    let bits = x.to_bits();
    let exp = (((bits >> 52) & 0x7FF) as i32) - 1023;
    let mantissa = f64::from_bits((bits & 0x000F_FFFF_FFFF_FFFF) | 0x3FF0_0000_0000_0000);
    // ln(m) = 2 * sum_{k=0..6} t^(2k+1) / (2k+1), where t = (m - 1) / (m + 1), |t| < 1/3
    let t = (mantissa - 1.0) / (mantissa + 1.0);
    let t2 = t * t;
    let mut term = t;
    let mut sum = term;
    let mut denom = 3.0;
    for _ in 0..6 {
        term *= t2;
        sum += term / denom;
        denom += 2.0;
    }
    (exp as f64) + (2.0 * sum * core::f64::consts::LOG2_E)
}

/// Computes Shannon entropy (bits per character) over an ASCII string.
pub fn shannon_entropy_ascii(s: &str) -> f64 {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 128];
    let mut total = 0usize;
    for &b in bytes {
        if b < 128 {
            counts[b as usize] += 1;
            total += 1;
        }
    }
    if total == 0 {
        return 0.0;
    }
    let n = total as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / n;
            entropy -= p * log2_f64(p);
        }
    }
    entropy
}

fn is_known_canary_param(key_lower: &str) -> bool {
    key_lower.starts_with("utm_")
        || matches!(
            key_lower,
            "mc_eid"
                | "mc_cid"
                | "fbclid"
                | "gclid"
                | "dclid"
                | "msclkid"
                | "yclid"
                | "ref"
                | "trk"
                | "trkinfo"
                | "mkt_tok"
                | "_hsenc"
                | "_hsmi"
                | "vero_id"
                | "oly_enc_id"
                | "oly_anon_id"
        )
}

fn is_high_entropy_canary_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    let mut seen = [false; 128];
    let mut distinct = 0usize;
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    let mut is_hex_only = true;

    for &b in bytes {
        let valid_b64_or_hex =
            b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-' | b'=');
        if !valid_b64_or_hex {
            return false;
        }
        if !seen[b as usize] {
            seen[b as usize] = true;
            distinct += 1;
        }
        if b.is_ascii_uppercase() {
            has_upper = true;
        } else if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_digit() {
            has_digit = true;
        }
        if !b.is_ascii_hexdigit() {
            is_hex_only = false;
        }
    }

    if distinct < 10 {
        return false;
    }

    let entropy = shannon_entropy_ascii(value);
    if is_hex_only {
        has_digit && (has_lower || has_upper) && entropy >= 3.2
    } else {
        let classes = (has_upper as u8) + (has_lower as u8) + (has_digit as u8);
        classes >= 2 && entropy >= 3.8
    }
}

fn is_canary_param(key: &str, value: &str) -> bool {
    if key.is_empty() {
        return false;
    }
    let key_lower = key.to_ascii_lowercase();
    is_known_canary_param(&key_lower) || is_high_entropy_canary_value(value)
}

fn find_url_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len()
        && !matches!(
            bytes[end],
            b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b'<' | b'>'
        )
    {
        end += 1;
    }

    // Trim trailing sentence/Markdown punctuation without chopping balanced parentheses.
    while end > start {
        let last = bytes[end - 1];
        if matches!(last, b'.' | b',' | b';' | b'!') {
            end -= 1;
        } else if last == b')' {
            let slice = &bytes[start..end];
            let opens = slice.iter().filter(|&&b| b == b'(').count();
            let closes = slice.iter().filter(|&&b| b == b')').count();
            if closes > opens {
                end -= 1;
            } else {
                break;
            }
        } else if last == b']' {
            let slice = &bytes[start..end];
            let opens = slice.iter().filter(|&&b| b == b'[').count();
            let closes = slice.iter().filter(|&&b| b == b']').count();
            if closes > opens {
                end -= 1;
            } else {
                break;
            }
        } else {
            break;
        }
    }

    end
}

fn process_url(url: &str, flagged_names: &mut Vec<String>, build_clean: bool) -> (usize, String) {
    let Some(q_idx) = url.find('?') else {
        return (
            0,
            if build_clean {
                url.to_string()
            } else {
                String::new()
            },
        );
    };
    let base = &url[..q_idx];
    let after_q = &url[q_idx + 1..];
    let (query, fragment) = match after_q.find('#') {
        Some(hash_idx) => (&after_q[..hash_idx], &after_q[hash_idx..]),
        None => (after_q, ""),
    };

    if query.is_empty() {
        return (
            0,
            if build_clean {
                url.to_string()
            } else {
                String::new()
            },
        );
    }

    let uses_html_amp = query.contains("&amp;") || query.contains("&AMP;");
    let mut parts: Vec<&str> = Vec::new();
    let mut cursor = 0usize;
    let q_bytes = query.as_bytes();
    let mut idx = 0usize;
    while idx < q_bytes.len() {
        if uses_html_amp && eq_ignore_ascii_case_at(q_bytes, idx, b"&amp;") {
            parts.push(&query[cursor..idx]);
            idx += 5;
            cursor = idx;
            continue;
        } else if q_bytes[idx] == b'&' {
            parts.push(&query[cursor..idx]);
            idx += 1;
            cursor = idx;
            continue;
        }
        idx += 1;
    }
    parts.push(&query[cursor..]);

    let mut removed = 0usize;
    let mut kept: Vec<&str> = Vec::new();
    for pair in parts {
        if pair.is_empty() {
            continue;
        }
        let (key, val) = match pair.find('=') {
            Some(eq) => (&pair[..eq], &pair[eq + 1..]),
            None => (pair, ""),
        };
        if is_canary_param(key, val) {
            removed += 1;
            let key_lower = key.to_ascii_lowercase();
            if !flagged_names.iter().any(|existing| existing == &key_lower) {
                flagged_names.push(key_lower);
            }
        } else if build_clean {
            kept.push(pair);
        }
    }

    if !build_clean {
        return (removed, String::new());
    }
    if removed == 0 {
        return (0, url.to_string());
    }

    let sep = if uses_html_amp { "&amp;" } else { "&" };
    let mut rebuilt = String::with_capacity(url.len());
    rebuilt.push_str(base);
    if !kept.is_empty() {
        rebuilt.push('?');
        for (i, pair) in kept.iter().enumerate() {
            if i > 0 {
                rebuilt.push_str(sep);
            }
            rebuilt.push_str(pair);
        }
    }
    rebuilt.push_str(fragment);
    (removed, rebuilt)
}

fn scan_and_optionally_strip_urls(input: &str, build_output: bool) -> (usize, Vec<String>, String) {
    let bytes = input.as_bytes();
    let mut total_flagged = 0usize;
    let mut flagged_names = Vec::new();
    let mut out = if build_output {
        String::with_capacity(input.len())
    } else {
        String::new()
    };

    let mut cursor = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if eq_ignore_ascii_case_at(bytes, i, b"https://")
            || eq_ignore_ascii_case_at(bytes, i, b"http://")
        {
            let url_end = find_url_end(bytes, i);
            let url = &input[i..url_end];
            let (removed, cleaned) = process_url(url, &mut flagged_names, build_output);
            total_flagged += removed;
            if build_output {
                if i > cursor {
                    out.push_str(&input[cursor..i]);
                }
                out.push_str(&cleaned);
                cursor = url_end;
            }
            i = url_end;
            continue;
        }
        i += 1;
    }

    if build_output && cursor < bytes.len() {
        out.push_str(&input[cursor..]);
    }

    (total_flagged, flagged_names, out)
}

/// Scans text or HTML for zero-width/invisible formatting chars, Unicode Tag block chars,
/// mixed-script homoglyphs, trailing whitespace steganography, tracking CSS, and canary URL params.
pub fn scan_text(input: &str) -> CanaryReport {
    if input.is_empty() {
        return CanaryReport::default();
    }

    let mut invisible_chars = 0usize;
    let mut tag_chars = 0usize;
    for c in input.chars() {
        if is_invisible_char(c) {
            invisible_chars += 1;
        } else if is_unicode_tag_char(c) {
            tag_chars += 1;
        }
    }

    let (homoglyphs, _) = scan_and_optionally_normalize_homoglyphs(input, false);
    let (trailing_whitespace_lines, _) = scan_and_optionally_strip_trailing_ws(input, false);
    let tracking_css = find_tracking_css_declarations(input).len();
    let (canary_url_params, flagged_params, _) = scan_and_optionally_strip_urls(input, false);

    CanaryReport {
        invisible_chars,
        tag_chars,
        homoglyphs,
        trailing_whitespace_lines,
        tracking_css,
        canary_url_params,
        flagged_params,
    }
}

/// Strips detected canary traps and hidden watermarks from text or HTML:
/// - removes zero-width / invisible formatting chars and Unicode Tag block chars
/// - normalizes mixed-script Cyrillic/Greek Latin-lookalike homoglyphs inside Latin words
/// - trims trailing whitespace steganography on flagged lines
/// - strips tracking CSS declarations and hidden leaf tracker elements
/// - strips canary / high-entropy tracking query parameters from URLs
pub fn strip_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }

    // 1. Strip invisible formatting chars and Unicode Tag block chars
    let mut no_invisible = String::with_capacity(input.len());
    for c in input.chars() {
        if !is_invisible_char(c) && !is_unicode_tag_char(c) {
            no_invisible.push(c);
        }
    }

    // 2. Normalize mixed-script Latin-lookalike homoglyphs
    let (_, normalized) = scan_and_optionally_normalize_homoglyphs(&no_invisible, true);

    // 3. Trim trailing whitespace steganography
    let (_, trimmed_ws) = scan_and_optionally_strip_trailing_ws(&normalized, true);

    // 4. Strip tracking CSS and hidden leaf tracker tags
    let no_css = strip_tracking_css_from_text(&trimmed_ws);

    // 5. Strip canary URL query params
    let (_, _, cleaned) = scan_and_optionally_strip_urls(&no_css, true);
    cleaned
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn clean_text_reports_zero_threats_and_stays_unchanged() {
        let input = "Hello world!\nMarkdown line break  \nVisit https://elektrine.com/docs?page=2&lang=en#intro";
        let report = scan_text(input);
        assert_eq!(report.total(), 0);
        assert!(!report.has_threats());
        assert_eq!(strip_text(input), input);
    }

    #[test]
    fn detects_and_strips_all_invisible_and_tag_char_ranges() {
        let input = alloc::format!(
            "A{}B{}C{}D{}E{}F{}G{}H",
            '\u{200B}', // ZWSP
            '\u{200F}', // RLM
            '\u{202E}', // RLO
            '\u{2063}', // invisible separator
            '\u{FEFF}', // BOM
            '\u{034F}', // CGJ
            '\u{061C}', // ALM
        );
        let tagged = alloc::format!("{input}{}{}", '\u{E0001}', '\u{E0041}');

        let report = scan_text(&tagged);
        assert_eq!(report.invisible_chars, 7);
        assert_eq!(report.tag_chars, 2);
        assert_eq!(report.total(), 9);

        let cleaned = strip_text(&tagged);
        assert_eq!(cleaned, "ABCDEFGH");
        assert_eq!(scan_text(&cleaned).total(), 0);
    }

    #[test]
    fn detects_and_normalizes_mixed_script_homoglyphs_without_touching_pure_cyrillic_or_greek() {
        // Cyrillic а, е, о, р, с, х inside Latin words + Greek ο inside Latin word
        let input = "p\u{0430}ssw\u{043E}rd s\u{0435}c\u{0440}\u{0441}t bo\u{0445} hell\u{03BF} Привет Αθήνα";
        let report = scan_text(input);
        assert_eq!(report.homoglyphs, 7);

        let cleaned = strip_text(input);
        assert_eq!(cleaned, "password secpct box hello Привет Αθήνα");
        assert_eq!(scan_text(&cleaned).total(), 0);
    }

    #[test]
    fn detects_homoglyph_even_when_split_by_zero_width_char() {
        let input = "c\u{200B}\u{0430}nary";
        let report = scan_text(input);
        assert_eq!(report.invisible_chars, 1);
        assert_eq!(report.homoglyphs, 1);
        assert_eq!(strip_text(input), "canary");
    }

    #[test]
    fn detects_and_strips_trailing_whitespace_steganography_preserving_markdown_breaks() {
        let stego = "Line one \t \nLine two\t \r\nLine three\n";
        let report = scan_text(stego);
        assert_eq!(report.trailing_whitespace_lines, 2);

        let cleaned = strip_text(stego);
        assert_eq!(cleaned, "Line one\nLine two\r\nLine three\n");
        assert_eq!(scan_text(&cleaned).total(), 0);

        // Plain two-space markdown break is not falsely flagged
        let md = "Paragraph line  \nNext line\n";
        assert_eq!(scan_text(md).trailing_whitespace_lines, 0);
        assert_eq!(strip_text(md), md);
    }

    #[test]
    fn detects_and_strips_tracking_css_patterns() {
        let html = concat!(
            "<p>Visible text",
            "<span style=\"opacity:0\">CANARY-01</span>",
            "<span style=\"font-size: 0px\">CANARY-02</span>",
            "<span style=\"display:none;max-height:0\">CANARY-03</span>",
            "<img style=\"display:none\" width=\"1\" height=\"1\" src=\"https://track.example/p.gif\">",
            "</p>",
            "<div style=\"background:url(https://track.example/bg.png); color: black\">Body</div>"
        );
        let report = scan_text(html);
        assert!(report.tracking_css >= 5, "report was {:?}", report);

        let cleaned = strip_text(html);
        assert!(!cleaned.contains("CANARY-01"));
        assert!(!cleaned.contains("CANARY-02"));
        assert!(!cleaned.contains("CANARY-03"));
        assert!(!cleaned.contains("track.example/bg.png"));
        assert!(cleaned.contains("Visible text"));
        assert!(cleaned.contains("Body"));
        assert_eq!(scan_text(&cleaned).tracking_css, 0);
    }

    #[test]
    fn detects_and_strips_known_and_high_entropy_canary_url_params() {
        let text = concat!(
            "Check https://example.com/post?id=42&utm_source=leak&mc_eid=abc&fbclid=123&gclid=456&ref=spy&trk=99&sig=K7mP2xQ9vN4wR8zL1cF5hJ0tB3yG#top ",
            "and https://example.org/a?tok=deadbeef0123456789abcdef&slug=welcome-to-the-documentation-page"
        );
        let report = scan_text(text);
        assert_eq!(report.canary_url_params, 8);
        assert_eq!(
            report.flagged_params,
            vec![
                "utm_source",
                "mc_eid",
                "fbclid",
                "gclid",
                "ref",
                "trk",
                "sig",
                "tok"
            ]
        );

        let cleaned = strip_text(text);
        assert_eq!(
            cleaned,
            "Check https://example.com/post?id=42#top and https://example.org/a?slug=welcome-to-the-documentation-page"
        );
        assert_eq!(scan_text(&cleaned).total(), 0);
    }

    #[test]
    fn preserves_html_amp_entities_and_markdown_url_parentheses() {
        let html = "<a href=\"https://example.com/?keep=1&amp;utm_medium=email&amp;ok=2\">link</a>";
        let report = scan_text(html);
        assert_eq!(report.canary_url_params, 1);
        assert_eq!(
            strip_text(html),
            "<a href=\"https://example.com/?keep=1&amp;ok=2\">link</a>"
        );

        let md = "See [docs](https://example.com/path?utm_campaign=q4) now.";
        assert_eq!(strip_text(md), "See [docs](https://example.com/path) now.");
    }

    #[test]
    fn strip_text_is_idempotent_across_combined_canary_traps() {
        let payload = concat!(
            "Confid\u{0435}ntial\u{200B} memo\u{E0042} \t \n",
            "Read https://corp.example/doc?utm_source=exec&canary=9f8a7b6c5d4e3f2a1b0c9d8e&page=1\n",
            "<span style=\"opacity:0\">uid-8841</span>"
        );
        let first_report = scan_text(payload);
        assert!(first_report.invisible_chars >= 1);
        assert!(first_report.tag_chars >= 1);
        assert!(first_report.homoglyphs >= 1);
        assert!(first_report.trailing_whitespace_lines >= 1);
        assert!(first_report.tracking_css >= 1);
        assert!(first_report.canary_url_params >= 2);

        let stripped = strip_text(payload);
        assert_eq!(scan_text(&stripped).total(), 0);
        assert_eq!(strip_text(&stripped), stripped);
    }
}
