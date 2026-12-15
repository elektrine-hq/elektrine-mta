//! Pure-Rust MIME attachment, archive (ZIP/TAR), magic-byte, and HTML-smuggling
//! scanner replacing Rspamd's `mime_types.conf` and ClamAV executable checks.
//!
//! All inspection runs strictly in bounded RAM with zero disk writes.

use data_encoding::BASE64;
use zeroize::Zeroizing;

/// Maximum decoded bytes per attachment inspected in RAM (2 MiB).
const MAX_DECODE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum MIME recursion depth to prevent nested-multipart stack exhaustion.
const MAX_MIME_DEPTH: usize = 8;
/// Maximum parts inspected per message.
const MAX_MIME_PARTS: usize = 64;
/// Maximum ZIP central-directory entries scanned.
const MAX_ARCHIVE_ENTRIES: usize = 512;
/// Maximum claimed uncompressed total before flagging a zip-bomb (512 MiB).
const MAX_ARCHIVE_UNCOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct AttachmentFinding {
    pub symbol: &'static str,
    pub score: f64,
    pub detail: String,
    pub hard_reject: bool,
}

/// Inspects a raw RFC 5322 message for dangerous attachments, dangerous files
/// inside ZIP/TAR archives, disguised executables (magic bytes), Office VBA
/// macros, active PDF JavaScript/Launch actions, and HTML smuggling.
pub fn scan_attachments(raw_msg: &[u8]) -> Vec<AttachmentFinding> {
    let mut findings = Vec::new();
    let mut part_count = 0usize;
    walk_mime_entity(raw_msg, 0, &mut part_count, &mut findings);
    findings
}

/// Returns the score for a dangerous direct attachment extension (matching
/// Elektrine's `mime_types.conf` policy).
pub fn bad_extension_score(ext: &str) -> Option<f64> {
    match ext.to_ascii_lowercase().as_str() {
        "exe" | "dll" | "com" | "bat" | "cmd" | "scr" | "pif" | "msi" | "msp" | "vbs" | "vbe"
        | "jse" | "wsf" | "wsh" | "hta" | "ps1" | "lnk" | "iso" | "img" | "vhd" | "vhdx"
        | "reg" | "cpl" | "chm" => Some(15.0),
        "js" | "cab" | "jar" => Some(10.0),
        _ => None,
    }
}

/// Returns the score for a dangerous extension found inside a ZIP or TAR archive.
pub fn bad_archive_extension_score(ext: &str) -> Option<f64> {
    match ext.to_ascii_lowercase().as_str() {
        "exe" | "dll" | "com" | "bat" | "cmd" | "scr" | "pif" | "msi" | "msp" | "vbs" | "vbe"
        | "js" | "jse" | "wsf" | "wsh" | "hta" | "ps1" | "lnk" | "iso" | "img" | "vhd" | "vhdx"
        | "reg" | "cpl" | "chm" => Some(15.0),
        "jar" | "cab" => Some(10.0),
        _ => None,
    }
}

fn walk_mime_entity(
    entity: &[u8],
    depth: usize,
    part_count: &mut usize,
    findings: &mut Vec<AttachmentFinding>,
) {
    if depth > MAX_MIME_DEPTH || *part_count >= MAX_MIME_PARTS {
        return;
    }
    *part_count += 1;

    let (headers_bytes, body_bytes) = split_headers_body(entity);
    let headers = parse_unfolded_headers(headers_bytes);

    let content_type = header_value(&headers, "content-type").unwrap_or("");
    let content_disp = header_value(&headers, "content-disposition").unwrap_or("");
    let transfer_enc = header_value(&headers, "content-transfer-encoding")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or("text/plain")
        .trim()
        .to_ascii_lowercase();

    if media_type.starts_with("multipart/") {
        if let Some(boundary) = extract_param(content_type, "boundary") {
            let delimiter = format!("--{boundary}");
            let delim_bytes = delimiter.as_bytes();
            let mut pos = 0usize;
            while let Some(rel) = find_subslice(&body_bytes[pos..], delim_bytes) {
                let start = pos + rel + delim_bytes.len();
                if start >= body_bytes.len() {
                    break;
                }
                // Closing boundary `--boundary--`
                if body_bytes[start..].starts_with(b"--") {
                    break;
                }
                let part_start = skip_line_ending(body_bytes, start);
                let next_pos = find_subslice(&body_bytes[part_start..], delim_bytes)
                    .map(|r| part_start + r)
                    .unwrap_or(body_bytes.len());
                let mut part_end = next_pos;
                if part_end >= 2 && &body_bytes[part_end - 2..part_end] == b"\r\n" {
                    part_end -= 2;
                } else if part_end >= 1 && body_bytes[part_end - 1] == b'\n' {
                    part_end -= 1;
                }
                if part_start < part_end {
                    walk_mime_entity(&body_bytes[part_start..part_end], depth + 1, part_count, findings);
                }
                pos = next_pos;
            }
        }
        return;
    }

    // Recurse into embedded message/rfc822 parts.
    if media_type == "message/rfc822" {
        walk_mime_entity(body_bytes, depth + 1, part_count, findings);
        return;
    }

    let filename = extract_filename(content_disp, content_type);
    let is_attachment = filename.is_some()
        || content_disp
            .trim()
            .to_ascii_lowercase()
            .starts_with("attachment")
        || matches!(
            media_type.as_str(),
            "application/octet-stream"
                | "application/zip"
                | "application/x-zip-compressed"
                | "application/x-tar"
                | "application/x-msdownload"
                | "application/x-dosexec"
                | "application/x-executable"
                | "application/pdf"
                | "application/vnd.ms-excel"
                | "application/msword"
        )
        || media_type.starts_with("application/vnd.openxmlformats-officedocument.");

    if let Some(ref fname) = filename {
        inspect_filename(fname, findings);
    }

    // Decode bounded body for content/magic-byte/archive/HTML-smuggling checks.
    let should_decode = is_attachment || media_type == "text/html";
    if !should_decode || body_bytes.is_empty() {
        return;
    }

    let decoded = decode_transfer_body(body_bytes, &transfer_enc);
    if decoded.is_empty() {
        return;
    }

    if media_type == "text/html"
        || filename
            .as_deref()
            .is_some_and(|f| has_any_ext(f, &["htm", "html", "svg"]))
    {
        inspect_html_smuggling(&decoded, is_attachment, findings);
    }

    if is_attachment {
        inspect_magic_bytes(&decoded, filename.as_deref().unwrap_or(""), findings);
        inspect_archives(&decoded, filename.as_deref().unwrap_or(""), findings);
    }
}

fn inspect_filename(filename: &str, findings: &mut Vec<AttachmentFinding>) {
    // Unicode Right-to-Left Override (U+202E) / bidi filename spoofing (e.g. "inv\u{202e}fdp.exe")
    if filename.chars().any(|c| {
        matches!(
            c,
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'
        )
    }) {
        findings.push(AttachmentFinding {
            symbol: "MIME_BIDI_FILENAME_SPOOF",
            score: 15.0,
            detail: "attachment filename contains Unicode bidi override characters".into(),
            hard_reject: true,
        });
    }

    let cleaned = filename.trim().trim_end_matches('.');
    if let Some(ext) = file_extension(cleaned) {
        if let Some(score) = bad_extension_score(ext) {
            findings.push(AttachmentFinding {
                symbol: "MIME_BAD_EXTENSION",
                score,
                detail: format!("blocked attachment extension .{ext}"),
                hard_reject: score >= 15.0,
            });
        }
        // Double-extension disguise like `invoice.pdf.js` or `photo.jpg.exe`
        if let Some(stem) = cleaned.rsplit_once('.').map(|(s, _)| s)
            && let Some(prev_ext) = file_extension(stem)
            && matches!(
                prev_ext.to_ascii_lowercase().as_str(),
                "pdf" | "doc" | "docx" | "xls" | "xlsx" | "jpg" | "jpeg" | "png" | "txt"
            )
            && bad_extension_score(ext).is_some()
        {
            findings.push(AttachmentFinding {
                symbol: "MIME_DOUBLE_EXTENSION",
                score: 5.0,
                detail: format!("double-extension disguise .{prev_ext}.{ext}"),
                hard_reject: true,
            });
        }
    }
}

fn inspect_magic_bytes(data: &[u8], filename: &str, findings: &mut Vec<AttachmentFinding>) {
    // 1. Windows PE/MZ executable (MZ + valid PE header offset or DOS stub)
    if data.len() >= 64 && &data[..2] == b"MZ" {
        let pe_off = u32::from_le_bytes([data[60], data[61], data[62], data[63]]) as usize;
        let has_pe = pe_off + 4 <= data.len() && &data[pe_off..pe_off + 4] == b"PE\0\0";
        let has_dos_msg = find_subslice(&data[..data.len().min(256)], b"DOS mode").is_some();
        if has_pe || has_dos_msg {
            findings.push(AttachmentFinding {
                symbol: "MIME_MAGIC_PE_EXECUTABLE",
                score: 15.0,
                detail: format!("Windows PE/MZ executable payload ({filename})"),
                hard_reject: true,
            });
            return;
        }
    }

    // 2. Linux ELF executable
    if data.len() >= 16 && &data[..4] == b"\x7fELF" {
        findings.push(AttachmentFinding {
            symbol: "MIME_MAGIC_ELF_EXECUTABLE",
            score: 15.0,
            detail: format!("ELF binary payload ({filename})"),
            hard_reject: true,
        });
        return;
    }

    // 3. macOS Mach-O / Universal binary
    if data.len() >= 4
        && matches!(
            &data[..4],
            b"\xFE\xED\xFA\xCE"
                | b"\xCE\xFA\xED\xFE"
                | b"\xFE\xED\xFA\xCF"
                | b"\xCF\xFA\xED\xFE"
                | b"\xCA\xFE\xBA\xBE"
        )
        && !filename.to_ascii_lowercase().ends_with(".class")
    {
        findings.push(AttachmentFinding {
            symbol: "MIME_MAGIC_MACHO_EXECUTABLE",
            score: 15.0,
            detail: format!("Mach-O executable payload ({filename})"),
            hard_reject: true,
        });
        return;
    }

    // 4. Windows Shell Link (.lnk) CLSID header
    if data.len() >= 20
        && data[..4] == [0x4C, 0x00, 0x00, 0x00]
        && data[4..20]
            == [
                0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x46,
            ]
    {
        findings.push(AttachmentFinding {
            symbol: "MIME_MAGIC_WINDOWS_LNK",
            score: 15.0,
            detail: format!("Windows shortcut (.lnk) payload ({filename})"),
            hard_reject: true,
        });
        return;
    }

    // 5. ISO-9660 disk image (`CD001` at sector 16 offset 0x8001)
    if data.len() > 0x8006 && &data[0x8001..0x8006] == b"CD001" {
        findings.push(AttachmentFinding {
            symbol: "MIME_MAGIC_ISO_IMAGE",
            score: 15.0,
            detail: format!("ISO-9660 disk image payload ({filename})"),
            hard_reject: true,
        });
        return;
    }

    // 6. Legacy OLE2 Office document with VBA macros (`_VBA_PROJECT` / `Macros`)
    if data.len() >= 8 && data[..8] == [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1] {
        // UTF-16LE "_VBA_PROJECT" or ASCII "VBA_PROJECT"
        let has_vba = find_subslice(data, b"_\0V\0B\0A\0_\0P\0R\0O\0J\0E\0C\0T\0").is_some()
            || find_subslice(data, b"VBA_PROJECT").is_some();
        if has_vba {
            findings.push(AttachmentFinding {
                symbol: "MIME_OLE_VBA_MACRO",
                score: 10.0,
                detail: format!("OLE2 Office document contains VBA macro ({filename})"),
                hard_reject: false,
            });
        }
    }

    // 7. PDF with active JavaScript or Launch actions
    if data.starts_with(b"%PDF-") {
        let has_js = find_subslice(data, b"/JavaScript").is_some()
            || find_subslice(data, b"/JS ").is_some()
            || find_subslice(data, b"/JS(").is_some();
        let has_launch = find_subslice(data, b"/Launch").is_some();
        let has_open_action = find_subslice(data, b"/OpenAction").is_some()
            || find_subslice(data, b"/AA ").is_some();
        if has_launch {
            findings.push(AttachmentFinding {
                symbol: "MIME_PDF_LAUNCH_ACTION",
                score: 15.0,
                detail: format!("PDF contains /Launch command action ({filename})"),
                hard_reject: true,
            });
        } else if has_js && has_open_action {
            findings.push(AttachmentFinding {
                symbol: "MIME_PDF_AUTO_JS",
                score: 10.0,
                detail: format!("PDF contains auto-executing JavaScript ({filename})"),
                hard_reject: false,
            });
        }
    }
}

fn inspect_archives(data: &[u8], filename: &str, findings: &mut Vec<AttachmentFinding>) {
    // ZIP / OOXML / JAR (`PK\x03\x04` or EOCD `PK\x05\x06`)
    if data.len() >= 22 && (&data[..4] == b"PK\x03\x04" || find_zip_eocd(data).is_some()) {
        inspect_zip_central_directory(data, filename, findings);
        return;
    }

    // POSIX / USTAR TAR (`ustar` at offset 257)
    if data.len() >= 512 && &data[257..262] == b"ustar" {
        inspect_tar_entries(data, findings);
    }
}

fn find_zip_eocd(data: &[u8]) -> Option<usize> {
    // EOCD is at least 22 bytes, comment up to 65535 bytes.
    if data.len() < 22 {
        return None;
    }
    let min_pos = data.len().saturating_sub(22 + 65_535);
    let mut i = data.len() - 22;
    loop {
        if &data[i..i + 4] == b"PK\x05\x06" {
            let comment_len = u16::from_le_bytes([data[i + 20], data[i + 21]]) as usize;
            if i + 22 + comment_len == data.len() {
                return Some(i);
            }
        }
        if i == min_pos {
            break;
        }
        i -= 1;
    }
    None
}

fn inspect_zip_central_directory(
    data: &[u8],
    archive_name: &str,
    findings: &mut Vec<AttachmentFinding>,
) {
    let Some(eocd) = find_zip_eocd(data) else {
        // Fallback: scan local file headers (`PK\x03\x04`) in truncated/streamed ZIPs
        inspect_zip_local_headers(data, findings);
        return;
    };

    let cd_size = u32::from_le_bytes([
        data[eocd + 12],
        data[eocd + 13],
        data[eocd + 14],
        data[eocd + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        data[eocd + 16],
        data[eocd + 17],
        data[eocd + 18],
        data[eocd + 19],
    ]) as usize;

    let Some(cd_end) = cd_offset.checked_add(cd_size) else {
        return;
    };
    if cd_end > data.len() || cd_offset > eocd {
        inspect_zip_local_headers(data, findings);
        return;
    }

    let mut pos = cd_offset;
    let mut entries = 0usize;
    let mut total_uncompressed: u64 = 0;
    let mut total_compressed: u64 = 0;

    while pos + 46 <= cd_end && entries < MAX_ARCHIVE_ENTRIES {
        if &data[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        let flags = u16::from_le_bytes([data[pos + 8], data[pos + 9]]);
        let comp_size = u32::from_le_bytes([
            data[pos + 20],
            data[pos + 21],
            data[pos + 22],
            data[pos + 23],
        ]) as u64;
        let uncomp_size = u32::from_le_bytes([
            data[pos + 24],
            data[pos + 25],
            data[pos + 26],
            data[pos + 27],
        ]) as u64;
        let name_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 30], data[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([data[pos + 32], data[pos + 33]]) as usize;

        let name_start = pos + 46;
        let Some(name_end) = name_start.checked_add(name_len) else {
            break;
        };
        if name_end > cd_end {
            break;
        }

        total_compressed = total_compressed.saturating_add(comp_size);
        total_uncompressed = total_uncompressed.saturating_add(uncomp_size);

        let entry_name = String::from_utf8_lossy(&data[name_start..name_end]);
        check_archive_entry_name(&entry_name, flags & 0x0001 != 0, findings);

        let Some(next) = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
        else {
            break;
        };
        pos = next;
        entries += 1;
    }

    // Zip-bomb heuristic: huge claimed expansion or >100:1 compression ratio above 50 MiB
    if total_uncompressed > MAX_ARCHIVE_UNCOMPRESSED_BYTES
        || (total_uncompressed > 50 * 1024 * 1024
            && total_compressed > 0
            && total_uncompressed / total_compressed > 100)
    {
        findings.push(AttachmentFinding {
            symbol: "MIME_ARCHIVE_BOMB",
            score: 15.0,
            detail: format!("suspicious zip expansion ratio in {archive_name}"),
            hard_reject: true,
        });
    }
}

fn inspect_zip_local_headers(data: &[u8], findings: &mut Vec<AttachmentFinding>) {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos + 30 <= data.len() && count < MAX_ARCHIVE_ENTRIES {
        let Some(rel) = find_subslice(&data[pos..], b"PK\x03\x04") else {
            break;
        };
        let hdr = pos + rel;
        if hdr + 30 > data.len() {
            break;
        }
        let flags = u16::from_le_bytes([data[hdr + 6], data[hdr + 7]]);
        let name_len = u16::from_le_bytes([data[hdr + 26], data[hdr + 27]]) as usize;
        let name_start = hdr + 30;
        let Some(name_end) = name_start.checked_add(name_len) else {
            break;
        };
        if name_end > data.len() {
            break;
        }
        let entry_name = String::from_utf8_lossy(&data[name_start..name_end]);
        check_archive_entry_name(&entry_name, flags & 0x0001 != 0, findings);
        pos = name_end;
        count += 1;
    }
}

fn inspect_tar_entries(data: &[u8], findings: &mut Vec<AttachmentFinding>) {
    let mut pos = 0usize;
    let mut entries = 0usize;
    while pos + 512 <= data.len() && entries < MAX_ARCHIVE_ENTRIES {
        let header = &data[pos..pos + 512];
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let name_end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = String::from_utf8_lossy(&header[..name_end]);
        if !name.is_empty() {
            check_archive_entry_name(&name, false, findings);
        }
        // Parse octal size field (bytes 124..136)
        let size_str = std::str::from_utf8(&header[124..136])
            .unwrap_or("")
            .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
        let file_size = u64::from_str_radix(size_str, 8).unwrap_or(0) as usize;
        let data_blocks = file_size.div_ceil(512).saturating_mul(512);
        let Some(next) = pos.checked_add(512).and_then(|v| v.checked_add(data_blocks)) else {
            break;
        };
        if next <= pos {
            break;
        }
        pos = next;
        entries += 1;
    }
}

fn check_archive_entry_name(
    entry_name: &str,
    encrypted: bool,
    findings: &mut Vec<AttachmentFinding>,
) {
    let lower = entry_name.trim().to_ascii_lowercase();
    if lower.ends_with('/') {
        return;
    }
    // OOXML Office macro binary inside .docm/.xlsm/.pptm
    if lower.ends_with("/vbaproject.bin") || lower == "vbaproject.bin" {
        findings.push(AttachmentFinding {
            symbol: "MIME_OOXML_VBA_MACRO",
            score: 10.0,
            detail: format!("OOXML archive contains VBA macro ({entry_name})"),
            hard_reject: false,
        });
        return;
    }
    if let Some(ext) = file_extension(entry_name.trim().trim_end_matches('.'))
        && let Some(score) = bad_archive_extension_score(ext)
    {
        findings.push(AttachmentFinding {
            symbol: if encrypted {
                "MIME_ENCRYPTED_ARCHIVE_BAD_EXT"
            } else {
                "MIME_ARCHIVE_BAD_EXT"
            },
            score,
            detail: format!("blocked extension .{ext} inside archive ({entry_name})"),
            hard_reject: score >= 15.0,
        });
    }
}

fn inspect_html_smuggling(data: &[u8], is_attachment: bool, findings: &mut Vec<AttachmentFinding>) {
    let lower = Zeroizing::new(
        String::from_utf8_lossy(&data[..data.len().min(256 * 1024)]).to_ascii_lowercase(),
    );
    let has_script = lower.contains("<script");
    let has_blob_download = (lower.contains("new blob(") || lower.contains("mssaveoropenblob"))
        && (lower.contains("createobjecturl") || lower.contains("atob("));
    if has_script && has_blob_download {
        findings.push(AttachmentFinding {
            symbol: "MIME_HTML_SMUGGLING",
            score: if is_attachment { 15.0 } else { 10.0 },
            detail: "HTML smuggling script (Blob/atob payload drop)".into(),
            hard_reject: is_attachment,
        });
    }
}

fn decode_transfer_body(body: &[u8], encoding: &str) -> Zeroizing<Vec<u8>> {
    match encoding {
        "base64" => {
            let mut compact = Zeroizing::new(Vec::with_capacity(body.len().min(MAX_DECODE_BYTES * 4 / 3 + 16)));
            for &b in body {
                if !b.is_ascii_whitespace() {
                    compact.push(b);
                    if compact.len() >= (MAX_DECODE_BYTES * 4 / 3) {
                        break;
                    }
                }
            }
            // Trim trailing incomplete base64 quantum when truncated at cap
            let aligned_len = compact.len() - (compact.len() % 4);
            compact.truncate(aligned_len);
            Zeroizing::new(BASE64.decode(&compact).unwrap_or_default())
        }
        "quoted-printable" => Zeroizing::new(decode_quoted_printable(body, MAX_DECODE_BYTES)),
        _ => Zeroizing::new(body[..body.len().min(MAX_DECODE_BYTES)].to_vec()),
    }
}

fn decode_quoted_printable(input: &[u8], cap: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len().min(cap));
    let mut i = 0usize;
    while i < input.len() && out.len() < cap {
        if input[i] == b'=' {
            if i + 2 < input.len() && input[i + 1] == b'\r' && input[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            if i + 1 < input.len() && input[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if i + 2 < input.len()
                && let (Some(h), Some(l)) = (hex_val(input[i + 1]), hex_val(input[i + 2]))
            {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn split_headers_body(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(pos) = find_subslice(raw, b"\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = find_subslice(raw, b"\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        (raw, &[])
    }
}

pub(crate) fn parse_unfolded_headers(headers_bytes: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(headers_bytes);
    let mut raw_lines: Vec<String> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_end_matches('\r');
        if (trimmed.starts_with(' ') || trimmed.starts_with('\t')) && !raw_lines.is_empty() {
            if let Some(last) = raw_lines.last_mut() {
                last.push(' ');
                last.push_str(trimmed.trim());
            }
        } else if !trimmed.is_empty() {
            raw_lines.push(trimmed.to_string());
        }
    }
    raw_lines
        .into_iter()
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect()
}

fn header_value<'a>(headers: &'a [(String, String)], key: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn extract_filename(content_disp: &str, content_type: &str) -> Option<String> {
    extract_param(content_disp, "filename*")
        .map(|v| strip_rfc2231_prefix(&v))
        .or_else(|| extract_param(content_disp, "filename"))
        .or_else(|| extract_param(content_type, "name*").map(|v| strip_rfc2231_prefix(&v)))
        .or_else(|| extract_param(content_type, "name"))
        .map(|v| decode_rfc2047_simple(&v))
        .filter(|v| !v.is_empty())
}

fn extract_param(header_val: &str, param_name: &str) -> Option<String> {
    let target = param_name.to_ascii_lowercase();
    for segment in header_val.split(';').skip(1) {
        let seg = segment.trim();
        let Some((k, v)) = seg.split_once('=') else {
            continue;
        };
        if k.trim().to_ascii_lowercase() == target {
            let val = v.trim();
            let unquoted = val
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(val);
            return Some(unquoted.to_string());
        }
    }
    None
}

fn strip_rfc2231_prefix(val: &str) -> String {
    // Format: charset'lang'percent-encoded-filename
    let encoded = val.splitn(3, '\'').nth(2).unwrap_or(val);
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_rfc2047_simple(val: &str) -> String {
    let trimmed = val.trim();
    let Some(inner) = trimmed
        .strip_prefix("=?")
        .and_then(|s| s.strip_suffix("?="))
    else {
        return trimmed.to_string();
    };
    let mut parts = inner.splitn(3, '?');
    let _charset = parts.next();
    let enc = parts.next().unwrap_or("");
    let payload = parts.next().unwrap_or("");
    if enc.eq_ignore_ascii_case("B") {
        BASE64
            .decode(payload.as_bytes())
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| trimmed.to_string())
    } else if enc.eq_ignore_ascii_case("Q") {
        let replaced = payload.replace('_', " ");
        String::from_utf8(decode_quoted_printable(replaced.as_bytes(), 1024))
            .unwrap_or_else(|_| trimmed.to_string())
    } else {
        trimmed.to_string()
    }
}

fn file_extension(name: &str) -> Option<&str> {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let (_, ext) = base.rsplit_once('.')?;
    if ext.is_empty() || ext.len() > 16 {
        None
    } else {
        Some(ext)
    }
}

fn has_any_ext(name: &str, exts: &[&str]) -> bool {
    file_extension(name)
        .is_some_and(|e| exts.iter().any(|x| e.eq_ignore_ascii_case(x)))
}

fn skip_line_ending(bytes: &[u8], pos: usize) -> usize {
    if bytes[pos..].starts_with(b"\r\n") {
        pos + 2
    } else if bytes[pos..].starts_with(b"\n") {
        pos + 1
    } else {
        pos
    }
}

pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_single_zip(entry_name: &str, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        // Local file header
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method=store
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc
        out.extend_from_slice(&(content.len() as u32).to_le_bytes());
        out.extend_from_slice(&(content.len() as u32).to_le_bytes());
        out.extend_from_slice(&(entry_name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(entry_name.as_bytes());
        out.extend_from_slice(content);

        let cd_offset = out.len() as u32;
        // Central directory header
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(content.len() as u32).to_le_bytes());
        out.extend_from_slice(&(content.len() as u32).to_le_bytes());
        out.extend_from_slice(&(entry_name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(entry_name.as_bytes());
        let cd_size = (out.len() as u32) - cd_offset;

        // EOCD
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn blocks_exe_inside_zip_and_disguised_pe_magic() {
        let zip = build_single_zip("docs/invoice.pdf.exe", b"hello");
        let msg = format!(
            "From: a@example.com\r\nTo: b@elektrine.com\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"bnd\"\r\n\r\n\
             --bnd\r\nContent-Type: text/plain\r\n\r\nSee attached\r\n\
             --bnd\r\nContent-Type: application/zip\r\n\
             Content-Disposition: attachment; filename=\"bundle.zip\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--bnd--\r\n",
            BASE64.encode(&zip)
        );
        let findings = scan_attachments(msg.as_bytes());
        assert!(
            findings.iter().any(|f| f.symbol == "MIME_ARCHIVE_BAD_EXT" && f.hard_reject),
            "expected MIME_ARCHIVE_BAD_EXT hard reject, got {findings:?}"
        );

        // Disguised PE executable named `.pdf`
        let mut pe = vec![0u8; 128];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe[64..68].copy_from_slice(b"PE\0\0");
        let pe_msg = format!(
            "From: a@example.com\r\nTo: b@elektrine.com\r\nContent-Type: application/pdf\r\n\
             Content-Disposition: attachment; filename=\"statement.pdf\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
            BASE64.encode(&pe)
        );
        let pe_findings = scan_attachments(pe_msg.as_bytes());
        assert!(
            pe_findings
                .iter()
                .any(|f| f.symbol == "MIME_MAGIC_PE_EXECUTABLE" && f.hard_reject),
            "expected PE magic detection, got {pe_findings:?}"
        );
    }

    #[test]
    fn blocks_html_smuggling_and_pdf_launch_while_allowing_clean_pdf() {
        let html_smug = "From: a@example.com\r\nTo: b@elektrine.com\r\n\
            Content-Type: text/html\r\n\
            Content-Disposition: attachment; filename=\"doc.html\"\r\n\r\n\
            <html><script>const b = new Blob([atob('AAAA')]); URL.createObjectURL(b);</script></html>";
        let f1 = scan_attachments(html_smug.as_bytes());
        assert!(f1.iter().any(|f| f.symbol == "MIME_HTML_SMUGGLING" && f.hard_reject));

        let clean_pdf = format!(
            "From: a@example.com\r\nTo: b@elektrine.com\r\nContent-Type: application/pdf\r\n\
             Content-Disposition: attachment; filename=\"receipt.pdf\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
            BASE64.encode(b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n")
        );
        assert!(scan_attachments(clean_pdf.as_bytes()).is_empty());
    }

    #[test]
    fn decode_rfc2047_handles_short_overlapping_delimiters_without_panicking() {
        assert_eq!(decode_rfc2047_simple("=?="), "=?=");
        assert_eq!(decode_rfc2047_simple("=?=?"), "=?=?");
        let msg = "From: a@example.com\r\nTo: b@elektrine.com\r\n\
            Content-Type: application/octet-stream\r\n\
            Content-Disposition: attachment; filename=\"=?=\"\r\n\r\nhello";
        assert!(scan_attachments(msg.as_bytes()).is_empty());
    }
}
