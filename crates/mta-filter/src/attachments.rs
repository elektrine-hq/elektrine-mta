//! Pure-Rust MIME attachment, archive (ZIP/TAR), magic-byte, and HTML-smuggling
//! scanner replacing Rspamd's `mime_types.conf` and ClamAV executable checks.
//!
//! All inspection runs strictly in bounded RAM with zero disk writes.

use zeroize::Zeroizing;

/// Maximum decoded bytes per attachment inspected in the head pass (2 MiB).
const MAX_DECODE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum attachment size inspected for archive tail/Central Directory reads (25 MiB, matching mta-inbound).
const MAX_ATTACHMENT_SCAN_BYTES: usize = 25 * 1024 * 1024;
/// Maximum decoded tail window inspected for ZIP EOCD + Central Directory (2 MiB).
const MAX_ARCHIVE_TAIL_BYTES: usize = 2 * 1024 * 1024;
/// Maximum MIME recursion depth to prevent nested-multipart stack exhaustion.
const MAX_MIME_DEPTH: usize = 8;
/// Maximum parts inspected per message (large enough to defeat text/plain padding evasion).
const MAX_MIME_PARTS: usize = 512;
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
    walk_mime_entity(raw_msg, 0, false, &mut part_count, &mut findings);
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
    parent_is_encrypted: bool,
    part_count: &mut usize,
    findings: &mut Vec<AttachmentFinding>,
) {
    if depth > MAX_MIME_DEPTH {
        if !findings.iter().any(|f| f.symbol == "MIME_DEPTH_LIMIT_EXCEEDED") {
            findings.push(AttachmentFinding {
                symbol: "MIME_DEPTH_LIMIT_EXCEEDED",
                score: 15.0,
                detail: format!("MIME nesting depth exceeded limit ({MAX_MIME_DEPTH})"),
                hard_reject: true,
            });
        }
        return;
    }
    if *part_count >= MAX_MIME_PARTS {
        if !findings.iter().any(|f| f.symbol == "MIME_PART_LIMIT_EXCEEDED") {
            findings.push(AttachmentFinding {
                symbol: "MIME_PART_LIMIT_EXCEEDED",
                score: 15.0,
                detail: format!("MIME part count exceeded limit ({MAX_MIME_PARTS})"),
                hard_reject: true,
            });
        }
        return;
    }
    *part_count += 1;

    let (headers_bytes, body_bytes) = split_headers_body(entity);
    let headers = parse_unfolded_headers(headers_bytes);

    // Flag duplicate MIME structural headers (used for parser-differential evasion)
    // and select the LAST header value to match mta-inbound extraction semantics.
    for dup_key in ["content-type", "content-disposition", "content-transfer-encoding"] {
        let count = headers.iter().filter(|(k, _)| k == dup_key).count();
        if count > 1 {
            findings.push(AttachmentFinding {
                symbol: "MIME_DUPLICATE_PART_HEADER",
                score: 12.0,
                detail: format!("Duplicate {dup_key} header ({count} occurrences) in MIME part"),
                hard_reject: true,
            });
        }
    }

    let content_type = header_value(&headers, "content-type").unwrap_or("");
    let content_disp = header_value(&headers, "content-disposition").unwrap_or("");
    let transfer_enc = normalize_cte(header_value(&headers, "content-transfer-encoding").unwrap_or(""));

    let media_type = split_mime_header_segments(content_type)
        .first()
        .copied()
        .unwrap_or("text/plain")
        .trim()
        .to_ascii_lowercase();

    if media_type.starts_with("multipart/") {
        if let Some(boundary) = extract_mime_param(content_type, "boundary") {
            let delimiter = format!("--{boundary}");
            let end_delimiter = format!("--{boundary}--");
            let child_encrypted = media_type == "multipart/encrypted";
            for part in split_multipart_parts_anchored(
                body_bytes,
                delimiter.as_bytes(),
                end_delimiter.as_bytes(),
            ) {
                if !part.is_empty() {
                    walk_mime_entity(part, depth + 1, child_encrypted, part_count, findings);
                }
            }
        }
        return;
    }

    let filename = extract_filename(content_disp, content_type);
    if let Some(ref fname) = filename {
        inspect_filename(fname, findings);
    }

    // Recurse into embedded message/rfc822 parts.
    if media_type == "message/rfc822" {
        walk_mime_entity(body_bytes, depth + 1, parent_is_encrypted, part_count, findings);
        return;
    }

    // Match mta-inbound extraction semantics: inside `multipart/encrypted`, every
    // leaf part (including `text/plain` and `text/html`) is extracted as an
    // attachment rather than rendered as body text.
    let is_attachment = parent_is_encrypted
        || filename.is_some()
        || content_disp
            .trim()
            .to_ascii_lowercase()
            .starts_with("attachment")
        || (!media_type.is_empty() && media_type != "text/plain" && media_type != "text/html");

    // Decode bounded body for content/magic-byte/archive/HTML-smuggling checks.
    let should_decode = is_attachment || media_type == "text/html";
    if !should_decode || body_bytes.is_empty() {
        return;
    }

    let (decoded, truncated) = decode_transfer_body_head(body_bytes, &transfer_enc);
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
        let fname = filename.as_deref().unwrap_or("");
        inspect_magic_bytes(&decoded, fname, findings);
        inspect_archives(
            &decoded,
            truncated,
            body_bytes,
            &transfer_enc,
            &media_type,
            fname,
            findings,
        );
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

fn looks_like_zip_archive(head: &[u8], media_type: &str, filename: &str) -> bool {
    (head.len() >= 4 && &head[..4] == b"PK\x03\x04")
        || find_zip_eocd(head).is_some()
        || matches!(
            media_type,
            "application/zip" | "application/x-zip-compressed" | "application/java-archive"
        )
        || media_type.starts_with("application/vnd.openxmlformats-officedocument.")
        || has_any_ext(
            filename,
            &["zip", "jar", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "apk"],
        )
}

fn inspect_archives(
    head: &[u8],
    truncated: bool,
    raw_body: &[u8],
    transfer_enc: &str,
    media_type: &str,
    filename: &str,
    findings: &mut Vec<AttachmentFinding>,
) {
    // ZIP / OOXML / JAR (`PK\x03\x04` or EOCD `PK\x05\x06`)
    if head.len() >= 22 && looks_like_zip_archive(head, media_type, filename) {
        if !truncated {
            if !inspect_zip_central_directory(head, 0, filename, findings) {
                inspect_zip_local_headers(head, findings);
            }
            return;
        }

        // Attachment exceeded MAX_DECODE_BYTES: decode the tail window to read the
        // ZIP EOCD and Central Directory up to MAX_ATTACHMENT_SCAN_BYTES.
        let mut cd_inspected = false;
        if let Some((tail_bytes, base_offset, exceeded_cap)) = decode_transfer_body_tail(
            raw_body,
            transfer_enc,
            MAX_ARCHIVE_TAIL_BYTES,
            MAX_ATTACHMENT_SCAN_BYTES,
        ) && !exceeded_cap
        {
            cd_inspected =
                inspect_zip_central_directory(&tail_bytes, base_offset, filename, findings);
        }

        if !cd_inspected {
            inspect_zip_local_headers(head, findings);
            findings.push(AttachmentFinding {
                symbol: "MIME_TRUNCATED_ARCHIVE",
                score: 4.0,
                detail: format!("oversized or truncated ZIP archive could not be fully inspected ({filename})"),
                hard_reject: false,
            });
        }
        return;
    }

    // POSIX / USTAR TAR (`ustar` at offset 257)
    if head.len() >= 512 && &head[257..262] == b"ustar" {
        if !truncated {
            inspect_tar_entries(head, findings);
        } else if transfer_enc != "base64" && transfer_enc != "quoted-printable" {
            let capped = &raw_body[..raw_body.len().min(MAX_ATTACHMENT_SCAN_BYTES)];
            inspect_tar_entries(capped, findings);
            if raw_body.len() > MAX_ATTACHMENT_SCAN_BYTES {
                findings.push(AttachmentFinding {
                    symbol: "MIME_TRUNCATED_ARCHIVE",
                    score: 4.0,
                    detail: format!("oversized TAR archive exceeded scan cap ({filename})"),
                    hard_reject: false,
                });
            }
        } else {
            inspect_tar_entries(head, findings);
            findings.push(AttachmentFinding {
                symbol: "MIME_TRUNCATED_ARCHIVE",
                score: 4.0,
                detail: format!("oversized encoded TAR archive truncated at scan cap ({filename})"),
                hard_reject: false,
            });
        }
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
    base_offset: usize,
    archive_name: &str,
    findings: &mut Vec<AttachmentFinding>,
) -> bool {
    let Some(eocd_rel) = find_zip_eocd(data) else {
        return false;
    };

    let cd_size = u32::from_le_bytes([
        data[eocd_rel + 12],
        data[eocd_rel + 13],
        data[eocd_rel + 14],
        data[eocd_rel + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        data[eocd_rel + 16],
        data[eocd_rel + 17],
        data[eocd_rel + 18],
        data[eocd_rel + 19],
    ]) as usize;

    let Some(eocd_abs) = base_offset.checked_add(eocd_rel) else {
        return false;
    };
    let Some(cd_rel_start) = cd_offset.checked_sub(base_offset) else {
        return false;
    };
    let Some(cd_rel_end) = cd_rel_start.checked_add(cd_size) else {
        return false;
    };
    if cd_rel_end > data.len() || cd_offset > eocd_abs {
        return false;
    }

    let mut pos = cd_rel_start;
    let mut entries = 0usize;
    let mut total_uncompressed: u64 = 0;
    let mut total_compressed: u64 = 0;

    while pos + 46 <= cd_rel_end && entries < MAX_ARCHIVE_ENTRIES {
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
        if name_end > cd_rel_end {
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
    true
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

#[inline]
fn base64_sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

fn decode_base64_lenient_bounded(raw: &[u8], max_bytes: usize) -> (Zeroizing<Vec<u8>>, bool) {
    let mut out = Zeroizing::new(Vec::with_capacity(raw.len().min(max_bytes)));
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;
    let mut truncated = false;

    for &b in raw {
        let Some(v) = base64_sextet(b) else {
            continue;
        };
        if out.len() >= max_bytes {
            truncated = true;
            break;
        }
        quad[qlen] = v;
        qlen += 1;
        if qlen == 4 {
            let b0 = (quad[0] << 2) | (quad[1] >> 4);
            let b1 = (quad[1] << 4) | (quad[2] >> 2);
            let b2 = (quad[2] << 6) | quad[3];
            for byte in [b0, b1, b2] {
                if out.len() < max_bytes {
                    out.push(byte);
                } else {
                    truncated = true;
                }
            }
            qlen = 0;
        }
    }

    if !truncated {
        if qlen == 2 && out.len() < max_bytes {
            out.push((quad[0] << 2) | (quad[1] >> 4));
        } else if qlen == 3 {
            if out.len() < max_bytes {
                out.push((quad[0] << 2) | (quad[1] >> 4));
            } else {
                truncated = true;
            }
            if out.len() < max_bytes {
                out.push((quad[1] << 4) | (quad[2] >> 2));
            } else {
                truncated = true;
            }
        }
    }

    (out, truncated)
}

fn decode_base64_lenient_tail(
    raw: &[u8],
    tail_max_bytes: usize,
    max_total_bytes: usize,
) -> Option<(Zeroizing<Vec<u8>>, usize, bool)> {
    // Count valid base64 sextets (bounded to max_total_bytes).
    let max_syms = (max_total_bytes / 3)
        .saturating_mul(4)
        .saturating_add(4);
    let mut total_syms = 0usize;
    for &b in raw {
        if base64_sextet(b).is_some() {
            total_syms += 1;
            if total_syms > max_syms {
                return Some((Zeroizing::new(Vec::new()), 0, true));
            }
        }
    }
    if total_syms == 0 {
        return None;
    }

    let tail_syms = (tail_max_bytes / 3).saturating_mul(4);
    let start_sym = total_syms.saturating_sub(tail_syms) & !3;
    let base_offset = (start_sym / 4) * 3;
    let expected_tail_bytes = ((total_syms - start_sym) * 3) / 4 + 4;
    let mut out = Zeroizing::new(Vec::with_capacity(expected_tail_bytes.min(tail_max_bytes + 4)));
    let mut seen_syms = 0usize;
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;

    for &b in raw {
        let Some(v) = base64_sextet(b) else {
            continue;
        };
        if seen_syms < start_sym {
            seen_syms += 1;
            continue;
        }
        seen_syms += 1;
        quad[qlen] = v;
        qlen += 1;
        if qlen == 4 {
            out.push((quad[0] << 2) | (quad[1] >> 4));
            out.push((quad[1] << 4) | (quad[2] >> 2));
            out.push((quad[2] << 6) | quad[3]);
            qlen = 0;
        }
    }
    if qlen == 2 {
        out.push((quad[0] << 2) | (quad[1] >> 4));
    } else if qlen == 3 {
        out.push((quad[0] << 2) | (quad[1] >> 4));
        out.push((quad[1] << 4) | (quad[2] >> 2));
    }

    Some((out, base_offset, false))
}

fn decode_transfer_body_head(body: &[u8], encoding: &str) -> (Zeroizing<Vec<u8>>, bool) {
    match encoding {
        "base64" => {
            let (decoded, truncated) = decode_base64_lenient_bounded(body, MAX_DECODE_BYTES);
            if decoded.is_empty() && !body.is_empty() {
                let capped = body.len().min(MAX_DECODE_BYTES);
                (
                    Zeroizing::new(body[..capped].to_vec()),
                    body.len() > MAX_DECODE_BYTES,
                )
            } else {
                (decoded, truncated)
            }
        }
        "quoted-printable" => {
            let (decoded, truncated) = decode_quoted_printable_bounded(body, MAX_DECODE_BYTES);
            (Zeroizing::new(decoded), truncated)
        }
        _ => {
            let capped = body.len().min(MAX_DECODE_BYTES);
            (
                Zeroizing::new(body[..capped].to_vec()),
                body.len() > MAX_DECODE_BYTES,
            )
        }
    }
}

fn decode_transfer_body_tail(
    body: &[u8],
    encoding: &str,
    tail_max_bytes: usize,
    max_total_bytes: usize,
) -> Option<(Zeroizing<Vec<u8>>, usize, bool)> {
    match encoding {
        "base64" => decode_base64_lenient_tail(body, tail_max_bytes, max_total_bytes),
        "quoted-printable" => {
            let (full, truncated) = decode_quoted_printable_bounded(body, max_total_bytes);
            if truncated {
                return Some((Zeroizing::new(Vec::new()), 0, true));
            }
            let start = full.len().saturating_sub(tail_max_bytes);
            Some((Zeroizing::new(full[start..].to_vec()), start, false))
        }
        _ => {
            if body.len() > max_total_bytes {
                return Some((Zeroizing::new(Vec::new()), 0, true));
            }
            let start = body.len().saturating_sub(tail_max_bytes);
            Some((Zeroizing::new(body[start..].to_vec()), start, false))
        }
    }
}

fn decode_quoted_printable_bounded(input: &[u8], cap: usize) -> (Vec<u8>, bool) {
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
    let truncated = i < input.len();
    (out, truncated)
}

fn decode_quoted_printable(input: &[u8], cap: usize) -> Vec<u8> {
    decode_quoted_printable_bounded(input, cap).0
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
    let crlf = find_subslice(raw, b"\r\n\r\n");
    let lf = find_subslice(raw, b"\n\n");
    match (crlf, lf) {
        (Some(c), Some(l)) if c <= l => (&raw[..c], &raw[c + 4..]),
        (Some(_), Some(l)) => (&raw[..l], &raw[l + 2..]),
        (Some(c), None) => (&raw[..c], &raw[c + 4..]),
        (None, Some(l)) => (&raw[..l], &raw[l + 2..]),
        (None, None) => (raw, &[]),
    }
}

/// Splits a multipart body strictly at line-anchored `--boundary` / `--boundary--`
/// delimiters (matching `mta-inbound`'s `split_multipart_parts`), so mid-line
/// occurrences of `--boundary--` can never halt scanning prematurely.
fn split_multipart_parts_anchored<'a>(
    body: &'a [u8],
    delim: &[u8],
    end_delim: &[u8],
) -> Vec<&'a [u8]> {
    let mut parts = Vec::new();
    let mut cursor = 0usize;
    let mut current_start: Option<usize> = None;

    while cursor < body.len() {
        let line_end = body[cursor..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|p| cursor + p + 1)
            .unwrap_or(body.len());
        let line = &body[cursor..line_end];
        let trimmed = line.strip_suffix(b"\n").unwrap_or(line);
        let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
        let trimmed = trimmed.trim_ascii_end();

        if trimmed == end_delim || trimmed.starts_with(end_delim) {
            if let Some(start) = current_start {
                let end = cursor
                    .checked_sub(2)
                    .filter(|&e| body.get(e..cursor) == Some(b"\r\n"))
                    .or_else(|| {
                        cursor
                            .checked_sub(1)
                            .filter(|&e| body.get(e..cursor) == Some(b"\n"))
                    })
                    .unwrap_or(cursor);
                if end >= start {
                    parts.push(&body[start..end]);
                }
            }
            current_start = None;
            break;
        } else if trimmed == delim {
            if let Some(start) = current_start {
                let end = cursor
                    .checked_sub(2)
                    .filter(|&e| body.get(e..cursor) == Some(b"\r\n"))
                    .or_else(|| {
                        cursor
                            .checked_sub(1)
                            .filter(|&e| body.get(e..cursor) == Some(b"\n"))
                    })
                    .unwrap_or(cursor);
                if end >= start {
                    parts.push(&body[start..end]);
                }
            }
            current_start = Some(line_end);
        }
        cursor = line_end;
    }

    // Conservatively inspect any unclosed trailing part as well.
    if let Some(start) = current_start
        && start < body.len()
    {
        let mut end = body.len();
        if end >= 2 && &body[end - 2..end] == b"\r\n" {
            end -= 2;
        } else if end >= 1 && body[end - 1] == b'\n' {
            end -= 1;
        }
        if end > start {
            parts.push(&body[start..end]);
        }
    }

    parts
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
    // Match mta-inbound's last-header-wins semantics on duplicate MIME headers.
    headers
        .iter()
        .rfind(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn normalize_cte(raw: &str) -> String {
    raw.split([';', '('])
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\''))
        .trim()
        .to_ascii_lowercase()
}

fn split_mime_header_segments(header_val: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, ch) in header_val.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => {
                escaped = true;
            }
            '"' => {
                in_quotes = !in_quotes;
            }
            ';' if !in_quotes => {
                segments.push(&header_val[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    segments.push(&header_val[start..]);
    segments
}

fn unquote_mime_param_value_checked(raw_val: &str) -> (String, bool) {
    let trimmed = raw_val.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut out = String::with_capacity(rest.len());
        let mut escaped = false;
        for (i, ch) in rest.char_indices() {
            if escaped {
                out.push(ch);
                escaped = false;
                continue;
            }
            match ch {
                '\\' => escaped = true,
                '"' => {
                    if i + ch.len_utf8() == rest.len() {
                        return (out, true);
                    }
                    break;
                }
                _ => out.push(ch),
            }
        }
        return (trimmed.to_string(), false);
    }
    (trimmed.to_string(), true)
}

fn unquote_mime_param_value(raw_val: &str) -> String {
    unquote_mime_param_value_checked(raw_val).0
}

fn extract_mime_param_raw<'a>(header_val: &'a str, param_name: &str) -> Option<&'a str> {
    for seg in split_mime_header_segments(header_val).into_iter().skip(1) {
        if let Some((k, v)) = seg.split_once('=')
            && k.trim().eq_ignore_ascii_case(param_name)
        {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn extract_mime_param(header_val: &str, param_name: &str) -> Option<String> {
    extract_mime_param_raw(header_val, param_name)
        .map(unquote_mime_param_value)
        .filter(|s| !s.is_empty())
}

fn is_valid_rfc2231_charset(cs: &str) -> bool {
    cs.bytes().all(|b| {
        b.is_ascii_graphic()
            && !matches!(
                b,
                b'(' | b')'
                    | b'<'
                    | b'>'
                    | b'@'
                    | b','
                    | b';'
                    | b':'
                    | b'\\'
                    | b'"'
                    | b'/'
                    | b'['
                    | b']'
                    | b'?'
                    | b'='
                    | b'\''
            )
    })
}

fn is_valid_rfc2231_lang(lang: &str) -> bool {
    lang.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn percent_decode_bytes(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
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
    out
}

fn decode_charset_bytes_lossy(bytes: &[u8], charset: &str) -> String {
    match charset.trim().to_ascii_lowercase().as_str() {
        "iso-8859-1" | "latin1" | "latin-1" | "windows-1252" | "cp1252" => bytes
            .iter()
            .copied()
            .filter(|&b| b != 0)
            .map(char::from)
            .collect(),
        _ => String::from_utf8_lossy(bytes).replace('\0', ""),
    }
}

fn decode_rfc2231_payload(val: &str, allow_charset_split: bool) -> Option<String> {
    let (charset, encoded) = if allow_charset_split
        && let Some((cs, rest)) = val.split_once('\'')
        && let Some((lang, payload)) = rest.split_once('\'')
        && is_valid_rfc2231_charset(cs)
        && is_valid_rfc2231_lang(lang)
    {
        (cs.to_ascii_lowercase(), payload)
    } else {
        ("utf-8".to_string(), val)
    };

    let bytes = percent_decode_bytes(encoded);
    let decoded = decode_charset_bytes_lossy(&bytes, &charset);
    let clean = decoded.trim();
    if clean.is_empty() {
        None
    } else {
        Some(clean.to_string())
    }
}

fn decode_rfc2231_value(raw_val: &str) -> Option<String> {
    let (unquoted, closed_or_unquoted) = unquote_mime_param_value_checked(raw_val);
    decode_rfc2231_payload(&unquoted, closed_or_unquoted)
}

fn extract_mime_filename(header_val: &str, base_param: &str) -> Option<String> {
    let ext_key = format!("{base_param}*");
    if let Some(ext_val) = extract_mime_param_raw(header_val, &ext_key)
        && let Some(decoded) = decode_rfc2231_value(ext_val)
    {
        return Some(decoded);
    }

    let prefix = format!("{base_param}*");
    let mut segments: Vec<(usize, bool, String, bool)> = Vec::new();
    for seg in split_mime_header_segments(header_val).into_iter().skip(1) {
        if let Some((k, v)) = seg.split_once('=') {
            let k_trim = k.trim();
            if k_trim.len() > prefix.len()
                && k_trim
                    .as_bytes()
                    .get(..prefix.len())
                    .is_some_and(|b| b.eq_ignore_ascii_case(prefix.as_bytes()))
            {
                let suffix = &k_trim[prefix.len()..];
                let (idx_str, is_ext) = match suffix.strip_suffix('*') {
                    Some(s) => (s, true),
                    None => (suffix, false),
                };
                if let Ok(idx) = idx_str.parse::<usize>() {
                    let (unquoted, closed) = unquote_mime_param_value_checked(v);
                    segments.push((idx, is_ext, unquoted, closed));
                }
            }
        }
    }
    if !segments.is_empty() {
        segments.sort_by_key(|(idx, _, _, _)| *idx);
        let any_ext = segments.iter().any(|(_, is_ext, _, _)| *is_ext);
        if any_ext {
            let mut combined = String::new();
            let mut allow_charset_split = false;
            for (i, (_, is_ext, val, closed)) in segments.into_iter().enumerate() {
                if i == 0 {
                    allow_charset_split = is_ext && closed;
                }
                if is_ext {
                    combined.push_str(&val);
                } else {
                    for b in val.bytes() {
                        combined.push_str(&format!("%{b:02X}"));
                    }
                }
            }
            if let Some(decoded) = decode_rfc2231_payload(&combined, allow_charset_split) {
                return Some(decoded);
            }
        } else {
            let joined: String = segments.into_iter().map(|(_, _, v, _)| v).collect();
            let decoded = decode_rfc2047_header(&joined);
            if !decoded.trim().is_empty() {
                return Some(decoded.trim().to_string());
            }
        }
    }

    extract_mime_param(header_val, base_param)
        .map(|raw| decode_rfc2047_header(&raw))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn extract_filename(content_disp: &str, content_type: &str) -> Option<String> {
    extract_mime_filename(content_disp, "filename")
        .or_else(|| extract_mime_filename(content_type, "name"))
        .filter(|v| !v.is_empty())
}

fn parse_rfc2047_word_at(s: &str) -> Option<(usize, &str, u8, &str)> {
    let rest = s.strip_prefix("=?")?;
    let q1 = rest.find('?')?;
    let charset = &rest[..q1];
    if charset.is_empty() || charset.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let after_q1 = &rest[q1 + 1..];
    let q2 = after_q1.find('?')?;
    if q2 != 1 {
        return None;
    }
    let encoding = after_q1.as_bytes()[0];
    if !matches!(encoding, b'b' | b'B' | b'q' | b'Q') {
        return None;
    }
    let after_q2 = &after_q1[q2 + 1..];
    let end = after_q2.find("?=")?;
    let payload = &after_q2[..end];
    if payload.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let total_len = 2 + q1 + 1 + q2 + 1 + end + 2;
    Some((total_len, charset, encoding, payload))
}

fn decode_rfc2047_word_bytes(encoding: u8, payload: &str) -> Option<Vec<u8>> {
    match encoding {
        b'b' | b'B' => {
            let (decoded, _) = decode_base64_lenient_bounded(payload.as_bytes(), 4096);
            if decoded.is_empty() && !payload.is_empty() {
                None
            } else {
                Some(decoded.to_vec())
            }
        }
        b'q' | b'Q' => {
            let replaced = payload.replace('_', " ");
            Some(decode_quoted_printable(replaced.as_bytes(), 4096))
        }
        _ => None,
    }
}

fn decode_rfc2047_header(input: &str) -> String {
    if !input.contains("=?") || !input.contains("?=") {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut last_emit = 0usize;
    let mut run_charset: Option<String> = None;
    let mut run_bytes: Vec<u8> = Vec::new();

    let flush_run =
        |out: &mut String, run_charset: &mut Option<String>, run_bytes: &mut Vec<u8>| {
            if let Some(cs) = run_charset.take() {
                out.push_str(&decode_charset_bytes_lossy(run_bytes, &cs));
                run_bytes.clear();
            }
        };

    while let Some(rel_idx) = input[cursor..].find("=?") {
        let word_start = cursor + rel_idx;
        if let Some((word_len, charset, enc, payload)) = parse_rfc2047_word_at(&input[word_start..])
            && let Some(decoded) = decode_rfc2047_word_bytes(enc, payload)
        {
            let between = &input[last_emit..word_start];
            let cs_norm = charset.to_ascii_lowercase();
            let only_ws = between
                .bytes()
                .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'));

            if run_charset.is_some() && only_ws {
                if run_charset.as_deref() != Some(cs_norm.as_str()) {
                    flush_run(&mut out, &mut run_charset, &mut run_bytes);
                    run_charset = Some(cs_norm);
                }
            } else {
                flush_run(&mut out, &mut run_charset, &mut run_bytes);
                out.push_str(between);
                run_charset = Some(cs_norm);
            }
            run_bytes.extend_from_slice(&decoded);
            cursor = word_start + word_len;
            last_emit = cursor;
        } else {
            cursor = word_start + 2;
        }
    }

    flush_run(&mut out, &mut run_charset, &mut run_bytes);
    out.push_str(&input[last_emit..]);
    out
}

#[cfg(test)]
fn decode_rfc2047_simple(val: &str) -> String {
    decode_rfc2047_header(val.trim())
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

pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_encoding::BASE64;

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

    #[test]
    fn catches_mime_parser_differentials_base64_quotes_rfc2231_rfc2047_and_cte() {
        let mut pe = vec![0u8; 128];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe[64..68].copy_from_slice(b"PE\0\0");

        // 1. Unpadded + dirty Base64 with quoted/commented CTE inside a quoted-semicolon boundary.
        let dirty_b64 = format!("!{}#", BASE64.encode(&pe).trim_end_matches('='));
        let msg_b64 = format!(
            "From: a@example.com\r\nTo: b@elektrine.com\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"bnd;part\"\r\n\r\n\
             --bnd;part\r\n\
             Content-Type: application/pdf\r\n\
             Content-Disposition: attachment; filename=\"report;2026.pdf\"\r\n\
             Content-Transfer-Encoding: \"base64\" (comment)\r\n\r\n\
             {dirty_b64}\r\n\
             --bnd;part--\r\n"
        );
        let f_b64 = scan_attachments(msg_b64.as_bytes());
        assert!(
            f_b64
                .iter()
                .any(|f| f.symbol == "MIME_MAGIC_PE_EXECUTABLE" && f.hard_reject),
            "expected PE magic detection despite dirty base64/quoted boundary/commented CTE, got {f_b64:?}"
        );

        // 2. RFC 2231 filename continuations (filename*0 + filename*1).
        let msg_2231 = "From: a@example.com\r\nTo: b@elektrine.com\r\n\
            Content-Type: application/octet-stream\r\n\
            Content-Disposition: attachment; filename*0=\"invoice.\"; filename*1=\"pdf.exe\"\r\n\r\nhello";
        let f_2231 = scan_attachments(msg_2231.as_bytes());
        assert!(
            f_2231.iter().any(|f| f.symbol == "MIME_BAD_EXTENSION" && f.hard_reject),
            "expected RFC 2231 continuation detection, got {f_2231:?}"
        );
        assert!(
            f_2231.iter().any(|f| f.symbol == "MIME_DOUBLE_EXTENSION" && f.hard_reject),
            "expected double-extension detection on RFC 2231 continuation, got {f_2231:?}"
        );

        // 3. Multi-word RFC 2047 filename.
        let w1 = BASE64.encode(b"invoice.pdf");
        let w2 = BASE64.encode(b".exe");
        let msg_2047 = format!(
            "From: a@example.com\r\nTo: b@elektrine.com\r\n\
             Content-Type: application/octet-stream\r\n\
             Content-Disposition: attachment; filename=\"=?UTF-8?B?{w1}?= =?UTF-8?B?{w2}?=\"\r\n\r\nhello"
        );
        let f_2047 = scan_attachments(msg_2047.as_bytes());
        assert!(
            f_2047.iter().any(|f| f.symbol == "MIME_BAD_EXTENSION" && f.hard_reject),
            "expected multi-word RFC 2047 detection, got {f_2047:?}"
        );
    }

    #[test]
    fn inspects_zip_central_directory_from_tail_beyond_2mib_cap() {
        // Build a 2-entry ZIP where entry 1 is >2 MiB of harmless padding and
        // entry 2 is a trailing `.exe` whose local header and Central Directory
        // live past MAX_DECODE_BYTES (2 MiB).
        let pad_name = "readme.txt";
        let pad_data = vec![b'A'; MAX_DECODE_BYTES + 256 * 1024];
        let bad_name = "dropper.exe";
        let bad_data = b"payload";

        let mut zip = Vec::with_capacity(pad_data.len() + 1024);
        let write_lh = |out: &mut Vec<u8>, name: &str, data: &[u8]| -> u32 {
            let off = out.len() as u32;
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
            off
        };
        let off1 = write_lh(&mut zip, pad_name, &pad_data);
        let off2 = write_lh(&mut zip, bad_name, bad_data);

        let cd_offset = zip.len() as u32;
        let write_cd = |out: &mut Vec<u8>, name: &str, data_len: usize, lh_off: u32| {
            out.extend_from_slice(b"PK\x01\x02");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(data_len as u32).to_le_bytes());
            out.extend_from_slice(&(data_len as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&lh_off.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
        };
        write_cd(&mut zip, pad_name, pad_data.len(), off1);
        write_cd(&mut zip, bad_name, bad_data.len(), off2);
        let cd_size = (zip.len() as u32) - cd_offset;

        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&2u16.to_le_bytes());
        zip.extend_from_slice(&2u16.to_le_bytes());
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&cd_offset.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());

        let msg = format!(
            "From: a@example.com\r\nTo: b@elektrine.com\r\n\
             Content-Type: application/zip\r\n\
             Content-Disposition: attachment; filename=\"large.zip\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
            BASE64.encode(&zip)
        );
        let findings = scan_attachments(msg.as_bytes());
        assert!(
            findings
                .iter()
                .any(|f| f.symbol == "MIME_ARCHIVE_BAD_EXT" && f.hard_reject),
            "expected tail Central Directory scan to catch trailing .exe beyond 2 MiB, got {findings:?}"
        );
    }

    #[test]
    fn h34_fixes_boundary_anchoring_lf_split_limits_and_multipart_encrypted_text() {
        let mut pe = vec![0u8; 128];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe[64..68].copy_from_slice(b"PE\0\0");

        // 1. Mid-line `--bnd--` inside part 1 MUST NOT halt scanning before part 2.
        let msg_midline = format!(
            "From: a@example.com\r\nTo: b@elektrine.com\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"bnd\"\r\n\r\n\
             --bnd\r\nContent-Type: text/plain\r\n\r\nharmless decoy --bnd-- mid-line text\r\n\
             --bnd\r\nContent-Type: application/octet-stream\r\n\
             Content-Disposition: attachment; filename=\"payload.exe\"\r\n\r\nhello\r\n\
             --bnd--\r\n"
        );
        let f_mid = scan_attachments(msg_midline.as_bytes());
        assert!(
            f_mid
                .iter()
                .any(|f| f.symbol == "MIME_BAD_EXTENSION" && f.hard_reject),
            "mid-line closing boundary must not hide subsequent attachment: {f_mid:?}"
        );

        // 2. Earliest header/body separator (`\n\n` before later `\r\n\r\n`) matches mta-inbound.
        let msg_lflf = format!(
            "From: a@example.com\nTo: b@elektrine.com\nContent-Type: multipart/mixed; boundary=\"b1\"\n\n\
             --b1\nContent-Type: text/plain\n\nDecoy Content-Type: text/plain\r\n\r\n\
             --b1\nContent-Type: application/pdf\nContent-Disposition: attachment; filename=\"doc.pdf\"\n\
             Content-Transfer-Encoding: base64\n\n{}\n--b1--\n",
            BASE64.encode(&pe)
        );
        let f_lf = scan_attachments(msg_lflf.as_bytes());
        assert!(
            f_lf.iter()
                .any(|f| f.symbol == "MIME_MAGIC_PE_EXECUTABLE" && f.hard_reject),
            "LF-LF before CRLF-CRLF must split at LF-LF and scan attachments: {f_lf:?}"
        );

        // 3. `multipart/encrypted` `text/plain` part (extracted as attachment by mta-inbound) is scanned.
        let msg_enc = format!(
            "From: a@example.com\r\nTo: b@elektrine.com\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"enc\"\r\n\r\n\
             --enc\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n\
             --enc--\r\n",
            BASE64.encode(&pe)
        );
        let f_enc = scan_attachments(msg_enc.as_bytes());
        assert!(
            f_enc
                .iter()
                .any(|f| f.symbol == "MIME_MAGIC_PE_EXECUTABLE" && f.hard_reject),
            "multipart/encrypted text/plain part must be scanned for magic bytes: {f_enc:?}"
        );

        // 4. Exceeding MAX_MIME_PARTS triggers hard_reject instead of silent skip.
        let mut padded = String::from(
            "From: a@example.com\r\nTo: b@elektrine.com\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"pad\"\r\n\r\n",
        );
        for _ in 0..(MAX_MIME_PARTS + 5) {
            padded.push_str("--pad\r\nContent-Type: text/plain\r\n\r\nx\r\n");
        }
        padded.push_str("--pad--\r\n");
        let f_pad = scan_attachments(padded.as_bytes());
        assert!(
            f_pad
                .iter()
                .any(|f| f.symbol == "MIME_PART_LIMIT_EXCEEDED" && f.hard_reject),
            "exceeding MAX_MIME_PARTS must hard_reject: {f_pad:?}"
        );

        // 5. Exceeding MAX_MIME_DEPTH triggers hard_reject instead of silent skip.
        let mut nested = String::from("Content-Type: text/plain\r\n\r\nleaf");
        for lvl in (0..=(MAX_MIME_DEPTH + 1)).rev() {
            nested = format!(
                "Content-Type: multipart/mixed; boundary=\"d{lvl}\"\r\n\r\n\
                 --d{lvl}\r\n{nested}\r\n--d{lvl}--\r\n"
            );
        }
        let f_depth = scan_attachments(nested.as_bytes());
        assert!(
            f_depth
                .iter()
                .any(|f| f.symbol == "MIME_DEPTH_LIMIT_EXCEEDED" && f.hard_reject),
            "exceeding MAX_MIME_DEPTH must hard_reject: {f_depth:?}"
        );
    }
}
