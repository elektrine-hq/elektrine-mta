//! CSP-safe Theme Studio engine shared by `arblarg_node` and `social_pds`.
//!
//! Themes live purely in signed runtime config (never baked into the UKI), so
//! every customized node keeps the exact same reproducible AMD SEV-SNP
//! measurement while preventing tracker/CDN IP leaks and CSS/HTML XSS.

use std::collections::BTreeMap;

use data_encoding::{BASE64, BASE64URL, BASE64URL_NOPAD};
use serde::{Deserialize, Serialize};

pub const STRICT_HTML_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ThemeConfig {
    pub preset: String,
    pub layout: String,
    pub title: String,
    pub tagline: String,
    pub accent_color: String,
    pub background_color: String,
    pub surface_color: String,
    pub text_color: String,
    pub font_family: String,
    pub radius: String,
    pub color_scheme: String,
    pub banner_data_url: Option<String>,
    pub logo_data_url: Option<String>,
    pub custom_css: String,
    pub custom_emoji: BTreeMap<String, String>,
}

impl Default for ThemeConfig {
    fn default() -> Self {
        Self::for_preset("minimal")
    }
}

impl ThemeConfig {
    pub fn for_preset(preset: &str) -> Self {
        match preset.trim().to_ascii_lowercase().as_str() {
            "brutalist" => Self {
                preset: "brutalist".to_string(),
                layout: "microblog".to_string(),
                title: "Sovereign Node".to_string(),
                tagline: "Hardware-attested AMD SEV-SNP community instance".to_string(),
                accent_color: "#ff6a24".to_string(),
                background_color: "#09090b".to_string(),
                surface_color: "#18181b".to_string(),
                text_color: "#fafafa".to_string(),
                font_family: "mono".to_string(),
                radius: "sharp".to_string(),
                color_scheme: "dark".to_string(),
                banner_data_url: None,
                logo_data_url: None,
                custom_css: String::new(),
                custom_emoji: BTreeMap::new(),
            },
            "terminal" => Self {
                preset: "terminal".to_string(),
                layout: "terminal".to_string(),
                title: "Sovereign Node".to_string(),
                tagline: "Zero-log SEV-SNP enclave".to_string(),
                accent_color: "#22c55e".to_string(),
                background_color: "#030712".to_string(),
                surface_color: "#0b1120".to_string(),
                text_color: "#dcfce7".to_string(),
                font_family: "mono".to_string(),
                radius: "sharp".to_string(),
                color_scheme: "dark".to_string(),
                banner_data_url: None,
                logo_data_url: None,
                custom_css: String::new(),
                custom_emoji: BTreeMap::new(),
            },
            "paper" => Self {
                preset: "paper".to_string(),
                layout: "blog".to_string(),
                title: "Sovereign Node".to_string(),
                tagline: "Independent publishing & community".to_string(),
                accent_color: "#b45309".to_string(),
                background_color: "#faf8f5".to_string(),
                surface_color: "#ffffff".to_string(),
                text_color: "#1c1917".to_string(),
                font_family: "serif".to_string(),
                radius: "soft".to_string(),
                color_scheme: "light".to_string(),
                banner_data_url: None,
                logo_data_url: None,
                custom_css: String::new(),
                custom_emoji: BTreeMap::new(),
            },
            "retro" => Self {
                preset: "retro".to_string(),
                layout: "linklog".to_string(),
                title: "Sovereign Node".to_string(),
                tagline: "Small Web node on AMD SEV-SNP".to_string(),
                accent_color: "#ec4899".to_string(),
                background_color: "#1e1b4b".to_string(),
                surface_color: "#312e81".to_string(),
                text_color: "#f8fafc".to_string(),
                font_family: "mono".to_string(),
                radius: "sharp".to_string(),
                color_scheme: "dark".to_string(),
                banner_data_url: None,
                logo_data_url: None,
                custom_css: String::new(),
                custom_emoji: BTreeMap::new(),
            },
            "high_contrast" => Self {
                preset: "high_contrast".to_string(),
                layout: "microblog".to_string(),
                title: "Sovereign Node".to_string(),
                tagline: "Accessible hardware-attested instance".to_string(),
                accent_color: "#38bdf8".to_string(),
                background_color: "#000000".to_string(),
                surface_color: "#111111".to_string(),
                text_color: "#ffffff".to_string(),
                font_family: "sans".to_string(),
                radius: "soft".to_string(),
                color_scheme: "dark".to_string(),
                banner_data_url: None,
                logo_data_url: None,
                custom_css: String::new(),
                custom_emoji: BTreeMap::new(),
            },
            _ => Self {
                preset: "minimal".to_string(),
                layout: "microblog".to_string(),
                title: "Sovereign Node".to_string(),
                tagline: "Private AMD SEV-SNP attested instance".to_string(),
                accent_color: "#5ec8ff".to_string(),
                background_color: "#0c0f14".to_string(),
                surface_color: "#131820".to_string(),
                text_color: "#dce6f0".to_string(),
                font_family: "sans".to_string(),
                radius: "sharp".to_string(),
                color_scheme: "dark".to_string(),
                banner_data_url: None,
                logo_data_url: None,
                custom_css: String::new(),
                custom_emoji: BTreeMap::new(),
            },
        }
    }

    /// Parses a full or partial JSON theme payload, applying `ThemeConfig::for_preset`
    /// as the base for any omitted fields so `{"preset":"paper","title":"..."}` picks up
    /// the preset's colors, typography, and color scheme instead of falling back to `minimal`.
    pub fn from_json_slice(raw: &[u8]) -> Result<Self, String> {
        let val: serde_json::Value =
            serde_json::from_slice(raw).map_err(|e| format!("invalid theme json: {e}"))?;
        let obj = val
            .as_object()
            .ok_or_else(|| "theme payload must be a JSON object".to_string())?;
        let preset = obj
            .get("preset")
            .and_then(|v| v.as_str())
            .unwrap_or("minimal");
        let mut base = serde_json::to_value(Self::for_preset(preset))
            .map_err(|e| format!("theme serialize error: {e}"))?;
        if let Some(base_obj) = base.as_object_mut() {
            for (k, v) in obj {
                if !v.is_null() || matches!(k.as_str(), "banner_data_url" | "logo_data_url") {
                    base_obj.insert(k.clone(), v.clone());
                }
            }
        }
        serde_json::from_value::<Self>(base)
            .map(Self::sanitized)
            .map_err(|e| format!("invalid theme fields: {e}"))
    }

    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        Self::from_json_slice(raw.as_bytes())
    }

    /// Loads theme configuration from `NODE_THEME_B64` (preferred, immune to shell
    /// metacharacters and arbitrary CSS/data-URL size) falling back to `NODE_THEME_JSON`.
    pub fn from_env() -> Option<Self> {
        if let Ok(b64) = std::env::var("NODE_THEME_B64") {
            let trimmed = b64.trim();
            if !trimmed.is_empty() {
                let decoded = BASE64URL_NOPAD
                    .decode(trimmed.as_bytes())
                    .or_else(|_| BASE64URL.decode(trimmed.as_bytes()))
                    .or_else(|_| BASE64.decode(trimmed.as_bytes()))
                    .ok()?;
                return Self::from_json_slice(&decoded).ok();
            }
        }
        std::env::var("NODE_THEME_JSON")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .and_then(|raw| Self::from_json_str(&raw).ok())
    }

    /// Sanitizes all user-supplied theme tokens so no external tracking URLs,
    /// script tags, or unsafe CSS constructs can ever reach rendered output.
    pub fn sanitized(mut self) -> Self {
        let base = Self::for_preset(&self.preset);
        self.preset = base.preset;
        self.layout = match self.layout.trim().to_ascii_lowercase().as_str() {
            "microblog" | "blog" | "gallery" | "linklog" | "terminal" => {
                self.layout.trim().to_ascii_lowercase()
            }
            _ => base.layout,
        };
        self.title = truncate_clean(&self.title, 80, &base.title);
        self.tagline = truncate_clean(&self.tagline, 200, &base.tagline);
        self.accent_color = sanitize_hex_color(&self.accent_color, &base.accent_color);
        self.background_color = sanitize_hex_color(&self.background_color, &base.background_color);
        self.surface_color = sanitize_hex_color(&self.surface_color, &base.surface_color);
        self.text_color = sanitize_hex_color(&self.text_color, &base.text_color);
        self.font_family = match self.font_family.trim().to_ascii_lowercase().as_str() {
            "sans" | "serif" | "mono" | "system" => self.font_family.trim().to_ascii_lowercase(),
            _ => base.font_family,
        };
        self.radius = match self.radius.trim().to_ascii_lowercase().as_str() {
            "sharp" | "soft" | "rounded" | "pill" => self.radius.trim().to_ascii_lowercase(),
            _ => base.radius,
        };
        self.color_scheme = match self.color_scheme.trim().to_ascii_lowercase().as_str() {
            "dark" | "light" => self.color_scheme.trim().to_ascii_lowercase(),
            _ => base.color_scheme,
        };
        self.banner_data_url = self
            .banner_data_url
            .and_then(|u| sanitize_safe_image_url(&u));
        self.logo_data_url = self.logo_data_url.and_then(|u| sanitize_safe_image_url(&u));
        self.custom_css = sanitize_custom_css(&self.custom_css);

        let mut clean_emoji = BTreeMap::new();
        for (shortcode, val) in self.custom_emoji.into_iter().take(64) {
            let code = shortcode.trim().to_ascii_lowercase();
            if !code.is_empty()
                && code.len() <= 32
                && code
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                let v = val.trim();
                if !v.is_empty() && v.len() <= 256 && !v.contains('<') && !v.contains('>') {
                    clean_emoji.insert(code, v.to_string());
                }
            }
        }
        self.custom_emoji = clean_emoji;
        self
    }

    pub fn render_css(&self) -> String {
        let font_stack = match self.font_family.as_str() {
            "mono" => "ui-monospace, 'Geist Mono', SFMono-Regular, Menlo, Monaco, Consolas, monospace",
            "serif" => "ui-serif, Georgia, Cambria, 'Times New Roman', serif",
            _ => "'Geist', ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif",
        };
        let radius_px = match self.radius.as_str() {
            "sharp" => "0px",
            "soft" => "2px",
            "pill" => "10px",
            _ => "4px",
        };

        let mut css = format!(
            ":root {{\n\
               color-scheme: {};\n\
               --elk-accent: {};\n\
               --elk-bg: {};\n\
               --elk-surface: {};\n\
               --elk-text: {};\n\
               --elk-font: {};\n\
               --elk-mono: 'Geist Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;\n\
               --elk-radius: {};\n\
               --elk-border: color-mix(in srgb, var(--elk-text) 12%, var(--elk-bg));\n\
               --elk-muted: color-mix(in srgb, var(--elk-text) 56%, var(--elk-bg));\n\
               --elk-faint: color-mix(in srgb, var(--elk-text) 36%, var(--elk-bg));\n\
               --elk-accent-ink: {};\n\
             }}\n\
             *, *::before, *::after {{ box-sizing: border-box; }}\n\
             html, body {{ margin: 0; padding: 0; }}\n\
             body {{\n\
               background: var(--elk-bg);\n\
               color: var(--elk-text);\n\
               font-family: var(--elk-font);\n\
               font-size: 15px;\n\
               line-height: 1.6;\n\
               -webkit-font-smoothing: antialiased;\n\
             }}\n\
             a {{ color: inherit; text-decoration: underline; text-decoration-color: var(--elk-border); text-underline-offset: 3px; }}\n\
             a:hover {{ color: var(--elk-accent); text-decoration-color: var(--elk-accent); }}\n\
             code {{ font-family: var(--elk-mono); font-size: 0.85em; }}\n\
             .page {{ max-width: 620px; margin: 0 auto; padding: 3rem 1.25rem 5rem; }}\n\
             .page-narrow {{ max-width: 440px; margin: 0 auto; padding: 5rem 1.25rem 4rem; }}\n\
             .banner {{ width: 100%; max-height: 200px; object-fit: cover; display: block; border: 1px solid var(--elk-border); border-radius: var(--elk-radius); margin-bottom: 1.5rem; }}\n\
             .head {{ display: flex; align-items: baseline; justify-content: space-between; gap: 1rem; padding-bottom: 1.25rem; border-bottom: 1px solid var(--elk-border); }}\n\
             .head-left {{ display: flex; align-items: center; gap: 0.75rem; min-width: 0; }}\n\
             .logo {{ width: 32px; height: 32px; object-fit: cover; border: 1px solid var(--elk-border); border-radius: var(--elk-radius); flex-shrink: 0; }}\n\
             h1 {{ margin: 0; font-size: 1.15rem; font-weight: 600; letter-spacing: -0.015em; line-height: 1.3; }}\n\
             .handle {{ font-family: var(--elk-mono); font-size: 0.78rem; color: var(--elk-muted); margin-top: 0.1rem; }}\n\
             .bio {{ margin: 0.85rem 0 0; color: var(--elk-muted); font-size: 0.92rem; }}\n\
             .nav {{ display: flex; gap: 0.9rem; flex-shrink: 0; font-size: 0.82rem; color: var(--elk-muted); }}\n\
             .nav a {{ text-decoration: none; }}\n\
             .nav a:hover {{ color: var(--elk-text); }}\n\
             .feed {{ margin-top: 0.5rem; }}\n\
             .post {{ padding: 1.25rem 0; border-bottom: 1px solid var(--elk-border); }}\n\
             .post-title {{ margin: 0 0 0.35rem; font-size: 1.02rem; font-weight: 600; }}\n\
             .post-body {{ margin: 0; white-space: pre-wrap; word-break: break-word; }}\n\
             .post-date {{ margin-top: 0.45rem; font-family: var(--elk-mono); font-size: 0.74rem; color: var(--elk-faint); }}\n\
             .empty {{ padding: 2.5rem 0; color: var(--elk-muted); font-size: 0.9rem; }}\n\
             .grid-gallery {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 0.85rem; margin-top: 1.25rem; }}\n\
             .tile {{ background: var(--elk-surface); border: 1px solid var(--elk-border); border-radius: var(--elk-radius); padding: 0.9rem; }}\n\
             .card {{ background: var(--elk-surface); border: 1px solid var(--elk-border); border-radius: var(--elk-radius); padding: 1.5rem; }}\n\
             .channels {{ list-style: none; margin: 1.1rem 0 1.25rem; padding: 0; border-top: 1px solid var(--elk-border); }}\n\
             .channels li {{ padding: 0.5rem 0; border-bottom: 1px solid var(--elk-border); font-family: var(--elk-mono); font-size: 0.84rem; color: var(--elk-muted); }}\n\
             .btn {{ display: inline-block; background: var(--elk-accent); color: var(--elk-accent-ink); border: 1px solid var(--elk-accent); border-radius: var(--elk-radius); padding: 0.5rem 0.95rem; font-size: 0.85rem; font-weight: 500; text-decoration: none; }}\n\
             .btn:hover {{ opacity: 0.9; color: var(--elk-accent-ink); text-decoration: none; }}\n\
             .foot {{ margin-top: 2.5rem; padding-top: 1rem; border-top: 1px solid var(--elk-border); display: flex; flex-wrap: wrap; gap: 0.4rem 1rem; font-family: var(--elk-mono); font-size: 0.72rem; color: var(--elk-faint); }}\n\
             .foot a {{ color: var(--elk-faint); text-decoration: none; }}\n\
             .foot a:hover {{ color: var(--elk-text); }}\n",
            self.color_scheme,
            self.accent_color,
            self.background_color,
            self.surface_color,
            self.text_color,
            font_stack,
            radius_px,
            if self.color_scheme == "light" { "#ffffff" } else { "#03131f" }
        );
        if !self.custom_css.is_empty() {
            css.push_str("\n/* Custom Node CSS (sanitized, zero external URLs) */\n");
            css.push_str(&self.custom_css);
            css.push('\n');
        }
        css
    }

    pub fn render_page(
        &self,
        page_title: &str,
        badge_text: &str,
        body_html: &str,
    ) -> String {
        self.render_page_with_css(page_title, badge_text, body_html, "/theme.css")
    }

    pub fn render_page_with_css(
        &self,
        page_title: &str,
        badge_text: &str,
        body_html: &str,
        css_href: &str,
    ) -> String {
        self.render_shell(page_title, badge_text, body_html, css_href, "", false)
    }

    pub fn render_shell(
        &self,
        page_title: &str,
        _badge_text: &str,
        body_html: &str,
        css_href: &str,
        _nav_links_html: &str,
        narrow: bool,
    ) -> String {
        let banner_html = if narrow {
            String::new()
        } else {
            match &self.banner_data_url {
                Some(src) => format!(
                    r#"<img class="banner" src="{}" alt="" />"#,
                    escape_html(src)
                ),
                None => String::new(),
            }
        };
        let wrap_class = if narrow { "page-narrow" } else { "page" };
        format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\" />\
             <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\" />\
             <title>{}</title><link rel=\"stylesheet\" href=\"{}\" /></head>\
             <body><main class=\"{wrap_class}\">{banner_html}{body_html}</main></body></html>",
            escape_html(page_title),
            escape_html(css_href),
        )
    }
}

pub fn sanitize_hex_color(raw: &str, fallback: &str) -> String {
    let s = raw.trim();
    if (s.len() == 4 || s.len() == 7)
        && s.starts_with('#')
        && s[1..].chars().all(|c| c.is_ascii_hexdigit())
    {
        s.to_ascii_lowercase()
    } else {
        fallback.to_string()
    }
}

pub fn sanitize_safe_image_url(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 350 * 1024 {
        return None;
    }
    if s.starts_with('/') && !s.starts_with("//") && !s.contains('"') && !s.contains('<') {
        return Some(s.to_string());
    }
    // Allow only safe raster data URIs (no SVG data URIs to avoid embedded scripts).
    let lower = s.to_ascii_lowercase();
    if (lower.starts_with("data:image/png;base64,")
        || lower.starts_with("data:image/webp;base64,")
        || lower.starts_with("data:image/jpeg;base64,")
        || lower.starts_with("data:image/gif;base64,"))
        && !s.contains('<')
        && !s.contains('>')
        && !s.contains('"')
    {
        return Some(s.to_string());
    }
    None
}

/// Strips dangerous CSS constructs (`@import`, remote `url(...)`, `expression(`,
/// `behavior:`, `</style`, `javascript:`) so user themes cannot exfiltrate
/// visitor IPs or break out of `<style>`.
pub fn sanitize_custom_css(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let clipped: String = trimmed.chars().take(8192).collect();
    // Reject CSS backslash escapes (`\75 rl(...)`, `@\69 mport`) and CSS comments
    // (`u/**/rl(...)`) that could bypass substring matching.
    if clipped.contains('\\') || clipped.contains("/*") || clipped.contains("*/") {
        return String::new();
    }
    let lower_no_ws: String = clipped
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let forbidden = [
        "@import",
        "@charset",
        "@namespace",
        "url(",
        "src(",
        "image-set(",
        "-webkit-image-set(",
        "expression(",
        "javascript:",
        "vbscript:",
        "behavior:",
        "-moz-binding",
        "</style",
        "<script",
    ];
    if forbidden.iter().any(|tok| lower_no_ws.contains(tok)) {
        return String::new();
    }
    clipped
}

fn truncate_clean(raw: &str, max_chars: usize, fallback: &str) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect();
    if clean.is_empty() {
        fallback.to_string()
    } else {
        clean
    }
}

pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn theme_sanitizer_rejects_external_css_and_svg_data_urls() {
        let mut cfg = ThemeConfig::for_preset("terminal");
        cfg.accent_color = "red; background:url(https://evil.example/track)".to_string();
        cfg.custom_css = "@import url('https://evil.example/x.css'); body{color:red}".to_string();
        cfg.banner_data_url = Some("data:image/svg+xml;base64,PHN2Zz4=".to_string());
        cfg.logo_data_url = Some("https://cdn.evil.example/logo.png".to_string());
        let clean = cfg.sanitized();

        assert_eq!(clean.accent_color, "#22c55e");
        assert!(clean.custom_css.is_empty());
        assert!(clean.banner_data_url.is_none());
        assert!(clean.logo_data_url.is_none());
    }

    #[test]
    fn theme_sanitizer_accepts_safe_tokens_and_css() {
        let mut cfg = ThemeConfig::for_preset("paper");
        cfg.accent_color = "#10B981".to_string();
        cfg.custom_css = ".card { border-width: 2px; }".to_string();
        cfg.logo_data_url = Some("data:image/png;base64,iVBORw0KGgo=".to_string());
        let clean = cfg.sanitized();

        assert_eq!(clean.accent_color, "#10b981");
        assert_eq!(clean.custom_css, ".card { border-width: 2px; }");
        assert!(clean.logo_data_url.is_some());
        assert!(clean.render_css().contains("--elk-accent: #10b981;"));
    }

    #[test]
    fn theme_sanitizer_accepts_gif_and_100kb_raster_data_urls() {
        let gif = "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7";
        let large_png = format!("data:image/png;base64,{}", "A".repeat(120 * 1024));
        let oversized_png = format!("data:image/png;base64,{}", "A".repeat(360 * 1024));

        assert_eq!(sanitize_safe_image_url(gif).as_deref(), Some(gif));
        assert_eq!(sanitize_safe_image_url(&large_png).as_deref(), Some(large_png.as_str()));
        assert!(sanitize_safe_image_url(&oversized_png).is_none());
    }
}
