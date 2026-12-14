//! CSP-safe Theme Studio engine shared by `arblarg_node` and `social_pds`.
//!
//! Themes live purely in signed runtime config (never baked into the UKI), so
//! every customized node keeps the exact same reproducible AMD SEV-SNP
//! measurement while preventing tracker/CDN IP leaks and CSS/HTML XSS.

use std::collections::BTreeMap;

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
                background_color: "#0b0f19".to_string(),
                surface_color: "#111827".to_string(),
                text_color: "#f3f4f6".to_string(),
                font_family: "sans".to_string(),
                radius: "rounded".to_string(),
                color_scheme: "dark".to_string(),
                banner_data_url: None,
                logo_data_url: None,
                custom_css: String::new(),
                custom_emoji: BTreeMap::new(),
            },
        }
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
            "mono" => "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
            "serif" => "ui-serif, Georgia, Cambria, 'Times New Roman', serif",
            _ => "system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif",
        };
        let radius_px = match self.radius.as_str() {
            "sharp" => "2px",
            "soft" => "8px",
            "pill" => "20px",
            _ => "14px",
        };

        let mut css = format!(
            ":root {{\n  color-scheme: {};\n  --elk-accent: {};\n  --elk-bg: {};\n  --elk-surface: {};\n  --elk-text: {};\n  --elk-font: {};\n  --elk-radius: {};\n}}\n\
             * {{ box-sizing: border-box; }}\n\
             body {{ margin: 0; background: var(--elk-bg); color: var(--elk-text); font-family: var(--elk-font); line-height: 1.55; }}\n\
             .wrap {{ max-width: 820px; margin: 0 auto; padding: 1.5rem 1rem 4rem; }}\n\
             .card {{ background: var(--elk-surface); border: 1px solid color-mix(in srgb, var(--elk-text) 14%, transparent); border-radius: var(--elk-radius); padding: 1.1rem 1.25rem; margin-bottom: 1rem; }}\n\
             .badge {{ display: inline-flex; align-items: center; gap: 0.35rem; font-size: 0.78rem; padding: 0.2rem 0.6rem; border-radius: 999px; background: color-mix(in srgb, var(--elk-accent) 18%, transparent); color: var(--elk-accent); border: 1px solid color-mix(in srgb, var(--elk-accent) 45%, transparent); }}\n\
             .btn {{ display: inline-block; background: var(--elk-accent); color: #09090b; font-weight: 600; text-decoration: none; padding: 0.5rem 0.95rem; border-radius: var(--elk-radius); border: 0; cursor: pointer; }}\n\
             a {{ color: var(--elk-accent); }}\n\
             .muted {{ opacity: 0.72; font-size: 0.9rem; }}\n\
             .banner {{ width: 100%; max-height: 220px; object-fit: cover; border-radius: var(--elk-radius); margin-bottom: 1rem; }}\n\
             .grid-gallery {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 0.85rem; }}\n",
            self.color_scheme,
            self.accent_color,
            self.background_color,
            self.surface_color,
            self.text_color,
            font_stack,
            radius_px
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
        let banner_html = match &self.banner_data_url {
            Some(src) => format!(r#"<img class="banner" src="{}" alt="Instance banner" />"#, escape_html(src)),
            None => String::new(),
        };
        let logo_html = match &self.logo_data_url {
            Some(src) => format!(
                r#"<img src="{}" alt="Logo" style="width:42px;height:42px;border-radius:var(--elk-radius);object-fit:cover;" />"#,
                escape_html(src)
            ),
            None => String::new(),
        };
        format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\" />\
             <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\" />\
             <title>{}</title><link rel=\"stylesheet\" href=\"/theme.css\" /></head>\
             <body><main class=\"wrap\">{}\
             <header class=\"card\"><div style=\"display:flex;align-items:center;justify-content:space-between;gap:1rem;flex-wrap:wrap;\">\
             <div style=\"display:flex;align-items:center;gap:0.75rem;\">{}\
             <div><h1 style=\"margin:0;font-size:1.35rem;\">{}</h1><p class=\"muted\" style=\"margin:0.15rem 0 0;\">{}</p></div></div>\
             <span class=\"badge\">{}</span></div></header>{}</main></body></html>",
            escape_html(page_title),
            banner_html,
            logo_html,
            escape_html(&self.title),
            escape_html(&self.tagline),
            escape_html(badge_text),
            body_html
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
    if s.is_empty() || s.len() > 64 * 1024 {
        return None;
    }
    if s.starts_with('/') && !s.starts_with("//") && !s.contains('"') && !s.contains('<') {
        return Some(s.to_string());
    }
    // Allow only safe raster data URIs (no SVG data URIs to avoid embedded scripts).
    let lower = s.to_ascii_lowercase();
    if (lower.starts_with("data:image/png;base64,")
        || lower.starts_with("data:image/webp;base64,")
        || lower.starts_with("data:image/jpeg;base64,"))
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
}
