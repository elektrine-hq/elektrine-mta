//! Blind-L4 HTML shell generator with `sha384` Subresource Integrity hashes.

use std::fs;
use std::io;
use std::path::Path;

use data_encoding::BASE64;
use sha2::{Digest, Sha384};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SriAsset {
    pub rel_path: String,
    pub integrity: String,
    pub kind: AssetKind,
    pub size_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssetKind {
    Js,
    Css,
}

#[derive(Debug, Clone)]
pub struct ShellConfig {
    pub title: String,
    pub cdn_origin: String,
    pub fission_edges: Vec<String>,
    pub protected_paths: Vec<String>,
    pub strict: bool,
    pub root_element_id: String,
}

impl Default for ShellConfig {
    fn default() -> Self {
        Self {
            title: "App".to_string(),
            cdn_origin: "https://cdn.example.com".to_string(),
            fission_edges: vec![
                "https://edge1.example.com".to_string(),
                "https://edge2.example.com".to_string(),
            ],
            protected_paths: vec!["/login".to_string(), "/api/".to_string()],
            strict: true,
            root_element_id: "app".to_string(),
        }
    }
}

/// Compute standard W3C Subresource Integrity `sha384-<base64>` digest.
pub fn compute_sri_sha384(bytes: &[u8]) -> String {
    let digest = Sha384::digest(bytes);
    format!("sha384-{}", BASE64.encode(&digest))
}

/// Recursively scan `dir` for `.js`, `.mjs`, and `.css` files and compute SRI digests.
/// `fission.js` (or `fission.min.js`) is sorted first among scripts so fetch/WebSocket
/// interception installs before application scripts execute.
pub fn scan_asset_dir(dir: &Path) -> io::Result<Vec<SriAsset>> {
    let mut out = Vec::new();
    walk_dir(dir, dir, &mut out)?;
    out.sort_by(|a, b| {
        let a_fission = is_fission_script(&a.rel_path);
        let b_fission = is_fission_script(&b.rel_path);
        b_fission
            .cmp(&a_fission)
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    Ok(out)
}

fn is_fission_script(rel_path: &str) -> bool {
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    matches!(file_name, "fission.js" | "fission.min.js" | "fission.mjs")
}

fn walk_dir(root: &Path, cur: &Path, out: &mut Vec<SriAsset>) -> io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(cur)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            walk_dir(root, &path, out)?;
            continue;
        }
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if fname.ends_with(".test.js")
            || fname.ends_with(".spec.js")
            || fname.ends_with(".test.mjs")
            || fname.ends_with(".spec.mjs")
        {
            continue;
        }
        let kind = match ext.to_ascii_lowercase().as_str() {
            "js" | "mjs" => AssetKind::Js,
            "css" => AssetKind::Css,
            _ => continue,
        };
        let bytes = fs::read(&path)?;
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        out.push(SriAsset {
            rel_path: rel,
            integrity: compute_sri_sha384(&bytes),
            kind,
            size_bytes: bytes.len(),
        });
    }
    Ok(())
}

/// Build the strict Content-Security-Policy header value for the Blind-L4 shell.
pub fn build_shell_csp(cfg: &ShellConfig) -> String {
    let cdn = cfg.cdn_origin.trim_end_matches('/');
    let mut connect_sources = vec!["'self'".to_string()];
    for edge in &cfg.fission_edges {
        let trimmed = edge.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        connect_sources.push(trimmed.to_string());
        if let Some(rest) = trimmed.strip_prefix("https://") {
            connect_sources.push(format!("wss://{rest}"));
        } else if let Some(rest) = trimmed.strip_prefix("http://") {
            connect_sources.push(format!("ws://{rest}"));
        }
    }
    format!(
        "default-src 'none'; script-src {cdn}; style-src {cdn}; img-src 'self' {cdn} data:; font-src {cdn}; connect-src {}; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'",
        connect_sources.join(" ")
    )
}

/// Render a minimal Blind-L4 HTML shell with SRI-pinned CDN scripts/styles and
/// Fission `m-of-m` XOR configuration metadata.
pub fn render_html_shell(
    cfg: &ShellConfig,
    assets: &[SriAsset],
    custom_template: Option<&str>,
) -> String {
    let cdn = cfg.cdn_origin.trim_end_matches('/');
    let edges_csv = cfg
        .fission_edges
        .iter()
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(",");
    let paths_csv = cfg
        .protected_paths
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(",");
    let shares = cfg.fission_edges.len().max(2);

    let mut meta_block = String::new();
    meta_block.push_str(&format!(
        "    <meta name=\"fission-edges\" content=\"{}\" />\n",
        html_escape(&edges_csv)
    ));
    meta_block.push_str(&format!(
        "    <meta name=\"fission-shares\" content=\"{shares}\" />\n"
    ));
    meta_block.push_str(&format!(
        "    <meta name=\"fission-paths\" content=\"{}\" />\n",
        html_escape(&paths_csv)
    ));
    if cfg.strict {
        meta_block.push_str("    <meta name=\"fission-strict\" content=\"true\" />\n");
    }

    let mut style_tags = String::new();
    let mut script_tags = String::new();
    for asset in assets {
        let url = format!("{cdn}/{}", asset.rel_path.trim_start_matches('/'));
        match asset.kind {
            AssetKind::Css => {
                style_tags.push_str(&format!(
                    "    <link rel=\"stylesheet\" href=\"{}\" integrity=\"{}\" crossorigin=\"anonymous\" />\n",
                    html_escape(&url),
                    html_escape(&asset.integrity)
                ));
            }
            AssetKind::Js => {
                script_tags.push_str(&format!(
                    "    <script src=\"{}\" integrity=\"{}\" crossorigin=\"anonymous\" defer></script>\n",
                    html_escape(&url),
                    html_escape(&asset.integrity)
                ));
            }
        }
    }

    if let Some(tpl) = custom_template {
        return tpl
            .replace("{{FISSION_META}}", meta_block.trim_end())
            .replace("{{FISSION_SRI_STYLES}}", style_tags.trim_end())
            .replace("{{FISSION_SRI_SCRIPTS}}", script_tags.trim_end());
    }

    format!(
        "<!doctype html>\n<html lang=\"en\">\n  <head>\n    <meta charset=\"utf-8\" />\n    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n    <title>{}</title>\n{}{}{}  </head>\n  <body>\n    <div id=\"{}\"></div>\n  </body>\n</html>\n",
        html_escape(&cfg.title),
        meta_block,
        style_tags,
        script_tags,
        html_escape(&cfg.root_element_id)
    )
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_verified_sha384_sri_html_shell_with_fission_first() {
        let tmp = std::env::temp_dir().join(format!(
            "fission_sri_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("js")).unwrap();
        fs::create_dir_all(tmp.join("css")).unwrap();

        let fission_js = b"console.log('fission');";
        let app_js = b"console.log('app');";
        let app_css = b"body { margin: 0; }";
        fs::write(tmp.join("js/fission.js"), fission_js).unwrap();
        fs::write(tmp.join("js/app.js"), app_js).unwrap();
        fs::write(tmp.join("css/app.css"), app_css).unwrap();

        let assets = scan_asset_dir(&tmp).unwrap();
        assert_eq!(assets.len(), 3);
        // fission.js must appear before app.js so interceptors register first.
        let js_paths: Vec<_> = assets
            .iter()
            .filter(|a| a.kind == AssetKind::Js)
            .map(|a| a.rel_path.as_str())
            .collect();
        assert_eq!(js_paths, vec!["js/fission.js", "js/app.js"]);

        let cfg = ShellConfig {
            title: "Acme App".to_string(),
            cdn_origin: "https://cdn.acme.test".to_string(),
            fission_edges: vec![
                "https://edge1.acme.test".to_string(),
                "https://edge2.acme.test".to_string(),
                "https://edge3.acme.test".to_string(),
            ],
            protected_paths: vec!["/login".to_string(), "/api/".to_string()],
            strict: true,
            root_element_id: "root".to_string(),
        };
        let html = render_html_shell(&cfg, &assets, None);
        assert!(html.contains(&compute_sri_sha384(fission_js)));
        assert!(html.contains(&compute_sri_sha384(app_js)));
        assert!(html.contains(&compute_sri_sha384(app_css)));
        assert!(html.contains("name=\"fission-shares\" content=\"3\""));
        assert!(html.contains("crossorigin=\"anonymous\""));
        assert!(html.len() < 4096);

        let csp = build_shell_csp(&cfg);
        assert!(csp.contains("script-src https://cdn.acme.test"));
        assert!(csp.contains("wss://edge1.acme.test"));
        assert!(csp.contains("wss://edge3.acme.test"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
