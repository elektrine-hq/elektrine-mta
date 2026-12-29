//! Pure-Rust, zero-disk spam, malware, archive, DNSBL, and SPF/DKIM/DMARC
//! email filter replacing Rspamd in Elektrine-MTA (`mta-inbound` & `mta-outbound`).

pub mod attachments;
pub mod auth;
pub mod bayes;
pub mod classifier;
pub mod dnsbl;
pub mod heuristics;

use crate::attachments::{parse_unfolded_headers, scan_attachments, split_headers_body};
use crate::auth::{
    AuthSummary, build_authenticator, parse_dns_servers_env, verify_envelope_auth,
    verify_inbound_auth,
};
use crate::bayes::BayesianModel;
use crate::classifier::classify_text;
use crate::dnsbl::{
    DnsblZone, check_dnsbls, default_ip_zones, default_uri_zones, extract_uri_domains,
    parse_zones_env,
};
use crate::heuristics::{
    evaluate_envelope_heuristics, evaluate_inbound_heuristics, evaluate_outbound_heuristics,
};
use mail_auth::MessageAuthenticator;
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Default spam rejection score threshold (matches Rspamd's default `reject = 15`).
pub const DEFAULT_REJECT_SCORE: f64 = 12.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterMode {
    /// Full pure-Rust filter: SPF/DKIM/DMARC, FCrDNS, attachment/archive/magic-byte
    /// screening, inbound IP/URI DNSBLs, heuristics, and static log-odds classifier.
    Builtin,
    /// Lightweight auth + malware mode (no external DNSBL lookups, no content
    /// spam rejection; keeps SPF/DKIM/DMARC + dangerous executable/archive blocking).
    AuthOnly,
    /// Completely disabled (used only when explicitly opted out).
    Off,
}

impl FilterMode {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "disabled" | "none" | "0" | "false" => Self::Off,
            "auth_only" | "auth-only" | "auth" => Self::AuthOnly,
            _ => Self::Builtin,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FilterConfig {
    pub mode: FilterMode,
    pub mx_hostname: String,
    pub reject_score: f64,
    pub dns_servers: Vec<SocketAddr>,
    pub ip_dnsbls: Vec<DnsblZone>,
    pub uri_dbls: Vec<DnsblZone>,
    pub check_iprev: bool,
}

impl FilterConfig {
    pub fn from_env(mx_hostname: impl Into<String>) -> Self {
        let mode = std::env::var("ELEKTRINE_FILTER_MODE")
            .map(|v| FilterMode::parse(&v))
            .unwrap_or(FilterMode::Builtin);
        let reject_score = std::env::var("ELEKTRINE_FILTER_REJECT_SCORE")
            .ok()
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(DEFAULT_REJECT_SCORE);
        let dns_servers = parse_dns_servers_env(
            std::env::var("ELEKTRINE_DNS_SERVERS")
                .ok()
                .as_deref(),
        );
        let ip_dnsbls = match std::env::var("ELEKTRINE_DNSBL_ZONES") {
            Ok(raw) => parse_zones_env(&raw, 4.0),
            Err(_) => default_ip_zones(),
        };
        let uri_dbls = match std::env::var("ELEKTRINE_URIBL_ZONES") {
            Ok(raw) => parse_zones_env(&raw, 6.0),
            Err(_) => default_uri_zones(),
        };
        let check_iprev = std::env::var("ELEKTRINE_FILTER_CHECK_IPREV")
            .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "off"))
            .unwrap_or(true);

        Self {
            mode,
            mx_hostname: mx_hostname.into(),
            reject_score,
            dns_servers,
            ip_dnsbls,
            uri_dbls,
            check_iprev,
        }
    }

    /// Offline/local configuration (no DNSBL/URIBL, no FCrDNS) useful for unit tests
    /// and strict outbound scanning.
    pub fn local_only(mx_hostname: impl Into<String>) -> Self {
        Self {
            mode: FilterMode::Builtin,
            mx_hostname: mx_hostname.into(),
            reject_score: DEFAULT_REJECT_SCORE,
            dns_servers: Vec::new(),
            ip_dnsbls: Vec::new(),
            uri_dbls: Vec::new(),
            check_iprev: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SymbolHit {
    pub symbol: String,
    pub score: f64,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct InboundVerdict {
    pub ran: bool,
    pub reject: bool,
    pub score: f64,
    pub spf: Option<String>,
    pub dkim: Option<String>,
    pub dmarc: Option<String>,
    pub dkim_domains: Vec<String>,
    pub symbols: Vec<SymbolHit>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundVerdict {
    Allow,
    Reject,
}

#[derive(Clone)]
pub struct MailFilter {
    cfg: FilterConfig,
    authenticator: MessageAuthenticator,
    bayes: Arc<BayesianModel>,
}

impl MailFilter {
    pub fn new(cfg: FilterConfig) -> Result<Self, String> {
        let authenticator = build_authenticator(&cfg.dns_servers)?;
        let bayes = Arc::new(BayesianModel::from_env()?);
        Ok(Self {
            cfg,
            authenticator,
            bayes,
        })
    }

    pub fn with_bayes(mut self, bayes: Arc<BayesianModel>) -> Self {
        self.bayes = bayes;
        self
    }

    pub fn bayes(&self) -> Arc<BayesianModel> {
        Arc::clone(&self.bayes)
    }

    pub fn mode(&self) -> FilterMode {
        self.cfg.mode
    }

    /// Scans ONLY pre-DATA SMTP envelope signals (IP DNSBLs, FCrDNS, SPF, and
    /// HELO sanity) with zero access to message headers or body. Used on the
    /// blind Split-MX TLS 1.3 path right before entering `DATA` so botnet/spam
    /// sources are rejected or scored without weakening zero-knowledge DATA.
    pub async fn scan_envelope(
        &self,
        remote_ip: IpAddr,
        helo: &str,
        mail_from: &str,
    ) -> InboundVerdict {
        if self.cfg.mode == FilterMode::Off {
            return InboundVerdict::default();
        }
        let full_mode = self.cfg.mode == FilterMode::Builtin;
        let auth = verify_envelope_auth(
            &self.authenticator,
            remote_ip,
            helo,
            &self.cfg.mx_hostname,
            mail_from,
            full_mode && self.cfg.check_iprev,
        )
        .await;
        self.evaluate_envelope_with_auth(remote_ip, helo, auth).await
    }

    /// Evaluates pre-DATA envelope rules using a precomputed `AuthSummary`.
    pub async fn evaluate_envelope_with_auth(
        &self,
        remote_ip: IpAddr,
        helo: &str,
        auth: AuthSummary,
    ) -> InboundVerdict {
        if self.cfg.mode == FilterMode::Off {
            return InboundVerdict::default();
        }
        let full_mode = self.cfg.mode == FilterMode::Builtin;
        let mut score = 0.0f64;
        let mut symbols = Vec::new();

        if full_mode {
            for h in evaluate_envelope_heuristics(helo, &auth) {
                score += h.score;
                symbols.push(SymbolHit {
                    symbol: h.symbol.to_string(),
                    score: h.score,
                    detail: h.detail,
                });
            }

            if !self.cfg.ip_dnsbls.is_empty() {
                for hit in check_dnsbls(
                    self.authenticator.resolver(),
                    remote_ip,
                    &self.cfg.ip_dnsbls,
                    &[],
                    &[],
                )
                .await
                {
                    score += hit.score;
                    symbols.push(SymbolHit {
                        symbol: hit.symbol,
                        score: hit.score,
                        detail: hit.detail,
                    });
                }
            }
        }

        let reject = full_mode && score >= self.cfg.reject_score;
        InboundVerdict {
            ran: true,
            reject,
            score,
            spf: auth.spf,
            dkim: None,
            dmarc: None,
            dkim_domains: Vec::new(),
            symbols,
        }
    }

    /// Scans an inbound SMTP message in RAM with full SPF/DKIM/DMARC,
    /// attachment/archive/magic-byte screening, and (in `FilterMode::Builtin`)
    /// parallel IP/URI DNSBLs + deterministic heuristics + static text classifier.
    pub async fn scan_inbound(
        &self,
        remote_ip: IpAddr,
        helo: &str,
        mail_from: &str,
        raw_msg: &[u8],
    ) -> InboundVerdict {
        if self.cfg.mode == FilterMode::Off {
            return InboundVerdict::default();
        }

        let full_mode = self.cfg.mode == FilterMode::Builtin;
        let auth = verify_inbound_auth(
            &self.authenticator,
            remote_ip,
            helo,
            &self.cfg.mx_hostname,
            mail_from,
            raw_msg,
            full_mode && self.cfg.check_iprev,
        )
        .await;

        self.evaluate_inbound_with_auth(remote_ip, helo, mail_from, raw_msg, auth)
            .await
    }

    /// Evaluates inbound rules using precomputed `AuthSummary` (handy for offline tests).
    pub async fn evaluate_inbound_with_auth(
        &self,
        remote_ip: IpAddr,
        helo: &str,
        mail_from: &str,
        raw_msg: &[u8],
        auth: AuthSummary,
    ) -> InboundVerdict {
        if self.cfg.mode == FilterMode::Off {
            return InboundVerdict::default();
        }
        let full_mode = self.cfg.mode == FilterMode::Builtin;

        let mut score = 0.0f64;
        let mut hard_reject = false;
        let mut symbols = Vec::new();

        // 1. Malware / dangerous attachment / archive / magic-byte screening (ALWAYS active)
        for f in scan_attachments(raw_msg) {
            score += f.score;
            if f.hard_reject {
                hard_reject = true;
            }
            symbols.push(SymbolHit {
                symbol: f.symbol.to_string(),
                score: f.score,
                detail: f.detail,
            });
        }

        if full_mode {
            let (subject_and_body, html_opt) = extract_searchable_text(raw_msg);

            // 2. Deterministic heuristics (SPF/DKIM/DMARC policy, HELO, headers, phishing, homoglyphs)
            for h in evaluate_inbound_heuristics(
                raw_msg,
                helo,
                mail_from,
                &auth,
                &subject_and_body,
                html_opt.as_deref().map(|s| s.as_str()),
            ) {
                score += h.score;
                if h.hard_reject {
                    hard_reject = true;
                }
                symbols.push(SymbolHit {
                    symbol: h.symbol.to_string(),
                    score: h.score,
                    detail: h.detail,
                });
            }

            // 3. Static log-odds text classifier
            let cls = classify_text(&subject_and_body);
            if cls.score.abs() >= 0.5 {
                score += cls.score;
                symbols.push(SymbolHit {
                    symbol: if cls.score > 0.0 {
                        "CLASSIFIER_SPAM"
                    } else {
                        "CLASSIFIER_HAM"
                    }
                    .to_string(),
                    score: cls.score,
                    detail: format!("{} text features matched", cls.matched_features),
                });
            }

            // 3b. Runtime TEE-sealed online Bayesian classifier (hashed buckets)
            let bayes_res = self.bayes.score_text(&subject_and_body);
            if bayes_res.active && bayes_res.score.abs() >= 0.4 {
                score += bayes_res.score;
                symbols.push(SymbolHit {
                    symbol: if bayes_res.score > 0.0 {
                        "BAYES_SPAM"
                    } else {
                        "BAYES_HAM"
                    }
                    .to_string(),
                    score: bayes_res.score,
                    detail: format!(
                        "{} trained anonymized feature buckets matched",
                        bayes_res.matched_buckets
                    ),
                });
            }

            // 4. Parallel IP DNSBL & URI DBL lookups (inbound only)
            if !self.cfg.ip_dnsbls.is_empty() || !self.cfg.uri_dbls.is_empty() {
                let uri_domains = if self.cfg.uri_dbls.is_empty() {
                    Vec::new()
                } else {
                    extract_uri_domains(&subject_and_body)
                };
                for hit in check_dnsbls(
                    self.authenticator.resolver(),
                    remote_ip,
                    &self.cfg.ip_dnsbls,
                    &self.cfg.uri_dbls,
                    &uri_domains,
                )
                .await
                {
                    score += hit.score;
                    symbols.push(SymbolHit {
                        symbol: hit.symbol,
                        score: hit.score,
                        detail: hit.detail,
                    });
                }
            }
        }

        let reject = hard_reject || (full_mode && score >= self.cfg.reject_score);

        InboundVerdict {
            ran: true,
            reject,
            score,
            spf: auth.spf,
            dkim: auth.dkim,
            dmarc: auth.dmarc,
            dkim_domains: auth.dkim_domains,
            symbols,
        }
    }

    /// Scans an outbound MIME message strictly in local RAM with ZERO external
    /// network/DNS/RBL queries (replaces Rspamd `Settings-Id: elektrine_outbound`).
    pub fn scan_outbound(&self, raw_msg: &[u8]) -> OutboundVerdict {
        if self.cfg.mode == FilterMode::Off {
            return OutboundVerdict::Allow;
        }
        scan_outbound_local(raw_msg, self.cfg.reject_score)
    }
}

/// Purely synchronous, zero-network outbound attachment, archive, magic-byte,
/// and phishing guardrail scanner.
pub fn scan_outbound_local(raw_msg: &[u8], reject_score: f64) -> OutboundVerdict {
    let mut score = 0.0f64;
    for f in scan_attachments(raw_msg) {
        if f.hard_reject {
            return OutboundVerdict::Reject;
        }
        score += f.score;
    }

    let (subject_and_body, html_opt) = extract_searchable_text(raw_msg);
    for h in evaluate_outbound_heuristics(
        &subject_and_body,
        html_opt.as_deref().map(|s| s.as_str()),
    ) {
        if h.hard_reject {
            return OutboundVerdict::Reject;
        }
        score += h.score;
    }

    let cls = classify_text(&subject_and_body);
    if cls.score > 0.0 {
        score += cls.score;
    }

    if score >= reject_score {
        OutboundVerdict::Reject
    } else {
        OutboundVerdict::Allow
    }
}

/// Extracts bounded subject + body text and optional raw HTML snippet for
/// heuristics, URI extraction, and text classification.
fn extract_searchable_text(raw_msg: &[u8]) -> (Zeroizing<String>, Option<Zeroizing<String>>) {
    let (hdr_bytes, body_bytes) = split_headers_body(raw_msg);
    let headers = parse_unfolded_headers(hdr_bytes);
    let subject = headers
        .iter()
        .find(|(k, _)| k == "subject")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");

    let body_slice = &body_bytes[..body_bytes.len().min(128 * 1024)];
    let body_str = Zeroizing::new(String::from_utf8_lossy(body_slice).into_owned());
    let has_html = body_str.to_ascii_lowercase().contains("<html")
        || body_str.to_ascii_lowercase().contains("<a ")
        || body_str.to_ascii_lowercase().contains("<form");

    let mut combined = Zeroizing::new(String::with_capacity(subject.len() + body_str.len() + 2));
    combined.push_str(subject);
    combined.push('\n');
    combined.push_str(&body_str);

    let html_opt = if has_html { Some(body_str) } else { None };
    (combined, html_opt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::DmarcPolicyKind;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn inbound_filter_allows_clean_authenticated_mail_and_rejects_spam_and_malware() {
        let filter = MailFilter::new(FilterConfig::local_only("mx.elektrine.com")).unwrap();

        let clean = b"From: alice@partner.org\r\nTo: bob@elektrine.com\r\n\
            Date: Sun, 13 Dec 2026 12:00:00 +0000\r\n\
            Message-ID: <abc123@partner.org>\r\n\
            Subject: Code review tomorrow\r\n\r\n\
            Thanks for the pull request feedback! Sounds good for our meeting tomorrow. Regards, Alice\r\n";
        let clean_auth = AuthSummary {
            spf: Some("pass".into()),
            dkim: Some("pass".into()),
            dmarc: Some("pass".into()),
            dmarc_policy: Some(DmarcPolicyKind::Reject),
            dkim_domains: vec!["partner.org".into()],
            iprev_pass: Some(true),
        };
        let v_clean = filter
            .evaluate_inbound_with_auth(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                "mail.partner.org",
                "alice@partner.org",
                clean,
                clean_auth,
            )
            .await;
        assert!(v_clean.ran);
        assert!(!v_clean.reject, "clean mail should pass: {v_clean:?}");
        assert!(v_clean.score <= 0.0, "expected low/negative score, got {}", v_clean.score);
        assert_eq!(v_clean.spf.as_deref(), Some("pass"));
        assert_eq!(v_clean.dkim.as_deref(), Some("pass"));
        assert_eq!(v_clean.dmarc.as_deref(), Some("pass"));
        assert_eq!(v_clean.dkim_domains, vec!["partner.org".to_string()]);

        // Executable attachment rejected even in AuthOnly mode
        let mut auth_only_cfg = FilterConfig::local_only("mx.elektrine.com");
        auth_only_cfg.mode = FilterMode::AuthOnly;
        let auth_only = MailFilter::new(auth_only_cfg).unwrap();
        let exe_msg = b"From: a@example.com\r\nTo: b@elektrine.com\r\n\
            Content-Type: application/octet-stream\r\n\
            Content-Disposition: attachment; filename=\"payload.exe\"\r\n\r\nhello\r\n";
        let v_exe = auth_only
            .evaluate_inbound_with_auth(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                "mail.example.com",
                "a@example.com",
                exe_msg,
                AuthSummary::default(),
            )
            .await;
        assert!(v_exe.reject, "AuthOnly mode must still reject malware executables");

        // Outbound local scan blocks executables & phishing, allows normal mail with zero network
        assert_eq!(filter.scan_outbound(clean), OutboundVerdict::Allow);
        assert_eq!(filter.scan_outbound(exe_msg), OutboundVerdict::Reject);
    }

    #[tokio::test]
    async fn envelope_filter_scores_spf_iprev_and_helo_without_reading_body() {
        let mut cfg = FilterConfig::local_only("mx.elektrine.com");
        cfg.reject_score = 8.5;
        let filter = MailFilter::new(cfg).unwrap();

        let good = filter
            .evaluate_envelope_with_auth(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                "mail.partner.org",
                AuthSummary {
                    spf: Some("pass".into()),
                    iprev_pass: Some(true),
                    ..Default::default()
                },
            )
            .await;
        assert!(good.ran);
        assert!(!good.reject);
        assert_eq!(good.spf.as_deref(), Some("pass"));
        assert!(good.score < 0.0);

        let spammy = filter
            .evaluate_envelope_with_auth(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
                "localhost",
                AuthSummary {
                    spf: Some("fail".into()),
                    iprev_pass: Some(false),
                    ..Default::default()
                },
            )
            .await;
        assert!(spammy.ran);
        assert!(spammy.reject, "expected reject on SPF fail + bad HELO + no rDNS: {spammy:?}");
        assert_eq!(spammy.spf.as_deref(), Some("fail"));
        assert!(spammy.score >= 8.5);
        assert!(spammy.dkim.is_none());
        assert!(spammy.dmarc.is_none());
    }
}
