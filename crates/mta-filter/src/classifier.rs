//! Compact, deterministic, read-only log-odds unigram + bigram spam/phishing
//! classifier. Zero disk writes, zero mutable state, reproducible inside
//! AMD SEV-SNP Measured Boot UKIs, and bounded in CPU/RAM.

use std::collections::HashSet;
use zeroize::Zeroizing;

const MAX_TOKENS: usize = 512;

/// Static curated log-odds unigram weights (positive = spam/phishing, negative = ham).
/// Calibrated conservatively so benign correspondence never crosses rejection on text alone.
const UNIGRAM_WEIGHTS: &[(&str, f64)] = &[
    // Strong phishing / credential theft
    ("seedphrase", 2.4),
    ("webmail", 1.3),
    ("unusual", 0.5),
    ("suspended", 1.1),
    ("deactivated", 1.2),
    ("reverify", 1.6),
    ("revalidate", 1.6),
    ("kyc", 0.9),
    ("airdrop", 1.4),
    ("giveaway", 1.2),
    ("beneficiary", 1.8),
    ("inheritance", 1.5),
    ("consignment", 1.5),
    ("diplomat", 1.4),
    ("unclaimed", 1.3),
    ("jackpot", 1.8),
    ("lottery", 1.7),
    ("casino", 1.6),
    ("viagra", 2.6),
    ("cialis", 2.6),
    ("levitra", 2.4),
    ("pharmacy", 1.6),
    ("prescription", 0.9),
    ("enlargement", 2.2),
    ("forex", 1.4),
    ("cryptocurrency", 0.8),
    ("bitcoin", 0.6),
    ("usdt", 1.1),
    ("wiretransfer", 1.8),
    ("westernunion", 2.0),
    ("moneygram", 2.0),
    ("sextortion", 2.5),
    ("pegasus", 1.4),
    ("webcam", 1.3),
    ("masturbating", 2.8),
    ("ransom", 1.8),
    ("blackmail", 1.8),
    ("unsubscribe", 0.35),
    ("clickbank", 1.6),
    ("backlinks", 1.8),
    ("outreach", 0.8),
    // Ham indicators (ordinary work / personal / technical / transactional mail)
    ("regards", -0.5),
    ("thanks", -0.45),
    ("meeting", -0.6),
    ("agenda", -0.7),
    ("commit", -0.8),
    ("pull", -0.4),
    ("branch", -0.5),
    ("diff", -0.7),
    ("patch", -0.6),
    ("attached", -0.3),
    ("schedule", -0.5),
    ("tomorrow", -0.45),
    ("yesterday", -0.5),
    ("weekend", -0.5),
    ("invoice", -0.1),
    ("receipt", -0.4),
    ("shipping", -0.35),
    ("tracking", -0.3),
    ("unsubscribe", 0.0), // handled above
];

/// High-precision phishing & scam bigrams.
const BIGRAM_WEIGHTS: &[(&str, f64)] = &[
    ("verify your", 1.6),
    ("account suspended", 2.2),
    ("account locked", 1.8),
    ("unusual activity", 1.5),
    ("password expires", 2.0),
    ("password expired", 2.0),
    ("mailbox full", 1.7),
    ("quota exceeded", 1.4),
    ("seed phrase", 2.8),
    ("recovery phrase", 2.6),
    ("private key", 1.4),
    ("wallet connect", 1.8),
    ("claim your", 1.6),
    ("urgent action", 1.5),
    ("immediate action", 1.5),
    ("click below", 1.2),
    ("wire transfer", 1.7),
    ("gift card", 1.8),
    ("gift cards", 1.8),
    ("prince nigeria", 2.8),
    ("million dollars", 2.0),
    ("recorded you", 2.2),
    ("compromising video", 2.8),
    ("send bitcoin", 2.5),
    ("btc wallet", 2.2),
    ("crypto wallet", 1.5),
    ("free money", 1.9),
    ("act now", 1.3),
    ("limited time", 1.0),
    ("seo services", 1.8),
    ("first page", 1.1),
    ("buy followers", 2.2),
    ("work from", 0.6),
    ("double your", 1.6),
    ("guaranteed profit", 2.2),
    ("passive income", 1.6),
    ("see you", -0.8),
    ("sounds good", -1.0),
    ("let me", -0.5),
    ("thank you", -0.4),
    ("pull request", -1.2),
    ("code review", -1.2),
];

#[derive(Debug, Clone, PartialEq)]
pub struct ClassifierResult {
    pub score: f64,
    pub matched_features: usize,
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

/// Scores message subject + plain/stripped text using bounded deduplicated unigram
/// and bigram log-odds features, clamped safely to `[-2.5, 6.5]`.
pub fn classify_text(text: &str) -> ClassifierResult {
    let end = floor_char_boundary(text, 64 * 1024);
    let lower = Zeroizing::new(text[..end].to_ascii_lowercase());
    let mut tokens: Vec<&str> = Vec::with_capacity(MAX_TOKENS);
    for tok in lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| t.len() >= 3 && t.len() <= 32)
    {
        tokens.push(tok);
        if tokens.len() >= MAX_TOKENS {
            break;
        }
    }

    if tokens.is_empty() {
        return ClassifierResult {
            score: 0.0,
            matched_features: 0,
        };
    }

    let mut seen_uni: HashSet<&str> = HashSet::new();
    let mut seen_bi: HashSet<String> = HashSet::new();
    let mut raw_score = 0.0f64;
    let mut matched = 0usize;

    for &tok in &tokens {
        if seen_uni.insert(tok)
            && let Some(w) = lookup_weight(UNIGRAM_WEIGHTS, tok)
            && w != 0.0
        {
            raw_score += w;
            matched += 1;
        }
    }

    for pair in tokens.windows(2) {
        let bigram = format!("{} {}", pair[0], pair[1]);
        if seen_bi.insert(bigram.clone())
            && let Some(w) = lookup_weight(BIGRAM_WEIGHTS, &bigram)
        {
            raw_score += w;
            matched += 1;
        }
    }

    ClassifierResult {
        score: raw_score.clamp(-2.5, 6.5),
        matched_features: matched,
    }
}

fn lookup_weight(table: &[(&str, f64)], key: &str) -> Option<f64> {
    table.iter().find(|(k, _)| *k == key).map(|(_, w)| *w)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_phishing_and_sextortion_from_normal_mail() {
        let phish = classify_text(
            "Urgent action required: Your account suspended due to unusual activity. \
             Verify your wallet connect seed phrase immediately or send bitcoin to our btc wallet.",
        );
        assert!(
            phish.score >= 5.0,
            "expected high spam score for phishing, got {phish:?}"
        );

        let ham = classify_text(
            "Thanks for the code review on the pull request yesterday! \
             Sounds good for our meeting tomorrow, see you then. Regards, Alice",
        );
        assert!(
            ham.score < 0.0,
            "expected negative ham score for normal mail, got {ham:?}"
        );
    }

    #[test]
    fn classify_text_truncates_multibyte_utf8_at_64kib_without_panicking() {
        let mut s = "a".repeat(64 * 1024 - 1);
        s.push('€'); // 3-byte UTF-8 char straddling the 64 KiB boundary
        s.push_str(" trailing text");
        let res = classify_text(&s);
        assert_eq!(res.matched_features, 0);
    }
}
