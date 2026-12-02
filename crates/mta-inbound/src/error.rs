use std::io;

use data_encoding::HEXLOWER_PERMISSIVE;
use elektrine_core::{CoreError, zeroize_with_fence};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Debug)]
pub enum AirlockError {
    KernelHardening(io::Error),
    SwapActiveOnHost,
    TlsConfig(String),
    SpamRejected554 { score: f64 },
    MessageTooLarge552,
    UnauthorizedSender550,
    SmtpProtocol(&'static str),
    Crypto(CoreError),
    RspamdIpc(io::Error),
    Io(io::Error),
}

impl std::fmt::Display for AirlockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KernelHardening(e) => {
                write!(f, "kernel memory lock / RLIMIT_CORE hardening failed: {e}")
            }
            Self::SwapActiveOnHost => {
                f.write_str("swap is active on host: refusing to boot zero-swap MTA")
            }
            Self::TlsConfig(msg) => write!(f, "TLS configuration error: {msg}"),
            Self::SpamRejected554 { score } => write!(
                f,
                "SMTP 554 5.7.1 Message rejected by Rspamd policy (score {score})"
            ),
            Self::MessageTooLarge552 => {
                f.write_str("SMTP 552 5.3.4 Message exceeds maximum size limit")
            }
            Self::UnauthorizedSender550 => f.write_str(
                "SMTP 550 5.7.1 From header address not authorized for authenticated user",
            ),
            Self::SmtpProtocol(msg) => write!(f, "SMTP protocol syntax/framing error: {msg}"),
            Self::Crypto(e) => write!(f, "cryptographic sealing error: {e}"),
            Self::RspamdIpc(e) => write!(f, "Rspamd IPC socket error: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for AirlockError {}

impl From<CoreError> for AirlockError {
    fn from(err: CoreError) -> Self {
        Self::Crypto(err)
    }
}

impl From<io::Error> for AirlockError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ZeroizingKey32(pub [u8; 32]);

pub fn parse_or_generate_franking_key_32(
    maybe_hex: Option<&str>,
) -> Result<ZeroizingKey32, AirlockError> {
    if let Some(raw) = maybe_hex {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let clean = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .unwrap_or(trimmed);
            if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(AirlockError::TlsConfig(
                    "invalid ELEKTRINE_FRANKING_KEY: expected 64 hex chars (32 bytes)".into(),
                ));
            }
            let mut decoded =
                Zeroizing::new(HEXLOWER_PERMISSIVE.decode(clean.as_bytes()).map_err(|_| {
                    AirlockError::TlsConfig("invalid hex in ELEKTRINE_FRANKING_KEY".into())
                })?);
            let mut key = [0u8; 32];
            key.copy_from_slice(&decoded);
            zeroize_with_fence(&mut *decoded);
            return Ok(ZeroizingKey32(key));
        }
    }

    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|_| AirlockError::Crypto(CoreError::EntropyUnavailable))?;
    Ok(ZeroizingKey32(key))
}
