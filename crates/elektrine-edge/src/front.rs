//! FRONT (Gong & Wang, USENIX Security) Adaptive Traffic Morphing:
//! Rayleigh-distributed front-loaded dummy padding & fixed-cell framing for
//! `elektrine-edge` WebTransport datagrams and browser OHTTP/WebTransport streams.
//!
//! Website Fingerprinting (WF) classifiers extract >80% of their discriminative
//! features from the opening burst of a connection or request trace. FRONT
//! concentrates randomized dummy cells into the early portion of each burst
//! window using a Rayleigh distribution while strictly capping total dummy
//! bandwidth overhead (default <=25%).

use serde::{Deserialize, Serialize};
use std::fmt;

pub const FRONT_FRAME_REAL: u8 = 0x01;
pub const FRONT_FRAME_DUMMY: u8 = 0x02;

/// Fixed 3-byte FRONT cell header: `[frame_type: u8, payload_len: u16 BE]`.
pub const FRONT_CELL_HEADER_LEN: usize = 3;

pub const DEFAULT_MAX_CLIENT_DUMMIES: usize = 12;
pub const DEFAULT_MAX_SERVER_DUMMIES: usize = 16;
pub const DEFAULT_W_MIN_MS: u64 = 1_000;
pub const DEFAULT_W_MAX_MS: u64 = 4_000;
pub const DEFAULT_MAX_OVERHEAD_RATIO: f64 = 0.25;
pub const DEFAULT_CELL_BYTES: usize = 1_024;
pub const MAX_FRONT_CELL_BYTES: usize = (u16::MAX as usize) + FRONT_CELL_HEADER_LEN;

/// Ratio `W / sigma` mapping a burst window `W` to its front-loaded Rayleigh
/// scale parameter `sigma = W / 3.5`.
///
/// With `sigma = W / 3.5`:
/// - Mode (peak dummy density) sits at `~28.6%` of the burst window.
/// - Median dummy delay sits at `~33.6%` of the burst window (`< W / 2`).
/// - `~78.5%` of dummies land inside the opening half `[0, W / 2]` of the window.
/// - `99.78%` of untruncated mass already falls within `[0, W]`.
pub const FRONT_WINDOW_SIGMA_DIVISOR: f64 = 3.5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontError {
    InvalidConfig(&'static str),
    PayloadTooLarge { payload_len: usize, max_payload: usize },
    CellTooSmall { cell_bytes: usize, min_bytes: usize },
    CellTooLarge { cell_bytes: usize, max_bytes: usize },
    TruncatedCell,
    InvalidPayloadLength { declared: usize, available: usize },
    UnknownFrameType(u8),
    RngFailure,
}

impl fmt::Display for FrontError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid FRONT config: {msg}"),
            Self::PayloadTooLarge {
                payload_len,
                max_payload,
            } => write!(
                f,
                "FRONT real payload ({payload_len} B) exceeds cell capacity ({max_payload} B)"
            ),
            Self::CellTooSmall {
                cell_bytes,
                min_bytes,
            } => write!(
                f,
                "FRONT cell size ({cell_bytes} B) smaller than minimum ({min_bytes} B)"
            ),
            Self::CellTooLarge {
                cell_bytes,
                max_bytes,
            } => write!(
                f,
                "FRONT cell size ({cell_bytes} B) exceeds maximum ({max_bytes} B)"
            ),
            Self::TruncatedCell => write!(f, "truncated FRONT cell"),
            Self::InvalidPayloadLength {
                declared,
                available,
            } => write!(
                f,
                "FRONT cell declared payload {declared} B exceeds available {available} B"
            ),
            Self::UnknownFrameType(t) => write!(f, "unknown FRONT frame type 0x{t:02x}"),
            Self::RngFailure => write!(f, "CSPRNG failure while generating FRONT padding"),
        }
    }
}

impl std::error::Error for FrontError {}

/// Configuration for FRONT Rayleigh-distributed traffic morphing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrontConfig {
    pub max_client_dummies: usize,
    pub max_server_dummies: usize,
    pub w_min_ms: u64,
    pub w_max_ms: u64,
    pub max_overhead_ratio: f64,
    pub cell_bytes: usize,
}

impl Default for FrontConfig {
    fn default() -> Self {
        Self {
            max_client_dummies: DEFAULT_MAX_CLIENT_DUMMIES,
            max_server_dummies: DEFAULT_MAX_SERVER_DUMMIES,
            w_min_ms: DEFAULT_W_MIN_MS,
            w_max_ms: DEFAULT_W_MAX_MS,
            max_overhead_ratio: DEFAULT_MAX_OVERHEAD_RATIO,
            cell_bytes: DEFAULT_CELL_BYTES,
        }
    }
}

impl FrontConfig {
    pub fn validate(&self) -> Result<(), FrontError> {
        if self.w_min_ms == 0 {
            return Err(FrontError::InvalidConfig("w_min_ms must be > 0"));
        }
        if self.w_max_ms < self.w_min_ms {
            return Err(FrontError::InvalidConfig("w_max_ms must be >= w_min_ms"));
        }
        if !self.max_overhead_ratio.is_finite()
            || self.max_overhead_ratio < 0.0
            || self.max_overhead_ratio > 10.0
        {
            return Err(FrontError::InvalidConfig(
                "max_overhead_ratio must be finite and within [0.0, 10.0]",
            ));
        }
        validate_cell_size(self.cell_bytes)?;
        Ok(())
    }

    pub fn max_real_payload_bytes(&self) -> usize {
        self.cell_bytes.saturating_sub(FRONT_CELL_HEADER_LEN)
    }
}

/// Decoded FRONT fixed-size cell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontFrame {
    Real(Vec<u8>),
    Dummy,
}

impl FrontFrame {
    pub fn is_dummy(&self) -> bool {
        matches!(self, Self::Dummy)
    }

    pub fn into_real_payload(self) -> Option<Vec<u8>> {
        match self {
            Self::Real(payload) => Some(payload),
            Self::Dummy => None,
        }
    }
}

/// Cryptographic RNG interface for FRONT schedule & padding generation.
pub trait FrontRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), FrontError>;

    fn next_u64(&mut self) -> Result<u64, FrontError> {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    /// Returns a uniform IEEE-754 double in `[0.0, 1.0)` using 53 random bits.
    fn next_unit_f64(&mut self) -> Result<f64, FrontError> {
        const INV_2_POW_53: f64 = 1.0 / ((1u64 << 53) as f64);
        let bits = self.next_u64()? >> 11;
        Ok((bits as f64) * INV_2_POW_53)
    }

    /// Returns a uniform integer in `[low, high]` inclusive using rejection sampling.
    fn gen_range_inclusive_u64(&mut self, low: u64, high: u64) -> Result<u64, FrontError> {
        if low >= high {
            return Ok(low);
        }
        let span = high - low;
        if span == u64::MAX {
            return self.next_u64();
        }
        let range = span + 1;
        let threshold = u64::MAX - (u64::MAX % range);
        loop {
            let v = self.next_u64()?;
            if v < threshold {
                return Ok(low + (v % range));
            }
        }
    }
}

/// Production CSPRNG backed by OS entropy (`getrandom`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsFrontRng;

impl FrontRng for OsFrontRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), FrontError> {
        if dest.is_empty() {
            return Ok(());
        }
        getrandom::fill(dest).map_err(|_| FrontError::RngFailure)
    }
}

/// Exact Rayleigh inverse-CDF quantile sampler:
/// `delay_ms = round(scale_ms * sqrt(-2 * ln(1 - u)))`.
///
/// Safely clamps `u` to `[0.0, 1.0 - 1e-12]` and handles NaN/negative/zero inputs
/// without panicking or producing infinity.
pub fn sample_rayleigh_delay_ms(u: f64, scale_ms: f64) -> u64 {
    if !u.is_finite() || u <= 0.0 || !scale_ms.is_finite() || scale_ms <= 0.0 {
        return 0;
    }
    let clamped = u.clamp(0.0, 1.0 - 1e-12);
    let delay = scale_ms * (-2.0 * (1.0 - clamped).ln()).sqrt();
    if !delay.is_finite() || delay <= 0.0 {
        return 0;
    }
    delay.round().min(u64::MAX as f64) as u64
}

/// Samples a front-loaded Rayleigh delay truncated smoothly onto `[0, window_ms]`
/// with Rayleigh scale `sigma = window_ms / FRONT_WINDOW_SIGMA_DIVISOR`.
pub fn sample_front_window_delay_ms(u: f64, window_ms: u64) -> u64 {
    if window_ms == 0 || !u.is_finite() || u <= 0.0 {
        return 0;
    }
    let sigma_ms = (window_ms as f64) / FRONT_WINDOW_SIGMA_DIVISOR;
    let cdf_at_window =
        1.0 - (-0.5 * FRONT_WINDOW_SIGMA_DIVISOR * FRONT_WINDOW_SIGMA_DIVISOR).exp();
    let clamped_u = u.clamp(0.0, 1.0 - 1e-12);
    sample_rayleigh_delay_ms(clamped_u * cdf_at_window, sigma_ms).min(window_ms)
}

fn validate_cell_size(cell_bytes: usize) -> Result<(), FrontError> {
    if cell_bytes < FRONT_CELL_HEADER_LEN {
        return Err(FrontError::CellTooSmall {
            cell_bytes,
            min_bytes: FRONT_CELL_HEADER_LEN,
        });
    }
    if cell_bytes > MAX_FRONT_CELL_BYTES {
        return Err(FrontError::CellTooLarge {
            cell_bytes,
            max_bytes: MAX_FRONT_CELL_BYTES,
        });
    }
    Ok(())
}

/// Encodes a real payload into a fixed-size FRONT cell padded with OS CSPRNG noise.
pub fn encode_real_cell(payload: &[u8], cell_bytes: usize) -> Result<Vec<u8>, FrontError> {
    encode_real_cell_with_rng(payload, cell_bytes, &mut OsFrontRng)
}

/// Encodes a real payload into a fixed-size FRONT cell padded with `rng` noise.
pub fn encode_real_cell_with_rng(
    payload: &[u8],
    cell_bytes: usize,
    rng: &mut impl FrontRng,
) -> Result<Vec<u8>, FrontError> {
    validate_cell_size(cell_bytes)?;
    let max_payload = cell_bytes - FRONT_CELL_HEADER_LEN;
    if payload.len() > max_payload {
        return Err(FrontError::PayloadTooLarge {
            payload_len: payload.len(),
            max_payload,
        });
    }

    let mut cell = vec![0u8; cell_bytes];
    cell[0] = FRONT_FRAME_REAL;
    let len_be = (payload.len() as u16).to_be_bytes();
    cell[1] = len_be[0];
    cell[2] = len_be[1];
    let payload_end = FRONT_CELL_HEADER_LEN + payload.len();
    cell[FRONT_CELL_HEADER_LEN..payload_end].copy_from_slice(payload);
    if payload_end < cell_bytes {
        rng.fill_bytes(&mut cell[payload_end..])?;
    }
    Ok(cell)
}

/// Encodes a FRONT dummy cell filled with OS CSPRNG noise, identical in length to
/// real cells and indistinguishable once encrypted by QUIC/TLS/HPKE.
pub fn encode_dummy_cell(cell_bytes: usize) -> Result<Vec<u8>, FrontError> {
    encode_dummy_cell_with_rng(cell_bytes, &mut OsFrontRng)
}

/// Encodes a FRONT dummy cell filled with `rng` noise.
pub fn encode_dummy_cell_with_rng(
    cell_bytes: usize,
    rng: &mut impl FrontRng,
) -> Result<Vec<u8>, FrontError> {
    validate_cell_size(cell_bytes)?;
    let mut cell = vec![0u8; cell_bytes];
    rng.fill_bytes(&mut cell)?;
    cell[0] = FRONT_FRAME_DUMMY;
    Ok(cell)
}

/// Decodes a fixed-size FRONT cell, unpadding real frames and identifying dummies
/// for silent stripping. Never panics on malformed input.
pub fn decode_cell(raw: &[u8]) -> Result<FrontFrame, FrontError> {
    if raw.len() < FRONT_CELL_HEADER_LEN {
        return Err(FrontError::TruncatedCell);
    }
    match raw[0] {
        FRONT_FRAME_REAL => {
            let declared = u16::from_be_bytes([raw[1], raw[2]]) as usize;
            let available = raw.len() - FRONT_CELL_HEADER_LEN;
            if declared > available {
                return Err(FrontError::InvalidPayloadLength {
                    declared,
                    available,
                });
            }
            Ok(FrontFrame::Real(
                raw[FRONT_CELL_HEADER_LEN..FRONT_CELL_HEADER_LEN + declared].to_vec(),
            ))
        }
        FRONT_FRAME_DUMMY => Ok(FrontFrame::Dummy),
        other => Err(FrontError::UnknownFrameType(other)),
    }
}

/// A burst schedule of monotonically sorted front-loaded dummy dispatch offsets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontSchedule {
    pub window_ms: u64,
    pub rayleigh_scale_ms: u64,
    pub delays_ms: Vec<u64>,
}

impl FrontSchedule {
    /// Generates a FRONT server-side dummy schedule for a single burst.
    pub fn generate_server_burst(
        cfg: &FrontConfig,
        rng: &mut impl FrontRng,
    ) -> Result<Self, FrontError> {
        Self::generate_burst(cfg.max_server_dummies, cfg, rng)
    }

    /// Generates a FRONT server-side dummy schedule using OS CSPRNG entropy.
    pub fn generate_server_burst_os(cfg: &FrontConfig) -> Result<Self, FrontError> {
        Self::generate_server_burst(cfg, &mut OsFrontRng)
    }

    /// Generates a FRONT client-side dummy schedule for a single burst.
    pub fn generate_client_burst(
        cfg: &FrontConfig,
        rng: &mut impl FrontRng,
    ) -> Result<Self, FrontError> {
        Self::generate_burst(cfg.max_client_dummies, cfg, rng)
    }

    /// Generates up to `max_dummies` front-loaded Rayleigh dummy offsets inside a
    /// randomly chosen burst window `[cfg.w_min_ms, cfg.w_max_ms]`.
    pub fn generate_burst(
        max_dummies: usize,
        cfg: &FrontConfig,
        rng: &mut impl FrontRng,
    ) -> Result<Self, FrontError> {
        cfg.validate()?;
        let window_ms = rng.gen_range_inclusive_u64(cfg.w_min_ms, cfg.w_max_ms)?;
        let rayleigh_scale_ms = ((window_ms as f64) / FRONT_WINDOW_SIGMA_DIVISOR).round() as u64;

        if max_dummies == 0 {
            return Ok(Self {
                window_ms,
                rayleigh_scale_ms,
                delays_ms: Vec::new(),
            });
        }

        let dummy_count = rng.gen_range_inclusive_u64(1, max_dummies as u64)? as usize;
        let mut delays_ms = Vec::with_capacity(dummy_count);
        for _ in 0..dummy_count {
            let u = rng.next_unit_f64()?;
            delays_ms.push(sample_front_window_delay_ms(u, window_ms));
        }
        delays_ms.sort_unstable();

        Ok(Self {
            window_ms,
            rayleigh_scale_ms,
            delays_ms,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.delays_ms.is_empty()
    }

    pub fn len(&self) -> usize {
        self.delays_ms.len()
    }
}

/// Stateful per-connection FRONT traffic shaper enforcing the dummy overhead ratio
/// cap (default <=25% of real traffic bytes) across bursts.
#[derive(Debug, Clone, Default)]
pub struct FrontTrafficShaper {
    config: FrontConfig,
    real_cells: u64,
    dummy_cells: u64,
    real_bytes: u64,
    dummy_bytes: u64,
}

impl FrontTrafficShaper {
    pub fn new(config: FrontConfig) -> Result<Self, FrontError> {
        config.validate()?;
        Ok(Self {
            config,
            real_cells: 0,
            dummy_cells: 0,
            real_bytes: 0,
            dummy_bytes: 0,
        })
    }

    pub fn config(&self) -> &FrontConfig {
        &self.config
    }

    pub fn real_cells(&self) -> u64 {
        self.real_cells
    }

    pub fn dummy_cells(&self) -> u64 {
        self.dummy_cells
    }

    pub fn real_bytes(&self) -> u64 {
        self.real_bytes
    }

    pub fn dummy_bytes(&self) -> u64 {
        self.dummy_bytes
    }

    pub fn record_real(&mut self, bytes: usize) {
        self.real_cells = self.real_cells.saturating_add(1);
        self.real_bytes = self.real_bytes.saturating_add(bytes as u64);
    }

    pub fn record_dummy(&mut self, bytes: usize) {
        self.dummy_cells = self.dummy_cells.saturating_add(1);
        self.dummy_bytes = self.dummy_bytes.saturating_add(bytes as u64);
    }

    /// Current ratio `dummy_bytes / real_bytes` (returns `0.0` before any real traffic).
    pub fn overhead_ratio(&self) -> f64 {
        if self.real_bytes == 0 {
            return 0.0;
        }
        (self.dummy_bytes as f64) / (self.real_bytes as f64)
    }

    /// Remaining dummy byte budget under `config.max_overhead_ratio`.
    pub fn remaining_dummy_bytes(&self) -> u64 {
        if self.real_bytes == 0 || self.config.max_overhead_ratio <= 0.0 {
            return 0;
        }
        let max_dummy_bytes = ((self.real_bytes as f64) * self.config.max_overhead_ratio)
            .floor()
            .max(0.0) as u64;
        max_dummy_bytes.saturating_sub(self.dummy_bytes)
    }

    /// Maximum number of full-size dummy cells currently permitted by the overhead cap.
    pub fn available_dummy_cells(&self) -> usize {
        (self.remaining_dummy_bytes() / (self.config.cell_bytes as u64)) as usize
    }

    /// Returns true iff emitting `dummy_bytes` additional dummy traffic stays within
    /// `config.max_overhead_ratio`.
    pub fn can_emit_dummy(&self, dummy_bytes: usize) -> bool {
        dummy_bytes > 0 && (dummy_bytes as u64) <= self.remaining_dummy_bytes()
    }

    /// Encodes a real payload into a fixed-size FRONT cell and credits its bytes.
    pub fn shape_real_cell(&mut self, payload: &[u8]) -> Result<Vec<u8>, FrontError> {
        let cell = encode_real_cell(payload, self.config.cell_bytes)?;
        self.record_real(cell.len());
        Ok(cell)
    }

    /// Plans a server burst schedule strictly bounded by the remaining overhead budget.
    pub fn plan_server_burst(
        &self,
        rng: &mut impl FrontRng,
    ) -> Result<FrontSchedule, FrontError> {
        let capped_max = self
            .config
            .max_server_dummies
            .min(self.available_dummy_cells());
        FrontSchedule::generate_burst(capped_max, &self.config, rng)
    }

    /// Plans a client burst schedule strictly bounded by the remaining overhead budget.
    pub fn plan_client_burst(
        &self,
        rng: &mut impl FrontRng,
    ) -> Result<FrontSchedule, FrontError> {
        let capped_max = self
            .config
            .max_client_dummies
            .min(self.available_dummy_cells());
        FrontSchedule::generate_burst(capped_max, &self.config, rng)
    }

    /// Emits a fixed-size dummy cell if overhead budget permits, returning `Ok(None)`
    /// once the cap has been reached.
    pub fn emit_dummy_cell(&mut self) -> Result<Option<Vec<u8>>, FrontError> {
        if !self.can_emit_dummy(self.config.cell_bytes) {
            return Ok(None);
        }
        let cell = encode_dummy_cell(self.config.cell_bytes)?;
        self.record_dummy(cell.len());
        Ok(Some(cell))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic SplitMix64 RNG for repeatable statistical unit tests.
    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next_raw(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    impl FrontRng for SplitMix64 {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), FrontError> {
            for chunk in dest.chunks_mut(8) {
                let bytes = self.next_raw().to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            Ok(())
        }
    }

    #[test]
    fn default_config_matches_front_spec() {
        let cfg = FrontConfig::default();
        assert_eq!(cfg.max_client_dummies, 12);
        assert_eq!(cfg.max_server_dummies, 16);
        assert_eq!(cfg.w_min_ms, 1_000);
        assert_eq!(cfg.w_max_ms, 4_000);
        assert!((cfg.max_overhead_ratio - 0.25).abs() < f64::EPSILON);
        assert_eq!(cfg.cell_bytes, 1_024);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn rayleigh_inverse_cdf_quantiles_and_edge_cases() {
        // Exact analytical Rayleigh quantiles:
        // Q(0) = 0, Q(1 - e^-0.5) = sigma, Q(0.5) = sigma * sqrt(2 ln 2)
        assert_eq!(sample_rayleigh_delay_ms(0.0, 1000.0), 0);
        let u_mode = 1.0 - (-0.5_f64).exp();
        let at_mode = sample_rayleigh_delay_ms(u_mode, 1000.0);
        assert!((at_mode as i64 - 1000).abs() <= 1, "at_mode={at_mode}");

        let expected_median = (1000.0 * (2.0_f64 * 2.0_f64.ln()).sqrt()).round() as u64;
        assert_eq!(sample_rayleigh_delay_ms(0.5, 1000.0), expected_median);

        // Monotonicity across [0, 1)
        let mut prev = 0;
        for step in 0..100 {
            let u = (step as f64) / 100.0;
            let d = sample_rayleigh_delay_ms(u, 800.0);
            assert!(d >= prev);
            prev = d;
        }

        // Edge / pathological inputs never panic or overflow
        assert_eq!(sample_rayleigh_delay_ms(-1.0, 1000.0), 0);
        assert_eq!(sample_rayleigh_delay_ms(f64::NAN, 1000.0), 0);
        assert_eq!(sample_rayleigh_delay_ms(f64::INFINITY, 1000.0), 0);
        assert_eq!(sample_rayleigh_delay_ms(0.5, 0.0), 0);
        assert_eq!(sample_rayleigh_delay_ms(0.5, -50.0), 0);
        assert_eq!(sample_rayleigh_delay_ms(0.5, f64::NAN), 0);
        assert!(sample_rayleigh_delay_ms(1.0, 1000.0) > 0);
        assert!(sample_rayleigh_delay_ms(2.0, 1000.0) > 0);
    }

    #[test]
    fn rayleigh_front_loading_concentrates_dummies_in_opening_half_of_window() {
        let cfg = FrontConfig {
            w_min_ms: 2_000,
            w_max_ms: 2_000,
            max_server_dummies: 16,
            ..FrontConfig::default()
        };
        let mut rng = SplitMix64(0x5eed_cafe_1234_5678);
        let mut all_delays = Vec::new();
        let mut first_half_count = 0usize;

        for _ in 0..400 {
            let sched = FrontSchedule::generate_server_burst(&cfg, &mut rng).unwrap();
            assert_eq!(sched.window_ms, 2_000);
            assert!(!sched.is_empty());
            assert!(sched.len() <= cfg.max_server_dummies);

            // Delays must be sorted and bounded inside [0, window_ms]
            for pair in sched.delays_ms.windows(2) {
                assert!(pair[0] <= pair[1]);
            }
            for &d in &sched.delays_ms {
                assert!(d <= sched.window_ms);
                if d <= sched.window_ms / 2 {
                    first_half_count += 1;
                }
                all_delays.push(d);
            }
        }

        all_delays.sort_unstable();
        let median = all_delays[all_delays.len() / 2];
        let first_half_ratio = (first_half_count as f64) / (all_delays.len() as f64);

        // Front-loading assertions: median strictly < half-window (< window scale),
        // and well over 60% of dummies fall inside the first half of the burst window.
        assert!(
            median < cfg.w_max_ms / 2,
            "expected median ({median}ms) < half window ({}ms)",
            cfg.w_max_ms / 2
        );
        assert!(
            first_half_ratio > 0.60,
            "expected >60% dummies in first half, got {:.1}%",
            first_half_ratio * 100.0
        );

        // Also exercise real OS CSPRNG path.
        let os_sched = FrontSchedule::generate_server_burst_os(&FrontConfig::default()).unwrap();
        assert!((1_000..=4_000).contains(&os_sched.window_ms));
        assert!((1..=16).contains(&os_sched.len()));
    }

    #[test]
    fn real_and_dummy_cells_round_trip_and_match_fixed_wire_size() {
        let payload = b"elektrine-front-state-frame-payload";
        let real_a = encode_real_cell(payload, DEFAULT_CELL_BYTES).unwrap();
        let real_b = encode_real_cell(payload, DEFAULT_CELL_BYTES).unwrap();
        let dummy_a = encode_dummy_cell(DEFAULT_CELL_BYTES).unwrap();
        let dummy_b = encode_dummy_cell(DEFAULT_CELL_BYTES).unwrap();

        assert_eq!(real_a.len(), DEFAULT_CELL_BYTES);
        assert_eq!(real_b.len(), DEFAULT_CELL_BYTES);
        assert_eq!(dummy_a.len(), DEFAULT_CELL_BYTES);
        assert_eq!(dummy_b.len(), DEFAULT_CELL_BYTES);

        // CSPRNG noise padding differs across cells
        assert_ne!(real_a, real_b);
        assert_ne!(dummy_a, dummy_b);

        assert_eq!(decode_cell(&real_a), Ok(FrontFrame::Real(payload.to_vec())));
        assert_eq!(decode_cell(&real_b), Ok(FrontFrame::Real(payload.to_vec())));
        assert_eq!(decode_cell(&dummy_a), Ok(FrontFrame::Dummy));
        assert_eq!(decode_cell(&dummy_b), Ok(FrontFrame::Dummy));

        // Empty real payload round-trips cleanly
        let empty_real = encode_real_cell(&[], DEFAULT_CELL_BYTES).unwrap();
        assert_eq!(empty_real.len(), DEFAULT_CELL_BYTES);
        assert_eq!(decode_cell(&empty_real), Ok(FrontFrame::Real(Vec::new())));

        // Max capacity payload round-trips cleanly
        let max_payload = vec![0xab; DEFAULT_CELL_BYTES - FRONT_CELL_HEADER_LEN];
        let full_real = encode_real_cell(&max_payload, DEFAULT_CELL_BYTES).unwrap();
        assert_eq!(decode_cell(&full_real), Ok(FrontFrame::Real(max_payload)));

        // Oversized payload is rejected cleanly
        let too_big = vec![0xcd; DEFAULT_CELL_BYTES - FRONT_CELL_HEADER_LEN + 1];
        assert!(matches!(
            encode_real_cell(&too_big, DEFAULT_CELL_BYTES),
            Err(FrontError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn malformed_cells_never_panic() {
        assert_eq!(decode_cell(&[]), Err(FrontError::TruncatedCell));
        assert_eq!(decode_cell(&[FRONT_FRAME_REAL]), Err(FrontError::TruncatedCell));
        assert_eq!(
            decode_cell(&[FRONT_FRAME_REAL, 0x00]),
            Err(FrontError::TruncatedCell)
        );
        // Declared length larger than buffer
        assert!(matches!(
            decode_cell(&[FRONT_FRAME_REAL, 0xff, 0xff, 0x01, 0x02]),
            Err(FrontError::InvalidPayloadLength { .. })
        ));
        // Unknown frame type
        assert_eq!(
            decode_cell(&[0x99, 0x00, 0x00, 0x00]),
            Err(FrontError::UnknownFrameType(0x99))
        );
        // Invalid cell sizes rejected
        assert!(matches!(
            encode_dummy_cell(2),
            Err(FrontError::CellTooSmall { .. })
        ));
        assert!(matches!(
            encode_dummy_cell(MAX_FRONT_CELL_BYTES + 1),
            Err(FrontError::CellTooLarge { .. })
        ));
    }

    #[test]
    fn shaper_enforces_overhead_ratio_cap_across_bursts() {
        let cfg = FrontConfig {
            max_overhead_ratio: 0.25,
            max_server_dummies: 16,
            cell_bytes: 1_024,
            ..FrontConfig::default()
        };
        let mut shaper = FrontTrafficShaper::new(cfg).unwrap();
        let mut rng = SplitMix64(0x1122_3344_5566_7788);

        // Before any real traffic, zero dummies are permitted
        assert_eq!(shaper.available_dummy_cells(), 0);
        assert_eq!(shaper.emit_dummy_cell().unwrap(), None);
        assert!(shaper.plan_server_burst(&mut rng).unwrap().is_empty());

        // Record 40 real cells -> at most 10 dummy cells allowed (25% cap)
        for i in 0..40u8 {
            let cell = shaper.shape_real_cell(&[i; 16]).unwrap();
            assert_eq!(cell.len(), 1_024);
        }
        assert_eq!(shaper.real_cells(), 40);
        assert_eq!(shaper.available_dummy_cells(), 10);

        let sched = shaper.plan_server_burst(&mut rng).unwrap();
        assert!(sched.len() <= 10);

        // Drain dummy emissions until cap hits
        let mut emitted = 0usize;
        while let Some(dummy) = shaper.emit_dummy_cell().unwrap() {
            assert_eq!(decode_cell(&dummy), Ok(FrontFrame::Dummy));
            emitted += 1;
            assert!(shaper.overhead_ratio() <= 0.25 + f64::EPSILON);
        }
        assert_eq!(emitted, 10);
        assert_eq!(shaper.dummy_cells(), 10);
        assert!((shaper.overhead_ratio() - 0.25).abs() < 1e-9);
        assert_eq!(shaper.emit_dummy_cell().unwrap(), None);
    }
}
