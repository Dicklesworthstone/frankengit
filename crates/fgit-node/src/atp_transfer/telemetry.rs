//! Live `fgit-statistics` CUSUM + anytime-valid betting e-process telemetry and
//! deterministic standard-Git fallback governor for ATP-Git (`frankengit-root-doctrine-x2mv.4.88`).
//!
//! 100% exact integer arithmetic (zero floats) and full Plan §33 / `AGENTS.md` §8
//! 7-binding [`StatisticalEvidenceBody`] emission. Statistical evidence may select
//! deterministic fallback; it never alters Git object identity or authorization.

use fgit_codec::encode_body;
use fgit_crypto::{DigestAlgorithm, sha256_digest};
use fgit_statistics::{
    AssumptionSet, Cusum, CusumConfig, EProcess, EProcessConfig, EProcessStep, FallbackTrigger,
    PolicyGate, PolicySelection, RegimeBinding, SequenceWindow, StatisticalEvidenceBody,
};
use fgit_types::hash::DigestBytes;
use fgit_types::{AsciiSlug, Digest};

/// One live measured transport/chunk observation fed into `fgit-statistics`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtpTelemetrySample {
    /// Monotonic sequence index within the transfer telemetry window (`>= 1`).
    pub sequence: u64,
    /// Measured overhead or latency-drift sample in integer parts-per-million
    /// (e.g. `500_000` nominal baseline; `> 800_000` elevated overhead/delay).
    pub overhead_ppm: i64,
    /// Bernoulli integrity/loss indicator: `true` if the chunk/probe experienced
    /// corruption, timeout, checksum failure, or retransmission; `false` if clean.
    pub fault_observed: bool,
}

/// Complete, identity-bound statistical verdict produced from live telemetry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtpTelemetryReceipt {
    pub samples_observed: u32,
    pub faults_observed: u32,
    pub cusum_high: i64,
    pub cusum_low: i64,
    pub cusum_alarmed: bool,
    pub cusum_saturated: bool,
    pub e_process_wealth_ppm: u128,
    pub e_process_alarmed: bool,
    pub selection: PolicySelection,
    pub evidence: StatisticalEvidenceBody,
    pub evidence_digest: [u8; 32],
}

/// Live integer telemetry evaluator combining `Cusum`, anytime-valid `EProcess`,
/// `PolicyGate`, and canonical 7-binding `StatisticalEvidenceBody`.
#[derive(Clone, Debug)]
pub struct AtpTelemetryEvaluator {
    regime_epoch: u64,
    gate: PolicyGate,
    cusum: Cusum,
    e_process: EProcess,
    first_sequence: Option<u64>,
    last_sequence: Option<u64>,
    samples_observed: u32,
    faults_observed: u32,
    cusum_alarmed: bool,
    e_process_alarmed: bool,
    e_process_wealth_ppm: u128,
}

impl AtpTelemetryEvaluator {
    /// Creates an evaluator bound to `regime_epoch` and caller-observed `PolicyGate`.
    ///
    /// Configuration parameters are exact integer constants:
    /// - `Cusum`: `target = 500_000 ppm`, `slack = 50_000 ppm`, `threshold = 300_000 ppm`,
    ///   `max_deviation = 1_000_000 ppm`, `max_observations = 1024`.
    /// - `EProcess`: null fault rate `p0 = 50_000 ppm` (5%), bet `lambda = 800_000 ppm`,
    ///   alarm level `alpha = 50_000 ppm` (wealth threshold `>= 20x`).
    #[must_use]
    pub fn new(regime_epoch: u64, gate: PolicyGate) -> Self {
        let cusum = Cusum::new(CusumConfig {
            target: 500_000,
            slack: 50_000,
            threshold: 300_000,
            max_deviation: 1_000_000,
            max_observations: 1_024,
        })
        .expect("constant integer CUSUM config is valid");
        let e_process = EProcess::new(EProcessConfig {
            null_rate_parts_per_million: 50_000,
            bet_parts_per_million: 800_000,
            alarm_alpha_parts_per_million: 50_000,
        })
        .expect("constant integer e-process config is valid");
        Self {
            regime_epoch,
            gate,
            cusum,
            e_process,
            first_sequence: None,
            last_sequence: None,
            samples_observed: 0,
            faults_observed: 0,
            cusum_alarmed: false,
            e_process_alarmed: false,
            e_process_wealth_ppm: 1_000_000,
        }
    }

    /// Feeds one live measured observation into both `Cusum` and `EProcess`.
    pub fn observe(&mut self, sample: AtpTelemetrySample) {
        if self.samples_observed >= 1_024 {
            return;
        }
        let seq = sample.sequence.max(1);
        if self.first_sequence.is_none() {
            self.first_sequence = Some(seq);
        }
        self.last_sequence = Some(self.last_sequence.map_or(seq, |prev| prev.max(seq)));
        self.samples_observed = self.samples_observed.saturating_add(1);
        if sample.fault_observed {
            self.faults_observed = self.faults_observed.saturating_add(1);
        }

        if self.cusum.observe(sample.overhead_ppm).is_some() {
            self.cusum_alarmed = true;
            self.gate.set(FallbackTrigger::RegimeAlarm);
        }
        if self.cusum.saturated() {
            self.gate.set(FallbackTrigger::NumericBoundViolation);
        }

        match self.e_process.observe(sample.fault_observed) {
            Ok(EProcessStep::Accumulating {
                wealth_parts_per_million,
            }) => {
                self.e_process_wealth_ppm = wealth_parts_per_million;
            }
            Ok(EProcessStep::Alarmed {
                wealth_parts_per_million,
            }) => {
                self.e_process_wealth_ppm = wealth_parts_per_million;
                self.e_process_alarmed = true;
                self.gate.set(FallbackTrigger::RegimeAlarm);
            }
            Err(_) => {
                self.gate.set(FallbackTrigger::NumericBoundViolation);
            }
        }
    }

    /// Evaluates the current policy gate and builds the canonical 7-binding
    /// [`StatisticalEvidenceBody`] and [`AtpTelemetryReceipt`].
    #[must_use]
    pub fn finalize(&self) -> AtpTelemetryReceipt {
        let selection = self.gate.select();
        let (first, last) = match (self.first_sequence, self.last_sequence) {
            (Some(f), Some(l)) if l >= f => (f, l),
            _ => (1, 1),
        };
        let window = SequenceWindow::try_new(first, last).expect("first <= last");
        let regime = RegimeBinding::from_detector(self.regime_epoch, &self.cusum);
        let assumptions = AssumptionSet::try_new(vec![
            AsciiSlug::from_static("exact-oid-rehash-invariant"),
            AsciiSlug::from_static("integer-fixed-point-ppm"),
            AsciiSlug::from_static("null-fault-rate-50000-ppm"),
        ])
        .expect("distinct non-empty assumption slugs");
        let fp_raw = sha256_digest(
            concat!(
                "frankengit/atp-telemetry/v1\0",
                "cusum=500000:50000:300000:1000000:1024\0",
                "eprocess=50000:800000:50000\0",
                "pkg=",
                env!("CARGO_PKG_NAME"),
                ":",
                env!("CARGO_PKG_VERSION"),
            )
            .as_bytes(),
        );
        let fingerprint = Digest::new(
            DigestAlgorithm::Sha256.id(),
            DigestBytes::try_new(&fp_raw).expect("32-byte sha256"),
        );
        let evidence = StatisticalEvidenceBody {
            population: AsciiSlug::from_static("atp-git-live-transfer"),
            selection: AsciiSlug::from_static("all-observed-probes-and-chunks"),
            window,
            regime,
            policy: selection,
            assumptions,
            fingerprint,
        };
        let encoded = encode_body(&evidence).unwrap_or_default();
        let evidence_digest = sha256_digest(&encoded);
        AtpTelemetryReceipt {
            samples_observed: self.samples_observed,
            faults_observed: self.faults_observed,
            cusum_high: self.cusum.high(),
            cusum_low: self.cusum.low(),
            cusum_alarmed: self.cusum_alarmed,
            cusum_saturated: self.cusum.saturated(),
            e_process_wealth_ppm: self.e_process_wealth_ppm,
            e_process_alarmed: self.e_process_alarmed,
            selection,
            evidence,
            evidence_digest,
        }
    }
}

/// Computes an integer overhead ppm sample comparing wire bytes against logical bytes
/// (clamped to `[0, 1_000_000]`; `500_000` is the neutral reference point).
#[must_use]
pub const fn wire_overhead_ppm(wire_bytes: u64, logical_bytes: u64) -> i64 {
    if logical_bytes == 0 {
        return 500_000;
    }
    let ratio = match wire_bytes
        .saturating_mul(500_000)
        .checked_div(logical_bytes)
    {
        Some(v) => v,
        None => 1_000_000,
    };
    if ratio > 1_000_000 {
        1_000_000
    } else {
        ratio as i64
    }
}
