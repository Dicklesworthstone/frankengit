#![forbid(unsafe_code)]

//! Live `OneNode` stage-timing hooks and `PipelineBudgetCertificate` bridge
//! (`frankengit-u4g6t`, `A9`).
//!
//! Composes `fgit-witness`'s `L2` min-plus network calculus and Pollaczek-Khinchine /
//! Kingman queueing saturation monitors (`beta_clone` for `upload-pack` and
//! `beta_push` for `receive-pack`) with `fgit-evidence`'s `GalaxyBrainCard`
//! transparency layer strictly at `L4` (keeping `fgit-witness` acyclic).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use fgit_evidence::galaxy_brain::{
    ArtifactGraphLinks, CardKind, GalaxyBrainCard, GalaxyBrainRefusal,
};
pub use fgit_witness::network_calculus::{
    ArrivalCurve, ComposedServiceCurve, DEFAULT_CLONE_BUDGET_NS, DEFAULT_PUSH_SLO_NS,
    HashDomainTag, MAX_STAGES, NetworkCalculusRefusal, PipelineKind, StageBudgetShare,
    StageServiceCurve, beta_clone_default, beta_push_default,
};
pub use fgit_witness::queue_monitor::{
    BreachReason, BudgetEnvelopeBreached, COLD_START_MIN_SAMPLES, CertificateStatus,
    DEFAULT_CONSECUTIVE_BREACH_K, DEFAULT_RHO_MAX_PPM, MAX_WINDOW_SAMPLES,
    PipelineBudgetCertificate, QueueDiscipline, QueueMetricsSnapshot, QueueMonitorConfig,
    QueueObservation, QueueSaturationMonitor, SheddingAction,
};

use crate::OneNode;

#[derive(Debug)]
struct PipelineLane {
    curve: ComposedServiceCurve,
    monitor: QueueSaturationMonitor,
    last_arrival: Option<Instant>,
    default_arrival: ArrivalCurve,
}

impl PipelineLane {
    fn new(
        curve: ComposedServiceCurve,
        config: QueueMonitorConfig,
        default_arrival: ArrivalCurve,
    ) -> Self {
        Self {
            curve,
            monitor: QueueSaturationMonitor::new(config),
            last_arrival: None,
            default_arrival,
        }
    }
}

/// Shared per-node pipeline budget tracker maintaining separate `SHA-1`/`SHA-256`
/// calibrated `beta_clone` (`upload-pack`) and `beta_push` (`receive-pack`)
/// sliding-window monitors with bounded short critical sections (zero `.await`
/// under lock) and RAII in-flight guards.
#[derive(Debug)]
pub struct NodePipelineBudgetTracker {
    clone_lane: Mutex<PipelineLane>,
    push_lane: Mutex<PipelineLane>,
    clone_in_flight: AtomicU64,
    push_in_flight: AtomicU64,
}

impl NodePipelineBudgetTracker {
    /// Creates a hash-domain-calibrated tracker for `object_format`.
    #[must_use]
    pub fn for_format(object_format: fgit_types::GitHashAlgorithm, clone_workers: u32) -> Self {
        let domain = HashDomainTag::from_git_hash(object_format);
        let clone_curve = beta_clone_default(domain);
        let push_curve = beta_push_default(domain);
        let clone_arrival = ArrivalCurve::new(clone_curve.rate_per_sec / 4, 1_024);
        let push_arrival = ArrivalCurve::new(push_curve.rate_per_sec / 4, 500);
        Self {
            clone_lane: Mutex::new(PipelineLane::new(
                clone_curve,
                QueueMonitorConfig::for_clone(domain, clone_workers.max(1)),
                clone_arrival,
            )),
            push_lane: Mutex::new(PipelineLane::new(
                push_curve,
                QueueMonitorConfig::for_push(domain),
                push_arrival,
            )),
            clone_in_flight: AtomicU64::new(0),
            push_in_flight: AtomicU64::new(0),
        }
    }

    /// Starts an RAII timing scope for one live `upload-pack` or `receive-pack` stage.
    pub(crate) fn begin_stage<'a>(
        &'a self,
        pipeline: PipelineKind,
        stage_name: &'static str,
    ) -> PipelineStageGuard<'a> {
        let counter = match pipeline {
            PipelineKind::UploadPackClone => &self.clone_in_flight,
            PipelineKind::ReceivePackPush => &self.push_in_flight,
        };
        let in_flight = counter.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        PipelineStageGuard {
            tracker: self,
            pipeline,
            stage_name,
            started: Instant::now(),
            observed_in_flight: in_flight,
        }
    }

    /// Records a single observation into the selected lane and returns a fresh certificate.
    pub fn record_observation(
        &self,
        pipeline: PipelineKind,
        obs: QueueObservation,
        arrival: ArrivalCurve,
    ) -> PipelineBudgetCertificate {
        let lock = match pipeline {
            PipelineKind::UploadPackClone => &self.clone_lane,
            PipelineKind::ReceivePackPush => &self.push_lane,
        };
        let mut lane = lock.lock().unwrap_or_else(PoisonError::into_inner);
        lane.last_arrival = Some(Instant::now());
        let curve = lane.curve.clone();
        lane.monitor.record(obs, &curve, arrival)
    }

    /// Evaluates the current certificate for `pipeline` against `arrival` without recording.
    #[must_use]
    pub fn certify(
        &self,
        pipeline: PipelineKind,
        arrival: ArrivalCurve,
    ) -> PipelineBudgetCertificate {
        let lock = match pipeline {
            PipelineKind::UploadPackClone => &self.clone_lane,
            PipelineKind::ReceivePackPush => &self.push_lane,
        };
        let lane = lock.lock().unwrap_or_else(PoisonError::into_inner);
        lane.monitor.certify(&lane.curve, arrival)
    }

    /// Updates the active composed service curve for `pipeline`.
    pub fn set_service_curve(&self, pipeline: PipelineKind, curve: ComposedServiceCurve) {
        let lock = match pipeline {
            PipelineKind::UploadPackClone => &self.clone_lane,
            PipelineKind::ReceivePackPush => &self.push_lane,
        };
        let mut lane = lock.lock().unwrap_or_else(PoisonError::into_inner);
        lane.curve = curve;
    }

    /// One-flag rollback switch enabling or disabling active shedding for `pipeline`.
    pub fn set_enabled(&self, pipeline: PipelineKind, enabled: bool) {
        let lock = match pipeline {
            PipelineKind::UploadPackClone => &self.clone_lane,
            PipelineKind::ReceivePackPush => &self.push_lane,
        };
        let mut lane = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let mut cfg = lane.monitor.config();
        cfg.enabled = enabled;
        lane.monitor = QueueSaturationMonitor::new(cfg);
    }

    /// Drains retained window samples and breach streaks cleanly on shutdown.
    pub fn reset_all(&self) {
        for lock in [&self.clone_lane, &self.push_lane] {
            let mut lane = lock.lock().unwrap_or_else(PoisonError::into_inner);
            lane.monitor.reset();
            lane.last_arrival = None;
        }
    }

    fn finish_stage(
        &self,
        pipeline: PipelineKind,
        stage_name: &'static str,
        elapsed_ns: u64,
        observed_in_flight: u64,
    ) {
        let (lock, counter) = match pipeline {
            PipelineKind::UploadPackClone => (&self.clone_lane, &self.clone_in_flight),
            PipelineKind::ReceivePackPush => (&self.push_lane, &self.push_in_flight),
        };
        counter.fetch_sub(1, Ordering::AcqRel);
        let now = Instant::now();
        let mut lane = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let interarrival_ns = lane.last_arrival.map_or(elapsed_ns.max(1), |prev| {
            u64::try_from(now.saturating_duration_since(prev).as_nanos())
                .unwrap_or(u64::MAX)
                .max(1)
        });
        lane.last_arrival = Some(now);
        let svc_ns = elapsed_ns.max(1);
        let obs = QueueObservation {
            interarrival_ns,
            service_time_ns: svc_ns,
            sojourn_time_ns: svc_ns,
            observed_in_flight: observed_in_flight.max(1),
            stage_latencies_ns: vec![(stage_name, svc_ns)],
        };
        let curve = lane.curve.clone();
        let arrival = lane.default_arrival;
        let _ = lane.monitor.record(obs, &curve, arrival);
    }
}

/// RAII stage-timing guard guaranteeing zero leaked in-flight counts on cancellation or panic.
pub(crate) struct PipelineStageGuard<'a> {
    tracker: &'a NodePipelineBudgetTracker,
    pipeline: PipelineKind,
    stage_name: &'static str,
    started: Instant,
    observed_in_flight: u64,
}

impl Drop for PipelineStageGuard<'_> {
    fn drop(&mut self) {
        let elapsed_ns = u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.tracker.finish_stage(
            self.pipeline,
            self.stage_name,
            elapsed_ns,
            self.observed_in_flight,
        );
    }
}

impl OneNode {
    /// Records an explicit `upload-pack` (`beta_clone`) observation and returns
    /// the freshly certified [`PipelineBudgetCertificate`].
    #[must_use]
    pub fn record_clone_pipeline_observation(
        &self,
        obs: QueueObservation,
        arrival: ArrivalCurve,
    ) -> PipelineBudgetCertificate {
        self.pipeline_budget
            .record_observation(PipelineKind::UploadPackClone, obs, arrival)
    }

    /// Records an explicit `receive-pack` (`beta_push`) observation and returns
    /// the freshly certified [`PipelineBudgetCertificate`].
    #[must_use]
    pub fn record_push_pipeline_observation(
        &self,
        obs: QueueObservation,
        arrival: ArrivalCurve,
    ) -> PipelineBudgetCertificate {
        self.pipeline_budget
            .record_observation(PipelineKind::ReceivePackPush, obs, arrival)
    }

    /// Evaluates the current `beta_clone` (`upload-pack`) latency & queueing certificate.
    #[must_use]
    pub fn clone_pipeline_certificate(&self, arrival: ArrivalCurve) -> PipelineBudgetCertificate {
        self.pipeline_budget
            .certify(PipelineKind::UploadPackClone, arrival)
    }

    /// Evaluates the current `beta_push` (`receive-pack`) latency & queueing certificate.
    #[must_use]
    pub fn push_pipeline_certificate(&self, arrival: ArrivalCurve) -> PipelineBudgetCertificate {
        self.pipeline_budget
            .certify(PipelineKind::ReceivePackPush, arrival)
    }

    /// Replaces the calibrated service curve for `pipeline` (`beta_clone` or `beta_push`).
    pub fn set_pipeline_service_curve(&self, pipeline: PipelineKind, curve: ComposedServiceCurve) {
        self.pipeline_budget.set_service_curve(pipeline, curve);
    }

    /// Enables or disables active queueing-saturation shedding (one-flag rollback).
    pub fn set_pipeline_budget_enabled(&self, pipeline: PipelineKind, enabled: bool) {
        self.pipeline_budget.set_enabled(pipeline, enabled);
    }

    /// Bridges a [`PipelineBudgetCertificate`] into an `A11` [`GalaxyBrainCard`]
    /// at `L4` (preserving the strict acyclic `L2` boundary between `fgit-witness`
    /// and `fgit-evidence`).
    pub fn pipeline_budget_galaxy_brain_card(
        &self,
        cert: &PipelineBudgetCertificate,
        trace_id: &str,
        git_sha: &str,
    ) -> Result<GalaxyBrainCard, GalaxyBrainRefusal> {
        let posterior: [u64; 3] = if cert.metrics.rho_ppm >= DEFAULT_RHO_MAX_PPM {
            [50_000, 150_000, 800_000]
        } else if cert.metrics.rho_ppm >= 500_000 {
            [200_000, 650_000, 150_000]
        } else {
            [800_000, 150_000, 50_000]
        };
        let resolved_sha = if git_sha.is_empty() {
            match self.object_format {
                fgit_types::GitHashAlgorithm::Sha1 => "0000000000000000000000000000000000000000",
                fgit_types::GitHashAlgorithm::Sha256 => {
                    "0000000000000000000000000000000000000000000000000000000000000000"
                }
            }
        } else {
            git_sha
        };
        let links = ArtifactGraphLinks::try_new(
            match cert.pipeline {
                PipelineKind::UploadPackClone => "CLM-PIPELINE-BETA-CLONE",
                PipelineKind::ReceivePackPush => "CLM-PIPELINE-BETA-PUSH",
            },
            format!(
                "{}-{}-n{}",
                cert.pipeline.slug(),
                cert.hash_domain.slug(),
                cert.metrics.sample_count
            ),
            cert.decision_outcome.policy_id_hex(),
            trace_id,
            resolved_sha,
            self.object_format.as_str(),
        )?;
        let kind = match cert.status {
            CertificateStatus::Breached(_) => CardKind::RegimeTransition,
            _ => CardKind::ConformalBudget,
        };
        GalaxyBrainCard::from_decision_outcome(
            kind,
            &cert.decision_outcome,
            &posterior,
            links,
            &[
                cert.discipline.slug(),
                cert.status.slug(),
                "advisory_min_plus_latency_certificate",
            ],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NodeConfig, OneNode};
    use fgit_types::{GitHashAlgorithm, RepositoryId, TenantId};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct Scratch(PathBuf);
    impl Scratch {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "fg-pipeline-budget-{tag}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).expect("mkdir scratch");
            Self(dir)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn node_tracks_separate_sha1_sha256_pipeline_certificates_and_emits_galaxy_brain_cards() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let scratch = Scratch::new(format.as_str());
            let cfg = NodeConfig::new(
                scratch.0.join("node"),
                TenantId::from_bytes([0x61; 16]),
                RepositoryId::from_bytes([0x62; 16]),
            )
            .with_object_format(format);
            let (node, _) = OneNode::init(cfg).expect("init node");

            let clone_arrival = ArrivalCurve::new(10_000, 2_048);
            let push_arrival = ArrivalCurve::new(2_000, 400);

            // Cold start must remain WarmingUpConservative.
            let cold = node.clone_pipeline_certificate(clone_arrival);
            assert_eq!(cold.status, CertificateStatus::WarmingUpConservative);
            assert_eq!(cold.hash_domain, HashDomainTag::from_git_hash(format));

            // Feed 18 healthy observations -> Certified + valid GalaxyBrainCard.
            let mut cert = cold;
            for _ in 0..18 {
                cert = node.record_push_pipeline_observation(
                    QueueObservation {
                        interarrival_ns: 200_000_000,
                        service_time_ns: 40_000_000,
                        sojourn_time_ns: 45_000_000,
                        observed_in_flight: 1,
                        stage_latencies_ns: vec![("fsqlite", 35_000_000)],
                    },
                    push_arrival,
                );
            }
            assert_eq!(cert.status, CertificateStatus::Certified);
            assert_eq!(cert.shedding, SheddingAction::Admit);

            let card = node
                .pipeline_budget_galaxy_brain_card(&cert, "trace-a9-cert", "")
                .expect("emit GalaxyBrainCard from PipelineBudgetCertificate");
            assert_eq!(card.card_kind, CardKind::ConformalBudget);
            assert!(card.to_canonical_json().contains("CLM-PIPELINE-BETA-PUSH"));

            // Unstable arrival (r >= R_e2e) triggers immediate ShedWith503 + RegimeTransition card.
            let bad = node.push_pipeline_certificate(ArrivalCurve::new(
                cert.composed_curve.rate_per_sec,
                100,
            ));
            assert!(matches!(
                bad.shedding,
                SheddingAction::ShedWith503 {
                    witness: BudgetEnvelopeBreached {
                        reason: BreachReason::ArrivalInstability,
                        ..
                    },
                    ..
                }
            ));
            let breach_card = node
                .pipeline_budget_galaxy_brain_card(&bad, "trace-a9-breach", "")
                .expect("emit breach card");
            assert_eq!(breach_card.card_kind, CardKind::RegimeTransition);

            node.shutdown().expect("quiescent shutdown");
        }
    }
}
