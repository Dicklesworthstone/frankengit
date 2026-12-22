//! Canonical repository-controlled autonomous merge branch policies
//! (`frankengit-agent-verifier-trust-root-iwv2p`, `frankengit-ckw6`).
//!
//! Autonomous merge NEVER reads its policy or CI check results from caller CLI
//! flags (`--policy-json` or `--check-result`). Instead:
//! - Repository administrators enroll per-branch [`CanonicalAutonomousBranchRule`]
//!   records in the canonical `AggregateId::AutonomousMergePolicy` stream.
//! - Each required CI check slug explicitly names its administrator-selected
//!   canonical workflow publisher (`PrincipalId`), job name, and optional
//!   workflow `graph_root` — matching
//!   [`crate::event::protection::RequiredWorkflowCheck`].
//! - Unconfigured branches fail closed (`DisabledByDefault`).

use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_policy::{AutonomousMergePolicy, MAX_AUTONOMOUS_POLICY_FRAME_BYTES};
use fgit_types::{AsciiSlug, PrincipalId, RefName, RefusalCode};

use super::workflow_check::MAX_CHECK_JOB_BYTES;
use super::{ForgeEvent, ForgeEventPayload, invalid_native};
use crate::aggregate::{AggregateId, AggregateVersion, ExpectedVersion};

pub const MAX_AUTONOMOUS_BRANCH_RULES: usize = 64;
pub const MAX_AUTONOMOUS_CHECK_PUBLISHERS: usize = 64;

/// Administrator-selected trusted canonical workflow publisher and job bound to
/// one required autonomous-merge check slug.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct AutonomousCheckPublisherRule {
    pub check_slug: AsciiSlug,
    pub publisher: PrincipalId,
    pub job: String,
    /// Optional exact workflow graph root pinning the workflow definition.
    pub graph_root: Option<[u8; 32]>,
}

impl AutonomousCheckPublisherRule {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        if self.publisher.as_bytes() == &[0; 16]
            || self.job.is_empty()
            || self.job.len() > MAX_CHECK_JOB_BYTES
            || self.job.chars().any(char::is_control)
        {
            return Err(invalid_native("autonomous_merge_policy.check_publisher"));
        }
        Ok(())
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_bytes(
            "autonomous_merge_policy.check_slug",
            self.check_slug.as_str().as_bytes(),
        )?;
        out.write_opaque_id(self.publisher.as_bytes());
        out.write_bytes("autonomous_merge_policy.job", self.job.as_bytes())?;
        match self.graph_root {
            Some(root) => {
                out.write_scalar(1_u8);
                out.write_raw(&root);
            }
            None => out.write_scalar(0_u8),
        }
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let slug_bytes = input.read_bytes("autonomous_merge_policy.check_slug")?;
        let check_slug = AsciiSlug::try_new("check_slug", slug_bytes)
            .map_err(|_| invalid_native("autonomous_merge_policy.check_slug"))?;
        let publisher =
            PrincipalId::from_bytes(input.read_opaque_id("autonomous_merge_policy.publisher")?);
        let job_bytes = input.read_bytes("autonomous_merge_policy.job")?;
        if job_bytes.is_empty() || job_bytes.len() > MAX_CHECK_JOB_BYTES {
            return Err(invalid_native("autonomous_merge_policy.job"));
        }
        let job = std::str::from_utf8(job_bytes)
            .map(str::to_owned)
            .map_err(|_| invalid_native("autonomous_merge_policy.job"))?;
        let graph_root = match input.read_scalar::<u8>("autonomous_merge_policy.has_graph_root")? {
            0 => None,
            1 => {
                let mut root = [0_u8; 32];
                root.copy_from_slice(input.take("autonomous_merge_policy.graph_root", 32)?);
                Some(root)
            }
            _ => return Err(invalid_native("autonomous_merge_policy.has_graph_root")),
        };
        let rule = Self {
            check_slug,
            publisher,
            job,
            graph_root,
        };
        rule.validate()?;
        Ok(rule)
    }
}

/// One canonical per-branch autonomous merge policy plus its administrator-named
/// canonical workflow check publishers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalAutonomousBranchRule {
    pub policy: AutonomousMergePolicy,
    /// Strictly sorted by `check_slug`, unique; every required check in
    /// `policy.required_checks` MUST have an explicit publisher entry when
    /// `policy.enabled` is true.
    pub required_check_publishers: Vec<AutonomousCheckPublisherRule>,
}

impl CanonicalAutonomousBranchRule {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        let encoded = self
            .policy
            .encode_canonical()
            .map_err(|_| invalid_native("autonomous_merge_policy.policy"))?;
        if encoded.len() > MAX_AUTONOMOUS_POLICY_FRAME_BYTES {
            return Err(invalid_native("autonomous_merge_policy.policy_size"));
        }
        if self.required_check_publishers.len() > MAX_AUTONOMOUS_CHECK_PUBLISHERS {
            return Err(invalid_native("autonomous_merge_policy.check_publishers"));
        }
        for pair in self.required_check_publishers.windows(2) {
            if pair[0].check_slug >= pair[1].check_slug {
                return Err(invalid_native(
                    "autonomous_merge_policy.check_publishers_order",
                ));
            }
        }
        for entry in &self.required_check_publishers {
            entry.validate()?;
        }
        if self.policy.enabled {
            for required in &self.policy.required_checks {
                if !self
                    .required_check_publishers
                    .iter()
                    .any(|p| &p.check_slug == required)
                {
                    return Err(invalid_native(
                        "autonomous_merge_policy.missing_check_publisher",
                    ));
                }
            }
        }
        Ok(())
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        let policy_bytes = self
            .policy
            .encode_canonical()
            .map_err(|_| invalid_native("autonomous_merge_policy.policy"))?;
        out.write_bytes("autonomous_merge_policy.policy_frame", &policy_bytes)?;
        let count = u32::try_from(self.required_check_publishers.len())
            .map_err(|_| invalid_native("autonomous_merge_policy.check_publishers"))?;
        out.write_scalar(count);
        for rule in &self.required_check_publishers {
            rule.write(out)?;
        }
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let policy_bytes = input.read_bytes("autonomous_merge_policy.policy_frame")?;
        if policy_bytes.len() > MAX_AUTONOMOUS_POLICY_FRAME_BYTES {
            return Err(invalid_native("autonomous_merge_policy.policy_size"));
        }
        let policy = AutonomousMergePolicy::decode_canonical(policy_bytes)
            .map_err(|_| invalid_native("autonomous_merge_policy.policy"))?;
        let count =
            usize::try_from(input.read_scalar::<u32>("autonomous_merge_policy.check_publishers")?)
                .map_err(|_| invalid_native("autonomous_merge_policy.check_publishers"))?;
        if count > MAX_AUTONOMOUS_CHECK_PUBLISHERS {
            return Err(invalid_native("autonomous_merge_policy.check_publishers"));
        }
        let mut required_check_publishers = Vec::with_capacity(count);
        for _ in 0..count {
            required_check_publishers.push(AutonomousCheckPublisherRule::read(input)?);
        }
        let rule = Self {
            policy,
            required_check_publishers,
        };
        rule.validate()?;
        Ok(rule)
    }
}

/// Complete repository-scoped canonical autonomous merge policy set.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CanonicalAutonomousMergePolicy {
    /// Strictly sorted by `policy.branch_pattern.as_str()`, unique patterns.
    pub rules: Vec<CanonicalAutonomousBranchRule>,
}

impl CanonicalAutonomousMergePolicy {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        if self.rules.len() > MAX_AUTONOMOUS_BRANCH_RULES {
            return Err(invalid_native("autonomous_merge_policy.rules"));
        }
        for pair in self.rules.windows(2) {
            if pair[0].policy.branch_pattern.as_str() >= pair[1].policy.branch_pattern.as_str() {
                return Err(invalid_native("autonomous_merge_policy.rules_order"));
            }
        }
        for rule in &self.rules {
            rule.validate()?;
        }
        Ok(())
    }

    /// Select the canonical branch rule matching `target_ref`.
    /// Fails closed (returns `None`) if zero rules match or if more than one
    /// distinct rule matches ambiguously.
    #[must_use]
    pub fn rule_for_branch(&self, target_ref: &RefName) -> Option<&CanonicalAutonomousBranchRule> {
        let mut matched: Option<&CanonicalAutonomousBranchRule> = None;
        for rule in &self.rules {
            if rule.policy.branch_pattern.matches(target_ref.as_bytes()) {
                if matched.is_some() {
                    return None;
                }
                matched = Some(rule);
            }
        }
        matched
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        let count = u32::try_from(self.rules.len())
            .map_err(|_| invalid_native("autonomous_merge_policy.rules"))?;
        out.write_scalar(count);
        for rule in &self.rules {
            rule.write(out)?;
        }
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let count = usize::try_from(input.read_scalar::<u32>("autonomous_merge_policy.rules")?)
            .map_err(|_| invalid_native("autonomous_merge_policy.rules"))?;
        if count > MAX_AUTONOMOUS_BRANCH_RULES {
            return Err(invalid_native("autonomous_merge_policy.rules"));
        }
        let mut rules = Vec::with_capacity(count);
        for _ in 0..count {
            rules.push(CanonicalAutonomousBranchRule::read(input)?);
        }
        let policy = Self { rules };
        policy.validate()?;
        Ok(policy)
    }
}

/// Canonical forge event replacing the repository's autonomous merge policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeAutonomousMergePolicyEvent {
    pub actor: PrincipalId,
    pub policy: CanonicalAutonomousMergePolicy,
}

impl NativeAutonomousMergePolicyEvent {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        if self.actor.as_bytes() == &[0; 16] {
            return Err(invalid_native("autonomous_merge_policy.actor"));
        }
        self.policy.validate()
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_opaque_id(self.actor.as_bytes());
        self.policy.write(out)
    }

    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let actor = PrincipalId::from_bytes(input.read_opaque_id("autonomous_merge_policy.actor")?);
        let policy = CanonicalAutonomousMergePolicy::read(input)?;
        let ev = Self { actor, policy };
        ev.validate()?;
        Ok(ev)
    }
}

/// Exact-version command setting or replacing canonical autonomous merge policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AutonomousMergePolicyCommand {
    pub expected_version: ExpectedVersion,
    pub policy: CanonicalAutonomousMergePolicy,
}

impl AutonomousMergePolicyCommand {
    pub fn proposed_event(&self, actor: PrincipalId) -> Result<ForgeEvent, RefusalCode> {
        self.policy
            .validate()
            .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
        let version = match self.expected_version {
            ExpectedVersion::NewStream => AggregateVersion::FIRST,
            ExpectedVersion::Exactly(prev) => prev
                .next()
                .map_err(|_| RefusalCode::ResourceBudgetExceeded)?,
        };
        Ok(ForgeEvent {
            aggregate: AggregateId::AutonomousMergePolicy,
            version,
            payload: ForgeEventPayload::AutonomousMergePolicyChangedNative(
                NativeAutonomousMergePolicyEvent {
                    actor,
                    policy: self.policy.clone(),
                },
            ),
        })
    }
}

/// Materialized canonical autonomous merge policy snapshot at an authenticated head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AutonomousMergePolicySnapshot {
    pub version: AggregateVersion,
    pub updated_by: PrincipalId,
    pub policy: CanonicalAutonomousMergePolicy,
}

/// Apply one canonical autonomous-merge-policy event to its exact predecessor.
pub fn apply_event(
    previous: Option<&AutonomousMergePolicySnapshot>,
    event: &ForgeEvent,
) -> Result<AutonomousMergePolicySnapshot, RefusalCode> {
    let (
        AggregateId::AutonomousMergePolicy,
        ForgeEventPayload::AutonomousMergePolicyChangedNative(ev),
    ) = (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    ev.validate()
        .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
    match previous {
        None => {
            if event.version != AggregateVersion::FIRST {
                return Err(RefusalCode::EvidenceStale);
            }
        }
        Some(prev) => {
            if !prev.version.is_immediate_predecessor_of(event.version) {
                return Err(RefusalCode::EvidenceStale);
            }
        }
    }
    Ok(AutonomousMergePolicySnapshot {
        version: event.version,
        updated_by: ev.actor,
        policy: ev.policy.clone(),
    })
}

pub(super) fn validate_event(event: &ForgeEvent) -> Result<(), CodecRefusal> {
    let is_agg = matches!(event.aggregate, AggregateId::AutonomousMergePolicy);
    let is_payload = matches!(
        event.payload,
        ForgeEventPayload::AutonomousMergePolicyChangedNative(_)
    );
    if is_agg != is_payload {
        return Err(invalid_native("autonomous_merge_policy.aggregate_kind"));
    }
    if let ForgeEventPayload::AutonomousMergePolicyChangedNative(ev) = &event.payload {
        ev.validate()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ForgeEventBatch;
    use fgit_codec::{DecodeLimits, decode_body, encode_body};
    use fgit_policy::RefPattern;

    #[test]
    fn canonical_autonomous_merge_policy_round_trip_and_missing_publisher_refusal() {
        let admin = PrincipalId::from_bytes([0x51; 16]);
        let ci_pub = PrincipalId::from_bytes([0x52; 16]);
        let mut inner = AutonomousMergePolicy::disabled_default(
            RefPattern::compile("refs/heads/main").unwrap(),
        )
        .unwrap();
        inner.enabled = true;
        let slug = AsciiSlug::try_new("check", b"ci-tests").unwrap();
        inner.required_checks.insert(slug.clone());

        // Enabled policy without matching check publisher refuses fail-closed.
        let missing_pub = CanonicalAutonomousMergePolicy {
            rules: vec![CanonicalAutonomousBranchRule {
                policy: inner.clone(),
                required_check_publishers: Vec::new(),
            }],
        };
        assert!(missing_pub.validate().is_err());

        // With explicit admin-named publisher, round-trips deterministically.
        let valid = CanonicalAutonomousMergePolicy {
            rules: vec![CanonicalAutonomousBranchRule {
                policy: inner,
                required_check_publishers: vec![AutonomousCheckPublisherRule {
                    check_slug: slug,
                    publisher: ci_pub,
                    job: "ci-tests".into(),
                    graph_root: None,
                }],
            }],
        };
        let cmd = AutonomousMergePolicyCommand {
            expected_version: ExpectedVersion::NewStream,
            policy: valid.clone(),
        };
        let ev = cmd.proposed_event(admin).expect("proposed event");
        let bytes = encode_body(&ForgeEventBatch::of_one(ev.clone())).expect("encode");
        let decoded: ForgeEventBatch = decode_body(&bytes, DecodeLimits::DEFAULT).expect("decode");
        assert_eq!(decoded.events, vec![ev.clone()]);

        let snap = apply_event(None, &ev).expect("apply");
        assert_eq!(snap.version, AggregateVersion::FIRST);
        assert!(
            snap.policy
                .rule_for_branch(&RefName::try_new(b"refs/heads/main").unwrap())
                .is_some()
        );
        assert!(
            snap.policy
                .rule_for_branch(&RefName::try_new(b"refs/heads/other").unwrap())
                .is_none()
        );
    }
}
