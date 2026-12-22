use fgit_agent::effect_journal::{
    EffectJournalPosition, MAX_EFFECT_JOURNAL_BYTES, MAX_EFFECT_JOURNAL_ENTRIES,
};
use fgit_agent::native_tasks::{MAX_JOURNAL_BYTES, MAX_JOURNAL_ENTRIES, NativeTaskPosition};
use fgit_agent::{ClassSet, OperationClass, TaskReleaseDisposition};
use fgit_crypto::DigestAlgorithm;
use fgit_resource::{Grade, ResourceVector};
use fgit_types::{
    Digest, DigestBytes, GitHashAlgorithm, PrincipalId, RepositoryId, RepositoryIncarnationId,
    TenantId,
};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub(super) struct Options {
    pub storage: PathBuf,
    pub tenant: TenantId,
    pub repository: RepositoryId,
    pub incarnation: RepositoryIncarnationId,
    pub directory: PathBuf,
    pub sponsor: PrincipalId,
    pub format: GitHashAlgorithm,
    pub maximum: usize,
    pub action: Action,
}

pub(super) enum Action {
    Create {
        definition: PathBuf,
    },
    Show {
        expected: Option<NativeTaskPosition>,
    },
    History {
        expected: Option<NativeTaskPosition>,
    },
    Situation {
        original: OriginalRequest,
        journal: Option<EffectObservation>,
        target_ref: Option<String>,
        disclosure_mode: Option<String>,
    },
    PrepareClaim {
        expected: NativeTaskPosition,
        generation: [u8; 32],
        scope: Option<ClassSet>,
        budget: Option<ResourceVector>,
        lifetime_secs: u64,
        approval: Digest,
        request_file: PathBuf,
        receiver_run: Option<(PathBuf, [u8; 32])>,
        context_spec: Option<PathBuf>,
    },
    Transfer {
        source: OriginalRequest,
        scope: ClassSet,
        budget: ResourceVector,
        lifetime_secs: u64,
        max_hops: usize,
        receiver_run_file: PathBuf,
    },
    RecoverTransfer {
        expected_envelope: [u8; 32],
        expected: Option<NativeTaskPosition>,
    },
    Context(OriginalRequest),
    Claim(OriginalRequest),
    RecoverClaim(OriginalRequest),
    PreparePatch {
        original: OriginalRequest,
        spec: PathBuf,
        patch: PathBuf,
    },
    RecoverPatch {
        original: OriginalRequest,
        input: [u8; 32],
        tail: EffectJournalPosition,
        bundle_output: PathBuf,
    },
    ReconcilePatch {
        original: OriginalRequest,
        input: [u8; 32],
        tail: EffectJournalPosition,
        receipt: [u8; 32],
    },
    CheckPatch(CheckRequest),
    RecoverCheck {
        check: CheckRequest,
        receipt: [u8; 32],
    },
    PublishPatch {
        check: CheckRequest,
        receipt: [u8; 32],
        publication: PublicationRequest,
    },
    RecoverPublication(PublicationRequest),
    ExecuteEcc {
        spec: PathBuf,
        patch: PathBuf,
        journal_dir: PathBuf,
        verifier_attestations: Vec<PathBuf>,
        stage_candidate_only: bool,
        candidate_manifest_out: Option<PathBuf>,
        candidate_manifest: Option<PathBuf>,
        producer_pubkey: Option<[u8; 32]>,
        sponsor_pubkey: Option<[u8; 32]>,
        asymmetric_capability: Option<AsymmetricCapabilitySubmissionOptions>,
    },
    RecoverEcc {
        journal_dir: PathBuf,
        settle_ack: bool,
    },
    AbortReservation {
        journal_dir: PathBuf,
        observed_at: Option<u64>,
    },
    Release {
        original: OriginalRequest,
        disposition: TaskReleaseDisposition,
    },
    RecoverRelease {
        original: OriginalRequest,
        disposition: TaskReleaseDisposition,
    },
}

impl Action {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "create",
            Self::Show { .. } => "show",
            Self::History { .. } => "history",
            Self::Situation { .. } => "situation",
            Self::PrepareClaim { .. } => "prepare-claim",
            Self::Transfer { .. } => "transfer",
            Self::RecoverTransfer { .. } => "recover-transfer",
            Self::Context(_) => "context",
            Self::Claim(_) => "claim",
            Self::RecoverClaim(_) => "recover-claim",
            Self::PreparePatch { .. } => "prepare-patch",
            Self::RecoverPatch { .. } => "recover-patch",
            Self::ReconcilePatch { .. } => "reconcile-patch",
            Self::CheckPatch(_) => "check-patch",
            Self::RecoverCheck { .. } => "recover-check",
            Self::PublishPatch { .. } => "publish-patch",
            Self::RecoverPublication(_) => "recover-publication",
            Self::ExecuteEcc { .. } => "execute-ecc",
            Self::RecoverEcc { .. } => "recover-ecc",
            Self::AbortReservation { .. } => "abort-reservation",
            Self::Release { .. } => "release",
            Self::RecoverRelease { .. } => "recover-release",
        }
    }
}

pub(super) struct OriginalRequest {
    pub file: PathBuf,
    pub request_id: [u8; 32],
    pub run: [u8; 32],
}

/// Optional exact original-run inventory, anchored outside the observed files.
pub(super) struct EffectObservation {
    pub directory: PathBuf,
    pub tail: EffectJournalPosition,
}

/// An independently approved host execution over one retained candidate.
/// These fields never change the original task run's capabilities or budget.
pub(super) struct CheckRequest {
    pub original: OriginalRequest,
    pub input: [u8; 32],
    pub tail: EffectJournalPosition,
    pub spec: PathBuf,
    pub expected_spec: [u8; 32],
    pub approval: [u8; 32],
}

/// Separate operator approval for an exact checked source update.
/// The independently retained specification also supplies passive recovery.
pub(super) struct PublicationRequest {
    pub spec: PathBuf,
    pub expected_spec: [u8; 32],
    pub approval: [u8; 32],
}

/// Biscuit-style asymmetric Ed25519 capability submission options for
/// zero-shared-secret `execute-ecc` admission (`frankengit-8259`).
pub(super) struct AsymmetricCapabilitySubmissionOptions {
    pub submission: PathBuf,
    pub issuer_pubkey: [u8; 32],
    pub revocation_proof: Option<PathBuf>,
    pub request_binding: Option<[u8; 32]>,
    pub current_epoch: Option<u64>,
    pub ecc_commitment: Option<[u8; 32]>,
}

pub(super) fn parse(args: &[String]) -> Result<Options, String> {
    if args.len() < 5
        || args.len() > 48
        || args
            .iter()
            .any(|arg| arg.len() > 4096 || arg.contains('\0'))
        || args.iter().map(String::len).sum::<usize>() > 32 * 1024
    {
        return Err(super::USAGE.into());
    }
    let operation = args[0].as_str();
    let specific = specific(operation)?;
    let mut flags = BTreeMap::new();
    let mut verifier_attestations: Vec<PathBuf> = Vec::new();
    let mut trusted = false;
    let mut settle_ack = false;
    let mut stage_candidate_only = false;
    let mut at = 5;
    while let Some(flag) = args.get(at) {
        at += 1;
        if flag == "--trusted-local" {
            if trusted {
                return Err("duplicate --trusted-local".into());
            }
            trusted = true;
            continue;
        }
        if flag == "--settle-ack" {
            if operation != "recover-ecc" {
                return Err(format!(
                    "unsupported option for native task {operation}: {flag}"
                ));
            }
            if settle_ack {
                return Err("duplicate --settle-ack".into());
            }
            settle_ack = true;
            continue;
        }
        if flag == "--stage-candidate-only" {
            if operation != "execute-ecc" {
                return Err(format!(
                    "unsupported option for native task {operation}: {flag}"
                ));
            }
            if stage_candidate_only {
                return Err("duplicate --stage-candidate-only".into());
            }
            stage_candidate_only = true;
            continue;
        }
        if flag == "--verifier-attestation" {
            if operation != "execute-ecc" {
                return Err(format!(
                    "unsupported option for native task {operation}: {flag}"
                ));
            }
            let value = args
                .get(at)
                .ok_or_else(|| format!("missing value for {flag}"))?;
            at += 1;
            if verifier_attestations.len() >= 16 {
                return Err("at most 16 --verifier-attestation flags are permitted".into());
            }
            verifier_attestations.push(absolute(value, "verifier attestation")?);
            continue;
        }
        if ![
            "--sponsor",
            "--expected-incarnation",
            "--object-format",
            "--max-output-bytes",
        ]
        .contains(&flag.as_str())
            && !specific.contains(&flag.as_str())
        {
            return Err(format!(
                "unsupported option for native task {operation}: {flag}"
            ));
        }
        let value = args
            .get(at)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        at += 1;
        if flags.insert(flag.as_str(), value.as_str()).is_some() {
            return Err(format!("duplicate {flag}"));
        }
    }
    if !trusted {
        return Err(
            "--trusted-local is required for explicit local task custody and sponsorship".into(),
        );
    }
    let required = |flag| {
        flags
            .get(flag)
            .copied()
            .ok_or_else(|| format!("{flag} is required"))
    };
    let integer = |flag, minimum, maximum| integer_value(required(flag)?, flag, minimum, maximum);
    let original = || -> Result<OriginalRequest, String> {
        Ok(OriginalRequest {
            file: absolute(required("--request-file")?, "request file")?,
            request_id: commitment(required("--expected-request")?)?,
            run: commitment(required("--expected-run")?)?,
        })
    };
    let effect_tail = || -> Result<EffectJournalPosition, String> {
        Ok(EffectJournalPosition {
            entries: integer("--expected-effect-entries", 1, MAX_EFFECT_JOURNAL_ENTRIES)?,
            bytes: integer(
                "--expected-effect-bytes",
                1,
                MAX_EFFECT_JOURNAL_BYTES as u64,
            )?,
            digest: commitment(required("--expected-effect-digest")?)?,
        })
    };
    let check = || -> Result<CheckRequest, String> {
        Ok(CheckRequest {
            original: original()?,
            input: commitment(required("--expected-input")?)?,
            tail: effect_tail()?,
            spec: absolute(required("--check-spec")?, "check specification")?,
            expected_spec: commitment(required("--expected-check-spec")?)?,
            approval: commitment(required("--check-approval-root")?)?,
        })
    };
    let publication = || -> Result<PublicationRequest, String> {
        Ok(PublicationRequest {
            spec: absolute(required("--publication-spec")?, "publication specification")?,
            expected_spec: commitment(required("--expected-publication-spec")?)?,
            approval: commitment(required("--publication-approval-root")?)?,
        })
    };
    let action = match operation {
        "create" => Action::Create {
            definition: absolute(required("--definition")?, "definition file")?,
        },
        "show" => Action::Show {
            expected: anchor(&flags)?,
        },
        "history" => Action::History {
            expected: anchor(&flags)?,
        },
        "situation" => Action::Situation {
            original: original()?,
            journal: situation_journal(&flags)?,
            target_ref: flags.get("--ref").copied().map(str::to_owned),
            disclosure_mode: flags.get("--disclosure-mode").copied().map(str::to_owned),
        },
        "prepare-claim" => {
            let receiver_run = match (
                flags.get("--receiver-run-file").copied(),
                flags.get("--expected-run").copied(),
            ) {
                (None, None) => None,
                (Some(path), Some(expected_run)) => {
                    if flags.contains_key("--allow-operations")
                        || flags.contains_key("--budget-bytes")
                        || flags.contains_key("--budget-cpu-micros")
                    {
                        return Err(
                            "prepare-claim with --receiver-run-file uses the checkpoint's attenuated scope and budget; do not pass --allow-operations/--budget-*"
                                .into(),
                        );
                    }
                    if flags.contains_key("--context-spec") {
                        return Err(
                            "prepare-claim does not support --context-spec together with --receiver-run-file"
                                .into(),
                        );
                    }
                    Some((
                        absolute(path, "receiver run file")?,
                        commitment(expected_run)?,
                    ))
                }
                _ => {
                    return Err(
                        "--receiver-run-file and --expected-run must be provided together".into(),
                    );
                }
            };
            let (scope, budget) = if receiver_run.is_some() {
                (None, None)
            } else {
                (
                    Some(scope(required("--allow-operations")?)?),
                    Some(
                        ResourceVector::single(
                            Grade::Bytes,
                            integer("--budget-bytes", 1, 1024 * 1024 * 1024)?,
                        )
                        .with(
                            Grade::CpuMicros,
                            integer("--budget-cpu-micros", 1, 3_600_000_000)?,
                        ),
                    ),
                )
            };
            Action::PrepareClaim {
                expected: anchor(&flags)?
                    .ok_or("prepare-claim requires all three independent tail pins")?,
                generation: commitment(required("--expected-generation")?)?,
                scope,
                budget,
                lifetime_secs: integer("--lease-secs", 1, 86_400)?,
                approval: Digest::new(
                    DigestAlgorithm::Sha256.id(),
                    DigestBytes::try_new(&commitment(required("--approval-root")?)?)
                        .map_err(|error| error.to_string())?,
                ),
                request_file: absolute(required("--request-file")?, "request file")?,
                receiver_run,
                context_spec: flags
                    .get("--context-spec")
                    .map(|path| absolute(path, "context specification"))
                    .transpose()?,
            }
        }
        "transfer" => {
            let max_hops = match flags.get("--max-ancestry-hops").copied() {
                Some(raw) => integer_value(raw, "--max-ancestry-hops", 1, 1024)? as usize,
                None => 64,
            };
            Action::Transfer {
                source: original()?,
                scope: scope(required("--allow-operations")?)?,
                budget: ResourceVector::single(
                    Grade::Bytes,
                    integer("--budget-bytes", 1, 1024 * 1024 * 1024)?,
                )
                .with(
                    Grade::CpuMicros,
                    integer("--budget-cpu-micros", 1, 3_600_000_000)?,
                ),
                lifetime_secs: integer("--lease-secs", 1, 86_400)?,
                max_hops,
                receiver_run_file: absolute(required("--receiver-run-file")?, "receiver run file")?,
            }
        }
        "recover-transfer" => Action::RecoverTransfer {
            expected_envelope: commitment(required("--expected-envelope")?)?,
            expected: anchor(&flags)?,
        },
        "context" => Action::Context(original()?),
        "claim" => Action::Claim(original()?),
        "recover-claim" => Action::RecoverClaim(original()?),
        "prepare-patch" => Action::PreparePatch {
            original: original()?,
            spec: absolute(required("--patch-spec")?, "patch specification")?,
            patch: absolute(required("--patch-file")?, "patch input")?,
        },
        "recover-patch" => Action::RecoverPatch {
            original: original()?,
            input: commitment(required("--expected-input")?)?,
            tail: effect_tail()?,
            bundle_output: absolute(required("--bundle-output")?, "candidate bundle output")?,
        },
        "reconcile-patch" => Action::ReconcilePatch {
            original: original()?,
            input: commitment(required("--expected-input")?)?,
            tail: effect_tail()?,
            receipt: commitment(required("--expected-effect-receipt")?)?,
        },
        "check-patch" => Action::CheckPatch(check()?),
        "recover-check" => Action::RecoverCheck {
            check: check()?,
            receipt: commitment(required("--expected-check-receipt")?)?,
        },
        "publish-patch" => Action::PublishPatch {
            check: check()?,
            receipt: commitment(required("--expected-check-receipt")?)?,
            publication: publication()?,
        },
        "recover-publication" => Action::RecoverPublication(publication()?),
        "execute-ecc" => Action::ExecuteEcc {
            spec: absolute(required("--execution-spec")?, "execution specification")?,
            patch: absolute(required("--patch-file")?, "patch input")?,
            journal_dir: absolute(required("--journal-dir")?, "execution journal directory")?,
            verifier_attestations,
            stage_candidate_only,
            candidate_manifest_out: flags
                .get("--candidate-manifest-out")
                .map(|p| absolute(p, "candidate manifest output"))
                .transpose()?,
            candidate_manifest: flags
                .get("--candidate-manifest")
                .map(|p| absolute(p, "candidate manifest"))
                .transpose()?,
            producer_pubkey: flags
                .get("--producer-pubkey")
                .copied()
                .map(commitment)
                .transpose()?,
            sponsor_pubkey: flags
                .get("--sponsor-pubkey")
                .copied()
                .map(commitment)
                .transpose()?,
            asymmetric_capability: asymmetric_capability(&flags)?,
        },
        "recover-ecc" => Action::RecoverEcc {
            journal_dir: absolute(required("--journal-dir")?, "execution journal directory")?,
            settle_ack,
        },
        "abort-reservation" => Action::AbortReservation {
            journal_dir: absolute(required("--journal-dir")?, "execution journal directory")?,
            observed_at: flags
                .get("--observed-at")
                .map(|raw| integer_value(raw, "--observed-at", 1, u64::MAX))
                .transpose()?,
        },
        "release" | "recover-release" => {
            let original = original()?;
            let disposition = match required("--disposition")? {
                "open" => TaskReleaseDisposition::ReturnToOpen,
                "rework" => TaskReleaseDisposition::RequireRework,
                _ => return Err("--disposition must be open or rework".into()),
            };
            if operation == "release" {
                Action::Release {
                    original,
                    disposition,
                }
            } else {
                Action::RecoverRelease {
                    original,
                    disposition,
                }
            }
        }
        _ => return Err(super::USAGE.into()),
    };
    let maximum = flags.get("--max-output-bytes").copied().unwrap_or("262144");
    Ok(Options {
        storage: absolute(&args[1], "storage root")?,
        tenant: TenantId::from_hex(&args[2]).map_err(|error| error.to_string())?,
        repository: RepositoryId::from_hex(&args[3]).map_err(|error| error.to_string())?,
        incarnation: RepositoryIncarnationId::from_hex(required("--expected-incarnation")?)
            .map_err(|error| error.to_string())?,
        directory: absolute(&args[4], "task directory")?,
        sponsor: PrincipalId::from_hex(required("--sponsor")?)
            .map_err(|error| error.to_string())?,
        format: match flags.get("--object-format").copied().unwrap_or("sha1") {
            "sha1" => GitHashAlgorithm::Sha1,
            "sha256" => GitHashAlgorithm::Sha256,
            _ => return Err("--object-format must be sha1 or sha256".into()),
        },
        maximum: integer_value(maximum, "--max-output-bytes", 65_536, 1024 * 1024)? as usize,
        action,
    })
}

fn specific(operation: &str) -> Result<&'static [&'static str], String> {
    match operation {
        "create" => Ok(&["--definition"]),
        "show" | "history" => Ok(&[
            "--expected-tail-entries",
            "--expected-tail-bytes",
            "--expected-tail-digest",
        ]),
        "situation" => Ok(&[
            "--request-file",
            "--expected-request",
            "--expected-run",
            "--effect-journal",
            "--expected-effect-entries",
            "--expected-effect-bytes",
            "--expected-effect-digest",
            "--ref",
            "--disclosure-mode",
        ]),
        "prepare-claim" => Ok(&[
            "--expected-tail-entries",
            "--expected-tail-bytes",
            "--expected-tail-digest",
            "--expected-generation",
            "--allow-operations",
            "--budget-bytes",
            "--budget-cpu-micros",
            "--lease-secs",
            "--approval-root",
            "--request-file",
            "--receiver-run-file",
            "--expected-run",
            "--context-spec",
        ]),
        "transfer" => Ok(&[
            "--request-file",
            "--expected-request",
            "--expected-run",
            "--allow-operations",
            "--budget-bytes",
            "--budget-cpu-micros",
            "--lease-secs",
            "--receiver-run-file",
            "--max-ancestry-hops",
        ]),
        "recover-transfer" => Ok(&[
            "--expected-envelope",
            "--expected-tail-entries",
            "--expected-tail-bytes",
            "--expected-tail-digest",
        ]),
        "context" | "claim" | "recover-claim" => {
            Ok(&["--request-file", "--expected-request", "--expected-run"])
        }
        "prepare-patch" => Ok(&[
            "--request-file",
            "--expected-request",
            "--expected-run",
            "--patch-spec",
            "--patch-file",
        ]),
        "recover-patch" => Ok(&[
            "--request-file",
            "--expected-request",
            "--expected-run",
            "--expected-input",
            "--expected-effect-entries",
            "--expected-effect-bytes",
            "--expected-effect-digest",
            "--bundle-output",
        ]),
        "reconcile-patch" => Ok(&[
            "--request-file",
            "--expected-request",
            "--expected-run",
            "--expected-input",
            "--expected-effect-entries",
            "--expected-effect-bytes",
            "--expected-effect-digest",
            "--expected-effect-receipt",
        ]),
        "check-patch" => Ok(&[
            "--request-file",
            "--expected-request",
            "--expected-run",
            "--expected-input",
            "--expected-effect-entries",
            "--expected-effect-bytes",
            "--expected-effect-digest",
            "--check-spec",
            "--expected-check-spec",
            "--check-approval-root",
        ]),
        "recover-check" => Ok(&[
            "--request-file",
            "--expected-request",
            "--expected-run",
            "--expected-input",
            "--expected-effect-entries",
            "--expected-effect-bytes",
            "--expected-effect-digest",
            "--check-spec",
            "--expected-check-spec",
            "--check-approval-root",
            "--expected-check-receipt",
        ]),
        "publish-patch" => Ok(&[
            "--request-file",
            "--expected-request",
            "--expected-run",
            "--expected-input",
            "--expected-effect-entries",
            "--expected-effect-bytes",
            "--expected-effect-digest",
            "--check-spec",
            "--expected-check-spec",
            "--check-approval-root",
            "--expected-check-receipt",
            "--publication-spec",
            "--expected-publication-spec",
            "--publication-approval-root",
        ]),
        "recover-publication" => Ok(&[
            "--publication-spec",
            "--expected-publication-spec",
            "--publication-approval-root",
        ]),
        "execute-ecc" => Ok(&[
            "--execution-spec",
            "--patch-file",
            "--journal-dir",
            "--candidate-manifest-out",
            "--candidate-manifest",
            "--producer-pubkey",
            "--sponsor-pubkey",
            "--capability-submission",
            "--issuer-pubkey",
            "--capability-revocation-proof",
            "--capability-request-binding",
            "--capability-current-epoch",
            "--capability-ecc-commitment",
        ]),
        "recover-ecc" => Ok(&["--journal-dir"]),
        "abort-reservation" => Ok(&["--journal-dir", "--observed-at"]),
        "release" | "recover-release" => Ok(&[
            "--request-file",
            "--expected-request",
            "--expected-run",
            "--disposition",
        ]),
        _ => Err(super::USAGE.into()),
    }
}

fn asymmetric_capability(
    flags: &BTreeMap<&str, &str>,
) -> Result<Option<AsymmetricCapabilitySubmissionOptions>, String> {
    let auxiliary = [
        "--issuer-pubkey",
        "--capability-revocation-proof",
        "--capability-request-binding",
        "--capability-current-epoch",
        "--capability-ecc-commitment",
    ];
    let Some(submission_raw) = flags.get("--capability-submission").copied() else {
        if let Some(flag) = auxiliary.into_iter().find(|f| flags.contains_key(f)) {
            return Err(format!("{flag} requires --capability-submission"));
        }
        return Ok(None);
    };
    let issuer_raw = flags
        .get("--issuer-pubkey")
        .copied()
        .ok_or("--issuer-pubkey is required with --capability-submission")?;
    Ok(Some(AsymmetricCapabilitySubmissionOptions {
        submission: absolute(submission_raw, "capability submission")?,
        issuer_pubkey: commitment(issuer_raw)?,
        revocation_proof: flags
            .get("--capability-revocation-proof")
            .map(|p| absolute(p, "capability revocation proof"))
            .transpose()?,
        request_binding: flags
            .get("--capability-request-binding")
            .copied()
            .map(commitment)
            .transpose()?,
        current_epoch: flags
            .get("--capability-current-epoch")
            .map(|raw| integer_value(raw, "--capability-current-epoch", 1, u64::MAX))
            .transpose()?,
        ecc_commitment: flags
            .get("--capability-ecc-commitment")
            .copied()
            .map(commitment)
            .transpose()?,
    }))
}

fn situation_journal(flags: &BTreeMap<&str, &str>) -> Result<Option<EffectObservation>, String> {
    let fields = [
        "--effect-journal",
        "--expected-effect-entries",
        "--expected-effect-bytes",
        "--expected-effect-digest",
    ];
    let count = fields
        .iter()
        .filter(|field| flags.contains_key(**field))
        .count();
    if count == 0 {
        return Ok(None);
    }
    if count != fields.len() {
        return Err(
            "effect journal and all three independent effect tail pins are required together"
                .into(),
        );
    }
    Ok(Some(EffectObservation {
        directory: absolute(flags[fields[0]], "effect journal directory")?,
        tail: EffectJournalPosition {
            entries: integer_value(flags[fields[1]], fields[1], 0, MAX_EFFECT_JOURNAL_ENTRIES)?,
            bytes: integer_value(
                flags[fields[2]],
                fields[2],
                1,
                MAX_EFFECT_JOURNAL_BYTES as u64,
            )?,
            digest: commitment(flags[fields[3]])?,
        },
    }))
}

fn anchor(flags: &BTreeMap<&str, &str>) -> Result<Option<NativeTaskPosition>, String> {
    let fields = [
        "--expected-tail-entries",
        "--expected-tail-bytes",
        "--expected-tail-digest",
    ];
    let count = fields
        .iter()
        .filter(|field| flags.contains_key(**field))
        .count();
    if count == 0 {
        return Ok(None);
    }
    if count != fields.len() {
        return Err("all three independent tail pins are required together".into());
    }
    Ok(Some(NativeTaskPosition {
        entries: integer_value(flags[fields[0]], fields[0], 0, MAX_JOURNAL_ENTRIES)?,
        bytes: integer_value(flags[fields[1]], fields[1], 1, MAX_JOURNAL_BYTES as u64)?,
        digest: commitment(flags[fields[2]])?,
    }))
}

fn absolute(value: &str, label: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(value);
    if !path.is_absolute()
        || value.chars().any(char::is_control)
        || value.split('/').any(|part| matches!(part, "." | ".."))
    {
        return Err(format!(
            "{label} must be an absolute path without dot components or control characters"
        ));
    }
    Ok(path)
}

fn integer_value(value: &str, flag: &str, minimum: u64, maximum: u64) -> Result<u64, String> {
    let number = fgit_schema::json::decimal(value).map_err(|error| format!("{flag}: {error}"))?;
    if number < minimum || number > maximum {
        return Err(format!("{flag} must be between {minimum} and {maximum}"));
    }
    Ok(number)
}

pub(super) fn commitment(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("commitments must contain exactly 64 lowercase hexadecimal characters".into());
    }
    let mut result = [0u8; 32];
    for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let digit = |b| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
        result[index] = digit(pair[0]) * 16 + digit(pair[1]);
    }
    if result == [0; 32] {
        return Err("zero commitment is not a retained pin".into());
    }
    Ok(result)
}

fn scope(value: &str) -> Result<ClassSet, String> {
    let mut bits = 0u16;
    for name in value.split(',') {
        let class = OperationClass::ALL
            .into_iter()
            .find(|class| class.as_str() == name)
            .ok_or_else(|| format!("unknown or empty operation class: {name}"))?;
        if bits & class.bit() != 0 {
            return Err(format!("duplicate operation class: {name}"));
        }
        bits |= class.bit();
    }
    ClassSet::from_bits(bits).map_err(|error| error.to_string())
}

#[cfg(test)]
#[path = "options_tests.rs"]
mod tests;
