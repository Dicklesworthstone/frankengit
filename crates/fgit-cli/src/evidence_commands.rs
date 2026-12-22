//! Trusted-local CLI for portable cross-organization evidence exchange
//! (`frankengit-root-doctrine-x2mv.4.68`, `frankengit-evidence-bound-to-commit-8d3np`,
//! plan §34.8).
//!
//! Subcommands:
//! - `fg evidence keygen`
//! - `fg evidence sign`
//! - `fg evidence export`
//! - `fg evidence policy show`
//! - `fg evidence policy history`
//! - `fg evidence policy set`
//! - `fg evidence import`
//! - `fg evidence list`

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::AdmissionLimits;
use fgit_admission::merge::native::evidence_exchange::{
    current_authority_unix_seconds, evaluate_satisfied_requirements, inspect_record_eligibility,
};
use fgit_authority::IdempotencyKey;
use fgit_claim::ClaimRank;
use fgit_crypto::{KeyEpoch, KeyLifecycle, RootSecret, VerifyingKey};
use fgit_evidence::{EvidenceSubject, ReplayCompleteness};
use fgit_exchange::{OriginDescriptor, OriginSigner, OriginSigningKey, TrustDomain};
use fgit_forge::event::evidence_exchange::{
    BranchForeignEvidenceRequirement, EvidenceExchangePolicy, EvidenceExchangePolicyCommand,
    ForeignEvidenceRuleKind, MAX_BRANCH_FOREIGN_REQUIREMENTS, MAX_TRUSTED_ORIGINS, SignerMaxRank,
    claim_rank_code, replay_completeness_code,
};
use fgit_forge::event::workflow_check::WorkflowCheckId;
use fgit_forge::{AggregateVersion, ExpectedVersion};
use fgit_node::{
    ExportEvidencePackRequest, ImportForeignEvidenceRequest, LoopbackReceiveSession, NodeConfig,
    OneNode, PortableEvidencePack, SignExternalEvidencePackRequest, UpstreamEvidenceSource,
    derive_origin_signing_key, evidence_exchange::MAX_EVIDENCE_ARTIFACT_BYTES,
    evidence_exchange::MAX_PORTABLE_PACK_BYTES, generate_origin_root_secret_bytes,
    sign_external_evidence_pack, write_private_derived_file_atomic,
};
use fgit_types::{
    CANONICAL_CODEC_VERSION, DecisionOutcome, DigestBytes, EvidenceRecordId, GitHashAlgorithm,
    GitOid, PrincipalId, RefName, RepositoryId, RepositoryIncarnationId, TenantId,
};

use crate::publication_support::{quote, write_terminal_receipt};

const USAGE: &str = "\
usage: fg evidence keygen --out <secret-hex-file> --scope <key-scope> [--epoch <u64>]\n\
usage: fg evidence sign\n\
  --trust-domain <domain> --signer <signer> --secret-file <path> --key-scope <scope> [--key-epoch <u64>]\n\
  --claim-id <id> --claim-scope <scope> --claim-rank <rank> --evidence-rank <rank>\n\
  --replay-completeness <grade>\n\
  --subject-incarnation <32-hex> --subject-format <sha1|sha256> --subject-commit <oid> [--subject-tree <oid>]\n\
  [--artifact-file <path>] --out <bundle-file> [--artifact-dir <dir>] [--supersedes-digest <64-hex>]\n\
usage: fg evidence export <storage-root> <tenant-id> <repository-id> --trusted-local\n\
  --trust-domain <domain> --signer <signer> --secret-file <path> --key-scope <scope> [--key-epoch <u64>]\n\
  --claim-id <id> --claim-scope <scope> --claim-rank <rank> --evidence-rank <rank>\n\
  --replay-completeness <grade>\n\
  (--source-ref <refs/heads/branch> [--source-job <job>] | --source-check-id <check/...>)\n\
  --out <bundle-file> [--artifact-dir <dir>] [--supersedes-digest <64-hex>] [--object-format sha1|sha256]\n\
usage: fg evidence policy show <storage-root> <tenant-id> <repository-id> --trusted-local [--object-format sha1|sha256]\n\
usage: fg evidence policy history <storage-root> <tenant-id> <repository-id> --trusted-local [--object-format sha1|sha256]\n\
usage: fg evidence policy set <storage-root> <tenant-id> <repository-id> --trusted-local\n\
  --principal <id> --idempotency-key <key> --expected-version <0-for-first-install>\n\
  [--origin <trust_domain>|<signer>|<epoch>:<active|retired|revoked|erased>:<commitment-64hex>:<pubkey-64hex>[,...] ...]\n\
  [--signer-max-rank <trust_domain>|<signer>|<rank> ...]\n\
  [--max-age-secs <positive-seconds>]\n\
  [--allow-replay <replayable|structural|verifiable-if-supplied|audit-only> ...]\n\
  [--require-foreign-evidence <refs/heads/branch>|<trust_domain>|<signer>|<claim_id>|<claim_scope>|<min_claim_rank>|<min_replay>[|<candidate|candidate-same-tree|dependency:INC:FMT:COMMIT>[|<max_age_secs>]] ...]\n\
  [--object-format sha1|sha256]\n\
usage: fg evidence import <storage-root> <tenant-id> <repository-id> --trusted-local\n\
  --principal <id> --idempotency-key <key> --bundle <bundle-file>\n\
  [--artifact-dir <dir>] [--min-claim-rank <rank>] [--min-replay <grade>]\n\
  [--satisfy-local-check <job>] [--object-format sha1|sha256]\n\
usage: fg evidence list <storage-root> <tenant-id> <repository-id> --trusted-local [--object-format sha1|sha256]\n\
\n\
Imported foreign evidence is verified via fgit-exchange and can ONLY tighten local policy.\n\
It can never satisfy or bypass any local required workflow check (--satisfy-local-check always refuses).";

pub fn run(args: &[String]) -> Result<u8, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(USAGE.into());
    };
    if matches!(sub, "--help" | "-h" | "help")
        || (args.len() == 2 && matches!(args[1].as_str(), "--help" | "-h"))
    {
        writeln!(std::io::stdout().lock(), "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    match sub {
        "keygen" => run_keygen(&args[1..]),
        "sign" => run_sign(&args[1..]),
        "export" => run_export(&args[1..]),
        "policy" => run_policy(&args[1..]),
        "import" => run_import(&args[1..]),
        "list" => run_list(&args[1..]),
        _ => Err(USAGE.into()),
    }
}

fn run_keygen(args: &[String]) -> Result<u8, String> {
    let mut out_path: Option<PathBuf> = None;
    let mut scope: Option<String> = None;
    let mut epoch_num: u32 = 1;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        let val = args
            .get(i)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        i += 1;
        match flag {
            "--out" => {
                if out_path.replace(PathBuf::from(val)).is_some() {
                    return Err("duplicate --out".into());
                }
            }
            "--scope" => {
                if val.is_empty() || val.len() > 256 {
                    return Err("invalid --scope".into());
                }
                if scope.replace(val.clone()).is_some() {
                    return Err("duplicate --scope".into());
                }
            }
            "--epoch" => {
                epoch_num = parse_u32(val)?;
            }
            _ => return Err(format!("unknown keygen option {flag:?}")),
        }
    }
    let out_path = out_path.ok_or("--out is required")?;
    let scope = scope.ok_or("--scope is required")?;
    let epoch = KeyEpoch::new(epoch_num).ok_or("--epoch must be >= 1")?;

    let secret_bytes = generate_origin_root_secret_bytes();
    let secret_hex = format!("{}\n", hex_lower(&secret_bytes));
    write_private_derived_file_atomic(&out_path, secret_hex.as_bytes())
        .map_err(|e| format!("write origin secret file: {e}"))?;
    let root = RootSecret::from_bytes(secret_bytes);
    let (_, entry) = derive_origin_signing_key(&root, epoch, &scope);
    let commit_hex = hex_lower(&entry.commitment());
    let pub_hex = hex_lower(entry.verifying_key().as_bytes());
    let key_spec = format!("{}:active:{commit_hex}:{pub_hex}", entry.epoch().get());
    println!(
        "{{\"type\":\"evidence_keygen\",\"schema_version\":1,\"epoch\":{},\"scope\":{},\"key_commitment_hex\":{},\"verifying_key_hex\":{},\"key_spec\":{}}}",
        entry.epoch().get(),
        quote(&scope),
        quote(&commit_hex),
        quote(&pub_hex),
        quote(&key_spec),
    );
    Ok(0)
}

fn run_sign(args: &[String]) -> Result<u8, String> {
    let mut fields = BTreeMap::<&str, String>::new();
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        let val = args
            .get(i)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        i += 1;
        match flag {
            "--trust-domain"
            | "--signer"
            | "--secret-file"
            | "--key-scope"
            | "--key-epoch"
            | "--claim-id"
            | "--claim-scope"
            | "--claim-rank"
            | "--evidence-rank"
            | "--replay-completeness"
            | "--subject-incarnation"
            | "--subject-format"
            | "--subject-commit"
            | "--subject-tree"
            | "--artifact-file"
            | "--out"
            | "--artifact-dir"
            | "--supersedes-digest" => {
                if fields.insert(flag, val.clone()).is_some() {
                    return Err(format!("duplicate {flag}"));
                }
            }
            _ => return Err(format!("unknown sign option {flag:?}")),
        }
    }
    let trust_domain = TrustDomain::parse(
        fields
            .get("--trust-domain")
            .ok_or("--trust-domain is required")?,
    )
    .map_err(|e| e.to_string())?;
    let origin_signer = OriginSigner::parse(fields.get("--signer").ok_or("--signer is required")?)
        .map_err(|e| e.to_string())?;
    let secret_path = PathBuf::from(
        fields
            .get("--secret-file")
            .ok_or("--secret-file is required")?,
    );
    let root_secret = read_root_secret_file(&secret_path)?;
    let key_scope = fields
        .get("--key-scope")
        .ok_or("--key-scope is required")?
        .clone();
    let key_epoch_num = match fields.get("--key-epoch") {
        Some(v) => parse_u32(v)?,
        None => 1,
    };
    let key_epoch = KeyEpoch::new(key_epoch_num).ok_or("--key-epoch must be >= 1")?;
    let claim_id = fields
        .get("--claim-id")
        .ok_or("--claim-id is required")?
        .clone();
    let claim_scope = fields
        .get("--claim-scope")
        .ok_or("--claim-scope is required")?
        .clone();
    let claim_rank = parse_claim_rank(
        fields
            .get("--claim-rank")
            .ok_or("--claim-rank is required")?,
    )?;
    let evidence_rank = parse_claim_rank(
        fields
            .get("--evidence-rank")
            .ok_or("--evidence-rank is required")?,
    )?;
    let replay_completeness = parse_replay_completeness(
        fields
            .get("--replay-completeness")
            .ok_or("--replay-completeness is required")?,
    )?;
    let subject_incarnation = RepositoryIncarnationId::from_hex(
        fields
            .get("--subject-incarnation")
            .ok_or("--subject-incarnation is required")?,
    )
    .map_err(|_| "invalid --subject-incarnation")?;
    let subject_format = parse_object_format(
        fields
            .get("--subject-format")
            .ok_or("--subject-format is required")?,
    )?;
    let subject_commit = GitOid::from_hex(
        subject_format,
        fields
            .get("--subject-commit")
            .ok_or("--subject-commit is required")?,
    )
    .map_err(|_| "invalid --subject-commit")?;
    let subject_tree = match fields.get("--subject-tree") {
        Some(hex) => {
            Some(GitOid::from_hex(subject_format, hex).map_err(|_| "invalid --subject-tree")?)
        }
        None => None,
    };
    let subject = EvidenceSubject::new(
        subject_incarnation,
        subject_format,
        subject_commit,
        subject_tree,
    )
    .map_err(|e| e.to_string())?;
    let out_path = PathBuf::from(fields.get("--out").ok_or("--out is required")?);
    let artifact_out_dir = fields.get("--artifact-dir").map(PathBuf::from);
    let supersedes = match fields.get("--supersedes-digest") {
        Some(hex) => Some(parse_evidence_record_id_sha256(hex)?),
        None => None,
    };
    let artifact_bytes = match fields.get("--artifact-file") {
        Some(path) => read_bounded_regular_file(Path::new(path), MAX_EVIDENCE_ARTIFACT_BYTES)?,
        None => format!(
            "frankengit-external-evidence-v1\nincarnation={}\nformat={}\ncommit={}\ntree={}\n",
            subject.repository_incarnation(),
            object_format_name(subject.object_format()),
            subject.commit_id(),
            subject
                .tree_id()
                .map_or_else(|| "none".to_owned(), |t| t.to_string()),
        )
        .into_bytes(),
    };

    let sign_req = SignExternalEvidencePackRequest {
        trust_domain,
        origin_signer,
        key_epoch,
        root_secret,
        key_scope,
        claim_id,
        claim_scope,
        claim_rank,
        evidence_rank,
        replay_completeness,
        subject,
        artifact_bytes,
        supersedes,
        artifact_out_dir,
    };
    match sign_external_evidence_pack(&sign_req) {
        Ok(signed) => {
            let encoded = signed
                .pack
                .encode()
                .map_err(|e| format!("encode portable evidence pack: {e}"))?;
            write_file_atomic(&out_path, &encoded)?;
            let ev_digest_hex = hex_lower(
                signed
                    .evidence_id
                    .as_internal_object_id()
                    .digest()
                    .as_bytes(),
            );
            let art_hex = hex_lower(&signed.artifact_sha256);
            let tree_json = signed
                .subject
                .tree_id()
                .map_or_else(|| "null".to_owned(), |t| quote(&t.to_string()));
            println!(
                "{{\"type\":\"evidence_signed\",\"schema_version\":1,\"trust_domain\":{},\"origin_signer\":{},\"evidence_id\":{},\"evidence_digest_hex\":{},\"subject_incarnation\":{},\"subject_format\":{},\"subject_commit\":{},\"subject_tree\":{},\"artifact_location\":{},\"artifact_sha256\":{},\"artifact_bytes\":{},\"bundle_bytes\":{}}}",
                quote(signed.origin.trust_domain().as_str()),
                quote(signed.origin.signer().as_str()),
                quote(&signed.evidence_id.to_string()),
                quote(&ev_digest_hex),
                quote(&signed.subject.repository_incarnation().to_string()),
                quote(object_format_name(signed.subject.object_format())),
                quote(&signed.subject.commit_id().to_string()),
                tree_json,
                quote(&signed.artifact_location),
                quote(&art_hex),
                signed.artifact_bytes,
                encoded.len(),
            );
            Ok(0)
        }
        Err(refusal) => {
            println!(
                "{{\"type\":\"evidence_sign_refused\",\"schema_version\":1,\"refusal_cause\":{},\"detail\":{}}}",
                quote(refusal.refusal_cause()),
                quote(&refusal.to_string()),
            );
            Ok(3)
        }
    }
}

fn run_export(args: &[String]) -> Result<u8, String> {
    if args.len() < 4 {
        return Err(USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant ID")?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|_| "invalid repository ID")?;
    let mut trusted = false;
    let mut format = GitHashAlgorithm::Sha1;
    let mut fields = BTreeMap::<&str, String>::new();
    let mut i = 3;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        if flag == "--trusted-local" {
            if trusted {
                return Err("duplicate --trusted-local".into());
            }
            trusted = true;
            continue;
        }
        let val = args
            .get(i)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        i += 1;
        match flag {
            "--object-format" => {
                format = parse_object_format(val)?;
            }
            "--trust-domain"
            | "--signer"
            | "--secret-file"
            | "--key-scope"
            | "--key-epoch"
            | "--claim-id"
            | "--claim-scope"
            | "--claim-rank"
            | "--evidence-rank"
            | "--replay-completeness"
            | "--source-ref"
            | "--source-job"
            | "--source-check-id"
            | "--out"
            | "--artifact-dir"
            | "--supersedes-digest" => {
                if fields.insert(flag, val.clone()).is_some() {
                    return Err(format!("duplicate {flag}"));
                }
            }
            _ => return Err(format!("unknown export option {flag:?}")),
        }
    }
    if !trusted {
        return Err("--trusted-local is required".into());
    }
    let trust_domain = TrustDomain::parse(
        fields
            .get("--trust-domain")
            .ok_or("--trust-domain is required")?,
    )
    .map_err(|e| e.to_string())?;
    let origin_signer = OriginSigner::parse(fields.get("--signer").ok_or("--signer is required")?)
        .map_err(|e| e.to_string())?;
    let secret_path = PathBuf::from(
        fields
            .get("--secret-file")
            .ok_or("--secret-file is required")?,
    );
    let root_secret = read_root_secret_file(&secret_path)?;
    let key_scope = fields
        .get("--key-scope")
        .ok_or("--key-scope is required")?
        .clone();
    let key_epoch_num = match fields.get("--key-epoch") {
        Some(v) => parse_u32(v)?,
        None => 1,
    };
    let key_epoch = KeyEpoch::new(key_epoch_num).ok_or("--key-epoch must be >= 1")?;
    let claim_id = fields
        .get("--claim-id")
        .ok_or("--claim-id is required")?
        .clone();
    let claim_scope = fields
        .get("--claim-scope")
        .ok_or("--claim-scope is required")?
        .clone();
    let claim_rank = parse_claim_rank(
        fields
            .get("--claim-rank")
            .ok_or("--claim-rank is required")?,
    )?;
    let evidence_rank = parse_claim_rank(
        fields
            .get("--evidence-rank")
            .ok_or("--evidence-rank is required")?,
    )?;
    let replay_completeness = parse_replay_completeness(
        fields
            .get("--replay-completeness")
            .ok_or("--replay-completeness is required")?,
    )?;
    let out_path = PathBuf::from(fields.get("--out").ok_or("--out is required")?);
    let artifact_out_dir = fields.get("--artifact-dir").map(PathBuf::from);
    let supersedes = match fields.get("--supersedes-digest") {
        Some(hex) => Some(parse_evidence_record_id_sha256(hex)?),
        None => None,
    };

    let source = match (
        fields.get("--source-check-id"),
        fields.get("--source-ref"),
        fields.get("--source-job"),
    ) {
        (Some(check_label), None, None) => {
            let id = WorkflowCheckId::from_label(check_label)
                .ok_or("invalid --source-check-id (expected check/<52-base32>)")?;
            UpstreamEvidenceSource::WorkflowCheckId(id)
        }
        (None, Some(ref_str), Some(job)) => {
            let source_ref =
                RefName::try_new(ref_str.as_bytes()).map_err(|_| "invalid --source-ref")?;
            UpstreamEvidenceSource::BranchWorkflowCheck {
                source_ref,
                job: job.clone(),
            }
        }
        (None, Some(ref_str), None) => {
            let source_ref =
                RefName::try_new(ref_str.as_bytes()).map_err(|_| "invalid --source-ref")?;
            UpstreamEvidenceSource::BranchTip { source_ref }
        }
        _ => {
            return Err(
                "specify either --source-check-id OR --source-ref (with optional --source-job)"
                    .into(),
            );
        }
    };

    let node = open_serving_node(storage, tenant, repository, format)?;
    let req = fgit_cli::command_request_context(&node);
    let export_req = ExportEvidencePackRequest {
        trust_domain,
        origin_signer,
        key_epoch,
        root_secret,
        key_scope,
        claim_id,
        claim_scope,
        claim_rank,
        evidence_rank,
        replay_completeness,
        source,
        supersedes,
        artifact_out_dir,
    };
    let result = node
        .runtime()
        .block_on(node.export_evidence_pack_in(&req, &export_req));
    drop(req);
    let _ = node.shutdown();

    match result {
        Ok(exported) => {
            let encoded = exported
                .pack
                .encode()
                .map_err(|e| format!("encode portable evidence pack: {e}"))?;
            write_file_atomic(&out_path, &encoded)?;
            let ev_digest_hex = hex_lower(
                exported
                    .evidence_id
                    .as_internal_object_id()
                    .digest()
                    .as_bytes(),
            );
            let art_hex = hex_lower(&exported.artifact_sha256);
            let tree_json = exported
                .subject
                .tree_id()
                .map_or_else(|| "null".to_owned(), |t| quote(&t.to_string()));
            println!(
                "{{\"type\":\"evidence_exported\",\"schema_version\":1,\"trust_domain\":{},\"origin_signer\":{},\"evidence_id\":{},\"evidence_digest_hex\":{},\"source_commit\":{},\"subject_incarnation\":{},\"subject_format\":{},\"subject_commit\":{},\"subject_tree\":{},\"authority_head\":{},\"artifact_location\":{},\"artifact_sha256\":{},\"artifact_bytes\":{},\"bundle_bytes\":{}}}",
                quote(exported.origin.trust_domain().as_str()),
                quote(exported.origin.signer().as_str()),
                quote(&exported.evidence_id.to_string()),
                quote(&ev_digest_hex),
                quote(&exported.source_commit.to_string()),
                quote(&exported.subject.repository_incarnation().to_string()),
                quote(object_format_name(exported.subject.object_format())),
                quote(&exported.subject.commit_id().to_string()),
                tree_json,
                quote(&exported.authority_head.to_string()),
                quote(&exported.artifact_location),
                quote(&art_hex),
                exported.artifact_bytes,
                encoded.len(),
            );
            Ok(0)
        }
        Err(refusal) => {
            println!(
                "{{\"type\":\"evidence_export_refused\",\"schema_version\":1,\"refusal_cause\":{},\"detail\":{}}}",
                quote(refusal.refusal_cause()),
                quote(&refusal.to_string()),
            );
            Ok(3)
        }
    }
}

fn run_policy(args: &[String]) -> Result<u8, String> {
    let Some(action) = args.first().map(String::as_str) else {
        return Err(USAGE.into());
    };
    match action {
        "show" => run_policy_show(&args[1..]),
        "history" => run_policy_history(&args[1..]),
        "set" => run_policy_set(&args[1..]),
        _ => Err(USAGE.into()),
    }
}

fn format_signer_max_ranks_json(caps: &[SignerMaxRank]) -> String {
    let mut out = String::from("[");
    for (idx, cap) in caps.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "{{\"trust_domain\":{},\"origin_signer\":{},\"max_claim_rank\":{}}}",
                quote(cap.trust_domain.as_str()),
                quote(cap.origin_signer.as_str()),
                quote(claim_rank_name(cap.max_claim_rank)),
            ),
        );
    }
    out.push(']');
    out
}

fn format_subject_json(subject: Option<EvidenceSubject>) -> String {
    match subject {
        None => "null".to_owned(),
        Some(subj) => {
            let tree_json = subj
                .tree_id()
                .map_or_else(|| "null".to_owned(), |t| quote(&t.to_string()));
            format!(
                "{{\"repository_incarnation\":{},\"object_format\":{},\"commit_id\":{},\"tree_id\":{}}}",
                quote(&subj.repository_incarnation().to_string()),
                quote(object_format_name(subj.object_format())),
                quote(&subj.commit_id().to_string()),
                tree_json,
            )
        }
    }
}

fn run_policy_history(args: &[String]) -> Result<u8, String> {
    if args.len() < 4 {
        return Err(USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant ID")?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|_| "invalid repository ID")?;
    let mut trusted = false;
    let mut format = GitHashAlgorithm::Sha1;
    let mut i = 3;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        if flag == "--trusted-local" {
            if trusted {
                return Err("duplicate --trusted-local".into());
            }
            trusted = true;
            continue;
        }
        let val = args
            .get(i)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        i += 1;
        if flag == "--object-format" {
            format = parse_object_format(val)?;
        } else {
            return Err(format!("unknown policy history option {flag:?}"));
        }
    }
    if !trusted {
        return Err("--trusted-local is required".into());
    }
    let node = open_serving_node(storage, tenant, repository, format)?;
    let req = fgit_cli::command_request_context(&node);
    let revisions = node
        .runtime()
        .block_on(node.read_evidence_exchange_policy_history_in(&req))
        .map_err(|e| e.to_string())?;
    drop(req);
    let _ = node.shutdown();

    let mut items = String::from("[");
    for (idx, snap) in revisions.iter().enumerate() {
        if idx > 0 {
            items.push(',');
        }
        let max_age_json = snap
            .policy
            .max_age_secs
            .map_or_else(|| "null".to_owned(), |s| s.to_string());
        let _ = std::fmt::Write::write_fmt(
            &mut items,
            format_args!(
                "{{\"version\":{},\"updated_by\":{},\"trusted_origins\":{},\"permitted_replay_grades\":{},\"branch_requirements\":{},\"signer_max_ranks\":{},\"max_age_secs\":{}}}",
                snap.version.get(),
                quote(&snap.updated_by.to_string()),
                snap.policy.trusted_origins.len(),
                snap.policy.permitted_replay_grades.len(),
                snap.policy.branch_requirements.len(),
                format_signer_max_ranks_json(&snap.policy.signer_max_ranks),
                max_age_json,
            ),
        );
    }
    items.push(']');
    println!(
        "{{\"type\":\"evidence_exchange_policy_history\",\"schema_version\":1,\"count\":{},\"revisions\":{}}}",
        revisions.len(),
        items,
    );
    Ok(0)
}

fn run_policy_show(args: &[String]) -> Result<u8, String> {
    if args.len() < 4 {
        return Err(USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant ID")?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|_| "invalid repository ID")?;
    let mut trusted = false;
    let mut format = GitHashAlgorithm::Sha1;
    let mut i = 3;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        if flag == "--trusted-local" {
            if trusted {
                return Err("duplicate --trusted-local".into());
            }
            trusted = true;
            continue;
        }
        let val = args
            .get(i)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        i += 1;
        if flag == "--object-format" {
            format = parse_object_format(val)?;
        } else {
            return Err(format!("unknown policy show option {flag:?}"));
        }
    }
    if !trusted {
        return Err("--trusted-local is required".into());
    }
    let node = open_serving_node(storage, tenant, repository, format)?;
    let req = fgit_cli::command_request_context(&node);
    let snapshot = node
        .runtime()
        .block_on(node.read_evidence_exchange_policy_in(&req))
        .map_err(|e| e.to_string())?;
    let imported = node
        .runtime()
        .block_on(node.list_imported_foreign_evidence_in(&req))
        .map_err(|e| e.to_string())?;
    drop(req);
    let _ = node.shutdown();

    match snapshot {
        None => {
            println!(
                "{{\"type\":\"evidence_exchange_policy\",\"schema_version\":1,\"installed\":false,\"version\":0,\"trusted_origins\":0,\"branch_requirements\":0,\"satisfied_requirements\":0}}"
            );
        }
        Some(snap) => {
            let satisfied = evaluate_satisfied_requirements(&snap.policy, &imported);
            let max_age_json = snap
                .policy
                .max_age_secs
                .map_or_else(|| "null".to_owned(), |s| s.to_string());
            println!(
                "{{\"type\":\"evidence_exchange_policy\",\"schema_version\":1,\"installed\":true,\"version\":{},\"updated_by\":{},\"trusted_origins\":{},\"permitted_replay_grades\":{},\"branch_requirements\":{},\"satisfied_requirements\":{},\"signer_max_ranks\":{},\"max_age_secs\":{}}}",
                snap.version.get(),
                quote(&snap.updated_by.to_string()),
                snap.policy.trusted_origins.len(),
                snap.policy.permitted_replay_grades.len(),
                snap.policy.branch_requirements.len(),
                satisfied.len(),
                format_signer_max_ranks_json(&snap.policy.signer_max_ranks),
                max_age_json,
            );
        }
    }
    Ok(0)
}

fn run_policy_set(args: &[String]) -> Result<u8, String> {
    if args.len() < 4 {
        return Err(USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant ID")?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|_| "invalid repository ID")?;
    let mut trusted = false;
    let mut format = GitHashAlgorithm::Sha1;
    let mut principal: Option<PrincipalId> = None;
    let mut key: Option<IdempotencyKey> = None;
    let mut expected_version: Option<ExpectedVersion> = None;
    let mut origins: Vec<OriginDescriptor> = Vec::new();
    let mut replay_grades: Vec<ReplayCompleteness> = Vec::new();
    let mut branch_requirements: Vec<BranchForeignEvidenceRequirement> = Vec::new();
    let mut signer_max_ranks: Vec<SignerMaxRank> = Vec::new();
    let mut max_age_secs: Option<u64> = None;

    let mut i = 3;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        if flag == "--trusted-local" {
            if trusted {
                return Err("duplicate --trusted-local".into());
            }
            trusted = true;
            continue;
        }
        let val = args
            .get(i)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        i += 1;
        match flag {
            "--object-format" => format = parse_object_format(val)?,
            "--principal" => {
                let p = PrincipalId::from_hex(val).map_err(|_| "invalid --principal")?;
                if principal.replace(p).is_some() {
                    return Err("duplicate --principal".into());
                }
            }
            "--idempotency-key" => {
                let k = IdempotencyKey::new(val.as_bytes().to_vec())
                    .map_err(|_| "invalid --idempotency-key")?;
                if key.replace(k).is_some() {
                    return Err("duplicate --idempotency-key".into());
                }
            }
            "--expected-version" => {
                let n = parse_u64(val)?;
                let ev = if n == 0 {
                    ExpectedVersion::NewStream
                } else {
                    ExpectedVersion::Exactly(
                        AggregateVersion::try_new(n).ok_or("invalid --expected-version")?,
                    )
                };
                if expected_version.replace(ev).is_some() {
                    return Err("duplicate --expected-version".into());
                }
            }
            "--origin" => {
                if origins.len() >= MAX_TRUSTED_ORIGINS {
                    return Err("too many --origin entries".into());
                }
                origins.push(parse_origin_spec(val)?);
            }
            "--signer-max-rank" => {
                if signer_max_ranks.len() >= MAX_TRUSTED_ORIGINS {
                    return Err("too many --signer-max-rank entries".into());
                }
                signer_max_ranks.push(parse_signer_max_rank_spec(val)?);
            }
            "--max-age-secs" => {
                let secs = parse_u64(val)?;
                if secs == 0 {
                    return Err("--max-age-secs must be >= 1".into());
                }
                if max_age_secs.replace(secs).is_some() {
                    return Err("duplicate --max-age-secs".into());
                }
            }
            "--allow-replay" => {
                replay_grades.push(parse_replay_completeness(val)?);
            }
            "--require-foreign-evidence" => {
                if branch_requirements.len() >= MAX_BRANCH_FOREIGN_REQUIREMENTS {
                    return Err("too many --require-foreign-evidence entries".into());
                }
                branch_requirements.push(parse_branch_requirement_spec(val)?);
            }
            _ => return Err(format!("unknown policy set option {flag:?}")),
        }
    }
    if !trusted {
        return Err("--trusted-local is required".into());
    }
    let principal = principal.ok_or("--principal is required")?;
    let key = key.ok_or("--idempotency-key is required")?;
    let expected_version = expected_version.ok_or("--expected-version is required")?;

    if replay_grades.is_empty() {
        replay_grades.push(ReplayCompleteness::Replayable);
    }
    origins.sort_by(|a, b| {
        (a.trust_domain().as_str(), a.signer().as_str())
            .cmp(&(b.trust_domain().as_str(), b.signer().as_str()))
    });
    signer_max_ranks.sort_by(|a, b| a.key().cmp(&b.key()));
    replay_grades.sort_by_key(|g| replay_completeness_code(*g));
    replay_grades.dedup();
    branch_requirements.sort_by(|a, b| a.selector_key().cmp(&b.selector_key()));

    let policy = EvidenceExchangePolicy {
        trusted_origins: origins,
        permitted_replay_grades: replay_grades,
        branch_requirements,
        signer_max_ranks,
        max_age_secs,
    };
    policy
        .validate()
        .map_err(|e| format!("invalid evidence-exchange policy: {e}"))?;
    let command = EvidenceExchangePolicyCommand {
        expected_version,
        policy,
    };

    let node = open_serving_node(storage, tenant, repository, format)?;
    let req = fgit_cli::command_request_context(&node);
    let session = LoopbackReceiveSession::authenticated(principal, key);
    let (tx, outcome) = node
        .runtime()
        .block_on(node.admit_evidence_exchange_policy_durable_in(
            &req,
            &session,
            &command,
            AdmissionLimits::default(),
        ))
        .map_err(|e| e.to_string())?;
    drop(req);
    let _ = node.shutdown();

    let mut stdout = std::io::stdout().lock();
    let receipt = match outcome.outcome {
        DecisionOutcome::Committed { .. } => format!(
            "{{\"type\":\"evidence_exchange_policy_updated\",\"schema_version\":1,\"committed\":true,\"tx_id\":{}}}",
            quote(&tx.to_string()),
        ),
        DecisionOutcome::Refused { code, .. } => format!(
            "{{\"type\":\"evidence_exchange_policy_refused\",\"schema_version\":1,\"committed\":false,\"tx_id\":{},\"refusal_code\":{}}}",
            quote(&tx.to_string()),
            quote(&format!("{code:?}")),
        ),
    };
    write_terminal_receipt(&mut stdout, &receipt, tx, &outcome)?;
    match outcome.outcome {
        DecisionOutcome::Committed { .. } => Ok(0),
        DecisionOutcome::Refused { .. } => Ok(3),
    }
}

fn run_import(args: &[String]) -> Result<u8, String> {
    if args.len() < 4 {
        return Err(USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant ID")?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|_| "invalid repository ID")?;
    let mut trusted = false;
    let mut format = GitHashAlgorithm::Sha1;
    let mut principal: Option<PrincipalId> = None;
    let mut key: Option<IdempotencyKey> = None;
    let mut bundle_path: Option<PathBuf> = None;
    let mut artifact_dir: Option<PathBuf> = None;
    let mut min_claim_rank: Option<ClaimRank> = None;
    let mut min_replay: Option<ReplayCompleteness> = None;
    let mut satisfy_local_check: Option<String> = None;

    let mut i = 3;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        if flag == "--trusted-local" {
            if trusted {
                return Err("duplicate --trusted-local".into());
            }
            trusted = true;
            continue;
        }
        let val = args
            .get(i)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        i += 1;
        match flag {
            "--object-format" => format = parse_object_format(val)?,
            "--principal" => {
                let p = PrincipalId::from_hex(val).map_err(|_| "invalid --principal")?;
                if principal.replace(p).is_some() {
                    return Err("duplicate --principal".into());
                }
            }
            "--idempotency-key" => {
                let k = IdempotencyKey::new(val.as_bytes().to_vec())
                    .map_err(|_| "invalid --idempotency-key")?;
                if key.replace(k).is_some() {
                    return Err("duplicate --idempotency-key".into());
                }
            }
            "--bundle" => {
                if bundle_path.replace(PathBuf::from(val)).is_some() {
                    return Err("duplicate --bundle".into());
                }
            }
            "--artifact-dir" => {
                if artifact_dir.replace(PathBuf::from(val)).is_some() {
                    return Err("duplicate --artifact-dir".into());
                }
            }
            "--min-claim-rank" => {
                if min_claim_rank.replace(parse_claim_rank(val)?).is_some() {
                    return Err("duplicate --min-claim-rank".into());
                }
            }
            "--min-replay" => {
                if min_replay
                    .replace(parse_replay_completeness(val)?)
                    .is_some()
                {
                    return Err("duplicate --min-replay".into());
                }
            }
            "--satisfy-local-check" => {
                if val.is_empty() {
                    return Err("--satisfy-local-check cannot be empty".into());
                }
                if satisfy_local_check.replace(val.clone()).is_some() {
                    return Err("duplicate --satisfy-local-check".into());
                }
            }
            _ => return Err(format!("unknown import option {flag:?}")),
        }
    }
    if !trusted {
        return Err("--trusted-local is required".into());
    }
    let principal = principal.ok_or("--principal is required")?;
    let key = key.ok_or("--idempotency-key is required")?;
    let bundle_path = bundle_path.ok_or("--bundle is required")?;

    let pack_bytes = read_bounded_regular_file(&bundle_path, MAX_PORTABLE_PACK_BYTES)?;
    let pack = match PortableEvidencePack::decode(&pack_bytes) {
        Ok(p) => p,
        Err(err) => {
            println!(
                "{{\"type\":\"evidence_import_refused\",\"schema_version\":1,\"refusal_cause\":\"invalid_portable_pack\",\"detail\":{}}}",
                quote(&err.to_string()),
            );
            return Ok(3);
        }
    };

    let node = open_serving_node(storage, tenant, repository, format)?;
    let req = fgit_cli::command_request_context(&node);
    let session = LoopbackReceiveSession::authenticated(principal, key);
    let import_req = ImportForeignEvidenceRequest {
        pack,
        artifact_dir,
        min_claim_rank,
        min_replay_completeness: min_replay,
        satisfy_local_check,
    };
    let result = node
        .runtime()
        .block_on(node.import_foreign_evidence_durable_in(
            &req,
            &session,
            &import_req,
            AdmissionLimits::default(),
        ));
    drop(req);
    let _ = node.shutdown();

    match result {
        Ok(receipt) => {
            println!(
                "{{\"type\":\"evidence_imported\",\"schema_version\":1,\"tx_id\":{},\"authority_head\":{},\"trust_domain\":{},\"origin_signer\":{},\"evidence_id\":{},\"aggregate_id\":{},\"claim_id\":{},\"claim_scope\":{},\"claim_rank\":{},\"evidence_rank\":{},\"recomputed_replay_completeness\":{},\"subject\":{},\"imported_at_unix\":{},\"verified_artifact_count\":{},\"verified_bytes\":{},\"added_tightening_requirements_satisfied\":{},\"total_tightening_requirements_satisfied\":{},\"local_checks_satisfied\":{}}}",
                quote(&receipt.tx_id.to_string()),
                quote(&receipt.authority_head.to_string()),
                quote(receipt.trust_domain.as_str()),
                quote(receipt.origin_signer.as_str()),
                quote(&receipt.evidence_id.to_string()),
                quote(&receipt.aggregate_id.to_string()),
                quote(&receipt.claim_id),
                quote(&receipt.claim_scope),
                quote(claim_rank_name(receipt.claim_rank)),
                quote(claim_rank_name(receipt.evidence_rank)),
                quote(replay_completeness_name(
                    receipt.recomputed_replay_completeness
                )),
                format_subject_json(receipt.subject),
                receipt.imported_at_unix,
                receipt.verified_artifact_count,
                receipt.verified_bytes,
                receipt.added_tightening_requirements_satisfied,
                receipt.total_tightening_requirements_satisfied,
                receipt.local_checks_satisfied,
            );
            Ok(0)
        }
        Err(refusal) => {
            println!(
                "{{\"type\":\"evidence_import_refused\",\"schema_version\":1,\"refusal_cause\":{},\"detail\":{}}}",
                quote(refusal.refusal_cause()),
                quote(&refusal.to_string()),
            );
            Ok(3)
        }
    }
}

fn run_list(args: &[String]) -> Result<u8, String> {
    if args.len() < 4 {
        return Err(USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant ID")?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|_| "invalid repository ID")?;
    let mut trusted = false;
    let mut format = GitHashAlgorithm::Sha1;
    let mut i = 3;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        if flag == "--trusted-local" {
            if trusted {
                return Err("duplicate --trusted-local".into());
            }
            trusted = true;
            continue;
        }
        let val = args
            .get(i)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        i += 1;
        if flag == "--object-format" {
            format = parse_object_format(val)?;
        } else {
            return Err(format!("unknown list option {flag:?}"));
        }
    }
    if !trusted {
        return Err("--trusted-local is required".into());
    }
    let node = open_serving_node(storage, tenant, repository, format)?;
    let req = fgit_cli::command_request_context(&node);
    let policy = node
        .runtime()
        .block_on(node.read_evidence_exchange_policy_in(&req))
        .map_err(|e| e.to_string())?;
    let records = node
        .runtime()
        .block_on(node.list_imported_foreign_evidence_in(&req))
        .map_err(|e| e.to_string())?;
    drop(req);
    let _ = node.shutdown();

    let satisfied_count = policy.as_ref().map_or(0, |p| {
        evaluate_satisfied_requirements(&p.policy, &records).len()
    });
    let eligibility = inspect_record_eligibility(
        policy.as_ref().map(|p| &p.policy),
        &records,
        current_authority_unix_seconds(),
    );
    let mut items = String::from("[");
    for (idx, rec) in records.iter().enumerate() {
        if idx > 0 {
            items.push(',');
        }
        let (eligible, reason_json) = match eligibility.get(&rec.evidence_id) {
            Some(Ok(())) => (true, "null".to_owned()),
            Some(Err(reason)) => (false, quote(reason.as_str())),
            None => (false, quote("bundle_verification_failed")),
        };
        let _ = std::fmt::Write::write_fmt(
            &mut items,
            format_args!(
                "{{\"aggregate_id\":{},\"evidence_id\":{},\"trust_domain\":{},\"origin_signer\":{},\"claim_id\":{},\"claim_scope\":{},\"claim_rank\":{},\"evidence_rank\":{},\"recomputed_replay_completeness\":{},\"verified_bytes\":{},\"imported_at_unix\":{},\"subject\":{},\"eligible\":{},\"ineligible_reason\":{}}}",
                quote(&rec.aggregate_id().to_string()),
                quote(&rec.evidence_id.to_string()),
                quote(rec.trust_domain.as_str()),
                quote(rec.origin_signer.as_str()),
                quote(&rec.claim_id),
                quote(&rec.claim_scope),
                quote(claim_rank_name(rec.claim_rank)),
                quote(claim_rank_name(rec.evidence_rank)),
                quote(replay_completeness_name(rec.recomputed_replay_completeness)),
                rec.verified_bytes,
                rec.imported_at_unix,
                format_subject_json(rec.subject),
                eligible,
                reason_json,
            ),
        );
    }
    items.push(']');
    println!(
        "{{\"type\":\"evidence_list\",\"schema_version\":1,\"count\":{},\"satisfied_requirements\":{},\"records\":{}}}",
        records.len(),
        satisfied_count,
        items,
    );
    Ok(0)
}

fn open_serving_node(
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
) -> Result<OneNode, String> {
    let mut node = OneNode::open_existing(
        NodeConfig::new(storage, tenant, repository).with_object_format(format),
    )
    .map_err(|e| format!("open node: {e}"))?;
    if let Err(e) = node.bring_into_service_at_current_head() {
        let _ = node.shutdown();
        return Err(format!("bring node into service: {e}"));
    }
    Ok(node)
}

fn parse_origin_spec(spec: &str) -> Result<OriginDescriptor, String> {
    let parts: Vec<&str> = spec.split('|').collect();
    if parts.len() != 3 {
        return Err(
            "--origin must be <trust_domain>|<signer>|<epoch>:<lifecycle>:<commitment-64hex>:<pubkey-64hex>[,...]"
                .into(),
        );
    }
    let trust_domain = TrustDomain::parse(parts[0]).map_err(|e| e.to_string())?;
    let signer = OriginSigner::parse(parts[1]).map_err(|e| e.to_string())?;
    let mut keys = Vec::new();
    for entry in parts[2].split(',') {
        let kp: Vec<&str> = entry.split(':').collect();
        if kp.len() != 4 {
            return Err(
                "origin key entry must be <epoch>:<lifecycle>:<commitment-64hex>:<pubkey-64hex>"
                    .into(),
            );
        }
        let epoch = KeyEpoch::new(parse_u32(kp[0])?).ok_or("origin key epoch must be >= 1")?;
        let lifecycle = match kp[1] {
            "active" => KeyLifecycle::Active,
            "retired" => KeyLifecycle::Retired,
            "revoked" => KeyLifecycle::Revoked,
            "erased" => KeyLifecycle::Erased,
            other => return Err(format!("unknown key lifecycle {other:?}")),
        };
        let commitment = parse_hex_32(kp[2], "key commitment")?;
        let pubkey = parse_hex_32(kp[3], "verifying key")?;
        keys.push(OriginSigningKey::new(
            epoch,
            lifecycle,
            commitment,
            VerifyingKey::from_bytes(pubkey),
        ));
    }
    keys.sort_by_key(|k| k.epoch().get());
    OriginDescriptor::new(trust_domain, signer, keys).map_err(|e| e.to_string())
}

fn parse_signer_max_rank_spec(spec: &str) -> Result<SignerMaxRank, String> {
    let parts: Vec<&str> = spec.split('|').collect();
    if parts.len() != 3 {
        return Err("--signer-max-rank must be <trust_domain>|<signer>|<rank>".into());
    }
    let trust_domain = TrustDomain::parse(parts[0]).map_err(|e| e.to_string())?;
    let origin_signer = OriginSigner::parse(parts[1]).map_err(|e| e.to_string())?;
    let max_claim_rank = parse_claim_rank(parts[2])?;
    Ok(SignerMaxRank {
        trust_domain,
        origin_signer,
        max_claim_rank,
    })
}

fn parse_rule_kind_spec(spec: &str) -> Result<ForeignEvidenceRuleKind, String> {
    match spec {
        "candidate" => Ok(ForeignEvidenceRuleKind::Candidate {
            allow_same_tree: false,
        }),
        "candidate-same-tree" | "candidate_same_tree" => Ok(ForeignEvidenceRuleKind::Candidate {
            allow_same_tree: true,
        }),
        other => {
            let Some(rest) = other.strip_prefix("dependency:") else {
                return Err(format!(
                    "unknown rule kind {other:?} (expected candidate | candidate-same-tree | dependency:<incarnation-32hex>:<sha1|sha256>:<commit-oid>)"
                ));
            };
            let kp: Vec<&str> = rest.split(':').collect();
            if kp.len() != 3 {
                return Err(
                    "dependency rule kind must be dependency:<incarnation-32hex>:<sha1|sha256>:<commit-oid>"
                        .into(),
                );
            }
            let repository_incarnation = RepositoryIncarnationId::from_hex(kp[0])
                .map_err(|_| "invalid dependency repository incarnation hex")?;
            let object_format = parse_object_format(kp[1])?;
            let commit_id =
                GitOid::from_hex(object_format, kp[2]).map_err(|_| "invalid dependency commit")?;
            let kind = ForeignEvidenceRuleKind::Dependency {
                repository_incarnation,
                object_format,
                commit_id,
            };
            kind.validate()
                .map_err(|e| format!("invalid dependency rule kind: {e}"))?;
            Ok(kind)
        }
    }
}

fn parse_branch_requirement_spec(spec: &str) -> Result<BranchForeignEvidenceRequirement, String> {
    let parts: Vec<&str> = spec.split('|').collect();
    if !(7..=9).contains(&parts.len()) {
        return Err(
            "--require-foreign-evidence must be <refs/heads/branch>|<trust_domain>|<signer>|<claim_id>|<claim_scope>|<min_claim_rank>|<min_replay>[|<kind>[|<max_age_secs>]]"
                .into(),
        );
    }
    let branch = RefName::try_new(parts[0].as_bytes()).map_err(|_| "invalid branch ref")?;
    let trust_domain = TrustDomain::parse(parts[1]).map_err(|e| e.to_string())?;
    let origin_signer = OriginSigner::parse(parts[2]).map_err(|e| e.to_string())?;
    let claim_id = parts[3].to_owned();
    let claim_scope = parts[4].to_owned();
    let min_claim_rank = parse_claim_rank(parts[5])?;
    let min_replay_completeness = parse_replay_completeness(parts[6])?;
    let kind = if parts.len() >= 8 {
        parse_rule_kind_spec(parts[7])?
    } else {
        ForeignEvidenceRuleKind::Candidate {
            allow_same_tree: false,
        }
    };
    let max_age_secs = if parts.len() == 9 {
        let secs = parse_u64(parts[8])?;
        if secs == 0 {
            return Err("rule max_age_secs must be >= 1".into());
        }
        Some(secs)
    } else {
        None
    };
    let req = BranchForeignEvidenceRequirement {
        branch,
        trust_domain,
        origin_signer,
        claim_id,
        claim_scope,
        min_claim_rank,
        min_replay_completeness,
        kind,
        max_age_secs,
    };
    req.validate()
        .map_err(|e| format!("invalid foreign evidence requirement: {e}"))?;
    Ok(req)
}

fn parse_object_format(s: &str) -> Result<GitHashAlgorithm, String> {
    match s {
        "sha1" => Ok(GitHashAlgorithm::Sha1),
        "sha256" => Ok(GitHashAlgorithm::Sha256),
        other => Err(format!("unsupported --object-format {other:?}")),
    }
}

const fn object_format_name(format: GitHashAlgorithm) -> &'static str {
    match format {
        GitHashAlgorithm::Sha1 => "sha1",
        GitHashAlgorithm::Sha256 => "sha256",
    }
}

fn parse_claim_rank(s: &str) -> Result<ClaimRank, String> {
    match s {
        "benchmark" => Ok(ClaimRank::Benchmark),
        "slo" => Ok(ClaimRank::Slo),
        "statistical" => Ok(ClaimRank::Statistical),
        "bounded-model" | "bounded_model" => Ok(ClaimRank::BoundedModel),
        "proof" => Ok(ClaimRank::Proof),
        "invariant" => Ok(ClaimRank::Invariant),
        other => Err(format!(
            "unknown claim rank {other:?} (expected benchmark|slo|statistical|bounded-model|proof|invariant)"
        )),
    }
}

const fn claim_rank_name(rank: ClaimRank) -> &'static str {
    match claim_rank_code(rank) {
        0 => "benchmark",
        1 => "slo",
        2 => "statistical",
        3 => "bounded-model",
        4 => "proof",
        _ => "invariant",
    }
}

fn parse_replay_completeness(s: &str) -> Result<ReplayCompleteness, String> {
    match s {
        "replayable" => Ok(ReplayCompleteness::Replayable),
        "structural" => Ok(ReplayCompleteness::Structural),
        "verifiable-if-supplied" | "verifiable_if_supplied" => {
            Ok(ReplayCompleteness::VerifiableIfSupplied)
        }
        "audit-only" | "audit_only" => Ok(ReplayCompleteness::AuditOnly),
        other => Err(format!(
            "unknown replay completeness {other:?} (expected replayable|structural|verifiable-if-supplied|audit-only)"
        )),
    }
}

const fn replay_completeness_name(grade: ReplayCompleteness) -> &'static str {
    match replay_completeness_code(grade) {
        0 => "replayable",
        1 => "structural",
        2 => "verifiable-if-supplied",
        _ => "audit-only",
    }
}

fn parse_u32(s: &str) -> Result<u32, String> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("expected canonical unsigned integer, got {s:?}"));
    }
    s.parse::<u32>().map_err(|_| format!("u32 overflow: {s:?}"))
}

fn parse_u64(s: &str) -> Result<u64, String> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("expected canonical unsigned integer, got {s:?}"));
    }
    s.parse::<u64>()
        .map_err(|_| format!("integer overflow: {s:?}"))
}

fn parse_hex_32(s: &str, label: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 || !s.is_ascii() {
        return Err(format!("{label} must be 64 hex characters"));
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| format!("invalid hex in {label}"))?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| format!("invalid hex in {label}"))?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_evidence_record_id_sha256(hex: &str) -> Result<EvidenceRecordId, String> {
    let bytes = parse_hex_32(hex, "supersedes digest")?;
    let algo = fgit_crypto::DigestAlgorithm::Sha256.id();
    let digest = DigestBytes::try_new(&bytes).map_err(|e| e.to_string())?;
    Ok(EvidenceRecordId::from_digest(
        algo,
        CANONICAL_CODEC_VERSION,
        digest,
    ))
}

fn read_root_secret_file(path: &Path) -> Result<RootSecret, String> {
    let raw = fgit_node::bounded_file::read_private_regular_bytes(path, 256, "origin secret file")?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| "origin secret file must be UTF-8 hex")?
        .trim();
    let bytes = parse_hex_32(text, "origin secret")?;
    Ok(RootSecret::from_bytes(bytes))
}

fn read_bounded_regular_file(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    fgit_node::bounded_file::read_regular_bytes(path, limit, "evidence file")
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    static NEXT_TMP: AtomicU64 = AtomicU64::new(0);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("create parent dir: {e}"))?;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("invalid output file path")?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.tmp.{}.{seq}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("create {}: {e}", tmp.display()))?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write {}: {e}", tmp.display()));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename {}: {e}", path.display()));
    }
    Ok(())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_origin_and_branch_requirement_specs_accept_valid_and_refuse_malformed() {
        let root = RootSecret::from_bytes([0x33; 32]);
        let (_, entry) = derive_origin_signing_key(&root, KeyEpoch::FIRST, "dep-ci");
        let spec = format!(
            "upstream.example|dep-bot|1:active:{}:{}",
            hex_lower(&entry.commitment()),
            hex_lower(entry.verifying_key().as_bytes())
        );
        let origin = parse_origin_spec(&spec).unwrap();
        assert_eq!(origin.trust_domain().as_str(), "upstream.example");
        assert_eq!(origin.signer().as_str(), "dep-bot");
        assert_eq!(origin.key_history().len(), 1);

        assert!(parse_origin_spec("bad-spec").is_err());
        assert!(parse_origin_spec("upstream.example|dep-bot|0:active:aa:bb").is_err());

        let req = parse_branch_requirement_spec(
            "refs/heads/main|upstream.example|dep-bot|dep@1.0/tests|release/v1.0|proof|replayable",
        )
        .unwrap();
        assert_eq!(req.min_claim_rank, ClaimRank::Proof);
        assert_eq!(req.min_replay_completeness, ReplayCompleteness::Replayable);
        assert!(
            parse_branch_requirement_spec(
                "refs/tags/v1|upstream.example|dep-bot|dep@1.0/tests|release/v1.0|proof|replayable"
            )
            .is_err()
        );
    }

    #[test]
    fn claim_rank_and_replay_completeness_parsers_roundtrip_and_refuse_unknown() {
        for (text, rank) in [
            ("benchmark", ClaimRank::Benchmark),
            ("slo", ClaimRank::Slo),
            ("statistical", ClaimRank::Statistical),
            ("bounded-model", ClaimRank::BoundedModel),
            ("proof", ClaimRank::Proof),
            ("invariant", ClaimRank::Invariant),
        ] {
            assert_eq!(parse_claim_rank(text).unwrap(), rank);
            assert_eq!(claim_rank_name(rank), text);
        }
        assert!(parse_claim_rank("magic").is_err());

        for (text, grade) in [
            ("replayable", ReplayCompleteness::Replayable),
            ("structural", ReplayCompleteness::Structural),
            (
                "verifiable-if-supplied",
                ReplayCompleteness::VerifiableIfSupplied,
            ),
            ("audit-only", ReplayCompleteness::AuditOnly),
        ] {
            assert_eq!(parse_replay_completeness(text).unwrap(), grade);
            assert_eq!(replay_completeness_name(grade), text);
        }
        assert!(parse_replay_completeness("trust-me").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn root_secret_reader_and_atomic_writer_enforce_bounds_and_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        static NEXT_DIR: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fgit-evidence-secret-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(&dir).unwrap();
        let hex_secret = "11".repeat(32);

        let ok_path = dir.join("origin.secret");
        write_private_derived_file_atomic(&ok_path, format!("{hex_secret}\n").as_bytes()).unwrap();
        assert!(read_root_secret_file(&ok_path).is_ok());

        let world_path = dir.join("world.secret");
        fs::write(&world_path, format!("{hex_secret}\n")).unwrap();
        fs::set_permissions(&world_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_root_secret_file(&world_path).is_err());

        let link_path = dir.join("link.secret");
        symlink(&ok_path, &link_path).unwrap();
        assert!(read_root_secret_file(&link_path).is_err());

        let out_bundle = dir.join("bundle.bin");
        write_file_atomic(&out_bundle, b"bundle-v1").unwrap();
        assert_eq!(fs::read(&out_bundle).unwrap(), b"bundle-v1");
        write_file_atomic(&out_bundle, b"bundle-v2").unwrap();
        assert_eq!(fs::read(&out_bundle).unwrap(), b"bundle-v2");

        let _ = fs::remove_dir_all(&dir);
    }
}
