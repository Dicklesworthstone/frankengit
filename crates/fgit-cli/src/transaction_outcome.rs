//! Read-only lost-response recovery. It never rebuilds or resubmits a mutation.
use super::publication_support::{describe, quote, write_terminal_receipt};
use fgit_admission::MAX_RECEIVE_SESSION_COMMANDS;
use fgit_admission::evidence::{
    AdmissionAuthentication, PolicyDecisionRecord, PrincipalSnapshotRecord,
};
use fgit_authority::key_recovery::RequestRecovery;
use fgit_authority::{IdempotencyKey, MAX_IDEMPOTENCY_KEY_BYTES, OutcomeLookup};
use fgit_forge::event::protection::{MAX_REF_POLICY_FRAME_BYTES, decode_ref_policy};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_types::{DecisionOutcome, Digest, GitHashAlgorithm, PrincipalId, RepositoryId, TenantId};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const USAGE: &str = "usage: fg outcome <storage-root> <tenant-id> <repository-id> --trusted-local\n  --principal <original-principal-id>\n  (--idempotency-key <exact-text> | --idempotency-key-hex <hex> | --key-stdin)\n  [--receive-command-index <INDEX>] [--verify-policy-frame <canonical-policy-frame>]\n  [--object-format sha1|sha256]\n\nNo bundle, workspace, command body or transaction ID is needed. The exact key\nis interpreted in the original tenant/repository/principal scope, not as a\ncredential. Stdin is bounded and byte-exact: no newline is removed.\nExit 0: committed; 3: canonical refusal (or --verify-policy-frame mismatch); 4: nonterminal observation; 2: error.\nAn absent key, unobserved seal, or undecided request is NOT proof of rollback.\nFor non-atomic receive, pass the ORIGINAL session key and its zero-based wire\ncommand index in canonical decimal, within the native receive command limit.\nThe selector uses the admission lowerer's existing key rule;\nkey_digest in the receipt identifies the selected child key. One observation\ndoes not establish session length or completion. Without an index, the key is\nused directly, as required for atomic pushes and other sealed transactions.\n--verify-policy-frame replays a committed transaction's recorded RCR policy\ndecision against the exact canonical snapshot bytes supplied and exits 3 on mismatch.\nRepository creation is separate. This command never retries or cancels work.";

struct Options {
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    principal: PrincipalId,
    format: GitHashAlgorithm,
    key: KeyInput,
    receive_command_index: Option<usize>,
    verify_policy_frame: Option<PathBuf>,
}
enum KeyInput {
    Bytes(Vec<u8>),
    Stdin,
}

pub fn run(args: &[String]) -> Result<u8, String> {
    if args == ["--help"] {
        emit(&mut std::io::stdout().lock(), USAGE)?;
        return Ok(0);
    }
    let options = parse(args)?;
    let expected_policy = match &options.verify_policy_frame {
        Some(path) => {
            let bytes = read_policy_frame_file(path)?;
            Some(
                decode_ref_policy(&bytes)
                    .map_err(|error| format!("invalid --verify-policy-frame: {error}"))?,
            )
        }
        None => None,
    };
    let bytes = match &options.key {
        KeyInput::Bytes(bytes) => bytes.clone(),
        KeyInput::Stdin => read_key(&mut std::io::stdin().lock())?,
    };
    let key = selected_key(bytes, options.receive_command_index)?;
    let key_digest = key.digest();
    let session = LoopbackReceiveSession::authenticated(options.principal, key);
    let node = OneNode::open_existing(
        NodeConfig::new(options.storage.clone(), options.tenant, options.repository)
            .with_object_format(options.format),
    )
    .map_err(|e| e.to_string())?;
    // Recovery intentionally does not bring a cell into serving state. It can
    // report historical outcomes even when new mutation admission is disabled.
    let request = fgit_cli::command_request_context(&node);
    let operation = node.runtime().block_on(async {
        let report = node.recover_transaction_in(&request, &session).await?;
        let provenance = node
            .recover_transaction_principal_in(&request, &session, &report)
            .await;
        let policy_provenance = node
            .recover_transaction_policy_decision_in(&request, &session, &report)
            .await;
        Ok::<_, fgit_authority::key_recovery::RecoveryFailure>((
            report,
            provenance,
            policy_provenance,
        ))
    });
    let cleanup = node.shutdown().err().map(|e| e.to_string());
    let (report, provenance, policy_provenance) = match operation {
        Ok(report) => report,
        Err(error) => {
            return Err(match cleanup {
                None => error.to_string(),
                Some(cleanup) => format!("{error}; node shutdown also failed: {cleanup}"),
            });
        }
    };
    let (mut receipt, mut status) = render(&options, key_digest, &report, cleanup.as_deref());
    append_principal_provenance(
        &mut receipt,
        provenance
            .as_ref()
            .map(|value| value.as_ref())
            .map_err(|_| ()),
    );
    let verify_snapshot = expected_policy.as_ref().map(|snapshot| {
        move |record: &PolicyDecisionRecord| record.verify_replay_against_snapshot(snapshot)
    });
    let replay_mismatch = append_policy_provenance(
        &mut receipt,
        policy_provenance
            .as_ref()
            .map(|value| value.as_ref().map(|(root, record)| (*root, record)))
            .map_err(|_| ()),
        verify_snapshot.as_ref().map(|verifier| {
            verifier as &dyn Fn(&PolicyDecisionRecord) -> Result<(), fgit_types::RefusalCode>
        }),
    );
    if replay_mismatch && status == 0 {
        status = 3;
    }
    let known = match &report {
        RequestRecovery::Recovered(request) => {
            report.terminal().map(|outcome| (request.tx_id(), outcome))
        }
        _ => None,
    };
    let written = match known {
        Some((tx, terminal)) => {
            write_terminal_receipt(&mut std::io::stdout().lock(), &receipt, tx, &terminal)
        }
        None => emit(&mut std::io::stdout().lock(), &receipt),
    };
    if let Err(error) = written {
        return Err(match cleanup {
            Some(cleanup) => format!("{error}; node shutdown also failed: {cleanup}"),
            None => error,
        });
    }
    if let Some(error) = cleanup {
        let knowledge = known.map_or_else(
            || "no terminal outcome was established".into(),
            |(tx, terminal)| describe(tx, &terminal),
        );
        return Err(format!("{knowledge}; node shutdown failed: {error}"));
    }
    Ok(status)
}

fn selected_key(bytes: Vec<u8>, index: Option<usize>) -> Result<IdempotencyKey, String> {
    let original = IdempotencyKey::new(bytes).map_err(|_| "invalid bounded idempotency key")?;
    match index {
        None => Ok(original),
        Some(index) => OneNode::receive_command_recovery_key(&original, index)
            .map_err(|error| error.to_string()),
    }
}
fn emit(output: &mut impl Write, text: &str) -> Result<(), String> {
    writeln!(output, "{text}")
        .and_then(|()| output.flush())
        .map_err(|error| {
            format!(
                "transaction outcome output incomplete: {error}; absence is not proof of non-commit"
            )
        })
}
fn read_key(input: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    input
        .take((MAX_IDEMPOTENCY_KEY_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("could not read original key: {error}"))?;
    if bytes.len() > MAX_IDEMPOTENCY_KEY_BYTES {
        return Err("original key exceeds 256 bytes".into());
    }
    Ok(bytes)
}
fn parse(args: &[String]) -> Result<Options, String> {
    if args.len() < 3 {
        return Err(USAGE.into());
    }
    if args.len() > 18
        || args.iter().any(|value| value.len() > 8192)
        || args.iter().map(String::len).sum::<usize>() > 32768
    {
        return Err("outcome arguments exceed the bounded profile".into());
    }
    if args[0].is_empty() || args[0].len() > 4096 {
        return Err("invalid storage path".into());
    }
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant ID")?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|_| "invalid repository ID")?;
    let mut principal = None;
    let mut format = GitHashAlgorithm::Sha1;
    let mut key = None;
    let mut receive_command_index = None;
    let mut verify_policy_frame = None;
    let mut trusted = false;
    let mut seen = BTreeSet::new();
    let mut index = 3;
    while index < args.len() {
        let flag = args[index].as_str();
        index += 1;
        if !matches!(
            flag,
            "--trusted-local"
                | "--principal"
                | "--object-format"
                | "--idempotency-key"
                | "--idempotency-key-hex"
                | "--key-stdin"
                | "--receive-command-index"
                | "--verify-policy-frame"
        ) {
            return Err(format!("unknown outcome option {flag:?}"));
        }
        let group = if matches!(
            flag,
            "--idempotency-key" | "--idempotency-key-hex" | "--key-stdin"
        ) {
            "original key"
        } else {
            flag
        };
        if !seen.insert(group) {
            return Err(format!("duplicate {group}"));
        }
        if flag == "--trusted-local" {
            trusted = true;
            continue;
        }
        if flag == "--key-stdin" {
            key = Some(KeyInput::Stdin);
            continue;
        }
        let value = args
            .get(index)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        index += 1;
        match flag {
            "--principal" => {
                principal = Some(PrincipalId::from_hex(value).map_err(|_| "invalid principal ID")?);
            }
            "--object-format" => {
                format = match value.as_str() {
                    "sha1" => GitHashAlgorithm::Sha1,
                    "sha256" => GitHashAlgorithm::Sha256,
                    _ => return Err("object format must be sha1 or sha256".into()),
                }
            }
            "--idempotency-key" => {
                if value.len() > MAX_IDEMPOTENCY_KEY_BYTES {
                    return Err("original key exceeds 256 bytes".into());
                }
                key = Some(KeyInput::Bytes(value.as_bytes().to_vec()));
            }
            "--idempotency-key-hex" => key = Some(KeyInput::Bytes(unhex_key(value)?)),
            "--receive-command-index" => {
                if value.is_empty()
                    || value.len() > (MAX_RECEIVE_SESSION_COMMANDS - 1).ilog10() as usize + 1
                    || !value.bytes().all(|b| b.is_ascii_digit())
                    || (value.len() > 1 && value.starts_with('0'))
                {
                    return Err(format!(
                        "receive command index must be canonical decimal 0..{}",
                        MAX_RECEIVE_SESSION_COMMANDS - 1
                    ));
                }
                let selected: usize = value.parse().map_err(|_| "invalid receive command index")?;
                if selected >= MAX_RECEIVE_SESSION_COMMANDS {
                    return Err(format!(
                        "receive command index must be 0..{}",
                        MAX_RECEIVE_SESSION_COMMANDS - 1
                    ));
                }
                receive_command_index = Some(selected);
            }
            "--verify-policy-frame" => {
                if value.is_empty() || value.len() > 4096 {
                    return Err("invalid --verify-policy-frame path".into());
                }
                verify_policy_frame = Some(PathBuf::from(value));
            }
            _ => return Err("inapplicable outcome option".into()),
        }
    }
    if !trusted {
        return Err("--trusted-local is required; a key is not a credential".into());
    }
    Ok(Options {
        storage: args[0].clone().into(),
        tenant,
        repository,
        format,
        principal: principal.ok_or("the original --principal is required")?,
        key: key.ok_or("exactly one original key input is required")?,
        receive_command_index,
        verify_policy_frame,
    })
}

fn open_policy_frame_readonly(path: &Path) -> Result<File, String> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags};
        rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map(File::from)
        .map_err(|error| format!("cannot open --verify-policy-frame: {error}"))
    }
    #[cfg(not(unix))]
    {
        File::open(path).map_err(|error| format!("cannot open --verify-policy-frame: {error}"))
    }
}

fn read_policy_frame_file(path: &Path) -> Result<Vec<u8>, String> {
    let before = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot inspect --verify-policy-frame: {error}"))?;
    if !before.is_file() || before.len() > MAX_REF_POLICY_FRAME_BYTES as u64 {
        return Err(format!(
            "--verify-policy-frame must be a regular file of at most {MAX_REF_POLICY_FRAME_BYTES} bytes"
        ));
    }
    let file = open_policy_frame_readonly(path)?;
    let opened = file
        .metadata()
        .map_err(|error| format!("cannot inspect --verify-policy-frame: {error}"))?;
    if !opened.is_file() || opened.len() > MAX_REF_POLICY_FRAME_BYTES as u64 {
        return Err("--verify-policy-frame changed to a non-regular or oversized file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != opened.dev() || before.ino() != opened.ino() {
            return Err("--verify-policy-frame changed while opening".into());
        }
    }
    let mut bytes = Vec::new();
    let reserve_len = usize::try_from(opened.len())
        .unwrap_or(MAX_REF_POLICY_FRAME_BYTES)
        .min(MAX_REF_POLICY_FRAME_BYTES)
        + 1;
    bytes
        .try_reserve(reserve_len)
        .map_err(|_| "--verify-policy-frame allocation refused".to_owned())?;
    file.take(MAX_REF_POLICY_FRAME_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read --verify-policy-frame: {error}"))?;
    if bytes.len() > MAX_REF_POLICY_FRAME_BYTES {
        return Err("--verify-policy-frame exceeds maximum size".into());
    }
    Ok(bytes)
}
fn unhex_key(text: &str) -> Result<Vec<u8>, String> {
    if text.len() > 2 * MAX_IDEMPOTENCY_KEY_BYTES
        || !text.len().is_multiple_of(2)
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("original key must be at most 256 bytes of lowercase hex".into());
    }
    let digit = |byte| {
        if byte <= b'9' {
            byte - b'0'
        } else {
            byte - b'a' + 10
        }
    };
    Ok(text
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| digit(pair[0]) * 16 + digit(pair[1]))
        .collect())
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn digest(value: Digest) -> String {
    format!(
        "{{\"algorithm\":{},\"hex\":{}}}",
        value.algorithm().code_point(),
        quote(&hex(value.bytes().as_bytes()))
    )
}

fn append_principal_provenance(
    receipt: &mut String,
    provenance: Result<Option<&PrincipalSnapshotRecord>, ()>,
) {
    let (provenance, error) = match provenance {
        Err(()) => (
            "{\"state\":\"unavailable\"}".to_owned(),
            "\"original_principal_evidence_unavailable\"",
        ),
        Ok(None) => ("{\"state\":\"not_terminal\"}".to_owned(), "null"),
        Ok(Some(snapshot)) => {
            let method = match snapshot.authentication() {
                None => "null",
                Some(AdmissionAuthentication::OperatorAssertion) => "\"operator_assertion\"",
                Some(AdmissionAuthentication::HttpToken) => "\"http_token\"",
                Some(AdmissionAuthentication::SshDeployKey) => "\"ssh_deploy_key\"",
                Some(AdmissionAuthentication::AgentCredential(_)) => "\"agent_credential\"",
                Some(AdmissionAuthentication::HttpMultiFactor) => "\"http_multi_factor\"",
            };
            let witness = snapshot.agent_provenance().map_or_else(
                || "null".to_owned(),
                |agent| {
                    format!(
                        concat!(
                            "{{\"agent\":{},\"sponsor\":{},\"sponsor_kind\":{},",
                            "\"credential_id\":{},\"grant_root\":{},\"run_commitment\":{},",
                            "\"authenticated_at\":{},\"expires_at\":{}}}"
                        ),
                        quote(&agent.agent().to_string()),
                        quote(&agent.sponsor().to_string()),
                        quote(agent.sponsor_kind().name()),
                        quote(&agent.credential_id().to_string()),
                        digest(agent.grant_root()),
                        quote(&hex(agent.run_commitment())),
                        agent.authenticated_at(),
                        agent.expires_at()
                    )
                },
            );
            (
                format!(
                    "{{\"state\":{},\"principal_id\":{},\"authentication\":{},\"agent_provenance\":{}}}",
                    quote(if snapshot.authentication().is_some() {
                        "recorded"
                    } else {
                        "legacy_unknown"
                    }),
                    quote(&snapshot.principal_id().to_string()),
                    method,
                    witness
                ),
                "null",
            )
        }
    };
    // The existing renderer owns this complete top-level JSON object. Keep
    // its decision and exit status even if optional evidence could not load.
    if receipt.ends_with('}') {
        receipt.pop();
        let _ = write!(
            receipt,
            ",\"principal_provenance\":{provenance},\"provenance_error\":{error}}}"
        );
    }
}

type PolicyEvidenceVerifier<'a> =
    &'a dyn Fn(&PolicyDecisionRecord) -> Result<(), fgit_types::RefusalCode>;

fn append_policy_provenance(
    receipt: &mut String,
    policy: Result<Option<(Digest, &PolicyDecisionRecord)>, ()>,
    verifier: Option<PolicyEvidenceVerifier<'_>>,
) -> bool {
    let (view, policy_error, replay_error, mismatch) = match policy {
        Err(()) => (
            "{\"state\":\"unavailable\"}".to_owned(),
            "\"original_policy_evidence_unavailable\"",
            if verifier.is_some() {
                "\"policy_evidence_unavailable\""
            } else {
                "null"
            },
            verifier.is_some(),
        ),
        Ok(None) => (
            "{\"state\":\"not_committed\"}".to_owned(),
            "null",
            if verifier.is_some() {
                "\"policy_evidence_missing\""
            } else {
                "null"
            },
            verifier.is_some(),
        ),
        Ok(Some((root, record))) => {
            let (replay_verified, replay_error, mismatch) = match verifier {
                None => ("null", "null", false),
                Some(check) => match check(record) {
                    Ok(()) => ("true", "null", false),
                    Err(fgit_types::RefusalCode::EvidenceMissing) => {
                        ("false", "\"no_activated_policy_snapshot\"", true)
                    }
                    Err(_) => ("false", "\"policy_snapshot_mismatch\"", true),
                },
            };
            let snapshot_id = record
                .activated_snapshot_id()
                .map_or_else(|| "null".to_owned(), |id| quote(&id.to_string()));
            let reference_snapshot_ids = record
                .evaluated()
                .map(|refs| {
                    refs.evaluations()
                        .iter()
                        .map(|eval| quote(&eval.snapshot_id().to_string()))
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default();
            let evaluated_at = record.evaluated_at().map_or_else(
                || "null".to_owned(),
                |instant| instant.seconds().to_string(),
            );
            let decision = record.activated_evaluation().map_or("null", |eval| {
                match eval.decision().token() {
                    "allow" => "\"allow\"",
                    _ => "\"deny\"",
                }
            });
            (
                format!(
                    concat!(
                        "{{\"state\":\"recorded\",\"policy_decision_root\":{},",
                        "\"profile\":{},\"snapshot_id\":{},",
                        "\"reference_snapshot_ids\":[{}],",
                        "\"evaluated_at_unix_seconds\":{},\"decision\":{},",
                        "\"replay_verified\":{}}}"
                    ),
                    digest(root),
                    quote(record.profile_name()),
                    snapshot_id,
                    reference_snapshot_ids,
                    evaluated_at,
                    decision,
                    replay_verified
                ),
                "null",
                replay_error,
                mismatch,
            )
        }
    };
    if receipt.ends_with('}') {
        receipt.pop();
        let _ = write!(
            receipt,
            ",\"policy_provenance\":{view},\"policy_provenance_error\":{policy_error},\"policy_replay_error\":{replay_error}}}"
        );
    }
    mismatch
}
fn render(
    options: &Options,
    key_digest: Digest,
    report: &RequestRecovery,
    cleanup: Option<&str>,
) -> (String, u8) {
    let (state, exit, request, outcome) = match report {
        RequestRecovery::KeyNotObserved => ("key_not_observed", 4, None, None),
        RequestRecovery::SealNotObserved => ("seal_not_observed", 4, None, None),
        RequestRecovery::Recovered(request) => match request.outcome() {
            OutcomeLookup::Undecided => ("undecided", 4, Some(request.as_ref()), None),
            OutcomeLookup::Decided(terminal) => match terminal.outcome {
                DecisionOutcome::Committed { .. } => {
                    ("committed", 0, Some(request.as_ref()), Some(terminal))
                }
                DecisionOutcome::Refused { .. } => {
                    ("refused", 3, Some(request.as_ref()), Some(terminal))
                }
            },
        },
    };
    let transaction = request.map_or_else(|| "null".into(), |request| {
        let seal = request.seal();
        format!(concat!("{{\"tx_id\":{},\"seal_id\":{},\"canonical_request_digest\":{},\"request_schema\":{}}}"),
            quote(&request.tx_id().to_string()), quote(&request.seal_id().to_string()),
            digest(seal.canonical_request_digest), quote(&seal.request_schema.to_string()))
    });
    let decision = outcome.map_or_else(|| "null".into(), |terminal| match terminal.outcome {
        DecisionOutcome::Committed { repository_commit_id } => format!(
            "{{\"kind\":\"committed\",\"decision_sequence\":{},\"repository_commit_id\":{}}}",
            terminal.decision_sequence.get(), quote(&repository_commit_id.to_string())),
        DecisionOutcome::Refused { code, refusal_record_id } => format!(
            "{{\"kind\":\"refused\",\"decision_sequence\":{},\"code\":{},\"code_point\":{},\"refusal_record_id\":{}}}",
            terminal.decision_sequence.get(), quote(&format!("{code:?}")), code.code_point(), quote(&refusal_record_id.to_string())),
    });
    (
        format!(
            concat!(
                "{{\"type\":\"transaction_outcome\",\"schema_version\":1,",
                "\"tenant_id\":{},\"repository_id\":{},\"principal_id\":{},\"object_format\":{},",
                "\"key_digest\":{},\"selector\":{},\"command_index\":{},\"state\":{},\"terminal\":{},\"transaction\":{},\"decision\":{},",
                "\"read_only\":true,\"request_reexecuted\":false,\"absence_proves_non_commit\":false,",
                "\"session_completeness_established\":false,\"node_closed\":{},\"cleanup_error\":{}}}"
            ),
            quote(&options.tenant.to_string()),
            quote(&options.repository.to_string()),
            quote(&options.principal.to_string()),
            quote(options.format.as_str()),
            digest(key_digest),
            quote(if options.receive_command_index.is_some() {
                "receive_command"
            } else {
                "transaction"
            }),
            options
                .receive_command_index
                .map_or_else(|| "null".to_owned(), |index| index.to_string()),
            quote(state),
            outcome.is_some(),
            transaction,
            decision,
            cleanup.is_none(),
            cleanup.map_or_else(|| "null".into(), quote)
        ),
        exit,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args() -> Vec<String> {
        [
            "node",
            &"11".repeat(16),
            &"22".repeat(16),
            "--trusted-local",
            "--principal",
            &"33".repeat(16),
            "--idempotency-key",
            "original-key",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    }
    #[test]
    fn optional_provenance_failure_keeps_the_established_terminal_fields() {
        let original =
            "{\"state\":\"committed\",\"terminal\":true,\"decision\":{\"kind\":\"committed\"}}";
        let mut receipt = original.to_owned();
        append_principal_provenance(&mut receipt, Err(()));
        assert!(receipt.starts_with(&original[..original.len() - 1]));
        assert!(receipt.contains("\"principal_provenance\":{\"state\":\"unavailable\"}"));
        assert!(
            receipt.contains("\"provenance_error\":\"original_principal_evidence_unavailable\"")
        );
        assert!(!receipt.contains("legacy_unknown"));
        let mut pending = "{\"state\":\"undecided\",\"terminal\":false}".to_owned();
        append_principal_provenance(&mut pending, Ok(None));
        assert!(pending.contains("\"state\":\"not_terminal\""));
        assert!(pending.contains("\"provenance_error\":null"));
    }
    #[test]
    fn recovery_inputs_are_explicit_scoped_and_never_accept_mutation_arguments() {
        let valid = args();
        let parsed = parse(&valid).unwrap();
        assert!(matches!(parsed.key, KeyInput::Bytes(ref key) if key == b"original-key"));
        for option in [
            "--bundle",
            "--force",
            "--candidate",
            "--expected-version",
            "--tx-id",
        ] {
            let mut bad = valid.clone();
            bad.extend([option.into(), "irrelevant".into()]);
            assert!(parse(&bad).is_err());
        }
        let mut bad = valid.clone();
        bad.remove(3);
        assert!(parse(&bad).is_err());
        for extra in [
            vec!["--key-stdin"],
            vec!["--idempotency-key", "same"],
            vec!["--idempotency-key-hex", "00"],
            vec!["--principal", "bad"],
        ] {
            let mut bad = valid.clone();
            bad.extend(extra.into_iter().map(str::to_string));
            assert!(parse(&bad).is_err());
        }
        let mut bad = valid;
        *bad.last_mut().unwrap() = "x".repeat(257);
        assert!(parse(&bad).is_err());
    }
    #[test]
    fn stdin_and_hex_preserve_exact_bytes_including_empty_keys_and_newlines() {
        for bytes in [Vec::new(), b"key\0\n\xff".to_vec(), vec![b'x'; 256]] {
            assert_eq!(unhex_key(&hex(&bytes)).unwrap(), bytes);
            assert_eq!(
                read_key(&mut std::io::Cursor::new(bytes.clone())).unwrap(),
                bytes
            );
        }
        assert!(read_key(&mut std::io::Cursor::new(vec![0; 257])).is_err());
        for text in ["0", "GG", "FF", "é"] {
            assert!(unhex_key(text).is_err());
        }
        let mut input = args();
        input.truncate(6);
        input.push("--key-stdin".into());
        assert!(matches!(parse(&input).unwrap().key, KeyInput::Stdin));
    }
    #[test]
    fn receive_selector_is_bounded_and_uses_the_original_binary_key_exactly() {
        for index in [
            0,
            1,
            63,
            64,
            99,
            100,
            1023,
            MAX_RECEIVE_SESSION_COMMANDS - 1,
        ] {
            let mut input = args();
            input.extend(["--receive-command-index".into(), index.to_string()]);
            assert_eq!(parse(&input).unwrap().receive_command_index, Some(index));
            let original = b"key\0\n\xff".to_vec();
            let key = IdempotencyKey::new(original.clone()).unwrap();
            assert_eq!(
                selected_key(original, Some(index)).unwrap(),
                OneNode::receive_command_recovery_key(&key, index).unwrap()
            );
        }
        let past_limit = MAX_RECEIVE_SESSION_COMMANDS.to_string();
        let overflow = usize::MAX.to_string();
        for value in [
            "",
            past_limit.as_str(),
            overflow.as_str(),
            "-1",
            "+1",
            "00",
            "01",
            "0100",
            "999999999999999999999",
        ] {
            let mut input = args();
            input.extend(["--receive-command-index".into(), value.into()]);
            assert!(parse(&input).is_err(), "{value}");
        }
        let mut input = args();
        input.extend([
            "--receive-command-index".into(),
            "0".into(),
            "--receive-command-index".into(),
            "1".into(),
        ]);
        assert!(parse(&input).is_err());
        assert_eq!(
            selected_key(b"atomic-key".to_vec(), None).unwrap(),
            IdempotencyKey::new(b"atomic-key".to_vec()).unwrap()
        );
    }
    #[test]
    fn nonterminal_reports_do_not_expose_raw_keys_or_assert_noncommit() {
        let options = parse(&args()).unwrap();
        let key = IdempotencyKey::new(b"original-key".to_vec()).unwrap();
        for report in [
            RequestRecovery::KeyNotObserved,
            RequestRecovery::SealNotObserved,
        ] {
            let (text, code) = render(&options, key.digest(), &report, None);
            assert_eq!(code, 4);
            assert!(text.contains("\"terminal\":false"));
            assert!(text.contains("\"absence_proves_non_commit\":false"));
            assert!(text.contains("\"transaction\":null,\"decision\":null"));
            assert!(!text.contains("original-key"));
            let (failed, _) = render(&options, key.digest(), &report, Some("shutdown\nfailed"));
            assert!(failed.contains("\"node_closed\":false"));
            assert!(!failed.contains('\n'));
        }
    }
    #[test]
    fn receive_receipts_identify_only_the_selected_observation_not_a_complete_session() {
        let mut input = args();
        input.extend(["--receive-command-index".into(), "1".into()]);
        let options = parse(&input).unwrap();
        let selected =
            selected_key(b"original-key".to_vec(), options.receive_command_index).unwrap();
        let (text, status) = render(
            &options,
            selected.digest(),
            &RequestRecovery::KeyNotObserved,
            None,
        );
        assert_eq!(status, 4);
        assert!(text.contains("\"selector\":\"receive_command\",\"command_index\":1"));
        assert!(text.contains("\"session_completeness_established\":false"));
        assert!(!text.contains("original-key"));
    }
    #[test]
    fn output_write_and_flush_failures_remain_errors() {
        struct Broken(bool);
        impl Write for Broken {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.0 {
                    Err(std::io::Error::other("write"))
                } else {
                    Ok(bytes.len())
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::other("flush"))
            }
        }
        for fail_write in [true, false] {
            let error = emit(&mut Broken(fail_write), "{}").unwrap_err();
            assert!(error.contains("not proof of non-commit"));
        }
    }

    #[test]
    fn verify_policy_frame_option_parses_and_policy_provenance_reports_mismatch() {
        let mut input = args();
        input.extend([
            "--verify-policy-frame".into(),
            "/tmp/sample-policy.frame".into(),
        ]);
        let parsed = parse(&input).unwrap();
        assert_eq!(
            parsed.verify_policy_frame,
            Some(PathBuf::from("/tmp/sample-policy.frame"))
        );

        let mut dup = input;
        dup.extend(["--verify-policy-frame".into(), "/tmp/second.frame".into()]);
        assert!(parse(&dup).is_err());

        let mut receipt = "{\"state\":\"committed\"}".to_owned();
        let reject = |_: &PolicyDecisionRecord| Err(fgit_types::RefusalCode::EvidenceInvalid);
        let mismatch = append_policy_provenance(&mut receipt, Ok(None), Some(&reject));
        assert!(mismatch);
        assert!(receipt.contains("\"policy_replay_error\":\"policy_evidence_missing\""));

        struct LegacyPolicyFixture;
        impl fgit_codec::CanonicalBody for LegacyPolicyFixture {
            const DOMAIN: fgit_types::DomainTag =
                fgit_types::DomainTag::from_static("frankengit/admission-policy-decision/v1");
            const SCHEMA_FAMILY: fgit_types::SchemaFamily =
                fgit_types::SchemaFamily::from_static("admission-policy-decision");
            const SCHEMA_MAJOR: u16 = 1;
            const SCHEMA_MINOR: u16 = 0;
            fn write_payload(
                &self,
                out: &mut fgit_codec::Encoder,
            ) -> Result<(), fgit_codec::CodecRefusal> {
                let alg = fgit_authority::outcome_index_root(&[]).unwrap().algorithm();
                let tx_id = fgit_types::TxId::from_digest(
                    alg,
                    fgit_types::CodecVersion::new(1, 0),
                    fgit_types::DigestBytes::try_new(&[0x11; 32]).unwrap(),
                );
                let snapshot_id = fgit_types::PrincipalSnapshotId::from_digest(
                    alg,
                    fgit_types::CodecVersion::new(1, 0),
                    fgit_types::DigestBytes::try_new(&[0x33; 32]).unwrap(),
                );
                out.write_internal_object_id(tx_id.as_internal_object_id())?;
                out.write_digest(&Digest::new(
                    alg,
                    fgit_types::DigestBytes::try_new(&[0x22; 32]).unwrap(),
                ))?;
                out.write_internal_object_id(snapshot_id.as_internal_object_id())?;
                out.write_scalar(1_u64);
                Ok(())
            }
            fn read_payload(
                _: &mut fgit_codec::Decoder<'_>,
            ) -> Result<Self, fgit_codec::CodecRefusal> {
                Ok(Self)
            }
        }
        let frame = fgit_codec::encode_body(&LegacyPolicyFixture).unwrap();
        let record =
            PolicyDecisionRecord::decode(&frame, fgit_codec::DecodeLimits::DEFAULT).unwrap();
        let root = Digest::new(
            fgit_authority::outcome_index_root(&[]).unwrap().algorithm(),
            fgit_types::DigestBytes::try_new(&[0x55; 32]).unwrap(),
        );

        let mut missing_snapshot = "{\"state\":\"committed\"}".to_owned();
        let missing_check =
            |_: &PolicyDecisionRecord| Err(fgit_types::RefusalCode::EvidenceMissing);
        assert!(append_policy_provenance(
            &mut missing_snapshot,
            Ok(Some((root, &record))),
            Some(&missing_check),
        ));
        assert!(missing_snapshot.contains("\"replay_verified\":false"));
        assert!(
            missing_snapshot.contains("\"policy_replay_error\":\"no_activated_policy_snapshot\"")
        );

        let mut mismatch_snapshot = "{\"state\":\"committed\"}".to_owned();
        assert!(append_policy_provenance(
            &mut mismatch_snapshot,
            Ok(Some((root, &record))),
            Some(&reject),
        ));
        assert!(mismatch_snapshot.contains("\"replay_verified\":false"));
        assert!(mismatch_snapshot.contains("\"policy_replay_error\":\"policy_snapshot_mismatch\""));
    }
}
