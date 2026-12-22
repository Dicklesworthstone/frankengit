//! Trusted-local configuration of canonical hidden-ref visibility policies
//! (`fg hidden-refs show|set`, `frankengit-hidden-refs-no-command-3g7ns`).
//!
//! Hidden-ref policies follow Git `transfer.hideRefs` semantics via
//! `fgit_wire::visibility::RefVisibility::push_rule`: ordered hide/unhide rules
//! where each rule matches one ref name byte-exact or at a `/` prefix boundary,
//! `!` unhides a matching prefix, and the last matching rule wins.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;

use fgit_admission::merge::native::protection::{HiddenRefPolicyCommand, HiddenRefPolicyState};
use fgit_authority::{IdempotencyKey, TerminalOutcome};
use fgit_codec::HiddenRefPolicyBody;
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, PolicyEpoch, PrincipalId, RepositoryId, TenantId, TxId,
};
use fgit_wire::WireLimits;
use fgit_wire::visibility::RefVisibility;

use crate::publication_support::{describe, quote, write_terminal_receipt};

const USAGE: &str = "\
usage: fg hidden-refs show <storage-root> <tenant-id> <repository-id> --trusted-local [--object-format sha1|sha256]
usage: fg hidden-refs set <storage-root> <tenant-id> <repository-id> --trusted-local
  --principal <id> --idempotency-key <key> --expected-epoch <current-epoch>
  [--rule <pattern> ...] [--rule-hex <lowercase-hex> ...] [--clear]
  [--object-format sha1|sha256]

Inspect or update the repository's canonical hidden-ref visibility policy.

Rule syntax (validated by RefVisibility::push_rule):
- Each rule is either a ref pattern to HIDE (e.g. `refs/private`, `refs/ci`)
  or a `!`-prefixed pattern to UNHIDE (e.g. `!refs/private/public`).
- The pattern after any leading `!` must be a valid Git ref name.
- Matching is byte-exact or slash-bounded: `refs/private` matches `refs/private`
  and `refs/private/tip`, never `refs/privatex`.
- Rules are evaluated in the exact order given; the last matching rule wins.
- Use `--rule-hex` for non-UTF-8 Git ref name patterns.
- Use `--clear` (without `--rule`/`--rule-hex`) to remove all rules and make
  every ref visible again.

Semantics and authorization:
- Transitions run through the normal sealed `RepositoryAuthorityHead` path,
  record the acting principal, advance `policy_epoch` by 1, and preserve any
  installed branch protection in both installation orders.
- When branch protection is installed, `--principal` must be one of its current
  administrators.
- Same `--idempotency-key` with identical inputs repeats the original decision;
  reusing a key with different rules or `--expected-epoch` is refused.
- Running servers (`serve-http`, `serve-ssh`, `serve`) apply the updated policy
  automatically to the next session without restart.
- Exit 0: read/committed; 3: canonical refusal; 2: usage or infrastructure error.";

struct Options {
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
    operation: Operation,
}

enum Operation {
    Show,
    Set {
        principal: PrincipalId,
        key: IdempotencyKey,
        command: HiddenRefPolicyCommand,
    },
}

fn parse_u64(s: &str) -> Result<u64, String> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("expected a canonical unsigned integer".into());
    }
    s.parse().map_err(|_| "integer overflow".into())
}

fn parse_hex_bytes(hex: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    if hex.is_empty()
        || !hex.len().is_multiple_of(2)
        || hex.len() / 2 > max_bytes
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("rule-hex must be nonempty bounded lowercase hexadecimal bytes".into());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| "invalid hex byte".into()))
        .collect()
}

fn bytes_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse(args: &[String]) -> Result<Options, String> {
    if args.len() < 5
        || args.len() > 4096
        || args.iter().any(|s| s.len() > 8192 || s.contains('\0'))
        || args.iter().map(String::len).sum::<usize>() > 256 * 1024
    {
        return Err(USAGE.into());
    }
    let set = match args[0].as_str() {
        "set" => true,
        "show" => false,
        _ => return Err(USAGE.into()),
    };
    if args[1].is_empty() {
        return Err("storage root is required".into());
    }
    let tenant = TenantId::from_hex(&args[2]).map_err(|_| "invalid tenant ID")?;
    let repository = RepositoryId::from_hex(&args[3]).map_err(|_| "invalid repository ID")?;

    let mut singleton = BTreeMap::<&str, &str>::new();
    let mut trusted = false;
    let mut clear = false;
    let mut rules: Vec<Vec<u8>> = Vec::new();
    let limits = WireLimits::default();

    let mut i = 4;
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
        if flag == "--clear" {
            if !set || clear {
                return Err("--clear is permitted once for `fg hidden-refs set`".into());
            }
            clear = true;
            continue;
        }
        if flag != "--object-format"
            && (!set
                || !matches!(
                    flag,
                    "--principal"
                        | "--idempotency-key"
                        | "--expected-epoch"
                        | "--rule"
                        | "--rule-hex"
                ))
        {
            return Err(format!(
                "unknown or inapplicable hidden-refs option {flag:?}"
            ));
        }
        let value = args
            .get(i)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        i += 1;
        match flag {
            "--rule" => rules.push(value.as_bytes().to_vec()),
            "--rule-hex" => {
                rules.push(parse_hex_bytes(value, limits.max_ref_name_bytes + 1)?);
            }
            _ => {
                if singleton.insert(flag, value.as_str()).is_some() {
                    return Err(format!("duplicate {flag}"));
                }
            }
        }
    }

    if !trusted {
        return Err("--trusted-local is mandatory".into());
    }
    let format = match singleton.get("--object-format").copied().unwrap_or("sha1") {
        "sha1" => GitHashAlgorithm::Sha1,
        "sha256" => GitHashAlgorithm::Sha256,
        _ => return Err("object format must be sha1 or sha256".into()),
    };

    let operation = if set {
        let principal = PrincipalId::from_hex(
            singleton
                .get("--principal")
                .copied()
                .ok_or("--principal is required")?,
        )
        .map_err(|_| "invalid --principal")?;
        if principal.as_bytes() == &[0; 16] {
            return Err("--principal must be non-zero".into());
        }
        let key_str = singleton
            .get("--idempotency-key")
            .copied()
            .ok_or("--idempotency-key is required")?;
        let key = IdempotencyKey::new(key_str.as_bytes().to_vec())
            .map_err(|_| "invalid --idempotency-key")?;
        let expected_epoch = PolicyEpoch::try_new(parse_u64(
            singleton
                .get("--expected-epoch")
                .copied()
                .ok_or("--expected-epoch is required")?,
        )?)
        .map_err(|_| "invalid --expected-epoch (must be >= 1)")?;

        if clear && !rules.is_empty() {
            return Err("--clear cannot be combined with --rule or --rule-hex".into());
        }
        if !clear && rules.is_empty() {
            return Err("provide at least one --rule / --rule-hex or pass --clear".into());
        }

        let policy = if clear {
            None
        } else {
            let mut visibility = RefVisibility::new();
            for rule in &rules {
                visibility.push_rule(rule, &limits).map_err(|err| {
                    format!(
                        "invalid hidden-ref rule {:?}: {err}",
                        String::from_utf8_lossy(rule)
                    )
                })?;
            }
            Some(HiddenRefPolicyBody { rules })
        };
        let command = HiddenRefPolicyCommand {
            expected_epoch,
            policy,
        };
        command
            .validate()
            .map_err(|_| "invalid hidden-ref policy rules")?;
        Operation::Set {
            principal,
            key,
            command,
        }
    } else {
        Operation::Show
    };

    Ok(Options {
        storage: PathBuf::from(&args[1]),
        tenant,
        repository,
        format,
        operation,
    })
}

fn rules_json(rules: &[Vec<u8>]) -> String {
    let entries: Vec<String> = rules
        .iter()
        .map(|rule| {
            let text = std::str::from_utf8(rule)
                .map(quote)
                .unwrap_or_else(|_| "null".to_owned());
            format!(
                "{{\"rule\":{text},\"rule_hex\":{}}}",
                quote(&bytes_hex(rule))
            )
        })
        .collect();
    format!("[{}]", entries.join(","))
}

fn state_json(state: &HiddenRefPolicyState, cleanup: Option<&str>) -> String {
    let configured = state.policy_root.is_some();
    let policy_root = state
        .policy_root
        .as_ref()
        .map(|d| quote(&d.to_string()))
        .unwrap_or_else(|| "null".to_owned());
    let updated_by = state
        .updated_by
        .map(|p| quote(&p.to_string()))
        .unwrap_or_else(|| "null".to_owned());
    format!(
        concat!(
            "{{\"type\":\"hidden_ref_policy_state\",\"schema_version\":1,",
            "\"source_head\":{},\"policy_epoch\":{},\"configured\":{},",
            "\"policy_root\":{},\"updated_by\":{},\"rules\":{},",
            "\"node_closed\":{},\"cleanup_error\":{}}}"
        ),
        quote(&state.source_head.to_string()),
        state.policy_epoch.get(),
        configured,
        policy_root,
        updated_by,
        rules_json(&state.rules),
        cleanup.is_none(),
        cleanup.map(quote).unwrap_or_else(|| "null".to_owned()),
    )
}

fn publication_json(
    tx: TxId,
    terminal: &TerminalOutcome,
    principal: PrincipalId,
    command: &HiddenRefPolicyCommand,
    cleanup: Option<&str>,
) -> String {
    let (outcome, committed, record, refusal, code) = match terminal.outcome {
        DecisionOutcome::Committed {
            repository_commit_id,
        } => (
            "committed",
            true,
            quote(&repository_commit_id.to_string()),
            "null".to_owned(),
            "null".to_owned(),
        ),
        DecisionOutcome::Refused {
            code,
            refusal_record_id,
        } => (
            "refused",
            false,
            "null".to_owned(),
            quote(&refusal_record_id.to_string()),
            quote(&format!("{code:?}")),
        ),
    };
    let committed_epoch = if committed {
        command
            .expected_epoch
            .next()
            .ok()
            .map(|e| e.get().to_string())
            .unwrap_or_else(|| "null".to_owned())
    } else {
        "null".to_owned()
    };
    let proposed_rules = command
        .policy
        .as_ref()
        .map(|p| rules_json(&p.rules))
        .unwrap_or_else(|| "[]".to_owned());
    let cleared = command.policy.is_none();
    format!(
        concat!(
            "{{\"type\":\"hidden_ref_policy_publication\",\"schema_version\":1,",
            "\"tx_id\":{},\"decision_sequence\":{},\"outcome\":{},\"committed\":{},",
            "\"repository_commit_id\":{},\"refusal_record_id\":{},\"refusal_code\":{},",
            "\"principal\":{},\"expected_epoch\":{},\"committed_policy_epoch\":{},",
            "\"cleared\":{},\"proposed_rules\":{},\"refs_changed\":false,",
            "\"node_closed\":{},\"cleanup_error\":{}}}"
        ),
        quote(&tx.to_string()),
        terminal.decision_sequence.get(),
        quote(outcome),
        committed,
        record,
        refusal,
        code,
        quote(&principal.to_string()),
        command.expected_epoch.get(),
        committed_epoch,
        cleared,
        proposed_rules,
        cleanup.is_none(),
        cleanup.map(quote).unwrap_or_else(|| "null".to_owned()),
    )
}

pub fn run(args: &[String]) -> Result<u8, String> {
    if args.is_empty()
        || args == ["--help"]
        || args == ["-h"]
        || (args.len() == 2 && matches!(args[0].as_str(), "show" | "set") && args[1] == "--help")
    {
        return writeln!(std::io::stdout().lock(), "{USAGE}")
            .map(|()| 0)
            .map_err(|e| e.to_string());
    }
    let options = parse(args)?;
    let mut node = OneNode::open_existing(
        NodeConfig::new(options.storage, options.tenant, options.repository)
            .with_object_format(options.format),
    )
    .map_err(|e| e.to_string())?;
    let service = node
        .bring_into_service_at_current_head()
        .map(|_| ())
        .map_err(|e| e.to_string());
    let request = fgit_cli::command_request_context(&node);

    enum ActionResult {
        Show(HiddenRefPolicyState),
        Set(PrincipalId, HiddenRefPolicyCommand, TxId, TerminalOutcome),
    }

    let result = match options.operation {
        Operation::Show => service.and_then(|()| {
            node.runtime()
                .block_on(node.read_hidden_ref_policy_state_in(&request))
                .map(ActionResult::Show)
                .map_err(|e| e.to_string())
        }),
        Operation::Set {
            principal,
            key,
            command,
        } => {
            let session = LoopbackReceiveSession::authenticated(principal, key);
            node.runtime()
                .block_on(node.admit_hidden_ref_policy_durable_in(
                    &request,
                    &session,
                    &command,
                    Default::default(),
                ))
                .map(|(tx, terminal)| ActionResult::Set(principal, command, tx, terminal))
                .map_err(|e| {
                    format!(
                        "{e}; no terminal result returned, not proof of non-commit. \
                         Retry the identical command/key, or use fg outcome. \
                         Service intake: {service:?}"
                    )
                })
        }
    };
    let cleanup = node.shutdown().err().map(|e| e.to_string());

    match result {
        Ok(ActionResult::Show(state)) => {
            if let Some(error) = cleanup {
                return Err(format!("hidden-ref policy read shutdown failed: {error}"));
            }
            let line = state_json(&state, None);
            let mut out = std::io::stdout().lock();
            writeln!(out, "{line}")
                .and_then(|()| out.flush())
                .map_err(|e| e.to_string())?;
            Ok(0)
        }
        Ok(ActionResult::Set(principal, command, tx, terminal)) => {
            let committed = matches!(terminal.outcome, DecisionOutcome::Committed { .. });
            let line = publication_json(tx, &terminal, principal, &command, cleanup.as_deref());
            write_terminal_receipt(&mut std::io::stdout().lock(), &line, tx, &terminal)
                .map_err(|e| format!("{e}; cleanup: {cleanup:?}"))?;
            if let Some(error) = cleanup {
                return Err(format!(
                    "{}; shutdown failed: {error}",
                    describe(tx, &terminal)
                ));
            }
            Ok(if committed { 0 } else { 3 })
        }
        Err(error) => Err(format!("{error}; shutdown error: {cleanup:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_args(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parse_show_and_set_rules_and_clear() {
        let t = "11".repeat(16);
        let r = "22".repeat(16);
        let p = "33".repeat(16);

        let show = parse(&vec_args(&[
            "show",
            "/tmp/store",
            &t,
            &r,
            "--trusted-local",
        ]))
        .expect("parse show");
        assert!(matches!(show.operation, Operation::Show));

        let set = parse(&vec_args(&[
            "set",
            "/tmp/store",
            &t,
            &r,
            "--trusted-local",
            "--principal",
            &p,
            "--idempotency-key",
            "k1",
            "--expected-epoch",
            "1",
            "--rule",
            "refs/private",
            "--rule",
            "!refs/private/public",
            "--object-format",
            "sha256",
        ]))
        .expect("parse set");
        assert_eq!(set.format, GitHashAlgorithm::Sha256);
        let Operation::Set { command, .. } = set.operation else {
            panic!("expected set");
        };
        assert_eq!(command.expected_epoch, PolicyEpoch::FIRST);
        assert_eq!(
            command.policy.unwrap().rules,
            vec![b"refs/private".to_vec(), b"!refs/private/public".to_vec()]
        );

        let cleared = parse(&vec_args(&[
            "set",
            "/tmp/store",
            &t,
            &r,
            "--trusted-local",
            "--principal",
            &p,
            "--idempotency-key",
            "k2",
            "--expected-epoch",
            "2",
            "--clear",
        ]))
        .expect("parse clear");
        let Operation::Set { command, .. } = cleared.operation else {
            panic!("expected set");
        };
        assert!(command.policy.is_none());

        // Reject invalid syntax, conflicting --clear + --rule, missing rules, and zero principal.
        assert!(
            parse(&vec_args(&[
                "set",
                "/tmp/store",
                &t,
                &r,
                "--trusted-local",
                "--principal",
                &p,
                "--idempotency-key",
                "k3",
                "--expected-epoch",
                "1",
                "--clear",
                "--rule",
                "refs/private",
            ]))
            .is_err()
        );
        assert!(
            parse(&vec_args(&[
                "set",
                "/tmp/store",
                &t,
                &r,
                "--trusted-local",
                "--principal",
                &p,
                "--idempotency-key",
                "k4",
                "--expected-epoch",
                "1",
                "--rule",
                "refs/bad..name",
            ]))
            .is_err()
        );
        assert!(
            parse(&vec_args(&[
                "set",
                "/tmp/store",
                &t,
                &r,
                "--trusted-local",
                "--principal",
                &"00".repeat(16),
                "--idempotency-key",
                "k5",
                "--expected-epoch",
                "1",
                "--rule",
                "refs/private",
            ]))
            .is_err()
        );
    }
}
