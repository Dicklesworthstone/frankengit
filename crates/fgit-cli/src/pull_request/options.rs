//! Bounded, operation-specific command parsing. No repository or body-file I/O.

use crate::publication_support::parse_oid;
use fgit_authority::IdempotencyKey;
use fgit_forge::aggregate::{AggregateVersion, ExpectedVersion, PullRequestNumber};
use fgit_forge::event::pull_request::{
    MAX_BODY_BYTES, PullRequestAction, PullRequestCommand, PullRequestData,
};
use fgit_forge::event::pull_request_labels::{MAX_LABELS, validate_labels};
use fgit_types::hash::{DigestAlgorithmId, DigestBytes};
use fgit_types::{
    CANONICAL_CODEC_VERSION, GitHashAlgorithm, PrincipalId, RefName, RepositoryAuthorityHeadId,
    RepositoryId, TenantId,
};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug)]
pub(super) struct Options {
    pub storage: PathBuf,
    pub tenant: TenantId,
    pub repository: RepositoryId,
    pub format: GitHashAlgorithm,
    pub operation: Operation,
}
#[derive(Debug)]
pub(super) enum Operation {
    Mutate(Mutation),
    Read(ReadOptions),
}
#[derive(Debug)]
pub(super) struct Mutation {
    pub principal: PrincipalId,
    pub key: Vec<u8>,
    pub command: PullRequestCommand,
    pub body_file: Option<PathBuf>,
}
#[derive(Debug)]
pub(super) struct ReadOptions {
    pub selection: Selection,
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    pub labels: Vec<String>,
}
#[derive(Clone, Copy, Debug)]
pub(super) enum Selection {
    List {
        after: u64,
        limit: u16,
    },
    Show {
        number: PullRequestNumber,
        checks: bool,
    },
}
impl ReadOptions {
    pub const fn after(&self) -> u64 {
        match self.selection {
            Selection::List { after, .. } => after,
            Selection::Show { number, .. } => number.get() - 1,
        }
    }
    pub const fn limit(&self) -> u16 {
        match self.selection {
            Selection::List { limit, .. } => limit,
            Selection::Show { .. } => 1,
        }
    }
}

pub(super) fn parse(arguments: &[String]) -> Result<Options, String> {
    if arguments.len() < 4 {
        return Err(super::USAGE.to_owned());
    }
    let action = arguments[0].as_str();
    if arguments.len() > (if action == "list" { 96 } else { 48 })
        || arguments.iter().any(|arg| arg.len() > MAX_BODY_BYTES)
        || arguments.iter().map(String::len).sum::<usize>() > 128 * 1024
    {
        return Err("PR arguments exceed the bounded local profile".to_owned());
    }
    let mutation = matches!(action, "open" | "update" | "close" | "reopen" | "retarget");
    if !mutation && !matches!(action, "list" | "show") {
        return Err(super::USAGE.to_owned());
    }
    if arguments[1].is_empty() || arguments[1].len() > 4096 {
        return Err("storage root must contain 1..4096 bytes".to_owned());
    }
    let tenant = TenantId::from_hex(&arguments[2])
        .map_err(|_| "invalid field tenant-id: expected 32 lowercase hexadecimal characters")?;
    let repository = RepositoryId::from_hex(&arguments[3])
        .map_err(|_| "invalid field repository-id: expected 32 lowercase hexadecimal characters")?;
    let number = if action == "list" {
        None
    } else {
        let text = arguments.get(4).ok_or("a PR number is required")?;
        Some(PullRequestNumber::try_new(decimal(text)?).ok_or("PR number must be positive")?)
    };
    let mut flags = BTreeMap::new();
    let mut labels = Vec::new();
    let mut trusted = false;
    let mut checks = false;
    let mut cursor = if action == "list" { 4 } else { 5 };
    while cursor < arguments.len() {
        let supplied = arguments[cursor].as_str();
        cursor += 1;
        // The saved CLI patch used these shorter spellings. Normalize option
        // names only, before duplicate detection; never normalize their values
        // or let two aliases supply conflicting semantic expectations.
        let flag = match supplied {
            "--source-tip" => "--expected-source",
            "--target-tip" => "--expected-target",
            other => other,
        };
        if flag == "--trusted-local" {
            if trusted {
                return Err("duplicate --trusted-local".to_owned());
            }
            trusted = true;
            continue;
        }
        if action == "show" && flag == "--checks" {
            if checks {
                return Err("duplicate --checks".into());
            }
            checks = true;
            continue;
        }
        let allowed = flag == "--object-format"
            || if mutation {
                matches!(
                    flag,
                    "--principal"
                        | "--idempotency-key"
                        | "--source-ref"
                        | "--source-ref-hex"
                        | "--target-ref"
                        | "--target-ref-hex"
                        | "--expected-source"
                        | "--expected-target"
                        | "--expected-version"
                        | "--title"
                        | "--body"
                        | "--body-file"
                )
            } else {
                flag == "--expected-head"
                    || (action == "list" && matches!(flag, "--after" | "--limit" | "--label"))
            };
        if !allowed {
            let safe: String = supplied
                .chars()
                .take(48)
                .map(|c| {
                    if c.is_ascii_graphic() && c != '\'' {
                        c
                    } else {
                        '?'
                    }
                })
                .collect();
            return Err(format!(
                "unknown or inapplicable PR option '{safe}'; run 'fg pr --help' for supported options"
            ));
        }
        let value = arguments
            .get(cursor)
            .ok_or_else(|| format!("missing value for {supplied}"))?;
        cursor += 1;
        if flag == "--label" {
            if labels.len() == MAX_LABELS {
                return Err("too many PR label filters".into());
            }
            labels.push(value.clone());
            continue;
        }
        if flags.insert(flag, value.as_str()).is_some() {
            return Err(format!("duplicate {flag}"));
        }
    }
    if !trusted {
        return Err("--trusted-local is required: an authorized local operator owns access to this repository".to_owned());
    }
    labels.sort();
    validate_labels(&labels).map_err(|_| "invalid or duplicate PR label filters")?;
    let requested_format = flags
        .get("--object-format")
        .map(|value| match *value {
            "sha1" => Ok(GitHashAlgorithm::Sha1),
            "sha256" => Ok(GitHashAlgorithm::Sha256),
            _ => Err("--object-format must be sha1 or sha256".to_owned()),
        })
        .transpose()?;
    let (operation, format) = if mutation {
        let principal = PrincipalId::from_hex(required(&flags, "--principal")?)
            .map_err(|_| "invalid principal ID")?;
        let key = required(&flags, "--idempotency-key")?.as_bytes();
        IdempotencyKey::new(key.to_vec()).map_err(|_| "invalid bounded idempotency key")?;
        let source_tip = parse_oid(required(&flags, "--expected-source")?)?;
        let target_tip = parse_oid(required(&flags, "--expected-target")?)?;
        let format = source_tip.algorithm();
        if target_tip.algorithm() != format
            || requested_format.is_some_and(|declared| declared != format)
        {
            return Err("PR tips and explicit repository object format must agree".to_owned());
        }
        let version = decimal(required(&flags, "--expected-version")?)?;
        if (action == "open") != (version == 0) {
            return Err(
                "open requires version 0; update, close, reopen and retarget require a positive exact version"
                    .to_owned(),
            );
        }
        let expected_version = if version == 0 {
            ExpectedVersion::NewStream
        } else {
            let previous = AggregateVersion::try_new(version).ok_or("invalid aggregate version")?;
            previous
                .next()
                .map_err(|_| "aggregate version is exhausted")?;
            ExpectedVersion::Exactly(previous)
        };
        let (body, body_file) = match (flags.get("--body"), flags.get("--body-file")) {
            (Some(body), None) => ((*body).to_owned(), None),
            (None, Some(path)) if !path.is_empty() && path.len() <= 4096 =>
                (String::new(), Some(PathBuf::from(*path))),
            _ => return Err("supply exactly one of --body or a nonempty --body-file (empty --body is permitted)".to_owned()),
        };
        let command = PullRequestCommand {
            number: number.ok_or("missing PR number")?,
            expected_version,
            action: match action {
                "open" => PullRequestAction::Open,
                "update" => PullRequestAction::Update,
                "reopen" => PullRequestAction::Reopen,
                "retarget" => PullRequestAction::Retarget,
                _ => PullRequestAction::Close,
            },
            data: PullRequestData {
                source_ref: reference(&flags, "--source-ref", "--source-ref-hex")?,
                target_ref: reference(&flags, "--target-ref", "--target-ref-hex")?,
                source_tip,
                target_tip,
                title: required(&flags, "--title")?.to_owned(),
                body,
            },
        };
        command
            .proposed_event(principal, format)
            .map_err(|_| "invalid PR coordinates, text or command shape")?;
        (
            Operation::Mutate(Mutation {
                principal,
                key: key.to_vec(),
                command,
                body_file,
            }),
            format,
        )
    } else {
        let expected_head = flags
            .get("--expected-head")
            .map(|text| parse_head(text))
            .transpose()?;
        let selection = if action == "list" {
            let after = flags
                .get("--after")
                .map(|text| decimal(text))
                .transpose()?
                .unwrap_or(0);
            let limit = flags
                .get("--limit")
                .map(|text| decimal(text))
                .transpose()?
                .unwrap_or(50);
            if !(1..=100).contains(&limit) {
                return Err("--limit must be 1..100".to_owned());
            }
            if after > 0 && expected_head.is_none() {
                return Err("list continuation requires --expected-head from the first page's snapshot_token".to_owned());
            }
            Selection::List {
                after,
                limit: u16::try_from(limit).map_err(|_| "invalid page size")?,
            }
        } else {
            Selection::Show {
                number: number.ok_or("missing PR number")?,
                checks,
            }
        };
        (
            Operation::Read(ReadOptions {
                selection,
                expected_head,
                labels,
            }),
            requested_format.unwrap_or(GitHashAlgorithm::Sha1),
        )
    };
    Ok(Options {
        storage: arguments[1].clone().into(),
        tenant,
        repository,
        format,
        operation,
    })
}

fn required<'a>(flags: &BTreeMap<&str, &'a str>, flag: &str) -> Result<&'a str, String> {
    flags
        .get(flag)
        .copied()
        .ok_or_else(|| format!("{flag} is required"))
}
pub(super) fn reference(
    flags: &BTreeMap<&str, &str>,
    plain: &str,
    encoded: &str,
) -> Result<RefName, String> {
    let bytes = match (flags.get(plain), flags.get(encoded)) {
        (Some(value), None) if value.len() <= 4096 => value.as_bytes().to_vec(),
        (None, Some(value)) => unhex(value, 4096)?,
        _ => return Err(format!("supply exactly one of {plain} or {encoded}")),
    };
    RefName::try_new(&bytes).map_err(|_| {
        format!(
            "invalid branch reference for {plain}: expected a full branch ref starting with refs/heads/ (for example refs/heads/topic)"
        )
    })
}
pub(super) fn decimal(text: &str) -> Result<u64, String> {
    if text.is_empty()
        || !text.bytes().all(|byte| byte.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err("expected a canonical unsigned decimal integer".to_owned());
    }
    text.parse()
        .map_err(|_| "decimal integer overflow".to_owned())
}
fn unhex(text: &str, limit: usize) -> Result<Vec<u8>, String> {
    if text.is_empty()
        || text.len() > limit * 2
        || !text.len().is_multiple_of(2)
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("expected bounded nonempty lowercase hexadecimal bytes".to_owned());
    }
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let nibble = |byte: u8| {
                if byte.is_ascii_digit() {
                    byte - b'0'
                } else {
                    byte - b'a' + 10
                }
            };
            Ok((nibble(pair[0]) << 4) | nibble(pair[1]))
        })
        .collect()
}

/// Same algorithm-qualified head spelling as `fg at`; the pinned domain and
/// canonical codec version are implicit in this specifically typed option.
pub(super) fn head_token(head: RepositoryAuthorityHeadId) -> String {
    let id = head.as_internal_object_id();
    format!(
        "alg:{}:{}",
        id.algorithm().code_point(),
        hex(id.digest().as_bytes())
    )
}
pub(super) fn parse_head(text: &str) -> Result<RepositoryAuthorityHeadId, String> {
    // The saved patch emitted head:alg:... . Accept its explicit head label
    // too, while preserving the existing canonical output spelling. This is
    // an equality precondition, not an authority proof or a generic ID parser.
    let encoded = text.strip_prefix("head:").unwrap_or(text);
    let (algorithm, digest) = encoded
        .strip_prefix("alg:")
        .and_then(|value| value.split_once(':'))
        .ok_or("--expected-head requires the exact algorithm-qualified snapshot_token")?;
    let algorithm = u16::try_from(decimal(algorithm)?).map_err(|_| "head algorithm overflow")?;
    let algorithm = DigestAlgorithmId::try_new(algorithm).map_err(|_| "invalid head algorithm")?;
    let digest =
        DigestBytes::try_new(&unhex(digest, 64)?).map_err(|_| "invalid head digest width")?;
    Ok(RepositoryAuthorityHeadId::from_digest(
        algorithm,
        CANONICAL_CODEC_VERSION,
        digest,
    ))
}
pub(super) fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 15)]));
    }
    text
}

#[cfg(test)]
mod saved_patch_tests {
    use super::*;

    fn arguments(verb: &str, width: usize) -> Vec<String> {
        vec![
            verb.into(),
            "unopened-node".into(),
            "11".repeat(16),
            "22".repeat(16),
            "7".into(),
            "--trusted-local".into(),
            "--principal".into(),
            "33".repeat(16),
            "--idempotency-key".into(),
            "same-logical-command".into(),
            "--expected-version".into(),
            if verb == "open" {
                "0".into()
            } else {
                "1".into()
            },
            "--source-ref".into(),
            "refs/heads/topic".into(),
            "--target-ref".into(),
            "refs/heads/main".into(),
            "--expected-source".into(),
            "a".repeat(width),
            "--expected-target".into(),
            "b".repeat(width),
            "--title".into(),
            "Reviewed title".into(),
            "--body".into(),
            "Exact body\né".into(),
        ]
    }

    #[test]
    fn saved_tip_spellings_preserve_every_mutation_field() {
        for width in [40, 64] {
            for verb in ["open", "update", "close"] {
                let canonical = arguments(verb, width);
                let mut saved = canonical.clone();
                for argument in &mut saved {
                    if argument == "--expected-source" {
                        *argument = "--source-tip".into();
                    } else if argument == "--expected-target" {
                        *argument = "--target-tip".into();
                    }
                }
                let left = parse(&canonical).unwrap();
                let right = parse(&saved).unwrap();
                assert_eq!(left.format, right.format);
                assert_eq!(left.tenant, right.tenant);
                assert_eq!(left.repository, right.repository);
                let (Operation::Mutate(left), Operation::Mutate(right)) =
                    (left.operation, right.operation)
                else {
                    panic!("both spellings must be mutations");
                };
                assert_eq!(left.command, right.command);
                assert_eq!(left.principal, right.principal);
                assert_eq!(left.key, right.key);
                assert_eq!(left.body_file, right.body_file);
            }
        }
    }

    #[test]
    fn aliases_share_duplicate_guards_and_cannot_enter_read_commands() {
        for (canonical, alias) in [
            ("--expected-source", "--source-tip"),
            ("--expected-target", "--target-tip"),
        ] {
            for reversed in [false, true] {
                for changed in [false, true] {
                    let mut args = arguments("open", 40);
                    let at = args
                        .iter()
                        .position(|argument| argument == canonical)
                        .unwrap();
                    let value = if changed {
                        "c".repeat(40)
                    } else {
                        args[at + 1].clone()
                    };
                    args[at] = if reversed { alias } else { canonical }.into();
                    args.extend([if reversed { canonical } else { alias }.into(), value]);
                    assert!(parse(&args).unwrap_err().contains("duplicate"));
                }
            }
            for verb in ["list", "show"] {
                let mut args = vec![
                    verb.into(),
                    "unopened-node".into(),
                    "11".repeat(16),
                    "22".repeat(16),
                ];
                if verb == "show" {
                    args.push("7".into());
                }
                args.extend(["--trusted-local".into(), alias.into(), "a".repeat(40)]);
                assert!(parse(&args).is_err());
            }
        }
    }

    #[test]
    fn saved_head_tokens_keep_domain_and_exact_continuation_identity() {
        let token = format!("alg:1:{}", "ab".repeat(32));
        let saved = format!("head:{token}");
        let head = parse_head(&token).unwrap();
        assert_eq!(parse_head(&saved).unwrap(), head);
        assert_eq!(head_token(head), token);
        let mut args = vec![
            "list".into(),
            "unopened-node".into(),
            "11".repeat(16),
            "22".repeat(16),
            "--trusted-local".into(),
            "--after".into(),
            "7".into(),
        ];
        assert!(parse(&args).is_err());
        args.extend(["--expected-head".into(), saved]);
        let Operation::Read(read) = parse(&args).unwrap().operation else {
            panic!("read expected");
        };
        assert_eq!(read.expected_head, Some(head));
        assert_eq!(read.after(), 7);
        for token in [
            format!("commit:{token}"),
            format!("head:head:{token}"),
            format!("head:alg:01:{}", "ab".repeat(32)),
            format!("head:alg:0:{}", "ab".repeat(32)),
            format!("head:alg:1:{}", "AB".repeat(32)),
            "latest".to_owned(),
        ] {
            assert!(parse_head(&token).is_err(), "must refuse {token}");
        }
    }

    #[test]
    fn reopen_is_a_distinct_complete_mutation_in_both_hash_formats() {
        for width in [40, 64] {
            let mut args = arguments("reopen", width);
            let version = args
                .iter()
                .position(|arg| arg == "--expected-version")
                .unwrap()
                + 1;
            args[version] = "2".into();
            let parsed = parse(&args).unwrap();
            let Operation::Mutate(reopened) = parsed.operation else {
                panic!("reopening is a mutation");
            };
            assert_eq!(reopened.command.action, PullRequestAction::Reopen);
            assert_eq!(
                reopened.command.expected_version,
                ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap())
            );
            assert_eq!(reopened.principal, PrincipalId::from_bytes([0x33; 16]));
            assert_eq!(reopened.key, b"same-logical-command");
            assert_eq!(reopened.command.data.title, "Reviewed title");
            assert_eq!(reopened.command.data.body, "Exact body\né");
            args[0] = "update".into();
            let Operation::Mutate(updated) = parse(&args).unwrap().operation else {
                panic!("update is a mutation");
            };
            assert_eq!(reopened.command.data, updated.command.data);
            assert_ne!(
                reopened
                    .command
                    .proposed_event(reopened.principal, parsed.format)
                    .unwrap(),
                updated
                    .command
                    .proposed_event(updated.principal, parsed.format)
                    .unwrap()
            );
        }
    }

    #[test]
    fn reopen_requires_every_precondition_and_never_infers_missing_metadata() {
        let good = arguments("reopen", 40);
        for flag in [
            "--principal",
            "--idempotency-key",
            "--expected-version",
            "--source-ref",
            "--target-ref",
            "--expected-source",
            "--expected-target",
            "--title",
            "--body",
        ] {
            let mut missing = good.clone();
            let at = missing.iter().position(|arg| arg == flag).unwrap();
            missing.drain(at..at + 2);
            assert!(parse(&missing).is_err(), "missing {flag}");
        }
        for version in ["0", "02", "18446744073709551615"] {
            let mut args = good.clone();
            let at = args
                .iter()
                .position(|arg| arg == "--expected-version")
                .unwrap();
            args[at + 1] = version.into();
            assert!(parse(&args).is_err());
        }
        let mut untrusted = good.clone();
        untrusted.retain(|arg| arg != "--trusted-local");
        assert!(parse(&untrusted).is_err());
        assert!(parse(&good).is_ok());
    }

    #[test]
    fn reopen_retains_explicit_file_body_and_exact_ref_alias_semantics() {
        for width in [40, 64] {
            let original = arguments("reopen", width);
            let Operation::Mutate(expected) = parse(&original).unwrap().operation else {
                panic!("mutation expected");
            };
            let mut aliases = original.clone();
            for arg in &mut aliases {
                if arg == "--expected-source" {
                    *arg = "--source-tip".into();
                }
                if arg == "--expected-target" {
                    *arg = "--target-tip".into();
                }
            }
            let Operation::Mutate(actual) = parse(&aliases).unwrap().operation else {
                panic!("mutation expected");
            };
            assert_eq!(actual.command, expected.command);
            let mut duplicate = aliases;
            duplicate.extend(["--expected-source".into(), "a".repeat(width)]);
            assert!(parse(&duplicate).is_err());
            let mut file = original;
            let at = file.iter().position(|arg| arg == "--body").unwrap();
            file[at] = "--body-file".into();
            file[at + 1] = "not-opened-during-parse.md".into();
            let Operation::Mutate(actual) = parse(&file).unwrap().operation else {
                panic!("mutation expected");
            };
            assert_eq!(actual.command.action, PullRequestAction::Reopen);
            assert_eq!(
                actual.body_file,
                Some(PathBuf::from("not-opened-during-parse.md"))
            );
            assert!(actual.command.data.body.is_empty());
        }
    }
}
