#![forbid(unsafe_code)]
//! Trusted-local executable for an existing node. No HTTP credential grants
//! indexing rights, no repository is created, and no predecessor is refreshed.
use fgit_crypto::{IdentityDomain, internal_algorithm_id, internal_domain_tag};
use fgit_forge::source_search::SearchLimits;
use fgit_graph::lexical::{LexicalChannel, LexicalQuery, LexicalTokenProfile};
use fgit_graph::{GenerationActivation, GenerationRecovery, GraphGenerationId};
use fgit_node::source_retrieval::command_budget::{
    OperatorDeadline, index_node_config, lexical_coverage_fields, lexical_schema_version,
    lexical_writer_diagnostic, split_index_blob_limit,
};
use fgit_node::{NodeWorkspaceRefusal, OneNode};
use fgit_runtime::BudgetClass;
use fgit_types::{
    CANONICAL_CODEC_VERSION, DigestBytes, GitHashAlgorithm, InternalObjectId, RefName,
    RepositoryId, TenantId,
};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

const USAGE: &str = "fg-index ROOT TENANT_HEX REPOSITORY_HEX sha1|sha256 FULL_REF build genesis|INDEX_TOKEN [--token-profile PROFILE]\n\
fg-index ROOT TENANT_HEX REPOSITORY_HEX sha1|sha256 FULL_REF refresh INDEX_TOKEN\n\
fg-index ROOT TENANT_HEX REPOSITORY_HEX sha1|sha256 FULL_REF recover CANDIDATE_TOKEN\n\
fg-index ROOT TENANT_HEX REPOSITORY_HEX sha1|sha256 FULL_REF query content|path TOKEN [TOKEN ...] [--token-profile PROFILE]\n\
PROFILE is ascii-word-postings-v1 (default) or unicode-word-postings-v1. Refresh preserves the existing profile.\n\
Build/refresh may end with --pack-max-blob-mib 1..256 for streamed blob verification. Index limits still apply.\n\
Index tokens are alg:CODE:LOWERCASE_HEX, as printed by build and HTTP indexed search.\n\
Build/refresh stop after one hour, the other operations after 15 seconds. fg --timeout-secs SECONDS index ... sets another limit.\n\
Open existing nodes only. Build/refresh require trusted local access and an explicit predecessor.";
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn token(id: &InternalObjectId) -> String {
    format!(
        "alg:{}:{}",
        id.algorithm().code_point(),
        hex(id.digest().as_bytes())
    )
}
fn decode(text: &str, bytes: usize) -> Result<Vec<u8>, String> {
    if text.len() != bytes * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("Expected exact lowercase hexadecimal bytes.".to_owned());
    }
    let nibble = |b| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
    Ok(text
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| nibble(p[0]) * 16 + nibble(p[1]))
        .collect())
}
fn generation(text: &str) -> Result<GraphGenerationId, String> {
    let algorithm = internal_algorithm_id(IdentityDomain::Generation);
    let prefix = format!("alg:{}:", algorithm.code_point());
    let raw = text
        .strip_prefix(&prefix)
        .ok_or("Wrong generation algorithm/token.")?;
    let width = fgit_crypto::DigestAlgorithm::from_id(algorithm)
        .ok_or("Unknown generation algorithm.")?
        .digest_len();
    let bytes = decode(raw, width)?;
    if bytes.iter().all(|b| *b == 0) {
        return Err("Zero generation is not a candidate.".to_owned());
    }
    GraphGenerationId::from_internal_object_id(InternalObjectId::new(
        algorithm,
        internal_domain_tag(IdentityDomain::Generation),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&bytes).map_err(|e| e.to_string())?,
    ))
    .map_err(|e| e.to_string())
}
#[derive(Debug)]
enum Action {
    Build(Option<GraphGenerationId>),
    Refresh(GraphGenerationId),
    Recover(GraphGenerationId),
    Query(LexicalQuery),
}
struct Command {
    root: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
    reference: RefName,
    token_profile: LexicalTokenProfile,
    pack_blob_limit: Option<usize>,
    action: Action,
}
fn parse(args: &[OsString]) -> Result<Command, String> {
    let (args, pack_blob_limit) = split_index_blob_limit(args)?;
    if args.len() < 7 || args.len() > 41 {
        return Err(USAGE.to_owned());
    }
    if args.iter().any(|a| a.len() > 4096) {
        return Err("Argument exceeds 4096 bytes.".to_owned());
    }
    let text = |i: usize| {
        args[i]
            .to_str()
            .ok_or_else(|| "Only the node root may contain non-UTF-8 bytes.".to_owned())
    };
    if pack_blob_limit.is_some() && !matches!(text(5)?, "build" | "refresh") {
        return Err(USAGE.to_owned());
    }
    // Only a trailing explicit selector is accepted. Refresh/recovery retain
    // the profile authenticated by their predecessor generation.
    let (operation_len, token_profile) =
        if args.len() >= 9 && text(args.len() - 2)? == "--token-profile" {
            let profile = match text(args.len() - 1)? {
                "ascii-word-postings-v1" => LexicalTokenProfile::AsciiWordV1,
                "unicode-word-postings-v1" => LexicalTokenProfile::UnicodeWordV1,
                _ => return Err("Unsupported lexical token profile.".to_owned()),
            };
            if !matches!(text(5)?, "build" | "query") {
                return Err(USAGE.to_owned());
            }
            (args.len() - 2, profile)
        } else {
            (args.len(), LexicalTokenProfile::AsciiWordV1)
        };
    if operation_len > 39 {
        return Err(USAGE.to_owned());
    }
    let tenant = TenantId::from_bytes(
        decode(text(1)?, 16)?
            .try_into()
            .map_err(|_| "Invalid tenant.")?,
    );
    let repository = RepositoryId::from_bytes(
        decode(text(2)?, 16)?
            .try_into()
            .map_err(|_| "Invalid repository.")?,
    );
    let format = match text(3)? {
        "sha1" => GitHashAlgorithm::Sha1,
        "sha256" => GitHashAlgorithm::Sha256,
        _ => return Err(USAGE.to_owned()),
    };
    let reference = RefName::try_new(text(4)?.as_bytes()).map_err(|e| e.to_string())?;
    let action = match text(5)? {
        "build" if operation_len == 7 => Action::Build(if text(6)? == "genesis" {
            None
        } else {
            Some(generation(text(6)?)?)
        }),
        "refresh" if operation_len == 7 => Action::Refresh(generation(text(6)?)?),
        "recover" if operation_len == 7 => Action::Recover(generation(text(6)?)?),
        "query" if operation_len >= 8 => {
            let channel = match text(6)? {
                "content" => LexicalChannel::Content,
                "path" => LexicalChannel::Path,
                _ => return Err(USAGE.to_owned()),
            };
            let terms = (7..operation_len)
                .map(|i| text(i).map(|s| s.as_bytes().to_vec()))
                .collect::<Result<Vec<_>, _>>()?;
            Action::Query(
                LexicalQuery::new_with_profile(token_profile, channel, &terms, &[])
                    .map_err(|e| e.to_string())?,
            )
        }
        _ => return Err(USAGE.to_owned()),
    };
    Ok(Command {
        root: PathBuf::from(&args[0]),
        tenant,
        repository,
        format,
        reference,
        token_profile,
        pack_blob_limit,
        action,
    })
}
fn activation_fields(activation: &GenerationActivation) -> String {
    format!(
        "\"index_token\":\"{}\",\"index_number\":{}",
        token(activation.generation_id.as_internal_object_id()),
        activation.authority_generation.get()
    )
}
fn operation_diagnostic(action: &Action, error: &NodeWorkspaceRefusal) -> String {
    match action {
        Action::Build(_) | Action::Refresh(_) => lexical_writer_diagnostic(error),
        Action::Query(_) | Action::Recover(_) => error.to_string(),
    }
}

/// Reading and writing a whole tree takes minutes on a large repository, so it
/// gets the same class as the symbol and scoped builds. Lookups stay short.
const fn budget_class(action: &Action) -> BudgetClass {
    match action {
        Action::Build(_) | Action::Refresh(_) => BudgetClass::BackgroundController,
        Action::Query(_) | Action::Recover(_) => BudgetClass::Database,
    }
}

/// What to add when an operation failed after its time had run out. A failure
/// within the limit has another cause and gets no advice about time.
fn expired_limit_advice(elapsed: Duration, allowance: Option<Duration>) -> Option<String> {
    let limit = allowance.filter(|limit| elapsed >= *limit)?;
    Some(format!(
        "The time limit of {} s for this operation has run out. Set a longer one with: fg --timeout-secs SECONDS index ...",
        limit.as_secs_f64().ceil()
    ))
}

fn execute(
    node: &OneNode,
    command: &Command,
    context: &fgit_node::NodeRequestContext,
) -> Result<String, NodeWorkspaceRefusal> {
    match &command.action {
        Action::Build(predecessor) => {
            let (source, activation, coverage) =
                node.runtime()
                    .block_on(node.build_source_index_with_coverage_local_in(
                        context,
                        &command.reference,
                        None,
                        None,
                        *predecessor,
                        SearchLimits::default(),
                        &mut |_| Ok(()),
                        command.token_profile,
                    ))?;
            let coverage = lexical_coverage_fields(coverage, command.token_profile);
            Ok(format!(
                "{{\"type\":\"index_activation\",{},\"snapshot_token\":\"{}\",\"source_commit\":\"{}\",\"root_tree\":\"{}\",\"repository_transaction_created\":false{coverage}}}",
                activation_fields(&activation),
                token(source.source_head.as_internal_object_id()),
                source.commit,
                source.tree,
            ))
        }
        Action::Refresh(predecessor) => {
            let (source, activation, stats, coverage, profile) =
                node.runtime()
                    .block_on(node.refresh_source_index_with_metadata_local_in(
                        context,
                        &command.reference,
                        None,
                        None,
                        *predecessor,
                        SearchLimits::default(),
                        Default::default(),
                        &mut |_| Ok(()),
                    ))?;
            let coverage = lexical_coverage_fields(coverage, profile);
            Ok(format!(
                "{{\"type\":\"index_refresh\",{},\"snapshot_token\":\"{}\",\"source_commit\":\"{}\",\"root_tree\":\"{}\",\"reused_documents\":{},\"rebuilt_documents\":{},\"reused_source_bytes\":{},\"rebuilt_source_bytes\":{},\"prior_documents_not_reused\":{},\"previous_payload_bytes_read\":{},\"previous_generation_bytes_read\":{},\"build_work_bytes\":{},\"repository_transaction_created\":false{coverage}}}",
                activation_fields(&activation),
                token(source.source_head.as_internal_object_id()),
                source.commit,
                source.tree,
                stats.reused_documents,
                stats.rebuilt_documents,
                stats.reused_source_bytes,
                stats.rebuilt_source_bytes,
                stats.prior_documents_not_reused,
                stats.previous_payload_bytes_read,
                stats.previous_generation_bytes_read,
                stats.build_work_bytes
            ))
        }
        Action::Recover(candidate) => {
            let recovered = node.runtime().block_on(node.recover_source_index_local_in(
                context,
                &command.reference,
                *candidate,
                None,
                Default::default(),
            ))?;
            let (state, selected) = match recovered {
                GenerationRecovery::Uninitialized => ("uninitialized", None),
                GenerationRecovery::Active { selected } => ("active", Some(selected)),
                GenerationRecovery::Superseded { selected, .. } => ("superseded", Some(selected)),
                GenerationRecovery::NotInSelectedHistory { selected } => {
                    ("not_in_selected_history", Some(selected))
                }
            };
            let selected = selected.map_or_else(
                || "null".to_owned(),
                |s| format!("{{{}}}", activation_fields(s.activation())),
            );
            Ok(format!(
                "{{\"type\":\"index_recovery\",\"candidate_token\":\"{}\",\"state\":\"{state}\",\"selected\":{selected},\"read_only\":true}}",
                token(candidate.as_internal_object_id())
            ))
        }
        Action::Query(query) => {
            let report = node.runtime().block_on(node.search_source_index_local_in(
                context,
                &command.reference,
                None,
                None,
                None,
                None,
                query,
                None,
                Default::default(),
                Default::default(),
            ))?;
            let omitted_bytes = report
                .validate_coverage()
                .map_err(|error| NodeWorkspaceRefusal::SourceIndex(Box::new(error)))?;
            let mut coverage = String::new();
            if query.token_profile() == LexicalTokenProfile::UnicodeWordV1 {
                write!(
                    coverage,
                    ",\"schema_version\":{},\"token_profile\":\"{}\"",
                    lexical_schema_version(query.token_profile(), report.coverage_complete),
                    query.token_profile().as_str()
                )
                .expect("writing to a String cannot fail");
            }
            if !report.coverage_complete {
                if query.token_profile() == LexicalTokenProfile::AsciiWordV1 {
                    coverage.push_str(",\"schema_version\":2");
                }
                write!(coverage,
                    ",\"index_profile\":\"{}\",\"coverage_complete\":false,\"omitted_files\":{},\"omitted_source_bytes\":{omitted_bytes},\"omissions\":[",
                    query.token_profile().omission_profile(),
                    report.omissions.len(),
                ).expect("writing to a String cannot fail");
                for (ordinal, omission) in report.omissions.iter().enumerate() {
                    write!(coverage,
                        "{}{{\"path_hex\":\"{}\",\"blob\":\"{}\",\"source_bytes\":{},\"reason\":\"{}\",\"limit\":{}}}",
                        if ordinal == 0 { "" } else { "," }, hex(&omission.path), omission.blob,
                        omission.source_bytes, omission.reason.as_str(), omission.limit,
                    ).expect("writing to a String cannot fail");
                    if coverage.len() > 8 * 1024 * 1024 {
                        return Err(NodeWorkspaceRefusal::SourceIndex(Box::new(
                            fgit_graph::lexical::LexicalError::Limit("coverage output bytes")
                                .into(),
                        )));
                    }
                }
                coverage.push(']');
            }
            let hits = report
                .results
                .hits
                .iter()
                .map(|h| {
                    format!(
                        "{{\"document_id\":{},\"path_hex\":\"{}\",\"blob\":\"{}\"}}",
                        h.document_id,
                        hex(&h.path),
                        h.blob
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            Ok(format!(
                "{{\"type\":\"index_query\",{},\"snapshot_token\":\"{}\",\"source_commit\":\"{}\",\"complete\":{},\"next_after\":{},\"hits\":[{}],\"read_only\":true{coverage}}}",
                activation_fields(&report.generation),
                token(report.source.source_head.as_internal_object_id()),
                report.source.commit,
                report.results.complete,
                report
                    .results
                    .next_after
                    .map_or_else(|| "null".to_owned(), |n| n.to_string()),
                hits
            ))
        }
    }
}
#[must_use]
pub fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).take(42).collect();
    run_os_cli(&args)
}
#[must_use]
pub fn run_cli(args: &[String]) -> ExitCode {
    run_cli_with_timeout(args, None)
}
#[must_use]
pub fn run_cli_with_timeout(args: &[String], timeout: Option<Duration>) -> ExitCode {
    let args: Vec<OsString> = args.iter().take(42).map(OsString::from).collect();
    run_os_cli_with_timeout(&args, timeout)
}
#[must_use]
pub fn run_os_cli(args: &[OsString]) -> ExitCode {
    run_os_cli_with_timeout(args, None)
}
fn run_os_cli_with_timeout(args: &[OsString], timeout: Option<Duration>) -> ExitCode {
    if args.len() == 1 && matches!(args[0].to_str(), Some("--help" | "-h")) {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let budget = match OperatorDeadline::new(timeout) {
        Ok(budget) => budget,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    let command = match parse(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(error) =
        fgit_object_fabric::local::validate_storage_features_read_only(&command.root)
    {
        eprintln!("Open failed: {error}");
        return ExitCode::from(2);
    }
    let config = index_node_config(
        &command.root,
        command.tenant,
        command.repository,
        command.format,
        command.pack_blob_limit,
    );
    let mut node = match OneNode::open_existing(config) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("Open failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let class = budget_class(&command.action);
    let started = Instant::now();
    let allowance = budget.allowance(node.runtime(), class).ok().flatten();
    let request = budget.request(&node, class);
    let ready = request.as_ref().map_err(Clone::clone).and_then(|request| {
        node.runtime()
            .block_on(node.authenticate_authority_head_in(request))
            .map_err(|e| e.to_string())
            .and_then(|selected| {
                node.bring_into_service(selected.receipt().generation())
                    .map_err(|e| e.to_string())
            })
    });
    if let Err(error) = ready {
        eprintln!("Source authority unavailable: {error}");
        if let Err(close) = node.shutdown() {
            eprintln!("Shutdown also failed: {close}");
        }
        return ExitCode::FAILURE;
    }
    let result = execute(
        &node,
        &command,
        &request.expect("readiness requires the original request"),
    );
    let shutdown = node.shutdown(); // Explicit even when the operation fails.
    let output_ok = match result {
        Ok(body) => match writeln!(io::stdout().lock(), "{body}") {
            Ok(()) => true,
            Err(e) => {
                eprintln!(
                    "Operation returned successfully but its receipt could not be written: {e}. Do not infer rollback."
                );
                false
            }
        },
        Err(NodeWorkspaceRefusal::SourceIndexPublication { candidate, error }) => {
            eprintln!(
                "Index publication was not confirmed: {error}\nCandidate: {}\nRecover this candidate; this error does not establish rollback.",
                token(candidate.as_internal_object_id())
            );
            false
        }
        Err(e) => {
            eprintln!(
                "Operation failed: {}",
                operation_diagnostic(&command.action, &e)
            );
            if let Some(advice) = expired_limit_advice(started.elapsed(), allowance) {
                eprintln!("{advice}");
            }
            false
        }
    };
    if let Err(error) = shutdown {
        eprintln!(
            "Node shutdown failed: {error}. This does not undo any reported index activation."
        );
        return ExitCode::FAILURE;
    }
    if output_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn args(action: &[&str]) -> Vec<OsString> {
        let mut out: Vec<_> = [
            "/unused-node",
            "01010101010101010101010101010101",
            "02020202020202020202020202020202",
            "sha1",
            "refs/heads/main",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        out.extend(action.iter().map(|s| OsString::from(*s)));
        out
    }
    #[test]
    fn whole_build_and_refresh_explain_scope_but_queries_keep_the_original_cause() {
        use fgit_forge::source_search::SearchError;
        let cause =
            NodeWorkspaceRefusal::SourceSearch(Box::new(SearchError::Budget("index files")));
        let token = format!("alg:2:{}", "a".repeat(64));
        for op in [["build", "genesis"], ["refresh", token.as_str()]] {
            let action = parse(&args(&op)).unwrap().action;
            let text = operation_diagnostic(&action, &cause);
            assert!(text.starts_with(&cause.to_string()));
            assert!(text.contains("20000 regular files") && text.contains("fg index scope build"));
            assert!(!text.contains("--pack-max-blob-mib"));
        }
        let query = parse(&args(&["query", "content", "needle"])).unwrap();
        assert_eq!(
            operation_diagnostic(&query.action, &cause),
            cause.to_string()
        );
        let cancelled = NodeWorkspaceRefusal::SourceSearch(Box::new(SearchError::Cancelled));
        assert_eq!(
            operation_diagnostic(&Action::Build(None), &cancelled),
            cancelled.to_string()
        );
    }

    #[test]
    fn whole_tree_writers_get_the_background_limit_and_lookups_stay_short() {
        let token = format!("alg:2:{}", "a".repeat(64));
        let class = |op: &[&str]| budget_class(&parse(&args(op)).unwrap().action);
        assert_eq!(
            class(&["build", "genesis"]),
            BudgetClass::BackgroundController
        );
        assert_eq!(
            class(&["refresh", token.as_str()]),
            BudgetClass::BackgroundController
        );
        assert_eq!(class(&["recover", token.as_str()]), BudgetClass::Database);
        assert_eq!(
            class(&["query", "content", "needle"]),
            BudgetClass::Database
        );
    }

    #[test]
    fn only_an_expired_limit_is_blamed_on_time() {
        let limit = Duration::from_secs(15);
        let advice = expired_limit_advice(limit, Some(limit)).unwrap();
        assert!(advice.contains("15 s") && advice.contains("fg --timeout-secs"));
        let earlier = limit.checked_sub(Duration::from_millis(1)).unwrap();
        assert_eq!(expired_limit_advice(earlier, Some(limit)), None);
        assert_eq!(expired_limit_advice(limit, None), None);
    }

    #[test]
    fn storage_profile_is_a_writer_option_independent_of_word_profile() {
        let key = "--pack-max-blob-mib";
        let token = format!("alg:2:{}", "a".repeat(64));
        let build = parse(&args(&[
            "build",
            "genesis",
            "--token-profile",
            "unicode-word-postings-v1",
            key,
            "64",
        ]))
        .unwrap();
        assert_eq!(build.token_profile, LexicalTokenProfile::UnicodeWordV1);
        assert_eq!(build.pack_blob_limit, Some(64 << 20));
        assert_eq!(
            parse(&args(&["refresh", &token, key, "256"]))
                .unwrap()
                .pack_blob_limit,
            Some(256 << 20)
        );
        assert_eq!(
            parse(&args(&["build", "genesis"])).unwrap().pack_blob_limit,
            None
        );
        for tail in [
            &["build", "genesis", key, "065"][..],
            &["refresh", &token, key, "257"],
            &["query", "content", "needle", key, "64"],
            &["recover", &token, key, "64"],
            &["build", "genesis", key, "64", key, "64"],
        ] {
            assert!(parse(&args(tail)).is_err(), "{tail:?}");
        }
    }

    #[test]
    fn build_requires_explicit_genesis_or_exact_predecessor_before_open() {
        assert!(matches!(
            parse(&args(&["build", "genesis"])).unwrap().action,
            Action::Build(None)
        ));
        let token = format!("alg:2:{}", "a".repeat(64));
        assert!(matches!(
            parse(&args(&["build", &token])).unwrap().action,
            Action::Build(Some(_))
        ));
        for tail in [
            &["build"][..],
            &["build", "latest"],
            &["build", "genesis", "force"],
            &["init", "genesis"],
        ] {
            assert!(parse(&args(tail)).is_err());
        }
    }
    #[test]
    fn queries_are_bounded_whole_tokens_and_recovery_cannot_refresh_a_candidate() {
        assert!(parse(&args(&["query", "content", "needle", "NESTED"])).is_ok());
        for tail in [
            &["query", "content"][..],
            &["query", "symbol", "thing"],
            &["query", "content", "a.*"],
            &["recover", "latest"],
            &["recover", "genesis"],
        ] {
            assert!(parse(&args(tail)).is_err());
        }
        let mut many = args(&["query", "path"]);
        many.extend((0..33).map(|_| OsString::from("a")));
        assert!(parse(&many).is_err());
    }
    #[test]
    fn unicode_build_and_query_are_explicit_and_refresh_retains_its_profile() {
        let build = parse(&args(&[
            "build",
            "genesis",
            "--token-profile",
            "unicode-word-postings-v1",
        ]))
        .unwrap();
        assert_eq!(build.token_profile, LexicalTokenProfile::UnicodeWordV1);
        assert!(matches!(build.action, Action::Build(None)));
        assert!(parse(&args(&["query", "content", "東京"])).is_err());
        let query = parse(&args(&[
            "query",
            "content",
            "İSTANBUL",
            "--token-profile",
            "unicode-word-postings-v1",
        ]))
        .unwrap();
        let Action::Query(query) = query.action else {
            panic!("expected query")
        };
        assert_eq!(query.terms(), &["i\u{307}stanbul".as_bytes().to_vec()]);
        let token = format!("alg:2:{}", "a".repeat(64));
        for tail in [
            vec!["build", "genesis", "--token-profile", "unknown"],
            vec![
                "refresh",
                &token,
                "--token-profile",
                "unicode-word-postings-v1",
            ],
            vec![
                "recover",
                &token,
                "--token-profile",
                "ascii-word-postings-v1",
            ],
            vec![
                "query",
                "path",
                "needle",
                "--token-profile",
                "ascii-word-postings-v1",
                "--token-profile",
                "unicode-word-postings-v1",
            ],
        ] {
            assert!(parse(&args(&tail)).is_err(), "{tail:?}");
        }
        let mut many = args(&["query", "path"]);
        many.extend((0..32).map(|_| OsString::from("東京")));
        many.extend(["--token-profile", "unicode-word-postings-v1"].map(OsString::from));
        assert!(parse(&many).is_ok());
        many.insert(7, OsString::from("余分"));
        assert!(parse(&many).is_err());
    }
    #[test]
    fn wrong_identity_width_case_hash_domain_and_unknown_format_refuse_before_open() {
        for index in [1, 2, 3] {
            let mut a = args(&["build", "genesis"]);
            a[index] = OsString::from("invalid");
            assert!(parse(&a).is_err());
        }
        for text in [
            format!("alg:2:{}", "0".repeat(64)),
            format!("alg:1:{}", "a".repeat(40)),
            format!("alg:2:{}", "A".repeat(64)),
        ] {
            assert!(generation(&text).is_err());
        }
    }
    #[test]
    fn refresh_requires_an_existing_exact_generation_without_implicit_bootstrap_or_force() {
        let token = format!("alg:2:{}", "b".repeat(64));
        assert!(
            matches!(parse(&args(&["refresh", &token])).unwrap().action, Action::Refresh(id) if id == generation(&token).unwrap())
        );
        for tail in [
            &["refresh"][..],
            &["refresh", "genesis"],
            &["refresh", "latest"],
            &["refresh", &token, "force"],
            &["refresh", &token, "extra"],
        ] {
            assert!(parse(&args(tail)).is_err());
        }
    }
}
