#![forbid(unsafe_code)]
//! Trusted-local symbol index operations over an EXISTING node. Source reads
//! never create an index; builds/refreshes require an explicit predecessor and all
//! original-candidate recovery is read-only. Shutdown is always explicit.
use fgit_crypto::{IdentityDomain, internal_algorithm_id, internal_domain_tag};
use fgit_forge::source_symbols::index::{AccessError, MAX_INDEX_BYTES};
use fgit_forge::source_symbols::{MAX_SYMBOL_WORK, SymbolMatchMode, SymbolQuery};
use fgit_graph::{GenerationAuthorityError, GenerationRecovery, GraphGenerationId};
use fgit_node::source_retrieval::command_budget::{
    OperatorDeadline, index_coverage_fields, index_node_config, split_index_blob_limit,
    symbol_writer_diagnostic,
};
use fgit_node::{NodeWorkspaceRefusal, OneNode};
use fgit_runtime::BudgetClass;
use fgit_types::{
    CANONICAL_CODEC_VERSION, DigestBytes, GitHashAlgorithm, InternalObjectId, RefName,
    RepositoryId, TenantId,
};
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

type Failure = AccessError<NodeWorkspaceRefusal, GenerationAuthorityError>;
const USAGE: &str = "fg-symbol-index ROOT TENANT_HEX REPOSITORY_HEX sha1|sha256 FULL_REF build genesis|INDEX_TOKEN\n\
fg-symbol-index ROOT TENANT_HEX REPOSITORY_HEX sha1|sha256 FULL_REF refresh INDEX_TOKEN\n\
fg-symbol-index ROOT TENANT_HEX REPOSITORY_HEX sha1|sha256 FULL_REF recover CANDIDATE_TOKEN\n\
fg-symbol-index ROOT TENANT_HEX REPOSITORY_HEX sha1|sha256 FULL_REF query exact|prefix NAME\n\
Build/refresh may end with --pack-max-blob-mib 1..256 for streamed blob verification. Index limits still apply.\n\
Index tokens have the form alg:CODE:LOWERCASE_HEX. No latest/force or repository initialization.";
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
fn generation(text: &str) -> Result<GraphGenerationId, String> {
    let algorithm = internal_algorithm_id(IdentityDomain::Generation);
    let width = fgit_crypto::DigestAlgorithm::from_id(algorithm)
        .ok_or("Unknown generation algorithm.")?
        .digest_len();
    let prefix = format!("alg:{}:", algorithm.code_point());
    let raw = text
        .strip_prefix(&prefix)
        .ok_or("Invalid generation token domain.")?;
    if raw.len() != width * 2
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("Generation token must contain exact lowercase hexadecimal bytes.".to_owned());
    }
    let digit = |b| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
    let bytes: Vec<_> = raw
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| digit(p[0]) * 16 + digit(p[1]))
        .collect();
    if bytes.iter().all(|b| *b == 0) {
        return Err("Zero candidate is not allowed.".to_owned());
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
    Query(SymbolQuery),
}
struct Options {
    root: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
    reference: RefName,
    pack_blob_limit: Option<usize>,
    action: Action,
}
fn parse(args: &[OsString]) -> Result<Options, String> {
    let (args, pack_blob_limit) = split_index_blob_limit(args)?;
    if !(7..=8).contains(&args.len()) || args.iter().any(|s| s.len() > 4096) {
        return Err(USAGE.to_owned());
    }
    let text = |i: usize| {
        args[i]
            .to_str()
            .ok_or_else(|| "Only the root path may contain non-UTF-8 bytes.".to_owned())
    };
    if pack_blob_limit.is_some() && !matches!(text(5)?, "build" | "refresh") {
        return Err(USAGE.to_owned());
    }
    let tenant = TenantId::from_hex(text(1)?).map_err(|e| e.to_string())?;
    let repository = RepositoryId::from_hex(text(2)?).map_err(|e| e.to_string())?;
    let format = match text(3)? {
        "sha1" => GitHashAlgorithm::Sha1,
        "sha256" => GitHashAlgorithm::Sha256,
        _ => return Err(USAGE.to_owned()),
    };
    let reference = RefName::try_new(text(4)?.as_bytes()).map_err(|e| e.to_string())?;
    if !reference.as_bytes().starts_with(b"refs/") {
        return Err("A full reference is required.".to_owned());
    }
    let action = match text(5)? {
        "build" if args.len() == 7 => Action::Build(if text(6)? == "genesis" {
            None
        } else {
            Some(generation(text(6)?)?)
        }),
        "refresh" if args.len() == 7 => Action::Refresh(generation(text(6)?)?),
        "recover" if args.len() == 7 => Action::Recover(generation(text(6)?)?),
        "query" if args.len() == 8 => {
            let mode = match text(6)? {
                "exact" => SymbolMatchMode::Exact,
                "prefix" => SymbolMatchMode::Prefix,
                _ => return Err(USAGE.to_owned()),
            };
            Action::Query(
                SymbolQuery::new(text(7)?.as_bytes(), mode, &[], &[], MAX_SYMBOL_WORK)
                    .map_err(|e| e.to_string())?,
            )
        }
        _ => return Err(USAGE.to_owned()),
    };
    Ok(Options {
        root: PathBuf::from(&args[0]),
        tenant,
        repository,
        format,
        reference,
        pack_blob_limit,
        action,
    })
}
fn operation_diagnostic(action: &Action, error: &Failure) -> String {
    match action {
        Action::Build(_) | Action::Refresh(_) => symbol_writer_diagnostic(error),
        Action::Query(_) | Action::Recover(_) => error.to_string(),
    }
}

fn execute(
    node: &OneNode,
    options: &Options,
    request: &fgit_node::NodeRequestContext,
) -> Result<String, Failure> {
    // Reuse the node's finite BackgroundController class; this does not deliver
    // or acknowledge any outbox event and does not renew an existing request.
    match &options.action {
        Action::Build(predecessor) => {
            let (source, activation, coverage) =
                node.runtime()
                    .block_on(node.build_source_symbol_index_with_coverage_local_in(
                        request,
                        &options.reference,
                        None,
                        None,
                        *predecessor,
                        Default::default(),
                        &mut |_| Ok(()),
                    ))?;
            let coverage = index_coverage_fields(coverage);
            Ok(format!(
                "{{\"type\":\"symbol_index_activation\",\"index_token\":\"{}\",\"index_number\":{},\"snapshot_token\":\"{}\",\"source_commit\":\"{}\",\"root_tree\":\"{}\",\"repository_transaction_created\":false{coverage}}}",
                token(activation.generation_id.as_internal_object_id()),
                activation.authority_generation.get(),
                token(source.head.as_internal_object_id()),
                source.commit,
                source.tree
            ))
        }
        Action::Refresh(predecessor) => {
            let (source, activation, stats, coverage) = node.runtime().block_on(
                node.refresh_source_symbol_index_with_coverage_local_in(
                    request,
                    &options.reference,
                    None,
                    None,
                    *predecessor,
                    Default::default(),
                    &mut |_| Ok(()),
                ),
            )?;
            let coverage = index_coverage_fields(coverage);
            Ok(format!(
                "{{\"type\":\"symbol_index_refresh\",\"index_token\":\"{}\",\"index_number\":{},\"snapshot_token\":\"{}\",\"source_commit\":\"{}\",\"root_tree\":\"{}\",\"reused_files\":{},\"source_blobs_read\":{},\"source_bytes_read\":{},\"predecessor_tables_read\":{},\"predecessor_payload_bytes\":{},\"repository_transaction_created\":false{coverage}}}",
                token(activation.generation_id.as_internal_object_id()),
                activation.authority_generation.get(),
                token(source.head.as_internal_object_id()),
                source.commit,
                source.tree,
                stats.reused_files,
                stats.source_blobs_read,
                stats.source_bytes_read,
                stats.predecessor_tables_read,
                stats.predecessor_payload_bytes
            ))
        }
        Action::Query(query) => {
            let report =
                node.runtime()
                    .block_on(node.search_source_symbols_index_snapshot_local_in(
                        request,
                        &options.reference,
                        None,
                        None,
                        None,
                        query,
                        Default::default(),
                        MAX_INDEX_BYTES,
                    ))?;
            let omitted_bytes = report.validate_coverage().map_err(AccessError::Index)?;
            let coverage = if report.coverage_complete {
                String::new()
            } else {
                let omissions = report.omissions.iter().map(|entry| format!(
                    "{{\"path_hex\":\"{}\",\"blob\":\"{}\",\"source_bytes\":{},\"reason\":\"{}\",\"byte_offset\":{},\"limit\":{}}}",
                    hex(&entry.path), entry.blob, entry.source_bytes, entry.reason.as_str(),
                    entry.byte_offset.map_or_else(|| "null".to_owned(), |n| n.to_string()),
                    entry.limit.map_or_else(|| "null".to_owned(), |n| n.to_string())
                )).collect::<Vec<_>>().join(",");
                format!(
                    ",\"schema_version\":2,\"coverage_complete\":false,\"coverage_scope\":\"recorded-rust-files\",\"omitted_files\":{},\"omitted_source_bytes\":{},\"omissions\":[{}]",
                    report.omissions.len(),
                    omitted_bytes,
                    omissions
                )
            };
            let matches=report.matches.iter().map(|row|format!("{{\"name_hex\":\"{}\",\"kind\":\"{}\",\"path_hex\":\"{}\",\"blob\":\"{}\",\"byte_offset\":{},\"line\":{},\"byte_column\":{},\"match_length\":{}}}",
                hex(&row.name),row.kind.as_str(),hex(&row.location.path),row.location.blob,row.location.byte_offset,
                row.location.line,row.location.byte_column,row.location.match_length)).collect::<Vec<_>>().join(",");
            Ok(format!(
                "{{\"type\":\"symbol_index_query\",\"index_token\":\"{}\",\"index_number\":{},\"snapshot_token\":\"{}\",\"source_commit\":\"{}\",\"complete\":{},\"source_blobs_read\":0,\"read_only\":true{coverage},\"matches\":[{}]}}",
                token(&report.generation),
                report.generation_number,
                token(report.source.head.as_internal_object_id()),
                report.source.commit,
                report.complete,
                matches
            ))
        }
        Action::Recover(candidate) => {
            let report = node
                .runtime()
                .block_on(node.recover_source_symbol_index_local_in(
                    request,
                    &options.reference,
                    *candidate,
                    None,
                    Default::default(),
                ))?;
            let state = match report {
                GenerationRecovery::Uninitialized => "uninitialized",
                GenerationRecovery::Active { .. } => "active",
                GenerationRecovery::Superseded { .. } => "superseded",
                GenerationRecovery::NotInSelectedHistory { .. } => "not_in_selected_history",
            };
            Ok(format!(
                "{{\"type\":\"symbol_index_recovery\",\"candidate_token\":\"{}\",\"state\":\"{state}\",\"read_only\":true,\"negative_observation_proves_rollback\":false}}",
                token(candidate.as_internal_object_id())
            ))
        }
    }
}
#[must_use]
pub fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).take(10).collect();
    run_os_cli(&args)
}
#[must_use]
pub fn run_cli(args: &[String]) -> ExitCode {
    run_cli_with_timeout(args, None)
}
#[must_use]
pub fn run_cli_with_timeout(args: &[String], timeout: Option<Duration>) -> ExitCode {
    let args: Vec<OsString> = args.iter().take(10).map(OsString::from).collect();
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
    let options = match parse(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(error) =
        fgit_object_fabric::local::validate_storage_features_read_only(&options.root)
    {
        eprintln!("Open failed: {error}");
        return ExitCode::from(2);
    }
    let config = index_node_config(
        &options.root,
        options.tenant,
        options.repository,
        options.format,
        options.pack_blob_limit,
    );
    let mut node = match OneNode::open_existing(config) {
        Ok(node) => node,
        Err(e) => {
            eprintln!("Open failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let request = budget.request(&node, BudgetClass::BackgroundController);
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
        eprintln!("Authority unavailable: {error}");
        if let Err(error) = node.shutdown() {
            eprintln!("Shutdown also failed: {error}");
        }
        return ExitCode::FAILURE;
    }
    let result = execute(
        &node,
        &options,
        &request.expect("readiness requires the original request"),
    );
    let shutdown = node.shutdown();
    let ok = match result {
        Ok(body) => match writeln!(io::stdout().lock(), "{body}") {
            Ok(()) => true,
            Err(e) => {
                eprintln!("Operation succeeded, but output failed: {e}. Do not infer rollback.");
                false
            }
        },
        Err(AccessError::Publication { candidate, cause }) => {
            eprintln!(
                "Publication was not confirmed: {cause}\nCandidate: {}\nRecover the original candidate; this error does not prove rollback.",
                token(&candidate)
            );
            false
        }
        Err(e) => {
            eprintln!(
                "Symbol index operation failed: {}",
                operation_diagnostic(&options.action, &e)
            );
            false
        }
    };
    if let Err(e) = shutdown {
        eprintln!("Shutdown failed: {e}. Confirmed index activations are not undone.");
        return ExitCode::FAILURE;
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn args(tail: &[&str]) -> Vec<OsString> {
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
        out.extend(tail.iter().map(|s| OsString::from(*s)));
        out
    }
    #[test]
    fn whole_symbol_writers_identify_the_limit_without_promising_scoped_symbols() {
        use fgit_forge::source_search::SearchError;
        use fgit_forge::source_symbols::index::Error;
        let cause = AccessError::Index(Error::Source(SearchError::Budget("files")));
        let token = format!("alg:2:{}", "a".repeat(64));
        for op in [["build", "genesis"], ["refresh", token.as_str()]] {
            let action = parse(&args(&op)).unwrap().action;
            let text = operation_diagnostic(&action, &cause);
            assert!(text.starts_with(&cause.to_string()));
            assert!(text.contains("20000 regular files") && text.contains("lexical only"));
            assert!(!text.contains("--pack-max-blob-mib"));
        }
        let query = parse(&args(&["query", "exact", "Foo"])).unwrap();
        assert_eq!(
            operation_diagnostic(&query.action, &cause),
            cause.to_string()
        );
        let unrelated = AccessError::Index(Error::Limit("index bytes"));
        assert_eq!(
            operation_diagnostic(&Action::Build(None), &unrelated),
            unrelated.to_string()
        );
    }

    #[test]
    fn only_symbol_writers_can_request_streamed_blob_storage() {
        let key = "--pack-max-blob-mib";
        let token = format!("alg:2:{}", "a".repeat(64));
        for (action, predecessor) in [("build", "genesis"), ("refresh", token.as_str())] {
            let options = parse(&args(&[action, predecessor, key, "64"])).unwrap();
            assert_eq!(options.pack_blob_limit, Some(64 << 20));
            assert!(parse(&args(&[action, predecessor, key, "64", "extra"])).is_err());
            assert!(parse(&args(&[action, predecessor, key, "0"])).is_err());
        }
        assert!(parse(&args(&["recover", &token, key, "64"])).is_err());
        assert!(parse(&args(&["query", "exact", "Name", key, "64"])).is_err());
    }

    #[test]
    fn build_and_recovery_never_guess_or_refresh_predecessors() {
        assert!(matches!(
            parse(&args(&["build", "genesis"])).unwrap().action,
            Action::Build(None)
        ));
        let id = format!("alg:2:{}", "a".repeat(64));
        assert!(parse(&args(&["build", &id])).is_ok());
        assert!(parse(&args(&["recover", &id])).is_ok());
        for tail in [
            &["build", "latest"][..],
            &["build", "genesis", "force"],
            &["recover", "genesis"],
            &["init", "genesis"],
        ] {
            assert!(parse(&args(tail)).is_err());
        }
    }
    #[test]
    fn refresh_requires_an_exact_existing_generation_token() {
        let id = format!("alg:2:{}", "a".repeat(64));
        assert!(matches!(
            parse(&args(&["refresh", &id])).unwrap().action,
            Action::Refresh(_)
        ));
        for tail in [
            &["refresh"][..],
            &["refresh", "genesis"],
            &["refresh", "latest"],
            &["refresh", &id, "force"],
        ] {
            assert!(parse(&args(tail)).is_err());
        }
    }
    #[test]
    fn query_grammar_is_explicit_and_bounded() {
        assert!(parse(&args(&["query", "prefix", "Thing"])).is_ok());
        assert!(parse(&args(&["query", "exact", "type"])).is_ok());
        for tail in [
            &["query", "regex", "Thing"][..],
            &["query", "prefix"],
            &["query", "exact", "r#type"],
            &["query", "exact", "a.*"],
        ] {
            assert!(parse(&args(tail)).is_err());
        }
        assert!(parse(&args(&["query", "exact", &"a".repeat(129)])).is_err());
    }
    #[test]
    fn namespace_tokens_and_full_refs_are_checked_before_open() {
        for i in [1, 2, 3, 4] {
            let mut input = args(&["build", "genesis"]);
            input[i] = OsString::from("bad");
            assert!(parse(&input).is_err());
        }
        for token in [
            format!("alg:2:{}", "0".repeat(64)),
            format!("alg:1:{}", "a".repeat(40)),
            format!("alg:2:{}", "A".repeat(64)),
        ] {
            assert!(generation(&token).is_err());
        }
    }
}
