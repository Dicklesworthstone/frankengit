//! Trusted-local, snapshot-bound reference safety history.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;

use fgit_node::ref_history::{
    MAX_HISTORY_DECISIONS, MAX_HISTORY_EDGES, MAX_REF_STATE_BYTES, RefHistoryLimits,
    RefHistoryPage, RefHistoryQuery,
};
use fgit_node::{NodeConfig, OneNode};
use fgit_types::{DecisionSequence, GitHashAlgorithm, RefName, RepositoryId, TenantId};

use super::fsck::{head_token, parse_head};
use super::publication_support::quote;
use super::source_history::{hex, unhex};

const USAGE: &str = "usage: fg reflog <storage-root> <tenant-id> <repository-id> --trusted-local
  (--ref <full-ref> | --ref-hex <lowercase-hex>)
  [--object-format sha1|sha256] [--limit <1..100>]
  [--before-decision <positive-sequence> --expected-head <snapshot-token>]
  [--max-history-edges <1..4096>] [--max-decisions <1..65536>]
  [--max-ref-state-bytes <1..67108864>]

Show native canonical changes to one exact direct ref, newest decision first.
Creation has old=null; deletion has new=null. Names are lossless hex. Each row
names its decision, repository sequence, RCR and transaction. Current hidden-ref
policy applies even to deleted refs; a hidden or never-existing history is empty.

Continue with next_before_decision and the same snapshot_token. A continuation
means older history remains unexamined, so the final page can be empty. Authority
movement requires restarting; no partial page is emitted on a failed read.
Limits count skipped prefixes and refusals; ref-state bytes bound decoded frames
after current authority selection. The object's native hash domain is resolved
from storage unless --object-format supplies an explicit expectation.

This read is a decision-derived safety view. It does not interpret Git @{...},
timestamps, actor claims or rename aliases, import old Git reflog files, expire
entries, retain objects, or move a reference. An old OID is not a recovery or
retention guarantee. Unsupported selectors and commands refuse. Only repositories
with canonical incarnation configuration are supported. No success receipt is
printed until the node has closed.
Exit 0: complete requested page; 2: input/read/shutdown/output failure.";

#[derive(Debug)]
struct Options {
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: Option<GitHashAlgorithm>,
    reference: RefName,
    query: RefHistoryQuery,
}

fn positive(text: &str, maximum: u64, field: &str) -> Result<u64, String> {
    if text.is_empty() || text.starts_with('0') || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("{field} requires canonical positive decimal"));
    }
    text.parse::<u64>()
        .ok()
        .filter(|value| *value <= maximum)
        .ok_or_else(|| format!("{field} must be in 1..={maximum}"))
}

fn parse(args: &[String]) -> Result<Options, String> {
    if args.len() < 6
        || args.len() > 24
        || args.iter().any(|arg| arg.len() > 8192)
        || args.iter().map(String::len).sum::<usize>() > 32 * 1024
        || args[0].is_empty()
        || args[0].len() > 4096
    {
        return Err(USAGE.into());
    }
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant ID")?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|_| "invalid repository ID")?;
    let mut flags = BTreeMap::new();
    let mut at = 3;
    while at < args.len() {
        let flag = args[at].as_str();
        at += 1;
        if !matches!(
            flag,
            "--trusted-local"
                | "--ref"
                | "--ref-hex"
                | "--object-format"
                | "--limit"
                | "--before-decision"
                | "--expected-head"
                | "--max-history-edges"
                | "--max-decisions"
                | "--max-ref-state-bytes"
        ) {
            return Err(format!("unknown reflog option {flag:?}"));
        }
        let value = if flag == "--trusted-local" {
            ""
        } else {
            let value = args
                .get(at)
                .ok_or_else(|| format!("missing value for {flag}"))?;
            at += 1;
            value.as_str()
        };
        if flags.insert(flag, value).is_some() {
            return Err(format!("duplicate {flag}"));
        }
    }
    if !flags.contains_key("--trusted-local") {
        return Err("--trusted-local is required for local ref history".into());
    }
    let name = match (flags.get("--ref"), flags.get("--ref-hex")) {
        (Some(name), None) => name.as_bytes().to_vec(),
        (None, Some(name)) => unhex(name, 4096)?,
        _ => return Err("supply exactly one of --ref or --ref-hex".into()),
    };
    let reference = RefName::try_new(&name).map_err(|_| "invalid direct reference bytes")?;
    if !reference.as_bytes().starts_with(b"refs/") {
        return Err(
            "reflog requires a full direct refs/ name; Git selectors are unsupported".into(),
        );
    }
    let format = flags
        .get("--object-format")
        .map(|value| match *value {
            "sha1" => Ok(GitHashAlgorithm::Sha1),
            "sha256" => Ok(GitHashAlgorithm::Sha256),
            _ => Err("object format must be sha1 or sha256"),
        })
        .transpose()?;
    let expected_head = flags
        .get("--expected-head")
        .map(|value| parse_head(value))
        .transpose()?;
    let before_decision = flags
        .get("--before-decision")
        .map(|value| {
            let sequence = positive(value, u64::MAX, "--before-decision")?;
            DecisionSequence::try_new(sequence)
                .map_err(|_| String::from("invalid decision sequence"))
        })
        .transpose()?;
    if before_decision.is_some() && expected_head.is_none() {
        return Err(
            "--before-decision requires the original --expected-head snapshot_token".into(),
        );
    }
    let bounded = |flag: &str, maximum: usize, fallback: usize| -> Result<usize, String> {
        flags.get(flag).map_or(Ok(fallback), |value| {
            usize::try_from(positive(value, maximum as u64, flag)?)
                .map_err(|_| format!("{flag} exceeds target width"))
        })
    };
    let limit = bounded("--limit", 100, 50)?;
    Ok(Options {
        storage: args[0].clone().into(),
        tenant,
        repository,
        format,
        reference,
        query: RefHistoryQuery {
            limit: u16::try_from(limit).map_err(|_| "invalid page limit")?,
            before_decision,
            expected_head,
            limits: RefHistoryLimits {
                history_edges: bounded(
                    "--max-history-edges",
                    MAX_HISTORY_EDGES,
                    MAX_HISTORY_EDGES,
                )?,
                decisions: bounded(
                    "--max-decisions",
                    MAX_HISTORY_DECISIONS,
                    MAX_HISTORY_DECISIONS,
                )?,
                ref_state_bytes: bounded(
                    "--max-ref-state-bytes",
                    MAX_REF_STATE_BYTES,
                    MAX_REF_STATE_BYTES,
                )?,
            },
        },
    })
}

pub(super) fn run(args: &[String]) -> Result<u8, String> {
    if args == ["--help"] {
        write(&mut std::io::stdout().lock(), USAGE)?;
        return Ok(0);
    }
    let options = parse(args)?;
    let mut config = NodeConfig::new(options.storage.clone(), options.tenant, options.repository);
    if let Some(format) = options.format {
        config = config.with_object_format(format);
    }
    let mut node = OneNode::open_existing(config).map_err(|error| error.to_string())?;
    let operation = (|| {
        node.bring_into_service_at_current_head()
            .map_err(|error| error.to_string())?;
        let request = fgit_cli::command_request_context(&node);
        node.runtime()
            .block_on(node.ref_history_in(
                &request,
                &Default::default(),
                &options.reference,
                options.query,
            ))
            .map_err(|error| error.to_string())
    })();
    let cleanup = node.shutdown().err().map(|error| error.to_string());
    match (operation, cleanup) {
        (Ok(page), None) => {
            write(
                &mut std::io::stdout().lock(),
                &receipt(options.tenant, &page),
            )?;
            Ok(0)
        }
        (result, cleanup) => {
            let read = result
                .err()
                .map_or_else(String::new, |error| format!("; read: {error}"));
            let close = cleanup.map_or_else(String::new, |error| format!("; shutdown: {error}"));
            Err(format!(
                "no complete reference history page returned{read}{close}"
            ))
        }
    }
}

fn write(output: &mut impl Write, text: &str) -> Result<(), String> {
    writeln!(output, "{text}")
        .and_then(|()| output.flush())
        .map_err(|error| format!("reference history output incomplete: {error}"))
}

fn receipt(tenant: TenantId, page: &RefHistoryPage) -> String {
    let entries = page
        .entries
        .iter()
        .map(|entry| {
            format!(
                concat!(
                    "{{\"decision_sequence\":{},\"repository_sequence\":{},",
                    "\"repository_commit_id\":{},\"tx_id\":{},\"old\":{},\"new\":{}}}"
                ),
                entry.decision_sequence.get(),
                entry.repository_sequence.get(),
                quote(&entry.repository_commit_id.to_string()),
                quote(&entry.tx_id.to_string()),
                entry
                    .old
                    .map_or_else(|| "null".into(), |oid| quote(&oid.to_string())),
                entry
                    .new
                    .map_or_else(|| "null".into(), |oid| quote(&oid.to_string())),
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        concat!(
            "{{\"type\":\"reference_history_page\",\"schema_version\":1,",
            "\"tenant_id\":{},\"repository_id\":{},\"repository_incarnation\":{},",
            "\"object_format\":{},\"source_head\":{},\"source_generation\":{},",
            "\"snapshot_token\":{},\"reference_hex\":{},\"entries\":[{}],",
            "\"next_before_decision\":{},\"history_complete\":{},\"node_closed\":true}}"
        ),
        quote(&tenant.to_string()),
        quote(&page.repository_id.to_string()),
        quote(&page.repository_incarnation_id.to_string()),
        quote(page.object_format.as_str()),
        quote(&page.source_head.to_string()),
        page.source_generation.get(),
        quote(&head_token(page.source_head)),
        quote(&hex(page.reference.as_bytes())),
        entries,
        page.next_before_decision
            .map_or_else(|| "null".into(), |sequence| sequence.get().to_string()),
        page.history_complete,
    )
}

#[cfg(test)]
mod tests;
