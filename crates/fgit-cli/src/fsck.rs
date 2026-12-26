#![forbid(unsafe_code)]
//! Trusted-local integrity audit of one authenticated, immutable object set.
//! Physical residue is never used to discover canonical objects.

use std::fmt::{self, Display, Formatter};
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use fgit_claim::{
    BoundedModel, Claim, ClaimRank, ClaimText, Evidence, JustifiedClaim, validate_justification,
};
use fgit_codec::DecodeLimits;
use fgit_crypto::{DigestAlgorithm, sha256_digest};
use fgit_evidence::{
    EvidenceArtifact, EvidenceContext, EvidenceRecord, EvidenceRecordBody, EvidenceText,
    ReplayCompleteness,
};
use fgit_node::source_retrieval::integrity::{
    GraphAuditQuery, GraphAuditRefusal, GraphLimits, GraphRefusal, GraphReport, MAX_AUDIT_BYTES,
    MAX_GRAPH_EDGES, MAX_HISTORY_COMMAND_TIME, SelectionSizes, SizeOption, sufficient_options,
};
use fgit_node::{NodeConfig, OneNode};
use fgit_types::hash::{Digest, DigestAlgorithmId, DigestBytes};
use fgit_types::{
    CANONICAL_CODEC_VERSION, EvidenceRecordId, GitHashAlgorithm, GitOid, HeadGeneration,
    RepositoryAuthorityHeadId, RepositoryId, TenantId,
};

use super::publication_support::{quote, set_once};

const MIB: u64 = 1024 * 1024;
const MAX_OBJECTS: usize = 1_000_000;
const MAX_REFERENCES: usize = 1_000_000;
const MAX_EDGES: usize = MAX_GRAPH_EDGES;
const MAX_BYTES: u64 = MAX_AUDIT_BYTES;
const MAX_METADATA_BYTES: u64 = 256 * MIB;
const USAGE: &str = "usage: fg fsck <storage-root> <tenant-id> <repository-id> --trusted-local
  [--object-format sha1|sha256] [--expected-generation <non-zero>]
  [--expected-head <algorithm-qualified-snapshot-token>]
  [--max-objects <1..1000000>] [--max-bytes <1..1099511627776>]
  [--max-object-bytes <1..268435456>] [--max-blob-bytes <1..1099511627776>]
  [--timeout-secs <1..86400>]
  [--max-edges <1..134217728> | --objects-only]

Verify EVERY object in the authenticated authority-selected closure, including
admitted history no longer reachable from current refs. Native Git identity and
the independent payload commitment are checked by the existing object fabric.
By default, also verify complete local graph connectivity, commit/tree/tag edge
types, branch target kinds, and acyclicity. Gitlinks are external data, never
local traversal edges, and still count against the edge budget. Imported legacy
syntax is preserved; this is not strict Git fsck or signature verification.
--objects-only explicitly selects the older byte-integrity/membership audit;
its receipt says object_graph_verified=false, never an implicit fallback.

Every current reference must belong to the selected closure. The exact authority
basis is revalidated after the scan; movement refuses rather than mixing snapshots.
--expected-generation fences the initial observation. For exact identity, pass
a previous receipt's snapshot_token as --expected-head; both fences must match.
This local operator command can inspect hidden refs and requires explicit
whole-repository authorization via --trusted-local. It does not discover orphan
files, repair storage, change refs, follow symlinks/submodules, or run external Git.
Defaults: 100000 objects, 134217728 inspected edges, 512 MiB total payload,
32 MiB per object, 300 seconds; at most 1000000 references in graph mode.
An object above its limit is not damage. The refusal names it, its size, the
limit, and the options that are enough for the whole repository.
--max-blob-bytes explicitly selects a separate streamed blob ceiling in either
mode; omitted, blobs keep --max-object-bytes. Metadata objects retain
--max-object-bytes. Native identity and the independent payload commitment are
verified through bounded chunks without retaining complete blob bodies.
A blob stream checks its kind and size allowance on the retained file
descriptor before payload reads. Metadata reads keep their independent
allocation bound. Both paths check the remaining total allowance before
reading a body. Every success receipt satisfies blob, metadata and total
payload limits. The total counts verified payload bytes, not physical I/O.
The scan timeout is checked between operations and streamed chunks; it does
not interrupt a blocking filesystem call. Inherited runtime budgets may stop
work earlier. Revalidation is an observation, not a lock against later writes.
No success receipt is emitted before all checks and node shutdown complete.
Exit 0: complete scoped audit; 2: invalid input, incomplete audit, or output error.";

#[derive(Debug)]
struct Options {
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
    expected_generation: Option<u64>,
    expected_head: Option<RepositoryAuthorityHeadId>,
    objects_only: bool,
    max_edges: usize,
    limits: Limits,
}

#[derive(Clone, Copy, Debug)]
struct Limits {
    objects: usize,
    bytes: u64,
    object_bytes: u64,
    blob_bytes: Option<u64>,
    seconds: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            objects: 100_000,
            bytes: 512 * MIB,
            object_bytes: 32 * MIB,
            blob_bytes: None,
            seconds: 300,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    Limit(&'static str),
    /// A size above one of the limits, in words, with the options that suffice.
    Size {
        limit: &'static str,
        detail: String,
    },
    Deadline,
    Source(String),
    Object {
        oid: GitOid,
        detail: String,
    },
    Generation {
        expected: u64,
        observed: u64,
    },
    ExpectedHead,
    SnapshotChanged,
    Graph(GraphRefusal),
    NodeGraph(String),
}

impl Display for Refusal {
    fn fmt(&self, out: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Limit(field) => write!(out, "audit_limit_exceeded: {field}"),
            Self::Size { limit, detail } => {
                write!(out, "audit_limit_exceeded: {limit}: {detail}")
            }
            Self::Deadline => out.write_str("audit_deadline_exceeded"),
            Self::Source(detail) => write!(out, "authority_read_failed: {detail}"),
            Self::Object { oid, detail } => write!(out, "object_read_failed: {oid}: {detail}"),
            Self::Generation { expected, observed } => write!(
                out,
                "authority_generation_mismatch: expected {expected}, observed {observed}"
            ),
            Self::ExpectedHead => {
                out.write_str("authority_head_mismatch: expected snapshot is not current")
            }
            Self::SnapshotChanged => out.write_str("authority_snapshot_changed: restart the audit"),
            Self::Graph(error) => Display::fmt(error, out),
            Self::NodeGraph(detail) => write!(out, "node_graph_audit_failed: {detail}"),
        }
    }
}

impl std::error::Error for Refusal {}

#[derive(Debug, PartialEq, Eq)]
struct Report {
    head: RepositoryAuthorityHeadId,
    generation: u64,
    closure_root: String,
    references: usize,
    objects: usize,
    payload_bytes: u64,
    graph: Option<GraphReport>,
}

fn positive(text: &str, maximum: u64, field: &str) -> Result<u64, String> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("{field} requires a positive decimal integer"));
    }
    text.parse::<u64>()
        .ok()
        .filter(|value| *value > 0 && *value <= maximum)
        .ok_or_else(|| format!("{field} must be in 1..={maximum}"))
}

pub fn parse_head(text: &str) -> Result<RepositoryAuthorityHeadId, String> {
    let (algorithm, digest) = text
        .strip_prefix("alg:")
        .and_then(|value| value.split_once(':'))
        .ok_or("expected an algorithm-qualified snapshot_token")?;
    if algorithm.starts_with('0') {
        return Err("snapshot algorithm must be canonical positive decimal".into());
    }
    let code = positive(algorithm, u64::from(u16::MAX), "snapshot algorithm")?;
    let algorithm =
        DigestAlgorithmId::try_new(u16::try_from(code).map_err(|_| "snapshot algorithm overflow")?)
            .map_err(|_| "invalid snapshot algorithm")?;
    if digest.is_empty()
        || digest.len() > 128
        || digest.len() % 2 != 0
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("snapshot digest must be bounded lowercase hex".into());
    }
    let nibble = |byte: u8| {
        if byte <= b'9' {
            byte - b'0'
        } else {
            byte - b'a' + 10
        }
    };
    let bytes = digest
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| 16 * nibble(pair[0]) + nibble(pair[1]))
        .collect::<Vec<_>>();
    let digest = DigestBytes::try_new(&bytes).map_err(|_| "invalid snapshot digest width")?;
    Ok(RepositoryAuthorityHeadId::from_digest(
        algorithm,
        CANONICAL_CODEC_VERSION,
        digest,
    ))
}

pub fn head_token(head: RepositoryAuthorityHeadId) -> String {
    let id = head.as_internal_object_id();
    let digest = id
        .digest()
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("alg:{}:{digest}", id.algorithm().code_point())
}

fn parse(args: &[String]) -> Result<Options, String> {
    if args.len() < 4
        || args.len() > 22
        || args.iter().any(|arg| arg.len() > 8192)
        || args.iter().map(String::len).sum::<usize>() > 32768
        || args[0].is_empty()
    {
        return Err(USAGE.into());
    }
    let mut trusted = None;
    let mut format = None;
    let mut generation = None;
    let mut head = None;
    let mut objects = None;
    let mut bytes = None;
    let mut object_bytes = None;
    let mut blob_bytes = None;
    let mut seconds = None;
    let mut objects_only = None;
    let mut edges = None;
    let mut cursor = 3;
    while let Some(flag) = args.get(cursor) {
        cursor += 1;
        if flag == "--trusted-local" {
            set_once(&mut trusted, true, flag)?;
            continue;
        }
        if flag == "--objects-only" {
            set_once(&mut objects_only, true, flag)?;
            continue;
        }
        let value = args
            .get(cursor)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        cursor += 1;
        match flag.as_str() {
            "--object-format" => {
                let value = match value.as_str() {
                    "sha1" => GitHashAlgorithm::Sha1,
                    "sha256" => GitHashAlgorithm::Sha256,
                    _ => return Err("object format must be sha1 or sha256".into()),
                };
                set_once(&mut format, value, flag)?;
            }
            "--expected-generation" => {
                set_once(&mut generation, positive(value, u64::MAX, flag)?, flag)?;
            }
            "--expected-head" => set_once(&mut head, parse_head(value)?, flag)?,
            "--max-objects" => set_once(
                &mut objects,
                positive(value, MAX_OBJECTS as u64, flag)? as usize,
                flag,
            )?,
            "--max-bytes" => set_once(&mut bytes, positive(value, MAX_BYTES, flag)?, flag)?,
            "--max-object-bytes" => {
                set_once(
                    &mut object_bytes,
                    positive(value, MAX_METADATA_BYTES, flag)?,
                    flag,
                )?;
            }
            "--max-blob-bytes" => {
                set_once(&mut blob_bytes, positive(value, MAX_BYTES, flag)?, flag)?;
            }
            "--timeout-secs" => set_once(
                &mut seconds,
                positive(value, MAX_HISTORY_COMMAND_TIME.as_secs(), flag)?,
                flag,
            )?,
            "--max-edges" => set_once(
                &mut edges,
                positive(value, MAX_EDGES as u64, flag)? as usize,
                flag,
            )?,
            _ => return Err(format!("unsupported fsck option: {flag}")),
        }
    }
    if trusted != Some(true) {
        return Err(
            "fsck requires --trusted-local and authorization to inspect the entire repository"
                .into(),
        );
    }
    if objects_only.is_some() && edges.is_some() {
        return Err("--max-edges cannot be combined with --objects-only".into());
    }
    let defaults = Limits::default();
    Ok(Options {
        storage: PathBuf::from(&args[0]),
        tenant: TenantId::from_hex(&args[1]).map_err(|error| error.to_string())?,
        repository: RepositoryId::from_hex(&args[2]).map_err(|error| error.to_string())?,
        format: format.unwrap_or(GitHashAlgorithm::Sha1),
        expected_generation: generation,
        expected_head: head,
        objects_only: objects_only.unwrap_or(false),
        max_edges: edges.unwrap_or(GraphLimits::default().max_edges),
        limits: Limits {
            objects: objects.unwrap_or(defaults.objects),
            bytes: bytes.unwrap_or(defaults.bytes),
            object_bytes: object_bytes.unwrap_or(defaults.object_bytes),
            blob_bytes,
            seconds: seconds.unwrap_or(defaults.seconds),
        },
    })
}

impl Limits {
    /// The options that a complete audit of objects with these sizes needs.
    fn sufficient(&self, sizes: &SelectionSizes) -> String {
        sufficient_options(&[
            SizeOption {
                flag: "--max-blob-bytes",
                set: self.blob_bytes.unwrap_or(self.object_bytes),
                most: MAX_BYTES,
                needed: sizes.largest_blob,
            },
            SizeOption {
                flag: "--max-object-bytes",
                set: self.object_bytes,
                most: MAX_METADATA_BYTES,
                needed: sizes.largest_metadata,
            },
            SizeOption {
                flag: "--max-bytes",
                set: self.bytes,
                most: MAX_BYTES,
                needed: sizes.payload_bytes,
            },
        ])
    }
}

fn graph_error(error: GraphAuditRefusal, limits: &Limits) -> Refusal {
    match error {
        GraphAuditRefusal::ObjectOverLimit {
            object,
            blob,
            selection,
        } => {
            // Without the sizes of all objects, this object is all that is known.
            let sizes = selection.unwrap_or_else(|| {
                let mut sizes = SelectionSizes::default();
                if blob {
                    sizes.largest_blob = object.payload_bytes;
                } else {
                    sizes.largest_metadata = object.payload_bytes;
                }
                sizes
            });
            Refusal::Size {
                limit: if blob {
                    "max-blob-bytes"
                } else {
                    "max-object-bytes"
                },
                detail: format!("{object}; {}", limits.sufficient(&sizes)),
            }
        }
        GraphAuditRefusal::PayloadOverLimit { maximum, selection } => {
            selection.map_or(Refusal::Limit("max-bytes"), |sizes| Refusal::Size {
                limit: "max-bytes",
                detail: format!(
                    "the selected objects have {} bytes in total; the limit is {maximum}; {}",
                    sizes.payload_bytes,
                    limits.sufficient(&sizes)
                ),
            })
        }
        GraphAuditRefusal::Graph(GraphRefusal::Limit("objects")) => Refusal::Limit("max-objects"),
        GraphAuditRefusal::Graph(GraphRefusal::Limit("object bytes")) => {
            Refusal::Limit("max-object-bytes")
        }
        GraphAuditRefusal::Graph(GraphRefusal::Limit("blob bytes")) => {
            Refusal::Limit("max-blob-bytes")
        }
        GraphAuditRefusal::Graph(GraphRefusal::Limit("payload bytes")) => {
            Refusal::Limit("max-bytes")
        }
        GraphAuditRefusal::Graph(GraphRefusal::Limit("edges")) => Refusal::Size {
            limit: "max-edges",
            detail: format!(
                "there are too many links between the objects (tree entries, parents and tag targets); --max-edges sets this limit, at most {MAX_EDGES}"
            ),
        },
        GraphAuditRefusal::Graph(error) => Refusal::Graph(error),
        GraphAuditRefusal::ExpectedHead => Refusal::ExpectedHead,
        GraphAuditRefusal::ExpectedGeneration { expected, observed } => {
            Refusal::Generation { expected, observed }
        }
        GraphAuditRefusal::Object { oid, cause } => Refusal::Object {
            oid,
            detail: cause.to_string(),
        },
        GraphAuditRefusal::SnapshotChanged => Refusal::SnapshotChanged,
        GraphAuditRefusal::Deadline => Refusal::Deadline,
        other => Refusal::NodeGraph(other.to_string()),
    }
}

fn audit_query(options: &Options) -> Result<GraphAuditQuery, Refusal> {
    Ok(GraphAuditQuery {
        expected_head: options.expected_head,
        expected_generation: options
            .expected_generation
            .map(HeadGeneration::try_new)
            .transpose()
            .map_err(|_| Refusal::Limit("expected generation"))?,
        limits: GraphLimits {
            max_objects: options.limits.objects,
            max_references: MAX_REFERENCES,
            max_edges: options.max_edges,
            max_object_bytes: usize::try_from(options.limits.object_bytes)
                .map_err(|_| Refusal::Limit("max-object-bytes"))?,
            max_payload_bytes: options.limits.bytes,
        },
        max_blob_bytes: options.limits.blob_bytes,
        timeout: Duration::from_secs(options.limits.seconds),
    })
}

fn inspect(node: &OneNode, options: &Options) -> Result<Report, Refusal> {
    let query = audit_query(options)?;
    let request = fgit_cli::command_request_context(node);
    if options.objects_only {
        let report = node
            .runtime()
            .block_on(node.audit_selected_object_integrity_local_in(&request, query))
            .map_err(|error| graph_error(error, &options.limits))?;
        return Ok(Report {
            head: report.head(),
            generation: report.generation().get(),
            closure_root: report.closure_root().to_string(),
            references: report.references(),
            objects: report.objects(),
            payload_bytes: report.payload_bytes(),
            graph: None,
        });
    }
    let report = node
        .runtime()
        .block_on(node.audit_selected_object_graph_local_in(&request, query))
        .map_err(|error| graph_error(error, &options.limits))?;
    let graph = *report.graph();
    Ok(Report {
        head: report.head(),
        generation: report.generation().get(),
        closure_root: report.closure_root().to_string(),
        references: graph.references,
        objects: graph.objects,
        payload_bytes: graph.payload_bytes,
        graph: Some(graph),
    })
}

fn node_config(options: &Options) -> Result<NodeConfig, String> {
    Ok(
        NodeConfig::new(options.storage.clone(), options.tenant, options.repository)
            .with_object_format(options.format)
            .with_max_object_bytes(options.limits.object_bytes)
            // The query's limits decide which payloads are read. A stored file is a
            // little larger than its payload, so the same limit on files would
            // refuse a payload of exactly the allowed size, and could not name it.
            .with_selected_pack_blob_limit(
                usize::try_from(MAX_BYTES)
                    .map_err(|_| "fsck needs a target with 64-bit addresses")?,
            ),
    )
}

pub fn run(args: &[String]) -> Result<u8, String> {
    if args == ["--help"] {
        emit(&mut std::io::stdout().lock(), USAGE)?;
        return Ok(0);
    }
    let options = parse(args)?;
    let mut node = OneNode::open_existing(node_config(&options)?).map_err(|error| match error {
        fgit_node::NodeRefusal::AuthorityHeadAbsent => {
            if !options.storage.exists() {
                format!(
                    "cannot open fsck node: storage directory {} does not exist; check the path or run 'fg init {} {} {}' first",
                    options.storage.display(),
                    options.storage.display(),
                    options.tenant,
                    options.repository
                )
            } else {
                format!(
                    "cannot open fsck node: no initialized repository {} was found in store {}; check the tenant and repository IDs or run 'fg init' if this is a new store",
                    options.repository,
                    options.storage.display()
                )
            }
        }
        other => format!("cannot open fsck node: {other}"),
    })?;
    let result = node
        .bring_into_service_at_current_head()
        .map(|_| ())
        .map_err(|error| Refusal::Source(error.to_string()))
        .and_then(|()| inspect(&node, &options));
    let cleanup = node.shutdown().err().map(|error| error.to_string());
    finish(&mut std::io::stdout().lock(), &options, result, cleanup)
}

fn emit(output: &mut impl Write, text: &str) -> Result<(), String> {
    writeln!(output, "{text}")
        .and_then(|()| output.flush())
        .map_err(|error| format!("fsck receipt output incomplete: {error}"))
}

fn graph_receipt(options: &Options, report: &Report) -> Result<String, String> {
    match report.graph {
        None if options.objects_only => Ok(concat!(
            "\"object_graph_verified\":false,\"graph_profile\":null,",
            "\"local_edges_verified\":null,\"external_gitlinks\":null,\"graph_acyclic\":null"
        )
        .into()),
        Some(graph)
            if !options.objects_only
                && graph.objects == report.objects
                && graph.references == report.references
                && graph.payload_bytes == report.payload_bytes =>
        {
            Ok(format!(
                concat!(
                    "\"object_graph_verified\":true,\"graph_profile\":\"native-closure-v1\",",
                    "\"local_edges_verified\":{},\"external_gitlinks\":{},\"graph_acyclic\":true"
                ),
                graph.local_edges, graph.external_gitlinks
            ))
        }
        _ => Err(
            "no complete integrity report returned; graph profile or accounting mismatch".into(),
        ),
    }
}

pub struct AuditEvidenceInput<'a> {
    pub(super) claim_id: &'static str,
    pub(super) claim_scope: &'static str,
    pub(super) tenant: TenantId,
    pub(super) repository: RepositoryId,
    pub(super) format: GitHashAlgorithm,
    pub(super) head: RepositoryAuthorityHeadId,
    pub(super) closure_root: &'a str,
    pub(super) selection_strata: &'static str,
    pub(super) exact_window: &'a str,
}

pub fn audit_evidence_receipt(
    input: &AuditEvidenceInput<'_>,
) -> Result<(ClaimRank, EvidenceRecordId), String> {
    let claim_id =
        ClaimText::parse("claim_id", input.claim_id).map_err(|error| error.to_string())?;
    let claim_scope =
        ClaimText::parse("claim_scope", input.claim_scope).map_err(|error| error.to_string())?;
    let evidence_ref =
        ClaimText::parse("evidence_ref", input.exact_window).map_err(|error| error.to_string())?;
    let justified = JustifiedClaim::new(
        Claim::<BoundedModel>::new(claim_id, claim_scope),
        Evidence::<BoundedModel>::new(evidence_ref),
    );
    validate_justification(justified.claim().rank(), justified.evidence().rank())
        .map_err(|error| error.to_string())?;

    let text = |field: &'static str, value: &str| {
        EvidenceText::parse(field, value).map_err(|error| error.to_string())
    };
    let head_internal = input.head.as_internal_object_id();
    let head_digest = Digest::new(head_internal.algorithm(), *head_internal.digest());
    let mut closure_preimage = b"frankengit/audit-closure-root/v1\0".to_vec();
    closure_preimage.extend_from_slice(input.closure_root.as_bytes());
    let closure_digest = Digest::new(
        DigestAlgorithm::Sha256.id(),
        DigestBytes::try_new(&sha256_digest(&closure_preimage))
            .map_err(|error| error.to_string())?,
    );

    let context = EvidenceContext::new(
        vec![
            text("source_input", &format!("tenant:{}", input.tenant))?,
            text("source_input", &format!("repository:{}", input.repository))?,
            text("source_input", &format!("head:{}", head_token(input.head)))?,
            text("source_input", &format!("format:{}", input.format.as_str()))?,
        ],
        text(
            "implementation",
            concat!("fgit-cli/", env!("CARGO_PKG_VERSION")),
        )?,
        text(
            "toolchain",
            fgit_cli::pinned_toolchain::pinned_toolchain_channel(),
        )?,
        text("selection_strata", input.selection_strata)?,
        text("exact_window", input.exact_window)?,
        text("policy_regime", "trusted-local-v1")?,
        vec![
            text("assumption", "trusted-local-operator")?,
            text("assumption", "head-revalidated")?,
        ],
        text("verifier_class", "local-deterministic-v1")?,
        vec![
            EvidenceArtifact::new(text("artifact_location", "authority_head")?, head_digest),
            EvidenceArtifact::new(
                text("artifact_location", "selected_closure_root")?,
                closure_digest,
            ),
        ],
        text("deterministic_fallback", "refuse-incomplete-audit")?,
        ReplayCompleteness::VerifiableIfSupplied,
        None,
    )
    .map_err(|error| error.to_string())?;

    let body = EvidenceRecordBody::new(
        text("claim_id", input.claim_id)?,
        text("claim_scope", input.claim_scope)?,
        justified.claim().rank(),
        justified.evidence().rank(),
        context,
    )
    .map_err(|error| error.to_string())?;
    let record = EvidenceRecord::new(body).map_err(|error| error.to_string())?;
    record
        .verify(DecodeLimits::DEFAULT)
        .map_err(|error| error.to_string())?;
    Ok((justified.claim().rank(), record.id()))
}

fn finish(
    output: &mut impl Write,
    options: &Options,
    result: Result<Report, Refusal>,
    cleanup: Option<String>,
) -> Result<u8, String> {
    match (result, cleanup) {
        (Ok(report), None) => {
            let graph = graph_receipt(options, &report)?;
            let exact_window = format!(
                "generation:{}:refs:{}:objects:{}:bytes:{}",
                report.generation, report.references, report.objects, report.payload_bytes
            );
            let (claim_rank, evidence_record_id) = audit_evidence_receipt(&AuditEvidenceInput {
                claim_id: if options.objects_only {
                    "CLM-FSCK-OBJECTS-ONLY-V1"
                } else {
                    "CLM-FSCK-OBJECT-GRAPH-V1"
                },
                claim_scope: "authority_selected_objects",
                tenant: options.tenant,
                repository: options.repository,
                format: options.format,
                head: report.head,
                closure_root: &report.closure_root,
                selection_strata: if options.objects_only {
                    "scope:authority_selected_objects:objects_only"
                } else {
                    "scope:authority_selected_objects:native_closure_v1"
                },
                exact_window: &exact_window,
            })?;
            emit(
                output,
                &format!(
                    concat!(
                        "{{\"type\":\"repository_fsck\",\"schema_version\":1,",
                        "\"tenant_id\":{},\"repository_id\":{},\"object_format\":{},",
                        "\"authority_generation\":{},\"references_checked\":{},\"objects_verified\":{},",
                        "\"payload_bytes_verified\":{},\"authority_head\":{},\"snapshot_token\":{},",
                        "\"selected_closure_root\":{},\"scope\":\"authority_selected_objects\",",
                        "\"claim_rank\":{},\"evidence_record_id\":{},",
                        "\"complete\":true,{},\"head_revalidated\":true,",
                        "\"physical_orphans_scanned\":false,\"repository_changed\":false,\"node_closed\":true}}"
                    ),
                    quote(&options.tenant.to_string()),
                    quote(&options.repository.to_string()),
                    quote(options.format.as_str()),
                    report.generation,
                    report.references,
                    report.objects,
                    report.payload_bytes,
                    quote(&report.head.to_string()),
                    quote(&head_token(report.head)),
                    quote(&report.closure_root),
                    quote(claim_rank.token()),
                    quote(&evidence_record_id.to_string()),
                    graph
                ),
            )?;
            Ok(0)
        }
        (result, cleanup) => {
            let check = result
                .err()
                .map_or_else(String::new, |error| format!("; audit: {error}"));
            let close = cleanup.map_or_else(String::new, |error| format!("; shutdown: {error}"));
            Err(format!(
                "no complete integrity report returned{check}{close}"
            ))
        }
    }
}

#[cfg(test)]
mod tests;
