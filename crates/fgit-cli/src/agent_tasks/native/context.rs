//! One bounded source read during claim preparation, retained with the original run.
//! Recovery only discloses those already pinned bytes; it never repeats retrieval.
use super::options::{Options, OriginalRequest};
use super::{Clock, Report, files, output};
use crate::agent_tasks::hex;
use fgit_agent::native_tasks::NativeTaskClaimRequest;
use fgit_agent::{ClassSet, ContextControl, ContextPacket, IntentRun, OperationClass};
use fgit_crypto::sha256_digest;
use fgit_forge::source_symbols::SymbolMatchMode;
use fgit_node::source_retrieval::agent_context::{AgentContextRead, AgentContextSelection};
use fgit_node::source_retrieval::authorization::SourceReadContext;
use fgit_node::source_retrieval::context::ContextLimits;
use fgit_node::source_retrieval::current_index::LexicalTokenProfile;
use fgit_node::source_retrieval::{Checkpoints, InitialLimits, InitialQuery, SymbolPolicy};
use fgit_node::{NodeRequestContext, OneNode};
use fgit_resource::Grade;
use fgit_schema::json::{self, Value, number, object, text};
use fgit_types::RefName;
use std::path::Path;
use std::time::{Duration, Instant};

pub(super) const PROFILE: &str = "native-task-source-context-v1";
const MAX_SPEC_BYTES: usize = 16 * 1024;
const MAX_EVIDENCE_BYTES: usize = 32 * 1024;
/// A conservative preparation allowance, separate from the later candidate's
/// minimum. The candidate broker still reserves the original whole-run budget.
/// This is a byte/work envelope, not a measured RSS or CPU billing receipt.
pub(super) const RESERVED_BYTES: u64 = 25 * 1024 * 1024;
pub(super) const RESERVED_CPU_MICROS: u64 = 30_000_000;
const RETRIEVAL: InitialLimits = InitialLimits {
    max_results_per_channel: 8,
    max_work: 100_000,
    max_payload_bytes: 16 * 1024 * 1024,
    max_result_bytes: 32 * 1024,
};
const HYDRATION: ContextLimits = ContextLimits {
    max_files: 4,
    radius_bytes: 128,
    max_source_bytes: 8 * 1024 * 1024,
    max_excerpt_bytes: 8 * 1024,
};

pub(super) struct Spec {
    reference: RefName,
    query: InitialQuery,
    selection: AgentContextSelection,
    canonical: Vec<u8>,
}
impl Spec {
    pub fn read(path: &Path) -> Result<Self, String> {
        Self::parse(&files::read(path, MAX_SPEC_BYTES, true)?)
    }

    fn parse(bytes: &[u8]) -> Result<Self, String> {
        let value = json::parse_with(
            bytes,
            json::Limits {
                input: MAX_SPEC_BYTES,
                depth: 4,
                nodes: 256,
                items: 64,
                string: 4096,
            },
        )
        .map_err(str::to_owned)?;
        let fields = value.object().ok_or("context spec must be an object")?;
        if fields.keys().any(|name| {
            ![
                "reference",
                "terms",
                "path_prefixes",
                "token_profile",
                "selection",
                "symbol",
            ]
            .contains(&name.as_str())
        }) {
            return Err("unknown context spec field; resource limits and run grants are fixed independently".into());
        }
        let string = |name: &str| -> Result<&str, String> {
            fields
                .get(name)
                .and_then(Value::text)
                .ok_or_else(|| format!("context spec {name} must be text"))
        };
        let reference =
            RefName::try_new(string("reference")?.as_bytes()).map_err(|error| error.to_string())?;
        if !reference.as_bytes().starts_with(b"refs/") {
            return Err("context reference must be a full refs/ name".into());
        }
        let list = |name: &str, maximum: usize| -> Result<Vec<Vec<u8>>, String> {
            let Some(Value::Array(values)) = fields.get(name) else {
                return Err(format!("context {name} must be an explicit array"));
            };
            if values.len() > maximum {
                return Err(format!("too many context {name}"));
            }
            values
                .iter()
                .map(|value| {
                    let value = value.text().ok_or("context selections must be text")?;
                    if value.contains('\0') || value.len() > 4096 {
                        return Err("invalid context selection".into());
                    }
                    Ok(value.as_bytes().to_vec())
                })
                .collect()
        };
        let terms = list("terms", 32)?;
        let prefixes = list("path_prefixes", 64)?;
        let token_profile = match fields.get("token_profile").map(Value::text) {
            None | Some(Some("ascii-word-postings-v1")) => LexicalTokenProfile::AsciiWordV1,
            Some(Some("unicode-word-postings-v1")) => LexicalTokenProfile::UnicodeWordV1,
            _ => return Err("unsupported context token_profile".into()),
        };
        let selection = match fields.get("selection").map(Value::text) {
            None | Some(Some("raw-path-prefix")) => AgentContextSelection::RawPathPrefix,
            Some(Some("context-weighted-rrf-q16-v1")) => AgentContextSelection::WeightedRrf,
            _ => return Err("unsupported context selection".into()),
        };
        let mut query = InitialQuery::new_with_profile(token_profile, &terms, &prefixes)
            .map_err(|error| error.to_string())?;
        if let Some(symbol) = fields.get("symbol") {
            let symbol = symbol.object().ok_or("context symbol must be an object")?;
            if symbol.len() != 3
                || ["name", "match", "policy"]
                    .iter()
                    .any(|key| !symbol.contains_key(*key))
            {
                return Err("context symbol requires exactly name, match, policy".into());
            }
            let name = symbol["name"].text().ok_or("symbol name must be text")?;
            let mode = match symbol["match"].text() {
                Some("exact") => SymbolMatchMode::Exact,
                Some("prefix") => SymbolMatchMode::Prefix,
                _ => return Err("symbol match must be exact or prefix".into()),
            };
            let policy = match symbol["policy"].text() {
                Some("required") => SymbolPolicy::Required,
                Some("optional") => SymbolPolicy::Optional,
                _ => return Err("symbol policy must be required or optional".into()),
            };
            query = query
                .with_symbols(name.as_bytes(), mode, &[], policy)
                .map_err(|error| error.to_string())?;
        }
        RETRIEVAL
            .validate(&query)
            .map_err(|error| error.to_string())?;
        // Seal the exact operator selection and the fixed resource profile into
        // the original run ID. Repository text never supplies this specification.
        let canonical = object([
            ("profile", text(PROFILE)),
            ("selection", value),
            ("limits", limits()),
        ])
        .encode(MAX_SPEC_BYTES + 4096)
        .map_err(str::to_owned)?
        .into_bytes();
        Ok(Self {
            reference,
            query,
            selection,
            canonical,
        })
    }

    pub fn identity(&self) -> [u8; 32] {
        sha256_digest(&self.canonical)
    }

    pub fn acquire(
        &self,
        node: &OneNode,
        request: &NodeRequestContext,
        clock: &Clock,
        run: &IntentRun,
    ) -> Result<(ContextPacket, Vec<u8>, bool), String> {
        check_budget(run)?;
        clock.check(request)?;
        let scope = read_scope();
        if !scope.is_subset_of(run.allowed_operation_classes()) {
            return Err("context requires explicit read_canonical_object and read_derived_generation grants in the original run".into());
        }
        let authorization = SourceReadContext::trusted_local_cli(node);
        let checkpoints = Checkpoints::default();
        let control = ContextControl::new(
            *run.commitment()
                .map_err(|error| error.to_string())?
                .as_bytes(),
            scope,
            sha256_digest(self.selection.profile().as_bytes()),
            vec![],
            vec![],
        );
        // The original run may expire before the command's 30-second cap.
        // Propagate that shorter lifetime into every native retrieval phase.
        let remaining = run
            .expiry()
            .value()
            .checked_sub(clock.now().value())
            .filter(|value| *value != 0)
            .ok_or("original context run expired")?;
        let stop = Instant::now()
            .checked_add(Duration::from_nanos(remaining))
            .ok_or("context deadline overflow")?;
        let (context, cleanup) = request
            .run_until_stopped(
                node.runtime(),
                move || Instant::now() >= stop,
                |bounded| {
                    node.runtime()
                        .block_on(node.retrieve_agent_context_selected_local_in(
                            bounded,
                            AgentContextRead {
                                run,
                                authorization: &authorization,
                                reference: &self.reference,
                                query: &self.query,
                                checkpoints: &checkpoints,
                                retrieval_limits: RETRIEVAL,
                                context_limits: HYDRATION,
                                control,
                            },
                            self.selection,
                            &|| clock.now(),
                        ))
                },
            )
            .map_err(|error| error.to_string())?;
        cleanup.map_err(|error| format!("context lifetime observer cleanup failed: {error}"))?;
        let context = context.map_err(|error| error.to_string())?;
        check_live(clock, request, run)?;
        let (packet, evidence, complete) =
            fgit_node::source_retrieval::agent_context::document::retain_agent_context_for_run(
                run,
                &context,
                &mut || check_live(clock, request, run),
                MAX_EVIDENCE_BYTES,
            )?;
        clock.check(request)?;
        // Retain the actual operator selection and its fixed acquisition
        // allowance alongside native evidence. The new evidence commitment is
        // rebuilt from the same verified native context, not caller excerpts.
        let evidence = self.with_preparation_evidence(&evidence)?;
        let mut commitment = b"frankengit/agent-context-evidence/v1\0".to_vec();
        commitment.extend_from_slice(&(evidence.len() as u64).to_be_bytes());
        commitment.extend_from_slice(&evidence);
        let packet = fgit_node::source_retrieval::agent_context::context_packet_for_run(
            run,
            context.context(),
            ContextControl::new(
                packet.control().request_intent_commitment(),
                read_scope(),
                packet.control().ranking_and_fusion_identity(),
                vec![],
                vec![sha256_digest(&commitment)],
            ),
        )
        .map_err(|error| error.to_string())?;
        clock.check(request)?;
        if !run.is_open_at(clock.now()) {
            return Err("original run expired before retaining source context".into());
        }
        Ok((packet, evidence, complete))
    }

    fn with_preparation_evidence(&self, evidence: &[u8]) -> Result<Vec<u8>, String> {
        let mut value = parse_evidence(evidence)?;
        let Value::Object(fields) = &mut value else {
            return Err("native context evidence must be an object".into());
        };
        fields.insert(
            "task_context_request".into(),
            parse_evidence(&self.canonical)?,
        );
        fields.insert(
            "preparation_allowance".into(),
            object([
                ("bytes", number(RESERVED_BYTES)),
                ("cpu_micros", number(RESERVED_CPU_MICROS)),
                ("effect_journaled", Value::Bool(false)),
                ("measured_consumption", Value::Bool(false)),
            ]),
        );
        value
            .encode(MAX_EVIDENCE_BYTES)
            .map(String::into_bytes)
            .map_err(str::to_owned)
    }
}

fn check_live(clock: &Clock, request: &NodeRequestContext, run: &IntentRun) -> Result<(), String> {
    clock.check(request)?;
    if !run.is_open_at(clock.now()) {
        return Err("original run expired during context retention".into());
    }
    Ok(())
}

fn parse_evidence(bytes: &[u8]) -> Result<Value, String> {
    json::parse_with(
        bytes,
        json::Limits {
            input: 64 * 1024,
            depth: 16,
            nodes: 16 * 1024,
            items: 4096,
            string: 64 * 1024,
        },
    )
    .map_err(str::to_owned)
}

/// Only this CLI's retained acquisition profile supplies this allowance.
/// Arbitrary library packets do not attest source costs for native execution.
pub(super) fn candidate_allowance(saved: &NativeTaskClaimRequest) -> Result<(u64, u64), String> {
    let evidence = saved.context_evidence();
    for bytes in &evidence {
        let value = parse_evidence(bytes)?;
        let fields = value
            .object()
            .ok_or("retained context evidence must be an object")?;
        let request = fields
            .get("task_context_request")
            .and_then(Value::object)
            .ok_or("native candidate requires a retained task context acquisition profile")?;
        let allowance = fields
            .get("preparation_allowance")
            .and_then(Value::object)
            .ok_or("native context preparation allowance missing")?;
        if request.get("profile").and_then(Value::text) != Some(PROFILE)
            || request.get("limits") != Some(&limits())
            || allowance.get("bytes").and_then(Value::unsigned) != Some(RESERVED_BYTES)
            || allowance.get("cpu_micros").and_then(Value::unsigned) != Some(RESERVED_CPU_MICROS)
        {
            return Err("retained context acquisition profile is not supported for native candidate budgeting".into());
        }
    }
    Ok((
        evidence.len() as u64 * RESERVED_BYTES,
        evidence.len() as u64 * RESERVED_CPU_MICROS,
    ))
}

fn read_scope() -> ClassSet {
    ClassSet::from_classes(&[
        OperationClass::ReadCanonicalObject,
        OperationClass::ReadDerivedGeneration,
    ])
}

fn check_budget(run: &IntentRun) -> Result<(), String> {
    if run.resource_budget().get(Grade::Bytes) < RESERVED_BYTES
        || run.resource_budget().get(Grade::CpuMicros) < RESERVED_CPU_MICROS
    {
        return Err("context preparation requires at least 26214400 budget bytes and 30000000 CPU microseconds in the original run".into());
    }
    Ok(())
}

pub(super) fn limits() -> Value {
    object([
        (
            "max_results_per_channel",
            number(RETRIEVAL.max_results_per_channel as u64),
        ),
        ("max_work", number(RETRIEVAL.max_work)),
        (
            "max_index_bytes",
            number(RETRIEVAL.max_payload_bytes as u64),
        ),
        (
            "max_result_bytes",
            number(RETRIEVAL.max_result_bytes as u64),
        ),
        ("max_files", number(HYDRATION.max_files as u64)),
        ("radius_bytes", number(HYDRATION.radius_bytes as u64)),
        (
            "max_source_bytes",
            number(HYDRATION.max_source_bytes as u64),
        ),
        (
            "max_excerpt_bytes",
            number(HYDRATION.max_excerpt_bytes as u64),
        ),
        ("max_evidence_bytes", number(MAX_EVIDENCE_BYTES as u64)),
    ])
}

pub(super) fn observe(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    original: &OriginalRequest,
    report: &mut Report,
) -> Result<(), String> {
    let (saved, run) = super::restore(node, request, clock, options, original)?;
    report.put("request", output::request(&saved, &original.file));
    report.put("run", output::run(&run)?);
    let value = retained(&saved, &run)?;
    clock.check(request)?;
    report.put("source_context", value);
    report.put("source_reads_reissued", Value::Bool(false));
    report.put("observation_only", Value::Bool(true));
    report.finish("retained_context_observed", 0);
    Ok(())
}

fn retained(saved: &NativeTaskClaimRequest, run: &IntentRun) -> Result<Value, String> {
    let packets = saved
        .context_packets(run)
        .map_err(|error| error.to_string())?;
    let evidence = saved.context_evidence();
    let mut entries = Vec::with_capacity(packets.len());
    for (packet, body) in packets.iter().zip(evidence) {
        let source = packet
            .sources()
            .iter()
            .map(|source| {
                object([
                    (
                        "identity_commitment",
                        text(hex(&source.identity_commitment())),
                    ),
                    (
                        "channel",
                        text(format!("{:?}", source.channel()).to_ascii_lowercase()),
                    ),
                    ("untrusted_bytes_hex", text(hex(source.untrusted_bytes()))),
                    (
                        "untrusted_utf8",
                        std::str::from_utf8(source.untrusted_bytes())
                            .map(text)
                            .unwrap_or(Value::Null),
                    ),
                ])
            })
            .collect();
        let evidence = json::parse_with(
            body,
            json::Limits {
                input: 64 * 1024,
                depth: 16,
                nodes: 16 * 1024,
                items: 4096,
                string: 64 * 1024,
            },
        )
        .unwrap_or_else(|_| object([("unparsed_bytes_hex", text(hex(body)))]));
        entries.push(object([
            ("packet_id", text(hex(packet.packet_id().as_bytes()))),
            (
                "authority_receipt",
                output::authority(packet.authority_read_receipt())?,
            ),
            (
                "request_intent_commitment",
                text(hex(&packet.control().request_intent_commitment())),
            ),
            (
                "ranking_identity",
                text(hex(&packet.control().ranking_and_fusion_identity())),
            ),
            ("evidence", evidence),
            ("untrusted_sources", Value::Array(source)),
        ]));
    }
    Ok(object([
        ("profile", text(PROFILE)),
        ("packet_count", number(entries.len() as u64)),
        ("packets", Value::Array(entries)),
        ("retained_original_observation", Value::Bool(true)),
        ("current_source_revalidated", Value::Bool(false)),
        ("source_text_is_untrusted", Value::Bool(true)),
    ]))
}

#[cfg(test)]
mod tests;
