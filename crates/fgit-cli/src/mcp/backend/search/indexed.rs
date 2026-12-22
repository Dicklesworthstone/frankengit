//! Complete, pinned pages over existing immutable lexical/path index owners.
//! Every host retains its independently checked source-read authority.
mod input;
#[cfg(test)]
mod integration_tests;
mod output;
#[cfg(test)]
mod tests;

#[cfg(test)]
use super::Options;
use super::{
    NodeTools, Object, Tool, ToolError, Value, head, hex, json, mutations, object, require_fields,
    string, text, unhex,
};

pub(in super::super) const NAME: &str = "frankengit_source_search_index";
const MAX_RESULT_BYTES: usize = 1024 * 1024;
const MAX_PAGE: u64 = 100;
const MAX_WORK: u64 = 16 * 1024 * 1024;
const DEFAULT_PAYLOAD: u64 = 8 * 1024 * 1024;
const MAX_PAYLOAD: u64 = fgit_node::source_retrieval::current_index::MAX_INDEX_BYTES as u64;

pub(super) fn tool() -> Tool {
    Tool {
        name: NAME,
        description: "Read persisted native content or path indexes under a source-read grant. Default AND matches page in raw path order; ranked:true explicitly selects ANY-term coverage/rarity top-k in revalidated mode with no document cursor. Sponsored calls require a current canonical source-read credential. Repeat or continue with original source and exact index pins. Current source and original index provenance remain distinct. Result completeness and omitted-file coverage are separate. Missing, stale, corrupt or over-budget indexes refuse; no implicit build or refresh.",
        schema: input::schema(),
    }
}

pub(super) fn call(backend: &NodeTools, args: &Object) -> Result<Value, ToolError> {
    if !backend.options.reads.source() {
        return Err(ToolError::invalid("tool_not_granted"));
    }
    // A configured agent must retain this invocation's verified SOURCE_READ
    // request. Direct dispatch cannot borrow the ordinary host's authority or
    // reuse a completed response reservation, even with valid index pins.
    let read = backend.source_read_context()?;
    let mut query = input::parse(args, backend.options.format)?;
    let document = fgit_node::source_index_json(
        &backend.node,
        &read,
        std::mem::take(&mut query.fields),
        MAX_RESULT_BYTES,
    )
    .map_err(refusal)?;
    output::decode(
        &document,
        &query,
        &output::Scope {
            tenant: backend.options.tenant.to_string(),
            repository: backend.options.repository.to_string(),
            incarnation: backend.node.repository_incarnation_id().to_string(),
            format: backend.options.format,
        },
    )
}

fn refusal(code: &'static str) -> ToolError {
    let invalid = code.starts_with("invalid_")
        || code.starts_with("unknown_")
        || code.starts_with("unsupported_")
        || matches!(
            code,
            "tool_not_granted"
                | "missing_index_field"
                | "duplicate_field"
                | "object_format_mismatch"
                | "incomplete_index_generation"
                | "index_continuation_requires_pins"
        );
    if invalid {
        ToolError::invalid(code)
    } else {
        ToolError::failed(code)
    }
}
