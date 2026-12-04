//! Retain real retrieval evidence for an already authenticated durable run.

use super::{MAX_OUTPUT_BYTES, commitment, read_scope, render};
use crate::source_retrieval::agent_context::{AgentSourceContext, context_packet_for_run};
use fgit_agent::{ContextControl, ContextPacket, IntentRun};

/// Retains a strict, exact-generation native retrieval for its original run.
///
/// The packet's excerpt bytes remain untrusted data. The separately returned
/// bounded JSON preserves native source positions, authorization lineage,
/// ranking, coverage and omissions, and its commitment enters the packet's
/// omission field using the ordinary agent-context document encoding.
///
/// This does not acquire source authorization, create a run, refresh an old
/// source, or authorize a task claim. The caller supplies the existing run and
/// a result obtained through the native authorized retrieval boundary, then
/// retains both outputs in the same durable claim request. `live` must check
/// the original request's cancellation and run lifetime throughout this work.
pub fn retain_agent_context_for_run(
    run: &IntentRun,
    context: &AgentSourceContext,
    live: &mut impl FnMut() -> Result<(), String>,
    max_evidence_bytes: usize,
) -> Result<(ContextPacket, Vec<u8>, bool), String> {
    live()?;
    if max_evidence_bytes == 0 || max_evidence_bytes > MAX_OUTPUT_BYTES {
        return Err("agent context evidence byte bound is invalid".into());
    }
    let authority = run
        .authority_read_receipt()
        .ok_or("agent context retention requires the original authenticated run")?;
    let run_commitment = *run
        .commitment()
        .map_err(|error| error.to_string())?
        .as_bytes();
    let original = context.packet();
    let control = original.control();
    if original.authority_read_receipt() != authority
        || control.request_intent_commitment() != run_commitment
        || !read_scope().is_subset_of(control.authorization_scope())
        || !control
            .authorization_scope()
            .is_subset_of(run.allowed_operation_classes())
    {
        return Err("agent context does not bind the original run and read scope".into());
    }

    // Rebind the actual native source and excerpts before retaining evidence;
    // neither a packet label nor an index generation can substitute for the
    // exact run/head/RCR/source checks at this boundary.
    let verified = context_packet_for_run(run, context.context(), control.clone())
        .map_err(|error| error.to_string())?;
    if &verified != original {
        return Err("agent context packet does not match its native source".into());
    }
    live()?;
    let evidence = render::evidence(context.context(), context.ranking(), live)?;
    let evidence_bytes = evidence
        .encode(max_evidence_bytes)
        .map_err(|_| "agent context evidence exceeds its byte bound")?
        .into_bytes();
    let evidence_commitment =
        commitment(b"frankengit/agent-context-evidence/v1\0", &evidence_bytes);
    live()?;
    let packet = context_packet_for_run(
        run,
        context.context(),
        ContextControl::new(
            run_commitment,
            read_scope(),
            control.ranking_and_fusion_identity(),
            vec![],
            vec![evidence_commitment],
        ),
    )
    .map_err(|error| error.to_string())?;
    live()?;
    Ok((packet, evidence_bytes, context.context().complete()))
}
