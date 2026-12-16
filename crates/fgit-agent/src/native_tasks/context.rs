//! Bounded original-run source custody for native claim requests.
//!
//! A decoded record holds untrusted control, excerpts and their native lineage
//! evidence. It cannot construct an authenticated authority receipt. Rebuilding
//! a ContextPacket requires the independently restored original run, and its
//! original packet identity must reproduce exactly before the plan can use it.
use super::codec::{Input, put_bytes};
use super::{MAX_CLAIM_CONTEXT_BYTES, MAX_CLAIM_CONTEXT_PACKETS, NativeTaskRefusal};
use crate::{
    ClassSet, ContextControl, ContextPacket, ContextSource, IntentRun, OperationClass,
    RetrievalChannel,
};
use fgit_crypto::sha256_digest;

const MAX_SOURCES: usize = 64;
const MAX_COMMITMENTS: usize = 128;
const EVIDENCE_DOMAIN: &[u8] = b"frankengit/agent-context-evidence/v1\0";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct RetainedContext {
    pub packet_id: [u8; 32],
    control: ContextControl,
    sources: Vec<ContextSource>,
    pub evidence: Vec<u8>,
}

/// Checks every bound before copying caller-owned excerpts or evidence.
pub(super) fn capture(
    run: &IntentRun,
    packets: &[ContextPacket],
    evidence: &[Vec<u8>],
) -> Result<Vec<RetainedContext>, NativeTaskRefusal> {
    if packets.is_empty() || packets.len() != evidence.len() {
        return Err(NativeTaskRefusal::Control("context/evidence count"));
    }
    if packets.len() > MAX_CLAIM_CONTEXT_PACKETS {
        return Err(NativeTaskRefusal::Limit);
    }
    let authority = run
        .authority_read_receipt()
        .ok_or(NativeTaskRefusal::Binding)?;
    let mut size = 1_usize;
    for (packet, evidence) in packets.iter().zip(evidence) {
        if packet.authority_read_receipt() != authority {
            return Err(NativeTaskRefusal::Binding);
        }
        check_scope(run, packet.control())?;
        add(
            &mut size,
            record_size(packet.control(), packet.sources(), evidence)?,
        )?;
        check_evidence(packet.control(), evidence)?;
    }
    let mut retained: Vec<_> = packets
        .iter()
        .zip(evidence)
        .map(|(packet, evidence)| RetainedContext {
            packet_id: *packet.packet_id().as_bytes(),
            control: packet.control().clone(),
            sources: packet.sources().to_vec(),
            evidence: evidence.clone(),
        })
        .collect();
    retained.sort_by_key(|value| value.packet_id);
    check_order(&retained)?;
    Ok(retained)
}

pub(super) fn restore(
    run: &IntentRun,
    retained: &[RetainedContext],
) -> Result<Vec<ContextPacket>, NativeTaskRefusal> {
    check_size(retained)?;
    let authority = run
        .authority_read_receipt()
        .ok_or(NativeTaskRefusal::Binding)?;
    retained
        .iter()
        .map(|value| {
            check_scope(run, &value.control)?;
            check_evidence(&value.control, &value.evidence)?;
            let packet = ContextPacket::build(
                authority.clone(),
                value.control.clone(),
                value.sources.clone(),
            )
            .map_err(|_| NativeTaskRefusal::Corrupt)?;
            if packet.packet_id().as_bytes() != &value.packet_id {
                return Err(NativeTaskRefusal::Binding);
            }
            Ok(packet)
        })
        .collect()
}

fn check_scope(run: &IntentRun, control: &ContextControl) -> Result<(), NativeTaskRefusal> {
    let reads = ClassSet::from_classes(&[
        OperationClass::ReadCanonicalObject,
        OperationClass::ReadDerivedGeneration,
    ]);
    if !reads.is_subset_of(run.allowed_operation_classes())
        || !reads.is_subset_of(control.authorization_scope())
        || !control
            .authorization_scope()
            .is_subset_of(run.allowed_operation_classes())
        || control.request_intent_commitment()
            != *run
                .commitment()
                .map_err(|_| NativeTaskRefusal::Binding)?
                .as_bytes()
    {
        return Err(NativeTaskRefusal::Binding);
    }
    Ok(())
}

fn check_evidence(control: &ContextControl, evidence: &[u8]) -> Result<(), NativeTaskRefusal> {
    if evidence.is_empty() {
        return Err(NativeTaskRefusal::Control(
            "source context evidence required",
        ));
    }
    if evidence.len() > MAX_CLAIM_CONTEXT_BYTES {
        return Err(NativeTaskRefusal::Limit);
    }
    let mut bytes = Vec::with_capacity(EVIDENCE_DOMAIN.len() + 8 + evidence.len());
    bytes.extend_from_slice(EVIDENCE_DOMAIN);
    bytes.extend_from_slice(&(evidence.len() as u64).to_be_bytes());
    bytes.extend_from_slice(evidence);
    if !control
        .omission_commitments()
        .contains(&sha256_digest(&bytes))
    {
        return Err(NativeTaskRefusal::Binding);
    }
    Ok(())
}

fn add(size: &mut usize, amount: usize) -> Result<(), NativeTaskRefusal> {
    *size = size.checked_add(amount).ok_or(NativeTaskRefusal::Limit)?;
    if *size > MAX_CLAIM_CONTEXT_BYTES {
        return Err(NativeTaskRefusal::Limit);
    }
    Ok(())
}

fn record_size(
    control: &ContextControl,
    sources: &[ContextSource],
    evidence: &[u8],
) -> Result<usize, NativeTaskRefusal> {
    if sources.len() > MAX_SOURCES
        || control.coverage_claims().len() > MAX_COMMITMENTS
        || control.omission_commitments().len() > MAX_COMMITMENTS
    {
        return Err(NativeTaskRefusal::Limit);
    }
    // Packet ID, intent, scope, ranking, three u16 counts and evidence length.
    let mut size = 32 + 32 + 2 + 32 + 6 + 4;
    add(&mut size, control.coverage_claims().len() * 32)?;
    add(&mut size, control.omission_commitments().len() * 32)?;
    for source in sources {
        add(&mut size, 32 + 1 + 4)?;
        add(&mut size, source.untrusted_bytes().len())?;
    }
    add(&mut size, evidence.len())?;
    Ok(size)
}

fn check_order(values: &[RetainedContext]) -> Result<(), NativeTaskRefusal> {
    if values
        .windows(2)
        .any(|pair| pair[0].packet_id >= pair[1].packet_id)
    {
        return Err(NativeTaskRefusal::Corrupt);
    }
    Ok(())
}

fn check_size(values: &[RetainedContext]) -> Result<usize, NativeTaskRefusal> {
    if values.is_empty() || values.len() > MAX_CLAIM_CONTEXT_PACKETS {
        return Err(NativeTaskRefusal::Limit);
    }
    check_order(values)?;
    let mut size = 1;
    for value in values {
        add(
            &mut size,
            record_size(&value.control, &value.sources, &value.evidence)?,
        )?;
    }
    Ok(size)
}

pub(super) fn encode(values: &[RetainedContext]) -> Result<Vec<u8>, NativeTaskRefusal> {
    let size = check_size(values)?;
    let mut out = Vec::with_capacity(size);
    out.push(u8::try_from(values.len()).map_err(|_| NativeTaskRefusal::Limit)?);
    for value in values {
        check_evidence(&value.control, &value.evidence)?;
        out.extend_from_slice(&value.packet_id);
        out.extend_from_slice(&value.control.request_intent_commitment());
        out.extend_from_slice(&value.control.authorization_scope().bits().to_be_bytes());
        out.extend_from_slice(&value.control.ranking_and_fusion_identity());
        write_commitments(&mut out, value.control.coverage_claims())?;
        write_commitments(&mut out, value.control.omission_commitments())?;
        out.extend_from_slice(&(value.sources.len() as u16).to_be_bytes());
        for source in &value.sources {
            out.extend_from_slice(&source.identity_commitment());
            out.push(channel_code(source.channel()));
            put_bytes(&mut out, source.untrusted_bytes())?;
        }
        put_bytes(&mut out, &value.evidence)?;
    }
    if out.len() != size {
        return Err(NativeTaskRefusal::Corrupt);
    }
    Ok(out)
}

fn write_commitments(out: &mut Vec<u8>, values: &[[u8; 32]]) -> Result<(), NativeTaskRefusal> {
    out.extend_from_slice(
        &u16::try_from(values.len())
            .map_err(|_| NativeTaskRefusal::Limit)?
            .to_be_bytes(),
    );
    for value in values {
        out.extend_from_slice(value);
    }
    Ok(())
}

/// Decode only transport data. Authentication waits for restore(run).
pub(super) fn decode(bytes: &[u8]) -> Result<Vec<RetainedContext>, NativeTaskRefusal> {
    if bytes.len() > MAX_CLAIM_CONTEXT_BYTES {
        return Err(NativeTaskRefusal::Limit);
    }
    let mut input = Input(bytes);
    let count = usize::from(input.byte()?);
    if count == 0 || count > MAX_CLAIM_CONTEXT_PACKETS {
        return Err(NativeTaskRefusal::Limit);
    }
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        let packet_id = input.array()?;
        let intent = input.array()?;
        let scope = ClassSet::from_bits(u16::from_be_bytes(input.array()?))
            .map_err(|_| NativeTaskRefusal::Corrupt)?;
        let ranking = input.array()?;
        let coverage = read_commitments(&mut input)?;
        let omissions = read_commitments(&mut input)?;
        let source_count = usize::from(u16::from_be_bytes(input.array()?));
        if source_count > MAX_SOURCES {
            return Err(NativeTaskRefusal::Limit);
        }
        let mut sources = Vec::with_capacity(source_count);
        for _ in 0..source_count {
            let identity = input.array()?;
            let channel = read_channel(input.byte()?)?;
            let body = input.bytes(MAX_CLAIM_CONTEXT_BYTES)?.to_vec();
            sources.push(
                ContextSource::new(identity, channel, body)
                    .map_err(|_| NativeTaskRefusal::Corrupt)?,
            );
        }
        let evidence = input.bytes(MAX_CLAIM_CONTEXT_BYTES)?.to_vec();
        let control = ContextControl::new(intent, scope, ranking, coverage, omissions);
        check_evidence(&control, &evidence)?;
        values.push(RetainedContext {
            packet_id,
            control,
            sources,
            evidence,
        });
    }
    input.finish()?;
    if encode(&values)? != bytes {
        return Err(NativeTaskRefusal::Corrupt);
    }
    Ok(values)
}

fn read_commitments(input: &mut Input<'_>) -> Result<Vec<[u8; 32]>, NativeTaskRefusal> {
    let count = usize::from(u16::from_be_bytes(input.array()?));
    if count > MAX_COMMITMENTS {
        return Err(NativeTaskRefusal::Limit);
    }
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(input.array()?);
    }
    Ok(values)
}

const fn channel_code(channel: RetrievalChannel) -> u8 {
    match channel {
        RetrievalChannel::Exact => 1,
        RetrievalChannel::Lexical => 2,
        RetrievalChannel::Symbol => 3,
        RetrievalChannel::Structural => 4,
        RetrievalChannel::Semantic => 5,
        RetrievalChannel::Graph => 6,
        RetrievalChannel::History => 7,
        RetrievalChannel::Ownership => 8,
        RetrievalChannel::Test => 9,
        RetrievalChannel::Policy => 10,
    }
}

const fn read_channel(code: u8) -> Result<RetrievalChannel, NativeTaskRefusal> {
    match code {
        1 => Ok(RetrievalChannel::Exact),
        2 => Ok(RetrievalChannel::Lexical),
        3 => Ok(RetrievalChannel::Symbol),
        4 => Ok(RetrievalChannel::Structural),
        5 => Ok(RetrievalChannel::Semantic),
        6 => Ok(RetrievalChannel::Graph),
        7 => Ok(RetrievalChannel::History),
        8 => Ok(RetrievalChannel::Ownership),
        9 => Ok(RetrievalChannel::Test),
        10 => Ok(RetrievalChannel::Policy),
        _ => Err(NativeTaskRefusal::Corrupt),
    }
}
