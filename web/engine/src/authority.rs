//! The authority head, by `fgit-authority`: one conditional write decides what
//! the repository is. Two writers race for the same predecessor; exactly one
//! wins, and the loser re-reads, re-prepares and publishes on top.
//!
//! The store is `MemoryAuthorityStore`, the in-memory reference implementation
//! of the `AuthorityStore` contract that every real backend must match.

use fgit_authority::{
    AuthorityStore, CasOutcome, HeadGeneration, HeadInit, HeadKey, HeadRead, HeadReadReceipt,
    MemoryAuthorityStore, StoreInstanceId, authority_head_identity,
};
use fgit_codec::RepositoryAuthorityHeadBody;
use fgit_codec::harness::{digest_of, genesis_head};
use fgit_types::numeric::DecisionSequence;

use crate::json::{Json, Out};
use crate::{hex, variant};

pub fn op(name: &str, req: &Json, out: &mut Out) -> Result<(), String> {
    match name {
        "race" => race(req, out),
        _ => Err(format!("unknown op `authority.{name}`")),
    }
}

fn id(body: &RepositoryAuthorityHeadBody) -> Result<String, String> {
    authority_head_identity(body)
        .map(|id| id.as_internal_object_id().digest().to_string())
        .map_err(|e| format!("{e:?}"))
}

fn encode(body: &RepositoryAuthorityHeadBody) -> Result<Vec<u8>, String> {
    fgit_codec::encode_body(body).map_err(|e| format!("{e:?}"))
}

/// The successor a writer prepares: next generation, naming the exact predecessor head, with
/// its own change folded into the ref root.
fn successor(
    pred: &RepositoryAuthorityHeadBody,
    change: u8,
) -> Result<RepositoryAuthorityHeadBody, String> {
    Ok(RepositoryAuthorityHeadBody {
        generation: HeadGeneration::try_new(pred.generation.get() + 1)
            .map_err(|e| format!("{e:?}"))?,
        predecessor_head_id: Some(authority_head_identity(pred).map_err(|e| format!("{e:?}"))?),
        latest_decision_sequence: Some(
            DecisionSequence::try_new(pred.generation.get()).map_err(|e| format!("{e:?}"))?,
        ),
        ref_root: digest_of(change),
        ..pred.clone()
    })
}

fn token(receipt: &HeadReadReceipt) -> String {
    hex(&receipt.token().to_opaque_bytes())
}

fn step(out: &mut Out, actor: &str, action: &str, outcome: &str, generation: u64, head: &str, tok: &str) {
    open_step(out, actor, action, outcome, generation, head, tok).end_obj();
}

fn open_step<'a>(
    out: &'a mut Out,
    actor: &str,
    action: &str,
    outcome: &str,
    generation: u64,
    head: &str,
    tok: &str,
) -> &'a mut Out {
    out.obj()
        .s("actor", actor)
        .s("action", action)
        .s("outcome", outcome)
        .n("generation", generation as i64)
        .s("head", head)
        .s("token", tok)
}

/// One conditional replacement of the head, logged either way.
fn cas(
    store: &MemoryAuthorityStore,
    key: &HeadKey,
    out: &mut Out,
    actor: &str,
    seen: &HeadReadReceipt,
    body: &RepositoryAuthorityHeadBody,
) -> Result<bool, String> {
    let bytes = encode(body)?;
    let predecessor = body
        .predecessor_head_id
        .as_ref()
        .map(|p| p.as_internal_object_id().digest().to_string())
        .unwrap_or_default();
    let outcome = store
        .compare_exchange_head(key, seen.token(), body.generation, &bytes)
        .map_err(|e| format!("{e:?}"))?;
    let (won, generation, tok) = match &outcome {
        CasOutcome::Committed(receipt) => (true, receipt.generation().get(), token(receipt)),
        CasOutcome::PredecessorMismatch => (false, body.generation.get(), token(seen)),
    };
    let name = if won { "Committed" } else { "PredecessorMismatch" };
    open_step(out, actor, "replace head", name, generation, &id(body)?, &tok)
        .s("predecessor", &predecessor)
        .s("expected", &token(seen))
        .n("body_bytes", bytes.len() as i64)
        .end_obj();
    Ok(won)
}

fn read(store: &MemoryAuthorityStore, key: &HeadKey) -> Result<HeadReadReceipt, String> {
    match store.read_head(key).map_err(|e| format!("{e:?}"))? {
        HeadRead::Present(receipt) => Ok(receipt),
        HeadRead::Absent => Err("head absent".into()),
    }
}

fn race(_req: &Json, out: &mut Out) -> Result<(), String> {
    let store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(1));
    let key = HeadKey::new(b"repository/acme-app/head".to_vec()).map_err(|e| format!("{e:?}"))?;
    let genesis = genesis_head();
    out.arr_at("steps");
    let first = match store
        .initialize_head(&key, HeadGeneration::FIRST, &encode(&genesis)?)
        .map_err(|e| format!("{e:?}"))?
    {
        HeadInit::Created(receipt) => receipt,
        other => return Err(format!("unexpected {}", variant(&other))),
    };
    step(out, "forge", "create head", "Created", first.generation().get(), &id(&genesis)?, &token(&first));

    // Both writers read the same head and prepare against it.
    let seen_a = read(&store, &key)?;
    let seen_b = read(&store, &key)?;
    step(out, "A", "read head", "Present", seen_a.generation().get(), &id(&genesis)?, &token(&seen_a));
    step(out, "B", "read head", "Present", seen_b.generation().get(), &id(&genesis)?, &token(&seen_b));
    let body_a = successor(&genesis, 0xa1)?;
    let body_b = successor(&genesis, 0xb1)?;
    cas(&store, &key, out, "A", &seen_a, &body_a)?;
    if cas(&store, &key, out, "B", &seen_b, &body_b)? {
        return Err("both writers published against one predecessor".into());
    }
    // B's sealed request is unchanged; only its basis moves. Re-read, re-prepare, publish.
    let now = read(&store, &key)?;
    step(out, "B", "re-read head", "Present", now.generation().get(), &id(&body_a)?, &token(&now));
    let body_b2 = successor(&body_a, 0xb1)?;
    cas(&store, &key, out, "B", &now, &body_b2)?;
    // A stale token never wins, however late it arrives.
    cas(&store, &key, out, "A", &seen_a, &successor(&genesis, 0xa2)?)?;
    out.end_arr();
    let last = read(&store, &key)?;
    out.n("final_generation", last.generation().get() as i64);
    out.s("final_head", &id(&body_b2)?);
    Ok(())
}
