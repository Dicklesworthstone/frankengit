//! Transactions: typed intents folded into one net effect by `fgit-txn`, and
//! sealed under a stable identity by `fgit-authority`.

use std::collections::{BTreeMap, BTreeSet};

use fgit_authority::{
    ExpectedOld, IdempotencyKey as SealKey, MemoryAuthorityStore, ProposedNew, RefCommand,
    RequestRejection, SealAdmission, SealAttempt, SealFailure, SemanticRequest, StoreInstanceId,
    seal_request,
};
use fgit_reference::effect::{EffectTarget, FoldBasis, FoldOutcome, IntentDisposition, RefEffect};
use fgit_reference::harness::{IdentityMint, RequestBuilder, label};
use fgit_reference::intent::{
    ForgeEntityId, ForgeEventKind, ForgeIntent, ForgeStreamId, ForgeStreamPosition,
    IdempotencyKey, Intent, RefIntent,
};
use fgit_reference::refs::ExpectedRefState;
use fgit_txn::IntentEvaluator;
use fgit_types::identity::{PrincipalId, RepositoryId, TenantId};
use fgit_types::label::{SchemaFamily, SchemaId};
use fgit_types::native::{GitHashAlgorithm, GitOid};
use fgit_types::refs::RefName;
use fgit_types::vocabulary::MismatchPolicy;

use crate::json::{Json, Out};
use crate::{hex, str_field, variant};

pub fn op(name: &str, req: &Json, out: &mut Out) -> Result<(), String> {
    match name {
        "fold" => fold(req, out),
        "seal" => seal(req, out),
        _ => Err(format!("unknown op `txn.{name}`")),
    }
}

pub fn oid(text: &str) -> Result<GitOid, String> {
    GitOid::from_hex(GitHashAlgorithm::Sha1, text).map_err(|e| format!("`{text}`: {e:?}"))
}

pub fn ref_name(text: &str) -> Result<RefName, String> {
    RefName::try_new(text.as_bytes()).map_err(|e| format!("`{text}` is not a ref name: {e:?}"))
}

fn slug(text: &str) -> Result<fgit_types::label::AsciiSlug, String> {
    fgit_types::label::AsciiSlug::try_new("demo label", text.as_bytes())
        .map_err(|e| format!("`{text}`: {e:?}"))
}

fn expected(text: &str) -> Result<ExpectedRefState, String> {
    Ok(match text {
        "absent" => ExpectedRefState::Absent,
        "any" => ExpectedRefState::Any,
        hex => ExpectedRefState::Exact(oid(hex)?),
    })
}

/// The first quoted string in a Debug rendering: the label inside a stream or entity id.
fn quoted(debug: String) -> String {
    debug.split('"').nth(1).unwrap_or(&debug).to_string()
}

fn intent(item: &Json) -> Result<Intent, String> {
    let entity = |key: &str| -> Result<ForgeEntityId, String> {
        Ok(ForgeEntityId::new(slug(str_field(item, key)?)?))
    };
    let forge = |stream: &str, event: ForgeEventKind| {
        Intent::Forge(ForgeIntent {
            stream: ForgeStreamId::new(label(stream)),
            expected_position: ForgeStreamPosition::GENESIS,
            event,
        })
    };
    Ok(match str_field(item, "op")? {
        "update" => Intent::Ref(RefIntent::Update {
            name: ref_name(str_field(item, "ref")?)?,
            expected: expected(item.str("expect").unwrap_or("any"))?,
            new: oid(str_field(item, "new")?)?,
            force: item.bool("force").unwrap_or(false),
        }),
        "delete" => Intent::Ref(RefIntent::Delete {
            name: ref_name(str_field(item, "ref")?)?,
            expected: expected(item.str("expect").unwrap_or("any"))?,
        }),
        "merge" => forge(
            "pulls",
            ForgeEventKind::PullRequestMerged {
                pull_request: entity("pr")?,
                target: ref_name(str_field(item, "target")?)?,
            },
        ),
        "issue" => forge("issues", ForgeEventKind::IssueChanged { issue: entity("issue")? }),
        "check" => forge(
            "checks",
            ForgeEventKind::WorkflowCheckObserved {
                check: entity("check")?,
                source: ref_name(str_field(item, "source")?)?,
            },
        ),
        other => return Err(format!("unknown intent `{other}`")),
    })
}

/// Folds statements of typed intents, in order and reading their own writes, into the
/// target-disjoint net effect the transaction would publish, with the fate of every intent.
fn fold(req: &Json, out: &mut Out) -> Result<(), String> {
    let mut refs = BTreeMap::new();
    if let Some(Json::Obj(fields)) = req.get("refs") {
        for (name, value) in fields {
            if let Some(v) = value.as_str() {
                refs.insert(ref_name(name)?, oid(v)?);
            }
        }
    }
    let mut mint = IdentityMint::new(7);
    let (t, r, p) = (mint.tenant(), mint.repository(), mint.principal());
    let mut builder = RequestBuilder::new(
        t,
        r,
        p,
        SchemaId::new(SchemaFamily::from_static("fgit/site-demo"), 1, 0),
        IdempotencyKey::new(label("site-demo")),
    );
    for statement in req.arr("statements") {
        let policy = match statement.str("policy").unwrap_or("abort") {
            "noop" => MismatchPolicy::NoOp,
            "error" => MismatchPolicy::StatementError,
            _ => MismatchPolicy::TxnAbort,
        };
        let intents = statement.arr("intents").iter().map(intent).collect::<Result<Vec<_>, _>>()?;
        builder = builder.statement(policy, intents);
    }
    let request = builder.build(&mut mint);
    let (forge, retention, outbox) = (BTreeMap::new(), BTreeSet::new(), BTreeMap::new());
    let report = IntentEvaluator.evaluate(
        FoldBasis { refs: &refs, forge_positions: &forge, retention: &retention, outbox: &outbox },
        &request,
    );
    match &report.outcome {
        FoldOutcome::Folded(effects) => {
            out.s("outcome", "folded");
            out.arr_at("refs");
            for (name, effect) in &effects.refs {
                out.obj().s("ref", &name.to_string());
                match effect {
                    RefEffect::Set(o) => out.s("set", &o.to_string()),
                    RefEffect::Delete => out.b("delete", true),
                };
                out.end_obj();
            }
            out.end_arr();
            out.arr_at("forge");
            for (stream, events) in &effects.forge {
                for e in events {
                    out.obj()
                        .s("stream", &quoted(format!("{stream:?}")))
                        .s("event", &variant(e))
                        .end_obj();
                }
            }
            out.end_arr();
            if let Ok(bytes) = fgit_txn::canonical_effect_bytes(effects) {
                out.n("canonical_bytes", bytes.len() as i64)
                    .s("canonical_head", &hex(&bytes[..bytes.len().min(24)]))
                    .s("canonical_hex", &hex(&bytes));
            }
        }
        FoldOutcome::Aborted { code, at } => {
            out.s("outcome", "aborted")
                .s("code", &format!("{code:?}"))
                .n("at_statement", at.statement.0 as i64)
                .n("at_intent", at.intent.0 as i64);
        }
    }
    out.arr_at("intents");
    for m in &report.mappings {
        out.obj()
            .n("statement", m.address.statement.0 as i64)
            .n("intent", m.address.intent.0 as i64);
        match &m.disposition {
            IntentDisposition::Surviving(target) => {
                let detail = match target {
                    EffectTarget::Ref(name) => name.to_string(),
                    EffectTarget::ForgeStream(stream) => quoted(format!("{stream:?}")),
                    other => variant(other),
                };
                out.s("fate", "survives").s("detail", &detail);
            }
            IntentDisposition::Absorbed(reason) => {
                out.s("fate", "absorbed").s("detail", &format!("{reason:?}"));
            }
            IntentDisposition::StatementError(code) => {
                out.s("fate", "error").s("detail", &format!("{code:?}"));
            }
            IntentDisposition::TransactionAborted => {
                out.s("fate", "aborted").s("detail", "");
            }
        }
        out.end_obj();
    }
    out.end_arr();
    Ok(())
}

fn command(item: &Json) -> Result<RefCommand, String> {
    Ok(RefCommand {
        name: ref_name(str_field(item, "ref")?)?,
        expected_old: match item.str("expect").unwrap_or("absent") {
            "absent" => ExpectedOld::Absent,
            hex => ExpectedOld::Exactly(oid(hex)?),
        },
        proposed_new: match str_field(item, "new")? {
            "delete" => ProposedNew::Delete,
            hex => ProposedNew::Update(oid(hex)?),
        },
        force: item.bool("force").unwrap_or(false),
    })
}

/// Seals a sequence of push attempts against one authority store, the way receive-pack does
/// before anything else happens: each gets a transaction identity derived from its canonical
/// body, an identical retry is recognised, and a reused key with a different body is refused.
fn seal(req: &Json, out: &mut Out) -> Result<(), String> {
    let store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(1));
    out.arr_at("attempts");
    for item in req.arr("attempts") {
        let commands = item.arr("commands").iter().map(command).collect::<Result<Vec<_>, _>>()?;
        let request = SemanticRequest::build(
            SchemaId::new(SchemaFamily::from_static("receive-pack"), 1, 0),
            GitHashAlgorithm::Sha1,
            true,
            commands,
            vec![],
            vec![],
        )
        .map_err(|e| format!("{e:?}"))?;
        let attempt = SealAttempt {
            tenant_id: TenantId::from_bytes([0x11; 16]),
            repository_id: RepositoryId::from_bytes([0x22; 16]),
            authenticated_principal_id: PrincipalId::from_bytes([0x33; 16]),
            idempotency_key: SealKey::new(str_field(item, "key")?.as_bytes().to_vec())
                .map_err(|e| format!("{e:?}"))?,
            request,
        };
        out.obj().s("key", str_field(item, "key")?);
        let (tx, body) = attempt.derive().map_err(|e| format!("{e:?}"))?;
        out.s("tx", &tx.as_internal_object_id().digest().to_string())
            .s("request_digest", &body.canonical_request_digest.to_string())
            .s("key_digest", &body.idempotency_key_digest.to_string());
        if let Ok(bytes) = fgit_codec::encode_body(&body) {
            out.n("seal_bytes", bytes.len() as i64);
        }
        match seal_request(&store, &attempt) {
            Ok(SealAdmission::Created { .. }) => {
                out.s("admission", "Created");
            }
            Ok(SealAdmission::IdenticalRetry { .. }) => {
                out.s("admission", "IdenticalRetry");
            }
            Err(SealFailure::Rejected(rejection)) => {
                out.s("admission", "Rejected").s("refusal", &variant(rejection.as_ref()));
                let RequestRejection::IdempotencyKeyReuse { bound, .. } = rejection.as_ref();
                out.s("bound_tx", &bound.as_internal_object_id().digest().to_string());
            }
            Err(other) => {
                out.s("admission", "Failed").s("refusal", &variant(&other));
            }
        }
        out.end_obj();
    }
    out.end_arr();
    Ok(())
}
