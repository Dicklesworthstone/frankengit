//! Verified object reads, by `fgit-verified-read`: the check `fg verify-object`
//! runs on a laptop, against an answer from the live forge.

use fgit_codec::RepositoryAuthorityHeadBody;
use fgit_crypto::{ObjectClosureNeighbour, ObjectClosureNonMembershipProof};
use fgit_types::{
    DigestAlgorithmId, DigestBytes, GitHashAlgorithm, GitOid, RepositoryAuthorityHeadId,
    CANONICAL_CODEC_VERSION,
};
use fgit_verified_read::object::{decode_verified_object_envelope, verify_object_against_head};
use fgit_verified_read::{ObjectClosureWitness, VerifiedReadAnswerV2};

use crate::json::{Json, Out};
use crate::{bytes_field, hex, str_field, unhex, variant};

pub fn op(name: &str, req: &Json, out: &mut Out) -> Result<(), String> {
    match name {
        "verify" => verify(req, out),
        _ => Err(format!("unknown op `proof.{name}`")),
    }
}

/// `alg:<n>:<hex>`, as the forge prints a head and `fg verify-object --trusted-head` reads one.
fn head(text: &str) -> Result<RepositoryAuthorityHeadId, String> {
    let (algorithm, digest) = text
        .strip_prefix("alg:")
        .and_then(|rest| rest.split_once(':'))
        .ok_or("expected alg:<algorithm>:<digest>")?;
    let algorithm = DigestAlgorithmId::try_new(algorithm.parse().map_err(|_| "bad algorithm")?)
        .map_err(|e| format!("{e:?}"))?;
    let digest = DigestBytes::try_new(&unhex(digest)?).map_err(|e| format!("{e:?}"))?;
    Ok(RepositoryAuthorityHeadId::from_digest(
        algorithm,
        CANONICAL_CODEC_VERSION,
        digest,
    ))
}

fn verify(req: &Json, out: &mut Out) -> Result<(), String> {
    let bytes = bytes_field(req, "envelope")?;
    let pin = head(str_field(req, "head")?)?;
    let algorithm = match req.str("format").unwrap_or("sha1") {
        "sha256" => GitHashAlgorithm::Sha256,
        _ => GitHashAlgorithm::Sha1,
    };
    let oid = GitOid::from_hex(algorithm, str_field(req, "object")?).map_err(|e| format!("{e:?}"))?;
    out.n("bytes", bytes.len() as i64);
    let envelope = match decode_verified_object_envelope(&bytes) {
        Ok(envelope) => envelope,
        Err(e) => {
            out.b("verified", false)
                .s("stage", "decode")
                .s("refusal", &variant(&e))
                .s("detail", &e.to_string());
            return Ok(());
        }
    };
    describe_head(envelope.head(), out);
    match envelope.answer() {
        VerifiedReadAnswerV2::ObjectMembership { witness, proof, .. } => {
            witness_root(witness, out);
            out.obj_at("path")
                .s("kind", "membership")
                .n("index", proof.index() as i64)
                .n("leaves", proof.leaf_count() as i64);
            out.arr_at("siblings");
            for s in proof.siblings() {
                out.item_s(&hex(s.as_bytes()));
            }
            out.end_arr().end_obj();
        }
        VerifiedReadAnswerV2::AuthorizedObjectAbsence { witness, proof, .. } => {
            witness_root(witness, out);
            out.obj_at("path")
                .s("kind", "absence")
                .s("shape", &variant(proof.as_ref()));
            // The neighbours that prove the gap: adjacent in the sorted closure, each with its own
            // membership path, and the asked-for id falls strictly between them.
            let neighbour = |out: &mut Out, key: &str, n: &ObjectClosureNeighbour| {
                out.obj_at(key)
                    .s("id", &n.oid().to_string())
                    .n("index", n.proof().index() as i64)
                    .n("siblings", n.proof().siblings().len() as i64)
                    .end_obj();
            };
            match proof.as_ref() {
                ObjectClosureNonMembershipProof::Between { predecessor, successor } => {
                    neighbour(out, "before", predecessor);
                    neighbour(out, "after", successor);
                }
                ObjectClosureNonMembershipProof::BeforeFirst { first } => neighbour(out, "after", first),
                ObjectClosureNonMembershipProof::AfterLast { last } => neighbour(out, "before", last),
                ObjectClosureNonMembershipProof::EmptyClosure => {}
            }
            out.end_obj();
        }
        other => {
            out.obj_at("path").s("kind", &variant(other)).end_obj();
        }
    }
    match verify_object_against_head(pin, oid, &envelope) {
        Ok(v) => {
            out.b("verified", true)
                .b("present", v.present)
                .s("source_head", &v.source_head.to_string())
                .s("object_id", &v.object_id.to_string());
        }
        Err(e) => {
            out.b("verified", false)
                .s("stage", "verify")
                .s("refusal", &variant(&e))
                .s("detail", &e.to_string());
        }
    }
    Ok(())
}


fn describe_head(h: &RepositoryAuthorityHeadBody, out: &mut Out) {
    out.obj_at("head")
        .n("generation", h.generation.get() as i64)
        .s("ref_root", &h.ref_root.to_string())
        .s("configuration_root", &h.configuration_root.to_string())
        .opt_s(
            "latest_commit_record",
            h.latest_committed_rcr_id.map(|id| id.to_string()).as_deref(),
        )
        .end_obj();
}

fn witness_root(witness: &ObjectClosureWitness, out: &mut Out) {
    if let ObjectClosureWitness::SelectedCommitRecord(record) = witness {
        out.s("object_closure_root", &record.object_closure_root.to_string())
            .n("repository_sequence", record.repository_sequence.get() as i64);
    }
}
