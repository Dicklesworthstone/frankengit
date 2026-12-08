//! Reconstruct only the original inspected linear series and explicit replay
//! inputs. Artifact hashes separately bind the retained native commit bodies.

use super::pull_request_merge::RebaseCommit;
use super::{
    GitOid, Object, OneNode, PullRequestMergeWatchConfig, ReviewSubject, TrustedWorkflowFailure,
    Value, equal, hash, hex, invalid, native, object, text,
};
use std::collections::BTreeSet;

pub(super) fn reconstruct(
    node: &OneNode,
    candidate: &Object,
    config: &PullRequestMergeWatchConfig,
    subject: &ReviewSubject,
    base: GitOid,
    commit: GitOid,
    tree: GitOid,
) -> Result<Vec<RebaseCommit>, TrustedWorkflowFailure> {
    let rebase = config
        .rebase()
        .ok_or_else(|| invalid("missing original rebase configuration"))?;
    for (field, expected) in [
        ("committer_hex", hex(rebase.committer.identity.as_bytes())),
        ("timestamp", rebase.committer.timestamp.to_string()),
        ("upstream", rebase.upstream.to_string()),
        ("empty", rebase.empty_name().to_owned()),
    ] {
        equal(candidate, field, &expected)?;
    }
    if candidate.contains_key("author_hex")
        || candidate.contains_key("message_hex")
        || base != rebase.upstream
        || base == subject.source_tip
        || commit == subject.target_tip
    {
        return Err(invalid("prestart rebase coordinates or metadata differ"));
    }
    let Some(Value::Array(series)) = candidate.get("series") else {
        return Err(invalid("prestart rebase inspection series missing"));
    };
    if series.is_empty() || series.len() > 256 {
        return Err(invalid(
            "prestart rebase inspection series exceeds its bound",
        ));
    }
    let mut parent = subject.target_tip;
    let mut identities = BTreeSet::new();
    let mut commits = Vec::with_capacity(series.len());
    for entry in series {
        let entry = object(entry)?;
        if entry.len() != 4 {
            return Err(invalid("prestart rebase commit metadata differs"));
        }
        let inspected = RebaseCommit {
            id: native(node, text(entry, "commit")?)?,
            parent: native(node, text(entry, "parent")?)?,
            tree: native(node, text(entry, "tree")?)?,
            body_sha256: hash(text(entry, "body_sha256")?)?,
        };
        if inspected.parent != parent
            || inspected.id == subject.target_tip
            || !identities.insert(inspected.id)
        {
            return Err(invalid("prestart rebase inspected parents differ"));
        }
        parent = inspected.id;
        commits.push(inspected);
    }
    if commits
        .last()
        .is_none_or(|last| last.id != commit || last.tree != tree)
    {
        return Err(invalid("prestart rebase inspected final commit differs"));
    }
    Ok(commits)
}
