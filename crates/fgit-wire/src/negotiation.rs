//! Prove that every want reaches a common have before ending negotiation.
use std::collections::{HashSet, VecDeque};

use crate::{AnyGitOid, ObjectType, RequestObjectIds, UploadPackRepository, WireError};

// This is optional work for an early ACK. On exhaustion the client can send
// another have batch or finish with done. Share the allowance across all wants
// in a round, even if they name independent roots or a many-parent merge.
const MAX_ANCESTRY_EDGES: usize = 8192;

pub(super) fn ready(
    repository: &impl UploadPackRepository,
    wants: &[AnyGitOid],
    haves: &RequestObjectIds,
) -> Result<bool, WireError> {
    let common = |id| haves.contains(&id) && repository.is_common(id);
    let mut remaining = MAX_ANCESTRY_EDGES;
    let mut visited = HashSet::new();
    let mut pending = VecDeque::new();
    'want: for &want in wants {
        repository.negotiation_checkpoint()?;
        if common(want) {
            continue;
        }
        visited.clear();
        pending.clear();
        if pending.try_reserve(1).is_err() {
            return Ok(false);
        }
        pending.push_back(want);
        while let Some(id) = pending.pop_front() {
            repository.negotiation_checkpoint()?;
            let Some(edges) = repository.negotiation_history_edges(id) else {
                continue;
            };
            for &(next, kind) in edges {
                if remaining == 0 {
                    return Ok(false);
                }
                remaining -= 1;
                repository.negotiation_checkpoint()?;
                if !matches!(kind, ObjectType::Commit | ObjectType::Tag) {
                    continue;
                }
                if common(next) {
                    continue 'want;
                }
                if !visited.contains(&next) {
                    if visited.try_reserve(1).is_err() || pending.try_reserve(1).is_err() {
                        return Ok(false);
                    }
                    visited.insert(next);
                    pending.push_back(next);
                }
            }
        }
        return Ok(false);
    }
    Ok(true)
}
