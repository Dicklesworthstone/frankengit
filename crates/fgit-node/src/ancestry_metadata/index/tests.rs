//! Native-byte fixtures for cache mechanics. Real authenticated selection and
//! preparation/reopen coverage lives in merge_prepare/ancestry_tests.rs.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use fgit_admission::{PermittedObjectClosure, permitted_object_closure_root};
use fgit_crypto::{IdentityDomain, git_object_id};
use fgit_diff::MergeBaseResult;
use fgit_git_object::ObjectType;
use fgit_types::{
    CANONICAL_CODEC_VERSION, DigestBytes, GitHashAlgorithm, RepositoryCommitId, RepositoryId,
    RepositoryIncarnationId, TenantId,
};

use super::*;

fn scope(format: GitHashAlgorithm) -> Scope<'static> {
    Scope {
        store_root: Path::new("/index-tests/store"),
        tenant: TenantId::from_bytes([1; 16]),
        repository: RepositoryId::from_bytes([2; 16]),
        incarnation: RepositoryIncarnationId::from_bytes([3; 16]),
        format,
    }
}

fn commit(format: GitHashAlgorithm, parents: &[GitOid], label: &str) -> VerifiedCommitMetadata {
    let tree = git_object_id(format, ObjectType::Tree, b"");
    let mut body = format!("tree {tree}\n");
    for parent in parents {
        writeln!(body, "parent {parent}").expect("writing to a String cannot fail");
    }
    write!(
        body,
        "author Test <t@example.invalid> 1 +0000\ncommitter Test <t@example.invalid> 1 +0000\n\n{label}"
    )
    .expect("writing to a String cannot fail");
    let id = git_object_id(format, ObjectType::Commit, body.as_bytes());
    VerifiedCommitMetadata::parse(id, body.as_bytes(), &ParseLimits::default()).unwrap()
}

fn history(format: GitHashAlgorithm) -> [VerifiedCommitMetadata; 3] {
    let base = commit(format, &[], "base");
    let left = commit(format, &[base.id()], "left");
    let right = commit(format, &[base.id()], "right");
    [base, left, right]
}

fn repository_commit(seed: u8) -> RepositoryCommitId {
    RepositoryCommitId::from_digest(
        IdentityDomain::RepositoryCommitRecord.algorithm().id(),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&[seed; 32]).unwrap(),
    )
}

fn selection(entries: &[VerifiedCommitMetadata]) -> AuthoritySelectedClosure {
    let closure = PermittedObjectClosure::new(
        entries
            .iter()
            .flat_map(|entry| [entry.id(), entry.tree])
            .collect(),
    );
    AuthoritySelectedClosure {
        root: permitted_object_closure_root(&closure).unwrap(),
        closure,
        source: ClosureSelectionSource::RepositoryCommit(repository_commit(4)),
    }
}

fn fill(cache: &AncestryMetadataCache, scope: Scope<'_>, entries: &[VerifiedCommitMetadata]) {
    for entry in entries {
        cache.insert(scope, entry);
    }
}

const fn limits() -> MergeBaseLimits {
    MergeBaseLimits {
        max_commits: 128,
        max_edges: 256,
    }
}

fn query(
    cache: &AncestryMetadataCache,
    scope: Scope<'_>,
    selected: &AuthoritySelectedClosure,
    left: GitOid,
    right: GitOid,
) -> Option<MergeBaseQueryResult<GitOid, MergeSourceError>> {
    AncestryMetadataAccess {
        cache,
        scope,
        storage_root: None,
        authority_head: None,
    }
    .indexed_merge_bases(
        selected,
        left,
        right,
        limits(),
        &ParseLimits::default(),
        usize::MAX,
        || Ok(()),
        |_, _| Ok(()),
    )
}

#[test]
fn only_complete_verified_metadata_builds_and_unchanged_misses_do_not_repeat_work() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scope = scope(format);
        let entries = history(format);
        let selected = selection(&entries);
        let [base, left, right] = entries.each_ref().map(|entry| entry.id());
        let cache = AncestryMetadataCache::new(16 * 1024);
        assert!(query(&cache, scope, &selected, left, right).is_none());
        fill(&cache, scope, &entries[1..]);

        let checkpoints = Cell::new(0);
        let checkpoint = || {
            checkpoints.set(checkpoints.get() + 1);
            Ok(())
        };
        assert!(
            cache
                .selected_index(scope, &selected, left, right, &checkpoint)
                .unwrap()
                .is_none()
        );
        let first_attempt = checkpoints.replace(0);
        assert!(
            cache
                .selected_index(scope, &selected, right, left, &checkpoint)
                .unwrap()
                .is_none()
        );
        assert!(
            checkpoints.get() < first_attempt,
            "unchanged incomplete closure is not rebuilt"
        );
        assert_eq!(cache.test_index_counts(), (0, 0));

        cache.insert(scope, &entries[0]);
        assert_eq!(
            query(&cache, scope, &selected, left, right),
            Some(Ok(MergeBaseResult::Bases(vec![base])))
        );
        assert_eq!(cache.test_index_counts(), (1, 0));
        assert_eq!(
            query(&cache, scope, &selected, right, left),
            Some(Ok(MergeBaseResult::Bases(vec![base])))
        );
        assert_eq!(cache.test_index_counts(), (1, 1));
        assert_eq!(
            cache.test_counts(),
            (0, 0),
            "dense queries neither read bodies nor copy cached parent rows"
        );

        let duplicate = commit(format, &[base, base], "duplicate parents");
        let mut all = entries.into_iter().collect::<Vec<_>>();
        all.push(duplicate);
        fill(&cache, scope, &all);
        assert!(query(&cache, scope, &selection(&all), all[3].id(), right).is_none());
        // A malformed optional index never poisons a previously valid source.
        assert_eq!(
            query(&cache, scope, &selected, left, right),
            Some(Ok(MergeBaseResult::Bases(vec![base])))
        );
    }
}

#[test]
fn selection_root_source_and_repository_scope_all_gate_index_reuse() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scope = scope(format);
        let entries = history(format);
        let selected = selection(&entries);
        let [base, left, right] = entries.each_ref().map(|entry| entry.id());
        let cache = AncestryMetadataCache::new(16 * 1024);
        fill(&cache, scope, &entries);
        let expected = Some(Ok(MergeBaseResult::Bases(vec![base])));
        assert_eq!(query(&cache, scope, &selected, left, right), expected);
        for other in [
            Scope {
                store_root: Path::new("/index-tests/other"),
                ..scope
            },
            Scope {
                tenant: TenantId::from_bytes([5; 16]),
                ..scope
            },
            Scope {
                repository: RepositoryId::from_bytes([6; 16]),
                ..scope
            },
            Scope {
                incarnation: RepositoryIncarnationId::from_bytes([7; 16]),
                ..scope
            },
            Scope {
                format: if format == GitHashAlgorithm::Sha1 {
                    GitHashAlgorithm::Sha256
                } else {
                    GitHashAlgorithm::Sha1
                },
                ..scope
            },
        ] {
            assert!(query(&cache, other, &selected, left, right).is_none());
        }
        assert_eq!(cache.test_index_counts(), (1, 0));

        let mut changed = selected.clone();
        changed.source = ClosureSelectionSource::RepositoryCommit(repository_commit(8));
        assert_eq!(query(&cache, scope, &changed, left, right), expected);
        assert_eq!(
            cache.test_index_counts(),
            (2, 0),
            "new authority source rebuilds even with equal membership"
        );
        let mut ids = changed.closure().objects().clone();
        ids.remove(&base);
        changed.closure = PermittedObjectClosure::new(ids);
        changed.root = permitted_object_closure_root(&changed.closure).unwrap();
        assert!(
            query(&cache, scope, &changed, left, right).is_none(),
            "old index cannot supply an unselected ancestor"
        );
        assert_eq!(query(&cache, scope, &selected, left, right), expected);
    }
}

#[test]
fn index_visits_retain_original_parser_object_and_logical_read_costs() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scope = scope(format);
        let entries = history(format);
        let selected = selection(&entries);
        let [base, left, right] = entries.each_ref().map(|entry| entry.id());
        let cache = AncestryMetadataCache::new(16 * 1024);
        fill(&cache, scope, &entries);
        let access = AncestryMetadataAccess {
            cache: &cache,
            scope,
            storage_root: None,
            authority_head: None,
        };
        let mut charged = BTreeMap::new();
        assert_eq!(
            access.indexed_merge_bases(
                &selected,
                left,
                right,
                limits(),
                &ParseLimits::default(),
                usize::MAX,
                || Ok(()),
                |id, bytes| {
                    assert!(charged.insert(id, bytes).is_none());
                    Ok(())
                },
            ),
            Some(Ok(MergeBaseResult::Bases(vec![base])))
        );
        assert_eq!(
            charged,
            entries
                .iter()
                .map(|entry| (entry.id(), entry.body_bytes()))
                .collect()
        );

        for parser in [
            ParseLimits {
                max_object_bytes: entries[1].body_bytes() - 1,
                ..ParseLimits::default()
            },
            ParseLimits {
                max_header_lines: 1,
                ..ParseLimits::default()
            },
            ParseLimits {
                max_header_line_bytes: 1,
                ..ParseLimits::default()
            },
        ] {
            assert_eq!(
                access.indexed_merge_bases(
                    &selected,
                    left,
                    right,
                    limits(),
                    &parser,
                    usize::MAX,
                    || Ok(()),
                    |_, _| Ok(()),
                ),
                Some(Err(MergeBaseError::Source(
                    MergeSourceError::BudgetExceeded
                )))
            );
        }
        assert_eq!(
            access.indexed_merge_bases(
                &selected,
                left,
                right,
                limits(),
                &ParseLimits::default(),
                entries[1].body_bytes() - 1,
                || Ok(()),
                |_, _| Ok(()),
            ),
            Some(Err(MergeBaseError::Source(
                MergeSourceError::BudgetExceeded
            )))
        );

        let total = charged.values().sum::<usize>();
        for budget in [total - 1, total] {
            let mut consumed = 0;
            let result = access.indexed_merge_bases(
                &selected,
                left,
                right,
                limits(),
                &ParseLimits::default(),
                usize::MAX,
                || Ok(()),
                |_, bytes| {
                    if consumed + bytes > budget {
                        return Err(MergeSourceError::BudgetExceeded);
                    }
                    consumed += bytes;
                    Ok(())
                },
            );
            assert!(consumed <= budget);
            assert_eq!(
                result,
                if budget == total {
                    Some(Ok(MergeBaseResult::Bases(vec![base])))
                } else {
                    Some(Err(MergeBaseError::Source(
                        MergeSourceError::BudgetExceeded,
                    )))
                }
            );
        }
        for (query_limits, expected) in [
            (
                MergeBaseLimits {
                    max_commits: 1,
                    ..limits()
                },
                MergeBaseError::CommitLimitExceeded { limit: 1 },
            ),
            (
                MergeBaseLimits {
                    max_edges: 1,
                    ..limits()
                },
                MergeBaseError::EdgeLimitExceeded { limit: 1 },
            ),
        ] {
            assert_eq!(
                access.indexed_merge_bases(
                    &selected,
                    left,
                    right,
                    query_limits,
                    &ParseLimits::default(),
                    usize::MAX,
                    || Ok(()),
                    |_, _| Ok(()),
                ),
                Some(Err(expected))
            );
        }
        assert_eq!(
            query(&cache, scope, &selected, left, right),
            Some(Ok(MergeBaseResult::Bases(vec![base])))
        );
    }
}

#[test]
fn bounded_cache_eviction_disable_and_contention_keep_the_fallback_available() {
    let scope = scope(GitHashAlgorithm::Sha1);
    let entries = history(scope.format);
    let selected = selection(&entries);
    let [base, left, right] = entries.each_ref().map(|entry| entry.id());
    let budget = super::super::OwnedScope::from_scope(scope)
        .retained_bytes()
        .unwrap()
        + entries
            .iter()
            .map(|entry| entry.retained_bytes().unwrap())
            .sum::<usize>();
    let cache = AncestryMetadataCache::new(budget);
    fill(&cache, scope, &entries);
    let expected = Some(Ok(MergeBaseResult::Bases(vec![base])));
    assert_eq!(query(&cache, scope, &selected, left, right), expected);
    {
        let state = cache.state.lock().unwrap();
        assert!(state.retained_bytes <= budget);
        assert!(
            state.entries.len() < entries.len(),
            "index storage is charged, evicting metadata if needed"
        );
        assert!(state.index.is_some());
        assert!(
            query(&cache, scope, &selected, left, right).is_none(),
            "a busy index does not block source work"
        );
    }
    assert_eq!(
        query(&cache, scope, &selected, left, right),
        expected,
        "index certificates survive parent-row eviction"
    );
    for number in 0..3 {
        cache.insert(
            scope,
            &commit(scope.format, &[], &format!("replacement {number}")),
        );
    }
    {
        let state = cache.state.lock().unwrap();
        assert!(state.retained_bytes <= budget);
        assert!(
            state.index.is_none(),
            "new native rows may evict the optional index"
        );
    }
    assert!(query(&cache, scope, &selected, left, right).is_none());
    let disabled = AncestryMetadataCache::new(0);
    fill(&disabled, scope, &entries);
    assert!(query(&disabled, scope, &selected, left, right).is_none());
}

#[test]
fn construction_bound_is_a_miss_without_charging_the_query_for_old_history() {
    let scope = scope(GitHashAlgorithm::Sha1);
    let mut entries = vec![commit(scope.format, &[], "root")];
    for number in 1..9 {
        let parent = entries.last().unwrap().id();
        entries.push(commit(scope.format, &[parent], &format!("commit {number}")));
    }
    // Nine native rows fit, while this budget allows at most eight commits of
    // optional index construction. A recent pair must fall back, not inherit
    // a full-history limit refusal from speculative cache work.
    let cache = AncestryMetadataCache::new(16 * 1024);
    fill(&cache, scope, &entries);
    assert_eq!(cache.state.lock().unwrap().entries.len(), 9);
    let selected = selection(&entries);
    assert!(query(&cache, scope, &selected, entries[8].id(), entries[7].id()).is_none());
    assert_eq!(cache.test_index_counts(), (0, 0));
    assert_eq!(
        query(&cache, scope, &selected, entries[7].id(), entries[6].id()),
        Some(Ok(MergeBaseResult::Bases(vec![entries[6].id()])))
    );
    assert_eq!(cache.test_index_counts(), (1, 0));
    assert_eq!(cache.test_counts(), (0, 0));
}

#[test]
fn every_index_build_and_query_checkpoint_can_cancel_without_an_answer_or_poisoned_reuse() {
    let scope = scope(GitHashAlgorithm::Sha256);
    let entries = history(scope.format);
    let selected = selection(&entries);
    let [base, left, right] = entries.each_ref().map(|entry| entry.id());
    let cache = AncestryMetadataCache::new(16 * 1024);
    fill(&cache, scope, &entries);
    let count = Cell::new(0);
    cache
        .selected_index(scope, &selected, left, right, &|| {
            count.set(count.get() + 1);
            Ok(())
        })
        .unwrap()
        .unwrap();
    let build_checkpoints = count.get();
    for stop in 1..=build_checkpoints {
        let fresh = AncestryMetadataCache::new(16 * 1024);
        fill(&fresh, scope, &entries);
        count.set(0);
        assert!(matches!(
            fresh.selected_index(scope, &selected, left, right, &|| {
                count.set(count.get() + 1);
                if count.get() == stop {
                    Err(MergeSourceError::Cancelled)
                } else {
                    Ok(())
                }
            }),
            Err(MergeSourceError::Cancelled)
        ));
        assert!(fresh.state.lock().unwrap().index.is_none());
        assert_eq!(
            query(&fresh, scope, &selected, left, right),
            Some(Ok(MergeBaseResult::Bases(vec![base])))
        );
    }
    count.set(0);
    let access = AncestryMetadataAccess {
        cache: &cache,
        scope,
        storage_root: None,
        authority_head: None,
    };
    let expected = access.indexed_merge_bases(
        &selected,
        left,
        right,
        limits(),
        &ParseLimits::default(),
        usize::MAX,
        || {
            count.set(count.get() + 1);
            Ok(())
        },
        |_, _| Ok(()),
    );
    assert_eq!(expected, Some(Ok(MergeBaseResult::Bases(vec![base]))));
    let query_checkpoints = count.get();
    for stop in 1..=query_checkpoints {
        count.set(0);
        assert_eq!(
            access.indexed_merge_bases(
                &selected,
                left,
                right,
                limits(),
                &ParseLimits::default(),
                usize::MAX,
                || {
                    count.set(count.get() + 1);
                    if count.get() == stop {
                        Err(MergeSourceError::Cancelled)
                    } else {
                        Ok(())
                    }
                },
                |_, _| Ok(()),
            ),
            Some(Err(MergeBaseError::Source(MergeSourceError::Cancelled)))
        );
        assert_eq!(query(&cache, scope, &selected, left, right), expected);
    }
}
