//! Byte-exact message filtering over the selected first-parent prefix.
//! A cursor binds the exact literal and counts visited chain positions.

use super::super::message::{Matcher, validate_needle};
use super::cursor::{hex, unhex};
use super::{
    FirstParentCursor, FirstParentOptions, HistoryCommit, HistoryError, HistoryLimits,
    HistorySource, check_oid, walk_first_parent,
};
use fgit_crypto::{GitObjectKind, git_object_id, sha256_digest};
use fgit_types::{GitHashAlgorithm, GitOid, RefName, RepositoryAuthorityHeadId};
use std::collections::BTreeSet;

/// Maximum newly examined positions in a default message search page.
pub const DEFAULT_MESSAGE_SCAN_LIMIT: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FirstParentMessageCursor {
    pub position: FirstParentCursor,
    pub message_sha256: [u8; 32],
}

impl FirstParentMessageCursor {
    /// Canonical query-bound wrapper around a first-parent position.
    #[must_use]
    pub fn encode(&self) -> String {
        format!(
            "fgfpm1/{}/{}",
            hex(&self.message_sha256),
            self.position.encode()
        )
    }

    pub fn decode(value: &str) -> Result<Self, HistoryError> {
        if value.len() > 4096 {
            return Err(HistoryError::InvalidOptions);
        }
        let (digest, position) = value
            .strip_prefix("fgfpm1/")
            .and_then(|rest| rest.split_once('/'))
            .ok_or(HistoryError::InvalidOptions)?;
        Ok(Self {
            position: FirstParentCursor::decode(position)?,
            message_sha256: unhex(digest, 32)?
                .try_into()
                .map_err(|_| HistoryError::InvalidOptions)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FirstParentMessageOptions {
    pub message_contains: Vec<u8>,
    pub cursor: Option<FirstParentMessageCursor>,
    pub limit: usize,
    /// Maximum newly examined positions, excluding the revalidated prefix.
    pub scan_limit: usize,
    pub limits: HistoryLimits,
}

impl FirstParentMessageOptions {
    #[must_use]
    pub fn prefix_options(&self) -> FirstParentOptions {
        FirstParentOptions {
            cursor: self.cursor.as_ref().map(|cursor| cursor.position.clone()),
            limit: self.limit,
            limits: self.limits,
        }
    }

    pub fn validate(&self) -> Result<(), HistoryError> {
        validate_needle(&self.message_contains)?;
        self.prefix_options().validate()?;
        if self.scan_limit == 0 || self.scan_limit > HistoryLimits::default().max_commits {
            return Err(HistoryError::InvalidOptions);
        }
        if self
            .cursor
            .as_ref()
            .is_some_and(|cursor| cursor.message_sha256 != sha256_digest(&self.message_contains))
        {
            return Err(HistoryError::InvalidOptions);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FirstParentMessagePage {
    pub tip: GitOid,
    pub message_sha256: [u8; 32],
    pub after: usize,
    pub next_after: Option<usize>,
    pub root_reached: bool,
    pub commits: Vec<HistoryCommit>,
    /// All visited positions, including the authenticated skipped prefix.
    pub visited_commits: usize,
    pub visited_parent_edges: usize,
    pub metadata_bytes: usize,
}

impl FirstParentMessagePage {
    #[must_use]
    pub fn continuation(
        &self,
        source_head: RepositoryAuthorityHeadId,
        reference: &RefName,
    ) -> Option<FirstParentMessageCursor> {
        self.next_after.map(|after| FirstParentMessageCursor {
            position: FirstParentCursor {
                source_head,
                reference: reference.clone(),
                tip: self.tip,
                after,
            },
            message_sha256: self.message_sha256,
        })
    }

    /// The root, requested match count, or maximum authenticated prefix that ended this page.
    #[must_use]
    pub fn stop_reason(&self, options: &FirstParentMessageOptions) -> &'static str {
        if self.root_reached {
            "root_reached"
        } else if self.visited_commits == options.limits.max_commits {
            "commit_limit"
        } else if self.commits.len() == options.limit {
            "match_limit"
        } else {
            "scan_limit"
        }
    }

    /// Check paging, native row identities and query matches before rendering.
    /// Authority and ancestry come from the selected node reader.
    pub fn validate(&self, options: &FirstParentMessageOptions) -> Result<(), HistoryError> {
        options.validate()?;
        let scanned = self
            .visited_commits
            .checked_sub(self.after)
            .ok_or(HistoryError::InvalidOptions)?;
        let limits = options.limits;
        let format = self.tip.algorithm();
        check_oid(format, self.tip)?;
        if self.message_sha256 != sha256_digest(&options.message_contains)
            || self.after != options.prefix_options().log_options().after
            || options
                .cursor
                .as_ref()
                .is_some_and(|cursor| cursor.position.tip != self.tip)
            || self.visited_commits == 0
            || self.visited_commits > limits.max_commits
            || self.visited_parent_edges < self.visited_commits - usize::from(self.root_reached)
            || self.visited_parent_edges > limits.max_edges
            || self.metadata_bytes == 0
            || self.metadata_bytes > limits.max_metadata_bytes
            || self.commits.len() > scanned
            || self.commits.len() > options.limit
            || scanned > options.scan_limit
            || (scanned == 0 && (!self.root_reached || self.after == 0))
            || (!self.root_reached
                && self.commits.len() != options.limit
                && scanned != options.scan_limit
                && self.visited_commits != limits.max_commits)
            || self.next_after
                != (!self.root_reached
                    && self.visited_commits < HistoryLimits::default().max_commits)
                    .then_some(self.visited_commits)
        {
            return Err(HistoryError::InvalidOptions);
        }
        let matcher =
            Matcher::new(&options.message_contains).ok_or(HistoryError::InvalidOptions)?;
        let mut seen = BTreeSet::new();
        let mut bytes = 0;
        let mut edges = 0;
        for commit in &self.commits {
            super::super::charge(
                &mut bytes,
                commit.body.len(),
                self.metadata_bytes,
                "metadata bytes",
            )?;
            super::super::charge(
                &mut edges,
                commit.parents.len(),
                self.visited_parent_edges,
                "commit edges",
            )?;
            check_oid(format, commit.tree)?;
            for parent in &commit.parents {
                check_oid(format, *parent)?;
            }
            if commit
                .parents
                .first()
                .is_some_and(|parent| seen.contains(parent) || *parent == commit.id)
            {
                return Err(HistoryError::CyclicHistory);
            }
            if commit.parents.is_empty()
                && (!self.root_reached || self.commits.last().map(|row| row.id) != Some(commit.id))
            {
                return Err(HistoryError::InvalidOptions);
            }
            if commit.body.len() > 64 * 1024
                || !seen.insert(commit.id)
                || git_object_id(format, GitObjectKind::Commit, &commit.body) != commit.id
                || !matcher.contains(&commit.body, || Ok::<(), HistoryError>(()))?
            {
                return Err(HistoryError::InvalidObject(commit.id));
            }
        }
        if self.commits.len() == scanned {
            if (self.after == 0 && self.commits.first().map(|row| row.id) != Some(self.tip))
                || self
                    .commits
                    .windows(2)
                    .any(|pair| pair[0].parents.first() != Some(&pair[1].id))
            {
                return Err(HistoryError::InvalidOptions);
            }
        }
        if (self.commits.len() == scanned || self.commits.len() == options.limit)
            && self
                .commits
                .last()
                .is_some_and(|row| row.parents.is_empty() != self.root_reached)
        {
            return Err(HistoryError::InvalidOptions);
        }
        Ok(())
    }
}

pub fn first_parent_message_history(
    source: &impl HistorySource,
    format: GitHashAlgorithm,
    tip: GitOid,
    options: &FirstParentMessageOptions,
) -> Result<FirstParentMessagePage, HistoryError> {
    options.validate()?;
    if options
        .cursor
        .as_ref()
        .is_some_and(|cursor| cursor.position.tip != tip)
    {
        return Err(HistoryError::InvalidOptions);
    }
    let matcher = Matcher::new(&options.message_contains).ok_or(HistoryError::InvalidOptions)?;
    let log = options.prefix_options().log_options();
    if log.after == log.limits.max_commits {
        return Err(HistoryError::Budget("commits"));
    }
    let end = (log.after + options.scan_limit).min(log.limits.max_commits);
    let page = walk_first_parent(source, format, tip, log, Some(end), |body| {
        matcher.contains(body, || source.checkpoint().map_err(HistoryError::Source))
    })?;
    Ok(FirstParentMessagePage {
        tip,
        message_sha256: sha256_digest(&options.message_contains),
        after: page.after,
        next_after: page
            .next_after
            .filter(|after| *after < HistoryLimits::default().max_commits),
        root_reached: page.root_reached,
        commits: page.commits,
        visited_commits: page.visited_commits,
        visited_parent_edges: page.visited_parent_edges,
        metadata_bytes: page.metadata_bytes,
    })
}
