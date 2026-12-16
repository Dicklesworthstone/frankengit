//! Bounded structural comparisons. Identical subtrees are never enumerated.
use super::{BTreeMap, BTreeSet, GitOid, HistoryError, HistorySource, Walker, check_oid, size_of};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Entry {
    pub(super) mode: u32,
    pub(super) oid: GitOid,
}
impl Entry {
    const fn directory(self) -> bool {
        self.mode == 0o040000
    }
    const fn regular(self) -> bool {
        matches!(self.mode, 0o100644 | 0o100755)
    }
}
pub(super) type Tree = BTreeMap<Vec<u8>, Entry>;
pub(super) struct Candidate {
    pub(super) entry: Entry,
    pub(super) witnesses: Vec<GitOid>,
}

pub(super) struct Changes<'a> {
    tree: GitOid,
    commit: GitOid,
    seeds: &'a BTreeSet<Vec<u8>>,
    candidates: &'a mut BTreeMap<Vec<u8>, Candidate>,
    before_stack: Vec<GitOid>,
    after_stack: Vec<GitOid>,
}
impl<'a> Changes<'a> {
    pub(super) const fn new(
        tree: GitOid,
        commit: GitOid,
        seeds: &'a BTreeSet<Vec<u8>>,
        candidates: &'a mut BTreeMap<Vec<u8>, Candidate>,
    ) -> Self {
        Self {
            tree,
            commit,
            seeds,
            candidates,
            before_stack: Vec::new(),
            after_stack: Vec::new(),
        }
    }
}

impl<S: HistorySource> Walker<'_, S> {
    fn tree(&mut self, id: GitOid) -> Result<Arc<Tree>, HistoryError> {
        self.step()?;
        check_oid(self.format, id)?;
        if let Some(tree) = self.trees.get(&id) {
            return Ok(Arc::clone(tree));
        }
        // The source's pre-allocation read limits apply before this returns.
        let entries = self.source.tree(id)?;
        self.source.checkpoint()?;
        super::charge(
            &mut self.tree_entries,
            entries.len(),
            self.limits.max_tree_entries,
            "tree entries",
        )?;
        let bytes = entries
            .iter()
            .try_fold(size_of::<(GitOid, Arc<Tree>)>(), |total, entry| {
                total
                    .checked_add(size_of::<(Vec<u8>, Entry)>())
                    .and_then(|n| n.checked_add(entry.name.len()))
                    .ok_or(HistoryError::Budget("related metadata"))
            })?;
        self.retain(bytes)?;
        let mut tree = Tree::new();
        for entry in entries {
            self.step()?;
            if entry.name.is_empty()
                || entry.name.len() > 4096
                || entry.name.contains(&0)
                || entry.name.contains(&b'/')
                || matches!(entry.name.as_slice(), b"." | b"..")
                || !matches!(
                    entry.mode,
                    0o040000 | 0o100644 | 0o100755 | 0o120000 | 0o160000
                )
            {
                return Err(HistoryError::InvalidTree);
            }
            check_oid(self.format, entry.oid)?;
            if tree
                .insert(
                    entry.name,
                    Entry {
                        mode: entry.mode,
                        oid: entry.oid,
                    },
                )
                .is_some()
            {
                return Err(HistoryError::InvalidTree);
            }
        }
        let tree = Arc::new(tree);
        self.trees.insert(id, Arc::clone(&tree));
        Ok(tree)
    }

    fn lookup(&mut self, root: Option<GitOid>, path: &[u8]) -> Result<Option<Entry>, HistoryError> {
        let Some(mut id) = root else { return Ok(None) };
        let mut parts = path.split(|byte| *byte == b'/').peekable();
        let mut ancestors = [None; 64];
        let mut depth = 0;
        while let Some(name) = parts.next() {
            self.step()?;
            if depth == ancestors.len() {
                return Err(HistoryError::Budget("related tree depth"));
            }
            if ancestors[..depth].contains(&Some(id)) {
                return Err(HistoryError::InvalidTree);
            }
            ancestors[depth] = Some(id);
            depth += 1;
            let tree = self.tree(id)?;
            let Some(entry) = tree.get(name).copied() else {
                return Ok(None);
            };
            if parts.peek().is_none() {
                return Ok(Some(entry));
            }
            if !entry.directory() {
                return Ok(None);
            }
            id = entry.oid;
        }
        Err(HistoryError::InvalidOptions)
    }

    pub(super) fn seeds_changed(
        &mut self,
        before: Option<GitOid>,
        after: GitOid,
        seeds: &BTreeSet<Vec<u8>>,
    ) -> Result<bool, HistoryError> {
        if before == Some(after) {
            return Ok(false);
        }
        for seed in seeds {
            self.step()?;
            let old = self.lookup(before, seed)?;
            let new = self.lookup(Some(after), seed)?;
            if old != new && old.into_iter().chain(new).any(|entry| !entry.directory()) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn changed(
        &mut self,
        before: Option<GitOid>,
        after: Option<GitOid>,
        prefix: &[u8],
        changes: &mut Changes<'_>,
    ) -> Result<(), HistoryError> {
        self.step()?;
        if before == after {
            return Ok(());
        }
        if changes.before_stack.len().max(changes.after_stack.len()) >= 64 {
            return Err(HistoryError::Budget("related tree depth"));
        }
        if before.is_some_and(|id| changes.before_stack.contains(&id))
            || after.is_some_and(|id| changes.after_stack.contains(&id))
        {
            return Err(HistoryError::InvalidTree);
        }
        if let Some(id) = before {
            changes.before_stack.push(id);
        }
        if let Some(id) = after {
            changes.after_stack.push(id);
        }
        let old = before.map(|id| self.tree(id)).transpose()?;
        let new = after.map(|id| self.tree(id)).transpose()?;
        let mut left = old
            .as_deref()
            .into_iter()
            .flat_map(|tree| tree.iter())
            .peekable();
        let mut right = new
            .as_deref()
            .into_iter()
            .flat_map(|tree| tree.iter())
            .peekable();
        loop {
            self.step()?;
            let name = match (left.peek().copied(), right.peek().copied()) {
                (Some((a, _)), Some((b, _))) => a.min(b).as_slice(),
                (Some((a, _)), None) | (None, Some((a, _))) => a.as_slice(),
                (None, None) => break,
            };
            let a = if left
                .peek()
                .is_some_and(|(value, _)| value.as_slice() == name)
            {
                left.next().map(|(_, entry)| *entry)
            } else {
                None
            };
            let b = if right
                .peek()
                .is_some_and(|(value, _)| value.as_slice() == name)
            {
                right.next().map(|(_, entry)| *entry)
            } else {
                None
            };
            if a == b {
                continue;
            }
            let length = prefix
                .len()
                .checked_add(usize::from(!prefix.is_empty()))
                .and_then(|n| n.checked_add(name.len()))
                .filter(|n| *n <= 4096)
                .ok_or(HistoryError::Budget("related path bytes"))?;
            let mut path = Vec::with_capacity(length);
            path.extend_from_slice(prefix);
            if !prefix.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(name);
            if a.into_iter().chain(b).any(|entry| !entry.directory()) {
                self.candidate(&path, changes)?;
            }
            let old_tree = a.filter(|entry| entry.directory()).map(|entry| entry.oid);
            let new_tree = b.filter(|entry| entry.directory()).map(|entry| entry.oid);
            if old_tree.is_some() || new_tree.is_some() {
                self.changed(old_tree, new_tree, &path, changes)?;
            }
        }
        if before.is_some() {
            changes.before_stack.pop();
        }
        if after.is_some() {
            changes.after_stack.pop();
        }
        Ok(())
    }

    fn candidate(&mut self, path: &[u8], changes: &mut Changes<'_>) -> Result<(), HistoryError> {
        self.step()?;
        if changes.seeds.contains(path) {
            return Ok(());
        }
        if let Some(candidate) = changes.candidates.get_mut(path) {
            if candidate.witnesses.last() != Some(&changes.commit) {
                self.retain(size_of::<GitOid>())?;
                candidate.witnesses.push(changes.commit);
            }
            return Ok(());
        }
        let Some(entry) = self
            .lookup(Some(changes.tree), path)?
            .filter(|entry| entry.regular())
        else {
            return Ok(());
        };
        self.retain(path.len() + size_of::<(Vec<u8>, Candidate)>() + size_of::<GitOid>())?;
        changes.candidates.insert(
            path.to_vec(),
            Candidate {
                entry,
                witnesses: vec![changes.commit],
            },
        );
        Ok(())
    }
}
