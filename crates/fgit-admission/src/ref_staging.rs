//! Temporary successors over an exclusively borrowed preparation map.
//!
//! Only local derived memory is restored here. Dropping this guard says
//! nothing about immutable writes, cancellation completion or publication.

use super::{BTreeMap, CanonicalRefState, GitOid, RefEffect, RefName, RefusalCode};

pub(super) enum RefStateInput<'a> {
    Owned(CanonicalRefState),
    Borrowed(&'a mut CanonicalRefState, Option<&'a mut bool>),
}

impl<'a> RefStateInput<'a> {
    pub(super) fn apply(
        self,
        effects: &BTreeMap<RefName, RefEffect>,
    ) -> Result<PreparedRefState<'a>, RefusalCode> {
        match self {
            Self::Owned(state) => state.into_applied(effects).map(PreparedRefState::Owned),
            Self::Borrowed(state, active) => {
                if active.as_deref().is_some_and(|active| *active) {
                    return Err(RefusalCode::InternalInvariantBreach);
                }
                state.validate_head_effects(effects)?;
                // Allocate the complete undo set before changing any ref. It
                // contains only touched names, including previously absent refs.
                let undo = effects
                    .keys()
                    .map(|name| (name.clone(), state.refs.get(name).copied()))
                    .collect();
                let mut temporary = TemporaryRefState {
                    state,
                    undo,
                    active,
                };
                // A leaked guard must not make an unrestored successor usable.
                // The driver checks this marker before interpreting the result.
                if let Some(active) = temporary.active.as_deref_mut() {
                    *active = true;
                }
                temporary.state.apply_ref_effects(effects);
                temporary.state.validate_ref_namespaces(effects)?;
                Ok(PreparedRefState::Borrowed(temporary))
            }
        }
    }
}

#[derive(Debug)]
pub(super) enum PreparedRefState<'a> {
    Owned(CanonicalRefState),
    Borrowed(TemporaryRefState<'a>),
}

impl PreparedRefState<'_> {
    pub(super) const fn state(&self) -> &CanonicalRefState {
        match self {
            Self::Owned(state) => state,
            Self::Borrowed(temporary) => temporary.state,
        }
    }

    pub(super) fn into_owned(self) -> CanonicalRefState {
        match self {
            Self::Owned(state) => state,
            Self::Borrowed(temporary) => temporary.state.clone(),
        }
    }

    #[cfg(test)]
    pub(super) fn undo_len(&self) -> Option<usize> {
        match self {
            Self::Owned(_) => None,
            Self::Borrowed(temporary) => Some(temporary.undo.len()),
        }
    }
}

impl Clone for PreparedRefState<'_> {
    fn clone(&self) -> Self {
        // Explicitly cloning a preparation creates an independent owned state;
        // a mutable borrow and its restoration responsibility are never copied.
        Self::Owned(self.state().clone())
    }
}

impl PartialEq for PreparedRefState<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.state() == other.state()
    }
}

impl Eq for PreparedRefState<'_> {}

#[derive(Debug)]
pub(super) struct TemporaryRefState<'a> {
    state: &'a mut CanonicalRefState,
    undo: Vec<(RefName, Option<GitOid>)>,
    active: Option<&'a mut bool>,
}

impl Drop for TemporaryRefState<'_> {
    fn drop(&mut self) {
        for (name, previous) in self.undo.drain(..) {
            match previous {
                Some(oid) => {
                    self.state.refs.insert(name, oid);
                }
                None => {
                    self.state.refs.remove(&name);
                }
            }
        }
        if let Some(active) = self.active.as_deref_mut() {
            *active = false;
        }
    }
}
