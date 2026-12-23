//! Bounded immutable staging in one native transaction.
//!
//! This groups physical writes without creating a repository decision or
//! changing the write-once law. Only the authority-head operation publishes.
//! Cached comparisons use committed bytes; newly inserted bytes enter the
//! cache only after the whole transaction's COMMIT has completed.

use super::{
    AuthorityRefusal, Cx, EngineError, FsqliteAuthorityStore, ImmutableKey, ImmutableRead,
    PutOutcome, PutStep, TransientClass, blob, cap, compare_stored_body, interpret_put_if_absent,
    read_blob,
};

impl FsqliteAuthorityStore {
    /// One attempt of the public batch operation. Its caller preflights the
    /// authority batch count/byte limits before entering the retry driver.
    pub(super) async fn put_batch_once<Caps>(
        &self,
        cx: &Cx<Caps>,
        entries: &[(ImmutableKey, Vec<u8>)],
    ) -> Result<Vec<PutOutcome>, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        self.put_batch_once_with_kind(
            cx,
            entries,
            crate::durability::AuthorityTransactionKind::PutImmutableBodyBatch,
        )
        .await
    }

    /// One attempt of a batched immutable insert with an explicit transaction
    /// durability kind (`PutImmutableBodyBatch` or `StageImmutableBodyBatchForHeadPublication`).
    pub(super) async fn put_batch_once_with_kind<Caps>(
        &self,
        cx: &Cx<Caps>,
        entries: &[(ImmutableKey, Vec<u8>)],
        kind: crate::durability::AuthorityTransactionKind,
    ) -> Result<Vec<PutOutcome>, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        for (_, body) in entries {
            self.admit_body(body)?;
        }
        let mut lease = self.operation(cx).await?;
        let mut outcomes = Vec::with_capacity(entries.len());
        let mut all_cached = true;
        for (key, body) in entries {
            checkpoint(cx)?;
            let cached = self.bodies.matches(key.as_bytes(), body).map(|identical| {
                if identical {
                    PutOutcome::IdenticalRetry
                } else {
                    PutOutcome::Conflict
                }
            });
            all_cached &= cached.is_some();
            outcomes.push(cached);
        }
        if all_cached {
            return settled(outcomes);
        }

        let deferred = matches!(
            crate::durability::commit_sync_mode(kind),
            crate::durability::CommitSyncMode::DeferredCoveredByHeadSync { .. }
        );
        if deferred {
            self.enter_deferred_commit_sync(cx).await?;
        }
        if let Err(cause) = self.begin(cx, &mut lease).await {
            if deferred {
                self.finalize_deferred_commit_sync_err(cx).await;
            }
            return Err(cause);
        }
        let attempt = self.stage_batch(cx, entries, &mut outcomes).await;
        let outcomes = match attempt {
            Ok(()) => match settled(outcomes) {
                Ok(outcomes) => outcomes,
                Err(cause) => {
                    let cause = self.rollback_after(cx, &mut lease, cause).await;
                    if deferred {
                        self.finalize_deferred_commit_sync_err(cx).await;
                    }
                    return Err(cause);
                }
            },
            Err(cause) => {
                let cause = self.rollback_after(cx, &mut lease, cause).await;
                if deferred {
                    self.finalize_deferred_commit_sync_err(cx).await;
                }
                return Err(cause);
            }
        };
        if let Err(cause) = self.commit(cx, &mut lease, kind).await {
            let cause = self.rollback_after(cx, &mut lease, cause).await;
            if deferred {
                self.finalize_deferred_commit_sync_err(cx).await;
            }
            return Err(cause);
        }
        if deferred {
            self.finalize_deferred_commit_sync_ok(cx).await?;
        }
        // Do not turn a completed COMMIT into cancellation afterwards. These
        // bounded cache inserts retain already committed bytes only, and the
        // exact terminal answer remains available to the caller.
        for ((key, body), outcome) in entries.iter().zip(&outcomes) {
            if matches!(outcome, PutOutcome::Created | PutOutcome::IdenticalRetry) {
                self.bodies.insert(key.as_bytes(), body);
            }
        }
        Ok(outcomes)
    }

    /// Read a bounded batch of immutable bodies inside at most one read-only
    /// snapshot transaction. Present rows warm the bounded write-once cache;
    /// absent slots are never cached.
    pub(super) async fn read_batch_once<Caps>(
        &self,
        cx: &Cx<Caps>,
        keys: &[ImmutableKey],
    ) -> Result<Vec<ImmutableRead>, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        if keys.len() > fgit_authority::MAX_IMMUTABLE_BATCH_ITEMS {
            return Err(EngineError::Contract(AuthorityRefusal::CapacityExhausted {
                occupancy: keys.len(),
                limit: fgit_authority::MAX_IMMUTABLE_BATCH_ITEMS,
            }));
        }
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let mut lease = self.operation(cx).await?;
        let mut results = Vec::with_capacity(keys.len());
        let mut all_cached = true;
        for key in keys {
            checkpoint(cx)?;
            let cached = self.bodies.get(key.as_bytes()).map(ImmutableRead::Present);
            all_cached &= cached.is_some();
            results.push(cached);
        }
        if all_cached {
            return settled_reads(results);
        }

        self.begin(cx, &mut lease).await?;
        let attempt = self.load_batch_reads(cx, keys, &mut results).await;
        match attempt {
            Ok(()) => {
                if let Err(error) = self.connection.rollback_transaction(cx).await {
                    return Err(EngineError::from(&error));
                }
                lease.finalized();
                checkpoint(cx)?;
                settled_reads(results)
            }
            Err(cause) => Err(self.rollback_after(cx, &mut lease, cause).await),
        }
    }

    async fn load_batch_reads<Caps>(
        &self,
        cx: &Cx<Caps>,
        keys: &[ImmutableKey],
        results: &mut [Option<ImmutableRead>],
    ) -> Result<(), EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        let pending: Vec<usize> = results
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| slot.is_none().then_some(idx))
            .collect();
        for group in pending.chunks(16) {
            checkpoint(cx)?;
            if group.len() == 1 {
                let idx = group[0];
                let rows = self
                    .query(cx, "body.read", &[blob(keys[idx].as_bytes())])
                    .await?;
                match rows.first() {
                    None => results[idx] = Some(ImmutableRead::Absent),
                    Some(row) => {
                        let body = read_blob(row, 0)?;
                        self.bodies.insert(keys[idx].as_bytes(), body);
                        results[idx] = Some(ImmutableRead::Present(body.to_vec()));
                    }
                }
                continue;
            }
            let last_key = keys[*group.last().expect("chunk is nonempty")].as_bytes();
            let mut params = Vec::with_capacity(16);
            for &idx in group {
                params.push(blob(keys[idx].as_bytes()));
            }
            while params.len() < 16 {
                params.push(blob(last_key));
            }
            let rows = self.query(cx, "body.read_16", &params).await?;
            let mut found = std::collections::HashMap::with_capacity(rows.len());
            for row in &rows {
                let key_bytes = read_blob(row, 0)?;
                let body_bytes = read_blob(row, 1)?;
                self.bodies.insert(key_bytes, body_bytes);
                found.insert(key_bytes, body_bytes);
            }
            for &idx in group {
                results[idx] = Some(match found.get(keys[idx].as_bytes()) {
                    Some(body) => ImmutableRead::Present((*body).to_vec()),
                    None => ImmutableRead::Absent,
                });
            }
        }
        checkpoint(cx)
    }

    pub(super) async fn stage_batch<Caps>(
        &self,
        cx: &Cx<Caps>,
        entries: &[(ImmutableKey, Vec<u8>)],
        outcomes: &mut [Option<PutOutcome>],
    ) -> Result<(), EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        // COUNT is a table scan. It runs at most once for this finite
        // transaction, and not at all when the rowid bound proves that no entry
        // can reach the limit (frankengit-8b50); only actual new rows increase
        // the in-transaction occupancy. The engine's commit validation still
        // arbitrates concurrent writers.
        let mut occupancy = if self.bodies_certainly_fit(cx, entries.len()).await? {
            None
        } else {
            Some(self.occupancy(cx, "body.count").await?)
        };
        let limit = self.limits.immutable_slots;
        let pending: Vec<usize> = outcomes
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| slot.is_none().then_some(idx))
            .collect();
        for group in pending.chunks(16) {
            checkpoint(cx)?;
            let fits_group = occupancy.is_none_or(|occ| occ.saturating_add(group.len()) <= limit);
            if group.len() == 16 && fits_group && all_distinct_keys(entries, group) {
                let mut insert_params = Vec::with_capacity(32);
                for &idx in group {
                    insert_params.push(blob(entries[idx].0.as_bytes()));
                    insert_params.push(blob(&entries[idx].1));
                }
                let created_rows = self
                    .query(cx, "body.put_if_absent_16", &insert_params)
                    .await?;
                if let Some(occ) = &mut occupancy {
                    *occ += created_rows.len();
                }
                if created_rows.len() == 16 {
                    for &idx in group {
                        outcomes[idx] = Some(PutOutcome::Created);
                    }
                    continue;
                }
                let mut created = std::collections::HashSet::with_capacity(created_rows.len());
                for row in &created_rows {
                    created.insert(read_blob(row, 0)?);
                }
                for &idx in group {
                    checkpoint(cx)?;
                    let (key, body) = &entries[idx];
                    if created.contains(key.as_bytes()) {
                        outcomes[idx] = Some(PutOutcome::Created);
                        continue;
                    }
                    let rows = self.query(cx, "body.read", &[blob(key.as_bytes())]).await?;
                    let row = rows.first().ok_or(EngineError::RowMissing {
                        statement: "body.read",
                    })?;
                    outcomes[idx] = Some(compare_stored_body(read_blob(row, 0)?, body));
                }
                continue;
            }
            for &idx in group {
                checkpoint(cx)?;
                let (key, body) = &entries[idx];
                if let Some(occ) = occupancy
                    && occ >= limit
                {
                    // A full store must still answer identical retries and
                    // conflicts, including a key created earlier in this batch.
                    let rows = self.query(cx, "body.read", &[blob(key.as_bytes())]).await?;
                    let row = rows.first().ok_or(EngineError::Contract(
                        AuthorityRefusal::CapacityExhausted {
                            occupancy: occ,
                            limit,
                        },
                    ))?;
                    outcomes[idx] = Some(compare_stored_body(read_blob(row, 0)?, body));
                    continue;
                }
                let changed = self
                    .execute(
                        cx,
                        "body.put_if_absent",
                        &[blob(key.as_bytes()), blob(body)],
                    )
                    .await?;
                outcomes[idx] = Some(match interpret_put_if_absent(changed) {
                    PutStep::Created => {
                        if let Some(occ) = &mut occupancy {
                            *occ += 1;
                        }
                        PutOutcome::Created
                    }
                    PutStep::OccupiedNeedsComparison => {
                        let rows = self.query(cx, "body.read", &[blob(key.as_bytes())]).await?;
                        let row = rows.first().ok_or(EngineError::RowMissing {
                            statement: "body.read",
                        })?;
                        compare_stored_body(read_blob(row, 0)?, body)
                    }
                });
            }
        }
        checkpoint(cx)
    }
}

fn checkpoint<Caps>(cx: &Cx<Caps>) -> Result<(), EngineError>
where
    Caps: cap::SubsetOf<cap::All>,
    cap::None: cap::SubsetOf<Caps>,
{
    if cx.is_cancel_requested() || cx.checkpoint().is_err() {
        Err(EngineError::Engine(TransientClass::Cancelled))
    } else {
        Ok(())
    }
}

fn settled(outcomes: Vec<Option<PutOutcome>>) -> Result<Vec<PutOutcome>, EngineError> {
    outcomes
        .into_iter()
        .map(|outcome| outcome.ok_or(EngineError::Contract(AuthorityRefusal::Unavailable)))
        .collect()
}

fn settled_reads(reads: Vec<Option<ImmutableRead>>) -> Result<Vec<ImmutableRead>, EngineError> {
    reads
        .into_iter()
        .map(|read| read.ok_or(EngineError::Contract(AuthorityRefusal::Unavailable)))
        .collect()
}

fn all_distinct_keys(entries: &[(ImmutableKey, Vec<u8>)], group: &[usize]) -> bool {
    for (pos, &left) in group.iter().enumerate() {
        for &right in &group[pos + 1..] {
            if entries[left].0 == entries[right].0 {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
#[path = "immutable_batch/tests.rs"]
mod tests;
