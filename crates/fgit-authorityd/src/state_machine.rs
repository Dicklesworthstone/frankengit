#![forbid(unsafe_code)]
//! Deterministic replicated `AuthorityStore` state machine applied identically
//! across every consensus replica.
//!
//! Version tokens are derived deterministically from
//! `(instance_id, log_term, log_index, token_seq)` via SHA-256 so every
//! replica derives identical ABA-safe tokens and any newly elected leader
//! authenticates receipts minted by a previous leader without clock or RNG drift.

use std::collections::BTreeMap;

use fgit_authority::{
    AuthenticatedHead, AuthorityFailure, AuthorityLimits, AuthorityRefusal, AuthorityVersionToken,
    CasOutcome, HeadInit, HeadKey, HeadRead, HeadReadReceipt, ImmutableKey, ImmutableRead,
    PutOutcome, StoreInstanceId, VERSION_TOKEN_BYTES,
};
use fgit_crypto::sha256_digest;
use fgit_types::HeadGeneration;

/// One deterministic state-machine mutation carried in a committed log entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplicatedCommand {
    /// Leader term barrier committed on election (Raft Figure 8 safety).
    NoOp,
    PutIfAbsent {
        key: ImmutableKey,
        body: Vec<u8>,
    },
    InitializeHead {
        key: HeadKey,
        generation: HeadGeneration,
        body: Vec<u8>,
    },
    CompareExchangeHead {
        key: HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: Vec<u8>,
    },
    PublishHeadWithOutcomes {
        key: HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: Vec<u8>,
        outcomes: Vec<(ImmutableKey, Vec<u8>)>,
        witness_bound_to: AuthorityVersionToken,
    },
}

/// Result produced when one committed [`ReplicatedCommand`] is applied.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AppliedOutput {
    NoOp,
    PutIfAbsent(Result<PutOutcome, AuthorityFailure>),
    InitializeHead(Result<HeadInit, AuthorityFailure>),
    CompareExchangeHead(Result<CasOutcome, AuthorityFailure>),
    PublishHeadWithOutcomes(Result<CasOutcome, AuthorityFailure>),
}

#[derive(Clone, Debug)]
struct HeadSlot {
    token: AuthorityVersionToken,
    generation: HeadGeneration,
    body: Vec<u8>,
}

#[derive(Clone, Debug)]
struct IssuedVersion {
    key: HeadKey,
    generation: HeadGeneration,
    body: Vec<u8>,
}

struct PublishWithOutcomesArgs<'a> {
    log_index: u64,
    log_term: u64,
    key: &'a HeadKey,
    expected: AuthorityVersionToken,
    new_generation: HeadGeneration,
    new_body: &'a [u8],
    outcomes: &'a [(ImmutableKey, Vec<u8>)],
    witness_bound_to: AuthorityVersionToken,
}

/// Deterministic replicated state machine backing `fgit-authorityd`.
#[derive(Clone, Debug)]
pub struct StateMachine {
    instance: StoreInstanceId,
    limits: AuthorityLimits,
    immutable: BTreeMap<ImmutableKey, Vec<u8>>,
    heads: BTreeMap<HeadKey, HeadSlot>,
    issuance: BTreeMap<AuthorityVersionToken, IssuedVersion>,
    token_seq: u64,
    last_applied: u64,
}

impl StateMachine {
    /// Creates an empty deterministic state machine for `instance`.
    #[must_use]
    pub fn new(instance: StoreInstanceId, limits: AuthorityLimits) -> Self {
        Self {
            instance,
            limits,
            immutable: BTreeMap::new(),
            heads: BTreeMap::new(),
            issuance: BTreeMap::new(),
            token_seq: 0,
            last_applied: 0,
        }
    }

    #[must_use]
    pub const fn instance_id(&self) -> StoreInstanceId {
        self.instance
    }

    #[must_use]
    pub const fn limits(&self) -> AuthorityLimits {
        self.limits
    }

    #[must_use]
    pub const fn last_applied(&self) -> u64 {
        self.last_applied
    }

    #[must_use]
    pub fn head_generation(&self, key: &HeadKey) -> Option<HeadGeneration> {
        self.heads.get(key).map(|s| s.generation)
    }

    #[must_use]
    pub fn read_immutable(&self, key: &ImmutableKey) -> ImmutableRead {
        match self.immutable.get(key) {
            Some(body) => ImmutableRead::Present(body.clone()),
            None => ImmutableRead::Absent,
        }
    }

    #[must_use]
    pub fn read_head(&self, key: &HeadKey) -> HeadRead {
        match self.heads.get(key) {
            Some(slot) => HeadRead::Present(HeadReadReceipt::new(
                key.clone(),
                slot.token,
                slot.generation,
                slot.body.clone(),
            )),
            None => HeadRead::Absent,
        }
    }

    /// Confirms whether this replicated cluster minted `receipt` verbatim.
    pub fn authenticate_head_receipt(
        &self,
        receipt: &HeadReadReceipt,
    ) -> Result<AuthenticatedHead, AuthorityFailure> {
        let Some(issued) = self.issuance.get(&receipt.token()) else {
            return Err(AuthorityFailure::Refused(
                AuthorityRefusal::UnknownVersionToken,
            ));
        };
        if &issued.key != receipt.key() {
            return Err(AuthorityFailure::Refused(
                AuthorityRefusal::TokenKeyMismatch,
            ));
        }
        if issued.generation != receipt.generation() {
            return Err(AuthorityFailure::Refused(
                AuthorityRefusal::TokenGenerationMismatch,
            ));
        }
        if issued.body.as_slice() != receipt.body() {
            return Err(AuthorityFailure::Refused(
                AuthorityRefusal::TokenBodyMismatch,
            ));
        }
        Ok(AuthenticatedHead::new(receipt.clone(), self.instance))
    }

    /// Applies one committed log entry `(log_index, log_term, cmd)` deterministically.
    pub fn apply(
        &mut self,
        log_index: u64,
        log_term: u64,
        cmd: &ReplicatedCommand,
    ) -> AppliedOutput {
        self.last_applied = log_index;
        match cmd {
            ReplicatedCommand::NoOp => AppliedOutput::NoOp,
            ReplicatedCommand::PutIfAbsent { key, body } => {
                AppliedOutput::PutIfAbsent(self.apply_put_if_absent(key, body))
            }
            ReplicatedCommand::InitializeHead {
                key,
                generation,
                body,
            } => AppliedOutput::InitializeHead(self.apply_initialize_head(
                log_index,
                log_term,
                key,
                *generation,
                body,
            )),
            ReplicatedCommand::CompareExchangeHead {
                key,
                expected,
                new_generation,
                new_body,
            } => AppliedOutput::CompareExchangeHead(self.apply_cas(
                log_index,
                log_term,
                key,
                *expected,
                *new_generation,
                new_body,
            )),
            ReplicatedCommand::PublishHeadWithOutcomes {
                key,
                expected,
                new_generation,
                new_body,
                outcomes,
                witness_bound_to,
            } => AppliedOutput::PublishHeadWithOutcomes(self.apply_publish_with_outcomes(
                PublishWithOutcomesArgs {
                    log_index,
                    log_term,
                    key,
                    expected: *expected,
                    new_generation: *new_generation,
                    new_body,
                    outcomes,
                    witness_bound_to: *witness_bound_to,
                },
            )),
        }
    }

    fn check_body(&self, body: &[u8]) -> Result<(), AuthorityFailure> {
        if body.len() > self.limits.body_bytes {
            return Err(AuthorityFailure::Refused(AuthorityRefusal::BodyTooLarge {
                len: body.len(),
                limit: self.limits.body_bytes,
            }));
        }
        Ok(())
    }

    fn mint_token(&mut self, log_index: u64, log_term: u64) -> AuthorityVersionToken {
        self.token_seq = self.token_seq.saturating_add(1);
        let mut preimage = Vec::with_capacity(64);
        preimage.extend_from_slice(b"frankengit/authorityd/token/v1\0");
        preimage.extend_from_slice(&self.instance.raw().to_be_bytes());
        preimage.extend_from_slice(&log_term.to_be_bytes());
        preimage.extend_from_slice(&log_index.to_be_bytes());
        preimage.extend_from_slice(&self.token_seq.to_be_bytes());
        let digest = sha256_digest(&preimage);
        let mut raw = [0_u8; VERSION_TOKEN_BYTES];
        raw.copy_from_slice(&digest[..VERSION_TOKEN_BYTES]);
        AuthorityVersionToken::from_opaque_bytes(raw)
    }

    fn apply_put_if_absent(
        &mut self,
        key: &ImmutableKey,
        body: &[u8],
    ) -> Result<PutOutcome, AuthorityFailure> {
        self.check_body(body)?;
        if let Some(existing) = self.immutable.get(key) {
            return Ok(if existing.as_slice() == body {
                PutOutcome::IdenticalRetry
            } else {
                PutOutcome::Conflict
            });
        }
        if self.immutable.len() >= self.limits.immutable_slots {
            return Err(AuthorityFailure::Refused(
                AuthorityRefusal::CapacityExhausted {
                    occupancy: self.immutable.len(),
                    limit: self.limits.immutable_slots,
                },
            ));
        }
        self.immutable.insert(key.clone(), body.to_vec());
        Ok(PutOutcome::Created)
    }

    fn apply_initialize_head(
        &mut self,
        log_index: u64,
        log_term: u64,
        key: &HeadKey,
        generation: HeadGeneration,
        body: &[u8],
    ) -> Result<HeadInit, AuthorityFailure> {
        self.check_body(body)?;
        if let Some(existing) = self.heads.get(key) {
            if existing.generation == generation && existing.body.as_slice() == body {
                return Ok(HeadInit::IdenticalRetry(HeadReadReceipt::new(
                    key.clone(),
                    existing.token,
                    existing.generation,
                    existing.body.clone(),
                )));
            }
            return Ok(HeadInit::Conflict);
        }
        if self.heads.len() >= self.limits.head_slots {
            return Err(AuthorityFailure::Refused(
                AuthorityRefusal::CapacityExhausted {
                    occupancy: self.heads.len(),
                    limit: self.limits.head_slots,
                },
            ));
        }
        if self.issuance.len() >= self.limits.version_tokens {
            return Err(AuthorityFailure::Refused(
                AuthorityRefusal::CapacityExhausted {
                    occupancy: self.issuance.len(),
                    limit: self.limits.version_tokens,
                },
            ));
        }
        let token = self.mint_token(log_index, log_term);
        self.issuance.insert(
            token,
            IssuedVersion {
                key: key.clone(),
                generation,
                body: body.to_vec(),
            },
        );
        let slot = HeadSlot {
            token,
            generation,
            body: body.to_vec(),
        };
        let receipt = HeadReadReceipt::new(key.clone(), token, generation, body.to_vec());
        self.heads.insert(key.clone(), slot);
        Ok(HeadInit::Created(receipt))
    }

    fn apply_cas(
        &mut self,
        log_index: u64,
        log_term: u64,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
    ) -> Result<CasOutcome, AuthorityFailure> {
        self.check_body(new_body)?;
        let Some(issued) = self.issuance.get(&expected) else {
            return Err(AuthorityFailure::Refused(
                AuthorityRefusal::UnknownVersionToken,
            ));
        };
        if &issued.key != key {
            return Err(AuthorityFailure::Refused(
                AuthorityRefusal::TokenKeyMismatch,
            ));
        }
        let Some(slot) = self.heads.get(key) else {
            return Err(AuthorityFailure::Refused(AuthorityRefusal::HeadAbsent));
        };
        if slot.token != expected {
            return Ok(CasOutcome::PredecessorMismatch);
        }
        if new_generation <= slot.generation {
            return Err(AuthorityFailure::Refused(
                AuthorityRefusal::NonMonotoneGeneration {
                    current: slot.generation,
                    proposed: new_generation,
                },
            ));
        }
        if self.issuance.len() >= self.limits.version_tokens {
            return Err(AuthorityFailure::Refused(
                AuthorityRefusal::CapacityExhausted {
                    occupancy: self.issuance.len(),
                    limit: self.limits.version_tokens,
                },
            ));
        }
        let token = self.mint_token(log_index, log_term);
        self.issuance.insert(
            token,
            IssuedVersion {
                key: key.clone(),
                generation: new_generation,
                body: new_body.to_vec(),
            },
        );
        let receipt = HeadReadReceipt::new(key.clone(), token, new_generation, new_body.to_vec());
        self.heads.insert(
            key.clone(),
            HeadSlot {
                token,
                generation: new_generation,
                body: new_body.to_vec(),
            },
        );
        Ok(CasOutcome::Committed(receipt))
    }

    fn apply_publish_with_outcomes(
        &mut self,
        args: PublishWithOutcomesArgs<'_>,
    ) -> Result<CasOutcome, AuthorityFailure> {
        let PublishWithOutcomesArgs {
            log_index,
            log_term,
            key,
            expected,
            new_generation,
            new_body,
            outcomes,
            witness_bound_to,
        } = args;
        if witness_bound_to != expected {
            return Err(AuthorityFailure::Refused(
                AuthorityRefusal::TokenKeyMismatch,
            ));
        }
        self.check_body(new_body)?;
        for (_, b) in outcomes {
            self.check_body(b)?;
        }
        let Some(issued) = self.issuance.get(&expected) else {
            return Err(AuthorityFailure::Refused(
                AuthorityRefusal::UnknownVersionToken,
            ));
        };
        if &issued.key != key {
            return Err(AuthorityFailure::Refused(
                AuthorityRefusal::TokenKeyMismatch,
            ));
        }
        let Some(slot) = self.heads.get(key) else {
            return Err(AuthorityFailure::Refused(AuthorityRefusal::HeadAbsent));
        };
        if slot.token != expected {
            return Ok(CasOutcome::PredecessorMismatch);
        }
        if new_generation <= slot.generation {
            return Err(AuthorityFailure::Refused(
                AuthorityRefusal::NonMonotoneGeneration {
                    current: slot.generation,
                    proposed: new_generation,
                },
            ));
        }
        // Validate every outcome key against existing state AND intra-batch duplicates
        // BEFORE mutating a single slot (all-or-nothing §5.2 atomicity).
        let mut to_insert: Vec<(ImmutableKey, Vec<u8>)> = Vec::new();
        for (outcome_key, bytes) in outcomes {
            if let Some((_, staged)) = to_insert.iter().find(|(k, _)| k == outcome_key) {
                if staged.as_slice() != bytes.as_slice() {
                    return Err(AuthorityFailure::Refused(
                        AuthorityRefusal::TokenBodyMismatch,
                    ));
                }
                continue;
            }
            match self.immutable.get(outcome_key) {
                Some(existing) if existing.as_slice() == bytes.as_slice() => {}
                Some(_) => {
                    return Err(AuthorityFailure::Refused(
                        AuthorityRefusal::TokenBodyMismatch,
                    ));
                }
                None => to_insert.push((outcome_key.clone(), bytes.clone())),
            }
        }
        if self.immutable.len().saturating_add(to_insert.len()) > self.limits.immutable_slots {
            return Err(AuthorityFailure::Refused(
                AuthorityRefusal::CapacityExhausted {
                    occupancy: self.immutable.len(),
                    limit: self.limits.immutable_slots,
                },
            ));
        }
        if self.issuance.len() >= self.limits.version_tokens {
            return Err(AuthorityFailure::Refused(
                AuthorityRefusal::CapacityExhausted {
                    occupancy: self.issuance.len(),
                    limit: self.limits.version_tokens,
                },
            ));
        }
        // All checks passed: commit every outcome entry AND replace head atomically.
        for (k, b) in to_insert {
            self.immutable.insert(k, b);
        }
        let token = self.mint_token(log_index, log_term);
        self.issuance.insert(
            token,
            IssuedVersion {
                key: key.clone(),
                generation: new_generation,
                body: new_body.to_vec(),
            },
        );
        let receipt = HeadReadReceipt::new(key.clone(), token, new_generation, new_body.to_vec());
        self.heads.insert(
            key.clone(),
            HeadSlot {
                token,
                generation: new_generation,
                body: new_body.to_vec(),
            },
        );
        Ok(CasOutcome::Committed(receipt))
    }
}
