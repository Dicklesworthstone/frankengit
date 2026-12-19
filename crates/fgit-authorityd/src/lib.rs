#![forbid(unsafe_code)]
//! Pure-Rust clustered `AuthorityStore` consensus daemon (`fgit-authorityd`,
//! Plan §47 Decision D2 / `docs/ADR-0019-CLUSTERED-AUTHORITY-STORE.md`).
//!
//! # Architectural properties
//! - `#![forbid(unsafe_code)]`, zero C/FFI, Asupersync-only (`asupersync 0.5.0`).
//! - Implements BOTH [`fgit_authority::AsyncAuthorityStore`] (including atomic
//!   single-linearization-point [`fgit_authority::AsyncAuthorityStore::publish_head_with_outcomes`])
//!   and [`fgit_authority::AuthorityStore`] over a replicated Raft-style
//!   majority-quorum log (`>= 3` nodes).
//! - Enforces strict term/epoch leader fencing so partitioned stale leaders
//!   refuse writes and linearizable reads, and minority partitions fail closed.
//! - Distinguishes `Staged -> Visible -> Durable` publication epochs and fails
//!   closed with [`ClusterError::HigherAcknowledgedRootUnresolved`] rather than
//!   silently rolling back to an older valid root (`AGENTS.md §5.5`).
//! - Graceful shutdown follows `request -> drain -> finalize`.

pub mod client;
pub mod node;
pub mod protocol;
pub mod state_machine;
pub mod wal;

pub use client::{ClusteredAuthorityStore, ClusteredClientConfig, PeerEndpoint};
pub use node::{AuthoritydNode, ClusterError, NodeConfig, NodeRole, PartitionMatrix};
pub use protocol::{ClusterStatusSnapshot, PublicationEpoch};
pub use state_machine::{ReplicatedCommand, StateMachine};
pub use wal::{LogEntry, WalError, WalMetadata, WriteAheadLog};
