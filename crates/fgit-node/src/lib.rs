#![forbid(unsafe_code)]
// Nested authority and canonical-state futures exceed the default trait depth.
#![recursion_limit = "256"]
#![feature(random)]

//! One-process `FrankenGit` node assembly.
//!
//! This crate composes published subsystem boundaries only.  It opens the
//! admitted embedded `FrankenSQLite` authority profile on the node-owned
//! Asupersync runtime and places Git object bodies through the local immutable
//! object-fabric backend. Neither backend is represented by a node-owned map.
//!
//! Database opening and clean shutdown run through the owned runtime during
//! node lifecycle transitions. Authority operations themselves remain async:
//! no synchronous request-path adapter is introduced around the async engine.

extern crate self as fgit_node;

pub mod account_close;
pub use account_close::{
    ACCOUNT_DELETION_RECEIPT_SCHEMA, AccountDeletionCrashPoint, AccountDeletionOptions,
    AccountDeletionReceipt, AccountDeletionRefusal, DEFAULT_BACKUP_RETENTION_STATEMENT,
    DEFAULT_EDGE_GENERATED_PAGES_NOTE, HttpCredentialRegenTarget, MarkerScanReport,
    REPOSITORY_DELETION_TOMBSTONE_FILE, RepositoryPurgeReceipt, SshKeyRegenTarget,
    compute_account_deletion_retention_root, execute_account_deletion_from_storage,
    scan_paths_for_markers,
};
pub mod account_export;
pub use account_export::{
    ACCOUNT_EXPORT_MANIFEST_SCHEMA, AccountExportBounds, AccountExportCredential,
    AccountExportManifest, AccountExportOptions, AccountExportReceipt, AccountExportRefusal,
    AccountExportVerificationReceipt, AccountExportVerifyRefusal, DISCUSSION_ARCHIVE_SCHEMA,
    ExportBoundKind, ExportPartKind, ExportPartManifest, ExportRepositoryManifest,
    ExportedFileEntry, ISSUE_ARCHIVE_SCHEMA_V2, PULL_ARCHIVE_SCHEMA, PartExportEvent,
    VerifiedRepositoryReimport, export_account_from_storage, export_account_with_nodes_in,
    verify_account_export_by_reimport, verify_manifest_files_offline,
};
pub mod account_records;
pub mod capacity_quota;
pub use capacity_quota::{
    AccountCapacityCaps, AccountUsageView, CapWarningEvent, CapWarningState, CapWarningThreshold,
    CapacityCapKind, CapacityCapRefusal, CapacityQuotaConfig, CapacityQuotaError,
    CapacityQuotaStore, CapacityReconcileReport, CapacityReservationGuard, DailyUsageRecord,
    RepositoryUsageView, StoredBytesBreakdown,
};
pub mod principal_deprovision;
pub use principal_deprovision::{
    DeprovisionPrincipalRequest, DeprovisionTargetRepository, ExternalSubjectLinkRefusal,
    PrincipalDeprovisionReceipt, PrincipalDeprovisionRefusal, PrincipalReactivationReceipt,
};
mod admission_authentication;
pub mod agent_credentials;
pub mod agent_execution;
pub mod agent_journal;
pub mod agent_publication;
pub use agent_execution::{
    AGENT_EXECUTION_ENVELOPE_MAGIC, AGENT_EXECUTION_ENVELOPE_VERSION_MAJOR,
    AGENT_EXECUTION_ENVELOPE_VERSION_MINOR, AGENT_EXECUTION_LOG_SCHEMA, AGENT_EXECUTION_PROFILE,
    AgentCheckStrategy, AgentExecutionEnvelope, AgentExecutionLog, AgentExecutionReceipt,
    AgentExecutionRefusal, AgentExecutionRequest, AgentTargetBranch, CheckReceiptProvenance,
    ContainmentEvidence, EXECUTION_ENVELOPE_FILENAME, ExecutedCheckEvidence,
    MAX_EXECUTION_ENVELOPE_BYTES, MAX_UNTRUSTED_INSTRUCTION_BYTES, ModelHarnessProvenance,
    NodeCapabilityAdmissionExpectation, PreparedAgentExecution, RecoveredAgentExecution,
    current_authority_unix_seconds, decode_execution_envelope, encode_execution_envelope,
    migrate_execution_envelope_to_current, validate_untrusted_instruction_text,
};
pub mod agent_situation;
pub use agent_situation::{
    AGENT_SITUATION_COLLECTOR_PROFILE, AGENT_SITUATION_LOG_SCHEMA, ActivePeerRecord,
    AgentActionClass, AgentSituationBudgets, AgentSituationCollectionRequest,
    AgentSituationDisclosurePolicy, AgentSituationRefusal, CollectedAgentSituation,
    ComponentDisclosureLevel, DisclosedPeerSummary, SituationActionEligibility,
    SituationComponentObservation, SituationSearchHit, TestEvidenceRecord,
};
pub mod atp_transfer;
pub mod bounded_file;
pub mod clustered_authority;
pub use clustered_authority::{
    BackendEquivalenceReport, NodeAuthorityBackend, NodeAuthorityContext,
    verify_backend_rcr_equivalence,
};
pub mod coherence;
pub use coherence::{
    DEFAULT_COHERENCE_BUDGET, MAX_PACK_BITMAP_READ_BYTES, PACK_BITMAP_FILENAME,
    check_repository_sheaf_coherence_at_storage,
};
pub mod degradation_runtime;
pub mod durable_fs;
pub mod escrow_sync;
pub use degradation_runtime::{
    AllowedServiceMode, CanonicalDegradationEvaluator, DegradationDecisionReceipt,
    DegradationMatrix, DegradationPolicy, DegradationPolicyEvaluator, DeploymentProfile,
    DerivedProjectionHealth, FailureClass, ForbiddenBehavior, RuntimeDegradationRefusal,
    ServiceAction, enforce_head_floor_with_profile, run_runtime_degradation_conformance_probe,
};
pub mod evidence_exchange;
pub mod pipeline_budget;
pub mod verifier_keys;
pub use account_records::{
    AccountOperationRefusal, AuthenticatedAccountSession, CreateAccountAgentCredentialRequest,
    CreateAccountTokenRequest, IdentityAuthorityConfig, IssuedAccountAgentCredential,
    IssuedAccountToken, generate_account_session_token, valid_account_session_token,
    validate_agent_credential_lifetime, write_private_derived_file_atomic,
};
pub use evidence_exchange::{
    EvidenceExchangeNodeRefusal, ExportEvidencePackRequest, ExportedEvidencePack,
    ImportForeignEvidenceRequest, ImportedForeignEvidenceReceipt, LocalDirectoryArtifactResolver,
    PortableEvidencePack, SignExternalEvidencePackRequest, SignedExternalEvidencePack,
    UpstreamEvidenceSource, derive_origin_signing_key, generate_origin_root_secret_bytes,
    sign_external_evidence_pack,
};
pub use pipeline_budget::{
    ArrivalCurve, BreachReason, BudgetEnvelopeBreached, CertificateStatus, ComposedServiceCurve,
    HashDomainTag, NodePipelineBudgetTracker, PipelineBudgetCertificate, PipelineKind,
    QueueDiscipline, QueueMetricsSnapshot, QueueMonitorConfig, QueueObservation, SheddingAction,
    StageBudgetShare, StageServiceCurve, beta_clone_default, beta_push_default,
};
mod identity_records;
pub use identity_records::{
    AuthenticatedCanonicalToken, HeadDecisionEvidenceEntry, generate_principal_token,
    valid_principal_token,
};
pub mod plane_channel;
pub use plane_channel::{
    CreateAccountTokenIntent, CreateAgentCredentialIntent, IssuedPlaneCredential,
    PLANE_CHANNEL_LOG_SCHEMA, PLANE_CHANNEL_RESPONSE_SCHEMA, PLANE_MESSAGE_PAYLOAD_TYPE,
    PinnedPlaneKey, PlaneAdmissionReceipt, PlaneChannelConfig, PlaneChannelRefusal,
    PlaneCredentialKey, PlaneIntentKind, PlaneKeyRing, PlaneMessage, RevokeAccountTokenIntent,
    RevokeAgentCredentialIntent, StagedFileRef, StartAccountSessionIntent, VerifiedPlaneIntent,
    VerifiedPlaneMessage, derive_plane_idempotency_key, verify_signed_frame,
};
pub mod projections;
pub use fgit_forge::source_search::sharded_cold::{
    AuthorizedColdIndexView, ColdIndexError, IndexedColdDocument, ShardConfig,
    ShardedColdIndexManifest, SkippedPathReason, SkippedPathRecord,
};
pub use projections::{
    ForgeProjectionSyncOutcome, ForgeViewDomain, IVM_FORGE_PROJECTION_FILENAME,
    NodeFabricTreeReader, ProjectionDoctorReport, TreeIvmRefreshOutcome,
    check_repository_projections_at_storage,
};
pub use treefs_workspace::source_search::sharded_cold::NodeColdFabricReader;
pub mod releases_attachments;
pub mod s3_fifo;
pub use releases_attachments::{
    ATTACHMENT_TRUST_DOMAIN, AttachReleaseAssetInput, CreateAttachmentInput, CreateReleaseInput,
    CustodyByteTotals, CustodyDomain, DEFAULT_MAX_CUSTODY_BYTES, FORGE_CUSTODY_SUBDIR,
    HARD_MAX_CUSTODY_BYTES, MAX_BUFFERED_CUSTODY_BYTES, RECORDS_SIDECAR_SCHEMA,
    RELEASE_ASSET_TRUST_DOMAIN, ReleaseAttachmentRefusal, SidecarExportReceipt,
    SidecarImportReceipt, compute_custody_totals,
};
pub use s3_fifo::{
    A11LossMatrix, AdmissionAction, CacheDomainKey, CacheKeyBytes, CacheKeyKind,
    DEFAULT_S3_FIFO_SHARDS, EvictionPolicy, InsertOutcome, PosteriorCoreCard,
    RouteResidencyEvictionTracker, S3FifoCache, S3FifoConfig, S3FifoStats, ShardedS3FifoCache,
};

/// Guarded, checkpointed lexical and symbol maintenance on an explicitly owned
/// service lane. Standalone, HTTP and MCP services share this controller.
#[path = "bin/fg-index-maintain.rs"]
pub mod index_maintenance;

mod source_index_service;
pub use source_index_service::SourceIndexService;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::io::{self, Read, Write};
use std::mem::size_of;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use admission_authentication::{read_principal_snapshot_in, stage_principal_snapshot_in};
use fgit_admission::evidence::{
    AdmissionAuthentication, DURABLE_REFUSAL_EVIDENCE_DETAIL, DecisionEvidenceBodies,
    ForgeEventBatch as AdmissionForgeEventEvidence, InvariantEvidence, OutboxEffectBatch,
    PolicyDecisionRecord, RefusalEvidenceBodies, RetentionDelta, evidence_root,
    principal_snapshot_id,
};
pub use fgit_admission::merge::native::NativeMergeMethod;
use fgit_admission::{
    AdmissionContext, AdmissionError, AdmissionEvidence, AdmissionLimits, AdmissionResult,
    AdmissionSnapshot, AdmissionSnapshotProjection, AsyncAdmissionProjection,
    AsyncProjectionFailure, BasisBoundValidatedReceive, CanonicalAdmissionStore, CanonicalRefDelta,
    CanonicalRefState, CommitEvidence, CommitMaterialization, PermittedObjectClosure,
    PreparedCanonicalClosure, RefusalMaterialization, SourceImportOrigin, SourceImportReceipt,
    SourceRefUpdate, ValidatedClosure, ValidatedReceive, ValidatedSourceImport,
    admit_basis_bound_validated_receive_async, admit_validated_receive_async,
    admit_validated_source_import_async, permitted_object_closure_root,
    prepare_canonical_commit_for_layout_reusing_closure, ref_state_root, validate_source_import,
};
pub use fgit_pack::full_bundle::fetch::BundleRefMapping;
mod adaptive_combiner;
#[path = "smart_http/receive_session/bounded_intake.rs"]
mod bounded_receive_intake;
pub use adaptive_combiner::{CombinerQueueGuard, CombinerWindowMode, SharedAdaptiveCombiner};
mod capsule_history;
mod doctor_authority;
pub use capsule_history::SnapshotHistory;
pub use doctor_authority::{
    AuthorityOpenRepairSnapshot, DOCTOR_DB_INTEGRITY_MAX_ERRORS, DOCTOR_MAX_OUTCOME_BATCHES,
    DOCTOR_MAX_VERIFIED_REFS, DoctorAuthorityChecks, DoctorAuthorityDamage,
    DoctorAuthorityDamageKind, detect_open_repair_change, snapshot_authority_repair_markers,
};
mod closure_selection;
mod evidence_staging;
mod joint_budget;
pub use fgit_admission::witness_cas::{
    CasReplanWitnessReceipt, CasWitnessCoordinator, CasWitnessTelemetrySnapshot,
    cas_witness_telemetry_snapshot, reset_cas_witness_telemetry,
};
pub use joint_budget::{BudgetControllerMode, LyapunovBudgetSnapshot};
mod object_publication;
pub use fgit_resource::{
    ClassBudgetPolicy, ClassDiagnostics, Grade, JointBudgetProfile, JointBudgetRefusal,
    JointBudgetSnapshot, ServiceClass,
};
pub use joint_budget::{JointBudgetLedgerRecovery, ScopedJointPermit};
pub use node_lanes::{
    CatalogResidencyPolicy, CatalogResidencySnapshot, NodeLaneRefusal, RouteResidencyStats,
};
pub use object_publication::AuthorityShutdownBlocked;
pub mod outcome_checkpoint;
pub use outcome_checkpoint::{
    AutoCheckpointRefusalClass, AutoCheckpointTickOutcome, AutoOutcomeCheckpointConfig,
    AutoOutcomeCheckpointReceipt, AutoOutcomeCheckpointService, AutoOutcomeCheckpointState,
    OutcomeCheckpointHealthSnapshot,
};
mod outcome_collection;
pub mod ref_history;
pub mod source_retrieval;
pub mod storage_maintenance;
mod treefs_workspace;
mod upload_refusal;
#[cfg(unix)]
pub mod workflow_artifacts;
pub const TRUSTED_WORKFLOW_ARTIFACT_TRUST: &str = "trusted-workflow-local-owner";
pub use treefs_workspace::DiscussionReadRefusal;
pub use treefs_workspace::IssueReadRefusal;
pub use treefs_workspace::MilestoneReadRefusal;
pub use treefs_workspace::RetiredForgeDeliveryReceipt;
pub use treefs_workspace::candidate_inspection::{
    BundleInspectionRefusal, InspectedBundle, InspectedRebaseCommit, PullRequestInspectionRefusal,
    RebaseBundleInspection,
};
/// Operator-owned native CI, with canonical event custody and explicit drain.
#[cfg(target_os = "linux")]
pub use treefs_workspace::workflow_watch;
pub use treefs_workspace::{
    AgentWorkspacePatchInput, AgentWorkspacePatchRefusal, PatchPathReceipt,
    PreparedAgentPatchCandidate, WorkspacePatchCandidate,
};
pub use treefs_workspace::{
    AutonomousLandingNodeError, AutonomousLandingRequest, PreparedQueueHeadBundle,
    PreparedQueueHeadRebaseBundle, PreparedQueuePrefixBundle, QueuePrefixEntry, QueueRead,
    QueueReadRefusal,
};
#[cfg(target_os = "linux")]
pub use treefs_workspace::{
    DEFAULT_ARTIFACT_BYTES, DEFAULT_ARTIFACT_INPUT_TOTAL_BYTES, DEFAULT_ARTIFACT_TOTAL_BYTES,
    SharedHostBenchmarkReport, SharedHostBenchmarkRequest, TrustedWorkflowArtifactConfig,
    TrustedWorkflowArtifactInput, TrustedWorkflowArtifactInputReceipt,
    TrustedWorkflowArtifactOutput, TrustedWorkflowArtifactSelection, TrustedWorkflowFailure,
    TrustedWorkflowJobArtifactInputs, TrustedWorkflowJobArtifacts, TrustedWorkflowJobLogs,
    TrustedWorkflowLogStream, TrustedWorkflowRebase, TrustedWorkflowRetainedArtifactInput,
    TrustedWorkflowRetainedArtifactProvenance, TrustedWorkflowRun, TrustedWorkflowStepLog,
    WorkspaceBatchJob, WorkspaceBatchResult, WorkspaceHostTelemetry, WorkspaceInputSharing,
    WorkspaceSymlinkInputs, WorkspaceToolFailure, WorkspaceToolResult,
    active_trusted_shell_reuse_policy, open_output_store_custody, output_store_directory,
    output_store_scope, read_output_store_pin,
};
pub use treefs_workspace::{ForgeEventDisclosureProfile, ForgeEventReadGrants};
pub use treefs_workspace::{
    InboxSyncOutcome, NotificationInboxPage, NotificationReadRefusal, NotificationThreadState,
    NotificationThreadView,
};
pub use treefs_workspace::{
    MergeWorkspaceReceipt, NodeWorkspaceRefusal, WorkspaceSessionRefusal, WorkspaceShutdownBlocked,
};
pub use treefs_workspace::{
    PreparedPullRequestRebaseBundle, PreparedRebaseBundle, RebasePreparationRefusal,
};
pub use treefs_workspace::{
    PullRequestCheckEvidence, PullRequestChecksPage, PullRequestChecksReadRefusal,
    WorkflowCheckSummary,
};
pub use treefs_workspace::{
    PullRequestCommentView, PullRequestCommentsPage, PullRequestCommentsReadRefusal,
};
pub use treefs_workspace::{
    PullRequestSearchPage, PullRequestSearchRefusal, ReviewedMergePublication,
};
pub use treefs_workspace::{
    SelectedStreamBundleExport, StreamBundleExportQuery, StreamBundleExportReceipt,
    StreamBundleExportRefusal, StreamBundleImportQuery, StreamBundleImportRefusal,
    StreamBundleReuse, StreamIncrementalBundleImportQuery,
};

use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, AuthorityFailure, AuthorityLimits, HeadInit, HeadKey,
    HeadRead, IdempotencyKey, ImmutableKey, ImmutableRead, KeyError, OutcomeLookup, PutOutcome,
    StoreInstanceId, initialize_repository_async, outcome_index_root, read_hidden_ref_policy_async,
    read_repository_incarnation_configuration_async, record_creation_attempt_async,
    stage_latest_repository_incarnation_configuration_async,
};
pub use fgit_authority_fsqlite::{
    AdaptiveRetryEpochLog, AdaptiveRetrySnapshot, AuthorityRetryPolicy,
};
use fgit_authority_fsqlite::{EngineError, FsqliteAuthorityStore, SharedAdaptiveRetryController};
use fgit_chronicle::{PublicationBasis, PublicationVerdict, VerifiedPublication, publish_async};
use fgit_codec::schema::{
    CreationAttemptBody, RepositoryAuthorityHeadBody, RepositoryCommitRecord,
    RepositoryIncarnationConfigurationBodyV2_1,
};
use fgit_codec::{
    CanonicalBody, CodecRefusal, CryptoBodyIdentity, body_id, decode_body, encode_body,
};
use fgit_crypto::{
    DigestHasher, GitHashAlgorithm as CryptoDigestAlgorithm, GitObjectKind, Sha256 as CryptoSha256,
    git_object_id, git_payload_commitment,
};
use fgit_forge::{ForgeEventBatch as CanonicalForgeEventBatch, HistoricalBatch};
use fgit_git_object::{
    AcceptanceProfile, ObjectError, ObjectType, ParseLimits, ParsedObject, parse_commit,
    parse_object_body, parse_tree,
};
use fgit_object_fabric::fabric::{
    ImmutableObjectFabric, PlacementAdmission, PutIfAbsent, StoreRefusal, VerifiedObject,
};
use fgit_object_fabric::local::{LocalBlobStream, LocalFilesystemConfig, LocalFilesystemFabric};
use fgit_object_fabric::{ObjectEnvelope, ObjectKind, SegmentLimits};
use fgit_pack::{
    CanonicalBlobReader, CanonicalBlobStream, CanonicalObjectSource, CanonicalPackObject,
    MAX_THIN_BASES_PER_TARGET, MemoizedPackEncoder, PackBoundaryScanner, PackCacheStats,
    PackComputationCache, PackError, PackEvictionPolicy, PackLimits, PackOrderKey,
    PackOrderingSource, PackPlanner, PackWriteError, PackWriteProfile, PackWriteReceipt,
    PackWriter, ScanStatus, ThinBase,
};
use fgit_reference::intent::TransactionRequest;
use fgit_resource::{
    CacheBinding, CacheGrant, CacheGrantRefusal, CachePermit, CacheScope, LeakDisposition,
    ObligationLedger, OpaqueHandle, RegionCloseOutcome, RegionId, ResourceError, ResourceVector,
};
use fgit_runtime::{
    BudgetClass, BudgetPolicy, ClassLimits, Exhaustion, NodeRuntime, RuntimeProfile, RuntimeRefusal,
};
use fgit_txn::TransactionFoldReport;
use fgit_types::cell::{
    CellReadiness, CellRefusal, CellState, CellTransition, CellTransitionCause, ReadLabel,
    ServingCell, admits_read, admits_staging_intake,
};
use fgit_types::layout::RootLayoutVersion;
use fgit_types::{
    CANONICAL_CODEC_VERSION, Digest, GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256,
    HeadGeneration, PolicyEpoch, PrincipalId, RefName, RefusalCode, RegistryEpoch,
    RepositoryAuthorityHeadId, RepositoryCommitId, RepositoryId, RepositoryIncarnationId, TenantId,
    TxId,
};
use fgit_wire::receive::{
    ReceiveCancellation, ReceiveCommandStatus, ReceiveContext, ReceiveError, ReceiveEvent,
    ReceiveLimits, ReceivePack, ReceiveRequest, SignedPushProfile, UnpackStatus,
    advertise_receive_pack, report_status,
};
use fgit_wire::stale_disclosure::{LabelledAdvertisement, advertise_under_read_label_served_by};
use fgit_wire::visibility::{RefVisibility, filter_advertised_refs};
use fgit_wire::{
    AdvertisedRef, AnyGitOid, Capabilities, GitObjectFormat, LegacyUploadPack, PackPayloadSource,
    PackRequest, Packet, PktLineDecoder, SidebandBand, UploadPackRepository, UploadPackVersion,
    V1Advertisement, V2UploadPack, WireError, WireEvent, WireLimits, encode_packets,
    encode_sideband_64k, sideband_pack_chunk,
};
use fsqlite_types::cx::Cx as FsqliteCx;

mod blob_placement;
mod loose_import;
#[cfg(test)]
mod merge_delivery;
mod node_lanes;
mod pack_spool;
mod request_drain;
pub mod smart_http;
/// HTTP `search-initial`/`context-initial` for an in-process host (see the fn).
pub use smart_http::{source_agent_context_json, source_index_json, source_retrieval_json};
mod termination;
pub use smart_http::server::trusted_proxy::{
    CidrRange, ForwardedHeaderPolicy, HttpTrustedProxyProfile, TrustedProxyConfigError,
    TrustedProxyMode,
};
pub use smart_http::{
    HttpTrustedOrigin, HttpTrustedOriginRefusal, NodeSmartHttpDiscovery, NodeSmartHttpRefusal,
    NodeSmartHttpUploadReceipt,
};
pub use termination::{ReloadSignals, TerminationSignals};
mod aggregate_history;
mod ancestry_metadata;
pub use ancestry_metadata::persistent as graph_ancestry;
mod event_history;
mod quarantine_validator;
mod receive_blob_ceiling;
pub use receive_blob_ceiling::MAX_RECEIVE_BLOB_BYTES;
mod receive_refusal;
mod receive_staging;
mod received_pack;
mod received_pack_restore;
pub use received_pack::{HybridPackReceipt, ReceivedPackReceipt};
mod ssh;
mod upload_keepalive;
pub use upload_keepalive::{UploadKeepalive, UploadResponseWriter};
mod upload_visibility;
pub use upload_visibility::{
    DEFAULT_UPLOAD_VISIBLE_GRAPH_EDGES, MAX_UPLOAD_VISIBLE_GRAPH_EDGES,
    VisibleProjectionCacheStats, VisibleProjectionPersistenceStats,
};
pub mod graph_views;
pub use graph_views::{
    CoordinationJoinMatch, CoordinationJoinReport, DEFAULT_GRAPH_VIEW_MAX_EDGES,
    DEFAULT_GRAPH_VIEW_MAX_NODES, GRAPH_VIEW_SCHEMA, GraphRankEntry, GraphRationalEntry,
    GraphViewAnalysis, GraphViewEdge, GraphViewKind, GraphViewNode, GraphViewRefusal,
    GraphViewReport, GraphViewRequest, GraphWitnessSummary, HARD_GRAPH_VIEW_MAX_EDGES,
    HARD_GRAPH_VIEW_MAX_NODES, JoinBudgets, JoinEngineMode, JoinTelemetryReceipt,
    MIN_RISK_SUPPORT_COMMITS, ProvenancePolynomial, ProvenanceWitnessId, TriePredicateFilter,
    evaluate_graph_007_coordination_joins,
};
pub mod notification_delivery;
pub mod org_impact;
pub mod policy_bridge;
mod verified_reads;
pub mod webhook;

pub use ssh::{
    CanonicalDeployKeyAuthorizer, FileDeployKeyAuthorizer, FileDeployKeyRefusal,
    MAX_SSH_REPOSITORY_ROUTES, NodeSshRefusal, SshRepositoryRoute, SshServerLimits,
    SshServerReceipt, UnownedRepositoryAuthorizer, UnownedRepositoryRefusal,
};
pub use webhook::{DeadLetterQueue, WebhookDeliveryDestination};

pub use loose_import::{
    ESTIMATE_MODEL_VERSION, ESTIMATE_SCHEMA, EstimateByKind, EstimateComponents, EstimateObjects,
    EstimateRefusal, EstimateTotals, FootprintEstimate, ImportAdmission, ImportAdmissionRefusal,
    LocalGitFetchUpdatePolicy, LooseGitImportRefusal, MAX_IMPORT_EXPANDED_BYTES,
    StagedLooseGitImport, estimate_local_git_repository, fgob_per_object_envelope_bytes,
};
pub use quarantine_validator::ProductionQuarantineValidator;
use quarantine_validator::ProductionReceiveQuarantineHandoff;
pub use verified_reads::{
    MAX_VERIFIED_HEAD_CHAIN_HOPS, ServedVerifiedRead, VerifiedBlobReadRefusal,
    VerifiedForgePositionReadRefusal, VerifiedHeadChainRefusal, VerifiedObjectReadRefusal,
    VerifiedReadQuery, VerifiedReadServingRefusal, VerifiedRefReadRefusal,
};

const OBJECT_CODEC_NAMESPACE: &[u8] = b"git-object-body/v1";
const HEAD_KEY_PREFIX: &[u8] = b"frankengit/node/head/";
const FABRIC_NAMESPACE_PREFIX: &[u8] = b"frankengit/node/object/";
const ADMISSION_REF_STATE_KEY_PREFIX: &[u8] = b"frankengit/admission/ref-state/v1/";
const ADMISSION_REF_DELTA_KEY_PREFIX: &[u8] = b"frankengit/admission/ref-delta/v1/";
const ADMISSION_CLOSURE_KEY_PREFIX: &[u8] = b"frankengit/admission/object-closure/v1/";
const ADMISSION_PRINCIPAL_SNAPSHOT_KEY_PREFIX: &[u8] =
    b"frankengit/admission/principal-snapshot/v1/";
const ADMISSION_REFUSAL_EVIDENCE_KEY_PREFIX: &[u8] = b"frankengit/admission/refusal-evidence/v1/";
const ADMISSION_POLICY_DECISION_KEY_PREFIX: &[u8] = b"frankengit/admission/policy-decision/v1/";
const ADMISSION_INVARIANT_EVIDENCE_KEY_PREFIX: &[u8] =
    b"frankengit/admission/invariant-evidence/v1/";
const ADMISSION_FORGE_EVENT_BATCH_KEY_PREFIX: &[u8] = b"frankengit/admission/forge-event-batch/v1/";
const ADMISSION_OUTBOX_EFFECT_BATCH_KEY_PREFIX: &[u8] =
    b"frankengit/admission/outbox-effect-batch/v1/";
const ADMISSION_RETENTION_DELTA_KEY_PREFIX: &[u8] = b"frankengit/admission/retention-delta/v1/";
const ADMISSION_CACHE_SCOPE: &[u8] = b"node/admission-cache/v1";
const AUTHORITY_CONTEXT_BUDGET_CLASS: BudgetClass = BudgetClass::Database;
pub(crate) const SELECTED_PACK_BUDGET_CLASS: BudgetClass = BudgetClass::Transfer;
pub(crate) const SELECTED_PACK_MATERIALIZATION_OPERATION: &str = "materialize selected git pack";
const DEFAULT_MAX_OBJECT_BYTES: u64 = 32 * 1024 * 1024;
const AUTHORITY_DATABASE_FILE: &str = "authority.fsqlite";
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
// The git-daemon profile always advertises an `agent` capability. Besides
// identifying the deterministic server profile, this keeps an authenticated
// empty repository on Git's `capabilities^{}` advertisement form rather than
// degenerating to a bare pkt-line flush. `side-band-64k` is offered for the
// same reason every upstream server offers it: it gives the pack phase a
// progress and Fatal channel. Public selected-pack resource failures are
// reported before that phase with ERR, independently of this capability.
// Clients that do not request it keep the raw-pack flow on success.
const GIT_DAEMON_CAPABILITIES: &[u8] = b"allow-reachable-sha1-in-want shallow deepen-relative deepen-since deepen-not filter include-tag side-band-64k agent=frankengit-node";

/// The git-daemon capability advertisement for one repository object format.
///
/// Measured against pinned git-2.54.0 through the sandboxed oracle: upstream
/// advertises `object-format` for EVERY format, sha1 included, and on v0/v1 it
/// orders that token BEFORE `agent=`. This reproduces upstream exactly, because
/// §6 makes advertisement behaviour compatibility semantics rather than a
/// stylistic choice. An earlier revision omitted the token for SHA-1 on the
/// reasoning that a client seeing none selects sha1 anyway; that is compatible
/// but it is not what Git does, and the differential lane caught it.
///
/// The token is unconditional, so a future object format is advertised correctly
/// by construction: `as_str()` names it and no arm exists that could silently
/// omit it.
///
/// Anyone extending this node to protocol v2 must NOT carry the order across.
/// The same oracle run shows v2 emitting `agent=` first and `object-format=`
/// last, so the v0/v1 order is not a global Git convention.
pub(crate) fn git_daemon_capabilities(
    object_format: GitHashAlgorithm,
    head_target: Option<&[u8]>,
) -> Vec<u8> {
    let mut tokens = b"object-format=".to_vec();
    tokens.extend_from_slice(object_format.as_str().as_bytes());
    // `ofs-delta` opens delta-compressed serving: without this token a v0/v1
    // client never echoes the capability and every pack must ship full bases
    // (frankengit-x7ja measured that at ~62x upstream's clone egress).
    tokens.extend_from_slice(b" ofs-delta");
    // `thin-pack` lets a v0/v1 fetch receive deltas against objects the client
    // already holds; without it only a protocol-v2 fetch, which sends the
    // argument unadvertised, could get a thin pack (frankengit-pazc). Clones
    // never offer haves, so they stay self-contained either way.
    tokens.extend_from_slice(b" thin-pack");
    if let Some(target) = head_target {
        tokens.extend_from_slice(b" symref=HEAD:");
        tokens.extend_from_slice(target);
    }
    tokens.push(b' ');
    tokens.extend_from_slice(GIT_DAEMON_CAPABILITIES);
    tokens
}

/// Immutable upload-pack facts derived from one authenticated admission snapshot.
///
/// This view carries no mutable ref map and does not infer object reachability
/// from the local object fabric.  Its advertised refs come exclusively from a
/// caller-supplied [`AdmissionSnapshotProjection`] evaluated against an authenticated
/// authority basis. The production daemon attaches its private exact-head
/// visible-graph proof before negotiation. That proof authorizes v2 and
/// explicitly enabled legacy reachable wants, common haves, and partial-clone
/// follow-ups; cumulative admission alone is not disclosure permission.
#[derive(Clone, Debug)]
pub struct AdmissionUploadPackRepository {
    object_format: GitHashAlgorithm,
    refs: Vec<AdvertisedRef>,
    refs_sorted: bool,
    head_target: Option<RefName>,
    /// Immutable visible membership shared by adapters for one verified graph.
    /// Session-local proofs and deadlines remain separate below.
    closure_objects: Arc<PermittedObjectClosure>,
    tag_peels: BTreeMap<GitOid, GitOid>,
    shallow_proof: Option<upload_visibility::shallow::ShallowProof>,
    object_info_proof: Option<upload_visibility::object_info::ObjectInfoProof>,
    ref_in_want_deadline: Option<GitDaemonSessionDeadline>,
    ref_in_want_enabled: bool,
    object_info_enabled: bool,
}

impl AdmissionUploadPackRepository {
    /// Creates a bounded upload-pack view from a canonical admission snapshot.
    ///
    /// The snapshot is an owned immutable result of a projection rooted in an
    /// authenticated authority head; it is not a node-local source of truth.
    pub fn from_snapshot(
        snapshot: &AdmissionSnapshot,
        object_format: GitHashAlgorithm,
        limits: &WireLimits,
    ) -> Result<Self, AdmissionUploadPackRefusal> {
        // The visible set is derived ONCE and every decision below reads it: the
        // HEAD resolution, the emptiness test, the advertised count, the bound,
        // and the build loop. Leaving any one of them on `snapshot.refs` means a
        // decision computed over a set the principal never sees, which is the
        // enumeration oracle in its most general form -- and the sites that do
        // it are not the sites that visibly leak, so fixing the obvious one
        // closes nothing.
        let hides = |name: &RefName| snapshot.hidden_refs.hides(name.as_bytes());
        let visible: Vec<(&RefName, &GitOid)> = snapshot
            .refs
            .iter()
            .filter(|&(name, _)| !hides(name))
            .collect();

        // A hidden target must not survive as a protocol-v2 unborn symref.
        let head_target = snapshot
            .head_target
            .as_ref()
            .filter(|target| !hides(target))
            .cloned();
        let head_oid = match head_target.as_ref() {
            // A HEAD whose target this principal cannot see must make the
            // repository look UNBORN to them: no HEAD advertised, and no
            // refusal. Advertising it would disclose the hidden ref's object id;
            // refusing would name the target. Both disclose, so the only safe
            // outcome is silence -- and it must be the SAME silence a genuinely
            // unborn repository produces, which is why the arm below tests the
            // VISIBLE set rather than the raw map.
            Some(target) if hides(target) => None,
            // A visible target with no ref is an unborn HEAD: the empty
            // repository's, or a branch nobody has created yet while others
            // exist. Upstream upload-pack advertises no HEAD line and no
            // `symref` for it and reports it only as protocol-v2 `unborn`
            // metadata; this view does the same in both cases, and that
            // silence is also exactly what a hidden target produces.
            Some(target) => snapshot.refs.get(target).copied(),
            None => None,
        };
        let advertised_count = visible.len() + usize::from(head_oid.is_some());
        if advertised_count > limits.max_advertised_refs {
            return Err(AdmissionUploadPackRefusal::Wire(
                WireError::TooManyAdvertisedRefs {
                    limit: limits.max_advertised_refs,
                },
            ));
        }
        let mut refs = Vec::with_capacity(advertised_count);
        for (name, oid) in visible {
            if oid.algorithm() != object_format {
                return Err(AdmissionUploadPackRefusal::ObjectFormatMismatch {
                    expected: object_format,
                    observed: oid.algorithm(),
                });
            }
            refs.push(
                AdvertisedRef::new(*oid, name.as_bytes(), limits)
                    .map_err(AdmissionUploadPackRefusal::Wire)?,
            );
        }
        if let Some(oid) = head_oid {
            refs.insert(
                0,
                AdvertisedRef::new(oid, b"HEAD", limits)
                    .map_err(AdmissionUploadPackRefusal::Wire)?,
            );
        }
        // Establish this once for the immutable authorized view. A synthesized
        // HEAD can precede a valid unusual name whose bytes sort before HEAD.
        let refs_sorted = refs.windows(2).all(|pair| pair[0].name <= pair[1].name);
        Ok(Self {
            object_format,
            refs,
            refs_sorted,
            head_target,
            closure_objects: Arc::new(PermittedObjectClosure::default()),
            tag_peels: BTreeMap::new(),
            shallow_proof: None,
            object_info_proof: None,
            ref_in_want_deadline: None,
            ref_in_want_enabled: false,
            object_info_enabled: false,
        })
    }

    /// Attaches a caller-authorized disclosure closure for wants and common haves.
    ///
    /// This low-level builder does not grant permission. Production transport
    /// supplies only its private, exact-head visible-graph proof, never the
    /// cumulative admitted-history set or a physical object inventory.
    #[must_use]
    pub fn with_closure_objects(self, objects: BTreeSet<GitOid>) -> Self {
        self.with_shared_closure_objects(Arc::new(PermittedObjectClosure::new(objects)))
    }

    /// The native transport has already verified this immutable graph under
    /// its exact authority basis. Sharing it does not share a session's
    /// liveness or grant any proof to a replacement disclosure selection.
    fn with_shared_closure_objects(mut self, objects: Arc<PermittedObjectClosure>) -> Self {
        self.closure_objects = objects;
        self.shallow_proof = None;
        self.object_info_proof = None;
        self.ref_in_want_deadline = None;
        self
    }

    /// Evaluates the production admission surface at exactly one authority basis.
    ///
    /// [`fgit_admission::CanonicalAdmissionProjection`] refuses if
    /// `basis` and `authenticated` disagree, so a stale or mixed receipt does
    /// not become a transport snapshot.  The generic signature keeps node
    /// assembly bound to the published projection contract, rather than to a
    /// node-owned representation of canonical refs.
    pub fn from_projection<Projection>(
        projection: &Projection,
        basis: &PublicationBasis,
        authenticated: &AuthenticatedHead,
        object_format: GitHashAlgorithm,
        limits: &WireLimits,
    ) -> Result<Self, AdmissionUploadPackRefusal>
    where
        Projection: AdmissionSnapshotProjection + ?Sized,
    {
        let snapshot = projection
            .snapshot(basis, authenticated)
            .map_err(AdmissionUploadPackRefusal::Projection)?;
        Self::from_snapshot(&snapshot, object_format, limits)
    }
}

impl UploadPackRepository for AdmissionUploadPackRepository {
    fn object_format(&self) -> GitHashAlgorithm {
        self.object_format
    }

    fn advertised_refs(&self) -> &[AdvertisedRef] {
        &self.refs
    }

    fn sorted_advertised_refs(&self) -> Option<&[AdvertisedRef]> {
        self.refs_sorted.then_some(self.refs.as_slice())
    }

    fn contains_want(&self, oid: AnyGitOid) -> bool {
        // The private visible-graph proof includes every advertised root.
        // Avoid scanning all refs for every metadata query (including misses).
        self.closure_objects.objects().contains(&oid)
            || (self.object_info_proof.is_none()
                && self.refs.iter().any(|reference| reference.oid == oid))
    }

    fn is_common(&self, oid: AnyGitOid) -> bool {
        self.contains_want(oid)
    }

    fn negotiation_history_edges(&self, oid: AnyGitOid) -> Option<&[(AnyGitOid, ObjectType)]> {
        self.shallow_proof.as_ref()?.history_edges(oid)
    }

    fn negotiation_checkpoint(&self) -> Result<(), WireError> {
        if self
            .ref_in_want_deadline
            .as_ref()
            .is_some_and(GitDaemonSessionDeadline::expired)
        {
            Err(WireError::PackSourceRefused)
        } else {
            Ok(())
        }
    }

    fn supports_ref_in_want(&self) -> bool {
        self.ref_in_want_enabled && self.ref_in_want_deadline.is_some()
    }

    fn ref_in_want_checkpoint(&self) -> Result<(), WireError> {
        if !self.ref_in_want_enabled {
            return Err(WireError::PackSourceRefused);
        }
        match &self.ref_in_want_deadline {
            Some(deadline) if !deadline.expired() => Ok(()),
            _ => Err(WireError::PackSourceRefused),
        }
    }

    fn supports_object_info(&self) -> bool {
        self.object_info_enabled && self.object_info_proof.is_some()
    }

    fn object_info_checkpoint(&self) -> Result<(), WireError> {
        if !self.object_info_enabled {
            return Err(WireError::PackSourceRefused);
        }
        self.object_info_proof
            .as_ref()
            .ok_or(WireError::PackSourceRefused)?
            .checkpoint()
    }

    fn object_info_size(&self, oid: AnyGitOid) -> Result<Option<u64>, WireError> {
        if !self.object_info_enabled {
            return Err(WireError::PackSourceRefused);
        }
        let proof = self
            .object_info_proof
            .as_ref()
            .ok_or(WireError::PackSourceRefused)?;
        proof.checkpoint()?;
        if self.contains_want(oid) {
            proof.size(oid)
        } else {
            Ok(None)
        }
    }

    fn supports_shallow(&self) -> bool {
        self.shallow_proof.is_some()
    }

    fn shallow_update(
        &self,
        request: &PackRequest,
    ) -> Result<fgit_wire::closure::ShallowUpdate, WireError> {
        self.shallow_proof
            .as_ref()
            .ok_or(WireError::PackSourceRefused)?
            .update(request)
    }

    fn peeled(&self, oid: AnyGitOid) -> Option<AnyGitOid> {
        self.tag_peels.get(&oid).copied()
    }

    fn symref_target(&self, name: &[u8]) -> Option<&[u8]> {
        (name == b"HEAD"
            && self
                .refs
                .first()
                .is_some_and(|reference| reference.name == b"HEAD"))
        .then_some(self.head_target.as_ref())
        .flatten()
        .map(RefName::as_bytes)
    }

    fn unborn_symref_target(&self) -> Option<&[u8]> {
        // HEAD is unborn whenever its (visible) target is not advertised: an
        // empty repository, or a default branch not created yet. Upstream
        // ls-refs reports both as `unborn HEAD symref-target:<target>`.
        (!self
            .refs
            .first()
            .is_some_and(|reference| reference.name == b"HEAD"))
        .then_some(self.head_target.as_ref())
        .flatten()
        .map(RefName::as_bytes)
    }
}

/// Refusal while deriving a transport view from canonical admission state.
#[derive(Debug)]
pub enum AdmissionUploadPackRefusal {
    /// The canonical projection refused the supplied authenticated basis.
    Projection(fgit_types::RefusalCode),
    /// A canonical ref has a native identity domain unlike this repository.
    ObjectFormatMismatch {
        /// The node's declared native object format.
        expected: GitHashAlgorithm,
        /// The format carried by the canonical ref target.
        observed: GitHashAlgorithm,
    },
    /// The wire adapter refused the bounded advertisement representation.
    Wire(WireError),
}

impl Display for AdmissionUploadPackRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Projection(code) => {
                write!(
                    formatter,
                    "admission projection refused upload-pack snapshot: {code:?}"
                )
            }
            Self::ObjectFormatMismatch { expected, observed } => write!(
                formatter,
                "canonical ref object format {observed:?} differs from node format {expected:?}"
            ),
            Self::Wire(error) => Display::fmt(error, formatter),
        }
    }
}

impl Error for AdmissionUploadPackRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Wire(error) => Some(error),
            Self::Projection(_) | Self::ObjectFormatMismatch { .. } => None,
        }
    }
}

/// The receive-pack advertisement one principal may see, derived from an
/// authenticated admission snapshot and an authority-supplied visibility policy.
///
/// # Why this is not [`AdmissionUploadPackRepository`] with a filter bolted on
///
/// Fetch and push are separate service and capability matrices
/// (`docs/AGENT_PROTOCOL.md` §6), and the fetch view deliberately advertises the
/// whole canonical ref set. A push advertisement must additionally hide what the
/// principal may not see, because §8's rule that authorization filters precede
/// disclosure applies to the ref namespace itself: a name a principal cannot push
/// to must also be a name it cannot learn exists.
///
/// # The bound is evaluated on the VISIBLE count, and that ordering is the point
///
/// [`AdmissionUploadPackRepository::from_snapshot`] checks
/// `limits.max_advertised_refs` against the whole snapshot before copying. That
/// was correct when this was written, because the fetch view had no policy to
/// consult; it is now a GAP rather than a design choice, since a repository can
/// carry hide rules that the fetch path still ignores. Whoever closes it must
/// count the visible set BEFORE applying the bound, for exactly the reason
/// below -- and must give the HEAD resolution the same treatment, so a hidden
/// HEAD target stays indistinguishable from an unborn one.
/// Tracked on `frankengit-jkbo`. Reused verbatim here it would leak: a principal could learn that hidden refs exist by
/// receiving [`WireError::TooManyAdvertisedRefs`] for a repository whose visible
/// ref count is far below the limit. The refusal would itself become the
/// enumeration oracle this type exists to prevent.
///
/// So the visible set is counted first, the bound is applied to that count, and
/// only visible refs are ever turned into an [`AdvertisedRef`] — which also keeps
/// the crate's existing bound-before-copying discipline rather than trading one
/// property for the other.
#[derive(Clone, Debug)]
pub struct AdmissionReceivePackAdvertisement {
    object_format: GitHashAlgorithm,
    refs: Vec<AdvertisedRef>,
}

impl AdmissionReceivePackAdvertisement {
    /// Builds the filtered push advertisement for one authenticated snapshot.
    ///
    /// The visibility policy is supplied by the caller rather than derived here:
    /// this type consumes an authority-bound decision, it does not make one.
    ///
    /// # Errors
    ///
    /// [`AdmissionUploadPackRefusal::ObjectFormatMismatch`] when a visible ref
    /// carries a foreign identity domain, and [`AdmissionUploadPackRefusal::Wire`]
    /// when the visible set exceeds `limits.max_advertised_refs` or a visible name
    /// is not wire-representable.
    pub fn from_snapshot(
        snapshot: &AdmissionSnapshot,
        visibility: &RefVisibility,
        object_format: GitHashAlgorithm,
        limits: &WireLimits,
    ) -> Result<Self, AdmissionUploadPackRefusal> {
        // The effective policy is the UNION of the caller's current view and the
        // authority-derived one the snapshot carries: a ref is hidden when
        // EITHER hides it. Computed once and used at every site below, so the
        // count and the build loop cannot disagree. If the bound were measured
        // over a different set than the one advertised, a repository would
        // either be refused over refs it would never send, or send more refs
        // than it counted.
        //
        // A union PREDICATE, not a merged rule list. Concatenating the two rule
        // lists would be wrong in a way that is easy to miss: `hides` is
        // last-match-wins and a rule may begin with `!`, so a trailing negation
        // from one policy would re-expose a name the other deliberately hid.
        // That expands disclosure, the one direction this must never move.
        // Taking the disjunction of the two answers is monotone -- the visible
        // set can only shrink -- which is why this needs no ruling about the
        // snapshot's policy possibly being staler than the caller's.
        let hides = |name: &[u8]| visibility.hides(name) || snapshot.hidden_refs.hides(name);
        let visible_count = snapshot
            .refs
            .keys()
            .filter(|name| !hides(name.as_bytes()))
            .count();
        if visible_count > limits.max_advertised_refs {
            return Err(AdmissionUploadPackRefusal::Wire(
                WireError::TooManyAdvertisedRefs {
                    limit: limits.max_advertised_refs,
                },
            ));
        }
        let mut visible = Vec::with_capacity(visible_count);
        for (name, oid) in &snapshot.refs {
            if hides(name.as_bytes()) {
                continue;
            }
            if oid.algorithm() != object_format {
                return Err(AdmissionUploadPackRefusal::ObjectFormatMismatch {
                    expected: object_format,
                    observed: oid.algorithm(),
                });
            }
            visible.push(
                AdvertisedRef::new(*oid, name.as_bytes(), limits)
                    .map_err(AdmissionUploadPackRefusal::Wire)?,
            );
        }
        // No third filtering pass. `filter_advertised_refs` re-applied the
        // caller's policy alone, which after the union above is a strict subset
        // of what is already excluded, so every surviving ref passed it by
        // construction and it was dead. Removing it is better than leaving it:
        // it takes a `&RefVisibility` and cannot be handed the union without
        // changing fgit-wire's signature, so it is exactly the site where the
        // three would silently drift apart later.
        Ok(Self {
            object_format,
            refs: visible,
        })
    }

    /// The refs this principal may see for push, in canonical snapshot order.
    #[must_use]
    pub fn advertised_refs(&self) -> &[AdvertisedRef] {
        &self.refs
    }

    /// The repository's native object format.
    #[must_use]
    pub const fn object_format(&self) -> GitHashAlgorithm {
        self.object_format
    }
}

/// Refusal while reading the current node head into an upload-pack view.
#[derive(Debug)]
pub enum NodeAdmissionViewRefusal {
    /// The durable authority read or authentication refused.
    Authority(Box<NodeRefusal>),
    /// The durable canonical-admission materializer refused the selected head.
    Materialization(Box<AdmissionMaterializationRefusal>),
    /// The authenticated receipt did not carry one usable authority-head body.
    HeadBody(Box<fgit_authority::HeadBodyRefusal>),
    /// The canonical authority-head body could not be re-identified.
    HeadIdentity(Box<fgit_codec::CodecRefusal>),
    /// The re-identified body did not belong to the authority-head domain.
    HeadIdentityDomain(Box<fgit_types::TypeRefusal>),
    /// Canonical admission or wire-view construction refused.
    View(Box<AdmissionUploadPackRefusal>),
}

impl Display for NodeAdmissionViewRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Authority(error) => Display::fmt(error, formatter),
            Self::Materialization(error) => Display::fmt(error, formatter),
            Self::HeadBody(error) => Display::fmt(error, formatter),
            Self::HeadIdentity(error) => Display::fmt(error, formatter),
            Self::HeadIdentityDomain(error) => Display::fmt(error, formatter),
            Self::View(error) => Display::fmt(error, formatter),
        }
    }
}

impl Error for NodeAdmissionViewRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Authority(error) => Some(error.as_ref()),
            Self::Materialization(error) => Some(error.as_ref()),
            Self::HeadBody(error) => Some(error.as_ref()),
            Self::HeadIdentity(error) => Some(error.as_ref()),
            Self::HeadIdentityDomain(error) => Some(error.as_ref()),
            Self::View(error) => Some(error.as_ref()),
        }
    }
}

impl From<NodeRefusal> for NodeAdmissionViewRefusal {
    fn from(value: NodeRefusal) -> Self {
        Self::Authority(Box::new(value))
    }
}

impl From<AdmissionMaterializationRefusal> for NodeAdmissionViewRefusal {
    fn from(value: AdmissionMaterializationRefusal) -> Self {
        Self::Materialization(Box::new(value))
    }
}

impl From<fgit_authority::HeadBodyRefusal> for NodeAdmissionViewRefusal {
    fn from(value: fgit_authority::HeadBodyRefusal) -> Self {
        Self::HeadBody(Box::new(value))
    }
}

impl From<fgit_codec::CodecRefusal> for NodeAdmissionViewRefusal {
    fn from(value: fgit_codec::CodecRefusal) -> Self {
        Self::HeadIdentity(Box::new(value))
    }
}

impl From<fgit_types::TypeRefusal> for NodeAdmissionViewRefusal {
    fn from(value: fgit_types::TypeRefusal) -> Self {
        Self::HeadIdentityDomain(Box::new(value))
    }
}

impl From<AdmissionUploadPackRefusal> for NodeAdmissionViewRefusal {
    fn from(value: AdmissionUploadPackRefusal) -> Self {
        Self::View(Box::new(value))
    }
}

/// Authority-backed materialization of the canonical admission state selected
/// by one exact authenticated repository head.
///
/// Canonical ref frames live in immutable authority slots.  The synchronous
/// [`CanonicalAdmissionStore`] view below is deliberately only a cache of one
/// such materialization: it never reads the database, calls `block_on`, or
/// treats its cache as canonical.  A caller must first refresh it through the
/// async authority contract, and its projection refuses a different head,
/// basis, repository, policy epoch, or configuration root.
#[derive(Debug)]
pub struct DurableAdmissionMaterializer {
    materialized: RwLock<Option<MaterializedAdmissionState>>,
    cache_scope: CacheScope,
    /// Service children share only a verified closure prefix; their exact
    /// admission snapshots above remain independent.
    closure_cache: Option<Arc<closure_selection::AdmissionClosureCache>>,
    /// Disposable exact-head cumulative-outcome cache shared across service
    /// children; reused only on exact head match or verified 1-batch extension
    /// via `CumulativeOutcomes::extend_after_publication_async`.
    outcome_cache: Option<Arc<outcome_collection::OutcomeCollectionCache>>,
}

/// An [`AdmissionEvidence`] provider whose roots have been read from the
/// durable immutable authority store and re-derived from their decoded bodies.
///
/// The fields stay private deliberately.  A caller may receive this provider
/// only from [`DurableAdmissionMaterializer::stage_decision_evidence_in`] or
/// [`DurableAdmissionMaterializer::read_decision_evidence_in`]; neither path
/// accepts a caller-minted evidence root.
#[derive(Clone, Debug)]
pub struct DurableAdmissionEvidence {
    context: AdmissionContext,
    basis_id: RepositoryAuthorityHeadId,
    request_tx_id: TxId,
    request_digest: Digest,
    bodies: DecisionEvidenceBodies,
    evidence: CommitEvidence,
}

impl DurableAdmissionEvidence {
    fn from_bodies(
        context: AdmissionContext,
        basis: &PublicationBasis,
        request: &TransactionRequest,
        bodies: DecisionEvidenceBodies,
    ) -> Result<Self, AdmissionMaterializationRefusal> {
        let evidence = CommitEvidence {
            principal_snapshot_id: principal_snapshot_id(bodies.principal_snapshot())
                .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?,
            forge_event_batch_root: evidence_root(bodies.forge_event_batch())
                .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?,
            policy_decision_root: bodies
                .policy_decision()
                .root()
                .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?,
            invariant_evidence_root: evidence_root(bodies.invariant_evidence())
                .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?,
            outbox_effect_root: evidence_root(bodies.outbox_effect_batch())
                .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?,
            retention_delta_root: evidence_root(bodies.retention_delta())
                .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?,
        };
        Ok(Self {
            context,
            basis_id: basis.id(),
            request_tx_id: request.tx_id,
            request_digest: request.canonical_request_digest,
            bodies,
            evidence,
        })
    }

    /// Returns the RCR fields proved by this durable evidence provider.
    #[must_use]
    pub const fn commit_evidence_record(&self) -> CommitEvidence {
        self.evidence
    }
}

impl AdmissionEvidence for DurableAdmissionEvidence {
    fn commit_evidence(
        &self,
        basis: &PublicationBasis,
        request: &TransactionRequest,
        fold: &TransactionFoldReport,
    ) -> Result<CommitEvidence, RefusalCode> {
        if basis.id() != self.basis_id
            || request.tx_id != self.request_tx_id
            || request.canonical_request_digest != self.request_digest
            || !request_matches_admission_context(request, &self.context)
        {
            return Err(RefusalCode::EvidenceInvalid);
        }
        self.bodies
            .verify_decision(&self.context, basis, request, fold)?;
        Ok(self.evidence)
    }

    fn refusal_evidence(
        &self,
        _basis: &PublicationBasis,
        _tx_id: TxId,
        _code: RefusalCode,
    ) -> Result<RefusalMaterialization, RefusalCode> {
        // This provider proves a committing record only. A refusal requires
        // authority-backed staging and is produced by DurableAsyncAdmissionProjection.
        Err(RefusalCode::DurabilityProfileUnavailable)
    }
}

#[derive(Clone, Debug)]
struct MaterializedAdmissionState {
    delivery: Arc<fgit_admission::merge::native::delivery::DeliveryState>,
    authenticated: AuthenticatedHead,
    basis: PublicationBasis,
    cache_permit: CachePermit,
    ref_state: CanonicalRefState,
    selected_closure: Arc<AuthoritySelectedClosure>,
    latest_committed_rcr: Option<Arc<RepositoryCommitRecord>>,
    /// Distinct closure roots in the verified prefix: individual RCR roots or
    /// an explicitly declared cumulative checkpoint plus its suffix. They are
    /// not object authority independently of `basis` and the cache permit.
    closure_roots: Arc<BTreeSet<Digest>>,
    policy_epoch: PolicyEpoch,
    configuration_root: Digest,
    root_layout: RootLayoutVersion,
    /// The hide policy this repository's configuration named, already built.
    ///
    /// Resolved once when the basis was materialized rather than on every
    /// snapshot. `snapshot_for` already compares `configuration_root` against
    /// the authenticated head and drops this whole state on mismatch, so a
    /// policy cached beside that root cannot outlive the configuration it came
    /// from -- a stale projection therefore cannot expand disclosure, and no
    /// new guard is needed to say so.
    hidden_refs: RefVisibility,
}

/// The canonical record through which an authority head selected a closure.
///
/// The empty genesis state has no RCR by protocol design.  Its empty closure
/// is therefore selected only when the authenticated genesis ref state is
/// empty; imports with objects must first publish an RCR.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClosureSelectionSource {
    /// The empty closure paired with the empty genesis ref state.
    EmptyGenesis,
    /// The latest committed RCR found by replaying the authenticated head chain.
    RepositoryCommit(RepositoryCommitId),
    /// The union of every committed RCR's closure along the verified head
    /// chain, keyed by the latest record.
    ///
    /// One decision's closure names only the objects that decision admitted,
    /// so a history built from several pushes reaches strictly more than the
    /// latest closure alone. The union is a derived serving projection —
    /// canonical per-decision closures are unchanged — and the selection
    /// collapses to `RepositoryCommit` whenever the history carries exactly
    /// one distinct closure root.
    CumulativeHistory {
        /// The newest committed record, which still gates head consistency.
        latest: RepositoryCommitId,
        /// Distinct closure roots united, for audit.
        united_roots: usize,
    },
    /// A cumulative admitted-membership checkpoint reached through verified
    /// authority edges, plus the closures of every later committed RCR.
    /// Legacy capsule profiles never select this source.
    CapsuleCheckpoint {
        /// The exact authority-selected capsule declaring the retained union.
        capsule: fgit_types::RepositoryCapsuleId,
        /// The newest committed record, absent for genesis/refusal-only history.
        latest: Option<RepositoryCommitId>,
        /// Distinct selected closure bodies united, including the checkpoint.
        /// This is not the number of original RCR roots in the retained prefix.
        united_roots: usize,
    },
}

/// A permitted object set selected from authenticated authority history.
///
/// This is not a local reachability cache: `root` is re-derived from `closure`,
/// and `source` names the genesis rule, exact RCR history or authenticated
/// cumulative checkpoint that selected it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthoritySelectedClosure {
    root: Digest,
    closure: PermittedObjectClosure,
    source: ClosureSelectionSource,
}

impl AuthoritySelectedClosure {
    /// The RCR commitment root reproduced by the decoded closure bytes.
    #[must_use]
    pub const fn root(&self) -> Digest {
        self.root
    }

    /// The immutable native Git object identities permitted by that root.
    #[must_use]
    pub const fn closure(&self) -> &PermittedObjectClosure {
        &self.closure
    }

    /// The exact authority-history source that selected the closure.
    #[must_use]
    pub const fn source(&self) -> ClosureSelectionSource {
        self.source
    }
}

/// One immutable admission snapshot paired with the authority receipt that
/// selected it.
///
/// The receipt is intentionally retained with the snapshot.  A user that
/// needs the generic admission interface can pass the same receipt and basis
/// to [`AdmissionSnapshotProjection::snapshot`]; mixing an otherwise-valid snapshot
/// with another head is a typed refusal.
#[derive(Clone, Debug)]
pub struct MaterializedAdmission {
    authenticated: AuthenticatedHead,
    basis: PublicationBasis,
    snapshot: AdmissionSnapshot,
    selected_closure: AuthoritySelectedClosure,
    latest_committed_rcr: Option<Arc<RepositoryCommitRecord>>,
    root_layout: RootLayoutVersion,
    delivery: Arc<fgit_admission::merge::native::delivery::DeliveryState>,
}

impl MaterializedAdmission {
    /// The exact authenticated receipt whose head selected this snapshot.
    #[must_use]
    pub const fn authenticated(&self) -> &AuthenticatedHead {
        &self.authenticated
    }

    /// The exact publication basis reconstructed from that receipt.
    #[must_use]
    pub const fn basis(&self) -> &PublicationBasis {
        &self.basis
    }

    /// The immutable ref view selected by the authenticated head.
    #[must_use]
    pub const fn snapshot(&self) -> &AdmissionSnapshot {
        &self.snapshot
    }

    /// The exact authority-selected object closure available to a pack writer.
    #[must_use]
    pub const fn selected_closure(&self) -> &AuthoritySelectedClosure {
        &self.selected_closure
    }

    /// The latest committed record resolved during selection when history walk
    /// traversed its decision batch directly.
    #[must_use]
    pub(crate) fn latest_committed_rcr(&self) -> Option<&RepositoryCommitRecord> {
        self.latest_committed_rcr.as_deref()
    }

    /// The authenticated configuration's ref-root layout for this snapshot.
    #[must_use]
    pub const fn root_layout(&self) -> RootLayoutVersion {
        self.root_layout
    }
}

/// A bounded Git pack derived from one authority-selected object closure.
///
/// The payload is consumable only after the `fgit-pack` writer finished its
/// temporary artifact and checksum, an independently verified retained pack matched
/// the complete current authorized selection, or both paths were joined into
/// one verified hybrid pack. Its evidence retains both the exact
/// authority head basis and the RCR/genesis source that selected the objects.
/// Written packs live in private scratch custody (frankengit-8xyq); retained
/// packs share bounded immutable cache custody. Each session reads bounded
/// chunks through its own cursor.
#[derive(Debug)]
pub struct AuthoritySelectedPackPayload {
    basis: PublicationBasis,
    closure: AuthoritySelectedClosure,
    receipt: PackMaterializationReceipt,
    pack: SelectedPackData,
}

/// Provenance of the exact bytes served for an authorized object selection.
/// Reused packs preserve independently verified compressed data from receive,
/// import, or native output. The stable `Received` variant describes retained
/// representation evidence, not sender provenance or new encoder work.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PackMaterializationReceipt {
    /// A new artifact produced by the frozen native pack writer.
    Written(PackWriteReceipt),
    /// An independently verified retained pack, exact disjoint composition, or
    /// selective entry representation identified by its explicit profile.
    Received(ReceivedPackReceipt),
    /// Verified retained entries plus newly written objects, joined under one
    /// native checksum without changing the authorized selection.
    Hybrid(HybridPackReceipt),
}

impl PackMaterializationReceipt {
    /// Construction evidence, present only for newly written packs.
    #[must_use]
    pub const fn writer(&self) -> Option<&PackWriteReceipt> {
        match self {
            Self::Written(receipt) => Some(receipt),
            Self::Received(_) | Self::Hybrid(_) => None,
        }
    }

    /// Native-verification and representation evidence for a reused pack.
    #[must_use]
    pub const fn received(&self) -> Option<&ReceivedPackReceipt> {
        match self {
            Self::Written(_) | Self::Hybrid(_) => None,
            Self::Received(receipt) => Some(receipt),
        }
    }

    /// Separate retained-entry and native-writer evidence for a hybrid pack.
    #[must_use]
    pub const fn hybrid(&self) -> Option<&HybridPackReceipt> {
        match self {
            Self::Hybrid(receipt) => Some(receipt),
            Self::Written(_) | Self::Received(_) => None,
        }
    }
}

#[derive(Debug)]
enum SelectedPackData {
    Written(pack_spool::SpooledPack),
    Received(received_pack::ReceivedPackPayload),
}

impl SelectedPackData {
    fn next_chunk(&mut self, maximum: usize) -> std::io::Result<Option<Vec<u8>>> {
        match self {
            Self::Written(pack) => pack.next_chunk(maximum),
            Self::Received(pack) => pack.next_chunk(maximum),
        }
    }

    fn into_bytes(self) -> std::io::Result<Vec<u8>> {
        match self {
            Self::Written(pack) => pack.into_bytes(),
            Self::Received(pack) => pack.into_bytes(),
        }
    }
}

/// An exact-head upload selection whose count, individual object sizes, and
/// expanded total passed the configured envelope before any body was loaded.
/// Private fields prevent callers from substituting wants after work admission.
#[derive(Debug)]
struct PreparedUploadPack {
    deadline: GitDaemonSessionDeadline,
    basis: PublicationBasis,
    request: PackRequest,
    /// Identity-sorted for the source's allocation-free ordering-hint lookup.
    keys: Vec<PackOrderKey>,
    held: BTreeSet<GitOid>,
    /// Verified kinds for selected entries' retained delta parents in `held`,
    /// including parents omitted from an otherwise self-contained source pack.
    /// This private proof shares `basis` and never copies the whole have graph.
    held_bases: Vec<(GitOid, ObjectType)>,
    /// A complete live representation pins its verified bytes through response
    /// materialization, avoiding redundant cold restoration after a warm hit.
    reused: Option<PreparedReceivedPack>,
    limits: PackLimits,
    write_profile: PackWriteProfile,
}

/// The envelope and client-held proof under which the pinned representation
/// was selected. A changed envelope/proof must pass ordinary reuse checks.
#[derive(Debug)]
struct PreparedReceivedPack {
    payload: received_pack::ReceivedPackPayload,
    limits: PackLimits,
    held_bases: Vec<(GitOid, ObjectType)>,
}

impl AuthoritySelectedPackPayload {
    /// The authenticated authority basis that selected the payload closure.
    #[must_use]
    pub const fn basis(&self) -> &PublicationBasis {
        &self.basis
    }

    /// The closure root and RCR/genesis source that authorized every entry.
    #[must_use]
    pub const fn closure(&self) -> &AuthoritySelectedClosure {
        &self.closure
    }

    /// The completed pack's explicit construction or verified-reuse receipt.
    #[must_use]
    pub const fn receipt(&self) -> &PackMaterializationReceipt {
        &self.receipt
    }

    /// Consumes this completed payload and returns the exact Git pack bytes.
    ///
    /// This does not re-materialize the closure or consult the object fabric:
    /// the returned bytes are the already completed pack whose receipt remains
    /// available until this call consumes the payload.  A file-export caller
    /// may therefore publish only this immutable, authority-selected result.
    /// It reads the completed pack back from scratch custody, which can fail.
    pub fn into_bytes(self) -> Result<Vec<u8>, NodePackMaterializationRefusal> {
        self.pack
            .into_bytes()
            .map_err(|_| NodePackMaterializationRefusal::from(PackWriteError::TemporaryReadRefused))
    }
}

impl PackPayloadSource for AuthoritySelectedPackPayload {
    fn next_chunk(&mut self, maximum_chunk_bytes: usize) -> Result<Option<Vec<u8>>, WireError> {
        if maximum_chunk_bytes == 0 {
            return Err(WireError::InvalidLimit {
                field: "pack payload chunk bytes",
            });
        }
        self.pack
            .next_chunk(maximum_chunk_bytes)
            .map_err(|_| WireError::PackPayloadRead)
    }
}

/// Refusal while turning an authority-selected closure into a Git pack.
#[derive(Debug)]
pub enum NodePackMaterializationRefusal {
    /// A parsed fetch control has no implemented production pack semantics.
    UnsupportedFetch(&'static str),
    /// The exact-head visible native graph could not be proved completely.
    /// No partial permission, object identifier, or hidden ref is disclosed.
    DisclosureGraph(RefusalCode),
    /// The exact-head admission materialization was unavailable or invalid.
    Admission(Box<AdmissionMaterializationRefusal>),
    /// A wire-validated `want` was not in the authority-selected object
    /// closure. The object fabric is deliberately not consulted for this
    /// refusal: storage existence cannot widen an authenticated disclosure
    /// set.
    RequestedWantOutsideClosure(GitOid),
    /// A wire-validated `want` named an object-ID domain different from this
    /// repository's configured object format. This is refused before an
    /// object-fabric read even if malformed canonical state happened to
    /// retain that ID in the permitted set.
    RequestedWantObjectFormatMismatch {
        /// Repository object-ID domain selected by canonical configuration.
        expected: GitHashAlgorithm,
        /// Object-ID domain carried by the client want.
        observed: GitHashAlgorithm,
    },
    /// One named runtime work class exhausted a finite dimension.
    BudgetClassExhausted {
        /// The runtime work class whose inherited budget stopped the pack.
        class: BudgetClass,
        /// The exact finite dimension observed on the native request context.
        dimension: Exhaustion,
        /// Stable operation name for machine- and human-readable evidence.
        operation: &'static str,
    },
    /// A buffered object exceeded the read or parser bound. Only a selected
    /// blob has a streaming path outside this bound.
    BufferedObjectLimit {
        /// Exact bytes reported by the bounded read or selection.
        actual: usize,
        /// Maximum bytes permitted for that operation.
        limit: usize,
    },
    /// The bounded deterministic pack planner or writer refused the closure.
    Pack(Box<PackWriteError>),
}

/// Which operator command's flag bounds a materialized pack, so an envelope
/// refusal names the remedy for the command that hit it (frankengit-oyq1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackEnvelopeCommand {
    /// A served clone or fetch: `fg serve --pack-max-expanded-mib` and
    /// `--pack-max-blob-mib`.
    Serve,
    /// A local `fg export`, which takes its own `--pack-max-expanded-mib` and
    /// `--pack-max-blob-mib`.
    Export,
}

impl PackEnvelopeCommand {
    /// Whose limit a refusal names.
    const fn owner(self) -> &'static str {
        match self {
            Self::Serve => "this server's",
            Self::Export => "this export's",
        }
    }
}

impl Display for NodePackMaterializationRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        self.fmt_for(formatter, PackEnvelopeCommand::Serve)
    }
}

/// [`NodePackMaterializationRefusal`] as a given command reports it.
struct RefusalFor<'a> {
    refusal: &'a NodePackMaterializationRefusal,
    command: PackEnvelopeCommand,
}

impl Display for RefusalFor<'_> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        self.refusal.fmt_for(formatter, self.command)
    }
}

impl NodePackMaterializationRefusal {
    /// Selection knows the kind before any body allocation. Preserve which
    /// bound failed even when both limits have the same numeric value.
    fn check_selected_size(
        kind: ObjectType,
        actual: usize,
        blob_limit: usize,
        buffered_limit: usize,
    ) -> Result<(), Self> {
        if kind == ObjectType::Blob {
            if actual > blob_limit {
                return Err(PackWriteError::from(PackError::ObjectSizeLimit {
                    actual,
                    limit: blob_limit,
                })
                .into());
            }
        } else if actual > buffered_limit {
            return Err(Self::BufferedObjectLimit {
                actual,
                limit: buffered_limit,
            });
        }
        Ok(())
    }

    // Disclosure may hit the bounded body reader before selection, including
    // on an untyped ref root. Never infer an object kind from a byte count.
    fn buffered_read_refusal(error: PackWriteError) -> Self {
        match error {
            PackWriteError::Pack(PackError::ObjectSizeLimit { actual, limit }) => {
                Self::BufferedObjectLimit { actual, limit }
            }
            other => other.into(),
        }
    }

    /// The refusal text for `command`. It differs from [`Display`] only for a
    /// pack over its envelope, an object over the per-object limit, or a delta
    /// window over its bound: those name the command's own limit and flag, so
    /// a local export is never told to restart a server.
    #[must_use]
    pub fn display_for(&self, command: PackEnvelopeCommand) -> impl Display + '_ {
        RefusalFor {
            refusal: self,
            command,
        }
    }

    fn fmt_for(&self, formatter: &mut Formatter<'_>, command: PackEnvelopeCommand) -> fmt::Result {
        match self {
            Self::UnsupportedFetch(feature) => {
                write!(formatter, "unsupported fetch feature: {feature}")
            }
            Self::DisclosureGraph(code) => write!(
                formatter,
                "visible upload-pack graph proof refused: {code:?}"
            ),
            Self::Admission(error) => Display::fmt(error, formatter),
            Self::RequestedWantOutsideClosure(id) => write!(
                formatter,
                "requested want {id} is absent from the authenticated object closure"
            ),
            Self::RequestedWantObjectFormatMismatch { expected, observed } => write!(
                formatter,
                "requested want object format {observed:?} differs from repository format {expected:?}"
            ),
            Self::BudgetClassExhausted {
                class,
                dimension,
                operation,
            } => write!(
                formatter,
                "{operation} exhausted {} runtime budget ({dimension})",
                class.code()
            ),
            Self::BufferedObjectLimit { actual, limit } => write!(
                formatter,
                "an object of {} is over {} buffered object limit ({}); only blobs support streaming",
                envelope_size(*actual),
                command.owner(),
                envelope_size(*limit)
            ),
            // The selected-pack envelope bounds both the planned object bytes and
            // the emitted pack, and an operator sets it. Since the disclosure
            // walk reads blob headers rather than bodies, a clone or fetch over
            // it is refused here, after the advertisement, and the native
            // transports carry this public cause in a bounded Git ERR packet.
            Self::Pack(error) => match error.as_ref() {
                PackWriteError::Pack(PackError::TotalExpandedLimit { actual, limit }) => {
                    write_envelope_refusal(formatter, command, "objects", *actual, *limit)
                }
                PackWriteError::OutputLimit { attempted, limit } => {
                    write_envelope_refusal(formatter, command, "pack output", *attempted, *limit)
                }
                PackWriteError::WindowCacheLimit { resident, limit } => write!(
                    formatter,
                    "pack delta window needs {} of objects, over {} {} window",
                    envelope_size(*resident),
                    command.owner(),
                    envelope_size(*limit)
                ),
                // A selected blob over the planner's ceiling, or a stored
                // object over the fabric's stored-file bound (frankengit-ryqh),
                // which counts the object's framing and envelope too.
                PackWriteError::Pack(PackError::ObjectSizeLimit { actual, limit }) => write!(
                    formatter,
                    "an object of {} is over {} per-object limit ({}); the operator can \
                     raise the blob limit with {}",
                    envelope_size(*actual),
                    command.owner(),
                    envelope_size(*limit),
                    match command {
                        PackEnvelopeCommand::Serve => "fg serve --pack-max-blob-mib",
                        PackEnvelopeCommand::Export => "fg export ... --pack-max-blob-mib <MiB>",
                    }
                ),
                _ => Display::fmt(error, formatter),
            },
        }
    }
}

impl NodePackMaterializationRefusal {
    /// Whether a wall clock, rather than a size, quota or content check,
    /// stopped the pack: a Deadline exhaustion of an inherited budget class,
    /// or the planner/writer observing its deadline. A local command reports
    /// this as its command clock running out (frankengit-oyq1).
    #[must_use]
    pub fn ended_at_deadline(&self) -> bool {
        match self {
            Self::BudgetClassExhausted { dimension, .. } => *dimension == Exhaustion::Deadline,
            Self::Pack(error) => matches!(
                error.as_ref(),
                PackWriteError::Pack(PackError::DeadlineExceeded)
            ),
            Self::BufferedObjectLimit { .. }
            | Self::UnsupportedFetch(_)
            | Self::DisclosureGraph(_)
            | Self::Admission(_)
            | Self::RequestedWantOutsideClosure(_)
            | Self::RequestedWantObjectFormatMismatch { .. } => false,
        }
    }
}

fn write_envelope_refusal(
    formatter: &mut Formatter<'_>,
    command: PackEnvelopeCommand,
    what: &str,
    needed: usize,
    limit: usize,
) -> fmt::Result {
    let (envelope, remedy) = match command {
        PackEnvelopeCommand::Serve => (
            "this server's upload envelope",
            "fg serve --pack-max-expanded-mib",
        ),
        PackEnvelopeCommand::Export => (
            "this export's pack envelope",
            "fg export ... --pack-max-expanded-mib <MiB>",
        ),
    };
    write!(
        formatter,
        "pack needs {} of {what}, over {envelope} ({} of {what}); the operator can raise it \
         with {remedy}",
        envelope_size(needed),
        envelope_size(limit)
    )
}

impl Error for NodePackMaterializationRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Admission(error) => Some(error.as_ref()),
            Self::BufferedObjectLimit { .. }
            | Self::UnsupportedFetch(_)
            | Self::DisclosureGraph(_)
            | Self::RequestedWantOutsideClosure(_)
            | Self::RequestedWantObjectFormatMismatch { .. }
            | Self::BudgetClassExhausted { .. } => None,
            Self::Pack(error) => Some(error.as_ref()),
        }
    }
}

impl From<AdmissionMaterializationRefusal> for NodePackMaterializationRefusal {
    fn from(value: AdmissionMaterializationRefusal) -> Self {
        Self::Admission(Box::new(value))
    }
}

impl From<PackWriteError> for NodePackMaterializationRefusal {
    fn from(value: PackWriteError) -> Self {
        Self::Pack(Box::new(value))
    }
}

pub(crate) enum PackContextCheckpoint {
    Live,
    Stopped {
        budget_exhaustion: Option<Exhaustion>,
    },
}

/// Checks pack liveness without erasing the native runtime's budget cause.
///
/// `fsqlite-types` 0.3.7 deliberately folds all three native budget causes
/// into its local `Timeout` reason. Its checkpoint then mirrors that generic
/// reason back through `NativeCx::set_cancel_reason`, replacing the exact
/// native cause before a caller can inspect it. The node-owned native context
/// is therefore the authoritative checkpoint whenever it is attached. A
/// pre-existing local cancellation remains first, and detached contexts retain
/// the ordinary `FrankenSQLite` checkpoint fallback. Node authority contexts do
/// not install `FrankenSQLite`'s optional e-process oracle; adding one requires
/// an oracle-only probe rather than routing back through this lossy bridge.
pub(crate) fn checkpoint_pack_context(context: &FsqliteCx) -> PackContextCheckpoint {
    if context.is_cancel_requested() {
        // The already-published local flag keeps this checkpoint on
        // FrankenSQLite's local acknowledgement path; it does not poll native.
        let _ = context.checkpoint();
        return PackContextCheckpoint::Stopped {
            budget_exhaustion: None,
        };
    }

    let Some(native) = context.attached_native_cx() else {
        return if context.checkpoint().is_ok() {
            PackContextCheckpoint::Live
        } else {
            PackContextCheckpoint::Stopped {
                budget_exhaustion: None,
            }
        };
    };
    if native.checkpoint().is_ok() {
        return PackContextCheckpoint::Live;
    }

    let budget_exhaustion = native.cancel_reason().and_then(|reason| {
        [
            Exhaustion::Deadline,
            Exhaustion::PollQuota,
            Exhaustion::CostQuota,
        ]
        .into_iter()
        .find(|dimension| reason.kind == dimension.cancel_kind())
    });
    // Do not acknowledge this through `context.checkpoint()`: the native
    // checkpoint already acknowledged cancellation, while the bridge would
    // replace this exact reason with generic `Timeout` for every later probe.
    PackContextCheckpoint::Stopped { budget_exhaustion }
}

/// Whether admission catch-up stopped because its context stopped. This is the
/// same classification read-only preparation already uses
/// (`treefs_workspace::read_refusal::materialization`): the scope was
/// cancelled, or an authority operation timed out or was cancelled, directly or
/// nested in an immutable batch, a decision-history read, a delivery or
/// epoch-advance read, or a cancellation-in-progress root. Integrity, absence
/// and resource refusals are not stops, even when they happen after the clock
/// ran out.
fn admission_stopped_by_context(error: &AdmissionMaterializationRefusal) -> bool {
    matches!(
        treefs_workspace::read_refusal::materialization(error),
        Some(treefs_workspace::read_refusal::ReadRefusalClass::Cancelled)
    )
}

/// Whether the request's own deadline has passed at `now`.
///
/// The context's native cause is not enough on its own. During admission
/// catch-up, `FrankenSQLite`'s checkpoint bridge can see the expired clock
/// first: it sets the context's local cancellation flag, and from then on
/// `checkpoint_pack_context` reports a stop with no dimension. Which side sees
/// it first depends on scheduling, so under load the export lost the clock
/// intermittently. The deadline in the request's native budget is the same
/// fact, and that bookkeeping does not change it.
fn request_deadline_passed(request: &NodeRequestContext, now: asupersync::Time) -> bool {
    matches!(
        checkpoint_pack_context(request.authority()),
        PackContextCheckpoint::Stopped {
            budget_exhaustion: Some(Exhaustion::Deadline)
        }
    ) || request
        .authority()
        .attached_native_cx()
        .is_some_and(|native| {
            native
                .budget()
                .deadline
                .is_some_and(|deadline| now >= deadline)
        })
}

/// The command clock can run out during materializer catch-up, before any
/// pack work. Catch-up then stops as cancelled, or an authority read as timed
/// out or cancelled, and none of those names the clock. When the request's own
/// deadline has passed, report it as the pack phase does, so `fg export` can
/// say which clock stopped it (frankengit-oyq1). Every other admission refusal,
/// and any stop before the request's deadline, is returned unchanged.
fn selected_pack_admission_refusal(
    request: &NodeRequestContext,
    now: asupersync::Time,
    error: AdmissionMaterializationRefusal,
) -> NodePackMaterializationRefusal {
    if admission_stopped_by_context(&error) && request_deadline_passed(request, now) {
        return NodePackMaterializationRefusal::BudgetClassExhausted {
            class: AUTHORITY_CONTEXT_BUDGET_CLASS,
            dimension: Exhaustion::Deadline,
            operation: SELECTED_PACK_MATERIALIZATION_OPERATION,
        };
    }
    error.into()
}

/// Failure while staging or refreshing canonical admission state through the
/// durable async authority surface.
#[derive(Debug)]
pub enum AdmissionMaterializationRefusal {
    /// A selected forge/outbox body or its authenticated history is invalid.
    Delivery(Box<AdmissionError>),
    /// The repository head has not been initialized.
    HeadAbsent,
    /// The materializer catch-up scope was cancelled before it could install
    /// a verified cache record.
    Cancelled,
    /// The authority operation refused or became ambiguous.
    Authority(AuthorityFailure),
    /// Independent immutable staging stopped, possibly after a completed prefix.
    ImmutableBatch(fgit_authority::ImmutableBatchFailure),
    /// The authenticated receipt could not be decoded as its typed head.
    HeadBody(fgit_authority::HeadBodyRefusal),
    /// The authenticated receipt and requested publication basis did not name
    /// the same authority head.
    ExactBasisMismatch,
    /// Reading an authority-addressed head or decision body refused.
    DecisionHistory(Box<fgit_authority::OutcomeFailure>),
    /// A decoded head and batch did not satisfy the chronicle successor rules.
    DecisionHistoryVerification(fgit_chronicle::ChronicleRefusal),
    /// An unchanged decision tail was not an authenticated capsule activation.
    CheckpointTransition(Box<fgit_chronicle::CheckpointTransitionRefusal>),
    /// The authenticated head belongs to a different repository.
    RepositoryMismatch {
        /// Repository selected by the caller/node configuration.
        expected: RepositoryId,
        /// Repository encoded in the authenticated head.
        observed: RepositoryId,
    },
    /// Re-identifying the typed authority head failed.
    HeadIdentity(CodecRefusal),
    /// The head identity carried a different domain than an authority head.
    HeadIdentityDomain(fgit_types::TypeRefusal),
    /// Re-identifying a committed RCR failed.
    CommitIdentity(CodecRefusal),
    /// The re-identified RCR carried a different derived-identity domain.
    CommitIdentityDomain(fgit_types::TypeRefusal),
    /// A head named a decision batch but omitted the predecessor needed to verify it.
    DecisionHistoryUnbound,
    /// A re-identified RCR did not agree with the successor head's latest record.
    LatestCommitMismatch {
        /// RCR identity recomputed from the selected record.
        expected: Box<RepositoryCommitId>,
        /// RCR identity carried by the selected authority head.
        observed: Option<Box<RepositoryCommitId>>,
    },
    /// The selected RCR did not describe the successor head's repository state.
    SelectedCommitStateMismatch { field: &'static str },
    /// A no-decision genesis head named a non-empty ref state without an RCR closure.
    NonEmptyGenesisWithoutClosure,
    /// A canonical admission frame could not be encoded or decoded.
    CanonicalFrame(CodecRefusal),
    /// A canonical frame did not reproduce the root named by authority.
    CanonicalRoot(RefusalCode),
    /// Historical V1 Merkle roots authenticate direct refs but not HEAD.
    /// Neither a decoded target nor its absence can govern serving or writes.
    UnboundHeadLayout { layout: RootLayoutVersion },
    /// No immutable canonical frame existed for the authority-selected root.
    ImmutableAbsent(Digest),
    /// A deterministic immutable key was already occupied by different bytes.
    ImmutableConflict,
    /// The caller-derived immutable key exceeded the authority key contract.
    Key(KeyError),
    /// The bounded resource ledger could not fund a cache materialization.
    Resource(ResourceError),
    /// The exact authenticated basis could not accept the cache grant.
    CacheGrant(CacheGrantRefusal),
    /// The cache grant ledger did not reach quiescence after the attempt.
    CacheContainment,
    /// The process-local materialization cache was poisoned.
    CachePoisoned,
}

impl Display for AdmissionMaterializationRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Delivery(error) => Display::fmt(error, formatter),
            Self::HeadAbsent => formatter.write_str("canonical admission head is absent"),
            Self::Cancelled => {
                formatter.write_str("canonical admission materialization was cancelled")
            }
            Self::Authority(error) => Display::fmt(error, formatter),
            Self::ImmutableBatch(error) => Display::fmt(error, formatter),
            Self::HeadBody(error) => Display::fmt(error, formatter),
            Self::ExactBasisMismatch => formatter.write_str(
                "authenticated authority receipt disagrees with requested publication basis",
            ),
            Self::DecisionHistory(error) => Display::fmt(error, formatter),
            Self::DecisionHistoryVerification(error) => Display::fmt(error, formatter),
            Self::CheckpointTransition(error) => Display::fmt(error, formatter),
            Self::RepositoryMismatch { expected, observed } => write!(
                formatter,
                "authenticated admission head repository {observed:?} differs from {expected:?}"
            ),
            Self::HeadIdentity(error)
            | Self::CommitIdentity(error)
            | Self::CanonicalFrame(error) => Display::fmt(error, formatter),
            Self::HeadIdentityDomain(error) | Self::CommitIdentityDomain(error) => {
                Display::fmt(error, formatter)
            }
            Self::DecisionHistoryUnbound => formatter
                .write_str("authority decision history omitted a required predecessor head"),
            Self::LatestCommitMismatch { expected, observed } => write!(
                formatter,
                "authority head latest RCR {observed:?} differs from selected record {expected:?}"
            ),
            Self::SelectedCommitStateMismatch { field } => write!(
                formatter,
                "selected RCR does not bind successor authority {field}"
            ),
            Self::NonEmptyGenesisWithoutClosure => {
                formatter.write_str("non-empty genesis has no authority-selected RCR closure")
            }
            Self::CanonicalRoot(code) => write!(
                formatter,
                "canonical admission body did not reproduce its authority root: {code:?}"
            ),
            Self::UnboundHeadLayout { layout } => write!(
                formatter,
                "{layout:?} does not authenticate HEAD; live use requires an explicitly established legacy whole-body or ref-merkle-v2 repository, not an inferred default branch"
            ),
            Self::ImmutableAbsent(root) => {
                write!(formatter, "canonical admission body {root} is absent")
            }
            Self::ImmutableConflict => {
                formatter.write_str("canonical admission immutable slot conflicts")
            }
            Self::Key(error) => Display::fmt(error, formatter),
            Self::Resource(error) => Display::fmt(error, formatter),
            Self::CacheGrant(error) => Display::fmt(error, formatter),
            Self::CacheContainment => {
                formatter.write_str("canonical admission cache grant did not reach quiescence")
            }
            Self::CachePoisoned => formatter.write_str("canonical admission cache is poisoned"),
        }
    }
}

impl Error for AdmissionMaterializationRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Delivery(error) => Some(error.as_ref()),
            Self::Authority(error) => Some(error),
            Self::ImmutableBatch(error) => Some(error),
            Self::HeadBody(error) => Some(error),
            Self::DecisionHistory(error) => Some(error.as_ref()),
            Self::DecisionHistoryVerification(error) => Some(error),
            Self::CheckpointTransition(error) => Some(error.as_ref()),
            Self::HeadIdentity(error)
            | Self::CommitIdentity(error)
            | Self::CanonicalFrame(error) => Some(error),
            Self::HeadIdentityDomain(error) | Self::CommitIdentityDomain(error) => Some(error),
            Self::Key(error) => Some(error),
            Self::Resource(error) => Some(error),
            Self::CacheGrant(error) => Some(error),
            Self::HeadAbsent
            | Self::Cancelled
            | Self::ExactBasisMismatch
            | Self::RepositoryMismatch { .. }
            | Self::DecisionHistoryUnbound
            | Self::LatestCommitMismatch { .. }
            | Self::SelectedCommitStateMismatch { .. }
            | Self::NonEmptyGenesisWithoutClosure
            | Self::CanonicalRoot(_)
            | Self::UnboundHeadLayout { .. }
            | Self::ImmutableAbsent(_)
            | Self::ImmutableConflict
            | Self::CacheContainment
            | Self::CachePoisoned => None,
        }
    }
}

impl DurableAdmissionMaterializer {
    /// Creates the bounded cache view for one caller-authorized scope.
    ///
    /// The scope cannot grant authority: every served entry is still checked
    /// against an exact authenticated authority head through its cache permit.
    #[must_use]
    pub const fn new(cache_scope: CacheScope) -> Self {
        Self {
            materialized: RwLock::new(None),
            cache_scope,
            closure_cache: None,
            outcome_cache: None,
        }
    }

    #[cfg(test)]
    const fn with_closure_cache(
        cache_scope: CacheScope,
        closure_cache: Arc<closure_selection::AdmissionClosureCache>,
    ) -> Self {
        Self {
            materialized: RwLock::new(None),
            cache_scope,
            closure_cache: Some(closure_cache),
            outcome_cache: None,
        }
    }

    const fn with_caches(
        cache_scope: CacheScope,
        closure_cache: Arc<closure_selection::AdmissionClosureCache>,
        outcome_cache: Arc<outcome_collection::OutcomeCollectionCache>,
    ) -> Self {
        Self {
            materialized: RwLock::new(None),
            cache_scope,
            closure_cache: Some(closure_cache),
            outcome_cache: Some(outcome_cache),
        }
    }

    pub(crate) fn outcome_cache(&self) -> Option<&outcome_collection::OutcomeCollectionCache> {
        self.outcome_cache.as_deref()
    }

    /// Derives and stages every immutable body that an admitted committing
    /// decision must quote, then returns the provider bound to those exact
    /// durable bytes.
    ///
    /// Staging happens before a provider exists, so an RCR cannot name a root
    /// that was only computed in memory.  A cancellation may leave harmless
    /// immutable pre-staged frames, but never returns a provider that could be
    /// used to publish them.
    pub async fn stage_decision_evidence_in<Authority, IsCancelled>(
        &self,
        authority: &Authority,
        cx: &Authority::Context,
        context: AdmissionContext,
        basis: &PublicationBasis,
        request: &TransactionRequest,
        fold: &TransactionFoldReport,
        is_cancelled: &IsCancelled,
    ) -> Result<DurableAdmissionEvidence, AdmissionMaterializationRefusal>
    where
        Authority: AsyncAuthorityStore + ?Sized,
        IsCancelled: Fn() -> bool + Sync,
    {
        if context.repository_id != basis.body().repository_id {
            return Err(AdmissionMaterializationRefusal::RepositoryMismatch {
                expected: context.repository_id,
                observed: basis.body().repository_id,
            });
        }
        if !request_matches_admission_context(request, &context) {
            return Err(AdmissionMaterializationRefusal::CanonicalRoot(
                RefusalCode::EvidenceInvalid,
            ));
        }
        ensure_materializer_catch_up_live(is_cancelled)?;
        let bodies = DecisionEvidenceBodies::derive(&context, basis, request, fold)
            .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?;
        let provider = DurableAdmissionEvidence::from_bodies(context, basis, request, bodies)?;
        self.stage_evidence_bodies_in(authority, cx, &provider.bodies, is_cancelled)
            .await?;
        ensure_materializer_catch_up_live(is_cancelled)?;
        Ok(provider)
    }

    /// Derives and stages the immutable evidence body quoted by one terminal
    /// refusal record.
    ///
    /// A refusal has no committing decision provider to carry its root.  Its
    /// principal snapshot and refusal witness are therefore staged here from
    /// the exact authenticated basis, transaction identity, and evaluated
    /// refusal code before the async admission driver can publish the record.
    pub async fn stage_refusal_evidence_in<Authority, IsCancelled>(
        &self,
        authority: &Authority,
        cx: &Authority::Context,
        context: &AdmissionContext,
        basis: &PublicationBasis,
        tx_id: TxId,
        code: RefusalCode,
        is_cancelled: &IsCancelled,
    ) -> Result<RefusalMaterialization, AdmissionMaterializationRefusal>
    where
        Authority: AsyncAuthorityStore + ?Sized,
        IsCancelled: Fn() -> bool + Sync,
    {
        if context.repository_id != basis.body().repository_id {
            return Err(AdmissionMaterializationRefusal::RepositoryMismatch {
                expected: context.repository_id,
                observed: basis.body().repository_id,
            });
        }
        ensure_materializer_catch_up_live(is_cancelled)?;
        let bodies = RefusalEvidenceBodies::derive(context, basis, tx_id, code)
            .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?;
        self.stage_refusal_evidence_bodies_in(authority, cx, &bodies, is_cancelled)
            .await?;
        ensure_materializer_catch_up_live(is_cancelled)?;
        Ok(RefusalMaterialization {
            policy_epoch: basis.body().policy_epoch,
            detail: DURABLE_REFUSAL_EVIDENCE_DETAIL.to_owned(),
            evidence_root: evidence_root(bodies.refusal_evidence())
                .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?,
        })
    }

    /// Reads every named evidence body from immutable authority storage,
    /// verifies its content root, and rebuilds the provider only if those
    /// decoded bodies are exactly the bodies the supplied decision requires.
    pub async fn read_decision_evidence_in<Authority, IsCancelled>(
        &self,
        authority: &Authority,
        cx: &Authority::Context,
        context: AdmissionContext,
        basis: &PublicationBasis,
        request: &TransactionRequest,
        fold: &TransactionFoldReport,
        evidence: CommitEvidence,
        is_cancelled: &IsCancelled,
    ) -> Result<DurableAdmissionEvidence, AdmissionMaterializationRefusal>
    where
        Authority: AsyncAuthorityStore + ?Sized,
        IsCancelled: Fn() -> bool + Sync,
    {
        if context.repository_id != basis.body().repository_id {
            return Err(AdmissionMaterializationRefusal::RepositoryMismatch {
                expected: context.repository_id,
                observed: basis.body().repository_id,
            });
        }
        if !request_matches_admission_context(request, &context) {
            return Err(AdmissionMaterializationRefusal::CanonicalRoot(
                RefusalCode::EvidenceInvalid,
            ));
        }
        ensure_materializer_catch_up_live(is_cancelled)?;
        let principal_snapshot = read_principal_snapshot_in(
            authority,
            cx,
            context.repository_id,
            Digest::new(
                evidence
                    .principal_snapshot_id
                    .as_internal_object_id()
                    .algorithm(),
                *evidence
                    .principal_snapshot_id
                    .as_internal_object_id()
                    .digest(),
            ),
            is_cancelled,
        )
        .await?;
        let policy_decision = read_policy_decision_in(
            authority,
            cx,
            context.repository_id,
            evidence.policy_decision_root,
            is_cancelled,
        )
        .await?;
        let invariant_evidence =
            read_evidence_body_in::<Authority, InvariantEvidence, IsCancelled>(
                authority,
                cx,
                context.repository_id,
                ADMISSION_INVARIANT_EVIDENCE_KEY_PREFIX,
                evidence.invariant_evidence_root,
                is_cancelled,
            )
            .await?;
        let forge_event_batch =
            read_evidence_body_in::<Authority, AdmissionForgeEventEvidence, IsCancelled>(
                authority,
                cx,
                context.repository_id,
                ADMISSION_FORGE_EVENT_BATCH_KEY_PREFIX,
                evidence.forge_event_batch_root,
                is_cancelled,
            )
            .await?;
        let outbox_effect_batch =
            read_evidence_body_in::<Authority, OutboxEffectBatch, IsCancelled>(
                authority,
                cx,
                context.repository_id,
                ADMISSION_OUTBOX_EFFECT_BATCH_KEY_PREFIX,
                evidence.outbox_effect_root,
                is_cancelled,
            )
            .await?;
        let retention_delta = read_evidence_body_in::<Authority, RetentionDelta, IsCancelled>(
            authority,
            cx,
            context.repository_id,
            ADMISSION_RETENTION_DELTA_KEY_PREFIX,
            evidence.retention_delta_root,
            is_cancelled,
        )
        .await?;
        let bodies = DecisionEvidenceBodies::from_decoded(
            principal_snapshot,
            policy_decision,
            invariant_evidence,
            forge_event_batch,
            outbox_effect_batch,
            retention_delta,
        );
        let provider =
            DurableAdmissionEvidence::from_bodies(context.clone(), basis, request, bodies)?;
        if provider.evidence != evidence {
            return Err(AdmissionMaterializationRefusal::CanonicalRoot(
                RefusalCode::InternalInvariantBreach,
            ));
        }
        provider
            .bodies
            .verify_decision(&context, basis, request, fold)
            .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?;
        if matches!(
            provider.bodies.policy_decision(),
            PolicyDecisionRecord::Legacy(_)
        ) && fold
            .effects()
            .is_some_and(|effects| !effects.refs.is_empty())
        {
            fgit_admission::merge::native::protection::verify_legacy_ref_policy_absence_at(
                authority,
                cx,
                basis,
                is_cancelled,
            )
            .await
            .map_err(|failure| {
                AdmissionMaterializationRefusal::CanonicalRoot(match failure {
                    fgit_admission::ProjectionFailure::Refuse(code)
                    | fgit_admission::ProjectionFailure::Unavailable(code) => code,
                })
            })?;
        }
        if let Some(record) = provider.bodies.policy_decision().evaluated() {
            let prior_delta_roots = verify_policy_overlay_history_in(
                authority,
                cx,
                &context,
                basis,
                request,
                &evidence,
                record.ref_basis_root(),
                is_cancelled,
            )
            .await?;
            // The body identifies the driver's exact pre-decision overlay. The
            // original head remains the only policy/configuration authority.
            let (original, layout) = read_historical_ref_state_with_layout_in(
                authority,
                cx,
                context.repository_id,
                basis.body(),
            )
            .await?;
            let overlay = if record.ref_basis_root() == basis.body().ref_root {
                original.clone()
            } else {
                let mut overlay_head = basis.body().clone();
                overlay_head.ref_root = record.ref_basis_root();
                match read_historical_ref_state_with_layout_in(
                    authority,
                    cx,
                    context.repository_id,
                    &overlay_head,
                )
                .await
                {
                    Ok((overlay, _)) => overlay,
                    Err(AdmissionMaterializationRefusal::ImmutableAbsent(missing))
                        if missing == record.ref_basis_root() && !prior_delta_roots.is_empty() =>
                    {
                        reconstruct_policy_overlay_from_deltas_in(
                            authority,
                            cx,
                            context.repository_id,
                            original.clone(),
                            layout,
                            &prior_delta_roots,
                            record.ref_basis_root(),
                            is_cancelled,
                        )
                        .await?
                    }
                    Err(error) => return Err(error),
                }
            };
            if overlay.head_target() != original.head_target() {
                return Err(AdmissionMaterializationRefusal::CanonicalRoot(
                    RefusalCode::EvidenceInvalid,
                ));
            }
            fgit_admission::merge::native::protection::verify_policy_decision_record_at(
                authority,
                cx,
                basis,
                &overlay,
                layout,
                provider.bodies.policy_decision(),
                is_cancelled,
            )
            .await
            .map_err(|failure| {
                AdmissionMaterializationRefusal::CanonicalRoot(match failure {
                    fgit_admission::ProjectionFailure::Refuse(code)
                    | fgit_admission::ProjectionFailure::Unavailable(code) => code,
                })
            })?;
        }
        ensure_materializer_catch_up_live(is_cancelled)?;
        Ok(provider)
    }

    async fn stage_evidence_bodies_in<Authority, IsCancelled>(
        &self,
        authority: &Authority,
        cx: &Authority::Context,
        bodies: &DecisionEvidenceBodies,
        is_cancelled: &IsCancelled,
    ) -> Result<(), AdmissionMaterializationRefusal>
    where
        Authority: AsyncAuthorityStore + ?Sized,
        IsCancelled: Fn() -> bool + Sync,
    {
        evidence_staging::stage_decision_in(authority, cx, bodies, is_cancelled).await
    }

    async fn stage_refusal_evidence_bodies_in<Authority, IsCancelled>(
        &self,
        authority: &Authority,
        cx: &Authority::Context,
        bodies: &RefusalEvidenceBodies,
        is_cancelled: &IsCancelled,
    ) -> Result<(), AdmissionMaterializationRefusal>
    where
        Authority: AsyncAuthorityStore + ?Sized,
        IsCancelled: Fn() -> bool + Sync,
    {
        let repository_id = bodies.principal_snapshot().repository_id();
        stage_principal_snapshot_in(
            authority,
            cx,
            repository_id,
            bodies.principal_snapshot(),
            is_cancelled,
        )
        .await?;
        stage_evidence_body_in(
            authority,
            cx,
            repository_id,
            ADMISSION_REFUSAL_EVIDENCE_KEY_PREFIX,
            bodies.refusal_evidence(),
            is_cancelled,
        )
        .await
    }

    /// Stages one immutable canonical ref-state frame through the async
    /// authority contract and returns the root its bytes prove.
    ///
    /// The frame becomes durable (or is proven an identical retry) before any
    /// authority head may name its root.  A collision is refused rather than
    /// overwritten.
    pub async fn stage_ref_state_in<Authority>(
        &self,
        authority: &Authority,
        cx: &Authority::Context,
        repository_id: RepositoryId,
        state: CanonicalRefState,
    ) -> Result<Digest, AdmissionMaterializationRefusal>
    where
        Authority: AsyncAuthorityStore + ?Sized,
    {
        self.stage_ref_state_for_layout_in(
            authority,
            cx,
            repository_id,
            RootLayoutVersion::LegacyWholeBody,
            state,
        )
        .await
    }

    /// Stages one immutable ref-state frame under the root selected by the
    /// repository configuration that will publish it.
    ///
    /// The bytes are always the complete canonical state frame; only the
    /// authority-facing root/key changes under the Merkle layout.
    pub(crate) async fn stage_ref_state_for_layout_in<Authority>(
        &self,
        authority: &Authority,
        cx: &Authority::Context,
        repository_id: RepositoryId,
        root_layout: RootLayoutVersion,
        state: CanonicalRefState,
    ) -> Result<Digest, AdmissionMaterializationRefusal>
    where
        Authority: AsyncAuthorityStore + ?Sized,
    {
        require_authenticated_head_layout(root_layout)?;
        let root = ref_state_root(root_layout, &state)
            .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?;
        let frame = encode_body(&state).map_err(AdmissionMaterializationRefusal::CanonicalFrame)?;
        let key = admission_immutable_key(ADMISSION_REF_STATE_KEY_PREFIX, repository_id, root)
            .map_err(AdmissionMaterializationRefusal::Key)?;
        stage_immutable_frame(authority, cx, &key, &frame).await?;
        Ok(root)
    }

    /// Stages one immutable validated object-closure frame through authority.
    ///
    /// This deliberately does not make the closure current: only the selected
    /// RCR (or the empty-genesis rule) can do that.  The current resolver
    /// reads that association back from authenticated authority history rather
    /// than treating this staged frame as a node-local catalog entry.
    pub async fn stage_permitted_object_closure_in<Authority>(
        &self,
        authority: &Authority,
        cx: &Authority::Context,
        repository_id: RepositoryId,
        closure: PermittedObjectClosure,
    ) -> Result<Digest, AdmissionMaterializationRefusal>
    where
        Authority: AsyncAuthorityStore + ?Sized,
    {
        self.stage_permitted_object_closure_for_layout_in(
            authority,
            cx,
            repository_id,
            RootLayoutVersion::LegacyWholeBody,
            closure,
        )
        .await
    }

    /// Stages one immutable validated object-closure frame under the root
    /// selected by the repository configuration that will publish it.
    pub(crate) async fn stage_permitted_object_closure_for_layout_in<Authority>(
        &self,
        authority: &Authority,
        cx: &Authority::Context,
        repository_id: RepositoryId,
        root_layout: RootLayoutVersion,
        closure: PermittedObjectClosure,
    ) -> Result<Digest, AdmissionMaterializationRefusal>
    where
        Authority: AsyncAuthorityStore + ?Sized,
    {
        require_authenticated_head_layout(root_layout)?;
        let root = fgit_admission::object_closure_root(root_layout, &closure)
            .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?;
        let frame =
            encode_body(&closure).map_err(AdmissionMaterializationRefusal::CanonicalFrame)?;
        let key = admission_immutable_key(ADMISSION_CLOSURE_KEY_PREFIX, repository_id, root)
            .map_err(AdmissionMaterializationRefusal::Key)?;
        stage_immutable_frame(authority, cx, &key, &frame).await?;
        Ok(root)
    }

    /// Reads, authenticates, and materializes the authority-selected canonical
    /// ref frame for one repository.
    ///
    /// The one mutable field in this type is only a bounded decoded cache.
    /// It is replaced after the immutable frame and every binding have been
    /// validated, and is never consulted as an authority source.
    pub async fn materialize_current_in<Authority, IsCancelled>(
        &self,
        authority: &Authority,
        cx: &Authority::Context,
        head_key: &HeadKey,
        repository_id: RepositoryId,
        is_cancelled: &IsCancelled,
    ) -> Result<MaterializedAdmission, AdmissionMaterializationRefusal>
    where
        Authority: AsyncAuthorityStore + ?Sized,
        IsCancelled: Fn() -> bool + Sync,
    {
        ensure_materializer_catch_up_live(is_cancelled)?;
        let HeadRead::Present(receipt) = authority
            .read_head(cx, head_key)
            .await
            .map_err(AdmissionMaterializationRefusal::Authority)?
        else {
            return Err(AdmissionMaterializationRefusal::HeadAbsent);
        };
        ensure_materializer_catch_up_live(is_cancelled)?;
        let authenticated = authority
            .authenticate_head_receipt(cx, &receipt)
            .await
            .map_err(AdmissionMaterializationRefusal::Authority)?;
        ensure_materializer_catch_up_live(is_cancelled)?;
        let body = authenticated
            .body()
            .map_err(AdmissionMaterializationRefusal::HeadBody)?;
        let basis = PublicationBasis::new(authority_head_id(&body)?, body);
        self.materialize_exact_in(
            authority,
            cx,
            repository_id,
            &basis,
            &authenticated,
            is_cancelled,
        )
        .await
    }

    /// Materializes exactly the already authenticated authority head selected
    /// by an admission attempt.
    ///
    /// Unlike [`Self::materialize_current_in`], this method never rereads the
    /// head. That distinction is load-bearing for a CAS replan: a newer head
    /// observed during cache refresh must be handled by the admission driver's
    /// next attempt, not mistaken for a terminal refusal of the prior basis.
    pub async fn materialize_exact_in<Authority, IsCancelled>(
        &self,
        authority: &Authority,
        cx: &Authority::Context,
        repository_id: RepositoryId,
        basis: &PublicationBasis,
        authenticated: &AuthenticatedHead,
        is_cancelled: &IsCancelled,
    ) -> Result<MaterializedAdmission, AdmissionMaterializationRefusal>
    where
        Authority: AsyncAuthorityStore + ?Sized,
        IsCancelled: Fn() -> bool + Sync,
    {
        let authenticated_body = authenticated
            .body()
            .map_err(AdmissionMaterializationRefusal::HeadBody)?;
        if authenticated_body != *basis.body()
            || authority_head_id(&authenticated_body)? != basis.id()
        {
            return Err(AdmissionMaterializationRefusal::ExactBasisMismatch);
        }
        self.materialize_selected_in(
            authority,
            cx,
            repository_id,
            basis,
            authenticated,
            is_cancelled,
        )
        .await
    }

    async fn materialize_selected_in<Authority, IsCancelled>(
        &self,
        authority: &Authority,
        cx: &Authority::Context,
        repository_id: RepositoryId,
        basis: &PublicationBasis,
        authenticated: &AuthenticatedHead,
        is_cancelled: &IsCancelled,
    ) -> Result<MaterializedAdmission, AdmissionMaterializationRefusal>
    where
        Authority: AsyncAuthorityStore + ?Sized,
        IsCancelled: Fn() -> bool + Sync,
    {
        let body = basis.body().clone();
        if body.repository_id != repository_id {
            return Err(AdmissionMaterializationRefusal::RepositoryMismatch {
                expected: repository_id,
                observed: body.repository_id,
            });
        }
        let cache_binding =
            CacheBinding::new(repository_id, basis.id(), body.generation, self.cache_scope);
        ensure_materializer_catch_up_live(is_cancelled)?;
        let cache_resources = admission_cache_resources();
        let cache_ledger = ObligationLedger::root(
            RegionId::new(body.generation.get()),
            LeakDisposition::RecordAndContinue,
            cache_resources,
        );
        let cache_budget = cache_ledger
            .grant(cache_resources)
            .map_err(AdmissionMaterializationRefusal::Resource)?;
        let cache_result = async {
            // The reservation comes before the immutable read, decode, and
            // resident snapshot construction it funds. Any error or
            // cancellation drops/discards it and leaves no permit to install.
            let cache_grant = CacheGrant::reserve(cache_binding, cache_budget)
                .map_err(AdmissionMaterializationRefusal::CacheGrant)?;
            ensure_materializer_catch_up_live(is_cancelled)?;
            let key = admission_immutable_key(
                ADMISSION_REF_STATE_KEY_PREFIX,
                repository_id,
                body.ref_root,
            )
            .map_err(AdmissionMaterializationRefusal::Key)?;
            let ImmutableRead::Present(frame) = authority
                .read_immutable(cx, &key)
                .await
                .map_err(AdmissionMaterializationRefusal::Authority)?
            else {
                return Err(AdmissionMaterializationRefusal::ImmutableAbsent(
                    body.ref_root,
                ));
            };
            ensure_materializer_catch_up_live(is_cancelled)?;
            let ref_state =
                decode_body::<CanonicalRefState>(&frame, fgit_codec::DecodeLimits::DEFAULT)
                    .map_err(AdmissionMaterializationRefusal::CanonicalFrame)?;
            // Resolve the selected layout once so a cumulative RCR can end
            // the closure walk. Hold failures until after the same history
            // guards as before; invalid configuration never enables a prefix.
            let configuration = async {
                Ok(
                    match fgit_authority::read_repository_configuration_async(
                        authority,
                        cx,
                        &body.configuration_root,
                    )
                    .await
                    {
                        Ok(configuration) => {
                            // The legacy decoder does not re-identify its frame.
                            // Layout-gated history selection requires the exact
                            // configuration named by the authenticated head.
                            let identity = body_id(&CryptoBodyIdentity, &configuration)
                                .map_err(AdmissionMaterializationRefusal::CanonicalFrame)?;
                            if Digest::new(identity.algorithm(), *identity.digest())
                                != body.configuration_root
                            {
                                return Err(
                                    AdmissionMaterializationRefusal::SelectedCommitStateMismatch {
                                        field: "configuration_root",
                                    },
                                );
                            }
                            let mut policy = RefVisibility::new();
                            for rule in &configuration.hidden_ref_rules {
                                policy
                                    .push_rule(rule, &WireLimits::default())
                                    .map_err(|_| {
                                        AdmissionMaterializationRefusal::CanonicalRoot(
                                            RefusalCode::EvidenceInvalid,
                                        )
                                    })?;
                            }
                            (configuration.root_layout, policy)
                        }
                        // The incarnation configuration union owns the exact
                        // 2.0/2.1 minor dispatch. Only the former major-one-reader
                        // refusal selects this path; every other configuration
                        // failure remains a refusal. A byte-stable 2.0 body
                        // normalizes to no policy, while 2.1 supplies an immutable
                        // policy root to resolve beside the authenticated
                        // configuration root.
                        Err(fgit_authority::OutcomeFailure::Codec(_)) => {
                            let configuration = read_repository_incarnation_configuration_async(
                                authority,
                                cx,
                                &body.configuration_root,
                            )
                            .await
                            .map_err(|error| {
                                AdmissionMaterializationRefusal::DecisionHistory(Box::new(error))
                            })?;
                            let mut policy = RefVisibility::new();
                            if let Some(policy_root) = configuration.policy_root {
                                let policy_body =
                                    read_hidden_ref_policy_async(authority, cx, &policy_root)
                                        .await
                                        .map_err(|error| {
                                            AdmissionMaterializationRefusal::DecisionHistory(
                                                Box::new(error),
                                            )
                                        })?;
                                for rule in &policy_body.rules {
                                    policy.push_rule(rule, &WireLimits::default()).map_err(
                                        |_| {
                                            AdmissionMaterializationRefusal::CanonicalRoot(
                                                RefusalCode::EvidenceInvalid,
                                            )
                                        },
                                    )?;
                                }
                            }
                            (configuration.root_layout, policy)
                        }
                        Err(error) => {
                            return Err(AdmissionMaterializationRefusal::DecisionHistory(
                                Box::new(error),
                            ));
                        }
                    },
                )
            }
            .await;
            let selected_layout = configuration.as_ref().ok().map(|(layout, _)| *layout);
            let prefix = self.closure_prefix_for(authority.instance_id(), authenticated, basis)?;
            let prior_delivery_source = prefix.clone();
            let selection = closure_selection::select_in(
                authority,
                cx,
                basis,
                &ref_state,
                prefix,
                selected_layout,
                is_cancelled,
            )
            .await?;
            ensure_materializer_catch_up_live(is_cancelled)?;
            let (root_layout, hidden_refs) = configuration?;
            require_authenticated_head_layout(root_layout)?;
            if ref_state_root(root_layout, &ref_state)
                .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?
                != body.ref_root
            {
                return Err(AdmissionMaterializationRefusal::CanonicalRoot(
                    RefusalCode::InternalInvariantBreach,
                ));
            }
            let (selected_closure, closure_roots, latest_committed_rcr) = selection
                .materialize_in(authority, cx, repository_id, root_layout, is_cancelled)
                .await?;
            let prior_delivery = prior_delivery_source
                .as_deref()
                .filter(|cached| cached.root_layout == root_layout)
                .map(|cached| {
                    (
                        cached.delivery.as_ref(),
                        cached.basis.body().forge_position_root,
                        cached.basis.body().outbox_root,
                    )
                });
            let delivery = Arc::new(
                fgit_admission::merge::native::delivery::read_incremental_in(
                    authority,
                    cx,
                    basis,
                    prior_delivery,
                    is_cancelled,
                )
                .await
                .map_err(|error| AdmissionMaterializationRefusal::Delivery(Box::new(error)))?,
            );
            let snapshot = AdmissionSnapshot {
                refs: ref_state.refs().clone(),
                head_target: ref_state.head_target().cloned(),
                forge_positions: delivery.forge_positions(),
                retention: BTreeSet::new(),
                outbox: delivery.outbox_bindings(),
                hidden_refs: hidden_refs.clone(),
                tag_peels: BTreeMap::new(),
            };
            let cache_permit = cache_grant
                .accept(cache_binding)
                .map_err(AdmissionMaterializationRefusal::CacheGrant)?;
            ensure_materializer_catch_up_live(is_cancelled)?;
            let materialized = MaterializedAdmission {
                authenticated: authenticated.clone(),
                basis: basis.clone(),
                snapshot,
                selected_closure: selected_closure.clone(),
                latest_committed_rcr: latest_committed_rcr.as_ref().map(Arc::clone),
                root_layout,
                delivery: Arc::clone(&delivery),
            };
            let state = MaterializedAdmissionState {
                delivery,
                authenticated: authenticated.clone(),
                basis: basis.clone(),
                cache_permit,
                ref_state,
                selected_closure: Arc::new(selected_closure),
                latest_committed_rcr,
                closure_roots: Arc::new(closure_roots),
                policy_epoch: body.policy_epoch,
                configuration_root: body.configuration_root,
                root_layout,
                hidden_refs,
            };
            Ok((materialized, state))
        }
        .await;
        let cache_close = cache_ledger.close();
        if !cache_close.is_quiescent() {
            return Err(AdmissionMaterializationRefusal::CacheContainment);
        }
        let (materialized, state) = cache_result?;
        // No await follows this final catch-up checkpoint. A cancelled scope
        // therefore cannot install a readable partial materialization.
        ensure_materializer_catch_up_live(is_cancelled)?;
        let mut local = self
            .materialized
            .write()
            .map_err(|_| AdmissionMaterializationRefusal::CachePoisoned)?;
        ensure_materializer_catch_up_live(is_cancelled)?;
        if let Some(cache) = &self.closure_cache {
            cache.publish(&state, is_cancelled)?;
        }
        *local = Some(state);
        Ok(materialized)
    }

    fn closure_prefix_for(
        &self,
        store: StoreInstanceId,
        selected: &AuthenticatedHead,
        current: &PublicationBasis,
    ) -> Result<Option<Arc<closure_selection::ClosurePrefix>>, AdmissionMaterializationRefusal>
    {
        let shared = match &self.closure_cache {
            Some(cache) => cache.read()?,
            None => None,
        };
        let local = self
            .materialized
            .read()
            .map_err(|_| AdmissionMaterializationRefusal::CachePoisoned)?
            .as_ref()
            .map(|state| Arc::new(closure_selection::ClosurePrefix::from_state(state)));
        // Prefer the service's latest eligible prefix, while preserving a
        // private historical view if a sibling has already advanced beyond
        // this request's exact basis. Both candidates have identical guards.
        for cached in [shared, local].into_iter().flatten() {
            let binding = CacheBinding::new(
                cached.basis.body().repository_id,
                cached.basis.id(),
                cached.basis.generation(),
                self.cache_scope,
            );
            // An otherwise identical head from another store/head slot cannot
            // lend its decoded object set to this repository. A future snapshot
            // also cannot prove an older selected head's closure.
            if cached.authenticated.verified_against() != store
                || selected.verified_against() != store
                || cached.authenticated.receipt().key() != selected.receipt().key()
                || cached.basis.body().repository_id != current.body().repository_id
                || cached.basis.generation() > current.generation()
                || CachePermit::require_matching(Some(&cached.cache_permit), binding).is_err()
            {
                continue;
            }
            let body = cached
                .authenticated
                .body()
                .map_err(AdmissionMaterializationRefusal::HeadBody)?;
            if body != *cached.basis.body()
                || authority_head_id(&body)? != cached.basis.id()
                || permitted_object_closure_root(&cached.selected.closure)
                    .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?
                    != cached.selected.root
            {
                continue;
            }
            return Ok(Some(cached));
        }
        Ok(None)
    }

    fn snapshot_for(
        &self,
        basis: &PublicationBasis,
        authenticated: &AuthenticatedHead,
    ) -> Result<AdmissionSnapshot, RefusalCode> {
        let authenticated_body = authenticated
            .body()
            .map_err(|_| RefusalCode::AuthorityReceiptInvalid)?;
        if authenticated_body != *basis.body() {
            self.discard_materialized_cache()?;
            return Err(RefusalCode::AuthorityReceiptStale);
        }
        let cache_binding = CacheBinding::new(
            authenticated_body.repository_id,
            basis.id(),
            authenticated_body.generation,
            self.cache_scope,
        );
        let mut guard = self
            .materialized
            .write()
            .map_err(|_| RefusalCode::InternalInvariantBreach)?;
        let Some(materialized) = guard.as_ref() else {
            return Err(RefusalCode::EvidenceMissing);
        };
        let mismatched = materialized.authenticated != *authenticated
            || materialized.basis != *basis
            || materialized.basis.body().repository_id != authenticated_body.repository_id
            || materialized.policy_epoch != authenticated_body.policy_epoch
            || materialized.configuration_root != authenticated_body.configuration_root
            || ref_state_root(materialized.root_layout, &materialized.ref_state)?
                != authenticated_body.ref_root
            || permitted_object_closure_root(&materialized.selected_closure.closure)?
                != materialized.selected_closure.root
            || CachePermit::require_matching(Some(&materialized.cache_permit), cache_binding)
                .is_err();
        if mismatched {
            // CALM-015: an absent or mismatched authenticated basis cannot
            // leave a reusable derived view behind.
            *guard = None;
            return Err(RefusalCode::AuthorityReceiptStale);
        }
        let ref_state = &guard
            .as_ref()
            .ok_or(RefusalCode::EvidenceMissing)?
            .ref_state;
        let refs = ref_state.refs().clone();
        let head_target = ref_state.head_target().cloned();
        let delivery = &guard.as_ref().ok_or(RefusalCode::EvidenceMissing)?.delivery;
        let forge_positions = delivery.forge_positions();
        let outbox = delivery.outbox_bindings();
        // Cloned from the cache rather than rebuilt: the mismatch check above
        // already discarded this state if its configuration_root disagreed with
        // the authenticated head, so what is cached here is the policy of the
        // basis being served and cannot be a stale one.
        let hidden_refs = guard
            .as_ref()
            .ok_or(RefusalCode::EvidenceMissing)?
            .hidden_refs
            .clone();
        drop(guard);
        Ok(AdmissionSnapshot {
            refs,
            head_target,
            forge_positions,
            retention: BTreeSet::new(),
            outbox,
            hidden_refs,
            tag_peels: BTreeMap::new(),
        })
    }

    fn discard_materialized_cache(&self) -> Result<(), RefusalCode> {
        let mut guard = self
            .materialized
            .write()
            .map_err(|_| RefusalCode::InternalInvariantBreach)?;
        *guard = None;
        drop(guard);
        Ok(())
    }
}

impl CanonicalAdmissionStore for DurableAdmissionMaterializer {
    fn resolve_ref_state(&self, root: Digest) -> Result<CanonicalRefState, RefusalCode> {
        let mut guard = self
            .materialized
            .write()
            .map_err(|_| RefusalCode::InternalInvariantBreach)?;
        let Some(materialized) = guard.as_ref() else {
            return Err(RefusalCode::EvidenceMissing);
        };
        let binding = CacheBinding::new(
            materialized.basis.body().repository_id,
            materialized.basis.id(),
            materialized.basis.generation(),
            self.cache_scope,
        );
        if CachePermit::require_matching(Some(&materialized.cache_permit), binding).is_err() {
            *guard = None;
            return Err(RefusalCode::EvidenceMissing);
        }
        if materialized.basis.body().ref_root != root {
            return Err(RefusalCode::AuthorityReceiptStale);
        }
        let ref_state = materialized.ref_state.clone();
        drop(guard);
        Ok(ref_state)
    }

    fn stage_ref_state(&self, _root: Digest, _state: CanonicalRefState) -> Result<(), RefusalCode> {
        Err(RefusalCode::DurabilityProfileUnavailable)
    }

    fn resolve_permitted_object_closure(
        &self,
        root: Digest,
    ) -> Result<PermittedObjectClosure, RefusalCode> {
        let mut guard = self
            .materialized
            .write()
            .map_err(|_| RefusalCode::InternalInvariantBreach)?;
        let Some(materialized) = guard.as_ref() else {
            return Err(RefusalCode::EvidenceMissing);
        };
        let binding = CacheBinding::new(
            materialized.basis.body().repository_id,
            materialized.basis.id(),
            materialized.basis.generation(),
            self.cache_scope,
        );
        if CachePermit::require_matching(Some(&materialized.cache_permit), binding).is_err() {
            *guard = None;
            return Err(RefusalCode::EvidenceMissing);
        }
        if materialized.selected_closure.root != root {
            return Err(RefusalCode::AuthorityReceiptStale);
        }
        let closure = materialized.selected_closure.closure.clone();
        drop(guard);
        Ok(closure)
    }

    fn stage_permitted_object_closure(
        &self,
        _root: Digest,
        _closure: PermittedObjectClosure,
    ) -> Result<(), RefusalCode> {
        Err(RefusalCode::DurabilityProfileUnavailable)
    }

    /// Serves the hidden-ref policy of the cached materialization, bound to
    /// the configuration root the way the ref-state resolve above binds to
    /// the ref root: a permit mismatch discards the cache, a configuration
    /// mismatch is stale, and the answer is the policy the authenticated
    /// materialization already resolved (possibly empty) — never a fresh
    /// guess.
    fn resolve_hidden_ref_policy(
        &self,
        configuration_root: Digest,
    ) -> Result<RefVisibility, RefusalCode> {
        let mut guard = self
            .materialized
            .write()
            .map_err(|_| RefusalCode::InternalInvariantBreach)?;
        let Some(materialized) = guard.as_ref() else {
            return Err(RefusalCode::EvidenceMissing);
        };
        let binding = CacheBinding::new(
            materialized.basis.body().repository_id,
            materialized.basis.id(),
            materialized.basis.generation(),
            self.cache_scope,
        );
        if CachePermit::require_matching(Some(&materialized.cache_permit), binding).is_err() {
            *guard = None;
            return Err(RefusalCode::EvidenceMissing);
        }
        if materialized.basis.body().configuration_root != configuration_root {
            return Err(RefusalCode::AuthorityReceiptStale);
        }
        let hidden_refs = materialized.hidden_refs.clone();
        drop(guard);
        Ok(hidden_refs)
    }
}

/// # This surface is unavailable, exactly like its two siblings
///
/// Every SYNCHRONOUS staging method on this type refuses with
/// [`RefusalCode::DurabilityProfileUnavailable`], and this one joins them
/// rather than pretending to differ. Durable staging here is inherently
/// asynchronous -- it writes an immutable frame through an
/// [`AsyncAuthorityStore`] -- so there is no correct synchronous body to give
/// it, and inventing one that wrote somewhere else would stage a merge's bodies
/// where the node does not read them back from.
///
/// Historical Digest-valued merge packages still use this unavailable route.
/// Native packages at [`OneNode::admit_merge_durable_in`] use the asynchronous
/// native projection instead.
impl fgit_admission::merge::ForgeBodyStore for DurableAdmissionMaterializer {
    fn stage_forge_event_batch(
        &self,
        _root: Digest,
        _batch: fgit_admission::merge::ForgeEventBatch,
    ) -> Result<(), RefusalCode> {
        Err(RefusalCode::DurabilityProfileUnavailable)
    }

    fn resolve_forge_event_batch(
        &self,
        _root: Digest,
    ) -> Result<fgit_admission::merge::ForgeEventBatch, RefusalCode> {
        Err(RefusalCode::DurabilityProfileUnavailable)
    }
}

impl AdmissionSnapshotProjection for DurableAdmissionMaterializer {
    fn snapshot(
        &self,
        basis: &PublicationBasis,
        authenticated: &AuthenticatedHead,
    ) -> Result<AdmissionSnapshot, RefusalCode> {
        self.snapshot_for(basis, authenticated)
    }
}

/// One exact state loaded while an asynchronous admission attempt was prepared.
///
/// This is request-scoped derived data, not a second authority store. It is
/// replaced on every async snapshot. Single-commit materialization consumes
/// it. Batch siblings share this basis's immutable closure while the admission
/// driver advances their ref overlay. A CAS replan must refresh the snapshot.
#[derive(Clone, Debug)]
struct AsyncMaterializedBasis {
    basis: PublicationBasis,
    ref_state: CanonicalRefState,
    selected_closure: Arc<PermittedObjectClosure>,
    root_layout: RootLayoutVersion,
    delivery: Arc<fgit_admission::merge::native::delivery::DeliveryState>,
    /// What a receive validator built from this basis would commit to.
    validation_authority: fgit_admission::ReceiveValidationAuthority,
}

/// Asynchronous durable projection for an embedded `Fsqlite` authority node.
///
/// The projection deliberately implements only
/// [`AsyncAdmissionProjection`], never [`fgit_admission::AdmissionProjection`].
/// Passing it to a blocking entrypoint is therefore a type error rather than a
/// canonical terminal refusal. Each snapshot reloads the exact basis selected
/// by the async driver, then the matching materialization stages successor
/// bodies before `fgit-admission` can attempt the authority-head CAS.
///
/// The node owns the authenticated admission context.  It derives a committing
/// provider only after the driver supplies the exact fold and stages refusal
/// evidence directly through authority; it never accepts caller-minted roots.
#[derive(Debug)]
pub struct DurableAsyncAdmissionProjection<'materializer> {
    materializer: &'materializer DurableAdmissionMaterializer,
    /// Owning node used to wait cooperatively for shared publication custody
    /// under the caller's request deadline when physical GC momentarily holds
    /// the exclusive deletion lease (frankengit-i4ot).
    custody_owner: Option<&'materializer OneNode>,
    /// Shared native publication custody survives preparation, every CAS/replan
    /// and outcome resolution. GC cannot unlink additions in this interval.
    object_publication: Mutex<Option<object_publication::PublicationCustody<'materializer>>>,
    outcome_checkpoint_fabric: Option<&'materializer LocalFilesystemFabric>,
    context: AdmissionContext,
    authentication: Option<AdmissionAuthentication>,
    agent_deadline: Option<std::time::Instant>,
    source_publication: Option<&'materializer agent_credentials::SourcePublicationProof>,
    prepared: Mutex<Option<AsyncMaterializedBasis>>,
    /// At most one exact closure's pure preparation and canonical bytes.
    /// This never proves placement: each command still writes through its
    /// selected authority, including on a hit and after any CAS replan.
    prepared_closure: Mutex<Option<PreparedCanonicalClosure>>,
    /// A receive's staged objects, published before its first commit's
    /// frames (frankengit-tz5z).
    publication: Option<StagedPublication<'materializer>>,
    /// In-flight sponsored agent-credential reservation already held by this
    /// caller, excluded from basis-time capacity rechecks so it is not counted
    /// twice against the caller's own slot.
    excluded_agent_credential_reservation: Option<String>,
}

/// A receive's staged, unpublished objects and the fabric that links them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StagedPublication<'staging> {
    staging: &'staging receive_staging::ReceiveStaging,
    fabric: &'staging LocalFilesystemFabric,
}

impl<'materializer> DurableAsyncAdmissionProjection<'materializer> {
    /// Connects the durable frame materializer to one node-owned admission context.
    #[must_use]
    pub const fn new(
        materializer: &'materializer DurableAdmissionMaterializer,
        context: AdmissionContext,
    ) -> Self {
        Self {
            materializer,
            custody_owner: None,
            object_publication: Mutex::new(None),
            outcome_checkpoint_fabric: None,
            context,
            authentication: None,
            agent_deadline: None,
            source_publication: None,
            prepared: Mutex::new(None),
            prepared_closure: Mutex::new(None),
            publication: None,
            excluded_agent_credential_reservation: None,
        }
    }

    pub(crate) fn with_excluded_agent_credential_reservation(
        mut self,
        reservation_id: Option<String>,
    ) -> Self {
        self.excluded_agent_credential_reservation = reservation_id;
        self
    }

    pub(crate) fn excluded_agent_credential_reservation(&self) -> Option<&str> {
        self.excluded_agent_credential_reservation.as_deref()
    }

    /// Record only provenance selected by a node authentication boundary.
    #[must_use]
    pub(crate) const fn with_authentication(
        mut self,
        authentication: AdmissionAuthentication,
    ) -> Self {
        self.authentication = Some(authentication);
        self
    }

    pub(crate) const fn with_authenticated_session(
        mut self,
        session: &AuthenticatedReceiveSession,
    ) -> Self {
        self.authentication = Some(session.authentication);
        self.agent_deadline = session.agent_deadline;
        self
    }

    /// Only request-owned publication or task-branch authority selects this
    /// scoped exception. Its variant carries either the complete native path
    /// delta or an exact visible branch-tip target. Generic Git receive and
    /// branch mutation cannot construct it from a principal receipt.
    pub(crate) const fn with_source_publication(
        mut self,
        proof: &'materializer agent_credentials::SourcePublicationProof,
    ) -> Self {
        self.authentication = Some(AdmissionAuthentication::AgentCredential(
            proof.authentication(),
        ));
        self.source_publication = Some(proof);
        self
    }

    fn source_publication_checkpoint(&self, cx: &FsqliteCx) -> Result<(), RefusalCode> {
        if let Some(proof) = self.source_publication {
            match checkpoint_pack_context(cx) {
                PackContextCheckpoint::Live => {}
                PackContextCheckpoint::Stopped {
                    budget_exhaustion: Some(_),
                } => return Err(RefusalCode::ResourceBudgetExceeded),
                PackContextCheckpoint::Stopped {
                    budget_exhaustion: None,
                } => return Err(RefusalCode::CancellationInProgress),
            }
            proof.checkpoint()?;
        }
        Ok(())
    }

    /// Enables retained-leaf checkpoint reads in their dedicated fabric
    /// namespace. The authority-selected capsule and exact position/root
    /// verifier remain the only source of cumulative outcome evidence.
    #[must_use]
    pub const fn with_outcome_checkpoint_fabric(
        mut self,
        fabric: &'materializer LocalFilesystemFabric,
    ) -> Self {
        self.outcome_checkpoint_fabric = Some(fabric);
        self
    }

    /// Publishes `staging`'s objects when a commit is staged, before its
    /// frames and its head CAS; a refusal publishes nothing (frankengit-tz5z).
    #[must_use]
    pub(crate) const fn with_staged_publication(
        mut self,
        publication: Option<StagedPublication<'materializer>>,
    ) -> Self {
        self.publication = publication;
        self
    }
    async fn ensure_object_publication_custody(
        &self,
        cx: &FsqliteCx,
    ) -> Result<(), AsyncProjectionFailure> {
        {
            let guard = self.object_publication.lock().map_err(|_| {
                AsyncProjectionFailure::Unavailable(RefusalCode::InternalInvariantBreach)
            })?;
            if guard.is_some() {
                return Ok(());
            }
        }
        let Some(node) = self.custody_owner else {
            return Ok(());
        };
        let custody = node
            .wait_object_publication_custody_in(cx, || self.source_publication_checkpoint(cx))
            .await
            .map_err(AsyncProjectionFailure::Unavailable)?;
        let mut guard = self.object_publication.lock().map_err(|_| {
            AsyncProjectionFailure::Unavailable(RefusalCode::InternalInvariantBreach)
        })?;
        if guard.is_none() {
            *guard = Some(custody);
        }
        Ok(())
    }

    fn resolve_fold_commit_trees(&self, fold: &TransactionFoldReport) -> BTreeMap<GitOid, GitOid> {
        let mut trees = BTreeMap::new();
        let fgit_reference::effect::FoldOutcome::Folded(effects) = &fold.outcome else {
            return trees;
        };
        let mut limits = ParseLimits::default();
        limits.tree_reference_bytes = self.context.object_format.digest_len();
        for effect in effects.refs.values() {
            let fgit_reference::effect::RefEffect::Set(commit_id) = effect else {
                continue;
            };
            if trees.contains_key(commit_id) {
                continue;
            }
            let payload = self
                .publication
                .and_then(|pub_stage| {
                    pub_stage
                        .staging
                        .read_object_bounded(
                            pub_stage.fabric,
                            *commit_id,
                            u64::try_from(limits.max_object_bytes).unwrap_or(u64::MAX),
                        )
                        .ok()
                        .flatten()
                })
                .filter(|obj| obj.envelope().object_kind() == ObjectKind::Commit)
                .map(|obj| obj.payload().to_vec())
                .or_else(|| {
                    self.custody_owner
                        .and_then(|node| node.read_git_object(*commit_id).ok())
                        .filter(|obj| obj.envelope().object_kind() == ObjectKind::Commit)
                        .map(|obj| obj.payload().to_vec())
                });
            let Some(body) = payload else {
                continue;
            };
            let Ok(commit) = parse_commit(&body, AcceptanceProfile::GitCompatibleImport, &limits)
            else {
                continue;
            };
            if let Some(tree_oid) = commit
                .tree_reference()
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .and_then(|text| {
                    GitOid::from_hex(self.context.object_format, &text.to_ascii_lowercase()).ok()
                })
            {
                trees.insert(*commit_id, tree_oid);
            }
        }
        trees
    }

    /// Stages a ref-only decision against an authenticated head and its
    /// driver-owned ref overlay. Both single-command and microbatch entrypoints
    /// use this path, preserving protection, evidence and durable staging.
    async fn stage_ref_commit(
        &self,
        authority: &FsqliteAuthorityStore,
        cx: &FsqliteCx,
        basis: &PublicationBasis,
        current: evidence_staging::RefCommitState<'_>,
        inherited_closure: Option<&PermittedObjectClosure>,
        root_layout: RootLayoutVersion,
        request: &TransactionRequest,
        fold: &TransactionFoldReport,
        closure: &ValidatedClosure,
        pending: Option<&mut evidence_staging::PendingRefEvidence>,
    ) -> Result<CommitMaterialization, AsyncProjectionFailure> {
        self.ensure_object_publication_custody(cx).await?;
        self.source_publication_checkpoint(cx)
            .map_err(AsyncProjectionFailure::Unavailable)?;
        let bodies = if let Some(proof) = self.source_publication {
            let now = proof
                .checkpoint()
                .map_err(AsyncProjectionFailure::Unavailable)?;
            match proof.change() {
                agent_credentials::SourcePublicationChange::Update(paths) =>
                    fgit_admission::merge::native::protection::direct_source_decision_evidence_at(
                authority,
                cx,
                &self.context,
                basis,
                current.current(),
                root_layout,
                request,
                fold,
                proof.authentication(),
                proof.reference(),
                paths,
                now,
                &|| self.source_publication_checkpoint(cx).is_err(),
            )
            .await,
                agent_credentials::SourcePublicationChange::BranchCreate(target) =>
                    fgit_admission::merge::native::protection::direct_branch_creation_decision_evidence_at(
                        authority,
                        cx,
                        &self.context,
                        basis,
                        current.current(),
                        root_layout,
                        request,
                        fold,
                        proof.authentication(),
                        proof.reference(),
                        *target,
                        now,
                        &|| self.source_publication_checkpoint(cx).is_err(),
                    )
                    .await,
            }
        } else {
            let commit_trees = self.resolve_fold_commit_trees(fold);
            admission_authentication::direct_decision_evidence_with_trees_in(
                authority,
                cx,
                &self.context,
                basis,
                current.current(),
                root_layout,
                request,
                fold,
                self.authentication,
                Some(&commit_trees),
                &|| cx.checkpoint().is_err(),
            )
            .await
        };
        self.source_publication_checkpoint(cx)
            .map_err(AsyncProjectionFailure::Unavailable)?;
        let bodies = bodies?;
        let stage_context = cx.create_child();
        let is_cancelled = || {
            stage_context.checkpoint().is_err()
                || self.source_publication_checkpoint(&stage_context).is_err()
        };
        let provider =
            DurableAdmissionEvidence::from_bodies(self.context.clone(), basis, request, bodies)
                .map_err(async_projection_unavailable)?;
        let evidence = provider
            .commit_evidence(basis, request, fold)
            .map_err(AsyncProjectionFailure::Unavailable)?;
        ensure_materializer_catch_up_live(&is_cancelled).map_err(async_projection_unavailable)?;
        // Move the optional proof out before any await. A poisoned cache or
        // concurrent preparation only loses reuse, never admission checks.
        let reusable = self
            .prepared_closure
            .lock()
            .ok()
            .and_then(|mut cached| cached.take());
        let mut prepared = current
            .prepare(
                basis,
                request,
                fold,
                closure,
                root_layout,
                inherited_closure,
                evidence,
                reusable,
            )
            .map_err(AsyncProjectionFailure::Refuse)?;
        ensure_materializer_catch_up_live(&is_cancelled).map_err(async_projection_unavailable)?;
        require_authenticated_head_layout(root_layout).map_err(async_projection_unavailable)?;
        // The last refusal exit is behind us: this attempt stages a commit.
        // Its objects become durable names before any frame or head names
        // them; a replan finds them published (frankengit-tz5z). Publication
        // is synchronous link work (hard links and directory syncs; every
        // staged file was synced during validation) in short slices, not a
        // runtime bridge.
        if self.publication.is_some() {
            self.source_publication_checkpoint(&stage_context)
                .map_err(AsyncProjectionFailure::Unavailable)?;
            self.publish_staged_in(&is_cancelled).await?;
        }
        self.recheck_additions_in(&closure.objects, inherited_closure, &is_cancelled)
            .await?;
        // Stage the opaque preparation's exact evidence, ref state and closure
        // together where the existing immutable batch envelope permits. No
        // successful placement is cached here: each selected store must accept
        // the bytes even on a pure-preparation cache hit or after a CAS replan.
        // A storage failure may leave unreferenced objects or a staged prefix,
        // but no RCR or authority head can publish this attempt before success.
        evidence_staging::prepare_commit_in(
            authority,
            &stage_context,
            &provider.bodies,
            &mut prepared,
            &is_cancelled,
            pending,
        )
        .await
        .map_err(async_projection_unavailable)?;
        ensure_materializer_catch_up_live(&is_cancelled).map_err(async_projection_unavailable)?;
        let (materialization, closure) = prepared.into_materialization_and_closure();
        if let Ok(mut cached) = self.prepared_closure.lock() {
            *cached = Some(closure);
        }
        Ok(materialization)
    }

    /// Pin this snapshot's closure without copying its object set under the
    /// projection lock. A concurrent refresh cannot change a command's inputs.
    fn ref_batch_inputs(
        &self,
        basis: &PublicationBasis,
    ) -> Result<(RootLayoutVersion, Arc<PermittedObjectClosure>), AsyncProjectionFailure> {
        let prepared = self.prepared.lock().map_err(|_| {
            AsyncProjectionFailure::Unavailable(RefusalCode::InternalInvariantBreach)
        })?;
        let prepared = prepared
            .as_ref()
            .ok_or(AsyncProjectionFailure::Unavailable(
                RefusalCode::EvidenceMissing,
            ))?;
        if prepared.basis != *basis {
            return Err(AsyncProjectionFailure::Unavailable(
                RefusalCode::AuthorityReceiptStale,
            ));
        }
        Ok((prepared.root_layout, Arc::clone(&prepared.selected_closure)))
    }

    async fn prepare_ref_batch_commit_deferred<'a>(
        &'a self,
        authority: &'a FsqliteAuthorityStore,
        cx: &'a FsqliteCx,
        state: fgit_admission::microbatch::BatchRefPreparation<'a>,
        request: &'a TransactionRequest,
        fold: &'a TransactionFoldReport,
        closure: &'a ValidatedClosure,
        batch_state: &'a mut evidence_staging::RefBatchState,
    ) -> Result<CommitMaterialization, AsyncProjectionFailure> {
        let basis = state.basis();
        let (root_layout, selected_closure) = self.ref_batch_inputs(basis)?;
        self.ensure_object_publication_custody(cx).await?;
        self.source_publication_checkpoint(cx)
            .map_err(AsyncProjectionFailure::Unavailable)?;
        let is_outer_cancelled = || cx.checkpoint().is_err();
        let needs_basis = batch_state.resolved_basis.as_ref().is_none_or(|resolved| {
            !resolved.matches(
                basis,
                Some(self.context.principal_id),
                self.authentication,
                false,
            )
        });
        if needs_basis {
            let resolved = fgit_admission::merge::native::protection::resolve_direct_basis_at(
                authority,
                cx,
                basis,
                Some(self.context.principal_id),
                self.authentication,
                false,
                &is_outer_cancelled,
            )
            .await?;
            batch_state.resolved_basis = Some(resolved);
        }
        let (current, known_ref_basis_root) = match batch_state.working_refs.take() {
            Some((working, root)) => (working, Some(root)),
            None if batch_state.deferred_final_ref_state.is_none() => {
                (state.refs().clone(), Some(basis.body().ref_root))
            }
            None => (state.refs().clone(), None),
        };
        let resolved =
            batch_state
                .resolved_basis
                .as_mut()
                .ok_or(AsyncProjectionFailure::Unavailable(
                    RefusalCode::InternalInvariantBreach,
                ))?;
        let commit_trees = self.resolve_fold_commit_trees(fold);
        let bodies = match fgit_admission::merge::native::protection::direct_decision_evidence_with_resolved_basis_and_trees_at(
            authority,
            cx,
            &self.context,
            basis,
            resolved,
            &current,
            root_layout,
            known_ref_basis_root,
            request,
            fold,
            self.authentication,
            Some(&commit_trees),
            &is_outer_cancelled,
        )
        .await
        {
            Ok(bodies) => bodies,
            Err(error) => {
                if let Some(root) = known_ref_basis_root {
                    batch_state.working_refs = Some((current, root));
                }
                return Err(error);
            }
        };
        self.source_publication_checkpoint(cx)
            .map_err(AsyncProjectionFailure::Unavailable)?;
        let stage_context = cx.create_child();
        let is_cancelled = || {
            stage_context.checkpoint().is_err()
                || self.source_publication_checkpoint(&stage_context).is_err()
        };
        let provider =
            DurableAdmissionEvidence::from_bodies(self.context.clone(), basis, request, bodies)
                .map_err(async_projection_unavailable)?;
        let evidence = provider
            .commit_evidence(basis, request, fold)
            .map_err(AsyncProjectionFailure::Unavailable)?;
        ensure_materializer_catch_up_live(&is_cancelled).map_err(async_projection_unavailable)?;
        let ref_delta =
            CanonicalRefDelta::from_fold(fold).map_err(AsyncProjectionFailure::Refuse)?;
        let reusable = self
            .prepared_closure
            .lock()
            .ok()
            .and_then(|mut cached| cached.take());
        let mut prepared = prepare_canonical_commit_for_layout_reusing_closure(
            basis,
            request,
            fold,
            closure,
            current,
            root_layout,
            Some(selected_closure.as_ref()),
            evidence,
            reusable,
        )
        .map_err(AsyncProjectionFailure::Refuse)?;
        ensure_materializer_catch_up_live(&is_cancelled).map_err(async_projection_unavailable)?;
        require_authenticated_head_layout(root_layout).map_err(async_projection_unavailable)?;
        let closure_key = (basis.id(), closure.object_closure_root);
        if batch_state.verified_closure_for_attempt != Some(closure_key) {
            if self.publication.is_some() {
                self.source_publication_checkpoint(&stage_context)
                    .map_err(AsyncProjectionFailure::Unavailable)?;
                self.publish_staged_in(&is_cancelled).await?;
            }
            self.recheck_additions_in(
                &closure.objects,
                Some(selected_closure.as_ref()),
                &is_cancelled,
            )
            .await?;
            batch_state.verified_closure_for_attempt = Some(closure_key);
        }
        let ref_delta_root = prepared.ref_delta_root();
        evidence_staging::prepare_batch_commit_in(
            authority,
            &stage_context,
            &provider.bodies,
            &ref_delta,
            ref_delta_root,
            &mut prepared,
            &is_cancelled,
            batch_state,
        )
        .await
        .map_err(async_projection_unavailable)?;
        ensure_materializer_catch_up_live(&is_cancelled).map_err(async_projection_unavailable)?;
        let (materialization, next_ref_state, prepared_closure) = prepared.into_parts();
        if let Ok(mut cached) = self.prepared_closure.lock() {
            *cached = Some(prepared_closure);
        }
        batch_state.working_refs = Some((next_ref_state, materialization.roots.ref_root));
        batch_state.deferred_final_ref_state = Some((
            self.context.repository_id,
            root_layout,
            materialization.roots.ref_root,
        ));
        Ok(materialization)
    }

    async fn prepare_ref_batch_commit<'a>(
        &'a self,
        authority: &'a FsqliteAuthorityStore,
        cx: &'a FsqliteCx,
        state: fgit_admission::microbatch::BatchRefPreparation<'a>,
        request: &'a TransactionRequest,
        fold: &'a TransactionFoldReport,
        closure: &'a ValidatedClosure,
        pending: Option<&mut evidence_staging::PendingRefEvidence>,
    ) -> Result<CommitMaterialization, AsyncProjectionFailure> {
        // Retain only the layout and basis-selected closure from the authenticated
        // snapshot. The opaque admission state owns accepted prior ref effects;
        // no staged intermediate root is passed off as an authenticated authority head.
        let (root_layout, selected_closure) = self.ref_batch_inputs(state.basis())?;
        let basis = state.basis().clone();
        self.stage_ref_commit(
            authority,
            cx,
            &basis,
            evidence_staging::RefCommitState::Batch(state),
            Some(selected_closure.as_ref()),
            root_layout,
            request,
            fold,
            closure,
            pending,
        )
        .await
    }
}

impl AsyncAdmissionProjection<FsqliteAuthorityStore> for DurableAsyncAdmissionProjection<'_> {
    fn publication_checkpoint(&self, cx: &FsqliteCx) -> Result<(), RefusalCode> {
        self.source_publication_checkpoint(cx)
    }

    async fn collect_cumulative_outcomes_async<'a>(
        &'a self,
        authority: &'a FsqliteAuthorityStore,
        cx: &'a FsqliteCx,
        head_key: &'a fgit_authority::HeadKey,
        authenticated: &'a AuthenticatedHead,
    ) -> Result<fgit_authority::CumulativeOutcomes, fgit_authority::OutcomeFailure> {
        if let Some(cache) = self.materializer.outcome_cache() {
            outcome_collection::collect_cached(
                cache,
                authority,
                cx,
                head_key,
                authenticated,
                self.outcome_checkpoint_fabric,
            )
            .await
        } else {
            outcome_collection::collect(
                authority,
                cx,
                head_key,
                authenticated,
                self.outcome_checkpoint_fabric,
            )
            .await
        }
    }

    fn validation_authority(
        &self,
        basis: &PublicationBasis,
    ) -> Option<fgit_admission::ReceiveValidationAuthority> {
        self.prepared
            .lock()
            .ok()?
            .as_ref()
            .filter(|prepared| prepared.basis == *basis)
            .map(|prepared| prepared.validation_authority)
    }

    fn expected_commit_closure_root(
        &self,
        basis: &PublicationBasis,
        closure: &ValidatedClosure,
    ) -> Result<Digest, RefusalCode> {
        let guard = self
            .prepared
            .lock()
            .map_err(|_| RefusalCode::InternalInvariantBreach)?;
        let Some(prepared) = guard.as_ref().filter(|prepared| prepared.basis == *basis) else {
            return Ok(closure.object_closure_root);
        };
        if prepared
            .root_layout
            .commits_authority_object_closure_merkle()
        {
            let inherited = Arc::clone(&prepared.selected_closure);
            drop(guard);
            Ok(fgit_crypto::object_union_merkle_root(
                inherited.objects(),
                &closure.objects,
            ))
        } else {
            Ok(closure.object_closure_root)
        }
    }

    async fn snapshot_async<'a>(
        &'a self,
        authority: &'a FsqliteAuthorityStore,
        cx: &'a FsqliteCx,
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
    ) -> Result<AdmissionSnapshot, AsyncProjectionFailure> {
        self.ensure_object_publication_custody(cx).await?;
        let catch_up = cx.create_child();
        let is_cancelled = || catch_up.checkpoint().is_err();
        let materialized = self
            .materializer
            .materialize_exact_in(
                authority,
                &catch_up,
                self.context.repository_id,
                basis,
                authenticated,
                &is_cancelled,
            )
            .await
            .map_err(async_projection_unavailable)?;
        if let Some(proof) = self.source_publication {
            self.source_publication_checkpoint(cx)
                .map_err(AsyncProjectionFailure::Unavailable)?;
            proof
                .validate_snapshot(materialized.snapshot())
                .map_err(AsyncProjectionFailure::Refuse)?;
        }
        let prepared = AsyncMaterializedBasis {
            basis: basis.clone(),
            ref_state: match materialized.snapshot().head_target.clone() {
                Some(target) => CanonicalRefState::new_with_head_target(
                    materialized.snapshot().refs.clone(),
                    target,
                )
                .map_err(AsyncProjectionFailure::Unavailable)?,
                None => CanonicalRefState::new(materialized.snapshot().refs.clone()),
            },
            root_layout: materialized.root_layout(),
            delivery: Arc::clone(&materialized.delivery),
            validation_authority: quarantine_validator::receive_validation_authority(&materialized),
            selected_closure: Arc::new(materialized.selected_closure.closure),
        };
        *self.prepared.lock().map_err(|_| {
            AsyncProjectionFailure::Unavailable(RefusalCode::InternalInvariantBreach)
        })? = Some(prepared);
        Ok(materialized.snapshot)
    }

    fn supports_ref_microbatching(&self) -> bool {
        self.source_publication.is_none()
    }

    fn begin_ref_batch<'a>(
        &'a self,
        authority: &'a FsqliteAuthorityStore,
        cx: &'a FsqliteCx,
    ) -> impl fgit_admission::microbatch::RefBatchStaging + 'a {
        evidence_staging::RefBatch::new(self, authority, cx)
    }

    async fn materialize_batch_commit_async<'a>(
        &'a self,
        authority: &'a FsqliteAuthorityStore,
        cx: &'a FsqliteCx,
        state: &'a fgit_admission::microbatch::BatchRefState,
        request: &'a TransactionRequest,
        fold: &'a TransactionFoldReport,
        closure: &'a ValidatedClosure,
    ) -> Result<CommitMaterialization, AsyncProjectionFailure> {
        // Keep the eager projection seam independently usable. Production
        // microbatches enter through RefBatchStaging and lend the driver's map.
        let (root_layout, selected_closure) = self.ref_batch_inputs(state.basis())?;
        self.stage_ref_commit(
            authority,
            cx,
            state.basis(),
            evidence_staging::RefCommitState::Owned(state.refs().clone()),
            Some(selected_closure.as_ref()),
            root_layout,
            request,
            fold,
            closure,
            None,
        )
        .await
    }

    async fn materialize_commit_async<'a>(
        &'a self,
        authority: &'a FsqliteAuthorityStore,
        cx: &'a FsqliteCx,
        basis: &'a PublicationBasis,
        request: &'a TransactionRequest,
        fold: &'a TransactionFoldReport,
        closure: &'a ValidatedClosure,
    ) -> Result<CommitMaterialization, AsyncProjectionFailure> {
        let prepared_basis = self
            .prepared
            .lock()
            .map_err(|_| AsyncProjectionFailure::Unavailable(RefusalCode::InternalInvariantBreach))?
            .take()
            .ok_or(AsyncProjectionFailure::Unavailable(
                RefusalCode::EvidenceMissing,
            ))?;
        if prepared_basis.basis != *basis {
            return Err(AsyncProjectionFailure::Unavailable(
                RefusalCode::AuthorityReceiptStale,
            ));
        }
        self.stage_ref_commit(
            authority,
            cx,
            basis,
            evidence_staging::RefCommitState::Owned(prepared_basis.ref_state),
            Some(prepared_basis.selected_closure.as_ref()),
            prepared_basis.root_layout,
            request,
            fold,
            closure,
            None,
        )
        .await
    }

    async fn materialize_refusal_async<'a>(
        &'a self,
        authority: &'a FsqliteAuthorityStore,
        cx: &'a FsqliteCx,
        basis: &'a PublicationBasis,
        tx_id: fgit_types::TxId,
        code: RefusalCode,
    ) -> Result<RefusalMaterialization, AsyncProjectionFailure> {
        let stage_context = cx.create_child();
        let is_cancelled = || stage_context.checkpoint().is_err();
        self.materializer
            .stage_refusal_evidence_with_authentication_in(
                authority,
                &stage_context,
                &self.context,
                basis,
                tx_id,
                code,
                self.authentication,
                &is_cancelled,
            )
            .await
            .map_err(async_projection_unavailable)
    }
}

/// The closure a forge decision commits: exactly the already-selected objects
/// it names. The serving closure is the union of every committed decision's
/// closure, and these objects are already in it, so the union is unchanged.
/// The decision no longer copies, hashes or caps the whole repository. Admission
/// still requires each named object, and a name outside the selected closure
/// refuses here.
pub(crate) fn named_object_closure(
    selected: &PermittedObjectClosure,
    named: &[GitOid],
) -> Result<ValidatedClosure, fgit_admission::ProjectionFailure> {
    if named.iter().any(|oid| !selected.objects().contains(oid)) {
        return Err(fgit_admission::ProjectionFailure::Refuse(
            RefusalCode::ObjectClosureIncomplete,
        ));
    }
    let objects = named.iter().copied().collect::<BTreeSet<_>>();
    let object_closure_root =
        permitted_object_closure_root(&PermittedObjectClosure::new(objects.clone()))
            .map_err(fgit_admission::ProjectionFailure::Unavailable)?;
    Ok(ValidatedClosure {
        object_closure_root,
        objects,
    })
}

fn async_projection_unavailable(
    refusal: AdmissionMaterializationRefusal,
) -> AsyncProjectionFailure {
    let code = match refusal {
        AdmissionMaterializationRefusal::Delivery(error) => {
            return error.into_projection_unavailable(RefusalCode::EvidenceInvalid);
        }
        AdmissionMaterializationRefusal::Authority(error) => {
            return AdmissionError::Authority(error)
                .into_projection_unavailable(RefusalCode::EvidenceMissing);
        }
        AdmissionMaterializationRefusal::ImmutableBatch(error) => {
            return AdmissionError::from(fgit_authority::SealFailure::Batch(Box::new(error)))
                .into_projection_unavailable(RefusalCode::EvidenceMissing);
        }
        AdmissionMaterializationRefusal::DecisionHistory(error) => {
            return AdmissionError::Outcome(error)
                .into_projection_unavailable(RefusalCode::EvidenceMissing);
        }
        AdmissionMaterializationRefusal::Cancelled => RefusalCode::CancellationInProgress,
        AdmissionMaterializationRefusal::CheckpointTransition(_) => RefusalCode::EvidenceInvalid,
        AdmissionMaterializationRefusal::CanonicalRoot(code) => code,
        AdmissionMaterializationRefusal::UnboundHeadLayout { .. } => RefusalCode::EvidenceInvalid,
        AdmissionMaterializationRefusal::CanonicalFrame(_) => RefusalCode::CanonicalFramingInvalid,
        AdmissionMaterializationRefusal::Resource(_)
        | AdmissionMaterializationRefusal::CacheGrant(_)
        | AdmissionMaterializationRefusal::CacheContainment => RefusalCode::ResourceBudgetExceeded,
        AdmissionMaterializationRefusal::ExactBasisMismatch
        | AdmissionMaterializationRefusal::RepositoryMismatch { .. } => {
            RefusalCode::AuthorityReceiptStale
        }
        AdmissionMaterializationRefusal::HeadAbsent
        | AdmissionMaterializationRefusal::HeadBody(_)
        | AdmissionMaterializationRefusal::DecisionHistoryVerification(_)
        | AdmissionMaterializationRefusal::HeadIdentity(_)
        | AdmissionMaterializationRefusal::HeadIdentityDomain(_)
        | AdmissionMaterializationRefusal::CommitIdentity(_)
        | AdmissionMaterializationRefusal::CommitIdentityDomain(_)
        | AdmissionMaterializationRefusal::DecisionHistoryUnbound
        | AdmissionMaterializationRefusal::LatestCommitMismatch { .. }
        | AdmissionMaterializationRefusal::SelectedCommitStateMismatch { .. }
        | AdmissionMaterializationRefusal::NonEmptyGenesisWithoutClosure
        | AdmissionMaterializationRefusal::ImmutableAbsent(_)
        | AdmissionMaterializationRefusal::Key(_)
        | AdmissionMaterializationRefusal::ImmutableConflict
        | AdmissionMaterializationRefusal::CachePoisoned => RefusalCode::EvidenceMissing,
    };
    AsyncProjectionFailure::Unavailable(code)
}

/// The pre-CAS refusal for a receive whose staged objects could not be
/// published (frankengit-tz5z). Nothing is decided: an observed cancellation
/// stays one, a storage failure is this node's durability, not the evidence.
fn publication_refusal(error: NodeRefusal) -> RefusalCode {
    match error {
        NodeRefusal::Fabric(refusal) => match *refusal {
            StoreRefusal::RuntimeCheckpointRejected => RefusalCode::CancellationInProgress,
            _ => RefusalCode::DurabilityProfileUnavailable,
        },
        NodeRefusal::ResourceContainment => RefusalCode::ResourceBudgetExceeded,
        _ => RefusalCode::DurabilityProfileUnavailable,
    }
}

impl fgit_admission::merge::AsyncMergeMaterializer<FsqliteAuthorityStore>
    for DurableAsyncAdmissionProjection<'_>
{
    async fn materialize_merge_async<'a>(
        &'a self,
        authority: &'a FsqliteAuthorityStore,
        cx: &'a FsqliteCx,
        context: &'a AdmissionContext,
        sealed: &'a fgit_admission::merge::SealedMerge<'_>,
        tx_id: TxId,
        attempt: &'a fgit_authority::SealAttempt,
        basis: &'a PublicationBasis,
        next_state: &'a CanonicalRefState,
    ) -> Result<CommitMaterialization, AsyncProjectionFailure> {
        if *context != self.context {
            return Err(AsyncProjectionFailure::Unavailable(
                RefusalCode::EvidenceInvalid,
            ));
        }
        self.ensure_object_publication_custody(cx).await?;
        let prepared_basis = self
            .prepared
            .lock()
            .map_err(|_| AsyncProjectionFailure::Unavailable(RefusalCode::InternalInvariantBreach))?
            .take()
            .ok_or(AsyncProjectionFailure::Unavailable(
                RefusalCode::EvidenceMissing,
            ))?;
        if prepared_basis.basis != *basis {
            return Err(AsyncProjectionFailure::Unavailable(
                RefusalCode::AuthorityReceiptStale,
            ));
        }
        let is_cancelled = || cx.checkpoint().is_err();
        let delivery = Arc::unwrap_or_clone(prepared_basis.delivery);
        let resolved = fgit_admission::merge::NativeMergeBasis {
            refs: prepared_basis.ref_state,
            selected_closure: Arc::unwrap_or_clone(prepared_basis.selected_closure),
            root_layout: prepared_basis.root_layout,
            forge: delivery.forge,
            outbox: delivery.outbox,
        };
        let mut prepared = fgit_admission::merge::prepare_native_merge(
            context, sealed, tx_id, attempt, basis, &resolved,
        )
        .map_err(AsyncProjectionFailure::Refuse)?;
        if prepared.refs != *next_state {
            return Err(AsyncProjectionFailure::Unavailable(
                RefusalCode::InternalInvariantBreach,
            ));
        }
        // Legacy digest packages carry no authenticated exact-candidate votes.
        // They cannot bypass a protected target through a different materializer.
        admission_authentication::attach_prepared_policy_in(
            authority,
            cx,
            context,
            basis,
            &resolved,
            &mut prepared,
            fgit_admission::evidence::RefPolicyPublication::Direct,
            self.authentication,
            &is_cancelled,
        )
        .await?;
        self.recheck_additions_in(
            prepared.closure.objects(),
            Some(&resolved.selected_closure),
            &is_cancelled,
        )
        .await?;
        self.materializer
            .stage_evidence_bodies_in(authority, cx, &prepared.evidence, &is_cancelled)
            .await
            .map_err(async_projection_unavailable)?;
        self.materializer
            .stage_ref_state_for_layout_in(
                authority,
                cx,
                context.repository_id,
                prepared.root_layout,
                prepared.refs,
            )
            .await
            .map_err(async_projection_unavailable)?;
        self.materializer
            .stage_permitted_object_closure_for_layout_in(
                authority,
                cx,
                context.repository_id,
                prepared.root_layout,
                prepared.closure,
            )
            .await
            .map_err(async_projection_unavailable)?;
        fgit_admission::merge::native::delivery::stage_for_layout_in(
            authority,
            cx,
            prepared.root_layout,
            &fgit_admission::merge::native::delivery::DeliveryState {
                forge: prepared.forge,
                outbox: prepared.outbox,
            },
            &prepared.event,
            &prepared.effect,
            &is_cancelled,
        )
        .await
        .map_err(|error| {
            async_projection_unavailable(AdmissionMaterializationRefusal::Delivery(Box::new(error)))
        })?;
        Ok(prepared.materialization)
    }
}

async fn stage_immutable_frame<Authority>(
    authority: &Authority,
    cx: &Authority::Context,
    key: &ImmutableKey,
    frame: &[u8],
) -> Result<(), AdmissionMaterializationRefusal>
where
    Authority: AsyncAuthorityStore + ?Sized,
{
    match authority
        .put_if_absent(cx, key, frame)
        .await
        .map_err(AdmissionMaterializationRefusal::Authority)?
    {
        PutOutcome::Created | PutOutcome::IdenticalRetry => Ok(()),
        PutOutcome::Conflict => Err(AdmissionMaterializationRefusal::ImmutableConflict),
    }
}

async fn stage_evidence_body_in<Authority, Body, IsCancelled>(
    authority: &Authority,
    cx: &Authority::Context,
    repository_id: RepositoryId,
    namespace: &[u8],
    body: &Body,
    is_cancelled: &IsCancelled,
) -> Result<(), AdmissionMaterializationRefusal>
where
    Authority: AsyncAuthorityStore + ?Sized,
    Body: CanonicalBody + Sync,
    IsCancelled: Fn() -> bool + Sync,
{
    ensure_materializer_catch_up_live(is_cancelled)?;
    let root = evidence_root(body).map_err(AdmissionMaterializationRefusal::CanonicalRoot)?;
    let frame = encode_body(body).map_err(AdmissionMaterializationRefusal::CanonicalFrame)?;
    let key = admission_immutable_key(namespace, repository_id, root)
        .map_err(AdmissionMaterializationRefusal::Key)?;
    ensure_materializer_catch_up_live(is_cancelled)?;
    stage_immutable_frame(authority, cx, &key, &frame).await?;
    ensure_materializer_catch_up_live(is_cancelled)
}

async fn read_evidence_body_in<Authority, Body, IsCancelled>(
    authority: &Authority,
    cx: &Authority::Context,
    repository_id: RepositoryId,
    namespace: &[u8],
    root: Digest,
    is_cancelled: &IsCancelled,
) -> Result<Body, AdmissionMaterializationRefusal>
where
    Authority: AsyncAuthorityStore + ?Sized,
    Body: CanonicalBody,
    IsCancelled: Fn() -> bool + Sync,
{
    ensure_materializer_catch_up_live(is_cancelled)?;
    let key = admission_immutable_key(namespace, repository_id, root)
        .map_err(AdmissionMaterializationRefusal::Key)?;
    let ImmutableRead::Present(frame) = authority
        .read_immutable(cx, &key)
        .await
        .map_err(AdmissionMaterializationRefusal::Authority)?
    else {
        return Err(AdmissionMaterializationRefusal::ImmutableAbsent(root));
    };
    ensure_materializer_catch_up_live(is_cancelled)?;
    let body = decode_body::<Body>(&frame, fgit_codec::DecodeLimits::DEFAULT)
        .map_err(AdmissionMaterializationRefusal::CanonicalFrame)?;
    if evidence_root(&body).map_err(AdmissionMaterializationRefusal::CanonicalRoot)? != root {
        return Err(AdmissionMaterializationRefusal::CanonicalRoot(
            RefusalCode::InternalInvariantBreach,
        ));
    }
    Ok(body)
}

#[cfg(test)]
async fn stage_policy_decision_in<Authority, IsCancelled>(
    authority: &Authority,
    cx: &Authority::Context,
    repository_id: RepositoryId,
    body: &PolicyDecisionRecord,
    is_cancelled: &IsCancelled,
) -> Result<(), AdmissionMaterializationRefusal>
where
    Authority: AsyncAuthorityStore + ?Sized,
    IsCancelled: Fn() -> bool + Sync,
{
    ensure_materializer_catch_up_live(is_cancelled)?;
    let root = body
        .root()
        .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?;
    let frame = body
        .encode()
        .map_err(AdmissionMaterializationRefusal::CanonicalFrame)?;
    let key = admission_immutable_key(ADMISSION_POLICY_DECISION_KEY_PREFIX, repository_id, root)
        .map_err(AdmissionMaterializationRefusal::Key)?;
    ensure_materializer_catch_up_live(is_cancelled)?;
    stage_immutable_frame(authority, cx, &key, &frame).await?;
    ensure_materializer_catch_up_live(is_cancelled)
}

async fn read_policy_decision_in<Authority, IsCancelled>(
    authority: &Authority,
    cx: &Authority::Context,
    repository_id: RepositoryId,
    root: Digest,
    is_cancelled: &IsCancelled,
) -> Result<PolicyDecisionRecord, AdmissionMaterializationRefusal>
where
    Authority: AsyncAuthorityStore + ?Sized,
    IsCancelled: Fn() -> bool + Sync,
{
    ensure_materializer_catch_up_live(is_cancelled)?;
    let key = admission_immutable_key(ADMISSION_POLICY_DECISION_KEY_PREFIX, repository_id, root)
        .map_err(AdmissionMaterializationRefusal::Key)?;
    let ImmutableRead::Present(frame) = authority
        .read_immutable(cx, &key)
        .await
        .map_err(AdmissionMaterializationRefusal::Authority)?
    else {
        return Err(AdmissionMaterializationRefusal::ImmutableAbsent(root));
    };
    ensure_materializer_catch_up_live(is_cancelled)?;
    let body = PolicyDecisionRecord::decode(&frame, fgit_codec::DecodeLimits::DEFAULT)
        .map_err(AdmissionMaterializationRefusal::CanonicalFrame)?;
    if body
        .root()
        .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?
        != root
    {
        return Err(AdmissionMaterializationRefusal::CanonicalRoot(
            RefusalCode::EvidenceInvalid,
        ));
    }
    ensure_materializer_catch_up_live(is_cancelled)?;
    Ok(body)
}

/// A pre-decision root different from the authenticated predecessor is legal
/// only when earlier committed RCRs in that same decision batch produced it.
/// An orphaned immutable ref frame cannot impersonate a driver-owned overlay.
async fn verify_policy_overlay_history_in<Authority, IsCancelled>(
    authority: &Authority,
    cx: &Authority::Context,
    context: &AdmissionContext,
    basis: &PublicationBasis,
    request: &TransactionRequest,
    evidence: &CommitEvidence,
    overlay_root: Digest,
    is_cancelled: &IsCancelled,
) -> Result<Vec<Digest>, AdmissionMaterializationRefusal>
where
    Authority: AsyncAuthorityStore + ?Sized,
    IsCancelled: Fn() -> bool + Sync,
{
    if overlay_root == basis.body().ref_root {
        return Ok(Vec::new());
    }
    ensure_materializer_catch_up_live(is_cancelled)?;
    let HeadRead::Present(receipt) = authority
        .read_head(cx, &context.head_key)
        .await
        .map_err(AdmissionMaterializationRefusal::Authority)?
    else {
        return Err(AdmissionMaterializationRefusal::HeadAbsent);
    };
    let authenticated = authority
        .authenticate_head_receipt(cx, &receipt)
        .await
        .map_err(AdmissionMaterializationRefusal::Authority)?;
    let mut successor = authenticated
        .body()
        .map_err(AdmissionMaterializationRefusal::HeadBody)?;
    if successor.repository_id != context.repository_id {
        return Err(AdmissionMaterializationRefusal::CanonicalRoot(
            RefusalCode::EvidenceInvalid,
        ));
    }
    let mut walked = 0;
    loop {
        ensure_materializer_catch_up_live(is_cancelled)?;
        if successor.generation <= basis.body().generation {
            return Err(AdmissionMaterializationRefusal::CanonicalRoot(
                RefusalCode::EvidenceInvalid,
            ));
        }
        let (predecessor, batch) = match capsule_history::predecessor_in(
            authority,
            cx,
            &successor,
            &mut walked,
            is_cancelled,
        )
        .await?
        {
            capsule_history::HistoryStep::Genesis => {
                return Err(AdmissionMaterializationRefusal::CanonicalRoot(
                    RefusalCode::EvidenceInvalid,
                ));
            }
            capsule_history::HistoryStep::Checkpoint { predecessor, .. } => {
                successor = predecessor.body().clone();
                continue;
            }
            capsule_history::HistoryStep::Decision { predecessor, batch } => (predecessor, batch),
        };
        if predecessor.id() == basis.id() {
            if predecessor.body() != basis.body() {
                return Err(AdmissionMaterializationRefusal::CanonicalRoot(
                    RefusalCode::EvidenceInvalid,
                ));
            }
            let mut current_root = basis.body().ref_root;
            let mut prior_delta_roots = Vec::new();
            for committed in &batch.committed_rcrs {
                if committed.tx_id == request.tx_id {
                    if current_root == overlay_root
                        && committed.policy_decision_root == evidence.policy_decision_root
                        && committed.principal_snapshot_id == evidence.principal_snapshot_id
                        && committed.forge_event_batch_root == evidence.forge_event_batch_root
                        && committed.invariant_evidence_root == evidence.invariant_evidence_root
                        && committed.outbox_effect_root == evidence.outbox_effect_root
                        && committed.retention_delta_root == evidence.retention_delta_root
                        && committed.canonical_request_digest == request.canonical_request_digest
                    {
                        return Ok(prior_delta_roots);
                    }
                    return Err(AdmissionMaterializationRefusal::CanonicalRoot(
                        RefusalCode::EvidenceInvalid,
                    ));
                }
                prior_delta_roots.push(committed.ref_delta_root);
                current_root = committed.resulting_ref_root;
            }
            return Err(AdmissionMaterializationRefusal::CanonicalRoot(
                RefusalCode::EvidenceInvalid,
            ));
        }
        successor = predecessor.body().clone();
    }
}

async fn reconstruct_policy_overlay_from_deltas_in<Authority, IsCancelled>(
    authority: &Authority,
    cx: &Authority::Context,
    repository_id: RepositoryId,
    mut state: CanonicalRefState,
    layout: RootLayoutVersion,
    prior_delta_roots: &[Digest],
    expected_overlay_root: Digest,
    is_cancelled: &IsCancelled,
) -> Result<CanonicalRefState, AdmissionMaterializationRefusal>
where
    Authority: AsyncAuthorityStore + ?Sized,
    IsCancelled: Fn() -> bool + Sync,
{
    for &delta_root in prior_delta_roots {
        ensure_materializer_catch_up_live(is_cancelled)?;
        let key =
            admission_immutable_key(ADMISSION_REF_DELTA_KEY_PREFIX, repository_id, delta_root)
                .map_err(AdmissionMaterializationRefusal::Key)?;
        let ImmutableRead::Present(frame) = authority
            .read_immutable(cx, &key)
            .await
            .map_err(AdmissionMaterializationRefusal::Authority)?
        else {
            return Err(AdmissionMaterializationRefusal::ImmutableAbsent(delta_root));
        };
        let delta = decode_body::<CanonicalRefDelta>(&frame, fgit_codec::DecodeLimits::DEFAULT)
            .map_err(AdmissionMaterializationRefusal::CanonicalFrame)?;
        let actual_delta_root = delta
            .root()
            .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?;
        if actual_delta_root != delta_root {
            return Err(AdmissionMaterializationRefusal::CanonicalRoot(
                RefusalCode::EvidenceInvalid,
            ));
        }
        state = delta
            .apply_to(state)
            .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?;
    }
    let reconstructed_root =
        ref_state_root(layout, &state).map_err(AdmissionMaterializationRefusal::CanonicalRoot)?;
    if reconstructed_root != expected_overlay_root {
        return Err(AdmissionMaterializationRefusal::CanonicalRoot(
            RefusalCode::EvidenceInvalid,
        ));
    }
    Ok(state)
}

fn request_matches_admission_context(
    request: &TransactionRequest,
    context: &AdmissionContext,
) -> bool {
    request.tenant == context.tenant_id
        && request.repository == context.repository_id
        && request.principal == context.principal_id
}

fn ensure_materializer_catch_up_live(
    is_cancelled: &(impl Fn() -> bool + Sync),
) -> Result<(), AdmissionMaterializationRefusal> {
    if is_cancelled() {
        Err(AdmissionMaterializationRefusal::Cancelled)
    } else {
        Ok(())
    }
}

/// V1 Merkle roots prove direct refs only. Treating even `None` as an
/// authenticated HEAD would permit removing an existing target and its deletion
/// protection without moving authority. Historical cryptographic verification
/// retains V1 semantics; live repository state requires a complete commitment.
const fn require_authenticated_head_layout(
    layout: RootLayoutVersion,
) -> Result<(), AdmissionMaterializationRefusal> {
    if layout.commits_head_target() {
        Ok(())
    } else {
        Err(AdmissionMaterializationRefusal::UnboundHeadLayout { layout })
    }
}

fn authority_head_id(
    body: &RepositoryAuthorityHeadBody,
) -> Result<RepositoryAuthorityHeadId, AdmissionMaterializationRefusal> {
    body_id(&CryptoBodyIdentity, body)
        .map_err(AdmissionMaterializationRefusal::HeadIdentity)
        .and_then(|identity| {
            RepositoryAuthorityHeadId::from_internal_object_id(identity)
                .map_err(AdmissionMaterializationRefusal::HeadIdentityDomain)
        })
}

async fn read_historical_ref_state_in<Authority>(
    authority: &Authority,
    cx: &Authority::Context,
    repository_id: RepositoryId,
    head: &RepositoryAuthorityHeadBody,
) -> Result<CanonicalRefState, AdmissionMaterializationRefusal>
where
    Authority: AsyncAuthorityStore + ?Sized,
{
    read_historical_ref_state_with_layout_in(authority, cx, repository_id, head)
        .await
        .map(|(state, _)| state)
}

async fn read_historical_ref_state_with_layout_in<Authority>(
    authority: &Authority,
    cx: &Authority::Context,
    repository_id: RepositoryId,
    head: &RepositoryAuthorityHeadBody,
) -> Result<(CanonicalRefState, RootLayoutVersion), AdmissionMaterializationRefusal>
where
    Authority: AsyncAuthorityStore + ?Sized,
{
    let key = admission_immutable_key(ADMISSION_REF_STATE_KEY_PREFIX, repository_id, head.ref_root)
        .map_err(AdmissionMaterializationRefusal::Key)?;
    let ImmutableRead::Present(frame) = authority
        .read_immutable(cx, &key)
        .await
        .map_err(AdmissionMaterializationRefusal::Authority)?
    else {
        return Err(AdmissionMaterializationRefusal::ImmutableAbsent(
            head.ref_root,
        ));
    };
    let state = decode_body::<CanonicalRefState>(&frame, fgit_codec::DecodeLimits::DEFAULT)
        .map_err(AdmissionMaterializationRefusal::CanonicalFrame)?;
    let root_layout = match fgit_authority::read_repository_configuration_async(
        authority,
        cx,
        &head.configuration_root,
    )
    .await
    {
        Ok(configuration) => configuration.root_layout,
        Err(fgit_authority::OutcomeFailure::Codec(_)) => {
            read_repository_incarnation_configuration_async(authority, cx, &head.configuration_root)
                .await
                .map_err(|error| AdmissionMaterializationRefusal::DecisionHistory(Box::new(error)))?
                .root_layout
        }
        Err(error) => {
            return Err(AdmissionMaterializationRefusal::DecisionHistory(Box::new(
                error,
            )));
        }
    };
    require_authenticated_head_layout(root_layout)?;
    if ref_state_root(root_layout, &state)
        .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?
        != head.ref_root
    {
        return Err(AdmissionMaterializationRefusal::CanonicalRoot(
            RefusalCode::InternalInvariantBreach,
        ));
    }
    Ok((state, root_layout))
}

fn repository_commit_id(
    record: &RepositoryCommitRecord,
) -> Result<RepositoryCommitId, AdmissionMaterializationRefusal> {
    body_id(&CryptoBodyIdentity, record)
        .map_err(AdmissionMaterializationRefusal::CommitIdentity)
        .and_then(|identity| {
            RepositoryCommitId::from_internal_object_id(identity)
                .map_err(AdmissionMaterializationRefusal::CommitIdentityDomain)
        })
}

/// Selects the last committed closure from one authenticated head chain.
///
/// A refusal-only batch advances the head but does not change the object
/// closure, so this deliberately walks predecessors until it finds an RCR.
/// Every hop re-identifies the predecessor and verifies either its new decision
/// batch or its exact state-preserving capsule activation. Both kinds of edge
/// consume the authority replay bound before another immutable read.
/// The pre-incremental full-history selector, retained only as the equivalence
/// oracle for the production suffix projection.
#[cfg(test)]
async fn select_authority_closure_in<Authority>(
    authority: &Authority,
    cx: &Authority::Context,
    current_head: RepositoryAuthorityHeadBody,
    current_refs: &CanonicalRefState,
    is_cancelled: &(impl Fn() -> bool + Sync),
) -> Result<(Vec<Digest>, ClosureSelectionSource), AdmissionMaterializationRefusal>
where
    Authority: AsyncAuthorityStore + ?Sized,
{
    let mut successor = current_head;
    let mut walked = 0_usize;
    let mut latest_record: Option<RepositoryCommitId> = None;
    let mut closure_roots: Vec<Digest> = Vec::new();

    loop {
        let (basis, batch) = match capsule_history::predecessor_in(
            authority,
            cx,
            &successor,
            &mut walked,
            is_cancelled,
        )
        .await?
        {
            capsule_history::HistoryStep::Genesis => {
                return match (latest_record, closure_roots.len()) {
                    (None, 0) => {
                        if !current_refs.refs().is_empty() {
                            return Err(
                                AdmissionMaterializationRefusal::NonEmptyGenesisWithoutClosure,
                            );
                        }
                        let closure = PermittedObjectClosure::default();
                        let root = permitted_object_closure_root(&closure)
                            .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?;
                        Ok((vec![root], ClosureSelectionSource::EmptyGenesis))
                    }
                    (None, _) => Err(AdmissionMaterializationRefusal::DecisionHistoryUnbound),
                    (Some(latest), 1) => Ok((
                        closure_roots,
                        ClosureSelectionSource::RepositoryCommit(latest),
                    )),
                    (Some(latest), united_roots) => Ok((
                        closure_roots,
                        ClosureSelectionSource::CumulativeHistory {
                            latest,
                            united_roots,
                        },
                    )),
                };
            }
            capsule_history::HistoryStep::Checkpoint { predecessor, .. } => {
                successor = predecessor.body().clone();
                continue;
            }
            capsule_history::HistoryStep::Decision { predecessor, batch } => (predecessor, batch),
        };

        if let (Some(record), None) = (batch.committed_rcrs.last(), latest_record) {
            let record_id = repository_commit_id(record)?;
            if successor.latest_committed_rcr_id != Some(record_id) {
                return Err(AdmissionMaterializationRefusal::LatestCommitMismatch {
                    expected: Box::new(record_id),
                    observed: successor.latest_committed_rcr_id.map(Box::new),
                });
            }
            if record.repository_id != successor.repository_id {
                return Err(
                    AdmissionMaterializationRefusal::SelectedCommitStateMismatch {
                        field: "repository_id",
                    },
                );
            }
            if record.resulting_ref_root != successor.ref_root {
                return Err(
                    AdmissionMaterializationRefusal::SelectedCommitStateMismatch {
                        field: "ref_root",
                    },
                );
            }
            if record.policy_epoch != successor.policy_epoch {
                fgit_admission::merge::native::protection::verify_epoch_advance_at(
                    authority,
                    cx,
                    &basis,
                    &successor,
                    &batch,
                    is_cancelled,
                )
                .await
                .map_err(|error| AdmissionMaterializationRefusal::Delivery(Box::new(error)))?;
            }
            latest_record = Some(record_id);
        }
        // Every committed record's closure participates in the serving union:
        // one decision's closure names only what that decision admitted, and
        // the refs at the current head reach objects admitted by every
        // predecessor decision as well.
        for record in &batch.committed_rcrs {
            if !closure_roots.contains(&record.object_closure_root) {
                closure_roots.push(record.object_closure_root);
            }
        }

        successor = basis.body().clone();
    }
}

fn native_object_type(kind: ObjectKind) -> Result<ObjectType, PackWriteError> {
    Ok(match kind {
        ObjectKind::Commit => ObjectType::Commit,
        ObjectKind::Tree => ObjectType::Tree,
        ObjectKind::Blob => ObjectType::Blob,
        ObjectKind::Tag => ObjectType::Tag,
        ObjectKind::Internal => return Err(PackError::InvalidEntryType(5).into()),
    })
}

const DEFAULT_OBJECT_DECODE_CACHE_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_OBJECT_DECODE_CACHE_ENTRIES: usize = 16_384;

const fn to_pack_eviction_policy(policy: EvictionPolicy) -> PackEvictionPolicy {
    match policy {
        EvictionPolicy::S3FifoAdaptive => PackEvictionPolicy::S3FifoAdaptive,
        EvictionPolicy::S3FifoStatic => PackEvictionPolicy::S3FifoStatic,
        EvictionPolicy::LruBaseline => PackEvictionPolicy::LruBaseline,
    }
}

#[derive(Clone, Debug)]
pub(crate) struct CachedDecodedObject {
    pub(crate) object_type: ObjectType,
    pub(crate) payload: Arc<[u8]>,
    pub(crate) namespace: Arc<[u8]>,
    pub(crate) backing_stamp: fgit_object_fabric::local::BackingFileStamp,
}

/// Process-local wrapper around [`LocalFilesystemFabric`] attaching the
/// node's sharded S3-FIFO object decode cache while keeping raw fabric reads
/// (e.g. `fsck`, repair scrubbers, placement writes) directly accessible via
/// [`std::ops::Deref`].
#[derive(Debug)]
pub(crate) struct NodeObjectFabric {
    inner: LocalFilesystemFabric,
    tenant_id: TenantId,
    repository_id: RepositoryId,
    namespace: Arc<[u8]>,
    object_decode_cache: Arc<ShardedS3FifoCache<GitOid, CachedDecodedObject>>,
}

impl NodeObjectFabric {
    const fn new(
        inner: LocalFilesystemFabric,
        tenant_id: TenantId,
        repository_id: RepositoryId,
        namespace: Arc<[u8]>,
        object_decode_cache: Arc<ShardedS3FifoCache<GitOid, CachedDecodedObject>>,
    ) -> Self {
        Self {
            inner,
            tenant_id,
            repository_id,
            namespace,
            object_decode_cache,
        }
    }

    #[cfg(test)]
    pub(crate) fn rebind(&mut self, inner: LocalFilesystemFabric) {
        self.inner = inner;
        self.object_decode_cache.clear();
    }

    /// Rebinds an unopened preliminary fabric to the authenticated incarnation
    /// namespace during `OneNode::init` / `OneNode::open_existing`.
    ///
    /// Preserves the process-shared `object_decode_cache` across concurrent
    /// request handles (`fg serve-http`, `git-daemon`), because the preliminary
    /// fabric has never been exposed and every cached object verifies both its
    /// exact `namespace` and `backing_stamp.still_matches()` before reuse.
    pub(crate) fn rebind_unopened(&mut self, inner: LocalFilesystemFabric, namespace: &[u8]) {
        self.inner = inner;
        self.namespace = Arc::from(namespace);
    }
}

impl std::ops::Deref for NodeObjectFabric {
    type Target = LocalFilesystemFabric;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl ImmutableObjectFabric for NodeObjectFabric {
    fn capabilities(&self) -> fgit_object_fabric::fabric::FabricCapabilities {
        self.inner.capabilities()
    }

    fn put_if_absent(
        &self,
        object: VerifiedObject,
        admission: PlacementAdmission<'_>,
    ) -> Result<PutIfAbsent, StoreRefusal> {
        self.inner.put_if_absent(object, admission)
    }

    fn read_whole(
        &self,
        identity: GitOid,
    ) -> Result<fgit_object_fabric::fabric::WholeObjectRead, StoreRefusal> {
        self.inner.read_whole(identity)
    }

    fn read_range_verified(
        &self,
        identity: GitOid,
        range: fgit_object_fabric::fabric::ObjectRange,
    ) -> Result<fgit_object_fabric::fabric::VerifiedRangeRead, StoreRefusal> {
        self.inner.read_range_verified(identity, range)
    }

    fn write_manifest(
        &self,
        manifest: &fgit_object_fabric::fabric::SegmentManifest,
    ) -> Result<fgit_types::SegmentManifestId, StoreRefusal> {
        self.inner.write_manifest(manifest)
    }

    fn read_manifest(
        &self,
        identity: fgit_types::SegmentManifestId,
    ) -> Result<fgit_object_fabric::fabric::SegmentManifest, StoreRefusal> {
        self.inner.read_manifest(identity)
    }

    fn publish_retention_root<R: fgit_object_fabric::fabric::AuthenticatedRetentionRegistry>(
        &self,
        registry: &R,
        proposal: &fgit_object_fabric::fabric::RetentionRootProposal,
    ) -> Result<fgit_object_fabric::fabric::PublicationState, StoreRefusal> {
        self.inner.publish_retention_root(registry, proposal)
    }

    fn delete_if_unretained<R: fgit_object_fabric::fabric::AuthenticatedRetentionRegistry>(
        &self,
        registry: &R,
        identity: GitOid,
    ) -> Result<fgit_object_fabric::fabric::DeletionReceipt, StoreRefusal> {
        let receipt = self.inner.delete_if_unretained(registry, identity)?;
        let domain_key = CacheDomainKey::new(
            self.tenant_id,
            self.repository_id,
            identity.algorithm(),
            CacheKeyKind::ObjectDecode,
            identity,
        );
        let _ = self.object_decode_cache.remove(&domain_key);
        Ok(receipt)
    }
}

struct VerifiedFabricPackSource<'a> {
    fabric: &'a NodeObjectFabric,
    object_format: GitHashAlgorithm,
    maximum_object_bytes: usize,
    /// Object-fabric reads remain database work even when their selected-pack
    /// encoding is charged to the transfer class.
    database_context: &'a FsqliteCx,
    database_exhaustion: &'a Cell<Option<Exhaustion>>,
    /// The git-daemon session deadline remains an outer liveness boundary over
    /// database reads and transfer-side pack planning. The callback is absent
    /// only for direct in-process materialization, which has no daemon
    /// session to expire.
    session_is_live: Option<&'a dyn Fn() -> bool>,
}

/// How one durable object-fabric read refusal reaches the pack writer
/// (frankengit-ryqh). Only an absent file is a missing object. Every size
/// bound is a size bound. A stored-file refusal counts the object's
/// independently bounded framing and envelope in both of its numbers, so the
/// operator sees the bound that `--pack-max-blob-mib` raises instead of a
/// report of data loss. A rejected runtime checkpoint is a stop. Any other
/// refusal is an object that is present but could not be read or verified.
fn fabric_read_refusal(id: GitOid, error: StoreRefusal, payload_limit: usize) -> PackWriteError {
    let bytes = |count: u64| usize::try_from(count).unwrap_or(usize::MAX);
    match error {
        StoreRefusal::ObjectAbsent => PackWriteError::MissingCanonicalObject(id),
        StoreRefusal::StreamingBudgetExceeded { offered, .. } => PackError::ObjectSizeLimit {
            actual: bytes(offered),
            limit: payload_limit,
        }
        .into(),
        StoreRefusal::StoredObjectTooLarge { offered, maximum } => PackError::ObjectSizeLimit {
            actual: bytes(offered),
            limit: bytes(maximum),
        }
        .into(),
        StoreRefusal::RuntimeCheckpointRejected => PackError::DeadlineExceeded.into(),
        StoreRefusal::StorageIo { .. } => PackWriteError::CanonicalObjectUnreadable {
            id,
            cause: "storage I/O failed",
        },
        StoreRefusal::PayloadCommitmentMismatch
        | StoreRefusal::NativeObjectIdentityMismatch
        | StoreRefusal::StoredObjectIdentityCollision
        | StoreRefusal::StoredObjectReconstructionMismatch { .. } => {
            PackWriteError::CanonicalObjectUnreadable {
                id,
                cause: "stored bytes failed verification",
            }
        }
        StoreRefusal::NamespaceMismatch => PackWriteError::CanonicalObjectUnreadable {
            id,
            cause: "stored under another repository namespace",
        },
        StoreRefusal::MalformedStoredObject
        | StoreRefusal::InvalidMagic
        | StoreRefusal::UnknownVersion(_)
        | StoreRefusal::Truncated
        | StoreRefusal::TrailingBytes
        | StoreRefusal::LengthOverflow
        | StoreRefusal::Codec(_) => PackWriteError::CanonicalObjectUnreadable {
            id,
            cause: "stored framing or envelope is malformed",
        },
        _ => PackWriteError::CanonicalObjectUnreadable {
            id,
            cause: "stored object refused",
        },
    }
}

impl VerifiedFabricPackSource<'_> {
    /// Large selected blobs have their own chunked path. Raising that serving
    /// envelope never raises the allocation/parser ceiling for metadata or
    /// untyped ref-root bodies.
    fn buffered_object_limit(&self) -> usize {
        self.maximum_object_bytes
            .min(DEFAULT_MAX_OBJECT_BYTES as usize)
    }

    fn session_checkpoint(&self) -> Result<(), PackWriteError> {
        if self.session_is_live.is_none_or(|is_live| is_live()) {
            Ok(())
        } else {
            Err(PackError::DeadlineExceeded.into())
        }
    }

    /// Checks the authority/database budget immediately before one durable
    /// object-fabric read and retains its exact native exhaustion dimension.
    fn database_read_is_live(&self) -> bool {
        match checkpoint_pack_context(self.database_context) {
            PackContextCheckpoint::Live => true,
            PackContextCheckpoint::Stopped { budget_exhaustion } => {
                if let Some(dimension) = budget_exhaustion {
                    self.database_exhaustion.set(Some(dimension));
                }
                false
            }
        }
    }

    fn read_object(&self, id: &GitOid) -> Result<(ObjectType, Vec<u8>), PackWriteError> {
        self.read_object_within(id, None)
    }

    /// [`Self::read_object`] under an optional work-scaled Database ceiling.
    ///
    /// The ceiling is re-armed before the pre-read Database check, and it is
    /// credited with the read's verified bytes (and re-armed again) before the
    /// post-read checks, so a long read that delivers is judged against the
    /// ceiling it earned.
    fn read_object_within(
        &self,
        id: &GitOid,
        ceiling: Option<&FabricReadCeiling<'_>>,
    ) -> Result<(ObjectType, Vec<u8>), PackWriteError> {
        let maximum = self.buffered_object_limit();
        self.session_checkpoint()?;
        if let Some(ceiling) = ceiling {
            ceiling.rearm(self.database_context);
        }
        if !self.database_read_is_live() {
            return Err(PackError::DeadlineExceeded.into());
        }
        let cache_key = CacheDomainKey::new(
            self.fabric.tenant_id,
            self.fabric.repository_id,
            self.object_format,
            CacheKeyKind::ObjectDecode,
            *id,
        );
        let cached_hit = match self.fabric.object_decode_cache.get_cloned(&cache_key) {
            Some(cached)
                if cached.namespace.as_ref() == self.fabric.namespace.as_ref()
                    && cached.backing_stamp.still_matches() =>
            {
                Some(cached)
            }
            Some(_) => {
                // Canonical backing file disappeared, compacted, changed on
                // disk, or belonged to a different incarnation namespace: evict
                // the stale hint and fail closed via canonical read.
                let _ = self.fabric.object_decode_cache.remove(&cache_key);
                None
            }
            None => None,
        };
        let decoded: Result<(ObjectType, Arc<[u8]>), PackWriteError> =
            if let Some(cached) = cached_hit {
                if cached.payload.len() > maximum {
                    Err(PackError::ObjectSizeLimit {
                        actual: cached.payload.len(),
                        limit: maximum,
                    }
                    .into())
                } else {
                    Ok((cached.object_type, cached.payload))
                }
            } else {
                match self.fabric.inner.read_whole_bounded(*id, maximum as u64) {
                    Ok(read) => {
                        let object_type = native_object_type(read.object.envelope().object_kind())?;
                        let payload: Arc<[u8]> = Arc::from(read.object.payload());
                        if let Some(backing_stamp) = self.fabric.inner.backing_file_stamp(*id) {
                            let weight = payload.len().saturating_add(128);
                            let _ = self.fabric.object_decode_cache.insert(
                                cache_key,
                                CachedDecodedObject {
                                    object_type,
                                    payload: Arc::clone(&payload),
                                    namespace: Arc::clone(&self.fabric.namespace),
                                    backing_stamp,
                                },
                                weight,
                            );
                        }
                        Ok((object_type, payload))
                    }
                    Err(error) => Err(self.object_read_refusal(*id, error)),
                }
            };
        if let (Some(ceiling), Ok((_, payload))) = (ceiling, &decoded) {
            ceiling.note_read(self.database_context, payload.len());
            ceiling.rearm(self.database_context);
        }
        self.session_checkpoint()?;
        if !self.database_read_is_live() {
            return Err(PackError::DeadlineExceeded.into());
        }
        let (object_type, payload) = decoded?;
        if payload.len() > maximum {
            return Err(PackError::ObjectSizeLimit {
                actual: payload.len(),
                limit: maximum,
            }
            .into());
        }
        let mut body = Vec::new();
        body.try_reserve_exact(payload.len())
            .map_err(|_| PackError::AllocationFailed {
                requested: payload.len(),
            })?;
        body.extend_from_slice(&payload);
        Ok((object_type, body))
    }

    /// Share the same pre/post liveness probes with request-private candidate
    /// reads. A read error is interpreted only after both post-read probes.
    fn read_object_using(
        &self,
        ceiling: Option<&FabricReadCeiling<'_>>,
        read: impl FnOnce(u64) -> Result<VerifiedObject, PackWriteError>,
    ) -> Result<(ObjectType, Vec<u8>), PackWriteError> {
        let maximum = self.buffered_object_limit();
        self.session_checkpoint()?;
        if let Some(ceiling) = ceiling {
            ceiling.rearm(self.database_context);
        }
        if !self.database_read_is_live() {
            return Err(PackError::DeadlineExceeded.into());
        }
        let read = read(maximum as u64);
        if let (Some(ceiling), Ok(verified)) = (ceiling, &read) {
            ceiling.note_read(self.database_context, verified.payload().len());
            ceiling.rearm(self.database_context);
        }
        self.session_checkpoint()?;
        if !self.database_read_is_live() {
            return Err(PackError::DeadlineExceeded.into());
        }
        let verified = read?;
        let object_type = native_object_type(verified.envelope().object_kind())?;
        let payload = verified.payload();
        if payload.len() > maximum {
            return Err(PackError::ObjectSizeLimit {
                actual: payload.len(),
                limit: maximum,
            }
            .into());
        }
        let mut body = Vec::new();
        body.try_reserve_exact(payload.len())
            .map_err(|_| PackError::AllocationFailed {
                requested: payload.len(),
            })?;
        body.extend_from_slice(payload);
        Ok((object_type, body))
    }

    fn object_read_refusal(&self, id: GitOid, error: StoreRefusal) -> PackWriteError {
        fabric_read_refusal(id, error, self.buffered_object_limit())
    }

    /// The kind and exact length of one stored object, from its envelope
    /// alone, under the same session and Database probes as a body read. The
    /// payload is neither read nor verified (frankengit-8xyq): a caller that
    /// discloses or packs bytes must finish a verified body read or blob stream.
    ///
    /// Metadata reads keep the fabric's independent stored-file and envelope
    /// limits. A disclosure walk can retain an oversized blob's length without
    /// allocating or reading its body. Selected bodies retain the separate
    /// planner payload bound, plus the buffered cap or verified stream checks.
    fn read_object_header_within(
        &self,
        id: &GitOid,
        maximum_payload_bytes: usize,
    ) -> Result<(ObjectType, usize), PackWriteError> {
        self.session_checkpoint()?;
        if !self.database_read_is_live() {
            return Err(PackError::DeadlineExceeded.into());
        }
        let read = self
            .fabric
            .read_header_bounded(*id, maximum_payload_bytes as u64);
        self.session_checkpoint()?;
        if !self.database_read_is_live() {
            return Err(PackError::DeadlineExceeded.into());
        }
        let header =
            read.map_err(|error| fabric_read_refusal(*id, error, maximum_payload_bytes))?;
        let length =
            usize::try_from(header.payload_length).map_err(|_| PackError::ObjectSizeLimit {
                actual: usize::MAX,
                limit: maximum_payload_bytes,
            })?;
        Ok((native_object_type(header.kind)?, length))
    }

    /// Streams one stored blob in bounded chunks through the fabric's
    /// cryptographic verifier and returns its exact verified byte length
    /// without buffering the body in memory (frankengit-v3wo).
    fn verify_blob_length_within(
        &self,
        id: &GitOid,
        maximum_payload_bytes: usize,
    ) -> Result<(ObjectType, usize), PackWriteError> {
        self.session_checkpoint()?;
        if !self.database_read_is_live() {
            return Err(PackError::DeadlineExceeded.into());
        }
        let mut live = || self.session_checkpoint().is_ok() && self.database_read_is_live();
        let verified = self
            .fabric
            .verify_object_integrity_bounded(*id, maximum_payload_bytes as u64, &mut live)
            .map_err(|error| fabric_read_refusal(*id, error, maximum_payload_bytes))?;
        self.session_checkpoint()?;
        if !self.database_read_is_live() {
            return Err(PackError::DeadlineExceeded.into());
        }
        let object_type = native_object_type(verified.object_kind())?;
        let length =
            usize::try_from(verified.payload_length()).map_err(|_| PackError::ObjectSizeLimit {
                actual: usize::MAX,
                limit: maximum_payload_bytes,
            })?;
        if length > maximum_payload_bytes {
            return Err(PackError::ObjectSizeLimit {
                actual: length,
                limit: maximum_payload_bytes,
            }
            .into());
        }
        Ok((object_type, length))
    }

    fn open_blob_within<'s>(
        &'s self,
        id: &GitOid,
        ceiling: Option<&'s FabricReadCeiling<'s>>,
    ) -> Result<Option<CanonicalBlobStream<'s>>, PackWriteError> {
        if let Some(ceiling) = ceiling {
            ceiling.rearm(self.database_context);
        }
        if self.read_object_header_within(id, usize::MAX)?.0 != ObjectType::Blob {
            return Ok(None);
        }
        self.session_checkpoint()?;
        if !self.database_read_is_live() {
            return Err(PackError::DeadlineExceeded.into());
        }
        // Opening reads only bounded envelope metadata. The planner checks the
        // selected per-object and aggregate ceilings before requesting bytes;
        // oversized optional thin bases can therefore be skipped unread.
        let opened = self.fabric.open_blob_stream_bounded(*id, u64::MAX);
        self.session_checkpoint()?;
        if !self.database_read_is_live() {
            return Err(PackError::DeadlineExceeded.into());
        }
        let stream =
            opened.map_err(|error| fabric_read_refusal(*id, error, self.maximum_object_bytes))?;
        let length =
            usize::try_from(stream.declared_length()).map_err(|_| PackError::ObjectSizeLimit {
                actual: usize::MAX,
                limit: self.maximum_object_bytes,
            })?;
        Ok(Some(CanonicalBlobStream::new(
            PackOrderKey {
                id: *id,
                object_type: ObjectType::Blob,
                recency: 0,
                path_hash: 0,
            },
            length,
            VerifiedFabricBlobReader {
                source: self,
                stream,
                ceiling,
                credited: false,
                handed_over: None,
            },
        )))
    }

    fn object_references(&self, id: &GitOid) -> Result<Vec<GitOid>, PackWriteError> {
        self.object_references_within(id, None)
    }

    fn object_references_within(
        &self,
        id: &GitOid,
        ceiling: Option<&FabricReadCeiling<'_>>,
    ) -> Result<Vec<GitOid>, PackWriteError> {
        // Blobs have no outgoing references. A local export can select them
        // from bounded metadata just as a served request uses its disclosure
        // graph; the pack writer verifies every selected body before promotion.
        if let Some(ceiling) = ceiling {
            ceiling.rearm(self.database_context);
        }
        if self.read_object_header_within(id, usize::MAX)?.0 == ObjectType::Blob {
            return Ok(Vec::new());
        }
        let (object_type, body) = self.read_object_within(id, ceiling)?;
        self.references_from_body(object_type, &body)
    }

    fn references_from_body(
        &self,
        object_type: ObjectType,
        body: &[u8],
    ) -> Result<Vec<GitOid>, PackWriteError> {
        self.session_checkpoint()?;
        if object_type == ObjectType::Blob {
            return Ok(Vec::new());
        }
        let parsed = parse_object_body(
            object_type,
            body,
            AcceptanceProfile::GitCompatibleImport,
            &self.parse_limits(),
        );
        self.session_checkpoint()?;
        let parsed = parsed.map_err(PackError::ObjectParse)?;
        match parsed {
            ParsedObject::Blob(_) => Ok(Vec::new()),
            ParsedObject::Tree(entries) => {
                let mut references = Vec::new();
                references.try_reserve_exact(entries.len()).map_err(|_| {
                    PackError::AllocationFailed {
                        requested: entries.len(),
                    }
                })?;
                for entry in entries {
                    if !is_gitlink_tree_mode(&entry.mode) {
                        references.push(self.native_reference_from_bytes(&entry.object_id)?);
                    }
                }
                Ok(references)
            }
            ParsedObject::Commit(commit) => self.commit_references(&commit),
            ParsedObject::Tag(tag) => {
                let mut targets = tag
                    .headers()
                    .iter()
                    .filter(|header| header.name == b"object")
                    .map(|header| header.value.as_slice());
                let target = targets.next().ok_or_else(|| {
                    PackWriteError::from(PackError::ObjectParse(
                        ObjectError::MissingOrDuplicateTagHeader,
                    ))
                })?;
                if targets.next().is_some() {
                    return Err(
                        PackError::ObjectParse(ObjectError::MissingOrDuplicateTagHeader).into(),
                    );
                }
                Ok(vec![self.native_reference_from_hex(target)?])
            }
        }
    }

    fn parse_limits(&self) -> ParseLimits {
        ParseLimits {
            max_object_bytes: self.buffered_object_limit(),
            tree_reference_bytes: match self.object_format {
                GitHashAlgorithm::Sha1 => GitOidSha1::LEN,
                GitHashAlgorithm::Sha256 => GitOidSha256::LEN,
            },
            ..ParseLimits::default()
        }
    }

    /// The leading tree followed by the complete, ordered parent block.
    fn commit_references(
        &self,
        commit: &fgit_git_object::Commit,
    ) -> Result<Vec<GitOid>, PackWriteError> {
        let mut references = Vec::new();
        crate::loose_import::graph::visit_commit_edges(
            self.object_format,
            commit,
            |_| self.session_checkpoint(),
            |id, _| {
                references
                    .try_reserve(1)
                    .map_err(|_| PackError::AllocationFailed {
                        requested: references.len().saturating_add(1),
                    })?;
                references.push(id);
                Ok(())
            },
            |error| PackError::ObjectParse(error).into(),
        )?;
        Ok(references)
    }

    fn native_reference_from_hex(&self, value: &[u8]) -> Result<GitOid, PackWriteError> {
        let value = std::str::from_utf8(value)
            .map_err(|_| PackError::ObjectParse(ObjectError::MalformedObjectReference))?;
        GitOid::from_hex(self.object_format, value)
            .map_err(|_| PackError::ObjectParse(ObjectError::MalformedObjectReference).into())
    }

    fn native_reference_from_bytes(&self, value: &[u8]) -> Result<GitOid, PackWriteError> {
        match self.object_format {
            GitHashAlgorithm::Sha1 => value
                .try_into()
                .map(GitOidSha1::from_bytes)
                .map(GitOid::from)
                .map_err(|_| PackError::ObjectParse(ObjectError::MalformedObjectReference).into()),
            GitHashAlgorithm::Sha256 => value
                .try_into()
                .map(GitOidSha256::from_bytes)
                .map(GitOid::from)
                .map_err(|_| PackError::ObjectParse(ObjectError::MalformedObjectReference).into()),
        }
    }
}

/// Classifies a Git gitlink by its octal value rather than its exact spelling.
/// Import-compatible parsing preserves a leading-zero tree mode such as
/// `0160000`; it is still the foreign commit datum `160000`, never a local
/// object-fabric traversal edge.
fn is_gitlink_tree_mode(mode: &[u8]) -> bool {
    mode.iter()
        .skip_while(|byte| **byte == b'0')
        .copied()
        .eq(b"160000".iter().copied())
}

impl CanonicalObjectSource for VerifiedFabricPackSource<'_> {
    fn open_blob(&self, id: &GitOid) -> Result<Option<CanonicalBlobStream<'_>>, PackWriteError> {
        self.open_blob_within(id, None)
    }

    fn load(&self, id: &GitOid) -> Result<CanonicalPackObject, PackWriteError> {
        let (object_type, body) = self.read_object(id)?;
        Ok(CanonicalPackObject::new(
            *id,
            object_type,
            body,
            Vec::new(),
            0,
            0,
        ))
    }
}

/// Tentative bytes go only into the pack's private scratch custody. Database
/// time is credited once, after the fabric verifies exact EOF; unverified
/// chunks cannot mint work allowance. Every read retains both budget probes.
///
/// Between two reads the pack writer compresses what it got. That is not a
/// database read, so the Database clock does not count it. Otherwise one blob
/// that takes longer than the class limit to compress could never be served.
struct VerifiedFabricBlobReader<'s, 'a> {
    source: &'s VerifiedFabricPackSource<'a>,
    stream: LocalBlobStream,
    ceiling: Option<&'s FabricReadCeiling<'s>>,
    credited: bool,
    /// When the last read handed over bytes.
    handed_over: Option<Instant>,
}

impl CanonicalBlobReader for VerifiedFabricBlobReader<'_, '_> {
    fn read(&mut self, output: &mut [u8]) -> Result<usize, PackWriteError> {
        if let (Some(ceiling), Some(since)) = (self.ceiling, self.handed_over.take()) {
            ceiling.note_encoding(self.source.database_context, since.elapsed());
        }
        loop {
            self.source.session_checkpoint()?;
            if let Some(ceiling) = self.ceiling {
                ceiling.rearm(self.source.database_context);
            }
            if !self.source.database_read_is_live() {
                return Err(PackError::DeadlineExceeded.into());
            }
            let read = self.stream.read_tentative(output);
            if matches!(read, Ok(0)) && self.stream.is_verified() && !self.credited {
                if let Some(ceiling) = self.ceiling {
                    ceiling.note_read(
                        self.source.database_context,
                        usize::try_from(self.stream.declared_length()).unwrap_or(usize::MAX),
                    );
                    ceiling.rearm(self.source.database_context);
                }
                self.credited = true;
            }
            self.source.session_checkpoint()?;
            if !self.source.database_read_is_live() {
                return Err(PackError::DeadlineExceeded.into());
            }
            match read {
                Err(StoreRefusal::StorageIo {
                    kind: io::ErrorKind::Interrupted,
                    ..
                }) => {}
                Err(error) => {
                    return Err(fabric_read_refusal(
                        self.stream.identity(),
                        error,
                        self.source.maximum_object_bytes,
                    ));
                }
                Ok(count) => {
                    self.handed_over = Some(Instant::now());
                    return Ok(count);
                }
            }
        }
    }
}

/// The Database ceiling over one served pack's object-fabric reads. The
/// verified-byte rule (frankengit-root-doctrine-x2mv.4.53, owner ruling
/// 2026-09-29) and disclosure header allowance (frankengit-xz5l) share it.
///
/// x7ja R5 places fabric reads under the Database class, with a ceiling
/// anchored at the session's greeting. A session that idles or stalls past
/// that ceiling is refused with the exact Database dimension.
///
/// A fixed ceiling also refused every clone whose reads legitimately take
/// longer. A 322 MB repository's verified objects are read twice, once by the
/// closure walk and once by the planner, and a loaded host cannot do that in
/// 15 s. So, like receive admission (frankengit-asb8), the ceiling scales with
/// work:
/// - each verified byte read earns the node's session work-scaling allowance
///   (about 1 s per MiB by default, up to its hard cap);
/// - a completed disclosure header earns a fixed quantum under that same cap,
///   regardless of the unread blob's length (frankengit-xz5l);
/// - the time in which the pack writer compresses a streamed blob, between two
///   of its reads, does not count, under that same cap;
/// - a read that delivers nothing earns nothing;
/// - the poll and cost quotas carry over unchanged;
/// - the outer session deadline still bounds everything.
struct FabricReadCeiling<'n> {
    node: &'n OneNode,
    scaling: GitDaemonSessionWorkScaling,
    /// The greeting-anchored Database deadline this ceiling extends.
    base: Instant,
    /// The deadline the Database context is currently armed with.
    armed: Cell<Instant>,
    /// Non-network callers own their own counters. Upload phases use the ones
    /// on the original session so a phase boundary cannot reset their cap.
    bytes: Cell<u64>,
    encoding: Cell<Duration>,
    session: Option<&'n GitDaemonSessionDeadline>,
    visibility: upload_visibility::VisibilityReadCounts,
}

impl<'n> FabricReadCeiling<'n> {
    /// `None` when `context` has no finite deadline to extend.
    fn new(
        node: &'n OneNode,
        context: &FsqliteCx,
        scaling: GitDaemonSessionWorkScaling,
    ) -> Option<Self> {
        let native = context.attached_native_cx()?;
        // Sample the destination clock first. A scheduling delay between
        // clocks may shorten this projection but cannot add work time.
        let wall_now = Instant::now();
        let left = native.budget().remaining_time(node.runtime.now())?;
        let base = wall_now.checked_add(left)?;
        Some(Self {
            node,
            scaling,
            base,
            armed: Cell::new(base),
            bytes: Cell::new(0),
            encoding: Cell::new(Duration::ZERO),
            session: None,
            visibility: upload_visibility::VisibilityReadCounts::default(),
        })
    }

    fn for_upload(
        node: &'n OneNode,
        context: &FsqliteCx,
        session: &'n GitDaemonSessionDeadline,
    ) -> Option<Self> {
        let mut ceiling = Self::new(node, context, session.scaling)?;
        let class = node
            .service_config
            .runtime_budgets
            .limits_for(AUTHORITY_CONTEXT_BUDGET_CLASS);
        ceiling.base = session.started.checked_add(class.timeout?)?;
        ceiling.session = Some(session);
        Some(ceiling)
    }

    // A read can complete after its deadline, before a checkpoint has
    // published cancellation. Sampling the native budget consumes no quota.
    fn live_budget(&self, context: &FsqliteCx) -> Option<(asupersync::Budget, asupersync::Time)> {
        let native = context.attached_native_cx()?;
        let budget = native.budget();
        let native_now = self.node.runtime.now();
        if context.is_cancel_requested()
            || native.is_cancel_requested()
            || budget.is_exhausted()
            || budget.is_past_deadline(native_now)
        {
            return None;
        }
        Some((budget, native_now))
    }

    fn note_read(&self, context: &FsqliteCx, bytes: usize) {
        // Late bytes cannot give a subsequent phase fresh Database time.
        if self.live_budget(context).is_none() {
            return;
        }
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        if let Some(session) = self.session {
            let _ = session.shared.verified_fabric_bytes.try_update(
                Ordering::Relaxed,
                Ordering::Relaxed,
                |verified| Some(verified.saturating_add(bytes)),
            );
        } else {
            self.bytes.set(self.bytes.get().saturating_add(bytes));
        }
    }

    /// Gives back the time in which the pack writer worked on bytes that it had
    /// already read. A deadline that has passed stays passed.
    fn note_encoding(&self, context: &FsqliteCx, took: Duration) {
        if self.live_budget(context).is_none() {
            return;
        }
        if let Some(session) = self.session {
            let nanos = u64::try_from(took.as_nanos()).unwrap_or(u64::MAX);
            let _ = session.shared.encoding_nanos.try_update(
                Ordering::Relaxed,
                Ordering::Relaxed,
                |total| Some(total.saturating_add(nanos)),
            );
        } else {
            self.encoding.set(self.encoding.get().saturating_add(took));
        }
    }

    /// Re-arms `context` when completed reads have earned a later deadline
    /// than the one it holds, before anything checkpoints the expiring one.
    ///
    /// Only the wall clock grows: the replacement carries the remaining poll
    /// and cost quotas and priority of the context it replaces. A context already stopped
    /// is never revived, and a deadline already in the past is never granted.
    fn rearm(&self, context: &FsqliteCx) {
        let extension = self.session.map_or_else(
            || {
                self.scaling
                    .extension_with(self.bytes.get(), self.encoding.get())
            },
            GitDaemonSessionDeadline::fabric_extension,
        );
        let Some(mut earned) = self.base.checked_add(extension) else {
            return;
        };
        if let Some(session) = self.session
            && let Some(outer) = session.started.checked_add(session.budget())
        {
            earned = earned.min(outer);
        }
        if earned <= self.armed.get() {
            return;
        }
        let Some((budget, native_now)) = self.live_budget(context) else {
            return;
        };
        // Project into native time from the same tick that checked the
        // original budget. Sampling wall time second keeps the result inside
        // the earned ceiling even if this thread is descheduled.
        let Some(left) = earned.checked_duration_since(Instant::now()) else {
            return;
        };
        let extended = budget.with_timeout(native_now, left);
        if extended.deadline > budget.deadline {
            context.set_native_cx(self.node.runtime.request_cx_with_budget(extended));
        }
        self.armed.set(earned);
    }
}

/// The fabric source a served pack reads through: the verified source plus,
/// for a served session, its work-scaled Database ceiling.
struct CeiledFabricSource<'s, 'a> {
    inner: &'s VerifiedFabricPackSource<'a>,
    ceiling: Option<&'s FabricReadCeiling<'s>>,
}

impl PermittedClosureTraversalSource for CeiledFabricSource<'_, '_> {
    fn object_format(&self) -> GitHashAlgorithm {
        self.inner.object_format
    }

    fn selection_checkpoint(&self) -> Result<(), PackWriteError> {
        self.inner.session_checkpoint()
    }

    fn references(&self, id: &GitOid) -> Result<impl IntoIterator<Item = GitOid>, PackWriteError> {
        self.inner.object_references_within(id, self.ceiling)
    }
}

impl CeiledFabricSource<'_, '_> {
    /// Canonical reads in received-pack custody use the same Database probes
    /// and EOF-only verified-byte allowance as ordinary selected-body reads.
    fn check_read(&self) -> Result<(), RefusalCode> {
        if let Some(ceiling) = self.ceiling {
            ceiling.rearm(self.inner.database_context);
        }
        self.inner
            .session_checkpoint()
            .map_err(|_| RefusalCode::CancellationInProgress)?;
        if self.inner.database_read_is_live() {
            Ok(())
        } else {
            Err(RefusalCode::CancellationInProgress)
        }
    }

    fn verified_read(&self, bytes: usize) {
        if let Some(ceiling) = self.ceiling {
            ceiling.note_read(self.inner.database_context, bytes);
            ceiling.rearm(self.inner.database_context);
        }
    }

    /// Client-held delta bases for a thin fetch (frankengit-pazc).
    ///
    /// For each commit this pack sends and each of the client's first
    /// [`MAX_THIN_HAVE_COMMITS`] haves in `held`, entries at the same path of
    /// the two root trees are paired: same kind (tree with tree, file with
    /// file; gitlinks never), different IDs, the sent one in this pack and the
    /// other in `held`.
    ///
    /// Every sent commit is paired, not only the wanted tips. The pack orders
    /// a path's versions by ID, so whichever version comes first in a chain
    /// has no in-pack base before it; only a same-path base the client holds
    /// keeps it from shipping whole. Sent commits are found from the wants
    /// through parents that the pack also sends, newest first.
    ///
    /// Only subtrees whose IDs differ are walked, so the work follows the
    /// changed paths, and pairing stops after [`MAX_THIN_TREE_READS`] reads of
    /// commits and trees. `held` is the permitted closure of the client's
    /// haves, so nothing outside the permitted closure, and nothing the client
    /// did not prove it holds, can become a base.
    fn thin_base_hints(
        &self,
        wants: &[GitOid],
        haves: &[GitOid],
        sent: &BTreeSet<GitOid>,
        held: &BTreeSet<GitOid>,
    ) -> Result<Vec<ThinBase>, PackWriteError> {
        let mut have_trees = Vec::new();
        for have in haves.iter().filter(|have| held.contains(have)) {
            if have_trees.len() == MAX_THIN_HAVE_COMMITS {
                break;
            }
            if let Some(tree) = self.commit_tree(have)?
                && !have_trees.contains(&tree)
            {
                have_trees.push(tree);
            }
        }
        let mut reads = 0_usize;
        let mut pending = VecDeque::new();
        if !have_trees.is_empty() {
            let mut commits: VecDeque<GitOid> = wants.iter().copied().collect();
            let mut visited = BTreeSet::new();
            while let Some(commit) = commits.pop_front() {
                if !sent.contains(&commit) || !visited.insert(commit) {
                    continue;
                }
                if reads == MAX_THIN_TREE_READS {
                    break;
                }
                reads += 1;
                let Some((tree, parents)) = self.commit_tree_and_parents(&commit)? else {
                    continue;
                };
                for have in &have_trees {
                    pending.push_back((tree, *have));
                }
                commits.extend(parents);
            }
        }
        let mut bases: BTreeMap<GitOid, Vec<GitOid>> = BTreeMap::new();
        let mut offer = |target: GitOid, base: GitOid| {
            if sent.contains(&target) && held.contains(&base) {
                let list = bases.entry(target).or_default();
                if list.len() < MAX_THIN_BASES_PER_TARGET && !list.contains(&base) {
                    list.push(base);
                }
            }
        };
        let mut diffed = BTreeSet::new();
        while let Some((want, have)) = pending.pop_front() {
            if want == have || !diffed.insert((want, have)) {
                continue;
            }
            if reads + 2 > MAX_THIN_TREE_READS {
                break;
            }
            reads += 2;
            offer(want, have);
            let held_entries = self.tree_entries(&have)?;
            let held_by_name: BTreeMap<&[u8], (bool, GitOid)> = held_entries
                .iter()
                .map(|(name, is_tree, id)| (name.as_slice(), (*is_tree, *id)))
                .collect();
            for (name, is_tree, target) in self.tree_entries(&want)? {
                let Some(&(held_is_tree, base)) = held_by_name.get(name.as_slice()) else {
                    continue;
                };
                if held_is_tree != is_tree || base == target {
                    continue;
                }
                if is_tree {
                    if pending.len() < MAX_THIN_TREE_READS {
                        pending.push_back((target, base));
                    }
                } else {
                    offer(target, base);
                }
            }
        }
        Ok(bases
            .into_iter()
            .flat_map(|(target, list)| {
                list.into_iter()
                    .map(move |base| ThinBase::new(target, base))
            })
            .collect())
    }

    /// Advisory negative filtering only: a blob want or have supplies no
    /// commit/tree hint, so its bounded header is enough to skip it. A matching
    /// metadata kind still requires the verified body read below; this header
    /// cannot grant disclosure or authorize a client-held base.
    fn hint_object_kind(&self, id: &GitOid) -> Result<ObjectType, PackWriteError> {
        if let Some(ceiling) = self.ceiling {
            ceiling.rearm(self.inner.database_context);
        }
        self.inner
            .read_object_header_within(id, usize::MAX)
            .map(|(kind, _)| kind)
    }

    /// The root tree of a commit, or `None` for any other object.
    fn commit_tree(&self, id: &GitOid) -> Result<Option<GitOid>, PackWriteError> {
        Ok(self.commit_tree_and_parents(id)?.map(|(tree, _)| tree))
    }

    /// The root tree and parents of a commit, or `None` for any other object.
    fn commit_tree_and_parents(
        &self,
        id: &GitOid,
    ) -> Result<Option<(GitOid, std::vec::IntoIter<GitOid>)>, PackWriteError> {
        if self.hint_object_kind(id)? != ObjectType::Commit {
            return Ok(None);
        }
        let (object_type, body) = self.inner.read_object_within(id, self.ceiling)?;
        if object_type != ObjectType::Commit {
            return Ok(None);
        }
        let commit = parse_commit(
            &body,
            AcceptanceProfile::GitCompatibleImport,
            &self.inner.parse_limits(),
        )
        .map_err(PackError::ObjectParse)?;
        let mut parents = self.inner.commit_references(&commit)?.into_iter();
        let tree = parents.next().ok_or(PackError::ObjectParse(
            ObjectError::MissingOrDuplicateCommitTree,
        ))?;
        Ok(Some((tree, parents)))
    }

    /// `(name, is_tree, id)` for every non-gitlink entry of a tree.
    fn tree_entries(&self, id: &GitOid) -> Result<Vec<(Vec<u8>, bool, GitOid)>, PackWriteError> {
        if self.hint_object_kind(id)? != ObjectType::Tree {
            return Ok(Vec::new());
        }
        let (object_type, body) = self.inner.read_object_within(id, self.ceiling)?;
        if object_type != ObjectType::Tree {
            return Ok(Vec::new());
        }
        let entries = parse_tree(
            &body,
            AcceptanceProfile::GitCompatibleImport,
            &self.inner.parse_limits(),
        )
        .map_err(PackError::ObjectParse)?;
        let mut named = Vec::new();
        named
            .try_reserve_exact(entries.len())
            .map_err(|_| PackError::AllocationFailed {
                requested: entries.len(),
            })?;
        for entry in entries {
            if is_gitlink_tree_mode(&entry.mode) {
                continue;
            }
            let id = self.inner.native_reference_from_bytes(&entry.object_id)?;
            named.push((entry.name.clone(), entry.is_tree(), id));
        }
        Ok(named)
    }
}

impl CanonicalObjectSource for CeiledFabricSource<'_, '_> {
    fn open_blob(&self, id: &GitOid) -> Result<Option<CanonicalBlobStream<'_>>, PackWriteError> {
        self.inner.open_blob_within(id, self.ceiling)
    }

    fn load(&self, id: &GitOid) -> Result<CanonicalPackObject, PackWriteError> {
        let (object_type, body) = self.inner.read_object_within(id, self.ceiling)?;
        Ok(CanonicalPackObject::new(
            *id,
            object_type,
            body,
            Vec::new(),
            0,
            0,
        ))
    }
}

#[derive(Clone, Copy)]
struct ClosureTraversalLimits {
    unique_nodes: usize,
    inspected_edges: usize,
    frontier: usize,
}

impl From<&PackLimits> for ClosureTraversalLimits {
    fn from(limits: &PackLimits) -> Self {
        // Each counter is independently checked below, even though this first
        // vertical slice sources all three finite bounds from the existing
        // selected-pack entry ceiling. It prevents an edge-rich or wide
        // closure from borrowing the other dimensions' budget implicitly.
        let maximum = usize::try_from(limits.max_entries).unwrap_or(usize::MAX);
        Self {
            unique_nodes: maximum,
            inspected_edges: maximum,
            frontier: maximum,
        }
    }
}

#[derive(Clone, Copy)]
enum UnpermittedRootPolicy {
    RejectWant,
    IgnoreHave,
}

/// The two operations a bounded authenticated-closure walk needs from its
/// source. The concrete node implementation reads verified object fabric; the
/// narrow trait keeps traversal accounting independently testable for cyclic
/// and duplicate edge graphs that native Git object identities cannot form.
trait PermittedClosureTraversalSource {
    /// Native object-ID domain for every source read.
    fn object_format(&self) -> GitHashAlgorithm;

    fn selection_checkpoint(&self) -> Result<(), PackWriteError>;
    /// Retain native order and multiplicity. Verified graph adapters can
    /// borrow their edge slices, while fabric readers own the parsed IDs.
    fn references(&self, id: &GitOid) -> Result<impl IntoIterator<Item = GitOid>, PackWriteError>;
}

impl PermittedClosureTraversalSource for VerifiedFabricPackSource<'_> {
    fn object_format(&self) -> GitHashAlgorithm {
        self.object_format
    }

    fn selection_checkpoint(&self) -> Result<(), PackWriteError> {
        self.session_checkpoint()
    }

    fn references(&self, id: &GitOid) -> Result<impl IntoIterator<Item = GitOid>, PackWriteError> {
        self.object_references(id)
    }
}

fn entry_limit_error(actual: usize, limits: &PackLimits) -> PackWriteError {
    traversal_limit_error(
        actual,
        usize::try_from(limits.max_entries).unwrap_or(usize::MAX),
    )
}

fn traversal_limit_error(actual: usize, limit: usize) -> PackWriteError {
    PackError::EntryCountLimit {
        actual: u32::try_from(actual).unwrap_or(u32::MAX),
        limit: u32::try_from(limit).unwrap_or(u32::MAX),
    }
    .into()
}

fn reachable_within_permitted_closure(
    source: &impl PermittedClosureTraversalSource,
    closure: &PermittedObjectClosure,
    roots: &[GitOid],
    policy: UnpermittedRootPolicy,
    limits: &PackLimits,
) -> Result<BTreeSet<GitOid>, NodePackMaterializationRefusal> {
    reachable_within_permitted_closure_bounded(
        source,
        closure,
        roots,
        policy,
        limits,
        ClosureTraversalLimits::from(limits),
    )
}

fn reachable_within_permitted_closure_bounded(
    source: &impl PermittedClosureTraversalSource,
    closure: &PermittedObjectClosure,
    roots: &[GitOid],
    policy: UnpermittedRootPolicy,
    _limits: &PackLimits,
    traversal_limits: ClosureTraversalLimits,
) -> Result<BTreeSet<GitOid>, NodePackMaterializationRefusal> {
    let mut visited = BTreeSet::new();
    let mut frontier = BTreeSet::new();

    // Validate every want root before any fabric read. A stale advertisement
    // or mixed-hash caller input must not turn the object fabric into a
    // disclosure oracle. Haves are different: the wire retains raw haves even
    // when they were not common, so an unpermitted have is ignored.
    for &root in roots {
        source
            .selection_checkpoint()
            .map_err(NodePackMaterializationRefusal::from)?;
        if root.algorithm() != source.object_format() {
            match policy {
                UnpermittedRootPolicy::RejectWant => {
                    return Err(
                        NodePackMaterializationRefusal::RequestedWantObjectFormatMismatch {
                            expected: source.object_format(),
                            observed: root.algorithm(),
                        },
                    );
                }
                UnpermittedRootPolicy::IgnoreHave => continue,
            }
        }
        if !closure.objects().contains(&root) {
            match policy {
                UnpermittedRootPolicy::RejectWant => {
                    return Err(NodePackMaterializationRefusal::RequestedWantOutsideClosure(
                        root,
                    ));
                }
                UnpermittedRootPolicy::IgnoreHave => continue,
            }
        }
        if visited.contains(&root) {
            continue;
        }
        let next_nodes = visited.len().saturating_add(1);
        if next_nodes > traversal_limits.unique_nodes {
            return Err(traversal_limit_error(next_nodes, traversal_limits.unique_nodes).into());
        }
        let next_frontier = frontier.len().saturating_add(1);
        if next_frontier > traversal_limits.frontier {
            return Err(traversal_limit_error(next_frontier, traversal_limits.frontier).into());
        }
        // Insert on enqueue: cycles and duplicate edges cannot grow either
        // the frontier or the unique-node accounting after this point.
        visited.insert(root);
        frontier.insert(root);
    }

    let mut inspected_edges = 0_usize;
    while let Some(id) = frontier.pop_first() {
        source
            .selection_checkpoint()
            .map_err(NodePackMaterializationRefusal::from)?;
        let mut previous = None;
        for reference in source
            .references(&id)
            .map_err(NodePackMaterializationRefusal::from)?
        {
            source
                .selection_checkpoint()
                .map_err(NodePackMaterializationRefusal::from)?;
            inspected_edges = inspected_edges.checked_add(1).ok_or_else(|| {
                NodePackMaterializationRefusal::from(PackWriteError::from(
                    PackError::IntegerOverflow {
                        context: "selected-pack inspected edges",
                    },
                ))
            })?;
            if inspected_edges > traversal_limits.inspected_edges {
                return Err(traversal_limit_error(
                    inspected_edges,
                    traversal_limits.inspected_edges,
                )
                .into());
            }
            // Consecutive tree entries can name the same object. After the
            // first edge it is either visited or outside the immutable
            // closure. Only skip the set lookups, never the poll or charge.
            if previous == Some(reference) {
                continue;
            }
            previous = Some(reference);
            // Only permitted IDs enter this walk's visited set. A shared
            // child still pays the edge budget and checkpoint above, but
            // needs no second lookup in the authenticated closure.
            if visited.contains(&reference) || !closure.objects().contains(&reference) {
                continue;
            }
            let next_nodes = visited.len().saturating_add(1);
            if next_nodes > traversal_limits.unique_nodes {
                return Err(
                    traversal_limit_error(next_nodes, traversal_limits.unique_nodes).into(),
                );
            }
            let next_frontier = frontier.len().saturating_add(1);
            if next_frontier > traversal_limits.frontier {
                return Err(traversal_limit_error(next_frontier, traversal_limits.frontier).into());
            }
            visited.insert(reference);
            frontier.insert(reference);
        }
    }
    Ok(visited)
}

/// Selects the pack-write profile a fetch's negotiated capabilities admit.
///
/// `ofs-delta` gates the delta-capable interior-match profile; a client that
/// never echoed it receives structurally delta-free full bases, because a
/// v0/v1 pack may carry OFS_DELTA entries only under that capability. The
/// delta profile bounds its search work per target, so a large repository's
/// clone fits the session envelope (frankengit-77qh).
///
/// The thin profile additionally needs the client's `thin-pack` and at least
/// one have, and it needs a full-history, unfiltered fetch. Only there does a
/// have prove that the client holds that object's whole closure, which is
/// what makes a client-held object a sound delta base (frankengit-pazc).
pub(crate) const fn selected_fetch_write_profile(
    request: &fgit_wire::PackRequest,
) -> PackWriteProfile {
    let options = request.options;
    if !options.ofs_delta() {
        return PackWriteProfile::COMPRESSED_NO_DELTA_V1;
    }
    let whole_closure = request.filter.is_none()
        && request.shallows.is_empty()
        && request.deepen.is_none()
        && request.deepen_since.is_none()
        && request.deepen_not.is_empty();
    // V5: V4's plan and compression (frankengit-uf91) with delta candidates
    // bounded by body bytes, which bounds a streamed pack's memory
    // (frankengit-8xyq).
    if options.thin_pack() && whole_closure && !request.haves.is_empty() {
        PackWriteProfile::COMPRESSED_V5_THIN
    } else {
        PackWriteProfile::COMPRESSED_V5
    }
}

/// Have commits whose trees supply thin-pack bases, in the client's order.
const MAX_THIN_HAVE_COMMITS: usize = 4;
/// Tree objects read while pairing thin-pack bases; pairing stops there.
const MAX_THIN_TREE_READS: usize = 4096;

fn selected_pack_ids(
    source: &impl PermittedClosureTraversalSource,
    closure: &PermittedObjectClosure,
    client_wants: Option<&[GitOid]>,
    client_haves: &[GitOid],
    limits: &PackLimits,
) -> Result<Vec<GitOid>, NodePackMaterializationRefusal> {
    selected_pack_ids_and_held(source, closure, client_wants, client_haves, limits)
        .map(|(ids, _)| ids)
}

/// [`selected_pack_ids`] together with the set it subtracts: every object
/// reachable from the client's haves inside the permitted closure. That is the
/// only set a thin pack may name as a client-held base (frankengit-pazc).
fn selected_pack_ids_and_held(
    source: &impl PermittedClosureTraversalSource,
    closure: &PermittedObjectClosure,
    client_wants: Option<&[GitOid]>,
    client_haves: &[GitOid],
    limits: &PackLimits,
) -> Result<(Vec<GitOid>, BTreeSet<GitOid>), NodePackMaterializationRefusal> {
    selected_pack_ids_and_held_with_edge_limit(
        source,
        closure,
        client_wants,
        client_haves,
        limits,
        usize::try_from(limits.max_entries).unwrap_or(usize::MAX),
    )
}

/// [`selected_pack_ids_and_held`] with an explicit inspected-edge ceiling so
/// upload-pack selection honors the same `--upload-max-graph-edges` budget
/// that admitted the visible disclosure graph (frankengit-s1sk), while
/// preserving independent unique-node and frontier bounds from `limits`.
fn selected_pack_ids_and_held_with_edge_limit(
    source: &impl PermittedClosureTraversalSource,
    closure: &PermittedObjectClosure,
    client_wants: Option<&[GitOid]>,
    client_haves: &[GitOid],
    limits: &PackLimits,
    max_inspected_edges: usize,
) -> Result<(Vec<GitOid>, BTreeSet<GitOid>), NodePackMaterializationRefusal> {
    let mut traversal_limits = ClosureTraversalLimits::from(limits);
    traversal_limits.inspected_edges = max_inspected_edges;
    // `None` is the explicit local authority-materialization mode. `Some`,
    // including `Some(&[])`, is the wire mode: an empty client want set selects
    // nothing and must never be mistaken for authority permission to copy P.
    // Keep the direct mode as a borrow of P so it first checks the entry bound
    // without allocating a duplicate full closure.
    let included = match client_wants {
        None => None,
        Some(wants) => Some(reachable_within_permitted_closure_bounded(
            source,
            closure,
            wants,
            UnpermittedRootPolicy::RejectWant,
            limits,
            traversal_limits,
        )?),
    };
    let excluded = reachable_within_permitted_closure_bounded(
        source,
        closure,
        client_haves,
        UnpermittedRootPolicy::IgnoreHave,
        limits,
        traversal_limits,
    )?;

    let maximum = usize::try_from(limits.max_entries).unwrap_or(usize::MAX);
    let included = included.as_ref().unwrap_or_else(|| closure.objects());
    if included.len() > maximum {
        return Err(entry_limit_error(included.len(), limits).into());
    }
    let mut ids = Vec::new();
    ids.try_reserve_exact(included.len().min(maximum))
        .map_err(|_| {
            PackWriteError::from(PackError::AllocationFailed {
                requested: included.len().min(maximum),
            })
        })?;
    // A BTreeSet provides canonical object-ID order without walking every
    // permitted object when a tiny wanted closure sits inside a huge P.
    for &id in included {
        source
            .selection_checkpoint()
            .map_err(NodePackMaterializationRefusal::from)?;
        if excluded.contains(&id) {
            continue;
        }
        if ids.len() == maximum {
            return Err(entry_limit_error(ids.len().saturating_add(1), limits).into());
        }
        ids.push(id);
    }
    Ok((ids, excluded))
}

fn admission_immutable_key(
    namespace: &[u8],
    repository_id: RepositoryId,
    root: Digest,
) -> Result<ImmutableKey, KeyError> {
    let mut bytes = Vec::with_capacity(
        namespace.len() + repository_id.as_bytes().len() + size_of::<u16>() + root.bytes().len(),
    );
    bytes.extend_from_slice(namespace);
    bytes.extend_from_slice(repository_id.as_bytes());
    bytes.extend_from_slice(&root.algorithm().code_point().to_be_bytes());
    bytes.extend_from_slice(root.bytes().as_bytes());
    ImmutableKey::new(bytes)
}

/// Typed refusal from [`OneNode::bring_into_service_at_current_head`].
#[derive(Debug)]
pub enum BringIntoServiceRefusal {
    /// Authenticating the persisted authority head failed before service entry.
    Node(NodeRefusal),
    /// Advancing the cell readiness state machine at the observed generation failed.
    Cell(CellRefusal),
}

impl Display for BringIntoServiceRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Node(error) => Display::fmt(error, formatter),
            Self::Cell(error) => Display::fmt(error, formatter),
        }
    }
}

impl Error for BringIntoServiceRefusal {}

/// Typed refusal from the node assembly boundary.
#[derive(Debug)]
pub enum NodeRefusal {
    /// An empty filesystem root would make the storage target ambiguous.
    EmptyStorageRoot,
    /// A caller-selected worker count was outside this slice's finite profile.
    InvalidWorkerCount,
    /// The runtime could not establish its finite production profile.
    Runtime(Box<RuntimeRefusal>),
    /// Authority-head staging or initialization refused or was ambiguous.
    Authority(Box<fgit_authority::OutcomeFailure>),
    /// Durable canonical-admission staging or refresh refused.
    AdmissionMaterialization(Box<AdmissionMaterializationRefusal>),
    /// A non-initializing open found no canonical authority head.
    AuthorityHeadAbsent,
    /// Strictly read-only open refused because the authority database carries
    /// an unrecovered WAL/journal state that cannot be inspected without
    /// modifying sidecar files (`frankengit-doctor-damaged-store-00ziy`).
    AuthorityReadOnlyRecoveryRequired,
    /// A supplied authority materialization names another repository.
    RepositoryMismatch,
    /// A caller's explicit format expectation disagrees with the authenticated
    /// repository configuration.
    ObjectFormatMismatch {
        /// The canonical native Git object identity domain stored by the repository.
        stored: GitHashAlgorithm,
        /// The incompatible explicit expectation supplied to this node open.
        supplied: GitHashAlgorithm,
    },
    /// A caller addressed a superseded repository incarnation.
    RepositoryIncarnationMismatch {
        /// The incarnation named by the caller's stale location or token.
        expected: RepositoryIncarnationId,
        /// The incarnation the authenticated authority head currently selects.
        observed: RepositoryIncarnationId,
    },
    /// A creation attempt also carried an untrusted resolution input.
    ///
    /// Creation must mint or recover its canonical incarnation before it can
    /// resolve any caller-provided location, token, cache, or transport
    /// target. Accepting both on one path would let a stale reference select a
    /// namespace before the creation attempt establishes its authority.
    CreationWithResolutionInput,
    /// Keyed creation recovery cannot also select an initial branch.
    ///
    /// The creation-attempt record seals the parameters a retry is checked
    /// against, and the initial branch is not one of them. A retry with a
    /// different branch would therefore be silently absorbed instead of
    /// refused, so the combination is refused until the record carries it.
    CreationKeyWithInitialBranch,
    /// Keyed creation does not yet seal the agent-revocation bootstrap profile.
    /// Refuse before opening storage rather than recovering another profile.
    CreationKeyWithAgentRevocations,
    /// Canonical initial capability-revocation staging failed.
    AgentRevocationInitialization(Box<fgit_authority::CapabilityRevocationAuthorityFailure>),
    /// The operator-selected storage root cannot name the embedded database.
    StoragePathEncoding,
    /// The derived authority-head key was outside the bounded key vocabulary.
    HeadKey(Box<fgit_authority::KeyError>),
    /// A newly constructed durable authority unexpectedly held another head.
    HeadInitializationConflict,
    /// Authority initialization failed and its explicit worker cleanup failed too.
    AuthorityInitializationCleanup {
        /// The initialization failure observed before cleanup.
        initialization: Box<Self>,
        /// The failure while awaiting the authority worker's close.
        cleanup: Box<Self>,
    },
    /// A non-initializing open failed and then could not prove clean teardown.
    ExistingOpenCleanup {
        /// The refusal observed while opening or authenticating the head.
        opening: Box<Self>,
        /// The refusal while draining the partially opened node.
        cleanup: Box<Self>,
    },
    /// The local immutable object fabric refused the requested operation.
    Fabric(Box<StoreRefusal>),
    /// Opt-in cross-repository dedup pool verification or attachment refused.
    DedupPool(Box<fgit_object_fabric::DedupPoolRefusal>),
    /// Object bytes exceeded this node's configured storage bound.
    ObjectTooLarge { offered: u64, maximum: u64 },
    /// A platform-sized object length could not be represented canonically.
    ObjectLengthOverflow,
    /// Incoming SHA-1 object bytes triggered clean-room collision detection
    /// (`sha1dc`) and were refused fail-closed before object admission.
    Sha1CollisionDetected(Box<fgit_crypto::CollisionEvidence>),
    /// Resource custody could not issue the bounded placement grant.
    Resource(Box<ResourceError>),
    /// A storage effect failed to settle its obligation region.
    ResourceContainment,
    /// Failed workspace drain retains the node so its lease/worker can recover.
    WorkspaceShutdownBlocked(Box<WorkspaceShutdownBlocked>),
    /// Failed authority close retains the node and publication custody for retry.
    AuthorityShutdownBlocked(Box<AuthorityShutdownBlocked>),
    /// The node root did not quiesce within its bounded shutdown interval.
    RuntimeContainment,
    /// A publication's basis did not bind the store-authenticated current head.
    PublicationBasisUnbound,
    /// A fixed node identity handle failed its bounded representation.
    Identity(Box<fgit_resource::IdentityError>),
}

impl Display for NodeRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyStorageRoot => formatter.write_str("node storage root is empty"),
            Self::InvalidWorkerCount => formatter.write_str("node worker count must be non-zero"),
            Self::Runtime(error) => Display::fmt(error, formatter),
            Self::Authority(error) => Display::fmt(error, formatter),
            Self::AdmissionMaterialization(error) => Display::fmt(error, formatter),
            Self::AuthorityHeadAbsent => {
                formatter.write_str("node authority head is absent; run fg init before doctor")
            }
            Self::AuthorityReadOnlyRecoveryRequired => formatter.write_str(
                "read-only open refused: authority database has an unrecovered WAL/journal state \
                 that cannot be read without modifying sidecar files; no files were changed on \
                 disk (re-run with --allow-open-repair to permit open-time recovery)",
            ),
            Self::RepositoryMismatch => formatter
                .write_str("authority materialization does not belong to this node repository"),
            Self::ObjectFormatMismatch { stored, supplied } => write!(
                formatter,
                "caller requested {supplied} objects but authenticated repository configuration requires {stored}"
            ),
            Self::RepositoryIncarnationMismatch { expected, observed } => write!(
                formatter,
                "caller addressed repository incarnation {expected}, but the authenticated head selects {observed}"
            ),
            Self::CreationWithResolutionInput => formatter.write_str(
                "repository creation cannot also resolve a caller-provided incarnation input",
            ),
            Self::CreationKeyWithInitialBranch => formatter.write_str(
                "a creation idempotency key cannot be combined with an initial branch: \
                 the creation record does not seal the branch a retry would be checked against",
            ),
            Self::CreationKeyWithAgentRevocations => formatter.write_str(
                "a creation idempotency key cannot select agent revocations: the creation record does not seal that initialization profile",
            ),
            Self::AgentRevocationInitialization(error) => Display::fmt(error, formatter),
            Self::StoragePathEncoding => formatter.write_str(
                "node storage root cannot be represented as a UTF-8 embedded authority path",
            ),
            Self::HeadKey(error) => Display::fmt(error, formatter),
            Self::HeadInitializationConflict => {
                formatter.write_str("durable authority head conflicts during initialization")
            }
            Self::AuthorityInitializationCleanup {
                initialization,
                cleanup,
            } => write!(
                formatter,
                "authority initialization failed ({initialization}) and explicit cleanup failed ({cleanup})"
            ),
            Self::ExistingOpenCleanup { opening, cleanup } => write!(
                formatter,
                "non-initializing node open failed ({opening}) and explicit cleanup failed ({cleanup})"
            ),
            Self::Fabric(error) => Display::fmt(error, formatter),
            Self::DedupPool(error) => Display::fmt(error, formatter),
            Self::ObjectTooLarge { offered, maximum } => {
                write!(
                    formatter,
                    "object is {offered} bytes but node limit is {maximum}"
                )
            }
            Self::ObjectLengthOverflow => {
                formatter.write_str("object length exceeds canonical range")
            }
            Self::Sha1CollisionDetected(evidence) => write!(
                formatter,
                "SHA-1 collision attack detected at block {}: {}",
                evidence.block_index, evidence.detail
            ),
            Self::Resource(error) => Display::fmt(error, formatter),
            Self::ResourceContainment => {
                formatter.write_str("object placement region did not reach quiescence")
            }
            Self::WorkspaceShutdownBlocked(blocked) => write!(
                formatter,
                "workspace shutdown blocked; node retained: {}",
                blocked.cause()
            ),
            Self::AuthorityShutdownBlocked(blocked) => write!(
                formatter,
                "authority shutdown blocked; node retained: {}",
                blocked.cause()
            ),
            Self::RuntimeContainment => {
                formatter.write_str("node runtime did not reach quiescence during shutdown")
            }
            Self::PublicationBasisUnbound => formatter
                .write_str("publication basis does not bind the store-authenticated current head"),
            Self::Identity(error) => Display::fmt(error, formatter),
        }
    }
}

impl Error for NodeRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Runtime(error) => Some(error.as_ref()),
            Self::Authority(error) => Some(error.as_ref()),
            Self::AgentRevocationInitialization(error) => Some(error.as_ref()),
            Self::AdmissionMaterialization(error) => Some(error.as_ref()),
            Self::HeadKey(error) => Some(error.as_ref()),
            Self::AuthorityInitializationCleanup { initialization, .. } => Some(initialization),
            Self::ExistingOpenCleanup { opening, .. } => Some(opening),
            Self::Fabric(error) => Some(error.as_ref()),
            Self::DedupPool(error) => Some(error.as_ref()),
            Self::Resource(error) => Some(error.as_ref()),
            Self::WorkspaceShutdownBlocked(blocked) => Some(blocked.cause()),
            Self::AuthorityShutdownBlocked(blocked) => Some(blocked.cause()),
            Self::Identity(error) => Some(error.as_ref()),
            Self::EmptyStorageRoot
            | Self::InvalidWorkerCount
            | Self::AuthorityHeadAbsent
            | Self::AuthorityReadOnlyRecoveryRequired
            | Self::RepositoryMismatch
            | Self::ObjectFormatMismatch { .. }
            | Self::RepositoryIncarnationMismatch { .. }
            | Self::CreationWithResolutionInput
            | Self::CreationKeyWithInitialBranch
            | Self::CreationKeyWithAgentRevocations
            | Self::HeadInitializationConflict
            | Self::StoragePathEncoding
            | Self::ObjectTooLarge { .. }
            | Self::ObjectLengthOverflow
            | Self::Sha1CollisionDetected(_)
            | Self::ResourceContainment
            | Self::PublicationBasisUnbound
            | Self::RuntimeContainment => None,
        }
    }
}

impl From<RuntimeRefusal> for NodeRefusal {
    fn from(value: RuntimeRefusal) -> Self {
        Self::Runtime(Box::new(value))
    }
}

impl From<fgit_authority::OutcomeFailure> for NodeRefusal {
    fn from(value: fgit_authority::OutcomeFailure) -> Self {
        Self::Authority(Box::new(value))
    }
}

impl From<fgit_authority::CapabilityRevocationAuthorityFailure> for NodeRefusal {
    fn from(value: fgit_authority::CapabilityRevocationAuthorityFailure) -> Self {
        Self::AgentRevocationInitialization(Box::new(value))
    }
}

impl From<AdmissionMaterializationRefusal> for NodeRefusal {
    fn from(value: AdmissionMaterializationRefusal) -> Self {
        Self::AdmissionMaterialization(Box::new(value))
    }
}

impl From<fgit_authority::KeyError> for NodeRefusal {
    fn from(value: fgit_authority::KeyError) -> Self {
        Self::HeadKey(Box::new(value))
    }
}

impl From<StoreRefusal> for NodeRefusal {
    fn from(value: StoreRefusal) -> Self {
        Self::Fabric(Box::new(value))
    }
}

impl From<ResourceError> for NodeRefusal {
    fn from(value: ResourceError) -> Self {
        Self::Resource(Box::new(value))
    }
}

impl From<fgit_resource::IdentityError> for NodeRefusal {
    fn from(value: fgit_resource::IdentityError) -> Self {
        Self::Identity(Box::new(value))
    }
}

/// Typed refusal while converting a verified local Git directory into a
/// durable source-import decision.
///
/// The variants preserve the boundary that produced the failure: source
/// staging is not admission, source-import validation is not authority
/// publication, and an infrastructure failure while driving the async
/// admission core does not become a terminal source-import decision.
#[derive(Debug)]
pub enum NodeSourceImportRefusal {
    /// The caller's retry key cannot name one stable seal identity.
    Idempotency(Box<fgit_authority::IdentityRefusal>),
    /// The local source could not be verified and staged as immutable objects.
    Staging(Box<LooseGitImportRefusal>),
    /// The bounded staging profile produced an object count outside the
    /// canonical source-import receipt vocabulary.
    ObjectCountOutOfRange { count: usize },
    /// The immutable closure body could not derive its canonical commitment.
    ClosureRoot(RefusalCode),
    /// The staged refs and closure did not form an admissible source import.
    Validation(RefusalCode),
    /// The shared async admission driver could not publish or resolve a
    /// terminal outcome.
    Admission(Box<AdmissionError>),
    /// The cell's state does not admit taking work in at all.
    ///
    /// The source-import twin of [`NodeReceiveTransportRefusal::CellState`],
    /// raised BEFORE the local source is read, so a cell nobody brought into
    /// service never stages objects nothing downstream could publish.
    CellState(CellRefusal),
}

impl Display for NodeSourceImportRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Idempotency(error) => Display::fmt(error, formatter),
            Self::Staging(error) => Display::fmt(error, formatter),
            Self::ObjectCountOutOfRange { count } => write!(
                formatter,
                "source import object count {count} exceeds the receipt vocabulary"
            ),
            Self::ClosureRoot(code) => {
                write!(
                    formatter,
                    "cannot derive source-import closure root: {code:?}"
                )
            }
            Self::Validation(code) => {
                write!(formatter, "source import validation refused: {code:?}")
            }
            Self::Admission(error) => Display::fmt(error, formatter),
            Self::CellState(refusal) => Display::fmt(refusal, formatter),
        }
    }
}

impl Error for NodeSourceImportRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Idempotency(error) => Some(error.as_ref()),
            Self::Staging(error) => Some(error.as_ref()),
            Self::Admission(error) => Some(error.as_ref()),
            // `CellState` carries a STATE, not a failure beneath: nothing went
            // wrong under it, the cell simply is not in a state that admits the
            // operation. Same reasoning as the receive-transport twin.
            Self::ObjectCountOutOfRange { .. }
            | Self::ClosureRoot(_)
            | Self::Validation(_)
            | Self::CellState(_) => None,
        }
    }
}

mod ref_write_scope;

/// Authenticated client identity carried by the receive transport boundary.
///
/// The authentication boundary supplies the identity and optional write ceiling.
/// In particular, the
/// idempotency key is a client retry identity; it is never derived from a
/// receive request, connection identifier, or other mutable transport data.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedReceiveSession {
    principal_id: PrincipalId,
    client_idempotency_key: IdempotencyKey,
    authentication: AdmissionAuthentication,
    agent_deadline: Option<std::time::Instant>,
    ref_write_scope: Option<Arc<ref_write_scope::RefWriteScope>>,
    capacity_storage_account: Option<PrincipalId>,
}

impl AuthenticatedReceiveSession {
    /// Forms an operator-asserted session. Supplying a principal alone does not
    /// establish that the node verified a remote credential.
    #[must_use]
    pub const fn new(principal_id: PrincipalId, client_idempotency_key: IdempotencyKey) -> Self {
        Self {
            principal_id,
            client_idempotency_key,
            authentication: AdmissionAuthentication::OperatorAssertion,
            agent_deadline: None,
            ref_write_scope: None,
            capacity_storage_account: None,
        }
    }

    /// Attach the canonical repository owner resolved by the listener's
    /// identity authority for capacity-quota accounting (`frankengit-epic-zy8q.38`).
    #[must_use]
    pub const fn with_capacity_storage_account(mut self, account: Option<PrincipalId>) -> Self {
        self.capacity_storage_account = account;
        self
    }

    /// Canonical repository owner resolved at the transport boundary, if any.
    #[must_use]
    pub const fn capacity_storage_account(&self) -> Option<PrincipalId> {
        self.capacity_storage_account
    }

    /// Attach a verifier's result at the node-owned transport boundary.
    #[must_use]
    pub(crate) const fn with_authentication(
        mut self,
        authentication: AdmissionAuthentication,
    ) -> Self {
        self.authentication = authentication;
        self
    }

    /// The recorded method establishes no principal kind or membership facts.
    #[must_use]
    pub const fn authentication(&self) -> AdmissionAuthentication {
        self.authentication
    }

    pub(crate) const fn with_agent_deadline(
        mut self,
        deadline: Option<std::time::Instant>,
    ) -> Self {
        self.agent_deadline = deadline;
        self
    }

    /// Narrow the existing authentication boundary's code-write grant. This is
    /// transport-selected authority, never a field in an untrusted command.
    pub(crate) fn with_ref_write_scope(
        mut self,
        scope: Option<Arc<ref_write_scope::RefWriteScope>>,
    ) -> Self {
        self.ref_write_scope = scope;
        self
    }

    /// Whether authentication permits writing this exact reference. Reads and
    /// metadata grants remain independent; ordinary publication policy applies.
    pub(crate) fn permits_ref_write(&self, reference: &RefName) -> bool {
        self.permits_ref_write_bytes(reference.as_bytes())
    }

    /// Wire receive names have already passed the native ref grammar. Inspect
    /// their exact bytes without allocating one replacement name per command.
    pub(crate) fn permits_ref_write_bytes(&self, reference: &[u8]) -> bool {
        self.ref_write_scope
            .as_ref()
            .is_none_or(|scope| scope.permits(reference))
    }

    /// Returns the principal authenticated for this transport session.
    #[must_use]
    pub const fn principal_id(&self) -> PrincipalId {
        self.principal_id
    }

    /// Returns the client-supplied retry identity bound to this session.
    #[must_use]
    pub const fn client_idempotency_key(&self) -> &IdempotencyKey {
        &self.client_idempotency_key
    }
}

/// Authentication state exposed by the loopback receive transport.
///
/// The anonymous form exists so a transport adapter can refuse it explicitly;
/// it cannot be converted into an admission context.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LoopbackReceiveSession {
    /// A session whose principal and retry key came from authentication.
    Authenticated(AuthenticatedReceiveSession),
    /// A connection that has not authenticated a principal.
    Anonymous,
}

impl LoopbackReceiveSession {
    /// Creates an authenticated loopback session from caller-authenticated data.
    #[must_use]
    pub const fn authenticated(
        principal_id: PrincipalId,
        client_idempotency_key: IdempotencyKey,
    ) -> Self {
        Self::Authenticated(AuthenticatedReceiveSession::new(
            principal_id,
            client_idempotency_key,
        ))
    }

    /// Creates an anonymous session that the mutation transport will refuse.
    #[must_use]
    pub const fn anonymous() -> Self {
        Self::Anonymous
    }

    #[must_use]
    pub const fn authenticated_session(&self) -> Option<&AuthenticatedReceiveSession> {
        match self {
            Self::Authenticated(session) => Some(session),
            Self::Anonymous => None,
        }
    }
}

/// Abuse-skeleton state for the push surface (plan 36.6): a per-principal
/// sliding-window rate limit with reversible containment. Containment never
/// destroys data and expires on its own; the moderation record for audit is
/// emitted by the caller that applies the verdict.
pub(crate) struct PushQuota {
    limit: fgit_resource::quota::abuse::RateLimit,
    windows: Mutex<BTreeMap<PrincipalId, fgit_resource::quota::abuse::RateWindow>>,
}

impl std::fmt::Debug for PushQuota {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Windows are live counters, not identity: summarize rather than
        // dump per-principal state into refusal diagnostics.
        let tracked = self.windows.lock().map(|w| w.len()).unwrap_or(0);
        formatter
            .debug_struct("PushQuota")
            .field("max_events", &self.limit.max_events)
            .field("window_secs", &self.limit.window.as_secs())
            .field("tracked_principals", &tracked)
            .finish()
    }
}

/// The operator's receive envelope, narrowed to the shared session and
/// per-transaction limits while preserving any stricter operator limits.
///
/// The wire parser and the seal bound push options independently
/// (`ReceiveLimits` allows 4,096-byte options, `fgit_authority::PushOption`
/// 1,024). Without this narrowing an option between the two would be parsed
/// and its pack read, only for sealing to refuse it after quarantine. Every
/// receive transport reads the node's one envelope, so the narrowing happens
/// once, here. Non-atomic sessions bind their complete semantics through the
/// versioned receive-session carrier. Atomic requests still fit one seal and
/// are refused at their narrower count before their PACK body is retained.
/// Delta-reconstruction work one receive may spend under an expanded
/// envelope of `expanded_bytes` (frankengit-88fk): twice the expanded content,
/// which bounds every base and result a delta is charged, plus one unit per
/// pack entry. At the 128 MiB default envelope this is just above the
/// wire-crate default of 256 MiB.
const fn receive_delta_work_limit(expanded_bytes: usize, max_entries: u32) -> usize {
    expanded_bytes
        .saturating_mul(2)
        .saturating_add(max_entries as usize)
}

fn sealable_receive_limits(mut limits: ReceiveLimits) -> ReceiveLimits {
    limits.max_commands = limits
        .max_commands
        .min(fgit_admission::MAX_RECEIVE_SESSION_COMMANDS);
    limits.max_atomic_commands = limits
        .max_atomic_commands
        .min(fgit_admission::MAX_ADMISSION_COMMANDS);
    limits.max_push_options = limits
        .max_push_options
        .min(fgit_authority::MAX_PUSH_OPTIONS);
    limits.max_push_option_bytes = limits
        .max_push_option_bytes
        .min(fgit_authority::MAX_PUSH_OPTION_BYTES);
    limits
}

impl Default for PushQuota {
    /// Deliberately conservative operator default: 120 pushes per principal
    /// per minute. Tuning belongs to configuration, which arrives through
    /// the same review path as every other named profile input.
    fn default() -> Self {
        Self {
            limit: fgit_resource::quota::abuse::RateLimit {
                max_events: 120,
                window: Duration::from_secs(60),
            },
            windows: Mutex::new(BTreeMap::new()),
        }
    }
}

impl PushQuota {
    /// Conservative read-side operator default: 1,200 read requests per
    /// principal per minute (20 req/s), separate from the 120/min push quota
    /// so bulk authenticated browsing remains bounded without tripping push
    /// containment (`frankengit-sbmj`).
    pub(crate) const fn source_read_default() -> Self {
        Self {
            limit: fgit_resource::quota::abuse::RateLimit {
                max_events: 1_200,
                window: Duration::from_secs(60),
            },
            windows: Mutex::new(BTreeMap::new()),
        }
    }

    fn evaluate(&self, principal: &PrincipalId) -> Result<(), NodeReceiveTransportRefusal> {
        let now = std::time::Instant::now();
        let mut windows = self.windows.lock().expect("push quota mutex");
        match fgit_resource::quota::abuse::evaluate_push(
            &self.limit,
            windows.entry(*principal).or_default(),
            &fgit_resource::quota::fairness::FairnessKey {
                tenant: TenantId::from_bytes([0; 16]),
                principal: *principal,
            },
            now,
        ) {
            fgit_resource::quota::abuse::PushVerdict::Admitted => Ok(()),
            fgit_resource::quota::abuse::PushVerdict::Contain { containment } => {
                Err(NodeReceiveTransportRefusal::QuotaContained {
                    code: containment.reason.code(),
                    expires_secs: containment.expires.as_secs(),
                })
            }
        }
    }
}

#[derive(Debug)]
pub enum NodeReceiveTransportRefusal {
    /// The transport supplied no authenticated principal or client retry key.
    Unauthenticated,
    /// The authenticated principal exceeded its push rate limit (plan 36.6).
    ///
    /// Reversible containment: the containment expires on its own and no
    /// offered bytes were retained. `code` is the stable machine code for
    /// event streams; `expires_secs` advises when to retry.
    QuotaContained {
        /// Stable machine code for the containment reason.
        code: &'static str,
        /// Advised wait, in seconds.
        expires_secs: u64,
    },
    /// The complete push reached its pack trailer, but the independently
    /// bounded server-processing phase exhausted its wall-clock budget.
    ///
    /// `source` preserves the canonical admission result at the cancellation
    /// boundary, including an ambiguous post-transmission authority outcome;
    /// this wrapper must never downgrade that state to proof of non-commit.
    ReceiveProcessingDeadlineExceeded {
        /// The finite operator-selected server-processing budget.
        timeout: GitDaemonReceiveProcessingTimeout,
        /// The precise refusal returned when cancellation became observable.
        source: Box<Self>,
    },
    /// The authenticated request was refused by canonical admission.
    Admission(Box<AdmissionError>),
    /// The cell's state does not admit taking receive work in at all.
    ///
    /// Raised BEFORE intake, so a cell that cannot stage never quarantines
    /// bytes nothing downstream could use.
    CellState(CellRefusal),
    /// The work was quarantined and validated, and publication was refused
    /// because the cell is staging-only.
    ///
    /// §22.6's middle isolation response, and deliberately NOT an error about
    /// the work: the bytes are staged and intact. §5.4 keeps staged and visible
    /// distinct, and this is the refusal that holds the line between them, so a
    /// caller can retry publication once the cell is serving instead of
    /// re-sending a pack that already arrived.
    StagedWithoutPublication {
        /// The state observed when publication was attempted.
        state: CellState,
    },
    /// Joint foreground/repair/checkpoint/outbox service-floor budget refused
    /// or cancelled admission before canonical state or external delivery was touched.
    JointBudget(fgit_resource::JointBudgetRefusal),
    /// Per-account hard capacity cap refused admission (`frankengit-epic-zy8q.38`).
    CapacityCapExceeded(Box<capacity_quota::CapacityCapRefusal>),
}

impl Display for NodeReceiveTransportRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthenticated => {
                formatter.write_str("receive transport did not authenticate a principal")
            }
            Self::QuotaContained { code, expires_secs } => write!(
                formatter,
                "push rate limit exceeded ({code}); contained reversibly, retry after {expires_secs}s"
            ),
            Self::ReceiveProcessingDeadlineExceeded { timeout, source } => write!(
                formatter,
                "git-daemon receive processing deadline exceeded after {:?}: {source}",
                timeout.duration()
            ),
            Self::Admission(error) => Display::fmt(error, formatter),
            Self::CellState(refusal) => Display::fmt(refusal, formatter),
            Self::StagedWithoutPublication { state } => write!(
                formatter,
                "a cell in {state} staged the work and refused to publish it"
            ),
            Self::JointBudget(refusal) => Display::fmt(refusal, formatter),
            Self::CapacityCapExceeded(refusal) => Display::fmt(refusal, formatter),
        }
    }
}

impl Error for NodeReceiveTransportRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            // These carry a cause that is a STATE, not an error: there is no
            // underlying failure to chain to. `CellRefusal` does implement
            // Error, but reporting it as the `source` of a staging refusal
            // would suggest something went wrong beneath, when the cell simply
            // is not in a state that admits the operation.
            Self::Unauthenticated
            | Self::QuotaContained { .. }
            | Self::CellState(_)
            | Self::StagedWithoutPublication { .. } => None,
            Self::ReceiveProcessingDeadlineExceeded { source, .. } => Some(source.as_ref()),
            Self::Admission(error) => Some(error.as_ref()),
            Self::JointBudget(refusal) => Some(refusal),
            Self::CapacityCapExceeded(refusal) => Some(refusal.as_ref()),
        }
    }
}

/// A repository path accepted by the git-daemon transport boundary.
///
/// This is an opaque authority lookup key, never a filesystem path.  The
/// daemon grammar requires an absolute slash-prefixed path, while the path
/// validator rejects empty, dot, parent, and control-byte components before a
/// future authority-backed resolver sees it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GitDaemonRepositoryPath(Vec<u8>);

impl GitDaemonRepositoryPath {
    /// Returns the exact wire bytes of the validated authority lookup key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn parse(path: &[u8]) -> Result<Self, GitDaemonTransportRefusal> {
        if path.is_empty() {
            return Err(GitDaemonTransportRefusal::InvalidRepositoryPath {
                reason: GitDaemonPathRefusal::Empty,
            });
        }
        if !path.starts_with(b"/") {
            return Err(GitDaemonTransportRefusal::InvalidRepositoryPath {
                reason: GitDaemonPathRefusal::NotAbsolute,
            });
        }
        for component in path[1..].split(|byte| *byte == b'/') {
            if component.is_empty() {
                return Err(GitDaemonTransportRefusal::InvalidRepositoryPath {
                    reason: GitDaemonPathRefusal::EmptyComponent,
                });
            }
            if component == b"." {
                return Err(GitDaemonTransportRefusal::InvalidRepositoryPath {
                    reason: GitDaemonPathRefusal::DotComponent,
                });
            }
            if component == b".." {
                return Err(GitDaemonTransportRefusal::InvalidRepositoryPath {
                    reason: GitDaemonPathRefusal::ParentComponent,
                });
            }
            if component.iter().any(|byte| byte.is_ascii_control()) {
                return Err(GitDaemonTransportRefusal::InvalidRepositoryPath {
                    reason: GitDaemonPathRefusal::ControlByte,
                });
            }
        }
        Ok(Self(path.to_vec()))
    }
}

/// Why a git-daemon repository lookup key was refused before authority lookup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GitDaemonPathRefusal {
    /// The service request did not name a repository.
    Empty,
    /// Git-daemon requires the repository name to begin with `/`.
    NotAbsolute,
    /// A repeated slash or trailing slash created an empty path component.
    EmptyComponent,
    /// A `.` component would admit an alternate spelling of the same key.
    DotComponent,
    /// A `..` component could be interpreted as a filesystem traversal.
    ParentComponent,
    /// A path component included an ASCII control byte.
    ControlByte,
}

impl Display for GitDaemonPathRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("repository path is empty"),
            Self::NotAbsolute => formatter.write_str("repository path is not absolute"),
            Self::EmptyComponent => formatter.write_str("repository path has an empty component"),
            Self::DotComponent => formatter.write_str("repository path has a dot component"),
            Self::ParentComponent => formatter.write_str("repository path has a parent component"),
            Self::ControlByte => formatter.write_str("repository path has a control byte"),
        }
    }
}

impl Error for GitDaemonPathRefusal {}

/// Which git-daemon service one accepted greeting selected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GitDaemonService {
    /// `git-upload-pack` at the negotiated protocol version.
    UploadPack(UploadPackVersion),
    /// `git-receive-pack`, always the v0/v1 advertisement shape.
    ///
    /// A `version=2` greeting parameter is deliberately ignored rather than
    /// refused: upstream `receive-pack` knows no protocol v2, answers such a
    /// client with the v0 advertisement, and the client proceeds. Mirroring
    /// that keeps ordinary `git push` working under `protocol.version=2`
    /// without inventing a fictional v2 push.
    ReceivePack,
}

/// The parsed git-daemon opening request for the supported service lanes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GitDaemonRequest {
    repository_path: GitDaemonRepositoryPath,
    service: GitDaemonService,
}

/// A finite wall-clock budget for a git-daemon network phase.
///
/// The value is an absolute session budget, not a per-read idle interval: a
/// peer that drips one byte before each socket timeout still reaches the same
/// deadline.  It is part of the node configuration so a deployment chooses
/// its compatibility/resource profile explicitly rather than inheriting an
/// unbounded socket default.
/// Receive-pack uses separate ingress and terminal-response phases; processing
/// between them has its own [`GitDaemonReceiveProcessingTimeout`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GitDaemonSessionTimeout(Duration);

impl GitDaemonSessionTimeout {
    /// Bounded default profile for one complete embedded transfer.
    ///
    /// The selected-pack encoder is charged to the finite Transfer class. The
    /// daemon's outer session envelope must not expire first while that same
    /// maximum-size transfer is being materialized, because a v0/v1 raw-pack
    /// client cannot distinguish a deadline EOF from a corrupt pack. Explicit
    /// deployments can still select a narrower profile through
    /// [`NodeConfig::with_git_daemon_session_timeout`].
    pub const DEFAULT: Self = Self(Duration::from_secs(300));

    /// Constructs a non-zero session budget.
    pub const fn try_new(timeout: Duration) -> Result<Self, GitDaemonSessionTimeoutRefusal> {
        if timeout.is_zero() {
            return Err(GitDaemonSessionTimeoutRefusal::Zero);
        }
        Ok(Self(timeout))
    }

    /// Returns the configured session budget.
    #[must_use]
    pub const fn duration(self) -> Duration {
        self.0
    }
}

/// Why a git-daemon session budget could not be configured.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GitDaemonSessionTimeoutRefusal {
    /// A zero duration cannot bound an I/O operation.
    Zero,
}

impl Display for GitDaemonSessionTimeoutRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Zero => formatter.write_str("git-daemon session timeout must be non-zero"),
        }
    }
}

impl Error for GitDaemonSessionTimeoutRefusal {}

/// A finite wall-clock budget for server-side processing after a receive-pack
/// client has supplied a complete command section and pack trailer.
///
/// This budget starts at the server-work boundary, not at connection accept.
/// Keeping it distinct from [`GitDaemonSessionTimeout`] prevents a slow but
/// still-admissible upload from consuming the time reserved for quarantine,
/// delta resolution, policy evaluation, and authority publication. The two
/// limits remain independently finite and operator-selected; no untrusted pack
/// declaration can enlarge either one automatically. Writer-capacity waits and
/// native database work share its remaining time; they do not restart it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GitDaemonReceiveProcessingTimeout(Duration);

impl GitDaemonReceiveProcessingTimeout {
    /// Bounded default for one complete receive-pack processing phase.
    pub const DEFAULT: Self = Self(Duration::from_secs(300));

    /// Constructs a non-zero receive processing budget.
    pub const fn try_new(
        timeout: Duration,
    ) -> Result<Self, GitDaemonReceiveProcessingTimeoutRefusal> {
        if timeout.is_zero() {
            return Err(GitDaemonReceiveProcessingTimeoutRefusal::Zero);
        }
        Ok(Self(timeout))
    }

    /// Returns the configured processing budget.
    #[must_use]
    pub const fn duration(self) -> Duration {
        self.0
    }
}

/// Why a receive-pack server-processing budget could not be configured.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GitDaemonReceiveProcessingTimeoutRefusal {
    /// A zero duration cannot bound server-side receive work.
    Zero,
}

impl Display for GitDaemonReceiveProcessingTimeoutRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Zero => {
                formatter.write_str("git-daemon receive processing timeout must be non-zero")
            }
        }
    }
}

impl Error for GitDaemonReceiveProcessingTimeoutRefusal {}

/// Work-proportional extension of one git-daemon session envelope.
///
/// The session budget is `base + min(work_bytes * per_byte, max_extension)`.
/// Work counts received client bytes and the exact expanded bytes of an
/// upload selection that passed disclosure, filtering, and pack limits. A
/// repeated selection does not accumulate credit. A fixed deadline caps a large first push
/// at whatever the host's seal throughput happens to be (frankengit-asb8), so
/// the ingress envelope instead charges time against admitted work: holding a
/// push's ingress open past the base requires having delivered
/// `(elapsed - base) / per_byte` bytes, which is a sustained minimum-rate
/// policy rather than an idle-timeout loophole.  The hard `max_extension`
/// ceiling keeps the envelope finite regardless of admitted bytes.
///
/// A zero `per_byte` selects the flat envelope: the session is bounded by the
/// base timeout alone, exactly as before this knob existed.  The compatibility
/// default scales, so large pushes and selected clone/fetch work are bounded
/// by their admitted size instead of one fixed 300 s value.
///
/// During upload disclosure, each completed typed blob header earns 1024
/// times the byte rate on the Database clock only. At the default that is
/// 975,872 ns per header (at least 1,025 headers/s for header-only progress
/// past the base). Verified payloads and header work share one extension cap.
/// Neither the transfer clock nor the payload counter includes this quantum.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GitDaemonSessionWorkScaling {
    per_byte: Duration,
    max_extension: Duration,
}

impl GitDaemonSessionWorkScaling {
    /// Default scaling profile: about one additional second per admitted MiB
    /// (exactly 953 ns per byte), capped one hour past the base timeout.
    ///
    /// The observed release-node seal throughput for a large first push is
    /// ~9 MB/s inflated (frankengit-rpqx verification), so this rate funds
    /// admission work roughly nine times over while still refusing a peer
    /// that sustains less than ~1 MiB/s of delivered request bytes.
    pub const DEFAULT: Self = Self {
        per_byte: Duration::from_nanos(953),
        max_extension: Duration::from_secs(3600),
    };

    /// The flat envelope: admitted bytes buy no additional time.
    pub const FLAT: Self = Self {
        per_byte: Duration::ZERO,
        max_extension: Duration::ZERO,
    };

    /// Constructs a scaling profile. A zero `per_byte` is a deliberate flat
    /// envelope and must then carry a zero `max_extension`: a ceiling no rate
    /// can ever reach is a configuration contradiction, not a policy.
    pub const fn try_new(
        per_byte: Duration,
        max_extension: Duration,
    ) -> Result<Self, GitDaemonSessionWorkScalingRefusal> {
        if per_byte.is_zero() && !max_extension.is_zero() {
            return Err(GitDaemonSessionWorkScalingRefusal::ZeroRateWithExtension);
        }
        Ok(Self {
            per_byte,
            max_extension,
        })
    }

    /// The per-admitted-byte allowance.
    #[must_use]
    pub const fn per_byte(self) -> Duration {
        self.per_byte
    }

    /// The hard ceiling on the earned extension past the base timeout.
    #[must_use]
    pub const fn max_extension(self) -> Duration {
        self.max_extension
    }

    /// The extension earned by `admitted_bytes`, clamped to the hard ceiling.
    fn extension(self, admitted_bytes: u64) -> Duration {
        let earned = u128::from(admitted_bytes).saturating_mul(self.per_byte.as_nanos());
        let capped = earned.min(self.max_extension.as_nanos());
        let capped = capped.min(u128::from(u64::MAX));
        Duration::from_nanos(capped as u64)
    }

    /// [`Self::extension`] together with time that is given back, under the
    /// one hard ceiling. A flat envelope gives nothing back.
    fn extension_with(self, admitted_bytes: u64, given_back: Duration) -> Duration {
        self.extension(admitted_bytes)
            .saturating_add(given_back)
            .min(self.max_extension)
    }
}

/// Why a git-daemon session work-scaling profile is not admissible.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GitDaemonSessionWorkScalingRefusal {
    /// A zero per-byte rate with a non-zero extension ceiling names an
    /// unreachable ceiling: no amount of admitted work could ever earn it.
    ZeroRateWithExtension,
}

impl Display for GitDaemonSessionWorkScalingRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroRateWithExtension => formatter.write_str(
                "git-daemon session scaling with a zero per-byte rate must carry a zero extension ceiling",
            ),
        }
    }
}

impl Error for GitDaemonSessionWorkScalingRefusal {}

/// Explicit bounds for one node-owned legacy git-daemon service run.
///
/// The listener stops accepting after `max_sessions` connections, then drains
/// every child it already admitted. `max_in_flight` is independent from the
/// runtime blocking-pool limit: it is the protocol-facing admission ceiling
/// that prevents a client flood from turning the daemon into an unbounded set
/// of authenticated-head reads and pack planners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GitDaemonServerLimits {
    max_sessions: usize,
    max_in_flight: usize,
}

impl GitDaemonServerLimits {
    /// The one-session compatibility profile for callers that omit explicit
    /// service bounds. Multi-session serving is opt-in at the CLI boundary so
    /// existing one-session operational scripts retain their exact lifecycle.
    pub const DEFAULT: Self = Self {
        max_sessions: 1,
        max_in_flight: 1,
    };

    /// Creates a non-zero bounded daemon profile.
    pub const fn try_new(
        max_sessions: usize,
        max_in_flight: usize,
    ) -> Result<Self, GitDaemonServerLimitRefusal> {
        if max_sessions == 0 {
            return Err(GitDaemonServerLimitRefusal::ZeroSessionLimit);
        }
        if max_in_flight == 0 {
            return Err(GitDaemonServerLimitRefusal::ZeroInFlightLimit);
        }
        Ok(Self {
            max_sessions,
            max_in_flight,
        })
    }

    /// The total accepted-session budget before the listener begins draining.
    #[must_use]
    pub const fn max_sessions(self) -> usize {
        self.max_sessions
    }

    /// The maximum number of simultaneously admitted sessions.
    #[must_use]
    pub const fn max_in_flight(self) -> usize {
        self.max_in_flight
    }
}

/// Why a git-daemon service budget is not admissible.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GitDaemonServerLimitRefusal {
    /// An empty service run would be a lifecycle no-op rather than a bound.
    ZeroSessionLimit,
    /// No connection could ever be admitted under a zero concurrency limit.
    ZeroInFlightLimit,
}

impl Display for GitDaemonServerLimitRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroSessionLimit => {
                formatter.write_str("git-daemon session limit must be non-zero")
            }
            Self::ZeroInFlightLimit => {
                formatter.write_str("git-daemon in-flight session limit must be non-zero")
            }
        }
    }
}

impl Error for GitDaemonServerLimitRefusal {}

/// Drained receipt for one bounded node-owned git-daemon service run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GitDaemonServerReceipt {
    accepted_sessions: usize,
    completed_sessions: usize,
    refused_sessions: usize,
}

impl GitDaemonServerReceipt {
    /// Number of connections admitted beneath the configured session budget.
    #[must_use]
    pub const fn accepted_sessions(self) -> usize {
        self.accepted_sessions
    }

    /// Number of admitted sessions that reached a complete upload-pack outcome.
    #[must_use]
    pub const fn completed_sessions(self) -> usize {
        self.completed_sessions
    }

    /// Number of admitted sessions that ended in a typed refusal or node-open failure.
    #[must_use]
    pub const fn refused_sessions(self) -> usize {
        self.refused_sessions
    }
}

/// Failure while accepting or scheduling a bounded git-daemon service run.
#[derive(Debug)]
pub enum NodeGitDaemonServerRefusal {
    /// The caller supplied an empty service bound.
    Limits(GitDaemonServerLimitRefusal),
    /// The listener could not accept another connection before the run ended.
    Accept(Box<GitDaemonTransportRefusal>),
    /// The owned runtime stopped admitting bounded blocking children.
    Runtime(RuntimeRefusal),
    /// A submitted child did not report completion after every retained task
    /// handle was drained. Returning a receipt here would falsely claim that
    /// node shutdown cannot race an outstanding session.
    DrainIncomplete {
        /// Sessions still marked active after retained child handles drained.
        active_sessions: usize,
    },
}

impl Display for NodeGitDaemonServerRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Limits(refusal) => Display::fmt(refusal, formatter),
            Self::Accept(refusal) => Display::fmt(refusal, formatter),
            Self::Runtime(refusal) => Display::fmt(refusal, formatter),
            Self::DrainIncomplete { active_sessions } => write!(
                formatter,
                "git-daemon service drain left {active_sessions} active session(s)"
            ),
        }
    }
}

impl Error for NodeGitDaemonServerRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Limits(refusal) => Some(refusal),
            Self::Accept(refusal) => Some(refusal.as_ref()),
            Self::Runtime(refusal) => Some(refusal),
            Self::DrainIncomplete { .. } => None,
        }
    }
}

/// Elapsed-time accounting for one accepted git-daemon connection.
///
/// The deadline is shared by the read and write halves. Each socket operation
/// installs only the remaining duration, so a peer cannot turn an idle timeout
/// into an unbounded session by periodically sending a single byte. The budget
/// itself scales with admitted client bytes and a preflighted upload selection
/// (see [`GitDaemonSessionWorkScaling`]). A clone's small negotiation request
/// therefore does not confine a large selected pack to the base timeout.
///
/// Receive processing and the terminal report each select a fresh finite
/// deadline after ingress completes. Neither reopens this ingress clock.
#[derive(Clone, Debug)]
struct GitDaemonSessionDeadline {
    started: Instant,
    timeout: GitDaemonSessionTimeout,
    scaling: GitDaemonSessionWorkScaling,
    shared: Arc<GitDaemonSessionDeadlineShared>,
}

/// Cross-clone session accounting: every `DeadlineTcpStream` half and every
/// liveness closure of one accepted connection observe the same counters.
#[derive(Debug)]
struct GitDaemonSessionDeadlineShared {
    /// Every byte received from the client on this connection.
    admitted_bytes: AtomicU64,
    /// Exact expanded bytes of the admitted upload selection. Repeating the
    /// same preparation cannot accumulate another extension.
    selected_upload_bytes: AtomicU64,
    /// Canonical payload bytes actually verified by this upload, across all read phases.
    verified_fabric_bytes: AtomicU64,
    /// Time in which the pack writer compressed streamed blobs between their reads.
    encoding_nanos: AtomicU64,
    /// Largest count of distinct typed blob headers read in one graph walk.
    /// Never accumulate a retry or delta-to-full fallback twice.
    disclosure_headers: AtomicU64,
    /// One finite terminal-write phase, independent of the expired work clock.
    terminal_response: OnceLock<Instant>,
    /// Set when an early upload write failed while the selected pack was
    /// still being prepared (frankengit-bqhn): nobody is left to serve, so
    /// the work clock reads as spent and every liveness check stops the work.
    abandoned: AtomicBool,
}

impl GitDaemonSessionDeadline {
    fn new(timeout: GitDaemonSessionTimeout, scaling: GitDaemonSessionWorkScaling) -> Self {
        Self {
            started: Instant::now(),
            timeout,
            scaling,
            shared: Arc::new(GitDaemonSessionDeadlineShared {
                admitted_bytes: AtomicU64::new(0),
                selected_upload_bytes: AtomicU64::new(0),
                verified_fabric_bytes: AtomicU64::new(0),
                encoding_nanos: AtomicU64::new(0),
                disclosure_headers: AtomicU64::new(0),
                terminal_response: OnceLock::new(),
                abandoned: AtomicBool::new(false),
            }),
        }
    }

    /// One Database allowance for both the active reader and any resumed
    /// phase. Header work is independent of the advertised payload length.
    fn fabric_extension(&self) -> Duration {
        let bytes = self.shared.verified_fabric_bytes.load(Ordering::Relaxed);
        let headers = self.shared.disclosure_headers.load(Ordering::Relaxed);
        let encoding = self.shared.encoding_nanos.load(Ordering::Relaxed);
        self.scaling.extension_with(
            bytes.saturating_add(headers.saturating_mul(1024)),
            Duration::from_nanos(encoding),
        )
    }

    /// A flat deadline that ends at `until`: the remaining allowance of
    /// another clock, for writes that belong to that clock (frankengit-bqhn).
    fn ending_at(until: Instant) -> Self {
        Self::new(
            GitDaemonSessionTimeout(until.saturating_duration_since(Instant::now())),
            GitDaemonSessionWorkScaling::FLAT,
        )
    }

    /// Charges bytes received from the client to the work-scaled envelope.
    fn note_admitted(&self, bytes: usize) {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        let _ = self.shared.admitted_bytes.try_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |admitted| Some(admitted.saturating_add(bytes)),
        );
    }

    /// Grants time only for a fully selected, visible, in-envelope pack while
    /// its original work clock is still live. This never revives a timeout or
    /// a session already reporting its terminal result.
    fn note_selected_upload_work(&self, bytes: usize) -> bool {
        if self.shared.terminal_response.get().is_some() || self.expired() {
            return false;
        }
        self.shared
            .selected_upload_bytes
            .fetch_max(u64::try_from(bytes).unwrap_or(u64::MAX), Ordering::Relaxed);
        true
    }

    /// The current total session budget: base plus the extension earned by
    /// admitted client bytes and selected upload work, sharing one hard ceiling.
    fn budget(&self) -> Duration {
        let admitted = self.shared.admitted_bytes.load(Ordering::Relaxed);
        let selected = self.shared.selected_upload_bytes.load(Ordering::Relaxed);
        self.timeout
            .duration()
            .saturating_add(self.scaling.extension(admitted.saturating_add(selected)))
    }

    /// Marks the session's client as gone (frankengit-bqhn). The work clock
    /// reads as spent from now on; a terminal phase already begun keeps its
    /// own finite deadline.
    fn abandon(&self) {
        self.shared.abandoned.store(true, Ordering::Release);
    }

    fn remaining(&self) -> io::Result<Duration> {
        if self.shared.abandoned.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "upload client went away while its pack was prepared",
            ));
        }
        let remaining = self.budget().saturating_sub(self.started.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "git-daemon session deadline elapsed",
            ));
        }
        Ok(remaining)
    }

    fn expired(&self) -> bool {
        self.remaining().is_err()
    }

    /// Starts at most one bounded attempt to report a terminal upload refusal.
    /// Reads, pack computation, and work admission keep the original clock.
    fn begin_terminal_response(&self) {
        self.shared.terminal_response.get_or_init(|| {
            let now = Instant::now();
            now.checked_add(self.timeout.duration()).unwrap_or(now)
        });
    }

    fn remaining_write(&self) -> io::Result<Duration> {
        let Some(deadline) = self.shared.terminal_response.get() else {
            return self.remaining();
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "git-daemon terminal response deadline elapsed",
            ));
        }
        Ok(remaining)
    }

    fn check(&self, operation: &'static str) -> Result<(), GitDaemonTransportRefusal> {
        self.remaining()
            .map(|_| ())
            .map_err(|_| GitDaemonTransportRefusal::SessionDeadlineExceeded { operation })
    }
}

fn check_session_deadline(
    deadline: Option<&GitDaemonSessionDeadline>,
    operation: &'static str,
) -> Result<(), GitDaemonTransportRefusal> {
    deadline.map_or(Ok(()), |deadline| deadline.check(operation))
}

/// Absolute elapsed-time accounting for the server-work phase of one received
/// push. It is created only after the command section and complete pack trailer
/// have arrived, so client upload time cannot consume the processing budget.
#[derive(Clone, Debug)]
struct GitDaemonReceiveProcessingDeadline {
    work: GitDaemonSessionDeadline,
}

impl GitDaemonReceiveProcessingDeadline {
    fn new(timeout: GitDaemonReceiveProcessingTimeout) -> Self {
        Self {
            work: GitDaemonSessionDeadline::new(
                GitDaemonSessionTimeout(timeout.duration()),
                GitDaemonSessionWorkScaling::FLAT,
            ),
        }
    }

    fn expired(&self) -> bool {
        self.work.expired()
    }

    const fn deadline(&self) -> &GitDaemonSessionDeadline {
        &self.work
    }
}

/// Concurrent write admissions one serving process lets run against its
/// repository, across smart HTTP, guarded raw Git and SSH.
///
/// Each concurrent connection owns its own node and database connection, so
/// `--max-in-flight` alone let up to 16 writers contend on one database. The
/// integration profile (section 3.5) does not admit ten or more concurrent
/// writers and requires FrankenGit to admission-control its writer topology
/// to a proven envelope; beyond it, store retries were exhausted and losers
/// became undecided (HTTP 503) instead of receiving their typed refusals
/// (x2mv.4.27). Reads are not gated, and neither is a receive's upload: a
/// receive takes its admission only after ingress completes.
///
/// One is the profile's first supported topology ("one connection and one
/// writer"), and the store serializes commits anyway. With four admissions a
/// long projection transaction could still starve behind steady commits
/// until the store's retry bound (128 attempts, 46 s) left it undecided.
pub(crate) const MAX_CONCURRENT_WRITERS: usize = 1;

/// Fixed microsecond bucket upper bounds for `frankengit_writer_gate_wait_seconds`
/// (`frankengit-epic-zy8q.66`). Uses integer microseconds only (zero floats).
pub(crate) const WRITER_WAIT_BUCKET_MICROS: [u64; 12] = [
    1_000, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 2_500_000,
    5_000_000, 10_000_000,
];

/// Fixed decimal Prometheus `le` labels matching [`WRITER_WAIT_BUCKET_MICROS`].
pub(crate) const WRITER_WAIT_BUCKET_LABELS: [&str; 12] = [
    "0.001", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10",
];

/// Lock-free atomic histogram of [`WriterGate`] acquisition wait times.
#[derive(Debug)]
pub(crate) struct WriterWaitHistogram {
    buckets: [std::sync::atomic::AtomicU64; 12],
    count: std::sync::atomic::AtomicU64,
    sum_micros: std::sync::atomic::AtomicU64,
}

impl WriterWaitHistogram {
    pub(crate) fn new() -> Self {
        Self {
            buckets: std::array::from_fn(|_| std::sync::atomic::AtomicU64::new(0)),
            count: std::sync::atomic::AtomicU64::new(0),
            sum_micros: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub(crate) fn observe(&self, waited: Duration) {
        let micros = u64::try_from(waited.as_micros()).unwrap_or(u64::MAX);
        self.count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.sum_micros
            .fetch_add(micros, std::sync::atomic::Ordering::Relaxed);
        for (index, upper) in WRITER_WAIT_BUCKET_MICROS.iter().enumerate() {
            if micros <= *upper {
                self.buckets[index].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                break;
            }
        }
    }

    pub(crate) fn snapshot(&self) -> ([u64; 12], u64, u64) {
        let buckets = std::array::from_fn(|index| {
            self.buckets[index].load(std::sync::atomic::Ordering::Relaxed)
        });
        let count = self.count.load(std::sync::atomic::Ordering::Relaxed);
        let sum_micros = self.sum_micros.load(std::sync::atomic::Ordering::Relaxed);
        (buckets, count, sum_micros)
    }
}

/// A bounded, deadline-aware count of in-flight write admissions.
pub(crate) struct WriterGate {
    active: Mutex<usize>,
    released: Condvar,
    limit: usize,
    wait_histogram: std::sync::OnceLock<Arc<WriterWaitHistogram>>,
}

/// One held write admission; dropping it admits the next waiting writer.
pub(crate) struct WriterPermit<'gate>(&'gate WriterGate);

impl WriterGate {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            active: Mutex::new(0),
            released: Condvar::new(),
            limit: limit.max(1),
            wait_histogram: std::sync::OnceLock::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_wait_histogram(
        limit: usize,
        wait_histogram: Arc<WriterWaitHistogram>,
    ) -> Self {
        let gate = Self::new(limit);
        let _ = gate.wait_histogram.set(wait_histogram);
        gate
    }

    pub(crate) fn attach_wait_histogram(&self, wait_histogram: Arc<WriterWaitHistogram>) {
        let _ = self.wait_histogram.set(wait_histogram);
    }

    /// Waits for a slot within `deadline`. `None` means the deadline passed
    /// first: nothing of the request was admitted, so the caller answers with
    /// a definite retry-later status, never an unknown outcome.
    pub(crate) fn acquire(&self, deadline: &GitDaemonSessionDeadline) -> Option<WriterPermit<'_>> {
        self.acquire_until(deadline, Some(Instant::now()))
    }

    /// Takes a slot only if one is free now, without waiting.
    fn try_acquire(&self, deadline: &GitDaemonSessionDeadline) -> Option<WriterPermit<'_>> {
        self.acquire_until(deadline, None)
    }

    fn acquire_until(
        &self,
        deadline: &GitDaemonSessionDeadline,
        wait_started: Option<Instant>,
    ) -> Option<WriterPermit<'_>> {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *active >= self.limit {
            wait_started?;
            let remaining = deadline.remaining().ok()?;
            active = self
                .released
                .wait_timeout(active, remaining.min(Duration::from_secs(1)))
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
        // A release can race expiry while preparing, waiting for the lock,
        // or waking from the condvar. Check at the grant itself. Pass on a
        // wake-up that a stopped waiter would otherwise consume.
        if deadline.expired() {
            drop(active);
            self.released.notify_one();
            return None;
        }
        *active += 1;
        if let Some(histogram) = self.wait_histogram.get() {
            histogram.observe(wait_started.map_or(Duration::ZERO, |started| started.elapsed()));
        }
        Some(WriterPermit(self))
    }
}

/// Takes one of `writers`' admissions for a receive whose ingress is
/// complete, waiting on its server-work clock. A receive not admitted before
/// that clock ends was admitted to nothing, so it is contained reversibly
/// (`writer_capacity`, retry after a second) rather than left undecided.
pub(crate) fn admit_writer<'gate>(
    writers: Option<&'gate WriterGate>,
    deadline: &GitDaemonSessionDeadline,
) -> Result<Option<WriterPermit<'gate>>, NodeReceiveTransportRefusal> {
    writers
        .map(|gate| {
            gate.acquire(deadline)
                .ok_or(NodeReceiveTransportRefusal::QuotaContained {
                    code: "writer_capacity",
                    expires_secs: 1,
                })
        })
        .transpose()
}

/// [`admit_writer`], but a receive that finds writer capacity busy runs
/// `prestage` before it waits: the basis-independent placement of its
/// verified objects, so the authoritative validation under the permit finds
/// them in place (frankengit-root-doctrine-x2mv.4.9). A receive that finds a
/// free slot takes it at once and runs exactly as before.
pub(crate) fn admit_writer_prestaging<'gate>(
    writers: Option<&'gate WriterGate>,
    deadline: &GitDaemonSessionDeadline,
    prestage: impl FnOnce(),
) -> Result<Option<WriterPermit<'gate>>, NodeReceiveTransportRefusal> {
    let Some(gate) = writers else {
        return Ok(None);
    };
    if let Some(permit) = gate.try_acquire(deadline) {
        return Ok(Some(permit));
    }
    if !deadline.expired() {
        prestage();
    }
    admit_writer(writers, deadline)
}

impl Drop for WriterPermit<'_> {
    fn drop(&mut self) {
        let mut active = self
            .0
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *active -= 1;
        drop(active);
        self.0.released.notify_one();
    }
}

/// Whether the client behind `stream` is still connected, without consuming
/// or waiting for anything, for a transport whose client never half-closes
/// its socket (SSH: OpenSSH signals EOF inside the channel), so an orderly
/// close means the client itself is gone.
pub(crate) fn tcp_peer_connected(stream: &TcpStream) -> bool {
    matches!(peek_peer(stream), PeerSocket::Open)
}

/// Whether a raw git:// client can still receive its response. Such a client
/// may half-close its side once its request is sent and keep reading, as
/// upstream git-daemon allows, so an orderly close proves nothing; only a
/// reset or another socket error does. (Linux reports a reset once and then
/// end-of-stream, so the caller must latch the first `false`.)
pub(crate) fn tcp_peer_reachable(stream: &TcpStream) -> bool {
    !matches!(peek_peer(stream), PeerSocket::Failed)
}

enum PeerSocket {
    Open,
    EndOfStream,
    Failed,
}

/// A non-blocking peek sees an orderly close as a zero-length read and a
/// reset as an error; pending bytes and "would block" both mean the peer is
/// still there. Blocking mode is restored afterwards (it is shared by every
/// clone of the socket); if that fails, the next read reports WouldBlock,
/// which already ends a session.
fn peek_peer(stream: &TcpStream) -> PeerSocket {
    if stream.set_nonblocking(true).is_err() {
        return PeerSocket::Open;
    }
    let mut probe = [0_u8; 1];
    let state = match stream.peek(&mut probe) {
        Ok(0) => PeerSocket::EndOfStream,
        Ok(_) => PeerSocket::Open,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            PeerSocket::Open
        }
        Err(_) => PeerSocket::Failed,
    };
    let _ = stream.set_nonblocking(false);
    state
}

/// Rate-limited liveness of the client behind one serving connection, for
/// work that reads nothing from it, such as selected-pack planning: a client
/// that disconnects mid-clone stops that work instead of holding a worker
/// until the session deadline. `probe` answers `Some(connected)`, or `None`
/// when the connection cannot be probed right now (the transport is mid read
/// or write, which detects a disconnect itself).
pub(crate) struct ClientLiveness<F: Fn() -> Option<bool>> {
    probe: F,
    checked: Cell<Instant>,
    gone: Cell<bool>,
}

impl<F: Fn() -> Option<bool>> ClientLiveness<F> {
    const INTERVAL: Duration = Duration::from_millis(100);

    pub(crate) fn new(probe: F) -> Self {
        Self {
            probe,
            checked: Cell::new(Instant::now()),
            gone: Cell::new(false),
        }
    }

    pub(crate) fn alive(&self) -> bool {
        if self.gone.get() {
            return false;
        }
        if self.checked.get().elapsed() < Self::INTERVAL {
            return true;
        }
        self.checked.set(Instant::now());
        if (self.probe)() == Some(false) {
            self.gone.set(true);
        }
        !self.gone.get()
    }
}

/// A socket half whose every operation observes the shared session deadline
/// and optional shutdown-cancellation flag.
struct DeadlineTcpStream<'stream> {
    stream: &'stream mut TcpStream,
    deadline: GitDaemonSessionDeadline,
    hard_deadline: Option<Instant>,
    cancel: Option<Arc<AtomicBool>>,
}

const CANCEL_POLL_SLICE: Duration = Duration::from_millis(100);

impl<'stream> DeadlineTcpStream<'stream> {
    const fn new(stream: &'stream mut TcpStream, deadline: GitDaemonSessionDeadline) -> Self {
        Self {
            stream,
            deadline,
            hard_deadline: None,
            cancel: None,
        }
    }

    fn with_cancel(mut self, cancel: Option<Arc<AtomicBool>>) -> Self {
        self.cancel = cancel;
        self
    }

    /// Refuses further transfer once shutdown has cancelled this session.
    ///
    /// The kind must not be `Interrupted`. `write_all`, `read_exact` and every
    /// read loop in this crate take that kind to mean "nothing happened, try
    /// again", so a request cancelled before it answered would spin forever
    /// and the server would never end (frankengit-one-command-start-m19d3).
    fn check_cancelled(&self) -> io::Result<()> {
        if self
            .cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "HTTP session cancelled by shutdown",
            ));
        }
        Ok(())
    }

    fn restart_deadline(&mut self, deadline: GitDaemonSessionDeadline) {
        self.deadline = deadline;
    }

    /// Credential/run expiry is independent of the transport's phase budget.
    /// A report restart or work extension must never reopen this ceiling.
    fn cap_deadline(&mut self, deadline: Instant) {
        self.hard_deadline = Some(
            self.hard_deadline
                .map_or(deadline, |current| current.min(deadline)),
        );
    }

    fn capped_remaining(&self, remaining: Duration) -> io::Result<Duration> {
        let Some(deadline) = self.hard_deadline else {
            return Ok(remaining);
        };
        let remaining = remaining.min(deadline.saturating_duration_since(Instant::now()));
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request authority deadline elapsed",
            ));
        }
        Ok(remaining)
    }

    fn prepare_read(&self) -> io::Result<()> {
        self.check_cancelled()?;
        let mut timeout = self.capped_remaining(self.deadline.remaining()?)?;
        if self.cancel.is_some() {
            timeout = timeout.min(CANCEL_POLL_SLICE);
        }
        self.stream.set_read_timeout(Some(timeout))
    }

    fn prepare_write(&self) -> io::Result<()> {
        self.check_cancelled()?;
        let mut timeout = self.capped_remaining(self.deadline.remaining_write()?)?;
        if self.cancel.is_some() {
            timeout = timeout.min(CANCEL_POLL_SLICE);
        }
        self.stream.set_write_timeout(Some(timeout))
    }
}

impl Read for DeadlineTcpStream<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            self.prepare_read()?;
            match self.stream.read(buffer) {
                Ok(read) => {
                    // Only bytes the client actually delivered earn the session its
                    // work-scaled extension; a stalled peer earns nothing.
                    self.deadline.note_admitted(read);
                    return Ok(read);
                }
                Err(error)
                    if self.cancel.is_some()
                        && matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                {
                    self.check_cancelled()?;
                    let _ = self.capped_remaining(self.deadline.remaining()?)?;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

impl Write for DeadlineTcpStream<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        loop {
            self.prepare_write()?;
            match self.stream.write(buffer) {
                Ok(written) => return Ok(written),
                Err(error)
                    if self.cancel.is_some()
                        && matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                {
                    self.check_cancelled()?;
                    let _ = self.capped_remaining(self.deadline.remaining_write()?)?;
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        loop {
            self.prepare_write()?;
            match self.stream.flush() {
                Ok(()) => return Ok(()),
                Err(error)
                    if self.cancel.is_some()
                        && matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                {
                    self.check_cancelled()?;
                    let _ = self.capped_remaining(self.deadline.remaining_write()?)?;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

pub(crate) trait ReceiveResponseWriter: Write {
    fn restart_deadline(&mut self, deadline: GitDaemonSessionDeadline);
}

impl ReceiveResponseWriter for DeadlineTcpStream<'_> {
    fn restart_deadline(&mut self, deadline: GitDaemonSessionDeadline) {
        self.restart_deadline(deadline);
    }
}

impl GitDaemonRequest {
    /// Returns the canonical authority lookup key requested by the client.
    #[must_use]
    pub const fn repository_path(&self) -> &GitDaemonRepositoryPath {
        &self.repository_path
    }

    /// Returns the service and protocol grammar selected by the greeting.
    ///
    /// The upload-pack lane admits the implicit V0 default plus explicit
    /// `version=1`/`version=2` parameters; the receive-pack lane is always
    /// the v0/v1 shape and ignores a `version=2` parameter the way upstream
    /// `receive-pack` does.
    #[must_use]
    pub const fn service(&self) -> GitDaemonService {
        self.service
    }
}

/// Typed failure at the git-daemon transport boundary.
#[derive(Debug)]
pub enum GitDaemonTransportRefusal {
    /// The byte stream could not be read or written at a named transport step.
    Io {
        /// The operation that encountered the I/O failure.
        operation: &'static str,
        /// The source I/O failure.
        source: io::Error,
    },
    /// The configured absolute session budget elapsed during one I/O step.
    SessionDeadlineExceeded {
        /// The read or write operation that exceeded the budget.
        operation: &'static str,
    },
    /// The service-request pkt-line had malformed length syntax.
    InvalidGreetingLength,
    /// The service-request pkt-line used a control record instead of data.
    GreetingControlPacket,
    /// The service-request pkt-line was shorter than its four-byte framing header.
    GreetingPacketTooSmall { declared: usize },
    /// The service-request pkt-line exceeds the declared bounded wire profile.
    GreetingPacketTooLarge { declared: usize, maximum: usize },
    /// The complete request did not decode to exactly one pkt-line data record.
    InvalidGreetingPacketSequence { packets: usize },
    /// The service request omitted the NUL separator after the command and path.
    MissingGreetingTerminator,
    /// The command/path record had no ASCII-space separator.
    MalformedServiceRequest,
    /// The requested daemon service is not upload-pack.
    UnsupportedService { service_bytes: usize },
    /// The client requested a protocol generation not served by this daemon lane.
    UnsupportedProtocolVersion { version_bytes: usize },
    /// More than one version parameter appeared in the service request.
    DuplicateProtocolVersion,
    /// The path cannot name a canonical repository lookup key.
    InvalidRepositoryPath {
        /// The precise lexical refusal.
        reason: GitDaemonPathRefusal,
    },
    /// A complete pkt-line negotiation was not supplied before transport EOF.
    IncompleteNegotiation,
    /// The existing wire state machine rejected a bounded protocol input/output.
    Wire(WireError),
    /// The incoming receive-pack stream failed bounded pack-boundary framing.
    ReceivePackFraming(PackError),
    /// The client kept sending after its pack trailer completed the request.
    ReceiveTrailingBytes {
        /// Bytes observed past the trailer.
        excess: usize,
    },
    /// The pack request named a partial-clone filter this node does not
    /// serve. The client was answered with upstream's `ERR filter '<name>'
    /// not supported` before any negotiation output for that pack.
    UnservedFilter {
        /// Upstream configuration name of the refused filter term.
        filter: &'static str,
    },
}

impl Display for GitDaemonTransportRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { operation, source } => write!(formatter, "git-daemon {operation}: {source}"),
            Self::SessionDeadlineExceeded { operation } => {
                write!(
                    formatter,
                    "git-daemon session deadline exceeded while {operation}; the operator can \
                     adjust --session-timeout-secs, --session-secs-per-mib, and \
                     --session-max-extension-secs"
                )
            }
            Self::InvalidGreetingLength => {
                formatter.write_str("git-daemon greeting has a non-hex pkt-line length")
            }
            Self::GreetingControlPacket => {
                formatter.write_str("git-daemon greeting must be one data pkt-line")
            }
            Self::GreetingPacketTooSmall { declared } => {
                write!(
                    formatter,
                    "git-daemon greeting packet is too short: {declared}"
                )
            }
            Self::GreetingPacketTooLarge { declared, maximum } => write!(
                formatter,
                "git-daemon greeting packet is {declared} bytes, above {maximum}"
            ),
            Self::InvalidGreetingPacketSequence { packets } => write!(
                formatter,
                "git-daemon greeting must contain one data packet, found {packets}"
            ),
            Self::MissingGreetingTerminator => {
                formatter.write_str("git-daemon greeting lacks the NUL service terminator")
            }
            Self::MalformedServiceRequest => {
                formatter.write_str("git-daemon greeting lacks a command/path separator")
            }
            Self::UnsupportedService { service_bytes } => write!(
                formatter,
                "git-daemon requested an unsupported service ({service_bytes} bytes)"
            ),
            Self::UnsupportedProtocolVersion { version_bytes } => write!(
                formatter,
                "git-daemon requested an unsupported protocol version ({version_bytes} bytes)"
            ),
            Self::DuplicateProtocolVersion => {
                formatter.write_str("git-daemon greeting specifies protocol version more than once")
            }
            Self::InvalidRepositoryPath { reason } => Display::fmt(reason, formatter),
            Self::IncompleteNegotiation => formatter
                .write_str("git-daemon transport ended before a complete upload-pack request"),
            Self::Wire(error) => Display::fmt(error, formatter),
            Self::ReceivePackFraming(error) => write!(
                formatter,
                "git-daemon receive-pack stream is not one bounded pack: {error}"
            ),
            Self::ReceiveTrailingBytes { excess } => write!(
                formatter,
                "git-daemon receive-pack client sent {excess} bytes after its pack trailer"
            ),
            Self::UnservedFilter { filter } => write!(
                formatter,
                "upload-pack request names filter '{filter}', which this node does not serve"
            ),
        }
    }
}

impl Error for GitDaemonTransportRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::InvalidRepositoryPath { reason } => Some(reason),
            Self::Wire(error) => Some(error),
            Self::InvalidGreetingLength
            | Self::GreetingControlPacket
            | Self::SessionDeadlineExceeded { .. }
            | Self::GreetingPacketTooSmall { .. }
            | Self::GreetingPacketTooLarge { .. }
            | Self::InvalidGreetingPacketSequence { .. }
            | Self::MissingGreetingTerminator
            | Self::MalformedServiceRequest
            | Self::UnsupportedService { .. }
            | Self::UnsupportedProtocolVersion { .. }
            | Self::DuplicateProtocolVersion
            | Self::ReceivePackFraming(_)
            | Self::ReceiveTrailingBytes { .. }
            | Self::UnservedFilter { .. }
            | Self::IncompleteNegotiation => None,
        }
    }
}

fn classify_session_deadline(error: GitDaemonTransportRefusal) -> GitDaemonTransportRefusal {
    match error {
        GitDaemonTransportRefusal::Io { operation, source }
            if matches!(
                source.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) =>
        {
            GitDaemonTransportRefusal::SessionDeadlineExceeded { operation }
        }
        other => other,
    }
}

/// A transport or canonical-pack-construction failure from one served session.
#[derive(Debug)]
pub enum GitDaemonServeError<PackError> {
    /// The socket/stdin transport or wire protocol was refused.
    Transport(GitDaemonTransportRefusal),
    /// The authority-backed canonical pack builder declined the selected request.
    Pack(PackError),
}

fn classify_session_serve_error<PackError>(
    error: GitDaemonServeError<PackError>,
) -> GitDaemonServeError<PackError> {
    match error {
        GitDaemonServeError::Transport(error) => {
            GitDaemonServeError::Transport(classify_session_deadline(error))
        }
        GitDaemonServeError::Pack(error) => GitDaemonServeError::Pack(error),
    }
}

impl<PackError: Display> Display for GitDaemonServeError<PackError> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => Display::fmt(error, formatter),
            Self::Pack(error) => Display::fmt(error, formatter),
        }
    }
}

impl<PackError: Error + 'static> Error for GitDaemonServeError<PackError> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Pack(error) => Some(error),
        }
    }
}

/// Evidence that one legacy upload-pack request was completely emitted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GitDaemonSessionReceipt {
    request: GitDaemonRequest,
    pack_request: PackRequest,
}

impl GitDaemonSessionReceipt {
    /// Returns the parsed git-daemon service request.
    #[must_use]
    pub const fn request(&self) -> &GitDaemonRequest {
        &self.request
    }

    /// Returns the exact wire-validated fetch request sent to the pack builder.
    #[must_use]
    pub const fn pack_request(&self) -> &PackRequest {
        &self.pack_request
    }
}

/// Evidence that a client completed upload-pack without requesting a pack.
///
/// This includes empty-repository advertisements and v2 metadata or have-only
/// negotiation sessions. It does not attest that the repository has no refs.
/// Recording this separately prevents claiming a pack was emitted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GitDaemonAdvertisementReceipt {
    request: GitDaemonRequest,
}

impl GitDaemonAdvertisementReceipt {
    /// Returns the parsed git-daemon service request that selected the empty
    /// repository advertisement.
    #[must_use]
    pub const fn request(&self) -> &GitDaemonRequest {
        &self.request
    }
}

/// The complete observable result of one receive-pack daemon session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GitDaemonReceiveReceipt {
    request: GitDaemonRequest,
    /// Ref commands that reached an authenticated terminal outcome.
    pub commands: usize,
}

impl GitDaemonReceiveReceipt {
    /// Returns the greeting that selected this receive session.
    #[must_use]
    pub const fn request(&self) -> &GitDaemonRequest {
        &self.request
    }
}

/// The complete observable result of one legacy git-daemon session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GitDaemonSessionOutcome {
    /// Upload-pack completed without a pack. The historical variant name also
    /// covers v2 metadata and negotiation-only sessions on nonempty repositories.
    EmptyRepository(GitDaemonAdvertisementReceipt),
    /// Negotiation selected a request and a canonical pack payload was emitted.
    Pack(GitDaemonSessionReceipt),
    /// A receive-pack session reached authenticated terminal outcomes.
    Receive(GitDaemonReceiveReceipt),
}

impl GitDaemonSessionOutcome {
    /// Returns the request that selected this session's authenticated view.
    #[must_use]
    pub const fn request(&self) -> &GitDaemonRequest {
        match self {
            Self::EmptyRepository(receipt) => receipt.request(),
            Self::Pack(receipt) => receipt.request(),
            Self::Receive(receipt) => receipt.request(),
        }
    }
}

/// Failure while composing one node-owned git-daemon session.
#[derive(Debug)]
pub enum NodeGitDaemonServeRefusal {
    /// The daemon socket or protocol framing was refused.
    Transport(Box<GitDaemonTransportRefusal>),
    /// The authenticated authority-backed admission view could not be read.
    Admission(Box<NodeAdmissionViewRefusal>),
    /// The authority-selected closure could not become a bounded pack payload.
    Pack(Box<NodePackMaterializationRefusal>),
    /// The request selected another repository endpoint before authority work.
    RepositoryPathMismatch,
    /// The authenticated durable receive path refused the push.
    Receive(Box<NodeReceiveTransportRefusal>),
}

impl Display for NodeGitDaemonServeRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => Display::fmt(error, formatter),
            Self::Admission(error) => Display::fmt(error, formatter),
            Self::Pack(error) => Display::fmt(error, formatter),
            Self::RepositoryPathMismatch => {
                formatter.write_str("git-daemon request does not select this node repository")
            }
            Self::Receive(error) => Display::fmt(error, formatter),
        }
    }
}

impl Error for NodeGitDaemonServeRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error.as_ref()),
            Self::Admission(error) => Some(error.as_ref()),
            Self::Pack(error) => Some(error.as_ref()),
            Self::RepositoryPathMismatch => None,
            Self::Receive(error) => Some(error.as_ref()),
        }
    }
}

impl From<NodeReceiveTransportRefusal> for NodeGitDaemonServeRefusal {
    fn from(value: NodeReceiveTransportRefusal) -> Self {
        Self::Receive(Box::new(value))
    }
}

impl From<GitDaemonTransportRefusal> for NodeGitDaemonServeRefusal {
    fn from(value: GitDaemonTransportRefusal) -> Self {
        Self::Transport(Box::new(value))
    }
}

impl From<NodeAdmissionViewRefusal> for NodeGitDaemonServeRefusal {
    fn from(value: NodeAdmissionViewRefusal) -> Self {
        Self::Admission(Box::new(value))
    }
}

impl From<NodePackMaterializationRefusal> for NodeGitDaemonServeRefusal {
    fn from(value: NodePackMaterializationRefusal) -> Self {
        Self::Pack(Box::new(value))
    }
}

fn node_git_daemon_serve_error(
    error: GitDaemonServeError<NodePackMaterializationRefusal>,
) -> NodeGitDaemonServeRefusal {
    match error {
        GitDaemonServeError::Transport(error) => NodeGitDaemonServeRefusal::from(error),
        GitDaemonServeError::Pack(error) => NodeGitDaemonServeRefusal::from(error),
    }
}

/// Parses one complete git-daemon opening pkt-line.
///
/// Only legacy V0 `git-upload-pack` is accepted for the first-clone vertical
/// slice. Service selection and repository path validation belong here; pkt
/// line syntax remains owned by `fgit-wire`'s published decoder.
pub fn parse_git_daemon_request(
    frame: &[u8],
    limits: WireLimits,
) -> Result<GitDaemonRequest, GitDaemonTransportRefusal> {
    let mut decoder = PktLineDecoder::new(limits).map_err(GitDaemonTransportRefusal::Wire)?;
    let packets = decoder
        .push(frame)
        .map_err(GitDaemonTransportRefusal::Wire)?;
    decoder.finish().map_err(GitDaemonTransportRefusal::Wire)?;
    let [Packet::Data(payload)] = packets.as_slice() else {
        if packets
            .iter()
            .any(|packet| !matches!(packet, Packet::Data(_)))
        {
            return Err(GitDaemonTransportRefusal::GreetingControlPacket);
        }
        return Err(GitDaemonTransportRefusal::InvalidGreetingPacketSequence {
            packets: packets.len(),
        });
    };
    parse_git_daemon_request_payload(payload)
}

/// Serves one bounded legacy V0/V1 git-daemon upload-pack session.
///
/// The caller supplies an authority-backed `UploadPackRepository` snapshot and
/// constructs the pack only after the verified wire machine emits
/// [`WireEvent::PackRequested`]. This adapter deliberately owns neither a ref
/// map nor an object catalog: a future `OneNode` binding must resolve the
/// requested path through the authenticated authority head and use the
/// canonical pack planner/writer for `build_pack`.
///
/// The first-clone lane advertises exactly the supplied capabilities. Its
/// intended caller passes an empty capability set, yielding raw `PACK` bytes
/// after the final negotiated ACK/NAK. An authenticated empty repository is
/// complete without a pack when the client closes or sends a want-less flush.
/// An explicit want still enters the verified negotiation machine, even when
/// the advertised ref set is empty. When a later caller explicitly enables
/// `side-band-64k`, this adapter preserves the wire
/// crate's bounded pull/write ordering and emits a terminal flush after the
/// payload.
pub fn serve_git_daemon_upload_pack<R, W, BuildPack, Payload, PackError>(
    reader: &mut R,
    writer: &mut W,
    repository: &impl UploadPackRepository,
    capabilities: Capabilities,
    limits: WireLimits,
    mut build_pack: BuildPack,
) -> Result<GitDaemonSessionOutcome, GitDaemonServeError<PackError>>
where
    R: Read,
    W: Write + Send,
    BuildPack: FnMut(&GitDaemonRequest, &PackRequest) -> Result<Payload, PackError>,
    Payload: PackPayloadSource,
    PackError: Display,
{
    let request =
        read_git_daemon_request(reader, &limits).map_err(GitDaemonServeError::Transport)?;
    serve_git_daemon_upload_pack_after_greeting(
        reader,
        writer,
        request,
        repository,
        capabilities,
        limits,
        None,
        UploadKeepalive::DISABLED,
        |_| None,
        |request, pack_request| {
            build_pack(request, pack_request).map_err(GitDaemonServeError::Pack)
        },
    )
}

/// Completes one upload-pack session after its git-daemon greeting was read.
///
/// Keeping this half of the session beside [`serve_git_daemon_upload_pack`]
/// lets a node validate the parsed opaque repository key before it refreshes
/// authority-backed state, without duplicating any advertisement, negotiation,
/// or pack-emission behavior from `fgit-wire`.
pub(crate) fn serve_git_daemon_upload_pack_after_greeting<R, W, BuildPack, Payload, PackError>(
    reader: &mut R,
    writer: &mut W,
    request: GitDaemonRequest,
    repository: &impl UploadPackRepository,
    capabilities: Capabilities,
    limits: WireLimits,
    session_deadline: Option<&GitDaemonSessionDeadline>,
    keepalive: UploadKeepalive,
    public_pack_refusal: fn(&PackError) -> Option<Vec<u8>>,
    mut build_pack: BuildPack,
) -> Result<GitDaemonSessionOutcome, GitDaemonServeError<PackError>>
where
    R: Read,
    W: Write + Send,
    BuildPack:
        FnMut(&GitDaemonRequest, &PackRequest) -> Result<Payload, GitDaemonServeError<PackError>>,
    Payload: PackPayloadSource,
    PackError: Display,
{
    let GitDaemonService::UploadPack(upload_pack_version) = request.service() else {
        return Err(GitDaemonServeError::Transport(
            GitDaemonTransportRefusal::UnsupportedService { service_bytes: 16 },
        ));
    };
    if matches!(upload_pack_version, UploadPackVersion::V2) {
        return serve_v2_upload_pack_after_greeting(
            reader,
            writer,
            request,
            repository,
            capabilities.contains(b"filter"),
            limits,
            session_deadline,
            keepalive,
            public_pack_refusal,
            build_pack,
        );
    }
    check_session_deadline(session_deadline, "prepare upload-pack advertisement")
        .map_err(GitDaemonServeError::Transport)?;
    let legacy_repository = upload_visibility::tags::LegacyTagRepository::new(repository, &limits)
        .map_err(|error| GitDaemonServeError::Transport(GitDaemonTransportRefusal::Wire(error)))?;
    let repository = &legacy_repository;
    let mut advertisement = V1Advertisement::new(
        repository.advertised_refs().to_vec(),
        capabilities.clone(),
        repository.object_format(),
        &limits,
    )
    .map_err(|error| GitDaemonServeError::Transport(GitDaemonTransportRefusal::Wire(error)))?;
    advertisement.version_one_prelude = matches!(upload_pack_version, UploadPackVersion::V1);
    write_packet_group(
        writer,
        &advertisement.encode(&limits).map_err(|error| {
            GitDaemonServeError::Transport(GitDaemonTransportRefusal::Wire(error))
        })?,
        &limits,
    )
    .map_err(GitDaemonServeError::Transport)?;

    let mut machine = LegacyUploadPack::new(upload_pack_version, capabilities, limits.clone())
        .map(LegacyUploadPack::with_shallow_updates)
        .map_err(|error| GitDaemonServeError::Transport(GitDaemonTransportRefusal::Wire(error)))?;
    let mut input = [0_u8; 16 * 1024];
    let mut received_negotiation = false;
    loop {
        check_session_deadline(session_deadline, "read upload-pack negotiation")
            .map_err(GitDaemonServeError::Transport)?;
        let read = reader.read(&mut input).map_err(|source| {
            GitDaemonServeError::Transport(GitDaemonTransportRefusal::Io {
                operation: "read upload-pack negotiation",
                source,
            })
        })?;
        check_session_deadline(session_deadline, "read upload-pack negotiation")
            .map_err(GitDaemonServeError::Transport)?;
        if read == 0 {
            // Empty clones and advertisement-only clients may close without
            // sending a request. Once any bytes arrive, ordinary framing and
            // negotiation checks apply, including to an empty visible view.
            if !received_negotiation && repository.advertised_refs().is_empty() {
                return Ok(GitDaemonSessionOutcome::EmptyRepository(
                    GitDaemonAdvertisementReceipt { request },
                ));
            }
            machine.finish().map_err(|error| {
                GitDaemonServeError::Transport(GitDaemonTransportRefusal::Wire(error))
            })?;
            return Err(GitDaemonServeError::Transport(
                GitDaemonTransportRefusal::IncompleteNegotiation,
            ));
        }
        received_negotiation = true;

        let transition = machine
            .push_bytes(&input[..read], repository)
            .map_err(|error| {
                GitDaemonServeError::Transport(report_upload_wire_refusal(
                    writer,
                    error,
                    &limits,
                    session_deadline,
                ))
            })?;
        if let Some(refusal) = refuse_unserved_filter(writer, &transition.events, &limits) {
            return Err(GitDaemonServeError::Transport(refusal));
        }
        // Preserve interactive negotiation, but do not announce the final
        // ACK/NAK or packfile section until its selected pack is prepared.
        // A public resource refusal can then be a normal ERR packet, even
        // for a quiet client or one that did not negotiate sideband.
        if !transition
            .events
            .iter()
            .any(|event| matches!(event, WireEvent::PackRequested(_)))
        {
            write_packet_group(writer, &transition.output, &limits)
                .map_err(GitDaemonServeError::Transport)?;
        }

        if machine.has_ended() {
            // The client ended the session with a flush before any want, as
            // `git ls-remote` does once it has the advertisement.
            return Ok(GitDaemonSessionOutcome::EmptyRepository(
                GitDaemonAdvertisementReceipt { request },
            ));
        }
        for event in transition.events {
            let WireEvent::PackRequested(pack_request) = event else {
                continue;
            };
            if !machine.is_complete() {
                return Err(GitDaemonServeError::Transport(
                    GitDaemonTransportRefusal::IncompleteNegotiation,
                ));
            }
            serve_selected_pack(
                writer,
                &request,
                &pack_request,
                &transition.output,
                keepalive,
                public_pack_refusal,
                &limits,
                session_deadline,
                &mut build_pack,
            )?;
            return Ok(GitDaemonSessionOutcome::Pack(GitDaemonSessionReceipt {
                request,
                pack_request,
            }));
        }
    }
}

/// Serves one bounded protocol-v2 upload-pack session after a `version=2`
/// daemon greeting selected this lane.
///
/// The server capability advertisement is built here rather than reusing the
/// legacy capability set because protocol v2 advertises command names and
/// feature values (`ls-refs`, `fetch`, `object-format`) instead of the v0/v1
/// keyword set. Metadata and acknowledgment-only commands reset their request
/// fields so the same connection can carry another independent v2 command.
/// A pack-producing fetch terminates the session.
fn serve_v2_upload_pack_after_greeting<R, W, BuildPack, Payload, PackError>(
    reader: &mut R,
    writer: &mut W,
    request: GitDaemonRequest,
    repository: &impl UploadPackRepository,
    supports_filter: bool,
    limits: WireLimits,
    session_deadline: Option<&GitDaemonSessionDeadline>,
    keepalive: UploadKeepalive,
    public_pack_refusal: fn(&PackError) -> Option<Vec<u8>>,
    mut build_pack: BuildPack,
) -> Result<GitDaemonSessionOutcome, GitDaemonServeError<PackError>>
where
    R: Read,
    W: Write + Send,
    BuildPack:
        FnMut(&GitDaemonRequest, &PackRequest) -> Result<Payload, GitDaemonServeError<PackError>>,
    Payload: PackPayloadSource,
    PackError: Display,
{
    check_session_deadline(session_deadline, "prepare protocol-v2 advertisement")
        .map_err(GitDaemonServeError::Transport)?;
    let object_format = match repository.object_format() {
        fgit_wire::GitObjectFormat::Sha1 => "sha1",
        fgit_wire::GitObjectFormat::Sha256 => "sha256",
    };
    let mut advertisement_packets = vec![
        Packet::Data(b"version 2\n".to_vec()),
        // Upstream advertises `unborn`: without it a v2 client never asks for
        // an empty repository's HEAD, and its clone falls back to its own default.
        Packet::Data(b"ls-refs=unborn\n".to_vec()),
        Packet::Data(v2_fetch_capability(repository, supports_filter)),
        Packet::Data(format!("object-format={object_format}\n").into_bytes()),
        Packet::Flush,
    ];
    if repository.supports_object_info() {
        advertisement_packets.insert(
            advertisement_packets.len() - 1,
            Packet::Data(b"object-info\n".to_vec()),
        );
    }
    let server_capabilities = Capabilities::parse_v2_advertisement(&advertisement_packets, &limits)
        .map_err(|error| GitDaemonServeError::Transport(GitDaemonTransportRefusal::Wire(error)))?;
    write_packet_group(writer, &advertisement_packets, &limits)
        .map_err(GitDaemonServeError::Transport)?;

    let fresh_machine = || -> Result<V2UploadPack, GitDaemonServeError<PackError>> {
        V2UploadPack::new(server_capabilities.clone(), limits.clone())
            .map(V2UploadPack::with_shallow_updates)
            .map_err(|error| GitDaemonServeError::Transport(GitDaemonTransportRefusal::Wire(error)))
    };
    let mut machine = fresh_machine()?;
    let mut metadata_completed = false;
    let mut input = [0_u8; 16 * 1024];
    loop {
        let read = reader.read(&mut input).map_err(|source| {
            GitDaemonServeError::Transport(GitDaemonTransportRefusal::Io {
                operation: "read protocol-v2 command stream",
                source,
            })
        })?;
        if read == 0 {
            machine.finish().map_err(|error| {
                GitDaemonServeError::Transport(GitDaemonTransportRefusal::Wire(error))
            })?;
            if (metadata_completed || machine.has_completed_negotiation())
                && machine.is_awaiting_command()
            {
                // Completed metadata and have-only negotiation sessions need
                // no pack. A partially received next command still refuses.
                return Ok(GitDaemonSessionOutcome::EmptyRepository(
                    GitDaemonAdvertisementReceipt { request },
                ));
            }
            return Err(GitDaemonServeError::Transport(
                GitDaemonTransportRefusal::IncompleteNegotiation,
            ));
        }

        let transition = machine
            .push_bytes(&input[..read], repository)
            .map_err(|error| {
                GitDaemonServeError::Transport(report_upload_wire_refusal(
                    writer,
                    error,
                    &limits,
                    session_deadline,
                ))
            })?;
        if let Some(refusal) = refuse_unserved_filter(writer, &transition.events, &limits) {
            return Err(GitDaemonServeError::Transport(refusal));
        }
        if !transition
            .events
            .iter()
            .any(|event| matches!(event, WireEvent::PackRequested(_)))
        {
            write_packet_group(writer, &transition.output, &limits)
                .map_err(GitDaemonServeError::Transport)?;
        }

        for event in transition.events {
            match event {
                WireEvent::LsRefs { .. } | WireEvent::ObjectInfo { .. } => {
                    metadata_completed = true;
                }
                WireEvent::PackRequested(pack_request) => {
                    serve_selected_pack(
                        writer,
                        &request,
                        &pack_request,
                        &transition.output,
                        keepalive,
                        public_pack_refusal,
                        &limits,
                        session_deadline,
                        &mut build_pack,
                    )?;
                    return Ok(GitDaemonSessionOutcome::Pack(GitDaemonSessionReceipt {
                        request,
                        pack_request,
                    }));
                }
                WireEvent::Common(_) => {}
            }
        }
        if machine.has_ended() {
            // The client ended the session with a flush-pkt where a command
            // belongs, as git does after an ls-refs that needs no fetch.
            return Ok(GitDaemonSessionOutcome::EmptyRepository(
                GitDaemonAdvertisementReceipt { request },
            ));
        }
    }
}

/// Builds one selected pack and writes it after the deferred negotiation
/// prefix (the final ACK/NAK, or the v2 sections through `packfile`).
///
/// With keepalives enabled and a sideband pack, a preparation that stays
/// quiet for one interval releases the prefix early and then writes one empty
/// band-1 packet per interval, as upstream's `uploadpack.keepAlive`
/// (frankengit-bqhn). Early writes share the session's work clock. A refusal
/// after the prefix can only be a band-3 message; one before it keeps the
/// existing ERR-before-prefix behavior.
fn serve_selected_pack<W, BuildPack, Payload, PackError>(
    writer: &mut W,
    request: &GitDaemonRequest,
    pack_request: &PackRequest,
    deferred_output: &[Packet],
    keepalive: UploadKeepalive,
    public_pack_refusal: fn(&PackError) -> Option<Vec<u8>>,
    limits: &WireLimits,
    session_deadline: Option<&GitDaemonSessionDeadline>,
    build_pack: &mut BuildPack,
) -> Result<(), GitDaemonServeError<PackError>>
where
    W: Write + Send,
    BuildPack:
        FnMut(&GitDaemonRequest, &PackRequest) -> Result<Payload, GitDaemonServeError<PackError>>,
    Payload: PackPayloadSource,
    PackError: Display,
{
    check_selected_pack_deadline(writer, limits, session_deadline)
        .map_err(GitDaemonServeError::Transport)?;
    let interval = if pack_request.options.sideband_64k() {
        keepalive.interval()
    } else {
        None
    };
    let mut early = DaemonEarlyOutput {
        writer: &mut *writer,
        deferred_output,
        limits,
        deadline: session_deadline,
        started: false,
    };
    let (built, keepalive_failure) = upload_keepalive::prepare_with_keepalive(
        interval,
        &mut early,
        DaemonEarlyOutput::beat,
        || build_pack(request, pack_request),
    )
    .map_err(|source| {
        GitDaemonServeError::Transport(GitDaemonTransportRefusal::Io {
            operation: "start the upload keepalive thread",
            source,
        })
    })?;
    let started = early.started;
    if let Some(error) = keepalive_failure {
        // The client went away (or the write missed the work clock) while
        // the pack was prepared; the abandoned deadline stopped the work.
        return Err(GitDaemonServeError::Transport(error));
    }
    let mut payload = match built {
        Ok(payload) => payload,
        Err(error) if started => {
            let message = match &error {
                GitDaemonServeError::Transport(error) => upload_refusal::transport_line(error),
                GitDaemonServeError::Pack(error) => public_pack_refusal(error),
            }
            .map_or_else(|| error.to_string(), |line| sideband_text(&line));
            let _ = emit_terminal_pack_refusal(
                writer,
                pack_request,
                &message,
                limits,
                session_deadline,
            );
            return Err(error);
        }
        Err(error) => {
            report_selected_pack_refusal(
                writer,
                pack_request,
                &error,
                deferred_output,
                public_pack_refusal,
                limits,
                session_deadline,
            );
            return Err(error);
        }
    };
    if started {
        if let Err(error) = check_session_deadline(session_deadline, "build selected git pack") {
            if let Some(line) = upload_refusal::transport_line(&error) {
                let _ = emit_terminal_pack_refusal(
                    writer,
                    pack_request,
                    &sideband_text(&line),
                    limits,
                    session_deadline,
                );
            }
            return Err(GitDaemonServeError::Transport(error));
        }
    } else {
        check_selected_pack_deadline(writer, limits, session_deadline)
            .map_err(GitDaemonServeError::Transport)?;
        write_packet_group(writer, deferred_output, limits)
            .map_err(GitDaemonServeError::Transport)?;
    }
    emit_pack_payload(writer, &mut payload, pack_request, limits, session_deadline)
        .map_err(GitDaemonServeError::Transport)
}

/// The output an upload session's keepalive thread may write while the
/// selected pack is prepared (frankengit-bqhn).
struct DaemonEarlyOutput<'a, W> {
    writer: &'a mut W,
    deferred_output: &'a [Packet],
    limits: &'a WireLimits,
    deadline: Option<&'a GitDaemonSessionDeadline>,
    started: bool,
}

impl<W: Write> DaemonEarlyOutput<'_, W> {
    /// The deferred prefix the first time, then one empty band-1 packet. A
    /// failed write abandons the session deadline, which the preparation's
    /// liveness checks observe.
    fn beat(&mut self) -> Result<(), GitDaemonTransportRefusal> {
        if self.deadline.is_some_and(GitDaemonSessionDeadline::expired) {
            // The work clock is spent: the preparation is about to refuse on
            // it, and no early byte may race that report.
            return Ok(());
        }
        let result = if self.started {
            write_packet_group(self.writer, &[Packet::Data(vec![1])], self.limits)
        } else {
            write_packet_group(self.writer, self.deferred_output, self.limits)
                .inspect(|()| self.started = true)
        };
        if result.is_err()
            && let Some(deadline) = self.deadline
        {
            deadline.abandon();
        }
        result
    }
}

/// The text of an allowlisted `ERR` line without its framing, for band 3.
fn sideband_text(line: &[u8]) -> String {
    let text = line.strip_prefix(b"ERR ").unwrap_or(line);
    String::from_utf8_lossy(text.strip_suffix(b"\n").unwrap_or(text)).into_owned()
}

/// Accepts and completes one git-daemon upload-pack connection.
///
/// A node-owned listener loop owns repetition, shutdown requests, and the
/// in-flight-session drain. This one-shot primitive performs the protocol
/// session and sends the server write-half EOF after raw V0 pack bytes, which
/// is the completion marker required by legacy clients.
pub fn serve_git_daemon_tcp_once<BuildPack, Payload, PackError>(
    listener: &TcpListener,
    repository: &impl UploadPackRepository,
    capabilities: Capabilities,
    limits: WireLimits,
    session_timeout: GitDaemonSessionTimeout,
    mut build_pack: BuildPack,
) -> Result<GitDaemonSessionOutcome, GitDaemonServeError<PackError>>
where
    BuildPack: FnMut(&GitDaemonRequest, &PackRequest) -> Result<Payload, PackError>,
    Payload: PackPayloadSource,
    PackError: Display,
{
    let (mut stream, _) = listener.accept().map_err(|source| {
        GitDaemonServeError::Transport(GitDaemonTransportRefusal::Io {
            operation: "accept git-daemon connection",
            source,
        })
    })?;
    let mut response_stream = stream.try_clone().map_err(|source| {
        GitDaemonServeError::Transport(GitDaemonTransportRefusal::Io {
            operation: "duplicate git-daemon connection for response writes",
            source,
        })
    })?;
    let deadline =
        GitDaemonSessionDeadline::new(session_timeout, GitDaemonSessionWorkScaling::DEFAULT);
    let mut reader = DeadlineTcpStream::new(&mut stream, deadline.clone());
    let mut writer = DeadlineTcpStream::new(&mut response_stream, deadline.clone());
    let request = read_git_daemon_request(&mut reader, &limits)
        .map_err(classify_session_deadline)
        .map_err(GitDaemonServeError::Transport)?;
    let receipt = serve_git_daemon_upload_pack_after_greeting(
        &mut reader,
        &mut writer,
        request,
        repository,
        capabilities,
        limits,
        Some(&deadline),
        UploadKeepalive::DISABLED,
        |_| None,
        |request, pack_request| {
            build_pack(request, pack_request).map_err(GitDaemonServeError::Pack)
        },
    )
    .map_err(classify_session_serve_error)?;
    response_stream
        .shutdown(Shutdown::Write)
        .map_err(|source| {
            GitDaemonServeError::Transport(GitDaemonTransportRefusal::Io {
                operation: "send git-daemon response EOF",
                source,
            })
        })?;
    Ok(receipt)
}

fn parse_git_daemon_request_payload(
    payload: &[u8],
) -> Result<GitDaemonRequest, GitDaemonTransportRefusal> {
    let Some(terminator) = payload.iter().position(|byte| *byte == 0) else {
        return Err(GitDaemonTransportRefusal::MissingGreetingTerminator);
    };
    let service_and_path = &payload[..terminator];
    let parameters = &payload[terminator + 1..];
    if !parameters.is_empty() && !parameters.ends_with(&[0]) {
        return Err(GitDaemonTransportRefusal::MissingGreetingTerminator);
    }
    let Some(separator) = service_and_path.iter().position(|byte| *byte == b' ') else {
        return Err(GitDaemonTransportRefusal::MalformedServiceRequest);
    };
    let service = &service_and_path[..separator];
    let is_upload = service == b"git-upload-pack";
    if !is_upload && service != b"git-receive-pack" {
        return Err(GitDaemonTransportRefusal::UnsupportedService {
            service_bytes: service.len(),
        });
    }
    let repository_path = GitDaemonRepositoryPath::parse(&service_and_path[separator + 1..])?;
    let service = git_protocol_service(is_upload, parameters.split(|byte| *byte == 0))?;
    Ok(GitDaemonRequest {
        repository_path,
        service,
    })
}

/// The Git service one protocol-parameter list selects: NUL-separated
/// git-daemon greeting parameters, or the `:`-separated `GIT_PROTOCOL` value
/// an SSH client sends. Exactly one rule for both transports: at most one
/// `version=` entry, versions 0 (absent), 1 and 2, other entries ignored.
pub(crate) fn git_protocol_service<'a>(
    is_upload: bool,
    parameters: impl IntoIterator<Item = &'a [u8]>,
) -> Result<GitDaemonService, GitDaemonTransportRefusal> {
    let mut requested_version = None;
    for parameter in parameters {
        if parameter.is_empty() {
            continue;
        }
        let Some(version) = parameter.strip_prefix(b"version=") else {
            continue;
        };
        if requested_version.is_some() {
            return Err(GitDaemonTransportRefusal::DuplicateProtocolVersion);
        }
        requested_version = Some(version);
    }
    Ok(if is_upload {
        GitDaemonService::UploadPack(match requested_version {
            None => UploadPackVersion::V0,
            Some(b"1") => UploadPackVersion::V1,
            Some(b"2") => UploadPackVersion::V2,
            Some(version) => {
                return Err(GitDaemonTransportRefusal::UnsupportedProtocolVersion {
                    version_bytes: version.len(),
                });
            }
        })
    } else {
        // Mirror upstream receive-pack: it understands only the v0/v1 shape,
        // ignores a `version=2` request, and still refuses a parameter that
        // names a version no Git speaks at all.
        match requested_version {
            None | Some(b"1" | b"2") => GitDaemonService::ReceivePack,
            Some(version) => {
                return Err(GitDaemonTransportRefusal::UnsupportedProtocolVersion {
                    version_bytes: version.len(),
                });
            }
        }
    })
}

fn read_git_daemon_request(
    reader: &mut impl Read,
    limits: &WireLimits,
) -> Result<GitDaemonRequest, GitDaemonTransportRefusal> {
    let mut header = [0_u8; 4];
    reader
        .read_exact(&mut header)
        .map_err(|source| GitDaemonTransportRefusal::Io {
            operation: "read git-daemon greeting header",
            source,
        })?;
    let declared = git_daemon_packet_length(header)?;
    if declared < 4 {
        return Err(GitDaemonTransportRefusal::GreetingControlPacket);
    }
    if declared > limits.max_packet_bytes {
        return Err(GitDaemonTransportRefusal::GreetingPacketTooLarge {
            declared,
            maximum: limits.max_packet_bytes,
        });
    }
    let mut frame = Vec::new();
    frame
        .try_reserve_exact(declared)
        .map_err(|_| GitDaemonTransportRefusal::Wire(WireError::AllocationFailure))?;
    frame.extend_from_slice(&header);
    let payload_length = declared
        .checked_sub(header.len())
        .ok_or(GitDaemonTransportRefusal::GreetingPacketTooSmall { declared })?;
    let original_length = frame.len();
    frame.resize(declared, 0);
    reader
        .read_exact(&mut frame[original_length..original_length + payload_length])
        .map_err(|source| GitDaemonTransportRefusal::Io {
            operation: "read git-daemon greeting payload",
            source,
        })?;
    parse_git_daemon_request(&frame, limits.clone())
}

fn git_daemon_packet_length(header: [u8; 4]) -> Result<usize, GitDaemonTransportRefusal> {
    let mut declared = 0_usize;
    for byte in header {
        let digit = match byte {
            b'0'..=b'9' => usize::from(byte - b'0'),
            b'a'..=b'f' => usize::from(byte - b'a') + 10,
            b'A'..=b'F' => usize::from(byte - b'A') + 10,
            _ => return Err(GitDaemonTransportRefusal::InvalidGreetingLength),
        };
        declared = declared
            .checked_mul(16)
            .and_then(|value| value.checked_add(digit))
            .ok_or(GitDaemonTransportRefusal::InvalidGreetingLength)?;
    }
    Ok(declared)
}

/// Everything one receive-pack daemon session needs beyond its two streams.
struct ReceivePackSessionInputs<'a> {
    deadline: GitDaemonSessionDeadline,
    principal: PrincipalId,
    materialized: &'a MaterializedAdmission,
    greeting: GitDaemonRequest,
}

/// Reads one bounded pkt-line frame, returning its exact raw bytes and the
/// decoded packet. Control packets other than flush are refused: the v0/v1
/// receive-pack command section has no delimiter or response-end grammar.
fn read_receive_frame(
    reader: &mut impl Read,
    limits: &WireLimits,
) -> Result<(Vec<u8>, Packet), GitDaemonTransportRefusal> {
    let mut header = [0_u8; 4];
    reader
        .read_exact(&mut header)
        .map_err(|source| GitDaemonTransportRefusal::Io {
            operation: "read receive-pack pkt-line header",
            source,
        })?;
    let declared = git_daemon_packet_length(header)?;
    if declared == 0 {
        return Ok((header.to_vec(), Packet::Flush));
    }
    if declared < 4 {
        return Err(GitDaemonTransportRefusal::GreetingControlPacket);
    }
    if declared > limits.max_packet_bytes {
        return Err(GitDaemonTransportRefusal::GreetingPacketTooLarge {
            declared,
            maximum: limits.max_packet_bytes,
        });
    }
    let mut payload = vec![0_u8; declared - 4];
    reader
        .read_exact(&mut payload)
        .map_err(|source| GitDaemonTransportRefusal::Io {
            operation: "read receive-pack pkt-line payload",
            source,
        })?;
    let mut raw = header.to_vec();
    raw.extend_from_slice(&payload);
    Ok((raw, Packet::Data(payload)))
}

/// Report-status notice for a push whose admission could not finish inside
/// the configured receive session envelope.
///
/// The outcome is genuinely unknown — cancellation never proves non-commit
/// (section 5.2) — so the notice names the idempotent resolution rather than
/// claiming the push failed. ASCII, control-free, and far under the
/// report-status message ceiling.
const RECEIVE_PROCESSING_EXHAUSTED_MESSAGE: &[u8] = b"receive processing deadline exceeded; push outcome unknown: retry the identical push to resolve it idempotently";

/// Builds a bounded, wire-safe report-status message from a receive refusal.
///
/// report-status forbids a NUL, CR, LF, or empty message and caps its length,
/// so control bytes become spaces, the text is capped well under the negotiated
/// ceiling, and an empty rendering falls back to a fixed reason.
fn receive_rejection_message(
    refusal: &NodeReceiveTransportRefusal,
    max_status_message_bytes: usize,
) -> Vec<u8> {
    let text = match refusal {
        // A Git client chooses no key; the same push is the same request.
        NodeReceiveTransportRefusal::Admission(error)
            if matches!(**error, AdmissionError::ValidationBasisMoved) =>
        {
            receive_refusal::OVERTAKEN.to_owned()
        }
        other => other.to_string(),
    };
    let mut message: Vec<u8> = text
        .into_bytes()
        .into_iter()
        .map(|byte| {
            if byte == 0 || byte == b'\r' || byte == b'\n' {
                b' '
            } else {
                byte
            }
        })
        .collect();
    let cap = max_status_message_bytes.clamp(1, 512);
    if message.len() > cap {
        message.truncate(cap);
    }
    if message.is_empty() {
        message = b"receive rejected".to_vec();
    }
    message
}

fn write_packet_group(
    writer: &mut impl Write,
    packets: &[Packet],
    limits: &WireLimits,
) -> Result<(), GitDaemonTransportRefusal> {
    let bytes = encode_packets(packets, limits).map_err(GitDaemonTransportRefusal::Wire)?;
    writer
        .write_all(&bytes)
        .map_err(|source| GitDaemonTransportRefusal::Io {
            operation: "write git-daemon pkt-line response",
            source,
        })?;
    writer
        .flush()
        .map_err(|source| GitDaemonTransportRefusal::Io {
            operation: "flush git-daemon pkt-line response",
            source,
        })
}

fn emit_pack_payload(
    writer: &mut impl Write,
    payload: &mut impl PackPayloadSource,
    request: &PackRequest,
    limits: &WireLimits,
    session_deadline: Option<&GitDaemonSessionDeadline>,
) -> Result<(), GitDaemonTransportRefusal> {
    let maximum_chunk_bytes = if request.options.sideband_64k() {
        limits
            .max_packet_bytes
            .checked_sub(5)
            .ok_or(GitDaemonTransportRefusal::Wire(WireError::InvalidLimit {
                field: "max_packet_bytes for sideband pack source",
            }))?
    } else {
        limits.max_packet_bytes
    };
    loop {
        check_session_deadline(session_deadline, "read materialized git pack payload")?;
        let chunk = payload
            .next_chunk(maximum_chunk_bytes)
            .map_err(GitDaemonTransportRefusal::Wire)?;
        check_session_deadline(session_deadline, "read materialized git pack payload")?;
        let Some(chunk) = chunk else {
            break;
        };
        if chunk.len() > maximum_chunk_bytes {
            return Err(GitDaemonTransportRefusal::Wire(
                WireError::PackChunkTooLarge {
                    observed: chunk.len(),
                    limit: maximum_chunk_bytes,
                },
            ));
        }
        if request.options.sideband_64k() {
            check_session_deadline(session_deadline, "write sideband git pack payload")?;
            let packets =
                sideband_pack_chunk(&chunk, limits).map_err(GitDaemonTransportRefusal::Wire)?;
            write_packet_group(writer, &packets, limits)?;
        } else {
            check_session_deadline(session_deadline, "write raw git pack payload")?;
            writer
                .write_all(&chunk)
                .map_err(|source| GitDaemonTransportRefusal::Io {
                    operation: "write raw git pack payload",
                    source,
                })?;
            writer
                .flush()
                .map_err(|source| GitDaemonTransportRefusal::Io {
                    operation: "flush raw git pack payload",
                    source,
                })?;
        }
    }
    if request.options.sideband_64k() {
        write_packet_group(writer, &[Packet::Flush], limits)?;
    }
    Ok(())
}

/// The upstream-worded `ERR` line a stock client reports as a remote error
/// when a pack request names a filter this node does not serve.
fn unserved_filter_error(filter: &str) -> Vec<u8> {
    format!("ERR filter '{filter}' not supported\n").into_bytes()
}

/// The fetch features supplied by this exact repository view, shared by raw
/// Git, SSH and smart HTTP. Parser support alone never advertises ref lookup.
fn v2_fetch_capability(repository: &impl UploadPackRepository, supports_filter: bool) -> Vec<u8> {
    let mut line = b"fetch".to_vec();
    for (enabled, feature) in [
        (repository.supports_shallow(), b"shallow".as_slice()),
        (supports_filter, b"filter".as_slice()),
        (repository.supports_ref_in_want(), b"ref-in-want".as_slice()),
        (true, b"wait-for-done".as_slice()),
    ] {
        if enabled {
            line.push(if line.len() == 5 { b'=' } else { b' ' });
            line.extend_from_slice(feature);
        }
    }
    line.push(b'\n');
    line
}

/// The client-safe upload-pack refusal shared by git://, SSH and smart HTTP.
///
/// Reflected values are the fixed-width object ID or validated exact ref name
/// from this client's want. Hidden, deleted and never-seen targets have the
/// same answer; neither stored object kind nor existence enters the message.
/// Other wire failures keep their existing transport behavior rather than
/// reflecting arbitrary parser input or internal diagnostics.
fn upload_want_error(error: &WireError) -> Option<Vec<u8>> {
    match error {
        WireError::WantNotAdvertised { oid } | WireError::WantNotReachable { oid } => {
            Some(format!("ERR upload-pack: not our ref {oid}\n").into_bytes())
        }
        WireError::UnknownWantedRef { name } if RefName::try_new_one_level(name).is_ok() => {
            let mut line = b"ERR unknown ref ".to_vec();
            line.extend_from_slice(name);
            line.push(b'\n');
            Some(line)
        }
        _ => None,
    }
}

/// Reports an upload negotiation refusal before any pack bytes can escape.
/// The wire refusal remains the local outcome even if the peer has gone away.
fn report_upload_wire_refusal(
    writer: &mut impl Write,
    error: WireError,
    limits: &WireLimits,
    session_deadline: Option<&GitDaemonSessionDeadline>,
) -> GitDaemonTransportRefusal {
    if let Some(line) = upload_want_error(&error) {
        if let Err(expired) = check_session_deadline(session_deadline, "report upload-pack refusal")
        {
            return expired;
        }
        let _ = write_packet_group(writer, &[Packet::Data(line)], limits);
    }
    GitDaemonTransportRefusal::Wire(error)
}

/// The `ERR` line a stock client reports as "remote error" when the visible
/// repository exceeds this server's selected-pack envelope (frankengit-e6jj).
/// It names the governing bounds and the operator flag, never repository
/// content. `None` for every other refusal.
fn upload_envelope_error(
    refusal: &NodeGitDaemonServeRefusal,
    total_bytes: usize,
    object_bytes: usize,
) -> Option<Vec<u8>> {
    let NodeGitDaemonServeRefusal::Pack(pack) = refusal else {
        return None;
    };
    if !matches!(
        **pack,
        NodePackMaterializationRefusal::DisclosureGraph(RefusalCode::ResourceBudgetExceeded)
    ) {
        return None;
    }
    Some(
        format!(
            "ERR repository exceeds this server's upload envelope ({} of objects, {} per \
             object); the operator can raise it with fg serve --pack-max-expanded-mib\n",
            envelope_size(total_bytes),
            envelope_size(object_bytes),
        )
        .into_bytes(),
    )
}

/// Whole MiB when exact, otherwise exact bytes: a limit is never rounded.
fn envelope_size(bytes: usize) -> String {
    const MIB: usize = 1024 * 1024;
    if bytes.is_multiple_of(MIB) {
        format!("{} MiB", bytes / MIB)
    } else {
        format!("{bytes} bytes")
    }
}

impl OneNode {
    /// [`Self::prepare_visible_upload_pack`], telling the client in one `ERR`
    /// packet before advertisement when the session expires or the selected
    /// pack exceeds the envelope. The typed refusal stays the outcome; a client that is
    /// already gone changes nothing about it.
    pub(crate) fn prepare_visible_upload_pack_or_report(
        &self,
        request: &NodeRequestContext,
        materialized: &MaterializedAdmission,
        limits: &WireLimits,
        deadline: &GitDaemonSessionDeadline,
        writer: &mut impl Write,
    ) -> Result<upload_visibility::VisibleUploadPack, NodeGitDaemonServeRefusal> {
        self.prepare_visible_upload_pack(request, materialized, limits, deadline)
            .inspect_err(|refusal| {
                self.report_upload_preflight_refusal(refusal, writer, limits, deadline);
            })
    }

    fn report_upload_preflight_refusal(
        &self,
        refusal: &NodeGitDaemonServeRefusal,
        writer: &mut impl Write,
        limits: &WireLimits,
        deadline: &GitDaemonSessionDeadline,
    ) {
        let object_bytes = self
            .selected_pack_limits
            .max_object_bytes
            .min(usize::try_from(self.max_object_bytes).unwrap_or(usize::MAX));
        let line = match refusal {
            NodeGitDaemonServeRefusal::Transport(error) => upload_refusal::transport_line(error),
            _ => upload_envelope_error(
                refusal,
                self.selected_pack_limits.max_total_expanded_bytes,
                object_bytes,
            ),
        };
        if let Some(line) = line {
            let _ = emit_terminal_upload_error(writer, line, limits, Some(deadline));
        }
    }
}

/// Refuses a pack request whose filter this node does not serve, the way
/// upstream upload-pack does: one `ERR` packet in place of the transition's
/// negotiation output, so the client reports "remote error: filter '<name>'
/// not supported" rather than a hang-up or a truncated pack. `None` when
/// every requested filter term is served.
fn refuse_unserved_filter(
    writer: &mut impl Write,
    events: &[WireEvent],
    limits: &WireLimits,
) -> Option<GitDaemonTransportRefusal> {
    let filter = events.iter().find_map(|event| match event {
        WireEvent::PackRequested(request) => request
            .filter
            .as_ref()
            .and_then(upload_visibility::unserved_filter_name),
        WireEvent::LsRefs { .. } | WireEvent::ObjectInfo { .. } | WireEvent::Common(_) => None,
    })?;
    // The typed refusal is the outcome; a client that is already gone
    // changes nothing about it.
    let _ = write_packet_group(
        writer,
        &[Packet::Data(unserved_filter_error(filter))],
        limits,
    );
    Some(GitDaemonTransportRefusal::UnservedFilter { filter })
}

fn check_selected_pack_deadline(
    writer: &mut impl Write,
    limits: &WireLimits,
    deadline: Option<&GitDaemonSessionDeadline>,
) -> Result<(), GitDaemonTransportRefusal> {
    if let Err(error) = check_session_deadline(deadline, "build selected git pack") {
        if let Some(line) = upload_refusal::transport_line(&error) {
            let _ = emit_terminal_upload_error(writer, line, limits, deadline);
        }
        return Err(error);
    }
    Ok(())
}

/// Reports only an allowlisted failure as ERR before the deferred negotiation
/// prefix. Other errors preserve the generic adapter's previous prefix and
/// sideband behavior; a classifier must never expose arbitrary Display text.
fn report_selected_pack_refusal<PackError: Display>(
    writer: &mut impl Write,
    request: &PackRequest,
    error: &GitDaemonServeError<PackError>,
    deferred_output: &[Packet],
    public_pack_refusal: fn(&PackError) -> Option<Vec<u8>>,
    limits: &WireLimits,
    deadline: Option<&GitDaemonSessionDeadline>,
) {
    let line = match error {
        GitDaemonServeError::Transport(error) => upload_refusal::transport_line(error),
        GitDaemonServeError::Pack(error) => public_pack_refusal(error),
    };
    if let Some(line) = line {
        let _ = emit_terminal_upload_error(writer, line, limits, deadline);
    } else {
        if let Some(deadline) = deadline {
            deadline.begin_terminal_response();
        }
        if write_packet_group(writer, deferred_output, limits).is_ok() {
            let _ =
                emit_terminal_pack_refusal(writer, request, &error.to_string(), limits, deadline);
        }
    }
}

fn emit_terminal_upload_error(
    writer: &mut impl Write,
    line: Vec<u8>,
    limits: &WireLimits,
    deadline: Option<&GitDaemonSessionDeadline>,
) -> Result<(), GitDaemonTransportRefusal> {
    if let Some(deadline) = deadline {
        deadline.begin_terminal_response();
    }
    write_packet_group(writer, &[Packet::Data(line)], limits)
}

/// A terminal error gets its own finite write attempt even when work timed
/// out. This cannot reopen Git reads or resume pack computation.
fn emit_terminal_pack_refusal(
    writer: &mut impl Write,
    request: &PackRequest,
    message: &str,
    limits: &WireLimits,
    deadline: Option<&GitDaemonSessionDeadline>,
) -> Result<(), GitDaemonTransportRefusal> {
    if let Some(deadline) = deadline {
        deadline.begin_terminal_response();
    }
    emit_pack_build_refusal(writer, request, message, limits)
}

/// Surfaces a selected-pack build refusal to a sideband-negotiated client as
/// one Fatal sideband message before the session ends, so an over-envelope or
/// budget-exhausted build is diagnosable (the client prints the band-3 text)
/// instead of a bare early EOF (frankengit-e6jj). A client that negotiated no
/// sideband channel learns nothing further, which matches upstream's
/// mid-service failure shape; the serve run still records the typed refusal.
fn emit_pack_build_refusal(
    writer: &mut impl Write,
    pack_request: &PackRequest,
    message: &str,
    limits: &WireLimits,
) -> Result<(), GitDaemonTransportRefusal> {
    if !pack_request.options.sideband_64k() {
        return Ok(());
    }
    let sanitized: Vec<u8> = message
        .bytes()
        .map(|byte| {
            if byte == 0 || byte == b'\r' || byte == b'\n' {
                b' '
            } else {
                byte
            }
        })
        .take(512)
        .collect();
    let mut packets = encode_sideband_64k(SidebandBand::Fatal, &sanitized, limits)
        .map_err(GitDaemonTransportRefusal::Wire)?;
    packets.push(Packet::Flush);
    write_packet_group(writer, &packets, limits)
}

/// A stale-bearing repository-resolution input presented to a node open.
///
/// The variants remain distinct at the public boundary even though they all
/// carry an authenticated incarnation comparison. A token, cache, location,
/// and transport target are independently hostile inputs; accepting one
/// because another caller happened to carry the current incarnation would
/// leave an unguarded resolution path after delete/recreate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepositoryResolutionInput {
    /// A direct programmatic node-open expectation.
    DirectOpen(RepositoryIncarnationId),
    /// An externally carried capability or access token.
    CapabilityToken(RepositoryIncarnationId),
    /// A derived cache record.
    CacheEntry(RepositoryIncarnationId),
    /// An immutable-object placement or location record.
    ObjectLocation(RepositoryIncarnationId),
    /// A transport request target.
    TransportTarget(RepositoryIncarnationId),
}

impl RepositoryResolutionInput {
    /// The exact incarnation named by this untrusted input.
    #[must_use]
    pub const fn repository_incarnation_id(self) -> RepositoryIncarnationId {
        match self {
            Self::DirectOpen(id)
            | Self::CapabilityToken(id)
            | Self::CacheEntry(id)
            | Self::ObjectLocation(id)
            | Self::TransportTarget(id) => id,
        }
    }
}

/// A caller-supplied creation key kept out of diagnostic output.
///
/// The canonical creation body commits only to this key's digest. Raw key
/// bytes remain transient and must not leak if an operator logs `NodeConfig`.
#[derive(Clone)]
struct CreationIdempotencyKeyInput(Vec<u8>);

impl fmt::Debug for CreationIdempotencyKeyInput {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("CreationIdempotencyKeyInput(<redacted>)")
    }
}

/// Operator-configured Prometheus metrics serving and off-path sampling options
/// (`frankengit-epic-zy8q.66`).
#[derive(Clone, Debug)]
pub struct HttpMetricsConfig {
    /// Optional dedicated loopback bind address (`--metrics-address 127.0.0.1:<port>`).
    pub listen_address: Option<std::net::SocketAddr>,
    /// Optional directory holding JSON `fg import` receipt files (`--import-receipts-dir`).
    pub import_receipts_dir: Option<PathBuf>,
    /// Optional latest backup receipt file or directory (`--backup-receipt-file`).
    pub backup_receipt_path: Option<PathBuf>,
    /// Background off-path storage/disk sampling interval (default 30s).
    pub sample_interval: Duration,
    /// Optional shared slot populated with the actual bound metrics address before readiness.
    pub bound_address: Option<Arc<Mutex<Option<std::net::SocketAddr>>>>,
}

impl Default for HttpMetricsConfig {
    fn default() -> Self {
        Self {
            listen_address: None,
            import_receipts_dir: None,
            backup_receipt_path: None,
            sample_interval: Duration::from_secs(30),
            bound_address: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct NodeFeatureFlags(u16);

impl NodeFeatureFlags {
    const NONE: Self = Self(0);
    const ADAPTIVE_PACK_COMPRESSION: u16 = 1 << 0;
    const PERSISTENT_GRAPH_ANCESTRY: u16 = 1 << 1;
    const UPLOAD_PACK_REF_IN_WANT: u16 = 1 << 2;
    const UPLOAD_PACK_OBJECT_INFO: u16 = 1 << 3;
    const UPLOAD_VISIBILITY_WARMUP: u16 = 1 << 4;
    const PERSISTENT_UPLOAD_VISIBILITY: u16 = 1 << 5;
    const HTTP_PROTECTION_ADMIN: u16 = 1 << 6;
    const HTTP_DEFAULT_BRANCH_ADMIN: u16 = 1 << 7;
    const HTTP_QUEUE_MANAGEMENT: u16 = 1 << 8;
    const HTTP_QUEUE_LANDINGS: u16 = 1 << 9;
    const HTTP_DISCUSSIONS: u16 = 1 << 10;
    const DELTA_BASE_ARBORESCENCE: u16 = 1 << 11;

    const fn has(self, flag: u16) -> bool {
        (self.0 & flag) != 0
    }

    const fn set(&mut self, flag: u16, enabled: bool) {
        if enabled {
            self.0 |= flag;
        } else {
            self.0 &= !flag;
        }
    }
}

/// Validated HTTP ingress protection policy (`frankengit-http-idle-connection-lockout-sd5kt`).
///
/// Separates pre-request head reception from `max_in_flight` worker slots so
/// idle or slow unauthenticated TCP connections cannot starve honest clients,
/// and enforces per-peer failed-authentication rate limiting
/// (`SECURITY_THREAT_MODEL.md` §7.5a).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttpIngressPolicy {
    head_timeout: Duration,
    max_pre_head_total: usize,
    max_pre_head_per_peer: usize,
    auth_failure_max_per_window: u32,
    auth_failure_window: Duration,
}

impl HttpIngressPolicy {
    /// Default short deadline for receiving a complete HTTP request head (10 s).
    pub const DEFAULT_HEAD_TIMEOUT: Duration = Duration::from_secs(10);
    /// Upper bound for configurable HTTP head deadline (300 s).
    pub const MAX_HEAD_TIMEOUT: Duration = Duration::from_secs(300);
    /// Default total bound for connections awaiting a complete HTTP head.
    pub const DEFAULT_MAX_PRE_HEAD_TOTAL: usize = 64;
    /// Upper bound for configurable total pre-head connections.
    pub const MAX_PRE_HEAD_TOTAL: usize = 4_096;
    /// Default per-peer bound for connections that have been awaiting a complete
    /// HTTP head for longer than one second (bypassed under trusted-proxy mode
    /// where all traffic shares one IP).
    pub const DEFAULT_MAX_PRE_HEAD_PER_PEER: usize = 8;
    /// Upper bound for configurable per-peer pre-head connections.
    pub const MAX_PRE_HEAD_PER_PEER: usize = 512;
    /// Default per-peer failed authentication ceiling per window.
    pub const DEFAULT_AUTH_FAILURE_LIMIT: u32 = 32;
    /// Upper bound for configurable per-peer failed authentication ceiling.
    pub const MAX_AUTH_FAILURE_LIMIT: u32 = 10_000;
    /// Default sliding window for per-peer failed authentication counting (60 s).
    pub const DEFAULT_AUTH_FAILURE_WINDOW: Duration = Duration::from_secs(60);
    /// Upper bound for configurable failed authentication window (3600 s).
    pub const MAX_AUTH_FAILURE_WINDOW: Duration = Duration::from_secs(3_600);

    /// Returns the validated default HTTP ingress policy.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            head_timeout: Self::DEFAULT_HEAD_TIMEOUT,
            max_pre_head_total: Self::DEFAULT_MAX_PRE_HEAD_TOTAL,
            max_pre_head_per_peer: Self::DEFAULT_MAX_PRE_HEAD_PER_PEER,
            auth_failure_max_per_window: Self::DEFAULT_AUTH_FAILURE_LIMIT,
            auth_failure_window: Self::DEFAULT_AUTH_FAILURE_WINDOW,
        }
    }

    /// Configures the per-connection HTTP request-head deadline.
    pub fn with_head_timeout(mut self, timeout: Duration) -> Result<Self, &'static str> {
        if timeout.is_zero() || timeout > Self::MAX_HEAD_TIMEOUT {
            return Err("HTTP head timeout must be non-zero and at most 300 seconds");
        }
        self.head_timeout = timeout;
        Ok(self)
    }

    /// Configures the total pre-head staging pool ceiling.
    pub const fn with_max_pre_head_total(mut self, max_total: usize) -> Result<Self, &'static str> {
        if max_total == 0 || max_total > Self::MAX_PRE_HEAD_TOTAL {
            return Err("HTTP max pre-head total must be in 1..=4096");
        }
        self.max_pre_head_total = max_total;
        Ok(self)
    }

    /// Configures the per-peer pre-head staging pool ceiling (direct mode).
    pub const fn with_max_pre_head_per_peer(
        mut self,
        max_per_peer: usize,
    ) -> Result<Self, &'static str> {
        if max_per_peer == 0 || max_per_peer > Self::MAX_PRE_HEAD_PER_PEER {
            return Err("HTTP max pre-head per peer must be in 1..=512");
        }
        self.max_pre_head_per_peer = max_per_peer;
        Ok(self)
    }

    /// Configures per-peer failed-authentication rate limiting.
    pub fn with_auth_failure_limit(
        mut self,
        max_per_window: u32,
        window: Duration,
    ) -> Result<Self, &'static str> {
        if max_per_window == 0 || max_per_window > Self::MAX_AUTH_FAILURE_LIMIT {
            return Err("HTTP auth failure limit must be in 1..=10000");
        }
        if window.is_zero() || window > Self::MAX_AUTH_FAILURE_WINDOW {
            return Err("HTTP auth failure window must be non-zero and at most 3600 seconds");
        }
        self.auth_failure_max_per_window = max_per_window;
        self.auth_failure_window = window;
        Ok(self)
    }

    /// Maximum wall-clock time allowed to receive a complete HTTP request head.
    #[must_use]
    pub const fn head_timeout(&self) -> Duration {
        self.head_timeout
    }

    /// Maximum total simultaneous connections awaiting a complete HTTP head.
    #[must_use]
    pub const fn max_pre_head_total(&self) -> usize {
        self.max_pre_head_total
    }

    /// Maximum simultaneous connections per peer IP awaiting an HTTP head.
    #[must_use]
    pub const fn max_pre_head_per_peer(&self) -> usize {
        self.max_pre_head_per_peer
    }

    /// Maximum failed authentication attempts per peer within the window.
    #[must_use]
    pub const fn auth_failure_max_per_window(&self) -> u32 {
        self.auth_failure_max_per_window
    }

    /// Sliding window for per-peer failed authentication counting.
    #[must_use]
    pub const fn auth_failure_window(&self) -> Duration {
        self.auth_failure_window
    }
}

impl Default for HttpIngressPolicy {
    fn default() -> Self {
        Self::new()
    }
}

/// Classifies transient TCP `accept()` failures that must trigger bounded
/// backoff rather than terminating a network listener
/// (`frankengit-http-idle-connection-lockout-sd5kt`).
pub(crate) fn is_transient_accept_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
    ) {
        return true;
    }
    #[cfg(target_os = "linux")]
    if matches!(
        error.raw_os_error(),
        Some(
            12 /* ENOMEM */
            | 23 /* ENFILE */
            | 24 /* EMFILE */
            | 71 /* EPROTO */
            | 103 /* ECONNABORTED */
            | 104 /* ECONNRESET */
            | 105 /* ENOBUFS */
        )
    ) {
        return true;
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    if matches!(
        error.raw_os_error(),
        Some(
            12 /* ENOMEM */
            | 23 /* ENFILE */
            | 24 /* EMFILE */
            | 53 /* ECONNABORTED */
            | 54 /* ECONNRESET */
            | 55 /* ENOBUFS */
        )
    ) {
        return true;
    }
    false
}

/// Explicit inputs for initializing one embedded node.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    storage_root: PathBuf,
    tenant_id: TenantId,
    repository_id: RepositoryId,
    creation_repository_incarnation_id: RepositoryIncarnationId,
    creation_idempotency_key: Option<CreationIdempotencyKeyInput>,
    resolution_input: Option<RepositoryResolutionInput>,
    git_daemon_repository_path: GitDaemonRepositoryPath,
    store_instance: StoreInstanceId,
    authority_limits: AuthorityLimits,
    worker_threads: usize,
    runtime_budgets: BudgetPolicy,
    /// An explicit creation/open expectation. An unspecified value defers to
    /// the authenticated repository configuration when opening an existing
    /// repository, while initialization selects the conservative SHA-1
    /// compatibility profile and persists that selection canonically.
    object_format: Option<GitHashAlgorithm>,
    /// The root layout to commit into a newly created repository's authenticated
    /// configuration. Existing repositories always select their stored layout
    /// when opened; this is never an implicit migration request.
    root_layout: RootLayoutVersion,
    /// The branch a newly created repository's unborn HEAD names; `None` is
    /// `refs/heads/main`. Only [`OneNode::init`] reads it.
    initial_branch: Option<RefName>,
    max_object_bytes: u64,
    segment_limits: SegmentLimits,
    /// The selected-pack write envelope: the planner/writer bounds applied
    /// when canonical content is packed for a client or an export
    /// (frankengit-e6jj). Runtime-only deployment policy; the default is the
    /// documented compatibility profile and a deployment widens it
    /// explicitly.
    selected_pack_limits: PackLimits,
    /// An explicit selected-blob ceiling, separate from the eager import and
    /// metadata ceiling. Explicit blob allowances widen the fabric's stored-file cap.
    selected_pack_blob_limit: Option<usize>,
    /// Runtime-only boolean feature flags (pack compression, derived indexes,
    /// protocol-v2 extensions, and upload-visibility warm-up/persistence).
    feature_flags: NodeFeatureFlags,
    /// Shared authority-CAS contention retry controller (`frankengit-root-doctrine-x2mv.4.37`).
    /// Reopened service children (`NodeLanes`, per-connection handlers) attach to
    /// the same controller so contention observations, e-process regime shifts,
    /// and `AGENTS.md` §8 epoch logs accumulate across the whole process.
    authority_retry_controller: Arc<SharedAdaptiveRetryController>,
    /// Explicit blob allowance for the private file-backed full-bundle importer.
    bundle_import_blob_limit: Option<usize>,
    /// Active cache eviction policy (`S3FifoAdaptive`, `S3FifoStatic`, or
    /// `LruBaseline` rollback) governing pack computation, received-pack,
    /// object-decode, and catalog-residency caches (`frankengit-b74j`).
    eviction_policy: EvictionPolicy,
    /// Power-of-2 sharded S3-FIFO object/decode cache keyed strictly by
    /// `(tenant_id, repository_id, object_format, ObjectDecode, GitOid)`.
    object_decode_cache: Arc<ShardedS3FifoCache<GitOid, CachedDecodedObject>>,
    /// Disposable deterministic pack computations, shared by this service's
    /// independently reopened children. This cache never selects objects or
    /// grants disclosure; each request authenticates its own selected closure.
    pack_computation_cache: Arc<PackComputationCache>,
    /// Independently verified retained representations from ingress or native
    /// output. A hit never selects or authorizes
    /// objects. Optional disk custody must pass native and canonical integrity
    /// verification before it can enter a new service's live cache.
    received_pack_cache: Arc<received_pack::ReceivedPackCache>,
    /// Bounded verified commit metadata reused by merge preparation. Every
    /// consumer still checks its current selected closure and logical budget.
    ancestry_metadata_cache: Arc<ancestry_metadata::AncestryMetadataCache>,
    /// Disposable event-history index. Readers still authenticate their own
    /// exact head, disclosure policy, grants, and selected event payloads.
    event_history_index_cache: Arc<event_history::EventHistoryIndexCache>,
    /// Verified PR/issue history coordinates; every page rechecks selected
    /// payloads and current disclosure policy at its authenticated head.
    aggregate_history_index_cache: Arc<aggregate_history::AggregateHistoryIndexCache>,
    /// Verified historical closure prefix, shared across service children but
    /// revalidated against each request's exact authority basis before reuse.
    admission_closure_cache: Arc<closure_selection::AdmissionClosureCache>,
    /// Disposable exact-head cumulative-outcome cache shared across service
    /// children; every reuse verifies exact head identity or authenticates
    /// a one-batch extension against the authority store.
    outcome_collection_cache: Arc<outcome_collection::OutcomeCollectionCache>,
    /// Verified lexical manifests/catalogs/postings. Every request still
    /// authenticates current source authority and selects its own generation.
    lexical_read_cache: Arc<fgit_graph::lexical::LexicalReadCache>,
    /// The last visible upload-pack projection, shared across service children
    /// and reused only at its exact authority basis (frankengit-8g42).
    upload_visibility_cache: Arc<upload_visibility::VisibleProjectionCache>,
    /// The typed-edge ceiling of one visible upload-pack graph proof. Runtime-only
    /// deployment policy, default [`DEFAULT_UPLOAD_VISIBLE_GRAPH_EDGES`].
    upload_visible_graph_edges: usize,
    /// Keepalives while an upload's selected pack is prepared (frankengit-bqhn).
    upload_keepalive: UploadKeepalive,
    git_daemon_session_timeout: GitDaemonSessionTimeout,
    git_daemon_receive_processing_timeout: GitDaemonReceiveProcessingTimeout,
    /// Work-proportional extension of the git-daemon session envelope: the
    /// effective session budget is the base timeout plus a per-admitted-byte
    /// allowance clamped to a hard ceiling (frankengit-asb8). Runtime-only
    /// deployment policy; it is never persisted into canonical state.
    git_daemon_session_work_scaling: GitDaemonSessionWorkScaling,
    /// The receive-pack size envelope (input, expanded, cache, and per-object
    /// byte ceilings plus command/option bounds) applied to one pushed pack.
    /// Runtime-only deployment policy; the defaults are the documented
    /// compatibility profile and a deployment widens them explicitly.
    git_daemon_receive_limits: ReceiveLimits,
    /// The operator's receive blob ceiling, or `None` to keep every pushed
    /// object at the receive envelope's per-object bound
    /// (frankengit-8llu). Runtime-only deployment policy.
    receive_blob_limit: Option<usize>,
    /// The principal the git-daemon receive-pack lane publishes as, or `None`
    /// to keep the compatibility default: receive-pack refused as an
    /// unsupported service.
    ///
    /// The raw `git://` transport carries no authentication of its own, so the
    /// lane opens only when the operator names the principal explicitly —
    /// exactly the trust model `fg import` already uses for its
    /// operator-supplied principal argument. Identity/policy wiring (FG-042/
    /// FG-043) replaces this with authenticated principals on the
    /// authenticated transports.
    git_daemon_receive_principal: Option<PrincipalId>,
    /// The one browser origin, besides the HTTP listener's own, whose
    /// state-changing requests the HTTP gateway accepts; `None` accepts only
    /// the listener's own origins. Runtime-only deployment policy
    /// (frankengit-root-doctrine-x2mv.4.31).
    http_trusted_origin: Option<HttpTrustedOrigin>,
    /// Optional owner-ratified trusted-proxy serving profile for private
    /// non-loopback `fg serve-http` listeners (`frankengit-epic-zy8q.58`).
    http_trusted_proxy: Option<HttpTrustedProxyProfile>,
    /// Bounded HTTP ingress protection policy: separate pre-head staging pool,
    /// head deadline, and per-peer failed-authentication rate limiting
    /// (`frankengit-http-idle-connection-lockout-sd5kt`).
    http_ingress_policy: HttpIngressPolicy,
    /// Optional operator-owned signed plane channel configuration for inbound
    /// loopback-only typed intents and staged files (`frankengit-epic-zy8q.25`).
    plane_channel: Option<PlaneChannelConfig>,
    /// Optional shared canonical identity/account authority store used by
    /// single- or multi-repository HTTP/SSH listeners (`frankengit-epic-zy8q.26`).
    identity_authority: Option<IdentityAuthorityConfig>,
    /// Optional operator-owned per-account capacity quota state directory
    /// (`frankengit-epic-zy8q.38`).
    capacity_quota: Option<capacity_quota::CapacityQuotaConfig>,
    /// Active per-asset and per-attachment payload byte ceiling in forge custody
    /// (`frankengit-epic-zy8q.32`). Defaults to 64 MiB; hard maximum 512 MiB.
    forge_custody_max_bytes: u64,
    /// Explicit local artifact-fabric custody for the HTTP Git LFS basic
    /// transfer profile. Disabled unless an operator selects a private root;
    /// per-request LFS credentials remain independently required.
    http_lfs_root: Option<PathBuf>,
    /// Optional receive-validation requirement for complete LFS payload custody.
    /// This applies independently of the HTTP transfer endpoint and grants no
    /// publication or payload-read authority to a transport credential.
    receive_lfs_root: Option<PathBuf>,
    /// Opt-in workflow artifact custody reads; transport grants remain separate.
    workflow_artifact_root: Option<PathBuf>,
    /// Optional offline display-only support entitlement file path
    /// (`frankengit-epic-zy8q.65`). Never gates features, serving, or upgrades.
    support_entitlement_file: Option<PathBuf>,
    /// Optional Prometheus `/metrics` listener and off-path sampler settings
    /// (`frankengit-epic-zy8q.66`).
    http_metrics: HttpMetricsConfig,
    /// Shared joint foreground/repair/checkpoint/outbox resource-budget profile
    /// (`frankengit-6cyf`, Plan A4/O2/O5).
    joint_budget_profile: JointBudgetProfile,
    /// Selectable joint-budget controller policy (`lyapunov` default vs
    /// `static` rollback comparator, `frankengit-3a9ci`).
    budget_controller_mode: joint_budget::BudgetControllerMode,
    /// Shared Lyapunov + Mondrian conformal governance state inherited by all
    /// service children opened from this config (`frankengit-3a9ci`).
    lyapunov_governance: Arc<joint_budget::SharedLyapunovGovernance>,
    /// Selectable FlatCombiner adaptive window mode (`adaptive` default vs
    /// `static` instant rollback, `frankengit-x3lm`).
    combiner_window_mode: adaptive_combiner::CombinerWindowMode,
    /// Shared Mondrian CRC + Ramdas e-process + CUSUM + `fgit-witness`
    /// adaptive combiner coordinator inherited by service children (`frankengit-x3lm`).
    adaptive_combiner: Arc<adaptive_combiner::SharedAdaptiveCombiner>,
    /// Which cell this process is, for answers it serves.
    ///
    /// `frankengit-1egm`. Unset by default and typed as such: a deployment that
    /// does not name its cells is a real configuration, not a mistake, and
    /// `ServingCell::Unidentified` says so where a `None` would not.
    ///
    /// Deliberately NOT `store_instance`. That names the authority STORE, and
    /// `establish()` hands every cell sharing one backend the same value --
    /// which is exactly why an authenticated read could not say which cell
    /// served it.
    serving_cell: ServingCell,
}

impl NodeConfig {
    /// Creates a node configuration with no caller-supplied object-format
    /// expectation.
    ///
    /// Existing repositories select their native object domain from the
    /// authenticated configuration body. New repositories use the bounded
    /// SHA-1 compatibility profile unless [`Self::with_object_format`] names a
    /// deliberate creation format.
    #[must_use]
    pub fn new(storage_root: PathBuf, tenant_id: TenantId, repository_id: RepositoryId) -> Self {
        Self {
            storage_root,
            tenant_id,
            repository_id,
            creation_repository_incarnation_id: mint_repository_incarnation_id(),
            creation_idempotency_key: None,
            resolution_input: None,
            git_daemon_repository_path: default_git_daemon_repository_path(repository_id),
            store_instance: StoreInstanceId::from_raw(1),
            // One fresh 16,384-command receive can stage up to eleven immutable
            // bodies per command plus two per microbatch. Keep a finite profile
            // that fits that envelope; existing state and races consume it too.
            authority_limits: AuthorityLimits {
                immutable_slots: 1 << 18,
                ..AuthorityLimits::default()
            },
            serving_cell: ServingCell::Unidentified,
            worker_threads: 1,
            runtime_budgets: BudgetPolicy::finite_defaults(),
            object_format: None,
            root_layout: RootLayoutVersion::LegacyWholeBody,
            initial_branch: None,
            max_object_bytes: DEFAULT_MAX_OBJECT_BYTES,
            segment_limits: SegmentLimits::default(),
            selected_pack_limits: default_selected_pack_limits(),
            selected_pack_blob_limit: None,
            feature_flags: NodeFeatureFlags::NONE,
            authority_retry_controller: Arc::new(SharedAdaptiveRetryController::new()),
            bundle_import_blob_limit: None,
            eviction_policy: EvictionPolicy::S3FifoAdaptive,
            object_decode_cache: Arc::new(ShardedS3FifoCache::new(
                DEFAULT_OBJECT_DECODE_CACHE_BYTES,
                DEFAULT_OBJECT_DECODE_CACHE_ENTRIES,
                EvictionPolicy::S3FifoAdaptive,
                DEFAULT_S3_FIFO_SHARDS,
            )),
            pack_computation_cache: Arc::new(PackComputationCache::with_policy(
                DEFAULT_PACK_CACHE_BYTES,
                PackEvictionPolicy::S3FifoAdaptive,
            )),
            received_pack_cache: Arc::new(received_pack::ReceivedPackCache::with_policy(
                DEFAULT_RECEIVED_PACK_CACHE_BYTES,
                EvictionPolicy::S3FifoAdaptive,
            )),
            ancestry_metadata_cache: Arc::new(ancestry_metadata::AncestryMetadataCache::new(
                DEFAULT_ANCESTRY_METADATA_CACHE_BYTES,
            )),
            event_history_index_cache: Arc::new(event_history::EventHistoryIndexCache::new(
                event_history::DEFAULT_CACHE_BYTES,
            )),
            aggregate_history_index_cache: Arc::new(
                aggregate_history::AggregateHistoryIndexCache::new(
                    aggregate_history::DEFAULT_CACHE_BYTES,
                ),
            ),
            admission_closure_cache: Arc::new(closure_selection::AdmissionClosureCache::default()),
            outcome_collection_cache: Arc::new(outcome_collection::OutcomeCollectionCache::new()),
            lexical_read_cache: Arc::new(fgit_graph::lexical::LexicalReadCache::new(
                fgit_graph::lexical::DEFAULT_LEXICAL_CACHE_BYTES,
            )),
            upload_visibility_cache: Arc::default(),
            upload_visible_graph_edges: DEFAULT_UPLOAD_VISIBLE_GRAPH_EDGES,
            upload_keepalive: UploadKeepalive::DISABLED,
            git_daemon_session_timeout: GitDaemonSessionTimeout::DEFAULT,
            git_daemon_receive_processing_timeout: GitDaemonReceiveProcessingTimeout::DEFAULT,
            git_daemon_session_work_scaling: GitDaemonSessionWorkScaling::DEFAULT,
            git_daemon_receive_limits: default_receive_limits(),
            receive_blob_limit: None,
            git_daemon_receive_principal: None,
            http_trusted_origin: None,
            http_trusted_proxy: None,
            http_ingress_policy: HttpIngressPolicy::new(),
            plane_channel: None,
            identity_authority: None,
            capacity_quota: None,
            forge_custody_max_bytes: releases_attachments::DEFAULT_MAX_CUSTODY_BYTES,
            http_lfs_root: None,
            receive_lfs_root: None,
            workflow_artifact_root: None,
            support_entitlement_file: None,
            http_metrics: HttpMetricsConfig::default(),
            joint_budget_profile: JointBudgetProfile::default_node_profile(),
            budget_controller_mode: joint_budget::BudgetControllerMode::Lyapunov,
            lyapunov_governance: Arc::new(joint_budget::SharedLyapunovGovernance::new(
                joint_budget::BudgetControllerMode::Lyapunov,
            )),
            combiner_window_mode: adaptive_combiner::CombinerWindowMode::Static,
            adaptive_combiner: Arc::new(adaptive_combiner::SharedAdaptiveCombiner::new(
                adaptive_combiner::CombinerWindowMode::Static,
                GitHashAlgorithm::Sha1,
            )),
        }
    }

    /// Selects the explicit one-process authority instance identity.
    #[must_use]
    pub const fn with_store_instance(mut self, store_instance: StoreInstanceId) -> Self {
        self.store_instance = store_instance;
        self
    }

    /// Selects the finite authority storage profile for this node and its
    /// reopened service children. Count, key and body limits remain enforced by
    /// the embedded store; enlarging a command envelope never bypasses them.
    ///
    /// The default admits 262,144 immutable bodies, enough for the staged-body
    /// bound of one fresh, uncontended 16,384-command receive. Existing history
    /// and speculative publications consume the same capacity. Operators may
    /// select a different finite profile for their retained history and load.
    #[must_use]
    pub const fn with_authority_limits(mut self, authority_limits: AuthorityLimits) -> Self {
        self.authority_limits = authority_limits;
        self
    }

    /// The authority storage profile inherited by this node's service children.
    #[must_use]
    pub const fn authority_limits(&self) -> AuthorityLimits {
        self.authority_limits
    }

    /// Selects a finite production runtime worker count.
    #[must_use]
    pub const fn with_worker_threads(mut self, worker_threads: usize) -> Self {
        self.worker_threads = worker_threads;
        self
    }

    /// Replaces the finite budget policy for every node-owned runtime class.
    ///
    /// This applies to initialization, shutdown, database requests, daemon
    /// pack work, and every other operation the runtime owns. Profile
    /// validation still rejects an unbounded service class at node open.
    #[must_use]
    pub const fn with_runtime_budgets(mut self, runtime_budgets: BudgetPolicy) -> Self {
        self.runtime_budgets = runtime_budgets;
        self
    }

    /// The configured runtime policy, before each child meets it with its root.
    /// Service adapters use this to tighten one class without replacing other
    /// inherited time, work, cost or shutdown limits.
    #[must_use]
    pub const fn runtime_budgets(&self) -> BudgetPolicy {
        self.runtime_budgets
    }

    /// Replaces the validated joint foreground/repair/checkpoint/outbox budget
    /// profile enforced by this node (`frankengit-6cyf`).
    #[must_use]
    pub const fn with_joint_budget_profile(mut self, profile: JointBudgetProfile) -> Self {
        self.joint_budget_profile = profile;
        self
    }

    /// Returns the validated joint budget profile configured for this node.
    #[must_use]
    pub const fn joint_budget_profile(&self) -> JointBudgetProfile {
        self.joint_budget_profile
    }

    /// Selects the joint-budget controller mode (`lyapunov` default or `static`
    /// explicit rollback comparator, `frankengit-3a9ci`).
    #[must_use]
    pub fn with_budget_controller_mode(mut self, mode: joint_budget::BudgetControllerMode) -> Self {
        self.budget_controller_mode = mode;
        self.lyapunov_governance = Arc::new(joint_budget::SharedLyapunovGovernance::new(mode));
        self
    }

    /// Returns the configured joint-budget controller mode.
    #[must_use]
    pub const fn budget_controller_mode(&self) -> joint_budget::BudgetControllerMode {
        self.budget_controller_mode
    }

    /// Selects the FlatCombiner microbatch window mode (`static` default until
    /// cross-session batching consumes the calculated batch size, or `adaptive`
    /// for Mondrian CRC + CUSUM/e-process window control;
    /// `frankengit-lone-push-refused-as-overload-ui81z`, `frankengit-x3lm`).
    #[must_use]
    pub fn with_combiner_window_mode(
        mut self,
        mode: adaptive_combiner::CombinerWindowMode,
    ) -> Self {
        self.combiner_window_mode = mode;
        self.adaptive_combiner = Arc::new(adaptive_combiner::SharedAdaptiveCombiner::new(
            mode,
            self.object_format.unwrap_or(GitHashAlgorithm::Sha1),
        ));
        self
    }

    /// Attaches an explicit pre-configured [`SharedAdaptiveCombiner`] to this
    /// node configuration and all reopened service children (`frankengit-x3lm`).
    #[must_use]
    pub fn with_shared_adaptive_combiner(
        mut self,
        combiner: Arc<adaptive_combiner::SharedAdaptiveCombiner>,
    ) -> Self {
        self.adaptive_combiner = combiner;
        self
    }

    /// Returns the configured FlatCombiner adaptive window mode.
    #[must_use]
    pub const fn combiner_window_mode(&self) -> adaptive_combiner::CombinerWindowMode {
        self.combiner_window_mode
    }

    /// Selects the native Git object identity domain.
    #[must_use]
    pub const fn with_object_format(mut self, object_format: GitHashAlgorithm) -> Self {
        self.object_format = Some(object_format);
        self
    }

    /// Enables or disables protocol-v2 `ref-in-want` on Git, SSH and HTTP.
    ///
    /// The compatibility default is disabled. Enabling this runtime-only
    /// service option still requires the exact authorized visible-ref proof;
    /// it never widens ref visibility or changes canonical repository state.
    /// Reopened children inherit the selection through this configuration.
    #[must_use]
    pub const fn with_upload_pack_ref_in_want(mut self, enabled: bool) -> Self {
        self.feature_flags
            .set(NodeFeatureFlags::UPLOAD_PACK_REF_IN_WANT, enabled);
        self
    }

    /// Whether protocol-v2 `ref-in-want` was explicitly enabled.
    #[must_use]
    pub const fn upload_pack_ref_in_want_enabled(&self) -> bool {
        self.feature_flags
            .has(NodeFeatureFlags::UPLOAD_PACK_REF_IN_WANT)
    }

    /// Enables or disables protocol-v2 `object-info` on Git, SSH and HTTP.
    ///
    /// The compatibility default is disabled. Size queries continue to use
    /// the request's authenticated visible graph, finite work budget and
    /// deadline; stored-but-hidden objects remain indistinguishable from
    /// absent objects. This runtime-only setting publishes no authority.
    #[must_use]
    pub const fn with_upload_pack_object_info(mut self, enabled: bool) -> Self {
        self.feature_flags
            .set(NodeFeatureFlags::UPLOAD_PACK_OBJECT_INFO, enabled);
        self
    }

    /// Whether protocol-v2 `object-info` was explicitly enabled.
    #[must_use]
    pub const fn upload_pack_object_info_enabled(&self) -> bool {
        self.feature_flags
            .has(NodeFeatureFlags::UPLOAD_PACK_OBJECT_INFO)
    }

    /// Selects the typed-edge ceiling of the visible-graph proof that every
    /// upload-pack session (ls-remote, fetch, clone) runs before negotiation.
    ///
    /// The proof walks the complete visible history at the session's exact
    /// authority basis, so with the default of
    /// [`DEFAULT_UPLOAD_VISIBLE_GRAPH_EDGES`] a repository
    /// whose history has more tree entries and commit headers than that is
    /// refused to every reader. Raising the ceiling admits more work per head
    /// change; it changes nothing about what is disclosed, and the walk stays
    /// narrowed by the selected-pack expanded-byte envelope, the session
    /// deadline and the Database read ceiling. Runtime-only; nothing is
    /// persisted. Values outside 1..=[`MAX_UPLOAD_VISIBLE_GRAPH_EDGES`]
    /// are refused.
    ///
    /// # Errors
    ///
    /// Returns the rejected value when it is zero or above the maximum.
    pub fn with_upload_visible_graph_edges(mut self, edges: usize) -> Result<Self, usize> {
        if edges == 0 || edges > MAX_UPLOAD_VISIBLE_GRAPH_EDGES {
            return Err(edges);
        }
        self.upload_visible_graph_edges = edges;
        Ok(self)
    }

    /// The typed-edge ceiling of one visible upload-pack graph proof.
    #[must_use]
    pub const fn upload_visible_graph_edges(&self) -> usize {
        self.upload_visible_graph_edges
    }

    /// How often an upload session writes a keepalive while its selected pack
    /// is still being prepared.
    #[must_use]
    pub const fn upload_keepalive(&self) -> UploadKeepalive {
        self.upload_keepalive
    }

    /// Selects the authenticated root layout for a newly created repository.
    ///
    /// [`OneNode::init`] writes this exact value into both the creation-attempt
    /// record and the repository-incarnation configuration selected by its
    /// genesis head. [`OneNode::open_existing`] instead reads the stored,
    /// authenticated configuration and never migrates a repository from this
    /// caller input. Live repositories require the whole-body or a V2 layout;
    /// initialization and reopening refuse historical V1 Merkle layouts.
    #[must_use]
    pub const fn with_root_layout(mut self, root_layout: RootLayoutVersion) -> Self {
        self.root_layout = root_layout;
        self
    }

    /// Names the branch a newly created repository's unborn HEAD targets, as
    /// `git init -b` does. Without it genesis names `refs/heads/main`. Only
    /// [`OneNode::init`] reads it; an existing repository's HEAD is canonical
    /// state and is never changed by this caller input.
    #[must_use]
    pub fn with_initial_branch(mut self, branch: RefName) -> Self {
        self.initial_branch = Some(branch);
        self
    }

    /// Supplies the explicit caller key required for lost-response creation
    /// recovery.
    ///
    /// The key is neither derived from repository identity nor generated at
    /// retry time. The immutable creation-attempt body records its digest;
    /// retries reuse the first writer's stored incarnation after fixed-field
    /// validation.
    #[must_use]
    pub fn with_creation_idempotency_key(mut self, key: impl Into<Vec<u8>>) -> Self {
        self.creation_idempotency_key = Some(CreationIdempotencyKeyInput(key.into()));
        self
    }

    /// Binds this operation to one caller-observed repository incarnation.
    ///
    /// A location record, capability, or cache that carries an incarnation
    /// must use this builder before opening a repository. The node compares it
    /// to the v2 body selected by the authenticated authority head before any
    /// object operation can proceed.
    #[must_use]
    pub const fn with_expected_repository_incarnation(
        mut self,
        repository_incarnation_id: RepositoryIncarnationId,
    ) -> Self {
        self.resolution_input = Some(RepositoryResolutionInput::DirectOpen(
            repository_incarnation_id,
        ));
        self
    }

    /// Binds an open to one stale-bearing resolution input.
    ///
    /// [`OneNode::open_existing`] authenticates the current configuration and
    /// refuses before exposing an object namespace when this input names a
    /// superseded incarnation.
    #[must_use]
    pub const fn with_resolution_input(mut self, input: RepositoryResolutionInput) -> Self {
        self.resolution_input = Some(input);
        self
    }

    /// Selects the pre-allocation object byte ceiling.
    #[must_use]
    pub const fn with_max_object_bytes(mut self, max_object_bytes: u64) -> Self {
        self.max_object_bytes = max_object_bytes;
        self
    }

    /// Name the cell this process is.
    ///
    /// The identity is carried as a hint because a cell's claim about its own
    /// name is a claim (§5.1). It labels answers so an operator can find the
    /// cell that drifted; it grants nothing.
    #[must_use]
    pub const fn with_serving_cell(mut self, serving_cell: ServingCell) -> Self {
        self.serving_cell = serving_cell;
        self
    }

    /// Active deployment profile implied by this node configuration (`Hosted`
    /// when configured with an explicit serving cell identity, `Embedded`
    /// otherwise).
    #[must_use]
    pub const fn deployment_profile(&self) -> crate::degradation_runtime::DeploymentProfile {
        match self.serving_cell {
            ServingCell::Identified(_) => crate::degradation_runtime::DeploymentProfile::Hosted,
            ServingCell::Unidentified => crate::degradation_runtime::DeploymentProfile::Embedded,
        }
    }

    /// Accepts browser state changes from `origin` as well as from the HTTP
    /// listener's own origins: the public origin of an authenticated external
    /// TLS terminator in front of the loopback listener. Every other origin a
    /// browser reports stays refused (frankengit-root-doctrine-x2mv.4.31).
    #[must_use]
    pub fn with_http_trusted_origin(mut self, origin: HttpTrustedOrigin) -> Self {
        self.http_trusted_origin = Some(origin);
        self
    }

    /// The browser origin, besides the listener's own, that the HTTP gateway
    /// accepts state changes from, if any.
    #[must_use]
    pub const fn http_trusted_origin(&self) -> Option<&HttpTrustedOrigin> {
        self.http_trusted_origin.as_ref()
    }

    /// Configures an owner-ratified trusted-proxy serving profile for
    /// non-loopback private numeric HTTP listeners (`frankengit-epic-zy8q.58`).
    #[must_use]
    pub fn with_http_trusted_proxy(mut self, profile: HttpTrustedProxyProfile) -> Self {
        self.http_trusted_proxy = Some(profile);
        self
    }

    /// Returns the configured trusted-proxy serving profile, if any.
    #[must_use]
    pub const fn http_trusted_proxy(&self) -> Option<&HttpTrustedProxyProfile> {
        self.http_trusted_proxy.as_ref()
    }

    /// Configures HTTP ingress head timeout, pre-head pool bounds, and per-peer
    /// failed-authentication rate limiting (`frankengit-http-idle-connection-lockout-sd5kt`).
    #[must_use]
    pub const fn with_http_ingress_policy(mut self, policy: HttpIngressPolicy) -> Self {
        self.http_ingress_policy = policy;
        self
    }

    /// Returns the active HTTP ingress protection policy.
    #[must_use]
    pub const fn http_ingress_policy(&self) -> HttpIngressPolicy {
        self.http_ingress_policy
    }

    /// Configures the loopback-only signed plane channel (`frankengit-epic-zy8q.25`).
    #[must_use]
    pub fn with_plane_channel(mut self, config: PlaneChannelConfig) -> Self {
        self.plane_channel = Some(config);
        self
    }

    /// Returns the configured signed plane channel, if any.
    #[must_use]
    pub const fn plane_channel(&self) -> Option<&PlaneChannelConfig> {
        self.plane_channel.as_ref()
    }

    /// Configures a shared canonical identity/account authority store
    /// (`frankengit-epic-zy8q.26`).
    #[must_use]
    pub fn with_identity_authority(mut self, config: IdentityAuthorityConfig) -> Self {
        self.identity_authority = Some(config);
        self
    }

    /// Returns the configured canonical identity/account authority store, if any.
    #[must_use]
    pub const fn identity_authority(&self) -> Option<&IdentityAuthorityConfig> {
        self.identity_authority.as_ref()
    }

    /// Configures the private operator capacity-quota state directory
    /// (`frankengit-epic-zy8q.38`).
    #[must_use]
    pub fn with_capacity_quota(mut self, config: capacity_quota::CapacityQuotaConfig) -> Self {
        self.capacity_quota = Some(config);
        self
    }

    /// Returns the configured capacity-quota state directory, if any.
    #[must_use]
    pub const fn capacity_quota(&self) -> Option<&capacity_quota::CapacityQuotaConfig> {
        self.capacity_quota.as_ref()
    }

    /// Configures the per-asset and per-attachment byte ceiling for native release
    /// and attachment custody (`frankengit-epic-zy8q.32`). Defaults to 64 MiB and
    /// is enforced up to the 512 MiB `LocalArtifactStore` hard maximum.
    #[must_use]
    pub const fn with_forge_custody_max_bytes(mut self, max_bytes: u64) -> Self {
        self.forge_custody_max_bytes = max_bytes;
        self
    }

    /// Returns the active per-asset / per-attachment custody byte ceiling.
    #[must_use]
    pub const fn forge_custody_max_bytes(&self) -> u64 {
        self.forge_custody_max_bytes
    }

    /// Configures the optional offline display-only support entitlement file path
    /// (`frankengit-epic-zy8q.65`). Never gates features, readiness, or upgrades.
    #[must_use]
    pub fn with_support_entitlement_file(mut self, path: PathBuf) -> Self {
        self.support_entitlement_file = Some(path);
        self
    }

    /// Optional offline display-only support entitlement file path, if configured.
    #[must_use]
    pub fn support_entitlement_file(&self) -> Option<&Path> {
        self.support_entitlement_file.as_deref()
    }

    /// Configures Prometheus `/metrics` serving and off-path storage/receipt
    /// sampling (`frankengit-epic-zy8q.66`).
    #[must_use]
    pub fn with_http_metrics(mut self, metrics: HttpMetricsConfig) -> Self {
        self.http_metrics = metrics;
        self
    }

    /// Returns the configured Prometheus `/metrics` serving and off-path
    /// sampling options.
    #[must_use]
    pub const fn http_metrics(&self) -> &HttpMetricsConfig {
        &self.http_metrics
    }

    /// Returns aggregate disposable pack-computation cache statistics.
    #[must_use]
    pub fn pack_cache_stats(&self) -> PackCacheStats {
        self.pack_computation_cache.stats()
    }

    /// Enables the independently scoped HTTP review-protection API.
    ///
    /// This runtime ceiling grants no principal or token permission and cannot
    /// bootstrap a policy. First installation remains a trusted-local operation.
    #[must_use]
    pub const fn with_http_protection_admin(mut self) -> Self {
        self.feature_flags
            .set(NodeFeatureFlags::HTTP_PROTECTION_ADMIN, true);
        self
    }

    /// Whether the HTTP review-protection API was explicitly enabled.
    #[must_use]
    pub const fn http_protection_admin_enabled(&self) -> bool {
        self.feature_flags
            .has(NodeFeatureFlags::HTTP_PROTECTION_ADMIN)
    }

    /// Enables explicit HTTP default-branch administration. This grants no
    /// credential scope or administrator status and cannot bootstrap a policy.
    #[must_use]
    pub const fn with_http_default_branch_admin(mut self) -> Self {
        self.feature_flags
            .set(NodeFeatureFlags::HTTP_DEFAULT_BRANCH_ADMIN, true);
        self
    }

    /// Whether HTTP default-branch changes were independently enabled.
    #[must_use]
    pub const fn http_default_branch_admin_enabled(&self) -> bool {
        self.feature_flags
            .has(NodeFeatureFlags::HTTP_DEFAULT_BRANCH_ADMIN)
    }

    /// Enables independently scoped HTTP queue reads and membership management.
    /// This grants no credential scope, Git ref write, review, or merge authority.
    #[must_use]
    pub const fn with_http_queue_management(mut self) -> Self {
        self.feature_flags
            .set(NodeFeatureFlags::HTTP_QUEUE_MANAGEMENT, true);
        self
    }

    /// Whether the HTTP queue-management API was explicitly enabled.
    #[must_use]
    pub const fn http_queue_management_enabled(&self) -> bool {
        self.feature_flags
            .has(NodeFeatureFlags::HTTP_QUEUE_MANAGEMENT)
    }

    /// Enables exact fast-forward and two-parent queue-head landing through HTTP.
    /// This grants no token scope, queue management, or exemption from protection.
    #[must_use]
    pub const fn with_http_queue_landings(mut self) -> Self {
        self.feature_flags
            .set(NodeFeatureFlags::HTTP_QUEUE_LANDINGS, true);
        self
    }

    /// Whether HTTP queue-head landing was independently enabled.
    #[must_use]
    pub const fn http_queue_landings_enabled(&self) -> bool {
        self.feature_flags
            .has(NodeFeatureFlags::HTTP_QUEUE_LANDINGS)
    }

    /// Enables independently scoped native discussion reads and mutations.
    /// This deployment ceiling grants no credential or Git publication authority.
    #[must_use]
    pub const fn with_http_discussions(mut self) -> Self {
        self.feature_flags
            .set(NodeFeatureFlags::HTTP_DISCUSSIONS, true);
        self
    }

    /// Whether the native HTTP discussions API was explicitly enabled.
    #[must_use]
    pub const fn http_discussions_enabled(&self) -> bool {
        self.feature_flags.has(NodeFeatureFlags::HTTP_DISCUSSIONS)
    }

    /// Enables Git LFS basic transfers in the authenticated HTTP service.
    ///
    /// The existing private directory holds immutable artifact-fabric payloads,
    /// isolated by tenant, repository and authenticated incarnation. This grants
    /// no token scope and publishes no Git refs. The current backend is Linux
    /// only; unsupported hosts refuse service startup explicitly.
    #[must_use]
    pub fn with_http_lfs_root(mut self, root: PathBuf) -> Self {
        self.http_lfs_root = Some(root);
        self
    }

    /// The explicitly selected Git LFS custody root, if enabled.
    #[must_use]
    pub fn http_lfs_root(&self) -> Option<&Path> {
        self.http_lfs_root.as_deref()
    }

    /// Requires supported LFS pointers reachable from proposed receive roots
    /// to name fully verified payloads in this private artifact directory.
    ///
    /// The namespace binds this node's authenticated tenant, repository and
    /// incarnation. The bounded check runs before object promotion and ref
    /// admission on every transport using the production quarantine validator.
    /// It does not enable HTTP transfers, grant credential scopes, rewrite
    /// pointers, or change canonical transaction identities. Omission preserves
    /// the existing Git-only receive profile. Unsupported hosts fail closed.
    #[must_use]
    pub fn with_receive_lfs_root(mut self, root: PathBuf) -> Self {
        self.receive_lfs_root = Some(root);
        self
    }

    /// The independently selected LFS custody requirement for receive validation.
    #[must_use]
    pub fn receive_lfs_root(&self) -> Option<&Path> {
        self.receive_lfs_root.as_deref()
    }

    /// Selects the existing private trusted-workflow artifact custody root.
    /// This grants no access by itself. HTTP requires a distinct artifact-read
    /// credential and MCP requires an explicit artifact launch grant. The grant
    /// covers the entire repository/incarnation namespace, including artifacts
    /// derived from hidden refs. Stored provenance never authorizes a check.
    #[must_use]
    pub fn with_workflow_artifact_root(mut self, root: PathBuf) -> Self {
        self.workflow_artifact_root = Some(root);
        self
    }

    #[must_use]
    pub fn workflow_artifact_root(&self) -> Option<&Path> {
        self.workflow_artifact_root.as_deref()
    }

    /// The selected git-daemon receive-processing budget (300 s unless an
    /// operator chose another).
    #[must_use]
    pub const fn git_daemon_receive_processing_timeout(&self) -> GitDaemonReceiveProcessingTimeout {
        self.git_daemon_receive_processing_timeout
    }

    /// Opens the git-daemon receive-pack lane, publishing as `principal`.
    ///
    /// Without this the daemon keeps its compatibility default and refuses
    /// `git-receive-pack` as an unsupported service. The raw transport has no
    /// authentication of its own, so the operator names the principal the way
    /// `fg import` already does.
    #[must_use]
    pub const fn with_git_daemon_receive_principal(mut self, principal: PrincipalId) -> Self {
        self.git_daemon_receive_principal = Some(principal);
        self
    }

    /// Selects the absolute network-facing budget for a git-daemon session.
    ///
    /// Upload-pack uses this as one whole-session deadline. Receive-pack uses
    /// it for the ingress phase from accept through the complete pack trailer,
    /// and restarts the same finite budget once for the bounded report-status
    /// response. Server-side receive processing is governed independently by
    /// [`Self::with_git_daemon_receive_processing_timeout`].
    #[must_use]
    pub const fn with_git_daemon_session_timeout(
        mut self,
        session_timeout: GitDaemonSessionTimeout,
    ) -> Self {
        self.git_daemon_session_timeout = session_timeout;
        self
    }

    /// Selects how often an upload session writes a keepalive while its
    /// selected pack is still being prepared (frankengit-bqhn).
    ///
    /// Once preparation has been quiet for one interval, the session writes
    /// the deferred negotiation prefix (the final ACK/NAK, or the v2 sections
    /// through `packfile`) and then an empty band-1 packet each interval, as
    /// upstream's `uploadpack.keepAlive`, so that a proxy's idle timeout does
    /// not cut a long preparation. Only a pack sent in sideband can be kept
    /// alive; without sideband nothing precedes the pack, as upstream. A
    /// refusal after the prefix travels on band 3. The default is
    /// [`UploadKeepalive::DISABLED`]; `fg serve-http` and `fg serve` default
    /// to five seconds.
    #[must_use]
    pub const fn with_upload_keepalive(mut self, keepalive: UploadKeepalive) -> Self {
        self.upload_keepalive = keepalive;
        self
    }

    /// Selects whether serving listeners warm the shared visible upload-pack
    /// projection in the background after reporting readiness and after
    /// published head changes (frankengit-bwhf).
    ///
    /// Warm-up runs under the same budgets, ceilings, and refusal rules as a
    /// client session walk, never blocks or fails readiness, and publishes
    /// nothing on refusal or cancellation. Defaults to `false` on
    /// [`NodeConfig::new`]; production CLI listeners (`fg serve-http`,
    /// `fg serve`, `fg serve-ssh`) enable it by default.
    #[must_use]
    pub const fn with_upload_visibility_warmup(mut self, enabled: bool) -> Self {
        self.feature_flags
            .set(NodeFeatureFlags::UPLOAD_VISIBILITY_WARMUP, enabled);
        self
    }

    /// Whether background visible-projection warm-up is enabled for listeners
    /// opened from this configuration (frankengit-bwhf).
    #[must_use]
    pub const fn upload_visibility_warmup(&self) -> bool {
        self.feature_flags
            .has(NodeFeatureFlags::UPLOAD_VISIBILITY_WARMUP)
    }

    /// Enables or disables persisting the verified visible upload-pack
    /// projection as a checksummed disposable derived index under
    /// `<storage_root>/derived-index-generations/` (frankengit-ij46).
    ///
    /// The persisted file never decides disclosure on its own: missing,
    /// corrupt, truncated, or limit-mismatched files are ignored and rebuilt
    /// from canonical authority. Defaults to `false` on [`NodeConfig::new`];
    /// production CLI listeners (`fg serve-http`, `fg serve`, `fg serve-ssh`)
    /// enable it by default.
    #[must_use]
    pub const fn with_persistent_upload_visibility(mut self, enabled: bool) -> Self {
        self.feature_flags
            .set(NodeFeatureFlags::PERSISTENT_UPLOAD_VISIBILITY, enabled);
        self
    }

    /// Whether derived on-disk persistence of the visible upload-pack
    /// projection is enabled (frankengit-ij46).
    #[must_use]
    pub const fn persistent_upload_visibility(&self) -> bool {
        self.feature_flags
            .has(NodeFeatureFlags::PERSISTENT_UPLOAD_VISIBILITY)
    }

    pub(crate) const fn upload_visibility_cache(
        &self,
    ) -> &Arc<upload_visibility::VisibleProjectionCache> {
        &self.upload_visibility_cache
    }

    /// Selects the server-work budget that begins after a complete push has
    /// reached its pack trailer.
    #[must_use]
    pub const fn with_git_daemon_receive_processing_timeout(
        mut self,
        processing_timeout: GitDaemonReceiveProcessingTimeout,
    ) -> Self {
        self.git_daemon_receive_processing_timeout = processing_timeout;
        self
    }

    /// Selects the receive-pack wire, quarantine, pack, and diagnostic bounds.
    ///
    /// These limits are compatibility semantics. Callers that enlarge one
    /// dimension remain responsible for selecting every other independently
    /// relevant dimension; no size declared by an untrusted peer auto-scales
    /// memory, decompression, delta-work, or wall-clock budgets.
    #[must_use]
    pub const fn with_git_daemon_receive_limits(mut self, receive_limits: ReceiveLimits) -> Self {
        self.git_daemon_receive_limits = receive_limits;
        self
    }

    /// Selects the work-proportional extension of the git-daemon session
    /// envelope (frankengit-asb8, frankengit-1tl9). The default scales with
    /// admitted client bytes and an exact, preflighted upload selection;
    /// [`GitDaemonSessionWorkScaling::FLAT`] keeps a fixed wall-clock bound.
    #[must_use]
    pub const fn with_git_daemon_session_work_scaling(
        mut self,
        work_scaling: GitDaemonSessionWorkScaling,
    ) -> Self {
        self.git_daemon_session_work_scaling = work_scaling;
        self
    }

    /// Returns the configured work-based extension of a Git session deadline.
    #[must_use]
    pub const fn git_daemon_session_work_scaling(&self) -> GitDaemonSessionWorkScaling {
        self.git_daemon_session_work_scaling
    }

    /// Selects the receive-pack size envelope in bytes: the pushed pack's
    /// input ceiling and the unique expanded content ceiling it may resolve
    /// to. The quarantine retention bound tracks the input ceiling and the
    /// delta-resolver cache bound tracks the expanded ceiling, exactly as the
    /// wire-crate default profile couples them; a `None` component keeps the
    /// documented default.
    ///
    /// The delta-reconstruction work bound follows the expanded ceiling too,
    /// as the import profile's does (frankengit-kxew): a delta is charged its
    /// base length and its result bytes, both resolved content the expanded
    /// ceiling already bounds, plus one unit per pack entry. It once stayed at
    /// the fixed 256 MiB default, so a push whose deltas needed more work was
    /// refused under every operator setting (frankengit-88fk).
    #[must_use]
    pub const fn with_git_daemon_receive_byte_envelope(
        mut self,
        max_input_bytes: Option<usize>,
        max_expanded_bytes: Option<usize>,
    ) -> Self {
        if let Some(bytes) = max_input_bytes {
            self.git_daemon_receive_limits.pack.max_input_bytes = bytes;
            self.git_daemon_receive_limits.max_quarantine_bytes = bytes;
        }
        if let Some(bytes) = max_expanded_bytes {
            set_receive_expanded_envelope(&mut self.git_daemon_receive_limits, bytes);
        }
        self
    }

    /// Selects the largest blob a push may carry (frankengit-8llu).
    ///
    /// Without it every pushed object is bounded by the receive envelope's
    /// per-object limit, 32 MiB by default, so a repository holding a larger
    /// file could not be pushed under any setting. The ceiling is exact for
    /// blobs, including blobs reconstructed from deltas and the existing blobs
    /// a thin pack names as delta bases. Commits, trees and tags keep the
    /// buffered object ceiling: they are parsed and held for the closure walk.
    /// The expanded-content, input and delta-work envelopes still bound the
    /// whole push. The node applies the ceiling when it opens, so the other
    /// receive setters may run in either order. A received blob is
    /// reconstructed in memory, so the ceiling bounds that allocation; serving
    /// such a blob back needs [`Self::with_selected_pack_blob_limit`].
    /// Values outside 1..=[`MAX_RECEIVE_BLOB_BYTES`] are refused.
    ///
    /// # Errors
    ///
    /// Returns the rejected value when it is zero or above the maximum.
    pub fn with_git_daemon_receive_blob_limit(mut self, bytes: usize) -> Result<Self, usize> {
        if bytes == 0 || bytes > MAX_RECEIVE_BLOB_BYTES {
            return Err(bytes);
        }
        self.receive_blob_limit = Some(bytes);
        Ok(self)
    }

    /// The operator's receive blob ceiling, if one was selected.
    #[must_use]
    pub const fn git_daemon_receive_blob_limit(&self) -> Option<usize> {
        self.receive_blob_limit
    }

    /// Selects the selected-pack write envelope in bytes: the total expanded
    /// content one emitted pack may carry (frankengit-e6jj). Packs stream
    /// through private scratch custody (frankengit-8xyq), so this bounds read
    /// work and scratch disk, not memory. See [`selected_pack_envelope`] for
    /// the output cap and the delta-window memory bound it also sets.
    ///
    /// The output cap is `PackLimits::max_input_bytes`, a receive-side name
    /// the writer reuses. It once stayed at its 64 MiB default when only the
    /// expanded bounds were widened, so no pack over 64 MiB could be served
    /// under any operator setting (a 200 MB clone was refused at 67,137,621
    /// bytes after 287 s, x2mv.4.4).
    #[must_use]
    pub const fn with_selected_pack_byte_envelope(mut self, max_expanded_bytes: usize) -> Self {
        self.selected_pack_limits =
            selected_pack_envelope(self.selected_pack_limits, max_expanded_bytes);
        self
    }

    /// Selects an explicit per-blob serving/export ceiling. Above 32 MiB the
    /// node selects the V6 streaming serving profiles; commit/tree/tag parsing
    /// and ordinary untyped ref-root reads retain their 32 MiB buffered ceiling.
    /// Streaming bundle export identifies blob roots from checked envelopes and
    /// retains its own deterministic bundle profile. The local stored-file bound
    /// includes independently bounded envelope/framing bytes.
    /// Existing configurations keep their original profiles and 32 MiB limit.
    /// Receive/import object limits and the total pack envelope are separate.
    #[must_use]
    pub const fn with_selected_pack_blob_limit(mut self, maximum_blob_bytes: usize) -> Self {
        self.selected_pack_limits.max_object_bytes = maximum_blob_bytes;
        self.selected_pack_blob_limit = Some(maximum_blob_bytes);
        self
    }

    /// The explicit selected-blob serving/export limit, if configured. None
    /// keeps the original object envelope and its default 32 MiB ceiling.
    #[must_use]
    pub const fn selected_pack_blob_limit(&self) -> Option<usize> {
        self.selected_pack_blob_limit
    }

    /// Opts into versioned frequency-derived Huffman pack compression.
    /// Selection, native identities, delta negotiation and size limits are
    /// unchanged. Verified received-pack reuse may still bypass recompression.
    /// The default retains the previously frozen compression profiles.
    #[must_use]
    pub const fn with_adaptive_pack_compression(mut self, enabled: bool) -> Self {
        self.feature_flags
            .set(NodeFeatureFlags::ADAPTIVE_PACK_COMPRESSION, enabled);
        self
    }

    #[must_use]
    pub const fn adaptive_pack_compression(&self) -> bool {
        self.feature_flags
            .has(NodeFeatureFlags::ADAPTIVE_PACK_COMPRESSION)
    }

    /// Selects delta-base topology mode (`Linear` default/rollback or
    /// `Arborescence` depth-bounded Chu-Liu/Edmonds optimal base selection,
    /// `frankengit-szl7`).
    #[must_use]
    pub const fn with_delta_base_mode(mut self, mode: fgit_pack::DeltaBaseMode) -> Self {
        let enabled = matches!(mode, fgit_pack::DeltaBaseMode::Arborescence);
        self.feature_flags
            .set(NodeFeatureFlags::DELTA_BASE_ARBORESCENCE, enabled);
        self
    }

    /// Returns the active [`fgit_pack::DeltaBaseMode`] configured on this node.
    #[must_use]
    pub const fn delta_base_mode(&self) -> fgit_pack::DeltaBaseMode {
        if self
            .feature_flags
            .has(NodeFeatureFlags::DELTA_BASE_ARBORESCENCE)
        {
            fgit_pack::DeltaBaseMode::Arborescence
        } else {
            fgit_pack::DeltaBaseMode::Linear
        }
    }

    /// Selects the authority-CAS contention retry policy (`Adaptive` or `Fixed`)
    /// for this node and every child opened from this configuration
    /// (`frankengit-root-doctrine-x2mv.4.37`).
    #[must_use]
    pub fn with_authority_retry_policy(mut self, policy: AuthorityRetryPolicy) -> Self {
        self.authority_retry_controller =
            Arc::new(SharedAdaptiveRetryController::with_policy(policy));
        self
    }

    /// Returns the authority-CAS contention retry policy configured on this node.
    #[must_use]
    pub fn authority_retry_policy(&self) -> AuthorityRetryPolicy {
        self.authority_retry_controller.policy_mode()
    }

    fn select_pack_compression(&self, profile: PackWriteProfile) -> PackWriteProfile {
        let compressed = if !self.adaptive_pack_compression() {
            profile
        } else if profile == PackWriteProfile::COMPRESSED_V5
            || profile == PackWriteProfile::COMPRESSED_V6
        {
            PackWriteProfile::ADAPTIVE_V1
        } else if profile == PackWriteProfile::COMPRESSED_V5_THIN
            || profile == PackWriteProfile::COMPRESSED_V6_THIN
        {
            PackWriteProfile::ADAPTIVE_V1_THIN
        } else if profile == PackWriteProfile::COMPRESSED_NO_DELTA_V1
            || profile == PackWriteProfile::COMPRESSED_NO_DELTA_V2
        {
            PackWriteProfile::ADAPTIVE_NO_DELTA_V1
        } else {
            // A caller-selected custom or historical policy keeps its identity.
            profile
        };
        if self.delta_base_mode() != fgit_pack::DeltaBaseMode::Arborescence {
            return compressed;
        }
        if compressed == PackWriteProfile::COMPRESSED_V5
            || compressed == PackWriteProfile::COMPRESSED_V6
            || compressed == PackWriteProfile::COMPRESSED_WINNOWED_V1
        {
            PackWriteProfile::COMPRESSED_ARBORESCENCE_V1
        } else if compressed == PackWriteProfile::COMPRESSED_V5_THIN
            || compressed == PackWriteProfile::COMPRESSED_V6_THIN
            || compressed == PackWriteProfile::COMPRESSED_WINNOWED_V1_THIN
        {
            PackWriteProfile::COMPRESSED_ARBORESCENCE_V1_THIN
        } else if compressed == PackWriteProfile::ADAPTIVE_V1
            || compressed == PackWriteProfile::ADAPTIVE_WINNOWED_V1
        {
            PackWriteProfile::ADAPTIVE_ARBORESCENCE_V1
        } else if compressed == PackWriteProfile::ADAPTIVE_V1_THIN
            || compressed == PackWriteProfile::ADAPTIVE_WINNOWED_V1_THIN
        {
            PackWriteProfile::ADAPTIVE_ARBORESCENCE_V1_THIN
        } else {
            compressed
        }
    }

    /// Selects the independent blob allowance for file-backed full-bundle
    /// import. Buffered metadata, ordinary receive/directory imports, serving
    /// limits and aggregate import budgets retain their own bounds.
    #[must_use]
    pub const fn with_bundle_import_blob_limit(mut self, maximum_blob_bytes: usize) -> Self {
        self.bundle_import_blob_limit = Some(maximum_blob_bytes);
        self
    }

    #[must_use]
    pub const fn bundle_import_blob_limit(&self) -> Option<usize> {
        self.bundle_import_blob_limit
    }

    fn fabric_stored_object_limit(&self) -> u64 {
        let maximum_blob_bytes = [
            self.selected_pack_blob_limit,
            self.bundle_import_blob_limit,
            self.receive_blob_limit,
        ]
        .into_iter()
        .flatten()
        .max();
        let Some(maximum_blob_bytes) = maximum_blob_bytes else {
            return self.max_object_bytes;
        };
        let stored = u64::try_from(maximum_blob_bytes)
            .unwrap_or(u64::MAX)
            .saturating_add(self.segment_limits.max_envelope_bytes as u64)
            .saturating_add(8);
        self.max_object_bytes.max(stored)
    }

    /// Selects the cache eviction policy (`S3FifoAdaptive`, `S3FifoStatic`, or
    /// `LruBaseline` rollback) across this node's object-decode, pack-computation,
    /// and received-pack caches (`frankengit-b74j`).
    #[must_use]
    pub fn with_eviction_policy(mut self, policy: EvictionPolicy) -> Self {
        self.eviction_policy = policy;
        self.object_decode_cache = Arc::new(ShardedS3FifoCache::new(
            self.object_decode_cache.max_bytes(),
            DEFAULT_OBJECT_DECODE_CACHE_ENTRIES,
            policy,
            DEFAULT_S3_FIFO_SHARDS,
        ));
        self.pack_computation_cache = Arc::new(PackComputationCache::with_policy(
            self.pack_computation_cache.max_bytes(),
            to_pack_eviction_policy(policy),
        ));
        self.received_pack_cache = Arc::new(received_pack::ReceivedPackCache::with_policy(
            self.received_pack_cache.max_bytes(),
            policy,
        ));
        self
    }

    /// The configured cache eviction policy.
    #[must_use]
    pub const fn eviction_policy(&self) -> EvictionPolicy {
        self.eviction_policy
    }

    /// Selects the process-local sharded object/decode cache capacity in bytes.
    /// Zero disables object decode caching.
    #[must_use]
    pub fn with_object_decode_cache_bytes(mut self, max_bytes: usize) -> Self {
        self.object_decode_cache = Arc::new(ShardedS3FifoCache::new(
            max_bytes,
            DEFAULT_OBJECT_DECODE_CACHE_ENTRIES,
            self.eviction_policy,
            DEFAULT_S3_FIFO_SHARDS,
        ));
        self
    }

    /// The configured byte ceiling for the sharded object/decode cache.
    #[must_use]
    pub fn object_decode_cache_bytes(&self) -> usize {
        self.object_decode_cache.max_bytes()
    }

    /// Selects the process-local pack computation cache capacity in bytes.
    ///
    /// The default is 64 MiB; zero disables retention. Clones of this
    /// configuration share the cache across service children. Replacing the
    /// capacity creates a fresh cache for this configuration and subsequent
    /// clones, leaving existing siblings' capacity and entries unchanged.
    #[must_use]
    pub fn with_pack_cache_bytes(mut self, max_bytes: usize) -> Self {
        self.pack_computation_cache = Arc::new(PackComputationCache::with_policy(
            max_bytes,
            to_pack_eviction_policy(self.eviction_policy),
        ));
        self
    }

    /// The configured byte ceiling for retained pack computation entries.
    #[must_use]
    pub fn pack_cache_bytes(&self) -> usize {
        self.pack_computation_cache.max_bytes()
    }

    /// Bounds immutable received-pack retention shared by service children.
    ///
    /// The default is 128 MiB and each captured input is at most 64 MiB.
    /// The same ceiling separately bounds disposable disk custody per
    /// repository incarnation. Zero disables capture, reuse and custody I/O.
    /// A new service revalidates persisted bytes against canonical storage
    /// before reuse. This cache is independent of deterministic computation
    /// memoization and stores no authority.
    #[must_use]
    pub fn with_received_pack_cache_bytes(mut self, max_bytes: usize) -> Self {
        self.received_pack_cache = Arc::new(received_pack::ReceivedPackCache::with_policy(
            max_bytes,
            self.eviction_policy,
        ));
        self
    }

    /// Selects the process-local verified commit metadata cache capacity.
    ///
    /// The default is 16 MiB, independent of pack caches. Zero disables
    /// retention. Reopened service children share entries, while each lookup
    /// still enforces its current selection, source scope and read limits.
    /// This disposable memory is additional to per-request traversal budgets.
    #[must_use]
    pub fn with_ancestry_metadata_cache_bytes(mut self, max_bytes: usize) -> Self {
        self.ancestry_metadata_cache =
            Arc::new(ancestry_metadata::AncestryMetadataCache::new(max_bytes));
        self
    }

    /// Byte ceiling for retained verified commit metadata.
    #[must_use]
    pub fn ancestry_metadata_cache_bytes(&self) -> usize {
        self.ancestry_metadata_cache.max_bytes()
    }

    /// Enables or disables automatic maintenance of the persistent derived
    /// `GRAPH-001` commit ancestry index on canonical ref publications.
    #[must_use]
    pub const fn with_persistent_graph_ancestry(mut self, enabled: bool) -> Self {
        self.feature_flags
            .set(NodeFeatureFlags::PERSISTENT_GRAPH_ANCESTRY, enabled);
        self
    }

    /// Whether automatic persistent `GRAPH-001` maintenance is enabled.
    #[must_use]
    pub const fn persistent_graph_ancestry(&self) -> bool {
        self.feature_flags
            .has(NodeFeatureFlags::PERSISTENT_GRAPH_ANCESTRY)
    }

    /// Selects the retained verified event-history metadata allowance.
    ///
    /// The default is 16 MiB; zero disables retention. Service children share
    /// at most one exact-head index. Initial reads construct it from verified
    /// history. An immediate successor can extend it after verifying the new
    /// canonical edge; other cold resumed reads retain the bounded suffix
    /// reader. Payloads and disclosure decisions are never cached. This
    /// allowance is additional to per-request history and event-byte limits.
    #[must_use]
    pub fn with_event_history_index_cache_bytes(mut self, max_bytes: usize) -> Self {
        self.event_history_index_cache =
            Arc::new(event_history::EventHistoryIndexCache::new(max_bytes));
        self
    }

    /// Byte ceiling for the retained verified event-history index.
    #[must_use]
    pub fn event_history_index_cache_bytes(&self) -> usize {
        self.event_history_index_cache.max_bytes()
    }

    /// Retained verified PR/issue history coordinates, shared by service children.
    /// The default 16 MiB is split equally between PR and issue reads. Zero
    /// disables retention. Cold reads perform the ordinary validated replay;
    /// a warm read still verifies selected payloads and current authorization.
    /// This allowance is separate from per-request replay and page budgets.
    #[must_use]
    pub fn with_aggregate_history_index_cache_bytes(mut self, max_bytes: usize) -> Self {
        self.aggregate_history_index_cache = Arc::new(
            aggregate_history::AggregateHistoryIndexCache::new(max_bytes),
        );
        self
    }

    /// Total byte ceiling for cached PR and issue history metadata.
    #[must_use]
    pub fn aggregate_history_index_cache_bytes(&self) -> usize {
        self.aggregate_history_index_cache.max_bytes()
    }

    /// Bounds verified lexical metadata and decoded postings shared by service
    /// children. The default is 32 MiB; zero disables retention. This allowance
    /// is separate from logical query payload/work budgets, which still apply
    /// to warm reads. Replacing it creates a fresh cache for subsequent clones.
    #[must_use]
    pub fn with_lexical_read_cache_bytes(mut self, max_bytes: usize) -> Self {
        self.lexical_read_cache = Arc::new(fgit_graph::lexical::LexicalReadCache::new(max_bytes));
        self
    }

    /// Byte ceiling for retained verified lexical material.
    #[must_use]
    pub fn lexical_read_cache_bytes(&self) -> usize {
        self.lexical_read_cache.max_bytes()
    }

    /// The byte ceiling for verified received-pack representations.
    #[must_use]
    pub fn received_pack_cache_bytes(&self) -> usize {
        self.received_pack_cache.max_bytes()
    }

    /// Replaces every disposable in-memory cache handle on this configuration
    /// with a fresh empty cache preserving the exact configured byte ceilings.
    ///
    /// Never modifies canonical storage, authority state, identity/incarnation
    /// expectations, or the shared authority-CAS retry controller. Used when a
    /// dormant catalog route evicts its last resident node so old disposable
    /// cache allocations drop to zero refcount immediately (`frankengit-t82l`).
    pub(crate) fn reset_disposable_caches(&mut self) {
        self.object_decode_cache.clear();
        self.object_decode_cache = Arc::new(ShardedS3FifoCache::new(
            self.object_decode_cache.max_bytes(),
            DEFAULT_OBJECT_DECODE_CACHE_ENTRIES,
            self.eviction_policy,
            DEFAULT_S3_FIFO_SHARDS,
        ));
        self.pack_computation_cache = Arc::new(PackComputationCache::with_policy(
            self.pack_computation_cache.max_bytes(),
            to_pack_eviction_policy(self.eviction_policy),
        ));
        self.received_pack_cache = Arc::new(received_pack::ReceivedPackCache::with_policy(
            self.received_pack_cache.max_bytes(),
            self.eviction_policy,
        ));
        self.ancestry_metadata_cache = Arc::new(ancestry_metadata::AncestryMetadataCache::new(
            self.ancestry_metadata_cache.max_bytes(),
        ));
        self.event_history_index_cache = Arc::new(event_history::EventHistoryIndexCache::new(
            self.event_history_index_cache.max_bytes(),
        ));
        self.aggregate_history_index_cache =
            Arc::new(aggregate_history::AggregateHistoryIndexCache::new(
                self.aggregate_history_index_cache.max_bytes(),
            ));
        self.admission_closure_cache =
            Arc::new(closure_selection::AdmissionClosureCache::default());
        self.outcome_collection_cache = Arc::new(outcome_collection::OutcomeCollectionCache::new());
        self.lexical_read_cache = Arc::new(fgit_graph::lexical::LexicalReadCache::new(
            self.lexical_read_cache.max_bytes(),
        ));
        self.upload_visibility_cache = Arc::default();
    }
}

// A relative config can be opened under a different host working directory.
// Resolve its actual custody independently on every open, without rewriting
// public storage paths. Scope failure disables this node's cache only.
fn capture_lexical_cache_scope(config: &mut NodeConfig) -> PathBuf {
    match std::fs::canonicalize(&config.storage_root) {
        Ok(root) => root,
        Err(_) => {
            config.lexical_read_cache = Arc::new(fgit_graph::lexical::LexicalReadCache::new(0));
            PathBuf::new()
        }
    }
}

/// Shared by a service and its reopened children, separately from each
/// request's bounded delta window and private output spool.
const DEFAULT_PACK_CACHE_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_RECEIVED_PACK_CACHE_BYTES: usize = 128 * 1024 * 1024;
const DEFAULT_ANCESTRY_METADATA_CACHE_BYTES: usize = 16 * 1024 * 1024;

/// Default selected-pack envelope (frankengit-8xyq): 4 GiB of expanded
/// objects. It bounds work and scratch disk; the delta window bounds memory.
/// It was 128 MiB while packs were built in memory, which refused a default
/// clone of most real repositories.
const DEFAULT_SELECTED_PACK_EXPANDED_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Object bytes a streamed pack's delta candidates may hold: the served
/// profiles' byte bound (frankengit-8xyq). A session's pack memory is this
/// plus the current object and its at most two client-held bases. Enforced
/// as `max_cached_bytes`, so a served profile without the bound fails closed
/// rather than silently holding its whole count window.
const SELECTED_PACK_WINDOW_BYTES: usize = match PackWriteProfile::COMPRESSED_V5.delta_window_bytes {
    Some(bytes) => bytes,
    None => 0,
};

/// Unique expanded content one receive may resolve by default: the upload
/// envelope's 4 GiB. A receive's memory no longer grows with it (resolved
/// objects and blob bodies spill to scratch, frankengit-88fk), so it bounds
/// resolution work and scratch disk. Owner decision on frankengit-88fk,
/// 2026-10-30; the previous default, 128 MiB, refused ordinary projects.
const DEFAULT_RECEIVE_EXPANDED_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// The receive envelope a node starts with: the wire profile with the default
/// expanded envelope applied exactly as `--receive-max-expanded-mib` applies
/// one.
fn default_receive_limits() -> ReceiveLimits {
    let mut limits = ReceiveLimits::default();
    set_receive_expanded_envelope(
        &mut limits,
        usize::try_from(DEFAULT_RECEIVE_EXPANDED_BYTES).unwrap_or(usize::MAX),
    );
    limits
}

/// Sets a receive's expanded-content envelope with the bounds that follow it:
/// the resolver cache cap and the delta-work bound (frankengit-88fk).
const fn set_receive_expanded_envelope(limits: &mut ReceiveLimits, bytes: usize) {
    limits.pack.max_total_expanded_bytes = bytes;
    limits.pack.max_cached_bytes = bytes;
    limits.pack.max_delta_work = receive_delta_work_limit(bytes, limits.pack.max_entries);
}

fn default_selected_pack_limits() -> PackLimits {
    selected_pack_envelope(
        PackLimits::default(),
        usize::try_from(DEFAULT_SELECTED_PACK_EXPANDED_BYTES).unwrap_or(usize::MAX),
    )
}

/// The selected-pack bounds for an `expanded`-byte envelope:
/// - `expanded` caps the pack's total object bytes;
/// - the output cap allows 1/16 more for headers and DEFLATE framing;
/// - the delta window, the only resident object bytes, holds at most
///   [`SELECTED_PACK_WINDOW_BYTES`], or `expanded` if that is smaller. A
///   smaller envelope therefore still refuses on its total first.
const fn selected_pack_envelope(mut limits: PackLimits, expanded: usize) -> PackLimits {
    limits.max_total_expanded_bytes = expanded;
    limits.max_input_bytes = expanded.saturating_add(expanded / 16);
    limits.max_cached_bytes = if expanded < SELECTED_PACK_WINDOW_BYTES {
        expanded
    } else {
        SELECTED_PACK_WINDOW_BYTES
    };
    limits
}

/// The idempotent result of creating the initial authority head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeInitialization {
    /// The head slot was absent and this call created it.
    Created,
    /// The requested genesis head was already installed byte-for-byte.
    IdenticalRetry,
}

/// Bounded, authenticated observations made by [`OneNode::doctor`].
///
/// This is deliberately narrower than a replay proof. It authenticates the
/// current authority receipt and, when the caller names one native object,
/// re-verifies that object's immutable envelope, native identity, and payload
/// commitment. It neither enumerates physical storage nor reconstructs an RCR
/// chain; those capabilities remain owned by the future materializer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    authority_head: AuthenticatedHead,
    repository_incarnation_id: RepositoryIncarnationId,
    object_format: GitHashAlgorithm,
    sampled_object: Option<GitOid>,
    joint_budget: JointBudgetSnapshot,
    derived_projection_health: DerivedProjectionHealth,
    outcome_checkpoint_health: OutcomeCheckpointHealthSnapshot,
    authority_checks: DoctorAuthorityChecks,
}

/// Request-owned authority context for one node operation.
///
/// The embedded authority binding requires `FrankenSQLite`'s capability context,
/// while node request cancellation and budget ownership come from the
/// node-owned Asupersync runtime. This wrapper keeps that bridge alive for the
/// whole request without storing it on [`FsqliteAuthorityStore`] or reusing a
/// node-lifetime database context for request work.
///
/// It intentionally exposes no direct database operation: node operations
/// take this value explicitly, so a future raw-socket gateway can carry the
/// same bounded request context through authenticated authority reads and the
/// canonical admission projection. It does not itself materialize refs.
pub struct NodeRequestContext {
    authority: FsqliteCx,
}

impl NodeRequestContext {
    /// Request cooperative cancellation of this operation and its database work.
    /// This does not expose database capabilities, finalize outstanding effects,
    /// or prove non-commit. The caller must still await the operation and resolve
    /// any uncertain outcome using its original transaction identity.
    pub fn cancel(&self) {
        self.authority.cancel();
    }

    /// Cooperatively checkpoint the request without exposing database powers.
    /// This can charge native poll/work budgets. `false` means cancellation or
    /// resource/deadline exhaustion, never proof that a mutation did not commit.
    #[must_use]
    pub fn is_live(&self) -> bool {
        matches!(
            checkpoint_pack_context(&self.authority),
            PackContextCheckpoint::Live
        )
    }

    const fn authority(&self) -> &FsqliteCx {
        &self.authority
    }
}

impl DoctorReport {
    /// The current authority receipt authenticated by the embedded store.
    #[must_use]
    pub const fn authority_head(&self) -> &AuthenticatedHead {
        &self.authority_head
    }

    /// Canonical identity resolved when this existing repository was opened.
    /// Operators can retain this value as an explicit deployment expectation.
    #[must_use]
    pub const fn repository_incarnation_id(&self) -> RepositoryIncarnationId {
        self.repository_incarnation_id
    }

    /// The repository's permanent, canonically resolved Git hash domain.
    #[must_use]
    pub const fn object_format(&self) -> GitHashAlgorithm {
        self.object_format
    }

    /// The exact object independently re-verified by this invocation, if any.
    #[must_use]
    pub const fn sampled_object(&self) -> Option<GitOid> {
        self.sampled_object
    }

    /// Point-in-time O2 diagnostics snapshot of this node's shared joint
    /// foreground/repair/checkpoint/outbox budget controller.
    #[must_use]
    pub const fn joint_budget(&self) -> &JointBudgetSnapshot {
        &self.joint_budget
    }

    /// Read-only derived lexical/symbol projection health relative to canonical
    /// authority heads.
    #[must_use]
    pub const fn derived_projection_health(&self) -> DerivedProjectionHealth {
        self.derived_projection_health
    }

    /// Read-only outcome-checkpoint depth, headroom before `65_536`, newest-checkpoint
    /// integrity, debt age, and per-head backoff telemetry (`frankengit-sv9k`).
    #[must_use]
    pub const fn outcome_checkpoint_health(&self) -> &OutcomeCheckpointHealthSnapshot {
        &self.outcome_checkpoint_health
    }

    /// Bounded authority-body and database-integrity checks following the
    /// authenticated head (`frankengit-doctor-damaged-store-00ziy`).
    #[must_use]
    pub const fn authority_checks(&self) -> &DoctorAuthorityChecks {
        &self.authority_checks
    }

    /// Canonical root layout selected by the authenticated head's configuration
    /// (`None` only when configuration could not be read).
    #[must_use]
    pub const fn root_layout(&self) -> Option<fgit_types::RootLayoutVersion> {
        self.authority_checks.root_layout
    }

    /// Error observed when probing directory `sync_all()` on the storage root
    /// (`None` when folder sync is supported). Never treated as full durability.
    #[must_use]
    pub fn directory_sync_error(&self) -> Option<&str> {
        self.authority_checks.directory_sync_error.as_deref()
    }

    /// Returns `true` when every bounded authority check succeeded with zero
    /// observed damages.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.authority_checks.is_healthy()
    }

    /// Records that opening the authority database during an opt-in repair run
    /// applied `fsqlite` migration repairs.
    pub fn mark_open_repaired_database(
        &mut self,
        backup_path: Option<String>,
        summary: Option<String>,
    ) {
        self.authority_checks
            .mark_open_repaired_database(backup_path, summary);
    }
}

/// In-process authority/fabric bootstrap for the future one-node server assembly.
///
/// This type deliberately does not claim a transport service: the currently
/// published wire crate is SANS-I/O and the canonical ref projection required
/// for receive admission has not yet been published as a production surface.
#[derive(Debug)]
pub struct OneNode {
    /// What this cell may currently serve, with the audit of how it got there.
    ///
    /// Held by value rather than behind a lock on purpose. Every mutator takes
    /// `&mut self`, so a capability change cannot race a read in flight -- which
    /// is the property you want from a transition that decides what the cell is
    /// allowed to answer. It also keeps the audit out of lock-poisoning
    /// semantics, where the honest recovery is unclear.
    readiness: CellReadiness,
    authority: FsqliteAuthorityStore,
    /// True when opened via [`OneNode::open_existing_read_only`] so read-only
    /// diagnostic paths (`doctor_in`) never mutate disk state.
    read_only_open: bool,
    /// One shared lease covers every abandoned operation until the authority
    /// worker has drained; repeated abandonment cannot accumulate descriptors.
    pending_object_publication: Mutex<Option<object_publication::ObjectPublicationLease>>,
    admission_materializer: DurableAdmissionMaterializer,
    head_key: HeadKey,
    fabric: NodeObjectFabric,
    /// Retained outcome leaves use their own repository-scoped fabric
    /// namespace. They are checkpoint evidence, never native source objects.
    outcome_checkpoint_fabric: LocalFilesystemFabric,
    git_daemon_repository_path: GitDaemonRepositoryPath,
    tenant_id: TenantId,
    repository_id: RepositoryId,
    repository_incarnation_id: RepositoryIncarnationId,
    storage_root: PathBuf,
    /// Resolved once after opening custody. An empty scope accompanies a
    /// disabled cache when canonical path capture fails; public paths are kept.
    lexical_read_cache_scope: PathBuf,
    namespace: Vec<u8>,
    object_format: GitHashAlgorithm,
    max_object_bytes: u64,
    segment_limits: SegmentLimits,
    selected_pack_limits: PackLimits,
    upload_keepalive: UploadKeepalive,
    git_daemon_session_timeout: GitDaemonSessionTimeout,
    git_daemon_receive_processing_timeout: GitDaemonReceiveProcessingTimeout,
    git_daemon_session_work_scaling: GitDaemonSessionWorkScaling,
    git_daemon_receive_limits: ReceiveLimits,
    git_daemon_receive_principal: Option<PrincipalId>,
    /// Which cell this process is, stamped onto answers it serves.
    serving_cell: ServingCell,
    /// Re-openable service configuration for independently owned transport
    /// children. A child never inherits an already-open database connection;
    /// it re-authenticates the repository through this same configuration and
    /// closes its own node before the parent service reports it drained.
    service_config: NodeConfig,
    /// Local to this open owner. Cloning the configuration for a new node
    /// must never carry a previous owner's workflow shutdown request.
    #[cfg(target_os = "linux")]
    workflow_control: workflow_watch::WorkflowWatchControl,
    /// Abuse-skeleton state (plan 36.6) for push intake.
    pub(crate) push_quota: PushQuota,
    /// Shared joint foreground/repair/checkpoint/outbox budget controller
    /// (`frankengit-6cyf`).
    pub(crate) joint_budget: joint_budget::NodeJointBudget,
    /// Shared Mondrian CRC + Ramdas e-process + CUSUM + `fgit-witness`
    /// microbatch window controller (`frankengit-x3lm`).
    pub(crate) adaptive_combiner: Arc<adaptive_combiner::SharedAdaptiveCombiner>,
    runtime: NodeRuntime,
    workspaces: treefs_workspace::NodeWorkspaceSessions,
    atp_transfer_cache: atp_transfer::NodeAtpTransferCache,
    index_pins: Arc<storage_maintenance::ActiveIndexPins>,
    pipeline_budget: Arc<pipeline_budget::NodePipelineBudgetTracker>,
}

impl OneNode {
    /// Opens the durable authority store and initializes its first head when absent.
    ///
    /// Runtime blocking here is only node lifecycle work. Request operations
    /// such as [`Self::read_authority_head`] remain async over the runtime-owned
    /// database context.
    pub fn init(config: NodeConfig) -> Result<(Self, NodeInitialization), NodeRefusal> {
        Self::init_profile(config, false)
    }

    /// Creates a repository with canonical empty capability-revocation state.
    ///
    /// This explicit profile selects configuration schema 2.2 in the genesis
    /// head. It grants no capability, changes no existing repository, and
    /// retains the ordinary initializer's exact retry and conflict semantics.
    /// Keyed creation refuses until its seal also binds this profile.
    pub fn init_with_agent_revocations(
        config: NodeConfig,
    ) -> Result<(Self, NodeInitialization), NodeRefusal> {
        Self::init_profile(config, true)
    }

    fn init_profile(
        config: NodeConfig,
        agent_revocations: bool,
    ) -> Result<(Self, NodeInitialization), NodeRefusal> {
        require_authenticated_head_layout(config.root_layout)?;
        if agent_revocations && config.creation_idempotency_key.is_some() {
            return Err(NodeRefusal::CreationKeyWithAgentRevocations);
        }
        if config.resolution_input.is_some() {
            return Err(NodeRefusal::CreationWithResolutionInput);
        }
        if config.creation_idempotency_key.is_some() && config.initial_branch.is_some() {
            return Err(NodeRefusal::CreationKeyWithInitialBranch);
        }
        let creation_attempt = config
            .creation_idempotency_key
            .as_ref()
            .map(
                |input| -> Result<(IdempotencyKey, CreationAttemptBody), NodeRefusal> {
                    let key = IdempotencyKey::new(input.0.clone())
                        .map_err(fgit_authority::OutcomeFailure::from)
                        .map_err(NodeRefusal::from)?;
                    let idempotency_key_digest = key.digest();
                    Ok((
                        key,
                        CreationAttemptBody {
                            tenant_id: config.tenant_id,
                            repository_id: config.repository_id,
                            root_layout: config.root_layout,
                            object_format: config.object_format.unwrap_or(GitHashAlgorithm::Sha1),
                            idempotency_key_digest,
                            repository_incarnation_id: config.creation_repository_incarnation_id,
                        },
                    ))
                },
            )
            .transpose()?;
        let root_layout = config.root_layout;
        let repository_id = config.repository_id;
        // Built before any component opens, so this cannot need a shutdown.
        let genesis_refs =
            genesis_ref_state_for(config.initial_branch.clone()).map_err(NodeRefusal::from)?;
        let mut node = Self::open_components(config)?;
        let initialization_cx = node.authority_context();
        if let Some((key, requested)) = creation_attempt {
            let creation = node.runtime.block_on(record_creation_attempt_async(
                &node.authority,
                &initialization_cx,
                &key,
                &requested,
            ));
            let stored = match creation {
                Ok(outcome) => outcome.body().repository_incarnation_id,
                Err(error) => {
                    let initialization = NodeRefusal::from(error);
                    return match node.shutdown() {
                        Ok(()) => Err(initialization),
                        Err(cleanup) => Err(NodeRefusal::AuthorityInitializationCleanup {
                            initialization: Box::new(initialization),
                            cleanup: Box::new(cleanup),
                        }),
                    };
                }
            };
            if let Err(rebind) = node.rebind_object_fabric(stored, node.object_format) {
                return match node.shutdown() {
                    Ok(()) => Err(rebind),
                    Err(cleanup) => Err(NodeRefusal::AuthorityInitializationCleanup {
                        initialization: Box::new(rebind),
                        cleanup: Box::new(cleanup),
                    }),
                };
            }
            node.repository_incarnation_id = stored;
        }
        let configuration_root = match node.runtime.block_on(node.stage_genesis_configuration(
            &initialization_cx,
            root_layout,
            agent_revocations,
        )) {
            Ok(root) => root,
            Err(initialization) => {
                return match node.shutdown() {
                    Ok(()) => Err(initialization),
                    Err(cleanup) => Err(NodeRefusal::AuthorityInitializationCleanup {
                        initialization: Box::new(initialization),
                        cleanup: Box::new(cleanup),
                    }),
                };
            }
        };
        // The ref-state frame itself is staged only after an existing head has
        // been compared, below.
        let ref_root = match fgit_admission::ref_state_root(root_layout, &genesis_refs) {
            Ok(root) => root,
            Err(code) => {
                let initialization =
                    NodeRefusal::from(AdmissionMaterializationRefusal::CanonicalRoot(code));
                return match node.shutdown() {
                    Ok(()) => Err(initialization),
                    Err(cleanup) => Err(NodeRefusal::AuthorityInitializationCleanup {
                        initialization: Box::new(initialization),
                        cleanup: Box::new(cleanup),
                    }),
                };
            }
        };
        if let Err(staging) = node.runtime.block_on(
            node.admission_materializer
                .stage_permitted_object_closure_for_layout_in(
                    &node.authority,
                    &initialization_cx,
                    repository_id,
                    root_layout,
                    PermittedObjectClosure::default(),
                ),
        ) {
            let initialization = NodeRefusal::from(staging);
            return match node.shutdown() {
                Ok(()) => Err(initialization),
                Err(cleanup) => Err(NodeRefusal::AuthorityInitializationCleanup {
                    initialization: Box::new(initialization),
                    cleanup: Box::new(cleanup),
                }),
            };
        }
        let (forge_position_root, outbox_root) = match node.runtime.block_on(
            fgit_admission::merge::native::delivery::stage_empty_for_layout_in(
                &node.authority,
                &initialization_cx,
                repository_id,
                root_layout,
                &|| initialization_cx.checkpoint().is_err(),
            ),
        ) {
            Ok(roots) => roots,
            Err(staging) => {
                let initialization =
                    NodeRefusal::from(AdmissionMaterializationRefusal::Delivery(Box::new(staging)));
                return match node.shutdown() {
                    Ok(()) => Err(initialization),
                    Err(cleanup) => Err(NodeRefusal::AuthorityInitializationCleanup {
                        initialization: Box::new(initialization),
                        cleanup: Box::new(cleanup),
                    }),
                };
            }
        };
        let legacy_genesis = match genesis_head(repository_id, ref_root, configuration_root) {
            Ok(genesis) => genesis,
            Err(initialization) => {
                return match node.shutdown() {
                    Ok(()) => Err(initialization),
                    Err(cleanup) => Err(NodeRefusal::AuthorityInitializationCleanup {
                        initialization: Box::new(initialization),
                        cleanup: Box::new(cleanup),
                    }),
                };
            }
        };
        // Ref-only decisions carry these roots forward unchanged. Staging
        // canonical empty bodies here keeps future reads out of the bounded
        // legacy-history bootstrap even if the repository never has a forge
        // event or outbox entry.
        let mut genesis = legacy_genesis.clone();
        genesis.forge_position_root = forge_position_root;
        genesis.outbox_root = outbox_root;
        // Compare an existing repository before staging its ref-state frame.
        // A retry must match the complete genesis and intended HEAD target;
        // provisional immutable bytes do not establish an identical creation.
        let staged = match node
            .runtime
            .block_on(node.existing_head_differs_from_genesis(
                &genesis,
                &legacy_genesis,
                &genesis_refs,
            )) {
            Ok(false) => node
                .runtime
                .block_on(node.admission_materializer.stage_ref_state_for_layout_in(
                    &node.authority,
                    &initialization_cx,
                    repository_id,
                    root_layout,
                    genesis_refs,
                ))
                .map_err(NodeRefusal::from),
            Ok(true) => Err(NodeRefusal::HeadInitializationConflict),
            Err(comparison) => Err(comparison),
        };
        if let Err(initialization) = staged {
            return match node.shutdown() {
                Ok(()) => Err(initialization),
                Err(cleanup) => Err(NodeRefusal::AuthorityInitializationCleanup {
                    initialization: Box::new(initialization),
                    cleanup: Box::new(cleanup),
                }),
            };
        }
        let initialization = match initialize_embedded_repository(
            &node.runtime,
            &node.authority,
            &initialization_cx,
            &node.head_key,
            &genesis,
        ) {
            Ok(HeadInit::Created(_)) => Ok(NodeInitialization::Created),
            Ok(HeadInit::IdenticalRetry(_)) => Ok(NodeInitialization::IdenticalRetry),
            Ok(HeadInit::Conflict) => node.runtime.block_on(async {
                // A retry against the exact older genesis remains idempotent.
                // Authenticate and compare every field; never replace its
                // roots or accept a repository that has already advanced.
                let authenticated = node.authenticate_authority_head().await?;
                let current = authenticated
                    .body()
                    .map_err(fgit_authority::OutcomeFailure::from)?;
                if current == legacy_genesis {
                    Ok(NodeInitialization::IdenticalRetry)
                } else {
                    Err(NodeRefusal::HeadInitializationConflict)
                }
            }),
            Err(error) => Err(error),
        };
        match initialization {
            Ok(initialization) => Ok((node, initialization)),
            Err(initialization) => {
                let cleanup = node.shutdown();
                match cleanup {
                    Ok(()) => Err(initialization),
                    Err(cleanup) => Err(NodeRefusal::AuthorityInitializationCleanup {
                        initialization: Box::new(initialization),
                        cleanup: Box::new(cleanup),
                    }),
                }
            }
        }
    }

    /// Staging is inert; only the ordinary genesis-head CAS activates this
    /// configuration. Existing heads are still compared in full before init.
    async fn stage_genesis_configuration(
        &self,
        cx: &FsqliteCx,
        root_layout: RootLayoutVersion,
        agent_revocations: bool,
    ) -> Result<Digest, NodeRefusal> {
        if !agent_revocations {
            let configuration = RepositoryIncarnationConfigurationBodyV2_1 {
                root_layout,
                object_format: self.object_format,
                repository_incarnation_id: self.repository_incarnation_id,
                policy_root: None,
            };
            return stage_latest_repository_incarnation_configuration_async(
                &self.authority,
                cx,
                &configuration,
            )
            .await
            .map_err(NodeRefusal::from);
        }

        // This is an explicit empty bootstrap snapshot, never a replacement
        // for missing revocation state or evidence of sponsor approval.
        let generation = fgit_authority::CapabilityRevocationGenerationBody::try_new(
            self.tenant_id,
            self.repository_id,
            self.repository_incarnation_id,
            PolicyEpoch::FIRST,
            None,
            Vec::new(),
            outcome_index_root(&[])?,
        )
        .map_err(fgit_authority::CapabilityRevocationAuthorityFailure::from)?;
        let staged = fgit_authority::stage_capability_revocation_generation_async(
            &self.authority,
            cx,
            &generation,
        )
        .await?;
        let configuration = fgit_codec::RepositoryIncarnationConfigurationBodyV2_2 {
            root_layout,
            object_format: self.object_format,
            repository_incarnation_id: self.repository_incarnation_id,
            policy_root: None,
            capability_revocation_root: Some(staged.generation_root()),
        };
        fgit_authority::stage_revocation_aware_repository_incarnation_configuration_async(
            &self.authority,
            cx,
            &configuration,
        )
        .await
        .map_err(NodeRefusal::from)
    }

    /// Opens an already initialized node without synthesizing a canonical head.
    ///
    /// The embedded engine must establish its fixed local schema before it can
    /// read, but this method never calls `initialize_head`: an absent head is a
    /// typed refusal. A successful return has authenticated the current head
    /// receipt against the store's issuance record.
    pub fn open_existing(config: NodeConfig) -> Result<Self, NodeRefusal> {
        if config.storage_root.as_os_str().is_empty() {
            return Err(NodeRefusal::EmptyStorageRoot);
        }
        if config.worker_threads == 0 {
            return Err(NodeRefusal::InvalidWorkerCount);
        }
        let authority_path = authority_database_path(&config.storage_root)?;
        if !std::path::Path::new(&authority_path).exists() {
            return Err(NodeRefusal::AuthorityHeadAbsent);
        }
        let supplied_object_format = config.object_format;
        let expected_repository_incarnation_id = config
            .resolution_input
            .map(RepositoryResolutionInput::repository_incarnation_id);
        let mut node = Self::open_components(config)?;
        let configuration_cx = node.authority_context();
        let opened = node.runtime().block_on(async {
            let authenticated = node.authenticate_authority_head().await?;
            let head = authenticated
                .body()
                .map_err(fgit_authority::OutcomeFailure::from)?;
            let configuration = read_repository_incarnation_configuration_async(
                &node.authority,
                &configuration_cx,
                &head.configuration_root,
            )
            .await?;
            require_authenticated_head_layout(configuration.root_layout)?;
            if let Some(supplied) = supplied_object_format
                && supplied != configuration.object_format
            {
                return Err(NodeRefusal::ObjectFormatMismatch {
                    stored: configuration.object_format,
                    supplied,
                });
            }
            if let Some(expected) = expected_repository_incarnation_id
                && expected != configuration.repository_incarnation_id
            {
                return Err(NodeRefusal::RepositoryIncarnationMismatch {
                    expected,
                    observed: configuration.repository_incarnation_id,
                });
            }
            Ok((
                configuration.object_format,
                configuration.repository_incarnation_id,
            ))
        });
        match opened {
            Ok((object_format, repository_incarnation_id)) => {
                if let Err(rebind) =
                    node.rebind_object_fabric(repository_incarnation_id, object_format)
                {
                    return Err(close_after_existing_open_failure(node, rebind));
                }
                node.object_format = object_format;
                node.repository_incarnation_id = repository_incarnation_id;
                node.pipeline_budget =
                    Arc::new(pipeline_budget::NodePipelineBudgetTracker::for_format(
                        object_format,
                        u32::try_from(node.service_config.worker_threads.max(1)).unwrap_or(4),
                    ));
                Ok(node)
            }
            Err(opening) => Err(close_after_existing_open_failure(node, opening)),
        }
    }

    /// Checks the optional receive-side LFS custody configuration before a
    /// listener reports readiness. Each receive still verifies its own exact
    /// payloads under its original deadline; this check caches no availability.
    pub fn validate_receive_lfs_storage(&self) -> Result<(), RefusalCode> {
        let Some(root) = self.service_config.receive_lfs_root() else {
            return Ok(());
        };
        #[cfg(unix)]
        {
            fgit_object_fabric::artifact::storage::lfs::LfsStore::open(
                root,
                self.tenant_id,
                self.repository_id,
                self.repository_incarnation_id(),
            )
            .map(|_| ())
            .map_err(|_| RefusalCode::DurabilityProfileUnavailable)
        }
        #[cfg(not(unix))]
        {
            let _ = root;
            Err(RefusalCode::DurabilityProfileUnavailable)
        }
    }

    /// Opens an existing repository strictly read-only without running DDL,
    /// creating directories, mutating sidecar ledgers, or triggering `fsqlite`
    /// open-time migration repairs (`frankengit-doctor-damaged-store-00ziy`).
    ///
    /// Used by default `fg doctor` so read-only inspection changes nothing on
    /// disk. If opening the authority database requires WAL-index or migration
    /// recovery, returns [`NodeRefusal::AuthorityReadOnlyRecoveryRequired`]
    /// without mutating any file.
    pub fn open_existing_read_only(config: NodeConfig) -> Result<Self, NodeRefusal> {
        if config.storage_root.as_os_str().is_empty() {
            return Err(NodeRefusal::EmptyStorageRoot);
        }
        if config.worker_threads == 0 {
            return Err(NodeRefusal::InvalidWorkerCount);
        }
        let authority_path = authority_database_path(&config.storage_root)?;
        if !std::path::Path::new(&authority_path).exists() {
            return Err(NodeRefusal::AuthorityHeadAbsent);
        }
        let supplied_object_format = config.object_format;
        let expected_repository_incarnation_id = config
            .resolution_input
            .map(RepositoryResolutionInput::repository_incarnation_id);
        let mut node = Self::open_components_read_only(config)?;
        let configuration_cx = node.authority_context();
        let opened = node.runtime().block_on(async {
            let authenticated = node.authenticate_authority_head().await?;
            let head = authenticated
                .body()
                .map_err(fgit_authority::OutcomeFailure::from)?;
            let configuration = read_repository_incarnation_configuration_async(
                &node.authority,
                &configuration_cx,
                &head.configuration_root,
            )
            .await?;
            require_authenticated_head_layout(configuration.root_layout)?;
            if let Some(supplied) = supplied_object_format
                && supplied != configuration.object_format
            {
                return Err(NodeRefusal::ObjectFormatMismatch {
                    stored: configuration.object_format,
                    supplied,
                });
            }
            if let Some(expected) = expected_repository_incarnation_id
                && expected != configuration.repository_incarnation_id
            {
                return Err(NodeRefusal::RepositoryIncarnationMismatch {
                    expected,
                    observed: configuration.repository_incarnation_id,
                });
            }
            Ok((
                configuration.object_format,
                configuration.repository_incarnation_id,
            ))
        });
        match opened {
            Ok((object_format, repository_incarnation_id)) => {
                if let Err(rebind) =
                    node.rebind_object_fabric_read_only(repository_incarnation_id, object_format)
                {
                    return Err(close_after_existing_open_failure(node, rebind));
                }
                node.object_format = object_format;
                node.repository_incarnation_id = repository_incarnation_id;
                node.pipeline_budget =
                    Arc::new(pipeline_budget::NodePipelineBudgetTracker::for_format(
                        object_format,
                        u32::try_from(node.service_config.worker_threads.max(1)).unwrap_or(4),
                    ));
                Ok(node)
            }
            Err(opening) => Err(close_after_existing_open_failure(node, opening)),
        }
    }

    fn open_components_read_only(mut config: NodeConfig) -> Result<Self, NodeRefusal> {
        if config.storage_root.as_os_str().is_empty() {
            return Err(NodeRefusal::EmptyStorageRoot);
        }
        if config.worker_threads == 0 {
            return Err(NodeRefusal::InvalidWorkerCount);
        }

        let runtime = RuntimeProfile::production(config.worker_threads)
            .with_budgets(config.runtime_budgets)
            .build()
            .map_err(NodeRefusal::from)?;
        let authority_path = authority_database_path(&config.storage_root)?;
        let namespace = object_namespace(
            config.repository_id,
            config.creation_repository_incarnation_id,
        );
        let fabric_inner = open_local_fabric_read_only_with_pool(
            config.storage_root.clone(),
            namespace.clone(),
            config.fabric_stored_object_limit(),
            config.segment_limits.clone(),
            None,
        )?;
        let fabric = NodeObjectFabric::new(
            fabric_inner,
            config.tenant_id,
            config.repository_id,
            Arc::from(namespace.as_slice()),
            Arc::clone(&config.object_decode_cache),
        );
        let outcome_checkpoint_fabric = open_local_fabric_read_only_with_pool(
            config.storage_root.clone(),
            fgit_chronicle::outcome_index_leaf_archive_namespace(config.repository_id),
            config.fabric_stored_object_limit(),
            config.segment_limits.clone(),
            None,
        )?;

        let head_key = head_key(config.repository_id)?;
        let admission_cache_scope = admission_cache_scope().map_err(NodeRefusal::from)?;
        let opening_cx = authority_context_for(&runtime);
        let authority = runtime
            .block_on(FsqliteAuthorityStore::open_read_only_with_retry_controller(
                &opening_cx,
                authority_path,
                config.store_instance,
                config.authority_limits,
                Arc::clone(&config.authority_retry_controller),
            ))
            .map_err(authority_engine_refusal)?;
        let lexical_read_cache_scope = capture_lexical_cache_scope(&mut config);
        let index_pins = storage_maintenance::ActiveIndexPins::new(&config.storage_root);
        let pipeline_budget = Arc::new(pipeline_budget::NodePipelineBudgetTracker::for_format(
            config.object_format.unwrap_or(GitHashAlgorithm::Sha1),
            u32::try_from(config.worker_threads.max(1)).unwrap_or(4),
        ));
        let joint_budget = joint_budget::NodeJointBudget::with_shared_governance(
            &config.joint_budget_profile,
            Arc::clone(&config.lyapunov_governance),
        );
        let adaptive_combiner = Arc::clone(&config.adaptive_combiner);
        let service_config = config.clone();
        Ok(Self {
            readiness: CellReadiness::bootstrapping(),
            runtime,
            workspaces: treefs_workspace::NodeWorkspaceSessions::default(),
            atp_transfer_cache: atp_transfer::NodeAtpTransferCache::default(),
            index_pins,
            pipeline_budget,
            authority,
            read_only_open: true,
            pending_object_publication: Mutex::new(None),
            admission_materializer: DurableAdmissionMaterializer::with_caches(
                admission_cache_scope,
                Arc::clone(&config.admission_closure_cache),
                Arc::clone(&config.outcome_collection_cache),
            ),
            head_key,
            fabric,
            outcome_checkpoint_fabric,
            git_daemon_repository_path: config.git_daemon_repository_path,
            tenant_id: config.tenant_id,
            repository_id: config.repository_id,
            repository_incarnation_id: config.creation_repository_incarnation_id,
            storage_root: config.storage_root,
            lexical_read_cache_scope,
            namespace,
            object_format: config.object_format.unwrap_or(GitHashAlgorithm::Sha1),
            max_object_bytes: config.max_object_bytes,
            segment_limits: config.segment_limits,
            selected_pack_limits: config.selected_pack_limits.clone(),
            upload_keepalive: config.upload_keepalive,
            git_daemon_session_timeout: config.git_daemon_session_timeout,
            git_daemon_receive_processing_timeout: config.git_daemon_receive_processing_timeout,
            git_daemon_session_work_scaling: config.git_daemon_session_work_scaling,
            git_daemon_receive_limits: sealable_receive_limits(
                receive_blob_ceiling::widened_receive_limits(
                    config.git_daemon_receive_limits.clone(),
                    config.receive_blob_limit,
                ),
            ),
            git_daemon_receive_principal: config.git_daemon_receive_principal,
            serving_cell: config.serving_cell,
            service_config,
            #[cfg(target_os = "linux")]
            workflow_control: workflow_watch::WorkflowWatchControl::default(),
            push_quota: PushQuota::default(),
            joint_budget,
            adaptive_combiner,
        })
    }

    fn open_components(mut config: NodeConfig) -> Result<Self, NodeRefusal> {
        if config.storage_root.as_os_str().is_empty() {
            return Err(NodeRefusal::EmptyStorageRoot);
        }
        if config.worker_threads == 0 {
            return Err(NodeRefusal::InvalidWorkerCount);
        }

        let runtime = RuntimeProfile::production(config.worker_threads)
            .with_budgets(config.runtime_budgets)
            .build()
            .map_err(NodeRefusal::from)?;
        let authority_path = authority_database_path(&config.storage_root)?;
        let namespace = object_namespace(
            config.repository_id,
            config.creation_repository_incarnation_id,
        );
        let fabric_inner = open_local_fabric(
            config.storage_root.clone(),
            namespace.clone(),
            config.fabric_stored_object_limit(),
            config.segment_limits.clone(),
        )?;
        let fabric = NodeObjectFabric::new(
            fabric_inner,
            config.tenant_id,
            config.repository_id,
            Arc::from(namespace.as_slice()),
            Arc::clone(&config.object_decode_cache),
        );
        let outcome_checkpoint_fabric = open_local_fabric(
            config.storage_root.clone(),
            fgit_chronicle::outcome_index_leaf_archive_namespace(config.repository_id),
            config.fabric_stored_object_limit(),
            config.segment_limits.clone(),
        )?;

        let head_key = head_key(config.repository_id)?;
        let admission_cache_scope = admission_cache_scope().map_err(NodeRefusal::from)?;
        let opening_cx = authority_context_for(&runtime);
        let authority = runtime
            .block_on(FsqliteAuthorityStore::open_with_retry_controller(
                &opening_cx,
                authority_path,
                config.store_instance,
                config.authority_limits,
                Arc::clone(&config.authority_retry_controller),
            ))
            .map_err(authority_engine_refusal)?;
        let lexical_read_cache_scope = capture_lexical_cache_scope(&mut config);
        let index_pins = storage_maintenance::ActiveIndexPins::new(&config.storage_root);
        let pipeline_budget = Arc::new(pipeline_budget::NodePipelineBudgetTracker::for_format(
            config.object_format.unwrap_or(GitHashAlgorithm::Sha1),
            u32::try_from(config.worker_threads.max(1)).unwrap_or(4),
        ));
        let joint_budget = joint_budget::NodeJointBudget::with_shared_governance(
            &config.joint_budget_profile,
            Arc::clone(&config.lyapunov_governance),
        );
        let adaptive_combiner = Arc::clone(&config.adaptive_combiner);
        let service_config = config.clone();
        Ok(Self {
            readiness: CellReadiness::bootstrapping(),
            runtime,
            workspaces: treefs_workspace::NodeWorkspaceSessions::default(),
            atp_transfer_cache: atp_transfer::NodeAtpTransferCache::default(),
            index_pins,
            pipeline_budget,
            authority,
            read_only_open: false,
            pending_object_publication: Mutex::new(None),
            admission_materializer: DurableAdmissionMaterializer::with_caches(
                admission_cache_scope,
                Arc::clone(&config.admission_closure_cache),
                Arc::clone(&config.outcome_collection_cache),
            ),
            head_key,
            fabric,
            outcome_checkpoint_fabric,
            git_daemon_repository_path: config.git_daemon_repository_path,
            tenant_id: config.tenant_id,
            repository_id: config.repository_id,
            repository_incarnation_id: config.creation_repository_incarnation_id,
            storage_root: config.storage_root,
            lexical_read_cache_scope,
            namespace,
            object_format: config.object_format.unwrap_or(GitHashAlgorithm::Sha1),
            max_object_bytes: config.max_object_bytes,
            segment_limits: config.segment_limits,
            selected_pack_limits: config.selected_pack_limits.clone(),
            upload_keepalive: config.upload_keepalive,
            git_daemon_session_timeout: config.git_daemon_session_timeout,
            git_daemon_receive_processing_timeout: config.git_daemon_receive_processing_timeout,
            git_daemon_session_work_scaling: config.git_daemon_session_work_scaling,
            git_daemon_receive_limits: sealable_receive_limits(
                receive_blob_ceiling::widened_receive_limits(
                    config.git_daemon_receive_limits.clone(),
                    config.receive_blob_limit,
                ),
            ),
            git_daemon_receive_principal: config.git_daemon_receive_principal,
            serving_cell: config.serving_cell,
            service_config,
            #[cfg(target_os = "linux")]
            workflow_control: workflow_watch::WorkflowWatchControl::default(),
            push_quota: PushQuota::default(),
            joint_budget,
            adaptive_combiner,
        })
    }

    /// Which cell this process is, as stamped onto answers it serves.
    ///
    /// `frankengit-1egm`. Distinct from the store instance: every cell sharing
    /// one authority backend reports the same store id, which is why an
    /// authenticated read could not say which cell produced it.
    #[must_use]
    pub const fn serving_cell(&self) -> ServingCell {
        self.serving_cell
    }

    /// Observes this service's shared visible upload-pack projection cache:
    /// sessions that reused a projection, then sessions that computed one
    /// (frankengit-8g42). Neither count participates in disclosure.
    #[must_use]
    pub fn upload_visibility_cache_stats(&self) -> (u64, u64) {
        self.service_config.upload_visibility_cache.stats()
    }

    /// Accesses this node's shared Mondrian CRC + Ramdas e-process + CUSUM +
    /// `fgit-witness` adaptive microbatch coordinator (`frankengit-x3lm`).
    #[must_use]
    pub fn adaptive_combiner(&self) -> &Arc<adaptive_combiner::SharedAdaptiveCombiner> {
        &self.adaptive_combiner
    }

    /// Returns the deterministic derived telemetry JSON snapshot of the
    /// adaptive combiner controller (`frankengit-x3lm`).
    #[must_use]
    pub fn adaptive_combiner_snapshot_json(&self) -> String {
        self.adaptive_combiner.snapshot_json()
    }

    /// Observes detailed counters for this service's shared visible upload-pack
    /// projection cache, separating background warm-ups and single-flight waits
    /// from direct client session walks (frankengit-bwhf).
    #[must_use]
    pub fn upload_visibility_cache_detailed_stats(&self) -> VisibleProjectionCacheStats {
        self.service_config.upload_visibility_cache.detailed_stats()
    }

    /// Observes persistence and incremental-update counters for this service's
    /// visible upload-pack projection cache (frankengit-ij46).
    #[must_use]
    pub fn upload_visibility_persistence_stats(&self) -> VisibleProjectionPersistenceStats {
        self.service_config
            .upload_visibility_cache
            .persistence_stats()
    }

    /// Signals any listener-owned visible-projection warmer sharing this cache
    /// that the repository authority head advanced.
    pub(crate) fn notify_upload_visibility_head_changed(&self) {
        self.service_config
            .upload_visibility_cache
            .notify_head_changed();
    }

    /// Observes this service's disposable pack computation cache, including
    /// work performed by independently reopened children. Counters and cached
    /// values do not participate in repository authority or object selection.
    #[must_use]
    pub fn pack_cache_stats(&self) -> PackCacheStats {
        self.service_config.pack_computation_cache.stats()
    }

    /// Observes this service's sharded S3-FIFO object/decode cache telemetry
    /// (including `posterior_core` A11 loss-matrix metrics). Never authority.
    #[must_use]
    pub fn object_decode_cache_stats(&self) -> S3FifoStats {
        self.service_config.object_decode_cache.stats()
    }

    /// Active cache eviction policy on this node.
    #[must_use]
    pub const fn eviction_policy(&self) -> EvictionPolicy {
        self.service_config.eviction_policy
    }

    /// Observes this service's shared authority-CAS contention retry
    /// controller (`frankengit-root-doctrine-x2mv.4.37`), including
    /// observations, total store attempts, and `AGENTS.md` §8 decision epochs
    /// recorded across pooled/reopened service children. Advisory statistics
    /// never decide commit, ref atomicity, or authorization.
    #[must_use]
    pub fn authority_retry_snapshot(&self) -> AdaptiveRetrySnapshot {
        self.service_config.authority_retry_controller.snapshot()
    }

    pub(crate) fn ancestry_metadata_cache(&self) -> &ancestry_metadata::AncestryMetadataCache {
        &self.service_config.ancestry_metadata_cache
    }

    pub(crate) fn event_history_index_cache(&self) -> &event_history::EventHistoryIndexCache {
        &self.service_config.event_history_index_cache
    }

    pub(crate) fn aggregate_history_index_cache(
        &self,
    ) -> &aggregate_history::AggregateHistoryIndexCache {
        &self.service_config.aggregate_history_index_cache
    }

    pub(crate) fn received_pack_cache(&self) -> &received_pack::ReceivedPackCache {
        &self.service_config.received_pack_cache
    }

    /// What this cell may currently serve.
    #[must_use]
    pub const fn cell_state(&self) -> CellState {
        self.readiness.state()
    }

    /// Every readiness transition this cell has made, oldest first.
    #[must_use]
    pub fn readiness_audit(&self) -> &[CellTransition] {
        self.readiness.audit()
    }

    /// Move this cell to `next`, recording why in the same call.
    ///
    /// Takes `&mut self` so a capability change cannot overlap a read: plan
    /// §37.3 requires transitions to be audited AND to enforce capability
    /// changes, and a transition that could land mid-read would enforce a
    /// capability the in-flight answer did not respect.
    ///
    /// # Errors
    ///
    /// [`CellRefusal::IllegalTransition`] when the edge is not admitted.
    pub fn transition_cell_state(
        &mut self,
        next: CellState,
        cause: CellTransitionCause,
        at_generation: HeadGeneration,
    ) -> Result<&CellTransition, CellRefusal> {
        self.readiness.transition_to(next, cause, at_generation)
    }

    /// Walk a freshly opened cell from [`CellState::Bootstrapping`] into
    /// [`CellState::Serving`], auditing both hops.
    ///
    /// # Why this is not done inside `init` or `open_existing`
    ///
    /// The cell lifecycle is operator-driven on purpose: a node that came up
    /// is not the same thing as a node someone put into service, and the whole
    /// value of [`CellState::Bootstrapping`] is that the difference is
    /// representable. Transitioning silently at construction would delete that
    /// distinction for every caller at once, and the audit would then record
    /// two hops that no decision was ever made about. A caller that intends to
    /// carry traffic says so, here, and the audit says who.
    ///
    /// # Why two hops and not one
    ///
    /// [`CellState::Bootstrapping`]'s only forward edge is
    /// [`CellState::VerifiedReadOnly`], so `Serving` is genuinely two
    /// decisions and the transition table refuses to let them be collapsed
    /// into one. Both are claims this node can actually back: opening
    /// authenticated the authority head, which is what `VerifiedReadOnly`
    /// asserts, and the process was started to carry traffic, which is what
    /// `Serving` asserts. [`CellTransitionCause::ServiceBringUp`] records the
    /// second half honestly — nobody instructed this, the process decided it
    /// about itself.
    ///
    /// `at_generation` is the head generation the caller believes current, so
    /// an audit entry says which head the cell was looking at when it moved.
    ///
    /// # Errors
    ///
    /// [`CellRefusal::IllegalTransition`] naming the state it found, when this
    /// cell is not in `Bootstrapping`. That is deliberately strict rather than
    /// idempotent: a cell in some other state was moved there by somebody, and
    /// quietly succeeding here would let a bring-up overwrite a decision — a
    /// `Draining` cell, say — that was made on purpose.
    pub fn bring_into_service(&mut self, at_generation: HeadGeneration) -> Result<(), CellRefusal> {
        if self.cell_state() != CellState::Bootstrapping {
            return Err(CellRefusal::IllegalTransition {
                from: self.cell_state(),
                to: CellState::VerifiedReadOnly,
            });
        }
        for hop in [CellState::VerifiedReadOnly, CellState::Serving] {
            self.readiness.transition_to(
                hop,
                CellTransitionCause::ServiceBringUp,
                at_generation,
            )?;
        }
        Ok(())
    }

    /// Authenticates the persisted repository authority head and brings this
    /// node into service at that exact persisted generation (never hardcoding
    /// `HeadGeneration::FIRST` on reopen).
    pub fn bring_into_service_at_current_head(
        &mut self,
    ) -> Result<HeadGeneration, BringIntoServiceRefusal> {
        let request = self.request_context();
        let authenticated = self
            .runtime()
            .block_on(self.authenticate_authority_head_in(&request))
            .map_err(BringIntoServiceRefusal::Node)?;
        let generation = authenticated.receipt().generation();
        self.bring_into_service(generation)
            .map_err(BringIntoServiceRefusal::Cell)?;
        Ok(generation)
    }

    /// Returns the local filesystem root for this node's storage.
    #[must_use]
    pub fn storage_root(&self) -> &std::path::Path {
        &self.storage_root
    }

    pub(crate) const fn authority_store(&self) -> &FsqliteAuthorityStore {
        &self.authority
    }

    /// The write-side cell policy for a receive whose intake already happened.
    ///
    /// Shared by the two entry points that take an already-validated receive.
    /// [`Self::receive_loopback_pack_durable_in`] deliberately does NOT use it
    /// and asks the two halves separately, because there the halves fire at
    /// different moments: the intake check must run before a byte is parsed,
    /// and the publication check must run after quarantine and validation have
    /// completed, which is the whole of §22.6's middle response.
    ///
    /// Two distinct refusals, because they mean different things to a client:
    ///
    /// * a state that admits no staging at all refuses with
    ///   [`NodeReceiveTransportRefusal::CellState`] — the cell is not taking
    ///   receive work in, and re-sending will not help until it is;
    /// * [`CellState::StagingOnly`] refuses with
    ///   [`NodeReceiveTransportRefusal::StagedWithoutPublication`] — §22.6's
    ///   middle response, where the work is held and only publication is
    ///   withheld, so the caller retries the PUBLICATION rather than the pack.
    ///
    /// Collapsing the two into one refusal would tell a staging-only cell's
    /// client to re-send bytes the cell already has.
    fn receive_publication_admitted(&self) -> Result<(), NodeReceiveTransportRefusal> {
        let state = self.cell_state();
        if state == CellState::DegradedRead {
            let _ = self.evaluate_degradation(
                FailureClass::AuthorityUnavailable,
                ServiceAction::Forbidden(ForbiddenBehavior::CanonicalMutation),
            );
        }
        admits_staging_intake(state).map_err(NodeReceiveTransportRefusal::CellState)?;
        if state == CellState::StagingOnly {
            return Err(NodeReceiveTransportRefusal::StagedWithoutPublication { state });
        }
        Ok(())
    }

    /// Serve a ref advertisement carrying the read mode it was served under.
    ///
    /// Two rules meet here, and both are the point of the method:
    ///
    /// * the cell's state decides whether this mode may be served at all, so a
    ///   cell in [`CellState::DegradedRead`] refuses a
    ///   [`fgit_types::cell::ReadMode::Current`] answer rather than producing a
    ///   fresh-looking one it cannot back;
    /// * disclosure is narrowed by the policy passed here, which must be the
    ///   CURRENT one. Plan §22.5: a stale projection never expands disclosure.
    ///   Routing through [`advertise_under_read_label`] rather than filtering
    ///   inline makes that one choke point instead of a rule each caller has to
    ///   remember.
    ///
    /// # Errors
    ///
    /// [`LabelledReadRefusal::State`] when the cell's state admits no such read,
    /// and the materialization or advertisement refusals otherwise.
    pub async fn labelled_advertisement_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        limits: &WireLimits,
        label: ReadLabel,
    ) -> Result<LabelledAdvertisement, LabelledReadRefusal> {
        if self.cell_state() == CellState::DegradedRead {
            let evaluator = CanonicalDegradationEvaluator::canonical();
            if degradation_runtime::evaluate_degraded_read_mode(
                &evaluator,
                self.deployment_profile(),
                label.mode(),
            )
            .is_err()
            {
                return Err(LabelledReadRefusal::State(
                    admits_read(self.cell_state(), label.mode()).expect_err(
                        "DegradedRead must refuse modes disallowed by DegradationPolicy",
                    ),
                ));
            }
        }
        admits_read(self.cell_state(), label.mode()).map_err(LabelledReadRefusal::State)?;
        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|refusal| LabelledReadRefusal::View(Box::new(refusal.into())))?;
        let advertisement = AdmissionReceivePackAdvertisement::from_snapshot(
            materialized.snapshot(),
            visibility,
            self.object_format,
            limits,
        )
        .map_err(|refusal| LabelledReadRefusal::Advertisement(Box::new(refusal)))?;
        Ok(advertise_under_read_label_served_by(
            advertisement.advertised_refs(),
            visibility,
            label,
            self.serving_cell,
        ))
    }

    /// Returns the runtime responsible for request contexts and lifecycle.
    #[must_use]
    pub const fn runtime(&self) -> &NodeRuntime {
        &self.runtime
    }

    /// Returns the repository tenant identity.
    #[must_use]
    pub const fn tenant_id(&self) -> TenantId {
        self.tenant_id
    }

    /// Returns the repository identity governed by this node's authority head.
    #[must_use]
    pub const fn repository_id(&self) -> RepositoryId {
        self.repository_id
    }

    /// Returns the repository's permanent native object format.
    #[must_use]
    pub const fn object_format(&self) -> GitHashAlgorithm {
        self.object_format
    }

    /// Returns the exact incarnation selected by the authenticated
    /// configuration body.
    #[must_use]
    pub const fn repository_incarnation_id(&self) -> RepositoryIncarnationId {
        self.repository_incarnation_id
    }

    /// Returns the one canonical git-daemon lookup path this node serves.
    ///
    /// The path is an opaque transport lookup key, rather than a filesystem
    /// location.  Matching it before any authority read prevents a listener
    /// for one repository from answering under an alternate repository name.
    #[must_use]
    pub const fn git_daemon_repository_path(&self) -> &GitDaemonRepositoryPath {
        &self.git_daemon_repository_path
    }

    /// The key this node's authority head is stored under, for a caller that
    /// builds an [`AdmissionContext`] for this node.
    #[must_use]
    pub const fn authority_head_key(&self) -> &HeadKey {
        &self.head_key
    }

    /// Mints the bounded authority context for one node request.
    ///
    /// Each call creates a new `FrankenSQLite` context attached to a fresh
    /// `BudgetClass::Database` Asupersync context. The returned value must stay
    /// alive while its matching node operations are awaited; it is never saved
    /// in the authority store or shared with another request.
    #[must_use]
    pub fn request_context(&self) -> NodeRequestContext {
        NodeRequestContext {
            authority: self.authority_context(),
        }
    }

    /// Mints the authority context for one request that runs under `deadline`.
    ///
    /// The Database class keeps its poll and cost floors as the liveness
    /// backstop, but its wall-clock bound is the session's own budget, so a
    /// request has one time policy (the operator's session timeout) rather
    /// than the class default racing underneath it. Under contention a CAS
    /// loser waits for the winner and then re-evaluates; with the 15 s class
    /// default it could be cancelled mid-resolution and reported as
    /// `outcome_unknown` although its terminal refusal was deterministic
    /// (frankengit-root-doctrine-x2mv.4.27). The receive path applies the
    /// same rule to its admission context (frankengit-asb8).
    pub(crate) fn session_request_context(
        &self,
        deadline: &GitDaemonSessionDeadline,
    ) -> NodeRequestContext {
        self.session_request_context_with_timeout(deadline.budget())
    }

    /// The greeting starts both clocks. Completed fabric work earns Database
    /// time within the outer transport's remaining allowance.
    fn upload_request_context(&self, deadline: &GitDaemonSessionDeadline) -> NodeRequestContext {
        let transport = deadline.remaining().unwrap_or_default();
        let class = self
            .service_config
            .runtime_budgets
            .limits_for(AUTHORITY_CONTEXT_BUDGET_CLASS);
        let wall = class.timeout.map_or(transport, |timeout| {
            let earned = deadline.fabric_extension();
            timeout
                .saturating_add(earned)
                .saturating_sub(deadline.started.elapsed())
                .min(transport)
        });
        let authority = FsqliteCx::new();
        let limits = ClassLimits {
            timeout: Some(wall),
            ..class
        };
        authority.set_native_cx(
            self.runtime
                .request_cx_with_budget(limits.at(self.runtime.now())),
        );
        let request = NodeRequestContext { authority };
        // A live session with an expired Database class retains the native
        // Deadline dimension; only an exhausted outer session owns this stop.
        if transport.is_zero() {
            request.cancel();
        }
        request
    }

    /// Carry a verified request's authority ceiling into awaited database work.
    /// A fresh HTTP phase cannot extend an agent run, and a rich witness without
    /// its verifier-owned monotonic deadline supplies no live request authority.
    pub(crate) fn authenticated_session_request_context(
        &self,
        deadline: &GitDaemonSessionDeadline,
        session: &LoopbackReceiveSession,
    ) -> NodeRequestContext {
        let Some(session) = session
            .authenticated_session()
            .filter(|session| session.authentication.agent_provenance().is_some())
        else {
            return self.session_request_context(deadline);
        };
        let remaining = session.agent_deadline.map_or(Duration::ZERO, |limit| {
            limit.saturating_duration_since(Instant::now())
        });
        self.session_request_context_with_timeout(
            remaining.min(deadline.remaining().unwrap_or(Duration::ZERO)),
        )
    }

    fn session_request_context_with_timeout(&self, timeout: Duration) -> NodeRequestContext {
        let limits = ClassLimits {
            timeout: Some(timeout),
            ..self
                .service_config
                .runtime_budgets
                .limits_for(AUTHORITY_CONTEXT_BUDGET_CLASS)
        };
        let authority = FsqliteCx::new();
        authority.set_native_cx(
            self.runtime
                .request_cx_with_budget(limits.at(self.runtime.now())),
        );
        let context = NodeRequestContext { authority };
        if timeout.is_zero() {
            context.cancel();
        }
        context
    }

    /// Mints the authority context for one operator command (CLI or MCP).
    ///
    /// Commands used to mint [`Self::request_context`], whose Database-class
    /// wall clock is a flat 15 s. On a loaded host an ordinary write such as
    /// `fg pr open` then ended "ambiguous: cancelled after transmission" while
    /// its CAS was still resolving (frankengit-root-doctrine-x2mv.4.50). A
    /// command now has one time policy, shaped like
    /// [`Self::session_request_context`] for HTTP: its wall clock is `timeout`
    /// when the operator chose one, otherwise this node's session timeout
    /// ([`GitDaemonSessionTimeout::DEFAULT`] unless configured). The Database
    /// class keeps its poll and cost floors as the liveness backstop, and an
    /// expiry still yields the typed ambiguous outcome that `fg outcome` or an
    /// identical retry resolves; a timeout never proves non-commit.
    #[must_use]
    pub fn command_request_context(
        &self,
        timeout: Option<GitDaemonSessionTimeout>,
    ) -> NodeRequestContext {
        let wall_clock = timeout.unwrap_or(self.git_daemon_session_timeout);
        let limits = ClassLimits {
            timeout: Some(wall_clock.duration()),
            ..self
                .service_config
                .runtime_budgets
                .limits_for(AUTHORITY_CONTEXT_BUDGET_CLASS)
        };
        let authority = FsqliteCx::new();
        authority.set_native_cx(
            self.runtime
                .request_cx_with_budget(limits.at(self.runtime.now())),
        );
        NodeRequestContext { authority }
    }

    fn pack_materialization_context(&self) -> FsqliteCx {
        let context = FsqliteCx::new();
        context.set_native_cx(self.runtime.request_cx(SELECTED_PACK_BUDGET_CLASS));
        context
    }

    /// The Transfer context for one request-bounded pack export.
    ///
    /// Keeps the Transfer class's poll, cost, and priority floors as the
    /// liveness backstop while inheriting whatever wall-clock time remains on
    /// `request`, so `fg --timeout-secs <N> export` runs under the operator's
    /// command clock rather than the Transfer class's fixed 300 s ceiling, and
    /// shorter or cancelled request contexts bound pack assembly too.
    fn pack_materialization_context_for_request(&self, request: &NodeRequestContext) -> FsqliteCx {
        if request.authority().is_cancel_requested() {
            let cancelled = self.pack_materialization_context();
            cancelled.cancel();
            return cancelled;
        }
        let Some(native) = request.authority().attached_native_cx() else {
            return self.pack_materialization_context();
        };
        let Some(remaining) = native.budget().remaining(self.runtime.now()).deadline else {
            if native.is_cancel_requested() || native.cancel_reason().is_some() {
                let cancelled = self.pack_materialization_context();
                cancelled.cancel();
                return cancelled;
            }
            return self.pack_materialization_context();
        };
        if !remaining.is_zero()
            && (native.is_cancel_requested() || native.cancel_reason().is_some())
        {
            let cancelled = self.pack_materialization_context();
            cancelled.cancel();
            return cancelled;
        }
        let limits = ClassLimits {
            timeout: Some(remaining),
            ..self
                .service_config
                .runtime_budgets
                .limits_for(SELECTED_PACK_BUDGET_CLASS)
        };
        let context = FsqliteCx::new();
        context.set_native_cx(
            self.runtime
                .request_cx_with_budget(limits.at(self.runtime.now())),
        );
        context
    }

    /// The Transfer context for one serving session's selected pack.
    ///
    /// The class poll and cost floors stay as the liveness backstop, but the
    /// wall clock is what remains of the session's own budget: an operator who
    /// sets `--session-timeout-secs` for large repositories must not have every
    /// clone cut at the Transfer class's fixed 300 s regardless (a 200 MB SSH
    /// clone failed exactly there, x2mv.4.4). A successful exact-selection
    /// preflight can extend this clock while preserving its remaining quotas.
    fn session_pack_materialization_context(
        &self,
        deadline: &GitDaemonSessionDeadline,
    ) -> FsqliteCx {
        let limits = ClassLimits {
            timeout: Some(deadline.remaining().unwrap_or_default()),
            ..self
                .service_config
                .runtime_budgets
                .limits_for(SELECTED_PACK_BUDGET_CLASS)
        };
        let context = FsqliteCx::new();
        context.set_native_cx(
            self.runtime
                .request_cx_with_budget(limits.at(self.runtime.now())),
        );
        context
    }

    /// Selected work may lengthen only the wall clock of the existing Transfer
    /// context. Preserve its remaining quotas and priority, and refuse to
    /// replace any context that has already stopped.
    fn rearm_session_pack_materialization_context(
        &self,
        context: &FsqliteCx,
        deadline: &GitDaemonSessionDeadline,
        selected_bytes: usize,
    ) -> Result<(), NodePackMaterializationRefusal> {
        match checkpoint_pack_context(context) {
            PackContextCheckpoint::Live => {}
            PackContextCheckpoint::Stopped {
                budget_exhaustion: Some(dimension),
            } => {
                return Err(NodePackMaterializationRefusal::BudgetClassExhausted {
                    class: SELECTED_PACK_BUDGET_CLASS,
                    dimension,
                    operation: SELECTED_PACK_MATERIALIZATION_OPERATION,
                });
            }
            PackContextCheckpoint::Stopped {
                budget_exhaustion: None,
            } => {
                return Err(PackWriteError::from(PackError::DeadlineExceeded).into());
            }
        }
        let Some(native) = context.attached_native_cx() else {
            return if deadline.note_selected_upload_work(selected_bytes) {
                Ok(())
            } else {
                Err(PackWriteError::from(PackError::DeadlineExceeded).into())
            };
        };
        let budget = native.budget();
        let left = budget.remaining(self.runtime.now());
        let exhausted = if left.deadline.is_some_and(|left| left.is_zero()) {
            Some(Exhaustion::Deadline)
        } else if left.polls == Some(0) {
            Some(Exhaustion::PollQuota)
        } else if left.cost == Some(0) {
            Some(Exhaustion::CostQuota)
        } else {
            None
        };
        if let Some(dimension) = exhausted {
            return Err(NodePackMaterializationRefusal::BudgetClassExhausted {
                class: SELECTED_PACK_BUDGET_CLASS,
                dimension,
                operation: SELECTED_PACK_MATERIALIZATION_OPERATION,
            });
        }
        if !deadline.note_selected_upload_work(selected_bytes) {
            return Err(PackWriteError::from(PackError::DeadlineExceeded).into());
        }
        let remaining = deadline
            .remaining()
            .map_err(|_| PackWriteError::from(PackError::DeadlineExceeded))?;
        let limits = ClassLimits {
            timeout: Some(remaining),
            poll_quota: left.polls.unwrap_or(u32::MAX),
            cost_quota: left.cost,
            priority: budget.priority,
        };
        context.set_native_cx(
            self.runtime
                .request_cx_with_budget(limits.at(self.runtime.now())),
        );
        Ok(())
    }

    /// Reads the current authority-selected head in `request`.
    ///
    /// The authority call is made through the production async contract. The
    /// object fabric is not authority, and this does not decode the head body
    /// into refs or provide an upload-pack repository.
    pub async fn read_authority_head_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<HeadRead, NodeRefusal> {
        let result =
            AsyncAuthorityStore::read_head(&self.authority, request.authority(), &self.head_key)
                .await
                .map_err(authority_failure_refusal);
        self.retire_finalized_object_publication();
        result
    }

    /// Reads the current authority-selected head with a fresh bounded context.
    ///
    /// Services that execute more than one authority operation for the same
    /// request should call [`Self::request_context`] once and use
    /// [`Self::read_authority_head_in`] instead.
    pub async fn read_authority_head(&self) -> Result<HeadRead, NodeRefusal> {
        let request = self.request_context();
        self.read_authority_head_in(&request).await
    }

    /// Re-reads and authenticates the current authority-head receipt.
    ///
    /// Authentication proves the store issued the exact key, token,
    /// generation, and body presented in the read receipt. It does not prove
    /// that this receipt is current after the read, so callers still need CAS
    /// for publication.
    pub async fn authenticate_authority_head_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<AuthenticatedHead, NodeRefusal> {
        let HeadRead::Present(receipt) = self.read_authority_head_in(request).await? else {
            return Err(NodeRefusal::AuthorityHeadAbsent);
        };
        AsyncAuthorityStore::authenticate_head_receipt(
            &self.authority,
            request.authority(),
            &receipt,
        )
        .await
        .map_err(authority_failure_refusal)
    }

    /// Re-reads and authenticates the current authority-head receipt with a
    /// fresh bounded request context.
    pub async fn authenticate_authority_head(&self) -> Result<AuthenticatedHead, NodeRefusal> {
        let request = self.request_context();
        self.authenticate_authority_head_in(&request).await
    }

    /// Reads the current authority head and proves it descends from an exact
    /// historical ancestor head within a bounded hop limit.
    pub async fn authenticate_authority_head_descendant_in(
        &self,
        request: &NodeRequestContext,
        ancestor_head_id: RepositoryAuthorityHeadId,
        ancestor_generation: HeadGeneration,
        max_hops: usize,
    ) -> Result<fgit_authority::CurrentAuthorityHead, fgit_authority::AuthorityHeadAncestryRefusal>
    {
        fgit_authority::read_current_authority_head_descendant_async(
            &self.authority,
            request.authority(),
            &self.head_key,
            self.repository_id,
            ancestor_head_id,
            ancestor_generation,
            max_hops,
        )
        .await
    }

    /// Whether an existing authority head differs from the genesis an
    /// initialization requests, in either its canonical or legacy form.
    ///
    /// An absent head differs from nothing. An equal head body is not enough
    /// under a Merkle ref layout, whose ref root commits only to the ref
    /// entries and not to the symbolic `HEAD` target, so the stored ref state
    /// is then compared as well.
    async fn existing_head_differs_from_genesis(
        &self,
        genesis: &RepositoryAuthorityHeadBody,
        legacy_genesis: &RepositoryAuthorityHeadBody,
        refs: &CanonicalRefState,
    ) -> Result<bool, NodeRefusal> {
        if matches!(self.read_authority_head().await?, HeadRead::Absent) {
            return Ok(false);
        }
        let authenticated = self.authenticate_authority_head().await?;
        let current = authenticated
            .body()
            .map_err(fgit_authority::OutcomeFailure::from)?;
        if current != *genesis && current != *legacy_genesis {
            return Ok(true);
        }
        let selected = Box::pin(self.materialize_admission()).await?;
        let snapshot = selected.snapshot();
        Ok(snapshot.refs != *refs.refs() || snapshot.head_target.as_ref() != refs.head_target())
    }

    /// Materializes the canonical ref state selected by the current durable
    /// head into the node's bounded, exact-head cache.
    ///
    /// This is the production bridge from the asynchronous authority store to
    /// the synchronous admission trait.  It performs no request-path blocking:
    /// the authority head and immutable ref frame are both awaited before the
    /// cache is updated, and a missing or mismatched frame refuses the read.
    pub async fn materialize_admission_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<MaterializedAdmission, AdmissionMaterializationRefusal> {
        let always_live = || true;
        self.materialize_admission_while_in(request, &always_live)
            .await
    }

    /// Materializes canonical admission state while an enclosing bounded
    /// operation remains live.
    ///
    /// The materializer's own checkpoint predicate remains authoritative for
    /// request cancellation. This outer predicate lets transport-owned bounds
    /// stop work before the derived cache may be installed.
    async fn materialize_admission_while_in(
        &self,
        request: &NodeRequestContext,
        is_live: &(impl Fn() -> bool + Sync),
    ) -> Result<MaterializedAdmission, AdmissionMaterializationRefusal> {
        // The child is the materializer-catch-up ownership scope. Parent
        // request cancellation propagates to it; its checkpoints fence cache
        // installation without making the cache an authority source.
        let catch_up = request.authority().create_child();
        let is_cancelled = || !is_live() || catch_up.checkpoint().is_err();
        // Pin the materializer's frame at its existing child-request boundary.
        // The child context and liveness predicate stay borrowed to completion.
        let result = Box::pin(self.admission_materializer.materialize_current_in(
            &self.authority,
            &catch_up,
            &self.head_key,
            self.repository_id,
            &is_cancelled,
        ))
        .await;
        self.retire_finalized_object_publication();
        result
    }

    /// Materializes canonical admission state with a fresh bounded context.
    pub async fn materialize_admission(
        &self,
    ) -> Result<MaterializedAdmission, AdmissionMaterializationRefusal> {
        let request = self.request_context();
        self.materialize_admission_in(&request).await
    }

    /// Loads the bounded authenticated decision history required by snapshot projection.
    pub async fn snapshot_history_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<Vec<HistoricalBatch>, AdmissionMaterializationRefusal> {
        Ok(self
            .snapshot_history_for_positions_in(
                request,
                fgit_forge::snapshot::PositionTarget::Latest,
                None,
            )
            .await?
            .batches)
    }

    /// Load one history for a snapshot or diff. Only retain the requested
    /// positions, and only when reached from the authenticated authority head.
    pub async fn snapshot_history_for_positions_in(
        &self,
        request: &NodeRequestContext,
        target: fgit_forge::snapshot::PositionTarget,
        other: Option<fgit_forge::snapshot::PositionTarget>,
    ) -> Result<SnapshotHistory, AdmissionMaterializationRefusal> {
        use fgit_forge::snapshot::PositionTarget;

        let requested = |position| position == target || Some(position) == other;
        let mut positions = BTreeMap::new();
        let HeadRead::Present(receipt) =
            AsyncAuthorityStore::read_head(&self.authority, request.authority(), &self.head_key)
                .await
                .map_err(AdmissionMaterializationRefusal::Authority)?
        else {
            return Err(AdmissionMaterializationRefusal::DecisionHistoryUnbound);
        };
        let authenticated = AsyncAuthorityStore::authenticate_head_receipt(
            &self.authority,
            request.authority(),
            &receipt,
        )
        .await
        .map_err(AdmissionMaterializationRefusal::Authority)?;
        let mut successor = authenticated
            .body()
            .map_err(AdmissionMaterializationRefusal::HeadBody)?;
        let mut successor_id = authority_head_id(&successor)?;
        let source_head = successor_id;
        let mut successor_refs = read_historical_ref_state_in(
            &self.authority,
            request.authority(),
            self.repository_id,
            &successor,
        )
        .await?;
        let mut walked = 0_usize;
        let mut history = Vec::new();
        let is_cancelled = || request.authority().checkpoint().is_err();

        loop {
            let position = PositionTarget::Head(successor_id);
            if requested(position) {
                positions.insert(
                    position,
                    PublicationBasis::new(successor_id, successor.clone()),
                );
            }
            let (basis, batch) = match capsule_history::predecessor_in(
                &self.authority,
                request.authority(),
                &successor,
                &mut walked,
                &is_cancelled,
            )
            .await?
            {
                capsule_history::HistoryStep::Genesis => break,
                capsule_history::HistoryStep::Checkpoint { predecessor, .. } => {
                    // Only this verified edge proves activation. Later decisions
                    // carry the same last_checkpoint_id but cover different state.
                    let capsule = successor
                        .last_checkpoint_id
                        .ok_or(AdmissionMaterializationRefusal::DecisionHistoryUnbound)?;
                    let position = PositionTarget::Capsule(capsule);
                    if requested(position) {
                        positions.insert(position, predecessor.clone());
                    }
                    // The verified edge preserves ref/forge state. Retain the
                    // real predecessor's identity for the actual batch below;
                    // the checkpoint does not create a historical batch row.
                    successor_id = predecessor.id();
                    successor = predecessor.body().clone();
                    continue;
                }
                capsule_history::HistoryStep::Decision { predecessor, batch } => {
                    (predecessor, batch)
                }
            };
            let batch_id = successor
                .decision_tail_id
                .ok_or(AdmissionMaterializationRefusal::DecisionHistoryUnbound)?;
            let predecessor_id = basis.id();
            let predecessor = basis.body();
            let predecessor_refs = read_historical_ref_state_in(
                &self.authority,
                request.authority(),
                self.repository_id,
                predecessor,
            )
            .await?;
            let mut ref_updates = Vec::new();
            for (name, oid) in successor_refs.refs() {
                if predecessor_refs.refs().get(name) != Some(oid) {
                    ref_updates.push((name.as_bytes().to_vec(), Some(*oid)));
                }
            }
            for name in predecessor_refs.refs().keys() {
                if !successor_refs.refs().contains_key(name) {
                    ref_updates.push((name.as_bytes().to_vec(), None));
                }
            }
            let mut forge_events = Vec::new();
            for record in &batch.committed_rcrs {
                fgit_admission::merge::native::history::verify_record_evidence(
                    &self.authority,
                    request.authority(),
                    self.repository_id,
                    record,
                    &is_cancelled,
                )
                .await
                .map_err(|error| AdmissionMaterializationRefusal::Delivery(Box::new(error)))?;
                match read_evidence_body_in::<_, CanonicalForgeEventBatch, _>(
                    &self.authority,
                    request.authority(),
                    self.repository_id,
                    ADMISSION_FORGE_EVENT_BATCH_KEY_PREFIX,
                    record.forge_event_batch_root,
                    &is_cancelled,
                )
                .await
                {
                    Ok(events) => forge_events.extend(events.events),
                    Err(AdmissionMaterializationRefusal::CanonicalFrame(_)) => {
                        let evidence = read_evidence_body_in::<_, AdmissionForgeEventEvidence, _>(
                            &self.authority,
                            request.authority(),
                            self.repository_id,
                            ADMISSION_FORGE_EVENT_BATCH_KEY_PREFIX,
                            record.forge_event_batch_root,
                            &is_cancelled,
                        )
                        .await?;
                        if !evidence
                            .is_empty()
                            .map_err(AdmissionMaterializationRefusal::CanonicalFrame)?
                        {
                            return Err(AdmissionMaterializationRefusal::CanonicalRoot(
                                RefusalCode::EvidenceInvalid,
                            ));
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
            history.push(HistoricalBatch {
                batch_id,
                resulting_head_id: successor_id,
                resulting_head_generation: successor.generation,
                batch,
                forge_events,
                ref_updates,
            });
            successor = predecessor.clone();
            successor_id = predecessor_id;
            successor_refs = predecessor_refs;
        }
        history.reverse();
        Ok(SnapshotHistory {
            source_head,
            genesis_refs: successor_refs,
            batches: history,
            positions,
        })
    }

    /// [`Self::durable_admission_projection`] that publishes a receive's
    /// staged objects before its first commit (frankengit-tz5z).
    fn durable_admission_projection_publishing<'node>(
        &'node self,
        context: &AdmissionContext,
        staging: Option<&'node receive_staging::ReceiveStaging>,
    ) -> Result<DurableAsyncAdmissionProjection<'node>, AdmissionError> {
        Ok(self
            .durable_admission_projection(context)?
            .with_staged_publication(staging.map(|staging| StagedPublication {
                staging,
                fabric: &self.fabric,
            })))
    }

    fn durable_admission_projection(
        &self,
        context: &AdmissionContext,
    ) -> Result<DurableAsyncAdmissionProjection<'_>, AdmissionError> {
        if context.head_key != self.head_key
            || context.tenant_id != self.tenant_id
            || context.repository_id != self.repository_id
            || context.object_format != self.object_format
        {
            return Err(AdmissionError::AsyncProjectionUnavailable(
                RefusalCode::EvidenceInvalid,
            ));
        }
        let mut projection =
            DurableAsyncAdmissionProjection::new(&self.admission_materializer, context.clone())
                .with_authentication(AdmissionAuthentication::OperatorAssertion)
                .with_outcome_checkpoint_fabric(&self.outcome_checkpoint_fabric);
        projection.custody_owner = Some(self);
        match self.try_object_publication_custody() {
            Ok(custody) => {
                projection.object_publication = Mutex::new(Some(custody));
            }
            // If physical GC currently holds the exclusive deletion fence, defer
            // acquisition into the async admission boundary so the writer waits
            // cooperatively under its own request deadline instead of failing
            // immediately with DurabilityProfileUnavailable (frankengit-i4ot).
            Err(object_publication::ObjectPublicationFenceRefusal::Busy) => {}
            Err(object_publication::ObjectPublicationFenceRefusal::Io(_)) => {
                return Err(AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::DurabilityProfileUnavailable,
                ));
            }
        }
        Ok(projection)
    }

    /// Admits one verified receive-pack session through the node-owned durable
    /// asynchronous materialization boundary.
    ///
    /// The projection creates evidence only after the driver has supplied the
    /// exact authenticated basis and fold. A refused decision gets its own
    /// canonical, authority-staged witness before publication. Source import
    /// uses the same projection in [`Self::admit_validated_source_import_durable_in`].
    pub async fn admit_validated_receive_durable_in(
        &self,
        request: &NodeRequestContext,
        context: &AdmissionContext,
        validated: &ValidatedReceive,
        limits: AdmissionLimits,
    ) -> Result<AdmissionResult, AdmissionError> {
        let projection = self.durable_admission_projection(context)?;
        Box::pin(admit_validated_receive_async(
            &self.authority,
            request.authority(),
            context,
            validated,
            limits,
            &projection,
        ))
        .await
    }

    /// Admit a sealed merge without changing its original transaction identity.
    ///
    /// Native Git merge events use the same asynchronous driver and node-owned
    /// object validation as [`Self::admit_native_merge_durable_in`]. The node
    /// re-reads the candidate and every object it adds above the selected
    /// closure, verifies its ordered parents and base ancestry, and publishes
    /// ref, forge and outbox effects together.
    /// Supplied closure and evidence must match the independently validated
    /// objects and complete fold at the selected authority basis.
    ///
    /// The caller supplies the authenticated principal and idempotency key in
    /// `context` and owns service-intake and quota authorization, as for
    /// [`Self::admit_validated_receive_durable_in`]. This is the lower-level
    /// admission primitive; it does not perform the session wrapper's gates.
    /// Its workspace epoch is checked as an asserted precondition;
    /// this interface does not authenticate a supervisor-owned workspace session.
    /// Terminal retries recover the original result before freshness checks.
    ///
    /// Historical Digest-valued events retain the legacy route, whose
    /// synchronous node staging remains unavailable for permitted merges.
    ///
    /// # Errors
    ///
    /// [`AdmissionError`] for faults. Evaluated staleness, invalid native
    /// objects and mismatched evidence return typed terminal refusals. Missing
    /// object dependencies leave the sealed request undecided and retryable.
    pub async fn admit_merge_durable_in(
        &self,
        request: &NodeRequestContext,
        context: &AdmissionContext,
        sealed: &fgit_admission::merge::SealedMerge<'_>,
        limits: AdmissionLimits,
    ) -> Result<fgit_authority::TerminalOutcome, AdmissionError> {
        if matches!(
            &sealed.package.event.payload,
            fgit_forge::ForgeEventPayload::MergeCommittedNative(_)
        ) {
            return self
                .admit_sealed_native_merge_durable_in(request, context, sealed, limits)
                .await;
        }
        let projection = self.durable_admission_projection(context)?;
        Box::pin(fgit_admission::merge::admit_merge_async(
            &self.authority,
            request.authority(),
            context,
            sealed,
            limits,
            &projection,
            &projection,
        ))
        .await
    }

    /// Admits a receive whose quarantine proof is bound to the exact
    /// publication basis that authorized its external delta bases.
    ///
    /// The shared admission driver compares this witness every time it selects
    /// a basis, including after a lost CAS. A stale validated closure therefore
    /// becomes a typed terminal refusal instead of being published under a
    /// successor head.
    pub async fn admit_basis_bound_validated_receive_durable_in(
        &self,
        request: &NodeRequestContext,
        context: &AdmissionContext,
        validated: &BasisBoundValidatedReceive,
        limits: AdmissionLimits,
    ) -> Result<AdmissionResult, AdmissionError> {
        Box::pin(self.admit_basis_bound_validated_receive_publishing_in(
            request, context, validated, limits, None,
        ))
        .await
    }

    /// [`Self::admit_basis_bound_validated_receive_durable_in`] for a receive
    /// whose verified objects are staged but not yet published: they are
    /// published when admission stages a commit, before its head CAS
    /// (frankengit-tz5z).
    async fn admit_basis_bound_validated_receive_publishing_in(
        &self,
        request: &NodeRequestContext,
        context: &AdmissionContext,
        validated: &BasisBoundValidatedReceive,
        limits: AdmissionLimits,
        staging: Option<&receive_staging::ReceiveStaging>,
    ) -> Result<AdmissionResult, AdmissionError> {
        let projection = self.durable_admission_projection_publishing(context, staging)?;
        Box::pin(admit_basis_bound_validated_receive_async(
            &self.authority,
            request.authority(),
            context,
            validated,
            limits,
            &projection,
        ))
        .await
    }

    /// Admits a verified receive through the authenticated loopback transport.
    ///
    /// This composition boundary forms its [`AdmissionContext`] only from the
    /// node authority coordinates and a principal plus idempotency key supplied
    /// by the caller's authentication boundary. It does not derive either value
    /// from receive bytes, a socket, or a request identifier. Anonymous
    /// sessions are refused before admission, sealing, or publication begins.
    ///
    /// This is a loopback composition slice, not a claim that the raw
    /// git-daemon transport accepts push. Object-bearing receives still require
    /// a pack/object-store quarantine validator before they reach this method.
    pub async fn admit_loopback_receive_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        validated: &ValidatedReceive,
        limits: AdmissionLimits,
    ) -> Result<AdmissionResult, NodeReceiveTransportRefusal> {
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        // Intake already happened wherever this `ValidatedReceive` was built,
        // so the question this entry point owns is publication. A gate on only
        // the raw-bytes method would be a policy with a public bypass.
        self.receive_publication_admitted()?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let projection = self
            .durable_admission_projection(&context)
            .map_err(|error| NodeReceiveTransportRefusal::Admission(Box::new(error)))?
            .with_authentication(authenticated.authentication());
        let joint_permit = if matches!(
            checkpoint_pack_context(request.authority()),
            PackContextCheckpoint::Live
        ) {
            let cost = joint_budget::foreground_branch_cost(1, &self.joint_budget_profile());
            Some(
                self.acquire_joint_budget_permit_in(request, ServiceClass::Foreground, cost)
                    .await
                    .map_err(NodeReceiveTransportRefusal::JointBudget)?,
            )
        } else {
            None
        };
        let result = Box::pin(admit_validated_receive_async(
            &self.authority,
            request.authority(),
            &context,
            validated,
            limits,
            &projection,
        ))
        .await
        .map_err(|error| NodeReceiveTransportRefusal::Admission(Box::new(error)));
        if let Some(permit) = joint_permit {
            match &result {
                Ok(_) => permit.complete_full(),
                Err(_) if !request.is_live() => {
                    permit.cancel(fgit_resource::ResourceVector::ZERO);
                }
                Err(_) => permit.fail(fgit_resource::ResourceVector::ZERO),
            }
        }
        result
    }

    /// Admits a basis-bound receive through the authenticated loopback
    /// transport.
    ///
    /// This is the required durable continuation for raw production receives:
    /// its external-base proof may only authorize publication under the exact
    /// authority head that selected it. The generic loopback method above is
    /// retained for already-validated callers that do not depend on an
    /// authority-selected external closure.
    pub async fn admit_basis_bound_loopback_receive_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        validated: &BasisBoundValidatedReceive,
        limits: AdmissionLimits,
    ) -> Result<AdmissionResult, NodeReceiveTransportRefusal> {
        Box::pin(self.admit_basis_bound_loopback_receive_publishing_in(
            request, session, validated, limits, None,
        ))
        .await
    }

    /// [`Self::admit_basis_bound_loopback_receive_durable_in`] for a receive
    /// whose verified objects `staging` holds unpublished (frankengit-tz5z).
    async fn admit_basis_bound_loopback_receive_publishing_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        validated: &BasisBoundValidatedReceive,
        limits: AdmissionLimits,
        staging: Option<&receive_staging::ReceiveStaging>,
    ) -> Result<AdmissionResult, NodeReceiveTransportRefusal> {
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        // Same reasoning as the sibling above: this is a publication boundary
        // reachable without going through the raw-bytes method, so it asks the
        // policy itself rather than trusting whoever validated the receive.
        self.receive_publication_admitted()?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let joint_permit = if matches!(
            checkpoint_pack_context(request.authority()),
            PackContextCheckpoint::Live
        ) {
            let cost = joint_budget::foreground_branch_cost(1, &self.joint_budget_profile());
            Some(
                self.acquire_joint_budget_permit_in(request, ServiceClass::Foreground, cost)
                    .await
                    .map_err(NodeReceiveTransportRefusal::JointBudget)?,
            )
        } else {
            None
        };
        let result = Box::pin(
            self.admit_basis_bound_validated_receive_with_authentication_in(
                request,
                &context,
                validated,
                limits,
                staging,
                authenticated.authentication(),
            ),
        )
        .await
        .map_err(|error| NodeReceiveTransportRefusal::Admission(Box::new(error)));
        if let Some(permit) = joint_permit {
            match &result {
                Ok(_) => permit.complete_full(),
                Err(_) if !request.is_live() => {
                    permit.cancel(fgit_resource::ResourceVector::ZERO);
                }
                Err(_) => permit.fail(fgit_resource::ResourceVector::ZERO),
            }
        }
        result
    }

    /// Receives one contiguous raw receive-pack request and admits it through
    /// the node's authoritative durable-admission boundary.
    ///
    /// The caller supplies the already authenticated materialization selected
    /// for this request; this method verifies that materialization against the
    /// node before the synchronous quarantine handoff can read its selected
    /// external-base closure.  If another transaction is published before this
    /// one, the same retained request is validated again at the newer head, at
    /// most [`AdmissionLimits::max_cas_replans`] times altogether, and is never
    /// refused for having lost that race.  When every round is lost the answer
    /// is [`AdmissionError::ValidationBasisMoved`] and the same request can be
    /// sent again.  Authentication is checked before retaining or
    /// parsing untrusted receive bytes.  The synchronous half owns every
    /// structural, cancellation, and validation refusal as [`ReceiveError`];
    /// this async transport maps that vocabulary losslessly into
    /// [`NodeReceiveTransportRefusal`] before invoking durable admission.
    ///
    /// `parse_limits` and `admission_limits` are explicit because the parser
    /// and canonical transaction have separate resource contracts.  The pack
    /// limits are selected by the immutable [`fgit_wire::receive::ReceiveContext`]
    /// used to construct the raw receive machine.
    pub async fn receive_loopback_pack_durable_in<Cancellation>(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        materialized: &MaterializedAdmission,
        receive_context: fgit_wire::receive::ReceiveContext,
        input: &[u8],
        parse_limits: fgit_git_object::ParseLimits,
        admission_limits: AdmissionLimits,
        cancellation: &mut Cancellation,
    ) -> Result<AdmissionResult, NodeReceiveTransportRefusal>
    where
        Cancellation: ReceiveCancellation,
    {
        Box::pin(self.receive_rechecked_loopback_pack_durable_in(
            request,
            session,
            materialized,
            receive_context,
            input,
            parse_limits,
            admission_limits,
            cancellation,
            |_| Ok(()),
        ))
        .await
    }

    /// [`Self::receive_loopback_pack_durable_in`] for a caller that checked
    /// more than the pack against `materialized`: `recheck` repeats that at
    /// every newer head before the request is validated there.
    pub(crate) async fn receive_rechecked_loopback_pack_durable_in<Cancellation, Recheck>(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        materialized: &MaterializedAdmission,
        receive_context: fgit_wire::receive::ReceiveContext,
        input: &[u8],
        parse_limits: fgit_git_object::ParseLimits,
        admission_limits: AdmissionLimits,
        cancellation: &mut Cancellation,
        mut recheck: Recheck,
    ) -> Result<AdmissionResult, NodeReceiveTransportRefusal>
    where
        Cancellation: ReceiveCancellation,
        Recheck: FnMut(&MaterializedAdmission) -> Result<(), NodeReceiveTransportRefusal>,
    {
        let Some(authenticated) = session.authenticated_session() else {
            return Err(NodeReceiveTransportRefusal::Unauthenticated);
        };

        // ABUSE SKELETON (plan 36.6): per-principal push rate limit,
        // evaluated AFTER authentication (which retains nothing) and BEFORE
        // any intake gate so a contained principal retains no quarantined
        // bytes. Reversible by construction: containment expires on its own
        // and re-admits without data loss.
        self.push_quota.evaluate(&authenticated.principal_id())?;

        // INTAKE GATE. §22.6's "isolated/read-only/refuse states: typed refusal
        // before intake", now wired: a cell whose state admits no staging
        // refuses HERE, before a single byte of the offered pack is retained,
        // parsed or quarantined. Quarantining bytes a cell has no business
        // holding is a cost with no corresponding benefit, because nothing
        // downstream can ever use them.
        //
        // ORDER MATTERS AND IS ASSERTED. Authentication stays ahead of this
        // check because it retains nothing; the state check is the first thing
        // that looks at the request at all. `StagingOnly` deliberately PASSES
        // here — it is the one isolation response that accepts and holds — and
        // meets its refusal at the publication gate below, after quarantine and
        // validation have completed.
        //
        // A node from `OneNode::init` or `open_existing` sits in Bootstrapping
        // and is refused. That is the intended behaviour and not an oversight:
        // the cell lifecycle is operator-driven, so a node nobody brought into
        // service does not take pushes. A caller that means to carry traffic
        // calls `bring_into_service` and says so in the audit.
        // `GoldLotus`'s 2026-08-24 ruling, option (A). `frankengit-fg036b`.
        admits_staging_intake(self.cell_state()).map_err(NodeReceiveTransportRefusal::CellState)?;

        let expected_format = match self.object_format {
            GitHashAlgorithm::Sha1 => fgit_wire::GitObjectFormat::Sha1,
            GitHashAlgorithm::Sha256 => fgit_wire::GitObjectFormat::Sha256,
        };
        if receive_context.object_format != expected_format {
            return Err(NodeReceiveTransportRefusal::from(
                ReceiveError::AuthoritativeRefusal(RefusalCode::HashAlgorithmDomainMismatch),
            ));
        }
        let receive_envelope_bytes =
            u64::try_from(receive_context.limits.pack.max_input_bytes).unwrap_or(u64::MAX);
        let mut capacity_guard = self
            .reserve_capacity_before_quarantine_in(request, authenticated, receive_envelope_bytes)
            .await?;
        let pack_limits = receive_context.limits.pack.clone();
        // Validation stages and syncs the verified objects here; admission
        // publishes them only when it stages a commit. Every other exit drops
        // `staging`, which removes them (frankengit-tz5z).
        let staging = receive_staging::ReceiveStaging::default();
        let validator_at = |selected: &MaterializedAdmission| {
            self.production_quarantine_validator(
                selected,
                pack_limits.clone(),
                parse_limits.clone(),
            )
            .map(|validator| {
                validator
                    .with_receive_blob_ceiling()
                    .with_receive_staging(&staging)
            })
            .map_err(|code| {
                NodeReceiveTransportRefusal::from(ReceiveError::AuthoritativeRefusal(code))
            })
        };
        let mut basis = materialized.basis().clone();
        let mut validator = validator_at(materialized)?;
        let wire_limits = receive_context.limits.wire.clone();
        let mut receive = ReceivePack::new(receive_context)
            .map_err(NodeReceiveTransportRefusal::from)?
            .with_pack_retention(self.received_pack_cache().capture_limit());
        bounded_receive_intake::push(&mut receive, input, &wire_limits, &mut || {
            cancellation.checkpoint()
        })
        .map_err(NodeReceiveTransportRefusal::from)?;
        let quarantine = receive
            .into_quarantine(cancellation)
            .map_err(NodeReceiveTransportRefusal::from)?;

        // Section 5.2 of the normative contract: a request that lost the race
        // for the head is validated again at the newer one, and never refused
        // for having lost (frankengit-2i710).
        let mut rounds = 1..admission_limits.max_cas_replans;
        let mut staged_delta_bytes = None;
        let outcome = loop {
            let mut handoff = ProductionReceiveQuarantineHandoff::new(validator, basis);
            quarantine
                .offer(&mut handoff, cancellation)
                .map_err(NodeReceiveTransportRefusal::from)?;
            let validated = handoff
                .into_validated_receive()
                .map_err(NodeReceiveTransportRefusal::from)?
                .returning_a_moved_basis();

            // Phase 2 capacity refinement AFTER quarantine computes the exact
            // physical stored-byte delta (`frankengit-epic-zy8q.38`). Refuses
            // before any staged object is linked or published. A later round
            // finds the objects of an earlier one and stages only new ones.
            let staged = staging.staged_physical_bytes();
            if staged_delta_bytes.is_none_or(|counted| staged > counted) {
                if let Some(guard) = capacity_guard.as_mut() {
                    guard
                        .refine_after_quarantine(staged)
                        .map_err(Self::map_capacity_error)?;
                }
                staged_delta_bytes = Some(staged);
            }

            // PUBLICATION GATE. Quarantine and validation have both completed,
            // so the work is staged and intact; what a staging-only cell may
            // not do is make it canonical. Refusing HERE rather than at intake
            // is the whole point of §22.6's middle response — the pack is not
            // rejected, it is held — and §5.4's staged/visible split is what
            // keeps "held" from silently becoming "published". The staged
            // objects are never linked: dropping `staging` removes them, and
            // the sender re-offers the push once the cell serves
            // (frankengit-tz5z).
            let state = self.cell_state();
            if state == CellState::StagingOnly {
                return Err(NodeReceiveTransportRefusal::StagedWithoutPublication { state });
            }

            #[cfg(test)]
            tests::rival_publication::publish_next(self).await;
            let overtaken = match Box::pin(self.admit_basis_bound_loopback_receive_publishing_in(
                request,
                session,
                &validated,
                admission_limits,
                Some(&staging),
            ))
            .await
            {
                Err(NodeReceiveTransportRefusal::Admission(error))
                    if matches!(*error, AdmissionError::ValidationBasisMoved) =>
                {
                    NodeReceiveTransportRefusal::Admission(error)
                }
                settled => break settled?,
            };
            if rounds.next().is_none() {
                return Err(overtaken);
            }
            // Without the newer head the last answer stands: this request was
            // overtaken, and sending it again is safe.
            let Ok(selected) = self.materialize_admission_in(request).await else {
                return Err(overtaken);
            };
            recheck(&selected)?;
            basis = selected.basis().clone();
            validator = validator_at(&selected)?;
        };
        let any_committed = outcome.commands.iter().any(|c| {
            matches!(
                c.terminal.outcome,
                fgit_types::DecisionOutcome::Committed { .. }
            )
        });
        if any_committed {
            if let Some(guard) = capacity_guard.take() {
                let _ = guard.commit(capacity_quota::StoredBytesBreakdown {
                    objects_bytes: staged_delta_bytes.unwrap_or(0),
                    ..Default::default()
                });
            }
        } else if let Some(guard) = capacity_guard.take() {
            guard.release();
        }
        Ok(outcome)
    }

    /// Open the operator's capacity-quota store if configured on this node
    /// (`frankengit-epic-zy8q.38`).
    pub fn open_capacity_quota_store(
        &self,
    ) -> Result<Option<capacity_quota::CapacityQuotaStore>, NodeReceiveTransportRefusal> {
        let Some(cfg) = self.service_config.capacity_quota() else {
            return Ok(None);
        };
        capacity_quota::CapacityQuotaStore::open(cfg.state_dir.clone())
            .map(Some)
            .map_err(|_| {
                NodeReceiveTransportRefusal::Admission(Box::new(
                    AdmissionError::AsyncProjectionUnavailable(
                        RefusalCode::DurabilityProfileUnavailable,
                    ),
                ))
            })
    }

    pub(crate) fn map_capacity_error(
        err: capacity_quota::CapacityQuotaError,
    ) -> NodeReceiveTransportRefusal {
        match err {
            capacity_quota::CapacityQuotaError::Refused(refusal) => {
                NodeReceiveTransportRefusal::CapacityCapExceeded(refusal)
            }
            capacity_quota::CapacityQuotaError::Io(_) => NodeReceiveTransportRefusal::Admission(
                Box::new(AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::DurabilityProfileUnavailable,
                )),
            ),
        }
    }

    /// Resolve `(storage_account, write_account)` for an authenticated write on
    /// this repository:
    /// - `write_account`: sponsor principal for `AgentCredential`, else actor principal.
    /// - `storage_account`: transport-resolved canonical owner -> local
    ///   canonical `RepositoryOwnership` -> `capacity_quota.fallback_account` ->
    ///   `write_account`.
    pub(crate) async fn resolve_capacity_accounts_in(
        &self,
        request: &NodeRequestContext,
        authenticated: &AuthenticatedReceiveSession,
    ) -> Result<(PrincipalId, PrincipalId), NodeReceiveTransportRefusal> {
        self.resolve_capacity_accounts_for_principal_in(
            request,
            authenticated.principal_id(),
            &authenticated.authentication(),
            authenticated.capacity_storage_account(),
        )
        .await
    }

    pub(crate) async fn resolve_capacity_accounts_for_principal_in(
        &self,
        request: &NodeRequestContext,
        principal_id: PrincipalId,
        authentication: &AdmissionAuthentication,
        session_storage_account: Option<PrincipalId>,
    ) -> Result<(PrincipalId, PrincipalId), NodeReceiveTransportRefusal> {
        let write_account = match authentication {
            AdmissionAuthentication::AgentCredential(ev) => ev.sponsor(),
            _ => principal_id,
        };
        if let Some(storage) = session_storage_account {
            return Ok((storage, write_account));
        }
        if let Some(id_cfg) = self.service_config.identity_authority() {
            if id_cfg.tenant_id != self.tenant_id {
                return Err(NodeReceiveTransportRefusal::Admission(Box::new(
                    AdmissionError::AsyncProjectionUnavailable(
                        RefusalCode::DurabilityProfileUnavailable,
                    ),
                )));
            }
            if let Some(owner_principal) = Box::pin(self.read_configured_identity_ownership_in(
                request,
                id_cfg,
                self.repository_id,
            ))
            .await?
            {
                return Ok((owner_principal, write_account));
            }
        }
        if let Ok(Some(ownership)) =
            Box::pin(self.read_repository_ownership_in(request, self.repository_id)).await
        {
            return Ok((ownership.owner_principal, write_account));
        }
        if let Some(fallback) = self
            .service_config
            .capacity_quota()
            .and_then(|cfg| cfg.fallback_account)
        {
            return Ok((fallback, write_account));
        }
        Ok((write_account, write_account))
    }

    async fn read_configured_identity_ownership_in(
        &self,
        request: &NodeRequestContext,
        id_cfg: &IdentityAuthorityConfig,
        repository_id: RepositoryId,
    ) -> Result<Option<PrincipalId>, NodeReceiveTransportRefusal> {
        let unavailable = || {
            NodeReceiveTransportRefusal::Admission(Box::new(
                AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::DurabilityProfileUnavailable,
                ),
            ))
        };
        let id_node_cfg = id_cfg.to_node_config();
        let id_db_path =
            authority_database_path(&id_cfg.storage_root).map_err(|_| unavailable())?;
        let id_head_key = head_key(id_cfg.repository_id).map_err(|_| unavailable())?;
        let mut id_store = FsqliteAuthorityStore::open(
            request.authority(),
            id_db_path,
            id_node_cfg.store_instance,
            id_node_cfg.authority_limits,
        )
        .await
        .map_err(|_| unavailable())?;
        let result = async {
            let fgit_authority::HeadRead::Present(receipt) =
                fgit_authority::AsyncAuthorityStore::read_head(
                    &id_store,
                    request.authority(),
                    &id_head_key,
                )
                .await
                .map_err(|_| unavailable())?
            else {
                return Err(unavailable());
            };
            let current = fgit_authority::AsyncAuthorityStore::authenticate_head_receipt(
                &id_store,
                request.authority(),
                &receipt,
            )
            .await
            .map_err(|_| unavailable())?;
            let body = current.body().map_err(|_| unavailable())?;
            let head_id = authority_head_id(&body).map_err(|_| unavailable())?;
            let basis = PublicationBasis::new(head_id, body);
            let is_cancelled = || false;
            let owner = fgit_admission::merge::native::repository_ownership::read_snapshot_at(
                &id_store,
                request.authority(),
                &basis,
                repository_id,
                &is_cancelled,
            )
            .await
            .map_err(|_| unavailable())?;
            Ok(owner.map(|o| o.owner_principal))
        }
        .await;
        let _ = id_store.close(request.authority()).await;
        result
    }

    /// Phase 1 capacity reservation before Git pack quarantine (`frankengit-epic-zy8q.38`).
    pub(crate) async fn reserve_capacity_before_quarantine_in(
        &self,
        request: &NodeRequestContext,
        authenticated: &AuthenticatedReceiveSession,
        receive_envelope_bytes: u64,
    ) -> Result<Option<capacity_quota::CapacityReservationGuard>, NodeReceiveTransportRefusal> {
        let Some(store) = self.open_capacity_quota_store()? else {
            return Ok(None);
        };
        let (storage_account, write_account) =
            Box::pin(self.resolve_capacity_accounts_in(request, authenticated)).await?;
        let guard = store
            .reserve_before_quarantine_for(
                storage_account,
                write_account,
                self.repository_id,
                receive_envelope_bytes,
            )
            .map_err(Self::map_capacity_error)?;
        Ok(Some(guard))
    }

    /// Reserve an exact delta before canonical forge/custody admission
    /// (`frankengit-epic-zy8q.38`).
    pub(crate) async fn reserve_exact_capacity_write_in(
        &self,
        request: &NodeRequestContext,
        authenticated: &AuthenticatedReceiveSession,
        exact_delta_bytes: u64,
    ) -> Result<Option<capacity_quota::CapacityReservationGuard>, NodeReceiveTransportRefusal> {
        let Some(store) = self.open_capacity_quota_store()? else {
            return Ok(None);
        };
        let (storage_account, write_account) =
            Box::pin(self.resolve_capacity_accounts_in(request, authenticated)).await?;
        let guard = store
            .reserve_exact_write_for(
                storage_account,
                write_account,
                self.repository_id,
                exact_delta_bytes,
            )
            .map_err(Self::map_capacity_error)?;
        Ok(Some(guard))
    }

    /// Canonical encoded byte length of a single proposed forge event batch for
    /// pre-admission capacity reservation (`frankengit-epic-zy8q.38`).
    pub(crate) fn proposed_forge_event_bytes(event: fgit_forge::ForgeEvent) -> u64 {
        Self::proposed_forge_batch_bytes(&CanonicalForgeEventBatch::of_one(event))
    }

    /// Canonical encoded byte length of a proposed forge event batch for
    /// pre-admission capacity reservation (`frankengit-epic-zy8q.38`).
    pub(crate) fn proposed_forge_batch_bytes(batch: &CanonicalForgeEventBatch) -> u64 {
        if batch.events.is_empty() {
            return 0;
        }
        fgit_codec::encode_body(batch)
            .map_or(0, |bytes| u64::try_from(bytes.len()).unwrap_or(u64::MAX))
    }

    /// Phase 1 capacity reservation before quarantine for call sites carrying a
    /// verified principal and authentication evidence without a full
    /// [`AuthenticatedReceiveSession`] (`frankengit-epic-zy8q.38`).
    pub(crate) async fn reserve_capacity_before_quarantine_for_principal_in(
        &self,
        request: &NodeRequestContext,
        principal_id: PrincipalId,
        authentication: &AdmissionAuthentication,
        receive_envelope_bytes: u64,
    ) -> Result<Option<capacity_quota::CapacityReservationGuard>, NodeReceiveTransportRefusal> {
        let Some(store) = self.open_capacity_quota_store()? else {
            return Ok(None);
        };
        let (storage_account, write_account) = self
            .resolve_capacity_accounts_for_principal_in(request, principal_id, authentication, None)
            .await?;
        let guard = store
            .reserve_before_quarantine_for(
                storage_account,
                write_account,
                self.repository_id,
                receive_envelope_bytes,
            )
            .map_err(Self::map_capacity_error)?;
        Ok(Some(guard))
    }

    /// Reserve an exact delta before canonical admission for call sites
    /// carrying a verified principal and authentication evidence
    /// (`frankengit-epic-zy8q.38`).
    pub(crate) async fn reserve_exact_capacity_write_for_principal_in(
        &self,
        request: &NodeRequestContext,
        principal_id: PrincipalId,
        authentication: &AdmissionAuthentication,
        exact_delta_bytes: u64,
    ) -> Result<Option<capacity_quota::CapacityReservationGuard>, NodeReceiveTransportRefusal> {
        let Some(store) = self.open_capacity_quota_store()? else {
            return Ok(None);
        };
        let (storage_account, write_account) = self
            .resolve_capacity_accounts_for_principal_in(request, principal_id, authentication, None)
            .await?;
        let guard = store
            .reserve_exact_write_for(
                storage_account,
                write_account,
                self.repository_id,
                exact_delta_bytes,
            )
            .map_err(Self::map_capacity_error)?;
        Ok(Some(guard))
    }

    /// Measure physical object-store bytes when capacity quotas are active.
    pub(crate) fn measure_storage_objects_bytes_if_quota_enabled(
        &self,
    ) -> Result<u64, NodeReceiveTransportRefusal> {
        if self.service_config.capacity_quota().is_none() {
            return Ok(0);
        }
        capacity_quota::measure_storage_root_objects_bytes(&self.service_config.storage_root)
            .map_err(|_| {
                NodeReceiveTransportRefusal::Admission(Box::new(
                    AdmissionError::AsyncProjectionUnavailable(
                        RefusalCode::DurabilityProfileUnavailable,
                    ),
                ))
            })
    }

    /// Extract the first committed `RepositoryCommitId` from an admission
    /// result, if any command committed.
    pub(crate) fn first_committed_rcr_id(result: &AdmissionResult) -> Option<RepositoryCommitId> {
        result
            .commands
            .iter()
            .find_map(|c| match c.terminal.outcome {
                fgit_types::DecisionOutcome::Committed {
                    repository_commit_id,
                } => Some(repository_commit_id),
                fgit_types::DecisionOutcome::Refused { .. } => None,
            })
    }

    /// Settle a capacity reservation for a write that may publish newly staged
    /// Git objects and/or a canonical `ForgeEventBatch`.
    pub(crate) async fn settle_object_and_forge_capacity_guard_in(
        &self,
        request: &NodeRequestContext,
        mut capacity_guard: Option<capacity_quota::CapacityReservationGuard>,
        committed_id: Option<RepositoryCommitId>,
        objects_bytes: u64,
        fallback_forge_bytes: u64,
    ) {
        let Some(guard) = capacity_guard.take() else {
            return;
        };
        let Some(committed_id) = committed_id else {
            guard.release();
            return;
        };
        let forge_records_bytes =
            Box::pin(self.committed_forge_event_batch_bytes_in(request, committed_id))
                .await
                .unwrap_or(fallback_forge_bytes);
        let _ = guard.commit(capacity_quota::StoredBytesBreakdown {
            objects_bytes,
            forge_records_bytes,
            ..Default::default()
        });
    }

    /// Settle a forge-record capacity reservation after canonical admission.
    ///
    /// On `Committed { repository_commit_id }`, resolves the exact canonical
    /// `ForgeEventBatch` bytes persisted for that RCR (matching
    /// [`Self::measure_repository_stored_bytes_in`] byte-for-byte, including
    /// server-resolved set-union additions, assigned comment sequences, and
    /// multi-event queue landings) and commits them; on refusal, releases the
    /// reservation.
    pub(crate) async fn settle_forge_capacity_guard_in(
        &self,
        request: &NodeRequestContext,
        mut capacity_guard: Option<capacity_quota::CapacityReservationGuard>,
        terminal: &fgit_authority::TerminalOutcome,
        fallback_bytes: u64,
    ) {
        let Some(guard) = capacity_guard.take() else {
            return;
        };
        let fgit_types::DecisionOutcome::Committed {
            repository_commit_id: committed_id,
        } = terminal.outcome
        else {
            guard.release();
            return;
        };
        let exact_bytes =
            Box::pin(self.committed_forge_event_batch_bytes_in(request, committed_id))
                .await
                .unwrap_or(fallback_bytes);
        let _ = guard.commit(capacity_quota::StoredBytesBreakdown {
            forge_records_bytes: exact_bytes,
            ..Default::default()
        });
    }

    async fn committed_forge_event_batch_bytes_in(
        &self,
        request: &NodeRequestContext,
        committed_id: RepositoryCommitId,
    ) -> Option<u64> {
        let basis = self.select_head_basis_in(request, None).await.ok()?;
        let is_cancelled = || false;
        let mut cursor = basis.body().clone();
        let mut walked = 0_usize;
        loop {
            let step = fgit_chronicle::read_history_step_async(
                &self.authority,
                request.authority(),
                &cursor,
                &mut walked,
                16,
                &is_cancelled,
            )
            .await
            .ok()?;
            match step {
                fgit_chronicle::HistoryStep::Genesis => return None,
                fgit_chronicle::HistoryStep::Checkpoint { predecessor, .. } => {
                    cursor = predecessor.body().clone();
                }
                fgit_chronicle::HistoryStep::Decision { predecessor, batch } => {
                    for record in &batch.committed_rcrs {
                        if repository_commit_id(record).ok() == Some(committed_id) {
                            let events = read_evidence_body_in::<_, CanonicalForgeEventBatch, _>(
                                &self.authority,
                                request.authority(),
                                self.repository_id,
                                ADMISSION_FORGE_EVENT_BATCH_KEY_PREFIX,
                                record.forge_event_batch_root,
                                &is_cancelled,
                            )
                            .await
                            .ok()?;
                            return Some(Self::proposed_forge_batch_bytes(&events));
                        }
                    }
                    cursor = predecessor.body().clone();
                }
            }
        }
    }

    /// Measure exact counted stored bytes for this repository directly from
    /// canonical and physical stores (`docs/CAPACITY_QUOTAS_AND_STORED_BYTES.md`):
    /// - `objects_bytes`: committed files in `objects/`, `segments/`, `compacted/`.
    /// - `forge_records_bytes`: exact canonical `ForgeEventBatch` bytes across all
    ///   committed RCRs in authority history (immune to SQLite WAL/page slack).
    /// - `release_attachments_bytes`: live canonical release assets + attachments
    ///   in `forge-custody/`.
    /// - `lfs_payloads_bytes`: committed LFS objects under configured LFS roots.
    pub async fn measure_repository_stored_bytes_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<capacity_quota::StoredBytesBreakdown, NodeReceiveTransportRefusal> {
        let objects_bytes =
            capacity_quota::measure_storage_root_objects_bytes(&self.service_config.storage_root)
                .map_err(|_| {
                NodeReceiveTransportRefusal::Admission(Box::new(
                    AdmissionError::AsyncProjectionUnavailable(
                        RefusalCode::DurabilityProfileUnavailable,
                    ),
                ))
            })?;

        let basis = self.select_head_basis_in(request, None).await?;
        let is_cancelled = || false;
        let mut cursor = basis.body().clone();
        let mut walked = 0_usize;
        let mut seen_batches = BTreeSet::new();
        let mut forge_records_bytes = 0_u64;
        loop {
            let step = fgit_chronicle::read_history_step_async(
                &self.authority,
                request.authority(),
                &cursor,
                &mut walked,
                65_536,
                &is_cancelled,
            )
            .await
            .map_err(|_| {
                NodeReceiveTransportRefusal::Admission(Box::new(
                    AdmissionError::AsyncProjectionUnavailable(RefusalCode::EvidenceMissing),
                ))
            })?;
            match step {
                fgit_chronicle::HistoryStep::Genesis => break,
                fgit_chronicle::HistoryStep::Checkpoint { predecessor, .. } => {
                    cursor = predecessor.body().clone();
                }
                fgit_chronicle::HistoryStep::Decision { predecessor, batch } => {
                    for record in &batch.committed_rcrs {
                        if !seen_batches.insert(record.forge_event_batch_root) {
                            continue;
                        }
                        if let Ok(events) = read_evidence_body_in::<_, CanonicalForgeEventBatch, _>(
                            &self.authority,
                            request.authority(),
                            self.repository_id,
                            ADMISSION_FORGE_EVENT_BATCH_KEY_PREFIX,
                            record.forge_event_batch_root,
                            &is_cancelled,
                        )
                        .await
                            && !events.events.is_empty()
                            && let Ok(encoded) = fgit_codec::encode_body(&events)
                        {
                            forge_records_bytes = forge_records_bytes
                                .saturating_add(u64::try_from(encoded.len()).unwrap_or(u64::MAX));
                        }
                    }
                    cursor = predecessor.body().clone();
                }
            }
        }

        let release_attachments_bytes = self
            .custody_byte_totals_in(request)
            .await
            .map_err(|_| {
                NodeReceiveTransportRefusal::Admission(Box::new(
                    AdmissionError::AsyncProjectionUnavailable(
                        RefusalCode::DurabilityProfileUnavailable,
                    ),
                ))
            })?
            .total_bytes;

        let mut lfs_roots = BTreeSet::new();
        if let Some(root) = self.service_config.http_lfs_root() {
            lfs_roots.insert(std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf()));
        }
        if let Some(root) = self.service_config.receive_lfs_root() {
            lfs_roots.insert(std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf()));
        }
        #[cfg(unix)]
        let lfs_scope_subdir = fgit_object_fabric::artifact::storage::ArtifactScope::new(
            self.tenant_id,
            self.repository_id,
            self.repository_incarnation_id(),
            fgit_object_fabric::artifact::storage::lfs::TRUST_DOMAIN,
        )
        .ok()
        .map(|scope| {
            let hex: String = scope
                .commitment()
                .bytes()
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            format!("scope-{hex}")
        });
        let mut lfs_payloads_bytes = 0_u64;
        for root in lfs_roots {
            #[cfg(unix)]
            let target = lfs_scope_subdir
                .as_ref()
                .map_or_else(|| root.clone(), |sub| root.join(sub));
            #[cfg(not(unix))]
            let target = root;
            lfs_payloads_bytes = lfs_payloads_bytes.saturating_add(
                capacity_quota::measure_lfs_root_bytes(&target).map_err(|_| {
                    NodeReceiveTransportRefusal::Admission(Box::new(
                        AdmissionError::AsyncProjectionUnavailable(
                            RefusalCode::DurabilityProfileUnavailable,
                        ),
                    ))
                })?,
            );
        }

        Ok(capacity_quota::StoredBytesBreakdown {
            objects_bytes,
            forge_records_bytes,
            release_attachments_bytes,
            lfs_payloads_bytes,
        })
    }

    /// Reconcile the capacity ledger for `(account, self.repository_id)` against
    /// exact live store accounting (`frankengit-epic-zy8q.38`).
    pub async fn reconcile_capacity_usage_in(
        &self,
        request: &NodeRequestContext,
        account: PrincipalId,
        apply: bool,
    ) -> Result<capacity_quota::CapacityReconcileReport, NodeReceiveTransportRefusal> {
        let Some(store) = self.open_capacity_quota_store()? else {
            return Err(NodeReceiveTransportRefusal::Admission(Box::new(
                AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::DurabilityProfileUnavailable,
                ),
            )));
        };
        let measured = Box::pin(self.measure_repository_stored_bytes_in(request)).await?;
        store
            .reconcile_repository(account, self.repository_id, measured, apply)
            .map_err(|_| {
                NodeReceiveTransportRefusal::Admission(Box::new(
                    AdmissionError::AsyncProjectionUnavailable(
                        RefusalCode::DurabilityProfileUnavailable,
                    ),
                ))
            })
    }

    /// Admits one verified source import through the same durable projection
    /// used for receive-pack.
    ///
    /// This shares the async admission driver, exact-basis snapshot loading,
    /// successor-frame staging, and unavailable-evidence refusal boundary with
    /// [`Self::admit_validated_receive_durable_in`]. It deliberately does not
    /// claim a selected durability epoch; staged frames become visible only
    /// when the authority-head publication completes its selected profile.
    pub async fn admit_validated_source_import_durable_in(
        &self,
        request: &NodeRequestContext,
        context: &AdmissionContext,
        validated: &ValidatedSourceImport,
        limits: AdmissionLimits,
    ) -> Result<AdmissionResult, AdmissionError> {
        self.admit_validated_source_import_publishing_in(request, context, validated, limits, None)
            .await
    }

    /// The durable directory importer retains verified objects in private
    /// custody. Admission links them only when it stages a commit, before the
    /// ref/closure frames and authority-head CAS that can make them canonical.
    async fn admit_validated_source_import_publishing_in(
        &self,
        request: &NodeRequestContext,
        context: &AdmissionContext,
        validated: &ValidatedSourceImport,
        limits: AdmissionLimits,
        staging: Option<&receive_staging::ReceiveStaging>,
    ) -> Result<AdmissionResult, AdmissionError> {
        self.admit_validated_source_import_with_authentication_publishing_in(
            request,
            context,
            validated,
            limits,
            staging,
            AdmissionAuthentication::OperatorAssertion,
        )
        .await
    }

    async fn admit_validated_source_import_with_authentication_publishing_in(
        &self,
        request: &NodeRequestContext,
        context: &AdmissionContext,
        validated: &ValidatedSourceImport,
        limits: AdmissionLimits,
        staging: Option<&receive_staging::ReceiveStaging>,
        authentication: AdmissionAuthentication,
    ) -> Result<AdmissionResult, AdmissionError> {
        let projection = self
            .durable_admission_projection_publishing(context, staging)?
            .with_authentication(authentication);
        Box::pin(admit_validated_source_import_async(
            &self.authority,
            request.authority(),
            context,
            validated,
            limits,
            &projection,
        ))
        .await
    }

    /// Verifies a bounded loose Git source and publishes its direct refs
    /// through the node-owned asynchronous source-import admission path.
    ///
    /// Every staged source ref is lowered with the native all-zero
    /// expected-old identity. This makes the command an establish-if-absent
    /// import rather than a node-local ref-map merge, and preserves the same
    /// sealed request identity if a caller retries after an ambiguous response.
    /// A pre-existing source ref therefore receives the canonical
    /// `ExpectedOldRefMismatch` terminal decision; this initial import profile
    /// never silently overwrites or deletes an authority-selected ref.
    ///
    /// `principal_id` must come from the caller's authentication boundary, and
    /// `idempotency_key` is explicit rather than derived from a source path or
    /// mutable filesystem metadata. The method itself accepts neither
    /// caller-supplied closure roots nor a caller-supplied publication basis.
    /// Verified objects remain in private synced custody until admission plans
    /// a commit. Ordinary refusals and interrupted validation abandon that
    /// custody rather than permanently placing unreferenced objects.
    pub async fn import_loose_git_directory_durable_in(
        &self,
        request: &NodeRequestContext,
        source: &Path,
        principal_id: PrincipalId,
        idempotency_key: &[u8],
    ) -> Result<AdmissionResult, NodeSourceImportRefusal> {
        // The same intake question the receive transport asks, at the one
        // production site that reaches this crate from outside: `fg import`.
        // A source import reads a local tree and PUBLISHES its refs, so a cell
        // nobody brought into service must refuse it for exactly the reason it
        // refuses a push. Raised before the source is read, so an unserving
        // cell stages nothing.
        //
        // There is no staging-only middle response here. §22.6's middle
        // response exists because a receive-pack session has already spent the
        // bytes by the time publication is decided; a local directory has not
        // been consumed and can simply be re-offered, so holding it would
        // create staged state with no client waiting on it.
        admits_staging_intake(self.cell_state()).map_err(NodeSourceImportRefusal::CellState)?;
        let idempotency_key = IdempotencyKey::new(idempotency_key.to_vec())
            .map_err(|error| NodeSourceImportRefusal::Idempotency(Box::new(error)))?;
        let limits = AdmissionLimits::default();
        let staging = receive_staging::ReceiveStaging::default();
        let staged = self
            .stage_loose_git_import_with_ref_limit_in(
                request,
                source,
                limits.command_limit(true),
                &staging,
            )
            .map_err(|error| NodeSourceImportRefusal::Staging(Box::new(error)))?;
        let object_count = u32::try_from(staged.object_count()).map_err(|_| {
            NodeSourceImportRefusal::ObjectCountOutOfRange {
                count: staged.object_count(),
            }
        })?;
        let closure = ValidatedClosure {
            object_closure_root: permitted_object_closure_root(staged.closure())
                .map_err(NodeSourceImportRefusal::ClosureRoot)?,
            objects: staged.closure().objects().clone(),
        };
        let absent = match self.object_format {
            GitHashAlgorithm::Sha1 => GitOid::Sha1(GitOidSha1::ZERO),
            GitHashAlgorithm::Sha256 => GitOid::Sha256(GitOidSha256::ZERO),
        };
        let updates = staged
            .refs()
            .refs()
            .iter()
            .map(|(name, new)| SourceRefUpdate {
                old: absent,
                new: *new,
                ref_name: name.as_bytes().to_vec(),
            })
            .collect::<Vec<_>>();
        let receipt = SourceImportReceipt {
            object_format: self.object_format,
            object_count,
            delete_only: updates.iter().all(|update| update.new.is_zero()),
            origin: SourceImportOrigin::LocalGitDirectory,
        };
        let validated = validate_source_import(&updates, &receipt, closure)
            .map_err(NodeSourceImportRefusal::Validation)?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id,
            idempotency_key,
            object_format: self.object_format,
        };
        // The caller's deadline covers source work AND publication. Do not
        // detach admission with a fresh budget after expensive preparation.
        loose_import::checkpoint_request(request)
            .map_err(|error| NodeSourceImportRefusal::Staging(Box::new(error)))?;
        let result = self
            .admit_validated_source_import_publishing_in(
                request,
                &context,
                &validated,
                limits,
                Some(&staging),
            )
            .await
            .map_err(|error| NodeSourceImportRefusal::Admission(Box::new(error)))?;
        if result.commands.iter().any(|cmd| {
            matches!(
                cmd.terminal.outcome,
                fgit_types::DecisionOutcome::Committed { .. }
            )
        }) {
            self.notify_upload_visibility_head_changed();
            self.refresh_graph_ancestry_index_best_effort_in(request)
                .await;
        }
        Ok(result)
    }

    /// Materializes a bounded Git pack from exactly one authority-selected closure.
    ///
    /// The closure is read through the authenticated head/RCR chain before any
    /// fabric read. Buffered bodies are verified before use; streamed blobs
    /// remain in private scratch until the fabric and pack writer verify exact
    /// EOF. The deterministic selected-set pack becomes consumable only after
    /// native identity checks, its trailer, and temporary artifact promotion.
    pub async fn authority_selected_pack_payload_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<AuthoritySelectedPackPayload, NodePackMaterializationRefusal> {
        let materialized = match self.materialize_admission_in(request).await {
            Ok(materialized) => materialized,
            Err(error) => {
                return Err(selected_pack_admission_refusal(
                    request,
                    self.runtime.now(),
                    error,
                ));
            }
        };
        let pack_context = self.pack_materialization_context_for_request(request);
        let database_exhaustion = Cell::new(None);
        let mut stopped = false;
        let mut transfer_exhaustion = None;
        let pack = {
            let mut is_live = || {
                if stopped {
                    return false;
                }
                if request.authority().is_cancel_requested()
                    || request
                        .authority()
                        .attached_native_cx()
                        .is_some_and(|native| {
                            native.is_cancel_requested() || native.cancel_reason().is_some()
                        })
                {
                    stopped = true;
                    return false;
                }
                match checkpoint_pack_context(&pack_context) {
                    PackContextCheckpoint::Live => true,
                    PackContextCheckpoint::Stopped { budget_exhaustion } => {
                        stopped = true;
                        transfer_exhaustion = budget_exhaustion;
                        false
                    }
                }
            };
            self.materialize_selected_pack(
                &materialized,
                None,
                &[],
                // Local authority materialization has no wire capability to
                // respect; a pack file carries OFS deltas unconditionally.
                PackWriteProfile::COMPRESSED_V5,
                request.authority(),
                &database_exhaustion,
                None,
                &mut is_live,
            )
        };
        if let Some(dimension) = database_exhaustion.get() {
            return Err(NodePackMaterializationRefusal::BudgetClassExhausted {
                class: BudgetClass::Database,
                dimension,
                operation: SELECTED_PACK_MATERIALIZATION_OPERATION,
            });
        }
        transfer_exhaustion.map_or(pack, |dimension| {
            Err(NodePackMaterializationRefusal::BudgetClassExhausted {
                class: SELECTED_PACK_BUDGET_CLASS,
                dimension,
                operation: SELECTED_PACK_MATERIALIZATION_OPERATION,
            })
        })
    }

    /// Materializes an authority-selected pack with a fresh request context.
    pub async fn authority_selected_pack_payload(
        &self,
    ) -> Result<AuthoritySelectedPackPayload, NodePackMaterializationRefusal> {
        let request = self.request_context();
        self.authority_selected_pack_payload_in(&request).await
    }

    fn selected_pack_write_envelope(
        &self,
        write_profile: PackWriteProfile,
    ) -> (PackLimits, PackWriteProfile, usize) {
        let mut limits = self.selected_pack_limits.clone();
        let configured_limit = usize::try_from(self.max_object_bytes).unwrap_or(usize::MAX);
        let blob_limit = self
            .service_config
            .selected_pack_blob_limit
            .unwrap_or(configured_limit);
        limits.max_object_bytes = limits.max_object_bytes.min(blob_limit);
        let write_profile = if limits.max_object_bytes > DEFAULT_MAX_OBJECT_BYTES as usize {
            if write_profile == PackWriteProfile::COMPRESSED_V5 {
                PackWriteProfile::COMPRESSED_V6
            } else if write_profile == PackWriteProfile::COMPRESSED_V5_THIN {
                PackWriteProfile::COMPRESSED_V6_THIN
            } else if write_profile == PackWriteProfile::COMPRESSED_NO_DELTA_V1 {
                PackWriteProfile::COMPRESSED_NO_DELTA_V2
            } else {
                write_profile
            }
        } else {
            write_profile
        };
        let write_profile = self.service_config.select_pack_compression(write_profile);
        let maximum_object_bytes = limits.max_object_bytes.min(configured_limit);
        (limits, write_profile, maximum_object_bytes)
    }

    /// Authorizes the exact upload work before reading selected bodies. The
    /// visible proof supplies selection and sizes, so a filtered request or a
    /// small fetch never earns time from unrelated repository objects.
    fn prepare_upload_pack_selection(
        &self,
        materialized: &MaterializedAdmission,
        disclosure: &upload_visibility::VisibleUploadPack,
        request: &PackRequest,
        deadline: &GitDaemonSessionDeadline,
        pack_context: &FsqliteCx,
        database_context: &FsqliteCx,
        database_exhaustion: &Cell<Option<Exhaustion>>,
        live: &mut impl FnMut() -> bool,
    ) -> Result<PreparedUploadPack, NodePackMaterializationRefusal> {
        disclosure.closure_for(materialized)?;
        if !live() || deadline.expired() {
            return Err(PackWriteError::from(PackError::DeadlineExceeded).into());
        }
        let (limits, write_profile, maximum_object_bytes) =
            self.selected_pack_write_envelope(selected_fetch_write_profile(request));
        let session_is_live = || !deadline.expired();
        let source = VerifiedFabricPackSource {
            fabric: &self.fabric,
            object_format: self.object_format,
            maximum_object_bytes,
            database_context,
            database_exhaustion,
            session_is_live: Some(&session_is_live),
        };
        let ceiling = FabricReadCeiling::for_upload(self, database_context, deadline);
        let reads = CeiledFabricSource {
            inner: &source,
            ceiling: ceiling.as_ref(),
        };
        let mut load_pattern = |id, maximum: usize| {
            let bounded = VerifiedFabricPackSource {
                maximum_object_bytes: maximum.min(maximum_object_bytes),
                ..source
            };
            bounded
                .read_object_within(&id, ceiling.as_ref())
                .map_err(NodePackMaterializationRefusal::from)
        };
        let (keys, held, expanded_bytes) = disclosure.prepare_selection(
            request,
            &limits,
            source.buffered_object_limit(),
            &mut load_pattern,
            live,
        )?;
        // The caller's checkpoint retains peer cancellation and exact Transfer
        // exhaustion. Neither a refused selection nor a stopped peer earns time.
        if !live() {
            return Err(PackWriteError::from(PackError::DeadlineExceeded).into());
        }
        self.rearm_session_pack_materialization_context(pack_context, deadline, expanded_bytes)?;
        let mut held_bases =
            self.received_pack_held_base_proof(disclosure, &keys, &held, write_profile.thin, live)?;
        // A complete live hit already proves every selected representation.
        // Pin it before probing optional durable custody: another service may
        // have persisted equivalent encodings that would otherwise reread and
        // revalidate every body against this request's deadline.
        let reused = self.received_pack_cache().try_reuse_with_held(
            &keys,
            &limits,
            request.options.ofs_delta(),
            &held_bases,
            live,
        )?;
        let reused = reused.and_then(|payload| {
            let mut proof = Vec::new();
            proof.try_reserve_exact(held_bases.len()).ok()?;
            proof.extend_from_slice(&held_bases);
            Some(PreparedReceivedPack {
                payload,
                limits: limits.clone(),
                held_bases: proof,
            })
        });
        if reused.is_none() {
            self.restore_received_pack_custody(
                materialized,
                &keys,
                &held,
                &limits,
                Some(&reads),
                live,
            )?;
            // Restored thin entries may add delta parents. Rebuild this same
            // disclosure's held-kind proof before freezing the cold selection.
            held_bases = self.received_pack_held_base_proof(
                disclosure,
                &keys,
                &held,
                write_profile.thin,
                live,
            )?;
        }
        if !live() {
            return Err(PackWriteError::from(PackError::DeadlineExceeded).into());
        }
        Ok(PreparedUploadPack {
            deadline: deadline.clone(),
            basis: materialized.basis().clone(),
            request: request.clone(),
            keys,
            held,
            held_bases,
            reused,
            limits,
            write_profile,
        })
    }

    fn received_pack_held_base_proof(
        &self,
        disclosure: &upload_visibility::VisibleUploadPack,
        keys: &[PackOrderKey],
        held: &BTreeSet<GitOid>,
        thin: bool,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Vec<(GitOid, ObjectType)>, NodePackMaterializationRefusal> {
        let mut held_bases = Vec::new();
        if thin && !keys.is_empty() {
            // Only parents of retained selected entries need a held-kind proof.
            // A selective response may omit an original internal parent too.
            // Avoid indexing the entire client history again. A cache change
            // can only miss this optional proof, never enlarge the have closure.
            let candidates = self
                .received_pack_cache()
                .held_base_candidates(keys, held, live)?;
            if held_bases.try_reserve_exact(candidates.len()).is_ok() {
                for id in candidates {
                    if !live() {
                        return Err(PackWriteError::from(PackError::DeadlineExceeded).into());
                    }
                    if let Some(kind) = disclosure.kind_of(&id) {
                        held_bases.push((id, kind));
                    }
                }
            }
        }
        if !live() {
            return Err(PackWriteError::from(PackError::DeadlineExceeded).into());
        }
        Ok(held_bases)
    }

    /// Materializes precisely the preflighted selection. No second graph walk
    /// or caller-supplied replacement request can widen its work or disclosure.
    fn materialize_prepared_upload_pack(
        &self,
        materialized: &MaterializedAdmission,
        prepared: &PreparedUploadPack,
        database_context: &FsqliteCx,
        database_exhaustion: &Cell<Option<Exhaustion>>,
        session_is_live: Option<&dyn Fn() -> bool>,
        live: &mut impl FnMut() -> bool,
    ) -> Result<AuthoritySelectedPackPayload, NodePackMaterializationRefusal> {
        if prepared.basis != *materialized.basis() {
            return Err(NodePackMaterializationRefusal::DisclosureGraph(
                RefusalCode::AuthorityReceiptStale,
            ));
        }
        if !live() {
            return Err(PackWriteError::from(PackError::DeadlineExceeded).into());
        }
        // Selection, current visibility, and work admission have already been
        // checked against this exact basis. Only an exact native-verified
        // representation may avoid reading and recompressing selected bodies.
        // Selective reuse may reframe entries and replace OFS references with
        // verified native base identities without changing their compressed data.
        // External REF bases additionally need this same private held-kind
        // proof and the existing thin/full-history negotiation gate.
        // Local exports retain their frozen writer profile.
        let reused = if let Some(pack) = &prepared.reused
            && pack.limits == prepared.limits
            && pack.held_bases == prepared.held_bases
            && (prepared.write_profile.thin || pack.payload.receipt().external_base_count() == 0)
            && (prepared.request.options.ofs_delta()
                || pack.payload.receipt().ofs_delta_count() == 0)
        {
            pack.payload
                .fresh_reader(live)
                .map_err(PackWriteError::from)?
        } else {
            None
        };
        let reused = if reused.is_some() {
            reused
        } else if prepared.write_profile.thin {
            self.received_pack_cache().try_reuse_with_held(
                &prepared.keys,
                &prepared.limits,
                prepared.request.options.ofs_delta(),
                &prepared.held_bases,
                live,
            )?
        } else {
            self.received_pack_cache().try_reuse(
                &prepared.keys,
                &prepared.limits,
                prepared.request.options.ofs_delta(),
                live,
            )?
        };
        if let Some(pack) = reused {
            return Ok(AuthoritySelectedPackPayload {
                basis: materialized.basis().clone(),
                closure: materialized.selected_closure().clone(),
                receipt: PackMaterializationReceipt::Received(pack.receipt().clone()),
                pack: SelectedPackData::Received(pack),
            });
        }
        let source = VerifiedFabricPackSource {
            fabric: &self.fabric,
            object_format: self.object_format,
            maximum_object_bytes: prepared
                .limits
                .max_object_bytes
                .min(usize::try_from(self.max_object_bytes).unwrap_or(usize::MAX)),
            database_context,
            database_exhaustion,
            session_is_live,
        };
        let ceiling = session_is_live.and_then(|_| {
            FabricReadCeiling::for_upload(self, database_context, &prepared.deadline)
        });
        let served = CeiledFabricSource {
            inner: &source,
            ceiling: ceiling.as_ref(),
        };
        // A native merge or workspace publication can add only a few objects
        // to a large retained history. Reuse its closed, verified delta graph
        // and encode only the uncovered identities. The native run is always
        // self-contained: neither graph can acquire a dependency on the other.
        // Both consume the original selection's aggregate envelope and request
        // lifetime; no second graph walk or wider disclosure is introduced.
        let held = if prepared.write_profile.thin {
            prepared.held_bases.as_slice()
        } else {
            &[]
        };
        if let Some(partial) = self.received_pack_cache().try_reuse_partial(
            &prepared.keys,
            &prepared.limits,
            held,
            live,
        )? {
            let native_profile = if prepared.write_profile == PackWriteProfile::COMPRESSED_V5_THIN {
                PackWriteProfile::COMPRESSED_V5
            } else if prepared.write_profile == PackWriteProfile::COMPRESSED_V6_THIN {
                PackWriteProfile::COMPRESSED_V6
            } else if prepared.write_profile == PackWriteProfile::ADAPTIVE_V1_THIN {
                PackWriteProfile::ADAPTIVE_V1
            } else if prepared.write_profile == PackWriteProfile::COMPRESSED_WINNOWED_V1_THIN {
                PackWriteProfile::COMPRESSED_WINNOWED_V1
            } else if prepared.write_profile == PackWriteProfile::ADAPTIVE_WINNOWED_V1_THIN {
                PackWriteProfile::ADAPTIVE_WINNOWED_V1
            } else if prepared.write_profile == PackWriteProfile::COMPRESSED_ARBORESCENCE_V1_THIN {
                PackWriteProfile::COMPRESSED_ARBORESCENCE_V1
            } else if prepared.write_profile == PackWriteProfile::ADAPTIVE_ARBORESCENCE_V1_THIN {
                PackWriteProfile::ADAPTIVE_ARBORESCENCE_V1
            } else {
                prepared.write_profile
            };
            let native = self.stream_pack_entries(
                &served,
                partial.missing_keys(),
                &[],
                native_profile,
                partial.native_limits(),
                live,
            );
            match native {
                Ok((mut pack, receipt)) => {
                    self.retain_generated_pack(
                        materialized,
                        &mut pack,
                        &receipt,
                        received_pack::GeneratedPackSelection {
                            keys: partial.missing_keys(),
                            thin_bases: &[],
                            limits: partial.native_limits(),
                        },
                        live,
                    )?;
                    let (pack, receipt) =
                        partial.finish(pack, receipt, self.storage_root(), live)?;
                    return Ok(AuthoritySelectedPackPayload {
                        basis: materialized.basis().clone(),
                        closure: materialized.selected_closure().clone(),
                        receipt: PackMaterializationReceipt::Hybrid(receipt),
                        pack: SelectedPackData::Written(pack),
                    });
                }
                // Retained compressed bytes can require more space than a
                // fresh encoding. A representation-only limit may therefore
                // miss the accelerator; retry the ordinary writer under the
                // SAME live request and full selected envelope. Cancellation,
                // failed identity checks and I/O errors never take this path.
                Err(NodePackMaterializationRefusal::Pack(error))
                    if matches!(
                        error.as_ref(),
                        PackWriteError::OutputLimit { .. }
                            | PackWriteError::Pack(PackError::TotalExpandedLimit { .. })
                    ) => {}
                Err(error) => return Err(error),
            }
        }
        let thin_bases = if prepared.write_profile.thin && !prepared.held.is_empty() {
            let sent = prepared.keys.iter().map(|key| key.id).collect();
            served.thin_base_hints(
                &prepared.request.wants,
                &prepared.request.haves,
                &sent,
                &prepared.held,
            )?
        } else {
            Vec::new()
        };
        self.stream_selected_pack(
            materialized,
            &served,
            &prepared.keys,
            &thin_bases,
            prepared.write_profile,
            &prepared.limits,
            live,
        )
    }

    fn materialize_selected_pack(
        &self,
        materialized: &MaterializedAdmission,
        client_wants: Option<&[GitOid]>,
        client_haves: &[GitOid],
        write_profile: PackWriteProfile,
        database_context: &FsqliteCx,
        database_exhaustion: &Cell<Option<Exhaustion>>,
        session_is_live: Option<&dyn Fn() -> bool>,
        is_live: &mut impl FnMut() -> bool,
    ) -> Result<AuthoritySelectedPackPayload, NodePackMaterializationRefusal> {
        // Explicit local authority materialization retains the canonical
        // historical scope. Network callers must supply their disclosure proof.
        self.materialize_selected_pack_in_scope(
            materialized,
            materialized.selected_closure().closure(),
            None,
            client_wants,
            client_haves,
            write_profile,
            database_context,
            database_exhaustion,
            session_is_live,
            is_live,
        )
    }

    fn materialize_selected_pack_in_scope(
        &self,
        materialized: &MaterializedAdmission,
        disclosure_closure: &PermittedObjectClosure,
        fetch: Option<(&upload_visibility::VisibleUploadPack, &PackRequest)>,
        client_wants: Option<&[GitOid]>,
        client_haves: &[GitOid],
        write_profile: PackWriteProfile,
        database_context: &FsqliteCx,
        database_exhaustion: &Cell<Option<Exhaustion>>,
        session_is_live: Option<&dyn Fn() -> bool>,
        is_live: &mut impl FnMut() -> bool,
    ) -> Result<AuthoritySelectedPackPayload, NodePackMaterializationRefusal> {
        // The operator-selected write envelope governs (frankengit-e6jj).
        let (limits, write_profile, maximum_object_bytes) =
            self.selected_pack_write_envelope(write_profile);
        let source = VerifiedFabricPackSource {
            fabric: &self.fabric,
            object_format: self.object_format,
            maximum_object_bytes,
            database_context,
            database_exhaustion,
            session_is_live,
        };
        // A served session's fabric reads earn Database time by the bytes they
        // deliver (frankengit-root-doctrine-x2mv.4.53); direct in-process
        // materialization keeps its caller's context unchanged.
        let ceiling = session_is_live.and_then(|_| {
            FabricReadCeiling::new(self, database_context, self.git_daemon_session_work_scaling)
        });
        let served = CeiledFabricSource {
            inner: &source,
            ceiling: ceiling.as_ref(),
        };
        let (mut ids, held) =
            if fetch.is_some_and(|(_, request)| upload_visibility::shallow::requested(request)) {
                // A shallow have proves only history above the client's boundary.
                // The visible scope below computes both clipped closures together.
                (Vec::new(), BTreeSet::new())
            } else if let Some((scope, _)) = fetch {
                // The disclosure proof already holds every visible edge, so
                // want and have reachability reads no object (frankengit-8xyq),
                // and honors the same graph-edge budget that admitted the
                // visible graph (frankengit-s1sk).
                selected_pack_ids_and_held_with_edge_limit(
                    &scope.selection_source(&served),
                    disclosure_closure,
                    client_wants,
                    client_haves,
                    &limits,
                    scope.max_edges(),
                )?
            } else {
                selected_pack_ids_and_held(
                    &served,
                    disclosure_closure,
                    client_wants,
                    client_haves,
                    &limits,
                )?
            };
        if let Some((scope, request)) = fetch {
            scope.closure_for(materialized)?;
            let mut load_pattern = |id, maximum: usize| {
                let bounded = VerifiedFabricPackSource {
                    maximum_object_bytes: maximum.min(source.maximum_object_bytes),
                    ..source
                };
                bounded
                    .read_object(&id)
                    .map_err(NodePackMaterializationRefusal::from)
            };
            scope.select_partial(&mut ids, request, &limits, &mut load_pattern, is_live)?;
            if request.options.include_tag() {
                scope.tags.extend_selected(&mut ids, &limits, is_live)?;
            }
        }
        // Thin bases only for the request the thin profile was selected for;
        // the profile already excludes shallow and filtered fetches.
        let thin_bases = match (write_profile.thin, fetch, client_wants) {
            (true, Some(_), Some(wants)) if !held.is_empty() => {
                let sent: BTreeSet<GitOid> = ids.iter().copied().collect();
                served.thin_base_hints(wants, client_haves, &sent, &held)?
            }
            _ => Vec::new(),
        };
        // Stream the pack into private scratch custody (frankengit-8xyq): only
        // the delta window's bodies are resident, never the pack or all of
        // its objects. Plan order needs each kind first. A fetch takes it from
        // its verified disclosure graph; local materialization reads headers.
        // Each loaded object must then match the declared key.
        let mut keys = Vec::new();
        keys.try_reserve_exact(ids.len()).map_err(|_| {
            NodePackMaterializationRefusal::from(PackWriteError::from(
                PackError::AllocationFailed {
                    requested: ids.len(),
                },
            ))
        })?;
        // Local authority export (`fg export`, where `fetch` and `client_wants`
        // are both `None`) derives the same deterministic basename grouping
        // hints from admitted trees as upload-pack (frankengit-s1sk), so
        // repeated versions of large tracked files cluster in the delta window
        // without reading any blob bodies during planning.
        let collect_export_path_hints = fetch.is_none() && client_wants.is_none();
        let mut export_path_hashes: BTreeMap<GitOid, u64> = BTreeMap::new();
        // Objects whose header is read here declare their full size, the
        // quantity the writer sums against the selected-pack envelope. A local
        // export reads every header, so it knows the whole closure's expanded
        // size before any body: refuse an over-envelope export here, naming
        // that size, instead of after the writer has read bodies up to the
        // limit and reported only the bytes it had reached (frankengit-86h3).
        // Path-hint tree bodies are not read once the refusal is certain.
        let mut planned_object_bytes = 0usize;
        for id in &ids {
            if !is_live() {
                return Err(PackWriteError::from(PackError::DeadlineExceeded).into());
            }
            let known = fetch.and_then(|(scope, _)| scope.kind_of(id));
            let object_type = match known {
                Some(kind) => kind,
                None => {
                    // As in discovery, read only the bounded envelope. Apply
                    // the payload bound with the declared kind still in hand.
                    let (kind, size) = source.read_object_header_within(id, usize::MAX)?;
                    NodePackMaterializationRefusal::check_selected_size(
                        kind,
                        size,
                        limits.max_object_bytes,
                        source.buffered_object_limit(),
                    )?;
                    planned_object_bytes = planned_object_bytes.saturating_add(size);
                    kind
                }
            };
            let over_envelope = planned_object_bytes > limits.max_total_expanded_bytes;
            if collect_export_path_hints && !over_envelope && object_type == ObjectType::Tree {
                let (actual_type, body) = source
                    .read_object_within(id, ceiling.as_ref())
                    .map_err(NodePackMaterializationRefusal::buffered_read_refusal)?;
                if actual_type == ObjectType::Tree {
                    let entries = parse_tree(
                        &body,
                        AcceptanceProfile::GitCompatibleImport,
                        &source.parse_limits(),
                    )
                    .map_err(|error| {
                        NodePackMaterializationRefusal::from(PackWriteError::from(
                            PackError::ObjectParse(error),
                        ))
                    })?;
                    for entry in entries {
                        if !is_live() {
                            return Err(PackWriteError::from(PackError::DeadlineExceeded).into());
                        }
                        if is_gitlink_tree_mode(&entry.mode) {
                            continue;
                        }
                        let entry_id = source
                            .native_reference_from_bytes(&entry.object_id)
                            .map_err(NodePackMaterializationRefusal::from)?;
                        if disclosure_closure.objects().contains(&entry_id) {
                            let hint = fgit_pack::basename_path_hash(&entry.name);
                            export_path_hashes
                                .entry(entry_id)
                                .and_modify(|current| *current = (*current).min(hint))
                                .or_insert(hint);
                        }
                    }
                }
            }
            keys.push(PackOrderKey {
                id: *id,
                object_type,
                recency: 0,
                path_hash: fetch.map_or(0, |(scope, _)| scope.path_hash_of(id)),
            });
        }
        if planned_object_bytes > limits.max_total_expanded_bytes {
            return Err(PackWriteError::from(PackError::TotalExpandedLimit {
                actual: planned_object_bytes,
                limit: limits.max_total_expanded_bytes,
            })
            .into());
        }
        if collect_export_path_hints && !export_path_hashes.is_empty() {
            for key in &mut keys {
                if let Some(&hint) = export_path_hashes.get(&key.id) {
                    key.path_hash = hint;
                }
            }
        }
        keys.sort_unstable_by_key(|key| key.id);
        self.stream_selected_pack(
            materialized,
            &served,
            &keys,
            &thin_bases,
            write_profile,
            &limits,
            is_live,
        )
    }

    fn stream_selected_pack(
        &self,
        materialized: &MaterializedAdmission,
        source: &impl CanonicalObjectSource,
        keys: &[PackOrderKey],
        thin_bases: &[ThinBase],
        write_profile: PackWriteProfile,
        limits: &PackLimits,
        is_live: &mut impl FnMut() -> bool,
    ) -> Result<AuthoritySelectedPackPayload, NodePackMaterializationRefusal> {
        let (mut pack, receipt) =
            self.stream_pack_entries(source, keys, thin_bases, write_profile, limits, is_live)?;
        self.retain_generated_pack(
            materialized,
            &mut pack,
            &receipt,
            received_pack::GeneratedPackSelection {
                keys,
                thin_bases,
                limits,
            },
            is_live,
        )?;
        Ok(AuthoritySelectedPackPayload {
            basis: materialized.basis().clone(),
            closure: materialized.selected_closure().clone(),
            receipt: PackMaterializationReceipt::Written(receipt),
            pack: SelectedPackData::Written(pack),
        })
    }

    /// One native entry run in private scratch custody. Only its caller can
    /// attach the authenticated selection or join it to verified retained data.
    fn stream_pack_entries(
        &self,
        source: &impl CanonicalObjectSource,
        keys: &[PackOrderKey],
        thin_bases: &[ThinBase],
        write_profile: PackWriteProfile,
        limits: &PackLimits,
        is_live: &mut impl FnMut() -> bool,
    ) -> Result<(pack_spool::SpooledPack, PackWriteReceipt), NodePackMaterializationRefusal> {
        // Both preparation paths keep identity-sorted keys. Overlay only the
        // exact selection's verified metadata; the adapter preserves native
        // identity, kind, owned bodies and streamed readers. Client-held thin
        // bases outside this selection retain their original source metadata.
        let ordered = PackOrderingSource::new(source, |id| {
            keys.binary_search_by_key(id, |key| key.id)
                .ok()
                .map(|index| keys[index])
        });
        let cache = &self.service_config.pack_computation_cache;
        let planner = PackPlanner::new(self.object_format, write_profile, limits.clone())
            .with_delta_base_mode(self.service_config.delta_base_mode())
            .with_computation_cache(Arc::clone(cache));
        let mut encoder = if write_profile.stream_blob_threshold.is_some() {
            MemoizedPackEncoder::for_pack_limits(write_profile, limits, Arc::clone(cache))
                .map_err(NodePackMaterializationRefusal::from)?
        } else {
            MemoizedPackEncoder::for_profile(write_profile, Arc::clone(cache))
        };
        let mut spool = pack_spool::PackSpool::new(self.storage_root());
        let receipt = planner
            .stream_selected_thin(
                &ordered,
                keys,
                thin_bases,
                &PackWriter::new(limits.clone()),
                &mut encoder,
                &mut spool,
                is_live,
            )
            .map_err(NodePackMaterializationRefusal::from)?;
        let pack = spool.into_promoted().ok_or_else(|| {
            NodePackMaterializationRefusal::from(PackWriteError::PromotionRefused)
        })?;
        Ok((pack, receipt))
    }

    /// Returns the read-only canonical admission projection backed by this
    /// node's last successful async materialization.
    ///
    /// A caller must materialize the exact head first.  Until then, and for a
    /// different authenticated basis thereafter, this projection returns a
    /// typed refusal instead of consulting any connection-local ref map.
    #[must_use]
    pub const fn admission_projection(&self) -> &DurableAdmissionMaterializer {
        &self.admission_materializer
    }

    /// Opens a V0 upload-pack view directly from the durable materialization.
    ///
    /// Unlike a local ref map, this path accepts only a frame whose canonical
    /// root is named by an authenticated authority head.  The materialized
    /// snapshot retains the exact receipt and basis, so a caller can also pass
    /// it through the generic admission projection boundary without mixing
    /// generations.
    pub async fn durable_admission_upload_pack_repository_in(
        &self,
        request: &NodeRequestContext,
        limits: &WireLimits,
    ) -> Result<AdmissionUploadPackRepository, NodeAdmissionViewRefusal> {
        let _stage_guard = self
            .pipeline_budget
            .begin_stage(pipeline_budget::PipelineKind::UploadPackClone, "closure");
        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(NodeAdmissionViewRefusal::from)?;
        AdmissionUploadPackRepository::from_snapshot(
            materialized.snapshot(),
            self.object_format,
            limits,
        )
        .map_err(NodeAdmissionViewRefusal::from)
    }

    /// Accepts and completes one legacy git-daemon upload-pack session.
    ///
    /// The accepted socket first supplies its bounded greeting and must name
    /// this node's configured repository lookup path.  Only then does this
    /// method drive the request-owned asynchronous materialization through the
    /// node's owned runtime, producing the exact authenticated-head snapshot
    /// used for the V0 advertisement.  This is not a synchronous
    /// `CanonicalAdmissionStore` adapter: the admission cache remains a
    /// derived view refreshed by the async authority contract.
    ///
    /// Empty state still completes at advertisement.  A non-empty state
    /// advertises only after its immutable refs and permitted object closure
    /// were selected by the same authenticated authority head; the wire crate
    /// remains the sole owner of negotiation and bounded payload framing.
    pub fn serve_git_daemon_once(
        &self,
        listener: &TcpListener,
    ) -> Result<GitDaemonSessionOutcome, NodeGitDaemonServeRefusal> {
        self.serve_git_daemon_once_with_limits(listener, WireLimits::default())
    }

    /// Variant of [`Self::serve_git_daemon_once`] with an explicit bounded
    /// transport profile for callers that own a narrower protocol policy.
    pub fn serve_git_daemon_once_with_limits(
        &self,
        listener: &TcpListener,
        limits: WireLimits,
    ) -> Result<GitDaemonSessionOutcome, NodeGitDaemonServeRefusal> {
        let (stream, _) = listener.accept().map_err(|source| {
            NodeGitDaemonServeRefusal::from(GitDaemonTransportRefusal::Io {
                operation: "accept git-daemon connection",
                source,
            })
        })?;
        self.serve_git_daemon_stream_with_limits(stream, limits)
    }

    /// Serves one previously accepted daemon stream through the authenticated
    /// upload-pack path.
    ///
    /// This extraction keeps the wire/session implementation singular: the
    /// one-shot compatibility API above and the bounded multi-session service
    /// below execute the exact same greeting, authenticated admission, pack
    /// selection, deadline, and EOF rules.
    fn serve_git_daemon_stream_with_limits(
        &self,
        mut stream: TcpStream,
        limits: WireLimits,
    ) -> Result<GitDaemonSessionOutcome, NodeGitDaemonServeRefusal> {
        let mut response_stream = stream.try_clone().map_err(|source| {
            NodeGitDaemonServeRefusal::from(GitDaemonTransportRefusal::Io {
                operation: "duplicate git-daemon connection for response writes",
                source,
            })
        })?;
        // A third handle to the same socket, used only to notice a client
        // that disconnected while the pack is planned (see ClientLiveness).
        // A git:// client may half-close after its request, so only a reset
        // counts as gone.
        let probe_stream = stream.try_clone().ok();
        let client = ClientLiveness::new(|| probe_stream.as_ref().map(tcp_peer_reachable));
        let deadline = GitDaemonSessionDeadline::new(
            self.git_daemon_session_timeout,
            self.git_daemon_session_work_scaling,
        );
        let mut reader = DeadlineTcpStream::new(&mut stream, deadline.clone());
        let greeting = read_git_daemon_request(&mut reader, &limits)
            .map_err(classify_session_deadline)
            .map_err(NodeGitDaemonServeRefusal::from)?;
        if greeting.repository_path() != &self.git_daemon_repository_path {
            return Err(NodeGitDaemonServeRefusal::RepositoryPathMismatch);
        }

        let request = if greeting.service() == GitDaemonService::ReceivePack {
            self.request_context()
        } else {
            self.upload_request_context(&deadline)
        };
        deadline
            .check("materialize authenticated admission")
            .map_err(NodeGitDaemonServeRefusal::from)?;
        let admission_deadline_expired = AtomicBool::new(false);
        let admission_is_live = || {
            if deadline.expired() {
                admission_deadline_expired.store(true, Ordering::Relaxed);
                return false;
            }
            true
        };
        let admission = self
            .runtime
            .block_on(self.materialize_admission_while_in(&request, &admission_is_live));
        if admission_deadline_expired.load(Ordering::Relaxed) || deadline.expired() {
            return Err(NodeGitDaemonServeRefusal::from(
                GitDaemonTransportRefusal::SessionDeadlineExceeded {
                    operation: "materialize authenticated admission",
                },
            ));
        }
        let materialized = admission.map_err(|error| {
            NodeGitDaemonServeRefusal::from(NodeAdmissionViewRefusal::from(error))
        })?;
        if greeting.service() == GitDaemonService::ReceivePack {
            // The raw transport authenticates nobody, so this lane opens only
            // when the operator explicitly named a publishing principal; the
            // compatibility default remains the same refusal the parser used
            // to emit before the lane existed.
            let Some(principal) = self.git_daemon_receive_principal else {
                return Err(NodeGitDaemonServeRefusal::from(
                    GitDaemonTransportRefusal::UnsupportedService { service_bytes: 16 },
                ));
            };
            let served = {
                let mut writer = DeadlineTcpStream::new(&mut response_stream, deadline.clone());
                self.serve_git_daemon_receive_pack_session(
                    &mut reader,
                    &mut writer,
                    ReceivePackSessionInputs {
                        deadline: deadline.clone(),
                        principal,
                        materialized: &materialized,
                        greeting,
                    },
                    &limits,
                )?
            };
            let _ = response_stream.shutdown(Shutdown::Write);
            let mut drain_buf = [0_u8; 1024];
            let _ = stream.set_read_timeout(Some(Duration::from_millis(1000)));
            while let Ok(read) = stream.read(&mut drain_buf) {
                if read == 0 {
                    break;
                }
            }
            return Ok(served);
        }
        let disclosure = {
            let mut writer = DeadlineTcpStream::new(&mut response_stream, deadline.clone());
            self.prepare_visible_upload_pack_or_report(
                &request,
                &materialized,
                &limits,
                &deadline,
                &mut writer,
            )?
        };
        let repository = disclosure.repository();
        let advertised_capabilities =
            git_daemon_capabilities(self.object_format, repository.symref_target(b"HEAD"));
        let capabilities = Capabilities::parse_v1(&advertised_capabilities, &limits)
            .map_err(GitDaemonTransportRefusal::Wire)
            .map_err(NodeGitDaemonServeRefusal::from)?;
        let mut writer = DeadlineTcpStream::new(&mut response_stream, deadline.clone());
        let served = serve_git_daemon_upload_pack_after_greeting(
            &mut reader,
            &mut writer,
            greeting,
            repository,
            capabilities,
            limits,
            Some(&deadline),
            self.upload_keepalive,
            upload_refusal::pack_line,
            |_request, pack_request| {
                let pack_context = self.session_pack_materialization_context(&deadline);
                let database_exhaustion = Cell::new(None);
                let mut stopped = false;
                let session_deadline_expired = Cell::new(false);
                let mut transfer_exhaustion = None;
                let pack = {
                    let session_is_live = || {
                        if deadline.expired() {
                            session_deadline_expired.set(true);
                            false
                        } else {
                            true
                        }
                    };
                    let mut is_live = || {
                        if stopped {
                            return false;
                        }
                        if !session_is_live() || !client.alive() {
                            stopped = true;
                            return false;
                        }
                        match checkpoint_pack_context(&pack_context) {
                            PackContextCheckpoint::Live => true,
                            PackContextCheckpoint::Stopped { budget_exhaustion } => {
                                stopped = true;
                                transfer_exhaustion = budget_exhaustion;
                                false
                            }
                        }
                    };
                    self.prepare_upload_pack_selection(
                        &materialized,
                        &disclosure,
                        pack_request,
                        &deadline,
                        &pack_context,
                        request.authority(),
                        &database_exhaustion,
                        &mut is_live,
                    )
                    .and_then(|prepared| {
                        self.materialize_prepared_upload_pack(
                            &materialized,
                            &prepared,
                            request.authority(),
                            &database_exhaustion,
                            Some(&session_is_live),
                            &mut is_live,
                        )
                    })
                };
                // Re-probe after the full materialization result, before any
                // Database/Transfer/raw-error classification. The source also
                // probes around every fabric read, but this covers planner and
                // writer work after the final source operation.
                if deadline.expired() || session_deadline_expired.get() {
                    Err(GitDaemonServeError::Transport(
                        GitDaemonTransportRefusal::SessionDeadlineExceeded {
                            operation: SELECTED_PACK_MATERIALIZATION_OPERATION,
                        },
                    ))
                } else if let Some(dimension) = database_exhaustion.get() {
                    Err(GitDaemonServeError::Pack(
                        NodePackMaterializationRefusal::BudgetClassExhausted {
                            class: BudgetClass::Database,
                            dimension,
                            operation: SELECTED_PACK_MATERIALIZATION_OPERATION,
                        },
                    ))
                } else if let Some(dimension) = transfer_exhaustion {
                    Err(GitDaemonServeError::Pack(
                        NodePackMaterializationRefusal::BudgetClassExhausted {
                            class: SELECTED_PACK_BUDGET_CLASS,
                            dimension,
                            operation: SELECTED_PACK_MATERIALIZATION_OPERATION,
                        },
                    ))
                } else {
                    pack.map_err(GitDaemonServeError::Pack)
                }
            },
        )
        .map_err(classify_session_serve_error)
        .map_err(node_git_daemon_serve_error)?;
        let _ = response_stream.shutdown(Shutdown::Write);
        let mut drain_buf = [0_u8; 1024];
        let _ = stream.set_read_timeout(Some(Duration::from_millis(1000)));
        while let Ok(n) = stream.read(&mut drain_buf) {
            if n == 0 {
                break;
            }
        }
        Ok(served)
    }

    /// Serves one raw git-daemon `git-receive-pack` session end to end.
    ///
    /// The advertisement derives from the same authenticated materialization
    /// the upload lane uses and passes through [`filter_advertised_refs`], so
    /// a hidden ref never reaches the wire. The command section and pack
    /// stream are captured verbatim and then admitted through the node's one
    /// authenticated durable receive boundary
    /// ([`Self::receive_loopback_pack_durable_in`]), which owns quarantine,
    /// validation, policy, and exact-predecessor head publication; this
    /// transport arm never invents a second admission path. `report-status`
    /// derives only from authenticated terminal outcomes.
    ///
    /// The client retry identity is the digest of the exact command section,
    /// so an identical retried push resolves to the same sealed transaction
    /// while any semantic change selects a fresh identity.
    pub(crate) fn serve_git_daemon_receive_pack_session<R, W>(
        &self,
        reader: &mut R,
        writer: &mut W,
        inputs: ReceivePackSessionInputs<'_>,
        limits: &WireLimits,
    ) -> Result<GitDaemonSessionOutcome, NodeGitDaemonServeRefusal>
    where
        R: Read,
        W: ReceiveResponseWriter,
    {
        let ReceivePackSessionInputs {
            deadline,
            principal,
            materialized,
            greeting,
        } = inputs;
        // The operator-selected receive size envelope governs; the wire bounds
        // still come from the caller's transport profile.
        let receive_limits = ReceiveLimits {
            wire: limits.clone(),
            ..self.git_daemon_receive_limits.clone()
        };
        let format_name = match self.object_format {
            GitHashAlgorithm::Sha1 => "sha1",
            GitHashAlgorithm::Sha256 => "sha256",
        };
        let capability_text =
            format!("report-status delete-refs ofs-delta push-options object-format={format_name}");
        let server_capabilities = Capabilities::parse_v1(capability_text.as_bytes(), limits)
            .map_err(GitDaemonTransportRefusal::Wire)
            .map_err(NodeGitDaemonServeRefusal::from)?;
        let wire_format = match self.object_format {
            GitHashAlgorithm::Sha1 => GitObjectFormat::Sha1,
            GitHashAlgorithm::Sha256 => GitObjectFormat::Sha256,
        };
        let context = ReceiveContext::new(
            wire_format,
            server_capabilities,
            receive_limits.clone(),
            SignedPushProfile::Refuse,
        )
        .map_err(NodeReceiveTransportRefusal::from)
        .map_err(NodeGitDaemonServeRefusal::from)?;

        deadline
            .check("prepare receive-pack advertisement")
            .map_err(NodeGitDaemonServeRefusal::from)?;
        let snapshot = materialized.snapshot();
        // The visible set is derived once, exactly as the upload lane does:
        // every later decision reads it, so nothing is computed over refs the
        // principal never sees.
        let mut visible = Vec::new();
        for (name, oid) in snapshot
            .refs
            .iter()
            .filter(|&(name, _)| !snapshot.hidden_refs.hides(name.as_bytes()))
        {
            if oid.algorithm() != self.object_format {
                return Err(NodeGitDaemonServeRefusal::from(
                    NodeReceiveTransportRefusal::from(ReceiveError::AuthoritativeRefusal(
                        RefusalCode::HashAlgorithmDomainMismatch,
                    )),
                ));
            }
            visible.push(
                AdvertisedRef::new(*oid, name.as_bytes(), limits)
                    .map_err(GitDaemonTransportRefusal::Wire)
                    .map_err(NodeGitDaemonServeRefusal::from)?,
            );
        }
        // The canonical visibility helper stays on the wire path even though
        // the set above is already visible-only: advertisement encoding must
        // never depend on a caller having remembered to pre-filter.
        let advertised = filter_advertised_refs(&visible, &snapshot.hidden_refs);
        let advertisement = advertise_receive_pack(advertised, &context)
            .map_err(NodeReceiveTransportRefusal::from)
            .map_err(NodeGitDaemonServeRefusal::from)?;
        write_packet_group(writer, &advertisement, limits)
            .map_err(NodeGitDaemonServeRefusal::from)?;

        // Frame the command section packet by packet so the machine decides
        // when the request is complete; capture the raw bytes verbatim for the
        // single authenticated admission pass below.
        let mut machine = ReceivePack::new(context.clone())
            .map_err(NodeReceiveTransportRefusal::from)
            .map_err(NodeGitDaemonServeRefusal::from)?;
        let mut captured = Vec::new();
        let ready: Box<ReceiveRequest> = 'commands: loop {
            deadline
                .check("read receive-pack command section")
                .map_err(NodeGitDaemonServeRefusal::from)?;
            let (raw, packet) = read_receive_frame(reader, limits)
                .map_err(classify_session_deadline)
                .map_err(NodeGitDaemonServeRefusal::from)?;
            captured.extend_from_slice(&raw);
            let transition = machine
                .push_packet(packet)
                .map_err(NodeReceiveTransportRefusal::from)
                .map_err(NodeGitDaemonServeRefusal::from)?;
            for event in transition.events {
                if let ReceiveEvent::RequestReady(request_ready) = event {
                    break 'commands request_ready;
                }
            }
        };
        let command_section_bytes = captured.len();

        if ready.requires_pack() {
            let mut scanner =
                PackBoundaryScanner::new(self.object_format, receive_limits.pack.clone());
            let mut live = || !deadline.expired();
            let mut chunk = [0_u8; 8_192];
            loop {
                deadline
                    .check("read receive-pack pack stream")
                    .map_err(NodeGitDaemonServeRefusal::from)?;
                let read = reader.read(&mut chunk).map_err(|source| {
                    NodeGitDaemonServeRefusal::from(classify_session_deadline(
                        GitDaemonTransportRefusal::Io {
                            operation: "read receive-pack pack stream",
                            source,
                        },
                    ))
                })?;
                if read == 0 {
                    return Err(NodeGitDaemonServeRefusal::from(
                        GitDaemonTransportRefusal::IncompleteNegotiation,
                    ));
                }
                captured.extend_from_slice(&chunk[..read]);
                match scanner
                    .push(&chunk[..read], &mut live)
                    .map_err(GitDaemonTransportRefusal::ReceivePackFraming)
                    .map_err(NodeGitDaemonServeRefusal::from)?
                {
                    ScanStatus::NeedInput => {}
                    ScanStatus::Finished { .. } => {
                        let excess = scanner.excess_bytes().len();
                        if excess != 0 {
                            return Err(NodeGitDaemonServeRefusal::from(
                                GitDaemonTransportRefusal::ReceiveTrailingBytes { excess },
                            ));
                        }
                        break;
                    }
                }
            }
        }

        let mut hasher = <CryptoSha256 as CryptoDigestAlgorithm>::Hasher::new();
        hasher.update(b"frankengit.git-daemon.receive-idempotency/v1\0");
        hasher.update(greeting.repository_path().as_bytes());
        hasher.update(&[0]);
        hasher.update(&captured[..command_section_bytes]);
        let retry_key = IdempotencyKey::new(hasher.finish().to_vec())
            .map_err(|_| NodeReceiveTransportRefusal::Unauthenticated)
            .map_err(NodeGitDaemonServeRefusal::from)?;
        let session = LoopbackReceiveSession::authenticated(principal, retry_key);

        // Client-controlled ingress is complete. Start an independent finite
        // server-work budget now, so time spent uploading cannot consume time
        // reserved for quarantine, resolution, policy, and publication.
        let processing_timeout = self.git_daemon_receive_processing_timeout;
        let processing_deadline = GitDaemonReceiveProcessingDeadline::new(processing_timeout);
        let processing_deadline_expired = AtomicBool::new(false);
        // Database work shares the processing clock, including time already
        // consumed in this phase. Ingress no longer limits or funds admission.
        let admission_request = NodeRequestContext {
            authority: self.receive_admission_authority_context(
                captured.len() as u64,
                processing_deadline.deadline(),
            ),
        };
        let mut cancellation = || {
            if processing_deadline.expired() {
                processing_deadline_expired.store(true, Ordering::Relaxed);
                return false;
            }
            true
        };
        let outcome = match self.runtime.block_on(self.receive_loopback_pack_durable_in(
            &admission_request,
            &session,
            materialized,
            context,
            &captured,
            ParseLimits::default(),
            AdmissionLimits::default(),
            &mut cancellation,
        )) {
            Ok(outcome) => outcome,
            Err(refusal) => {
                let processing_expired = processing_deadline_expired.load(Ordering::Relaxed)
                    || processing_deadline.expired();
                let refusal = if processing_expired {
                    NodeReceiveTransportRefusal::ReceiveProcessingDeadlineExceeded {
                        timeout: processing_timeout,
                        source: Box::new(refusal),
                    }
                } else {
                    refusal
                };
                // The complete pack is already present and the client is now
                // reading. Give report-status its own fresh, finite network
                // phase so an elapsed ingress deadline can never turn a typed
                // processing refusal into a socket hangup (frankengit-xefn).
                let report_deadline = GitDaemonSessionDeadline::new(
                    self.git_daemon_session_timeout,
                    GitDaemonSessionWorkScaling::FLAT,
                );
                writer.restart_deadline(report_deadline.clone());
                report_deadline
                    .check("prepare receive-pack rejection report")
                    .map_err(NodeGitDaemonServeRefusal::from)?;
                if processing_expired {
                    // Cancellation cannot prove non-commit, even after the
                    // ingress clock has elapsed (xefn/asb8, contract §5.2).
                    Self::write_receive_rejection_message_report(
                        writer,
                        &ready,
                        RECEIVE_PROCESSING_EXHAUSTED_MESSAGE.to_owned(),
                        limits,
                        &receive_limits,
                    )?;
                } else {
                    Self::write_receive_rejection_report(
                        writer,
                        &ready,
                        &refusal,
                        limits,
                        &receive_limits,
                    )?;
                }
                return Ok(GitDaemonSessionOutcome::Receive(GitDaemonReceiveReceipt {
                    request: greeting,
                    commands: 0,
                }));
            }
        };
        // An authenticated success is canonical even when a cancellation probe
        // fired near the commit boundary. Report that success; never overwrite
        // it with a local timeout inference. The response itself receives one
        // new finite network phase, exactly like the rejection path above.
        let report_deadline = GitDaemonSessionDeadline::new(
            self.git_daemon_session_timeout,
            GitDaemonSessionWorkScaling::FLAT,
        );
        writer.restart_deadline(report_deadline.clone());
        report_deadline
            .check("prepare receive-pack report-status")
            .map_err(NodeGitDaemonServeRefusal::from)?;
        let report = outcome
            .report_packets(&ready, &receive_limits)
            .map_err(NodeReceiveTransportRefusal::from)
            .map_err(NodeGitDaemonServeRefusal::from)?;
        if !report.is_empty() {
            write_packet_group(writer, &report, limits).map_err(NodeGitDaemonServeRefusal::from)?;
        }
        Ok(GitDaemonSessionOutcome::Receive(GitDaemonReceiveReceipt {
            request: greeting,
            commands: outcome.commands.len(),
        }))
    }

    /// Reports a receive-pack rejection to the client through report-status.
    ///
    /// The pack has already been read in full, so this emits an `unpack <error>`
    /// record plus one `ng <ref> <reason>` per command — the same shape upstream
    /// receive-pack uses for an unpack failure — instead of closing the socket.
    /// A client that negotiated no `report-status` capability receives nothing
    /// and the session simply ends, which is upstream behaviour for that case.
    fn write_receive_rejection_report<W>(
        writer: &mut W,
        ready: &ReceiveRequest,
        refusal: &NodeReceiveTransportRefusal,
        limits: &WireLimits,
        receive_limits: &ReceiveLimits,
    ) -> Result<(), NodeGitDaemonServeRefusal>
    where
        W: Write,
    {
        let message = receive_rejection_message(refusal, receive_limits.max_status_message_bytes);
        Self::write_receive_rejection_message_report(writer, ready, message, limits, receive_limits)
    }

    /// Emits the report-status rejection shape for a message that did not
    /// originate in a [`NodeReceiveTransportRefusal`] — today exactly the
    /// receive-envelope exhaustion notice, whose push outcome is unknown
    /// rather than refused on the merits. The caller supplies an already
    /// bounded message (the exhaustion notice is a short fixed constant).
    fn write_receive_rejection_message_report<W>(
        writer: &mut W,
        ready: &ReceiveRequest,
        message: Vec<u8>,
        limits: &WireLimits,
        receive_limits: &ReceiveLimits,
    ) -> Result<(), NodeGitDaemonServeRefusal>
    where
        W: Write,
    {
        let mut statuses = Vec::new();
        statuses.try_reserve(ready.commands.len()).map_err(|_| {
            NodeGitDaemonServeRefusal::from(GitDaemonTransportRefusal::Wire(
                WireError::AllocationFailure,
            ))
        })?;
        for _ in &ready.commands {
            statuses.push(ReceiveCommandStatus::Rejected {
                message: message.clone(),
            });
        }
        let report = report_status(
            ready,
            UnpackStatus::Rejected { message },
            &statuses,
            receive_limits,
        )
        .map_err(NodeReceiveTransportRefusal::from)
        .map_err(NodeGitDaemonServeRefusal::from)?;
        if !report.is_empty() {
            write_packet_group(writer, &report, limits).map_err(NodeGitDaemonServeRefusal::from)?;
        }
        Ok(())
    }

    /// Accepts a bounded number of git-daemon sessions and drains every child
    /// before returning its receipt.
    ///
    /// Each admitted session is submitted to the node runtime's configured
    /// blocking pool because the current wire adapter intentionally exposes
    /// synchronous `Read`/`Write` traits. The session reopens and
    /// re-authenticates the durable node state rather than sharing a mutable
    /// connection or treating the parent node's materialization as authority.
    /// The parent retains a protocol-level in-flight limit, waits for all
    /// children after its accept budget is exhausted, and only then lets CLI
    /// lifecycle code call [`Self::shutdown`].
    pub fn serve_git_daemon_bounded(
        &self,
        listener: &TcpListener,
        server_limits: GitDaemonServerLimits,
        wire_limits: WireLimits,
    ) -> Result<GitDaemonServerReceipt, NodeGitDaemonServerRefusal> {
        if server_limits.max_sessions == 0 {
            return Err(NodeGitDaemonServerRefusal::Limits(
                GitDaemonServerLimitRefusal::ZeroSessionLimit,
            ));
        }
        if server_limits.max_in_flight == 0 {
            return Err(NodeGitDaemonServerRefusal::Limits(
                GitDaemonServerLimitRefusal::ZeroInFlightLimit,
            ));
        }
        listener.set_nonblocking(true).map_err(|source| {
            NodeGitDaemonServerRefusal::Accept(Box::new(GitDaemonTransportRefusal::Io {
                operation: "configure bounded git-daemon listener",
                source,
            }))
        })?;

        let active = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));
        let refused = Arc::new(AtomicUsize::new(0));
        let mut child_tasks = Vec::with_capacity(server_limits.max_sessions);
        let mut accepted = 0_usize;
        let mut terminal_refusal = None;
        let mut warmup = upload_visibility::warmup::ProjectionWarmupController::new(vec![
            upload_visibility::warmup::WarmupTarget {
                config: self.service_config.clone(),
                lanes: None,
                wire_limits: wire_limits.clone(),
            },
        ]);
        warmup.activate(&self.runtime);

        let mut accept_backoff = Duration::from_millis(5);
        while accepted < server_limits.max_sessions {
            warmup.poll(&self.runtime);
            if active.load(Ordering::Acquire) >= server_limits.max_in_flight {
                self.runtime.wait_for(Duration::from_millis(1));
                continue;
            }
            let (stream, _) = match listener.accept() {
                Ok((stream, addr)) => {
                    accept_backoff = Duration::from_millis(5);
                    let _ = stream.set_nonblocking(false);
                    (stream, addr)
                }
                Err(source) if source.kind() == io::ErrorKind::Interrupted => continue,
                Err(source) if source.kind() == io::ErrorKind::WouldBlock => {
                    self.runtime.wait_for(Duration::from_millis(1));
                    continue;
                }
                Err(source) if is_transient_accept_error(&source) => {
                    self.runtime.wait_for(accept_backoff);
                    accept_backoff = accept_backoff
                        .saturating_mul(2)
                        .min(Duration::from_millis(100));
                    continue;
                }
                Err(source) => {
                    terminal_refusal = Some(NodeGitDaemonServerRefusal::Accept(Box::new(
                        GitDaemonTransportRefusal::Io {
                            operation: "accept bounded git-daemon connection",
                            source,
                        },
                    )));
                    break;
                }
            };
            accepted = accepted.saturating_add(1);
            active.fetch_add(1, Ordering::AcqRel);
            let child_config = self.service_config.clone();
            let child_active = Arc::clone(&active);
            let child_completed = Arc::clone(&completed);
            let child_refused = Arc::clone(&refused);
            let child_wire_limits = wire_limits.clone();
            let task = match self.runtime.submit_blocking(move || {
                let completed_cleanly = match Self::open_existing(child_config) {
                    Ok(mut child) => {
                        let brought_in = child.bring_into_service_at_current_head();
                        let served =
                            child.serve_git_daemon_stream_with_limits(stream, child_wire_limits);
                        let cleanup = child.shutdown();
                        brought_in.is_ok() && served.is_ok() && cleanup.is_ok()
                    }
                    Err(_) => false,
                };
                if completed_cleanly {
                    child_completed.fetch_add(1, Ordering::AcqRel);
                } else {
                    child_refused.fetch_add(1, Ordering::AcqRel);
                }
                child_active.fetch_sub(1, Ordering::AcqRel);
            }) {
                Ok(task) => task,
                Err(runtime) => {
                    active.fetch_sub(1, Ordering::AcqRel);
                    terminal_refusal = Some(NodeGitDaemonServerRefusal::Runtime(runtime));
                    break;
                }
            };
            child_tasks.push(task);
        }

        warmup.request_stop();
        for task in &child_tasks {
            task.wait();
        }
        warmup.finish();
        if let Some(refusal) = terminal_refusal {
            return Err(refusal);
        }
        let active_sessions = active.load(Ordering::Acquire);
        if active_sessions != 0 {
            return Err(NodeGitDaemonServerRefusal::DrainIncomplete { active_sessions });
        }
        Ok(GitDaemonServerReceipt {
            accepted_sessions: accepted,
            completed_sessions: completed.load(Ordering::Acquire),
            refused_sessions: refused.load(Ordering::Acquire),
        })
    }

    /// Opens the current durable authority state as a bounded V0 upload-pack view.
    ///
    /// This reads and authenticates the head through the node's production
    /// async authority contract, derives the exact [`PublicationBasis`] from
    /// that receipt, then delegates ref resolution to the supplied admission
    /// projection.  The resulting view is safe only for the legacy V0
    /// first-clone transport: this generic projection view does not itself
    /// carry a closure, so non-advertised wants remain refused.  The durable
    /// authority-selected pack path supplies closure evidence for the node's
    /// served transport.
    pub async fn admission_upload_pack_repository_in<Projection>(
        &self,
        request: &NodeRequestContext,
        projection: &Projection,
        limits: &WireLimits,
    ) -> Result<AdmissionUploadPackRepository, NodeAdmissionViewRefusal>
    where
        Projection: AdmissionSnapshotProjection + Sync + ?Sized,
    {
        let authenticated = self
            .authenticate_authority_head_in(request)
            .await
            .map_err(NodeAdmissionViewRefusal::from)?;
        let body = authenticated
            .body()
            .map_err(NodeAdmissionViewRefusal::from)?;
        let id = body_id(&CryptoBodyIdentity, &body)
            .map_err(NodeAdmissionViewRefusal::from)
            .and_then(|identity| {
                RepositoryAuthorityHeadId::from_internal_object_id(identity)
                    .map_err(NodeAdmissionViewRefusal::from)
            })?;
        let basis = PublicationBasis::new(id, body);
        AdmissionUploadPackRepository::from_projection(
            projection,
            &basis,
            &authenticated,
            self.object_format,
            limits,
        )
        .map_err(NodeAdmissionViewRefusal::from)
    }

    /// Resolves one sealed transaction outcome through authoritative durable state.
    ///
    /// This reconciles the authenticated decision stream with its derived
    /// outcome accelerator. Retained outcome checkpoints bound historical
    /// reads; missing or damaged checkpoint evidence falls back to replay.
    /// An absent accelerator row is never treated as an undecided transaction
    /// without verifying the current authority-selected history first.
    pub async fn resolve_outcome_in(
        &self,
        request: &NodeRequestContext,
        transaction_id: fgit_types::TxId,
    ) -> Result<OutcomeLookup, NodeRefusal> {
        self.resolve_outcome_checkpointed_in(request, transaction_id)
            .await
            .map_err(NodeRefusal::from)
    }

    /// Resolves one sealed transaction outcome with a fresh bounded context.
    pub async fn resolve_outcome(
        &self,
        transaction_id: fgit_types::TxId,
    ) -> Result<OutcomeLookup, NodeRefusal> {
        let request = self.request_context();
        self.resolve_outcome_in(&request, transaction_id).await
    }

    /// Publishes one chronicle-verified decision batch through this node's
    /// durable production authority path.
    ///
    /// The public boundary accepts only a [`VerifiedPublication`]: the
    /// unforgeable evidence that the batch and successor head passed every
    /// chronicle invariant against the basis they name. Before any immutable
    /// staging work, this boundary re-authenticates the store's current head
    /// receipt and requires the publication's basis to bind that head exactly,
    /// with the caller's `expected` token agreeing with the authenticated
    /// receipt; a publication assembled against any other predecessor is
    /// refused here rather than after winning the conditional replacement.
    /// Raw batch and head bodies remain publishable only through the
    /// lower-layer authority surface reserved for fault injection.
    pub async fn publish_decisions_in(
        &self,
        request: &NodeRequestContext,
        publication: &VerifiedPublication,
    ) -> Result<PublicationVerdict, NodeRefusal> {
        if publication.batch().repository_id != self.repository_id
            || publication.head().repository_id != self.repository_id
        {
            return Err(NodeRefusal::RepositoryMismatch);
        }
        let publication_lease = self
            .try_object_publication_custody()
            .map_err(object_publication::ObjectPublicationFenceRefusal::into_node_refusal)?;
        let authenticated = self.authenticate_authority_head_in(request).await?;
        let receipt = authenticated.receipt();
        let current_body: RepositoryAuthorityHeadBody =
            decode_body(receipt.body(), fgit_codec::DecodeLimits::DEFAULT)
                .map_err(|_| NodeRefusal::PublicationBasisUnbound)?;
        // The basis id is re-identified from the authenticated body rather than
        // trusted: PublicationBasis::new accepts any id/body pairing, and
        // verify_pair checks the batch against basis.id without recomputing it.
        let canonical_head_id =
            authority_head_id(&current_body).map_err(|_| NodeRefusal::PublicationBasisUnbound)?;
        // The expected token comes from the publication rather than from the
        // caller. `seal` already folded it into the stamped head, so this is
        // the token this evidence is actually about; accepting one alongside
        // let a caller pair verified evidence with a token it was never sealed
        // against. That pairing was refused here rather than accepted, but it
        // was representable, and it no longer is.
        let bound = receipt.token() == publication.expected_head_token()
            && *publication.basis().body() == current_body
            && publication.basis().id() == canonical_head_id;
        if !bound {
            return Err(NodeRefusal::PublicationBasisUnbound);
        }
        Box::pin(self.verify_publication_objects_in(
            request,
            publication,
            &authenticated,
            &publication_lease,
        ))
        .await?;
        publish_async(
            &self.authority,
            request.authority(),
            &self.head_key,
            publication.expected_head_token(),
            publication,
            self.tenant_id,
        )
        .await
        .map_err(NodeRefusal::from)
    }

    /// Performs the currently published bounded doctor checks.
    ///
    /// `sampled_object` is caller-selected rather than discovered from a
    /// directory listing. It is accepted only in this node's declared native
    /// Git identity domain, then read through fabric's verified-whole-read
    /// boundary. No sample means authority-head authentication only.
    pub async fn doctor_in(
        &self,
        request: &NodeRequestContext,
        sampled_object: Option<GitOid>,
    ) -> Result<DoctorReport, NodeRefusal> {
        let authority_head = self.authenticate_authority_head_in(request).await?;
        if let Some(identity) = sampled_object
            && let Err(err) = self.read_git_object(identity)
        {
            let _ = self.evaluate_degradation(
                FailureClass::ObjectPlacementCorrupt,
                ServiceAction::Forbidden(ForbiddenBehavior::ServeOrAdmitCorruptObject),
            );
            return Err(err);
        }
        let derived_projection_health = self.inspect_derived_projection_health_in(request).await;
        if matches!(
            derived_projection_health,
            DerivedProjectionHealth::MissingOrWiped { .. }
        ) {
            let _ = self.evaluate_degradation(
                FailureClass::ProjectionGenerationLost,
                ServiceAction::Allowed(
                    AllowedServiceMode::RebuildFromCanonicalWithDegradedFreshness,
                ),
            );
        }
        let outcome_checkpoint_health = self.inspect_outcome_checkpoint_health_in(request).await;
        let authority_checks = self
            .inspect_doctor_authority_in(request, &authority_head, &outcome_checkpoint_health)
            .await;
        let joint_budget = if self.read_only_open {
            self.joint_budget_diagnostics_read_only()
        } else {
            self.joint_budget_diagnostics()
        };
        Ok(DoctorReport {
            authority_head,
            repository_incarnation_id: self.repository_incarnation_id(),
            object_format: self.object_format(),
            sampled_object,
            joint_budget,
            derived_projection_health,
            outcome_checkpoint_health,
            authority_checks,
        })
    }

    /// Performs the currently published bounded doctor checks with a fresh
    /// bounded request context.
    pub async fn doctor(
        &self,
        sampled_object: Option<GitOid>,
    ) -> Result<DoctorReport, NodeRefusal> {
        let request = self.request_context();
        self.doctor_in(&request, sampled_object).await
    }

    /// Awaits authority-worker closure and then joins the owning runtime.
    ///
    /// Callers that obtain a node must use this before dropping it so a clean
    /// stop has an observed quiescence result instead of relying on the
    /// database driver's drop-time backstop.
    pub fn shutdown(self) -> Result<(), NodeRefusal> {
        let request = self.request_context();
        self.shutdown_with_workspace_context(request)
    }

    fn shutdown_with_workspace_context(
        self,
        request: NodeRequestContext,
    ) -> Result<(), NodeRefusal> {
        self.pipeline_budget.reset_all();
        if let Err(cause) = self
            .runtime
            .block_on(self.drain_merge_workspaces_in(&request))
        {
            return Err(NodeRefusal::WorkspaceShutdownBlocked(Box::new(
                WorkspaceShutdownBlocked::new(self, cause),
            )));
        }
        let shutdown_cx = self.authority_context();
        self.shutdown_authority_in(shutdown_cx)
    }

    fn shutdown_authority_in(mut self, shutdown_cx: FsqliteCx) -> Result<(), NodeRefusal> {
        if let Err(cause) = self.runtime.block_on(self.authority.close(&shutdown_cx)) {
            return Err(NodeRefusal::AuthorityShutdownBlocked(Box::new(
                AuthorityShutdownBlocked::new(self, authority_engine_refusal(cause)),
            )));
        }
        let budget_quiescent = self
            .joint_budget
            .close()
            .is_ok_and(|outcome| outcome.is_quiescent());
        let runtime_joined = self.runtime.join_root(SHUTDOWN_TIMEOUT);
        if budget_quiescent && runtime_joined {
            Ok(())
        } else {
            Err(NodeRefusal::RuntimeContainment)
        }
    }

    fn authority_context(&self) -> FsqliteCx {
        authority_context_for(&self.runtime)
    }

    /// Mint the authority context for one receive admission, with the
    /// Database budget scaled to the admitted request bytes.
    ///
    /// The class defaults fund an ordinary push; a large first push would
    /// exhaust the 15 s database deadline mid-seal no matter how healthy the
    /// work is (frankengit-asb8). Seal work is proportional to the admitted
    /// bytes, so its budget is too: the deadline is the remaining phase
    /// allowance — one time policy rather than a second wall-clock bound
    /// — and the poll and cost quotas scale at documented per-byte rates
    /// above the class floors (one poll per 64 admitted bytes, one cost unit
    /// per 8 admitted bytes), keeping a finite liveness backstop for stuck
    /// work without capping legitimate work by host throughput.
    fn receive_admission_authority_context(
        &self,
        admitted_bytes: u64,
        deadline: &GitDaemonSessionDeadline,
    ) -> FsqliteCx {
        let floors = self
            .service_config
            .runtime_budgets
            .limits_for(AUTHORITY_CONTEXT_BUDGET_CLASS);
        let poll_quota = u64::from(floors.poll_quota)
            .max(admitted_bytes / 64)
            .min(u64::from(u32::MAX) / 2) as u32;
        let cost_quota = floors.cost_quota.unwrap_or(0).max(admitted_bytes / 8);
        let scaled = ClassLimits {
            timeout: Some(deadline.remaining().unwrap_or(Duration::ZERO)),
            poll_quota,
            cost_quota: Some(cost_quota),
            priority: floors.priority,
        };
        let budget = scaled.at(self.runtime.now());
        let authority = FsqliteCx::new();
        authority.set_native_cx(self.runtime.request_cx_with_budget(budget));
        authority
    }

    /// Switches from the unopened candidate namespace to the one the
    /// authenticated configuration selects.
    ///
    /// `open_existing` has not exposed the preliminary fabric to a caller: it
    /// authenticates the head and checks any caller-supplied expectation before
    /// reaching this point. Reopening the local fabric here therefore prevents
    /// an unlabelled open from resolving objects in a stale or random creation
    /// namespace.
    fn rebind_object_fabric_read_only(
        &mut self,
        repository_incarnation_id: RepositoryIncarnationId,
        object_format: GitHashAlgorithm,
    ) -> Result<(), NodeRefusal> {
        let namespace = object_namespace(self.repository_id, repository_incarnation_id);
        let attached_pool = load_verified_dedup_pool(
            &self.storage_root,
            self.tenant_id,
            self.repository_id,
            repository_incarnation_id,
            object_format,
        )?;
        if self.namespace == namespace
            && attached_pool.is_none()
            && self.fabric.attached_dedup_pool().is_none()
        {
            return Ok(());
        }
        let fabric = open_local_fabric_read_only_with_pool(
            self.storage_root.clone(),
            namespace.clone(),
            self.service_config.fabric_stored_object_limit(),
            self.segment_limits.clone(),
            attached_pool,
        )?;
        self.fabric.rebind_unopened(fabric, &namespace);
        self.namespace = namespace;
        Ok(())
    }

    fn rebind_object_fabric(
        &mut self,
        repository_incarnation_id: RepositoryIncarnationId,
        object_format: GitHashAlgorithm,
    ) -> Result<(), NodeRefusal> {
        let namespace = object_namespace(self.repository_id, repository_incarnation_id);
        let attached_pool = load_verified_dedup_pool(
            &self.storage_root,
            self.tenant_id,
            self.repository_id,
            repository_incarnation_id,
            object_format,
        )?;
        if self.namespace == namespace
            && attached_pool.is_none()
            && self.fabric.attached_dedup_pool().is_none()
        {
            return Ok(());
        }
        let fabric = open_local_fabric_with_pool(
            self.storage_root.clone(),
            namespace.clone(),
            self.service_config.fabric_stored_object_limit(),
            self.segment_limits.clone(),
            attached_pool,
        )?;
        self.fabric.rebind_unopened(fabric, &namespace);
        self.namespace = namespace;
        Ok(())
    }

    pub(crate) fn refresh_dedup_pool_binding(&mut self) -> Result<(), NodeRefusal> {
        let attached_pool = load_verified_dedup_pool(
            &self.storage_root,
            self.tenant_id,
            self.repository_id,
            self.repository_incarnation_id,
            self.object_format,
        )?;
        let fabric = open_local_fabric_with_pool(
            self.storage_root.clone(),
            self.namespace.clone(),
            self.service_config.fabric_stored_object_limit(),
            self.segment_limits.clone(),
            attached_pool,
        )?;
        self.fabric.rebind_unopened(fabric, &self.namespace.clone());
        Ok(())
    }

    /// Validates and immutably places one native Git object through object fabric.
    pub fn put_git_object(
        &self,
        object_type: ObjectType,
        body: Vec<u8>,
    ) -> Result<StoredObject, NodeRefusal> {
        let _placement_lease = self
            .try_object_publication_lease()
            .map_err(object_publication::ObjectPublicationFenceRefusal::into_node_refusal)?;
        self.put_git_object_through(&self.fabric, object_type, body)
    }

    /// [`Self::put_git_object`]'s whole body, over an explicitly supplied
    /// fabric.
    ///
    /// # Why this seam exists, and why it is not `pub`
    ///
    /// `OneNode` holds one concrete [`LocalFilesystemFabric`], and
    /// [`ImmutableObjectFabric`] is not object-safe (`publish_retention_root`
    /// is generic), so the node cannot hold a boxed fabric and making the type
    /// generic would be a signature change for every consumer of the crate.
    /// Naming the fabric as a parameter of the FUNCTION instead is additive:
    /// the public method is unchanged, and it passes the field, so production
    /// still has exactly one fabric.
    ///
    /// It stays crate-private deliberately. A public form would let a caller
    /// place objects into a fabric the node never reads back from. The
    /// containment guard below is the only thing that needs the seam.
    ///
    /// # Errors
    ///
    /// [`NodeRefusal`] for a refused placement, and
    /// [`NodeRefusal::ResourceContainment`] when the placement region does not
    /// close quiescent.
    fn put_git_object_through<Fabric>(
        &self,
        fabric: &Fabric,
        object_type: ObjectType,
        body: Vec<u8>,
    ) -> Result<StoredObject, NodeRefusal>
    where
        Fabric: ImmutableObjectFabric,
    {
        let verified = self.verified_git_object(object_type, body)?;
        let identity = verified.identity();
        let offered = u64::try_from(verified.payload().len())
            .map_err(|_| NodeRefusal::ObjectLengthOverflow)?;
        let ledger = ObligationLedger::root(
            RegionId::new(1),
            LeakDisposition::RecordAndContinue,
            placement_resources(offered),
        );
        let grant = ledger
            .grant(placement_resources(offered))
            .map_err(NodeRefusal::from)?;
        let outcome = fabric.put_if_absent(verified, PlacementAdmission::new(&ledger, grant));
        let closed = ledger.close();
        // Containment is checked BEFORE the placement's own error is raised, so
        // a leaked region outranks whatever the fabric refused. Keep that order:
        // a refusal that is reported while resources are still outstanding tells
        // the caller the wrong thing about what the node is still holding.
        //
        // REACHABILITY, measured rather than asserted, and it differs by fabric.
        //
        // With the concrete `LocalFilesystemFabric` the node holds in
        // production, this branch cannot fire: every pre-reservation refusal
        // releases the budget explicitly; `ObligationLedger::reserve` releases
        // the grant on both of its failure paths; and of the three
        // post-reservation `?` operators that would drop a live
        // `ReservedObligation`, two cannot fire from here and the third does
        // not leak:
        //   - `payload_identity` fails only on `ObjectKind::Internal`, and
        //     `fabric_object_kind` is a wildcard-free match over `ObjectType`
        //     that maps no variant to it -- adding one breaks that match rather
        //     than quietly opening this path;
        //   - `AdmittedObject::verified` is handed `StructureVerdict::Verified`
        //     as a literal, and its two length operands are the same variable;
        //   - `settle_admission_abort` recovers its obligation and settles it
        //     before returning an error.
        // Walked at e872bcf for frankengit-fg036b, and that walk is why this is
        // NOT dead code: the guard is against a fabric that leaks, and the
        // production one does not.
        //
        // `ImmutableObjectFabric` is a public trait with more than one
        // implementation, so "the fabric never leaks" is a property of today's
        // field, not of this function. The seam above is what lets a test say
        // so out loud: `containment_failure_outranks_the_fabrics_own_refusal`
        // drives this body with a fabric that drops its obligation, and asserts
        // both halves -- that the refusal is raised, and that it outranks the
        // fabric's own error rather than being masked by it.
        if !matches!(closed, RegionCloseOutcome::Quiescent(_)) {
            return Err(NodeRefusal::ResourceContainment);
        }
        match outcome.map_err(NodeRefusal::from)? {
            PutIfAbsent::Created { .. } => Ok(StoredObject::Created(identity)),
            PutIfAbsent::AlreadyPresent { .. } => Ok(StoredObject::AlreadyPresent(identity)),
        }
    }

    /// The verified fabric envelope [`Self::put_git_object`] places, built
    /// without placing it: the size bound, SHA-1 collision-screened native
    /// identity, and payload commitment of one Git object in this node's
    /// format and namespace.
    pub(crate) fn verified_git_object(
        &self,
        object_type: ObjectType,
        body: Vec<u8>,
    ) -> Result<VerifiedObject, NodeRefusal> {
        self.verified_git_object_within(object_type, body, self.max_object_bytes)
    }

    /// Reconstructs a [`VerifiedObject`] envelope for bytes ALREADY admitted
    /// and read back from this node's canonical object fabric without paying
    /// for SHA-1 collision screening a second time.
    ///
    /// Callers MUST NOT pass untrusted incoming bytes to this method; use
    /// [`Self::verified_git_object`] or [`Self::verified_git_object_within`]
    /// for every external admission path.
    pub(crate) fn verified_stored_git_object(
        &self,
        object_type: ObjectType,
        body: Vec<u8>,
    ) -> Result<VerifiedObject, NodeRefusal> {
        let offered = u64::try_from(body.len()).map_err(|_| NodeRefusal::ObjectLengthOverflow)?;
        if offered > self.max_object_bytes {
            return Err(NodeRefusal::ObjectTooLarge {
                offered,
                maximum: self.max_object_bytes,
            });
        }
        let crypto_kind = crypto_object_kind(object_type);
        let identity = fgit_crypto::ScreenedGitOid::from_admitted_store(git_object_id(
            self.object_format,
            crypto_kind,
            &body,
        ));
        self.build_verified_git_object(object_type, identity, body)
    }

    /// [`Self::verified_git_object`] under an explicit size bound: a receive
    /// validator places blobs up to the operator's receive blob ceiling
    /// (frankengit-8llu). The fabric's own stored-object bound still applies.
    ///
    /// Every incoming SHA-1 object is screened through clean-room `sha1dc`
    /// collision detection and fails closed with
    /// [`NodeRefusal::Sha1CollisionDetected`] on suspected attacks; SHA-256
    /// objects bypass SHA-1 screening.
    pub(crate) fn verified_git_object_within(
        &self,
        object_type: ObjectType,
        body: Vec<u8>,
        maximum: u64,
    ) -> Result<VerifiedObject, NodeRefusal> {
        let offered = u64::try_from(body.len()).map_err(|_| NodeRefusal::ObjectLengthOverflow)?;
        if offered > maximum {
            return Err(NodeRefusal::ObjectTooLarge { offered, maximum });
        }
        let crypto_kind = crypto_object_kind(object_type);
        let identity = fgit_crypto::ScreenedGitOid::screen(self.object_format, crypto_kind, &body)
            .map_err(|error| {
                let evidence = match error {
                    fgit_crypto::CollisionDefenseError::Suspected(evidence) => evidence,
                    fgit_crypto::CollisionDefenseError::DetectorUnavailable => {
                        fgit_crypto::CollisionEvidence {
                            block_index: 0,
                            disturbance_vector: None,
                            detail: "SHA-1 collision detector unavailable",
                        }
                    }
                };
                NodeRefusal::Sha1CollisionDetected(Box::new(evidence))
            })?;
        self.build_verified_git_object(object_type, identity, body)
    }

    /// Build a [`VerifiedObject`] from bytes that were ALREADY screened by
    /// `fgit-pack` / `ScreenedGitOid` during pack quarantine so receive push
    /// does not pay for SHA-1 collision screening twice
    /// (`frankengit-sha1-screening-all-admission-paths-k9a94`).
    pub(crate) fn verified_prescreened_git_object_within(
        &self,
        object_type: ObjectType,
        identity: fgit_crypto::ScreenedGitOid,
        body: Vec<u8>,
        maximum: u64,
    ) -> Result<VerifiedObject, NodeRefusal> {
        let offered = u64::try_from(body.len()).map_err(|_| NodeRefusal::ObjectLengthOverflow)?;
        if offered > maximum {
            return Err(NodeRefusal::ObjectTooLarge { offered, maximum });
        }
        self.build_verified_git_object(object_type, identity, body)
    }

    fn build_verified_git_object(
        &self,
        object_type: ObjectType,
        identity: fgit_crypto::ScreenedGitOid,
        body: Vec<u8>,
    ) -> Result<VerifiedObject, NodeRefusal> {
        let offered = u64::try_from(body.len()).map_err(|_| NodeRefusal::ObjectLengthOverflow)?;
        let object_kind = fabric_object_kind(object_type);
        let crypto_kind = crypto_object_kind(object_type);
        let commitment = git_payload_commitment(crypto_kind, &body, CANONICAL_CODEC_VERSION);
        let mut commitment_bytes = [0_u8; 32];
        commitment_bytes.copy_from_slice(commitment.digest().as_bytes());
        let envelope = ObjectEnvelope::new(
            self.namespace.clone(),
            identity.into_oid(),
            object_kind,
            offered,
            commitment_bytes,
            OBJECT_CODEC_NAMESPACE.to_vec(),
            commitment_bytes,
            None,
            &self.segment_limits,
        )
        .map_err(|error| NodeRefusal::from(StoreRefusal::Fabric(error)))?;
        VerifiedObject::new(envelope, body).map_err(NodeRefusal::from)
    }

    /// Places identity-sorted verified objects under one durability fence:
    /// each file is synced before its name is linked, and each object
    /// directory once per batch rather than once per object
    /// (frankengit-pc9g). At most 1,024 objects and 64 MiB per call. Nothing is
    /// returned until every object is placed and settled; a refusal may leave
    /// verified unreferenced objects, never canonical visibility.
    pub(crate) fn put_verified_git_objects(
        &self,
        objects: &[VerifiedObject],
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), NodeRefusal> {
        if objects.is_empty() {
            return Ok(());
        }
        let mut bytes = 0_u64;
        for object in objects {
            let length = u64::try_from(object.payload().len())
                .map_err(|_| NodeRefusal::ObjectLengthOverflow)?;
            bytes = bytes
                .checked_add(length.max(1))
                .ok_or(NodeRefusal::ObjectLengthOverflow)?;
        }
        let count = u64::try_from(objects.len()).map_err(|_| NodeRefusal::ObjectLengthOverflow)?;
        let resources =
            ResourceVector::from_grades(&[(Grade::Bytes, bytes), (Grade::Objects, count)]);
        receive_staging::retry_while_staging_busy(live, |live| {
            let ledger = ObligationLedger::root(
                RegionId::new(1),
                LeakDisposition::RecordAndContinue,
                resources,
            );
            let grant = match ledger.grant(resources) {
                Ok(grant) => grant,
                Err(error) => {
                    return if ledger.close().is_quiescent() {
                        Err(NodeRefusal::from(error))
                    } else {
                        Err(NodeRefusal::ResourceContainment)
                    };
                }
            };
            let outcome = self.fabric.put_batch_if_absent(
                objects,
                PlacementAdmission::new(&ledger, grant),
                live,
            );
            // As for a single placement: a leaked region outranks the fabric's own
            // refusal.
            if !ledger.close().is_quiescent() {
                return Err(NodeRefusal::ResourceContainment);
            }
            outcome.map(|_| ()).map_err(NodeRefusal::from)
        })
    }

    /// Reads one exact immutable Git object under the node's buffered limit.
    /// A larger streamed-blob storage allowance does not widen this allocation
    /// boundary. Large blobs use [`Self::open_git_blob_stream`] instead.
    pub fn read_git_object(&self, identity: GitOid) -> Result<VerifiedObject, NodeRefusal> {
        if identity.algorithm() != self.object_format {
            return Err(NodeRefusal::from(
                StoreRefusal::NativeObjectIdentityMismatch,
            ));
        }
        self.fabric
            .read_whole_bounded(identity, self.max_object_bytes)
            .map(|read| read.object)
            .map_err(NodeRefusal::from)
    }
}

fn close_after_existing_open_failure(node: OneNode, opening: NodeRefusal) -> NodeRefusal {
    match node.shutdown() {
        Ok(()) => opening,
        Err(cleanup) => NodeRefusal::ExistingOpenCleanup {
            opening: Box::new(opening),
            cleanup: Box::new(cleanup),
        },
    }
}

/// Why a labelled read could not be served.
///
/// Separate from [`NodeRefusal`] because the first variant is not a node fault
/// at all: a cell refusing a mode its state does not admit is behaving
/// correctly, and folding that into the same enum as storage and runtime
/// failures would make "the cell is draining" indistinguishable from "the disk
/// is gone" at every call site that matches on it.
#[derive(Debug)]
pub enum LabelledReadRefusal {
    /// The cell's readiness state admits no read in the requested mode.
    State(CellRefusal),
    /// The admission view could not be materialized.
    View(Box<NodeAdmissionViewRefusal>),
    /// The advertisement could not be built from the snapshot.
    Advertisement(Box<AdmissionUploadPackRefusal>),
}

impl Display for LabelledReadRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::State(refusal) => write!(formatter, "the cell cannot serve this read: {refusal}"),
            Self::View(refusal) => {
                write!(formatter, "the admission view is unavailable: {refusal}")
            }
            Self::Advertisement(refusal) => {
                write!(formatter, "the advertisement could not be built: {refusal}")
            }
        }
    }
}

impl Error for LabelledReadRefusal {}

/// Observable immutable-placement outcome; neither case is an authority publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredObject {
    /// The exact immutable object was newly placed.
    Created(GitOid),
    /// An identical immutable object was already present.
    AlreadyPresent(GitOid),
}

impl StoredObject {
    /// The native object identity named by either placement outcome.
    #[must_use]
    pub const fn identity(self) -> GitOid {
        match self {
            Self::Created(identity) | Self::AlreadyPresent(identity) => identity,
        }
    }
}

fn head_key(repository_id: RepositoryId) -> Result<HeadKey, NodeRefusal> {
    let mut bytes = Vec::with_capacity(HEAD_KEY_PREFIX.len() + repository_id.as_bytes().len());
    bytes.extend_from_slice(HEAD_KEY_PREFIX);
    bytes.extend_from_slice(repository_id.as_bytes());
    HeadKey::new(bytes).map_err(NodeRefusal::from)
}

fn authority_database_path(storage_root: &Path) -> Result<String, NodeRefusal> {
    storage_root
        .join(AUTHORITY_DATABASE_FILE)
        .into_os_string()
        .into_string()
        .map_err(|_| NodeRefusal::StoragePathEncoding)
}

fn authority_context_for(runtime: &NodeRuntime) -> FsqliteCx {
    let authority = FsqliteCx::new();
    authority.set_native_cx(runtime.request_cx(AUTHORITY_CONTEXT_BUDGET_CLASS));
    authority
}

fn authority_engine_refusal(error: EngineError) -> NodeRefusal {
    if matches!(error, EngineError::ReadOnlyRecoveryRequired) {
        return NodeRefusal::AuthorityReadOnlyRecoveryRequired;
    }
    let failure: fgit_authority::OutcomeFailure = error.into_failure().into();
    NodeRefusal::from(failure)
}

fn authority_failure_refusal(error: fgit_authority::AuthorityFailure) -> NodeRefusal {
    let failure: fgit_authority::OutcomeFailure = error.into();
    NodeRefusal::from(failure)
}

fn initialize_embedded_repository(
    runtime: &NodeRuntime,
    authority: &FsqliteAuthorityStore,
    authority_cx: &FsqliteCx,
    head_key: &HeadKey,
    genesis: &RepositoryAuthorityHeadBody,
) -> Result<HeadInit, NodeRefusal> {
    runtime
        .block_on(initialize_repository_async(
            authority,
            authority_cx,
            head_key,
            genesis,
        ))
        .map_err(NodeRefusal::from)
}

fn mint_repository_incarnation_id() -> RepositoryIncarnationId {
    RepositoryIncarnationId::from_bytes(std::random::random::<u128>(..).to_be_bytes())
}

fn open_local_fabric(
    storage_root: PathBuf,
    namespace: Vec<u8>,
    max_object_bytes: u64,
    segment_limits: SegmentLimits,
) -> Result<LocalFilesystemFabric, NodeRefusal> {
    open_local_fabric_with_pool(
        storage_root,
        namespace,
        max_object_bytes,
        segment_limits,
        None,
    )
}

fn open_local_fabric_read_only_with_pool(
    storage_root: PathBuf,
    namespace: Vec<u8>,
    max_object_bytes: u64,
    segment_limits: SegmentLimits,
    dedup_pool: Option<Arc<fgit_object_fabric::AttachedDedupPool>>,
) -> Result<LocalFilesystemFabric, NodeRefusal> {
    let failure_domain =
        fgit_resource::OpaqueHandle::new(b"node-local-filesystem").map_err(NodeRefusal::from)?;
    let encryption_dependency =
        fgit_resource::OpaqueHandle::new(b"node-local-key").map_err(NodeRefusal::from)?;
    LocalFilesystemFabric::open_read_only(
        LocalFilesystemConfig::new(
            storage_root,
            namespace,
            failure_domain,
            encryption_dependency,
            max_object_bytes,
            segment_limits,
        )
        .with_dedup_pool(dedup_pool),
    )
    .map_err(NodeRefusal::from)
}

fn open_local_fabric_with_pool(
    storage_root: PathBuf,
    namespace: Vec<u8>,
    max_object_bytes: u64,
    segment_limits: SegmentLimits,
    dedup_pool: Option<Arc<fgit_object_fabric::AttachedDedupPool>>,
) -> Result<LocalFilesystemFabric, NodeRefusal> {
    let failure_domain =
        fgit_resource::OpaqueHandle::new(b"node-local-filesystem").map_err(NodeRefusal::from)?;
    let encryption_dependency =
        fgit_resource::OpaqueHandle::new(b"node-local-key").map_err(NodeRefusal::from)?;
    LocalFilesystemFabric::open(
        LocalFilesystemConfig::new(
            storage_root,
            namespace,
            failure_domain,
            encryption_dependency,
            max_object_bytes,
            segment_limits,
        )
        .with_dedup_pool(dedup_pool),
    )
    .map_err(NodeRefusal::from)
}

fn load_verified_dedup_pool(
    storage_root: &Path,
    tenant_id: TenantId,
    repository_id: RepositoryId,
    repository_incarnation_id: RepositoryIncarnationId,
    object_format: GitHashAlgorithm,
) -> Result<Option<Arc<fgit_object_fabric::AttachedDedupPool>>, NodeRefusal> {
    let Some(binding) = fgit_object_fabric::DedupPoolBinding::load_if_present(storage_root)
        .map_err(|err| NodeRefusal::DedupPool(Box::new(err)))?
    else {
        return Ok(None);
    };
    binding
        .verify_against_repository(
            tenant_id,
            repository_id,
            repository_incarnation_id,
            object_format,
        )
        .map_err(|err| NodeRefusal::DedupPool(Box::new(err)))?;
    let attached = fgit_object_fabric::AttachedDedupPool::open_from_binding(&binding)
        .map_err(|err| NodeRefusal::DedupPool(Box::new(err)))?;
    Ok(Some(Arc::new(attached)))
}

fn object_namespace(
    repository_id: RepositoryId,
    repository_incarnation_id: RepositoryIncarnationId,
) -> Vec<u8> {
    let mut namespace = Vec::with_capacity(
        FABRIC_NAMESPACE_PREFIX.len()
            + repository_id.as_bytes().len()
            + repository_incarnation_id.as_bytes().len(),
    );
    namespace.extend_from_slice(FABRIC_NAMESPACE_PREFIX);
    namespace.extend_from_slice(repository_id.as_bytes());
    namespace.extend_from_slice(repository_incarnation_id.as_bytes());
    namespace
}

fn default_git_daemon_repository_path(repository_id: RepositoryId) -> GitDaemonRepositoryPath {
    let text = format!("/{repository_id}.git");
    // A `RepositoryId` display value is canonical lowercase hexadecimal, so
    // this fixed prefix/suffix construction satisfies the daemon path grammar
    // without accepting a caller-provided filesystem spelling.
    GitDaemonRepositoryPath(text.into_bytes())
}

/// The branch a new repository's symbolic `HEAD` names before any ref exists.
///
/// As on a Git server, `HEAD` is fixed when the repository is created, not
/// when its first branch arrives: genesis stages the empty repository's
/// unborn `HEAD`, every later transition preserves it
/// ([`CanonicalRefState::apply`]), and upload-pack advertises it from the
/// authority-selected ref state, so a clone checks it out. Import and push
/// carry refs only and never change it.
const GENESIS_HEAD_TARGET: &[u8] = b"refs/heads/main";

/// The default genesis state; production reaches it as
/// `genesis_ref_state_for(None)` from [`OneNode::init`].
#[cfg(test)]
fn genesis_ref_state() -> Result<CanonicalRefState, AdmissionMaterializationRefusal> {
    genesis_ref_state_for(None)
}

/// The genesis ref state for an operator-selected initial branch, which must
/// be a `refs/heads/` name; `None` selects [`GENESIS_HEAD_TARGET`].
fn genesis_ref_state_for(
    initial_branch: Option<RefName>,
) -> Result<CanonicalRefState, AdmissionMaterializationRefusal> {
    let target = match initial_branch {
        Some(branch) => branch,
        None => RefName::try_new(GENESIS_HEAD_TARGET).map_err(|_| {
            AdmissionMaterializationRefusal::CanonicalRoot(RefusalCode::RefNameInvalid)
        })?,
    };
    CanonicalRefState::new_with_head_target(BTreeMap::new(), target)
        .map_err(AdmissionMaterializationRefusal::CanonicalRoot)
}

fn genesis_head(
    repository_id: RepositoryId,
    ref_root: Digest,
    configuration_root: Digest,
) -> Result<RepositoryAuthorityHeadBody, NodeRefusal> {
    Ok(RepositoryAuthorityHeadBody {
        repository_id,
        generation: HeadGeneration::FIRST,
        predecessor_head_id: None,
        decision_tail_id: None,
        latest_decision_sequence: None,
        latest_committed_rcr_id: None,
        latest_repository_sequence: None,
        ref_root,
        forge_position_root: genesis_root(repository_id, b"forge-position"),
        outcome_index_root: outcome_index_root(&[]).map_err(NodeRefusal::from)?,
        retention_root: genesis_root(repository_id, b"retention"),
        outbox_root: genesis_root(repository_id, b"outbox"),
        configuration_root,
        policy_epoch: PolicyEpoch::FIRST,
        format_registry_epoch: RegistryEpoch::FIRST,
        last_checkpoint_id: None,
    })
}

fn genesis_root(repository_id: RepositoryId, label: &[u8]) -> Digest {
    fgit_admission::merge::native::legacy_genesis_root(repository_id, label)
}

const fn fabric_object_kind(object_type: ObjectType) -> ObjectKind {
    match object_type {
        ObjectType::Commit => ObjectKind::Commit,
        ObjectType::Tree => ObjectKind::Tree,
        ObjectType::Blob => ObjectKind::Blob,
        ObjectType::Tag => ObjectKind::Tag,
    }
}

const fn crypto_object_kind(object_type: ObjectType) -> GitObjectKind {
    match object_type {
        ObjectType::Commit => GitObjectKind::Commit,
        ObjectType::Tree => GitObjectKind::Tree,
        ObjectType::Blob => GitObjectKind::Blob,
        ObjectType::Tag => GitObjectKind::Tag,
    }
}

fn placement_resources(object_bytes: u64) -> ResourceVector {
    ResourceVector::from_grades(&[(Grade::Bytes, object_bytes.max(1)), (Grade::Objects, 1)])
}

fn admission_cache_scope() -> Result<CacheScope, fgit_resource::IdentityError> {
    OpaqueHandle::new(ADMISSION_CACHE_SCOPE).map(CacheScope::new)
}

fn admission_cache_resources() -> ResourceVector {
    let frame_bytes = fgit_codec::DecodeLimits::DEFAULT.frame_bytes;
    ResourceVector::from_grades(&[
        (Grade::Bytes, frame_bytes),
        (Grade::Objects, 1),
        (Grade::CpuMicros, frame_bytes),
        (Grade::MemoryBytes, frame_bytes),
    ])
}

#[cfg(test)]
mod tests {
    mod admission_projection;
    mod agent_revocation_genesis;
    pub mod authority_read_fault;
    mod canonical_genesis;
    mod capsule_history;
    mod closure_selection;
    mod evidence_staging;
    mod fabric_read_budget;
    mod lexical_cache;
    mod outcome_checkpoint;
    mod outcome_collection;
    mod policy_evidence;
    mod prepared_closure;
    #[path = "../../tests/pull_request_http/shared.rs"]
    pub mod pull_request_http_shared;
    pub mod rival_publication;
    mod upload_work_budget;

    #[test]
    fn git_daemon_server_limits_require_nonzero_session_and_in_flight_bounds() {
        assert!(matches!(
            super::GitDaemonServerLimits::try_new(0, 1),
            Err(super::GitDaemonServerLimitRefusal::ZeroSessionLimit)
        ));
        assert!(matches!(
            super::GitDaemonServerLimits::try_new(1, 0),
            Err(super::GitDaemonServerLimitRefusal::ZeroInFlightLimit)
        ));
        let limits = super::GitDaemonServerLimits::try_new(2, 1)
            .expect("a positive bounded daemon profile is accepted");
        assert_eq!(limits.max_sessions(), 2);
        assert_eq!(limits.max_in_flight(), 1);
    }

    use super::{GENESIS_HEAD_TARGET, genesis_ref_state};
    use std::cell::Cell;
    use std::collections::{BTreeMap, BTreeSet};
    use std::convert::Infallible;
    use std::fs;
    use std::io::{Cursor, Read};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::thread;
    use std::time::Duration;

    use fgit_admission::evidence::{
        AdmissionAuthentication, DURABLE_REFUSAL_EVIDENCE_DETAIL, EvaluatedPolicyDecisionEvidence,
        ForgeEventBatch, InvariantEvidence, OutboxEffectBatch, RefusalEvidence,
        RefusalEvidenceBodies, RetentionDelta, evidence_root,
    };
    use fgit_admission::{
        AdmissionContext, AdmissionError, AdmissionEvidence, AdmissionLimits, AdmissionSnapshot,
        AdmissionSnapshotProjection, AsyncAdmissionProjection, CanonicalAdmissionStore,
        CanonicalRefState, CommitEvidence, PermittedObjectClosure, QuarantineValidator,
        SourceImportOrigin, SourceImportReceipt, SourceRefUpdate, ValidatedClosure,
        canonical_ref_state_root, permitted_object_closure_root, validate_receive,
        validate_source_import,
    };
    use fgit_authority::{
        AsyncAuthorityStore, HeadInit, HeadRead, ImmutableRead, OutcomeLookup,
        collect_cumulative_outcomes_async, publish_decisions_async, read_decision_batch_body_async,
    };
    use fgit_chronicle::{
        ChronicleRefusal, PublicationBasis, PublicationPlan, PublicationVerdict, ResultingRoots,
        batch_identity,
    };
    use fgit_codec::harness::{commit_record, digest_of, refusal_record_id, tx_id};
    use fgit_codec::{
        CanonicalBody, CryptoBodyIdentity, RepositoryAuthorityHeadBody, body_id, decode_body,
    };
    use fgit_object_fabric::fabric::{ImmutableObjectFabric, StoreRefusal};
    use fgit_reference::effect::{FoldOutcome, FoldReport, NetEffects};
    use fgit_reference::intent::TransactionRequest;
    use fgit_reference::intent::{DurabilityProfile, IdempotencyKey as ModelIdempotencyKey};
    use fgit_runtime::ClassLimits;
    use fgit_txn::TransactionFoldReport;
    use fgit_types::{
        CANONICAL_CODEC_VERSION, DecisionOutcome, Digest, DigestBytes, GitHashAlgorithm, GitOid,
        GitOidSha256, InternalObjectId, PrincipalId, RefName, RefusalCode,
        RepositoryAuthorityHeadId, RepositoryId, RepositoryIncarnationId, SchemaFamily, SchemaId,
        TenantId, TxId,
    };
    use fgit_wire::receive::{QuarantineReceipt, ReceiveCommand, ReceiveRequest};
    use fgit_wire::{
        AdvertisedRef, AnyGitOid, Capabilities, GitObjectFormat, ObjectType, PackPayloadSource,
        Packet, UploadPackRepository, V2UploadPack, WireError, WireEvent, WireLimits,
        encode_packets,
    };

    use super::{
        ADMISSION_CLOSURE_KEY_PREFIX, ADMISSION_FORGE_EVENT_BATCH_KEY_PREFIX,
        ADMISSION_INVARIANT_EVIDENCE_KEY_PREFIX, ADMISSION_OUTBOX_EFFECT_BATCH_KEY_PREFIX,
        ADMISSION_POLICY_DECISION_KEY_PREFIX, ADMISSION_REFUSAL_EVIDENCE_KEY_PREFIX,
        ADMISSION_RETENTION_DELTA_KEY_PREFIX, AdmissionMaterializationRefusal,
        AdmissionUploadPackRefusal, AdmissionUploadPackRepository, BudgetClass, BudgetPolicy,
        ClosureSelectionSource, Exhaustion, FsqliteCx, GitDaemonServeError,
        GitDaemonSessionOutcome, GitDaemonSessionTimeout, GitDaemonTransportRefusal, NodeConfig,
        NodeGitDaemonServeRefusal, NodeInitialization, NodeRefusal, NodeRequestContext, OneNode,
        PackContextCheckpoint, RuntimeProfile, admission_immutable_key, authority_head_id,
        checkpoint_pack_context, genesis_head, genesis_root, git_daemon_capabilities,
        initialize_embedded_repository, object_namespace, parse_git_daemon_request,
        read_principal_snapshot_in, serve_git_daemon_tcp_once, serve_git_daemon_upload_pack,
    };

    static NEXT_SCRATCH_DIRECTORY: AtomicU64 = AtomicU64::new(1);

    struct ScratchDirectory {
        root: PathBuf,
    }

    impl ScratchDirectory {
        fn new() -> Self {
            let sequence = NEXT_SCRATCH_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "frankengit-node-authority-{}-{sequence}",
                std::process::id()
            ));
            Self { root }
        }

        fn path(&self) -> &Path {
            &self.root
        }
    }

    impl Drop for ScratchDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn test_config(root: PathBuf) -> NodeConfig {
        NodeConfig::new(
            root,
            TenantId::from_bytes([0x11; 16]),
            RepositoryId::from_bytes([0x22; 16]),
        )
    }

    fn select_pack_ids(
        node: &OneNode,
        closure: &PermittedObjectClosure,
        wants: &[GitOid],
        haves: &[GitOid],
        session_is_live: Option<&dyn Fn() -> bool>,
    ) -> Result<Vec<GitOid>, super::NodePackMaterializationRefusal> {
        let limits = fgit_pack::PackLimits::default();
        let database_context = FsqliteCx::new();
        let database_exhaustion = Cell::new(None);
        let source = super::VerifiedFabricPackSource {
            fabric: &node.fabric,
            object_format: node.object_format,
            maximum_object_bytes: limits.max_object_bytes,
            database_context: &database_context,
            database_exhaustion: &database_exhaustion,
            session_is_live,
        };
        super::selected_pack_ids(&source, closure, Some(wants), haves, &limits)
    }

    /// The thin-pack bases a served fetch would offer (frankengit-pazc).
    fn thin_hints(
        node: &OneNode,
        closure: &PermittedObjectClosure,
        wants: &[GitOid],
        haves: &[GitOid],
    ) -> Vec<fgit_pack::ThinBase> {
        let limits = fgit_pack::PackLimits::default();
        let database_context = FsqliteCx::new();
        let database_exhaustion = Cell::new(None);
        let source = super::VerifiedFabricPackSource {
            fabric: &node.fabric,
            object_format: node.object_format,
            maximum_object_bytes: limits.max_object_bytes,
            database_context: &database_context,
            database_exhaustion: &database_exhaustion,
            session_is_live: None,
        };
        let served = super::CeiledFabricSource {
            inner: &source,
            ceiling: None,
        };
        let (ids, held) =
            super::selected_pack_ids_and_held(&served, closure, Some(wants), haves, &limits)
                .expect("selection");
        let sent: BTreeSet<GitOid> = ids.into_iter().collect();
        served
            .thin_base_hints(wants, haves, &sent, &held)
            .expect("thin hints")
    }

    fn put_object(node: &OneNode, kind: fgit_git_object::ObjectType, body: Vec<u8>) -> GitOid {
        node.put_git_object(kind, body)
            .expect("fixture object enters the verified object fabric")
            .identity()
    }

    fn put_tree(node: &OneNode, entries: &[(&[u8], &[u8], GitOid)]) -> GitOid {
        let mut body = Vec::new();
        for (mode, name, id) in entries {
            body.extend_from_slice(mode);
            body.push(b' ');
            body.extend_from_slice(name);
            body.push(0);
            body.extend_from_slice(id.as_bytes());
        }
        put_object(node, fgit_git_object::ObjectType::Tree, body)
    }

    fn put_commit(node: &OneNode, tree: GitOid, parents: &[GitOid]) -> GitOid {
        let mut body = format!("tree {tree}\n").into_bytes();
        for parent in parents {
            body.extend_from_slice(format!("parent {parent}\n").as_bytes());
        }
        body.extend_from_slice(
            b"author A <a@example.com> 1 +0000\ncommitter C <c@example.com> 1 +0000\n\nmessage",
        );
        put_object(node, fgit_git_object::ObjectType::Commit, body)
    }

    fn put_tag(node: &OneNode, target: GitOid, target_type: &str, name: &str) -> GitOid {
        put_object(
            node,
            fgit_git_object::ObjectType::Tag,
            format!(
                "object {target}\ntype {target_type}\ntag {name}\ntagger T <t@example.com> 1 +0000\n\nmessage"
            )
            .into_bytes(),
        )
    }

    struct GraphTraversalSource {
        edges: BTreeMap<GitOid, Vec<GitOid>>,
        checkpoints: Cell<usize>,
        reference_reads: Cell<usize>,
        edges_yielded: Cell<usize>,
    }

    impl super::PermittedClosureTraversalSource for GraphTraversalSource {
        fn object_format(&self) -> GitHashAlgorithm {
            GitHashAlgorithm::Sha1
        }

        fn selection_checkpoint(&self) -> Result<(), fgit_pack::PackWriteError> {
            self.checkpoints
                .set(self.checkpoints.get().saturating_add(1));
            Ok(())
        }

        fn references(
            &self,
            id: &GitOid,
        ) -> Result<impl IntoIterator<Item = GitOid>, fgit_pack::PackWriteError> {
            self.reference_reads
                .set(self.reference_reads.get().saturating_add(1));
            Ok(self
                .edges
                .get(id)
                .into_iter()
                .flatten()
                .copied()
                .inspect(|_| {
                    self.edges_yielded.set(self.edges_yielded.get() + 1);
                }))
        }
    }

    fn graph_oid(byte: u8) -> GitOid {
        GitOid::from_hex(GitHashAlgorithm::Sha1, &format!("{byte:02x}").repeat(20))
            .expect("fixed native sha-1 object identity parses")
    }

    /// frankengit-pazc acceptance 4: a thin base is always the same-path entry
    /// of a have commit inside the permitted closure. A have outside it, as a
    /// hidden ref's commit is, supplies no base; listing it first changes
    /// nothing; unchanged entries are never offered.
    #[test]
    fn thin_bases_come_only_from_permitted_haves_at_the_same_path() {
        let scratch = ScratchDirectory::new();
        let (node, _) = OneNode::init(test_config(scratch.path().to_path_buf()))
            .expect("node initializes an empty canonical state");
        let blob = |text: &str| {
            put_object(
                &node,
                fgit_git_object::ObjectType::Blob,
                text.as_bytes().to_vec(),
            )
        };
        let (unchanged, old_file, new_file, hidden_file) = (
            blob("unchanged\n"),
            blob("old version of the file\n"),
            blob("new version of the file\n"),
            blob("hidden version of the file\n"),
        );
        let dir = |file| put_tree(&node, &[(b"100644", b"file.txt", file)]);
        let (dir_old, dir_new, dir_hidden) = (dir(old_file), dir(new_file), dir(hidden_file));
        let root = |dir| {
            put_tree(
                &node,
                &[(b"100644", b"README", unchanged), (b"40000", b"dir", dir)],
            )
        };
        let (root_old, root_new, root_hidden) = (root(dir_old), root(dir_new), root(dir_hidden));
        let held_commit = put_commit(&node, root_old, &[]);
        let wanted = put_commit(&node, root_new, &[held_commit]);
        let hidden_commit = put_commit(&node, root_hidden, &[]);
        let closure = PermittedObjectClosure::new(BTreeSet::from([
            unchanged,
            old_file,
            new_file,
            dir_old,
            dir_new,
            root_old,
            root_new,
            held_commit,
            wanted,
        ]));

        let mut expected = vec![
            fgit_pack::ThinBase::new(root_new, root_old),
            fgit_pack::ThinBase::new(dir_new, dir_old),
            fgit_pack::ThinBase::new(new_file, old_file),
        ];
        expected.sort_by_key(fgit_pack::ThinBase::target);
        let permitted = thin_hints(&node, &closure, &[wanted], &[held_commit]);
        assert_eq!(permitted, expected);
        assert!(
            thin_hints(&node, &closure, &[wanted], &[hidden_commit]).is_empty(),
            "a have outside the permitted closure supplies no base"
        );
        assert_eq!(
            thin_hints(&node, &closure, &[wanted], &[hidden_commit, held_commit]),
            permitted,
            "the unpermitted have is skipped, never used"
        );
        assert!(
            thin_hints(&node, &closure, &[held_commit], &[held_commit]).is_empty(),
            "a want the client already holds offers nothing"
        );
    }

    /// frankengit-pazc: every commit the pack sends is paired with the held
    /// trees, not only the wanted tip. A middle version may come first in its
    /// path's delta chain and would otherwise ship whole.
    #[test]
    fn thin_bases_cover_every_sent_commit_not_only_the_tip() {
        let scratch = ScratchDirectory::new();
        let (node, _) = OneNode::init(test_config(scratch.path().to_path_buf()))
            .expect("node initializes an empty canonical state");
        let blob = |text: &str| {
            put_object(
                &node,
                fgit_git_object::ObjectType::Blob,
                text.as_bytes().to_vec(),
            )
        };
        let (held_file, middle_file, tip_file) = (
            blob("version 1\n"),
            blob("version 2\n"),
            blob("version 3\n"),
        );
        let root = |file| put_tree(&node, &[(b"100644", b"file.txt", file)]);
        let (held_root, middle_root, tip_root) =
            (root(held_file), root(middle_file), root(tip_file));
        let held = put_commit(&node, held_root, &[]);
        let middle = put_commit(&node, middle_root, &[held]);
        let tip = put_commit(&node, tip_root, &[middle]);
        let closure = PermittedObjectClosure::new(BTreeSet::from([
            held_file,
            middle_file,
            tip_file,
            held_root,
            middle_root,
            tip_root,
            held,
            middle,
            tip,
        ]));
        let mut expected = vec![
            fgit_pack::ThinBase::new(tip_root, held_root),
            fgit_pack::ThinBase::new(tip_file, held_file),
            fgit_pack::ThinBase::new(middle_root, held_root),
            fgit_pack::ThinBase::new(middle_file, held_file),
        ];
        expected.sort();
        let mut offered = thin_hints(&node, &closure, &[tip], &[held]);
        offered.sort();
        assert_eq!(offered, expected);
    }

    #[test]
    fn selected_pack_ids_root_at_wants_and_ignore_unpermitted_haves() {
        let scratch = ScratchDirectory::new();
        let (node, _) = OneNode::init(test_config(scratch.path().to_path_buf()))
            .expect("node initializes an empty canonical state");
        let a = put_object(
            &node,
            fgit_git_object::ObjectType::Blob,
            b"disjoint A".to_vec(),
        );
        let b = put_object(
            &node,
            fgit_git_object::ObjectType::Blob,
            b"disjoint B".to_vec(),
        );
        let absent = graph_oid(0x7f);
        let mixed_hash =
            GitOid::from_hex(GitHashAlgorithm::Sha256, &"11".repeat(GitOidSha256::LEN))
                .expect("fixed sha-256 object identity parses");
        // This deliberately malformed P discriminator proves that source
        // object-format validation, not set membership alone, guards the
        // fabric boundary.
        let closure = PermittedObjectClosure::new(BTreeSet::from([a, b, mixed_hash]));

        assert_eq!(
            select_pack_ids(&node, &closure, &[a], &[], None)
                .expect("a permitted direct blob want selects itself"),
            vec![a],
            "a disjoint want must not disclose unrelated permitted B"
        );
        assert_eq!(
            select_pack_ids(&node, &closure, &[b, a], &[absent, mixed_hash], None)
                .expect("unpermitted or incompatible raw haves are ignored rather than authority"),
            BTreeSet::from([a, b]).into_iter().collect::<Vec<_>>(),
            "multi-want union is canonical regardless of input order"
        );
        assert!(
            select_pack_ids(&node, &closure, &[], &[], None)
                .expect("an empty wire want set selects no authority objects")
                .is_empty(),
            "wire mode is explicit: an empty want set is never full-closure materialization"
        );
        assert!(matches!(
            select_pack_ids(&node, &closure, &[a, absent], &[], None),
            Err(super::NodePackMaterializationRefusal::RequestedWantOutsideClosure(id)) if id == absent
        ));
        assert!(matches!(
            select_pack_ids(&node, &closure, &[mixed_hash], &[], None),
            Err(
                super::NodePackMaterializationRefusal::RequestedWantObjectFormatMismatch {
                    expected: GitHashAlgorithm::Sha1,
                    observed: GitHashAlgorithm::Sha256,
                }
            )
        ));
        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn selected_pack_ids_follow_native_edges_but_not_gitlinks() {
        let scratch = ScratchDirectory::new();
        let (node, _) = OneNode::init(test_config(scratch.path().to_path_buf()))
            .expect("node initializes an empty canonical state");
        let blob = put_object(
            &node,
            fgit_git_object::ObjectType::Blob,
            b"tree child".to_vec(),
        );
        let gitlink_target = put_object(
            &node,
            fgit_git_object::ObjectType::Blob,
            b"present only to prove gitlink non-traversal".to_vec(),
        );
        let tree = put_tree(
            &node,
            &[
                (b"100644", b"file", blob),
                (b"0160000", b"submodule", gitlink_target),
            ],
        );
        let tag = put_tag(&node, blob, "blob", "inner");
        let tag_chain = put_tag(&node, tag, "tag", "outer");
        let closure = PermittedObjectClosure::new(BTreeSet::from([
            blob,
            gitlink_target,
            tree,
            tag,
            tag_chain,
        ]));

        assert_eq!(
            select_pack_ids(&node, &closure, &[blob], &[], None).expect("blob want selects itself"),
            vec![blob]
        );
        assert_eq!(
            select_pack_ids(&node, &closure, &[tree], &[], None)
                .expect("tree want follows local tree children"),
            BTreeSet::from([blob, tree]).into_iter().collect::<Vec<_>>(),
            "semantic mode 0160000 is a gitlink datum, never a local traversal edge even when its target is in P"
        );
        assert_eq!(
            select_pack_ids(&node, &closure, &[tag_chain], &[], None)
                .expect("tag chains follow their authenticated targets"),
            BTreeSet::from([blob, tag, tag_chain])
                .into_iter()
                .collect::<Vec<_>>()
        );
        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn pack_traversal_rejects_ambiguous_legacy_commits_in_both_formats() {
        use fgit_git_object::{ObjectError, ObjectType as Kind};
        use fgit_pack::{PackError, PackWriteError};

        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let scratch = ScratchDirectory::new();
            let config = test_config(scratch.path().to_path_buf()).with_object_format(format);
            let (node, _) = OneNode::init(config).expect("empty node");
            let tree = put_tree(&node, &[]);
            let parent = put_commit(&node, tree, &[]);
            let edge = format!("parent {}\n", parent.to_string().to_ascii_uppercase());
            let metadata = "author A <a@invalid> 1 +0000\ncommitter A <a@invalid> 1 +0000\n";
            let select = |headers: String| {
                let id = put_object(
                    &node,
                    Kind::Commit,
                    format!("{headers}\nmessage").into_bytes(),
                );
                let closure = PermittedObjectClosure::new(BTreeSet::from([id, tree, parent]));
                let result = select_pack_ids(&node, &closure, &[id], &[], None);
                (id, result)
            };
            let (id, valid) = select(format!("tree {tree}\n{edge}{metadata}"));
            assert_eq!(
                valid.expect("ordered parent block"),
                BTreeSet::from([id, tree, parent])
                    .into_iter()
                    .collect::<Vec<_>>()
            );
            for (headers, expected) in [
                (
                    format!("tree {tree}\n{metadata}{edge}"),
                    ObjectError::StrictCommitHeaderOrder,
                ),
                (
                    format!("tree {tree}\n{edge} continued\n{metadata}"),
                    ObjectError::MalformedObjectReference,
                ),
                (
                    format!("tree {tree}\ntree {tree}\n{metadata}"),
                    ObjectError::MissingOrDuplicateCommitTree,
                ),
                (
                    format!(
                        "tree {tree}\nparent {}\n{metadata}",
                        "0".repeat(format.digest_len() * 2)
                    ),
                    ObjectError::MalformedObjectReference,
                ),
            ] {
                assert!(matches!(
                    select(headers).1,
                    Err(super::NodePackMaterializationRefusal::Pack(error))
                        if matches!(error.as_ref(), PackWriteError::Pack(PackError::ObjectParse(cause)) if *cause == expected)
                ));
            }
            node.shutdown().expect("node closes cleanly");
        }
    }

    #[test]
    fn selected_pack_ids_recursively_subtract_common_commits() {
        let scratch = ScratchDirectory::new();
        let (node, _) = OneNode::init(test_config(scratch.path().to_path_buf()))
            .expect("node initializes an empty canonical state");
        let blob0 = put_object(
            &node,
            fgit_git_object::ObjectType::Blob,
            b"C0 tree blob".to_vec(),
        );
        let tree0 = put_tree(&node, &[(b"100644", b"old", blob0)]);
        let commit0 = put_commit(&node, tree0, &[]);
        let blob1 = put_object(
            &node,
            fgit_git_object::ObjectType::Blob,
            b"C1 tree blob".to_vec(),
        );
        let tree1 = put_tree(&node, &[(b"100644", b"new", blob1)]);
        // Duplicate parent edges are valid import-shaped input. Insert-on-
        // enqueue must process C0 only once before subtracting its closure.
        let commit1 = put_commit(&node, tree1, &[commit0, commit0]);
        let closure = PermittedObjectClosure::new(BTreeSet::from([
            blob0, tree0, commit0, blob1, tree1, commit1,
        ]));

        assert_eq!(
            select_pack_ids(&node, &closure, &[commit1], &[commit0], None)
                .expect("the common ancestor recursively subtracts its tree and blob"),
            BTreeSet::from([blob1, tree1, commit1])
                .into_iter()
                .collect::<Vec<_>>(),
            "a C1 -> C0 have must omit C0, its tree, and its blob while retaining C1's distinct tree"
        );
        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn adjacent_edges_pay_every_checkpoint_even_for_denied_and_held_children() {
        let [root, held, other, hidden] = [1, 2, 3, 4].map(graph_oid);
        let closure = PermittedObjectClosure::new(BTreeSet::from([root, held, other]));
        let source = GraphTraversalSource {
            edges: BTreeMap::from([
                (
                    root,
                    vec![held, held, hidden, hidden, other, other, held, held],
                ),
                (held, vec![held]),
                (other, vec![root]),
            ]),
            checkpoints: Cell::new(0),
            reference_reads: Cell::new(0),
            edges_yielded: Cell::new(0),
        };
        let limits = fgit_pack::PackLimits {
            max_entries: 3,
            ..Default::default()
        };
        let select = |budget| {
            super::selected_pack_ids_and_held_with_edge_limit(
                &source,
                &closure,
                Some(&[root]),
                &[hidden, held],
                &limits,
                budget,
            )
        };
        // Cut in the middle of the denied pair. The first hidden edge
        // cannot exempt its duplicate from the original traversal limit.
        assert!(matches!(
            select(3),
            Err(super::NodePackMaterializationRefusal::Pack(error))
                if matches!(error.as_ref(), fgit_pack::PackWriteError::Pack(
                    fgit_pack::PackError::EntryCountLimit { actual: 4, limit: 3 }
                ))
        ));
        assert_eq!(source.edges_yielded.get(), 4);
        assert_eq!(source.checkpoints.get(), 6); // root, pop, four edges
        source.edges_yielded.set(0);
        source.reference_reads.set(0);
        source.checkpoints.set(0);
        let (selected, bases) = select(10).unwrap();
        assert_eq!(selected, vec![root, other]);
        assert_eq!(bases, BTreeSet::from([held]));
        assert_eq!(source.reference_reads.get(), 4); // three wanted objects, one held
        assert_eq!(source.edges_yielded.get(), 11);
        // Three roots, four frontier pops, eleven edges, three subtractions.
        assert_eq!(source.checkpoints.get(), 21);
    }

    #[test]
    fn authenticated_closure_walk_bounds_cycles_duplicates_and_session_precedence() {
        let a = graph_oid(0x01);
        let b = graph_oid(0x02);
        let c = graph_oid(0x03);
        let d = graph_oid(0x04);
        let closure = PermittedObjectClosure::new(BTreeSet::from([a, b, c, d]));
        let source = GraphTraversalSource {
            edges: BTreeMap::from([
                (a, vec![b, b, c]),
                (b, vec![a, d]),
                (c, Vec::new()),
                (d, Vec::new()),
            ]),
            checkpoints: Cell::new(0),
            reference_reads: Cell::new(0),
            edges_yielded: Cell::new(0),
        };
        let limits = fgit_pack::PackLimits {
            max_entries: 4,
            ..fgit_pack::PackLimits::default()
        };
        assert_eq!(
            super::reachable_within_permitted_closure_bounded(
                &source,
                &closure,
                &[a, a],
                super::UnpermittedRootPolicy::RejectWant,
                &limits,
                super::ClosureTraversalLimits {
                    unique_nodes: 4,
                    inspected_edges: 5,
                    frontier: 2,
                },
            )
            .expect("cycles and duplicate edges settle through insert-on-enqueue"),
            BTreeSet::from([a, b, c, d])
        );
        assert!(
            source.checkpoints.get() > 0,
            "selection probes liveness even before reads"
        );
        assert_eq!(source.edges_yielded.get(), 5);

        let absent = graph_oid(0x7f);
        assert!(matches!(
            super::reachable_within_permitted_closure(
                &source,
                &closure,
                &[a, absent],
                super::UnpermittedRootPolicy::RejectWant,
                &limits,
            ),
            Err(super::NodePackMaterializationRefusal::RequestedWantOutsideClosure(id)) if id == absent
        ));
        assert_eq!(
            source.reference_reads.get(),
            4,
            "the rejected root set performed no additional source read after the prior completed walk"
        );

        let rejected_before_read = GraphTraversalSource {
            edges: BTreeMap::from([(a, vec![b])]),
            checkpoints: Cell::new(0),
            reference_reads: Cell::new(0),
            edges_yielded: Cell::new(0),
        };
        assert!(matches!(
            super::reachable_within_permitted_closure(
                &rejected_before_read,
                &closure,
                &[absent],
                super::UnpermittedRootPolicy::RejectWant,
                &limits,
            ),
            Err(super::NodePackMaterializationRefusal::RequestedWantOutsideClosure(id)) if id == absent
        ));
        assert_eq!(
            rejected_before_read.reference_reads.get(),
            0,
            "an unpermitted want is refused before any source or fabric read"
        );

        let mixed_hash = GitOid::from_hex(GitHashAlgorithm::Sha256, &"22".repeat(32))
            .expect("fixed sha-256 object identity parses");
        let incompatible_present = GraphTraversalSource {
            edges: BTreeMap::from([(a, vec![b])]),
            checkpoints: Cell::new(0),
            reference_reads: Cell::new(0),
            edges_yielded: Cell::new(0),
        };
        assert!(matches!(
            super::reachable_within_permitted_closure(
                &incompatible_present,
                &PermittedObjectClosure::new(BTreeSet::from([a, mixed_hash])),
                &[mixed_hash],
                super::UnpermittedRootPolicy::RejectWant,
                &limits,
            ),
            Err(
                super::NodePackMaterializationRefusal::RequestedWantObjectFormatMismatch {
                    expected: GitHashAlgorithm::Sha1,
                    observed: GitHashAlgorithm::Sha256,
                }
            )
        ));
        assert_eq!(
            incompatible_present.reference_reads.get(),
            0,
            "a source-incompatible want present in malformed P is still refused before a read"
        );

        let ignored_unpermitted_have = GraphTraversalSource {
            edges: BTreeMap::from([(a, vec![b])]),
            checkpoints: Cell::new(0),
            reference_reads: Cell::new(0),
            edges_yielded: Cell::new(0),
        };
        assert!(
            super::reachable_within_permitted_closure(
                &ignored_unpermitted_have,
                &closure,
                &[absent],
                super::UnpermittedRootPolicy::IgnoreHave,
                &limits,
            )
            .expect("an unpermitted raw have is ignored rather than traversed")
            .is_empty()
        );
        assert_eq!(
            ignored_unpermitted_have.reference_reads.get(),
            0,
            "an unpermitted have never becomes an authority-selected read root"
        );

        let mut large_permitted_set = closure.objects().clone();
        for byte in 0x10..0x70 {
            large_permitted_set.insert(graph_oid(byte));
        }
        let tiny_wanted_source = GraphTraversalSource {
            edges: BTreeMap::from([(a, Vec::new())]),
            checkpoints: Cell::new(0),
            reference_reads: Cell::new(0),
            edges_yielded: Cell::new(0),
        };
        assert_eq!(
            super::reachable_within_permitted_closure(
                &tiny_wanted_source,
                &PermittedObjectClosure::new(large_permitted_set),
                &[a],
                super::UnpermittedRootPolicy::RejectWant,
                &limits,
            )
            .expect("a tiny wanted closure remains bounded inside a large permitted set"),
            BTreeSet::from([a])
        );
        assert_eq!(
            tiny_wanted_source.reference_reads.get(),
            1,
            "irrelevant authority-permitted objects are never scanned for a tiny wanted closure"
        );

        for (limit, expected) in [
            (
                super::ClosureTraversalLimits {
                    unique_nodes: 3,
                    inspected_edges: 5,
                    frontier: 2,
                },
                "unique-node N/N+1 bound",
            ),
            (
                super::ClosureTraversalLimits {
                    unique_nodes: 4,
                    inspected_edges: 4,
                    frontier: 2,
                },
                "inspected-edge N/N+1 bound",
            ),
            (
                super::ClosureTraversalLimits {
                    unique_nodes: 4,
                    inspected_edges: 5,
                    frontier: 1,
                },
                "frontier N/N+1 bound",
            ),
        ] {
            assert!(
                matches!(
                    super::reachable_within_permitted_closure_bounded(
                        &source,
                        &closure,
                        &[a],
                        super::UnpermittedRootPolicy::RejectWant,
                        &limits,
                        limit,
                    ),
                    Err(super::NodePackMaterializationRefusal::Pack(error))
                        if matches!(error.as_ref(), fgit_pack::PackWriteError::Pack(fgit_pack::PackError::EntryCountLimit { .. }))
                ),
                "{expected} refuses at N+1 rather than borrowing another traversal dimension"
            );
        }

        // Stop on the duplicate edge that exceeds the budget, before
        // consuming the rest of the current object's adjacency list.
        source.edges_yielded.set(0);
        assert!(matches!(
            super::selected_pack_ids_and_held_with_edge_limit(
                &source, &closure, Some(&[a]), &[], &limits, 1
            ),
            Err(super::NodePackMaterializationRefusal::Pack(error))
                if matches!(error.as_ref(), fgit_pack::PackWriteError::Pack(
                    fgit_pack::PackError::EntryCountLimit { actual: 2, limit: 1 }
                ))
        ));
        assert_eq!(source.edges_yielded.get(), 2);

        let node_scratch = ScratchDirectory::new();
        let (node, _) = OneNode::init(test_config(node_scratch.path().to_path_buf()))
            .expect("node initializes an empty canonical state");
        let object = put_object(
            &node,
            fgit_git_object::ObjectType::Blob,
            b"session probe real fabric object".to_vec(),
        );
        let real_closure = PermittedObjectClosure::new(BTreeSet::from([object]));
        let probes = Cell::new(0_usize);
        let expires_after_read = || {
            let next = probes.get().saturating_add(1);
            probes.set(next);
            next < 4
        };
        assert!(matches!(
            select_pack_ids(
                &node,
                &real_closure,
                &[object],
                &[],
                Some(&expires_after_read),
            ),
            Err(super::NodePackMaterializationRefusal::Pack(error))
                if matches!(error.as_ref(), fgit_pack::PackWriteError::Pack(fgit_pack::PackError::DeadlineExceeded))
        ));
        assert_eq!(
            select_pack_ids(&node, &real_closure, &[object], &[], Some(&|| true))
                .expect("an always-live session remains permitted"),
            vec![object]
        );
        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn pack_checkpoint_preserves_the_exact_native_deadline_across_repeated_probes() {
        let budgets = BudgetPolicy::finite_defaults()
            .with_class_limits(
                BudgetClass::Database,
                ClassLimits::finite(Duration::ZERO, 1_000, 1_000),
            )
            .expect("an already-empty finite deadline remains a valid bounded policy");
        let runtime = RuntimeProfile::deterministic()
            .with_budgets(budgets)
            .build()
            .expect("the deterministic runtime accepts the finite test policy");
        let context = FsqliteCx::new();
        context.set_native_cx(runtime.request_cx(BudgetClass::Database));

        for _ in 0..2 {
            assert!(matches!(
                checkpoint_pack_context(&context),
                PackContextCheckpoint::Stopped {
                    budget_exhaustion: Some(Exhaustion::Deadline)
                }
            ));
            let reason = context
                .attached_native_cx()
                .and_then(|native| native.cancel_reason())
                .expect("the native checkpoint retains an attributed reason");
            assert_eq!(reason.kind, Exhaustion::Deadline.cancel_kind());
        }

        drop(context);
        assert!(runtime.join_root(Duration::from_secs(5)));
    }

    #[test]
    fn selected_pack_materialization_uses_the_transfer_budget_class() {
        let scratch = ScratchDirectory::new();
        let budgets = BudgetPolicy::finite_defaults()
            .with_class_limits(
                BudgetClass::Transfer,
                ClassLimits::finite(Duration::ZERO, 1_000, 1_000),
            )
            .expect("an already-empty transfer deadline remains a valid bounded policy");
        let (node, _) =
            OneNode::init(test_config(scratch.path().to_path_buf()).with_runtime_budgets(budgets))
                .expect("database-backed node initialization does not consume the transfer budget");

        let pack_context = node.pack_materialization_context();
        assert!(matches!(
            checkpoint_pack_context(&pack_context),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: Some(Exhaustion::Deadline)
            }
        ));
        drop(pack_context);
        node.shutdown().expect("node closes cleanly");
    }

    /// A served pack's fabric-read ceiling (frankengit-root-doctrine-x2mv.4.53):
    /// - reads that deliver nothing earn nothing, so the greeting-anchored
    ///   deadline still expires with its exact dimension (the kxmb shape);
    /// - delivered bytes extend it, carrying the poll quota over unchanged;
    /// - a stall past the earned time still expires.
    #[test]
    fn a_fabric_read_ceiling_extends_only_with_delivered_bytes() {
        let scratch = ScratchDirectory::new();
        let (node, _) =
            OneNode::init(test_config(scratch.path().to_path_buf())).expect("node initializes");
        let scaling = super::GitDaemonSessionWorkScaling::try_new(
            Duration::from_micros(1),
            Duration::from_secs(3600),
        )
        .expect("a finite scaling profile");
        let context = |timeout| {
            let limits = ClassLimits {
                timeout: Some(timeout),
                ..node
                    .service_config
                    .runtime_budgets
                    .limits_for(super::AUTHORITY_CONTEXT_BUDGET_CLASS)
            };
            let authority = FsqliteCx::new();
            authority.set_native_cx(
                node.runtime
                    .request_cx_with_budget(limits.at(node.runtime.now())),
            );
            authority
        };
        let remaining = |authority: &FsqliteCx| {
            authority
                .attached_native_cx()
                .expect("native context")
                .budget()
                .remaining(node.runtime.now())
        };

        let idle = context(Duration::from_millis(100));
        let ceiling =
            super::FabricReadCeiling::new(&node, &idle, scaling).expect("finite deadline");
        std::thread::sleep(Duration::from_millis(200));
        ceiling.rearm(&idle);
        assert!(matches!(
            checkpoint_pack_context(&idle),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: Some(Exhaustion::Deadline)
            }
        ));

        // 20 MB at 1 µs per byte earns 20 s past the 100 ms base.
        let working = context(Duration::from_millis(100));
        let polls_before = remaining(&working).polls;
        let ceiling =
            super::FabricReadCeiling::new(&node, &working, scaling).expect("finite deadline");
        ceiling.note_read(&working, 20_000_000);
        ceiling.rearm(&working);
        let rearmed = remaining(&working);
        assert!(
            rearmed
                .deadline
                .is_some_and(|left| left > Duration::from_secs(10)),
            "{rearmed:?}"
        );
        assert_eq!(rearmed.polls, polls_before, "only the wall clock grows");
        std::thread::sleep(Duration::from_millis(200));
        assert!(matches!(
            checkpoint_pack_context(&working),
            PackContextCheckpoint::Live
        ));

        // 200 KB earns 200 ms; a stall past it expires.
        let stalled = context(Duration::from_millis(100));
        let ceiling =
            super::FabricReadCeiling::new(&node, &stalled, scaling).expect("finite deadline");
        ceiling.note_read(&stalled, 200_000);
        ceiling.rearm(&stalled);
        std::thread::sleep(Duration::from_millis(700));
        ceiling.rearm(&stalled);
        assert!(matches!(
            checkpoint_pack_context(&stalled),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: Some(Exhaustion::Deadline)
            }
        ));
        drop((idle, working, stalled));
        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn receive_authority_inherits_remaining_processing_time_not_a_fresh_allowance() {
        let scratch = ScratchDirectory::new();
        let (node, _) =
            OneNode::init(test_config(scratch.path().to_path_buf())).expect("node initializes");
        let mut processing = super::GitDaemonReceiveProcessingDeadline::new(
            super::GitDaemonReceiveProcessingTimeout::try_new(Duration::from_secs(20)).unwrap(),
        );
        // Deterministically model time spent waiting for the writer permit.
        // The real TCP test supplies the separate elapsed-work regression.
        processing.work.started -= Duration::from_secs(10);
        let authority = node.receive_admission_authority_context(1_048_576, processing.deadline());
        let native = authority.attached_native_cx().unwrap();
        let remaining = native.budget().remaining(node.runtime.now());
        assert!(
            remaining.deadline.is_some_and(
                |left| left > Duration::from_secs(5) && left <= Duration::from_secs(10)
            ),
            "{remaining:?}"
        );
        let permitted = NodeRequestContext { authority };
        assert!(
            node.runtime()
                .block_on(node.read_authority_head_in(&permitted))
                .is_ok()
        );

        processing.work.started -= Duration::from_secs(30);
        let expired = NodeRequestContext {
            authority: node.receive_admission_authority_context(1_048_576, processing.deadline()),
        };
        assert!(matches!(
            checkpoint_pack_context(expired.authority()),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: Some(Exhaustion::Deadline)
            }
        ));
        assert!(
            node.runtime()
                .block_on(node.read_authority_head_in(&expired))
                .is_err()
        );
        drop((permitted, expired));
        node.shutdown().unwrap();
    }

    #[test]
    fn a_command_runs_on_one_operator_clock_with_database_floors() {
        // frankengit-root-doctrine-x2mv.4.50: a CLI/MCP command's authority
        // context is not the Database class's flat 15 s wall clock.
        let scratch = ScratchDirectory::new();
        let (node, _) =
            OneNode::init(test_config(scratch.path().to_path_buf())).expect("node initializes");
        let remaining = |context: &NodeRequestContext| {
            context
                .authority()
                .attached_native_cx()
                .expect("native context")
                .budget()
                .remaining(node.runtime.now())
        };

        // The class default still bounds a plain request at 15 s or less.
        let class = remaining(&node.request_context());
        assert!(
            class
                .deadline
                .is_some_and(|left| left <= Duration::from_secs(15)),
            "{class:?}"
        );

        // A command without an explicit timeout runs on the node's session
        // timeout (300 s by default), and the class poll floor still bounds it.
        let default = remaining(&node.command_request_context(None));
        assert!(
            default
                .deadline
                .is_some_and(|left| left > Duration::from_secs(250)
                    && left <= GitDaemonSessionTimeout::DEFAULT.duration()),
            "{default:?}"
        );
        assert_eq!(default.polls, class.polls);

        // An explicit operator timeout is the command's ceiling, larger or
        // smaller than the class default.
        let long = GitDaemonSessionTimeout::try_new(Duration::from_mins(30)).unwrap();
        let explicit = remaining(&node.command_request_context(Some(long)));
        assert!(
            explicit
                .deadline
                .is_some_and(|left| left > Duration::from_secs(1700)),
            "{explicit:?}"
        );

        // Its twin: a deliberately tiny timeout expires, stops at the next
        // checkpoint with an attributed Deadline, and a real authority read
        // under it is refused rather than served.
        let tiny = GitDaemonSessionTimeout::try_new(Duration::from_millis(1)).unwrap();
        let expired = node.command_request_context(Some(tiny));
        std::thread::sleep(Duration::from_millis(20));
        assert!(matches!(
            checkpoint_pack_context(expired.authority()),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: Some(Exhaustion::Deadline)
            }
        ));
        assert!(
            node.runtime()
                .block_on(node.read_authority_head_in(&expired))
                .is_err()
        );
        // The permitted twin under the default policy reads the head.
        let live = node.command_request_context(None);
        assert!(
            node.runtime()
                .block_on(node.read_authority_head_in(&live))
                .is_ok()
        );
        drop((expired, live));
        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn a_serving_sessions_pack_runs_on_the_session_clock_with_transfer_floors() {
        let scratch = ScratchDirectory::new();
        // A Transfer class whose own deadline is already spent: the class
        // context stops at once, as the test above shows.
        let budgets = BudgetPolicy::finite_defaults()
            .with_class_limits(
                BudgetClass::Transfer,
                ClassLimits::finite(Duration::ZERO, 1_000, 1_000),
            )
            .expect("an already-empty transfer deadline remains a valid bounded policy");
        let (node, _) =
            OneNode::init(test_config(scratch.path().to_path_buf()).with_runtime_budgets(budgets))
                .expect("node initialization does not consume the transfer budget");
        let session = |seconds| {
            super::GitDaemonSessionDeadline::new(
                GitDaemonSessionTimeout::try_new(Duration::from_secs(seconds)).unwrap(),
                super::GitDaemonSessionWorkScaling::FLAT,
            )
        };

        // A live session's pack is bounded by the session, not the class.
        let long = node.session_pack_materialization_context(&session(1800));
        assert!(matches!(
            checkpoint_pack_context(&long),
            PackContextCheckpoint::Live
        ));
        let remaining = long
            .attached_native_cx()
            .expect("native context")
            .budget()
            .remaining(node.runtime.now());
        assert!(
            remaining
                .deadline
                .is_some_and(|left| left > Duration::from_secs(1700)),
            "{remaining:?}"
        );
        // The class poll quota still bounds it.
        assert!(remaining.polls.is_some_and(|polls| polls <= 1_000));

        // Its twin: a session that is already spent stops the pack at once.
        let spent = session(1);
        std::thread::sleep(Duration::from_millis(1_100));
        let expired = node.session_pack_materialization_context(&spent);
        assert!(matches!(
            checkpoint_pack_context(&expired),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: Some(Exhaustion::Deadline)
            }
        ));
        drop((long, expired));
        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn a_request_bounded_export_pack_runs_on_the_request_clock_with_transfer_floors() {
        let scratch = ScratchDirectory::new();
        // A Transfer class whose flat wall clock is already spent proves that
        // request-bounded export pack assembly inherits the request's clock
        // (such as `fg --timeout-secs <N> export`) while retaining Transfer's
        // poll quota floor.
        let budgets = BudgetPolicy::finite_defaults()
            .with_class_limits(
                BudgetClass::Transfer,
                ClassLimits::finite(Duration::ZERO, 1_000, 1_000),
            )
            .expect("an already-empty transfer deadline remains a valid bounded policy");
        let (node, _) =
            OneNode::init(test_config(scratch.path().to_path_buf()).with_runtime_budgets(budgets))
                .expect("node initialization does not consume the transfer budget");

        // A long operator command request overrides the flat Transfer wall clock
        // while keeping Transfer's poll quota floor, and a real export succeeds.
        let long_timeout = GitDaemonSessionTimeout::try_new(Duration::from_mins(30)).unwrap();
        let long_request = node.command_request_context(Some(long_timeout));
        let long_pack = node.pack_materialization_context_for_request(&long_request);
        assert!(matches!(
            checkpoint_pack_context(&long_pack),
            PackContextCheckpoint::Live
        ));
        let long_remaining = long_pack
            .attached_native_cx()
            .expect("native context")
            .budget()
            .remaining(node.runtime.now());
        assert!(
            long_remaining
                .deadline
                .is_some_and(|left| left > Duration::from_secs(1700)),
            "{long_remaining:?}"
        );
        assert!(long_remaining.polls.is_some_and(|polls| polls <= 1_000));
        assert!(
            node.runtime()
                .block_on(node.authority_selected_pack_payload_in(&long_request))
                .is_ok(),
            "a live command request exports even when the flat Transfer wall clock is zero"
        );

        // A shorter operator timeout also bounds the Transfer pack context.
        let short_timeout = GitDaemonSessionTimeout::try_new(Duration::from_secs(5)).unwrap();
        let short_request = node.command_request_context(Some(short_timeout));
        let short_pack = node.pack_materialization_context_for_request(&short_request);
        let short_remaining = short_pack
            .attached_native_cx()
            .expect("native context")
            .budget()
            .remaining(node.runtime.now());
        assert!(
            short_remaining
                .deadline
                .is_some_and(|left| left <= Duration::from_secs(5)),
            "{short_remaining:?}"
        );

        // Planted negatives: an expired or cancelled request stops the pack
        // context and refuses `authority_selected_pack_payload_in`.
        let tiny = GitDaemonSessionTimeout::try_new(Duration::from_millis(1)).unwrap();
        let expired_request = node.command_request_context(Some(tiny));
        std::thread::sleep(Duration::from_millis(20));
        let expired_pack = node.pack_materialization_context_for_request(&expired_request);
        assert!(matches!(
            checkpoint_pack_context(&expired_pack),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: Some(Exhaustion::Deadline)
            }
        ));
        // An expired clock already stops admission catch-up, before any pack
        // work, as a cancellation that does not name the clock by itself...
        let expired_admission = node.command_request_context(Some(tiny));
        std::thread::sleep(Duration::from_millis(20));
        let catch_up = node
            .runtime()
            .block_on(node.materialize_admission_in(&expired_admission))
            .err();
        assert!(
            matches!(
                catch_up,
                Some(
                    AdmissionMaterializationRefusal::Cancelled
                        | AdmissionMaterializationRefusal::Authority(
                            fgit_authority::AuthorityFailure::Ambiguous(
                                fgit_authority::AmbiguityReason::Timeout
                                    | fgit_authority::AmbiguityReason::Cancelled
                            )
                        )
                )
            ),
            "{catch_up:?}"
        );
        // ...so the export names the exhausted deadline, and `fg export` can
        // name its command clock (frankengit-oyq1).
        let expired = node
            .runtime()
            .block_on(node.authority_selected_pack_payload_in(&expired_request))
            .expect_err("an expired request refuses");
        assert!(
            matches!(
                expired,
                super::NodePackMaterializationRefusal::BudgetClassExhausted {
                    class: BudgetClass::Database,
                    dimension: Exhaustion::Deadline,
                    ..
                }
            ),
            "{expired:?}"
        );
        assert!(expired.ended_at_deadline(), "{expired}");

        // Which side sees the expired clock first depends on scheduling. When
        // FrankenSQLite's checkpoint bridge sees it first, it sets the local
        // cancellation flag, and the context then reports a stop without a
        // dimension. The export still names the deadline: the request's own
        // deadline has passed.
        let bridged_request = node.command_request_context(Some(tiny));
        std::thread::sleep(Duration::from_millis(20));
        assert!(bridged_request.authority().checkpoint().is_err());
        assert!(matches!(
            checkpoint_pack_context(bridged_request.authority()),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: None
            }
        ));
        let bridged = node
            .runtime()
            .block_on(node.authority_selected_pack_payload_in(&bridged_request))
            .expect_err("an expired request refuses");
        assert!(
            matches!(
                bridged,
                super::NodePackMaterializationRefusal::BudgetClassExhausted {
                    class: BudgetClass::Database,
                    dimension: Exhaustion::Deadline,
                    ..
                }
            ),
            "{bridged:?}"
        );

        // The same stop can reach export one level down: as the interrupted
        // step of an immutable batch, of a decision-history read or of a
        // delivery read, or as a cancellation-in-progress root. On the expired
        // request it names the deadline too. On a live request it is returned
        // unchanged, and so is an integrity, no-response or resource refusal
        // on the expired one.
        let timed_out = || {
            fgit_authority::AuthorityFailure::Ambiguous(fgit_authority::AmbiguityReason::Timeout)
        };
        let nested_stops = || {
            [
                AdmissionMaterializationRefusal::ImmutableBatch(
                    fgit_authority::ImmutableBatchFailure::Interrupted {
                        completed: 2,
                        source: timed_out(),
                    },
                ),
                AdmissionMaterializationRefusal::DecisionHistory(Box::new(
                    fgit_authority::OutcomeFailure::from(timed_out()),
                )),
                AdmissionMaterializationRefusal::Delivery(Box::new(
                    fgit_admission::AdmissionError::Authority(timed_out()),
                )),
                AdmissionMaterializationRefusal::CanonicalRoot(
                    fgit_types::RefusalCode::CancellationInProgress,
                ),
            ]
        };
        for stop in nested_stops() {
            assert!(super::admission_stopped_by_context(&stop), "{stop:?}");
            let refusal =
                super::selected_pack_admission_refusal(&expired_request, node.runtime.now(), stop);
            assert!(refusal.ended_at_deadline(), "{refusal:?}");
        }
        for stop in nested_stops() {
            let refusal =
                super::selected_pack_admission_refusal(&long_request, node.runtime.now(), stop);
            assert!(!refusal.ended_at_deadline(), "{refusal:?}");
        }
        for not_a_stop in [
            AdmissionMaterializationRefusal::DecisionHistory(Box::new(
                fgit_authority::OutcomeFailure::CheckpointRootMismatch,
            )),
            AdmissionMaterializationRefusal::Authority(
                fgit_authority::AuthorityFailure::Ambiguous(
                    fgit_authority::AmbiguityReason::NoResponse,
                ),
            ),
            // A throttled store is a resource refusal, not the clock.
            AdmissionMaterializationRefusal::Authority(fgit_authority::AuthorityFailure::Refused(
                fgit_authority::AuthorityRefusal::Throttled,
            )),
            AdmissionMaterializationRefusal::HeadAbsent,
        ] {
            assert!(
                !super::admission_stopped_by_context(&not_a_stop),
                "{not_a_stop:?}"
            );
            let refusal = super::selected_pack_admission_refusal(
                &expired_request,
                node.runtime.now(),
                not_a_stop,
            );
            assert!(!refusal.ended_at_deadline(), "{refusal:?}");
        }

        // A cancelled request is not a clock that ran out.
        let cancelled_request = node.command_request_context(Some(long_timeout));
        cancelled_request.authority().cancel();
        let cancelled_pack = node.pack_materialization_context_for_request(&cancelled_request);
        assert!(matches!(
            checkpoint_pack_context(&cancelled_pack),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: None
            }
        ));
        let cancelled = node
            .runtime()
            .block_on(node.authority_selected_pack_payload_in(&cancelled_request))
            .expect_err("a cancelled request refuses");
        assert!(!cancelled.ended_at_deadline(), "{cancelled:?}");

        drop((
            long_pack,
            long_request,
            short_pack,
            short_request,
            expired_pack,
            expired_request,
            expired_admission,
            bridged_request,
            cancelled_pack,
            cancelled_request,
        ));
        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn detached_pack_checkpoint_honours_local_cancellation() {
        let context = FsqliteCx::new();
        assert!(matches!(
            checkpoint_pack_context(&context),
            PackContextCheckpoint::Live
        ));

        context.cancel();
        assert!(matches!(
            checkpoint_pack_context(&context),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: None
            }
        ));
    }

    #[test]
    fn genesis_head_commits_to_the_canonical_empty_outcome_index() {
        let repository_id = RepositoryId::from_bytes([0x22; 16]);
        let ref_root = genesis_root(repository_id, b"fixed-genesis-refs");

        let head = genesis_head(
            repository_id,
            ref_root,
            genesis_root(repository_id, b"fixed-genesis-configuration"),
        )
        .expect("the canonical empty outcome index derives without input entries");

        assert_eq!(
            head.outcome_index_root,
            fgit_authority::outcome_index_root(&[])
                .expect("the authority empty-outcome derivation is defined"),
            "the live genesis head uses the authority-owned empty index commitment"
        );
    }

    fn distinct_tx_id() -> TxId {
        TxId::from_internal_object_id(InternalObjectId::new(
            fgit_codec::harness::algorithm(),
            TxId::DOMAIN_TAG,
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[0x9a; 32]).expect("fixed test digest has canonical length"),
        ))
        .expect("fixed transaction identity uses its own domain")
    }

    fn evidence_request(
        node: &OneNode,
    ) -> (AdmissionContext, TransactionRequest, TransactionFoldReport) {
        let context = AdmissionContext {
            head_key: node.head_key.clone(),
            tenant_id: node.tenant_id(),
            repository_id: node.repository_id(),
            principal_id: PrincipalId::from_bytes([0x44; 16]),
            idempotency_key: fgit_authority::IdempotencyKey::new(b"node-evidence".to_vec())
                .expect("fixed bounded authority idempotency key"),
            object_format: node.object_format,
        };
        let request = TransactionRequest {
            tx_id: distinct_tx_id(),
            tenant: context.tenant_id,
            repository: context.repository_id,
            principal: context.principal_id,
            schema: SchemaId::new(SchemaFamily::from_static("node-evidence"), 1, 0),
            idempotency_key: ModelIdempotencyKey::new(
                fgit_types::AsciiSlug::try_new("test", b"node-evidence-request")
                    .expect("fixed model idempotency key"),
            ),
            canonical_request_digest: digest_of(0x7a),
            statements: Vec::new(),
            promised_closure: BTreeSet::new(),
            atomic: true,
            durability: DurabilityProfile::CanonicalSource,
        };
        let fold = FoldReport {
            outcome: FoldOutcome::Folded(NetEffects::default()),
            mappings: Vec::new(),
        };
        (context, request, fold)
    }

    /// Materializes fixture ref intents through the production projection so
    /// the RCR names its staged canonical evidence bodies. Publication remains
    /// the caller's independently checked plan.
    pub fn stage_fixture_ref_record(
        node: &OneNode,
        authority_request: &NodeRequestContext,
        basis: &PublicationBasis,
        refs: &CanonicalRefState,
        closure: &PermittedObjectClosure,
    ) -> fgit_codec::RepositoryCommitRecord {
        let (context, _, _) = evidence_request(node);
        let semantic = fgit_authority::SemanticRequest::build(
            fgit_authority::RECEIVE_ADMISSION_SCHEMA,
            context.object_format,
            true,
            refs.refs()
                .iter()
                .map(|(name, oid)| fgit_authority::RefCommand {
                    name: name.clone(),
                    expected_old: fgit_authority::ExpectedOld::Absent,
                    proposed_new: fgit_authority::ProposedNew::Update(*oid),
                    force: false,
                })
                .collect(),
            Vec::new(),
            Vec::new(),
        )
        .expect("fixture ref commands have one canonical semantic request");
        let sealed = node
            .runtime()
            .block_on(fgit_authority::seal_request_async(
                &node.authority,
                authority_request.authority(),
                &fgit_authority::SealAttempt {
                    tenant_id: context.tenant_id,
                    repository_id: context.repository_id,
                    authenticated_principal_id: context.principal_id,
                    idempotency_key: context.idempotency_key.clone(),
                    request: semantic.clone(),
                },
            ))
            .expect("fixture transaction seal is retained before publication");
        let request = TransactionRequest {
            tx_id: sealed.tx_id(),
            tenant: context.tenant_id,
            repository: context.repository_id,
            principal: context.principal_id,
            schema: semantic.request_schema(),
            idempotency_key: ModelIdempotencyKey::new(fgit_types::AsciiSlug::from_static(
                "receive",
            )),
            canonical_request_digest: fgit_authority::canonical_request_digest(&semantic)
                .expect("fixture request digest derives from the actual commands"),
            statements: vec![fgit_reference::intent::Statement {
                intents: refs
                    .refs()
                    .iter()
                    .map(|(name, oid)| {
                        fgit_reference::intent::Intent::Ref(
                            fgit_reference::intent::RefIntent::Update {
                                name: name.clone(),
                                expected: fgit_reference::refs::ExpectedRefState::Absent,
                                new: *oid,
                                force: false,
                            },
                        )
                    })
                    .collect(),
                mismatch_policy: fgit_types::MismatchPolicy::TxnAbort,
            }],
            promised_closure: closure.objects().clone(),
            atomic: true,
            durability: DurabilityProfile::CanonicalSource,
        };
        let materialized = node
            .runtime()
            .block_on(node.materialize_admission_in(authority_request))
            .expect("the fixture's exact predecessor materializes");
        assert_eq!(materialized.basis(), basis);
        let projection = node
            .durable_admission_projection(&context)
            .expect("fixture context is bound to this node");
        let snapshot = node
            .runtime()
            .block_on(projection.snapshot_async(
                &node.authority,
                authority_request.authority(),
                basis,
                materialized.authenticated(),
            ))
            .expect("the production projection reloads the authenticated basis");
        let fold = fgit_txn::IntentEvaluator::new().evaluate(
            fgit_reference::effect::FoldBasis {
                refs: &snapshot.refs,
                forge_positions: &snapshot.forge_positions,
                retention: &snapshot.retention,
                outbox: &snapshot.outbox,
            },
            &request,
        );
        assert!(fold.effects().is_some(), "fixture ref intents must fold");
        let validated_closure = ValidatedClosure {
            objects: closure.objects().clone(),
            object_closure_root: permitted_object_closure_root(closure)
                .expect("fixture closure has its canonical commitment"),
        };
        let committed = node
            .runtime()
            .block_on(projection.materialize_commit_async(
                &node.authority,
                authority_request.authority(),
                basis,
                &request,
                &fold,
                &validated_closure,
            ))
            .expect("the actual ref fold and all of its evidence stage together");
        // The fold applies the fixture refs to the predecessor state, which
        // carries the repository's canonical HEAD target forward.
        let expected = match materialized.snapshot().head_target.clone() {
            Some(target) => CanonicalRefState::new_with_head_target(refs.refs().clone(), target)
                .expect("the predecessor HEAD target is a branch"),
            None => refs.clone(),
        };
        assert_eq!(
            committed.roots.ref_root,
            fgit_admission::ref_state_root(materialized.root_layout(), &expected)
                .expect("fixture ref root uses the selected layout"),
        );
        let expected_closure_root = if materialized
            .root_layout()
            .commits_authority_object_closure_merkle()
        {
            let mut combined = materialized.selected_closure().closure().objects().clone();
            combined.extend(closure.objects().iter().copied());
            fgit_admission::object_closure_root(
                materialized.root_layout(),
                &PermittedObjectClosure::new(combined),
            )
            .expect("cumulative layout-selected closure root derives from fixture closure")
        } else {
            validated_closure.object_closure_root
        };
        assert_eq!(committed.record.object_closure_root, expected_closure_root,);
        assert_eq!(
            committed.roots.forge_position_root,
            basis.body().forge_position_root,
        );
        assert_eq!(committed.roots.outbox_root, basis.body().outbox_root);
        committed.record
    }

    fn assert_published_evidence_body<Body>(
        node: &OneNode,
        request: &NodeRequestContext,
        namespace: &[u8],
        root: Digest,
    ) where
        Body: CanonicalBody,
    {
        let key = admission_immutable_key(namespace, node.repository_id(), root)
            .expect("published evidence key is bounded");
        let ImmutableRead::Present(frame) = node
            .runtime()
            .block_on(AsyncAuthorityStore::read_immutable(
                &node.authority,
                request.authority(),
                &key,
            ))
            .expect("published RCR evidence reads through durable authority")
        else {
            panic!("every evidence root named by the published RCR has a durable frame");
        };
        let body = decode_body::<Body>(&frame, fgit_codec::DecodeLimits::DEFAULT)
            .expect("published evidence frame decodes canonically");
        assert_eq!(
            evidence_root(&body).expect("decoded evidence re-identifies"),
            root,
            "the published RCR root is derived from the decoded authority frame"
        );
    }

    #[derive(Clone, Debug)]
    struct FixtureRepository {
        refs: Vec<AdvertisedRef>,
    }

    impl FixtureRepository {
        fn single_main_ref() -> Self {
            let limits = WireLimits::default();
            let oid = AnyGitOid::from_hex(
                GitObjectFormat::Sha1,
                "1111111111111111111111111111111111111111",
            )
            .expect("fixed SHA-1 object id");
            let reference =
                AdvertisedRef::new(oid, b"refs/heads/main", &limits).expect("fixed valid ref");
            Self {
                refs: vec![reference],
            }
        }
    }

    impl UploadPackRepository for FixtureRepository {
        fn object_format(&self) -> GitObjectFormat {
            GitObjectFormat::Sha1
        }

        fn advertised_refs(&self) -> &[AdvertisedRef] {
            &self.refs
        }

        fn contains_want(&self, oid: AnyGitOid) -> bool {
            self.refs.iter().any(|reference| reference.oid == oid)
        }

        fn is_common(&self, _oid: AnyGitOid) -> bool {
            false
        }
    }

    #[test]
    fn admission_snapshot_view_advertises_exact_canonical_refs_in_order() {
        let main = GitOid::from_hex(
            GitHashAlgorithm::Sha1,
            "1111111111111111111111111111111111111111",
        )
        .expect("fixed SHA-1 object id");
        let release = GitOid::from_hex(
            GitHashAlgorithm::Sha1,
            "2222222222222222222222222222222222222222",
        )
        .expect("fixed SHA-1 object id");
        let mut refs = BTreeMap::new();
        let main_ref = RefName::try_new(b"refs/heads/main").expect("fixed valid ref");
        refs.insert(main_ref.clone(), main);
        refs.insert(
            RefName::try_new(b"refs/tags/v1.0").expect("fixed valid ref"),
            release,
        );
        let snapshot = AdmissionSnapshot {
            refs,
            head_target: Some(main_ref),
            ..AdmissionSnapshot::default()
        };

        let repository = AdmissionUploadPackRepository::from_snapshot(
            &snapshot,
            GitHashAlgorithm::Sha1,
            &WireLimits::default(),
        )
        .expect("canonical SHA-1 snapshot becomes an upload-pack view");

        assert_eq!(
            repository
                .advertised_refs()
                .iter()
                .map(|reference| reference.name.as_slice())
                .collect::<Vec<_>>(),
            vec![
                b"HEAD".as_slice(),
                b"refs/heads/main".as_slice(),
                b"refs/tags/v1.0".as_slice(),
            ],
        );
        assert_eq!(
            repository.symref_target(b"HEAD"),
            Some(b"refs/heads/main".as_slice())
        );
        assert_eq!(repository.unborn_symref_target(), None);
        assert!(repository.contains_want(main));
        assert!(repository.is_common(release));
        assert!(
            !repository.contains_want(
                GitOid::from_hex(
                    GitHashAlgorithm::Sha1,
                    "3333333333333333333333333333333333333333",
                )
                .expect("fixed SHA-1 object id"),
            )
        );
    }

    #[test]
    fn admission_snapshot_view_emits_unborn_head_only_for_a_v2_unborn_request() {
        let default_branch =
            RefName::try_new(b"refs/heads/main").expect("fixed valid default branch");
        let snapshot = AdmissionSnapshot {
            head_target: Some(default_branch),
            ..AdmissionSnapshot::default()
        };
        let repository = AdmissionUploadPackRepository::from_snapshot(
            &snapshot,
            GitHashAlgorithm::Sha1,
            &WireLimits::default(),
        )
        .expect("an empty repository may have an unborn symbolic HEAD");

        assert_eq!(repository.advertised_refs(), []);
        assert_eq!(repository.symref_target(b"HEAD"), None);
        assert_eq!(
            repository.unborn_symref_target(),
            Some(b"refs/heads/main".as_slice())
        );

        let capabilities =
            Capabilities::parse_v1(b"ls-refs", &WireLimits::default()).expect("ls-refs exists");
        let mut machine = V2UploadPack::new(capabilities, WireLimits::default())
            .expect("v2 ls-refs machine constructs");
        machine
            .push_packet(&Packet::Data(b"command=ls-refs\n".to_vec()), &repository)
            .expect("ls-refs command is accepted");
        machine
            .push_packet(&Packet::Delimiter, &repository)
            .expect("ls-refs argument section opens");
        machine
            .push_packet(&Packet::Data(b"unborn\n".to_vec()), &repository)
            .expect("client asks for unborn HEAD state");
        let transition = machine
            .push_packet(&Packet::Flush, &repository)
            .expect("unborn ls-refs completes");

        assert_eq!(
            transition.output,
            vec![
                Packet::Data(b"unborn HEAD symref-target:refs/heads/main\n".to_vec()),
                Packet::Flush,
            ]
        );
        assert!(matches!(
            transition.events.as_slice(),
            [WireEvent::LsRefs { unborn: true, .. }]
        ));
    }

    #[test]
    fn admission_snapshot_view_serves_a_dangling_head_like_upstream() {
        // Upstream upload-pack serves a repository whose HEAD names a branch
        // that does not exist yet: no HEAD line, no `symref`, and protocol-v2
        // `unborn` metadata. Genesis fixes HEAD at refs/heads/main, so a
        // repository whose first branch is anything else is in this state.
        let main = RefName::try_new(b"refs/heads/main").expect("fixed valid branch");
        let topic = RefName::try_new(b"refs/heads/topic").expect("fixed valid branch");
        let oid = GitOid::from_hex(
            GitHashAlgorithm::Sha1,
            "1111111111111111111111111111111111111111",
        )
        .expect("fixed SHA-1 object id");
        let dangling = AdmissionSnapshot {
            refs: BTreeMap::from([(topic.clone(), oid)]),
            head_target: Some(main.clone()),
            ..AdmissionSnapshot::default()
        };
        let repository = AdmissionUploadPackRepository::from_snapshot(
            &dangling,
            GitHashAlgorithm::Sha1,
            &WireLimits::default(),
        )
        .expect("a dangling HEAD is served, not refused");
        let names = repository
            .advertised_refs()
            .iter()
            .map(|reference| reference.name.clone())
            .collect::<Vec<_>>();
        assert_eq!(names, vec![b"refs/heads/topic".to_vec()]);
        assert_eq!(repository.symref_target(b"HEAD"), None);
        assert_eq!(
            repository.unborn_symref_target(),
            Some(main.as_bytes()),
            "v2 ls-refs reports the dangling target as unborn"
        );

        // Twin: the same refs with HEAD naming the branch that exists.
        let resolving = AdmissionSnapshot {
            refs: BTreeMap::from([(topic.clone(), oid)]),
            head_target: Some(topic.clone()),
            ..AdmissionSnapshot::default()
        };
        let repository = AdmissionUploadPackRepository::from_snapshot(
            &resolving,
            GitHashAlgorithm::Sha1,
            &WireLimits::default(),
        )
        .expect("a resolving HEAD is served");
        assert_eq!(repository.advertised_refs()[0].name, b"HEAD".to_vec());
        assert_eq!(repository.symref_target(b"HEAD"), Some(topic.as_bytes()));
        assert_eq!(repository.unborn_symref_target(), None);
    }

    #[test]
    fn admission_snapshot_view_refuses_cross_domain_ref_targets() {
        let mut refs = BTreeMap::new();
        refs.insert(
            RefName::try_new(b"refs/heads/main").expect("fixed valid ref"),
            GitOid::from_hex(
                GitHashAlgorithm::Sha256,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            )
            .expect("fixed SHA-256 object id"),
        );
        let snapshot = AdmissionSnapshot {
            refs,
            ..AdmissionSnapshot::default()
        };

        let refusal = AdmissionUploadPackRepository::from_snapshot(
            &snapshot,
            GitHashAlgorithm::Sha1,
            &WireLimits::default(),
        )
        .expect_err("a mixed hash-domain advertisement is not Git-compatible");

        assert!(matches!(
            refusal,
            AdmissionUploadPackRefusal::ObjectFormatMismatch {
                expected: GitHashAlgorithm::Sha1,
                observed: GitHashAlgorithm::Sha256,
            }
        ));
    }

    #[test]
    fn admission_snapshot_view_checks_advertisement_bound_before_copying_refs() {
        let main = GitOid::from_hex(
            GitHashAlgorithm::Sha1,
            "1111111111111111111111111111111111111111",
        )
        .expect("fixed SHA-1 object id");
        let release = GitOid::from_hex(
            GitHashAlgorithm::Sha1,
            "2222222222222222222222222222222222222222",
        )
        .expect("fixed SHA-1 object id");
        let mut refs = BTreeMap::new();
        refs.insert(
            RefName::try_new(b"refs/heads/main").expect("fixed valid ref"),
            main,
        );
        refs.insert(
            RefName::try_new(b"refs/tags/v1.0").expect("fixed valid ref"),
            release,
        );
        let snapshot = AdmissionSnapshot {
            refs,
            ..AdmissionSnapshot::default()
        };
        let limits = WireLimits {
            max_advertised_refs: 1,
            ..WireLimits::default()
        };

        let refusal = AdmissionUploadPackRepository::from_snapshot(
            &snapshot,
            GitHashAlgorithm::Sha1,
            &limits,
        )
        .expect_err("the adapter must reject before allocating a second advertisement copy");

        assert!(matches!(
            refusal,
            AdmissionUploadPackRefusal::Wire(WireError::TooManyAdvertisedRefs { limit: 1 })
        ));
    }

    struct FixturePack {
        bytes: Option<Vec<u8>>,
    }

    impl PackPayloadSource for FixturePack {
        fn next_chunk(&mut self, maximum_chunk_bytes: usize) -> Result<Option<Vec<u8>>, WireError> {
            let Some(chunk) = self.bytes.take() else {
                return Ok(None);
            };
            if chunk.len() > maximum_chunk_bytes {
                return Err(WireError::PackChunkTooLarge {
                    observed: chunk.len(),
                    limit: maximum_chunk_bytes,
                });
            }
            Ok(Some(chunk))
        }
    }

    struct FragmentedReader {
        bytes: Vec<u8>,
        offset: usize,
        fragment_bytes: usize,
    }

    impl FragmentedReader {
        fn new(bytes: Vec<u8>, fragment_bytes: usize) -> Self {
            Self {
                bytes,
                offset: 0,
                fragment_bytes,
            }
        }
    }

    impl Read for FragmentedReader {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.offset == self.bytes.len() {
                return Ok(0);
            }
            let available = self.bytes.len() - self.offset;
            let length = available.min(self.fragment_bytes).min(buffer.len());
            buffer[..length].copy_from_slice(&self.bytes[self.offset..self.offset + length]);
            self.offset += length;
            Ok(length)
        }
    }

    fn daemon_greeting(payload: &[u8]) -> Vec<u8> {
        encode_packets(&[Packet::Data(payload.to_vec())], &WireLimits::default())
            .expect("fixed greeting encodes")
    }

    #[test]
    fn git_daemon_parser_accepts_a_v0_upload_pack_path() {
        let greeting = daemon_greeting(b"git-upload-pack /demo.git\0host=example.test\0");
        let request = parse_git_daemon_request(&greeting, WireLimits::default())
            .expect("v0 upload-pack greeting is accepted");

        assert_eq!(request.repository_path().as_bytes(), b"/demo.git");
    }

    #[test]
    fn git_daemon_parser_refuses_a_service_outside_the_served_set() {
        let greeting = daemon_greeting(b"git-upload-archive /demo.git\0host=example.test\0");

        assert!(matches!(
            parse_git_daemon_request(&greeting, WireLimits::default()),
            Err(GitDaemonTransportRefusal::UnsupportedService { .. })
        ));

        // The receive-pack grammar parses since the daemon push lane
        // (frankengit-hh37); an unconfigured node refuses it at the service
        // gate instead, pinned by the git_daemon_receive_transport suite.
        let receive = daemon_greeting(b"git-receive-pack /demo.git\0host=example.test\0");
        let request = parse_git_daemon_request(&receive, WireLimits::default())
            .expect("receive-pack is a served grammar");
        assert_eq!(request.service(), crate::GitDaemonService::ReceivePack);
    }

    #[test]
    fn git_daemon_parser_refuses_a_truncated_pkt_line() {
        assert!(matches!(
            parse_git_daemon_request(b"0033git-upload-pack /demo.git", WireLimits::default()),
            Err(GitDaemonTransportRefusal::Wire(
                WireError::TruncatedPacket { .. }
            ))
        ));
    }

    #[test]
    fn git_daemon_session_writes_advertisement_ack_then_raw_pack_after_done() {
        let repository = FixtureRepository::single_main_ref();
        let want = repository.refs[0].oid.to_string();
        let mut client_bytes = daemon_greeting(b"git-upload-pack /demo.git\0host=example.test\0");
        client_bytes.extend(
            encode_packets(
                &[
                    Packet::Data(format!("want {want}\n").into_bytes()),
                    Packet::Flush,
                    Packet::Data(b"done\n".to_vec()),
                ],
                &WireLimits::default(),
            )
            .expect("fixed upload-pack negotiation encodes"),
        );
        let mut reader = FragmentedReader::new(client_bytes, 3);
        let mut writer = Cursor::new(Vec::new());

        let outcome = serve_git_daemon_upload_pack(
            &mut reader,
            &mut writer,
            &repository,
            Capabilities::default(),
            WireLimits::default(),
            |request, pack_request| -> Result<FixturePack, Infallible> {
                assert_eq!(request.repository_path().as_bytes(), b"/demo.git");
                assert_eq!(pack_request.wants, vec![repository.refs[0].oid]);
                Ok(FixturePack {
                    bytes: Some(b"PACK\0fixture".to_vec()),
                })
            },
        )
        .expect("complete V0 negotiation emits the canonical-pack payload");
        let GitDaemonSessionOutcome::Pack(receipt) = outcome else {
            panic!("a non-empty repository must negotiate and emit a pack");
        };

        assert_eq!(receipt.request().repository_path().as_bytes(), b"/demo.git");
        assert_eq!(receipt.pack_request().wants, vec![repository.refs[0].oid]);
        let bytes = writer.into_inner();
        let pack_offset = bytes
            .windows(b"PACK".len())
            .position(|window| window == b"PACK")
            .expect("raw pack follows the upload-pack negotiation");
        assert_eq!(&bytes[pack_offset..], b"PACK\0fixture");
        assert_eq!(
            bytes[..pack_offset]
                .windows(b"NAK\n".len())
                .filter(|window| *window == b"NAK\n")
                .count(),
            1,
            "the want-phase flush emits the sole negotiated NAK before raw pack bytes; the final done transition delegates fgit-wire's non-duplicating Git 2.54 behavior"
        );
    }

    #[test]
    fn git_daemon_session_refuses_eof_before_done_without_constructing_a_pack() {
        let repository = FixtureRepository::single_main_ref();
        let mut reader = Cursor::new(daemon_greeting(b"git-upload-pack /demo.git\0"));
        let mut writer = Cursor::new(Vec::new());

        let result = serve_git_daemon_upload_pack(
            &mut reader,
            &mut writer,
            &repository,
            Capabilities::default(),
            WireLimits::default(),
            |_request, _pack_request| -> Result<FixturePack, Infallible> {
                panic!("a pack must not be constructed before a complete request")
            },
        );

        assert!(matches!(
            result,
            Err(GitDaemonServeError::Transport(
                GitDaemonTransportRefusal::IncompleteNegotiation
            ))
        ));
    }

    #[test]
    fn git_daemon_tcp_once_signals_eof_after_the_raw_pack_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener binds");
        let address = listener
            .local_addr()
            .expect("listener address is available");
        let repository = FixtureRepository::single_main_ref();
        let fixture_pack_worker = thread::spawn(move || {
            serve_git_daemon_tcp_once(
                &listener,
                &repository,
                Capabilities::default(),
                WireLimits::default(),
                GitDaemonSessionTimeout::DEFAULT,
                |_request, _pack_request| -> Result<FixturePack, Infallible> {
                    Ok(FixturePack {
                        bytes: Some(b"PACK\0tcp".to_vec()),
                    })
                },
            )
        });

        let mut client = TcpStream::connect(address).expect("loopback client connects");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("client read timeout configures");
        let want = "1111111111111111111111111111111111111111";
        let mut request = daemon_greeting(b"git-upload-pack /demo.git\0host=loopback\0");
        request.extend(
            encode_packets(
                &[
                    Packet::Data(format!("want {want}\n").into_bytes()),
                    Packet::Flush,
                    Packet::Data(b"done\n".to_vec()),
                ],
                &WireLimits::default(),
            )
            .expect("fixed TCP negotiation encodes"),
        );
        std::io::Write::write_all(&mut client, &request).expect("client request writes");
        client
            .shutdown(Shutdown::Write)
            .expect("client closes request half after done");

        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .expect("server response reaches write-half EOF");
        let outcome = fixture_pack_worker
            .join()
            .expect("server thread joins")
            .expect("server accepts the complete V0 request");
        let GitDaemonSessionOutcome::Pack(receipt) = outcome else {
            panic!("a non-empty repository must negotiate and emit a pack");
        };
        assert_eq!(receipt.request().repository_path().as_bytes(), b"/demo.git");
        assert!(response.ends_with(b"PACK\0tcp"));
    }

    #[test]
    fn one_node_serves_its_authenticated_empty_repository_without_a_fixture_pack() {
        let scratch = ScratchDirectory::new();
        let (node, _) = OneNode::init(test_config(scratch.path().to_path_buf()))
            .expect("node initializes a canonical empty repository");
        let repository_path = node.git_daemon_repository_path().as_bytes().to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener binds");
        let address = listener
            .local_addr()
            .expect("listener reports its bound loopback address");
        let empty_repository_worker = thread::spawn(move || {
            let served = node.serve_git_daemon_once_with_limits(&listener, WireLimits::default());
            let shutdown = node.shutdown();
            (served, shutdown)
        });

        let mut client = TcpStream::connect(address).expect("client connects to node listener");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("client read timeout configures");
        let greeting_payload = [
            b"git-upload-pack ".as_slice(),
            repository_path.as_slice(),
            b"\0host=loopback\0".as_slice(),
        ]
        .concat();
        let greeting = daemon_greeting(&greeting_payload);
        std::io::Write::write_all(&mut client, &greeting).expect("client greeting writes");
        client
            .shutdown(Shutdown::Write)
            .expect("client closes its greeting half");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .expect("empty repository advertisement reaches EOF");

        let (session_result, shutdown) = empty_repository_worker
            .join()
            .expect("node server thread joins");
        shutdown.expect("node drains and shuts down after the one session");
        let empty_repository_session =
            session_result.expect("empty canonical admission state serves");
        assert!(matches!(
            empty_repository_session,
            GitDaemonSessionOutcome::EmptyRepository(_)
        ));
        assert_eq!(
            empty_repository_session
                .request()
                .repository_path()
                .as_bytes(),
            repository_path
        );
        let mut expected = format!(
            "{:04x}",
            b"0000000000000000000000000000000000000000 capabilities^{}\0object-format=sha1 ofs-delta thin-pack allow-reachable-sha1-in-want shallow deepen-relative deepen-since deepen-not filter include-tag side-band-64k agent=frankengit-node\n"
                .len()
                + 4
        )
        .into_bytes();
        expected.extend_from_slice(
            b"0000000000000000000000000000000000000000 capabilities^{}\0object-format=sha1 ofs-delta thin-pack allow-reachable-sha1-in-want shallow deepen-relative deepen-since deepen-not filter include-tag side-band-64k agent=frankengit-node\n0000",
        );
        assert_eq!(
            response, expected,
            "the empty V0 advertisement carries Git's zero-identity capability pseudo-ref and no pack"
        );
    }

    #[test]
    fn git_daemon_capabilities_advertise_the_object_format_for_every_repository_format() {
        let limits = WireLimits::default();

        // SHA-1 carries its OWN object-format token, because pinned git-2.54.0
        // advertises one for every format. Measured, not assumed: the oracle
        // shows `object-format=sha1` on an empty --object-format=sha1 repository.
        let sha1 = git_daemon_capabilities(GitHashAlgorithm::Sha1, None);
        assert_eq!(
            sha1.as_slice(),
            b"object-format=sha1 ofs-delta thin-pack allow-reachable-sha1-in-want shallow deepen-relative deepen-since deepen-not filter include-tag side-band-64k agent=frankengit-node"
        );
        assert!(
            Capabilities::parse_v1(&sha1, &limits)
                .expect("the SHA-1 daemon capability list stays wire-valid")
                .contains(b"object-format"),
            "upstream advertises object-format for sha1 too; omitting it is a declared divergence, not a default",
        );

        // SHA-256 gains exactly one token, in Git's own spelling, and the bytes
        // are asserted through the parser the daemon actually feeds them to --
        // a string comparison alone would not prove they are wire-valid.
        let sha256 = git_daemon_capabilities(GitHashAlgorithm::Sha256, None);
        assert_eq!(
            sha256.as_slice(),
            b"object-format=sha256 ofs-delta thin-pack allow-reachable-sha1-in-want shallow deepen-relative deepen-since deepen-not filter include-tag side-band-64k agent=frankengit-node"
        );
        let parsed = Capabilities::parse_v1(&sha256, &limits)
            .expect("the SHA-256 daemon capability list is wire-valid");
        assert!(
            parsed.contains(b"object-format"),
            "without this capability a stock client keeps the SHA-1 default and cannot parse a 64-hex advertisement",
        );
        assert!(
            parsed.contains(b"agent"),
            "the object-format token must be added to the agent profile, not replace it",
        );

        let with_head = git_daemon_capabilities(GitHashAlgorithm::Sha1, Some(b"refs/heads/main"));
        assert_eq!(
            with_head.as_slice(),
            b"object-format=sha1 ofs-delta thin-pack symref=HEAD:refs/heads/main allow-reachable-sha1-in-want shallow deepen-relative deepen-since deepen-not filter include-tag side-band-64k agent=frankengit-node"
        );
        assert!(
            Capabilities::parse_v1(&with_head, &limits)
                .expect("the symbolic HEAD capability stays wire-valid")
                .contains(b"symref"),
            "a resolved canonical HEAD must reach the v0/v1 capability record",
        );
    }

    #[test]
    fn one_node_advertises_object_format_sha256_for_its_empty_sha256_repository() {
        let scratch = ScratchDirectory::new();
        let (node, _) = OneNode::init(
            test_config(scratch.path().to_path_buf()).with_object_format(GitHashAlgorithm::Sha256),
        )
        .expect("node initializes a canonical empty SHA-256 repository");
        let repository_path = node.git_daemon_repository_path().as_bytes().to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener binds");
        let address = listener
            .local_addr()
            .expect("listener reports its bound loopback address");
        let worker = thread::spawn(move || {
            let served = node.serve_git_daemon_once_with_limits(&listener, WireLimits::default());
            let shutdown = node.shutdown();
            (served, shutdown)
        });

        let mut client = TcpStream::connect(address).expect("client connects to node listener");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("client read timeout configures");
        let greeting_payload = [
            b"git-upload-pack ".as_slice(),
            repository_path.as_slice(),
            b"\0host=loopback\0".as_slice(),
        ]
        .concat();
        let greeting = daemon_greeting(&greeting_payload);
        std::io::Write::write_all(&mut client, &greeting).expect("client greeting writes");
        client
            .shutdown(Shutdown::Write)
            .expect("client closes its greeting half");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .expect("empty SHA-256 advertisement reaches EOF");

        let (session_result, shutdown) = worker.join().expect("node server thread joins");
        shutdown.expect("node drains and shuts down after the one session");
        let session = session_result.expect("empty canonical SHA-256 admission state serves");
        assert!(matches!(
            session,
            GitDaemonSessionOutcome::EmptyRepository(_)
        ));

        // The zero identity is 64 hex digits here, not 40, which is precisely
        // why the capability must be present: without it a stock client keeps
        // the SHA-1 domain and cannot parse this advertisement.
        let identity = "0".repeat(GitHashAlgorithm::Sha256.digest_len() * 2);
        let line = format!(
            "{identity} capabilities^{{}}\0object-format=sha256 ofs-delta thin-pack allow-reachable-sha1-in-want shallow deepen-relative deepen-since deepen-not filter include-tag side-band-64k agent=frankengit-node\n"
        );
        let mut expected = format!("{:04x}", line.len() + 4).into_bytes();
        expected.extend_from_slice(line.as_bytes());
        expected.extend_from_slice(b"0000");
        assert_eq!(
            response, expected,
            "the empty SHA-256 V0 advertisement must carry a 64-zero identity AND the object-format capability that lets a client select the domain",
        );
    }

    #[test]
    fn one_node_advertises_object_format_sha256_on_protocol_v1_as_well_as_v0() {
        let scratch = ScratchDirectory::new();
        let (node, _) = OneNode::init(
            test_config(scratch.path().to_path_buf()).with_object_format(GitHashAlgorithm::Sha256),
        )
        .expect("node initializes a canonical empty SHA-256 repository");
        let repository_path = node.git_daemon_repository_path().as_bytes().to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener binds");
        let address = listener
            .local_addr()
            .expect("listener reports its bound loopback address");
        let worker = thread::spawn(move || {
            let served = node.serve_git_daemon_once_with_limits(&listener, WireLimits::default());
            let shutdown = node.shutdown();
            (served, shutdown)
        });

        let mut client = TcpStream::connect(address).expect("client connects to node listener");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("client read timeout configures");
        // The only difference from the V0 twin: the greeting names protocol v1,
        // which adds a prelude packet. The capability list is derived once from
        // the repository object format and handed to both versions unchanged,
        // so this pins that the version selection cannot drop it.
        let greeting_payload = [
            b"git-upload-pack ".as_slice(),
            repository_path.as_slice(),
            b"\0host=loopback\0version=1\0".as_slice(),
        ]
        .concat();
        let greeting = daemon_greeting(&greeting_payload);
        std::io::Write::write_all(&mut client, &greeting).expect("client greeting writes");
        client
            .shutdown(Shutdown::Write)
            .expect("client closes its greeting half");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .expect("empty SHA-256 V1 advertisement reaches EOF");

        let (session_result, shutdown) = worker.join().expect("node server thread joins");
        shutdown.expect("node drains and shuts down after the one session");
        let session = session_result.expect("empty canonical SHA-256 admission state serves");
        assert!(matches!(
            session,
            GitDaemonSessionOutcome::EmptyRepository(_)
        ));

        let identity = "0".repeat(GitHashAlgorithm::Sha256.digest_len() * 2);
        let advertisement = format!(
            "{identity} capabilities^{{}}\0object-format=sha256 ofs-delta thin-pack allow-reachable-sha1-in-want shallow deepen-relative deepen-since deepen-not filter include-tag side-band-64k agent=frankengit-node\n"
        );
        let packet = |payload: &str| {
            let mut out = format!("{:04x}", payload.len() + 4).into_bytes();
            out.extend_from_slice(payload.as_bytes());
            out
        };
        let mut expected = packet("version 1\n");
        expected.extend_from_slice(&packet(&advertisement));
        expected.extend_from_slice(b"0000");
        assert_eq!(
            response, expected,
            "protocol v1 adds its prelude and must still carry object-format=sha256",
        );
    }

    /// Publishes one real ref into a SHA-256 node through the owned import and
    /// authority APIs, so the non-empty advertisement below is produced by the
    /// node's own admission path rather than by hand-built state. The object id
    /// is whatever `put_git_object` derives under the node's configured format,
    /// which is what makes this a SHA-256 advertisement rather than a fixture
    /// asserting its own input.
    fn sha256_node_with_one_published_ref(scratch: &ScratchDirectory) -> (OneNode, String) {
        let (node, _) = OneNode::init(
            test_config(scratch.path().to_path_buf()).with_object_format(GitHashAlgorithm::Sha256),
        )
        .expect("node initializes a canonical empty SHA-256 repository");
        let authority_request = node.request_context();
        let stored = node
            .put_git_object(
                ObjectType::Blob,
                b"fg058 sha256 advertisement subject".to_vec(),
            )
            .expect("the node places a verified native object in its configured format");
        let objects = BTreeSet::from([stored.identity()]);
        let closure = ValidatedClosure {
            object_closure_root: permitted_object_closure_root(&PermittedObjectClosure::new(
                objects.clone(),
            ))
            .expect("the import closure root derives"),
            objects,
        };
        let absent = AnyGitOid::from_hex(GitObjectFormat::Sha256, &"0".repeat(64))
            .expect("the SHA-256 absent-ref sentinel parses");
        let updates = [SourceRefUpdate {
            old: absent,
            new: stored.identity(),
            ref_name: b"refs/heads/sha256-main".to_vec(),
        }];
        let receipt = SourceImportReceipt {
            object_format: GitObjectFormat::Sha256,
            object_count: 1,
            delete_only: false,
            origin: SourceImportOrigin::LocalGitDirectory,
        };
        let validated = validate_source_import(&updates, &receipt, closure)
            .expect("a covering SHA-256 source-import closure is admissible");
        let (context, _, _) = evidence_request(&node);
        node.runtime()
            .block_on(node.admit_validated_source_import_durable_in(
                &authority_request,
                &context,
                &validated,
                AdmissionLimits::default(),
            ))
            .expect("the node publishes the SHA-256 source-import RCR");
        let identity = stored.identity().to_string();
        (node, identity)
    }

    /// Serves exactly one git-daemon session and returns the bytes the client
    /// saw. The session outcome is deliberately not asserted here: a client that
    /// closes after the greeting leaves a NON-EMPTY negotiation incomplete, and
    /// these tests are about the advertisement that was already written.
    fn read_one_daemon_advertisement(node: OneNode, greeting_tail: &[u8]) -> Vec<u8> {
        let repository_path = node.git_daemon_repository_path().as_bytes().to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener binds");
        let address = listener
            .local_addr()
            .expect("listener reports its bound loopback address");
        let worker = thread::spawn(move || {
            let served = node.serve_git_daemon_once_with_limits(&listener, WireLimits::default());
            let shutdown = node.shutdown();
            (served, shutdown)
        });
        let mut client = TcpStream::connect(address).expect("client connects to node listener");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("client read timeout configures");
        let greeting_payload = [
            b"git-upload-pack ".as_slice(),
            repository_path.as_slice(),
            greeting_tail,
        ]
        .concat();
        let greeting = daemon_greeting(&greeting_payload);
        std::io::Write::write_all(&mut client, &greeting).expect("client greeting writes");
        client
            .shutdown(Shutdown::Write)
            .expect("client closes its greeting half");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .expect("the advertisement reaches EOF");
        let (_served, shutdown) = worker.join().expect("node server thread joins");
        shutdown.expect("node drains and shuts down after the one session");
        response
    }

    fn packet(payload: &str) -> Vec<u8> {
        let mut out = format!("{:04x}", payload.len() + 4).into_bytes();
        out.extend_from_slice(payload.as_bytes());
        out
    }

    #[test]
    fn one_node_advertises_object_format_sha256_for_a_non_empty_sha256_repository() {
        let scratch = ScratchDirectory::new();
        let (node, identity) = sha256_node_with_one_published_ref(&scratch);
        assert_eq!(
            identity.len(),
            GitHashAlgorithm::Sha256.digest_len() * 2,
            "the published ref must carry a 64-hex SHA-256 identity, which is the whole reason a client needs the capability",
        );

        let response = read_one_daemon_advertisement(node, b"\0host=loopback\0");

        let mut expected = packet(&format!(
            "{identity} refs/heads/sha256-main\0object-format=sha256 ofs-delta thin-pack allow-reachable-sha1-in-want shallow deepen-relative deepen-since deepen-not filter include-tag side-band-64k agent=frankengit-node\n"
        ));
        expected.extend_from_slice(b"0000");
        assert_eq!(
            response, expected,
            "a non-empty SHA-256 v0 advertisement must carry the real 64-hex ref AND object-format=sha256",
        );
    }

    #[test]
    fn one_node_advertises_object_format_sha256_for_a_non_empty_repository_on_protocol_v1() {
        let scratch = ScratchDirectory::new();
        let (node, identity) = sha256_node_with_one_published_ref(&scratch);

        let response = read_one_daemon_advertisement(node, b"\0host=loopback\0version=1\0");

        let mut expected = packet("version 1\n");
        expected.extend_from_slice(&packet(&format!(
            "{identity} refs/heads/sha256-main\0object-format=sha256 ofs-delta thin-pack allow-reachable-sha1-in-want shallow deepen-relative deepen-since deepen-not filter include-tag side-band-64k agent=frankengit-node\n"
        )));
        expected.extend_from_slice(b"0000");
        assert_eq!(
            response, expected,
            "protocol v1 on a non-empty SHA-256 repository must carry its prelude, the real ref, and object-format=sha256",
        );
    }

    #[test]
    fn one_node_refuses_a_different_daemon_path_before_authority_materialization() {
        let scratch = ScratchDirectory::new();
        let (node, _) = OneNode::init(test_config(scratch.path().to_path_buf()))
            .expect("node initializes a canonical empty repository");
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener binds");
        let address = listener
            .local_addr()
            .expect("listener reports its bound loopback address");
        let server = thread::spawn(move || {
            let served = node.serve_git_daemon_once_with_limits(&listener, WireLimits::default());
            let shutdown = node.shutdown();
            (served, shutdown)
        });

        let mut client = TcpStream::connect(address).expect("client connects to node listener");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("client read timeout configures");
        let greeting = daemon_greeting(b"git-upload-pack /other.git\0host=loopback\0");
        std::io::Write::write_all(&mut client, &greeting).expect("client greeting writes");
        client
            .shutdown(Shutdown::Write)
            .expect("client closes its greeting half");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .expect("rejected session reaches EOF");

        let (path_rejection, shutdown) = server.join().expect("node server thread joins");
        shutdown.expect("node drains and shuts down after rejecting the session");
        assert!(matches!(
            path_rejection,
            Err(NodeGitDaemonServeRefusal::RepositoryPathMismatch)
        ));
        assert!(response.is_empty(), "no repository state is advertised");
    }

    #[test]
    fn clean_restart_uses_the_same_durable_authority_head() {
        let scratch = ScratchDirectory::new();
        let config = test_config(scratch.path().to_path_buf());

        let (first, first_init) = OneNode::init(config.clone()).expect("first node opens");
        assert_eq!(first_init, NodeInitialization::Created);
        let first_request = first.request_context();
        let first_head = first
            .runtime()
            .block_on(first.read_authority_head_in(&first_request))
            .expect("first head reads");
        assert!(matches!(&first_head, HeadRead::Present(_)));
        first.shutdown().expect("first node closes cleanly");

        let (second, second_init) = OneNode::init(config).expect("reopened node opens");
        assert_eq!(second_init, NodeInitialization::IdenticalRetry);
        let second_request = second.request_context();
        let second_head = second
            .runtime()
            .block_on(second.read_authority_head_in(&second_request))
            .expect("reopened head reads");
        assert_eq!(second_head, first_head);
        second.shutdown().expect("reopened node closes cleanly");
    }

    #[test]
    fn open_existing_accepts_the_current_incarnation_and_refuses_a_stale_twin() {
        let scratch = ScratchDirectory::new();
        let stale = RepositoryIncarnationId::from_bytes([0x5A; 16]);
        let config = test_config(scratch.path().to_path_buf());

        let (created, _) = OneNode::init(config.clone())
            .expect("a creation stages the current incarnation configuration");
        let current = created.repository_incarnation_id();
        assert_eq!(created.repository_incarnation_id(), current);
        assert_ne!(
            object_namespace(created.repository_id(), current),
            object_namespace(created.repository_id(), stale),
            "object location records are scoped by both repository and incarnation"
        );
        created.shutdown().expect("creator node closes cleanly");

        let permitted =
            OneNode::open_existing(config.clone()).expect("the matching current incarnation opens");
        assert_eq!(permitted.repository_incarnation_id(), current);
        permitted.shutdown().expect("permitted node closes cleanly");

        assert!(
            matches!(
                OneNode::open_existing(config.with_expected_repository_incarnation(stale)),
                Err(NodeRefusal::RepositoryIncarnationMismatch {
                    expected,
                    observed,
                }) if expected == stale && observed == current
            ),
            "a stale location must fail before the node can serve its object namespace"
        );
    }

    #[test]
    fn durable_admission_materialization_is_head_bound_and_never_sync_stages() {
        let scratch = ScratchDirectory::new();
        let config = test_config(scratch.path().to_path_buf());
        let (node, _) = OneNode::init(config).expect("node initializes canonical empty refs first");
        let request = node.request_context();

        let materialized = node
            .runtime()
            .block_on(node.materialize_admission_in(&request))
            .expect("authority-selected empty ref frame materializes");
        assert!(materialized.snapshot().refs.is_empty());
        let is_live = || false;
        let exact = node
            .runtime()
            .block_on(node.admission_materializer.materialize_exact_in(
                &node.authority,
                request.authority(),
                node.repository_id(),
                materialized.basis(),
                materialized.authenticated(),
                &is_live,
            ))
            .expect("the supplied authenticated basis materializes without rereading the head");
        assert_eq!(
            exact.snapshot(),
            materialized.snapshot(),
            "exact-basis materialization must reproduce the same immutable snapshot"
        );
        assert_eq!(
            CanonicalAdmissionStore::resolve_ref_state(
                &node.admission_materializer,
                materialized.basis().body().ref_root,
            )
            .expect("only the materialized authority root resolves"),
            genesis_ref_state().expect("genesis ref state is well formed")
        );
        assert_eq!(
            CanonicalAdmissionStore::stage_ref_state(
                &node.admission_materializer,
                materialized.basis().body().ref_root,
                CanonicalRefState::default(),
            ),
            Err(RefusalCode::DurabilityProfileUnavailable),
            "the synchronous trait cannot claim durable staging"
        );

        let projection_snapshot = AdmissionSnapshotProjection::snapshot(
            &node.admission_materializer,
            materialized.basis(),
            materialized.authenticated(),
        )
        .expect("the exact authenticated basis resolves");
        assert_eq!(projection_snapshot, *materialized.snapshot());
        let (context, evidence_request, fold) = evidence_request(&node);
        let async_projection = node
            .durable_admission_projection(&context)
            .expect("one node owns the durable evidence projection for its authority slot");
        let mut wrong_tenant = context.clone();
        wrong_tenant.tenant_id = TenantId::from_bytes([0x99; 16]);
        assert!(matches!(
            node.durable_admission_projection(&wrong_tenant),
            Err(AdmissionError::AsyncProjectionUnavailable(
                RefusalCode::EvidenceInvalid
            ))
        ));
        let async_snapshot = node
            .runtime()
            .block_on(AsyncAdmissionProjection::snapshot_async(
                &async_projection,
                &node.authority,
                request.authority(),
                materialized.basis(),
                materialized.authenticated(),
            ))
            .expect("the async-only projection reloads the driver-selected basis");
        assert_eq!(async_snapshot, *materialized.snapshot());
        let empty_closure = PermittedObjectClosure::default();
        let validated_closure = ValidatedClosure {
            object_closure_root: permitted_object_closure_root(&empty_closure)
                .expect("empty closure root derives"),
            objects: BTreeSet::new(),
        };
        let committing = node
            .runtime()
            .block_on(AsyncAdmissionProjection::materialize_commit_async(
                &async_projection,
                &node.authority,
                request.authority(),
                materialized.basis(),
                &evidence_request,
                &fold,
                &validated_closure,
            ))
            .expect("the fold-bound projection stages and quotes real decision evidence");
        let committed_evidence = CommitEvidence {
            principal_snapshot_id: committing.record.principal_snapshot_id,
            forge_event_batch_root: committing.record.forge_event_batch_root,
            policy_decision_root: committing.record.policy_decision_root,
            invariant_evidence_root: committing.record.invariant_evidence_root,
            outbox_effect_root: committing.record.outbox_effect_root,
            retention_delta_root: committing.record.retention_delta_root,
        };
        let rederived = node
            .runtime()
            .block_on(node.admission_materializer.read_decision_evidence_in(
                &node.authority,
                request.authority(),
                context.clone(),
                materialized.basis(),
                &evidence_request,
                &fold,
                committed_evidence,
                &is_live,
            ))
            .expect("the evidence quoted by the proposed RCR re-derives from durable frames");
        assert_eq!(
            rederived
                .commit_evidence(materialized.basis(), &evidence_request, &fold)
                .expect("re-derived provider remains bound to the exact fold"),
            committed_evidence
        );
        let refusal_tx_id = distinct_tx_id();
        let refusal = node
            .runtime()
            .block_on(AsyncAdmissionProjection::materialize_refusal_async(
                &async_projection,
                &node.authority,
                request.authority(),
                materialized.basis(),
                refusal_tx_id,
                RefusalCode::ExpectedOldRefMismatch,
            ))
            .expect("the production projection stages canonical refusal evidence");
        drop(async_projection);
        let expected_refusal = RefusalEvidenceBodies::derive_with_authentication(
            &context,
            materialized.basis(),
            refusal_tx_id,
            RefusalCode::ExpectedOldRefMismatch,
            AdmissionAuthentication::OperatorAssertion,
        )
        .expect("fixed terminal refusal has canonical evidence");
        assert_eq!(
            refusal.policy_epoch,
            materialized.basis().body().policy_epoch
        );
        assert_eq!(refusal.detail, DURABLE_REFUSAL_EVIDENCE_DETAIL);
        assert_eq!(
            refusal.evidence_root,
            evidence_root(expected_refusal.refusal_evidence())
                .expect("expected refusal evidence root derives"),
            "the terminal materialization quotes the root of its canonical body"
        );
        let refusal_key = admission_immutable_key(
            ADMISSION_REFUSAL_EVIDENCE_KEY_PREFIX,
            node.repository_id(),
            refusal.evidence_root,
        )
        .expect("fixed refusal evidence key is bounded");
        let ImmutableRead::Present(refusal_frame) = node
            .runtime()
            .block_on(AsyncAuthorityStore::read_immutable(
                &node.authority,
                request.authority(),
                &refusal_key,
            ))
            .expect("staged refusal evidence reads through durable authority")
        else {
            panic!("successful refusal materialization created an immutable evidence frame");
        };
        assert_eq!(
            decode_body::<RefusalEvidence>(&refusal_frame, fgit_codec::DecodeLimits::DEFAULT)
                .expect("durable refusal evidence frame decodes"),
            expected_refusal.refusal_evidence().clone(),
            "the stored body exactly re-derives the root quoted by the terminal refusal"
        );

        let closure = PermittedObjectClosure::default();
        let closure_root = node
            .runtime()
            .block_on(
                node.admission_materializer
                    .stage_permitted_object_closure_in(
                        &node.authority,
                        request.authority(),
                        node.repository_id(),
                        closure.clone(),
                    ),
            )
            .expect("closure frame stages through durable authority");
        let closure_key = admission_immutable_key(
            ADMISSION_CLOSURE_KEY_PREFIX,
            node.repository_id(),
            closure_root,
        )
        .expect("fixed closure key is bounded");
        let ImmutableRead::Present(closure_frame) = node
            .runtime()
            .block_on(AsyncAuthorityStore::read_immutable(
                &node.authority,
                request.authority(),
                &closure_key,
            ))
            .expect("staged closure reads through durable authority")
        else {
            panic!("successful closure staging created an immutable frame");
        };
        assert_eq!(
            decode_body::<PermittedObjectClosure>(
                &closure_frame,
                fgit_codec::DecodeLimits::DEFAULT
            )
            .expect("durable closure frame decodes"),
            closure
        );
        assert_eq!(
            CanonicalAdmissionStore::resolve_permitted_object_closure(
                &node.admission_materializer,
                closure_root,
            )
            .expect("the empty genesis rule selects only its canonical empty closure"),
            closure,
            "a matching staged root resolves only because the authenticated head is empty genesis"
        );

        let mut other_body = materialized.basis().body().clone();
        other_body.configuration_root = genesis_root(node.repository_id(), b"different-policy");
        let other_id = body_id(&CryptoBodyIdentity, &other_body)
            .map_err(|_| ())
            .and_then(|identity| {
                RepositoryAuthorityHeadId::from_internal_object_id(identity).map_err(|_| ())
            })
            .expect("fixed alternate test body identifies");
        let other_basis = PublicationBasis::new(other_id, other_body);
        assert!(
            matches!(
                node.runtime()
                    .block_on(node.admission_materializer.materialize_exact_in(
                        &node.authority,
                        request.authority(),
                        node.repository_id(),
                        &other_basis,
                        materialized.authenticated(),
                        &is_live,
                    )),
                Err(AdmissionMaterializationRefusal::ExactBasisMismatch)
            ),
            "an async replan must never load a frame under a basis different from its authenticated receipt"
        );
        assert_eq!(
            AdmissionSnapshotProjection::snapshot(
                &node.admission_materializer,
                &other_basis,
                materialized.authenticated(),
            ),
            Err(RefusalCode::AuthorityReceiptStale),
            "a cache entry never answers for a different basis"
        );
        assert_eq!(
            CanonicalAdmissionStore::resolve_ref_state(
                &node.admission_materializer,
                materialized.basis().body().ref_root,
            ),
            Err(RefusalCode::EvidenceMissing),
            "a mismatched authenticated basis discards the derived cache view"
        );

        let upload_pack = node
            .runtime()
            .block_on(
                node.durable_admission_upload_pack_repository_in(&request, &WireLimits::default()),
            )
            .expect("first-clone view comes from durable admission materialization");
        assert_eq!(upload_pack.advertised_refs(), []);
        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn durable_async_projection_never_uses_a_synchronous_runtime_bridge() {
        let source = include_str!("lib.rs");
        let marker = "impl AsyncAdmissionProjection<FsqliteAuthorityStore> for DurableAsyncAdmissionProjection<'_> {";
        let (_, projection_and_rest) = source
            .split_once(marker)
            .expect("the durable async projection implementation remains present");
        let (projection, _) = projection_and_rest
            .split_once("\nfn async_projection_unavailable")
            .expect("the durable async projection has its explicit refusal mapper boundary");
        assert!(
            projection.contains(".await"),
            "the durable projection reaches authority staging through its asynchronous contract"
        );
        assert!(
            !projection.contains("block_on"),
            "a projection must not hide a synchronous runtime bridge inside async admission"
        );
    }

    #[test]
    fn node_owned_projection_publishes_source_receive_and_refusal_rcrs_with_rederivable_evidence() {
        let scratch = ScratchDirectory::new();
        let (node, _) = OneNode::init(test_config(scratch.path().to_path_buf()))
            .expect("node initializes the canonical empty repository");
        let authority_request = node.request_context();
        let stored = node
            .put_git_object(ObjectType::Blob, b"source-import evidence object".to_vec())
            .expect("the import path places its verified native object first");
        let objects = BTreeSet::from([stored.identity()]);
        let closure = ValidatedClosure {
            object_closure_root: permitted_object_closure_root(&PermittedObjectClosure::new(
                objects.clone(),
            ))
            .expect("the import closure root derives"),
            objects,
        };
        let zero = AnyGitOid::from_hex(
            GitObjectFormat::Sha1,
            "0000000000000000000000000000000000000000",
        )
        .expect("the SHA-1 absent-ref sentinel parses");
        let updates = [SourceRefUpdate {
            old: zero,
            new: stored.identity(),
            ref_name: b"refs/heads/evidence".to_vec(),
        }];
        let receipt = SourceImportReceipt {
            object_format: GitObjectFormat::Sha1,
            object_count: 1,
            delete_only: false,
            origin: SourceImportOrigin::LocalGitDirectory,
        };
        let validated = validate_source_import(&updates, &receipt, closure.clone())
            .expect("a covering source-import closure is admissible");
        let (context, _, _) = evidence_request(&node);
        let admission = node
            .runtime()
            .block_on(node.admit_validated_source_import_durable_in(
                &authority_request,
                &context,
                &validated,
                AdmissionLimits::default(),
            ))
            .expect("the node-owned projection publishes the source-import RCR");
        assert_eq!(
            admission.commands.len(),
            1,
            "the one imported ref receives one authenticated terminal outcome"
        );

        let HeadRead::Present(head) = node
            .runtime()
            .block_on(node.read_authority_head_in(&authority_request))
            .expect("published successor head reads")
        else {
            panic!("the admitted source import advances the repository head");
        };
        let successor: RepositoryAuthorityHeadBody =
            decode_body(head.body(), fgit_codec::DecodeLimits::DEFAULT)
                .expect("published successor head decodes");
        // Import publishes refs only; genesis's unborn HEAD target carries over.
        let expected_source_refs = CanonicalRefState::new_with_head_target(
            BTreeMap::from([(
                RefName::try_new(b"refs/heads/evidence").expect("fixed source-import ref is valid"),
                stored.identity(),
            )]),
            RefName::try_new(GENESIS_HEAD_TARGET).expect("genesis HEAD target is valid"),
        )
        .expect("genesis HEAD target is a branch");
        assert_eq!(
            successor.ref_root,
            canonical_ref_state_root(&expected_source_refs)
                .expect("the imported ref state has one canonical root"),
            "the authority head carries the source-import successor ref root rather than a staged hint"
        );
        let batch_id = successor
            .decision_tail_id
            .expect("the successor head names its committed decision batch");
        let batch = node
            .runtime()
            .block_on(read_decision_batch_body_async(
                &node.authority,
                authority_request.authority(),
                batch_id,
            ))
            .expect("the published decision batch reads through authority");
        let [record] = batch.committed_rcrs.as_slice() else {
            panic!("the one admitted import publishes exactly one RCR");
        };
        let principal_identity = record.principal_snapshot_id.as_internal_object_id();
        let principal_snapshot_root =
            Digest::new(principal_identity.algorithm(), *principal_identity.digest());
        let principal_snapshot = node
            .runtime()
            .block_on(read_principal_snapshot_in(
                &node.authority,
                authority_request.authority(),
                node.repository_id,
                principal_snapshot_root,
                &|| false,
            ))
            .expect("the published principal snapshot is canonical and matches its root");
        assert_eq!(
            principal_snapshot.authentication(),
            Some(AdmissionAuthentication::OperatorAssertion),
        );
        assert_published_evidence_body::<EvaluatedPolicyDecisionEvidence>(
            &node,
            &authority_request,
            ADMISSION_POLICY_DECISION_KEY_PREFIX,
            record.policy_decision_root,
        );
        assert_published_evidence_body::<InvariantEvidence>(
            &node,
            &authority_request,
            ADMISSION_INVARIANT_EVIDENCE_KEY_PREFIX,
            record.invariant_evidence_root,
        );
        assert_published_evidence_body::<ForgeEventBatch>(
            &node,
            &authority_request,
            ADMISSION_FORGE_EVENT_BATCH_KEY_PREFIX,
            record.forge_event_batch_root,
        );
        assert_published_evidence_body::<OutboxEffectBatch>(
            &node,
            &authority_request,
            ADMISSION_OUTBOX_EFFECT_BATCH_KEY_PREFIX,
            record.outbox_effect_root,
        );
        assert_published_evidence_body::<RetentionDelta>(
            &node,
            &authority_request,
            ADMISSION_RETENTION_DELTA_KEY_PREFIX,
            record.retention_delta_root,
        );

        let stale_old = AnyGitOid::from_hex(
            GitObjectFormat::Sha1,
            "1111111111111111111111111111111111111111",
        )
        .expect("fixed stale expected-old OID parses");
        let stale_updates = [SourceRefUpdate {
            old: stale_old,
            new: stored.identity(),
            ref_name: b"refs/heads/evidence".to_vec(),
        }];
        let stale_validated = validate_source_import(&stale_updates, &receipt, closure)
            .expect("a complete stale source import remains structurally admissible");
        let mut stale_context = context.clone();
        stale_context.idempotency_key =
            fgit_authority::IdempotencyKey::new(b"node-evidence-stale".to_vec())
                .expect("the stale import has its own bounded idempotency key");
        let basis_before_refusal = node
            .runtime()
            .block_on(node.materialize_admission_in(&authority_request))
            .expect("the current source-import basis materializes before refusal publication");
        let refusal = node
            .runtime()
            .block_on(node.admit_validated_source_import_durable_in(
                &authority_request,
                &stale_context,
                &stale_validated,
                AdmissionLimits::default(),
            ))
            .expect("the durable source-import surface publishes a terminal refusal");
        assert_eq!(refusal.commands.len(), 1);
        let refusal_command = refusal.commands[0];
        let DecisionOutcome::Refused {
            code: RefusalCode::ExpectedOldRefMismatch,
            ..
        } = refusal_command.terminal.outcome
        else {
            panic!("the stale expected-old assertion receives its authenticated terminal refusal");
        };
        let expected_refusal = RefusalEvidenceBodies::derive_with_authentication(
            &stale_context,
            basis_before_refusal.basis(),
            refusal_command.tx_id,
            RefusalCode::ExpectedOldRefMismatch,
            AdmissionAuthentication::OperatorAssertion,
        )
        .expect("the terminal refusal derives its basis-bound evidence");
        assert_published_evidence_body::<RefusalEvidence>(
            &node,
            &authority_request,
            ADMISSION_REFUSAL_EVIDENCE_KEY_PREFIX,
            evidence_root(expected_refusal.refusal_evidence())
                .expect("the staged refusal evidence root derives"),
        );

        struct DeleteOnlyValidator {
            closure: ValidatedClosure,
        }

        impl QuarantineValidator for DeleteOnlyValidator {
            fn validate(
                &self,
                _request: &ReceiveRequest,
                _pack: Option<&fgit_pack::QuarantinedPack>,
                _receipt: &QuarantineReceipt,
                _deadline: &mut impl fgit_pack::Deadline,
            ) -> Result<ValidatedClosure, RefusalCode> {
                Ok(self.closure.clone())
            }
        }

        let delete_request = ReceiveRequest {
            commands: vec![ReceiveCommand {
                old: stored.identity(),
                new: zero,
                ref_name: b"refs/heads/evidence".to_vec(),
            }],
            capabilities: Vec::new(),
            push_options: Vec::new(),
            certificate: None,
        };
        let delete_receipt = QuarantineReceipt {
            object_format: GitObjectFormat::Sha1,
            object_count: 0,
            pack_bytes: 0,
            delete_only: true,
        };
        let empty_closure = ValidatedClosure {
            object_closure_root: permitted_object_closure_root(&PermittedObjectClosure::default())
                .expect("the delete-only closure root derives"),
            objects: BTreeSet::new(),
        };
        let mut deadline = || true;
        let validated_delete = validate_receive(
            &delete_request,
            None,
            &delete_receipt,
            &DeleteOnlyValidator {
                closure: empty_closure,
            },
            &mut deadline,
        )
        .expect("a pack-free delete-only receive remains a validated receive input");
        let mut receive_context = context;
        receive_context.idempotency_key =
            fgit_authority::IdempotencyKey::new(b"node-evidence-receive-delete".to_vec())
                .expect("the receive delete has its own bounded idempotency key");
        let receive = node
            .runtime()
            .block_on(node.admit_validated_receive_durable_in(
                &authority_request,
                &receive_context,
                &validated_delete,
                AdmissionLimits::default(),
            ))
            .expect("the same durable projection publishes the receive-pack RCR");
        assert_eq!(receive.commands.len(), 1);
        assert!(matches!(
            receive.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        let after_receive = node
            .runtime()
            .block_on(node.materialize_admission_in(&authority_request))
            .expect("the receive successor materializes from the authority head");
        assert!(
            after_receive.snapshot().refs.is_empty(),
            "the receive-pack delete and source import both mutate the one authority-selected ref state"
        );
        assert_eq!(
            after_receive.basis().body().ref_root,
            canonical_ref_state_root(&genesis_ref_state().expect("genesis ref state"))
                .expect("the empty successor ref state has one canonical root"),
            "the receive-pack successor head carries the shared materializer's ref root"
        );
        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn refusal_tail_replays_and_daemon_subtracts_client_common_commit_closure() {
        let scratch = ScratchDirectory::new();
        let (node, _) = OneNode::init(test_config(scratch.path().to_path_buf()))
            .expect("node initializes empty canonical state");
        let request = node.request_context();
        let c0_blob = put_object(
            &node,
            fgit_git_object::ObjectType::Blob,
            b"C0 common blob".to_vec(),
        );
        let c0_tree = put_tree(&node, &[(b"100644", b"common", c0_blob)]);
        let client_have = put_commit(&node, c0_tree, &[]);
        let wanted_blob = put_object(
            &node,
            fgit_git_object::ObjectType::Blob,
            b"C1 wanted blob".to_vec(),
        );
        let wanted_tree = put_tree(&node, &[(b"100644", b"wanted", wanted_blob)]);
        let stored = put_commit(&node, wanted_tree, &[client_have]);

        let mut refs = BTreeMap::new();
        refs.insert(
            RefName::try_new(b"refs/heads/main").expect("fixed ref name is valid"),
            stored,
        );
        // The fold carries genesis's unborn HEAD target into every successor.
        let ref_state = CanonicalRefState::new_with_head_target(
            refs,
            RefName::try_new(GENESIS_HEAD_TARGET).expect("genesis HEAD target is valid"),
        )
        .expect("genesis HEAD target is a branch");
        let ref_root = node
            .runtime()
            .block_on(node.admission_materializer.stage_ref_state_in(
                &node.authority,
                request.authority(),
                node.repository_id(),
                ref_state.clone(),
            ))
            .expect("future RCR ref state stages before head publication");
        let closure = PermittedObjectClosure::new(BTreeSet::from([
            c0_blob,
            c0_tree,
            client_have,
            wanted_blob,
            wanted_tree,
            stored,
        ]));
        let closure_root = node
            .runtime()
            .block_on(
                node.admission_materializer
                    .stage_permitted_object_closure_in(
                        &node.authority,
                        request.authority(),
                        node.repository_id(),
                        closure.clone(),
                    ),
            )
            .expect("future RCR closure stages before head publication");

        let HeadRead::Present(genesis_read) = node
            .runtime()
            .block_on(node.read_authority_head_in(&request))
            .expect("genesis head reads")
        else {
            panic!("node initialization publishes genesis");
        };
        let genesis_body: fgit_codec::RepositoryAuthorityHeadBody =
            decode_body(genesis_read.body(), fgit_codec::DecodeLimits::DEFAULT)
                .expect("authenticated fixture head decodes");
        let genesis_basis = PublicationBasis::new(
            authority_head_id(&genesis_body).expect("genesis head re-identifies"),
            genesis_body,
        );
        let record =
            stage_fixture_ref_record(&node, &request, &genesis_basis, &ref_state, &closure);
        assert_eq!(record.resulting_ref_root, ref_root);
        assert_eq!(record.object_closure_root, closure_root);
        let mut roots = ResultingRoots::carried_forward(&genesis_basis);
        roots.ref_root = ref_root;
        let mut commit_plan = PublicationPlan::open(genesis_basis).expect("genesis opens a plan");
        commit_plan.commit(record);
        let genesis_outcomes = node
            .runtime()
            .block_on(collect_cumulative_outcomes_async(
                &node.authority,
                request.authority(),
                &node.head_key,
            ))
            .expect("genesis outcomes collect from the authority");
        let committed = commit_plan
            .seal(
                &CryptoBodyIdentity,
                roots,
                &genesis_outcomes,
                genesis_read.token(),
            )
            .expect("committed RCR produces a verified head pair");
        let record_id = super::repository_commit_id(
            committed
                .batch()
                .committed_rcrs
                .first()
                .expect("committed batch carries the selected RCR"),
        )
        .expect("the final stamped RCR re-identifies");
        let committed_verdict = node
            .runtime()
            .block_on(node.publish_decisions_in(&request, &committed))
            .expect("committed RCR publishes through authority");
        assert!(matches!(
            committed_verdict,
            PublicationVerdict::Published(_)
        ));

        let HeadRead::Present(successor_read) = node
            .runtime()
            .block_on(node.read_authority_head_in(&request))
            .expect("committed head reads")
        else {
            panic!("committed RCR advances head");
        };
        let successor_body: fgit_codec::RepositoryAuthorityHeadBody =
            decode_body(successor_read.body(), fgit_codec::DecodeLimits::DEFAULT)
                .expect("committed fixture head decodes");
        let successor_basis = PublicationBasis::new(
            authority_head_id(&successor_body).expect("committed head re-identifies"),
            successor_body,
        );
        let refusal_result_roots = ResultingRoots::carried_forward(&successor_basis);
        let mut refusal_publication =
            PublicationPlan::open(successor_basis).expect("committed head opens");
        refusal_publication.refuse(
            distinct_tx_id(),
            RefusalCode::ExpectedOldRefMismatch,
            refusal_record_id(),
        );
        let successor_outcomes = node
            .runtime()
            .block_on(collect_cumulative_outcomes_async(
                &node.authority,
                request.authority(),
                &node.head_key,
            ))
            .expect("successor outcomes collect from the authority");
        let refusal_pair = refusal_publication
            .seal(
                &CryptoBodyIdentity,
                refusal_result_roots,
                &successor_outcomes,
                successor_read.token(),
            )
            .expect("refusal-only successor preserves committed roots");
        let refusal_verdict = node
            .runtime()
            .block_on(node.publish_decisions_in(&request, &refusal_pair))
            .expect("refusal-only successor publishes through authority");
        assert!(matches!(refusal_verdict, PublicationVerdict::Published(_)));

        let materialized = node
            .runtime()
            .block_on(node.materialize_admission_in(&request))
            .expect("reader verifies tail then walks to the committed RCR");
        assert_eq!(materialized.selected_closure().root(), closure_root);
        assert_eq!(materialized.selected_closure().closure(), &closure);
        assert_eq!(
            materialized.selected_closure().source(),
            ClosureSelectionSource::RepositoryCommit(record_id),
            "the derived view names the exact RCR rather than a local catalog"
        );
        assert_eq!(
            CanonicalAdmissionStore::resolve_permitted_object_closure(
                &node.admission_materializer,
                closure_root,
            )
            .expect("only the exact authority-selected closure resolves"),
            closure
        );

        let mut payload = node
            .runtime()
            .block_on(node.authority_selected_pack_payload_in(&request))
            .expect("selected verified object becomes a bounded deterministic pack");
        assert_eq!(payload.basis(), materialized.basis());
        assert_eq!(
            payload.closure().source(),
            ClosureSelectionSource::RepositoryCommit(record_id)
        );
        let first_chunk = payload
            .next_chunk(4)
            .expect("payload honors bounded chunk requests")
            .expect("non-empty closure emits a pack header");
        assert_eq!(first_chunk, b"PACK");

        let repository_path = node.git_daemon_repository_path().as_bytes().to_vec();
        let expected_selected_payloads = [stored, wanted_tree, wanted_blob]
            .into_iter()
            .map(|id| {
                node.fabric
                    .read_whole(id)
                    .expect("selected fixture object remains in the verified fabric")
                    .object
                    .payload()
                    .to_vec()
            })
            .collect::<BTreeSet<_>>();
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener binds");
        let address = listener
            .local_addr()
            .expect("loopback listener reports its address");
        let server = thread::spawn(move || {
            let served = node.serve_git_daemon_once_with_limits(&listener, WireLimits::default());
            let shutdown = node.shutdown();
            (served, shutdown)
        });
        let mut client = TcpStream::connect(address).expect("client connects to node listener");
        client
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("bounded client read timeout configures");
        let greeting_payload = [
            b"git-upload-pack ".as_slice(),
            repository_path.as_slice(),
            b"\0host=loopback\0".as_slice(),
        ]
        .concat();
        let mut client_request = daemon_greeting(&greeting_payload);
        client_request.extend(
            encode_packets(
                &[
                    Packet::Data(format!("want {stored}\n").into_bytes()),
                    Packet::Flush,
                    Packet::Data(format!("have {client_have}\n").into_bytes()),
                    Packet::Data(b"done\n".to_vec()),
                ],
                &WireLimits::default(),
            )
            .expect("authority-selected want negotiation encodes"),
        );
        std::io::Write::write_all(&mut client, &client_request)
            .expect("client sends greeting and negotiation");
        client
            .shutdown(Shutdown::Write)
            .expect("client closes request half after done");
        let mut response = Vec::new();
        let client_read = client.read_to_end(&mut response);
        let (pack_session_result, shutdown) = server.join().expect("node server thread joins");
        assert!(
            client_read.is_ok(),
            "client reads the daemon response; server result: {pack_session_result:?}; shutdown: {shutdown:?}; client result: {client_read:?}"
        );
        assert!(
            matches!(pack_session_result, Ok(GitDaemonSessionOutcome::Pack(_))),
            "daemon completes the pack session after client result {client_read:?}"
        );
        assert!(
            shutdown.is_ok(),
            "node drains after the daemon session; client result: {client_read:?}; shutdown: {shutdown:?}"
        );
        assert!(
            response
                .windows(b"PACK".len())
                .any(|window| window == b"PACK"),
            "non-empty refs are advertised only with an emitted authority-selected pack"
        );
        let pack_offset = response
            .windows(b"PACK".len())
            .position(|window| window == b"PACK")
            .expect("the completed session contains one raw pack");
        let mut deadline = || true;
        let pack = fgit_pack::read_verified_pack(
            &response[pack_offset..],
            GitHashAlgorithm::Sha1,
            &fgit_pack::PackLimits::default(),
            &mut deadline,
            &fgit_pack::NativeChecksumVerifier,
        )
        .expect("the daemon's compressed pack has a valid native checksum");
        assert_eq!(
            pack.entries().len(),
            3,
            "the C0 have removes its commit, tree, and blob while retaining C1's commit, tree, and blob"
        );
        assert_eq!(
            pack.entries()
                .iter()
                .map(|entry| entry.inflated.clone())
                .collect::<BTreeSet<_>>(),
            expected_selected_payloads,
            "the real daemon passes the C1 want and C0 have into selected_pack_ids, emitting exactly C1-local closure objects"
        );
    }

    #[test]
    fn materializer_refuses_a_head_with_a_pre_stamp_rcr_identity() {
        let scratch = ScratchDirectory::new();
        let (node, _) = OneNode::init(test_config(scratch.path().to_path_buf()))
            .expect("node initializes empty canonical state");
        let request = node.request_context();
        let oid = GitOid::from_hex(
            GitHashAlgorithm::Sha1,
            "1111111111111111111111111111111111111111",
        )
        .expect("fixed object identity parses");
        let mut refs = BTreeMap::new();
        refs.insert(
            RefName::try_new(b"refs/heads/main").expect("fixed ref name is valid"),
            oid,
        );
        let ref_root = node
            .runtime()
            .block_on(node.admission_materializer.stage_ref_state_in(
                &node.authority,
                request.authority(),
                node.repository_id(),
                CanonicalRefState::new(refs),
            ))
            .expect("future RCR ref state stages before head publication");

        let HeadRead::Present(genesis_read) = node
            .runtime()
            .block_on(node.read_authority_head_in(&request))
            .expect("genesis head reads")
        else {
            panic!("node initialization publishes genesis");
        };
        let genesis_body: fgit_codec::RepositoryAuthorityHeadBody =
            decode_body(genesis_read.body(), fgit_codec::DecodeLimits::DEFAULT)
                .expect("authenticated fixture head decodes");
        let genesis_basis = PublicationBasis::new(
            authority_head_id(&genesis_body).expect("genesis head re-identifies"),
            genesis_body,
        );
        let mut record = commit_record();
        record.repository_id = node.repository_id();
        record.resulting_ref_root = ref_root;
        record.object_closure_root = digest_of(0xb1);
        record.resulting_forge_position_root = genesis_basis.body().forge_position_root;
        record.policy_epoch = genesis_basis.body().policy_epoch;
        let stale_record_id =
            super::repository_commit_id(&record).expect("pre-stamp RCR re-identifies");

        let mut roots = ResultingRoots::carried_forward(&genesis_basis);
        roots.ref_root = ref_root;
        let mut plan = PublicationPlan::open(genesis_basis).expect("genesis opens a plan");
        plan.commit(record);
        let genesis_outcomes = node
            .runtime()
            .block_on(collect_cumulative_outcomes_async(
                &node.authority,
                request.authority(),
                &node.head_key,
            ))
            .expect("genesis outcomes collect from the authority");
        let committed = plan
            .seal(
                &CryptoBodyIdentity,
                roots,
                &genesis_outcomes,
                genesis_read.token(),
            )
            .expect("the plan derives the committed RCR identity after stamping");
        let mut mismatched_batch = committed.batch().clone();
        mismatched_batch
            .decisions
            .first_mut()
            .expect("the committed batch carries its decision")
            .outcome = DecisionOutcome::Committed {
            repository_commit_id: stale_record_id,
        };
        let mut mismatched_successor = committed.head().clone();
        mismatched_successor.latest_committed_rcr_id = Some(stale_record_id);
        mismatched_successor.decision_tail_id = Some(
            batch_identity(&CryptoBodyIdentity, &mismatched_batch)
                .expect("the deliberately stale batch re-identifies"),
        );
        // Fault-injection surface: the lower-layer authority path still accepts
        // raw bodies exactly so tests can prove derived state catches what the
        // public node boundary refuses to carry.
        node.runtime()
            .block_on(publish_decisions_async(
                &node.authority,
                request.authority(),
                &node.head_key,
                genesis_read.token(),
                &mismatched_batch,
                &mismatched_successor,
                node.tenant_id,
            ))
            .expect("schema-valid stale fixture publishes through fault injection");

        assert!(matches!(
            node.runtime()
                .block_on(node.materialize_admission_in(&request)),
            Err(
                AdmissionMaterializationRefusal::DecisionHistoryVerification(
                    ChronicleRefusal::CommitRecordIdentityMismatch { index: 0 }
                )
            )
        ));

        // The public boundary binds every publication to the authenticated
        // current head: the otherwise-valid genesis publication is stale now
        // that the injected successor occupies the head slot.
        let stale = node
            .runtime()
            .block_on(node.publish_decisions_in(&request, &committed));
        assert!(
            matches!(stale, Err(NodeRefusal::PublicationBasisUnbound)),
            "the public boundary must refuse publications whose basis no longer binds"
        );
        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn publication_basis_id_is_reidentified_against_the_authenticated_head() {
        let scratch = ScratchDirectory::new();
        let (node, _) = OneNode::init(test_config(scratch.path().to_path_buf()))
            .expect("node initializes empty canonical state");
        let request = node.request_context();

        let HeadRead::Present(genesis_read) = node
            .runtime()
            .block_on(node.read_authority_head_in(&request))
            .expect("genesis head reads")
        else {
            panic!("node initialization publishes genesis");
        };
        let genesis_body: fgit_codec::RepositoryAuthorityHeadBody =
            decode_body(genesis_read.body(), fgit_codec::DecodeLimits::DEFAULT)
                .expect("authenticated fixture head decodes");

        // Forge a basis that pairs the REAL current head body with an id that
        // does not identify it. PublicationBasis::new accepts the pairing and
        // seal/verify_pair trust the id field, so only the publication
        // boundary's re-identification can catch the forgery.
        let forged_id = RepositoryAuthorityHeadId::from_internal_object_id(InternalObjectId::new(
            fgit_codec::harness::algorithm(),
            RepositoryAuthorityHeadId::DOMAIN_TAG,
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[0x7f; 32]).expect("fixed test digest has canonical length"),
        ))
        .expect("forged head id derives from its own internal object id");
        assert_ne!(
            forged_id,
            authority_head_id(&genesis_body).expect("real genesis head identifies"),
            "the forged id must differ from the canonical one"
        );
        let forged_basis = PublicationBasis::new(forged_id, genesis_body);

        let roots = ResultingRoots::carried_forward(&forged_basis);

        let mut plan = PublicationPlan::open(forged_basis).expect("forged basis opens a plan");
        plan.refuse(
            distinct_tx_id(),
            RefusalCode::ExpectedOldRefMismatch,
            refusal_record_id(),
        );
        let outcomes = node
            .runtime()
            .block_on(collect_cumulative_outcomes_async(
                &node.authority,
                request.authority(),
                &node.head_key,
            ))
            .expect("outcomes collect from the authority");
        let publication = plan
            .seal(&CryptoBodyIdentity, roots, &outcomes, genesis_read.token())
            .expect("seal trusts the basis id, which is exactly the hole");

        let refused = node
            .runtime()
            .block_on(node.publish_decisions_in(&request, &publication));
        assert!(
            matches!(refused, Err(NodeRefusal::PublicationBasisUnbound)),
            "the boundary must re-identify the basis id against the authenticated head"
        );
        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn nonempty_genesis_refuses_even_when_a_closure_frame_is_staged() {
        let scratch = ScratchDirectory::new();
        let config = test_config(scratch.path().to_path_buf());
        let node = OneNode::open_components(config).expect("node components open before genesis");
        let request = node.request_context();
        let oid = GitOid::from_hex(
            GitHashAlgorithm::Sha1,
            "1111111111111111111111111111111111111111",
        )
        .expect("fixed object identity parses");
        let mut refs = BTreeMap::new();
        refs.insert(
            RefName::try_new(b"refs/heads/imported").expect("fixed ref name is valid"),
            oid,
        );
        let ref_root = node
            .runtime()
            .block_on(node.admission_materializer.stage_ref_state_in(
                &node.authority,
                request.authority(),
                node.repository_id(),
                CanonicalRefState::new(refs),
            ))
            .expect("non-empty frame stages before genesis publication");
        node.runtime()
            .block_on(
                node.admission_materializer
                    .stage_permitted_object_closure_in(
                        &node.authority,
                        request.authority(),
                        node.repository_id(),
                        PermittedObjectClosure::new(BTreeSet::from([oid])),
                    ),
            )
            .expect("a staged closure alone remains non-authoritative");
        let genesis = genesis_head(
            node.repository_id(),
            ref_root,
            genesis_root(node.repository_id(), b"test-configuration"),
        )
        .expect("schema-valid test genesis derives the empty outcome root");
        initialize_embedded_repository(
            node.runtime(),
            &node.authority,
            request.authority(),
            &node.head_key,
            &genesis,
        )
        .expect("test publishes a schema-valid but closure-unbound genesis head");

        assert!(matches!(
            node.runtime()
                .block_on(node.materialize_admission_in(&request)),
            Err(AdmissionMaterializationRefusal::NonEmptyGenesisWithoutClosure)
        ));
        assert_eq!(
            CanonicalAdmissionStore::resolve_permitted_object_closure(
                &node.admission_materializer,
                canonical_ref_state_root(&CanonicalRefState::default())
                    .expect("empty ref root computes"),
            ),
            Err(RefusalCode::EvidenceMissing),
            "the unbound staged closure never becomes a local fallback"
        );
        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn cancelled_materializer_catch_up_never_installs_a_cache_record() {
        let scratch = ScratchDirectory::new();
        let config = test_config(scratch.path().to_path_buf());
        let (node, _) = OneNode::init(config).expect("node initializes canonical refs");
        let request = node.request_context();
        let polls = AtomicUsize::new(0);

        let result = node
            .runtime()
            .block_on(node.admission_materializer.materialize_current_in(
                &node.authority,
                request.authority(),
                &node.head_key,
                node.repository_id(),
                &|| polls.fetch_add(1, Ordering::AcqRel) >= 6,
            ));
        assert!(
            matches!(result, Err(AdmissionMaterializationRefusal::Cancelled)),
            "the cancellation is observed after the cache permit but before cache installation"
        );
        let cancelled_request = node.request_context();
        cancelled_request.authority().cancel();
        assert!(
            matches!(
                node.runtime()
                    .block_on(node.materialize_admission_in(&cancelled_request)),
                Err(AdmissionMaterializationRefusal::Cancelled)
            ),
            "the production child catch-up context inherits request cancellation"
        );
        assert_eq!(
            CanonicalAdmissionStore::resolve_ref_state(
                &node.admission_materializer,
                canonical_ref_state_root(&CanonicalRefState::default())
                    .expect("empty canonical ref root computes"),
            ),
            Err(RefusalCode::EvidenceMissing),
            "a cancelled catch-up scope leaves no readable partial cache record"
        );
        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn durable_decision_evidence_stages_reads_and_rejects_forged_or_cancelled_lookup() {
        let scratch = ScratchDirectory::new();
        let config = test_config(scratch.path().to_path_buf());
        let (node, _) = OneNode::init(config).expect("node initializes canonical refs");
        let authority_request = node.request_context();
        let materialized = node
            .runtime()
            .block_on(node.materialize_admission_in(&authority_request))
            .expect("the initialized head materializes");
        let (context, request, fold) = evidence_request(&node);
        let is_live = || false;

        let staged = node
            .runtime()
            .block_on(node.admission_materializer.stage_decision_evidence_in(
                &node.authority,
                authority_request.authority(),
                context.clone(),
                materialized.basis(),
                &request,
                &fold,
                &is_live,
            ))
            .expect("all committing evidence bodies stage before provider construction");
        let evidence = staged.commit_evidence_record();
        assert_eq!(
            staged
                .commit_evidence(materialized.basis(), &request, &fold)
                .expect("staged provider is bound to its exact inputs"),
            evidence
        );

        let loaded = node
            .runtime()
            .block_on(node.admission_materializer.read_decision_evidence_in(
                &node.authority,
                authority_request.authority(),
                context.clone(),
                materialized.basis(),
                &request,
                &fold,
                evidence,
                &is_live,
            ))
            .expect("the durable frames re-read through the async authority contract");
        assert_eq!(
            loaded
                .commit_evidence(materialized.basis(), &request, &fold)
                .expect("decoded provider preserves the exact binding"),
            evidence
        );

        let forged = CommitEvidence {
            policy_decision_root: evidence.forge_event_batch_root,
            ..evidence
        };
        assert!(matches!(
            node.runtime()
                .block_on(node.admission_materializer.read_decision_evidence_in(
                    &node.authority,
                    authority_request.authority(),
                    context.clone(),
                    materialized.basis(),
                    &request,
                    &fold,
                    forged,
                    &is_live,
                )),
            Err(AdmissionMaterializationRefusal::ImmutableAbsent(root))
                if root == forged.policy_decision_root
        ));

        let cancelled = || true;
        assert!(matches!(
            node.runtime()
                .block_on(node.admission_materializer.stage_decision_evidence_in(
                    &node.authority,
                    authority_request.authority(),
                    context.clone(),
                    materialized.basis(),
                    &request,
                    &fold,
                    &cancelled,
                )),
            Err(AdmissionMaterializationRefusal::Cancelled)
        ));
        assert!(matches!(
            node.runtime()
                .block_on(node.admission_materializer.stage_refusal_evidence_in(
                    &node.authority,
                    authority_request.authority(),
                    &context,
                    materialized.basis(),
                    distinct_tx_id(),
                    RefusalCode::ExpectedOldRefMismatch,
                    &cancelled,
                )),
            Err(AdmissionMaterializationRefusal::Cancelled)
        ));

        let mut cross_principal = request;
        cross_principal.principal = PrincipalId::from_bytes([0x55; 16]);
        assert!(matches!(
            node.runtime()
                .block_on(node.admission_materializer.stage_decision_evidence_in(
                    &node.authority,
                    authority_request.authority(),
                    context,
                    materialized.basis(),
                    &cross_principal,
                    &fold,
                    &is_live,
                )),
            Err(AdmissionMaterializationRefusal::CanonicalRoot(
                RefusalCode::EvidenceInvalid
            ))
        ));
        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn admission_materializer_request_future_is_send() {
        fn require_send(value: impl Send) {
            drop(value);
        }

        let scratch = ScratchDirectory::new();
        let config = test_config(scratch.path().to_path_buf());
        let (node, _) = OneNode::init(config).expect("node initializes canonical refs");
        let request = node.request_context();
        let limits = WireLimits::default();
        let is_cancelled = || false;

        require_send(node.admission_materializer.stage_ref_state_in(
            &node.authority,
            request.authority(),
            node.repository_id(),
            CanonicalRefState::default(),
        ));
        require_send(
            node.admission_materializer
                .stage_permitted_object_closure_in(
                    &node.authority,
                    request.authority(),
                    node.repository_id(),
                    PermittedObjectClosure::default(),
                ),
        );
        require_send(node.admission_materializer.materialize_current_in(
            &node.authority,
            request.authority(),
            &node.head_key,
            node.repository_id(),
            &is_cancelled,
        ));
        require_send(node.read_authority_head_in(&request));
        require_send(node.read_authority_head());
        require_send(node.authenticate_authority_head_in(&request));
        require_send(node.authenticate_authority_head());
        require_send(node.materialize_admission_in(&request));
        require_send(node.materialize_admission());
        require_send(node.admission_upload_pack_repository_in(
            &request,
            node.admission_projection(),
            &limits,
        ));
        require_send(node.authority_selected_pack_payload_in(&request));
        require_send(node.authority_selected_pack_payload());
        require_send(node.durable_admission_upload_pack_repository_in(&request, &limits));
        require_send(node.resolve_outcome_in(&request, distinct_tx_id()));
        require_send(node.resolve_outcome(distinct_tx_id()));
        require_send(node.doctor_in(&request, None));
        require_send(node.doctor(None));
        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn durable_admission_materializer_refuses_a_head_without_its_ref_frame() {
        let scratch = ScratchDirectory::new();
        let config = test_config(scratch.path().to_path_buf());
        let node = OneNode::open_components(config).expect("components open");
        let missing_root = genesis_root(node.repository_id(), b"unstaged-canonical-refs");
        let head = genesis_head(
            node.repository_id(),
            missing_root,
            genesis_root(node.repository_id(), b"test-configuration"),
        )
        .expect("schema-valid test genesis derives the empty outcome root");
        let initialization_cx = node.authority_context();
        let initialized = initialize_embedded_repository(
            node.runtime(),
            &node.authority,
            &initialization_cx,
            &node.head_key,
            &head,
        );
        assert!(matches!(initialized, Ok(HeadInit::Created(_))));

        let request = node.request_context();
        let result = node
            .runtime()
            .block_on(node.materialize_admission_in(&request));
        assert!(matches!(
            result,
            Err(AdmissionMaterializationRefusal::ImmutableAbsent(root)) if root == missing_root
        ));
        let history = node.runtime().block_on(node.snapshot_history_in(&request));
        assert!(matches!(
            history,
            Err(AdmissionMaterializationRefusal::ImmutableAbsent(root)) if root == missing_root
        ));
        assert_eq!(
            CanonicalAdmissionStore::resolve_ref_state(&node.admission_materializer, missing_root),
            Err(RefusalCode::EvidenceMissing),
            "an absent durable frame never falls back to a node-local map"
        );
        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn doctor_authenticates_the_head_and_rechecks_a_named_object() {
        let scratch = ScratchDirectory::new();
        let config = test_config(scratch.path().to_path_buf());
        let (node, _) = OneNode::init(config.clone()).expect("node opens");
        let stored = node
            .put_git_object(fgit_git_object::ObjectType::Blob, b"doctor sample".to_vec())
            .expect("sample stores");
        let request = node.request_context();
        let report = node
            .runtime()
            .block_on(node.doctor_in(&request, Some(stored.identity())))
            .expect("doctor authenticates and verifies the named sample");
        assert_eq!(report.sampled_object(), Some(stored.identity()));
        assert_eq!(
            report.authority_head().receipt().generation(),
            fgit_types::HeadGeneration::FIRST
        );
        node.shutdown().expect("node closes cleanly");

        let reopened = OneNode::open_existing(config).expect("existing head opens");
        let reopened_request = reopened.request_context();
        let reopened_report = reopened
            .runtime()
            .block_on(reopened.doctor_in(&reopened_request, None))
            .expect("doctor authenticates reopened head");
        assert_eq!(
            reopened_report.authority_head().receipt().generation(),
            fgit_types::HeadGeneration::FIRST
        );
        reopened.shutdown().expect("reopened node closes cleanly");
    }

    #[test]
    fn doctor_reports_a_seeded_immutable_object_corruption() {
        let scratch = ScratchDirectory::new();
        let (node, _) =
            OneNode::init(test_config(scratch.path().to_path_buf())).expect("node opens");
        let stored = node
            .put_git_object(
                fgit_git_object::ObjectType::Blob,
                b"doctor corruption sample".to_vec(),
            )
            .expect("sample stores");

        let namespace_directory = only_directory_entry(&scratch.path().join("objects"));
        let algorithm_directory = only_directory_entry(&namespace_directory);
        let object_path = only_directory_entry(&algorithm_directory);
        let mut bytes = fs::read(&object_path).expect("stored immutable body reads for fault seed");
        let last = bytes
            .last_mut()
            .expect("stored immutable body includes the sample payload");
        *last ^= 0x01;
        fs::write(&object_path, bytes).expect("fault seed flips one immutable payload byte");

        let request = node.request_context();
        let report = node
            .runtime()
            .block_on(node.doctor_in(&request, Some(stored.identity())));
        assert!(matches!(
            report,
            Err(NodeRefusal::Fabric(error)) if *error == StoreRefusal::PayloadCommitmentMismatch
        ));
        node.shutdown()
            .expect("node drains and shuts down after a corruption finding");
    }

    fn only_directory_entry(directory: &Path) -> PathBuf {
        let mut entries = fs::read_dir(directory)
            .expect("fault drill directory opens")
            .map(|entry| entry.expect("fault drill directory entry reads"));
        let entry = entries.next().expect("fault drill has one expected entry");
        assert!(
            entries.next().is_none(),
            "fault drill isolates one node-owned immutable body"
        );
        entry.path()
    }

    #[test]
    fn node_resolves_an_undecided_transaction_through_async_authority() {
        let scratch = ScratchDirectory::new();
        let config = test_config(scratch.path().to_path_buf());
        let (node, _) = OneNode::init(config).expect("node opens");
        let request = node.request_context();

        let outcome = node
            .runtime()
            .block_on(node.resolve_outcome_in(&request, tx_id()))
            .expect("fresh authority has no terminal outcome for fixture transaction");
        assert_eq!(outcome, OutcomeLookup::Undecided);
        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn durable_publication_refuses_another_repository_before_staging() {
        let scratch = ScratchDirectory::new();
        let config = test_config(scratch.path().to_path_buf());
        let (node, _) = OneNode::init(config).expect("node opens");
        let request = node.request_context();
        let before = node
            .runtime()
            .block_on(node.read_authority_head_in(&request))
            .expect("genesis head reads");
        let HeadRead::Present(before_receipt) = before else {
            panic!("node initialization creates its authority head");
        };

        let other_scratch = ScratchDirectory::new();
        let mut other_config = test_config(other_scratch.path().to_path_buf());
        // A genuinely different repository: identical deterministic ids would
        // make both nodes the same repository and defeat the refusal under test.
        other_config.tenant_id = TenantId::from_bytes([0x33; 16]);
        other_config.repository_id = RepositoryId::from_bytes([0x44; 16]);
        let (other_node, _) = OneNode::init(other_config)
            .expect("second node opens with its own repository identity");
        let other_request = other_node.request_context();
        let HeadRead::Present(other_read) = other_node
            .runtime()
            .block_on(other_node.read_authority_head_in(&other_request))
            .expect("second node genesis head reads")
        else {
            panic!("second node initialization creates its authority head");
        };
        let other_body: RepositoryAuthorityHeadBody =
            decode_body(other_read.body(), fgit_codec::DecodeLimits::DEFAULT)
                .expect("second node fixture head decodes");
        let other_basis = PublicationBasis::new(
            authority_head_id(&other_body).expect("second node head re-identifies"),
            other_body,
        );
        let roots = ResultingRoots::carried_forward(&other_basis);
        let mut plan = PublicationPlan::open(other_basis).expect("second node genesis opens");
        plan.refuse(
            distinct_tx_id(),
            RefusalCode::ExpectedOldRefMismatch,
            refusal_record_id(),
        );
        let outcomes = other_node
            .runtime()
            .block_on(collect_cumulative_outcomes_async(
                &other_node.authority,
                other_request.authority(),
                &other_node.head_key,
            ))
            .expect("second node outcomes collect from its authority");
        let publication = plan
            .seal(&CryptoBodyIdentity, roots, &outcomes, other_read.token())
            .expect("refusal-only publication seals for the second repository");

        let refusal = node
            .runtime()
            .block_on(node.publish_decisions_in(&node.request_context(), &publication));
        assert!(matches!(refusal, Err(NodeRefusal::RepositoryMismatch)));

        let after = node
            .runtime()
            .block_on(node.read_authority_head_in(&request))
            .expect("rejected publication leaves head readable");
        assert_eq!(after, HeadRead::Present(before_receipt));
        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn open_existing_refuses_an_absent_authority_head() {
        let scratch = ScratchDirectory::new();
        let config = test_config(scratch.path().to_path_buf());

        assert!(matches!(
            OneNode::open_existing(config),
            Err(NodeRefusal::AuthorityHeadAbsent)
        ));
    }
    /// A fabric that refuses a placement, and can be told whether to settle the
    /// budget grant it was handed on the way out.
    ///
    /// `frankengit-fg036b`. The production `LocalFilesystemFabric` releases its
    /// grant on every refusal path, which is why
    /// `NodeRefusal::ResourceContainment` cannot fire through it -- measured and
    /// recorded at the guard. `ImmutableObjectFabric` is a public trait with
    /// more than one implementation, so that is a property of today's field and
    /// not of the function, and this double is what lets the difference be
    /// stated rather than assumed.
    ///
    /// `settles` is the whole experiment. BOTH arms return the SAME fabric
    /// error, so the only thing that varies between them is whether the region
    /// closes quiescent -- which is what makes the outranking claim below a
    /// measurement instead of a restatement of the code.
    struct RefusingFabric {
        settles: bool,
    }

    impl RefusingFabric {
        const REFUSAL: StoreRefusal = StoreRefusal::TooManyPlacements;
    }

    impl ImmutableObjectFabric for RefusingFabric {
        fn capabilities(&self) -> fgit_object_fabric::fabric::FabricCapabilities {
            fgit_object_fabric::fabric::FabricCapabilities::new(&[])
        }

        fn put_if_absent(
            &self,
            _object: super::VerifiedObject,
            admission: super::PlacementAdmission<'_>,
        ) -> Result<super::PutIfAbsent, StoreRefusal> {
            let (_ledger, budget) = admission.into_parts();
            if self.settles {
                // What production does: settle custody, then refuse. The region
                // closes quiescent and the fabric's own error is the answer.
                let _receipt = budget.release();
            } else {
                // `BudgetGrant` has no `Drop` impl -- it is an explicit-custody
                // token and `release()` is the only settlement -- so dropping it
                // here IS the leak, by exactly the mechanism the resource layer
                // uses to refuse to let an obligation vanish.
                drop(budget);
            }
            Err(Self::REFUSAL)
        }

        fn read_whole(
            &self,
            _identity: GitOid,
        ) -> Result<fgit_object_fabric::fabric::WholeObjectRead, StoreRefusal> {
            Err(Self::REFUSAL)
        }

        fn read_range_verified(
            &self,
            _identity: GitOid,
            _range: fgit_object_fabric::fabric::ObjectRange,
        ) -> Result<fgit_object_fabric::fabric::VerifiedRangeRead, StoreRefusal> {
            Err(Self::REFUSAL)
        }

        fn write_manifest(
            &self,
            _manifest: &fgit_object_fabric::fabric::SegmentManifest,
        ) -> Result<fgit_types::SegmentManifestId, StoreRefusal> {
            Err(Self::REFUSAL)
        }

        fn read_manifest(
            &self,
            _identity: fgit_types::SegmentManifestId,
        ) -> Result<fgit_object_fabric::fabric::SegmentManifest, StoreRefusal> {
            Err(Self::REFUSAL)
        }

        fn publish_retention_root<R: fgit_object_fabric::fabric::AuthenticatedRetentionRegistry>(
            &self,
            _registry: &R,
            _proposal: &fgit_object_fabric::fabric::RetentionRootProposal,
        ) -> Result<fgit_object_fabric::fabric::PublicationState, StoreRefusal> {
            Err(Self::REFUSAL)
        }

        fn delete_if_unretained<R: fgit_object_fabric::fabric::AuthenticatedRetentionRegistry>(
            &self,
            _registry: &R,
            _identity: GitOid,
        ) -> Result<fgit_object_fabric::fabric::DeletionReceipt, StoreRefusal> {
            Err(Self::REFUSAL)
        }
    }

    #[test]
    fn containment_failure_outranks_the_fabrics_own_refusal() {
        // The node-level half of "authority reachable but placements impaired
        // (durability-closure admission checks)". The fabric layer's own
        // behaviour under fault is covered by `fabric_fault_suite.rs`; what had
        // no test anywhere was the node's REACTION -- the branch that turns a
        // non-quiescent close into `NodeRefusal::ResourceContainment`.
        //
        // The property is an ORDERING, and it is deliberate: containment is
        // checked BEFORE the placement's own error is raised, so a leaked region
        // outranks whatever the fabric refused. A refusal reported while
        // resources are still outstanding tells the caller the wrong thing about
        // what the node is still holding.
        let scratch = ScratchDirectory::new();
        let (node, _) = OneNode::init(test_config(scratch.path().to_path_buf()))
            .expect("node initializes canonical refs");
        let body = b"impaired placement\n".to_vec();

        // THE CONTROL FIRST, because without it the probe measures nothing: a
        // fabric that refuses AND settles must surface the FABRIC's error. If
        // this arm also returned `ResourceContainment`, the probe below would be
        // satisfied by a node that refuses everything that way.
        let settled = node
            .put_git_object_through(
                &RefusingFabric { settles: true },
                super::ObjectType::Blob,
                body.clone(),
            )
            .expect_err("a refusing fabric refuses");
        assert!(
            matches!(&settled, NodeRefusal::Fabric(error) if **error == RefusingFabric::REFUSAL),
            "a settled region must let the fabric's own refusal through, got {settled:?}"
        );

        // THE PROBE: same node, same object, same fabric error -- the ONLY
        // difference is that custody is dropped instead of released.
        let leaked = node
            .put_git_object_through(
                &RefusingFabric { settles: false },
                super::ObjectType::Blob,
                body,
            )
            .expect_err("a leaked placement region refuses the write");
        assert!(
            matches!(leaked, NodeRefusal::ResourceContainment),
            "containment must outrank the fabric's own refusal, got {leaked:?}"
        );

        node.shutdown().expect("node closes cleanly");
    }

    #[test]
    fn reopened_service_children_share_authority_retry_controller_and_policy() {
        for policy in [
            super::AuthorityRetryPolicy::Adaptive,
            super::AuthorityRetryPolicy::Fixed,
        ] {
            let scratch = ScratchDirectory::new();
            let config = NodeConfig::new(
                scratch.root.clone(),
                TenantId::from_bytes([0x51; 16]),
                RepositoryId::from_bytes([0x52; 16]),
            )
            .with_authority_retry_policy(policy);
            let (node, _) = OneNode::init(config).expect("init node");
            let before = node.authority_retry_snapshot().total_observations;
            assert!(before > 0, "init records authority observations");
            let child_config = node.service_config.clone();
            let child = OneNode::open_existing(child_config).expect("reopen shared child");
            for _ in 0..10 {
                let _ = child
                    .runtime()
                    .block_on(child.authenticate_authority_head())
                    .expect("child read head");
            }
            let after_child = node.authority_retry_snapshot();
            assert!(
                after_child.total_observations > before,
                "parent snapshot must see observations recorded by pooled/reopened children"
            );
            assert_eq!(after_child.policy_mode, policy);
            assert_eq!(
                after_child.total_store_attempts,
                after_child.total_observations + after_child.total_retry_attempts
            );
            match policy {
                super::AuthorityRetryPolicy::Adaptive => {
                    assert_eq!(
                        after_child.active_base_ticks,
                        fgit_authority_fsqlite::CANDIDATE_BACKOFF_BASE_MS
                    );
                    assert_eq!(
                        after_child.active_ceiling_ticks,
                        fgit_authority_fsqlite::CANDIDATE_BACKOFF_CEILING_MS
                    );
                    assert!(
                        after_child.epoch_history.len() >= 2,
                        "adaptive policy publishes warmup + candidate decision epochs"
                    );
                }
                super::AuthorityRetryPolicy::Fixed => {
                    assert_eq!(
                        after_child.active_base_ticks,
                        fgit_authority_fsqlite::FALLBACK_BACKOFF_BASE_MS
                    );
                    assert_eq!(
                        after_child.active_ceiling_ticks,
                        fgit_authority_fsqlite::FALLBACK_BACKOFF_CEILING_MS
                    );
                    assert!(
                        !after_child.active_selection.admits_candidate(),
                        "fixed policy never admits candidate bounds"
                    );
                }
            }
            child.shutdown().expect("child shuts down cleanly");
            node.shutdown().expect("parent shuts down cleanly");
        }
    }
}
#[cfg(test)]
mod push_quota_tests {
    use super::*;

    #[test]
    fn a_principal_within_its_window_is_admitted() {
        let quota = PushQuota::default();
        let principal = PrincipalId::from_bytes([0xAA; 16]);
        assert!(quota.evaluate(&principal).is_ok());
    }

    #[test]
    fn exceeding_the_window_contains_reversibly_with_typed_refusal() {
        let limit = fgit_resource::quota::abuse::RateLimit {
            max_events: 2,
            window: Duration::from_secs(60),
        };
        let quota = PushQuota {
            limit,
            windows: Mutex::new(BTreeMap::new()),
        };
        let principal = PrincipalId::from_bytes([0xBB; 16]);

        assert!(quota.evaluate(&principal).is_ok());
        assert!(quota.evaluate(&principal).is_ok());

        match quota.evaluate(&principal) {
            Err(NodeReceiveTransportRefusal::QuotaContained { code, expires_secs }) => {
                assert_eq!(code, "rate_exceeded");
                assert_eq!(expires_secs, 60);
            }
            other => panic!("expected quota containment, got {other:?}"),
        }
    }

    #[test]
    fn containment_is_per_principal_and_never_touches_other_keys() {
        let limit = fgit_resource::quota::abuse::RateLimit {
            max_events: 1,
            window: Duration::from_secs(60),
        };
        let quota = PushQuota {
            limit,
            windows: Mutex::new(BTreeMap::new()),
        };
        let contained = PrincipalId::from_bytes([0xCC; 16]);
        let bystander = PrincipalId::from_bytes([0xDD; 16]);

        assert!(quota.evaluate(&contained).is_ok());
        assert!(matches!(
            quota.evaluate(&contained),
            Err(NodeReceiveTransportRefusal::QuotaContained { .. })
        ));
        // The bystander's window is independent: reversibility is per key.
        assert!(quota.evaluate(&bystander).is_ok());
    }
}

#[cfg(test)]
mod peer_probe_tests {
    use super::*;

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    /// Polls `probe` until it answers `expected`, for at most five seconds.
    fn answers(probe: impl Fn() -> bool, expected: bool) -> bool {
        let started = Instant::now();
        loop {
            if probe() == expected {
                return true;
            }
            if started.elapsed() > Duration::from_secs(5) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_half_closed_git_client_is_still_reachable_but_a_reset_one_is_not() {
        let (client, server) = pair();
        assert!(tcp_peer_reachable(&server) && tcp_peer_connected(&server));
        client.shutdown(Shutdown::Write).unwrap();
        // SSH treats the orderly close as a departed client; git:// may not.
        assert!(answers(|| tcp_peer_connected(&server), false));
        assert!(tcp_peer_reachable(&server), "a half-closed git:// client");

        let (client, mut server) = pair();
        // Unread bytes turn the client's close into a reset rather than a FIN.
        server.write_all(b"unread").unwrap();
        std::thread::sleep(Duration::from_millis(50));
        drop(client);
        assert!(
            answers(|| tcp_peer_reachable(&server), false),
            "a reset git:// client"
        );
    }
}

#[cfg(test)]
mod session_envelope_tests {
    use super::*;

    fn timeout_seconds(seconds: u64) -> GitDaemonSessionTimeout {
        GitDaemonSessionTimeout::try_new(Duration::from_secs(seconds))
            .expect("a non-zero test session budget is admitted")
    }

    #[test]
    fn socket_authority_expiry_survives_report_restart_and_cannot_be_extended() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let fresh = || {
            GitDaemonSessionDeadline::new(timeout_seconds(60), GitDaemonSessionWorkScaling::FLAT)
        };
        let mut stream = DeadlineTcpStream::new(&mut server, fresh());
        stream.write_all(b"before").unwrap();
        let mut received = [0; 6];
        client.read_exact(&mut received).unwrap();
        assert_eq!(&received, b"before");

        // Buffered input would be readable, and this socket was writable.
        // Setting an already elapsed ceiling avoids a sleep/timing race.
        client.write_all(b"input").unwrap();
        let expired = Instant::now();
        stream.cap_deadline(expired);
        stream.restart_deadline(fresh());
        stream.cap_deadline(expired + Duration::from_secs(300));
        assert_eq!(stream.hard_deadline, Some(expired));
        stream.deadline.begin_terminal_response();
        assert_eq!(
            stream.read(&mut received).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            stream.write(b"after").unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(stream.flush().unwrap_err().kind(), io::ErrorKind::TimedOut);
        client.set_nonblocking(true).unwrap();
        assert_eq!(
            client.read(&mut received).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "no response byte is sent after the hard deadline"
        );
    }

    #[test]
    fn a_cancelled_session_ends_retrying_transfers_instead_of_spinning() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let (report, outcome) = std::sync::mpsc::channel();
        // Input stays buffered, so only the cancellation can refuse the reads.
        client.write_all(b"in, then more input").unwrap();
        std::thread::spawn(move || {
            let deadline = GitDaemonSessionDeadline::new(
                timeout_seconds(60),
                GitDaemonSessionWorkScaling::FLAT,
            );
            let mut stream = DeadlineTcpStream::new(&mut server, deadline)
                .with_cancel(Some(Arc::clone(&cancel)));
            let mut bytes = [0; 2];
            let live = (
                stream.write_all(b"before").map_err(|error| error.kind()),
                stream.read_exact(&mut bytes).map_err(|error| error.kind()),
                stream.flush().map_err(|error| error.kind()),
            );
            cancel.store(true, Ordering::Release);
            let cancelled = (
                stream.write_all(b"after").map_err(|error| error.kind()),
                stream.read_exact(&mut bytes).map_err(|error| error.kind()),
                stream.flush().map_err(|error| error.kind()),
            );
            // The socket goes back open: closing it with unread input would
            // reset the connection before the client has looked.
            report.send((live, cancelled, server)).unwrap();
        });
        // `write_all` and `read_exact` retry `Interrupted` without a limit. A
        // regression would hang here, so the wait is bounded.
        let (live, cancelled, _server) = outcome
            .recv_timeout(Duration::from_secs(10))
            .expect("a cancelled session must end its transfer, not retry it");
        assert_eq!(live, (Ok(()), Ok(()), Ok(())), "the permitted twin");
        let refused = Err(io::ErrorKind::ConnectionAborted);
        assert_eq!(cancelled, (refused, refused, refused));
        let mut received = [0; 6];
        client.read_exact(&mut received).unwrap();
        assert_eq!(&received, b"before");
        client.set_nonblocking(true).unwrap();
        assert_eq!(
            client.read(&mut received).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "no byte is sent after the cancellation"
        );
    }

    #[test]
    fn zero_rate_scaling_with_a_ceiling_is_a_typed_refusal() {
        assert_eq!(
            GitDaemonSessionWorkScaling::try_new(Duration::ZERO, Duration::from_secs(1)),
            Err(GitDaemonSessionWorkScalingRefusal::ZeroRateWithExtension),
            "a ceiling no rate can reach is a configuration contradiction"
        );
        assert_eq!(
            GitDaemonSessionWorkScaling::try_new(Duration::ZERO, Duration::ZERO),
            Ok(GitDaemonSessionWorkScaling::FLAT),
            "a zero rate with a zero ceiling is the deliberate flat envelope"
        );
    }

    #[test]
    fn admitted_bytes_extend_the_budget_in_proportion_within_the_ceiling() {
        let scaling = GitDaemonSessionWorkScaling::try_new(
            Duration::from_secs(1) / 1_048_576,
            Duration::from_secs(10),
        )
        .expect("a non-zero scaling profile is admitted");
        let deadline = GitDaemonSessionDeadline::new(timeout_seconds(100), scaling);

        let base = deadline.budget();
        assert!(
            base >= Duration::from_secs(100) && base < Duration::from_millis(100_100),
            "no admitted bytes means no extension: {base:?}"
        );

        deadline.note_admitted(1_048_576);
        let one_mib = deadline.budget();
        assert!(
            one_mib >= Duration::from_millis(100_900) && one_mib <= Duration::from_secs(101),
            "one admitted MiB earns about one second: {one_mib:?}"
        );

        deadline.note_admitted(99 * 1_048_576);
        assert_eq!(
            deadline.budget(),
            Duration::from_secs(110),
            "the earned extension clamps at the hard ceiling"
        );
    }

    #[test]
    fn the_flat_envelope_never_scales() {
        let deadline =
            GitDaemonSessionDeadline::new(timeout_seconds(60), GitDaemonSessionWorkScaling::FLAT);
        deadline.note_admitted(u64::MAX as usize / 2);
        assert_eq!(
            deadline.budget(),
            Duration::from_secs(60),
            "the flat envelope is exactly the base budget at any admitted size"
        );
    }

    #[test]
    fn receive_phases_do_not_reopen_or_share_an_exhausted_ingress_clock() {
        let deadline = GitDaemonSessionDeadline::new(
            GitDaemonSessionTimeout::try_new(Duration::from_millis(1)).expect("a non-zero budget"),
            GitDaemonSessionWorkScaling::FLAT,
        );
        std::thread::sleep(Duration::from_millis(5));
        assert!(deadline.expired(), "the tiny envelope has elapsed");

        let processing = GitDaemonReceiveProcessingDeadline::new(
            GitDaemonReceiveProcessingTimeout::try_new(Duration::from_secs(60)).unwrap(),
        );
        let report =
            GitDaemonSessionDeadline::new(timeout_seconds(10), GitDaemonSessionWorkScaling::FLAT);
        let remaining = report.remaining().expect("fresh bounded report clock");
        assert!(
            remaining > Duration::ZERO && remaining <= Duration::from_secs(10),
            "the report uses its selected finite network allowance: {remaining:?}"
        );
        assert!(deadline.expired(), "ingress remains expired");
        assert!(!processing.expired(), "processing gets its own allowance");
        processing.deadline().note_admitted(usize::MAX / 2);
        assert_eq!(
            processing.deadline().budget(),
            Duration::from_secs(60),
            "untrusted bytes cannot extend the processing budget"
        );
    }

    #[test]
    fn the_default_profile_matches_the_documented_envelope() {
        let profile = GitDaemonSessionWorkScaling::DEFAULT;
        assert_eq!(profile.per_byte(), Duration::from_nanos(953));
        assert_eq!(profile.max_extension(), Duration::from_secs(3600));
    }
}

#[cfg(test)]
mod selected_pack_envelope_tests {
    use super::*;
    use fgit_wire::PackOptions;

    /// frankengit-8xyq: packs stream through scratch custody, so the envelope
    /// bounds work and output while the delta window alone bounds memory.
    #[test]
    fn the_selected_pack_envelope_bounds_work_and_the_window_bounds_memory() {
        let config = |envelope: Option<usize>| {
            let config = NodeConfig::new(
                PathBuf::from("/nonexistent"),
                TenantId::from_bytes([0x41; 16]),
                RepositoryId::from_bytes([0x42; 16]),
            );
            match envelope {
                Some(bytes) => config.with_selected_pack_byte_envelope(bytes),
                None => config,
            }
            .selected_pack_limits
        };
        let mib = 1024 * 1024;
        let wide = config(Some(512 * mib));
        assert_eq!(wide.max_total_expanded_bytes, 512 * mib);
        assert_eq!(
            wide.max_input_bytes,
            544 * mib,
            "the output cap widens with the envelope, or packs over 64 MiB never serve"
        );
        assert_eq!(
            wide.max_cached_bytes,
            128 * mib,
            "memory is the delta window"
        );
        for profile in [
            PackWriteProfile::COMPRESSED_V5,
            PackWriteProfile::COMPRESSED_V5_THIN,
        ] {
            assert_eq!(profile.delta_window_bytes, Some(wide.max_cached_bytes));
        }
        // A small envelope keeps its window under its total, so it refuses
        // on the total first.
        let small = config(Some(4_096));
        assert_eq!(
            (small.max_total_expanded_bytes, small.max_cached_bytes),
            (4_096, 4_096)
        );
        // The default serves real repositories: 4 GiB of objects.
        let plain = config(None);
        assert_eq!(plain.max_total_expanded_bytes, 4_096 * mib);
        assert_eq!(plain.max_input_bytes, 4_352 * mib);
        assert_eq!(plain.max_cached_bytes, 128 * mib);
        assert_eq!(
            plain.max_object_bytes,
            PackLimits::default().max_object_bytes
        );
    }

    #[test]
    fn adaptive_pack_selection_preserves_negotiation_and_independent_limits() {
        let baseline = NodeConfig::new(
            PathBuf::from("/nonexistent"),
            TenantId::from_bytes([0x41; 16]),
            RepositoryId::from_bytes([0x42; 16]),
        );
        assert!(!baseline.adaptive_pack_compression());
        let adaptive = baseline.clone().with_adaptive_pack_compression(true);
        assert_eq!(adaptive.selected_pack_limits, baseline.selected_pack_limits);
        assert_eq!(
            adaptive.git_daemon_receive_limits,
            baseline.git_daemon_receive_limits
        );
        assert_eq!(adaptive.max_object_bytes, baseline.max_object_bytes);
        for (original, expected) in [
            (
                PackWriteProfile::COMPRESSED_V5,
                PackWriteProfile::ADAPTIVE_V1,
            ),
            (
                PackWriteProfile::COMPRESSED_V6,
                PackWriteProfile::ADAPTIVE_V1,
            ),
            (
                PackWriteProfile::COMPRESSED_V5_THIN,
                PackWriteProfile::ADAPTIVE_V1_THIN,
            ),
            (
                PackWriteProfile::COMPRESSED_V6_THIN,
                PackWriteProfile::ADAPTIVE_V1_THIN,
            ),
            (
                PackWriteProfile::COMPRESSED_NO_DELTA_V1,
                PackWriteProfile::ADAPTIVE_NO_DELTA_V1,
            ),
            (
                PackWriteProfile::COMPRESSED_NO_DELTA_V2,
                PackWriteProfile::ADAPTIVE_NO_DELTA_V1,
            ),
            (PackWriteProfile::STORED_V1, PackWriteProfile::STORED_V1),
        ] {
            assert_eq!(baseline.select_pack_compression(original), original);
            let selected = adaptive.select_pack_compression(original);
            assert_eq!(selected, expected);
            assert_eq!(selected.thin, original.thin);
            assert_eq!(selected.delta_window, original.delta_window);
            assert_eq!(selected.delta_window_bytes, original.delta_window_bytes);
            assert_eq!(selected.max_delta_depth, original.max_delta_depth);
        }
        assert!(
            !adaptive
                .with_adaptive_pack_compression(false)
                .adaptive_pack_compression()
        );
    }

    #[test]
    fn a_blob_serving_opt_in_preserves_import_and_metadata_limits() {
        let mib = 1024 * 1024;
        let base = NodeConfig::new(
            PathBuf::from("/nonexistent"),
            TenantId::from_bytes([0x41; 16]),
            RepositoryId::from_bytes([0x42; 16]),
        );
        let original_receive = base.git_daemon_receive_limits.clone();
        assert_eq!(base.selected_pack_blob_limit, None);
        assert_eq!(base.fabric_stored_object_limit(), DEFAULT_MAX_OBJECT_BYTES);
        let selected = base.clone().with_selected_pack_blob_limit(96 * mib);
        assert_eq!(selected.max_object_bytes, base.max_object_bytes);
        assert_eq!(selected.selected_pack_blob_limit, Some(96 * mib));
        assert_eq!(selected.selected_pack_limits.max_object_bytes, 96 * mib);
        assert_eq!(selected.git_daemon_receive_limits, original_receive);
        assert_eq!(
            selected.fabric_stored_object_limit(),
            (96 * mib + selected.segment_limits.max_envelope_bytes + 8) as u64,
        );
        assert_eq!(
            selected.selected_pack_limits.max_total_expanded_bytes,
            base.selected_pack_limits.max_total_expanded_bytes,
        );
        let restricted = selected.with_max_object_bytes(4096);
        assert_eq!(restricted.max_object_bytes, 4096);
        assert!(restricted.fabric_stored_object_limit() > 96 * mib as u64);
    }

    #[test]
    fn a_bundle_import_blob_allowance_preserves_serving_and_buffered_limits() {
        let mib = 1024 * 1024;
        let base = NodeConfig::new(
            PathBuf::from("/nonexistent"),
            TenantId::from_bytes([0x41; 16]),
            RepositoryId::from_bytes([0x42; 16]),
        );
        let imported = base.clone().with_bundle_import_blob_limit(96 * mib);
        assert_eq!(imported.bundle_import_blob_limit(), Some(96 * mib));
        assert_eq!(imported.max_object_bytes, base.max_object_bytes);
        assert_eq!(imported.selected_pack_limits, base.selected_pack_limits);
        assert_eq!(imported.selected_pack_blob_limit(), None);
        assert_eq!(
            imported.git_daemon_receive_limits,
            base.git_daemon_receive_limits
        );
        assert_eq!(
            imported.fabric_stored_object_limit(),
            (96 * mib + imported.segment_limits.max_envelope_bytes + 8) as u64
        );
        let both = imported.with_selected_pack_blob_limit(128 * mib);
        assert_eq!(both.bundle_import_blob_limit(), Some(96 * mib));
        assert_eq!(both.selected_pack_blob_limit(), Some(128 * mib));
        assert_eq!(
            both.fabric_stored_object_limit(),
            (128 * mib + both.segment_limits.max_envelope_bytes + 8) as u64
        );
    }

    fn pack_request(sideband: bool) -> PackRequest {
        PackRequest {
            version: UploadPackVersion::V1,
            wants: Vec::new(),
            haves: Vec::new(),
            shallows: Vec::new(),
            deepen: None,
            deepen_since: None,
            deepen_not: Vec::new(),
            filter: None,
            options: if sideband {
                PackOptions::SIDE_BAND_64K
            } else {
                PackOptions::NONE
            },
        }
    }

    #[test]
    fn a_pack_build_refusal_reaches_a_sideband_client_as_one_fatal_band() {
        let message = "selected pack exceeds the configured write envelope: 135690048 > 134217728 expanded bytes";
        let mut sink = Vec::new();
        emit_pack_build_refusal(
            &mut sink,
            &pack_request(true),
            message,
            &WireLimits::default(),
        )
        .expect("the refusal emission encodes");

        // Decode the pkt-line frames: exactly one band-3 (Fatal) packet whose
        // payload carries the refusal text, then the terminal flush.
        let mut offset = 0;
        let mut fatal_payloads = 0;
        let mut saw_flush = false;
        while offset < sink.len() {
            let header = std::str::from_utf8(&sink[offset..offset + 4]).expect("hex header");
            let length = usize::from_str_radix(header, 16).expect("hex parses");
            if length == 0 {
                saw_flush = true;
                offset += 4;
                continue;
            }
            let frame = &sink[offset + 4..offset + length];
            assert_eq!(frame[0], 3, "the refusal rides the Fatal band");
            fatal_payloads += 1;
            assert!(
                frame[1..]
                    .windows(message.len())
                    .any(|w| w == message.as_bytes()),
                "the band payload carries the exact refusal text"
            );
            offset += length;
        }
        assert_eq!(fatal_payloads, 1, "exactly one Fatal packet");
        assert!(saw_flush, "a flush terminates the notice");
    }

    #[test]
    fn a_pack_build_refusal_without_sideband_writes_nothing() {
        let mut sink = Vec::new();
        emit_pack_build_refusal(
            &mut sink,
            &pack_request(false),
            "anything",
            &WireLimits::default(),
        )
        .expect("a sideband-less client is a no-op");
        assert!(sink.is_empty(), "no bytes without a negotiated sideband");
    }
}
