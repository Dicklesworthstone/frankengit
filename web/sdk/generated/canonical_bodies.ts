// GENERATED FILE - DO NOT EDIT.
//
// Produced by `cargo run -p fgit-schema --bin fgit-schema-gen -- generate`.
// The generator is a repository-owned command: no build script, no proc
// macro, no network. `... -- check` refuses if this file differs from what
// the current descriptors produce, so an edit here fails the fast lane
// instead of drifting.

/** An algorithm-tagged digest. `bytes` is lowercase hex. */
export interface Digest {
  algorithm: number;
  bytes: string;
}

/** A native Git object identity. `bytes` is lowercase hex. */
export interface GitOid {
  algorithm: number;
  bytes: string;
}

/** A schema identifier. */
export interface SchemaId {
  family: string;
  major: number;
  minor: number;
}

/** A domain-bound derived identity. */
export interface DerivedId {
  algorithm: number;
  domain: string;
  codec_major: number;
  codec_minor: number;
  digest: string;
}

/** One terminal decision within a batch, in the batch's own order. */
export interface RepositoryDecision {
  /** Sealed transaction the decision belongs to. */
  tx_id: DerivedId;
  /** Position in the terminal-decision order, refusals included. */
  decision_sequence: string;
  /** The terminal outcome. */
  outcome: DecisionOutcome;
}

/** One native Merkle path, in the wire order consumed by the shared verifier. */
export interface VerifiedReadMerkleProofPayload {
  /** Zero-based ordered-leaf position the path proves. */
  index: string;
  /** Exact number of leaves in the committed tree. */
  leaf_count: string;
  /** Bottom-up sibling digest bodies, without an algorithm tag because the enclosing proof layout selects it. */
  siblings: string[];
}

/** One ordered ref-state neighbour and its membership path. */
export interface RefStateNeighbour {
  /** Validated raw ref-name bytes, length-prefixed on the wire. */
  name: string;
  /** Native object identity carried by the neighbour leaf. */
  oid: GitOid;
  /** Membership path proving this exact neighbour under the pinned ref root. */
  proof: VerifiedReadMerkleProofPayload;
}

/** Version-one repository configuration body carried inline by a verified read. */
export interface RepositoryConfigurationV1 {
  /** Authenticated root layout needed to interpret the head roots. */
  root_layout: number;
  /** Permanent native Git object identity algorithm. */
  object_format: number;
  /** Ordered raw visibility-rule bytes; the last matching rule wins. */
  hidden_ref_rules: string[];
}

/** Version-two repository configuration carrying the minted incarnation identity. */
export interface RepositoryIncarnationConfigurationV2 {
  /** Authenticated root layout needed to interpret the head roots. */
  root_layout: number;
  /** Permanent native Git object identity algorithm. */
  object_format: number;
  /** Minted incarnation preventing a delete/recreate location alias. */
  repository_incarnation_id: string;
}

/** An authenticated object-closure leaf adjacent to the absent identity. */
export interface ObjectClosureNeighbour {
  /** The authenticated neighbouring object identity. */
  oid: GitOid;
  /** The proof binding this neighbour to the committed closure root. */
  proof: VerifiedReadMerkleProofPayload;
}

/** Version-2.1 repository configuration carrying the incarnation identity and bound policy root. */
export interface RepositoryIncarnationConfigurationV21 {
  /** Authenticated root layout needed to interpret the head roots. */
  root_layout: number;
  /** Permanent native Git object identity algorithm. */
  object_format: number;
  /** Minted incarnation preventing a delete/recreate location alias. */
  repository_incarnation_id: string;
  /** Policy root bound to this incarnation, absent when none is published. */
  policy_root?: Digest;
}

/** Version-2.2 repository configuration carrying incarnation identity, optional policy root, and optional capability-revocation root. */
export interface RepositoryIncarnationConfigurationV22 {
  /** Authenticated root layout needed to interpret the head roots. */
  root_layout: number;
  /** Permanent native Git object identity algorithm. */
  object_format: number;
  /** Minted incarnation preventing a delete/recreate location alias. */
  repository_incarnation_id: string;
  /** Policy root bound to this incarnation, absent when none is published. */
  policy_root?: Digest;
  /** Capability-revocation generation root bound to this incarnation, absent when none is published. */
  capability_revocation_root?: Digest;
}

/** One canonical forge-position frontier entry committing stream, predecessor position, event count, and event-batch root. */
export interface ForgePositionLeafV2 {
  /** Canonical forge-stream ASCII slug. */
  stream: string;
  /** Logical stream position immediately before the retained batch. */
  predecessor_position: string;
  /** Number of ordered events in the retained batch (nonzero). */
  event_count: number;
  /** Immutable event-batch commitment for this forge-stream frontier. */
  event_batch_root: Digest;
}

/** An authenticated forge-position leaf and its Merkle path bracketing an absence gap. */
export interface ForgePositionNeighbourV2 {
  /** Canonical forge-position frontier entry for this neighbour. */
  entry: ForgePositionLeafV2;
  /** Membership path for the neighbour leaf. */
  proof: VerifiedReadMerkleProofPayload;
}

/** The terminal outcome of one decision: committed, or refused with a reason. */
export type DecisionOutcome =
  | DecisionOutcomeCommitted
  | DecisionOutcomeRefused;

/** The decision committed, naming the record it produced. */
export interface DecisionOutcomeCommitted {
  /** The raw wire byte that selects this variant. */
  discriminant: 1;
  /** The Repository Commit Record this decision produced. */
  repository_commit_id: DerivedId;
}

/** The decision was refused, naming the reason and the evidence record. */
export interface DecisionOutcomeRefused {
  /** The raw wire byte that selects this variant. */
  discriminant: 2;
  /** Terminal refusal reason, from the closed refusal vocabulary. */
  code: number;
  /** The refusal record carrying the evidence. */
  refusal_record_id: DerivedId;
}

/** A version-tagged configuration body, inlined only when the answer needs one. */
export type VerifiedReadConfiguration =
  | VerifiedReadConfigurationRepositoryV1
  | VerifiedReadConfigurationRepositoryIncarnationV2
  | VerifiedReadConfigurationRepositoryIncarnationV2_1
  | VerifiedReadConfigurationRepositoryIncarnationV2_2;

/** RepositoryConfigurationBody schema v1.2. */
export interface VerifiedReadConfigurationRepositoryV1 {
  /** The raw wire byte that selects this variant. */
  discriminant: 1;
  /** Exact V1 configuration payload, without a nested canonical frame. */
  body: RepositoryConfigurationV1;
}

/** RepositoryIncarnationConfigurationBody schema v2.0. */
export interface VerifiedReadConfigurationRepositoryIncarnationV2 {
  /** The raw wire byte that selects this variant. */
  discriminant: 2;
  /** Exact V2 configuration payload, without a nested canonical frame. */
  body: RepositoryIncarnationConfigurationV2;
}

/** RepositoryIncarnationConfigurationBodyV2_1 schema v2.1, carrying the policy root. */
export interface VerifiedReadConfigurationRepositoryIncarnationV2_1 {
  /** The raw wire byte that selects this variant. */
  discriminant: 3;
  /** Exact V2.1 configuration payload, without a nested canonical frame. */
  body: RepositoryIncarnationConfigurationV21;
}

/** RepositoryIncarnationConfigurationBodyV2_2 schema v2.2, carrying policy and capability-revocation roots. */
export interface VerifiedReadConfigurationRepositoryIncarnationV2_2 {
  /** The raw wire byte that selects this variant. */
  discriminant: 4;
  /** Exact V2.2 configuration payload, without a nested canonical frame. */
  body: RepositoryIncarnationConfigurationV22;
}

/** An absence proof selected by the requested name's ordered position. */
export type RefStateNonMembershipProof =
  | RefStateNonMembershipProofEmptyState
  | RefStateNonMembershipProofBeforeFirst
  | RefStateNonMembershipProofBetween
  | RefStateNonMembershipProofAfterLast
  | RefStateNonMembershipProofHeadOnly;

/** The committed ref-state tree has no leaves. */
export interface RefStateNonMembershipProofEmptyState {
  /** The raw wire byte that selects this variant. */
  discriminant: 0;
}

/** The requested name orders strictly before the authenticated first leaf. */
export interface RefStateNonMembershipProofBeforeFirst {
  /** The raw wire byte that selects this variant. */
  discriminant: 1;
  /** The authenticated first neighbour. */
  first: RefStateNeighbour;
}

/** The requested name orders strictly between two adjacent authenticated leaves. */
export interface RefStateNonMembershipProofBetween {
  /** The raw wire byte that selects this variant. */
  discriminant: 2;
  /** The authenticated predecessor neighbour. */
  predecessor: RefStateNeighbour;
  /** The authenticated successor neighbour. */
  successor: RefStateNeighbour;
}

/** The requested name orders strictly after the authenticated last leaf. */
export interface RefStateNonMembershipProofAfterLast {
  /** The raw wire byte that selects this variant. */
  discriminant: 3;
  /** The authenticated last neighbour. */
  last: RefStateNeighbour;
}

/** The V2 tree contains only its mandatory typed HEAD leaf; invalid under V1. */
export interface RefStateNonMembershipProofHeadOnly {
  /** The raw wire byte that selects this variant. */
  discriminant: 4;
  /** Exact optional symbolic branch target, including an unborn branch. */
  head_target?: string;
}

/** One proof answer; unknown tags cannot be skipped and must refuse. */
export type VerifiedReadAnswer =
  | VerifiedReadAnswerRefMembership
  | VerifiedReadAnswerOutcomeMembership
  | VerifiedReadAnswerAuthorizedRefAbsence;

/** One named ref and a path proving its membership in the pinned ref root. */
export interface VerifiedReadAnswerRefMembership {
  /** The raw wire byte that selects this variant. */
  discriminant: 1;
  /** Validated claimed ref-name bytes. */
  name: string;
  /** Claimed native object identity. */
  oid: GitOid;
  /** Membership path for the named ref leaf. */
  proof: VerifiedReadMerkleProofPayload;
}

/** One terminal decision and a path proving its outcome-index membership. */
export interface VerifiedReadAnswerOutcomeMembership {
  /** The raw wire byte that selects this variant. */
  discriminant: 2;
  /** Canonical terminal decision selected by the transaction identity. */
  decision: RepositoryDecision;
  /** Membership path for the canonical outcome leaf. */
  proof: VerifiedReadMerkleProofPayload;
}

/** A disclosure-authorized requested name and ordered non-membership witness. */
export interface VerifiedReadAnswerAuthorizedRefAbsence {
  /** The raw wire byte that selects this variant. */
  discriminant: 3;
  /** Validated requested ref-name bytes; authorization happened before lookup. */
  name: string;
  /** Ordered absence witness under the pinned ref root. */
  proof: RefStateNonMembershipProof;
}

/** An absence proof selected by the requested object identity's ordered position. */
export type ObjectClosureNonMembershipProof =
  | ObjectClosureNonMembershipProofEmptyClosure
  | ObjectClosureNonMembershipProofBeforeFirst
  | ObjectClosureNonMembershipProofBetween
  | ObjectClosureNonMembershipProofAfterLast;

/** The committed object closure has no leaves. */
export interface ObjectClosureNonMembershipProofEmptyClosure {
  /** The raw wire byte that selects this variant. */
  discriminant: 0;
}

/** The requested identity orders strictly before the authenticated first leaf. */
export interface ObjectClosureNonMembershipProofBeforeFirst {
  /** The raw wire byte that selects this variant. */
  discriminant: 1;
  /** The authenticated first neighbour. */
  first: ObjectClosureNeighbour;
}

/** The requested identity orders strictly between two adjacent leaves. */
export interface ObjectClosureNonMembershipProofBetween {
  /** The raw wire byte that selects this variant. */
  discriminant: 2;
  /** The authenticated predecessor neighbour. */
  predecessor: ObjectClosureNeighbour;
  /** The authenticated successor neighbour. */
  successor: ObjectClosureNeighbour;
}

/** The requested identity orders strictly after the authenticated last leaf. */
export interface ObjectClosureNonMembershipProofAfterLast {
  /** The raw wire byte that selects this variant. */
  discriminant: 3;
  /** The authenticated last neighbour. */
  last: ObjectClosureNeighbour;
}

/** Authority-bound witness deriving object_closure_root strictly from the client-pinned authority head. */
export type ObjectClosureWitness =
  | ObjectClosureWitnessGenesisEmpty
  | ObjectClosureWitnessSelectedCommitRecord;

/** Genesis empty closure when latest_committed_rcr_id and latest_repository_sequence are absent. */
export interface ObjectClosureWitnessGenesisEmpty {
  /** The raw wire byte that selects this variant. */
  discriminant: 0;
}

/** The committed RepositoryCommitRecord whose identity equals pinned.latest_committed_rcr_id. */
export interface ObjectClosureWitnessSelectedCommitRecord {
  /** The raw wire byte that selects this variant. */
  discriminant: 1;
  /** Exact RepositoryCommitRecord payload carrying object_closure_root. */
  record: RcrV1;
}

/** Ordered absence witness proving a forge stream is absent from the cardinality-wrapped V2 forge-position Merkle tree. */
export type ForgePositionNonMembershipProofV2 =
  | ForgePositionNonMembershipProofV2EmptyState
  | ForgePositionNonMembershipProofV2BeforeFirst
  | ForgePositionNonMembershipProofV2Between
  | ForgePositionNonMembershipProofV2AfterLast;

/** The canonical forge-position map has zero committed streams. */
export interface ForgePositionNonMembershipProofV2EmptyState {
  /** The raw wire byte that selects this variant. */
  discriminant: 0;
}

/** The requested stream orders strictly before the authenticated first leaf. */
export interface ForgePositionNonMembershipProofV2BeforeFirst {
  /** The raw wire byte that selects this variant. */
  discriminant: 1;
  /** The authenticated first neighbour. */
  first: ForgePositionNeighbourV2;
}

/** The requested stream orders strictly between two adjacent authenticated leaves. */
export interface ForgePositionNonMembershipProofV2Between {
  /** The raw wire byte that selects this variant. */
  discriminant: 2;
  /** The authenticated predecessor neighbour. */
  predecessor: ForgePositionNeighbourV2;
  /** The authenticated successor neighbour. */
  successor: ForgePositionNeighbourV2;
}

/** The requested stream orders strictly after the authenticated last leaf. */
export interface ForgePositionNonMembershipProofV2AfterLast {
  /** The raw wire byte that selects this variant. */
  discriminant: 3;
  /** The authenticated last neighbour. */
  last: ForgePositionNeighbourV2;
}

/** One V2 proof answer including authority-bound object membership and absence variants. */
export type VerifiedReadAnswerV2 =
  | VerifiedReadAnswerV2RefMembership
  | VerifiedReadAnswerV2OutcomeMembership
  | VerifiedReadAnswerV2AuthorizedRefAbsence
  | VerifiedReadAnswerV2ObjectMembership
  | VerifiedReadAnswerV2AuthorizedObjectAbsence
  | VerifiedReadAnswerV2ForgePositionMembership
  | VerifiedReadAnswerV2AuthorizedForgePositionAbsence;

/** One named ref and a path proving its membership in the pinned ref root. */
export interface VerifiedReadAnswerV2RefMembership {
  /** The raw wire byte that selects this variant. */
  discriminant: 1;
  /** Validated claimed ref-name bytes. */
  name: string;
  /** Claimed native object identity. */
  oid: GitOid;
  /** Membership path for the named ref leaf. */
  proof: VerifiedReadMerkleProofPayload;
}

/** One terminal decision and a path proving its outcome-index membership. */
export interface VerifiedReadAnswerV2OutcomeMembership {
  /** The raw wire byte that selects this variant. */
  discriminant: 2;
  /** Canonical terminal decision selected by the transaction identity. */
  decision: RepositoryDecision;
  /** Membership path for the canonical outcome leaf. */
  proof: VerifiedReadMerkleProofPayload;
}

/** A disclosure-authorized requested name and ordered non-membership witness. */
export interface VerifiedReadAnswerV2AuthorizedRefAbsence {
  /** The raw wire byte that selects this variant. */
  discriminant: 3;
  /** Validated requested ref-name bytes; authorization happened before lookup. */
  name: string;
  /** Ordered absence witness under the pinned ref root. */
  proof: RefStateNonMembershipProof;
}

/** One object identity, its authority-bound commit witness, and its Merkle membership proof. */
export interface VerifiedReadAnswerV2ObjectMembership {
  /** The raw wire byte that selects this variant. */
  discriminant: 4;
  /** Claimed native object identity. */
  oid: GitOid;
  /** Authority-bound witness selecting object_closure_root from the pinned head. */
  witness: ObjectClosureWitness;
  /** Membership path for the object leaf. */
  proof: VerifiedReadMerkleProofPayload;
}

/** A disclosure-authorized absent object identity, its authority-bound commit witness, and its ordered Merkle non-membership proof. */
export interface VerifiedReadAnswerV2AuthorizedObjectAbsence {
  /** The raw wire byte that selects this variant. */
  discriminant: 5;
  /** Requested absent object identity; authorization happened before lookup. */
  oid: GitOid;
  /** Authority-bound witness selecting object_closure_root from the pinned head. */
  witness: ObjectClosureWitness;
  /** Ordered absence witness under the authority-bound object closure root. */
  proof: ObjectClosureNonMembershipProof;
}

/** One canonical forge-position frontier entry and its membership path under the pinned head's forge_position_root. */
export interface VerifiedReadAnswerV2ForgePositionMembership {
  /** The raw wire byte that selects this variant. */
  discriminant: 6;
  /** Canonical forge-position frontier entry claimed by the serving cell. */
  entry: ForgePositionLeafV2;
  /** Membership path under forge-position-merkle v2.0. */
  proof: VerifiedReadMerkleProofPayload;
}

/** A disclosure-authorized absent forge stream and its ordered V2 Merkle non-membership proof. */
export interface VerifiedReadAnswerV2AuthorizedForgePositionAbsence {
  /** The raw wire byte that selects this variant. */
  discriminant: 7;
  /** Validated requested forge-stream label; authorization happened before lookup. */
  stream: string;
  /** Ordered absence witness under the pinned head's forge_position_root. */
  proof: ForgePositionNonMembershipProofV2;
}

/** Client-advertised verified-read response capability tier. */
export type VerifiedReadCapability =
  | VerifiedReadCapabilityUnproven
  | VerifiedReadCapabilityEnvelopeV1
  | VerifiedReadCapabilityEnvelopeV2;

/** Client accepts unproven answers without Merkle witnesses. */
export interface VerifiedReadCapabilityUnproven {
  /** The raw wire byte that selects this variant. */
  discriminant: 0;
}

/** Client accepts V1 ref and outcome proof envelopes. */
export interface VerifiedReadCapabilityEnvelopeV1 {
  /** The raw wire byte that selects this variant. */
  discriminant: 1;
}

/** Client accepts V2 ref, outcome, and authority-bound object proof envelopes. */
export interface VerifiedReadCapabilityEnvelopeV2 {
  /** The raw wire byte that selects this variant. */
  discriminant: 2;
}

/** Tagged question target inside a verified-read query envelope. */
export type VerifiedReadQueryTarget =
  | VerifiedReadQueryTargetRef
  | VerifiedReadQueryTargetOutcome
  | VerifiedReadQueryTargetObject
  | VerifiedReadQueryTargetForgePosition;

/** Query membership or authorized absence of one ref name. */
export interface VerifiedReadQueryTargetRef {
  /** The raw wire byte that selects this variant. */
  discriminant: 1;
  /** Validated requested ref-name bytes. */
  name: string;
}

/** Query terminal outcome membership for one transaction identity. */
export interface VerifiedReadQueryTargetOutcome {
  /** The raw wire byte that selects this variant. */
  discriminant: 2;
  /** Requested sealed transaction identity. */
  tx_id: DerivedId;
}

/** Query membership or authorized absence of one native object identity. */
export interface VerifiedReadQueryTargetObject {
  /** The raw wire byte that selects this variant. */
  discriminant: 3;
  /** Requested native object identity. */
  oid: GitOid;
}

/** Query membership or authorized absence of one canonical forge stream. */
export interface VerifiedReadQueryTargetForgePosition {
  /** The raw wire byte that selects this variant. */
  discriminant: 4;
  /** Validated requested forge-stream label. */
  stream: string;
}

/**
 * The one value whose conditional replacement publishes repository state.
 *
 * schema authority-head v1.0, domain frankengit/authority-head/v1
 */
export interface AuthorityHeadV1 {
  /** Repository this head governs. */
  repository_id: string;
  /** Monotone head generation. */
  generation: string;
  /** Exact predecessor head, absent only for the genesis head. */
  predecessor_head_id?: DerivedId;
  /** Most recent decision batch, absent before the first decision. */
  decision_tail_id?: DerivedId;
  /** Latest terminal-decision position, absent before the first decision. */
  latest_decision_sequence?: string;
  /** Latest committed record, absent before the first commit. */
  latest_committed_rcr_id?: DerivedId;
  /** Latest committed-transition position, absent before the first commit. */
  latest_repository_sequence?: string;
  /** Root over the current ref state. */
  ref_root: Digest;
  /** Root over the current forge position. */
  forge_position_root: Digest;
  /** Root over the rebuildable outcome index. */
  outcome_index_root: Digest;
  /** Root over the current retention state. */
  retention_root: Digest;
  /** Root over the current external-effect outbox. */
  outbox_root: Digest;
  /** Root over the configuration needed to interpret this head. */
  configuration_root: Digest;
  /** Current policy epoch. */
  policy_epoch: string;
  /** Current format and algorithm registry epoch. */
  format_registry_epoch: string;
  /** Most recent checkpoint capsule, when one exists. */
  last_checkpoint_id?: DerivedId;
}

/**
 * The batch of terminal decisions published against one authority head.
 *
 * schema decision-batch v1.1, domain frankengit/decision-batch/v1
 */
export interface DecisionBatchV1 {
  /** Repository the batch belongs to. */
  repository_id: string;
  /** Head this batch was prepared against. */
  predecessor_head_id: DerivedId;
  /** Generation of that head, which makes the basis check monotone. */
  predecessor_head_generation: string;
  /** Decision-sequence position of the first decision in the batch. */
  first_decision_sequence: string;
  /** Terminal decisions, in deterministic batch order. */
  decisions: RepositoryDecision[];
  /** Commit records for the committed decisions, in repository order. */
  committed_rcrs: RcrV1[];
  /** Root over the resulting ref state. */
  resulting_ref_root: Digest;
  /** Root over the resulting forge position. */
  resulting_forge_position_root: Digest;
  /** Root over the rebuildable outcome index. */
  resulting_outcome_index_root: Digest;
  /** Root over the resulting retention state. */
  resulting_retention_root: Digest;
  /** Root over the resulting external-effect outbox. */
  resulting_outbox_root: Digest;
  /** Policy epoch after the batch. */
  resulting_policy_epoch: string;
  /** Merkle commitment over this batch's ordered decision evidence. */
  batch_evidence_root: Digest;
  /** Compaction generation bound by this publication, when it publishes one. */
  compaction_generation_link?: Digest;
}

/**
 * The terminal record of one refused transaction, with the evidence behind it.
 *
 * schema refusal-record v1.0, domain frankengit/refusal-record/v1
 */
export interface RefusalRecordV1 {
  /** Sealed transaction that was refused. */
  tx_id: DerivedId;
  /** Seal the refusal is bound to. */
  seal_id: DerivedId;
  /** Position in the terminal-decision order. */
  decision_sequence: string;
  /** Terminal refusal reason, drawn from the closed refusal vocabulary. */
  code: number;
  /** Policy epoch the refusal was decided under. */
  policy_epoch: string;
  /** Human-readable detail, bounded by MAX_REFUSAL_DETAIL_LEN. */
  detail: string;
  /** Root over the evidence that supports the refusal. */
  evidence_root: Digest;
}

/**
 * The canonical source and forge mutation record for one committed logical transaction.
 *
 * schema rcr v1.0, domain frankengit/rcr/v1
 */
export interface RcrV1 {
  /** Repository the record belongs to. */
  repository_id: string;
  /** Position in the committed-transition order. */
  repository_sequence: string;
  /** Previously committed record, absent only at repository creation. */
  parent_rcr_id?: DerivedId;
  /** Sealed transaction this record commits. */
  tx_id: DerivedId;
  /** Immutable principal and capability snapshot the decision used. */
  principal_snapshot_id: DerivedId;
  /** Digest binding the client-visible semantic request. */
  canonical_request_digest: Digest;
  /** Root over the ref changes this record applies. */
  ref_delta_root: Digest;
  /** Root over the resulting ref state. */
  resulting_ref_root: Digest;
  /** Root over the validated object closure. */
  object_closure_root: Digest;
  /** Root over the forge events committed with the ref changes. */
  forge_event_batch_root: Digest;
  /** Root over the resulting forge position. */
  resulting_forge_position_root: Digest;
  /** Policy epoch the decision was evaluated under. */
  policy_epoch: string;
  /** Root over the policy decision evidence. */
  policy_decision_root: Digest;
  /** Root over the invariant evidence. */
  invariant_evidence_root: Digest;
  /** Root over the external-effect obligations this record owes. */
  outbox_effect_root: Digest;
  /** Root over the retention change this record makes. */
  retention_delta_root: Digest;
}

/**
 * The sealed, immutable statement of one logical mutation request.
 *
 * schema txn-seal v1.0, domain frankengit/txn-seal/v1
 */
export interface TxnSealV1 {
  /** Identity of the sealed logical mutation. */
  tx_id: DerivedId;
  /** Owning tenant. */
  tenant_id: string;
  /** Target repository. */
  repository_id: string;
  /** Principal the gateway authenticated. */
  authenticated_principal_id: string;
  /** Digest of the client's idempotency key. */
  idempotency_key_digest: Digest;
  /** Digest binding every client-visible semantic field of the request. */
  canonical_request_digest: Digest;
  /** Schema of the request that was canonicalized. */
  request_schema: SchemaId;
}

/**
 * A canonical transport body for the native Merkle proof verifier.
 *
 * schema verified-read-merkle-proof v1.0, domain frankengit/verified-read-merkle-proof/v1
 */
export interface VerifiedReadMerkleProofV1 {
  /** Zero-based ordered-leaf position the path proves. */
  index: string;
  /** Exact number of leaves in the committed tree. */
  leaf_count: string;
  /** Bottom-up sibling digest bodies, without an algorithm tag because the enclosing proof layout selects it. */
  siblings: string[];
}

/**
 * A canonical ordered ref-state non-membership witness for the shared Merkle verifier.
 *
 * schema verified-read-ref-non-membership-proof v1.0, domain frankengit/verified-read-ref-non-membership-proof/v1
 */
export interface VerifiedReadRefNonMembershipProofV1 {
  /** The historical empty, V2 HEAD-only, boundary, or between-neighbours absence shape. */
  proof: RefStateNonMembershipProof;
}

/**
 * A canonical ordered object-closure non-membership witness for the shared Merkle verifier.
 *
 * schema verified-read-object-non-membership-proof v1.0, domain frankengit/verified-read-object-non-membership-proof/v1
 */
export interface VerifiedReadObjectNonMembershipProofV1 {
  /** The empty, boundary, or between-neighbours absence shape. */
  proof: ObjectClosureNonMembershipProof;
}

/**
 * A canonical ordered V2 forge-position non-membership witness for the shared Merkle verifier.
 *
 * schema verified-read-forge-position-non-membership-proof v2.0, domain frankengit/verified-read-forge-position-non-membership-proof/v2
 */
export interface VerifiedReadForgePositionNonMembershipProofV2 {
  /** The empty, boundary, or between-neighbours absence shape. */
  proof: ForgePositionNonMembershipProofV2;
}

/**
 * A relayed answer whose proof verifies only against the client's independently pinned authority head.
 *
 * schema verified-read-envelope v1.0, domain frankengit/verified-read-envelope/v1
 */
export interface VerifiedReadEnvelopeV1 {
  /** Verified-read envelope grammar version; V1 is the only accepted value in this build. */
  version: number;
  /** Carried authority head, compared byte-for-byte to the client pin. */
  head: AuthorityHeadV1;
  /** Exact optional configuration body required to interpret the selected root layout. */
  configuration?: VerifiedReadConfiguration;
  /** The ref, outcome, or authorization-gated absence claim and its witness. */
  answer: VerifiedReadAnswer;
}

/**
 * A version-two relayed answer whose ref, outcome, or authority-bound object proof verifies strictly against the client's pinned authority head.
 *
 * schema verified-read-envelope-v2 v2.0, domain frankengit/verified-read-envelope/v2
 */
export interface VerifiedReadEnvelopeV2V2 {
  /** Verified-read envelope grammar version; V2 (2) is the only accepted value for this family. */
  version: number;
  /** Carried authority head, compared byte-for-byte to the client pin. */
  head: AuthorityHeadV1;
  /** Exact optional configuration body required to interpret the selected root layout. */
  configuration?: VerifiedReadConfiguration;
  /** The ref, outcome, or authority-bound object membership/absence claim and its witness. */
  answer: VerifiedReadAnswerV2;
}

/**
 * A canonical verified-read query carrying the client capability tier and ref, outcome, or object target.
 *
 * schema verified-read-query v1.0, domain frankengit/verified-read-query/v1
 */
export interface VerifiedReadQueryV1 {
  /** Verified-read query grammar version; V1 (1) is the only accepted value. */
  version: number;
  /** Maximum verified-read response capability accepted by the querying client. */
  capability: VerifiedReadCapability;
  /** The ref, outcome, or object question being asked. */
  target: VerifiedReadQueryTarget;
}

/**
 * One attempt to create a repository, keyed so a retry is recognisable as the same attempt.
 *
 * schema repository-creation-attempt v1.0, domain frankengit/repository-creation-attempt/v1
 */
export interface RepositoryCreationAttemptV1 {
  /** Tenant the attempt is made under. */
  tenant_id: string;
  /** Repository the attempt would create. */
  repository_id: string;
  /** Storage root layout version selected at creation. */
  root_layout: number;
  /** Permanent native Git object identity algorithm. */
  object_format: number;
  /** Digest of the caller's idempotency key; a retry carrying it is the same attempt. */
  idempotency_key_digest: Digest;
  /** Incarnation this attempt would establish. */
  repository_incarnation_id: string;
}

/**
 * The ordered raw visibility rules a repository applies to ref advertisement.
 *
 * schema hidden-ref-policy v1.0, domain frankengit/hidden-ref-policy/v1
 */
export interface HiddenRefPolicyV1 {
  /** Ordered raw visibility-rule bytes; the last matching rule wins. */
  rules: string[];
}

/**
 * Bounded immutable downstream evidence for a canonical outbox lifecycle transition; a receipt alone does not authenticate or publish an effect.
 *
 * schema outbox-delivery-receipt v1.0, domain frankengit/generation/v1
 */
export interface OutboxDeliveryReceiptV1 {
  /** Repository namespace. */
  repository_id: string;
  /** Stable delivery identity as a bounded lowercase ASCII slug. */
  delivery_key: string;
  /** Exact destination identity as a bounded lowercase ASCII slug. */
  destination: string;
  /** Original immutable delivery payload. */
  payload_root: Digest;
  /** Exact canonical obligation state that authorized the observation. */
  predecessor_effect_state_root: Digest;
  /** Closed u16 vocabulary: acknowledged=0, terminally-refused=1, indeterminate=2. */
  disposition: number;
  /** Destination observation bytes. Acknowledged and terminally-refused dispositions require at least one byte; only indeterminate may carry none. */
  evidence: string;
}

/**
 * One immutable outbox obligation state, bound to its original merge and exact predecessor.
 *
 * schema outbox-effect-state v1.0, domain frankengit/generation/v1
 */
export interface OutboxEffectStateV1 {
  /** Repository namespace. */
  repository_id: string;
  /** Stable delivery identity as a bounded lowercase ASCII slug. */
  delivery_key: string;
  /** Original sealed merge transaction. */
  tx_id: DerivedId;
  /** Original immutable merge event payload. */
  payload_root: Digest;
  /** Post-commit lifecycle ordinal, bounded to zero through three by the canonical body. */
  transition_ordinal: number;
  /** Shared resource obligation state: reserved=0, committed=1, deferred=2, escalated=3, acknowledged=4, aborted=5, terminally-failed=6, leaked=7. Initial body requires committed. */
  state: number;
  /** Exact previous body, absent only for the initial committed state. */
  predecessor_root?: Digest;
  /** Previous shared state; must agree with the resolved predecessor body. */
  predecessor_state?: number;
  /** Shared lifecycle event: commit=0, abort=1, acknowledge=2, defer=3, escalate=4, fail-terminally=5, leak=6. Decoder validates predecessor.apply(event) equals state. */
  event?: number;
  /** Immutable observation or reconciliation evidence; acknowledge requires it. */
  evidence_root?: Digest;
}
