// GENERATED FILE - DO NOT EDIT.
//
// Produced by `cargo run -p fgit-schema --bin fgit-schema-gen -- generate`.
// Checked read-only by `fgit-schema-gen check --workspace-root .`; any drift
// fails the fast lane.

import {
  bytesToHex,
  hexToBytes,
  utf8ToHex,
  verifyBlobEnvelopeOffline,
  verifyRefEnvelopeOffline,
  type ObjectFormat,
  type VerifiedBlobResult,
  type VerifiedRefResult,
} from './verified_read.ts';

export const EXPECTED_HTTP_SCHEMA_VERSION = 1;

export interface SchemaRestSurfaceEntry {
  readonly tool: string;
  readonly subsystem: string;
  readonly restApiPath: string;
  readonly readMutation: string;
}

/** Active REST surface catalog derived deterministically from fgit-schema MCP registry. */
export const SCHEMA_REST_SURFACE_CATALOG: readonly SchemaRestSurfaceEntry[] = Object.freeze([
  Object.freeze({ tool: "frankengit_agent_context", subsystem: "agent", restApiPath: "POST /{repository}/api/v1/source/agent-context", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_agent_execute_ecc", subsystem: "agent", restApiPath: "POST /api/v1/agent/execute-ecc", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_agent_recover_ecc", subsystem: "agent", restApiPath: "GET /api/v1/agent/recover-ecc", readMutation: "recovery" }),
  Object.freeze({ tool: "frankengit_agent_situation", subsystem: "agent", restApiPath: "GET /api/v1/agent/situation", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_artifact_inspect", subsystem: "object-fabric", restApiPath: "GET /{repository}/api/v1/artifacts/{artifact_id}", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_artifact_read", subsystem: "object-fabric", restApiPath: "GET /{repository}/api/v1/artifacts/{artifact_id}/content", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_branch_create", subsystem: "git-core", restApiPath: "POST /{repository}/api/v1/source/branches/create", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_branch_delete", subsystem: "git-core", restApiPath: "DELETE /repos/{id}/branches/{ref}", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_branch_rename", subsystem: "git-core", restApiPath: "POST /repos/{id}/branches/{ref}/rename", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_branch_transaction", subsystem: "git-core", restApiPath: "/api/v1/source/branches/transaction", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_branch_update", subsystem: "git-core", restApiPath: "PATCH /repos/{id}/branches/{ref}", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_default_branch", subsystem: "git-core", restApiPath: "GET /{repository}/api/v1/default-branch", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_default_branch_set", subsystem: "git-core", restApiPath: "POST /{repository}/api/v1/default-branch", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_discussion_append_comment", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/discussions/{number}/append-comment", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_discussion_close", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/discussions/{number}/close", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_discussion_comment", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/discussions/{number}/comment", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_discussion_edit", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/discussions/{number}/edit", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_discussion_list", subsystem: "forge", restApiPath: "GET /{repository}/api/v1/discussions", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_discussion_lock", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/discussions/{number}/lock", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_discussion_open", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/discussions/{number}/open", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_discussion_reopen", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/discussions/{number}/reopen", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_discussion_show", subsystem: "forge", restApiPath: "GET /{repository}/api/v1/discussions/{number}", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_discussion_unlock", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/discussions/{number}/unlock", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_events", subsystem: "forge", restApiPath: "GET /repos/{id}/events", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_graph_view", subsystem: "graph", restApiPath: "GET /{repository}/api/v1/graph/views/{view}", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_inbox_automatic", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/notifications/{number}/automatic", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_inbox_list", subsystem: "forge", restApiPath: "GET /{repository}/api/v1/notifications", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_inbox_mute", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/notifications/{number}/mute", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_inbox_read", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/notifications/{number}/read", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_inbox_show", subsystem: "forge", restApiPath: "GET /{repository}/api/v1/notifications/{number}", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_inbox_subscribe", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/notifications/{number}/subscribe", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_inbox_unread", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/notifications/{number}/unread", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_issue_add_assignees", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/issues/{number}/add-assignees", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_issue_add_labels", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/issues/{number}/add-labels", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_issue_append_comment", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/issues/{number}/append-comment", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_issue_assign", subsystem: "forge", restApiPath: "POST /repos/{id}/issues/{number}/assignees", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_issue_clear_milestone", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/issues/{number}/clear-milestone", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_issue_close", subsystem: "forge", restApiPath: "POST /repos/{id}/issues/{number}/close", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_issue_comment", subsystem: "forge", restApiPath: "POST /repos/{id}/issues/{number}/comments", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_issue_edit", subsystem: "forge", restApiPath: "PATCH /repos/{id}/issues/{number}", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_issue_list", subsystem: "forge", restApiPath: "GET /repos/{id}/issues", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_issue_lock", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/issues/{number}/lock", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_issue_open", subsystem: "forge", restApiPath: "POST /repos/{id}/issues", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_issue_reopen", subsystem: "forge", restApiPath: "POST /repos/{id}/issues/{number}/reopen", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_issue_search", subsystem: "forge", restApiPath: "POST /api/v1/issues/search", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_issue_set_milestone", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/issues/{number}/set-milestone", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_issue_show", subsystem: "forge", restApiPath: "GET /repos/{id}/issues/{number}", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_issue_unassign", subsystem: "forge", restApiPath: "DELETE /repos/{id}/issues/{number}/assignees", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_issue_unlock", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/issues/{number}/unlock", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_milestone_close", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/milestones/{number}/close", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_milestone_edit", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/milestones/{number}/edit", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_milestone_list", subsystem: "forge", restApiPath: "GET /{repository}/api/v1/milestones", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_milestone_open", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/milestones/{number}/open", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_milestone_reopen", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/milestones/{number}/reopen", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_milestone_show", subsystem: "forge", restApiPath: "GET /{repository}/api/v1/milestones/{number}", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_protection_set", subsystem: "forge", restApiPath: "PUT /repos/{id}/protection", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_protection_show", subsystem: "forge", restApiPath: "GET /repos/{id}/protection", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_pull_add_labels", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/pulls/{number}/labels/add", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_pull_append_comment", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/pulls/{number}/comments/append", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_pull_check_evidence", subsystem: "forge", restApiPath: "GET /{repository}/api/v1/pulls/{number}/checks/evidence", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_pull_checks", subsystem: "forge", restApiPath: "GET /repos/{id}/pulls/{number}/checks", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_pull_close", subsystem: "forge", restApiPath: "POST /repos/{id}/pulls/{number}/close", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_pull_comment", subsystem: "forge", restApiPath: "POST /repos/{id}/pulls/{number}/comments", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_pull_comments", subsystem: "forge", restApiPath: "GET /repos/{id}/pulls/{number}/comments", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_pull_diff", subsystem: "forge", restApiPath: "GET /repos/{id}/pulls/{number}/diff", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_pull_fast_forward", subsystem: "forge", restApiPath: "POST /repos/{id}/pulls/{number}/fast-forward", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_pull_labels", subsystem: "forge", restApiPath: "GET /{repository}/api/v1/pulls/{number}/labels", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_pull_list", subsystem: "forge", restApiPath: "GET /repos/{id}/pulls", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_pull_merge_reviewed", subsystem: "forge", restApiPath: "POST /repos/{id}/pulls/{number}/merge", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_pull_open", subsystem: "forge", restApiPath: "POST /repos/{id}/pulls", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_pull_reopen", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/pulls/{number}/reopen", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_pull_retarget", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/pulls/{number}/retarget", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_pull_review", subsystem: "forge", restApiPath: "POST /repos/{id}/pulls/{number}/reviews", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_pull_review_dismiss", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/pulls/{number}/reviews/dismiss", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_pull_reviews", subsystem: "forge", restApiPath: "GET /repos/{id}/pulls/{number}/reviews", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_pull_search", subsystem: "forge", restApiPath: "GET /api/v1/pulls/search", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_pull_set_labels", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/pulls/{number}/labels", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_pull_show", subsystem: "forge", restApiPath: "GET /repos/{id}/pulls/{number}", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_pull_update", subsystem: "forge", restApiPath: "PATCH /repos/{id}/pulls/{number}", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_queue_dequeue", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/queues/{number}/dequeue", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_queue_enqueue", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/queues/{number}/enqueue", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_queue_land", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/queues/{number}/land", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_queue_land_candidate", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/queues/{number}/land-candidate", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_queue_land_rebase", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/queues/{number}/land-rebase", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_queue_land_squash", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/queues/{number}/land-squash", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_queue_list", subsystem: "forge", restApiPath: "GET /{repository}/api/v1/queues", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_queue_refresh", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/queues/{number}/refresh", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_queue_reorder", subsystem: "forge", restApiPath: "POST /{repository}/api/v1/queues/{number}/reorder", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_queue_show", subsystem: "forge", restApiPath: "GET /{repository}/api/v1/queues/{number}", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_ref_list", subsystem: "git-core", restApiPath: "GET /repos/{id}/refs", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_source_blame", subsystem: "git-core", restApiPath: "GET /repos/{id}/blame", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_source_blob", subsystem: "git-core", restApiPath: "GET /repos/{id}/blobs", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_source_candidate", subsystem: "git-core", restApiPath: "POST /repos/{id}/candidates/inspect", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_source_compare", subsystem: "git-core", restApiPath: "GET /repos/{id}/compare", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_source_context", subsystem: "search", restApiPath: "/api/v1/source/context-initial", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_source_historical_blob", subsystem: "git-core", restApiPath: "/api/v1/source/historical-blob", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_source_historical_tree", subsystem: "git-core", restApiPath: "/api/v1/source/historical-tree", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_source_initial", subsystem: "search", restApiPath: "/api/v1/source/search-initial", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_source_log", subsystem: "git-core", restApiPath: "/api/v1/source/log", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_source_publish", subsystem: "git-core", restApiPath: "POST /{repository}/api/v1/source/apply", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_source_publish_rebase", subsystem: "git-core", restApiPath: "/api/v1/source/rebase/apply", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_source_ref_history", subsystem: "git-core", restApiPath: "POST /{repository}/api/v1/source/ref-history", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_source_related", subsystem: "git-core", restApiPath: "POST /{repository}/api/v1/source/related", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_source_search", subsystem: "git-core", restApiPath: "GET /repos/{id}/search", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_source_search_batch", subsystem: "git-core", restApiPath: "POST /repos/{id}/search/batch", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_source_search_index", subsystem: "search", restApiPath: "POST /{repository}/api/v1/source/search-index", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_source_symbols", subsystem: "search", restApiPath: "/api/v1/source/search-symbols", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_source_tree", subsystem: "git-core", restApiPath: "GET /repos/{id}/trees", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_source_verified_blob", subsystem: "git-core", restApiPath: "/api/v1/source/verified-blob", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_source_verified_object", subsystem: "git-core", restApiPath: "/api/v1/source/verified-object", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_source_verified_ref", subsystem: "git-core", restApiPath: "/api/v1/source/verified-ref", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_tag_annotate", subsystem: "git-core", restApiPath: "POST /{repository}/api/v1/source/tags/annotated", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_tag_create", subsystem: "git-core", restApiPath: "POST /{repository}/api/v1/source/tags/lightweight", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_tag_delete", subsystem: "git-core", restApiPath: "POST /{repository}/api/v1/source/tags/delete", readMutation: "mutation" }),
  Object.freeze({ tool: "frankengit_tag_inspect", subsystem: "git-core", restApiPath: "POST /{repository}/api/v1/source/tags/inspect", readMutation: "read_only" }),
  Object.freeze({ tool: "frankengit_transaction_outcome", subsystem: "authority", restApiPath: "GET /repos/{id}/transactions/outcomes/{key}", readMutation: "recovery" }),
]);

export interface FrankenGitApiErrorDetails {
  readonly status: number;
  readonly code: string;
  readonly message: string;
  readonly outcomeUnknown: boolean;
  readonly apiVersionMismatch: boolean;
  readonly idempotencyKey?: string;
}

export class FrankenGitApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly outcomeUnknown: boolean;
  readonly apiVersionMismatch: boolean;
  readonly idempotencyKey?: string;

  constructor(details: FrankenGitApiErrorDetails) {
    super(details.message);
    this.name = 'FrankenGitApiError';
    this.status = details.status;
    this.code = details.code;
    this.outcomeUnknown = details.outcomeUnknown;
    this.apiVersionMismatch = details.apiVersionMismatch;
    this.idempotencyKey = details.idempotencyKey;
  }
}

export interface AuthorityWatermark {
  readonly schema_version: number;
  readonly tenant_id: string;
  readonly repository_id: string;
  readonly object_format: ObjectFormat;
  readonly source_head: string;
  readonly snapshot_token: string;
}

export interface SourceTreeEntry {
  readonly name_hex: string;
  readonly object_id: string;
  readonly kind: 'file' | 'executable' | 'directory' | 'symlink' | 'gitlink';
}

export interface SourceTreeResponse extends AuthorityWatermark {
  readonly type: 'source_tree';
  readonly repository_incarnation: string;
  readonly ref: string | null;
  readonly ref_hex: string;
  readonly source_rcr: string;
  readonly source_commit: string;
  readonly root_tree: string;
  readonly object_id: string;
  readonly path_hex: string | null;
  readonly after_hex: string | null;
  readonly limit: number;
  readonly next_after_hex: string | null;
  readonly entries: readonly SourceTreeEntry[];
}

export interface SourceBlobResponse extends AuthorityWatermark {
  readonly type: 'source_blob';
  readonly repository_incarnation: string;
  readonly ref: string | null;
  readonly ref_hex: string;
  readonly source_rcr: string;
  readonly source_commit: string;
  readonly root_tree: string;
  readonly object_id: string;
  readonly path_hex: string | null;
  readonly kind: 'file' | 'executable' | 'symlink';
  readonly total_bytes: number;
  readonly offset: number;
  readonly returned_bytes: number;
  readonly next_offset: number | null;
  readonly content_hex: string;
  readonly symlink_followed: boolean;
}

export interface SourceCommitResponse extends AuthorityWatermark {
  readonly type: 'source_commit';
  readonly repository_incarnation: string;
  readonly ref: string | null;
  readonly ref_hex: string;
  readonly source_rcr: string;
  readonly source_commit: string;
  readonly root_tree: string;
  readonly object_id: string;
  readonly parents: readonly string[];
  readonly body_hex: string;
}

export interface SourceRefRow {
  readonly ref: string | null;
  readonly ref_hex: string;
  readonly object_id: string;
}

export interface SourceRefsResponse extends AuthorityWatermark {
  readonly type: string;
  readonly refs: readonly SourceRefRow[];
  readonly next_after_hex?: string | null;
}

export interface IssueSnapshot {
  readonly number: number;
  readonly version: number;
  readonly state: string;
  readonly title: string;
  readonly body: string;
  readonly labels: readonly string[];
  readonly assignees: readonly string[];
  readonly locked?: boolean;
  readonly comments?: readonly { readonly body: string; readonly version?: number }[];
}

export interface IssuePageResponse extends AuthorityWatermark {
  readonly type: 'issue_page';
  readonly after: number;
  readonly limit: number;
  readonly next_after: number | null;
  readonly issues: readonly IssueSnapshot[];
}

export interface IssueHistoryResponse extends AuthorityWatermark {
  readonly type: 'issue_history';
  readonly found: boolean;
  readonly issue: IssueSnapshot | null;
  readonly after_version: number;
  readonly limit: number;
  readonly next_after_version: number | null;
  readonly events: readonly Record<string, unknown>[];
}

export interface MutationDecisionReceipt {
  readonly type?: string;
  readonly schema_version?: number;
  readonly tx_id?: string;
  readonly decision_sequence?: number | string;
  readonly outcome?: string;
  readonly committed?: boolean;
  readonly source_head?: string;
  readonly snapshot_token?: string;
  readonly idempotency_key?: string;
  readonly [key: string]: unknown;
}

export interface PendingMutationRecord {
  readonly idempotencyKey: string;
  readonly actionLabel: string;
  readonly endpointPath: string;
  readonly formBody: string;
  readonly expectedHead: string | null;
  readonly createdAtMs: number;
  readonly state: 'in_flight' | 'lost_response_recoverable';
}

export interface PendingMutationStore {
  loadAll(): readonly PendingMutationRecord[];
  save(record: PendingMutationRecord): void;
  remove(idempotencyKey: string): void;
  clear(): void;
}

export class MemoryPendingMutationStore implements PendingMutationStore {
  readonly #records = new Map<string, PendingMutationRecord>();

  loadAll(): readonly PendingMutationRecord[] {
    return Array.from(this.#records.values());
  }

  save(record: PendingMutationRecord): void {
    this.#records.set(record.idempotencyKey, record);
  }

  remove(idempotencyKey: string): void {
    this.#records.delete(idempotencyKey);
  }

  clear(): void {
    this.#records.clear();
  }
}

export class BrowserStoragePendingStore implements PendingMutationStore {
  readonly #storage: Storage;
  readonly #storageKey: string;

  constructor(storage: Storage, storageKey = 'frankengit.sdk.pendingMutations.v1') {
    this.#storage = storage;
    this.#storageKey = storageKey;
  }

  loadAll(): readonly PendingMutationRecord[] {
    try {
      const raw = this.#storage.getItem(this.#storageKey);
      if (!raw) return [];
      const parsed: unknown = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      return parsed.filter(
        (row): row is PendingMutationRecord =>
          typeof row === 'object' &&
          row !== null &&
          typeof (row as Record<string, unknown>)['idempotencyKey'] === 'string' &&
          typeof (row as Record<string, unknown>)['endpointPath'] === 'string' &&
          typeof (row as Record<string, unknown>)['formBody'] === 'string',
      );
    } catch {
      return [];
    }
  }

  save(record: PendingMutationRecord): void {
    const existing = this.loadAll().filter((r) => r.idempotencyKey !== record.idempotencyKey);
    existing.push(record);
    this.#storage.setItem(this.#storageKey, JSON.stringify(existing));
  }

  remove(idempotencyKey: string): void {
    const remaining = this.loadAll().filter((r) => r.idempotencyKey !== idempotencyKey);
    if (remaining.length === 0) {
      this.#storage.removeItem(this.#storageKey);
    } else {
      this.#storage.setItem(this.#storageKey, JSON.stringify(remaining));
    }
  }

  clear(): void {
    this.#storage.removeItem(this.#storageKey);
  }
}

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export interface FrankenGitClientOptions {
  /** Base repository URL, e.g. `http://127.0.0.1:8080/repo` (no trailing slash required). */
  readonly repositoryBaseUrl: string;
  readonly objectFormat?: ObjectFormat;
  readonly fetchImpl?: FetchLike;
  readonly cryptoImpl?: Crypto;
  readonly timeoutMs?: number;
  readonly pendingStore?: PendingMutationStore;
}

export interface RequestCallOptions {
  readonly signal?: AbortSignal;
  readonly timeoutMs?: number;
  readonly expectedHead?: string;
}

export interface MutateCallOptions extends RequestCallOptions {
  /** Explicit durable ASCII idempotency key; deterministically derived if omitted. */
  readonly idempotencyKey?: string;
}

function validateRepositoryBaseUrl(raw: string): URL {
  const url = new URL(raw);
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new FrankenGitApiError({
      status: 0,
      code: 'invalid_url',
      message: 'Repository base URL must use http: or https:.',
      outcomeUnknown: false,
      apiVersionMismatch: false,
    });
  }
  const loopback =
    url.hostname === '127.0.0.1' || url.hostname === 'localhost' || url.hostname === '[::1]';
  if (url.protocol === 'http:' && !loopback) {
    throw new FrankenGitApiError({
      status: 0,
      code: 'insecure_origin',
      message: 'HTTPS is required outside trusted loopback.',
      outcomeUnknown: false,
      apiVersionMismatch: false,
    });
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new FrankenGitApiError({
      status: 0,
      code: 'invalid_url',
      message: 'Repository base URL must not carry credentials, query, or fragment.',
      outcomeUnknown: false,
      apiVersionMismatch: false,
    });
  }
  return url;
}

function validateIdempotencyKey(key: string): string {
  if (key.length < 1 || key.length > 256 || !/^[!-~]+$/.test(key)) {
    throw new FrankenGitApiError({
      status: 0,
      code: 'invalid_idempotency_key',
      message: 'Idempotency-Key must be 1..=256 printable ASCII characters.',
      outcomeUnknown: false,
      apiVersionMismatch: false,
    });
  }
  return key;
}

export async function deriveDeterministicIdempotencyKey(
  prefix: string,
  canonicalParts: readonly string[],
  cryptoImpl: Crypto = globalThis.crypto,
): Promise<string> {
  const payload = new TextEncoder().encode([prefix, ...canonicalParts].join('\0'));
  const copy = new Uint8Array(payload.byteLength);
  copy.set(payload);
  const digest = new Uint8Array(await cryptoImpl.subtle.digest('SHA-256', copy));
  return `${prefix}-${bytesToHex(digest).slice(0, 32)}`;
}

export function decodeHexUtf8(hex: string): string {
  return new TextDecoder('utf-8', { fatal: false }).decode(hexToBytes(hex));
}

export class FrankenGitHttpClient {
  readonly #baseUrl: URL;
  readonly #fetch: FetchLike;
  readonly #crypto: Crypto;
  readonly #timeoutMs: number;
  readonly #pendingStore: PendingMutationStore;
  #objectFormat: ObjectFormat;
  #token = '';
  #readOnlyFallback = false;
  #readOnlyReason: string | null = null;
  #lastWatermark: AuthorityWatermark | null = null;

  constructor(options: FrankenGitClientOptions) {
    this.#baseUrl = validateRepositoryBaseUrl(options.repositoryBaseUrl);
    const fn: FetchLike = options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
    this.#fetch = (input, init) => fn(input, init);
    this.#crypto = options.cryptoImpl ?? globalThis.crypto;
    this.#timeoutMs = Math.max(100, Math.min(options.timeoutMs ?? 30_000, 300_000));
    this.#pendingStore = options.pendingStore ?? new MemoryPendingMutationStore();
    this.#objectFormat = options.objectFormat ?? 'sha1';
  }

  get connected(): boolean {
    return this.#token.length > 0;
  }

  get objectFormat(): ObjectFormat {
    return this.#objectFormat;
  }

  setObjectFormat(format: ObjectFormat): void {
    this.#objectFormat = format;
  }

  get isReadOnlyFallback(): boolean {
    return this.#readOnlyFallback;
  }

  get readOnlyReason(): string | null {
    return this.#readOnlyReason;
  }

  get lastWatermark(): AuthorityWatermark | null {
    return this.#lastWatermark;
  }

  setBearerToken(token: string): void {
    if (typeof token !== 'string' || token.trim().length === 0) {
      throw new FrankenGitApiError({
        status: 0,
        code: 'invalid_token',
        message: 'Bearer token must be a non-empty string.',
        outcomeUnknown: false,
        apiVersionMismatch: false,
      });
    }
    this.#token = token.trim();
  }

  disconnect(): void {
    this.#token = '';
  }

  enterReadOnlyFallback(reason: string): void {
    this.#readOnlyFallback = true;
    this.#readOnlyReason = reason;
  }

  resetReadOnlyFallback(): void {
    this.#readOnlyFallback = false;
    this.#readOnlyReason = null;
  }

  pendingMutations(): readonly PendingMutationRecord[] {
    return this.#pendingStore.loadAll();
  }

  clearPendingMutation(idempotencyKey: string): void {
    this.#pendingStore.remove(idempotencyKey);
  }

  #endpointUrl(relativePath: string): URL {
    const base = this.#baseUrl.href.endsWith('/') ? this.#baseUrl.href.slice(0, -1) : this.#baseUrl.href;
    const rel = relativePath.startsWith('/') ? relativePath : `/${relativePath}`;
    return new URL(`${base}${rel}`);
  }

  #assertMutationAllowed(): void {
    if (this.#readOnlyFallback) {
      throw new FrankenGitApiError({
        status: 0,
        code: 'read_only_fallback_active',
        message: `Mutations refused while in read-only fallback mode: ${this.#readOnlyReason ?? 'unknown reason'}.`,
        outcomeUnknown: false,
        apiVersionMismatch: false,
      });
    }
  }

  #validateSchemaVersion(payload: Record<string, unknown>): void {
    const sv = payload['schema_version'];
    if (sv !== undefined && sv !== EXPECTED_HTTP_SCHEMA_VERSION) {
      const reason = `Server API schema_version=${String(sv)} disagrees with expected ${EXPECTED_HTTP_SCHEMA_VERSION}.`;
      this.enterReadOnlyFallback(reason);
      throw new FrankenGitApiError({
        status: 0,
        code: 'api_version_mismatch',
        message: reason,
        outcomeUnknown: false,
        apiVersionMismatch: true,
      });
    }
    if (
      typeof payload['source_head'] === 'string' &&
      typeof payload['snapshot_token'] === 'string' &&
      typeof payload['tenant_id'] === 'string' &&
      typeof payload['repository_id'] === 'string' &&
      (payload['object_format'] === 'sha1' || payload['object_format'] === 'sha256')
    ) {
      this.#objectFormat = payload['object_format'];
      this.#lastWatermark = {
        schema_version: typeof sv === 'number' ? sv : EXPECTED_HTTP_SCHEMA_VERSION,
        tenant_id: payload['tenant_id'],
        repository_id: payload['repository_id'],
        object_format: payload['object_format'],
        source_head: payload['source_head'],
        snapshot_token: payload['snapshot_token'],
      };
    }
  }

  async #fetchRaw(
    relativePath: string,
    init: {
      readonly method: 'GET' | 'POST';
      readonly accept: string;
      readonly formBody?: string;
      readonly idempotencyKey?: string;
      readonly signal?: AbortSignal;
      readonly timeoutMs?: number;
      readonly allowConflictReceipt?: boolean;
    },
  ): Promise<{ readonly status: number; readonly contentType: string; readonly bytes: Uint8Array }> {
    const url = this.#endpointUrl(relativePath);
    const controller = new AbortController();
    const timeoutMs = init.timeoutMs ?? this.#timeoutMs;
    const onExternalAbort = (): void => controller.abort(init.signal?.reason);
    if (init.signal) {
      if (init.signal.aborted) {
        controller.abort(init.signal.reason);
      } else {
        init.signal.addEventListener('abort', onExternalAbort, { once: true });
      }
    }
    const timer = setTimeout(() => controller.abort(new DOMException('Request timeout', 'AbortError')), timeoutMs);
    const headers: Record<string, string> = { Accept: init.accept };
    if (this.#token.length > 0) {
      headers['Authorization'] = `Bearer ${this.#token}`;
    }
    if (init.formBody !== undefined) {
      headers['Content-Type'] = 'application/x-www-form-urlencoded';
    }
    if (init.idempotencyKey !== undefined) {
      headers['Idempotency-Key'] = validateIdempotencyKey(init.idempotencyKey);
    }

    try {
      const response = await this.#fetch(url.href, {
        method: init.method,
        headers,
        body: init.formBody,
        signal: controller.signal,
        redirect: 'error',
        credentials: 'omit',
        cache: 'no-store',
        referrerPolicy: 'no-referrer',
      });
      if (response.redirected) {
        throw new FrankenGitApiError({
          status: response.status,
          code: 'redirect_refused',
          message: 'Unexpected HTTP redirect refused.',
          outcomeUnknown: init.idempotencyKey !== undefined,
          apiVersionMismatch: false,
          idempotencyKey: init.idempotencyKey,
        });
      }
      const bytes = new Uint8Array(await response.arrayBuffer());
      const contentType = response.headers.get('Content-Type') ?? '';
      if (response.status === 401) {
        this.disconnect();
      }
      const okStatus =
        response.status === 200 || (init.allowConflictReceipt === true && response.status === 409);
      if (!okStatus) {
        let code = `http_${response.status}`;
        let outcomeUnknown = init.idempotencyKey !== undefined && response.status >= 500;
        try {
          const parsed = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;
          if (typeof parsed['code'] === 'string') code = parsed['code'];
          else if (typeof parsed['error'] === 'string') code = parsed['error'];
          if (typeof parsed['outcome_unknown'] === 'boolean') outcomeUnknown = parsed['outcome_unknown'];
        } catch {
          // Non-JSON error body retains numeric HTTP code.
        }
        throw new FrankenGitApiError({
          status: response.status,
          code,
          message: `FrankenGit HTTP ${response.status} (${code})`,
          outcomeUnknown,
          apiVersionMismatch: false,
          idempotencyKey: init.idempotencyKey,
        });
      }
      return { status: response.status, contentType, bytes };
    } finally {
      clearTimeout(timer);
      if (init.signal) {
        init.signal.removeEventListener('abort', onExternalAbort);
      }
    }
  }

  async #requestJson<T extends object>(
    relativePath: string,
    init: {
      readonly method: 'GET' | 'POST';
      readonly formBody?: string;
      readonly idempotencyKey?: string;
      readonly signal?: AbortSignal;
      readonly timeoutMs?: number;
      readonly allowConflictReceipt?: boolean;
    },
  ): Promise<T> {
    const res = await this.#fetchRaw(relativePath, { ...init, accept: 'application/json' });
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder().decode(res.bytes));
    } catch {
      throw new FrankenGitApiError({
        status: res.status,
        code: 'invalid_json',
        message: 'Server returned malformed JSON.',
        outcomeUnknown: init.idempotencyKey !== undefined,
        apiVersionMismatch: false,
        idempotencyKey: init.idempotencyKey,
      });
    }
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw new FrankenGitApiError({
        status: res.status,
        code: 'invalid_json_object',
        message: 'Expected JSON object payload.',
        outcomeUnknown: init.idempotencyKey !== undefined,
        apiVersionMismatch: false,
        idempotencyKey: init.idempotencyKey,
      });
    }
    const obj = parsed as Record<string, unknown>;
    this.#validateSchemaVersion(obj);
    return obj as unknown as T;
  }

  async #executeIdempotentMutation(
    actionLabel: string,
    endpointPath: string,
    formParams: URLSearchParams,
    options?: MutateCallOptions,
  ): Promise<MutationDecisionReceipt> {
    this.#assertMutationAllowed();
    const formBody = formParams.toString();
    const idempotencyKey =
      options?.idempotencyKey !== undefined
        ? validateIdempotencyKey(options.idempotencyKey)
        : await deriveDeterministicIdempotencyKey(
            'fgsdk',
            [endpointPath, formBody],
            this.#crypto,
          );
    const record: PendingMutationRecord = {
      idempotencyKey,
      actionLabel,
      endpointPath,
      formBody,
      expectedHead: options?.expectedHead ?? this.#lastWatermark?.snapshot_token ?? null,
      createdAtMs: Date.now(),
      state: 'in_flight',
    };
    this.#pendingStore.save(record);
    try {
      const receipt = await this.#requestJson<MutationDecisionReceipt>(endpointPath, {
        method: 'POST',
        formBody,
        idempotencyKey,
        signal: options?.signal,
        timeoutMs: options?.timeoutMs,
        allowConflictReceipt: true,
      });
      this.#pendingStore.remove(idempotencyKey);
      return { ...receipt, idempotency_key: idempotencyKey };
    } catch (err) {
      const isDefiniteClientRefusal =
        err instanceof FrankenGitApiError &&
        err.status >= 400 &&
        err.status < 500 &&
        err.status !== 408 &&
        err.status !== 429 &&
        !err.outcomeUnknown;
      if (isDefiniteClientRefusal) {
        this.#pendingStore.remove(idempotencyKey);
      } else {
        this.#pendingStore.save({ ...record, state: 'lost_response_recoverable' });
      }
      throw err;
    }
  }

  /**
   * Replays a persisted lost-response mutation using its EXACT original
   * `Idempotency-Key` and canonical form body, preventing duplicate mutations.
   */
  async retryPendingMutation(
    idempotencyKey: string,
    options?: RequestCallOptions,
  ): Promise<MutationDecisionReceipt> {
    this.#assertMutationAllowed();
    const record = this.#pendingStore.loadAll().find((r) => r.idempotencyKey === idempotencyKey);
    if (!record) {
      throw new FrankenGitApiError({
        status: 0,
        code: 'pending_mutation_not_found',
        message: `No pending mutation found for key ${idempotencyKey}.`,
        outcomeUnknown: false,
        apiVersionMismatch: false,
      });
    }
    const receipt = await this.#requestJson<MutationDecisionReceipt>(record.endpointPath, {
      method: 'POST',
      formBody: record.formBody,
      idempotencyKey: record.idempotencyKey,
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
      allowConflictReceipt: true,
    });
    this.#pendingStore.remove(record.idempotencyKey);
    return { ...receipt, idempotency_key: record.idempotencyKey };
  }

  // ------------------------------ Source, Refs, Commits, Search & Verified Reads

  async listRefs(
    params?: { readonly namespace?: 'all' | 'branches' | 'tags'; readonly afterHex?: string; readonly limit?: number },
    options?: RequestCallOptions,
  ): Promise<SourceRefsResponse> {
    const form = new URLSearchParams({
      object_format: this.#objectFormat,
      namespace: params?.namespace ?? 'branches',
      limit: String(params?.limit ?? 100),
    });
    if (params?.afterHex) form.set('after_hex', params.afterHex);
    if (options?.expectedHead) form.set('expected_head', options.expectedHead);
    return this.#requestJson<SourceRefsResponse>('/api/v1/source/refs', {
      method: 'POST',
      formBody: form.toString(),
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async getCommit(ref: string, options?: RequestCallOptions): Promise<SourceCommitResponse> {
    const form = new URLSearchParams({ object_format: this.#objectFormat, ref });
    if (options?.expectedHead) form.set('expected_head', options.expectedHead);
    return this.#requestJson<SourceCommitResponse>('/api/v1/source/commit', {
      method: 'POST',
      formBody: form.toString(),
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async listTree(
    params: { readonly ref: string; readonly path?: string; readonly afterHex?: string; readonly limit?: number },
    options?: RequestCallOptions,
  ): Promise<SourceTreeResponse> {
    const form = new URLSearchParams({
      object_format: this.#objectFormat,
      ref: params.ref,
      limit: String(params.limit ?? 100),
    });
    if (params.path) form.set('path_hex', utf8ToHex(params.path));
    if (params.afterHex) form.set('after_hex', params.afterHex);
    if (options?.expectedHead) form.set('expected_head', options.expectedHead);
    return this.#requestJson<SourceTreeResponse>('/api/v1/source/tree', {
      method: 'POST',
      formBody: form.toString(),
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async readBlob(
    params: { readonly ref: string; readonly path: string; readonly offset?: number; readonly limit?: number },
    options?: RequestCallOptions,
  ): Promise<SourceBlobResponse> {
    const form = new URLSearchParams({
      object_format: this.#objectFormat,
      ref: params.ref,
      path_hex: utf8ToHex(params.path),
      offset: String(params.offset ?? 0),
      limit: String(params.limit ?? 262_144),
    });
    if (options?.expectedHead) form.set('expected_head', options.expectedHead);
    return this.#requestJson<SourceBlobResponse>('/api/v1/source/blob', {
      method: 'POST',
      formBody: form.toString(),
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async listCommits(
    params: { readonly ref: string; readonly after?: number; readonly limit?: number },
    options?: RequestCallOptions,
  ): Promise<Record<string, unknown>> {
    const form = new URLSearchParams({
      object_format: this.#objectFormat,
      ref: params.ref,
      after: String(params.after ?? 0),
      limit: String(params.limit ?? 20),
    });
    if (options?.expectedHead) form.set('expected_head', options.expectedHead);
    return this.#requestJson<Record<string, unknown>>('/api/v1/source/log', {
      method: 'POST',
      formBody: form.toString(),
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async searchSource(
    params: {
      readonly ref: string;
      readonly needle: string;
      readonly caseSensitive?: boolean;
      readonly maxMatches?: number;
    },
    options?: RequestCallOptions,
  ): Promise<Record<string, unknown>> {
    const form = new URLSearchParams({
      object_format: this.#objectFormat,
      ref: params.ref,
      needle_hex: utf8ToHex(params.needle),
      case: params.caseSensitive === false ? 'insensitive' : 'sensitive',
      max_matches: String(params.maxMatches ?? 50),
    });
    if (options?.expectedHead) form.set('expected_head', options.expectedHead);
    return this.#requestJson<Record<string, unknown>>('/api/v1/source/search', {
      method: 'POST',
      formBody: form.toString(),
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async getVerifiedRef(
    ref: string,
    expectedHeadToken: string,
    options?: RequestCallOptions,
  ): Promise<Uint8Array> {
    const query = new URLSearchParams({
      ref_hex: utf8ToHex(ref),
      expected_head: expectedHeadToken,
    });
    const res = await this.#fetchRaw(`/api/v1/source/verified-ref?${query.toString()}`, {
      method: 'GET',
      accept: 'application/vnd.frankengit.verified-read',
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
    return res.bytes;
  }

  async getAndVerifyRefOffline(
    ref: string,
    expectedHeadToken: string,
    options?: RequestCallOptions,
  ): Promise<VerifiedRefResult> {
    const frameBytes = await this.getVerifiedRef(ref, expectedHeadToken, options);
    return verifyRefEnvelopeOffline(frameBytes, {
      expectedHeadToken,
      expectedRef: ref,
      cryptoImpl: this.#crypto,
      signal: options?.signal,
    });
  }

  async getVerifiedBlob(
    ref: string,
    path: string,
    expectedHeadToken: string,
    options?: RequestCallOptions,
  ): Promise<Uint8Array> {
    const query = new URLSearchParams({
      ref_hex: utf8ToHex(ref),
      path_hex: utf8ToHex(path),
      expected_head: expectedHeadToken,
    });
    const res = await this.#fetchRaw(`/api/v1/source/verified-blob?${query.toString()}`, {
      method: 'GET',
      accept: 'application/vnd.frankengit.verified-blob',
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
    return res.bytes;
  }

  async getAndVerifyBlobOffline(
    ref: string,
    path: string,
    expectedHeadToken: string,
    options?: RequestCallOptions,
  ): Promise<VerifiedBlobResult> {
    const frameBytes = await this.getVerifiedBlob(ref, path, expectedHeadToken, options);
    return verifyBlobEnvelopeOffline(frameBytes, {
      expectedHeadToken,
      expectedRef: ref,
      expectedPath: path,
      cryptoImpl: this.#crypto,
      signal: options?.signal,
    });
  }

  // ------------------------------ Issues, Pulls, Reviews, Milestones, Discussions

  async listIssues(
    params?: { readonly after?: number; readonly limit?: number },
    options?: RequestCallOptions,
  ): Promise<IssuePageResponse> {
    const query = new URLSearchParams({
      after: String(params?.after ?? 0),
      limit: String(params?.limit ?? 50),
    });
    if (options?.expectedHead) query.set('expected_head', options.expectedHead);
    return this.#requestJson<IssuePageResponse>(`/api/v1/issues?${query.toString()}`, {
      method: 'GET',
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async getIssue(
    issueNumber: number,
    params?: { readonly afterVersion?: number; readonly limit?: number },
    options?: RequestCallOptions,
  ): Promise<IssueHistoryResponse> {
    const query = new URLSearchParams({
      after_version: String(params?.afterVersion ?? 0),
      limit: String(params?.limit ?? 50),
    });
    if (options?.expectedHead) query.set('expected_head', options.expectedHead);
    return this.#requestJson<IssueHistoryResponse>(
      `/api/v1/issues/${issueNumber}?${query.toString()}`,
      { method: 'GET', signal: options?.signal, timeoutMs: options?.timeoutMs },
    );
  }

  async createIssue(
    params: { readonly number: number; readonly title: string; readonly body: string; readonly labels?: readonly string[] },
    options?: MutateCallOptions,
  ): Promise<MutationDecisionReceipt> {
    const form = new URLSearchParams({
      expected_version: '0',
      title: params.title,
      body: params.body,
    });
    for (const label of params.labels ?? []) form.append('label', label);
    return this.#executeIdempotentMutation(
      `Open issue #${params.number}: ${params.title}`,
      `/api/v1/issues/${params.number}/open`,
      form,
      options,
    );
  }

  async appendIssueComment(
    params: { readonly number: number; readonly body: string },
    options?: MutateCallOptions,
  ): Promise<MutationDecisionReceipt> {
    const form = new URLSearchParams({ body: params.body });
    return this.#executeIdempotentMutation(
      `Comment on issue #${params.number}`,
      `/api/v1/issues/${params.number}/append-comment`,
      form,
      options,
    );
  }

  async listPullRequests(
    params?: { readonly after?: number; readonly limit?: number },
    options?: RequestCallOptions,
  ): Promise<Record<string, unknown>> {
    const query = new URLSearchParams({
      after: String(params?.after ?? 0),
      limit: String(params?.limit ?? 50),
    });
    if (options?.expectedHead) query.set('expected_head', options.expectedHead);
    return this.#requestJson<Record<string, unknown>>(`/api/v1/pulls?${query.toString()}`, {
      method: 'GET',
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async createPullRequest(
    params: {
      readonly number: number;
      readonly title: string;
      readonly body: string;
      readonly baseRef: string;
      readonly headRef: string;
    },
    options?: MutateCallOptions,
  ): Promise<MutationDecisionReceipt> {
    const form = new URLSearchParams({
      expected_version: '0',
      title: params.title,
      body: params.body,
      base_ref: params.baseRef,
      head_ref: params.headRef,
    });
    return this.#executeIdempotentMutation(
      `Open PR #${params.number}: ${params.title}`,
      `/api/v1/pulls/${params.number}/open`,
      form,
      options,
    );
  }

  async submitReview(
    params: {
      readonly number: number;
      readonly verdict: 'approve' | 'request-changes';
      readonly expectedVersion: number;
      readonly body?: string;
    },
    options?: MutateCallOptions,
  ): Promise<MutationDecisionReceipt> {
    const form = new URLSearchParams({
      expected_version: String(params.expectedVersion),
    });
    if (params.body) form.set('body', params.body);
    return this.#executeIdempotentMutation(
      `Submit ${params.verdict} review on PR #${params.number}`,
      `/api/v1/pulls/${params.number}/reviews/${params.verdict}`,
      form,
      options,
    );
  }

  async merge(
    params: { readonly number: number; readonly expectedVersion: number; readonly method?: string },
    options?: MutateCallOptions,
  ): Promise<MutationDecisionReceipt> {
    const form = new URLSearchParams({
      expected_version: String(params.expectedVersion),
    });
    if (params.method) form.set('method', params.method);
    return this.#executeIdempotentMutation(
      `Merge PR #${params.number}`,
      `/api/v1/pulls/${params.number}/merge`,
      form,
      options,
    );
  }

  async listMilestones(
    params?: { readonly after?: number; readonly limit?: number },
    options?: RequestCallOptions,
  ): Promise<Record<string, unknown>> {
    const query = new URLSearchParams({
      after: String(params?.after ?? 0),
      limit: String(params?.limit ?? 50),
    });
    if (options?.expectedHead) query.set('expected_head', options.expectedHead);
    return this.#requestJson<Record<string, unknown>>(`/api/v1/milestones?${query.toString()}`, {
      method: 'GET',
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async listDiscussions(
    params?: { readonly after?: number; readonly limit?: number },
    options?: RequestCallOptions,
  ): Promise<Record<string, unknown>> {
    const query = new URLSearchParams({
      after: String(params?.after ?? 0),
      limit: String(params?.limit ?? 50),
    });
    if (options?.expectedHead) query.set('expected_head', options.expectedHead);
    return this.#requestJson<Record<string, unknown>>(`/api/v1/discussions?${query.toString()}`, {
      method: 'GET',
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async recoverOutcome(
    idempotencyKey: string,
    options?: RequestCallOptions,
  ): Promise<Record<string, unknown>> {
    const form = new URLSearchParams({ idempotency_key: validateIdempotencyKey(idempotencyKey) });
    return this.#requestJson<Record<string, unknown>>('/api/v1/outcomes', {
      method: 'POST',
      formBody: form.toString(),
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async getVisibility(options?: RequestCallOptions): Promise<Record<string, unknown>> {
    return this.#requestJson<Record<string, unknown>>('/api/v1/visibility', {
      method: 'GET',
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }
}
