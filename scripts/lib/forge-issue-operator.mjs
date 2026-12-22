// Authenticated network operator over the SHIPPED issue client and native API.
// No local node principal, database access, parallel mutation codec or authority.
import { IssueClient, mutationRequest, MAX_RECEIPT_BYTES } from '../../crates/fgit-node/src/smart_http/server/browser/issues.mjs';
import { MilestoneClient, milestoneMutationRequest } from '../../crates/fgit-node/src/smart_http/server/browser/milestones.mjs';
import { DiscussionClient, discussionMutationRequest } from '../../crates/fgit-node/src/smart_http/server/browser/discussions.mjs';
import { operatorError, operatorPath, privateRecordPath, absentRecord, readPrivateOperatorFile,
  readSynchronizedOperatorRecord, saveOperatorRecord, recordDigest } from './forge-operator-io.mjs';
import { isCredentialToken, MAX_CREDENTIAL_TOKEN_BYTES } from '../operator/credential_token.mjs';

const exact = (v, keys) => v !== null && typeof v === 'object' && !Array.isArray(v) &&
  Object.keys(v).length === keys.length && keys.every(k => Object.hasOwn(v, k));
const fail = code => { throw operatorError(code); };
// Offline constraints on a NEW issue request, never a credential or principal
// selection. Both values become original native form bytes in the scoped profile.
export function issuePreparationScope(raw) {
  if (raw.principal === undefined && raw.incarnation === undefined) return {};
  if (![raw.principal, raw.incarnation].every(value => typeof value === 'string' && /^[0-9a-f]{32}$/.test(value))) {
    fail('issue_operator_expected_identity');
  }
  return { principal: raw.principal, incarnation: raw.incarnation };
}
// Shared connection validation; each entrypoint checks its own closed grammar.
export function issueConnectionOptions(raw, entity = 'issue') {
  if (!['issue', 'milestone', 'discussion'].includes(entity)) fail('issue_operator_profile');
  const o = { ...raw, timeoutMs: raw.timeoutMs ?? 30000, onProgress: raw.onProgress ?? (() => {}) };
  for (const key of ['tenant', 'repository']) if (typeof o[key] !== 'string' || !/^[0-9a-f]{32}$/.test(o[key])) fail('issue_operator_identity');
  if (typeof o.href !== 'string' || o.href.length > 4096 || /[\u0000-\u0020\u007f-\u009f\uD800-\uDFFF]/u.test(o.href)) fail('issue_operator_url');
  // The shipped client validates HTTPS/loopback, origin, path and no credentials.
  // Reject URL normalization too: the exact destination is selected by the user.
  if (new URL(o.href).href !== o.href) fail('issue_operator_url');
  const Client = entity === 'discussion' ? DiscussionClient : entity === 'milestone' ? MilestoneClient : IssueClient;
  new Client({ href: o.href, timeoutMs: o.timeoutMs });
  if ((o.signal !== undefined && !(o.signal instanceof AbortSignal)) || typeof o.onProgress !== 'function') fail('issue_operator_lifetime');
  o.tokenFile = operatorPath(o.tokenFile);
  return o;
}
export async function connectIssueToken(client, o, check) {
  const bytes = await readPrivateOperatorFile(o.tokenFile, MAX_CREDENTIAL_TOKEN_BYTES + 1, check);
  try {
    const token = bytes.toString('ascii').replace(/\n$/, '');
    if (bytes.some(b => b > 127) || !isCredentialToken(token)) fail('issue_operator_invalid_token');
    await client.connect(token); check();
  } finally { bytes.fill(0); }
}
// Node operators identify themselves; browser clients retain browser-owned headers.
export function issueOperatorFetch(url, init, signal) {
  const headers = new Headers(init.headers);
  headers.set('User-Agent', 'frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)');
  return fetch(url, { ...init, headers, signal: AbortSignal.any([signal, init.signal]) });
}
// A closed repository-owned selection, never a route or callback from custody.
// These metadata families use the same private-file, cancellation and original
// outcome path; legacy issue records and key derivation remain unchanged.
export function createMetadataOperator(entity) {
if (!['issue', 'milestone', 'discussion'].includes(entity)) throw operatorError('issue_operator_profile');
const milestone = entity === 'milestone', discussion = entity === 'discussion';
const Client = discussion ? DiscussionClient : milestone ? MilestoneClient : IssueClient;
const request = discussion ? discussionMutationRequest : milestone ? milestoneMutationRequest : mutationRequest;
const schema = `frankengit-${entity}-operator-v1`;
const ACTIONS = milestone ? ['open', 'edit', 'close', 'reopen']
  : discussion ? ['open', 'edit', 'comment', 'append-comment', 'close', 'reopen', 'lock', 'unlock']
  : ['open', 'edit', 'comment', 'append-comment', 'close', 'reopen', 'assign', 'unassign', 'add-assignees', 'add-labels', 'lock', 'unlock', 'set-milestone', 'clear-milestone'];
const independent = action => ['append-comment', 'add-assignees', 'add-labels'].includes(action);
const STATE_ORDER = Object.freeze({ not_submitted: 0, recorded_unknown: 1, existing_unknown: 1, submitted_unknown: 2, terminal_observed: 3 });
const scoped = code => entity === 'issue' ? code : code.replace(/^issue_operator_/, `${entity}_operator_`);
const fail = code => { throw operatorError(scoped(code)); };
function options(raw) {
  const keys = ['operation', 'href', 'tenant', 'repository', 'tokenFile', 'record', 'number', 'expectedVersion', 'fields', 'timeoutMs', 'signal', 'onProgress'];
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || Object.keys(raw).some(k => !keys.includes(k))) fail('issue_operator_options');
  const o = issueConnectionOptions(raw, entity);
  if (![...ACTIONS, 'status', 'retry'].includes(o.operation)) fail('issue_operator_operation');
  o.tokenFile = operatorPath(o.tokenFile); o.record = operatorPath(o.record);
  if (o.tokenFile === o.record) fail('issue_operator_separate_record');
  if (ACTIONS.includes(o.operation)) {
    if (independent(o.operation)) {
      if (raw.expectedVersion !== undefined && raw.expectedVersion !== null) {
        fail(`issue_operator_${o.operation.replaceAll('-', '_')}_has_no_version`);
      }
      o.expectedVersion = null;
    }
    const checked = request(o.number, o.expectedVersion, o.operation, o.fields ?? {});
    o.fields = structuredClone(checked.fields);
  } else if (['number', 'expectedVersion', 'fields'].some(k => raw[k] !== undefined)) fail('issue_operator_recovery_is_exact');
  return o;
}
function checkedBinding(value, o, scoped = false) {
  if (!exact(value, ['tenant', 'repository', ...(scoped ? ['principal', 'incarnation'] : [])]) ||
      value.tenant !== o.tenant || value.repository !== o.repository) fail('issue_operator_repository_mismatch');
  if (scoped) issuePreparationScope(value);
}
function readRecord(bytes, o) {
  let v;
  try { v = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)); }
  catch { fail('issue_operator_invalid_record'); }
  const scoped = entity === 'issue' && v?.schema === 'frankengit-issue-operator-v2';
  if (!exact(v, ['schema', 'href', 'tenant', 'repository', 'receipt']) ||
      v.schema !== (scoped ? 'frankengit-issue-operator-v2' : schema) ||
      v.receipt?.schema !== `frankengit-${entity}-retry-v${scoped ? 2 : 1}` ||
      v.href !== o.href || v.tenant !== o.tenant || v.repository !== o.repository ||
      !Buffer.from(JSON.stringify(v) + '\n').equals(bytes)) fail('issue_operator_record_mismatch');
  checkedBinding(v.receipt?.request?.binding, o, scoped);
  return JSON.stringify(v.receipt);
}
async function run(raw) {
  const o = options(raw), stop = new AbortController();
  const signal = o.signal ? AbortSignal.any([o.signal, stop.signal]) : stop.signal;
  const started = performance.now(), deadline = started + o.timeoutMs;
  const deadlineCode = scoped('issue_operator_cancelled_or_deadline');
  const timer = setTimeout(() => stop.abort(operatorError(deadlineCode)), o.timeoutMs);
  const check = () => {
    if (performance.now() >= deadline) stop.abort(operatorError(deadlineCode));
    if (signal.aborted) fail('issue_operator_cancelled_or_deadline');
  };
  let state = ACTIONS.includes(o.operation) ? 'not_submitted' : 'existing_unknown';
  const advance = next => {
    if (STATE_ORDER[next] <= STATE_ORDER[state]) fail('issue_operator_state_regression');
    state = next;
  };
  const progress = async phase => {
    await o.onProgress(Object.freeze({ phase, state, elapsed_ms: Math.max(0, Math.round(performance.now() - started)) }));
    check();
  };
  let sending = false;
  const client = new Client({ href: o.href, timeoutMs: o.timeoutMs,
    fetchImpl: async (url, init) => {
      check();
      if (sending) advance('submitted_unknown');
      try { return await issueOperatorFetch(url, init, signal); }
      catch (cause) {
        const desc = cause instanceof Error ? Object.getOwnPropertyDescriptor(cause, 'outcomeUnknown') : null;
        if (cause instanceof Error && Object.isExtensible(cause) && (!desc || (desc.writable && !desc.get && !desc.set))) throw cause;
        const rawCode = typeof cause?.code === 'string' && cause.code ? cause.code : scoped('issue_operator_failed');
        const wrapped = operatorError(rawCode);
        if (typeof cause?.status === 'number') wrapped.status = cause.status;
        if (cause !== undefined) wrapped.cause = cause;
        throw wrapped;
      }
    } });
  let path = o.record, digest = null, bytes;
  try {
    check(); path = await privateRecordPath(path); check();
    if (ACTIONS.includes(o.operation)) { await absentRecord(path); check(); }
    else { bytes = await readPrivateOperatorFile(path, MAX_RECEIPT_BYTES * 2, check); digest = recordDigest(bytes); readRecord(bytes, o); }
    await connectIssueToken(client, o, check);
    if (ACTIONS.includes(o.operation)) {
      const observed = await client.read(o.number, { limit: 1 }); check();
      checkedBinding(observed.binding, o);
      const version = observed.reply.found ? observed.reply[entity].version : 0;
      if (independent(o.operation) ? !observed.reply.found : version !== o.expectedVersion) fail('issue_operator_version_moved');
      await progress('source_checked');
      await client.stage(o.number, o.expectedVersion, o.operation, o.fields); check();
      const exported = client.exportReceipt();
      if (Buffer.byteLength(exported) > MAX_RECEIPT_BYTES) fail('issue_operator_receipt_limit');
      bytes = Buffer.from(JSON.stringify({ schema, href: o.href,
        tenant: o.tenant, repository: o.repository, receipt: JSON.parse(exported) }) + '\n');
      check();
      let saved;
      try { saved = await saveOperatorRecord(path, bytes, check); }
      catch (saveError) {
        if (saveError?.code !== 'EEXIST') {
          try {
            const persisted = await readPrivateOperatorFile(path, MAX_RECEIPT_BYTES * 2);
            const matched = persisted.equals(bytes);
            persisted.fill(0);
            if (matched) { digest = recordDigest(bytes); advance('recorded_unknown'); }
          } catch { /* No complete original receipt was persisted; keep not_submitted. */ }
        }
        throw saveError;
      }
      digest = saved.sha256;
      advance('recorded_unknown');
      await progress('receipt_saved');
    } else {
      await client.restoreReceipt(readRecord(bytes, o)); check();
      const outcome = await client.recover();
      if (outcome.terminal) {
        advance('terminal_observed');
        return { type: `forge_${entity}_operator_result`, operation: o.operation, state,
          record: path, record_sha256: digest, result: outcome, mutation_submitted: false, absence_proves_non_commit: false };
      }
      if (o.operation === 'status') {
        return { type: `forge_${entity}_operator_result`, operation: o.operation, state: 'unresolved',
          record: path, record_sha256: digest, result: outcome, mutation_submitted: false, absence_proves_non_commit: false };
      }
      await progress('recovery_observed'); // Only explicit retry proceeds after lookup.
    }
    // Every sender, including a retry racing the original creator, establishes
    // its own exact-file and directory sync barrier before any HTTP mutation.
    // Never replace an uncertain key, refresh a version, or recreate a record.
    const current = await readSynchronizedOperatorRecord(path, MAX_RECEIPT_BYTES * 2, check);
    if (!current.equals(bytes)) fail('issue_operator_record_changed');
    await progress('receipt_synchronized');
    sending = true;
    let result;
    try { result = await client.send(); }
    finally { sending = false; }
    // A parsed terminal decision wins over a later cancellation or output error.
    advance('terminal_observed');
    return { type: `forge_${entity}_operator_result`, operation: o.operation, state,
      record: path, record_sha256: digest, result, mutation_submitted: true, absence_proves_non_commit: false };
  } catch (cause) {
    const cancelledOrDeadline = (signal.aborted || performance.now() >= deadline) &&
      (cause?.name === 'AbortError' || cause?.cause?.name === 'AbortError' || cause?.code === deadlineCode ||
        (stop.signal.aborted && (cause === stop.signal.reason || cause?.cause === stop.signal.reason)) ||
        (o.signal?.aborted && (cause === o.signal.reason || cause?.cause === o.signal.reason)));
    let error;
    if (cancelledOrDeadline && cause?.code !== deadlineCode) {
      error = operatorError(deadlineCode);
      if (cause?.outcomeUnknown || state === 'submitted_unknown') error.outcomeUnknown = true;
      if (cause !== undefined) error.cause = cause;
    } else if (cause instanceof Error) {
      error = cause;
    } else {
      const rawCode = typeof cause?.code === 'string' && cause.code ? cause.code : scoped('issue_operator_failed');
      error = operatorError(rawCode);
      if (typeof cause?.status === 'number') error.status = cause.status;
      if (cause?.outcomeUnknown || state === 'submitted_unknown') error.outcomeUnknown = true;
      if (cause !== undefined) error.cause = cause;
    }
    let attached = false;
    try {
      error.operator_state = state; error.record = path; error.record_sha256 = digest;
      if (state === 'submitted_unknown') error.outcomeUnknown = true;
      attached = error.operator_state === state && error.record === path && error.record_sha256 === digest &&
        (state !== 'submitted_unknown' || error.outcomeUnknown === true);
    } catch { attached = false; }
    if (!attached) {
      const rawCode = typeof error?.code === 'string' && error.code ? error.code : scoped('issue_operator_failed');
      const wrapped = operatorError(rawCode);
      if (typeof error?.status === 'number') wrapped.status = error.status;
      if (error?.outcomeUnknown || state === 'submitted_unknown') wrapped.outcomeUnknown = true;
      wrapped.cause = cause;
      wrapped.operator_state = state; wrapped.record = path; wrapped.record_sha256 = digest;
      error = wrapped;
    }
    throw error;
  } finally { clearTimeout(timer); client.disconnect(); }
}
return Object.freeze({ options, run });
}
const issue = createMetadataOperator('issue');
export const issueOperatorOptions = issue.options;
export const runIssueOperation = issue.run;
