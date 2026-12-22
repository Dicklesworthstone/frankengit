// Exact commands and terminal decisions. Transport errors never prove rollback.
import { keys, record, integer, principal, opaque, text, oid, binding, subject, SUBJECT_FIELDS, metadataCommand,
  matchSubject, form, utf8, fail, hex, format, commandReference, reference, unhex, snapshot, rootFor, readBytes, responseDeadline, apiError, pullLabels } from './pulls-core.mjs';
import { BUNDLE_LIMIT, multipart, checkedBundle, digest, mergeMethod } from './pulls-candidate.mjs';
import { sourceCommentAnchor, sourceCommentFields } from './pulls-comments.mjs';
export const RECEIPT_LIMIT = 24 * 1024 * 1024;
export function commentCommand(fields) {
  keys(fields, ['object_format', 'expected_version', 'body', 'anchor']);
  const body = text(fields.body, 64 * 1024, 'comment body');
  if (!body.trim()) fail('Write a nonblank comment.');
  return { object_format: format(fields.object_format),
    expected_version: integer(fields.expected_version, 'conversation version', 0, Number.MAX_SAFE_INTEGER - 1), body,
    ...(Object.hasOwn(fields, 'anchor') ? { anchor: sourceCommentAnchor(fields.anchor, fields.object_format) } : {}) };
}
export function appendCommentCommand(fields) {
  keys(fields, ['object_format', 'body', 'anchor']);
  const body = text(fields.body, 64 * 1024, 'comment body');
  if (!body.trim()) fail('Write a nonblank comment.');
  return { object_format: format(fields.object_format), body,
    ...(Object.hasOwn(fields, 'anchor') ? { anchor: sourceCommentAnchor(fields.anchor, fields.object_format) } : {}) };
}
export function pullLabelsCommand(fields) {
  keys(fields, ['object_format', 'expected_version', 'labels']);
  return { object_format: format(fields.object_format),
    expected_version: integer(fields.expected_version, 'PR labels version', 0, Number.MAX_SAFE_INTEGER - 1),
    labels: pullLabels(fields.labels) };
}
export function addPullLabelsCommand(fields) {
  keys(fields, ['object_format', 'labels']);
  const labels = pullLabels(fields.labels);
  if (!labels.length) fail('Choose at least one PR label to add.');
  return { object_format: format(fields.object_format), labels };
}
export function collaborationCommand(action, fields) {
  if (!['approve', 'request-changes', 'withdraw', 'merge'].includes(action)) fail('Unsupported review action.');
  keys(fields, [...SUBJECT_FIELDS, 'merge_base', 'candidate_commit', 'method', ...(action === 'merge' ? ['required_reviewer'] : ['expected_version', 'reason'])]);
  const result = { ...subject(fields), merge_base: oid(fields.merge_base, fields.object_format), candidate_commit: oid(fields.candidate_commit, fields.object_format) };
  if (action === 'merge') {
    const rawReviewers = fields.required_reviewer === undefined ? [] : fields.required_reviewer;
    if (!Array.isArray(rawReviewers) || rawReviewers.length > 32) fail('Select 0 through 32 explicit extra required reviewers.');
    result.required_reviewer = rawReviewers.map(principal).sort();
    if (new Set(result.required_reviewer).size !== result.required_reviewer.length) fail('Duplicate required reviewer.');
    if (Object.hasOwn(fields, 'method')) result.method = mergeMethod(fields.method);
  } else {
    result.expected_version = integer(fields.expected_version, 'reviewer stream version', action === 'withdraw' ? 1 : 0, Number.MAX_SAFE_INTEGER - 1);
    result.reason = text(fields.reason, 4096, 'review reason');
    if (!result.reason.trim()) fail('An explicit nonempty review reason is required.');
    if (Object.hasOwn(fields, 'method')) {
      if (fields.method !== 'rebase') fail('Only rebase reviews use an explicit whole-series method.');
      result.method = 'rebase';
    }
  }
  form(result); return result;
}
// Fast-forward publishes an existing native tip. It has no constructed candidate,
// review assertion, policy-epoch claim or bundle; the native engine checks gates.
export function fastForwardCommand(fields) {
  keys(fields, ['object_format', 'pull_request_version', 'source_ref', 'source_ref_hex', 'source_tip', 'target_ref', 'target_ref_hex', 'target_tip']);
  const algorithm = format(fields.object_format);
  const source = commandReference(fields, 'source_ref'), target = commandReference(fields, 'target_ref');
  const result = { object_format: algorithm,
    pull_request_version: integer(fields.pull_request_version, 'PR version', 1, Number.MAX_SAFE_INTEGER - 1),
    [source.name]: source.value, source_tip: oid(fields.source_tip, algorithm),
    [target.name]: target.value, target_tip: oid(fields.target_tip, algorithm) };
  if (source.hex === target.hex || result.source_tip === result.target_tip) fail('Fast-forward requires distinct branches and tips.');
  if (form(result).length > 8192) fail('Fast-forward command exceeds 8 KiB.');
  return result;
}
export function command(action, fields) {
  if (action === 'set-labels') return pullLabelsCommand(fields);
  if (action === 'add-labels') return addPullLabelsCommand(fields);
  if (action === 'comment') return commentCommand(fields);
  if (action === 'append-comment') return appendCommentCommand(fields);
  if (action === 'fast-forward') return fastForwardCommand(fields);
  return ['open', 'update', 'close', 'reopen', 'retarget'].includes(action) ? metadataCommand(action, fields) : collaborationCommand(action, fields);
}
export function requestPath(number, action) {
  integer(number, 'PR number', 1);
  if (action === 'set-labels') return `pulls/${number}/labels`;
  if (action === 'add-labels') return `pulls/${number}/labels/add`;
  if (action === 'comment') return `pulls/${number}/comments`;
  if (action === 'append-comment') return `pulls/${number}/comments/append`;
  if (!['open', 'update', 'close', 'reopen', 'retarget', 'approve', 'request-changes', 'withdraw', 'merge', 'fast-forward'].includes(action)) fail('Unknown action.');
  return `pulls/${number}/${['approve', 'request-changes', 'withdraw'].includes(action) ? `reviews/${action}` : action}`;
}
export function requestBody(action, fields, bundle, nonce) {
  const normalized = command(action, fields);
  // Plain comment bytes remain unchanged; an anchored comment additionally
  // binds the complete source selection, with no caller-selected authority.
  // The retained request scope independently binds the repository hash domain.
  const encoded = form(action === 'set-labels' ? {
    expected_version: normalized.expected_version,
    ...(normalized.labels.length ? { label: normalized.labels } : { clear_labels: 'true' }),
  } : action === 'add-labels' ? { label: normalized.labels } : ['comment', 'append-comment'].includes(action) ? {
    ...(action === 'comment' ? { expected_version: normalized.expected_version } : {}), body: normalized.body,
    ...(normalized.anchor ? sourceCommentFields(normalized.anchor) : {}) } : normalized);
  if (!/^[0-9a-f]{32}$/.test(nonce)) fail('Invalid request nonce.');
  if (['approve', 'request-changes', 'merge'].includes(action)) {
    return { fields: normalized, ...multipart(encoded, checkedBundle(bundle), `fg-browser-${nonce}`) };
  }
  if (bundle !== null) fail('This command must not carry a bundle.');
  return { fields: normalized, bytes: utf8.encode(encoded), contentType: 'application/x-www-form-urlencoded' };
}
export async function requestKey(root, fingerprint, scope, number, action, nonce, body, crypto) {
  const bodyDigest = await digest(body.bytes, crypto);
  const message = JSON.stringify([root.origin, root.route, fingerprint, [scope.tenant, scope.repository, scope.incarnation, scope.format],
    number, action, nonce, body.contentType, bodyDigest]);
  return `fgpr1-${nonce}-${await digest(utf8.encode(message), crypto)}`;
}
export function publication(reply, pending, status) {
  binding(reply, pending.scope); principal(reply.principal_id); opaque(reply.tx_id);
  integer(reply.decision_sequence, 'decision sequence', 1);
  if (!['committed', 'refused'].includes(reply.outcome) || status !== (reply.outcome === 'committed' ? 200 : 409) || reply.delivery_acknowledged !== null || reply.action !== pending.action) fail('HTTP status is not a matching terminal decision.');
  const metadata = ['open', 'update', 'close', 'reopen', 'retarget'].includes(pending.action);
  if (metadata) {
    if (reply.type !== 'pull_request_publication' || reply.number !== pending.number || reply.expected_version !== pending.fields.expected_version) fail('Wrong terminal PR command.');
  } else if (['set-labels', 'add-labels'].includes(pending.action)) {
    const additive = pending.action === 'add-labels', expected = additive ? null : pending.fields.expected_version;
    if (reply.type !== 'pull_request_labels_publication' || reply.number !== pending.number ||
        reply.expected_version !== expected || reply.refs_changed !== false ||
        reply.pull_request_version_changed !== false ||
        reply.labels_version !== (reply.outcome === 'committed' && !additive ? expected + 1 : null) ||
        (additive && reply.command_profile !== 'pull-request.add-labels.v1') ||
        JSON.stringify(pullLabels(reply.labels, true)) !== JSON.stringify(pending.fields.labels)) fail('Wrong terminal PR labels command.');
  } else if (['comment', 'append-comment'].includes(pending.action)) {
    const expected = pending.action === 'comment' ? pending.fields.expected_version : null;
    if (reply.type !== 'pull_request_comment_publication' || reply.number !== pending.number ||
        reply.expected_version !== expected || reply.refs_changed !== false ||
        reply.comment_version !== (reply.outcome === 'committed' && expected !== null ? expected + 1 : null)) fail('Wrong terminal conversation command.');
    if (Object.hasOwn(reply, 'anchor_status') || Object.hasOwn(reply, 'anchor') !== Object.hasOwn(pending.fields, 'anchor')) fail('Terminal source comment coordinates changed.');
    if (Object.hasOwn(reply, 'anchor') && JSON.stringify(sourceCommentAnchor(reply.anchor, pending.scope.format)) !==
        JSON.stringify(sourceCommentAnchor(pending.fields.anchor, pending.scope.format))) fail('Terminal source comment anchor changed.');
  } else if (pending.action === 'fast-forward') {
    const fields = pending.fields;
    if (reply.type !== 'fast_forward_merge_publication' || reply.number !== pending.number ||
        reply.pull_request_version !== fields.pull_request_version) fail('Wrong terminal fast-forward command.');
    for (const side of ['source', 'target']) {
      const name = `${side}_ref`, expected = commandReference(fields, name);
      const bytes = unhex(expected.hex, 1024);
      let label = null;
      try { label = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); } catch { /* Non-UTF-8 ref. */ }
      if (reference(reply, name) !== label || reply[`${name}_hex`] !== expected.hex ||
          oid(reply[`${side}_tip`], fields.object_format) !== fields[`${side}_tip`]) fail('Terminal fast-forward coordinates changed.');
    }
  } else {
    const merge = pending.action === 'merge', fields = pending.fields;
    if (reply.type !== (merge ? 'reviewed_merge_publication' : 'candidate_review_publication') || reply.review_expected_version !== (merge ? null : fields.expected_version)) fail('Wrong review/merge terminal command.');
    matchSubject(reply.subject, fields, pending.number, fields.object_format);
    if (oid(reply.merge_base, fields.object_format) !== fields.merge_base || oid(reply.candidate_commit, fields.object_format) !== fields.candidate_commit) fail('Terminal candidate changed.');
    if (merge) {
      const expectedMethod = Object.hasOwn(fields, 'method') ? mergeMethod(fields.method) : 'merge-commit';
      if (mergeMethod(reply.method === undefined ? 'merge-commit' : reply.method) !== expectedMethod) fail('Terminal merge method changed.');
      if (!Array.isArray(reply.required_reviewers) || JSON.stringify(reply.required_reviewers) !== JSON.stringify(fields.required_reviewer)) fail('Terminal reviewer requirements changed.');
      if (Object.hasOwn(reply, 'review_policy_note') && reply.review_policy_note !== null) {
        text(reply.review_policy_note, 512, 'review policy note', true);
      }
      if (Object.hasOwn(reply, 'review_policy_digest') && reply.review_policy_digest !== null) {
        opaque(reply.review_policy_digest);
      }
    } else {
      if (reply.required_reviewers !== null) fail('Review unexpectedly contains merge requirements.');
      if ((fields.method === 'rebase' && reply.method !== 'rebase') ||
          (fields.method !== 'rebase' && reply.method === 'rebase')) fail('Terminal review method changed.');
    }
  }
  if (pending.observedTx && pending.observedTx !== reply.tx_id) fail('Transaction identity changed.');
  if (pending.observedPrincipal && pending.observedPrincipal !== reply.principal_id) fail('Recovery principal changed.');
  if (reply.outcome === 'committed') {
    opaque(reply.repository_commit_id);
    if (reply.refusal_record_id !== null || reply.refusal_code !== null || reply.refusal_code_point !== null) fail('Conflicting terminal decisions.');
  } else {
    opaque(reply.refusal_record_id); opaque(reply.refusal_code); integer(reply.refusal_code_point, 'refusal code', 0, 65535);
    if (reply.repository_commit_id !== null) fail('Conflicting terminal decisions.');
  }
  return { terminal: true, outcome: reply.outcome, tx: reply.tx_id, principal: reply.principal_id,
    rcr: reply.repository_commit_id, refusal: reply.refusal_code,
    reviewPolicyNote: reply.review_policy_note ?? null, deliveryAcknowledged: null };
}
export function recovery(reply, pending) {
  record(reply);
  if (reply.schema_version !== 1 || reply.tenant_id !== pending.scope.tenant || reply.repository_id !== pending.scope.repository ||
      reply.repository_incarnation !== pending.scope.incarnation || reply.type !== 'transaction_outcome' || reply.selector !== 'transaction' || reply.command_index !== null ||
      reply.read_only !== true || reply.request_reexecuted !== false || reply.absence_proves_non_commit !== false || reply.session_completeness_established !== false) fail('Invalid recovery scope or semantics.');
  principal(reply.principal_id);
  if (pending.observedPrincipal && pending.observedPrincipal !== reply.principal_id) fail('Recovery principal changed.');
  if (!['key_not_observed', 'seal_not_observed', 'undecided', 'committed', 'refused'].includes(reply.state) || reply.terminal !== ['committed', 'refused'].includes(reply.state)) fail('Invalid recovery state.');
  if (pending.observedTx && reply.transaction === null) fail('Recovery no longer observes the previously identified transaction. Outcome remains unknown.');
  if (reply.transaction !== null) {
    const tx = record(reply.transaction); opaque(tx.tx_id); opaque(tx.seal_id); opaque(tx.request_schema);
    record(tx.canonical_request_digest); integer(tx.canonical_request_digest.algorithm, 'digest algorithm', 1, 65535);
    if (!/^(?:[0-9a-f]{2}){1,64}$/.test(tx.canonical_request_digest.hex)) fail('Invalid seal digest.');
    if (pending.observedTx && pending.observedTx !== tx.tx_id) fail('Recovery transaction changed.');
  }
  if (!reply.terminal) {
    if (reply.decision !== null || (reply.state === 'undecided') !== (reply.transaction !== null)) fail('Invalid nonterminal recovery.');
    return { terminal: false, state: reply.state, tx: reply.transaction?.tx_id ?? null, principal: reply.principal_id };
  }
  const decision = record(reply.decision);
  if (reply.transaction === null || decision.kind !== reply.state) fail('Terminal recovery lacks its transaction decision.');
  integer(decision.decision_sequence, 'decision sequence', 1);
  if (reply.state === 'committed') {
    opaque(decision.repository_commit_id);
    if ('refusal_record_id' in decision || 'code' in decision) fail('Conflicting recovered decisions.');
  } else {
    opaque(decision.refusal_record_id); opaque(decision.code); integer(decision.code_point, 'refusal code', 0, 65535);
    if ('repository_commit_id' in decision) fail('Conflicting recovered decisions.');
  }
  return { terminal: true, outcome: reply.state, tx: reply.transaction.tx_id, principal: reply.principal_id,
    rcr: decision.repository_commit_id ?? null, refusal: decision.code ?? null, deliveryAcknowledged: null };
}
export function base64(bytes) {
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 16384) binary += String.fromCharCode(...bytes.subarray(offset, offset + 16384));
  return btoa(binary);
}
export function fromBase64(value) {
  if (typeof value !== 'string' || value.length > Math.ceil(BUNDLE_LIMIT / 3) * 4 || value.length % 4 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) fail('Invalid or oversized bundle encoding.');
  const binary = atob(value), bytes = Uint8Array.from(binary, char => char.charCodeAt(0)); checkedBundle(bytes);
  if (base64(bytes) !== value) fail('Noncanonical bundle encoding.');
  return bytes;
}
export function receiptScope(value) {
  keys(value, ['tenant', 'repository', 'incarnation', 'format']);
  return binding({ schema_version: 1, tenant_id: value.tenant, repository_id: value.repository, repository_incarnation: value.incarnation, object_format: value.format });
}

// Repository review protection is independent of PR mutation authority. Keep
// this client in the already-served action asset; no route or grant is widened.
export const PROTECTION_RECEIPT_LIMIT = 2 * 1024 * 1024;
const PROTECTION_U64 = 18446744073709551615n;
const protectionCopy = value => structuredClone(value);
const protectionEqual = (a, b) => JSON.stringify(a) === JSON.stringify(b);
function protectionFields(value, names) {
  keys(value, names);
  if (names.some(name => !Object.hasOwn(value, name))) fail('Missing protection field.');
  return value;
}
export function protectionU64(value, minimum = 0n, maximum = PROTECTION_U64) {
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]{0,19})$/.test(value) ||
      BigInt(value) < minimum || BigInt(value) > maximum) fail('Invalid exact protection counter.');
  return value;
}
function protectionHash(value) {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value)) fail('Invalid protection digest or token.');
  return value;
}
function protectionScope(value) {
  protectionFields(value, ['tenant', 'repository', 'incarnation', 'format']);
  return { tenant: principal(value.tenant), repository: principal(value.repository),
    incarnation: principal(value.incarnation), format: format(value.format) };
}
export function protectionBranch(value) {
  const bytes = unhex(value, 1024);
  const raw = Array.from(bytes, byte => String.fromCharCode(byte)).join('');
  if (!raw.startsWith('refs/heads/') || raw.length === 11 || /[\x00-\x20\x7f~^:?*\[\\]/.test(raw) ||
      raw.includes('..') || raw.includes('@{') || raw.endsWith('.') ||
      raw.split('/').some(part => !part || part.startsWith('.') || part.endsWith('.lock'))) fail('Invalid protected branch bytes.');
  return value;
}
function protectionPeople(values, allowEmpty = false) {
  if (!Array.isArray(values) || (!values.length && !allowEmpty) || values.length > 32) fail('Select 1 through 32 distinct principals.');
  const result = values.map(principal).sort();
  if (new Set(result).size !== result.length) fail('Duplicate protection principal.');
  return result;
}
function protectionChecks(values, candidate = false) {
  if (!Array.isArray(values) || values.length > 32) fail('Select at most 32 required workflow checks per branch.');
  const result = values.map(value => {
    protectionFields(value, [...(candidate ? [] : ['source_ref_hex']), 'publisher', 'graph_root', 'job']);
    if (typeof value.job !== 'string' || !value.job.length || utf8.encode(value.job).length > 1024 ||
        /[\u0000-\u001f\u007f-\u009f]/u.test(value.job) ||
        new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(utf8.encode(value.job)) !== value.job) fail('Invalid exact workflow job name.');
    return { ...(candidate ? {} : { source_ref_hex: protectionBranch(value.source_ref_hex) }), publisher: principal(value.publisher),
      graph_root: protectionHash(value.graph_root), job: value.job };
  });
  const order = (a, b) => {
    for (const field of [...(candidate ? [] : ['source_ref_hex']), 'publisher', 'graph_root']) {
      if (a[field] !== b[field]) return a[field] < b[field] ? -1 : 1;
    }
    const x = hex(utf8.encode(a.job)), y = hex(utf8.encode(b.job));
    return x < y ? -1 : x > y ? 1 : 0;
  };
  result.sort(order);
  if (result.some((value, index) => index && order(result[index - 1], value) === 0)) fail('Duplicate required workflow check.');
  return result;
}
function protectionPathReviews(values) {
  if (!Array.isArray(values) || values.length > 32) fail('Select at most 32 path review rules per branch.');
  const result = values.map(value => {
    protectionFields(value, ['path_hex', 'scope', 'required_reviewers', 'required_approvals']);
    const bytes = unhex(value.path_hex, 4096);
    const raw = Array.from(bytes, byte => String.fromCharCode(byte)).join('');
    if (!raw.length || raw.includes('\0') || raw.split('/').some(part => !part || part === '.' || part === '..')) fail('Invalid native path selector.');
    if (!['exact', 'subtree'].includes(value.scope)) fail('Path review scope must be exact or subtree.');
    const reviewers = protectionPeople(value.required_reviewers), count = value.required_approvals;
    if (!Number.isSafeInteger(count) || count < 1 || count > reviewers.length) fail('Path approvals must be 1 through the eligible reviewer count.');
    return { path_hex: value.path_hex, scope: value.scope, required_reviewers: reviewers, required_approvals: count };
  });
  const key = rule => `${rule.path_hex}:${rule.scope}`;
  // Compare byte strings separately: ':' would sort after a longer hex path.
  result.sort((a, b) => a.path_hex < b.path_hex ? -1 : a.path_hex > b.path_hex ? 1 : a.scope < b.scope ? -1 : a.scope > b.scope ? 1 : 0);
  if (new Set(result.map(key)).size !== result.length) fail('Duplicate path review selector.');
  return result;
}
function protectionRefPolicy(value) {
  protectionFields(value, ['snapshot_id', 'profile', 'mode', 'frame_hex']);
  const id = opaque(value.snapshot_id);
  if (!id.startsWith('frankengit/policy-snapshot/v1/') || !['reference_facts_v1', 'reference_actor_id_v1', 'reference_authentication_v1'].includes(value.profile) || value.mode !== 'enforce') {
    fail('Unsupported repository ref policy descriptor.');
  }
  // The native decoder authenticates this frame's identity and factual profile.
  // Preserve the exact observed bytes; this client does not evaluate policy.
  unhex(value.frame_hex, 64 * 1024);
  if (!value.frame_hex.length) fail('Empty repository ref policy frame.');
  return { snapshot_id: id, profile: value.profile, mode: value.mode, frame_hex: value.frame_hex };
}
const MERGE_METHODS = ['merge', 'squash', 'rebase', 'fast_forward'];
function protectionMergeMethods(value) {
  if (!Array.isArray(value) || value.length === 0 || value.length > MERGE_METHODS.length) fail('Allowed merge methods must be a nonempty subset of merge, squash, rebase, fast_forward.');
  const seen = new Set();
  for (const item of value) {
    if (typeof item !== 'string' || !MERGE_METHODS.includes(item) || seen.has(item)) fail('Invalid or duplicate allowed merge method.');
    seen.add(item);
  }
  return MERGE_METHODS.filter(method => seen.has(method));
}
function protectionApprovalSurvival(value) {
  if (value !== 'exact_candidate' && value !== 'unchanged_diff') fail('Approval survival must be exact_candidate or unchanged_diff.');
  return value;
}
export function protectionPolicy(value) {
  protectionFields(value, ['administrators', 'branches', ...(Object.hasOwn(value, 'ref_policy') ? ['ref_policy'] : [])]);
  if (!Array.isArray(value.branches) || value.branches.length > 64) fail('Select at most 64 protected branches.');
  const branches = value.branches.map(row => {
    protectionFields(row, ['reference_hex', 'required_reviewers', ...(Object.hasOwn(row, 'required_checks') ? ['required_checks'] : []),
      ...(Object.hasOwn(row, 'required_candidate_checks') ? ['required_candidate_checks'] : []),
      ...(Object.hasOwn(row, 'path_reviews') ? ['path_reviews'] : []),
      ...(Object.hasOwn(row, 'required_approvals') ? ['required_approvals'] : []),
      ...(Object.hasOwn(row, 'require_merge_queue') ? ['require_merge_queue'] : []),
      ...(Object.hasOwn(row, 'allowed_merge_methods') ? ['allowed_merge_methods'] : []),
      ...(Object.hasOwn(row, 'approval_survival') ? ['approval_survival'] : [])]);
    const requireQueue = Object.hasOwn(row, 'require_merge_queue') ? row.require_merge_queue : false;
    if (typeof requireQueue !== 'boolean') fail('Merge queue requirement must be a boolean.');
    const checks = protectionChecks(Object.hasOwn(row, 'required_checks') ? row.required_checks : []);
    const candidateChecks = protectionChecks(Object.hasOwn(row, 'required_candidate_checks') ? row.required_candidate_checks : [], true);
    const pathReviews = protectionPathReviews(Object.hasOwn(row, 'path_reviews') ? row.path_reviews : []);
    const mergeMethods = Object.hasOwn(row, 'allowed_merge_methods') ? protectionMergeMethods(row.allowed_merge_methods) : MERGE_METHODS;
    const survival = Object.hasOwn(row, 'approval_survival') ? protectionApprovalSurvival(row.approval_survival) : 'exact_candidate';
    const restrictedMethods = mergeMethods.length < MERGE_METHODS.length;
    if (checks.length + candidateChecks.length > 32) fail('Select at most 32 ordinary and candidate workflow checks combined.');
    const reviewers = protectionPeople(row.required_reviewers, checks.length > 0 || candidateChecks.length > 0 || pathReviews.length > 0 || requireQueue || restrictedMethods);
    if (survival === 'unchanged_diff' && reviewers.length === 0 && pathReviews.length === 0) fail('Unchanged-diff approval survival requires branch or path reviewers.');
    const approvals = Object.hasOwn(row, 'required_approvals') ? row.required_approvals : reviewers.length;
    if (!Number.isSafeInteger(approvals) || Object.is(approvals, -0) || approvals < (reviewers.length ? 1 : 0) ||
        approvals > reviewers.length) fail('Required approvals must be 1 through the number of eligible reviewers, or 0 for a check-only or queue-only branch.');
    // Preserve the historical spelling of default unanimity, optional queues and empty checks
    // so saved v1 receipts retain their original digest and retry identity.
    return { reference_hex: protectionBranch(row.reference_hex), required_reviewers: reviewers,
      ...(checks.length ? { required_checks: checks } : {}),
      ...(candidateChecks.length ? { required_candidate_checks: candidateChecks } : {}),
      ...(pathReviews.length ? { path_reviews: pathReviews } : {}),
      ...(approvals !== reviewers.length ? { required_approvals: approvals } : {}),
      ...(requireQueue ? { require_merge_queue: true } : {}),
      ...(restrictedMethods ? { allowed_merge_methods: mergeMethods } : {}),
      ...(survival !== 'exact_candidate' ? { approval_survival: survival } : {}) };
  }).sort((a, b) => a.reference_hex < b.reference_hex ? -1 : a.reference_hex > b.reference_hex ? 1 : 0);
  if (new Set(branches.map(row => row.reference_hex)).size !== branches.length) fail('Duplicate protected branch.');
  const paths = branches.flatMap(branch => branch.path_reviews ?? []);
  if (paths.length > 256 || paths.reduce((sum, rule) => sum + rule.path_hex.length / 2, 0) > 64 * 1024) fail('Path review policy exceeds its total selector limit.');
  return { administrators: protectionPeople(value.administrators), branches,
    ...(value.ref_policy !== undefined && value.ref_policy !== null ? { ref_policy: protectionRefPolicy(value.ref_policy) } : {}) };
}
export function protectionSnapshot(reply, expectedScope = null, expectedHead = null) {
  protectionFields(reply, ['type', 'schema_version', 'tenant_id', 'repository_id', 'repository_incarnation', 'object_format',
    'source_head', 'policy_epoch', 'version', 'installed', 'enabled', 'policy', 'complete', 'transaction_created', 'published']);
  const scope = protectionScope(binding(reply, expectedScope));
  const head = snapshot(reply.source_head), version = protectionU64(reply.version), epoch = protectionU64(reply.policy_epoch, 1n);
  if (reply.type !== 'repository_review_protection' || reply.complete !== true || reply.transaction_created !== false || reply.published !== false ||
      reply.installed !== (version !== '0') || (expectedHead !== null && head !== snapshot(expectedHead))) fail('Invalid or moved protection snapshot.');
  const policy = reply.installed ? protectionPolicy(reply.policy) : null;
  if ((!reply.installed && reply.policy !== null) || reply.enabled !== Boolean(policy?.branches.length || policy?.ref_policy)) fail('Inconsistent protection installation.');
  return { scope, head, version, epoch, policy };
}
function protectionSource(value) {
  protectionFields(value, ['scope', 'head', 'version', 'epoch', 'policy']);
  return { scope: protectionScope(value.scope), head: snapshot(value.head),
    version: protectionU64(value.version, 1n, PROTECTION_U64 - 1n),
    epoch: protectionU64(value.epoch, 1n, PROTECTION_U64 - 1n), policy: protectionPolicy(value.policy) };
}
export function protectionChanges(before, after) {
  before = protectionPolicy(before); after = protectionPolicy(after);
  const difference = (a, b) => a.filter(value => !b.includes(value));
  const old = new Map(before.branches.map(row => [row.reference_hex, row]));
  const next = new Map(after.branches.map(row => [row.reference_hex, row]));
  const branches = [];
  for (const name of [...new Set([...old.keys(), ...next.keys()])].sort()) {
    const added = difference(next.get(name)?.required_reviewers ?? [], old.get(name)?.required_reviewers ?? []);
    const removed = difference(old.get(name)?.required_reviewers ?? [], next.get(name)?.required_reviewers ?? []);
    const oldChecks = (old.get(name)?.required_checks ?? []).map(value => JSON.stringify(value));
    const nextChecks = (next.get(name)?.required_checks ?? []).map(value => JSON.stringify(value));
    const checksAdded = difference(nextChecks, oldChecks).map(value => JSON.parse(value));
    const checksRemoved = difference(oldChecks, nextChecks).map(value => JSON.parse(value));
    const oldCandidateChecks = (old.get(name)?.required_candidate_checks ?? []).map(value => JSON.stringify(value));
    const nextCandidateChecks = (next.get(name)?.required_candidate_checks ?? []).map(value => JSON.stringify(value));
    const candidateChecksAdded = difference(nextCandidateChecks, oldCandidateChecks).map(value => JSON.parse(value));
    const candidateChecksRemoved = difference(oldCandidateChecks, nextCandidateChecks).map(value => JSON.parse(value));
    const oldPaths = (old.get(name)?.path_reviews ?? []).map(value => JSON.stringify(value));
    const nextPaths = (next.get(name)?.path_reviews ?? []).map(value => JSON.stringify(value));
    const pathsAdded = difference(nextPaths, oldPaths).map(value => JSON.parse(value));
    const pathsRemoved = difference(oldPaths, nextPaths).map(value => JSON.parse(value));
    const oldApprovals = old.get(name)?.required_approvals ?? old.get(name)?.required_reviewers.length ?? null;
    const nextApprovals = next.get(name)?.required_approvals ?? next.get(name)?.required_reviewers.length ?? null;
    const quorumChanged = oldApprovals !== nextApprovals &&
      (Object.hasOwn(old.get(name) ?? {}, 'required_approvals') || Object.hasOwn(next.get(name) ?? {}, 'required_approvals'));
    const oldQueue = old.get(name)?.require_merge_queue ?? false, nextQueue = next.get(name)?.require_merge_queue ?? false;
    const queueChanged = oldQueue !== nextQueue;
    const oldMethods = old.get(name)?.allowed_merge_methods ?? MERGE_METHODS;
    const nextMethods = next.get(name)?.allowed_merge_methods ?? MERGE_METHODS;
    const methodsChanged = JSON.stringify(oldMethods) !== JSON.stringify(nextMethods);
    const oldSurvival = old.get(name)?.approval_survival ?? 'exact_candidate';
    const nextSurvival = next.get(name)?.approval_survival ?? 'exact_candidate';
    const survivalChanged = oldSurvival !== nextSurvival;
    if (added.length || removed.length || checksAdded.length || checksRemoved.length || candidateChecksAdded.length || candidateChecksRemoved.length || pathsAdded.length || pathsRemoved.length || quorumChanged || queueChanged || methodsChanged || survivalChanged) branches.push({ reference_hex: name,
      change: !old.has(name) ? 'added' : !next.has(name) ? 'removed' : 'updated', added, removed,
      ...(checksAdded.length || checksRemoved.length ? { checks_added: checksAdded, checks_removed: checksRemoved } : {}),
      ...(candidateChecksAdded.length || candidateChecksRemoved.length ? { candidate_checks_added: candidateChecksAdded, candidate_checks_removed: candidateChecksRemoved } : {}),
      ...(pathsAdded.length || pathsRemoved.length ? { path_reviews_added: pathsAdded, path_reviews_removed: pathsRemoved } : {}),
      ...(quorumChanged ? { required_approvals_before: oldApprovals, required_approvals_after: nextApprovals } : {}),
      ...(queueChanged ? { require_merge_queue_before: oldQueue, require_merge_queue_after: nextQueue } : {}),
      ...(methodsChanged ? { allowed_merge_methods_before: oldMethods, allowed_merge_methods_after: nextMethods } : {}),
      ...(survivalChanged ? { approval_survival_before: oldSurvival, approval_survival_after: nextSurvival } : {}) });
  }
  return { administrators_added: difference(after.administrators, before.administrators),
    administrators_removed: difference(before.administrators, after.administrators), branches,
    ...(before.ref_policy || after.ref_policy ? { ref_policy: {
      before: before.ref_policy?.snapshot_id ?? null, after: after.ref_policy?.snapshot_id ?? null,
      changed: !protectionEqual(before.ref_policy ?? null, after.ref_policy ?? null),
    } } : {}) };
}
function protectionBody(source, replacement, clear) {
  if (typeof clear !== 'boolean' || clear !== (replacement.branches.length === 0 && !replacement.ref_policy)) fail('Empty protection requires explicit clear; clear cannot accompany branch rules or a ref policy.');
  return form({ expected_version: source.version, expected_epoch: source.epoch,
    administrator: replacement.administrators,
    required_reviewer: replacement.branches.flatMap(row => row.required_reviewers.map(person => `${row.reference_hex}:${person}`)),
    required_check: replacement.branches.flatMap(row => (row.required_checks ?? []).map(check =>
      `${row.reference_hex}:${check.source_ref_hex}:${check.publisher}:${check.graph_root}:${hex(utf8.encode(check.job))}`)),
    required_candidate_check: replacement.branches.flatMap(row => (row.required_candidate_checks ?? []).map(check =>
      `${row.reference_hex}:${check.publisher}:${check.graph_root}:${hex(utf8.encode(check.job))}`)),
    required_path_review: replacement.branches.flatMap(row => (row.path_reviews ?? []).map(rule =>
      `${row.reference_hex}:${rule.scope}:${rule.path_hex}:${rule.required_approvals}:${rule.required_reviewers.join(',')}`)),
    required_approvals: replacement.branches.filter(row => Object.hasOwn(row, 'required_approvals'))
      .map(row => `${row.reference_hex}:${row.required_approvals}`),
    require_merge_queue: replacement.branches.filter(row => row.require_merge_queue === true).map(row => row.reference_hex),
    ...(replacement.branches.some(row => Object.hasOwn(row, 'allowed_merge_methods')) ? {
      allowed_merge_methods: replacement.branches.filter(row => Object.hasOwn(row, 'allowed_merge_methods'))
        .map(row => `${row.reference_hex}:${row.allowed_merge_methods.join(',')}`)
    } : {}),
    ...(replacement.branches.some(row => Object.hasOwn(row, 'approval_survival')) ? {
      approval_survival: replacement.branches.filter(row => Object.hasOwn(row, 'approval_survival'))
        .map(row => `${row.reference_hex}:${row.approval_survival}`)
    } : {}),
    ...(replacement.ref_policy ? { ref_policy_frame_hex: replacement.ref_policy.frame_hex } : {}),
    ...(clear ? { clear: 'true' } : {}) });
}
async function protectionIntent(value, crypto) {
  const source = protectionSource(value.source), replacement = protectionPolicy(value.replacement);
  const basis = { schema: 'frankengit-browser-protection-intent-v1', origin: value.origin, route: value.route,
    principal: principal(value.principal), fingerprint: protectionHash(value.fingerprint), source, replacement,
    clear: value.clear, nonce: principal(value.nonce), body: protectionBody(source, replacement, value.clear) };
  return { ...basis, key: `fgbp1-${basis.nonce}-${await digest(utf8.encode(JSON.stringify(basis)), crypto)}` };
}
// Protection versions/epochs are strings. Only outcome decision_sequence is a
// native unquoted u64. Old browsers may read safe numbers; never round larger
// decisions when JSON.parse lacks source-text access.
export function protectionJson(bytes) {
  return JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes), (name, value, context) => {
    if (name === 'decision_sequence' && typeof value === 'number') {
      const source = context?.source ?? (Number.isSafeInteger(value) ? String(value) : null);
      return protectionU64(source, 1n);
    }
    if (typeof value === 'number' && !Number.isSafeInteger(value)) fail('Unsafe JSON protection integer.');
    return value;
  });
}
function protectionTransaction(value) {
  protectionFields(value, ['tx_id', 'seal_id', 'request_schema', 'canonical_request_digest']);
  const d = protectionFields(value.canonical_request_digest, ['algorithm', 'hex']);
  integer(d.algorithm, 'seal digest algorithm', 1, 65535);
  if (typeof d.hex !== 'string' || !/^(?:[0-9a-f]{2}){1,64}$/.test(d.hex)) fail('Invalid protection seal digest.');
  return { tx_id: opaque(value.tx_id), seal_id: opaque(value.seal_id), request_schema: opaque(value.request_schema),
    canonical_request_digest: { algorithm: d.algorithm, hex: d.hex } };
}
function protectionOutcome(reply, intent, prior = null) {
  const provenance = ['principal_provenance', 'provenance_error'].some(key => Object.hasOwn(reply, key));
  protectionFields(reply, ['type', 'schema_version', 'tenant_id', 'repository_id', 'repository_incarnation', 'principal_id',
    'selector', 'command_index', 'state', 'terminal', 'transaction', 'decision', 'read_only', 'request_reexecuted',
    'absence_proves_non_commit', 'session_completeness_established', ...(provenance ? ['principal_provenance', 'provenance_error'] : [])]);
  binding({ ...reply, object_format: intent.source.scope.format }, intent.source.scope);
  if (reply.type !== 'transaction_outcome' || reply.principal_id !== intent.principal || reply.selector !== 'transaction' ||
      reply.command_index !== null || reply.read_only !== true || reply.request_reexecuted !== false ||
      reply.absence_proves_non_commit !== false || reply.session_completeness_established !== false ||
      !['key_not_observed', 'seal_not_observed', 'undecided', 'committed', 'refused'].includes(reply.state) ||
      reply.terminal !== ['committed', 'refused'].includes(reply.state)) fail('Invalid original protection outcome.');
  const evidence = provenance ? protectionPrincipalEvidence(reply, intent.principal) : {};
  const present = !['key_not_observed', 'seal_not_observed'].includes(reply.state);
  if (present !== (reply.transaction !== null)) fail('Inconsistent protection transaction.');
  const transaction = present ? protectionTransaction(reply.transaction) : null;
  if (prior !== null && !protectionEqual(prior, transaction)) fail('Protection transaction or seal regressed.');
  if (!reply.terminal) {
    if (reply.decision !== null) fail('Nonterminal outcome contains a decision.');
    return { terminal: false, state: reply.state, transaction, ...evidence };
  }
  const committed = reply.state === 'committed';
  const decision = protectionFields(reply.decision, committed ? ['kind', 'decision_sequence', 'repository_commit_id']
    : ['kind', 'decision_sequence', 'code', 'code_point', 'refusal_record_id']);
  if (decision.kind !== reply.state) fail('Conflicting protection outcome.');
  protectionU64(decision.decision_sequence, 1n);
  if (committed) opaque(decision.repository_commit_id);
  else { opaque(decision.code); opaque(decision.refusal_record_id); integer(decision.code_point, 'refusal code', 0, 65535); }
  return { terminal: true, outcome: reply.state, tx: transaction.tx_id, principal: intent.principal,
    sequence: decision.decision_sequence, rcr: decision.repository_commit_id ?? null, refusal: decision.code ?? null,
    deliveryAcknowledged: null, ...evidence };
}
function protectionPrincipalEvidence(reply, expected) {
  const value = reply.principal_provenance, error = reply.provenance_error;
  if (value?.state === 'unavailable') {
    protectionFields(value, ['state']);
    if (!['original_principal_evidence_unavailable', 'response_limit'].includes(error)) fail('Invalid protection evidence error.');
  } else if (value?.state === 'not_terminal') {
    protectionFields(value, ['state']);
    if (reply.terminal || error !== null) fail('Invalid nonterminal protection evidence.');
  } else {
    protectionFields(value, ['state', 'principal_id', 'authentication', 'agent_provenance']);
    // Agent credentials cannot administer protection. A recorded policy action
    // therefore belongs to the existing ordinary/operator authentication profile.
    if (!reply.terminal || error !== null || value.principal_id !== expected || value.agent_provenance !== null ||
        (value.state === 'legacy_unknown' ? value.authentication !== null
          : value.state !== 'recorded' || !['http_token', 'ssh_deploy_key', 'operator_assertion'].includes(value.authentication))) {
      fail('Invalid original protection principal evidence.');
    }
  }
  return { principalProvenance: protectionCopy(value), provenanceError: error };
}
function protectionPublication(reply, intent, status, prior) {
  protectionFields(reply, ['type', 'schema_version', 'tenant_id', 'repository_id', 'repository_incarnation', 'object_format',
    'principal_id', 'expected_version', 'expected_epoch', 'resulting_epoch', 'tx_id', 'outcome', 'decision_sequence',
    'repository_commit_id', 'refusal_record_id', 'refusal_code', 'refusal_code_point', 'delivery_acknowledged']);
  binding(reply, intent.source.scope);
  const committed = reply.outcome === 'committed';
  if (reply.type !== 'review_protection_publication' || reply.principal_id !== intent.principal ||
      reply.expected_version !== intent.source.version || reply.expected_epoch !== intent.source.epoch ||
      !['committed', 'refused'].includes(reply.outcome) || status !== (committed ? 200 : 409) ||
      reply.delivery_acknowledged !== null || (prior && prior.tx_id !== reply.tx_id)) fail('Protection terminal does not match the saved request.');
  opaque(reply.tx_id); protectionU64(reply.decision_sequence, 1n);
  if (committed) {
    opaque(reply.repository_commit_id);
    if (reply.resulting_epoch !== String(BigInt(intent.source.epoch) + 1n) || reply.refusal_record_id !== null ||
        reply.refusal_code !== null || reply.refusal_code_point !== null) fail('Conflicting protection terminal.');
  } else {
    opaque(reply.refusal_record_id); opaque(reply.refusal_code); integer(reply.refusal_code_point, 'refusal code', 0, 65535);
    if (reply.repository_commit_id !== null || reply.resulting_epoch !== null) fail('Conflicting protection terminal.');
  }
  return { terminal: true, outcome: reply.outcome, tx: reply.tx_id, principal: reply.principal_id,
    sequence: reply.decision_sequence, rcr: reply.repository_commit_id, refusal: reply.refusal_code, deliveryAcknowledged: null };
}
// Dismissal shares the administrator connection and recovery lifecycle, but has
// a closed intent/receipt grammar distinct from complete policy replacement.
const DISMISSAL_INTENT = 'frankengit-browser-review-dismissal-intent-v1';
const DISMISSAL_RECEIPT = 'frankengit-browser-review-dismissal-receipt-v1';
const DISMISSAL_COUNTERS = new Set(['number', 'version', 'pull_request_version', 'policy_epoch',
  'review_expected_version', 'dismissal_policy_epoch', 'decision_sequence']);
export function reviewDismissalJson(bytes) {
  return JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes), (name, value, context) => {
    if (typeof value === 'number' && DISMISSAL_COUNTERS.has(name)) {
      const source = context?.source ?? (Number.isSafeInteger(value) && !Object.is(value, -0) ? String(value) : null);
      return protectionU64(source);
    }
    if (typeof value === 'number' && (!Number.isSafeInteger(value) || Object.is(value, -0))) fail('Unsafe dismissal JSON integer.');
    return value;
  });
}
function dismissalReason(value, required = true) {
  text(value, 16 * 1024, 'review reason');
  // Match Rust's Unicode White_Space without trimming or normalizing the data.
  if (required && /^[\u0009-\u000d\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]*$/u.test(value)) fail('A nonempty administrative reason is required.');
  return value;
}
function dismissalSource(value) {
  protectionFields(value, ['scope', 'head', 'version', 'epoch', 'policy']);
  // No policy successor is published. Unlike policy replacement, MAX is valid.
  return { scope: protectionScope(value.scope), head: snapshot(value.head), version: protectionU64(value.version, 1n),
    epoch: protectionU64(value.epoch, 1n), policy: protectionPolicy(value.policy) };
}
function dismissalSubject(value, number, algorithm) {
  protectionFields(value, ['number', 'pull_request_version', 'policy_epoch', 'source_ref', 'source_ref_hex',
    'target_ref', 'target_ref_hex', 'source_tip', 'target_tip']);
  if (value.number !== number) fail('Dismissal review belongs to another PR.');
  const source = protectionBranch(value.source_ref_hex), target = protectionBranch(value.target_ref_hex);
  if (source === target) fail('Review source and target branches must differ.');
  return { number: protectionU64(value.number, 1n), pull_request_version: protectionU64(value.pull_request_version, 1n),
    policy_epoch: protectionU64(value.policy_epoch, 1n), source_ref: reference(value, 'source_ref'), source_ref_hex: source,
    target_ref: reference(value, 'target_ref'), target_ref_hex: target,
    source_tip: oid(value.source_tip, algorithm), target_tip: oid(value.target_tip, algorithm) };
}
function dismissalReview(value, number, algorithm, active = false) {
  const fields = ['reviewer', 'version', 'subject', 'candidate', 'decision', 'reason', 'freshness', 'reviewer_is_opener'];
  keys(value, [...fields, 'actor', 'dismissal_policy_epoch']);
  if (fields.some(name => !Object.hasOwn(value, name))) fail('Incomplete prior review.');
  const reviewer = principal(value.reviewer), version = protectionU64(value.version, 1n, active ? PROTECTION_U64 - 1n : PROTECTION_U64);
  const subject = dismissalSubject(value.subject, number, algorithm);
  const candidate = value.candidate === null ? null : (() => {
    protectionFields(value.candidate, ['merge_base', 'candidate_commit']);
    return { merge_base: oid(value.candidate.merge_base, algorithm), candidate_commit: oid(value.candidate.candidate_commit, algorithm) };
  })();
  if (!['approve', 'request-changes', 'withdraw', 'dismiss'].includes(value.decision) ||
      !['current', 'withdrawn', 'dismissed', 'pull_request_unavailable', 'pull_request_closed', 'pull_request_changed', 'source_moved', 'target_moved', 'policy_changed'].includes(value.freshness) ||
      ![true, false, null].includes(value.reviewer_is_opener)) fail('Unsupported prior review state.');
  if (active && !['approve', 'request-changes'].includes(value.decision)) fail('Choose an active approval or change request; the review is already retracted.');
  const annotated = Object.hasOwn(value, 'actor') || Object.hasOwn(value, 'dismissal_policy_epoch');
  let actor = reviewer, dismissedEpoch = null;
  if (annotated) {
    if (!Object.hasOwn(value, 'actor') || !Object.hasOwn(value, 'dismissal_policy_epoch')) fail('Incomplete review actor evidence.');
    actor = principal(value.actor);
    dismissedEpoch = value.dismissal_policy_epoch === null ? null : protectionU64(value.dismissal_policy_epoch, 1n);
  }
  if (value.decision === 'dismiss' ? !annotated || dismissedEpoch === null || value.freshness !== 'dismissed'
      : actor !== reviewer || dismissedEpoch !== null || value.freshness === 'dismissed') fail('Inconsistent review actor or dismissal evidence.');
  if (value.freshness === 'current' && ['withdraw', 'dismiss'].includes(value.decision)) fail('A retracted review is not current.');
  return { reviewer, actor, dismissal_policy_epoch: dismissedEpoch, version, subject, candidate,
    decision: value.decision, reason: dismissalReason(value.reason, value.decision !== 'approve'),
    freshness: value.freshness, reviewer_is_opener: value.reviewer_is_opener };
}
function dismissalPage(reply, source, number, after, limit, sourceHead = null) {
  protectionFields(reply, ['type', 'schema_version', 'tenant_id', 'repository_id', 'repository_incarnation', 'object_format',
    'number', 'found', 'source_head', 'snapshot_token', 'pull_request_version', 'policy_epoch', 'after', 'limit',
    'next_after', 'merge_authorized', 'reviews']);
  binding(reply, source.scope);
  if (reply.type !== 'review_page' || reply.number !== number || reply.found !== true || reply.snapshot_token !== source.head ||
      reply.policy_epoch !== source.epoch || reply.after !== after || reply.limit !== limit || reply.merge_authorized !== false ||
      !Array.isArray(reply.reviews) || reply.reviews.length > limit ||
      (sourceHead !== null && reply.source_head !== sourceHead)) fail('Reviews do not match the selected administrator snapshot.');
  opaque(reply.source_head); protectionU64(reply.pull_request_version, 1n);
  let previous = after;
  const reviews = reply.reviews.map(value => {
    const row = dismissalReview(value, number, source.scope.format);
    if (previous !== null && row.reviewer <= previous) fail('Review cursor or ordering changed.'); previous = row.reviewer;
    if (row.freshness === 'current' && (row.subject.pull_request_version !== reply.pull_request_version ||
        row.subject.policy_epoch !== reply.policy_epoch)) fail('Current review has a stale subject.');
    return row;
  });
  if (reply.next_after !== null && (reviews.length !== limit || reply.next_after !== previous)) fail('Invalid review continuation.');
  return { number, head: source.head, sourceHead: reply.source_head, policyEpoch: source.epoch,
    pullRequestVersion: reply.pull_request_version, after, limit, nextAfter: reply.next_after, reviews };
}
async function dismissalIntent(value, crypto) {
  const source = dismissalSource(value.source), person = principal(value.principal), number = protectionU64(value.number, 1n);
  const review = dismissalReview(value.review, number, source.scope.format, true);
  const expectedPolicyEpoch = protectionU64(value.expectedPolicyEpoch, 1n), reason = dismissalReason(value.reason);
  if (!source.policy.administrators.includes(person)) fail('The selected principal is not an administrator in the observed policy.');
  if (expectedPolicyEpoch !== source.epoch) fail('Enter the exact observed current policy epoch; the old review epoch stays unchanged.');
  const fields = { object_format: source.scope.format, pull_request_version: review.subject.pull_request_version,
    policy_epoch: review.subject.policy_epoch, source_ref_hex: review.subject.source_ref_hex,
    target_ref_hex: review.subject.target_ref_hex, source_tip: review.subject.source_tip, target_tip: review.subject.target_tip,
    ...(review.candidate ?? {}), reviewer: review.reviewer, review_version: review.version,
    expected_policy_epoch: expectedPolicyEpoch, reason };
  const basis = { schema: DISMISSAL_INTENT, origin: value.origin, route: value.route, principal: person,
    fingerprint: protectionHash(value.fingerprint), source, number, review, expectedPolicyEpoch, reason,
    nonce: principal(value.nonce), body: form(fields) };
  return { ...basis, key: `fgdr1-${basis.nonce}-${await digest(utf8.encode(JSON.stringify(basis)), crypto)}` };
}
function dismissalPublication(reply, intent, status, prior) {
  protectionFields(reply, ['type', 'schema_version', 'tenant_id', 'repository_id', 'repository_incarnation', 'object_format',
    'principal_id', 'action', 'reviewer', 'dismissal_policy_epoch', 'reason', 'review_expected_version', 'subject',
    'merge_base', 'candidate_commit', 'required_reviewers', 'tx_id', 'outcome', 'decision_sequence', 'repository_commit_id',
    'refusal_record_id', 'refusal_code', 'refusal_code_point', 'delivery_acknowledged']);
  binding(reply, intent.source.scope);
  if (reply.type !== 'review_dismissal_publication' || reply.action !== 'dismiss' || reply.principal_id !== intent.principal ||
      reply.reviewer !== intent.review.reviewer || reply.review_expected_version !== intent.review.version ||
      reply.dismissal_policy_epoch !== intent.expectedPolicyEpoch || reply.reason !== intent.reason ||
      reply.required_reviewers !== null || reply.delivery_acknowledged !== null ||
      !['committed', 'refused'].includes(reply.outcome) || status !== (reply.outcome === 'committed' ? 200 : 409) ||
      !protectionEqual(dismissalSubject(reply.subject, intent.number, intent.source.scope.format), intent.review.subject)) fail('Dismissal terminal does not match the saved review and administrator.');
  if (intent.review.candidate === null ? reply.merge_base !== null || reply.candidate_commit !== null
      : oid(reply.merge_base, intent.source.scope.format) !== intent.review.candidate.merge_base ||
        oid(reply.candidate_commit, intent.source.scope.format) !== intent.review.candidate.candidate_commit) fail('Dismissal terminal changed the original candidate.');
  opaque(reply.tx_id); protectionU64(reply.decision_sequence, 1n);
  if (prior && prior.tx_id !== reply.tx_id) fail('Dismissal transaction identity changed.');
  if (reply.outcome === 'committed') {
    opaque(reply.repository_commit_id);
    if (reply.refusal_record_id !== null || reply.refusal_code !== null || reply.refusal_code_point !== null) fail('Conflicting dismissal terminal.');
  } else {
    opaque(reply.refusal_record_id); opaque(reply.refusal_code); integer(reply.refusal_code_point, 'refusal code', 0, 65535);
    if (reply.repository_commit_id !== null) fail('Conflicting dismissal terminal.');
  }
  return { terminal: true, outcome: reply.outcome, tx: reply.tx_id, principal: reply.principal_id,
    number: intent.number, reviewer: intent.review.reviewer, sequence: reply.decision_sequence,
    rcr: reply.repository_commit_id, refusal: reply.refusal_code, deliveryAcknowledged: null };
}
export class ProtectionClient {
  #root; #fetch; #crypto; #timeout; #token = ''; #fingerprint = ''; #principal = ''; #recoveryOnly = false;
  #epoch = 0; #busy = false; #controller = null; #scope = null; #observed = null; #pending = null; #dismissalOnly; #reviews = null;
  constructor({ href, fetchImpl = globalThis.fetch, cryptoImpl = globalThis.crypto, timeoutMs = 30_000, dismissalOnly = false }) {
    if (typeof dismissalOnly !== 'boolean') fail('Choose the administrator operation profile explicitly.');
    this.#dismissalOnly = dismissalOnly;
    this.#root = Object.freeze(rootFor(href)); this.#fetch = (...args) => fetchImpl(...args); this.#crypto = cryptoImpl;
    this.#timeout = integer(timeoutMs, 'protection timeout', 1, 300_000);
  }
  get connected() { return this.#token !== ''; }
  get busy() { return this.#busy; }
  get recoveryOnly() { return this.#recoveryOnly; }
  get observed() { return protectionCopy(this.#observed); }
  get pending() { return protectionCopy(this.#pending); }
  get reviewPage() { return protectionCopy(this.#reviews); }
  disconnect() {
    this.#epoch++; this.#controller?.abort(); this.#token = ''; this.#fingerprint = ''; this.#principal = '';
    this.#recoveryOnly = false; this.#observed = null; this.#scope = null; this.#reviews = null;
  }
  #check(epoch) { if (epoch !== this.#epoch || !this.connected) fail('Protection connection superseded or disconnected.'); }
  #idle() { if (this.#busy) fail('A protection operation is still settling.'); }
  #ordinary() { if (!this.connected || this.#recoveryOnly) fail('Connect for ordinary protection access; recovery-only cannot submit changes.'); }
  async connect(token, person, { recoveryOnly = false } = {}) {
    this.#idle(); this.disconnect();
    protectionHash(token); principal(person);
    if (typeof recoveryOnly !== 'boolean') fail('Choose protection recovery mode explicitly.');
    if (this.#pending && this.#pending.intent.principal !== person) fail('Pending protection request belongs to another principal.');
    const epoch = this.#epoch; this.#busy = true;
    try {
      const fingerprint = await digest(utf8.encode(token), this.#crypto);
      if (epoch !== this.#epoch) fail('Protection connection superseded.');
      if (this.#pending && !recoveryOnly && this.#pending.intent.fingerprint !== fingerprint) fail('Original protection credential required; choose recovery-only for rotation.');
      this.#recoveryOnly = recoveryOnly; this.#fingerprint = fingerprint; this.#principal = person; this.#token = token;
    } finally { this.#busy = false; }
  }
  // There is deliberately no public arbitrary-path request method.
  async #request(kind, epoch, expectedHead = null, reviewSelection = null) {
    this.#check(epoch);
    if (!['read', 'send', 'recover', ...(this.#dismissalOnly ? ['reviews'] : [])].includes(kind)) fail('Invalid protection operation.');
    if (kind !== 'recover') this.#ordinary();
    const intent = this.#pending?.intent;
    const reading = kind === 'read' || kind === 'reviews';
    if (!reading && !intent) fail('Keep the original protection request.');
    const path = kind === 'recover' ? 'outcomes'
      : kind === 'reviews' ? `pulls/${reviewSelection.number}/reviews?${new URLSearchParams({
        limit: String(reviewSelection.limit), expected_head: snapshot(expectedHead),
        ...(reviewSelection.after === null ? {} : { after: reviewSelection.after }) })}`
      : kind === 'send' && this.#dismissalOnly ? `pulls/${intent.number}/reviews/dismiss`
      : `protection${expectedHead === null ? '' : `?${new URLSearchParams({ expected_head: snapshot(expectedHead) })}`}`;
    const url = new URL(path, this.#root.api), controller = new AbortController(); this.#controller = controller;
    const check = responseDeadline(controller, this.#timeout);
    const timer = setTimeout(() => controller.abort(), this.#timeout);
    const headers = { Authorization: `Bearer ${this.#token}`, Accept: 'application/json' };
    if (!reading) headers['Idempotency-Key'] = intent.key;
    if (kind === 'send') headers['Content-Type'] = 'application/x-www-form-urlencoded';
    let response;
    try {
      response = await this.#fetch(url, { method: reading ? 'GET' : 'POST',
        ...(kind === 'send' ? { body: intent.body } : {}), headers, signal: controller.signal,
        mode: 'same-origin', credentials: 'omit', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer' });
      controller.signal.throwIfAborted(); this.#check(epoch);
      if (response.redirected || (response.url && response.url !== url.href)) fail('Protection redirect refused.');
      if (response.status !== 200 && !(kind === 'send' && response.status === 409)) throw apiError(response.status);
      check();
      if (!/^application\/json(?:\s*;|$)/i.test(response.headers.get('Content-Type') ?? '')) fail('Expected protection JSON.');
      const maximum = kind === 'reviews' ? 4 * 1024 * 1024 : kind === 'read' ? 1024 * 1024
        : this.#dismissalOnly && kind === 'send' ? 256 * 1024 : 32 * 1024;
      const bytes = await readBytes(response, controller.signal, maximum, check);
      check(); this.#check(epoch);
      const reply = this.#dismissalOnly ? reviewDismissalJson(bytes) : protectionJson(bytes);
      check(); return { reply, status: response.status };
    } catch (error) { if (epoch === this.#epoch && error.status === 401) this.disconnect(); throw error; }
    finally {
      clearTimeout(timer); this.#controller = null;
      if (response?.body && !response.body.locked) void response.body.cancel().catch(() => {});
    }
  }
  async load(expectedHead = null) {
    this.#idle(); this.#ordinary();
    if (this.#dismissalOnly && this.#pending) fail('Resolve the original dismissal before loading another snapshot.');
    this.#busy = true; const epoch = this.#epoch; this.#observed = null; this.#reviews = null;
    try {
      const { reply } = await this.#request('read', epoch, expectedHead);
      const observed = protectionSnapshot(reply, this.#scope ?? this.#pending?.intent.source.scope ?? null, expectedHead);
      this.#scope = observed.scope; this.#observed = observed; return this.observed;
    } finally { this.#busy = false; }
  }
  async stage(replacement, clear = false) {
    if (this.#dismissalOnly) fail('Review dismissal cannot replace repository protection.');
    this.#idle(); this.#ordinary();
    if (this.#pending) fail('Resolve or discard the existing protection request first.');
    if (!this.#observed?.policy) fail('Load an installed protection policy; first installation is trusted-local only.');
    const input = { origin: this.#root.origin, route: this.#root.route, principal: this.#principal, fingerprint: this.#fingerprint,
      source: protectionSource(this.#observed), replacement: protectionPolicy(replacement), clear,
      nonce: hex(this.#crypto.getRandomValues(new Uint8Array(16))) };
    const epoch = this.#epoch; this.#busy = true;
    try {
      const intent = await protectionIntent(input, this.#crypto); this.#check(epoch);
      this.#pending = { intent, sent: false, exported: false, observedTransaction: null }; return this.pending;
    } finally { this.#busy = false; }
  }
  async loadReviews(number, { after = null, limit = 20 } = {}) {
    this.#idle(); this.#ordinary();
    if (!this.#dismissalOnly) fail('Reviews require the separate administrator dismissal profile.');
    if (this.#pending) fail('Resolve the original dismissal before loading another review page.');
    if (!this.#observed?.policy) fail('Load an installed protection policy before selecting a review.');
    if (!this.#observed.policy.administrators.includes(this.#principal)) fail('The selected principal is not an administrator in the observed policy.');
    protectionU64(number, 1n); integer(limit, 'review page size', 1, 20);
    if (after !== null) {
      principal(after);
      if (this.#reviews?.number !== number || this.#reviews.head !== this.#observed.head || this.#reviews.nextAfter !== after) fail('Continue only from the original pinned review page.');
    }
    const source = dismissalSource(this.#observed), sourceHead = after === null ? null : this.#reviews.sourceHead;
    const epoch = this.#epoch; this.#busy = true; this.#reviews = null;
    try {
      const { reply } = await this.#request('reviews', epoch, source.head, { number, after, limit });
      this.#reviews = dismissalPage(reply, source, number, after, limit, sourceHead); return this.reviewPage;
    } finally { this.#busy = false; }
  }
  async stageDismissal(reviewer, version, expectedPolicyEpoch, reason) {
    this.#idle(); this.#ordinary();
    if (!this.#dismissalOnly) fail('Dismissal requires its separate administrator profile.');
    if (this.#pending) fail('Resolve or discard the original dismissal before preparing another.');
    if (!this.#reviews || !this.#observed?.policy || this.#reviews.head !== this.#observed.head) fail('Load the review at the observed protection snapshot first.');
    principal(reviewer); protectionU64(version, 1n, PROTECTION_U64 - 1n);
    const review = this.#reviews.reviews.find(row => row.reviewer === reviewer && row.version === version);
    if (!review) fail('Select the exact reviewer and version shown on this page.');
    const input = { origin: this.#root.origin, route: this.#root.route, principal: this.#principal, fingerprint: this.#fingerprint,
      source: this.#observed, number: this.#reviews.number, review, expectedPolicyEpoch, reason,
      nonce: hex(this.#crypto.getRandomValues(new Uint8Array(16))) };
    const epoch = this.#epoch; this.#busy = true;
    try {
      const intent = await dismissalIntent(input, this.#crypto); this.#check(epoch);
      this.#pending = { intent, sent: false, exported: false, observedTransaction: null }; return this.pending;
    } finally { this.#busy = false; }
  }
  discardUnsent() {
    this.#idle();
    if (!this.#pending || this.#pending.sent || this.#pending.exported || this.#recoveryOnly) fail('Only a never-sent, never-exported protection draft can be discarded.');
    this.#pending = null;
  }
  exportReceipt() {
    this.#idle(); if (!this.#pending) fail('No protection request to export.');
    const serialized = JSON.stringify({ schema: this.#dismissalOnly ? DISMISSAL_RECEIPT : 'frankengit-browser-protection-receipt-v1', intent: this.#pending.intent,
      observedTransaction: this.#pending.observedTransaction });
    text(serialized, PROTECTION_RECEIPT_LIMIT, 'protection receipt');
    this.#pending.exported = true; return serialized;
  }
  async restoreReceipt(serialized) {
    this.#idle(); if (!this.connected || this.#pending) fail('Connect with no pending protection request before importing.');
    text(serialized, PROTECTION_RECEIPT_LIMIT, 'protection receipt');
    const receipt = protectionFields(protectionJson(utf8.encode(serialized)), ['schema', 'intent', 'observedTransaction']);
    const input = protectionFields(receipt.intent, ['schema', 'origin', 'route', 'principal', 'fingerprint', 'source',
      ...(this.#dismissalOnly ? ['number', 'review', 'expectedPolicyEpoch', 'reason'] : ['replacement', 'clear']), 'nonce', 'body', 'key']);
    if (receipt.schema !== (this.#dismissalOnly ? DISMISSAL_RECEIPT : 'frankengit-browser-protection-receipt-v1') ||
        input.schema !== (this.#dismissalOnly ? DISMISSAL_INTENT : 'frankengit-browser-protection-intent-v1') ||
        input.origin !== this.#root.origin || input.route !== this.#root.route || input.principal !== this.#principal ||
        (!this.#recoveryOnly && input.fingerprint !== this.#fingerprint)) fail('Protection receipt belongs to another route, principal or credential.');
    const prior = receipt.observedTransaction === null ? null : protectionTransaction(receipt.observedTransaction);
    const epoch = this.#epoch; this.#busy = true;
    try {
      const intent = await (this.#dismissalOnly ? dismissalIntent : protectionIntent)(input, this.#crypto); this.#check(epoch);
      if (intent.key !== input.key || intent.body !== input.body) fail('Protection receipt does not bind its exact command.');
      if (this.#scope && !protectionEqual(intent.source.scope, this.#scope)) fail('Protection receipt repository incarnation changed.');
      this.#pending = { intent, sent: true, exported: true, observedTransaction: prior };
      this.#scope = intent.source.scope; this.#observed = null; this.#reviews = null; return this.pending;
    } finally { this.#busy = false; }
  }
  async send() {
    this.#idle(); this.#ordinary(); if (!this.#pending) fail('Prepare the protection request first.');
    const pending = this.#pending, epoch = this.#epoch; this.#busy = true; pending.sent = true;
    try {
      const { reply, status } = await this.#request('send', epoch);
      const terminal = (this.#dismissalOnly ? dismissalPublication : protectionPublication)(reply, pending.intent, status, pending.observedTransaction);
      this.#pending = null; this.#observed = null; this.#reviews = null; return terminal;
    } catch (error) { error.outcomeUnknown = true; throw error; }
    finally { this.#busy = false; }
  }
  async recover() {
    this.#idle(); if (!this.connected || !this.#pending) fail('Connect and retain the original protection request.');
    const pending = this.#pending, epoch = this.#epoch; this.#busy = true;
    try {
      const { reply } = await this.#request('recover', epoch);
      const result = protectionOutcome(reply, pending.intent, pending.observedTransaction);
      if (result.terminal) { this.#pending = null; this.#observed = null; this.#reviews = null; }
      else if (result.transaction) { pending.observedTransaction = result.transaction; pending.sent = true; }
      return result;
    } finally { this.#busy = false; }
  }
}
