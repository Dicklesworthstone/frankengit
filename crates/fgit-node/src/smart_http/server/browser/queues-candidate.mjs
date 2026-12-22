// Exact queue preparation, native full inspection and retained landing bytes.
// Queue selection is a guard; only the native coupled decision grants landing.
import { FORM_LIMIT, SUBJECT_FIELDS, commandReference, copy, fail, form, integer, keys, oid, pinned, record, subject as pullSubject, text, unhex, utf8 } from './pulls-core.mjs';
import { attributeMessage, checkedBundle, checkedPath, digest, inspectionReply, DEFAULT_MERGE_PROFILE, mergeProfile, multipart, preparationEnvelope, recursiveBase, recursivePreparationFailure } from './pulls-candidate.mjs';
import { fromBase64 } from './pulls-actions.mjs';
import { rebasePreparationCommand, rebasePreparationReply, rebaseInspectionReply } from './pulls-rebase.mjs';
import { CANDIDATE_RECEIPT_LIMIT, COMMAND_LIMIT, isQueueCandidate, normalizeQueueFields, queueCandidateAction, queueCommand, queueInteger, queueReference, queueScope } from './queues-protocol.mjs';

function closed(value, names) {
  keys(value, names);
  if (names.some(name => !Object.hasOwn(value, name))) fail('Missing queue candidate field.');
}
function noEffects(reply) {
  if (reply.read_only !== true || reply.objects_staged !== false || reply.transaction_created !== false ||
      reply.published !== false || reply.merge_authorized !== false) fail('Queue preparation or inspection unexpectedly claims publication or authority.');
}
function subject(fields, algorithm) {
  return { object_format: algorithm, pull_request_version: fields.expected_pull_request_version, policy_epoch: fields.expected_policy_epoch,
    source_ref_hex: fields.source_ref_hex, target_ref_hex: fields.target_ref_hex,
    source_tip: fields.expected_source_tip, target_tip: fields.expected_target_tip };
}
export function queueCandidateSubject(raw, expected, number, algorithm) {
  closed(raw, ['pull_request', 'pull_request_version', 'policy_epoch', 'source_ref', 'source_ref_hex', 'target_ref', 'target_ref_hex', 'source_tip', 'target_tip']);
  if (raw.pull_request !== number || raw.pull_request_version !== expected.pull_request_version || raw.policy_epoch !== expected.policy_epoch ||
      queueReference(raw, 'source_ref') !== expected.source_ref_hex || queueReference(raw, 'target_ref') !== expected.target_ref_hex ||
      oid(raw.source_tip, algorithm) !== expected.source_tip || oid(raw.target_tip, algorithm) !== expected.target_tip) fail('Queue candidate subject changed; no implicit version, reference, policy or tip refresh.');
}
function commitParameters(metadata) {
  keys(metadata, ['author', 'committer', 'timestamp', 'message', 'message_hex', 'profile', 'method']);
  const command = {};
  const method = metadata.method ?? 'merge-commit';
  queueCandidateAction(method);
  for (const name of ['author', 'committer']) {
    command[name] = text(metadata[name], 1024, name, true);
    if (!/^[^<>\r\n]+ <[^<>\r\n]+>$/.test(command[name])) fail('Commit identities must use Name <email> syntax.');
  }
  command.timestamp = queueInteger(metadata.timestamp, 'commit timestamp', 1);
  if (Object.hasOwn(metadata, 'message') === Object.hasOwn(metadata, 'message_hex')) fail('Supply exactly one commit message encoding.');
  if (Object.hasOwn(metadata, 'message_hex')) {
    const bytes = unhex(metadata.message_hex, 64 * 1024);
    if (!bytes.length || bytes.includes(0)) fail('Commit message must be nonempty and contain no NUL bytes.');
    command.message_hex = metadata.message_hex;
  } else {
    command.message = text(metadata.message, 64 * 1024, 'commit message');
    if (!command.message.length) fail('An explicit nonempty commit message is required.');
  }
  command.profile = mergeProfile(metadata.profile === undefined ? DEFAULT_MERGE_PROFILE : metadata.profile);
  if (method === 'squash') command.method = method;
  return command;
}
export function queuePreparationRequest(number, fields, metadata, scope) {
  queueInteger(number, 'queue number', 1); queueScope(scope);
  const normalized = normalizeQueueFields('land', fields, scope.format);
  const method = metadata.method ?? 'merge-commit', action = queueCandidateAction(method);
  if (method === 'rebase') {
    keys(metadata, ['method', 'upstream', 'committer', 'timestamp', 'empty', 'merge_profile']);
    const { method: _, ...parameters } = metadata;
    const command = rebasePreparationCommand(subject(normalized, scope.format), parameters);
    const body = form({ ...command, pull_request: normalized.pull_request,
      expected_queue_version: normalized.expected_version, expected_incarnation: scope.incarnation });
    return { number, fields: normalized, profile: command.profile, method, action, command, body,
      path: `queues/${number}/prepare-rebase` };
  }
  const command = { ...queueCommand('land', normalized, scope), ...commitParameters(metadata) };
  const body = form(command);
  if (utf8.encode(body).length > FORM_LIMIT) fail('Queue preparation form exceeds 256 KiB.');
  return { number, fields: normalized, profile: command.profile, method, action, command, body, path: `queues/${number}/prepare` };
}
// Validate the server's complete command, then preserve it byte for byte. A
// different form order is harmless; duplicates, additions and rewrites are not.
export function queueLandingForm(commandForm, fields, scope, action = 'land-candidate') {
  text(commandForm, COMMAND_LIMIT, 'queue candidate landing form', true);
  if (!isQueueCandidate(action)) fail('Unsupported queue candidate landing action.');
  const expected = queueCommand(action, fields, scope), seen = new Set();
  for (const [name, value] of new URLSearchParams(commandForm)) {
    if (seen.has(name) || !Object.hasOwn(expected, name) || String(expected[name]) !== value) fail('Queue landing form changed its exact native guards or candidate.');
    seen.add(name);
  }
  if (seen.size !== Object.keys(expected).length) fail('Incomplete queue candidate landing form.');
  return commandForm;
}
export async function queuePreparationReply(response, request, scope, crypto) {
  if (request.method === 'rebase') {
    const queue = { number: request.number, expected_version: request.fields.expected_version };
    const result = await rebasePreparationReply(response, request.fields.pull_request, request.command, scope, crypto, null, queue);
    const selected = pinned(result.metadata, scope), artifact = result.artifact;
    if (artifact) {
      const fields = normalizeQueueFields(request.action, { ...request.fields,
        merge_base: artifact.fields.merge_base, expected_commit: artifact.fields.candidate_commit }, scope.format);
      Object.assign(artifact, { queue: request.number, queueFields: fields,
        commandForm: form(queueCommand(request.action, fields, scope)) });
    }
    return { ...selected, ...result };
  }
  const { metadata, bundle } = preparationEnvelope(response);
  recursivePreparationFailure(response, metadata, request.profile, 'merge_queue_error');
  const selected = pinned(metadata, scope);
  noEffects(metadata); queueScope(selected.binding);
  if (metadata.profile !== request.profile) fail('Preparation does not bind the selected queue head and native profile.');
  closed(metadata, ['type', 'schema_version', 'tenant_id', 'repository_id', 'repository_incarnation', 'object_format',
    'source_head', 'snapshot_token', 'profile', 'method', 'read_only', 'objects_staged', 'transaction_created', 'published', 'merge_authorized',
    'subject', 'queue', 'landing', 'state', 'candidate', 'bundle', 'conflicts', ...(metadata.state === 'conflicted' ? ['merge_base'] : []),
    ...(request.profile === 'recursive-path-merge-v1' && ['clean', 'conflicted'].includes(metadata.state) ? ['recursive_base'] : [])]);
  closed(metadata.queue, ['number', 'expected_version']);
  if (metadata.type !== 'queue_merge_preparation' || metadata.method !== request.method ||
      metadata.queue.number !== request.number || metadata.queue.expected_version !== request.fields.expected_version ||
      !Array.isArray(metadata.conflicts)) fail('Preparation does not bind the selected queue head and native profile.');
  const expected = subject(request.fields, scope.format);
  queueCandidateSubject(metadata.subject, expected, request.fields.pull_request, scope.format);
  recursiveBase(metadata, scope.format);
  if (metadata.state === 'clean') {
    if (!bundle || response.status !== 200 || metadata.conflicts.length) fail('Clean queue preparation lacks its exact complete bundle.');
    closed(metadata.candidate, ['merge_base', 'commit', 'tree', 'new_object_count']); closed(metadata.bundle, ['bytes', 'sha256']);
    const action = queueCandidateAction(request.method);
    const fields = normalizeQueueFields(action, { ...request.fields, merge_base: metadata.candidate.merge_base, expected_commit: metadata.candidate.commit }, scope.format);
    oid(metadata.candidate.tree, scope.format); queueInteger(metadata.candidate.new_object_count, 'candidate object count', 1);
    if (metadata.bundle.bytes !== bundle.length || metadata.bundle.sha256 !== await digest(bundle, crypto)) fail('Queue candidate bundle commitment mismatch.');
    closed(metadata.landing, ['api_path', 'command_form']);
    if (metadata.landing.api_path !== `/api/v1/queues/${request.number}/${action}`) fail('Queue landing route changed.');
    const commandForm = queueLandingForm(metadata.landing.command_form, fields, scope, action);
    return { ...selected, metadata, artifact: { queue: request.number, number: fields.pull_request, scope: selected.binding,
      method: request.method, queueFields: fields, commandForm, fields: { ...expected, merge_base: fields.merge_base, candidate_commit: fields.expected_commit },
      bundle: bundle.slice(), sha256: metadata.bundle.sha256 } };
  }
  if (bundle || metadata.candidate !== null || metadata.bundle !== null || metadata.landing !== null) fail('Stopped queue preparation contains landing material.');
  if (metadata.state === 'already_up_to_date') {
    if (response.status !== 200 || metadata.conflicts.length) fail('Invalid up-to-date queue result.');
  } else if (metadata.state === 'conflicted') {
    if (response.status !== 409 || !metadata.conflicts.length || metadata.conflicts.length > 128) fail('Invalid bounded queue conflict result.');
    oid(metadata.merge_base, scope.format); checkConflicts(metadata.conflicts, scope.format);
  } else fail('Unsupported queue preparation state.');
  return { ...selected, metadata, artifact: null };
}
export function queueInspectionRequest(artifact, boundary) {
  // Raw ref alternatives are preserved across preparation, inspection and land.
  const command = form(artifact.fields), upload = multipart(command, artifact.bundle, boundary);
  return { ...upload, path: `pulls/${artifact.number}/inspect${artifact.method === 'rebase' ? '-rebase' : ''}` };
}
export async function queueInspectionReply(reply, artifact, crypto) {
  return artifact.method === 'rebase' ? rebaseInspectionReply(reply, artifact, crypto)
    : inspectionReply(reply, artifact, crypto, queueCandidateSubject);
}
export async function queueImportedCandidate(number, fields, serialized, scope, method, crypto) {
  queueInteger(number, 'queue number', 1); queueScope(scope);
  text(serialized, CANDIDATE_RECEIPT_LIMIT, 'candidate receipt');
  const receipt = JSON.parse(serialized);
  closed(receipt, ['schema', 'number', 'scope', 'method', 'fields', 'bundle_base64', 'sha256']);
  const action = queueCandidateAction(method), suppliedScope = queueScope(receipt.scope);
  if (receipt.schema !== 'frankengit-browser-candidate-v1' || receipt.method !== method ||
      Object.keys(scope).some(key => scope[key] !== suppliedScope[key])) fail('Candidate method or repository incarnation differs from the selection.');
  const selected = normalizeQueueFields('land', fields, scope.format);
  keys(receipt.fields, [...SUBJECT_FIELDS, 'merge_base', 'candidate_commit']);
  const imported = pullSubject(receipt.fields), expected = subject(selected, scope.format);
  if (receipt.number !== selected.pull_request || imported.object_format !== scope.format ||
      ['source_ref', 'target_ref'].some(name => commandReference(imported, name).hex !== expected[`${name}_hex`]) ||
      ['pull_request_version', 'policy_epoch', 'source_tip', 'target_tip'].some(name => imported[name] !== expected[name])) {
    fail('Imported candidate changed the selected queue-head PR, references, versions, policy or tips.');
  }
  const queueFields = normalizeQueueFields(action, { ...selected, merge_base: receipt.fields.merge_base,
    expected_commit: receipt.fields.candidate_commit }, scope.format);
  const bundle = fromBase64(receipt.bundle_base64);
  try {
    if (receipt.sha256 !== await digest(bundle, crypto)) fail('Candidate file was changed.');
    return { queue: number, number: selected.pull_request, scope, method, queueFields,
      commandForm: form(queueCommand(action, queueFields, scope)), fields: { ...expected,
        merge_base: queueFields.merge_base, candidate_commit: queueFields.expected_commit }, bundle, sha256: receipt.sha256 };
  } catch (error) { bundle.fill(0); throw error; }
}
export function queueCandidateRequest(number, fields, scope, commandForm, bundle, nonce, action = 'land-candidate') {
  queueInteger(number, 'queue number', 1); queueScope(scope); checkedBundle(bundle);
  if (typeof nonce !== 'string' || !/^[0-9a-f]{32}$/.test(nonce)) fail('Invalid queue candidate recovery nonce.');
  if (!isQueueCandidate(action)) fail('Unsupported queue candidate landing action.');
  const normalized = normalizeQueueFields(action, fields, scope.format);
  queueLandingForm(commandForm, normalized, scope, action);
  const upload = multipart(commandForm, bundle, `fg-queue-${nonce}`);
  return { ...upload, number, action, path: `queues/${number}/${action}`, fields: normalized, body: commandForm };
}
export function queueCandidateSummary(artifact, metadata, inspection) {
  return { number: artifact.queue, pull_request: artifact.number, method: artifact.method, fields: copy(artifact.queueFields), scope: copy(artifact.scope),
    queue_snapshot: artifact.queueHead, sha256: artifact.sha256, bundle_bytes: artifact.bundle.length, metadata: copy(metadata), inspection: copy(inspection) };
}

function checkConflicts(conflicts, algorithm) {
  let previous = '';
  for (const conflict of conflicts) {
    closed(conflict, ['path_hex', 'kind', 'base', 'ours', 'theirs', ...(attributeMessage(conflict) ? ['attribute_message'] : [])]); checkedPath(conflict.path_hex);
    if (conflict.path_hex <= previous || !['content', 'binary', 'modify_delete', 'type_change', 'mode', 'opaque', 'attributes_require_driver'].includes(conflict.kind)) fail('Invalid queue conflict paths or type.');
    previous = conflict.path_hex;
    for (const side of ['base', 'ours', 'theirs']) if (conflict[side] !== null) {
      closed(conflict[side], ['mode', 'oid']); integer(conflict[side].mode, 'conflict mode', 1, 0xffffffff); oid(conflict[side].oid, algorithm);
    }
  }
}

export function prefixRequest(queue, rows, epoch, metadata, scope) {
  queueInteger(rows.length, 'queue prefix length', 1, Math.min(16, queue.order.length));
  queueInteger(epoch, 'policy epoch', 1);
  if (queue.active_batch !== null) fail('The selected queue has an active batch.');
  if ((metadata.method ?? 'merge-commit') !== 'merge-commit') fail('Queue prefixes require merge commits.');
  const command = { ...commitParameters(metadata), object_format: scope.format, expected_incarnation: scope.incarnation,
    expected_version: queue.version, expected_policy_epoch: epoch, target_ref_hex: queue.target_ref_hex, entry_count: rows.length };
  const subjects = rows.map((row, index) => {
    const entry = queue.entries[index];
    if (!row || row.state !== 'open' || row.number !== entry.pull_request || row.data?.target_ref_hex !== queue.target_ref_hex ||
        row.data.source_ref_hex !== entry.source_ref_hex || oid(row.data.source_tip, scope.format) !== oid(entry.head_tip, scope.format)) {
      fail('Queued PR and snapshot coordinates disagree. Reload the queue and check its membership.');
    }
    const target = oid(row.data.target_tip, scope.format), source = oid(row.data.source_tip, scope.format);
    if (index === 0) command.expected_target_tip = target;
    if (target !== command.expected_target_tip) fail('Queue prefix PRs must share the original target tip.');
    command[`pull_request_${index}`] = row.number;
    command[`expected_pull_request_version_${index}`] = row.version;
    command[`source_ref_hex_${index}`] = entry.source_ref_hex;
    command[`expected_source_tip_${index}`] = source;
    return { pull_request: row.number, pull_request_version: row.version, policy_epoch: epoch, source_ref_hex: entry.source_ref_hex,
      target_ref_hex: queue.target_ref_hex, source_tip: source, target_tip: target };
  });
  const body = form(command);
  if (utf8.encode(body).length > FORM_LIMIT) fail('Queue prefix form exceeds 256 KiB.');
  return { path: `queues/${queue.number}/prepare-prefix`, body, number: queue.number, version: queue.version, profile: command.profile, subjects };
}

export async function prefixReply(response, request, scope, crypto) {
  const { metadata, bundle } = preparationEnvelope(response);
  if (response.status === 409 && metadata.type === 'merge_queue_error' && metadata.code === 'preparation_subject_moved') {
    fail('Queue prefix changed. Reload the queue and review its order before preparing again.');
  }
  recursivePreparationFailure(response, metadata, request.profile, 'merge_queue_error');
  const selected = pinned(metadata, scope), algorithm = scope.format, subjects = request.subjects;
  noEffects(metadata);
  closed(metadata, ['type', 'schema_version', 'tenant_id', 'repository_id', 'repository_incarnation', 'object_format',
    'source_head', 'snapshot_token', 'profile', 'method', 'read_only', 'objects_staged', 'transaction_created', 'published',
    'merge_authorized', 'publication_supported', 'queue', 'entry_count', 'preparation_id', 'initial_target', 'original_subjects',
    'projected_steps', 'state', 'candidate', 'bundle', 'stop']);
  closed(metadata.queue, ['number', 'expected_version']);
  if (metadata.type !== 'queue_prefix_preparation' || metadata.publication_supported !== false || metadata.method !== 'merge-commit' ||
      metadata.profile !== request.profile || metadata.queue.number !== request.number || metadata.queue.expected_version !== request.version ||
      metadata.entry_count !== subjects.length || !Array.isArray(metadata.original_subjects) || metadata.original_subjects.length !== subjects.length ||
      !Array.isArray(metadata.projected_steps) || metadata.projected_steps.length > subjects.length) fail('Invalid prefix preparation coordinates.');
  subjects.forEach((expected, index) => {
    const { index: position, ...raw } = metadata.original_subjects[index];
    if (position !== index) fail('Queue prefix order changed.');
    queueCandidateSubject(raw, expected, expected.pull_request, algorithm);
  });
  let target = oid(metadata.initial_target, algorithm);
  if (target !== subjects[0].target_tip) fail('Prefix initial target changed.');
  const recursive = request.profile === 'recursive-path-merge-v1' ? ['recursive_base'] : [];
  for (const [index, step] of metadata.projected_steps.entries()) {
    closed(step, ['index', 'source_tip', 'projected_target_tip', 'merge_base', 'commit', 'tree', ...recursive]);
    const commit = oid(step.commit, algorithm);
    if (step.index !== index || oid(step.source_tip, algorithm) !== subjects[index].source_tip ||
        oid(step.projected_target_tip, algorithm) !== target || commit === target) fail('Broken projected merge sequence.');
    oid(step.merge_base, algorithm); oid(step.tree, algorithm);
    recursiveBase({ ...step, profile: request.profile, state: 'clean', candidate: step }, algorithm);
    target = commit;
  }
  const completed = metadata.projected_steps.length;
  if (metadata.state === 'clean') {
    closed(metadata.candidate, ['commit', 'tree', 'new_object_count']); closed(metadata.bundle, ['bytes', 'sha256']);
    queueInteger(metadata.candidate.new_object_count, 'candidate object count', 1);
    if (response.status !== 200 || !bundle || metadata.stop !== null || completed !== subjects.length ||
        typeof metadata.preparation_id !== 'string' || !/^[0-9a-f]{64}$/.test(metadata.preparation_id) ||
        oid(metadata.candidate.commit, algorithm) !== target ||
        oid(metadata.candidate.tree, algorithm) !== oid(metadata.projected_steps.at(-1).tree, algorithm) ||
        metadata.bundle.bytes !== bundle.length || metadata.bundle.sha256 !== await digest(bundle, crypto)) fail('Incomplete or mismatched prefix bundle.');
  } else {
    if (metadata.state !== 'stopped' || response.status !== 409 || bundle || metadata.bundle !== null || metadata.candidate !== null ||
        metadata.preparation_id !== null || completed >= subjects.length) fail('Invalid stopped queue prefix.');
    const stop = metadata.stop;
    closed(stop, ['index', 'pull_request', 'source_tip', 'projected_target_tip', 'reason', 'merge_base', 'conflicts',
      ...(stop.reason === 'conflicted' ? recursive : [])]);
    if (stop.index !== completed || stop.pull_request !== subjects[completed].pull_request ||
        oid(stop.source_tip, algorithm) !== subjects[completed].source_tip || oid(stop.projected_target_tip, algorithm) !== target ||
        !Array.isArray(stop.conflicts)) fail('Prefix stop does not identify the first unfinished member.');
    if (stop.reason === 'conflicted') {
      if (!stop.conflicts.length || stop.conflicts.length > 128) fail('Invalid bounded prefix conflicts.');
      oid(stop.merge_base, algorithm); checkConflicts(stop.conflicts, algorithm);
      recursiveBase({ ...stop, profile: request.profile, state: 'conflicted' }, algorithm);
    } else if (stop.reason !== 'already_integrated' || stop.merge_base !== null || stop.conflicts.length) fail('Invalid prefix stop reason.');
  }
  return { ...selected, metadata, bundle };
}
