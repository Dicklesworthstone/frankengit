// Native PR client. Views are immutable observations, never merge permission.
import { Transport, integer, principal, snapshot, listReply, pullSearchQuery, pullSearchParameters, pullSearchReply, showReply, reviewsReply, copy, fail, keys, text, utf8,
  hex, form, subject, commandReference, SUBJECT_FIELDS, oid, binding, pinned, record, pullLabels, pullLabelState, pullLabelsReply } from './pulls-core.mjs';
import { checkedBundle, checkedPath, digest, makeBoundary, multipart, DEFAULT_MERGE_PROFILE, supportsResolution, preparationCommand, preparationReply, inspectionReply, comparisonEntries, candidateMethod, mergeMethod, PREPARATION_LIMIT } from './pulls-candidate.mjs';
import { rebasePreparationCommand, rebasePreparationReply, rebaseInspectionReply } from './pulls-rebase.mjs';
import { rebaseResolutionUpload, verifyRebaseResolutions } from './pulls-rebase-resolution.mjs';
import { resolutionUpload, verifyResolutionResult } from './pulls-resolution.mjs';
import { checkId, checksReply } from './pulls-checks.mjs';
import { commentsReply, readAnchoredLines } from './pulls-comments.mjs';
import { RECEIPT_LIMIT, requestBody, requestPath, requestKey, publication, recovery, base64, fromBase64, receiptScope } from './pulls-actions.mjs';

function candidateFields(fields) {
  keys(fields, [...SUBJECT_FIELDS, 'merge_base', 'candidate_commit']);
  return { ...subject(fields), merge_base: oid(fields.merge_base, fields.object_format), candidate_commit: oid(fields.candidate_commit, fields.object_format) };
}

// Match the native PR diff schema without treating a branch comparison as an
// inspected merge candidate. Raw reports remain available for exact JSON export.
export const PR_DIFF_LIMITS = Object.freeze({ max_tree_entries: 100000, max_changes: 512,
  max_text_files: 64, max_blob_bytes: 1024 * 1024, max_output_bytes: 2 * 1024 * 1024,
  max_hunks: 4096, max_diff_work: 1000000 });
function diffIdentity(value, algorithm) {
  if (value === null) return null;
  keys(value, ['object_id', 'mode']);
  if (!['040000', '100644', '100755', '120000', '160000'].includes(value.mode)) fail('Unsupported diff entry mode.');
  return { mode: Number.parseInt(value.mode, 8), oid: oid(value.object_id, algorithm) };
}
function pullDiffReply(reply, observed, mode, scope) {
  const selected = pinned(reply, scope, observed.head), row = observed.reply.pull_request, data = row.data;
  if (reply.type !== 'source_diff' || reply.profile !== 'native-tree-review-v1' || reply.mode !== mode ||
      reply.complete !== true || reply.read_only !== true || reply.transaction_created !== false ||
      reply.published !== false || reply.approval_created !== false || reply.line_origin !== 0 || reply.context_lines !== 3 ||
      reply.source_head !== observed.reply.source_head) fail('Unsupported, incomplete or unpinned PR comparison.');
  record(reply.pull_request);
  if (reply.pull_request.number !== row.number || reply.pull_request.version !== row.version ||
      reply.before_ref_hex !== data.target_ref_hex || reply.after_ref_hex !== data.source_ref_hex ||
      oid(reply.requested_before, scope.format) !== oid(data.target_tip, scope.format) ||
      oid(reply.requested_after, scope.format) !== oid(data.source_tip, scope.format) ||
      !Array.isArray(reply.path_prefixes_hex) || reply.path_prefixes_hex.length) fail('PR comparison subject or path selection changed.');
  const before = oid(reply.compared_before, scope.format), after = oid(reply.requested_after, scope.format);
  if (mode === 'direct' && before !== oid(data.target_tip, scope.format)) fail('Direct comparison changed its target.');
  oid(reply.before_tree, scope.format); oid(reply.after_tree, scope.format);
  if (!Array.isArray(reply.entries) || reply.entries.length > PR_DIFF_LIMITS.max_changes || reply.entry_count !== reply.entries.length) fail('Incomplete diff paths.');
  let payload = 0, hunks = 0, textFiles = 0;
  const blob = entry => entry !== null && [0o100644, 0o100755, 0o120000].includes(entry.mode);
  const entries = reply.entries.map(entry => {
    record(entry);
    const before = diffIdentity(entry.before, scope.format), after = diffIdentity(entry.after, scope.format);
    const regularFile = side => side !== null && [0o100644, 0o100755].includes(side.mode);
    const kind = entry.kind === 'renamed' && regularFile(before) && regularFile(after) ? 'renamed'
      : before === null && after !== null ? 'added' : after === null && before !== null ? 'deleted'
      : before && after && (before.mode & 0o170000) !== (after.mode & 0o170000) ? 'type_changed'
      : before && after && before.mode !== after.mode ? 'mode_changed'
      : before && after && before.oid !== after.oid ? 'modified' : null;
    if (!kind || entry.kind !== kind || typeof entry.path_hex !== 'string') fail('Diff change kind disagrees with entry identities.');
    if (kind === 'renamed') {
      checkedPath(entry.previous_path_hex);
      if (entry.previous_path_hex === entry.path_hex) fail('Rename previous path must differ from path.');
      integer(entry.similarity_percent, 'rename similarity percent', 1, 100);
      payload += entry.previous_path_hex.length / 2;
    } else if (Object.hasOwn(entry, 'previous_path_hex') || Object.hasOwn(entry, 'similarity_percent')) {
      fail('Non-rename diff entry carries rename metadata.');
    }
    payload += entry.path_hex.length / 2;
    const raw = record(entry.content); let content;
    if (raw.kind === 'identical' || raw.kind === 'object_only') {
      keys(raw, ['kind']);
      if (raw.kind === 'identical' ? !blob(before) || !blob(after) || before.oid !== after.oid : blob(before) || blob(after)) fail('Invalid unread diff content.');
      content = { type: raw.kind, content_read: false };
    } else if (raw.kind === 'binary' || raw.kind === 'text') {
      keys(raw, ['kind', 'before_bytes', 'after_bytes', ...(raw.kind === 'text' ? ['algorithm', 'additions', 'deletions', 'hunks'] : [])]);
      for (const side of ['before', 'after']) integer(raw[`${side}_bytes`], 'diff blob bytes', 0, PR_DIFF_LIMITS.max_blob_bytes);
      if ((!blob(before) && raw.before_bytes !== 0) || (!blob(after) && raw.after_bytes !== 0) || (!blob(before) && !blob(after))) fail('Diff bytes lack a blob identity.');
      content = { ...raw, type: raw.kind }; delete content.kind;
      if (raw.kind === 'binary') content.body_included = false;
      else {
        integer(raw.additions, 'diff additions', 0, raw.after_bytes); integer(raw.deletions, 'diff deletions', 0, raw.before_bytes);
        if (!Array.isArray(raw.hunks) || ++textFiles > PR_DIFF_LIMITS.max_text_files) fail('Diff text files exceed limit.');
        hunks += raw.hunks.length;
        if (hunks > PR_DIFF_LIMITS.max_hunks) fail('Diff hunks exceed limit.');
        let oldLine = 0, newLine = 0;
        for (const hunk of raw.hunks) {
          record(hunk);
          for (const [name, bytes, total] of [['old', hunk.before_hex, raw.before_bytes], ['new', hunk.after_hex, raw.after_bytes]]) {
            const span = record(hunk[name]);
            if (typeof bytes !== 'string') fail('Missing diff hunk bytes.');
            payload += bytes.length / 2;
            integer(span.line_start, 'diff line offset', name === 'old' ? oldLine : newLine);
            integer(span.line_count, 'diff line count');
            if ((span.byte_start === 0 && span.line_start !== 0) || (bytes.length && span.byte_end < total && !bytes.endsWith('0a'))) fail('Inconsistent diff line boundary.');
            if (name === 'old') oldLine = span.line_start + span.line_count; else newLine = span.line_start + span.line_count;
          }
        }
      }
    } else fail('Unknown diff content cannot be shown as an empty change.');
    if (payload > PR_DIFF_LIMITS.max_output_bytes) fail('Diff payload exceeds limit.');
    return kind === 'renamed'
      ? { path_hex: entry.path_hex, previous_path_hex: entry.previous_path_hex, similarity_percent: entry.similarity_percent, kind, before, after, content }
      : { path_hex: entry.path_hex, kind, before, after, content };
  });
  const comparison = { mode, before, after, entry_count: entries.length, entries };
  comparisonEntries(comparison, scope.format);
  return { ...selected, reply, comparison };
}

export class PullClient {
  #transport; #recoveryPrincipal = null; #scope = null; #pending = null; #busy = false; #artifact = null; #conflict = null; #candidateSerial = 0;
  constructor(options) { this.#transport = new Transport(options); }
  get connected() { return this.#transport.connected; }
  get recoveryOnly() { return this.#recoveryPrincipal !== null; }
  get binding() { return this.connected && this.#scope ? copy(this.#scope) : null; }
  get busy() { return this.#busy; }
  get pending() {
    if (!this.#pending) return null;
    const { bytes, bundle, fingerprint, ...summary } = this.#pending;
    return { ...copy(summary), body_bytes: bytes.length, bundle_bytes: bundle?.length ?? 0 };
  }
  get candidate() {
    if (!this.connected || !this.#artifact) return null;
    const { bundle, ...safe } = this.#artifact;
    return { ...copy(safe), bundle_bytes: bundle.length };
  }
  get conflict() { return this.connected && this.#conflict ? copy(this.#conflict.report) : null; }
  // Recovery mode can be selected before importing a receipt, including when
  // the original bearer has been revoked. It never authorizes reads or sends;
  // the original principal must be selected from independently retained facts.
  async connect(token, options = {}) {
    this.disconnect();
    keys(options, ['recoveryOnly', 'originalPrincipal']);
    const recovering = options.recoveryOnly === undefined ? false : options.recoveryOnly;
    if (typeof recovering !== 'boolean' || (!recovering && options.originalPrincipal !== undefined)) fail('Choose an explicit recovery-only connection.');
    const expected = recovering ? principal(options.originalPrincipal) : null;
    if (expected && this.#pending?.observedPrincipal && expected !== this.#pending.observedPrincipal) fail('Selected original principal conflicts with the retained observation.');
    const selected = expected && this.#pending ? { key: this.#pending.key, principal: expected } : null;
    this.#recoveryPrincipal = expected; // Restrict before any credential-hashing await.
    const connecting = this.#transport.connect(token, this.#pending?.fingerprint ?? null, selected);
    const epoch = this.#transport.epoch;
    await connecting; this.#check(epoch);
    this.#scope = this.#pending ? copy(this.#pending.scope) : null;
  }
  disconnect() { this.#transport.disconnect(); this.#recoveryPrincipal = null; this.#scope = null; this.invalidateCandidate(); }
  #ordinary() {
    if (this.recoveryOnly) fail('Recovery-only connection cannot read, prepare, discard or resend mutations. Reconnect explicitly for ordinary work.');
  }
  invalidateCandidate() { this.#candidateSerial += 1; this.#artifact = null; this.#conflict = null; }
  cancelReads() { this.#transport.cancelReads(); }
  async list({ after = 0, limit = 20, head = null, labels = [] } = {}) {
    this.#ordinary();
    integer(after, 'PR cursor'); integer(limit, 'page size', 1, 100);
    if (head !== null) snapshot(head); if (after && !head) fail('Continuation requires its original snapshot.');
    const query = new URLSearchParams({ after: String(after), limit: String(limit) });
    const wanted = pullLabels(labels);
    for (const label of wanted) query.append('label', label);
    if (head) query.set('expected_head', head);
    const raw = await this.#transport.request(`pulls?${query}`);
    const checked = listReply(raw.value, { after, limit, head, scope: this.#scope, labels: wanted });
    this.#scope = checked.binding; return checked;
  }
  async search(input = {}, options = {}) {
    this.#ordinary();
    const filters = pullSearchQuery(input), parameters = pullSearchParameters(options);
    const { after, limit, maxScan, head, render } = parameters;
    const query = new URLSearchParams({ after: String(after), limit: String(limit), max_scan: String(maxScan) });
    for (const [name, value] of Object.entries(filters)) if (value !== null) query.set(name, String(value));
    if (head !== null) query.set('expected_head', head);
    if (render) query.set('render', 'html_safe');
    const raw = await this.#transport.request(`pulls/search?${query}`);
    const checked = pullSearchReply(raw.value, filters, { ...parameters, scope: this.#scope });
    this.#scope = checked.binding; return checked;
  }
  async show(number, head = null, { render = false } = {}) {
    this.#ordinary();
    if (typeof render !== 'boolean') fail('Invalid Markdown presentation choice.');
    integer(number, 'PR number', 1); if (head !== null) snapshot(head);
    const query = new URLSearchParams(); if (head) query.set('expected_head', head);
    if (render) query.set('render', 'html_safe');
    const raw = await this.#transport.request(`pulls/${number}${query.size ? `?${query}` : ''}`, { statuses: [200, 404] });
    const checked = showReply(raw.value, number, { head, scope: this.#scope });
    if (checked.reply.found !== (raw.status === 200)) fail('PR presence and HTTP status disagree.');
    this.#scope = checked.binding; return checked;
  }
  // The labels stream has its own version. Its read must still describe the
  // exact selected PR and authority snapshot, never an implicit refreshed tip.
  async labels(number, observed) {
    const scope = this.#selected(), epoch = this.#transport.epoch;
    integer(number, 'PR number', 1);
    const saved = copy(observed);
    snapshot(saved.head);
    const selected = showReply(saved.reply, number, { head: saved.head, scope });
    if (!selected.reply.pull_request?.data) fail('Select a native PR with recorded metadata before loading its labels.');
    const query = new URLSearchParams({ expected_head: selected.head });
    const raw = await this.#transport.request(`pulls/${number}/labels?${query}`, { statuses: [200, 404], maximum: 32 * 1024 });
    this.#check(epoch);
    const checked = pullLabelsReply(raw.value, number, selected, scope);
    if (checked.reply.found !== (raw.status === 200)) fail('PR labels presence and HTTP status disagree.');
    return checked;
  }
  async reviews(number, { after = null, limit = 20, head = null } = {}) {
    this.#ordinary();
    integer(number, 'PR number', 1); integer(limit, 'page size', 1, 100);
    if (after !== null) principal(after); if (head !== null) snapshot(head);
    if (after !== null && head === null) fail('Review continuation requires its original snapshot.');
    const query = new URLSearchParams({ limit: String(limit) });
    if (after !== null) query.set('after', after); if (head !== null) query.set('expected_head', head);
    const raw = await this.#transport.request(`pulls/${number}/reviews?${query}`, { statuses: [200, 404] });
    const checked = reviewsReply(raw.value, number, { after, limit, head, scope: this.#scope });
    if (checked.reply.found !== (raw.status === 200)) fail('Review presence and HTTP status disagree.');
    this.#scope = checked.binding; return checked;
  }

  // Conversation pages carry their own snapshot and stream version.
  async comments(number, { after = 0, limit = 20, head = null, render = false } = {}) {
    this.#ordinary();
    integer(number, 'PR number', 1); integer(after, 'comment cursor'); integer(limit, 'page size', 1, 100);
    if (typeof render !== 'boolean') fail('Invalid Markdown presentation choice.');
    if (head !== null) snapshot(head); if (after && head === null) fail('Comment continuation requires its original snapshot.');
    const query = new URLSearchParams({ after: String(after), limit: String(limit) });
    if (head !== null) query.set('expected_head', head); if (render) query.set('render', 'html_safe');
    const raw = await this.#transport.request(`pulls/${number}/comments?${query}`, { statuses: [200, 404] });
    const checked = commentsReply(raw.value, number, { after, limit, head, scope: this.#scope });
    if (checked.reply.found !== (raw.status === 200)) fail('Conversation presence and HTTP status disagree.');
    this.#scope = checked.binding; return checked;
  }

  async commentSource(number, observed, version) {
    const scope = this.#selected(), epoch = this.#transport.epoch, page = copy(observed);
    integer(version, 'comment version', 1);
    const { after, limit } = page.reply;
    const selected = commentsReply(page.reply, number, { after, limit, head: snapshot(page.head), scope });
    const comment = selected.reply.comments.find(row => row.version === version);
    if (!comment?.anchor) fail('Select a posted source comment from this conversation page.');
    const request = async (route, body, maximum) => (await this.#transport.request(route, { method: 'POST', body, maximum })).value;
    return readAnchoredLines(selected, comment, request, this.#transport.crypto, () => this.#check(epoch));
  }

  // Bind every checks page to the complete selected PR observation, including
  // byte-only refs and both native tips. Paging never refreshes the subject.
  async checks(number, observed, { after = null, limit = 20 } = {}) {
    const scope = this.#selected(), epoch = this.#transport.epoch;
    integer(number, 'PR number', 1); integer(limit, 'page size', 1, 100);
    if (after !== null) checkId(after);
    const saved = copy(observed); snapshot(saved.head);
    const selected = showReply(saved.reply, number, { head: saved.head, scope });
    if (!selected.reply.found) fail('Select an available PR before loading workflow observations.');
    const query = new URLSearchParams({ limit: String(limit), expected_head: selected.head });
    if (after !== null) query.set('after', after);
    const raw = await this.#transport.request(`pulls/${number}/checks?${query}`, { statuses: [200, 404] });
    this.#check(epoch);
    const checked = checksReply(raw.value, number, selected, { after, limit, scope });
    if (checked.reply.found !== (raw.status === 200)) fail('Workflow checks presence and HTTP status disagree.');
    return checked;
  }

  // The observation must be a complete prior show() result. No author, policy
  // epoch, candidate bundle or idempotency key is needed for this read.
  async diff(number, observed, mode = 'merge-base') {
    const scope = this.#selected(), epoch = this.#transport.epoch;
    integer(number, 'PR number', 1);
    if (!['merge-base', 'direct'].includes(mode)) fail('Choose merge-base or direct comparison.');
    const saved = copy(observed);
    snapshot(saved.head);
    const selected = showReply(saved.reply, number, { head: saved.head, scope });
    const row = selected.reply.pull_request;
    if (!row?.data) fail('Select a PR with recorded metadata before comparing changes.');
    const fields = { object_format: scope.format, expected_version: row.version, expected_head: selected.head,
      expected_before: oid(row.data.target_tip, scope.format), expected_after: oid(row.data.source_tip, scope.format),
      mode, context_lines: 3, ...PR_DIFF_LIMITS };
    const response = await this.#transport.request(`pulls/${number}/diff`, { method: 'POST', body: form(fields) });
    this.#check(epoch);
    return pullDiffReply(response.value, selected, mode, scope);
  }

  #selected() {
    this.#ordinary();
    if (!this.connected || !this.#scope) fail('Read this repository with a scoped credential before preparing new work.');
    return copy(this.#scope);
  }
  #check(epoch, serial = null) {
    if (!this.connected || epoch !== this.#transport.epoch || (serial !== null && serial !== this.#candidateSerial)) fail('Operation superseded; stale work was not selected.');
  }
  async prepareAndInspect(number, fields, metadata, method = 'merge-commit', profile = DEFAULT_MERGE_PROFILE) {
    const scope = this.#selected(); integer(number, 'PR number', 1);
    const normalized = preparationCommand(fields, metadata, method, profile), selected = subject(fields);
    if (scope.format !== selected.object_format) fail('Candidate hash domain differs from the repository.');
    this.invalidateCandidate(); const serial = this.#candidateSerial, epoch = this.#transport.epoch;
    const response = await this.#transport.request(`pulls/${number}/prepare`, {
      method: 'POST', body: form(normalized), statuses: [200, 409], binary: true, maximum: PREPARATION_LIMIT,
    });
    const result = await preparationReply(response, number, selected, scope, this.#transport.crypto, false, method, profile);
    this.#check(epoch, serial);
    if (!result.artifact) {
      if (result.metadata.state === 'conflicted' && supportsResolution(profile)) {
        const commitMetadata = Object.fromEntries(['author', 'committer', 'timestamp', 'message'].map(name => [name, normalized[name]]));
        this.#conflict = { number, scope, method, fields: selected, metadata: commitMetadata, report: copy(result.metadata) };
      }
      return { metadata: result.metadata, inspection: null };
    }
    const inspected = await this.#inspect(result.artifact, epoch, serial);
    return { metadata: result.metadata, inspection: inspected.reply };
  }
  async prepareRebaseAndInspect(number, fields, metadata) {
    const scope = this.#selected(); integer(number, 'PR number', 1);
    const command = rebasePreparationCommand(fields, metadata);
    if (scope.format !== command.object_format) fail('Rebase hash domain differs from the repository.');
    this.invalidateCandidate(); const serial = this.#candidateSerial, epoch = this.#transport.epoch;
    const response = await this.#transport.request(`pulls/${number}/prepare-rebase`, {
      method: 'POST', body: form(command), statuses: [200, 409], binary: true, maximum: PREPARATION_LIMIT,
    });
    const result = await rebasePreparationReply(response, number, command, scope, this.#transport.crypto);
    this.#check(epoch, serial);
    verifyRebaseResolutions(result.metadata, [], scope.format);
    if (!result.artifact) {
      if (result.metadata.state === 'conflicted') this.#conflict = {
        number, scope, method: 'rebase', command, head: pinned(result.metadata, scope).head,
        recipes: [], report: copy(result.metadata),
      };
      return { metadata: result.metadata, inspection: null };
    }
    const inspected = await this.#inspect(result.artifact, epoch, serial);
    return { metadata: result.metadata, inspection: inspected.reply };
  }
  async resolveAndInspect(choices) {
    const scope = this.#selected(), conflict = this.#conflict;
    if (!conflict || Object.keys(scope).some(key => scope[key] !== conflict.scope[key])) fail('Prepare conflicts in this repository before resolving them.');
    this.#artifact = null;
    const serial = ++this.#candidateSerial, epoch = this.#transport.epoch;
    if (conflict.method === 'rebase') {
      const upload = await rebaseResolutionUpload(conflict.report, conflict.command, conflict.head, conflict.recipes,
        choices, this.#transport.crypto, () => this.#check(epoch, serial));
      this.#check(epoch, serial);
      const response = await this.#transport.request('pulls/' + conflict.number + '/resolve-rebase', {
        method: 'POST', body: new Blob([upload.bytes]), contentType: upload.contentType,
        statuses: [200, 409], binary: true, maximum: PREPARATION_LIMIT,
      });
      const result = await rebasePreparationReply(response, conflict.number, conflict.command, scope, this.#transport.crypto, conflict.head);
      this.#check(epoch, serial);
      verifyRebaseResolutions(result.metadata, upload.recipes, scope.format);
      if (!result.artifact) {
        this.#conflict = result.metadata.state === 'conflicted'
          ? { ...conflict, recipes: upload.recipes, report: copy(result.metadata) } : null;
        return { metadata: result.metadata, inspection: null };
      }
      const inspected = await this.#inspect(result.artifact, epoch, serial);
      this.#check(epoch, serial); this.#conflict = null;
      return { metadata: result.metadata, inspection: inspected.reply };
    }
    const upload = await resolutionUpload(conflict.report, conflict.fields, conflict.metadata, choices, this.#transport.crypto, conflict.method);
    this.#check(epoch, serial);
    const response = await this.#transport.request(`pulls/${conflict.number}/resolve`, {
      method: 'POST', body: new Blob([upload.bytes]), contentType: upload.contentType,
      statuses: [200, 409], binary: true, maximum: PREPARATION_LIMIT,
    });
    const result = await preparationReply(response, conflict.number, conflict.fields, scope, this.#transport.crypto, true, conflict.method, conflict.report.profile);
    this.#check(epoch, serial);
    verifyResolutionResult(result.metadata, upload.expected);
    const inspected = await this.#inspect(result.artifact, epoch, serial);
    this.#check(epoch, serial); this.#conflict = null;
    return { metadata: result.metadata, inspection: inspected.reply };
  }
  async inspect(number, fields, bundle, method) {
    const scope = this.#selected(); integer(number, 'PR number', 1);
    const selected = candidateFields(fields), bytes = checkedBundle(bundle).slice();
    if (scope.format !== selected.object_format) fail('Candidate hash domain differs from the repository.');
    this.invalidateCandidate(); const serial = this.#candidateSerial, epoch = this.#transport.epoch;
    const sha256 = await digest(bytes, this.#transport.crypto); this.#check(epoch, serial);
    return this.#inspect({ number, scope, ...(method === undefined ? {} : { method: mergeMethod(method) }), fields: selected, bundle: bytes, sha256 }, epoch, serial);
  }
  async #inspect(artifact, epoch, serial) {
    this.#check(epoch, serial);
    const command = form(artifact.fields);
    const upload = multipart(command, artifact.bundle, makeBoundary(command, artifact.bundle, this.#transport.crypto));
    const rebase = candidateMethod(artifact) === 'rebase';
    const response = await this.#transport.request(`pulls/${artifact.number}/${rebase ? 'inspect-rebase' : 'inspect'}`, {
      method: 'POST', body: new Blob([upload.bytes]), contentType: upload.contentType,
    });
    const checked = await (rebase ? rebaseInspectionReply : inspectionReply)(response.value, artifact, this.#transport.crypto);
    this.#check(epoch, serial);
    this.#artifact = { ...artifact, inspection: copy(checked.reply) };
    return checked;
  }
  exportCandidate() {
    if (!this.connected || !this.#artifact) fail('Inspect a candidate before exporting it.');
    const { number, scope, method, fields, bundle, sha256 } = this.#artifact;
    return JSON.stringify({ schema: 'frankengit-browser-candidate-v1', number, scope, ...(method === undefined ? {} : { method }), fields, bundle_base64: base64(bundle), sha256 });
  }
  async importCandidate(serialized) {
    const scope = this.#selected(); this.invalidateCandidate();
    const serial = this.#candidateSerial; text(serialized, RECEIPT_LIMIT, 'candidate receipt');
    const receipt = JSON.parse(serialized);
    keys(receipt, ['schema', 'number', 'scope', 'method', 'fields', 'bundle_base64', 'sha256']);
    if (receipt.schema !== 'frankengit-browser-candidate-v1') fail('Unsupported candidate receipt.');
    const supplied = receiptScope(receipt.scope);
    if (Object.keys(scope).some(key => scope[key] !== supplied[key])) fail('Candidate belongs to another repository incarnation.');
    const number = integer(receipt.number, 'PR number', 1), fields = candidateFields(receipt.fields), bytes = fromBase64(receipt.bundle_base64);
    const epoch = this.#transport.epoch;
    if (receipt.sha256 !== await digest(bytes, this.#transport.crypto)) fail('Candidate file was changed.');
    this.#check(epoch, serial);
    // A matching checksum is not trusted inspection. Imported bytes ALWAYS go
    // through the native candidate verifier before review/merge controls open.
    return this.inspect(number, fields, bytes, Object.hasOwn(receipt, 'method') ? mergeMethod(receipt.method) : undefined);
  }
  async stageMetadata(number, action, fields) { return this.#stage(number, action, fields, null); }
  async stageLabels(number, observed, labels) {
    const scope = this.#selected(), saved = copy(observed);
    const selected = pinned(saved.reply, scope, saved.head);
    const reply = saved.reply;
    if (reply.type !== 'pull_request_labels' || reply.number !== number || reply.found !== true ||
        reply.read_only !== true || reply.transaction_created !== false) fail('Load the selected PR labels before preparing a replacement.');
    integer(reply.pull_request_version, 'PR version', 1);
    // Reuse the canonical row validator without inventing a metadata version.
    pullLabelState(reply);
    integer(reply.labels_version, 'PR labels version', 0, Number.MAX_SAFE_INTEGER - 1);
    return this.#stage(number, 'set-labels', { object_format: selected.binding.format,
      expected_version: reply.labels_version, labels }, null);
  }
  async stageAddLabels(number, labels) {
    return this.#stage(number, 'add-labels', { object_format: this.#selected().format, labels }, null);
  }
  async stageComment(number, version, body, anchor = undefined) {
    return this.#stage(number, 'comment', { object_format: this.#selected().format, expected_version: version, body,
      ...(anchor === undefined ? {} : { anchor }) }, null);
  }
  async stageAppendComment(number, body, anchor = undefined) {
    return this.#stage(number, 'append-comment', { object_format: this.#selected().format, body,
      ...(anchor === undefined ? {} : { anchor }) }, null);
  }
  async stageReview(action, version, reason) {
    if (!['approve', 'request-changes', 'withdraw'].includes(action) || !this.connected || !this.#artifact) fail('Inspect the exact candidate before preparing a review.');
    const { number, fields, bundle } = this.#artifact;
    const method = candidateMethod(this.#artifact);
    return this.#stage(number, action, { ...fields, expected_version: version, reason,
      ...(method === 'rebase' ? { method } : {}) }, action === 'withdraw' ? null : bundle);
  }
  async stageMerge(requiredReviewers = []) {
    if (!this.connected || !this.#artifact) fail('Inspect the exact candidate before preparing a merge.');
    const { number, fields, bundle } = this.#artifact;
    const method = candidateMethod(this.#artifact);
    if (method === 'fast-forward-only') fail('An existing source-tip candidate requires explicit fast-forward publication.');
    // Caller-selected reviewers are optional extra requirements beyond canonical
    // branch protection. When empty, current branch protection governs the merge.
    return this.#stage(number, 'merge', { ...fields, required_reviewer: requiredReviewers,
      ...(method === 'squash' || method === 'rebase' ? { method } : {}) }, bundle);
  }
  async stageInspectedFastForward() {
    if (!this.connected || !this.#artifact) fail('Inspect the exact source-tip candidate before preparing a fast-forward.');
    const { number, fields } = this.#artifact;
    if (candidateMethod(this.#artifact) !== 'fast-forward-only') fail('Fast-forward requires the inspected source tip and its exact target base.');
    const source = commandReference(fields, 'source_ref'), target = commandReference(fields, 'target_ref');
    const { object_format, pull_request_version, source_tip, target_tip } = fields;
    // This is the explicit native fast-forward schema. Current repository
    // protection supplies its review requirements; no bundle or caller-selected
    // reviewer assertion can change this publication method or retry identity.
    return this.#stage(number, 'fast-forward',
      { object_format, pull_request_version, [source.name]: source.value, source_tip, [target.name]: target.value, target_tip }, null);
  }
  async #stage(number, action, fields, bundle) {
    const scope = this.#selected(); requestPath(number, action);
    if (this.#pending || this.#busy) fail('Resolve or discard the existing prepared request first.');
    const fingerprint = this.#transport.fingerprint, epoch = this.#transport.epoch;
    const retained = bundle === null ? null : checkedBundle(bundle).slice();
    const nonce = hex(this.#transport.crypto.getRandomValues(new Uint8Array(16)));
    const body = requestBody(action, fields, retained, nonce);
    if (body.fields.object_format !== scope.format) fail('Mutation hash domain differs from this repository.');
    this.#busy = true;
    try {
      const key = await requestKey(this.#transport.root, fingerprint, scope, number, action, nonce, body, this.#transport.crypto);
      this.#check(epoch);
      this.#pending = { number, action, fields: body.fields, scope, fingerprint, nonce, key,
        contentType: body.contentType, bytes: body.bytes, bundle: retained, sent: false, exported: false,
        observedTx: null, observedPrincipal: null };
      return this.pending;
    } finally { this.#busy = false; }
  }
  discardUnsent() {
    this.#ordinary();
    if (this.#busy || this.#pending?.sent || this.#pending?.exported) fail('A dispatched or exported request cannot be treated as an unsent draft.');
    this.#pending = null;
  }
  exportReceipt() {
    if (!this.#pending) fail('No prepared request.');
    const p = this.#pending;
    const serialized = JSON.stringify({ schema: 'frankengit-pr-retry-v1', origin: this.#transport.root.origin, route: this.#transport.root.route,
      request: { number: p.number, action: p.action, fields: p.fields, scope: p.scope, fingerprint: p.fingerprint,
        nonce: p.nonce, key: p.key, bundle_base64: p.bundle === null ? null : base64(p.bundle), observedTx: p.observedTx, observedPrincipal: p.observedPrincipal } });
    if (utf8.encode(serialized).length > RECEIPT_LIMIT) fail('Recovery receipt exceeds the browser limit.');
    p.exported = true; // Another session could now submit it, even before this one has.
    return serialized;
  }
  async restoreReceipt(serialized) {
    if (!this.connected || this.#pending || this.#busy) fail('Connect first and resolve any existing request.');
    text(serialized, RECEIPT_LIMIT, 'recovery receipt');
    const receipt = JSON.parse(serialized); keys(receipt, ['schema', 'origin', 'route', 'request']);
    const p = receipt.request; keys(p, ['number', 'action', 'fields', 'scope', 'fingerprint', 'nonce', 'key', 'bundle_base64', 'observedTx', 'observedPrincipal']);
    if (receipt.schema !== 'frankengit-pr-retry-v1' || receipt.origin !== this.#transport.root.origin || receipt.route !== this.#transport.root.route ||
        typeof p.fingerprint !== 'string' || !/^[0-9a-f]{64}$/.test(p.fingerprint) ||
        (!this.recoveryOnly && p.fingerprint !== this.#transport.fingerprint) || typeof p.key !== 'string' || !/^fgpr1-[0-9a-f]{32}-[0-9a-f]{64}$/.test(p.key)) fail('Receipt does not belong to this repository and original credential.');
    requestPath(p.number, p.action);
    const scope = receiptScope(p.scope);
    if (this.#scope && Object.keys(scope).some(key => scope[key] !== this.#scope[key])) fail('Receipt repository incarnation changed.');
    if (p.observedTx !== null) text(p.observedTx, 256, 'transaction', true);
    if (p.observedPrincipal !== null) principal(p.observedPrincipal);
    if (this.recoveryOnly && p.observedPrincipal !== null && p.observedPrincipal !== this.#recoveryPrincipal) fail('Receipt principal conflicts with the selected original principal.');
    const bundle = p.bundle_base64 === null ? null : fromBase64(p.bundle_base64);
    const body = requestBody(p.action, p.fields, bundle, p.nonce);
    if (body.fields.object_format !== scope.format) fail('Receipt hash domain mismatch.');
    const epoch = this.#transport.epoch;
    this.#busy = true;
    try {
      const key = await requestKey(this.#transport.root, p.fingerprint, scope, p.number, p.action, p.nonce, body, this.#transport.crypto);
      this.#check(epoch);
      if (key !== p.key) fail('Recovery key does not commit to this exact command and bundle.');
      // Validate the original credential-bound commitment before narrowing the
      // transport. Do not replace its fingerprint/key or label a user's selected
      // identity as an observed principal. The response must independently match.
      if (this.recoveryOnly) this.#transport.restrictToRecovery({ key, principal: this.#recoveryPrincipal });
      this.#scope = scope;
      this.#pending = { number: p.number, action: p.action, fields: body.fields, scope, fingerprint: p.fingerprint,
        nonce: p.nonce, key, contentType: body.contentType, bytes: body.bytes, bundle, sent: true, exported: true,
        observedTx: p.observedTx, observedPrincipal: p.observedPrincipal };
      return this.pending;
    } finally { this.#busy = false; }
  }
  async send() {
    this.#ordinary();
    if (!this.connected || !this.#pending || this.#busy) fail('Connect and prepare a request; only one mutation may be in flight.');
    const p = this.#pending; this.#busy = true; p.sent = true;
    try {
      const response = await this.#transport.request(requestPath(p.number, p.action), {
        method: 'POST', body: new Blob([p.bytes]), contentType: p.contentType, key: p.key, read: false, statuses: [200, 409], maximum: 32 * 1024,
      });
      const result = publication(response.value, p, response.status);
      this.#pending = null;
      if (!['comment', 'append-comment', 'set-labels', 'add-labels'].includes(p.action)) this.invalidateCandidate();
      return ['set-labels', 'add-labels'].includes(p.action) ? { ...result, action: p.action, number: p.number }
        : ['comment', 'append-comment'].includes(p.action) ? { ...result, action: p.action } : result;
    } catch (error) { error.outcomeUnknown = true; throw error; }
    finally { this.#busy = false; }
  }
  async recover() {
    if (!this.connected || !this.#pending || this.#busy) fail('Connect and retain the original request before looking up its outcome.');
    const p = this.#pending; this.#busy = true;
    try {
      const response = await this.#transport.request('outcomes', { method: 'POST', key: p.key, read: false, maximum: 32 * 1024 });
      const result = recovery(response.value, p);
      if (result.terminal) { this.#pending = null; if (!['comment', 'append-comment', 'set-labels', 'add-labels'].includes(p.action)) this.invalidateCandidate(); }
      else { p.observedTx = result.tx; p.observedPrincipal = result.principal; if (result.tx) p.sent = true; }
      return ['set-labels', 'add-labels'].includes(p.action) ? { ...result, action: p.action, number: p.number }
        : ['comment', 'append-comment'].includes(p.action) ? { ...result, action: p.action } : result;
    } finally { this.#busy = false; }
  }
}

