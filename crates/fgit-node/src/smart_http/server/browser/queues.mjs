// Native browser queue consumer. Exact observations never become landing authority.
import { Transport, copy, fail, form, hex, integer, keys, oid, pinned, principal, showReply, snapshot, subject, subjectReferences, text, utf8 } from './pulls-core.mjs';
import { base64, fromBase64, recovery } from './pulls-actions.mjs';
import { makeBoundary, PREPARATION_LIMIT } from './pulls-candidate.mjs';
import { prefixReply, prefixRequest, queueCandidateRequest, queueCandidateSummary, queueImportedCandidate, queueInspectionReply, queueInspectionRequest, queuePreparationReply, queuePreparationRequest } from './queues-candidate.mjs';
import { MAX_QUEUE_ENTRIES, RECEIPT_LIMIT, REFRESH_RECEIPT_LIMIT, CANDIDATE_RECEIPT_LIMIT, isQueueCandidate, normalizeQueueFields, queueCandidateAction, queueInteger, queueMutationRequest, queuePage,
  queuePublication, queueRequestKey, queueReference, queueScope, queueShow } from './queues-protocol.mjs';
export { RECEIPT_LIMIT, CANDIDATE_RECEIPT_LIMIT } from './queues-protocol.mjs';

export class QueueClient {
  #transport; #scope = null; #pending = null; #busy = false; #recoveryPrincipal = null; #observed = new Map();
  #artifact = null; #serial = 0; #timeout;
  constructor(options) {
    this.#transport = new Transport({ ...options, pageSuffix: '/ui/queues/' });
    this.#timeout = integer(options.operationTimeoutMs ?? 60_000, 'whole queue candidate read timeout', 1, 300_000);
  }
  get connected() { return this.#transport.connected; }
  get recoveryOnly() { return this.#recoveryPrincipal !== null; }
  get binding() { return this.connected && this.#scope ? copy(this.#scope) : null; }
  get busy() { return this.#busy; }
  get candidateReady() { return this.connected && this.#artifact !== null; }
  get candidate() {
    const a = this.#artifact;
    return this.connected && a ? queueCandidateSummary(a, a.metadata, a.inspection) : null;
  }
  get pending() {
    if (!this.#pending) return null;
    const { bytes, bundle, fingerprint, ...summary } = this.#pending;
    return { ...copy(summary), body_bytes: bytes.length, ...(bundle ? { bundle_bytes: bundle.length } : {}),
      state: summary.observedTx ? 'undecided' : (summary.sent || summary.exported) ? 'unknown' : 'staged' };
  }
  async connect(token, options = {}) {
    this.disconnect();
    keys(options, ['recoveryOnly', 'originalPrincipal']);
    const recovering = options.recoveryOnly === undefined ? false : options.recoveryOnly;
    if (typeof recovering !== 'boolean' || (!recovering && options.originalPrincipal !== undefined)) fail('Choose an explicit recovery-only connection.');
    const expected = recovering ? principal(options.originalPrincipal) : null;
    if (expected && this.#pending?.observedPrincipal && expected !== this.#pending.observedPrincipal) fail('Original principal conflicts with the retained queue observation.');
    const selected = expected && this.#pending ? { key: this.#pending.key, principal: expected } : null;
    this.#recoveryPrincipal = expected;
    // A recovery-only connection without an imported receipt has no request to
    // select yet. Client methods remain closed until its verified original key
    // is installed in the transport by restoreReceipt.
    const connecting = this.#transport.connect(token, this.recoveryOnly ? null : this.#pending?.fingerprint ?? null, selected);
    const epoch = this.#transport.epoch;
    await connecting; this.#check(epoch);
    this.#scope = this.#pending ? copy(this.#pending.scope) : null;
  }
  disconnect() { this.invalidateCandidate(); this.#transport.disconnect(); this.#scope = null; this.#recoveryPrincipal = null; this.#observed.clear(); }
  cancelReads() { this.invalidateCandidate(); }
  invalidateCandidate() {
    this.#serial += 1; this.#transport.cancelReads();
    this.#artifact?.bundle.fill(0); this.#artifact = null;
  }
  #ordinary() {
    if (this.recoveryOnly) fail('Recovery-only connection cannot read, stage, discard or resend queue commands. Reconnect explicitly for ordinary work.');
  }
  #check(epoch) { if (!this.connected || epoch !== this.#transport.epoch) fail('Queue operation superseded; stale work was not selected.'); }
  #selected() {
    this.#ordinary();
    if (!this.connected || !this.#scope) fail('Read this repository with a scoped credential before preparing queue work.');
    return copy(this.#scope);
  }
  async list({ after = 0, limit = 20, head = null } = {}) {
    this.#ordinary(); queueInteger(after, 'queue cursor'); queueInteger(limit, 'page size', 1, 100);
    if (head !== null) snapshot(head); if (after && head === null) fail('Continuation requires its original snapshot.');
    const query = new URLSearchParams({ after: String(after), limit: String(limit) });
    if (head !== null) query.set('expected_head', head);
    const response = await this.#transport.request(`queues?${query}`);
    const checked = queuePage(response.value, { after, limit, head, scope: this.#scope });
    this.#scope = checked.binding;
    for (const row of checked.reply.queues) this.#observed.set(row.number, { row: copy(row), head: checked.head });
    return checked;
  }
  async show(number, head = null) {
    this.#ordinary(); queueInteger(number, 'queue number', 1); if (head !== null) snapshot(head);
    const query = head === null ? '' : `?${new URLSearchParams({ expected_head: head })}`;
    const response = await this.#transport.request(`queues/${number}${query}`, { statuses: [200, 404] });
    const checked = queueShow(response.value, number, { head, scope: this.#scope });
    if (checked.reply.found !== (response.status === 200)) fail('Queue presence and HTTP status disagree.');
    this.#scope = checked.binding;
    if (checked.reply.found) this.#observed.set(number, { row: copy(checked.reply.queue), head: checked.head });
    else this.#observed.delete(number);
    return checked;
  }
  async pull(number, head = null) {
    this.#ordinary(); queueInteger(number, 'PR number', 1); if (head !== null) snapshot(head);
    const query = head === null ? '' : `?${new URLSearchParams({ expected_head: head })}`;
    const response = await this.#transport.request(`pulls/${number}${query}`, { statuses: [200, 404] });
    const checked = showReply(response.value, number, { head, scope: this.#scope });
    queueScope(checked.binding);
    if (checked.reply.found !== (response.status === 200)) fail('PR presence and HTTP status disagree.');
    this.#scope = checked.binding; return checked;
  }
  #validateObserved(number, action, fields, observed = this.#observed.get(number)?.row) {
    const exact = observed && observed.version === fields.expected_version && observed.target_ref_hex === fields.target_ref_hex;
    if ((action === 'reorder' || isQueueCandidate(action)) && !exact) fail('Read the exact queue version before reordering or preparing its candidate.');
    if (!exact) return;
    if (observed.active_batch !== null) fail('The selected queue has an active batch; refresh after it settles.');
    if (action === 'reorder' && (fields.entry.length !== observed.order.length || fields.entry.some(number => !observed.order.includes(number)))) fail('Reorder must retain every current queue member exactly once.');
    if (action === 'enqueue' && observed.entries.length === MAX_QUEUE_ENTRIES && !observed.order.includes(fields.pull_request)) fail('The selected queue is full.');
    if (action === 'land' || isQueueCandidate(action)) {
      const first = observed.entries[0];
      if (!first || first.pull_request !== fields.pull_request || first.source_ref_hex !== fields.source_ref_hex ||
          first.head_tip.replace(/^sha(?:1|256):/, '') !== fields.expected_source_tip) fail('Landing must retain the selected queue head and its exact source.');
    }
  }
  async #confirmQueueAt(number, action, fields, observedHead, head, check) {
    if (head === observedHead) return;
    const refreshed = await this.show(number, head);
    check();
    this.#validateObserved(number, action, fields, refreshed.reply.queue);
  }
  async prepareCandidate(number, fields, metadata) {
    const scope = this.#selected();
    if (this.#pending || this.#busy) fail('Resolve the retained request and finish the current operation first.');
    const request = queuePreparationRequest(number, fields, metadata, scope);
    this.#validateObserved(number, request.action, request.fields);
    const queueHead = this.#observed.get(number).head;
    return this.#runPreparation(async check => {
      let artifact;
      try {
        const response = await this.#transport.request(request.path, { method: 'POST', body: request.body, binary: true,
          statuses: [200, 409], maximum: PREPARATION_LIMIT });
        check();
        const result = await queuePreparationReply(response, request, scope, this.#transport.crypto);
        artifact = result.artifact; check();
        // Merge and squash preparation select the queue and PR together. The
        // PR rebase endpoint selects only the PR, so pair it with a queue read
        // if unrelated repository activity moved the snapshot since selection.
        if (request.method === 'rebase') {
          await this.#confirmQueueAt(number, request.action, request.fields, queueHead, result.head, check);
          check();
        }
        if (artifact) await this.#inspectCandidate(artifact, result.metadata, result.head, check);
        return { binding: result.binding, head: result.head, metadata: copy(result.metadata), candidate: this.candidate };
      } finally {
        if (artifact && artifact !== this.#artifact) artifact.bundle.fill(0);
      }
    });
  }
  async #inspectCandidate(artifact, metadata, queueHead, check) {
    const boundary = makeBoundary('', artifact.bundle, this.#transport.crypto), upload = queueInspectionRequest(artifact, boundary);
    const response = await this.#transport.request(upload.path, { method: 'POST', body: new Blob([upload.bytes]), contentType: upload.contentType });
    check();
    const inspected = await queueInspectionReply(response.value, artifact, this.#transport.crypto); check();
    await this.#confirmQueueAt(artifact.queue, queueCandidateAction(artifact.method), artifact.queueFields, queueHead, inspected.head, check);
    check();
    artifact.metadata = copy(metadata); artifact.inspection = copy(inspected.reply); artifact.queueHead = inspected.head;
    this.#artifact = artifact;
    return inspected;
  }
  async importCandidate(number, fields, serialized, method) {
    const scope = this.#selected();
    if (this.#pending || this.#busy) fail('Resolve the retained request and finish the current operation first.');
    const selected = normalizeQueueFields('land', fields, scope.format), action = queueCandidateAction(method);
    this.#validateObserved(number, action, selected);
    const queueHead = this.#observed.get(number).head;
    return this.#runPreparation(async check => {
      let artifact;
      try {
        artifact = await queueImportedCandidate(number, selected, serialized, scope, method, this.#transport.crypto); check();
        // A checksum or an exported review report cannot substitute for native
        // inspection of these exact bytes under the selected method and subject.
        const inspected = await this.#inspectCandidate(artifact, null, queueHead, check);
        return { binding: inspected.binding, head: inspected.head, metadata: null, candidate: this.candidate };
      } finally {
        if (artifact && artifact !== this.#artifact) artifact.bundle.fill(0);
      }
    });
  }
  async preparePrefix(number, version, head, count, policyEpoch, metadata) {
    const scope = this.#selected(), observed = this.#observed.get(number), queue = observed?.row;
    if (this.#pending || this.#busy) fail('Finish the current queue operation first.');
    if (!queue || observed.head !== head || queue.version !== version || queue.active_batch !== null) fail('Read the exact inactive queue before preparing a prefix.');
    snapshot(head); queueInteger(count, 'queue prefix length', 1, Math.min(16, queue.order.length));
    return this.#runPreparation(async check => {
      const rows = [];
      for (const pull of queue.order.slice(0, count)) {
        const observation = await this.pull(pull, head); check();
        rows.push(observation.reply.pull_request);
      }
      const request = prefixRequest(queue, rows, policyEpoch, metadata, scope);
      const response = await this.#transport.request(request.path, { method: 'POST', body: request.body, binary: true,
        statuses: [200, 409], maximum: PREPARATION_LIMIT });
      check();
      const result = await prefixReply(response, request, scope, this.#transport.crypto); check();
      return result;
    });
  }
  async #runPreparation(work) {
    this.invalidateCandidate();
    const serial = this.#serial, epoch = this.#transport.epoch;
    let expired = false;
    const check = () => {
      if (expired) fail('Queue preparation exceeded its total read deadline.');
      this.#check(epoch);
      if (serial !== this.#serial) fail('Queue preparation cancelled or selection changed.');
    };
    const timer = setTimeout(() => { expired = true; this.#transport.cancelReads(); }, this.#timeout);
    this.#busy = true;
    try {
      return await work(check);
    } finally {
      clearTimeout(timer); this.#busy = false;
    }
  }
  exportCandidateBundle() {
    this.#ordinary();
    if (!this.candidateReady || this.#busy) fail('Prepare and completely inspect a queue candidate first.');
    return this.#artifact.bundle.slice();
  }
  exportReviewCandidate() {
    this.#ordinary();
    if (!this.candidateReady || this.#busy) fail('Prepare and completely inspect a queue candidate first.');
    const a = this.#artifact, raw = a.inspection.subject;
    const fields = { ...subject({ object_format: a.scope.format, pull_request_version: a.fields.pull_request_version,
      policy_epoch: a.fields.policy_epoch, ...subjectReferences(raw), source_tip: a.fields.source_tip, target_tip: a.fields.target_tip }),
      merge_base: a.fields.merge_base, candidate_commit: a.fields.candidate_commit };
    return JSON.stringify({ schema: 'frankengit-browser-candidate-v1', number: a.number, scope: a.scope, method: a.method,
      fields, bundle_base64: base64(a.bundle), sha256: a.sha256 });
  }
  async stageCandidate(number, fields, method = this.#artifact?.method) {
    const scope = this.#selected(), a = this.#artifact;
    if (!a || this.#pending || this.#busy) fail('Prepare and inspect this exact queue candidate before staging its landing.');
    if (method !== a.method) fail('Candidate method changed; prepare and inspect the selected method explicitly.');
    const action = queueCandidateAction(method);
    const selected = normalizeQueueFields('land', fields, scope.format), { merge_base, expected_commit, ...original } = a.queueFields;
    if (number !== a.queue || JSON.stringify(selected) !== JSON.stringify(original)) fail('Candidate selection changed; prepare and inspect the new coordinates explicitly.');
    this.#validateObserved(number, action, a.queueFields);
    const fingerprint = this.#transport.fingerprint, epoch = this.#transport.epoch, serial = this.#serial;
    const nonce = hex(this.#transport.crypto.getRandomValues(new Uint8Array(16)));
    const request = queueCandidateRequest(number, a.queueFields, scope, a.commandForm, a.bundle, nonce, action);
    this.#busy = true;
    try {
      const key = await queueRequestKey(this.#transport.root, fingerprint, scope, number, action, nonce, request, this.#transport.crypto);
      this.#check(epoch);
      if (serial !== this.#serial || a !== this.#artifact) fail('Inspected queue candidate changed during staging.');
      this.#pending = { number, action, fields: request.fields, scope, fingerprint, nonce, key, body: a.commandForm,
        bytes: request.bytes, bundle: a.bundle.slice(), contentType: request.contentType, sent: false, exported: false, observedTx: null, observedPrincipal: null };
      return this.pending;
    } finally { this.#busy = false; }
  }
  async stageHeadRefresh(number, version, head, policyEpoch) {
    const scope = this.#selected(), observed = this.#observed.get(number), queue = observed?.row;
    if (this.#pending || this.#busy) fail('Resolve the retained request and finish the current operation first.');
    if (!queue || observed.head !== head || queue.version !== version || queue.active_batch !== null || !queue.entries.length) {
      fail('Select the exact nonempty idle queue before refreshing its head.');
    }
    queueInteger(policyEpoch, 'expected policy epoch', 1);
    const first = queue.entries[0];
    return this.#runPreparation(async check => {
      const observation = await this.pull(first.pull_request, head); check();
      const row = observation.reply.pull_request;
      if (row?.state !== 'open' || row.data?.source_ref_hex !== first.source_ref_hex || row.data.target_ref_hex !== queue.target_ref_hex ||
          oid(row.data.source_tip, scope.format) !== oid(first.head_tip, scope.format)) fail('The PR no longer matches the selected queue head.');
      const query = form({ object_format: scope.format, ref_hex: queue.target_ref_hex, expected_head: head, limit: 1 });
      const { value: tree } = await this.#transport.request('source/tree', { method: 'POST', body: query }); check();
      pinned(tree, scope, head);
      if (tree.source_head !== observation.reply.source_head || tree.type !== 'source_tree' || tree.read_only !== true || tree.published !== false ||
          tree.transaction_created !== false || queueReference(tree, 'ref') !== queue.target_ref_hex || tree.path_hex !== null || tree.after_hex !== null ||
          tree.limit !== 1 || !Array.isArray(tree.entries) || tree.entries.length > 1 ||
          oid(tree.object_id, scope.format) !== oid(tree.root_tree, scope.format)) fail('Invalid target-branch snapshot.');
      const request = queueMutationRequest(number, 'refresh', { expected_version: version, expected_policy_epoch: policyEpoch,
        pull_request: row.number, expected_pull_request_version: row.version, source_ref_hex: first.source_ref_hex, target_ref_hex: queue.target_ref_hex,
        expected_source_tip: row.data.source_tip, expected_recorded_target_tip: row.data.target_tip, expected_target_tip: tree.source_commit,
        title: row.data.title, body: row.data.body }, scope);
      return this.#retainCommand(request, scope, check);
    });
  }
  async stage(number, action, fields) {
    const scope = this.#selected();
    if (this.#pending || this.#busy) fail('Resolve or discard the retained queue request first.');
    if (action === 'refresh') fail('Prepare refresh from the exact queue and PR snapshot.');
    const request = queueMutationRequest(number, action, fields, scope);
    this.#validateObserved(number, action, request.fields);
    const epoch = this.#transport.epoch;
    this.#busy = true;
    try { return await this.#retainCommand(request, scope, () => this.#check(epoch)); }
    finally { this.#busy = false; }
  }
  async #retainCommand(request, scope, check) {
    const { number, action } = request;
    const nonce = hex(this.#transport.crypto.getRandomValues(new Uint8Array(16))), fingerprint = this.#transport.fingerprint;
    const key = await queueRequestKey(this.#transport.root, fingerprint, scope, number, action, nonce, request, this.#transport.crypto);
    check();
    this.#pending = { number, action, fields: request.fields, scope, fingerprint, nonce, key, body: request.body,
      bytes: request.bytes, contentType: request.contentType, sent: false, exported: false, observedTx: null, observedPrincipal: null };
    return this.pending;
  }
  discardUnsent() {
    this.#ordinary();
    if (this.#busy || this.#pending?.sent || this.#pending?.exported) fail('A dispatched or exported queue request cannot be treated as an unsent draft.');
    this.#pending = null;
  }
  exportReceipt() {
    if (!this.#pending) fail('No prepared queue request.');
    const p = this.#pending;
    const candidate = isQueueCandidate(p.action);
    const serialized = JSON.stringify({ schema: candidate ? 'frankengit-queue-candidate-retry-v1' : 'frankengit-queue-retry-v1', origin: this.#transport.root.origin, route: this.#transport.root.route,
      request: { number: p.number, action: p.action, fields: p.fields, scope: p.scope, fingerprint: p.fingerprint,
        nonce: p.nonce, key: p.key, observedTx: p.observedTx, observedPrincipal: p.observedPrincipal,
        ...(candidate ? { command_form: p.body, bundle_base64: base64(p.bundle) } : {}) } });
    if (utf8.encode(serialized).length > (candidate ? CANDIDATE_RECEIPT_LIMIT : p.action === 'refresh' ? REFRESH_RECEIPT_LIMIT : RECEIPT_LIMIT)) fail('Queue recovery receipt exceeds the browser limit.');
    p.exported = true;
    return serialized;
  }
  async restoreReceipt(serialized) {
    if (!this.connected || this.#pending || this.#busy) fail('Connect first and resolve any retained queue request.');
    text(serialized, CANDIDATE_RECEIPT_LIMIT, 'queue recovery receipt');
    const receipt = JSON.parse(serialized); keys(receipt, ['schema', 'origin', 'route', 'request']);
    const candidate = receipt.schema === 'frankengit-queue-candidate-retry-v1';
    if (!candidate) text(serialized, receipt.request?.action === 'refresh' ? REFRESH_RECEIPT_LIMIT : RECEIPT_LIMIT, 'queue recovery receipt');
    const p = receipt.request; keys(p, ['number', 'action', 'fields', 'scope', 'fingerprint', 'nonce', 'key', 'observedTx', 'observedPrincipal',
      ...(candidate ? ['command_form', 'bundle_base64'] : [])]);
    if ((!candidate && receipt.schema !== 'frankengit-queue-retry-v1') || candidate !== isQueueCandidate(p.action) ||
        receipt.origin !== this.#transport.root.origin || receipt.route !== this.#transport.root.route ||
        typeof p.fingerprint !== 'string' || !/^[0-9a-f]{64}$/.test(p.fingerprint) || (!this.recoveryOnly && p.fingerprint !== this.#transport.fingerprint) ||
        typeof p.key !== 'string' || !/^fgq1-[0-9a-f]{32}-[0-9a-f]{64}$/.test(p.key)) fail('Receipt does not belong to this repository and original credential.');
    const scope = queueScope(p.scope);
    if (this.#scope && Object.keys(scope).some(key => scope[key] !== this.#scope[key])) fail('Queue receipt repository incarnation changed.');
    if (p.observedTx !== null) text(p.observedTx, 256, 'transaction identity', true);
    if (p.observedPrincipal !== null) principal(p.observedPrincipal);
    if (this.recoveryOnly && p.observedPrincipal !== null && p.observedPrincipal !== this.#recoveryPrincipal) fail('Receipt conflicts with the selected original principal.');
    const bundle = candidate ? fromBase64(p.bundle_base64) : null;
    const request = candidate ? queueCandidateRequest(p.number, p.fields, scope, p.command_form, bundle, p.nonce, p.action) : queueMutationRequest(p.number, p.action, p.fields, scope);
    const epoch = this.#transport.epoch;
    this.#busy = true;
    try {
      const key = await queueRequestKey(this.#transport.root, p.fingerprint, scope, p.number, p.action, p.nonce, request, this.#transport.crypto);
      this.#check(epoch);
      if (key !== p.key) fail('Recovery key does not commit to this exact queue command.');
      if (this.recoveryOnly) this.#transport.restrictToRecovery({ key, principal: this.#recoveryPrincipal });
      this.#scope = scope;
      this.#pending = { number: p.number, action: p.action, fields: request.fields, scope, fingerprint: p.fingerprint,
        nonce: p.nonce, key, body: request.body, bytes: request.bytes, ...(candidate ? { bundle } : {}), contentType: request.contentType, sent: true, exported: true,
        observedTx: p.observedTx, observedPrincipal: p.observedPrincipal };
      return this.pending;
    } finally { this.#busy = false; }
  }
  async send() {
    this.#ordinary();
    if (!this.connected || !this.#pending || this.#busy) fail('Connect and prepare one exact queue request.');
    const p = this.#pending; this.#busy = true; p.sent = true;
    try {
      const response = await this.#transport.request(`queues/${p.number}/${p.action}`, {
        method: 'POST', body: new Blob([p.bytes]), contentType: p.contentType, key: p.key, read: false, statuses: [200, 409], maximum: 64 * 1024,
      });
      const result = queuePublication(response.value, p, response.status);
      this.#pending = null; this.#observed.delete(p.number); this.invalidateCandidate(); return result;
    } catch (error) { error.outcomeUnknown = true; throw error; }
    finally { this.#busy = false; }
  }
  async recover() {
    if (!this.connected || !this.#pending || this.#busy) fail('Connect and retain the original queue request before outcome lookup.');
    const p = this.#pending; this.#busy = true;
    try {
      const response = await this.#transport.request('outcomes', { method: 'POST', key: p.key, read: false, maximum: 32 * 1024 });
      const result = recovery(response.value, p);
      if (result.terminal) { this.#pending = null; this.#observed.delete(p.number); this.invalidateCandidate(); }
      else { p.observedTx = result.tx; p.observedPrincipal = result.principal; if (result.tx) p.sent = true; }
      return { ...result, action: p.action, number: p.number, reply: copy(response.value) };
    } catch (error) { error.outcomeUnknown = true; throw error; }
    finally { this.#busy = false; }
  }
}
