// A source-authoring session owns one inspected candidate and at most one exact
// unresolved publication. Transport failure is never a rollback receipt.
import { Transport, fail, keys, record, copy, integer, opaque, hex, unhex, utf8,
  binding, pinned, oid, reference, form, branch, format, text, principal } from './pulls-core.mjs';
import { makeBoundary, digest } from './pulls-candidate.mjs';
import { recovery, base64, fromBase64, receiptScope, RECEIPT_LIMIT } from './pulls-actions.mjs';
import { FILE_LIMIT, PATCH_LIMIT, INPUT_LIMIT, EDIT_LIMIT, fileBytes, fileMode, sourcePath, fullFilePatch, createSourceTextMerger } from './source-edit-patch.mjs';
import { coordinates, commitMetadata, matchReference, objectHash, sourceUpload, prepared,
  inspected, publication, retryKey, editManifest, PREPARE_LIMIT } from './source-edit-protocol.mjs';

function readOnly(reply) {
  if (reply.read_only !== true || reply.transaction_created !== false || reply.published !== false) fail('Source read unexpectedly claims publication.');
}
// Import an overlay onto EXISTING history. Selected local files never imply
// deletion of unselected repository files. Native preparation/admission remain
// the only consumers that can accept/publish the resulting exact file effects.
export const IMPORT_PAGE = 64;
export const IMPORT_PAGES = 128;
export const IMPORT_TREE_BYTES = 2 * 1024 * 1024;
export const IMPORT_TIMEOUT_MS = 60_000;
// Hex images are larger than their bounded source bytes. This is a local draft,
// never a publication receipt, permission, or an authenticated historical read.
export const DRAFT_LIMIT = 10 * 1024 * 1024;

function sameImage(a, b) {
  return a === null || b === null ? a === b : a.mode === b.mode &&
    a.bytes.length === b.bytes.length && a.bytes.every((byte, i) => byte === b.bytes[i]);
}
function draftContent(value) {
  keys(value, ['edits', 'renames', 'metadata']);
  if (!Array.isArray(value.edits) || value.edits.length > EDIT_LIMIT) fail('A draft has at most 64 edited paths.');
  const edits = value.edits.length ? fullFilePatch(value.edits, { allowBinary: true }).edits : [];
  if (!Array.isArray(value.renames) || value.renames.length > EDIT_LIMIT / 2) fail('Invalid draft rename groups.');
  const byPath = new Map(edits.map(edit => [edit.path_hex, edit])), endpoints = new Set();
  const renames = value.renames.map(pair => {
    keys(pair, ['source_hex', 'destination_hex']); sourcePath(pair.source_hex); sourcePath(pair.destination_hex);
    const source = byPath.get(pair.source_hex), destination = byPath.get(pair.destination_hex);
    if (pair.source_hex === pair.destination_hex || endpoints.has(pair.source_hex) || endpoints.has(pair.destination_hex) ||
        !source?.before || source.after !== null || destination?.before !== null || !destination?.after) fail('Draft rename must retain both disjoint delete/create effects.');
    endpoints.add(pair.source_hex); endpoints.add(pair.destination_hex);
    return { source_hex: pair.source_hex, destination_hex: pair.destination_hex };
  }).sort((a, b) => a.source_hex < b.source_hex ? -1 : 1);
  keys(value.metadata, ['author', 'committer', 'timestamp', 'message']);
  const metadata = {};
  for (const [key, limit] of [['author', 1024], ['committer', 1024], ['timestamp', 32], ['message', 64 * 1024]]) {
    // Unfinished identity/timestamp/message fields are intentionally retained.
    // Ordinary candidate preparation still owns commit-ready validation.
    metadata[key] = text(value.metadata[key], limit, `draft ${key}`);
  }
  return { edits, renames, metadata };
}
function decodeDraft(encoded, root) {
  if (typeof encoded !== 'string' || encoded.length > DRAFT_LIMIT || utf8.encode(encoded).length > DRAFT_LIMIT) fail('Oversized source draft.');
  const value = JSON.parse(encoded);
  keys(value, ['type', 'origin', 'route', 'base', 'edits', 'renames', 'metadata']);
  if (value.type !== 'frankengit-source-draft-v1' || value.origin !== root.origin || value.route !== root.route) fail('Source draft belongs to another repository route or profile.');
  keys(value.base, ['fields', 'scope', 'tree']); keys(value.base.fields, ['ref', 'object_format', 'expected_commit']);
  const fields = coordinates(value.base.fields), scope = receiptScope(value.base.scope), tree = oid(value.base.tree, fields.object_format);
  if (scope.format !== fields.object_format) fail('Source draft hash domain changed.');
  if (!Array.isArray(value.edits) || value.edits.length > EDIT_LIMIT) fail('A draft has at most 64 edited paths.');
  let bytes = 0;
  const edits = value.edits.map(edit => {
    keys(edit, ['path_hex', 'before', 'after']); sourcePath(edit.path_hex);
    const out = { path_hex: edit.path_hex };
    for (const side of ['before', 'after']) {
      const image = edit[side];
      if (image === null) out[side] = null;
      else {
        keys(image, ['hex', 'mode']);
        if (typeof image.hex !== 'string' || image.hex.length > FILE_LIMIT * 2 || (bytes += image.hex.length / 2) > INPUT_LIMIT) fail('Source draft images exceed the byte budget.');
        out[side] = { bytes: unhex(image.hex, FILE_LIMIT), mode: image.mode };
      }
    }
    return out;
  });
  return { base: { fields, scope, tree }, ...draftContent({ edits, renames: value.renames, metadata: value.metadata }) };
}
function refreshFile(before, local, selected, merger) {
  const done = (status, image) => ({ status, reason: null, image });
  const conflict = reason => ({ status: 'conflict', reason });
  if (sameImage(local, selected)) return done('converged', selected);
  if (sameImage(before, selected)) return done('kept', local);
  if (sameImage(before, local)) return done('converged', selected);
  if (before === null) return conflict('both_created');
  if (local === null) return conflict('local_delete_source_change');
  if (selected === null) return conflict('local_change_source_delete');
  // Content and executable mode are separate intent dimensions. A chmod on
  // one side does not conflict with an independent byte edit on the other.
  const sameBytes = (a, b) => a.length === b.length && a.every((byte, i) => byte === b[i]);
  let bytes;
  if (sameBytes(local.bytes, selected.bytes)) bytes = local.bytes;
  else if (sameBytes(before.bytes, local.bytes)) bytes = selected.bytes;
  else if (sameBytes(before.bytes, selected.bytes)) bytes = local.bytes;
  else if (merger) {
    const merged = merger.merge(before.bytes, local.bytes, selected.bytes);
    if (merged.status !== 'merged') return conflict(merged.reason);
    bytes = merged.bytes;
  } else return conflict('both_modified');
  const mode = local.mode === selected.mode ? local.mode : local.mode === before.mode ? selected.mode
    : selected.mode === before.mode ? local.mode : null;
  if (mode === null) return conflict('mode_conflict');
  const image = { bytes, mode };
  return done(sameImage(image, selected) ? 'converged' : 'merged', image);
}
function refreshEntries(draft, files, merger) {
  const edits = new Map(draft.edits.map(edit => [edit.path_hex, edit]));
  const selected = new Map(files.map(file => [file.path_hex, file.before])), paired = new Set(), entries = [];
  const path = edit => ({ path_hex: edit.path_hex, before: edit.before, local: edit.after, selected: selected.get(edit.path_hex) });
  for (const pair of draft.renames) {
    paired.add(pair.source_hex); paired.add(pair.destination_hex);
    const paths = [path(edits.get(pair.source_hex)), path(edits.get(pair.destination_hex))];
    // Both endpoints are one choice. In particular, an upstream source edit
    // must never disappear through an independently accepted source deletion.
    const converged = paths.every(value => sameImage(value.local, value.selected));
    const unchanged = paths.every(value => sameImage(value.before, value.selected));
    const status = converged ? 'converged' : unchanged ? 'kept' : 'conflict';
    entries.push({ key: pair.source_hex, kind: 'rename', status, reason: status === 'conflict' ? 'rename_endpoints_changed' : null,
      paths, results: status === 'conflict' ? null : paths.map(value => ({ path_hex: value.path_hex, image: converged ? value.selected : value.local })) });
  }
  for (const edit of draft.edits) {
    if (paired.has(edit.path_hex)) continue;
    const value = path(edit), result = refreshFile(value.before, value.local, value.selected, merger);
    entries.push({ key: edit.path_hex, kind: 'file', status: result.status, reason: result.reason, paths: [value],
      results: result.status === 'conflict' ? null : [{ path_hex: edit.path_hex, image: result.image }] });
  }
  return entries.sort((a, b) => a.key < b.key ? -1 : 1);
}

function disjointPaths(paths) {
  const seen = new Set(paths);
  if (seen.size !== paths.length) fail('Duplicate import or queued destination.');
  for (const path of paths) {
    const bytes = sourcePath(path);
    for (let i = 0; i < bytes.length; i++) {
      if (bytes[i] === 47 && seen.has(hex(bytes.subarray(0, i)))) fail('Import overlaps a file/directory or queued edit.');
    }
  }
}
// Capture the FileList and all descriptors synchronously, before any network or
// file await. Do not infer executable permissions from browser filenames.
export function captureSourceImport(selected, options = {}, retained = []) {
  keys(options, ['directory', 'prefixHex', 'mode']);
  const directory = options.directory ?? false, prefix = options.prefixHex ?? '', mode = options.mode ?? 'preserve';
  if (typeof directory !== 'boolean' || !['preserve', '100644', '100755'].includes(mode)) fail('Choose an explicit import path and mode policy.');
  if (prefix !== '') sourcePath(prefix);
  const count = integer(selected?.length, 'selected file count', 1, EDIT_LIMIT);
  // Check count before copying a hostile/oversized iterable or FileList.
  if (!Array.isArray(retained) || retained.length + count > EDIT_LIMIT) fail('Imported and queued files exceed the 64-path limit.');
  const prior = retained.length ? fullFilePatch(retained, { allowBinary: true }).edits : [];
  let bytes = prior.reduce((n, e) => n + (e.before?.bytes.length ?? 0) + (e.after?.bytes.length ?? 0), 0), folder = null;
  const entries = [];
  for (let i = 0; i < count; i++) {
    const file = selected[i];
    if (!file || typeof file.arrayBuffer !== 'function') fail('Select readable local files.');
    const size = integer(file.size, 'selected file size', 0, FILE_LIMIT);
    let name = text(file.name, 4096, 'selected file name');
    sourcePath(hex(utf8.encode(name)));
    if (name.includes('/')) fail('Individual file names cannot contain path separators.');
    if (directory) {
      const relative = text(file.webkitRelativePath, 4096, 'directory relative path');
      sourcePath(hex(utf8.encode(relative)));
      const parts = relative.split('/');
      if (parts.length < 2 || parts.at(-1) !== name || (folder !== null && folder !== parts[0])) fail('Select exactly one source directory with consistent file paths.');
      folder = parts[0]; name = parts.slice(1).join('/');
    }
    const path = (prefix ? `${prefix}2f` : '') + hex(utf8.encode(name));
    sourcePath(path);
    bytes += size;
    if (bytes > PATCH_LIMIT) fail('Imported and retained bytes exceed the 1 MiB draft budget.');
    entries.push({ path_hex: path, file, size });
  }
  disjointPaths([...prior.map(e => e.path_hex), ...entries.map(e => e.path_hex)]);
  entries.sort((a, b) => a.path_hex < b.path_hex ? -1 : 1);
  return { entries, retained: prior, bytes, mode };
}
function selectedRead(reply, selection) {
  pinned(reply, selection.scope, selection.snapshot); readOnly(reply); matchReference(reply, selection.fields.ref);
  if (oid(reply.source_commit, selection.scope.format) !== selection.fields.expected_commit ||
      oid(reply.root_tree, selection.scope.format) !== selection.tree || reply.source_rcr !== selection.sourceRcr) fail('Import source snapshot or native history changed.');
}
function importTreePage(reply, selection, path, tree, after) {
  selectedRead(reply, selection);
  if (reply.type !== 'source_tree' || reply.path_hex !== path || reply.after_hex !== after || reply.limit !== IMPORT_PAGE ||
      oid(reply.object_id, selection.scope.format) !== tree || !Array.isArray(reply.entries) || reply.entries.length > IMPORT_PAGE) fail('Invalid import directory page.');
  let last = after ?? '';
  const entries = reply.entries.map(row => {
    record(row); const bytes = unhex(row.name_hex, 4096);
    if (!bytes.length || bytes.includes(0) || bytes.includes(47) || row.name_hex <= last ||
        !['file', 'executable', 'directory', 'symlink', 'gitlink'].includes(row.kind)) fail('Invalid import directory entry or order.');
    last = row.name_hex;
    return { name_hex: row.name_hex, kind: row.kind, object_id: oid(row.object_id, selection.scope.format) };
  });
  // Native directory pagination may end in an empty page after an exactly full
  // preceding page. Only a null continuation proves that directory is exhausted.
  if (reply.next_after_hex !== null && (!entries.length || entries.length !== IMPORT_PAGE || reply.next_after_hex !== last)) fail('Invalid import directory continuation.');
  return { entries, next: reply.next_after_hex };
}

export class SourceEditClient {
  #transport; #recoveryPrincipal = null; #scope = null; #selection = null; #artifact = null; #pending = null; #refresh = null; #busy = false; #serial = 0; #importTimeout;
  constructor(options) {
    this.#transport = new Transport({ ...options, pageSuffix: '/ui/source/' });
    this.#importTimeout = integer(options.importTimeoutMs ?? IMPORT_TIMEOUT_MS, 'project import timeout', 1, 300_000);
  }
  get connected() { return this.#transport.connected; }
  get recoveryOnly() { return this.#recoveryPrincipal !== null; }
  get recoveryPrincipal() { return this.#recoveryPrincipal; }
  get busy() { return this.#busy; }
  get selection() { return this.#selection ? copy(this.#selection) : null; }
  get candidate() {
    return this.#artifact ? copy({ fields: this.#artifact.fields, scope: this.#artifact.scope,
      bundleBytes: this.#artifact.bundle.length, sha256: this.#artifact.sha256,
      preparation: this.#artifact.metadata, inspection: this.#artifact.inspection }) : null;
  }
  get pending() {
    if (!this.#pending) return null;
    const p = this.#pending;
    return copy({ fields: p.fields, scope: p.scope, key: p.key, requestSha256: p.requestSha256,
      bytes: p.bytes.length, sent: p.sent, exported: p.exported, observedTx: p.observedTx,
      observedPrincipal: p.observedPrincipal });
  }
  async connect(token, options = {}) {
    this.disconnect();
    keys(options, ['recoveryOnly', 'originalPrincipal']);
    const recovering = options.recoveryOnly === undefined ? false : options.recoveryOnly;
    if (typeof recovering !== 'boolean' || (!recovering && options.originalPrincipal !== undefined)) fail('Choose an explicit recovery-only connection.');
    const expected = recovering ? principal(options.originalPrincipal) : null;
    if (expected && this.#pending?.observedPrincipal && expected !== this.#pending.observedPrincipal) fail('Selected original principal conflicts with the retained observation.');
    // Select from independent retained facts, never the replacement token's
    // first response. Latch restrictions before the token-hashing await.
    this.#recoveryPrincipal = expected;
    const selected = expected && this.#pending ? { key: this.#pending.key, principal: expected } : null;
    const connecting = this.#transport.connect(token, this.#pending?.fingerprint ?? null, selected);
    const serial = this.#serial, epoch = this.#transport.epoch;
    await connecting; this.#check(serial, epoch);
  }
  disconnect() {
    this.#recoveryPrincipal = null; this.#serial += 1; this.#transport.disconnect(); this.#selection = null;
    this.#artifact = null; this.#scope = null; this.#refresh = null;
    // A request that may have reached admission survives loss of credentials.
  }
  invalidateCandidate() {
    this.#serial += 1; this.#transport.cancelReads(); this.#artifact = null; this.#refresh = null;
  }
  clearSelection() { this.invalidateCandidate(); this.#selection = null; }
  #check(serial, epoch) {
    if (serial !== this.#serial || epoch !== this.#transport.epoch || !this.connected) fail('Source operation cancelled or selection changed.');
  }
  #noPending() { if (this.#pending) fail('Resolve the saved publication before replacing it.'); }
  #ordinary() {
    if (this.recoveryOnly) fail('Recovery-only connection cannot read, prepare, discard or resend mutations. Reconnect explicitly for ordinary work.');
  }
  async #exclusive(work, recoveryAllowed = false) {
    if (!recoveryAllowed) this.#ordinary();
    if (this.#busy) fail('A source operation is already in progress.');
    if (!this.connected) fail('Connect a repository credential first.');
    this.#busy = true;
    try { return await work(); } finally { this.#busy = false; }
  }
  async select(ref, algorithm) {
    return this.#exclusive(async () => {
      this.#noPending(); this.invalidateCandidate(); this.#selection = null;
      const serial = this.#serial, epoch = this.#transport.epoch;
      const fields = { ref: branch(ref), object_format: format(algorithm) };
      const selected = await this.#readSelection(fields, this.#scope, () => this.#check(serial, epoch));
      this.#scope = selected.scope; this.#selection = selected;
      return this.selection;
    });
  }
  async #readSelection(fields, scope, check) {
    // The current native root reader selects the base; saved JSON is local
    // editing intent and never supplies an authority snapshot to adopt.
    check();
    const { value: reply } = await this.#transport.request('source/tree', {
      method: 'POST', body: form({ ...fields, limit: 1 }), maximum: 32 * 1024,
    });
    check(); const selected = pinned(reply, scope); readOnly(reply); matchReference(reply, fields.ref);
    if (reply.type !== 'source_tree' || reply.path_hex !== null || reply.after_hex !== null || reply.limit !== 1 ||
        selected.binding.format !== fields.object_format || !Array.isArray(reply.entries) || reply.entries.length > 1) fail('Invalid root selection.');
    const commit = oid(reply.source_commit, fields.object_format), tree = oid(reply.root_tree, fields.object_format);
    if (oid(reply.object_id, fields.object_format) !== tree) fail('Root tree identity mismatch.');
    if (fields.expected_commit && commit !== fields.expected_commit) fail('Saved draft base changed. Refresh the draft explicitly; no edits were replaced.');
    opaque(reply.source_rcr); check();
    return { fields: { ref: fields.ref, object_format: fields.object_format, expected_commit: commit },
      scope: selected.binding, snapshot: reply.snapshot_token, tree, sourceRcr: reply.source_rcr };
  }
  exportDraft(value) {
    this.#ordinary(); this.#noPending();
    if (!this.connected || this.#busy || !this.#selection) fail('Select a stable branch base before saving a draft.');
    const draft = draftContent(value), selected = this.#selection;
    const image = value => value === null ? null : { hex: hex(value.bytes), mode: value.mode };
    const encoded = JSON.stringify({ type: 'frankengit-source-draft-v1', origin: this.#transport.root.origin,
      route: this.#transport.root.route, base: { fields: selected.fields, scope: selected.scope, tree: selected.tree },
      edits: draft.edits.map(edit => ({ path_hex: edit.path_hex, before: image(edit.before), after: image(edit.after) })),
      renames: draft.renames, metadata: draft.metadata });
    if (utf8.encode(encoded).length > DRAFT_LIMIT) fail('Oversized source draft.');
    return encoded;
  }
  async restoreDraft(encoded) {
    return this.#exclusive(async () => {
      this.#noPending(); const draft = decodeDraft(encoded, this.#transport.root);
      if (this.#scope && Object.keys(draft.base.scope).some(key => this.#scope[key] !== draft.base.scope[key])) fail('Saved draft repository identity or incarnation changed.');
      const serial = this.#serial, epoch = this.#transport.epoch, check = () => this.#check(serial, epoch);
      const selected = await this.#readSelection(draft.base.fields, draft.base.scope, check);
      check();
      if (selected.tree !== draft.base.tree) fail('Saved draft root tree does not match its native base.');
      const retained = draft.edits.reduce((n, edit) => n + (edit.after?.bytes.length ?? 0), 0);
      return this.#withSourceFiles(selected, draft.edits.map(edit => edit.path_hex), retained, INPUT_LIMIT, (files, _stats, checked) => {
        for (const [i, file] of files.entries()) if (!sameImage(file.before, draft.edits[i].before)) fail('Saved draft before image or absence does not match the selected native source.');
        checked(); check();
        // Adopt only after every source image is verified. Failed restoration
        // leaves the current selection and inspected candidate untouched.
        this.invalidateCandidate(); this.#scope = selected.scope; this.#selection = selected;
        return { selection: this.selection, edits: copy(draft.edits), renames: copy(draft.renames), metadata: copy(draft.metadata) };
      });
    });
  }
  async previewDraftRefresh(encoded, options = {}) {
    return this.#exclusive(async () => {
      this.#noPending(); keys(options, ['mergeText']);
      const mergeText = options.mergeText === undefined ? false : options.mergeText;
      if (typeof mergeText !== 'boolean') fail('Choose an explicit text reconciliation profile.');
      const draft = decodeDraft(encoded, this.#transport.root);
      if (this.#scope && Object.keys(draft.base.scope).some(key => this.#scope[key] !== draft.base.scope[key])) fail('Saved draft repository identity or incarnation changed.');
      // Replacing a preview invalidates its identifier even if this new read
      // fails. The live draft, selection and inspected candidate stay intact.
      this.#refresh = null;
      const serial = this.#serial, epoch = this.#transport.epoch, check = () => this.#check(serial, epoch);
      const selected = await this.#readSelection({ ref: draft.base.fields.ref, object_format: draft.base.fields.object_format }, draft.base.scope, check);
      check();
      if (selected.fields.expected_commit === draft.base.fields.expected_commit && selected.tree !== draft.base.tree) fail('Saved draft root tree disagrees with the same selected commit.');
      const retained = draft.edits.reduce((n, edit) => n + (edit.before?.bytes.length ?? 0) + (edit.after?.bytes.length ?? 0), 0);
      // Preview retains old/local/current images, so its shared image budget is
      // 8 MiB. Acceptance still has the ordinary 4 MiB queue/1 MiB patch limit.
      return this.#withSourceFiles(selected, draft.edits.map(edit => edit.path_hex), retained, 2 * INPUT_LIMIT, (files, stats, checked) => {
        checked(); check();
        const merger = mergeText ? createSourceTextMerger() : null;
        const entries = refreshEntries(draft, files, merger);
        checked(); check();
        const id = hex(this.#transport.crypto.getRandomValues(new Uint8Array(16)));
        const preview = { id, from: draft.base, selection: selected, mergeText, entries,
          conflicts: entries.filter(entry => entry.status === 'conflict').length,
          mergeWitness: merger?.witness() ?? null, ...stats };
        // Caller mutations of returned images/choices cannot rewrite the plan.
        // The saved old images are LOCAL INTENT, not verified old history. All
        // current before images and absences are native-verified above.
        this.#refresh = { id, serial, epoch, draft, preview };
        return copy(preview);
      });
    });
  }
  acceptDraftRefresh(id, resolutions = []) {
    this.#ordinary(); this.#noPending();
    const plan = this.#refresh;
    if (this.#busy || !plan || typeof id !== 'string' || id !== plan.id) fail('No matching stable draft refresh preview.');
    this.#check(plan.serial, plan.epoch);
    if (!Array.isArray(resolutions) || resolutions.length > EDIT_LIMIT) fail('Invalid draft conflict choices.');
    const conflicts = new Map(plan.preview.entries.filter(entry => entry.status === 'conflict').map(entry => [entry.key, entry]));
    const choices = new Map();
    let manualBytes = 0;
    for (const resolution of resolutions) {
      keys(resolution, resolution?.choice === 'file' ? ['key', 'choice', 'mode', 'bytes'] : ['key', 'choice']);
      const entry = conflicts.get(resolution.key);
      if (!entry || choices.has(resolution.key)) fail('A conflict choice is duplicate or unknown.');
      if (resolution.choice === 'file') {
        if (entry.kind !== 'file') fail('A rename conflict requires one whole-move choice.');
        const mode = fileMode(resolution.mode), bytes = fileBytes(resolution.bytes, true);
        manualBytes += bytes.length;
        if (manualBytes > INPUT_LIMIT) fail('Manual resolutions exceed the combined byte budget.');
        choices.set(entry.key, [{ mode, bytes }]);
      } else {
        if (!['local', 'selected'].includes(resolution.choice)) fail('Unsupported draft conflict choice.');
        choices.set(entry.key, entry.paths.map(path => path[resolution.choice]));
      }
    }
    if (choices.size !== conflicts.size) fail('Resolve every draft conflict before adopting the refresh.');
    const edits = [], renames = [];
    for (const entry of plan.preview.entries) {
      const effects = [];
      for (const [i, path] of entry.paths.entries()) {
        const after = entry.status === 'conflict' ? choices.get(entry.key)[i] : entry.results[i].image;
        if (!sameImage(path.selected, after)) effects.push({ path_hex: path.path_hex, before: path.selected, after });
      }
      edits.push(...effects);
      if (entry.kind === 'rename' && effects.length === 2 && effects[0].before !== null && effects[0].after === null &&
          effects[1].before === null && effects[1].after !== null) renames.push({ source_hex: effects[0].path_hex, destination_hex: effects[1].path_hex });
    }
    // An individually valid choice can overflow the combined queue or patch.
    // Validate everything before releasing the old selection/candidate/plan.
    const content = draftContent({ edits, renames, metadata: plan.draft.metadata });
    this.#check(plan.serial, plan.epoch);
    this.invalidateCandidate(); this.#selection = copy(plan.preview.selection); this.#scope = copy(plan.preview.selection.scope);
    return { selection: this.selection, ...content };
  }
  discardDraftRefresh(id) {
    this.#ordinary(); this.#noPending();
    if (this.#busy || !this.#refresh || id !== this.#refresh.id) fail('No matching stable draft refresh preview.');
    this.#refresh = null;
  }
  async loadFile(pathHex) {
    return this.#exclusive(async () => {
      this.#noPending(); sourcePath(pathHex);
      if (!this.#selection) fail('Select an immutable branch base first.');
      const selection = copy(this.#selection), serial = this.#serial, epoch = this.#transport.epoch;
      return this.#loadFile(pathHex, selection, () => this.#check(serial, epoch));
    });
  }
  async #loadFile(pathHex, selection, check) {
    check();
    const { value: reply } = await this.#transport.request('source/blob', { method: 'POST',
      body: form({ ref: selection.fields.ref, object_format: selection.fields.object_format,
        expected_head: selection.snapshot, expected_commit: selection.fields.expected_commit,
        path_hex: pathHex, offset: 0, limit: FILE_LIMIT }), maximum: FILE_LIMIT * 2 + 16 * 1024 });
    check(); selectedRead(reply, selection);
    if (reply.type !== 'source_blob' || reply.path_hex !== pathHex || reply.offset !== 0 || reply.next_offset !== null ||
        reply.symlink_followed !== false || !['file', 'executable'].includes(reply.kind) ||
        oid(reply.source_commit, selection.scope.format) !== selection.fields.expected_commit ||
        oid(reply.root_tree, selection.scope.format) !== selection.tree) fail('A complete ordinary file at the selected base is required.');
    integer(reply.total_bytes, 'complete file size', 0, FILE_LIMIT);
    const bytes = fileBytes(unhex(reply.content_hex, FILE_LIMIT), true);
    if (reply.total_bytes !== bytes.length || reply.returned_bytes !== bytes.length ||
        await objectHash('blob', bytes, selection.scope.format, this.#transport.crypto) !== oid(reply.object_id, selection.scope.format)) fail('File bytes do not match their native identity.');
    check();
    return { path_hex: pathHex, before: { bytes, mode: reply.kind === 'executable' ? 0o100755 : 0o100644 } };
  }
  // One bounded immutable inventory reader is shared by local imports and
  // draft restoration. Only complete hash-verified trees can prove absence.
  async #withSourceFiles(selection, paths, retainedBytes, byteLimit, work) {
    const serial = this.#serial, epoch = this.#transport.epoch;
    const started = performance.now();
    let expired = false, pages = 0, directoryBytes = 0, total = retainedBytes;
    const check = () => {
      this.#check(serial, epoch);
      if (expired || performance.now() - started >= this.#importTimeout) fail('Project import exceeded its whole-operation deadline.');
    };
    const timer = setTimeout(() => { expired = true; this.#transport.cancelReads(); }, this.#importTimeout);
    // This private cache exists only within one source snapshot and is never
    // a ref store or evidence that an HTTP 404 means an absent path.
    const directories = new Map();
    const fields = { ...selection.fields, expected_head: selection.snapshot };
    const directory = async (path, tree) => {
      if (directories.has(path)) return directories.get(path);
      const children = new Map(); let after = null;
      do {
        check(); if (++pages > IMPORT_PAGES) fail('Import directory scan exceeds its page budget.');
        const command = { ...fields, limit: IMPORT_PAGE };
        if (path !== null) command.path_hex = path;
        if (after !== null) command.after_hex = after;
        const { value } = await this.#transport.request('source/tree', { method: 'POST', body: form(command), maximum: 1024 * 1024 });
        check(); const page = importTreePage(value, selection, path, tree, after);
        for (const row of page.entries) {
          directoryBytes += row.name_hex.length / 2 + 128;
          if (directoryBytes > IMPORT_TREE_BYTES) fail('Import directory inventory exceeds its byte budget.');
          children.set(row.name_hex, row);
        }
        after = page.next;
      } while (after !== null);
      // Reconstruct the COMPLETE native tree. A checksum-valid blob alone
      // cannot establish that another filename was absent from this directory.
      const modes = { file: '100644', executable: '100755', directory: '40000', symlink: '120000', gitlink: '160000' };
      const ordered = [...children.values()].sort((a, b) => {
        const x = a.name_hex + (a.kind === 'directory' ? '2f' : '00');
        const y = b.name_hex + (b.kind === 'directory' ? '2f' : '00');
        return x < y ? -1 : x > y ? 1 : 0;
      });
      const parts = ordered.flatMap(row => [utf8.encode(`${modes[row.kind]} `), unhex(row.name_hex, 4096), new Uint8Array([0]), unhex(row.object_id, 32)]);
      const size = parts.reduce((n, p) => n + p.length, 0), prefix = utf8.encode(`tree ${size}\0`);
      const framed = new Uint8Array(prefix.length + size); framed.set(prefix); let offset = prefix.length;
      for (const part of parts) { framed.set(part, offset); offset += part.length; }
      const actual = hex(new Uint8Array(await this.#transport.crypto.subtle.digest(selection.scope.format === 'sha1' ? 'SHA-1' : 'SHA-256', framed)));
      check(); if (actual !== tree) fail('Import directory inventory does not match its native tree identity.');
      directories.set(path, children); return children;
    };
    const locate = async path => {
      const raw = sourcePath(path), parts = []; let start = 0;
      for (let i = 0; i <= raw.length; i++) if (i === raw.length || raw[i] === 47) { parts.push(hex(raw.subarray(start, i))); start = i + 1; }
      let parent = null, tree = selection.tree;
      for (let i = 0; i < parts.length; i++) {
        const children = await directory(parent, tree), row = children.get(parts[i]); check();
        // A complete selected directory, never an error, establishes absence.
        if (!row) return null;
        if (i === parts.length - 1) {
          if (!['file', 'executable'].includes(row.kind)) fail('An imported path replaces a directory, symlink or gitlink.');
          return row;
        }
        if (row.kind !== 'directory') fail('An import parent is not an ordinary repository directory.');
        parent = parent === null ? parts[i] : `${parent}2f${parts[i]}`; tree = row.object_id;
      }
    };
    try {
      const captured = [];
      for (const path of paths) {
        check(); const row = await locate(path); check();
        let before = null;
        if (row) {
          before = (await this.#loadFile(path, selection, check)).before;
          if (before.mode !== (row.kind === 'executable' ? 0o100755 : 0o100644) ||
              await objectHash('blob', before.bytes, selection.scope.format, this.#transport.crypto) !== row.object_id) fail('Source tree entry and complete native blob disagree.');
          check(); total += before.bytes.length;
          if (total > byteLimit) fail('Existing and retained bytes exceed the combined draft byte budget.');
        }
        captured.push({ path_hex: path, before });
      }
      check();
      return await work(captured, { scannedPages: pages, sourceBytes: total - retainedBytes }, check);
    } finally { clearTimeout(timer); }
  }
  async importFiles(selected, options = {}, retained = []) {
    return this.#exclusive(async () => {
      this.#noPending(); this.invalidateCandidate();
      if (!this.#selection) fail('Select an immutable branch base before importing files.');
      const plan = captureSourceImport(selected, options, retained), selection = copy(this.#selection);
      return this.#withSourceFiles(selection, plan.entries.map(entry => entry.path_hex), plan.bytes, PATCH_LIMIT, async (captured, stats, check) => {
        // All inventory and original file reads finish before local bytes.
        const changes = [], unchanged = [];
        for (const [index, original] of captured.entries()) {
          const entry = plan.entries[index], before = original.before;
          check(); const buffer = await entry.file.arrayBuffer(); check();
          if (!(buffer instanceof ArrayBuffer) || buffer.byteLength !== entry.size || entry.file.size !== entry.size) fail('Imported file bytes were truncated or changed.');
          const bytes = fileBytes(new Uint8Array(buffer).slice(), true);
          const mode = plan.mode === 'preserve' ? before?.mode ?? 0o100644 : Number.parseInt(plan.mode, 8);
          const after = { bytes, mode };
          if (sameImage(before, after)) unchanged.push(entry.path_hex);
          else changes.push({ path_hex: entry.path_hex, before, after });
        }
        const combined = [...plan.retained, ...changes];
        const edits = combined.length ? fullFilePatch(combined, { allowBinary: true }).edits : [];
        check(); return { selection, edits, imported: changes.map(e => e.path_hex), unchanged,
          created: changes.filter(e => e.before === null).length, updated: changes.filter(e => e.before !== null).length,
          ...stats, published: false };
      });
    });
  }
  async prepareEdits(edits, metadata) {
    return this.#exclusive(async () => {
      this.#noPending(); this.invalidateCandidate();
      // Literal byte hunks are already owned by the native exact patch engine.
      // NUL bytes are payload, not Git binary-patch control records.
      const patch = fullFilePatch(edits, { allowBinary: true }), meta = commitMetadata(metadata);
      return this.#prepare(patch.bytes, meta, patch.edits);
    });
  }
  async preparePatch(bytes, metadata) {
    return this.#exclusive(async () => {
      this.#noPending(); this.invalidateCandidate();
      if (!(bytes instanceof Uint8Array) || !bytes.length || bytes.length > PATCH_LIMIT) fail('Choose a nonempty Git patch of at most 1 MiB.');
      return this.#prepare(bytes.slice(), commitMetadata(metadata), null);
    });
  }
  async #prepare(bytes, metadata, edits) {
    if (!this.#selection) fail('Select an immutable branch base first.');
    this.invalidateCandidate();
    const selection = copy(this.#selection), serial = this.#serial, epoch = this.#transport.epoch, crypto = this.#transport.crypto;
    const expected = edits === null ? null : await editManifest(edits, selection.scope.format, crypto);
    const patchSha = await digest(bytes, crypto), command = { ...selection.fields, ...metadata };
    const boundary = makeBoundary(form(command), bytes, crypto), upload = sourceUpload(command, bytes, 'patch', boundary);
    this.#check(serial, epoch);
    const response = await this.#transport.request('source/prepare', { method: 'POST', body: upload.bytes,
      contentType: upload.contentType, maximum: PREPARE_LIMIT, binary: true });
    this.#check(serial, epoch);
    const artifact = await prepared(response, selection.fields, selection.scope, patchSha, expected, crypto);
    this.#check(serial, epoch);
    const inspectBoundary = makeBoundary(form(artifact.fields), artifact.bundle, crypto);
    const inspectUpload = sourceUpload(artifact.fields, artifact.bundle, 'bundle', inspectBoundary);
    const { value: reply } = await this.#transport.request('source/inspect', { method: 'POST', body: inspectUpload.bytes,
      contentType: inspectUpload.contentType, maximum: 32 * 1024 * 1024 });
    await inspected(reply, artifact, metadata, crypto); this.#check(serial, epoch);
    this.#artifact = { ...artifact, inspection: reply };
    return this.candidate;
  }
  async stageApply() {
    return this.#exclusive(async () => {
      this.#noPending();
      if (!this.#artifact) fail('Native candidate inspection must finish before preparing publication.');
      const artifact = this.#artifact, serial = this.#serial, epoch = this.#transport.epoch, crypto = this.#transport.crypto;
      const fields = copy(artifact.fields), scope = copy(artifact.scope), bundle = artifact.bundle.slice();
      const nonce = hex(crypto.getRandomValues(new Uint8Array(16))), fingerprint = this.#transport.fingerprint;
      const upload = sourceUpload(fields, bundle, 'bundle', `fg-source-edit-${nonce}`);
      const key = await retryKey(this.#transport.root, fingerprint, scope, nonce, fields, upload, crypto);
      const requestSha256 = await digest(upload.bytes, crypto); this.#check(serial, epoch);
      this.#pending = { fields, scope, bundle, nonce, fingerprint, key, ...upload, requestSha256,
        sent: false, exported: false, observedTx: null, observedPrincipal: null };
      this.#refresh = null;
      return this.pending;
    });
  }
  discardUnsent() {
    this.#ordinary();
    if (this.#busy || !this.#pending || this.#pending.sent || this.#pending.exported) fail('Only an unsent, unexported local request can be discarded.');
    this.#pending = null;
  }
  #settle(result, pending) {
    if (this.#pending !== pending) fail('Saved request changed while resolving its outcome.');
    if (result.terminal) {
      this.#pending = null; this.#artifact = null; this.#selection = null; this.#refresh = null; this.#serial += 1;
    } else {
      if (result.tx) pending.observedTx = result.tx;
      if (result.principal) pending.observedPrincipal = result.principal;
    }
    return result;
  }
  async send() {
    return this.#exclusive(async () => {
      const pending = this.#pending; if (!pending) fail('Prepare an exact publication first.');
      if (pending.fingerprint !== this.#transport.fingerprint) fail('Use the original request credential.');
      pending.sent = true; // Admission responsibility begins before transport, not after a reply.
      try {
        const { value, status } = await this.#transport.request('source/apply', { method: 'POST', body: pending.bytes,
          contentType: pending.contentType, key: pending.key, statuses: [200, 409], maximum: 32 * 1024, read: false });
        return this.#settle(publication(value, pending, status), pending);
      } catch (error) { error.outcomeUnknown = true; throw error; }
    });
  }
  async recover() {
    return this.#exclusive(async () => {
      const pending = this.#pending; if (!pending) fail('No original request is available to recover.');
      if (!this.recoveryOnly && pending.fingerprint !== this.#transport.fingerprint) fail('Use the original request credential.');
      if (this.recoveryOnly && pending.observedPrincipal && pending.observedPrincipal !== this.#recoveryPrincipal) fail('Original recovery principal changed.');
      const { value } = await this.#transport.request('outcomes', { method: 'POST', key: pending.key, maximum: 32 * 1024, read: false });
      return this.#settle(recovery(value, pending), pending);
    }, true);
  }
  exportReceipt() {
    if (this.#busy || !this.#pending) fail('No stable request receipt is available.');
    const p = this.#pending;
    const receipt = JSON.stringify({ type: 'frankengit-source-retry-v1', origin: this.#transport.root.origin,
      route: this.#transport.root.route, fields: p.fields, scope: p.scope, fingerprint: p.fingerprint,
      nonce: p.nonce, key: p.key, bundle_base64: base64(p.bundle), observedTx: p.observedTx, observedPrincipal: p.observedPrincipal });
    if (utf8.encode(receipt).length > RECEIPT_LIMIT) fail('Recovery receipt exceeds limit.');
    p.exported = true; return receipt;
  }
  async restoreReceipt(encoded) {
    return this.#exclusive(async () => {
      this.#noPending();
      if (typeof encoded !== 'string' || encoded.length > RECEIPT_LIMIT || utf8.encode(encoded).length > RECEIPT_LIMIT) fail('Oversized recovery receipt.');
      const receipt = JSON.parse(encoded);
      keys(receipt, ['type', 'origin', 'route', 'fields', 'scope', 'fingerprint', 'nonce', 'key', 'bundle_base64', 'observedTx', 'observedPrincipal']);
      if (receipt.type !== 'frankengit-source-retry-v1' || receipt.origin !== this.#transport.root.origin || receipt.route !== this.#transport.root.route ||
          typeof receipt.fingerprint !== 'string' || !/^[0-9a-f]{64}$/.test(receipt.fingerprint) ||
          (!this.recoveryOnly && receipt.fingerprint !== this.#transport.fingerprint) || !/^[0-9a-f]{32}$/.test(receipt.nonce)) fail('Recovery receipt belongs to another route or credential.');
      if (this.recoveryOnly && receipt.observedPrincipal !== null && receipt.observedPrincipal !== this.#recoveryPrincipal) fail('Receipt principal conflicts with the selected original principal.');
      const scope = receiptScope(receipt.scope), fields = coordinates(receipt.fields);
      if (!fields.candidate_commit || fields.object_format !== scope.format || (this.#scope && ['tenant', 'repository', 'incarnation', 'format'].some(key => scope[key] !== this.#scope[key]))) fail('Recovery scope changed.');
      const bundle = fromBase64(receipt.bundle_base64), upload = sourceUpload(fields, bundle, 'bundle', `fg-source-edit-${receipt.nonce}`);
      const serial = this.#serial, epoch = this.#transport.epoch;
      const key = await retryKey(this.#transport.root, receipt.fingerprint, scope, receipt.nonce, fields, upload, this.#transport.crypto);
      if (key !== receipt.key) fail('Recovery request does not match its original idempotency key.');
      if (receipt.observedTx !== null) opaque(receipt.observedTx);
      if (receipt.observedPrincipal !== null) {
        if (!/^[0-9a-f]{32}$/.test(receipt.observedPrincipal)) fail('Invalid recovered principal.');
      }
      const requestSha256 = await digest(upload.bytes, this.#transport.crypto); this.#check(serial, epoch);
      // Keep the original credential-bound commitment. Narrow the transport
      // only after the complete receipt validates; never relabel a selection as
      // an authenticated observation or permit a resend with its new token.
      if (this.recoveryOnly) this.#transport.restrictToRecovery({ key, principal: this.#recoveryPrincipal });
      this.invalidateCandidate(); this.#selection = null;
      this.#pending = { fields, scope, bundle, nonce: receipt.nonce, fingerprint: receipt.fingerprint,
        key, ...upload, requestSha256, sent: true, exported: true,
        observedTx: receipt.observedTx, observedPrincipal: receipt.observedPrincipal };
      return this.pending;
    }, true);
  }
}
