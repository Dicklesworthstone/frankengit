import { commitChangeReport, createCommitPatch } from './history-changes.mjs';
// Read-only repository investigation. No arbitrary route, write key, mutation,
// credential persistence, automatic retry, or client-side authorization oracle.
import { fail, keys, integer, format, oid, utf8, hex, unhex, copy, form, readBytes, json } from './pulls-core.mjs';
import { HISTORY_LIMITS, fullRef, referenceHex, referenceField, bytePath, messageQuery, logPage, firstParentCursor, firstParentPage, firstParentPathCursor, firstParentPathPage, firstParentMessageCursor, firstParentMessagePage, blamePage, historicalPage, comparisonQuery, comparisonPage, COMPARISON_LIMITS } from './history-data.mjs';
export const HISTORICAL_FILE_LIMIT = 8 * 1024 * 1024;
const ENDPOINTS = new Set(['log', 'blame', 'historical-tree', 'historical-blob', 'diff']);
function rootFor(href) {
  const page = new URL(href), suffix = '/ui/history/';
  if (!['http:', 'https:'].includes(page.protocol) || page.username || page.password || page.search || page.hash ||
      !page.pathname.endsWith(suffix)) fail('Open the exact repository /ui/history/ endpoint.');
  if (page.protocol === 'http:' && !['localhost', '127.0.0.1', '[::1]'].includes(page.hostname)) fail('Use HTTPS outside trusted loopback.');
  const route = page.pathname.slice(0, -suffix.length);
  if (!/^\/(?:[A-Za-z0-9._~-]+\/)*[A-Za-z0-9._~-]+$/.test(route) || route.split('/').some(part => ['.', '..'].includes(part))) fail('Invalid repository route.');
  return Object.freeze({ origin: page.origin, api: `${page.origin}${route}/api/v1/source/` });
}
function logOptions(options = {}) {
  keys(options, ['after', 'limit', 'path_hex', 'message_contains_hex', 'first_parent', 'cursor', 'scan_limit']);
  if (Object.hasOwn(options, 'first_parent')) {
    if (options.first_parent !== true || Object.hasOwn(options, 'after')) fail('First-parent history requires a cursor for paging.');
    const path = Object.hasOwn(options, 'path_hex') ? { path_hex: bytePath(options.path_hex) } : {};
    let message = {};
    if (Object.hasOwn(options, 'message_contains_hex')) {
      if (path.path_hex !== undefined || options.message_contains_hex === null) fail('Choose either exact path history or commit message search.');
      message = { message_contains_hex: messageQuery(options.message_contains_hex),
        scan_limit: integer(options.scan_limit ?? 256, 'first-parent scan window', 1, HISTORY_LIMITS.commits) };
    } else if (Object.hasOwn(options, 'scan_limit')) fail('A scan window requires first-parent message search.');
    const cursor = options.cursor ?? null;
    if (cursor !== null && (typeof cursor !== 'string' || cursor.length > (path.path_hex === undefined ? 4096 : HISTORY_LIMITS.pathCursorBytes))) fail('Invalid first-parent cursor.');
    return { first_parent: true, ...path, ...message, cursor, limit: integer(options.limit ?? 20, 'history page limit', 1, 100) };
  }
  if (Object.hasOwn(options, 'scan_limit')) fail('A scan window requires first-parent message search.');
  if (Object.hasOwn(options, 'cursor')) fail('A cursor requires explicit first-parent history.');
  const path_hex = bytePath(options.path_hex ?? null, true), message_contains_hex = messageQuery(options.message_contains_hex ?? null);
  if (path_hex !== null && message_contains_hex !== null) fail('Choose either exact path history or commit message search.');
  return { after: integer(options.after ?? 0, 'history cursor', 0, HISTORY_LIMITS.commits),
    limit: integer(options.limit ?? 20, 'history page limit', 1, 100), path_hex, message_contains_hex };
}
function logFields(query) {
  if (query.first_parent) {
    const fields = { first_parent: 'true', limit: query.limit };
    if (query.path_hex !== undefined) fields.path_hex = query.path_hex;
    if (query.message_contains_hex !== undefined) Object.assign(fields, { message_contains_hex: query.message_contains_hex, scan_limit: query.scan_limit });
    if (query.cursor !== null) fields.cursor = query.cursor;
    return fields;
  }
  return { after: query.after, limit: query.limit, ...(query.path_hex === null ? {} : { path_hex: query.path_hex }),
    ...(query.message_contains_hex === null ? {} : { message_contains_hex: query.message_contains_hex }) };
}
function historyPage(query) {
  if (query.first_parent && query.message_contains_hex !== undefined) return firstParentMessagePage;
  return query.first_parent ? (query.path_hex === undefined ? firstParentPage : firstParentPathPage) : logPage;
}
function httpError(status) {
  const error = new Error(({ 401: 'Credential rejected or revoked.', 403: 'Source read permission is missing or disabled.',
    404: 'Ref, path, or selected ancestry is unavailable.', 409: 'Snapshot, source, or line-blame profile conflict. Reopen explicitly.',
    413: 'Native history exceeded its resource limit; no complete result is available.', 429: 'Read quota exceeded.' })[status] ?? `History read failed (HTTP ${status}).`);
  error.status = status; return error;
}
export class HistoryClient {
  // One small boundary per issued offset, bounded by HISTORY_LIMITS.commits.
  // Only unfiltered first-parent pages expose a contiguous chain.
  #firstParentPrefixes = new Map();
  #root; #fetch; #crypto; #timeout; #token = ''; #generation = 0; #active = null; #selection = null; #scope = null; #blame = null; #comparison = null; #beforePin = null; #logCommits = new Map(); #changeReport = null;
  // WebIDL fetch refuses any receiver but the global (Chrome: "Illegal invocation"),
  // so the stored fetch is always invoked as a plain call, never as a method of this client.
  constructor({ href, fetchImpl = globalThis.fetch, cryptoImpl = globalThis.crypto, timeoutMs = 30000 }) {
    this.#root = rootFor(href); this.#fetch = (...request) => fetchImpl(...request); this.#crypto = cryptoImpl;
    this.#timeout = integer(timeoutMs, 'read timeout', 1, 300000);
  }
  get connected() { return Boolean(this.#token); }
  get selection() { return this.#selection ? copy(this.#selection) : null; }
  connect(token) {
    this.disconnect();
    if (typeof token !== 'string' || !/^(?:fgagent_)?[0-9a-f]{64}$/.test(token)) {
      fail('Enter a repository read token or a sponsored credential with source-history-read.');
    }
    this.#token = token;
  }
  cancel() { this.#generation++; this.#active?.abort(); this.#active = null; this.#blame = null; }
  disconnect() {
    this.cancel(); this.#changeReport = null; this.#logCommits.clear(); this.#firstParentPrefixes.clear();
    this.#token = ''; this.#selection = null; this.#scope = null; this.#comparison = null; this.#beforePin = null;
  }
  async #run(work, install) {
    if (!this.connected) fail('Connect a source-read credential first.');
    this.cancel(); const generation = this.#generation, controller = new AbortController(); this.#active = controller;
    const deadline = performance.now() + this.#timeout;
    const timer = setTimeout(() => controller.abort(), this.#timeout);
    const check = () => {
      if (performance.now() >= deadline) controller.abort();
      controller.signal.throwIfAborted();
      if (generation !== this.#generation || !this.connected) fail('History read superseded.');
    };
    try {
      const value = await work(controller.signal, check); check();
      // A large result can cross the deadline while being copied. Only the
      // private, validated value may become the basis of a later request.
      const output = copy(value); check();
      install?.(value);
      return output;
    } catch (error) { if (generation === this.#generation && error.status === 401) this.disconnect(); throw error; }
    finally { clearTimeout(timer); if (this.#active === controller) this.#active = null; }
  }
  async #request(endpoint, fields, signal, check, maximum = HISTORY_LIMITS.reply) {
    if (!ENDPOINTS.has(endpoint)) fail('Unsupported read-only history endpoint.');
    const url = new URL(endpoint, this.#root.api), response = await this.#fetch(url, {
      method: 'POST', body: form(fields), signal, redirect: 'error', credentials: 'omit', mode: 'same-origin', cache: 'no-store',
      referrerPolicy: 'no-referrer', headers: { Authorization: `Bearer ${this.#token}`, Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' },
    });
    try {
      signal.throwIfAborted();
      if (response.redirected || (response.url && response.url !== url.href)) fail('History redirect refused.');
      if (response.status !== 200) throw httpError(response.status);
      check();
      if (!/^application\/json(?:\s*;|$)/i.test(response.headers.get('Content-Type') ?? '')) fail('History requires a JSON response.');
      const body = await readBytes(response, signal, maximum, check); check();
      return json(body);
    // Stream cleanup can return a non-settling promise. It must not hide a
    // refusal or keep a cancelled read alive beyond the owned deadline.
    } finally { if (response.body && !response.body.locked) void response.body.cancel().catch(() => {}); }
  }
  #base() {
    if (!this.#selection) fail('Open a reference before investigating its history.');
    return copy(this.#selection);
  }
  #fields(selection) {
    return { ...referenceField('ref', selection.ref), object_format: selection.object_format, expected_head: selection.head, expected_commit: selection.tip };
  }
  #rememberLog(page) {
    this.#changeReport = null;
    this.#logCommits = new Map(page.commits.map(({ id, tree, parents }) => [id, { id, tree, parents }]));
    if (page.first_parent && page.path_hex === undefined && page.message_contains_hex === undefined && page.nextCursor !== null) {
      this.#firstParentPrefixes.set(page.visitedCommits, { next: page.commits.at(-1).parents[0],
        metadataBytes: page.metadataBytes, visitedParentEdges: page.visitedParentEdges });
    }
  }
  async open(ref, algorithm, options = {}) {
    this.#changeReport = null;
    this.#logCommits.clear();
    this.#firstParentPrefixes.clear();
    this.#selection = null; this.#comparison = null; this.#beforePin = null;
    return this.#run(async (signal, check) => {
      keys(options, ['first_parent', 'limit', 'path_hex', 'message_contains_hex', 'scan_limit']);
      if ((Object.hasOwn(options, 'path_hex') || Object.hasOwn(options, 'message_contains_hex')) && options.first_parent !== true) fail('Opening with a filter requires explicit first-parent history.');
      const request = { ref: fullRef(ref), object_format: format(algorithm) }, query = logOptions(options);
      const raw = await this.#request('log', { ...referenceField('ref', request.ref), object_format: request.object_format, ...logFields(query) }, signal, check); check();
      const page = await historyPage(query)(raw, request, null, query, this.#crypto, check); check();
      if (this.#scope && Object.keys(page.selection.scope).some(key => page.selection.scope[key] !== this.#scope[key])) fail('Repository incarnation changed. Reconnect explicitly.');
      return page;
    }, page => {
      this.#scope = page.selection.scope; this.#selection = page.selection; this.#rememberLog(page);
    });
  }
  async log(options = {}) {
    const selection = this.#base(), query = logOptions(options);
    return this.#run(async (signal, check) => {
      let prefix = null;
      if (query.first_parent && query.cursor !== null) {
        if (query.message_contains_hex !== undefined) await firstParentMessageCursor(query.cursor, selection, query.message_contains_hex, this.#crypto);
        else if (query.path_hex !== undefined) firstParentPathCursor(query.cursor, selection, query.path_hex);
        else {
          prefix = this.#firstParentPrefixes.get(firstParentCursor(query.cursor, selection));
          if (!prefix) fail('Restart first-parent history from the selected tip before using this cursor.');
        }
        check();
      }
      const fields = { ...this.#fields(selection), ...logFields(query) };
      const raw = await this.#request('log', fields, signal, check); check();
      return historyPage(query)(raw, selection, selection, query, this.#crypto, check, prefix);
    }, page => this.#rememberLog(page));
  }
  async commitChanges(commitId, parentId = null) {
    const selection = this.#base(), commit = this.#logCommits.get(oid(commitId, selection.object_format));
    if (!commit) fail('Select a commit from the current history page.');
    const parent = parentId === null ? null : oid(parentId, selection.object_format);
    if (parent === null ? commit.parents.length !== 0 : !commit.parents.includes(parent)) fail('Select a parent recorded in this commit.');
    this.#changeReport = null;
    const parentTree = this.#logCommits.get(parent)?.tree ?? null;
    return this.#run(async (signal, check) => {
      const read = query => this.#historical(selection, query, signal, check);
      const raw = await commitChangeReport(selection, commit, parent, parentTree, read, this.#crypto, check);
      return { raw, changes: raw.changes };
    }, result => { this.#changeReport = result.raw; });
  }
  async commitPatch(commit, parent, path) {
    const report = this.#changeReport;
    if (!report || report.commit !== commit || report.parent !== parent) fail('Select a change from the current commit and parent comparison.');
    const pathHex = bytePath(path), row = report.changes.find(entry => entry.path_hex === pathHex);
    if (!row) fail('Select a path in the current comparison.');
    return this.#run((signal, check) => {
      const read = query => this.#historical(report.selection, query, signal, check);
      return createCommitPatch(report, row, read, this.#crypto, signal, check);
    });
  }
  // The first read selects the before tip at the already-pinned authority head.
  // Later modes/filters keep that tip. Only an explicit reopen clears this pin.
  async compare(beforeRef, options = {}) {
    const selection = this.#base(), query = comparisonQuery(beforeRef, options);
    const retained = this.#beforePin?.hex === referenceHex(query.before_ref) ? this.#beforePin.tip : null;
    if (query.expected_before !== null) query.expected_before = oid(query.expected_before, selection.object_format);
    if (retained !== null && query.expected_before !== null && retained !== query.expected_before) fail('Before-tip pin changed. Reopen explicitly.');
    query.expected_before ??= retained;
    this.#comparison = null;
    return this.#run(async (signal, check) => {
      const fields = { ...referenceField('before_ref', query.before_ref), ...referenceField('after_ref', selection.ref), object_format: selection.object_format,
        expected_head: selection.head, expected_after: selection.tip, mode: query.mode, context_lines: 3,
        path_prefix_hex: query.path_prefixes_hex, ...COMPARISON_LIMITS };
      if (query.expected_before !== null) fields.expected_before = query.expected_before;
      const raw = await this.#request('diff', fields, signal, check); check();
      return comparisonPage(raw, selection, query, check);
    }, result => {
      this.#beforePin = { hex: referenceHex(query.before_ref), tip: result.before };
      this.#comparison = result;
    });
  }
  // File reads use that side's authorized ref, not an arbitrary OID lookup.
  // Merge-base mode reads the base commit while retaining the original ref tip.
  async comparisonFile(side, path, options = {}) {
    const compared = this.#comparison;
    if (!compared || !['before', 'after'].includes(side)) fail('Select a complete reference comparison first.');
    keys(options, ['offset', 'limit']); bytePath(path);
    const entry = compared.entries.find(value => value.path_hex === path), identity = entry?.[side];
    const kinds = { '100644': 'file', '100755': 'executable', '120000': 'symlink' };
    if (!identity || !Object.hasOwn(kinds, identity.mode)) fail('This comparison side has no readable file; directories and gitlinks are not followed.');
    const selection = { ...compared.selection, ref: side === 'before' ? compared.query.before_ref : compared.selection.ref,
      tip: side === 'before' ? compared.before : compared.after };
    const query = { kind: 'blob', commit: side === 'before' ? compared.base : compared.after, path_hex: path,
      offset: integer(options.offset ?? 0, 'comparison byte offset', 0, 16 * 1024 * 1024),
      limit: integer(options.limit ?? 65536, 'comparison file range', 1, HISTORY_LIMITS.blob) };
    return this.#run(async (signal, check) => {
      const result = await this.#historical(selection, query, signal, check); check();
      if (oid(result.source.object_id, selection.object_format) !== identity.object_id || result.source.kind !== kinds[identity.mode] ||
          oid(result.source.root_tree, selection.object_format) !== (side === 'before' ? compared.beforeTree : compared.afterTree)) fail('Historical file differs from its compared entry.');
      return { ...result, comparisonSide: side, comparisonEntry: copy(entry),
        fullBlobVerified: query.offset === 0 && result.source.returned_bytes === result.source.total_bytes };
    });
  }
  async blame(path, options = {}) {
    const selection = this.#base(); keys(options, ['first', 'end']);
    const query = { path_hex: bytePath(path), first: integer(options.first ?? 0, 'first line', 0, HISTORY_LIMITS.lines), end: options.end ?? null };
    if (query.end !== null) integer(query.end, 'end line', query.first, HISTORY_LIMITS.lines);
    return this.#run(async (signal, check) => {
      const fields = { ...this.#fields(selection), path_hex: query.path_hex, line_start: query.first };
      if (query.end !== null) fields.line_end = query.end;
      const raw = await this.#request('blame', fields, signal, check); check();
      return blamePage(raw, selection, query, this.#crypto, check);
    }, result => { this.#blame = result; });
  }
  async historical(kind, commit, path = null, options = {}) {
    const selection = this.#base();
    if (!['tree', 'blob'].includes(kind)) fail('Choose historical tree or blob.');
    keys(options, kind === 'tree' ? ['after', 'limit'] : ['offset', 'limit']);
    const query = { kind, commit: oid(commit, selection.object_format), path_hex: bytePath(path, kind === 'tree'),
      limit: integer(options.limit ?? (kind === 'tree' ? 100 : 65536), 'source page limit', 1, kind === 'tree' ? 1000 : HISTORY_LIMITS.blob) };
    if (kind === 'tree') {
      query.after = bytePath(options.after ?? null, true);
      if (query.after !== null && query.after.match(/../g).includes('2f')) fail('Directory cursor must name one child.');
    } else query.offset = integer(options.offset ?? 0, 'source byte offset', 0, 16 * 1024 * 1024);
    return this.#run((signal, check) => this.#historical(selection, query, signal, check));
  }
  async #historical(selection, query, signal, check, maximum = HISTORY_LIMITS.reply) {
    const fields = { ...referenceField('ref', selection.ref), object_format: selection.object_format, expected_head: selection.head,
      expected_ref_tip: selection.tip, at_commit: query.commit, limit: query.limit };
    if (query.path_hex !== null) fields.path_hex = query.path_hex;
    if (query.kind === 'tree' && query.after !== null) fields.after_hex = query.after;
    if (query.kind === 'blob') fields.offset = query.offset;
    const raw = await this.#request(`historical-${query.kind}`, fields, signal, check, maximum); check();
    return historicalPage(raw, selection, query, this.#crypto, check);
  }
  // Explicit full-file acquisition from an already inspected historical entry.
  // No chunk or local artifact is exposed until the complete Git blob hashes.
  // The preview's object, tree, kind and size are constraints, never authority.
  async downloadHistorical(commit, path, expected) {
    const selection = this.#base(), algorithm = selection.object_format;
    keys(expected, ['object_id', 'root_tree', 'kind', 'total_bytes']);
    const wanted = { object_id: oid(expected.object_id, algorithm), root_tree: oid(expected.root_tree, algorithm),
      kind: expected.kind, total_bytes: integer(expected.total_bytes, 'complete historical file bytes', 0, HISTORICAL_FILE_LIMIT) };
    if (!['file', 'executable', 'symlink'].includes(wanted.kind)) fail('Only historical blob payloads can be downloaded.');
    const query = { kind: 'blob', commit: oid(commit, algorithm), path_hex: bytePath(path) };
    return this.#run(async (signal, check) => {
      const header = utf8.encode(`blob ${wanted.total_bytes}\0`);
      const pageLimit = Math.max(1, Math.ceil(wanted.total_bytes / HISTORY_LIMITS.blob));
      let framed = null, offset = 0, pages = 0, sourceRecord = null, sourceHead = null;
      do {
        check();
        if (++pages > pageLimit) fail('Historical file page bound exceeded.');
        const part = await this.#historical(selection, { ...query, offset, limit: HISTORY_LIMITS.blob }, signal, check,
          2 * HISTORY_LIMITS.blob + 65536);
        check(); const source = part.source;
        if (oid(source.object_id, algorithm) !== wanted.object_id || oid(source.root_tree, algorithm) !== wanted.root_tree ||
            source.kind !== wanted.kind || source.total_bytes !== wanted.total_bytes ||
            (sourceRecord !== null && (source.source_rcr !== sourceRecord || source.source_head !== sourceHead))) {
          fail('Historical file changed its inspected expectation or source record.');
        }
        if (framed === null) {
          sourceRecord = source.source_rcr; sourceHead = source.source_head;
          framed = new Uint8Array(header.length + wanted.total_bytes); framed.set(header);
        }
        const chunk = unhex(source.content_hex, HISTORY_LIMITS.blob);
        framed.set(chunk, header.length + offset); offset += chunk.length;
        if (source.next_offset === null) break;
      } while (offset < wanted.total_bytes);
      if (offset !== wanted.total_bytes || pages !== pageLimit) fail('Historical file acquisition is incomplete.');
      check();
      const actual = hex(new Uint8Array(await this.#crypto.subtle.digest(algorithm === 'sha1' ? 'SHA-1' : 'SHA-256', framed)));
      check();
      if (actual !== wanted.object_id) fail('Complete historical bytes do not match the expected native blob identity.');
      // This local verification record is explicitly distinct from a server
      // receipt. It does not certify path ancestry, authors or branch freshness.
      const raw = { type: 'browser_historical_file_verification', schema_version: 1, read_only: true,
        transaction_created: false, published: false, full_blob_verified: true, ...wanted, pages,
        object_format: algorithm, repository: selection.scope, ...referenceField('ref', selection.ref),
        snapshot_token: selection.head, source_ref_tip: selection.tip, at_commit: query.commit, path_hex: query.path_hex };
      return { selection, query, ...wanted, pages, bytes: framed.slice(header.length), fullBlobVerified: true, raw };
    });
  }
  async origin(index) {
    const blame = this.#blame;
    if (!blame) fail('Select a verified blame range first.');
    integer(index, 'attribution row', 0, blame.lines.length - 1);
    const line = blame.lines[index], query = { kind: 'blob', commit: line.origin_commit, path_hex: blame.query.path_hex,
      offset: line.origin_byte_start, limit: line.origin_byte_end - line.origin_byte_start };
    return this.#run(async (signal, check) => {
      const result = await this.#historical(blame.selection, query, signal, check);
      if (!['file', 'executable'].includes(result.source.kind) ||
          oid(result.source.object_id, blame.selection.object_format) !== line.origin_blob || result.source.content_hex !== line.content_hex) fail('Historical origin does not reproduce the attributed bytes.');
      return { ...result, attribution: copy(line), originBytesVerified: true };
    });
  }
}
