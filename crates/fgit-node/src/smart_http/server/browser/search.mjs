// Same-snapshot search and independently hash-checked source navigation. Tokens,
// queries and source bytes are ephemeral; there is no mutation/recovery surface.
import { Transport, copy, fail, hex, integer, keys } from './pulls-core.mjs';
import { filePageRequest, filePage, query, searchCommand, searchReply, selection, verifyFile } from './search-data.mjs';

import { indexCommand, indexQuery, indexReply, verifyIndexedFile, symbolCommand, symbolQuery, symbolReply, initialCommand, initialQuery, initialReply } from './search-index.mjs';

import { rankedSelection, splitContextQuery, contextCommand, joinInitialContext } from './search-context.mjs';
import { packetCertificateBytes } from './search-context-packet.mjs';
import { UNICODE_WORDS, checkSymbolBytes, unicodeTableDigest, verifyContextFiles } from './search-context-verify.mjs';
import { acquireContextMembership } from './search-context-membership.mjs';
import { acquireContextPackage } from './search-context-package.mjs';

// Compare the original native Initial receipt without depending on JSON key
// order. Arrays remain ordered. Iteration bounds avoid recursive stack growth
// from a malformed peer; the transport separately bounds total response bytes.
function sameInitial(left, right, check) {
  const pending = [[left, right]];
  let visited = 0;
  while (pending.length) {
    if (++visited > 500_000) fail('Progressive Initial comparison exceeds its work limit.');
    if ((visited & 1023) === 0) check();
    const [a, b] = pending.pop();
    if (a === b) continue;
    if (!a || !b || typeof a !== 'object' || typeof b !== 'object' ||
        Array.isArray(a) !== Array.isArray(b)) return false;
    const names = Object.keys(a), other = Object.keys(b);
    if (names.length !== other.length || (Array.isArray(a) && a.length !== b.length)) return false;
    if (visited + pending.length + names.length > 500_000) fail('Progressive Initial comparison exceeds its work limit.');
    for (const name of names) {
      if (!Object.hasOwn(b, name)) return false;
      pending.push([a[name], b[name]]);
    }
  }
  check();
  return true;
}

export class CodeSearch {
  #unicodeChecked = false;
  #transport; #selection = null; #scope = null; #pin = null; #result = null; #generation = 0; #timeout; #indexMinimum = null; #symbolMinimum = null;
  constructor(options) {
    this.#timeout = integer(options.timeoutMs ?? 30_000, 'operation timeout', 1, 300_000);
    this.#transport = new Transport({ ...options, pageSuffix: '/ui/search/' });
  }
  get connected() { return this.#selection !== null && this.#transport.connected; }
  get canContinueIndexed() { return this.#result?.query.mode === 'indexed' && this.#result.nextAfter !== null; }
  get state() { return copy({ connected: this.connected, selection: this.#selection, scope: this.#scope, pin: this.#pin, result: this.#result, indexMinimum: this.#indexMinimum, symbolMinimum: this.#symbolMinimum }); }
  async connect(token, reference, algorithm) {
    this.disconnect();
    const selected = selection(reference, algorithm), generation = this.#generation;
    await this.#transport.connect(token);
    if (generation !== this.#generation) fail('Connection superseded.');
    this.#selection = selected;
  }
  disconnect() {
    this.#generation += 1; this.#transport.disconnect();
    this.#selection = null; this.#scope = null; this.#pin = null; this.#result = null; this.#indexMinimum = null; this.#symbolMinimum = null;
  }
  cancel() {
    // Before the reference is installed, connect may still be awaiting its
    // fingerprint. Invalidate that transport epoch as well as the read.
    if (this.#selection === null) { this.disconnect(); return; }
    this.#generation += 1; this.#transport.cancelReads();
    // A superseded live stream must not leave its early answer installed.
    if (this.#result?.progressive?.phase === 'Initial') this.#result = null;
  }
  discardResults() { this.cancel(); this.#result = null; }
  refreshSnapshot() { this.discardResults(); this.#pin = null; } // Keep the repository/incarnation binding.
  #install(result) {
    if (result.query.mode === 'indexed') this.#indexMinimum = result.selectedIndex;
    if (result.query.mode === 'symbols') this.#symbolMinimum = result.index;
    if (result.query.mode === 'initial') {
      this.#indexMinimum = result.lexicalCheckpoint;
      if (result.symbols.state === 'available') this.#symbolMinimum = result.symbols.result.index;
    }
    this.#scope = result.scope; this.#pin = result.pin; this.#result = result;
  }
  async #run(action, { search = false, continuation = false } = {}) {
    if (!this.connected || !this.#selection) fail('Connect a read-scoped token and reference first.');
    this.cancel();
    const generation = this.#generation, epoch = this.#transport.epoch;
    const deadline = performance.now() + this.#timeout;
    let expired = false;
    const check = () => {
      if (expired || performance.now() >= deadline) { expired = true; fail('Search operation exceeded its total time limit.'); }
      if (generation !== this.#generation || epoch !== this.#transport.epoch || !this.connected) fail('Read superseded or disconnected.');
    };
    const timer = setTimeout(() => { expired = true; if (generation === this.#generation) this.#transport.cancelReads(); }, this.#timeout);
    try {
      const result = await action(check);
      check();
      if (!search && !continuation) return result;
      // Copying a large result is part of this operation. Until it succeeds,
      // neither the page nor its observed generation can become current.
      const output = copy(result);
      check();
      this.#install(result);
      return output;
    } catch (error) {
      // A transport interruption can arrive after the deadline but before
      // the timer runs. Decide once, before retiring a continuation. A real
      // server refusal or invalid page still carries its own outcome.
      // A 409 is known at the headers even if the timer interrupted its
      // optional diagnostic. Retrying the old cursor would reuse stale state.
      const timedOut = error?.status === undefined && (expired || error?.name === 'TimeoutError' ||
        (error?.name === 'AbortError' && performance.now() >= deadline));
      if (generation === this.#generation) {
        if (!this.connected) this.disconnect();
        else if (search && this.#result?.progressive?.phase === 'Initial') {
          this.#result = { ...this.#result, progressive: { phase: 'Incomplete' } };
        } else if (continuation && !timedOut && error?.status !== 429 && error?.status !== 503) {
          // A rejected page, including stale or inconsistent provenance,
          // invalidates the cursor. Only this operation can retire it.
          this.#result = null;
        }
      }
      if (timedOut) fail('Search operation exceeded its total time limit.');
      throw error;
    } finally { clearTimeout(timer); }
  }
  async search(input, options = {}) {
    this.discardResults();
    keys(options, ['progressive', 'onInitial']);
    const progressive = options.progressive === undefined ? false : options.progressive, onInitial = options.onInitial ?? null;
    if (typeof progressive !== 'boolean' || (onInitial !== null && typeof onInitial !== 'function') ||
        (!progressive && onInitial !== null)) fail('Invalid progressive search options.');
    const hydration = splitContextQuery(input); input = hydration.input;
    const q = input?.mode === 'indexed' ? indexQuery(input) : input?.mode === 'symbols' ? symbolQuery(input) : input?.mode === 'initial' ? initialQuery(input) : query(input); // Copies caller arrays before the first await.
    if (progressive && (q.mode !== 'initial' || !rankedSelection(hydration.limits?.selection))) {
      fail('Progressive search requires combined search with explicitly ranked source excerpts.');
    }
    return this.#run(async check => {
      // Browsers expose no Unicode version. Compare their actual word and
      // lowercase tables once per client, before transmitting a Unicode query.
      if (q.tokenProfile === UNICODE_WORDS && !this.#unicodeChecked) {
        const digest = await unicodeTableDigest(this.#transport.crypto, check);
        check();
        if (hex(digest) !== '549b0c905f996abd1b247e7b74eb05d2ffc1eb625f82c696a47cde18f8dd2efd') {
          fail('This browser does not match the Unicode 17 index tables.');
        }
        this.#unicodeChecked = true;
      }
      if (progressive) return this.#progressive(q, check, hydration.limits, onInitial);
      if (q.mode === 'indexed') return this.#indexed(q, null, check);
      if (q.mode === 'symbols') return this.#symbols(q, check);
      if (q.mode === 'initial') return this.#initial(q, check, hydration.limits);
      const selected = this.#selection, command = searchCommand(selected, this.#pin, q);
      const response = await this.#transport.request(command.path, { method: 'POST', body: command.body });
      check();
      return searchReply(response.value, selected, q, this.#scope, this.#pin);
    }, { search: true });
  }
  async #indexed(q, previous, check) {
    const selected = this.#selection, minimum = this.#indexMinimum;
    const body = indexCommand(selected, this.#pin, q, previous, minimum);
    const response = await this.#transport.request('source/search-index', { method: 'POST', body });
    check();
    return indexReply(response.value, selected, q, this.#scope, this.#pin, previous, minimum);
  }
  async #symbols(q, check) {
    const selected = this.#selection, minimum = this.#symbolMinimum;
    const body = symbolCommand(selected, this.#pin, q, minimum);
    const response = await this.#transport.request('source/search-symbols-index', { method: 'POST', body });
    check();
    return symbolReply(response.value, selected, q, this.#scope, this.#pin, minimum);
  }
  async #joinContext(reply, validate, context, check) {
    const value = joinInitialContext(reply, validate, context, check);
    if (value.context.packet) {
      const bytes = packetCertificateBytes(reply.refinement.celf_packet, check);
      check();
      const digest = await this.#transport.crypto.subtle.digest('SHA-256', bytes);
      check();
      if (hex(new Uint8Array(digest)) !== value.context.packet.certificate_digest) {
        fail('Invalid source context packet (context_packet_certificate_changed).');
      }
    }
    return value;
  }
  async #initial(q, check, context = null) {
    const selected = this.#selection, minimum = { lexical: this.#indexMinimum, symbols: this.#symbolMinimum };
    const body = initialCommand(selected, this.#pin, q, minimum);
    const response = await this.#transport.request(context ? 'source/context-initial' : 'source/search-initial',
      { method: 'POST', body: context ? contextCommand(body, context) : body });
    check();
    const validate = value => initialReply(value, selected, q, this.#scope, this.#pin, minimum, check);
    return context ? this.#joinContext(response.value, validate, context, check) : validate(response.value);
  }
  async #progressive(q, check, context, onInitial) {
    const selected = this.#selection, minimum = { lexical: this.#indexMinimum, symbols: this.#symbolMinimum };
    const body = contextCommand(initialCommand(selected, this.#pin, q, minimum), context);
    let initial = null, original = null, terminal = null;
    await this.#transport.request('source/search-progressive', {
      method: 'POST', body, onRecord: async (row, index) => {
        check();
        if (index === 0) {
          keys(row, ['phase', 'answer']);
          if (row.phase !== 'Initial' || !Object.hasOwn(row, 'answer') || initial !== null) fail('Progressive search must begin with one Initial record.');
          original = copy(row.answer);
          const value = initialReply(original, selected, q, this.#scope, this.#pin, minimum, check);
          check();
          initial = { ...value, progressive: { phase: 'Initial' } };
          const early = onInitial === null ? null : copy(initial);
          check();
          this.#install(initial);
          if (onInitial !== null) { await onInitial(early); check(); }
        } else if (index === 1 && initial !== null && terminal === null) {
          if (row?.phase === 'Refined') {
            keys(row, ['phase', 'answer']);
            if (!Object.hasOwn(row, 'answer')) fail('Progressive refinement has no answer.');
            const value = await this.#joinContext(row.answer, raw => {
              if (!sameInitial(raw, original, check)) fail('Progressive refinement changed its original Initial receipt.');
              return initialReply(raw, selected, q, initial.scope, initial.pin, minimum, check);
            }, context, check);
            terminal = { ...value, progressive: { phase: 'Refined' } };
          } else {
            keys(row, ['phase', 'code']);
            if (row.phase !== 'RefinementFailed' || typeof row.code !== 'string' ||
                !/^[a-z][a-z0-9_]{0,95}$/.test(row.code)) fail('Invalid progressive refinement refusal.');
            terminal = { ...initial, progressive: { phase: 'RefinementFailed', code: row.code } };
          }
        } else fail('Unexpected progressive search record.');
        check();
      },
    });
    check();
    if (!initial || !terminal) fail('Progressive search ended without both records.');
    // The terminal stays private until Transport verifies EOF, record count,
    // byte framing and cancellation. A trailing record cannot publish context.
    return terminal;
  }
  // Explicit second read: verify every hydrated file, not just the clicked hit.
  // One operation owns every page, hash and witness check; no pin is refreshed.
  async verifyContext(limits = {}) {
    const combined = this.#result;
    if (!combined?.context || combined.query.mode !== 'initial') fail('Load source context before verifying it.');
    return this.#run(async check => {
      const selected = this.#selection;
      return verifyContextFiles(combined, (file, charge) =>
        this.#readFile(selected, combined, file, check, file.sourceBytes, charge),
      this.#transport.crypto, check, limits);
    });
  }
  // Independent commit consent, not the server-reported pin as a trust root.
  // Metadata verification deliberately remains separate from full-blob checks.
  async verifyContextMembership(independentCommit, limits = {}) {
    const combined = this.#result, selected = this.#selection;
    if (!combined?.context || combined.query.mode !== 'initial') fail('Load source context before checking membership.');
    return this.#run(check => acquireContextMembership(combined, selected.reference, independentCommit,
      (path, options) => this.#transport.request(path, options), this.#transport.crypto, check, limits));
  }
  // A portable package owns both membership evidence and complete blob bodies.
  // Never derive the independent root from the response or refresh this selection.
  async acquireContextPackage(independentCommit, limits = {}) {
    const combined = this.#result, selected = this.#selection;
    if (!combined?.context || combined.query.mode !== 'initial') fail('Load source context before packaging it.');
    return this.#run(check => acquireContextPackage(combined, selected.reference, independentCommit,
      (path, options) => this.#transport.request(path, options), this.#transport.crypto, check, limits));
  }
  async openInitial(channel, hitIndex) {
    const combined = this.#result;
    if (!combined || combined.query.mode !== 'initial' || !['content', 'path', 'symbols'].includes(channel)) fail('Select a combined search result channel.');
    if (combined.progressive?.phase === 'Initial') fail('Wait for progressive search to finish before opening a file.');
    const child = channel === 'symbols' ? combined.symbols.result : combined[channel];
    if (!child) fail('The selected combined channel is unavailable.');
    integer(hitIndex, 'combined result hit', 0, child.hits.length - 1);
    const hit = child.hits[hitIndex], lexical = channel !== 'symbols';
    const result = { ...child, pin: combined.pin, query: { ...child.query, maxFileBytes: combined.query.maxFileBytes } };
    if (lexical && hit.contentBytes > result.query.maxFileBytes) fail('Indexed file exceeds the selected navigation byte limit.');
    return this.#run(async check => {
      const selected = this.#selection;
      const file = await this.#readFile(selected, result, hit, check, hit.contentBytes ?? null);
      if (!lexical) checkSymbolBytes(result, [{ pathHex: hit.pathHex, sourceBytes: file.bytes.length }]);
      const verified = lexical
        ? await verifyIndexedFile(file.bytes, hit, result.query, selected.format, this.#transport.crypto, check)
        : await verifyFile(file.bytes, hit, result.query, 0, selected.format, this.#transport.crypto, check);
      check();
      return { hit: copy(hit), query: copy(result.query), scope: copy(result.scope), pin: copy(result.pin),
        ...(combined.initialSources ? { initialSources: copy(combined.initialSources) } : {}),
        initialChannel: channel, generationVector: copy(combined.vector), ...file, ...verified };
    });
  }
  async openSymbol(hitIndex) {
    const result = this.#result;
    if (!result || result.query.mode !== 'symbols') fail('Run a successful declaration search first.');
    integer(hitIndex, 'declaration hit', 0, result.hits.length - 1);
    const hit = result.hits[hitIndex];
    return this.#run(async check => {
      const file = await this.#readFile(this.#selection, result, hit, check);
      checkSymbolBytes(result, [{ pathHex: hit.pathHex, sourceBytes: file.bytes.length }]);
      const verified = await verifyFile(file.bytes, hit, result.query, 0, this.#selection.format, this.#transport.crypto, check);
      check();
      return { hit: copy(hit), query: copy(result.query), scope: copy(result.scope), pin: copy(result.pin), ...file, ...verified };
    });
  }
  async nextIndexed() {
    const previous = this.#result;
    if (!this.canContinueIndexed) fail('No indexed continuation remains.');
    // Reuse the saved normalized query, original source and index. No form input
    // can refresh its leases or turn a continuation into an unrelated query.
    return this.#run(check => this.#indexed(previous.query, previous, check), { continuation: true });
  }
  async openIndexed(hitIndex) {
    const result = this.#result;
    if (!result || result.query.mode !== 'indexed') fail('Run a successful indexed search first.');
    integer(hitIndex, 'indexed hit', 0, result.hits.length - 1);
    const hit = result.hits[hitIndex];
    if (hit.contentBytes > result.query.maxFileBytes) fail('Indexed file exceeds the selected navigation byte limit.');
    return this.#run(async check => {
      const selected = this.#selection;
      const file = await this.#readFile(selected, result, hit, check, hit.contentBytes);
      const verified = await verifyIndexedFile(file.bytes, hit, result.query, selected.format, this.#transport.crypto, check);
      check();
      return { hit: copy(hit), query: copy(result.query), scope: copy(result.scope), pin: copy(result.pin), ...file, ...verified };
    });
  }
  async #readFile(selected, result, hit, check, total = null, charge = () => {}) {
    let bytes = null, offset = 0, kind = null;
    do {
      check();
      charge();
      const size = bytes?.length ?? total;
      const response = await this.#transport.request('source/blob', filePageRequest(selected, result.pin, hit, offset, size));
      check();
      const page = filePage(response.value, selected, result, hit, offset, size);
      if (bytes === null) { bytes = new Uint8Array(page.total); kind = page.kind; }
      if (page.kind !== kind) fail('File mode changed between pages.');
      bytes.set(page.bytes, offset); offset = page.next;
    } while (offset !== null);
    return { bytes, kind };
  }
  async openMatch(groupIndex, matchIndex) {
    const result = this.#result;
    if (!result || !['literal', 'batch', 'regex'].includes(result.query.mode)) fail('Run a successful literal or regex search first.');
    integer(groupIndex, 'query index', 0, result.groups.length - 1);
    const group = result.groups[groupIndex];
    integer(matchIndex, 'match index', 0, group.matches.length - 1);
    const hit = group.matches[matchIndex];
    return this.#run(async check => {
      const selected = this.#selection;
      const { bytes, kind } = await this.#readFile(selected, result, hit, check);
      const verified = await verifyFile(bytes, hit, result.query, groupIndex, selected.format, this.#transport.crypto, check);
      check();
      return { hit: copy(hit), scope: copy(result.scope), pin: copy(result.pin), bytes, kind, ...verified };
    });
  }
}
