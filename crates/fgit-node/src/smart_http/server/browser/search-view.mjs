// DOM-only read interface. Repository bytes never become markup or navigation URLs.
import { CodeSearch } from './search.mjs';
import { byteInput } from './search-data.mjs';
import { CURRENT_INDEX_SOURCE, sourceMode } from './search-current.mjs';
import { rankedSelection, mountContextControls, readContextQuery, renderSourceContext } from './search-context.mjs';
import { mountContextVerification, UNICODE_WORDS } from './search-context-verify.mjs';
import { mountContextMembership } from './search-context-membership.mjs';
import { mountContextPackage } from './search-context-package-view.mjs';
import { decimal, fail, unhex } from './pulls-core.mjs';

const rankedMode = mode => ['ranked-content', 'ranked-path'].includes(mode);
const indexedMode = mode => ['indexed-content', 'indexed-path'].includes(mode) || rankedMode(mode);
const PREVIEW_BYTES = 4096, PAGE_MATCHES = 50;
export function display(bytes, multiline = false) {
  try {
    const value = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    return value.replace(/[\\\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/gu, ch => {
      if (multiline && ch === '\n') return ch;
      if (ch === '\\') return '\\\\';
      return `\\u{${ch.codePointAt(0).toString(16)}}`;
    });
  } catch {
    return Array.from(bytes, b => b >= 32 && b <= 126 && b !== 92 ? String.fromCharCode(b) : `\\x${b.toString(16).padStart(2, '0')}`).join('');
  }
}
const safe = value => display(new TextEncoder().encode(String(value)));
export function preview(bytes, hit) {
  const start = Math.max(0, hit.offset - 160);
  const end = Math.min(bytes.length, start + PREVIEW_BYTES, hit.offset + hit.length + 160);
  const matchEnd = Math.min(end, hit.offset + hit.length);
  return { start, end, truncated: matchEnd < hit.offset + hit.length,
    before: display(bytes.subarray(start, hit.offset), true),
    matched: hit.length === 0 ? '▏' : display(bytes.subarray(hit.offset, matchEnd), true),
    after: display(bytes.subarray(matchEnd, end), true) };
}
function lines(value, maximum) {
  if (value.length > 128 * 8193) fail('Input exceeds the browser form limit.');
  const result = value.replace(/\r?\n$/u, '').split(/\r?\n/u);
  if (result.length > maximum) fail('Too many input lines.');
  return result;
}
export function readQuery(document) {
  const value = id => document.getElementById(id).value;
  const mode = value('mode'), encoding = value('encoding');
  const raw = value('query'), prefixes = value('prefixes');
  const profile = document.getElementById('index-token-profile')?.value ?? 'ascii-word-postings-v1';
  const lexical = profile === 'ascii-word-postings-v1' ? {} : { tokenProfile: profile };
  if (mode === 'initial') return {
    ...(document.getElementById('initial-revalidate')?.checked ? { indexSource: CURRENT_INDEX_SOURCE } : {}),
    ...readContextQuery(document), ...lexical, mode, termsHex: lines(raw, 32).map(line => byteInput(line, encoding, 128)),
    prefixesHex: prefixes === '' ? [] : lines(prefixes, 128).map(line => byteInput(line, value('prefix-encoding'), 4096)),
    symbol: value('initial-symbol-name') === '' ? null : {
      nameHex: byteInput(value('initial-symbol-name'), encoding, 128), match: value('symbol-match'),
      kinds: value('symbol-kind') === 'all' ? [] : [value('symbol-kind')], policy: value('initial-symbol-policy'),
    },
    maxMatches: decimal(value('max-matches'), 'combined per-channel limit', 1),
    maxFileBytes: decimal(value('max-file-bytes'), 'navigation file bytes', 1),
    maxWork: decimal(value('index-work'), 'combined query work', 1),
    maxPayloadBytes: decimal(value('index-payload'), 'combined payload bytes', 1),
    maxResultBytes: decimal(value('initial-result-bytes'), 'combined retained result bytes', 1),
  };
  const indexMode = rankedMode(mode) ? 'revalidated' : indexedMode(mode) || mode === 'symbols' ? sourceMode(document.getElementById('index-source-mode')?.value) : 'exact';
  if (mode === 'symbols') return {
    ...(indexMode === 'revalidated' ? { sourceMode: indexMode } : {}),
    mode, nameHex: byteInput(raw, encoding, 128), match: value('symbol-match'),
    kinds: value('symbol-kind') === 'all' ? [] : [value('symbol-kind')],
    prefixesHex: prefixes === '' ? [] : lines(prefixes, 128).map(line => byteInput(line, value('prefix-encoding'), 4096)),
    maxMatches: decimal(value('max-matches'), 'declaration result limit', 1),
    maxFileBytes: decimal(value('max-file-bytes'), 'declaration file bytes', 1),
    maxBytes: decimal(value('max-bytes'), 'referenced declaration source bytes', 1),
    maxWork: decimal(value('index-work'), 'declaration query work', 1),
  };
  if (indexedMode(mode)) return {
    ...(indexMode === 'revalidated' ? { sourceMode: indexMode } : {}),
    ...lexical, mode: 'indexed', ...(rankedMode(mode) ? { ranked: true } : {}), channel: mode.endsWith('-path') ? 'path' : 'content',
    termsHex: lines(raw, 32).map(line => byteInput(line, encoding, 128)),
    prefixesHex: prefixes === '' ? [] : lines(prefixes, 128).map(line => byteInput(line, value('prefix-encoding'), 4096)),
    maxMatches: decimal(value('max-matches'), 'indexed page size', 1),
    maxFileBytes: decimal(value('max-file-bytes'), 'navigation file bytes', 1),
    maxWork: decimal(value('index-work'), 'indexed work limit', 1),
    maxPayloadBytes: decimal(value('index-payload'), 'indexed payload bytes', 1),
  };
  const input = { mode, case: value('case'), prefixesHex: prefixes === '' ? [] : lines(prefixes, 128)
    .map(line => byteInput(line, value('prefix-encoding'), 4096)),
    maxMatches: decimal(value('max-matches'), 'match limit', 1),
    maxFileBytes: decimal(value('max-file-bytes'), 'file byte limit', 1),
    maxBytes: decimal(value('max-bytes'), 'source byte limit', 1) };
  if (mode === 'regex') {
    input.patternHex = byteInput(raw, encoding, 256);
    input.maxSteps = decimal(value('max-steps'), 'VM work limit', 1);
  } else input.needlesHex = (mode === 'batch' ? lines(raw, 32) : [raw]).map(line => byteInput(line, encoding, 256));
  return input;
}
export function mount(document, location, options = {}) {
  const { urlApi = globalThis.URL, ...clientOptions } = options;
  const client = new CodeSearch({ ...clientOptions, href: location.href });
  const get = id => document.getElementById(id);
  const element = (tag, text = '') => { const el = document.createElement(tag); el.textContent = text; return el; };
  const button = (label, action) => { const el = element('button', label); el.type = 'button'; el.addEventListener('click', action); return el; };
  const contextControls = mountContextControls(document, get('initial-controls'), () => invalidate());
  let contextView = null, contextVerification = null, contextMembership = null, contextPackage = null;
  let work = 0, resultVersion = 0, busy = false, result = null, verified = null, downloadUrl = null, resultButtons = new Set();
  const status = message => { get('status').textContent = message; };
  function clearFile() {
    verified = null; get('file').replaceChildren();
    if (downloadUrl !== null) { urlApi.revokeObjectURL(downloadUrl); downloadUrl = null; }
  }
  function clearResults() { contextPackage?.dispose(); contextPackage = null; contextMembership?.dispose(); contextMembership = null; contextVerification?.dispose(); contextVerification = null; contextView?.dispose(); contextView = null; resultVersion++; result = null; resultButtons = new Set(); get('results').replaceChildren(); clearFile(); }
  function sync() {
    get('submit-search').disabled = !client.connected || busy;
    get('refresh').disabled = !client.connected || busy;
    get('cancel').disabled = !busy;
    for (const b of resultButtons) b.disabled = !client.connected || busy;
    contextVerification?.sync(); contextMembership?.sync(); contextPackage?.sync();
    const mode = get('mode').value, regex = mode === 'regex', indexed = indexedMode(mode), symbols = mode === 'symbols', combined = mode === 'initial';
    contextControls.sync(combined);
    const progressive = get('progressive-enabled'), progressiveControls = get('progressive-controls');
    const progressiveAllowed = combined && get('context-enabled').checked &&
      rankedSelection(get('context-selection').value);
    if (progressiveControls) progressiveControls.hidden = !progressiveAllowed;
    if (progressive) { progressive.disabled = !progressiveAllowed; if (!progressiveAllowed) progressive.checked = false; }
    const symbolEnabled = symbols || (combined && get('initial-symbol-name').value !== '');
    get('case').disabled = indexed || symbols || combined; get('max-bytes').disabled = indexed || combined;
    get('index-work').disabled = !(indexed || symbols || combined);
    get('symbol-controls').hidden = !(symbols || combined); get('symbol-help').hidden = !symbols;
    get('symbol-match').disabled = !symbolEnabled; get('symbol-kind').disabled = !symbolEnabled;
    get('index-payload').disabled = !(indexed || combined);
    get('initial-controls').hidden = !combined; get('initial-help').hidden = !combined;
    const revalidate = get('initial-revalidate');
    if (revalidate) { revalidate.disabled = !combined; if (!combined) revalidate.checked = false; }
    get('initial-symbol-name').disabled = !combined; get('initial-symbol-policy').disabled = !(combined && symbolEnabled);
    get('initial-result-bytes').disabled = !combined;
    if (get('index-source-mode')) {
      if (rankedMode(mode)) get('index-source-mode').value = 'revalidated';
      get('index-source-mode').disabled = !(indexed || symbols) || rankedMode(mode);
    }
    const profile = get('index-token-profile');
    if (profile) profile.disabled = !(indexed || combined);
    get('index-source-help').hidden = !(indexed || symbols);
    get('index-help').hidden = !indexed; get('max-matches').max = indexed || symbols || combined ? '100' : '4096';
    get('max-steps').disabled = !regex;
    get('regex-help').hidden = !regex;
    get('query-help').textContent = (indexed || combined) && profile?.value === UNICODE_WORDS
      ? 'Enter one whole Unicode word per line, up to 32 words of 128 UTF-8 bytes each. Letters, numbers, marks and underscores stay together. Case is lowered one character at a time without normalization. Choose this only for a Unicode index.' +
        (combined ? ' Content and paths are searched separately. Declaration names remain case-sensitive ASCII.' : rankedMode(mode) ? ' Any query word can match. Results rank by matched words, then word rarity in the selected paths.' : '')
      : combined
      ? 'One whole ASCII word per line (AND), searched separately in content and paths by one native request. Add a separate case-sensitive declaration name below. Query encoding applies to both inputs; up to 100 results per channel.'
      : symbols
      ? 'One case-sensitive ASCII declaration name, up to 128 bytes. Query type to find r#type. Exact or prefix matching and an optional declaration-kind filter; not regex or references/call sites.'
      : rankedMode(mode)
      ? 'One whole ASCII alphanumeric/underscore word per line, up to 32. Any word can match. Results rank by matched words, then word rarity in the selected paths. ASCII case is folded; up to 100 top documents. Uses Current Git source.'
      : indexed
      ? 'One whole ASCII alphanumeric/underscore word per line, up to 32. All words must occur in the selected channel. ASCII case is folded; terms are sorted and deduplicated. Up to 100 documents per page.'
      : get('mode').value === 'batch'
      ? 'One literal per line, up to 32. Order and duplicate queries are preserved. A final separator newline is ignored.'
      : regex ? 'Native byte regex, up to 256 bytes. One leftmost-longest span per physical line, not JavaScript/PCRE semantics.'
        : 'One literal, up to 256 bytes. Use lowercase hex for binary bytes; matches may overlap.';
  }
  function showPin() {
    const state = client.state;
    get('snapshot').textContent = state.pin
      ? `Reference ${safe(state.selection.reference)} · ${state.scope.format}\nRepository ${safe(state.scope.repository)} · incarnation ${safe(state.scope.incarnation)}\nCommit ${state.pin.commit}\nTree ${state.pin.tree}\nSnapshot ${state.pin.head}`
      : client.connected ? 'The next successful search will select the current snapshot.' : '';
    if (state.symbolMinimum) get('snapshot').textContent += `\nRetained symbol checkpoint ${state.symbolMinimum.number}: ${state.symbolMinimum.token}`;
    if (state.indexMinimum) get('snapshot').textContent += `\nRetained index checkpoint ${state.indexMinimum.number}: ${state.indexMinimum.token}`;
  }
  function disconnect(message = 'Disconnected. Token, queries, results and source bytes discarded.') {
    work++; busy = false; client.disconnect(); clearResults(); contextControls.reset();
    if (get('progressive-enabled')) get('progressive-enabled').checked = false;
    if (get('initial-revalidate')) get('initial-revalidate').checked = false;
    get('token').value = ''; get('query').value = ''; get('prefixes').value = ''; get('initial-symbol-name').value = ''; showPin(); sync(); status(message);
  }
  function invalidate() {
    work++; busy = false; client.discardResults(); clearResults(); sync();
    status(client.connected ? 'Query changed. Search again; the existing snapshot remains pinned.' : 'Enter a read-scoped token to begin.');
  }
  function cancel() {
    work++; busy = false; client.cancel();
    if (result?.progressive?.phase === 'Initial') clearResults();
    contextVerification?.invalidate(); contextMembership?.invalidate(); contextPackage?.invalidate();
    clearFile(); sync(); status(client.canContinueIndexed
      ? 'Read canceled. The current page is still available. Choose Next indexed page to continue.'
      : 'Read canceled. No write or retry was attempted.');
  }
  function refresh() {
    work++; busy = false; client.refreshSnapshot(); clearResults(); showPin(); sync();
    status('Snapshot released. The next search selects current state; repository identity must still match.');
  }
  function errorAt(error, id) {
    if (id !== work) return;
    if (!client.connected) { disconnect(`Disconnected: ${safe(error.message)}`); return; }
    busy = false; clearFile();
    if (error.status === 409) { client.discardResults(); clearResults(); }
    const indexed = indexedMode(get('mode').value) || ['symbols', 'initial'].includes(get('mode').value);
    const indexDiagnostic = indexed && error.status === 409 ? {
      source_snapshot_mismatch: 'Combined channels did not select one source snapshot. No joined result was accepted. Release the snapshot explicitly before a new read.',
      index_generation_mismatch: 'Combined channels did not select one coherent generation vector. No partial result or automatic retry was accepted.',
      symbol_index_uninitialized: 'No persisted Rust declaration index exists. Ask the trusted local operator to build it. No scan or build was attempted.',
      symbol_index_stale: get('mode').value === 'symbols'
        ? get('index-source-mode')?.value === 'revalidated'
          ? 'The revalidated declaration index does not match current native source or has conflicting provenance. Ask the operator to reconcile it. No fallback or automatic retry was attempted.'
          : 'The Rust declaration index does not match this exact source snapshot. Choose Current Git source for metadata-only changes, or ask the operator to refresh it. No fallback was attempted.'
        : get('initial-revalidate')?.checked
          ? 'The declaration index could not be revalidated against the current Git source. No fallback was attempted.'
          : 'Combined retrieval requires an exact source snapshot for symbols. Ask the operator to refresh the index or explicitly enable reuse after metadata changes.',
      source_index_uninitialized: 'No persisted source index is initialized. Ask the trusted local operator to build it. No scan or build was attempted by this page.',
      source_index_stale: 'The persisted index does not match the source selection. Release the snapshot explicitly, or ask the trusted local operator to reconcile the index. No scan fallback was attempted.',
      index_checkpoint_unavailable: 'The selected index checkpoint cannot be resolved. The operator must recover it; this page will not fall back to an older index.',
    }[error.code] : null;
    const indexFailure = indexDiagnostic ?? (indexed && error.status === 409
      ? 'Indexed search refused: the source/index changed, no current index exists, or a checkpoint is unavailable. An authorized operator must build or refresh a missing/stale index. Release snapshot only to explicitly select fresh source. No scan fallback or automatic retry was run.'
      : indexed && error.status === 503
        ? 'The persisted index is unavailable or failed verification. No partial result, scan fallback or automatic rebuild was accepted.' : null);
    const message = indexFailure ?? {
      400: 'Native query or request refused. Check the byte encoding, supported syntax and input limits.',
      404: 'Selected repository, reference or path is unavailable. Hidden references are not disclosed.',
      413: 'A source, index, result or VM work limit was exceeded. Narrow the query or path scope, or adjust the bounded limits.',
    }[error.status] ?? error.message;
    sync(); status(error.name === 'AbortError' ? 'Read canceled. No write was attempted.' : safe(message));
  }
  async function connect() {
    const token = get('token').value, reference = get('reference').value, format = get('format').value;
    get('token').value = ''; work++; const id = work;
    busy = true; client.disconnect(); clearResults(); showPin(); sync(); status('Connecting read-only client…');
    try {
      await client.connect(token, reference, format);
      if (id !== work) return;
      busy = false; showPin(); sync(); status('Read token ready. Submit a search to select a repository snapshot.');
    } catch (error) { errorAt(error, id); }
  }
  function renderGroup(group, index, version) {
    const section = element('section'); section.className = 'query-group';
    const label = result.query.mode === 'regex' ? display(unhex(result.query.patternHex)) : display(unhex(group.needleHex));
    section.append(element('h3', `Query ${index + 1}: ${label}`), element('p', group.complete
      ? `Server reports complete: ${group.matches.length} match${group.matches.length === 1 ? '' : 'es'}.`
      : `Limited: ${group.matches.length} matches shown; at least one additional match exists. Narrow the query or raise its bounded limit.`));
    const rows = element('div'), paging = element('nav');
    let pageButtons = []; paging.setAttribute('aria-label', `Query ${index + 1} result pages`);
    function page(at) {
      if (version !== resultVersion) return;
      for (const b of pageButtons) resultButtons.delete(b);
      pageButtons = []; rows.replaceChildren(); paging.replaceChildren();
      const end = Math.min(group.matches.length, at + PAGE_MATCHES);
      for (let i = at; i < end; i++) {
        const hit = group.matches[i], article = element('article'); article.className = 'match';
        const open = button(`${display(unhex(hit.pathHex))} : ${hit.line}:${hit.column}`, () => {
          if (version === resultVersion && !busy) void openMatch(index, i);
        });
        resultButtons.add(open); pageButtons.push(open);
        article.append(open, element('p', `Byte ${hit.offset}, length ${hit.length}${hit.truncated ? ' · excerpt truncates the span' : ''}`),
          element('pre', display(unhex(hit.excerptHex), true)));
        rows.append(article);
      }
      if (!group.matches.length) rows.append(element('p', 'No matching source in the selected scope.'));
      if (at > 0) paging.append(button('Previous results', () => page(Math.max(0, at - PAGE_MATCHES))));
      if (end < group.matches.length) paging.append(button('Next results', () => page(end)));
      if (group.matches.length) paging.append(element('span', ` ${at + 1}–${end} of ${group.matches.length}`));
      sync();
    }
    section.append(rows, paging); page(0); return section;
  }
  function renderSearch(value) {
    const stats = value.stats, region = get('results'), version = resultVersion;
    if (value.query.mode === 'initial') { renderInitial(value, region, version); return; }
    if (value.query.mode === 'symbols') { renderSymbols(value, region, version); return; }
    if (value.query.mode === 'indexed') { renderIndexed(value, region, version); return; }
    region.append(element('h2', `${value.totalMatches} returned matches`),
      element('p', `${stats.filesRead}/${stats.filesSelected} regular files read · ${stats.bytesRead} bytes read · ${stats.bytesSearched} bytes searched · ${stats.nonRegular} symlink/gitlink entries not followed.`));
    if (value.query.mode === 'batch') region.append(element('p', 'One shared source scan. Completion is reported separately for each query.'));
    if (value.query.mode === 'regex') region.append(element('p', `${stats.steps} native VM steps · ${stats.states} program states · ${stats.lines} lines searched.`));
    for (const [index, group] of value.groups.entries()) region.append(renderGroup(group, index, version));
  }
  function progressiveStatus(value) {
    if (value.progressive?.phase === 'Initial') return 'Initial matches received. Loading ranked source excerpts from the same snapshot…';
    if (value.progressive?.phase === 'RefinementFailed') return `Refinement failed (${value.progressive.code}). Initial matches are retained; no excerpts or automatic retry were accepted.`;
    if (value.progressive?.phase === 'Incomplete') return 'Refinement stream incomplete. Validated Initial matches are retained; no excerpts or complete-stream claim were accepted.';
    return value.context?.complete
      ? 'Progressive search complete. Initial matches and ranked source excerpts share the same snapshot.'
      : 'Progressive search complete with limited coverage. Initial matches and ranked excerpts retain their original omissions and limits.';
  }
  function renderInitial(value, region, version) {
    if (value.initialSources) {
      const { current, lexical, symbols } = value.initialSources;
      const position = (name, source) => element('pre', `${name} snapshot ${safe(source.snapshot_token)}\nRCR ${safe(source.source_rcr)}\nForge root ${safe(source.forge_position_root)}`);
      region.append(element('p', 'The server revalidated the same Git commit and tree. File reads use the current snapshot. Original index positions follow.'),
        position('Current source', current), position('Original lexical index', lexical));
      if (symbols) region.append(position('Original declaration index', symbols));
    }
    if (value.progressive) {
      const progress = element('p', progressiveStatus(value)); progress.setAttribute('aria-label', 'Progressive search status'); region.append(progress);
    }
    if (value.context) {
      contextView = renderSourceContext(document, value, { display, urlApi,
        current: () => client.connected && !busy && version === resultVersion && result === value });
      contextVerification = mountContextVerification(document, value, { display, urlApi,
        current: () => client.connected && !busy && version === resultVersion && result === value,
        verify: limits => verifySelectedContext(value, version, limits) });
      contextMembership = mountContextMembership(document, value, { display, urlApi,
        cryptoImpl: clientOptions.cryptoImpl ?? globalThis.crypto, timeoutMs: clientOptions.timeoutMs ?? 30000,
        current: () => client.connected && version === resultVersion && result === value, idle: () => !busy,
        cancelRead: () => client.cancel(),
        acquire: (commit, limits) => client.verifyContextMembership(commit, limits),
        run: action => runMembership(value, version, action) });
      contextPackage = mountContextPackage(document, value, { display, urlApi,
        cryptoImpl: clientOptions.cryptoImpl ?? globalThis.crypto, timeoutMs: clientOptions.timeoutMs ?? 30000,
        current: () => client.connected && version === resultVersion && result === value, idle: () => !busy,
        cancelRead: () => client.cancel(),
        acquire: (commit, limits) => client.acquireContextPackage(commit, limits),
        run: action => runMembership(value, version, action) });
      contextView.element.append(contextVerification.element, contextMembership.element, contextPackage.element);
      region.append(contextView.element); resultButtons.add(contextView.download);
      if (contextView.compare) resultButtons.add(contextView.compare);
    }
    region.append(element('h2', `${value.totalHits} results across combined channels`),
      element('p', 'One native request selected one source snapshot and an exact generation vector. Channels remain separate; duplicate files across channels are not deduplicated or ranked.'),
      element('pre', `Lexical generation ${value.vector.lexical.number}: ${value.vector.lexical.token}\nSymbol generation ${value.vector.symbols ? `${value.vector.symbols.number}: ${value.vector.symbols.token}` : 'not contributed'}`),
      element('p', `${value.stats.retainedBytes}/${value.query.maxResultBytes} retained result bytes · ${value.stats.payloadBytes}/${value.query.maxPayloadBytes} successful-channel payload bytes · ${value.stats.work}/${value.query.maxWork} successful-channel work units. These counters exclude partial work from an unavailable channel.`),
      element('p', value.complete ? 'Native server reports all requested channels available and complete.'
        : 'Combined answer is incomplete: at least one channel is unavailable, truncated or has omitted source files. See each channel below.'),
      element('p', value.progressive || rankedSelection(value.context?.selection)
        ? 'Initial channel matches keep their original order. Ranked excerpts use only these returned hits. There is no combined continuation, scan, rebuild or automatic retry.'
        : 'This Initial response has no combined continuation. Narrow the query or increase its bounded per-channel limit. No scans, rebuilds, ranking, semantic refinement or automatic retries occur.'));
    for (const channel of ['content', 'path']) {
      const section = element('section'); section.setAttribute('aria-label', `Combined ${channel} results`);
      section.append(element('h2', channel === 'content' ? 'Content words' : 'Path words'));
      renderIndexed(value[channel], section, version, index => openInitial(channel, index), false);
      region.append(section);
    }
    const section = element('section'); section.setAttribute('aria-label', 'Combined declaration results');
    section.append(element('h2', 'Rust declarations'));
    if (value.symbols.state === 'available') renderSymbols(value.symbols.result, section, version, index => openInitial('symbols', index));
    else section.append(element('p', value.symbols.state === 'not_requested'
      ? 'Declaration channel not requested. Its retained checkpoint, if any, is unchanged.'
      : `Declaration channel unavailable: ${value.symbols.reason}. This is not an empty successful result. Lexical results remain useful; no fallback or symbol checkpoint reset occurred.`));
    region.append(section);
  }
  function renderSources(value, region) {
    if (value.sources) {
      const { current, indexed, distinct } = value.sources;
      region.append(element('p', distinct
        ? 'Native server revalidated the same commit and tree across changed repository metadata. Original index provenance is retained below.'
        : 'Native server revalidated this index at its original source snapshot.'),
        element('pre', `Current source snapshot ${safe(current.snapshot_token)}\nCurrent RCR ${safe(current.source_rcr)}\nCurrent forge root ${safe(current.forge_position_root)}\nOriginal indexed snapshot ${safe(indexed.snapshot_token)}\nOriginal indexed RCR ${safe(indexed.source_rcr)}\nOriginal indexed forge root ${safe(indexed.forge_position_root)}`),
        element('p', 'File navigation uses the current pinned source. Revalidation is a server claim, not a locally verified authority proof.'));
    }
  }
  function renderSymbols(value, region, version, openHit = openSymbol) {
    const stats = value.stats;
    region.append(element('h2', `${value.hits.length} Rust declarations`),
      element('p', `${value.query.match === 'prefix' ? 'Name prefix' : 'Exact name'}: ${display(unhex(value.query.nameHex))} (case sensitive)`),
      element('pre', `Symbol index ${value.index.number}: ${value.index.token}`),
      element('p', `${stats.declarations} indexed declarations in ${stats.files} Rust files · ${stats.unsupported} unsupported-language files · ${stats.nonRegular} non-regular entries excluded.`),
      element('p', `${stats.tables} tables / ${stats.payloadBytes} payload bytes / ${stats.work} work units. No source blobs were scanned by this query.`),
      element('p', 'Declaration classification and coverage are native-server claims, not compiler resolution. Macro expansion and cfg evaluation are not performed.'),
      element('p', value.complete ? (value.coverageComplete ? 'Native server reports the declaration query complete.'
        : 'All matching declarations in the indexed Rust files are returned; source coverage is incomplete.')
        : 'Limited declaration prefix. Narrow the name, kind or path scope; this endpoint has no continuation cursor.'));
    renderSources(value, region);
    if (!value.coverageComplete) renderOmissions(value.omissions, region, version);
    for (const [index, hit] of value.hits.entries()) {
      const article = element('article'); article.className = 'match';
      const open = button(`${hit.kind} ${hit.rawIdentifier ? 'r#' : ''}${display(unhex(hit.nameHex))} · ${display(unhex(hit.pathHex))} : ${hit.line}:${hit.column}`, () => {
        if (version === resultVersion && !busy) void openHit(index);
      });
      resultButtons.add(open);
      article.append(open, element('p', `Name bytes [${hit.offset}, ${hit.offset + hit.length}) · ${hit.blob}`),
        element('pre', display(unhex(hit.excerptHex), true)));
      region.append(article);
    }
  }
  function renderOmissions(omissions, region, version, lexical = false) {
    const section = element('section'), rows = element('ul'), paging = element('nav');
    section.setAttribute('aria-label', lexical ? 'Omitted indexed files' : 'Omitted Rust files');
    paging.setAttribute('aria-label', 'Omitted file pages');
    const bytes = omissions.reduce((total, entry) => total + entry.sourceBytes, 0);
    section.append(element('h3', `${omissions.length} omitted ${lexical ? '' : 'Rust '}files · ${bytes} source bytes`),
      element('p', lexical
        ? 'Source coverage is incomplete. These whole files exceeded the recorded file byte limit, or alone exceeded one index segment’s distinct-word or encoded-size limit, and contributed no content or path words. Omissions cover the whole recorded corpus, independently of the words or path filter and match pagination.'
        : 'Coverage is incomplete for the recorded Rust corpus. These whole files contributed no declarations. Omissions cover the whole recorded corpus, independently of the name or path filter and match pagination.'),
      element('p', lexical
        ? 'No matching indexed documents does not establish absence in omitted files. The recorded limits describe the index build, independently of this query’s file-navigation limit. Valid indexed results remain usable.'
        : 'No matching declarations does not establish absence in omitted files. A bounded index refresh rescans them; valid results remain usable.'), rows, paging);
    function pageButton(label, at) {
      const control = button(label, () => {
        if (version === resultVersion && !busy) page(at);
      });
      resultButtons.add(control);
      paging.append(control);
    }
    function page(at) {
      // Initial already owns the validated inventory. Only navigation waits for refinement.
      for (const control of paging.children) resultButtons.delete(control);
      rows.replaceChildren(); paging.replaceChildren();
      const end = Math.min(omissions.length, at + PAGE_MATCHES);
      for (let i = at; i < end; i++) {
        const entry = omissions[i], diagnostic = entry.reason === 'declaration_limit'
          ? `byte ${entry.offset} · limit ${entry.limit} declarations`
          : entry.offset !== null ? `byte ${entry.offset}`
          : entry.reason === 'segment_terms' ? `limit ${entry.limit} distinct words in one index segment`
          : entry.reason === 'segment_bytes' ? `limit ${entry.limit} bytes in one index segment` : `limit ${entry.limit} bytes`;
        rows.append(element('li', `${display(unhex(entry.pathHex))} · ${entry.reason.replaceAll('_', ' ')} · ${entry.sourceBytes} bytes · ${diagnostic} · native blob ${entry.blob}`));
      }
      if (at > 0) pageButton('Previous omitted files', Math.max(0, at - PAGE_MATCHES));
      if (end < omissions.length) pageButton('Next omitted files', end);
      paging.append(element('span', ` ${at + 1}–${end} of ${omissions.length} · local display pages; no new server request`));
    }
    region.append(section); page(0);
  }
  function renderIndexed(value, region, version, openHit = openIndexed, allowNext = true) {
    const stats = value.stats, ranking = value.ranking;
    region.append(element('h2', ranking ? `Top ${value.hits.length} of ${ranking.matchedDocuments} matching documents` : `${value.hits.length} indexed documents in this page`),
      element('p', `${value.query.tokenProfile === UNICODE_WORDS ? 'Unicode 17 · ' : ''}${ranking ? 'ANY' : 'AND'} in ${value.query.channel}: ${value.query.termsHex.map(t => display(unhex(t))).join(ranking ? ' OR ' : ' AND ')}`),
      element('pre', `Queried index ${value.index.number}: ${value.index.token}\nObserved index head ${value.selectedIndex.number}: ${value.selectedIndex.token}`),
      element('p', `${stats.documents} indexed regular files · ${stats.sourceBytes} indexed source bytes · ${stats.nonRegular} non-regular entries excluded.`),
      element('p', `This page read ${stats.segments} segments / ${stats.payloadBytes} payload bytes / ${stats.generationBytes} generation bytes and used ${stats.work} native work units. This is not a live source scan.`),
      element('p', ranking ? `The native server scanned ${ranking.scopedDocuments} indexed documents in the selected paths. ${value.complete ? 'All ranked matches are shown.' : 'Top results are limited. Raise the result limit or narrow this query.'}` : value.complete ? (value.coverageComplete ? `Native server reports the query complete; ${value.seen} matching documents visited.`
        : `All matching indexed documents have been returned; ${value.seen} visited. Source coverage is incomplete.`)
        : allowNext ? `${value.seen} matching documents visited; more remain in this exact index. Fetch the next page explicitly.`
          : `${value.seen} matching documents shown; this combined channel is truncated. Narrow the query or increase its per-channel limit.`));
    if (ranking) region.append(element('p', 'More matched query words rank first. Rarer words break ties, followed by raw path order. Rarity uses the scoped indexed corpus, including files with no matching terms.'));
    renderSources(value, region);
    if (!value.coverageComplete) renderOmissions(value.omissions, region, version, true);
    for (const [index, hit] of value.hits.entries()) {
      const article = element('article'); article.className = 'match';
      const open = button(display(unhex(hit.pathHex)), () => {
        if (version === resultVersion && !busy) void openHit(index);
      });
      resultButtons.add(open);
      article.append(open, element('p', `Document ${hit.documentId} · ${hit.contentBytes} bytes · ${hit.blob}`),
        element('p', 'First word positions in ' + value.query.channel + ': ' + hit.spans.map(span =>
          `${display(unhex(value.query.termsHex[span.queryIndex]))} [${span.offset}, ${span.offset + span.length})`).join('; ')));
      if (ranking) article.append(element('p', `${hit.matchedTerms} of ${value.query.termsHex.length} query words · word rarity ${(Number(hit.rarityQ16) / 65536).toFixed(3)}`));
      region.append(article);
    }
    if (allowNext && value.nextAfter !== null) {
      const next = button('Next indexed page', () => { if (version === resultVersion && !busy) void nextIndexed(); });
      resultButtons.add(next); region.append(next);
    }
  }
  function indexedStatus(value) {
    if (value.ranking) return `${value.hits.length} of ${value.ranking.matchedDocuments} ranked matches shown.${value.complete ? ' All matches from indexed files are returned.' : ' Raise the result limit or narrow this query.'}${value.coverageComplete ? '' : ` Source coverage is incomplete: ${value.omissions.length} files omitted.`} Open a document to verify its bytes and matching words.`;
    if (!value.coverageComplete) return `Indexed source coverage is incomplete: ${value.omissions.length} files omitted.${value.complete
      ? ' Matches from indexed files are complete.' : ' More indexed documents remain; use Next indexed page.'}`;
    return value.complete ? 'Indexed query complete according to the native server. Open a document to verify its bytes and word positions.'
      : 'More indexed documents remain; use Next indexed page. The original generation is still pinned.';
  }
  async function nextIndexed() {
    if (busy || result?.query.mode !== 'indexed' || result.nextAfter === null) return;
    work++; const id = work; busy = true; clearFile(); sync(); status('Reading the next page from the original source and index generation…');
    try {
      const value = await client.nextIndexed();
      if (id !== work) return;
      busy = false; clearResults(); result = value; renderSearch(value); showPin(); sync();
      status(indexedStatus(value));
    } catch (error) {
      if (id !== work) return;
      if (!client.canContinueIndexed) clearResults();
      errorAt(error, id);
      if (client.canContinueIndexed) status(get('status').textContent +
        ' The current page is still available. Choose Next indexed page to retry.');
    }
  }
  async function search() {
    work++; const id = work; busy = true; client.discardResults(); clearResults(); sync(); status('Searching the selected repository…');
    try {
      const progressive = get('progressive-enabled')?.checked === true;
      const value = await client.search(readQuery(document), progressive ? { progressive: true, onInitial: initial => {
        if (id !== work) fail('Progressive view superseded.');
        clearResults(); result = initial; renderSearch(initial); showPin(); sync(); status(progressiveStatus(initial));
      } } : {});
      if (id !== work) return;
      busy = false; clearResults(); result = value; renderSearch(value); showPin(); sync();
      status(value.progressive ? progressiveStatus(value) : value.context ? (value.context.complete
        ? 'Source context retrieved at one pinned snapshot. Partial excerpts are server-reported bytes, not independently verified blobs.'
        : 'Source context is incomplete. Hydration omissions and retrieval coverage are labeled separately. No automatic retry was attempted.') : value.query.mode === 'initial' ? (value.complete ? 'Combined query complete according to the native server. Open any channel result to verify file bytes.' : 'Combined answer is incomplete. Unavailable channels, match truncation and omitted files are labeled separately; no fallback or retry was attempted.') : value.query.mode === 'symbols' ? (!value.coverageComplete ? `Declaration source coverage is incomplete: ${value.omissions.length} Rust files omitted.${value.complete ? ' Matching declarations from indexed files are complete.' : ' Matching declarations are also truncated.'}` : value.complete ? 'Declaration query complete according to the native server. Open a result to verify its full name and file bytes.' : 'Declaration results are truncated. Narrow the query; no automatic continuation or scan was attempted.') : value.query.mode === 'indexed' ? indexedStatus(value) : value.groups.every(g => g.complete) ? 'Server scan complete. Open a result to verify its file bytes.' : 'Search returned limited results. See each query’s completion status.');
    } catch (error) {
      if (id === work && client.connected) {
        const retained = client.state.result;
        if (retained?.progressive?.phase === 'Incomplete') {
          busy = false; clearResults(); result = retained; renderSearch(retained); showPin(); sync();
          status(`${progressiveStatus(retained)} ${safe(error.message)}`); return;
        }
      }
      errorAt(error, id);
    }
  }
  function renderFile(value) {
    const hit = value.hit, region = get('file');
    if (value.initialChannel) region.append(element('p', `Opened the ${value.initialChannel} channel from the combined generation vector. File-byte verification does not authenticate the vector or prove search coverage.`));
    if (value.query?.mode === 'indexed') { renderIndexedFile(value, region); downloadControl(value, region); return; }
    if (value.query?.mode === 'symbols' && value.query.sourceMode === 'revalidated') region.append(element('p',
      `File read at current source snapshot ${safe(value.pin.head)} and RCR ${safe(value.pin.rcr)}. The symbol index keeps its original provenance in the results above.`));
    const part = preview(value.bytes, hit);
    region.append(element('h2', display(unhex(hit.pathHex))), element('p', `Native blob verified (${value.scope.format}): ${hit.blob}`),
      element('p', `Full file: ${value.bytes.length} bytes. Line ${hit.line}, byte column ${hit.column}; span [${hit.offset}, ${hit.offset + hit.length}).`),
      element('p', value.symbolNameVerified ? 'Full declaration-name bytes, raw-identifier notation, excerpt and coordinates reproduced. Declaration classification, name resolution and search coverage are not verified here.' : value.literalVerified ? 'Literal bytes, excerpt and coordinates reproduced from the verified file.' : 'Excerpt and coordinates reproduced. Regex selection and completeness are reported by the native server, not re-evaluated here.'),
      element('p', `Escaped byte preview [${part.start}, ${part.end}); control/bidi bytes are escaped.${part.truncated ? ' The match continues beyond this preview.' : ''}${hit.length === 0 ? ' The marker shows a zero-length span.' : ''}`));
    const pre = element('pre'); pre.append(element('span', part.before), element('mark', part.matched), element('span', part.after)); region.append(pre);
    downloadControl(value, region);
  }
  function downloadControl(value, region) {
    const download = button('Download verified file bytes', () => {
      if (verified !== value || busy) return;
      if (downloadUrl !== null) urlApi.revokeObjectURL(downloadUrl);
      downloadUrl = urlApi.createObjectURL(new Blob([value.bytes], { type: 'application/octet-stream' }));
      const anchor = element('a'); anchor.href = downloadUrl; anchor.download = 'snapshot-source.bin'; anchor.rel = 'noopener';
      region.append(anchor); anchor.click(); anchor.remove();
    });
    region.append(download); region.focus();
  }
  function renderIndexedFile(value, region) {
    const hit = value.hit, path = unhex(hit.pathHex);
    region.append(element('h2', display(path)), element('p', `Native blob verified (${value.scope.format}): ${hit.blob}`),
      element('p', `${value.bytes.length} complete file bytes. All reported first whole-word spans reproduced in ${value.channel}.`),
      element('p', 'This verifies the returned file and word positions, not index coverage, authority signatures or other documents.'));
    const bytes = value.channel === 'path' ? path : value.bytes;
    for (const span of hit.spans) {
      const part = preview(bytes, span), pre = element('pre');
      const position = value.contentPositions?.[span.queryIndex];
      region.append(element('h3', `${display(unhex(value.query.termsHex[span.queryIndex]))}: ${value.channel} bytes [${span.offset}, ${span.offset + span.length})${position ? `; line ${position.line}, byte column ${position.column}` : ''}`));
      pre.append(element('span', part.before), element('mark', part.matched), element('span', part.after)); region.append(pre);
    }
    if (value.channel === 'path') {
      region.append(element('p', `Content preview [0, ${Math.min(value.bytes.length, PREVIEW_BYTES)}). Path terms are not content matches.`),
        element('pre', display(value.bytes.subarray(0, PREVIEW_BYTES), true)));
    }
  }
  async function runMembership(expected, version, action) {
    if (busy || result !== expected || version !== resultVersion) fail('The selected context changed.');
    work++; const id = work; busy = true; clearFile(); sync();
    const check = () => {
      if (id !== work || version !== resultVersion || result !== expected || !client.connected) fail('Membership operation superseded.');
    };
    try { const answer = await action(check); check(); return answer; }
    catch (error) { errorAt(error, id); throw error; }
    finally { if (id === work) { busy = false; sync(); } }
  }
  async function verifySelectedContext(expected, version, limits) {
    if (busy || result !== expected || version !== resultVersion) fail('The selected context changed.');
    work++; const id = work; busy = true; clearFile(); sync();
    status('Reading and verifying all selected context files at the original snapshot…');
    try {
      const receipt = await client.verifyContext(limits);
      if (id !== work || version !== resultVersion || result !== expected) fail('Context verification superseded.');
      busy = false; sync(); status('Complete selected context verified against its native blob identities. Repository authority and coverage remain unverified.');
      return receipt;
    } catch (error) { errorAt(error, id); throw error; }
    finally { if (id === work) { busy = false; sync(); } }
  }
  async function openInitial(channel, index) {
    if (!result || result.query.mode !== 'initial' || busy) return;
    work++; const id = work; busy = true; clearFile(); sync(); status('Reading the combined result at its pinned source and verifying file bytes…');
    try {
      const value = await client.openInitial(channel, index);
      if (id !== work) return;
      busy = false; verified = value; renderFile(value); sync();
      status('Native blob and returned match bytes verified. Combined coverage, declaration classification and authority remain server claims.');
    } catch (error) { errorAt(error, id); }
  }
  async function openSymbol(index) {
    if (!result || result.query.mode !== 'symbols' || busy) return;
    work++; const id = work; busy = true; clearFile(); sync(); status('Reading the pinned complete file and verifying declaration-name bytes…');
    try {
      const value = await client.openSymbol(index);
      if (id !== work) return;
      busy = false; verified = value; renderFile(value); sync(); status('Native blob, full declaration name and coordinates verified. Declaration classification and search coverage remain server claims.');
    } catch (error) { errorAt(error, id); }
  }
  async function openIndexed(index) {
    if (!result || result.query.mode !== 'indexed' || busy) return;
    work++; const id = work; busy = true; clearFile(); sync(); status('Reading the pinned complete file and reproducing indexed whole-word positions…');
    try {
      const value = await client.openIndexed(index);
      if (id !== work) return;
      busy = false; verified = value; renderFile(value); sync(); status('Native blob bytes and all indexed first-word spans verified. Index coverage remains a server claim.');
    } catch (error) { errorAt(error, id); }
  }
  async function openMatch(group, index) {
    if (!result) return;
    work++; const id = work; busy = true; clearFile(); sync(); status('Reading pinned file pages and checking its complete native blob identity…');
    try {
      const value = await client.openMatch(group, index);
      if (id !== work) return;
      busy = false; verified = value; renderFile(value); sync(); status('File bytes and search coordinates verified against the returned native blob identity.');
    } catch (error) { errorAt(error, id); }
  }
  for (const [id, action] of [['connection', connect], ['search-form', search]]) get(id).addEventListener('submit', event => { event.preventDefault(); void action(); });
  get('disconnect').addEventListener('click', () => disconnect());
  get('cancel').addEventListener('click', cancel); get('refresh').addEventListener('click', refresh);
  for (const id of ['mode', 'encoding', 'case', 'query', 'prefixes', 'prefix-encoding', 'max-matches', 'max-file-bytes', 'max-bytes', 'max-steps', 'index-work', 'index-payload', 'symbol-match', 'symbol-kind', 'initial-symbol-name', 'initial-symbol-policy', 'initial-result-bytes']) {
    get(id).addEventListener('input', invalidate); get(id).addEventListener('change', invalidate);
  }
  for (const event of ['input', 'change']) {
    get('index-source-mode')?.addEventListener(event, invalidate);
    get('index-token-profile')?.addEventListener(event, invalidate);
    get('initial-revalidate')?.addEventListener(event, invalidate);
    get('progressive-enabled')?.addEventListener(event, invalidate);
  }
  const connectionChanged = () => {
    work++; busy = false; client.disconnect(); clearResults(); showPin(); sync(); status('Connection settings changed. Connect explicitly before searching.');
  };
  for (const id of ['reference', 'format', 'token']) {
    get(id).addEventListener('input', connectionChanged); get(id).addEventListener('change', connectionChanged);
  }
  document.defaultView?.addEventListener('pagehide', () => disconnect());
  sync();
  return { connect, search, openMatch, openSymbol, openIndexed, openInitial, nextIndexed, cancel, refresh, disconnect };
}
if (typeof document !== 'undefined') mount(document, globalThis.location);
