// Verify an already-validated Initial context using complete source files.
// The host owns authorization, pinned page reads, cancellation and deadlines.
// This is NOT a parser for untrusted exported reports or a repository authority.
import { unhex as bytes } from './pulls-core.mjs';
import { advanceLinePosition, filePageCount } from './search-data.mjs';
export const CONTEXT_VERIFY_PROFILE = 'source-context-full-blob-verification-v1';
export const CONTEXT_VERIFY_LIMITS = Object.freeze({ maxSourceBytes: 64 * 1024 * 1024, maxRequests: 1056 });
const FILE_BYTES = 8 * 1024 * 1024, EXCERPT_BYTES = 1024 * 1024, SCAN_INTERVAL = 64 * 1024;
const reject = message => { throw new Error(`Context verification: ${message}`); };

// Matches are in raw path order. A file contributes its furthest excerpt
// end until a lexical receipt or a pinned read supplies the actual length.
export function checkSymbolBytes(result, files = [], check = () => {}) {
  const selected = new Map(files.map(file => [file.pathHex, file]));
  let previous = null, extent = 0, total = 0;
  for (const hit of result.hits) {
    if (hit.pathHex !== previous) { previous = hit.pathHex; extent = 0; }
    const end = hit.excerptOffset + hit.excerptHex.length / 2;
    const file = selected.get(hit.pathHex);
    const size = file?.sourceBytes ?? hit.contentBytes ?? end;
    if (end > size) reject('Declaration excerpt exceeds the file length.');
    // The declaration can cover several separate hydration windows. Compare
    // only their intersections, including bytes outside the identifier.
    for (const part of file?.excerpts ?? []) {
      check();
      const start = Math.max(hit.excerptOffset, part.offset);
      const stop = Math.min(end, part.offset + part.bytesHex.length / 2);
      if (start < stop && hit.excerptHex.slice(2 * (start - hit.excerptOffset), 2 * (stop - hit.excerptOffset)) !==
          part.bytesHex.slice(2 * (start - part.offset), 2 * (stop - part.offset))) {
        reject('Declaration excerpt differs from the selected source bytes.');
      }
    }
    if (size > extent) { total += size - extent; extent = size; }
  }
  if (total > result.stats.sourceBytes) reject('Declaration source bytes exceed the indexed corpus.');
}

const encoder = new TextEncoder();
const word = b => b >= 48 && b <= 57 || b >= 65 && b <= 90 || b >= 97 && b <= 122 || b === 95;
const fold = b => b >= 65 && b <= 90 ? b + 32 : b;
export const ASCII_WORDS = 'ascii-word-postings-v1';
export const UNICODE_WORDS = 'unicode-word-postings-v1';
export const MAX_SOURCE_WORD_BYTES = 1152;
const decoder = new TextDecoder('utf-8', { ignoreBOM: true });
const unicodeWord = /^[\p{Alphabetic}\p{Number}\p{Mark}_]+$/u;
// Unicode 17 in fgit-graph/src/lexical/tokenizer.rs and unicode_marks.rs:
// for each word scalar in code point order, hash its UTF-8, its scalar
// lowercase UTF-8 and a NUL. The 150,270 entries occupy 1,246,512 bytes.
// Yield between planes so a superseding read can cancel this local check.
export async function unicodeTableDigest(crypto, check) {
  const data = new Uint8Array(1246512);
  let at = 0;
  for (let base = 0; base < 0x110000; base += 0x10000) {
    await new Promise(resolve => setTimeout(resolve, 0));
    check();
    let chunk = '';
    for (let code = base; code < base + 0x10000; code++) {
      const scalar = String.fromCodePoint(code);
      if (unicodeWord.test(scalar)) chunk += scalar + scalar.toLowerCase() + '\0';
    }
    const { read, written } = encoder.encodeInto(chunk, data.subarray(at));
    if (read !== chunk.length) reject('browser word tables differ from Unicode 17.');
    at += written;
  }
  if (at !== data.length) reject('browser word tables differ from Unicode 17.');
  check();
  return new Uint8Array(await crypto.subtle.digest('SHA-256', data));
}
// The native tokenizer lowercases individual scalars. Lowercasing a whole
// string would, for example, turn a final Greek sigma into a different word.
// The decoder replaces malformed input with U+FFFD, which is never a word.
export function normalizedWord(raw) {
  const text = decoder.decode(raw);
  if (!unicodeWord.test(text)) reject('invalid Unicode word.');
  return Array.from(text, scalar => scalar.toLowerCase()).join('');
}
export function verifyUnicodeExcerpt(actual, expected, before, after) {
  if (normalizedWord(actual) !== decoder.decode(expected)) reject('content word bytes changed.');
  // Check only complete adjacent scalars in the visible excerpt. Slicing
  // four bytes can leave an incomplete scalar on the far side.
  if (unicodeWord.test(Array.from(decoder.decode(before)).at(-1) ?? '') ||
      unicodeWord.test(Array.from(decoder.decode(after))[0] ?? '')) reject('visible word boundary changed.');
}

// The caller has a C2..F4 lead. Decode at most one scalar without allocating
// a new byte view and running TextDecoder for every character of a large file.
// As in the native tokenizer, reject overlong forms, surrogates and values
// above U+10FFFF. The empty string is a delimiter, never a word character.
function multibyteScalar(bytes, at, width) {
  if (at + width > bytes.length) return '';
  let code = bytes[at] & (0x7f >> width);
  for (let i = 1; i < width; i++) {
    const next = bytes[at + i];
    if ((next & 0xc0) !== 0x80) return '';
    code = (code << 6) | (next & 0x3f);
  }
  if ((width === 3 && code < 0x800) || (width === 4 && code < 0x10000) ||
      (code >= 0xd800 && code <= 0xdfff) || code > 0x10ffff) return '';
  return String.fromCodePoint(code);
}

// Match each term at its first complete occurrence. ASCII treats every high
// byte as a delimiter. Unicode tracks original scalar widths and consumes
// malformed bytes one at a time. Keep an overlong word open until a real
// delimiter so neither a prefix nor a suffix can become a false hit.
function* wordSpanScan(actual, query, spans, check, positions = null, ranked = false) {
  const { termsHex: terms, tokenProfile } = query;
  const unicode = tokenProfile === UNICODE_WORDS;
  if (!unicode && tokenProfile !== undefined && tokenProfile !== ASCII_WORDS) reject('unknown word profile.');
  if (!Array.isArray(terms) || !terms.length || terms.length > 32 ||
      !Array.isArray(spans) || (ranked ? !spans.length || spans.length > terms.length : spans.length !== terms.length)) reject('invalid lexical witness.');
  const selected = ranked ? new Map() : null;
  if (ranked) for (const span of spans) {
    const index = count(span?.queryIndex, 0, terms.length - 1);
    if (selected.has(index)) reject('duplicate lexical witness.');
    selected.set(index, span);
  }
  const wanted = new Map();
  for (const [i, term] of terms.entries()) {
    const raw = bytes(term, unicode ? 384 : 128);
    if (!unicode && (!raw.length || !raw.every(word))) reject('invalid lexical word.');
    const text = unicode ? normalizedWord(raw) : String.fromCharCode(...raw.map(fold));
    if (unicode && text !== decoder.decode(raw)) reject('invalid normalized Unicode term.');
    if (wanted.has(text)) reject('duplicate lexical word.');
    wanted.set(text, i);
  }
  yield* scanWords(actual, unicode, wanted, check, (i, start, end, line, lineStart, text) => {
    const span = ranked ? selected.get(i) : spans[i];
    if (span?.queryIndex !== i || span.offset !== start || span.length !== end - start) {
      reject('lexical spans do not reproduce the first complete words.');
    }
    if (positions) positions[i] = { line, column: start - lineStart + 1 };
    selected?.delete(i);
    wanted.delete(text);
    return !wanted.size;
  });
  if (ranked ? selected.size : wanted.size) reject('missing first complete words in the verified bytes.');
}

// An excerpt can disprove a claimed first position even when the prefix of
// the file is unavailable. Only count words with both boundaries visible.
// An initial run of up to three continuation bytes can finish a word scalar
// started before this window. A final incomplete lead can start one after it.
export function hasEarlierWord(actual, offset, unicode, witnesses, check) {
  const wanted = new Map();
  for (const witness of witnesses) {
    if (witness.offset > offset) wanted.set(decoder.decode(witness.word), witness.offset);
  }
  if (!wanted.size) return false;
  let firstKnownStart = 0;
  if (offset > 0) {
    if (unicode) {
      while (firstKnownStart < 3 && (actual[firstKnownStart] & 0xc0) === 0x80) firstKnownStart++;
    }
    firstKnownStart++;
  }
  let found = false;
  const scan = scanWords(actual, unicode, wanted, check, (claimed, start, end) => {
    if (start < firstKnownStart || start + offset >= claimed || end === actual.length) return false;
    // Streaming decode holds back an incomplete scalar, but emits a
    // replacement for malformed bytes, which are genuine word delimiters.
    if (unicode && actual.length - end <= 3 && actual[end] >= 0xc2 &&
        new TextDecoder('utf-8', { ignoreBOM: true }).decode(actual.subarray(end), { stream: true }) === '') return false;
    found = true;
    return true;
  });
  while (!scan.next().done) check();
  return found;
}

function* scanWords(actual, unicode, wanted, check, match) {
  const maximum = unicode ? MAX_SOURCE_WORD_BYTES : 128;
  let line = 1, lineStart = 0;
  let start = -1, nextCheck = 0, nextYield = SCAN_INTERVAL, text = '';
  for (let at = 0; at <= actual.length;) {
    // Pause only between scalars. Keep the partial word and its original
    // byte offset across yields, independent of network page size.
    if (at >= nextYield && at < actual.length) {
      nextYield += SCAN_INTERVAL;
      yield;
    }
    if (at >= nextCheck) { check(); nextCheck = at + 4096; }
    // Check the budget at chunk boundaries. Finish a crossing scalar before
    // polling or yielding, retaining the start of any word in progress.
    const end = Math.min(nextCheck, nextYield, actual.length + 1);
    do {
      const lead = at < actual.length ? actual[at] : 0;
      let width = 1, member = word(lead), scalar;
      if (unicode && lead >= 0xc2 && lead <= 0xf4) {
        const size = lead < 0xe0 ? 2 : lead < 0xf0 ? 3 : 4;
        scalar = multibyteScalar(actual, at, size);
        member = unicodeWord.test(scalar);
        if (member) width = size;
      }
      if (member) {
        if (start < 0) start = at;
        if (at + width - start <= maximum) {
          text += scalar === undefined ? String.fromCharCode(fold(lead)) : scalar.toLowerCase();
        }
      } else if (start >= 0) {
        if (at - start <= maximum) {
          const i = wanted.get(text);
          // Capture the position before counting a terminating LF.
          if (i !== undefined && match(i, start, at, line, lineStart, text)) { check(); return; }
        }
        start = -1; text = '';
      }
      if (lead === 10) { line++; lineStart = at + 1; }
      at += width;
    } while (at < end);
  }
  check();
}
// Raw paths are bounded to 4096 bytes and checked during reply validation.
export function verifyWordSpans(actual, query, spans, check = () => {}) {
  const scan = wordSpanScan(actual, query, spans, check);
  while (!scan.next().done) check();
}
export async function verifyFileWordSpans(actual, query, spans, check) {
  const positions = [];
  const scan = wordSpanScan(actual, query, spans, check, positions);
  while (!scan.next().done) {
    // A checkpoint alone cannot deliver queued cancel or navigation events.
    await new Promise(resolve => setTimeout(resolve, 0));
    check();
  }
  return positions;
}
// ANY-term results still enumerate every matching query word in a returned
// document. Scan the full bytes when terms are absent, so an unreported match
// cannot silently alter the claimed coverage score. AND verification above
// keeps its original all-terms requirement.
export function verifyRankedWordSpans(actual, query, spans, check = () => {}) {
  const scan = wordSpanScan(actual, query, spans, check, null, true);
  while (!scan.next().done) check();
}
export async function verifyRankedFileWordSpans(actual, query, spans, check) {
  const positions = [], scan = wordSpanScan(actual, query, spans, check, positions, true);
  while (!scan.next().done) {
    await new Promise(resolve => setTimeout(resolve, 0));
    check();
  }
  return positions;
}
function count(n, min, max) { if (!Number.isSafeInteger(n) || n < min || n > max) reject('invalid resource or coordinate bound.'); return n; }
// Preflight and summary export need exact lengths, not decoded arrays.
// Only decode a window for comparison after its whole blob has been hashed.
function excerptLength(value, remaining) {
  if (typeof value !== 'string' || value.length % 2) reject('invalid exact bytes.');
  if (value.length > remaining * 2) reject('excerpt budget exceeded.');
  if (/[^0-9a-f]/u.test(value)) reject('invalid exact bytes.');
  return value.length / 2;
}
function blob(value, format) {
  if (!['sha1', 'sha256'].includes(format) || typeof value !== 'string' ||
      !new RegExp(`^[0-9a-f]{${format === 'sha1' ? 40 : 64}}$`).test(value) || /^0+$/.test(value)) reject('invalid normalized blob identity.');
  return value;
}
function equalRange(actual, offset, expected, check) {
  count(offset, 0, actual.length);
  if (offset + expected.length > actual.length) reject('range escapes the verified file.');
  for (let i = 0; i < expected.length; i++) {
    if ((i & 4095) === 0) check();
    if (actual[offset + i] !== expected[i]) reject('excerpt or declaration differs from the verified bytes.');
  }
}
async function declarations(actual, hits, check) {
  let position;
  for (const hit of hits) {
    check(); count(hit.offset, 0, actual.length); count(hit.length, 1, 128);
    if (hit.offset <= (position?.at ?? -1) || hit.offset + hit.length > actual.length) reject('invalid declaration ordering.');
    position = await advanceLinePosition(actual, hit.offset, check, position);
    const { line, start } = position;
    const name = bytes(hit.nameHex, 128), raw = hit.offset >= 2 && actual[hit.offset - 2] === 114 && actual[hit.offset - 1] === 35;
    const begin = hit.offset - (raw ? 2 : 0);
    if (name.length !== hit.length || !name.every(word) || !name.length ||
        (name[0] >= 48 && name[0] <= 57) || hit.rawIdentifier !== raw ||
        word(actual[hit.offset + hit.length]) || (begin > 0 && word(actual[begin - 1])) ||
        hit.line !== line || hit.column !== hit.offset - start + 1) reject('declaration coordinates or identifier boundary changed.');
    equalRange(actual, hit.offset, name, check);
    equalRange(actual, count(hit.excerptOffset, start, hit.offset), bytes(hit.excerptHex, 416), check);
  }
}
function options(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).some(k => !Object.hasOwn(CONTEXT_VERIFY_LIMITS, k))) reject('unknown verification limit.');
  return { maxSourceBytes: count(Object.hasOwn(value, 'maxSourceBytes') ? value.maxSourceBytes : CONTEXT_VERIFY_LIMITS.maxSourceBytes, 1, CONTEXT_VERIFY_LIMITS.maxSourceBytes),
    maxRequests: count(Object.hasOwn(value, 'maxRequests') ? value.maxRequests : CONTEXT_VERIFY_LIMITS.maxRequests, 1, CONTEXT_VERIFY_LIMITS.maxRequests) };
}
function prepare(result, input, check) {
  check(); const limits = options(input), context = result?.context;
  if (result?.query?.mode !== 'initial' || !context || !Array.isArray(context.files) || context.files.length > 32) reject('load a validated Initial context first.');
  const maximum = count(result.query.maxFileBytes, 1, FILE_BYTES);
  const format = result.scope?.format;
  let sourceBytes = 0, requests = 0, previous = '', excerptBytes = 0, windows = 0;
  const files = context.files.map(file => {
    check(); const path = bytes(file.pathHex, 4096);
    if (!path.length || path.includes(0) || file.pathHex <= previous) reject('invalid selected path order.');
    let start = 0, components = 0;
    for (let at = 0; at <= path.length; at++) {
      if (at < path.length && path[at] !== 47) continue;
      const part = path.subarray(start, at), text = String.fromCharCode(...part.map(fold));
      if (++components > 64 || !part.length || ['.', '..', '.git'].includes(text)) reject('unsafe source path.');
      start = at + 1;
    }
    previous = file.pathHex; blob(file.blob, format); count(file.sourceBytes, 0, maximum);
    sourceBytes += file.sourceBytes; requests += filePageCount(file.sourceBytes);
    if (sourceBytes > limits.maxSourceBytes || requests > limits.maxRequests) reject('complete selection exceeds the verification budget; nothing was read.');
    if (!Array.isArray(file.excerpts) || !Array.isArray(file.anchors) || file.anchors.length > 4096) reject('missing context evidence.');
    let end = -1;
    for (const excerpt of file.excerpts) {
      check(); count(excerpt.offset, 0, file.sourceBytes);
      if (++windows > 128 || excerpt.offset <= end) reject('invalid excerpt windows.');
      const length = excerptLength(excerpt.bytesHex, EXCERPT_BYTES - excerptBytes);
      end = excerpt.offset + length;
      if (end > file.sourceBytes) reject('invalid excerpt windows.');
      excerptBytes += length;
    }
    const selected = { file, path, content: [], pathHits: [], symbols: [] };
    const expected = [];
    for (const channel of ['content', 'path']) {
      const child = result[channel];
      if (!child || !Array.isArray(child.hits) || child.hits.length > 100) reject('invalid Initial channel.');
      if (child.query?.tokenProfile !== result.query.tokenProfile) reject('Initial word profile changed.');
      const hits = child.hits.filter(hit => hit.pathHex === file.pathHex);
      if (hits.length > 1) reject('duplicate lexical document.');
      for (const hit of hits) {
        if (hit.blob !== file.blob || hit.contentBytes !== file.sourceBytes || !Array.isArray(hit.spans) || hit.spans.length > 32) reject('lexical file identity changed.');
        selected[channel === 'content' ? 'content' : 'pathHits'].push({ hit, query: child.query });
        for (const span of hit.spans) expected.push({ channel, offset: span.offset, length: span.length });
      }
    }
    const symbols = result.symbols;
    if (!symbols || !['available', 'not_requested', 'unavailable'].includes(symbols.state)) reject('missing symbol state.');
    if (symbols.state === 'available') {
      if (!Array.isArray(symbols.result?.hits) || symbols.result.hits.length > 100) reject('invalid declaration results.');
      selected.symbols = symbols.result.hits.filter(hit => hit.pathHex === file.pathHex);
      for (const hit of selected.symbols) {
        if (hit.blob !== file.blob) reject('declaration blob changed.');
        expected.push({ channel: 'symbol', offset: hit.offset, length: hit.length });
      }
    }
    expected.sort((a, b) => a.channel < b.channel ? -1 : a.channel > b.channel ? 1 : a.offset - b.offset || a.length - b.length);
    const unique = expected.filter((a, i) => !i || a.channel !== expected[i - 1].channel || a.offset !== expected[i - 1].offset || a.length !== expected[i - 1].length);
    if (!unique.length || unique.length !== file.anchors.length || unique.some((a, i) =>
      ['channel', 'offset', 'length'].some(key => a[key] !== file.anchors[i][key]))) reject('context anchors do not join their Initial witnesses.');
    return selected;
  });
  if (context.sourceBlobsRead !== files.length || context.sourceBytesRead !== sourceBytes || context.excerptBytes !== excerptBytes) reject('context accounting changed.');
  check(); return { limits, files, sourceBytes, requests, excerptBytes, format };
}

// Each file has at most one document per lexical channel. Preserve query
// order, even when a later query term occurs earlier in the file. Only
// content uses the scanner's line positions. Paths have their own byte domain.
function matchLocations(entry, positions) {
  const locations = [];
  for (const { hit } of entry.content) for (const { queryIndex, offset, length } of hit.spans) {
    const position = positions[queryIndex];
    const line = position?.line, column = position?.column;
    if (!Number.isSafeInteger(line) || !Number.isSafeInteger(column) ||
        line < 1 || column < 1 || line + column > offset + 2 || (line === 1 && column !== offset + 1)) {
      reject('invalid content location.');
    }
    locations.push({ channel: 'content', queryIndex, offset, length, line, column });
  }
  for (const { hit } of entry.pathHits) for (const { queryIndex, offset, length } of hit.spans) {
    locations.push({ channel: 'path', queryIndex, offset, length });
  }
  for (const { offset, length, line, column } of entry.symbols) {
    locations.push({ channel: 'symbol', offset, length, line, column });
  }
  return locations;
}

// Both readers supply the complete, privately owned body after its native
// hash has been checked. Validate path-specific witnesses even for aliases.
async function verifyMatches(entry, actual, check) {
  for (const excerpt of entry.file.excerpts) equalRange(actual, excerpt.offset, bytes(excerpt.bytesHex, EXCERPT_BYTES), check);
  const content = entry.content[0];
  const positions = content ? await verifyFileWordSpans(actual, content.query, content.hit.spans, check) : [];
  for (const { hit, query } of entry.pathHits) verifyWordSpans(entry.path, query, hit.spans, check);
  if (entry.symbols.length) await declarations(actual, entry.symbols, check);
  check();
  return matchLocations(entry, positions);
}

// Capture the bounded selection before the package verifier yields to WebCrypto.
// The returned check only compares witnesses. It cannot establish membership
// or claim that any pinned page requests were made during local replay.
export function preparePackageMatches(result, check) {
  const plan = structuredClone(prepare(result, {}, check));
  const tree = result.pin.tree;
  return async (verified, blobs) => {
    check();
    if (verified.rootTree !== tree || verified.files.length !== plan.files.length) reject('selected tree or inventory changed.');
    const locations = [];
    for (const [i, entry] of plan.files.entries()) {
      const file = verified.files[i], actual = blobs.get(entry.file.blob);
      if (file.pathHex !== entry.file.pathHex || file.blob !== entry.file.blob ||
          actual?.length !== entry.file.sourceBytes) reject('selected path, blob or size changed.');
      locations.push(await verifyMatches(entry, actual, check));
    }
    check(); return locations;
  };
}

// No partial success escapes. One full file is held at a time; its hash is
// computed once even when many channels or declarations reference that file.
// readFile(file, chargeRequest) must return the pinned full regular file and
// charge BEFORE each pinned page request, including the single empty-file read.
export async function verifyContextFiles(result, readFile, crypto, check = () => {}, input = {}) {
  if (typeof readFile !== 'function' || typeof check !== 'function' || !crypto?.subtle) reject('missing verification host.');
  const plan = prepare(result, input, check);
  // The production caller owns immutable result state. Copy the bounded plan
  // now so an asynchronous host cannot alter witnesses after preflight.
  const saved = structuredClone({ plan, scope: result.scope, pin: result.pin, vector: result.vector, initialSources: result.initialSources });
  let requests = 0; const verified = [];
  for (const entry of saved.plan.files) {
    check(); let fileRequests = 0;
    const expectedRequests = filePageCount(entry.file.sourceBytes);
    const charge = () => {
      check();
      if (++fileRequests > expectedRequests || ++requests > saved.plan.limits.maxRequests) reject('page-request budget exceeded.');
    };
    const loaded = await readFile(structuredClone(entry.file), charge); check();
    if (fileRequests !== expectedRequests || !['file', 'executable'].includes(loaded?.kind) ||
        !(loaded.bytes instanceof Uint8Array) || loaded.bytes.length !== entry.file.sourceBytes) reject('incomplete pinned regular file.');
    // Own bytes before WebCrypto yields; caller mutation cannot change what was
    // hashed versus what was checked afterward.
    const kind = loaded.kind;
    const header = encoder.encode(`blob ${loaded.bytes.length}\0`), framed = new Uint8Array(header.length + loaded.bytes.length);
    framed.set(header); framed.set(loaded.bytes, header.length);
    const digest = new Uint8Array(await crypto.subtle.digest(saved.plan.format === 'sha1' ? 'SHA-1' : 'SHA-256', framed)); check();
    const id = Array.from(digest, b => b.toString(16).padStart(2, '0')).join('');
    if (id !== entry.file.blob) reject('complete native blob hash mismatch.');
    const actual = framed.subarray(header.length);
    const locations = await verifyMatches(entry, actual, check);
    verified.push({ pathHex: entry.file.pathHex, blob: id, kind, sourceBytes: actual.length, locations,
      excerptBytes: entry.file.excerpts.reduce((n, e) => n + e.bytesHex.length / 2, 0),
      lexicalDocuments: entry.content.length + entry.pathHits.length, declarations: entry.symbols.length });
  }
  check();
  if (requests !== saved.plan.requests) reject('request accounting changed.');
  return { profile: CONTEXT_VERIFY_PROFILE, scope: saved.scope, pin: saved.pin, generationVector: saved.vector,
    ...(saved.initialSources ? { initialSources: saved.initialSources } : {}),
    completeSelectedContext: true, sourceMaterialUntrusted: true, repositoryMembershipVerified: false,
    searchCoverageVerified: false, declarationSemanticsVerified: false,
    sourceBytesRead: saved.plan.sourceBytes, requests, excerptBytesVerified: saved.plan.excerptBytes,
    limits: saved.plan.limits, files: verified };
}

// This export records a local observation, not a transferable proof: complete
// blob bodies and authenticated commit/tree membership are not in this report.
export function contextVerificationSummary(result, receipt) {
  const plan = prepare(result, receipt?.limits, () => {});
  if (receipt?.profile !== CONTEXT_VERIFY_PROFILE || receipt.completeSelectedContext !== true ||
      receipt.sourceMaterialUntrusted !== true || receipt.repositoryMembershipVerified !== false ||
      receipt.searchCoverageVerified !== false || receipt.declarationSemanticsVerified !== false ||
      receipt.sourceBytesRead !== plan.sourceBytes || receipt.requests !== plan.requests || receipt.excerptBytesVerified !== plan.excerptBytes ||
      !Array.isArray(receipt.files) || receipt.files.length !== plan.files.length ||
      JSON.stringify(receipt.scope) !== JSON.stringify(result.scope) || JSON.stringify(receipt.pin) !== JSON.stringify(result.pin) ||
      JSON.stringify(receipt.initialSources) !== JSON.stringify(result.initialSources) ||
      JSON.stringify(receipt.generationVector) !== JSON.stringify(result.vector)) reject('verification does not belong to this context.');
  const files = plan.files.map((expected, index) => {
    const row = receipt.files[index];
    if (!row || row.pathHex !== expected.file.pathHex || row.blob !== expected.file.blob || row.sourceBytes !== expected.file.sourceBytes ||
        !['file', 'executable'].includes(row.kind) || row.excerptBytes !== expected.file.excerpts.reduce((n, e) => n + e.bytesHex.length / 2, 0) ||
        row.lexicalDocuments !== expected.content.length + expected.pathHits.length || row.declarations !== expected.symbols.length) reject('verification file inventory changed.');
    // Reconstruct every field from the selected witnesses except the line
    // positions computed from complete content, which we no longer retain.
    if (!Array.isArray(row.locations)) reject('missing verification locations.');
    const locations = matchLocations(expected, row.locations);
    if (locations.length !== row.locations.length || locations.some((location, i) =>
      ['channel', 'queryIndex', 'offset', 'length', 'line', 'column'].some(key =>
        location[key] !== row.locations[i]?.[key]))) reject('verification locations changed.');
    // Whitelist output, even though this is normally an internally owned receipt.
    return { pathHex: row.pathHex, blob: row.blob, sourceBytes: row.sourceBytes, kind: row.kind,
      excerptBytes: row.excerptBytes, lexicalDocuments: row.lexicalDocuments, declarations: row.declarations, locations };
  });
  return { schema: 'frankengit-context-verification-summary-v1', localObservationOnly: true, independentlyReplayableProof: false,
    profile: CONTEXT_VERIFY_PROFILE, scope: structuredClone(result.scope), pin: structuredClone(result.pin),
    ...(result.initialSources ? { initialSources: structuredClone(result.initialSources) } : {}),
    generationVector: structuredClone(result.vector), sourceMaterialUntrusted: true, repositoryMembershipVerified: false,
    searchCoverageVerified: false, declarationSemanticsVerified: false, completeSelectedContext: true,
    sourceBytesRead: plan.sourceBytes, requests: plan.requests, excerptBytesVerified: plan.excerptBytes, limits: plan.limits, files };
}
export function describeMatches(result, locations, display) {
  return locations.map(({ channel, queryIndex, offset, length, line, column }) => {
    const range = `[${offset}, ${offset + length})`;
    const term = channel === 'symbol' ? '' : display(bytes(result[channel].query.termsHex[queryIndex], 384));
    if (channel === 'path') return `  Path “${term}” · path bytes ${range}`;
    const label = channel === 'content' ? `Content “${term}”` : 'Declaration';
    return `  ${label} · line ${line}, byte column ${column} · bytes ${range}`;
  });
}
export function mountContextVerification(document, result, { verify, current, display, urlApi = globalThis.URL }) {
  const node = (tag, text = '') => { const value = document.createElement(tag); value.textContent = text; return value; };
  const section = node('section'); section.id = 'context-verification';
  section.append(node('h3', 'Verify all selected context files'));
  const requiredBytes = result.context.sourceBytesRead;
  const requiredRequests = result.context.files.reduce((n, f) => n + filePageCount(f.sourceBytes), 0);
  section.append(node('p', `This explicit read verifies ${result.context.files.length} full files (${requiredBytes} source bytes, ${requiredRequests} page requests). It checks all excerpts and match coordinates against complete native blob hashes, not only visible text.`),
    node('p', 'A matching blob hash does not authenticate repository membership, index coverage, declaration semantics or permissions. Source material remains untrusted. No automatic verification or retry runs.'));
  const field = (label, id, value, max) => {
    const wrapper = node('label', label), input = node('input'); input.type = 'number'; input.id = id;
    input.min = '1'; input.max = String(max); input.step = '1'; input.value = String(Math.max(1, value));
    wrapper.append(input); section.append(wrapper); return input;
  };
  const source = field('Maximum verification source bytes', 'verify-context-bytes', requiredBytes, CONTEXT_VERIFY_LIMITS.maxSourceBytes);
  const requests = field('Maximum verification page requests', 'verify-context-requests', requiredRequests, CONTEXT_VERIFY_LIMITS.maxRequests);
  const consentLabel = node('label', ' Read every selected full file under these limits'), consent = node('input');
  consent.type = 'checkbox'; consent.id = 'verify-context-consent'; consentLabel.append(consent); section.append(consentLabel);
  const submit = node('button', 'Verify complete selected context'); submit.type = 'button'; submit.id = 'verify-context';
  const download = node('button', 'Download local verification summary'); download.type = 'button'; download.id = 'verify-context-download';
  const status = node('p'); status.setAttribute('role', 'status'); status.setAttribute('aria-live', 'polite');
  const output = node('pre'); output.id = 'verify-context-result'; section.append(submit, download, status, output);
  let generation = 0, working = false, disposed = false, summary = null, url = null;
  const revoke = () => { if (url !== null) { urlApi.revokeObjectURL(url); url = null; } };
  function sync() {
    const enabled = !disposed && current() && !working;
    submit.disabled = !enabled || !consent.checked || !result.context.files.length;
    download.disabled = !enabled || summary === null;
    for (const input of [source, requests, consent]) input.disabled = !enabled;
  }
  function invalidate() {
    generation++; working = false; summary = null; consent.checked = false; revoke(); output.textContent = '';
    status.textContent = 'No complete context verification is selected.'; sync();
  }
  for (const input of [source, requests]) for (const name of ['input', 'change']) input.addEventListener(name, () => {
    // Editing a budget cannot transfer consent or relabel a retained result.
    consent.checked = false; sync();
  });
  consent.addEventListener('change', sync);
  submit.addEventListener('click', async event => {
    event.preventDefault();
    if (disposed || !current() || working || !consent.checked || !result.context.files.length) return;
    const serial = ++generation; working = true; summary = null; revoke(); output.textContent = ''; consent.checked = false; sync();
    status.textContent = 'Verifying every selected full file at the retained snapshot…';
    try {
      const read = value => { if (!/^(0|[1-9][0-9]{0,8})$/.test(value)) reject('invalid verification budget.'); return Number(value); };
      const limits = options({ maxSourceBytes: read(source.value), maxRequests: read(requests.value) });
      prepare(result, limits, () => {}); // Refuse the entire over-budget selection before invoking the host.
      const receipt = await verify(limits);
      if (disposed || serial !== generation || !current()) return;
      summary = contextVerificationSummary(result, receipt);
      output.textContent = `Checked ${summary.files.length} complete files; ${summary.sourceBytesRead} source bytes; ${summary.requests} page requests.\n` +
        summary.files.flatMap(file => [
          `${display(bytes(file.pathHex, 4096))}: ${file.blob} · ${file.sourceBytes} bytes · ${file.lexicalDocuments} lexical witnesses · ${file.declarations} declarations`,
          ...describeMatches(result, file.locations, display)
        ]).join('\n');
      status.textContent = 'Every selected context file and excerpt passed byte verification. Coverage and repository membership remain unverified.';
    } catch {
      if (!disposed && serial === generation) { summary = null; output.textContent = ''; status.textContent = 'Whole-context verification failed or was canceled. No successful subset is selected; no retry was attempted.'; }
    } finally { if (serial === generation) working = false; sync(); }
  });
  download.addEventListener('click', event => {
    event.preventDefault(); if (disposed || working || !current() || summary === null) return;
    let anchor = null;
    try {
      const serialized = JSON.stringify(summary, null, 2);
      if (serialized.length > 1024 * 1024 || encoder.encode(serialized).length > 1024 * 1024) reject('summary exceeds its byte bound.');
      revoke(); url = urlApi.createObjectURL(new Blob([serialized], { type: 'application/json' }));
      anchor = node('a'); anchor.href = url; anchor.download = 'frankengit-context-verification.json'; section.append(anchor); anchor.click();
      status.textContent = 'Private token-free local-check summary exported. It is not an independently replayable proof, authority grant or complete repository export.';
    } catch { revoke(); status.textContent = 'Verification summary export failed. No network request was attempted.'; }
    finally { anchor?.remove(); }
  });
  invalidate();
  return { element: section, submit, download, sync, invalidate, dispose() { disposed = true; invalidate(); } };
}
