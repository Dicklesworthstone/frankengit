// Bounded native PR protocol data. None of these views grants mutation authority.
export const FORM_LIMIT = 256 * 1024;
export const REPLY_LIMIT = 8 * 1024 * 1024;
export const utf8 = new TextEncoder();
export const fail = message => { throw new Error(message); };
export const copy = value => structuredClone(value);
export function record(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail('Invalid API record.');
  return value;
}
export function keys(value, allowed) {
  record(value);
  if (Object.keys(value).some(key => !allowed.includes(key))) fail('Unknown or inapplicable field.');
}
export function integer(value, name, minimum = 0, maximum = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) fail(`Invalid or unsupported ${name}; exact safe integers are required.`);
  return value;
}
export function decimal(value, name, minimum = 0) {
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]*)$/.test(value)) fail(`Invalid ${name}.`);
  return integer(Number(value), name, minimum);
}
export function text(value, maximum, name, single = false) {
  if (typeof value !== 'string' || value.length > maximum || utf8.encode(value).length > maximum ||
      /[\uD800-\uDFFF]/u.test(value) || value.includes('\0') ||
      (single && (!value.trim() || /[\u0000-\u001f\u007f-\u009f]/u.test(value)))) fail(`Invalid or oversized ${name}.`);
  return value;
}
export const opaque = value => text(value, 256, 'identity', true);
export const hex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
// The whole string is validated before allocating the page. Decode directly
// into its final buffer without making a substring and array slot per byte.
const nibble = code => code <= 57 ? code - 48 : code - 87;
export function unhex(value, maximum = REPLY_LIMIT) {
  if (typeof value !== 'string' || value.length > maximum * 2 || value.length % 2 || !/^[0-9a-f]*$/.test(value)) fail('Invalid hex bytes.');
  const bytes = new Uint8Array(value.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = (nibble(value.charCodeAt(2 * i)) << 4) | nibble(value.charCodeAt(2 * i + 1));
  }
  return bytes;
}
export function format(value) { if (!['sha1', 'sha256'].includes(value)) fail('Choose SHA-1 or SHA-256.'); return value; }
export function oid(value, algorithm) {
  format(algorithm);
  if (typeof value !== 'string') fail('Missing object identity.');
  const raw = value.startsWith(`${algorithm}:`) ? value.slice(algorithm.length + 1) : value;
  if (!new RegExp(`^[0-9a-f]{${algorithm === 'sha1' ? 40 : 64}}$`).test(raw) || /^0+$/.test(raw)) fail('Invalid object identity or hash domain.');
  return raw;
}
export function principal(value) {
  if (typeof value !== 'string' || !/^[0-9a-f]{32}$/.test(value)) fail('Invalid principal identity.');
  return value;
}
export function snapshot(value) {
  if (typeof value !== 'string' || !/^alg:[1-9][0-9]{0,4}:(?:[0-9a-f]{2}){1,64}$/.test(value) || Number(value.split(':')[1]) > 65535) fail('Invalid snapshot token.');
  return value;
}
export function branch(value) {
  text(value, 1024, 'branch reference', true);
  if (!value.startsWith('refs/heads/') || /[\s~^:?*\[\\]/u.test(value) || value.includes('..') || value.includes('@{') ||
      value.endsWith('.') || value.split('/').some(part => !part || part.startsWith('.') || part.endsWith('.lock'))) fail('A complete native branch reference is required.');
  return value;
}
function branchBytes(value) {
  const bytes = unhex(value, 1024), raw = Array.from(bytes, byte => String.fromCharCode(byte)).join('');
  if (!raw.startsWith('refs/heads/') || /[\x00-\x20\x7f~^:?*\[\\]/.test(raw) || raw.includes('..') || raw.includes('@{') ||
      raw.endsWith('.') || raw.split('/').some(part => !part || part.startsWith('.') || part.endsWith('.lock'))) fail('A complete native branch reference is required.');
  return value;
}
// Preserve the selected wire encoding. In particular, existing text commands
// must keep their original form bytes and credential-bound idempotency keys.
export function commandReference(fields, name) {
  const encoded = `${name}_hex`, hasText = Object.hasOwn(fields, name), hasHex = Object.hasOwn(fields, encoded);
  if (hasText === hasHex) fail(`Supply exactly one ${name} encoding.`);
  if (hasHex) return { name: encoded, value: fields[encoded], hex: branchBytes(fields[encoded]) };
  const value = text(fields[name], 1024, 'branch reference');
  return { name, value, hex: branchBytes(hex(utf8.encode(value))) };
}
export function reference(row, name) {
  record(row);
  const bytes = branchBytes(row[`${name}_hex`]);
  if (row[name] !== null) {
    text(row[name], 1024, 'native branch text');
    if (hex(utf8.encode(row[name])) !== bytes) fail('Ref text and native bytes disagree.');
  }
  return row[name];
}
// Native responses always carry both display text (possibly null) and raw bytes.
// Requests carry exactly one alias per side; never encode an escaped label.
export function subjectReferences(row) {
  const result = {};
  for (const name of ['source_ref', 'target_ref']) {
    const label = reference(row, name);
    if (label === null) result[`${name}_hex`] = row[`${name}_hex`];
    else result[name] = label;
  }
  return result;
}
export function binding(reply, previous = null) {
  record(reply);
  if (reply.schema_version !== 1) fail('Unsupported PR response version.');
  const result = { tenant: opaque(reply.tenant_id), repository: opaque(reply.repository_id),
    incarnation: opaque(reply.repository_incarnation), format: format(reply.object_format) };
  if (previous && Object.keys(result).some(key => previous[key] !== result[key])) fail('Repository identity or incarnation changed. Reconnect explicitly.');
  return result;
}
export function pinned(reply, previous = null, expected = null) {
  const scope = binding(reply, previous), head = snapshot(reply.snapshot_token);
  opaque(reply.source_head);
  if (expected !== null && expected !== head) fail('Snapshot moved. Reload explicitly rather than combining views.');
  return { binding: scope, head };
}
// Label identity is the exact UTF-8 string. Native ordering compares encoded
// bytes, which differs from JavaScript's default UTF-16 order for some names.
export function pullLabels(values, canonical = false) {
  if (!Array.isArray(values) || values.length > 32) fail('Choose at most 32 distinct PR labels.');
  const ordered = values.map(value => {
    text(value, 64, 'PR label');
    // Rust str::trim uses Unicode White_Space. JavaScript trim also removes
    // U+FEFF, which is a valid literal label byte sequence in the native model.
    if (/^[\u0009-\u000d\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]*$/u.test(value) ||
        /[\u0000-\u001f\u007f-\u009f]/u.test(value)) fail('Invalid blank or control-containing PR label.');
    return value;
  });
  ordered.sort((a, b) => {
    const left = hex(utf8.encode(a)), right = hex(utf8.encode(b));
    return left < right ? -1 : left > right ? 1 : 0;
  });
  if (new Set(ordered).size !== ordered.length) fail('Duplicate PR label.');
  if (canonical && ordered.some((value, index) => value !== values[index])) fail('PR labels are not canonically ordered.');
  return ordered;
}
export function pullLabelState(row, { optional = false } = {}) {
  record(row);
  const names = ['labels', 'labels_version', 'labels_actor'];
  if (optional && names.every(name => !Object.hasOwn(row, name))) return null;
  const labels = pullLabels(row.labels, true), version = integer(row.labels_version, 'PR labels version');
  if (version === 0) {
    if (labels.length || row.labels_actor !== null) fail('Uninitialized PR labels contain published state.');
  } else principal(row.labels_actor);
  return { labels, version, actor: row.labels_actor };
}
export function pullLabelsReply(reply, number, observed, scope) {
  const selected = pinned(reply, scope, observed.head), row = observed.reply.pull_request;
  if (reply.type !== 'pull_request_labels' || reply.number !== number || typeof reply.found !== 'boolean' ||
      reply.read_only !== true || reply.transaction_created !== false ||
      reply.source_head !== observed.reply.source_head) fail('Invalid or unpinned PR labels observation.');
  if (reply.found) {
    if (!row?.data || row.number !== number || reply.pull_request_version !== row.version) fail('PR labels refer to another metadata observation.');
    pullLabelState(reply);
    const existing = pullLabelState(row, { optional: true });
    if (existing && (existing.version !== reply.labels_version || existing.actor !== reply.labels_actor ||
        JSON.stringify(existing.labels) !== JSON.stringify(reply.labels))) fail('PR labels changed within the selected snapshot.');
  } else if (reply.pull_request_version !== null || reply.labels_version !== null ||
      reply.labels_actor !== null || reply.labels !== null) fail('Missing PR labels disclosed another record.');
  return { ...selected, reply };
}
export function prData(row, algorithm) {
  record(row);
  if (format(row.object_format) !== algorithm) fail('PR object format changed.');
  reference(row, 'source_ref'); reference(row, 'target_ref');
  if (row.source_ref_hex === row.target_ref_hex) fail('PR source and target must differ.');
  oid(row.source_tip, algorithm); oid(row.target_tip, algorithm);
  text(row.title, 256, 'title', true); text(row.body, 64 * 1024, 'body');
  return row;
}
export function prRow(row, algorithm) {
  record(row); integer(row.number, 'PR number', 1); integer(row.version, 'PR version', 1);
  pullLabelState(row, { optional: true });
  if (!['open', 'closed', 'merged'].includes(row.state) || typeof row.merge_only !== 'boolean') fail('Invalid PR lifecycle.');
  if (row.data === null) { if (!row.merge_only || row.state !== 'merged') fail('Missing PR metadata.'); }
  else { prData(row.data, algorithm); if (row.merge_only) fail('Inconsistent PR metadata.'); }
  for (const name of ['opened_by', 'last_metadata_actor']) if (row[name] !== null) principal(row[name]);
  if (row.state === 'merged') {
    record(row.merge);
    if (row.merge.object_format !== algorithm) fail('Invalid merge format.');
    reference(row.merge, 'source_ref'); reference(row.merge, 'target_ref');
    for (const field of ['source_tip', 'target_tip_before', 'base_tip', 'merge_commit']) oid(row.merge[field], algorithm);
    if (row.data && (row.data.source_ref_hex !== row.merge.source_ref_hex || row.data.target_ref_hex !== row.merge.target_ref_hex ||
        oid(row.data.source_tip, algorithm) !== oid(row.merge.source_tip, algorithm) || oid(row.data.target_tip, algorithm) !== oid(row.merge.target_tip_before, algorithm))) fail('Merge does not match PR metadata.');
  } else if (row.merge !== null) fail('Unmerged PR has a merge record.');
  return row;
}
export function listReply(reply, { after = 0, limit = 20, head = null, scope = null, labels = [] } = {}) {
  const selected = pinned(reply, scope, head);
  const wanted = pullLabels(labels, true);
  if (Object.hasOwn(reply, 'labels') ? JSON.stringify(pullLabels(reply.labels, true)) !== JSON.stringify(wanted) : wanted.length) fail('PR label filters changed.');
  if (reply.type !== 'pull_request_page' || reply.after !== after || reply.limit !== limit || !Array.isArray(reply.pull_requests) || reply.pull_requests.length > limit) fail('Invalid PR page.');
  let previous = after;
  for (const row of reply.pull_requests) {
    prRow(row, selected.binding.format);
    if (wanted.length && (!Array.isArray(row.labels) || wanted.some(label => !row.labels.includes(label)))) fail('PR row does not match every selected label.');
    if (row.number <= previous) fail('Invalid PR ordering.'); previous = row.number;
  }
  if (reply.next_after !== null && (reply.pull_requests.length !== limit || reply.next_after !== previous)) fail('Invalid PR continuation.');
  return { ...selected, reply };
}
// A search is one immutable predicate over a selected authority snapshot. Raw
// reference aliases normalize to native bytes; display labels are never refs.
export function pullSearchQuery(input = {}) {
  keys(input, ['state', 'opened_by', 'source_ref', 'source_ref_hex', 'target_ref', 'target_ref_hex', 'query', 'case_sensitive']);
  const result = { state: input.state === undefined ? 'all' : input.state, opened_by: input.opened_by ?? null,
    source_ref_hex: null, target_ref_hex: null, query: input.query ?? null,
    case_sensitive: input.case_sensitive === undefined ? false : input.case_sensitive };
  if (!['all', 'open', 'closed', 'merged'].includes(result.state)) fail('Choose a valid PR search state.');
  if (result.opened_by !== null) principal(result.opened_by);
  for (const name of ['source_ref', 'target_ref']) {
    const encoded = `${name}_hex`, hasText = input[name] !== undefined && input[name] !== null,
      hasHex = input[encoded] !== undefined && input[encoded] !== null;
    if (hasText && hasHex) fail(`Supply exactly one ${name} search encoding.`);
    if (hasText || hasHex) result[encoded] = commandReference({ [hasText ? name : encoded]: input[hasText ? name : encoded] }, name).hex;
  }
  if (result.query !== null && !text(result.query, 256, 'PR search query').length) fail('An explicit PR search query cannot be empty.');
  if (typeof result.case_sensitive !== 'boolean' || (result.case_sensitive && result.query === null)) fail('Case-sensitive search requires a literal query.');
  return Object.freeze(result);
}
export function pullSearchParameters(input = {}) {
  keys(input, ['after', 'limit', 'maxScan', 'head', 'render']);
  const { after = 0, limit = 20, maxScan = 200, head = null, render = false } = input;
  integer(after, 'PR search cursor'); integer(limit, 'PR search page size', 1, 100);
  integer(maxScan, 'PR search scan limit', 1, 1000);
  if (head !== null) snapshot(head);
  if (after && head === null) fail('PR search continuation requires its original snapshot.');
  if (typeof render !== 'boolean') fail('Invalid Markdown presentation choice.');
  return Object.freeze({ after, limit, maxScan, head, render });
}
function matchesPullSearch(row, query) {
  if (query.state !== 'all' && row.state !== query.state) return false;
  if (query.opened_by !== null && (row.data === null || row.opened_by !== query.opened_by)) return false;
  const references = row.data ?? row.merge;
  for (const name of ['source_ref_hex', 'target_ref_hex']) if (query[name] !== null && references[name] !== query[name]) return false;
  if (query.query === null) return true;
  if (row.data === null) return false;
  const fold = value => query.case_sensitive ? value : value.replace(/[A-Z]/g, letter => letter.toLowerCase());
  const literal = fold(query.query);
  return fold(row.data.title).includes(literal) || fold(row.data.body).includes(literal);
}
export function pullSearchReply(reply, input = {}, options = {}) {
  const { scope = null, ...page } = options, parameters = pullSearchParameters(page), query = pullSearchQuery(input);
  const { after, limit, maxScan, head } = parameters, selected = pinned(reply, scope, head);
  keys(reply.filters, Object.keys(query));
  if (Object.keys(query).some(name => reply.filters[name] !== query[name])) fail('PR search filters changed. Restart explicitly.');
  if (reply.type !== 'pull_request_search' || reply.after !== after || reply.limit !== limit || reply.max_scan !== maxScan ||
      !Array.isArray(reply.pull_requests) || reply.pull_requests.length > limit || reply.count !== reply.pull_requests.length) fail('Invalid PR search page.');
  integer(reply.scanned, 'scanned PR count', reply.count, maxScan);
  let previous = after;
  for (const row of reply.pull_requests) {
    prRow(row, selected.binding.format);
    if (row.number <= previous || !matchesPullSearch(row, query)) fail('Invalid or nonmatching PR search result.');
    previous = row.number;
  }
  if (reply.stop_reason === 'exhausted') {
    if (reply.complete !== true || reply.next_after !== null) fail('Invalid exhausted PR search.');
  } else {
    integer(reply.next_after, 'PR search continuation', after + 1);
    if (reply.complete !== false || reply.scanned === 0 || reply.next_after < previous || reply.next_after - after < reply.scanned) fail('Invalid PR search continuation.');
    if (reply.stop_reason === 'result_limit') {
      if (reply.count !== limit) fail('Invalid PR search result limit.');
    } else if (reply.stop_reason === 'scan_limit') {
      if (reply.scanned !== maxScan || reply.count >= limit) fail('Invalid PR search scan limit.');
    } else fail('Unknown PR search stopping reason.');
  }
  return { ...selected, reply, query, parameters };
}
export function showReply(reply, number, { head = null, scope = null } = {}) {
  const selected = pinned(reply, scope, head);
  if (reply.type !== 'pull_request' || reply.number !== number || typeof reply.found !== 'boolean') fail('Invalid PR response.');
  if (reply.found) { prRow(reply.pull_request, selected.binding.format); if (reply.pull_request.number !== number) fail('Wrong PR returned.'); }
  else if (reply.pull_request !== null) fail('Missing PR disclosed another record.');
  return { ...selected, reply };
}
export const SUBJECT_FIELDS = ['object_format', 'pull_request_version', 'policy_epoch', 'source_ref', 'source_ref_hex', 'target_ref', 'target_ref_hex', 'source_tip', 'target_tip'];
export function subject(fields) {
  const algorithm = format(fields.object_format), source = commandReference(fields, 'source_ref'), target = commandReference(fields, 'target_ref');
  const result = { object_format: algorithm,
    pull_request_version: integer(fields.pull_request_version, 'PR version', 1, Number.MAX_SAFE_INTEGER - 1),
    policy_epoch: integer(fields.policy_epoch, 'policy epoch', 1),
    [source.name]: source.value, [target.name]: target.value,
    source_tip: oid(fields.source_tip, algorithm), target_tip: oid(fields.target_tip, algorithm) };
  if (source.hex === target.hex) fail('Source and target must differ.');
  return result;
}
export function matchSubject(raw, expected, number, algorithm, numberField = 'number') {
  record(raw);
  if (raw[numberField] !== number) fail('Review subject belongs to another PR.');
  reference(raw, 'source_ref'); reference(raw, 'target_ref');
  integer(raw.pull_request_version, 'PR version', 1); integer(raw.policy_epoch, 'policy epoch', 1);
  oid(raw.source_tip, algorithm); oid(raw.target_tip, algorithm);
  if (expected) {
    const selected = subject(expected);
    if (selected.object_format !== algorithm || ['source_ref', 'target_ref'].some(name =>
      raw[`${name}_hex`] !== commandReference(selected, name).hex)) fail('Review subject changed; no implicit version, reference or tip refresh.');
    for (const key of ['pull_request_version', 'policy_epoch', 'source_tip', 'target_tip']) {
      const value = key.endsWith('_tip') ? oid(raw[key], algorithm) : raw[key];
      if (value !== selected[key]) fail('Review subject changed; no implicit version or tip refresh.');
    }
  }
}
const FRESHNESS = ['current', 'withdrawn', 'dismissed', 'pull_request_unavailable', 'pull_request_closed', 'pull_request_changed', 'source_moved', 'target_moved', 'policy_changed'];
export function reviewsReply(reply, number, { after = null, limit = 20, head = null, scope = null } = {}) {
  binding(reply, scope);
  if (reply.type !== 'review_page' || reply.number !== number || typeof reply.found !== 'boolean' || reply.merge_authorized !== false ||
      reply.after !== after || reply.limit !== limit || !Array.isArray(reply.reviews) || reply.reviews.length > limit) fail('Invalid review page.');
  if (!reply.found) {
    if (reply.reviews.length || reply.next_after !== null || reply.source_head !== null || reply.snapshot_token !== null || reply.pull_request_version !== null || reply.policy_epoch !== null) fail('Invalid absent review page.');
    return { reply, binding: binding(reply, scope), head: null };
  }
  const selected = pinned(reply, scope, head);
  integer(reply.pull_request_version, 'PR version', 1); integer(reply.policy_epoch, 'policy epoch', 1);
  let previous = after;
  for (const row of reply.reviews) {
    record(row); principal(row.reviewer); integer(row.version, 'review version', 1);
    if (previous !== null && row.reviewer <= previous) fail('Invalid reviewer ordering.'); previous = row.reviewer;
    matchSubject(row.subject, null, number, selected.binding.format);
    if (row.candidate !== null) { record(row.candidate); oid(row.candidate.merge_base, selected.binding.format); oid(row.candidate.candidate_commit, selected.binding.format); }
    if (!['approve', 'request-changes', 'withdraw', 'dismiss'].includes(row.decision) || !FRESHNESS.includes(row.freshness) ||
        ![true, false, null].includes(row.reviewer_is_opener)) fail('Unsupported review state.');
    if (row.decision === 'dismiss') {
      principal(row.actor); integer(row.dismissal_policy_epoch, 'dismissal policy epoch', 1);
      if (row.freshness !== 'dismissed') fail('Inconsistent dismissed review.');
    } else if (row.freshness === 'dismissed' ||
        (Object.hasOwn(row, 'actor') && row.actor !== row.reviewer) ||
        (Object.hasOwn(row, 'dismissal_policy_epoch') && row.dismissal_policy_epoch !== null)) fail('Inconsistent review actor.');
    text(row.reason, 64 * 1024, 'review reason');
    if (row.freshness === 'current' && (row.subject.pull_request_version !== reply.pull_request_version || row.subject.policy_epoch !== reply.policy_epoch || ['withdraw', 'dismiss'].includes(row.decision))) fail('Inconsistent review freshness.');
  }
  if (reply.next_after !== null && (reply.reviews.length !== limit || reply.reviews.at(-1).reviewer !== reply.next_after)) fail('Invalid review continuation.');
  return { ...selected, reply };
}
export function form(fields) {
  const out = new URLSearchParams();
  for (const [name, value] of Object.entries(fields)) {
    for (const part of Array.isArray(value) ? value : [value]) out.append(name, String(part));
  }
  const body = out.toString();
  if (body.length > FORM_LIMIT) fail('Encoded command exceeds 256 KiB.');
  return body;
}
export function metadataCommand(action, fields) {
  if (!['open', 'update', 'close', 'reopen', 'retarget'].includes(action)) fail('Unsupported PR metadata action.');
  keys(fields, ['expected_version', 'object_format', 'source_ref', 'source_ref_hex', 'target_ref', 'target_ref_hex', 'source_tip', 'target_tip', 'title', 'body']);
  const version = integer(fields.expected_version, 'expected PR version', 0, Number.MAX_SAFE_INTEGER - 1);
  if ((action === 'open') !== (version === 0)) fail('Only a new PR uses expected version zero.');
  const algorithm = format(fields.object_format);
  const source = commandReference(fields, 'source_ref'), target = commandReference(fields, 'target_ref');
  const result = { expected_version: version, object_format: algorithm, [source.name]: source.value, [target.name]: target.value,
    source_tip: oid(fields.source_tip, algorithm), target_tip: oid(fields.target_tip, algorithm),
    title: text(fields.title, 256, 'title', true), body: text(fields.body, 64 * 1024, 'body') };
  if (source.hex === target.hex) fail('Source and target must differ.');
  form(result); return result;
}
export function rootFor(href, suffix = '/ui/pulls/') {
  if (!['/ui/pulls/', '/ui/source/', '/ui/initial/', '/ui/branches/', '/ui/default-branch/', '/ui/search/', '/ui/transfers/', '/ui/tags/', '/ui/replay/', '/ui/rebase/', '/ui/queues/', '/ui/artifacts/'].includes(suffix)) fail('Unsupported browser profile.');
  const page = new URL(href);
  if (!['https:', 'http:'].includes(page.protocol) || page.search || page.hash || page.username || page.password || !page.pathname.endsWith(suffix)) fail(`Open the exact repository ${suffix} endpoint.`);
  if (page.protocol === 'http:' && !['localhost', '127.0.0.1', '[::1]'].includes(page.hostname)) fail('Use HTTPS outside loopback.');
  const route = page.pathname.slice(0, -suffix.length);
  if (!/^\/(?:[A-Za-z0-9._~-]+\/)*[A-Za-z0-9._~-]+$/.test(route) || route.split('/').some(part => part === '.' || part === '..')) fail('Invalid repository route.');
  return { origin: page.origin, route, api: `${page.origin}${route}/api/v1/` };
}
// Cancelling a WHATWG stream closes local reads synchronously, but its source's
// cleanup promise need not settle. Initiate cleanup and observe rejection without
// letting it mask a refusal or outlive the request deadline. This says nothing
// about server-side commit: mutation outcome recovery still uses the original key.
function cancelBody(body) {
  if (body) void body.cancel().catch(() => {});
}
// A queued timer can lose to a chain of ready reads or synchronous decoding.
// Keep the timer for idle I/O and check the same budget throughout delivery.
export function responseDeadline(controller, timeoutMs) {
  const deadline = performance.now() + timeoutMs;
  return () => {
    if (performance.now() >= deadline) controller.abort();
    controller.signal.throwIfAborted();
  };
}
class ResponseByteLimit extends Error {
  constructor() { super('Response exceeds the browser byte limit.'); }
}
export async function readBytes(response, signal, maximum, check = () => signal.throwIfAborted()) {
  integer(maximum, 'response byte limit');
  const declared = response.headers.get('Content-Length');
  // Fetch exposes decoded bytes while retaining the encoded representation's
  // Content-Length. Comparing those lengths rejects valid proxy-compressed
  // replies (including mutation receipts). Coding overhead can also be larger
  // than a small decoded budget. Keep framing checks for identity responses;
  // for encoded responses Fetch owns wire framing and content decoding, and
  // the streaming counter below always enforces the decoded allocation bound.
  const encoded = (response.headers.get('Content-Encoding') ?? '').split(',')
    .some(coding => coding.trim() !== '' && coding.trim().toLowerCase() !== 'identity');
  if (declared !== null && (!/^(0|[1-9][0-9]*)$/.test(declared) ||
      (!encoded && BigInt(declared) > BigInt(maximum)))) { cancelBody(response.body); throw new ResponseByteLimit(); }
  if (!response.body) fail('Missing response body.');
  const reader = response.body.getReader(), chunks = []; let size = 0;
  const cancel = () => cancelBody(reader);
  signal.addEventListener('abort', cancel, { once: true });
  try {
    while (true) {
      check(); const next = await reader.read(); check();
      if (next.done) break;
      size += next.value.byteLength;
      if (size > maximum) throw new ResponseByteLimit();
      chunks.push(next.value);
    }
    if (!encoded && declared !== null && BigInt(declared) !== BigInt(size)) fail('Truncated or inconsistent HTTP response length.');
    const bytes = new Uint8Array(size); let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
    return bytes;
  } finally { signal.removeEventListener('abort', cancel); cancelBody(reader); reader.releaseLock(); }
}
// Deliver each complete native progress record before waiting for the next.
// A terminal record is provisional until EOF validates framing and total bytes.
// The caller must not install refined state until this function returns.
export async function readJsonRecords(response, signal, maximum, onRecord, check = () => signal.throwIfAborted()) {
  integer(maximum, 'progressive response byte limit', 1, REPLY_LIMIT);
  if (typeof onRecord !== 'function') fail('A progressive record consumer is required.');
  const declared = response.headers.get('Content-Length');
  const encoded = (response.headers.get('Content-Encoding') ?? '').split(',')
    .some(coding => coding.trim() !== '' && coding.trim().toLowerCase() !== 'identity');
  if (declared !== null && (!/^(0|[1-9][0-9]*)$/.test(declared) ||
      (!encoded && BigInt(declared) > BigInt(maximum)))) { cancelBody(response.body); throw new ResponseByteLimit(); }
  if (!response.body) fail('Missing response body.');
  const reader = response.body.getReader();
  let size = 0, count = 0, pending = 0;
  let buffer = new Uint8Array(Math.min(maximum, 64 * 1024));
  const append = bytes => {
    const needed = pending + bytes.length;
    if (needed > buffer.length) {
      const grown = new Uint8Array(Math.max(needed, Math.min(maximum, buffer.length * 2)));
      grown.set(buffer.subarray(0, pending)); buffer = grown;
    }
    buffer.set(bytes, pending); pending = needed;
  };
  const cancel = () => cancelBody(reader);
  signal.addEventListener('abort', cancel, { once: true });
  try {
    while (true) {
      check(); const next = await reader.read(); check();
      if (next.done) break;
      if (!(next.value instanceof Uint8Array)) fail('Invalid progressive response bytes.');
      size += next.value.byteLength;
      if (size > maximum) throw new ResponseByteLimit();
      let start = 0;
      while (start < next.value.length) {
        if (count >= 2) fail('Unexpected extra progressive record.');
        const end = next.value.indexOf(10, start);
        if (end < 0) { append(next.value.subarray(start)); break; }
        append(next.value.subarray(start, end));
        if (!pending) fail('Empty progressive record.');
        const row = record(json(buffer.subarray(0, pending))); pending = 0;
        // An async consumer cannot hold the network reader after cancellation.
        // Promise.race observes any late rejection without reviving this read.
        let abort;
        try {
          const cancelled = new Promise((resolve, reject) => {
            abort = () => { try { signal.throwIfAborted(); } catch (error) { reject(error); } };
            signal.addEventListener('abort', abort, { once: true });
            if (signal.aborted) abort();
          });
          await Promise.race([Promise.resolve().then(() => {
            check(); return onRecord(row, count);
          }), cancelled]);
        } finally { signal.removeEventListener('abort', abort); }
        check(); count += 1; start = end + 1;
      }
    }
    if (!encoded && declared !== null && BigInt(declared) !== BigInt(size)) fail('Truncated or inconsistent HTTP response length.');
    if (pending || count !== 2) fail('Incomplete progressive response; the refinement outcome was not delivered.');
  } finally { signal.removeEventListener('abort', cancel); cancelBody(reader); reader.releaseLock(); }
}
export function json(bytes) { return JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)); }
export function apiError(status) {
  const error = new Error(({ 401: 'Credential rejected or revoked.', 403: 'Required independent scope is missing or this endpoint is disabled.',
    404: 'PR or repository unavailable.', 409: 'Subject or snapshot changed; refresh explicitly.', 429: 'Quota exceeded; retry after the server quota window.' })[status] ?? `API request failed (HTTP ${status}).`);
  error.status = status; return error;
}
// A terminal publication must carry the caller's original recovery key and
// stay outside the cancellable-view lane. These are transport preconditions,
// not authorization: the server still decides every command. Never synthesize
// a key, resubmit a body during outcome lookup, or turn a read into a write.
function requirePublicationEnvelope(path, method, body, key, read) {
  const route = path.split('?', 1)[0];
  const publication = /^pulls\/[1-9][0-9]*\/(?:open|update|close|reopen|retarget|merge|fast-forward|reviews\/(?:approve|request-changes|withdraw))$/.test(route) ||
    /^queues\/[1-9][0-9]*\/(?:enqueue|dequeue|reorder|refresh|land|land-candidate|land-squash|land-rebase)$/.test(route) ||
    (method !== 'GET' && /^pulls\/[1-9][0-9]*\/(?:comments(?:\/append)?|labels(?:\/add)?)$/.test(route)) ||
    /^source\/(?:apply|initial\/apply|rebase\/apply|branches\/(?:create|update|delete|rename|transaction)|bundle\/(?:import|fetch)|tags\/(?:lightweight|annotated|delete))$/.test(route);
  const recovery = route === 'outcomes';
  if ((publication || recovery) && (path !== route || method !== 'POST' || read !== false ||
      typeof key !== 'string' || !key || (recovery ? body !== undefined : body === undefined))) {
    fail('Publication and outcome recovery require an explicit POST, recovery key and non-read lifecycle.');
  }
}
// Rotated credentials can inspect an original principal's outcome, never replay
// its command in another principal's idempotency namespace. The caller must
// select the expected original principal explicitly; absence cannot identify it.
function recoverySelection(value) {
  keys(value, ['key', 'principal']);
  if (typeof value.key !== 'string' || !/^[\x21-\x7e]{1,256}$/.test(value.key)) fail('Invalid original recovery key.');
  return Object.freeze({ key: value.key, principal: principal(value.principal) });
}
// Abort an old view without cancelling a submitted mutation; disconnect cancels
// both but never erases the pending request's responsibility.
export class Transport {
  #fetch; #crypto; #token = ''; #fingerprint = ''; #recovery = null; #epoch = 0; #all = new Set(); #reads = new Set(); #timeout; #source; #initial; #branches; #defaultBranch; #search; #transfers; #tags; #replay; #rebase; #checkEvidence; #queues; #artifacts; #pullReadOnly; #sponsoredRead;
  // WebIDL fetch refuses any receiver but the global (Chrome: "Illegal invocation"),
  // so the stored fetch is always invoked as a plain call, never as a method of this client.
  constructor({ href, fetchImpl = globalThis.fetch, cryptoImpl = globalThis.crypto, timeoutMs = 30_000, pageSuffix = '/ui/pulls/', checkEvidenceOnly = false, pullReadOnly = false, sponsoredRead = false }) {
    if (typeof checkEvidenceOnly !== 'boolean' || (checkEvidenceOnly && pageSuffix !== '/ui/pulls/')) fail('Invalid workflow evidence browser profile.');
    if (typeof pullReadOnly !== 'boolean' || typeof sponsoredRead !== 'boolean' ||
        (pullReadOnly && (pageSuffix !== '/ui/pulls/' || checkEvidenceOnly)) ||
        (sponsoredRead && !pullReadOnly && !checkEvidenceOnly)) fail('Sponsored PR reads require a closed read-only profile.');
    this.#checkEvidence = checkEvidenceOnly;
    this.#pullReadOnly = pullReadOnly; this.#sponsoredRead = sponsoredRead;
    this.#queues = pageSuffix === '/ui/queues/';
    this.#artifacts = pageSuffix === '/ui/artifacts/';
    this.#defaultBranch = pageSuffix === '/ui/default-branch/';
    this.root = Object.freeze(rootFor(href, pageSuffix)); this.#source = pageSuffix === '/ui/source/'; this.#initial = pageSuffix === '/ui/initial/'; this.#branches = pageSuffix === '/ui/branches/'; this.#search = pageSuffix === '/ui/search/'; this.#transfers = pageSuffix === '/ui/transfers/'; this.#tags = pageSuffix === '/ui/tags/'; this.#replay = pageSuffix === '/ui/replay/'; this.#rebase = pageSuffix === '/ui/rebase/'; this.#fetch = (...request) => fetchImpl(...request); this.#crypto = cryptoImpl;
    this.#timeout = integer(timeoutMs, 'timeout', 1, 300_000);
  }
  get connected() { return Boolean(this.#token); }
  get fingerprint() { return this.#fingerprint; }
  get recoveryOnly() { return this.#recovery !== null; }
  get epoch() { return this.#epoch; }
  get crypto() { return this.#crypto; }
  async connect(token, requiredFingerprint = null, recovery = null) {
    this.disconnect(); const epoch = this.#epoch;
    const selected = recovery === null ? null : recoverySelection(recovery);
    if (selected && (this.#search || this.#checkEvidence || this.#artifacts || this.#pullReadOnly)) fail('This read-only connection has no outcome recovery profile.');
    // Existing profiles keep their credential grammar. Sponsored PR disclosure
    // is an explicit opt-in inside independently closed read-only route sets.
    if (typeof token !== 'string' || !(/^[0-9a-f]{64}$/.test(token) ||
        ((this.#search || this.#sponsoredRead) && /^fgagent_[0-9a-f]{64}$/.test(token)))) fail(this.#search
      ? 'A canonical source-read credential is required.' : this.#sponsoredRead
        ? 'A canonical read credential is required.' : 'A 64-character lowercase hexadecimal token is required.');
    const fingerprint = hex(new Uint8Array(await this.#crypto.subtle.digest('SHA-256', utf8.encode(token))));
    if (epoch !== this.#epoch) fail('Connection superseded.');
    if (!selected && requiredFingerprint !== null && fingerprint !== requiredFingerprint) fail('Unresolved request belongs to another credential.');
    // Install the restriction before making a rotated credential visible, even
    // to another microtask awaiting this connection. Ordinary connect is unchanged.
    this.#recovery = selected; this.#fingerprint = fingerprint; this.#token = token;
  }
  disconnect() { this.#epoch += 1; for (const c of this.#all) c.abort(); this.#token = ''; this.#fingerprint = ''; this.#recovery = null; }
  restrictToRecovery(selection) {
    const selected = recoverySelection(selection);
    if (!this.connected || this.#search || this.#checkEvidence || this.#artifacts || this.#pullReadOnly || this.#all.size) fail('Recovery-only selection requires an idle connected mutation profile.');
    if (this.#recovery && (selected.key !== this.#recovery.key || selected.principal !== this.#recovery.principal)) fail('Reconnect explicitly before selecting another recovery identity.');
    // Receipt restoration invokes this only after verifying its original key.
    this.#recovery = selected;
  }
  cancelReads() { for (const c of this.#reads) c.abort(); }
  async request(path, { method = 'GET', body, contentType = 'application/x-www-form-urlencoded', key, statuses = [200], maximum = REPLY_LIMIT, read = true, binary = false, headerNames = [], onRecord = null } = {}) {
    if (!this.connected) fail('Connect an explicitly scoped token first.');
    const streaming = onRecord !== null;
    // Streaming is one closed source-read route, never an alternate framing for
    // mutations, outcome recovery, artifacts or another browser profile.
    if ((streaming && (typeof onRecord !== 'function' || !this.#search || path !== 'source/search-progressive')) ||
        (path === 'source/search-progressive' && !streaming)) fail('Progressive source search requires a streamed read.');
    const recovery = this.#recovery;
    if (recovery) {
      if (path !== 'outcomes' || method !== 'POST' || body !== undefined || key !== recovery.key ||
          read !== false || binary !== false || !Array.isArray(statuses) || statuses.length !== 1 || statuses[0] !== 200) fail('Recovery-only connection permits only the original key lookup; it cannot resend a mutation.');
      maximum = Math.min(integer(maximum, 'recovery response limit', 1, REPLY_LIMIT), 32 * 1024);
    }
    if (!Array.isArray(headerNames) || headerNames.length > 16 || headerNames.some(name => typeof name !== 'string' || !/^[a-z0-9-]{1,64}$/i.test(name))) fail('Invalid response header selection.');
    const capturedHeaders = [...headerNames];
    const url = new URL(path, this.root.api);
    if (this.#pullReadOnly) {
      const list = /^pulls(?:\?[^#]*)?$/.test(path), checks = /^pulls\/[1-9][0-9]*\/checks(?:\?[^#]*)?$/.test(path);
      const detail = /^pulls\/[1-9][0-9]*(?:\?[^#]*)?$/.test(path);
      if (!(list || checks || detail) || method !== 'GET' || body !== undefined || key !== undefined || !read ||
          binary || headerNames.length || contentType !== 'application/x-www-form-urlencoded' ||
          !Array.isArray(statuses) || statuses.length !== (list ? 1 : 2) || statuses[0] !== 200 ||
          (!list && statuses[1] !== 404)) fail('PR metadata and checks are a closed bodyless read-only profile.');
      const seen = new Set();
      for (const [name, value] of url.searchParams) {
        if (seen.has(name) || !(name === 'expected_head' || (!detail && ['after', 'limit'].includes(name)))) fail('Invalid PR read query.');
        seen.add(name);
        if (name === 'expected_head') snapshot(value);
        else if (name === 'after' && checks) {
          if (!/^check\/[0-9a-v]{51}[0g]$/.test(value)) fail('Invalid workflow check cursor.');
        } else {
          const n = decimal(value, name, name === 'limit' ? 1 : 0);
          if (name === 'limit' && n > 100) fail('Invalid PR page size.');
        }
      }
      if ((checks || Number(url.searchParams.get('after') ?? 0) > 0) && !seen.has('expected_head')) fail('PR checks and continuations require their original snapshot.');
      integer(maximum, 'PR read response limit', 1, REPLY_LIMIT);
    }
    if (this.#defaultBranch) {
      const observation = /^default-branch(?:\?[^#]+)?$/.test(path) && method === 'GET';
      const listing = path === 'source/refs';
      const publication = path === 'default-branch' && method === 'POST';
      const outcome = path === 'outcomes';
      if (!(observation || listing || publication || outcome) || binary || headerNames.length ||
          contentType !== 'application/x-www-form-urlencoded') fail('Invalid default-branch profile route.');
      integer(maximum, 'default-branch response limit', 1, listing ? 1024 * 1024 : 32 * 1024);
      if (observation || listing) {
        if (key !== undefined || !read || statuses.length !== 1 || statuses[0] !== 200 ||
            (observation ? body !== undefined : method !== 'POST')) fail('Default-branch observations are read-only.');
      } else if (method !== 'POST' || read || typeof key !== 'string' || !/^[\x21-\x7e]{1,256}$/.test(key) ||
          (outcome ? (body !== undefined || statuses.length !== 1 || statuses[0] !== 200)
            : (statuses.length !== 2 || statuses[0] !== 200 || statuses[1] !== 409))) fail('Default-branch publication requires the original key and non-read lifecycle.');
      if (observation) {
        const entries = [...url.searchParams];
        if (entries.length > 1 || entries.some(([name, value]) => name !== 'expected_head' || !/^alg:[12]:[0-9a-f]{64}$/.test(value))) fail('Invalid default-branch snapshot query.');
      }
      if (listing || publication) {
        if (typeof body !== 'string' || utf8.encode(body).length > 8192) fail('Invalid default-branch form.');
        const values = new URLSearchParams(body), seen = new Set();
        const allowed = listing ? ['object_format', 'namespace', 'limit', 'cursor_encoding', 'expected_head', 'after']
          : ['expected_default_hex', 'expect_no_default', 'reference_hex', 'expected_tip'];
        for (const [name] of values) { if (seen.has(name) || !allowed.includes(name)) fail('Unknown or repeated default-branch field.'); seen.add(name); }
        if (listing) {
          if (values.get('namespace') !== 'branches' || values.get('cursor_encoding') !== 'hex' ||
              !/^alg:[12]:[0-9a-f]{64}$/.test(values.get('expected_head') ?? '') || seen.size !== (values.has('after') ? 6 : 5)) fail('Default-branch candidates require the exact observed snapshot.');
          format(values.get('object_format')); integer(decimal(values.get('limit'), 'reference page size', 1), 'reference page size', 1, 100);
          if (values.has('after')) branchBytes(values.get('after'));
        } else {
          if (seen.size !== 3 || values.has('expected_default_hex') === values.has('expect_no_default')) fail('One exact old default expectation is required.');
          if (values.has('expected_default_hex')) branchBytes(values.get('expected_default_hex'));
          else if (values.get('expect_no_default') !== 'true') fail('Absent default requires an explicit true expectation.');
          branchBytes(values.get('reference_hex'));
          const tip = values.get('expected_tip');
          if (typeof tip !== 'string' || !/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(tip)) fail('Native hexadecimal default-branch tip required.');
          oid(tip, tip.length === 40 ? 'sha1' : 'sha256');
        }
      }
    }
    if (this.#artifacts) {
      const content = /^artifacts\/[0-9a-f]{64}\/content$/.test(path);
      if (!/^artifacts\/[0-9a-f]{64}(?:\/content)?$/.test(path) || method !== 'GET' ||
          body !== undefined || key !== undefined || read !== true || binary !== content ||
          contentType !== 'application/x-www-form-urlencoded' || !Array.isArray(statuses) ||
          statuses.length !== 1 || statuses[0] !== 200) fail('Artifacts are a closed, bodyless, read-only profile.');
      integer(maximum, 'artifact response limit', content ? 0 : 1, content ? 16 * 1024 * 1024 : 16 * 1024);
    }
    if (this.#queues) {
      const list = /^queues(?:\?[^#]*)?$/.test(path);
      const selected = /^(?:queues|pulls)\/[1-9][0-9]*(?:\?[^#]*)?$/.test(path);
      const candidate = /^queues\/[1-9][0-9]*\/(?:land-candidate|land-squash|land-rebase)$/.test(path);
      const prepare = /^queues\/[1-9][0-9]*\/prepare(?:-prefix|-rebase)?$/.test(path) || /^pulls\/[1-9][0-9]*\/prepare-rebase$/.test(path);
      const inspect = /^pulls\/[1-9][0-9]*\/inspect(?:-rebase)?$/.test(path);
      const targetTree = path === 'source/tree';
      const publication = candidate || /^queues\/[1-9][0-9]*\/(?:enqueue|dequeue|reorder|refresh|land)$/.test(path);
      const outcome = path === 'outcomes';
      const multipart = /^multipart\/form-data; boundary=[A-Za-z0-9-_.]{1,70}$/.test(contentType);
      if (headerNames.length || !(list || selected || publication || outcome || prepare || inspect || targetTree) ||
          binary !== prepare || ((candidate || inspect) ? !multipart : contentType !== 'application/x-www-form-urlencoded')) fail('Invalid queue-profile route.');
      if (list || selected) {
        if (method !== 'GET' || body !== undefined || key !== undefined || !read ||
            statuses.length !== (list ? 1 : 2) || statuses[0] !== 200 || (selected && statuses[1] !== 404)) fail('Queue and PR observations are read-only.');
        const seen = new Set();
        for (const [name, value] of url.searchParams) {
          if (seen.has(name) || !(name === 'expected_head' || (list && ['after', 'limit'].includes(name)))) fail('Invalid queue read query.');
          seen.add(name);
          if (name === 'expected_head') snapshot(value);
          else { const n = decimal(value, name, name === 'limit' ? 1 : 0); if (name === 'limit' && n > 100) fail('Invalid queue page size.'); }
        }
        if (Number(url.searchParams.get('after') ?? 0) > 0 && !seen.has('expected_head')) fail('Queue continuation requires its original snapshot.');
        integer(maximum, 'queue response limit', 1, REPLY_LIMIT);
      } else if (targetTree) {
        if (method !== 'POST' || !read || key !== undefined || statuses.length !== 1 || statuses[0] !== 200 ||
            typeof body !== 'string' || utf8.encode(body).length > FORM_LIMIT) fail('Queue target observations require a bounded read-only request.');
        integer(maximum, 'target observation response limit', 1, REPLY_LIMIT);
      } else if (prepare || inspect) {
        const bodyLimit = prepare ? FORM_LIMIT : 16 * 1024 * 1024 + FORM_LIMIT + 4096;
        if (method !== 'POST' || !read || key !== undefined ||
            statuses.length !== (prepare ? 2 : 1) || statuses[0] !== 200 || (prepare && statuses[1] !== 409) ||
            !((typeof body === 'string' && utf8.encode(body).length <= bodyLimit) ||
              (typeof Blob !== 'undefined' && body instanceof Blob && body.size <= bodyLimit))) fail('Queue candidate preparation and inspection are bounded read-only requests.');
        integer(maximum, 'queue candidate response limit', 1, prepare ? 18 * 1024 * 1024 + 16 * 1024 : REPLY_LIMIT);
      } else {
        const bodyLimit = candidate ? 16 * 1024 * 1024 + FORM_LIMIT + 4096 : path.endsWith('/refresh') ? FORM_LIMIT : 64 * 1024;
        if (method !== 'POST' || read || typeof key !== 'string' || !/^[\x21-\x7e]{1,256}$/.test(key) ||
            statuses.length !== (outcome ? 1 : 2) || statuses[0] !== 200 || (publication && statuses[1] !== 409) ||
            (outcome ? body !== undefined : !((typeof body === 'string' && utf8.encode(body).length <= bodyLimit) ||
              (typeof Blob !== 'undefined' && body instanceof Blob && body.size <= bodyLimit)))) fail('Queue publication needs the exact form and original recovery key.');
        integer(maximum, 'queue terminal response limit', 1, REPLY_LIMIT);
      }
    }
    if (this.#checkEvidence) {
      if (method !== 'GET' || body !== undefined || key !== undefined || !read || binary ||
          statuses.length !== 1 || statuses[0] !== 200) fail('Workflow evidence is a closed read-only profile.');
      integer(maximum, 'workflow evidence response limit', 1, REPLY_LIMIT);
      const query = [...url.searchParams];
      if (query.length !== 2 || url.searchParams.getAll('check').length !== 1 || url.searchParams.getAll('expected_head').length !== 1 ||
          !/^check\/[0-9a-v]{51}[0g]$/.test(url.searchParams.get('check') ?? '') ||
          !/^alg:2:[0-9a-f]{64}$/.test(url.searchParams.get('expected_head') ?? '')) fail('Workflow evidence needs one exact check and snapshot.');
    }
    // The search profile has no write, artifact, recovery or alternate-method lane.
    if (this.#search && (method !== 'POST' || key !== undefined || !read || binary ||
        contentType !== 'application/x-www-form-urlencoded' || typeof body !== 'string' ||
        (body.length > FORM_LIMIT || utf8.encode(body).length > FORM_LIMIT) || statuses.length !== 1 || statuses[0] !== 200)) fail('Search is a closed read-only profile.');
    if (this.#search) integer(maximum, 'search response limit', 1, REPLY_LIMIT);
    if (this.#branches && path === 'source/ref-history') {
      if (method !== 'POST' || key !== undefined || !read || binary || headerNames.length ||
          contentType !== 'application/x-www-form-urlencoded' || typeof body !== 'string' || utf8.encode(body).length > 8192 ||
          !Array.isArray(statuses) || statuses.length !== 1 || statuses[0] !== 200) fail('Reference safety history is a bounded read-only POST.');
      integer(maximum, 'reference history response limit', 1, 256 * 1024);
    }
    if (this.#tags) {
      const reading = path === 'source/refs' || path === 'source/tags/inspect';
      if (method !== 'POST' || binary || contentType !== 'application/x-www-form-urlencoded' ||
          (reading ? (key !== undefined || !read) : (typeof key !== 'string' || !key || read)) ||
          (path === 'outcomes' ? body !== undefined : typeof body !== 'string' || utf8.encode(body).length > FORM_LIMIT)) fail('Invalid tag-profile request.');
      integer(maximum, 'tag response limit', 1, REPLY_LIMIT);
    }
    if (this.#replay) {
      const write = path === 'source/apply' || path === 'outcomes';
      if (method !== 'POST' || (write ? (typeof key !== 'string' || !key || read) : (key !== undefined || !read)) ||
          (path === 'outcomes' ? body !== undefined : body === undefined)) fail('Invalid replay-profile request.');
      integer(maximum, 'replay response limit', 1, 18 * 1024 * 1024);
    }
    if (this.#rebase) {
      const write = path === 'source/rebase/apply' || path === 'outcomes';
      if (method !== 'POST' || (write ? (typeof key !== 'string' || !key || read) : (key !== undefined || !read)) ||
          (path === 'outcomes' ? body !== undefined : body === undefined)) fail('Invalid rebase-profile request.');
      integer(maximum, 'rebase response limit', 1, 18 * 1024 * 1024);
    }
    // PR comparison is a closed read lane, despite POST form framing.
    if (/^pulls\/[1-9][0-9]*\/diff(?:\?|$)/.test(path) &&
        (method !== 'POST' || key !== undefined || !read || binary || path.includes('?') ||
         contentType !== 'application/x-www-form-urlencoded' || typeof body !== 'string' ||
         utf8.encode(body).length > FORM_LIMIT || statuses.length !== 1 || statuses[0] !== 200)) fail('PR diff is read-only.');
    if (/^pulls\/[1-9][0-9]*\/checks(?:\?|$)/.test(path) &&
        (method !== 'GET' || body !== undefined || key !== undefined || !read || binary ||
         statuses.length !== 2 || statuses[0] !== 200 || statuses[1] !== 404)) fail('PR checks are a closed read-only profile.');
    if (/^pulls\/[1-9][0-9]*\/labels(?:\/add)?(?:\?|$)/.test(path)) {
      const reading = method === 'GET';
      if ((reading && path.split('?', 1)[0].endsWith('/add')) || binary || headerNames.length || contentType !== 'application/x-www-form-urlencoded' ||
          (reading ? (body !== undefined || key !== undefined || !read || statuses.length !== 2 || statuses[0] !== 200 || statuses[1] !== 404)
            : (method !== 'POST' || path.includes('?') || read || body === undefined || statuses.length !== 2 || statuses[0] !== 200 || statuses[1] !== 409))) fail('Invalid PR labels request.');
      integer(maximum, 'PR labels response limit', 1, 32 * 1024);
    }
    if (/^pulls\/[1-9][0-9]*\/comments(?:\/append)?(?:\?|$)/.test(path)) {
      const reading = method === 'GET';
      if ((reading && path.split('?', 1)[0].endsWith('/append')) || binary || contentType !== 'application/x-www-form-urlencoded' ||
          (reading ? (body !== undefined || key !== undefined || !read || statuses.length !== 2 || statuses[0] !== 200 || statuses[1] !== 404)
            : (method !== 'POST' || path.includes('?') || read || body === undefined || statuses.length !== 2 || statuses[0] !== 200 || statuses[1] !== 409))) fail('Invalid PR conversation request.');
      integer(maximum, 'conversation response limit', 1, REPLY_LIMIT);
    }
    if (/^pulls\/search(?:\?|$)/.test(path)) {
      if (method !== 'GET' || body !== undefined || key !== undefined || !read || binary ||
          statuses.length !== 1 || statuses[0] !== 200) fail('PR search is a bodyless read at one snapshot.');
      integer(maximum, 'PR search response limit', 1, REPLY_LIMIT);
    }
    if (/^pulls\/[1-9][0-9]*\/(?:prepare-rebase|resolve-rebase|inspect-rebase)(?:\?|$)/.test(path)) {
      const resolving = path.endsWith('/resolve-rebase'), preparing = !path.endsWith('/inspect-rebase');
      const multipart = /^multipart\/form-data; boundary=[A-Za-z0-9-_.]{1,70}$/.test(contentType);
      const formType = contentType === 'application/x-www-form-urlencoded';
      if (method !== 'POST' || body === undefined || key !== undefined || !read || path.includes('?') || headerNames.length ||
          binary !== preparing || (resolving ? !(formType || multipart) : preparing ? !formType : !multipart) ||
          statuses.length !== (preparing ? 2 : 1) || statuses[0] !== 200 || (preparing && statuses[1] !== 409)) fail('Invalid read-only PR rebase request.');
      const bodyLimit = preparing && !resolving ? FORM_LIMIT : 16 * 1024 * 1024 + FORM_LIMIT + 64 * 1024;
      if (!((typeof body === 'string' && utf8.encode(body).length <= bodyLimit) ||
          (typeof Blob !== 'undefined' && body instanceof Blob && body.size <= bodyLimit))) fail('PR rebase input exceeds its bounded envelope.');
      integer(maximum, 'PR rebase response limit', 1, preparing ? 18 * 1024 * 1024 + 16 * 1024 : REPLY_LIMIT);
    }
    const commentSourceRead = (path === 'source/tree' || path === 'source/historical-blob') &&
      method === 'POST' && read === true && key === undefined && !binary && !headerNames.length &&
      contentType === 'application/x-www-form-urlencoded' && typeof body === 'string' && utf8.encode(body).length <= FORM_LIMIT &&
      statuses.length === 1 && statuses[0] === 200 && Number.isSafeInteger(maximum) && maximum > 0 && maximum <= REPLY_LIMIT;
    const allowed = this.#defaultBranch
      ? /^(?:default-branch(?:\?[^#]+)?|source\/refs|outcomes)$/.test(path)
      : this.#artifacts
      ? /^artifacts\/[0-9a-f]{64}(?:\/content)?$/.test(path)
      : this.#queues
      ? /^(?:queues(?:\/[1-9][0-9]*(?:\/(?:enqueue|dequeue|reorder|refresh|land|prepare|prepare-prefix|prepare-rebase|land-candidate|land-squash|land-rebase))?)?(?:\?[^#]*)?|pulls\/[1-9][0-9]*(?:\/(?:inspect|prepare-rebase|inspect-rebase))?(?:\?[^#]*)?|source\/tree|outcomes)$/.test(path)
      : this.#checkEvidence
      ? /^pulls\/[1-9][0-9]*\/checks\/evidence\?[^#]+$/.test(path)
      : this.#pullReadOnly
      ? /^pulls(?:\/[1-9][0-9]*(?:\/checks)?)?(?:\?[^#]*)?$/.test(path)
      : this.#rebase
      ? /^(?:source\/(?:tree|rebase\/(?:prepare|resolve|inspect|apply))|outcomes)$/.test(path)
      : this.#replay
      ? /^(?:source\/(?:tree|inspect|apply|(?:cherry-pick|revert)\/(?:prepare|resolve))|outcomes)$/.test(path)
      : this.#tags
      ? /^(?:source\/(?:refs|tags\/(?:inspect|lightweight|annotated|delete))|outcomes)$/.test(path)
      : this.#transfers
      ? /^(?:source\/(?:refs|bundle\/(?:export|import|fetch))|outcomes)$/.test(path)
      : this.#search
      ? /^source\/(?:search|search-batch|search-regex|search-index|search-symbols-index|search-initial|context-initial|search-progressive|commit|tree|blob)$/.test(path)
      : this.#branches
      ? /^(?:source\/(?:refs|ref-history|branches\/(?:create|update|delete|rename|transaction))|outcomes)$/.test(path)
      : this.#initial
      ? /^(?:source\/initial\/(?:prepare|apply)|outcomes)$/.test(path)
      : this.#source
      ? /^(?:source\/(?:tree|blob|prepare|inspect|apply)|outcomes)$/.test(path)
      : commentSourceRead || /^(pulls(?:\/search|\/[1-9][0-9]*(?:\/(?:open|update|close|reopen|retarget|diff|checks|labels(?:\/add)?|comments(?:\/append)?|prepare|prepare-rebase|resolve|resolve-rebase|inspect|inspect-rebase|merge|fast-forward|reviews(?:\/(?:approve|request-changes|withdraw))?))?)?(?:\?[^#]*)?|outcomes)$/.test(path);
    if (!allowed || url.origin !== this.root.origin || !url.pathname.startsWith(`${this.root.route}/api/v1/`)) fail('Invalid API route.');
    requirePublicationEnvelope(path, method, body, key, read);
    const epoch = this.#epoch, controller = new AbortController(); this.#all.add(controller); if (read) this.#reads.add(controller);
    const check = responseDeadline(controller, this.#timeout);
    const timer = setTimeout(() => controller.abort(), this.#timeout);
    const headers = { Authorization: `Bearer ${this.#token}`, Accept: streaming ? 'application/x-ndjson' : this.#artifacts && binary ? 'application/octet-stream' : this.#transfers && binary ? 'application/x-git-bundle' : binary ? 'multipart/mixed, application/json' : 'application/json' };
    if (body !== undefined) headers['Content-Type'] = contentType;
    if (key) headers['Idempotency-Key'] = key;
    let response;
    try {
      response = await this.#fetch(url, { method, body, headers, signal: controller.signal, redirect: 'error', mode: 'same-origin',
        credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer' });
      controller.signal.throwIfAborted();
      if (epoch !== this.#epoch) fail('Connection superseded.');
      if (response.redirected || (response.url && response.url !== url.href)) fail('API redirect refused.');
      if (!statuses.includes(response.status)) {
        const error = apiError(response.status);
        if (this.#artifacts && response.status === 404) error.message = 'Artifact or repository unavailable.';
        const mergeLimitRoute = /^(?:pulls|queues)\/[1-9][0-9]*\/(?:prepare(?:-prefix)?|resolve)$/.test(path);
        if (mergeLimitRoute && response.status === 413
            && /^application\/json(?:\s*;|$)/i.test(response.headers.get('Content-Type') ?? '')) {
          try {
            check();
            const bytes = await readBytes(response, controller.signal, 4096, check);
            check();
            const payload = json(bytes);
            if (payload?.code === 'resource_limit' && typeof payload?.detail === 'string'
                && /^[\x20-\x7e]{1,512}$/.test(payload.detail)) {
              error.code = payload.code;
              error.message = payload.detail;
            }
          } catch (cause) {
            if (epoch !== this.#epoch) throw cause;
          }
          if (epoch !== this.#epoch) fail('Connection superseded.');
        }
        // Only this closed read endpoint exposes a small diagnostic code. Never
        // render server prose, accept an error as a result, or broaden statuses.
        if (this.#search && ['source/search-index', 'source/search-symbols-index', 'source/search-initial', 'source/context-initial', 'source/search-progressive'].includes(path) && response.status === 409
            && /^application\/json(?:\s*;|$)/i.test(response.headers.get('Content-Type') ?? '')) {
          // Even if the optional diagnostic times out, the known conflict
          // must retire the continuation. A timeout alone permits a retry.
          let detail;
          try {
            check();
            const bytes = await readBytes(response, controller.signal, 4096, check);
            check(); detail = json(bytes); check();
          } catch (cause) {
            if (epoch !== this.#epoch) throw cause;
            // Preserve the local limit diagnosis alongside the known 409.
            // A stream or JSON decoder error can include remote text.
            if (cause instanceof ResponseByteLimit) error.message += ' ' + cause.message;
            throw error;
          }
          if (epoch !== this.#epoch) fail('Connection superseded.');
          const codes = ['source/search-initial', 'source/context-initial', 'source/search-progressive'].includes(path)
            ? ['source_index_uninitialized', 'source_index_stale', 'symbol_index_uninitialized', 'symbol_index_stale', 'index_checkpoint_unavailable', 'source_snapshot_mismatch', 'index_generation_mismatch']
            : path === 'source/search-symbols-index'
            ? ['symbol_index_uninitialized', 'symbol_index_stale', 'index_checkpoint_unavailable']
            : ['source_index_uninitialized', 'source_index_stale', 'index_checkpoint_unavailable'];
          if (codes.includes(detail?.error)) error.code = detail.error;
        }
        throw error;
      }
      check();
      const type = response.headers.get('Content-Type') ?? '';
      if (streaming) {
        if (!/^application\/x-ndjson(?:\s*;|$)/i.test(type)) fail('Expected a progressive NDJSON API response.');
      } else if (!binary && !/^application\/json(?:\s*;|$)/i.test(type)) fail('Expected a JSON API response.');
      if (this.#artifacts && (response.headers.get('X-Content-Type-Options') !== 'nosniff' ||
          (binary && (type !== 'application/octet-stream' || response.headers.get('Content-Disposition') !==
            `attachment; filename="artifact-${path.split('/')[1]}"`)))) fail('Expected inert native artifact response headers.');
      let value = null;
      if (streaming) {
        await readJsonRecords(response, controller.signal, maximum, async (row, index) => {
          if (epoch !== this.#epoch) fail('Connection superseded.');
          await onRecord(row, index);
          if (epoch !== this.#epoch) fail('Connection superseded.');
        }, check);
      } else {
        const bytes = await readBytes(response, controller.signal, maximum, check);
        check();
        value = binary ? bytes : json(bytes);
      }
      if (epoch !== this.#epoch) fail('Connection superseded.');
      if (recovery && principal(record(value).principal_id) !== recovery.principal) fail('Recovery credential does not identify the selected original principal. Outcome remains unknown.');
      const result = { status: response.status, type, value,
        ...(capturedHeaders.length ? { headers: Object.fromEntries(capturedHeaders.map(name => [name, response.headers.get(name)])) } : {}) };
      check(); return result;
    } catch (error) { if (epoch === this.#epoch && (error.status === 401 || (this.#artifacts && error.status === 403))) this.disconnect(); throw error; }
    finally {
      clearTimeout(timer); this.#all.delete(controller); this.#reads.delete(controller);
      if (response?.body && !response.body.locked) cancelBody(response.body);
    }
  }
}
