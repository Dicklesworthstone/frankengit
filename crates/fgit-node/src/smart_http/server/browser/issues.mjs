// Native issue API client. HTTP success is not a terminal repository decision.
// No ambient credentials, persistent browser storage, automatic mutation retries,
// or client-side authority. Recovery receipts contain private draft data, not tokens.
const encoder = new TextEncoder();
export const MAX_FORM_BYTES = 256 * 1024;
export const MAX_REPLY_BYTES = 8 * 1024 * 1024;
export const MAX_RECEIPT_BYTES = 512 * 1024;
const own = (object, key) => Object.prototype.hasOwnProperty.call(object, key);
const fail = message => { throw new Error(message); };

export function natural(value, field, minimum = 0, maximum = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail(`Invalid or unsupported ${field}; this browser requires exact safe integers.`);
  }
  return value;
}
export function decimal(value, field, minimum = 0) {
  if (typeof value !== 'string' || !/^(?:0|[1-9][0-9]*)$/.test(value)) fail(`Invalid ${field}.`);
  return natural(Number(value), field, minimum);
}
function object(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail('Invalid API object.');
  return value;
}
function text(value, maximum, field, singleLine = false) {
  if (typeof value !== 'string' || value.length > maximum || encoder.encode(value).length > maximum ||
      /[\uD800-\uDFFF]/u.test(value) || value.includes('\0') ||
      (singleLine && (!value.trim() || /[\u0000-\u001f\u007f-\u009f]/u.test(value)))) {
    fail(`Invalid or oversized ${field}.`);
  }
  return value;
}
function opaque(value, field) { return text(value, 256, field, true); }
// The original mutation must commit to both native identity guards before a
// replacement credential can recover it. Legacy two-field bindings describe
// only a repository, so they retain their original credential restriction.
function scopedIssueBinding(binding) {
  if (binding === null) return false;
  object(binding);
  const keys = Object.keys(binding);
  if (keys.length === 2 && ['tenant', 'repository'].every(key => own(binding, key))) {
    opaque(binding.tenant, 'tenant'); opaque(binding.repository, 'repository');
    return false;
  }
  const scoped = ['tenant', 'repository', 'principal', 'incarnation'];
  if (keys.length !== scoped.length || scoped.some(key => !own(binding, key) ||
      typeof binding[key] !== 'string' || !/^[0-9a-f]{32}$/.test(binding[key]))) {
    fail('Invalid issue recovery identity binding.');
  }
  return true;
}
export function snapshotToken(value) {
  if (typeof value !== 'string' || !/^alg:[1-9][0-9]{0,4}:(?:[0-9a-f]{2}){1,64}$/.test(value) ||
      Number(value.split(':')[1]) > 65535) fail('Invalid snapshot token.');
  return value;
}
function compareUtf8(a, b) {
  const left = encoder.encode(a), right = encoder.encode(b);
  for (let i = 0; i < Math.min(left.length, right.length); i += 1) {
    if (left[i] !== right[i]) return left[i] - right[i];
  }
  return left.length - right.length;
}
function checkedLabels(values, canonical = false) {
  if (!Array.isArray(values) || values.length > 32) fail('At most 32 labels are supported.');
  const labels = values.map(label => text(label, 64, 'label', true));
  const sorted = [...labels].sort(compareUtf8);
  if (sorted.some((label, i) => i > 0 && label === sorted[i - 1]) ||
      (canonical && sorted.some((label, i) => label !== labels[i]))) fail('Invalid label ordering or duplicates.');
  return sorted;
}
function checkedAssignees(values, canonical = false) {
  if (!Array.isArray(values) || values.length > 16 ||
      values.some(id => typeof id !== 'string' || !/^[0-9a-f]{32}$/.test(id))) {
    fail('Assignees must contain at most 16 canonical principal IDs.');
  }
  const sorted = [...values].sort();
  if (sorted.some((id, i) => i > 0 && id === sorted[i - 1]) ||
      (canonical && sorted.some((id, i) => id !== values[i]))) fail('Invalid assignee ordering or duplicates.');
  return sorted;
}
export function issueAction(name, fields) {
  object(fields);
  if (!['open', 'edit', 'comment', 'close', 'reopen', 'assign', 'unassign', 'add-labels', 'lock', 'unlock', 'set-milestone', 'clear-milestone'].includes(name)) fail('Unsupported issue action.');
  const assignment = name === 'assign' || name === 'unassign';
  const allowed = name === 'open' || name === 'edit' ? ['title', 'body', 'labels'] : name === 'comment' ? ['body'] : assignment ? ['assignees']
    : name === 'add-labels' ? ['labels'] : name === 'set-milestone' ? ['milestone', 'expected_milestone_version'] : [];
  if (Object.keys(fields).some(key => !allowed.includes(key))) fail('Unknown or inapplicable issue field.');
  const result = {};
  if (own(fields, 'title')) result.title = text(fields.title, 256, 'title', true);
  if (own(fields, 'body')) result.body = text(fields.body, 64 * 1024, 'body');
  if (own(fields, 'labels')) result.labels = checkedLabels(fields.labels);
  if (own(fields, 'assignees')) result.assignees = checkedAssignees(fields.assignees);
  if (name === 'set-milestone') {
    result.milestone = natural(fields.milestone, 'milestone number', 1);
    result.expected_milestone_version = natural(fields.expected_milestone_version, 'expected milestone version', 1);
  }
  if (name === 'open') {
    if (!own(result, 'title') || !own(result, 'body')) fail('Opening an issue requires title and body.');
    result.labels ??= [];
  } else if (name === 'edit' && !Object.keys(result).length) fail('Select at least one field to replace.');
  else if (name === 'comment' && (!own(result, 'body') || !result.body.trim())) fail('Comment must not be empty.');
  else if (assignment && !result.assignees?.length) fail('Name at least one principal to assign or unassign.');
  else if (name === 'add-labels' && !result.labels?.length) fail('Name at least one label to add.');
  return result;
}
export function mutationRequest(number, version, action, fields, binding = null) {
  const scoped = scopedIssueBinding(binding);
  natural(number, 'issue number', 1);
  const append = action === 'append-comment';
  const addAssignees = action === 'add-assignees';
  const addLabels = action === 'add-labels';
  if (append || addAssignees || addLabels) {
    if (version !== null) fail(append ? 'Appending a comment has no expected version.' : addAssignees
      ? 'Adding assignees has no expected version.' : 'Adding labels has no expected version.');
  } else {
    natural(version, 'expected issue version', 0, Number.MAX_SAFE_INTEGER - 1);
    if ((action === 'open') !== (version === 0)) fail('Only a new issue uses expected version zero.');
  }
  // These intent profiles still publish canonical Comment and Assign events.
  // Legacy exact-version receipts retain their original request and key bytes.
  const checked = issueAction(append ? 'comment' : addAssignees ? 'assign' : action, fields);
  const form = new URLSearchParams(append || addAssignees || addLabels ? {} : { expected_version: String(version) });
  for (const name of ['title', 'body']) if (own(checked, name)) form.append(name, checked[name]);
  if (checked.labels) {
    for (const label of checked.labels) form.append('label', label);
    if (action === 'edit' && !checked.labels.length) form.append('clear_labels', 'true');
  }
  if (checked.assignees) for (const id of checked.assignees) form.append('assignee', id);
  for (const name of ['milestone', 'expected_milestone_version']) if (own(checked, name)) form.append(name, String(checked[name]));
  if (scoped) {
    form.append('expected_principal', binding.principal);
    form.append('expected_incarnation', binding.incarnation);
  }
  const body = form.toString();
  if (body.length > MAX_FORM_BYTES) fail('Encoded issue form exceeds 256 KiB.');
  return { number, expected_version: version, action, fields: checked, body };
}
function identity(reply, previous = null) {
  object(reply);
  if (reply.schema_version !== 1) fail('Unsupported issue response version.');
  const result = { tenant: opaque(reply.tenant_id, 'tenant'), repository: opaque(reply.repository_id, 'repository') };
  if (previous && (previous.tenant !== result.tenant || previous.repository !== result.repository)) {
    fail('Repository identity changed. Reconnect explicitly.');
  }
  return result;
}
// Older snapshots predate locking. Derive their unlocked state without adding
// a field to raw API/archive records or changing their canonical bytes.
export function issueLocked(row) {
  object(row);
  if (!own(row, 'locked')) return false;
  if (typeof row.locked !== 'boolean') fail('Invalid issue lock state.');
  return row.locked;
}
// Absence in an older snapshot means unassigned. Keep the original record
// untouched so saved receipts and archive commitments retain their exact bytes.
export function issueMilestone(row) {
  object(row);
  if (!own(row, 'milestone') || row.milestone === null) return null;
  return natural(row.milestone, 'milestone number', 1);
}
export function issueState(row) {
  object(row);
  natural(row.number, 'issue number', 1); natural(row.version, 'issue version', 1);
  issueAction('open', { title: row.title, body: row.body, labels: row.labels });
  checkedLabels(row.labels, true);
  // Older API replies predate assignment metadata. New replies always carry
  // the complete set; a present malformed field is never replaced with empty.
  if (own(row, 'assignees')) checkedAssignees(row.assignees, true);
  issueLocked(row);
  issueMilestone(row);
  if (!['open', 'closed'].includes(row.state)) fail('Invalid issue state.');
  opaque(row.opened_by, 'opening principal'); opaque(row.last_actor, 'last principal');
  natural(row.comments, 'comment count', 0, row.version - 1);
  return row;
}
export function issuePage(reply, { after = 0, limit = 20, head = null, binding = null } = {}) {
  const observed = identity(reply, binding);
  const snapshot = snapshotToken(reply.snapshot_token);
  if (head !== null && snapshot !== head) fail('Issue snapshot moved. Reload explicitly.');
  if (reply.type !== 'issue_page' || reply.after !== after || reply.limit !== limit ||
      !Array.isArray(reply.issues) || reply.issues.length > limit) fail('Invalid issue page.');
  let previous = after;
  for (const row of reply.issues) {
    issueState(row);
    if (row.number <= previous) fail('Invalid issue ordering.');
    previous = row.number;
  }
  if (reply.next_after !== null && (reply.issues.length !== limit || reply.next_after !== previous)) {
    fail('Invalid issue continuation.');
  }
  return { reply, binding: observed, head: snapshot };
}
export function issueHistory(reply, number, { after = 0, limit = 20, head = null, binding = null } = {}) {
  const observed = identity(reply, binding);
  const snapshot = snapshotToken(reply.snapshot_token);
  if (head !== null && snapshot !== head) fail('Issue snapshot moved. Reload explicitly.');
  if (reply.type !== 'issue_history' || reply.after_version !== after || reply.limit !== limit ||
      typeof reply.found !== 'boolean' || !Array.isArray(reply.events) || reply.events.length > limit) fail('Invalid issue history.');
  if (!reply.found) {
    if (reply.issue !== null || reply.events.length || reply.next_after_version !== null) fail('Invalid missing-issue response.');
  } else {
    issueState(reply.issue);
    if (reply.issue.number !== number) fail('Issue number mismatch.');
    const remaining = Math.max(0, reply.issue.version - after);
    const count = Math.min(remaining, limit);
    if (reply.events.length !== count || reply.next_after_version !== (remaining > count ? after + count : null)) {
      fail('Incomplete issue history or invalid continuation.');
    }
    let locked = after === 0 ? false : null;
    let milestone = after === 0 ? null : undefined;
    reply.events.forEach((event, i) => {
      object(event); object(event.action);
      if (event.version !== after + i + 1) fail('History contains a version gap.');
      opaque(event.actor, 'event principal');
      const { name, ...fields } = event.action;
      // This one derived read field is not part of the canonical action.
      // Preserve it on the reply for the presentation consumer, but never
      // weaken issueAction: mutation forms and recovery records stay strict.
      if (own(fields, 'body_rendered')) {
        if (!own(fields, 'body')) fail('Rendered action has no canonical body.');
        delete fields.body_rendered;
      }
      issueAction(name, fields);
      if (name === 'add-labels') checkedLabels(fields.labels, true);
      if (name === 'set-milestone' || name === 'clear-milestone') {
        if (!own(reply.issue, 'milestone')) fail('Milestone history requires an explicit membership state.');
        milestone = name === 'set-milestone' ? fields.milestone : null;
      }
      if (own(fields, 'assignees')) checkedAssignees(fields.assignees, true);
      if ((event.version === 1) !== (name === 'open')) fail('Invalid opening event position.');
      if (name === 'lock' || name === 'unlock') {
        if (!own(reply.issue, 'locked')) fail('Lock history requires an explicit issue lock state.');
        const next = name === 'lock';
        if (locked === next) fail('Invalid issue lock transition.');
        locked = next;
      } else if (name === 'comment' && locked === true) fail('Issue history contains a comment while locked.');
    });
    if (reply.next_after_version === null && locked !== null && locked !== issueLocked(reply.issue)) {
      fail('Issue lock state disagrees with its history.');
    }
    if (reply.next_after_version === null && milestone !== undefined && milestone !== issueMilestone(reply.issue)) {
      fail('Issue milestone disagrees with its history.');
    }
  }
  return { reply, binding: observed, head: snapshot };
}
// The exact native issue predicate, not a query language or an access grant.
// A frozen copy prevents edits to a form/array from changing an in-flight query.
export function issueSearchQuery(input = {}) {
  object(input);
  if (Object.keys(input).some(key => !['state', 'opened_by', 'labels', 'text', 'case_sensitive', 'milestone', 'assignee'].includes(key))) {
    fail('Unknown issue search field.');
  }
  const state = input.state ?? null, opened_by = input.opened_by ?? null;
  const needle = input.text ?? null, case_sensitive = input.case_sensitive ?? false;
  const milestone = input.milestone ?? null;
  const assignee = input.assignee ?? null;
  if (assignee !== null && assignee !== 'none' &&
      (typeof assignee !== 'string' || !/^[0-9a-f]{32}$/.test(assignee))) {
    fail('Issue assignee must be none or a 32-character lowercase hexadecimal principal ID.');
  }
  if (milestone !== null && milestone !== 'none') natural(milestone, 'milestone filter', 1);
  if (state !== null && !['open', 'closed'].includes(state)) fail('Invalid issue search state.');
  if (opened_by !== null && (typeof opened_by !== 'string' || !/^[0-9a-f]{32}$/.test(opened_by))) {
    fail('Opening principal must be 32 lowercase hexadecimal characters.');
  }
  if (needle !== null) {
    text(needle, 256, 'search text');
    if (!needle.length) fail('Search text must not be empty; omit it to match any text.');
  }
  if (typeof case_sensitive !== 'boolean' || (case_sensitive && needle === null)) {
    fail('Case-sensitive matching requires literal search text.');
  }
  return Object.freeze({ state, opened_by, text: needle, case_sensitive, ...(milestone === null ? {} : { milestone }),
    ...(assignee === null ? {} : { assignee }),
    labels: Object.freeze(checkedLabels(input.labels ?? [])) });
}
function searchParameters({ after = 0, limit = 20, head = null, maxScan = 200 } = {}) {
  natural(after, 'search cursor'); natural(limit, 'search result limit', 1, 100);
  natural(maxScan, 'search scan limit', 1, 1000);
  if (head !== null) snapshotToken(head);
  if (after && head === null) fail('Search continuation requires its original snapshot.');
  return { after, limit, head, maxScan };
}
function matchesSearch(row, query) {
  // Older snapshots predate assignments. A malformed present array is rejected
  // by issueState before this predicate; only an absent field means empty.
  const assignees = row.assignees ?? [];
  if (query.assignee !== undefined && (query.assignee === 'none'
    ? assignees.length !== 0 : !assignees.includes(query.assignee))) return false;
  if (query.milestone !== undefined && issueMilestone(row) !== (query.milestone === 'none' ? null : query.milestone)) return false;
  if ((query.state !== null && row.state !== query.state) ||
      (query.opened_by !== null && row.opened_by !== query.opened_by) ||
      !query.labels.every(label => row.labels.includes(label))) return false;
  if (query.text === null) return true;
  // Match the engine's ASCII-only fold. Unicode case folding would change
  // which native results pass, and joining title/body would invent matches.
  const fold = value => query.case_sensitive ? value : value.replace(/[A-Z]/g, c => c.toLowerCase());
  const needle = fold(query.text);
  return fold(row.title).includes(needle) || fold(row.body).includes(needle);
}
export function issueSearchPage(reply, input, options = {}) {
  const query = issueSearchQuery(input);
  const { after, limit, head, maxScan } = searchParameters(options);
  const observed = identity(reply, options.binding ?? null);
  const snapshot = snapshotToken(reply.snapshot_token);
  if (head !== null && snapshot !== head) fail('Issue search snapshot moved. Reload explicitly.');
  const echo = object(reply.query);
  if (reply.type !== 'issue_search_page' || reply.scope !== 'repository_issues' ||
      echo.text_scope !== 'title_or_body' || echo.state !== query.state ||
      echo.opened_by !== query.opened_by || echo.text !== query.text ||
      (echo.milestone ?? null) !== (query.milestone ?? null) ||
      (echo.assignee ?? null) !== (query.assignee ?? null) ||
      echo.case_sensitive !== query.case_sensitive || reply.refs_changed !== false ||
      reply.transaction_created !== false) fail('Issue search response changed its predicate or read-only contract.');
  checkedLabels(echo.labels, true);
  if (echo.labels.length !== query.labels.length || echo.labels.some((label, i) => label !== query.labels[i])) {
    fail('Issue search response changed its label predicate.');
  }
  if (reply.after !== after || reply.limit !== limit || reply.max_scan !== maxScan ||
      !Array.isArray(reply.issues) || reply.issues.length > limit || reply.count !== reply.issues.length) {
    fail('Invalid issue search page.');
  }
  natural(reply.scanned, 'examined issue count', reply.issues.length, maxScan);
  if (!['exhausted', 'result_limit', 'scan_limit'].includes(reply.stop_reason)) fail('Invalid search stopping reason.');
  const more = reply.stop_reason !== 'exhausted';
  if (reply.complete !== !more || reply.has_more_candidates !== more || (reply.next_after !== null) !== more ||
      (more && reply.scanned === 0) ||
      (reply.stop_reason === 'result_limit' && reply.issues.length !== limit) ||
      (reply.stop_reason === 'scan_limit' && (reply.scanned !== maxScan || reply.issues.length === limit))) {
    fail('Inconsistent issue search completion.');
  }
  if (more) {
    natural(reply.next_after, 'search continuation', 1);
    if (reply.next_after <= after || reply.next_after - after < reply.scanned) fail('Invalid search continuation.');
  }
  let previous = after;
  for (const row of reply.issues) {
    issueState(row);
    if (row.number <= previous || (more && row.number > reply.next_after) || !matchesSearch(row, query)) {
      fail('Issue search returned unordered or nonmatching results.');
    }
    previous = row.number;
  }
  return { reply, binding: observed, head: snapshot, query };
}

export function publication(reply, pending, status = 200, entity = 'issue') {
  if (!['issue', 'milestone', 'notification', 'discussion', 'discussion_notification', 'pull_request_notification'].includes(entity)) fail('Unsupported publication profile.');
  identity(reply, pending.binding);
  if (entity === 'issue' && scopedIssueBinding(pending.binding) &&
      (reply.principal_id !== pending.binding.principal || reply.repository_incarnation !== pending.binding.incarnation)) {
    fail('Issue publication identity changed.');
  }
  if (['notification', 'discussion_notification', 'pull_request_notification'].includes(entity) && pending.binding?.principal && reply.principal_id !== pending.binding.principal) fail('Notification principal changed.');
  if (entity === 'discussion_notification' && reply.target_kind !== 'discussion') fail('Notification target kind changed.');
  if (entity === 'pull_request_notification' && reply.target_kind !== 'pull_request') fail('Notification target kind changed.');
  if (entity === 'notification' && reply.target_kind !== undefined) fail('Notification target kind changed.');
  if (entity === 'issue' && pending.action === 'add-assignees' &&
      (pending.expected_version !== null || reply.command_profile !== 'issue.add-assignees.v1')) {
    fail('Unrecognized additive assignee publication profile.');
  }
  if (entity === 'issue' && pending.action === 'add-labels' &&
      (pending.expected_version !== null || reply.command_profile !== 'issue.add-labels.v1')) {
    fail('Unrecognized additive label publication profile.');
  }
  if (reply.type !== `${entity}_publication` || reply.number !== pending.number ||
      reply.expected_version !== pending.expected_version || reply.action !== pending.action ||
      !['committed', 'refused'].includes(reply.outcome) || reply.delivery_acknowledged !== null) {
    fail('Unrecognized or mismatched terminal issue reply.');
  }
  if (status !== (reply.outcome === 'committed' ? 200 : 409)) fail('Terminal issue status and decision disagree.');
  opaque(reply.principal_id, 'principal'); opaque(reply.tx_id, 'transaction');
  natural(reply.decision_sequence, 'decision sequence', 1);
  if (reply.outcome === 'committed') {
    opaque(reply.repository_commit_id, 'repository commit');
    if (reply.refusal_code !== null || reply.refusal_record_id !== null) fail('Ambiguous terminal issue reply.');
  } else {
    if (reply.repository_commit_id !== null) fail('Ambiguous terminal issue reply.');
    opaque(reply.refusal_code, 'refusal code'); opaque(reply.refusal_record_id, 'refusal record');
  }
  return { outcome: reply.outcome, tx: reply.tx_id, rcr: reply.repository_commit_id, refusal: reply.refusal_code };
}
export function recoveredOutcome(reply, pending) {
  identity(reply, pending.binding);
  if (reply.type !== 'transaction_outcome' || reply.selector !== 'transaction' || reply.command_index !== null ||
      reply.read_only !== true || reply.request_reexecuted !== false || reply.absence_proves_non_commit !== false ||
      reply.session_completeness_established !== false || typeof reply.terminal !== 'boolean') fail('Invalid recovery response.');
  opaque(reply.repository_incarnation, 'repository incarnation'); opaque(reply.principal_id, 'principal');
  if (pending.binding?.principal && (reply.principal_id !== pending.binding.principal || reply.repository_incarnation !== pending.binding.incarnation)) fail('Recovery identity changed.');
  if (!['key_not_observed', 'seal_not_observed', 'undecided', 'committed', 'refused'].includes(reply.state) ||
      reply.terminal !== ['committed', 'refused'].includes(reply.state)) fail('Invalid recovery state.');
  if (reply.transaction !== null) opaque(object(reply.transaction).tx_id, 'transaction');
  if (!reply.terminal) {
    if (reply.decision !== null || (reply.state === 'undecided' && reply.transaction === null)) fail('Ambiguous recovery response.');
    return { state: reply.state, terminal: false };
  }
  const decision = object(reply.decision);
  if (!reply.transaction || decision.kind !== reply.state) fail('Terminal recovery lacks its decision.');
  natural(decision.decision_sequence, 'decision sequence', 1);
  if (reply.state === 'committed') opaque(decision.repository_commit_id, 'repository commit');
  else { opaque(decision.refusal_record_id, 'refusal record'); opaque(decision.code, 'refusal code'); }
  return { terminal: true, outcome: reply.state, tx: reply.transaction.tx_id,
    rcr: decision.repository_commit_id ?? null, refusal: decision.code ?? null };
}

// A stream may close to its reader immediately while its underlying source
// takes arbitrarily long to finish cancellation. Recovery must remain available
// as soon as the response is refused.
function cancelBody(body) {
  if (body) void body.cancel().catch(() => {});
}

// Inbox replies and receipts encode all numbers as unsigned integer tokens.
// A fraction can round to an apparently valid cursor before natural() runs.
function inboxInteger(_key, value, context) {
  if (typeof value !== 'number') return value;
  if (typeof context?.source !== 'string') fail('This runtime cannot verify exact JSON integer tokens.');
  if (!Number.isSafeInteger(value) || value < 0 || context.source !== String(value)) {
    throw Object.assign(new Error('Expected an exact unsigned inbox integer.'), { code: 'inbox_invalid_integer' });
  }
  return value;
}

export async function readJson(response, signal, maximum = MAX_REPLY_BYTES, check = () => signal?.throwIfAborted(), reviver) {
  if (!/^application\/json(?:\s*;|$)/i.test(response.headers.get('Content-Type') ?? '') || !response.body) {
    cancelBody(response.body); fail('Expected a bounded JSON API reply.');
  }
  const reader = response.body.getReader();
  const cancel = () => cancelBody(reader);
  signal?.addEventListener('abort', cancel, { once: true });
  const chunks = []; let size = 0;
  try {
    while (true) {
      check();
      const next = await reader.read();
      check();
      if (next.done) break;
      size += next.value.byteLength;
      if (size > maximum) fail('API reply exceeds the browser byte limit.');
      chunks.push(next.value);
    }
    const bytes = new Uint8Array(size); let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
    return JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes), reviver);
  } finally {
    signal?.removeEventListener('abort', cancel);
    cancelBody(reader); reader.releaseLock();
  }
}
function rootFor(href, kind = 'issue') {
  const page = new URL(href);
  const suffix = kind === 'pull_request_notification' ? '/ui/pull-notifications/' : kind === 'discussion_notification' ? '/ui/discussion-notifications/' : kind === 'discussion' ? '/ui/discussions/' : kind === 'notification' ? '/ui/notifications/' :
    kind === 'milestone' && page.pathname.endsWith('/ui/milestones/') ? '/ui/milestones/' : '/ui/issues/';
  if (page.search || page.hash || page.username || page.password || !page.pathname.endsWith(suffix) ||
      !['https:', 'http:'].includes(page.protocol)) fail(`Open the exact repository ${suffix} endpoint.`);
  if (page.protocol === 'http:' && !['127.0.0.1', '[::1]', 'localhost'].includes(page.hostname)) {
    fail('Use HTTPS, except on a trusted loopback host.');
  }
  const route = page.pathname.slice(0, -suffix.length);
  if (!/^\/(?:[A-Za-z0-9._~-]+\/)*[A-Za-z0-9._~-]+$/.test(route) ||
      route.slice(1).split('/').some(part => part === '.' || part === '..')) fail('Invalid repository route.');
  return { origin: page.origin, route, api: `${page.origin}${route}/api/v1/` };
}
const asHex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
const clone = value => structuredClone(value);
function httpError(status) {
  const error = new Error(({ 401: 'Token rejected or revoked. Reconnect explicitly before recovering the original request.',
    403: 'Required issue or outcome scope is missing, or the endpoint is disabled.',
    404: 'Repository or issue endpoint unavailable.', 409: 'Snapshot or expected version changed. Reload explicitly.',
    429: 'Quota exhausted. Retry after the server quota window.' })[status] ?? `API request failed (HTTP ${status}).`);
  error.status = status;
  return error;
}

export class IssueClient {
  #root; #fetch; #crypto; #token = ''; #fingerprint = ''; #epoch = 0; #pending = null;
  #binding = null; #controllers = new Set(); #readControllers = new Set(); #busy = false; #timeout; #profile;
  #recoveryRequired = false;
  // WebIDL fetch refuses any receiver but the global (Chrome: "Illegal invocation"),
  // so the stored fetch is always invoked as a plain call, never as a method of this client.
  constructor({ href, fetchImpl = globalThis.fetch, cryptoImpl = globalThis.crypto, timeoutMs = 30_000 }, metadataProfile = null) {
    // Repository-owned metadata clients share the exact custody/transport path.
    // This closed code profile never comes from a receipt or remote response;
    // it cannot choose an origin, route, recovery endpoint or key namespace.
    if (metadataProfile !== null && (!Object.isFrozen(metadataProfile) ||
        Object.keys(metadataProfile).length !== 4 || !own(metadataProfile, 'kind') || !['milestone', 'notification', 'discussion', 'discussion_notification', 'pull_request_notification'].includes(metadataProfile.kind) ||
        !['mutationRequest', 'page', 'history'].every(key => own(metadataProfile, key)) ||
        !['mutationRequest', 'page', 'history'].every(key => typeof metadataProfile[key] === 'function'))) {
      fail('Invalid native metadata client profile.');
    }
    this.#profile = metadataProfile;
    this.#root = rootFor(href, this.#profile?.kind); this.#fetch = (...request) => fetchImpl(...request); this.#crypto = cryptoImpl;
    this.#timeout = natural(timeoutMs, 'request timeout', 1, 300_000);
  }
  get #kind() { return this.#profile?.kind ?? 'issue'; }
  get #notification() { return ['notification', 'discussion_notification', 'pull_request_notification'].includes(this.#kind); }
  get #scopedIssue() { return this.#kind === 'issue' && Boolean(this.#pending?.binding?.principal); }
  get #family() { return this.#kind === 'pull_request_notification' ? 'notifications/pulls' : this.#kind === 'discussion_notification' ? 'notifications/discussions' : this.#kind === 'discussion' ? 'discussions' : this.#kind === 'notification' ? 'notifications' : this.#kind === 'milestone' ? 'milestones' : 'issues'; }
  get #keyPrefix() { return this.#kind === 'pull_request_notification' ? 'fgpn' : this.#kind === 'discussion_notification' ? 'fgdn' : this.#kind === 'discussion' ? 'fgdi' : this.#kind === 'notification' ? 'fgni' : this.#kind === 'milestone' ? 'fgmi' : 'fgui'; }
  get connected() { return Boolean(this.#token); }
  get busy() { return this.#busy; }
  get recoveryRequired() { return this.#scopedIssue && this.#recoveryRequired; }
  get pending() {
    if (!this.#pending) return null;
    const { credential_fingerprint: _, ...safe } = this.#pending;
    return clone(safe);
  }
  get binding() { return this.#binding && { ...this.#binding }; }
  async connect(token) {
    // These two native route families have independently scoped sponsored
    // operations. Accept only the same closed spelling as credential_token.mjs;
    // the server still authenticates the current grant for every request.
    const sponsored = ['issue', 'milestone'].includes(this.#kind);
    if (typeof token !== 'string' || !(/^[0-9a-f]{64}$/.test(token) ||
        (sponsored && /^fgagent_[0-9a-f]{64}$/.test(token)))) {
      fail(sponsored ? 'A lowercase hexadecimal repository token or fgagent_ credential is required.'
        : 'A 64-character lowercase hexadecimal token is required.');
    }
    this.disconnect();
    const epoch = this.#epoch;
    const digest = await this.#crypto.subtle.digest('SHA-256', encoder.encode(token));
    if (epoch !== this.#epoch) fail('Connection superseded.');
    const fingerprint = asHex(new Uint8Array(digest));
    if (this.#pending && !this.#scopedIssue && this.#pending.credential_fingerprint !== fingerprint) fail('An unresolved change belongs to another credential.');
    this.#token = token; this.#fingerprint = fingerprint;
    this.#binding = this.#pending?.binding ? clone(this.#pending.binding) : null;
  }
  disconnect() {
    this.#epoch += 1;
    for (const controller of this.#controllers) controller.abort();
    this.#token = ''; this.#fingerprint = ''; this.#binding = null;
    if (this.#scopedIssue) this.#recoveryRequired = true;
    // An unresolved request is a responsibility, not a discarded failed write.
    // Keep its token-free recovery record, including any private draft text.
  }
  cancelReads() {
    for (const controller of this.#readControllers) controller.abort();
  }
  async #request(path, { method = 'GET', body, key, maximum = MAX_REPLY_BYTES, view = false, terminalReply = false, historyReply = false } = {}) {
    if (!this.#token) fail('Connect an explicitly scoped token first.');
    const epoch = this.#epoch;
    const controller = new AbortController(); this.#controllers.add(controller);
    if (view) this.#readControllers.add(controller);
    const deadline = performance.now() + this.#timeout;
    const check = () => {
      if (performance.now() >= deadline) controller.abort();
      controller.signal.throwIfAborted();
      if (epoch !== this.#epoch) fail('Connection superseded.');
    };
    const timer = setTimeout(() => controller.abort(), this.#timeout);
    const headers = { Authorization: `Bearer ${this.#token}`, Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/x-www-form-urlencoded';
    if (key) headers['Idempotency-Key'] = key;
    let response;
    try {
      response = await this.#fetch(new URL(path, this.#root.api), {
        method, body, headers, signal: controller.signal, redirect: 'error',
        mode: 'same-origin', credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer',
      });
      controller.signal.throwIfAborted();
      if (epoch !== this.#epoch) fail('Connection superseded.');
      if (response.redirected || (response.url && new URL(response.url).origin !== this.#root.origin)) fail('API redirect refused.');
      // Native issue refusals carry a canonical terminal decision with 409.
      // Other 409 bodies (snapshot/key reuse) must still fail publication validation.
      // Only exact lookups may carry the native 404 absence envelope. A
      // partial response cannot establish that a page or outcome is complete.
      if (response.status !== 200 && !(terminalReply && response.status === 409) &&
          !(historyReply && response.status === 404)) throw httpError(response.status);
      check();
      const result = await readJson(response, controller.signal, maximum, check, this.#notification ? inboxInteger : undefined);
      check();
      return terminalReply || historyReply ? { reply: result, status: response.status } : result;
    } catch (error) {
      if (epoch === this.#epoch && error.status === 401) this.disconnect();
      throw error;
    } finally {
      clearTimeout(timer); this.#controllers.delete(controller); this.#readControllers.delete(controller);
      if (response?.body && !response.body.locked) cancelBody(response.body);
    }
  }
  async read(number = null, { after = 0, limit = 20, head = null, render = false, unreadOnly = false, includeMuted = false } = {}) {
    if (typeof unreadOnly !== 'boolean' || typeof includeMuted !== 'boolean' ||
        (!this.#notification && (unreadOnly || includeMuted)) ||
        (this.#notification && (render || (number !== null && (after !== 0 || unreadOnly || includeMuted))))) fail('Invalid inbox read options.');
    if (typeof render !== 'boolean') fail('Rendering must be explicitly enabled or disabled.');
    natural(after, 'page cursor'); natural(limit, 'page limit', 1, 100);
    if (number !== null) natural(number, 'issue number', 1);
    if (head !== null) snapshotToken(head);
    if (after && !head) fail('Continuation requires its original snapshot.');
    const query = new URLSearchParams({ [number === null ? 'after' : 'after_version']: String(after), limit: String(limit) });
    if (head) query.set('expected_head', head);
    if (render) query.set('render', 'html_safe');
    if (this.#notification && number === null) {
      query.set('unread_only', String(unreadOnly)); query.set('include_muted', String(includeMuted));
    }
    const family = this.#family;
    const raw = await this.#request(`${family}${number === null ? '' : `/${number}`}?${query}`, { view: true, historyReply: number !== null });
    const options = { after, limit, head, binding: this.#binding, unreadOnly, includeMuted };
    const page = this.#profile?.page ?? issuePage, history = this.#profile?.history ?? issueHistory;
    const checked = number === null ? page(raw, options) : history(raw.reply, number, options);
    // Legacy histories also report validated absence with 200. Notification
    // threads use only the native 404 envelope for absence.
    if (number !== null && (checked.reply.found ? raw.status !== 200 : this.#notification && raw.status !== 404)) {
      fail('Thread or history presence and HTTP status disagree.');
    }
    this.#binding = { ...checked.binding };
    return checked;
  }
  // POST is a bounded read, not a publication. It must never attach the
  // pending change's key, mark it sent, or spend mutation retry responsibility.
  async search(input = {}, options = {}) {
    if (this.#profile) fail('Milestone search is not supported by this native profile.');
    const query = issueSearchQuery(input), parameters = searchParameters(options);
    const { after, limit, head, maxScan } = parameters;
    const body = new URLSearchParams({ state: query.state ?? 'all',
      case_sensitive: String(query.case_sensitive), after: String(after),
      limit: String(limit), max_scan: String(maxScan) });
    if (query.text !== null) body.append('query', query.text);
    if (query.opened_by !== null) body.append('opened_by', query.opened_by);
    if (query.milestone !== undefined) body.append('milestone', String(query.milestone));
    if (query.assignee !== undefined) body.append('assignee', query.assignee);
    for (const label of query.labels) body.append('label', label);
    if (head !== null) body.append('expected_head', head);
    const raw = await this.#request('issues/search', { method: 'POST', body: body.toString(), view: true });
    const checked = issueSearchPage(raw, query, { ...parameters, binding: this.#binding });
    this.#binding = { ...checked.binding };
    return checked;
  }
  async #requestKey(request, fingerprint, nonce, binding = null) {
    const fields = [this.#root.origin, this.#root.route, fingerprint, nonce,
      request.number, request.expected_version, request.action, request.body];
    // Keep every legacy issue key byte unchanged. Milestone requests add both
    // an independent digest domain and a distinct public key prefix.
    const scoped = this.#kind === 'issue' && scopedIssueBinding(binding);
    const message = JSON.stringify(scoped ? ['frankengit-issue-request-v2', ...fields,
      binding.tenant, binding.repository, binding.principal, binding.incarnation]
      : this.#profile ? [`frankengit-${this.#kind}-request-v1`, ...fields] : fields);
    const digest = await this.#crypto.subtle.digest('SHA-256', encoder.encode(message));
    return `${this.#keyPrefix}-${nonce}-${asHex(new Uint8Array(digest))}`;
  }
  async stage(number, version, action, fields, expectedBinding = null) {
    if (!this.connected) fail('Connect an explicitly scoped token first.');
    if (this.#pending || this.#busy) fail('Resolve or discard the existing prepared change first.');
    const epoch = this.#epoch, fingerprint = this.#fingerprint;
    let binding = this.binding;
    if (this.#notification && (!binding || expectedBinding !== null)) fail('Read your notification identity before preparing a preference change.');
    if (expectedBinding !== null) {
      // An offline intent may constrain its expected destination without a read.
      // This is not an observed repository or a grant: it only tightens reply
      // checks and never installs a view binding or selects a native principal.
      object(expectedBinding);
      const scoped = this.#kind === 'issue' && scopedIssueBinding(expectedBinding);
      if ((!scoped && Object.keys(expectedBinding).length !== 2) ||
          !['tenant', 'repository'].every(key => own(expectedBinding, key) &&
            typeof expectedBinding[key] === 'string' && /^[0-9a-f]{32}$/.test(expectedBinding[key]))) fail('Invalid expected issue repository.');
      if (binding && (binding.tenant !== expectedBinding.tenant || binding.repository !== expectedBinding.repository)) fail('Expected issue repository differs from the observed binding.');
      binding = clone(expectedBinding);
    }
    const request = (this.#profile?.mutationRequest ?? mutationRequest)(number, version, action, fields, binding);
    this.#busy = true;
    try {
      const nonce = asHex(this.#crypto.getRandomValues(new Uint8Array(16)));
      const key = await this.#requestKey(request, fingerprint, nonce, binding);
      if (epoch !== this.#epoch) fail('Connection superseded.');
      this.#pending = { ...request, key, binding, sent: false, exported: false, credential_fingerprint: fingerprint };
      this.#recoveryRequired = false;
      return this.pending;
    } finally { this.#busy = false; }
  }
  discardUnsent() {
    if (this.#busy || this.#pending?.sent || this.#pending?.exported) fail('A dispatched or exported change cannot be discarded as a failed write.');
    this.#pending = null;
    this.#recoveryRequired = false;
  }
  exportReceipt() {
    if (!this.#pending) fail('No prepared change.');
    // Once a receipt leaves this page, another session may dispatch it.
    this.#pending.exported = true;
    return JSON.stringify({ schema: `frankengit-${this.#kind}-retry-v${this.#scopedIssue ? 2 : 1}`, origin: this.#root.origin, route: this.#root.route,
      request: this.#pending }, null, 2);
  }
  async restoreReceipt(serialized) {
    return this.#useReceipt(serialized, false);
  }
  // Inbox requests bind the authenticated recipient and incarnation in their
  // original form. A replacement reader can observe that exact outcome.
  async lookupNotificationReceipt(serialized) {
    if (!this.#notification) fail('Outcome lookup requires a recipient-bound notification receipt.');
    return this.#useReceipt(serialized, true);
  }
  async #useReceipt(serialized, lookupOnly) {
    if (!this.connected || this.#pending || this.#busy) fail('Connect first and resolve any existing change.');
    text(serialized, MAX_RECEIPT_BYTES, 'recovery receipt');
    const receipt = object(JSON.parse(serialized, this.#notification ? inboxInteger : undefined));
    const request = object(receipt.request);
    const scoped = this.#kind === 'issue' && scopedIssueBinding(request.binding);
    const schema = `frankengit-${this.#kind}-retry-v${scoped ? 2 : 1}`;
    const keyPattern = new RegExp(`^${this.#keyPrefix}-[0-9a-f]{32}-[0-9a-f]{64}$`);
    if (receipt.schema !== schema || receipt.origin !== this.#root.origin || receipt.route !== this.#root.route ||
        typeof request.credential_fingerprint !== 'string' || !/^[0-9a-f]{64}$/.test(request.credential_fingerprint) ||
        (!lookupOnly && !scoped && request.credential_fingerprint !== this.#fingerprint) || typeof request.key !== 'string' || !keyPattern.test(request.key)) {
      fail('Recovery receipt does not belong to this repository and credential.');
    }
    if (this.#notification) {
      object(request.binding);
      const keys = ['tenant', 'repository', 'principal', 'incarnation'];
      if (Object.keys(request.binding).length !== keys.length || keys.some(key =>
          typeof request.binding[key] !== 'string' || !/^[0-9a-f]{32}$/.test(request.binding[key]) ||
          (this.#binding && this.#binding[key] !== request.binding[key]))) fail('Notification recovery identity changed.');
    }
    const checked = (this.#profile?.mutationRequest ?? mutationRequest)(request.number, request.expected_version, request.action, object(request.fields), request.binding);
    if (request.body !== checked.body) fail('Recovery receipt has a mismatched request body.');
    if (request.binding !== null) {
      object(request.binding); opaque(request.binding.tenant, 'tenant'); opaque(request.binding.repository, 'repository');
      if (this.#binding && (request.binding.tenant !== this.#binding.tenant || request.binding.repository !== this.#binding.repository)) {
        fail('Recovery receipt repository mismatch.');
      }
    }
    const epoch = this.#epoch, fingerprint = request.credential_fingerprint;
    this.#busy = true;
    try {
      const key = await this.#requestKey(checked, fingerprint, request.key.split('-')[1], request.binding);
      if (epoch !== this.#epoch) fail('Connection superseded.');
      if (key !== request.key) fail('Recovery key does not commit to this exact request.');
      if (lookupOnly) return await this.#lookupOutcome({ key, binding: request.binding });
      this.#pending = { ...checked, key, binding: request.binding && clone(request.binding),
        credential_fingerprint: fingerprint, sent: true, exported: true };
      this.#recoveryRequired = scoped;
      return this.pending; // Imported records are ALWAYS treated as possibly sent.
    } finally { this.#busy = false; }
  }
  async send() {
    if (!this.connected || !this.#pending) fail('Connect and prepare an issue change first.');
    if (this.#busy) fail('An issue request is already in flight.');
    if (this.#scopedIssue && this.#recoveryRequired) fail('Recover the original scoped request before explicitly retrying it.');
    this.#busy = true;
    const pending = this.#pending, epoch = this.#epoch;
    pending.sent = true;
    if (this.#scopedIssue) this.#recoveryRequired = true;
    try {
      const raw = await this.#request(`${this.#family}/${pending.number}/${pending.action}`, {
        method: 'POST', body: pending.body, key: pending.key, maximum: 16 * 1024, terminalReply: true,
      });
      if (epoch !== this.#epoch || pending !== this.#pending) fail('Connection superseded.');
      const terminal = publication(raw.reply, pending, raw.status, this.#kind);
      this.#pending = null;
      this.#recoveryRequired = false;
      return terminal;
    } catch (error) { error.outcomeUnknown = true; throw error; }
    finally { this.#busy = false; }
  }
  async #lookupOutcome(pending) {
    const raw = await this.#request('outcomes', { method: 'POST', key: pending.key, maximum: 16 * 1024 });
    return recoveredOutcome(raw, pending);
  }
  async recover() {
    if (!this.connected || !this.#pending) fail('Connect and restore the original recovery receipt first.');
    if (this.#busy) fail('An issue request is already in flight.');
    this.#busy = true;
    const pending = this.#pending, epoch = this.#epoch;
    if (this.#scopedIssue) this.#recoveryRequired = true;
    try {
      const result = await this.#lookupOutcome(pending);
      if (epoch !== this.#epoch || pending !== this.#pending) fail('Connection superseded.');
      if (result.terminal) this.#pending = null;
      this.#recoveryRequired = false;
      return result;
    } finally { this.#busy = false; }
  }
}
