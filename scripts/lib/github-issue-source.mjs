// FG-049: bounded GitHub issue capture and translation into the shipped native
// issue commands. Imported actors are attribution, never local principals.
// Explicit V3 assignment maps select destination IDs without enrolling accounts.
import { mutationRequest, natural } from '../../crates/fgit-node/src/smart_http/server/browser/issues.mjs';
import { recordDigest, operatorError, parseOperatorJson } from './forge-operator-io.mjs';
import { createGithubSource, githubIdentity as id, githubRepository, GITHUB_API as API } from './github-source-http.mjs';
import { parseExactJson } from '../operator/workflow_json.mjs';
export { API_VERSION, githubRepository } from './github-source-http.mjs';

export const CAPTURE_SCHEMA = 'frankengit-github-issue-capture-v1';
export const CAPTURE_SCHEMA_V2 = 'frankengit-github-issue-capture-v2';
export const CAPTURE_SCHEMA_V3 = 'frankengit-github-issue-capture-v3';
export const CAPTURE_SCHEMA_V4 = 'frankengit-github-issue-capture-v4';
export const MILESTONE_MAP_SCHEMA = 'frankengit-github-milestone-map-v1';
export const ASSIGNEE_MAP_SCHEMA = 'frankengit-github-assignee-map-v1';
const MAPPING_LIMIT = 256 * 1024;
export const ASSIGNEE_MAP_LIMIT = MAPPING_LIMIT;
export const MILESTONE_MAP_LIMIT = MAPPING_LIMIT;
export const CAPTURE_LIMIT = 1024 * 1024;
export const ISSUE_LIMIT = 100;
export const COMMENT_LIMIT = 2000;
const MAX_STEPS = 2200;
const CONSISTENCY = 'two-equal-observations-not-atomic';
const fail = code => { throw operatorError(`github_import_${code}`); };
const object = v => { if (!v || typeof v !== 'object' || Array.isArray(v)) fail('invalid_object'); return v; };
function text(v, max, name, single = false) {
  if (typeof v !== 'string' || v.length > max || Buffer.byteLength(v) > max || /[\0\uD800-\uDFFF]/u.test(v) ||
      (single && (!v.trim() || /[\u0000-\u001f\u007f-\u009f]/u.test(v)))) fail(`invalid_${name}`);
  return v;
}
function actor(v) {
  if (v === null) return null;
  object(v);
  return { id: id(v.id), login: text(v.login, 100, 'login', true) };
}
function timestamp(v, nullable = false) {
  if (nullable && v === null) return null;
  if (typeof v !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(v) ||
      !Number.isFinite(Date.parse(v)) || new Date(v).toISOString() !== v.replace('Z', '.000Z')) fail('timestamp');
  return v;
}
function labels(v) {
  if (!Array.isArray(v) || v.length > 32) fail('labels');
  const rows = v.map(row => {
    object(row);
    if (typeof row.color !== 'string' || !/^[0-9a-fA-F]{6}$/.test(row.color)) fail('label_color');
    return { id: id(row.id), name: text(row.name, 64, 'label', true), color: row.color,
      description: row.description === null ? null : text(row.description, 4096, 'label_description') };
  }).sort((a, b) => Buffer.compare(Buffer.from(a.name), Buffer.from(b.name)));
  if (new Set(rows.map(r => r.name)).size !== rows.length || new Set(rows.map(r => r.id)).size !== rows.length) fail('duplicate_label');
  return rows;
}
function normalizeIssue(raw, repository, expectedNumber) {
  object(raw);
  if (Object.hasOwn(raw, 'pull_request')) fail('pull_request_not_supported');
  if (raw.number !== expectedNumber || raw.html_url !== `https://github.com/${repository}/issues/${expectedNumber}`) fail('issue_scope');
  if (!['open', 'closed'].includes(raw.state) || typeof raw.locked !== 'boolean') fail('issue_state');
  const created = timestamp(raw.created_at), updated = timestamp(raw.updated_at), closed = timestamp(raw.closed_at, true);
  if (created > updated || (raw.state === 'open' && closed !== null) || (raw.state === 'closed' && closed === null)) fail('issue_timestamps');
  if (!Array.isArray(raw.assignees) || raw.assignees.length > 100) fail('assignees');
  const assignees = raw.assignees.map(actor).sort((a, b) => a === null || b === null ? fail('assignee') : (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  if (assignees.includes(null) || new Set(assignees.map(a => a.id)).size !== assignees.length) fail('assignee');
  let milestone = null;
  if (raw.milestone !== null) {
    const m = object(raw.milestone);
    if (!['open', 'closed'].includes(m.state)) fail('milestone');
    milestone = { id: id(m.id), number: natural(m.number, 'milestone', 1), title: text(m.title, 4096, 'milestone'), state: m.state };
  }
  return { number: expectedNumber, id: id(raw.id), html_url: raw.html_url,
    title: text(raw.title, 256, 'title', true), body: raw.body === null ? null : text(raw.body, 65536, 'body'),
    state: raw.state, state_reason: raw.state_reason == null ? null : text(raw.state_reason, 100, 'state_reason', true),
    user: actor(raw.user), created_at: created, updated_at: updated, closed_at: closed,
    labels: labels(raw.labels), assignees, milestone, locked: raw.locked,
    comment_count: natural(raw.comments, 'comment count', 0, COMMENT_LIMIT) };
}
function normalizeComment(raw, repository, number) {
  object(raw); const identity = id(raw.id);
  if (raw.html_url !== `https://github.com/${repository}/issues/${number}#issuecomment-${identity}` ||
      raw.issue_url !== `${API}/repos/${repository}/issues/${number}`) fail('comment_scope');
  const created = timestamp(raw.created_at), updated = timestamp(raw.updated_at);
  if (created > updated) fail('comment_timestamps');
  return { id: identity, html_url: raw.html_url, issue_url: raw.issue_url, user: actor(raw.user),
    created_at: created, updated_at: updated, body: text(raw.body, 65536, 'comment') };
}
function selectedNumbers(v) {
  if (!Array.isArray(v) || !v.length || v.length > ISSUE_LIMIT) fail('issue_selection');
  const numbers = v.map(n => natural(n, 'selected issue', 1)).sort((a, b) => a - b);
  if (new Set(numbers).size !== numbers.length) fail('duplicate_issue');
  return numbers;
}
function encode(value) { return Buffer.from(JSON.stringify(value) + '\n'); }
function selectedCaptureSchema(value, mapped = false) {
  if (value !== CAPTURE_SCHEMA && value !== CAPTURE_SCHEMA_V2 && !(mapped && [CAPTURE_SCHEMA_V3, CAPTURE_SCHEMA_V4].includes(value))) fail('capture_schema');
  return value;
}
function mapFields(value, names, errorCode = 'assignee_map_fields') {
  object(value);
  if (![Object.prototype, null].includes(Object.getPrototypeOf(value)) ||
      Object.keys(value).length !== names.length || names.some(name => !Object.hasOwn(value, name)) ||
      Object.values(Object.getOwnPropertyDescriptors(value)).some(d => !Object.hasOwn(d, 'value'))) fail(errorCode);
}
function assigneeMap(value, capture, originalDigest) {
  mapFields(value, ['schema', 'capture_sha256', 'mappings']);
  if (value.schema !== ASSIGNEE_MAP_SCHEMA) fail('assignee_map_schema');
  if (typeof value.capture_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(value.capture_sha256) ||
      value.capture_sha256 !== originalDigest) fail('assignee_map_capture_changed');
  if (!Array.isArray(value.mappings) || value.mappings.length > ISSUE_LIMIT * 16) fail('assignee_map_limit');
  const selected = new Set();
  for (const issue of capture.issues) {
    // The native limit applies to the final assignment set, not each request.
    // Attribution-only V1/V2 retain their original, larger source allowance.
    if (issue.assignees.length > 16) fail('native_assignee_limit');
    for (const actor of issue.assignees) selected.add(actor.id);
  }
  const sources = new Set(), destinations = new Set();
  const mappings = value.mappings.map(row => {
    mapFields(row, ['source_user_id', 'destination_principal_id']);
    if (typeof row.source_user_id !== 'string') fail('assignee_map_source_id');
    const source = id(row.source_user_id), destination = row.destination_principal_id;
    if (typeof destination !== 'string' || !/^[0-9a-f]{32}$/.test(destination)) fail('assignee_map_principal');
    if (sources.has(source) || destinations.has(destination)) fail('assignee_map_duplicate');
    sources.add(source); destinations.add(destination);
    if (!selected.has(source)) fail('assignee_map_population');
    return { source_user_id: source, destination_principal_id: destination };
  }).sort((a, b) => BigInt(a.source_user_id) < BigInt(b.source_user_id) ? -1 : 1);
  if (sources.size !== selected.size) fail('assignee_map_population');
  const checked = { schema: ASSIGNEE_MAP_SCHEMA, capture_sha256: originalDigest, mappings };
  if (encode(checked).length > ASSIGNEE_MAP_LIMIT) fail('assignee_map_limit');
  return checked;
}
function milestoneMap(value, issues, captureDigest) {
  mapFields(value, ['schema', 'capture_sha256', 'mappings'], 'milestone_map_fields');
  if (value.schema !== MILESTONE_MAP_SCHEMA || value.capture_sha256 !== captureDigest) fail('milestone_map_capture');
  const selected = new Set(issues.flatMap(issue => issue.milestone ? [issue.milestone.id] : []));
  if (!Array.isArray(value.mappings) || value.mappings.length !== selected.size) fail('milestone_map_population');
  const destinations = new Set();
  const mappings = value.mappings.map(row => {
    mapFields(row, ['source_milestone_id', 'destination_milestone', 'expected_milestone_version'], 'milestone_map_fields');
    if (!selected.delete(row.source_milestone_id)) fail('milestone_map_population');
    const number = natural(row.destination_milestone, 'destination milestone', 1);
    const version = natural(row.expected_milestone_version, 'expected milestone version', 1);
    if (destinations.has(number)) fail('duplicate_destination_milestone');
    destinations.add(number);
    return { source_milestone_id: row.source_milestone_id, destination_milestone: number,
      expected_milestone_version: version };
  }).sort((a, b) => BigInt(a.source_milestone_id) < BigInt(b.source_milestone_id) ? -1 : 1);
  return { schema: MILESTONE_MAP_SCHEMA, capture_sha256: captureDigest, mappings };
}

export function captureBytes(value) {
  object(value); const source = object(value.source), repository = githubRepository(source.repository);
  const schema = selectedCaptureSchema(value.schema, true), issues = value.issues;
  if (value.consistency !== CONSISTENCY || !Array.isArray(issues) ||
      (schema === CAPTURE_SCHEMA_V3 && !Object.hasOwn(value, 'assignee_map'))) fail('capture_schema');
  const numbers = selectedNumbers(issues.map(v => object(v).number));
  let count = 0; const ids = new Set(), comments = new Set();
  const checked = { schema, consistency: CONSISTENCY,
    source: { repository, repository_id: id(source.repository_id) },
    issues: issues.map((row, index) => {
      if (row.number !== numbers[index] || !Array.isArray(row.comments)) fail('capture_order');
      const issue = normalizeIssue({ ...row, comments: row.comment_count }, repository, row.number);
      if (ids.has(issue.id) || row.comments.length !== issue.comment_count) fail('capture_identity_or_count');
      ids.add(issue.id); count += row.comments.length;
      if (count > COMMENT_LIMIT) fail('comment_limit');
      let previous = 0n;
      issue.comments = row.comments.map(raw => {
        const comment = normalizeComment(raw, repository, issue.number), next = BigInt(comment.id);
        if (next <= previous || comments.has(comment.id)) fail('comment_order');
        previous = next; comments.add(comment.id); return comment;
      });
      return issue;
    }) };
  if (schema === CAPTURE_SCHEMA_V3 || (schema === CAPTURE_SCHEMA_V4 && Object.hasOwn(value, 'assignee_map'))) {
    // Reconstruct the original canonical V2 capture on every read. A changed
    // source, issue population or comment cannot reuse an old mapping consent.
    const original = encode({ ...checked, schema: CAPTURE_SCHEMA_V2 });
    checked.assignee_map = assigneeMap(value.assignee_map, checked, recordDigest(original));
  }
  if (schema === CAPTURE_SCHEMA_V4) {
    const predecessor = { ...checked, schema: checked.assignee_map ? CAPTURE_SCHEMA_V3 : CAPTURE_SCHEMA_V2 };
    checked.milestone_map = milestoneMap(value.milestone_map, checked.issues, recordDigest(encode(predecessor)));
  }
  const bytes = encode(checked);
  if (bytes.length > CAPTURE_LIMIT) fail('capture_bytes');
  // Canonical source packages have no hidden fields or alternate representations.
  if (!encode(value).equals(bytes)) fail('noncanonical_capture');
  return bytes;
}
export function parseCapture(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length > CAPTURE_LIMIT) fail('capture_bytes');
  const v = parseOperatorJson(bytes, 'github_import_capture_json');
  if (!captureBytes(v).equals(Buffer.from(bytes))) fail('noncanonical_capture');
  return v;
}
function parseMapping(input, kind) {
  if (!(input instanceof Uint8Array) || !(input.buffer instanceof ArrayBuffer) ||
      !input.length || input.length > MAPPING_LIMIT) fail(`${kind}_map_limit`);
  try {
    return parseExactJson(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(input));
  } catch { fail(`${kind}_map_json`); }
}
// Offline, create-only callers save the returned bytes under a NEW pin. Neither
// a source login nor an imported actor can choose a native assignment implicitly.
export function mapGithubIssueAssignees(input, mappingInput) {
  if (!(input instanceof Uint8Array) || !(input.buffer instanceof ArrayBuffer) || input.length > CAPTURE_LIMIT) fail('capture_bytes');
  const originalBytes = Buffer.from(input), original = parseCapture(originalBytes);
  if (original.schema !== CAPTURE_SCHEMA_V2) fail('assignee_map_requires_v2');
  const supplied = parseMapping(mappingInput, 'assignee');
  const mapping = assigneeMap(supplied, original, recordDigest(originalBytes));
  const capture = { ...original, schema: CAPTURE_SCHEMA_V3, assignee_map: mapping };
  const bytes = captureBytes(capture), steps = issueImportSteps(capture);
  // Validate native command, cardinality and whole-plan byte/work bounds before
  // publishing any usable mapped capture. Offset limits are rechecked at prepare.
  return { bytes, capture, steps: steps.length,
    assignmentCommands: steps.filter(step => step.action === 'assign').length };
}
export function mapGithubIssueMilestones(input, mappingInput) {
  if (!(input instanceof Uint8Array) || !(input.buffer instanceof ArrayBuffer) || input.length > CAPTURE_LIMIT) fail('capture_bytes');
  const bytes = Buffer.from(input), original = parseCapture(bytes);
  if (![CAPTURE_SCHEMA_V2, CAPTURE_SCHEMA_V3].includes(original.schema)) fail('milestone_map_requires_v2_or_v3');
  const supplied = parseMapping(mappingInput, 'milestone');
  const mapping = milestoneMap(supplied, original.issues, recordDigest(bytes));
  const capture = { ...original, schema: CAPTURE_SCHEMA_V4, milestone_map: mapping };
  const output = captureBytes(capture), steps = issueImportSteps(capture);
  return { bytes: output, capture, steps: steps.length,
    membershipCommands: steps.filter(step => step.action === 'set-milestone').length };
}

function provenance(source, issue, comment = null) {
  const row = comment ?? issue;
  const metadata = { source_repository_id: source.repository_id, source_issue_id: issue.id,
    ...(comment ? { source_comment_id: comment.id } : {}), source_author: row.user,
    created_at: row.created_at, updated_at: row.updated_at,
    ...(!comment ? { state: issue.state, state_reason: issue.state_reason, closed_at: issue.closed_at,
      labels: issue.labels, assignees: issue.assignees, milestone: issue.milestone, locked: issue.locked } : {}) };
  const json = JSON.stringify(metadata), runs = json.match(/~+/g) ?? [];
  const fence = '~'.repeat(runs.reduce((n, run) => Math.max(n, run.length + 1), 3));
  return `Imported GitHub snapshot: ${row.html_url}\nSource authors and metadata below are attribution only, not native principals, permissions or audit events.\n\n${fence}json\n${json}\n${fence}\n\n${row.body ?? ''}`;
}
export function issueImportSteps(value, offset = 0) {
  captureBytes(value); natural(offset, 'target number offset');
  const milestones = value.schema === CAPTURE_SCHEMA_V4
    ? new Map(value.milestone_map.mappings.map(row => [row.source_milestone_id, row])) : null;
  const assignees = value.schema === CAPTURE_SCHEMA_V3 ||
    (value.schema === CAPTURE_SCHEMA_V4 && Object.hasOwn(value, 'assignee_map'))
    ? new Map(value.assignee_map.mappings.map(row => [row.source_user_id, row.destination_principal_id])) : null;
  const steps = [];
  for (const issue of value.issues) {
    const number = natural(issue.number + offset, 'target issue number', 1);
    const add = (action, fields, source) => {
      const version = action === 'open' ? 0 : steps.at(-1).expected_version + 1;
      const request = mutationRequest(number, version, action, fields);
      steps.push({ source, number, expected_version: version, action, fields: request.fields });
      if (steps.length > MAX_STEPS) fail('native_plan_steps');
    };
    add('open', { title: issue.title, body: provenance(value.source, issue), labels: issue.labels.map(l => l.name) }, issue.html_url);
    if (assignees && issue.assignees.length) add('assign', {
      assignees: issue.assignees.map(actor => assignees.get(actor.id)),
    }, issue.html_url);
    if (milestones && issue.milestone) {
      const target = milestones.get(issue.milestone.id);
      add('set-milestone', { milestone: target.destination_milestone,
        expected_milestone_version: target.expected_milestone_version }, issue.html_url);
    }
    for (const comment of issue.comments) add('comment', { body: provenance(value.source, issue, comment) }, comment.html_url);
    if (issue.state === 'closed') add('close', {}, issue.html_url);
    // V1's commands, provenance and retry identities are frozen. New V2
    // captures preserve final moderation only after all discussion is copied;
    // applying the lock earlier would prevent the imported comments.
    if (value.schema !== CAPTURE_SCHEMA && issue.locked) add('lock', {}, issue.html_url);
  }
  if (encode(steps).length > CAPTURE_LIMIT) fail('native_plan_bytes');
  return steps;
}
function continuation(header, repository, repositoryId, number, page) {
  if (!header) return false;
  if (header.length > 8192) fail('pagination');
  let next = false;
  for (const part of header.split(',')) {
    const match = /^\s*<([^<>]+)>;\s*rel="(next|prev|first|last)"\s*$/.exec(part);
    if (!match) fail('pagination');
    if (match[2] !== 'next') continue;
    if (next) fail('pagination');
    const url = new URL(match[1]);
    const paths = [`/repos/${repository}/issues/${number}/comments`, `/repositories/${repositoryId}/issues/${number}/comments`];
    const query = url.searchParams;
    if (url.origin !== API || url.username || url.password || url.hash || !paths.includes(url.pathname) ||
        [...query.keys()].length !== 2 || query.get('per_page') !== '100' || query.get('page') !== String(page + 1)) fail('pagination_scope');
    next = true;
  }
  return next;
}
// An optional independently pinned discovery selection tightens source intake.
// It supplies aliases, not authentication. Own all coordinates before any await
// so caller mutation cannot retarget a later pass or comment request.
function selectedIdentities(value, repository, numbers) {
  if (value === null) return null;
  const exact = (row, names) => {
    object(row);
    if (Object.keys(row).length !== names.length || names.some(k => !Object.hasOwn(row, k))) fail('selection_fields');
  };
  exact(value, ['source', 'issues']); exact(value.source, ['repository', 'repository_id']);
  const name = githubRepository(value.source.repository), repositoryId = id(value.source.repository_id);
  if (name !== repository || typeof value.source.repository_id !== 'string' ||
      !Array.isArray(value.issues) || value.issues.length !== numbers.length) fail('selection_scope');
  const issues = new Map(), ids = new Set();
  for (let i = 0; i < numbers.length; i++) {
    const row = value.issues[i]; exact(row, ['number', 'id']);
    const identity = id(row.id);
    if (row.number !== numbers[i] || typeof row.id !== 'string' || ids.has(identity)) fail('selection_issue');
    issues.set(numbers[i], identity); ids.add(identity);
  }
  return { repository: name, repositoryId, issues };
}
// A session owns one HTTP deadline, byte/request/retry allowance across every
// capture. Sequential callers cannot reset limits between inventory batches.
// An error poisons the owner: a failed batch is retried only in a new explicit
// source session, never by continuing a damaged or cleanup-uncertain lifetime.
export function createGithubIssueCaptureSession({ captureSchema = CAPTURE_SCHEMA_V2, ...options } = {}) {
  captureSchema = selectedCaptureSchema(captureSchema);
  const source = createGithubSource(options); let busy = false, closed = false;
  const close = () => { closed = true; source.close(); };
  return Object.freeze({
    check: source.check, statistics: source.statistics, close,
    async capture({ repository, numbers, expectedSelection = null } = {}) {
      if (closed) fail('capture_session_closed');
      if (busy) fail('concurrent_capture');
      githubRepository(repository); numbers = selectedNumbers(numbers);
      const expected = selectedIdentities(expectedSelection, repository, numbers);
      busy = true;
      try { return await captureFromSource(repository, numbers, expected, source, captureSchema); }
      catch (error) { close(); throw error; }
      finally { busy = false; }
    },
  });
}
export async function captureGithubIssues({ repository, numbers, token = null, signal,
  timeoutMs = 300000, maxReadBytes = 64 * 1024 * 1024, maxSourceRetries = 0, fetchImpl = globalThis.fetch,
  expectedSelection = null, captureSchema = CAPTURE_SCHEMA_V2 } = {}) {
  // Preserve validation-before-owner acquisition for the existing single batch API.
  githubRepository(repository); numbers = selectedNumbers(numbers);
  selectedIdentities(expectedSelection, repository, numbers);
  const session = createGithubIssueCaptureSession({ token, signal, timeoutMs, maxReadBytes, maxSourceRetries, fetchImpl, captureSchema });
  try { return await session.capture({ repository, numbers, expectedSelection }); }
  finally { session.close(); }
}
async function captureFromSource(repository, numbers, expected, source, schema) {
  const { get, check } = source;
  async function pass() {
    const repo = object((await get(`/repos/${repository}`)).value);
    if (githubRepository(repo.full_name).toLowerCase() !== repository.toLowerCase()) fail('repository_substitution');
    const selected = repo.full_name, repositoryId = id(repo.id), issues = []; let total = 0;
    if (expected && (selected !== expected.repository || repositoryId !== expected.repositoryId)) fail('selection_repository_changed');
    for (const number of numbers) {
      const issue = normalizeIssue((await get(`/repos/${selected}/issues/${number}`)).value, selected, number);
      if (expected && issue.id !== expected.issues.get(number)) fail('selection_issue_changed');
      total += issue.comment_count; if (total > COMMENT_LIMIT) fail('comment_limit');
      const comments = []; let page = 1, previous = 0n;
      do {
        const reply = await get(`/repos/${selected}/issues/${number}/comments?per_page=100&page=${page}`);
        if (!Array.isArray(reply.value) || reply.value.length > 100) fail('comment_page');
        for (const raw of reply.value) {
          const row = normalizeComment(raw, selected, number), next = BigInt(row.id);
          if (next <= previous || comments.length >= issue.comment_count) fail('comment_order_or_count');
          comments.push(row); previous = next;
        }
        const next = continuation(reply.link, selected, repositoryId, number, page);
        // A full page can arrive without Link while the issue still reports
        // more comments. Request the next local page under the same budget.
        if (!next && (reply.value.length < 100 || comments.length === issue.comment_count)) break;
        if (!reply.value.length || comments.length >= issue.comment_count || page >= 100) fail('pagination_count');
        page++;
      } while (true);
      if (comments.length !== issue.comment_count) fail('incomplete_comments');
      issues.push({ ...issue, comments });
      // Bound retained bytes after each complete issue, not after a whole repo.
      if (encode(issues).length > CAPTURE_LIMIT) fail('capture_bytes');
    }
    return { schema, consistency: CONSISTENCY, source: { repository: selected, repository_id: repositoryId }, issues };
  }
  const first = await pass(), bytes = captureBytes(first);
  issueImportSteps(first); // Refuse unrepresentable native text before saving a usable package.
  const second = captureBytes(await pass()); check();
  if (!bytes.equals(second)) fail('source_changed');
  return { capture: first, bytes, sha256: recordDigest(bytes), ...source.statistics() };
}
