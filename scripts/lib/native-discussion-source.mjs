// Standalone discussion DATA from a completely verified native archive.
// Source identities remain provenance, never destination principals or authority.
import { natural, snapshotToken } from '../../crates/fgit-node/src/smart_http/server/browser/issues.mjs';
import { DiscussionClient, discussionState, discussionAction, discussionMutationRequest }
  from '../../crates/fgit-node/src/smart_http/server/browser/discussions.mjs';
import { recordDigest, operatorError } from './forge-operator-io.mjs';

export const NATIVE_DISCUSSION_CAPTURE_SCHEMA = 'frankengit-native-discussion-capture-v1';
export const NATIVE_DISCUSSION_CAPTURE_LIMIT = 1024 * 1024;
const MAX_STEPS = 2200;
const SNAPSHOT = ['number', 'version', 'title', 'body', 'state', 'opened_by', 'last_actor', 'comments', 'locked'];
const SOURCE_FIELDS = ['href', 'tenant_id', 'repository_id', 'snapshot_token', 'source_head', 'archive_sha256'];
const encode = value => Buffer.from(JSON.stringify(value) + '\n');
const fail = code => { throw operatorError(`native_discussion_source_${code}`); };
function keys(value, names) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).length !== names.length || names.some(key => !Object.hasOwn(value, key))) fail('fields');
}
function opaque(value) {
  if (typeof value !== 'string' || !value.trim() || Buffer.byteLength(value) > 256 ||
      /[\x00-\x1f\x7f-\x9f\uD800-\uDFFF]/u.test(value)) fail('identity');
  return value;
}
function sourceIdentity(value) {
  keys(value, SOURCE_FIELDS);
  if (typeof value.href !== 'string' || value.href.length > 4096 || new URL(value.href).href !== value.href) fail('url');
  new DiscussionClient({ href: value.href });
  for (const key of ['tenant_id', 'repository_id']) {
    if (typeof value[key] !== 'string' || !/^[0-9a-f]{32}$/.test(value[key])) fail('identity');
  }
  snapshotToken(value.snapshot_token); opaque(value.source_head);
  if (typeof value.archive_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(value.archive_sha256)) fail('archive_pin');
  return Object.fromEntries(SOURCE_FIELDS.map(key => [key, value[key]]));
}
export function nativeDiscussionCaptureBytes(value) {
  keys(value, ['schema', 'source', 'discussions']);
  if (value.schema !== NATIVE_DISCUSSION_CAPTURE_SCHEMA) fail('schema');
  const source = sourceIdentity(value.source);
  if (!Array.isArray(value.discussions)) fail('discussions');
  natural(value.discussions.length, 'native capture discussions', 1, 100);
  let previous = 0, commentCount = 0;
  for (const row of value.discussions) {
    keys(row, ['number', 'id', 'snapshot', 'comments']);
    natural(row.number, 'source discussion', previous + 1); previous = row.number;
    if (row.id !== String(row.number) || row.snapshot?.number !== row.number) fail('discussion_identity');
    keys(row.snapshot, SNAPSHOT); discussionState(row.snapshot);
    if (!Array.isArray(row.comments) || row.comments.length !== row.snapshot.comments) fail('comment_count');
    commentCount += row.comments.length;
    if (commentCount > 2000) fail('comment_limit');
    let version = 1;
    for (const comment of row.comments) {
      keys(comment, ['version', 'actor', 'body']);
      natural(comment.version, 'source comment version', version + 1, row.snapshot.version); version = comment.version;
      opaque(comment.actor); discussionAction('comment', { body: comment.body });
    }
  }
  const ordered = (row, names) => Object.fromEntries(names.map(key => [key, row[key]]));
  const checked = { schema: value.schema, source, discussions: value.discussions.map(row => ({
    number: row.number, id: row.id, snapshot: ordered(row.snapshot, SNAPSHOT),
    comments: row.comments.map(comment => ordered(comment, ['version', 'actor', 'body']))
  })) };
  const bytes = encode(checked);
  if (!bytes.equals(encode(value))) fail('encoding');
  if (bytes.length > NATIVE_DISCUSSION_CAPTURE_LIMIT) fail('capture_bytes');
  return bytes;
}
export function parseNativeDiscussionCapture(input) {
  if (!(input instanceof Uint8Array) || input.buffer instanceof SharedArrayBuffer ||
      !input.length || input.length > NATIVE_DISCUSSION_CAPTURE_LIMIT) fail('capture_bytes');
  const bytes = Buffer.from(input);
  const value = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes));
  if (!nativeDiscussionCaptureBytes(value).equals(bytes)) fail('encoding');
  return value;
}
function provenance(source, row, comment) {
  const metadata = { ...source, discussion_number: row.number, source_version: row.snapshot.version,
    ...(comment ? { comment_version: comment.version, source_actor: comment.actor }
      : { source_opened_by: row.snapshot.opened_by, source_last_actor: row.snapshot.last_actor }) };
  const json = JSON.stringify(metadata), runs = json.match(/~+/g) ?? [];
  const fence = '~'.repeat(runs.reduce((length, run) => Math.max(length, run.length + 1), 3));
  return `Imported native discussion snapshot. Source identities below are attribution only, not destination principals, permissions or audit events.\n\n${fence}json\n${json}\n${fence}\n\n${comment ? comment.body : row.snapshot.body}`;
}
export function nativeDiscussionImportSteps(value, offset = 0) {
  nativeDiscussionCaptureBytes(value); natural(offset, 'target discussion offset');
  const steps = [];
  for (const row of value.discussions) {
    const number = natural(row.number + offset, 'target discussion number', 1);
    let version = 0;
    const add = (action, fields, sourceVersion) => {
      const request = discussionMutationRequest(number, version++, action, fields);
      steps.push({ source: `native:${value.source.archive_sha256}:${row.number}:${sourceVersion}`,
        number, expected_version: request.expected_version, action, fields: request.fields });
      if (steps.length > MAX_STEPS) fail('plan_steps');
    };
    add('open', { title: row.snapshot.title, body: provenance(value.source, row) }, row.snapshot.version);
    for (const comment of row.comments) add('comment', { body: provenance(value.source, row, comment) }, comment.version);
    if (row.snapshot.state === 'closed') add('close', {}, row.snapshot.version);
    // Comments use the fresh unlocked destination. Apply final moderation last.
    if (row.snapshot.locked) add('lock', {}, row.snapshot.version);
  }
  if (encode(steps).length > NATIVE_DISCUSSION_CAPTURE_LIMIT) fail('plan_bytes');
  return steps;
}
// readDiscussionArchive has validated the complete snapshot and every event.
// No prefix capture or request key is produced until that read succeeds. A whole
// discussion stays in one batch; oversized content refuses without truncation.
export function partitionNativeDiscussionArchive({ archive, records }, offset = 0) {
  if (archive?.schema_version !== 1 || archive.complete !== true || archive.canonical_backup !== false ||
      !Array.isArray(records) || records.length !== archive.discussions) fail('archive_view');
  if (!records.length) fail('empty_archive');
  natural(records.length, 'source discussion count', 1, 4096); natural(offset, 'target discussion offset');
  const source = Object.fromEntries(SOURCE_FIELDS.map(key => [key, archive[key]]));
  const wrap = discussions => ({ schema: NATIVE_DISCUSSION_CAPTURE_SCHEMA, source, discussions });
  const overhead = encode(wrap([])).length, batches = [];
  let group = [], captureBytes = overhead, planBytes = 3, comments = 0, count = 0, totalSteps = 0, previous = 0;
  const finish = () => {
    if (!group.length) return;
    const value = wrap(group), bytes = nativeDiscussionCaptureBytes(value), steps = nativeDiscussionImportSteps(value, offset);
    if (bytes.length !== captureBytes || encode(steps).length !== planBytes || steps.length !== count) fail('partition_accounting');
    batches.push({ bytes, sha256: recordDigest(bytes), steps: count,
      discussions: group.map(row => ({ number: row.number, id: row.id })) });
    if (batches.length > 128) fail('batch_limit');
    group = []; captureBytes = overhead; planBytes = 3; comments = 0; count = 0;
  };
  for (const record of records) {
    if (!Array.isArray(record.events)) fail('archive_events');
    const row = { number: record.snapshot?.number, id: String(record.snapshot?.number),
      snapshot: structuredClone(record.snapshot), comments: record.events.filter(event => event.action?.name === 'comment')
        .map(event => ({ version: event.version, actor: event.actor, body: event.action.body })) };
    natural(row.number, 'archive discussion order', previous + 1); previous = row.number;
    const single = wrap([row]), steps = nativeDiscussionImportSteps(single, offset);
    const rowBytes = encode(row).length - 1, stepBytes = encode(steps).length - 3;
    totalSteps += steps.length;
    if (totalSteps > 10000) fail('step_limit');
    if (group.length && (group.length === 100 || comments + row.comments.length > 2000 || count + steps.length > MAX_STEPS ||
        captureBytes + rowBytes + 1 > NATIVE_DISCUSSION_CAPTURE_LIMIT ||
        planBytes + stepBytes + 1 > NATIVE_DISCUSSION_CAPTURE_LIMIT)) finish();
    captureBytes += rowBytes + Number(group.length > 0); planBytes += stepBytes + Number(count > 0);
    group.push(row); count += steps.length; comments += row.comments.length;
  }
  finish(); return batches;
}
