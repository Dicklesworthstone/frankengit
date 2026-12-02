import test from 'node:test';
import assert from 'node:assert/strict';
import { nativeDiscussionCaptureBytes, parseNativeDiscussionCapture, nativeDiscussionImportSteps,
  partitionNativeDiscussionArchive, NATIVE_DISCUSSION_CAPTURE_SCHEMA, NATIVE_DISCUSSION_CAPTURE_LIMIT }
  from '../../scripts/lib/native-discussion-source.mjs';
import { discussionMutationRequest } from '../../crates/fgit-node/src/smart_http/server/browser/discussions.mjs';
import { recordDigest } from '../../scripts/lib/forge-operator-io.mjs';

const source = { href: 'https://source.example/repo/ui/discussions/', tenant_id: '1'.repeat(32),
  repository_id: '2'.repeat(32), snapshot_token: 'alg:2:' + '3'.repeat(64),
  source_head: 'native-discussion-head', archive_sha256: '4'.repeat(64) };
const actor = '5'.repeat(32), other = '6'.repeat(32);
const encode = value => Buffer.from(JSON.stringify(value) + '\n');
const event = (version, who, name, fields = {}) => ({ version, actor: who, action: { name, ...fields } });
function simple(number, body = '') {
  const title = 'Discussion ' + number;
  return { snapshot: { number, version: 1, title, body, state: 'open',
    opened_by: actor, last_actor: actor, comments: 0, locked: false },
    events: [event(1, actor, 'open', { title, body })] };
}
function moderated(number = 1) {
  const title = 'Current title 尾', body = '<script>data</script>\r\nOriginal body~~~';
  return { snapshot: { number, version: 6, title, body, state: 'closed',
    opened_by: actor, last_actor: other, comments: 2, locked: true },
    events: [event(1, actor, 'open', { title: 'Old title', body: 'Old body' }),
      event(2, other, 'comment', { body: 'First comment\n\u202e remains data' }),
      event(3, actor, 'edit', { title, body }), event(4, actor, 'comment', { body: 'Second comment 尾' }),
      event(5, actor, 'close'), event(6, other, 'lock')] };
}
function view(records) {
  return { archive: { schema_version: 1, ...source, discussions: records.length,
    complete: true, canonical_backup: false }, records };
}
function capture(record = moderated()) {
  return parseNativeDiscussionCapture(partitionNativeDiscussionArchive(view([record]))[0].bytes);
}
test('native discussion compiler preserves current text, ordered comments and final moderation', () => {
  const record = moderated(), value = capture(record), original = structuredClone(value);
  assert.equal(value.schema, NATIVE_DISCUSSION_CAPTURE_SCHEMA);
  assert.deepEqual(value.discussions[0].comments.map(row => row.version), [2, 4]);
  const steps = nativeDiscussionImportSteps(value, 1000);
  assert.deepEqual(steps.map(row => [row.number, row.expected_version, row.action]),
    [[1001, 0, 'open'], [1001, 1, 'comment'], [1001, 2, 'comment'], [1001, 3, 'close'], [1001, 4, 'lock']]);
  assert.equal(steps[0].fields.title, record.snapshot.title);
  assert.ok(steps[0].fields.body.endsWith('\n\n' + record.snapshot.body));
  assert.ok(steps[1].fields.body.endsWith('\n\n' + record.events[1].action.body));
  assert.ok(steps[2].fields.body.endsWith('\n\n' + record.events[3].action.body));
  assert.match(steps[0].fields.body, /attribution only/);
  assert.ok(steps[0].fields.body.includes('"archive_sha256":"' + source.archive_sha256 + '"'));
  assert.ok(steps[0].fields.body.includes('"source_opened_by":"' + actor + '"'));
  assert.ok(steps[1].fields.body.includes('"source_actor":"' + other + '"'));
  assert.equal(steps[1].source, 'native:' + source.archive_sha256 + ':1:2');
  for (const step of steps) {
    assert.deepEqual(Object.keys(step), ['source', 'number', 'expected_version', 'action', 'fields']);
    assert.deepEqual(discussionMutationRequest(step.number, step.expected_version, step.action, step.fields).fields, step.fields);
    assert.ok(!Object.hasOwn(step.fields, 'actor'));
  }
  assert.deepEqual(value, original);
});
test('open/unlocked and closed/unlocked snapshots do not acquire extra moderation commands', () => {
  const open = simple(1);
  assert.deepEqual(nativeDiscussionImportSteps(capture(open)).map(row => row.action), ['open']);
  const closed = simple(1); closed.events.push(event(2, actor, 'close'));
  Object.assign(closed.snapshot, { version: 2, state: 'closed' });
  assert.deepEqual(nativeDiscussionImportSteps(capture(closed)).map(row => row.action), ['open', 'close']);
  const locked = simple(1); locked.events.push(event(2, actor, 'lock'));
  Object.assign(locked.snapshot, { version: 2, locked: true });
  assert.deepEqual(nativeDiscussionImportSteps(capture(locked)).map(row => row.action), ['open', 'lock']);
});
test('captures are canonical, independently hashed and reject changed schema or extra fields', () => {
  const value = capture(), bytes = nativeDiscussionCaptureBytes(value);
  assert.deepEqual(parseNativeDiscussionCapture(bytes), value);
  assert.equal(recordDigest(bytes), partitionNativeDiscussionArchive(view([moderated()]))[0].sha256);
  assert.throws(() => parseNativeDiscussionCapture(Buffer.from(bytes.toString().trim())), /encoding/);
  assert.throws(() => parseNativeDiscussionCapture(encode({ source: value.source, schema: value.schema, discussions: value.discussions })), /encoding/);
  assert.throws(() => nativeDiscussionCaptureBytes({ ...value, schema: 'frankengit-native-issue-capture-v1' }), /schema/);
  const extra = structuredClone(value); extra.discussions[0].snapshot.permissions = ['write'];
  assert.throws(() => nativeDiscussionCaptureBytes(extra), /fields/);
  const count = structuredClone(value); count.discussions[0].comments.pop();
  assert.throws(() => nativeDiscussionCaptureBytes(count), /comment_count/);
  const order = structuredClone(value); order.discussions[0].comments.reverse();
  assert.throws(() => nativeDiscussionCaptureBytes(order), /source comment version/);
  const invalid = structuredClone(value); invalid.discussions[0].snapshot.state = 'archived';
  assert.throws(() => nativeDiscussionImportSteps(invalid), /Invalid discussion state/);
});
test('partitioning preserves complete discussion membership, bytes and offsets across batches', () => {
  const records = Array.from({ length: 101 }, (_, i) => simple(i + 1)), original = structuredClone(records);
  const parts = partitionNativeDiscussionArchive(view(records), 1000);
  assert.deepEqual(parts.map(part => part.discussions.length), [100, 1]);
  assert.deepEqual(parts.flatMap(part => part.discussions.map(row => row.number)), records.map(row => row.snapshot.number));
  for (const part of parts) {
    const value = parseNativeDiscussionCapture(part.bytes), steps = nativeDiscussionImportSteps(value, 1000);
    assert.equal(steps.length, part.steps); assert.equal(recordDigest(part.bytes), part.sha256);
    assert.ok(part.bytes.length <= NATIVE_DISCUSSION_CAPTURE_LIMIT);
    assert.deepEqual(steps.map(step => step.number), part.discussions.map(row => row.number + 1000));
  }
  assert.deepEqual(records, original);
});
test('partitioning counts encoded expanded provenance and refuses an indivisible oversize discussion', () => {
  const records = Array.from({ length: 30 }, (_, i) => simple(i + 1, 'x'.repeat(60000)));
  const parts = partitionNativeDiscussionArchive(view(records));
  assert.ok(parts.length > 1);
  assert.equal(parts.reduce((n, part) => n + part.discussions.length, 0), records.length);
  for (const part of parts) {
    assert.ok(part.bytes.length <= NATIVE_DISCUSSION_CAPTURE_LIMIT);
    assert.ok(encode(nativeDiscussionImportSteps(parseNativeDiscussionCapture(part.bytes))).length <= NATIVE_DISCUSSION_CAPTURE_LIMIT);
  }
  assert.throws(() => partitionNativeDiscussionArchive(view([simple(1, 'x'.repeat(64 * 1024))])), /oversized body/);
  const many = simple(1);
  for (let i = 0; i < 2001; i++) many.events.push(event(i + 2, actor, 'comment', { body: 'comment' }));
  Object.assign(many.snapshot, { version: 2002, comments: 2001 });
  assert.throws(() => partitionNativeDiscussionArchive(view([many])), /comment_limit/);
});
test('empty, incomplete, out-of-order and overflowing source populations refuse without a plan', () => {
  assert.throws(() => partitionNativeDiscussionArchive(view([])), /native_discussion_source_empty_archive/);
  const incomplete = view([simple(1)]); incomplete.archive.complete = false;
  assert.throws(() => partitionNativeDiscussionArchive(incomplete), /archive_view/);
  const wrongProfile = view([simple(1)]); wrongProfile.archive.schema_version = 2;
  assert.throws(() => partitionNativeDiscussionArchive(wrongProfile), /archive_view/);
  assert.throws(() => partitionNativeDiscussionArchive(view([simple(2), simple(1)])), /archive discussion order/);
  const largest = capture(simple(Number.MAX_SAFE_INTEGER));
  assert.equal(nativeDiscussionImportSteps(largest)[0].number, Number.MAX_SAFE_INTEGER);
  assert.throws(() => nativeDiscussionImportSteps(largest, 1), /target discussion number/);
  assert.throws(() => nativeDiscussionImportSteps(largest, -1), /target discussion offset/);
});
