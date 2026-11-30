import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { captureBytes, parseCapture, issueImportSteps, mapGithubIssueAssignees, mapGithubIssueMilestones,
  ASSIGNEE_MAP_SCHEMA, MILESTONE_MAP_SCHEMA } from '../../scripts/lib/github-issue-source.mjs';
import { runGithubImportCommand } from '../../scripts/import_github_issues.mjs';
import { recordDigest } from '../../scripts/lib/forge-operator-io.mjs';
import { fixtureMilestones, milestonePeer, issueSnapshot, tenant, repository } from './native_milestone_transfer_helper.mjs';

const { capture } = JSON.parse(await readFile(new URL('./fixtures/github_issue_capture_v2.json', import.meta.url)));
const sourceId = '18446744073709551615';
const encode = value => Buffer.from(JSON.stringify(value) + '\n');
function source() {
  const input = structuredClone(capture);
  input.issues[0].milestone = { id: sourceId, number: 41, title: 'Release', state: 'closed' };
  return captureBytes(input);
}
function mapping(bytes, version = 5) {
  return { schema: MILESTONE_MAP_SCHEMA, capture_sha256: recordDigest(bytes),
    mappings: [{ source_milestone_id: sourceId, destination_milestone: 2, expected_milestone_version: version }] };
}

test('an exact milestone map composes with the pinned assignee map and preserves the original issue text', () => {
  const input = source(), original = parseCapture(input);
  const ids = [...new Set(original.issues.flatMap(issue => issue.assignees.map(actor => actor.id)))];
  const assigned = mapGithubIssueAssignees(input, encode({ schema: ASSIGNEE_MAP_SCHEMA, capture_sha256: recordDigest(input),
    mappings: ids.map((id, i) => ({ source_user_id: id, destination_principal_id: String(i + 1).padStart(32, '0') })) }));
  const mapped = mapGithubIssueMilestones(assigned.bytes, encode(mapping(assigned.bytes)));
  const steps = issueImportSteps(parseCapture(mapped.bytes));
  assert.equal(mapped.membershipCommands, 1);
  assert.deepEqual(steps.filter(s => s.action === 'assign'), issueImportSteps(assigned.capture).filter(s => s.action === 'assign'));
  assert.deepEqual(steps.filter(s => s.action === 'open'), issueImportSteps(original).filter(s => s.action === 'open'));
  const membership = steps.find(s => s.action === 'set-milestone');
  assert.deepEqual(membership.fields, { milestone: 2, expected_milestone_version: 5 });
  assert.equal(membership.number, original.issues[0].number);
  assert.throws(() => mapGithubIssueMilestones(assigned.bytes, encode(mapping(input))), /milestone_map_capture/);
  mapped.capture.issues[0].title += ' changed';
  assert.throws(() => captureBytes(mapped.capture), /map_capture/);
});

test('incomplete, foreign, stale and ambiguous milestone selections refuse', () => {
  const bytes = source();
  for (const change of [m => m.mappings.pop(), m => m.mappings.push(m.mappings[0]),
    m => m.mappings[0].source_milestone_id = '41', m => m.mappings[0].expected_milestone_version = 0,
    m => m.mappings[0].destination_milestone = 0, m => m.capture_sha256 = '0'.repeat(64)]) {
    const m = mapping(bytes); change(m);
    assert.throws(() => mapGithubIssueMilestones(bytes, encode(m)));
  }
  const two = parseCapture(bytes);
  two.issues[1].milestone = { ...two.issues[0].milestone, id: '17', number: 42 };
  const input = captureBytes(two), sameTarget = mapping(input);
  sameTarget.mappings.push({ ...sameTarget.mappings[0], source_milestone_id: '17' });
  assert.throws(() => mapGithubIssueMilestones(input, encode(sameTarget)), /duplicate_destination_milestone/);
});

for (const version of [5, 4]) test(`CLI prepares and executes an exact milestone request at selected version ${version}`, async t => {
  const dir = await mkdtemp(join(tmpdir(), 'fg-gh-milestone-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const dest = await milestonePeer({ milestones: fixtureMilestones() });
  t.after(() => dest.close());
  const input = source(), original = join(dir, 'source'), map = join(dir, 'map'), out = join(dir, 'mapped');
  await writeFile(original, input, { mode: 0o600 });
  await writeFile(map, encode(mapping(input, version)), { mode: 0o600 });
  const mapped = await runGithubImportCommand(['map-milestones', '--capture', original, '--map', map, '--out', out]);
  assert.equal(JSON.parse(mapped.text).membership_commands, 1);
  const tokenFile = join(dir, 'token');
  await writeFile(tokenFile, dest.token, { mode: 0o600 });
  const coordinate = ['--workdir', join(dir, 'job'), '--url', dest.href, '--tenant-id', tenant,
    '--repository-id', repository, '--token-file', tokenFile];
  const plan = await runGithubImportCommand(['prepare', '--capture', out, ...coordinate]);
  assert.equal(dest.calls.length, 0);
  await rm(out);
  const run = ['run', ...coordinate, '--confirm', JSON.parse(plan.text).plan_sha256];
  assert.equal((await runGithubImportCommand(run)).exitCode, version === 5 ? 0 : 3);
  const row = issueSnapshot(dest.source.get(3));
  assert.equal(row.milestone, version === 5 ? 2 : null);
  if (version === 5) {
    assert.equal(row.locked, true);
    assert.equal(row.state, 'closed');
    assert.equal(issueSnapshot(dest.source.get(5)).milestone, null);
  } else {
    assert.equal(row.version, 1);
    assert.equal(dest.source.has(5), false);
  }
  assert.equal((await runGithubImportCommand(run)).exitCode, version === 5 ? 0 : 3);
  assert.equal(dest.calls.filter(call => call.path.endsWith('/set-milestone')).length, 1);
});
