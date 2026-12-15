import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import { mkdtemp, writeFile, readFile, chmod, rm, lstat, symlink, link, readdir, open } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawn } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import { runIssueOperation, issueOperatorOptions } from '../../scripts/lib/forge-issue-operator.mjs';
import { issueArguments } from '../../scripts/forge_issues.mjs';
import { operatorJson } from '../../scripts/lib/forge-operator-io.mjs';
import { listenForFetch } from '../fetch-peer.mjs';

const tenant = '11'.repeat(16), repository = '22'.repeat(16), token = 'ab'.repeat(32);
const actor = '33'.repeat(16), snapshot = 'alg:2:' + '12'.repeat(32);
const cli = resolve('scripts/forge_issues.mjs');
// DELIBERATELY SIMULATED native HTTP authority. The real shipped IssueClient,
// fetch, sockets, filesystem and CLI run. This is not fgit-node execution.
async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'fg-issue-operator-'));
  const tokenFile = join(root, 'token'); await writeFile(tokenFile, token + '\n', { mode: 0o600 });
  const f = { root, tokenFile, mode: null, version: 0, row: null, events: [], calls: [], decisions: new Map(), onRead: null, onMutation: null };
  const common = () => ({ schema_version: 1, tenant_id: f.mode === 'wrong-identity' ? 'ff'.repeat(16) : tenant, repository_id: repository });
  const server = createServer(async (req, res) => {
    let body = ''; for await (const part of req) body += part;
    const url = new URL(req.url, 'http://localhost'), key = req.headers['idempotency-key'];
    f.calls.push({ method: req.method, path: url.pathname, body, key, authorization: req.headers.authorization, userAgent: req.headers['user-agent'] });
    const respond = (status, value) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(value)); };
    if (req.headers.authorization !== `Bearer ${token}` || f.mode === 'unauthorized') return respond(401, {});
    if (f.mode === 'redirect') { res.writeHead(307, { Location: '/leak' }); return res.end(); }
    if (url.pathname === '/repo/api/v1/outcomes') {
      const decision = f.decisions.get(key), state = decision?.outcome ?? 'key_not_observed';
      return respond(200, { type: 'transaction_outcome', ...common(), repository_incarnation: '44'.repeat(16), principal_id: actor,
        selector: 'transaction', command_index: null, read_only: true, request_reexecuted: false,
        absence_proves_non_commit: false, session_completeness_established: false, terminal: Boolean(decision), state,
        transaction: decision ? { tx_id: decision.tx_id } : null,
        decision: decision ? { kind: state, decision_sequence: decision.decision_sequence, repository_commit_id: decision.repository_commit_id,
          refusal_record_id: decision.refusal_record_id, code: decision.refusal_code } : null });
    }
    if (req.method === 'GET' && url.pathname === '/repo/api/v1/issues/1') {
      if (f.onRead) await f.onRead();
      if (f.mode === 'wait-read') return;
      const limit = Number(url.searchParams.get('limit')), after = Number(url.searchParams.get('after_version'));
      const events = f.events.slice(after, after + limit);
      return respond(f.row ? 200 : 404, { type: 'issue_history', ...common(), snapshot_token: snapshot, after_version: after, limit,
        found: Boolean(f.row), issue: f.row, events, next_after_version: f.events.length > after + events.length ? after + events.length : null });
    }
    const match = /^\/repo\/api\/v1\/issues\/1\/(open|edit|comment|append-comment|close|reopen|assign|unassign|add-assignees|add-labels|lock|unlock)$/.exec(url.pathname);
    if (!match || req.method !== 'POST') return respond(404, {});
    if (f.onMutation) await f.onMutation({ key, body });
    const form = new URLSearchParams(body), action = match[1];
    const independent = ['append-comment', 'add-assignees', 'add-labels'].includes(action);
    if (independent === form.has('expected_version')) return respond(400, {});
    const expected = independent ? null : Number(form.get('expected_version'));
    let decision = f.decisions.get(key);
    if (decision && (decision.original_body !== body || decision.action !== action)) return respond(409, { error: 'key reuse' });
    if (!decision) {
      const permitted = ['comment', 'append-comment'].includes(action) ? !f.row?.locked : action === 'lock' ? f.row?.locked === false
        : action === 'unlock' ? f.row?.locked === true : true;
      const committed = (independent ? Boolean(f.row) : expected === f.version) && f.mode !== 'refuse' && permitted;
      decision = { type: 'issue_publication', ...common(), number: 1, expected_version: expected, action,
        ...(['add-assignees', 'add-labels'].includes(action) ? { command_profile: `issue.${action}.v1` } : {}),
        principal_id: actor, tx_id: 'tx-' + key, decision_sequence: f.decisions.size + 1,
        outcome: committed ? 'committed' : 'refused', repository_commit_id: committed ? 'rcr-1' : null,
        refusal_code: committed ? null : !permitted ? 'ProtectedRefTransitionDenied' : 'expected_version',
        refusal_record_id: committed ? null : 'refusal-1', delivery_acknowledged: null };
      f.decisions.set(key, { ...decision, original_body: body });
      if (committed) {
        f.version++;
        if (action === 'open') f.row = { number: 1, version: 1, title: form.get('title'), body: form.get('body'), labels: form.getAll('label'),
          assignees: [], state: 'open', opened_by: actor, last_actor: actor, comments: 0, locked: false };
        f.row.version = f.version;
        if (action === 'close' || action === 'reopen') f.row.state = action === 'close' ? 'closed' : 'open';
        if (action === 'lock' || action === 'unlock') f.row.locked = action === 'lock';
        if (['comment', 'append-comment'].includes(action)) f.row.comments++;
        if (action === 'edit') {
          for (const k of ['title', 'body']) if (form.has(k)) f.row[k] = form.get(k);
          if (form.has('label') || form.has('clear_labels')) f.row.labels = form.getAll('label');
        }
        if (['assign', 'add-assignees'].includes(action)) f.row.assignees = [...new Set([...f.row.assignees, ...form.getAll('assignee')])].sort();
        if (action === 'unassign') f.row.assignees = f.row.assignees.filter(id => !form.getAll('assignee').includes(id));
        if (action === 'add-labels') f.row.labels = [...new Set([...f.row.labels, ...form.getAll('label')])].sort();
        const eventAction = { name: action === 'add-assignees' ? 'assign' : action === 'append-comment' ? 'comment' : action };
        for (const k of ['title', 'body']) if (form.has(k)) eventAction[k] = form.get(k);
        if (form.has('label') || action === 'open') eventAction.labels = form.getAll('label');
        if (form.has('assignee')) eventAction.assignees = form.getAll('assignee');
        f.events.push({ version: f.version, actor, action: eventAction });
      }
    }
    const { original_body: _, ...wire } = decision;
    if (f.mode === 'lost-reply') return res.destroy();
    if (f.mode === 'wait') return;
    if (f.mode === 'bad-reply') wire.number = 2;
    respond(wire.outcome === 'committed' ? 200 : 409, wire);
  });
  await listenForFetch(server);
  f.href = `http://127.0.0.1:${server.address().port}/repo/ui/issues/`;
  f.options = (operation = 'open', record = join(root, 'request.json')) => ({ operation, href: f.href, tenant, repository, tokenFile,
    record, ...(operation === 'open' ? { number: 1, expectedVersion: 0, fields: { title: 'Real request', body: 'private draft' } } : {}) });
  t.after(async () => { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); await rm(root, { recursive: true, force: true }); });
  return f;
}
const mutations = f => f.calls.filter(c => /issues\/1\/(open|edit|comment|append-comment|close|reopen|assign|unassign|add-assignees|add-labels|lock|unlock)$/.test(c.path));
function command(args) {
  const child = spawn(process.execPath, [cli, ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
  const out = [], err = []; child.stdout.on('data', b => out.push(b)); child.stderr.on('data', b => err.push(b));
  return { child, done: new Promise((resolve, reject) => { child.on('error', reject); child.on('close', code => resolve({ code, stdout: Buffer.concat(out).toString(), stderr: Buffer.concat(err).toString() })); }) };
}
function flags(f, operation, record = join(f.root, 'request.json')) {
  return [operation, '--url', f.href, '--tenant-id', tenant, '--repository-id', repository, '--token-file', f.tokenFile, '--record', record];
}

test('append-comment is explicit, has no predecessor, and preserves strict comment grammar', async t => {
  const f = await fixture(t), args = [...flags(f, 'append-comment'), '--number', '1'];
  const body = 'Literal 雪 <b> & reply\n';
  const parsed = issueArguments([...args, '--body', body]);
  assert.equal(parsed.options.expectedVersion, null);
  assert.deepEqual(parsed.options.fields, { body });
  for (const expectedVersion of [undefined, null]) {
    assert.equal(issueOperatorOptions({ ...f.options('append-comment'), number: 1,
      expectedVersion, fields: { body } }).expectedVersion, null);
  }
  for (const expectedVersion of [0, 1, '1', false]) {
    assert.throws(() => issueOperatorOptions({ ...f.options('append-comment'), number: 1,
      expectedVersion, fields: { body } }), error => error.code === 'issue_operator_append_comment_has_no_version');
  }
  for (const fields of [[], ['--body', ''], ['--body', ' \n'], ['--body', body, '--expected-version', '1'],
    ['--body', body, '--title', 'Other intent'], ['--body', body, '--label', 'bug'],
    ['--body', body, '--clear-labels'], ['--body', body, '--assignee', actor],
    ['--body', body, '--body-file', f.tokenFile]]) {
    assert.throws(() => issueArguments([...args, ...fields]));
  }
  assert.throws(() => issueArguments([...flags(f, 'comment'), '--number', '1', '--body', body]));
  const strict = issueArguments([...flags(f, 'comment'), '--number', '1', '--expected-version', '1', '--body', body]);
  assert.equal(strict.options.expectedVersion, 1);
  assert.equal(f.calls.length, 0);
  assert.deepEqual(await readdir(f.root), ['token']);
});

test('append-comment requires an existing issue before custody and keeps literal canonical text', async t => {
  const f = await fixture(t), body = '\ufeffExact 雪 <script> & reply\r\n';
  const o = { ...f.options('append-comment'), number: 1, fields: { body } };
  await assert.rejects(runIssueOperation(o), error => error.code === 'issue_operator_version_moved' && error.operator_state === 'not_submitted');
  assert.equal(mutations(f).length, 0); assert.deepEqual(await readdir(f.root), ['token']);
  await runIssueOperation(f.options('open', join(f.root, 'open.json')));
  assert.equal((await runIssueOperation(o)).result.outcome, 'committed');
  const bytes = await readFile(o.record), record = JSON.parse(bytes), request = record.receipt.request;
  assert.equal(record.schema, 'frankengit-issue-operator-v1');
  assert.equal(record.receipt.schema, 'frankengit-issue-retry-v1');
  assert.equal(request.action, 'append-comment'); assert.equal(request.expected_version, null);
  assert.equal(request.body, new URLSearchParams({ body }).toString());
  assert.deepEqual(request.fields, { body }); assert.ok(!bytes.includes(token));
  assert.equal(mutations(f).at(-1).key, request.key);
  assert.deepEqual(f.events.at(-1), { version: 2, actor, action: { name: 'comment', body } });
  assert.equal(f.row.comments, 1); assert.equal(f.row.title, 'Real request'); assert.equal(f.row.body, 'private draft');
});

test('concurrent independent replies both commit while concurrent strict comments retain one predecessor', async t => {
  const f = await fixture(t); await runIssueOperation(f.options('open', join(f.root, 'open.json')));
  // Both real HTTP submissions must arrive before either simulated decision.
  // That also keeps both client preflight reads at the same observed version.
  const overlap = () => {
    let arrivals = 0, release;
    const gate = new Promise(resolve => { release = resolve; });
    f.onMutation = () => { if (++arrivals === 2) release(); return gate; };
  };
  overlap();
  const appends = await Promise.all(['a', 'b'].map(name => runIssueOperation({
    ...f.options('append-comment', join(f.root, `append-${name}.json`)),
    number: 1, fields: { body: 'Same text, separate intent' }, timeoutMs: 3000,
  })));
  assert.deepEqual(appends.map(result => result.result.outcome), ['committed', 'committed']);
  assert.equal(f.version, 3); assert.equal(f.row.comments, 2);
  assert.equal(new Set(mutations(f).slice(-2).map(call => call.key)).size, 2);
  assert.deepEqual(f.events.slice(1).map(event => event.action), [
    { name: 'comment', body: 'Same text, separate intent' }, { name: 'comment', body: 'Same text, separate intent' },
  ]);
  overlap();
  const strict = await Promise.all(['a', 'b'].map(name => runIssueOperation({
    ...f.options('comment', join(f.root, `strict-${name}.json`)),
    number: 1, expectedVersion: 3, fields: { body: 'Strict reply' }, timeoutMs: 3000,
  })));
  f.onMutation = null;
  assert.deepEqual(strict.map(result => result.result.outcome).sort(), ['committed', 'refused']);
  assert.equal(f.version, 4); assert.equal(f.row.comments, 3);
  for (const name of ['a', 'b']) {
    const record = JSON.parse(await readFile(join(f.root, `strict-${name}.json`)));
    assert.equal(record.schema, 'frankengit-issue-operator-v1');
    assert.equal(record.receipt.schema, 'frankengit-issue-retry-v1');
    assert.equal(record.receipt.request.action, 'comment');
    assert.equal(record.receipt.request.expected_version, 3);
    assert.equal(record.receipt.request.body, 'expected_version=3&body=Strict+reply');
  }
});

test('interrupted append retries its original intent after intervening edits and close without changing them', async t => {
  const f = await fixture(t); await runIssueOperation(f.options('open', join(f.root, 'open.json')));
  const record = join(f.root, 'append.json'), body = 'Original reply';
  await assert.rejects(runIssueOperation({ ...f.options('append-comment', record), number: 1, fields: { body },
    onProgress: ({ phase }) => { if (phase === 'receipt_saved') throw Error('interrupted before send'); },
  }), error => error.operator_state === 'recorded_unknown');
  const original = await readFile(record), saved = JSON.parse(original).receipt.request;
  const status = await runIssueOperation(f.options('status', record));
  assert.equal(status.state, 'unresolved'); assert.equal(status.mutation_submitted, false);
  assert.equal(status.absence_proves_non_commit, false); assert.equal(mutations(f).length, 1);
  await runIssueOperation({ ...f.options('edit', join(f.root, 'edit.json')), number: 1, expectedVersion: 1,
    fields: { title: 'Intervening title', body: 'Intervening body', labels: ['retained'] } });
  await runIssueOperation({ ...f.options('close', join(f.root, 'close.json')), number: 1, expectedVersion: 2 });
  const retry = await runIssueOperation(f.options('retry', record));
  assert.equal(retry.result.outcome, 'committed'); assert.equal(retry.mutation_submitted, true);
  assert.equal(mutations(f).at(-1).key, saved.key); assert.equal(mutations(f).at(-1).body, saved.body);
  assert.equal(f.row.title, 'Intervening title'); assert.equal(f.row.body, 'Intervening body');
  assert.deepEqual(f.row.labels, ['retained']); assert.equal(f.row.state, 'closed'); assert.equal(f.row.comments, 1);
  assert.deepEqual(f.events.at(-1), { version: 4, actor, action: { name: 'comment', body } });
  assert.equal((await runIssueOperation(f.options('retry', record))).mutation_submitted, false);
  assert.equal(mutations(f).length, 4); assert.deepEqual(await readFile(record), original);
});

test('append CLI recovers a lost reply with its exact private body after later closing and locking', async t => {
  const f = await fixture(t); await runIssueOperation(f.options('open', join(f.root, 'open.json')));
  const record = join(f.root, 'append.json'), bodyFile = join(f.root, 'reply.txt');
  const body = '\ufeffLiteral private 雪\r\n<script> &\u001b[31m\n';
  await writeFile(bodyFile, body, { mode: 0o600 }); f.mode = 'lost-reply';
  const lost = await command([...flags(f, 'append-comment', record), '--number', '1', '--body-file', bodyFile]).done;
  assert.equal(lost.code, 2); assert.equal(f.row.comments, 1);
  assert.equal(JSON.parse(lost.stderr).state, 'submitted_unknown'); assert.ok(!lost.stderr.includes(body));
  const original = await readFile(record), saved = JSON.parse(original).receipt.request;
  assert.equal(saved.fields.body, body); assert.equal(saved.expected_version, null);
  f.mode = null;
  await runIssueOperation({ ...f.options('close', join(f.root, 'close.json')), number: 1, expectedVersion: 2 });
  await runIssueOperation({ ...f.options('lock', join(f.root, 'lock.json')), number: 1, expectedVersion: 3 });
  for (const operation of ['status', 'retry']) {
    const recovery = await command(flags(f, operation, record)).done;
    assert.equal(recovery.code, 0, recovery.stderr);
    assert.equal(JSON.parse(recovery.stdout).mutation_submitted, false);
    assert.equal(mutations(f).length, 4); assert.equal(f.row.comments, 1);
  }
  assert.equal(f.row.locked, true); assert.equal(f.row.state, 'closed');
  assert.deepEqual(f.events[1], { version: 2, actor, action: { name: 'comment', body } });
  assert.deepEqual(await readFile(record), original);
});

test('locked append refusal stays terminal after unlocking; only a new record admits a new comment', async t => {
  const f = await fixture(t); await runIssueOperation(f.options('open', join(f.root, 'open.json')));
  await runIssueOperation({ ...f.options('lock', join(f.root, 'lock.json')), number: 1, expectedVersion: 1 });
  const record = join(f.root, 'refused.json'), body = 'Explicit new reply';
  const refused = await command([...flags(f, 'append-comment', record), '--number', '1', '--body', body]).done;
  assert.equal(refused.code, 3, refused.stderr); assert.equal(f.version, 2); assert.equal(f.row.comments, 0);
  const original = await readFile(record);
  await runIssueOperation({ ...f.options('unlock', join(f.root, 'unlock.json')), number: 1, expectedVersion: 2 });
  const recovery = await command(flags(f, 'retry', record)).done;
  assert.equal(recovery.code, 3, recovery.stderr); assert.equal(JSON.parse(recovery.stdout).mutation_submitted, false);
  assert.equal(mutations(f).length, 4); assert.equal(f.row.comments, 0);
  const fresh = await command([...flags(f, 'append-comment', join(f.root, 'fresh.json')), '--number', '1', '--body', body]).done;
  assert.equal(fresh.code, 0, fresh.stderr); assert.equal(f.row.comments, 1); assert.equal(f.version, 4);
  assert.deepEqual(await readFile(record), original);
});

test('append recovery rejects a changed profile or body before HTTP and empty body files before custody', async t => {
  const f = await fixture(t); await runIssueOperation(f.options('open', join(f.root, 'open.json')));
  const record = join(f.root, 'append.json');
  await runIssueOperation({ ...f.options('append-comment', record), number: 1, fields: { body: 'Original reply' } });
  const original = await readFile(record), calls = f.calls.length;
  for (const mutate of [request => { request.action = 'comment'; request.expected_version = 1;
    request.body = 'expected_version=1&body=Original+reply'; },
  request => { request.fields.body = 'Substituted reply'; request.body = 'body=Substituted+reply'; }]) {
    const changed = JSON.parse(original); mutate(changed.receipt.request);
    await writeFile(record, JSON.stringify(changed) + '\n');
    await assert.rejects(runIssueOperation(f.options('retry', record)));
    assert.equal(f.calls.length, calls);
  }
  await writeFile(record, original);
  assert.equal((await runIssueOperation(f.options('status', record))).result.outcome, 'committed');
  const bodyFile = join(f.root, 'empty.txt'), fresh = join(f.root, 'empty.json');
  await writeFile(bodyFile, '', { mode: 0o600 }); const before = f.calls.length;
  const empty = await command([...flags(f, 'append-comment', fresh), '--number', '1', '--body-file', bodyFile]).done;
  assert.equal(empty.code, 2); assert.equal(f.calls.length, before);
  await assert.rejects(readFile(fresh), error => error.code === 'ENOENT');
  assert.equal(f.row.comments, 1); assert.deepEqual(await readFile(record), original);
});

test('fresh mutation syncs exact token-free receipt before HTTP and recovers without a write', async t => {
  const f = await fixture(t), o = f.options();
  f.onMutation = ({ key, body }) => {
    const bytes = readFileSync(o.record), record = JSON.parse(bytes);
    assert.equal(record.receipt.request.key, key); assert.equal(record.receipt.request.body, body);
    assert.ok(!bytes.includes(token));
  };
  const result = await runIssueOperation(o);
  assert.equal(result.state, 'terminal_observed'); assert.equal(result.result.outcome, 'committed');
  assert.equal(Number((await lstat(o.record)).mode) & 0o777, 0o600);
  const status = await runIssueOperation(f.options('status'));
  assert.equal(status.result.outcome, 'committed'); assert.equal(status.mutation_submitted, false);
  const retry = await runIssueOperation(f.options('retry'));
  assert.equal(retry.result.outcome, 'committed'); assert.equal(mutations(f).length, 1);
  assert.ok(f.calls.length > 0);
  for (const call of f.calls) assert.equal(call.userAgent,
    'frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)');
});
test('lost mutation reply retains key; status observes real remote terminal fixture', async t => {
  const f = await fixture(t); f.mode = 'lost-reply';
  await assert.rejects(runIssueOperation(f.options()), e => e.operator_state === 'submitted_unknown');
  const original = await readFile(f.options().record); f.mode = null;
  const result = await runIssueOperation(f.options('retry'));
  assert.equal(result.result.outcome, 'committed'); assert.equal(mutations(f).length, 1);
  assert.deepEqual(await readFile(f.options().record), original); assert.equal(f.version, 1);
});
test('pre-send interruption preserves record; status never sends; explicit retry uses original key/body', async t => {
  const f = await fixture(t);
  await assert.rejects(runIssueOperation({ ...f.options(), onProgress: ({ phase }) => { if (phase === 'receipt_saved') throw Error('interrupt'); } }));
  const original = JSON.parse(await readFile(f.options().record));
  const status = await runIssueOperation(f.options('status'));
  assert.equal(status.state, 'unresolved'); assert.equal(status.absence_proves_non_commit, false); assert.equal(mutations(f).length, 0);
  const result = await runIssueOperation(f.options('retry'));
  assert.equal(result.result.outcome, 'committed'); assert.equal(mutations(f)[0].key, original.receipt.request.key);
  assert.equal(mutations(f)[0].body, original.receipt.request.body);
});
test('new operations require a new record, never overwrite an unresolved one', async t => {
  const f = await fixture(t); await runIssueOperation(f.options());
  const calls = f.calls.length, bytes = await readFile(f.options().record);
  await assert.rejects(runIssueOperation(f.options()), e => e.code === 'operator_record_exists');
  assert.equal(f.calls.length, calls); assert.deepEqual(await readFile(f.options().record), bytes);
});
test('wrong repository, stale version and token rejection stop before recording or submission', async t => {
  const f = await fixture(t);
  f.mode = 'wrong-identity'; await assert.rejects(runIssueOperation(f.options()), e => e.code === 'issue_operator_repository_mismatch');
  f.mode = 'unauthorized'; await assert.rejects(runIssueOperation(f.options()));
  f.mode = null; await assert.rejects(runIssueOperation({ ...f.options('close'), number: 1, expectedVersion: 3, fields: {} }), e => e.code === 'issue_operator_version_moved');
  assert.equal(mutations(f).length, 0); assert.deepEqual(await readdir(f.root), ['token']);
  assert.equal((await runIssueOperation(f.options())).result.outcome, 'committed');
});
test('terminal refusal is not success or an HTTP transport error', async t => {
  const f = await fixture(t); f.mode = 'refuse';
  const result = await runIssueOperation(f.options());
  assert.equal(result.result.outcome, 'refused'); assert.equal(result.state, 'terminal_observed');
  assert.equal((await runIssueOperation(f.options('retry'))).result.outcome, 'refused'); assert.equal(mutations(f).length, 1);
});
test('malformed success is unknown; later status can recover original decision', async t => {
  const f = await fixture(t); f.mode = 'bad-reply';
  await assert.rejects(runIssueOperation(f.options()), e => e.operator_state === 'submitted_unknown');
  f.mode = null; assert.equal((await runIssueOperation(f.options('status'))).result.outcome, 'committed');
});
test('credential, identity and original-body tampering refuse before a recovery HTTP request', async t => {
  const f = await fixture(t); await runIssueOperation(f.options()); const original = await readFile(f.options().record);
  const calls = f.calls.length;
  await writeFile(f.tokenFile, 'cd'.repeat(32)); await assert.rejects(runIssueOperation(f.options('status'))); await writeFile(f.tokenFile, token);
  await assert.rejects(runIssueOperation({ ...f.options('retry'), repository: '55'.repeat(16) }));
  const v = JSON.parse(original); v.receipt.request.fields.body = 'substituted'; await writeFile(f.options().record, JSON.stringify(v) + '\n');
  await assert.rejects(runIssueOperation(f.options('retry'))); assert.equal(f.calls.length, calls);
  await writeFile(f.options().record, original); assert.equal((await runIssueOperation(f.options('status'))).result.outcome, 'committed');
});
test('all issue transitions compose through exact expected versions and existing codec', async t => {
  const f = await fixture(t); await runIssueOperation(f.options());
  for (const [i, operation, fields] of [[1, 'comment', { body: 'next' }], [2, 'edit', { title: 'updated', labels: ['a', 'z'] }],
    [3, 'close', {}], [4, 'reopen', {}], [5, 'edit', { labels: [] }]]) {
    const result = await runIssueOperation({ ...f.options(operation, join(f.root, `request-${i}.json`)), number: 1, expectedVersion: i, fields });
    assert.equal(result.result.outcome, 'committed');
  }
  assert.equal(f.version, 6); assert.equal(f.row.state, 'open'); assert.equal(f.row.title, 'updated'); assert.deepEqual(f.row.labels, []);
  assert.ok(mutations(f).at(-1).body.includes('clear_labels=true'));
});
test('lock and unlock CLI recover their original requests while lifecycle and comments stay independent', async t => {
  const f = await fixture(t); await runIssueOperation(f.options());
  const lockRecord = join(f.root, 'lock.json'); f.mode = 'lost-reply';
  const lost = await command([...flags(f, 'lock', lockRecord), '--number', '1', '--expected-version', '1']).done;
  assert.equal(lost.code, 2); assert.equal(f.version, 2); assert.equal(f.row.locked, true);
  const bytes = await readFile(lockRecord), request = JSON.parse(bytes).receipt.request;
  assert.equal(request.action, 'lock'); assert.deepEqual(request.fields, {}); assert.equal(request.body, 'expected_version=1');
  f.mode = null;
  const recovered = await command(flags(f, 'retry', lockRecord)).done;
  assert.equal(recovered.code, 0, recovered.stderr); assert.equal(mutations(f).length, 2);
  const close = await runIssueOperation({ ...f.options('close', join(f.root, 'close.json')), number: 1, expectedVersion: 2, fields: {} });
  assert.equal(close.result.outcome, 'committed'); assert.equal(f.row.state, 'closed'); assert.equal(f.row.locked, true);
  const blocked = await runIssueOperation({ ...f.options('comment', join(f.root, 'blocked.json')), number: 1,
    expectedVersion: 3, fields: { body: 'Must refuse while locked' } });
  assert.equal(blocked.result.outcome, 'refused'); assert.equal(blocked.result.refusal, 'ProtectedRefTransitionDenied');
  assert.equal(f.version, 3); assert.equal(f.row.comments, 0);
  const unlocked = await command([...flags(f, 'unlock', join(f.root, 'unlock.json')), '--number', '1', '--expected-version', '3']).done;
  assert.equal(unlocked.code, 0, unlocked.stderr); assert.equal(f.row.locked, false); assert.equal(f.row.state, 'closed');
  const comment = await runIssueOperation({ ...f.options('comment', join(f.root, 'comment.json')), number: 1,
    expectedVersion: 4, fields: { body: 'Allowed after unlock' } });
  assert.equal(comment.result.outcome, 'committed'); assert.equal(f.row.comments, 1);
  const count = mutations(f).length;
  assert.equal((await command(flags(f, 'retry', lockRecord)).done).code, 0);
  assert.equal(mutations(f).length, count); assert.equal(f.row.locked, false); assert.deepEqual(await readFile(lockRecord), bytes);
  assert.deepEqual(f.events.map(row => row.action.name), ['open', 'lock', 'close', 'unlock', 'comment']);
});
test('caller mutation cannot replace snapshotted fields or target', async t => {
  const f = await fixture(t), options = f.options();
  options.onProgress = ({ phase }) => { if (phase === 'source_checked') { options.fields.body = 'attacker'; options.href = 'http://remote.invalid/ui/issues/'; } };
  await runIssueOperation(options); assert.equal(f.row.body, 'private draft');
});
test('redirect is refused without forwarding credentials or a mutation', async t => {
  const f = await fixture(t); f.mode = 'redirect'; let rejected;
  await assert.rejects(runIssueOperation(f.options()), error => { rejected = error; return true; });
  assert.equal(f.calls.length, 1, `peer=${f.href} rejection=${rejected.message} cause=${rejected.cause?.message}`);
  assert.equal(mutations(f).length, 0);
});
test('cancellation after remote publication retains original responsibility', async t => {
  const f = await fixture(t), stop = new AbortController(); f.mode = 'wait'; f.onMutation = () => setTimeout(() => stop.abort(), 5);
  await assert.rejects(runIssueOperation({ ...f.options(), signal: stop.signal }), e => e.operator_state === 'submitted_unknown');
  f.mode = null; assert.equal((await runIssueOperation(f.options('status'))).result.outcome, 'committed'); assert.equal(f.version, 1);
});
test('unsafe token file permissions, symlinks and hard links are rejected', async t => {
  const f = await fixture(t); await chmod(f.tokenFile, 0o644); await assert.rejects(runIssueOperation(f.options())); await chmod(f.tokenFile, 0o600);
  const alias = join(f.root, 'alias'); await symlink(f.tokenFile, alias); await assert.rejects(runIssueOperation({ ...f.options(), tokenFile: alias })); await rm(alias);
  await link(f.tokenFile, alias); await assert.rejects(runIssueOperation(f.options())); await rm(alias);
  assert.equal(f.calls.length, 0); assert.equal((await runIssueOperation(f.options())).result.outcome, 'committed');
});
test('cancellation before intake and invalid grammar cause no network effects', async t => {
  const f = await fixture(t), stop = new AbortController(); stop.abort();
  await assert.rejects(runIssueOperation({ ...f.options(), signal: stop.signal }));
  for (const patch of [{ href: 'http://example.com/repo/ui/issues/' }, { href: 'https://user:pass@example.com/repo/ui/issues/' },
    { href: 'https://example.com/repo/ui/issues/?q=1' }, { principal: actor }, { timeoutMs: 0 }, { expectedVersion: 1 }, { number: Number.MAX_SAFE_INTEGER + 1 }]) {
    assert.throws(() => issueOperatorOptions({ ...f.options(), ...patch }));
  }
  assert.throws(() => issueArguments([...flags(f, 'retry'), '--body', 'replacement']));
  assert.throws(() => issueArguments([...flags(f, 'status'), '--token', token])); assert.equal(f.calls.length, 0);
});
test('lock CLI requires exact versions and rejects payload fields before network effects', async t => {
  const f = await fixture(t);
  for (const operation of ['lock', 'unlock']) {
    const args = [...flags(f, operation), '--number', '1', '--expected-version', '2'];
    const parsed = issueArguments(args);
    assert.equal(parsed.options.operation, operation); assert.equal(parsed.options.expectedVersion, 2);
    assert.deepEqual(parsed.options.fields, {});
    for (const extra of [['--body', 'reason'], ['--title', 'x'], ['--label', 'bug'],
      ['--assignee', actor], ['--locked', 'true'], ['--expected-version', '3']]) {
      assert.throws(() => issueArguments([...args, ...extra]));
    }
    assert.throws(() => issueArguments([...flags(f, operation), '--number', '1']));
    assert.throws(() => issueArguments([...flags(f, operation), '--number', '1', '--expected-version', '0']));
  }
  assert.equal(f.calls.length, 0);
});
test('assignment CLI validates bounded canonical IDs before files or network effects', async t => {
  const f = await fixture(t), a = '41'.repeat(16), b = '52'.repeat(16);
  for (const operation of ['assign', 'unassign']) {
    const args = [...flags(f, operation), '--number', '1', '--expected-version', '2'];
    const parsed = issueArguments([...args, '--assignee', b, '--assignee', a]);
    assert.deepEqual(parsed.options.fields, { assignees: [a, b] });
    assert.equal(parsed.bodyFile, null);
    for (const extra of [[], ['--assignee', a, '--assignee', a], ['--assignee', 'AA'.repeat(16)],
      ['--assignee', 'unknown'], ['--assignee', a, '--title', 'replacement'], ['--assignee', a, '--body-file', f.tokenFile],
      ['--assignee', a, '--label', 'bug'], ['--assignee', a, '--principal', actor]]) {
      assert.throws(() => issueArguments([...args, ...extra]));
    }
    const ids = Array.from({ length: 17 }, (_, i) => i.toString(16).padStart(32, '0'));
    assert.equal(issueArguments([...args, ...ids.slice(0, 16).flatMap(id => ['--assignee', id])]).options.fields.assignees.length, 16);
    assert.throws(() => issueArguments([...args, ...ids.flatMap(id => ['--assignee', id])]));
    assert.throws(() => issueArguments([...flags(f, operation), '--number', '1', '--expected-version', '0', '--assignee', a]));
  }
  for (const operation of ['edit', 'comment', 'close', 'reopen', 'status', 'retry']) {
    assert.throws(() => issueArguments([...flags(f, operation), '--number', '1', '--expected-version', '2', '--assignee', a]));
  }
  for (const operation of ['list', 'show', 'search']) {
    assert.throws(() => issueArguments([...flags(f, operation).slice(0, -2), '--assignee', a]));
  }
  assert.equal(f.calls.length, 0); assert.deepEqual(await readdir(f.root), ['token']);
});
test('additive-assignee CLI validates the bounded set without a predecessor or unrelated fields', async t => {
  const f = await fixture(t), a = '41'.repeat(16), b = '52'.repeat(16);
  const args = [...flags(f, 'add-assignees'), '--number', '1'];
  const parsed = issueArguments([...args, '--assignee', b, '--assignee', a]);
  assert.equal(parsed.options.operation, 'add-assignees');
  assert.equal(parsed.options.expectedVersion, null);
  assert.deepEqual(parsed.options.fields, { assignees: [a, b] });
  for (const expectedVersion of [undefined, null]) {
    assert.equal(issueOperatorOptions({ ...f.options('add-assignees'), number: 1,
      expectedVersion, fields: { assignees: [a] } }).expectedVersion, null);
  }
  for (const expectedVersion of [0, 1, '1', false]) {
    assert.throws(() => issueOperatorOptions({ ...f.options('add-assignees'), number: 1,
      expectedVersion, fields: { assignees: [a] } }),
    e => e.code === 'issue_operator_add_assignees_has_no_version');
  }
  for (const extra of [[], ['--assignee', ''], ['--assignee', a, '--assignee', a],
    ['--assignee', 'AA'.repeat(16)], ['--assignee', a, '--expected-version', '1'],
    ['--assignee', a, '--label', 'bug'], ['--assignee', a, '--clear-labels'],
    ['--assignee', a, '--title', 'replacement'], ['--assignee', a, '--body-file', f.tokenFile]]) {
    assert.throws(() => issueArguments([...args, ...extra]));
  }
  const ids = Array.from({ length: 17 }, (_, i) => (i + 1).toString(16).padStart(32, '0'));
  assert.equal(issueArguments([...args, ...ids.slice(0, 16).flatMap(id => ['--assignee', id])]).options.fields.assignees.length, 16);
  assert.throws(() => issueArguments([...args, ...ids.flatMap(id => ['--assignee', id])]));
  assert.equal(f.calls.length, 0);
  assert.deepEqual(await readdir(f.root), ['token']);
});
test('additive-assignee operator refuses a missing issue before recording, then permits the existing twin', async t => {
  const f = await fixture(t), a = '41'.repeat(16);
  const options = { ...f.options('add-assignees'), number: 1, fields: { assignees: [a] } };
  await assert.rejects(runIssueOperation(options), e => e.code === 'issue_operator_version_moved' && e.operator_state === 'not_submitted');
  assert.equal(mutations(f).length, 0);
  assert.deepEqual(await readdir(f.root), ['token']);
  await runIssueOperation(f.options('open', join(f.root, 'open.json')));
  const result = await runIssueOperation(options);
  assert.equal(result.result.outcome, 'committed');
  assert.deepEqual(f.row.assignees, [a]);
  assert.equal(f.version, 2);
});
test('additive-assignee retry preserves the original delta after an intervening strict assignment', async t => {
  const f = await fixture(t), a = '41'.repeat(16), b = '52'.repeat(16), c = '63'.repeat(16);
  await runIssueOperation(f.options('open', join(f.root, 'open.json')));
  const record = join(f.root, 'add.json');
  await assert.rejects(runIssueOperation({ ...f.options('add-assignees', record), number: 1,
    fields: { assignees: [b, a] }, onProgress: ({ phase }) => {
      if (phase === 'receipt_saved') throw Error('interrupted before send');
    } }), e => e.operator_state === 'recorded_unknown');
  const original = await readFile(record), saved = JSON.parse(original).receipt.request;
  assert.equal(saved.action, 'add-assignees'); assert.equal(saved.expected_version, null);
  assert.deepEqual(saved.fields, { assignees: [a, b] });
  assert.equal(saved.body, `assignee=${a}&assignee=${b}`);
  await runIssueOperation({ ...f.options('assign', join(f.root, 'strict.json')), number: 1,
    expectedVersion: 1, fields: { assignees: [c] } });
  const result = await runIssueOperation(f.options('retry', record));
  assert.equal(result.result.outcome, 'committed'); assert.equal(result.mutation_submitted, true);
  assert.equal(mutations(f).at(-1).key, saved.key); assert.equal(mutations(f).at(-1).body, saved.body);
  assert.deepEqual(f.row.assignees, [a, b, c]); assert.equal(f.version, 3);
  assert.equal(f.row.title, 'Real request'); assert.equal(f.row.body, 'private draft');
  assert.deepEqual(await readFile(record), original);
});
test('additive-assignee CLI recovers a lost reply without undoing later removal on a locked closed issue', async t => {
  const f = await fixture(t), a = '41'.repeat(16), b = '52'.repeat(16);
  await runIssueOperation(f.options('open', join(f.root, 'open.json')));
  await runIssueOperation({ ...f.options('close', join(f.root, 'close.json')), number: 1, expectedVersion: 1 });
  await runIssueOperation({ ...f.options('lock', join(f.root, 'lock.json')), number: 1, expectedVersion: 2 });
  await runIssueOperation({ ...f.options('assign', join(f.root, 'existing.json')), number: 1,
    expectedVersion: 3, fields: { assignees: [a] } });
  const record = join(f.root, 'add.json'); f.mode = 'lost-reply';
  const lost = await command([...flags(f, 'add-assignees', record), '--number', '1',
    '--assignee', b, '--assignee', a]).done;
  assert.equal(lost.code, 2); assert.equal(f.version, 5); assert.deepEqual(f.row.assignees, [a, b]);
  const original = await readFile(record), saved = JSON.parse(original).receipt.request;
  assert.equal(saved.expected_version, null); assert.equal(saved.body, `assignee=${a}&assignee=${b}`);
  assert.equal(mutations(f).at(-1).key, saved.key); assert.ok(!original.includes(token));
  f.mode = null;
  const recovered = await command(flags(f, 'status', record)).done;
  assert.equal(recovered.code, 0, recovered.stderr); assert.equal(mutations(f).length, 5);
  const removed = await command([...flags(f, 'unassign', join(f.root, 'remove.json')), '--number', '1',
    '--expected-version', '5', '--assignee', b]).done;
  assert.equal(removed.code, 0, removed.stderr); assert.deepEqual(f.row.assignees, [a]);
  const retried = await command(flags(f, 'retry', record)).done;
  assert.equal(retried.code, 0, retried.stderr); assert.equal(JSON.parse(retried.stdout).mutation_submitted, false);
  assert.equal(mutations(f).length, 6); assert.equal(f.version, 6); assert.deepEqual(f.row.assignees, [a]);
  assert.equal(f.row.state, 'closed'); assert.equal(f.row.locked, true);
  assert.deepEqual(f.events[4].action, { name: 'assign', assignees: [a, b] });
  assert.deepEqual(await readFile(record), original);
});
test('additive-label CLI validates a bounded set without accepting a predecessor or replacement fields', async t => {
  const f = await fixture(t), args = [...flags(f, 'add-labels'), '--number', '1'];
  const parsed = issueArguments([...args, '--label', 'zeta', '--label', 'alpha']);
  assert.equal(parsed.options.operation, 'add-labels');
  assert.equal(parsed.options.expectedVersion, null);
  assert.deepEqual(parsed.options.fields, { labels: ['alpha', 'zeta'] });
  assert.equal(parsed.bodyFile, null);
  for (const expectedVersion of [undefined, null]) {
    assert.equal(issueOperatorOptions({ ...f.options('add-labels'), number: 1,
      expectedVersion, fields: { labels: ['triage'] } }).expectedVersion, null);
  }
  for (const expectedVersion of [0, 1, '1', false]) {
    assert.throws(() => issueOperatorOptions({ ...f.options('add-labels'), number: 1,
      expectedVersion, fields: { labels: ['triage'] } }),
    e => e.code === 'issue_operator_add_labels_has_no_version');
  }
  for (const extra of [[], ['--label', ''], ['--label', 'same', '--label', 'same'],
    ['--clear-labels'], ['--label', 'triage', '--expected-version', '0'],
    ['--label', 'triage', '--expected-version', '1'], ['--label', 'triage', '--title', 'replacement'],
    ['--label', 'triage', '--body-file', f.tokenFile], ['--label', 'triage', '--assignee', actor],
    ['--label', 'triage', '--principal', actor]]) {
    assert.throws(() => issueArguments([...args, ...extra]));
  }
  const labels = Array.from({ length: 33 }, (_, i) => `label-${String(i).padStart(2, '0')}`);
  assert.equal(issueArguments([...args, ...labels.slice(0, 32).flatMap(label => ['--label', label])]).options.fields.labels.length, 32);
  assert.throws(() => issueArguments([...args, ...labels.flatMap(label => ['--label', label])]));
  assert.equal(f.calls.length, 0);
  assert.deepEqual(await readdir(f.root), ['token']);
});
test('additive-label operator refuses an absent issue before recording or mutation', async t => {
  const f = await fixture(t), o = { ...f.options('add-labels'), number: 1, fields: { labels: ['triage'] } };
  await assert.rejects(runIssueOperation(o), e => e.code === 'issue_operator_version_moved' && e.operator_state === 'not_submitted');
  assert.equal(mutations(f).length, 0);
  assert.deepEqual(await readdir(f.root), ['token']);
  await runIssueOperation(f.options('open', join(f.root, 'open.json')));
  const result = await runIssueOperation(o);
  assert.equal(result.result.outcome, 'committed');
  assert.deepEqual(f.row.labels, ['triage']);
  assert.equal(f.version, 2);
});
test('additive-label operator retries the original staged set after intervening strict edits', async t => {
  const f = await fixture(t);
  await runIssueOperation(f.options('open', join(f.root, 'open.json')));
  const record = join(f.root, 'labels.json');
  await assert.rejects(runIssueOperation({ ...f.options('add-labels', record), number: 1,
    fields: { labels: ['zeta', 'alpha'] }, onProgress: ({ phase }) => {
      if (phase === 'receipt_saved') throw Error('interrupted before send');
    } }), e => e.operator_state === 'recorded_unknown');
  const original = await readFile(record), saved = JSON.parse(original).receipt.request;
  assert.equal(saved.action, 'add-labels');
  assert.equal(saved.expected_version, null);
  assert.deepEqual(saved.fields, { labels: ['alpha', 'zeta'] });
  assert.equal(saved.body, 'label=alpha&label=zeta');
  assert.equal(mutations(f).length, 1);
  await runIssueOperation({ ...f.options('edit', join(f.root, 'intervening.json')), number: 1,
    expectedVersion: 1, fields: { title: 'Intervening title', labels: ['replacement'] } });
  const result = await runIssueOperation(f.options('retry', record));
  assert.equal(result.result.outcome, 'committed');
  assert.equal(result.mutation_submitted, true);
  assert.equal(mutations(f).at(-1).key, saved.key);
  assert.equal(mutations(f).at(-1).body, saved.body);
  assert.deepEqual(f.row.labels, ['alpha', 'replacement', 'zeta']);
  assert.equal(f.row.title, 'Intervening title');
  assert.equal(f.row.body, 'private draft');
  assert.equal(f.version, 3);
  assert.deepEqual(await readFile(record), original);
});
test('additive-label CLI preserves exact recovery across a lost reply and later strict removal', async t => {
  const f = await fixture(t);
  await runIssueOperation({ ...f.options('open', join(f.root, 'open.json')),
    fields: { title: 'Keep title', body: 'Keep body', labels: ['existing'] } });
  await runIssueOperation({ ...f.options('close', join(f.root, 'close.json')),
    number: 1, expectedVersion: 1, fields: {} });
  await runIssueOperation({ ...f.options('lock', join(f.root, 'lock.json')),
    number: 1, expectedVersion: 2, fields: {} });
  const record = join(f.root, 'labels.json');
  f.mode = 'lost-reply';
  const lost = await command([...flags(f, 'add-labels', record), '--number', '1',
    '--label', 'zeta', '--label', 'alpha']).done;
  assert.equal(lost.code, 2);
  assert.equal(f.version, 4);
  assert.deepEqual(f.row.labels, ['alpha', 'existing', 'zeta']);
  assert.equal(f.row.title, 'Keep title'); assert.equal(f.row.body, 'Keep body');
  assert.equal(f.row.state, 'closed'); assert.equal(f.row.locked, true);
  const original = await readFile(record), saved = JSON.parse(original).receipt.request;
  assert.equal(saved.action, 'add-labels'); assert.equal(saved.expected_version, null);
  assert.equal(saved.body, 'label=alpha&label=zeta');
  assert.deepEqual(saved.fields, { labels: ['alpha', 'zeta'] });
  assert.equal(mutations(f).at(-1).body, saved.body);
  assert.equal(mutations(f).at(-1).key, saved.key);
  assert.ok(!original.includes(token));
  f.mode = null;
  const recovered = await command(flags(f, 'status', record)).done;
  assert.equal(recovered.code, 0, recovered.stderr);
  assert.equal(JSON.parse(recovered.stdout).result.outcome, 'committed');
  assert.equal(mutations(f).length, 4);
  const removal = await command([...flags(f, 'edit', join(f.root, 'remove.json')), '--number', '1',
    '--expected-version', '4', '--label', 'existing']).done;
  assert.equal(removal.code, 0, removal.stderr);
  assert.equal(f.version, 5); assert.deepEqual(f.row.labels, ['existing']);
  const retried = await command(flags(f, 'retry', record)).done;
  assert.equal(retried.code, 0, retried.stderr);
  assert.equal(JSON.parse(retried.stdout).mutation_submitted, false);
  assert.equal(mutations(f).length, 5);
  assert.equal(f.version, 5); assert.deepEqual(f.row.labels, ['existing']);
  assert.equal(f.row.state, 'closed'); assert.equal(f.row.locked, true);
  assert.deepEqual(await readFile(record), original);
  assert.deepEqual(f.events[3].action, { name: 'add-labels', labels: ['alpha', 'zeta'] });
});
test('assignment and removal CLI preserve canonical receipts and recover lost replies', async t => {
  const f = await fixture(t), a = '41'.repeat(16), b = '52'.repeat(16);
  await runIssueOperation(f.options());
  const assigned = join(f.root, 'assign.json'), removed = join(f.root, 'unassign.json');
  f.mode = 'lost-reply';
  const lost = await command([...flags(f, 'assign', assigned), '--number', '1', '--expected-version', '1',
    '--assignee', b, '--assignee', a]).done;
  assert.equal(lost.code, 2); assert.equal(f.version, 2); assert.deepEqual(f.row.assignees, [a, b]);
  const original = await readFile(assigned), request = JSON.parse(original).receipt.request;
  assert.deepEqual(request.fields, { assignees: [a, b] });
  assert.equal(request.body, `expected_version=1&assignee=${a}&assignee=${b}`);
  assert.equal(mutations(f)[1].body, request.body); assert.equal(mutations(f)[1].key, request.key);
  f.mode = null;
  const recovered = await command(flags(f, 'status', assigned)).done;
  assert.equal(recovered.code, 0, recovered.stderr); assert.equal(mutations(f).length, 2);
  const unassigned = await command([...flags(f, 'unassign', removed), '--number', '1', '--expected-version', '2', '--assignee', a]).done;
  assert.equal(unassigned.code, 0, unassigned.stderr); assert.equal(f.version, 3); assert.deepEqual(f.row.assignees, [b]);
  assert.deepEqual(f.events[2].action, { name: 'unassign', assignees: [a] });
  const oldRetry = await command(flags(f, 'retry', assigned)).done;
  assert.equal(oldRetry.code, 0, oldRetry.stderr); assert.equal(mutations(f).length, 3);
  assert.equal(f.version, 3); assert.deepEqual(f.row.assignees, [b]);
  assert.deepEqual(await readFile(assigned), original);
});
test('CLI loads private body files, sends once and can recover in a separate process', async t => {
  const f = await fixture(t), body = join(f.root, 'draft'); await writeFile(body, 'CLI private body\n', { mode: 0o600 });
  const first = await command([...flags(f, 'open'), '--number', '1', '--expected-version', '0', '--title', 'CLI title', '--body-file', body]).done;
  assert.equal(first.code, 0, first.stderr); assert.equal(JSON.parse(first.stdout).result.outcome, 'committed');
  assert.equal(f.row.body, 'CLI private body\n'); assert.ok(!first.stdout.includes(token));
  const next = await command(flags(f, 'status')).done; assert.equal(next.code, 0, next.stderr); assert.equal(mutations(f).length, 1);
});
test('actual SIGKILL after server sees mutation leaves a usable synchronized receipt', async t => {
  const f = await fixture(t); f.mode = 'wait';
  const running = command([...flags(f, 'open'), '--number', '1', '--expected-version', '0', '--title', 'kill fixture']);
  f.onMutation = () => running.child.kill('SIGKILL');
  await running.done; assert.equal(f.version, 1); f.mode = null;
  const outcome = await command(flags(f, 'retry')).done;
  assert.equal(outcome.code, 0, outcome.stderr); assert.equal(mutations(f).length, 1);
});
test('record corruption after durable preparation refuses without submission', async t => {
  const f = await fixture(t);
  await assert.rejects(runIssueOperation({ ...f.options(), onProgress: ({ phase }) => {
    if (phase === 'receipt_saved') { const fs = process.getBuiltinModule('fs'); fs.writeFileSync(f.options().record, 'damaged'); }
  } }), e => e.code === 'issue_operator_record_changed'); assert.equal(mutations(f).length, 0);
});
test('operator JSON escapes terminal controls without changing parsed data', () => {
  const value = { body: 'x\u001b\u0085\u202e\n' }, text = operatorJson(value);
  assert.deepEqual(JSON.parse(text), value); assert.ok(!text.includes('\u0085')); assert.ok(!text.includes('\u202e'));
});
test('empty private body file can clear an existing issue body', async t => {
  const f = await fixture(t); await runIssueOperation(f.options());
  const body = join(f.root, 'empty'); await writeFile(body, '', { mode: 0o600 });
  const result = await command([...flags(f, 'edit', join(f.root, 'edit.json')), '--number', '1', '--expected-version', '1', '--body-file', body]).done;
  assert.equal(result.code, 0, result.stderr); assert.equal(f.row.body, '');
});
test('unresumable oversized receipt refuses before network mutation', async t => {
  const f = await fixture(t);
  await assert.rejects(runIssueOperation({ ...f.options(), fields: { title: 'large', body: '\x01'.repeat(65536) } }), e => e.code === 'issue_operator_receipt_limit');
  assert.equal(mutations(f).length, 0); assert.deepEqual(await readdir(f.root), ['token']);
});
async function measureSyncBudget(root) {
  const probePath = join(root, '.sync-budget-probe');
  const started = performance.now();
  const handle = await open(probePath, 'wx', 0o600);
  const dir = await open(root, 'r');
  try {
    await handle.writeFile(Buffer.from('{}\n'));
    await handle.sync();
    await dir.sync();
  } finally {
    await handle.close();
    await dir.close();
    await rm(probePath, { force: true });
  }
  const probeMs = performance.now() - started;
  return Math.min(2000, Math.max(250, Math.ceil(probeMs * 8) + 200));
}

async function trackBarriers(probeFile, fn) {
  const probe = await open(probeFile, 'r');
  const prototype = Object.getPrototypeOf(probe), originalSync = prototype.sync;
  await probe.close();
  const counts = { file: 0, directory: 0 };
  prototype.sync = async function () {
    const stat = await this.stat();
    const result = await originalSync.call(this);
    if (stat.isFile()) counts.file++;
    else if (stat.isDirectory()) counts.directory++;
    return result;
  };
  try { return await fn(counts); }
  finally { prototype.sync = originalSync; }
}

function assertRedacted(text, secrets) {
  for (const secret of secrets) assert.equal(text.includes(secret), false, 'diagnostic leaked private secret');
}

test('one operation deadline bounds stalled response and retains uncertainty', async t => {
  const f = await fixture(t);
  const record = f.options().record;
  const budgetMs = await measureSyncBudget(f.root);
  const phases = [];
  let peerObserved = null;
  f.mode = 'wait';
  const started = performance.now();
  const summary = await trackBarriers(f.tokenFile, async barriers => {
    f.onMutation = ({ key, body }) => {
      const bytes = readFileSync(record);
      const saved = JSON.parse(bytes).receipt.request;
      peerObserved = {
        arrival_ms: Math.round(performance.now() - started),
        sent_bodies: mutations(f).length,
        key_matches_saved: saved.key === key,
        body_matches_saved: saved.body === body,
        barriers_at_arrival: { ...barriers },
      };
    };
    let rejected = null;
    await assert.rejects(
      runIssueOperation({
        ...f.options(),
        timeoutMs: budgetMs,
        onProgress: event => { phases.push(event); },
      }),
      e => {
        rejected = e;
        const diag = JSON.stringify({
          node: process.version, budget_ms: budgetMs,
          elapsed_ms: Math.round(performance.now() - started),
          phases, barriers, peerObserved,
          attempted_requests: f.calls.length, sent_bodies: mutations(f).length,
          code: e?.code ?? null, operator_state: e?.operator_state ?? null,
          outcome_unknown: Boolean(e?.outcomeUnknown),
          record_sha256: e?.record_sha256 ?? null,
        });
        assertRedacted(diag, [token, 'private draft']);
        assert.ok(peerObserved !== null, `peer never observed mutation before deadline: ${diag}`);
        assert.equal(peerObserved.sent_bodies, 1, `expected strictly 1 sent body: ${diag}`);
        assert.equal(e.operator_state, 'submitted_unknown', `unexpected phase at deadline: ${diag}`);
        return e.operator_state === 'submitted_unknown';
      },
    );
    return { rejected, barriers, elapsedMs: Math.round(performance.now() - started) };
  });
  const savedBytes = await readFile(record);
  const expectedSha256 = createHash('sha256').update(savedBytes).digest('hex');
  assert.equal(savedBytes.includes(token), false);
  assert.deepEqual(phases.map(p => p.phase), ['source_checked', 'receipt_saved', 'receipt_synchronized']);
  assert.deepEqual(phases.map(p => p.state), ['not_submitted', 'recorded_unknown', 'recorded_unknown']);
  for (let i = 1; i < phases.length; i++) assert.ok(phases[i].elapsed_ms >= phases[i - 1].elapsed_ms);
  assert.ok(summary.barriers.file >= 2 && summary.barriers.directory >= 2);
  assert.ok(peerObserved.barriers_at_arrival.file >= 2 && peerObserved.barriers_at_arrival.directory >= 2);
  assert.equal(peerObserved.key_matches_saved, true);
  assert.equal(peerObserved.body_matches_saved, true);
  assert.equal(summary.rejected.code, 'issue_operator_cancelled_or_deadline');
  assert.equal(summary.rejected.outcomeUnknown, true);
  assert.equal(summary.rejected.record, record);
  assert.equal(summary.rejected.record_sha256, expectedSha256);
  assert.ok(summary.elapsedMs >= budgetMs - 20, `deadline fired too early: ${summary.elapsedMs}ms < ${budgetMs}ms`);
  assert.equal(mutations(f).length, 1);
  // Explicitly deny blind retry at the unresolved record path.
  const callsBeforeBlind = f.calls.length;
  await assert.rejects(runIssueOperation(f.options('open', record)), e => e.code === 'operator_record_exists');
  assert.equal(f.calls.length, callsBeforeBlind);
  assert.equal(mutations(f).length, 1);
  // Recover the original key with status after restart; require one committed issue.
  f.mode = null;
  const recovered = await command(flags(f, 'status', record)).done;
  assert.equal(recovered.code, 0, recovered.stderr);
  assertRedacted(recovered.stdout + recovered.stderr, [token]);
  const parsed = JSON.parse(recovered.stdout);
  assert.equal(parsed.state, 'terminal_observed');
  assert.equal(parsed.result.outcome, 'committed');
  assert.equal(parsed.mutation_submitted, false);
  assert.equal(parsed.absence_proves_non_commit, false);
  assert.equal(parsed.record_sha256, expectedSha256);
  assert.equal(mutations(f).length, 1);
  assert.equal(f.version, 1);
  assert.deepEqual(await readFile(record), savedBytes);
});

test('deadline before save refuses with not_submitted, zero sent bodies and no saved record', async t => {
  const f = await fixture(t);
  const phases = [];
  const started = performance.now();
  await assert.rejects(
    runIssueOperation({
      ...f.options(),
      timeoutMs: 250,
      onProgress: async event => {
        phases.push(event);
        if (event.phase === 'source_checked') await delay(280);
      },
    }),
    e => e.code === 'issue_operator_cancelled_or_deadline' && e.operator_state === 'not_submitted' && e.record_sha256 === null,
  );
  assert.ok(performance.now() - started >= 230);
  assert.deepEqual(phases.map(p => p.phase), ['source_checked']);
  assert.deepEqual(phases.map(p => p.state), ['not_submitted']);
  assert.equal(mutations(f).length, 0);
  assert.deepEqual(await readdir(f.root), ['token']);
  // Also prove a stalled preflight read expires cleanly in not_submitted before save.
  f.mode = 'wait-read';
  await assert.rejects(
    runIssueOperation({ ...f.options(), timeoutMs: 80 }),
    e => e.code === 'issue_operator_cancelled_or_deadline' && e.operator_state === 'not_submitted' && e.record_sha256 === null,
  );
  assert.equal(mutations(f).length, 0);
  assert.deepEqual(await readdir(f.root), ['token']);
  // Permitted twin on the same path succeeds once the peer responds.
  f.mode = null;
  const committed = await runIssueOperation(f.options());
  assert.equal(committed.state, 'terminal_observed');
  assert.equal(committed.result.outcome, 'committed');
  assert.equal(f.version, 1);
  assert.equal(mutations(f).length, 1);
});

test('deadline after save and before send retains recorded_unknown, denies blind retry and recovers via explicit retry', async t => {
  const f = await fixture(t);
  const record = f.options().record;
  const budgetMs = await measureSyncBudget(f.root);
  const phases = [];
  const { rejected, barriers } = await trackBarriers(f.tokenFile, async counts => {
    let err = null;
    await assert.rejects(
      runIssueOperation({
        ...f.options(),
        timeoutMs: budgetMs,
        onProgress: async event => {
          phases.push(event);
          if (event.phase === 'receipt_saved') await delay(budgetMs + 40);
        },
      }),
      e => { err = e; return e.code === 'issue_operator_cancelled_or_deadline' && e.operator_state === 'recorded_unknown'; },
    );
    return { rejected: err, barriers: { ...counts } };
  });
  const savedBytes = await readFile(record);
  const expectedSha256 = createHash('sha256').update(savedBytes).digest('hex');
  assert.deepEqual(phases.map(p => p.phase), ['source_checked', 'receipt_saved']);
  assert.deepEqual(phases.map(p => p.state), ['not_submitted', 'recorded_unknown']);
  assert.ok(barriers.file >= 1 && barriers.directory >= 1);
  assert.equal(rejected.record, record);
  assert.equal(rejected.record_sha256, expectedSha256);
  assert.equal(mutations(f).length, 0);
  assert.equal(f.version, 0);
  // Explicitly deny blind fresh open on the saved record path.
  const callsBeforeBlind = f.calls.length;
  await assert.rejects(runIssueOperation(f.options('open', record)), e => e.code === 'operator_record_exists');
  assert.equal(f.calls.length, callsBeforeBlind);
  assert.equal(mutations(f).length, 0);
  // Read-only status observes unresolved without submitting.
  const status = await runIssueOperation(f.options('status', record));
  assert.equal(status.state, 'unresolved');
  assert.equal(status.mutation_submitted, false);
  assert.equal(status.absence_proves_non_commit, false);
  assert.equal(mutations(f).length, 0);
  // Explicit fresh-process retry submits the exact original key once and commits.
  const retried = await command(flags(f, 'retry', record)).done;
  assert.equal(retried.code, 0, retried.stderr);
  assertRedacted(retried.stdout + retried.stderr, [token]);
  const parsed = JSON.parse(retried.stdout);
  assert.equal(parsed.state, 'terminal_observed');
  assert.equal(parsed.result.outcome, 'committed');
  assert.equal(parsed.mutation_submitted, true);
  assert.equal(mutations(f).length, 1);
  assert.equal(f.version, 1);
  const originalRequest = JSON.parse(savedBytes).receipt.request;
  assert.equal(mutations(f)[0].key, originalRequest.key);
  assert.equal(mutations(f)[0].body, originalRequest.body);
  assert.deepEqual(await readFile(record), savedBytes);
});

test('monotone state and terminal-decision versus abort race preserve canonical outcomes', async t => {
  // Side 1: Late abort arriving after the response body is delivered must NOT downgrade terminal_observed.
  for (const mode of [null, 'refuse']) {
    const f = await fixture(t);
    f.mode = mode;
    const stop = new AbortController();
    const phases = [];
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => {
      const response = await originalFetch(url, init);
      if (init?.method === 'POST' && String(url).endsWith('/open')) {
        const body = new Uint8Array(await response.arrayBuffer());
        const stream = new ReadableStream({
          start(controller) {
            controller.enqueue(body);
            controller.close();
            // Signal aborts immediately after canonical reply bytes are buffered.
            stop.abort();
          },
        });
        return new Response(stream, { status: response.status, headers: response.headers });
      }
      return response;
    };
    let result;
    try {
      result = await runIssueOperation({
        ...f.options(),
        signal: stop.signal,
        onProgress: event => { phases.push(event); },
      });
    } finally { globalThis.fetch = originalFetch; }
    assert.equal(stop.signal.aborted, true);
    assert.equal(result.state, 'terminal_observed');
    assert.equal(result.result.outcome, mode === 'refuse' ? 'refused' : 'committed');
    assert.equal(result.mutation_submitted, true);
    assert.deepEqual(phases.map(p => p.phase), ['source_checked', 'receipt_saved', 'receipt_synchronized']);
    assert.deepEqual(phases.map(p => p.state), ['not_submitted', 'recorded_unknown', 'recorded_unknown']);
    assert.equal(mutations(f).length, 1);
    // Recovery terminal decision also wins over late abort.
    const recoveryStop = new AbortController();
    globalThis.fetch = async (url, init) => {
      const response = await originalFetch(url, init);
      if (String(url).endsWith('/outcomes')) {
        const body = new Uint8Array(await response.arrayBuffer());
        const stream = new ReadableStream({
          start(controller) { controller.enqueue(body); controller.close(); recoveryStop.abort(); },
        });
        return new Response(stream, { status: response.status, headers: response.headers });
      }
      return response;
    };
    let recovered;
    try {
      recovered = await runIssueOperation({ ...f.options('status'), signal: recoveryStop.signal });
    } finally { globalThis.fetch = originalFetch; }
    assert.equal(recoveryStop.signal.aborted, true);
    assert.equal(recovered.state, 'terminal_observed');
    assert.equal(recovered.result.outcome, mode === 'refuse' ? 'refused' : 'committed');
    assert.equal(recovered.mutation_submitted, false);
    assert.equal(mutations(f).length, 1);
  }
  // Side 2: Abort after peer receives mutation and before terminal parse retains submitted_unknown.
  const f = await fixture(t), stop = new AbortController();
  f.mode = 'wait';
  f.onMutation = () => { stop.abort(); };
  await assert.rejects(
    runIssueOperation({ ...f.options(), signal: stop.signal }),
    e => e.code === 'issue_operator_cancelled_or_deadline' && e.operator_state === 'submitted_unknown' && e.outcomeUnknown === true && typeof e.record_sha256 === 'string',
  );
  assert.equal(mutations(f).length, 1);
  f.mode = null;
  const settled = await runIssueOperation(f.options('status'));
  assert.equal(settled.state, 'terminal_observed');
  assert.equal(settled.result.outcome, 'committed');
  assert.equal(settled.mutation_submitted, false);
  assert.equal(mutations(f).length, 1);
});

test('unexpected and non-extensible rejections still record precise failure state and digest', async t => {
  // 1. Frozen Error before save -> not_submitted, null digest, no saved file.
  const f1 = await fixture(t);
  await assert.rejects(
    runIssueOperation({
      ...f1.options(),
      onProgress: ({ phase }) => { if (phase === 'source_checked') throw Object.freeze(new Error('frozen pre-save')); },
    }),
    e => e.code === 'issue_operator_failed' && e.operator_state === 'not_submitted' && e.record === f1.options().record && e.record_sha256 === null,
  );
  assert.equal(mutations(f1).length, 0);
  assert.deepEqual(await readdir(f1.root), ['token']);
  // 2. Primitive non-Error throw after save -> recorded_unknown, exact digest, recoverable via retry.
  const f2 = await fixture(t);
  let err2 = null;
  await assert.rejects(
    runIssueOperation({
      ...f2.options(),
      onProgress: ({ phase }) => { if (phase === 'receipt_saved') throw 'unexpected-string-failure'; },
    }),
    e => { err2 = e; return e.code === 'issue_operator_failed' && e.operator_state === 'recorded_unknown'; },
  );
  const saved2 = await readFile(f2.options().record);
  assert.equal(err2.record, f2.options().record);
  assert.equal(err2.record_sha256, createHash('sha256').update(saved2).digest('hex'));
  assert.equal(mutations(f2).length, 0);
  assert.equal((await runIssueOperation(f2.options('retry'))).result.outcome, 'committed');
  assert.equal(mutations(f2).length, 1);
  // 3. Frozen Error with HTTP status after peer received 1 body -> submitted_unknown, status 503, exact digest.
  const f3 = await fixture(t);
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const response = await originalFetch(url, init);
    if (init?.method === 'POST' && String(url).endsWith('/open')) {
      throw Object.freeze(Object.assign(new Error('frozen transport fault'), { status: 503 }));
    }
    return response;
  };
  let err3 = null;
  try {
    await assert.rejects(
      runIssueOperation(f3.options()),
      e => { err3 = e; return e.operator_state === 'submitted_unknown' && e.status === 503; },
    );
  } finally { globalThis.fetch = originalFetch; }
  const saved3 = await readFile(f3.options().record);
  assert.equal(err3.code, 'issue_operator_failed');
  assert.equal(err3.record, f3.options().record);
  assert.equal(err3.record_sha256, createHash('sha256').update(saved3).digest('hex'));
  assert.equal(err3.outcomeUnknown, true);
  assert.equal(mutations(f3).length, 1);
  await assert.rejects(runIssueOperation(f3.options('open')), e => e.code === 'operator_record_exists');
  const recovered3 = await runIssueOperation(f3.options('status'));
  assert.equal(recovered3.state, 'terminal_observed');
  assert.equal(recovered3.result.outcome, 'committed');
  assert.equal(recovered3.mutation_submitted, false);
  assert.equal(mutations(f3).length, 1);
});
test('simultaneous fresh preparations cannot both publish under one record path', async t => {
  const f = await fixture(t);
  const attempts = await Promise.allSettled([runIssueOperation(f.options()), runIssueOperation(f.options())]);
  assert.equal(attempts.filter(r => r.status === 'fulfilled').length, 1);
  assert.equal(mutations(f).length, 1); assert.equal(f.version, 1);
});

for (const target of ['file', 'directory']) {
  test('retry requires its own ' + target + ' durability barrier before submission', async t => {
    const f = await fixture(t);
    await assert.rejects(runIssueOperation({ ...f.options(), onProgress: ({ phase }) => {
      if (phase === 'receipt_saved') throw Error('creator stopped before submission');
    } }));
    const saved = await readFile(f.options().record);
    const original = JSON.parse(saved).receipt.request;
    const probe = await open(f.options().record, 'r');
    const prototype = Object.getPrototypeOf(probe), originalSync = prototype.sync;
    await probe.close();
    let failures = 0;
    prototype.sync = async function () {
      const stat = await this.stat();
      if (target === 'file' ? stat.isFile() : stat.isDirectory()) {
        failures++;
        const error = new Error('injected durability failure'); error.code = 'EIO'; throw error;
      }
      return originalSync.call(this);
    };
    try {
      // Read-only lookup stays available even when synchronization would fail.
      assert.equal((await runIssueOperation(f.options('status'))).state, 'unresolved');
      assert.equal(failures, 0);
      await assert.rejects(runIssueOperation(f.options('retry')), e => e.code === 'EIO');
      assert.equal(failures, 1);
      assert.equal(mutations(f).length, 0);
    } finally { prototype.sync = originalSync; }
    // The same saved operation is permitted when its own barrier succeeds.
    assert.equal((await runIssueOperation(f.options('retry'))).result.outcome, 'committed');
    assert.equal(mutations(f).length, 1);
    assert.equal(mutations(f)[0].key, original.key);
    assert.equal(mutations(f)[0].body, original.body);
    assert.deepEqual(await readFile(f.options().record), saved);
  });
}

test('concurrent retry synchronizes independently while the creator is blocked in fsync', async t => {
  const f = await fixture(t), stop = new AbortController();
  const probe = await open(f.tokenFile, 'r');
  const prototype = Object.getPrototypeOf(probe), originalSync = prototype.sync;
  await probe.close();
  let signalBlocked, releaseCreator;
  const blocked = new Promise(resolve => { signalBlocked = resolve; });
  const release = new Promise(resolve => { releaseCreator = resolve; });
  let creatorBlocked = false, retryFileSynced = false, retryParentSynced = false, observed = null;
  prototype.sync = async function () {
    const stat = await this.stat();
    if (stat.isFile() && !creatorBlocked) {
      creatorBlocked = true; signalBlocked(); await release;
      return originalSync.call(this);
    }
    await originalSync.call(this);
    if (stat.isFile()) retryFileSynced = true;
    else if (stat.isDirectory()) retryParentSynced = true;
  };
  const preparing = runIssueOperation({ ...f.options(), signal: stop.signal }).then(
    result => ({ result }), error => ({ error }));
  try {
    await Promise.race([blocked, preparing.then(() => { throw Error('creator stopped before fsync'); })]);
    f.onMutation = () => { observed = { retryFileSynced, retryParentSynced }; };
    const retry = await runIssueOperation(f.options('retry'));
    assert.equal(retry.result.outcome, 'committed');
    assert.deepEqual(observed, { retryFileSynced: true, retryParentSynced: true });
    assert.equal(f.version, 1);
  } finally {
    stop.abort(); releaseCreator();
    await preparing; prototype.sync = originalSync;
  }
  const creatorError = (await preparing).error;
  assert.ok(creatorError);
  assert.equal(creatorError.operator_state, 'recorded_unknown');
  assert.equal(creatorError.record_sha256, createHash('sha256').update(await readFile(f.options().record)).digest('hex'));
  assert.equal(mutations(f).length, 1);
  const recorded = JSON.parse(await readFile(f.options().record)).receipt.request;
  assert.equal(mutations(f)[0].key, recorded.key);
  assert.equal(mutations(f)[0].body, recorded.body);
});
