// Simulated HTTP authority; real shipped CLI, files, sockets and OS backpressure.
// These cases establish process/output behavior, not native repository authority.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createServer as createNetServer, createConnection } from 'node:net';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, mkdir, writeFile, readFile, rm, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve, relative } from 'node:path';
import { listenForFetch } from '../fetch-peer.mjs';
import { fixture as contextFixture, TOKEN } from './source_context_continue_fixtures.mjs';
import { createSession, inspectSession } from '../../scripts/operator/source_context_session.mjs';
import { inspectBundle } from '../../scripts/operator/source_context_export.mjs';
import { fixture as pullSyncFixture, TOKEN as SYNC_TOKEN } from './fixtures/pull_sync_native.mjs';
import { configuration as syncWatchConfiguration, status as syncWatchStatus } from '../../scripts/operator/pull_sync_watch.mjs';
import { encode as encodeSyncPlan } from '../../scripts/operator/pull_sync_plan.mjs';

const tenant = '11'.repeat(16), repository = '22'.repeat(16), principal = '33'.repeat(16);
const token = 'ab'.repeat(32), head = 'alg:2:' + '12'.repeat(32), count = 1000;

async function fixture(t, cli) {
  const root = await mkdtemp(join(tmpdir(), 'fg-output-'));
  const tokenFile = join(root, 'token'); await writeFile(tokenFile, token, { mode: 0o600 });
  let pages = 0;
  const server = createServer((req, res) => {
    const url = new URL(req.url, 'http://localhost');
    const after = Number(url.searchParams.get('after')), limit = Number(url.searchParams.get('limit'));
    assert.equal(req.method, 'GET'); assert.equal(req.headers.authorization, `Bearer ${token}`);
    assert.equal(req.headers['idempotency-key'], undefined);
    if (after) assert.equal(url.searchParams.get('expected_head'), head);
    const rows = Array.from({ length: Math.min(limit, count - after) }, (_, i) => {
      const base = { number: after + i + 1, title: 'x'.repeat(240), state: 'open' };
      return cli === 'forge_inbox' ? { ...base, issue_version: 4, preference_version: 2,
        mode: 'automatic', read_through: 1, latest_other_version: 3, unread: true, reasons: ['author', 'participant'] }
        : { ...base, version: 1, body: '', labels: [], opened_by: principal, last_actor: principal, comments: 0 };
    });
    const common = { schema_version: 1, tenant_id: tenant, repository_id: repository, snapshot_token: head,
      after, limit, next_after: after + rows.length < count ? rows.at(-1).number : null };
    const reply = cli === 'forge_inbox' ? { ...common, type: 'notification_page', principal_id: principal,
      repository_incarnation: '44'.repeat(16), source_positions: { authority_head_generation: 1,
        forge_position_root: 'forge-' + head, outbox_root: 'outbox-' + head, complete: true },
      unread_only: false, include_muted: false, threads: rows }
      : { ...common, type: 'issue_page', issues: rows };
    pages++;
    res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(reply));
  });
  await listenForFetch(server);
  t.after(async () => {
    server.closeAllConnections(); await new Promise(resolve => server.close(resolve));
    await rm(root, { recursive: true, force: true });
  });
  const route = cli === 'forge_inbox' ? 'notifications' : 'issues';
  const args = ['list', ...(cli === 'forge_inbox' ? ['--kind', 'issue'] : []), '--url',
    `http://127.0.0.1:${server.address().port}/repo/ui/${route}/`, '--tenant-id', tenant,
    '--repository-id', repository, '--token-file', tokenFile, '--limit', '100', '--max-pages', '10'];
  return { root, args, pages: () => pages };
}

async function createBlockedFd(t) {
  const dir = await mkdtemp(join(tmpdir(), 'fgb-'));
  const sockPath = join(dir, 's');
  let peer;
  const server = createNetServer({ pauseOnConnect: true });
  const accepted = new Promise((resolveAccept, rejectAccept) => {
    server.once('connection', socket => { peer = socket; resolveAccept(); });
    server.once('error', rejectAccept);
  });
  let client;
  try {
    if (Buffer.byteLength(sockPath) <= 96) {
      server.listen(sockPath);
      await once(server, 'listening');
      client = createConnection(sockPath);
    } else {
      server.listen(0, '127.0.0.1');
      await once(server, 'listening');
      client = createConnection(server.address().port, '127.0.0.1');
    }
    await Promise.all([once(client, 'connect'), accepted]);
  } catch (error) {
    client?.destroy(); peer?.destroy(); server.close();
    await rm(dir, { recursive: true, force: true });
    throw error;
  }
  t.after(async () => {
    client.destroy(); peer?.destroy();
    await new Promise(resolveClose => server.close(() => resolveClose()));
    await rm(dir, { recursive: true, force: true });
  });
  return { client };
}

async function launch(t, cli, args, drained, { fillError = false, fillOutput = false, drainError = true } = {}) {
  // Declared host-IO control: fill the actual inherited descriptor until EAGAIN.
  // It creates no response, native outcome or replacement command behavior.
  // When the parent will not drain a filled descriptor, attach an unread
  // pauseOnConnect socket so libuv never drains an initial 64 KiB chunk after
  // prefill under heavy concurrent load.
  const prefill = fillError || fillOutput;
  const blockedOut = fillOutput && !drained ? await createBlockedFd(t) : null;
  const blockedErr = fillError && !drainError ? await createBlockedFd(t) : null;
  const pauseBetweenFills = blockedOut || blockedErr ? '' : 'await new Promise(resolve=>setTimeout(resolve,20)); fill();';
  const loader = `import {writeSync} from 'node:fs'; const fd=process.${fillOutput ? 'stdout' : 'stderr'}.fd;
    let blocked=false; const bytes=Buffer.alloc(4096,32);
    const fill=()=>{blocked=false;for(let i=0;i<4096;i++){try{writeSync(fd,bytes);}catch(e){
      if(!['EAGAIN','EWOULDBLOCK'].includes(e.code))throw e;blocked=true;break;}}};
    fill(); ${pauseBetweenFills}
    writeSync(3,blocked?'B':'N');`;
  const prefix = prefill ? ['--import', 'data:text/javascript,' + encodeURIComponent(loader)] : [];
  const child = spawn(process.execPath, [...prefix, resolve(`scripts/${cli}.mjs`), ...args],
    { stdio: ['ignore', blockedOut ? blockedOut.client : 'pipe', blockedErr ? blockedErr.client : 'pipe', ...(prefill ? ['pipe'] : [])] });
  blockedOut?.client.destroy();
  blockedErr?.client.destroy();
  const output = [], errors = [], control = [];
  if (drained && child.stdout) child.stdout.on('data', value => output.push(value));
  if (drainError && child.stderr) child.stderr.on('data', value => errors.push(value));
  if (prefill) child.stdio[3].on('data', value => control.push(value));
  const exited = once(child, 'exit').then(([code, signal]) => ({ code, signal }));
  const outputStarted = drained || fillOutput || !child.stdout ? Promise.resolve() : once(child.stdout, 'readable');
  const closed = once(child, 'close'), errorsClosed = child.stderr ? once(child.stderr, 'close') : Promise.resolve();
  const controlClosed = prefill ? once(child.stdio[3], 'close') : Promise.resolve();
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) { child.kill('SIGKILL'); await exited; }
    child.stdout?.destroy(); child.stderr?.destroy(); child.stdio[3]?.destroy();
  });
  return { child, exited, outputStarted, closed, errorsClosed, controlClosed, control: () => Buffer.concat(control).toString(),
    output: () => Buffer.concat(output), errors: () => Buffer.concat(errors).toString() };
}

async function bounded(promise, milliseconds, message) {
  let timer;
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(message)), milliseconds);
    })]);
  } finally { clearTimeout(timer); }
}

const boundedExit = (run, milliseconds = 4000) => bounded(run.exited, milliseconds, 'CLI did not reap with blocked stdout');

async function walkScriptFiles(directory, root = directory, out = []) {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const full = join(directory, entry.name);
    if (entry.isDirectory()) {
      if (['tests', 'e2e'].includes(entry.name)) continue;
      await walkScriptFiles(full, root, out);
    } else if (entry.isFile() && entry.name.endsWith('.mjs') && !entry.name.endsWith('.test.mjs')) {
      out.push({ full, rel: relative(root, full) });
    }
  }
  return out.sort((a, b) => a.rel.localeCompare(b.rel));
}

async function auditExplicitMainExits(scriptsDirectory) {
  const files = await walkScriptFiles(scriptsDirectory);
  const checked = [], offending = [];
  const assignsExitCode = /process\.exitCode\s*=\s*await\s+[A-Za-z_$][\w$]*\s*\(/;
  const callsProcessExit = /process\.exit\(\s*(?:await\s+[A-Za-z_$][\w$]*\s*\(|[A-Za-z_$][\w$]*\s*\))/;
  const invokesArgvMain = /import\.meta\.url\s*===\s*pathToFileURL\(\s*process\.argv\[1\]\s*\)\.href[\s\S]*?await\s+main\s*\(\s*process\.argv\.slice\(/;
  const invokesArgvEntry = /(?:import\.meta\.url\s*===\s*pathToFileURL\(\s*process\.argv\[1\]\s*\)\.href|resolve\(\s*process\.argv\[1\]\s*\)\s*===\s*fileURLToPath\(\s*import\.meta\.url\s*\))[\s\S]*?await\s+[A-Za-z_$][\w$]*\s*\(\s*process\.argv\.slice\(/;
  const hasBoundedOutputTimeout = /output_timeout|outputTimeout|output_deadline|writeBounded/;
  for (const file of files) {
    const source = await readFile(file.full, 'utf8');
    if (assignsExitCode.test(source)) {
      checked.push(file.rel);
      offending.push(file.rel);
    } else if (callsProcessExit.test(source)) {
      checked.push(file.rel);
    } else if (invokesArgvMain.test(source) || (hasBoundedOutputTimeout.test(source) && invokesArgvEntry.test(source))) {
      checked.push(file.rel);
      offending.push(file.rel);
    }
  }
  return { checked, offending };
}

test('every CLI command under scripts/ that runs an entry function with argv exits explicitly', async t => {
  const live = await auditExplicitMainExits(resolve('scripts'));
  assert.ok(live.checked.length >= 35, `expected >= 35 operator CLI commands, found ${live.checked.length}`);
  assert.deepEqual(
    live.offending,
    [],
    `commands setting process.exitCode instead of calling process.exit(...): ${live.offending.join(', ')}`,
  );

  // Negative controls + permitted twins: planted commands setting only exitCode
  // (whether entry is named main or run) or bounding output without process.exit must be caught.
  const scratch = await mkdtemp(join(tmpdir(), 'fg-exit-audit-'));
  t.after(() => rm(scratch, { recursive: true, force: true }));
  await writeFile(
    join(scratch, 'good_main_cmd.mjs'),
    "if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exit(await main(process.argv.slice(2)));\n",
  );
  await writeFile(
    join(scratch, 'good_run_cmd.mjs'),
    "if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) { let code = 2; try { code = await run(process.argv.slice(2)); } finally {} process.exit(code); }\n",
  );
  const clean = await auditExplicitMainExits(scratch);
  assert.deepEqual(clean.checked, ['good_main_cmd.mjs', 'good_run_cmd.mjs']);
  assert.deepEqual(clean.offending, []);

  await writeFile(
    join(scratch, 'planted_exitcode_main.mjs'),
    "if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exitCode = await main(process.argv.slice(2));\n",
  );
  await writeFile(
    join(scratch, 'planted_exitcode_run.mjs'),
    "if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) { try { process.exitCode = await run(process.argv.slice(2), { signal: stop.signal }); } finally {} }\n",
  );
  await writeFile(
    join(scratch, 'planted_timeout_no_exit.mjs'),
    "const err = new Error('demo_output_timeout');\nif (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await run(process.argv.slice(2));\n",
  );
  const caught = await auditExplicitMainExits(scratch);
  assert.deepEqual(caught.offending, ['planted_exitcode_main.mjs', 'planted_exitcode_run.mjs', 'planted_timeout_no_exit.mjs']);
});

test('all 14 newly hardened operator commands exit on blocked stdout/stderr and preserve slow-reader output',
  { concurrency: 6 }, async t => {
    const commands = [
      'archive_native_discussions', 'archive_native_pulls', 'capture_github_issue_migration',
      'discover_github_pulls', 'fg_branch_transaction', 'fg_pull_sync', 'fg_pull_sync_watch',
      'migrate_github_issues', 'migrate_github_pull_collection', 'migrate_github_pulls',
      'migrate_native_discussions', 'migrate_native_issues', 'migrate_native_pulls',
      'remote_bundle',
    ];
    await Promise.all(commands.map(cli =>
      t.test(cli, { timeout: 25000 }, async t => {
        // Normal baselines (--help on stdout, --unknown-option on stderr).
        const normalHelp = await launch(t, cli, ['--help'], true);
        const normalErr = await launch(t, cli, ['--unknown-option'], true);
        const [endedNormalHelp, endedNormalErr] = await Promise.all([
          boundedExit(normalHelp),
          boundedExit(normalErr),
        ]);
        await Promise.all([normalHelp.closed, normalErr.closed]);
        assert.deepEqual(endedNormalHelp, { code: 0, signal: null });
        assert.ok(normalHelp.output().length > 0);
        assert.equal(normalHelp.errors(), '');
        assert.deepEqual(endedNormalErr, { code: 2, signal: null });
        assert.ok(JSON.parse(normalErr.errors()).type.endsWith('_error'));
        assert.equal(normalErr.output().length, 0);

        // Blocked stdout (--help), blocked stderr (--unknown-option), and slow-reader twin in parallel.
        const blockedHelp = await launch(t, cli, ['--help'], false, { fillOutput: true, drainError: true });
        const blockedErr = await launch(t, cli, ['--unknown-option'], true, { fillError: true, drainError: false });
        const slowChild = spawn(process.execPath, [resolve(`scripts/${cli}.mjs`), '--help'], { stdio: ['ignore', 'pipe', 'pipe'] });
        const chunks = [], errChunks = [];
        slowChild.stderr.on('data', chunk => errChunks.push(chunk));
        const slowRead = (async () => {
          for await (const chunk of slowChild.stdout) {
            for (let i = 0; i < chunk.length; i += 200) {
              chunks.push(chunk.subarray(i, i + 200));
              await new Promise(resolve => setTimeout(resolve, 5));
            }
          }
        })();
        const slowExit = once(slowChild, 'exit').then(([code, signal]) => ({ code, signal }));

        const [endedHelp, endedErr, endedSlow] = await Promise.all([
          bounded(blockedHelp.exited, 15000, `${cli} failed to exit with blocked stdout`),
          bounded(blockedErr.exited, 15000, `${cli} failed to exit with blocked stderr`),
          bounded(slowExit, 10000, `${cli}: slow reader timed out`),
          slowRead,
        ]);
        await Promise.all([blockedHelp.controlClosed, blockedErr.controlClosed]);
        assert.equal(blockedHelp.control(), 'B', `${cli}: inherited stdout descriptor must be full`);
        assert.equal(endedHelp.signal, null);
        assert.ok([2, 4].includes(endedHelp.code), `${cli}: unexpected blocked-stdout exit code ${endedHelp.code}`);
        assert.equal(blockedErr.control(), 'B', `${cli}: inherited stderr descriptor must be full`);
        assert.deepEqual(endedErr, { code: 2, signal: null });
        assert.equal(blockedErr.output().length, 0);
        assert.deepEqual(endedSlow, { code: 0, signal: null });
        assert.deepEqual(Buffer.concat(chunks), normalHelp.output());
        assert.equal(Buffer.concat(errChunks).toString(), '');
      })));
  });

test('blocked fg_pull_sync_watch stdout retains batch receipt, releases lock, and repeats no mutation on rerun',
  { timeout: 25000 }, async t => {
    const f = await pullSyncFixture(t, 'sha1', 1);
    const root = await mkdtemp(join(tmpdir(), 'fg-sync-watch-blocked-'));
    t.after(() => rm(root, { recursive: true, force: true }));
    const state_directory = join(root, 'state');
    await mkdir(state_directory, { mode: 0o700 });
    const config = syncWatchConfiguration({
      schema: 'frankengit-pr-sync-watch-v1',
      destination: f.dest,
      selected: 'all-open',
      state_directory,
      max_batches: 16,
      state_bytes: 64 * 1024 * 1024,
      policy: 'recorded-tips-only',
    });
    const configFile = join(root, 'config.json');
    await writeFile(configFile, encodeSyncPlan(config), { mode: 0o600 });
    const tokenFile = join(root, 'token');
    await writeFile(tokenFile, SYNC_TOKEN, { mode: 0o600 });

    const args = ['once', '--config', configFile, '--token-file', tokenFile, '--allow-tip-updates'];
    const blocked = await launch(t, 'fg_pull_sync_watch', args, false, { fillOutput: true, drainError: true });
    assert.deepEqual(await boundedExit(blocked, 15000), { code: 4, signal: null });
    await Promise.all([blocked.controlClosed, blocked.errorsClosed]);
    assert.equal(blocked.control(), 'B');
    assert.equal(blocked.errors().includes(SYNC_TOKEN), false);
    const errPayload = JSON.parse(blocked.errors());
    assert.equal(errPayload.type, 'pull_sync_watch_error');

    // Custody is intact, lock was cleanly released, and the committed batch receipt is readable.
    const saved = await syncWatchStatus(config);
    assert.equal(saved.owner_present, false);
    assert.equal(saved.batches.length, 1);
    assert.equal(saved.batches[0].committed, 1);
    const writesAfterFirst = f.calls.filter(call => call.path.endsWith('/update')).length;
    assert.equal(writesAfterFirst, 1);

    // Second run repeats zero HTTP mutations.
    const rerun = await launch(t, 'fg_pull_sync_watch', args, true);
    assert.deepEqual(await boundedExit(rerun, 10000), { code: 0, signal: null });
    await rerun.closed;
    const secondPayload = JSON.parse(rerun.output().toString());
    assert.equal(secondPayload.updates, 0);
    assert.equal(f.calls.filter(call => call.path.endsWith('/update')).length, 1);
  });

test('operator diagnostics exit after the ten-second write deadline', { concurrency: 4 }, async t => {
  const commands = ['bootstrap_native_branches', 'archive_native_issues', 'fg_source_context', 'collect_github_pulls',
    'fg_context_session', 'fg_context_proof', 'fg_source_archive', 'fg_source_assembly',
    'fg_source_changes', 'fg_source_edit', 'fg_source_package', 'fg_source_patch',
    'fg_source_refactor', 'fg_source_replay', 'fg_source_workspace', 'fg_source_workspace_scan'];
  await Promise.all(commands.map(cli =>
    t.test(cli, { timeout: 20000 }, async t => {
      const args = ['--unknown-option'];
      const normal = await launch(t, cli, args, true);
      assert.deepEqual(await boundedExit(normal), { code: 2, signal: null });
      await normal.closed;
      assert.ok(JSON.parse(normal.errors()).type.endsWith('_error'));
      assert.equal(normal.output().length, 0);

      const blocked = await launch(t, cli, args, true, { fillError: true, drainError: false });
      const ended = await bounded(blocked.exited, 15000, 'CLI failed to exit with blocked stderr');
      await blocked.controlClosed;
      assert.equal(blocked.control(), 'B', 'the inherited stderr descriptor must be full');
      assert.deepEqual(ended, { code: 2, signal: null });
      assert.equal(blocked.output().length, 0);
    })));
});

test('blocked session stdout leaves one settled step and a usable recovery pin on stderr',
  { timeout: 20000 }, async t => {
    const f = await contextFixture(t);
    const session = join(f.root, 'session'), followup = join(f.root, 'followup.json'), tokenFile = join(f.root, 'token');
    const start = await createSession(session, f.bundle, f.receipt.manifest_sha256, {
      queries: 1, work: 16777216, payload_bytes: 33554432, source_bytes: 67108864, excerpt_bytes: 1048576,
    });
    await writeFile(followup, '{"terms":["recover"]}', { mode: 0o600 });
    await writeFile(tokenFile, TOKEN, { mode: 0o600 });
    const run = await launch(t, 'fg_context_session', ['step', '--session', session, '--session-sha256', start.session_sha256,
      '--tip-sha256', start.tip_sha256, '--followup-file', followup, '--token-file', tokenFile], false, { fillOutput: true });
    assert.deepEqual(await boundedExit(run, 15000), { code: 4, signal: null });
    await Promise.all([run.controlClosed, run.errorsClosed]);
    assert.equal(run.control(), 'B');
    assert.equal(run.errors().includes(TOKEN), false);
    const error = JSON.parse(run.errors());
    assert.equal(error.acquisition_retried, false);
    const result = error.retained_result;
    assert.notEqual(result.tip_sha256, start.tip_sha256);
    const state = await inspectSession(session, start.session_sha256, result.tip_sha256);
    assert.equal(state.tip_sha256, result.tip_sha256);
    assert.equal(state.pending, null);
    assert.equal(state.reserved.queries, 1);
    assert.equal(state.history.length, 1);
    assert.equal(state.history[0].state, 'captured');
    const saved = await inspectBundle(state.latest_bundle, state.latest_manifest_sha256);
    assert.equal(saved.complete, true);
    assert.equal(f.p.calls.length, 1);
    assert.deepEqual(await f.readParent(), f.originalBytes);
  });

for (const cli of ['forge_inbox', 'forge_issues']) {
  test(`${cli}: drained large output is the permitted twin`, { timeout: 10000 }, async t => {
    const f = await fixture(t, cli), run = await launch(t, cli, [...f.args, '--timeout-ms', '1500'], true);
    assert.deepEqual(await boundedExit(run), { code: 0, signal: null });
    await run.closed;
    assert.equal(run.errors(), ''); assert.ok(run.output().length > 300000);
    const result = JSON.parse(run.output());
    assert.equal(result.complete, true); assert.equal(result.page_count, 10);
    assert.equal(result.pages.flatMap(page => page.threads ?? page.issues).length, count);
    assert.equal(f.pages(), 10); assert.deepEqual(await readdir(f.root), ['token']);
  });

  test(`${cli}: whole-invocation deadline reaps blocked output`, { timeout: 10000 }, async t => {
    const f = await fixture(t, cli), run = await launch(t, cli, [...f.args, '--timeout-ms', '1500'], false);
    assert.deepEqual(await boundedExit(run), { code: 2, signal: null });
    await run.errorsClosed;
    const error = JSON.parse(run.errors());
    assert.equal(error.operation_completed, true); assert.equal(error.code, 'operator_output_cancelled_or_deadline');
    assert.equal(f.pages(), 10); assert.deepEqual(await readdir(f.root), ['token']);
  });

  test(`${cli}: SIGTERM drains blocked output without a forced kill`, { timeout: 15000 }, async t => {
    const f = await fixture(t, cli), run = await launch(t, cli, [...f.args, '--timeout-ms', '10000'], false);
    await bounded(run.outputStarted, 6000, 'CLI never started result delivery');
    assert.ok(run.child.stdout.readableLength > 0); assert.equal(f.pages(), 10);
    run.child.kill('SIGTERM');
    assert.deepEqual(await boundedExit(run, 3500), { code: 2, signal: null });
    await run.errorsClosed;
    const error = JSON.parse(run.errors());
    assert.equal(error.operation_completed, true); assert.equal(error.code, 'operator_output_cancelled_or_deadline');
    assert.deepEqual(await readdir(f.root), ['token']);
  });

  test(`${cli}: drained diagnostics preserve the original validation error`, { timeout: 10000 }, async t => {
    const f = await fixture(t, cli), run = await launch(t, cli, [...f.args, '--unknown-option', 'x'], true, { fillError: true });
    assert.deepEqual(await boundedExit(run), { code: 2, signal: null }); await run.closed;
    const error = JSON.parse(run.errors());
    assert.equal(error.operation_completed, false); assert.match(error.code, /unknown.*option/);
    assert.equal(run.output().length, 0); assert.equal(f.pages(), 0);
    assert.deepEqual(await readdir(f.root), ['token']);
  });

  test(`${cli}: a reader closed during delivery preserves completed-operation failure`, { timeout: 15000 }, async t => {
    const f = await fixture(t, cli), run = await launch(t, cli, [...f.args, '--timeout-ms', '8000'], false);
    await bounded(run.outputStarted, 6000, 'CLI never started result delivery');
    assert.ok(run.child.stdout.readableLength > 0); run.child.stdout.destroy();
    assert.deepEqual(await boundedExit(run, 3500), { code: 2, signal: null }); await run.errorsClosed;
    const error = JSON.parse(run.errors());
    assert.equal(error.operation_completed, true); assert.match(error.code, /^(EPIPE|ECONNRESET|ENOTCONN)$/);
    assert.equal(f.pages(), 10); assert.deepEqual(await readdir(f.root), ['token']);
  });

  test(`${cli}: blocked diagnostics have a finite finalization drain`, { timeout: 10000 }, async t => {
    const f = await fixture(t, cli), run = await launch(t, cli, [...f.args, '--unknown-option', 'x'], true,
      { fillError: true, drainError: false });
    assert.deepEqual(await boundedExit(run, 3500), { code: 2, signal: null }); await run.controlClosed;
    assert.equal(run.control(), 'B', 'the real stderr descriptor reached backpressure');
    assert.equal(run.output().length, 0); assert.equal(f.pages(), 0);
    assert.deepEqual(await readdir(f.root), ['token']);
  });
}
