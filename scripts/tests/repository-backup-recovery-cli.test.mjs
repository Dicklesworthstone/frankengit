// Actual command/HTTPS/files/process integration. Native-schema peer is labelled
// in backup-recovery-fixture; it is not fg or native repository acceptance.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFile, writeFile, lstat, unlink, chmod, rm, readdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { performance } from 'node:perf_hooks';
import { runRecoveryCommand, recoveryArguments } from '../recover_repository_backup.mjs';
import { recoverRepositoryBackup } from '../lib/repository-backup-recovery.mjs';
import { recoveryFixture, DATA } from './backup-recovery-fixture.mjs';

const CLI = fileURLToPath(new URL('../recover_repository_backup.mjs', import.meta.url));
const missing = path => assert.rejects(lstat(path), { code: 'ENOENT' });
function args(f, operation = 'restore', extra = []) {
  const o = f.options;
  return [operation, '--cache-directory', o.cacheDirectory, '--approval', o.approval, '--trust-key', o.trustKey,
    '--witness', o.witness, '--fg', o.fg, '--trusted-local', '--verification-instance', o.verificationInstance,
    ...Object.entries(o.policy).flatMap(([k, v]) => ['--' + k.replaceAll('_', '-'), v]),
    '--max-archive-bytes', String(DATA.length), '--max-acquisition-bytes', String(DATA.length * 4),
    '--sources', f.sourceFile, '--ca-file', f.caFile,
    ...(operation === 'restore' ? ['--destination', o.destination, '--destination-instance', o.destinationInstance, '--approval-record', o.approvalRecord] : []), ...extra];
}
function launch(t, argv, brokenOutput = false) {
  const started = performance.now();
  const child = spawn(process.execPath, [CLI, ...argv], { stdio: ['ignore', 'pipe', 'pipe'] });
  let stdout = '', stderr = '', remainder = '';
  const stderrEvents = [];
  if (brokenOutput) child.stdout.destroy(); else child.stdout.on('data', chunk => { stdout += chunk; });
  child.stderr.on('data', chunk => {
    const text = chunk.toString('utf8');
    stderr += text;
    remainder += text;
    const parts = remainder.split('\n');
    remainder = parts.pop() ?? '';
    for (const part of parts) {
      if (!part.trim()) continue;
      try {
        const parsed = JSON.parse(part);
        stderrEvents.push({ at_ms: Math.round((performance.now() - started) * 10) / 10, type: parsed.type, stage: parsed.stage ?? null, phase: parsed.phase ?? parsed.recovery?.phase ?? null, code: parsed.code ?? null });
      } catch {
        stderrEvents.push({ at_ms: Math.round((performance.now() - started) * 10) / 10, raw_len: part.length });
      }
    }
  });
  const done = new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', (code, signal) => resolve({ code, signal, stdout, stderr, elapsedMs: Math.round((performance.now() - started) * 10) / 10, stderrEvents }));
  });
  t.after(async () => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL'); await done; });
  return { child, done, stderr: () => stderr, stderrEvents };
}
function registerRetainedCleanup(t, report) {
  for (const dir of [report?.verification_scratch, report?.approval_scratch]) {
    if (typeof dir === 'string' && dir) t.after(() => rm(dir, { recursive: true, force: true }));
  }
}
function phaseDiagnostic(label, done, events, extra = {}) {
  const parsed = lines(done.stderr ?? '');
  const terminal = parsed.at(-1) ?? null;
  return `${label}: ${JSON.stringify({
    elapsed_ms: done.elapsedMs ?? null,
    exit_code: done.code ?? null,
    signal: done.signal ?? null,
    error_code: terminal?.code ?? null,
    error_state: terminal?.state ?? null,
    recovery_phase: terminal?.recovery?.phase ?? null,
    progress_events: done.stderrEvents ?? [],
    child_events: events.map(e => ({ call_id: e.call_id ?? null, operation: e.operation ?? null, stopped: e.stopped ?? null, pid: e.pid ?? null, phase: e.phase ?? null, mono_ns: e.mono_ns ?? null })),
    ...extra,
  })}`;
}
function twoChunkHttpsHandler(onTiming) {
  return (_, res) => {
    const startNs = process.hrtime.bigint();
    const split = Math.floor(DATA.length / 2);
    res.writeHead(200, { 'content-length': DATA.length });
    res.write(DATA.subarray(0, split));
    setImmediate(() => {
      if (res.destroyed) return;
      res.end(DATA.subarray(split), () => onTiming?.({ startNs, endNs: process.hrtime.bigint() }));
    });
  };
}
const lines = text => text.trim().split('\n').filter(Boolean).map(JSON.parse);
async function waitFor(check, maximum = 5000) {
  const until = Date.now() + maximum;
  while (!await check()) { assert(Date.now() < until, 'bounded event wait'); await delay(10); }
}
async function off(f) { await missing(join(f.witness, '.witness-lock')); }
function privateReport(text) { assert(!text.includes('capability-do-not-log')); }
function omit(argv, key) { const at = argv.indexOf(key); if (at >= 0) argv.splice(at, 2); return argv; }

for (const format of ['sha1', 'sha256']) test(`actual remote recovery CLI and offline native exact resume (${format})`, async t => {
  const f = await recoveryFixture(t, format), first = await launch(t, args(f, 'restore', ['--progress-json'])).done;
  assert.equal(first.code, 0, first.stderr); const result = JSON.parse(first.stdout);
  assert.equal(result.state, 'complete'); assert.equal(result.acquisition.mode, 'downloaded');
  const markers = lines(first.stderr); assert.equal(markers.length, 6);
  assert.deepEqual(markers.map(m => m.phase), ['checkpoint_pinned', 'acquisition_complete', 'authenticated', 'preflight_verified', 'approval_recorded', 'restore_starting']);
  assert(markers.every(m => m.checkpoint.approval_sha256 === result.checkpoint.approval_sha256));
  const inode = (await lstat(result.candidate.input)).ino; await unlink(f.sourceFile); await unlink(f.caFile); await unlink(f.local);
  const next = omit(omit(args(f, 'restore', ['--resume', '--checkpoint', result.checkpoint.approval_sha256, result.checkpoint.trusted_key_id]), '--sources'), '--ca-file');
  const retry = await launch(t, next).done; assert.equal(retry.code, 0, retry.stderr);
  const resumed = JSON.parse(retry.stdout); assert.equal(resumed.acquisition.mode, 'cached'); assert.equal(resumed.native.native.already_published, true);
  assert.equal(f.requests.length, 1); assert.equal((await lstat(resumed.candidate.input)).ino, inode);
  assert.deepEqual(resumed.checkpoint, result.checkpoint); await off(f); privateReport(first.stdout + first.stderr + retry.stdout);
});

test('native verify command does not create a restore root or an approval record', async t => {
  const f = await recoveryFixture(t), done = await launch(t, args(f, 'verify')).done;
  assert.equal(done.code, 0, done.stderr); assert.equal(JSON.parse(done.stdout).native.native.type, 'repository_source_backup_verify');
  await missing(f.options.destination); await missing(f.options.approvalRecord); assert.equal((await f.events()).length, 1);
});

test('lost native reply returns original pins and resume calls only the original native intent', async t => {
  const f = await recoveryFixture(t); await f.configure({ mode: 'lose_restore_response' });
  const failed = await launch(t, args(f)).done; assert.equal(failed.code, 1); assert.equal(failed.stdout, '');
  const error = lines(failed.stderr).at(-1); assert.equal(error.state, 'restore_attempted_unknown'); assert(error.recovery.acquisition);
  const pin = error.recovery.checkpoint; await unlink(f.sourceFile);
  const retry = await launch(t, omit(args(f, 'restore', ['--resume', '--checkpoint', pin.approval_sha256, pin.trusted_key_id]), '--sources')).done;
  assert.equal(retry.code, 0, retry.stderr); assert.equal(JSON.parse(retry.stdout).native.native.already_published, true);
  assert.equal(f.requests.length, 1); assert.deepEqual((await f.events()).filter(e => e.operation === 'restore').map(e => e.resume), [false, true]);
});

test('wrong independent destination on resume refuses before another native subprocess', async t => {
  const f = await recoveryFixture(t), done = await launch(t, args(f)).done; assert.equal(done.code, 0, done.stderr);
  const { checkpoint } = JSON.parse(done.stdout), next = args(f, 'restore', ['--resume', '--checkpoint', checkpoint.approval_sha256, checkpoint.trusted_key_id]);
  next[next.indexOf('--destination') + 1] = join(f.root, 'other-destination');
  const refused = await launch(t, next).done; assert.equal(refused.code, 1);
  assert.equal(lines(refused.stderr).at(-1).code, 'backup_restore_approval_record_mismatch');
  assert.equal((await f.events()).length, 2); assert.equal(f.requests.length, 1); await missing(join(f.root, 'other-destination'));
});

test('private URL-file ownership is enforced on cache miss', async t => {
  const f = await recoveryFixture(t); await chmod(f.sourceFile, 0o644);
  const done = await launch(t, args(f)).done; assert.equal(done.code, 1);
  assert.equal(lines(done.stderr).at(-1).code, 'backup_private_owner_required');
  assert.equal(f.requests.length, 0); assert.equal((await f.events()).length, 0); await off(f);
});

test('malformed private source JSON cannot leak its signed URL into diagnostics', async t => {
  const f = await recoveryFixture(t); await writeFile(f.sourceFile, '["' + f.url + '"');
  const done = await launch(t, args(f)).done; assert.equal(done.code, 1);
  assert.equal(lines(done.stderr).at(-1).code, 'backup_recovery_invalid_sources'); privateReport(done.stderr);
  assert.equal(f.requests.length, 0); assert.equal((await f.events()).length, 0);
});

test('invalid native/options grammar refuses without consulting source or native paths', async t => {
  const f = await recoveryFixture(t);
  for (const changes of [['--resume'], ['--insecure'], ['--timeout-secs', '0'], ['--checkpoint', 'invalid', 'invalid'], ['--trusted-local']]) {
    const done = await launch(t, args(f, 'restore', changes)).done; assert.equal(done.code, 1);
    assert.equal(done.stdout, ''); assert(lines(done.stderr).at(-1).code.startsWith('backup_'));
  }
  assert.equal(f.requests.length, 0); assert.equal((await f.events()).length, 0);
  assert.throws(() => recoveryArguments(['verify', ...Array(81).fill('--option')]));
});

test('SIGTERM drains a held native restore before releasing its witness', async t => {
  const f = await recoveryFixture(t); await f.configure({ mode: 'hold_restore' });
  const run = launch(t, args(f, 'restore', ['--progress-json']));
  await waitFor(async () => (await f.events()).some(e => e.operation === 'restore'));
  await lstat(join(f.witness, '.witness-lock')); run.child.kill('SIGTERM');
  const done = await run.done; assert.equal(done.code, 1, done.stderr);
  const error = lines(done.stderr).at(-1); assert.equal(error.code, 'native_import_cancelled'); assert.equal(error.state, 'restore_attempted_unknown');
  const events = await f.events(); assert(events.some(e => e.stopped === 'restore'));
  for (const event of events.filter(e => e.operation)) assert.throws(() => process.kill(event.pid, 0), { code: 'ESRCH' });
  await off(f); assert(error.recovery.acquisition); privateReport(done.stderr);
});

test('SIGTERM drains a silent download and never invokes native restoration', async t => {
  const f = await recoveryFixture(t); f.setHandler((_, res) => { res.writeHead(200); res.write(DATA.subarray(0, 8)); });
  const run = launch(t, args(f)); await waitFor(() => f.requests.length > 0); run.child.kill('SIGTERM');
  const done = await run.done; assert.equal(done.code, 1, done.stderr); assert.equal(lines(done.stderr).at(-1).code, 'backup_cancelled');
  assert.equal((await f.events()).length, 0); await missing(f.options.destination); await off(f);
  await waitFor(() => f.sockets.size === 0); assert.deepEqual(await readdir(f.destination), []);
});

test('SIGKILL during download retains a blocking witness and does not authorize automatic restart', async t => {
  const f = await recoveryFixture(t); f.setHandler((_, res) => { res.writeHead(200); res.write(DATA.subarray(0, 8)); });
  const run = launch(t, args(f)); await waitFor(() => f.requests.length > 0); run.child.kill('SIGKILL');
  const killed = await run.done; assert.equal(killed.signal, 'SIGKILL'); await lstat(join(f.witness, '.witness-lock'));
  const again = await launch(t, args(f)).done; assert.equal(again.code, 1);
  assert.equal(lines(again.stderr).at(-1).code, 'backup_witness_locked'); assert.equal(f.requests.length, 1);
  assert.equal((await f.events()).length, 0); await missing(f.options.destination);
});

test('actually closed stdout preserves completed native publication with exit 4', async t => {
  const f = await recoveryFixture(t), done = await launch(t, args(f), true).done;
  assert.equal(done.code, 4, done.stderr); const error = lines(done.stderr).at(-1);
  assert.equal(error.state, 'complete'); assert.equal(error.completed_result.native.native.reopened_and_verified, true);
  assert.equal(error.completed_result.native.state, 'complete'); await lstat(f.options.destination); await off(f);
  assert.equal((await f.events()).filter(e => e.operation === 'restore').length, 1);
});

test('late witness cleanup failure retains the completed native result, not rollback', async t => {
  const f = await recoveryFixture(t); await f.configure({ mode: 'move_witness_lock' });
  const done = await launch(t, args(f)).done; assert.equal(done.code, 4, done.stderr);
  const error = lines(done.stderr).at(-1); assert.equal(error.completed_result.state, 'complete');
  assert.equal(error.completed_result.native.native.reopened_and_verified, true); await lstat(f.options.destination);
  assert.equal(error.recovery.native.state, 'complete'); await lstat(join(f.witness, '.moved-test-lock'));
});

test('late native approval cleanup failure retains the validated native receipt with exit 4', async t => {
  const f = await recoveryFixture(t); await f.configure({ mode: 'fail_approval_cleanup' });
  const done = await launch(t, args(f)).done; assert.equal(done.code, 4, done.stderr);
  const error = lines(done.stderr).at(-1); assert.equal(error.code, 'backup_native_approval_cleanup_failed');
  assert.equal(error.native_receipt.type, 'repository_source_backup_restore'); assert.equal(error.native_receipt.reopened_and_verified, true);
  assert.equal(error.state, 'complete'); await off(f); await lstat(f.options.destination);
  // This extra directory was created by our fixture invocation and intentionally
  // retained by the operator, not user data. Test cleanup does not weaken production.
  assert(error.approval_scratch.includes('fg-backup-native-approval-'));
  t.after(() => rm(error.approval_scratch, { recursive: true, force: true }));
});

test('whole-operation deadline also bounds native work after HTTPS acquisition', async t => {
  const f = await recoveryFixture(t);
  const holdLog = join(f.root, 'peer-events-hold.jsonl');
  await f.configure({ mode: 'hold_verify', log: holdLog, call_id: 'held_verify' });
  let httpsTiming = null;
  f.setHandler(twoChunkHttpsHandler(timing => { httpsTiming = timing; }));
  const done = await launch(t, args(f, 'verify', ['--progress-json', '--timeout-secs', '1'])).done;
  const parsed = lines(done.stderr), error = parsed.at(-1), events = await f.events(holdLog);
  registerRetainedCleanup(t, error);
  const diag = phaseDiagnostic('held_native_verify_deadline', done, events, {
    https_completed: Boolean(httpsTiming),
  });
  assert.equal(done.code, 1, diag);
  assert.equal(done.stdout, '', diag);
  assert.equal(error.code, 'native_import_deadline', diag);
  assert.equal(error.state, 'not_started', diag);
  assert.equal(error.recovery.phase, 'native', diag);
  assert.equal(error.recovery.acquisition.mode, 'downloaded', diag);
  assert(httpsTiming && httpsTiming.startNs <= httpsTiming.endNs, diag);
  const markers = parsed.slice(0, -1).map(m => m.phase);
  assert.deepEqual(markers, ['checkpoint_pinned', 'acquisition_complete', 'authenticated'], diag);
  for (let i = 1; i < done.stderrEvents.length; i++) {
    assert(done.stderrEvents[i].at_ms >= done.stderrEvents[i - 1].at_ms, diag);
  }
  const started = events.find(e => e.operation === 'verify');
  const stopped = events.find(e => e.stopped === 'verify');
  assert(started && stopped, diag);
  assert.equal(started.call_id, 'held_verify', diag);
  assert.equal(stopped.call_id, 'held_verify', diag);
  assert.equal(started.pid, stopped.pid, diag);
  assert(BigInt(started.mono_ns) <= BigInt(stopped.mono_ns), diag);
  assert.throws(() => process.kill(started.pid, 0), { code: 'ESRCH' }, diag);
  assert(done.elapsedMs >= 900 && done.elapsedMs < 3500, diag);
  await off(f); await missing(f.options.destination); await missing(f.options.approvalRecord);
  privateReport(done.stderr);
  // Separate cached-retry control: report per-call child events and use the default
  // CLI command budget so nested Node startup under contention does not race 1 s.
  const retryLog = join(f.root, 'peer-events-retry.jsonl');
  await f.configure({ mode: 'normal', log: retryLog, call_id: 'cached_retry' });
  const retry = await launch(t, args(f, 'verify', ['--progress-json'])).done;
  const retryEvents = await f.events(retryLog);
  const retryDiag = phaseDiagnostic('held_native_verify_retry', retry, retryEvents);
  assert.equal(retry.code, 0, retryDiag);
  const recovered = JSON.parse(retry.stdout);
  assert.equal(recovered.state, 'complete', retryDiag); assert.equal(recovered.acquisition.mode, 'cached', retryDiag);
  assert.equal(f.requests.length, 1, retryDiag);
  assert.equal(retryEvents.length, 1, retryDiag);
  assert.equal(retryEvents[0].operation, 'verify', retryDiag);
  assert.equal(retryEvents[0].call_id, 'cached_retry', retryDiag);
  assert.notEqual(retryEvents[0].pid, started.pid, retryDiag);
  await off(f); privateReport(retry.stdout + retry.stderr);
});

test('acquisition-only deadline expiry spawns no native child, releases witness, and succeeds on exact retry', async t => {
  const f = await recoveryFixture(t);
  const acqLog = join(f.root, 'peer-events-acq.jsonl');
  await f.configure({ mode: 'normal', log: acqLog, call_id: 'acquisition_deadline' });
  let stalledRes = null;
  f.setHandler((_, res) => { stalledRes = res; res.writeHead(200, { 'content-length': DATA.length }); res.write(DATA.subarray(0, 8)); });
  t.after(() => { if (stalledRes && !stalledRes.destroyed) stalledRes.destroy(); });
  const done = await launch(t, args(f, 'restore', ['--progress-json', '--timeout-secs', '1'])).done;
  const parsed = lines(done.stderr), error = parsed.at(-1), events = await f.events(acqLog);
  registerRetainedCleanup(t, error);
  const diag = phaseDiagnostic('acquisition_only_deadline', done, events);
  assert.equal(done.code, 1, diag);
  assert.equal(done.stdout, '', diag);
  assert.equal(error.code, 'backup_deadline', diag);
  assert.equal(error.state, 'not_started', diag);
  assert.equal(error.recovery.phase, 'acquiring', diag);
  assert.equal(error.recovery.acquisition, null, diag);
  assert.equal(error.verification_scratch, null, diag);
  assert.equal(error.approval_scratch, null, diag);
  const markers = parsed.slice(0, -1).map(m => m.phase);
  assert.deepEqual(markers, ['checkpoint_pinned'], diag);
  assert.equal(events.length, 0, diag);
  await off(f); await missing(f.options.destination); await missing(f.options.approvalRecord);
  await waitFor(() => f.sockets.size === 0);
  assert.deepEqual(await readdir(f.destination), [], diag);
  privateReport(done.stderr);
  // Exact retry with the same HTTPS source URL now serving complete DATA succeeds.
  const retryLog = join(f.root, 'peer-events-acq-retry.jsonl');
  await f.configure({ mode: 'normal', log: retryLog, call_id: 'acquisition_retry' });
  f.setHandler(twoChunkHttpsHandler());
  const retry = await launch(t, args(f, 'restore', ['--progress-json'])).done;
  const retryEvents = await f.events(retryLog);
  const retryDiag = phaseDiagnostic('acquisition_only_retry', retry, retryEvents);
  assert.equal(retry.code, 0, retryDiag);
  const recovered = JSON.parse(retry.stdout);
  assert.equal(recovered.state, 'complete', retryDiag); assert.equal(recovered.acquisition.mode, 'downloaded', retryDiag);
  assert.equal(f.requests.length, 2, retryDiag);
  assert.deepEqual(retryEvents.map(e => [e.call_id, e.operation]), [['acquisition_retry', 'verify'], ['acquisition_retry', 'restore']], retryDiag);
  await lstat(f.options.destination); await off(f);
  privateReport(retry.stdout + retry.stderr);
});

for (const stallPhase of ['acquisition_complete', 'authenticated']) {
  test(`pre-spawn deadline expiry at ${stallPhase} fails with backup_deadline and spawns no native child`, async t => {
    const f = await recoveryFixture(t);
    const preLog = join(f.root, `peer-events-pre-${stallPhase}.jsonl`);
    await f.configure({ mode: 'normal', log: preLog, call_id: `pre_${stallPhase}` });
    f.setHandler(twoChunkHttpsHandler());
    const phaseMarks = [];
    const budgetMs = 2500;
    let deadlineAt = 0;
    let caught = null;
    const pending = recoverRepositoryBackup({
      ...f.options,
      timeoutMs: budgetMs,
      async onProgress(event) {
        phaseMarks.push({ stage: event.stage, phase: event.phase, at_ms: Math.round(performance.now() * 10) / 10 });
        if (event.phase === stallPhase) {
          const waitMs = Math.max(25, Math.ceil(deadlineAt - performance.now()) + 25);
          await delay(waitMs);
        }
      },
    });
    deadlineAt = performance.now() + budgetMs;
    try {
      await pending;
    } catch (error) {
      caught = error;
    }
    const events = await f.events(preLog);
    registerRetainedCleanup(t, caught);
    const diag = JSON.stringify({ stallPhase, code: caught?.code, state: caught?.state, recoveryPhase: caught?.recovery?.phase, verificationScratch: caught?.verification_scratch ?? null, phaseMarks, events });
    assert(caught, diag);
    assert(phaseMarks.some(m => m.phase === stallPhase), diag);
    assert.equal(caught.code, 'backup_deadline', diag);
    assert.equal(caught.state, 'not_started', diag);
    assert.equal(caught.recovery.phase, stallPhase === 'acquisition_complete' ? 'acquired' : 'native', diag);
    assert.equal(caught.verification_scratch ?? null, null, diag);
    assert.equal(caught.approval_scratch ?? null, null, diag);
    assert.equal(events.length, 0, diag);
    await off(f); await missing(f.options.destination); await missing(f.options.approvalRecord);
    privateReport(diag);
    // Exact retry reuses the verified cached archive and completes cleanly.
    const retryLog = join(f.root, `peer-events-pre-retry-${stallPhase}.jsonl`);
    await f.configure({ mode: 'normal', log: retryLog, call_id: `pre_retry_${stallPhase}` });
    const retry = await recoverRepositoryBackup(f.options);
    const retryEvents = await f.events(retryLog);
    assert.equal(retry.state, 'complete'); assert.equal(retry.acquisition.mode, 'cached');
    assert.deepEqual(retryEvents.map(e => [e.call_id, e.operation]), [[`pre_retry_${stallPhase}`, 'verify'], [`pre_retry_${stallPhase}`, 'restore']]);
    assert.equal(f.requests.length, 1); await lstat(f.options.destination); await off(f);
  });
}

test('simultaneous expiry at native child close classifies as native_import_deadline and allows clean retry', async t => {
  const f = await recoveryFixture(t);
  const seedLog = join(f.root, 'peer-events-sim-seed.jsonl');
  await f.configure({ mode: 'normal', log: seedLog, call_id: 'sim_seed' });
  f.setHandler(twoChunkHttpsHandler());
  // Populate verified cache with the same HTTPS input so startup never races the simultaneous-close window under contention.
  const seeded = await recoverRepositoryBackup(f.verifyOptions());
  assert.equal(seeded.state, 'complete'); assert.equal(seeded.acquisition.mode, 'downloaded');
  const gateFile = join(f.root, 'release-native-verify');
  const gateLog = join(f.root, 'peer-events-sim-gate.jsonl');
  await f.configure({ mode: 'wait_gate_verify', gate_file: gateFile, log: gateLog, call_id: 'sim_gate' });
  const budgetMs = 2500;
  const startedAt = performance.now();
  const pending = recoverRepositoryBackup({ ...f.verifyOptions(), timeoutMs: budgetMs });
  const deadlineAt = performance.now() + budgetMs;
  let earlyError = null;
  pending.catch(err => { earlyError = err; });
  // Wait for proven native child entry before the deadline, then release right at the deadline boundary.
  await waitFor(async () => earlyError !== null || (await f.events(gateLog)).some(e => e.operation === 'verify'), 5000);
  assert.equal(earlyError, null, `native verify did not start before deadline: ${earlyError?.code}`);
  const enteredEvents = await f.events(gateLog);
  const childPid = enteredEvents.find(e => e.operation === 'verify').pid;
  const remainingMs = Math.max(0, Math.ceil(deadlineAt - performance.now()));
  if (remainingMs > 0) await delay(remainingMs);
  await writeFile(gateFile, 'release\n');
  let caught = null;
  try { await pending; } catch (error) { caught = error; }
  const events = await f.events(gateLog);
  registerRetainedCleanup(t, caught);
  const diag = JSON.stringify({ code: caught?.code, state: caught?.state, recoveryPhase: caught?.recovery?.phase, elapsedMs: Math.round(performance.now() - startedAt), events });
  assert(caught, diag);
  assert.equal(caught.code, 'native_import_deadline', diag);
  assert.equal(caught.state, 'not_started', diag);
  assert.equal(caught.recovery.phase, 'native', diag);
  assert.throws(() => process.kill(childPid, 0), { code: 'ESRCH' }, diag);
  await off(f); await missing(f.options.destination);
  privateReport(diag);
  const retryLog = join(f.root, 'peer-events-sim-retry.jsonl');
  await f.configure({ mode: 'normal', log: retryLog, call_id: 'sim_retry' });
  const retry = await recoverRepositoryBackup(f.verifyOptions());
  const retryEvents = await f.events(retryLog);
  assert.equal(retry.state, 'complete'); assert.equal(retry.acquisition.mode, 'cached');
  assert.equal(retryEvents.length, 1); assert.equal(retryEvents[0].call_id, 'sim_retry');
  assert.equal(f.requests.length, 1); await off(f);
});

test('successful completion with the same HTTPS input and CLI command deadline', async t => {
  const f = await recoveryFixture(t);
  const verifyLog = join(f.root, 'peer-events-success-verify.jsonl');
  await f.configure({ mode: 'normal', log: verifyLog, call_id: 'success_verify' });
  let httpsTiming = null;
  f.setHandler(twoChunkHttpsHandler(timing => { httpsTiming = timing; }));
  const verifyRun = await launch(t, args(f, 'verify', ['--progress-json', '--timeout-secs', '10'])).done;
  const vEvents = await f.events(verifyLog);
  const vDiag = phaseDiagnostic('same_https_verify_ok', verifyRun, vEvents);
  assert.equal(verifyRun.code, 0, vDiag);
  const vResult = JSON.parse(verifyRun.stdout);
  assert.equal(vResult.state, 'complete', vDiag); assert.equal(vResult.acquisition.mode, 'downloaded', vDiag);
  assert(httpsTiming && httpsTiming.startNs <= httpsTiming.endNs, vDiag);
  assert.deepEqual(lines(verifyRun.stderr).map(m => m.phase), ['checkpoint_pinned', 'acquisition_complete', 'authenticated', 'preflight_verified'], vDiag);
  assert.deepEqual(vEvents.map(e => [e.call_id, e.operation]), [['success_verify', 'verify']], vDiag);
  await off(f); await missing(f.options.destination); privateReport(verifyRun.stdout + verifyRun.stderr);

  const restoreLog = join(f.root, 'peer-events-success-restore.jsonl');
  await f.configure({ mode: 'normal', log: restoreLog, call_id: 'success_restore' });
  const restoreRun = await launch(t, args(f, 'restore', ['--progress-json', '--timeout-secs', '10'])).done;
  const rEvents = await f.events(restoreLog);
  const rDiag = phaseDiagnostic('same_https_restore_ok', restoreRun, rEvents);
  assert.equal(restoreRun.code, 0, rDiag);
  const rResult = JSON.parse(restoreRun.stdout);
  assert.equal(rResult.state, 'complete', rDiag); assert.equal(rResult.acquisition.mode, 'cached', rDiag);
  assert.equal(f.requests.length, 1, rDiag);
  assert.deepEqual(rEvents.map(e => [e.call_id, e.operation]), [['success_restore', 'verify'], ['success_restore', 'restore']], rDiag);
  await lstat(f.options.destination); await off(f);
  privateReport(restoreRun.stdout + restoreRun.stderr);
});

test('failed progress delivery stops before download and preserves the original pin', async t => {
  const f = await recoveryFixture(t);
  await assert.rejects(runRecoveryCommand(args(f, 'restore', ['--progress-json']), { write() { throw new Error('unexpected result'); } },
    { write(_text, callback) { const error = new Error('closed progress'); error.code = 'EPIPE'; callback(error); } }), error => {
    assert.equal(error.code, 'EPIPE'); assert(error.recovery.checkpoint.approval_sha256); assert.equal(error.state, 'not_started'); return true;
  });
  assert.equal(f.requests.length, 0); assert.equal((await f.events()).length, 0); await off(f);
});

test('a complete verify cache permits native restore without reading the now-invalid source file', async t => {
  const f = await recoveryFixture(t), cached = await launch(t, args(f, 'verify')).done; assert.equal(cached.code, 0, cached.stderr);
  await writeFile(f.sourceFile, 'not valid JSON or a trusted source'); await chmod(f.sourceFile, 0o644);
  const restored = await launch(t, args(f)).done; assert.equal(restored.code, 0, restored.stderr);
  assert.equal(JSON.parse(restored.stdout).acquisition.mode, 'cached'); assert.equal(f.requests.length, 1);
});

test('the help command is usable without native binary, source or witness', async t => {
  const done = await launch(t, ['--help']).done; assert.equal(done.code, 0); assert(done.stdout.includes('--checkpoint'));
  assert(done.stdout.includes('Exit 4')); assert.equal(done.stderr, '');
});
