// Exercise the actual verification controller and native process owner in a
// private miniature Git workspace. Its one-test corpus is a controller fixture,
// not FrankenGit product, compatibility or live-fg evidence.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { mkdtemp, mkdir, copyFile, writeFile, readFile, rename, rm, open, realpath } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { spawn, spawnSync, execFileSync } from 'node:child_process';
import { auditAccounting, selectConcurrency } from '../verify_js.mjs';

const source = new URL('../verify_js.mjs', import.meta.url);
const owner = new URL('../lib/native-process-owner.mjs', import.meta.url);
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const alive = pid => { try { process.kill(pid, 0);return true; } catch (e) { if (e.code === 'ESRCH') return false;throw e; } };
const environment = () => ({ ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_'))),
  GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' });

async function fixture(t, body = "import test from 'node:test';import assert from 'node:assert/strict';import {readFileSync,writeFileSync} from 'node:fs';test('fixture corpus',()=>{assert.equal(readFileSync(new URL('../node-version',import.meta.url),'utf8').trim(),process.versions.node);writeFileSync(new URL('../../executed',import.meta.url),'selected browser corpus executed');});\n") {
  const root = await mkdtemp(join(tmpdir(), 'fg-js-controller-')), runs = [];
  let validated = false;
  t.after(async () => {
    for (const r of runs) {
      if (r.child.exitCode === null && r.child.signalCode === null) r.child.kill('SIGTERM');
      let timer;
      try { await Promise.race([r.closed, new Promise(resolve => { timer = setTimeout(resolve, 3000); })]); }
      finally { clearTimeout(timer); }
      if (r.child.exitCode === null && r.child.signalCode === null) r.child.kill('SIGKILL');
      for (const pid of r.ownedPids) {
        const command = processCommand(pid);
        if (!command.includes(root)) continue; // Never signal a recycled peer PID.
        try { process.kill(pid, 'SIGKILL'); } catch (e) { if (e.code !== 'ESRCH') throw e; }
      }
      await r.closed;
    }
    if (validated) await rm(root, { recursive: true, force: true });
    else console.error(`JS controller fixture retained: ${root}`);
  });
  await mkdir(join(root, 'scripts/lib'), { recursive: true });await mkdir(join(root, 'tests/browser'), { recursive: true });
  await mkdir(join(root, 'tests/operator'));await writeFile(join(root, 'tests/operator/unselected.test.mjs'), "throw new Error('unselected scope was executed');\n");
  await copyFile(source, join(root, 'scripts/verify_js.mjs'));await copyFile(owner, join(root, 'scripts/lib/native-process-owner.mjs'));
  await writeFile(join(root, 'tests/node-version'), process.versions.node + '\n');
  await writeFile(join(root, 'tests/browser/probe.test.mjs'), body);
  const git = args => execFileSync('/usr/bin/git', ['-c', 'core.hooksPath=/dev/null', '-C', root, ...args], {
    env: environment(), timeout: 10000, killSignal: 'SIGKILL', stdio: ['ignore', 'pipe', 'pipe'],
  });
  git(['init', '-q']);git(['add', 'scripts', 'tests']);
  git(['-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'controller fixture']);
  const start = (extraEnvironment = {}, scope = 'browser') => {
    const child = spawn(process.execPath, [join(root, 'scripts/verify_js.mjs'), scope], {
      // Retain the enclosing test's group so its cancellation reaches this
      // controller; the controller itself owns its detached metadata/test groups.
      env: { ...process.env, TMPDIR: root, TMP: root, TEMP: root, GIT_DIR: '/nonexistent-fixture-git-dir', ...extraEnvironment },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const r = { child, stdout: '', stderr: '', ownedPids: new Set(), ownedGroups: new Set() };
    child.stdout.on('data', b => { r.stdout += b; });child.stderr.on('data', b => { r.stderr += b; });
    r.closed = new Promise((resolve, reject) => { child.once('error', reject);child.once('close', (code, signal) => resolve({ code, signal })); });
    runs.push(r);return r;
  };
  return { root, start, complete() { validated = true; }, async blockIndex() {
    await rename(join(root, '.git/index'), join(root, '.git/index.saved'));
    execFileSync('mkfifo', [join(root, '.git/index')], { timeout: 5000 });
  } };
}

function processCommand(pid) {
  if (process.platform === 'linux') {
    try { return readFileSync(`/proc/${pid}/cmdline`, 'utf8').replaceAll('\0', ' '); }
    catch { return ''; }
  }
  return spawnSync('ps', ['-p', String(pid), '-o', 'command='], { encoding: 'utf8', timeout: 5000 }).stdout ?? '';
}

function directChildren(ppid) {
  if (process.platform === 'linux') {
    const pids = new Set();
    try {
      for (const tid of readdirSync(`/proc/${ppid}/task`)) {
        try {
          for (const token of readFileSync(`/proc/${ppid}/task/${tid}/children`, 'utf8').trim().split(/\s+/)) {
            if (/^\d+$/.test(token)) pids.add(Number(token));
          }
        } catch {}
      }
    } catch { return []; }
    const children = [];
    for (const pid of pids) {
      try {
        const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
        const close = stat.lastIndexOf(')');
        if (close < 0) continue;
        const fields = stat.slice(close + 2).split(' ');
        const pgid = Number(fields[2]);
        const comm = readFileSync(`/proc/${pid}/comm`, 'utf8').trim();
        children.push({ pid, pgid, comm });
      } catch {}
    }
    return children;
  }
  const rows = execFileSync('ps', ['-axo', 'pid=,ppid=,pgid=,comm='], { encoding: 'utf8', timeout: 5000 });
  const children = [];
  for (const line of rows.split('\n')) {
    const m = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(.+)$/.exec(line);
    if (m && Number(m[2]) === ppid) children.push({ pid: Number(m[1]), pgid: Number(m[3]), comm: m[4] });
  }
  return children;
}

async function metadataChild(run) {
  const until = performance.now() + 5000;
  while (performance.now() < until) {
    for (const { pid, pgid, comm } of directChildren(run.child.pid)) {
      if (/(?:^|\/)git$/.test(comm)) {
        const args = processCommand(pid);
        if (!args.includes('status --porcelain')) continue;
        run.ownedPids.add(pid);if (pgid === pid) run.ownedGroups.add(pid);
        return pid;
      }
    }
    if (run.child.exitCode !== null || run.child.signalCode !== null) throw new Error(`controller exited before metadata fault: ${run.stderr}`);
    await sleep(10);
  }
  throw new Error('metadata process did not reach the blocked index');
}

function testRunnerGroup(run, root) {
  // Peer argv can exceed the fixed capture bound. Discover only direct child
  // identities of our controller, then inspect arguments for that child.
  for (const { pid, pgid } of directChildren(run.child.pid)) {
    if (pid !== pgid) continue;
    const command = processCommand(pid);
    if (command.includes(root) && command.includes('--test')) return pgid;
  }
}

async function unrelatedArguments(t, root) {
  const script = join(root, 'unrelated-arguments.mjs');
  await writeFile(script, "process.stdout.write('ready\\n');setTimeout(() => {}, 60000);\n");
  // Each child carries 160 KiB of padding; together they exceed the default
  // 1 MiB execFileSync buffer. These are real, separately owned
  // processes; none is a child of the controller being inspected.
  const children = [], closed = [];
  t.after(async () => {
    for (const child of children) if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
    const timer = setTimeout(() => {
      for (const child of children) if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    }, 1000);
    let deadline;
    try {
      await Promise.race([Promise.all(closed), new Promise((_, reject) => {
        deadline = setTimeout(() => reject(new Error('unrelated argv fixtures did not drain')), 3000);
      })]);
    } finally { clearTimeout(timer); clearTimeout(deadline); }
  });
  for (let at = 0; at < 8; at++) {
    const stdout = await open(join(root, `argv-${at}.stdout`), 'wx', 0o600);
    try {
      const stderr = await open(join(root, `argv-${at}.stderr`), 'wx', 0o600);
      try {
        const child = spawn(process.execPath, [script, ...Array(20).fill('p'.repeat(8192))], {
          stdio: ['ignore', stdout.fd, stderr.fd],
        });
        children.push(child);
        closed.push(new Promise(resolve => child.once('close', resolve)));
        await new Promise((resolve, reject) => { child.once('spawn', resolve); child.once('error', reject); });
      } finally { await stderr.close(); }
    } finally { await stdout.close(); }
  }
  const until = performance.now() + 3000;
  while (true) {
    assert(children.every(child => child.exitCode === null && child.signalCode === null), `argv fixture exited; see ${root}/argv-*.stderr`);
    if ((await Promise.all(children.map((_, at) => readFile(join(root, `argv-${at}.stdout`), 'utf8')))).every(text => text === 'ready\n')) break;
    assert(performance.now() < until, `argv fixtures did not become ready; see ${root}/argv-*`);await sleep(10);
  }
  return children;
}

test('actual profile verifies its selected source and completes a real one-test corpus', { timeout: 15000 }, async t => {
  const f = await fixture(t), r = f.start(), result = await r.closed;
  assert.equal(result.code, 0, r.stderr);assert.equal(result.signal, null);
  assert.match(r.stdout, /# pass 1\b/, r.stderr);assert.match(r.stderr, /dirty=false/);
  assert.equal(await readFile(join(f.root, 'executed'), 'utf8'), 'selected browser corpus executed');
  assert.match(r.stderr, /owned process group is quiescent/);
  assert.match(r.stderr, /JS accounting: status=ok discovered=1 accounted=1 missing=0 duplicate=0 unexpected=0 terminal=true tests=1 pass=1 fail=0 cancelled=0 skipped=0 todo=0 /);
  assert.match(r.stderr, /corpus_sha256=[0-9a-f]{64}/);
  const temporary = / temporary=([^\n]+)/.exec(r.stderr)?.[1];
  assert.ok(temporary);
  assert.equal(dirname(temporary), await realpath(f.root));
  await assert.rejects(realpath(temporary), { code: 'ENOENT' });
  // Chrome appends its own directory and socket below TMPDIR. Reproduce the
  // observed 42-byte parent even when this fixture runs under a short /tmp.
  const socket = join('/' + 'x'.repeat(41), basename(temporary), 'com.google.Chrome.XXXXXX', 'SingletonSocket');
  assert.ok(Buffer.byteLength(socket) < 104, 'leave space for the terminating NUL on both hosts');
  f.complete();
});

test('a released runner group observation cannot authorize signals to a reused identity', { timeout: 15000 }, async t => {
  const f = await fixture(t), loader = join(f.root, 'released-group.mjs');
  // Actual metadata and test processes run normally. After the runner's real
  // exit, model a new group occupying its released number. Record destructive
  // attempts without delivering them to a potentially unrelated group.
  await writeFile(loader, `import {ChildProcess} from 'node:child_process';
    import {writeFileSync,appendFileSync} from 'node:fs';
    if (process.argv[1]?.endsWith('/scripts/verify_js.mjs')) {
      const emit = ChildProcess.prototype.emit, kill = process.kill.bind(process);
      let released;
      ChildProcess.prototype.emit = function(event, ...args) {
        if (event === 'exit' && this.spawnargs.includes('--test')) {
          released = this.pid; writeFileSync(${JSON.stringify(join(f.root, 'released'))}, String(released));
        }
        return Reflect.apply(emit, this, [event, ...args]);
      };
      process.kill = (pid, signal) => {
        if (released && pid === -released) {
          if (signal !== 0) appendFileSync(${JSON.stringify(join(f.root, 'signals'))}, JSON.stringify(signal) + '\\n');
          return true;
        }
        return kill(pid, signal);
      };
    }
  `);
  const r = f.start({ NODE_OPTIONS: `--import=${loader}` }), result = await r.closed;
  assert.equal(result.code, 1, r.stderr); assert.equal(result.signal, null);
  assert.match(r.stdout, /# pass 1\b/, 'the actual selected corpus must execute');
  assert.ok(Number(await readFile(join(f.root, 'released'), 'utf8')) > 1);
  assert.match(r.stderr, /js_profile_containment_failed/);
  assert.doesNotMatch(r.stderr, /owned process group is quiescent/);
  let signals = '';
  try { signals = await readFile(join(f.root, 'signals'), 'utf8'); }
  catch (error) { if (error.code !== 'ENOENT') throw error; }
  assert.equal(signals, '', 'a completed runner cannot retain signal authority over its group ID');
  f.complete();
});

test('SIGTERM during stopped Git metadata drains its owned process before controller exit', { timeout: 15000 }, async t => {
  const f = await fixture(t);await f.blockIndex();const r = f.start(), pid = await metadataChild(r);
  process.kill(pid, 'SIGSTOP');r.child.kill('SIGTERM');const result = await r.closed;
  assert.equal(result.code, 130, r.stderr);assert.equal(alive(pid), false);
  if (r.ownedGroups.has(pid)) assert.throws(() => process.kill(-pid, 0), e => e.code === 'ESRCH');
  r.ownedPids.delete(pid);
  assert.match(r.stderr, /native_process_cancelled/);assert.doesNotMatch(r.stderr, /JS profile:/);
  f.complete();
});

test('blocked Git metadata reaches a real deadline without launching a test worker', { timeout: 15000 }, async t => {
  const f = await fixture(t);await f.blockIndex();const r = f.start(), pid = await metadataChild(r);
  const result = await r.closed;
  assert.equal(result.code, 1, r.stderr);assert.equal(alive(pid), false);
  if (r.ownedGroups.has(pid)) assert.throws(() => process.kill(-pid, 0), e => e.code === 'ESRCH');
  r.ownedPids.delete(pid);
  assert.match(r.stderr, /native_process_deadline/);assert.doesNotMatch(r.stderr, /JS profile:/);
  f.complete();
});

test('runtime identity mismatch refuses before a corpus is launched', { timeout: 15000 }, async t => {
  const f = await fixture(t);await writeFile(join(f.root, 'tests/node-version'), '0.0.0\n');
  const r = f.start(), result = await r.closed;
  assert.equal(result.code, 3);assert.equal(r.stdout, '');
  assert.deepEqual(JSON.parse(r.stderr), { type: 'js_verification_refusal', schema_version: 1,
    code: 'js_runtime_version_mismatch', expected_node: '0.0.0', actual_node: process.versions.node,
    scope: 'browser', corpus_started: false });
  await assert.rejects(readFile(join(f.root, 'executed')), { code: 'ENOENT' });
  await writeFile(join(f.root, 'tests/node-version'), process.versions.node + '\n');
  const permitted = f.start(), completed = await permitted.closed;
  assert.equal(completed.code, 0, permitted.stderr);
  assert.equal(await readFile(join(f.root, 'executed'), 'utf8'), 'selected browser corpus executed');
  f.complete();
});

test('runtime-only command checks the same pin before Git metadata or corpus responsibility', { timeout: 15000 }, async t => {
  const f = await fixture(t);await f.blockIndex();
  const r = f.start({}, 'runtime'), result = await r.closed;
  assert.equal(result.code, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), { type: 'js_runtime_identity', schema_version: 1,
    node: process.versions.node, corpus_started: false });
  assert.equal(r.stderr, '');
  await assert.rejects(readFile(join(f.root, 'executed')), { code: 'ENOENT' });
  f.complete();
});

test('a denied process-group probe during cancellation is containment failure, not ordinary interruption', { timeout: 15000 }, async t => {
  const f = await fixture(t, "import test from 'node:test';import {writeFileSync} from 'node:fs';test('held corpus',async()=>{writeFileSync(new URL('../../entered',import.meta.url),'ready');await new Promise(r=>setTimeout(r,60000));});\n");
  const padding = await unrelatedArguments(t, f.root);
  const loader = join(f.root, 'denied-probe.mjs');
  // Fault only the controller's OS liveness observation, after the real corpus
  // starts. Git initialization and actual TERM/KILL calls remain unchanged.
  // This is explicit fault injection, not proof of OS credential separation.
  await writeFile(loader, "import {existsSync} from 'node:fs';const original=process.kill.bind(process);process.kill=(pid,signal)=>{if(pid<0&&signal===0&&existsSync(new URL('./entered',import.meta.url)))throw Object.assign(new Error('planted denied group probe'),{code:'EPERM'});return original(pid,signal);};\n");
  const r = f.start({ NODE_OPTIONS: `--import=${loader}` });
  const until = performance.now() + 5000;
  while (true) {
    try { await readFile(join(f.root, 'entered'));break; }
    catch (e) { if (e.code !== 'ENOENT') throw e; }
    assert(performance.now() < until, r.stderr);await sleep(10);
  }
  assert(padding.every(child => child.exitCode === null && child.signalCode === null), 'long argv fixtures must remain live during observation');
  const group = testRunnerGroup(r, f.root);
  assert(group, 'actual owned test-runner group was not observed');
  r.ownedPids.add(group);r.ownedGroups.add(group);
  r.child.kill('SIGTERM');const result = await r.closed;
  assert.equal(result.code, 1, r.stderr);assert.equal(result.signal, null);
  assert.match(r.stderr, /js_profile_containment_failed.*cause=EPERM/);
  assert.doesNotMatch(r.stderr, /owned process group is quiescent/);
  // Independent unmodified observer, with a finite reap wait. Do not let the
  // injected inability to observe liveness become an untracked fixture leak.
  const drained = performance.now() + 3000;
  while (true) {
    try { process.kill(-group, 0); }
    catch (e) { if (e.code === 'ESRCH') break;throw e; }
    assert(performance.now() < drained, 'fixture group survived controller stop');await sleep(10);
  }
  r.ownedPids.delete(group);
  f.complete();
});

test('denied stop signals bound controller retirement and report unproved containment', { timeout: 18000 }, async t => {
  const f = await fixture(t, "import test from 'node:test';import {writeFileSync} from 'node:fs';test('held corpus',async()=>{writeFileSync(new URL('../../entered',import.meta.url),'ready');await new Promise(r=>setTimeout(r,60000));});\n");
  const loader = join(f.root, 'denied-signals.mjs');
  await writeFile(loader, "import {existsSync} from 'node:fs';const original=process.kill.bind(process);process.kill=(pid,signal)=>{if(pid<0&&signal!==0&&existsSync(new URL('./entered',import.meta.url)))throw Object.assign(new Error('planted denied signal'),{code:'EPERM'});return original(pid,signal);};\n");
  const r = f.start({ NODE_OPTIONS: `--import=${loader}` });
  const exited = new Promise(resolve => r.child.once('exit', (code,signal) => resolve({code,signal})));
  const until = performance.now()+5000;
  while (true) {
    try { await readFile(join(f.root,'entered'));break; }
    catch(e) { if(e.code!=='ENOENT')throw e; }
    assert(performance.now()<until,r.stderr);await sleep(10);
  }
  const group = testRunnerGroup(r, f.root);
  assert(group,'actual owned runner group not observed');r.ownedPids.add(group);r.ownedGroups.add(group);
  try {
    r.child.kill('SIGTERM');const result=await exited;
    assert.equal(result.code,1,r.stderr);assert.equal(result.signal,null);
    assert.match(r.stderr,/js_profile_containment_failed.*cause=EPERM/);
    assert.doesNotMatch(r.stderr,/owned process group is quiescent/);
    assert.doesNotThrow(()=>process.kill(-group,0),'the planted denied signals must leave a real group for the external test owner');
  } finally {
    // The injected controller cannot signal this group. Its independent fixture
    // owner can, and must reap the exact group it just observed before teardown.
    try{process.kill(-group,'SIGKILL');}catch(e){if(e.code!=='ESRCH')throw e;}
    await r.closed;
    const end=performance.now()+3000;
    while(true){try{process.kill(-group,0);}catch(e){if(e.code==='ESRCH')break;if(!(process.platform==='darwin'&&e.code==='EPERM'))throw e;}assert(performance.now()<end,'fixture group did not drain');await sleep(10);}
    r.ownedPids.delete(group);
  }
  f.complete();
});

test('auditAccounting and selectConcurrency enforce exact file coverage, counts and bounded parallelism', () => {
  const a = '/tmp/verify-js-unit-a.test.mjs', b = '/tmp/verify-js-unit-b.test.mjs', c = '/tmp/verify-js-unit-c.test.mjs';
  const sum = (file, counts, success = true) => JSON.stringify({ type: 'summary', file, success, counts });
  const dur = files => JSON.stringify({ type: 'durations', files });
  const okCounts = { tests: 2, passed: 2, failed: 0, cancelled: 0, skipped: 0, todo: 0 };
  const totalCounts = { tests: 4, passed: 4, failed: 0, cancelled: 0, skipped: 0, todo: 0 };
  const clean = auditAccounting([a, b], [sum(a, okCounts), sum(b, okCounts), sum(null, totalCounts), dur({ [a]: 120, [b]: 480 })].join('\n'));
  assert.equal(clean.ok, true);
  assert.deepEqual(clean.reasons, []);
  assert.equal(clean.discovered, 2); assert.equal(clean.accounted, 2);
  assert.deepEqual(clean.tails, { p50: 120, p95: 480, max: 480 });

  const omitted = auditAccounting([a, b], [sum(a, okCounts), sum(null, okCounts)].join('\n'));
  assert.equal(omitted.ok, false); assert.ok(omitted.reasons.includes('missing_files')); assert.equal(omitted.missing.length, 1);

  const dup = auditAccounting([a, b], [sum(a, okCounts), sum(a, okCounts), sum(b, okCounts), sum(null, { tests: 6, passed: 6, failed: 0, cancelled: 0, skipped: 0, todo: 0 })].join('\n'));
  assert.equal(dup.ok, false); assert.ok(dup.reasons.includes('duplicate_files')); assert.equal(dup.duplicates.length, 1);

  const unexpected = auditAccounting([a], [sum(a, okCounts), sum(c, okCounts), sum(null, totalCounts)].join('\n'));
  assert.equal(unexpected.ok, false); assert.ok(unexpected.reasons.includes('unexpected_files'));

  const noTerminal = auditAccounting([a], sum(a, okCounts));
  assert.equal(noTerminal.ok, false); assert.ok(noTerminal.reasons.includes('missing_terminal'));

  const dupTerminal = auditAccounting([a], [sum(a, okCounts), sum(null, okCounts), sum(null, okCounts)].join('\n'));
  assert.equal(dupTerminal.ok, false); assert.ok(dupTerminal.reasons.includes('duplicate_terminal'));

  const mismatch = auditAccounting([a, b], [sum(a, okCounts), sum(b, okCounts), sum(null, okCounts)].join('\n'));
  assert.equal(mismatch.ok, false); assert.ok(mismatch.reasons.includes('counts_mismatch'));

  const emptyFile = auditAccounting([a], [sum(a, { tests: 0, passed: 0, failed: 0, cancelled: 0, skipped: 0, todo: 0 }), sum(null, { tests: 0, passed: 0, failed: 0, cancelled: 0, skipped: 0, todo: 0 })].join('\n'));
  assert.equal(emptyFile.ok, false); assert.ok(emptyFile.reasons.includes('empty_files'));

  const malformed = auditAccounting([a], '{bad json\n' + sum(a, okCounts) + '\n' + sum(null, okCounts));
  assert.equal(malformed.ok, false); assert.ok(malformed.reasons.includes('accounting_malformed'));

  assert.equal(selectConcurrency('browser', 64), 4);
  assert.equal(selectConcurrency('browser', 2), 2);
  assert.equal(selectConcurrency('operator', 2), 2);
  assert.equal(selectConcurrency('operator', 4), 4);
  assert.equal(selectConcurrency('operator', 8), 4);
  assert.equal(selectConcurrency('operator', 16), 8);
  assert.equal(selectConcurrency('operator', 64), 8);
  assert.equal(selectConcurrency('scripts', 64), 8);
});

test('planted omitted file fails accounting despite runner exit 0 beside its permitted twin', { timeout: 20000 }, async t => {
  const f = await fixture(t, "import test from 'node:test';import {writeFileSync} from 'node:fs';test('file a',()=>{writeFileSync(new URL('../../ran-a',import.meta.url),'a');});\n");
  await writeFile(join(f.root, 'tests/browser/second.test.mjs'), "import test from 'node:test';import {writeFileSync} from 'node:fs';test('file b',()=>{writeFileSync(new URL('../../ran-b',import.meta.url),'b');});\n");
  const loader = join(f.root, 'omit-file.mjs');
  // Test-only fault injection in the controller: strip second.test.mjs from
  // accounting.ndjson when the --test runner closes so discovery sees 2 files
  // while accounting observes only 1 despite runner exit 0.
  await writeFile(loader, `import { ChildProcess } from 'node:child_process';
    import { readFileSync, writeFileSync } from 'node:fs';
    if (process.argv[1]?.endsWith('/scripts/verify_js.mjs')) {
      const emit = ChildProcess.prototype.emit;
      ChildProcess.prototype.emit = function(event, ...args) {
        if (event === 'close' && Array.isArray(this.spawnargs) && this.spawnargs.includes('--test')) {
          const dest = this.spawnargs.find(a => String(a).startsWith('--test-reporter-destination=') && String(a).endsWith('accounting.ndjson'));
          if (dest) {
            const path = dest.slice('--test-reporter-destination='.length);
            const lines = readFileSync(path, 'utf8').split('\\n').filter(Boolean).filter(line => !line.includes('second.test.mjs'));
            writeFileSync(path, lines.join('\\n') + '\\n');
          }
        }
        return Reflect.apply(emit, this, [event, ...args]);
      };
    }
  `);
  const omitted = f.start({ NODE_OPTIONS: `--import=${loader}` }), omittedResult = await omitted.closed;
  assert.equal(omittedResult.code, 1, omitted.stderr);
  assert.match(omitted.stderr, /JS accounting: status=missing_files[^\n]* discovered=2 accounted=1 missing=1 duplicate=0 unexpected=0 /);
  assert.match(omitted.stderr, /js_profile_accounting_failed/);
  assert.match(omitted.stderr, /failure artifacts retained:/);
  const retained = /failure artifacts retained: ([^\n]+)/.exec(omitted.stderr)?.[1];
  assert.ok(retained);
  await rm(retained, { recursive: true, force: true });
  // Permitted twin on the same two-file corpus completes cleanly.
  const permitted = f.start(), permittedResult = await permitted.closed;
  assert.equal(permittedResult.code, 0, permitted.stderr);
  assert.match(permitted.stderr, /JS accounting: status=ok discovered=2 accounted=2 missing=0 duplicate=0 unexpected=0 terminal=true tests=2 pass=2 fail=0 cancelled=0 skipped=0 todo=0 /);
  assert.equal(await readFile(join(f.root, 'ran-a'), 'utf8'), 'a');
  assert.equal(await readFile(join(f.root, 'ran-b'), 'utf8'), 'b');
  f.complete();
});

test('planted duplicate file summary fails accounting despite runner exit 0', { timeout: 20000 }, async t => {
  const f = await fixture(t, "import test from 'node:test';test('file a',()=>{});\n");
  await writeFile(join(f.root, 'tests/browser/second.test.mjs'), "import test from 'node:test';test('file b',()=>{});\n");
  const loader = join(f.root, 'dup-file.mjs');
  await writeFile(loader, `import { ChildProcess } from 'node:child_process';
    import { readFileSync, writeFileSync } from 'node:fs';
    if (process.argv[1]?.endsWith('/scripts/verify_js.mjs')) {
      const emit = ChildProcess.prototype.emit;
      ChildProcess.prototype.emit = function(event, ...args) {
        if (event === 'close' && Array.isArray(this.spawnargs) && this.spawnargs.includes('--test')) {
          const dest = this.spawnargs.find(a => String(a).startsWith('--test-reporter-destination=') && String(a).endsWith('accounting.ndjson'));
          if (dest) {
            const path = dest.slice('--test-reporter-destination='.length);
            const lines = readFileSync(path, 'utf8').split('\\n').filter(Boolean);
            const first = lines.find(line => line.includes('probe.test.mjs'));
            if (first) lines.unshift(first);
            writeFileSync(path, lines.join('\\n') + '\\n');
          }
        }
        return Reflect.apply(emit, this, [event, ...args]);
      };
    }
  `);
  const r = f.start({ NODE_OPTIONS: `--import=${loader}` }), result = await r.closed;
  assert.equal(result.code, 1, r.stderr);
  assert.match(r.stderr, /JS accounting: status=duplicate_files[^\n]* discovered=2 accounted=2 missing=0 duplicate=1 unexpected=0 /);
  assert.match(r.stderr, /js_profile_accounting_failed/);
  const retained = /failure artifacts retained: ([^\n]+)/.exec(r.stderr)?.[1];
  assert.ok(retained);
  await rm(retained, { recursive: true, force: true });
  f.complete();
});

test('stalled worker reaches campaign_deadline, reaps its detached group and reports missing terminal', { timeout: 20000 }, async t => {
  const f = await fixture(t, "import test from 'node:test';import {writeFileSync} from 'node:fs';test('stalled worker',async()=>{writeFileSync(new URL('../../entered',import.meta.url),'stalled');await new Promise(r=>setTimeout(r,60000));});\n");
  const loader = join(f.root, 'short-deadline.mjs');
  // Compress ONLY the controller's 600000 ms campaign deadline timer in this
  // isolated fixture so the real campaign_deadline -> SIGTERM -> quiescence path executes.
  await writeFile(loader, `if (process.argv[1]?.endsWith('/scripts/verify_js.mjs')) {
      const original = globalThis.setTimeout;
      globalThis.setTimeout = (fn, ms, ...rest) => original(fn, ms >= 500000 ? 400 : ms, ...rest);
    }
  `);
  const r = f.start({ NODE_OPTIONS: `--import=${loader}` }), result = await r.closed;
  assert.equal(result.code, 124, r.stderr);
  assert.equal(result.signal, null);
  assert.match(r.stderr, /JS verification stopping: campaign_deadline/);
  assert.match(r.stderr, /owned process group is quiescent/);
  assert.match(r.stderr, /JS accounting: status=[^\n]*missing_terminal[^\n]* discovered=1 accounted=0 missing=1 duplicate=0 unexpected=0 terminal=false /);
  assert.match(r.stderr, /remaining_processes=0/);
  const retained = /failure artifacts retained: ([^\n]+)/.exec(r.stderr)?.[1];
  assert.ok(retained);
  await rm(retained, { recursive: true, force: true });
  f.complete();
});

test('real surviving child after parent test-runner exit fails containment without signalling released group', { timeout: 20000 }, async t => {
  const sleeper = join('..', '..', 'sleeper.mjs');
  const f = await fixture(t, `import test from 'node:test';
    import { spawn } from 'node:child_process';
    import { writeFileSync } from 'node:fs';
    import { fileURLToPath } from 'node:url';
    test('spawns surviving child', () => {
      const child = spawn(process.execPath, [fileURLToPath(new URL(${JSON.stringify(sleeper)}, import.meta.url))], { stdio: 'ignore' });
      writeFileSync(new URL('../../orphan.pid', import.meta.url), String(child.pid));
      child.unref();
    });
  `);
  await writeFile(join(f.root, 'sleeper.mjs'), 'setTimeout(() => {}, 60000);\n');
  const r = f.start();
  let orphanPid = null;
  try {
    const result = await r.closed;
    orphanPid = Number((await readFile(join(f.root, 'orphan.pid'), 'utf8')).trim());
    assert.ok(Number.isSafeInteger(orphanPid) && orphanPid > 1);
    r.ownedPids.add(orphanPid);
    assert.equal(result.code, 1, r.stderr);
    assert.equal(result.signal, null);
    assert.match(r.stdout, /# pass 1\b/);
    assert.match(r.stderr, /runner exited with descendants remaining/);
    assert.match(r.stderr, /js_profile_containment_failed/);
    assert.doesNotMatch(r.stderr, /owned process group is quiescent/);
    // Controller intentionally refused to signal the released PGID; child is still alive for fixture cleanup.
    assert.equal(alive(orphanPid), true);
    const retained = /failure artifacts retained: ([^\n]+)/.exec(r.stderr)?.[1];
    assert.ok(retained);
    await rm(retained, { recursive: true, force: true });
  } finally {
    if (orphanPid && alive(orphanPid)) {
      try { process.kill(orphanPid, 'SIGKILL'); } catch (e) { if (e.code !== 'ESRCH') throw e; }
      const end = performance.now() + 3000;
      while (alive(orphanPid) && performance.now() < end) await sleep(10);
    }
    if (orphanPid) r.ownedPids.delete(orphanPid);
  }
  f.complete();
});
