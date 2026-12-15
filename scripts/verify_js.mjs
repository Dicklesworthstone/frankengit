#!/usr/bin/env node
// Test-only profile shared by browser/operator checks. This does not admit Node
// into the production dependency universe or establish live-fg coverage.
import { createHash } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { readFile, readdir, mkdtemp, realpath, chmod, rm } from 'node:fs/promises';
import { availableParallelism, tmpdir } from 'node:os';
import { resolve, relative, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { runNativeProcess } from './lib/native-process-owner.mjs';

const COUNT_KEYS = ['tests', 'passed', 'failed', 'cancelled', 'skipped', 'todo'];

function canonicalFilePath(file) {
  const absolute = resolve(file);
  try { return realpathSync(absolute); }
  catch { return absolute; }
}

function percentileMs(values, pct) {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const rank = Math.max(1, Math.ceil((pct / 100) * sorted.length));
  return Math.round(sorted[Math.min(rank - 1, sorted.length - 1)]);
}

// Self-contained Node --test reporter used alongside --test-reporter=tap so
// stdout remains pure TAP while the controller audits every discovered file.
export default async function* verifyJsAccountingReporter(source) {
  const durations = new Map();
  for await (const event of source) {
    const data = event.data ?? {};
    if ((event.type === 'test:pass' || event.type === 'test:fail') && data.nesting === 0 && typeof data.file === 'string') {
      const ms = typeof data.details?.duration_ms === 'number' && Number.isFinite(data.details.duration_ms)
        ? data.details.duration_ms : 0;
      durations.set(data.file, (durations.get(data.file) ?? 0) + ms);
    } else if (event.type === 'test:summary') {
      const c = data.counts ?? {};
      yield JSON.stringify({
        type: 'summary',
        file: typeof data.file === 'string' ? data.file : null,
        success: Boolean(data.success),
        counts: Object.fromEntries(COUNT_KEYS.map(key => [key, Number.isSafeInteger(c[key]) ? c[key] : 0])),
      }) + '\n';
    }
  }
  yield JSON.stringify({ type: 'durations', files: Object.fromEntries(durations) }) + '\n';
}

export function auditAccounting(expectedFiles, rawText) {
  const canonicalExpected = expectedFiles.map(canonicalFilePath);
  const expectedSet = new Set(canonicalExpected);
  const reasons = [];
  if (!canonicalExpected.length) reasons.push('discovered_empty');
  if (expectedSet.size !== canonicalExpected.length) reasons.push('discovered_duplicate');
  const seen = new Map();
  const fileSummaries = [];
  const terminals = [];
  let durations = {};
  let parseErrors = 0;
  for (const line of String(rawText ?? '').split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let row;
    try { row = JSON.parse(trimmed); }
    catch { parseErrors++; continue; }
    if (row?.type === 'summary' && row.counts && typeof row.counts === 'object') {
      if (row.file === null) {
        terminals.push(row);
      } else if (typeof row.file === 'string') {
        const key = canonicalFilePath(row.file);
        seen.set(key, (seen.get(key) ?? 0) + 1);
        fileSummaries.push({ ...row, file: key });
      } else {
        parseErrors++;
      }
    } else if (row?.type === 'durations' && row.files && typeof row.files === 'object') {
      durations = row.files;
    } else {
      parseErrors++;
    }
  }
  const missing = canonicalExpected.filter(file => !seen.has(file));
  const duplicates = [...seen.entries()].filter(([, count]) => count > 1).map(([file]) => file);
  const unexpected = [...seen.keys()].filter(file => !expectedSet.has(file));
  const terminal = terminals.length === 1 ? terminals[0] : null;
  const summed = Object.fromEntries(COUNT_KEYS.map(key => [
    key,
    fileSummaries.reduce((total, row) => total + (Number.isSafeInteger(row.counts[key]) ? row.counts[key] : 0), 0),
  ]));
  const emptyFiles = fileSummaries.filter(row => (row.counts.tests ?? 0) <= 0).map(row => row.file);
  const failedFiles = fileSummaries.filter(row => !row.success || row.counts.failed > 0 || row.counts.cancelled > 0).map(row => row.file);
  const countsMatch = terminal !== null && COUNT_KEYS.every(key => summed[key] === terminal.counts[key]);
  if (parseErrors > 0) reasons.push('accounting_malformed');
  if (missing.length > 0) reasons.push('missing_files');
  if (duplicates.length > 0) reasons.push('duplicate_files');
  if (unexpected.length > 0) reasons.push('unexpected_files');
  if (terminals.length === 0) reasons.push('missing_terminal');
  if (terminals.length > 1) reasons.push('duplicate_terminal');
  if (terminal !== null && !terminal.success) reasons.push('terminal_unsuccessful');
  if (terminal !== null && !countsMatch) reasons.push('counts_mismatch');
  if (emptyFiles.length > 0) reasons.push('empty_files');
  if (failedFiles.length > 0) reasons.push('failed_files');
  if (terminal !== null && terminal.counts.tests <= 0) reasons.push('empty_corpus');
  const durationValues = Object.values(durations).filter(v => typeof v === 'number' && Number.isFinite(v) && v >= 0);
  const counts = terminal ? terminal.counts : summed;
  return {
    ok: reasons.length === 0,
    reasons,
    discovered: canonicalExpected.length,
    accounted: [...seen.keys()].filter(file => expectedSet.has(file)).length,
    missing,
    duplicates,
    unexpected,
    terminal,
    counts,
    tails: {
      p50: percentileMs(durationValues, 50),
      p95: percentileMs(durationValues, 95),
      max: percentileMs(durationValues, 100),
    },
  };
}

export function selectConcurrency(scope, cores = availableParallelism()) {
  if (scope === 'browser') return Math.max(2, Math.min(4, cores));
  if (cores <= 4) return Math.max(2, cores);
  return Math.min(12, Math.max(4, Math.floor(cores / 2)));
}

async function main() {
  const root = fileURLToPath(new URL('../', import.meta.url));
  const scopes = { browser: 'tests/browser', operator: 'tests/operator', scripts: 'scripts/tests' };
  const scope = process.argv[2];
  let child, temporary, deadline, escalation, finalizer, sampler, rejectRun, containmentFailure, requested = null;
  const started = performance.now();
  const initialization = new AbortController();
  const until = started + 600000;
  const containment = cause => Object.assign(new Error('JS verification process-group containment failed'), {
    code: 'js_profile_containment_failed', cause,
  });
  const signalGroup = signal => {
    // A reaped runner no longer pins this numeric group identity. Read-only
    // presence checks may fail containment, but cannot authorize another signal.
    if (!child?.pid || child.exitCode !== null || child.signalCode !== null) return;
    try { process.kill(-child.pid, signal); }
    catch (error) { if (error.code !== 'ESRCH') containmentFailure ??= containment(error); }
  };
  const groupPresent = () => {
    try { process.kill(-child.pid, 0); return true; }
    catch (error) { if (error.code === 'ESRCH') return false; throw containment(error); }
  };
  const stop = reason => {
    if (requested !== null) return;
    requested = reason;
    console.error(`JS verification stopping: ${reason}`);
    initialization.abort();
    if (child?.pid) {
      signalGroup('SIGTERM');
      escalation = setTimeout(() => {
        signalGroup('SIGKILL');
        finalizer = setTimeout(() => {
          // Pipe/leader closure may never arrive after a denied signal. Retire
          // only our local handle and report uncertainty; do not claim cleanup.
          child.unref();
          rejectRun?.(containmentFailure ?? containment(new Error('leader did not close after stop')));
        }, 5000);
      }, 5000);
    }
  };
  const interrupt = () => stop('SIGINT');
  const terminate = () => stop('SIGTERM');
  // Install before metadata subprocesses or temporary-directory acquisition.
  process.on('SIGINT', interrupt); process.on('SIGTERM', terminate);

  async function metadata(args) {
    // No other work runs during this standalone CLI's initialization. Isolate
    // the inherited Git environment for this owned call, then restore it.
    const previous = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.startsWith('GIT_')));
    for (const key of Object.keys(previous)) delete process.env[key];
    Object.assign(process.env, { GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_OPTIONAL_LOCKS: '0' });
    try {
      const result = await runNativeProcess('/usr/bin/git', ['--no-optional-locks', '-c', 'core.fsmonitor=false', '-C', root, ...args], {
        timeoutMs: 5000, signal: initialization.signal, stdoutLimit: 1024 * 1024, stderrLimit: 65536,
      });
      if (result.code !== 0 || result.signal !== null) throw new Error('JS verification cannot read source metadata');
      return result.stdout.toString('utf8').trim();
    } finally {
      for (const key of Object.keys(process.env)) if (key.startsWith('GIT_')) delete process.env[key];
      Object.assign(process.env, previous);
    }
  }

  async function corpusDigest(files) {
    const hash = createHash('sha256');
    for (const file of files) {
      initialization.signal.throwIfAborted();
      const content = await readFile(file);
      hash.update(relative(root, file));
      hash.update('\0');
      hash.update(createHash('sha256').update(content).digest('hex'));
      hash.update('\n');
    }
    return hash.digest('hex');
  }

  async function initialize() {
    if (process.argv.length !== 3 || (!Object.hasOwn(scopes, scope) && scope !== 'runtime') || !['darwin', 'linux'].includes(process.platform)) {
      console.error('usage: node scripts/verify_js.mjs browser|operator|scripts|runtime (macOS or Linux)');
      process.exit(64);
    }
    const expected = (await readFile(join(root, 'tests/node-version'), 'utf8')).trim();
    initialization.signal.throwIfAborted();
    if (process.versions.node !== expected) {
      throw Object.assign(new Error('JS verification runtime identity mismatch'), {
        code: 'js_runtime_version_mismatch', expected, actual: process.versions.node,
      });
    }
    // Live native campaigns need the same identity check, not a second pin or a
    // second module-test controller. This explicit mode launches no test corpus.
    if (scope === 'runtime') return null;
    // The supervisor's production-entrypoint tests live beside its scripts;
    // scripts/tests alone silently omits them. Preserve the existing scope and
    // profile while including both source-owned script-test locations.
    const directories = [scopes[scope], ...(scope === 'scripts' ? ['scripts'] : [])];
    const files = [];
    for (const directory of directories) {
      for (const name of await readdir(resolve(root, directory))) {
        if (name.endsWith('.test.mjs')) files.push(join(root, directory, name));
      }
    }
    files.sort();
    if (!files.length) throw new Error('JS verification discovered no test files');
    if (new Set(files.map(canonicalFilePath)).size !== files.length) {
      throw Object.assign(new Error('JS verification discovered duplicate test files'), { code: 'js_profile_accounting_failed' });
    }
    const revision = await metadata(['rev-parse', '--verify', 'HEAD']);
    if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(revision)) throw new Error('JS verification cannot bind a source revision');
    const dirty = await metadata(['status', '--porcelain', '--untracked-files=normal']) !== '';
    initialization.signal.throwIfAborted();
    const corpusSha256 = await corpusDigest(files);
    initialization.signal.throwIfAborted();
    // Chromium creates its own directory and SingletonSocket below TMPDIR.
    // Keep the private directory short without redirecting the caller's scratch space.
    temporary = await mkdtemp(join(await realpath(tmpdir()), 'fgjs-'));
    await chmod(temporary, 0o700);
    initialization.signal.throwIfAborted();
    const runtimeFlags = scope === 'scripts' ? ['--experimental-vm-modules'] : [];
    const concurrency = selectConcurrency(scope);
    console.error(`JS profile: revision=${revision} dirty=${dirty} node=${expected} host=${process.platform}/${process.arch} scope=${scope} files=${files.length} vm_modules=${runtimeFlags.length > 0} concurrency=${concurrency} test_timeout_ms=300000 campaign_timeout_ms=600000 corpus_sha256=${corpusSha256} temporary=${temporary}`);
    return { files, runtimeFlags, concurrency, corpusSha256 };
  }

  let code = 1;
  try {
    deadline = setTimeout(() => stop('campaign_deadline'), Math.max(1, Math.ceil(until - performance.now())));
    const profile = await initialize();
    if (profile === null) {
      console.log(JSON.stringify({ type: 'js_runtime_identity', schema_version: 1,
        node: process.versions.node, corpus_started: false }));
      code = 0;
    } else {
      const { files, runtimeFlags, concurrency, corpusSha256 } = profile;
      const accountPath = join(temporary, 'accounting.ndjson');
      const reporterPath = fileURLToPath(import.meta.url);
      const testEnvironment = { ...process.env, TMPDIR: temporary, TMP: temporary, TEMP: temporary };
      // This is a new isolated runner, even when invoked by another node:test
      // process. Inheriting its internal context makes Node skip a recursive run.
      delete testEnvironment.NODE_TEST_CONTEXT;
      child = spawn(process.execPath, [
        ...runtimeFlags, '--test',
        '--test-reporter=tap', '--test-reporter-destination=stdout',
        `--test-reporter=${reporterPath}`, `--test-reporter-destination=${accountPath}`,
        `--test-concurrency=${concurrency}`, '--test-timeout=300000', ...files,
      ], {
        cwd: root, detached: true, stdio: 'inherit',
        env: testEnvironment,
      });
      let peakActiveChildren = process.platform === 'linux' ? 0 : null;
      if (process.platform === 'linux' && child.pid) {
        const procPath = `/proc/${child.pid}/task/${child.pid}/children`;
        const sample = async () => {
          try {
            const raw = (await readFile(procPath, 'utf8')).trim();
            const active = raw ? raw.split(/\s+/).length : 0;
            if (active > peakActiveChildren) peakActiveChildren = active;
          } catch { /* Runner exited or /proc unavailable. */ }
        };
        sampler = setInterval(sample, 100);
        sampler.unref();
        void sample();
      }
      code = await new Promise((resolveRun, reject) => {
        rejectRun = reject;
        child.once('error', reject);
        child.once('close', (status, signal) => {
          if (requested === null && performance.now() >= until) requested = 'campaign_deadline';
          resolveRun(requested === 'campaign_deadline' ? 124 : requested ? 130 : status ?? (signal ? 1 : 0));
        });
      });
      clearInterval(sampler); sampler = undefined;
      if (containmentFailure) throw containmentFailure;
      if (groupPresent()) {
        console.error('JS verification runner exited with descendants remaining');
        if (code === 0) code = 1;
        signalGroup('SIGKILL');
        const drainUntil = performance.now() + 5000;
        while (groupPresent()) {
          if (containmentFailure) throw containmentFailure;
          if (performance.now() >= drainUntil) throw containment(new Error('process group did not reach quiescence'));
          await new Promise(resolveWait => setTimeout(resolveWait, 25));
        }
      }
      console.error('JS verification owned process group is quiescent');
      let rawAccounting = '';
      try { rawAccounting = await readFile(accountPath, 'utf8'); }
      catch (error) { if (error.code !== 'ENOENT') throw error; }
      const audit = auditAccounting(files, rawAccounting);
      const elapsedMs = Math.max(0, Math.round(performance.now() - started));
      console.error(
        `JS accounting: status=${audit.ok ? 'ok' : audit.reasons.join(',')} discovered=${audit.discovered} accounted=${audit.accounted} missing=${audit.missing.length} ` +
        `duplicate=${audit.duplicates.length} unexpected=${audit.unexpected.length} terminal=${audit.terminal !== null} ` +
        `tests=${audit.counts.tests} pass=${audit.counts.passed} fail=${audit.counts.failed} cancelled=${audit.counts.cancelled} ` +
        `skipped=${audit.counts.skipped} todo=${audit.counts.todo} peak_active_children=${peakActiveChildren ?? 'unavailable'} ` +
        `file_p50_ms=${audit.tails.p50} file_p95_ms=${audit.tails.p95} file_max_ms=${audit.tails.max} ` +
        `elapsed_ms=${elapsedMs} remaining_processes=0 corpus_sha256=${corpusSha256}`
      );
      if (code === 0 && !audit.ok) {
        throw Object.assign(new Error(`JS verification file accounting failed (${audit.reasons.join(',')})`), {
          code: 'js_profile_accounting_failed',
        });
      }
    }
  } catch (error) {
    if (error.code === 'js_runtime_version_mismatch') {
      code = 3;
      console.error(JSON.stringify({ type: 'js_verification_refusal', schema_version: 1,
        code: error.code, expected_node: error.expected, actual_node: error.actual, scope, corpus_started: false }));
    } else {
      if (error.code === 'js_profile_containment_failed' && child?.pid) signalGroup('SIGKILL');
      code = ['native_process_containment_failed', 'js_profile_containment_failed', 'js_profile_accounting_failed'].includes(error.code)
        ? 1 : requested === 'campaign_deadline' ? 124 : requested ? 130 : 1;
      console.error(`JS verification failed: ${error.code ?? error.message}${error.cause?.code ? ` cause=${error.cause.code}` : ''}`);
    }
  } finally {
    clearTimeout(deadline); clearTimeout(escalation); clearTimeout(finalizer); clearInterval(sampler);
    process.off('SIGINT', interrupt); process.off('SIGTERM', terminate);
    if (temporary) {
      if (code === 0) await rm(temporary, { recursive: true, force: true });
      else console.error(`JS verification failure artifacts retained: ${temporary}`);
    }
  }
  process.exitCode = code;
}

let isMain = false;
try {
  isMain = Boolean(process.argv[1]) &&
    realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url));
} catch { isMain = false; }
if (isMain) await main();
