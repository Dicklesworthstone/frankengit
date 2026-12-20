#!/usr/bin/env node
// Explicit trusted-local publication of retained job observations. No workflow execution.
import { pathToFileURL } from 'node:url';
import { loadConfiguration } from './operator/workflow_watch.mjs';
import { dirname } from 'node:path';
import { absolute, directory, readPrivate } from './operator/workflow_watch_io.mjs';
import { configuration, once, serve, status, recover } from './operator/workflow_check_publish.mjs';
import { nativeController } from './operator/workflow_supervisor.mjs';
import { ANCESTOR_SOURCE_POLICY, digest } from './operator/workflow_check_protocol.mjs';

const USAGE = `usage: node scripts/fg_workflow_checks.mjs <once|serve|resume|status|recover>
  --watch-config <absolute-private-watcher-config> --state <absolute-private-empty-directory>
  --principal-id <original-local-publisher-id> --trusted-local
  [--max-publications <1..128>] (once/resume/serve)
  [--reconcile-completed] (once only)
  [--allow-ancestor] (standalone selection only)
  [--poll-millis <100..60000> --max-polls <1..1000000>] (serve only)
  [--watch-id <saved-watch-id>] (status only)
  --endpoint <https-repository-url> --token-file <absolute-private-token> (recover)
  [--request-sha256 <saved-start-digest>] (recover only)
  --supervisor-config <absolute-private-config> --lane <bound-name> --trusted-local
    (once/resume/status/recover only, replaces --watch-config, --state and --principal-id)
  [--ca-file <absolute-private-PEM>] (recover; TLS verification stays enabled)
  [--max-lookups <1..128> --timeout-ms <1..660000> --request-timeout-ms <1..300000>] (recover)

Publish completed watcher jobs through native fg workflow recover/publish.
With --reconcile-completed, once verifies the interrupted watcher's original
completion before planning new publications and leaves its owner lock in place.
The original journal IDs, snapshots, facts and publication keys are saved before
admission. The default requires the exact current branch tip. Explicit
--allow-ancestor lets native admission verify that the saved commit is still
reachable from the same branch. Use the original selection on resume and recover.
Resume reuses saved requests and NEVER runs a workflow. Uncertain publication
stops automatic work; use resume explicitly with the original principal.
Status --watch-id adds offline job details for one saved run. Use its
request_sha256 with recover --request-sha256 to query only that started job.
Both commands keep all saved runs in the summary and exit status.
Recover uses only the original saved keys and the remote outcome API. It needs
no fg executable, local node, source checkout or workflow files, and sends no
publication. The current token must identify the original publisher principal
with outcomes-read permission. HTTP is permitted only on numeric loopback.
The first endpoint is retained independently; a later invocation cannot change it.
A retained publisher lock is neither bypassed for writes nor cleared by recovery.
Verified successful jobs publish success; skipped jobs remain action_required.
Saved custody still reports action_required for both. Publication grants no merge permission.
SIGTERM/SIGINT drain the active native publisher. Owner locks are never stolen.

Exit 0: all selected publications settled as committed (or no work);
1: at least one canonical refusal; 2: input/read failure;
3: publication pending/unknown or a reached work limit; 4: terminal known but
local cleanup/output failed. Status describes historical local observations.
See docs/TRUSTED_WORKFLOW_CHECK_AUTOMATION.md and
docs/WORKFLOW_CHECK_OUTCOME_RECOVERY.md.`;
async function write(stream, value) {
  const text = `${JSON.stringify(value)}\n`;
  if (Buffer.byteLength(text) > 4 * 1024 * 1024) throw new Error('Workflow check output exceeds limit.');
  return new Promise((resolve, reject) => {
    const error = cause => { clearTimeout(timer); reject(cause); };
    const timer = setTimeout(() => { const cause = new Error('Workflow check output deadline exceeded.'); stream.destroy(cause); error(cause); }, 10_000);
    stream.once('error', error);
    stream.write(text, cause => {
      if (cause) error(cause);
      else { clearTimeout(timer); stream.removeListener('error', error); resolve(); }
    });
  });
}
function options(args) {
  if (!['once', 'serve', 'resume', 'status', 'recover'].includes(args[0]) || args.length > 24 ||
      args.some(arg => typeof arg !== 'string' || arg.length > 8192 || arg.includes('\0')) || args.reduce((n, arg) => n + arg.length, 0) > 65536) throw new Error(USAGE);
  const fields = new Map();
  const publisherFlags = ['--watch-config', '--state', '--principal-id'];
  const supervisorFlags = ['--supervisor-config', '--lane'];
  const switches = ['--trusted-local', '--reconcile-completed', '--allow-ancestor'];
  const recoveryFlags = ['--endpoint', '--token-file', '--ca-file', '--request-sha256', '--max-lookups', '--timeout-ms', '--request-timeout-ms'];
  const supported = new Set([...publisherFlags, ...supervisorFlags, ...switches, ...recoveryFlags,
    '--watch-id', '--max-publications', '--poll-millis', '--max-polls']);
  for (let index = 1; index < args.length;) {
    const flag = args[index++];
    if (!supported.has(flag) || fields.has(flag)) throw new Error(USAGE);
    const value = switches.includes(flag) ? true : args[index++];
    if (value === undefined || value === '' || (typeof value === 'string' && value.startsWith('--'))) throw new Error(USAGE);
    fields.set(flag, value);
  }
  if (!fields.has('--trusted-local')) throw new Error(USAGE);
  if (fields.has('--watch-id')) {
    if (args[0] !== 'status') throw new Error(USAGE);
    digest(fields.get('--watch-id'));
  }
  if (fields.has('--reconcile-completed') && args[0] !== 'once') throw new Error(USAGE);
  if (supervisorFlags.some(flag => fields.has(flag))) {
    if (!['once', 'resume', 'status', 'recover'].includes(args[0]) || !supervisorFlags.every(flag => fields.has(flag)) ||
        publisherFlags.some(flag => fields.has(flag)) || fields.has('--allow-ancestor')) throw new Error(USAGE);
  } else if (!publisherFlags.every(flag => fields.has(flag))) throw new Error(USAGE);
  if (args[0] !== 'serve' && (fields.has('--poll-millis') || fields.has('--max-polls')) || args[0] === 'status' && fields.has('--max-publications')) throw new Error(USAGE);
  if (args[0] === 'recover' ? !fields.has('--endpoint') || !fields.has('--token-file') || fields.has('--max-publications')
    : recoveryFlags.some(flag => fields.has(flag))) throw new Error(USAGE);
  const loop = {};
  if (fields.has('--request-sha256')) loop.requestSha256 = digest(fields.get('--request-sha256'));
  for (const [flag, name, min, max] of [['--poll-millis', 'pollMs', 100, 60000], ['--max-polls', 'maxPolls', 1, 1000000], ['--max-publications', 'maxPublications', 1, 128],
    ['--max-lookups', 'maxLookups', 1, 128], ['--timeout-ms', 'timeoutMs', 1, 660000], ['--request-timeout-ms', 'requestTimeoutMs', 1, 300000]]) {
    if (!fields.has(flag)) continue;
    const value = fields.get(flag);
    if (!/^[1-9][0-9]{0,6}$/.test(value) || Number(value) < min || Number(value) > max) throw new Error(USAGE);
    loop[name] = Number(value);
  }
  return { operation: args[0], fields, loop };
}
export async function main(args, { stdout = process.stdout, stderr = process.stderr } = {}) {
  const stop = new AbortController(), abort = () => stop.abort(new Error('Workflow check stop requested; original publication responsibility retained.'));
  process.on('SIGTERM', abort); process.on('SIGINT', abort);
  let result;
  try {
    if (args.length === 1 && args[0] === '--help') { await write(stdout, { usage: USAGE }); return 0; }
    const { operation, fields, loop } = options(args);
    let config;
    if (fields.has('--supervisor-config')) {
      const supervisor = await nativeController();
      config = await supervisor.loadBoundPublisher(fields.get('--supervisor-config'), fields.get('--lane'));
    } else {
      config = configuration({ schema: 'frankengit-workflow-check-publisher-v1',
        watch: await loadConfiguration(fields.get('--watch-config')), state_directory: fields.get('--state'), principal_id: fields.get('--principal-id'),
        ...(fields.has('--allow-ancestor') ? { source_policy: ANCESTOR_SOURCE_POLICY } : {}) });
    }
    const request = { ...loop, signal: stop.signal, onObservation: value => write(stdout, value) };
    let token, ca;
    if (operation === 'recover') {
      const tokenPath = absolute(fields.get('--token-file')); await directory(dirname(tokenPath));
      const match = /^([0-9a-f]{64})(?:\r?\n)?$(?![\s\S])/.exec((await readPrivate(tokenPath, 66)).toString('utf8'));
      if (!match) throw new Error('Token file must contain one lowercase hexadecimal token.');
      token = match[1];
      if (fields.has('--ca-file')) {
        const path = absolute(fields.get('--ca-file')); await directory(dirname(path)); ca = await readPrivate(path, 128 * 1024);
      }
    }
    result = await (operation === 'recover' ? recover(config, fields.get('--endpoint'), token, { ...request, ca })
      : operation === 'status' ? status(config, () => stop.signal.throwIfAborted(), fields.get('--watch-id'))
      : operation === 'serve' ? serve(config, request)
      : once(config, { ...request, resume: operation === 'resume', reconcileCompleted: fields.has('--reconcile-completed') }));
    await write(stdout, result);
    const view = result.last ?? result;
    if (view.limit_reached || view.runs?.some(run => run.pending > 0)) return 3;
    return view.runs?.some(run => run.refused > 0) ? 1 : 0;
  } catch (error) {
    const retained = result ?? error.retained_operation;
    try { await write(stderr, { type: 'workflow_check_error', schema_version: 1, message: error.message,
      execution_retried: false, absence_proves_non_commit: false, publication_unknown: error.publication_unknown === true || error.outcomeUnknown === true,
      ...(error.cleanup_error ? { cleanup_error: error.cleanup_error } : {}),
      ...(error.retained_terminal ? { retained_terminal: error.retained_terminal } : {}),
      ...(retained ? { retained_operation: retained } : {}),
      ...(error.retained_recovery ? { retained_recovery: error.retained_recovery } : {}),
      ...(error.native_stderr_hex ? { native_stderr_hex: error.native_stderr_hex } : {}) }); } catch { /* Original custody remains. */ }
    const recoveredTerminalKnown = error.retained_recovery?.runs?.some(run => run.committed > 0 || run.refused > 0);
    return error.retained_terminal || retained || (recoveredTerminalKnown && !error.outcomeUnknown) ? 4 : error.publication_unknown || error.outcomeUnknown || error.containment_unknown || /unresolved|stop requested/i.test(error.message) ? 3 : 2;
  } finally { process.removeListener('SIGTERM', abort); process.removeListener('SIGINT', abort); }
}
// main has awaited its owners, output callbacks and finalizers. A failed stdio
// write may still keep Node alive after its deadline unless the CLI exits.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exit(await main(process.argv.slice(2)));
