#!/usr/bin/env node
// Repository code is executed only after the operator selects the trusted-host profile.
import { pathToFileURL } from 'node:url';
import { loadConfiguration, once, reconcile, serve, status } from './operator/workflow_watch.mjs';
import { artifactBindCommand, artifactDownloadCommand, artifactListCommand, artifactVerifyCommand, ArtifactDownloadError } from './operator/workflow_artifact_download.mjs';

const USAGE = `usage: node scripts/fg_workflow_watch.mjs <once|serve|status|reconcile> --config <absolute-private-file> --trusted-local
  [--poll-millis <100..60000> --max-polls <1..1000000>] (serve only)

node scripts/fg_workflow_watch.mjs artifact-list --watch-config PRIVATE_JSON --watch-id WATCH_ID
  [--limit 1..32] [--after SELECTOR] [--timeout-ms 1..300000]
Lists retained observations for one settled watch record from status. Copy a selector
from items, or use next_after to continue in the same report. No payloads are read from the store.
node scripts/fg_workflow_watch.mjs artifact-download --watch-config PRIVATE_JSON --watch-id WATCH_ID
  --select SELECTOR --endpoint REPOSITORY_URL --token-file PRIVATE_TOKEN --output NEW_PRIVATE_FILE
  [--timeout-ms 1..300000] [--ca-file PRIVATE_PEM]
node scripts/fg_workflow_watch.mjs artifact-verify --watch-config PRIVATE_JSON --watch-id WATCH_ID
  --select SELECTOR --output EXISTING_PRIVATE_FILE [--timeout-ms 1..300000]
Both commands check the original job receipt and attempt against the settled report.
Supply the endpoint independently. Verification runs offline.
node scripts/fg_workflow_watch.mjs artifact-bind --watch-config PRIVATE_JSON --watch-id WATCH_ID
  --select FILE_SELECTOR --consumer-config PRIVATE_WATCH_JSON --artifact-root PRIVATE_DIR
  --workflow-path-hex HEX --consumer-job JOB --destination-hex HEX --output NEW_PRIVATE_WATCH_JSON
  [--total-delivery-mib 1..512] [--timeout-ms 1..300000]
Adds a retained input to a copy of a fresh consumer watch configuration. Set the
allowance only on the first input. No job runs and no payload is read. Review before dispatch.
For a bound supervisor, replace --watch-config PRIVATE_JSON in any of these four
commands with --supervisor-config PRIVATE_JSON --lane NAME.
Select the run using either --watch-id WATCH_ID or --commit FULL_OID. The latter
also accepts a matching sha1: or sha256: prefix. No branch or abbreviation lookup.

node scripts/fg_workflow_watch.mjs artifact-download --input PRIVATE_JSON
  --receipt PRIVATE_JOB_ARTIFACTS_JSON --token-file PRIVATE_TOKEN --output NEW_PRIVATE_FILE
  [--timeout-ms 1..300000] [--ca-file PRIVATE_PEM]
Downloads one explicitly selected retained file or step stream through the native artifact API.
Input: endpoint, scope {tenant_id, repository_id, repository_incarnation_id,
trust_domain:"trusted-workflow-local-owner"}, job_id_hex, path_hex.
For logs, replace path_hex with step_index (nonnegative JSON integer) and
stream ("stdout" or "stderr"); select the matching job-NNN-logs.json receipt.
Retained log completeness/outcomes remain receipt observations, never check authority.
Whole bytes, length, SHA256 and scope must match before create-only 0600 publication.
No local storage root or native executable is required for this read-only command.
Artifacts and receipt assertions do not prove job success or authorize execution.

node scripts/fg_workflow_watch.mjs artifact-verify --input PRIVATE_JSON
  --receipt PRIVATE_JOB_ARTIFACTS_JSON --output EXISTING_PRIVATE_FILE [--timeout-ms 1..300000]
Checks the existing file's exact length and SHA256 against the original receipt while offline.

Observe one selected branch and dispatch its previously unseen commit through fg.
The configuration must explicitly trust selected branch code with host-user privileges.
This is an external operator, NOT a hostile-code sandbox or an accepted-push feed.
Each commit runs at most once per retained watcher configuration. Intermediate tips
between observations may be missed. All native source/incarnation pins are retained.

An unresolved run blocks new execution. Reconcile reads its original native report;
it never replays children, publishes a check, resets IDs, or steals an owner lock.
SIGTERM/SIGINT stop new work and drain active native dispatch within its watchdog.
A forced watchdog termination retains the lock and makes no containment claim.

Exit 0: idle, no matching workflows, or observed native success; 1: observed failure or settled stop;
2: invalid input or unavailable observation; 3: pending execution/containment unknown.
Native success is NOT a verified required check. See docs/TRUSTED_WORKFLOW_WATCH.md.`;
function write(stream, value) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      const error = new Error('Watcher output deadline exceeded; original custody retained.');
      stream.destroy(error); onError(error);
    }, 10_000);
    const onError = error => { clearTimeout(timer); reject(error); };
    const cleanup = () => { clearTimeout(timer); stream.removeListener('error', onError); };
    stream.once('error', onError);
    stream.write(`${JSON.stringify(value)}\n`, error => {
      if (error) onError(error); // Keep the listener for Node's subsequent error event.
      else { cleanup(); resolve(); }
    });
  });
}
const artifactCommands = {
  'artifact-bind': ['bind', artifactBindCommand],
  'artifact-download': ['download', artifactDownloadCommand],
  'artifact-verify': ['verification', artifactVerifyCommand],
  'artifact-list': ['list', artifactListCommand],
};
export async function main(args, { stdout = process.stdout, stderr = process.stderr } = {}) {
  if (args.length === 1 && args[0] === '--help') { await write(stdout, { usage: USAGE }); return 0; }
  if (Object.hasOwn(artifactCommands, args[0])) {
    const [kind, command] = artifactCommands[args[0]];
    const stop = new AbortController(), abort = () => stop.abort();
    process.on('SIGTERM', abort); process.on('SIGINT', abort);
    try {
      const value = await command(args.slice(1), { signal: stop.signal });
      await write(stdout, value); return 0;
    } catch (error) {
      const code = error instanceof ArtifactDownloadError ? error.code : `artifact_${kind}_local_or_output_failure`;
      try { await write(stderr, { type: `workflow_artifact_${kind}_error`, schema_version: 1, code,
        ...(kind === 'download' || kind === 'bind' ? { output_may_exist: true } : { read_only: true }),
        execution_performed: false, canonical_repository_published: false }); } catch { /* Preserve any published file. */ }
      return /cancelled|timeout|local_or_output/.test(code) ? 3 : 2;
    } finally { process.removeListener('SIGTERM', abort); process.removeListener('SIGINT', abort); }
  }
  if (![4, 6, 8].includes(args.length) || !['once', 'serve', 'status', 'reconcile'].includes(args[0]) ||
      args[1] !== '--config' || args[3] !== '--trusted-local' || (args[0] !== 'serve' && args.length !== 4)) {
    await write(stderr, { error: USAGE }); return 2;
  }
  const loop = {}, seen = new Set();
  for (let i = 4; i < args.length; i += 2) {
    if (!['--poll-millis', '--max-polls'].includes(args[i]) || seen.has(args[i]) || !/^[1-9][0-9]{0,6}$/.test(args[i + 1])) {
      await write(stderr, { error: USAGE }); return 2;
    }
    seen.add(args[i]); loop[args[i] === '--poll-millis' ? 'pollMs' : 'maxPolls'] = Number(args[i + 1]);
  }
  const stop = new AbortController(), abort = () => stop.abort(new Error('Watcher stop requested; retain original run custody.'));
  process.on('SIGTERM', abort); process.on('SIGINT', abort);
  let value;
  try {
    const config = await loadConfiguration(args[2]);
    value = await (args[0] === 'once' ? once(config, { signal: stop.signal })
      : args[0] === 'serve' ? serve(config, { ...loop, signal: stop.signal, onObservation: event => write(stdout, event) })
      : args[0] === 'status' ? status(config) : reconcile(config, { signal: stop.signal }));
    await write(stdout, value);
    if (value.records?.some(row => ['execution_unknown', 'queued'].includes(row.state))) return 3;
    return ['observed_failed', 'observed_stopped'].includes(value.outcome) || value.failed_runs > 0 || value.stopped_runs > 0 ? 1 : 0;
  } catch (error) {
    const diagnostic = { type: 'workflow_watch_error', schema_version: 1, message: error.message,
      execution_retried: false, absence_proves_non_execution: false,
      ...(error.cleanup_error ? { cleanup_error: error.cleanup_error } : {}),
      ...(error.native_stderr_hex ? { native_stderr_hex: error.native_stderr_hex } : {}),
      ...(value || error.retained_observation ? { retained_observation: value ?? error.retained_observation } : {}) };
    try { await write(stderr, diagnostic); } catch { /* Custody files remain the recovery source. */ }
    return error.containment_unknown || /unresolved|incomplete|Dispatch unresolved|stop requested/i.test(error.message) ? 3 : 2;
  } finally { process.removeListener('SIGTERM', abort); process.removeListener('SIGINT', abort); }
}
// main has awaited its owners, output callbacks and finalizers. A failed stdio
// write may still keep Node alive after its deadline unless the CLI exits.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exit(await main(process.argv.slice(2)));
