// External trusted-local automation. Rust owns Git, workflow execution and authority.
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { lstat } from 'node:fs/promises';
import { setTimeout as sleep } from 'node:timers/promises';
import { absolute, contains, directory, executable, fail, lock, names, parseJson,
  readPrivate, releaseOwner, runNative, writeNew } from './workflow_watch_io.mjs';
import { artifactArguments, artifactConfiguration, verifyArtifactContract, verifyArtifactWorkflows } from './workflow_watch_artifacts.mjs';
import { verifyArtifactReceipts } from './workflow_artifact_report.mjs';

const hex = bytes => Buffer.from(bytes).toString('hex');
const encode = value => Buffer.from(`${JSON.stringify(value)}\n`);
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const UNCLOSED_REPLY = 'frankengit-workflow-watch-reply-unclosed-v1';
const UNCLOSED_MESSAGE = 'Native dispatch reported failed node finalization. Execution remains unresolved.';
function object(value, message = 'Expected a JSON record.') {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail(message);
  return value;
}
function keys(value, allowed) {
  object(value);
  if (Object.keys(value).some(key => !allowed.includes(key)) || allowed.some(key => !Object.hasOwn(value, key))) fail('Missing or unsupported watcher fields.');
}
function bounded(value, max, label) {
  if (typeof value !== 'string' || !value || Buffer.byteLength(value) > max || /[\0-\x1f\x7f]/u.test(value)) fail(`Invalid ${label}.`);
  return value;
}
function number(value, min, max) {
  if (!Number.isSafeInteger(value) || value < min || value > max) fail('Invalid bounded watcher counter.');
  return value;
}
const id = value => { if (typeof value !== 'string' || !/^[0-9a-f]{32}$/.test(value)) fail('Invalid repository identity.'); return value; };
function bytes(value, maximum = 4096) {
  if (typeof value !== 'string' || !value || value.length > maximum * 2 || !/^(?:[0-9a-f]{2})+$/.test(value)) fail('Expected bounded lowercase path bytes.');
  return Buffer.from(value, 'hex');
}
function pathBytes(value, branch = false) {
  const raw = bytes(value, branch ? 1024 : 4096);
  // Split bytes, not hex digits: a byte pair may straddle a textual "2f".
  const components = []; let start = 0;
  for (let end = 0; end <= raw.length; end++) if (end === raw.length || raw[end] === 47) { components.push(raw.subarray(start, end)); start = end + 1; }
  if (raw.includes(0) || components.some(part => !part.length || part.equals(Buffer.from('.')) || part.equals(Buffer.from('..')) ||
      (part.length === 4 && part[0] === 46 && (part[1] | 32) === 103 && (part[2] | 32) === 105 && (part[3] | 32) === 116))) fail('Unsafe native path.');
  if (branch && (!raw.subarray(0, 11).equals(Buffer.from('refs/heads/')) ||
      raw.some(b => b <= 32 || b === 127 || Buffer.from('~^:?*[\\').includes(b)) ||
      raw.includes(Buffer.from('..')) || raw.includes(Buffer.from('@{')) || raw.at(-1) === 46 ||
      components.some(part => part[0] === 46 || part.subarray(-5).equals(Buffer.from('.lock'))))) fail('A complete native branch reference is required.');
  return value;
}
function oid(value, format) {
  const raw = typeof value === 'string' && value.startsWith(`${format}:`) ? value.slice(format.length + 1) : value;
  if (typeof raw !== 'string' || !new RegExp(`^[0-9a-f]{${format === 'sha1' ? 40 : 64}}$`).test(raw) || /^0+$/.test(raw)) fail('Native object format or identity mismatch.');
  return raw;
}
const head = value => { if (typeof value !== 'string' || !/^alg:2:[0-9a-f]{64}$/.test(value)) fail('Unsupported native snapshot token.'); return value; };
const SETTLED_STOPS = ['request_stopped', 'output_budget_exhausted', 'workflow_refused', 'workflow_timed_out', 'workflow_output_limit',
  'workflow_containment_failure'];
// The native runner saw every process of such a step end, and keeps its folder.
const FORCED_ENDS = ['cancelled', 'timed_out', 'output_limit', 'containment_failure'];
const CONFIG = ['schema', 'fg', 'storage_root', 'tenant_id', 'repository_id', 'repository_incarnation',
  'object_format', 'ref_hex', 'workflow_directory_hex', 'input_prefixes_hex', 'event', 'state_directory', 'run_parent', 'max_runs', 'trust'];
export function configuration(value) {
  keys(value, Object.hasOwn(object(value), 'artifacts') ? [...CONFIG, 'artifacts'] : CONFIG);
  if (process.platform !== 'linux' || value.schema !== 'frankengit-workflow-watch-v1' ||
      value.trust !== 'selected-branch-host-execution' || !['push', 'workflow_dispatch'].includes(value.event) ||
      !['sha1', 'sha256'].includes(value.object_format)) fail('Select the explicit trusted-local Linux workflow profile.');
  const result = Object.fromEntries(CONFIG.map(key => [key, value[key]]));
  for (const key of ['fg', 'storage_root', 'state_directory', 'run_parent']) absolute(result[key]);
  for (const key of ['tenant_id', 'repository_id', 'repository_incarnation']) id(result[key]);
  pathBytes(result.ref_hex, true); pathBytes(result.workflow_directory_hex);
  const prefixes = result.input_prefixes_hex;
  if (!Array.isArray(prefixes) || !prefixes.length || prefixes.length > 1024) fail('Choose explicit bounded workflow inputs.');
  let prefixBytes = 0;
  result.input_prefixes_hex = prefixes.map(value => {
    pathBytes(value); const raw = bytes(value), components = raw.toString('latin1').split('/');
    if (components.length > 64 || components.some(part => part.length > 255)) fail('Workflow input path exceeds native component bounds.');
    if ((prefixBytes += raw.length) > 64 * 1024) fail('Workflow source input paths exceed 64 KiB.');
    return value;
  }).sort();
  const selectedPrefixes = new Set(result.input_prefixes_hex);
  for (const value of result.input_prefixes_hex) {
    const raw = bytes(value);
    for (let at = 0; at < raw.length; at++) if (raw[at] === 47 && selectedPrefixes.has(raw.subarray(0, at).toString('hex'))) {
      fail('Workflow source input prefixes overlap.');
    }
  }
  if (new Set(prefixes).size !== prefixes.length || !prefixes.some(prefix =>
      result.workflow_directory_hex === prefix || result.workflow_directory_hex.startsWith(`${prefix}2f`))) fail('Workflow directory must be included exactly once in selected inputs.');
  if (Object.hasOwn(value, 'artifacts')) result.artifacts = artifactConfiguration(value.artifacts, pathBytes, result.workflow_directory_hex);
  number(result.max_runs, 1, 4096);
  const dirs = [result.storage_root, result.state_directory, result.run_parent, ...(result.artifacts ? [result.artifacts.root] : [])];
  for (let a = 0; a < dirs.length; a++) for (let b = a + 1; b < dirs.length; b++) {
    if (contains(dirs[a], dirs[b]) || contains(dirs[b], dirs[a])) fail('Native storage, run parent and watcher custody must be disjoint.');
  }
  if (result.artifacts && (contains(result.artifacts.root, result.fg) || contains(result.fg, result.artifacts.root))) fail('Artifact custody and the native executable must be disjoint.');
  if (encode(result).length > 128 * 1024) fail('Watcher configuration exceeds its byte limit.');
  Object.freeze(result.input_prefixes_hex);
  return Object.freeze(result);
}
export async function loadConfiguration(path) { return configuration(parseJson(await readPrivate(path, 128 * 1024))); }
async function preflight(config, mode = 'execute') {
  await directory(config.state_directory);
  if (mode !== 'status') await directory(config.run_parent);
  if (mode === 'execute') {
    await directory(config.storage_root, false); await executable(config.fg);
    if (config.artifacts) await directory(config.artifacts.root);
  }
}
// Shared by dispatch and offline selection. A derived key only locates a
// record. The bound inventory and original report still have to agree.
export function watchIdentity(config, value) {
  const commit = oid(value, config.object_format), configuration_sha256 = digest(encode(config));
  const id = digest(Buffer.from(`frankengit/workflow-watch-observed-commit/v1\0${configuration_sha256}\0${commit}`));
  return { id, configuration_sha256, commit };
}
function intentFor(config, selected) {
  const { id, configuration_sha256, commit } = watchIdentity(config, selected.commit);
  return { schema: 'frankengit-workflow-watch-intent-v1', id, configuration_sha256,
    run_id: id.slice(0, 32), snapshot_token: selected.snapshot_token, source_head: selected.source_head,
    commit, trigger_provenance: 'observed_branch_tip_not_push_event' };
}
function validateIntent(config, value) {
  keys(value, ['schema', 'id', 'configuration_sha256', 'run_id', 'snapshot_token', 'source_head', 'commit', 'trigger_provenance']);
  head(value.snapshot_token); bounded(value.source_head, 256, 'source head');
  const expected = intentFor(config, value);
  if (!encode(expected).equals(encode(value))) fail('Retained watcher intent changed scope or identity.');
  return value;
}
function paths(config, intent) {
  return { intent: join(config.state_directory, `intent-${intent.id}.json`),
    started: join(config.state_directory, `started-${intent.id}.json`),
    reply: join(config.state_directory, `reply-${intent.id}.json`),
    result: join(config.state_directory, `result-${intent.id}.json`),
    batch: join(config.run_parent, `dispatch-${intent.run_id}`) };
}
async function identicalOrNew(path, data) {
  const wanted = encode(data);
  try { await writeNew(path, wanted); }
  catch (error) {
    if (error.code !== 'EEXIST') throw error;
    if (!(await readPrivate(path, 128 * 1024)).equals(wanted)) fail('Conflicting immutable watcher observation.');
  }
}
async function inventory(config, bind = false, checkpoint = () => {}) {
  checkpoint();
  const bindingPath = join(config.state_directory, 'binding.json');
  const saved = await readPrivate(bindingPath, 128 * 1024, true);
  checkpoint();
  if (saved && !saved.equals(encode(config))) fail('Watcher configuration changed; never reset an existing run namespace.');
  const entries = await names(config.state_directory, 4 * config.max_runs + 2, checkpoint);
  checkpoint();
  if (!saved) {
    if (entries.some(name => name !== 'owner.lock')) fail('Unbound watcher directory is not empty.');
    if (!bind) return [];
    await writeNew(bindingPath, encode(config));
  }
  const records = new Map();
  for (const name of entries) {
    checkpoint();
    if (['binding.json', 'owner.lock'].includes(name)) continue;
    const match = /^(intent|started|reply|result)-([0-9a-f]{64})\.json$/.exec(name);
    if (!match) fail('Unrecognized custody entry; interrupted writes must be inspected, never erased automatically.');
    const row = records.get(match[2]) ?? {};
    const raw = await readPrivate(join(config.state_directory, name), 128 * 1024);
    checkpoint();
    // Presence is determined by the directory entry. A falsy JSON value
    // must never make a damaged start marker look like a queued intent.
    row[match[1]] = object(parseJson(raw), `Invalid watcher custody record in ${name}.`);
    records.set(match[2], row);
  }
  if (records.size > config.max_runs) fail('Watcher run capacity reached.');
  for (const [key, record] of records) {
    checkpoint();
    if (!record.intent || validateIntent(config, record.intent).id !== key) fail('Orphaned watcher observation.');
    const intentHash = digest(encode(record.intent));
    if (record.started) keys(record.started, ['schema', 'intent_sha256']);
    if (record.result) {
      const stopped = record.result.outcome === 'observed_stopped';
      keys(record.result, ['schema', 'intent_sha256', 'report_sha256', 'outcome', 'matched_count', 'executed_count', 'authoritative_check', ...(stopped ? ['stop_reason'] : [])]);
      number(record.result.matched_count, 0, 32); number(record.result.executed_count, 0, record.result.matched_count);
      if ((!stopped && record.result.executed_count !== record.result.matched_count) || record.result.authoritative_check !== false ||
          (stopped ? !SETTLED_STOPS.includes(record.result.stop_reason)
            : (record.result.outcome === 'no_matching_workflows') !== (record.result.matched_count === 0))) fail('Invalid completion custody counts or authority claim.');
    }
    if (record.started && (record.started.schema !== 'frankengit-workflow-watch-start-v1' || record.started.intent_sha256 !== intentHash)) fail('Execution-start custody changed.');
    if (Object.hasOwn(record, 'reply')) {
      const unclosed = record.reply?.schema === UNCLOSED_REPLY;
      keys(record.reply, unclosed ? ['schema', 'intent_sha256'] : ['schema', 'intent_sha256', 'report_sha256']);
      if (!record.started || record.reply.intent_sha256 !== intentHash) fail('Native reply custody changed.');
      if (unclosed) {
        if (Object.hasOwn(record, 'result')) fail(UNCLOSED_MESSAGE);
      } else if (record.reply.schema !== 'frankengit-workflow-watch-reply-v1' ||
          typeof record.reply.report_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(record.reply.report_sha256) ||
          (record.result && record.result.report_sha256 !== record.reply.report_sha256)) fail('Native reply custody changed.');
    }
    if (record.result && (!record.started || record.result.intent_sha256 !== intentHash ||
        record.result.schema !== 'frankengit-workflow-watch-result-v1' ||
        !['observed_succeeded', 'observed_failed', 'observed_stopped', 'no_matching_workflows'].includes(record.result.outcome) ||
        typeof record.result.report_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(record.result.report_sha256))) fail('Completion custody changed.');
  }
  return [...records.values()];
}
function nativeFailure(result, label) {
  const error = new Error(`${label}; native exit=${result.code}, signal=${result.signal}, reason=${result.reason ?? result.spawn_error ?? 'invalid_response'}. No execution retry was made.`);
  error.native_stderr_hex = hex(result.stderr); error.containment_unknown = result.forced;
  return error;
}
export async function observe(config, { signal, readTimeoutMs = 30_000 } = {}) {
  signal?.throwIfAborted();
  const args = ['refs', config.storage_root, config.tenant_id, config.repository_id, '--trusted-local',
    '--object-format', config.object_format, '--ref-hex', config.ref_hex];
  const maximum = 8 * 1024;
  // Drain the admitted lookup within its original watchdog. A stop request
  // prevents dispatch after the read and need not force the native owner down.
  const native = await runNative(config.fg, args, { signal, timeoutMs: number(readTimeoutMs, 1, 30_000), maximum, drain: true });
  if (native.forced || native.code !== 0 || native.signal || native.spawn_error) throw nativeFailure(native, 'Native reference observation unavailable');
  const value = parseJson(native.stdout, maximum);
  keys(value, ['type', 'schema_version', 'node_closed', 'tenant_id', 'repository_id', 'repository_incarnation',
    'object_format', 'reference_hex', 'source_head', 'snapshot_token', 'tip']);
  if (value.type !== 'reference_lookup' || value.schema_version !== 1 || value.node_closed !== true ||
      value.tenant_id !== config.tenant_id || value.repository_id !== config.repository_id ||
      value.repository_incarnation !== config.repository_incarnation || value.object_format !== config.object_format ||
      value.reference_hex !== config.ref_hex) fail('Invalid native reference lookup scope or closure.');
  head(value.snapshot_token); bounded(value.source_head, 256, 'source head');
  const selected = value.tip === null ? null : {
    commit: oid(value.tip, config.object_format), source_head: value.source_head, snapshot_token: value.snapshot_token,
  };
  signal?.throwIfAborted();
  return selected;
}
function childId(batch, event, path) {
  const frame = part => { const length = Buffer.alloc(8); length.writeBigUInt64BE(BigInt(part.length)); return Buffer.concat([length, part]); };
  return digest(Buffer.concat([Buffer.from('frankengit/workflow-dispatch-child/v1\0'), Buffer.from(batch, 'hex'),
    frame(Buffer.from(event)), frame(Buffer.from(path, 'hex'))])).slice(0, 32);
}
function shellSelection(value) {
  const flags = value.shell_flags;
  if (!Array.isArray(flags)) return null;
  if (value.shell === '/bin/sh' && flags.length === 2 && flags[1] === '-c') {
    if (flags[0] === '-eu') return 'legacy';
    if (flags[0] === '-e') return 'explicit';
  }
  const bashFlags = ['--noprofile', '--norc', '-e', '-o', 'pipefail', '-c'];
  return value.shell === '/bin/bash' && flags.length === bashFlags.length &&
    bashFlags.every((flag, index) => flags[index] === flag) ? 'explicit' : null;
}
// Returns whether the last job was ended by force. Its folder is then retained,
// never used again, and the dispatch names a stop. A job whose end was not seen
// says so in its failure, which no stop reason can settle.
function executionReport(run, plan, totals, graph, mayBeForced) {
  const report = object(run.execution);
  const stepFailurePolicy = report.schema_version === 3;
  const perStepShells = report.schema_version === 2 || stepFailurePolicy;
  const supportedShell = perStepShells ? report.shell === null && report.shell_flags === null
    : report.schema_version === 1 && shellSelection(report) === 'legacy';
  if (!supportedShell || report.profile !== 'trusted-local-foreground-v1' || report.authoritative_check !== false ||
      report.environment?.PATH !== '/usr/bin:/bin' || report.environment?.LANG !== 'C' ||
      Object.keys(report.environment).length !== 2 || !Array.isArray(report.jobs) || !report.jobs.length || report.jobs.length > 128) fail('Unsupported native execution report.');
  bounded(report.workflow_source, 256, 'workflow commitment');
  if (report.workflow_graph !== `alg:2:${graph}`) fail('Native execution changed the selected workflow graph.');
  number(report.run_timeout_millis, 1, plan.run_timeout_ms); number(report.step_timeout_millis, 1, report.run_timeout_millis);
  number(report.stream_bytes, 1, 2 * 1024 * 1024); number(report.total_output_bytes, 2, plan.total_output_bytes);
  const ids = new Set(); let output = 0, explicitShell = false, continueOnError = false, forced = false;
  for (const job of report.jobs) {
    object(job); bounded(job.id, 1024, 'workflow job');
    if (ids.has(job.id) || !['succeeded', 'failed', 'skipped', 'cancelled', 'timed_out', 'output_limit', 'refused'].includes(job.outcome) ||
        !Array.isArray(job.steps) || job.steps.length > 512 || ++totals.jobs > 128) fail('Invalid native job report or aggregate job bound.');
    ids.add(job.id);
    // A skipped job did not execute, and neither successful nor skipped jobs
    // may conceal a failed close. These are also native completion conditions.
    if ((job.outcome === 'skipped' && (job.steps.length !== 0 || job.failure !== null)) ||
        (job.outcome === 'succeeded' && job.failure !== null)) fail('Contradictory native job completion.');
    if (job.failure !== null) {
      object(job.failure);
      if (job.failure.workspace_retained !== false || typeof job.failure.detail !== 'string' || Buffer.byteLength(job.failure.detail) > 4096) fail('Native job containment remains unproved.');
    }
    let previous = -1;
    for (const step of job.steps) {
      object(step); number(step.index, previous + 1, 511); previous = step.index;
      if (perStepShells) {
        const selection = shellSelection(step);
        if (selection === null) fail('Unsupported native step shell profile.');
        explicitShell ||= selection === 'explicit';
      } else if (Object.hasOwn(step, 'shell') || Object.hasOwn(step, 'shell_flags')) {
        fail('Per-step shell selections require a versioned native step report.');
      }
      if (stepFailurePolicy) {
        if (typeof step.continue_on_error !== 'boolean' || typeof step.outcome_tolerated !== 'boolean') fail('Invalid native step failure policy.');
        continueOnError ||= step.continue_on_error;
      } else if (Object.hasOwn(step, 'continue_on_error') || Object.hasOwn(step, 'outcome_tolerated')) {
        fail('Step failure policy requires native report schema three.');
      }
      if (++totals.steps > 512 || !['succeeded', 'failed', 'cancelled', 'timed_out', 'output_limit', 'containment_failure'].includes(step.outcome) ||
          typeof step.workspace_retained !== 'boolean' || forced ||
          (step.workspace_retained ? !mayBeForced || job.outcome === 'succeeded' || !FORCED_ENDS.includes(step.outcome)
            : step.outcome === 'containment_failure')) fail('Native step containment remains unproved.');
      forced ||= step.workspace_retained;
      if (step.name !== null && (typeof step.name !== 'string' || Buffer.byteLength(step.name) > 4096)) fail('Invalid native step name.');
      bounded(step.script, 256, 'script commitment'); number(step.elapsed_millis, 0, Number.MAX_SAFE_INTEGER);
      if (step.exit_code !== null) number(step.exit_code, -2147483648, 2147483647);
      const tolerated = stepFailurePolicy && step.continue_on_error && step.outcome === 'failed' &&
        step.exit_code !== null && step.exit_code !== 0 && step.output_complete === true && step.workspace_retained === false;
      if (stepFailurePolicy && step.outcome_tolerated !== tolerated) fail('Contradictory native tolerated failure.');
      if (typeof step.output_complete !== 'boolean' || (step.outcome === 'succeeded' && (step.exit_code !== 0 || !step.output_complete)) ||
          (job.outcome === 'succeeded' && step.outcome !== 'succeeded' && !tolerated)) fail('Contradictory native step success.');
      for (const field of ['stdout_hex', 'stderr_hex']) {
        const value = step[field];
        if (typeof value !== 'string' || value.length > report.stream_bytes * 2 || !/^(?:[0-9a-f]{2})*$/.test(value)) fail('Invalid bounded native output bytes.');
        output += value.length / 2; totals.output += value.length / 2;
        if (output > report.total_output_bytes || totals.output > plan.total_output_bytes) fail('Native aggregate output bound exceeded.');
      }
    }
  }
  // An all-legacy report retains its original version and exact evidence bytes.
  if (report.schema_version === 2 && !explicitShell) fail('Native shell report schema two requires an explicit step shell.');
  if (stepFailurePolicy && !continueOnError) fail('Native report schema three requires a configured step failure policy.');
  // WorkflowReport's legacy evidence bit still means EVERY job succeeded.
  // Since 41102c6, the node's whole-run bit also permits genuinely unexecuted
  // conditional skips. Neither encoding carries a new version: accept exactly
  // those two meanings, never normalize saved reports or recalculate old keys.
  // The checks above require successful or explicitly tolerated steps, no failed closes and
  // closed workspaces for both forms; interruption cannot be a successful run.
  const succeeded = report.jobs.every(job => job.outcome === 'succeeded');
  const legacy = !run.request_interrupted && succeeded;
  const completed = !run.request_interrupted && report.jobs.some(job => job.outcome === 'succeeded') &&
    report.jobs.every(job => job.outcome === 'succeeded' || job.outcome === 'skipped');
  if (report.succeeded !== succeeded || (run.succeeded !== legacy && run.succeeded !== completed)) {
    fail('Native execution success disagrees with completed jobs.');
  }
  return forced;
}
// Validate exact native scope and completion, not scripts, signatures or CI authority.
export function dispatchReport(config, intent, report) {
  object(report); const plan = object(report.plan), locations = paths(config, intent);
  if (report.type !== 'trusted_workflow_dispatch' || plan.type !== 'trusted_workflow_dispatch_plan' || plan.schema_version !== 1 ||
      plan.tenant_id !== config.tenant_id || plan.repository_id !== config.repository_id || plan.repository_incarnation !== config.repository_incarnation ||
      plan.object_format !== config.object_format || plan.source_head !== intent.source_head || oid(plan.source_commit, config.object_format) !== intent.commit ||
      plan.source_ref_hex !== config.ref_hex || plan.workflow_directory_hex !== config.workflow_directory_hex ||
      JSON.stringify(plan.read_prefixes_hex) !== JSON.stringify(config.input_prefixes_hex) || plan.event !== config.event ||
      plan.run_id !== intent.run_id || plan.run_directory_hex !== hex(locations.batch) || plan.trigger_provenance !== 'explicit_local_operator' ||
      ['authoritative_check', 'hostile_code_isolated', 'published', 'execution_retried'].some(key => plan[key] !== false)) fail('Native dispatch changed the retained source, scope or execution profile.');
  oid(plan.source_tree, config.object_format); bounded(plan.source_rcr, 256, 'source record');
  verifyArtifactContract(config.artifacts, plan);
  number(plan.run_timeout_ms, 1, 600_000); number(plan.total_output_bytes, 2, 16 * 1024 * 1024);
  if (!Array.isArray(plan.workflows) || plan.workflows.length > 32 || !Array.isArray(report.runs) || report.runs.length > 32 ||
      typeof report.succeeded !== 'boolean') fail('Invalid native dispatch manifest.');
  let previous = ''; const selected = [];
  for (const definition of plan.workflows) {
    pathBytes(definition.path_hex); oid(definition.blob, config.object_format);
    const prefix = `${config.workflow_directory_hex}2f`, suffix = definition.path_hex.slice(prefix.length);
    if (!definition.path_hex.startsWith(prefix) || bytes(suffix).includes(47) ||
        !(suffix.endsWith('2e796d6c') || suffix.endsWith('2e79616d6c')) || definition.path_hex <= previous ||
        typeof definition.selected !== 'boolean' || !/^[0-9a-f]{64}$/.test(definition.graph_sha256) ||
        definition.run_id !== childId(intent.run_id, config.event, definition.path_hex)) fail('Native workflow selection identity changed.');
    previous = definition.path_hex;
    if (definition.selected) selected.push(definition);
  }
  verifyArtifactWorkflows(config.artifacts, plan.workflows);
  if (report.matched_count !== selected.length || report.executed_count !== report.runs.length || report.runs.length > selected.length) fail('Native dispatch counts disagree.');
  // Native stopped reports distinguish intentionally unstarted children from
  // ambiguous execution. Only known stop reasons settle this batch, together
  // with workspaces that are closed or were kept after a forced end that was
  // seen to finish. Containment-unproved or missing reports still block all work.
  if (report.stop_reason === 'containment_unproved') {
    const error = new Error('Native dispatch containment is unresolved; inspect original child journals.');
    error.code = report.stop_reason;
    throw error;
  }
  const stopped = SETTLED_STOPS.includes(report.stop_reason);
  if ((report.stop_reason !== null && !stopped) || (!stopped && report.runs.length !== selected.length)) fail('Native dispatch stopped or is incomplete; inspect original child journals, do not replay.');
  const totals = { jobs: 0, steps: 0, output: 0 }; let forced = false;
  for (let i = 0; i < report.runs.length; i++) {
    const run = object(report.runs[i]), definition = selected[i];
    if (run.type !== 'trusted_workflow_run' || run.schema_version !== 1 ||
        ['tenant_id', 'repository_id', 'repository_incarnation', 'source_head', 'source_rcr', 'object_format', 'source_ref_hex', 'source_tree'].some(key => run[key] !== plan[key]) ||
        oid(run.source_commit, config.object_format) !== intent.commit || oid(run.executed_commit, config.object_format) !== intent.commit ||
        run.executed_tree !== plan.source_tree || run.workflow_blob !== definition.blob || run.workflow_path_hex !== definition.path_hex ||
        run.run_id !== definition.run_id || run.run_directory_hex !== hex(join(locations.batch, `workflow-${definition.run_id}`)) ||
        JSON.stringify(run.read_prefixes_hex) !== JSON.stringify(plan.read_prefixes_hex) || run.candidate !== null || run.merge !== null ||
        run.input_kind !== 'canonical' || typeof run.workspaces_closed !== 'boolean' || typeof run.request_interrupted !== 'boolean' || (!stopped && run.request_interrupted) ||
        ['authoritative_check', 'hostile_code_isolated', 'published'].some(key => run[key] !== false) || typeof run.succeeded !== 'boolean') fail('Native child report changed identity or did not finish cleanup.');
    verifyArtifactContract(config.artifacts, run);
    forced = executionReport(run, plan, totals, definition.graph_sha256, stopped && i === report.runs.length - 1);
    if (run.workspaces_closed === forced) fail('Native workspace closure disagrees with its step containment.');
    verifyArtifactReceipts(config.artifacts, run, totals);
  }
  if (report.stop_reason === 'workflow_containment_failure' && !forced) fail('Native dispatch names a containment stop without a retained step.');
  if (report.succeeded !== (!stopped && report.runs.every(run => run.succeeded))) fail('Native aggregate success disagrees with child observations.');
  return { schema: 'frankengit-workflow-watch-result-v1', intent_sha256: digest(encode(intent)),
    report_sha256: digest(encode(report)), outcome: stopped ? 'observed_stopped' : !selected.length ? 'no_matching_workflows' : report.succeeded ? 'observed_succeeded' : 'observed_failed',
    matched_count: selected.length, executed_count: report.runs.length, authoritative_check: false, ...(stopped ? { stop_reason: report.stop_reason } : {}) };
}
async function reconcileOne(config, record, checkpoint = () => {}, requireFinalization = false) {
  checkpoint();
  const location = paths(config, record.intent);
  if (!record.started) return false;
  if (record.reply?.schema === UNCLOSED_REPLY) fail(UNCLOSED_MESSAGE);
  await directory(location.batch);
  let finalizationBytes;
  if (requireFinalization || !record.reply) {
    finalizationBytes = await readPrivate(join(location.batch, 'finalization.json'), 512, true);
    checkpoint();
    if (!finalizationBytes) return false;
  }
  const raw = await readPrivate(join(location.batch, 'report.json'), 40 * 1024 * 1024, true);
  checkpoint();
  if (!raw) return false;
  if (finalizationBytes) {
    const finalization = parseJson(finalizationBytes, 512);
    keys(finalization, ['type', 'schema_version', 'node_closed', 'report_sha256']);
    if (finalization.type !== 'workflow_dispatch_finalization' || finalization.schema_version !== 1 ||
        finalization.node_closed !== true || finalization.report_sha256 !== digest(raw)) {
      fail('Saved native report differs from its finalization record. Execution remains unresolved.');
    }
  }
  const result = dispatchReport(config, record.intent, parseJson(raw, 40 * 1024 * 1024));
  if (record.reply && result.report_sha256 !== record.reply.report_sha256) {
    fail('Saved native report differs from the returned dispatch. Execution remains unresolved.');
  }
  checkpoint();
  await identicalOrNew(location.result, result); record.result = result;
  return true;
}
export async function status(config, checkpoint) {
  config = configuration(config);
  checkpoint?.();
  await preflight(config, 'status');
  const records = await inventory(config, false, checkpoint);
  return statusFrom(config, records, checkpoint);
}
// Read-only consumers need the original validated observation. Do not settle
// missing results here, and never derive a filesystem path from a caller's ID.
export async function settledDispatch(config, watchId, checkpoint) {
  config = configuration(config);
  await preflight(config, 'reconcile');
  const records = await inventory(config, false, checkpoint);
  const record = records.find(row => row.intent.id === watchId);
  if (!record?.result) return null;
  const batch = paths(config, record.intent).batch;
  await directory(batch);
  checkpoint();
  const limit = 40 * 1024 * 1024;
  const bytes = await readPrivate(join(batch, 'report.json'), limit);
  checkpoint();
  const report = parseJson(bytes, limit);
  const selected = dispatchReport(config, record.intent, report);
  if (!encode(record.result).equals(encode(selected))) fail('Saved dispatch differs from watcher completion.');
  checkpoint();
  return { batch, report, result: selected, commit: record.intent.commit };
}
async function statusFrom(config, records, checkpoint) {
  checkpoint?.();
  const owner = await lstat(join(config.state_directory, 'owner.lock')).then(() => true, error => { if (error.code === 'ENOENT') return false; throw error; });
  checkpoint?.();
  return { type: 'workflow_watch_status', schema_version: 1, owner_present: owner, read_only: true,
    records: records.map(record => ({ id: record.intent.id, commit: record.intent.commit, run_id: record.intent.run_id,
      state: record.result?.outcome ?? (record.started ? 'execution_unknown' : 'queued'),
      ...(record.result?.stop_reason ? { stop_reason: record.result.stop_reason, unstarted_workflows: record.result.matched_count - record.result.executed_count } : {}), native_directory: paths(config, record.intent).batch })) };
}
export async function reconcile(config, options = {}) {
  config = configuration(config);
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Object.keys(options).some(key => !['signal', 'timeoutMs'].includes(key)) ||
      (options.signal !== undefined && !(options.signal instanceof AbortSignal))) fail('Invalid reconciliation options.');
  const deadline = performance.now() + number(options.timeoutMs ?? 30_000, 1, 660_000);
  const checkpoint = () => {
    options.signal?.throwIfAborted();
    if (performance.now() >= deadline) fail('Workflow reconciliation deadline exceeded; original custody retained.');
  };
  checkpoint();
  await preflight(config, 'reconcile');
  let release;
  try { release = await lock(join(config.state_directory, 'owner.lock')); }
  catch (error) {
    if (error.code !== 'EEXIST') throw error;
    // A held owner still fences execution. Only the native owner's immutable
    // close record can authorize recording the completed local observation.
  }
  let records;
  try {
    records = await inventory(config, false, checkpoint);
    if (records.filter(record => !record.result).length > 1) fail('Multiple unresolved execution records require inspection.');
    for (const record of records) if (!record.result && record.started) {
      // Missing native evidence is never permission to run a second time.
      try { await reconcileOne(config, record, checkpoint, !release); } catch (error) { if (error.code === 'ENOENT') continue; throw error; }
    }
    checkpoint();
  } finally {
    await release?.();
  }
  return statusFrom(config, records);
}
function checkpoint(signal) {
  try { signal?.throwIfAborted(); } catch (error) { error.phase = 'before_execution'; throw error; }
}
function dispatchArguments(config, intent) {
  const args = ['workflow', 'dispatch', config.storage_root, config.tenant_id, config.repository_id, config.ref_hex,
    '--trusted-local', '--ref-hex', '--event', config.event, '--workflow-hex', config.workflow_directory_hex,
    '--run-parent', config.run_parent, '--run-id', intent.run_id, '--expected-head', intent.snapshot_token,
    '--expected-commit', intent.commit, '--expected-incarnation', config.repository_incarnation, '--object-format', config.object_format];
  for (const prefix of config.input_prefixes_hex) args.push('--input-hex', prefix);
  args.push(...artifactArguments(config.artifacts));
  // Apply the native dispatch parser's complete envelope before recording a
  // started execution, including the combined source and artifact arguments.
  const nativeArgs = args.slice(1);
  if (nativeArgs.length > 2102 || nativeArgs.some(arg => Buffer.byteLength(arg) > 8192) ||
      nativeArgs.reduce((n, arg) => n + Buffer.byteLength(arg), 0) > 128 * 1024) fail('Watcher arguments exceed the native dispatch envelope.');
  return args;
}

export function validateDispatchEnvelope(config) {
  // The real dispatch replaces these coordinates with the same byte widths.
  dispatchArguments(config, {
    run_id: '0'.repeat(32), snapshot_token: `alg:2:${'0'.repeat(64)}`,
    commit: '0'.repeat(config.object_format === 'sha1' ? 40 : 64),
  });
}

async function execute(config, intent, options) {
  const location = paths(config, intent);
  const args = dispatchArguments(config, intent);
  checkpoint(options.signal);
  await identicalOrNew(location.started, { schema: 'frankengit-workflow-watch-start-v1', intent_sha256: digest(encode(intent)) });
  // The start record commits this dispatch to its original owner. A stop
  // during its durable write still drains the admitted call under its watchdog.
  const native = await runNative(config.fg, args, { timeoutMs: options.dispatchTimeoutMs ?? 660_000 });
  if (native.forced || native.signal) {
    const error = nativeFailure(native, 'Native containment was not established');
    error.containment_unknown = true;
    throw error;
  }
  if (!native.signal && !native.spawn_error && [0, 1, 2].includes(native.code)) {
    let envelope;
    try { envelope = parseJson(native.stdout, 40 * 1024 * 1024); }
    catch (error) { if (native.code !== 2) throw error; }
    if (envelope?.type === 'workflow_dispatch_result' && envelope.schema_version === 1 &&
        (envelope.node_closed === false || typeof envelope.node_cleanup_error === 'string')) {
      await identicalOrNew(location.reply, { schema: UNCLOSED_REPLY, intent_sha256: digest(encode(intent)) });
      fail(UNCLOSED_MESSAGE);
    }
    if (native.code === 2) throw nativeFailure(native, `Dispatch unresolved; inspect ${location.batch} and use reconcile`);
    if (envelope?.type !== 'workflow_dispatch_result' || envelope.schema_version !== 1 || envelope.node_closed !== true || envelope.node_cleanup_error !== null) fail('Native node finalization was not established.');
    const reported = dispatchReport(config, intent, envelope.dispatch);
    if (native.code !== (envelope.dispatch.succeeded ? 0 : 1)) fail('Native exit and dispatch observation disagree.');
    const reply = { schema: 'frankengit-workflow-watch-reply-v1',
      intent_sha256: reported.intent_sha256, report_sha256: reported.report_sha256 };
    // Retain the validated reply before settlement so restart recovery has
    // the same commitment even if the saved report is missing or disagrees.
    await identicalOrNew(location.reply, reply);
    const record = { intent, started: true, reply };
    if (!await reconcileOne(config, record)) fail('Native dispatch did not retain its completion report. Execution remains unresolved.');
    return { type: 'workflow_watch_result', schema_version: 1, id: intent.id, commit: intent.commit, ...record.result, native_directory: location.batch };
  }
  // A missing stdout reply can be recovered without a second executable run.
  // Reconciliation is explicit so a cleanup failure is never silently ignored.
  throw nativeFailure(native, `Dispatch unresolved; inspect ${location.batch} and use reconcile`);
}
function executionOptions(options) {
  return { signal: options.signal, readTimeoutMs: number(options.readTimeoutMs ?? 30_000, 1, 30_000),
    dispatchTimeoutMs: number(options.dispatchTimeoutMs ?? 660_000, 1, 660_000) };
}
async function owned(config, signal, work) {
  await preflight(config);
  if (!signal?.aborted) validateDispatchEnvelope(config);
  const release = await lock(join(config.state_directory, 'owner.lock'));
  let result, failure;
  try { result = await work(); return result; }
  catch (error) {
    // Only the watcher that admitted this dispatch must retain an execution
    // fence. Readers of the same report still refuse to settle it.
    if (error.code === 'containment_unproved') error.containment_unknown = true;
    failure = error;
    throw error;
  }
  finally {
    if (!failure?.containment_unknown) await releaseOwner(release, signal, failure, { retained_observation: result });
  }
}
async function sweep(config, options) {
  const records = await inventory(config, true, () => checkpoint(options.signal));
  const pending = records.filter(record => !record.result);
  for (const record of pending) {
    if (record.started) fail('An original execution is unresolved. Use status/reconcile; automatic replay is forbidden.');
  }
  if (pending.length > 1) fail('Multiple queued intents require inspection.');
  if (pending.length) return execute(config, pending[0].intent, options);
  checkpoint(options.signal);
  let selected;
  try { selected = await observe(config, options); }
  catch (error) { error.phase = 'observation'; throw error; }
  if (!selected) return { type: 'workflow_watch_idle', schema_version: 1, reason: 'branch_unavailable', authoritative_check: false };
  const intent = intentFor(config, selected), prior = records.find(record => record.intent.id === intent.id);
  if (prior) return { type: 'workflow_watch_idle', schema_version: 1, reason: 'commit_already_observed', commit: intent.commit, outcome: prior.result.outcome, authoritative_check: false };
  if (records.length >= config.max_runs) fail('Watcher run capacity reached; no history is evicted or replayed.');
  checkpoint(options.signal);
  await writeNew(paths(config, intent).intent, encode(intent));
  return execute(config, intent, options);
}
export async function once(config, options = {}) {
  config = configuration(config); options = executionOptions(options);
  checkpoint(options.signal);
  return owned(config, options.signal, () => sweep(config, options));
}

// One owner spans polling, execution and output. Only read-only observation
// failures are retried; a started execution is never resubmitted automatically.
export async function serve(config, options = {}) {
  config = configuration(config);
  const execution = executionOptions(options), signal = execution.signal;
  const pollMs = number(options.pollMs ?? 1000, 100, 60_000);
  const maxPolls = number(options.maxPolls ?? 1_000_000, 1, 1_000_000);
  const observer = options.onObservation ?? (() => {});
  if (typeof observer !== 'function') fail('Invalid watcher observation consumer.');
  const summary = { type: 'workflow_watch_service', schema_version: 1, polls: 0, runs: 0, failed_runs: 0,
    no_match_runs: 0, stopped_runs: 0, idle_polls: 0, read_failures: 0, stopped: false, poll_limit_reached: false,
    authoritative_check: false, execution_retried: false };
  return owned(config, signal, async () => {
    let consecutiveReadFailures = 0;
    while (summary.polls < maxPolls && !signal?.aborted) {
      summary.polls++;
      let event;
      try {
        event = await sweep(config, execution); consecutiveReadFailures = 0;
        if (event.type === 'workflow_watch_idle') summary.idle_polls++;
        else {
          summary.runs++;
          if (event.outcome === 'observed_failed') summary.failed_runs++;
          if (event.outcome === 'no_matching_workflows') summary.no_match_runs++;
          if (event.outcome === 'observed_stopped') summary.stopped_runs++;
        }
      } catch (error) {
        if (signal?.aborted && Object.is(error, signal.reason) && !error.containment_unknown) break;
        if (error.phase !== 'observation' || error.containment_unknown) throw error;
        summary.read_failures++; consecutiveReadFailures++;
        if (consecutiveReadFailures >= 3) throw error;
        event = { type: 'workflow_watch_observation_unavailable', schema_version: 1,
          message: error.message, read_attempt: consecutiveReadFailures, execution_started: false,
          ...(error.native_stderr_hex ? { native_stderr_hex: error.native_stderr_hex } : {}) };
      }
      // An output failure is fatal, never a reason to retry the completed run.
      // Consumers must settle promptly; CLI output owns its own bounded deadline.
      try { await observer(structuredClone(event)); }
      catch (error) { error.retained_observation = event; throw error; }
      if (summary.polls >= maxPolls || signal?.aborted) break;
      try { await sleep(Math.min(60_000, pollMs * 2 ** consecutiveReadFailures), undefined, { signal }); }
      catch (error) { if (!signal?.aborted) throw error; }
    }
    summary.stopped = signal?.aborted === true;
    summary.poll_limit_reached = summary.polls === maxPolls;
    return summary;
  });
}
