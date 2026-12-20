// Compose the existing trusted-local operators; Rust remains the only executor
// and publication authority. This journal binds custody, never a second truth.
import { join } from 'node:path';
import { lstat } from 'node:fs/promises';
import { setTimeout as sleep } from 'node:timers/promises';
import { validateDispatchEnvelope } from './workflow_watch.mjs';
import { absolute, contains, directory, fail, lock, names, parseJson, readPrivate, releaseOwner, writeNew } from './workflow_watch_io.mjs';

const MAX_BYTES = 1024 * 1024;
const MAX_OBSERVATION_FAILURES = 3;
const encode = value => Buffer.from(`${JSON.stringify(value)}\n`);
const overlap = (a, b) => contains(a, b) || contains(b, a);
function keys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).length !== expected.length || expected.some(key => !Object.hasOwn(value, key))) fail('Missing or unsupported supervisor fields.');
}
function integer(value, low, high) {
  if (!Number.isSafeInteger(value) || value < low || value > high) fail('Invalid supervisor budget.');
  return value;
}
function optionsFor(options) {
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Object.keys(options).some(key => !['signal', 'readTimeoutMs', 'dispatchTimeoutMs', 'timeoutMs', 'maxPublications', 'concurrency'].includes(key))) fail('Unsupported supervisor options.');
  if (options.signal !== undefined && !(options.signal instanceof AbortSignal)) fail('Invalid supervisor cancellation signal.');
  return { signal: options.signal, concurrency: integer(options.concurrency ?? 1, 1, 16), readTimeoutMs: integer(options.readTimeoutMs ?? 30_000, 1, 30_000),
    dispatchTimeoutMs: integer(options.dispatchTimeoutMs ?? 660_000, 1, 660_000),
    timeoutMs: integer(options.timeoutMs ?? 660_000, 1, 660_000), maxPublications: integer(options.maxPublications ?? 128, 1, 128) };
}
function publication(value) {
  if (value?.type !== 'workflow_check_status' || value.schema_version !== 1 || value.authoritative_check !== false ||
      value.execution_retried !== false || !Array.isArray(value.runs) || value.runs.length > 128) fail('Invalid native publisher observation.');
  const counts = { runs: value.runs.length, jobs: 0, committed: 0, refused: 0, pending: 0, unknown: 0 };
  for (const row of value.runs) {
    for (const field of ['jobs', 'committed', 'refused', 'pending', 'unknown']) counts[field] += integer(row[field], 0, 128);
    if (row.committed + row.refused + row.pending !== row.jobs || row.unknown > row.pending) fail('Inconsistent publisher observation counters.');
  }
  return { ...counts, limit_reached: value.limit_reached === true, stopped: value.stopped === true };
}
function execution(value) {
  if (!['workflow_watch_result', 'workflow_watch_idle'].includes(value?.type) ||
      value.schema_version !== 1 || value.authoritative_check !== false ||
      (value.outcome !== undefined && !['observed_succeeded', 'observed_failed', 'observed_stopped', 'no_matching_workflows'].includes(value.outcome))) fail('Invalid native watcher observation.');
  if (value.type === 'workflow_watch_result' && value.outcome === undefined) fail('Missing native watcher outcome.');
  if (value.id !== undefined && (typeof value.id !== 'string' || !/^[0-9a-f]{64}$/.test(value.id))) fail('Invalid watcher ID.');
  return { type: value.type, ...(value.reason === undefined ? {} : { reason: value.reason }),
    ...(value.id === undefined ? {} : { watch_id: value.id }),
    ...(value.commit === undefined ? {} : { commit: value.commit }), ...(value.outcome === undefined ? {} : { outcome: value.outcome }) };
}
function watcherStatus(value) {
  if (value?.type !== 'workflow_watch_status' || value.schema_version !== 1 || !Array.isArray(value.records) ||
      value.records.length > 4096 || value.read_only !== true) fail('Invalid watcher status observation.');
  const counts = { records: value.records.length, queued: 0, execution_unknown: 0, observed_succeeded: 0,
    observed_failed: 0, observed_stopped: 0, no_matching_workflows: 0, owner_present: value.owner_present === true };
  for (const row of value.records) {
    if (!['queued', 'execution_unknown', 'observed_succeeded', 'observed_failed', 'observed_stopped', 'no_matching_workflows'].includes(row.state)) fail('Invalid watcher custody state.');
    counts[row.state]++;
  }
  return counts;
}
function inspectPublication(row, watched, observed) {
  row.publication = publication(observed);
  const planned = new Set(observed.runs.map(run => run.id));
  // A finished watcher can have durable results before the publisher saves its
  // first plan. An unrelated plan or an aggregate job count cannot settle it.
  row.publication.unplanned_runs = watched.records.filter(record =>
    record.state !== 'queued' && record.state !== 'execution_unknown' && !planned.has(record.id)).length;
  row.publication_owner_present = observed.owner_present === true;
  row.recovery_owner_present = observed.recovery_owner_present === true;
}
function errorObservation(error, stage) {
  const message = String(error?.message ?? error);
  const detail = typeof error?.cleanup_error === 'string' ? `${message}. Cleanup failed: ${error.cleanup_error}` : message;
  return { stage, message: detail.slice(0, 2048),
    ...(error?.cleanup_error !== undefined ? { cleanup_failed: true } : {}),
    containment_unknown: error?.containment_unknown === true, phase: typeof error?.phase === 'string' ? error.phase.slice(0, 128) : null };
}
function retainCompletion(row, stage, error) {
  // Only project a completed operation through the same bounded summarizers
  // as the success path. Never put native directories or request keys in a cycle.
  try {
    if (stage === 'execution' && error?.retained_observation !== undefined) {
      row.execution = execution(error.retained_observation);
    } else if (stage !== 'execution' && error?.retained_operation !== undefined) {
      row[stage === 'publication_before_execution' ? 'before' : 'after'] = publication(error.retained_operation);
    }
  } catch {
    // A malformed observation cannot replace the primary failure or escape
    // laneOnce while sibling lanes are still draining.
    row.error.retained_observation_invalid = true;
  }
}
function aggregate(lanes, signal) {
  return { type: 'workflow_supervisor_cycle', schema_version: 1, lanes,
    failed: lanes.some(row => row.error || row.execution?.outcome === 'observed_failed' || row.execution?.outcome === 'observed_stopped' ||
      row.before?.refused > 0 || row.after?.refused > 0),
    pending: lanes.some(row => row.blocked || row.skipped || row.before?.pending > 0 || row.after?.pending > 0),
    stopped: signal?.aborted === true, containment_unknown: lanes.some(row => row.error?.containment_unknown),
    authoritative_check: false, execution_retried: false };
}

// The injected boundary is used by deterministic orchestration tests. Production
// always composes the real watcher and check publisher via nativeController().
export function createController(backend) {
  for (const field of ['configuration', 'execute', 'publish', 'watchStatus', 'publicationStatus']) {
    if (typeof backend?.[field] !== 'function') fail('Incomplete supervisor backend.');
  }
  function configuration(value) {
    keys(value, ['schema', 'state_directory', 'lanes']);
    if (value.schema !== 'frankengit-workflow-supervisor-v1') fail('Unsupported supervisor schema.');
    absolute(value.state_directory);
    if (!Array.isArray(value.lanes) || value.lanes.length < 1 || value.lanes.length > 64) fail('Select between one and 64 explicit trusted lanes.');
    const lanes = value.lanes.map(lane => {
      keys(lane, ['name', 'publisher']);
      if (typeof lane.name !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(lane.name)) fail('Invalid supervisor lane name.');
      return Object.freeze({ name: lane.name, publisher: backend.configuration(lane.publisher) });
    }).sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
    if (new Set(lanes.map(lane => lane.name)).size !== lanes.length) fail('Duplicate supervisor lane name.');
    const custody = [value.state_directory], stores = [], artifactRoots = [], binaries = [], selections = new Set();
    for (const { publisher } of lanes) {
      const watch = publisher.watch;
      custody.push(watch.state_directory, watch.run_parent, publisher.state_directory);
      stores.push(watch.storage_root); binaries.push(watch.fg);
      if (watch.artifacts) artifactRoots.push(absolute(watch.artifacts.root));
      const selection = JSON.stringify([watch.storage_root, watch.tenant_id, watch.repository_id, watch.ref_hex]);
      if (selections.has(selection)) fail('A selected branch must have exactly one execution lane.');
      selections.add(selection);
    }
    for (let i = 0; i < custody.length; i++) {
      absolute(custody[i]);
      if (custody.slice(i + 1).some(path => overlap(custody[i], path)) ||
          [...stores, ...artifactRoots, ...binaries].some(path => overlap(custody[i], path))) fail('All supervisor, watcher, run and publisher custody must be disjoint from each other, stores and executables.');
    }
    for (let i = 0; i < stores.length; i++) {
      if (stores.slice(i + 1).some(path => path !== stores[i] && overlap(path, stores[i]))) fail('Overlapping native stores are not independent.');
    }
    for (let i = 0; i < artifactRoots.length; i++) {
      // Equal roots share the native store's tenant/repository/trust-scoped
      // immutable namespace. Partial overlap with another root is ambiguous.
      if ([...stores, ...binaries].some(path => overlap(artifactRoots[i], path)) ||
          artifactRoots.slice(i + 1).some(path => path !== artifactRoots[i] && overlap(path, artifactRoots[i]))) {
        fail('Artifact roots must be equal or disjoint, and separate from native stores and executables.');
      }
    }
    const config = { schema: value.schema, state_directory: value.state_directory, lanes: Object.freeze(lanes) };
    if (encode(config).length > MAX_BYTES) fail('Supervisor configuration exceeds its byte budget.');
    return Object.freeze(config);
  }
  async function binding(config, initialize = false, checkpoint) {
    checkpoint?.();
    await directory(config.state_directory);
    const entries = await names(config.state_directory, 3, checkpoint);
    if (entries.some(name => !['binding.json', 'owner.lock'].includes(name))) fail('Unrecognized supervisor custody; nothing is erased automatically.');
    const saved = await readPrivate(join(config.state_directory, 'binding.json'), MAX_BYTES, true);
    checkpoint?.();
    if (saved && !saved.equals(encode(config))) fail('Supervisor configuration changed; retain the original branch, principal and custody bindings.');
    if (!saved && initialize) {
      for (const lane of config.lanes) validateDispatchEnvelope(lane.publisher.watch);
      await writeNew(join(config.state_directory, 'binding.json'), encode(config));
    }
    return saved !== null;
  }
  async function owned(config, signal, work) {
    await directory(config.state_directory);
    const release = await lock(join(config.state_directory, 'owner.lock'));
    let retain = false, result, failure;
    try {
      try { await binding(config, true, () => signal?.throwIfAborted()); }
      catch (error) {
        if (!signal?.aborted || !Object.is(error, signal.reason)) throw error;
        // The stopped pass or service reports its usual outcome without admitting lanes.
      }
      result = await work(() => { retain = true; }); retain ||= result.containment_unknown === true;
      return result;
    } catch (error) {
      retain ||= error?.containment_unknown === true;
      failure = error;
      throw error;
    } finally {
      if (!retain) await releaseOwner(release, signal, failure, { retained_operation: result });
    }
  }
  async function laneOnce(lane, options, mayAdmit, stopAdmission) {
    const row = { name: lane.name }; let stage = 'publication_before_execution';
    const publicationOptions = { signal: options.signal, timeoutMs: options.timeoutMs, maxPublications: options.maxPublications };
    try {
      // Backpressure is deliberate: do not create fresh executions while an old
      // publication is uncertain or cannot fit in this bounded publication pass.
      // A prior dispatch may have finalized before losing its reply.
      row.before = publication(await backend.publish(lane.publisher, {
        ...publicationOptions, reconcileCompleted: true,
      }));
      if (row.before.pending || row.before.unknown || row.before.limit_reached || row.before.stopped || !mayAdmit()) {
        row.blocked = true; return row;
      }
      stage = 'execution';
      row.execution = execution(await backend.execute(lane.publisher.watch, {
        signal: options.signal, readTimeoutMs: options.readTimeoutMs, dispatchTimeoutMs: options.dispatchTimeoutMs }));
      if (!mayAdmit()) { row.blocked = true; return row; }
      stage = 'publication_after_execution';
      row.after = publication(await backend.publish(lane.publisher, publicationOptions));
      row.blocked = row.after.pending > 0 || row.after.unknown > 0 || row.after.limit_reached || row.after.stopped;
    } catch (error) {
      row.blocked = true;
      if (error?.containment_unknown === true) stopAdmission();
      else if (options.signal?.aborted && Object.is(error, options.signal.reason) &&
          error?.cleanup_error === undefined) return row;
      row.error = errorObservation(error, stage);
      retainCompletion(row, stage, error);
    }
    return row;
  }
  async function sweep(config, options, offset = 0, quarantined = new Set()) {
    const ordered = [...config.lanes.slice(offset), ...config.lanes.slice(0, offset)];
    const queue = [], rows = new Map(), active = new Map(), busyStores = new Set();
    let containmentUnknown = false;
    const mayAdmit = () => !options.signal?.aborted && !containmentUnknown;
    for (const lane of ordered) {
      if (quarantined.has(lane.name)) rows.set(lane.name, { name: lane.name, skipped: 'recovery_required' });
      else queue.push(lane);
    }
    while (queue.length || active.size) {
      while (mayAdmit() && active.size < options.concurrency) {
        const index = queue.findIndex(lane => !busyStores.has(lane.publisher.watch.storage_root));
        if (index < 0) break;
        const [lane] = queue.splice(index, 1), store = lane.publisher.watch.storage_root;
        busyStores.add(store);
        // Reserve the store through both publication passes, not just execution.
        // Every admitted operation is drained even if another owner becomes unsafe.
        const task = laneOnce(lane, options, mayAdmit, () => { containmentUnknown = true; }).then(row => {
          rows.set(lane.name, row);
          containmentUnknown ||= row.error?.containment_unknown === true;
        }).finally(() => { busyStores.delete(store); active.delete(lane.name); });
        active.set(lane.name, task);
      }
      if (!active.size) break;
      await Promise.race(active.values());
    }
    for (const lane of queue) rows.set(lane.name, { name: lane.name,
      skipped: containmentUnknown ? 'containment_unknown' : 'stopped' });
    return aggregate(config.lanes.map(lane => rows.get(lane.name)), options.signal);
  }
  async function once(value, options = {}) {
    const config = configuration(value), selected = optionsFor(options);
    return owned(config, selected.signal, () => sweep(config, selected));
  }
  async function serve(value, options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options)) fail('Invalid supervisor service options.');
    const { intervalMs = 5_000, maxCycles = 0, onCycle, ...budgets } = options;
    integer(intervalMs, 1, 3_600_000); integer(maxCycles, 0, 1_000_000);
    if (onCycle !== undefined && typeof onCycle !== 'function') fail('Invalid supervisor cycle reporter.');
    const config = configuration(value), selected = optionsFor(budgets);
    return owned(config, selected.signal, async retain => {
      const quarantined = new Set(), observationFailures = new Map();
      let cycles = 0, failed = false;
      let last = aggregate(config.lanes.map(lane => ({ name: lane.name, skipped: 'stopped' })), selected.signal);
      while (!selected.signal?.aborted && (!maxCycles || cycles < maxCycles)) {
        last = await sweep(config, selected, cycles % config.lanes.length, quarantined);
        cycles++; failed ||= last.failed;
        // Latch unsafe custody before user reporting: a broken output pipe must
        // never erase an owner's unresolved native containment fence.
        if (last.containment_unknown) retain();
        for (const row of last.lanes) {
          const { error } = row;
          // The watcher assigns this phase only to the read before intent
          // creation. Publication failures and uncertain custody cannot retry.
          if (error?.stage === 'execution' && error.phase === 'observation' && !error.containment_unknown &&
              !error.cleanup_failed && !error.retained_observation_invalid && !row.execution) {
            const consecutive = (observationFailures.get(row.name) ?? 0) + 1;
            observationFailures.set(row.name, consecutive);
            if (consecutive < MAX_OBSERVATION_FAILURES) continue;
          } else if (row.execution) {
            observationFailures.delete(row.name);
          }
          if (error || row.before?.unknown > 0 || row.after?.unknown > 0) quarantined.add(row.name);
        }
        if (onCycle) {
          const cycle = { ...last, cycle: cycles };
          try { await onCycle(structuredClone(cycle)); }
          catch (cause) {
            // Reporters can throw frozen values or a shared cancellation reason.
            // Keep a private error for any subsequent owner cleanup failure.
            const failure = new Error(cause?.message ?? String(cause), { cause });
            failure.retained_operation = cycle;
            failure.containment_unknown = last.containment_unknown;
            throw failure;
          }
        }
        if (last.containment_unknown || quarantined.size === config.lanes.length || selected.signal?.aborted ||
            (maxCycles && cycles === maxCycles)) break;
        try { await sleep(intervalMs, undefined, { signal: selected.signal }); }
        catch (error) { if (error.name !== 'AbortError' || !selected.signal?.aborted) throw error; }
      }
      return { ...last, type: 'workflow_supervisor_service', cycles, failed,
        pending: last.pending || quarantined.size > 0, stopped: selected.signal?.aborted === true,
        quarantined: [...quarantined].sort() };
    });
  }
  async function status(value) {
    const config = configuration(value), bound = await binding(config), lanes = [];
    const owner = await lstat(join(config.state_directory, 'owner.lock')).then(() => true, error => {
      if (error.code === 'ENOENT') return false; throw error;
    });
    for (const lane of config.lanes) {
      const row = { name: lane.name };
      try {
        const watched = await backend.watchStatus(lane.publisher.watch);
        row.watcher = watcherStatus(watched);
        inspectPublication(row, watched, await backend.publicationStatus(lane.publisher));
      } catch (error) { row.error = errorObservation(error, 'status'); }
      lanes.push(row);
    }
    return { type: 'workflow_supervisor_status', schema_version: 1, read_only: true, bound, owner_present: owner,
      lanes, authoritative_check: false, execution_retried: false };
  }
  // Only completed watcher summaries can be added. No source observation,
  // workflow execution, publication submission or lock repair is permitted.
  // Immutable same-byte summaries make concurrent read-side reconciliation
  // idempotent; a retained execution-owner lock remains visible and untouched.
  async function reconcile(value, options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Object.keys(options).some(key => !['signal', 'readTimeoutMs'].includes(key))) fail('Unsupported reconciliation options.');
    if (typeof backend.reconcile !== 'function') fail('Supervisor backend cannot reconcile original watcher custody.');
    const config = configuration(value), selected = optionsFor(options);
    const deadline = performance.now() + selected.readTimeoutMs;
    const remaining = () => {
      selected.signal?.throwIfAborted();
      const milliseconds = Math.floor(deadline - performance.now());
      if (milliseconds < 1) fail('Supervisor reconciliation deadline exceeded; original custody retained.');
      return milliseconds;
    };
    if (!await binding(config, false, remaining)) fail('Reconciliation requires the original saved supervisor binding.');
    const owner = await lstat(join(config.state_directory, 'owner.lock')).then(() => true, error => {
      if (error.code === 'ENOENT') return false; throw error;
    });
    const lanes = [];
    for (const lane of config.lanes) {
      const row = { name: lane.name };
      try {
        remaining();
        const watched = await backend.reconcile(lane.publisher.watch, {
          signal: selected.signal, timeoutMs: remaining() });
        row.watcher = watcherStatus(watched);
        remaining();
        const observed = await backend.publicationStatus(lane.publisher, remaining);
        remaining();
        inspectPublication(row, watched, observed);
      } catch (error) {
        if (selected.signal?.aborted && error === selected.signal.reason) row.stopped = true;
        else row.error = errorObservation(error, 'reconciliation');
      }
      lanes.push(row);
    }
    const stopped = selected.signal?.aborted === true;
    return { type: 'workflow_supervisor_reconciliation', schema_version: 1, lanes,
      owner_present: owner, failed: lanes.some(row => row.error || row.publication?.refused > 0),
      pending: stopped || owner || lanes.some(row => row.error || row.watcher?.owner_present || row.watcher?.queued > 0 ||
        row.watcher?.execution_unknown > 0 || row.publication?.pending > 0 || row.publication?.unplanned_runs > 0 ||
        row.publication_owner_present || row.recovery_owner_present),
      stopped, authoritative_check: false,
      execution_retried: false, publication_submitted: false, locks_removed: false };
  }
  async function loadConfiguration(path) {
    return configuration(parseJson(await readPrivate(path, MAX_BYTES), MAX_BYTES));
  }
  async function loadBoundLane(path, name) {
    const config = await loadConfiguration(path);
    if (!await binding(config)) fail('This operation requires the original saved supervisor binding.');
    const lane = config.lanes.find(lane => lane.name === name);
    if (!lane) fail('Unknown supervisor lane.');
    return { config, publisher: lane.publisher };
  }
  async function loadBoundPublisher(path, name) {
    return (await loadBoundLane(path, name)).publisher;
  }
  return Object.freeze({ configuration, once, serve, status, reconcile, loadConfiguration, loadBoundLane, loadBoundPublisher });
}

export async function nativeController() {
  const [watch, publisher] = await Promise.all([import('./workflow_watch.mjs'), import('./workflow_check_publish.mjs')]);
  return createController({ configuration: publisher.configuration, execute: watch.once, publish: publisher.once,
    watchStatus: watch.status, publicationStatus: publisher.status, reconcile: watch.reconcile });
}
