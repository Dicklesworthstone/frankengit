// FG-049 destination execution through the shipped issue operator. This private
// journal is retry custody, never forge authority or a substitute issue store.
import { constants } from 'node:fs';
import { open, lstat, mkdir, realpath, unlink } from 'node:fs/promises';
import { dirname, basename, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { IssueClient, mutationRequest, natural, MAX_RECEIPT_BYTES } from '../../crates/fgit-node/src/smart_http/server/browser/issues.mjs';
import { MilestoneClient, milestoneMutationRequest } from '../../crates/fgit-node/src/smart_http/server/browser/milestones.mjs';
import { DiscussionClient, discussionMutationRequest } from '../../crates/fgit-node/src/smart_http/server/browser/discussions.mjs';
import { issueConnectionOptions, issuePreparationScope, connectIssueToken, runIssueOperation } from './forge-issue-operator.mjs';
import { runMilestoneOperation } from './forge-milestone-operator.mjs';
import { runDiscussionOperation } from './forge-discussion-operator.mjs';
import { operatorError, operatorPath, privateRecordPath, readPrivateOperatorFile,
  readSynchronizedOperatorRecord, saveOperatorRecord, recordDigest, parseOperatorJson } from './forge-operator-io.mjs';
import { isCredentialToken, MAX_CREDENTIAL_TOKEN_BYTES } from '../operator/credential_token.mjs';

// Source adapters are repository code, never supplied by a custody file or CLI.
// Both adapters share the exact native request, terminal, lock and retry path.
export function createIssueImportEngine({ kind, entity = 'issue', parseCapture, issueImportSteps, CAPTURE_LIMIT }) {
if (!['github', 'native'].includes(kind) || typeof parseCapture !== 'function' ||
    typeof issueImportSteps !== 'function' || CAPTURE_LIMIT !== 1024 * 1024 ||
    !['issue', 'milestone', 'discussion'].includes(entity) || (entity !== 'issue' && kind !== 'native')) {
  throw operatorError('issue_import_adapter');
}
const milestone = entity === 'milestone', discussion = entity === 'discussion';
const Client = discussion ? DiscussionClient : milestone ? MilestoneClient : IssueClient;
const request = discussion ? discussionMutationRequest : milestone ? milestoneMutationRequest : mutationRequest;
const operation = discussion ? runDiscussionOperation : milestone ? runMilestoneOperation : runIssueOperation;
const collection = discussion ? 'discussions' : 'issues';
const OPERATOR_SCHEMA = `frankengit-${entity}-operator-v1`;
const SCHEMA = `frankengit-${kind}-${entity}-import-v1`, LIMIT = 256 * 1024;
const MAPPED_SCHEMA = 'frankengit-native-issue-import-v2';
const SCOPED_SCHEMA = `frankengit-${kind}-issue-import-v${kind === 'native' ? 3 : 2}`;
function captureSchema(capture, scoped = false) {
  if (scoped) return SCOPED_SCHEMA;
  return kind === 'native' && entity === 'issue' && capture.schema === 'frankengit-native-issue-capture-v3' ? MAPPED_SCHEMA : SCHEMA;
}
const RECORD_BYTES_LIMIT = 16 * 1024 * 1024;
const encode = value => Buffer.from(JSON.stringify(value) + '\n');
const profile = milestone ? '_milestone' : discussion ? '_discussion' : '';
const fail = code => { throw operatorError(`${kind}${profile}_import_${code}`); };
const hash = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const exact = (value, names) => value && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
function options(raw, preparing) {
  const allowed = ['workdir', 'href', 'tenant', 'repository', 'tokenFile', 'timeoutMs', 'signal', 'onProgress',
    ...(preparing ? ['captureFile', 'offset', 'maxRequestBytes', ...(entity === 'issue' ? ['principal', 'incarnation'] : [])]
      : ['operation', 'confirm', 'retryUnresolved', 'maxMutations', 'quotaPauseMs'])];
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || Object.keys(raw).some(k => !allowed.includes(k))) fail('destination_options');
  const o = issueConnectionOptions({ ...raw, timeoutMs: raw.timeoutMs ?? 300000 }, discussion ? 'discussion' : 'issue');
  o.workdir = operatorPath(raw.workdir);
  if (preparing) {
    if (entity === 'issue') Object.assign(o, issuePreparationScope(raw));
    o.captureFile = operatorPath(raw.captureFile); o.offset = natural(raw.offset ?? 0, 'number offset');
    if (milestone && o.offset !== 0) fail('mapped_milestones_have_no_offset');
    o.maxRequestBytes = natural(raw.maxRequestBytes ?? RECORD_BYTES_LIMIT, 'request byte limit', 1, RECORD_BYTES_LIMIT);
  } else {
    if (!['run', 'status'].includes(o.operation) || !hash(o.confirm)) fail('confirmation_required');
    o.retryUnresolved = raw.retryUnresolved ?? false;
    if (typeof o.retryUnresolved !== 'boolean' || (o.operation === 'status' && o.retryUnresolved)) fail('explicit_retry_only');
    o.maxMutations = natural(raw.maxMutations ?? 100, 'mutation limit', 1, 2200);
    o.quotaPauseMs = natural(raw.quotaPauseMs ?? QUOTA_PAUSE_MS, 'quota pause', 1, QUOTA_PAUSE_MS);
  }
  return o;
}
// serve-http refuses a request over the principal's per-minute quota before admission, with
// 429 and `Retry-After: 60`. Every step's status query counts, so once a resumed batch has
// more committed steps than one window allows, failing on that 429 would end every run before
// its first new step. A refusal that reached no mutation (a status query, or the outcome lookup
// that opens a retry: operator state other than `submitted_unknown`) is therefore asked again
// after one window, within this run's lifetime. A refused send is never repeated here.
const QUOTA_PAUSE_MS = 60000;
async function patiently(attempt, o, life) {
  for (;;) {
    try { return await attempt(); } catch (error) {
      if (error?.status !== 429 || error.operator_state === 'submitted_unknown') throw error;
      await sleep(o.quotaPauseMs, undefined, { signal: life.signal });
    }
  }
}
function lifetime(o) {
  const stop = new AbortController(), signal = o.signal ? AbortSignal.any([o.signal, stop.signal]) : stop.signal;
  const timer = setTimeout(() => stop.abort(), o.timeoutMs);
  return { signal, check: () => signal.throwIfAborted(), close: () => { clearTimeout(timer); stop.abort(); } };
}
async function directory(path) {
  const stat = await lstat(path);
  if (typeof process.getuid !== 'function' || !stat.isDirectory() || stat.uid !== process.getuid() || (stat.mode & 0o077)) fail('private_workdir_required');
  return join(await realpath(dirname(path)), basename(path));
}
async function synchronizeDirectory(path) {
  const fd = await open(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try { await fd.sync(); } finally { await fd.close(); }
}
async function tokenFingerprint(path, check) {
  const bytes = await readPrivateOperatorFile(path, MAX_CREDENTIAL_TOKEN_BYTES + 1, check);
  try {
    const token = bytes.toString('ascii').replace(/\n$/, '');
    if (bytes.some(b => b > 127) || !isCredentialToken(token)) fail('native_token');
    return recordDigest(Buffer.from(token));
  } finally { bytes.fill(0); }
}
function canonical(bytes) {
  const value = parseOperatorJson(bytes, `${kind}${profile}_import_json`);
  if (!encode(value).equals(bytes)) fail('journal_encoding');
  return value;
}
async function optional(path, maximum, check) {
  try { return await readPrivateOperatorFile(path, maximum, check); }
  catch (error) { if (error.code === 'ENOENT') return null; throw error; }
}
async function saveExact(path, bytes) {
  try { await saveOperatorRecord(path, bytes); }
  catch (error) {
    if (error.code !== 'EEXIST') throw error;
    const current = await readSynchronizedOperatorRecord(path, LIMIT);
    if (!current.equals(bytes)) fail('observation_conflict');
  }
}
async function prepare(raw) {
  const o = options(raw, true), life = lifetime(o);
  try {
    const bytes = await readPrivateOperatorFile(o.captureFile, CAPTURE_LIMIT, life.check);
    const source = parseCapture(bytes), steps = issueImportSteps(source, o.offset);
    const fingerprint = await tokenFingerprint(o.tokenFile, life.check);
    const workdir = await privateRecordPath(o.workdir); life.check();
    // The new directory is the create-only arbitration point. Partial preparation
    // is retained; no reader can run it until the final manifest has synced.
    await mkdir(workdir, { mode: 0o700 }); await synchronizeDirectory(dirname(workdir));
    await saveOperatorRecord(join(workdir, 'capture.json'), bytes, life.check);
    const requests = []; let requestBytes = 0;
    for (const [index, step] of steps.entries()) {
      life.check();
      const client = new Client({ href: o.href, timeoutMs: o.timeoutMs });
      try {
        await connectIssueToken(client, o, life.check);
        await client.stage(step.number, step.expected_version, step.action, step.fields,
          { tenant: o.tenant, repository: o.repository, ...issuePreparationScope(o) });
        const exported = client.exportReceipt();
        if (Buffer.byteLength(exported) > MAX_RECEIPT_BYTES) fail('receipt_limit');
        const receipt = JSON.parse(exported);
        if (receipt.request.credential_fingerprint !== fingerprint) fail('native_credential_changed');
        const record = encode({ schema: o.principal === undefined ? OPERATOR_SCHEMA : 'frankengit-issue-operator-v2', href: o.href,
          tenant: o.tenant, repository: o.repository, receipt });
        requestBytes += record.length;
        if (requestBytes > o.maxRequestBytes) fail('request_byte_limit');
        const saved = await saveOperatorRecord(join(workdir, `step-${String(index).padStart(6, '0')}.request.json`), record, life.check);
        requests.push(saved.sha256);
      } finally { client.disconnect(); }
    }
    const manifest = { schema: captureSchema(source, o.principal !== undefined), href: o.href, tenant: o.tenant, repository: o.repository,
      ...issuePreparationScope(o),
      credential_fingerprint: fingerprint, source_sha256: recordDigest(bytes),
      steps_sha256: recordDigest(encode(steps)), offset: o.offset, step_count: steps.length,
      request_sha256: requests, request_bytes: requestBytes };
    const saved = await saveOperatorRecord(join(workdir, 'manifest.json'), encode(manifest), life.check);
    return { type: `${kind}_${entity}_import_prepared`, workdir, plan_sha256: saved.sha256,
      source: source.source, steps: steps.length, mapping: milestone
        ? source.milestones.map(row => ({ source: row.source_number, target: row.destination_number }))
        : source[collection].map(row => ({ source: row.number, target: row.number + o.offset })),
      ...(milestone ? { phase: source.phase } : {}),
      mutation_submitted: false, atomic_batch: false };
  } finally { life.close(); }
}
async function load(o, check) {
  const root = await directory(o.workdir);
  const bytes = await readSynchronizedOperatorRecord(join(root, 'manifest.json'), LIMIT, check);
  const digest = recordDigest(bytes), m = canonical(bytes);
  const scoped = entity === 'issue' && m.schema === SCOPED_SCHEMA;
  if (digest !== o.confirm || !exact(m, ['schema', 'href', 'tenant', 'repository', 'credential_fingerprint',
    ...(scoped ? ['principal', 'incarnation'] : []),
    'source_sha256', 'steps_sha256', 'offset', 'step_count', 'request_sha256', 'request_bytes']) ||
    !(scoped || m.schema === SCHEMA || (kind === 'native' && entity === 'issue' && m.schema === MAPPED_SCHEMA)) ||
    m.href !== o.href || m.tenant !== o.tenant || m.repository !== o.repository ||
    !hash(m.credential_fingerprint) || !hash(m.source_sha256) || !hash(m.steps_sha256)) fail('plan_mismatch');
  const sourceBytes = await readPrivateOperatorFile(join(root, 'capture.json'), CAPTURE_LIMIT, check);
  if (recordDigest(sourceBytes) !== m.source_sha256) fail('source_package_changed');
  const capture = parseCapture(sourceBytes), steps = issueImportSteps(capture, m.offset);
  if (m.schema !== captureSchema(capture, scoped) || (milestone && m.offset !== 0)) fail('capture_profile_mismatch');
  if (steps.length !== m.step_count || recordDigest(encode(steps)) !== m.steps_sha256 ||
      !Array.isArray(m.request_sha256) || m.request_sha256.length !== steps.length ||
      m.request_sha256.some(value => !hash(value)) || !Number.isSafeInteger(m.request_bytes) ||
      m.request_bytes < 1 || m.request_bytes > RECORD_BYTES_LIMIT) fail('step_plan_changed');
  if (scoped) issuePreparationScope(m);
  if (await tokenFingerprint(o.tokenFile, check) !== m.credential_fingerprint && !scoped) fail('original_native_credential_required');
  const selected = { root, digest, manifest: m, capture, steps, scoped }; let total = 0;
  // Validate the complete immutable request set before the first network call.
  // No missing or changed later request can be silently replaced after a prefix.
  for (const [index, step] of steps.entries()) {
    const record = await optional(join(root, `step-${String(index).padStart(6, '0')}.request.json`), MAX_RECEIPT_BYTES * 2, check);
    if (!record) fail('request_custody_incomplete');
    total += record.length;
    if (total > RECORD_BYTES_LIMIT || requestRecord(record, selected, step) !== m.request_sha256[index]) fail('prepared_request_changed');
    // Verify EVERY original key using the shipped client's own commitment
    // codec before any outcome read or mutation. A digest-valid later request
    // must not defer a key/body/scope mismatch until after a committed prefix.
    const client = new Client({ href: o.href, timeoutMs: o.timeoutMs });
    try {
      await connectIssueToken(client, o, check);
      await client.restoreReceipt(JSON.stringify(canonical(record).receipt)); check();
    } finally { client.disconnect(); }
  }
  if (total !== m.request_bytes) fail('request_byte_count');
  return selected;
}
// Shared offline preflight for a complete prepared batch. It validates the same
// immutable custody as run/status, but performs no outcome query or mutation.
// Synchronization is intentional: a submitting consumer establishes its own
// readback barriers. The result is local validation, not a canonical outcome.
async function inspect(raw) {
  const allowed = ['workdir', 'href', 'tenant', 'repository', 'tokenFile', 'timeoutMs', 'signal', 'confirm'];
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || Object.keys(raw).some(k => !allowed.includes(k))) fail('inspection_options');
  const o = options({ ...raw, operation: 'status' }, false), life = lifetime(o);
  try {
    const selected = await load(o, life.check), m = selected.manifest;
    life.check();
    return { type: `${kind}_${entity}_import_verified`, plan_sha256: selected.digest,
      ...(selected.scoped ? { principal: m.principal, incarnation: m.incarnation } : {}),
      source: selected.capture.source, source_sha256: m.source_sha256, offset: m.offset,
      ...(milestone ? { phase: selected.capture.phase,
        milestones: selected.capture.milestones.map(row => ({ source: row.source_number, destination: row.destination_number })) }
        : { [collection]: selected.capture[collection].map(({ number, id }) => ({ number, id })) }),
      steps: selected.steps.length, request_bytes: m.request_bytes,
      network_accessed: false, mutation_submitted: false };
  } finally { life.close(); }
}
async function senderLock(root, digest) {
  const path = join(root, 'sender.lock');
  let fd;
  try { fd = await open(path, constants.O_RDWR | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600); }
  catch (error) { if (error.code === 'EEXIST') fail('sender_lock_retained'); throw error; }
  let identity;
  try { identity = await fd.stat(); await fd.writeFile(encode({ plan_sha256: digest })); await fd.sync(); await synchronizeDirectory(root); }
  catch (error) { await fd.close(); throw error; } // Suspect lock remains blocking.
  return async () => {
    try {
      const current = await lstat(path);
      if (!current.isFile() || current.dev !== identity.dev || current.ino !== identity.ino) fail('sender_lock_changed');
      await unlink(path); await synchronizeDirectory(root);
    } finally { await fd.close(); }
  };
}
function requestRecord(bytes, selected, step) {
  const value = canonical(bytes), p = value.receipt?.request;
  const m = selected.manifest;
  const binding = { tenant: m.tenant, repository: m.repository,
    ...(selected.scoped ? { principal: m.principal, incarnation: m.incarnation } : {}) };
  const expected = request(step.number, step.expected_version, step.action, step.fields, binding);
  if (!exact(value, ['schema', 'href', 'tenant', 'repository', 'receipt']) ||
      value.schema !== (selected.scoped ? 'frankengit-issue-operator-v2' : OPERATOR_SCHEMA) ||
      value.receipt?.schema !== `frankengit-${entity}-retry-v${selected.scoped ? 2 : 1}` ||
      value.href !== m.href || value.tenant !== m.tenant || value.repository !== m.repository ||
      !p || p.number !== expected.number || p.expected_version !== expected.expected_version || p.action !== expected.action ||
      p.body !== expected.body || !encode(p.fields).equals(encode(expected.fields)) ||
      p.credential_fingerprint !== m.credential_fingerprint || !exact(p.binding, Object.keys(binding)) ||
      Object.keys(binding).some(key => p.binding[key] !== binding[key])) fail('request_plan_mismatch');
  // Whole-plan load and the active operator both restore with the shipped
  // client's exact commitment codec. There is no parallel key codec here.
  return recordDigest(bytes);
}
function terminal(value) {
  if (!value || !['committed', 'refused'].includes(value.outcome) || typeof value.tx !== 'string' || !value.tx ||
      value.tx.length > 256 || (value.outcome === 'committed'
        ? typeof value.rcr !== 'string' || !value.rcr || value.refusal !== null
        : value.rcr !== null || typeof value.refusal !== 'string' || !value.refusal)) fail('invalid_terminal');
  return { outcome: value.outcome, tx: value.tx, rcr: value.rcr, refusal: value.refusal };
}
function decisionRecord(bytes, selected, index, requestDigest) {
  const value = canonical(bytes);
  if (!exact(value, ['schema', 'plan_sha256', 'index', 'request_sha256', 'result']) ||
      value.schema !== `${selected.manifest.schema}/terminal` || value.plan_sha256 !== selected.digest ||
      value.index !== index || value.request_sha256 !== requestDigest ||
      !encode(value.result).equals(encode(terminal(value.result)))) fail('terminal_record_mismatch');
  return value;
}
async function run(raw) {
  const o = options(raw, false), life = lifetime(o);
  let release = null, error = null, observedTerminal = null;
  const summary = { type: `${kind}_${entity}_import_progress`, plan_sha256: o.confirm, operation: o.operation,
    committed_observed: 0, mutation_calls: 0, next_step: 0, complete: false, stop_reason: null,
    atomic_batch: false, absence_proves_non_commit: false };
  try {
    const selected = await load(o, life.check);
    summary.total_steps = selected.steps.length; summary.source = selected.capture.source;
    if (milestone) summary.phase = selected.capture.phase;
    if (o.operation === 'run') release = await senderLock(selected.root, selected.digest);
    for (const [index, step] of selected.steps.entries()) {
      life.check(); observedTerminal = null; summary.next_step = index;
      const stem = join(selected.root, `step-${String(index).padStart(6, '0')}`);
      const record = `${stem}.request.json`, decision = `${stem}.terminal.json`, started = `${stem}.started.json`;
      const expectedStart = encode({ schema: `${selected.manifest.schema}/started`, plan_sha256: selected.digest, index });
      const start = await optional(started, LIMIT, life.check), saved = await optional(record, MAX_RECEIPT_BYTES * 2, life.check);
      const known = await optional(decision, LIMIT, life.check);
      if (start && !start.equals(expectedStart)) fail('start_record_mismatch');
      if (!saved) fail('request_custody_incomplete');
      const requestDigest = requestRecord(saved, selected, step);
      if (requestDigest !== selected.manifest.request_sha256[index]) fail('prepared_request_changed');
      const retained = known ? decisionRecord(known, selected, index, requestDigest) : null;
      const invoke = selectedOperation => operation({ operation: selectedOperation, href: o.href, tenant: o.tenant,
        repository: o.repository, tokenFile: o.tokenFile, record, signal: life.signal, timeoutMs: o.timeoutMs });
      let result = await patiently(() => invoke('status'), o, life);
      if (retained && (result.state !== 'terminal_observed' || !encode(terminal(result.result)).equals(encode(retained.result)))) fail('terminal_observation_regressed');
      if (result.state !== 'terminal_observed') {
        if (o.operation === 'status' || (start && !o.retryUnresolved)) {
          summary.stop_reason = start ? 'unresolved_original_request' : 'not_started_locally'; break;
        }
        if (summary.mutation_calls >= o.maxMutations) { summary.stop_reason = 'mutation_limit'; break; }
        life.check();
        // The exact key/body already belongs to the root-last prepared plan.
        // Mark local dispatch responsibility before asking the shipped operator
        // to query once more and, only if still undecided, send those bytes.
        if (!start) await saveOperatorRecord(started, expectedStart, life.check);
        summary.mutation_calls++;
        result = await patiently(() => invoke('retry'), o, life);
      }
      if (result.state !== 'terminal_observed') { summary.stop_reason = 'unresolved_original_request'; break; }
      observedTerminal = { index, ...terminal(result.result) };
      // A parsed terminal survives later cancellation. Persist its identity and
      // original receipt hash before considering another mutation.
      const current = await readSynchronizedOperatorRecord(record, MAX_RECEIPT_BYTES * 2);
      const observedDigest = requestRecord(current, selected, step);
      if (result.record_sha256 !== observedDigest || (requestDigest !== null && requestDigest !== observedDigest)) fail('request_changed_after_observation');
      const entry = { schema: `${selected.manifest.schema}/terminal`, plan_sha256: selected.digest, index,
        request_sha256: observedDigest, result: terminal(result.result) };
      await saveExact(decision, encode(entry));
      if (entry.result.outcome === 'refused') { summary.stop_reason = 'terminal_refusal'; summary.refusal = entry.result; break; }
      summary.committed_observed++; summary.next_step = index + 1;
      o.onProgress(Object.freeze({ index, number: step.number, action: step.action, outcome: 'committed', tx: entry.result.tx }));
    }
    summary.complete = summary.committed_observed === selected.steps.length;
    if (summary.complete) summary.stop_reason = 'all_committed';
  } catch (cause) { error = cause instanceof Error ? cause : operatorError(`${kind}_import_failed`); }
  finally {
    if (summary.total_steps !== undefined && summary.committed_observed === summary.total_steps) {
      summary.complete = true; summary.stop_reason = 'all_committed';
    }
    if (release) try { await release(); } catch (cleanup) { error ??= cleanup; }
    life.close();
  }
  if (error) {
    error.import_progress = { ...summary };
    if (observedTerminal) error.observed_terminal = observedTerminal;
    throw error;
  }
  return summary;
}

return Object.freeze({ prepare, inspect, run });
}
