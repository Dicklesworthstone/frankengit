// External read-only operator for the existing native artifact API. A saved
// receipt selects expected bytes; it is not authenticated producer/check proof.
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { createHash, randomBytes } from 'node:crypto';
import { constants as F } from 'node:fs';
import { performance } from 'node:perf_hooks';
import { lstat, open, link, unlink } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { outcomeEndpoint } from './transaction_outcome.mjs';
import { absolute, contains, directory, names, readPrivate, parseJson, syncDirectory } from './workflow_watch_io.mjs';
import { configuration, loadConfiguration, settledDispatch, validateDispatchEnvelope, watchIdentity } from './workflow_watch.mjs';
import { retainedInputFits } from './workflow_artifact_report.mjs';
import { markerMatches } from './workflow_attempt_report.mjs';
import { nativeController } from './workflow_supervisor.mjs';

const MAX = 64 * 1024 * 1024, JSON_MAX = 16 * 1024;
const MANIFEST_MAX = 1024 * 1024;
// Native bounds its compact manifest, then wraps it. The file receipt envelope
// is the larger of the two fixed formats; do not charge it to the manifest.
const RECEIPT_MAX = MANIFEST_MAX + Buffer.byteLength(JSON.stringify({
  type: 'trusted_workflow_artifact_receipt', manifest_id_sha256: '0'.repeat(64), manifest: null,
})) - 4;
const TRUST = 'trusted-workflow-local-owner';
const STEP_OUTCOMES = ['succeeded', 'failed', 'cancelled', 'timed_out', 'output_limit', 'containment_failure'];
const JOB_OUTCOMES = ['succeeded', 'failed', 'skipped', 'cancelled', 'timed_out', 'output_limit', 'refused'];
export class ArtifactDownloadError extends Error {
  constructor(code) { super(code); this.name = 'ArtifactDownloadError'; this.code = code; }
}
const refuse = code => { throw new ArtifactDownloadError(code); };
function fields(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== keys.length ||
      keys.some(k => !Object.hasOwn(value, k))) refuse('artifact_fields_invalid');
}
function hex(value, width) {
  if (typeof value !== 'string' || value.length !== width || !/^[0-9a-f]+$/.test(value)) refuse('artifact_identity_invalid');
  return value;
}
function rawPath(value, maximum) {
  if (typeof value !== 'string' || !value.length || value.length > maximum * 2 || !/^(?:[0-9a-f]{2})+$/.test(value)) {
    refuse('artifact_selector_invalid');
  }
}
// Like retained::source_identity, project only a SHA-256 RCR into the
// payload identity. The codec components and algorithm are canonical u16s.
function sourceDigest(value) {
  const qualified = /^frankengit\/rcr\/v1\/v(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\/alg:([1-9]\d{0,4})\/((?:[0-9a-f]{2}){1,64})$/;
  const match = typeof value === 'string' && qualified.exec(value);
  if (!match || match.slice(1, 4).some(n => Number(n) > 65535)) refuse('artifact_identity_invalid');
  const [, , , algorithm, digest] = match;
  return algorithm === '2' ? hex(digest, 64) : null;
}
// Earlier receipts have no capsule or check binding. An absent pair can
// only match two null metadata fields.
function producerDigests(manifest) {
  const { build_input_capsule_id: capsule, check_receipt_id: check, producer } = manifest;
  const legacy = (capsule === null && check === null) || (capsule === undefined && check === undefined);
  return {
    build_capsule_sha256: legacy ? null : hex(capsule, 64),
    check_receipt_sha256: legacy ? null : hex(check, 64),
    source_rcr_sha256: legacy && !Object.hasOwn(producer, 'source_rcr') ? null : sourceDigest(producer.source_rcr),
  };
}
// The independently supplied scope is never learned from the downloaded reply.
export function selectArtifact(input, receipt) {
  return selectReceipt(input, receipt, false);
}
function selectReceipt(input, receipt, offline) {
  const logs = input && (Object.hasOwn(input, 'step_index') || Object.hasOwn(input, 'stream'));
  fields(input, [...(offline ? [] : ['endpoint']), 'scope', 'job_id_hex', ...(logs ? ['step_index', 'stream'] : ['path_hex'])]);
  const endpoint = offline ? null : outcomeEndpoint(input.endpoint), scope = input.scope;
  fields(scope, ['tenant_id', 'repository_id', 'repository_incarnation_id', 'trust_domain']);
  for (const key of ['tenant_id', 'repository_id', 'repository_incarnation_id']) hex(scope[key], 32);
  if (scope.trust_domain !== TRUST) refuse('artifact_scope_invalid');
  rawPath(input.job_id_hex, 256);
  if (logs) {
    if (!Number.isSafeInteger(input.step_index) || input.step_index < 0 || !['stdout', 'stderr'].includes(input.stream)) {
      refuse('artifact_log_selector_invalid');
    }
  } else rawPath(input.path_hex, 4096);
  fields(receipt, ['type', 'manifest_id_sha256', 'manifest']);
  hex(receipt.manifest_id_sha256, 64);
  const m = receipt.manifest, p = m?.producer;
  if (m?.schema_version !== 1 || m.job_id_hex !== input.job_id_hex ||
      p?.tenant_id !== scope.tenant_id || p.repository_id !== scope.repository_id ||
      p.repository_incarnation !== scope.repository_incarnation_id ||
      m.job_success_asserted !== false || m.cache_reuse_authorized !== false) refuse('artifact_receipt_mismatch');
  if (Buffer.byteLength(JSON.stringify(m)) > MANIFEST_MAX) refuse('artifact_manifest_limit');
  const producer = producerDigests(m);
  if (logs) return selectLog(input, receipt, endpoint, scope, producer);
  if (receipt.type !== 'trusted_workflow_artifact_receipt' || m.type !== 'trusted_workflow_artifact_provenance' ||
      Object.hasOwn(m, 'logs') || !Array.isArray(m.outputs) || !m.outputs.length || m.outputs.length > 64) refuse('artifact_receipt_mismatch');
  const seen = new Set(); let selected;
  for (const file of m.outputs) {
    fields(file, ['path_hex', 'artifact_id_sha256', 'payload_sha256', 'payload_bytes', 'executable']);
    rawPath(file.path_hex, 4096); hex(file.artifact_id_sha256, 64); hex(file.payload_sha256, 64);
    if (seen.has(file.path_hex) || !Number.isSafeInteger(file.payload_bytes) || file.payload_bytes < 0 ||
        file.payload_bytes > MAX || typeof file.executable !== 'boolean') refuse('artifact_output_invalid');
    seen.add(file.path_hex); if (file.path_hex === input.path_hex) selected = file;
  }
  if (!selected) refuse('artifact_output_not_selected');
  return { endpoint, scope: { ...scope }, producer, output: { ...selected }, manifest_id_sha256: receipt.manifest_id_sha256 };
}
function selectLog(input, receipt, endpoint, scope, producer) {
  const m = receipt.manifest;
  if (receipt.type !== 'trusted_workflow_log_receipt' || m.type !== 'trusted_workflow_log_provenance' ||
      Object.hasOwn(m, 'outputs') || !JOB_OUTCOMES.includes(m.observed_job_outcome) ||
      !Array.isArray(m.logs) || !m.logs.length || m.logs.length > 8192) refuse('artifact_log_receipt_invalid');
  const pairs = new Map(); let selected;
  for (const log of m.logs) {
    fields(log, ['step_index', 'step_name_hex', 'script_sha256', 'stream', 'observed_step_outcome', 'exit_code',
      'output_complete', 'artifact_id_sha256', 'payload_sha256', 'payload_bytes']);
    hex(log.script_sha256, 64); hex(log.artifact_id_sha256, 64); hex(log.payload_sha256, 64);
    if (!Number.isSafeInteger(log.step_index) || log.step_index < 0 || !['stdout', 'stderr'].includes(log.stream) ||
        !STEP_OUTCOMES.includes(log.observed_step_outcome) || typeof log.output_complete !== 'boolean' ||
        (log.exit_code !== null && (!Number.isInteger(log.exit_code) || log.exit_code < -2147483648 || log.exit_code > 2147483647)) ||
        !Number.isSafeInteger(log.payload_bytes) || log.payload_bytes < 0 || log.payload_bytes > MAX ||
        (log.step_name_hex !== null && (typeof log.step_name_hex !== 'string' || log.step_name_hex.length > 1024 * 1024 ||
          !/^(?:[0-9a-f]{2})*$/.test(log.step_name_hex)))) refuse('artifact_log_observation_invalid');
    const pair = pairs.get(log.step_index) ?? new Map();
    if (pair.has(log.stream)) refuse('artifact_log_duplicate');
    const other = pair.values().next().value;
    if (other && ['step_name_hex', 'script_sha256', 'observed_step_outcome', 'exit_code', 'output_complete']
      .some(key => other[key] !== log[key])) refuse('artifact_log_observation_mismatch');
    pair.set(log.stream, log); pairs.set(log.step_index, pair);
    if (log.step_index === input.step_index && log.stream === input.stream) selected = log;
  }
  if ([...pairs.values()].some(pair => pair.size !== 2)) refuse('artifact_log_pair_incomplete');
  if (!selected) refuse('artifact_output_not_selected');
  return { endpoint, scope: { ...scope }, producer, output: { ...selected }, manifest_id_sha256: receipt.manifest_id_sha256,
    // Retained observations, not authenticated execution or a completeness upgrade.
    log_observation: { step_index: selected.step_index, stream: selected.stream, script_sha256: selected.script_sha256,
      observed_job_outcome: m.observed_job_outcome, observed_step_outcome: selected.observed_step_outcome,
      exit_code: selected.exit_code, output_complete: selected.output_complete } };
}
function metadata(value, selected) {
  fields(value, ['type', 'schema_version', 'tenant_id', 'repository_id', 'repository_incarnation_id', 'trust_domain',
    'scope_sha256', 'artifact_id', 'payload_sha256', 'payload_bytes', 'media_type', 'kind', 'build_capsule_sha256',
    'check_receipt_sha256', 'source_rcr_sha256', 'retention_canonical_hex', 'payload_verified',
    'provenance_authenticated', 'canonical_repository_published', 'retention_enforced', 'read_only']);
  if (value.type !== 'artifact_metadata' || value.schema_version !== 1 ||
      Object.keys(selected.scope).some(k => value[k] !== selected.scope[k]) ||
      Object.keys(selected.producer).some(k => value[k] !== selected.producer[k]) ||
      value.artifact_id !== selected.output.artifact_id_sha256 || value.payload_sha256 !== selected.output.payload_sha256 ||
      value.payload_bytes !== selected.output.payload_bytes || value.kind !== (selected.log_observation ? 'build_log' : 'ci_artifact') ||
      value.payload_verified !== true || value.provenance_authenticated !== false ||
      value.canonical_repository_published !== false || value.retention_enforced !== false || value.read_only !== true ||
      typeof value.media_type !== 'string' || value.media_type.length > 256) refuse('artifact_metadata_mismatch');
  hex(value.scope_sha256, 64);
  rawPath(value.retention_canonical_hex, 512);
}
async function absent(path) {
  try { await lstat(path); } catch (error) { if (error.code === 'ENOENT') return; throw error; }
  refuse('artifact_output_exists');
}
// The consumer owns one chunk at a time. Pausing at yield propagates disk
// backpressure to the socket; neither artifacts nor logs are buffered in full.
// Both GETs still own their connection through close, including early return.
// No redirects, retries, cookies, ambient proxy, or local custody fallback.
async function* responseChunks(url, token, maximum, expectedType, options, checkpoint, attachment) {
  let request, response, timer, closed, failure;
  const stop = error => {
    failure ??= error;
    response?.destroy(failure); request?.destroy(failure);
  };
  const abort = () => stop(new ArtifactDownloadError('artifact_download_cancelled'));
  try {
    const remaining = checkpoint();
    request = (url.startsWith('https:') ? httpsRequest : httpRequest)(url, {
      method: 'GET', agent: false, maxHeaderSize: JSON_MAX, rejectUnauthorized: true,
      ...(options.ca ? { ca: options.ca } : {}), headers: { Authorization: `Bearer ${token}`,
        'User-Agent': 'frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)',
        Accept: expectedType, 'Accept-Encoding': 'identity', 'Cache-Control': 'no-store', Connection: 'close' },
    });
    let rejectHeaders;
    const headers = new Promise((resolve, reject) => {
      rejectHeaders = reject;
      request.once('response', incoming => {
        response = incoming;
        // Install before resolving: cancellation can race attaching the iterator.
        incoming.on('error', () => { failure ??= new ArtifactDownloadError('artifact_response_incomplete'); });
        resolve(incoming);
      });
      request.on('error', () => {
        failure ??= new ArtifactDownloadError('artifact_transport_unavailable');
        reject(failure);
      });
    });
    closed = new Promise(resolve => request.once('close', () => {
      if (!response) rejectHeaders(failure ?? new ArtifactDownloadError('artifact_response_incomplete'));
      resolve();
    }));
    options.signal?.addEventListener('abort', abort, { once: true });
    timer = setTimeout(() => stop(new ArtifactDownloadError('artifact_download_timeout')), remaining);
    if (options.signal?.aborted) abort(); else request.end();
    const incoming = await headers;
    if (failure) throw failure;
    if (incoming.statusCode !== 200) refuse('artifact_http_refused');
    const names = incoming.rawHeaders.filter((_, i) => i % 2 === 0).map(k => k.toLowerCase())
      .filter(k => ['content-type', 'content-length', 'content-encoding', 'content-disposition', 'transfer-encoding'].includes(k));
    const length = incoming.headers['content-length'];
    if (new Set(names).size !== names.length || incoming.headers['transfer-encoding'] !== undefined ||
        typeof length !== 'string' || !/^(0|[1-9][0-9]*)$/.test(length) || BigInt(length) > BigInt(maximum) ||
        incoming.headers['content-type']?.split(';')[0].trim().toLowerCase() !== expectedType ||
        (incoming.headers['content-encoding'] ?? 'identity').toLowerCase() !== 'identity' ||
        (attachment && incoming.headers['content-disposition'] !== attachment)) refuse('artifact_response_framing');
    let size = 0, count = 0;
    for await (const chunk of incoming) {
      if (failure) throw failure;
      checkpoint();
      size += chunk.length;
      if (size > maximum || count++ >= 65536) refuse('artifact_response_limit');
      yield chunk;
    }
    if (failure) throw failure;
    checkpoint();
    if (!incoming.complete || size !== Number(length)) refuse('artifact_response_incomplete');
  } catch (error) {
    if (failure) throw failure;
    throw error instanceof ArtifactDownloadError ? error : new ArtifactDownloadError('artifact_transport_unavailable');
  } finally {
    clearTimeout(timer); options.signal?.removeEventListener('abort', abort);
    response?.destroy(); request?.destroy();
    if (closed) await closed;
  }
}
async function getMetadata(url, token, options, checkpoint) {
  const chunks = [];
  for await (const chunk of responseChunks(url, token, JSON_MAX, 'application/json', options, checkpoint)) chunks.push(chunk);
  return Buffer.concat(chunks);
}

// Private staging, exact length and digest, then create-only atomic visibility.
// The source is pulled only after each disk write finishes. A fixed-size owned
// block also prevents source buffer reuse from changing bytes between hash/write.
// This is exported for filesystem/stream contract tests, not forge authority.
export async function publishArtifactStream(destination, expected, source, checkpoint = () => {}) {
  const size = expected?.payload_bytes, digest = expected?.payload_sha256;
  if (!Number.isSafeInteger(size) || size < 0 || size > MAX ||
      typeof digest !== 'string' || !/^[0-9a-f]{64}$/.test(digest) || typeof checkpoint !== 'function') {
    refuse('artifact_output_invalid');
  }
  const parent = dirname(absolute(destination));
  await directory(parent); checkpoint();
  const temporary = `${destination}.writing-${randomBytes(16).toString('hex')}`;
  const handle = await open(temporary, F.O_CREAT | F.O_EXCL | F.O_WRONLY | F.O_NOFOLLOW, 0o600);
  let failure, failed = false, received = 0;
  try {
    checkpoint();
    const hash = createHash('sha256'), block = Buffer.allocUnsafe(Math.min(size, 64 * 1024));
    for await (const chunk of source) {
      checkpoint();
      if (!Buffer.isBuffer(chunk) || chunk.length > size - received) refuse('artifact_payload_mismatch');
      for (let offset = 0; offset < chunk.length;) {
        checkpoint();
        const length = Math.min(block.length, chunk.length - offset);
        chunk.copy(block, 0, offset, offset + length);
        const owned = block.subarray(0, length);
        await handle.writeFile(owned);
        hash.update(owned); received += length; offset += length;
      }
    }
    if (received !== size || hash.digest('hex') !== digest) refuse('artifact_payload_mismatch');
    checkpoint(); await handle.sync(); checkpoint();
    // Publication is the cancellation boundary. Never erase a visible result,
    // even if cancellation or a cleanup/fsync error arrives after this point.
    await link(temporary, destination);
  } catch (error) { failure = error; failed = true; }
  // Attempt every cleanup step, retaining the primary failure. In particular,
  // a close error must not strand the staging name or skip directory fsync.
  for (const cleanup of [() => handle.close(), () => unlink(temporary), () => syncDirectory(parent)]) {
    try { await cleanup(); } catch (error) { if (!failed) { failure = error; failed = true; } }
  }
  if (failed) throw failure;
  return received;
}
function deadlineCheckpoint(signal, timeout, operation) {
  if (!Number.isSafeInteger(timeout) || timeout < 1 || timeout > 300000) refuse('artifact_deadline_invalid');
  const deadline = performance.now() + timeout;
  return () => {
    if (signal?.aborted) refuse(`artifact_${operation}_cancelled`);
    const left = Math.floor(deadline - performance.now());
    if (left < 1) refuse(`artifact_${operation}_timeout`);
    return left;
  };
}
export async function downloadArtifact(input, receipt, token, destination, options = {}) {
  const selected = selectArtifact(input, receipt);
  return downloadSelected(selected, token, destination, options);
}
async function downloadSelected(selected, token, destination, options, commandCheckpoint) {
  if (typeof token !== 'string' || !/^[0-9a-f]{64}$/.test(token)) refuse('artifact_token_invalid');
  if (!options || Object.keys(options).some(k => !['signal', 'timeoutMs', 'ca'].includes(k)) ||
      (options.signal !== undefined && !(options.signal instanceof AbortSignal)) ||
      (options.ca !== undefined && (!Buffer.isBuffer(options.ca) || !options.ca.length || options.ca.length > 128 * 1024))) {
    refuse('artifact_transport_options_invalid');
  }
  const transport = { ...options, ...(options.ca ? { ca: Buffer.from(options.ca) } : {}) };
  const checkpoint = commandCheckpoint ?? deadlineCheckpoint(transport.signal, options.timeoutMs ?? 30000, 'download');
  absolute(destination); await directory(dirname(destination)); await absent(destination); checkpoint();
  const url = `${selected.endpoint}/api/v1/artifacts/${selected.output.artifact_id_sha256}`;
  const raw = await getMetadata(url, token, transport, checkpoint);
  metadata(parseJson(raw, JSON_MAX), selected);
  const chunks = responseChunks(url + '/content', token, selected.output.payload_bytes, 'application/octet-stream', transport,
    checkpoint, `attachment; filename="artifact-${selected.output.artifact_id_sha256}"`);
  const received = await publishArtifactStream(destination, selected.output, chunks, checkpoint);
  return { type: 'workflow_artifact_download', schema_version: 1, artifact_id: selected.output.artifact_id_sha256,
    payload_sha256: selected.output.payload_sha256, payload_bytes: received, output: destination,
    payload_sha256_verified: true, scope_matches_expected: true, artifact_identity_independently_verified: false,
    provenance_authenticated: false, canonical_repository_published: false, job_success_asserted: false,
    execution_performed: false, executable_mode_applied: false, retention_enforced: false,
    ...(selected.log_observation ? { log_observation: selected.log_observation } : {}) };
}
async function verifyExistingOutput(destination, expected, checkpoint) {
  checkpoint();
  await directory(dirname(absolute(destination)));
  checkpoint();
  const handle = await open(destination, F.O_RDONLY | F.O_NOFOLLOW | F.O_NONBLOCK).catch(error => {
    if (['ENOENT', 'ELOOP', 'EACCES'].includes(error.code)) refuse('artifact_existing_output_invalid');
    throw error;
  });
  try {
    const before = await handle.stat({ bigint: true });
    if (!before.isFile() || before.uid !== BigInt(process.getuid()) || before.nlink !== 1n ||
        (before.mode & 0o7777n) !== 0o600n) refuse('artifact_existing_output_invalid');
    if (before.size !== BigInt(expected.payload_bytes)) refuse('artifact_payload_mismatch');
    const hash = createHash('sha256'), buffer = Buffer.alloc(Math.min(64 * 1024, expected.payload_bytes));
    let offset = 0;
    while (offset < expected.payload_bytes) {
      checkpoint();
      const { bytesRead } = await handle.read(buffer, 0, Math.min(buffer.length, expected.payload_bytes - offset), offset);
      if (!bytesRead) refuse('artifact_payload_mismatch');
      hash.update(buffer.subarray(0, bytesRead)); offset += bytesRead;
    }
    const after = await handle.stat({ bigint: true });
    const selected = await lstat(destination, { bigint: true }).catch(error => {
      if (error.code === 'ENOENT') refuse('artifact_existing_output_changed');
      throw error;
    });
    const fields = ['dev', 'ino', 'uid', 'mode', 'nlink', 'size', 'mtimeNs', 'ctimeNs'];
    if (fields.some(key => before[key] !== after[key] || before[key] !== selected[key])) refuse('artifact_existing_output_changed');
    if (hash.digest('hex') !== expected.payload_sha256) refuse('artifact_payload_mismatch');
    checkpoint();
  } finally { await handle.close(); }
  checkpoint();
}
async function privateBytes(path, max) { absolute(path); await directory(dirname(path)); return readPrivate(path, max); }
function commandFlags(args, required, optional) {
  const allowed = [...required, '--timeout-ms', ...optional];
  const flags = {};
  for (let i = 0; i < args.length; i += 2) {
    if (!allowed.includes(args[i]) ||
        Object.hasOwn(flags, args[i]) || typeof args[i + 1] !== 'string' || args[i + 1].length === 0 ||
        args[i + 1].startsWith('--')) refuse('artifact_arguments_invalid');
    flags[args[i]] = args[i + 1];
  }
  if (required.some(k => !flags[k]) ||
      (flags['--timeout-ms'] && !/^[1-9][0-9]{0,5}$/.test(flags['--timeout-ms']))) refuse('artifact_arguments_invalid');
  return flags;
}

// The report binds native array order, including duplicate payloads and
// identical empty streams. Never use a content hash alone as a job selector.
function watchFlags(args) {
  const source = args.includes('--supervisor-config') ? ['--supervisor-config', '--lane'] : ['--watch-config'];
  return [...source, args.includes('--commit') ? '--commit' : '--watch-id'];
}
function watchRoots(watch) {
  // A configured executable may be offline. Never fill its vacant path with
  // downloaded data, even though the destination would be non-executable.
  return [watch.fg, watch.state_directory, watch.run_parent, watch.storage_root, ...(watch.artifacts ? [watch.artifacts.root] : [])];
}
async function watchedItems(flags, checkpoint, destination) {
  let watchId = flags['--watch-id'] && hex(flags['--watch-id'], 64);
  checkpoint();
  let config, roots;
  if (flags['--supervisor-config']) {
    const supervisor = await nativeController();
    const lane = await supervisor.loadBoundLane(flags['--supervisor-config'], flags['--lane']);
    config = lane.publisher.watch;
    roots = [lane.config.state_directory, ...lane.config.lanes.flatMap(({ publisher }) =>
      [publisher.state_directory, ...watchRoots(publisher.watch)])];
  } else {
    config = await loadConfiguration(flags['--watch-config']);
    roots = watchRoots(config);
  }
  if (flags['--commit']) {
    try { watchId = watchIdentity(config, flags['--commit']).id; }
    catch { refuse('artifact_commit_invalid'); }
  }
  if (destination && roots.some(root => contains(root, destination))) refuse('artifact_output_invalid');
  checkpoint();
  const dispatch = await settledDispatch(config, watchId, checkpoint);
  if (!dispatch) refuse('artifact_watch_unsettled');
  const { result, report, batch, commit } = dispatch;
  const items = [];
  for (const run of report.runs) {
    const jobs = new Map(run.execution.jobs.map((job, index) => [Buffer.from(job.id).toString('hex'), index]));
    if (jobs.size !== run.execution.jobs.length) refuse('artifact_watch_custody_invalid');
    for (const group of [...(run.artifacts ?? []), ...(run.artifact_logs ?? [])]) {
      const job = jobs.get(group.job_id_hex);
      if (job === undefined) refuse('artifact_watch_custody_invalid');
      for (const row of group.outputs ?? group.logs) items.push({ run, group, job, row });
    }
  }
  return { config, roots, batch, items, commit, watch_id: watchId, report_sha256: result.report_sha256 };
}
function position(watched, selector) {
  const match = /^([0-9a-f]{64})\.(0|[1-9][0-9]{0,3})$/.exec(selector);
  if (!match || match[1] !== watched.report_sha256 || Number(match[2]) >= watched.items.length) {
    refuse('artifact_selector_invalid');
  }
  return Number(match[2]);
}
function locator(row) {
  return row.stream ? { step_index: row.step_index, stream: row.stream } : { path_hex: row.path_hex };
}
async function custody(operation) {
  try { return await operation(); }
  catch (error) {
    if (error instanceof ArtifactDownloadError) throw error;
    refuse('artifact_watch_custody_invalid');
  }
}
export async function artifactListCommand(args, { signal } = {}) {
  const flags = commandFlags(args, watchFlags(args), ['--after', '--limit']);
  const limit = flags['--limit'] ?? '32';
  if (!/^(?:[1-9]|[12][0-9]|3[0-2])$/.test(limit)) refuse('artifact_arguments_invalid');
  const checkpoint = deadlineCheckpoint(signal, Number(flags['--timeout-ms'] ?? 30000), 'list');
  const watched = await custody(() => watchedItems(flags, checkpoint));
  const start = flags['--after'] ? position(watched, flags['--after']) + 1 : 0;
  const items = watched.items.slice(start, start + Number(limit)).map(({ run, group, job, row }, index) => ({
    selector: watched.report_sha256 + '.' + (start + index), workflow_path_hex: run.workflow_path_hex,
    run_id: run.run_id, job_id_hex: group.job_id_hex, final_job_outcome: run.execution.jobs[job].outcome,
    manifest_id_sha256: group.manifest_id_sha256,
    ...locator(row), artifact_id: row.artifact_id_sha256, payload_sha256: row.payload_sha256, payload_bytes: row.payload_bytes,
    ...(row.stream ? { observed_job_outcome: group.observed_job_outcome, observed_step_outcome: row.observed_step_outcome,
      exit_code: row.exit_code, output_complete: row.output_complete } : { executable: row.executable }),
  }));
  checkpoint();
  return { type: 'workflow_artifact_list', schema_version: 1, watch_id: watched.watch_id, commit: watched.commit,
    report_sha256: watched.report_sha256, items, next_after: start + items.length < watched.items.length ? items.at(-1).selector : null,
    read_only: true, payload_sha256_verified: false, job_success_asserted: false, provenance_authenticated: false,
    execution_performed: false, canonical_repository_published: false };
}

async function watchedSelection(flags, checkpoint, operation) {
  const downloading = operation === 'download';
  const watched = await watchedItems(flags, checkpoint, operation === 'verify' ? undefined : flags['--output']);
  const { config, batch, items } = watched;
  const selector = flags['--select'], { run, group, job, row } = items[position(watched, selector)];
  if (operation === 'bind' && row.stream) refuse('artifact_file_required');
  // The native worker names receipts by the job's position in the full
  // execution plan, including skipped jobs. No report-supplied local path.
  const dir = join(batch, 'workflow-' + run.run_id);
  await directory(dir);
  checkpoint();
  const marker = await readPrivate(join(dir, 'attempt.json'), 512 * 1024);
  const attempt = parseJson(marker, 512 * 1024);
  markerMatches(attempt, run);
  const { type, state, execution_plan, ...producer } = attempt;
  const filename = 'job-' + String(job).padStart(3, '0') + (row.stream ? '-logs.json' : '-artifacts.json');
  checkpoint();
  const receipt = parseJson(await readPrivate(join(dir, filename), RECEIPT_MAX), RECEIPT_MAX);
  const m = receipt.manifest;
  if (receipt.manifest_id_sha256 !== group.manifest_id_sha256 || m?.job_id_hex !== group.job_id_hex ||
      m.attempt_sha256 !== createHash('sha256').update(marker).digest('hex') || !isDeepStrictEqual(m.producer, producer) ||
      'alg:2:' + hex(m.workflow_graph_sha256, 64) !== run.execution.workflow_graph ||
      'alg:2:' + hex(m.workflow_source_sha256, 64) !== run.execution.workflow_source ||
      !isDeepStrictEqual(m.outputs, group.outputs) || !isDeepStrictEqual(m.logs, group.logs) ||
      m.observed_job_outcome !== group.observed_job_outcome) refuse('artifact_watch_custody_invalid');
  const scope = { tenant_id: config.tenant_id, repository_id: config.repository_id,
    repository_incarnation_id: config.repository_incarnation, trust_domain: TRUST };
  const input = { scope, job_id_hex: group.job_id_hex, ...locator(row), ...(downloading ? { endpoint: flags['--endpoint'] } : {}) };
  const selected = selectReceipt(input, receipt, !downloading);
  checkpoint();
  return { selected, config, roots: watched.roots, binding: { watch_id: watched.watch_id, selector, manifest_id_sha256: group.manifest_id_sha256,
    final_job_outcome: run.execution.jobs[job].outcome } };
}

// Only the immutable selector comes from the producer. The operator supplies
// the consumer's execution policy, local paths, job and destination separately.
async function bindConsumer(flags, producer, input, checkpoint) {
  let consumer;
  const root = flags['--artifact-root'], allowance = flags['--total-delivery-mib'];
  try {
    const base = await loadConfiguration(flags['--consumer-config']);
    const artifacts = base.artifacts ?? { root, selections: [] };
    if (root !== producer.config.artifacts.root || root !== artifacts.root ||
        ['tenant_id', 'repository_id', 'repository_incarnation', 'object_format'].some(key => base[key] !== producer.config[key])) {
      refuse('artifact_consumer_scope_mismatch');
    }
    // A subsequent selection may append a row, never replace a prior budget.
    if (allowance && (artifacts.total_delivery_mib !== undefined || !/^[1-9][0-9]{0,2}$/.test(allowance))) {
      refuse('artifact_consumer_invalid');
    }
    consumer = configuration({ ...base, artifacts: { ...artifacts,
      ...(allowance ? { total_delivery_mib: Number(allowance) } : {}),
      retained_inputs: [...(artifacts.retained_inputs ?? []), input] } });
    validateDispatchEnvelope(consumer);
  } catch (error) {
    if (error instanceof ArtifactDownloadError) throw error;
    refuse('artifact_consumer_invalid');
  }
  if (!retainedInputFits(consumer.artifacts, input, producer.selected.output.payload_bytes)) {
    refuse('artifact_consumer_limit');
  }
  if (watchRoots(consumer).some(path => contains(path, flags['--output']))) refuse('artifact_output_invalid');
  // Avoid writing an unusable configuration for an already-bound watcher.
  // This is a preflight only. Execution still owns the lock and binding check.
  for (const dir of [consumer.state_directory, consumer.run_parent]) {
    if ([...producer.roots, consumer.fg].some(path => contains(path, dir) || contains(dir, path))) {
      refuse('artifact_consumer_custody');
    }
    checkpoint();
    try {
      await directory(dir);
      if (dir === consumer.state_directory) await names(dir, 0);
    }
    catch { refuse('artifact_consumer_custody'); }
  }
  return consumer;
}

export async function artifactBindCommand(args, { signal } = {}) {
  const flags = commandFlags(args, [...watchFlags(args), '--select', '--consumer-config', '--artifact-root',
    '--workflow-path-hex', '--consumer-job', '--destination-hex', '--output'], ['--total-delivery-mib']);
  const checkpoint = deadlineCheckpoint(signal, Number(flags['--timeout-ms'] ?? 30000), 'bind');
  const destination = flags['--output'];
  try { absolute(destination); } catch { refuse('artifact_output_invalid'); }
  const producer = await custody(() => watchedSelection(flags, checkpoint, 'bind'));
  const { selected, binding } = producer;
  const input = { workflow_path_hex: flags['--workflow-path-hex'], consumer_job_id: flags['--consumer-job'],
    producer_manifest_id_sha256: selected.manifest_id_sha256, artifact_id_sha256: selected.output.artifact_id_sha256,
    output_path_hex: selected.output.path_hex, destination_hex: flags['--destination-hex'] };
  const consumer = await bindConsumer(flags, producer, input, checkpoint);
  const bytes = Buffer.from(JSON.stringify(consumer) + '\n');
  const digest = createHash('sha256').update(bytes).digest('hex');
  checkpoint();
  await absent(destination);
  await publishArtifactStream(destination, { payload_bytes: bytes.length, payload_sha256: digest }, [bytes], checkpoint);
  return { type: 'workflow_artifact_binding', schema_version: 1, ...binding, retained_input: input,
    output: destination, configuration_sha256: digest, total_delivery_mib: consumer.artifacts.total_delivery_mib,
    executable: selected.output.executable, payload_bytes: selected.output.payload_bytes, payload_sha256: selected.output.payload_sha256,
    payload_sha256_verified: false, provenance_authenticated: false, cache_reuse_authorized: false,
    execution_performed: false, canonical_repository_published: false, job_success_asserted: false };
}
async function artifactCommandSelection(args, downloading, signal) {
  const watched = args.includes('--watch-config') || args.includes('--supervisor-config');
  const source = watched ? [...watchFlags(args), '--select', ...(downloading ? ['--endpoint'] : [])] : ['--input', '--receipt'];
  const flags = commandFlags(args, [...source, '--output', ...(downloading ? ['--token-file'] : [])], downloading ? ['--ca-file'] : []);
  const checkpoint = deadlineCheckpoint(signal, Number(flags['--timeout-ms'] ?? 30000), downloading ? 'download' : 'verification');
  if (watched) {
    try { absolute(flags['--output']); } catch { refuse('artifact_output_invalid'); }
    if (downloading) {
      try { outcomeEndpoint(flags['--endpoint']); } catch { refuse('artifact_endpoint_invalid'); }
    }
    return { flags, checkpoint, ...await custody(() => watchedSelection(flags, checkpoint, downloading ? 'download' : 'verify')) };
  }
  const input = parseJson(await privateBytes(flags['--input'], JSON_MAX), JSON_MAX);
  const receipt = parseJson(await privateBytes(flags['--receipt'], RECEIPT_MAX), RECEIPT_MAX);
  return { flags, checkpoint, selected: selectArtifact(input, receipt) };
}
export async function artifactDownloadCommand(args, { signal } = {}) {
  const { flags, selected, checkpoint, binding } = await artifactCommandSelection(args, true, signal);
  checkpoint();
  const bytes = await privateBytes(flags['--token-file'], 65);
  let token;
  try {
    if (bytes.length !== 64 && !(bytes.length === 65 && bytes[64] === 10)) refuse('artifact_token_invalid');
    token = bytes.subarray(0, 64).toString('utf8');
  } finally { bytes.fill(0); }
  const result = await downloadSelected(selected, token, flags['--output'], { signal,
    ...(flags['--ca-file'] ? { ca: await privateBytes(flags['--ca-file'], 128 * 1024) } : {}) }, checkpoint);
  return { ...result, ...binding };
}
export async function artifactVerifyCommand(args, { signal } = {}) {
  const { flags, selected, checkpoint, binding } = await artifactCommandSelection(args, false, signal);
  const destination = flags['--output'];
  await verifyExistingOutput(destination, selected.output, checkpoint);
  return { type: 'workflow_artifact_verification', schema_version: 1, read_only: true, ...binding,
    artifact_id: selected.output.artifact_id_sha256, manifest_id_sha256: selected.manifest_id_sha256,
    payload_sha256: selected.output.payload_sha256, payload_bytes: selected.output.payload_bytes, output: destination,
    payload_sha256_verified: true, receipt_scope_matches_expected: true, artifact_identity_independently_verified: false,
    provenance_authenticated: false, canonical_repository_published: false, job_success_asserted: false, execution_performed: false,
    ...(selected.log_observation ? { log_observation: selected.log_observation } : {}) };
}
