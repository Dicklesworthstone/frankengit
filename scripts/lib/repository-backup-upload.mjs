// Trusted-local conditional HTTPS publication, NOT canonical repository storage.
// Explicit GET/PUT capabilities; original signed bytes; archive before approval.
import { Agent, request } from 'node:https';
import { open, lstat, realpath } from 'node:fs/promises';
import { constants } from 'node:fs';
import { resolve, isAbsolute } from 'node:path';
import { createHash, X509Certificate } from 'node:crypto';
import { BACKUP_LIMITS, checkBackupInventoryLimits, backupError, backupLifetime, backupPath, exact, readBackupControl,
  hashRepositoryBackup } from './repository-backup-io.mjs';
import { backupDecimal, backupPolicy, verifyRepositoryBackupApproval } from './repository-backup-approval.mjs';
import { repositoryBackupReplicationCheckpoint } from './repository-backup-replication.mjs';
import { runApprovedRepositoryBackup } from './repository-backup-native.mjs';
import { backupLfsSha256, checkBackupLfsArtifact } from './repository-backup-lfs.mjs';

const CHUNK = 65536;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const fail = code => { throw backupError(code); };
const fields = ['dev', 'ino', 'size', 'mode', 'uid', 'nlink', 'mtimeNs', 'ctimeNs'];
const same = (a, b) => fields.every(k => a[k] === b[k]);
function endpoint(value) {
  if (typeof value !== 'string' || !value || value.length > 8192 || /[\s\u0000-\u001f\u007f]/u.test(value)) fail('backup_upload_url');
  let url; try { url = new URL(value); } catch { fail('backup_upload_url'); }
  if (url.protocol !== 'https:' || !url.hostname || url.username || url.password || url.hash) fail('backup_upload_url');
  return url;
}
// The default grammar remains the source-only v1 durable-job contract. Only a
// caller explicitly opting into a native-verified pair may name a third object.
export function repositoryBackupUploadTarget(raw, includeLfs = false) {
  if (typeof includeLfs !== 'boolean') fail('backup_upload_target');
  const kinds = includeLfs ? ['archive', 'lfs', 'approval'] : ['archive', 'approval'];
  if (!exact(raw, kinds)) fail('backup_upload_target');
  const target = {}; let textBytes = 0;
  const identities = new Set();
  for (const kind of kinds) {
    if (!exact(raw[kind], ['get', 'put'])) fail('backup_upload_target');
    const get = endpoint(raw[kind].get), put = endpoint(raw[kind].put);
    // Signed query strings may differ by method, but the logical object may not.
    if (get.origin !== put.origin || get.pathname !== put.pathname) fail('backup_upload_target_mismatch');
    const identity = get.origin + get.pathname;
    if (identities.has(identity)) fail('backup_upload_target_mismatch');
    identities.add(identity);
    textBytes += Buffer.byteLength(get.href) + Buffer.byteLength(put.href);
    target[kind] = Object.freeze({ get: get.href, put: put.href });
  }
  if (textBytes > 32768) fail('backup_upload_target_mismatch');
  return Object.freeze(target);
}
export function repositoryBackupUploadOptions(raw) {
  const allowed = ['input', 'approval', 'trustKey', 'policy', 'target', 'caFile', 'checkpoint',
    'maximumBytes', 'maximumTotalBytes', 'maximumObjects', 'maximumBlobBytes', 'timeoutMs', 'signal', 'now', 'onProgress',
    'lfsArchive', 'expectedLfsSha256', 'fg', 'verificationInstance', 'trustedLocal'];
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || Object.keys(raw).some(k => !allowed.includes(k))) fail('backup_upload_options');
  checkBackupInventoryLimits(raw);
  if ((raw.lfsArchive !== undefined) !== (raw.expectedLfsSha256 !== undefined)) fail('backup_lfs_pair_required');
  let paired;
  if (raw.lfsArchive !== undefined) {
    if (raw.trustedLocal !== true) fail('backup_explicit_local_operation_required');
    const fg = backupPath(raw.fg);
    if (!isAbsolute(fg)) fail('backup_absolute_fg_required');
    paired = { maximumObjects: raw.maximumObjects, maximumBlobBytes: raw.maximumBlobBytes,
      lfsArchive: resolve(backupPath(raw.lfsArchive)), expectedLfsSha256: backupLfsSha256(raw.expectedLfsSha256),
      fg, verificationInstance: backupDecimal(raw.verificationInstance, 9223372036854775807n), trustedLocal: true };
  } else if (['fg', 'verificationInstance', 'trustedLocal', 'maximumObjects', 'maximumBlobBytes'].some(k => raw[k] !== undefined)) fail('backup_lfs_pair_required');
  const target = repositoryBackupUploadTarget(raw.target, Boolean(paired));
  const paths = Object.fromEntries(['input', 'approval', 'trustKey'].map(k => [k, resolve(backupPath(raw[k]))]));
  if (raw.caFile !== undefined) paths.caFile = resolve(backupPath(raw.caFile));
  for (const path of Object.values(paths)) backupPath(path);
  if (paired && [paired.fg, ...Object.values(paths)].includes(paired.lfsArchive)) fail('backup_lfs_separate_path_required');
  const live = backupLifetime({ maximumBytes: raw.maximumBytes, timeoutMs: raw.timeoutMs, signal: raw.signal,
    now: raw.now, onProgress: raw.onProgress });
  const multiplier = paired ? 6 : 3, maximumTotalBytes = raw.maximumTotalBytes ?? multiplier * live.maximumBytes;
  if (!Number.isSafeInteger(maximumTotalBytes) || maximumTotalBytes < 1 || maximumTotalBytes > multiplier * BACKUP_LIMITS.maximumArchiveBytes) fail('backup_upload_budget');
  return Object.freeze({ ...paths, ...paired, target: Object.freeze(target), policy: backupPolicy(raw.policy),
    checkpoint: repositoryBackupReplicationCheckpoint(raw.checkpoint), maximumBytes: live.maximumBytes,
    maximumTotalBytes, timeoutMs: raw.timeoutMs, signal: live.signal, now: raw.now, onProgress: live.onProgress });
}
const networkCutoff = new WeakSet();
function transportError() { const error = backupError('backup_upload_transport'); networkCutoff.add(error); return error; }
function earlyResponse() { const error = backupError('backup_upload_early_response'); networkCutoff.add(error); return error; }
async function take(res, length) {
  for (;;) {
    if (res.errored) throw transportError();
    const value = res.read(Math.max(1, Math.min(length, res.readableLength)));
    if (value !== null) return value;
    if (res.readableEnded) return null;
    if (res.destroyed) throw transportError();
    await new Promise((done, reject) => {
      const clean = () => { for (const name of ['readable', 'end', 'close']) res.removeListener(name, ready); res.removeListener('error', error); };
      const ready = () => { clean(); done(); }, error = () => { clean(); reject(transportError()); };
      for (const name of ['readable', 'end', 'close']) res.once(name, ready);
      res.once('error', error);
    });
  }
}
// Own and drain both producer and network. No pooled agent, redirects, ambient
// cookies, arbitrary headers, insecure TLS or automatic retry of a PUT.
async function exchange(url, method, expected, produce, ctx, payload) {
  const agent = new Agent({ keepAlive: false, maxSockets: 1, maxCachedSessions: 0 });
  let req, res, socket, reason, producer, producerError, sent = false;
  let requestClosed = Promise.resolve(), socketClosed = Promise.resolve(), timer, allowUpload;
  const uploadAllowed = new Promise(resolve => { allowUpload = resolve; });
  const stop = error => { reason ??= error; allowUpload(false); res?.destroy(); req?.destroy(); socket?.destroy(); };
  const abort = () => stop(backupError('backup_cancelled'));
  const gate = () => { if (reason) throw reason; ctx.gate(); };
  try {
    gate(); ctx.request();
    const incoming = new Promise((done, reject) => {
      try { req = request(url, { method, agent, rejectUnauthorized: true, minVersion: 'TLSv1.2',
        ...(ctx.ca === undefined ? {} : { ca: ctx.ca }), highWaterMark: CHUNK, maxHeaderSize: 16384,
        headers: { 'accept-encoding': 'identity', connection: 'close',
          'user-agent': 'frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)',
          ...(method === 'PUT' ? { expect: '100-continue', 'if-none-match': '*', 'content-length': expected.bytes, 'content-type': 'application/octet-stream' } : {}) } }); }
      catch { reject(transportError()); return; }
      requestClosed = new Promise(resolve => req.once('close', resolve));
      req.once('socket', value => { socket = value; socketClosed = new Promise(resolve => value.once('close', resolve)); if (reason) value.destroy(); });
      req.on('error', () => reject(reason ?? transportError()));
      req.once('close', () => { if (!res) reject(reason ?? transportError()); });
      let information = 0;
      req.on('information', () => { if (++information > 8) stop(backupError('backup_upload_headers')); });
      req.on('upgrade', (_, value) => { value.destroy(); stop(backupError('backup_upload_upgrade')); reject(reason); });
      req.once('continue', () => allowUpload(true));
      req.once('response', value => { res = value; allowUpload(false); res.on('error', () => {}); done(value); });
      if (method === 'GET') req.end(); else req.flushHeaders();
    });
    // A stalled peer is bounded even while waiting for a write callback or EOF.
    timer = setTimeout(() => stop(backupError('backup_deadline')), ctx.live.remaining());
    ctx.live.signal?.addEventListener('abort', abort, { once: true });
    if (ctx.live.signal?.aborted) abort();
    if (method === 'PUT') {
      producer = (async () => {
        try {
          // A conditional refusal can arrive without transmitting source bytes.
          // No timer-based fallback: a missing Continue remains deadline-bound.
          if (!await uploadAllowed) return;
          await produce(async bytes => {
            gate();
            if (res) throw earlyResponse();
            await new Promise((done, reject) => {
              const close = () => { clean(); reject(reason ?? transportError()); };
              const clean = () => req.removeListener('close', close);
              req.once('close', close);
              req.write(bytes, error => { clean(); error ? reject(reason ?? transportError()) : done(); });
            });
          }, gate);
          gate(); sent = true; req.end();
        } catch (error) { producerError = error; stop(error); throw error; }
      })();
      producer.catch(() => {});
    }
    const response = await incoming;
    // A received 412 resolves the conditional write even if it cuts off the
    // sender. Only our own network/cutoff errors may yield to that response.
    if (!(method === 'PUT' && response.statusCode === 412 && networkCutoff.has(reason))) gate();
    if (response.rawHeaders.length > 128) fail('backup_upload_headers');
    if ((response.headers['content-encoding'] !== undefined && response.headers['content-encoding'] !== 'identity')
      || (response.headers['transfer-encoding'] !== undefined && response.headers['transfer-encoding'] !== 'chunked')
      || response.headers['content-range'] !== undefined) fail('backup_upload_encoding');
    const status = response.statusCode;
    // Refused conditional writes may arrive before a body is fully sent. Abort
    // and quiesce that producer before checking the concurrent winner by GET.
    if (method === 'PUT' && status === 412) {
      const prior = producerError;
      stop(backupError('backup_upload_precondition'));
      await producer?.catch(() => {});
      if (prior && !networkCutoff.has(prior)) throw prior;
      if (producerError && producerError !== reason && !networkCutoff.has(producerError)) throw producerError;
      ctx.gate(); return { status };
    }
    if (method === 'GET' && status === 404) return { status };
    if (!(method === 'GET' ? status === 200 : [200, 201, 204].includes(status))) {
      const error = backupError('backup_upload_http_status'); error.http_status = status; throw error;
    }
    if (method === 'PUT') {
      // Content-Length permits the peer to respond before req.end(). Finish
      // original-source validation rather than rejecting that valid ordering.
      await producer;
      if (!sent) fail('backup_upload_early_response');
      // PUT replies convey no trusted body. Bound and discard their diagnostic
      // bytes; do not disclose them or mistake them for archive readback.
      let bytes = 0;
      for (;;) { const part = await take(response, Math.min(CHUNK, 16385 - bytes)); gate(); if (!part) break; bytes += part.length; if (bytes > 16384) fail('backup_upload_response_limit'); }
    } else {
      if (response.headers['content-length'] !== undefined && response.headers['content-length'] !== expected.bytes) fail('backup_upload_length');
      const digest = createHash('sha256'); let bytes = 0;
      while (bytes < Number(expected.bytes)) {
        gate(); const part = await take(response, Math.min(CHUNK, Number(expected.bytes) - bytes)); gate();
        if (!part) fail('backup_upload_length');
        if (payload) ctx.charge(part.length, 'received');
        digest.update(part); bytes += part.length;
      }
      if (await take(response, 1)) fail('backup_upload_length');
      if (digest.digest('hex') !== expected.sha256) fail('backup_upload_digest');
    }
    if (!response.complete || response.rawTrailers.length) fail('backup_upload_incomplete_response');
    gate(); return { status };
  } catch (error) { throw reason ?? error; }
  finally {
    clearTimeout(timer); ctx.live.signal?.removeEventListener('abort', abort);
    stop(backupError('backup_upload_closed')); agent.destroy();
    await producer?.catch(() => {}); await requestClosed; await socketClosed;
  }
}

/** Publish to an operator-selected conditional object service, body first.
 * GET/PUT capabilities must name the same objects. The service must implement
 * If-None-Match:*; an HTTP acknowledgment is NOT physical durability evidence.
 */
export async function uploadRepositoryBackup(raw) {
  const options = repositoryBackupUploadOptions(raw);
  const live = backupLifetime({ maximumBytes: options.maximumBytes, timeoutMs: options.timeoutMs, signal: options.signal, now: options.now });
  let approved, file, baseline, lfsFile, lfsBaseline, lfsArtifact, native, completed, problem, state = 'not_started', checkpoint;
  let total = 0, sent = 0, received = 0, local = 0, requests = 0;
  const target = Object.freeze(Object.fromEntries(Object.entries(options.target).map(([kind, pair]) =>
    [kind, Object.freeze({ get_sha256: hash(pair.get), put_sha256: hash(pair.put) })])));
  const gate = () => { live.check(); approved?.checkCurrent(); };
  const streaming = () => Object.freeze({ total_payload_bytes: String(total), local_bytes_read: String(local),
    upload_source_bytes_read: String(sent), network_bytes_received: String(received), requests,
    maximum_chunk_bytes: CHUNK, total_payload_budget: String(options.maximumTotalBytes),
    ...(options.lfsArchive ? { byte_budget_scope: 'local_authentication_and_https_transfer', native_preflight_metered: false,
      native_preflight_maximum_archive_bytes: String(live.maximumBytes) } : {}) });
  const charge = (count, kind) => {
    if (count > options.maximumTotalBytes - total) fail('backup_upload_budget');
    total += count; if (kind === 'sent') sent += count; else if (kind === 'received') received += count; else local += count;
  };
  const progress = async phase => { await options.onProgress(Object.freeze({ phase, state, target, checkpoint, streaming: streaming() })); gate(); };
  async function unchanged() {
    const current = await file.stat({ bigint: true }), named = await lstat(options.input, { bigint: true });
    if (!named.isFile() || !same(baseline, current) || !same(current, named)) fail('backup_upload_source_changed');
    if (lfsFile) {
      const current = await lfsFile.stat({ bigint: true }), named = await lstat(options.lfsArchive, { bigint: true });
      if (!named.isFile() || !same(lfsBaseline, current) || !same(current, named)) fail('backup_upload_lfs_changed');
    }
  }
  try {
    const control = { ...live, onProgress: () => {} };
    const envelope = await readBackupControl(options.approval, BACKUP_LIMITS.envelopeBytes, control);
    const key = await readBackupControl(options.trustKey, BACKUP_LIMITS.keyBytes, control);
    approved = await verifyRepositoryBackupApproval(envelope, key, options.policy, {
      maximumBytes: live.maximumBytes, timeoutMs: live.remaining(), signal: live.signal, ...(options.now === undefined ? {} : { now: options.now }) });
    checkpoint = Object.freeze({ approval_sha256: hash(envelope), trusted_key_id: approved.authentication.trusted_key_id });
    if (options.checkpoint && JSON.stringify(options.checkpoint) !== JSON.stringify(checkpoint)) fail('backup_upload_checkpoint_mismatch');
    const artifact = approved.authentication.statement.artifact;
    if (!options.lfsArchive && 3 * Number(artifact.bytes) > options.maximumTotalBytes) fail('backup_upload_budget');
    let ca;
    if (options.caFile) {
      ca = await readBackupControl(options.caFile, BACKUP_LIMITS.envelopeBytes, control);
      try { new X509Certificate(ca); } catch { fail('backup_upload_ca'); }
    }
    file = await open(options.input, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    baseline = await file.stat({ bigint: true });
    if (!baseline.isFile() || baseline.size !== BigInt(artifact.bytes)) fail('backup_upload_source_size');
    if (options.lfsArchive) {
      lfsFile = await open(options.lfsArchive, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      lfsBaseline = await lfsFile.stat({ bigint: true });
      if (!lfsBaseline.isFile() || lfsBaseline.size < 1n || lfsBaseline.size > BigInt(live.maximumBytes)) fail('backup_lfs_archive_size_or_type');
      lfsArtifact = Object.freeze({ sha256: options.expectedLfsSha256, bytes: String(lfsBaseline.size) });
      // Include the TLS control as well as native inputs. Physical identities
      // catch hard links and aliases through symlinked parent directories.
      for (const path of [options.input, options.fg, options.approval, options.trustKey, options.caFile].filter(Boolean)) {
        gate(); const stat = await lstat(await realpath(path), { bigint: true });
        if (stat.dev === lfsBaseline.dev && stat.ino === lfsBaseline.ino) fail('backup_lfs_separate_path_required');
      }
    }
    // Conservative fresh-publication reserve before native work or ANY remote
    // request. Native archive/graph validation has its own bounds; these are the
    // actual JS local-hash, upload-source and remote-readback payload bytes only.
    if (3 * (Number(artifact.bytes) + Number(lfsArtifact?.bytes ?? 0)) > options.maximumTotalBytes) fail('backup_upload_budget');
    let previous = 0;
    const source = await hashRepositoryBackup(options.input, { ...live, onProgress(event) { charge(event.bytes_read - previous, 'local'); previous = event.bytes_read; } });
    await unchanged(); gate();
    if (source.sha256 !== artifact.sha256 || source.bytes !== artifact.bytes) fail('backup_upload_source_digest');
    if (lfsArtifact) {
      previous = 0;
      const actual = await hashRepositoryBackup(options.lfsArchive, { ...live,
        onProgress(event) { charge(event.bytes_read - previous, 'local'); previous = event.bytes_read; } });
      checkBackupLfsArtifact(lfsArtifact, actual); await unchanged(); gate();
    }
    state = 'source_verified'; await progress('source_verified'); await unchanged();
    if (lfsArtifact) {
      // The exact signed source authenticates its LFS pointers. The operator's
      // independent companion digest narrows that native relationship; DSSE v1
      // remains unchanged and does not directly sign the companion archive.
      state = 'native_preflight';
      const verified = await runApprovedRepositoryBackup({ operation: 'verify', fg: options.fg, input: options.input,
        approval: options.approval, trustKey: options.trustKey, policy: options.policy, checkpoint,
        lfsArchive: options.lfsArchive, expectedLfsSha256: options.expectedLfsSha256,
        maximumObjects: options.maximumObjects, maximumBlobBytes: options.maximumBlobBytes,
        verificationInstance: options.verificationInstance, trustedLocal: true,
        maximumBytes: live.maximumBytes, timeoutMs: live.remaining(), signal: live.signal });
      native = verified.native; checkBackupLfsArtifact(lfsArtifact, native.lfs_companion);
      await unchanged(); gate(); state = 'native_verified'; await progress('native_verified'); await unchanged();
    }
    const ctx = { live, gate, ca, charge, request() { if (++requests > (lfsArtifact ? 11 : 6)) fail('backup_upload_request_limit'); } };
    const approvalExpected = { bytes: String(envelope.length), sha256: checkpoint.approval_sha256 };
    const get = (kind, expected, payload) => exchange(options.target[kind].get, 'GET', expected, null, ctx, payload);
    const put = (kind, expected, produce) => exchange(options.target[kind].put, 'PUT', expected, produce, ctx, false);
    // An existing advertised checkpoint must be complete; never silently repair
    // missing dependencies under an already-visible approval.
    const oldApproval = await get('approval', approvalExpected, false);
    const oldArchive = await get('archive', artifact, true);
    const oldLfs = lfsArtifact ? await get('lfs', lfsArtifact, true) : undefined;
    let approvalDisposition = 'reused';
    if (oldApproval.status === 200 && (oldArchive.status === 404 || oldLfs?.status === 404)) fail('backup_upload_missing_dependency');
    async function publishBody(kind, expected, sourceFile, prior) {
      let disposition = 'reused';
      if (prior.status === 404) {
        state = kind + '_put_unknown'; await progress(kind + '_put_started'); await unchanged();
        // A root observed after the initial snapshot is not permission to
        // repair its missing dependency. Recheck after observers and immediately
        // before each paired body PUT. This is an observation boundary, not a
        // transactional guarantee against a change after the GET response.
        if (lfsArtifact && (await get('approval', approvalExpected, false)).status === 200) fail('backup_upload_missing_dependency');
        const result = await put(kind, expected, async (write, sendingGate) => {
          const buffer = Buffer.alloc(CHUNK), digest = createHash('sha256'); let offset = 0;
          try {
            while (offset < Number(expected.bytes)) {
              sendingGate(); const { bytesRead } = await sourceFile.read(buffer, 0, Math.min(CHUNK, Number(expected.bytes) - offset), offset);
              if (!bytesRead) fail('backup_upload_source_changed');
              charge(bytesRead, 'sent'); digest.update(buffer.subarray(0, bytesRead));
              await write(buffer.subarray(0, bytesRead)); offset += bytesRead;
            }
            if ((await sourceFile.read(buffer, 0, 1, offset)).bytesRead) fail('backup_upload_source_changed');
            await unchanged(); sendingGate();
            if (digest.digest('hex') !== expected.sha256) fail('backup_upload_source_digest');
          } finally { buffer.fill(0); }
        });
        disposition = result.status === 412 ? 'concurrent_exact' : 'created';
        if ((await get(kind, expected, true)).status !== 200) fail('backup_upload_missing_readback');
      }
      state = kind + '_verified'; await progress(kind + '_verified');
      if (lfsArtifact) await unchanged();
      return disposition;
    }
    const archiveDisposition = await publishBody('archive', artifact, file, oldArchive);
    const lfsDisposition = lfsArtifact ? await publishBody('lfs', lfsArtifact, lfsFile, oldLfs) : undefined;
    if (oldApproval.status === 404) {
      state = 'approval_put_unknown'; await progress('approval_put_started');
      if (lfsArtifact) await unchanged();
      const result = await put('approval', approvalExpected, async write => { await write(envelope); });
      approvalDisposition = result.status === 412 ? 'concurrent_exact' : 'created';
    }
    // Recheck an existing approval too: a preflight observation cannot vouch
    // for a root substituted while its dependency was being verified.
    if ((await get('approval', approvalExpected, false)).status !== 200) fail('backup_upload_missing_readback');
    if (lfsArtifact) await unchanged();
    // Exact readback is the completion boundary. Do not reinterpret a later
    // cancellation or descriptor/output failure as proof of non-publication.
    state = 'complete';
    completed = Object.freeze({ type: 'repository_backup_upload', schema_version: 1, state, checkpoint, target,
      artifact, authentication: approved.authentication, streaming: streaming(),
      disposition: Object.freeze({ archive: archiveDisposition, approval: approvalDisposition,
        ...(lfsArtifact ? { lfs: lfsDisposition } : {}) }),
      conditional_put_requested: true, remote_readback_verified: true,
      archive_verified_before_approval_put: true, existing_approval_verified: oldApproval.status === 200,
      native_content_verified: Boolean(native), remote_physical_durability_verified: false,
      failure_domain_independence_verified: false, newest_checkpoint_verified: false,
      ...(lfsArtifact ? { lfs_companion: native.lfs_companion, lfs_companion_signed: false, native,
        lfs_payloads_verified: true, lfs_readback_verified: true,
        lfs_verified_before_approval_put: oldApproval.status === 404,
        lfs_verified_before_acknowledgement: true } : {}) });
    return completed;
  } catch (caught) {
    problem = caught instanceof Error ? caught : backupError('backup_upload_observer_failed');
    if (lfsArtifact) problem.lfs_artifact = lfsArtifact;
    problem.publication_state = state; problem.checkpoint = checkpoint ?? null; problem.target = target; problem.streaming = streaming(); throw problem;
  } finally {
    const closed = await Promise.allSettled([file?.close(), lfsFile?.close()]);
    if (closed.some(result => result.status === 'rejected')) {
      if (problem) problem.cleanup_error = 'backup_upload_close_failed';
      else { const failure = backupError('backup_upload_close_failed'); failure.completed_result = completed; failure.publication_state = state; throw failure; }
    }
  }
}
