// Shared bounded TLS reader for explicit whole-file and chunk-range acquisition.
import { Agent, request } from 'node:https';
import { createHash, X509Certificate } from 'node:crypto';
import { BACKUP_LIMITS, backupError, readBackupControl } from './repository-backup-io.mjs';

export const MAX_DOWNLOAD_SOURCES = 16;
const CHUNK = 65536, MAX_HEADERS = 16384;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const fail = code => { throw backupError(code); };
// These errors are created only inside network ownership. Observer/disk errors
// never become eligible for mirror failover just by copying an error code.
const unavailable = new WeakSet();
function remoteError(code, retry = false, status) {
  const error = backupError(code);
  if (retry) unavailable.add(error);
  if (status !== undefined) error.http_status = status;
  return error;
}
const NETWORK = new Set(['ECONNRESET', 'ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'EPIPE', 'ETIMEDOUT']);
const TLS = new Set(['DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'CERT_HAS_EXPIRED', 'CERT_NOT_YET_VALID', 'ERR_TLS_CERT_ALTNAME_INVALID']);
function networkFailure(error) {
  // Never retain a native Error.cause/request/socket: it can contain signed URLs.
  if (TLS.has(error?.code) || String(error?.code).startsWith('ERR_SSL')) return remoteError('backup_download_tls');
  return remoteError('backup_download_transport', NETWORK.has(error?.code));
}
export const isUnavailableBackupSource = error => unavailable.has(error);

// Caller order is the explicit mirror preference. Snapshot every URL before await.
// URLs may contain bearer capabilities: no URL, hostname, query or credentials
// enter reports, errors or progress. A digest identifies an attempted location.
export function backupHttpsSources(values) {
  if (!Array.isArray(values) || !values.length || values.length > MAX_DOWNLOAD_SOURCES) fail('backup_download_source_limit');
  const seen = new Set(); let size = 0;
  return Array.from(values, value => {
    if (typeof value !== 'string' || !value || value.length > 8192 || /[\s\u0000-\u001f\u007f]/u.test(value)) fail('backup_download_invalid_url');
    let url; try { url = new URL(value); } catch { fail('backup_download_invalid_url'); }
    if (url.protocol !== 'https:' || !url.hostname || url.username || url.password || url.hash) fail('backup_download_invalid_url');
    size += Buffer.byteLength(url.href);
    if (size > 65536 || seen.has(url.href)) fail('backup_download_source_limit');
    seen.add(url.href); return Object.freeze({ url: url.href, source_sha256: hash(url.href) });
  });
}

export async function readBackupDownloadCa(path, live) {
  if (path === undefined) return;
  const ca = await readBackupControl(path, BACKUP_LIMITS.envelopeBytes, live);
  try {
    const parsed = new X509Certificate(ca);
    if (!parsed.ca || ca.some(byte => byte > 127)
      || ca.toString('ascii').replace(/\r\n/g, '\n').trim() !== parsed.toString().trim()) fail('backup_download_invalid_ca');
  } catch { fail('backup_download_invalid_ca'); }
  return ca;
}

async function take(response, length) {
  for (;;) {
    if (response.errored) throw networkFailure(response.errored);
    // Read what is available, not an unsatisfied full chunk: reattaching
    // readable while smaller buffered data remains otherwise spins the loop.
    const bytes = response.read(Math.max(1, Math.min(length, response.readableLength)));
    if (bytes !== null) return bytes;
    if (response.readableEnded) return null;
    if (response.destroyed) throw remoteError('backup_download_truncated', true);
    await new Promise((resolve, reject) => {
      const done = () => { clean(); resolve(); };
      const failed = error => { clean(); reject(networkFailure(error)); };
      const clean = () => {
        for (const event of ['readable', 'end', 'close']) response.removeListener(event, done);
        response.removeListener('error', failed);
      };
      for (const event of ['readable', 'end', 'close']) response.once(event, done);
      response.once('error', failed);
    });
  }
}

// A shorter copy may supply an intact prefix. Accept only the exact requested
// range, or an explicitly described short last range (discarded for failover).
function checkRangeResponse(res, range, length) {
  const field = res.headers['content-range'];
  const match = /^bytes (0|[1-9][0-9]{0,12})-(0|[1-9][0-9]{0,12})\/([1-9][0-9]{0,12})$/.exec(field ?? '');
  if (!match || res.headersDistinct['content-range']?.length !== 1
    || /^multipart\//i.test(res.headers['content-type'] ?? '')) throw remoteError('backup_download_invalid_range');
  const start = Number(match[1]), end = Number(match[2]), total = Number(match[3]);
  const requestedEnd = range.start + length - 1;
  if (start !== range.start || end < start || end >= total || total > range.total
    || end > requestedEnd || (end < requestedEnd && end !== total - 1)) throw remoteError('backup_download_invalid_range');
  if (res.headers['content-length'] === undefined || res.headers['transfer-encoding'] !== undefined)
    throw remoteError('backup_download_range_length');
  if (res.headers['content-length'] !== String(end - start + 1)) throw remoteError('backup_download_length', true);
  if (end !== requestedEnd) throw remoteError('backup_download_range_truncated', true);
}

// One fresh agent per attempt; never use shared cookies, proxies or pooled TLS
// sessions. Destroy and await the owned request/socket before failover/return.
export async function transferBackupBody(source, ca, expected, file, gate, live, consume, progress, range) {
  const agent = new Agent({ keepAlive: false, maxSockets: 1, maxCachedSessions: 0 });
  let req, response, socket, socketClosed = Promise.resolve(), requestClosed = Promise.resolve(), stopReason;
  const stop = error => { stopReason ??= error; response?.destroy(); req?.destroy(); socket?.destroy(); };
  const cancelled = () => stop(backupError('backup_cancelled'));
  let timer;
  try {
    gate();
    timer = setTimeout(() => stop(backupError('backup_deadline')), live.remaining());
    const incoming = new Promise((resolve, reject) => {
      try { req = request(source.url, { agent, method: 'GET', rejectUnauthorized: true, minVersion: 'TLSv1.2',
        ...(ca === undefined ? {} : { ca }), maxHeaderSize: MAX_HEADERS, highWaterMark: CHUNK,
        headers: { ...(range ? { range: `bytes=${range.start}-${range.start + Number(expected.bytes) - 1}` } : {}),
          accept: 'application/octet-stream', 'accept-encoding': 'identity', connection: 'close',
          'user-agent': 'frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)' } }); }
      catch (error) { reject(networkFailure(error)); return; }
      requestClosed = new Promise(resolve => req.once('close', resolve));
      req.once('socket', owned => {
        socket = owned; socketClosed = new Promise(resolve => owned.once('close', resolve));
        if (stopReason) owned.destroy();
      });
      req.on('error', error => reject(stopReason ?? networkFailure(error)));
      req.once('close', () => { if (!response) reject(stopReason ?? remoteError('backup_download_truncated', true)); });
      let information = 0;
      req.on('information', () => { if (++information > 8) stop(remoteError('backup_download_headers')); });
      req.on('upgrade', (_, upgraded) => { upgraded.destroy(); stop(remoteError('backup_download_upgrade')); reject(stopReason); });
      req.once('response', value => {
        response = value;
        // A reset can arrive during an awaited file write or trusted observer,
        // not just during take(). Keep it observed; take() checks .errored.
        value.on('error', () => {}); resolve(value);
      });
      req.end();
    });
    live.signal?.addEventListener('abort', cancelled, { once: true });
    if (live.signal?.aborted) cancelled();
    const res = await incoming;
    gate();
    if (res.statusCode >= 300 && res.statusCode < 400) throw remoteError('backup_download_redirect_refused');
    if (range && res.statusCode === 200) throw remoteError('backup_download_range_required');
    if (res.statusCode !== (range ? 206 : 200)) throw remoteError('backup_download_http_status',
      [404, 410, 429, 500, 502, 503, 504].includes(res.statusCode) || (range && res.statusCode === 416), res.statusCode);
    if (res.rawHeaders.length > 128) throw remoteError('backup_download_headers');
    if (res.headers['content-encoding'] !== undefined && res.headers['content-encoding'] !== 'identity') throw remoteError('backup_download_encoding');
    if (res.headers['transfer-encoding'] !== undefined && res.headers['transfer-encoding'] !== 'chunked') throw remoteError('backup_download_encoding');
    if (range) checkRangeResponse(res, range, Number(expected.bytes));
    else {
      if (res.headers['content-range'] !== undefined) throw remoteError('backup_download_partial_response');
      if (res.headers['content-length'] !== undefined && res.headers['content-length'] !== expected.bytes)
        throw remoteError('backup_download_length', true);
    }
    const digest = createHash('sha256'); let offset = 0;
    while (offset < Number(expected.bytes)) {
      gate(); const bytes = await take(res, Math.min(CHUNK, Number(expected.bytes) - offset));
      if (!bytes) throw remoteError('backup_download_truncated', true);
      consume(bytes.length); gate(); digest.update(bytes);
      let at = 0;
      while (at < bytes.length) {
        gate(); const { bytesWritten } = await file.write(bytes, at, bytes.length - at, (range?.start ?? 0) + offset + at);
        if (!bytesWritten) fail('backup_download_write'); at += bytesWritten;
      }
      offset += bytes.length; await progress(offset); gate();
    }
    // A single bounded EOF probe per attempt is separate from payload accounting.
    if (await take(res, 1)) throw remoteError('backup_download_length', true);
    if (!res.complete) throw remoteError('backup_download_truncated', true);
    if (res.rawTrailers.length) throw remoteError('backup_download_trailers');
    gate();
    if (digest.digest('hex') !== expected.sha256) throw remoteError('backup_download_digest', true);
    if (!range) await file.sync();
    gate();
  } catch (error) {
    throw stopReason ?? error;
  } finally {
    clearTimeout(timer); live.signal?.removeEventListener('abort', cancelled);
    response?.destroy(); req?.destroy(); socket?.destroy(); agent.destroy();
    await requestClosed; await socketClosed;
  }
}
