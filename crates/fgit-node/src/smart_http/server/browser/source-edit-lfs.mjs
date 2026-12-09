// Immutable LFS custody is separate from the editor's ordinary Git publication.
import { hex, readBytes, rootFor, utf8 } from './pulls-core.mjs';

export const MAX_LFS_UPLOAD_BYTES = 64 * 1024 * 1024;
export const LFS_TUS_CHUNK_BYTES = 4 * 1024 * 1024;
const media = 'application/vnd.git-lfs+json';
const tusVersion = '1.0.0', batchReplyLimit = 4096;

function responseIdentity(response, url, status, operation) {
  if (response.redirected || (response.url && response.url !== url)) throw new Error('Git LFS response changed repository or object.');
  if (response.status === 401 || response.status === 403) throw new Error('This operation requires an lfs-write credential for the selected repository.');
  if (response.status !== status) throw new Error(`Git LFS ${operation} failed (HTTP ${response.status}).`);
  if (!(response.headers.get('Cache-Control') ?? '').split(',').some(s => s.trim().toLowerCase() === 'no-store')) {
    throw new Error('Invalid Git LFS acknowledgement headers.');
  }
}
function closeBody(response) {
  if (response.body && !response.body.locked) void response.body.cancel().catch(() => {});
}
function keys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).length !== expected.length || expected.some(key => !Object.hasOwn(value, key))) {
    throw new Error('Invalid native Git LFS upload response.');
  }
}
function jsonMedia(response) {
  if (response.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase() !== media) {
    throw new Error('Invalid Git LFS acknowledgement headers.');
  }
}
function transferRequest(method, body, token, signal, headers = {}) {
  return { method, ...(body === undefined ? {} : { body }), signal,
    mode: 'same-origin', credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer',
    headers: { Authorization: `Bearer ${token}`, ...headers } };
}

async function acknowledge(url, method, body, token, signal, fetchImpl) {
  const response = await fetchImpl(url, {
    method, body, signal, mode: 'same-origin', credentials: 'omit', cache: 'no-store',
    redirect: 'error', referrerPolicy: 'no-referrer',
    headers: { Authorization: `Bearer ${token}`, Accept: media,
      'Content-Type': method === 'PUT' ? 'application/octet-stream' : media },
  });
  try {
    signal.throwIfAborted();
    responseIdentity(response, url, 200, method === 'PUT' ? 'upload' : 'verification');
    const expected = method === 'PUT' ? '' : '{}';
    jsonMedia(response);
    if (expected === '' && !response.body && response.headers.get('Content-Length') === '0') return;
    const bytes = await readBytes(response, signal, expected.length);
    if (bytes.length !== expected.length || String.fromCharCode(...bytes) !== expected) throw new Error('Invalid Git LFS acknowledgement.');
  } finally { closeBody(response); }
}

// Batch alone creates or resumes the native principal/OID/length-bound session.
// It returns no delegated action headers. Never forward a server-provided token,
// origin, path, object identity, or protocol extension into another request.
async function beginTus(base, objectUrl, object, token, signal, fetchImpl) {
  const url = base + '/objects/batch';
  const body = JSON.stringify({ operation: 'upload', transfers: ['tus'], hash_algo: 'sha256', objects: [object] });
  const response = await fetchImpl(url, transferRequest('POST', body, token, signal, { Accept: media, 'Content-Type': media }));
  try {
    signal.throwIfAborted(); responseIdentity(response, url, 200, 'resumable negotiation'); jsonMedia(response);
    const raw = await readBytes(response, signal, batchReplyLimit);
    const value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
    keys(value, ['transfer', 'hash_algo', 'objects']);
    if (value.transfer !== 'tus' || value.hash_algo !== 'sha256' || !Array.isArray(value.objects) || value.objects.length !== 1) {
      throw new Error('The server did not select the exact native resumable upload.');
    }
    const selected = value.objects[0];
    if (selected?.oid !== object.oid || selected?.size !== object.size) throw new Error('Git LFS negotiation changed the selected file identity.');
    if (Object.hasOwn(selected, 'error')) {
      keys(selected, ['oid', 'size', 'error']); keys(selected.error, ['code', 'message']);
      if (!Number.isInteger(selected.error.code) || selected.error.code < 400 || selected.error.code > 599 || typeof selected.error.message !== 'string') {
        throw new Error('Invalid native Git LFS upload refusal.');
      }
      throw new Error(`Git LFS refused the selected resumable upload (HTTP ${selected.error.code}).`);
    }
    if (!Object.hasOwn(selected, 'actions')) { keys(selected, ['oid', 'size']); return false; }
    keys(selected, ['oid', 'size', 'actions']); keys(selected.actions, ['upload', 'verify']);
    for (const [name, suffix] of [['upload', '/tus'], ['verify', '/verify']]) {
      keys(selected.actions[name], ['href']);
      if (selected.actions[name].href !== objectUrl + suffix) throw new Error('Git LFS action changed origin, repository or object.');
    }
    return true;
  } finally { closeBody(response); }
}
function offsetHeader(response, name, size) {
  const value = response.headers.get(name);
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]{0,8})$/.test(value)) throw new Error('Invalid durable Git LFS upload offset or length.');
  const number = Number(value);
  if (number > size) throw new Error('Git LFS upload offset or length exceeds the selected file.');
  return number;
}
async function tusOffset(url, method, body, expected, size, token, signal, fetchImpl) {
  const headers = { 'Tus-Resumable': tusVersion };
  if (method === 'PATCH') Object.assign(headers, { 'Upload-Offset': String(expected), 'Content-Type': 'application/offset+octet-stream' });
  const response = await fetchImpl(url, transferRequest(method, body, token, signal, headers));
  try {
    signal.throwIfAborted(); responseIdentity(response, url, method === 'HEAD' ? 200 : 204, 'resumable transfer');
    if (response.headers.get('Tus-Resumable') !== tusVersion || response.headers.get('Tus-Version') !== tusVersion ||
        (response.headers.get('Content-Length') !== null && response.headers.get('Content-Length') !== '0')) {
      throw new Error('Invalid native Git LFS resumable acknowledgement.');
    }
    const offset = offsetHeader(response, 'Upload-Offset', size);
    if (method === 'HEAD' && offsetHeader(response, 'Upload-Length', size) !== size) throw new Error('Git LFS resumable length changed.');
    if (method === 'PATCH' && (offset !== expected + body.byteLength ||
        (response.headers.has('Upload-Length') && offsetHeader(response, 'Upload-Length', size) !== size))) {
      throw new Error('Git LFS acknowledged a different upload range. Resume explicitly to recheck the durable offset.');
    }
    // Fetch normally exposes null bodies for HEAD/204. An injected or unusual
    // transport must still finish an empty response before acknowledging bytes.
    if (response.body) await readBytes(response, signal, 0);
    signal.throwIfAborted(); return offset;
  } finally { closeBody(response); }
}

export async function uploadLfsPointer({ href, file, token, signal, checkpoint, checkPointer,
  transfer = 'basic', onProgress, fetchImpl = globalThis.fetch, cryptoImpl = globalThis.crypto }) {
  const check = () => { signal.throwIfAborted(); checkpoint(); };
  check();
  const { origin, route } = rootFor(href, '/ui/source/');
  if (String(href) !== origin + route + '/ui/source/' || route.length > 512 ||
      !/^\/[A-Za-z0-9._][A-Za-z0-9._-]*(?:\/[A-Za-z0-9._][A-Za-z0-9._-]*)?$/.test(route)) throw new Error('Invalid Git LFS authoring route.');
  if (typeof token !== 'string' || token.length !== 64 || !/^[0-9a-f]{64}$/.test(token)) throw new Error('Enter the repository’s 64-character lowercase lfs-write token.');
  if (!['basic', 'tus'].includes(transfer) || (onProgress !== undefined && typeof onProgress !== 'function')) throw new Error('Choose an explicit supported LFS transfer.');
  if (!file || !Number.isSafeInteger(file.size) || file.size < 0 || file.size > MAX_LFS_UPLOAD_BYTES) throw new Error('Select a Git LFS file up to 64 MiB.');
  if (!cryptoImpl?.subtle?.digest) throw new Error('Git LFS upload requires WebCrypto.');
  const size = file.size; let oid = null;
  const progress = (phase, offset, resumedBytes = 0) => {
    check(); onProgress?.(Object.freeze({ phase, oid, size, offset, resumedBytes })); check();
  };
  progress('hashing', 0);
  const buffer = await file.arrayBuffer();
  check();
  if (!(buffer instanceof ArrayBuffer) || buffer.byteLength !== size || file.size !== size) throw new Error('Selected Git LFS file size changed.');
  oid = hex(new Uint8Array(await cryptoImpl.subtle.digest('SHA-256', buffer)));
  check();
  const pointer = utf8.encode(`version https://git-lfs.github.com/spec/v1\noid sha256:${oid}\nsize ${size}\n`);
  checkPointer(pointer);
  const base = `${origin}${route}/info/lfs`, url = `${base}/objects/${oid}/${size}`;
  let resumedBytes = 0;
  if (transfer === 'tus') {
    progress('negotiating', 0);
    const active = await beginTus(base, url, { oid, size }, token, signal, fetchImpl); check();
    if (active) {
      progress('checking-offset', 0);
      let offset = await tusOffset(url + '/tus', 'HEAD', undefined, null, size, token, signal, fetchImpl); check();
      resumedBytes = offset; progress('uploading', offset, resumedBytes);
      // The only starting offset comes from fresh native HEAD. No speculative
      // local counter, failed response, or selected filename can resume bytes.
      while (offset < size) {
        check();
        const chunk = new Uint8Array(buffer, offset, Math.min(LFS_TUS_CHUNK_BYTES, size - offset));
        offset = await tusOffset(url + '/tus', 'PATCH', chunk, offset, size, token, signal, fetchImpl); check();
        progress('uploading', offset, resumedBytes);
      }
    } else resumedBytes = size;
  } else {
    progress('uploading', 0);
    await acknowledge(url, 'PUT', buffer, token, signal, fetchImpl); check();
  }
  progress('verifying', size, resumedBytes);
  await acknowledge(url + '/verify', 'POST', JSON.stringify({ oid, size }), token, signal, fetchImpl);
  progress('complete', size, resumedBytes);
  return pointer;
}
