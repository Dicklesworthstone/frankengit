// Immutable LFS custody is separate from the editor's ordinary Git publication.
import { hex, readBytes, rootFor, utf8 } from './pulls-core.mjs';

export const MAX_LFS_UPLOAD_BYTES = 64 * 1024 * 1024;
const media = 'application/vnd.git-lfs+json';

async function acknowledge(url, method, body, token, signal, fetchImpl) {
  const response = await fetchImpl(url, {
    method, body, signal, mode: 'same-origin', credentials: 'omit', cache: 'no-store',
    redirect: 'error', referrerPolicy: 'no-referrer',
    headers: { Authorization: `Bearer ${token}`, Accept: media,
      'Content-Type': method === 'PUT' ? 'application/octet-stream' : media },
  });
  try {
    signal.throwIfAborted();
    if (response.redirected || (response.url && response.url !== url)) throw new Error('Git LFS response changed repository or object.');
    if (response.status === 401 || response.status === 403) throw new Error('This operation requires an lfs-write credential for the selected repository.');
    if (response.status !== 200) throw new Error(`Git LFS ${method === 'PUT' ? 'upload' : 'verification'} failed (HTTP ${response.status}).`);
    const expected = method === 'PUT' ? '' : '{}';
    if (response.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase() !== media ||
        !(response.headers.get('Cache-Control') ?? '').split(',').some(s => s.trim().toLowerCase() === 'no-store')) {
      throw new Error('Invalid Git LFS acknowledgement headers.');
    }
    if (expected === '' && !response.body && response.headers.get('Content-Length') === '0') return;
    const bytes = await readBytes(response, signal, expected.length);
    if (bytes.length !== expected.length || String.fromCharCode(...bytes) !== expected) throw new Error('Invalid Git LFS acknowledgement.');
  } finally {
    if (response.body && !response.body.locked) void response.body.cancel().catch(() => {});
  }
}

export async function uploadLfsPointer({ href, file, token, signal, checkpoint, checkPointer,
  fetchImpl = globalThis.fetch, cryptoImpl = globalThis.crypto }) {
  const check = () => { signal.throwIfAborted(); checkpoint(); };
  check();
  const { origin, route } = rootFor(href, '/ui/source/');
  if (String(href) !== origin + route + '/ui/source/' || route.length > 512 ||
      !/^\/[A-Za-z0-9._][A-Za-z0-9._-]*(?:\/[A-Za-z0-9._][A-Za-z0-9._-]*)?$/.test(route)) throw new Error('Invalid Git LFS authoring route.');
  if (typeof token !== 'string' || token.length !== 64 || !/^[0-9a-f]{64}$/.test(token)) throw new Error('Enter the repository’s 64-character lowercase lfs-write token.');
  if (!file || !Number.isSafeInteger(file.size) || file.size < 0 || file.size > MAX_LFS_UPLOAD_BYTES) throw new Error('Select a Git LFS file up to 64 MiB.');
  if (!cryptoImpl?.subtle?.digest) throw new Error('Git LFS upload requires WebCrypto.');
  const size = file.size, buffer = await file.arrayBuffer();
  check();
  if (!(buffer instanceof ArrayBuffer) || buffer.byteLength !== size) throw new Error('Selected Git LFS file size changed.');
  const oid = hex(new Uint8Array(await cryptoImpl.subtle.digest('SHA-256', buffer)));
  check();
  const pointer = utf8.encode(`version https://git-lfs.github.com/spec/v1\noid sha256:${oid}\nsize ${size}\n`);
  checkPointer(pointer);
  const url = `${origin}${route}/info/lfs/objects/${oid}/${size}`;
  await acknowledge(url, 'PUT', buffer, token, signal, fetchImpl);
  check();
  await acknowledge(url + '/verify', 'POST', JSON.stringify({ oid, size }), token, signal, fetchImpl);
  check();
  return pointer;
}
