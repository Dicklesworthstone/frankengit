import { cancelSourceBody } from './source-archive.mjs';

export const MAX_LFS_DOWNLOAD_BYTES = 64 * 1024 * 1024;
const maxU64 = 18446744073709551615n;
const oidPattern = /^[0-9a-f]{64}$/;
const sizePattern = /^(?:0|[1-9][0-9]{0,19})$/;
const pointerPattern = /^version https:\/\/git-lfs\.github\.com\/spec\/v1\noid sha256:([0-9a-f]{64})\nsize (0|[1-9][0-9]{0,19})\n$/;

// Called only for complete Git-verified regular-file bytes. Match the native
// LfsObject::parse_pointer profile, including the final LF and exact u64 size.
export function parseLfsPointer(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length > 1024) return null;
  // Each accepted byte is ASCII. Mapping bytes literally avoids any BOM,
  // Unicode or line-ending normalization before the grammar is checked.
  const match = pointerPattern.exec(String.fromCharCode(...bytes));
  if (!match || BigInt(match[2]) > maxU64) return null;
  return Object.freeze({ oid: match[1], size: match[2] });
}

function objectUrl(href, oid, size) {
  const page = new URL(href);
  const raw = String(href);
  const path = raw.match(/^https?:\/\/[^/?#]+(\/[^?#]*)$/)?.[1];
  // Reject URL parser normalization of dot segments, reverse slashes or
  // whitespace before placing a separately supplied credential on this route.
  if (!path || path !== page.pathname || /[\\\s]/.test(raw) || page.username || page.password ||
      !page.pathname.endsWith('/ui/') ||
      (page.protocol === 'http:' && !['127.0.0.1', 'localhost', '[::1]'].includes(page.hostname))) {
    throw new Error('Open the repository source page over HTTPS or loopback for a Git LFS download.');
  }
  const route = path.slice(0, -'/ui/'.length);
  const parts = route.slice(1).split('/');
  if (route.length > 512 || parts.length > 2 || parts.some(part =>
    !/^[A-Za-z0-9._][A-Za-z0-9._-]*$/.test(part) || part === '.' || part === '..')) {
    throw new Error('Invalid repository route for Git LFS.');
  }
  return new URL(`${route}/info/lfs/objects/${oid}/${size}`, page.origin);
}

function checkResponse(response, url, oid, size) {
  if (response.redirected || (response.url && response.url !== url.href)) {
    throw new Error('Git LFS download redirected outside the selected object.');
  }
  if (response.status === 401 || response.status === 403) throw new Error('Git LFS download requires a valid lfs-read credential.');
  if (response.status === 404) throw new Error('Git LFS object or service unavailable at this repository.');
  if (response.status !== 200) throw new Error(`Git LFS download failed (HTTP ${response.status}).`);
  const headers = response.headers;
  if (headers.get('Content-Type')?.trim().toLowerCase() !== 'application/octet-stream' ||
      !['', 'identity'].includes((headers.get('Content-Encoding') ?? '').trim().toLowerCase()) ||
      !(headers.get('Cache-Control') ?? '').split(',').some(part => part.trim().toLowerCase() === 'no-store') ||
      headers.has('Content-Range') || headers.get('Content-Length') !== size ||
      headers.get('ETag') !== `"sha256-${oid}-${size}"`) {
    throw new Error('Git LFS response headers differ from the complete selected representation.');
  }
}

// The source page owns the Git verification, credential prompt and original
// operation deadline. This read owns the binary response until SHA-256 matches.
export async function downloadLfsPayload({ href, pointer, token,
  signal = AbortSignal.timeout(30_000), checkpoint = () => {},
  fetchImpl = globalThis.fetch, cryptoImpl = globalThis.crypto, maxBytes = MAX_LFS_DOWNLOAD_BYTES }) {
  const check = () => { signal.throwIfAborted(); checkpoint(); };
  check();
  const oid = pointer?.oid, size = pointer?.size;
  if (typeof oid !== 'string' || !oidPattern.test(oid) || typeof size !== 'string' ||
      !sizePattern.test(size) || BigInt(size) > maxU64) throw new Error('Invalid Git LFS pointer identity.');
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0 || maxBytes > MAX_LFS_DOWNLOAD_BYTES ||
      BigInt(size) > BigInt(maxBytes)) throw new Error('Git LFS payload exceeds the browser download limit.');
  if (typeof token !== 'string' || !oidPattern.test(token)) throw new Error('Enter a 64-character lowercase lfs-read token.');
  if (!cryptoImpl?.subtle?.digest) throw new Error('Git LFS download requires SHA-256 verification with WebCrypto.');
  const url = objectUrl(href, oid, size);
  const response = await fetchImpl(url, {
    method: 'GET', headers: { Authorization: `Bearer ${token}`, Accept: 'application/octet-stream' },
    signal, mode: 'same-origin', credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer',
  });
  let reader = null;
  const cancel = () => cancelSourceBody(reader);
  try {
    check();
    checkResponse(response, url, oid, size);
    const bytes = new Uint8Array(Number(size));
    let offset = 0;
    if (response.body) {
      reader = response.body.getReader();
      signal.addEventListener('abort', cancel, { once: true });
      let emptyChunks = 0;
      for (;;) {
        check();
        const part = await reader.read();
        check();
        if (part.done) break;
        if (!(part.value instanceof Uint8Array) || part.value.byteLength > bytes.length - offset) {
          throw new Error('Invalid Git LFS response chunk or excess payload bytes.');
        }
        // Some Fetch implementations deliver a single empty chunk for an
        // empty representation. Bound non-progressing streams as well.
        if (!part.value.length) {
          if (++emptyChunks > 16) throw new Error('Git LFS response made no progress.');
          continue;
        }
        emptyChunks = 0;
        bytes.set(part.value, offset);
        offset += part.value.byteLength;
      }
    }
    if (offset !== bytes.length) throw new Error('Truncated Git LFS payload.');
    check();
    const digest = new Uint8Array(await cryptoImpl.subtle.digest('SHA-256', bytes));
    check();
    if (digest.length !== 32 || Array.from(digest, b => b.toString(16).padStart(2, '0')).join('') !== oid) {
      throw new Error('Git LFS payload SHA-256 differs from the selected pointer.');
    }
    return bytes;
  } finally {
    if (reader) {
      signal.removeEventListener('abort', cancel);
      cancelSourceBody(reader);
      reader.releaseLock();
    } else {
      cancelSourceBody(response.body);
    }
  }
}
