// Byte-preserving Git tree verification shared by source browsing and history.
const encoder = new TextEncoder();
export const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
export function unhex(value, maximum = MAX_RESPONSE_BYTES) {
  if (typeof value !== 'string' || value.length % 2 || value.length > maximum * 2 || !/^[0-9a-f]*$/.test(value)) {
    throw new Error('Invalid byte encoding in repository response.');
  }
  return Uint8Array.from(value.match(/../g) ?? [], pair => Number.parseInt(pair, 16));
}
export function hex(bytes) {
  return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
}
export function pathJoin(parent, name) {
  unhex(parent, 4096);
  const bytes = unhex(name, 4096);
  if (!bytes.length || bytes.includes(0) || bytes.includes(47) || name === '2e' || name === '2e2e') {
    throw new Error('Invalid directory entry name.');
  }
  const result = parent ? `${parent}2f${name}` : name;
  unhex(result, 4096);
  return result;
}
export function commitHex(value, format) {
  if (typeof value !== 'string') throw new Error('Missing selected commit.');
  const raw = value.startsWith(`${format}:`) ? value.slice(format.length + 1) : value;
  if (!['sha1', 'sha256'].includes(format) || !new RegExp(`^[0-9a-f]{${format === 'sha1' ? 40 : 64}}$`).test(raw) || /^0+$/.test(raw)) {
    throw new Error('Invalid selected commit.');
  }
  return raw;
}
export function checkedPath(path) {
  const bytes = unhex(path, 4096);
  if (!bytes.length || bytes.includes(0) || bytes[0] === 47 || bytes.at(-1) === 47) throw new Error('Invalid repository file path.');
  let start = 0, depth = 0;
  for (let end = 0; end <= bytes.length; end++) {
    if (end < bytes.length && bytes[end] !== 47) continue;
    const part = bytes.subarray(start, end);
    pathJoin('', hex(part));
    if (++depth > 64 || (part.length === 4 && Array.from(part, b => b >= 65 && b <= 90 ? b + 32 : b).join(',') === '46,103,105,116')) {
      throw new Error('Invalid repository file path component.');
    }
    start = end + 1;
  }
}
// Directory listings disclose kinds, not original mode bytes. Reconstruct only
// canonical Git modes; a legacy spelling must fail its hash, never be normalized
// into a verified claim. API byte-name order differs from Git's directory order.
export const PATH_PROOF_LIMITS = Object.freeze({ maxPages: 128, maxEntries: 12_800, maxBytes: 4 * 1024 * 1024 });
const TREE_MODES = Object.freeze({ file: '100644', executable: '100755', directory: '40000', symlink: '120000', gitlink: '160000' });
export function proofEntry(row) {
  if (!row || typeof row !== 'object' || !Object.hasOwn(TREE_MODES, row.kind)) throw new Error('Unsupported tree entry kind.');
  checkedPath(row.name_hex);
  const name = unhex(row.name_hex, 4096);
  if (name.includes(47)) throw new Error('Tree entry must name one immediate child.');
  return { name, nameHex: row.name_hex, kind: row.kind, objectId: row.object_id, mode: TREE_MODES[row.kind] };
}
export async function verifyDirectory(entries, format, expected, cryptoImpl = globalThis.crypto, checkpoint = () => {}) {
  checkpoint();
  const id = commitHex(expected, format);
  if (!Array.isArray(entries) || entries.length > PATH_PROOF_LIMITS.maxEntries) throw new Error('Tree entry budget exceeded.');
  if (!cryptoImpl?.subtle?.digest) throw new Error('Native tree verification requires WebCrypto.');
  let size = 0;
  const names = new Set();
  const rows = entries.map(entry => {
    checkpoint();
    const row = proofEntry(entry), oid = unhex(commitHex(row.objectId, format), 32);
    if (names.has(row.nameHex)) throw new Error('Duplicate tree entry name.');
    names.add(row.nameHex);
    size += row.mode.length + row.name.length + 2 + oid.length;
    if (size > PATH_PROOF_LIMITS.maxBytes) throw new Error('Tree byte budget exceeded.');
    return { ...row, oid, order: row.nameHex + (row.kind === 'directory' ? '2f' : '00') };
  });
  rows.sort((a, b) => a.order < b.order ? -1 : a.order > b.order ? 1 : 0);
  const header = encoder.encode(`tree ${size}\0`), framed = new Uint8Array(header.length + size);
  framed.set(header); let offset = header.length;
  for (const row of rows) {
    checkpoint();
    const mode = encoder.encode(row.mode + ' ');
    framed.set(mode, offset); offset += mode.length;
    framed.set(row.name, offset); offset += row.name.length;
    framed[offset++] = 0; framed.set(row.oid, offset); offset += row.oid.length;
  }
  const actual = hex(new Uint8Array(await cryptoImpl.subtle.digest(format === 'sha1' ? 'SHA-1' : 'SHA-256', framed)));
  checkpoint();
  if (actual !== id) throw new Error('Directory listing does not reproduce its native tree identity; inconsistent data or unsupported original modes.');
  return { id, bytes: size, entries: rows.length };
}
