// GENERATED FILE - DO NOT EDIT.
//
// Produced by `cargo run -p fgit-schema --bin fgit-schema-gen -- generate`.
// Checked read-only by `fgit-schema-gen check --workspace-root .`; any drift
// fails the fast lane.

/**
 * Offline cryptographic verifier for FrankenGit canonical `FGC1` binary
 * verified-read frames (`application/vnd.frankengit.verified-read` and
 * `application/vnd.frankengit.verified-blob`).
 *
 * Security boundary:
 * - A serving node may supply proof bytes, never the client's trusted head pin.
 * - Verifies:
 *   1. `RepositoryAuthorityHeadBody` domain-separated SHA-256 identity == pinned `expectedHeadToken`.
 *   2. `RepositoryConfigurationBody` (v1.2 / v2.0 / v2.1 / v2.2) identity == `head.configuration_root`.
 *   3. `ref_state_root` Merkle inclusion proof (v1 or v2 HEAD-aware cardinality envelope).
 *   4. For `verified-blob`: native Git commit hash, unique `tree` header, every intermediate
 *      Git tree hash & entry mode, and final Git blob hash in SHA-1 or SHA-256.
 * - Any mismatch, truncation, trailing byte, unknown version, or tampered proof fails closed.
 */

export type ObjectFormat = 'sha1' | 'sha256';
export type VerifiedBlobKind = 'file' | 'executable' | 'symlink';

export type VerifiedReadErrorCode =
  | 'INVALID_FRAME'
  | 'UNSUPPORTED_VERSION'
  | 'HEAD_MISMATCH'
  | 'CONFIG_ROOT_MISMATCH'
  | 'LAYOUT_UNSUPPORTED'
  | 'MERKLE_PROOF_REJECTED'
  | 'REF_MISMATCH'
  | 'PATH_MISMATCH'
  | 'OBJECT_FORMAT_MISMATCH'
  | 'OBJECT_HASH_MISMATCH'
  | 'INVALID_OBJECT'
  | 'PATH_MISSING'
  | 'BOUND_EXCEEDED'
  | 'CRYPTO_UNAVAILABLE'
  | 'CANCELLED';

export class VerifiedReadError extends Error {
  readonly code: VerifiedReadErrorCode;
  constructor(code: VerifiedReadErrorCode, message: string) {
    super(message);
    this.name = 'VerifiedReadError';
    this.code = code;
  }
}

export interface VerifyRefOptions {
  readonly expectedHeadToken: string;
  readonly expectedRef: string;
  readonly cryptoImpl?: Crypto;
  readonly signal?: AbortSignal;
}

export interface VerifyBlobOptions extends VerifyRefOptions {
  readonly expectedPath: string;
}

export interface VerifiedRefResult {
  readonly verified: true;
  readonly headToken: string;
  readonly repositoryId: string;
  readonly generation: string;
  readonly rootLayout: number;
  readonly objectFormat: ObjectFormat;
  readonly refName: string;
  readonly commitOid: string;
  readonly merkleLeafIndex: string;
  readonly merkleLeafCount: string;
}

export interface VerifiedBlobResult extends VerifiedRefResult {
  readonly path: string;
  readonly blobOid: string;
  readonly kind: VerifiedBlobKind;
  readonly byteLength: number;
  readonly bytes: Uint8Array;
  readonly textUtf8: string;
}

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder('utf-8', { fatal: false });
const MAX_VERIFIED_BLOB_FRAME_BYTES = 32 * 1024 * 1024 + 128 * 1024;
const MAX_REF_PROOF_BYTES = 64 * 1024;
const MAX_PATH_COMPONENTS = 64;
const MAX_MERKLE_SIBLINGS = 64;

function checkLive(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw new VerifiedReadError('CANCELLED', 'Offline verification cancelled.');
  }
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(hex)) {
    throw new VerifiedReadError('INVALID_FRAME', 'Invalid hexadecimal input.');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function utf8ToHex(text: string): string {
  return bytesToHex(TEXT_ENCODER.encode(text));
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

function u16Be(value: number): Uint8Array {
  const b = new Uint8Array(2);
  b[0] = (value >>> 8) & 0xff;
  b[1] = value & 0xff;
  return b;
}

function u32Be(value: number): Uint8Array {
  const b = new Uint8Array(4);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, value, false);
  return b;
}

function u64Be(value: bigint): Uint8Array {
  const b = new Uint8Array(8);
  const dv = new DataView(b.buffer);
  dv.setBigUint64(0, value, false);
  return b;
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function requireCrypto(cryptoImpl?: Crypto): SubtleCrypto {
  const subtle = (cryptoImpl ?? globalThis.crypto)?.subtle;
  if (!subtle) {
    throw new VerifiedReadError('CRYPTO_UNAVAILABLE', 'WebCrypto subtle.digest is unavailable.');
  }
  return subtle;
}

async function sha256(subtle: SubtleCrypto, data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  return new Uint8Array(await subtle.digest('SHA-256', copy));
}

async function gitHash(
  subtle: SubtleCrypto,
  format: ObjectFormat,
  kind: 'commit' | 'tree' | 'blob',
  body: Uint8Array,
): Promise<Uint8Array> {
  const header = TEXT_ENCODER.encode(`${kind} ${body.length}\0`);
  const framed = concatBytes([header, body]);
  const copy = new Uint8Array(framed.byteLength);
  copy.set(framed);
  const alg = format === 'sha1' ? 'SHA-1' : 'SHA-256';
  return new Uint8Array(await subtle.digest(alg, copy));
}

/**
 * Computes `fgit_crypto::body_identity::internal_digest_over_parts` (SHA-256):
 * `u8(domain.len) || domain || u8(family.len) || family || u16_be(major) || u16_be(minor) || u64_be(bodyLen) || ...parts`
 */
async function internalDigestParts(
  subtle: SubtleCrypto,
  domainTag: string,
  schemaFamily: string,
  schemaMajor: number,
  schemaMinor: number,
  parts: readonly Uint8Array[],
): Promise<Uint8Array> {
  const domainBytes = TEXT_ENCODER.encode(domainTag);
  const familyBytes = TEXT_ENCODER.encode(schemaFamily);
  let bodyLen = 0n;
  for (const p of parts) bodyLen += BigInt(p.length);
  const header = concatBytes([
    new Uint8Array([domainBytes.length]),
    domainBytes,
    new Uint8Array([familyBytes.length]),
    familyBytes,
    u16Be(schemaMajor),
    u16Be(schemaMinor),
    u64Be(bodyLen),
  ]);
  return sha256(subtle, concatBytes([header, ...parts]));
}

export function parseHeadSnapshotToken(token: string): { readonly alg: number; readonly digest: Uint8Array } {
  const match = /^alg:([1-9][0-9]*):([0-9a-f]{64})$/.exec(token);
  if (!match) {
    throw new VerifiedReadError('HEAD_MISMATCH', `Invalid expected head snapshot token: ${token}`);
  }
  const alg = Number.parseInt(match[1] ?? '0', 10);
  if (alg !== 2) {
    throw new VerifiedReadError('HEAD_MISMATCH', `Unsupported head digest algorithm code point: ${alg}`);
  }
  return { alg, digest: hexToBytes(match[2] ?? '') };
}

class CanonicalReader {
  readonly data: Uint8Array;
  readonly view: DataView;
  offset = 0;

  constructor(data: Uint8Array) {
    this.data = data;
    this.view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  }

  remaining(): number {
    return this.data.length - this.offset;
  }

  private ensure(n: number): void {
    if (n < 0 || this.offset + n > this.data.length) {
      throw new VerifiedReadError('INVALID_FRAME', `Unexpected EOF at byte offset ${this.offset}.`);
    }
  }

  readU8(): number {
    this.ensure(1);
    const v = this.data[this.offset] ?? 0;
    this.offset += 1;
    return v;
  }

  readU16(): number {
    this.ensure(2);
    const v = this.view.getUint16(this.offset, false);
    this.offset += 2;
    return v;
  }

  readU32(): number {
    this.ensure(4);
    const v = this.view.getUint32(this.offset, false);
    this.offset += 4;
    return v;
  }

  readU64(): bigint {
    this.ensure(8);
    const v = this.view.getBigUint64(this.offset, false);
    this.offset += 8;
    return v;
  }

  readRaw(len: number): Uint8Array {
    this.ensure(len);
    const slice = this.data.subarray(this.offset, this.offset + len);
    this.offset += len;
    return slice;
  }

  readBytes(maxLen: number): Uint8Array {
    const len = this.readU32();
    if (len > maxLen) {
      throw new VerifiedReadError('BOUND_EXCEEDED', `Byte field length ${len} exceeds bound ${maxLen}.`);
    }
    return this.readRaw(len);
  }

  readAscii(maxLen: number): string {
    return TEXT_DECODER.decode(this.readBytes(maxLen));
  }

  readOption<T>(readInner: () => T): T | null {
    const tag = this.readU8();
    if (tag === 0) return null;
    if (tag === 1) return readInner();
    throw new VerifiedReadError('INVALID_FRAME', `Invalid option tag ${tag}.`);
  }

  readDigest(): { readonly alg: number; readonly bytes: Uint8Array } {
    const alg = this.readU16();
    const bytes = this.readBytes(64);
    return { alg, bytes };
  }

  readInternalObjectId(): {
    readonly alg: number;
    readonly domain: string;
    readonly codecMajor: number;
    readonly codecMinor: number;
    readonly digest: Uint8Array;
  } {
    const alg = this.readU16();
    const domain = this.readAscii(256);
    const codecMajor = this.readU16();
    const codecMinor = this.readU16();
    const digest = this.readBytes(64);
    return { alg, domain, codecMajor, codecMinor, digest };
  }

  readGitOid(): { readonly algCode: number; readonly format: ObjectFormat; readonly bytes: Uint8Array } {
    const algCode = this.readU16();
    if (algCode === 1) {
      return { algCode, format: 'sha1', bytes: this.readRaw(20) };
    }
    if (algCode === 2) {
      return { algCode, format: 'sha256', bytes: this.readRaw(32) };
    }
    throw new VerifiedReadError('OBJECT_FORMAT_MISMATCH', `Unknown Git hash algorithm code point ${algCode}.`);
  }

  assertEof(): void {
    if (this.offset !== this.data.length) {
      throw new VerifiedReadError(
        'INVALID_FRAME',
        `Trailing ${this.data.length - this.offset} byte(s) in canonical frame.`,
      );
    }
  }
}

interface DecodedFrame {
  readonly codecMajor: number;
  readonly codecMinor: number;
  readonly domain: string;
  readonly schemaFamily: string;
  readonly schemaMajor: number;
  readonly schemaMinor: number;
  readonly payload: Uint8Array;
}

function decodeFgc1Frame(bytes: Uint8Array, maxBytes: number): DecodedFrame {
  if (bytes.length > maxBytes) {
    throw new VerifiedReadError('BOUND_EXCEEDED', `Frame size ${bytes.length} exceeds limit ${maxBytes}.`);
  }
  const r = new CanonicalReader(bytes);
  const magic = r.readRaw(4);
  if (magic[0] !== 0x46 || magic[1] !== 0x47 || magic[2] !== 0x43 || magic[3] !== 0x31) {
    throw new VerifiedReadError('INVALID_FRAME', 'Invalid FGC1 frame magic.');
  }
  const codecMajor = r.readU16();
  const codecMinor = r.readU16();
  if (codecMajor !== 1) {
    throw new VerifiedReadError('UNSUPPORTED_VERSION', `Unsupported codec major version ${codecMajor}.`);
  }
  const domain = r.readAscii(256);
  const schemaFamily = r.readAscii(256);
  const schemaMajor = r.readU16();
  const schemaMinor = r.readU16();
  const payload = r.readBytes(maxBytes);
  r.assertEof();
  return { codecMajor, codecMinor, domain, schemaFamily, schemaMajor, schemaMinor, payload };
}

interface ParsedHead {
  readonly rawPayload: Uint8Array;
  readonly repositoryId: Uint8Array;
  readonly generation: bigint;
  readonly refRoot: { readonly alg: number; readonly bytes: Uint8Array };
  readonly configurationRoot: { readonly alg: number; readonly bytes: Uint8Array };
}

function readAuthorityHead(r: CanonicalReader): ParsedHead {
  const start = r.offset;
  const repositoryId = r.readRaw(16);
  const generation = r.readU64();
  r.readOption(() => r.readInternalObjectId()); // predecessor_head_id
  r.readOption(() => r.readInternalObjectId()); // decision_tail_id
  r.readOption(() => r.readU64()); // latest_decision_sequence
  r.readOption(() => r.readInternalObjectId()); // latest_committed_rcr_id
  r.readOption(() => r.readU64()); // latest_repository_sequence
  const refRoot = r.readDigest();
  r.readDigest(); // forge_position_root
  r.readDigest(); // outcome_index_root
  r.readDigest(); // retention_root
  r.readDigest(); // outbox_root
  const configurationRoot = r.readDigest();
  r.readU64(); // policy_epoch
  r.readU64(); // format_registry_epoch
  r.readOption(() => r.readInternalObjectId()); // last_checkpoint_id
  const end = r.offset;
  return {
    rawPayload: r.data.subarray(start, end),
    repositoryId,
    generation,
    refRoot,
    configurationRoot,
  };
}

interface ParsedConfig {
  readonly schemaMajor: number;
  readonly schemaMinor: number;
  readonly rawPayload: Uint8Array;
  readonly rootLayout: number;
  readonly objectFormat: ObjectFormat;
}

function parseObjectFormatCode(code: number): ObjectFormat {
  if (code === 1) return 'sha1';
  if (code === 2) return 'sha256';
  throw new VerifiedReadError('OBJECT_FORMAT_MISMATCH', `Unknown object format code point ${code}.`);
}

function readConfigurationOption(r: CanonicalReader): ParsedConfig | null {
  return r.readOption(() => {
    const variant = r.readU8();
    const start = r.offset;
    const rootLayout = r.readU16();
    const objectFormat = parseObjectFormatCode(r.readU16());
    let schemaMajor: number;
    let schemaMinor: number;
    if (variant === 1) {
      schemaMajor = 1;
      schemaMinor = 2;
      const ruleCount = r.readU32();
      if (ruleCount > 4096) throw new VerifiedReadError('BOUND_EXCEEDED', 'Too many hidden_ref_rules.');
      for (let i = 0; i < ruleCount; i++) r.readBytes(4096);
    } else if (variant === 2) {
      schemaMajor = 2;
      schemaMinor = 0;
      r.readRaw(16); // repository_incarnation_id
    } else if (variant === 3) {
      schemaMajor = 2;
      schemaMinor = 1;
      r.readRaw(16); // repository_incarnation_id
      r.readOption(() => r.readDigest()); // policy_root
    } else if (variant === 4) {
      schemaMajor = 2;
      schemaMinor = 2;
      r.readRaw(16); // repository_incarnation_id
      r.readOption(() => r.readDigest()); // policy_root
      r.readOption(() => r.readDigest()); // capability_revocation_root
    } else {
      throw new VerifiedReadError('UNSUPPORTED_VERSION', `Unknown configuration variant ${variant}.`);
    }
    const end = r.offset;
    return {
      schemaMajor,
      schemaMinor,
      rawPayload: r.data.subarray(start, end),
      rootLayout,
      objectFormat,
    };
  });
}

async function foldMerkleProof(
  subtle: SubtleCrypto,
  schemaMajor: number,
  leaf: Uint8Array,
  index: bigint,
  leafCount: bigint,
  siblings: readonly Uint8Array[],
): Promise<Uint8Array | null> {
  if (leafCount === 0n || index >= leafCount) return null;
  let computed = leaf;
  let pos = index;
  let width = leafCount;
  let sibIdx = 0;
  while (width > 1n) {
    const promoted = pos === width - 1n && width % 2n === 1n;
    if (!promoted) {
      const sibling = siblings[sibIdx];
      if (!sibling) return null;
      sibIdx += 1;
      const pair = pos % 2n === 0n ? [computed, sibling] : [sibling, computed];
      computed = await internalDigestParts(
        subtle,
        'frankengit/merkle-node/v1',
        'ref-state-merkle',
        schemaMajor,
        0,
        pair,
      );
    }
    pos = pos / 2n;
    width = (width + 1n) / 2n;
  }
  if (sibIdx !== siblings.length) return null;
  return computed;
}

/**
 * Verifies one `application/vnd.frankengit.verified-read` frame completely
 * offline against a user-pinned `expectedHeadToken` (`alg:2:<64hex>`).
 */
export async function verifyRefEnvelopeOffline(
  frameBytes: Uint8Array,
  options: VerifyRefOptions,
): Promise<VerifiedRefResult> {
  checkLive(options.signal);
  const subtle = requireCrypto(options.cryptoImpl);
  const expectedPin = parseHeadSnapshotToken(options.expectedHeadToken);

  const frame = decodeFgc1Frame(frameBytes, MAX_REF_PROOF_BYTES);
  if (
    frame.domain !== 'frankengit/verified-read-envelope/v1' ||
    frame.schemaFamily !== 'verified-read-envelope' ||
    frame.schemaMajor !== 1
  ) {
    throw new VerifiedReadError('INVALID_FRAME', `Unexpected verified-read frame domain ${frame.domain}.`);
  }

  const r = new CanonicalReader(frame.payload);
  const envVersion = r.readU16();
  if (envVersion !== 1) {
    throw new VerifiedReadError('UNSUPPORTED_VERSION', `Unsupported verified-read envelope version ${envVersion}.`);
  }
  const head = readAuthorityHead(r);
  const computedHeadDigest = await internalDigestParts(
    subtle,
    'frankengit/authority-head/v1',
    'authority-head',
    1,
    0,
    [head.rawPayload],
  );
  checkLive(options.signal);
  if (!bytesEqual(computedHeadDigest, expectedPin.digest)) {
    throw new VerifiedReadError(
      'HEAD_MISMATCH',
      `Supplied head digest ${bytesToHex(computedHeadDigest)} does not match user-pinned ${bytesToHex(expectedPin.digest)}.`,
    );
  }

  const config = readConfigurationOption(r);
  if (!config) {
    throw new VerifiedReadError('LAYOUT_UNSUPPORTED', 'Legacy whole-body head layout admits no ref Merkle proof.');
  }
  const computedCfgDigest = await internalDigestParts(
    subtle,
    'frankengit/repository-configuration/v1',
    'repository-configuration',
    config.schemaMajor,
    config.schemaMinor,
    [config.rawPayload],
  );
  checkLive(options.signal);
  if (head.configurationRoot.alg !== 2 || !bytesEqual(computedCfgDigest, head.configurationRoot.bytes)) {
    throw new VerifiedReadError('CONFIG_ROOT_MISMATCH', 'Configuration body does not match pinned head configuration_root.');
  }

  const answerVariant = r.readU8();
  if (answerVariant !== 1) {
    throw new VerifiedReadError('INVALID_FRAME', `Expected RefMembership answer (1), got variant ${answerVariant}.`);
  }
  const refBytes = r.readBytes(4096);
  const refName = TEXT_DECODER.decode(refBytes);
  const oid = r.readGitOid();
  if (oid.format !== config.objectFormat) {
    throw new VerifiedReadError('OBJECT_FORMAT_MISMATCH', 'Ref OID format disagrees with authenticated configuration.');
  }
  const leafIndex = r.readU64();
  const leafCount = r.readU64();
  const siblingCount = r.readU32();
  if (siblingCount > MAX_MERKLE_SIBLINGS) {
    throw new VerifiedReadError('BOUND_EXCEEDED', `Merkle sibling count ${siblingCount} exceeds ${MAX_MERKLE_SIBLINGS}.`);
  }
  const siblings: Uint8Array[] = [];
  for (let i = 0; i < siblingCount; i++) {
    siblings.push(r.readBytes(64));
  }
  r.assertEof();

  if (refName !== options.expectedRef) {
    throw new VerifiedReadError('REF_MISMATCH', `Proof answers ref ${refName}, expected ${options.expectedRef}.`);
  }

  const layout = config.rootLayout;
  if (layout === 0 || layout > 6) {
    throw new VerifiedReadError('LAYOUT_UNSUPPORTED', `Root layout ${layout} does not admit ref Merkle verification.`);
  }
  if (head.refRoot.alg !== 2) {
    throw new VerifiedReadError('MERKLE_PROOF_REJECTED', `Unsupported ref_root algorithm ${head.refRoot.alg}.`);
  }

  const usesV2 = layout === 3 || layout === 4 || layout === 5 || layout === 6;
  if (usesV2) {
    const leaf = await internalDigestParts(
      subtle,
      'frankengit/merkle-leaf/v1',
      'ref-state-merkle',
      2,
      0,
      [new Uint8Array([1]), u32Be(refBytes.length), refBytes, u16Be(oid.algCode), oid.bytes],
    );
    const apex = await foldMerkleProof(subtle, 2, leaf, leafIndex, leafCount, siblings);
    if (!apex) {
      throw new VerifiedReadError('MERKLE_PROOF_REJECTED', 'Invalid v2 Merkle proof shape.');
    }
    const envelopeRoot = await internalDigestParts(
      subtle,
      'frankengit/merkle-node/v1',
      'ref-state-merkle',
      2,
      0,
      [new Uint8Array([2]), u64Be(leafCount), apex],
    );
    if (!bytesEqual(envelopeRoot, head.refRoot.bytes)) {
      throw new VerifiedReadError('MERKLE_PROOF_REJECTED', 'v2 ref_state Merkle proof does not match pinned head ref_root.');
    }
  } else {
    const leaf = await internalDigestParts(
      subtle,
      'frankengit/merkle-leaf/v1',
      'ref-state-merkle',
      1,
      0,
      [u32Be(refBytes.length), refBytes, u16Be(oid.algCode), oid.bytes],
    );
    const root = await foldMerkleProof(subtle, 1, leaf, leafIndex, leafCount, siblings);
    if (!root || !bytesEqual(root, head.refRoot.bytes)) {
      throw new VerifiedReadError('MERKLE_PROOF_REJECTED', 'v1 ref_state Merkle proof does not match pinned head ref_root.');
    }
  }

  return {
    verified: true,
    headToken: options.expectedHeadToken,
    repositoryId: bytesToHex(head.repositoryId),
    generation: head.generation.toString(10),
    rootLayout: layout,
    objectFormat: config.objectFormat,
    refName,
    commitOid: bytesToHex(oid.bytes),
    merkleLeafIndex: leafIndex.toString(10),
    merkleLeafCount: leafCount.toString(10),
  };
}

function parseUniqueCommitTreeOid(commitBytes: Uint8Array, format: ObjectFormat): Uint8Array {
  const expectedHexLen = format === 'sha1' ? 40 : 64;
  const text = TEXT_DECODER.decode(commitBytes);
  const sep = text.indexOf('\n\n');
  const headerBlock = sep >= 0 ? text.slice(0, sep) : text;
  const trees: string[] = [];
  for (const line of headerBlock.split('\n')) {
    if (line.startsWith('tree ')) {
      trees.push(line.slice(5));
    }
  }
  if (trees.length !== 1) {
    throw new VerifiedReadError('INVALID_OBJECT', `Commit must have exactly one tree header, found ${trees.length}.`);
  }
  const treeHex = trees[0] ?? '';
  if (treeHex.length !== expectedHexLen || !/^[0-9a-f]+$/.test(treeHex)) {
    throw new VerifiedReadError('INVALID_OBJECT', 'Malformed commit tree OID header.');
  }
  return hexToBytes(treeHex);
}

interface ParsedTreeEntry {
  readonly mode: string;
  readonly name: Uint8Array;
  readonly oid: Uint8Array;
}

function parseGitTree(treeBytes: Uint8Array, format: ObjectFormat): ParsedTreeEntry[] {
  const oidLen = format === 'sha1' ? 20 : 32;
  const entries: ParsedTreeEntry[] = [];
  let i = 0;
  while (i < treeBytes.length) {
    const spaceIdx = treeBytes.indexOf(0x20, i);
    if (spaceIdx <= i) throw new VerifiedReadError('INVALID_OBJECT', 'Malformed Git tree mode.');
    const mode = TEXT_DECODER.decode(treeBytes.subarray(i, spaceIdx));
    const nulIdx = treeBytes.indexOf(0x00, spaceIdx + 1);
    if (nulIdx <= spaceIdx + 1) throw new VerifiedReadError('INVALID_OBJECT', 'Malformed Git tree entry name.');
    const name = treeBytes.subarray(spaceIdx + 1, nulIdx);
    const oidStart = nulIdx + 1;
    const oidEnd = oidStart + oidLen;
    if (oidEnd > treeBytes.length) throw new VerifiedReadError('INVALID_OBJECT', 'Truncated Git tree OID.');
    entries.push({ mode, name, oid: treeBytes.subarray(oidStart, oidEnd) });
    i = oidEnd;
  }
  return entries;
}

/**
 * Verifies one `application/vnd.frankengit.verified-blob` frame completely
 * offline against a user-pinned `expectedHeadToken` (`alg:2:<64hex>`),
 * checking the authority head, configuration, ref Merkle inclusion proof,
 * native Git commit hash, every intermediate Git tree hash, and final Git
 * blob hash in SHA-1 or SHA-256.
 */
export async function verifyBlobEnvelopeOffline(
  frameBytes: Uint8Array,
  options: VerifyBlobOptions,
): Promise<VerifiedBlobResult> {
  checkLive(options.signal);
  const subtle = requireCrypto(options.cryptoImpl);

  const frame = decodeFgc1Frame(frameBytes, MAX_VERIFIED_BLOB_FRAME_BYTES);
  if (
    frame.domain !== 'frankengit/verified-blob/v1' ||
    frame.schemaFamily !== 'verified-blob' ||
    frame.schemaMajor !== 1
  ) {
    throw new VerifiedReadError('INVALID_FRAME', `Unexpected verified-blob frame domain ${frame.domain}.`);
  }

  const r = new CanonicalReader(frame.payload);
  const refProofBytes = r.readBytes(MAX_REF_PROOF_BYTES);
  const pathBytes = r.readBytes(4096);
  const commitBytes = r.readBytes(16 * 1024 * 1024);
  const treeCount = r.readU32();
  if (treeCount === 0 || treeCount > MAX_PATH_COMPONENTS) {
    throw new VerifiedReadError('BOUND_EXCEEDED', `Invalid tree count ${treeCount}.`);
  }
  const trees: Uint8Array[] = [];
  for (let i = 0; i < treeCount; i++) {
    trees.push(r.readBytes(16 * 1024 * 1024));
  }
  const blobBytes = r.readBytes(16 * 1024 * 1024);
  r.assertEof();

  const refVerified = await verifyRefEnvelopeOffline(refProofBytes, options);
  checkLive(options.signal);

  const path = TEXT_DECODER.decode(pathBytes);
  if (path !== options.expectedPath) {
    throw new VerifiedReadError('PATH_MISMATCH', `Proof answers path ${path}, expected ${options.expectedPath}.`);
  }
  const components = path.split('/').map((part) => TEXT_ENCODER.encode(part));
  if (components.length !== trees.length) {
    throw new VerifiedReadError('INVALID_FRAME', 'Path depth disagrees with supplied tree witness count.');
  }

  const commitDigest = await gitHash(subtle, refVerified.objectFormat, 'commit', commitBytes);
  if (!bytesEqual(commitDigest, hexToBytes(refVerified.commitOid))) {
    throw new VerifiedReadError('OBJECT_HASH_MISMATCH', 'Native Git commit hash disagrees with verified ref commit OID.');
  }

  let expectedOid = parseUniqueCommitTreeOid(commitBytes, refVerified.objectFormat);
  let leafKind: VerifiedBlobKind | null = null;
  for (let idx = 0; idx < trees.length; idx++) {
    checkLive(options.signal);
    const treeBody = trees[idx]!;
    const component = components[idx]!;
    const treeDigest = await gitHash(subtle, refVerified.objectFormat, 'tree', treeBody);
    if (!bytesEqual(treeDigest, expectedOid)) {
      throw new VerifiedReadError('OBJECT_HASH_MISMATCH', `Native Git tree hash mismatch at path depth ${idx}.`);
    }
    const entries = parseGitTree(treeBody, refVerified.objectFormat);
    const matches = entries.filter((entry) => bytesEqual(entry.name, component));
    if (matches.length === 0) {
      throw new VerifiedReadError('PATH_MISSING', `Tree missing requested path component at depth ${idx}.`);
    }
    if (matches.length > 1) {
      throw new VerifiedReadError('INVALID_OBJECT', `Ambiguous duplicate tree entry at depth ${idx}.`);
    }
    const entry = matches[0]!;
    expectedOid = entry.oid;
    if (idx + 1 === trees.length) {
      if (entry.mode === '100644') leafKind = 'file';
      else if (entry.mode === '100755') leafKind = 'executable';
      else if (entry.mode === '120000') leafKind = 'symlink';
      else throw new VerifiedReadError('INVALID_OBJECT', `Unsupported leaf tree entry mode ${entry.mode}.`);
    } else if (entry.mode !== '40000') {
      throw new VerifiedReadError('INVALID_OBJECT', `Intermediate path component must be a directory (40000), got ${entry.mode}.`);
    }
  }

  const blobDigest = await gitHash(subtle, refVerified.objectFormat, 'blob', blobBytes);
  if (!bytesEqual(blobDigest, expectedOid)) {
    throw new VerifiedReadError('OBJECT_HASH_MISMATCH', 'Native Git blob hash disagrees with verified tree entry OID.');
  }
  if (!leafKind) {
    throw new VerifiedReadError('INVALID_OBJECT', 'Missing verified leaf blob kind.');
  }

  return {
    ...refVerified,
    path,
    blobOid: bytesToHex(blobDigest),
    kind: leafKind,
    byteLength: blobBytes.length,
    bytes: blobBytes,
    textUtf8: TEXT_DECODER.decode(blobBytes),
  };
}
