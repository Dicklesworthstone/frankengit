#![forbid(unsafe_code)]
//! Deterministic TypeScript SDK generator for FrankenGit (`frankengit-tapj`,
//! Plan §47 D-WEB / ADR-0013 no-loss guarantee).
//!
//! Emits zero-handwritten-drift TypeScript client artifacts under
//! `web/sdk/generated/` directly from the canonical schema descriptors in
//! `crate::registry` and `crate::mcp::REGISTRY`:
//!
//! - `canonical_bodies.ts`: exact canonical TypeScript types (`u64` as decimal strings).
//! - `verified_read.ts`: offline WebCrypto verifier for canonical `FGC1`
//!   `verified-ref` and `verified-blob` Merkle + native Git SHA-1/SHA-256 proofs.
//! - `http_client.ts`: strictly typed `FrankenGitHttpClient` consuming
//!   `fg serve-http` authenticated `/api/v1/*` routes with `Bearer` auth,
//!   deterministic `Idempotency-Key` preservation across lost-response retries,
//!   `AbortSignal` cancellation, typed refusals (`401`/`403`/`404`/`409`/`413`),
//!   and fail-closed read-only fallback on API version mismatch.
//! - `index.ts`: barrel export.
//!
//! Determinism: reads no clock, filesystem, environment, or hash map.

use crate::emit::{Artifact, typescript};
use crate::mcp::{REGISTRY, SupportProfile};

/// Workspace-relative directory where generated TypeScript SDK files live.
pub const TS_SDK_RELATIVE_DIR: &str = "web/sdk/generated";

const TS_BANNER: &str = "\
// GENERATED FILE - DO NOT EDIT.
//
// Produced by `cargo run -p fgit-schema --bin fgit-schema-gen -- generate`.
// Checked read-only by `fgit-schema-gen check --workspace-root .`; any drift
// fails the fast lane.
";

/// Every generated TypeScript SDK artifact in deterministic order.
#[must_use]
pub fn ts_sdk_artifacts() -> Vec<Artifact> {
    vec![
        Artifact {
            name: "canonical_bodies.ts",
            contents: typescript(),
        },
        Artifact {
            name: "verified_read.ts",
            contents: verified_read_ts(),
        },
        Artifact {
            name: "http_client.ts",
            contents: http_client_ts(),
        },
        Artifact {
            name: "index.ts",
            contents: index_ts(),
        },
    ]
}

fn index_ts() -> String {
    format!(
        "{TS_BANNER}\n\
export * from './canonical_bodies.ts';\n\
export * from './verified_read.ts';\n\
export * from './http_client.ts';\n"
    )
}

fn rest_surface_catalog_ts() -> String {
    let mut lines = Vec::new();
    lines.push("export interface SchemaRestSurfaceEntry {".to_owned());
    lines.push("  readonly tool: string;".to_owned());
    lines.push("  readonly subsystem: string;".to_owned());
    lines.push("  readonly restApiPath: string;".to_owned());
    lines.push("  readonly readMutation: string;".to_owned());
    lines.push("}".to_owned());
    lines.push(String::new());
    lines.push(
        "/** Active REST surface catalog derived deterministically from fgit-schema MCP registry. */"
            .to_owned(),
    );
    lines.push(
        "export const SCHEMA_REST_SURFACE_CATALOG: readonly SchemaRestSurfaceEntry[] = Object.freeze(["
            .to_owned(),
    );
    for entry in REGISTRY {
        if entry.support_profile == SupportProfile::Active {
            lines.push(format!(
                "  Object.freeze({{ tool: {:?}, subsystem: {:?}, restApiPath: {:?}, readMutation: {:?} }}),",
                entry.name,
                entry.owner_subsystem,
                entry.rest_api_path,
                entry.read_mutation.as_str()
            ));
        }
    }
    lines.push("]);".to_owned());
    lines.join("\n")
}

fn verified_read_ts() -> String {
    let mut out = String::with_capacity(24_000);
    out.push_str(TS_BANNER);
    out.push_str(VERIFIED_READ_TS_BODY);
    out
}

fn http_client_ts() -> String {
    let catalog = rest_surface_catalog_ts();
    let mut out = String::with_capacity(32_000 + catalog.len());
    out.push_str(TS_BANNER);
    out.push_str(HTTP_CLIENT_TS_HEAD);
    out.push_str(&catalog);
    out.push('\n');
    out.push_str(HTTP_CLIENT_TS_TAIL);
    out
}

const VERIFIED_READ_TS_BODY: &str = r#"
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
"#;

const HTTP_CLIENT_TS_HEAD: &str = r#"
import {
  bytesToHex,
  hexToBytes,
  utf8ToHex,
  verifyBlobEnvelopeOffline,
  verifyRefEnvelopeOffline,
  type ObjectFormat,
  type VerifiedBlobResult,
  type VerifiedRefResult,
} from './verified_read.ts';

export const EXPECTED_HTTP_SCHEMA_VERSION = 1;

"#;

const HTTP_CLIENT_TS_TAIL: &str = r#"
export interface FrankenGitApiErrorDetails {
  readonly status: number;
  readonly code: string;
  readonly message: string;
  readonly outcomeUnknown: boolean;
  readonly apiVersionMismatch: boolean;
  readonly idempotencyKey?: string;
}

export class FrankenGitApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly outcomeUnknown: boolean;
  readonly apiVersionMismatch: boolean;
  readonly idempotencyKey?: string;

  constructor(details: FrankenGitApiErrorDetails) {
    super(details.message);
    this.name = 'FrankenGitApiError';
    this.status = details.status;
    this.code = details.code;
    this.outcomeUnknown = details.outcomeUnknown;
    this.apiVersionMismatch = details.apiVersionMismatch;
    this.idempotencyKey = details.idempotencyKey;
  }
}

export interface AuthorityWatermark {
  readonly schema_version: number;
  readonly tenant_id: string;
  readonly repository_id: string;
  readonly object_format: ObjectFormat;
  readonly source_head: string;
  readonly snapshot_token: string;
}

export interface SourceTreeEntry {
  readonly name_hex: string;
  readonly object_id: string;
  readonly kind: 'file' | 'executable' | 'directory' | 'symlink' | 'gitlink';
}

export interface SourceTreeResponse extends AuthorityWatermark {
  readonly type: 'source_tree';
  readonly repository_incarnation: string;
  readonly ref: string | null;
  readonly ref_hex: string;
  readonly source_rcr: string;
  readonly source_commit: string;
  readonly root_tree: string;
  readonly object_id: string;
  readonly path_hex: string | null;
  readonly after_hex: string | null;
  readonly limit: number;
  readonly next_after_hex: string | null;
  readonly entries: readonly SourceTreeEntry[];
}

export interface SourceBlobResponse extends AuthorityWatermark {
  readonly type: 'source_blob';
  readonly repository_incarnation: string;
  readonly ref: string | null;
  readonly ref_hex: string;
  readonly source_rcr: string;
  readonly source_commit: string;
  readonly root_tree: string;
  readonly object_id: string;
  readonly path_hex: string | null;
  readonly kind: 'file' | 'executable' | 'symlink';
  readonly total_bytes: number;
  readonly offset: number;
  readonly returned_bytes: number;
  readonly next_offset: number | null;
  readonly content_hex: string;
  readonly symlink_followed: boolean;
}

export interface SourceCommitResponse extends AuthorityWatermark {
  readonly type: 'source_commit';
  readonly repository_incarnation: string;
  readonly ref: string | null;
  readonly ref_hex: string;
  readonly source_rcr: string;
  readonly source_commit: string;
  readonly root_tree: string;
  readonly object_id: string;
  readonly parents: readonly string[];
  readonly body_hex: string;
}

export interface SourceRefRow {
  readonly ref: string | null;
  readonly ref_hex: string;
  readonly object_id: string;
}

export interface SourceRefsResponse extends AuthorityWatermark {
  readonly type: string;
  readonly refs: readonly SourceRefRow[];
  readonly next_after_hex?: string | null;
}

export interface IssueSnapshot {
  readonly number: number;
  readonly version: number;
  readonly state: string;
  readonly title: string;
  readonly body: string;
  readonly labels: readonly string[];
  readonly assignees: readonly string[];
  readonly locked?: boolean;
  readonly comments?: readonly { readonly body: string; readonly version?: number }[];
}

export interface IssuePageResponse extends AuthorityWatermark {
  readonly type: 'issue_page';
  readonly after: number;
  readonly limit: number;
  readonly next_after: number | null;
  readonly issues: readonly IssueSnapshot[];
}

export interface IssueHistoryResponse extends AuthorityWatermark {
  readonly type: 'issue_history';
  readonly found: boolean;
  readonly issue: IssueSnapshot | null;
  readonly after_version: number;
  readonly limit: number;
  readonly next_after_version: number | null;
  readonly events: readonly Record<string, unknown>[];
}

export interface MutationDecisionReceipt {
  readonly type?: string;
  readonly schema_version?: number;
  readonly tx_id?: string;
  readonly decision_sequence?: number | string;
  readonly outcome?: string;
  readonly committed?: boolean;
  readonly source_head?: string;
  readonly snapshot_token?: string;
  readonly idempotency_key?: string;
  readonly [key: string]: unknown;
}

export interface PendingMutationRecord {
  readonly idempotencyKey: string;
  readonly actionLabel: string;
  readonly endpointPath: string;
  readonly formBody: string;
  readonly expectedHead: string | null;
  readonly createdAtMs: number;
  readonly state: 'in_flight' | 'lost_response_recoverable';
}

export interface PendingMutationStore {
  loadAll(): readonly PendingMutationRecord[];
  save(record: PendingMutationRecord): void;
  remove(idempotencyKey: string): void;
  clear(): void;
}

export class MemoryPendingMutationStore implements PendingMutationStore {
  readonly #records = new Map<string, PendingMutationRecord>();

  loadAll(): readonly PendingMutationRecord[] {
    return Array.from(this.#records.values());
  }

  save(record: PendingMutationRecord): void {
    this.#records.set(record.idempotencyKey, record);
  }

  remove(idempotencyKey: string): void {
    this.#records.delete(idempotencyKey);
  }

  clear(): void {
    this.#records.clear();
  }
}

export class BrowserStoragePendingStore implements PendingMutationStore {
  readonly #storage: Storage;
  readonly #storageKey: string;

  constructor(storage: Storage, storageKey = 'frankengit.sdk.pendingMutations.v1') {
    this.#storage = storage;
    this.#storageKey = storageKey;
  }

  loadAll(): readonly PendingMutationRecord[] {
    try {
      const raw = this.#storage.getItem(this.#storageKey);
      if (!raw) return [];
      const parsed: unknown = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      return parsed.filter(
        (row): row is PendingMutationRecord =>
          typeof row === 'object' &&
          row !== null &&
          typeof (row as Record<string, unknown>)['idempotencyKey'] === 'string' &&
          typeof (row as Record<string, unknown>)['endpointPath'] === 'string' &&
          typeof (row as Record<string, unknown>)['formBody'] === 'string',
      );
    } catch {
      return [];
    }
  }

  save(record: PendingMutationRecord): void {
    const existing = this.loadAll().filter((r) => r.idempotencyKey !== record.idempotencyKey);
    existing.push(record);
    this.#storage.setItem(this.#storageKey, JSON.stringify(existing));
  }

  remove(idempotencyKey: string): void {
    const remaining = this.loadAll().filter((r) => r.idempotencyKey !== idempotencyKey);
    if (remaining.length === 0) {
      this.#storage.removeItem(this.#storageKey);
    } else {
      this.#storage.setItem(this.#storageKey, JSON.stringify(remaining));
    }
  }

  clear(): void {
    this.#storage.removeItem(this.#storageKey);
  }
}

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export interface FrankenGitClientOptions {
  /** Base repository URL, e.g. `http://127.0.0.1:8080/repo` (no trailing slash required). */
  readonly repositoryBaseUrl: string;
  readonly objectFormat?: ObjectFormat;
  readonly fetchImpl?: FetchLike;
  readonly cryptoImpl?: Crypto;
  readonly timeoutMs?: number;
  readonly pendingStore?: PendingMutationStore;
}

export interface RequestCallOptions {
  readonly signal?: AbortSignal;
  readonly timeoutMs?: number;
  readonly expectedHead?: string;
}

export interface MutateCallOptions extends RequestCallOptions {
  /** Explicit durable ASCII idempotency key; deterministically derived if omitted. */
  readonly idempotencyKey?: string;
}

function validateRepositoryBaseUrl(raw: string): URL {
  const url = new URL(raw);
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new FrankenGitApiError({
      status: 0,
      code: 'invalid_url',
      message: 'Repository base URL must use http: or https:.',
      outcomeUnknown: false,
      apiVersionMismatch: false,
    });
  }
  const loopback =
    url.hostname === '127.0.0.1' || url.hostname === 'localhost' || url.hostname === '[::1]';
  if (url.protocol === 'http:' && !loopback) {
    throw new FrankenGitApiError({
      status: 0,
      code: 'insecure_origin',
      message: 'HTTPS is required outside trusted loopback.',
      outcomeUnknown: false,
      apiVersionMismatch: false,
    });
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new FrankenGitApiError({
      status: 0,
      code: 'invalid_url',
      message: 'Repository base URL must not carry credentials, query, or fragment.',
      outcomeUnknown: false,
      apiVersionMismatch: false,
    });
  }
  return url;
}

function validateIdempotencyKey(key: string): string {
  if (key.length < 1 || key.length > 256 || !/^[!-~]+$/.test(key)) {
    throw new FrankenGitApiError({
      status: 0,
      code: 'invalid_idempotency_key',
      message: 'Idempotency-Key must be 1..=256 printable ASCII characters.',
      outcomeUnknown: false,
      apiVersionMismatch: false,
    });
  }
  return key;
}

export async function deriveDeterministicIdempotencyKey(
  prefix: string,
  canonicalParts: readonly string[],
  cryptoImpl: Crypto = globalThis.crypto,
): Promise<string> {
  const payload = new TextEncoder().encode([prefix, ...canonicalParts].join('\0'));
  const copy = new Uint8Array(payload.byteLength);
  copy.set(payload);
  const digest = new Uint8Array(await cryptoImpl.subtle.digest('SHA-256', copy));
  return `${prefix}-${bytesToHex(digest).slice(0, 32)}`;
}

export function decodeHexUtf8(hex: string): string {
  return new TextDecoder('utf-8', { fatal: false }).decode(hexToBytes(hex));
}

export class FrankenGitHttpClient {
  readonly #baseUrl: URL;
  readonly #fetch: FetchLike;
  readonly #crypto: Crypto;
  readonly #timeoutMs: number;
  readonly #pendingStore: PendingMutationStore;
  #objectFormat: ObjectFormat;
  #token = '';
  #readOnlyFallback = false;
  #readOnlyReason: string | null = null;
  #lastWatermark: AuthorityWatermark | null = null;

  constructor(options: FrankenGitClientOptions) {
    this.#baseUrl = validateRepositoryBaseUrl(options.repositoryBaseUrl);
    const fn: FetchLike = options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
    this.#fetch = (input, init) => fn(input, init);
    this.#crypto = options.cryptoImpl ?? globalThis.crypto;
    this.#timeoutMs = Math.max(100, Math.min(options.timeoutMs ?? 30_000, 300_000));
    this.#pendingStore = options.pendingStore ?? new MemoryPendingMutationStore();
    this.#objectFormat = options.objectFormat ?? 'sha1';
  }

  get connected(): boolean {
    return this.#token.length > 0;
  }

  get objectFormat(): ObjectFormat {
    return this.#objectFormat;
  }

  setObjectFormat(format: ObjectFormat): void {
    this.#objectFormat = format;
  }

  get isReadOnlyFallback(): boolean {
    return this.#readOnlyFallback;
  }

  get readOnlyReason(): string | null {
    return this.#readOnlyReason;
  }

  get lastWatermark(): AuthorityWatermark | null {
    return this.#lastWatermark;
  }

  setBearerToken(token: string): void {
    if (typeof token !== 'string' || token.trim().length === 0) {
      throw new FrankenGitApiError({
        status: 0,
        code: 'invalid_token',
        message: 'Bearer token must be a non-empty string.',
        outcomeUnknown: false,
        apiVersionMismatch: false,
      });
    }
    this.#token = token.trim();
  }

  disconnect(): void {
    this.#token = '';
  }

  enterReadOnlyFallback(reason: string): void {
    this.#readOnlyFallback = true;
    this.#readOnlyReason = reason;
  }

  resetReadOnlyFallback(): void {
    this.#readOnlyFallback = false;
    this.#readOnlyReason = null;
  }

  pendingMutations(): readonly PendingMutationRecord[] {
    return this.#pendingStore.loadAll();
  }

  clearPendingMutation(idempotencyKey: string): void {
    this.#pendingStore.remove(idempotencyKey);
  }

  #endpointUrl(relativePath: string): URL {
    const base = this.#baseUrl.href.endsWith('/') ? this.#baseUrl.href.slice(0, -1) : this.#baseUrl.href;
    const rel = relativePath.startsWith('/') ? relativePath : `/${relativePath}`;
    return new URL(`${base}${rel}`);
  }

  #assertMutationAllowed(): void {
    if (this.#readOnlyFallback) {
      throw new FrankenGitApiError({
        status: 0,
        code: 'read_only_fallback_active',
        message: `Mutations refused while in read-only fallback mode: ${this.#readOnlyReason ?? 'unknown reason'}.`,
        outcomeUnknown: false,
        apiVersionMismatch: false,
      });
    }
  }

  #validateSchemaVersion(payload: Record<string, unknown>): void {
    const sv = payload['schema_version'];
    if (sv !== undefined && sv !== EXPECTED_HTTP_SCHEMA_VERSION) {
      const reason = `Server API schema_version=${String(sv)} disagrees with expected ${EXPECTED_HTTP_SCHEMA_VERSION}.`;
      this.enterReadOnlyFallback(reason);
      throw new FrankenGitApiError({
        status: 0,
        code: 'api_version_mismatch',
        message: reason,
        outcomeUnknown: false,
        apiVersionMismatch: true,
      });
    }
    if (
      typeof payload['source_head'] === 'string' &&
      typeof payload['snapshot_token'] === 'string' &&
      typeof payload['tenant_id'] === 'string' &&
      typeof payload['repository_id'] === 'string' &&
      (payload['object_format'] === 'sha1' || payload['object_format'] === 'sha256')
    ) {
      this.#objectFormat = payload['object_format'];
      this.#lastWatermark = {
        schema_version: typeof sv === 'number' ? sv : EXPECTED_HTTP_SCHEMA_VERSION,
        tenant_id: payload['tenant_id'],
        repository_id: payload['repository_id'],
        object_format: payload['object_format'],
        source_head: payload['source_head'],
        snapshot_token: payload['snapshot_token'],
      };
    }
  }

  async #fetchRaw(
    relativePath: string,
    init: {
      readonly method: 'GET' | 'POST';
      readonly accept: string;
      readonly formBody?: string;
      readonly idempotencyKey?: string;
      readonly signal?: AbortSignal;
      readonly timeoutMs?: number;
      readonly allowConflictReceipt?: boolean;
    },
  ): Promise<{ readonly status: number; readonly contentType: string; readonly bytes: Uint8Array }> {
    const url = this.#endpointUrl(relativePath);
    const controller = new AbortController();
    const timeoutMs = init.timeoutMs ?? this.#timeoutMs;
    const onExternalAbort = (): void => controller.abort(init.signal?.reason);
    if (init.signal) {
      if (init.signal.aborted) {
        controller.abort(init.signal.reason);
      } else {
        init.signal.addEventListener('abort', onExternalAbort, { once: true });
      }
    }
    const timer = setTimeout(() => controller.abort(new DOMException('Request timeout', 'AbortError')), timeoutMs);
    const headers: Record<string, string> = { Accept: init.accept };
    if (this.#token.length > 0) {
      headers['Authorization'] = `Bearer ${this.#token}`;
    }
    if (init.formBody !== undefined) {
      headers['Content-Type'] = 'application/x-www-form-urlencoded';
    }
    if (init.idempotencyKey !== undefined) {
      headers['Idempotency-Key'] = validateIdempotencyKey(init.idempotencyKey);
    }

    try {
      const response = await this.#fetch(url.href, {
        method: init.method,
        headers,
        body: init.formBody,
        signal: controller.signal,
        redirect: 'error',
        credentials: 'omit',
        cache: 'no-store',
        referrerPolicy: 'no-referrer',
      });
      if (response.redirected) {
        throw new FrankenGitApiError({
          status: response.status,
          code: 'redirect_refused',
          message: 'Unexpected HTTP redirect refused.',
          outcomeUnknown: init.idempotencyKey !== undefined,
          apiVersionMismatch: false,
          idempotencyKey: init.idempotencyKey,
        });
      }
      const bytes = new Uint8Array(await response.arrayBuffer());
      const contentType = response.headers.get('Content-Type') ?? '';
      if (response.status === 401) {
        this.disconnect();
      }
      const okStatus =
        response.status === 200 || (init.allowConflictReceipt === true && response.status === 409);
      if (!okStatus) {
        let code = `http_${response.status}`;
        let outcomeUnknown = init.idempotencyKey !== undefined && response.status >= 500;
        try {
          const parsed = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;
          if (typeof parsed['code'] === 'string') code = parsed['code'];
          else if (typeof parsed['error'] === 'string') code = parsed['error'];
          if (typeof parsed['outcome_unknown'] === 'boolean') outcomeUnknown = parsed['outcome_unknown'];
        } catch {
          // Non-JSON error body retains numeric HTTP code.
        }
        throw new FrankenGitApiError({
          status: response.status,
          code,
          message: `FrankenGit HTTP ${response.status} (${code})`,
          outcomeUnknown,
          apiVersionMismatch: false,
          idempotencyKey: init.idempotencyKey,
        });
      }
      return { status: response.status, contentType, bytes };
    } finally {
      clearTimeout(timer);
      if (init.signal) {
        init.signal.removeEventListener('abort', onExternalAbort);
      }
    }
  }

  async #requestJson<T extends object>(
    relativePath: string,
    init: {
      readonly method: 'GET' | 'POST';
      readonly formBody?: string;
      readonly idempotencyKey?: string;
      readonly signal?: AbortSignal;
      readonly timeoutMs?: number;
      readonly allowConflictReceipt?: boolean;
    },
  ): Promise<T> {
    const res = await this.#fetchRaw(relativePath, { ...init, accept: 'application/json' });
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder().decode(res.bytes));
    } catch {
      throw new FrankenGitApiError({
        status: res.status,
        code: 'invalid_json',
        message: 'Server returned malformed JSON.',
        outcomeUnknown: init.idempotencyKey !== undefined,
        apiVersionMismatch: false,
        idempotencyKey: init.idempotencyKey,
      });
    }
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw new FrankenGitApiError({
        status: res.status,
        code: 'invalid_json_object',
        message: 'Expected JSON object payload.',
        outcomeUnknown: init.idempotencyKey !== undefined,
        apiVersionMismatch: false,
        idempotencyKey: init.idempotencyKey,
      });
    }
    const obj = parsed as Record<string, unknown>;
    this.#validateSchemaVersion(obj);
    return obj as unknown as T;
  }

  async #executeIdempotentMutation(
    actionLabel: string,
    endpointPath: string,
    formParams: URLSearchParams,
    options?: MutateCallOptions,
  ): Promise<MutationDecisionReceipt> {
    this.#assertMutationAllowed();
    const formBody = formParams.toString();
    const idempotencyKey =
      options?.idempotencyKey !== undefined
        ? validateIdempotencyKey(options.idempotencyKey)
        : await deriveDeterministicIdempotencyKey(
            'fgsdk',
            [endpointPath, formBody],
            this.#crypto,
          );
    const record: PendingMutationRecord = {
      idempotencyKey,
      actionLabel,
      endpointPath,
      formBody,
      expectedHead: options?.expectedHead ?? this.#lastWatermark?.snapshot_token ?? null,
      createdAtMs: Date.now(),
      state: 'in_flight',
    };
    this.#pendingStore.save(record);
    try {
      const receipt = await this.#requestJson<MutationDecisionReceipt>(endpointPath, {
        method: 'POST',
        formBody,
        idempotencyKey,
        signal: options?.signal,
        timeoutMs: options?.timeoutMs,
        allowConflictReceipt: true,
      });
      this.#pendingStore.remove(idempotencyKey);
      return { ...receipt, idempotency_key: idempotencyKey };
    } catch (err) {
      const isDefiniteClientRefusal =
        err instanceof FrankenGitApiError &&
        err.status >= 400 &&
        err.status < 500 &&
        err.status !== 408 &&
        err.status !== 429 &&
        !err.outcomeUnknown;
      if (isDefiniteClientRefusal) {
        this.#pendingStore.remove(idempotencyKey);
      } else {
        this.#pendingStore.save({ ...record, state: 'lost_response_recoverable' });
      }
      throw err;
    }
  }

  /**
   * Replays a persisted lost-response mutation using its EXACT original
   * `Idempotency-Key` and canonical form body, preventing duplicate mutations.
   */
  async retryPendingMutation(
    idempotencyKey: string,
    options?: RequestCallOptions,
  ): Promise<MutationDecisionReceipt> {
    this.#assertMutationAllowed();
    const record = this.#pendingStore.loadAll().find((r) => r.idempotencyKey === idempotencyKey);
    if (!record) {
      throw new FrankenGitApiError({
        status: 0,
        code: 'pending_mutation_not_found',
        message: `No pending mutation found for key ${idempotencyKey}.`,
        outcomeUnknown: false,
        apiVersionMismatch: false,
      });
    }
    const receipt = await this.#requestJson<MutationDecisionReceipt>(record.endpointPath, {
      method: 'POST',
      formBody: record.formBody,
      idempotencyKey: record.idempotencyKey,
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
      allowConflictReceipt: true,
    });
    this.#pendingStore.remove(record.idempotencyKey);
    return { ...receipt, idempotency_key: record.idempotencyKey };
  }

  // ------------------------------ Source, Refs, Commits, Search & Verified Reads

  async listRefs(
    params?: { readonly namespace?: 'all' | 'branches' | 'tags'; readonly afterHex?: string; readonly limit?: number },
    options?: RequestCallOptions,
  ): Promise<SourceRefsResponse> {
    const form = new URLSearchParams({
      object_format: this.#objectFormat,
      namespace: params?.namespace ?? 'branches',
      limit: String(params?.limit ?? 100),
    });
    if (params?.afterHex) form.set('after_hex', params.afterHex);
    if (options?.expectedHead) form.set('expected_head', options.expectedHead);
    return this.#requestJson<SourceRefsResponse>('/api/v1/source/refs', {
      method: 'POST',
      formBody: form.toString(),
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async getCommit(ref: string, options?: RequestCallOptions): Promise<SourceCommitResponse> {
    const form = new URLSearchParams({ object_format: this.#objectFormat, ref });
    if (options?.expectedHead) form.set('expected_head', options.expectedHead);
    return this.#requestJson<SourceCommitResponse>('/api/v1/source/commit', {
      method: 'POST',
      formBody: form.toString(),
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async listTree(
    params: { readonly ref: string; readonly path?: string; readonly afterHex?: string; readonly limit?: number },
    options?: RequestCallOptions,
  ): Promise<SourceTreeResponse> {
    const form = new URLSearchParams({
      object_format: this.#objectFormat,
      ref: params.ref,
      limit: String(params.limit ?? 100),
    });
    if (params.path) form.set('path_hex', utf8ToHex(params.path));
    if (params.afterHex) form.set('after_hex', params.afterHex);
    if (options?.expectedHead) form.set('expected_head', options.expectedHead);
    return this.#requestJson<SourceTreeResponse>('/api/v1/source/tree', {
      method: 'POST',
      formBody: form.toString(),
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async readBlob(
    params: { readonly ref: string; readonly path: string; readonly offset?: number; readonly limit?: number },
    options?: RequestCallOptions,
  ): Promise<SourceBlobResponse> {
    const form = new URLSearchParams({
      object_format: this.#objectFormat,
      ref: params.ref,
      path_hex: utf8ToHex(params.path),
      offset: String(params.offset ?? 0),
      limit: String(params.limit ?? 262_144),
    });
    if (options?.expectedHead) form.set('expected_head', options.expectedHead);
    return this.#requestJson<SourceBlobResponse>('/api/v1/source/blob', {
      method: 'POST',
      formBody: form.toString(),
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async listCommits(
    params: { readonly ref: string; readonly after?: number; readonly limit?: number },
    options?: RequestCallOptions,
  ): Promise<Record<string, unknown>> {
    const form = new URLSearchParams({
      object_format: this.#objectFormat,
      ref: params.ref,
      after: String(params.after ?? 0),
      limit: String(params.limit ?? 20),
    });
    if (options?.expectedHead) form.set('expected_head', options.expectedHead);
    return this.#requestJson<Record<string, unknown>>('/api/v1/source/log', {
      method: 'POST',
      formBody: form.toString(),
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async searchSource(
    params: {
      readonly ref: string;
      readonly needle: string;
      readonly caseSensitive?: boolean;
      readonly maxMatches?: number;
    },
    options?: RequestCallOptions,
  ): Promise<Record<string, unknown>> {
    const form = new URLSearchParams({
      object_format: this.#objectFormat,
      ref: params.ref,
      needle_hex: utf8ToHex(params.needle),
      case: params.caseSensitive === false ? 'insensitive' : 'sensitive',
      max_matches: String(params.maxMatches ?? 50),
    });
    if (options?.expectedHead) form.set('expected_head', options.expectedHead);
    return this.#requestJson<Record<string, unknown>>('/api/v1/source/search', {
      method: 'POST',
      formBody: form.toString(),
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async getVerifiedRef(
    ref: string,
    expectedHeadToken: string,
    options?: RequestCallOptions,
  ): Promise<Uint8Array> {
    const query = new URLSearchParams({
      ref_hex: utf8ToHex(ref),
      expected_head: expectedHeadToken,
    });
    const res = await this.#fetchRaw(`/api/v1/source/verified-ref?${query.toString()}`, {
      method: 'GET',
      accept: 'application/vnd.frankengit.verified-read',
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
    return res.bytes;
  }

  async getAndVerifyRefOffline(
    ref: string,
    expectedHeadToken: string,
    options?: RequestCallOptions,
  ): Promise<VerifiedRefResult> {
    const frameBytes = await this.getVerifiedRef(ref, expectedHeadToken, options);
    return verifyRefEnvelopeOffline(frameBytes, {
      expectedHeadToken,
      expectedRef: ref,
      cryptoImpl: this.#crypto,
      signal: options?.signal,
    });
  }

  async getVerifiedBlob(
    ref: string,
    path: string,
    expectedHeadToken: string,
    options?: RequestCallOptions,
  ): Promise<Uint8Array> {
    const query = new URLSearchParams({
      ref_hex: utf8ToHex(ref),
      path_hex: utf8ToHex(path),
      expected_head: expectedHeadToken,
    });
    const res = await this.#fetchRaw(`/api/v1/source/verified-blob?${query.toString()}`, {
      method: 'GET',
      accept: 'application/vnd.frankengit.verified-blob',
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
    return res.bytes;
  }

  async getAndVerifyBlobOffline(
    ref: string,
    path: string,
    expectedHeadToken: string,
    options?: RequestCallOptions,
  ): Promise<VerifiedBlobResult> {
    const frameBytes = await this.getVerifiedBlob(ref, path, expectedHeadToken, options);
    return verifyBlobEnvelopeOffline(frameBytes, {
      expectedHeadToken,
      expectedRef: ref,
      expectedPath: path,
      cryptoImpl: this.#crypto,
      signal: options?.signal,
    });
  }

  // ------------------------------ Issues, Pulls, Reviews, Milestones, Discussions

  async listIssues(
    params?: { readonly after?: number; readonly limit?: number },
    options?: RequestCallOptions,
  ): Promise<IssuePageResponse> {
    const query = new URLSearchParams({
      after: String(params?.after ?? 0),
      limit: String(params?.limit ?? 50),
    });
    if (options?.expectedHead) query.set('expected_head', options.expectedHead);
    return this.#requestJson<IssuePageResponse>(`/api/v1/issues?${query.toString()}`, {
      method: 'GET',
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async getIssue(
    issueNumber: number,
    params?: { readonly afterVersion?: number; readonly limit?: number },
    options?: RequestCallOptions,
  ): Promise<IssueHistoryResponse> {
    const query = new URLSearchParams({
      after_version: String(params?.afterVersion ?? 0),
      limit: String(params?.limit ?? 50),
    });
    if (options?.expectedHead) query.set('expected_head', options.expectedHead);
    return this.#requestJson<IssueHistoryResponse>(
      `/api/v1/issues/${issueNumber}?${query.toString()}`,
      { method: 'GET', signal: options?.signal, timeoutMs: options?.timeoutMs },
    );
  }

  async createIssue(
    params: { readonly number: number; readonly title: string; readonly body: string; readonly labels?: readonly string[] },
    options?: MutateCallOptions,
  ): Promise<MutationDecisionReceipt> {
    const form = new URLSearchParams({
      expected_version: '0',
      title: params.title,
      body: params.body,
    });
    for (const label of params.labels ?? []) form.append('label', label);
    return this.#executeIdempotentMutation(
      `Open issue #${params.number}: ${params.title}`,
      `/api/v1/issues/${params.number}/open`,
      form,
      options,
    );
  }

  async appendIssueComment(
    params: { readonly number: number; readonly body: string },
    options?: MutateCallOptions,
  ): Promise<MutationDecisionReceipt> {
    const form = new URLSearchParams({ body: params.body });
    return this.#executeIdempotentMutation(
      `Comment on issue #${params.number}`,
      `/api/v1/issues/${params.number}/append-comment`,
      form,
      options,
    );
  }

  async listPullRequests(
    params?: { readonly after?: number; readonly limit?: number },
    options?: RequestCallOptions,
  ): Promise<Record<string, unknown>> {
    const query = new URLSearchParams({
      after: String(params?.after ?? 0),
      limit: String(params?.limit ?? 50),
    });
    if (options?.expectedHead) query.set('expected_head', options.expectedHead);
    return this.#requestJson<Record<string, unknown>>(`/api/v1/pulls?${query.toString()}`, {
      method: 'GET',
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async createPullRequest(
    params: {
      readonly number: number;
      readonly title: string;
      readonly body: string;
      readonly baseRef: string;
      readonly headRef: string;
    },
    options?: MutateCallOptions,
  ): Promise<MutationDecisionReceipt> {
    const form = new URLSearchParams({
      expected_version: '0',
      title: params.title,
      body: params.body,
      base_ref: params.baseRef,
      head_ref: params.headRef,
    });
    return this.#executeIdempotentMutation(
      `Open PR #${params.number}: ${params.title}`,
      `/api/v1/pulls/${params.number}/open`,
      form,
      options,
    );
  }

  async submitReview(
    params: {
      readonly number: number;
      readonly verdict: 'approve' | 'request-changes';
      readonly expectedVersion: number;
      readonly body?: string;
    },
    options?: MutateCallOptions,
  ): Promise<MutationDecisionReceipt> {
    const form = new URLSearchParams({
      expected_version: String(params.expectedVersion),
    });
    if (params.body) form.set('body', params.body);
    return this.#executeIdempotentMutation(
      `Submit ${params.verdict} review on PR #${params.number}`,
      `/api/v1/pulls/${params.number}/reviews/${params.verdict}`,
      form,
      options,
    );
  }

  async merge(
    params: { readonly number: number; readonly expectedVersion: number; readonly method?: string },
    options?: MutateCallOptions,
  ): Promise<MutationDecisionReceipt> {
    const form = new URLSearchParams({
      expected_version: String(params.expectedVersion),
    });
    if (params.method) form.set('method', params.method);
    return this.#executeIdempotentMutation(
      `Merge PR #${params.number}`,
      `/api/v1/pulls/${params.number}/merge`,
      form,
      options,
    );
  }

  async listMilestones(
    params?: { readonly after?: number; readonly limit?: number },
    options?: RequestCallOptions,
  ): Promise<Record<string, unknown>> {
    const query = new URLSearchParams({
      after: String(params?.after ?? 0),
      limit: String(params?.limit ?? 50),
    });
    if (options?.expectedHead) query.set('expected_head', options.expectedHead);
    return this.#requestJson<Record<string, unknown>>(`/api/v1/milestones?${query.toString()}`, {
      method: 'GET',
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async listDiscussions(
    params?: { readonly after?: number; readonly limit?: number },
    options?: RequestCallOptions,
  ): Promise<Record<string, unknown>> {
    const query = new URLSearchParams({
      after: String(params?.after ?? 0),
      limit: String(params?.limit ?? 50),
    });
    if (options?.expectedHead) query.set('expected_head', options.expectedHead);
    return this.#requestJson<Record<string, unknown>>(`/api/v1/discussions?${query.toString()}`, {
      method: 'GET',
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async recoverOutcome(
    idempotencyKey: string,
    options?: RequestCallOptions,
  ): Promise<Record<string, unknown>> {
    const form = new URLSearchParams({ idempotency_key: validateIdempotencyKey(idempotencyKey) });
    return this.#requestJson<Record<string, unknown>>('/api/v1/outcomes', {
      method: 'POST',
      formBody: form.toString(),
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }

  async getVisibility(options?: RequestCallOptions): Promise<Record<string, unknown>> {
    return this.#requestJson<Record<string, unknown>>('/api/v1/visibility', {
      method: 'GET',
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
  }
}
"#;
