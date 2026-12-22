/** The hosted broker speaks the same bounded, signed channel as every other plane component. */
import type { HostedAuthConfig } from "./config.ts";

const enc = new TextEncoder();
const MESSAGE_TYPE = "application/vnd.frankengit.plane-message.v1";
const QUERY_TYPE = "application/vnd.frankengit.plane-query.v1";
const MAX_U64 = (1n << 64n) - 1n;
const MAX_RESPONSE = 32 * 1024;
const TIMEOUT_MS = 15_000;

export class PlaneError extends Error {
  readonly code: string;
  constructor(code: string) {
    super(code);
    this.name = "PlaneError";
    this.code = code;
  }
}

/** Only an exact native terminal refusal receipt proves this command cannot publish. */
export class PlaneTerminalRefusal extends PlaneError {
  readonly txId: string;
  readonly refusalCode: string;
  constructor(txId: string, refusalCode: string) {
    super("terminal_intent_refused");
    this.txId = txId;
    this.refusalCode = refusalCode;
  }
}

export interface PlaneAccount {
  account_number: string;
  principal_id: string;
  version: string;
  next_session_id: string | null;
  active_sessions: string;
  session_limit: string;
  kind: string;
  lifecycle: string;
  principal_status: string;
  identity: { kind: string; provider: string; external_id: string; login: string };
  selected_session: null | { session_id: string; issued_at: string; expires_at: string; revoked: boolean };
}

export interface QueryResult {
  /** Local copy of the signed query time, never accepted from a response field. */
  queryIssuedAt: string;
  repository_incarnation_id: string;
  source_head: string;
  head_generation: string;
  sender: { key_id: string; high_water: string | null; last_message_sha256: string | null; last_intent_kind: string | null };
  account?: PlaneAccount | null;
  outcome?: { status: "committed" | "refused" | "unknown"; tx_id: string | null; refusal_code: string | null };
}

/** Journal these exact bytes before the first network attempt. Never re-sign a pending command. */
export interface PendingPlaneCommand {
  frame: string;
  keyId: string;
  sequence: string;
  actor: string;
  kind: "start_account_session" | "end_account_session";
  accountNumber: string;
  expectedVersion: string;
  sessionId: string;
  provider: "github";
  externalId: string;
  incarnation: string;
  issuedAt: string;
  expiresAt: string;
  sessionExpiresAt: string;
  bodySha256: string;
  messageSha256: string;
}

export interface AccountSessionCredential {
  kind: "account_session";
  token: string;
  account_number: string;
  principal_id: string;
  session_id: string;
  issued_at: string;
  expires_at: string;
}

function fail(): never { throw new PlaneError("invalid_plane_response"); }
function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function u64(value: unknown, positive = false): string {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]{0,19})$/.test(value)) fail();
  const n = BigInt(value);
  if (n > MAX_U64 || n.toString() !== value || (positive && n === 0n)) fail();
  return value;
}

export function bytesHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexBytes(hex: string, size: number): Uint8Array<ArrayBuffer> {
  if (hex.length !== size * 2 || !/^[0-9a-f]+$/.test(hex)) throw new PlaneError("invalid_plane_configuration");
  return Uint8Array.from(hex.match(/../g)!, (s) => Number.parseInt(s, 16));
}

export async function sha256(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  return bytesHex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

export function base64(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes));
}

export function unbase64(value: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(value) || value.length % 4 !== 0 || value.length > 8192) throw new PlaneError("invalid_plane_configuration");
  const result = Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
  if (base64(result) !== value) throw new PlaneError("invalid_plane_configuration");
  return result;
}

function join(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const result = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) { result.set(part, offset); offset += part.length; }
  return result;
}

function integer(n: bigint, size: 2 | 4 | 8): Uint8Array<ArrayBuffer> {
  if (n < 0n || n >= (1n << BigInt(size * 8))) throw new PlaneError("plane_integer_exhausted");
  const result = new Uint8Array(size);
  for (let i = size - 1; i >= 0; i--) { result[i] = Number(n & 255n); n >>= 8n; }
  return result;
}

const int64 = (n: string | number) => integer(BigInt(n), 8);
function string(value: string): Uint8Array<ArrayBuffer> {
  const bytes = enc.encode(value);
  if (bytes.length > 2048) throw new PlaneError("plane_body_too_large");
  return join(integer(BigInt(bytes.length), 2), bytes);
}

export async function signFrame(config: HostedAuthConfig, payloadType: string, canonical: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  if (canonical.length > 4096) throw new PlaneError("plane_body_too_large");
  let key;
  try {
    key = await crypto.subtle.importKey("pkcs8", unbase64(config.signingKeyPkcs8), { name: "Ed25519" }, false, ["sign"]);
  } catch { throw new PlaneError("invalid_plane_configuration"); }
  const type = enc.encode(payloadType);
  const pae = join(enc.encode(`DSSEv1 ${type.length} `), type, enc.encode(` ${canonical.length} `), canonical);
  const signature = new Uint8Array(await crypto.subtle.sign("Ed25519", key, pae));
  return join(signature, canonical);
}

/** Preserve u64 integers in old native JSON responses without rounding through Number. */
export function parsePlaneJson(text: string): unknown {
  let out = "";
  let inString = false;
  let escaped = false;
  for (let i = 0; i < text.length;) {
    const ch = text[i]!;
    if (inString) {
      out += ch; i++;
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
    } else if (ch === '"') { inString = true; out += ch; i++; }
    else if (ch === "-" || /[0-9]/.test(ch)) {
      const match = text.slice(i).match(/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/);
      if (!match) fail();
      const token = match[0];
      // The channel has no floating-point values. JSON.parse still validates the rest of the grammar.
      if (!/^(0|[1-9][0-9]*)$/.test(token)) fail();
      out += JSON.stringify(token); i += token.length;
    } else { out += ch; i++; }
  }
  try { return JSON.parse(out); } catch { return fail(); }
}

async function responseJson(response: Response, signal: AbortSignal): Promise<unknown> {
  const length = response.headers.get("content-length");
  if (length !== null && (!/^[0-9]+$/.test(length) || Number(length) > MAX_RESPONSE)) {
    await response.body?.cancel(); fail();
  }
  if (!response.body || !(response.headers.get("content-type") ?? "").toLowerCase().startsWith("application/json")) {
    await response.body?.cancel(); fail();
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let count = 0;
  const abort = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener("abort", abort, { once: true });
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      count += value.length;
      if (count > MAX_RESPONSE) { await reader.cancel(); fail(); }
      chunks.push(value);
    }
    if (signal.aborted) throw new PlaneError("plane_unavailable");
    return parsePlaneJson(new TextDecoder("utf-8", { fatal: true }).decode(join(...chunks)));
  } finally { signal.removeEventListener("abort", abort); reader.releaseLock(); }
}

async function post(config: HostedAuthConfig, route: "query" | "intent", frame: Uint8Array<ArrayBuffer>): Promise<Record<string, unknown>> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const response = await fetch(`${config.forgeOrigin}${config.forgeRoute}/api/v1/plane/${route}`, {
      method: "POST", body: frame,
      headers: { "content-type": route === "query" ? QUERY_TYPE : MESSAGE_TYPE, accept: "application/json", "cache-control": "no-store" },
      redirect: "manual", cache: "no-store", signal: controller.signal,
    });
    const body = await responseJson(response, controller.signal);
    if (!object(body)) fail();
    if (route === "intent" && body.outcome === "terminal_refused") {
      if (response.status !== 409) fail();
      return body; // submitCommand validates this receipt against the exact pending frame.
    }
    if (!response.ok) {
      if (typeof body.refusal_cause === "string" && /^[a-z_]{1,64}$/.test(body.refusal_cause)) throw new PlaneError(body.refusal_cause);
      throw new PlaneError("plane_unavailable");
    }
    return body;
  } catch (error) {
    if (error instanceof PlaneError) throw error;
    throw new PlaneError("plane_unavailable");
  } finally { clearTimeout(timer); }
}

async function query(config: HostedAuthConfig, kind: string, body: Uint8Array, now: number): Promise<Record<string, unknown>> {
  const canonical = join(enc.encode("FGPLQ001"), integer(1n, 4), hexBytes(config.tenantId, 16), hexBytes(config.repositoryId, 16),
    string(config.keyId), int64(now), int64(now + 120), string(kind), integer(BigInt(body.length), 4), body);
  const frame = await signFrame(config, QUERY_TYPE, canonical);
  const expectedDigest = await sha256(frame);
  const value = await post(config, "query", frame);
  if (value.schema !== "frankengit.plane-query.v1" || value.query_kind !== kind || value.query_sha256 !== expectedDigest
      || value.tenant_id !== config.tenantId || value.repository_id !== config.repositoryId
      || typeof value.repository_incarnation_id !== "string" || !/^[0-9a-f]{32}$/.test(value.repository_incarnation_id)
      || typeof value.source_head !== "string" || !value.source_head || !object(value.sender)
      || value.sender.key_id !== config.keyId) fail();
  u64(value.head_generation);
  if (value.sender.high_water !== null) u64(value.sender.high_water, true);
  if (value.sender.last_message_sha256 !== null && (typeof value.sender.last_message_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(value.sender.last_message_sha256))) fail();
  return { ...value, queryIssuedAt: String(now) };
}

export async function lookupAccount(config: HostedAuthConfig, externalId: string, sessionId?: string, now = Math.floor(Date.now() / 1000)): Promise<QueryResult> {
  const body = join(string("github"), int64(u64(externalId, true)), new Uint8Array([sessionId ? 1 : 0]), ...(sessionId ? [int64(u64(sessionId, true))] : []));
  const result = await query(config, "lookup_account_identity", body, now);
  const account = result.account;
  if (account !== null) {
    if (!object(account) || typeof account.principal_id !== "string" || !/^[0-9a-f]{32}$/.test(account.principal_id)
        || !object(account.identity) || account.identity.kind !== "external_numeric_id" || account.identity.provider !== "github"
        || account.identity.external_id !== externalId || typeof account.identity.login !== "string"
        || !["human", "organisation"].includes(String(account.kind))
        || !["active", "read_only", "closing", "deleted"].includes(String(account.lifecycle))
        || typeof account.principal_status !== "string") fail();
    u64(account.account_number, true); u64(account.version, true);
    u64(account.active_sessions); u64(account.session_limit, true);
    if (account.next_session_id !== null) u64(account.next_session_id, true);
    if (account.selected_session !== null) {
      const selected = account.selected_session;
      if (!object(selected) || !sessionId || selected.session_id !== sessionId || typeof selected.revoked !== "boolean") fail();
      u64(selected.issued_at); u64(selected.expires_at, true);
    }
  }
  return result as unknown as QueryResult;
}

export async function resolveOwnOutcome(config: HostedAuthConfig, pending: PendingPlaneCommand, now = Math.floor(Date.now() / 1000)): Promise<QueryResult> {
  if (pending.keyId !== config.keyId) throw new PlaneError("sender_configuration_changed");
  const body = join(hexBytes(pending.actor, 16), int64(u64(pending.sequence, true)), hexBytes(pending.bodySha256, 32), hexBytes(pending.messageSha256, 32));
  const result = await query(config, "resolve_own_outcome", body, now);
  const outcome = result.outcome;
  if (!object(outcome) || !["committed", "refused", "unknown"].includes(String(outcome.status))
      || (outcome.tx_id !== null && typeof outcome.tx_id !== "string")
      || (outcome.refusal_code !== null && typeof outcome.refusal_code !== "string")) fail();
  if (result.repository_incarnation_id !== pending.incarnation) throw new PlaneError("repository_incarnation_changed");
  return result as unknown as QueryResult;
}

export async function prepareSessionCommand(config: HostedAuthConfig, snapshot: QueryResult, externalId: string, sequence: string, kind: PendingPlaneCommand["kind"], sessionId?: string, now = Math.floor(Date.now() / 1000)): Promise<PendingPlaneCommand> {
  const account = snapshot.account;
  if (!account) throw new PlaneError("account_not_provisioned");
  if (BigInt(now) < BigInt(u64(snapshot.queryIssuedAt))) throw new PlaneError("clock_moved_backwards");
  const selectedId = kind === "start_account_session" ? account.next_session_id : sessionId;
  if (!selectedId) throw new PlaneError("session_identifier_exhausted");
  const sessionExpiresAt = String(now + config.sessionSeconds);
  const header = join(hexBytes(account.principal_id, 16), int64(account.account_number), int64(account.version));
  const body = kind === "start_account_session"
    ? join(header, int64(selectedId), new Uint8Array([3]), int64(now), int64(sessionExpiresAt), string("GitHub hosted sign-in"), hexBytes(config.credentialKeyId, 32))
    : join(header, int64(selectedId), string("undelivered hosted sign-in credential"));
  const canonical = join(enc.encode("FGPLN001"), integer(1n, 4), hexBytes(config.tenantId, 16), hexBytes(config.repositoryId, 16), string(config.keyId),
    int64(u64(sequence, true)), int64(now), int64(now + 120), string(kind), integer(BigInt(body.length), 4), body, new Uint8Array([0]));
  const frame = await signFrame(config, MESSAGE_TYPE, canonical);
  return { frame: base64(frame), keyId: config.keyId, sequence, actor: account.principal_id, kind, accountNumber: account.account_number, expectedVersion: account.version,
    sessionId: selectedId, provider: "github", externalId, incarnation: snapshot.repository_incarnation_id,
    issuedAt: String(now), expiresAt: String(now + 120), sessionExpiresAt,
    bodySha256: await sha256(body), messageSha256: await sha256(frame) };
}

/** Bind recovery metadata to the original signed bytes, including the exact account version. */
export async function verifiedPendingFrame(config: HostedAuthConfig, command: PendingPlaneCommand): Promise<Uint8Array<ArrayBuffer>> {
  try {
    const frame = unbase64(command.frame);
    if (frame.length > 4160 || await sha256(frame) !== command.messageSha256 || command.keyId !== config.keyId) throw new Error();
    const cursor = (bytes: Uint8Array) => {
      let offset = 0;
      const raw = (size: number) => {
        if (offset + size > bytes.length) throw new Error();
        const result = bytes.slice(offset, offset + size); offset += size; return result;
      };
      const integer = (size: number) => raw(size).reduce((n, byte) => (n << 8n) | BigInt(byte), 0n);
      return { raw, integer, string: () => new TextDecoder("utf-8", { fatal: true }).decode(raw(Number(integer(2)))), end: () => offset === bytes.length };
    };
    const wire = cursor(frame.slice(64));
    if (new TextDecoder().decode(wire.raw(8)) !== "FGPLN001" || wire.integer(4) !== 1n
        || bytesHex(wire.raw(16)) !== config.tenantId || bytesHex(wire.raw(16)) !== config.repositoryId
        || wire.string() !== command.keyId || wire.integer(8).toString() !== command.sequence
        || wire.integer(8).toString() !== command.issuedAt || wire.integer(8).toString() !== command.expiresAt
        || wire.string() !== command.kind) throw new Error();
    const body = wire.raw(Number(wire.integer(4)));
    if (wire.integer(1) !== 0n || !wire.end() || await sha256(Uint8Array.from(body)) !== command.bodySha256) throw new Error();
    const fields = cursor(body);
    if (bytesHex(fields.raw(16)) !== command.actor || fields.integer(8).toString() !== command.accountNumber
        || fields.integer(8).toString() !== u64(command.expectedVersion, true)
        || fields.integer(8).toString() !== command.sessionId) throw new Error();
    if (command.kind === "start_account_session") {
      if (fields.integer(1) !== 3n || fields.integer(8).toString() !== command.issuedAt
          || fields.integer(8).toString() !== command.sessionExpiresAt || fields.string() !== "GitHub hosted sign-in"
          || bytesHex(fields.raw(32)) !== config.credentialKeyId) throw new Error();
    } else if (command.kind !== "end_account_session" || fields.string() !== "undelivered hosted sign-in credential") throw new Error();
    if (!fields.end()) throw new Error();
    return frame;
  } catch { throw new PlaneError("pending_command_corrupt"); }
}

export async function submitCommand(config: HostedAuthConfig, command: PendingPlaneCommand): Promise<AccountSessionCredential | null> {
  const frame = await verifiedPendingFrame(config, command);
  const result = await post(config, "intent", frame);
  if (result.schema !== "frankengit.plane-channel.v1" || result.key_id !== command.keyId
      || result.sequence !== command.sequence || result.message_sha256 !== command.messageSha256 || result.intent_kind !== command.kind) fail();
  if (result.outcome === "terminal_refused") {
    if (result.refusal_cause !== "terminal_intent_refused" || typeof result.tx_id !== "string"
        || /^frankengit\/ref-txn\/v2\/v[1-9][0-9]{0,4}\.(?:0|[1-9][0-9]{0,4})\/alg:[1-9][0-9]{0,4}\/[0-9a-f]{64}$/.exec(result.tx_id)?.[0] !== result.tx_id
        || typeof result.refusal_code !== "string" || result.refusal_code.length === 0 || result.refusal_code.length > 128
        || /[\x00-\x1f\x7f]/.test(result.refusal_code) || result.credential !== undefined) fail();
    throw new PlaneTerminalRefusal(result.tx_id, result.refusal_code);
  }
  if (result.outcome !== "accepted") fail();
  if (command.kind === "end_account_session") {
    if (result.credential !== undefined && result.credential !== null) fail();
    return null;
  }
  const credential = result.credential;
  if (!object(credential) || credential.kind !== "account_session" || typeof credential.token !== "string" || !/^fg_ses_[0-9a-f]{64}$/.test(credential.token)
      || credential.account_number !== command.accountNumber || credential.principal_id !== command.actor || credential.session_id !== command.sessionId
      || credential.issued_at !== command.issuedAt || credential.expires_at !== command.sessionExpiresAt) fail();
  return credential as unknown as AccountSessionCredential;
}
