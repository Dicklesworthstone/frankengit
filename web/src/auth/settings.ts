/** Hosted forms are clients of fg's session-bound account API, never account authority. */
import { AuthRefusal, loadAuthConfig, type HostedAuthEnvironment } from "./config.ts";
import { parsePlaneJson } from "./plane.ts";
import { readSessionCookie } from "./routes.ts";

export interface AccountSettingsContext {
  publicOrigin: string;
  nativeOrigin: string;
  accountRoute: string;
  sessionToken: string | null;
  fetch?: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
  /** Unix seconds; injectable only by the caller, never supplied by a browser form. */
  now?: () => number;
}

const SCHEMA = "frankengit.account-api.v1";
const SESSION = /^fg_ses_[0-9a-f]{64}$/;
const PAT = /^fg_pat_[0-9a-f]{64}$/;
const ID = /^[0-9a-f]{32}$/;
const TX_ID = /^frankengit\/ref-txn\/v2\/v(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\/alg:[1-9][0-9]{0,4}\/[0-9a-f]{64}$/;
const MAX_U64 = (1n << 64n) - 1n;
const MAX_FORM_BYTES = 8192;
const MAX_RESPONSE_BYTES = 1024 * 1024;
const DEFAULT_CLOSE_NOTICE_SECS = 604800n;
const SSH_KEY = /^[0-9a-f]{64}$/;
const SSH_PREFIX = new Uint8Array([0, 0, 0, 11, 115, 115, 104, 45, 101, 100, 50, 53, 53, 49, 57, 0, 0, 0, 32]);
const enc = new TextEncoder();
const SCOPE_OPTIONS = [
  ["read", "Git clone and fetch", true],
  ["receive", "Git push", true],
  ["source-read", "Read source through the API", true],
  ["source-publish", "Publish source through the API", true],
  ["source-history-read", "Read source history", false],
  ["source-candidates", "Prepare source changes", false],
  ["source-branch-create", "Create branches through the API", false],
  ["outcomes-read", "Read your operation outcomes", false],
  ["lfs-read", "Download Git LFS objects", false],
  ["lfs-write", "Upload Git LFS objects", false],
] as const;
const SCOPES = new Set<string>(SCOPE_OPTIONS.map(([scope]) => scope));

class SettingsRefusal extends Error {
  readonly code: string;
  readonly status: number;
  constructor(code: string, status: number) { super(code); this.code = code; this.status = status; }
}

function refuse(code: string, status: number): never { throw new SettingsRefusal(code, status); }
function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function matchesEntire(value: string, pattern: RegExp): boolean { return value.match(pattern)?.[0] === value; }
function decimal(value: unknown, positive = true): string {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]{0,19})$/.test(value) || BigInt(value) > MAX_U64 || BigInt(value).toString() !== value || (positive && value === "0")) refuse("account_response_invalid", 502);
  return value;
}
function textField(value: unknown, maximum: number): string {
  if (typeof value !== "string" || enc.encode(value).length > maximum) refuse("account_response_invalid", 502);
  return value;
}
function escape(value: string): string {
  return value.replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch]!);
}
function randomHex(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function page(title: string, content: string, status = 200, extraHeaders?: Record<string, string>): Response {
  const nonce = randomHex();
  const headers = new Headers({
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    "cdn-cache-control": "no-store",
    "cloudflare-cdn-cache-control": "no-store",
    vary: "Authorization, Cookie",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "content-security-policy": `default-src 'none'; script-src 'none'; style-src 'nonce-${nonce}'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
    ...extraHeaders,
  });
  return new Response(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escape(title)} · frankengit</title><style nonce="${nonce}">
body{font:16px/1.5 system-ui,sans-serif;margin:0;color:#182332;background:#f5f7fa}main{max-width:960px;margin:auto;padding:32px 20px 64px}nav{display:flex;gap:24px;align-items:center;margin-bottom:28px}a{color:#1458b0}h1,h2{line-height:1.2}section,.notice{background:white;border:1px solid #cbd4df;border-radius:8px;padding:20px;margin:20px 0}label{display:block;margin:12px 0}input:not([type=checkbox]):not([type=hidden]),select,textarea{box-sizing:border-box;display:block;max-width:100%;padding:9px;font:inherit;border:1px solid #6b7e95;border-radius:4px}input[type=text],textarea{width:100%}textarea{font:14px/1.5 monospace;overflow-wrap:anywhere}fieldset{border:1px solid #cbd4df;margin:18px 0;padding:12px}button{font:inherit;padding:9px 16px;background:#154c8b;color:white;border:0;border-radius:4px;cursor:pointer}button:disabled{opacity:.5;cursor:default}small,.muted{color:#43566d}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:12px 8px;border-bottom:1px solid #cbd4df;vertical-align:top;overflow-wrap:anywhere}code{overflow-wrap:anywhere}.table-scroll{overflow-x:auto}.scopes{font-size:14px;max-width:260px}.notice{border-left:5px solid #a86600}.inline{display:inline}nav .inline{margin-left:auto}
</style></head><body><main><nav><a href="/">frankengit</a><a href="/account">Account</a><a href="/account/ssh-keys">SSH keys</a><a href="/account/lifecycle">Account status</a><form class="inline" method="post" action="/auth/logout"><button type="submit">Sign out</button></form></nav><h1>${escape(title)}</h1>${content}</main></body></html>`, { status, headers });
}

const SAFE_ERRORS: Record<string, string> = {
  sign_in_required: "Sign in to manage your account, personal access tokens and SSH keys. Your session may have expired or been revoked.",
  csrf_origin_denied: "Submit this form from this site's account page.",
  invalid_account_request: "The form is invalid. Return to your account page and check its label, permissions, expiry, and ref selection.",
  request_too_large: "This form exceeds the allowed size.",
  account_unavailable: "The account server is temporarily unavailable.",
  account_response_invalid: "The account server returned an unusable response.",
  account_operation_unconfirmed: "The account server did not confirm this request. Check your token list and revoke any token you did not save before creating another. A request can commit even when its response is lost.",
  ssh_operation_unconfirmed: "The account server did not confirm this request. Check your SSH key list before retrying. A request can commit even when its response is lost.",
  lifecycle_operation_unconfirmed: "The account server did not confirm this request. Check your account status before retrying. A request can commit even when its response is lost. This page does not retry it automatically.",
  invalid_lifecycle_request: "Check the reason and confirmation on the account status page. Reasons must fit in 256 UTF-8 bytes and contain no control characters. Type CLOSE to confirm a closure request.",
  invalid_ssh_key: "Enter one Ed25519 public key from your .pub file, or its 64-character hexadecimal public key. Never enter a private key.",
  account_operation_refused: "The account server refused this request. Your current account state, permissions, or a concurrent change may prevent it.",
  account_rate_limited: "The account server's current limit prevents this request. Try again later.",
  account_configuration_unavailable: "Account settings are not configured for this deployment.",
  method_not_allowed: "This page does not support that request method.",
  not_found: "This account page does not exist.",
};

function errorPage(error: unknown): Response {
  const refusal = error instanceof SettingsRefusal ? error : error instanceof AuthRefusal && error.status === 401
    ? new SettingsRefusal("sign_in_required", 401) : new SettingsRefusal("account_unavailable", 503);
  const message = SAFE_ERRORS[refusal.code] ?? SAFE_ERRORS.account_unavailable!;
  return page("Account request could not be completed", `<p class="notice">${escape(message)}</p><p><a href="/account/lifecycle">Check your account status</a> · <a href="/account">Check your token list</a> · <a href="/account/ssh-keys">Check your SSH keys</a> · <a href="/signin">Sign in</a></p>`, refusal.status);
}

function validateContext(context: AccountSettingsContext): void {
  try {
    const publicUrl = new URL(context.publicOrigin);
    const nativeUrl = new URL(context.nativeOrigin);
    if (publicUrl.protocol !== "https:" || publicUrl.origin !== context.publicOrigin || publicUrl.username || publicUrl.password || publicUrl.pathname !== "/" || publicUrl.search || publicUrl.hash) throw new Error();
    if (nativeUrl.origin !== context.nativeOrigin || nativeUrl.username || nativeUrl.password || nativeUrl.pathname !== "/" || nativeUrl.search || nativeUrl.hash || (nativeUrl.protocol !== "https:" && !(nativeUrl.protocol === "http:" && ["127.0.0.1", "[::1]"].includes(nativeUrl.hostname)))) throw new Error();
    if (!/^\/[A-Za-z0-9._/-]+$/.test(context.accountRoute) || context.accountRoute.split("/").slice(1).some((part) => !part || part === "." || part === "..")) throw new Error();
  } catch { refuse("account_configuration_unavailable", 503); }
}

/** Both form and response bounds apply while streaming, not after an unbounded text(). */
async function boundedText(body: ReadableStream<Uint8Array> | null, length: string | null, maximum: number, signal: AbortSignal, oversized: () => never): Promise<string> {
  if (length !== null && (!/^[0-9]+$/.test(length) || Number(length) > maximum)) {
    await body?.cancel().catch(() => {}); oversized();
  }
  if (!body) return "";
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  const abort = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener("abort", abort, { once: true });
  if (signal.aborted) abort();
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maximum) oversized();
      chunks.push(value);
    }
    if (signal.aborted) throw new Error("aborted");
    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch (error) {
    await reader.cancel().catch(() => {});
    throw error;
  } finally { signal.removeEventListener("abort", abort); reader.releaseLock(); }
}

async function formFields(request: Request, allowed: Set<string>): Promise<Map<string, string[]>> {
  if (!/^application\/x-www-form-urlencoded(?:\s*;\s*charset=utf-8)?$/i.test(request.headers.get("content-type") ?? "") || request.headers.has("content-encoding")) refuse("invalid_account_request", 400);
  let raw: string;
  try { raw = await boundedText(request.body, request.headers.get("content-length"), MAX_FORM_BYTES, request.signal, () => refuse("request_too_large", 413)); }
  catch (error) { if (error instanceof SettingsRefusal) throw error; refuse("invalid_account_request", 400); }
  const pairs = raw.split("&");
  if (!raw || pairs.length > 64) refuse("invalid_account_request", 400);
  const fields = new Map<string, string[]>();
  for (const pair of pairs) {
    const at = pair.indexOf("=");
    if (at < 0) refuse("invalid_account_request", 400);
    let name: string;
    let value: string;
    try { name = decodeURIComponent(pair.slice(0, at).replace(/\+/g, " ")); value = decodeURIComponent(pair.slice(at + 1).replace(/\+/g, " ")); }
    catch { refuse("invalid_account_request", 400); }
    if (!allowed.has(name)) refuse("invalid_account_request", 400);
    const values = fields.get(name) ?? [];
    values.push(value);
    if (name !== "scope" && values.length > 1) refuse("invalid_account_request", 400);
    fields.set(name, values);
  }
  return fields;
}

function field(fields: Map<string, string[]>, key: string): string {
  const value = fields.get(key)?.[0];
  if (value === undefined) refuse("invalid_account_request", 400);
  return value;
}

function idempotency(fields: Map<string, string[]>, action: "create" | "revoke"): string {
  const value = field(fields, "idempotency_key");
  if (!matchesEntire(value, new RegExp(`^web-pat-${action}-[0-9a-f]{32}$`))) refuse("invalid_account_request", 400);
  return value;
}

function refScope(mode: string, target: string): string {
  if (mode === "all" || mode === "none") {
    if (target) refuse("invalid_account_request", 400);
    return mode;
  }
  if (mode !== "exact" && mode !== "prefix") refuse("invalid_account_request", 400);
  const ref = mode === "prefix" && target.endsWith("/") ? target.slice(0, -1) : target;
  if (!ref.startsWith("refs/") || enc.encode(target).length > 1020 || (mode === "prefix" && !target.endsWith("/")) || /[\x00-\x20\x7f~^:?*\[\\]/.test(ref) || ref.includes("..") || ref.includes("@{") || ref.endsWith(".") || ref.split("/").some((part) => !part || part.startsWith(".") || part.endsWith(".lock"))) refuse("invalid_account_request", 400);
  const hex = Array.from(enc.encode(target), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `${mode}:${hex}`;
}

/** Normalize only public Ed25519 material. Private keys and multi-key input never reach fg. */
function sshPublicKey(raw: string): string {
  if (enc.encode(raw).length > 2048) refuse("invalid_ssh_key", 400);
  const value = raw.trim();
  if (matchesEntire(value, /^[0-9a-fA-F]{64}$/)) return value.toLowerCase();
  if (/[\x00-\x08\x0a-\x1f\x7f]/.test(value)) refuse("invalid_ssh_key", 400);
  const parts = value.match(/^ssh-ed25519[ \t]+([A-Za-z0-9+/]{68})(?:[ \t]+[^\r\n]*)?$/);
  if (!parts || parts[0] !== value) refuse("invalid_ssh_key", 400);
  let wire: string;
  try { wire = atob(parts[1]!); } catch { return refuse("invalid_ssh_key", 400); }
  if (wire.length !== SSH_PREFIX.length + 32 || btoa(wire) !== parts[1]
      || SSH_PREFIX.some((byte, index) => wire.charCodeAt(index) !== byte)) refuse("invalid_ssh_key", 400);
  return Array.from(wire.slice(SSH_PREFIX.length), (byte) => byte.charCodeAt(0).toString(16).padStart(2, "0")).join("");
}

async function sshDisplay(publicKey: string): Promise<{ publicLine: string; fingerprint: string }> {
  const bytes = new Uint8Array(SSH_PREFIX.length + 32);
  bytes.set(SSH_PREFIX);
  for (let index = 0; index < 32; index++) bytes[SSH_PREFIX.length + index] = Number.parseInt(publicKey.slice(index * 2, index * 2 + 2), 16);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return { publicLine: `ssh-ed25519 ${btoa(String.fromCharCode(...bytes))}`,
    fingerprint: `SHA256:${btoa(String.fromCharCode(...digest)).replace(/=+$/, "")}` };
}

function sshIdempotency(fields: Map<string, string[]>, action: "add" | "remove"): string {
  const value = field(fields, "idempotency_key");
  if (!matchesEntire(value, new RegExp(`^web-ssh-${action}-[0-9a-f]{32}$`))) refuse("invalid_account_request", 400);
  return value;
}

async function nativeRequest(context: AccountSettingsContext, request: Request, suffix: string, expectedStatus: number, body?: Record<string, unknown>): Promise<Record<string, unknown>> {
  const controller = new AbortController();
  const abort = () => controller.abort();
  request.signal.addEventListener("abort", abort, { once: true });
  if (request.signal.aborted) abort();
  const timer = setTimeout(abort, 15_000);
  const mutation = body !== undefined;
  try {
    const headers = new Headers({
      authorization: `Bearer ${context.sessionToken}`,
      accept: "application/json",
      "cache-control": "no-store",
      "user-agent": "frankengit-account-settings (+https://github.com/Dicklesworthstone/frankengit)",
    });
    if (mutation) { headers.set("content-type", "application/json"); headers.set("origin", context.publicOrigin); }
    const response = await (context.fetch ?? fetch)(`${context.nativeOrigin}${context.accountRoute}/api/v1/account${suffix}`, {
      method: mutation ? "POST" : "GET", headers,
      body: mutation ? JSON.stringify(body) : undefined,
      redirect: "manual", cache: "no-store", signal: controller.signal,
    });
    if (response.status !== expectedStatus) {
      await response.body?.cancel().catch(() => {});
      if (response.status === 401) refuse("sign_in_required", 401);
      if ([400, 403, 404, 409].includes(response.status)) refuse("account_operation_refused", response.status);
      if (response.status === 429 || response.status === 413) refuse("account_rate_limited", 429);
      refuse(mutation ? "account_operation_unconfirmed" : "account_unavailable", 503);
    }
    if (!/^application\/json(?:\s*;|$)/i.test(response.headers.get("content-type") ?? "")) {
      await response.body?.cancel().catch(() => {}); refuse("account_response_invalid", 502);
    }
    const raw = await boundedText(response.body, response.headers.get("content-length"), MAX_RESPONSE_BYTES, controller.signal, () => refuse("account_response_invalid", 502));
    const value = parsePlaneJson(raw);
    if (!record(value) || value.schema !== SCHEMA) refuse("account_response_invalid", 502);
    return value;
  } catch (error) {
    // A failed or malformed mutation response can follow a canonical commit. It
    // must never cause a second request, claim non-commit, or expose an unbound token.
    if (mutation && (!(error instanceof SettingsRefusal) || error.code === "account_response_invalid")) refuse("account_operation_unconfirmed", 503);
    if (error instanceof SettingsRefusal) throw error;
    refuse("account_unavailable", 503);
  } finally { clearTimeout(timer); request.signal.removeEventListener("abort", abort); }
}

interface Account { number: string; principal: string; state: string; writes: boolean; identity: string; activeSessions: string }
interface Token { number: string; state: string; label: string; scopes: string[]; refScope: string; expires: string | null }
interface SshKey { number: string; publicKey: string; label: string; active: boolean }
interface CloseNotice { requestedBy: string; requestedAt: string; deletionDate: string; noticePeriod: string; priorReadOnly: boolean; reason: string }
type Lifecycle = { kind: "active" }
  | { kind: "read_only"; changedBy: string; changedAt: string; reason: string }
  | { kind: "closing"; notice: CloseNotice }
  | { kind: "deleted"; decidedBy: string; decidedAt: string; deletionDate: string; retentionRoot: string; reason: string };
interface AccountStatus { lifecycle: Lifecycle; repositories: { id: string; route: string }[] }

function accountRecord(body: Record<string, unknown>): Account {
  const number = decimal(body.account_number);
  if (typeof body.principal_id !== "string" || !matchesEntire(body.principal_id, ID) || /^0+$/.test(body.principal_id) || !["active", "read_only", "closing", "deleted"].includes(String(body.state)) || typeof body.writes_permitted !== "boolean" || !record(body.identity)) refuse("account_response_invalid", 502);
  let identity: string;
  const source = body.identity;
  if (source.kind === "external_numeric_id") identity = `${textField(source.provider, 64)}: ${textField(source.login, 256)} (${decimal(source.external_id)})`;
  else if (source.kind === "verified_email") identity = textField(source.email, 512);
  else if (source.kind === "operator_handle") identity = textField(source.handle, 256);
  else refuse("account_response_invalid", 502);
  return { number, principal: body.principal_id, state: String(body.state), writes: body.writes_permitted && body.state === "active", identity,
    activeSessions: decimal(body.active_sessions, false) };
}

function principal(value: unknown): string {
  if (typeof value !== "string" || !matchesEntire(value, ID) || /^0+$/.test(value)) refuse("account_response_invalid", 502);
  return value;
}

function lifecycleReason(value: unknown): string {
  const reason = textField(value, 256);
  if (/[\x00-\x1f\x7f-\x9f]/.test(reason)) refuse("account_response_invalid", 502);
  return reason;
}

function closeNotice(body: Record<string, unknown>, priorReadOnly: boolean): CloseNotice {
  const requestedAt = decimal(body.requested_at);
  const deletionDate = decimal(body.deletion_date);
  const noticePeriod = decimal(body.notice_period_secs);
  if (BigInt(noticePeriod) > 31_536_000n || BigInt(requestedAt) + BigInt(noticePeriod) > BigInt(deletionDate)) refuse("account_response_invalid", 502);
  return { requestedBy: principal(body.requested_by), requestedAt, deletionDate, noticePeriod,
    priorReadOnly, reason: lifecycleReason(body.reason) };
}

/** Lifecycle fields are a single canonical state, not independently optional notices. */
function accountStatus(body: Record<string, unknown>, account: Account): AccountStatus {
  if (body.writes_permitted !== (account.state === "active")) refuse("account_response_invalid", 502);
  const readOnly = body.read_only_notice;
  const closing = body.close_notice;
  const deleted = body.deletion_record;
  let lifecycle: Lifecycle;
  if (account.state === "active" && readOnly === null && closing === null && deleted === null) {
    lifecycle = { kind: "active" };
  } else if (account.state === "read_only" && record(readOnly) && closing === null && deleted === null) {
    lifecycle = { kind: "read_only", changedBy: principal(readOnly.changed_by), changedAt: decimal(readOnly.changed_at), reason: lifecycleReason(readOnly.reason) };
  } else if (account.state === "closing" && readOnly === null && record(closing) && deleted === null && typeof closing.prior_read_only === "boolean") {
    lifecycle = { kind: "closing", notice: closeNotice(closing, closing.prior_read_only) };
  } else if (account.state === "deleted" && readOnly === null && closing === null && record(deleted)) {
    const decidedAt = decimal(deleted.decided_at);
    const deletionDate = decimal(deleted.deletion_date);
    if (BigInt(decidedAt) < BigInt(deletionDate) || typeof deleted.retention_root_sha256 !== "string"
        || !matchesEntire(deleted.retention_root_sha256, /^[0-9a-f]{64}$/) || /^0+$/.test(deleted.retention_root_sha256)) refuse("account_response_invalid", 502);
    lifecycle = { kind: "deleted", decidedBy: principal(deleted.decided_by), decidedAt, deletionDate,
      retentionRoot: deleted.retention_root_sha256, reason: lifecycleReason(deleted.reason) };
  } else return refuse("account_response_invalid", 502);
  if (!Array.isArray(body.owned_repositories) || body.owned_repositories.length > 4096) refuse("account_response_invalid", 502);
  const routes = new Set<string>();
  const repositories = body.owned_repositories.map((entry: unknown) => {
    if (!record(entry)) refuse("account_response_invalid", 502);
    const id = principal(entry.repository_id);
    const route = textField(entry.route, 4096);
    if (!route.startsWith("/") || /[\x00-\x1f\x7f-\x9f]/.test(route) || routes.has(route)) refuse("account_response_invalid", 502);
    routes.add(route);
    return { id, route };
  });
  return { lifecycle, repositories };
}

function lifecycleIdempotency(fields: Map<string, string[]>, cancel: boolean): string {
  const value = field(fields, "idempotency_key");
  if (!matchesEntire(value, new RegExp(`^web-account-${cancel ? "cancel-close" : "close"}-[0-9a-f]{32}$`))) refuse("invalid_lifecycle_request", 400);
  return value;
}

function lifecycleFormReason(fields: Map<string, string[]>): string {
  const raw = field(fields, "reason");
  const reason = raw.trim();
  if (!reason || enc.encode(raw).length > 256 || /[\x00-\x1f\x7f-\x9f]/.test(raw)) refuse("invalid_lifecycle_request", 400);
  return reason;
}

function timestamp(value: string): string {
  const seconds = BigInt(value);
  return seconds > 8_640_000_000_000n ? `Unix seconds ${value}`
    : new Date(Number(seconds) * 1000).toISOString().replace(".000Z", " UTC");
}

function tokenRecords(body: Record<string, unknown>, account: Account): Token[] {
  if (decimal(body.account_number) !== account.number || body.principal_id !== account.principal || !Array.isArray(body.tokens) || body.tokens.length > 4096) refuse("account_response_invalid", 502);
  const numbers = new Set<string>();
  return body.tokens.map((entry: unknown) => {
    if (!record(entry) || !["active", "revoked"].includes(String(entry.state)) || !Array.isArray(entry.scopes) || entry.scopes.length > 36 || entry.scopes.some((scope: unknown) => typeof scope !== "string" || !/^[a-z][a-z-]{0,63}$/.test(scope))) refuse("account_response_invalid", 502);
    const number = decimal(entry.number);
    if (numbers.has(number)) refuse("account_response_invalid", 502);
    numbers.add(number);
    return { number, state: String(entry.state), label: textField(entry.label, 128), scopes: entry.scopes as string[], refScope: textField(entry.ref_scope, 2048), expires: entry.expires_at === null ? null : decimal(entry.expires_at, false) };
  });
}

function sshKeyRecords(body: Record<string, unknown>, account: Account): SshKey[] {
  if (decimal(body.account_number) !== account.number || body.principal_id !== account.principal
      || !Array.isArray(body.ssh_keys) || body.ssh_keys.length > 4096) refuse("account_response_invalid", 502);
  const numbers = new Set<string>();
  return body.ssh_keys.map((entry: unknown) => {
    if (!record(entry) || typeof entry.active !== "boolean" || typeof entry.public_key !== "string"
        || !matchesEntire(entry.public_key, SSH_KEY)) refuse("account_response_invalid", 502);
    const number = decimal(entry.key_id);
    if (numbers.has(number)) refuse("account_response_invalid", 502);
    numbers.add(number);
    return { number, publicKey: entry.public_key, label: textField(entry.label, 128), active: entry.active };
  });
}

function expiry(value: string | null, now: number): string {
  if (value === null) return "No expiry";
  const seconds = BigInt(value);
  if (seconds > 8_640_000_000_000n) return `Unix seconds ${value}`;
  return `${new Date(Number(seconds) * 1000).toISOString().replace(".000Z", " UTC")}${seconds <= BigInt(now) ? " (expired)" : ""}`;
}

function revokeForm(number: string): string {
  return `<form method="post" action="/account/tokens/${escape(number)}/revoke"><input type="hidden" name="idempotency_key" value="web-pat-revoke-${randomHex()}"><button type="submit">Revoke</button></form>`;
}

function createForm(): string {
  const choices = SCOPE_OPTIONS.map(([scope, description, checked]) => `<label><input type="checkbox" name="scope" value="${scope}"${checked ? " checked" : ""}> ${escape(description)} <small>(${scope})</small></label>`).join("");
  return `<section><h2>Create a personal access token</h2><p>Choose only the permissions this client needs. The default includes Git clone, fetch, and push, plus reading and publishing source through the API.</p><form method="post" action="/account/tokens" autocomplete="off"><input type="hidden" name="idempotency_key" value="web-pat-create-${randomHex()}"><label>Token label<input type="text" name="label" maxlength="128" placeholder="Laptop Git client" required></label><label>Expires after<select name="expires_in_days"><option value="1">1 day</option><option value="7">7 days</option><option value="30" selected>30 days</option><option value="90">90 days</option></select></label><fieldset><legend>Permissions</legend>${choices}</fieldset><fieldset><legend>Limit ref writes</legend><label>Allowed refs<select name="ref_mode"><option value="exact" selected>One exact ref</option><option value="prefix">One ref namespace</option><option value="all">All refs</option><option value="none">No ref writes</option></select></label><label>Ref or namespace<input type="text" name="ref_target" value="refs/heads/main" maxlength="1020" spellcheck="false"></label><p class="muted">For one ref, use <code>refs/heads/main</code>. For a namespace, use a trailing slash, such as <code>refs/heads/work/</code>. Clear the ref field when choosing all refs or no ref writes. This ceiling restricts writes; it does not hide other readable refs.</p></fieldset><button type="submit">Create token</button></form></section>`;
}

function removeSshForm(number: string): string {
  return `<form method="post" action="/account/ssh-keys/${escape(number)}/remove"><input type="hidden" name="idempotency_key" value="web-ssh-remove-${randomHex()}"><button type="submit">Remove key</button></form>`;
}

async function sshKeysPage(account: Account, keys: SshKey[]): Promise<Response> {
  const rows: string[] = [];
  // Keep fingerprint work sequential and bounded by the admitted response size.
  for (const key of keys) {
    const display = await sshDisplay(key.publicKey);
    rows.push(`<tr><td><strong>${escape(key.label)}</strong><br><small>Key ${escape(key.number)}</small></td><td><code>${escape(display.fingerprint)}</code><details><summary>Public key</summary><code>${escape(display.publicLine)}</code></details></td><td>${key.active ? "Active" : "Removed"}</td><td>${key.active ? removeSshForm(key.number) : "Removed"}</td></tr>`);
  }
  const add = account.writes
    ? `<section><h2>Add an SSH key</h2><p>Paste one Ed25519 public key from your <code>.pub</code> file. Keep the private key on your device.</p><form method="post" action="/account/ssh-keys" autocomplete="off"><input type="hidden" name="idempotency_key" value="web-ssh-add-${randomHex()}"><label>Key label<input type="text" name="label" maxlength="128" placeholder="Laptop" required></label><label>Public key<textarea name="public_key" rows="3" maxlength="2048" spellcheck="false" autocapitalize="off" required placeholder="ssh-ed25519 AAAA…"></textarea></label><button type="submit">Add key</button></form></section>`
    : '<p class="notice">Your account currently prevents new SSH keys. Existing keys can still be removed.</p>';
  return page("Your SSH keys", `<p>${escape(account.identity)} · Account ${escape(account.number)} · ${escape(account.state)}</p><p>These keys authenticate SSH as your account on a server configured for account keys. Repository permissions and account restrictions still apply. Compare a fingerprint with <code>ssh-keygen -lf ~/.ssh/id_ed25519.pub</code>.</p>${keys.length ? `<div class="table-scroll"><table><thead><tr><th>Label</th><th>Fingerprint</th><th>Status</th><th>Action</th></tr></thead><tbody>${rows.join("")}</tbody></table></div>` : "<p>You have no SSH keys.</p>"}${add}<p><a href="/account">Return to your account</a></p>`);
}

function accountPage(account: Account, tokens: Token[], now: number): Response {
  const rows = tokens.map((token) => `<tr><td><strong>${escape(token.label)}</strong><br><small>Token ${escape(token.number)}</small></td><td>${escape(token.state)}<br><small>${escape(expiry(token.expires, now))}</small></td><td class="scopes">${token.scopes.map(escape).join(", ")}<br><small>Ref writes: <code>${escape(token.refScope || "all")}</code></small></td><td>${token.state === "active" ? revokeForm(token.number) : "Revoked"}</td></tr>`).join("");
  return page("Your account", `<p>${escape(account.identity)} · Account ${escape(account.number)} · ${escape(account.state)}</p><section><h2>Browser sessions</h2><p>Active sessions: ${escape(account.activeSessions)}. Sign out everywhere to end every browser session, including this one. Use the token controls below to revoke personal access tokens.</p><form method="post" action="/auth/logout-all"><button type="submit">Sign out everywhere</button></form></section><section><h2>Personal access tokens</h2><p>Tokens authenticate Git and API clients as your account, within their selected permissions. Existing token secrets cannot be retrieved.</p>${tokens.length ? `<div class="table-scroll"><table><thead><tr><th>Label</th><th>Status and expiry</th><th>Permissions</th><th>Action</th></tr></thead><tbody>${rows}</tbody></table></div>` : "<p>You have no personal access tokens.</p>"}</section>${account.writes ? createForm() : '<p class="notice">Your account currently prevents new tokens. Existing tokens can still be revoked.</p>'}`);
}

function closureDates(notice: CloseNotice): string {
  return `<dl><dt>Requested at</dt><dd>${escape(timestamp(notice.requestedAt))}</dd><dt>Deletion eligibility date</dt><dd>${escape(timestamp(notice.deletionDate))}</dd><dt>Notice period</dt><dd>${escape(notice.noticePeriod)} seconds</dd><dt>Reason</dt><dd>${escape(notice.reason)}</dd></dl>`;
}

function lifecyclePage(account: Account, status: AccountStatus, now: number): Response {
  const state = status.lifecycle;
  let notice: string;
  let action = "";
  if (state.kind === "active") notice = "<p>Your account is active. Account writes are permitted, subject to each repository's permissions.</p>";
  else if (state.kind === "read_only") {
    notice = `<p class="notice">Your account is read-only. Account writes are disabled. Requesting and cancelling closure cannot remove this restriction.</p><dl><dt>Changed at</dt><dd>${escape(timestamp(state.changedAt))}</dd><dt>Changed by</dt><dd><code>${escape(state.changedBy)}</code></dd><dt>Reason</dt><dd>${escape(state.reason)}</dd></dl>`;
  } else if (state.kind === "closing") {
    notice = `<p class="notice">Your account is closing. Account writes are disabled.</p>${closureDates(state.notice)}<p>Requested by <code>${escape(state.notice.requestedBy)}</code>.</p><p>Deletion requires a separate retention decision. Reaching the date above does not itself confirm deletion.</p>`;
    if (BigInt(now) < BigInt(state.notice.deletionDate)) {
      action = `<section><h2>Cancel account closure</h2><p>You can cancel before the deletion eligibility date. The account server checks the deadline when it receives your request.</p><p>${state.notice.priorReadOnly ? "Your account was already read-only. Cancellation restores read-only status; writes stay disabled." : "Cancellation restores active account status, subject to any current restrictions."}</p><form method="post" action="/account/close/cancel"><input type="hidden" name="idempotency_key" value="web-account-cancel-close-${randomHex()}"><label>Reason<input type="text" name="reason" maxlength="256" value="Keep my account" required></label><button type="submit">Cancel account closure</button></form></section>`;
    } else action = '<p class="notice">The cancellation deadline has passed. No deletion is confirmed by this notice; refresh this page to read the current account status.</p>';
  } else {
    notice = `<p class="notice">The account server reports this account deleted. This page cannot restore it.</p><dl><dt>Decision time</dt><dd>${escape(timestamp(state.decidedAt))}</dd><dt>Deletion eligibility date</dt><dd>${escape(timestamp(state.deletionDate))}</dd><dt>Decided by</dt><dd><code>${escape(state.decidedBy)}</code></dd><dt>Retention receipt</dt><dd><code>${escape(state.retentionRoot)}</code></dd><dt>Reason</dt><dd>${escape(state.reason)}</dd></dl>`;
  }
  if (state.kind === "active" || state.kind === "read_only") {
    action = `<section><h2>Close your account</h2><p>Requesting closure disables account writes immediately. The account server records a seven-day notice period and its deletion eligibility date. You can cancel before that date; actual deletion requires a separate retention decision.</p><p>Save the repository data you need before requesting closure. Existing credentials remain subject to current account and repository permissions.</p><form method="post" action="/account/close" autocomplete="off"><input type="hidden" name="idempotency_key" value="web-account-close-${randomHex()}"><label>Reason<input type="text" name="reason" maxlength="256" value="Close my account" required></label><label>Type CLOSE to confirm<input type="text" name="confirmation" pattern="CLOSE" spellcheck="false" required></label><button type="submit">Request account closure</button></form></section>`;
  }
  const repositories = status.repositories.length
    ? `<div class="table-scroll"><table><thead><tr><th>Repository route</th><th>Repository ID</th></tr></thead><tbody>${status.repositories.map((repository) => `<tr><td><code>${escape(repository.route)}</code></td><td><code>${escape(repository.id)}</code></td></tr>`).join("")}</tbody></table></div>`
    : "<p>You do not own any repositories listed by this account server.</p>";
  return page("Account status", `<p>${escape(account.identity)} · Account ${escape(account.number)} · ${escape(account.state)}</p><section><h2>Current account state</h2>${notice}<p><a href="/account/lifecycle">Refresh account status</a></p></section><section><h2>Owned repositories</h2>${repositories}<p class="muted">This inventory lists owned repositories, not every repository you can access. Use a configured clone URL with a personal access token or SSH key; this browser session alone does not authenticate Git.</p></section>${action}`);
}

/** Injectable transport supports contract tests without storing credentials or faking fg authority. */
export async function handleAccountSettings(request: Request, context: AccountSettingsContext): Promise<Response> {
  let mutationStarted = false;
  let sshMutation = false;
  let lifecycleMutation = false;
  try {
    validateContext(context);
    const url = new URL(request.url);
    if (url.origin !== context.publicOrigin) refuse("csrf_origin_denied", 403);
    if (url.search || url.hash) refuse("invalid_account_request", 400);
    const revoke = url.pathname.match(/^\/account\/tokens\/([1-9][0-9]{0,19})\/revoke$/);
    const read = url.pathname === "/account";
    const create = url.pathname === "/account/tokens";
    const sshKeys = url.pathname === "/account/ssh-keys";
    const removeSsh = url.pathname.match(/^\/account\/ssh-keys\/([1-9][0-9]{0,19})\/remove$/);
    const lifecycle = url.pathname === "/account/lifecycle";
    const close = url.pathname === "/account/close";
    const cancelClose = url.pathname === "/account/close/cancel";
    if (!read && !create && !revoke && !sshKeys && !removeSsh && !lifecycle && !close && !cancelClose) refuse("not_found", 404);
    const method = read || lifecycle || (sshKeys && request.method === "GET") ? "GET" : "POST";
    if (request.method !== method) return page("Method not allowed", "<p>Use the account pages to manage your account and credentials.</p>", 405, { allow: sshKeys ? "GET, POST" : method });
    if (request.headers.has("authorization") || context.sessionToken === null || !matchesEntire(context.sessionToken, SESSION)) refuse("sign_in_required", 401);
    const now = context.now?.() ?? Math.floor(Date.now() / 1000);
    if (!Number.isSafeInteger(now) || now <= 0) refuse("account_configuration_unavailable", 503);
    if (lifecycle) {
      const body = await nativeRequest(context, request, "", 200);
      const account = accountRecord(body);
      return lifecyclePage(account, accountStatus(body, account), now);
    }
    if (read) {
      const [accountBody, tokensBody] = await Promise.all([nativeRequest(context, request, "", 200), nativeRequest(context, request, "/tokens", 200)]);
      const account = accountRecord(accountBody);
      return accountPage(account, tokenRecords(tokensBody, account), now);
    }
    if (sshKeys && request.method === "GET") {
      const [accountBody, keysBody] = await Promise.all([nativeRequest(context, request, "", 200), nativeRequest(context, request, "/ssh-keys", 200)]);
      const account = accountRecord(accountBody);
      return await sshKeysPage(account, sshKeyRecords(keysBody, account));
    }
    const fetchSite = request.headers.get("sec-fetch-site");
    if (request.headers.get("origin") !== context.publicOrigin || (fetchSite !== null && fetchSite !== "same-origin")) refuse("csrf_origin_denied", 403);
    if (close || cancelClose) {
      const fields = await formFields(request, new Set(cancelClose ? ["idempotency_key", "reason"] : ["idempotency_key", "reason", "confirmation"]));
      const key = lifecycleIdempotency(fields, cancelClose);
      const reason = lifecycleFormReason(fields);
      if (close && field(fields, "confirmation") !== "CLOSE") refuse("invalid_lifecycle_request", 400);
      const current = await nativeRequest(context, request, "", 200);
      const account = accountRecord(current);
      const state = accountStatus(current, account).lifecycle;
      if (close && state.kind !== "active" && state.kind !== "read_only") refuse("account_operation_refused", 409);
      if (cancelClose && (state.kind !== "closing" || BigInt(now) >= BigInt(state.notice.deletionDate))) refuse("account_operation_refused", 409);
      mutationStarted = true; lifecycleMutation = true;
      const receipt = await nativeRequest(context, request, cancelClose ? "/close/cancel" : "/close", 200,
        { idempotency_key: key, reason });
      if (decimal(receipt.account_number) !== account.number || typeof receipt.tx_id !== "string" || !matchesEntire(receipt.tx_id, TX_ID)) refuse("account_response_invalid", 502);
      if (cancelClose) {
        if (state.kind !== "closing" || receipt.cancelled !== true || receipt.state !== (state.notice.priorReadOnly ? "read_only" : "active")) refuse("account_response_invalid", 502);
        return page("Account closure cancelled", `<p>The account server confirmed cancellation. ${receipt.state === "read_only" ? "Your account remains read-only; writes stay disabled." : "Your account is active."}</p><p><a href="/account/lifecycle">Check your account status</a></p>`, 303, { location: "/account/lifecycle" });
      }
      const notice = closeNotice(receipt, state.kind === "read_only");
      if (receipt.state !== "closing" || notice.requestedBy !== account.principal || notice.reason !== reason
          || BigInt(notice.noticePeriod) !== DEFAULT_CLOSE_NOTICE_SECS
          || BigInt(notice.deletionDate) !== BigInt(notice.requestedAt) + DEFAULT_CLOSE_NOTICE_SECS) refuse("account_response_invalid", 502);
      return page("Account closure requested", `<p>The account server confirmed your closure request. Account writes are disabled.</p>${closureDates(notice)}<p>You can cancel before the deletion eligibility date. Actual deletion requires a separate retention decision.</p><p><a href="/account/lifecycle">Check your account status or cancel closure</a></p>`);
    }
    if (sshKeys) {
      const fields = await formFields(request, new Set(["idempotency_key", "label", "public_key"]));
      const label = field(fields, "label").trim();
      if (!label || enc.encode(label).length > 128 || /[\x00-\x1f\x7f]/.test(label)) refuse("invalid_account_request", 400);
      const publicKey = sshPublicKey(field(fields, "public_key"));
      const body = { label, public_key: publicKey, idempotency_key: sshIdempotency(fields, "add") };
      const account = accountRecord(await nativeRequest(context, request, "", 200));
      if (!account.writes) refuse("account_operation_refused", 403);
      mutationStarted = true; sshMutation = true;
      const added = await nativeRequest(context, request, "/ssh-keys", 201, body);
      if (decimal(added.account_number) !== account.number || added.public_key !== publicKey || added.label !== label
          || typeof added.tx_id !== "string" || !matchesEntire(added.tx_id, TX_ID)) refuse("account_response_invalid", 502);
      const number = decimal(added.key_id);
      const display = await sshDisplay(publicKey);
      return page("SSH key added", `<p>The account server confirmed your SSH key.</p><section><h2>${escape(label)}</h2><p>Key ${escape(number)} · <code>${escape(display.fingerprint)}</code></p><p><code>${escape(display.publicLine)}</code></p>${removeSshForm(number)}</section><p><a href="/account/ssh-keys">Return to your SSH keys</a></p>`, 201);
    }
    if (removeSsh) {
      const number = removeSsh[1]!;
      if (BigInt(number) > MAX_U64) refuse("invalid_account_request", 400);
      const fields = await formFields(request, new Set(["idempotency_key"]));
      const key = sshIdempotency(fields, "remove");
      const account = accountRecord(await nativeRequest(context, request, "", 200));
      mutationStarted = true; sshMutation = true;
      const removed = await nativeRequest(context, request, `/ssh-keys/${number}/remove`, 200,
        { reason: "removed from hosted account settings", idempotency_key: key });
      if (removed.removed !== true || decimal(removed.account_number) !== account.number || decimal(removed.key_id) !== number
          || typeof removed.tx_id !== "string" || !matchesEntire(removed.tx_id, TX_ID)) refuse("account_response_invalid", 502);
      return page("SSH key removed", '<p>The account server confirmed this SSH key is removed.</p><p><a href="/account/ssh-keys">Return to your SSH keys</a></p>', 303, { location: "/account/ssh-keys" });
    }
    if (create) {
      const fields = await formFields(request, new Set(["idempotency_key", "label", "scope", "expires_in_days", "ref_mode", "ref_target"]));
      const label = field(fields, "label").trim();
      const scopes = fields.get("scope") ?? [];
      const days = field(fields, "expires_in_days");
      if (!label || enc.encode(label).length > 128 || /[\x00-\x1f\x7f]/.test(label) || !["1", "7", "30", "90"].includes(days) || scopes.length === 0 || scopes.length > SCOPE_OPTIONS.length || new Set(scopes).size !== scopes.length || scopes.some((scope) => !SCOPES.has(scope))) refuse("invalid_account_request", 400);
      const expires = now + Number(days) * 86400;
      if (!Number.isSafeInteger(expires)) refuse("account_configuration_unavailable", 503);
      const body = { label, scopes: [...scopes].sort(), expires_at: expires, ref_scope: refScope(field(fields, "ref_mode"), field(fields, "ref_target")), idempotency_key: idempotency(fields, "create") };
      const account = accountRecord(await nativeRequest(context, request, "", 200));
      if (!account.writes) refuse("account_operation_refused", 403);
      mutationStarted = true;
      const issued = await nativeRequest(context, request, "/tokens", 201, body);
      if (decimal(issued.account_number) !== account.number || issued.principal_id !== account.principal || typeof issued.token !== "string" || !matchesEntire(issued.token, PAT) || issued.label !== label || !Array.isArray(issued.scopes) || JSON.stringify(issued.scopes) !== JSON.stringify(body.scopes) || typeof issued.tx_id !== "string" || !matchesEntire(issued.tx_id, TX_ID)) refuse("account_response_invalid", 502);
      const number = decimal(issued.number);
      return page("Your new personal access token", `<p class="notice">Copy this token now. This response is its only display; the token list cannot recover it. If you lose it, revoke it and create another.</p><section><h2>${escape(label)}</h2><label for="issued-token">Personal access token</label><textarea id="issued-token" readonly rows="3" autocomplete="off" autocapitalize="off" spellcheck="false">${escape(issued.token)}</textarea><p>Token ${escape(number)} · Expires ${escape(expiry(String(expires), now))}</p><p>Permissions: ${body.scopes.map(escape).join(", ")}</p><p>For Git over HTTPS, use your repository's clone URL. Enter this token when Git asks for a password; keep it out of the URL. Git clone and fetch require <code>read</code>; push requires <code>receive</code> and a matching ref write ceiling.</p>${revokeForm(number)}</section><p><a href="/account">Return to your token list</a></p>`, 201);
    }
    const number = revoke![1]!;
    if (BigInt(number) > MAX_U64) refuse("invalid_account_request", 400);
    const fields = await formFields(request, new Set(["idempotency_key"]));
    const key = idempotency(fields, "revoke");
    const account = accountRecord(await nativeRequest(context, request, "", 200));
    mutationStarted = true;
    const revoked = await nativeRequest(context, request, `/tokens/${number}/revoke`, 200, { reason: "revoked from hosted account settings", idempotency_key: key });
    if (revoked.revoked !== true || decimal(revoked.account_number) !== account.number || decimal(revoked.number) !== number || typeof revoked.tx_id !== "string" || !matchesEntire(revoked.tx_id, TX_ID)) refuse("account_response_invalid", 502);
    return page("Token revoked", '<p>The account server confirmed this token is revoked.</p><p><a href="/account">Return to your token list</a></p>', 303, { location: "/account" });
  } catch (error) {
    if (mutationStarted && (!(error instanceof SettingsRefusal) || error.code === "account_response_invalid"
        || error.code === "account_operation_unconfirmed")) return errorPage(new SettingsRefusal(lifecycleMutation ? "lifecycle_operation_unconfirmed" : sshMutation ? "ssh_operation_unconfirmed" : "account_operation_unconfirmed", 503));
    return errorPage(error);
  }
}

/** Root worker calls this before the generic forge proxy. Unknown paths stay unclaimed. */
export async function settingsRoutes(request: Request, env: HostedAuthEnvironment): Promise<Response | null> {
  const path = new URL(request.url).pathname;
  if (path !== "/account" && !path.startsWith("/account/")) return null;
  try {
    const config = loadAuthConfig(env);
    if (new URL(request.url).origin !== config.publicOrigin) refuse("csrf_origin_denied", 403);
    return handleAccountSettings(request, {
      publicOrigin: config.publicOrigin, nativeOrigin: config.forgeOrigin, accountRoute: config.forgeRoute,
      sessionToken: readSessionCookie(request),
    });
  } catch (error) {
    return errorPage(error instanceof AuthRefusal && error.status !== 401 ? new SettingsRefusal("account_configuration_unavailable", 503) : error);
  }
}
