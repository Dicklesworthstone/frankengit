import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { HostedSignInBroker } from "./broker.ts";
import type { BrokerStorage, BrokerTransaction } from "./broker.ts";
import { loadAuthConfig } from "./config.ts";
import type { HostedAuthEnvironment } from "./config.ts";
import { bytesHex, sha256, unbase64 } from "./plane.ts";

/** Real disk SQLite models the transactional KV API; these are not live Cloudflare/fg tests. */
class DiskStorage implements BrokerStorage {
  readonly db: DatabaseSync;
  private tail = Promise.resolve();
  constructor(path: string) {
    this.db = new DatabaseSync(path);
    this.db.exec("CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL)");
  }
  async get<T>(key: string): Promise<T | undefined> {
    const row = this.db.prepare("SELECT value FROM kv WHERE key=?").get(key);
    return row ? JSON.parse(row.value as string) as T : undefined;
  }
  async put<T>(key: string, value: T): Promise<void> {
    this.db.prepare("INSERT INTO kv VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(key, JSON.stringify(value));
  }
  async delete(key: string): Promise<boolean> { return Number(this.db.prepare("DELETE FROM kv WHERE key=?").run(key).changes) !== 0; }
  async list<T>({ prefix, limit }: { prefix: string; limit: number }): Promise<Map<string, T>> {
    return new Map(this.db.prepare("SELECT key,value FROM kv WHERE substr(key,1,?)=? ORDER BY key LIMIT ?").all(prefix.length, prefix, limit)
      .map((row) => [row.key as string, JSON.parse(row.value as string) as T]));
  }
  async transaction<T>(body: (transaction: BrokerTransaction) => Promise<T>): Promise<T> {
    const previous = this.tail; let release!: () => void;
    this.tail = new Promise<void>((resolve) => { release = resolve; }); await previous;
    this.db.exec("BEGIN IMMEDIATE");
    try { const result = await body(this); this.db.exec("COMMIT"); return result; }
    catch (error) { this.db.exec("ROLLBACK"); throw error; }
    finally { release(); }
  }
  async getAlarm(): Promise<number | null> { return (await this.get<number>("alarm")) ?? null; }
  async setAlarm(time: number): Promise<void> { await this.put("alarm", time); }
  close(): void { this.db.close(); }
}

const env: HostedAuthEnvironment = {
  AUTH_PUBLIC_ORIGIN: "https://forge.test", FORGE_ORIGIN: "https://native.test", FORGE_ROUTE: `/${"22".repeat(16)}.git`,
  AUTH_TENANT_ID: "11".repeat(16), AUTH_PLANE_KEY_ID: "signin", AUTH_CREDENTIAL_KEY_ID: "33".repeat(32),
  AUTH_PLANE_SIGNING_KEY_PKCS8: Buffer.from(`302e020100300506032b657004220420${"45".repeat(32)}`, "hex").toString("base64"),
  GITHUB_OAUTH_CLIENT_ID: "test-client", GITHUB_OAUTH_CLIENT_SECRET: "test-secret",
};
const config = loadAuthConfig(env);
const principal = "77".repeat(16);
const incarnation = "44".repeat(16);
const token = `fg_ses_${"88".repeat(32)}`;
const providerToken = "provider-test-token-discarded";
const binding = "99".repeat(32);

function decode(frame: Uint8Array) {
  const bytes = Buffer.from(frame.slice(64)); let at = 0;
  const raw = (n: number) => { const value = bytes.subarray(at, at + n); at += n; return value; };
  const u32 = () => raw(4).readUInt32BE();
  const u64 = () => raw(8).readBigUInt64BE().toString();
  const string = () => raw(raw(2).readUInt16BE()).toString();
  const magic = raw(8).toString(); u32(); raw(32); const key = string();
  const sequence = magic === "FGPLN001" ? u64() : null;
  const issued = u64(); const expires = u64(); const kind = string(); const body = raw(u32());
  return { magic, key, sequence, issued, expires, kind, body };
}

function nativeDouble(storage: DiskStorage) {
  let highWater: string | null = null;
  let lastDigest: string | null = null;
  let lastKind: string | null = null;
  let version = 1, nextSession = 1;
  let loseNext = false, skipNext = false, known = true;
  let principalStatus = "active";
  let currentIncarnation = incarnation, recreateOnIssue = false;
  let conflictKind: string | null = null, terminalNext = false;
  const sessions = new Map<string, { session_id: string; issued_at: string; expires_at: string; revoked: boolean }>();
  const outcomes = new Map<string, string>();
  const frames: string[] = [], providerCalls: string[] = [];
  const fetcher = async (url: RequestInfo | URL, init?: RequestInit) => {
    const target = String(url);
    if (target === "https://github.com/login/oauth/access_token") {
      providerCalls.push(target);
      assert.equal(new URLSearchParams(init!.body as URLSearchParams).get("client_secret"), "test-secret");
      assert.match(new URLSearchParams(init!.body as URLSearchParams).get("code_verifier")!, /^[0-9a-f]{64}$/);
      return Response.json({ access_token: providerToken, token_type: "bearer", scope: "user:email" });
    }
    if (target.startsWith("https://api.github.com/")) {
      providerCalls.push(target); assert.equal(new Headers(init!.headers).get("authorization"), `Bearer ${providerToken}`);
      return target.endsWith("/user") ? Response.json({ id: 123, login: "current-login", type: "User" })
        : Response.json([{ email: "test@example.test", verified: true }]);
    }
    assert.equal(init!.redirect, "manual");
    const frame = init!.body as Uint8Array<ArrayBuffer>;
    const message = decode(frame), digest = await sha256(frame);
    if (target.endsWith("/query")) {
      const base = { schema: "frankengit.plane-query.v1", query_kind: message.kind, query_sha256: digest,
        tenant_id: config.tenantId, repository_id: config.repositoryId, repository_incarnation_id: currentIncarnation,
        source_head: "55".repeat(32), head_generation: String(version), sender: { key_id: "signin", high_water: highWater, last_message_sha256: lastDigest, last_intent_kind: lastKind } };
      if (message.kind === "resolve_own_outcome") {
        const originalHash = bytesHex(message.body.subarray(56, 88));
        return Response.json({ ...base, outcome: { status: outcomes.get(originalHash) ?? "unknown", tx_id: outcomes.has(originalHash) ? "tx" : null, refusal_code: null } });
      }
      const selectedAt = 2 + message.body.readUInt16BE(0) + 8;
      const sessionId = message.body[selectedAt] === 1 ? message.body.readBigUInt64BE(selectedAt + 1).toString() : null;
      return Response.json({ ...base, account: known ? { account_number: "1", principal_id: principal, version: String(version), next_session_id: String(nextSession),
        active_sessions: String([...sessions.values()].filter((session) => !session.revoked && BigInt(session.expires_at) > BigInt(message.issued)).length), session_limit: "128",
        kind: "human", lifecycle: "active", principal_status: principalStatus, identity: { kind: "external_numeric_id", provider: "github", external_id: "123", login: "canonical-login" },
        selected_session: sessionId ? sessions.get(sessionId) ?? null : null } : null });
    }
    assert.equal(target, `${config.forgeOrigin}${config.forgeRoute}/api/v1/plane/intent`);
    const saved = await storage.get<{ pending: { frame: string } }>("sender");
    assert.deepEqual(unbase64(saved!.pending.frame), frame, "exact bytes must be durable before dispatch");
    frames.push(digest);
    if (skipNext) { skipNext = false; throw new Error("dropped before delivery"); }
    if (outcomes.has(digest)) return Response.json({ refusal_cause: "replayed" }, { status: 409 });
    assert.ok(BigInt(message.sequence!) > BigInt(highWater ?? "0"));
    assert.equal(message.body.readBigUInt64BE(24).toString(), String(version));
    if (conflictKind === message.kind) {
      conflictKind = null; version++; // Another publisher advances the account before admission.
      return Response.json({ schema: "frankengit.plane-channel.v1", outcome: "refused", refusal_cause: "intent_refused" }, { status: 409 });
    }
    if (terminalNext) {
      terminalNext = false;
      return Response.json({ schema: "frankengit.plane-channel.v1", outcome: "terminal_refused", refusal_cause: "terminal_intent_refused",
        refusal_code: "EvidenceStale", tx_id: `frankengit/ref-txn/v2/v1.0/alg:1/${"aa".repeat(32)}`,
        key_id: "signin", sequence: message.sequence, intent_kind: message.kind, message_sha256: digest }, { status: 409 });
    }
    const sessionId = message.body.readBigUInt64BE(32).toString();
    let credential;
    if (message.kind === "start_account_session") {
      if (recreateOnIssue) { currentIncarnation = "ab".repeat(16); recreateOnIssue = false; }
      const issued = message.body.readBigUInt64BE(41).toString(), expires = message.body.readBigUInt64BE(49).toString();
      sessions.set(sessionId, { session_id: sessionId, issued_at: issued, expires_at: expires, revoked: false }); nextSession++;
      credential = { kind: "account_session", token, account_number: "1", principal_id: principal, session_id: sessionId, issued_at: issued, expires_at: expires };
    } else { assert.equal(message.kind, "end_account_session"); sessions.get(sessionId)!.revoked = true; }
    version++; highWater = message.sequence; lastDigest = digest; lastKind = message.kind; outcomes.set(digest, "committed");
    if (loseNext) { loseNext = false; throw new Error("lost committed response"); }
    return Response.json({ schema: "frankengit.plane-channel.v1", outcome: "accepted", key_id: "signin", sequence: message.sequence,
      message_sha256: digest, intent_kind: message.kind, ...(credential ? { credential } : {}) });
  };
  return { fetcher, frames, sessions, providerCalls, lose() { loseNext = true; }, skip() { skipNext = true; }, unknown() { known = false; },
    principalStatus(value: "active" | "deprovisioned") { principalStatus = value; }, recreateDuringIssue() { recreateOnIssue = true; },
    conflictNext(kind: "start_account_session" | "end_account_session") { conflictKind = kind; }, terminalRefusal() { terminalNext = true; },
    seedSessions(count: number) {
      const now = Math.floor(Date.now() / 1000);
      for (let i = 0; i < count; i++) {
        const id = String(nextSession++);
        sessions.set(id, { session_id: id, issued_at: String(now), expires_at: String(now + 3600), revoked: false });
        version++;
      }
    } };
}

const internal = (path: string, body: unknown) => new Request(`https://broker.internal${path}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
async function start(broker: HostedSignInBroker, ip = "192.0.2.1") {
  const response = await broker.fetch(internal("/start", { clientIp: ip, browserBinding: binding }));
  assert.equal(response.status, 200); return await response.json() as { authorizationUrl: string; state: string };
}
const callback = (broker: HostedSignInBroker, state: string, cookie = binding) => broker.fetch(internal("/callback", { state, browserBinding: cookie, code: "fixture-code" }));

test("single-use state survives disk reopen; invalid binding does not consume the permitted twin", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "fg-signin-")); t.after(() => rmSync(dir, { recursive: true, force: true }));
  let storage = new DiskStorage(join(dir, "state.sqlite")); let broker = new HostedSignInBroker({ storage }, env);
  const native = nativeDouble(storage); t.mock.method(globalThis, "fetch", native.fetcher);
  const flow = await start(broker);
  assert.equal(new URL(flow.authorizationUrl).searchParams.get("code_challenge_method"), "S256");
  assert.equal((await callback(broker, flow.state, "aa".repeat(32))).status, 400); assert.equal(native.providerCalls.length, 0);
  storage.close(); storage = new DiskStorage(join(dir, "state.sqlite"));
  const reopened = nativeDouble(storage); t.mock.method(globalThis, "fetch", reopened.fetcher);
  broker = new HostedSignInBroker({ storage }, env);
  const response = await callback(broker, flow.state); assert.equal(response.status, 200); assert.equal((await response.json()).token, token);
  assert.equal((await callback(broker, flow.state)).status, 400); assert.equal(reopened.sessions.size, 1);
  const rows = storage.db.prepare("SELECT value FROM kv").all().map((r) => r.value).join("");
  for (const secret of [token, providerToken, env.AUTH_PLANE_SIGNING_KEY_PKCS8!, "test-secret"]) assert.equal(rows.includes(secret), false);
  storage.close();
});

test("lost committed credential is reconciled and revoked before the next sign-in", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "fg-signin-")); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const storage = new DiskStorage(join(dir, "state.sqlite")); t.after(() => storage.close());
  let broker = new HostedSignInBroker({ storage }, env);
  const native = nativeDouble(storage); t.mock.method(globalThis, "fetch", native.fetcher);
  const first = await start(broker); native.lose(); assert.equal((await callback(broker, first.state)).status, 503);
  assert.equal(native.sessions.get("1")!.revoked, false); assert.ok((await storage.get<{ pending: unknown }>("sender"))!.pending);
  broker = new HostedSignInBroker({ storage }, env);
  const second = await start(broker); assert.equal((await callback(broker, second.state)).status, 200);
  assert.equal(native.sessions.get("1")!.revoked, true); assert.equal(native.sessions.get("2")!.revoked, false);
  assert.equal(native.frames.length, 3); assert.equal(new Set(native.frames).size, 3);
  assert.equal((await storage.get<{ pending: unknown }>("sender"))!.pending, null);
});

test("an interrupted request resends exact bytes then revokes its undelivered secret", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "fg-signin-")); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const storage = new DiskStorage(join(dir, "state.sqlite")); t.after(() => storage.close());
  const broker = new HostedSignInBroker({ storage }, env);
  const native = nativeDouble(storage); t.mock.method(globalThis, "fetch", native.fetcher);
  const flow = await start(broker); native.skip(); assert.equal((await callback(broker, flow.state)).status, 503);
  await broker.alarm(); assert.equal(native.frames[0], native.frames[1]); assert.equal(native.sessions.get("1")!.revoked, true);
  assert.equal((await storage.get<{ pending: unknown }>("sender"))!.pending, null);
});

test("deprovisioning cannot replace orphan revocation because the principal can reactivate", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "fg-signin-")); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const storage = new DiskStorage(join(dir, "state.sqlite")); t.after(() => storage.close());
  const broker = new HostedSignInBroker({ storage }, env);
  const native = nativeDouble(storage); t.mock.method(globalThis, "fetch", native.fetcher);
  const first = await start(broker); native.lose(); assert.equal((await callback(broker, first.state)).status, 503);
  native.principalStatus("deprovisioned");
  await broker.alarm();
  assert.equal(native.sessions.get("1")!.revoked, true, "canonical revoke is required while deprovisioned");
  assert.equal(native.frames.length, 2);
  assert.equal((await storage.get<{ pending: unknown }>("sender"))!.pending, null);
  const denied = await start(broker); assert.equal((await callback(broker, denied.state)).status, 403);
  native.principalStatus("active");
  const next = await start(broker); assert.equal((await callback(broker, next.state)).status, 200);
  assert.equal(native.sessions.get("1")!.revoked, true, "reactivation must not revive the orphan");
  assert.equal(native.sessions.get("2")!.revoked, false);
});

test("a repository recreation during issuance cannot deliver a credential for another incarnation", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "fg-signin-")); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const storage = new DiskStorage(join(dir, "state.sqlite")); t.after(() => storage.close());
  const broker = new HostedSignInBroker({ storage }, env);
  const native = nativeDouble(storage); t.mock.method(globalThis, "fetch", native.fetcher);
  const flow = await start(broker); native.recreateDuringIssue();
  const response = await callback(broker, flow.state);
  assert.equal(response.status, 503);
  assert.equal((await response.text()).includes(token), false);
  assert.ok((await storage.get<{ pending: unknown }>("sender"))!.pending, "failed delivery retains exact custody");
  await broker.alarm();
  assert.ok((await storage.get<{ pending: unknown }>("sender"))!.pending, "incarnation change cannot clear old custody");
});

test("a canonical version fence releases an obsolete uncommitted start without reusing its sequence", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "fg-signin-")); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const storage = new DiskStorage(join(dir, "state.sqlite")); t.after(() => storage.close());
  const broker = new HostedSignInBroker({ storage }, env);
  const native = nativeDouble(storage); t.mock.method(globalThis, "fetch", native.fetcher);
  const first = await start(broker); native.conflictNext("start_account_session");
  assert.equal((await callback(broker, first.state)).status, 503); assert.equal(native.sessions.size, 0);
  const second = await start(broker, "192.0.2.2"); assert.equal((await callback(broker, second.state)).status, 200);
  assert.equal(native.frames.length, 2); assert.equal(native.sessions.size, 1);
  const sender = (await storage.get<{ pending: unknown; lastSequence: string }>("sender"))!;
  assert.equal(sender.pending, null); assert.equal(sender.lastSequence, "2");
});

test("a full account cannot occupy the shared sender; the last available session is permitted", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "fg-signin-")); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const storage = new DiskStorage(join(dir, "state.sqlite")); t.after(() => storage.close());
  const broker = new HostedSignInBroker({ storage }, env);
  const native = nativeDouble(storage); native.seedSessions(127); t.mock.method(globalThis, "fetch", native.fetcher);
  const allowed = await start(broker); assert.equal((await callback(broker, allowed.state)).status, 200);
  assert.equal(native.sessions.size, 128);
  const full = await start(broker); const refused = await callback(broker, full.state);
  assert.equal(refused.status, 429); assert.equal((await refused.json()).refusal_cause, "session_capacity_exhausted");
  const sender = (await storage.get<{ pending: unknown; lastSequence: string }>("sender"))!;
  assert.equal(sender.pending, null); assert.equal(sender.lastSequence, "1"); assert.equal(native.frames.length, 1);
});

test("an obsolete revoke retains its cleanup duty and retries a fresh exact account version", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "fg-signin-")); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const storage = new DiskStorage(join(dir, "state.sqlite")); t.after(() => storage.close());
  const broker = new HostedSignInBroker({ storage }, env);
  const native = nativeDouble(storage); t.mock.method(globalThis, "fetch", native.fetcher);
  const flow = await start(broker); native.lose(); assert.equal((await callback(broker, flow.state)).status, 503);
  native.conflictNext("end_account_session"); await broker.alarm();
  assert.equal(native.sessions.get("1")!.revoked, false);
  assert.equal((await storage.get<{ pending: { kind: string } }>("sender"))!.pending.kind, "end_account_session");
  await broker.alarm(); assert.equal(native.sessions.get("1")!.revoked, true);
  const sender = (await storage.get<{ pending: unknown; lastSequence: string }>("sender"))!;
  assert.equal(sender.pending, null); assert.equal(sender.lastSequence, "3");
});

test("only an exact terminal refusal permits immediate cleanup after a failed issuance", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "fg-signin-")); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const storage = new DiskStorage(join(dir, "state.sqlite")); t.after(() => storage.close());
  const broker = new HostedSignInBroker({ storage }, env);
  const native = nativeDouble(storage); t.mock.method(globalThis, "fetch", native.fetcher);
  const first = await start(broker); native.terminalRefusal();
  assert.equal((await callback(broker, first.state)).status, 503);
  assert.equal((await storage.get<{ pending: unknown }>("sender"))!.pending, null);
  const second = await start(broker); assert.equal((await callback(broker, second.state)).status, 200);
  assert.equal((await storage.get<{ lastSequence: string }>("sender"))!.lastSequence, "2");
});

test("expired unknown frames retain custody until the credential lifetime ends, never recycle sequence", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "fg-signin-")); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const storage = new DiskStorage(join(dir, "state.sqlite")); t.after(() => storage.close());
  const broker = new HostedSignInBroker({ storage }, env);
  const native = nativeDouble(storage); t.mock.method(globalThis, "fetch", native.fetcher);
  const flow = await start(broker); native.skip(); assert.equal((await callback(broker, flow.state)).status, 503);
  const time = Date.now(); let later = time + 121_000; t.mock.method(Date, "now", () => later);
  await broker.alarm(); assert.ok((await storage.get<{ pending: unknown }>("sender"))!.pending);
  assert.equal(native.frames.length, 1, "expired bytes cannot be retried or presumed uncommitted");
  later = time + 3_601_000; await broker.alarm();
  const sender = (await storage.get<{ pending: unknown; lastSequence: string }>("sender"))!;
  assert.equal(sender.pending, null); assert.equal(sender.lastSequence, "1");
});

test("recovery refuses a journal version that does not match the original signed frame", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "fg-signin-")); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const storage = new DiskStorage(join(dir, "state.sqlite")); t.after(() => storage.close());
  const broker = new HostedSignInBroker({ storage }, env);
  const native = nativeDouble(storage); t.mock.method(globalThis, "fetch", native.fetcher);
  const flow = await start(broker); native.skip(); assert.equal((await callback(broker, flow.state)).status, 503);
  const sender = (await storage.get<{ pending: { expectedVersion: string } }>("sender"))!;
  sender.pending.expectedVersion = "999"; await storage.put("sender", sender);
  await broker.alarm(); assert.ok((await storage.get<{ pending: unknown }>("sender"))!.pending);
  assert.equal(native.frames.length, 1);
});

test("an unprovisioned identity cannot create accounts; per-client start limits have a permitted twin", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "fg-signin-")); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const storage = new DiskStorage(join(dir, "state.sqlite")); t.after(() => storage.close());
  const broker = new HostedSignInBroker({ storage }, env);
  const native = nativeDouble(storage); native.unknown(); t.mock.method(globalThis, "fetch", native.fetcher);
  const flow = await start(broker); const refused = await callback(broker, flow.state);
  assert.equal(refused.status, 403); assert.equal((await refused.json()).refusal_cause, "account_not_provisioned"); assert.equal(native.frames.length, 0);
  for (let i = 1; i < 10; i++) await start(broker);
  assert.equal((await broker.fetch(internal("/start", { clientIp: "192.0.2.1", browserBinding: binding }))).status, 429);
  assert.equal((await broker.fetch(internal("/start", { clientIp: "192.0.2.2", browserBinding: binding }))).status, 200);
});

test("pending configuration is pinned and a new start cannot postpone its recovery alarm", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "fg-signin-")); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const storage = new DiskStorage(join(dir, "state.sqlite")); t.after(() => storage.close());
  const broker = new HostedSignInBroker({ storage }, env);
  const native = nativeDouble(storage); t.mock.method(globalThis, "fetch", native.fetcher);
  const first = await start(broker); native.lose(); assert.equal((await callback(broker, first.state)).status, 503);
  const alarm = await storage.getAlarm(); await start(broker); assert.equal(await storage.getAlarm(), alarm);
  const changed = new HostedSignInBroker({ storage }, { ...env, AUTH_CREDENTIAL_KEY_ID: "aa".repeat(32) });
  assert.equal((await changed.fetch(internal("/start", { clientIp: "192.0.2.2", browserBinding: binding }))).status, 503);
  assert.ok((await storage.get<{ pending: unknown }>("sender"))!.pending);
});
