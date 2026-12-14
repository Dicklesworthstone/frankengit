/** Durable OAuth callback custody and the single sender for one pinned plane key. */
import { AuthRefusal, loadAuthConfig } from "./config.ts";
import type { HostedAuthConfig, HostedAuthEnvironment } from "./config.ts";
import { authenticateGithub, githubAuthorizationUrl, githubCodeChallenge } from "./github.ts";
import { bytesHex, lookupAccount, PlaneError, PlaneTerminalRefusal, prepareSessionCommand, resolveOwnOutcome, sha256, submitCommand, u64, verifiedPendingFrame } from "./plane.ts";
import type { AccountSessionCredential, PendingPlaneCommand, QueryResult } from "./plane.ts";

const FLOW_SECONDS = 600;
const MAX_FLOWS = 256;
const MAX_CLIENT_STARTS = 10;
const MAX_BODY_BYTES = 4096;
const MAX_U64 = (1n << 64n) - 1n;
const enc = new TextEncoder();

/** The deployed implementation is Cloudflare's transactional SQLite Durable Object storage. */
export interface BrokerTransaction {
  get<T>(key: string): Promise<T | undefined>;
  put<T>(key: string, value: T): Promise<void>;
  delete(key: string): Promise<boolean>;
  list<T>(options: { prefix: string; limit: number }): Promise<Map<string, T>>;
}
export interface BrokerStorage extends BrokerTransaction {
  transaction<T>(body: (transaction: BrokerTransaction) => Promise<T>): Promise<T>;
  getAlarm(): Promise<number | null>;
  setAlarm(time: number): Promise<void>;
}

interface BrokerState { storage: BrokerStorage }
interface Flow {
  bindingHash: string;
  verifier: string;
  clientHash: string;
  createdAt: number;
  expiresAt: number;
  consumed: boolean;
}
interface Sender {
  format: 1;
  configuration: string;
  incarnation: string | null;
  lastSequence: string;
  pending: PendingPlaneCommand | null;
}

function randomHex(): string { return bytesHex(crypto.getRandomValues(new Uint8Array(32))); }
function nowSeconds(): number { return Math.floor(Date.now() / 1000); }
function errorResponse(error: unknown): Response {
  const code = error instanceof AuthRefusal || error instanceof PlaneError ? error.code : "signin_unavailable";
  const status = error instanceof AuthRefusal ? error.status : 503;
  // Error messages, provider responses, keys, callback codes and credential bodies are never logged.
  return Response.json({ error: "Sign-in could not be completed.", refusal_cause: code }, {
    status, headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" },
  });
}

function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

async function requestBody(request: Request): Promise<Record<string, unknown>> {
  if (!request.body || request.headers.get("content-type") !== "application/json") throw new AuthRefusal("invalid_broker_request", 400);
  const declared = request.headers.get("content-length");
  if (declared !== null && (!/^[0-9]+$/.test(declared) || Number(declared) > MAX_BODY_BYTES)) throw new AuthRefusal("invalid_broker_request", 400);
  const reader = request.body.getReader();
  const parts: Uint8Array[] = [];
  let length = 0;
  try {
    while (true) {
      const next = await reader.read();
      if (next.done) break;
      length += next.value.length;
      if (length > MAX_BODY_BYTES) { await reader.cancel(); throw new AuthRefusal("invalid_broker_request", 400); }
      parts.push(next.value);
    }
  } finally { reader.releaseLock(); }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) { bytes.set(part, offset); offset += part.length; }
  try {
    const value: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    if (!object(value)) throw new Error();
    return value;
  } catch { throw new AuthRefusal("invalid_broker_request", 400); }
}

async function configurationFingerprint(config: HostedAuthConfig): Promise<string> {
  // The key material is hashed locally; neither it nor a GitHub token is ever written to storage.
  return sha256(enc.encode(JSON.stringify([config.publicOrigin, config.forgeOrigin, config.forgeRoute,
    config.tenantId, config.repositoryId, config.keyId, config.credentialKeyId, await sha256(enc.encode(config.signingKeyPkcs8))])));
}

function assertUsable(snapshot: QueryResult): void {
  if (!snapshot.account) throw new AuthRefusal("account_not_provisioned", 403);
  if (snapshot.account.kind !== "human") throw new AuthRefusal("interactive_account_required", 403);
  if (snapshot.account.lifecycle === "deleted" || snapshot.account.principal_status !== "active") throw new AuthRefusal("account_unavailable", 403);
  if (BigInt(snapshot.account.active_sessions) >= BigInt(snapshot.account.session_limit)) throw new AuthRefusal("session_capacity_exhausted", 429);
  if (!snapshot.account.next_session_id) throw new AuthRefusal("session_identifier_exhausted", 409);
}

export class HostedSignInBroker {
  readonly ctx: BrokerState;
  readonly env: HostedAuthEnvironment;
  // This guard serializes network work within a live instance. Persistent exact-byte custody below
  // survives eviction; an in-memory promise or counter is never the only record of a mutation.
  private sending = false;

  constructor(ctx: BrokerState, env: HostedAuthEnvironment) { this.ctx = ctx; this.env = env; }

  private async schedule(time: number): Promise<void> {
    await this.ctx.storage.transaction(async () => {
      // SQLite-backed DO transactions include direct storage operations. Alarm APIs are
      // storage methods, not part of the narrower key/value transaction object.
      const existing = await this.ctx.storage.getAlarm();
      if (existing === null || time < existing) await this.ctx.storage.setAlarm(time);
    });
  }

  async fetch(request: Request): Promise<Response> {
    try {
      const config = loadAuthConfig(this.env);
      if (request.method !== "POST") throw new AuthRefusal("method_not_allowed", 405);
      const path = new URL(request.url).pathname;
      if (!["/start", "/callback"].includes(path)) throw new AuthRefusal("not_found", 404);
      const body = await requestBody(request);
      const result = path === "/start" ? await this.start(config, body) : await this.callback(config, body);
      return Response.json(result, { headers: { "cache-control": "no-store" } });
    } catch (error) { return errorResponse(error); }
  }

  private async sender(config: HostedAuthConfig): Promise<Sender> {
    const fingerprint = await configurationFingerprint(config);
    return this.ctx.storage.transaction(async (tx) => {
      const existing = await tx.get<Sender>("sender");
      if (existing) {
        if (existing.format !== 1 || existing.configuration !== fingerprint) throw new AuthRefusal("sender_configuration_changed", 503);
        return existing;
      }
      const state: Sender = { format: 1, configuration: fingerprint, incarnation: null, lastSequence: "0", pending: null };
      await tx.put("sender", state);
      return state;
    });
  }

  private async start(config: HostedAuthConfig, body: Record<string, unknown>): Promise<{ authorizationUrl: string; state: string }> {
    if (typeof body.clientIp !== "string" || body.clientIp.length < 2 || body.clientIp.length > 64
        || !/^[a-fA-F0-9:.]+$/.test(body.clientIp) || typeof body.browserBinding !== "string" || !/^[0-9a-f]{64}$/.test(body.browserBinding)) {
      throw new AuthRefusal("invalid_broker_request", 400);
    }
    await this.sender(config);
    const state = randomHex();
    const verifier = randomHex(); // 64 unreserved ASCII characters; 256 bits of entropy.
    const bindingHash = await sha256(enc.encode(body.browserBinding));
    const now = nowSeconds();
    // Salt the bounded client bucket so the durable records do not contain raw IP addresses.
    const salt = await this.ctx.storage.transaction(async (tx) => {
      const saved = await tx.get<string>("client-salt");
      if (saved) return saved;
      const created = randomHex(); await tx.put("client-salt", created); return created;
    });
    const clientHash = await sha256(enc.encode(`${salt}:${body.clientIp}`));
    await this.ctx.storage.transaction(async (tx) => {
      const all = await tx.list<Flow>({ prefix: "flow:", limit: MAX_FLOWS + 1 });
      let retained = 0;
      let recent = 0;
      for (const [key, flow] of all) {
        if (flow.expiresAt <= now) await tx.delete(key);
        else { retained++; if (flow.clientHash === clientHash && flow.createdAt > now - 60) recent++; }
      }
      if (recent >= MAX_CLIENT_STARTS || retained >= MAX_FLOWS) throw new AuthRefusal("signin_rate_limited", 429);
      const flow: Flow = { bindingHash, verifier, clientHash, createdAt: now, expiresAt: now + FLOW_SECONDS, consumed: false };
      await tx.put(`flow:${state}`, flow);
    });
    await this.schedule((now + FLOW_SECONDS) * 1000);
    const challenge = await githubCodeChallenge(verifier);
    return { authorizationUrl: githubAuthorizationUrl(config, state, challenge), state };
  }

  private async callback(config: HostedAuthConfig, body: Record<string, unknown>): Promise<AccountSessionCredential> {
    if (typeof body.state !== "string" || !/^[0-9a-f]{64}$/.test(body.state)
        || typeof body.browserBinding !== "string" || !/^[0-9a-f]{64}$/.test(body.browserBinding)
        || typeof body.code !== "string" || !/^[A-Za-z0-9._~-]{1,512}$/.test(body.code)) throw new AuthRefusal("invalid_oauth_callback", 400);
    if (this.sending) throw new AuthRefusal("signin_busy", 409);
    this.sending = true;
    try {
      await this.sender(config);
      const bindingHash = await sha256(enc.encode(body.browserBinding));
      const flowKey = `flow:${body.state}`;
      const flow = await this.ctx.storage.transaction(async (tx) => {
        const saved = await tx.get<Flow>(flowKey);
        if (!saved || saved.consumed || saved.expiresAt <= nowSeconds() || saved.bindingHash !== bindingHash) throw new AuthRefusal("invalid_oauth_state", 400);
        // Single use is committed before provider I/O. A crash cannot replay a provider code.
        await tx.put(flowKey, { ...saved, consumed: true, verifier: "" });
        return saved;
      });
      await this.recoverPending(config);
      const identity = await authenticateGithub(config, { code: body.code, codeVerifier: flow.verifier });
      const snapshot = await lookupAccount(config, identity.externalId);
      assertUsable(snapshot);
      const command = await this.prepare(config, snapshot, identity.externalId, "start_account_session");
      try {
        const credential = await submitCommand(config, command);
        if (!credential || BigInt(credential.expires_at) <= BigInt(nowSeconds())) throw new PlaneError("invalid_plane_response");
        // The v1 start-session intent does not carry an expected incarnation. Bind delivery
        // to the original canonical repository and exact live session after publication, so
        // a repository recreation between lookup and admission cannot expose a new bearer.
        const confirmed = await lookupAccount(config, identity.externalId, command.sessionId);
        const selected = confirmed.account?.selected_session;
        if (confirmed.repository_incarnation_id !== command.incarnation
            || confirmed.account?.account_number !== command.accountNumber
            || confirmed.account.principal_id !== command.actor
            || confirmed.account.lifecycle === "deleted" || confirmed.account.principal_status !== "active"
            || !selected || selected.revoked || selected.issued_at !== command.issuedAt
            || selected.expires_at !== command.sessionExpiresAt) throw new PlaneError("session_publication_changed");
        // Clearing custody precedes emitting the secret. It is never stored or returned to a replayed
        // callback. A lost browser response requires a fresh OAuth flow and expires naturally.
        await this.clearPending(command);
        return credential;
      } catch (error) {
        if (error instanceof PlaneTerminalRefusal) {
          await this.clearPending(command);
          throw error;
        }
        // Keep the exact frame through network failure, cancellation, parse failure, or a lost reply.
        // The next attempt/alarm reconciles and revokes an undelivered committed session.
        await this.schedule(Date.now() + 30_000);
        throw error;
      }
    } finally { this.sending = false; }
  }

  private async prepare(config: HostedAuthConfig, snapshot: QueryResult, externalId: string,
    kind: PendingPlaneCommand["kind"], sessionId?: string, replacing?: PendingPlaneCommand): Promise<PendingPlaneCommand> {
    const state = await this.sender(config);
    if (state.pending && state.pending.messageSha256 !== replacing?.messageSha256) throw new AuthRefusal("plane_outcome_pending", 503);
    if (state.incarnation !== null && state.incarnation !== snapshot.repository_incarnation_id) throw new AuthRefusal("repository_incarnation_changed", 503);
    const local = BigInt(state.lastSequence);
    const canonical = BigInt(snapshot.sender.high_water ?? "0");
    const next = (local > canonical ? local : canonical) + 1n;
    if (next > MAX_U64) throw new AuthRefusal("sender_sequence_exhausted", 503);
    const command = await prepareSessionCommand(config, snapshot, externalId, next.toString(), kind, sessionId);
    if (replacing) command.sessionExpiresAt = replacing.sessionExpiresAt;
    await this.ctx.storage.transaction(async (tx) => {
      const current = await tx.get<Sender>("sender");
      if (!current || current.configuration !== state.configuration || current.lastSequence !== state.lastSequence
          || current.pending?.messageSha256 !== state.pending?.messageSha256) throw new AuthRefusal("sender_state_changed", 503);
      await tx.put<Sender>("sender", { ...current, incarnation: snapshot.repository_incarnation_id, lastSequence: next.toString(), pending: command });
    });
    // Persist both exact bytes and recovery scheduling before the first dispatch.
    await this.schedule(Date.now() + 30_000);
    return command;
  }

  private async clearPending(command: PendingPlaneCommand): Promise<void> {
    await this.ctx.storage.transaction(async (tx) => {
      const state = await tx.get<Sender>("sender");
      if (!state || state.pending?.messageSha256 !== command.messageSha256) throw new AuthRefusal("sender_state_changed", 503);
      await tx.put<Sender>("sender", { ...state, pending: null });
    });
  }

  private async recoverPending(config: HostedAuthConfig): Promise<void> {
    // Bound network work even under repeated version contention or unavailable origins.
    for (let step = 0; step < 3; step++) {
      const pending = (await this.sender(config)).pending;
      if (!pending) return;
      await verifiedPendingFrame(config, pending);
      const result = await resolveOwnOutcome(config, pending);
      let status = result.outcome!.status;
      let snapshot: QueryResult | undefined;
      let obsolete = false;
      if (status === "unknown") {
        snapshot = await lookupAccount(config, pending.externalId, pending.sessionId);
        this.assertPendingAccount(snapshot, pending);
        // Both values come from ONE canonical basis. A coupled commit would advance this
        // sender to at least its sequence. Without that commit, an irreversibly newer account
        // version prevents every late attempt from publishing the original exact version.
        // This is an obsolescence proof, not a fabricated terminal refusal or absence heuristic.
        obsolete = BigInt(snapshot.sender.high_water ?? "0") < BigInt(pending.sequence)
          && BigInt(snapshot.account!.version) > BigInt(u64(pending.expectedVersion, true));
        if (obsolete && pending.kind === "start_account_session") { await this.clearPending(pending); continue; }
      }
      if (status === "unknown" && !obsolete && nowSeconds() < Number(pending.expiresAt)) {
        try {
          // An exact retry can complete an interrupted pre-publication attempt. A resulting secret
          // is deliberately discarded: this is recovery for a different callback, not delivery.
          await submitCommand(config, pending);
          status = "committed";
        } catch (error) {
          if (error instanceof PlaneTerminalRefusal) status = "refused";
          else throw new AuthRefusal("plane_outcome_pending", 503);
        }
      }
      if (status === "unknown" && !obsolete) {
        // The credential's full lifetime ending is independently sufficient: an arbitrarily late
        // publisher cannot resurrect this session. Before then, unknown never means non-commit.
        if (BigInt(pending.sessionExpiresAt) <= BigInt(nowSeconds())) { await this.clearPending(pending); continue; }
        throw new AuthRefusal("plane_outcome_pending", 503);
      }
      if ((status === "refused" && pending.kind === "start_account_session")
          || (status === "committed" && pending.kind === "end_account_session")) {
        await this.clearPending(pending); continue;
      }
      // A start committed without a delivered secret, or a revoke was terminally refused. Resolve
      // that exact immutable session and prepare a fresh version-checked revocation if still live.
      // A retry may have just committed. Re-read after that mutation; otherwise the earlier
      // same-basis snapshot is usable only for the proven-obsolete revocation branch.
      if (!obsolete) snapshot = await lookupAccount(config, pending.externalId, pending.sessionId);
      this.assertPendingAccount(snapshot!, pending);
      const selected = snapshot!.account!.selected_session;
      if (!selected || selected.revoked || BigInt(selected.expires_at) <= BigInt(nowSeconds())
          || snapshot!.account!.lifecycle === "deleted") {
        await this.clearPending(pending); continue;
      }
      // Deprovisioning can be reversed even after incomplete containment. A temporary
      // principal fence must not substitute for revoking this exact orphaned session.
      const revoke = await this.prepare(config, snapshot!, pending.externalId, "end_account_session", pending.sessionId, pending);
      try { await submitCommand(config, revoke); await this.clearPending(revoke); }
      catch (error) {
        if (!(error instanceof PlaneTerminalRefusal)) throw new AuthRefusal("plane_outcome_pending", 503);
        // Retain the cleanup obligation. The next iteration reads fresh state and retries
        // revocation with a later sequence rather than abandoning the live orphan.
      }
    }
    if ((await this.sender(config)).pending) throw new AuthRefusal("plane_outcome_pending", 503);
  }

  private assertPendingAccount(snapshot: QueryResult, pending: PendingPlaneCommand): void {
    if (snapshot.repository_incarnation_id !== pending.incarnation || !snapshot.account
        || snapshot.account.principal_id !== pending.actor || snapshot.account.account_number !== pending.accountNumber) {
      throw new AuthRefusal("pending_account_changed", 503);
    }
  }

  async alarm(): Promise<void> {
    const now = nowSeconds();
    const flows = await this.ctx.storage.list<Flow>({ prefix: "flow:", limit: MAX_FLOWS + 1 });
    let nextFlow = Number.POSITIVE_INFINITY;
    for (const [key, flow] of flows) {
      if (flow.expiresAt <= now) await this.ctx.storage.delete(key);
      else nextFlow = Math.min(nextFlow, flow.expiresAt * 1000);
    }
    if (!this.sending) {
      this.sending = true;
      try { await this.recoverPending(loadAuthConfig(this.env)); }
      catch { /* Custody remains durable; no authority or response is inferred from a failed alarm. */ }
      finally { this.sending = false; }
    }
    const pending = (await this.ctx.storage.get<Sender>("sender"))?.pending;
    const next = Math.min(nextFlow, pending ? Date.now() + 30_000 : Number.POSITIVE_INFINITY);
    if (Number.isFinite(next)) await this.ctx.storage.setAlarm(next);
  }
}
