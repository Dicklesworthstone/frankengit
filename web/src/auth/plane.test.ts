import test from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, verify } from "node:crypto";
import { loadAuthConfig } from "./config.ts";
import { base64, bytesHex, hexBytes, lookupAccount, parsePlaneJson, PlaneTerminalRefusal, prepareSessionCommand, resolveOwnOutcome, sha256, submitCommand, unbase64, verifiedPendingFrame } from "./plane.ts";
import type { QueryResult } from "./plane.ts";

// Deterministic test key only. The independent node:crypto verifier checks WebCrypto's DSSE frame.
const DER = Buffer.from(`302e020100300506032b657004220420${"45".repeat(32)}`, "hex");
const PUBLIC = createPublicKey(createPrivateKey({ key: DER, type: "pkcs8", format: "der" }));
const config = loadAuthConfig({ AUTH_PUBLIC_ORIGIN: "https://forge.test", FORGE_ORIGIN: "https://native.test", FORGE_ROUTE: `/${"22".repeat(16)}.git`,
  AUTH_TENANT_ID: "11".repeat(16), AUTH_PLANE_KEY_ID: "signin", AUTH_PLANE_SIGNING_KEY_PKCS8: DER.toString("base64"),
  AUTH_CREDENTIAL_KEY_ID: "33".repeat(32), GITHUB_OAUTH_CLIENT_ID: "test-client", GITHUB_OAUTH_CLIENT_SECRET: "test-secret" });
const NOW = 1_900_000_000;
const snapshot: QueryResult = {
  queryIssuedAt: String(NOW),
  repository_incarnation_id: "44".repeat(16), source_head: "55".repeat(32), head_generation: "8",
  sender: { key_id: "signin", high_water: "9007199254740993", last_message_sha256: "66".repeat(32), last_intent_kind: "start_account_session" },
  account: { account_number: "9007199254740994", principal_id: "77".repeat(16), version: "9007199254740995", next_session_id: "9007199254740996",
    active_sessions: "1", session_limit: "128",
    kind: "human", lifecycle: "active", principal_status: "active",
    identity: { kind: "external_numeric_id", provider: "github", external_id: "123", login: "renamed-user" }, selected_session: null },
};

function verifyFrame(frame: Uint8Array, type: string): Buffer {
  const canonical = Buffer.from(frame.slice(64));
  const pae = Buffer.concat([Buffer.from(`DSSEv1 ${Buffer.byteLength(type)} ${type} ${canonical.length} `), canonical]);
  assert.equal(verify(null, pae, PUBLIC, frame.slice(0, 64)), true);
  return canonical;
}

function cursor(bytes: Buffer) {
  let at = 0;
  return {
    raw(n: number) { const value = bytes.subarray(at, at + n); at += n; return value; },
    u32() { const value = bytes.readUInt32BE(at); at += 4; return value; },
    u64() { const value = bytes.readBigUInt64BE(at); at += 8; return value.toString(); },
    string() { const n = bytes.readUInt16BE(at); at += 2; const value = bytes.subarray(at, at + n).toString(); at += n; return value; },
    get end() { return at === bytes.length; },
  };
}

test("plane JSON preserves u64 values and rejects noncanonical numeric forms", () => {
  assert.deepEqual(parsePlaneJson('{"sequence":18446744073709551615,"label":"123\\\"456","count":0}'), {
    sequence: "18446744073709551615", label: '123"456', count: "0",
  });
  for (const bad of ['{"n":-1}', '{"n":1e4}', '{"n":1.5}', '{"n":01}', '{"n":1844 garbage}']) {
    assert.throws(() => parsePlaneJson(bad));
  }
});

test("start-session wire uses exact native field widths and single-factor strength", async () => {
  const command = await prepareSessionCommand(config, snapshot, "123", "9007199254740997", "start_account_session", undefined, NOW);
  const frame = unbase64(command.frame);
  const r = cursor(verifyFrame(frame, "application/vnd.frankengit.plane-message.v1"));
  assert.equal(r.raw(8).toString(), "FGPLN001"); assert.equal(r.u32(), 1);
  assert.equal(bytesHex(r.raw(16)), config.tenantId); assert.equal(bytesHex(r.raw(16)), config.repositoryId);
  assert.equal(r.string(), "signin"); assert.equal(r.u64(), command.sequence);
  assert.equal(r.u64(), String(NOW)); assert.equal(r.u64(), String(NOW + 120));
  assert.equal(r.string(), "start_account_session");
  const body = r.raw(r.u32());
  assert.equal(bytesHex(r.raw(1)), "00"); assert.equal(r.end, true);
  assert.equal(command.bodySha256, await sha256(Uint8Array.from(body)));
  assert.equal(command.messageSha256, await sha256(frame));
  assert.equal(command.expectedVersion, snapshot.account!.version);
  assert.deepEqual(await verifiedPendingFrame(config, command), frame);
  await assert.rejects(verifiedPendingFrame(config, { ...command, expectedVersion: "1" }), /pending_command_corrupt/);
  await assert.rejects(prepareSessionCommand(config, snapshot, "123", "9", "start_account_session", undefined, NOW - 1), /clock_moved_backwards/);
  const b = cursor(body);
  assert.equal(bytesHex(b.raw(16)), snapshot.account!.principal_id);
  assert.equal(b.u64(), snapshot.account!.account_number); assert.equal(b.u64(), snapshot.account!.version);
  assert.equal(b.u64(), snapshot.account!.next_session_id); assert.equal(b.raw(1)[0], 3);
  assert.equal(b.u64(), String(NOW)); assert.equal(b.u64(), String(NOW + 3600));
  assert.equal(b.string(), "GitHub hosted sign-in"); assert.equal(bytesHex(b.raw(32)), config.credentialKeyId); assert.equal(b.end, true);
  const changed = Uint8Array.from(frame); changed[changed.length - 2] = changed[changed.length - 2]! ^ 1;
  assert.throws(() => verifyFrame(changed, "application/vnd.frankengit.plane-message.v1"));
});

test("signed identity query has its own domain, no mutation sequence, and exact response binding", async (t) => {
  let mismatch = false;
  t.mock.method(globalThis, "fetch", async (url: RequestInfo | URL, init?: RequestInit) => {
    assert.equal(String(url), `${config.forgeOrigin}${config.forgeRoute}/api/v1/plane/query`);
    assert.equal(init!.redirect, "manual");
    const frame = init!.body as Uint8Array<ArrayBuffer>;
    const r = cursor(verifyFrame(frame, "application/vnd.frankengit.plane-query.v1"));
    assert.equal(r.raw(8).toString(), "FGPLQ001"); assert.equal(r.u32(), 1);
    r.raw(32); assert.equal(r.string(), "signin"); assert.equal(r.u64(), String(NOW)); assert.equal(r.u64(), String(NOW + 120));
    assert.equal(r.string(), "lookup_account_identity");
    const b = cursor(r.raw(r.u32()));
    assert.equal(b.string(), "github"); assert.equal(b.u64(), "123"); assert.equal(b.raw(1)[0], 1); assert.equal(b.u64(), "10"); assert.equal(b.end, true); assert.equal(r.end, true);
    return Response.json({ schema: "frankengit.plane-query.v1", query_kind: "lookup_account_identity", query_sha256: mismatch ? "00".repeat(32) : await sha256(frame),
      tenant_id: config.tenantId, repository_id: config.repositoryId, ...snapshot });
  });
  const value = await lookupAccount(config, "123", "10", NOW);
  assert.equal(value.account!.version, "9007199254740995");
  mismatch = true;
  await assert.rejects(lookupAccount(config, "123", "10", NOW), /invalid_plane_response/);
});

test("outcome recovery is bound to this sender, actor, body and original complete signed frame", async (t) => {
  const command = await prepareSessionCommand(config, snapshot, "123", "9", "start_account_session", undefined, NOW);
  t.mock.method(globalThis, "fetch", async (_url: RequestInfo | URL, init?: RequestInit) => {
    const frame = init!.body as Uint8Array<ArrayBuffer>;
    const r = cursor(verifyFrame(frame, "application/vnd.frankengit.plane-query.v1"));
    r.raw(8); r.u32(); r.raw(32); assert.equal(r.string(), "signin"); r.u64(); r.u64();
    assert.equal(r.string(), "resolve_own_outcome"); const b = cursor(r.raw(r.u32()));
    assert.equal(bytesHex(b.raw(16)), command.actor); assert.equal(b.u64(), "9");
    assert.equal(bytesHex(b.raw(32)), command.bodySha256); assert.equal(bytesHex(b.raw(32)), command.messageSha256); assert.equal(b.end, true);
    return Response.json({ schema: "frankengit.plane-query.v1", query_kind: "resolve_own_outcome", query_sha256: await sha256(frame),
      tenant_id: config.tenantId, repository_id: config.repositoryId, ...snapshot, outcome: { status: "committed", tx_id: "abc", refusal_code: null } });
  });
  assert.equal((await resolveOwnOutcome(config, command, NOW)).outcome!.status, "committed");
  await assert.rejects(resolveOwnOutcome(config, { ...command, keyId: "other-key" }, NOW), /sender_configuration_changed/);
});

test("credential delivery requires the native accepted receipt and exact requested session", async (t) => {
  const command = await prepareSessionCommand(config, snapshot, "123", "9007199254740997", "start_account_session", undefined, NOW);
  let wrong = false;
  t.mock.method(globalThis, "fetch", async (_url: RequestInfo | URL, init?: RequestInit) => {
    assert.equal(base64(init!.body as Uint8Array), command.frame);
    const body = { schema: "frankengit.plane-channel.v1", outcome: "accepted", key_id: "signin", sequence: command.sequence,
      message_sha256: command.messageSha256, intent_kind: command.kind,
      credential: { kind: "account_session", token: `fg_ses_${"88".repeat(32)}`, account_number: command.accountNumber,
        principal_id: wrong ? "99".repeat(16) : command.actor, session_id: command.sessionId, issued_at: command.issuedAt, expires_at: command.sessionExpiresAt } };
    // Native v1 emits numbers. Use raw integer JSON to exercise values beyond JS's Number range.
    const json = JSON.stringify(body).replace(/"(sequence|account_number|session_id|issued_at|expires_at)":"([0-9]+)"/g, '"$1":$2');
    return new Response(json, { headers: { "content-type": "application/json" } });
  });
  assert.equal((await submitCommand(config, command))!.session_id, snapshot.account!.next_session_id);
  wrong = true;
  await assert.rejects(submitCommand(config, command), /invalid_plane_response/);
  await assert.rejects(submitCommand(config, { ...command, frame: base64(hexBytes("00".repeat(64), 64)) }), /pending_command_corrupt/);
});

test("terminal refusal is actionable only with an exact native frame-bound receipt", async (t) => {
  const command = await prepareSessionCommand(config, snapshot, "123", "9", "start_account_session", undefined, NOW);
  let mismatch = false, generic = false;
  t.mock.method(globalThis, "fetch", async () => Response.json(generic
    ? { schema: "frankengit.plane-channel.v1", outcome: "refused", refusal_cause: "intent_refused" }
    : { schema: "frankengit.plane-channel.v1", outcome: "terminal_refused", refusal_cause: "terminal_intent_refused", refusal_code: "EvidenceStale",
      tx_id: `frankengit/ref-txn/v2/v1.0/alg:1/${"aa".repeat(32)}`, key_id: command.keyId, sequence: command.sequence,
      intent_kind: command.kind, message_sha256: mismatch ? "00".repeat(32) : command.messageSha256 }, { status: 409 }));
  await assert.rejects(submitCommand(config, command), (error: unknown) => error instanceof PlaneTerminalRefusal && error.refusalCode === "EvidenceStale");
  mismatch = true;
  await assert.rejects(submitCommand(config, command), (error: unknown) => error instanceof Error && !(error instanceof PlaneTerminalRefusal));
  generic = true;
  await assert.rejects(submitCommand(config, command), (error: unknown) => error instanceof Error && !(error instanceof PlaneTerminalRefusal));
});
