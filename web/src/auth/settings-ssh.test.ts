import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { handleAccountSettings, type AccountSettingsContext } from "./settings.ts";

// Native account API response contracts from smart_http/server/accounts.rs.
// These are HTTP-adapter tests, not live fg or an SSH authentication campaign.
const PUBLIC = "https://forge.test";
const NATIVE = "https://native.test";
const ROUTE = "/tenant/repository.git";
const PRINCIPAL = "22".repeat(16);
const ACCOUNT = "9007199254740993";
const KEY_ID = "9007199254740995";
const SESSION = `fg_ses_${"33".repeat(32)}`;
const TX = `frankengit/ref-txn/v2/v1.0/alg:1/${"66".repeat(32)}`;
// RFC 8032 test public key, encoded in the standard OpenSSH public-key frame.
const KEY = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const WIRE = Buffer.concat([Buffer.from("0000000b7373682d6564323535313900000020", "hex"), Buffer.from(KEY, "hex")]);
const OPENSSH = `ssh-ed25519 ${WIRE.toString("base64")}`;
const FINGERPRINT = `SHA256:${createHash("sha256").update(WIRE).digest("base64").replace(/=+$/, "")}`;
const ADD_KEY = `web-ssh-add-${"77".repeat(16)}`;
const REMOVE_KEY = `web-ssh-remove-${"88".repeat(16)}`;

function account(overrides: Record<string, unknown> = {}) {
  return { schema: "frankengit.account-api.v1", account_number: ACCOUNT, principal_id: PRINCIPAL,
    state: "active", writes_permitted: true, active_sessions: "1", active_ssh_keys: "1",
    identity: { kind: "operator_handle", handle: "developer" }, ...overrides };
}
function key(overrides: Record<string, unknown> = {}) {
  return { key_id: KEY_ID, public_key: KEY, label: "Laptop", active: true, ...overrides };
}
function keys(entries: Record<string, unknown>[] = [key()], overrides: Record<string, unknown> = {}) {
  return { schema: "frankengit.account-api.v1", account_number: ACCOUNT, principal_id: PRINCIPAL,
    ssh_keys: entries, ...overrides };
}
function nativeJson(value: unknown, status = 200) {
  const json = JSON.stringify(value).replace(/"(account_number|key_id|active_sessions|active_ssh_keys)":"(0|[1-9][0-9]*)"/g, '"$1":$2');
  return new Response(json, { status, headers: { "content-type": "application/json" } });
}
interface Call { path: string; method: string; body: Record<string, unknown> | null; init: RequestInit }
function harness(reply?: (call: Call) => Response | Promise<Response>, changes: Partial<AccountSettingsContext> = {}) {
  const calls: Call[] = [];
  const context: AccountSettingsContext = {
    publicOrigin: PUBLIC, nativeOrigin: NATIVE, accountRoute: ROUTE, sessionToken: SESSION,
    now: () => 1_900_000_000,
    fetch: async (input, init = {}) => {
      const url = String(input);
      assert.ok(url.startsWith(`${NATIVE}${ROUTE}/api/v1/account`));
      const headers = new Headers(init.headers);
      assert.equal(headers.get("authorization"), `Bearer ${SESSION}`);
      assert.equal(headers.has("cookie"), false);
      assert.equal(init.redirect, "manual"); assert.equal(init.cache, "no-store");
      const call: Call = { path: url.slice(`${NATIVE}${ROUTE}/api/v1/account`.length), method: init.method ?? "GET",
        body: typeof init.body === "string" ? JSON.parse(init.body) : null, init };
      calls.push(call);
      if (call.method === "POST") assert.equal(headers.get("origin"), PUBLIC);
      return reply ? reply(call) : nativeJson(call.path === "/ssh-keys" ? keys() : account());
    }, ...changes,
  };
  return { context, calls };
}
function get() { return new Request(`${PUBLIC}/account/ssh-keys`); }
function post(path = "/account/ssh-keys", values: Record<string, string> = {}, headers: Record<string, string> = {}) {
  return new Request(`${PUBLIC}${path}`, { method: "POST", headers: {
    origin: PUBLIC, "sec-fetch-site": "same-origin", "content-type": "application/x-www-form-urlencoded", ...headers,
  }, body: new URLSearchParams(path.endsWith("/remove") ? { idempotency_key: REMOVE_KEY, ...values }
    : { idempotency_key: ADD_KEY, label: "Laptop", public_key: `${OPENSSH} developer@laptop`, ...values }) });
}
function added(overrides: Record<string, unknown> = {}) {
  return nativeJson({ schema: "frankengit.account-api.v1", account_number: ACCOUNT, key_id: KEY_ID,
    public_key: KEY, label: "Laptop", tx_id: TX, ...overrides }, 201);
}
function removed(overrides: Record<string, unknown> = {}) {
  return nativeJson({ schema: "frankengit.account-api.v1", account_number: ACCOUNT, key_id: KEY_ID,
    removed: true, tx_id: TX, ...overrides });
}
function assertPrivate(response: Response) {
  for (const header of ["cache-control", "cdn-cache-control", "cloudflare-cdn-cache-control"]) assert.equal(response.headers.get(header), "no-store");
  assert.equal(response.headers.get("referrer-policy"), "no-referrer");
  assert.match(response.headers.get("content-security-policy")!, /script-src 'none'/);
  assert.equal(response.headers.has("set-cookie"), false);
}

test("SSH settings list exact native key IDs, standard fingerprints, and escaped labels", async () => {
  const { calls, context } = harness((call) => nativeJson(call.path === "/ssh-keys"
    ? keys([key({ label: '<img src=x onerror="alert(1)">' }), key({ key_id: "7", public_key: "42".repeat(32), active: false })]) : account()));
  const response = await handleAccountSettings(get(), context);
  assert.equal(response.status, 200); assertPrivate(response);
  const html = await response.text();
  assert.ok(html.includes(FINGERPRINT)); assert.ok(html.includes(OPENSSH));
  assert.ok(html.includes(`/account/ssh-keys/${KEY_ID}/remove`));
  assert.ok(!html.includes('/account/ssh-keys/7/remove'));
  assert.match(html, /&lt;img src=x onerror=&quot;alert\(1\)&quot;&gt;/);
  assert.doesNotMatch(html, /<img|<script/); assert.ok(!html.includes(SESSION));
  assert.ok(html.includes('name="public_key"')); assert.match(html, /private key/i);
  assert.equal(calls.length, 2); assert.ok(calls.every((call) => call.method === "GET"));
});

test("SSH settings reject mismatched or ambiguous native lists before rendering keys", async () => {
  const invalid = [keys([], { account_number: "7" }), keys([], { principal_id: "99".repeat(16) }),
    keys([key(), key()]), keys([key({ active: "true" })]), keys([key({ public_key: `${KEY}\n` })]),
    keys([key({ key_id: "18446744073709551616" })]), keys([key({ public_key: "not-a-key" })]),
    keys([key({ label: "x".repeat(129) })]), keys(Array.from({ length: 4097 }, (_, i) => key({ key_id: String(i + 1) })))];
  for (const list of invalid) {
    const { context } = harness((call) => nativeJson(call.path === "/ssh-keys" ? list : account()));
    const response = await handleAccountSettings(get(), context);
    assert.equal(response.status, 502); assertPrivate(response);
    assert.ok(!(await response.text()).includes(OPENSSH));
  }
});

test("adding an SSH key normalizes the public key and binds its native receipt", async () => {
  for (const publicKey of [`${OPENSSH} user@host\n`, KEY, KEY.toUpperCase()]) {
    const { context, calls } = harness((call) => call.method === "GET" ? nativeJson(account()) : added());
    const response = await handleAccountSettings(post("/account/ssh-keys", { public_key: publicKey }), context);
    assert.equal(response.status, 201); assertPrivate(response);
    const html = await response.text(); assert.ok(html.includes(FINGERPRINT)); assert.match(html, /SSH key added/);
    const writes = calls.filter((call) => call.method === "POST");
    assert.equal(writes.length, 1); assert.equal(writes[0]!.path, "/ssh-keys");
    assert.deepEqual(writes[0]!.body, { label: "Laptop", public_key: KEY, idempotency_key: ADD_KEY });
    assert.ok(!html.includes(SESSION));
  }
});

test("SSH forms refuse private keys, other algorithms, multiple keys, and caller authority before any native call", async () => {
  const invalid: Record<string, string>[] = [{ public_key: "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n-----END OPENSSH PRIVATE KEY-----" },
    { public_key: "ssh-rsa AAAA user@host" }, { public_key: `${OPENSSH}\n${OPENSSH}` },
    { public_key: `ssh-ed25519 ${WIRE.toString("base64")}=` }, { public_key: "ssh-ed25519 AAAA" },
    { public_key: `${OPENSSH} comment\u0000` }, { public_key: "x".repeat(2049) },
    { label: "x".repeat(129) }, { label: "bad\nlabel" }, { label: " " },
    { principal_id: PRINCIPAL }, { account_number: ACCOUNT }, { key_id: KEY_ID },
    { idempotency_key: `${ADD_KEY}\n` }];
  for (const values of invalid) {
    const { context, calls } = harness();
    const response = await handleAccountSettings(post("/account/ssh-keys", values), context);
    assert.equal(response.status, 400, JSON.stringify(values)); assert.equal(calls.length, 0);
    assert.ok(!(await response.text()).includes("-----BEGIN"));
  }
  const { context, calls } = harness();
  const request = post(); const body = `${await request.text()}&public_key=${KEY}`;
  const response = await handleAccountSettings(new Request(request.url, { method: "POST", headers: request.headers, body }), context);
  assert.equal(response.status, 400); assert.equal(calls.length, 0);
});

test("SSH removal preserves full u64 IDs and requires an exact committed receipt", async () => {
  const { context, calls } = harness((call) => call.method === "GET" ? nativeJson(account()) : removed());
  const response = await handleAccountSettings(post(`/account/ssh-keys/${KEY_ID}/remove`), context);
  assert.equal(response.status, 303); assertPrivate(response); assert.equal(response.headers.get("location"), "/account/ssh-keys");
  const writes = calls.filter((call) => call.method === "POST"); assert.equal(writes.length, 1);
  assert.equal(writes[0]!.path, `/ssh-keys/${KEY_ID}/remove`);
  assert.deepEqual(writes[0]!.body, { reason: "removed from hosted account settings", idempotency_key: REMOVE_KEY });
  for (const keyId of ["18446744073709551616", "0", "01", "-1", "1.0"]) {
    const rejected = harness();
    const result = await handleAccountSettings(post(`/account/ssh-keys/${keyId}/remove`), rejected.context);
    assert.ok([400, 404].includes(result.status)); assert.equal(rejected.calls.length, 0);
  }
});

test("read-only and closing accounts retain removal while new SSH keys are refused", async () => {
  for (const state of ["read_only", "closing"]) {
    const fixture = harness((call) => call.method === "POST" ? removed()
      : nativeJson(call.path === "/ssh-keys" ? keys() : account({ state, writes_permitted: false })));
    const listing = await handleAccountSettings(get(), fixture.context);
    assert.equal(listing.status, 200); const html = await listing.text();
    assert.ok(!html.includes('name="public_key"')); assert.ok(html.includes(`/account/ssh-keys/${KEY_ID}/remove`));
    assert.equal((await handleAccountSettings(post(), fixture.context)).status, 403);
    assert.equal(fixture.calls.filter((call) => call.method === "POST").length, 0);
    assert.equal((await handleAccountSettings(post(`/account/ssh-keys/${KEY_ID}/remove`), fixture.context)).status, 303);
  }
});

test("SSH settings require the session and actual same-origin forms", async () => {
  for (const request of [post(undefined, {}, { origin: "https://hostile.test" }),
    post(undefined, {}, { "sec-fetch-site": "cross-site" }), post(undefined, {}, { authorization: `Bearer ${SESSION}` })]) {
    const { context, calls } = harness(); const response = await handleAccountSettings(request, context);
    assert.ok([401, 403].includes(response.status)); assert.equal(calls.length, 0); assertPrivate(response);
  }
  const { context, calls } = harness(undefined, { sessionToken: null });
  assert.equal((await handleAccountSettings(get(), context)).status, 401); assert.equal(calls.length, 0);
});

test("SSH mutation receipt mismatches stay unconfirmed and never retry or echo returned content", async () => {
  for (const override of [{ account_number: "4" }, { public_key: "42".repeat(32) }, { label: "Different key" },
    { tx_id: "unbound" }, { key_id: "0" }, { key_id: "18446744073709551616" }]) {
    const { context, calls } = harness((call) => call.method === "GET" ? nativeJson(account()) : added(override));
    const response = await handleAccountSettings(post(), context); assert.equal(response.status, 503);
    const html = await response.text(); assert.match(html, /can commit even when/); assert.ok(!html.includes(OPENSSH));
    assert.equal(calls.filter((call) => call.method === "POST").length, 1);
  }
  for (const override of [{ account_number: "4" }, { key_id: "5" }, { removed: false }, { tx_id: "unbound" }]) {
    const { context, calls } = harness((call) => call.method === "GET" ? nativeJson(account()) : removed(override));
    const response = await handleAccountSettings(post(`/account/ssh-keys/${KEY_ID}/remove`), context);
    assert.equal(response.status, 503); assert.equal(calls.filter((call) => call.method === "POST").length, 1);
  }
});

test("SSH lost replies and native denial preserve ambiguity and redact upstream details", async () => {
  for (const status of [401, 403, 409, 429, 503]) {
    const { context, calls } = harness((call) => call.method === "GET" ? nativeJson(account())
      : nativeJson({ secret: SESSION, error: "private-account-disclosure" }, status));
    const response = await handleAccountSettings(post(), context); assert.equal(response.status, status);
    const html = await response.text(); assert.ok(!html.includes(SESSION)); assert.ok(!html.includes("private-account-disclosure"));
    assert.equal(calls.filter((call) => call.method === "POST").length, 1);
  }
  const fixture = harness((call) => {
    if (call.method === "GET") return nativeJson(account());
    throw new Error(`lost after possible commit ${SESSION}`);
  });
  const response = await handleAccountSettings(post(), fixture.context); assert.equal(response.status, 503);
  assert.match(await response.text(), /can commit even when/);
  assert.equal(fixture.calls.filter((call) => call.method === "POST").length, 1);
});
