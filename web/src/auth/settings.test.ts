import test from "node:test";
import assert from "node:assert/strict";
import { handleAccountSettings, settingsRoutes, type AccountSettingsContext } from "./settings.ts";
import { SESSION_COOKIE } from "./routes.ts";
import type { HostedAuthEnvironment } from "./config.ts";

// Recorded native response contract fixtures, transcribed from accounts.rs.
// These tests exercise the hosted HTTP adapter only: they are not live fg,
// OAuth-provider, browser, or stock-Git end-to-end evidence.
const PUBLIC = "https://forge.test";
const NATIVE = "https://native.test";
const ROUTE = "/tenant/repository.git";
const PRINCIPAL = "22".repeat(16);
const ACCOUNT = "9007199254740993";
const TOKEN_NUMBER = "9007199254740995";
const SESSION = `fg_ses_${"33".repeat(32)}`;
const TOKEN = `fg_pat_${"44".repeat(32)}`;
const TOKEN_HASH = "55".repeat(32);
// InternalObjectId::Display delegates to CodecVersion (v1.0) and algorithm (alg:1).
const TX = `frankengit/ref-txn/v2/v1.0/alg:1/${"66".repeat(32)}`;
const NOW = 1_900_000_000;
const CREATE_KEY = `web-pat-create-${"77".repeat(16)}`;
const REVOKE_KEY = `web-pat-revoke-${"88".repeat(16)}`;

function account(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema: "frankengit.account-api.v1", account_number: ACCOUNT, principal_id: PRINCIPAL,
    kind: "human", state: "active", writes_permitted: true,
    read_only_notice: null, close_notice: null, deletion_record: null,
    identity: { kind: "external_numeric_id", provider: "github", external_id: "12345", login: "developer" },
    owned_repositories: [{ repository_id: "11".repeat(16), route: ROUTE }],
    active_sessions: "1", active_tokens: "1", active_ssh_keys: "0", ...overrides,
  };
}

function token(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return { number: TOKEN_NUMBER, version: "1", state: "active", scopes: ["read", "receive"],
    ref_scope: "exact:726566732f68656164732f6d61696e", expires_at: String(NOW + 3600),
    label: "Laptop", ...overrides };
}

function tokenList(entries: Record<string, unknown>[] = [token()], overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return { schema: "frankengit.account-api.v1", account_number: ACCOUNT, principal_id: PRINCIPAL, tokens: entries, ...overrides };
}

function nativeJson(value: unknown, status = 200): Response {
  // Native v1 writes u64 fields as JSON numbers. Preserve their exact decimal
  // bytes here so the test would catch Number.parse/JSON.parse rounding.
  const json = JSON.stringify(value).replace(/"(account_number|external_id|number|version|expires_at|active_sessions|active_tokens|active_ssh_keys)":"(0|[1-9][0-9]*)"/g, '"$1":$2');
  return new Response(json, { status, headers: { "content-type": "application/json; charset=utf-8" } });
}

interface Call { url: string; method: string; headers: Headers; init: RequestInit; body: Record<string, unknown> | null }
function harness(reply?: (call: Call) => Response | Promise<Response>, overrides: Partial<AccountSettingsContext> = {}) {
  const calls: Call[] = [];
  const context: AccountSettingsContext = {
    publicOrigin: PUBLIC, nativeOrigin: NATIVE, accountRoute: ROUTE, sessionToken: SESSION, now: () => NOW,
    fetch: async (input, init = {}) => {
      const call: Call = { url: String(input), method: init.method ?? "GET", headers: new Headers(init.headers), init,
        body: typeof init.body === "string" ? JSON.parse(init.body) as Record<string, unknown> : null };
      calls.push(call);
      assert.equal(call.headers.get("authorization"), `Bearer ${SESSION}`);
      assert.equal(call.headers.has("cookie"), false);
      assert.equal(call.headers.has("x-provider-token"), false);
      assert.equal(init.redirect, "manual");
      assert.equal(init.cache, "no-store");
      assert.equal(call.headers.get("cache-control"), "no-store");
      assert.ok(call.url.startsWith(`${NATIVE}${ROUTE}/api/v1/account`));
      if (call.method === "POST") assert.equal(call.headers.get("origin"), PUBLIC);
      if (reply) return reply(call);
      if (call.url.endsWith("/tokens")) return nativeJson(tokenList());
      return nativeJson(account());
    },
    ...overrides,
  };
  return { calls, context };
}

function createForm(overrides: Record<string, string | string[]> = {}): string {
  const values = { idempotency_key: CREATE_KEY, label: "Laptop", scope: ["read", "receive", "source-read", "source-publish"],
    expires_in_days: "30", ref_mode: "exact", ref_target: "refs/heads/main", ...overrides };
  const form = new URLSearchParams();
  for (const [key, value] of Object.entries(values)) for (const item of Array.isArray(value) ? value : [value]) form.append(key, item);
  return form.toString();
}

function post(path: string, body: string, overrides: Record<string, string | null> = {}): Request {
  const headers = new Headers({ origin: PUBLIC, "sec-fetch-site": "same-origin", "content-type": "application/x-www-form-urlencoded",
    cookie: `${SESSION_COOKIE}=${SESSION}; unrelated=never-forward`, "x-provider-token": "never-forward" });
  for (const [name, value] of Object.entries(overrides)) {
    if (value === null) headers.delete(name); else headers.set(name, value);
  }
  return new Request(`${PUBLIC}${path}`, { method: "POST", body, headers });
}

function issued(body: Record<string, unknown>, overrides: Record<string, unknown> = {}): Response {
  return nativeJson({ schema: "frankengit.account-api.v1", account_number: ACCOUNT, principal_id: PRINCIPAL,
    number: TOKEN_NUMBER, token: TOKEN, token_sha256: TOKEN_HASH, scopes: body.scopes, label: body.label, tx_id: TX, ...overrides }, 201);
}

function assertPrivate(response: Response): void {
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal(response.headers.get("cdn-cache-control"), "no-store");
  assert.equal(response.headers.get("cloudflare-cdn-cache-control"), "no-store");
  assert.equal(response.headers.get("referrer-policy"), "no-referrer");
  assert.equal(response.headers.get("x-content-type-options"), "nosniff");
  assert.match(response.headers.get("vary")!, /Cookie/);
  assert.match(response.headers.get("content-security-policy")!, /script-src 'none'/);
  assert.match(response.headers.get("content-security-policy")!, /frame-ancestors 'none'/);
  assert.doesNotMatch(response.headers.get("content-security-policy")!, /unsafe-inline/);
  assert.equal(response.headers.has("set-cookie"), false);
}

test("recorded account contract: list is escaped, session-only, and offers usable Git defaults", async () => {
  const { calls, context } = harness((call) => call.url.endsWith("/tokens")
    ? nativeJson(tokenList([token({ label: '<img src=x onerror="alert(1)">', token: TOKEN, token_sha256: TOKEN_HASH })]))
    : nativeJson(account({ identity: { kind: "external_numeric_id", provider: "github", external_id: "12345", login: "<script>bad</script>" } })));
  const response = await handleAccountSettings(new Request(`${PUBLIC}/account`, { headers: { cookie: "unrelated=do-not-forward" } }), context);
  assert.equal(response.status, 200); assertPrivate(response);
  const html = await response.text();
  assert.match(html, /&lt;img src=x onerror=&quot;alert\(1\)&quot;&gt;/);
  assert.match(html, /&lt;script&gt;bad&lt;\/script&gt;/);
  assert.doesNotMatch(html, /<script>|<img/);
  assert.ok(html.includes(`/account/tokens/${TOKEN_NUMBER}/revoke`));
  assert.ok(html.includes(`Account ${ACCOUNT}`));
  assert.ok(html.includes('Active sessions: 1.'));
  assert.ok(html.includes('method="post" action="/auth/logout-all"'));
  assert.ok(html.includes('including this one'));
  for (const scope of ["read", "receive", "source-read", "source-publish"]) assert.ok(html.includes(`name="scope" value="${scope}" checked`));
  assert.doesNotMatch(html, /value="protection-write"/);
  assert.ok(!html.includes(TOKEN)); assert.ok(!html.includes(TOKEN_HASH)); assert.ok(!html.includes(SESSION));
  assert.equal(calls.length, 2); assert.ok(calls.every((call) => call.method === "GET"));
});

test("recorded account contract: creation binds receipt and reveals only its returned PAT", async () => {
  const { calls, context } = harness((call) => call.method === "GET" ? nativeJson(account()) : issued(call.body!));
  const response = await handleAccountSettings(post("/account/tokens", createForm()), context);
  assert.equal(response.status, 201); assertPrivate(response);
  const html = await response.text();
  assert.equal(html.split(TOKEN).length - 1, 1);
  assert.ok(!html.includes(TOKEN_HASH)); assert.ok(!html.includes(SESSION));
  assert.match(html, /Copy this token now/);
  assert.match(html, /keep it out of the URL/);
  assert.equal(response.headers.has("location"), false);
  const mutation = calls.find((call) => call.method === "POST")!;
  assert.equal(calls.filter((call) => call.method === "POST").length, 1);
  assert.deepEqual(mutation.body, {
    label: "Laptop", scopes: ["read", "receive", "source-publish", "source-read"],
    expires_at: NOW + 30 * 86400, ref_scope: "exact:726566732f68656164732f6d61696e", idempotency_key: CREATE_KEY,
  });
  assert.equal(mutation.headers.has("idempotency-key"), false);
  assert.equal(Object.hasOwn(mutation.body!, "principal_id"), false);
  assert.equal(Object.hasOwn(mutation.body!, "account_number"), false);
  assert.equal(Object.hasOwn(mutation.body!, "number"), false);
});

test("recorded account contract: revocation preserves full u64 and requires native confirmation", async () => {
  const { calls, context } = harness((call) => call.method === "GET" ? nativeJson(account())
    : nativeJson({ schema: "frankengit.account-api.v1", account_number: ACCOUNT, number: TOKEN_NUMBER, revoked: true, tx_id: TX }));
  const response = await handleAccountSettings(post(`/account/tokens/${TOKEN_NUMBER}/revoke`, `idempotency_key=${REVOKE_KEY}`), context);
  assert.equal(response.status, 303); assert.equal(response.headers.get("location"), "/account"); assertPrivate(response);
  const mutation = calls.find((call) => call.method === "POST")!;
  assert.equal(mutation.url, `${NATIVE}${ROUTE}/api/v1/account/tokens/${TOKEN_NUMBER}/revoke`);
  assert.deepEqual(mutation.body, { reason: "revoked from hosted account settings", idempotency_key: REVOKE_KEY });
  assert.ok(!(await response.text()).includes(TOKEN));
});

test("account routes fail before transport for missing credentials, ambient auth, or wrong origin", async () => {
  for (const sessionToken of [null, "", TOKEN, SESSION.toUpperCase(), `${SESSION}; other=x`, `${SESSION}\n`]) {
    const { context, calls } = harness(undefined, { sessionToken });
    const response = await handleAccountSettings(new Request(`${PUBLIC}/account`), context);
    assert.equal(response.status, 401); assert.equal(calls.length, 0); assertPrivate(response);
  }
  for (const request of [
    new Request(`${PUBLIC}/account`, { headers: { authorization: `Bearer ${TOKEN}` } }),
    new Request("https://other.test/account"),
  ]) {
    const { context, calls } = harness();
    const response = await handleAccountSettings(request, context);
    assert.ok([401, 403].includes(response.status)); assert.equal(calls.length, 0);
  }
});

test("account form CSRF uses actual exact Origin and rejects contradictory Fetch-Site", async () => {
  const badHeaders: Array<Record<string, string | null>> = [
    { origin: null }, { origin: "null" }, { origin: "https://other.test" }, { origin: `${PUBLIC}/` },
    { "sec-fetch-site": "cross-site" }, { "sec-fetch-site": "same-site" }, { "sec-fetch-site": "none" }, { "sec-fetch-site": "bogus" },
  ];
  for (const headers of badHeaders) {
    const { context, calls } = harness();
    const response = await handleAccountSettings(post("/account/tokens", createForm(), headers), context);
    assert.equal(response.status, 403); assert.equal(calls.length, 0); assertPrivate(response);
  }
  const { context } = harness((call) => call.method === "GET" ? nativeJson(account()) : issued(call.body!));
  assert.equal((await handleAccountSettings(post("/account/tokens", createForm(), { "sec-fetch-site": null }), context)).status, 201);
});

test("account forms reject injected authority, broadened scopes, duplicate fields, and malformed refs", async () => {
  const invalid = [
    createForm({ principal_id: PRINCIPAL }), createForm({ account_number: "1" }), createForm({ number: "1" }),
    createForm({ scope: [] }), createForm({ scope: ["read", "read"] }), createForm({ scope: ["protection-write"] }),
    createForm({ scope: ["receive,read"] }), createForm({ expires_in_days: "0" }), createForm({ expires_in_days: "365" }),
    createForm({ label: " " }), createForm({ label: "é".repeat(65) }), createForm({ label: "bad\nlabel" }),
    createForm({ ref_target: "HEAD" }), createForm({ ref_target: "refs/heads/../other" }),
    createForm({ ref_target: "refs/heads/*.tmp" }), createForm({ ref_target: "refs/heads/name.lock" }),
    createForm({ ref_mode: "prefix", ref_target: "refs/heads/work" }), createForm({ ref_mode: "all", ref_target: "not-cleared" }),
    createForm({ idempotency_key: "anything" }), createForm({ idempotency_key: `${CREATE_KEY}\n` }), `${createForm()}&label=twice`, `${createForm()}&unknown=1`,
    createForm().replace("label=Laptop", "label=%FF"), createForm().replace("label=Laptop", "label=%"),
  ];
  for (const body of invalid) {
    const { context, calls } = harness();
    const response = await handleAccountSettings(post("/account/tokens", body), context);
    assert.equal(response.status, 400, body); assert.equal(calls.length, 0, body);
  }
  const { context, calls } = harness();
  assert.equal((await handleAccountSettings(post("/account/tokens", createForm({ label: "x".repeat(9000) })), context)).status, 413);
  assert.equal(calls.length, 0);
  for (const contentType of ["application/json", "multipart/form-data; boundary=a", "text/plain"]) {
    assert.equal((await handleAccountSettings(post("/account/tokens", createForm(), { "content-type": contentType }), context)).status, 400);
  }
  assert.equal(calls.length, 0);
});

test("recorded account contract: prefix/all/none selectors are explicit and canonical", async () => {
  for (const [mode, target, expected] of [
    ["prefix", "refs/heads/work/", "prefix:726566732f68656164732f776f726b2f"],
    ["all", "", "all"], ["none", "", "none"],
  ]) {
    const { context, calls } = harness((call) => call.method === "GET" ? nativeJson(account()) : issued(call.body!));
    const response = await handleAccountSettings(post("/account/tokens", createForm({ ref_mode: mode!, ref_target: target! })), context);
    assert.equal(response.status, 201);
    assert.equal(calls.find((call) => call.method === "POST")!.body!.ref_scope, expected);
  }
});

test("recorded account contract: nonactive lifecycle blocks minting but retains revocation", async () => {
  for (const state of ["read_only", "closing"]) {
    const { context, calls } = harness((call) => call.url.endsWith("/tokens") && call.method === "GET"
      ? nativeJson(tokenList())
      : call.method === "GET" ? nativeJson(account({ state, writes_permitted: false }))
      : nativeJson({ schema: "frankengit.account-api.v1", account_number: ACCOUNT, number: TOKEN_NUMBER, revoked: true, tx_id: TX }));
    const page = await handleAccountSettings(new Request(`${PUBLIC}/account`), context);
    assert.equal(page.status, 200);
    const html = await page.text();
    assert.match(html, /prevents new tokens/);
    assert.ok(!html.includes('action="/account/tokens"'));
    assert.ok(html.includes(`action="/account/tokens/${TOKEN_NUMBER}/revoke"`));
    assert.equal((await handleAccountSettings(post("/account/tokens", createForm()), context)).status, 403);
    assert.equal(calls.filter((call) => call.method === "POST").length, 0);
    assert.equal((await handleAccountSettings(post(`/account/tokens/${TOKEN_NUMBER}/revoke`, `idempotency_key=${REVOKE_KEY}`), context)).status, 303);
  }
});

test("recorded account contract: refusals and lost responses never retry or disclose credentials", async () => {
  const failures: Array<[number, () => Response]> = [
    [401, () => nativeJson({ error: `provider secret ${TOKEN}` }, 401)],
    [403, () => nativeJson({ error: `private details ${TOKEN}` }, 403)],
    [409, () => nativeJson({ error: `idempotency detail ${TOKEN}` }, 409)],
    [429, () => nativeJson({ error: TOKEN }, 429)],
    [503, () => nativeJson({ token: TOKEN, error: "could have committed" }, 503)],
    [503, () => new Response(TOKEN, { status: 302, headers: { location: "https://attacker.test/" } })],
    [503, () => new Response(TOKEN, { status: 201, headers: { "content-type": "text/plain" } })],
    [503, () => new Response("{", { status: 201, headers: { "content-type": "application/json" } })],
  ];
  for (const [status, failure] of failures) {
    const { context, calls } = harness((call) => call.method === "GET" ? nativeJson(account()) : failure());
    const response = await handleAccountSettings(post("/account/tokens", createForm()), context);
    assert.equal(response.status, status); assertPrivate(response);
    const html = await response.text();
    assert.ok(!html.includes(TOKEN)); assert.ok(!html.includes("provider secret")); assert.ok(!html.includes("attacker.test"));
    assert.equal(calls.filter((call) => call.method === "POST").length, 1);
    if (status === 503) assert.match(html, /request can commit even when its response is lost/);
  }
  const { context, calls } = harness((call) => {
    if (call.method === "GET") return nativeJson(account());
    throw new Error(`network diagnostic must not escape: ${TOKEN}`);
  });
  const response = await handleAccountSettings(post("/account/tokens", createForm()), context);
  assert.equal(response.status, 503); assert.ok(!(await response.text()).includes(TOKEN));
  assert.equal(calls.filter((call) => call.method === "POST").length, 1);
});

test("recorded account contract: wrong account or malformed success keeps token undisclosed", async () => {
  for (const changed of [
    { account_number: "7" }, { principal_id: "99".repeat(16) }, { token: SESSION },
    { scopes: ["protection-write"] }, { label: "other client" }, { tx_id: "not-a-transaction" }, { tx_id: "66".repeat(32) },
    { tx_id: `frankengit/ref-txn/v2/1/1/${"66".repeat(32)}` },
    { tx_id: `${TX}\n` }, { token: `${TOKEN}\n` }, { number: "18446744073709551616" }, { number: `${TOKEN_NUMBER}\n` },
  ]) {
    const { context, calls } = harness((call) => call.method === "GET" ? nativeJson(account()) : issued(call.body!, changed));
    const response = await handleAccountSettings(post("/account/tokens", createForm()), context);
    assert.equal(response.status, 503);
    const html = await response.text(); assert.ok(!html.includes(TOKEN)); assert.ok(!html.includes(SESSION));
    assert.equal(calls.filter((call) => call.method === "POST").length, 1);
  }
  const { context } = harness((call) => call.url.endsWith("/tokens") ? nativeJson(tokenList([], { principal_id: "99".repeat(16) })) : nativeJson(account()));
  assert.equal((await handleAccountSettings(new Request(`${PUBLIC}/account`), context)).status, 502);
});

test("account API streaming response bound cancels before decoding an oversized document", async () => {
  let cancelled = 0;
  const { context } = harness((call) => call.url.endsWith("/tokens")
    ? new Response(new ReadableStream<Uint8Array>({ start(controller) { controller.enqueue(new Uint8Array(1024 * 1024 + 1)); }, cancel() { cancelled++; } }), { headers: { "content-type": "application/json" } })
    : nativeJson(account()));
  const response = await handleAccountSettings(new Request(`${PUBLIC}/account`), context);
  assert.equal(response.status, 502); assert.equal(cancelled, 1); assertPrivate(response);
});

test("settings router only claims its paths and rejects malformed browser cookies before fetch", async () => {
  const env: HostedAuthEnvironment = {
    AUTH_PUBLIC_ORIGIN: PUBLIC, AUTH_FORGE_SLUG: "frankengit", FORGE_ORIGIN: NATIVE, FORGE_ROUTE: ROUTE,
    FORGE_REPOSITORY_ID: "11".repeat(16), FORGE_TOKEN: "visibility-only-never-used-for-account",
    AUTH_TENANT_ID: "12".repeat(16), AUTH_PLANE_KEY_ID: "signin",
    AUTH_PLANE_SIGNING_KEY_PKCS8: Buffer.from(`302e020100300506032b657004220420${"45".repeat(32)}`, "hex").toString("base64"),
    AUTH_CREDENTIAL_KEY_ID: "13".repeat(32), GITHUB_OAUTH_CLIENT_ID: "fixture-client", GITHUB_OAUTH_CLIENT_SECRET: "fixture-secret",
  };
  assert.equal(await settingsRoutes(new Request(`${PUBLIC}/not-account`), {}), null);
  for (const cookie of [`${SESSION_COOKIE}=invalid`, `${SESSION_COOKIE}=${SESSION}; ${SESSION_COOKIE}=${SESSION}`]) {
    const response = await settingsRoutes(new Request(`${PUBLIC}/account`, { headers: { cookie } }), env);
    assert.equal(response!.status, 401); assertPrivate(response!);
    assert.ok(!(await response!.text()).includes(env.FORGE_TOKEN!));
  }
  assert.equal((await settingsRoutes(new Request("https://other.test/account"), env))!.status, 403);
  assert.equal((await settingsRoutes(new Request(`${PUBLIC}/account`), {}))!.status, 503);
  const { context, calls } = harness();
  assert.equal((await handleAccountSettings(new Request(`${PUBLIC}/account`, { method: "POST" }), context)).status, 405);
  assert.equal((await handleAccountSettings(new Request(`${PUBLIC}/account/unknown`), context)).status, 404);
  assert.equal((await handleAccountSettings(new Request(`${PUBLIC}/account?principal_id=other`), context)).status, 400);
  assert.equal(calls.length, 0);
});

test("recorded account contract: noncanonical decimal IDs are refused without rendering", async () => {
  for (const number of [ACCOUNT + "\n", "0" + ACCOUNT, "+7", "1e3", "18446744073709551616"]) {
    const { context } = harness((call) => call.url.endsWith("/tokens") ? nativeJson(tokenList()) : nativeJson(account({ account_number: number })));
    const response = await handleAccountSettings(new Request(PUBLIC + "/account"), context);
    assert.equal(response.status, 502);
  }
});

test("AUTH_SIGNIN_ENABLED=false disables all /account* routes as unavailable without contacting fg", async () => {
  const env: HostedAuthEnvironment = {
    AUTH_SIGNIN_ENABLED: "false",
    AUTH_PUBLIC_ORIGIN: PUBLIC, AUTH_FORGE_SLUG: "frankengit", FORGE_ORIGIN: NATIVE, FORGE_ROUTE: ROUTE,
    FORGE_REPOSITORY_ID: "11".repeat(16), FORGE_TOKEN: "visibility-only-never-used-for-account",
    AUTH_TENANT_ID: "12".repeat(16), AUTH_PLANE_KEY_ID: "signin",
    AUTH_PLANE_SIGNING_KEY_PKCS8: Buffer.from(`302e020100300506032b657004220420${"45".repeat(32)}`, "hex").toString("base64"),
    AUTH_CREDENTIAL_KEY_ID: "13".repeat(32), GITHUB_OAUTH_CLIENT_ID: "fixture-client", GITHUB_OAUTH_CLIENT_SECRET: "fixture-secret",
  };
  for (const path of ["/account", "/account/ssh-keys", "/account/lifecycle"]) {
    const response = await settingsRoutes(new Request(`${PUBLIC}${path}`, { headers: { cookie: `${SESSION_COOKIE}=${SESSION}` } }), env);
    assert.equal(response?.status, 503, path);
    assertPrivate(response!);
    assert.ok(!(await response!.text()).includes(env.FORGE_TOKEN!));
  }
});

