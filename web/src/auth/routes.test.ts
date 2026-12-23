// Unit/contract tests with a mocked GitHub provider and durable binding. These do
// not establish a live provider sign-in or replace the broker's durable recovery tests.
import assert from "node:assert/strict";
import test from "node:test";
import { AuthRefusal, hostedBrokerName, loadAuthConfig, type HostedAuthEnvironment } from "./config.ts";
import { authenticateGithub, githubAuthorizationUrl, githubCodeChallenge, readBoundedJson, type AuthFetcher } from "./github.ts";
import { authRoutes, OAUTH_COOKIE, readSessionCookie, requireSameOrigin, SESSION_COOKIE } from "./routes.ts";

const STATE = "a".repeat(64);
const BINDING = "b".repeat(64);
const TOKEN = `fg_ses_${"c".repeat(64)}`;
const PKCS8 = btoa(String.fromCharCode(...[0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20, ...new Array<number>(32).fill(7)]));
const BASE_ENV: HostedAuthEnvironment = {
  AUTH_PUBLIC_ORIGIN: "https://frankengit.example",
  FORGE_ORIGIN: "https://native.example",
  FORGE_ROUTE: `/${"2".repeat(32)}.git`,
  FORGE_TOKEN: "fixture-visibility-token-must-never-be-used-for-signin",
  AUTH_TENANT_ID: "1".repeat(32),
  AUTH_PLANE_KEY_ID: "hosted-signin",
  AUTH_PLANE_SIGNING_KEY_PKCS8: PKCS8,
  AUTH_CREDENTIAL_KEY_ID: "3".repeat(64),
  GITHUB_OAUTH_CLIENT_ID: "fixture-client-id",
  GITHUB_OAUTH_CLIENT_SECRET: "fixture-only-client-secret",
};
const CONFIG = loadAuthConfig(BASE_ENV);
const VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

function json(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), { status, headers: { "content-type": "application/json" } });
}

function withBroker(handler: (request: Request) => Promise<Response> | Response) {
  const names: string[] = [];
  const env: HostedAuthEnvironment = {
    ...BASE_ENV,
    HOSTED_SIGNIN: {
      idFromName(name) { names.push(name); return name; },
      get(id) { assert.equal(id, hostedBrokerName(CONFIG)); return { fetch: async (request) => handler(request) }; },
    },
  };
  return { env, names };
}

function browser(path: string, init: RequestInit = {}): Request {
  return new Request(`${CONFIG.publicOrigin}${path}`, init);
}

function start(headers: Record<string, string> = {}): Request {
  return browser("/auth/github/start", { method: "POST", headers: { origin: CONFIG.publicOrigin, ...headers } });
}

function callback(cookie = `${OAUTH_COOKIE}=${STATE}.${BINDING}`, query = `code=fixture-code&state=${STATE}`): Request {
  return browser(`/auth/github/callback?${query}`, { headers: { cookie } });
}

function credential(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const now = Math.floor(Date.now() / 1000);
  return {
    kind: "account_session",
    token: TOKEN,
    account_number: "7",
    principal_id: "4".repeat(32),
    session_id: "11",
    issued_at: String(now),
    expires_at: String(now + CONFIG.sessionSeconds),
    ...overrides,
  };
}

function assertRefusal(code: string, status: number): (error: unknown) => boolean {
  return (error) => {
    assert.ok(error instanceof AuthRefusal);
    assert.equal(error.code, code);
    assert.equal(error.status, status);
    return true;
  };
}

test("auth config pins authority routing and derives one durable sender tuple", () => {
  assert.equal(CONFIG.repositoryId, "2".repeat(32));
  assert.equal(CONFIG.forgeRoute, BASE_ENV.FORGE_ROUTE);
  assert.equal(CONFIG.sessionSeconds, 3600);
  assert.equal(hostedBrokerName(CONFIG), `frankengit-hosted-signin-v1:${"1".repeat(32)}:${"2".repeat(32)}:hosted-signin`);
  assert.ok(!Object.hasOwn(CONFIG, "token"));
  const custom = loadAuthConfig({
    ...BASE_ENV,
    AUTH_FORGE_SLUG: "identity",
    FORGE_REPOSITORIES: { identity: { origin: "https://identity.example", route: "/accounts.git", repositoryId: "5".repeat(32) } },
  });
  assert.equal(custom.forgeOrigin, "https://identity.example");
  assert.equal(custom.forgeRoute, "/accounts.git");
  assert.equal(custom.repositoryId, "5".repeat(32));
});

test("auth config refuses insecure origins, malformed bindings, keys and session lifetimes without secret disclosure", () => {
  const invalid: Partial<HostedAuthEnvironment>[] = [
    { AUTH_PUBLIC_ORIGIN: "http://frankengit.example" },
    { AUTH_PUBLIC_ORIGIN: "https://frankengit.example/path" },
    { AUTH_PUBLIC_ORIGIN: "https://user:secret@frankengit.example" },
    { FORGE_ORIGIN: "http://remote.example" },
    { FORGE_REPOSITORIES: {} },
    { AUTH_TENANT_ID: "0".repeat(32) },
    { AUTH_CREDENTIAL_KEY_ID: "0".repeat(64) },
    { AUTH_PLANE_KEY_ID: "sender\nheader" },
    { AUTH_PLANE_KEY_ID: "sender\n" },
    { AUTH_PLANE_SIGNING_KEY_PKCS8: `${PKCS8}\n` },
    { GITHUB_OAUTH_CLIENT_SECRET: "" },
    { GITHUB_OAUTH_CLIENT_SECRET: "fixture-secret\n" },
    { AUTH_SESSION_SECONDS: "0" },
    { AUTH_SESSION_SECONDS: "86401" },
    { AUTH_SESSION_SECONDS: "03600" },
    { AUTH_SESSION_SECONDS: "3600\n" },
  ];
  for (const patch of invalid) assert.throws(() => loadAuthConfig({ ...BASE_ENV, ...patch }), assertRefusal("auth_configuration_unavailable", 503));
  assert.equal(loadAuthConfig({ ...BASE_ENV, FORGE_ORIGIN: "http://127.0.0.1:9420", AUTH_SESSION_SECONDS: "86400" }).sessionSeconds, 86400);
});

test("GitHub authorization uses the RFC7636 S256 vector and an exact pinned callback", async () => {
  assert.equal(await githubCodeChallenge(VERIFIER), CHALLENGE);
  const url = new URL(githubAuthorizationUrl(CONFIG, STATE, CHALLENGE));
  assert.equal(url.origin, "https://github.com");
  assert.equal(url.pathname, "/login/oauth/authorize");
  assert.equal(url.searchParams.get("state"), STATE);
  assert.equal(url.searchParams.get("scope"), "user:email");
  assert.equal(url.searchParams.get("redirect_uri"), `${CONFIG.publicOrigin}/auth/github/callback`);
  assert.equal(url.searchParams.get("code_challenge_method"), "S256");
  assert.equal(url.searchParams.get("code_challenge"), CHALLENGE);
  assert.equal(url.searchParams.get("allow_signup"), "false");
  assert.ok(!url.toString().includes(CONFIG.githubClientSecret));
  await assert.rejects(githubCodeChallenge("short"), assertRefusal("invalid_oauth_request", 400));
  await assert.rejects(githubCodeChallenge(`${VERIFIER}\n`), assertRefusal("invalid_oauth_request", 400));
});

test("provider verification returns only immutable identity and verified-email evidence", async () => {
  const requests: Request[] = [];
  const fetcher: AuthFetcher = async (input, init) => {
    const request = new Request(input, init);
    requests.push(request);
    assert.equal(request.redirect, "manual");
    assert.equal(request.cache, "no-store");
    if (requests.length === 1) {
      assert.equal(request.url, "https://github.com/login/oauth/access_token");
      const body = new URLSearchParams(await request.text());
      assert.equal(body.get("client_secret"), CONFIG.githubClientSecret);
      assert.equal(body.get("code_verifier"), VERIFIER);
      assert.equal(body.get("redirect_uri"), `${CONFIG.publicOrigin}/auth/github/callback`);
      assert.equal(request.headers.get("authorization"), null);
      return json({ access_token: "fixture-provider-token", token_type: "bearer" });
    }
    assert.equal(request.headers.get("authorization"), "Bearer fixture-provider-token");
    if (requests.length === 2) {
      assert.equal(request.url, "https://api.github.com/user");
      return json({ id: 42, login: "octocat", type: "User", email: "untrusted-public@example.test" });
    }
    assert.equal(request.url, "https://api.github.com/user/emails?per_page=100&page=1");
    return json([{ email: "verified@example.test", verified: true, primary: true }]);
  };
  const identity = await authenticateGithub(CONFIG, { code: "fixture-code", codeVerifier: VERIFIER }, { fetch: fetcher });
  assert.deepEqual(identity, { provider: "github", externalId: "42", login: "octocat", verifiedEmail: true });
  assert.equal(requests.length, 3);
  assert.ok(!JSON.stringify(identity).includes("example.test"));
  assert.ok(!JSON.stringify(identity).includes("fixture-provider-token"));
});

test("provider verification rejects a public email without authenticated verified-email evidence", async () => {
  let step = 0;
  const fetcher: AuthFetcher = async () => {
    step++;
    if (step === 1) return json({ access_token: "fixture-provider-token", token_type: "bearer" });
    if (step === 2) return json({ id: 42, login: "octocat", type: "User", email: "public@example.test" });
    return json([{ email: "public@example.test", verified: false, primary: true }]);
  };
  await assert.rejects(authenticateGithub(CONFIG, { code: "fixture-code", codeVerifier: VERIFIER }, { fetch: fetcher }), assertRefusal("github_verified_email_required", 401));
  assert.equal(step, 3);
});

test("provider verification refuses rounded numeric IDs before account lookup", async () => {
  let step = 0;
  const fetcher: AuthFetcher = async () => ++step === 1
    ? json({ access_token: "fixture-provider-token", token_type: "bearer" })
    : json({ id: Number.MAX_SAFE_INTEGER + 1, login: "octocat", type: "User" });
  await assert.rejects(authenticateGithub(CONFIG, { code: "fixture-code", codeVerifier: VERIFIER }, { fetch: fetcher }), assertRefusal("github_identity_rejected", 401));
  assert.equal(step, 2);
});

test("provider redirects and provider error text never carry credentials into another origin or a refusal", async () => {
  let calls = 0;
  const fetcher: AuthFetcher = async (_input, init) => {
    calls++;
    assert.equal(init?.redirect, "manual");
    return new Response("fixture-sensitive-upstream-detail", { status: 302, headers: { location: "https://attacker.example/token" } });
  };
  await assert.rejects(authenticateGithub(CONFIG, { code: "fixture-code", codeVerifier: VERIFIER }, { fetch: fetcher }), assertRefusal("github_authentication_unavailable", 503));
  assert.equal(calls, 1);
});

test("provider request honors pre-abort without exchanging a code", async () => {
  const controller = new AbortController();
  controller.abort();
  let calls = 0;
  await assert.rejects(authenticateGithub(CONFIG, { code: "fixture-code", codeVerifier: VERIFIER }, {
    fetch: async () => { calls++; return json({}); },
    signal: controller.signal,
  }), assertRefusal("auth_request_aborted", 503));
  assert.equal(calls, 0);
});

test("bounded JSON reader cancels an oversized chunked response", async () => {
  let cancelled = false;
  const body = new ReadableStream<Uint8Array>({
    start(controller) { controller.enqueue(new TextEncoder().encode('{"value":"too large"}')); },
    cancel() { cancelled = true; },
  });
  await assert.rejects(readBoundedJson(new Response(body), 8), assertRefusal("auth_response_invalid", 503));
  assert.equal(cancelled, true);
});

test("unrelated routes remain available without auth deployment configuration", async () => {
  assert.equal(await authRoutes(browser("/forge/frankengit"), {}), null);
  const response = await authRoutes(browser("/signin"), {});
  assert.equal(response?.status, 503);
  assert.equal(response?.headers.get("cache-control"), "no-store");
  assert.equal(response?.headers.get("set-cookie"), null);
});

test("sign-in page is an explicit no-store browser form and contains no deployment secrets", async () => {
  const { env, names } = withBroker(() => { throw new Error("page must not start a broker flow"); });
  const response = await authRoutes(browser("/signin"), env);
  assert.equal(response?.status, 200);
  const html = await response!.text();
  assert.match(html, /method="post" action="\/auth\/github\/start"/);
  assert.ok(!html.includes(CONFIG.signingKeyPkcs8));
  assert.ok(!html.includes(CONFIG.githubClientSecret));
  assert.ok(!html.includes(BASE_ENV.FORGE_TOKEN!));
  assert.equal(response?.headers.get("cache-control"), "no-store");
  assert.equal(response?.headers.get("referrer-policy"), "no-referrer");
  assert.deepEqual(names, []);
});

test("start binds the exact state to a secure browser nonce and selects only the configured durable object", async () => {
  let observed: Record<string, unknown> = {};
  const { env, names } = withBroker(async (request) => {
    assert.equal(new URL(request.url).pathname, "/start");
    observed = await request.json() as Record<string, unknown>;
    assert.equal(observed.clientIp, "192.0.2.1");
    assert.match(String(observed.browserBinding), /^[0-9a-f]{64}$/);
    return json({ authorizationUrl: githubAuthorizationUrl(CONFIG, STATE, CHALLENGE), state: STATE });
  });
  const response = await authRoutes(start({ "cf-connecting-ip": "192.0.2.1" }), env);
  assert.equal(response?.status, 303);
  assert.equal(new URL(response!.headers.get("location")!).origin, "https://github.com");
  assert.equal(response?.headers.get("set-cookie"), `${OAUTH_COOKIE}=${STATE}.${observed.browserBinding}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600`);
  assert.deepEqual(names, [hostedBrokerName(CONFIG)]);
});

test("cross-site starts and missing or contradictory Origin fail before durable allocation", async () => {
  const { env, names } = withBroker(() => { throw new Error("must not allocate flow"); });
  const attempts: Array<Record<string, string>> = [{}, { origin: "https://attacker.example" }, { origin: CONFIG.publicOrigin, "sec-fetch-site": "cross-site" }, { "sec-fetch-site": "same-origin" }];
  for (const headers of attempts) {
    const response = await authRoutes(browser("/auth/github/start", { method: "POST", headers }), env);
    assert.equal(response?.status, 403);
    assert.equal(response?.headers.get("set-cookie"), null);
  }
  assert.deepEqual(names, []);
  assert.throws(() => requireSameOrigin(browser("/auth/logout", { method: "POST", headers: { origin: CONFIG.publicOrigin, "sec-fetch-site": "same-site" } }), CONFIG.publicOrigin), assertRefusal("csrf_origin_denied", 403));
});

test("a broker response cannot turn sign-in into an open redirect", async () => {
  const { env } = withBroker(() => json({ state: STATE, authorizationUrl: "https://attacker.example/collect" }));
  const response = await authRoutes(start(), env);
  assert.equal(response?.status, 503);
  assert.equal(response?.headers.get("location"), null);
  assert.equal(response?.headers.get("set-cookie"), null);
});

test("callback rejects missing, swapped, duplicated and ambiguous browser state before exchange", async () => {
  const { env, names } = withBroker(() => { throw new Error("invalid binding must not exchange a code"); });
  const requests = [
    callback(""),
    callback(`${OAUTH_COOKIE}=${BINDING}.${STATE}`),
    callback(`${OAUTH_COOKIE}=${STATE}.${BINDING}; ${OAUTH_COOKIE}=${STATE}.${BINDING}`),
    callback(undefined, `code=fixture-code&state=${STATE}&state=${STATE}`),
    callback(undefined, `code=fixture-code&code=other&state=${STATE}`),
  ];
  for (const request of requests) {
    const response = await authRoutes(request, env);
    assert.ok(response?.status === 400 || response?.status === 401);
    assert.equal(response?.headers.get("set-cookie"), null);
  }
  assert.deepEqual(names, []);
});

test("a committed callback puts only the native session secret into the secure cookie and lands at account settings", async () => {
  const { env } = withBroker(async (request) => {
    assert.equal(new URL(request.url).pathname, "/callback");
    assert.deepEqual(await request.json(), { state: STATE, browserBinding: BINDING, code: "fixture-code" });
    return json(credential());
  });
  const response = await authRoutes(callback(), env);
  assert.equal(response?.status, 303);
  assert.equal(response?.headers.get("location"), `${CONFIG.publicOrigin}/account`);
  const cookies = response!.headers.getSetCookie();
  assert.equal(cookies.length, 2);
  assert.match(cookies[0]!, new RegExp(`^${SESSION_COOKIE}=${TOKEN}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=[0-9]+$`));
  assert.equal(cookies[1], `${OAUTH_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0`);
  assert.equal(await response!.text(), "");
});

test("ambiguous broker refusals never expose secrets or set a session cookie", async () => {
  const { env } = withBroker(() => json({ error: `private:${TOKEN}`, refusal_cause: "private-identity-and-recovery-detail" }, 503));
  const response = await authRoutes(callback(), env);
  assert.equal(response?.status, 503);
  const text = await response!.text();
  assert.ok(!text.includes(TOKEN));
  assert.ok(!text.includes("private-identity"));
  assert.ok(!response?.headers.get("set-cookie")?.includes(SESSION_COOKIE));
  assert.match(response!.headers.get("set-cookie")!, /Max-Age=0/);
});

test("credential response must be a fresh native session with exact decimal identifiers", async () => {
  for (const patch of [
    { token: "fixture-provider-token" },
    { kind: "personal_access_token" },
    { account_number: 7 },
    { account_number: "7\n" },
    { session_id: "18446744073709551616" },
    { principal_id: "0".repeat(32) },
    { expires_at: "1" },
    { expires_at: String(Math.floor(Date.now() / 1000) + 100000) },
  ]) {
    const { env } = withBroker(() => json(credential(patch)));
    const response = await authRoutes(callback(), env);
    assert.equal(response?.status, 503);
    assert.ok(!response?.headers.get("set-cookie")?.includes(SESSION_COOKIE));
  }
});

test("session cookies reject malformed and duplicate credentials", () => {
  assert.equal(readSessionCookie(browser("/account")), null);
  assert.equal(readSessionCookie(browser("/account", { headers: { cookie: `${SESSION_COOKIE}=${TOKEN}` } })), TOKEN);
  for (const cookie of [`${SESSION_COOKIE}=provider-token`, `${SESSION_COOKIE}=${TOKEN}; ${SESSION_COOKIE}=${TOKEN}`]) {
    assert.throws(() => readSessionCookie(browser("/account", { headers: { cookie } })), assertRefusal("invalid_browser_binding", 401));
  }
});

test("logout authenticates the exact native session-end operation and clears cookies only after confirmed commit", async (context) => {
  const originalFetch = globalThis.fetch;
  context.after(() => { globalThis.fetch = originalFetch; });
  let calls = 0;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls++;
    const request = new Request(input, init);
    assert.equal(request.url, `${CONFIG.forgeOrigin}${CONFIG.forgeRoute}/api/v1/account/sessions/end`);
    assert.equal(request.method, "POST");
    assert.equal(request.headers.get("authorization"), `Bearer ${TOKEN}`);
    assert.equal(request.headers.get("cookie"), null);
    assert.equal(request.redirect, "manual");
    const body = await request.json() as Record<string, unknown>;
    assert.equal(body.reason, "signed out from hosted account");
    assert.match(String(body.idempotency_key), /^hosted-signout-[0-9a-f]{64}$/);
    return json({ schema: "frankengit.account-api.v1", ended: true, account_number: 7, session_id: 11, tx_id: `frankengit/ref-txn/v2/v1.0/alg:1/${"d".repeat(64)}` });
  }) as typeof fetch;
  const response = await authRoutes(browser("/auth/logout", { method: "POST", headers: { origin: CONFIG.publicOrigin, cookie: `${SESSION_COOKIE}=${TOKEN}` } }), BASE_ENV);
  assert.equal(response?.status, 303);
  assert.equal(response?.headers.get("location"), `${CONFIG.publicOrigin}/signin`);
  assert.equal(calls, 1);
  assert.equal(response!.headers.getSetCookie().length, 2);
  assert.ok(response!.headers.getSetCookie().every((cookie) => cookie.endsWith("Max-Age=0")));
});

test("an ambiguous native logout keeps the browser credential for deliberate recovery", async (context) => {
  const originalFetch = globalThis.fetch;
  context.after(() => { globalThis.fetch = originalFetch; });
  globalThis.fetch = (async () => json({ error: "private-upstream-detail" }, 503)) as unknown as typeof fetch;
  const request = browser("/auth/logout", { method: "POST", headers: { origin: CONFIG.publicOrigin, cookie: `${SESSION_COOKIE}=${TOKEN}` } });
  const response = await authRoutes(request, BASE_ENV);
  assert.equal(response?.status, 503);
  assert.equal(response?.headers.get("set-cookie"), null);
  assert.deepEqual(await response?.json(), { error: "Sign-out could not be confirmed. Retry sign-out to end the server session.", refusal_cause: "session_end_unconfirmed" });
});

test("logout can forget a session canonically rejected by fg and refuses cross-site mutation before contacting fg", async (context) => {
  const originalFetch = globalThis.fetch;
  context.after(() => { globalThis.fetch = originalFetch; });
  let calls = 0;
  const headers = { cookie: `${SESSION_COOKIE}=${TOKEN}`, origin: CONFIG.publicOrigin };
  for (const cause of ["unauthenticated", "session_expired", "session_revoked"]) {
    globalThis.fetch = (async () => { calls++; return json({ schema: "frankengit.account-api.v1", outcome: "refused", refusal_cause: cause }, 401); }) as unknown as typeof fetch;
    const done = await authRoutes(browser("/auth/logout", { method: "POST", headers }), BASE_ENV);
    assert.equal(done?.status, 303);
    assert.match(done!.headers.get("set-cookie")!, /Max-Age=0/);
  }
  const denied = await authRoutes(browser("/auth/logout", { method: "POST", headers: { ...headers, origin: "https://attacker.example" } }), BASE_ENV);
  assert.equal(denied?.status, 403);
  assert.equal(denied?.headers.get("set-cookie"), null);
  assert.equal(calls, 3);
});

test("a proxy or malformed 401 cannot clear the session cookie as if native logout were confirmed", async (context) => {
  const originalFetch = globalThis.fetch;
  context.after(() => { globalThis.fetch = originalFetch; });
  const refusals = [
    () => new Response("<h1>Access gateway sign-in required</h1>", { status: 401, headers: { "content-type": "text/html" } }),
    () => new Response("Unauthorized", { status: 401, headers: { "content-type": "text/plain" } }),
    () => json({ error: "unauthenticated" }, 401),
    () => json({ schema: "frankengit.account-api.v1", outcome: "refused", refusal_cause: ["session_expired"] }, 401),
    () => json({ schema: "frankengit.account-api.v1", outcome: "refused", refusal_cause: "durability_unavailable" }, 401),
    () => new Response(JSON.stringify({ schema: "frankengit.account-api.v1", outcome: "refused", refusal_cause: "session_expired" }), { status: 401, headers: { "content-type": "text/plain" } }),
  ];
  for (const makeResponse of refusals) {
    globalThis.fetch = (async () => makeResponse()) as unknown as typeof fetch;
    const response = await authRoutes(browser("/auth/logout", { method: "POST", headers: { origin: CONFIG.publicOrigin, cookie: `${SESSION_COOKIE}=${TOKEN}` } }), BASE_ENV);
    assert.equal(response?.status, 503);
    assert.equal(response?.headers.get("set-cookie"), null);
    assert.equal((await response!.json() as { refusal_cause: string }).refusal_cause, "session_end_unconfirmed");
  }
});

test("logout-all calls native EndAllSessions and clears cookies only for its committed receipt", async (context) => {
  const originalFetch = globalThis.fetch;
  context.after(() => { globalThis.fetch = originalFetch; });
  let calls = 0;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls++;
    const request = new Request(input, init);
    assert.equal(request.url, `${CONFIG.forgeOrigin}${CONFIG.forgeRoute}/api/v1/account/sessions/end-all`);
    assert.equal(request.method, "POST");
    assert.equal(request.headers.get("authorization"), `Bearer ${TOKEN}`);
    assert.equal(request.headers.get("cookie"), null);
    assert.equal(request.headers.get("origin"), CONFIG.publicOrigin);
    assert.equal(request.redirect, "manual");
    const body = await request.json() as Record<string, unknown>;
    assert.equal(body.reason, "signed out everywhere from hosted account");
    assert.match(String(body.idempotency_key), /^hosted-signout-all-[0-9a-f]{64}$/);
    return json({ schema: "frankengit.account-api.v1", ended_all: true, account_number: 7, tx_id: `frankengit/ref-txn/v2/v1.0/alg:1/${"d".repeat(64)}` });
  }) as typeof fetch;
  const response = await authRoutes(browser("/auth/logout-all", { method: "POST", headers: { origin: CONFIG.publicOrigin, cookie: `${SESSION_COOKIE}=${TOKEN}` } }), BASE_ENV);
  assert.equal(response?.status, 303);
  assert.equal(response?.headers.get("location"), `${CONFIG.publicOrigin}/signin`);
  assert.equal(response?.headers.get("cache-control"), "no-store");
  assert.equal(calls, 1);
  assert.equal(response!.headers.getSetCookie().length, 2);
  assert.ok(response!.headers.getSetCookie().every((cookie) => cookie.endsWith("Max-Age=0")));
});

test("logout-all refuses cross-origin, absent-Origin, and GET requests before contacting native authority", async (context) => {
  const originalFetch = globalThis.fetch;
  context.after(() => { globalThis.fetch = originalFetch; });
  let calls = 0;
  globalThis.fetch = (async () => { calls++; throw new Error("must not contact native authority"); }) as unknown as typeof fetch;
  const attempts: Array<Record<string, string>> = [
    { origin: "https://attacker.example" },
    {},
    { origin: CONFIG.publicOrigin, "sec-fetch-site": "same-site" },
  ];
  for (const headers of attempts) {
    const response = await authRoutes(browser("/auth/logout-all", { method: "POST", headers: { ...headers, cookie: `${SESSION_COOKIE}=${TOKEN}` } }), BASE_ENV);
    assert.equal(response?.status, 403);
    assert.equal(response?.headers.get("set-cookie"), null);
  }
  const get = await authRoutes(browser("/auth/logout-all", { headers: { origin: CONFIG.publicOrigin, cookie: `${SESSION_COOKIE}=${TOKEN}` } }), BASE_ENV);
  assert.equal(get?.status, 405);
  assert.equal(get?.headers.get("set-cookie"), null);
  assert.equal(calls, 0);
});

test("single-session and all-session logout receipts cannot confirm the other operation", async (context) => {
  const originalFetch = globalThis.fetch;
  context.after(() => { globalThis.fetch = originalFetch; });
  const attempts = [
    { path: "/auth/logout-all", code: "all_sessions_end_unconfirmed", receipt: { ended: true, session_id: 11 } },
    { path: "/auth/logout", code: "session_end_unconfirmed", receipt: { ended_all: true } },
    { path: "/auth/logout-all", code: "all_sessions_end_unconfirmed", receipt: { ended: true, ended_all: true } },
  ];
  for (const attempt of attempts) {
    globalThis.fetch = (async () => json({ schema: "frankengit.account-api.v1", ...attempt.receipt, account_number: 7, tx_id: `frankengit/ref-txn/v2/v1.0/alg:1/${"d".repeat(64)}` })) as unknown as typeof fetch;
    const response = await authRoutes(browser(attempt.path, { method: "POST", headers: { origin: CONFIG.publicOrigin, cookie: `${SESSION_COOKIE}=${TOKEN}` } }), BASE_ENV);
    assert.equal(response?.status, 503);
    assert.equal(response?.headers.get("set-cookie"), null);
    assert.equal((await response!.json() as { refusal_cause: string }).refusal_cause, attempt.code);
  }
});

test("a rejected current session or unavailable origin cannot confirm logout everywhere", async (context) => {
  const originalFetch = globalThis.fetch;
  context.after(() => { globalThis.fetch = originalFetch; });
  const refusals = [
    ...["unauthenticated", "session_expired", "session_revoked"].map((cause) => () => json({ schema: "frankengit.account-api.v1", outcome: "refused", refusal_cause: cause }, 401)),
    () => new Response("Access gateway authentication required", { status: 401, headers: { "content-type": "text/plain" } }),
    () => json({ error: "native authority unavailable" }, 503),
  ];
  for (const makeResponse of refusals) {
    globalThis.fetch = (async () => makeResponse()) as unknown as typeof fetch;
    const response = await authRoutes(browser("/auth/logout-all", { method: "POST", headers: { origin: CONFIG.publicOrigin, cookie: `${SESSION_COOKIE}=${TOKEN}` } }), BASE_ENV);
    assert.equal(response?.status, 503);
    assert.equal(response?.headers.get("set-cookie"), null);
    assert.equal((await response!.json() as { refusal_cause: string }).refusal_cause, "all_sessions_end_unconfirmed");
  }
});

test("logout-all without an authenticated session cannot claim that other sessions ended", async (context) => {
  const originalFetch = globalThis.fetch;
  context.after(() => { globalThis.fetch = originalFetch; });
  let calls = 0;
  globalThis.fetch = (async () => { calls++; throw new Error("no credential is available"); }) as unknown as typeof fetch;
  const response = await authRoutes(browser("/auth/logout-all", { method: "POST", headers: { origin: CONFIG.publicOrigin } }), BASE_ENV);
  assert.equal(response?.status, 503);
  assert.equal(response?.headers.get("set-cookie"), null);
  assert.equal((await response!.json() as { refusal_cause: string }).refusal_cause, "all_sessions_end_unconfirmed");
  assert.equal(calls, 0);
});

test("single AUTH_SIGNIN_ENABLED setting disables all sign-in routes fail-closed and wrangler.jsonc ships disabled (frankengit-site-worker-older-than-pages-07dbk)", async () => {
  const { readFileSync } = await import("node:fs");
  const { resolve } = await import("node:path");
  const wranglerText = readFileSync(resolve(import.meta.dirname, "../../wrangler.jsonc"), "utf8");
  assert.match(wranglerText, /"AUTH_SIGNIN_ENABLED"\s*:\s*"false"/);

  let brokerCalls = 0;
  const disabledBroker = {
    idFromName(name: string) { return name; },
    get() {
      return {
        async fetch() {
          brokerCalls++;
          throw new Error("broker must not be contacted while sign-in is disabled");
        },
      };
    },
  };
  for (const flag of ["false", "0", "", "disabled", "TRUE"]) {
    const env: HostedAuthEnvironment = { ...BASE_ENV, AUTH_SIGNIN_ENABLED: flag, HOSTED_SIGNIN: disabledBroker };
    assert.throws(() => loadAuthConfig(env), assertRefusal("auth_configuration_unavailable", 503));
    for (const [method, path] of [
      ["GET", "/signin"],
      ["POST", "/auth/github/start"],
      ["GET", "/auth/github/callback?state=deadbeef&code=abc"],
      ["POST", "/auth/logout"],
      ["POST", "/auth/logout-all"],
    ] as const) {
      const response = await authRoutes(browser(path, { method, headers: { origin: CONFIG.publicOrigin } }), env);
      assert.equal(response?.status, 503, `${flag} ${method} ${path}`);
      assert.equal((await response!.json() as { refusal_cause: string }).refusal_cause, "auth_configuration_unavailable");
    }
  }
  assert.equal(brokerCalls, 0);

  // Permitted twin: AUTH_SIGNIN_ENABLED="true" restores /signin cleanly.
  const enabledEnv: HostedAuthEnvironment = { ...BASE_ENV, AUTH_SIGNIN_ENABLED: "true", HOSTED_SIGNIN: disabledBroker };
  const ok = await authRoutes(browser("/signin"), enabledEnv);
  assert.equal(ok?.status, 200);
  assert.match(await ok!.text(), /Sign in to FrankenGit/);
});
