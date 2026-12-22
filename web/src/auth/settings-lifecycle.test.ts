import test from "node:test";
import assert from "node:assert/strict";
import { handleAccountSettings, type AccountSettingsContext } from "./settings.ts";

// Native account API response contracts from smart_http/server/accounts.rs and
// event/account.rs. These exercise the hosted adapter, not a live fg process.
const PUBLIC = "https://forge.test";
const NATIVE = "https://native.test";
const ROUTE = "/tenant/repository.git";
const SCHEMA = "frankengit.account-api.v1";
const PRINCIPAL = "22".repeat(16);
const OPERATOR = "44".repeat(16);
const REPOSITORY = "11".repeat(16);
const ACCOUNT = "18446744073709551615";
const SESSION = `fg_ses_${"33".repeat(32)}`;
const TX = `frankengit/ref-txn/v2/v1.0/alg:1/${"66".repeat(32)}`;
const NOW = 1_900_000_000;
const NOTICE = 604_800;
const SERVER_NOW = NOW + 37;
const CLOSE_KEY = `web-account-close-${"77".repeat(16)}`;
const CANCEL_KEY = `web-account-cancel-close-${"88".repeat(16)}`;
const CLOSE_REASON = "Moving to another host";
const CANCEL_REASON = "Continuing this account";
type RecordBody = Record<string, unknown>;

function account(overrides: RecordBody = {}): RecordBody {
  return { schema: SCHEMA, account_number: ACCOUNT, principal_id: PRINCIPAL,
    kind: "human", state: "active", writes_permitted: true,
    read_only_notice: null, close_notice: null, deletion_record: null,
    identity: { kind: "operator_handle", handle: "developer" },
    owned_repositories: [{ repository_id: REPOSITORY, route: ROUTE }],
    active_sessions: "1", active_tokens: "1", active_ssh_keys: "1", ...overrides };
}

function readOnly(overrides: RecordBody = {}): RecordBody {
  return account({ state: "read_only", writes_permitted: false,
    read_only_notice: { changed_by: OPERATOR, changed_at: String(NOW - 3600), reason: "Operator restriction" },
    ...overrides });
}

function notice(overrides: RecordBody = {}): RecordBody {
  return { requested_by: PRINCIPAL, requested_at: String(NOW - 3600),
    deletion_date: String(NOW - 3600 + NOTICE), notice_period_secs: String(NOTICE),
    prior_read_only: false, reason: CLOSE_REASON, ...overrides };
}

function closing(overrides: RecordBody = {}, body: RecordBody = {}): RecordBody {
  return account({ state: "closing", writes_permitted: false, close_notice: notice(overrides), ...body });
}

function deleted(): RecordBody {
  return account({ state: "deleted", writes_permitted: false,
    deletion_record: { decided_by: OPERATOR, decided_at: String(NOW - 1),
      deletion_date: String(NOW - 2), retention_root_sha256: "55".repeat(32), reason: "Retention decision" } });
}

function nativeJson(value: unknown, status = 200): Response {
  // The native API serializes these fields as JSON numbers, including all u64
  // bits. Do not pre-round them through JavaScript Number in the fixture.
  const json = JSON.stringify(value).replace(
    /"(account_number|external_id|active_sessions|active_tokens|active_ssh_keys|changed_at|requested_at|deletion_date|notice_period_secs|decided_at)":"(0|[1-9][0-9]*)"/g,
    '"$1":$2',
  );
  return new Response(json, { status, headers: { "content-type": "application/json" } });
}

function closeReceipt(overrides: RecordBody = {}): Response {
  return nativeJson({ schema: SCHEMA, account_number: ACCOUNT, state: "closing",
    requested_by: PRINCIPAL, requested_at: String(SERVER_NOW),
    deletion_date: String(SERVER_NOW + NOTICE), notice_period_secs: String(NOTICE),
    reason: CLOSE_REASON, tx_id: TX, ...overrides });
}

function cancelReceipt(overrides: RecordBody = {}): Response {
  return nativeJson({ schema: SCHEMA, account_number: ACCOUNT, cancelled: true,
    state: "active", tx_id: TX, ...overrides });
}

interface Call { path: string; method: string; body: RecordBody | null; init: RequestInit }
type Reply = (call: Call) => Response | Promise<Response>;
function harness(reply: Reply = () => nativeJson(account()), overrides: Partial<AccountSettingsContext> = {}) {
  const calls: Call[] = [];
  const context: AccountSettingsContext = {
    publicOrigin: PUBLIC, nativeOrigin: NATIVE, accountRoute: ROUTE, sessionToken: SESSION,
    now: () => NOW,
    fetch: async (input, init = {}) => {
      const url = String(input);
      const prefix = NATIVE + ROUTE + "/api/v1/account";
      assert.ok(url.startsWith(prefix));
      const headers = new Headers(init.headers);
      assert.equal(headers.get("authorization"), "Bearer " + SESSION);
      assert.equal(headers.has("cookie"), false);
      assert.equal(headers.has("x-provider-token"), false);
      assert.equal(headers.get("cache-control"), "no-store");
      assert.equal(init.redirect, "manual");
      assert.equal(init.cache, "no-store");
      const call: Call = { path: url.slice(prefix.length), method: init.method ?? "GET", init,
        body: typeof init.body === "string" ? JSON.parse(init.body) as RecordBody : null };
      calls.push(call);
      if (call.method === "POST") assert.equal(headers.get("origin"), PUBLIC);
      return reply(call);
    }, ...overrides,
  };
  return { calls, context };
}

function get(): Request { return new Request(PUBLIC + "/account/lifecycle"); }
function form(cancel = false, overrides: Record<string, string> = {}): string {
  return new URLSearchParams(cancel
    ? { idempotency_key: CANCEL_KEY, reason: CANCEL_REASON, ...overrides }
    : { idempotency_key: CLOSE_KEY, reason: CLOSE_REASON, confirmation: "CLOSE", ...overrides }).toString();
}
function post(cancel = false, body = form(cancel), overrides: Record<string, string | null> = {}): Request {
  const headers = new Headers({ origin: PUBLIC, "sec-fetch-site": "same-origin",
    "content-type": "application/x-www-form-urlencoded", cookie: "unrelated=never-forward",
    "x-provider-token": "never-forward" });
  for (const [key, value] of Object.entries(overrides)) {
    if (value === null) headers.delete(key); else headers.set(key, value);
  }
  return new Request(PUBLIC + (cancel ? "/account/close/cancel" : "/account/close"), { method: "POST", headers, body });
}
function writes(calls: Call[]): Call[] { return calls.filter((call) => call.method === "POST"); }
function assertPrivate(response: Response): void {
  for (const name of ["cache-control", "cdn-cache-control", "cloudflare-cdn-cache-control"]) assert.equal(response.headers.get(name), "no-store");
  assert.equal(response.headers.get("referrer-policy"), "no-referrer");
  assert.equal(response.headers.get("x-content-type-options"), "nosniff");
  assert.match(response.headers.get("vary")!, /Cookie/);
  assert.match(response.headers.get("content-security-policy")!, /script-src 'none'/);
  assert.match(response.headers.get("content-security-policy")!, /frame-ancestors 'none'/);
  assert.equal(response.headers.has("set-cookie"), false);
}
function dateFragment(seconds: number): string { return new Date(seconds * 1000).toISOString().slice(0, 19); }

test("lifecycle inventory uses only the current account endpoint and preserves full u64 identity", async () => {
  const { context, calls } = harness();
  const response = await handleAccountSettings(get(), context);
  assert.equal(response.status, 200); assertPrivate(response);
  const html = await response.text();
  assert.ok(html.includes("Account " + ACCOUNT));
  assert.ok(html.includes(REPOSITORY)); assert.ok(html.includes(ROUTE));
  assert.match(html, /Owned repositories/);
  assert.ok(html.includes('action="/account/close"'));
  assert.ok(html.includes('name="confirmation"'));
  assert.match(html, /web-account-close-[0-9a-f]{32}/);
  assert.ok(!html.includes('action="/account/close/cancel"'));
  assert.ok(!html.includes('href="' + ROUTE + '"'));
  assert.doesNotMatch(html, /href="\/forge\/|href="[^"]*\/export/);
  assert.ok(!html.includes(SESSION));
  assert.deepEqual(calls.map(({ path, method }) => ({ path, method })), [{ path: "", method: "GET" }]);
});

test("read-only notices are escaped and keep closure available without offering an active-state override", async () => {
  const reason = '<img src=x onerror="alert(1)">';
  const { context } = harness(() => nativeJson(readOnly({
    read_only_notice: { changed_by: OPERATOR, changed_at: String(NOW - 3600), reason },
  })));
  const response = await handleAccountSettings(get(), context);
  assert.equal(response.status, 200); assertPrivate(response);
  const html = await response.text();
  assert.match(html, /&lt;img src=x onerror=&quot;alert\(1\)&quot;&gt;/);
  assert.doesNotMatch(html, /<img|<script/);
  assert.ok(html.includes(OPERATOR));
  assert.ok(html.includes(dateFragment(NOW - 3600)));
  assert.ok(html.includes('action="/account/close"'));
  assert.ok(!html.includes('action="/account/close/cancel"'));
  assert.doesNotMatch(html, /action="[^"]*(?:restore|activate)/);
});

test("closing notices show canonical dates and offer cancellation only before the deadline", async () => {
  for (const offset of [1, 0, -1]) {
    const deletion = NOW + offset;
    const { context, calls } = harness(() => nativeJson(closing({
      requested_at: String(deletion - NOTICE), deletion_date: String(deletion),
      prior_read_only: true, reason: '<script>close</script>',
    })));
    const response = await handleAccountSettings(get(), context);
    assert.equal(response.status, 200); assertPrivate(response);
    const html = await response.text();
    assert.ok(html.includes(dateFragment(deletion)));
    assert.match(html, /&lt;script&gt;close&lt;\/script&gt;/);
    assert.doesNotMatch(html, /<script/);
    assert.equal(html.includes('action="/account/close/cancel"'), offset > 0);
    assert.ok(!html.includes('action="/account/close"'));
    assert.match(html, /separate.*retention|retention.*decision/i);
    assert.equal(calls.length, 1);
  }
});

test("deleted-state records are displayed without close or cancel controls", async () => {
  const { context } = harness(() => nativeJson(deleted()));
  const response = await handleAccountSettings(get(), context);
  assert.equal(response.status, 200); assertPrivate(response);
  const html = await response.text();
  assert.match(html, /deleted/i);
  assert.ok(html.includes(dateFragment(NOW - 1)));
  assert.ok(!html.includes('action="/account/close"'));
  assert.ok(!html.includes('action="/account/close/cancel"'));
});

test("closure sends only confirmed intent fields and uses the native seven-day receipt and clock", async () => {
  for (const initial of [account(), readOnly()]) {
    const { context, calls } = harness((call) => call.method === "GET" ? nativeJson(initial) : closeReceipt());
    const response = await handleAccountSettings(post(false, form(false, { reason: "  " + CLOSE_REASON + "  " })), context);
    assert.equal(response.status, 200); assertPrivate(response);
    const html = await response.text();
    assert.ok(html.includes(dateFragment(SERVER_NOW)));
    assert.ok(html.includes(dateFragment(SERVER_NOW + NOTICE)));
    assert.ok(!html.includes(dateFragment(NOW + NOTICE)));
    assert.match(html, /separate.*retention|retention.*decision/i);
    assert.ok(!html.includes(SESSION));
    assert.equal(writes(calls).length, 1);
    assert.equal(writes(calls)[0]!.path, "/close");
    assert.deepEqual(writes(calls)[0]!.body, { idempotency_key: CLOSE_KEY, reason: CLOSE_REASON });
    assert.ok(calls.filter((call) => call.method === "GET").every((call) => call.path === ""));
  }
});

test("cancellation preserves prior read-only state and returns to the canonical status page", async () => {
  for (const priorReadOnly of [false, true]) {
    let current = closing({ prior_read_only: priorReadOnly });
    const { context, calls } = harness((call) => {
      if (call.method === "GET") return nativeJson(current);
      current = priorReadOnly ? readOnly({ read_only_notice: {
        changed_by: PRINCIPAL, changed_at: String(NOW), reason: CANCEL_REASON,
      } }) : account();
      return cancelReceipt({ state: priorReadOnly ? "read_only" : "active" });
    });
    const response = await handleAccountSettings(post(true), context);
    assert.equal(response.status, 303); assertPrivate(response);
    assert.equal(response.headers.get("location"), "/account/lifecycle");
    if (priorReadOnly) assert.match(await response.text(), /remains read-only|writes stay disabled/i);
    assert.equal(writes(calls).length, 1);
    assert.equal(writes(calls)[0]!.path, "/close/cancel");
    assert.deepEqual(writes(calls)[0]!.body, { idempotency_key: CANCEL_KEY, reason: CANCEL_REASON });
    const refreshed = await handleAccountSettings(get(), context);
    assert.equal(refreshed.status, 200);
    const html = await refreshed.text();
    assert.ok(!html.includes('action="/account/close/cancel"'));
    if (priorReadOnly) assert.match(html, /read.only/i);
    assert.equal(writes(calls).length, 1);
  }
});

test("stale lifecycle forms cannot mutate disallowed account states or an expired cancellation window", async () => {
  const invalid: Array<{ cancel: boolean; current: RecordBody }> = [
    { cancel: false, current: closing() }, { cancel: false, current: deleted() },
    { cancel: true, current: account() }, { cancel: true, current: readOnly() }, { cancel: true, current: deleted() },
    ...[0, -1].map((offset) => ({ cancel: true, current: closing({
      requested_at: String(NOW + offset - NOTICE), deletion_date: String(NOW + offset),
    }) })),
  ];
  for (const { cancel, current } of invalid) {
    const { context, calls } = harness(() => nativeJson(current));
    const response = await handleAccountSettings(post(cancel), context);
    assert.ok(response.status >= 400 && response.status < 500);
    assertPrivate(response); assert.equal(writes(calls).length, 0);
  }
});

test("lifecycle mutations require exact origin and a valid session before any native request", async () => {
  const invalidHeaders: Array<Record<string, string | null>> = [
    { origin: null }, { origin: "null" }, { origin: "https://other.test" }, { origin: PUBLIC + "/" },
    { "sec-fetch-site": "cross-site" }, { "sec-fetch-site": "same-site" }, { "sec-fetch-site": "none" },
  ];
  for (const cancel of [false, true]) {
    for (const headers of invalidHeaders) {
      const { context, calls } = harness();
      const response = await handleAccountSettings(post(cancel, form(cancel), headers), context);
      assert.equal(response.status, 403); assert.equal(calls.length, 0); assertPrivate(response);
    }
    for (const sessionToken of [null, "", "fg_pat_" + "33".repeat(32), SESSION + "\n"]) {
      const { context, calls } = harness(undefined, { sessionToken });
      const response = await handleAccountSettings(post(cancel), context);
      assert.equal(response.status, 401); assert.equal(calls.length, 0);
    }
    const { context, calls } = harness();
    const response = await handleAccountSettings(post(cancel, form(cancel), { authorization: "Bearer " + SESSION }), context);
    assert.equal(response.status, 401); assert.equal(calls.length, 0);
  }
  const { context } = harness((call) => call.method === "GET" ? nativeJson(account()) : closeReceipt());
  assert.equal((await handleAccountSettings(post(false, form(), { "sec-fetch-site": null }), context)).status, 200);
});

test("lifecycle forms reject authority injection, date selection, duplicates, invalid keys and unconfirmed closure", async () => {
  for (const cancel of [false, true]) {
    const invalid = [
      ...["account_number", "principal_id", "deletion_date", "notice_period_secs", "nativeOrigin", "tx_id"].map((name) => form(cancel, { [name]: "1" })),
      form(cancel, { idempotency_key: cancel ? CLOSE_KEY : CANCEL_KEY }),
      form(cancel, { idempotency_key: (cancel ? CANCEL_KEY : CLOSE_KEY) + "\n" }),
      form(cancel, { reason: " " }), form(cancel, { reason: "bad\nreason" }),
      form(cancel, { reason: "bad\u0085reason" }), form(cancel, { reason: "é".repeat(129) }),
      form(cancel, { reason: " ".repeat(256) + "x" }),
      form(cancel) + "&reason=again", form(cancel) + "&idempotency_key=again",
      form(cancel).replace("reason=" + encodeURIComponent(cancel ? CANCEL_REASON : CLOSE_REASON).replace(/%20/g, "+"), "reason=%FF"),
      form(cancel).replace(/idempotency_key=[^&]+&?/, ""),
    ];
    if (cancel) invalid.push(form(true, { confirmation: "CLOSE" }));
    else for (const confirmation of ["", "close", " CLOSE", "CLOSE ", "CLOSE\n"]) invalid.push(form(false, { confirmation }));
    for (const body of invalid) {
      const { context, calls } = harness();
      const response = await handleAccountSettings(post(cancel, body), context);
      assert.equal(response.status, 400, body);
      assert.equal(calls.length, 0, body);
    }
  }
});

test("a valid reason at the 256-byte UTF-8 boundary is submitted intact", async () => {
  const reason = "é".repeat(128);
  const { context, calls } = harness((call) => call.method === "GET" ? nativeJson(account()) : closeReceipt({ reason }));
  const response = await handleAccountSettings(post(false, form(false, { reason })), context);
  assert.equal(response.status, 200);
  assert.equal(writes(calls)[0]!.body!.reason, reason);
});

test("inconsistent or malformed canonical notices refuse before rendering or mutation", async () => {
  const bad = [
    account({ writes_permitted: false }), account({ close_notice: notice() }),
    readOnly({ read_only_notice: null }), closing({}, { close_notice: null }),
    closing({}, { read_only_notice: { changed_by: OPERATOR, changed_at: String(NOW), reason: "extra" } }),
    closing({ prior_read_only: "false" }), closing({ requested_by: "00".repeat(16) }),
    closing({ deletion_date: String(NOW - 3600 + NOTICE - 1) }),
    closing({ notice_period_secs: "0" }), closing({ reason: "bad\nreason" }),
    account({ account_number: "18446744073709551616" }),
    account({ principal_id: "00".repeat(16) }),
    account({ owned_repositories: [{ repository_id: "bad", route: ROUTE }] }),
    account({ owned_repositories: [{ repository_id: REPOSITORY, route: ROUTE }, { repository_id: REPOSITORY, route: ROUTE }] }),
  ];
  for (const body of bad) {
    const { context, calls } = harness(() => nativeJson(body));
    const response = await handleAccountSettings(get(), context);
    assert.equal(response.status, 502); assertPrivate(response);
    assert.ok(!(await response.text()).includes('action="/account/close"'));
    assert.equal(writes(calls).length, 0);
  }
});

test("close receipts must bind current account, principal, reason, transaction and native default schedule", async () => {
  const invalid = [
    { account_number: "1" }, { requested_by: OPERATOR }, { state: "active" },
    { schema: "other.schema" }, { tx_id: "66".repeat(32) }, { tx_id: TX + "\n" },
    { reason: "different request" }, { requested_at: "not-a-time" },
    { deletion_date: String(SERVER_NOW + NOTICE - 1) }, { deletion_date: String(SERVER_NOW + NOTICE + 1) },
    { notice_period_secs: "1", deletion_date: String(SERVER_NOW + 1) },
    { notice_period_secs: "0" }, { account_number: "18446744073709551616" },
  ];
  for (const changes of invalid) {
    const { context, calls } = harness((call) => call.method === "GET" ? nativeJson(account()) : closeReceipt(changes));
    const response = await handleAccountSettings(post(), context);
    assert.equal(response.status, 503, JSON.stringify(changes)); assertPrivate(response);
    const html = await response.text();
    assert.match(html, /Check your account status before retrying/);
    assert.doesNotMatch(html, /confirmed your closure request/);
    assert.equal(writes(calls).length, 1);
  }
});

test("cancel receipts require the current account, a confirmed cancellation and a valid restored state", async () => {
  for (const changes of [
    { account_number: "1" }, { cancelled: false }, { cancelled: "true" },
    { state: "closing" }, { state: "deleted" }, { tx_id: "not-a-transaction" }, { schema: "other.schema" },
  ]) {
    const { context, calls } = harness((call) => call.method === "GET" ? nativeJson(closing()) : cancelReceipt(changes));
    const response = await handleAccountSettings(post(true), context);
    assert.equal(response.status, 503); assertPrivate(response);
    assert.equal(response.headers.has("location"), false);
    assert.match(await response.text(), /Check your account status before retrying/);
    assert.equal(writes(calls).length, 1);
  }
});

test("cancellation cannot claim active restoration when the canonical close notice preserves read-only state", async () => {
  const { context, calls } = harness((call) => call.method === "GET"
    ? nativeJson(closing({ prior_read_only: true })) : cancelReceipt({ state: "active" }));
  const response = await handleAccountSettings(post(true), context);
  assert.equal(response.status, 503); assertPrivate(response);
  assert.equal(response.headers.has("location"), false);
  const html = await response.text();
  assert.match(html, /Check your account status before retrying/);
  assert.doesNotMatch(html, /confirmed cancellation|account is active|writes are enabled/i);
  assert.equal(writes(calls).length, 1);
});

test("lost, malformed or redirected lifecycle replies remain unconfirmed without retry or credential disclosure", async () => {
  const replies: Array<() => Response> = [
    () => { throw new Error("lost reply containing " + SESSION); },
    () => new Response("{broken", { status: 200, headers: { "content-type": "application/json" } }),
    () => new Response("upstream " + SESSION, { status: 200, headers: { "content-type": "text/html" } }),
    () => new Response("unavailable " + SESSION, { status: 503 }),
    () => new Response(null, { status: 307, headers: { location: "https://other.test/" } }),
    () => nativeJson({ schema: SCHEMA, account_number: ACCOUNT }, 201),
  ];
  for (const cancel of [false, true]) for (const reply of replies) {
    const { context, calls } = harness((call) => call.method === "GET" ? nativeJson(cancel ? closing() : account()) : reply());
    const response = await handleAccountSettings(post(cancel), context);
    assert.equal(response.status, 503); assertPrivate(response);
    const html = await response.text();
    assert.match(html, /Check your account status before retrying/);
    assert.ok(!html.includes(SESSION)); assert.ok(!html.includes("https://other.test/"));
    assert.equal(response.headers.has("location"), false);
    assert.equal(writes(calls).length, 1);
  }
});

test("native cancellation refusal after a clock or state race is final for that browser request", async () => {
  const { context, calls } = harness((call) => call.method === "GET" ? nativeJson(closing())
    : nativeJson({ schema: SCHEMA, refusal_cause: "close_cancel_window_expired", message: "private " + SESSION }, 409));
  const response = await handleAccountSettings(post(true), context);
  assert.equal(response.status, 409); assertPrivate(response);
  assert.ok(!(await response.text()).includes(SESSION));
  assert.equal(writes(calls).length, 1);
});

test("lifecycle endpoints reject wrong methods, query authority and browser credential overrides", async () => {
  for (const path of ["/account/close", "/account/close/cancel"]) {
    const { context, calls } = harness();
    assert.equal((await handleAccountSettings(new Request(PUBLIC + path), context)).status, 405);
    assert.equal(calls.length, 0);
  }
  for (const request of [
    new Request(PUBLIC + "/account/lifecycle?account_number=1"),
    new Request("https://other.test/account/lifecycle"),
    new Request(PUBLIC + "/account/lifecycle", { headers: { authorization: "Bearer " + SESSION } }),
  ]) {
    const { context, calls } = harness();
    const response = await handleAccountSettings(request, context);
    assert.ok(response.status >= 400 && response.status < 500); assert.equal(calls.length, 0);
  }
});
