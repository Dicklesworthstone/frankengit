import { AuthRefusal, hostedBrokerName, loadAuthConfig, type HostedAuthConfig, type HostedAuthEnvironment } from "./config.ts";
import { isRecord, readBoundedJson } from "./github.ts";

export const SESSION_COOKIE = "__Host-frankengit-session";
export const OAUTH_COOKIE = "__Host-frankengit-oauth";
const SESSION_TOKEN = /^fg_ses_[0-9a-f]{64}$/;
const STATE = /^[0-9a-f]{64}$/;
const U64 = /^(0|[1-9][0-9]{0,19})$/;
const MAX_U64 = (1n << 64n) - 1n;
const OAUTH_COOKIE_SECONDS = 600;
const AUTH_PATHS = new Set(["/signin", "/auth/github/start", "/auth/github/callback", "/auth/logout", "/auth/logout-all"]);

function matchesEntire(value: string, pattern: RegExp): boolean {
  return pattern.exec(value)?.[0] === value;
}

export function authResponseHeaders(contentType = "application/json; charset=utf-8"): Headers {
  return new Headers({
    "content-type": contentType,
    "cache-control": "no-store",
    "cdn-cache-control": "no-store",
    vary: "Authorization, Cookie",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
    "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
  });
}

function cookieValue(request: Request, name: string): string | null {
  const header = request.headers.get("cookie") ?? "";
  if (header.length > 8192) throw new AuthRefusal("invalid_browser_binding", 401);
  let value: string | null = null;
  for (const part of header.split(";")) {
    const cookie = part.trim();
    const index = cookie.indexOf("=");
    if ((index < 0 ? cookie : cookie.slice(0, index)) !== name) continue;
    if (index < 0 || value !== null) throw new AuthRefusal("invalid_browser_binding", 401);
    value = cookie.slice(index + 1);
  }
  return value;
}

/** A malformed or duplicate credential never degrades into an anonymous request. */
export function readSessionCookie(request: Request): string | null {
  const value = cookieValue(request, SESSION_COOKIE);
  if (value !== null && !matchesEntire(value, SESSION_TOKEN)) throw new AuthRefusal("invalid_browser_binding", 401);
  return value;
}

/** Cookie-authenticated mutations require an actual exact Origin, not a fetch-site hint. */
export function requireSameOrigin(request: Request, publicOrigin: string): void {
  if (new URL(request.url).origin !== publicOrigin || request.headers.get("origin") !== publicOrigin || ["cross-site", "same-site"].includes(request.headers.get("sec-fetch-site") ?? "")) {
    throw new AuthRefusal("csrf_origin_denied", 403);
  }
}

function randomHex(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(32)), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function setCookie(name: string, value: string, maxAge: number): string {
  return `${name}=${value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${maxAge}`;
}

function redirect(location: string, cookies: string[] = []): Response {
  const headers = authResponseHeaders("text/plain; charset=utf-8");
  headers.set("location", location);
  for (const cookie of cookies) headers.append("set-cookie", cookie);
  return new Response(null, { status: 303, headers });
}

const SAFE_MESSAGES: Record<string, string> = {
  auth_configuration_unavailable: "Sign-in is not configured for this deployment.",
  invalid_oauth_request: "The sign-in request is invalid. Start again from the sign-in page.",
  invalid_browser_binding: "This sign-in does not belong to this browser. Start again from the sign-in page.",
  csrf_origin_denied: "This request must come from the same site.",
  method_not_allowed: "This route does not support that request method.",
  request_too_large: "The sign-in request is too large.",
  auth_flow_conflict: "The sign-in could not be completed. Start again from the sign-in page.",
  auth_rate_limited: "Too many sign-in attempts. Try again later.",
  sign_in_refused: "The sign-in could not be completed. An active, provisioned account is required.",
  sign_in_unavailable: "Sign-in is temporarily unavailable. Try again later.",
  session_end_unconfirmed: "Sign-out could not be confirmed. Retry sign-out to end the server session.",
  all_sessions_end_unconfirmed: "Sign-out everywhere could not be confirmed. Retry, or sign in again if this session is no longer active.",
};

function refusal(error: unknown, clearBinding: boolean): Response {
  const known = error instanceof AuthRefusal && Object.hasOwn(SAFE_MESSAGES, error.code);
  const code = known ? error.code : "sign_in_unavailable";
  const status = known && error instanceof AuthRefusal && [400, 401, 403, 405, 409, 413, 429, 503].includes(error.status) ? error.status : 503;
  const headers = authResponseHeaders();
  if (clearBinding) headers.append("set-cookie", setCookie(OAUTH_COOKIE, "", 0));
  if (status === 429) headers.set("retry-after", "60");
  return new Response(JSON.stringify({ error: SAFE_MESSAGES[code], refusal_cause: code }), { status, headers });
}

async function brokerRequest(env: HostedAuthEnvironment, config: HostedAuthConfig, path: "/start" | "/callback", body: unknown, signal: AbortSignal): Promise<unknown> {
  const namespace = env.HOSTED_SIGNIN;
  if (!namespace) throw new AuthRefusal("auth_configuration_unavailable", 503);
  const broker = namespace.get(namespace.idFromName(hostedBrokerName(config)));
  const response = await broker.fetch(new Request(`https://hosted-signin.invalid${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    signal,
  }));
  if (response.status !== 200) {
    // Internal refusal details can contain identity or recovery information. Only a
    // fixed public code crosses the browser boundary, even if a dependency misbehaves.
    await response.body?.cancel().catch(() => {});
    if (response.status === 429) throw new AuthRefusal("auth_rate_limited", 429);
    if (response.status === 409) throw new AuthRefusal("auth_flow_conflict", 409);
    if ([400, 401, 403].includes(response.status)) throw new AuthRefusal("sign_in_refused", 401);
    throw new AuthRefusal("sign_in_unavailable", 503);
  }
  return readBoundedJson(response, 8192, signal);
}

function assertAuthorizationUrl(value: unknown, config: HostedAuthConfig, state: string): string {
  if (typeof value !== "string" || value.length > 4096) throw new AuthRefusal("sign_in_unavailable", 503);
  const url = new URL(value);
  const expected = new Set(["client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "allow_signup"]);
  if (url.origin !== "https://github.com" || url.pathname !== "/login/oauth/authorize" || url.username || url.password || url.hash || Array.from(url.searchParams.keys()).some((key) => !expected.has(key) || url.searchParams.getAll(key).length !== 1) || url.searchParams.get("client_id") !== config.githubClientId || url.searchParams.get("redirect_uri") !== `${config.publicOrigin}/auth/github/callback` || url.searchParams.get("scope") !== "user:email" || url.searchParams.get("state") !== state || url.searchParams.get("code_challenge_method") !== "S256" || !/^[A-Za-z0-9_-]{43}$/.test(url.searchParams.get("code_challenge") ?? "") || url.searchParams.get("allow_signup") !== "false") {
    throw new AuthRefusal("sign_in_unavailable", 503);
  }
  return url.toString();
}

function decimal(value: unknown, positive = true): bigint {
  if (typeof value !== "string" || !U64.test(value)) throw new AuthRefusal("sign_in_unavailable", 503);
  const number = BigInt(value);
  if (number > MAX_U64 || number.toString() !== value || (positive && number === 0n)) throw new AuthRefusal("sign_in_unavailable", 503);
  return number;
}

function sessionCookie(credential: unknown, config: HostedAuthConfig): string {
  if (!isRecord(credential) || credential.kind !== "account_session" || typeof credential.token !== "string" || !matchesEntire(credential.token, SESSION_TOKEN) || typeof credential.principal_id !== "string" || !matchesEntire(credential.principal_id, /^[0-9a-f]{32}$/) || /^0+$/.test(credential.principal_id)) {
    throw new AuthRefusal("sign_in_unavailable", 503);
  }
  decimal(credential.account_number);
  decimal(credential.session_id);
  const issued = decimal(credential.issued_at);
  const expires = decimal(credential.expires_at);
  const now = BigInt(Math.floor(Date.now() / 1000));
  if (issued > now + 60n || expires <= now || expires <= issued || expires - issued > BigInt(config.sessionSeconds) || expires - now > BigInt(config.sessionSeconds) + 60n) {
    throw new AuthRefusal("sign_in_unavailable", 503);
  }
  return setCookie(SESSION_COOKIE, credential.token, Number(expires - now));
}

async function discardUnusedBody(request: Request): Promise<void> {
  const length = request.headers.get("content-length");
  // These forms have no input body. Cancel a streamed body without ever allocating
  // it; the only mutation inputs come from the pinned config and browser cookies.
  await request.body?.cancel().catch(() => {});
  if (length !== null && (!/^[0-9]+$/.test(length) || Number(length) > 4096)) throw new AuthRefusal("request_too_large", 413);
}

async function endSession(request: Request, config: HostedAuthConfig, scope: "current" | "all"): Promise<Response> {
  requireSameOrigin(request, config.publicOrigin);
  await discardUnusedBody(request);
  const all = scope === "all";
  const refusalCode = all ? "all_sessions_end_unconfirmed" : "session_end_unconfirmed";
  const token = readSessionCookie(request);
  const cookies = [setCookie(SESSION_COOKIE, "", 0), setCookie(OAUTH_COOKIE, "", 0)];
  if (!token && all) throw new AuthRefusal(refusalCode, 503);
  if (!token) return redirect(`${config.publicOrigin}/signin`, cookies);
  const controller = new AbortController();
  const abort = () => controller.abort();
  request.signal.addEventListener("abort", abort, { once: true });
  if (request.signal.aborted) abort();
  const timer = setTimeout(abort, 15_000);
  try {
    const response = await fetch(`${config.forgeOrigin}${config.forgeRoute}/api/v1/account/sessions/${all ? "end-all" : "end"}`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        accept: "application/json",
        origin: config.publicOrigin,
        "cache-control": "no-store",
      },
      body: JSON.stringify({
        reason: all ? "signed out everywhere from hosted account" : "signed out from hosted account",
        idempotency_key: `${all ? "hosted-signout-all" : "hosted-signout"}-${randomHex()}`,
      }),
      redirect: "manual",
      cache: "no-store",
      signal: controller.signal,
    });
    if (response.status === 401) {
      // An access gateway or proxy can also return 401. Only the bounded native
      // account API refusal establishes that this session is already unusable.
      const mediaType = (response.headers.get("content-type") ?? "").split(";", 1)[0]?.trim().toLowerCase();
      if (mediaType !== "application/json") {
        await response.body?.cancel().catch(() => {});
        throw new AuthRefusal(refusalCode, 503);
      }
      const result = await readBoundedJson(response, 8192, controller.signal);
      if (!isRecord(result) || result.schema !== "frankengit.account-api.v1" || result.outcome !== "refused" || typeof result.refusal_cause !== "string" || !["unauthenticated", "session_expired", "session_revoked"].includes(result.refusal_cause)) {
        throw new AuthRefusal(refusalCode, 503);
      }
      // Current-session rejection cannot establish that any other session ended.
      // Sign-out everywhere requires its own explicit committed receipt.
      if (all) throw new AuthRefusal(refusalCode, 503);
      return redirect(`${config.publicOrigin}/signin`, cookies);
    }
    if (response.status !== 200) {
      await response.body?.cancel().catch(() => {});
      throw new AuthRefusal(refusalCode, 503);
    }
    const result = await readBoundedJson(response, 8192, controller.signal);
    if (!isRecord(result) || result.schema !== "frankengit.account-api.v1" || result[all ? "ended_all" : "ended"] !== true || result[all ? "ended" : "ended_all"] !== undefined || typeof result.tx_id !== "string" || !matchesEntire(result.tx_id, /^frankengit\/ref-txn\/v2\/v(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})\/alg:[1-9][0-9]{0,4}\/[0-9a-f]{64}$/)) {
      throw new AuthRefusal(refusalCode, 503);
    }
    return redirect(`${config.publicOrigin}/signin`, cookies);
  } catch {
    // A timeout/503 may follow commit. Retain the cookie for a deliberate retry,
    // which either confirms the requested operation or requires fresh sign-in.
    throw new AuthRefusal(refusalCode, 503);
  } finally {
    clearTimeout(timer);
    request.signal.removeEventListener("abort", abort);
  }
}

const SIGN_IN_HTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in · FrankenGit</title><style>body{font:18px/1.6 system-ui,sans-serif;max-width:38rem;margin:10vh auto;padding:1.5rem;color:#17202a}button{font:inherit;padding:.65rem 1rem;cursor:pointer}a{color:#234b9b}</style></head><body><main><h1>Sign in to FrankenGit</h1><p>Use the GitHub identity linked to your provisioned FrankenGit account. Your GitHub account must have a verified email address.</p><form method="post" action="/auth/github/start"><button type="submit">Continue with GitHub</button></form><p>After signing in, you can create a scoped personal access token for Git and manage your existing tokens.</p><p><a href="/">Return to FrankenGit</a></p></main></body></html>`;

/** Auth never dispatches by a caller-supplied repository, provider URL, or sender key. */
export async function authRoutes(request: Request, env: HostedAuthEnvironment): Promise<Response | null> {
  const url = new URL(request.url);
  if (!AUTH_PATHS.has(url.pathname)) return null;
  let clearBinding = false;
  try {
    if (request.url.length > 4096) throw new AuthRefusal("request_too_large", 413);
    const config = loadAuthConfig(env);
    if (url.origin !== config.publicOrigin) throw new AuthRefusal("csrf_origin_denied", 403);
    if (request.headers.has("authorization")) throw new AuthRefusal("invalid_browser_binding", 401);
    const isRead = url.pathname === "/signin" || url.pathname === "/auth/github/callback";
    if (request.method !== (isRead ? "GET" : "POST")) throw new AuthRefusal("method_not_allowed", 405);
    if (url.pathname !== "/auth/github/callback" && url.search) throw new AuthRefusal("invalid_oauth_request", 400);
    if (url.pathname === "/signin") {
      if (!env.HOSTED_SIGNIN) throw new AuthRefusal("auth_configuration_unavailable", 503);
      return new Response(SIGN_IN_HTML, { headers: authResponseHeaders("text/html; charset=utf-8") });
    }
    if (url.pathname === "/auth/logout" || url.pathname === "/auth/logout-all") {
      return await endSession(request, config, url.pathname === "/auth/logout-all" ? "all" : "current");
    }
    if (url.pathname === "/auth/github/start") {
      requireSameOrigin(request, config.publicOrigin);
      await discardUnusedBody(request);
      const browserBinding = randomHex();
      const ip = request.headers.get("cf-connecting-ip");
      const clientIp = ip && ip.length <= 64 && /^[0-9a-fA-F:.]+$/.test(ip) ? ip : "unknown";
      const result = await brokerRequest(env, config, "/start", { clientIp, browserBinding }, request.signal);
      if (!isRecord(result) || typeof result.state !== "string" || !matchesEntire(result.state, STATE)) throw new AuthRefusal("sign_in_unavailable", 503);
      return redirect(assertAuthorizationUrl(result.authorizationUrl, config, result.state), [setCookie(OAUTH_COOKIE, `${result.state}.${browserBinding}`, OAUTH_COOKIE_SECONDS)]);
    }
    const params = url.searchParams;
    const allowed = new Set(["state", "code", "error", "error_description", "error_uri"]);
    if (Array.from(params.keys()).some((key) => !allowed.has(key) || params.getAll(key).length !== 1)) throw new AuthRefusal("invalid_oauth_request", 400);
    const state = params.get("state");
    const binding = cookieValue(request, OAUTH_COOKIE);
    if (!state || !matchesEntire(state, STATE) || !binding || !matchesEntire(binding, /^[0-9a-f]{64}\.[0-9a-f]{64}$/) || binding.slice(0, 64) !== state) throw new AuthRefusal("invalid_browser_binding", 401);
    clearBinding = true;
    const code = params.get("code");
    if (params.has("error") || !code || !matchesEntire(code, /^[A-Za-z0-9._~-]{1,512}$/)) throw new AuthRefusal("sign_in_refused", 401);
    const credential = await brokerRequest(env, config, "/callback", { state, browserBinding: binding.slice(65), code }, request.signal);
    return redirect(`${config.publicOrigin}/account`, [sessionCookie(credential, config), setCookie(OAUTH_COOKIE, "", 0)]);
  } catch (error) {
    return refusal(error, clearBinding);
  }
}
