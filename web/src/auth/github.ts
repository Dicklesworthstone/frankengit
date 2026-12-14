import { AuthRefusal, type HostedAuthConfig } from "./config.ts";

export type AuthFetcher = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface GithubIdentity {
  provider: "github";
  externalId: string;
  login: string;
  verifiedEmail: true;
}

interface GithubOptions {
  fetch?: AuthFetcher;
  signal?: AbortSignal;
}

const AUTHORIZE_URL = "https://github.com/login/oauth/authorize";
const TOKEN_URL = "https://github.com/login/oauth/access_token";
const API_ORIGIN = "https://api.github.com";
const USER_AGENT = "frankengit-signin (+https://github.com/Dicklesworthstone/frankengit)";
const TIMEOUT_MS = 15_000;
const VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;

function matchesEntire(value: string, pattern: RegExp): boolean {
  return pattern.exec(value)?.[0] === value;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Enforce the bound even for chunked or falsely labelled upstream responses. */
export async function readBoundedJson(response: Response, maxBytes: number, signal?: AbortSignal): Promise<unknown> {
  const length = response.headers.get("content-length");
  if (length !== null && (!/^[0-9]+$/.test(length) || Number(length) > maxBytes)) {
    await response.body?.cancel().catch(() => {});
    throw new AuthRefusal("auth_response_invalid", 503);
  }
  if (!response.body) throw new AuthRefusal("auth_response_invalid", 503);
  const reader = response.body.getReader();
  const abort = () => { void reader.cancel().catch(() => {}); };
  signal?.addEventListener("abort", abort, { once: true });
  if (signal?.aborted) abort();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) throw new AuthRefusal("auth_response_invalid", 503);
      chunks.push(value);
    }
    if (signal?.aborted) throw new AuthRefusal("auth_request_aborted", 503);
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
    try { return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)); }
    catch { throw new AuthRefusal("auth_response_invalid", 503); }
  } catch (error) {
    await reader.cancel().catch(() => {});
    throw error;
  } finally {
    signal?.removeEventListener("abort", abort);
    reader.releaseLock();
  }
}

export async function githubCodeChallenge(verifier: string): Promise<string> {
  if (!matchesEntire(verifier, VERIFIER)) throw new AuthRefusal("invalid_oauth_request", 400);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  return btoa(String.fromCharCode(...digest)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function githubAuthorizationUrl(config: HostedAuthConfig, state: string, challenge: string): string {
  if (state.length !== 64 || !/^[0-9a-f]{64}$/.test(state) || challenge.length !== 43 || !/^[A-Za-z0-9_-]{43}$/.test(challenge)) throw new AuthRefusal("invalid_oauth_request", 400);
  const url = new URL(AUTHORIZE_URL);
  url.searchParams.set("client_id", config.githubClientId);
  url.searchParams.set("redirect_uri", `${config.publicOrigin}/auth/github/callback`);
  url.searchParams.set("scope", "user:email");
  url.searchParams.set("state", state);
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", "S256");
  url.searchParams.set("allow_signup", "false");
  return url.toString();
}

/**
 * Provider authentication supplies only an immutable external identity. The broker must
 * separately resolve it against fg's canonical, active account. The access token and raw
 * email addresses never leave this function and are never stored in the durable broker.
 */
export async function authenticateGithub(
  config: HostedAuthConfig,
  input: { code: string; codeVerifier: string },
  options: GithubOptions = {},
): Promise<GithubIdentity> {
  if (!matchesEntire(input.code, /^[A-Za-z0-9._~-]{1,512}$/) || !matchesEntire(input.codeVerifier, VERIFIER)) throw new AuthRefusal("invalid_oauth_request", 400);
  const controller = new AbortController();
  const abort = () => controller.abort();
  options.signal?.addEventListener("abort", abort, { once: true });
  if (options.signal?.aborted) abort();
  const timer = setTimeout(abort, TIMEOUT_MS);
  const fetcher = options.fetch ?? fetch;
  const headers = { accept: "application/json", "user-agent": USER_AGENT, "cache-control": "no-store" };
  try {
    if (controller.signal.aborted) throw new AuthRefusal("auth_request_aborted", 503);
    const tokenResponse = await fetcher(TOKEN_URL, {
      method: "POST",
      headers: { ...headers, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: config.githubClientId,
        client_secret: config.githubClientSecret,
        code: input.code,
        redirect_uri: `${config.publicOrigin}/auth/github/callback`,
        code_verifier: input.codeVerifier,
      }),
      redirect: "manual",
      cache: "no-store",
      signal: controller.signal,
    });
    if (tokenResponse.status !== 200) {
      await tokenResponse.body?.cancel().catch(() => {});
      throw new AuthRefusal("github_authentication_unavailable", 503);
    }
    const token = await readBoundedJson(tokenResponse, 16 * 1024, controller.signal);
    if (!isRecord(token) || typeof token.access_token !== "string" || !matchesEntire(token.access_token, /^[\x21-\x7e]{1,2048}$/) || typeof token.token_type !== "string" || token.token_type.toLowerCase() !== "bearer" || token.error !== undefined) {
      throw new AuthRefusal("github_authorization_rejected", 401);
    }
    const providerHeaders = {
      ...headers,
      authorization: `Bearer ${token.access_token}`,
      accept: "application/vnd.github+json",
      "x-github-api-version": "2022-11-28",
    };
    async function githubJson(path: string): Promise<unknown> {
      const response = await fetcher(`${API_ORIGIN}${path}`, {
        headers: providerHeaders,
        redirect: "manual",
        cache: "no-store",
        signal: controller.signal,
      });
      if (response.status !== 200) {
        await response.body?.cancel().catch(() => {});
        throw new AuthRefusal("github_authentication_unavailable", 503);
      }
      return readBoundedJson(response, 128 * 1024, controller.signal);
    }
    const user = await githubJson("/user");
    if (!isRecord(user) || !Number.isSafeInteger(user.id) || (user.id as number) <= 0 || user.type !== "User" || typeof user.login !== "string" || !matchesEntire(user.login, /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/)) {
      throw new AuthRefusal("github_identity_rejected", 401);
    }
    // Bound pagination explicitly. Only a verified address from the authenticated
    // emails endpoint satisfies the requirement; /user.email is not evidence.
    for (let page = 1; page <= 5; page++) {
      const emails = await githubJson(`/user/emails?per_page=100&page=${page}`);
      if (!Array.isArray(emails) || emails.length > 100) throw new AuthRefusal("auth_response_invalid", 503);
      if (emails.some((email) => isRecord(email) && email.verified === true && typeof email.email === "string" && email.email.length <= 254 && matchesEntire(email.email, /^[^\s@]+@[^\s@]+$/))) {
        return { provider: "github", externalId: String(user.id), login: user.login, verifiedEmail: true };
      }
      if (emails.length < 100) break;
    }
    throw new AuthRefusal("github_verified_email_required", 401);
  } catch (error) {
    if (error instanceof AuthRefusal) throw error;
    throw new AuthRefusal("github_authentication_unavailable", 503);
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener("abort", abort);
  }
}
