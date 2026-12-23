import { configuredRepository, type RepositoryEnvironment } from "../visibility.ts";

/** A typed refusal contains a stable code, never provider responses or deployment secrets. */
export class AuthRefusal extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, status = 503) {
    super(code);
    this.name = "AuthRefusal";
    this.code = code;
    this.status = status;
  }
}

export interface HostedSignInNamespace {
  idFromName(name: string): unknown;
  get(id: unknown): { fetch(request: Request): Promise<Response> };
}

export interface HostedAuthEnvironment extends RepositoryEnvironment {
  AUTH_SIGNIN_ENABLED?: string;
  HOSTED_SIGNIN?: HostedSignInNamespace;
  AUTH_PUBLIC_ORIGIN?: string;
  AUTH_FORGE_SLUG?: string;
  AUTH_TENANT_ID?: string;
  AUTH_PLANE_KEY_ID?: string;
  AUTH_PLANE_SIGNING_KEY_PKCS8?: string;
  AUTH_CREDENTIAL_KEY_ID?: string;
  GITHUB_OAUTH_CLIENT_ID?: string;
  GITHUB_OAUTH_CLIENT_SECRET?: string;
  AUTH_SESSION_SECONDS?: string;
}

/** These are deployment bindings. No request parameter may select an authority or signer. */
export interface HostedAuthConfig {
  publicOrigin: string;
  forgeOrigin: string;
  forgeRoute: string;
  forgeSlug: string;
  tenantId: string;
  repositoryId: string;
  keyId: string;
  signingKeyPkcs8: string;
  credentialKeyId: string;
  githubClientId: string;
  githubClientSecret: string;
  sessionSeconds: number;
}

const HEX_ID = /^[0-9a-f]{32}$/;
const KEY_ID = /^[a-z0-9._-]{1,64}$/;
const SLUG = /^[a-z0-9][a-z0-9_-]{0,63}$/;

function invalid(): never { throw new AuthRefusal("auth_configuration_unavailable", 503); }

function required(value: unknown, pattern: RegExp): string {
  if (typeof value !== "string" || pattern.exec(value)?.[0] !== value) invalid();
  return value;
}

function publicOrigin(value: unknown): string {
  if (typeof value !== "string" || value.length > 2048) invalid();
  try {
    const origin = new URL(value);
    if (origin.protocol !== "https:" || origin.username || origin.password || origin.pathname !== "/" || origin.search || origin.hash) invalid();
    if (value !== origin.origin && value !== `${origin.origin}/`) invalid();
    return origin.origin;
  } catch { return invalid(); }
}

function signingKey(value: unknown): string {
  const encoded = required(value, /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/);
  if (encoded.length < 64 || encoded.length > 1024) invalid();
  try {
    const bytes = atob(encoded);
    // The signing client imports this bounded DER as an Ed25519 PKCS#8 key. Validate
    // canonical base64 here; importKey owns algorithm and ASN.1 validation.
    if (bytes.length < 48 || bytes.length > 768 || btoa(bytes) !== encoded) invalid();
  } catch { invalid(); }
  return encoded;
}

/**
 * Single deployment toggle gating hosted sign-in and account routes.
 * Setting `AUTH_SIGNIN_ENABLED="false"` (or any value other than `"true"`)
 * makes every `/signin`, `/auth/*`, and `/account*` route fail closed as
 * unavailable without calling the Durable Object or upstream forge.
 */
export function signInEnabled(env: HostedAuthEnvironment): boolean {
  return env.AUTH_SIGNIN_ENABLED === undefined || env.AUTH_SIGNIN_ENABLED === "true";
}

export function loadAuthConfig(env: HostedAuthEnvironment): HostedAuthConfig {
  if (!signInEnabled(env)) invalid();
  const origin = publicOrigin(env.AUTH_PUBLIC_ORIGIN);
  const forgeSlug = required(env.AUTH_FORGE_SLUG ?? "frankengit", SLUG);
  const binding = configuredRepository(env, forgeSlug);
  if (!binding || !HEX_ID.test(binding.repositoryId) || /^0+$/.test(binding.repositoryId)) invalid();
  const upstream = new URL(binding.origin);
  // A plaintext endpoint is usable only for a colocated local fg listener. Remote
  // transports carry session secrets and therefore require authenticated TLS.
  if (upstream.protocol !== "https:" && !(upstream.protocol === "http:" && ["127.0.0.1", "[::1]"].includes(upstream.hostname))) invalid();
  const tenantId = required(env.AUTH_TENANT_ID, HEX_ID);
  if (/^0+$/.test(tenantId)) invalid();
  const credentialKeyId = required(env.AUTH_CREDENTIAL_KEY_ID, /^[0-9a-f]{64}$/);
  if (/^0+$/.test(credentialKeyId)) invalid();
  const seconds = env.AUTH_SESSION_SECONDS ?? "3600";
  if (!/^[1-9][0-9]{0,4}$/.test(seconds)) invalid();
  const sessionSeconds = Number(seconds);
  if (!Number.isSafeInteger(sessionSeconds) || sessionSeconds > 86400 || String(sessionSeconds) !== seconds) invalid();
  return {
    publicOrigin: origin,
    forgeOrigin: binding.origin,
    forgeRoute: binding.route,
    forgeSlug,
    tenantId,
    repositoryId: binding.repositoryId,
    keyId: required(env.AUTH_PLANE_KEY_ID, KEY_ID),
    signingKeyPkcs8: signingKey(env.AUTH_PLANE_SIGNING_KEY_PKCS8),
    credentialKeyId,
    githubClientId: required(env.GITHUB_OAUTH_CLIENT_ID, /^[A-Za-z0-9_.-]{1,128}$/),
    githubClientSecret: required(env.GITHUB_OAUTH_CLIENT_SECRET, /^[\x21-\x7e]{1,256}$/),
    sessionSeconds,
  };
}

/** A single durable sender owns this exact tenant, repository, and signing-key tuple. */
export function hostedBrokerName(config: HostedAuthConfig): string {
  return `frankengit-hosted-signin-v1:${config.tenantId}:${config.repositoryId}:${config.keyId}`;
}
