// Generated pages and edge routing are derived views. Only fg's current, authenticated
// visibility answer can permit disclosure; a stored page or an old successful probe cannot.
export interface RepositoryBinding {
  origin: string;
  route: string;
  repositoryId: string;
}

export interface ConfiguredRepository extends RepositoryBinding {
  /** Used only for the visibility probe, never attached to a caller's repository request. */
  token: string;
}

export interface RepositoryEnvironment {
  FORGE_ORIGIN?: string;
  FORGE_ROUTE?: string;
  FORGE_REPOSITORY_ID?: string;
  FORGE_TOKEN?: string;
  /** Trusted deployment configuration, never read from generated pages or request input. */
  FORGE_REPOSITORIES?: string | Record<string, unknown>;
}

export interface PublicRepositoryVisibility {
  type: "repository_visibility";
  schema_version: 1;
  repository_id: string;
  route: string;
  visibility: "public";
  version: number;
  controlled: true;
  account_state: "active" | "read_only";
  deletion_date: null;
}

const REPOSITORY_ID = /^[0-9a-f]{32}$/;
const SLUG = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const MAX_VISIBILITY_BYTES = 8192;
const VISIBILITY_TIMEOUT_MS = 6000;

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Reject URL normalization tricks: fg must answer for this exact configured route. */
export function repositoryBinding(value: unknown): RepositoryBinding | null {
  if (!record(value) || typeof value.origin !== "string" || typeof value.route !== "string" || typeof value.repositoryId !== "string") return null;
  if (!REPOSITORY_ID.test(value.repositoryId) || !/^\/[A-Za-z0-9._/-]+$/.test(value.route)) return null;
  if (value.route.split("/").slice(1).some((part) => !part || part === "." || part === "..")) return null;
  try {
    const origin = new URL(value.origin);
    if (!['http:', 'https:'].includes(origin.protocol) || origin.username || origin.password || origin.pathname !== "/" || origin.search || origin.hash) return null;
    return { origin: origin.origin, route: value.route, repositoryId: value.repositoryId };
  } catch {
    return null;
  }
}

/** A present mapping is authoritative, including when malformed or missing the requested slug. */
export function configuredRepository(env: RepositoryEnvironment, slug: string): ConfiguredRepository | null {
  if (!SLUG.test(slug)) return null;
  let entry: Record<string, unknown>;
  if (env.FORGE_REPOSITORIES !== undefined) {
    let mapping: unknown = env.FORGE_REPOSITORIES;
    try {
      if (typeof mapping === "string") mapping = JSON.parse(mapping);
    } catch {
      return null;
    }
    if (!record(mapping) || !Object.hasOwn(mapping, slug) || !record(mapping[slug])) return null;
    entry = mapping[slug];
  } else {
    if (slug !== "frankengit" || typeof env.FORGE_ROUTE !== "string") return null;
    entry = {
      route: env.FORGE_ROUTE,
      repositoryId: env.FORGE_REPOSITORY_ID ?? env.FORGE_ROUTE.match(/\/([0-9a-f]{32})\.git$/)?.[1],
    };
  }
  const binding = repositoryBinding({ ...entry, origin: entry.origin ?? env.FORGE_ORIGIN });
  const token = entry.token ?? env.FORGE_TOKEN ?? "";
  if (!binding || typeof token !== "string" || /[\r\n]/.test(token)) return null;
  return { ...binding, token: token.trim() };
}

export interface VisibilityOptions {
  fetch?: typeof fetch;
  signal?: AbortSignal;
  timeoutMs?: number;
}

export type VisibilityPermitStage =
  | "preflight"
  | "batch_write"
  | "batch_retry"
  | "post_batch_commit"
  | "final_frame"
  | "permit_check";

export interface RequireVisibilityOptions extends VisibilityOptions {
  stage?: VisibilityPermitStage;
}

export type VisibilityPermitPhase =
  | "local_binding"
  | "transport"
  | "http_status"
  | "response_body"
  | "schema_validation"
  | "binding_match"
  | "policy_denial";

export type VisibilityRefusalClass =
  | "invalid_binding"
  | "missing_or_invalid_token"
  | "request_aborted"
  | "request_timeout"
  | "network_error"
  | "redirect_refused"
  | "http_unauthorized"
  | "http_forbidden"
  | "http_not_found"
  | "http_rate_limited"
  | "http_server_error"
  | "http_unexpected_status"
  | "response_too_large"
  | "response_body_missing"
  | "response_invalid_utf8_or_json"
  | "unsupported_schema_version"
  | "malformed_metadata"
  | "route_or_repository_mismatch"
  | "repository_not_controlled"
  | "repository_not_public"
  | "owner_account_not_permitted"
  | "deletion_scheduled";

/**
 * Strictly closed-vocabulary operator diagnostic. Never carries raw bodies, tokens, headers,
 * redirects, user identities, repository names/IDs, routes, or private metadata values.
 */
export interface VisibilityRefusalDiagnostic {
  readonly phase: VisibilityPermitPhase;
  readonly reasonClass: VisibilityRefusalClass;
  readonly httpStatus?: number;
  readonly remedy: string;
}

export type VisibilityPermitResult =
  | { readonly permitted: true; readonly visibility: PublicRepositoryVisibility }
  | { readonly permitted: false; readonly diagnostic: VisibilityRefusalDiagnostic };

const REFUSAL_PREFIX =
  "Refusing generated pages: fg did not confirm this exact repository is currently public with an active or read-only owner.";

const REMEDIES: Record<VisibilityRefusalClass, string> = {
  invalid_binding: "Verify the configured forge origin, exact repository route, and 32-hex repositoryId.",
  missing_or_invalid_token: "Provide a readable, non-empty single-line read-only visibility probe token in tokenFile.",
  request_aborted: "Caller cancelled the visibility check; retry only with a fresh permit when ready.",
  request_timeout: "Verify fg reachability and responsiveness on /api/v1/visibility, then retry with a fresh permit.",
  network_error: "Check that fg serve-http is running and reachable at the configured origin, then retry.",
  redirect_refused: "Configure the exact direct fg origin and route without HTTP redirects.",
  http_unauthorized: "Check or rotate the visibility probe token and confirm fg recognizes this repository binding.",
  http_forbidden: "Confirm the visibility probe credential has read visibility permission for this repository.",
  http_not_found: "Verify fg serves /api/v1/visibility at the configured route and is not an older binary lacking the visibility contract.",
  http_rate_limited: "Wait for the forge rate-limit window to clear, then retry with a fresh permit.",
  http_server_error: "Inspect fg serve-http health and logs, then retry once /api/v1/visibility returns HTTP 200.",
  http_unexpected_status: "Inspect fg serve-http routing and confirm /api/v1/visibility returns HTTP 200 with canonical v1 JSON.",
  response_too_large: "Ensure /api/v1/visibility returns only the bounded canonical v1 JSON document (<= 8192 bytes).",
  response_body_missing: "Ensure fg returns a readable JSON response body for /api/v1/visibility.",
  response_invalid_utf8_or_json: "Ensure /api/v1/visibility returns valid UTF-8 JSON rather than HTML, plain text, or truncated bytes.",
  unsupported_schema_version: "Align fg and the page generator on canonical repository_visibility schema_version 1; do not bypass the visibility check.",
  malformed_metadata: "Confirm fg returns the complete canonical repository_visibility v1 metadata contract.",
  route_or_repository_mismatch: "Verify the configured repositoryId and exact route match the canonical repository served by fg.",
  repository_not_controlled: "Repository is not under canonical account visibility control; leave generated pages unpublished until visibility control is active.",
  repository_not_public: "Repository is not public (privacy stop); leave generated pages unpublished.",
  owner_account_not_permitted: "Owner account state does not permit public page publication (privacy stop); leave generated pages unpublished.",
  deletion_scheduled: "Repository or owner is scheduled for deletion (privacy stop); leave generated pages unpublished.",
};

function deny(
  phase: VisibilityPermitPhase,
  reasonClass: VisibilityRefusalClass,
  httpStatus?: number,
): VisibilityPermitResult {
  const validStatus =
    typeof httpStatus === "number" && Number.isInteger(httpStatus) && httpStatus >= 100 && httpStatus <= 599
      ? httpStatus
      : undefined;
  const diagnostic: VisibilityRefusalDiagnostic =
    validStatus === undefined
      ? { phase, reasonClass, remedy: REMEDIES[reasonClass] }
      : { phase, reasonClass, httpStatus: validStatus, remedy: REMEDIES[reasonClass] };
  return { permitted: false, diagnostic };
}

/** Bounded single-line operator diagnostic for local generator stderr only; never send over HTTP. */
export function formatVisibilityRefusal(
  diagnostic: VisibilityRefusalDiagnostic,
  stage: VisibilityPermitStage = "permit_check",
): string {
  const status = diagnostic.httpStatus === undefined ? "" : ` status=${diagnostic.httpStatus}`;
  return `${REFUSAL_PREFIX} [stage=${stage} phase=${diagnostic.phase} class=${diagnostic.reasonClass}${status}] remedy: ${diagnostic.remedy}`;
}

export class PublicRepositoryPermitError extends Error {
  readonly stage: VisibilityPermitStage;
  readonly diagnostic: VisibilityRefusalDiagnostic;

  constructor(diagnostic: VisibilityRefusalDiagnostic, stage: VisibilityPermitStage = "permit_check") {
    super(formatVisibilityRefusal(diagnostic, stage));
    this.name = "PublicRepositoryPermitError";
    this.stage = stage;
    this.diagnostic = diagnostic;
  }
}

class BoundedBodyError extends Error {
  readonly phase: VisibilityPermitPhase;
  readonly reasonClass: VisibilityRefusalClass;

  constructor(phase: VisibilityPermitPhase, reasonClass: VisibilityRefusalClass) {
    super(reasonClass);
    this.phase = phase;
    this.reasonClass = reasonClass;
  }
}

async function boundedJson(response: Response, signal: AbortSignal, isCallerAborted: () => boolean): Promise<unknown> {
  const length = response.headers.get("content-length");
  if (length !== null && (!/^[0-9]+$/.test(length) || Number(length) > MAX_VISIBILITY_BYTES)) {
    await response.body?.cancel().catch(() => {});
    throw new BoundedBodyError("response_body", "response_too_large");
  }
  if (!response.body) throw new BoundedBodyError("response_body", "response_body_missing");
  const reader = response.body.getReader();
  const abort = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener("abort", abort, { once: true });
  if (signal.aborted) abort();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_VISIBILITY_BYTES) throw new BoundedBodyError("response_body", "response_too_large");
      chunks.push(value);
    }
  } catch (error) {
    await reader.cancel().catch(() => {});
    throw error;
  } finally {
    signal.removeEventListener("abort", abort);
    reader.releaseLock();
  }
  if (signal.aborted) {
    throw new BoundedBodyError("transport", isCallerAborted() ? "request_aborted" : "request_timeout");
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new BoundedBodyError("response_body", "response_invalid_utf8_or_json");
  }
}

function classifyHttpStatus(response: Response): VisibilityPermitResult {
  if (response.type === "opaqueredirect" || (response.status >= 300 && response.status <= 399)) {
    return deny("http_status", "redirect_refused", response.status);
  }
  if (response.status === 401) return deny("http_status", "http_unauthorized", 401);
  if (response.status === 403) return deny("http_status", "http_forbidden", 403);
  if (response.status === 404) return deny("http_status", "http_not_found", 404);
  if (response.status === 429) return deny("http_status", "http_rate_limited", 429);
  if (response.status >= 500 && response.status <= 599) return deny("http_status", "http_server_error", response.status);
  return deny("http_status", "http_unexpected_status", response.status);
}

/**
 * Single strict visibility permit evaluator shared by the edge Worker and the local generator.
 * Callers serving HTTP MUST use `readPublicRepositoryVisibility` (which collapses every refusal
 * to `null`); only the local operator generator inspects `diagnostic`.
 */
export async function checkPublicRepositoryVisibility(
  binding: RepositoryBinding,
  token: string,
  options: VisibilityOptions = {},
): Promise<VisibilityPermitResult> {
  const checked = repositoryBinding(binding);
  if (!checked) return deny("local_binding", "invalid_binding");
  if (typeof token !== "string" || !token.trim() || /[\r\n]/.test(token)) {
    return deny("local_binding", "missing_or_invalid_token");
  }
  if (options.signal?.aborted) return deny("transport", "request_aborted");
  const timeoutMs = options.timeoutMs ?? VISIBILITY_TIMEOUT_MS;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) return deny("transport", "request_timeout");

  const controller = new AbortController();
  let callerAborted = false;
  let timedOut = false;
  const abort = () => {
    if (!timedOut) callerAborted = true;
    controller.abort(options.signal?.reason);
  };
  options.signal?.addEventListener("abort", abort, { once: true });
  const timer = setTimeout(() => {
    if (!callerAborted) timedOut = true;
    controller.abort();
  }, timeoutMs);

  try {
    const response = await (options.fetch ?? fetch)(`${checked.origin}${checked.route}/api/v1/visibility`, {
      method: "GET",
      headers: {
        authorization: `Bearer ${token.trim()}`,
        accept: "application/json",
        "cache-control": "no-store",
        "user-agent": "frankengit-visibility (+https://github.com/Dicklesworthstone/frankengit)",
      },
      redirect: "manual",
      cache: "no-store",
      signal: controller.signal,
    });
    if (response.status !== 200 || response.type === "opaqueredirect") {
      await response.body?.cancel().catch(() => {});
      return classifyHttpStatus(response);
    }
    const visibility = await boundedJson(response, controller.signal, () => callerAborted);
    if (!record(visibility) || visibility.type !== "repository_visibility") {
      return deny("schema_validation", "malformed_metadata");
    }
    if (visibility.schema_version !== 1) {
      return deny("schema_validation", "unsupported_schema_version");
    }
    if (
      typeof visibility.repository_id !== "string" ||
      !REPOSITORY_ID.test(visibility.repository_id) ||
      typeof visibility.route !== "string" ||
      !visibility.route.startsWith("/") ||
      typeof visibility.controlled !== "boolean" ||
      typeof visibility.visibility !== "string" ||
      !Number.isSafeInteger(visibility.version) ||
      (visibility.version as number) < 0 ||
      !Object.hasOwn(visibility, "account_state") ||
      (visibility.account_state !== null && typeof visibility.account_state !== "string") ||
      !Object.hasOwn(visibility, "deletion_date") ||
      (visibility.deletion_date !== null && (!Number.isSafeInteger(visibility.deletion_date) || (visibility.deletion_date as number) < 0))
    ) {
      return deny("schema_validation", "malformed_metadata");
    }
    if (visibility.repository_id !== checked.repositoryId || visibility.route !== checked.route) {
      return deny("binding_match", "route_or_repository_mismatch");
    }
    if (visibility.controlled !== true) {
      return deny("policy_denial", "repository_not_controlled");
    }
    if (visibility.visibility !== "public") {
      return deny("policy_denial", "repository_not_public");
    }
    if (visibility.account_state !== "active" && visibility.account_state !== "read_only") {
      return deny("policy_denial", "owner_account_not_permitted");
    }
    if (visibility.deletion_date !== null) {
      return deny("policy_denial", "deletion_scheduled");
    }
    return {
      permitted: true,
      visibility: {
        type: "repository_visibility",
        schema_version: 1,
        repository_id: visibility.repository_id,
        route: visibility.route,
        visibility: "public",
        version: visibility.version as number,
        controlled: true,
        account_state: visibility.account_state,
        deletion_date: null,
      },
    };
  } catch (error) {
    if (error instanceof BoundedBodyError) return deny(error.phase, error.reasonClass);
    if (callerAborted) return deny("transport", "request_aborted");
    if (timedOut) return deny("transport", "request_timeout");
    return deny("transport", "network_error");
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener("abort", abort);
  }
}

/**
 * A fresh permit for one disclosure. Private, absent, inaccessible, malformed, and unavailable
 * all return null. No positive answer is cached, and redirects never carry the probe credential.
 */
export async function readPublicRepositoryVisibility(
  binding: RepositoryBinding,
  token: string,
  options: VisibilityOptions = {},
): Promise<PublicRepositoryVisibility | null> {
  const result = await checkPublicRepositoryVisibility(binding, token, options);
  return result.permitted ? result.visibility : null;
}

/** The generator refuses before reading or publishing repository data if fg cannot permit it. */
export async function requirePublicRepository(
  binding: RepositoryBinding,
  token: string,
  options: RequireVisibilityOptions = {},
): Promise<PublicRepositoryVisibility> {
  const result = await checkPublicRepositoryVisibility(binding, token, options);
  if (!result.permitted) throw new PublicRepositoryPermitError(result.diagnostic, options.stage ?? "permit_check");
  return result.visibility;
}

/** Identical response for private, absent, and unverified repositories; never disclose a name. */
export function repositoryUnavailable(request: Request): Response {
  return new Response(request.method === "HEAD" ? null : "Not found\n", {
    status: 404,
    headers: {
      "content-type": "text/plain; charset=utf-8",
      "cache-control": "no-store",
      vary: "Authorization, Cookie",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
    },
  });
}
