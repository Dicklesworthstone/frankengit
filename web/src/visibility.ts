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

interface VisibilityOptions {
  fetch?: typeof fetch;
  signal?: AbortSignal;
  timeoutMs?: number;
}

async function boundedJson(response: Response, signal: AbortSignal): Promise<unknown> {
  const length = response.headers.get("content-length");
  if (length !== null && (!/^[0-9]+$/.test(length) || Number(length) > MAX_VISIBILITY_BYTES)) throw new Error("visibility response exceeds its bound");
  if (!response.body) throw new Error("missing visibility response");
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
      if (size > MAX_VISIBILITY_BYTES) throw new Error("visibility response exceeds its bound");
      chunks.push(value);
    }
  } catch (error) {
    await reader.cancel().catch(() => {});
    throw error;
  } finally {
    signal.removeEventListener("abort", abort);
    reader.releaseLock();
  }
  if (signal.aborted) throw new Error("visibility request aborted");
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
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
  const checked = repositoryBinding(binding);
  if (!checked || typeof token !== "string" || !token.trim() || /[\r\n]/.test(token)) return null;
  const controller = new AbortController();
  const abort = () => controller.abort(options.signal?.reason);
  if (options.signal?.aborted) abort();
  options.signal?.addEventListener("abort", abort, { once: true });
  const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? VISIBILITY_TIMEOUT_MS);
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
    if (response.status !== 200) {
      await response.body?.cancel().catch(() => {});
      return null;
    }
    const visibility = await boundedJson(response, controller.signal);
    if (
      !record(visibility) || visibility.type !== "repository_visibility" || visibility.schema_version !== 1 ||
      visibility.repository_id !== checked.repositoryId || visibility.route !== checked.route ||
      visibility.controlled !== true || visibility.visibility !== "public" ||
      (visibility.account_state !== "active" && visibility.account_state !== "read_only") ||
      visibility.deletion_date !== null || !Number.isSafeInteger(visibility.version) || (visibility.version as number) < 0
    ) return null;
    return visibility as unknown as PublicRepositoryVisibility;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener("abort", abort);
  }
}

/** The generator refuses before reading or publishing repository data if fg cannot permit it. */
export async function requirePublicRepository(binding: RepositoryBinding, token: string, options: VisibilityOptions = {}): Promise<PublicRepositoryVisibility> {
  const visibility = await readPublicRepositoryVisibility(binding, token, options);
  if (!visibility) throw new Error("Refusing generated pages: fg did not confirm this exact repository is currently public with an active or read-only owner.");
  return visibility;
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
