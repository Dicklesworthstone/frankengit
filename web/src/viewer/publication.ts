import {
  repositoryBinding,
  requirePublicRepository,
  type RepositoryBinding,
  type VisibilityOptions,
  type VisibilityPermitStage,
} from "../visibility";
import { type FrameLayout, navigationSource, SLUG } from "./keys";
import type { Chrome } from "./shell";
import { Store, type StoreTarget } from "./store";

const MAX_STATUS_RESPONSE_BYTES = 64 * 1024;
const MAX_READBACK_HTML_BYTES = 2 * 1024 * 1024;

export class PublicationCompatibilityError extends Error {
  readonly requiredLayout: FrameLayout;
  readonly advertisedLayouts: readonly string[];

  constructor(message: string, requiredLayout: FrameLayout, advertisedLayouts: readonly string[]) {
    super(message);
    this.name = "PublicationCompatibilityError";
    this.requiredLayout = requiredLayout;
    this.advertisedLayouts = advertisedLayouts;
  }
}

export class PublicationReadbackError extends Error {
  readonly url: string;
  readonly status: number | null;

  constructor(message: string, url: string, status: number | null) {
    super(message);
    this.name = "PublicationReadbackError";
    this.url = url;
    this.status = status;
  }
}

export interface PublicationVerifyOptions {
  fetch?: typeof fetch;
  timeoutMs?: number;
  attempts?: number;
  retryDelayMs?: number;
}

export interface PublishedPageReadbackTarget {
  path: string;
  source: string;
  renderedAt: string;
  tip: string | null;
}

export function normalizePublicSiteOrigin(raw: string): string {
  const url = new URL(raw);
  const loopback = url.hostname === "127.0.0.1" || url.hostname === "[::1]" || url.hostname === "localhost";
  if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) {
    throw new Error(`Invalid public site origin ${raw}: expected https:// or loopback http://.`);
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error(`Invalid public site origin ${raw}: credentials, query, and fragment are not permitted.`);
  }
  return url.origin;
}

async function readBoundedText(response: Response, maxBytes: number): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error(`response exceeded ${maxBytes} bytes`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

/**
 * Verifies that the deployed Worker at `publicOrigin` reports `requiredLayout`
 * in `/forge/_status` before the generator writes any KV keys.
 */
export async function checkWorkerFrameLayout(
  publicOrigin: string,
  requiredLayout: FrameLayout,
  options: PublicationVerifyOptions = {},
): Promise<string[]> {
  const origin = normalizePublicSiteOrigin(publicOrigin);
  const fetcher = options.fetch ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? 10_000;
  const statusUrl = `${origin}/forge/_status`;
  let response: Response;
  try {
    response = await fetcher(statusUrl, {
      headers: { accept: "application/json", "user-agent": "frankengit-page-generator" },
      redirect: "manual",
      cache: "no-store",
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    throw new PublicationCompatibilityError(
      `Refusing to publish layout ${requiredLayout}: failed to query Worker status at ${statusUrl} (${error instanceof Error ? error.message : String(error)}).`,
      requiredLayout,
      [],
    );
  }
  if (response.status !== 200) {
    await response.body?.cancel().catch(() => {});
    throw new PublicationCompatibilityError(
      `Refusing to publish layout ${requiredLayout}: Worker status at ${statusUrl} returned HTTP ${response.status}.`,
      requiredLayout,
      [],
    );
  }
  let parsed: unknown;
  try {
    const raw = await readBoundedText(response, MAX_STATUS_RESPONSE_BYTES);
    parsed = JSON.parse(raw);
  } catch (error) {
    throw new PublicationCompatibilityError(
      `Refusing to publish layout ${requiredLayout}: Worker status at ${statusUrl} returned invalid JSON (${error instanceof Error ? error.message : String(error)}).`,
      requiredLayout,
      [],
    );
  }
  const rawLayouts =
    parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>).frameLayouts
      : undefined;
  if (!Array.isArray(rawLayouts) || rawLayouts.some((entry) => typeof entry !== "string")) {
    throw new PublicationCompatibilityError(
      `Refusing to publish layout ${requiredLayout}: Worker at ${statusUrl} does not report supported frameLayouts (deploy the updated Worker before running this generator).`,
      requiredLayout,
      [],
    );
  }
  const advertised = rawLayouts as string[];
  if (!advertised.includes(requiredLayout)) {
    throw new PublicationCompatibilityError(
      `Refusing to publish layout ${requiredLayout}: Worker at ${statusUrl} only reads [${advertised.join(", ")}].`,
      requiredLayout,
      advertised,
    );
  }
  return advertised;
}

export function formatRenderedAtUtc(generatedAt: string): string {
  return generatedAt.replace("T", " ").replace(/\.\d+Z$/, " UTC");
}

export async function publishedPageReadbackTarget(
  slug: string,
  chrome: Pick<Chrome, "branch" | "tip" | "snapshot" | "generatedAt">,
  scope: string,
): Promise<PublishedPageReadbackTarget> {
  if (!SLUG.test(slug)) throw new Error(`Invalid repository slug ${slug}`);
  const source = await navigationSource(scope, chrome);
  const path = chrome.tip ? `/forge/${slug}/commit/${chrome.tip}` : `/forge/${slug}/`;
  return {
    path,
    source,
    renderedAt: formatRenderedAtUtc(chrome.generatedAt),
    tip: chrome.tip,
  };
}

/**
 * Reads back one newly published page through the public Worker URL after the
 * frame key has been written, verifying HTTP 200 and that the rendered HTML
 * comes from this run's published frame (matching `fg_source`, `generatedAt`,
 * and commit OID when present).
 */
export async function verifyPublishedPageReadback(
  publicOrigin: string,
  target: PublishedPageReadbackTarget,
  options: PublicationVerifyOptions = {},
): Promise<void> {
  const origin = normalizePublicSiteOrigin(publicOrigin);
  const fetcher = options.fetch ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? 15_000;
  const attempts = Math.max(1, options.attempts ?? 4);
  const retryDelayMs = options.retryDelayMs ?? 1500;
  const url = `${origin}${target.path}?fg_source=${encodeURIComponent(target.source)}`;

  let lastReason = "unknown readback error";
  let lastStatus: number | null = null;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      const response = await fetcher(url, {
        headers: { accept: "text/html", "user-agent": "frankengit-page-generator" },
        redirect: "manual",
        cache: "no-store",
        signal: AbortSignal.timeout(timeoutMs),
      });
      lastStatus = response.status;
      if (response.status === 200) {
        const contentType = (response.headers.get("content-type") ?? "").toLowerCase();
        const body = await readBoundedText(response, MAX_READBACK_HTML_BYTES);
        const hasSource = body.includes(`fg_source=${target.source}`);
        const hasRenderedAt = body.includes(target.renderedAt);
        const hasTip = target.tip === null || body.includes(target.tip);
        if (contentType.startsWith("text/html") && hasSource && hasRenderedAt && hasTip) {
          return;
        }
        lastReason = `HTTP 200 HTML did not reflect newly published frame (contentType=${contentType || "missing"}, hasSource=${hasSource}, hasRenderedAt=${hasRenderedAt}, hasTip=${hasTip})`;
      } else {
        await response.body?.cancel().catch(() => {});
        lastReason = `HTTP ${response.status}`;
      }
    } catch (error) {
      lastStatus = null;
      lastReason = error instanceof Error ? error.message : String(error);
    }
    if (attempt < attempts && retryDelayMs > 0) {
      await new Promise((resolveDelay) => setTimeout(resolveDelay, retryDelayMs));
    }
  }
  throw new PublicationReadbackError(
    `Published page readback failed for ${url} after ${attempts} attempt(s): ${lastReason}.`,
    url,
    lastStatus,
  );
}

/** Resolve an operator-supplied source, never a generated page's own metadata. */
export function generationRepository(forge: string, repositoryId?: string): RepositoryBinding {
  const url = new URL(forge);
  const route = url.pathname;
  const configuredRoute = forge.match(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]+(\/[^?#]*)$/i)?.[1];
  const binding = repositoryBinding({
    origin: url.origin,
    route,
    repositoryId: repositoryId ?? route.match(/\/([0-9a-f]{32})\.git$/)?.[1],
  });
  if (!binding || configuredRoute !== route || url.username || url.password || url.search || url.hash) throw new Error("Invalid generation source: configure an exact forge route and repositoryId.");
  return binding;
}

/** No state directory, output file, or KV upload is created until fg admits this repository. */
export async function publicPageStore(
  binding: RepositoryBinding,
  token: string | (() => string),
  stateDir: string,
  target: StoreTarget,
  version: number,
  options: VisibilityOptions = {},
): Promise<Store> {
  const resolveToken = typeof token === "function" ? token : () => token;
  const permit = (stage: VisibilityPermitStage = "permit_check") =>
    requirePublicRepository(binding, resolveToken(), { ...options, stage });
  await permit("preflight");
  return new Store(stateDir, target, version, permit);
}
