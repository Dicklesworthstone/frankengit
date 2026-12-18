import { createHash } from "node:crypto";

export type RecoveryProbeReason =
  | "ok"
  | "invalid_target"
  | "transport_error"
  | "unsafe_redirect"
  | "unexpected_status"
  | "body_too_large"
  | "empty_body"
  | "route_mismatch"
  | "stale_content_hash"
  | "missing_private_cache_control";

export interface RecoveryCounters {
  permitChecks: number;
  probeAttempts: number;
  okCount: number;
  refusals: number;
  redirectRefusals: number;
  observabilityFailures: number;
  recoveries: number;
  byReason: Record<RecoveryProbeReason, number>;
}

export function createRecoveryCounters(): RecoveryCounters {
  return {
    permitChecks: 0,
    probeAttempts: 0,
    okCount: 0,
    refusals: 0,
    redirectRefusals: 0,
    observabilityFailures: 0,
    recoveries: 0,
    byReason: {
      ok: 0,
      invalid_target: 0,
      transport_error: 0,
      unsafe_redirect: 0,
      unexpected_status: 0,
      body_too_large: 0,
      empty_body: 0,
      route_mismatch: 0,
      stale_content_hash: 0,
      missing_private_cache_control: 0,
    },
  };
}

export interface RecoveryProbeExpectation {
  /** Exact expected URL pathname on the edge (for example `/forge/demo/`). */
  expectedPath: string;
  /** Route marker that must appear in the served HTML/metadata to prove route ownership. */
  expectedRouteMarker?: string;
  /** Exact SHA-256 hex digest expected for the served bytes (checked independently of timestamps). */
  expectedBodySha256?: string;
  /** Exact content digest or commit marker that must appear in the served bytes. */
  expectedContentToken?: string;
  /** Maximum acceptable response byte length (default 2 MiB). */
  maxBytes?: number;
}

export interface RecoveryProbeObservation {
  ok: boolean;
  reason: RecoveryProbeReason;
  status: number;
  bodyBytes: number;
  bodySha256: string | null;
  cacheControl: string;
  ageMs: number | null;
  elapsedMs: number;
}

export interface RecoveryProbeOptions {
  fetch?: typeof fetch;
  timeoutMs?: number;
  headers?: Record<string, string>;
  counters?: RecoveryCounters;
  /** Optional local observability hook; failures are counted and never alter public behavior. */
  onObservation?: (event: RecoveryProbeObservation) => void;
  nowMs?: () => number;
}

const DEFAULT_MAX_BYTES = 2 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 5000;

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function parseFreshAgeMs(response: Response, nowMs: number): number | null {
  const dateHeader = response.headers.get("date");
  if (!dateHeader) return null;
  const parsed = Date.parse(dateHeader);
  if (!Number.isFinite(parsed)) return null;
  return Math.max(0, nowMs - parsed);
}

function recordObservation(
  obs: RecoveryProbeObservation,
  counters?: RecoveryCounters,
  onObservation?: (event: RecoveryProbeObservation) => void,
): RecoveryProbeObservation {
  if (counters) {
    counters.probeAttempts++;
    counters.byReason[obs.reason]++;
    if (obs.ok) counters.okCount++;
    else counters.refusals++;
    if (obs.reason === "unsafe_redirect") counters.redirectRefusals++;
  }
  if (onObservation) {
    try {
      onObservation(obs);
    } catch {
      if (counters) counters.observabilityFailures++;
    }
  }
  return obs;
}

async function readBoundedBytes(response: Response, maxBytes: number): Promise<Uint8Array | "too_large"> {
  if (!response.body) {
    const buf = new Uint8Array(await response.arrayBuffer());
    return buf.byteLength > maxBytes ? "too_large" : buf;
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return "too_large";
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/**
 * Independently probes a served forge page with `redirect: "manual"` and strict content/route
 * verification. Refuses 3xx redirects before contact, rejects empty 200 responses, rejects wrong
 * routes even when content hashes match, and rejects stale content hashes even when timestamps are
 * fresh. Observability hook failures are absorbed into counters without altering the probe outcome.
 */
export async function probePublishedPage(
  targetUrl: string,
  expectation: RecoveryProbeExpectation,
  options: RecoveryProbeOptions = {},
): Promise<RecoveryProbeObservation> {
  const now = options.nowMs ?? Date.now;
  const started = now();
  const finish = (
    reason: RecoveryProbeReason,
    status: number,
    bodyBytes: number,
    bodySha256: string | null,
    cacheControl: string,
    ageMs: number | null,
  ) =>
    recordObservation(
      {
        ok: reason === "ok",
        reason,
        status,
        bodyBytes,
        bodySha256,
        cacheControl,
        ageMs,
        elapsedMs: Math.max(0, now() - started),
      },
      options.counters,
      options.onObservation,
    );

  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    return finish("invalid_target", 0, 0, null, "", null);
  }
  if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || parsed.username || parsed.password) {
    return finish("invalid_target", 0, 0, null, "", null);
  }

  const maxBytes = expectation.maxBytes ?? DEFAULT_MAX_BYTES;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let response: Response;
  try {
    response = await (options.fetch ?? fetch)(parsed.href, {
      method: "GET",
      headers: {
        "cache-control": "no-store",
        ...(options.headers ?? {}),
      },
      redirect: "manual",
      cache: "no-store",
      signal: controller.signal,
    });
  } catch {
    clearTimeout(timer);
    return finish("transport_error", 0, 0, null, "", null);
  }

  try {
    const cacheControl = response.headers.get("cache-control") ?? "";
    const ageMs = parseFreshAgeMs(response, now());

    // Refuse any 3xx redirect before contacting the redirect target.
    if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
      await response.body?.cancel().catch(() => {});
      return finish("unsafe_redirect", response.status, 0, null, cacheControl, ageMs);
    }

    if (response.status !== 200) {
      await response.body?.cancel().catch(() => {});
      return finish("unexpected_status", response.status, 0, null, cacheControl, ageMs);
    }

    const bytes = await readBoundedBytes(response, maxBytes);
    if (bytes === "too_large") {
      return finish("body_too_large", response.status, maxBytes + 1, null, cacheControl, ageMs);
    }
    if (bytes.byteLength === 0) {
      return finish("empty_body", response.status, 0, sha256Hex(bytes), cacheControl, ageMs);
    }

    const bodySha256 = sha256Hex(bytes);
    const bodyText = new TextDecoder().decode(bytes);

    // Verify exact route binding even if the body hash matches another repository.
    if (parsed.pathname !== expectation.expectedPath) {
      return finish("route_mismatch", response.status, bytes.byteLength, bodySha256, cacheControl, ageMs);
    }
    if (expectation.expectedRouteMarker && !bodyText.includes(expectation.expectedRouteMarker)) {
      return finish("route_mismatch", response.status, bytes.byteLength, bodySha256, cacheControl, ageMs);
    }

    // Verify content identity independently of HTTP Date / generatedAt freshness.
    if (expectation.expectedBodySha256 && bodySha256 !== expectation.expectedBodySha256) {
      return finish("stale_content_hash", response.status, bytes.byteLength, bodySha256, cacheControl, ageMs);
    }
    if (expectation.expectedContentToken && !bodyText.includes(expectation.expectedContentToken)) {
      return finish("stale_content_hash", response.status, bytes.byteLength, bodySha256, cacheControl, ageMs);
    }

    return finish("ok", response.status, bytes.byteLength, bodySha256, cacheControl, ageMs);
  } finally {
    clearTimeout(timer);
  }
}

export interface SafeCacheObservation {
  status: number;
  bodySha256: string;
  cacheControl: string;
}

/**
 * Verifies that missing, denied, and private responses match in status and body digest and never
 * emit public caching directives (`immutable`, `max-age`) without `no-store`.
 */
export function verifyIndistinguishableRefusal(
  samples: Record<string, SafeCacheObservation>,
  expectedStatus: 401 | 404,
): { ok: true } | { ok: false; reason: RecoveryProbeReason } {
  const entries = Object.values(samples);
  const first = entries[0];
  if (!first || entries.length < 2) return { ok: false, reason: "unexpected_status" };
  for (const sample of entries) {
    if (sample.status !== expectedStatus) return { ok: false, reason: "unexpected_status" };
    if (sample.bodySha256 !== first.bodySha256) return { ok: false, reason: "stale_content_hash" };
    const cc = sample.cacheControl.toLowerCase();
    if (!cc.includes("no-store") || cc.includes("immutable") || cc.includes("max-age")) {
      return { ok: false, reason: "missing_private_cache_control" };
    }
  }
  return { ok: true };
}
