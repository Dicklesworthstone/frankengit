// Serves the generated forge pages under /forge/<slug>/ from Workers KV (binding PAGES): reads
// one page fragment, puts it in the shared frame (shell.ts) with the repository's frame data,
// and answers. worker.js calls this before the static assets; anything it does not recognise
// falls through to them.
import {
  chromeKey, directoryPage, discussionPage, filesKey, idsKey, milestonePage, navigationSource, type PageIndex, type PageMeta, pageKey, payloadIdentity, payloadKey,
  rawKey, refPage, repositoryScope, sha256, SHARD_BYTES, shardKey, SLUG,
} from "./keys";
import { type Chrome, CSS_PATH, type DisplayFrame, esc, JS_PATH, page, RULES_PATH, SPECULATION_RULES, type Tab, VIEWER_CSS, VIEWER_JS } from "./shell";
import { configuredRepository, readPublicRepositoryVisibility, repositoryBinding, repositoryUnavailable, type RepositoryEnvironment } from "../visibility";

interface KV {
  get(key: string, options: { type: "json"; cacheTtl?: number }): Promise<unknown>;
  getWithMetadata(key: string, options: { type: "arrayBuffer"; cacheTtl?: number }): Promise<{ value: ArrayBuffer | null; metadata: unknown }>;
}

export interface ViewerEnv extends RepositoryEnvironment {
  PAGES?: KV;
}

// Pages draw images from the repository (raw copies, served sandboxed) and from https URLs a
// README names, as GitHub does; nothing else leaves the site.
const CSP =
  "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const IMMUTABLE = "public, max-age=31536000, immutable";
/** KV edge-cache lifetimes: commit pages and raw blobs never change; the rest follow each run. */
const KV_TTL_IMMUTABLE = 86400;
const KV_TTL_MUTABLE = 60;

type Route =
  | { kind: "page"; page: string; immutable: boolean; retryLabel?: string }
  | { kind: "raw"; oid: string; name: string }
  | { kind: "files" }
  | { kind: "abbreviated"; prefix: string }
  | { kind: "redirect"; to: string }
  | { kind: "missing"; why: string };

const OID = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

// Older frames always have a tip. Unborn frames must supply the native format.
function oidLength(chrome: Chrome) {
  if (chrome.objectFormat === "sha256") return 64;
  if (chrome.objectFormat === "sha1") return 40;
  return chrome.objectFormat === undefined ? chrome.tip?.length ?? 0 : 0;
}

// Forty digits identify a whole SHA-1 object, but only a prefix in a SHA-256 frame.
function fullOid(chrome: Chrome, id: unknown): boolean {
  return typeof id === "string" && id.length === oidLength(chrome) && OID.test(id);
}

function decode(segment: string) {
  try {
    return decodeURIComponent(segment);
  } catch {
    return undefined;
  }
}

function pageNumber(query: URLSearchParams) {
  const pages = query.getAll("page");
  if (!pages.length) return 1;
  const raw = pages[0]!;
  return pages.length === 1 && /^[1-9][0-9]{0,5}$/.test(raw) ? Number(raw) : undefined;
}

function listState(query: URLSearchParams) {
  const states = query.getAll("state");
  if (!states.length) return "open";
  const state = states[0];
  return states.length === 1 && (state === "open" || state === "closed") ? state : undefined;
}

function parse(rest: string, query: URLSearchParams, chrome: Chrome, base: string): Route {
  const directory = (first: string): Route => {
    const n = pageNumber(query);
    if (!n || (n > 1 && !chrome.pageIndex)) {
      return { kind: "missing", why: "That directory page is not available." };
    }
    return { kind: "page", page: directoryPage(first, n), immutable: false,
      retryLabel: first ? "View latest directory" : undefined };
  };
  if (rest === "") return directory("");
  const segs = rest.split("/");
  const head = segs[0]!;
  const slashed = (to: string): Route => ({ kind: "redirect", to: `${base}/${to}` });
  switch (head) {
    case "commits": {
      if (rest === "commits") return slashed("commits/");
      if (rest !== "commits/") break;
      const n = pageNumber(query);
      return n ? { kind: "page", page: `commits/${n}`, immutable: false } : { kind: "missing", why: "That is not a page number." };
    }
    case "commit": {
      const oid = segs[1] ?? "";
      if (segs.length === 2 && fullOid(chrome, oid)) return { kind: "page", page: `commit/${oid}`, immutable: true, retryLabel: "View this commit" };
      if (segs.length === 2 && oid.length < oidLength(chrome) && /^[0-9a-f]{4,63}$/.test(oid)) return { kind: "abbreviated", prefix: oid };
      break;
    }
    case "tree-hex":
    case "blob-hex": {
      // Only an indexed frame can publish these keys. Do not reinterpret a
      // display label or decode an arbitrary byte path into a text route.
      const hex = segs[2];
      if (!chrome.pageIndex || decode(segs[1] ?? "") !== chrome.branch ||
          !hex || hex.length > 8192 || hex.length % 2 || /[^0-9a-f]/.test(hex)) break;
      if (head === "tree-hex" && segs.length === 3) return slashed(rest + "/");
      if (head === "tree-hex" ? segs.length !== 4 || segs[3] !== "" : segs.length !== 3) break;
      if (head === "tree-hex") return directory("tree-hex/" + hex);
      return { kind: "page", page: "blob-hex/" + hex, immutable: false, retryLabel: "View latest file" };
    }
    case "tree":
    case "blob": {
      const branch = decode(segs[1] ?? "");
      if (branch === undefined || !segs[1]) break;
      if (branch !== chrome.branch) return { kind: "missing", why: `Only the default branch, ${chrome.branch}, is rendered file by file. Other branches have commit pages: see Branches.` };
      const parts = segs.slice(2);
      const trailing = parts.length > 0 && parts[parts.length - 1] === "";
      if (trailing) parts.pop();
      const decoded = parts.map(decode);
      if (decoded.some((p) => p === undefined || p === "" || p === "." || p === ".." || p.includes("\0") || p.includes("/"))) break;
      const path = decoded.join("/");
      if (head === "tree") {
        if (!path) return slashed("");
        if (!trailing) return slashed(`${rest}/`);
        return directory(`tree/${path}`);
      }
      if (!path) break;
      if (trailing) return slashed(`tree/${segs[1]}/${parts.join("/")}/`);
      return { kind: "page", page: `blob/${path}`, immutable: false, retryLabel: "View latest file" };
    }
    case "raw": {
      const oid = segs[1] ?? "";
      const name = decode(segs[2] ?? "");
      if (segs.length === 3 && fullOid(chrome, oid) && name) return { kind: "raw", oid, name };
      break;
    }
    case "branches":
    case "tags": {
      if (rest === head) return slashed(`${head}/`);
      if (rest !== `${head}/`) break;
      const n = pageNumber(query);
      if (!n || (n > 1 && !chrome.pageIndex)) return { kind: "missing", why: `That ${head} page is not available.` };
      return { kind: "page", page: refPage(head, n), immutable: false, retryLabel: `View latest ${head}` };
    }
    case "milestones": {
      if (!chrome.pageIndex) break;
      if (rest === head) return slashed("milestones/");
      const id = segs[1] ?? "";
      const state = listState(query);
      const n = pageNumber(query);
      if (segs.length !== 2 || !n || !state) break;
      if (!id) return { kind: "page", page: milestonePage(null, state, n), immutable: false, retryLabel: "View latest milestones" };
      if (!/^[1-9][0-9]{0,15}$/.test(id) || !Number.isSafeInteger(Number(id))) break;
      return { kind: "page", page: milestonePage(Number(id), state, n), immutable: false, retryLabel: `View milestone #${id}` };
    }
    case "issues":
    case "pulls": {
      if (rest === head) return slashed(`${head}/`);
      if (rest === `${head}/`) {
        const state = listState(query);
        if (!state) return { kind: "missing", why: "Choose one issue or pull request state, open or closed." };
        const n = pageNumber(query);
        return n ? { kind: "page", page: `${head}/${state}/${n}`, immutable: false } : { kind: "missing", why: "That is not a page number." };
      }
      const number = segs[1] ?? "";
      if (segs.length === 2 && /^[1-9][0-9]{0,15}$/.test(number) && Number.isSafeInteger(Number(number))) {
        const n = pageNumber(query);
        if (!n || (n > 1 && !chrome.pageIndex)) break;
        return { kind: "page", page: discussionPage(head, Number(number), n), immutable: false,
          retryLabel: `View ${head === "issues" ? "issue" : "pull request"} #${number}` };
      }
      break;
    }
    case "_files.json":
      if (segs.length === 1) return { kind: "files" };
      break;
  }
  return { kind: "missing", why: "There is no page at this address." };
}

function htmlHeaders(cache: string) {
  return {
    "content-type": "text/html; charset=utf-8",
    "cache-control": cache,
    "content-security-policy": CSP,
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "speculation-rules": `"${RULES_PATH}"`,
  };
}

async function gunzip(value: ArrayBuffer) {
  return new Response(new Blob([value]).stream().pipeThrough(new DecompressionStream("gzip"))).text();
}

function respond(request: Request, body: string | ArrayBuffer | null, status: number, headers: Record<string, string>) {
  return new Response(request.method === "HEAD" ? null : body, { status, headers });
}

// Slice only after the complete selected payload has been checked. There is
// no validator for If-Range and we do not produce multipart responses.
function rawResponse(request: Request, value: ArrayBuffer, headers: Record<string, string>) {
  headers["accept-ranges"] = "bytes";
  const range = request.method === "GET" && !request.headers.has("if-range")
    ? /^bytes=(\d*)-(\d*)$/i.exec(request.headers.get("range") ?? "") : null;
  if (range && (range[1] || range[2])) {
    const size = value.byteLength;
    const start = range[1] ? Number(range[1]) : Math.max(0, size - Number(range[2]));
    const last = range[1] && range[2] ? Number(range[2]) : Infinity;
    if (last >= start) {
      if (start >= size) {
        headers["content-range"] = `bytes */${size}`;
        return respond(request, null, 416, headers);
      }
      const end = Math.min(size - 1, last);
      headers["content-range"] = `bytes ${start}-${end}/${size}`;
      return respond(request, value.slice(start, end + 1), 206, headers);
    }
  }
  return respond(request, value, 200, headers);
}

function missing(request: Request, chrome: DisplayFrame, why: string) {
  const fragment = `<div class="box"><div class="note"><h1 class="h2">Not found</h1><p>${esc(why)}</p><p><a href="/forge/${chrome.slug}/">Back to ${esc(chrome.name)}</a></p></div></div>`;
  return respond(request, page({ chrome, title: "Not found", tab: "code", fragment }), 404, htmlHeaders("no-store"));
}

function redirect(url: string, status: number) {
  return new Response(null, { status, headers: { location: url, "cache-control": "no-store" } });
}

const IMAGE_TYPES: Record<string, string> = {
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  gif: "image/gif",
  webp: "image/webp",
  avif: "image/avif",
  bmp: "image/bmp",
  ico: "image/x-icon",
  svg: "image/svg+xml",
};

function asset(request: Request, path: string) {
  const serve = (body: string, type: string, current: boolean) =>
    respond(request, body, 200, { "content-type": type, "cache-control": current ? IMMUTABLE : "public, max-age=60", "x-content-type-options": "nosniff" });
  if (path.endsWith(".css")) return serve(VIEWER_CSS, "text/css; charset=utf-8", path === CSS_PATH);
  if (path.endsWith(".js")) return serve(VIEWER_JS, "text/javascript; charset=utf-8", path === JS_PATH);
  if (path.endsWith(".json")) return serve(SPECULATION_RULES, "application/speculationrules+json", path === RULES_PATH);
  return undefined;
}

/** The response for a generated forge page, or undefined when the path is not one. */
export async function viewer(request: Request, env: ViewerEnv, url: URL): Promise<Response | undefined> {
  const path = url.pathname;
  if (path.startsWith("/forge/_v/")) return asset(request, path);
  const m = path.match(/^\/forge\/([^/]+)(\/.*)?$/);
  if (!m || !SLUG.test(m[1]!)) return undefined;
  const slug = m[1]!;
  const binding = configuredRepository(env, slug);
  if (!binding || !env.PAGES || !(await readPublicRepositoryVisibility(binding, binding.token, { signal: request.signal }))) return repositoryUnavailable(request);
  try {
    const chrome = (await env.PAGES.get(chromeKey(slug), { type: "json", cacheTtl: KV_TTL_MUTABLE })) as Chrome | null;
    const source = repositoryBinding(chrome?.repository);
    // Provenance cannot authorize a page. It only prevents a reconfigured slug from serving
    // stale bytes generated for another repository after the live authorization succeeds.
    // The generator may reach this exact route over loopback while the Worker uses a TLS proxy;
    // the canonical repository ID and route must match, not their transport origins.
    if (!chrome || chrome.slug !== slug || !source || source.route !== binding.route || source.repositoryId !== binding.repositoryId) return repositoryUnavailable(request);
    if (chrome.tip === null) {
      if (!chrome.pageIndex || !chrome.snapshot || !oidLength(chrome)) return repositoryUnavailable(request);
    } else if (!fullOid(chrome, chrome.tip)) return repositoryUnavailable(request);
    const scope = repositoryScope(slug, binding.repositoryId);
    const frame = { ...chrome, source: await navigationSource(scope, chrome) };
    const response = await generatedResponse(request, env.PAGES, url, m[2], slug, frame, scope);
    // A privacy change while KV was being read must not release the bytes already fetched.
    if (!(await readPublicRepositoryVisibility(binding, binding.token, { signal: request.signal }))) return repositoryUnavailable(request);
    response.headers.set("cache-control", "no-store");
    response.headers.set("vary", "Authorization, Cookie");
    return response;
  } catch {
    return repositoryUnavailable(request);
  }
}

// Absence from this frame is an ordinary miss. A missing or corrupt *referenced* value is a
// publication failure. Neither case may consult another generation or a mutable legacy key.
function lookup(table: Record<string, string>, id: string) {
  if (!table || typeof table !== "object" || Array.isArray(table)) throw new Error("Invalid generated page directory");
  if (!Object.hasOwn(table, id)) return undefined;
  const h = table[id];
  if (typeof h !== "string" || !/^[0-9a-f]{64}$/.test(h)) throw new Error("Invalid generated page hash");
  return h;
}

async function readPayload(pages: KV, scope: string, index: PageIndex | undefined, key: string, cacheTtl = KV_TTL_MUTABLE) {
  if (index === undefined) return pages.getWithMetadata(key, { type: "arrayBuffer", cacheTtl });
  // A new frame may reach this edge before its referenced keys. Keep negative lookups short.
  const options = { type: "arrayBuffer" as const, cacheTtl: KV_TTL_MUTABLE };
  if (index?.version !== 1 || ("entries" in index) === ("shards" in index)) throw new Error("Invalid generated page index");
  const id = await sha256(key);
  const absent = { value: null, metadata: null };
  let entries: Record<string, string>;
  if ("entries" in index) {
    entries = index.entries;
  } else {
    const shard = lookup(index.shards, id.slice(0, 2));
    if (!shard) return absent;
    const { value } = await pages.getWithMetadata(shardKey(scope, shard), options);
    if (!value || value.byteLength > SHARD_BYTES || await sha256(value) !== shard) throw new Error("Unavailable page directory shard");
    entries = JSON.parse(new TextDecoder().decode(value));
  }
  const h = lookup(entries, id);
  if (!h) return absent;
  const payload = await pages.getWithMetadata(payloadKey(scope, id, h), options);
  if (!payload.value) throw new Error("Unavailable generated page");
  const identity = payloadIdentity(await sha256(payload.value), payload.metadata);
  if (await sha256(identity) !== h) throw new Error("Mismatched generated page");
  return payload;
}

async function generatedResponse(request: Request, pages: KV, url: URL, suffix: string | undefined, slug: string, chrome: DisplayFrame, scope: string): Promise<Response> {
  const base = `/forge/${slug}`;
  if (suffix === undefined) return redirect(new URL(`${base}/${url.search}`, url).href, 308);
  if (request.method !== "GET" && request.method !== "HEAD") return new Response("Method not allowed\n", { status: 405, headers: { allow: "GET, HEAD", "cache-control": "no-store" } });

  // Check the displayed source before reading even a directory shard. The outer visibility
  // check still applies to conflicts, including when a repository just became private.
  const route = parse(suffix.slice(1), url.searchParams, chrome, base);
  const pins = url.searchParams.getAll("fg_source");
  if (pins.length && (pins.length !== 1 || pins[0] !== chrome.source)) {
    if (route.kind === "files") {
      return respond(request, JSON.stringify({ error: "source_changed" }), 409, { "content-type": "application/json", "x-content-type-options": "nosniff" });
    }
    const tab = suffix.startsWith("/issues/") || suffix.startsWith("/milestones/") ? "issues" : suffix.startsWith("/pulls/") ? "pulls"
      : suffix === "/commits/" || suffix.startsWith("/commit/") ? "commits" : "code";
    const closed = (tab === "issues" || tab === "pulls") && listState(url.searchParams) === "closed";
    const title = "Repository changed";
    // Keep the validated filter on its original list. A closed milestone
    // can still have open issues, so never apply its state to All issues.
    // Never copy arbitrary query fields or re-resolve an abbreviated ID.
    const milestone = route.kind === "page" && route.page.startsWith("milestones/");
    const current = base + suffix + (milestone && closed ? "?state=closed" : "");
    const keepClosed = closed && suffix !== "/milestones/";
    const restart = tab === "code" ? base + "/" : `${base}/${tab}/${keepClosed ? "?state=closed" : ""}`;
    const retry = route.kind === "page" && route.retryLabel
      ? `<a class="btn primary" href="${esc(current)}">${esc(route.retryLabel)}</a>` : "";
    const restartLabel = milestone ? "All issues" : tab === "code" ? "Browse latest files" : "Start at page one";
    const fragment = `<div class="box"><div class="note"><h1 class="h2">${title}</h1><p>This link belongs to a different version of the repository.</p>
      <p class="selection-actions">${retry}<a class="btn" href="${restart}">${restartLabel}</a></p></div></div>`;
    return respond(request, page({ chrome, title, tab, fragment }), 409, htmlHeaders("no-store"));
  }
  switch (route.kind) {
    case "redirect":
      return redirect(new URL(route.to + url.search, url).href, 308);
    case "missing":
      return missing(request, chrome, route.why);
    case "files": {
      const { value } = await readPayload(pages, scope, chrome.pageIndex, filesKey(scope));
      if (!value) return missing(request, chrome, "The file list is not available.");
      return respond(request, await gunzip(value), 200, { "content-type": "application/json", "x-frankengit-source": chrome.source, "x-content-type-options": "nosniff" });
    }
    case "abbreviated": {
      // The redirect is temporary: a prefix that names one commit today may name two tomorrow.
      const key = idsKey(scope, route.prefix.slice(0, 2));
      let ids: unknown;
      if (chrome.pageIndex === undefined) {
        ids = await pages.get(key, { type: "json", cacheTtl: KV_TTL_MUTABLE });
      } else {
        const { value } = await readPayload(pages, scope, chrome.pageIndex, key);
        if (value) ids = JSON.parse(new TextDecoder().decode(value));
      }
      const hits = Array.isArray(ids) ? ids.filter((id) => fullOid(chrome, id) && id.startsWith(route.prefix)) : [];
      if (hits.length === 1) {
        const target = new URL(`${base}/commit/${hits[0]}`, url);
        if (pins.length) target.searchParams.set("fg_source", chrome.source);
        return redirect(target.href, 302);
      }
      return missing(
        request,
        chrome,
        hits.length
          ? `${hits.length} commits have ids starting with ${route.prefix}. Give more of the id.`
          : "No commit reachable from this repository's branches and tags has an id starting so.",
      );
    }
    case "raw": {
      const { value, metadata } = await readPayload(pages, scope, chrome.pageIndex, rawKey(scope, route.oid), KV_TTL_IMMUTABLE);
      if (!value) return missing(request, chrome, "No raw copy of that blob is published: blobs over 10 MiB and blobs not at the default branch are not.");
      const ext = route.name.includes(".") ? route.name.slice(route.name.lastIndexOf(".") + 1).toLowerCase() : "";
      const binary = (metadata as { b?: number } | null)?.b === 1;
      const image = Object.hasOwn(IMAGE_TYPES, ext) ? IMAGE_TYPES[ext] : undefined;
      const type = image ?? (binary ? "application/octet-stream" : "text/plain; charset=utf-8");
      return rawResponse(request, value, {
        "x-frankengit-source": chrome.source,
        "content-type": type,
        "cache-control": "no-store",
        "content-security-policy": "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; sandbox",
        "x-content-type-options": "nosniff",
        "content-disposition": `inline; filename*=UTF-8''${encodeURIComponent(route.name)}`,
      });
    }
    case "page": {
      const key = await pageKey(scope, route.page);
      const { value, metadata } = await readPayload(pages, scope, chrome.pageIndex, key, route.immutable ? KV_TTL_IMMUTABLE : KV_TTL_MUTABLE);
      if (!value) {
        const why = route.page.startsWith("commit/")
          ? "No commit with that id is reachable from this repository's branches and tags."
          : /^(tree|blob)(-hex)?\//.test(route.page)
            ? `There is no such path on ${chrome.branch}.`
            : "There is no page at this address.";
        return missing(request, chrome, why);
      }
      const meta = (metadata ?? { t: chrome.name, b: "code" }) as PageMeta;
      const html = page({ chrome, title: meta.t, tab: meta.b as Tab, fragment: await gunzip(value), description: meta.d });
      return respond(request, html, 200, htmlHeaders("no-store"));
    }
  }
}
