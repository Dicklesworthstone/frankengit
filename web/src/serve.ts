/**
 * Serves the built site locally through the real worker.js, with a local stand-in for the Workers
 * static-assets binding: index.html for directories, and the 404 page otherwise.
 *
 * With FORGE_ORIGIN, FORGE_ROUTE and FORGE_TOKEN set (for example http://127.0.0.1:8090,
 * /<repository id>.git and the read-only token), /forge/frankengit.git/* reaches a local
 * `fg serve-http` exactly as it reaches the tunnel in production.
 *
 * FORGE_UI_DIR (development only) serves the forge's stylesheets, pages and scripts from that
 * directory instead of the ones compiled into the running fg, so the browser interface can be revised
 * without a rebuild. Pages and scripts are swapped in where worker.js reads the origin, so the
 * worker's own rewriting and the origin's headers (including its CSP) still apply.
 */
import { existsSync, readFileSync, statSync } from "node:fs";
import { basename, join, normalize, resolve } from "node:path";
import worker from "../worker.js";

const out = resolve(import.meta.dir, "..", process.env.OUT_DIR ?? "out");
const port = Number(process.env.PORT ?? 8788);
const ui = process.env.FORGE_UI_DIR;

const file = (path: string) => {
  const target = normalize(join(out, decodeURIComponent(path)));
  if (!target.startsWith(out)) return undefined;
  if (existsSync(target) && statSync(target).isFile()) return target;
  const index = join(target, "index.html");
  return existsSync(index) ? index : undefined;
};

const ASSETS = {
  async fetch(request: Request) {
    const found = file(new URL(request.url).pathname);
    if (!found) return new Response(Bun.file(join(out, "404.html")), { status: 404, headers: { "content-type": "text/html; charset=utf-8" } });
    return new Response(Bun.file(found));
  },
};

// VIEWER_DIR: a directory `bun src/viewer/generate.ts --local <dir>` wrote, standing in for the
// PAGES KV namespace (each value under the SHA-256 of its key, its metadata beside it).
const viewerDir = process.env.VIEWER_DIR;
const keyFile = (key: string) => join(viewerDir!, new Bun.CryptoHasher("sha256").update(key).digest("hex"));
const viewerPages = viewerDir
  ? {
      async get(key: string) {
        const f = keyFile(key);
        return existsSync(f) ? JSON.parse(readFileSync(f, "utf8")) : null;
      },
      async getWithMetadata(key: string) {
        const f = keyFile(key);
        if (!existsSync(f)) return { value: null, metadata: null };
        const bytes = readFileSync(f);
        return { value: bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength), metadata: JSON.parse(readFileSync(`${f}.json`, "utf8")).metadata };
      },
    }
  : undefined;

const env = {
  ASSETS,
  PAGES: viewerPages,
  FORGE_ORIGIN: process.env.FORGE_ORIGIN ?? "",
  FORGE_ROUTE: process.env.FORGE_ROUTE ?? "",
  FORGE_TOKEN: process.env.FORGE_TOKEN ?? "",
  FORGE_REPOSITORY_ID: process.env.FORGE_REPOSITORY_ID,
  FORGE_REPOSITORIES: process.env.FORGE_REPOSITORIES,
};

// The server sends pulls.css and search/search.css with browser.css in front (see browser/pulls.rs).
function workingStylesheet(pathname: string) {
  if (!ui || !pathname.startsWith("/forge/frankengit.git/ui/") || !pathname.endsWith(".css")) return undefined;
  const name = basename(pathname);
  if (!existsSync(join(ui, name))) return undefined;
  const own = readFileSync(join(ui, name), "utf8");
  const body = name === "pulls.css" || name === "search.css" ? readFileSync(join(ui, "browser.css"), "utf8") + own : own;
  return new Response(body, { headers: { "content-type": "text/css; charset=utf-8", "cache-control": "no-store" } });
}

// Every route serves the file of the same name, except these (see the route tables in
// crates/fgit-node/src/smart_http/server/browser*.rs).
const PAGES: Record<string, string> = {
  "/ui/": "index.html",
  "/ui/source/": "source-edit.html",
  "/ui/transfers/verify/": "export-verify.html",
};

function workingFile(rest: string) {
  const name = PAGES[rest] ?? (rest.endsWith("/") ? `${rest.slice(0, -1).split("/").pop()}.html` : rest.endsWith(".mjs") ? basename(rest) : undefined);
  const path = name && join(ui!, name);
  return path && existsSync(path) ? path : undefined;
}

if (ui && env.FORGE_ORIGIN) {
  const originFetch = globalThis.fetch;
  const prefix = new URL(`${env.FORGE_ROUTE}/ui/`, env.FORGE_ORIGIN).href;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const response = await originFetch(input, init);
    const href = input instanceof Request ? input.url : String(input);
    const method = (input instanceof Request ? input.method : init?.method) ?? "GET";
    if (method !== "GET" || !response.ok || !href.startsWith(prefix)) return response;
    const local = workingFile(new URL(href).pathname.slice(env.FORGE_ROUTE.length));
    if (!local) return response;
    const headers = new Headers(response.headers);
    for (const name of ["content-length", "content-encoding", "etag"]) headers.delete(name);
    headers.set("cache-control", "no-store");
    return new Response(readFileSync(local), { status: response.status, headers });
  }) as typeof fetch;
}

Bun.serve({
  port,
  fetch(request) {
    return workingStylesheet(new URL(request.url).pathname) ?? worker.fetch(request, env);
  },
});
console.log(`serving ${out} through worker.js at http://localhost:${port}/${env.FORGE_ORIGIN ? ` (forge: ${env.FORGE_ORIGIN}${env.FORGE_ROUTE})` : ""}`);
