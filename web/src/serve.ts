/**
 * Serves the built site locally through the real worker.js, with a local stand-in for the Workers
 * static-assets binding: index.html for directories, and the 404 page otherwise.
 *
 * With FORGE_ORIGIN, FORGE_ROUTE and FORGE_TOKEN set (for example http://127.0.0.1:8090,
 * /<repository id>.git and the read-only token), /forge/frankengit.git/* reaches a local
 * `fg serve-http` exactly as it reaches the tunnel in production.
 *
 * FORGE_UI_DIR (development only) serves the forge stylesheets from that directory instead of the
 * ones compiled into the running fg, so the browser interface's CSS can be revised without a rebuild.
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

const env = {
  ASSETS,
  FORGE_ORIGIN: process.env.FORGE_ORIGIN ?? "",
  FORGE_ROUTE: process.env.FORGE_ROUTE ?? "",
  FORGE_TOKEN: process.env.FORGE_TOKEN ?? "",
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

Bun.serve({
  port,
  fetch(request) {
    return workingStylesheet(new URL(request.url).pathname) ?? worker.fetch(request, env);
  },
});
console.log(`serving ${out} through worker.js at http://localhost:${port}/${env.FORGE_ORIGIN ? ` (forge: ${env.FORGE_ORIGIN}${env.FORGE_ROUTE})` : ""}`);
