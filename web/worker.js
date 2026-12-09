// Runs before the static assets of frankengit.com.
//
// - www. goes to the apex.
// - /forge/frankengit.git/* is the live forge: FrankenGit's own `fg serve-http`, reached through a
//   Cloudflare Tunnel at FORGE_ORIGIN and served at FORGE_ROUTE (`/<repository id>.git`). Every
//   forwarded request carries the read-only FORGE_TOKEN in place of whatever the client sent, so a
//   browser or a stock Git client needs no credential, and nothing it sends can be more than a read.
// - /forge/_status says whether the forge answers, with its live branch and tag counts.
// - /forge/<slug>/* are pages generated from a forge's repository and stored in KV
//   (src/viewer/generate.ts writes them; src/viewer/route.ts serves them).
// - Everything else is the static site in ./out.
import { viewer } from "./src/viewer/route.ts";

const SITE = "frankengit.com";
const PREFIX = "/forge/frankengit.git";

// Only these request headers reach the forge. Cloudflare adds its own; the server refuses a request
// head with more than 64 fields, so nothing else is passed through.
const FORWARD = [
  "accept",
  "accept-language",
  "content-encoding",
  "content-length",
  "content-type",
  "git-protocol",
  "origin",
  "range",
  "sec-fetch-dest",
  "sec-fetch-mode",
  "sec-fetch-site",
  "user-agent",
];

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.hostname === `www.${SITE}`) {
      url.hostname = SITE;
      return Response.redirect(url.href, 308);
    }
    if (url.pathname === "/forge/_status") return status(env);
    if (url.pathname === PREFIX || url.pathname.startsWith(`${PREFIX}/`)) return forge(request, env, url);
    if (url.pathname.startsWith("/forge/")) {
      const generated = await viewer(request, env, url);
      if (generated) return generated;
    }
    return env.ASSETS.fetch(request);
  },
};

const configured = (env) => Boolean(env.FORGE_ORIGIN && env.FORGE_ROUTE && env.FORGE_TOKEN);
const browser = (request) => (request.headers.get("accept") ?? "").includes("text/html");

async function forge(request, env, url) {
  const rest = url.pathname.slice(PREFIX.length);
  // The repository root is not a page; a browser that lands there wants the interface.
  if ((rest === "" || rest === "/") && request.method === "GET" && browser(request)) {
    return Response.redirect(new URL(`${PREFIX}/ui/`, url).href, 302);
  }
  if (!configured(env)) return offline(request, env, "it is not configured");

  const headers = new Headers();
  for (const name of FORWARD) {
    const value = request.headers.get(name);
    if (value !== null) headers.set(name, value);
  }
  headers.set("authorization", `Bearer ${env.FORGE_TOKEN}`);
  // The forge trusts https://frankengit.com as its public origin. When the browser itself reports
  // a same-origin request, say so in the form the forge checks; anything cross-site passes through
  // unchanged and is refused there.
  if (request.headers.get("sec-fetch-site") === "same-origin") headers.set("origin", `https://${SITE}`);

  let response;
  try {
    response = await fetch(new URL(env.FORGE_ROUTE + rest + url.search, env.FORGE_ORIGIN), {
      method: request.method,
      headers,
      body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
      redirect: "manual",
    });
  } catch {
    return offline(request, env, "the tunnel did not answer");
  }
  // 502 and 52x are Cloudflare's own errors for an origin or tunnel that is down.
  if (response.status === 502 || (response.status >= 520 && response.status <= 530)) {
    return offline(request, env, `the tunnel returned ${response.status}`);
  }

  const out = new Response(response.body, response);
  const location = out.headers.get("location");
  if (location?.startsWith(env.FORGE_ROUTE)) out.headers.set("location", PREFIX + location.slice(env.FORGE_ROUTE.length));
  if (!(out.headers.get("content-type") ?? "").startsWith("text/html")) return out;
  return new HTMLRewriter()
    // The forge follows the system colour scheme; on this site it matches the site, which is dark.
    .on("html", {
      element(e) {
        e.setAttribute("class", "dark");
      },
    })
    // The interface links to a repository list at the server root; here the list is /forge/.
    .on('a[href="/ui/"]', {
      element(e) {
        e.setAttribute("href", "/forge/");
      },
    })
    .on("head", {
      element(e) {
        e.append('<link rel="stylesheet" href="/forge/assist.css"><script type="module" src="/forge/assist.js"></script>', { html: true });
      },
    })
    .transform(out);
}

// The probe is an authenticated read of the forge's Git ref advertisement, the same request a
// clone starts with, so "up" means the pages and clones will work, and the counts are live.
async function status(env) {
  const started = Date.now();
  let refs;
  if (configured(env)) {
    try {
      const r = await fetch(new URL(`${env.FORGE_ROUTE}/info/refs?service=git-upload-pack`, env.FORGE_ORIGIN), {
        headers: { authorization: `Bearer ${env.FORGE_TOKEN}`, "user-agent": "frankengit.com status" },
        signal: AbortSignal.timeout(6000),
      });
      const type = r.headers.get("content-type") ?? "";
      if (r.ok && type.startsWith("application/x-git-upload-pack-advertisement")) {
        refs = advertisement(new Uint8Array(await r.arrayBuffer()));
      }
    } catch {
      refs = undefined;
    }
  }
  return Response.json(
    { up: Boolean(refs), ms: Date.now() - started, checked: new Date().toISOString(), ...refs },
    { headers: { "cache-control": "no-store" } },
  );
}

/** Counts branches and tags in a protocol v0 ref advertisement and finds the tip of main. */
function advertisement(bytes) {
  const decoder = new TextDecoder();
  const found = { branches: 0, tags: 0, main: null };
  let at = 0;
  while (at + 4 <= bytes.length) {
    const size = Number.parseInt(decoder.decode(bytes.subarray(at, at + 4)), 16);
    if (!Number.isInteger(size) || (size > 0 && size < 4) || at + Math.max(size, 4) > bytes.length) break;
    if (size === 0) {
      at += 4;
      continue;
    }
    const line = bytes.subarray(at + 4, at + size);
    at += size;
    const nul = line.indexOf(0);
    const [oid = "", name = ""] = decoder.decode(nul === -1 ? line : line.subarray(0, nul)).trimEnd().split(" ");
    if (!/^[0-9a-f]{40}([0-9a-f]{24})?$/.test(oid) || name.endsWith("^{}")) continue;
    if (name.startsWith("refs/heads/")) found.branches++;
    if (name.startsWith("refs/tags/")) found.tags++;
    if (name === "refs/heads/main") found.main = oid;
  }
  return found;
}

async function offline(request, env, why) {
  const headers = { "cache-control": "no-store", "retry-after": "60" };
  if (browser(request)) {
    // The lobby page explains what the forge is and shows its status, which will say it is down.
    const lobby = await env.ASSETS.fetch(new Request(new URL("/forge/", request.url)));
    return new Response(lobby.body, { status: 503, headers: { ...headers, "content-type": "text/html; charset=utf-8" } });
  }
  return new Response(`The FrankenGit forge behind frankengit.com is not answering: ${why}. Try again in a minute.\n`, {
    status: 503,
    headers: { ...headers, "content-type": "text/plain; charset=utf-8" },
  });
}
