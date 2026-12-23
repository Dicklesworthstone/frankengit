// Runs before the static assets of frankengit.com.
//
// - www. goes to the apex.
// - /forge/<slug>.git/* reaches a configured `fg serve-http` repository. Caller credentials remain
//   the caller's; anonymous reads use fg's canonical public-read gate. The operator token is used
//   only for a bounded visibility probe, never to retrieve content on a visitor's behalf.
// - /forge/_status reports branch/tag counts only for a currently public repository.
// - /forge/<slug>/* are pages generated from a forge's repository and stored in KV
//   (src/viewer/generate.ts writes them; src/viewer/route.ts serves them).
// - Everything else is the static site in ./out.
import { SUPPORTED_FRAME_LAYOUTS } from "./src/viewer/keys.ts";
import { viewer } from "./src/viewer/route.ts";
import { configuredRepository, readPublicRepositoryVisibility } from "./src/visibility.ts";
import { authRoutes } from "./src/auth/routes.ts";
import { settingsRoutes } from "./src/auth/settings.ts";
export { HostedSignInBroker } from "./src/auth/broker.ts";

const SITE = "frankengit.com";
const SESSION_COOKIE = "__Host-frankengit-session";
const SESSION_TOKEN = /^fg_ses_[0-9a-f]{64}$/;
const MAX_STATUS_BYTES = 4 * 1024 * 1024;

// Only these request headers reach the forge. Cloudflare adds its own; the server refuses a request
// head with more than 64 fields, so nothing else is passed through.
const FORWARD = [
  "accept",
  "accept-language",
  "content-encoding",
  "content-length",
  "content-type",
  "git-protocol",
  "idempotency-key",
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
    const account = await authRoutes(request, env) ?? await settingsRoutes(request, env);
    if (account) return account;
    if (url.pathname === "/forge/_status") return status(request, env, url);
    const repository = url.pathname.match(/^\/forge\/([^/]+)\.git(?=\/|$)/);
    if (repository) return forge(request, env, url, repository[1], repository[0]);
    if (url.pathname.startsWith("/forge/")) {
      const generated = await viewer(request, env, url);
      if (generated) return generated;
    }
    return env.ASSETS.fetch(request);
  },
};

const browser = (request) => (request.headers.get("accept") ?? "").includes("text/html");

// Explicit credentials always win. An invalid session must not turn into an anonymous request,
// and a rejected caller must never be retried with the operator's visibility credential.
function callerCredential(request) {
  const explicit = request.headers.get("authorization");
  if (explicit !== null) {
    return explicit.trim() && explicit.length <= 8192
      ? { authorization: explicit, cookie: false }
      : null;
  }
  const cookies = request.headers.get("cookie") ?? "";
  if (cookies.length > 16384) return null;
  const sessions = cookies.split(";").map((part) => part.trim()).filter((part) => {
    const at = part.indexOf("=");
    return (at < 0 ? part : part.slice(0, at).trim()) === SESSION_COOKIE;
  });
  if (!sessions.length) return { authorization: null, cookie: false };
  if (sessions.length !== 1) return null;
  const raw = sessions[0].slice(SESSION_COOKIE.length + 1);
  return SESSION_TOKEN.test(raw) ? { authorization: `Bearer ${raw}`, cookie: true } : null;
}

function privateResponse(response) {
  const out = new Response(response.body, response);
  out.headers.set("cache-control", "no-store");
  out.headers.set("cdn-cache-control", "no-store");
  out.headers.set("cloudflare-cdn-cache-control", "no-store");
  out.headers.delete("surrogate-control");
  out.headers.delete("expires");
  const vary = new Set((out.headers.get("vary") ?? "").split(",").map((value) => value.trim()).filter(Boolean));
  vary.add("Authorization");
  vary.add("Cookie");
  out.headers.set("vary", [...vary].join(", "));
  return out;
}

function unavailable(request) {
  return privateResponse(new Response(request.method === "HEAD" ? null : "Repository unavailable.\n", {
    status: 401,
    headers: {
      "content-type": "text/plain; charset=utf-8",
      "www-authenticate": 'Basic realm="FrankenGit", Bearer realm="FrankenGit"',
      "x-content-type-options": "nosniff",
    },
  }));
}

async function forge(request, env, url, slug, prefix) {
  const credential = callerCredential(request);
  if (!credential) return unavailable(request);
  // Cookie authority is ambient. Require an actual same-origin Origin on mutations; a
  // Sec-Fetch-Site assertion must never replace a contradictory or missing Origin here.
  if (credential.cookie && !["GET", "HEAD", "OPTIONS"].includes(request.method)
      && (request.headers.get("origin") !== url.origin
          || ["cross-site", "same-site"].includes(request.headers.get("sec-fetch-site")))) {
    return privateResponse(new Response("Cross-origin session request refused.\n", { status: 403 }));
  }
  const binding = configuredRepository(env, slug);
  if (!binding) return unavailable(request);
  if (!credential.authorization && !await readPublicRepositoryVisibility(binding, binding.token)) return unavailable(request);

  let rest = url.pathname.slice(prefix.length);
  const rootBrowser = (rest === "" || rest === "/") && request.method === "GET" && browser(request);
  if (rootBrowser) rest = "/ui/";

  const headers = new Headers();
  for (const name of FORWARD) {
    const value = request.headers.get(name);
    if (value !== null) headers.set(name, value);
  }
  if (credential.authorization) headers.set("authorization", credential.authorization);
  headers.set("cache-control", "no-store");
  // The forge trusts https://frankengit.com as its public origin. When the browser itself reports
  // a same-origin request, say so in the form the forge checks; anything cross-site passes through
  // unchanged and is refused there.
  if (!headers.has("origin") && request.headers.get("sec-fetch-site") === "same-origin") headers.set("origin", url.origin);

  let response;
  try {
    response = await fetch(new URL(binding.route + rest + url.search, binding.origin), {
      method: request.method,
      headers,
      body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
      redirect: "manual",
      cache: "no-store",
      signal: request.signal,
    });
  } catch {
    return offline(request, env, "the tunnel did not answer");
  }
  // 502 and 52x are Cloudflare's own errors for an origin or tunnel that is down.
  if (response.status === 502 || (response.status >= 520 && response.status <= 530)) {
    await response.body?.cancel();
    return offline(request, env, `the tunnel returned ${response.status}`);
  }
  if (response.status === 401) {
    await response.body?.cancel();
    return unavailable(request);
  }
  if (!credential.authorization && !await readPublicRepositoryVisibility(binding, binding.token)) {
    await response.body?.cancel();
    return unavailable(request);
  }
  // Authenticate the root request before redirecting, so private and absent routes have the
  // same denial even when a browser asks for the repository root rather than an API endpoint.
  if (rootBrowser && response.ok) {
    await response.body?.cancel();
    return privateResponse(Response.redirect(new URL(`${prefix}/ui/`, url).href, 302));
  }

  const out = privateResponse(response);
  const location = out.headers.get("location");
  if (location) {
    try {
      const target = new URL(location, binding.origin);
      if (target.origin === new URL(binding.origin).origin
          && (target.pathname === binding.route || target.pathname.startsWith(`${binding.route}/`))) {
        out.headers.set("location", new URL(prefix + target.pathname.slice(binding.route.length) + target.search + target.hash, url).href);
      }
    } catch { /* Keep an invalid upstream Location inert; never interpret it as a repository route. */ }
  }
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

// Even the status widget is a disclosure surface. Authenticate visibility, then retrieve the
// advertisement anonymously so a visibility change cannot turn the probe token into read access.
async function status(request, env, url) {
  const started = Date.now();
  let refs;
  const binding = configuredRepository(env, url.searchParams.get("repository") ?? "frankengit");
  if (binding && await readPublicRepositoryVisibility(binding, binding.token)) {
    try {
      const r = await fetch(new URL(`${binding.route}/info/refs?service=git-upload-pack`, binding.origin), {
        headers: { "user-agent": "frankengit.com status" },
        redirect: "manual",
        cache: "no-store",
        signal: AbortSignal.timeout(6000),
      });
      const type = r.headers.get("content-type") ?? "";
      if (r.ok && type.startsWith("application/x-git-upload-pack-advertisement")) {
        const bytes = await boundedBytes(r, MAX_STATUS_BYTES);
        if (bytes && await readPublicRepositoryVisibility(binding, binding.token)) refs = advertisement(bytes);
      } else {
        await r.body?.cancel();
      }
    } catch {
      refs = undefined;
    }
  }
  const response = Response.json(
    {
      up: Boolean(refs),
      ms: Date.now() - started,
      checked: new Date().toISOString(),
      frameLayouts: [...SUPPORTED_FRAME_LAYOUTS],
      ...refs,
    },
    { headers: { "cache-control": "no-store" } },
  );
  return privateResponse(request.method === "HEAD" ? new Response(null, response) : response);
}

async function boundedBytes(response, limit) {
  const reader = response.body?.getReader();
  if (!reader) return undefined;
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) {
        await reader.cancel();
        return undefined;
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    let at = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, at);
      at += chunk.byteLength;
    }
    return bytes;
  } finally {
    reader.releaseLock();
  }
}

/** Counts branches and tags in a protocol v0 ref advertisement and finds the tip of main. */
function advertisement(bytes) {
  const decoder = new TextDecoder();
  const found = { branches: 0, tags: 0, main: null };
  let at = 0;
  while (at + 4 <= bytes.length) {
    const header = decoder.decode(bytes.subarray(at, at + 4));
    if (!/^[0-9a-f]{4}$/i.test(header)) return undefined;
    const size = Number.parseInt(header, 16);
    if ((size > 0 && size < 4) || at + Math.max(size, 4) > bytes.length) return undefined;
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
  return at === bytes.length && bytes.length >= 4 ? found : undefined;
}

async function offline(request, env, why) {
  const headers = { "cache-control": "no-store", "retry-after": "60" };
  if (browser(request)) {
    // The lobby page explains what the forge is and shows its status, which will say it is down.
    const lobby = await env.ASSETS.fetch(new Request(new URL("/forge/", request.url)));
    return privateResponse(new Response(request.method === "HEAD" ? null : lobby.body, { status: 503, headers: { ...headers, "content-type": "text/html; charset=utf-8" } }));
  }
  return privateResponse(new Response(request.method === "HEAD" ? null : `The FrankenGit forge behind frankengit.com is not answering: ${why}. Try again in a minute.\n`, {
    status: 503,
    headers: { ...headers, "content-type": "text/plain; charset=utf-8" },
  }));
}
