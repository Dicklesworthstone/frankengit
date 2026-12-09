/**
 * FrankenGit in the page: the site engine (web/engine) is the project's own crates compiled to one
 * WebAssembly command. Each call sends one JSON request on stdin and reads one JSON reply. The module
 * is fetched and compiled once, when a figure first needs it, and every call is logged so the page
 * can show what ran.
 */
import { run } from "./wasi";

declare const FG_WEB_WASM: string;
declare const FG_WEB_BYTES: number;
declare const FG_SAMPLES: Record<string, string>;

export const engineUrl = FG_WEB_WASM;
export const engineBytes = FG_WEB_BYTES;

let compiled: Promise<WebAssembly.Module> | undefined;
let compileMs = 0;
function load() {
  if (!compiled) {
    const t = performance.now();
    compiled = (async () => {
      try {
        return await WebAssembly.compileStreaming(fetch(FG_WEB_WASM));
      } catch {
        // A server that sends the wrong type: compile from the bytes instead.
        return WebAssembly.compile(await (await fetch(FG_WEB_WASM)).arrayBuffer());
      }
    })();
    compiled.then(() => (compileMs = performance.now() - t)).catch(() => (compiled = undefined));
  }
  return compiled;
}

/** Starts fetching the engine early, for a figure that is about to need it. */
export const warm = () => void load().catch(() => {});
export const loaded = () => compiled !== undefined && compileMs > 0;
export const loadMs = () => compileMs;

export interface Reply {
  ok: boolean;
  error?: string;
  /** Milliseconds the engine ran, measured around its `_start`. */
  ms: number;
  [key: string]: any;
}

export interface Logged {
  op: string;
  ok: boolean;
  ms: number;
  inBytes: number;
  outBytes: number;
  at: number;
}
/** Every call this page has made, oldest first. */
export const log: Logged[] = [];

/** The crate that owns each op family, for labels. */
export const owner: Record<string, string> = {
  objects: "fgit-git-object",
  pack: "fgit-pack",
  wire: "fgit-wire",
  txn: "fgit-txn",
  authority: "fgit-authority",
  proof: "fgit-verified-read",
  graph: "fgit-graph",
  agents: "fgit-agent",
};
export const crateOf = (op: string) => {
  if (op === "agents.workspace") return "fgit-treefs";
  if (op === "txn.seal") return "fgit-authority";
  if (op === "graph.history") return "fgit-diff + fgit-graph";
  return owner[op.split(".")[0]!] ?? "fgit-web";
};

/**
 * One request to the engine. It never rejects: an engine that fails to download or compile (a
 * dropped connection, or a cached page asking for a build that is gone) answers { ok: false },
 * which every figure already shows, and the next call tries the download again.
 */
export async function call(op: string, request: Record<string, unknown> = {}): Promise<Reply> {
  const stdin = JSON.stringify({ op, ...request });
  let module: WebAssembly.Module;
  try {
    module = await load();
  } catch (error) {
    return { ok: false, error: `the engine did not load (${(error as Error).message ?? error})`, ms: 0 };
  }
  let r: Awaited<ReturnType<typeof run>>;
  try {
    r = await run(module, { stdin });
  } catch (error) {
    return { ok: false, error: `the engine did not start (${(error as Error).message ?? error})`, ms: 0 };
  }
  const text = new TextDecoder().decode(r.stdout);
  let reply: Reply;
  try {
    reply = JSON.parse(text);
  } catch {
    reply = { ok: false, error: r.stderr || `engine exited ${r.code}`, ms: 0 };
  }
  reply.ms = r.ms;
  const inBytes = new TextEncoder().encode(stdin).length;
  const entry = { op, ok: reply.ok, ms: r.ms, inBytes, outBytes: r.stdout.length, at: Date.now() };
  log.push(entry);
  dispatchEvent(new CustomEvent("fg:call", { detail: entry }));
  return reply;
}

/* ---------- Real inputs recorded when the site was built (src/samples.ts) ---------- */
const fetched = new Map<string, Promise<unknown>>();
function grab<T>(name: string, as: "json" | "bytes"): Promise<T> {
  const url = FG_SAMPLES[name];
  if (!url) return Promise.reject(Error(`no sample named ${name}`));
  if (!fetched.has(url)) {
    const p = fetch(url).then((r) => {
      if (!r.ok) throw Error(`${url}: HTTP ${r.status}`);
      return as === "json" ? r.json() : r.arrayBuffer().then((b) => new Uint8Array(b));
    });
    p.catch(() => fetched.delete(url));
    fetched.set(url, p);
  }
  return fetched.get(url) as Promise<T>;
}
export const sample = <T = any>(name: string) => grab<T>(name, "json");
export const sampleBytes = (name: string) => grab<Uint8Array>(name, "bytes");

/* ---------- Bytes ---------- */
export const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export function fromHex(s: string) {
  const out = new Uint8Array(s.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}
export const kb = (n: number) => (n >= 1e6 ? `${(n / 1e6).toFixed(2)} MB` : n >= 1e4 ? `${Math.round(n / 1e3)} KB` : n >= 1e3 ? `${(n / 1e3).toFixed(1)} KB` : `${n} B`);
export const ms = (v: number) => (v < 1 ? `${v.toFixed(2)} ms` : v < 10 ? `${v.toFixed(1)} ms` : `${Math.round(v)} ms`);
