/**
 * Renders the link-preview images in media/share/: 1200x630 PNGs for the overview, each chapter
 * and the forge lobby. Each card pairs the page's headline with a picture drawn from the same real
 * data the page runs on: the recorded forge proof, the engine's own answers to a seal, a workspace
 * edit and a broker request, this repository's history and the live advertisement. Everything is
 * computed here at render time, by the same WebAssembly engine the pages load.
 *
 *   bun src/share.ts [--replace] [--only=<card>] [--out=<dir>]
 *
 * An existing image that would change is left alone and reported unless --replace is given.
 * --out writes every render to another directory instead, for review.
 * Browser: the installed Google Chrome, or SMOKE_CHANNEL / SMOKE_EXECUTABLE as for smoke.ts.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { chromium } from "playwright-core";
import { chapters } from "./home";
import { checked, engine, engineCrates, forge, history, measured, repo } from "./samples";

const root = resolve(import.meta.dir, "..");
const dir = join(root, "media/share");
const replace = process.argv.includes("--replace");

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const n = (v: number) => v.toLocaleString("en-US");
const kb = (b: number) => `${Math.round(b / 1000)} KB`;
const bare = (h: string) => String(h).replace(/^alg:\d+:/, "");
const chips = (items: string[]) => `<div class="chips">${items.map((c) => `<span>${c}</span>`).join("")}</div>`;

/* ---------- The pictures ---------- */

/** The recorded proof for the forge's latest commit, climbing from its leaf to the closure root. */
function proofArt() {
  const p = checked.path as { index: number; leaves: number; siblings: string[] };
  const levels = p.siblings.length;
  const [L, R, T, B] = [8, 408, 112, 318];
  const RX = (L + R) / 2;
  const x = (start: number, size: number, level: number) => {
    const frac = Math.min(1, (start + size / 2) / p.leaves);
    return RX + (frac - 0.5) * (R - L) * (1 - level / levels);
  };
  const y = (level: number) => B - ((B - T) * level) / levels;
  const out: string[] = [`<path d="M${L} ${B} L${RX} ${T} L${R} ${B} Z" class="tri"/>`];
  for (let depth = 1; depth <= 6; depth++) {
    const count = 2 ** depth;
    const half = ((R - L) / 2) * (depth / levels);
    for (let i = 0; i < count; i++) out.push(`<circle cx="${RX - half + (2 * half * (i + 0.5)) / count}" cy="${T + ((B - T) * depth) / levels}" r="1.4" class="ghost"/>`);
  }
  for (let i = 0; i < 100; i++) out.push(`<rect x="${L + ((R - L) * (i + 0.5)) / 100 - 1}" y="${B + 6}" width="2" height="9" rx="1" class="tick"/>`);
  const shade: string[] = [];
  const path: string[] = [];
  let px = x(p.index, 1, 0);
  let py = B;
  for (let level = 1; level <= levels; level++) {
    const size = 2 ** level;
    const start = Math.floor(p.index / size) * size;
    const nx = x(start, size, level);
    const ny = y(level);
    const child = size / 2;
    const own = Math.floor(p.index / child) * child;
    const sib = own === start ? start + child : start;
    const sx = x(sib, child, level - 1);
    const sy = y(level - 1);
    if (sib < p.leaves) shade.push(`<path d="M${sx} ${sy} L${x(sib, 0, 0)} ${B} L${x(Math.min(p.leaves, sib + child), 0, 0)} ${B} Z" class="sub"/>`);
    path.push(`<line x1="${sx}" y1="${sy}" x2="${nx}" y2="${ny}" class="sibline"/><circle cx="${sx}" cy="${sy}" r="3.4" class="sib"/>`);
    if (level > levels - 6) {
      const left = sx < nx;
      path.push(`<text x="${sx + (left ? -7 : 7)}" y="${sy + 3.5}" class="hex" text-anchor="${left ? "end" : "start"}">${p.siblings[level - 1]!.slice(0, 6)}</text>`);
    }
    path.push(`<line x1="${px}" y1="${py}" x2="${nx}" y2="${ny}" class="up"/>`);
    px = nx;
    py = ny;
  }
  out.push(...shade, ...path);
  out.push(`<circle cx="${x(p.index, 1, 0)}" cy="${B}" r="5.5" class="leaf"/>`);
  out.push(`<line x1="${RX}" y1="${T}" x2="${RX}" y2="68" class="link"/><circle cx="${RX}" cy="${T}" r="8" class="rootdot"/>`);
  out.push(
    `<rect x="${RX - 104}" y="4" width="208" height="64" rx="12" class="headbox"/>`,
    `<text x="${RX}" y="24" class="k" text-anchor="middle">AUTHORITY HEAD</text>`,
    `<text x="${RX}" y="44" class="v" text-anchor="middle">generation ${checked.head.generation}</text>`,
    `<text x="${RX}" y="59" class="pin" text-anchor="middle">pin ${bare(forge.head).slice(0, 16)}…</text>`,
    `<text x="${L}" y="${B + 34}" class="foot">leaf ${n(p.index)} of ${n(p.leaves)}: commit ${forge.commit.slice(0, 10)}</text>`,
  );
  return `<svg viewBox="0 0 416 360" class="art-svg">${out.join("")}</svg>`;
}

/** Four intents, one sealed transaction, one conditional write. */
function decideArt() {
  const row = (op: string, colour: string, what: string, note = "") =>
    `<div class="intent"><b style="--o:${colour}">${op}</b><code>${what}</code>${note ? `<span>${note}</span>` : ""}</div>`;
  const starts = [40, 150, 266, 376];
  return `<div class="stack">
${row("update", "#5cc8ff", "refs/heads/main", `→ ${forge.commit.slice(0, 8)}`)}
${row("merge", "#a78bfa", "pull request #23")}
${row("issue", "#ffc857", "close #19")}
${row("check", "#3ee0b0", "test", "passed")}
<svg viewBox="0 0 416 58" class="funnel">${starts.map((s) => `<path d="M${s} 0 C ${s} 30, 208 24, 208 54"/>`).join("")}<circle cx="208" cy="54" r="4"/></svg>
<div class="decision"><p class="k">One sealed transaction</p><p class="big">one conditional write</p><p class="sm">head generation ${checked.head.generation} → ${checked.head.generation + 1}: all four take effect, or none</p></div></div>`;
}

/** A push, the same push retried, and the same key reused for a different push: the engine's answers. */
async function retryArt() {
  const parent = repo.commit.body.match(/^parent ([0-9a-f]{40})$/m)?.[1];
  if (!parent) throw Error("share: the sample commit has no parent line");
  const push = { key: "push-1", commands: [{ ref: "refs/heads/main", expect: parent, new: repo.commit.id }] };
  const other = { key: "push-1", commands: [{ ref: "refs/heads/main", expect: parent, new: parent }] };
  const seal = await engine("txn.seal", { attempts: [push, push, other] });
  const [a, b, c] = seal.attempts as { admission: string; refusal?: string; tx: string; seal_bytes: number }[];
  if (a?.admission !== "Created" || b?.admission !== "IdenticalRetry" || c?.admission !== "Rejected") throw Error(`share: unexpected seal answers ${JSON.stringify(seal.attempts)}`);
  const att = (num: number, what: string, cls: string, verdict: string, tx: string) =>
    `<div class="att ${cls}"><span class="num">${num}</span><div class="what"><b>${what}</b><code>key push-1</code></div><div class="ans"><span class="verdict">${verdict}</span><code>tx ${tx.slice(0, 10)}</code></div></div>`;
  return {
    art: `<div class="stack attempts">
${att(1, "git push", "ok", "Created", a.tx)}
${att(2, "the same push, retried", "same", "IdenticalRetry", b.tx)}
${att(3, "same key, different push", "bad", c.refusal ?? "Rejected", c.tx)}
<div class="bracket">Attempts 1 and 2 are one transaction with one answer</div></div>`,
    bytes: a.seal_bytes,
  };
}

/** This commit's object header and both of its ids, then README.md's history packed. */
async function gitArt() {
  const body = new TextEncoder().encode(repo.commit.body);
  const id = await engine("objects.identify", { kind: "commit", body: Buffer.from(body).toString("hex") });
  if (id.sha1 !== repo.commit.id) throw Error(`share: engine id ${id.sha1} differs from git's ${repo.commit.id}`);
  const lines = repo.commit.body.split("\n").filter((l: string) => /^(tree|parent) /.test(l)).slice(0, 2);
  const group = (h: string, k: number) => h.slice(0, k).match(/.{1,8}/g)!.join(" ");
  const ratio = measured.readmeBytes / measured.readmePackBytes;
  return `<div class="stack">
<div class="obj"><p class="hdr">commit ${body.length}<i>\\0</i></p>${lines.map((l: string) => `<p>${esc(l.split(" ")[0]!)} <span>${l.split(" ")[1]!.slice(0, 24)}…</span></p>`).join("")}<p class="dim">author, committer, message…</p></div>
<div class="digest"><span class="alg">SHA-1</span><code>${group(id.sha1, 40)}</code><span class="eq">= git rev-parse HEAD</span></div>
<div class="digest b"><span class="alg">SHA-256</span><code>${group(id.sha256, 40)} …</code></div>
<div class="packbars"><p class="k">${measured.readmeVersions} versions of README.md</p><div class="bars">${Array.from({ length: measured.readmeVersions }, () => "<i></i>").join("")}</div><div class="packed" style="width:${Math.max(3, 100 / ratio)}%"></div><p class="sm"><b>${kb(measured.readmeBytes)}</b> of text in a <b>${kb(measured.readmePackBytes)}</b> pack, ${ratio.toFixed(1)}× smaller</p></div></div>`;
}

/** A stretch of this repository's real commit graph, lanes assigned the way `git log --graph` does. */
function historyArt() {
  const S = 86;
  const N = 27;
  const P: number[][] = history.parents;
  const lanes: (number | undefined)[] = [];
  const laneOf = new Map<number, number>();
  for (let i = S; i < S + N; i++) {
    let lane = lanes.indexOf(i);
    if (lane < 0) {
      lane = lanes.indexOf(undefined);
      if (lane < 0) lane = lanes.length;
    }
    for (let k = 0; k < lanes.length; k++) if (lanes[k] === i) lanes[k] = undefined;
    laneOf.set(i, lane);
    const ps = P[i] ?? [];
    lanes[lane] = ps[0];
    for (const q of ps.slice(1)) {
      if (lanes.includes(q)) continue;
      let free = lanes.indexOf(undefined);
      if (free < 0) free = lanes.length;
      lanes[free] = q;
    }
  }
  const width = Math.max(...laneOf.values()) + 1;
  const lx = (lane: number) => 14 + lane * 22;
  const ry = (i: number) => 10 + (i - S) * 12.6;
  const bottom = ry(S + N) + 4;
  const palette = ["#2dd4bf", "#5cc8ff", "#a78bfa", "#ffc857", "#ff8a3d", "#f472b6", "#3ee0b0"];
  const edges: string[] = [];
  const dots: string[] = [];
  for (let i = S; i < S + N; i++) {
    const lane = laneOf.get(i)!;
    const x1 = lx(lane);
    const y1 = ry(i);
    for (const [k, q] of (P[i] ?? []).entries()) {
      const qLane = laneOf.get(q) ?? lanes.indexOf(q);
      const target = qLane < 0 ? lane : qLane;
      const x2 = lx(target);
      const y2 = q < S + N ? ry(q) : bottom;
      const colour = palette[(k === 0 ? lane : target) % palette.length];
      edges.push(
        x1 === x2
          ? `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${colour}"/>`
          : `<path d="M${x1} ${y1} C ${x1} ${y1 + 10}, ${x2} ${y1 + 4}, ${x2} ${Math.min(y2, y1 + 16)} L${x2} ${y2}" stroke="${colour}"/>`,
      );
    }
    const parents = (P[i] ?? []).length;
    const cls = parents > 2 ? "oct" : parents > 1 ? "mrg" : "c";
    dots.push(`<circle cx="${x1}" cy="${y1}" r="${parents > 2 ? 6 : parents > 1 ? 4.6 : 3.4}" class="${cls}" style="--c:${palette[lane % palette.length]}"/>`);
    dots.push(`<text x="${lx(width) + 6}" y="${y1 + 3.6}" class="id${parents > 2 ? " hot" : ""}">${history.ids.slice(i * 8, i * 8 + 8)}${parents > 2 ? `  ← ${parents}-parent merge` : parents > 1 ? "  merge" : ""}</text>`);
  }
  return `<svg viewBox="0 0 416 ${Math.ceil(bottom + 6)}" class="art-svg dag">${edges.join("")}${dots.join("")}</svg>`;
}

/** A workspace edit inside and outside the agent's scope, and broker requests inside and outside its run. */
async function agentsArt() {
  const ws = await engine("agents.workspace", {
    trees: [{ body: repo.tree.body }, { body: repo.docs.body }],
    root: repo.tree.id,
    read: repo.names,
    write: ["docs/agents"],
    edits: [
      { path: "docs/agents/plan.md", text: "plan\n" },
      { path: "README.md", text: "edited\n" },
    ],
  });
  const br = await engine("agents.broker", {
    run: ["read", "workspace"],
    capability: ["read", "workspace"],
    budget: 3,
    requests: [
      { op: "read", cost: 1 },
      { op: "workspace", cost: 1 },
      { op: "secret", cost: 1 },
      { op: "push", cost: 2 },
    ],
  });
  const line = (what: string, ok: boolean, why: string) => `<div class="req ${ok ? "ok" : "bad"}"><code>${esc(what)}</code><span>${esc(why)}</span></div>`;
  const edits = (ws.edits as { path: string; outcome: string; refusal?: string }[]).map((e) => line(`write ${e.path}`, e.outcome === "staged", e.refusal ?? e.outcome));
  const reqs = (br.requests as { op: string; outcome: string; refusal?: string }[]).map((r) => line(r.op, r.outcome === "granted", r.refusal ?? r.outcome));
  const granted = (br.requests as { outcome: string; cost: number }[]).filter((r) => r.outcome === "granted").reduce((s, r) => s + r.cost, 0);
  return {
    art: `<div class="stack">
<p class="k">Workspace · write scope <b>docs/agents</b></p>${edits.join("")}
<p class="k gap">Effect broker · this run allows read, workspace</p>${reqs.join("")}
<div class="budget"><span>budget</span><i style="width:${(granted / 3) * 100}%"></i><em>${granted} of 3 reserved, ${br.released} released at the end</em></div></div>`,
    quiescent: br.quiescent as boolean,
  };
}

/** The 17 sibling hashes of the recorded proof, leaf to root. */
function verifyArt() {
  const p = checked.path as { index: number; siblings: string[] };
  const rows = p.siblings.map((h, level) => {
    const left = ((p.index >> level) & 1) === 1;
    return `<div class="pr"><span class="lv">${String(level + 1).padStart(2, "0")}</span><span class="side">${left ? "◀" : "▶"}</span><code>${h.slice(0, 40)}</code></div>`;
  });
  return `<div class="stack proofrows">${rows.join("")}<div class="pr root"><span class="lv">=</span><span class="side">✓</span><code>${bare(checked.object_closure_root).slice(0, 26)}… the head’s root</code></div></div>`;
}

/** The crates compiled into the page engine. */
function rustArt() {
  return `<div class="stack"><p class="mega">${kb(measured.engineBytes)}<span>of WebAssembly, run by the pages</span></p><div class="crates">${engineCrates.map((c) => `<span>${c}</span>`).join("")}</div></div>`;
}

/** The live forge's advertisement, decoded. */
function forgeArt() {
  const b = Buffer.from(forge.advert, "hex");
  const lines: string[] = [];
  for (let i = 0; i + 4 <= b.length; ) {
    const len = parseInt(b.subarray(i, i + 4).toString("latin1"), 16);
    if (!len) {
      i += 4;
      continue;
    }
    lines.push(b.subarray(i + 4, i + len).toString("latin1").replace(/\n$/, ""));
    i += len;
  }
  const refs = lines
    .filter((l) => /^[0-9a-f]{40} /.test(l))
    .map((l) => {
      const [head, caps] = l.split("\0");
      return { id: head!.slice(0, 8), name: head!.slice(41), caps: (caps ?? "").split(" ").filter(Boolean) };
    });
  const caps = refs[0]?.caps ?? [];
  return {
    art: `<div class="term"><p class="cmd"><b>$</b>git clone https://frankengit.com/forge/frankengit.git</p><p class="c"># what the forge advertises, live</p>${refs
      .slice(0, 6)
      .map((r) => `<p><span class="oid">${r.id}</span> ${esc(r.name.length > 34 ? `${r.name.slice(0, 33)}…` : r.name)}</p>`)
      .join("")}<div class="caps">${caps
      .slice(0, 9)
      .map((c) => `<span>${esc(c.split("=")[0]!)}</span>`)
      .join("")}</div></div>`,
    refs: refs.length,
    caps: caps.length,
  };
}

/* ---------- The cards ---------- */

interface Card {
  name: string;
  eyebrow: string;
  /** One phrase in *asterisks* is drawn in the card's colour, as on the pages. */
  title: string;
  colour: string;
  label: string;
  art: string;
  chips: string[];
  foot: string;
}

const chapter = (id: string) => {
  const c = chapters.find((x) => x.id === id);
  if (!c) throw Error(`share: no chapter ${id}`);
  return { name: c.id, eyebrow: `${c.number} · ${c.label}`, title: c.title, colour: c.colour };
};
const retry = await retryArt();
const agents = await agentsArt();
const lobby = forgeArt();
const cards: Card[] = [
  {
    name: "home",
    eyebrow: "Pure Rust · stock Git clients",
    title: "A Git forge that can’t *disagree with itself*.",
    colour: "#3ee0b0",
    label: "A live answer, checked in the page",
    art: proofArt(),
    chips: [`<b>${n(measured.proofBytes)}</b>-byte proof`, `<b>${measured.proofHashes}</b> hashes`, "verified ✓"],
    foot: "verified in WebAssembly",
  },
  {
    ...chapter("decide"),
    label: "One transaction, four effects",
    art: decideArt(),
    chips: ["refs", "pull requests", "issues", "checks"],
    foot: "fgit-txn · fgit-authority",
  },
  {
    ...chapter("retry"),
    label: "The engine’s answers to three pushes",
    art: retry.art,
    chips: [`<b>${retry.bytes}</b>-byte seal`, "one terminal decision"],
    foot: "fgit-authority",
  },
  {
    ...chapter("git"),
    label: "This commit, identified by the engine",
    art: await gitArt(),
    chips: ["SHA-1", "SHA-256", "packs", "protocol v0 + v2"],
    foot: "fgit-git-object · fgit-pack",
  },
  {
    ...chapter("history"),
    label: "This repository’s commit graph",
    art: historyArt(),
    chips: [`<b>${n(measured.commits)}</b> commits`, `<b>${n(measured.merges)}</b> merges`, "witnessed"],
    foot: "fgit-graph · fgit-diff",
  },
  {
    ...chapter("agents"),
    label: "What the engine allowed, and refused",
    art: agents.art,
    chips: ["scoped workspace", agents.quiescent ? "quiescent ✓" : "draining"],
    foot: "fgit-treefs · fgit-agent",
  },
  {
    ...chapter("verify"),
    label: "The audit path of a live answer",
    art: verifyArt(),
    chips: [`leaf <b>${n(checked.path.index)}</b> of ${n(checked.path.leaves)}`, "checked offline ✓"],
    foot: "fg verify-object, or this page",
  },
  {
    ...chapter("rust"),
    label: `${engineCrates.length} crates in every page`,
    art: rustArt(),
    chips: ["#![forbid(unsafe_code)]", "no C, no FFI"],
    foot: "One Cargo.lock, all Rust",
  },
  {
    name: "forge",
    eyebrow: "Live · read-only",
    title: "The forge, *serving itself*.",
    colour: "#3ee0b0",
    label: "frankengit.com/forge",
    art: lobby.art,
    chips: [`<b>${lobby.refs}</b> refs`, `<b>${lobby.caps}</b> capabilities`, "fg serve-http"],
    foot: "Clone it with stock Git",
  },
];

/* ---------- Rendering ---------- */

const font = (pkg: string, file: string) =>
  readFileSync(join(root, "node_modules/@fontsource-variable", pkg, "files", `${file}.woff2`)).toString("base64");
const inter = font("inter", "inter-latin-opsz-normal");
const mono = font("jetbrains-mono", "jetbrains-mono-latin-wght-normal");
const icon = readFileSync(join(root, "static/icon.svg"), "utf8");

const css = `
@font-face { font-family: Inter; src: url(data:font/woff2;base64,${inter}) format("woff2"); font-weight: 100 900; }
@font-face { font-family: Mono; src: url(data:font/woff2;base64,${mono}) format("woff2"); font-weight: 100 800; }
* { margin: 0; box-sizing: border-box; }
body { position: relative; width: 1200px; height: 630px; overflow: hidden; color: #eef2f8; background: #05070b; font-family: Inter; }
.glow { position: absolute; inset: 0; background:
  radial-gradient(720px 520px at 84% 30%, color-mix(in srgb, var(--c) 22%, transparent), transparent 70%),
  radial-gradient(640px 420px at -6% 110%, rgb(255 138 61 / 0.12), transparent 70%),
  radial-gradient(520px 380px at 30% -20%, rgb(92 200 255 / 0.08), transparent 70%); }
.grid { position: absolute; inset: 0;
  background-image: linear-gradient(rgb(255 255 255 / 0.035) 1px, transparent 1px), linear-gradient(90deg, rgb(255 255 255 / 0.035) 1px, transparent 1px);
  background-size: 44px 44px; -webkit-mask-image: radial-gradient(ellipse 70% 80% at 30% 40%, #000 10%, transparent 75%); }
.left { position: absolute; left: 68px; top: 54px; bottom: 50px; width: 560px; display: flex; flex-direction: column; }
.brand { display: flex; align-items: center; gap: 16px; font-size: 30px; font-weight: 740; letter-spacing: -0.02em; }
.brand svg { width: 52px; height: 52px; border-radius: 13px; box-shadow: 0 0 0 1px rgb(255 255 255 / 0.12); }
.eyebrow { margin-top: auto; font: 650 20px/1 Mono; letter-spacing: 0.15em; text-transform: uppercase; color: var(--c); }
h1 { margin-top: 20px; font-size: 64px; line-height: 1.02; font-weight: 820; letter-spacing: -0.045em; text-wrap: balance; }
h1 em { font-style: normal; color: var(--c); }
.foot { display: flex; justify-content: space-between; align-items: center; margin-top: 38px; padding-top: 22px; border-top: 1px solid rgb(255 255 255 / 0.1); font: 500 19px/1 Mono; color: #97a5ba; }
.foot b { color: #eef2f8; font-weight: 650; }
.foot span { display: flex; align-items: center; gap: 10px; }
.foot span::before { content: ""; width: 9px; height: 9px; border-radius: 50%; background: var(--c); box-shadow: 0 0 10px var(--c); }
.panel { position: absolute; left: 664px; top: 40px; width: 496px; height: 550px; display: flex; flex-direction: column; padding: 22px 24px 20px;
  border: 1px solid rgb(255 255 255 / 0.13); border-radius: 28px;
  background: linear-gradient(180deg, rgb(255 255 255 / 0.05), transparent 220px), rgb(9 13 20 / 0.9);
  box-shadow: 0 40px 90px -30px rgb(0 0 0 / 0.95), 0 0 0 1px rgb(0 0 0 / 0.4), inset 0 1px 0 rgb(255 255 255 / 0.06); }
.ph { display: flex; align-items: center; gap: 10px; font: 650 14px/1 Mono; letter-spacing: 0.13em; text-transform: uppercase; color: #97a5ba; }
.ph i { width: 9px; height: 9px; border-radius: 50%; background: var(--c); box-shadow: 0 0 12px var(--c); }
.art { flex: 1; display: flex; align-items: center; justify-content: center; min-height: 0; margin: 12px 0; }
.art-svg { width: 100%; height: 100%; overflow: visible; }
.chips { display: flex; flex-wrap: wrap; gap: 8px; }
.chips span { padding: 7px 12px; border-radius: 999px; border: 1px solid color-mix(in srgb, var(--c) 40%, transparent); background: color-mix(in srgb, var(--c) 10%, transparent); font: 600 15px/1 Mono; color: #dfe6f0; }
.chips b { color: var(--c); font-weight: 750; }
.edge { position: absolute; left: 0; right: 0; bottom: 0; height: 6px; background: linear-gradient(90deg, var(--c), color-mix(in srgb, var(--c) 0%, transparent) 80%); }

/* proof */
.tri { fill: rgb(92 200 255 / 0.035); stroke: rgb(196 212 238 / 0.16); stroke-dasharray: 2 5; }
.ghost { fill: rgb(196 212 238 / 0.28); }
.tick { fill: rgb(196 212 238 / 0.15); }
.sub { fill: rgb(62 224 176 / 0.05); stroke: rgb(62 224 176 / 0.16); stroke-width: 0.8; }
.sibline { stroke: rgb(62 224 176 / 0.4); stroke-width: 1; }
.sib { fill: #05070b; stroke: #3ee0b0; stroke-width: 1.6; }
.up { stroke: #ff8a3d; stroke-width: 3; stroke-linecap: round; filter: drop-shadow(0 0 5px rgb(255 138 61 / 0.7)); }
.leaf { fill: #ff8a3d; stroke: #fff; stroke-width: 1.6; filter: drop-shadow(0 0 8px rgb(255 138 61 / 0.9)); }
.rootdot { fill: #3ee0b0; filter: drop-shadow(0 0 12px #3ee0b0); }
.link { stroke: #3ee0b0; stroke-width: 1.6; stroke-dasharray: 3 4; }
.headbox { fill: rgb(62 224 176 / 0.1); stroke: #3ee0b0; stroke-width: 1.4; }
.k { font: 700 9.5px Mono; letter-spacing: 0.18em; fill: #97a5ba; }
.v { font: 760 17px Inter; letter-spacing: -0.02em; fill: #fff; }
.pin { font: 500 10.5px Mono; fill: #5cc8ff; }
.hex { font: 500 10px Mono; fill: #b8c4d6; }
text.foot { font: 600 11.5px Mono; fill: #97a5ba; }

/* shared stacks */
.stack { width: 100%; display: flex; flex-direction: column; gap: 8px; }
p.k { font: 700 12px/1.2 Mono; letter-spacing: 0.14em; text-transform: uppercase; color: #97a5ba; }
p.k b { color: var(--c); }
p.k.gap { margin-top: 10px; }
p.sm { font-size: 15px; color: #b8c4d6; }
p.sm b { color: #fff; }

/* decide */
.intent { display: flex; align-items: center; gap: 12px; padding: 10px 14px; border-radius: 13px; border: 1px solid rgb(255 255 255 / 0.1); background: rgb(255 255 255 / 0.03); }
.intent b { min-width: 74px; padding: 4px 8px; border-radius: 7px; background: color-mix(in srgb, var(--o) 16%, transparent); color: var(--o); font: 700 14px/1 Mono; text-align: center; }
.intent code { font: 600 17px Mono; color: #fff; }
.intent span { margin-left: auto; font: 500 15px Mono; color: #97a5ba; }
.funnel { width: 100%; height: 50px; overflow: visible; }
.funnel path { fill: none; stroke: color-mix(in srgb, var(--c) 70%, transparent); stroke-width: 2; }
.funnel circle { fill: var(--c); filter: drop-shadow(0 0 8px var(--c)); }
.decision { padding: 14px 18px; border-radius: 16px; border: 1.5px solid var(--c); background: color-mix(in srgb, var(--c) 12%, transparent); box-shadow: 0 0 40px -10px var(--c); }
.decision .big { margin: 6px 0 4px; font-size: 27px; font-weight: 800; letter-spacing: -0.03em; }
.decision .sm { font-size: 15px; }

/* retry */
.attempts { gap: 12px; }
.att { display: grid; grid-template-columns: 34px 1fr auto; align-items: center; gap: 12px; padding: 14px 16px; border-radius: 15px; border: 1px solid rgb(255 255 255 / 0.1); background: rgb(255 255 255 / 0.03); }
.att .num { display: grid; place-items: center; width: 32px; height: 32px; border-radius: 50%; border: 1px solid rgb(255 255 255 / 0.2); font: 700 15px Mono; color: #c5cfde; }
.att .what b { display: block; font-size: 18px; font-weight: 700; }
.att .what code { font: 500 13px Mono; color: #97a5ba; }
.att .ans { display: flex; flex-direction: column; align-items: flex-end; gap: 6px; }
.att .verdict { padding: 5px 10px; border-radius: 8px; font: 700 14px/1 Mono; }
.att .ans code { font: 600 13.5px Mono; color: #c5cfde; }
.att.ok .verdict { background: rgb(62 224 176 / 0.15); color: #3ee0b0; }
.att.same .verdict { background: rgb(255 200 87 / 0.15); color: #ffc857; }
.att.bad { border-color: rgb(255 93 115 / 0.4); background: rgb(255 93 115 / 0.06); }
.att.bad .verdict { background: rgb(255 93 115 / 0.16); color: #ff8b9b; }
.att.ok .ans code, .att.same .ans code { color: #ffc857; }
.bracket { margin-top: 4px; padding: 12px 16px; border-radius: 14px; border: 1.5px dashed rgb(255 200 87 / 0.5); font: 600 16px/1.35 Inter; color: #ffe3a3; text-align: center; }

/* git */
.obj { padding: 12px 16px; border-radius: 13px; background: rgb(0 0 0 / 0.35); border: 1px solid rgb(255 255 255 / 0.08); font: 500 14.5px/1.55 Mono; color: #c5cfde; }
.obj .hdr { color: #fff; font-weight: 700; }
.obj .hdr i { font-style: normal; margin-left: 2px; padding: 0 5px; border-radius: 5px; background: rgb(255 200 87 / 0.18); color: #ffc857; }
.obj span { color: #5cc8ff; }
.obj .dim { color: #6b778a; }
.digest { display: grid; grid-template-columns: 74px 1fr; gap: 4px 10px; align-items: baseline; padding: 10px 14px; border-radius: 13px; border: 1px solid color-mix(in srgb, var(--c) 45%, transparent); background: color-mix(in srgb, var(--c) 9%, transparent); }
.digest .alg { font: 700 13px Mono; color: var(--c); }
.digest code { font: 600 15px Mono; color: #fff; }
.digest .eq { grid-column: 2; font: 600 12.5px Mono; color: #3ee0b0; }
.digest.b { border-color: rgb(167 139 250 / 0.45); background: rgb(167 139 250 / 0.08); }
.digest.b .alg { color: #a78bfa; }
.packbars { margin-top: 4px; display: flex; flex-direction: column; gap: 7px; }
.bars { display: flex; gap: 3px; height: 16px; }
.bars i { flex: 1; border-radius: 4px; background: rgb(92 200 255 / 0.28); }
.packed { height: 16px; border-radius: 4px; background: linear-gradient(90deg, #ff8a3d, #ffc857); box-shadow: 0 0 14px rgb(255 138 61 / 0.6); }

/* history */
.dag line, .dag path { fill: none; stroke-width: 2.2; stroke-linecap: round; opacity: 0.85; }
.dag circle.c { fill: #05070b; stroke: var(--c); stroke-width: 2; }
.dag circle.mrg { fill: var(--c); }
.dag circle.oct { fill: #ff8a3d; stroke: #fff; stroke-width: 1.6; filter: drop-shadow(0 0 8px #ff8a3d); }
.dag text.id { font: 500 10.5px Mono; fill: #8794a8; }
.dag text.id.hot { fill: #ffc4a0; font-weight: 700; }

/* agents */
.req { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 9px 14px; border-radius: 12px; border: 1px solid rgb(255 255 255 / 0.09); background: rgb(255 255 255 / 0.03); }
.req code { font: 600 15.5px Mono; color: #fff; }
.req span { display: flex; align-items: center; gap: 7px; font: 700 13.5px Mono; }
.req.ok span { color: #3ee0b0; }
.req.ok span::before { content: "✓"; }
.req.bad { border-color: rgb(255 93 115 / 0.35); background: rgb(255 93 115 / 0.06); }
.req.bad span { color: #ff8b9b; }
.req.bad span::before { content: "✕"; }
.budget { display: grid; grid-template-columns: auto 1fr; align-items: center; gap: 6px 12px; margin-top: 8px; font: 600 13px Mono; color: #97a5ba; }
.budget i { height: 10px; border-radius: 99px; background: linear-gradient(90deg, var(--c), color-mix(in srgb, var(--c) 50%, #fff)); box-shadow: 0 0 12px var(--c); }
.budget em { grid-column: 2; font-style: normal; color: #b8c4d6; }

/* verify */
.proofrows { gap: 2px; }
.pr { display: grid; grid-template-columns: 28px 18px 1fr; align-items: center; gap: 6px; padding: 1px 10px; border-radius: 6px; background: rgb(255 255 255 / 0.025); font: 500 12.6px/1.36 Mono; }
.pr .lv { color: #6b778a; font-weight: 700; }
.pr .side { color: var(--c); }
.pr code { color: #c5cfde; overflow: hidden; white-space: nowrap; }
.pr.root { margin-top: 4px; padding: 6px 10px; border: 1.5px solid var(--c); background: color-mix(in srgb, var(--c) 12%, transparent); }
.pr.root code { color: #fff; font-weight: 650; }

/* rust */
.mega { display: flex; align-items: baseline; gap: 14px; font-size: 56px; line-height: 1; font-weight: 830; letter-spacing: -0.05em; color: var(--c); white-space: nowrap; }
.mega span { font-size: 16px; font-weight: 500; letter-spacing: 0; color: #b8c4d6; white-space: normal; line-height: 1.3; }
.crates { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; margin-top: 10px; }
.crates span { padding: 5px 11px; border-radius: 9px; border: 1px solid color-mix(in srgb, var(--c) 32%, transparent); background: color-mix(in srgb, var(--c) 7%, transparent); font: 600 13.5px/1.4 Mono; color: #f3e6ef; }

/* forge */
.term { width: 100%; padding: 16px 14px 14px; border-radius: 16px; background: #020306; border: 1px solid rgb(255 255 255 / 0.1); font: 500 14.5px/1.75 Mono; color: #c5cfde; }
.term .cmd { color: #fff; font-weight: 650; font-size: 12.4px; white-space: nowrap; }
.term .cmd b { color: var(--c); margin-right: 8px; }
.term .c { margin-top: 8px; color: #6b778a; }
.term .oid { color: #ffc857; margin-right: 6px; }
.caps { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 12px; }
.caps span { padding: 4px 9px; border-radius: 7px; border: 1px solid rgb(255 255 255 / 0.13); font: 600 12.5px/1.2 Mono; color: #dfe6f0; }
`;

function html(card: Card) {
  const title = esc(card.title).replace(/\*(.+?)\*/g, "<em>$1</em>");
  return `<!doctype html><html><head><meta charset="utf-8"><style>${css}</style></head><body style="--c:${card.colour}">
<div class="glow"></div><div class="grid"></div>
<div class="left"><div class="brand">${icon}FrankenGit</div>
<p class="eyebrow">${esc(card.eyebrow)}</p><h1>${title}</h1>
<div class="foot"><b>frankengit.com</b><span>${esc(card.foot)}</span></div></div>
<div class="panel"><div class="ph"><i></i>${esc(card.label)}</div><div class="art">${card.art}</div>${chips(card.chips)}</div>
<div class="edge"></div></body></html>`;
}

mkdirSync(dir, { recursive: true });
const only = process.argv.find((a) => a.startsWith("--only="))?.slice(7);
const outDir = process.argv.find((a) => a.startsWith("--out="))?.slice(6);
if (outDir) mkdirSync(outDir, { recursive: true });
const browser = await chromium.launch(
  process.env.SMOKE_EXECUTABLE ? { executablePath: process.env.SMOKE_EXECUTABLE } : { channel: process.env.SMOKE_CHANNEL ?? "chrome" },
);
const kept: string[] = [];
try {
  const page = await browser.newPage({ viewport: { width: 1200, height: 630 }, deviceScaleFactor: 1 });
  for (const card of cards) {
    if (only && card.name !== only) continue;
    await page.setContent(html(card), { waitUntil: "load" });
    await page.evaluate(() => document.fonts.ready);
    const overflow = await page.evaluate(() => {
      const art = document.querySelector(".art")!;
      const left = document.querySelector(".left")!;
      return { art: art.scrollHeight > art.clientHeight + 2, left: left.lastElementChild!.getBoundingClientRect().bottom > left.getBoundingClientRect().bottom + 1 };
    });
    if (overflow.art || overflow.left) console.warn(`share: ${card.name} overflows ${JSON.stringify(overflow)}`);
    const png = await page.screenshot({ type: "png" });
    if (outDir) {
      writeFileSync(join(outDir, `${card.name}.png`), png);
      continue;
    }
    const file = join(dir, `${card.name}.png`);
    if (existsSync(file) && !replace) {
      if (!readFileSync(file).equals(png)) kept.push(card.name);
      continue;
    }
    writeFileSync(file, png);
    console.log(`share: wrote media/share/${card.name}.png (${Math.round(png.length / 1024)} KiB)`);
  }
} finally {
  await browser.close();
}
if (kept.length) {
  console.error(`share: left ${kept.join(", ")} unchanged although the new render differs; rerun with --replace to update them.`);
  process.exit(1);
}
