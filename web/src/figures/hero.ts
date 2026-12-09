/**
 * The hero: this page asks the live forge for proof that an object is (or isn't) in the repository,
 * then checks the answer with fgit-verified-read compiled to WebAssembly. The drawing is the real
 * proof: the leaf's position among the closure's leaves, the sibling hash at every level, and the
 * head it climbs to. Tampering with the answer or pinning another head shows the refusals.
 */
import { call, toHex, warm } from "../client/engine";
import { envelope, recorded, snapshot, type Snapshot } from "../client/forge";
import { $, $$, C, esc, fit, loop, reduced, rng, sleep, stamp, busy, svg } from "./lib";

type Ask = "commit" | "absent" | "flip" | "pin";

export default function init(root: HTMLElement) {
  const sky = document.querySelector<HTMLCanvasElement>("[data-sky]");
  if (sky) drawSky(sky);
  warm();
  const ladder = $<SVGSVGElement>(root, "[data-ladder]");
  const verdict = $(root, "[data-verdict]");
  const q = $(root, "[data-q]");
  const origin = $(root, "[data-origin]");
  const buttons = $$<HTMLButtonElement>(root, "[data-ask]");
  let snap: Snapshot | undefined;
  let present: { bytes: Uint8Array; head: string; commit: string } | undefined;
  let leaves = 0;
  let run = 0;

  async function fresh() {
    snap = await snapshot();
    present = undefined;
    origin.classList.toggle("live", snap.live);
    origin.textContent = snap.live ? "frankengit.com/forge · live" : `recorded ${snap.at?.slice(0, 10)}`;
    return snap;
  }
  /**
   * The forge's answer for one id (the latest commit when none is given), with the snapshot it was
   * asked against. A head that moved since the snapshot is re-pinned once, and the answer is then
   * checked against the new head, never the old one.
   */
  async function answer(id?: string): Promise<{ bytes: Uint8Array; s: Snapshot; id: string }> {
    for (let attempt = 0; attempt < 2; attempt++) {
      const s = snap ?? (await fresh());
      const target = id ?? s.commit;
      const got = await envelope(target, s);
      if (got && got.status === 200) return { bytes: got.bytes, s, id: target };
      if (got?.status === 409 && attempt === 0) {
        await fresh();
        continue;
      }
      throw Error(got ? `the forge answered HTTP ${got.status}` : "no recorded answer for that id");
    }
    throw Error("the forge's head kept moving");
  }

  async function ask(kind: Ask) {
    const mine = ++run;
    for (const b of buttons) b.setAttribute("aria-pressed", String(b.dataset.ask === kind));
    busy(root, true);
    try {
      let target: string;
      let pin: string;
      let bytes: Uint8Array;
      if (kind === "absent") {
        const s = snap ?? (await fresh());
        const id = s.live ? randomId() : (await recorded()).absent.id;
        if (mine !== run) return;
        q.innerHTML = `Is <code>${esc(id.slice(0, 12))}…</code> in this repository?`;
        const got = await answer(id);
        ({ bytes, id: target } = got);
        pin = got.s.head;
      } else {
        // One proof per head: a head that moved replaces it, so no click checks an old answer.
        if (!present || present.head !== snap?.head) {
          const got = await answer();
          present = { bytes: got.bytes, head: got.s.head, commit: got.id };
        }
        ({ bytes, commit: target, head: pin } = present);
        if (kind === "flip") {
          bytes = present.bytes.slice();
          bytes[bytes.length - 40]! ^= 0x01;
        }
        if (kind === "pin") pin = otherHead(present.head);
        // A later click owns the question; this one's (cached) proof stays for it to reuse.
        if (mine !== run) return;
        q.innerHTML =
          kind === "commit"
            ? `Is commit <code>${esc(target.slice(0, 12))}</code>, the latest on main, really in this repository?`
            : kind === "flip"
              ? `What if one bit of the forge’s answer changed on the way?`
              : `What if the answer is about a different head than the one pinned?`;
      }
      const reply = await call("proof.verify", { envelope: toHex(bytes), head: pin, object: target, format: "sha1" });
      if (mine !== run) return;
      stamp(root, reply, `${bytes.length.toLocaleString("en-US")}-byte answer`);
      if (reply.path?.leaves) leaves = reply.path.leaves;
      verdict.innerHTML = `<p class="hp-wait">Checking ${reply.path?.siblings?.length ?? reply.path?.before?.siblings ?? 17} hashes…</p>`;
      await climb(ladder, reply, kind, leaves, pin, () => mine === run);
      if (mine !== run) return;
      verdict.innerHTML = say(reply, kind, target, bytes.length, leaves);
    } catch (error) {
      if (mine !== run) return;
      verdict.innerHTML = `<p class="hp-wait">The forge didn’t answer (${esc(String((error as Error).message ?? error))}). Reload to ask again.</p>`;
    } finally {
      if (mine === run) busy(root, false);
    }
  }
  for (const b of buttons) b.addEventListener("click", () => void ask(b.dataset.ask as Ask));
  skeleton(ladder);
  void ask("commit");
}

const randomId = () => toHex(crypto.getRandomValues(new Uint8Array(20)));
/** The same head token with its last digit changed: a well-formed pin to a head that isn't this one. */
const otherHead = (head: string) => head.slice(0, -1) + ((parseInt(head.slice(-1), 16) + 1) % 16).toString(16);
const n = (v: number) => v.toLocaleString("en-US");

function say(r: any, kind: Ask, target: string, bytes: number, leaves: number) {
  if (!r.ok) return `<p class="hp-wait">The engine stopped: ${esc(r.error ?? "unknown error")}</p>`;
  const gen = r.head?.generation;
  if (r.verified && r.present) {
    return `<div class="hp-line"><span class="accepted">Present · verified</span><span class="hp-sub">${r.path.siblings.length} hashes checked</span></div>
<p>The forge sent ${n(bytes)} bytes. FrankenGit’s verifier, running here, recomputed ${r.path.siblings.length} hashes from <code>${esc(target.slice(0, 8))}</code> up to the closure root of head generation ${gen}, and they match.</p>`;
  }
  if (r.verified && !r.present) {
    const b = r.path?.before;
    const a = r.path?.after;
    const pair = b && a ? `its neighbours in the sorted closure, <code>${esc(b.id.slice(0, 8))}</code> at leaf ${n(b.index)} and <code>${esc(a.id.slice(0, 8))}</code> at leaf ${n(a.index)}, sit side by side, and both are proven` : "the proof places it outside the closure";
    return `<div class="hp-line"><span class="accepted">Absent · proven</span><span class="hp-sub">${esc(r.path?.shape ?? "")}</span></div>
<p>No object <code>${esc(target.slice(0, 8))}</code> exists at head generation ${gen}: ${pair}. The forge can’t hide an object by leaving it out.</p>`;
  }
  const name = r.refusal ?? "Refused";
  const why =
    kind === "flip"
      ? `One flipped bit in ${n(bytes)} bytes, and the hashes no longer reach the head’s root. A tampered answer is refused before anything trusts it.`
      : kind === "pin"
        ? `Every hash inside the answer checks out, but it describes another head than the one this page pinned, so it is refused.`
        : esc(r.detail ?? "");
  return `<div class="hp-line"><span class="refusal">${esc(name)}</span><span class="hp-sub">stage: ${esc(r.stage ?? "verify")}</span></div><p>${why}</p>`;
}

/* ---------- The proof, drawn ---------- */
const BOTTOM = 262;
const TOP = 40;
const LEFT = 14;
const RIGHT = 546;
const ROOT_X = (LEFT + RIGHT) / 2;

function skeleton(s: SVGSVGElement) {
  s.replaceChildren();
  const g = svg("g", { class: "hp-tree" });
  g.append(svg("path", { d: `M${LEFT} ${BOTTOM} L${ROOT_X} ${TOP} L${RIGHT} ${BOTTOM} Z`, class: "hp-tri" }));
  // A few faint levels near the root, so the shape reads as a tree before anything is drawn.
  for (let depth = 1; depth <= 6; depth++) {
    const count = 2 ** depth;
    const y = TOP + ((BOTTOM - TOP) * depth) / 17;
    const half = ((RIGHT - LEFT) / 2) * (depth / 17);
    for (let i = 0; i < count; i++) {
      const x = ROOT_X - half + (2 * half * (i + 0.5)) / count;
      g.append(svg("circle", { cx: x, cy: y, r: depth < 4 ? 1.6 : 1.1, class: "hp-ghost" }));
    }
  }
  for (let i = 0; i < 120; i++) {
    const x = LEFT + ((RIGHT - LEFT) * (i + 0.5)) / 120;
    g.append(svg("rect", { x: x - 1.1, y: BOTTOM + 4, width: 2.2, height: 8, rx: 1, class: "hp-leafbar" }));
  }
  s.append(g);
  const head = svg("g", { class: "hp-head-box", "data-head": "" });
  head.append(
    svg("rect", { x: 412, y: 4, width: 136, height: 62, rx: 10 }),
    svg("text", { x: 424, y: 22, class: "hp-k" }, "AUTHORITY HEAD"),
    svg("text", { x: 424, y: 41, class: "hp-v", "data-gen": "" }, "generation …"),
    svg("text", { x: 424, y: 56, class: "hp-h", "data-hid": "" }, ""),
  );
  s.append(head, svg("path", { d: `M${ROOT_X + 9} ${TOP} C ${ROOT_X + 70} ${TOP} 360 35 412 35`, class: "hp-link", "data-link": "" }));
  s.append(svg("text", { x: LEFT, y: BOTTOM + 30, class: "hp-leaflabel", "data-leaflabel": "" }, ""));
}

/** x of the node covering leaves [start, start + size), inside the triangle's width at that level. */
function xAt(start: number, size: number, leaves: number, level: number, levels: number) {
  const frac = Math.min(1, (start + size / 2) / Math.max(1, leaves));
  const half = ((RIGHT - LEFT) / 2) * (1 - level / levels);
  return ROOT_X + (frac - 0.5) * 2 * half;
}
const yAt = (level: number, levels: number) => BOTTOM - ((BOTTOM - TOP) * level) / levels;

async function climb(s: SVGSVGElement, r: any, kind: Ask, leaves: number, pin: string, alive: () => boolean) {
  skeleton(s);
  const gen = s.querySelector("[data-gen]")!;
  const hid = s.querySelector("[data-hid]")!;
  const box = s.querySelector("[data-head]")!;
  const link = s.querySelector("[data-link]")!;
  gen.textContent = r.head?.generation ? `generation ${r.head.generation}` : "generation ?";
  hid.textContent = `pin ${pin.replace(/^alg:\d+:/, "").slice(0, 12)}…`;
  const path = r.path ?? {};
  const absent = path.kind === "absence";
  const index = absent ? (path.before?.index ?? path.after?.index ?? 0) : (path.index ?? 0);
  const levels = absent ? (path.before?.siblings ?? path.after?.siblings ?? 17) : (path.siblings?.length ?? 17);
  const count = Math.max(leaves, index + 2, 2 ** Math.max(1, levels - 1) + 1);
  const label = s.querySelector("[data-leaflabel]")!;
  label.textContent = absent
    ? `leaves ${n(index)} and ${n(index + 1)} of ${n(count)} · the asked-for id falls between them`
    : `leaf ${n(index)} of ${n(count)}`;
  const subtrees = svg("g", { class: "hp-subtrees" });
  const layer = svg("g", { class: `hp-path ${absent ? "absent" : ""}` });
  s.append(subtrees, layer);
  const starts = absent && path.before && path.after ? [path.before.index, path.after.index] : [index];
  // The leaf (or the two neighbours, with the gap between them).
  for (const leaf of starts) {
    const x = xAt(leaf, 1, count, 0, levels);
    layer.append(svg("circle", { cx: x, cy: BOTTOM, r: 4.5, class: "hp-leaf" }));
  }
  if (absent) {
    const x = xAt(index + 0.5, 1, count, 0, levels);
    layer.append(svg("path", { d: `M${x} ${BOTTOM - 16} V${BOTTOM + 14}`, class: "hp-gap" }));
  }
  const step = reduced ? 0 : 52;
  let prevX = xAt(index, 1, count, 0, levels);
  let prevY = BOTTOM;
  const sibs: string[] = path.siblings ?? [];
  for (let level = 1; level <= levels; level++) {
    if (!alive()) return;
    const size = 2 ** level;
    const start = Math.floor(index / size) * size;
    const x = xAt(start, size, count, level, levels);
    const y = yAt(level, levels);
    // The sibling at the level below: the other half of this node's range.
    const childSize = size / 2;
    const childStart = Math.floor(index / childSize) * childSize;
    const sibStart = childStart === start ? start + childSize : start;
    const sx = xAt(sibStart, childSize, count, level - 1, levels);
    const sy = yAt(level - 1, levels);
    // One sibling hash stands for its whole subtree: shade the leaves it vouches for.
    if (sibStart < count) {
      const l = xAt(sibStart, 0, count, 0, levels);
      const r2 = xAt(Math.min(count, sibStart + childSize), 0, count, 0, levels);
      subtrees.append(svg("path", { d: `M${sx} ${sy} L${l} ${BOTTOM} L${r2} ${BOTTOM} Z`, class: "hp-subtree" }));
    }
    layer.append(svg("line", { x1: sx, y1: sy, x2: x, y2: y, class: "hp-sibline" }));
    const dot = svg("circle", { cx: sx, cy: sy, r: 3, class: "hp-sib" });
    const hex = sibs[level - 1];
    if (hex) dot.append(svg("title", {}, `sibling hash at level ${level}: ${hex}`));
    layer.append(dot);
    if (hex && level >= levels - 7) {
      layer.append(svg("text", { x: sx + (sx < x ? -6 : 6), y: sy + 3, class: "hp-hex", "text-anchor": sx < x ? "end" : "start" }, hex.slice(0, 6)));
    }
    layer.append(svg("line", { x1: prevX, y1: prevY, x2: x, y2: y, class: "hp-up" }));
    prevX = x;
    prevY = y;
    if (step) await sleep(step);
  }
  const ok = r.verified === true;
  const rootBad = !ok && r.refusal && !/HeadMismatch/.test(r.refusal);
  layer.append(svg("circle", { cx: ROOT_X, cy: TOP, r: 7, class: `hp-root ${rootBad ? "bad" : "good"}` }));
  layer.append(svg("text", { x: ROOT_X - 12, y: TOP - 14, class: "hp-k", "text-anchor": "middle" }, "CLOSURE ROOT"));
  if (step) await sleep(160);
  link.classList.add(ok ? "good" : "bad");
  box.classList.add(ok ? "good" : "bad");
  if (!ok && kind === "pin") hid.textContent = "≠ the pinned head";
}

/* ---------- Behind the headline ---------- */
/** Branches drift toward one main line, and the head on it pulses as each batch publishes. */
function drawSky(canvas: HTMLCanvasElement) {
  const ctx = canvas.getContext("2d")!;
  let w = 0;
  let h = 0;
  const lanes = 7;
  const spacing = 40;
  const speed = 16;
  const random = rng(7);
  const nodes = Array.from({ length: 150 }, (_, i) => ({ x: i * 22 + random() * 10, lane: Math.floor(random() * lanes), main: random() < 0.42 }));
  let t = 0;
  function draw(dt: number, now: number) {
    t += dt;
    ctx.clearRect(0, 0, w, h);
    const midY = h * 0.86;
    const span = nodes.length * 22;
    const yOf = (lane: number, x: number) => {
      const k = Math.min(1, Math.max(0, x / w));
      return midY + (lane - (lanes - 1) / 2) * spacing * (1 - 0.82 * k * k);
    };
    for (let lane = 0; lane < lanes; lane++) {
      ctx.beginPath();
      for (let x = 0; x <= w; x += 12) {
        const y = yOf(lane, x);
        x ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
      }
      ctx.strokeStyle = lane === (lanes - 1) / 2 ? "rgba(255,138,61,0.14)" : "rgba(196,212,238,0.045)";
      ctx.lineWidth = lane === (lanes - 1) / 2 ? 1.5 : 1;
      ctx.stroke();
    }
    const pulse = (now / 2600) % 1;
    const hx = w * 0.46;
    for (const node of nodes) {
      const x = ((node.x + t * speed) % span) - 40;
      if (x < -10 || x > w + 10) continue;
      const lane = node.main ? (lanes - 1) / 2 : node.lane;
      const y = yOf(lane, x);
      const near = node.main && Math.abs(x - hx) < 24;
      ctx.beginPath();
      ctx.arc(x, y, node.main ? 3 : 2.2, 0, Math.PI * 2);
      ctx.fillStyle = near ? C.head : node.main ? "rgba(62,224,176,0.4)" : "rgba(196,212,238,0.14)";
      ctx.fill();
    }
    const hy = yOf((lanes - 1) / 2, hx);
    ctx.beginPath();
    ctx.arc(hx, hy, 9 + pulse * 26, 0, Math.PI * 2);
    ctx.strokeStyle = `rgba(255,138,61,${0.3 * (1 - pulse)})`;
    ctx.lineWidth = 1.5;
    ctx.stroke();
  }
  // fit() can call back at once, so it runs after everything draw() reads is declared.
  fit(canvas, (cw, ch, ratio) => {
    w = cw;
    h = ch;
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    if (reduced) draw(0, 4000);
  });
  loop(canvas, draw);
}
