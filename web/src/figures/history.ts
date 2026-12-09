/**
 * This repository's whole history, indexed in the page. fgit-diff's CommitAncestryIndex gives every
 * commit its generation number and answers merge-base queries with a count of the work it did;
 * fgit-graph builds one immutable graph generation and runs topological order, the longest chain and
 * reachability over it, each returning a witness: algorithm, cost term, observed operations,
 * tie-break policy and digests of its decision path and result.
 */
import { call, sample, type Reply } from "../client/engine";
import { $, $$, C, busy, esc, fit, oid, seen, stamp } from "./lib";

interface History {
  head: string;
  ids: string;
  times: number[];
  parents: number[][];
  subjects: Record<string, string>;
}
interface Witness {
  algorithm: string;
  complexity: string;
  vertices: number;
  edges: number;
  operations: number;
  tie_break: string;
  decision_path_root: string;
  result_root: string;
}

const COMPLEXITY: Record<string, string> = {
  LinearVerticesEdges: "O(V + E)",
  Linear: "O(n)",
  Constant: "O(1)",
};
const ALGORITHM: Record<string, string> = {
  TopologicalOrderV1: "Topological order",
  CriticalPathV1: "Longest chain",
  ReachabilityV1: "Reachability",
};
const A = C.head;
const B = C.sky;
const BASE = C.gold;
const TEAL = "#2dd4bf";

const grouped = (n: number) => n.toLocaleString("en-US");
const day = (t: number) => new Date(t * 1000).toISOString().slice(0, 10);
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

export default async function init(root: HTMLElement) {
  const h = await sample<History>("history");
  const n = h.parents.length;
  const id = (i: number) => h.ids.slice(i * 8, i * 8 + 8);
  const subjects = new Map(Object.entries(h.subjects).map(([k, v]) => [k.slice(0, 8), v]));
  const merges = h.parents.flatMap((p, i) => (p.length > 1 ? [i] : []));

  const over = $<HTMLCanvasElement>(root, "[data-over]");
  const detail = $<HTMLCanvasElement>(root, "[data-detail]");
  const tip = $(root, "[data-tip]");
  const answer = $(root, "[data-answer]");
  const receipts = $(root, "[data-receipts]");
  const slots = { a: $<HTMLButtonElement>(root, '[data-slot="a"]'), b: $<HTMLButtonElement>(root, '[data-slot="b"]') };

  // Engine output, once the first run returns.
  let gen: number[] = [];
  let maxGen = 1;
  let lane = new Int16Array(n);
  let crit = new Set<number>();
  let left = 0;
  let right = 0;
  let bases: number[] = [];
  let active: "a" | "b" = "a";
  let center = 0; // the generation the detail view is centred on
  let reply: Reply | undefined;

  /* ---------- Presets, chosen from the data so they stay right as history grows ---------- */
  const latest = merges[0]!;
  const widest = merges.reduce((best, m) => (h.parents[m]![1]! - m > h.parents[best]![1]! - best ? m : best), merges[0]!);
  const presets: Record<string, [number, number]> = {
    latest: [h.parents[latest]![0]!, h.parents[latest]![1]!],
    branch: [h.parents[widest]![0]!, h.parents[widest]![1]!],
    ends: [0, n - 1],
  };

  /* ---------- Lanes: the longest chain on lane 0, side branches packed around it ---------- */
  function layout() {
    lane = new Int16Array(n).fill(-1);
    for (const c of crit) lane[c] = 0;
    const occupied: [number, number][][] = [[]];
    const order = [...Array(n).keys()].sort((x, y) => gen[y]! - gen[x]! || x - y);
    const chain = (start: number, top: number) => {
      const members: number[] = [];
      let q: number | undefined = start;
      while (q !== undefined && lane[q] === -1) {
        members.push(q);
        lane[q] = -2;
        q = h.parents[q]![0];
      }
      const bottom = q !== undefined ? gen[q]! : gen[members.at(-1)!]! - 1;
      let l = 1;
      for (; ; l++) {
        occupied[l] ??= [];
        if (occupied[l]!.every(([a, b]) => top < a || bottom > b)) break;
      }
      occupied[l]!.push([bottom, top]);
      for (const m of members) lane[m] = l;
    };
    for (const c of order) {
      if (lane[c] === -1) chain(c, gen[c]! + 1);
      for (const p of h.parents[c]!) if (lane[p] === -1) chain(p, gen[c]!);
    }
  }
  // Lane 1 above the chain, 2 below, 3 further above, and so on, like a transit map.
  const offset = (l: number) => (l === 0 ? 0 : l % 2 ? -Math.ceil(l / 2) : l / 2);

  /* ---------- The overview: every commit, merges as arcs over the longest chain ---------- */
  let ow = 0;
  let oh = 0;
  let oratio = 1;
  const span = () => Math.max(14, Math.floor(detail.clientWidth / 19));
  const ox = (g: number) => 14 + ((g - 1) / Math.max(1, maxGen - 1)) * (ow - 28);
  function drawOver() {
    const ctx = over.getContext("2d")!;
    ctx.setTransform(oratio, 0, 0, oratio, 0, 0);
    ctx.clearRect(0, 0, ow, oh);
    const base = oh - 30;
    // Months, from the commits' own timestamps.
    ctx.font = `600 10px ${getComputedStyle(root).getPropertyValue("--mono") || "monospace"}`;
    ctx.textBaseline = "alphabetic";
    let lastMonth = -1;
    let labelEnd = -Infinity; // the right edge of the last month label drawn
    let band = 0;
    for (let i = n - 1; i >= 0; i--) {
      const d = new Date(h.times[i]! * 1000);
      const m = d.getUTCFullYear() * 12 + d.getUTCMonth();
      if (m === lastMonth || !gen.length) continue;
      lastMonth = m;
      const x = ox(gen[i]!);
      if (band++ % 2) {
        ctx.fillStyle = "rgba(196,212,238,0.025)";
        ctx.fillRect(x, 6, ow, base - 2);
      }
      ctx.fillStyle = "rgba(196,212,238,0.16)";
      ctx.fillRect(x, 6, 1, base + 6);
      // A label that would run off the right edge is pulled back inside; one that would overlap its
      // neighbour is skipped, since the band edge already marks the month.
      const text = `${MONTHS[d.getUTCMonth()]} ${String(d.getUTCFullYear()).slice(2)}`;
      const tw = ctx.measureText(text).width;
      const tx = Math.min(x + 5, ow - tw - 4);
      if (tx > labelEnd + 6) {
        ctx.fillStyle = C.faint;
        ctx.fillText(text, tx, oh - 8);
        labelEnd = tx + tw;
      }
    }
    if (!gen.length) return;
    // Commits per column, under the line.
    const cols = new Uint16Array(Math.ceil(ow) + 1);
    for (let i = 0; i < n; i++) cols[Math.round(ox(gen[i]!))]!++;
    ctx.fillStyle = "rgba(45,212,191,0.55)";
    for (let x = 0; x < cols.length; x++) if (cols[x]) ctx.fillRect(x, base + 2, 1, Math.min(12, 1 + cols[x]! * 1.6));
    // Merges as arcs, from where the side branch left to where it came back.
    for (const m of merges) {
      for (const p of h.parents[m]!.slice(1)) {
        const x0 = ox(gen[p]!);
        const x1 = ox(gen[m]!);
        const w = Math.max(1.5, x1 - x0);
        const lift = Math.min(base - 10, 4 + Math.sqrt(w) * 5.5);
        ctx.strokeStyle = w > 24 ? "rgba(45,212,191,0.75)" : "rgba(45,212,191,0.4)";
        ctx.lineWidth = w > 24 ? 1.4 : 1;
        ctx.beginPath();
        ctx.moveTo(x0, base);
        ctx.bezierCurveTo(x0, base - lift * 1.33, x0 + w, base - lift * 1.33, x0 + w, base);
        ctx.stroke();
      }
    }
    ctx.fillStyle = TEAL;
    ctx.fillRect(ox(1), base, ox(maxGen) - ox(1), 1.5);
    // The window the detail view shows.
    const half = span() / 2;
    const bx0 = ox(Math.max(1, center - half));
    const bx1 = ox(Math.min(maxGen, center + half));
    ctx.fillStyle = "rgba(255,255,255,0.06)";
    ctx.strokeStyle = "rgba(255,255,255,0.55)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.roundRect(bx0 - 3, 4, Math.max(6, bx1 - bx0 + 6), base + 10, 4);
    ctx.fill();
    ctx.stroke();
    // A, B and the merge bases, each label on the first row where it fits.
    const rows: [number, number][][] = [[], [], [], []];
    ctx.font = `800 10px ${getComputedStyle(root).getPropertyValue("--mono") || "monospace"}`;
    const pin = (i: number, colour: string, label: string) => {
      const x = ox(gen[i]!);
      const tw = ctx.measureText(label).width + 8;
      const tx = Math.min(ow - tw - 1, Math.max(1, x - tw / 2));
      const row = Math.max(0, rows.findIndex((r) => r.every(([a, b]) => tx + tw + 3 < a || tx > b + 3)));
      rows[row]!.push([tx, tx + tw]);
      const up = 4 + row * 17;
      ctx.fillStyle = colour;
      ctx.fillRect(x - 1, up + 12, 2, base - up - 10);
      ctx.beginPath();
      ctx.roundRect(tx, up, tw, 14, 3);
      ctx.fill();
      ctx.fillStyle = C.ink;
      ctx.fillText(label, tx + 4, up + 10.5);
    };
    pin(left, A, "A");
    pin(right, B, "B");
    for (const b of bases) if (b !== left && b !== right) pin(b, BASE, "base");
  }

  /* ---------- The detail: commits around the window, on their lanes ---------- */
  let dw = 0;
  let dh = 0;
  let dratio = 1;
  let placed: { i: number; x: number; y: number }[] = [];
  function geometry() {
    const s = span();
    const g0 = Math.round(center - s / 2);
    const step = (dw - 36) / s;
    const visible: number[] = [];
    for (let i = 0; i < n; i++) if (gen[i]! >= g0 - 1 && gen[i]! <= g0 + s + 1) visible.push(i);
    const reach = Math.max(2, ...visible.map((i) => Math.abs(offset(lane[i]!))));
    const mid = dh * 0.5;
    const gap = Math.min(34, (dh * 0.5 - 22) / reach);
    const xy = (i: number) => ({ x: 18 + (gen[i]! - g0) * step, y: mid + offset(lane[i]!) * gap });
    return { visible, xy, step };
  }
  function drawDetail() {
    const ctx = detail.getContext("2d")!;
    ctx.setTransform(dratio, 0, 0, dratio, 0, 0);
    ctx.clearRect(0, 0, dw, dh);
    if (!gen.length) return;
    const { visible, xy } = geometry();
    const tags: { i: number; x: number; y: number; role: string; label: string }[] = [];
    placed = [];
    // Edges first: child to each parent, with horizontal tangents.
    for (const i of visible) {
      const a = xy(i);
      h.parents[i]!.forEach((p, k) => {
        const b = xy(p);
        const main = crit.has(i) && crit.has(p);
        ctx.strokeStyle = main ? "rgba(45,212,191,0.85)" : k ? "rgba(196,212,238,0.32)" : "rgba(196,212,238,0.42)";
        ctx.lineWidth = main ? 2.4 : 1.4;
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        const mx = (a.x + b.x) / 2;
        ctx.bezierCurveTo(mx, a.y, mx, b.y, b.x, b.y);
        ctx.stroke();
      });
    }
    // Then the commits.
    const font = getComputedStyle(root).getPropertyValue("--mono") || "monospace";
    for (const i of visible) {
      const { x, y } = xy(i);
      if (x < -10 || x > dw + 10) continue;
      placed.push({ i, x, y });
      const role = i === left ? A : i === right ? B : bases.includes(i) ? BASE : "";
      const r = role ? 6.5 : crit.has(i) ? 4.6 : 3.8;
      if (role) {
        ctx.fillStyle = role + "33";
        ctx.beginPath();
        ctx.arc(x, y, 15, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.fillStyle = role || (crit.has(i) ? TEAL : "#8a98ad");
      ctx.strokeStyle = C.ink;
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(x, y, r, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
      if (h.parents[i]!.length > 1) {
        ctx.strokeStyle = role || TEAL;
        ctx.lineWidth = 1.4;
        ctx.beginPath();
        ctx.arc(x, y, r + 3.2, 0, Math.PI * 2);
        ctx.stroke();
      }
      if (role) tags.push({ i, x, y, role, label: i === left ? "A" : i === right ? "B" : "base" });
    }
    // Labels last, each placed clear of the ones before it, with a leader back to its commit.
    ctx.font = `800 10.5px ${font}`;
    const taken: [number, number, number, number][] = [];
    const clear = (x: number, y: number, w: number) => taken.every(([a, b, c, d]) => x + w < a || x > c || y + 16 < b || y > d);
    for (const t of tags.sort((p, q) => "AB".indexOf(q.label) - "AB".indexOf(p.label))) {
      const text = `${t.label} ${id(t.i).slice(0, 7)}`;
      const tw = ctx.measureText(text).width + 10;
      const tx = Math.min(dw - tw - 2, Math.max(2, t.x - tw / 2));
      const first = offset(lane[t.i]!) <= 0 ? -1 : 1;
      let ty = 0;
      for (const k of [1, 2, 3, 4]) {
        for (const side of [first, -first]) {
          ty = side < 0 ? t.y - 16 - k * 18 : t.y + k * 18 - 2;
          if (ty > 2 && ty < dh - 18 && clear(tx, ty, tw)) break;
          ty = -1;
        }
        if (ty >= 0) break;
      }
      if (ty < 0) ty = t.y - 34;
      taken.push([tx, ty, tx + tw, ty + 16]);
      ctx.strokeStyle = t.role;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(t.x, t.y + (ty < t.y ? -7 : 7));
      ctx.lineTo(Math.min(Math.max(t.x, tx + 4), tx + tw - 4), ty < t.y ? ty + 15 : ty);
      ctx.stroke();
      ctx.fillStyle = t.role;
      ctx.beginPath();
      ctx.roundRect(tx, ty, tw, 15, 4);
      ctx.fill();
      ctx.fillStyle = C.ink;
      ctx.fillText(text, tx + 5, ty + 11);
    }
  }
  const draw = () => {
    drawOver();
    drawDetail();
  };
  fit(over, (w, hh, r) => {
    ow = w;
    oh = hh;
    oratio = r;
    drawOver();
  });
  fit(detail, (w, hh, r) => {
    dw = w;
    dh = hh;
    dratio = r;
    draw();
  });

  /* ---------- Reading the answer ---------- */
  const name = (i: number) => {
    const s = subjects.get(id(i));
    return `${oid(id(i), 8)} <span class="hx-when">${day(h.times[i]!)}</span>${s ? ` <span class="hx-subj">${esc(s)}</span>` : ""}`;
  };
  function paintSlots() {
    for (const k of ["a", "b"] as const) {
      const i = k === "a" ? left : right;
      slots[k].setAttribute("aria-pressed", String(active === k));
      $(slots[k], "[data-id]").textContent = id(i);
      $(slots[k], "[data-meta]").textContent = `${day(h.times[i]!)} · generation ${gen.length ? grouped(gen[i]!) : "…"}`;
    }
  }
  function paintAnswer(r: Reply) {
    const mb = r.merge_base ?? {};
    const found: number[] = mb.bases ?? [];
    const visited = mb.visited ?? 0;
    const edges = mb.edges ?? 0;
    const pct = (v: number, of: number) => Math.max(0.4, (v / of) * 100);
    let verdict = "";
    if (found.length > 1) verdict = `<p class="hx-verdict"><b>${found.length} best common ancestors.</b> A criss-cross merge: neither base is an ancestor of the other, so the index reports both, as <code>git merge-base --all</code> does.</p>`;
    else if (found[0] === left || found[0] === right) verdict = `<p class="hx-verdict"><b>${found[0] === left ? "A" : "B"} is an ancestor of ${found[0] === left ? "B" : "A"}.</b> The merge base is ${found[0] === left ? "A" : "B"} itself: one side is already contained in the other.</p>`;
    else if (found.length === 1) verdict = `<p class="hx-verdict"><b>One best common ancestor.</b> The commit both sides were built on.</p>`;
    else if (mb.none) verdict = `<p class="hx-verdict"><b>No common ancestor.</b> These histories never met.</p>`;
    else if (mb.refusal) verdict = `<p class="hx-verdict">The query was refused: <span class="refusal">${esc(mb.refusal)}</span></p>`;
    answer.innerHTML = `<div class="hx-bases"><p class="micro">Merge base${found.length === 1 ? "" : "s"}</p>${found
      .map((b) => `<p class="hx-base">${name(b)}</p>`)
      .join("")}${verdict}</div>
<div class="hx-work"><p class="micro">Work the index did</p>
<div class="hx-meter"><span>Commits visited</span><b>${grouped(visited)}</b><i>of ${grouped(n)}</i><span class="hx-bar"><s style="width:${pct(visited, n)}%"></s></span></div>
<div class="hx-meter"><span>Parent edges examined</span><b>${grouped(edges)}</b><i>of ${grouped(r.edges)}</i><span class="hx-bar"><s style="width:${pct(edges, r.edges)}%"></s></span></div>
<div class="hx-meter"><span>Reachable from A</span><b>${grouped(r.reachable?.count ?? 0)}</b><i>commits</i><span class="hx-bar"><s style="width:${pct(r.reachable?.count ?? 0, n)}%"></s></span></div></div>`;
  }
  const short = (d: string) => (d.length > 22 ? `${d.slice(0, 14)}…${d.slice(-6)}` : d);
  /** One witness. Fields every witness shares are shown once above the cards instead (see paintReceipts). */
  function receipt(title: string, w: Witness, result: string, shared: boolean) {
    const row = (k: string, v: string, full?: string) => `<div><dt>${k}</dt><dd${full ? ` title="${esc(full)}"` : ""}>${v}</dd></div>`;
    return `<article class="hx-receipt"><header><p class="micro">${esc(title)}</p><code>${esc(w.algorithm)}</code></header>
<div class="hx-result">${result}</div>
<dl>${row("Cost", esc(COMPLEXITY[w.complexity] ?? w.complexity))}${row("Operations", grouped(w.operations))}${
      shared ? "" : row("Graph", `${grouped(w.vertices)} · ${grouped(w.edges)}`) + row("Tie-break", esc(w.tie_break))
    }${row("Decision path", esc(short(w.decision_path_root)), w.decision_path_root)}${row("Result", esc(short(w.result_root)), w.result_root)}</dl></article>`;
  }
  function paintReceipts(r: Reply) {
    const ws: Witness[] = [r.topological, r.longest, r.reachable];
    const shared = ws.every((w) => w.vertices === ws[0]!.vertices && w.edges === ws[0]!.edges && w.tie_break === ws[0]!.tie_break);
    const chain = (r.topological?.first ?? []).slice(0, 3).map((i: number) => `<code>${esc(id(i).slice(0, 7))}</code>`);
    receipts.innerHTML =
      (shared
        ? `<p class="hx-shared">All three ran over the same <b>${grouped(ws[0]!.vertices)}</b> commits and <b>${grouped(ws[0]!.edges)}</b> parent edges, breaking ties by <code>${esc(ws[0]!.tie_break)}</code>.</p>`
        : "") +
      receipt("Order", r.topological, `Every commit after its children<span class="hx-chain">${chain.join("<i>→</i>")}<i>…</i></span>`, shared) +
      receipt("Longest chain", r.longest, `<b>${grouped(r.longest.path.length)}</b> commits end to end, drawn in teal`, shared) +
      receipt("Reachability", r.reachable, `<b>${grouped(r.reachable.count)}</b> commits reachable from A`, shared);
  }

  /* ---------- Running the engine ---------- */
  let running = false;
  let again = false;
  /** Answers for the current pair. A pair picked during a run is answered next; a stale reply is dropped. */
  async function query() {
    if (running) {
      again = true;
      return;
    }
    running = true;
    busy(root, true);
    try {
      do {
        again = false;
        const r = await call("graph.history", { parents: h.parents, left, right });
        if (again) continue;
        if (!r.ok) {
          answer.innerHTML = `<p>The engine stopped: <span class="refusal">${esc(r.error ?? "unknown error")}</span></p>`;
          continue;
        }
        const first = !gen.length;
        reply = r;
        gen = r.generations;
        maxGen = r.max_generation;
        bases = r.merge_base?.bases ?? [];
        if (first) {
          crit = new Set(r.longest.path);
          layout();
          $(root, '[data-n="gen"]').textContent = grouped(maxGen);
        }
        // Centre the detail view on the answer when it fits, and on A otherwise.
        const gs = [left, right, ...bases].map((i) => gen[i]!);
        const lo = Math.min(...gs);
        const hi = Math.max(...gs);
        center = hi - lo < span() * 0.8 ? (lo + hi) / 2 : gen[left]!;
        $(root, '[data-n="ms"]').textContent = `${Math.round(r.ms)} ms`;
        stamp(root, r, `${grouped(n)} commits`);
        paintSlots();
        paintAnswer(r);
        paintReceipts(r);
        draw();
      } while (again);
    } catch (error) {
      // call() never rejects, so only drawing the answer can land here.
      answer.innerHTML = `<p>The answer couldn’t be drawn: <span class="refusal">${esc(String((error as Error).message ?? error))}</span></p>`;
    } finally {
      running = false;
      busy(root, false);
    }
  }

  /* ---------- Controls ---------- */
  const presetButtons = $$<HTMLButtonElement>(root, "[data-preset]");
  const pick = (name: string) => {
    for (const b of presetButtons) b.setAttribute("aria-pressed", String(b.dataset.preset === name));
    [left, right] = presets[name]!;
    active = "a";
    void query();
  };
  for (const b of presetButtons) b.addEventListener("click", () => pick(b.dataset.preset!));
  for (const k of ["a", "b"] as const)
    slots[k].addEventListener("click", () => {
      active = k;
      paintSlots();
    });

  const nearest = (event: PointerEvent) => {
    const box = detail.getBoundingClientRect();
    const x = event.clientX - box.left;
    const y = event.clientY - box.top;
    let best: (typeof placed)[number] | undefined;
    let d = 18 * 18;
    for (const p of placed) {
      const e = (p.x - x) ** 2 + (p.y - y) ** 2;
      if (e < d) {
        d = e;
        best = p;
      }
    }
    return best;
  };
  detail.addEventListener("pointermove", (event) => {
    const hit = nearest(event);
    detail.style.cursor = hit ? "pointer" : "default";
    if (!hit) {
      tip.hidden = true;
      return;
    }
    const s = subjects.get(id(hit.i));
    tip.innerHTML = `<b>${id(hit.i)}</b> ${day(h.times[hit.i]!)}${h.parents[hit.i]!.length > 1 ? " · merge" : ""}${crit.has(hit.i) ? " · longest chain" : ""}<br>generation ${grouped(gen[hit.i]!)}${s ? `<span>${esc(s)}</span>` : ""}`;
    tip.hidden = false;
    const tw = tip.offsetWidth;
    tip.style.left = `${Math.min(detail.clientWidth - tw - 4, Math.max(4, hit.x - tw / 2))}px`;
    tip.style.top = `${hit.y > dh / 2 ? hit.y - tip.offsetHeight - 14 : hit.y + 14}px`;
  });
  detail.addEventListener("pointerleave", () => (tip.hidden = true));
  detail.addEventListener("click", (event) => {
    const hit = nearest(event as PointerEvent);
    if (!hit) return;
    for (const b of presetButtons) b.setAttribute("aria-pressed", "false");
    if (active === "a") {
      left = hit.i;
      active = "b";
    } else {
      right = hit.i;
      active = "a";
    }
    void query();
  });
  // Drag or tap along the overview to move the detail window.
  let dragging = false;
  const scrub = (event: PointerEvent) => {
    if (!gen.length) return;
    const box = over.getBoundingClientRect();
    const g = 1 + ((event.clientX - box.left - 14) / (ow - 28)) * (maxGen - 1);
    center = Math.max(span() / 2, Math.min(maxGen - span() / 2, g));
    draw();
  };
  over.addEventListener("pointerdown", (event) => {
    dragging = true;
    over.setPointerCapture(event.pointerId);
    scrub(event);
  });
  over.addEventListener("pointermove", (event) => dragging && scrub(event));
  over.addEventListener("pointerup", () => (dragging = false));
  for (const b of $$<HTMLButtonElement>(root, "[data-pan]"))
    b.addEventListener("click", () => {
      if (!gen.length) return;
      center = Math.max(span() / 2, Math.min(maxGen - span() / 2, center + Number(b.dataset.pan) * span() * 0.8));
      draw();
    });

  [left, right] = presets.latest!;
  paintSlots();
  seen(root, () => pick("latest"));
}
