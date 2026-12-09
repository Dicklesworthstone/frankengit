/**
 * A real pack in the page, by fgit-pack: eight versions of this repository's README, packed when the
 * site was built. The tab reads it the way the forge admits a push (trailer, entries, deltas, ids),
 * writes it again to the same bytes, and shows which check refuses a damaged or hostile pack.
 */
import { call, sample, sampleBytes, toHex } from "../client/engine";
import { $, accepted, busy, esc, oid, refusal, seen, stamp } from "./lib";

interface Version {
  commit: string;
  date: string;
  subject: string;
  blob: string;
  bytes: number;
}
interface Meta {
  path: string;
  versions: Version[];
  receipt: { objects: number; deltas: number; object_bytes: number; pack_bytes: number; checksum: string };
}
interface Entry {
  offset: number;
  kind: string;
  size: number;
  inflated: number;
  base_offset?: number;
}
interface Admitted {
  offset: number;
  id: string;
  kind: string;
  bytes: number;
  body?: string;
}
interface Seg {
  from: number;
  to: number;
  kind: "header" | "whole" | "delta" | "trailer";
  /** Short, for the byte map. */
  label: string;
  /** Where damage landed, for the verdict. */
  where: string;
}

const n = (v: number) => v.toLocaleString("en-US");
const size = (v: number) => (v >= 10_000 ? `${(v / 1000).toFixed(1)} KB` : `${n(v)} B`);
const day = (d: string) => new Date(`${d}T12:00:00Z`).toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" });

/** Numbers inside an engine refusal's detail, set with thousands separators. */
const detail = (s: string) => esc(s).replace(/\d{5,}/g, (m) => n(Number(m)));

async function sha1(bytes: Uint8Array) {
  return new Uint8Array(await crypto.subtle.digest("SHA-1", bytes as unknown as ArrayBuffer));
}
/** A pack with a correct trailer whose header or entry makes a hostile claim. */
async function hostile(kind: "huge" | "count"): Promise<{ bytes: Uint8Array; claim: [number, number] }> {
  const head = [0x50, 0x41, 0x43, 0x4b, 0, 0, 0, 2];
  let body: number[];
  let claim: [number, number] = [8, 12];
  if (kind === "count") body = [...head, 0xff, 0xff, 0xff, 0xff];
  else {
    // one blob whose header says 3 GiB (it fits a 32-bit usize, so the refusal
    // reports the claim itself), followed by an empty zlib stream
    let left = 3 * 2 ** 30;
    const entry = [0x80 | (3 << 4) | (left & 15)];
    left = Math.floor(left / 16);
    while (left > 0) {
      const b = left & 0x7f;
      left = Math.floor(left / 128);
      entry.push(b | (left > 0 ? 0x80 : 0));
    }
    body = [...head, 0, 0, 0, 1, ...entry, 0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01];
    claim = [12, 12 + entry.length];
  }
  const bytes = new Uint8Array(body);
  const out = new Uint8Array(bytes.length + 20);
  out.set(bytes);
  out.set(await sha1(bytes), bytes.length);
  return { bytes: out, claim };
}

const hexLine = (bytes: Uint8Array, from: number, to: number, hit?: number, marks: [number, number][] = []) => {
  const cells: string[] = [];
  for (let i = from; i < to; i++) {
    const h = bytes[i]!.toString(16).padStart(2, "0");
    const marked = marks.some(([a, b]) => i >= a && i < b);
    cells.push(i === hit ? `<span class="hit">${h}</span>` : marked ? `<span class="mark">${h}</span>` : h);
  }
  return cells.join(" ");
};

/** Every byte of a small pack, sixteen to a row, with a range picked out. */
const rows = (bytes: Uint8Array, claim: [number, number]) => {
  const out: string[] = [];
  for (let i = 0; i < bytes.length; i += 16) out.push(`${String(i).padStart(6, " ")}  ${hexLine(bytes, i, Math.min(bytes.length, i + 16), undefined, [claim])}`);
  return out.join("\n");
};

export default function init(root: HTMLElement) {
  const chain = $(root, "[data-chain]");
  const segsEl = $(root, "[data-segs]");
  const map = $(root, "[data-map]");
  const cursor = $(root, "[data-cursor]");
  const at = $(root, "[data-at]");
  const verdictEl = $(root, "[data-verdict]");
  const repackOut = $(root, "[data-repack-out]");
  const repackBtn = $<HTMLButtonElement>(root, "[data-repack]");

  let meta: Meta;
  let pack: Uint8Array;
  let objects: Admitted[] = [];
  let segs: Seg[] = [];
  let weights: number[] = [];
  let offset = 20_000;

  /* ---------- The byte map: true order, widened so small entries can still be picked ---------- */
  const layout = () => {
    const total = pack.length;
    const raw = segs.map((s) => (s.to - s.from) / total);
    const min = segs.map((s) => (s.kind === "whole" ? 0 : s.kind === "delta" ? 0.045 : 0.035));
    const fixed = raw.map((r, i) => Math.max(r, min[i]!));
    const spare = 1 - fixed.reduce((a, b, i) => a + (segs[i]!.kind === "whole" ? 0 : b), 0);
    const wholeRaw = segs.reduce((a, s, i) => a + (s.kind === "whole" ? raw[i]! : 0), 0);
    weights = fixed.map((w, i) => (segs[i]!.kind === "whole" ? (raw[i]! / wholeRaw) * spare : w));
    segsEl.innerHTML = segs
      .map((s, i) => `<span class="pk-seg ${s.kind}" style="--w:${(weights[i]! * 100).toFixed(3)}%" title="${esc(`${s.where}: bytes ${n(s.from)}–${n(s.to - 1)}`)}"><b>${esc(s.kind === "delta" ? "Δ" : s.kind === "whole" ? s.label : s.kind === "header" ? "hdr" : "sum")}</b></span>`)
      .join("");
  };
  const toX = (off: number) => {
    let x = 0;
    for (let i = 0; i < segs.length; i++) {
      const s = segs[i]!;
      if (off < s.to) return x + weights[i]! * ((off - s.from) / (s.to - s.from));
      x += weights[i]!;
    }
    return 1;
  };
  const fromX = (x: number) => {
    let left = 0;
    for (let i = 0; i < segs.length; i++) {
      const s = segs[i]!;
      if (x <= left + weights[i]! || i === segs.length - 1) {
        const f = Math.min(1, Math.max(0, (x - left) / weights[i]!));
        return Math.min(s.to - 1, s.from + Math.floor(f * (s.to - s.from)));
      }
      left += weights[i]!;
    }
    return 0;
  };
  const place = (off: number) => {
    offset = Math.max(0, Math.min(pack.length - 1, off));
    cursor.style.left = `${(toX(offset) * 100).toFixed(3)}%`;
    at.textContent = n(offset);
    map.setAttribute("aria-valuenow", String(offset));
    map.setAttribute("aria-valuetext", `byte ${n(offset)}, in ${segOf(offset).where}`);
  };
  const segOf = (off: number) => segs.find((s) => off >= s.from && off < s.to) ?? segs[0]!;

  const pickAt = (e: PointerEvent) => {
    const box = map.getBoundingClientRect();
    place(fromX((e.clientX - box.left) / box.width));
  };
  map.addEventListener("pointerdown", (e) => {
    if (!segs.length) return;
    map.setPointerCapture(e.pointerId);
    pickAt(e);
    const move = (m: PointerEvent) => pickAt(m);
    const up = () => {
      map.removeEventListener("pointermove", move);
      map.removeEventListener("pointerup", up);
      void flip();
    };
    map.addEventListener("pointermove", move);
    map.addEventListener("pointerup", up);
  });
  map.addEventListener("keydown", (e) => {
    const step = e.shiftKey ? 1000 : 50;
    if (e.key === "ArrowRight" || e.key === "ArrowUp") place(offset + step);
    else if (e.key === "ArrowLeft" || e.key === "ArrowDown") place(offset - step);
    else if (e.key === "Home") place(0);
    else if (e.key === "End") place(pack.length - 1);
    else if (e.key === "Enter" || e.key === " ") void flip();
    else return;
    e.preventDefault();
  });

  /* ---------- Reading the shipped pack ---------- */
  const drawChain = (entries: Entry[]) => {
    const byBlob = new Map(meta.versions.map((v) => [v.blob, v]));
    const ends = entries.map((e, i) => (i + 1 < entries.length ? entries[i + 1]!.offset : pack.length - 20));
    const biggest = Math.max(...entries.map((e, i) => ends[i]! - e.offset));
    chain.innerHTML = objects
      .map((o, i) => {
        const e = entries[i]!;
        const v = byBlob.get(o.id);
        const stored = ends[i]! - e.offset;
        const whole = e.base_offset === undefined;
        const depth = whole ? 0 : entries.findIndex((x) => x.offset === e.base_offset) + 1;
        const subject = v ? v.subject.replace(/\s*\((frankengit|bd)-[^)]*\)\s*$/i, "") : "";
        return `<li class="${whole ? "whole" : "delta"}" style="--s:${Math.sqrt(stored / biggest).toFixed(4)}">
<span class="pk-when">${v ? day(v.date) : ""}</span>
<span class="pk-what"><b>${esc(subject.length > 64 ? `${subject.slice(0, 64)}…` : subject)}</b><small>${n(o.bytes)} bytes of text</small></span>
<span class="pk-how"><i class="pk-mini"></i><b>${size(stored)}</b><small>${whole ? "stored whole, deflated" : `delta, chain depth ${depth}`}</small></span>
<span class="pk-id">${oid(o.id, 8)}${v ? `<em class="pk-ok" title="${esc(`Git names this version ${v.blob}`)}">= Git</em>` : ""}</span></li>`;
      })
      .join("");
  };

  const read = async () => {
    busy(root, true);
    const reply = await call("pack.read", { pack: toHex(pack), format: "sha1", verify: true, bodies: true });
    busy(root, false);
    stamp(root, reply, `${n(reply.objects?.length ?? 0)} objects`);
    if (reply.stage !== "admitted") {
      chain.innerHTML = `<li>${refusal(reply.refusal ?? reply.error ?? "refused")}</li>`;
      return;
    }
    objects = reply.objects;
    const entries: Entry[] = reply.entries;
    segs = [{ from: 0, to: 12, kind: "header", label: "header", where: "the 12-byte header: signature, version and object count" }];
    entries.forEach((e, i) => {
      const to = i + 1 < entries.length ? entries[i + 1]!.offset : pack.length - 20;
      const v = meta.versions.find((x) => x.blob === objects[i]?.id);
      const when = v ? day(v.date) : "";
      segs.push(
        e.base_offset === undefined
          ? { from: e.offset, to, kind: "whole", label: `${when} · stored whole`, where: `the ${when} version, stored whole` }
          : { from: e.offset, to, kind: "delta", label: `${when} delta`, where: `the delta that rebuilds the ${when} version` },
      );
    });
    segs.push({ from: pack.length - 20, to: pack.length, kind: "trailer", label: "trailer", where: "the trailer, the SHA-1 of every byte before it" });
    drawChain(entries);
    layout();
    place(offset);
  };

  /* ---------- Writing it again ---------- */
  repackBtn.addEventListener("click", async () => {
    if (!objects.length) return;
    const byId = new Map(objects.map((o) => [o.id, o.body!]));
    busy(root, true);
    repackBtn.disabled = true;
    const reply = await call("pack.build", {
      format: "sha1",
      objects: meta.versions.map((v) => ({ kind: "blob", body: byId.get(v.blob), path: meta.path })),
    });
    busy(root, false);
    repackBtn.disabled = false;
    stamp(root, reply, "written");
    if (!reply.ok) {
      repackOut.innerHTML = refusal(reply.error ?? "refused");
      return;
    }
    const same = reply.pack === toHex(pack);
    const sum = reply.receipt.checksum as string;
    repackOut.innerHTML = same
      ? `${accepted("Byte-identical")} <span>${n(reply.receipt.pack_bytes)} bytes, ${reply.receipt.deltas} deltas, checksum ${oid(sum, 12)}, the same as the pack this site shipped.</span>`
      : `${refusal("Different bytes")} <span>checksum ${oid(sum, 12)} vs ${oid(meta.receipt.checksum, 12)}</span>`;
  });

  /* ---------- Damage ---------- */
  const lanes = (rows: [title: string, sub: string, reply: any, ms: number][]) =>
    `<div class="pk-lanes">${rows
      .map(([title, sub, r]) => {
        const ok = r.stage === "admitted";
        return `<div class="pk-lane ${ok ? "pass" : "stop"}"><p class="pk-lane-h"><b>${esc(title)}</b><span>${esc(sub)}</span></p>${
          ok ? accepted("Admitted") : `${refusal(r.refusal ?? r.error ?? "Refused")}${r.detail && r.detail !== r.refusal ? `<p class="pk-why">${detail(r.detail)}</p>` : ""}`
        }<p class="pk-lane-ms">${r.ms < 1 ? r.ms.toFixed(2) : r.ms.toFixed(1)} ms</p></div>`;
      })
      .join("")}</div>`;

  const flip = async () => {
    if (!pack) return;
    const damaged = pack.slice();
    damaged[offset] = damaged[offset]! ^ 0x01;
    const where = segOf(offset);
    busy(root, true);
    const hex = toHex(damaged);
    const strict = await call("pack.read", { pack: hex, format: "sha1", verify: true });
    const deep = await call("pack.read", { pack: hex, format: "sha1", verify: false });
    busy(root, false);
    if (!strict.ok || !deep.ok) {
      verdictEl.hidden = false;
      verdictEl.innerHTML = `<p class="pk-say">${refusal((strict.ok ? deep : strict).error ?? "engine error")}</p>`;
      return;
    }
    stamp(root, deep, "damaged");
    const from = Math.max(0, offset - 8);
    const to = Math.min(pack.length, from + 16);
    const deepSays =
      deep.stage === "admitted"
        ? "The flipped bit is in the trailer itself, so only the trailer check can see it, and it does."
        : `Without the trailer check, the entry checks still refuse it: the damage sits in ${esc(where.where)}.`;
    verdictEl.hidden = false;
    verdictEl.innerHTML = `<div class="pk-vh"><p><b>Byte ${n(offset)}</b> <span>${hexLine(pack, offset, offset + 1)} → ${hexLine(damaged, offset, offset + 1)}</span></p><p class="pk-where">in ${esc(where.where)}</p></div>
<pre class="hexview">${n(from).padStart(6, " ")}  ${hexLine(damaged, from, to, offset)}</pre>
${lanes([
  ["As a push is admitted", "trailer first, then every entry", strict, strict.ms],
  ["With the trailer skipped", "inflate, sizes, deltas, ids", deep, deep.ms],
])}<p class="pk-say">${deepSays}</p>`;
  };
  $(root, "[data-flip]").addEventListener("click", () => void flip());

  for (const b of root.querySelectorAll<HTMLButtonElement>("[data-attack]")) {
    b.addEventListener("click", async () => {
      const kind = b.dataset.attack as "huge" | "count";
      const { bytes, claim } = await hostile(kind);
      busy(root, true);
      const reply = await call("pack.read", { pack: toHex(bytes), format: "sha1", verify: true });
      busy(root, false);
      verdictEl.hidden = false;
      if (!reply.ok) {
        verdictEl.innerHTML = `<p class="pk-say">${refusal(reply.error ?? "engine error")}</p>`;
        return;
      }
      stamp(root, reply, "refused");
      verdictEl.innerHTML = `<div class="pk-vh"><p><b>${kind === "count" ? "A 32-byte pack that claims 4,294,967,295 objects" : `A ${bytes.length}-byte pack whose one blob claims 3 GiB`}</b></p><p class="pk-where">valid trailer, so it reaches the entry checks</p></div>
<pre class="hexview">${rows(bytes, claim)}</pre>
${lanes([["As a push is admitted", "trailer, then the claim, before any allocation", reply, reply.ms]])}<p class="pk-say">${
        kind === "count"
          ? "The count is checked against the limit before a single entry is read, so nothing is allocated for four billion objects."
          : "The declared size is checked against the limit before anything is inflated, so the claim costs nothing."
      }</p>`;
    });
  }

  seen(root, async () => {
    [meta, pack] = await Promise.all([sample<Meta>("readme"), sampleBytes("readme-pack")]);
    await read();
  });
}
