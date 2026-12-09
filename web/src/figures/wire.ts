/**
 * The live forge's ref advertisement, decoded in the page by fgit-wire: every pkt-line with its own
 * length, the refs and capabilities parsed from them, and the same bytes encoded again. One corrupt
 * length digit is enough for the decoder to refuse the whole response.
 */
import { call, toHex } from "../client/engine";
import { advertisement } from "../client/forge";
import { $, accepted, busy, esc, oid, refusal, seen, seg, stamp, toggle } from "./lib";

interface Packet {
  at: number;
  kind: "data" | "flush" | "delim" | "end";
  len: number;
  text: string;
}
type Got = Awaited<ReturnType<typeof advertisement>>;

const n = (v: number) => v.toLocaleString("en-US");
const lenHex = (p: Packet) => (p.kind === "flush" ? "0000" : p.kind === "delim" ? "0001" : p.kind === "end" ? "0002" : p.len.toString(16).padStart(4, "0"));
const nl = (s: string) => esc(s.replace(/\n$/, "")) + (s.endsWith("\n") ? '<i class="lf" title="newline">↵</i>' : "");

function payload(p: Packet) {
  if (p.kind !== "data") return `<span class="wr-ctl">${p.kind === "flush" ? "flush" : p.kind === "delim" ? "delimiter" : "response end"}</span>`;
  const t = p.text;
  const ref = /^([0-9a-f]{40}|[0-9a-f]{64}) ([^\0\n]+)(\0([^\n]*))?\n?$/.exec(t);
  if (ref) {
    const caps = ref[4] ? ref[4].split(" ").filter(Boolean).length : 0;
    return `${oid(ref[1]!, 8)} <b class="wr-ref">${esc(ref[2]!)}</b>${ref[3] !== undefined ? `<i class="nul" title="a zero byte: capabilities follow">\\0</i><span class="wr-caps-n">${caps} capabilities</span>` : ""}<i class="lf" title="newline">↵</i>`;
  }
  const kv = /^([a-z0-9-]+)=(.*)\n$/.exec(t);
  if (kv) return `<b class="wr-cmd">${esc(kv[1]!)}</b><span class="wr-eq">=</span><span class="wr-val">${esc(kv[2]!)}</span><i class="lf" title="newline">↵</i>`;
  if (t.startsWith("# service=")) return `<span class="wr-svc">${nl(t)}</span>`;
  return `<span class="wr-txt">${nl(t)}</span>`;
}

export default function init(root: HTMLElement) {
  const list = $(root, "[data-packets]");
  const nums = $(root, "[data-nums]");
  const parsed = $(root, "[data-parsed]");
  const origin = $(root, "[data-origin]");
  const got: Partial<Record<"v0" | "v2", Promise<Got>>> = {};
  let proto: "v0" | "v2" = "v0";
  let corrupted = false;

  const fetchProto = (p: "v0" | "v2") => (got[p] ??= advertisement(p === "v2"));

  let ticket = 0;
  const render = async () => {
    // Both choices are read once: the reply is painted only if it is still the newest request,
    // and it is described by the corruption it was built with.
    const mine = ++ticket;
    const corrupt = corrupted;
    const a = await fetchProto(proto);
    if (mine !== ticket) return;
    origin.className = `origin${a.live ? " live" : ""}`;
    origin.textContent = a.live ? "live from frankengit.com/forge" : `recorded ${new Date(a.at ?? "").toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" })}`;
    let bytes = a.bytes;
    // The first length digit that is not already a zero becomes a "g" (the first digit, for a
    // response that opens with a flush, 0000). Either way the length is no longer four hex digits.
    const hit = Math.max(
      0,
      bytes.findIndex((b, i) => i < 4 && b !== 0x30),
    );
    if (corrupt) {
      bytes = bytes.slice();
      bytes[hit] = 0x67;
    }
    busy(root, true);
    const r = await call("wire.advert", { bytes: toHex(bytes) });
    if (mine !== ticket) return;
    busy(root, false);
    if (!r.ok) {
      root.classList.remove("refused");
      parsed.innerHTML = `<p class="micro">fgit-wire</p>${refusal(r.error ?? "engine error")}`;
      return;
    }
    stamp(root, r, `${n(r.bytes ?? bytes.length)} bytes`);
    root.classList.toggle("refused", !!r.refusal);

    if (r.refusal && !corrupt) {
      // Not the figure's own corruption: name what fgit-wire refused in the bytes the forge sent.
      list.innerHTML = `<li class="wr-unread"><span class="wr-len">····</span><span class="wr-pay">${n(bytes.length)} bytes, not accepted</span></li>`;
      nums.innerHTML = `<div class="bad"><b>0</b><span>packets accepted</span></div><div><b>${n(bytes.length)}</b><span>bytes received</span></div>`;
      parsed.innerHTML = `<p class="micro">fgit-wire says</p>${refusal(r.refusal)}<p class="wr-why">${esc(r.detail ?? "")}</p>`;
      return;
    }
    if (r.refusal) {
      const head = Array.from(bytes.slice(0, 24), (b, i) => {
        const ch = b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : "·";
        return i === hit ? `<span class="hit">${esc(ch)}</span>` : esc(ch);
      }).join("");
      list.innerHTML = `<li class="wr-bad"><span class="wr-len bad">${esc(String.fromCharCode(...bytes.slice(0, 4)))}</span><span class="wr-pay">not four hex digits, so there is no length to trust</span></li><li class="wr-unread"><span class="wr-len">····</span><span class="wr-pay">${n(bytes.length - 4)} more bytes, never parsed</span></li>`;
      nums.innerHTML = `<div class="bad"><b>0</b><span>packets accepted</span></div><div><b>${n(bytes.length)}</b><span>bytes received</span></div>`;
      parsed.innerHTML = `<p class="micro">fgit-wire says</p>${refusal(r.refusal)}<p class="wr-why">${esc(r.detail ?? "")}</p><pre class="hexview">${head}…</pre><p class="wr-say">Nothing past the bad length is read, and nothing is guessed: a length is four hex digits or the response is refused.</p>`;
      return;
    }

    const packets: Packet[] = r.packets;
    list.innerHTML = packets
      .map((p) => `<li class="k-${p.kind}"><span class="wr-len" title="${esc(`${p.len} bytes, starting at byte ${p.at}`)}">${lenHex(p)}</span><span class="wr-pay">${payload(p)}</span></li>`)
      .join("");
    const caps: { name: string; value?: string }[] = r.capabilities ?? [];
    if (r.protocol === "v0") {
      const refs: { name: string; oid: string }[] = r.refs ?? [];
      nums.innerHTML = `<div><b>${n(r.bytes)}</b><span>bytes</span></div><div><b>${packets.length}</b><span>pkt-lines</span></div><div class="hot"><b>${refs.length}</b><span>refs</span></div><div><b>${caps.length}</b><span>capabilities</span></div>`;
      parsed.innerHTML = `<p class="micro">Capabilities</p><ul class="wr-chips">${caps
        .map((c) => `<li><b>${esc(c.name)}</b>${c.value ? `<span>${esc(c.value)}</span>` : ""}</li>`)
        .join("")}</ul><p class="wr-re">${r.reencodes_exactly ? accepted("Re-encodes to the same bytes") : refusal("Re-encoding differs")}</p>`;
    } else {
      nums.innerHTML = `<div><b>${n(r.bytes)}</b><span>bytes</span></div><div><b>${packets.length}</b><span>pkt-lines</span></div><div class="hot"><b>${caps.length}</b><span>advertised</span></div><div><b>${(r.refs ?? []).length}</b><span>refs sent up front</span></div>`;
      parsed.innerHTML = `<p class="micro">Commands and capabilities</p><ul class="wr-chips v2">${caps
        .map((c) => `<li><b>${esc(c.name)}</b>${c.value ? c.value.split(" ").map((v) => `<span>${esc(v)}</span>`).join("") : ""}</li>`)
        .join("")}</ul><p class="wr-say">In v2 the server lists what it can do; a client then runs <code>ls-refs</code> and <code>fetch</code> as separate commands.</p>`;
    }
  };

  seg(root, "proto", (v) => {
    proto = v as "v0" | "v2";
    void render();
  });
  toggle(root, "corrupt", (on) => {
    corrupted = on;
    void render();
  });
  seen(root, () => void render());
}
