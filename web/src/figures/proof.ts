/**
 * Prove anything in this repository: pick an entry of the root tree, ask the live forge for its
 * verified-read answer, and check it here with fgit-verified-read. The audit path is the real one,
 * level by level, and the command to repeat the check offline with `fg verify-object` is filled in
 * with the real pin and id. "Prove them all" does every top-level entry in a row.
 */
import { call, fromHex, sample, toHex } from "../client/engine";
import { envelope, snapshot, type Snapshot } from "../client/forge";
import { $, busy, esc, stamp } from "./lib";

interface Entry {
  name: string;
  kind: "tree" | "blob";
  id: string;
}
/** The entries of a raw tree body, for when the forge can't be asked for its own. */
function parseTree(body: Uint8Array): Entry[] {
  const out: Entry[] = [];
  const dec = new TextDecoder();
  let i = 0;
  while (i < body.length) {
    const sp = body.indexOf(0x20, i);
    const nul = body.indexOf(0, sp);
    const mode = dec.decode(body.subarray(i, sp));
    if (mode !== "160000") out.push({ kind: mode === "40000" ? "tree" : "blob", name: dec.decode(body.subarray(sp + 1, nul)), id: toHex(body.subarray(nul + 1, nul + 21)) });
    i = nul + 21;
  }
  return out;
}
const n = (v: number) => v.toLocaleString("en-US");

export default async function init(root: HTMLElement) {
  const files = $(root, "[data-files]");
  const path = $(root, "[data-path]");
  const facts = $(root, "[data-facts]");
  const verdict = $(root, "[data-verdict]");
  const cmd = $(root, "[data-cmd]");
  const flip = $<HTMLButtonElement>(root, "[data-flip]");
  const all = $<HTMLButtonElement>(root, "[data-all]");
  const bar = $(root, "[data-bar]");
  let snap: Snapshot | undefined = await snapshot();
  const live = snap.live;
  const recordedAt = snap.at?.slice(0, 10) ?? "";
  // The forge's own root tree at the pinned head, so every id asked about is one it holds.
  const list: Entry[] = snap.entries
    ? snap.entries.filter((e) => e.kind !== "submodule" && e.kind !== "gitlink").map((e) => ({ name: e.name, id: e.id, kind: e.kind === "directory" ? "tree" : "blob" }))
    : parseTree(fromHex((await sample("repo")).tree.body));
  files.innerHTML = list
    .map((e, i) => `<button type="button" data-i="${i}" aria-pressed="${e.name === "README.md"}" class="${e.kind}"><i aria-hidden="true"></i>${esc(e.name)}${e.kind === "tree" ? "/" : ""}</button>`)
    .join("");
  let current: { entry: Entry; bytes: Uint8Array; head: string } | undefined;
  let url = "";
  let run = 0;

  /** One answer and the head it was asked against; a moved head (409) re-pins once. */
  async function fetchProof(id: string): Promise<{ bytes: Uint8Array; head: string }> {
    for (let attempt = 0; attempt < 2; attempt++) {
      const pinned: Snapshot = (snap ??= await snapshot());
      const got = await envelope(id, pinned);
      if (got?.status === 200) return { bytes: got.bytes, head: pinned.head };
      if (got?.status === 409 && attempt === 0) {
        if (snap === pinned) snap = undefined;
        continue;
      }
      throw Error(got ? `the forge answered HTTP ${got.status}` : "this answer was not recorded; the live forge is unreachable");
    }
    throw Error("the forge's head kept moving");
  }

  async function show(entry: Entry, tamper = false) {
    const mine = ++run;
    busy(root, true);
    try {
      if (!tamper || !current || current.entry !== entry) current = { entry, ...(await fetchProof(entry.id)) };
      const bytes = tamper ? current.bytes.slice() : current.bytes;
      if (tamper) bytes[bytes.length - 40]! ^= 0x01;
      const r = await call("proof.verify", { envelope: toHex(bytes), head: current.head, object: entry.id, format: "sha1" });
      if (mine !== run) return;
      // ok:false is the engine failing, not a verdict; a refusal arrives as ok:true with verified:false.
      if (!r.ok) throw Error(`the engine stopped (${r.error ?? "unknown error"})`);
      stamp(root, r);
      const p = r.path ?? {};
      const sibs: string[] = p.siblings ?? [];
      path.innerHTML = sibs
        .map((h, level) => {
          const right = ((p.index >> level) & 1) === 1;
          return `<li style="--d:${level * 28}ms"><span class="lv">${level + 1}</span><span class="side">${right ? "◀ left" : "right ▶"}</span><code>${esc(h)}</code></li>`;
        })
        .join("");
      facts.innerHTML = `<dl class="kv">
<dt>object</dt><dd><b>${esc(entry.name)}</b> · ${esc(entry.kind)} <code class="oid" title="${esc(entry.id)}">${esc(entry.id.slice(0, 12))}</code></dd>
<dt>leaf</dt><dd>${p.index !== undefined ? `${n(p.index)} of ${n(p.leaves)}` : "—"}</dd>
<dt>closure root</dt><dd>${esc(String(r.object_closure_root ?? "").replace(/^alg:\d+:/, "").slice(0, 24))}…</dd>
<dt>decision</dt><dd>#${r.repository_sequence ?? "?"} · head generation ${r.head?.generation ?? "?"}</dd>
<dt>answer</dt><dd>${n(bytes.length)} bytes, ${live ? "live from frankengit.com/forge" : `recorded ${recordedAt}`}</dd></dl>`;
      verdict.innerHTML = r.verified
        ? `<span class="accepted">${r.present ? "Present · verified" : "Absent · proven"}</span>`
        : `<span class="refusal">${esc(r.refusal ?? "Refused")}</span><span class="why">${tamper ? "one flipped bit, and the path no longer reaches the head’s root" : esc(r.detail ?? "")}</span>`;
      flip.setAttribute("aria-pressed", String(tamper));
      URL.revokeObjectURL(url);
      url = URL.createObjectURL(new Blob([bytes.slice().buffer as ArrayBuffer], { type: "application/octet-stream" }));
      cmd.innerHTML = `<div class="term"><div class="term-bar"><span class="dots" aria-hidden="true"><i></i><i></i><i></i></span><span class="term-label">Check the same answer offline</span><a class="copy" href="${url}" download="${esc(entry.name.replace(/[^\w.-]/g, "_"))}.proof">Download proof</a></div><pre><code><span class="p">$</span> fg verify-object \\
    --input ${esc(entry.name.replace(/[^\w.-]/g, "_"))}.proof \\
    --trusted-head '${esc(current.head)}' \\
    --oid 'sha1:${esc(entry.id)}'</code></pre></div>`;
    } catch (error) {
      if (mine !== run) return;
      // Nothing from an earlier object stays on screen beside this failure.
      path.innerHTML = facts.innerHTML = cmd.innerHTML = "";
      verdict.innerHTML = `<span class="why">This answer wasn’t checked: ${esc(String((error as Error).message ?? error))}</span>`;
    } finally {
      if (mine === run) busy(root, false);
    }
  }

  files.addEventListener("click", (e) => {
    const b = (e.target as Element).closest<HTMLButtonElement>("[data-i]");
    if (!b) return;
    for (const x of files.querySelectorAll("button")) x.setAttribute("aria-pressed", String(x === b));
    void show(list[Number(b.dataset.i)]!);
  });
  flip.addEventListener("click", () => current && void show(current.entry, flip.getAttribute("aria-pressed") !== "true"));
  all.addEventListener("click", async () => {
    const mine = ++run;
    busy(root, true);
    all.disabled = true;
    let ok = 0;
    let bytes = 0;
    let ms = 0;
    const t0 = performance.now();
    try {
      // Four requests in flight; each answer is verified here as it lands.
      let next = 0;
      let done = 0;
      const worker = async () => {
        while (next < list.length && mine === run) {
          const e = list[next++]!;
          const got = await fetchProof(e.id);
          const r = await call("proof.verify", { envelope: toHex(got.bytes), head: got.head, object: e.id, format: "sha1" });
          if (!r.ok) throw Error(`the engine stopped (${r.error ?? "unknown error"})`);
          if (r.verified && r.present) ok++;
          bytes += got.bytes.length;
          ms += r.ms;
          done++;
          bar.style.setProperty("--p", `${(done / list.length) * 100}%`);
          bar.textContent = `${done} of ${list.length}`;
        }
      };
      await Promise.all([worker(), worker(), worker(), worker()]);
      if (mine !== run) return;
      stamp(root, { ms }, `${list.length} proofs`);
      verdict.innerHTML = `<span class="accepted">${ok} of ${list.length} verified</span><span class="why">${n(bytes)} bytes of proofs in ${Math.round(performance.now() - t0)} ms, ${ms.toFixed(1)} ms of it verifying.</span>`;
    } catch (error) {
      verdict.innerHTML = `<span class="why">Stopped: ${esc(String((error as Error).message ?? error))}</span>`;
    } finally {
      all.disabled = false;
      if (mine === run) busy(root, false);
    }
  });
  const readme = list.find((e) => e.name === "README.md") ?? list[0];
  if (readme) await show(readme);
}
