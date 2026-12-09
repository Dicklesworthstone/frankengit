/**
 * A Merkle membership proof, computed with the browser's SHA-256 over eight made-up objects. The reader
 * keeps the root ("my head"); the proof is the path of sibling hashes; verification recomputes the root.
 */
import { $, digest, svg } from "./lib";

const OBJECTS = ["README.md", "Cargo.toml", "src/lib.rs", "src/head.rs", "src/seal.rs", "tests/cas.rs", "docs/plan.md", "LICENSE"];
const enc = new TextEncoder();
const hexBytes = (hex: string) => Uint8Array.from(hex.match(/../g)!.map((b) => parseInt(b, 16)));
const join = (a: string, b: string) => {
  const out = new Uint8Array(65);
  out[0] = 1; // interior-node domain tag, so a leaf can never pass for a node
  out.set(hexBytes(a), 1);
  out.set(hexBytes(b), 33);
  return out;
};
const leafBytes = (name: string) => {
  const body = enc.encode(`blob ${name}`);
  const out = new Uint8Array(body.length + 1);
  out[0] = 0;
  out.set(body, 1);
  return out;
};

export default async function init(root: HTMLElement) {
  const tree = $<SVGSVGElement>(root, "[data-tree]");
  const pick = $(root, "[data-pick]");
  const out = $(root, "[data-out]");
  const verifyBtn = $<HTMLButtonElement>(root, "[data-verify]");
  const tamperBtn = $<HTMLButtonElement>(root, "[data-tamper]");

  // levels[0] = leaves, levels[3] = [root]
  const levels: string[][] = [await Promise.all(OBJECTS.map((o) => digest("SHA-256", leafBytes(o))))];
  while (levels.at(-1)!.length > 1) {
    const prev = levels.at(-1)!;
    const next: string[] = [];
    for (let i = 0; i < prev.length; i += 2) next.push(await digest("SHA-256", join(prev[i]!, prev[i + 1]!)));
    levels.push(next);
  }
  const head = levels.at(-1)![0]!;
  let chosen = 2;
  let tampered = false;

  pick.innerHTML = OBJECTS.map((o, i) => `<button type="button" data-i="${i}" aria-pressed="${i === chosen}"><code>${o}</code></button>`).join("");
  pick.addEventListener("click", (e) => {
    const b = (e.target as Element).closest<HTMLButtonElement>("button");
    if (!b) return;
    chosen = Number(b.dataset.i);
    for (const x of pick.querySelectorAll("button")) x.setAttribute("aria-pressed", String(x === b));
    out.innerHTML = "";
    draw();
  });

  /** The proof: one sibling hash per level, and which side it sits on. */
  const proofFor = (i: number) =>
    levels.slice(0, -1).map((level, depth) => {
      const index = i >> depth;
      const sibling = index ^ 1;
      return { hash: level[sibling]!, left: sibling < index, depth };
    });

  function draw() {
    tree.replaceChildren();
    const W = 640;
    const rows = [262, 182, 102, 30];
    const path = new Set<string>();
    const sibs = new Set<string>();
    for (let d = 0, i = chosen; d < levels.length; d++, i >>= 1) {
      path.add(`${d}:${i}`);
      if (d < levels.length - 1) sibs.add(`${d}:${i ^ 1}`);
    }
    levels.forEach((level, d) => {
      const n = level.length;
      level.forEach((h, i) => {
        const x = ((i + 0.5) / n) * W;
        const y = rows[d]!;
        if (d > 0) {
          for (const c of [i * 2, i * 2 + 1]) {
            const cx = ((c + 0.5) / levels[d - 1]!.length) * W;
            const on = path.has(`${d - 1}:${c}`) && path.has(`${d}:${i}`);
            tree.append(svg("path", { d: `M${x} ${y + 14}L${cx} ${rows[d - 1]! - 14}`, class: `edge${on ? " on" : ""}` }));
          }
        }
        const key = `${d}:${i}`;
        const cls = path.has(key) ? "path" : sibs.has(key) ? "sib" : "";
        const g = svg("g", { class: `node ${cls}`, transform: `translate(${x} ${y})` });
        const wide = d === levels.length - 1 ? 92 : d === 0 ? 70 : 62;
        g.append(svg("rect", { x: -wide / 2, y: -14, width: wide, height: 28, rx: 8 }));
        g.append(svg("text", { y: 4.5, "text-anchor": "middle" }, d === levels.length - 1 ? `head ${h.slice(0, 6)}` : h.slice(0, 6)));
        tree.append(g);
        if (d === 0) tree.append(svg("text", { x, y: y + 31, "text-anchor": "middle", class: `leaf-name${i === chosen ? " on" : ""}` }, OBJECTS[i]!.split("/").pop()!));
      });
    });
  }

  async function verify() {
    const proof = proofFor(chosen);
    if (tampered) {
      // Flip the low bit of the first byte of the first sibling hash.
      const first = proof[0]!;
      const b = (parseInt(first.hash.slice(0, 2), 16) ^ 1).toString(16).padStart(2, "0");
      first.hash = b + first.hash.slice(2);
    }
    let acc = levels[0]![chosen]!;
    const steps: string[] = [`<li>leaf <code>${OBJECTS[chosen]}</code> → <code>${acc.slice(0, 12)}…</code></li>`];
    for (const p of proof) {
      acc = await digest("SHA-256", p.left ? join(p.hash, acc) : join(acc, p.hash));
      steps.push(`<li>with sibling <code>${p.hash.slice(0, 12)}…</code> on the ${p.left ? "left" : "right"} → <code>${acc.slice(0, 12)}…</code></li>`);
    }
    const ok = acc === head;
    out.innerHTML = `<ol class="steps-out">${steps.join("")}</ol><p class="result ${ok ? "ok" : "no"}">${
      ok
        ? `<b>Verified.</b> The recomputed root matches the head you kept, <code>${head.slice(0, 12)}…</code>. ${proof.length} hashes proved membership among ${OBJECTS.length} objects; a million objects would need 20.`
        : `<b>Refused.</b> The recomputed root <code>${acc.slice(0, 12)}…</code> is not your head <code>${head.slice(0, 12)}…</code>. One flipped bit is enough. <code>fg verify-object</code> refuses altered proofs the same way.`
    }</p>`;
  }

  verifyBtn.addEventListener("click", () => void verify());
  tamperBtn.addEventListener("click", () => {
    tampered = !tampered;
    tamperBtn.setAttribute("aria-pressed", String(tampered));
    tamperBtn.textContent = tampered ? "Proof altered: restore it" : "Flip one bit of the proof";
    out.innerHTML = "";
  });
  draw();
}
