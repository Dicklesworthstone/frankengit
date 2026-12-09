/**
 * The hero console: a small model of FrankenGit's admission rules. Each proposal is sealed, decided
 * once, and either published with the next authority head or refused by name. The refusal names and
 * code points come from fgit-types (embedded by the build); the rules are a simplification, and the
 * figure says so.
 */
import { $, $$, C, embedded, esc, fit, loop, reduced, rng } from "./lib";

interface Code {
  name: string;
  doc: string;
  point: string;
}
interface Effect {
  kind: "ref" | "forge" | "evidence" | "none";
  text: string;
}
interface Decision {
  n: number;
  ok: boolean;
  tx: string;
  title: string;
  effects: Effect[];
  code?: string;
}

export default function init(root: HTMLElement) {
  const codes = embedded<Record<string, Code>>(root, "refusals");
  const verdict = $(root, "[data-verdict]");
  const record = $(root, "[data-record]");
  const chain = $(root, "[data-chain]");
  const tally = { committed: 0, refused: 0, recovered: 0 };
  const random = rng(42);
  const hex = (n: number) => Array.from({ length: n }, () => Math.floor(random() * 16).toString(16)).join("");

  // The repository as the earlier proposals left it.
  const state = {
    head: 41,
    main: "a1f3c09",
    pr12: "open" as "open" | "merged",
    issue7: "open" as "open" | "closed",
    mergeTx: "",
    history: [] as Decision[],
  };
  for (let n = 36; n <= 41; n++) state.history.push({ n, ok: true, tx: hex(8), title: "earlier decision", effects: [] });

  const drawChain = () => {
    const recent = state.history.slice(-7);
    chain.innerHTML = recent
      .map(
        (d, i) =>
          `<li class="${d.ok ? "ok" : "no"}${i === recent.length - 1 ? " head" : ""}" title="Decision ${d.n}: ${esc(d.title)}"><span>${d.n}</span></li>`,
      )
      .join("");
    for (const [k, v] of Object.entries(tally)) $(root, `[data-n="${k}"]`).textContent = String(v);
  };

  const publish = (title: string, effects: Effect[], tx = hex(8)): Decision => {
    state.head += 1;
    const d: Decision = { n: state.head, ok: true, tx, title, effects };
    state.history.push(d);
    tally.committed += 1;
    return d;
  };
  const refuse = (title: string, code: string, tx = hex(8)): Decision => {
    state.head += 1;
    const d: Decision = { n: state.head, ok: false, tx, title, effects: [{ kind: "none", text: "No ref or forge effect. The refusal keeps its place in the stream so a retry finds it." }], code };
    state.history.push(d);
    tally.refused += 1;
    return d;
  };

  const show = (cls: "ok" | "no" | "rec" | "rej", head: string, body: string, d?: Decision) => {
    verdict.className = `verdict ${cls}`;
    verdict.innerHTML = `<p class="micro">The repository says</p><p class="verdict-main">${head}</p><p class="verdict-why">${body}</p>`;
    if (!d) {
      record.hidden = true;
      return;
    }
    record.hidden = false;
    const code = d.code ? codes[d.code] : undefined;
    record.innerHTML = `<p class="rec-head"><span class="pos">Decision ${d.n}</span><span>tx <code>${d.tx}</code></span><span>head ${d.n - 1} → ${d.n}</span></p>${
      code ? `<p class="rec-code"><code>${code.point}</code> <b>${code.name}</b> <span>${esc(code.doc)}</span></p>` : ""
    }<ul class="effects">${d.effects.map((e) => `<li class="${e.kind}">${e.text}</li>`).join("")}</ul>`;
  };

  const merge = () =>
    publish("merge pull request #12", [
      { kind: "ref", text: `<code>refs/heads/main</code> ${state.main} → <b>c9e2b17</b>` },
      { kind: "forge", text: "Pull request <b>#12</b> open → merged" },
      { kind: "forge", text: "Issue <b>#7</b> open → closed, by “fixes #7”" },
      { kind: "evidence", text: "Check <code>test</code> passed at <code>7be2d41</code>, the exact tip merged" },
    ]);

  const run: Record<string, () => void> = {
    merge() {
      if (state.pr12 === "merged") {
        const d = refuse("merge pull request #12 again", "ForgeTransitionInvalid");
        show("no", `Refused: <b>ForgeTransitionInvalid</b>`, "This is a new request with a new key, and #12 is already merged. A merged pull request has no merge transition, so nothing changes.", d);
        return;
      }
      const d = merge();
      state.mergeTx = d.tx;
      state.main = "c9e2b17";
      state.pr12 = "merged";
      state.issue7 = "closed";
      show("ok", `Committed as decision ${d.n}`, "The branch move, the pull request, the issue and the check evidence are one record. They became visible together when the head moved.", d);
    },
    retry() {
      if (!state.mergeTx) {
        // The first attempt commits; its response is lost; the retry recovers it.
        const d = merge();
        state.mergeTx = d.tx;
        state.main = "c9e2b17";
        state.pr12 = "merged";
        state.issue7 = "closed";
        tally.recovered += 1;
        show("rec", `Recovered decision ${d.n}`, "The merge committed, then the connection dropped before the reply. The retry carried the same key and body, found the sealed transaction and returned its outcome. Nothing was merged twice.", d);
        return;
      }
      const original = state.history.find((h) => h.tx === state.mergeTx)!;
      tally.recovered += 1;
      show("rec", `Recovered decision ${original.n}`, `Same key, same body: the retry is the same transaction, so it gets the original answer. The head stays at ${state.head}.`, original);
    },
    stale() {
      const expected = state.main === "a1f3c09" ? "0d4e81a" : "a1f3c09";
      const d = refuse("push main from a stale base", "ExpectedOldRefMismatch");
      show("no", `Refused: <b>ExpectedOldRefMismatch</b>`, `The push said main was at <code>${expected}</code>; it is at <code>${state.main}</code>. Nothing is overwritten. Fetch, rebase and push again.`, d);
    },
    unchecked() {
      const d = refuse("merge pull request #13 with check pending", "ProtectedRefTransitionDenied");
      show("no", `Refused: <b>ProtectedRefTransitionDenied</b>`, "main requires <code>test</code> to pass at the exact tip being merged, <code>51c0a8e</code>. Its run is still pending, and a pass on an older tip doesn’t count.", d);
    },
    reuse() {
      tally.refused += 1;
      const c = codes.IdempotencyKeyReuse!;
      verdict.className = "verdict rej";
      verdict.innerHTML = `<p class="micro">The repository says</p><p class="verdict-main">Rejected: <b>IdempotencyKeyReuse</b></p><p class="verdict-why">The key${state.mergeTx ? ` already names transaction <code>${state.mergeTx}</code>` : " is already bound to another request"}, and this body asks for a squash merge instead. The first request is never aliased. This happens before anything is sealed, so it leaves no trace in the stream.</p>`;
      record.hidden = false;
      record.innerHTML = `<p class="rec-head"><span class="pos">No decision</span><span>head stays at ${state.head}</span></p><p class="rec-code"><code>${c.point}</code> <b>${c.name}</b> <span>${esc(c.doc)}</span></p>`;
    },
    race() {
      const base = state.head;
      const a = publish("push refs/heads/docs", [{ kind: "ref", text: "<code>refs/heads/docs</code> 3c1a9f0 → <b>e04d7b2</b>" }]);
      const b = publish("push refs/heads/release", [
        { kind: "ref", text: "<code>refs/heads/release</code> 88b0e1c → <b>f5a6d30</b>" },
        { kind: "evidence", text: `Lost the race at head ${base}, revalidated against ${a.n}: no shared ref, rule or quota` },
      ]);
      show("ok", `Both committed, as ${a.n} and ${b.n}`, `Both were prepared against head ${base}. The docs push replaced it first. The release push’s conditional write failed, so it checked what changed, found nothing it depends on, and published against ${a.n} with the same sealed request.`, b);
    },
    bomb() {
      const d = refuse("push a 9 GiB pack", "DecompressionBudgetExceeded");
      show("no", `Refused: <b>DecompressionBudgetExceeded</b>`, "The pack would expand past the server’s budget for expanded bytes, which is fixed before any work starts. It was still in quarantine, so no object from it was ever visible, and the refusal says which limit it hit.", d);
    },
  };

  for (const b of $$<HTMLButtonElement>(root, "[data-preset]")) {
    b.addEventListener("click", () => {
      run[b.dataset.preset!]?.();
      for (const o of $$(root, "[data-preset]")) o.removeAttribute("aria-current");
      b.setAttribute("aria-current", "true");
      drawChain();
      chain.lastElementChild?.animate?.([{ transform: "scale(1.35)" }, { transform: "scale(1)" }], { duration: reduced ? 0 : 420, easing: "cubic-bezier(.19,1,.22,1)" });
    });
  }
  drawChain();
  // Start with one worked example on screen rather than an empty verdict.
  $$<HTMLButtonElement>(root, "[data-preset]")[0]?.click();
  sky($(root, ".hero-sky canvas"));
}

/**
 * Behind the headline: branches flow toward one main line, and each time a batch is published the
 * head on that line lights up. Drawn slowly, at low contrast, and paused off screen.
 */
function sky(canvas: HTMLCanvasElement) {
  const ctx = canvas.getContext("2d")!;
  let w = 0;
  let h = 0;
  fit(canvas, (cw, ch, ratio) => {
    w = cw;
    h = ch;
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    if (reduced) draw(0, 4000);
  });
  const lanes = 7;
  const spacing = 46;
  const speed = 18;
  const random = rng(7);
  const nodes = Array.from({ length: 140 }, (_, i) => ({ x: i * 22 + random() * 10, lane: Math.floor(random() * lanes), main: random() < 0.42 }));
  let t = 0;
  function draw(dt: number, now: number) {
    t += dt;
    ctx.clearRect(0, 0, w, h);
    const midY = h * 0.62;
    const span = nodes.length * 22;
    const yOf = (lane: number, x: number) => {
      // Lanes converge on the main line toward the right edge.
      const k = Math.min(1, Math.max(0, x / w));
      const off = (lane - (lanes - 1) / 2) * spacing * (1 - 0.82 * k * k);
      return midY + off;
    };
    for (let lane = 0; lane < lanes; lane++) {
      ctx.beginPath();
      for (let x = 0; x <= w; x += 12) {
        const y = yOf(lane, x);
        x ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
      }
      ctx.strokeStyle = lane === (lanes - 1) / 2 ? "rgba(255,138,61,0.16)" : "rgba(196,212,238,0.05)";
      ctx.lineWidth = lane === (lanes - 1) / 2 ? 1.6 : 1;
      ctx.stroke();
    }
    const pulse = (now / 2600) % 1;
    for (const n of nodes) {
      const x = ((n.x + t * speed) % span) - 40;
      if (x < -10 || x > w + 10) continue;
      const lane = n.main ? (lanes - 1) / 2 : n.lane;
      const y = yOf(lane, x);
      const near = n.main && Math.abs(x - w * 0.78) < 26;
      ctx.beginPath();
      ctx.arc(x, y, n.main ? 3.2 : 2.4, 0, Math.PI * 2);
      ctx.fillStyle = near ? C.head : n.main ? "rgba(62,224,176,0.45)" : "rgba(196,212,238,0.16)";
      ctx.fill();
    }
    // The head: a ring on the main line that brightens as each batch publishes.
    const hx = w * 0.78;
    const hy = yOf((lanes - 1) / 2, hx);
    ctx.beginPath();
    ctx.arc(hx, hy, 9 + pulse * 26, 0, Math.PI * 2);
    ctx.strokeStyle = `rgba(255,138,61,${0.35 * (1 - pulse)})`;
    ctx.lineWidth = 1.5;
    ctx.stroke();
  }
  loop(canvas, draw);
}
