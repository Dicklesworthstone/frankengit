/**
 * Two writers race to replace one authority head, in fgit-authority's reference store running in this
 * tab. Every step below is the store's own answer: the version tokens it minted, the head identities,
 * and the conditional write that refuses the loser until it has read the new head.
 */
import { call } from "../client/engine";
import { $, busy, esc, reduced, seen, sleep, stamp, toggle } from "./lib";

interface Step {
  actor: "forge" | "A" | "B";
  action: string;
  outcome: string;
  generation: number;
  head: string;
  token: string;
  predecessor?: string;
  expected?: string;
  body_bytes?: number;
}

/** A version token is the store instance and a write counter; the counter is the part that moves. */
const counter = (token: string) => BigInt(`0x${token.slice(16) || "0"}`).toString();
const tok = (token: string) => `<code class="tok" title="Version token ${esc(token)}: store instance ${BigInt(`0x${token.slice(0, 16) || "0"}`)}, write ${counter(token)}">v${counter(token)}</code>`;
const hid = (hex: string) => `<code class="oid" title="Head identity ${esc(hex)}">${esc(hex.slice(0, 8))}</code>`;

function row(s: Step, i: number) {
  const side = s.actor === "B" ? "b" : s.actor === "A" ? "a" : "h";
  const read = s.action.includes("read");
  const won = s.outcome === "Committed" || s.outcome === "Created";
  const lost = s.outcome === "PredecessorMismatch";
  // What travels on the arrow, and what the head says back.
  const label = read ? `read ${tok(s.token)}` : s.action === "create head" ? "" : `CAS on ${tok(s.expected ?? s.token)}`;
  const at = read
    ? `<span class="h-read">gen ${s.generation} ${hid(s.head)}</span>`
    : won
      ? `<span class="h-ok">gen ${s.generation} ${hid(s.head)} ${tok(s.token)}</span>`
      : `<span class="h-no">Predecessor<wbr>Mismatch</span>`;
  const detail =
    s.action === "create head"
      ? `The forge creates the head: generation 1, version ${tok(s.token)}.`
      : read
        ? `${s.actor} reads the head: generation ${s.generation}, version ${tok(s.token)}. It prepares its change against exactly that.`
        : won
          ? `${s.actor} proposes generation ${s.generation} (${hid(s.head)}, ${s.body_bytes ?? "?"} bytes) naming ${hid(s.predecessor ?? "")} as its predecessor. The token still matches, so the head is replaced and the store mints ${tok(s.token)}.`
          : `${s.actor} proposes ${hid(s.head)} on ${tok(s.expected ?? s.token)}, but the head has moved on. Refused; nothing changes.`;
  return `<li class="rs ${side}${read ? " read" : ""}${won ? " won" : ""}${lost ? " lost" : ""}" style="--i:${i}">
<span class="rs-n">${i + 1}</span>
<span class="rs-a">${s.actor === "A" ? '<i class="actor">A</i>' : ""}</span>
<span class="rs-w l">${s.actor === "A" ? `<span class="arrow ${read ? "in" : "out"}${lost ? " bounce" : ""}"></span><span class="rs-lbl">${label}</span>` : ""}</span>
<span class="rs-h">${at}</span>
<span class="rs-w r">${s.actor === "B" ? `<span class="arrow ${read ? "in" : "out"}${lost ? " bounce" : ""}"></span><span class="rs-lbl">${label}</span>` : ""}</span>
<span class="rs-b">${s.actor === "B" ? '<i class="actor">B</i>' : ""}</span>
<p class="rs-d">${detail}</p></li>`;
}

export default function init(root: HTMLElement) {
  const rows = $(root, "[data-rows]");
  const chain = $(root, "[data-chain]");
  const tally = $(root, "[data-tally]");
  const now = $(root, "[data-now]");
  const replay = $<HTMLButtonElement>(root, "[data-replay]");
  const stepBtn = $<HTMLButtonElement>(root, "[data-step]");
  let slow = false;
  toggle(root, "slow", (on) => (slow = on));

  let steps: Step[] = [];
  let shown = 0;
  let run = 0;

  async function load() {
    busy(root, true);
    const reply = await call("authority.race");
    busy(root, false);
    stamp(root, reply, `${reply.steps?.length ?? 0} store operations`);
    if (!reply.ok) {
      now.innerHTML = `<span class="refusal">${esc(reply.error ?? "engine error")}</span>`;
      return false;
    }
    steps = reply.steps;
    return true;
  }

  function paint() {
    // Only the new step enters, so the rows already on screen don't animate again.
    if (rows.children.length > shown) rows.innerHTML = "";
    for (let i = rows.children.length; i < shown; i++) rows.insertAdjacentHTML("beforeend", row(steps[i]!, i));
    const last = steps[shown - 1];
    now.textContent = last ? `Step ${shown} of ${steps.length}` : "";
    // The chain: committed heads newest first, refused proposals hanging off the head they named.
    const heads = steps.slice(0, shown).filter((s) => s.outcome === "Committed" || s.outcome === "Created");
    const refused = steps.slice(0, shown).filter((s) => s.outcome === "PredecessorMismatch");
    chain.innerHTML = [...heads]
      .reverse()
      .map((h, i) => {
        const ghosts = refused
          .filter((r) => r.predecessor === h.head)
          .map((r) => `<li class="hc-ghost"><span>${r.actor} refused</span>${hid(r.head)}<small>on ${tok(r.expected ?? r.token)}</small></li>`)
          .join("");
        return `<li class="hc${i === 0 ? " is-head" : ""}"><span class="hc-g">gen ${h.generation}</span>${hid(h.head)}<span class="hc-by">${h.actor === "forge" ? "created" : `by ${h.actor}`}</span>${tok(h.token)}${i === 0 ? '<b class="hc-tag">HEAD</b>' : ""}${ghosts ? `<ul class="hc-ghosts">${ghosts}</ul>` : ""}</li>`;
      })
      .join("");
    const committed = heads.length ? heads.length - 1 : 0;
    // A published write is lost when the next published head did not name it as its predecessor.
    const lost = heads.slice(1).filter((h, i) => h.predecessor !== heads[i]!.head).length;
    tally.innerHTML = `<div class="hot"><b>${heads.at(-1)?.generation ?? 0}</b><span>generation</span></div><div class="good"><b>${committed}</b><span>writes published</span></div><div class="${refused.length ? "bad" : ""}"><b>${refused.length}</b><span>stale writes refused</span></div><div class="${lost ? "bad" : ""}"><b>${lost}</b><span>writes lost</span></div>`;
    stepBtn.disabled = shown >= steps.length;
    stepBtn.textContent = shown >= steps.length ? "Done" : shown ? "Next step" : "Step";
  }

  async function play() {
    const ticket = ++run;
    if (!steps.length && !(await load())) return;
    shown = 0;
    paint();
    for (let i = 0; i < steps.length; i++) {
      await sleep(i ? (slow ? 1700 : 820) : 120);
      if (ticket !== run) return;
      shown = i + 1;
      paint();
    }
  }

  replay.addEventListener("click", async () => {
    // Each run asks a fresh store, so the tokens and identities are minted again.
    steps = [];
    await play();
  });
  stepBtn.addEventListener("click", async () => {
    run++;
    if (!steps.length && !(await load())) return;
    if (shown >= steps.length) shown = 0;
    shown++;
    paint();
  });

  seen(root, () => {
    if (reduced) {
      void load().then((ok) => {
        if (!ok) return;
        shown = steps.length;
        paint();
      });
    } else void play();
  });
}
