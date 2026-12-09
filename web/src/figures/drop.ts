/** Drop the connection, then retry: a sealed transaction has exactly one outcome, and the retry gets it back. */
import { $, C, reduced, seg, sleep, svg } from "./lib";

type Cut = "none" | "before" | "sealed" | "after";

export default function init(root: HTMLElement) {
  const wire = $<SVGGElement>(root, "[data-wire]");
  const log = $(root, "[data-log]");
  const send = $<HTMLButtonElement>(root, "[data-send]");
  const again = $<HTMLButtonElement>(root, "[data-retry]");
  const change = $<HTMLButtonElement>(root, "[data-change]");
  let cut: Cut = "after";
  seg(root, "cut", (v) => (cut = v as Cut));

  // Server state.
  let head = 41;
  let bound: { key: string; body: string; tx: string; n?: number } | undefined;
  let busy = false;
  const KEY = "merge-pr-12-7f3c";

  const say = (html: string, cls = "") => {
    log.querySelector(".idle")?.remove();
    const li = document.createElement("li");
    li.className = cls;
    li.innerHTML = html;
    log.append(li);
    log.scrollTop = log.scrollHeight;
  };

  const CY = 34;
  const SY = 140;
  function arrow(x: number, down: boolean, colour: string, broken: boolean) {
    const g = svg("g", { class: `msg${broken ? " broken" : ""}` });
    const y1 = down ? CY + 10 : SY - 10;
    const y2 = down ? SY - 10 : CY + 10;
    const mid = (y1 + y2) / 2;
    const line = svg("path", { d: broken ? `M${x} ${y1}L${x + 30} ${mid - 4}` : `M${x} ${y1}L${x + 60} ${y2}`, stroke: colour, "stroke-width": 2.2, fill: "none", "stroke-linecap": "round" });
    g.append(line);
    if (broken) g.append(svg("text", { x: x + 36, y: mid + 4, class: "x", fill: C.refuse }, "✕"));
    else g.append(svg("circle", { cx: x + 60, cy: y2, r: 4, fill: colour }));
    wire.append(g);
    if (!reduced) line.animate([{ strokeDasharray: "0 200" }, { strokeDasharray: "200 0" }], { duration: 420, easing: "ease-out" });
  }
  function mark(x: number, text: string, colour: string) {
    const g = svg("g", { class: "stop" });
    g.append(svg("circle", { cx: x, cy: SY, r: 6, fill: colour }), svg("text", { x, y: SY + 24, "text-anchor": "middle", class: "m-lbl" }, text));
    wire.append(g);
  }
  let x = 24;
  // When the wire is wider than its box (phones), keep the newest message in view.
  const box = wire.ownerSVGElement!.parentElement!;
  const follow = () => {
    if (box.scrollWidth <= box.clientWidth) return;
    const last = wire.lastElementChild as SVGGraphicsElement | null;
    if (!last) return;
    const bb = last.getBBox();
    const scale = box.scrollWidth / 640;
    box.scrollTo({ left: Math.max(0, (bb.x + bb.width) * scale - box.clientWidth + 32), behavior: reduced ? "auto" : "smooth" });
  };
  const step = async (fn: () => void, ms = 420) => {
    fn();
    follow();
    await sleep(ms);
  };

  async function request(body: string, label: string) {
    if (busy) return;
    busy = true;
    for (const b of [send, again, change]) b.disabled = true;
    if (x > 520) {
      wire.replaceChildren();
      x = 24;
    }
    const sameKeyOtherBody = bound && bound.body !== body;
    say(`<b>${label}</b>: key <code>${KEY}</code>, body “${body}”.`);
    // A key already bound to a different request is rejected before anything is sealed.
    if (sameKeyOtherBody) {
      await step(() => arrow(x, true, C.agent, false));
      await step(() => mark(x + 60, "rejected", C.refuse));
      await step(() => arrow(x + 70, false, C.refuse, false));
      say(`Rejected: <b>IdempotencyKeyReuse</b>. The key already names transaction <code>${bound!.tx}</code>. Nothing is sealed and nothing is recorded. Use a new key for a new request.`, "no");
      x += 150;
      return finish();
    }
    const drop = label === "Send" ? cut : "none";
    if (drop === "before") {
      await step(() => arrow(x, true, C.agent, true));
      say("The connection dropped before the server read the request. The client sees an error and cannot tell whether anything happened.", "warn");
      x += 80;
      return finish();
    }
    await step(() => arrow(x, true, C.agent, false));
    if (bound && bound.body === body) {
      await step(() => mark(x + 60, `tx ${bound!.tx}`, C.gold));
      await step(() => arrow(x + 70, false, C.gold, false));
      say(`The server finds the sealed transaction <code>${bound.tx}</code> and returns its outcome: <b>committed as decision ${bound.n}</b>. Head stays at ${head}. Nothing was merged twice.`, "rec");
      x += 150;
      return finish();
    }
    const tx = Math.random().toString(16).slice(2, 10);
    bound = { key: KEY, body, tx };
    await step(() => mark(x + 60, "sealed", C.gold));
    say(`Sealed as transaction <code>${tx}</code>. From here it has exactly one outcome.`);
    if (drop === "sealed") {
      await step(() => arrow(x + 70, false, C.agent, true));
      say("The connection dropped. That proves nothing: the server keeps going.", "warn");
    }
    head += 1;
    bound.n = head;
    await step(() => mark(x + 120, `head ${head}`, C.ok));
    say(`Committed as decision ${head}: main moved and #12 merged, in one record.`, "ok");
    if (drop === "after") {
      await step(() => arrow(x + 130, false, C.ok, true));
      say("The reply was lost on the way back. The client doesn’t know the merge happened.", "warn");
    } else if (drop === "none") {
      await step(() => arrow(x + 130, false, C.ok, false));
      say("The reply arrives.", "ok");
    }
    x += 210;
    return finish();
  }
  function finish() {
    busy = false;
    send.disabled = false;
    again.disabled = false;
    change.disabled = false;
  }

  send.addEventListener("click", () => void request("merge #12 into main", "Send"));
  again.addEventListener("click", () => void request("merge #12 into main", "Retry, same body"));
  change.addEventListener("click", () => void request("squash #12 into main", "Retry, changed body"));
}
