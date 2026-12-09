/** Two writers race to replace one authority head; the loser revalidates and retries the same sealed request. */
import { $, C, onWidth, reduced, seg, sleep, svg, toggle } from "./lib";

type Touch = "other" | "same" | "guarded";
const targets: Record<Touch, [a: string, b: string]> = {
  other: ["refs/heads/docs", "refs/heads/release"],
  same: ["refs/heads/main", "refs/heads/main"],
  guarded: ["refs/heads/release/2.0", "refs/heads/release/2.1"],
};

export default function init(root: HTMLElement) {
  const layer = $<SVGGElement>(root, "[data-layer]");
  const log = $(root, "[data-log]");
  const go = $<HTMLButtonElement>(root, "[data-race]");
  let touch: Touch = "other";
  let slow = false;
  let busy = false;
  seg(root, "touch", (v) => {
    touch = v as Touch;
    if (!busy) setup();
  });
  toggle(root, "slow", (on) => (slow = on));
  const wait = (ms: number) => sleep(ms * (slow ? 2.2 : 1));

  let token: { a: SVGGElement; b: SVGGElement };
  let heads: SVGGElement[] = [];

  // Two arrangements of the same drawing: side by side when there is room, stacked on a phone so
  // the text stays readable instead of shrinking with the whole picture.
  interface Layout {
    view: string;
    HX: number[];
    HY: number;
    label: [number, number];
    writers: [x: number, y: number, w: number][];
  }
  const WIDE: Layout = { view: "0 0 640 300", HX: [420, 500, 580], HY: 150, label: [500, 96], writers: [[18, 40, 210], [18, 196, 210]] };
  const TALL: Layout = { view: "0 0 360 330", HX: [100, 180, 260], HY: 270, label: [180, 222], writers: [[12, 14, 336], [12, 96, 336]] };
  let L = WIDE;
  const home = (i: number) => {
    const [x, y, w] = L.writers[i]!;
    return [L === WIDE ? x + w : x + w - 22, y + 32] as const;
  };
  const HX = (i: number) => L.HX[i]!;

  function writer(i: number, name: string, ref: string, colour: string) {
    const [x, y, w] = L.writers[i]!;
    const g = svg("g", { class: "writer" });
    g.append(
      svg("rect", { x, y, width: w, height: 64, rx: 12, fill: C.panel, stroke: colour, "stroke-opacity": 0.55 }),
      svg("text", { x: x + 16, y: y + 26, class: "w-name", fill: colour }, name),
      svg("text", { x: x + 16, y: y + 47, class: "w-ref" }, ref),
    );
    return g;
  }
  function head(i: number, n: number, colour: string, visible: boolean) {
    const g = svg("g", { class: `hnode${visible ? " on" : ""}`, transform: `translate(${HX(i)} ${L.HY})` });
    g.append(svg("circle", { r: 18, fill: C.ink, stroke: colour, "stroke-width": 2 }), svg("text", { y: 5, "text-anchor": "middle", class: "h-n" }, String(n)));
    return g;
  }
  function tok(i: number, colour: string) {
    const [x, y] = home(i);
    const g = svg("g", { class: "tok", transform: `translate(${x} ${y})` });
    g.append(svg("circle", { r: 8, fill: colour }));
    return g;
  }

  function setup() {
    layer.ownerSVGElement!.setAttribute("viewBox", L.view);
    layer.replaceChildren();
    log.innerHTML = `<li class="idle">Both pushes are sealed and prepared against head 42. Press Race.</li>`;
    const [ra, rb] = targets[touch];
    layer.append(
      svg("path", { d: `M${HX(0)} ${L.HY}H${HX(2)}`, class: "rail" }),
      svg("text", { x: L.label[0], y: L.label[1], "text-anchor": "middle", class: "lbl" }, "authority head"),
      writer(0, "Push A", ra, C.sky),
      writer(1, "Push B", rb, C.agent),
    );
    heads = [head(0, 42, C.head, true), head(1, 43, C.ok, false), head(2, 44, C.ok, false)];
    layer.append(...heads);
    token = { a: tok(0, C.sky), b: tok(1, C.agent) };
    layer.append(token.a, token.b);
    heads[0]!.classList.add("is-head");
  }

  const move = (g: SVGGElement, x: number, y: number, ms: number) => {
    const from = g.getAttribute("transform")!;
    const to = `translate(${x} ${y})`;
    g.setAttribute("transform", to);
    if (!reduced) g.animate([{ transform: from.replace(/translate\(([-\d.]+) ([-\d.]+)\)/, "translate($1px, $2px)") }, { transform: `translate(${x}px, ${y}px)` }], { duration: ms * (slow ? 2.2 : 1), easing: "cubic-bezier(.65,0,.35,1)" });
  };
  const say = (text: string, cls = "") => {
    log.querySelector(".idle")?.remove();
    const li = document.createElement("li");
    li.className = cls;
    li.innerHTML = text;
    log.append(li);
  };
  const promote = (i: number) => {
    for (const h of heads) h.classList.remove("is-head");
    heads[i]!.classList.add("on", "is-head");
  };

  async function race() {
    if (busy) return;
    busy = true;
    go.disabled = true;
    setup();
    log.innerHTML = "";
    say("A and B each send <code>compare_exchange(head, 42, …)</code>.");
    move(token.a, HX(0) - 24, L.HY - 6, 900);
    move(token.b, HX(0) - 34, L.HY + 18, 1150);
    await wait(950);
    promote(1);
    move(token.a, HX(1), L.HY - 32, 380);
    say("A’s write lands first: the head was still 42, so it becomes <b>43</b>.", "ok");
    await wait(320);
    say("B’s write fails: head 42 is no longer current. B keeps its sealed request and its prepared work.", "warn");
    await wait(700);
    if (touch === "same") {
      move(token.b, ...home(1), 700);
      await wait(600);
      say("B revalidates against 43. Its push expected <code>refs/heads/main</code> at the old tip, and A moved it.", "warn");
      await wait(500);
      say("B is refused: <b>ExpectedOldRefMismatch</b>. The refusal is recorded once; B fetches and pushes again as a new request.", "no");
    } else if (touch === "guarded") {
      say("B revalidates against 43. The refs differ, but both fall under the <code>release/*</code> protection rule that A’s decision read, so B’s witness is too coarse to skip.", "warn");
      await wait(900);
      say("B refines it: rechecks the rule at head 43, still allowed. It retries the same sealed request.", "warn");
      await wait(500);
      move(token.b, HX(2), L.HY - 32, 800);
      await wait(800);
      promote(2);
      say("B lands as <b>44</b>. Different ref names alone were not proof of independence.", "ok");
    } else {
      say("B revalidates against 43: A touched nothing B depends on.", "warn");
      await wait(500);
      move(token.b, HX(2), L.HY - 32, 800);
      await wait(800);
      promote(2);
      say("B retries the same sealed request and lands as <b>44</b>.", "ok");
    }
    busy = false;
    go.disabled = false;
  }

  go.addEventListener("click", () => void race());
  onWidth(root, (w) => {
    const next = w < 560 ? TALL : WIDE;
    if (next === L && layer.childElementCount) return;
    L = next;
    if (!busy) setup();
  });
}
