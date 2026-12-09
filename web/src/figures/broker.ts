/**
 * fgit-agent's effect broker, deciding an agent's side effects one by one. Two independent ceilings
 * apply: the intent run names the operations this task may perform, and the credential names the
 * operations its holder may perform; both carry a budget. Every grant is a reservation, and closing the
 * broker releases what was never used, so the region ends quiescent.
 */
import { call, type Reply } from "../client/engine";
import { $, $$, busy, esc, range, seen, stamp } from "./lib";

const OPS = ["read", "workspace", "publish", "push", "secret", "network", "integration"] as const;
type Op = (typeof OPS)[number];
/** The cost a new request of each kind starts at, in budget bytes. */
const COST: Record<Op, number> = { read: 300, workspace: 400, publish: 10, push: 50, secret: 1, network: 1, integration: 25 };
const LABEL: Record<Op, string> = {
  read: "Read objects",
  workspace: "Workspace",
  publish: "Prepare publication",
  push: "Publish refs",
  secret: "Secret handle",
  network: "Network",
  integration: "Integration",
};
const COLOUR: Record<Op, string> = {
  read: "#5cc8ff",
  workspace: "#a78bfa",
  publish: "#ffc857",
  push: "#ff8a3d",
  secret: "#ff5d73",
  network: "#f472b6",
  integration: "#2dd4bf",
};
/** The engine's own name for each class, as fgit-agent spells it. */
const CLASS: Record<Op, string> = {
  read: "ReadCanonicalObject",
  workspace: "TreeFsWorkspace",
  publish: "PreparePublication",
  push: "PublishRefTransaction",
  secret: "SecretHandle",
  network: "NetworkDestination",
  integration: "ExternalIntegration",
};
const WHY: Record<string, string> = {
  OperationOutsideRun: "the task never asked for it",
  OperationOutsideCapability: "the task asked; the credential doesn’t allow it",
  BudgetExhausted: "more than the run has left",
  CapabilityQuotaExceeded: "more than the credential’s quota",
  EmptyScope: "a run must name at least one operation",
};
const DEFAULT_QUEUE: [Op, number][] = [
  ["read", 300],
  ["workspace", 400],
  ["secret", 1],
  ["network", 1],
  ["publish", 10],
  ["read", 400],
];

const BUDGET = 1000;
const grouped = (n: number) => n.toLocaleString("en-US");

export default function init(root: HTMLElement) {
  const allowed = {
    run: new Set<Op>(["read", "workspace", "publish"]),
    capability: new Set<Op>(["read", "workspace"]),
  };
  let queue: [Op, number][] = DEFAULT_QUEUE.map(([o, c]) => [o, c]);
  let budget = BUDGET;
  const list = $(root, "[data-requests]");
  const bar = $(root, "[data-bar]");
  const close = $(root, "[data-close]");
  const sum = $(root, "[data-sum]");
  $(root, "[data-matrix]").insertAdjacentHTML(
    "beforeend",
    OPS.map(
      (op) =>
        `<div class="bk-row" style="--c:${COLOUR[op]}"><span class="bk-name"><i></i>${LABEL[op]}<code>${CLASS[op]}</code></span>${(["run", "capability"] as const)
          .map((who) => `<button type="button" class="bk-sw" data-allow="${who}:${op}" aria-pressed="false" aria-label="${who === "run" ? "The run" : "The credential"} allows ${LABEL[op]}"><i></i></button>`)
          .join("")}</div>`,
    ).join(""),
  );
  $(root, "[data-adds]").innerHTML = OPS.map(
    (op) => `<button type="button" class="bk-add" data-add="${op}" style="--c:${COLOUR[op]}">+ ${LABEL[op]} <small>${COST[op]} B</small></button>`,
  ).join("");

  function paintSwitches() {
    for (const b of $$<HTMLButtonElement>(root, "[data-allow]")) {
      const [who, op] = b.dataset.allow!.split(":") as ["run" | "capability", Op];
      b.setAttribute("aria-pressed", String(allowed[who].has(op)));
    }
  }

  let pending = false;
  let again = false;
  /** The queue entries the drawn rows belong to; removal goes by entry, not by position. */
  let painted: [Op, number][] = [];
  async function run() {
    if (pending) {
      again = true;
      return;
    }
    pending = true;
    busy(root, true);
    try {
      const sent = [...queue];
      const r = await call("agents.broker", {
        run: [...allowed.run],
        capability: [...allowed.capability],
        budget,
        requests: sent.map(([op, cost]) => ({ op, cost })),
      });
      stamp(root, r);
      painted = sent;
      paint(r, sent);
    } finally {
      pending = false;
      busy(root, false);
      if (again) {
        again = false;
        void run();
      }
    }
  }

  function paint(r: Reply, queue: [Op, number][]) {
    if (!r.ok) {
      const why = WHY[r.error ?? ""];
      list.innerHTML = queue
        .map(([op, cost]) => `<li class="bk-req is-no"><i style="--c:${COLOUR[op]}"></i><span class="bk-op">${LABEL[op]}<small>${grouped(cost)} B</small></span><span class="refusal">${esc(r.error ?? "refused")}</span></li>`)
        .join("");
      sum.innerHTML = `<p class="bk-none">The run itself is refused: <span class="refusal">${esc(r.error ?? "refused")}</span>${why ? ` <span>${why}</span>` : ""}</p>`;
      bar.innerHTML = "";
      close.innerHTML = "";
      return;
    }
    const outcomes: { op: Op; cost: number; outcome: string; reserved?: number; refusal?: string }[] = r.requests ?? [];
    list.innerHTML = outcomes
      .map((o, k) => {
        const ok = o.outcome === "granted";
        return `<li class="bk-req ${ok ? "is-ok" : "is-no"}" style="--d:${k * 60}ms"><i style="--c:${COLOUR[o.op]}"></i><span class="bk-op">${LABEL[o.op]}<small>${grouped(o.cost)} B${ok ? ` · ${grouped(o.reserved ?? 0)} reserved` : ` · ${esc(WHY[o.refusal ?? ""] ?? "")}`}</small></span>${
          ok ? '<span class="accepted">granted</span>' : `<span class="refusal">${esc(o.refusal ?? "refused")}</span>`
        }<button type="button" class="bk-x" data-drop="${k}" aria-label="Remove this request">×</button></li>`;
      })
      .join("");
    const granted = outcomes.filter((o) => o.outcome === "granted");
    const used = granted.reduce((n, o) => n + o.cost, 0);
    const over = outcomes.find((o) => o.refusal === "BudgetExhausted" || o.refusal === "CapabilityQuotaExceeded");
    const scale = Math.max(budget, used + (over?.cost ?? 0));
    bar.innerHTML = `<div class="bk-track" style="--limit:${(budget / scale) * 100}%">${granted
      .map((o) => `<span class="bk-seg" style="width:${(o.cost / scale) * 100}%;--c:${COLOUR[o.op]}" title="${LABEL[o.op]}: ${grouped(o.cost)} B"></span>`)
      .join("")}${over ? `<span class="bk-seg over" style="width:${(over.cost / scale) * 100}%" title="${LABEL[over.op]}: ${grouped(over.cost)} B, refused"></span>` : ""}<b class="bk-limit" aria-hidden="true"></b></div>
<p class="bk-legend"><span><b>${grouped(used)}</b> of ${grouped(budget)} B reserved</span>${over ? `<span class="bad">${LABEL[over.op]} would need ${grouped(over.cost)} more</span>` : `<span>${grouped(budget - used)} B left</span>`}</p>`;
    const refused = outcomes.length - granted.length;
    sum.innerHTML = `<div class="good"><b>${granted.length}</b><span>granted</span></div><div class="${refused ? "bad" : ""}"><b>${refused}</b><span>refused by name</span></div><div><b>${grouped(used)}</b><span>bytes reserved</span></div>`;
    close.innerHTML = `<span class="micro">At close</span> ${grouped(r.released)} reservation${r.released === 1 ? "" : "s"} released ${
      r.quiescent ? '<span class="accepted">region quiescent</span>' : '<span class="refusal">not quiescent</span>'
    }`;
  }

  root.addEventListener("click", (event) => {
    const t = event.target as Element;
    const allow = t.closest<HTMLButtonElement>("[data-allow]");
    if (allow) {
      const [who, op] = allow.dataset.allow!.split(":") as ["run" | "capability", Op];
      if (allowed[who].has(op)) allowed[who].delete(op);
      else allowed[who].add(op);
      paintSwitches();
      void run();
      return;
    }
    const add = t.closest<HTMLButtonElement>("[data-add]");
    if (add) {
      const op = add.dataset.add as Op;
      queue.push([op, COST[op]]);
      void run();
      return;
    }
    const drop = t.closest<HTMLButtonElement>("[data-drop]");
    if (drop) {
      const at = queue.indexOf(painted[Number(drop.dataset.drop)]!);
      if (at < 0) return;
      queue.splice(at, 1);
      void run();
      return;
    }
    if (t.closest("[data-reset]")) {
      queue = DEFAULT_QUEUE.map(([o, c]) => [o, c]);
      allowed.run = new Set(["read", "workspace", "publish"]);
      allowed.capability = new Set(["read", "workspace"]);
      budget = BUDGET;
      slider.set(BUDGET);
      paintSwitches();
      void run();
    }
  });
  const slider = range(root, "budget", (v) => `${grouped(v)} B`, (v) => {
    budget = v;
    void run();
  });
  budget = slider.value;
  paintSwitches();
  // Before the first run, show the queue the agent will submit, so the figure has its final shape.
  list.innerHTML = queue
    .map(([op, cost]) => `<li class="bk-req"><i style="--c:${COLOUR[op]}"></i><span class="bk-op">${LABEL[op]}<small>${grouped(cost)} B</small></span><span class="bk-wait">waiting</span></li>`)
    .join("");
  sum.innerHTML = ["granted", "refused by name", "bytes reserved"].map((t) => `<div><b>–</b><span>${t}</span></div>`).join("");
  bar.innerHTML = `<div class="bk-track"></div><p class="bk-legend"><span>${grouped(budget)} B budget</span></p>`;
  seen(root, () => void run());
}

