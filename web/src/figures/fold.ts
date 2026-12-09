/**
 * A transaction of typed intents, folded by fgit-txn in this tab. The evaluator runs the statements
 * in order, reads its own writes, applies each statement's mismatch policy, and returns the
 * target-disjoint net effect with the fate of every intent. The commit ids are this repository's.
 */
import { call, sample } from "../client/engine";
import { $, esc, oid, reduced, seen, seg, stamp, busy, refusal } from "./lib";

type Policy = "noop" | "error" | "abort";
interface Intent {
  op: "update" | "delete" | "merge" | "issue" | "check";
  ref?: string;
  expect?: string;
  new?: string;
  pr?: string;
  target?: string;
  issue?: string;
  check?: string;
  source?: string;
}
interface Statement {
  policy: Policy;
  intents: Intent[];
}
interface Scenario {
  refs: Record<string, string>;
  statements: Statement[];
  say: string;
}
interface Ids {
  head: string;
  parent: string;
  older: string;
}

const MAIN = "refs/heads/main";
const TOPIC = "refs/heads/pack-reader";

const SCENARIOS: Record<string, (ids: Ids, policy: Policy) => Scenario> = {
  merge: ({ head, parent }) => ({
    refs: { [MAIN]: parent, [TOPIC]: head },
    statements: [
      {
        policy: "abort",
        intents: [
          { op: "update", ref: MAIN, expect: parent, new: head },
          { op: "merge", pr: "pr-12", target: MAIN },
          { op: "issue", issue: "issue-7" },
          { op: "check", check: "ci-build", source: TOPIC },
          { op: "delete", ref: TOPIC, expect: head },
        ],
      },
    ],
    say: "Five intents, five effects on five different targets. The branch moves, #12 merges, #7 changes, the check is recorded and the topic branch goes, all in one record or not at all.",
  }),
  ryow: ({ head, parent, older }) => ({
    refs: { [MAIN]: older },
    statements: [
      {
        policy: "abort",
        intents: [
          { op: "update", ref: MAIN, expect: older, new: parent },
          { op: "update", ref: MAIN, expect: parent, new: head },
          { op: "update", ref: "refs/tags/v0.9", expect: "absent", new: head },
          { op: "delete", ref: "refs/tags/v0.9", expect: head },
        ],
      },
    ],
    say: "The second move expects the commit the first one wrote, and finds it: the evaluator reads its own writes. Only the last value of main is published, and a tag created and deleted in the same transaction publishes nothing.",
  }),
  stale: ({ head, parent, older }, policy) => ({
    refs: { [MAIN]: head },
    statements: [
      { policy, intents: [{ op: "update", ref: MAIN, expect: older, new: parent }] },
      {
        policy: "abort",
        intents: [
          { op: "update", ref: "refs/heads/release", expect: "absent", new: head },
          { op: "issue", issue: "issue-7" },
        ],
      },
    ],
    say:
      policy === "noop"
        ? "main has moved on since this was prepared. Under a no-op policy the stale move is absorbed and the rest of the transaction goes ahead."
        : policy === "error"
          ? "main has moved on since this was prepared. A statement error refuses that statement by name and keeps the others."
          : "main has moved on since this was prepared. Under an abort policy one failed precondition stops the whole transaction, and nothing is published.",
  }),
  twice: ({ head }) => ({
    refs: { [MAIN]: head },
    statements: [
      {
        policy: "abort",
        intents: [
          { op: "merge", pr: "pr-12", target: MAIN },
          { op: "merge", pr: "pr-12", target: MAIN },
        ],
      },
    ],
    say: "A pull request that is already merged can’t be merged again. The forge transition is checked inside the same fold as the refs, so the second merge aborts the transaction instead of producing a duplicate event.",
  }),
};

/** What each absorption or refusal means, for the tooltip on its chip. */
const GLOSS: Record<string, string> = {
  OverwrittenBySucceedingIntent: "A later intent in the same transaction set this ref again, so only the later value is published.",
  InverseCancelled: "A later intent undoes this one, so the pair publishes nothing.",
  IdentityEffect: "After everything before it, this intent changes nothing.",
  PreconditionMismatchNoOp: "Its precondition failed and its statement’s policy is no-op.",
  ExpectedOldRefMismatch: "The ref is not at the commit the intent expected.",
  ForgeTransitionInvalid: "The forge object can’t make this transition from its current state.",
};

const ICON: Record<Intent["op"] | "create", string> = {
  update: '<path d="M5 12h12M13 7l5 5-5 5"/>',
  create: '<path d="M12 5v14M5 12h14"/>',
  delete: '<path d="M7 7l10 10M17 7 7 17"/>',
  merge: '<circle cx="7" cy="6" r="2"/><circle cx="7" cy="18" r="2"/><circle cx="17" cy="12" r="2"/><path d="M7 8v8M7 8c0 4 4 4 8 4"/>',
  issue: '<circle cx="12" cy="12" r="7.5"/><circle cx="12" cy="12" r="1.6"/>',
  check: '<path d="m6 12.5 4 4L18 8"/>',
};
const glyph = (k: keyof typeof ICON) => `<svg viewBox="0 0 24 24" aria-hidden="true">${ICON[k]}</svg>`;
const shortRef = (r: string) => r.replace(/^refs\/heads\//, "").replace(/^refs\/tags\//, "tag ");
const num = (s: string) => s.replace(/^\D+-/, "#");

function describe(i: Intent): { kind: keyof typeof ICON; title: string; sub: string } {
  switch (i.op) {
    case "update":
      return i.expect === "absent"
        ? { kind: "create", title: `Create <b>${esc(shortRef(i.ref!))}</b>`, sub: `at ${oid(i.new!)}` }
        : { kind: "update", title: `Move <b>${esc(shortRef(i.ref!))}</b>`, sub: `${i.expect === "any" ? "from anywhere" : oid(i.expect!)} <i>→</i> ${oid(i.new!)}` };
    case "delete":
      return { kind: "delete", title: `Delete <b>${esc(shortRef(i.ref!))}</b>`, sub: `expects ${oid(i.expect!)}` };
    case "merge":
      return { kind: "merge", title: `Merge pull request <b>${num(i.pr!)}</b>`, sub: `into ${esc(shortRef(i.target!))}` };
    case "issue":
      return { kind: "issue", title: `Close issue <b>${num(i.issue!)}</b>`, sub: "issue stream" };
    case "check":
      return { kind: "check", title: `Record check <b>${esc(i.check!)}</b>`, sub: `on ${esc(shortRef(i.source!))}` };
  }
}

const EVENT: Record<string, string> = {
  PullRequestMerged: "pull request #12 merged",
  IssueChanged: "issue #7 changed",
  WorkflowCheckObserved: "check ci-build observed",
};

export default async function init(root: HTMLElement) {
  const basis = $(root, "[data-basis]");
  const stage = $(root, "[data-stage]");
  const intentsEl = $(root, "[data-intents]");
  const effectsEl = $(root, "[data-effects]");
  const wires = $<SVGSVGElement>(root, "[data-wires]");
  const sum = $(root, "[data-sum]");
  const policyWrap = $(root, "[data-policy-wrap]");

  // Real commit ids: this site's revision, its parent, and the forge's own main from the recording.
  const [repo, forge] = await Promise.all([sample("repo"), sample("forge")]);
  const head: string = repo.commit.id;
  const parent: string = (repo.commit.body as string).match(/^parent ([0-9a-f]{40})/m)?.[1] ?? repo.tree.id;
  let older: string = forge.commit;
  if (older === head || older === parent) older = repo.tree.id;
  const ids: Ids = { head, parent, older };

  let scenario = "merge";
  let policy: Policy = "error";
  let running = 0;

  const scenarioSeg = seg(root, "scenario", (v) => {
    scenario = v;
    policyWrap.hidden = v !== "stale";
    void run();
  });
  seg(root, "policy", (v) => {
    policy = v as Policy;
    void run();
  });
  policyWrap.hidden = scenarioSeg.value !== "stale";

  async function run() {
    const ticket = ++running;
    const sc = SCENARIOS[scenario]!(ids, policy);
    const refs = sc.refs;
    busy(root, true);
    const reply = await call("txn.fold", { refs, statements: sc.statements });
    busy(root, false);
    if (ticket !== running) return;
    stamp(root, reply);
    if (!reply.ok) {
      sum.innerHTML = `<p class="fold-say">${refusal(reply.error ?? "engine error")}</p>`;
      return;
    }
    render(sc, refs, reply);
  }

  function render(sc: Scenario, refs: Record<string, string>, reply: any) {
    const fates = new Map<string, { fate: string; detail: string }>();
    for (const m of reply.intents) fates.set(`${m.statement}.${m.intent}`, m);
    const aborted = reply.outcome === "aborted";

    basis.innerHTML = `<span class="micro">Before</span>${
      Object.keys(refs).length
        ? Object.entries(refs)
            .map(([r, v]) => `<span class="fold-ref"><b>${esc(shortRef(r))}</b> ${oid(v)}</span>`)
            .join("")
        : `<span class="fold-ref">no refs yet</span>`
    }`;

    // Intents, grouped by statement.
    let n = 0;
    intentsEl.innerHTML = sc.statements
      .map((st, s) => {
        const pol = st.policy === "noop" ? "no-op" : st.policy === "error" ? "statement error" : "abort transaction";
        const cards = st.intents
          .map((intent, i) => {
            const d = describe(intent);
            const f = fates.get(`${s}.${i}`) ?? { fate: "aborted", detail: "" };
            const hit = aborted && reply.at_statement === s && reply.at_intent === i;
            const chip =
              f.fate === "survives"
                ? `<span class="fate ok">survives</span>`
                : f.fate === "absorbed"
                  ? `<span class="fate soft" title="${esc(GLOSS[f.detail] ?? "")}">${esc(f.detail)}</span>`
                  : f.fate === "error"
                    ? `<span class="fate no" title="${esc(GLOSS[f.detail] ?? "")}">${esc(f.detail)}</span>`
                    : hit
                      ? `<span class="fate no" title="${esc(GLOSS[reply.code] ?? "")}">${esc(reply.code)}</span>`
                      : `<span class="fate off">aborted</span>`;
            return `<li class="ic ${f.fate}${hit ? " cause" : ""}" data-i="${s}.${i}" data-target="${esc(f.fate === "survives" ? f.detail : "")}" style="--d:${n++}">
<span class="ic-k">${glyph(d.kind)}</span><span class="ic-main"><span class="ic-t">${d.title}</span><span class="ic-s">${d.sub}</span></span>${chip}</li>`;
          })
          .join("");
        return `<div class="fst"><p class="fst-h"><span>Statement ${s + 1}</span><span class="fst-pol">on mismatch: ${pol}</span></p><ol>${cards}</ol></div>`;
      })
      .join("");

    // The net effect, or the refusal that replaced it.
    if (aborted) {
      effectsEl.innerHTML = `<div class="fold-abort" style="--d:${n}"><p class="micro">Transaction aborted</p>${refusal(reply.code)}<p>at statement ${reply.at_statement + 1}, intent ${reply.at_intent + 1}. ${esc(GLOSS[reply.code] ?? "")} Nothing is published; the repository head stays where it was.</p></div>`;
    } else {
      const rows: string[] = [];
      let k = n;
      for (const r of reply.refs) {
        rows.push(
          `<li class="ef ${r.delete ? "del" : ""}" data-key="${esc(r.ref)}" style="--d:${k++}"><span class="ef-k">ref</span><span class="ef-m"><b>${esc(r.ref)}</b><span>${r.delete ? "deleted" : `→ ${oid(r.set)}`}</span></span></li>`,
        );
      }
      for (const e of reply.forge) {
        rows.push(
          `<li class="ef forge" data-key="${esc(e.stream)}" style="--d:${k++}"><span class="ef-k">${esc(e.stream)}</span><span class="ef-m"><b>${esc(e.event)}</b><span>${esc(EVENT[e.event] ?? "")}</span></span></li>`,
        );
      }
      const bytes = reply.canonical_hex as string;
      const magic = bytes.slice(0, 40);
      const ascii = magic.match(/../g)!.map((h) => String.fromCharCode(parseInt(h, 16))).join("");
      effectsEl.innerHTML = `<ol class="efs">${rows.join("") || `<li class="ef none">No effect: the transaction folds to nothing.</li>`}</ol>
<div class="canon" style="--d:${k}"><p class="micro"><b>${reply.canonical_bytes}</b> canonical bytes</p><code class="canon-hex"><span class="mark">${magic.match(/../g)!.join(" ")}</span> ${bytes
        .slice(40, 88)
        .match(/../g)!
        .join(" ")} …</code><p class="canon-note"><code>${esc(ascii)}</code>, then the effects in target order. The same intents fold to the same bytes on every server.</p></div>`;
    }

    // The tally.
    const count = (f: string) => reply.intents.filter((m: any) => m.fate === f).length;
    const nIntents = reply.intents.length;
    const nEffects = aborted ? 0 : reply.refs.length + reply.forge.length;
    sum.innerHTML = `<div class="big-nums"><div><b>${nIntents}</b><span>intents in</span></div><div class="${aborted ? "bad" : "good"}"><b>${nEffects}</b><span>${aborted ? "effects: aborted" : "effects out"}</span></div><div class="hot"><b>${count("absorbed")}</b><span>absorbed</span></div><div class="${count("error") ? "bad" : ""}"><b>${count("error")}</b><span>refused by name</span></div></div><p class="fold-say">${esc(sc.say)}</p>`;

    stage.classList.remove("fresh");
    void stage.offsetWidth;
    stage.classList.add("fresh");
    requestAnimationFrame(drawWires);
  }

  // Lines from each surviving intent to the effect it became, where the columns sit side by side.
  function drawWires() {
    const box = stage.getBoundingClientRect();
    const cards = [...intentsEl.querySelectorAll<HTMLElement>(".ic")];
    const rows = [...effectsEl.querySelectorAll<HTMLElement>(".ef[data-key]")];
    const side = cards[0] && rows[0] && rows[0].getBoundingClientRect().left > cards[0].getBoundingClientRect().right + 8;
    wires.setAttribute("viewBox", `0 0 ${box.width} ${box.height}`);
    if (!side) {
      wires.innerHTML = "";
      return;
    }
    const used = new Set<HTMLElement>();
    const paths: string[] = [];
    cards.forEach((card, i) => {
      const c = card.getBoundingClientRect();
      const x0 = c.right - box.left;
      const y0 = c.top + c.height / 2 - box.top;
      if (card.classList.contains("survives")) {
        const row = rows.find((r) => r.dataset.key === card.dataset.target && !used.has(r)) ?? rows.find((r) => r.dataset.key === card.dataset.target);
        if (!row) return;
        used.add(row);
        const r = row.getBoundingClientRect();
        const x1 = r.left - box.left;
        const y1 = r.top + r.height / 2 - box.top;
        const mx = (x0 + x1) / 2;
        paths.push(`<path class="w ok" pathLength="1" style="--d:${i}" d="M${x0} ${y0}C${mx} ${y0} ${mx} ${y1} ${x1} ${y1}"/><circle class="w-dot" cx="${x1}" cy="${y1}" r="3"/>`);
      } else if (card.classList.contains("absorbed") || card.classList.contains("error")) {
        const cls = card.classList.contains("error") ? "no" : "soft";
        paths.push(`<path class="w ${cls}" pathLength="1" style="--d:${i}" d="M${x0} ${y0}h22"/><circle class="w-end ${cls}" cx="${x0 + 26}" cy="${y0}" r="3.2"/>`);
      }
    });
    wires.innerHTML = paths.join("");
  }

  new ResizeObserver(() => requestAnimationFrame(drawWires)).observe(stage);
  if (reduced) stage.classList.add("still");
  seen(root, () => void run());
}
