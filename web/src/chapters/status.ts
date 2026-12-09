import { goals, legend, negative, promotionRule, realityCheck } from "../data";
import { blob, escape, realityUrl, repo } from "../layout";
import { chapterClose, chapterOpen, copy, figure, panel, section, seg, spell, type Chapter } from "../parts";

export const status: Chapter = {
  id: "status",
  number: "07",
  label: "Where it stands",
  short: "Status",
  icon: "gauge",
  colour: "#fb7185",
  title: "What works, and what *doesn’t yet*.",
  thesis: `FrankenGit is pre-release. On one node, stock Git can push into a pull request, a protected branch can demand a passing check at the exact tip, and a signed backup restores on a second machine. It is not yet a supported multi-user deployment or a releasable product. The reality check dated ${realityCheck.date} grades ${spell(goals.length)} goals and marks none of them as working.`,
  sections: [
    ["goals", `The ${goals.length} goals`],
    ["ledger", "What was tried and failed"],
    ["not", "What FrankenGit is not"],
  ],
  blurb: "FrankenGit's own reality check grades 40 goals, none yet marked working, and its negative-evidence ledger keeps every disproven idea.",
};

/** The reality check's states, from furthest along to least. */
const order = ["PARTIAL", "LIBRARY / PARTIAL", "PARTIAL / UNPROVEN", "PARTIAL / REFUSED", "LIBRARY", "LIBRARY / REFUSED", "UNPROVEN", "REFUSED"];
const unknown = goals.filter((g) => !order.includes(g.state));
if (unknown.length) throw Error(`status: unknown goal state ${unknown[0]!.state}; add it to the legend`);
if (goals.some((g) => /WORKING|DONE|COMPLETE/.test(g.state))) throw Error("status: a goal is now marked working; update the chapter's thesis");
for (const base of ["PARTIAL", "LIBRARY", "UNPROVEN", "REFUSED"]) if (!legend[base]) throw Error(`status: the legend lost ${base}`);
/** A compound state such as "PARTIAL / UNPROVEN" reads as both of the document's definitions. */
const meaning = (state: string) =>
  state
    .split(" / ")
    .map((s) => legend[s]!)
    .join("; ");
const cls = (state: string) => state.toLowerCase().replace(/[^a-z]+/g, "-");

/** A goal's evidence cell, with its document-relative links pointed at GitHub. */
const detail = (md: string) =>
  copy(
    md.replace(/\[([^\]]+)\]\(([^)]+)\)/g, (_, text: string, to: string) => {
      const path = to.startsWith("../") ? to.slice(3) : to.startsWith("http") ? "" : `docs/${to}`;
      return `[${text.replace(/`/g, "")}](${path ? `${repo}/blob/main/${path}` : to})`;
    }),
  );
const count = (state: string) => goals.filter((g) => g.state === state).length;

const classes = [...new Set(negative.map((n) => n.cls))].sort((a, b) => negative.filter((n) => n.cls === b).length - negative.filter((n) => n.cls === a).length);
const label = (c: string) => c.replace(/_/g, " ");
/** The six largest areas get their own filter; the rest share one, so no entry is reachable only under All. */
const shown = classes.slice(0, 6);
const area = (c: string) => (shown.includes(c) ? c : "other");
const others = negative.filter((n) => area(n.cls) === "other").length;

const isNot = [
  "a new version-control system incompatible with Git",
  "a wrapper around C Git or libgit2",
  "a mutable bare repository treated as the source of truth",
  "a relational forge database reconciled with Git refs after the fact",
  "a place where model or graph scores make access decisions",
  "a system that reads agent text as permission",
  "GitHub Actions used as release truth",
  "yet a complete multi-user production forge, a hosted service or a releasable product",
  "yet backed by enough evidence to claim general Git compatibility, faster performance or production readiness",
  "open source: the licence is MIT plus a rider that withholds rights from named parties",
];

export const renderStatus = () =>
  chapterOpen(status) +
  section({
    id: "goals",
    eyebrow: `Reality check · ${realityCheck.date}`,
    title: `The ${goals.length} goals, *graded*.`,
    kicker: `The project grades itself against its own plan at a named revision, \`${realityCheck.at.slice(0, 8)}\`. Its rule: ${promotionRule.replace(/^No broad goal below/, "no broad goal").replace(/`/g, "")}. ${count("PARTIAL")} of the ${goals.length} goals are \`PARTIAL\`, meaning ${legend.PARTIAL}.`,
    more: ["Read the full reality check", realityUrl],
    body: figure({
      name: "goals",
      todo: "Tap a goal to read it. Filter by state.",
      kind: "registry",
      source: ["reality"],
      room: [900, 640, 560],
      note: `Read from \`docs/REALITY_CHECK_AND_BRIDGE_PLAN.md\` when this site was built. The states and their definitions are the document’s own.`,
      body: `<ul class="legend" data-legend>${order
        .filter(count)
        .map((s) => `<li><button type="button" class="st ${cls(s)}" data-state="${s}" aria-pressed="false"><i></i><b>${count(s)}</b> ${escape(s)}<span>${escape(meaning(s))}</span></button></li>`)
        .join("")}</ul>
<ol class="goals" data-goals>${goals
        .map(
          (g) =>
            `<li class="${cls(g.state)}" data-state="${escape(g.state)}"><button type="button" aria-expanded="false" aria-controls="goal-${g.n}"><span class="n">${g.n}</span><span class="o">${escape(g.outcome)}</span><span class="s">${escape(g.state)}</span></button><p class="d" id="goal-${g.n}" hidden>${detail(g.detail)}</p></li>`,
        )
        .join("")}</ol>`,
    }),
  }) +
  section({
    id: "ledger",
    eyebrow: "Negative evidence",
    title: "What was tried *and failed*.",
    kicker: `Every disproven idea goes into a ledger with the evidence that disproved it and what would justify trying again. There are ${negative.length} entries, from architecture (“one lease-owned primary is required”) to performance (“sealing an import batch on several threads shortens fg import”). Keeping them stops the next person, or the next agent, from trying the same thing.`,
    more: ["The negative-evidence ledger", blob("docs/NEGATIVE_EVIDENCE_LEDGER.md")],
    body: figure({
      name: "ledger",
      todo: "Filter by area and open an entry to see what disproved it.",
      kind: "registry",
      source: ["neg"],
      note: "Read from `registries/negative_evidence.tsv` when this site was built. Hypotheses and dispositions are quoted as written.",
      body: `<div class="ledger-ctl">${seg(
        "cls",
        "Area",
        [
          ["all", `All ${negative.length}`],
          ...shown.map((c) => [c, `${label(c)} ${negative.filter((n) => n.cls === c).length}`] as [string, string]),
          ...(others ? [["other", `Other ${others}`] as [string, string]] : []),
        ],
        "all",
      )}</div><ol class="neg" data-neg>${negative
        .slice()
        .reverse()
        .map(
          (n) =>
            `<li data-cls="${area(n.cls)}"><details><summary><code>${n.id}</code><span class="h">${escape(n.hypothesis)}</span><span class="c">${escape(label(n.cls))}</span></summary><p>${escape(n.disposition)}</p><p class="ev">Evidence: ${n.evidence
              .split(/[;,]\s*/)
              .filter(Boolean)
              .slice(0, 3)
              .map((e) => (/^[\w./-]+\.(md|rs|tsv|json|py|sh)$/.test(e) ? `<a class="txt" href="${repo}/blob/main/${e}">${escape(e)}</a>` : escape(e)))
              .join(", ")}</p></details></li>`,
        )
        .join("")}</ol>`,
    }),
  }) +
  section({
    id: "not",
    eyebrow: "Non-claims",
    title: "What FrankenGit *is not*.",
    kicker:
      "The README keeps this list so that nobody, including the project itself, can quietly stretch a claim. This is the same list, in shorter words.",
    layout: "split",
    body: panel(`<ul class="isnot">${isNot.map((t) => `<li>${escape(t)}</li>`).join("")}</ul>`, "isnot-panel"),
  }) +
  chapterClose;
