import { blob } from "../layout";
import { chapterClose, chapterOpen, figure, section, seg, toggle, type Chapter } from "../parts";

export const decide: Chapter = {
  id: "decide",
  number: "01",
  label: "One write decides",
  short: "Decisions",
  icon: "head",
  colour: "#ff8a3d",
  title: "Branches and pull requests change *together*.",
  thesis:
    "Most forges keep Git refs on disk and pull requests in a database, then reconcile the two. FrankenGit keeps one record. A merge folds the branch move, the pull request, the issue it closes and the check behind it into a single `RepositoryCommitRecord`, and one conditional write to the repository head publishes all of it at once.",
  sections: [
    ["fold", "Fold a merge"],
    ["crash", "Pull the plug mid-merge"],
    ["race", "Two writers, one head"],
    ["rebuild", "Everything else rebuilds"],
  ],
  blurb: "A merge in FrankenGit moves the branch and closes the pull request in one record, published by one conditional write to the repository head.",
};

/** The steps of one merge in a forge that keeps Git refs and forge rows in separate stores. */
const twoStores: [string, string][] = [
  ["Check the merge", "Load the pull request row and the branch, run the merge"],
  ["Write objects", "New commit and trees land in the repository directory"],
  ["Move the branch", "refs/heads/main now points at the merge commit"],
  ["Mark #12 merged", "UPDATE pulls SET state = 'merged' in the database"],
  ["Close issue #7", "The merge said “fixes #7”: a second row changes"],
  ["Notify", "Webhooks and emails go out"],
];
const oneRecord: [string, string][] = [
  ["Seal the request", "Canonical bytes, stable transaction identity"],
  ["Quarantine and validate", "Objects are checked before anything can see them"],
  ["Stage the record", "Ref move, #12 merged, #7 closed, evidence: one body"],
  ["Replace the head", "Conditional write from head 41 to head 42"],
  ["Rebuild views", "Tables, search and notifications follow the stream"],
];

const binds = ["Ref effects", "Object closure", "Forge events", "Policy evidence", "Retention", "Outbox"];
const derived = ["bare repositories", "packs", "multi-pack indexes", "bitmaps", "commit graphs", "issue and PR tables", "read models", "search indexes", "symbol graphs", "CI workspaces", "dashboards", "notification feeds", "caches"];

export const renderDecide = () =>
  chapterOpen(decide) +
  section({
    id: "fold",
    eyebrow: "Typed intents · one net effect",
    title: "Say what changes. *Get one effect.*",
    kicker:
      "A merge is a list of typed intents. `fgit-txn` evaluates them in order, reading its own writes, applies each statement’s mismatch policy, and folds the survivors into one net effect where every target appears once. Every intent ends up accounted for, and the result encodes to the same bytes on any server.",
    more: ["Intents and effects in the contract", blob("docs/NORMATIVE_PROTOCOL_CONTRACTS.md")],
    body: figure({
      name: "fold",
      engine: "fgit-txn",
      todo: "Pick a transaction. The evaluator folds it in your browser, using this repository’s commit ids.",
      room: [1180, 760, 640],
      note: "Each intent maps to exactly one surviving effect, an absorption, a statement error or the abort, and the net effect is target-disjoint, so map order never decides anything.",
      body: `<div class="fold-ctl">${seg(
        "scenario",
        "Transaction",
        [
          ["merge", "Merge PR #12"],
          ["ryow", "Read your own writes"],
          ["stale", "Stale base"],
          ["twice", "Merge #12 twice"],
        ],
        "merge",
      )}<div class="fold-policy" data-policy-wrap hidden><span class="micro">If the precondition fails</span>${seg(
        "policy",
        "Mismatch policy for statement 1",
        [
          ["noop", "No-op"],
          ["error", "Statement error"],
          ["abort", "Abort"],
        ],
        "error",
      )}</div></div>
<p class="fold-basis" data-basis></p>
<div class="fold-stage" data-stage><div class="fold-in"><p class="micro">Intents, in order</p><div data-intents></div></div><svg class="fold-wires" data-wires aria-hidden="true"></svg><div class="fold-out"><p class="micro">Net effect</p><div data-effects></div></div></div>
<div class="fold-sum" data-sum aria-live="polite"></div>`,
    }),
  }) +
  section({
    id: "crash",
    eyebrow: "Atomic forge state",
    title: "Pull the plug *mid-merge*.",
    kicker:
      "Pick the moment the server dies. On the left, a forge that keeps refs and pull requests in two stores. On the right, FrankenGit’s order: everything is staged first, and the head moves last.",
    more: ["The decision log", blob("docs/OBJECT_STORE_DECISION_LOG.md")],
    body:
      figure({
        name: "crash",
        todo: "Drag the cut to stop the server at any step, then compare what each forge shows afterwards.",
        kind: "example",
        source: ["model"],
        room: [760, 560, 520],
        note: "Bodies are written before the root that names them, so a crash can leave unreferenced bytes but never a half-visible merge.",
        body: `<div class="crash-ctl"><label class="cut-label" for="crash-cut">Server dies after step <output data-cut-out>3</output></label><input type="range" id="crash-cut" min="0" max="6" value="3" step="1" data-cut aria-describedby="crash-hint"><p class="hint" id="crash-hint">0 means before anything happens; 6 means after everything.</p></div>
<div class="crash-grid"><section class="crash-col two" aria-label="Two stores"><h4>Two stores <span>refs on disk, forge rows in a database</span></h4><ol class="steps">${twoStores.map(([t, d], i) => `<li data-step="${i + 1}"><b>${t}</b><span>${d}</span></li>`).join("")}</ol><div class="after" data-after="two"></div></section>
<section class="crash-col one" aria-label="One record"><h4>One record <span>FrankenGit</span></h4><ol class="steps">${oneRecord.map(([t, d], i) => `<li data-step="${i + 1}"${i === 3 ? ' class="pivot"' : ""}><b>${t}</b><span>${d}</span></li>`).join("")}</ol><div class="after" data-after="one"></div></section></div>`,
      }) +
      `<div class="binds reveal"><p class="micro">One <code>RepositoryCommitRecord</code> binds</p><ul>${binds.map((b) => `<li>${b}</li>`).join("")}</ul></div>`,
  }) +
  section({
    id: "race",
    eyebrow: "Compare and exchange",
    title: "Two writers, *one head*.",
    kicker:
      "Any server can prepare a change. Publishing takes one operation: replace the head only if it still carries the exact version token the change was prepared against. The loser keeps its sealed request, reads the new head, prepares on top of it and goes again. Nothing is merged by accident and nothing is lost.",
    more: ["The publication protocol", blob("docs/NORMATIVE_PROTOCOL_CONTRACTS.md")],
    body:
      figure({
        name: "race",
        engine: "fgit-authority",
        todo: "Watch two writers race for the same head in the authority store. Step through it, or run it again.",
        room: [1100, 760, 640],
        body: `<div class="race-ctl"><div class="acts"><button type="button" class="btn sm go" data-replay>Run the race</button><button type="button" class="btn sm" data-step>Step</button>${toggle("slow", "Slow motion")}</div><p class="race-now" data-now aria-live="polite"></p></div>
<div class="race-grid"><div class="seq" data-seq><div class="seq-head"><span class="lane a"><b>Writer A</b><small>push to main</small></span><span class="lane h"><b>Authority head</b><small>one record</small></span><span class="lane b"><b>Writer B</b><small>merge #12</small></span></div><ol class="seq-rows" data-rows></ol></div>
<aside class="race-side"><p class="micro">Head history</p><ol class="hchain" data-chain></ol><div class="big-nums" data-tally></div></aside></div>`,
      }) +
      `<div class="cas-op reveal"><p class="micro">The one strong operation</p><pre><code><span class="k">compare_exchange</span>(
  repository_head_key,
  exact_predecessor_version_token,
  canonical_new_head_bytes
)</code></pre><p>Any storage backend that passes the <code>AuthorityStore</code> conformance and fault suite can hold the head: ABA, ambiguous responses and version tokens included. The race above runs the suite’s reference store; the single-node profile runs the same contract on FrankenSQLite.</p></div>`,
  }) +
  section({
    id: "rebuild",
    eyebrow: "Canonical and derived",
    title: "Four things are true. *Everything else rebuilds.*",
    kicker:
      "Canonical state is small and immutable. Pull-request tables, search indexes, packs and dashboards are views of it: they can be dropped and computed again, and none of them can publish anything.",
    layout: "split",
    body: `<div class="panel reveal truth-panel"><div class="truth"><div class="truth-col canon"><p class="micro">Canonical, per repository</p><ol><li><b>Git objects and internal records</b><span>immutable, content-addressed</span></li><li><b>Transaction seals</b><span>one per request, with its prepared evidence</span></li><li><b>Decision batches</b><span>an immutable, ordered stream</span></li><li><b>The authority head</b><span>one small record, replaced by compare-and-exchange</span></li></ol></div>
<div class="truth-col derived"><p class="micro">Derived, rebuildable</p><ul class="chips">${derived.map((c) => `<li>${c}</li>`).join("")}</ul><p class="truth-note">Routing, gossip, database rows and caches are hints. None of them can say a change committed; only the head can.</p></div></div></div>`,
  }) +
  chapterClose;
