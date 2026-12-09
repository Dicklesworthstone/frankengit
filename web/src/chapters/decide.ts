import { blob } from "../layout";
import { chapterClose, chapterOpen, figure, panel, section, seg, toggle, type Chapter } from "../parts";

export const decide: Chapter = {
  id: "decide",
  number: "01",
  label: "One write decides",
  short: "Decisions",
  icon: "head",
  colour: "#ff8a3d",
  title: "Branches and pull requests change *together*.",
  thesis:
    "In most forges, Git refs live in repository directories and pull requests live in a database, and the two are reconciled after the fact. FrankenGit keeps one record. A merge writes the branch move, the pull request’s new state, the issue it closes and the evidence behind them into a single `RepositoryCommitRecord`, which becomes visible when one conditional write replaces the repository head.",
  sections: [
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

export const renderDecide = () =>
  chapterOpen(decide) +
  section({
    id: "crash",
    eyebrow: "Atomic forge state",
    title: "Pull the plug *mid-merge*.",
    kicker:
      "Pick the moment the server dies. On the left, a forge that keeps refs and pull requests in two stores. On the right, the order FrankenGit follows: everything is staged first, and the head moves last.",
    more: ["The decision log", blob("docs/OBJECT_STORE_DECISION_LOG.md")],
    body:
      figure({
        name: "crash",
        todo: "Drag the cut to stop the server at any step, then compare what each forge shows afterwards.",
        kind: "example",
        source: ["model"],
        room: [760, 560, 520],
        note:
          "The left-hand steps are a typical two-store design, not any one product. The right-hand steps follow the publication order in the normative contract: bodies are written before the root that names them, so a crash can leave unreferenced bytes but never a half-visible merge.",
        body: `<div class="crash-ctl"><label class="cut-label" for="crash-cut">Server dies after step <output data-cut-out>3</output></label><input type="range" id="crash-cut" min="0" max="6" value="3" step="1" data-cut aria-describedby="crash-hint"><p class="hint" id="crash-hint">0 means before anything happens; 6 means after everything.</p></div>
<div class="crash-grid"><section class="crash-col two" aria-label="Two stores"><h4>Two stores <span>refs on disk, forge rows in a database</span></h4><ol class="steps">${twoStores.map(([t, d], i) => `<li data-step="${i + 1}"><b>${t}</b><span>${d}</span></li>`).join("")}</ol><div class="after" data-after="two"></div></section>
<section class="crash-col one" aria-label="One record"><h4>One record <span>FrankenGit</span></h4><ol class="steps">${oneRecord.map(([t, d], i) => `<li data-step="${i + 1}"${i === 3 ? ' class="pivot"' : ""}><b>${t}</b><span>${d}</span></li>`).join("")}</ol><div class="after" data-after="one"></div></section></div>`,
      }) +
      panel(
        `<p class="micro">One <code>RepositoryCommitRecord</code> binds</p><ul class="binds"><li><b>Ref effects</b><span>exact old and new targets, and the authenticated ref root they produce</span></li><li><b>Object closure</b><span>exactly the Git objects admitted from quarantine</span></li><li><b>Forge events</b><span>the pull request, issue, review and check changes, and the forge root they produce</span></li><li><b>Policy</b><span>the protection inputs, the decision and its evidence</span></li><li><b>Retention and outbox</b><span>what must be kept, and what must be delivered</span></li></ul>`,
        "binds-panel",
      ),
  }) +
  section({
    id: "race",
    eyebrow: "Compare and exchange",
    title: "Two writers, *one head*.",
    kicker:
      "Any server can prepare a change. Publishing it takes one operation: replace the head only if it is still the exact version the change was prepared against. The loser of a race keeps its sealed request and its prepared work, checks whether the winner touched anything it depends on, and tries again against the new head.",
    more: ["The publication protocol", blob("docs/NORMATIVE_PROTOCOL_CONTRACTS.md")],
    body:
      figure({
        name: "race",
        todo: "Choose what the two pushes touch, then race them. Watch which one has to revalidate.",
        kind: "model",
        source: ["model"],
        room: [700, 560, 520],
        note:
          "Different ref names do not prove two changes are independent: branch protection, merge queues, quotas and retention can overlap even when the ref strings don’t (`NEG-003`). Decisions are published in microbatches; a 1,024-ref push in the November campaign landed as sixteen 64-decision publications.",
        body: `<div class="race-ctl">${seg("touch", "What the second push touches", [["other", "Another branch"], ["same", "The same branch"], ["guarded", "A branch under the same protection rule"]], "other")}<button type="button" class="btn sm go" data-race>Race</button>${toggle("slow", "Slow motion")}</div>
<div class="race-grid"><div class="race-stage"><svg class="race-svg" viewBox="0 0 640 300" role="img" aria-label="Two writers race to replace the repository head"><g data-layer></g></svg></div>
<ol class="race-log" aria-live="polite" data-log></ol></div>`,
      }) +
      `<div class="cas-op reveal"><p class="micro">The one strong operation</p><pre><code><span class="k">compare_exchange</span>(
  repository_head_key,
  exact_predecessor_version_token,
  canonical_new_head_bytes
)</code></pre><p>A storage backend is not trusted because it says it is S3-compatible. It has to pass the <code>AuthorityStore</code> conformance and fault suite, including ABA, ambiguous responses and version tokens. The single-node profile implements it on FrankenSQLite.</p></div>`,
  }) +
  section({
    id: "rebuild",
    eyebrow: "Canonical and derived",
    title: "Four things are true. *Everything else rebuilds.*",
    kicker:
      "Canonical state is small and immutable. Pull-request tables, search indexes, packs and dashboards are views of it: they can be dropped and computed again, and none of them can publish anything.",
    layout: "split",
    body: panel(
      `<div class="truth"><div class="truth-col canon"><p class="micro">Canonical, per repository</p><ol><li><b>Git objects and internal records</b><span>immutable, content-addressed</span></li><li><b>Transaction seals</b><span>one per request, with its prepared evidence</span></li><li><b>Decision batches</b><span>an immutable, ordered stream</span></li><li><b>The authority head</b><span>one small record, replaced by compare-and-exchange</span></li></ol></div>
<div class="truth-col derived"><p class="micro">Derived, rebuildable</p><ul class="chips">${["bare repositories", "packs", "multi-pack indexes", "bitmaps", "commit graphs", "issue and PR tables", "read models", "search indexes", "symbol graphs", "CI workspaces", "dashboards", "counters", "notification feeds", "caches"].map((c) => `<li>${c}</li>`).join("")}</ul><p class="truth-note">Routing, gossip, local database rows and caches are hints. None of them is evidence that a change committed.</p></div></div>`,
      "truth-panel",
    ),
  }) +
  chapterClose;
