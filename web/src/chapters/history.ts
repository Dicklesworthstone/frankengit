import { revision } from "../data";
import { blob } from "../layout";
import { chapterClose, chapterOpen, figure, grouped, section, type Chapter } from "../parts";
import { measured } from "../samples";

export const history: Chapter = {
  id: "history",
  number: "04",
  label: "History, computed",
  short: "History",
  icon: "branch",
  colour: "#2dd4bf",
  title: "Ask the graph, *get a receipt*.",
  thesis:
    "Merge bases, ordering, reachability and blast radius come from one immutable graph generation. Every algorithm is deterministic, breaks ties by a named policy, and returns a witness of its own work: what ran, what it cost, and a digest of the path it took. Two servers that agree on the history agree on every answer, byte for byte.",
  sections: [["graph", "This repository’s history"]],
  blurb: "FrankenGit answers history questions with deterministic graph algorithms that return witnesses of their own work.",
};

export const renderHistory = () =>
  chapterOpen(history) +
  section({
    id: "graph",
    eyebrow: "Commit graph",
    title: `${grouped(measured.commits)} commits, *indexed in your browser*.`,
    kicker: `Every commit reachable from the revision this site was built from goes into fgit-diff’s ancestry index and fgit-graph’s engine, here in the page. Pick two commits and ask for their merge base. The index answers with the work it did, and the graph engine signs its answers with witnesses.`,
    more: ["Graph intelligence architecture", blob("docs/GRAPH_INTELLIGENCE_ARCHITECTURE.md")],
    body: figure({
      name: "history",
      engine: "fgit-diff + fgit-graph",
      todo: "Pick a pair, or click any two commits. Drag along the strip to travel through time.",
      room: [2030, 1810, 1130],
      note: `Arcs are merges: each spans the generations a side branch was away. Generation numbers, the longest chain, the merge bases and every count are the engine’s output for this run; nothing on the canvas is precomputed.`,
      body: `<div class="hx">
<div class="big-nums hx-nums"><div><b>${grouped(measured.commits)}</b><span>commits since ${revision.first}</span></div><div><b>${grouped(measured.merges)}</b><span>merges, each an arc below</span></div><div class="hot"><b data-n="gen">…</b><span>generations on the longest chain</span></div><div class="good"><b data-n="ms">…</b><span>to index all of it and answer, in this tab</span></div></div>
<div class="hx-over"><canvas data-over role="img" aria-label="The repository’s whole history as a strip: generation numbers left to right, merges as arcs, with markers for commits A and B and their merge bases. Drag to move the detail view."></canvas></div>
<div class="hx-ctl"><div class="seg" role="group" aria-label="Commit pairs"><button type="button" data-preset="latest" aria-pressed="true">The latest merge</button><button type="button" data-preset="branch">The longest side branch</button><button type="button" data-preset="ends">Newest vs. first</button></div>
<div class="hx-slots" role="group" aria-label="The two commits; pick a slot, then click a commit"><button type="button" class="hx-slot a" data-slot="a" aria-pressed="true"><i>A</i><span><code data-id></code><small data-meta></small></span></button><button type="button" class="hx-slot b" data-slot="b" aria-pressed="false"><i>B</i><span><code data-id></code><small data-meta></small></span></button></div></div>
<div class="hx-detail"><canvas data-detail role="img" aria-label="Commits around A and B on their lanes: the longest chain in teal, side branches above and below. Click a commit to choose it."></canvas><div class="hx-tip" data-tip hidden></div><div class="hx-pan"><button type="button" class="btn sm ghost" data-pan="-1" aria-label="Earlier commits">← Earlier</button><button type="button" class="btn sm ghost" data-pan="1" aria-label="Later commits">Later →</button></div></div>
<div class="hx-answer" data-answer aria-live="polite"></div>
<div class="hx-receipts" data-receipts></div>
</div>`,
    }),
  }) +
  chapterClose;
