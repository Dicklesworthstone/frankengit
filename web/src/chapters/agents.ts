import { mcp } from "../data";
import { blob, escape } from "../layout";
import { chapterClose, chapterOpen, figure, section, seg, type Chapter } from "../parts";
import { samples } from "../samples";

export const agents: Chapter = {
  id: "agents",
  number: "05",
  label: "Agents, fenced in",
  short: "Agents",
  icon: "agent",
  colour: "#a78bfa",
  title: "Give an agent *exactly* what it needs.",
  thesis:
    "An agent edits a copy-on-write workspace over one exact revision, and every side effect it wants goes through a broker that checks two ceilings: what its task declared, and what its credential allows. Repository text stays data, so a planted instruction can’t widen a path, a credential or a budget. A workspace can only propose: its export is a set of objects and a root tree, with no way to move a branch.",
  sections: [
    ["workspace", "A workspace with walls"],
    ["broker", "Every side effect asks first"],
    ["mcp", "Tools that refuse by design"],
  ],
  blurb: "FrankenGit gives AI agents copy-on-write workspaces with path-checked writes and a broker that admits each side effect against the task and the credential.",
};

const refusing = mcp.tools.filter((t) => !t.active);
/** The top-level entries of the root tree the workspace figure starts from. */
const entries = (JSON.parse(samples.repo!.data as string) as { names: string[] }).names.length;
const mutating = mcp.tools.filter((t) => t.kind === "mutation");
/** Whether every tool that changes anything names its decision in a receipt; the copy says so only when true. */
const receipted = mutating.every((t) => t.receipt !== "none");

/** Paths a reader can throw at the workspace in one tap. \0 stands for a NUL byte. */
const tries = [".GIT/config", "/etc/passwd", "docs/agents/../../SECURITY.md", "docs/agents/a//b.md", "docs/agents/x\\0.md"];

export const renderAgents = () =>
  chapterOpen(agents) +
  section({
    id: "workspace",
    eyebrow: "TreeFS workspaces",
    title: "A workspace *with walls*.",
    kicker:
      "This is the repository’s real root tree at the revision this site was built from. The workspace may read all of it and write only under `docs/agents/`. fgit-treefs checks each path before anything is staged, then exports the overlay to exact Git objects: only the files that changed, and the trees above them, are new.",
    more: ["Git TreeFS", blob("docs/GIT_TREE_FS.md")],
    body: figure({
      name: "workspace",
      engine: "fgit-treefs",
      todo: "Add a file, remove an edit, or try to slip out. The proposed tree updates on every change.",
      room: [2130, 1480, 870],
      note: "Every refusal name is the engine’s own. The blob id marked “= git hash-object” was also computed by your browser’s SHA-1 over Git’s blob framing, so you can check it without trusting either side.",
      body: `<div class="ws">
<div class="ws-cap"><div><p class="micro">May read</p><p><b>The whole tree</b> <small>${entries} entries</small></p></div><div><p class="micro">May write</p><p><code>docs/agents/</code> <small>and nothing else</small></p></div><div class="ws-roots" data-roots></div></div>
<div class="ws-grid">
<div class="ws-left"><p class="micro">What the agent tries</p><ol class="ws-edits" data-edits aria-live="polite"></ol>
<form class="ws-form" data-form autocomplete="off"><div class="ws-fields"><label><span class="micro">Path</span><input type="text" data-path value="docs/agents/notes.md" spellcheck="false"></label><label><span class="micro">Contents</span><textarea data-text rows="2" spellcheck="false">Benchmarks to rerun after the split.</textarea></label></div>
<div class="acts"><button type="submit" class="btn sm go">Stage this edit</button><button type="button" class="btn sm ghost" data-reset>Start over</button></div>
<div class="ws-tries"><span class="micro">Or try</span>${tries.map((p) => `<button type="button" class="ws-try" data-try="${escape(p)}"><code>${escape(p)}</code></button>`).join("")}</div></form></div>
<div class="ws-right"><div class="big-nums ws-nums" data-nums></div><p class="micro">The proposed root tree</p><ul class="ws-tree" data-tree></ul><p class="micro">New objects, and nothing else</p><ol class="ws-objs" data-objs></ol></div>
</div></div>`,
    }),
  }) +
  section({
    id: "broker",
    eyebrow: "Effect broker",
    title: "Every side effect *asks first*.",
    kicker:
      "An agent never acts on its own authority. Each effect is a request to the broker, checked against the intent run (what this task declared it would do) and the credential (what its holder may do), and charged to a budget. A grant is a reservation; closing the broker releases whatever went unused, so nothing outlives the task.",
    more: ["Effect authorization", blob("docs/AGENT_CONTROL_PLANE_EFFECT_AUTHORIZATION.md")],
    body: figure({
      name: "broker",
      engine: "fgit-agent",
      todo: "Switch operations on and off for the run and the credential, change the budget, queue requests.",
      room: [1730, 1280, 820],
      body: `<div class="bk">
<div class="bk-left"><div class="bk-matrix" data-matrix role="group" aria-label="Which operations the run and the credential allow"><div class="bk-row bk-head"><span class="micro">Operation</span><span class="micro">Run</span><span class="micro">Credential</span></div></div>
<label class="bk-budget" data-range="budget"><span class="micro">Budget</span><input type="range" min="100" max="2000" step="50" value="1000" aria-label="Budget, in bytes"><output></output></label></div>
<div class="bk-right"><div class="big-nums bk-sum" data-sum></div><div class="bk-bar" data-bar></div><p class="micro">Requests, in order</p><ol class="bk-reqs" data-requests aria-live="polite"></ol>
<div class="bk-adds"><div class="bk-addrow" data-adds></div><button type="button" class="btn sm ghost" data-reset>Start over</button></div><p class="bk-close" data-close></p></div>
</div>`,
    }),
  }) +
  section({
    id: "mcp",
    eyebrow: "Model Context Protocol",
    title: `${mcp.total} tools. *${refusing.length} of them refuse.*`,
    kicker: `\`fg mcp\` serves the forge to agents over MCP: ${mcp.active} working tools, and ${refusing.length} that exist only to say no by name, so an agent that asks for a shell or raw SQL gets a typed refusal instead of a workaround. All ${mutating.length} tools that change anything require a durable idempotency key${receipted ? " and return a receipt naming the decision" : ""}.`,
    more: ["The generated tool registry", blob("crates/fgit-schema/generated/mcp_tools.json")],
    body: figure({
      name: "mcp",
      todo: "Filter by what a tool does, or search for one.",
      kind: "registry",
      source: ["code"],
      note: "Read from `crates/fgit-schema/generated/mcp_tools.json` when this site was built.",
      body: `<div class="mcp-ctl">${seg(
        "kind",
        "Kind",
        [
          ["all", `All ${mcp.total}`],
          ["read_only", "Reads"],
          ["mutation", "Changes"],
          ["refuse", "Refuses"],
        ],
        "all",
      )}<label class="sr" for="mcp-q">Search tools</label><input id="mcp-q" type="search" placeholder="Search ${mcp.total} tools" autocomplete="off" spellcheck="false" data-q></div>
<ul class="mcp-tools" data-tools>${mcp.tools
        .map(
          (t) =>
            `<li data-kind="${t.active ? t.kind : "refuse"}" data-area="${t.area}" title="${escape(t.description)}"><code>${t.name}</code>${t.active ? (t.kind === "mutation" ? '<span class="k m">change</span>' : t.kind === "recovery" ? '<span class="k r">recovery</span>' : '<span class="k">read</span>') : '<span class="k x">refuses</span>'}</li>`,
        )
        .join("")}</ul>
<div class="refusers">${refusing.map((t) => `<p><code>${t.name}</code> ${escape(t.description)}</p>`).join("")}</div>`,
    }),
  }) +
  chapterClose;
