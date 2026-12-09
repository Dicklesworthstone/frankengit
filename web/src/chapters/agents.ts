import { mcp, recorded, scopes } from "../data";
import { blob, escape } from "../layout";
import { chapterClose, chapterOpen, embed, figure, panel, section, seg, terminal, type Chapter } from "../parts";

export const agents: Chapter = {
  id: "agents",
  number: "04",
  label: "Agents with their own keys",
  short: "Agents",
  icon: "agent",
  colour: "#a78bfa",
  title: "Give an agent *exactly* what it needs.",
  thesis:
    "An agent works through its own credential, sponsored by a person or a service, limited to the operations it names and set to expire. Its context arrives as a packet that records the revision it came from, the indexes it used and what it left out. Text inside the repository stays data: an instruction planted in a file cannot widen a credential, reveal a secret or approve its own change.",
  sections: [
    ["grant", "Build a credential"],
    ["context", "Context with a receipt"],
    ["mcp", "Tools that refuse by design"],
  ],
  blurb: "FrankenGit gives AI agents sponsored, expiring credentials scoped to named operations, and context packets that record their source and omissions.",
};

/** Ready-made roles for the credential builder. Each is a plausible least-privilege grant. */
const roles: [id: string, label: string, ops: string[]][] = [
  ["triage", "Issue triage", ["issues-read", "issues-write", "milestones-read", "outcomes-read"]],
  ["review", "Code reviewer", ["pulls-read", "pulls-diff-read", "pulls-feedback-read", "pulls-check-evidence-read", "source-read"]],
  ["author", "Task author", ["source-read", "source-history-read", "source-candidates", "source-branch-create", "source-publish", "outcomes-read"]],
  ["auditor", "Read-only auditor", ["source-read", "source-history-read", "source-verified-read", "issues-read", "pulls-read"]],
];
for (const [, , ops] of roles) for (const op of ops) if (!scopes.some((s) => s.name === op)) throw Error(`agents: role uses unknown scope ${op}`);

const packetFields: [string, string][] = [
  ["authority_receipt", "The authenticated head the read used: backend version token, repository sequence, roots and the time it was verified."],
  ["request", "Normalized terms and path prefixes, the sponsor, generation floors, lifetime and resource limits."],
  ["run", "A derived run ID and commitment, its expiry, and the only two operations it may perform: read canonical objects, read derived indexes."],
  ["retrieval_evidence", "Every index generation that contributed, which channels were complete, and what was left out and why."],
  ["context_packet", "Packet ID, request-intent commitment, retrieval profile and an evidence commitment over all of the above."],
  ["untrusted_sources", "The excerpt bytes themselves, with path, blob, byte offset and authorization labels. Labelled untrusted by construction."],
];

const areas = [...new Set(mcp.tools.map((t) => t.area))];
const refusing = mcp.tools.filter((t) => !t.active);
const mutating = mcp.tools.filter((t) => t.kind === "mutation");

export const renderAgents = () =>
  chapterOpen(agents) +
  section({
    id: "grant",
    eyebrow: "Sponsored credentials",
    title: "Build a *credential*.",
    kicker: `There are ${scopes.length} operations, and each must be granted by name. Write does not imply read, and unknown scopes are refused. The credential records its sponsor, its agent and its expiry, and each request it makes creates a bounded \`IntentRun\`: holding the token alone is not permission to publish.`,
    more: ["Sponsored agent credentials", blob("docs/SPONSORED_AGENT_CREDENTIALS.md")],
    body: figure({
      name: "grant",
      todo: "Start from a role or toggle operations one by one. The command updates to match.",
      kind: "example",
      source: ["docs", "code"],
      room: [980, 760, 640],
      note: `Operation names are read from the CLI’s own grant encoder, and their descriptions from the guide. The roles are suggestions, not presets the CLI ships. A publishing credential also needs a ref and path ceiling: \`source-publish\` and \`source-branch-create\` refuse without one.`,
      body: `<div class="grant-ctl">${seg(
        "role",
        "Role",
        [...roles.map(([id, label]) => [id, label] as [string, string]), ["none", "Clear"]],
        "review",
      )}<label class="expiry"><span>Expires after</span><select data-expiry><option value="3600">1 hour</option><option value="28800" selected>8 hours</option><option value="604800">7 days</option></select></label></div>
<div class="grant-grid"><ul class="ops" data-ops>${scopes
        .map(
          (s) =>
            `<li><button type="button" class="op" data-op="${s.name}" aria-pressed="false"><span class="op-name">${s.name}</span><span class="op-what">${escape(s.grants)}</span></button></li>`,
        )
        .join("")}</ul>
<div class="grant-out"><p class="micro">The grant</p><div class="grant-sum" data-sum aria-live="polite"></div><pre class="cmd"><code data-cmd></code></pre><button type="button" class="copy" data-copy-cmd>Copy command</button></div></div>${embed(
        "roles",
        Object.fromEntries(roles.map(([id, , ops]) => [id, ops])),
      )}`,
    }),
  }) +
  section({
    id: "context",
    eyebrow: "Context packets",
    title: "Context with *a receipt*.",
    kicker:
      "`fg agent context` reads real indexed source into a `ContextPacket`. It authenticates the current head first, binds every index generation and omission into the result, and refuses rather than answering from a stale or missing index. A bounded partial answer says what it left out and exits with status 3, so an agent can’t mistake “not found” for “not searched”.",
    more: ["The context command", blob("docs/AGENT_CONTEXT_COMMAND.md")],
    layout: "split",
    body:
      panel(
        `<p class="micro">What a packet carries</p><dl class="packet">${packetFields
          .map(([k, v]) => `<div><dt><code>${k}</code></dt><dd>${escape(v)}</dd></div>`)
          .join("")}</dl>`,
        "packet-panel",
      ) +
      terminal(recorded?.context ? "Recorded from the fg binary" : "From the command guide", [
        "# One bounded read; the index must already exist",
        "$ fg agent context /srv/frankengit/repository \\",
        "    TENANT_ID REPOSITORY_ID refs/heads/main \\",
        "    --trusted-local --sponsor SPONSOR_ID \\",
        "    --term cancellation --path crates/ \\",
        "    --max-files 8 --expires-after-secs 30",
        "# exit 0: complete · exit 3: partial, with omissions · exit 2: refused",
      ]),
  }) +
  section({
    id: "mcp",
    eyebrow: "Model Context Protocol",
    title: `${mcp.total} tools. *${refusing.length} of them refuse.*`,
    kicker: `\`fg mcp\` serves the forge to an agent over MCP. The registry the server is checked against lists ${mcp.total} tools: ${mcp.active} that work and ${refusing.length} that exist only to return a typed refusal, so an agent that asks for a shell or raw SQL gets a clear no. Every one of the ${mutating.length} tools that changes anything requires a durable idempotency key, and the tools that publish return a receipt naming the decision.`,
    more: ["The generated tool registry", blob("crates/fgit-schema/generated/mcp_tools.json")],
    body: figure({
      name: "mcp",
      todo: "Filter by what a tool does, or search for one.",
      kind: "registry",
      source: ["code"],
      note: "Read from `crates/fgit-schema/generated/mcp_tools.json` when this site was built. A tool listed here is in the registry; which ones a server exposes depends on the flags and credential it was started with.",
      body: `<div class="mcp-ctl">${seg(
        "kind",
        "Kind",
        [
          ["all", "All"],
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
        .join("")}</ul><p class="mcp-areas">${areas.map((a) => `<span>${a}</span>`).join("")}</p>
<div class="refusers">${refusing.map((t) => `<p><code>${t.name}</code> ${escape(t.description)}</p>`).join("")}</div>`,
    }),
  }) +
  chapterClose;
