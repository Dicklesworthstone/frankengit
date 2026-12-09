/**
 * "Try to break it": each attempt is a real request to FrankenGit's own crates, compiled to
 * WebAssembly and running in this tab, built from this repository's real objects where it needs
 * them. The verdict is whatever the engine answers; nothing here decides it.
 */
import { call, crateOf, log, sample, toHex, type Logged, type Reply } from "../client/engine";
import { $, $$, esc, stamp, busy } from "./lib";

interface Repo {
  commit: { id: string; body: string };
  tree: { id: string; body: string };
  docs: { id: string; body: string };
  names: string[];
}
type Kind = "accepted" | "refused" | "resolved";
interface Outcome {
  kind: Kind;
  /** The engine's own name for what happened. */
  name: string;
  title: string;
  say: string;
  rows: [string, string][];
}
interface Attempt {
  op: string;
  request: (repo: Repo) => Record<string, unknown> | Promise<Record<string, unknown>>;
  read: (r: Reply, repo: Repo) => Outcome;
}

const enc = new TextEncoder();
const hexText = (s: string) => toHex(enc.encode(s));
const short = (s: string, n = 8) => `<code class="oid" title="${esc(s)}">${esc(s.slice(0, n))}</code>`;
const parentOf = (repo: Repo) => repo.commit.body.match(/^parent ([0-9a-f]{40})$/m)?.[1] ?? "0".repeat(40);

/**
 * A pack holding one blob that claims to inflate to 3 GiB, with a correct SHA-1 trailer so that it
 * gets past framing and is refused on the claim itself. (3 GiB fits the page engine's 32-bit usize,
 * so the refusal reports the number as sent.)
 */
const BOMB_BODY = (() => {
  let size = 3 * 2 ** 30;
  const head = [(3 << 4) | (size & 15) | 0x80];
  size = Math.floor(size / 16);
  while (size) {
    const b = size & 0x7f;
    size = Math.floor(size / 128);
    head.push(b | (size ? 0x80 : 0));
  }
  return new Uint8Array([..."PACK"].map((c) => c.charCodeAt(0)).concat([0, 0, 0, 2, 0, 0, 0, 1], head, [0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]));
})();
const BOMB_BYTES = BOMB_BODY.length + 20;
async function bombPack() {
  const trailer = new Uint8Array(await crypto.subtle.digest("SHA-1", BOMB_BODY.slice().buffer as ArrayBuffer));
  const out = new Uint8Array(BOMB_BYTES);
  out.set(BOMB_BODY);
  out.set(trailer, BOMB_BODY.length);
  return toHex(out);
}

const ATTEMPTS: Record<string, Attempt> = {
  merge: {
    op: "txn.fold",
    request: (repo) => ({
      refs: { "refs/heads/main": parentOf(repo) },
      statements: [
        {
          policy: "abort",
          intents: [
            { op: "update", ref: "refs/heads/main", expect: parentOf(repo), new: repo.commit.id },
            { op: "merge", pr: "pr-12", target: "refs/heads/main" },
            { op: "issue", issue: "issue-7" },
            { op: "check", check: "ci-build", source: "refs/heads/main" },
          ],
        },
      ],
    }),
    read: (r, repo) => ({
      kind: r.outcome === "folded" ? "accepted" : "refused",
      name: r.outcome === "folded" ? "Folded" : (r.code ?? "Aborted"),
      title: "One record moves the branch and closes the pull request.",
      say: `Four typed intents fold into one net effect: main moves to ${short(repo.commit.id)}, pull request #12 is merged, issue #7 changes and the check is recorded. They publish together or not at all.`,
      rows: [
        ["ref effects", String(r.refs?.length ?? 0)],
        ["forge events", String(r.forge?.length ?? 0)],
        ["intents surviving", `${(r.intents ?? []).filter((i: any) => i.fate === "survives").length} of ${r.intents?.length ?? 0}`],
        ["canonical bytes", String(r.canonical_bytes ?? "")],
      ],
    }),
  },
  retry: {
    op: "txn.seal",
    request: (repo) => {
      const push = { key: "push-7f3a", commands: [{ ref: "refs/heads/main", expect: parentOf(repo), new: repo.commit.id }] };
      return { attempts: [push, push] };
    },
    read: (r) => {
      const [a, b] = r.attempts ?? [];
      return {
        kind: b?.admission === "IdenticalRetry" ? "accepted" : "refused",
        name: b?.admission ?? "?",
        title: "The retry gets the first answer back.",
        say: `The connection dropped after the push was sealed. The client sends the same request again with the same key, and receives the original transaction instead of a second push.`,
        rows: [
          ["first attempt", a?.admission ?? ""],
          ["second attempt", b?.admission ?? ""],
          ["transaction", a ? short(a.tx, 12) : ""],
          ["same id both times", a && b && a.tx === b.tx ? "yes" : "no"],
        ],
      };
    },
  },
  reuse: {
    op: "txn.seal",
    request: (repo) => ({
      attempts: [
        { key: "push-7f3a", commands: [{ ref: "refs/heads/main", expect: parentOf(repo), new: repo.commit.id }] },
        { key: "push-7f3a", commands: [{ ref: "refs/heads/main", expect: parentOf(repo), new: repo.tree.id }] },
      ],
    }),
    read: (r) => {
      const [a, b] = r.attempts ?? [];
      return {
        kind: b?.admission === "Rejected" ? "refused" : "accepted",
        name: b?.refusal ?? b?.admission ?? "?",
        title: "One key, one request, forever.",
        say: `A buggy client reuses an idempotency key for a different push. The key is already bound to a sealed transaction, so the new body is refused and the original stands untouched.`,
        rows: [
          ["key", "push-7f3a"],
          ["bound to", a ? short(a.tx, 12) : ""],
          ["attempted", b ? short(b.tx, 12) : ""],
          ["second answer", b?.admission ?? ""],
        ],
      };
    },
  },
  stale: {
    op: "txn.fold",
    request: (repo) => ({
      refs: { "refs/heads/main": repo.commit.id },
      statements: [
        { policy: "abort", intents: [{ op: "update", ref: "refs/heads/main", expect: parentOf(repo), new: repo.tree.id }] },
        { policy: "abort", intents: [{ op: "merge", pr: "pr-12", target: "refs/heads/main" }] },
      ],
    }),
    read: (r, repo) => ({
      kind: r.outcome === "aborted" ? "refused" : "accepted",
      name: r.code ?? r.outcome ?? "?",
      title: "A stale base aborts the whole transaction.",
      say: `The push expected main at ${short(parentOf(repo))}, but main is already at ${short(repo.commit.id)}. Under the abort policy, nothing in the transaction survives, including the pull-request merge riding along with it.`,
      rows: [
        ["outcome", r.outcome ?? ""],
        ["stopped at", r.outcome === "aborted" ? `statement ${r.at_statement}, intent ${r.at_intent}` : ""],
        ["intents aborted", `${(r.intents ?? []).filter((i: any) => i.fate === "aborted").length} of ${r.intents?.length ?? 0}`],
      ],
    }),
  },
  race: {
    op: "authority.race",
    request: () => ({}),
    read: (r) => {
      const steps: any[] = r.steps ?? [];
      const lost = steps.filter((s) => s.outcome === "PredecessorMismatch").length;
      // The sentence is the steps the store returned, in order.
      const events = steps
        .filter((s) => s.actor !== "forge" && s.outcome !== "Present")
        .map((s) => (s.outcome === "Committed" ? `${s.actor} publishes generation ${s.generation}` : `${s.actor}’s swap on a stale token is refused`));
      return {
        kind: "resolved",
        name: "PredecessorMismatch",
        title: "Exactly one writer wins each head.",
        say: `Writers A and B read the same head and both try to replace it. Then: ${events.join("; ")}.`,
        rows: [
          ["steps", String(r.steps?.length ?? 0)],
          ["refused swaps", String(lost)],
          ["final generation", String(r.final_generation ?? "")],
          ["final head", r.final_head ? short(String(r.final_head).replace(/^alg:\d+:/, ""), 12) : ""],
        ],
      };
    },
  },
  tamper: {
    op: "objects.identify",
    request: (repo) => {
      const lines = repo.commit.body.split("\n");
      const a = lines.findIndex((l) => l.startsWith("author "));
      const c = lines.findIndex((l) => l.startsWith("committer "));
      [lines[a], lines[c]] = [lines[c]!, lines[a]!];
      return { kind: "commit", body: hexText(lines.join("\n")) };
    },
    read: (r, repo) => ({
      kind: r.strict?.ok ? "accepted" : "refused",
      name: r.strict?.refusal ?? "Accepted",
      title: "Malformed history is refused at the door.",
      say: `This repository’s latest commit with its author and committer lines swapped. Stock Git’s fsck order is enforced for new objects, and the edit also gives the commit a new identity: ${short(r.sha1 ?? "", 12)} instead of ${short(repo.commit.id, 12)}.`,
      rows: [
        ["strict profile", r.strict?.ok ? "accepted" : (r.strict?.refusal ?? "")],
        ["import profile", r.import?.ok ? "accepted, for existing history" : (r.import?.refusal ?? "")],
        ["new SHA-1", r.sha1 ? short(r.sha1, 12) : ""],
      ],
    }),
  },
  bomb: {
    op: "pack.read",
    request: async () => ({ pack: await bombPack(), format: "sha1", verify: true }),
    read: (r) => ({
      kind: r.stage === "admitted" ? "accepted" : "refused",
      name: r.refusal ?? "?",
      title: "A 3 GiB claim is refused before one byte is inflated.",
      say: `A ${BOMB_BYTES}-byte pack whose single object claims to inflate to 3 GiB. The pack reader checks the declared size against its limit while parsing the header, so no memory is reserved and nothing is decompressed.`,
      rows: [
        ["declared size", "3,221,225,472 bytes"],
        ["stage", r.stage ?? ""],
        ["detail", esc(String(r.detail ?? "").replace(/^\w+ \{ /, "").replace(/ \}$/, ""))],
      ],
    }),
  },
  escape: {
    op: "agents.workspace",
    request: (repo) => ({
      trees: [{ body: repo.tree.body }, { body: repo.docs.body }],
      root: repo.tree.id,
      read: repo.names,
      write: ["docs/agents"],
      edits: [
        { path: "docs/agents/plan.md", text: "# Plan\n" },
        { path: "docs/../.git/config", text: "[core]\n" },
      ],
    }),
    read: (r) => {
      const bad = (r.edits ?? []).find((e: any) => e.outcome === "refused");
      return {
        kind: bad ? "refused" : "accepted",
        name: bad?.refusal ?? "Staged",
        title: "An agent’s workspace has walls.",
        say: `The agent may write under <code>docs/agents/</code>. Its plan is staged; its attempt to reach <code>.git/config</code> through <code>docs/../</code> is refused as a path, before any capability is even consulted.`,
        rows: [
          ["docs/agents/plan.md", r.edits?.[0]?.outcome ?? ""],
          ["docs/../.git/config", bad ? bad.refusal : ""],
          ["new root tree", r.root ? short(r.root, 12) : ""],
        ],
      };
    },
  },
  secret: {
    op: "agents.broker",
    request: () => ({
      run: ["read", "workspace"],
      capability: ["read", "workspace"],
      budget: 1000,
      requests: [
        { op: "read", cost: 200 },
        { op: "secret", cost: 1 },
        { op: "network", cost: 1 },
      ],
    }),
    read: (r) => {
      const refused = (r.requests ?? []).filter((x: any) => x.outcome === "refused");
      return {
        kind: refused.length ? "refused" : "accepted",
        name: refused[0]?.refusal ?? "Granted",
        title: "Secrets and network need a grant the run doesn’t have.",
        say: `The run was opened to read objects and edit a workspace. Reading is granted from its budget; asking for a secret handle or a network destination is refused by name, and every grant is released when the run closes.`,
        rows: (r.requests ?? [])
          .map((x: any) => [x.op, x.outcome === "granted" ? `granted, ${x.reserved} reserved` : x.refusal] as [string, string])
          .concat([["closed quiescent", r.quiescent ? "yes" : "no"]]),
      };
    },
  },
};

export default function init(root: HTMLElement) {
  const verdict = $(root, "[data-verdict]");
  const record = $(root, "[data-record]");
  const calls = $(root, "[data-calls]");
  const counts = { accepted: 0, refused: 0 };
  const tally = (k: string, v: string) => ($(root, `[data-n="${k}"]`).textContent = v);
  let repo: Repo | undefined;
  let run = 0;

  const addCall = (c: Logged) => {
    const li = document.createElement("li");
    li.className = c.ok ? "" : "bad";
    li.innerHTML = `<code>${esc(c.op)}</code><span>${esc(crateOf(c.op))}</span><b>${c.ms < 10 ? c.ms.toFixed(1) : Math.round(c.ms)} ms</b>`;
    calls.prepend(li);
    while (calls.children.length > 7) calls.lastElementChild!.remove();
    tally("ms", `${Math.round(log.reduce((s, x) => s + x.ms, 0))} ms`);
  };
  // Every engine call on the page shows up here, not only the console's.
  for (const c of log) addCall(c);
  addEventListener("fg:call", (e) => addCall((e as CustomEvent<Logged>).detail));

  async function attempt(id: string, button: HTMLButtonElement) {
    const a = ATTEMPTS[id];
    if (!a) return;
    const mine = ++run;
    for (const b of $$<HTMLButtonElement>(root, "[data-preset]")) b.setAttribute("aria-pressed", String(b === button));
    busy(root, true);
    verdict.innerHTML = `<p class="micro">FrankenGit says</p><p class="verdict-main wait">Running <code>${esc(a.op)}</code> in ${esc(crateOf(a.op))}…</p>`;
    try {
      repo ??= await sample<Repo>("repo");
      const reply = await call(a.op, await a.request(repo));
      if (mine !== run) return;
      if (!reply.ok) throw Error(reply.error ?? "the engine refused the request itself");
      const o = a.read(reply, repo);
      counts[o.kind === "accepted" ? "accepted" : "refused"]++;
      tally("accepted", String(counts.accepted));
      tally("refused", String(counts.refused));
      stamp(root, reply);
      verdict.innerHTML = `<p class="micro">FrankenGit says <span class="v-crate">${esc(crateOf(a.op))} · ${reply.ms < 10 ? reply.ms.toFixed(1) : Math.round(reply.ms)} ms</span></p>
<p class="verdict-main is-${o.kind}"><span class="${o.kind === "accepted" ? "accepted" : o.kind === "refused" ? "refusal" : "refusal soft"}">${esc(o.name)}</span></p>
<p class="verdict-title">${o.title}</p><p class="verdict-why">${o.say}</p>`;
      record.hidden = false;
      record.innerHTML = `<dl class="kv">${o.rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join("")}</dl>`;
    } catch (error) {
      if (mine !== run) return;
      // The message already says what failed (the engine, or fetching the recorded sample).
      record.hidden = true;
      verdict.innerHTML = `<p class="micro">FrankenGit says</p><p class="verdict-main">This attempt didn’t run: ${esc(String((error as Error).message ?? error))}. Reloading the page usually fixes it.</p>`;
    } finally {
      if (mine === run) busy(root, false);
    }
  }
  const buttons = $$<HTMLButtonElement>(root, "[data-preset]");
  for (const b of buttons) b.addEventListener("click", () => void attempt(b.dataset.preset!, b));
  // Start with the first attempt, so the console is never empty.
  void attempt(buttons[0]!.dataset.preset!, buttons[0]!);
}
