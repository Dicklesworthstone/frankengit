/**
 * The engine itself: the crates compiled into this page's WebAssembly module, lighting up as the
 * figures call them, with what loading and running them has cost so far in this tab.
 */
import { call, engineBytes, loadMs, log, sample, toHex, type Logged } from "../client/engine";
import { recorded } from "../client/forge";
import { $, $$, busy, stamp } from "./lib";

/** The crates each op runs: the ones its engine module calls, and the ones doing the work underneath. */
const USES: Record<string, string[]> = {
  "objects.identify": ["fgit-git-object", "fgit-crypto", "fgit-types"],
  "pack.build": ["fgit-pack", "fgit-deflate", "fgit-git-object", "fgit-crypto"],
  "pack.read": ["fgit-pack", "fgit-deflate", "fgit-git-object", "fgit-crypto"],
  "wire.advert": ["fgit-wire"],
  "txn.fold": ["fgit-txn", "fgit-reference", "fgit-codec", "fgit-types"],
  "txn.seal": ["fgit-authority", "fgit-codec", "fgit-crypto", "fgit-types"],
  "authority.race": ["fgit-authority", "fgit-codec", "fgit-types"],
  "proof.verify": ["fgit-verified-read", "fgit-authority", "fgit-crypto", "fgit-codec", "fgit-types"],
  "graph.history": ["fgit-diff", "fgit-graph", "fgit-crypto", "fgit-types"],
  "agents.workspace": ["fgit-treefs", "fgit-git-object", "fgit-crypto", "fgit-types"],
  "agents.broker": ["fgit-agent", "fgit-resource", "fgit-types"],
};

export default function init(root: HTMLElement) {
  const tiles = new Map($$<HTMLElement>(root, "[data-crate]").map((t) => [t.dataset.crate!, t]));
  const counts = new Map<string, number>();
  const set = (k: string, v: string) => {
    const el = root.querySelector(`[data-stat="${k}"]`);
    if (el) el.textContent = v;
  };
  set("size", `${Math.round(engineBytes / 1000)} KB`);
  const light = (c: Logged) => {
    for (const name of USES[c.op] ?? []) {
      const tile = tiles.get(name);
      if (!tile) continue;
      counts.set(name, (counts.get(name) ?? 0) + 1);
      tile.querySelector("[data-count]")!.textContent = String(counts.get(name));
      tile.classList.add("used");
      tile.classList.remove("hit");
      void tile.offsetWidth;
      tile.classList.add("hit");
    }
    set("calls", String(log.length));
    set("ms", `${log.reduce((s, x) => s + x.ms, 0).toFixed(1)} ms`);
    if (loadMs()) set("load", `${Math.round(loadMs())} ms`);
    set("lit", `${[...tiles.keys()].filter((k) => counts.has(k)).length} of ${tiles.size}`);
  };
  for (const c of log) light(c);
  addEventListener("fg:call", (e) => light((e as CustomEvent<Logged>).detail));

  const go = $<HTMLButtonElement>(root, "[data-all]");
  go.addEventListener("click", async () => {
    busy(root, true);
    go.disabled = true;
    try {
      const repo = await sample("repo");
      const rec = await recorded();
      const parent = repo.commit.body.match(/^parent ([0-9a-f]{40})$/m)?.[1] ?? "0".repeat(40);
      const push = { key: "all-1", commands: [{ ref: "refs/heads/main", expect: parent, new: repo.commit.id }] };
      const hist = await sample("history");
      const steps: [string, Record<string, unknown>][] = [
        ["objects.identify", { kind: "commit", body: toHex(new TextEncoder().encode(repo.commit.body)) }],
        ["wire.advert", { bytes: rec.advert }],
        ["txn.fold", { refs: { "refs/heads/main": parent }, statements: [{ policy: "abort", intents: [{ op: "update", ref: "refs/heads/main", expect: parent, new: repo.commit.id }] }] }],
        ["txn.seal", { attempts: [push, push] }],
        ["authority.race", {}],
        ["proof.verify", { envelope: rec.present, head: rec.head, object: rec.commit, format: "sha1" }],
        ["graph.history", { parents: hist.parents.slice(0, 400).map((p: number[]) => p.filter((x) => x < 400)), left: 1, right: 9 }],
        ["agents.workspace", { trees: [{ body: repo.tree.body }, { body: repo.docs.body }], root: repo.tree.id, read: repo.names, write: ["docs/agents"], edits: [{ path: "docs/agents/note.md", text: "hi\n" }] }],
        ["agents.broker", { run: ["read"], capability: ["read"], budget: 10, requests: [{ op: "read", cost: 1 }] }],
      ];
      const pack = await call("pack.build", { format: "sha1", objects: [{ kind: "blob", body: toHex(new TextEncoder().encode("hello\n")), path: "a" }] });
      if (pack.pack) steps.push(["pack.read", { pack: pack.pack, format: "sha1", verify: true }]);
      const replies = [pack];
      for (const [op, req] of steps) replies.push(await call(op, req));
      // ok:false is an op or the engine failing; a refusal is still ok:true.
      const failed = replies.find((r) => !r.ok);
      if (failed) throw Error(failed.error ?? "an op failed");
      stamp(root, { ms: replies.reduce((s, r) => s + r.ms, 0) }, `${replies.length} calls`);
    } catch (error) {
      set("calls", `failed: ${String((error as Error).message ?? error)}`);
    } finally {
      busy(root, false);
      go.disabled = false;
    }
  });
}
