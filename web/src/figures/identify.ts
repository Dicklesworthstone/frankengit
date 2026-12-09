/**
 * Git object identity by fgit-git-object, in the page: this repository's newest commit and its root
 * tree, framed and hashed both ways, then parsed under the profile FrankenGit writes with and the
 * profile it reads old history with.
 */
import { call, sample } from "../client/engine";
import { $, $$, accepted, busy, esc, oid, refusal, seen, seg, stamp } from "./lib";

interface Repo {
  commit: { id: string; body: string };
  tree: { id: string; body: string };
}

type Kind = "commit" | "tree" | "blob";
interface Preset {
  kind: Kind;
  body: string;
}

const enc = new TextEncoder();
const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const visible = (s: string) => s.replaceAll("\n", "↵").replaceAll("\t", "⇥");

export default function init(root: HTMLElement) {
  const input = $<HTMLTextAreaElement>(root, "[data-body]");
  const tree = $(root, "[data-tree]");
  const hdr = $(root, "[data-hdr]");
  const tail = $(root, "[data-tail]");
  const sha1 = $(root, "[data-sha1]");
  const sha256 = $(root, "[data-sha256]");
  const match = $(root, "[data-match]");
  const avalanche = $(root, "[data-avalanche]");
  const verdicts = Object.fromEntries($$(root, "[data-v]").map((el) => [el.dataset.v!, el]));

  let repo: Repo | undefined;
  let presets: Record<string, Preset> = {};
  let current: Preset | undefined;
  let treeHex = "";
  let seq = 0;

  const build = (r: Repo) => {
    const lines = r.commit.body.split("\n");
    const head: string[] = [];
    let i = 0;
    for (; i < lines.length && lines[i] !== ""; i++) head.push(lines[i]!);
    const rest = lines.slice(i);
    const a = head.findIndex((l) => l.startsWith("author "));
    const c = head.findIndex((l) => l.startsWith("committer "));
    // committer before author: one unambiguous parse, but not the order Git's fsck expects
    const swap = [...head];
    if (a >= 0 && c >= 0) [swap[a], swap[c]] = [swap[c]!, swap[a]!];
    // one letter in the subject line
    const subject = rest.findIndex((l) => l.length > 3);
    const edited = [...rest];
    if (subject >= 0) {
      const s = edited[subject]!;
      const at = s.search(/[a-z]/i);
      if (at >= 0) {
        const lower = s[at] === s[at]!.toLowerCase();
        const swapped = s[at]!.toLowerCase() === "e" ? "a" : "e";
        edited[subject] = s.slice(0, at) + (lower ? swapped : swapped.toUpperCase()) + s.slice(at + 1);
      } else {
        // No letter to change: one added character changes the bytes just the same.
        edited[subject] = `${s}.`;
      }
    }
    presets = {
      commit: { kind: "commit", body: r.commit.body },
      tree: { kind: "tree", body: "" },
      swap: { kind: "commit", body: [...swap, ...rest].join("\n") },
      letter: { kind: "commit", body: [...head, ...edited].join("\n") },
      blob: { kind: "blob", body: "hello, world\n" },
    };
    treeHex = r.tree.body;
  };

  const verdict = (key: "strict" | "import", v: any) => {
    const out = $(verdicts[key]!, "[data-out]");
    verdicts[key]!.classList.toggle("no", !v.ok);
    if (!v.ok) {
      out.innerHTML = `${refusal(v.refusal)}<p class="id-why">${esc(v.detail ?? "")}</p>`;
      return;
    }
    let rows = "";
    if (v.type === "commit") {
      rows += `<dt>tree</dt><dd>${v.tree ? oid(v.tree, 12) : "—"}</dd>`;
      rows += `<dt>parent${v.parents.length === 1 ? "" : "s"}</dt><dd>${v.parents.length ? v.parents.map((p: string) => oid(p, 12)).join(" ") : "none (a root commit)"}</dd>`;
      const names = (v.headers as { name: string }[]).map((h) => h.name);
      rows += `<dt>headers</dt><dd class="id-heads">${names.map((n) => `<span>${esc(n)}</span>`).join("")}</dd>`;
      const first = (v.message as string).split("\n")[0] ?? "";
      rows += `<dt>message</dt><dd class="id-msg">${esc(first.length > 70 ? `${first.slice(0, 70)}…` : first)}</dd>`;
    } else if (v.type === "tree") {
      rows += `<dt>entries</dt><dd><b>${v.count}</b> in Git order</dd>`;
    } else if (v.type === "tag") {
      rows += `<dt>headers</dt><dd>${(v.headers as { name: string }[]).length}</dd>`;
    } else {
      rows += `<dt>blob</dt><dd>any bytes are a valid blob</dd>`;
    }
    out.innerHTML = `${accepted(`Accepted as a ${v.type ?? current?.kind}`)}<dl class="kv">${rows}</dl>`;
  };

  const showTree = (entries: { mode: string; name: string; id: string }[]) => {
    tree.innerHTML = `<p class="id-tree-head"><b>${entries.length} entries</b><span>binary: mode, name, a zero byte, then 20 raw id bytes</span></p><ol>${entries
      .map((e) => `<li class="${e.mode === "40000" ? "dir" : "file"}"><span class="m">${esc(e.mode)}</span><span class="n">${esc(e.name)}${e.mode === "40000" ? "/" : ""}</span>${oid(e.id, 8)}</li>`)
      .join("")}</ol>`;
  };

  const diffHex = (now: string, then: string) => {
    let changed = 0;
    const html = [...now]
      .map((ch, i) => {
        const same = ch === then[i];
        if (!same) changed++;
        return same ? `<span class="same">${ch}</span>` : ch;
      })
      .join("");
    return { html, changed };
  };

  const run = async () => {
    if (!repo || !current) return;
    const mine = ++seq;
    const kind = current.kind;
    const hex = kind === "tree" ? treeHex : toHex(enc.encode(input.value));
    const length = hex.length / 2;
    hdr.textContent = `${kind} ${length.toLocaleString("en-US")}`;
    if (kind !== "tree") {
      const t = visible(input.value);
      tail.textContent = t.length > 64 ? `${t.slice(0, 64)}…` : t;
    }
    busy(root, true);
    const reply = await call("objects.identify", { kind, body: hex });
    busy(root, false);
    if (mine !== seq) return;
    stamp(root, reply);
    if (!reply.ok) {
      // Not a verdict on the object: the engine itself failed, so say so and show no stale ids.
      sha1.textContent = sha256.textContent = "—";
      match.textContent = avalanche.textContent = "";
      for (const key of ["strict", "import"] as const) {
        verdicts[key]!.classList.remove("no");
        $(verdicts[key]!, "[data-out]").innerHTML = key === "strict" ? `<p class="id-why">The engine stopped: ${esc(reply.error ?? "unknown error")}</p>` : "";
      }
      return;
    }
    const target = kind === "tree" ? repo.tree.id : kind === "commit" ? repo.commit.id : "";
    sha1.textContent = reply.sha1;
    sha256.textContent = reply.sha256;
    if (target && reply.sha1 === target) {
      match.textContent = kind === "tree" ? "= git rev-parse HEAD^{tree}" : "= git rev-parse HEAD";
      match.className = "ok";
      avalanche.innerHTML = `The same id Git gave this ${kind}, computed here from its ${length.toLocaleString("en-US")} bytes.`;
    } else if (kind === "commit") {
      match.textContent = "a different object";
      match.className = "";
      const d = diffHex(reply.sha1, repo.commit.id);
      sha1.innerHTML = d.html;
      avalanche.innerHTML = `<b>${d.changed} of 40</b> hex digits differ from the original commit’s id. Any change to any byte gives an unrelated name.`;
    } else {
      match.textContent = "";
      match.className = "";
      avalanche.innerHTML = "The same id <code>git hash-object</code> prints for these bytes.";
    }
    verdict("strict", reply.strict);
    verdict("import", reply.import);
    if (kind === "tree" && reply.import?.entries) {
      const first = reply.import.entries[0];
      if (first) tail.textContent = `${first.mode} ${first.name}\\0<20 id bytes>…`;
      showTree(reply.import.entries);
    }
  };

  let timer = 0;
  input.addEventListener("input", () => {
    clearTimeout(timer);
    timer = window.setTimeout(() => void run(), 90);
  });

  const pick = (name: string) => {
    current = presets[name];
    if (!current) return;
    const isTree = current.kind === "tree";
    input.hidden = isTree;
    tree.hidden = !isTree;
    root.dataset.kind = current.kind;
    if (!isTree) input.value = current.body;
    void run();
  };
  const preset = seg(root, "preset", pick);

  seen(root, async () => {
    repo = await sample<Repo>("repo");
    build(repo);
    pick(preset.value || "commit");
  });
}
