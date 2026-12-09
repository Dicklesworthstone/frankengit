/**
 * Sealing, in fgit-authority running in this tab. Each push is canonicalized and given a transaction
 * identity derived from who sent it, the idempotency key and a digest of the request itself. The same
 * push sent again is recognised as the same transaction; the same key with a different body is
 * rejected before anything is sealed. Every attempt in the log runs against one fresh store.
 */
import { call, sample } from "../client/engine";
import { $, busy, esc, oid, refusal, seen, seg, sleep, stamp, toggle } from "./lib";

interface Command {
  ref: string;
  expect: string;
  new: string;
}
interface Attempt {
  key: string;
  commands: Command[];
  /** Presentation only: the reply never reached the client. The server sealed it regardless. */
  dropped?: boolean;
}
interface Result {
  key: string;
  tx: string;
  admission: "Created" | "IdenticalRetry" | "Rejected" | "Failed";
  refusal?: string;
  bound_tx?: string;
  request_digest?: string;
  key_digest?: string;
  seal_bytes?: number;
}

/** A stable colour per transaction id, so equal ids look equal at a glance. */
const hue = (tx: string) => Math.round((parseInt(tx.slice(0, 6), 16) / 0xffffff) * 360);
const swatch = (tx: string) => `<i class="sw" style="--h:${hue(tx)}" aria-hidden="true"></i>`;
const digest = (d?: string) => (d ? d.replace(/^alg:\d+:/, "") : "");
const groups = (hex: string) => hex.match(/.{1,16}/g)!.map((g) => `<span>${g}</span>`).join("");

export default async function init(root: HTMLElement) {
  const keyInput = $<HTMLInputElement>(root, "[data-key]");
  const preview = $(root, "[data-preview]");
  const log = $(root, "[data-attempts]");
  const sum = $(root, "[data-sum]");
  const send = $<HTMLButtonElement>(root, "[data-send]");
  const story = $<HTMLButtonElement>(root, "[data-story]");

  const repo = await sample("repo");
  const head: string = repo.commit.id;
  const parent: string = (repo.commit.body as string).match(/^parent ([0-9a-f]{40})/m)?.[1] ?? repo.tree.id;
  const forge = await sample("forge");
  const older: string = forge.commit !== head && forge.commit !== parent ? forge.commit : repo.tree.id;
  const NEW: Record<string, string> = { head, parent, older };

  let ref = "refs/heads/main";
  let target = "head";
  let drop = false;
  let sent: Attempt[] = [];
  let ticket = 0;

  seg(root, "ref", (v) => {
    ref = v;
    void refresh();
  });
  seg(root, "new", (v) => {
    target = v;
    void refresh();
  });
  const dropToggle = toggle(root, "drop", (on) => (drop = on));

  const candidate = (): Attempt => ({
    key: keyInput.value,
    commands: [{ ref, expect: ref === "refs/heads/main" ? parent : "absent", new: NEW[target]! }],
    dropped: drop,
  });

  async function seal(list: Attempt[]) {
    busy(root, true);
    const reply = await call("txn.seal", { attempts: list.map(({ key, commands }) => ({ key, commands })) });
    busy(root, false);
    stamp(root, reply, `${list.length} seal${list.length === 1 ? "" : "s"}, one store`);
    return reply;
  }

  /** What the push being composed would be: its identity, and how the store would admit it now. */
  async function refresh() {
    const t = ++ticket;
    const reply = await seal([...sent, candidate()]);
    if (t !== ticket) return;
    if (!reply.ok) {
      preview.innerHTML = `<p class="micro">This push</p>${refusal(reply.error ?? "engine error")}`;
      send.disabled = true;
      return;
    }
    send.disabled = false;
    const r: Result = reply.attempts.at(-1);
    const prev: Result | undefined = reply.attempts.at(-2);
    const same = (a?: string, b?: string) => (a && b && a === b ? " same" : "");
    const verdict =
      r.admission === "Created"
        ? `<span class="accepted">would be sealed: Created</span>`
        : r.admission === "IdenticalRetry"
          ? `<span class="accepted retry">would be recognised: IdenticalRetry</span>`
          : refusal(`would be rejected: ${r.refusal ?? r.admission}`);
    preview.innerHTML = `<p class="micro">This push’s transaction id</p>
<p class="txid">${swatch(r.tx)}<code>${groups(r.tx)}</code></p>
<ol class="derive"><li><span>tenant · repository · principal</span><code>same on every attempt</code></li><li class="${same(r.key_digest, prev?.key_digest)}"><span>idempotency key</span><code>${esc(digest(r.key_digest).slice(0, 16))}…</code></li><li class="${same(r.request_digest, prev?.request_digest)}"><span>canonical request</span><code>${esc(digest(r.request_digest).slice(0, 16))}…</code></li></ol>
<p class="verdict-line">${verdict}<small>${r.seal_bytes ?? "?"}-byte seal body</small></p>`;
  }

  function paint(reply: any) {
    const results: Result[] = reply.attempts;
    const first = new Map<string, number>();
    results.forEach((r, i) => {
      if (r.admission === "Created" && !first.has(r.tx)) first.set(r.tx, i);
    });
    log.innerHTML = results
      .map((r, i) => {
        const a = sent[i]!;
        const c = a.commands[0]!;
        const out =
          r.admission === "Created"
            ? `<span class="accepted">Created</span>`
            : r.admission === "IdenticalRetry"
              ? `<span class="accepted retry">IdenticalRetry</span>`
              : refusal(r.refusal ?? r.admission);
        const note =
          r.admission === "Created"
            ? "Sealed. From here the transaction has exactly one outcome."
            : r.admission === "IdenticalRetry"
              ? `Same transaction as attempt ${(first.get(r.tx) ?? 0) + 1}. The server returns its outcome; nothing is applied twice.`
              : r.bound_tx
                ? `The key is bound to ${swatch(r.bound_tx)}<code class="oid">${r.bound_tx.slice(0, 8)}</code> from attempt ${(first.get(r.bound_tx) ?? 0) + 1}. Rejected before sealing, so it leaves no trace.`
                : "Rejected before sealing.";
        return `<li class="sa ${r.admission.toLowerCase()}${a.dropped ? " dropped" : ""}" style="--i:${i}">
<div class="sa-wire"><span class="sa-n">#${i + 1}</span><span class="sa-req"><b>${esc(a.key)}</b> ${esc(c.ref.replace("refs/heads/", ""))} ${c.expect === "absent" ? "new" : oid(c.expect)} → ${oid(c.new)}</span><span class="sa-arrow out"></span><span class="sa-arrow back${a.dropped ? " cut" : ""}">${a.dropped ? "<em>reply lost</em>" : ""}</span></div>
<div class="sa-res">${out}<span class="sa-tx">${swatch(r.tx)}<code title="${r.tx}">${r.tx.slice(0, 12)}</code></span></div>
<p class="sa-note">${note}</p></li>`;
      })
      .join("");
    const count = (k: string) => results.filter((r) => r.admission === k).length;
    sum.innerHTML = `<div class="big-nums"><div><b>${results.length}</b><span>attempts sent</span></div><div class="good"><b>${count("Created")}</b><span>transactions sealed</span></div><div class="hot"><b>${count("IdenticalRetry")}</b><span>retries recognised</span></div><div class="${count("Rejected") ? "bad" : ""}"><b>${count("Rejected")}</b><span>key reuses rejected</span></div></div>`;
  }

  async function commit(a: Attempt) {
    sent = [...sent.slice(-7), a];
    const reply = await seal(sent);
    if (!reply.ok) {
      sent = sent.slice(0, -1);
      return;
    }
    paint(reply);
    await refresh();
  }

  async function tell() {
    const t = ++ticket;
    sent = [];
    log.innerHTML = "";
    keyInput.value = "push-7f3a";
    const push: Command[] = [{ ref: "refs/heads/main", expect: parent, new: head }];
    const script: Attempt[] = [
      { key: "push-7f3a", commands: push, dropped: true },
      { key: "push-7f3a", commands: push },
      { key: "push-7f3a", commands: [{ ref: "refs/heads/main", expect: parent, new: older }] },
    ];
    for (const a of script) {
      if (t !== ticket) return;
      sent = [...sent, a];
      const reply = await seal(sent);
      paint(reply);
      await sleep(650);
    }
    ticket++;
    await refresh();
  }

  let pending = 0;
  keyInput.addEventListener("input", () => {
    clearTimeout(pending);
    pending = window.setTimeout(() => void refresh(), 140);
  });
  send.addEventListener("click", () => {
    const a = candidate();
    if (dropToggle.on) {
      dropToggle.on = false;
      drop = false;
      root.querySelector('[data-toggle="drop"]')?.setAttribute("aria-pressed", "false");
    }
    void commit(a);
  });
  story.addEventListener("click", () => void tell());
  root.querySelector("[data-clear]")?.addEventListener("click", async () => {
    sent = [];
    log.innerHTML = `<li class="sa idle">No attempts yet. Compose a push and send it.</li>`;
    sum.innerHTML = "";
    await refresh();
  });

  seen(root, () => void tell());
}
