/** Pull the plug mid-merge: what each design shows after the server dies at a chosen step. */
import { $, $$ } from "./lib";

interface View {
  main: [string, boolean];
  pr: [string, boolean];
  issue: [string, boolean];
  extra?: [string, string, boolean];
  /** Whether the state is sound, what it means, and its heading when that is not plain (in)consistency. */
  verdict: [ok: boolean, text: string, heading?: string];
}

const before = { main: ["a1f3c09", false], pr: ["open", false], issue: ["open", false] } as const;
const after = { main: ["c9e2b17", true], pr: ["merged", true], issue: ["closed", true] } as const;

function two(cut: number): View {
  const v: View = {
    main: [...(cut >= 3 ? after.main : before.main)],
    pr: [...(cut >= 4 ? after.pr : before.pr)],
    issue: [...(cut >= 5 ? after.issue : before.issue)],
    extra: ["Notifications", cut >= 6 ? "sent" : "not sent", cut >= 6],
    verdict: [true, ""],
  };
  const text = [
    "Nothing happened yet. The client can safely send it again.",
    "The merge was checked and nothing was written. Safe to retry.",
    "New objects are on disk, but nothing names them. Harmless.",
    "main contains the merge, but #12 still says open and #7 is open. A retry may merge again or fail with “already up to date”. Someone has to reconcile the database with the repository by hand or by a repair job.",
    "main moved and #12 says merged, but #7 is still open although the merge fixed it.",
    "main, #12 and #7 agree, but the notifications were never sent, and nothing recorded that they were owed. They are gone.",
    "Everything finished.",
  ][cut]!;
  v.verdict = [cut <= 2 || cut === 6, text, cut === 5 ? "Consistent, with work lost." : undefined];
  return v;
}

function one(cut: number): View {
  const k = Math.min(cut, 5);
  const published = k >= 4;
  const v: View = {
    main: [...(published ? after.main : before.main)],
    pr: [...(published ? after.pr : before.pr)],
    issue: [...(published ? after.issue : before.issue)],
    extra: ["Views and notifications", k >= 5 ? "rebuilt" : published ? "catching up from the stream" : "unchanged", k >= 5],
    verdict: [true, ""],
  };
  const text = [
    "Nothing happened yet. The client can safely send it again.",
    "The request is sealed but undecided. A retry with the same key finds this transaction and continues it; it cannot be decided twice.",
    "The objects are in quarantine, invisible to every reader. The retry revalidates them or reuses the work.",
    "The record is fully staged, but no head names it, so every reader still sees head 41. The retry publishes this same record; otherwise the staged bytes are simply never referenced.",
    "Head 42 is published: main moved, #12 merged and #7 closed in one step. Views that missed it rebuild from the decision stream.",
    "Everything finished.",
  ][k]!;
  v.verdict = [true, text];
  return v;
}

const row = (label: string, [value, changed]: readonly [string, boolean]) =>
  `<li class="${changed ? "moved" : ""}"><span>${label}</span><b>${value}</b></li>`;

function render(el: HTMLElement, v: View) {
  el.innerHTML = `<ul class="state-rows">${row("refs/heads/main", v.main)}${row("Pull request #12", v.pr)}${row("Issue #7", v.issue)}${
    v.extra ? row(v.extra[0], [v.extra[1], v.extra[2]]) : ""
  }</ul><p class="verdict-line ${v.verdict[0] ? "ok" : "bad"}"><b>${v.verdict[2] ?? (v.verdict[0] ? "Consistent." : "Inconsistent.")}</b> ${v.verdict[1]}</p>`;
}

export default function init(root: HTMLElement) {
  const input = $<HTMLInputElement>(root, "[data-cut]");
  const out = $(root, "[data-cut-out]");
  const cols = {
    two: { steps: $$(root, ".crash-col.two li"), after: $(root, '[data-after="two"]') },
    one: { steps: $$(root, ".crash-col.one li"), after: $(root, '[data-after="one"]') },
  };
  const paint = () => {
    const cut = Number(input.value);
    out.textContent = String(cut);
    input.style.setProperty("--p", `${(cut / 6) * 100}%`);
    input.setAttribute("aria-valuetext", cut === 0 ? "Before any step" : `After step ${cut}`);
    for (const [name, col] of Object.entries(cols)) {
      const limit = name === "one" ? Math.min(cut, 5) : cut;
      col.steps.forEach((li, i) => {
        li.classList.toggle("done", i < limit);
        li.classList.toggle("cut", i === limit - 1 && limit < col.steps.length);
      });
      render(col.after, name === "one" ? one(cut) : two(cut));
    }
  };
  input.addEventListener("input", paint);
  paint();
}
