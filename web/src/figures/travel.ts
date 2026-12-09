/**
 * The forge at any decision, over an invented history. Shows both search modes of `fg bisect`:
 * an exhaustive scan for states that can change back, and logarithmic probes for policy epochs,
 * which are checked to be nondecreasing first.
 */
import { $, sleep } from "./lib";

interface Event {
  t: string;
  kind: "ref" | "pr" | "issue" | "check" | "policy";
  main?: string;
  pr?: string;
  issue?: string;
  check?: [string, "success" | "failure"];
  policy?: number;
}
const events: Event[] = [
  { t: "Repository created", kind: "ref", main: "0a1c4e2" },
  { t: "Push to main", kind: "ref", main: "3b7f019" },
  { t: "test passed at 3b7f019", kind: "check", check: ["3b7f019", "success"] },
  { t: "Issue #17 opened", kind: "issue", issue: "open" },
  { t: "Pull request #23 opened", kind: "pr", pr: "open" },
  { t: "Push to main", kind: "ref", main: "58d20aa" },
  { t: "test passed at 58d20aa", kind: "check", check: ["58d20aa", "success"] },
  { t: "Protection: main requires test", kind: "policy", policy: 2 },
  { t: "#23 approved", kind: "pr", pr: "open, approved" },
  { t: "Push to main", kind: "ref", main: "6e0b4c1" },
  { t: "test passed at 6e0b4c1", kind: "check", check: ["6e0b4c1", "success"] },
  { t: "Merge #23, closing #17", kind: "pr", main: "9c3e7d5", pr: "merged", issue: "closed" },
  { t: "test failed at 9c3e7d5", kind: "check", check: ["9c3e7d5", "failure"] },
  { t: "Issue #17 reopened", kind: "issue", issue: "open" },
  { t: "Revert pushed to main", kind: "ref", main: "a4f1b88" },
  { t: "test passed at a4f1b88", kind: "check", check: ["a4f1b88", "success"] },
  { t: "Push to main", kind: "ref", main: "b20c9e3" },
  { t: "test failed at b20c9e3", kind: "check", check: ["b20c9e3", "failure"] },
  { t: "Fix pushed to main", kind: "ref", main: "c7d5a01" },
  { t: "test passed at c7d5a01", kind: "check", check: ["c7d5a01", "success"] },
];

function at(n: number) {
  const s = { main: "", pr: "not created", issue: "not created", check: "no run", checkAt: "", policy: 1 };
  for (const e of events.slice(0, n)) {
    if (e.main) s.main = e.main;
    if (e.pr) s.pr = e.pr;
    if (e.issue) s.issue = e.issue;
    if (e.check) [s.checkAt, s.check] = e.check;
    if (e.policy) s.policy = e.policy;
  }
  // A check result belongs to one exact commit: a newer tip has no result yet.
  const check = s.checkAt === s.main ? s.check : "pending";
  return { ...s, check };
}

export default function init(root: HTMLElement) {
  const input = $<HTMLInputElement>(root, "[data-at]");
  const out = $(root, "[data-at-out]");
  const timeline = $(root, "[data-timeline]");
  const state = $(root, "[data-state]");
  const probes = $(root, "[data-probes]");
  const btn = $<HTMLButtonElement>(root, "[data-bisect]");
  $(root, "[data-total]").textContent = String(events.length);
  input.max = String(events.length);

  timeline.innerHTML = events.map((e, i) => `<span class="tick ${e.kind}${e.check?.[1] === "failure" ? " fail" : ""}" data-n="${i + 1}" title="${i + 1}: ${e.t}"></span>`).join("");
  const ticks = [...timeline.children] as HTMLElement[];

  const show = (n: number) => {
    input.value = String(n);
    out.textContent = String(n);
    input.style.setProperty("--p", `${((n - 1) / (events.length - 1)) * 100}%`);
    input.setAttribute("aria-valuetext", `Decision ${n}: ${events[n - 1]!.t}`);
    ticks.forEach((t, i) => {
      t.classList.toggle("past", i < n);
      t.classList.toggle("now", i === n - 1);
    });
    const s = at(n);
    state.innerHTML = `<p class="last">Decision ${n}: <b>${events[n - 1]!.t}</b></p><ul class="state-rows">
<li><span>refs/heads/main</span><b><code>${s.main}</code></b></li>
<li><span>Check <code>test</code> at main</span><b class="ck ${s.check}">${s.check}</b></li>
<li><span>Pull request #23</span><b>${s.pr}</b></li>
<li><span>Issue #17</span><b>${s.issue}</b></li>
<li><span>Protection epoch</span><b>${s.policy}${s.policy > 1 ? ": main requires test" : ""}</b></li></ul>`;
  };
  input.addEventListener("input", () => show(Number(input.value)));

  const add = (html: string, cls = "") => {
    const li = document.createElement("li");
    li.className = cls;
    li.innerHTML = html;
    probes.append(li);
  };

  async function scan() {
    btn.disabled = true;
    probes.innerHTML = "";
    add("Check outcomes can flip back, so every published state is examined in order.");
    for (let n = 1; n <= events.length; n++) {
      show(n);
      const s = at(n);
      ticks[n - 1]!.classList.add("probed");
      await sleep(110);
      if (s.check === "failure") {
        add(`First match: <b>decision ${n}</b>, test failed at <code>${s.main}</code>. Main was green again by decision 16, which a binary search between 1 and 20 could easily step over.`, "hit");
        break;
      }
    }
    add("For a policy threshold, the command first checks that epochs never decrease, then probes logarithmically:");
    const probe = [10, 5, 8, 6, 7];
    let lo = 1;
    let hi = events.length;
    add("", "row");
    const row = probes.lastElementChild!;
    for (const n of probe) {
      if (n < lo || n > hi) continue;
      const yes = at(n).policy >= 2;
      const chip = document.createElement("span");
      chip.className = `chip${yes ? " yes" : ""}`;
      chip.textContent = `decision ${n}: epoch ${at(n).policy} ${yes ? "≥ 2" : "< 2"}`;
      row.append(chip);
      ticks[n - 1]!.classList.add("probed");
      if (yes) hi = n;
      else lo = n + 1;
      await sleep(160);
    }
    add(`Policy epoch 2 first published at <b>decision ${hi}</b>.`, "hit");
    for (const t of ticks) t.classList.remove("probed");
    show(13);
    btn.disabled = false;
  }
  btn.addEventListener("click", () => void scan());
  show(12);
}
