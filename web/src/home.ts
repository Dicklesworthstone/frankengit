import { agents, renderAgents } from "./chapters/agents";
import { decide, renderDecide } from "./chapters/decide";
import { git, renderGit } from "./chapters/git";
import { history, renderHistory } from "./chapters/history";
import { renderRetry, retry } from "./chapters/retry";
import { renderRust, rust } from "./chapters/rust";
import { renderVerify, verify } from "./chapters/verify";
import { code, evidence, quickstartSteps, recorded, refusals, rejections, revision } from "./data";
import { forgePath, planUrl, repo } from "./layout";
import { engineBadge, grouped, icon } from "./parts";
import { engineCrates as crates, measured } from "./samples";
import { renderTrial } from "./trial";

import type { Chapter } from "./parts";

/** The chapters in reading order, each with its renderer. */
const parts: [Chapter, () => string][] = [
  [decide, renderDecide],
  [retry, renderRetry],
  [git, renderGit],
  [history, renderHistory],
  [agents, renderAgents],
  [verify, renderVerify],
  [rust, renderRust],
];
export const chapters = parts.map(([c]) => c);

export const homeNav = chapters
  .map((c) => `<a href="#${c.id}" data-spy="${c.id}" style="--chapter:${c.colour}"><span class="joint" aria-hidden="true"></span>${c.short}</a>`)
  .join("");

const engineCrates = crates.length;
const kb = (n: number) => `${Math.round(n / 1000)} KB`;

/**
 * What the console can try. Each runs the real engine in the reader's browser (src/figures/console.ts):
 * the label, the crate that answers, and the one-line setup.
 */
const presets: [id: string, label: string, crate: string][] = [
  ["merge", "Merge pull request #12", "fgit-txn"],
  ["retry", "Retry a dropped push", "fgit-authority"],
  ["reuse", "Reuse a key for a different push", "fgit-authority"],
  ["stale", "Push on a stale base", "fgit-txn"],
  ["race", "Two pushes at once", "fgit-authority"],
  ["tamper", "Forge a commit’s headers", "fgit-git-object"],
  ["bomb", "Send a 3 GiB object", "fgit-pack"],
  ["escape", "Write outside the workspace", "fgit-treefs"],
  ["secret", "Ask for a secret", "fgit-agent"],
];

const stats = (): [string, string, string, string][] => [
  [kb(measured.engineBytes), "of FrankenGit in this page", `${engineCrates} of its crates, compiled to WebAssembly and run by every figure below.`, "#engine"],
  ["1", "write publishes it all", "Branch, pull request, issue and check change together when one conditional write replaces the head.", "#decide"],
  [String(measured.proofHashes), "hashes prove an object", `A ${grouped(measured.proofBytes)}-byte answer from the live forge, checked here against the head it names.`, "#verify"],
  [`${evidence.tierA.rows}/${evidence.tierA.rows}`, "Tier A rows passed", `${evidence.tierA.checks} checks against pinned Git ${evidence.tierA.git}, in SHA-1 and SHA-256.`, "#compat"],
  [String(refusals.length + rejections.length), "named refusals", "Every way a request can fail has a name and a code. Nothing fails silently.", "#console"],
  [`${code.rootsForbidding}/${code.roots}`, "crate roots forbid unsafe", `${grouped(Math.round(code.lines / 1000))} thousand lines of Rust, with no C Git, libgit2, zlib or OpenSSL.`, "#lockfile"],
];

const heroProof = () => `
<figure class="hero-proof" id="fig-hero" data-fig="hero" aria-labelledby="hp-title">
<header class="hp-head"><p class="hp-where"><span class="origin live" data-origin>frankengit.com/forge</span><span class="hp-ref">refs/heads/main</span></p>${engineBadge("fgit-verified-read")}</header>
<h2 class="hp-title" id="hp-title" data-q>Is the latest commit on main really in this repository?</h2>
<div class="hp-viz"><svg viewBox="0 0 560 300" data-ladder role="img" aria-label="The proof's path from one object up to the repository head"></svg></div>
<div class="hp-verdict" data-verdict aria-live="polite"><p class="hp-wait">Asking the live forge, then checking its answer here…</p></div>
<div class="hp-try" role="group" aria-label="Ask another question">
<button type="button" data-ask="commit" aria-pressed="true">Latest commit</button><button type="button" data-ask="absent" aria-pressed="false">An id that isn’t there</button><button type="button" data-ask="flip" aria-pressed="false">Flip one bit</button><button type="button" data-ask="pin" aria-pressed="false">Pin a different head</button>
</div>
</figure>`;

const hero = () => `
<section class="hero" aria-labelledby="hero-title">
<div class="hero-sky" aria-hidden="true"><canvas data-sky></canvas></div>
<div class="hero-grid wrap">
<div class="hero-copy"><p class="pill"><span class="joint on" aria-hidden="true"></span>Pure Rust<i></i>Stock Git clients<i></i>Built for AI agents</p>
<h1 class="d1" id="hero-title"><span>A Git forge</span> <span>that can’t</span> <span><em class="g">disagree with itself</em>.</span></h1>
<p class="lede">FrankenGit is a Git server and forge written from scratch in Rust. Pushes, merges, reviews and check results take effect in one conditional write, so a branch and its pull request can never disagree. Ask it for an object and the answer comes with a Merkle proof your own machine can check.</p>
<div class="cta"><a class="btn go" href="#console">Try to break it${icon("down")}</a><a class="btn live" href="${forgePath}"><span class="live-dot" aria-hidden="true"></span>Open the live forge</a><a class="btn" href="${repo}">${icon("star")}Star on GitHub</a></div>
<p class="hero-engine"><a href="#engine"><span class="eng-chip" aria-hidden="true"><i></i></span>This page runs FrankenGit: ${engineCrates} crates, ${kb(measured.engineBytes)} of WebAssembly, no server code.</a></p></div>
${heroProof()}
</div>
</section>`;

const consoleBlock = () => `
<section class="console-sec" id="console" aria-labelledby="console-title"><div class="wrap">
<div class="console-head reveal"><p class="kick small"><span class="joint on" aria-hidden="true"></span>Try to break it</p><h2 class="d3" id="console-title">Nine ways to attack a forge. <em class="g">Nine named answers</em>.</h2><p class="kicker">Each button sends a real request to FrankenGit’s own code, running in this tab: the transaction folder, the authority store, the object parser, the pack reader, the agent workspace and the effect broker.</p></div>
<div class="console reveal" id="fig-console" data-fig="console">
<div class="console-try"><p class="micro">Pick an attempt</p><div class="presets" role="group" aria-label="Attempts">${presets
  .map(([id, label, crate]) => `<button type="button" class="preset" data-preset="${id}" aria-pressed="false"><span>${label}</span><small>${crate}</small></button>`)
  .join("")}</div></div>
<div class="console-out" aria-live="polite"><div class="verdict" data-verdict><p class="micro">FrankenGit says</p><p class="verdict-main">Pick an attempt. The engine loads once, then answers each in a few milliseconds.</p></div><div class="record" data-record hidden></div></div>
<div class="console-log"><p class="micro">Engine calls in this tab</p><ol class="calls" data-calls aria-label="Engine calls"></ol><ul class="tally" aria-label="Outcomes so far"><li><b data-n="accepted">0</b> accepted</li><li><b data-n="refused" class="r">0</b> refused by name</li><li><b data-n="ms" class="y">0 ms</b> engine time</li></ul></div>
</div>
</div></section>
<div class="wrap"><ul class="stats">${stats()
  .map(([n, label, note, to]) => `<li><a href="${to}"><b>${n}</b><strong>${label}</strong><span>${note}</span></a></li>`)
  .join("")}</ul></div>`;

const closing = () => `
<section class="closing" aria-labelledby="closing-title"><div class="wrap closing-grid">
<div><p class="kick"><span class="joint on" aria-hidden="true"></span>See it serve</p>
<h2 class="d2" id="closing-title">The forge is <em class="g">running</em>.</h2>
<p class="lede">The live forge serves this repository from FrankenGit’s own HTTP server and browser interface: source, history, blame, search, branches and tags. Clone it with stock Git, or read the 53-section design plan behind it.</p>
<div class="cta"><a class="btn live" href="${forgePath}"><span class="live-dot" aria-hidden="true"></span>Open the live forge</a><a class="btn go" href="${repo}">Read the source${icon("out")}</a><a class="btn" href="${planUrl}">The design plan${icon("out")}</a></div></div>
<dl class="built"><div><dt>Revision</dt><dd><a class="txt" href="${repo}/commit/${revision.commit}"><code>${revision.commit.slice(0, 12)}</code></a>, ${revision.date}</dd></div><div><dt>Commits since ${revision.first}</dt><dd>${grouped(revision.commits)}</dd></div><div><dt>Rust in crates/*/src</dt><dd>${grouped(code.lines)} lines</dd></div><div><dt>Test functions</dt><dd>${grouped(code.tests)}</dd></div><div><dt>Design documents</dt><dd>${grouped(code.docs)} in docs/</dd></div></dl>
</div></section>`;

export function home() {
  return `${hero()}${consoleBlock()}${parts.map(([, render]) => render()).join("")}${renderTrial(quickstartSteps, recorded, `${repo}/commit`)}${closing()}`;
}
