import { agents, renderAgents } from "./chapters/agents";
import { decide, renderDecide } from "./chapters/decide";
import { git, renderGit } from "./chapters/git";
import { renderRetry, retry } from "./chapters/retry";
import { renderRust, rust } from "./chapters/rust";
import { renderStatus, status as standing } from "./chapters/status";
import { renderVerify, verify } from "./chapters/verify";
import { code, evidence, negative, refusals, rejections, revision, scopes } from "./data";
import { forgePath, planUrl, realityUrl, repo } from "./layout";
import { embed, grouped, icon } from "./parts";

import type { Chapter } from "./parts";

/** The chapters in reading order, each with its renderer. */
const parts: [Chapter, () => string][] = [
  [decide, renderDecide],
  [retry, renderRetry],
  [git, renderGit],
  [agents, renderAgents],
  [verify, renderVerify],
  [rust, renderRust],
  [standing, renderStatus],
];
export const chapters = parts.map(([c]) => c);

export const homeNav = chapters
  .map((c) => `<a href="#${c.id}" data-spy="${c.id}" style="--chapter:${c.colour}"><span class="joint" aria-hidden="true"></span>${c.short}</a>`)
  .join("");

/**
 * What the hero's console can propose. Each runs through a small model of the admission rules
 * (src/figures/console.ts) against the repository state the earlier proposals left behind.
 */
const presets: [id: string, label: string][] = [
  ["merge", "Merge pull request #12"],
  ["retry", "Retry after a dropped connection"],
  ["stale", "Push with a stale base"],
  ["unchecked", "Merge before the check passes"],
  ["reuse", "Reuse the key, change the request"],
  ["race", "Two pushes at once"],
  ["bomb", "Push a 9 GiB pack"],
];

const millions = (n: number) => (n >= 1e6 ? `${(n / 1e6).toFixed(2)} million` : `${grouped(Math.round(n / 1000))} thousand`);

const stats = (): [string, string, string, string][] => [
  ["1", "conditional write", "A batch of decisions becomes visible only if the repository head is still the exact one it was prepared against.", "#race"],
  [String(refusals.length), "named refusals", `Every way a sealed request can fail has a name and a code, plus ${rejections.length} rejections that happen before anything is sealed.`, "#refusals"],
  [`${evidence.tierA.rows}/${evidence.tierA.rows}`, "Tier A rows passed", `${evidence.tierA.checks} checks against pinned Git ${evidence.tierA.git}, in SHA-1 and SHA-256.`, "#compat"],
  [`${code.rootsForbidding}/${code.roots}`, "crate roots forbid unsafe", `${code.crates} crates and ${millions(code.lines)} lines of Rust, with no C Git, libgit2, zlib or OpenSSL.`, "#lockfile"],
  [String(scopes.length), "agent scopes", "Agent credentials name each operation they allow, and expire.", "#grant"],
  [String(negative.length), "disproven ideas, kept", "What was tried and failed stays on record, so nobody tries it again.", "#ledger"],
];

const hero = () => `
<section class="hero" aria-labelledby="hero-title" id="fig-console" data-fig="console">
<div class="hero-sky" aria-hidden="true"><canvas></canvas></div>
<div class="hero-grid wrap">
<div class="hero-copy"><p class="pill"><span class="joint on" aria-hidden="true"></span>Pre-release<i></i>Source-available<i></i>Written in Rust</p>
<h1 class="d1" id="hero-title"><span>A Git forge that can’t</span> <span><em class="g">disagree with itself</em>.</span></h1>
<p class="lede">FrankenGit is a Git server and forge written from scratch in Rust. A push, a merge, a review or a check result takes effect only when one conditional write replaces the repository’s current head, so a merged pull request and its branch always change together. Every request is sealed under a stable identity and ends with exactly one outcome, which a retry gets back instead of repeating. Stock Git clones, fetches and pushes over <code>git://</code>, HTTPS and SSH.</p>
<div class="cta"><a class="btn go" href="#decide">See how it works${icon("down")}</a><a class="btn live" href="${forgePath}"><span class="live-dot" aria-hidden="true"></span>Open the live forge</a><a class="btn" href="${repo}">${icon("star")}Star on GitHub</a></div></div>
</div>
<div class="wrap console-wrap"><div class="console">
<div class="console-try"><p class="micro">Propose a change to <span class="repo">acme/app</span></p><div class="presets" role="group" aria-label="Proposals">${presets
  .map(([id, label]) => `<button type="button" class="preset" data-preset="${id}">${label}</button>`)
  .join("")}</div><p class="console-note">A model of the admission rules, running in this tab. The engine itself is on the <a class="txt" href="${forgePath}">live forge</a>.</p></div>
<div class="console-out" aria-live="polite"><div class="verdict" data-verdict><p class="micro">The repository says</p><p class="verdict-main">Pick a proposal. Each one is sealed, decided once, and either published with the next head or refused by name.</p></div><div class="record" data-record hidden></div></div>
<div class="console-chain"><p class="micro">Authority head</p><ol class="chain" data-chain aria-label="Published decisions"></ol><ul class="tally" aria-label="Outcomes so far"><li><b data-n="committed">0</b> committed</li><li><b data-n="refused" class="r">0</b> refused</li><li><b data-n="recovered" class="y">0</b> recovered by a retry</li></ul></div>
</div>${embed("refusals", Object.fromEntries([...refusals, ...rejections].map((r) => [r.name, r])))}</div>
</section>
<div class="wrap"><ul class="stats">${stats()
  .map(([n, label, note, to]) => `<li><a href="${to}"><b>${n}</b><strong>${label}</strong><span>${note}</span></a></li>`)
  .join("")}</ul></div>`;

const closing = () => `
<section class="closing" aria-labelledby="closing-title"><div class="wrap closing-grid">
<div><p class="kick"><span class="joint on" aria-hidden="true"></span>Try it</p>
<h2 class="d2" id="closing-title">The forge is <em class="g">running</em>.</h2>
<p class="lede">The live forge serves this repository from FrankenGit’s own HTTP server and browser interface: source, history, blame, search, branches and tags, read-only. The plan is 53 sections long and the reality check grades every goal, so you can judge the gap for yourself.</p>
<div class="cta"><a class="btn live" href="${forgePath}"><span class="live-dot" aria-hidden="true"></span>Open the live forge</a><a class="btn go" href="${repo}">Read the source${icon("out")}</a><a class="btn" href="${planUrl}">The plan${icon("out")}</a><a class="btn" href="${realityUrl}">The reality check${icon("out")}</a></div></div>
<dl class="built"><div><dt>Revision described</dt><dd><a class="txt" href="${repo}/commit/${revision.commit}"><code>${revision.commit.slice(0, 12)}</code></a>, ${revision.date}</dd></div><div><dt>Commits since ${revision.first}</dt><dd>${grouped(revision.commits)}</dd></div><div><dt>Rust in crates/*/src</dt><dd>${grouped(code.lines)} lines</dd></div><div><dt>Test functions</dt><dd>${grouped(code.tests)}</dd></div><div><dt>Design documents</dt><dd>${grouped(code.docs)} in docs/</dd></div></dl>
</div></section>`;

export function home() {
  return `${hero()}${parts.map(([, render]) => render()).join("")}${closing()}`;
}
