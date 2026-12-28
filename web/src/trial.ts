/**
 * The README's quickstart as it really ran. Commands and output come from one recorded run
 * (trial/transcript.json, written by scripts/e2e/helpers/readme_quickstart.py), the words around
 * them from the README. The build stops when the recording was made by another `fg` than the one
 * in trial/fg.sha256, by a revision that is not in this history, or from other commands than the
 * README has now. So the page cannot show a command that did not work.
 */
import { copy, icon, title } from "./parts";
import { escape, readmeUrl } from "./layout";

export interface Transcript {
  schema: string;
  fg_sha256: string;
  commit: string;
  seconds: number;
  steps: { commands: string; output: string }[];
}
export interface Step {
  title: string;
  /** The README's text above the commands. */
  intro: string;
  commands: string;
  output: string;
  /** The README's text below the commands. */
  after: string;
}

const refuse = (why: string): never => {
  throw Error(`trial: ${why}. Record it again: see "The recorded trial" in web/README.md`);
};

/** The numbered blocks between the README's two quickstart markers, with the text around them. */
export function quickstart(readme: string): Omit<Step, "output">[] {
  const part = readme.match(/<!-- quickstart:begin -->([\s\S]*?)<!-- quickstart:end -->/)?.[1] ?? refuse("the README has no quickstart section");
  const pieces = part.split(/^```(?:bash)?\n/m);
  const steps: Omit<Step, "output">[] = [];
  for (let i = 1; i < pieces.length; i += 2) {
    const above = pieces[i - 1]!.match(/\*\*(\d+)\. (.+?)\*\*([\s\S]*)$/) ?? refuse(`quickstart block ${steps.length + 1} has no numbered title`);
    if (Number(above[1]) !== steps.length + 1) refuse(`quickstart block ${steps.length + 1} has the number ${above[1]}`);
    steps.push({ title: above[2]!.replace(/\.$/, ""), intro: above[3]!.trim(), commands: pieces[i]!.trimEnd(), after: pieces[i + 1]!.split(/^\*\*\d+\. /m)[0]!.trim() });
  }
  return steps;
}

/**
 * Joins the recording to the README, or refuses it. `released` is the content of
 * trial/fg.sha256 and `inHistory` says whether a commit is an ancestor of this revision.
 */
export function trial(record: Transcript, readme: string, released: string, inHistory: (commit: string) => boolean): Step[] {
  const expected = released.match(/^([0-9a-f]{64}) [ *]fg\n?$/)?.[1] ?? refuse("trial/fg.sha256 does not hold one checksum of fg");
  if (record.schema !== "frankengit.readme_quickstart.v1") refuse(`unknown schema ${record.schema}`);
  if (record.fg_sha256 !== expected) refuse(`the recording was made by fg ${record.fg_sha256.slice(0, 12)}, not by ${expected.slice(0, 12)}`);
  if (!/^[0-9a-f]{40}$/.test(record.commit) || !inHistory(record.commit)) refuse(`the recorded revision ${record.commit} is not in this history`);
  const token = /fg_(?:pat|setup|ses)_[0-9A-Za-z]/;
  if (token.test(JSON.stringify(record))) refuse("the recording contains a token");
  const steps = quickstart(readme);
  if (record.steps.length !== steps.length) refuse(`the recording has ${record.steps.length} steps and the README ${steps.length}`);
  return steps.map((step, i) => {
    if (record.steps[i]!.commands !== step.commands) refuse(`the commands of step ${i + 1} differ from the README`);
    return { ...step, output: record.steps[i]!.output };
  });
}

const words = (text: string) => (text ? `<p>${copy(text.replace(/\s+/g, " "))}</p>` : "");

export function renderTrial(steps: Step[], record: Transcript, commitUrl: string) {
  const items = steps
    .map(
      (s, i) => `<li><div class="trial-say"><h3>${title(s.title)}</h3>${words(s.intro)}</div>
<div class="term"><div class="term-bar"><span class="dots" aria-hidden="true"><i></i><i></i><i></i></span><span class="term-label">Step ${i + 1}</span><button type="button" class="copy" data-copy="${escape(s.commands)}" aria-label="Copy the commands of step ${i + 1}">${icon("copy")}<span>Copy</span></button></div><pre tabindex="0"><code>${escape(s.commands)}</code></pre>${
        s.output ? `<p class="trial-label">Output</p><pre class="trial-out" tabindex="0"><samp>${escape(s.output)}</samp></pre>` : ""
      }</div>${s.after ? `<div class="trial-after">${words(s.after)}</div>` : ""}</li>`,
    )
    .join("\n");
  return `
<section class="sec trial" id="trial" aria-labelledby="trial-title"><div class="wrap">
<div class="sec-head wide reveal"><div><p class="kick small"><span class="joint on" aria-hidden="true"></span>On your own machine</p>
<h2 class="d3" id="trial-title">Six steps, <em class="g">one forge</em>.</h2>
<p class="kicker">This is the README’s quickstart, and below each step is what it printed. The whole run took ${record.seconds} seconds, without the build of <code>fg</code>. Tokens and repository ids are hidden.</p></div><a class="more" href="${readmeUrl}">What you need first${icon("right")}</a></div>
<ol class="trial-steps">
${items}
</ol>
<p class="trial-origin">Recorded with <code>fg</code> <code>${record.fg_sha256.slice(0, 12)}</code>, built from revision <a class="txt" href="${commitUrl}/${record.commit}"><code>${record.commit.slice(0, 12)}</code></a>.</p>
</div></section>`;
}
