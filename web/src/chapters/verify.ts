import { claims } from "../data";
import { blob, escape } from "../layout";
import { chapterClose, chapterOpen, figure, panel, section, terminal, type Chapter } from "../parts";

export const verify: Chapter = {
  id: "verify",
  number: "06",
  label: "Check it yourself",
  short: "Proofs",
  icon: "proof",
  colour: "#3ee0b0",
  title: "Check the server’s answers *yourself*.",
  thesis:
    "Every object answer from a FrankenGit forge can carry a Merkle proof tied to an authority head you pin. A browser, a mirror or `fg verify-object` on a laptop checks it without trusting the server at all. And because history is one stream of decisions, the whole forge as it stood after any decision can be reopened and searched.",
  sections: [
    ["proof", "Prove anything in this repository"],
    ["travel", "The forge at any decision"],
    ["theorems", "Machine-checked rules"],
  ],
  blurb: "FrankenGit answers carry Merkle proofs that anyone can check against a pinned authority head, in a browser or offline with fg verify-object.",
};

const plain = (s: string) => s.replace(/-/g, " ");

export const renderVerify = () =>
  chapterOpen(verify) +
  section({
    id: "proof",
    eyebrow: "Verified reads",
    title: "Prove anything in *this repository*.",
    kicker:
      "Pick an entry of the repository’s root tree. This page asks the live forge for a verified-read answer, and FrankenGit’s verifier, compiled into the page, walks the audit path from the object’s leaf to the closure root that the pinned head commits to. Download the answer and the same check runs offline.",
    more: ["Verified object reads", blob("docs/VERIFIED_OBJECT_READS.md")],
    body: figure({
      name: "proof",
      engine: "fgit-verified-read",
      todo: "Pick a file or directory. Then flip one bit, or prove them all.",
      room: [1100, 760, 640],
      body: `<div class="pv-files" role="group" aria-label="Entries of the root tree" data-files></div>
<div class="pv-grid"><div class="pv-left"><p class="micro">Audit path, leaf to root</p><ol class="pv-path" data-path aria-label="Sibling hashes, from the leaf up"></ol></div>
<div class="pv-right"><div class="pv-verdict" data-verdict aria-live="polite"></div><div data-facts></div>
<div class="acts"><button type="button" class="btn sm" data-flip aria-pressed="false">Flip one bit</button><button type="button" class="btn sm go" data-all>Prove all of them</button><span class="pv-bar" data-bar></span></div></div></div>
<div data-cmd></div>`,
    }),
  }) +
  section({
    id: "travel",
    eyebrow: "Time travel",
    title: "The forge at *any decision*.",
    kicker:
      "Refs, pull requests, issues, protection and check results all move through the same decision stream, so “the forge after decision 17” is one well-defined state. `fg at` opens it read-only. `fg bisect` searches the published states for the first one that matches: when an issue first closed, when a pull request merged, when a required job first failed.",
    more: ["Forge-state bisection", blob("docs/FORGE_STATE_BISECTION.md")],
    body:
      figure({
        name: "travel",
        todo: "Drag through the decisions. Then bisect for the first failing check.",
        kind: "model",
        source: ["model"],
        room: [700, 540, 480],
        note: "An invented history, animated. `fg bisect` searches published batch endpoints, so every state it reports is one the forge actually published.",
        body: `<div class="travel-ctl"><label for="travel-at" class="micro">Decision <output data-at-out>12</output> of <span data-total>20</span></label><input type="range" id="travel-at" min="1" max="20" value="12" data-at></div>
<div class="timeline" data-timeline aria-hidden="true"></div><ul class="tick-key" aria-hidden="true"><li class="ref">ref moved</li><li class="pr">pull request</li><li class="issue">issue</li><li class="check">check passed</li><li class="fail">check failed</li><li class="policy">protection changed</li></ul>
<div class="state" data-state aria-live="polite"></div>
<div class="bisect"><button type="button" class="btn sm go" data-bisect>Bisect: first failing <code>test</code> on main</button><ol class="probes" data-probes></ol></div>`,
      }) +
      terminal("The same question against a real node", [
        "$ fg bisect ./fgit-data TENANT_ID REPOSITORY_ID --trusted-local \\",
        "    --check-job test --check-ref refs/heads/main \\",
        "    --check-commit <native-object-id> --check-publisher <principal> \\",
        "    --check-graph <workflow-root> --check-conclusion failure",
        "$ fg bisect ./fgit-data TENANT_ID REPOSITORY_ID --trusted-local --pull 23 --state merged",
      ]),
  }) +
  section({
    id: "theorems",
    eyebrow: "Machine-checked claims",
    title: "The core rules, *machine-checked*.",
    kicker:
      "The rules that matter most are kept small: one terminal outcome per sealed transaction, one head replacement, root-last publication. Lean theorems check them in a contained model with three named boundary assumptions. Each claim is registered with its exact wording, and the registry demotes it automatically if the artifact behind it changes.",
    more: ["Proof inputs and toolchain", blob("proofs/fg041/README.md")],
    body: panel(
      `<table class="claims"><thead><tr><th scope="col">Claim</th><th scope="col">Status</th><th scope="col">Scope</th><th scope="col">Exact wording</th></tr></thead><tbody>${claims
        .map(
          (c) =>
            `<tr><th scope="row"><code>${c.id}</code></th><td><span class="status ${c.state}">${c.state}</span></td><td>${escape(
              c.scope.replace(/^fg041-lean-theorems?:/, "").replace(/,/g, ", ").replace(/_/g, " "),
            )}</td><td>${escape(plain(c.wording))}</td></tr>`,
        )
        .join("")}</tbody></table><p class="claims-note">Generated by <code>fgit-registry-check claims-status</code> into the README, and read from there when this site was built.</p>`,
      "claims-panel",
    ),
  }) +
  chapterClose;
