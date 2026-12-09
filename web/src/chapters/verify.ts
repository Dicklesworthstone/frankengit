import { claims } from "../data";
import { blob, escape } from "../layout";
import { chapterClose, chapterOpen, figure, panel, section, terminal, type Chapter } from "../parts";

export const verify: Chapter = {
  id: "verify",
  number: "05",
  label: "Check it yourself",
  short: "Verify",
  icon: "proof",
  colour: "#3ee0b0",
  title: "Check the server’s answers *offline*.",
  thesis:
    "A FrankenGit answer can carry a proof tied to an authority head you hold yourself. Object proofs verify on your machine with `fg verify-object`, with no server involved. Because history is an immutable stream of decisions, the whole forge as it stood after any decision is a defined thing you can open and search. Contained Lean theorems check the core publication rules inside a stated model.",
  sections: [
    ["proof", "Verify an object without the server"],
    ["travel", "The forge at any decision"],
    ["theorems", "What the theorems cover"],
  ],
  blurb: "FrankenGit object proofs verify offline against an authority head you hold, and the forge's state after any past decision can be opened and bisected.",
};

const plain = (s: string) => s.replace(/-/g, " ");

export const renderVerify = () =>
  chapterOpen(verify) +
  section({
    id: "proof",
    eyebrow: "Verified reads",
    title: "Verify an object *without the server*.",
    kicker:
      "Save the head from a read you trust. Later, any server or mirror can hand you an object answer with a Merkle proof, and you check it against that head on your own machine. A proof shows that the object is, or is not, in the set the head admitted. It says nothing about freshness or whether a branch still reaches it, and the result says so.",
    more: ["Verified object reads", blob("docs/VERIFIED_OBJECT_READS.md")],
    body:
      figure({
        name: "proof",
        todo: "Pick an object to prove, then verify it. Flip one bit of the proof and verify again.",
        kind: "model",
        source: ["browser"],
        room: [760, 560, 520],
        note:
          "A model of membership proofs using your browser’s SHA-256 over eight made-up objects. FrankenGit’s real proofs use its own canonical V2 envelope, which also binds the repository, hash domain, query and closure witness.",
        body: `<div class="proof-ctl"><p class="micro">Object to prove</p><div class="pick" role="group" aria-label="Object to prove" data-pick></div></div>
<div class="tree-wrap"><svg class="tree" viewBox="0 0 640 300" role="img" aria-label="A Merkle tree over eight objects" data-tree></svg></div>
<div class="proof-acts"><button type="button" class="btn sm go" data-verify>Verify against my head</button><button type="button" class="btn sm" data-tamper aria-pressed="false">Flip one bit of the proof</button></div>
<div class="proof-out" aria-live="polite" data-out></div>`,
      }) +
      terminal("Verify a saved proof, offline", [
        "$ fg verify-object \\",
        "    --input object-proof.bin \\",
        "    --trusted-head 'alg:1:<trusted-head-digest>' \\",
        "    --oid 'sha256:<64-lowercase-hex>'",
        '# prints verified_object: exists, membership_scope "cumulative_admitted_closure",',
        "# freshness_verified: false, reachability_verified: false",
      ]),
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
        note:
          "A worked example with an invented history. The real `fg bisect` searches published batch endpoints only, because an atomic batch with several decisions has one observable result; it refuses a range that starts or ends inside a batch rather than inventing a state.",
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
    title: "What the theorems *cover*.",
    kicker:
      "The rules that matter most are kept small: one terminal outcome per sealed transaction, one head replacement, root-last publication. Lean theorems check those rules inside a contained model under three named boundary assumptions. They are not a proof of the Rust implementation, and the claim registry demotes a claim automatically if the artifact behind it changes.",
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
