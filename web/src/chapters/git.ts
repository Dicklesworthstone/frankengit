import { evidence } from "../data";
import { blob, escape, forgeRepo } from "../layout";
import { chapterClose, chapterOpen, figure, section, seg, terminal, toggle, type Chapter } from "../parts";
import { measured } from "../samples";

export const git: Chapter = {
  id: "git",
  number: "03",
  label: "Stock Git, own engine",
  short: "Git",
  icon: "git",
  colour: "#5cc8ff",
  title: "Your Git client *doesn’t change*.",
  thesis:
    "FrankenGit speaks Git itself. Object hashing, pkt-lines, packs, deltas and DEFLATE are first-party Rust, with no C Git, libgit2 or zlib underneath. Every figure in this chapter runs that Rust in your browser, on this repository’s own objects and on the live forge’s own handshake.",
  sections: [
    ["identify", "One commit, byte for byte"],
    ["pack", "A pack, written and read in your tab"],
    ["wire", "The handshake, decoded live"],
    ["compat", `Measured against Git ${evidence.tierA.git}`],
  ],
  blurb: "FrankenGit implements Git object hashing, packs, deltas and the wire protocol in Rust, and measures itself against pinned upstream Git in SHA-1 and SHA-256.",
};

const kb = (n: number) => `${Math.round(n / 1000).toLocaleString("en-US")} KB`;
const ratio = measured.readmeBytes / measured.readmePackBytes;

const presets: [string, string][] = [
  ["commit", "This commit"],
  ["tree", "Its root tree"],
  ["swap", "Swap two headers"],
  ["letter", "Change one letter"],
  ["blob", "Type a blob"],
];

const identifyBody = `<div class="id-top">${seg("preset", "Object", presets, "commit")}</div>
<div class="id-grid">
<div class="id-src">
<p class="frame" aria-label="The bytes Git hashes: a header, a zero byte, then the body"><span class="hdr" data-hdr>commit 0</span><span class="nul" title="one zero byte">\\0</span><span class="tail" data-tail></span></p>
<label class="sr" for="id-body">Object body</label>
<textarea id="id-body" rows="9" spellcheck="false" autocomplete="off" data-body></textarea>
<div class="id-tree" data-tree hidden></div>
</div>
<div class="id-out">
<div class="id-hash sha1"><p class="id-alg">SHA-1 <span>40 hex · GitOidSha1</span><em data-match></em></p><code class="id-hex" data-sha1>…</code></div>
<div class="id-hash sha256"><p class="id-alg">SHA-256 <span>64 hex · GitOidSha256</span></p><code class="id-hex" data-sha256>…</code></div>
<p class="id-avalanche" data-avalanche aria-live="polite"></p>
<div class="id-verdicts">
<section class="id-v" data-v="strict"><p class="id-vh"><b>StrictCreate</b><span>what FrankenGit writes</span></p><div data-out></div></section>
<section class="id-v" data-v="import"><p class="id-vh"><b>GitCompatibleImport</b><span>what history may hold</span></p><div data-out></div></section>
</div>
</div>
</div>`;

const packBody = `<div class="pk-nums big-nums" data-nums>
<div><b>${measured.readmeVersions}</b><span>versions of README.md</span></div>
<div><b>${kb(measured.readmeBytes)}</b><span>of text, inflated</span></div>
<div class="hot"><b>${kb(measured.readmePackBytes)}</b><span>in one pack</span></div>
<div class="good"><b>${ratio.toFixed(1)}×</b><span>smaller, ${measured.readmeDeltas} deltas</span></div>
</div>
<div class="pk-scale" aria-hidden="true"><div class="pk-bar full"><i></i><span>${kb(measured.readmeBytes)} inflated</span></div><div class="pk-bar packed" style="--w:${((100 * measured.readmePackBytes) / measured.readmeBytes).toFixed(2)}%"><i></i><span>${kb(measured.readmePackBytes)} packed</span></div></div>
<ol class="pk-chain" data-chain aria-label="The versions in the pack, oldest first"></ol>
<div class="pk-tools">
<div class="pk-act"><p class="micro">Write it again</p><div class="acts"><button type="button" class="btn sm go" data-repack>Re-pack in this tab</button></div><p class="pk-res" data-repack-out aria-live="polite"></p></div>
<div class="pk-act"><p class="micro">Damage it</p><div class="pk-map" data-map role="slider" tabindex="0" aria-label="Byte to damage" aria-valuemin="0" aria-valuemax="${measured.readmePackBytes - 1}" aria-valuenow="20000"><div class="pk-map-segs" data-segs></div><i class="pk-cursor" data-cursor></i></div><div class="acts"><button type="button" class="btn sm" data-flip>Flip one bit at byte <b data-at>20,000</b></button><button type="button" class="btn sm" data-attack="huge">Claim a 3 GiB object</button><button type="button" class="btn sm" data-attack="count">Claim 4 billion objects</button></div></div>
</div>
<div class="pk-verdict" data-verdict aria-live="polite" hidden></div>`;

const wireBody = `<div class="wr-top">${seg("proto", "Protocol", [["v0", "Protocol v0"], ["v2", "Protocol v2"]], "v0")}<span class="origin" data-origin>fetching…</span>${toggle("corrupt", "Corrupt a length byte")}</div>
<div class="wr-grid">
<ol class="wr-packets" data-packets aria-label="Packets, in order"></ol>
<aside class="wr-side"><div class="big-nums wr-nums" data-nums></div><div class="wr-parsed" data-parsed></div></aside>
</div>`;

export const renderGit = () =>
  chapterOpen(git) +
  section({
    id: "identify",
    eyebrow: "Object identity",
    title: "Git’s ids, *byte for byte*.",
    kicker:
      "This is the commit this site was built from, hashed in your tab by `fgit-git-object`, the same parser that admits an object from a push. Its SHA-1 is the id Git gives it. Swap two header lines and the strict profile refuses the object, because FrankenGit never writes that shape; the import profile still reads it, because old history may hold it.",
    more: ["The object model", blob("crates/fgit-git-object/src/lib.rs")],
    body: figure({
      name: "identify",
      engine: "fgit-git-object",
      todo: "Pick an object or edit the bytes. Both ids and both verdicts update as you type.",
      room: [980, 760, 620],
      note: "Git hashes `<type> <length>\\0` followed by the body. SHA-1 and SHA-256 ids are separate Rust types in FrankenGit (`GitOidSha1`, `GitOidSha256`), so code that compares one with the other does not compile.",
      body: identifyBody,
    }),
  }) +
  section({
    id: "pack",
    eyebrow: "Packs and deltas",
    title: `${kb(measured.readmeBytes)} of history in *a ${kb(measured.readmePackBytes)} pack*.`,
    kicker: `When this site was built, \`fgit-pack\` packed the last ${measured.readmeVersions} versions of this repository’s README into one pack: the oldest whole, each later one as a delta against the one before. Your browser just read that pack back the way the forge admits a push, inflating every entry, resolving every delta and checking every id against Git’s.`,
    more: ["The pack design", blob("crates/fgit-pack/src/lib.rs")],
    body: figure({
      name: "pack",
      engine: "fgit-pack",
      todo: "Re-pack it in your tab, or damage one byte and see which check catches it.",
      room: [1180, 900, 760],
      note: "The writer is deterministic: the same objects in the same order give the same bytes and the same checksum, on any machine. Every refusal is decided from bounded input, before the bytes reach anything that could see them.",
      body: packBody,
    }),
  }) +
  section({
    id: "wire",
    eyebrow: "Wire protocol",
    title: "The handshake, *decoded live*.",
    kicker:
      "Every `git clone` starts by asking `info/refs` what the server has. Your browser just asked the live forge, and `fgit-wire` decoded the answer packet by packet, then encoded it again to the same bytes.",
    more: ["The wire protocol", blob("crates/fgit-wire/src/lib.rs")],
    body: figure({
      name: "wire",
      engine: "fgit-wire",
      todo: "Switch protocol versions, or corrupt one length byte.",
      room: [980, 720, 600],
      note: "Each pkt-line starts with its own length as four hex digits, counting those four. `0000` is a flush. Protocol v2 replaces the ref list with a list of commands, and the client asks for refs separately.",
      body: wireBody,
    }),
  }) +
  section({
    id: "compat",
    eyebrow: "Differential testing",
    title: `Measured against *Git ${evidence.tierA.git}*.`,
    kicker: `Tier A runs stock Git ${evidence.tierA.git} against FrankenGit over \`git://\`, in SHA-1 and SHA-256, across ${evidence.tierA.histories} repository histories. The optimized \`${evidence.tierA.binary}\` binary passed all ${evidence.tierA.rows} rows and all ${evidence.tierA.checks} checks.`,
    more: ["The compatibility matrix", blob("docs/GIT_COMPATIBILITY_MATRIX.md")],
    body:
      `<div class="compat reveal"><div class="tier"><p class="micro">Tier A · <code>${escape(evidence.tierA.binary)}</code></p><p class="tier-n"><b>${evidence.tierA.rows}<small>/${evidence.tierA.rows}</small></b><span>rows</span></p><p class="tier-n"><b>${evidence.tierA.checks}<small>/${evidence.tierA.checks}</small></b><span>checks</span></p><p class="tier-n"><b>2</b><span>hash formats</span></p><p class="receipt">Stock Git ${evidence.tierA.git} over <code>git://</code>, ${evidence.tierA.histories} histories</p><p class="receipt">Receipt SHA-256 <code title="${evidence.tierA.receipt}">${evidence.tierA.receipt.slice(0, 8)}…${evidence.tierA.receipt.slice(-8)}</code></p></div>
<ul class="witnessed"><li><b>Push into a pull request.</b> A stock Git push refreshed an existing pull request, and a protected fast-forward required a successful check at the exact new tip. Two Linux machines ran it in both hash formats.</li><li><b>Mirror the whole project.</b> Stock Git mirrored this project’s ${evidence.mirror.gb} GB history over raw Git, smart HTTP and SSH. Every mirror returned all ${evidence.mirror.objects} object ids and passed strict <code>fsck</code>.</li><li><b>Restore from a signed backup.</b> A signed repository backup restored the original Git files and issue history on a second machine.</li></ul></div>` +
      terminal("Clone from the live forge, or run Tier A yourself", [
        "# The live forge serves this repository over smart HTTP",
        `$ git clone --depth 1 https://frankengit.com${forgeRepo}`,
        "# Tier A builds the executable and writes tier_a_receipt.json",
        "$ export CARGO_TARGET_DIR=/data/frankengit-targets/my-pane",
        "$ ./scripts/verify.sh tier-a",
      ]),
  }) +
  chapterClose;
