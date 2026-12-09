import { clones, evidence } from "../data";
import { blob, forgeRepo, escape } from "../layout";
import { chapterClose, chapterOpen, figure, section, seg, terminal, type Chapter } from "../parts";

export const git: Chapter = {
  id: "git",
  number: "03",
  label: "Stock Git, own engine",
  short: "Git",
  icon: "git",
  colour: "#5cc8ff",
  title: "Your Git client *doesn’t change*.",
  thesis:
    "FrankenGit speaks the Git protocols itself. Pkt-line, upload-pack, receive-pack, packs, deltas and DEFLATE are all first-party Rust, and so are the SHA-1 and SHA-256 that name every object. No C Git, libgit2 or zlib runs underneath. Compatibility is measured against pinned upstream Git, row by row, in both hash formats.",
  sections: [
    ["compat", "Measured against Git 2.54.0"],
    ["oid", "Two hash formats, two types"],
    ["cost", "What it costs today"],
  ],
  blurb: "FrankenGit implements the Git wire protocols, packs and object hashing in Rust, and measures itself against pinned upstream Git in SHA-1 and SHA-256.",
};

/* ---------- The clone-cost chart, drawn at build time from the reality check's table ---------- */
function costChart() {
  const groups = new Map<string, typeof clones>();
  for (const c of clones) {
    const key = c.stock ? "stock" : c.at;
    groups.set(key, [...(groups.get(key) ?? []), c]);
  }
  const metrics = [
    ["wall", "Clone wall time", "s"],
    ["cpu", "Server CPU", "s"],
    ["rss", "Server peak memory", "MiB"],
  ] as const;
  const value = (c: (typeof clones)[number], m: (typeof metrics)[number][0]) => (m === "rss" ? c.rss / 1024 : c[m]);
  const rows = [...groups].map(([key, list]) => {
    const title = key === "stock" ? "Stock <code>git daemon</code>" : `FrankenGit at <code>${key}</code>`;
    const order = ["raw Git", "smart HTTP", "SSH"];
    const bars = [...list]
      .sort((a, b) => (a.stock || b.stock ? 0 : order.indexOf(a.transport) - order.indexOf(b.transport)))
      .map((c) => {
        const label = c.stock ? c.label.replace("Stock raw Git, ", "") : c.transport;
        const cells = metrics
          .map(([m, , unit]) => {
            const max = Math.max(...clones.map((x) => value(x, m)));
            const v = value(c, m);
            // The longest bar stops short of the edge so its label still fits.
            const pct = Math.max(0.6, (v / max) * 86);
            const shown = unit === "MiB" ? `${Math.round(v)} MiB` : `${v >= 100 ? Math.round(v) : v.toFixed(1)} s`;
            return `<span class="cbar m-${m}" style="--w:${pct.toFixed(2)}%"><i></i><b>${shown}</b></span>`;
          })
          .join("");
        return `<li class="${c.stock ? "stock" : "native"}"><span class="who">${escape(label)}</span><span class="track">${cells}</span></li>`;
      })
      .join("");
    return `<li class="group"><p class="g-title">${title}</p><ol>${bars}</ol></li>`;
  });
  return `<div class="cost-ctl">${seg(
    "metric",
    "Measure",
    metrics.map(([m, label]) => [m, label]),
    "wall",
  )}</div><ol class="cost" data-metric="wall">${rows.join("")}</ol>`;
}

const best = clones.filter((c) => c.at === evidence.mirror.at);
const fastest = Math.min(...best.map((c) => c.wall));
const slowest = Math.max(...best.map((c) => c.wall));
const stock = clones.filter((c) => c.stock).map((c) => c.wall);

export const renderGit = () =>
  chapterOpen(git) +
  section({
    id: "compat",
    eyebrow: "Differential testing",
    title: `Measured against *Git ${evidence.tierA.git}*.`,
    kicker: `Tier A runs stock Git ${evidence.tierA.git} against FrankenGit over \`git://\`, in SHA-1 and SHA-256, across ${evidence.tierA.histories} repository histories. On November 24 the optimized \`${evidence.tierA.binary}\` binary passed all ${evidence.tierA.rows} rows and all ${evidence.tierA.checks} checks. An earlier binary, \`a184cab0\`, passed 18 of 18 on one Linux worker and 10 of 18 on another. Both affected histories later passed on both workers, and that discrepancy is still unexplained.`,
    more: ["The compatibility matrix", blob("docs/GIT_COMPATIBILITY_MATRIX.md")],
    body:
      `<div class="compat reveal"><div class="tier"><p class="micro">Tier A · <code>${evidence.tierA.binary}</code></p><p class="tier-n"><b>${evidence.tierA.rows}<small>/${evidence.tierA.rows}</small></b><span>rows</span></p><p class="tier-n"><b>${evidence.tierA.checks}<small>/${evidence.tierA.checks}</small></b><span>checks</span></p><p class="tier-n"><b>2</b><span>hash formats</span></p><p class="receipt">Stock Git ${evidence.tierA.git} over <code>git://</code>, ${evidence.tierA.histories} histories</p><p class="receipt">Receipt SHA-256 <code>f6bfd526…63f1a7b5</code></p></div>
<ul class="witnessed"><li><b>Push into a pull request.</b> A stock Git push refreshed an existing pull request, and a protected fast-forward required a successful check at the exact new tip. Two Linux machines ran it in both hash formats.</li><li><b>Mirror the whole project.</b> Stock Git mirrored this project’s ${evidence.mirror.gb} GB history over raw Git, smart HTTP and SSH. Every mirror returned all ${evidence.mirror.objects} object IDs and passed strict <code>fsck</code>.</li><li><b>Restore from a signed backup.</b> A signed repository backup restored the original Git files and issue history on a second machine.</li></ul></div>` +
      terminal("Clone from the live forge, or run Tier A yourself", [
        "# The live forge serves this repository read-only over smart HTTP.",
        "# Full history is over its 300 s pack budget for now; take the tip.",
        `$ git clone --depth 1 https://frankengit.com${forgeRepo}`,
        "# Tier A builds the executable and writes tier_a_receipt.json",
        "$ export CARGO_TARGET_DIR=/data/frankengit-targets/my-pane",
        "$ ./scripts/verify.sh tier-a",
      ]),
  }) +
  section({
    id: "oid",
    eyebrow: "Object identity",
    title: "Two hash formats, *two types*.",
    kicker:
      "Git names an object by hashing a short header and its bytes. Type below and your browser computes the blob ID both ways. FrankenGit keeps SHA-1 and SHA-256 IDs as different Rust types, so code that compares one with the other does not compile. That is claim `CLM-007`: at `8c71b850`, four same-format cases compiled and four crossed cases failed with error `E0308`.",
    more: ["Native object types", blob("crates/fgit-types/src/native.rs")],
    body: figure({
      name: "oid",
      todo: "Type anything. Both IDs update as you type; they match what `git hash-object` prints.",
      kind: "live",
      source: ["browser"],
      room: [560, 420, 400],
      note: "The framing is `blob <length>\\0` followed by the bytes, in UTF-8. FrankenGit computes these with its own FIPS 180-4 cores in `fgit-crypto`, and SHA-1 repositories can route identity through a collision-detecting profile that fails closed.",
      body: `<label class="sr" for="oid-in">Blob content</label><textarea id="oid-in" rows="3" spellcheck="false" data-in>hello, world\n</textarea>
<p class="frame" aria-label="Bytes that are hashed"><span class="hdr" data-hdr>blob 13</span><span class="nul">\\0</span><span class="body" data-body>hello, world\\n</span></p>
<dl class="ids"><div class="sha1"><dt>SHA-1 <span>GitOidSha1 · 40 hex</span></dt><dd><code data-sha1>…</code></dd></div><div class="sha256"><dt>SHA-256 <span>GitOidSha256 · 64 hex</span></dt><dd><code data-sha256>…</code></dd></div></dl>
<p class="cmp" data-cmp><code>sha1 == sha256</code> <span class="no">error[E0308]: mismatched types</span></p>`,
    }),
  }) +
  section({
    id: "cost",
    eyebrow: "Honest numbers",
    title: "What it costs *today*.",
    kicker: `Correctness came first, and the clone times show it. On a ${evidence.mirror.gb} GB history of ${evidence.mirror.objects} objects, stock \`git daemon\` served a mirror in ${Math.min(...stock).toFixed(1)} to ${Math.max(...stock).toFixed(1)} seconds. FrankenGit’s fastest build, \`${evidence.mirror.at}\`, took ${fastest.toFixed(0)} to ${slowest.toFixed(0)} seconds and far more CPU, mostly because a first clone still verifies the selected object bodies against canonical storage. Earlier builds took over 400.`,
    more: ["The measured runs", blob("docs/REALITY_CHECK_AND_BRIDGE_PLAN.md")],
    body: figure({
      name: "cost",
      todo: "Switch between wall time, server CPU and server memory.",
      kind: "recorded",
      source: ["reality"],
      note: "Same corpus, same stock Git 2.54.0 client, same Linux host, which was also compiling other work during some runs. Every run returned the identical original pack and passed strict `fsck`. A faster clone is not claimed; it is tracked as open work.",
      body: costChart(),
    }),
  }) +
  chapterClose;
