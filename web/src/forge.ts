/**
 * /forge/: the lobby for the live forge. The forge itself is FrankenGit's own `fg serve-http` and
 * browser interface, reached at /forge/frankengit.git/ through worker.js and a Cloudflare Tunnel.
 * Its discovery page needs the site root, so this page stands in for it and links into the real UI.
 */
import { revision } from "./data";
import { blob, forgeRepo } from "./layout";
import { icon, terminal } from "./parts";

export const forgeTitle = "Live forge";

const pages: [path: string, label: string, what: string][] = [
  ["ui/", "Source", "Browse the tree at any branch or tag, read files byte for byte, and download a directory as an archive"],
  ["ui/history/", "History", "Commit log, with blame and diffs"],
  ["ui/search/", "Search", "Literal, regex, word and symbol search over the indexed tip"],
  ["ui/branches/", "Branches", "Every branch with its tip"],
  ["ui/tags/", "Tags", "Every tag and its target"],
  ["ui/issues/", "Issues", "The native tracker. Empty: this project tracks work in .beads/ files"],
  ["ui/pulls/", "Pull requests", "Native review and merge. Empty: changes land on main by push"],
];

export function forgeBody() {
  return `<section class="forge-hero"><div class="wrap">
<p class="kick"><span class="live-dot" aria-hidden="true"></span>Live · read-only</p>
<h1 class="d2">The forge, <em class="g">serving itself</em>.</h1>
<p class="lede">This is FrankenGit’s own HTTP server and browser interface, <code>fg serve-http</code>, serving this project’s repository. The pages below are the forge’s own HTML, scripts and stylesheet. This site adds one line at the top and supplies a read-only token, so you can browse and clone but not push. It runs on one machine behind a Cloudflare tunnel.</p>
<div class="forge-status" data-fig="forge" aria-live="polite"><span class="dot"></span><span data-forge-text>Checking the forge…</span></div>
<ul class="forge-pages">${pages
    .map(([path, label, what]) => `<li><a href="${forgeRepo}/${path}"><b>${label}</b><span>${what}</span>${icon("right")}</a></li>`)
    .join("")}</ul>
</div></section>
<section class="forge-more"><div class="wrap forge-grid">
<div><h2 class="d3">Clone it with <em class="g">stock Git</em>.</h2><p class="kicker">The same server speaks smart HTTP. Your Git client talks to FrankenGit’s own pack writer and checks what it receives like any other clone. Ask for the latest commit: one pack of the whole history takes this server longer than its fixed 300-second transfer budget, so it refuses that request rather than run over.</p>${terminal("Clone from the live forge", [
    `$ git clone --depth 1 https://frankengit.com${forgeRepo}`,
    "$ cd frankengit && git fsck --strict",
  ])}</div>
<div><h2 class="d3">What is running.</h2><dl class="built"><div><dt>Server</dt><dd><code>fg serve-http</code>, built from this repository. The status line above reads its branches and tags live</dd></div><div><dt>Access</dt><dd>Each page asks for a token. This site fills the field with a placeholder and hides it; its Worker replaces the credential on every request with one that can only read</dd></div><div><dt>Limits</dt><dd>16 requests at a time, the most <code>--max-in-flight</code> allows; pushes are refused because the token only reads</dd></div><div><dt>This page built at</dt><dd><code>${revision.commit.slice(0, 12)}</code></dd></div></dl>
<p class="kicker small">The HTTP server is loopback-only by design; TLS and the public address come from Cloudflare. Supported team deployment is still open work: see <a class="txt" href="${blob("docs/REALITY_CHECK_AND_BRIDGE_PLAN.md")}">the reality check</a>.</p></div>
</div></section>`;
}
