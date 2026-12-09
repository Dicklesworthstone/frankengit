/**
 * Renders the link-preview images in media/share/: 1200x630 PNGs for the overview, each chapter
 * and the forge lobby, drawn with the site's own fonts and chapter colours. They are checked in so
 * that a build needs no browser; run `site.sh share` after changing a chapter title.
 *
 *   bun src/share.ts [--replace]
 *
 * An existing image that would change is left alone and reported unless --replace is given.
 * Browser: the installed Google Chrome, or SMOKE_CHANNEL / SMOKE_EXECUTABLE as for smoke.ts.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { chromium } from "playwright-core";
import { chapters } from "./home";

const root = resolve(import.meta.dir, "..");
const dir = join(root, "media/share");
const replace = process.argv.includes("--replace");

interface Card {
  name: string;
  eyebrow: string;
  /** One phrase in *asterisks* is drawn in the card's colour, as on the pages. */
  title: string;
  colour: string;
}
const cards: Card[] = [
  { name: "home", eyebrow: "A Git-compatible forge", title: "A Git forge that can’t *disagree with itself*.", colour: "#3ee0b0" },
  ...chapters.map((c) => ({ name: c.id, eyebrow: `${c.number} · ${c.label}`, title: c.title, colour: c.colour })),
  { name: "forge", eyebrow: "Live · read-only", title: "The forge, *serving itself*.", colour: "#3ee0b0" },
];

const font = (pkg: string, file: string) =>
  readFileSync(join(root, "node_modules/@fontsource-variable", pkg, "files", `${file}.woff2`)).toString("base64");
const inter = font("inter", "inter-latin-opsz-normal");
const mono = font("jetbrains-mono", "jetbrains-mono-latin-wght-normal");
const icon = readFileSync(join(root, "static/icon.svg"), "utf8");
const escape = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

function html(card: Card) {
  const title = escape(card.title).replace(/\*(.+?)\*/g, "<em>$1</em>");
  return `<!doctype html><html><head><meta charset="utf-8"><style>
@font-face { font-family: Inter; src: url(data:font/woff2;base64,${inter}) format("woff2"); font-weight: 100 900; }
@font-face { font-family: Mono; src: url(data:font/woff2;base64,${mono}) format("woff2"); font-weight: 100 800; }
* { margin: 0; box-sizing: border-box; }
body { position: relative; width: 1200px; height: 630px; overflow: hidden; color: #eef2f8; background: #05070b; font-family: Inter; --c: ${card.colour}; }
.glow { position: absolute; inset: 0; background:
  radial-gradient(760px 460px at 92% -8%, color-mix(in srgb, var(--c) 26%, transparent), transparent 70%),
  radial-gradient(620px 420px at -4% 108%, rgb(255 138 61 / 0.13), transparent 70%); }
.grid { position: absolute; inset: 0;
  background-image: linear-gradient(rgb(255 255 255 / 0.04) 1px, transparent 1px), linear-gradient(90deg, rgb(255 255 255 / 0.04) 1px, transparent 1px);
  background-size: 48px 48px; -webkit-mask-image: radial-gradient(ellipse 80% 90% at 75% 20%, #000 10%, transparent 75%); }
.wrap { position: absolute; inset: 64px 80px 58px; display: flex; flex-direction: column; }
.brand { display: flex; align-items: center; gap: 18px; font-size: 32px; font-weight: 720; letter-spacing: -0.02em; }
.brand svg { width: 56px; height: 56px; }
.eyebrow { margin-top: auto; font: 600 23px/1 Mono; letter-spacing: 0.14em; text-transform: uppercase; color: var(--c); }
h1 { margin-top: 22px; max-width: 1020px; font-size: 78px; line-height: 1.03; font-weight: 800; letter-spacing: -0.045em; text-wrap: balance; }
h1 em { font-style: normal; color: var(--c); }
.foot { display: flex; justify-content: space-between; margin-top: 44px; padding-top: 24px; border-top: 1px solid rgb(255 255 255 / 0.1); font: 500 22px/1 Mono; color: #97a5ba; }
.foot b { color: #eef2f8; font-weight: 600; }
.edge { position: absolute; left: 0; right: 0; bottom: 0; height: 6px; background: linear-gradient(90deg, var(--c), color-mix(in srgb, var(--c) 0%, transparent)); }
</style></head><body><div class="glow"></div><div class="grid"></div><div class="wrap">
<div class="brand">${icon}FrankenGit</div>
<p class="eyebrow">${escape(card.eyebrow)}</p>
<h1>${title}</h1>
<div class="foot"><b>frankengit.com</b><span>Written in Rust · source-available</span></div>
</div><div class="edge"></div></body></html>`;
}

mkdirSync(dir, { recursive: true });
const browser = await chromium.launch(
  process.env.SMOKE_EXECUTABLE ? { executablePath: process.env.SMOKE_EXECUTABLE } : { channel: process.env.SMOKE_CHANNEL ?? "chrome" },
);
const kept: string[] = [];
try {
  const page = await browser.newPage({ viewport: { width: 1200, height: 630 }, deviceScaleFactor: 1 });
  for (const card of cards) {
    await page.setContent(html(card), { waitUntil: "load" });
    await page.evaluate(() => document.fonts.ready);
    const png = await page.screenshot({ type: "png" });
    const file = join(dir, `${card.name}.png`);
    if (existsSync(file) && !replace) {
      if (!readFileSync(file).equals(png)) kept.push(card.name);
      continue;
    }
    writeFileSync(file, png);
    console.log(`share: wrote media/share/${card.name}.png (${Math.round(png.length / 1024)} KiB)`);
  }
} finally {
  await browser.close();
}
if (kept.length) {
  console.error(`share: left ${kept.join(", ")} unchanged although the new render differs; rerun with --replace to update them.`);
  process.exit(1);
}
