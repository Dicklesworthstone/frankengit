/**
 * Builds the site into OUT_DIR (scripts/site.sh gives every build a fresh directory outside the
 * checkout). Nothing here deletes files: an existing, non-empty OUT_DIR is refused.
 */
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { revision } from "./data";
import { forgeBody, forgeTitle } from "./forge";
import { chapters, home, homeNav } from "./home";
import { origin, shell, type Shell } from "./layout";
import { icon } from "./parts";
import { engineBytes, samples } from "./samples";

const root = resolve(import.meta.dir, "..");
const out = resolve(root, process.env.OUT_DIR ?? "out");
if (existsSync(out) && readdirSync(out).length) throw Error(`${out} is not empty. Build into a new directory (scripts/site.sh build does).`);
mkdirSync(out, { recursive: true });

function emit(path: string, data: string | Uint8Array) {
  const dest = join(out, path);
  mkdirSync(dirname(dest), { recursive: true });
  writeFileSync(dest, data);
}
const hash = (data: string | Uint8Array) => Bun.hash(data).toString(16).padStart(16, "0").slice(0, 10);

/* ---------- Styles ---------- */
// The shared components, then one file per chapter, so that chapters can be written independently.
const styles = join(root, "src/styles");
const css = [
  readFileSync(join(root, "static/home.css"), "utf8"),
  ...readdirSync(styles)
    .filter((f) => f.endsWith(".css"))
    .sort()
    .map((f) => `/* ---------- ${f} ---------- */\n` + readFileSync(join(styles, f), "utf8")),
].join("\n");
const homeCss = `/home.${hash(css)}.css`;
emit(homeCss, css);

const versions = new Map<string, string>();
/** A static file's address, with its content hash. */
function asset(file: string) {
  if (!versions.has(file)) versions.set(file, `${file}?v=${hash(readFileSync(join(root, "static", file)))}`);
  return versions.get(file)!;
}

/* ---------- The engine and its inputs ---------- */
// FrankenGit's crates as WebAssembly (web/engine), and the real inputs its figures start from
// (src/samples.ts). Content-hashed, so a deploy never mixes two versions.
const engineUrl = `/wasm/fgit-web.${hash(engineBytes)}.wasm`;
emit(engineUrl, engineBytes);
const sampleUrls: Record<string, string> = {};
for (const [name, { data, ext }] of Object.entries(samples)) {
  sampleUrls[name] = `/data/${name}.${hash(data)}.${ext}`;
  emit(sampleUrls[name]!, data);
}

/* ---------- Scripts ---------- */
// Every module in src/figures/ draws the figure of the same name, except lib.ts and files starting with "_".
const figureDir = join(root, "src/figures");
const figureNames = readdirSync(figureDir)
  .filter((f) => f.endsWith(".ts") && !f.startsWith("_") && f !== "lib.ts" && !f.endsWith(".test.ts"))
  .map((f) => f.slice(0, -3))
  .sort();
const figuresModule = `export const figures = {\n${figureNames
  .map((n) => `  ${JSON.stringify(n)}: () => import(${JSON.stringify(join(figureDir, `${n}.ts`))}),`)
  .join("\n")}\n};\n`;
const bundle = await Bun.build({
  plugins: [
    {
      name: "figures",
      setup(b) {
        b.onResolve({ filter: /^virtual:figures$/ }, () => ({ path: "virtual:figures", namespace: "figures" }));
        b.onLoad({ filter: /.*/, namespace: "figures" }, () => ({ contents: figuresModule, loader: "js" }));
      },
    },
  ],
  entrypoints: [join(root, "src/client/home.ts")],
  target: "browser",
  format: "esm",
  splitting: true,
  minify: true,
  define: {
    FG_WEB_WASM: JSON.stringify(engineUrl),
    FG_WEB_BYTES: String(engineBytes.length),
    FG_SAMPLES: JSON.stringify(sampleUrls),
  },
  naming: { entry: "[name]-[hash].[ext]", chunk: "[name]-[hash].[ext]" },
});
if (!bundle.success) throw new AggregateError(bundle.logs, "The figures did not bundle");
let client = "";
for (const file of bundle.outputs) {
  const path = `/assets/${file.path.replace(/^\.?\//, "")}`;
  if (file.kind === "entry-point") client = path;
  emit(path, new Uint8Array(await file.arrayBuffer()));
}

/* ---------- Pages ---------- */
// The overview, and one page per chapter: the same document opened at that chapter, with its own
// title, description and share image (media/share/<id>.png, from src/share.ts).
function share(name: string, alt: string): Shell["share"] {
  const file = (n: string) => {
    const path = `/media/share/${n}.png`;
    const disk = join(root, path);
    return existsSync(disk) ? `${path}?v=${hash(readFileSync(disk))}` : undefined;
  };
  return { src: file(name) ?? file("home") ?? "/media/share/home.png", alt };
}
const js = `<script>document.documentElement.classList.add("js")</script>`;
const head = `${js}<link rel="stylesheet" href="${homeCss}"><link rel="modulepreload" href="${client}"><script type="module" src="${client}" onerror="document.documentElement.classList.remove('js')"></script>`;
const page = (o: Omit<Shell, "version">) => emit(`${o.path}index.html`, shell({ ...o, version: asset }));
const plain = (s: string) => s.replace(/\*|`/g, "").replace(/\[(.+?)\]\(.+?\)/g, "$1");
const body = home();
page({
  path: "/",
  share: share("home", "FrankenGit: a Git forge that can’t disagree with itself. A chain of repository decisions with the authority head lit in orange."),
  title: "FrankenGit · A Git forge that can’t disagree with itself",
  body,
  nav: homeNav,
  head,
});
for (const c of chapters) {
  page({
    path: `/${c.id}/`,
    share: share(c.id, `${c.number} ${c.label}: ${plain(c.title)}`),
    title: c.label,
    description: plain(c.blurb),
    body,
    nav: homeNav,
    head,
    start: c.id,
  });
}
page({
  path: "/forge/",
  share: share("forge", "The live FrankenGit forge, serving its own repository."),
  title: forgeTitle,
  description: "FrankenGit’s own HTTP server and browser interface, serving this project’s repository read-only at frankengit.com/forge.",
  body: forgeBody(),
  head: `${js}<link rel="stylesheet" href="${homeCss}"><script type="module" src="${client}"></script>`,
  solid: true,
});
emit(
  "404.html",
  shell({
    path: "/404/",
    share: share("home", "FrankenGit"),
    title: "Page not found",
    body: `<section class="missing"><div class="wrap"><p class="kick"><span class="joint on" aria-hidden="true"></span>RepositoryUnknown · 0x0009</p><h1 class="d2">No decision <em class="g">published this page</em>.</h1><p class="lede">The address doesn’t name anything on this site, and nothing was changed by asking for it.</p><div class="cta"><a class="btn go" href="/">Go to the overview${icon("right")}</a><a class="btn live" href="/forge/"><span class="live-dot" aria-hidden="true"></span>Open the live forge</a></div></div></section>`,
    head: `${js}<link rel="stylesheet" href="${homeCss}">`,
    solid: true,
    version: asset,
  }),
);

/* ---------- Files ---------- */
cpSync(join(root, "static"), out, { recursive: true, filter: (from) => !from.endsWith("home.css") });
if (existsSync(join(root, "media"))) cpSync(join(root, "media"), join(out, "media"), { recursive: true });
for (const [font, pkg, file] of [
  ["inter-latin", "inter", "inter-latin-opsz-normal"],
  ["mono-latin", "jetbrains-mono", "jetbrains-mono-latin-wght-normal"],
] as const) {
  const dir = join(root, "node_modules/@fontsource-variable", pkg);
  emit(`fonts/${font}.woff2`, readFileSync(join(dir, "files", `${file}.woff2`)));
  emit(`fonts/${pkg}-license.txt`, readFileSync(join(dir, "LICENSE")));
}
emit(
  "sitemap.xml",
  `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${["/", ...chapters.map((c) => `/${c.id}/`), "/forge/"]
    .map((p) => `<url><loc>${origin}${p}</loc></url>`)
    .join("")}</urlset>`,
);
emit("robots.txt", `User-agent: *\nAllow: /\nDisallow: /forge/frankengit.git/\nSitemap: ${origin}/sitemap.xml\n`);
emit(
  "_headers",
  // Content-hashed names never change meaning. The fonts keep fixed names (site.css and the preload
  // point at them), so they are cached for a week rather than forever.
  ["/assets/*", "/home.*", "/wasm/*", "/data/*"].map((p) => `${p}\n  Cache-Control: public, max-age=31536000, immutable\n`).join("") +
    "/fonts/*\n  Cache-Control: public, max-age=604800\n",
);
emit("version.json", JSON.stringify({ commit: revision.commit, date: revision.date, client }) + "\n");
console.log(`Built ${out} at ${revision.commit.slice(0, 12)}; engine ${engineUrl}; client ${client}.`);
