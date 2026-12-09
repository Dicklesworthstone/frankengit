import { icon } from "./parts";

export const origin = "https://frankengit.com";
/** Where this build is served. Link previews are fetched from here; the canonical address is always `origin`. */
export const host = process.env.SITE_ORIGIN?.replace(/\/$/, "") || origin;
export const repo = "https://github.com/Dicklesworthstone/frankengit";
export const blob = (path: string) => `${repo}/blob/main/${path}`;
export const planUrl = blob("COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENGIT.md");
export const readmeUrl = `${repo}#readme`;
export const realityUrl = blob("docs/REALITY_CHECK_AND_BRIDGE_PLAN.md");
/** The live forge: FrankenGit's own `fg serve-http`, reached through this site's Worker. */
export const forgePath = "/forge/";
export const forgeRepo = "/forge/frankengit.git";

export const escape = (s: string) =>
  s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

/**
 * The mark: a stitched branch. The main line carries five commits; site.js advances the
 * authority head along it as the page scrolls, one exact predecessor at a time.
 */
export const mark = `<svg class="mark" viewBox="0 0 40 32" aria-hidden="true"><path class="rail" d="M4 23h32"/><path class="fork" d="M12 23c0-8 4-12 12-12h4"/><path class="stitch" d="M8 20v6M16 20v6M24 20v6M32 20v6M20 8.5v5"/><circle class="node" data-node="0" cx="4" cy="23" r="2.6"/><circle class="node" data-node="1" cx="12" cy="23" r="2.6"/><circle class="node" data-node="2" cx="20" cy="23" r="2.6"/><circle class="node" data-node="3" cx="28" cy="23" r="2.6"/><circle class="node" data-node="4" cx="36" cy="23" r="2.6"/><circle class="node side" cx="30" cy="11" r="2.6"/></svg>`;

export interface Shell {
  title: string;
  path: string;
  body: string;
  description?: string;
  /** The middle of the header: the chapters of the home page, or the site's sections. */
  nav?: string;
  head?: string;
  solid?: boolean;
  /** The id the page opens at: a chapter's own page is the whole site, scrolled to the chapter. */
  start?: string;
  share: { src: string; wide?: string; alt: string };
  version: (file: string) => string;
}

export const tagline =
  "A Git server and forge written from scratch in memory-safe Rust. Branches, pull requests, reviews and checks are published together by one conditional write, every request keeps one answer across retries, and AI agents work through their own scoped, expiring credentials. Stock git clones, fetches and pushes over git://, HTTPS and SSH.";

const site = (path: string) =>
  [
    ["/", "Overview"],
    [forgePath, "Live forge"],
    [planUrl, "The plan"],
    [readmeUrl, "README"],
  ]
    .map(([to, label]) => `<a href="${to}"${path === to ? ' aria-current="page"' : ""}><span class="joint" aria-hidden="true"></span>${label}</a>`)
    .join("");

export function shell(o: Shell) {
  const description = o.description ?? tagline;
  const full = o.path === "/" ? o.title : `${o.title} · FrankenGit`;
  const meta = [
    `<meta charset="utf-8">`,
    `<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">`,
    `<meta name="theme-color" content="#05070b">`,
    `<title>${escape(full)}</title>`,
    `<meta name="description" content="${escape(description)}">`,
    o.path === "/404/" ? '<meta name="robots" content="noindex">' : `<link rel="canonical" href="${origin + o.path}">`,
    `<meta property="og:type" content="website">`,
    `<meta property="og:site_name" content="FrankenGit">`,
    `<meta property="og:title" content="${escape(full)}">`,
    `<meta property="og:description" content="${escape(description)}">`,
    `<meta property="og:url" content="${host + o.path}">`,
    `<meta property="og:image" content="${host + o.share.src}">`,
    `<meta property="og:image:type" content="image/png">`,
    `<meta property="og:image:width" content="1200">`,
    `<meta property="og:image:height" content="630">`,
    `<meta property="og:image:alt" content="${escape(o.share.alt)}">`,
    `<meta name="twitter:card" content="summary_large_image">`,
    `<meta name="twitter:title" content="${escape(full)}">`,
    `<meta name="twitter:description" content="${escape(description)}">`,
    `<meta name="twitter:image" content="${host + (o.share.wide ?? o.share.src)}">`,
    `<meta name="twitter:image:alt" content="${escape(o.share.alt)}">`,
    `<link rel="icon" href="/icon.svg" type="image/svg+xml">`,
    `<link rel="preload" href="/fonts/inter-latin.woff2" as="font" type="font/woff2" crossorigin>`,
    `<link rel="stylesheet" href="${o.version("/site.css")}">`,
  ].join("");
  const forgeLive = o.path.startsWith(forgePath) ? ' aria-current="page"' : "";
  return `<!doctype html><html lang="en"><head>${meta}${o.head ?? ""}<script type="module" src="${o.version("/site.js")}"></script></head>
<body class="${o.solid ? "solid" : ""}"${o.start ? ` data-start="${o.start}"` : ""}><a class="skip" href="#${o.start ?? "main"}">Skip to content</a><header class="top"><div class="bar"><a href="/" class="brand" aria-label="FrankenGit home">${mark}<span>FrankenGit</span></a><nav class="chapters" aria-label="${o.nav ? "Chapters" : "Site"}">${o.nav ?? site(o.path)}</nav><div class="tools"><a class="btn sm ghost forge-link" href="${forgePath}"${forgeLive}><span class="live-dot" aria-hidden="true"></span>Live forge</a><a class="btn go sm" href="${repo}">GitHub${icon("out")}</a><details class="menu"><summary aria-label="Menu">${icon("menu")}</summary><nav aria-label="Menu">${o.nav ? o.nav + site("") : site(o.path)}<a class="btn go" href="${repo}">GitHub${icon("out")}</a></nav></details></div></div><span class="progress" aria-hidden="true"><i></i></span></header>
<main id="main">${o.body}</main><footer class="end"><div class="wrap"><a href="/" class="brand">${mark}<span>FrankenGit</span></a><p class="license">Source-available under <code>LicenseRef-MIT-OpenAI-Anthropic-Rider</code>: the MIT licence plus the OpenAI/Anthropic rider. Because the rider withholds rights from named parties, it is not an OSI-approved open-source licence. Pre-release software, built in public.</p><nav aria-label="Footer"><a href="${forgePath}">Live forge</a><a href="${planUrl}">The plan</a><a href="${realityUrl}">Reality check</a><a href="${readmeUrl}">README</a><a href="${repo}">GitHub</a></nav></div></footer></body></html>`;
}
