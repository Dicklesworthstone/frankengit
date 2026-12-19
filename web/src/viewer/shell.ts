// The frame every forge page shares, its stylesheet and its one small script. The Worker puts a
// generated page fragment inside this frame on each request, so a design change ships with the
// Worker and never requires the pages to be generated again.
import type { RepositoryBinding } from "../visibility";
import type { PageIndex } from "./keys";

export interface Chrome {
  /** Provenance only: serving still requires fg's current public-visibility answer. */
  repository?: RepositoryBinding;
  /** Missing only on legacy frames. The directory is never rendered into HTML. */
  pageIndex?: PageIndex;
  slug: string;
  owner: string;
  name: string;
  description: string;
  /** The GitHub repository this forge was migrated from, if any. */
  upstream?: string;
  /** The default branch. */
  branch: string;
  /** Null only for a named, unborn default branch. */
  tip: string | null;
  /** Required when there is no tip. Older frames derive it from the tip. */
  objectFormat?: "sha1" | "sha256";
  counts: {
    commits: number;
    branches: number;
    tags: number;
    issuesOpen: number;
    issuesClosed: number;
    pullsOpen: number;
    pullsClosed: number;
    files: number;
  };
  /** When the pages were generated (ISO 8601). */
  generatedAt: string;
  /** The forge snapshot token the issue and pull request pages were read at. */
  snapshot?: string | null;
  /** https://frankengit.com/forge/<slug>.git, when stock Git can clone it. */
  cloneUrl?: string;
  /** The live fg serve-http interface for this repository. */
  liveUi?: string;
}

/** The Worker derives the navigation condition from the validated frame on each read. */
export type DisplayFrame = Chrome & { source: string };
export type Tab = "code" | "commits" | "branches" | "tags" | "issues" | "pulls";

const fnv = (s: string) => {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(36);
};

export const esc = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const n = (v: number) => v.toLocaleString("en-US");

// Icon paths follow GitHub's Octicons, MIT License, Copyright (c) 2023 GitHub Inc.
// (https://github.com/primer/octicons/blob/main/LICENSE).
export const ICON = {
  milestone: '<svg viewBox="0 0 16 16" aria-hidden="true"><path fill-rule="evenodd" d="M7 0h1.5v2H12l3.5 3.5L12 9H8.5v7H7V9H1V2h6zM2.5 3.5v4h8.88l2-2-2-2z"/></svg>',
  repo: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M2 2.5A2.5 2.5 0 0 1 4.5 0h8.75a.75.75 0 0 1 .75.75v12.5a.75.75 0 0 1-.75.75h-2.5a.75.75 0 0 1 0-1.5h1.75v-2h-8a1 1 0 0 0-.71 1.71.75.75 0 0 1-1.06 1.06A2.49 2.49 0 0 1 2 11.5Zm10.5-1h-8a1 1 0 0 0-1 1v6.71c.3-.13.64-.21 1-.21h8ZM5 12.25a.25.25 0 0 1 .25-.25h3.5a.25.25 0 0 1 .25.25v3.25a.25.25 0 0 1-.4.2l-1.45-1.09a.25.25 0 0 0-.3 0L5.4 15.7a.25.25 0 0 1-.4-.2Z"/></svg>',
  code: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="m11.28 3.22 4.25 4.25a.75.75 0 0 1 0 1.06l-4.25 4.25a.75.75 0 0 1-1.06-1.06L13.94 8l-3.72-3.72a.75.75 0 0 1 1.06-1.06Zm-6.56 0a.75.75 0 0 1 1.06 1.06L2.06 8l3.72 3.72a.75.75 0 0 1-1.06 1.06L.47 8.53a.75.75 0 0 1 0-1.06Z"/></svg>',
  commit: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M11.93 8.5a4.002 4.002 0 0 1-7.86 0H.75a.75.75 0 0 1 0-1.5h3.32a4.002 4.002 0 0 1 7.86 0h3.32a.75.75 0 0 1 0 1.5Zm-1.43-.75a2.5 2.5 0 1 0-5 0 2.5 2.5 0 0 0 5 0Z"/></svg>',
  branch: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M9.5 3.25a2.25 2.25 0 1 1 3 2.12V6A2.5 2.5 0 0 1 10 8.5H6a1 1 0 0 0-1 1v1.13a2.25 2.25 0 1 1-1.5 0V5.37a2.25 2.25 0 1 1 1.5 0v1.84c.3-.13.64-.21 1-.21h4a1 1 0 0 0 1-1v-.63a2.25 2.25 0 0 1-1.5-2.12ZM4.25 12a.75.75 0 1 0 0 1.5.75.75 0 0 0 0-1.5ZM3.5 3.25a.75.75 0 1 0 1.5 0 .75.75 0 0 0-1.5 0Zm8.25-.75a.75.75 0 1 0 0 1.5.75.75 0 0 0 0-1.5Z"/></svg>',
  tag: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M1 7.78V2.75C1 1.78 1.78 1 2.75 1h5.03c.46 0 .9.18 1.24.51l6.25 6.25a1.75 1.75 0 0 1 0 2.48l-5.03 5.03a1.75 1.75 0 0 1-2.48 0L1.51 9.02A1.75 1.75 0 0 1 1 7.78Zm1.5 0c0 .07.03.13.07.18l6.25 6.25a.25.25 0 0 0 .36 0l5.03-5.03a.25.25 0 0 0 0-.36L7.96 2.57a.25.25 0 0 0-.18-.07H2.75a.25.25 0 0 0-.25.25ZM6 5a1 1 0 1 1 0 2 1 1 0 0 1 0-2Z"/></svg>',
  issue: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 9.5a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3Z"/><path d="M8 0a8 8 0 1 1 0 16A8 8 0 0 1 8 0ZM1.5 8a6.5 6.5 0 1 0 13 0 6.5 6.5 0 0 0-13 0Z"/></svg>',
  issueClosed: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M11.28 6.78a.75.75 0 0 0-1.06-1.06L7.25 8.69 5.78 7.22a.75.75 0 0 0-1.06 1.06l2 2a.75.75 0 0 0 1.06 0l3.5-3.5Z"/><path d="M16 8A8 8 0 1 1 0 8a8 8 0 0 1 16 0Zm-1.5 0a6.5 6.5 0 1 0-13 0 6.5 6.5 0 0 0 13 0Z"/></svg>',
  pull: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M1.5 3.25a2.25 2.25 0 1 1 3 2.12v5.26a2.25 2.25 0 1 1-1.5 0V5.37A2.25 2.25 0 0 1 1.5 3.25Zm5.68-1.53A.25.25 0 0 1 7.6 1.9v1.35h1.15A2.75 2.75 0 0 1 11.5 6v4.63a2.25 2.25 0 1 1-1.5 0V6c0-.69-.56-1.25-1.25-1.25H7.6V6.1a.25.25 0 0 1-.42.18L5.03 4.13a.25.25 0 0 1 0-.36ZM3.75 12a.75.75 0 1 0 0 1.5.75.75 0 0 0 0-1.5Zm7 0a.75.75 0 1 0 0 1.5.75.75 0 0 0 0-1.5ZM3 3.25a.75.75 0 1 0 1.5 0 .75.75 0 0 0-1.5 0Z"/></svg>',
  merged: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M5.45 5.15A3.5 3.5 0 0 0 8.75 7.5h1.38a2.25 2.25 0 1 1 0 1.5H8.75a5 5 0 0 1-3.5-1.43v3.06a2.25 2.25 0 1 1-1.5 0V5.37a2.25 2.25 0 1 1 1.7-.22ZM4.5 12.75a.75.75 0 1 0-1.5 0 .75.75 0 0 0 1.5 0Zm8-4.5a.75.75 0 1 0-1.5 0 .75.75 0 0 0 1.5 0ZM3.75 4a.75.75 0 1 0 0-1.5.75.75 0 0 0 0 1.5Z"/></svg>',
  pullClosed: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3.25 1A2.25 2.25 0 0 1 4 5.37v5.26a2.25 2.25 0 1 1-1.5 0V5.37A2.25 2.25 0 0 1 3.25 1Zm9.5 5.5a.75.75 0 0 1 .75.75v3.38a2.25 2.25 0 1 1-1.5 0V7.25a.75.75 0 0 1 .75-.75Zm-2.03-5.27a.75.75 0 0 1 1.06 0l.97.97.97-.97a.75.75 0 1 1 1.06 1.06l-.97.97.97.97a.75.75 0 0 1-1.06 1.06l-.97-.97-.97.97a.75.75 0 0 1-1.06-1.06l.97-.97-.97-.97a.75.75 0 0 1 0-1.06ZM3.25 12a.75.75 0 1 0 0 1.5.75.75 0 0 0 0-1.5Zm9.5 0a.75.75 0 1 0 0 1.5.75.75 0 0 0 0-1.5ZM2.5 3.25a.75.75 0 1 0 1.5 0 .75.75 0 0 0-1.5 0Z"/></svg>',
  dir: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M0 2.75C0 1.78.78 1 1.75 1H5c.55 0 1.07.26 1.4.7l.9 1.2a.25.25 0 0 0 .2.1h6.75c.97 0 1.75.78 1.75 1.75v8.5A1.75 1.75 0 0 1 14.25 15H1.75A1.75 1.75 0 0 1 0 13.25Z"/></svg>',
  file: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M2 1.75C2 .78 2.78 0 3.75 0h6.59c.46 0 .9.18 1.23.51l2.92 2.92c.33.33.51.77.51 1.23v9.59A1.75 1.75 0 0 1 13.25 16h-9.5A1.75 1.75 0 0 1 2 14.25Zm1.75-.25a.25.25 0 0 0-.25.25v12.5c0 .14.11.25.25.25h9.5a.25.25 0 0 0 .25-.25V6h-2.75A1.75 1.75 0 0 1 9 4.25V1.5Zm6.75.06V4.25c0 .14.11.25.25.25h2.69Z"/></svg>',
  submodule: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M0 2.75C0 1.78.78 1 1.75 1H5c.55 0 1.07.26 1.4.7l.9 1.2a.25.25 0 0 0 .2.1h6.75c.97 0 1.75.78 1.75 1.75v8.5A1.75 1.75 0 0 1 14.25 15H1.75A1.75 1.75 0 0 1 0 13.25Zm9.42 9.36 2.88-2.88a.25.25 0 0 0 0-.35L9.42 6.0a.25.25 0 0 0-.42.18V8H4.75a.75.75 0 0 0 0 1.5H9v1.92c0 .22.27.33.42.18Z"/></svg>',
  search: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M10.68 11.74a6 6 0 0 1-7.92-8.98 6 6 0 0 1 8.98 7.92l3.04 3.04a.75.75 0 0 1-1.06 1.06ZM11.5 7a4.5 4.5 0 1 0-9 0 4.5 4.5 0 0 0 9 0Z"/></svg>',
  history: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="m.43 2.28 1.06 1.07A7.98 7.98 0 0 1 8 0a8 8 0 1 1-7.96 8.8.75.75 0 1 1 1.49-.16A6.5 6.5 0 1 0 2.55 4.4l1.17 1.17a.25.25 0 0 1-.18.43H.25A.25.25 0 0 1 0 5.75V2.46a.25.25 0 0 1 .43-.18ZM7.75 4a.75.75 0 0 1 .75.75v2.99l2.07.78a.75.75 0 1 1-.53 1.4l-2.55-.95A.75.75 0 0 1 7 8.25v-3.5A.75.75 0 0 1 7.75 4Z"/></svg>',
  copy: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M0 6.75C0 5.78.78 5 1.75 5h1.5a.75.75 0 0 1 0 1.5h-1.5a.25.25 0 0 0-.25.25v7.5c0 .14.11.25.25.25h7.5a.25.25 0 0 0 .25-.25v-1.5a.75.75 0 0 1 1.5 0v1.5A1.75 1.75 0 0 1 9.25 16h-7.5A1.75 1.75 0 0 1 0 14.25Z"/><path d="M5 1.75C5 .78 5.78 0 6.75 0h7.5C15.22 0 16 .78 16 1.75v7.5A1.75 1.75 0 0 1 14.25 11h-7.5A1.75 1.75 0 0 1 5 9.25Zm1.75-.25a.25.25 0 0 0-.25.25v7.5c0 .14.11.25.25.25h7.5a.25.25 0 0 0 .25-.25v-7.5a.25.25 0 0 0-.25-.25Z"/></svg>',
  book: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M0 1.75A.75.75 0 0 1 .75 1h4.25c1.23 0 2.32.59 3 1.5A3.74 3.74 0 0 1 11 1h4.25a.75.75 0 0 1 .75.75v10.5a.75.75 0 0 1-.75.75h-4.51a2.25 2.25 0 0 0-1.59.66l-.62.62a.75.75 0 0 1-1.06 0l-.62-.62A2.25 2.25 0 0 0 5.26 13H.75a.75.75 0 0 1-.75-.75Zm7.25 2.5A2.25 2.25 0 0 0 5 2.5H1.5v9h3.76c.84 0 1.65.27 2.24.76Zm1.5 9.01c.6-.49 1.4-.76 2.24-.76h3.76v-9H11a2.25 2.25 0 0 0-2.25 2.25Z"/></svg>',
  link: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="m7.78 3.97 1.06-1.06a3.5 3.5 0 0 1 4.95 4.95l-2.5 2.5a3.5 3.5 0 0 1-4.95 0 .75.75 0 0 1 1.06-1.06c.78.78 2.05.78 2.83 0l2.5-2.5a2 2 0 0 0-2.83-2.83L9.84 5.03a.75.75 0 0 1-1.06-1.06Zm-4.5 4.5 2.5-2.5a3.5 3.5 0 0 1 4.95 0 .75.75 0 0 1-1.06 1.06 2 2 0 0 0-2.83 0l-2.5 2.5a2 2 0 0 0 2.83 2.83l1.06-1.06a.75.75 0 0 1 1.06 1.06l-1.06 1.06a3.5 3.5 0 0 1-4.95-4.95Z"/></svg>',
  comment: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M1 2.75C1 1.78 1.78 1 2.75 1h10.5c.97 0 1.75.78 1.75 1.75v7.5A1.75 1.75 0 0 1 13.25 12H9.06l-2.57 2.57A1.46 1.46 0 0 1 4 13.54V12H2.75A1.75 1.75 0 0 1 1 10.25Zm1.75-.25a.25.25 0 0 0-.25.25v7.5c0 .14.11.25.25.25h2a.75.75 0 0 1 .75.75v2.19l2.72-2.72a.75.75 0 0 1 .53-.22h4.5a.25.25 0 0 0 .25-.25v-7.5a.25.25 0 0 0-.25-.25Z"/></svg>',
  shield: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="m8.53.13 5.25 1.97c.43.16.72.58.72 1.05V7.5c0 2.82-1.86 5.6-5.85 7.84a1.33 1.33 0 0 1-1.3 0C3.36 13.1 1.5 10.32 1.5 7.5V3.15c0-.47.29-.89.72-1.05L7.47.13a1.5 1.5 0 0 1 1.06 0ZM7.99 1.53 3 3.4v4.1c0 2.12 1.39 4.43 5 6.47 3.61-2.04 5-4.35 5-6.47V3.4Zm2.79 3.69a.75.75 0 0 1 0 1.06l-3.25 3.25a.75.75 0 0 1-1.06 0l-1.5-1.5a.75.75 0 1 1 1.06-1.06l.97.97 2.72-2.72a.75.75 0 0 1 1.06 0Z"/></svg>',
};

export const VIEWER_CSS = `
@font-face{font-family:Inter;src:url(/fonts/inter-latin.woff2) format("woff2");font-weight:100 900;font-display:swap}
@font-face{font-family:"JetBrains Mono";src:url(/fonts/mono-latin.woff2) format("woff2");font-weight:100 800;font-display:swap}
:root{color-scheme:dark;--ink:#05070b;--raise:#090d14;--panel:#0c111a;--panel-2:#111824;--panel-3:#172031;--line:rgb(196 212 238/.09);--line-2:rgb(196 212 238/.16);--line-3:rgb(196 212 238/.28);
--text:#eaeff7;--soft:#c5cfde;--muted:#97a5ba;--faint:#7b889c;--accent:#ff8a3d;--accent-2:#ffb27a;--ok:#3ee0b0;--sky:#5cc8ff;--agent:#a78bfa;--refuse:#ff5d73;--gold:#ffc857;
--add:rgb(46 160 67/.16);--add-2:rgb(46 160 67/.34);--del:rgb(248 81 73/.15);--del-2:rgb(248 81 73/.32);
--sans:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;--mono:"JetBrains Mono",ui-monospace,"SF Mono",Menlo,Consolas,monospace;--r:12px;--w:1280px;--pad:max(16px,env(safe-area-inset-left))}
*,*::before,*::after{box-sizing:border-box}
html{background:var(--ink);-webkit-text-size-adjust:100%;text-size-adjust:100%;scrollbar-color:rgb(130 150 180/.35) transparent}
body{margin:0;color:var(--text);font:14px/1.55 var(--sans);font-feature-settings:"cv11","ss01";-webkit-font-smoothing:antialiased;min-height:100vh;display:flex;flex-direction:column;
background:radial-gradient(1200px 520px at 12% -180px,rgb(255 138 61/.07),transparent 62%),radial-gradient(900px 420px at 92% -140px,rgb(92 200 255/.05),transparent 60%),var(--ink)}
a{color:var(--sky);text-decoration:none}a:hover{text-decoration:underline;text-underline-offset:2px}
svg{width:16px;height:16px;fill:currentColor;flex:none;vertical-align:text-bottom}
code,kbd,pre,tt,samp{font-family:var(--mono);font-size:12.5px;font-variant-ligatures:none}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:6px}
.skip{position:absolute;left:-999px;top:8px;background:var(--panel-2);padding:8px 12px;border-radius:8px;z-index:50}.skip:focus{left:8px}
.wrap{width:100%;max-width:var(--w);margin:0 auto;padding:0 var(--pad)}
/* top bar */
.top{position:sticky;top:0;z-index:30;background:rgb(5 7 11/.78);backdrop-filter:saturate(1.4) blur(14px);-webkit-backdrop-filter:saturate(1.4) blur(14px);border-bottom:1px solid var(--line)}
.top .wrap{display:flex;align-items:center;gap:12px;height:56px}
.brand{display:flex;align-items:center;gap:9px;color:var(--text);font-weight:700;letter-spacing:-.01em}.brand:hover{text-decoration:none}
.brand img{width:24px;height:24px}
.crumbs{display:flex;align-items:center;gap:6px;min-width:0;color:var(--muted);font-size:14px}
.crumbs a{color:var(--soft)}.crumbs b{color:var(--text);font-weight:650;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.crumbs .sep{color:var(--faint)}
.top .grow{flex:1}
.finder-btn{display:flex;align-items:center;gap:8px;height:34px;padding:0 10px 0 11px;border-radius:9px;border:1px solid var(--line-2);background:var(--panel);color:var(--muted);font:inherit;font-size:13px;cursor:pointer;min-width:220px;transition:border-color .15s,background .15s}
.finder-btn:hover{border-color:var(--line-3);background:var(--panel-2);color:var(--soft)}
.finder-btn kbd{margin-left:auto;border:1px solid var(--line-2);border-bottom-width:2px;border-radius:5px;padding:0 5px;font-size:11px;color:var(--faint);background:var(--raise)}
/* repository header */
.repohead{padding:22px 0 0;border-bottom:1px solid var(--line);background:linear-gradient(180deg,transparent,rgb(12 17 26/.55))}
.repotitle{display:flex;flex-wrap:wrap;align-items:center;gap:10px 14px}
.repotitle h1{margin:0;font-size:20px;font-weight:500;letter-spacing:-.01em;display:flex;align-items:center;gap:8px;color:var(--soft);min-width:0}
.repotitle h1 svg{color:var(--muted)}
.repotitle h1 a{color:var(--soft)}.repotitle h1 strong a{color:var(--text);font-weight:700}
.pill{display:inline-flex;align-items:center;gap:6px;height:22px;padding:0 9px;border-radius:999px;border:1px solid var(--line-2);color:var(--muted);font-size:12px;font-weight:550;white-space:nowrap}
.pill.live{color:var(--ok);border-color:rgb(62 224 176/.35);background:rgb(62 224 176/.06)}
.pill.live i{width:6px;height:6px;border-radius:50%;background:var(--ok);box-shadow:0 0 0 3px rgb(62 224 176/.15)}
.repodesc{margin:8px 0 0;color:var(--muted);max-width:76ch}
.repoactions{margin-left:auto;display:flex;gap:8px}
.btn{display:inline-flex;align-items:center;gap:7px;height:32px;padding:0 12px;border-radius:8px;border:1px solid var(--line-2);background:var(--panel-2);color:var(--text);font:inherit;font-size:13px;font-weight:600;cursor:pointer;white-space:nowrap;transition:background .15s,border-color .15s}
.btn:hover{background:var(--panel-3);border-color:var(--line-3);text-decoration:none}
.btn.primary{background:linear-gradient(180deg,#ff9a55,#f0782a);border-color:#ff9a55;color:#1a0d03}.btn.primary:hover{background:linear-gradient(180deg,#ffa766,#f5853a)}
.btn.small{height:28px;padding:0 10px;font-size:12px}
.clone{position:relative}.clone summary{list-style:none}.clone summary::-webkit-details-marker{display:none}
.clone .pop{position:absolute;right:0;top:40px;width:min(380px,92vw);padding:14px;border-radius:var(--r);border:1px solid var(--line-2);background:var(--panel-2);box-shadow:0 18px 50px rgb(0 0 0/.55);z-index:20}
.clone .pop p{margin:0 0 8px;color:var(--muted);font-size:12.5px}
.field{display:flex;border:1px solid var(--line-2);border-radius:8px;overflow:hidden;background:var(--raise)}
.field input{flex:1;min-width:0;border:0;background:transparent;color:var(--text);font:12.5px var(--mono);padding:7px 9px;font-variant-ligatures:none}
.field button{border:0;border-left:1px solid var(--line-2);background:var(--panel-3);color:var(--soft);padding:0 10px;cursor:pointer}
.tabs{display:flex;gap:2px;margin-top:16px;overflow-x:auto;scrollbar-width:none}.tabs::-webkit-scrollbar{display:none}
.tabs a{display:flex;align-items:center;gap:7px;padding:9px 12px 11px;color:var(--muted);font-weight:550;border-bottom:2px solid transparent;white-space:nowrap;border-radius:8px 8px 0 0}
.tabs a:hover{color:var(--text);text-decoration:none;background:rgb(255 255 255/.03)}
.tabs a[aria-current]{color:var(--text);border-bottom-color:var(--accent)}
.tabs a[aria-current] svg{color:var(--accent)}
.count{display:inline-block;min-width:20px;padding:0 6px;border-radius:999px;background:var(--panel-3);color:var(--soft);font-size:11.5px;font-weight:650;line-height:18px;text-align:center}
main{flex:1;padding:22px 0 56px}
/* layout pieces */
.cols{display:grid;grid-template-columns:minmax(0,1fr) 300px;gap:28px;align-items:start}
@media (max-width:1012px){.cols{grid-template-columns:minmax(0,1fr)}}
.box{border:1px solid var(--line-2);border-radius:var(--r);background:rgb(12 17 26/.72);overflow:hidden;overflow:clip;min-width:0}
.boxhead{display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:10px 14px;border-bottom:1px solid var(--line-2);background:var(--panel-2);min-height:48px}
.boxhead .meta{color:var(--muted);font-size:12.5px}
.boxhead .right{margin-left:auto;display:flex;align-items:center;gap:8px}
.headline{display:flex;align-items:center;gap:10px;min-width:0;flex:1}
.avatar{width:22px;height:22px;border-radius:50%;flex:none;display:grid;place-items:center;font-size:10.5px;font-weight:750;color:#10141c;background:var(--h,#5cc8ff)}
.who{font-weight:650;color:var(--text);white-space:nowrap}
.msg{color:var(--soft);min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.msg a{color:inherit}.msg a:hover{color:var(--sky)}
.sha{font:12px var(--mono);color:var(--muted);padding:2px 7px;border-radius:6px;border:1px solid var(--line-2);background:var(--raise);font-variant-ligatures:none}
a.sha:hover{color:var(--sky);text-decoration:none;border-color:var(--line-3)}
.branchsel{display:inline-flex;align-items:center;gap:7px;height:32px;padding:0 11px;border-radius:8px;border:1px solid var(--line-2);background:var(--panel-2);font-weight:600;color:var(--text)}
.toolbar{display:flex;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:14px}
.toolbar .stat{display:flex;align-items:center;gap:6px;color:var(--muted);font-size:13px}.toolbar .stat b{color:var(--text)}
.toolbar .stat:hover{color:var(--sky);text-decoration:none}
/* file list */
.files{width:100%;border-collapse:collapse;table-layout:fixed}
.files td{padding:0 14px;height:40px;border-top:1px solid var(--line);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-size:13.5px}
.files tr:first-child td{border-top:0}
.files tr:hover td{background:rgb(255 255 255/.022)}
.files .n{width:36%}.files .n a{color:var(--text);display:flex;align-items:center;gap:10px}.files .n a span{overflow:hidden;text-overflow:ellipsis}
.files .n svg.d{color:#7aa7ff}.files .n svg.f{color:var(--faint)}
.files .n .badge{flex-shrink:0}
.files .m a{color:var(--muted)}.files .m a:hover{color:var(--sky)}
.files .t{width:120px;text-align:right;color:var(--faint);font-size:12.5px}
.files tr.up td{height:36px}.files tr.up a{color:var(--muted)}
@media (max-width:720px){.files .m{display:none}.files .n{width:auto}.files .t{width:108px;padding:0 12px 0 6px}.headline{flex:1 1 100%}}
/* readme / markdown */
.readme .boxhead{background:transparent;position:sticky;top:56px;z-index:2;background:rgb(12 17 26/.92);backdrop-filter:blur(10px)}
.md{padding:28px 32px 36px;font-size:15px;line-height:1.7;color:#dbe3ef;overflow-wrap:anywhere}
@media (max-width:720px){.md{padding:20px 18px 26px;font-size:14.5px}}
.md>*:first-child{margin-top:0!important}.md>*:last-child{margin-bottom:0!important}
.md h1,.md h2,.md h3,.md h4,.md h5,.md h6{position:relative;color:var(--text);line-height:1.3;margin:1.7em 0 .7em;font-weight:700;letter-spacing:-.012em;scroll-margin-top:72px}
.md h1{font-size:1.9em;padding-bottom:.3em;border-bottom:1px solid var(--line-2)}.md h2{font-size:1.45em;padding-bottom:.3em;border-bottom:1px solid var(--line)}.md h3{font-size:1.2em}.md h4{font-size:1.05em}
.md h5,.md h6{font-size:.95em;color:var(--soft)}
.md .anchor{position:absolute;left:-1em;width:1em;color:var(--faint);opacity:0;text-decoration:none}.md :is(h1,h2,h3,h4,h5,h6):hover .anchor{opacity:1}
.md p,.md ul,.md ol,.md blockquote,.md .table,.md .codeblock,.md details,.md dl{margin:0 0 1.05em}
.md ul,.md ol{padding-left:1.7em}.md li+li{margin-top:.28em}.md li>p{margin:.4em 0}
.md li:has(>input[type=checkbox]){list-style:none;margin-left:-1.3em}.md input[type=checkbox]{margin:0 .45em 0 0;vertical-align:-1px;accent-color:var(--accent)}
.md a{color:var(--sky)}
.md strong{color:var(--text)}
.md hr{border:0;height:1px;background:var(--line-2);margin:2em 0}
.md blockquote{padding:.15em 1.1em;color:var(--muted);border-left:3px solid var(--line-3);margin-left:0}
.md img{max-width:100%;height:auto;border-radius:6px;vertical-align:middle}.md p[align=center] img,.md div[align=center] img{display:inline-block}
.md [align=center]{text-align:center}.md [align=right]{text-align:right}
.md :not(pre)>code{padding:.15em .4em;border-radius:6px;background:rgb(148 163 184/.12);font-size:.86em;color:#e6edf6}
.md .codeblock{position:relative}
.md pre{margin:0;padding:16px 18px;border-radius:10px;background:#070a10;border:1px solid var(--line-2);overflow:auto;line-height:1.55;font-size:13px}
.md pre code{font-size:inherit}
.copy{position:absolute;top:8px;right:8px;height:26px;padding:0 9px;border-radius:7px;border:1px solid var(--line-2);background:var(--panel-2);color:var(--muted);font:12px var(--sans);cursor:pointer;opacity:0;transition:opacity .15s}
.codeblock:hover .copy,.copy:focus-visible{opacity:1}@media (hover:none){.copy{opacity:1}}
.md .table{overflow-x:auto;border:1px solid var(--line-2);border-radius:10px}
.md table{border-collapse:collapse;width:100%;font-size:.92em}
.md th,.md td{padding:8px 13px;border-top:1px solid var(--line);text-align:left;vertical-align:top}
.md thead th{border-top:0;background:var(--panel-2);color:var(--text);font-weight:650;white-space:nowrap}
.md tbody tr:nth-child(2n){background:rgb(255 255 255/.018)}
.md details{border:1px solid var(--line-2);border-radius:10px;padding:.5em 1em}.md summary{cursor:pointer;font-weight:600;color:var(--text)}
.md kbd{border:1px solid var(--line-3);border-bottom-width:2px;border-radius:5px;padding:0 5px;font-size:.82em}
/* sidebar */
aside .about{padding:2px 2px 0}
aside h2{margin:0 0 10px;font-size:15px;font-weight:700;color:var(--text)}
aside p{margin:0 0 14px;color:var(--soft)}
aside .facts{list-style:none;margin:0 0 18px;padding:0;display:grid;gap:9px}
aside .facts li{display:flex;align-items:center;gap:9px;color:var(--muted)}aside .facts b{color:var(--text)}
aside .facts a{color:var(--muted)}aside .facts a:hover{color:var(--sky);text-decoration:none}
aside section{padding:18px 0;border-top:1px solid var(--line)}aside section:first-child{border-top:0;padding-top:0}
.langbar{display:flex;height:8px;border-radius:99px;overflow:hidden;margin:4px 0 12px;background:var(--panel-3);gap:2px}
.langs{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:6px 16px;font-size:12.5px;color:var(--muted)}
.langs li{display:flex;align-items:center;gap:6px}.langs i{width:9px;height:9px;border-radius:50%}.langs b{color:var(--text);font-weight:650}
.prov{font-size:12.5px;color:var(--muted)}.prov code{font-size:11.5px;color:var(--soft)}
/* code view */
.blobhead{position:sticky;top:56px;z-index:3}.blobhead .fname{font:600 13px var(--mono);color:var(--text);min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-variant-ligatures:none}
.path{display:flex;flex-wrap:wrap;align-items:center;gap:4px;font-size:15px;margin:0 0 14px;color:var(--muted);word-break:break-all}
.path a{color:var(--sky)}.path b{color:var(--text)}.path .sep{color:var(--faint);padding:0 2px}
.code{width:100%;border-collapse:collapse;font:12.5px/20px var(--mono);tab-size:4;font-variant-ligatures:none}
.codewrap{overflow-x:auto}
.blobhead:has(+ [data-windows]){position:static}
.code-nav{position:sticky;top:56px;z-index:2;display:flex;flex-wrap:wrap;align-items:center;gap:8px;padding:10px 14px;font-size:12px;color:var(--muted);border-bottom:1px solid var(--line);background:var(--panel)}
.code-nav label{margin-left:auto}.code-nav input{width:7.5em;padding:4px 6px;margin-left:4px;border:1px solid var(--line-2);border-radius:6px;color:var(--text);background:var(--ink)}
.code-nav button:disabled{opacity:.5;cursor:default}.code-nav [role=status]:not(:empty){flex-basis:100%}
.code-nav [role=status]:empty{display:none}
@media(max-width:540px){
  .code-nav{display:grid;grid-template-columns:auto 1fr auto}
  .code-nav [data-range]{text-align:center}.code-nav label{grid-column:1/3}
  .code-nav [role=status]{grid-column:1/-1}
}
.code td{padding:0;vertical-align:top}
.code .ln{width:1%;min-width:56px;padding:0 12px 0 16px;text-align:right;color:var(--faint);user-select:none;-webkit-user-select:none;white-space:nowrap}
.code .ln a{color:inherit;display:block}.code .ln a:hover{color:var(--soft);text-decoration:none}
.code .lc{padding:0 16px 0 10px;white-space:pre;color:#d6deea}
.code tr:first-child td{padding-top:8px}.code tr:last-child td{padding-bottom:10px}
.code tr.hl td{background:rgb(255 200 87/.09)}.code tr.hl .ln{color:var(--gold);box-shadow:inset 2px 0 var(--gold)}
.note{padding:28px;color:var(--muted);text-align:center}
.symlink{display:flex;flex-wrap:wrap;align-items:center;gap:10px;padding:16px;font-size:13px}
.symlink code{font:13px/1.6 var(--mono);white-space:pre-wrap;overflow-wrap:anywhere;unicode-bidi:isolate}
.symlink a{margin-left:auto}
.selection-actions{display:flex;flex-wrap:wrap;justify-content:center;gap:10px}
.raw-img{padding:24px;text-align:center;background:repeating-conic-gradient(#0d121b 0% 25%,#0a0e15 0% 50%) 50%/20px 20px}.raw-img img{max-width:100%;height:auto}
/* commit list */
.day{margin:0 0 18px}
.day h3{display:flex;align-items:center;gap:9px;margin:0 0 9px;font-size:13px;font-weight:600;color:var(--muted)}
.day h3 svg{color:var(--faint)}
.rows{list-style:none;margin:0;padding:0}
.rows>li{display:flex;align-items:center;gap:14px;padding:11px 14px;border-top:1px solid var(--line)}
.rows>li:first-child{border-top:0}.rows>li:hover{background:rgb(255 255 255/.02)}
.rows .main{min-width:0;flex:1}
.rows .title{display:block;color:var(--text);font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.rows .title:hover{color:var(--sky);text-decoration:none}
.rows .sub{display:flex;align-items:center;flex-wrap:wrap;gap:4px 8px;margin-top:3px;color:var(--muted);font-size:12.5px}
.rows .side{display:flex;align-items:center;gap:8px;flex:none}
.pager{display:flex;justify-content:center;align-items:center;gap:8px;margin:22px 0 0}
.pager .btn[aria-disabled]{opacity:.4;pointer-events:none}
.pager span{color:var(--muted);font-size:13px;padding:0 6px}
.boxhead+.pager{position:sticky;top:56px;z-index:2;flex-wrap:wrap;margin:0;padding:9px 6px;background:var(--panel);border-bottom:1px solid var(--line-2)}
/* commit page */
.commit-hero{padding:18px 20px}
.commit-hero h1{margin:0;font-size:20px;line-height:1.35;font-weight:700;letter-spacing:-.01em;overflow-wrap:anywhere}
.commit-hero pre{margin:12px 0 0;white-space:pre-wrap;word-break:break-word;font:13px/1.6 var(--mono);color:var(--soft);font-variant-ligatures:none}
.commit-hero a.cid,.commit-hero h1 a.cid{font-family:var(--mono);font-size:.94em;font-variant-ligatures:none}
.cbody{position:relative}.cbody pre{max-height:calc(13px*1.6*14);overflow:hidden;-webkit-mask-image:linear-gradient(#000 72%,transparent);mask-image:linear-gradient(#000 72%,transparent)}
.cbody input:checked~pre{max-height:none;-webkit-mask-image:none;mask-image:none}
.cbody label{margin-top:10px;cursor:pointer}.cbody .less,.cbody input:checked~label .more{display:none}.cbody input:checked~label .less{display:inline}
.cbody input:focus-visible~label{outline:2px solid var(--sky);outline-offset:2px}
.commit-meta{display:flex;flex-wrap:wrap;align-items:center;gap:8px 16px;padding:12px 20px;border-top:1px solid var(--line-2);background:var(--panel-2);color:var(--muted);font-size:13px}
.commit-meta .right{margin-left:auto;display:flex;flex-wrap:wrap;gap:8px 14px;align-items:center;max-width:100%}
.commit-meta code.sha{display:inline-block;vertical-align:middle;max-width:100%;overflow-wrap:anywhere}
.commit-meta a.sha{display:inline-block}
.stats{margin:20px 0 12px;color:var(--muted);font-size:13.5px}.stats b{color:var(--text)}
.plus{color:#56d364;font-weight:650}.minus{color:#ff7b72;font-weight:650}
.blocks{display:inline-flex;gap:2px;margin-left:4px}.blocks i{width:8px;height:8px;border-radius:2px;background:var(--panel-3)}.blocks i.a{background:#3fb950}.blocks i.d{background:#f85149}
.filetoc{margin:0 0 18px}
.filetoc summary{cursor:pointer;color:var(--muted);font-size:13px;margin-bottom:8px}
.filetoc ul{list-style:none;margin:0;padding:6px 0;max-height:320px;overflow:auto}.filetoc li.more{padding:5px 14px 5px 34px;color:var(--faint);font-size:12.5px}.filetoc li a:not([href]){cursor:default}
.filetoc li a{display:flex;align-items:center;gap:8px;padding:5px 14px;color:var(--soft);font:12.5px var(--mono);font-variant-ligatures:none}
.filetoc li a span{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.diff{margin:0 0 16px;scroll-margin-top:68px}
.diffhead{position:sticky;top:56px;z-index:2;display:flex;align-items:center;gap:10px;padding:9px 14px;background:rgb(17 24 36/.96);backdrop-filter:blur(10px);border-bottom:1px solid var(--line-2);font:12.5px var(--mono);color:var(--soft);font-variant-ligatures:none}
.diffhead .p{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1}
.diffhead .p a{color:var(--sky)}
.gitlink{display:grid;grid-template-columns:auto minmax(0,1fr) auto;align-items:center;gap:10px;padding:9px 14px;font-size:13px;color:var(--soft)}
.gitlink.old{background:var(--del)}.gitlink.new{background:var(--add)}
.gitlink code{display:inline-block;max-width:100%;vertical-align:middle;overflow-wrap:anywhere;font:12px/18px var(--mono)}
.badge{font:600 11px var(--sans);padding:1px 7px;border-radius:999px;border:1px solid var(--line-2);color:var(--muted)}
.badge.added{color:#56d364;border-color:rgb(86 211 100/.35)}.badge.deleted{color:#ff7b72;border-color:rgb(255 123 114/.35)}.badge.renamed{color:var(--gold);border-color:rgb(255 200 87/.35)}
.dtab{width:100%;border-collapse:collapse;font:12.5px/20px var(--mono);tab-size:4;font-variant-ligatures:none}
.dtab td{padding:0;vertical-align:top}
.dtab .o,.dtab .w{width:1%;min-width:44px;padding:0 8px;text-align:right;color:var(--faint);user-select:none;-webkit-user-select:none;white-space:nowrap}
.dtab .s{width:18px;padding-left:6px;user-select:none;-webkit-user-select:none;color:var(--faint)}
.dtab .c{white-space:pre;padding-right:16px;color:#d6deea}
.dtab tr.a td{background:var(--add)}.dtab tr.a .o,.dtab tr.a .w{background:var(--add-2);color:#a5d6a7}.dtab tr.a .s{color:#56d364}
.dtab tr.d td{background:var(--del)}.dtab tr.d .o,.dtab tr.d .w{background:var(--del-2);color:#ffb4ad}.dtab tr.d .s{color:#ff7b72}
.dtab tr.h td{background:rgb(92 200 255/.07);color:#8ab4d8;padding-top:4px;padding-bottom:4px}
.dtab tr.e td{color:var(--faint);font-style:italic}
.dtab td[id]{scroll-margin-top:112px}
.dtab tr:has(td:target) td{box-shadow:inset 0 1px var(--gold),inset 0 -1px var(--gold)}
.dtab tr td[id]:target{color:var(--ink);background:var(--gold)}
/* issues */
.milestone{margin-bottom:20px}.milestone h1{margin-top:10px}
.milestone-link,.milestone-body{overflow-wrap:anywhere}.milestone-body{margin-top:12px;white-space:pre-wrap}
.milestone-progress{font-size:13px;color:var(--muted)}
.milestone-progress progress{display:block;max-width:100%;width:300px;height:9px;margin:8px 0 4px;accent-color:var(--ok)}
.milestone-progress span{display:block}
.plans .main{display:grid;grid-template-columns:minmax(0,1fr) minmax(240px,34%);gap:8px 24px;align-items:center}
.plans .milestone-link{font-weight:600;font-size:15px;justify-self:start}
.seg{display:inline-flex;border:1px solid var(--line-2);border-radius:9px;overflow:hidden}
.seg a{display:flex;align-items:center;gap:7px;padding:7px 13px;color:var(--muted);font-weight:600;font-size:13px}
.seg a+a{border-left:1px solid var(--line-2)}.seg a[aria-current]{color:var(--text);background:var(--panel-3)}.seg a:hover{text-decoration:none;color:var(--text)}
.st-open{color:var(--ok)}.st-closed{color:var(--agent)}.st-merged{color:var(--agent)}.st-declined{color:var(--refuse)}
.label{display:inline-block;max-width:100%;white-space:break-spaces;overflow-wrap:anywhere;unicode-bidi:isolate;padding:0 8px;border-radius:12px;font-size:11.5px;font-weight:600;line-height:19px;border:1px solid rgb(var(--lc,148 163 184)/.45);color:rgb(var(--lc,148 163 184));background:rgb(var(--lc,148 163 184)/.12)}
.label+.prov{margin-top:8px}
.state{display:inline-flex;align-items:center;gap:6px;height:30px;padding:0 13px;border-radius:999px;font-weight:650;font-size:13.5px;color:#06110d}
.state.open{background:var(--ok)}.state.closed,.state.merged{background:var(--agent)}.state.declined{background:var(--refuse);color:#1a0506}
.ihead h1{margin:0 0 10px;font-size:26px;line-height:1.3;font-weight:650;letter-spacing:-.015em;overflow-wrap:anywhere}.ihead h1 span{color:var(--faint);font-weight:400}
.ihead .sub{display:flex;flex-wrap:wrap;align-items:center;gap:10px;color:var(--muted);padding-bottom:18px;border-bottom:1px solid var(--line-2);margin-bottom:22px}
.timeline{position:relative;display:grid;grid-template-columns:minmax(0,1fr);gap:18px}
.timeline .event,.cols>aside{overflow-wrap:anywhere}
.timeline .who,.ihead .sub>span,.ihead .who,aside .who,.rows .who{white-space:normal;overflow-wrap:anywhere}
.timeline::before{content:"";position:absolute;left:19px;top:8px;bottom:8px;width:2px;background:var(--line)}
.post{position:relative;display:grid;grid-template-columns:40px minmax(0,1fr);gap:14px}
.post .avatar{width:40px;height:40px;font-size:15px;box-shadow:0 0 0 4px var(--ink)}
.post .box .boxhead{min-height:42px;font-size:13px}
.post .md{padding:18px 20px 20px;font-size:14.5px}
.review-location{padding:12px 20px;border-bottom:1px solid var(--line);font-size:13px;overflow-wrap:anywhere}
.review-location .badge{margin-right:6px}.review-location details{margin-top:6px;color:var(--muted)}
.review-location summary{cursor:pointer}.review-location code{font:12px var(--mono);white-space:pre-wrap}
.event{position:relative;display:flex;align-items:center;gap:10px;padding-left:9px;color:var(--muted);font-size:13px}
.event .dot{width:24px;height:24px;border-radius:50%;display:grid;place-items:center;background:var(--panel-3);box-shadow:0 0 0 4px var(--ink);flex:none}
.event .dot.closed{background:var(--agent);color:#140d24}.event .dot.open{background:var(--ok);color:#06110d}
.event b{color:var(--text)}
.imported{display:inline-flex;align-items:center;gap:6px;font-size:12px;color:var(--faint)}
.imported a{color:var(--faint)}.imported a:hover{color:var(--sky)}
@media (max-width:720px){.timeline::before{left:15px}.post{grid-template-columns:32px minmax(0,1fr);gap:10px}.post .avatar{width:32px;height:32px;font-size:12px}}
/* branches & tags */
.refrow .title{font:600 13.5px var(--mono);font-variant-ligatures:none;white-space:normal;overflow-wrap:anywhere}
.refrow a.title{color:var(--sky)}.refrow a.title:hover{text-decoration:underline}
.refrow .sub{overflow-wrap:anywhere}
.refrow .tag-id{display:grid;grid-template-columns:4.5em minmax(0,max-content) auto;justify-content:start}
.tag-id code{font:12px var(--mono);font-variant-ligatures:none}
.default{font-size:11px;font-weight:700;color:var(--accent);border:1px solid rgb(255 138 61/.4);border-radius:999px;padding:0 7px}
/* finder */
dialog.finder{width:min(680px,94vw);max-height:min(70vh,640px);margin:12vh auto auto;padding:0;border:1px solid var(--line-3);border-radius:14px;background:var(--panel-2);color:var(--text);box-shadow:0 30px 90px rgb(0 0 0/.7);overflow:hidden}
dialog.finder::backdrop{background:rgb(2 4 8/.62);backdrop-filter:blur(3px)}
dialog.finder[open]{display:flex;flex-direction:column}
.finder label{display:flex;align-items:center;gap:10px;padding:13px 16px;border-bottom:1px solid var(--line-2);color:var(--muted)}
.finder input{flex:1;min-width:0;border:0;background:transparent;color:var(--text);font:15px var(--sans);outline:none}
.finder .note .btn{margin-top:12px}
.finder ol{list-style:none;margin:0;padding:6px;min-height:0;overflow:auto;overscroll-behavior:contain}
.finder li a[aria-selected]{display:flex;align-items:center;gap:10px;padding:7px 10px;border-radius:8px;color:var(--soft);font:13px var(--mono);font-variant-ligatures:none}
.finder .filename{min-width:0;overflow-wrap:anywhere;white-space:pre-wrap}
.finder li a[aria-selected=true]{background:rgb(255 138 61/.14);color:var(--text);text-decoration:none}
.finder li a mark{background:none;color:var(--accent);font-weight:700}
.finder .hint,.finder-pages:not([hidden]){padding:9px 16px;border-top:1px solid var(--line-2);color:var(--muted);font-size:12px;display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.finder-pages{justify-content:space-between}.finder-pages button:disabled{opacity:.45;cursor:default}
@media(max-height:540px){dialog.finder{max-height:90dvh;margin-top:5dvh}.finder .hint{display:none}}
/* footer */
footer{border-top:1px solid var(--line);padding:22px 0 30px;color:var(--faint);font-size:12.5px}
footer .wrap{display:flex;flex-wrap:wrap;gap:8px 18px;align-items:center}footer a{color:var(--muted)}
footer .grow{flex:1}
/* small screens */
@media (max-width:720px){
.top .wrap{gap:8px}.brand span{display:none}.finder-btn{min-width:0;width:36px;padding:0;justify-content:center}.finder-btn span,.finder-btn kbd{display:none}
.repohead{padding-top:16px}.repotitle h1{font-size:18px}.repoactions{margin-left:0;width:100%}
.tabs{flex-wrap:wrap}.tabs a{gap:5px;padding:8px 7px}
.plans .main{grid-template-columns:minmax(0,1fr)}
.diffhead{flex-wrap:wrap;gap:8px}
.diffhead .p{order:-1;flex:1 0 100%;overflow-x:auto;text-overflow:clip;line-height:22px}
.diffhead .blocks{margin-left:auto}
.boxhead{padding:10px 12px}.rows>li{padding:11px 12px}.rows .side .sha{display:none}
.commit-hero{padding:16px}.commit-meta{padding:12px 16px}.md table{font-size:.86em}
.commit-meta .right{display:grid;width:100%;grid-template-columns:minmax(0,1fr) auto;gap:8px}
.commit-meta .right>span:first-child{grid-column:1/-1}
.commit-meta .right>button{align-self:end}
.ihead h1{font-size:21px}
}
.stack{display:grid;grid-template-columns:minmax(0,1fr);gap:18px;min-width:0;align-content:start}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
.avatar.sm{width:20px;height:20px;font-size:9px}
.meta{color:var(--muted);font-size:12.5px}
.toolbar .grow{flex:1}
.h2{font-size:16px;font-weight:700;margin:6px 0 12px}
.path .branchsel{margin-right:8px;font-size:13px;height:28px}
.path .btn{margin-left:6px}
.blobhead .seg a{padding:4px 11px}
.langbar span{display:block;min-width:2px}
.rows .side.meta{display:flex;align-items:center;gap:5px}
.rows>li>[class^=st-]{align-self:flex-start;margin-top:2px}
.commit-meta .byline{display:flex;flex-wrap:wrap;align-items:center;gap:6px}
.filetoc>summary{cursor:pointer;list-style:none}.filetoc>summary::-webkit-details-marker{display:none}
.filetoc li a>span:first-child{flex:none;width:12px;text-align:center;color:var(--faint)}.filetoc li a>span.plus,.filetoc li a>span.minus{flex:none;min-width:52px;text-align:right}.filetoc li a>span:first-child.plus,.filetoc li a>span:first-child.minus{min-width:0;width:12px;text-align:center}.filetoc li a>span:first-child.plus{color:#56d364}.filetoc li a>span:first-child.minus{color:#ff7b72}.filetoc li a[href]:hover{background:rgb(255 255 255/.03);text-decoration:none}.filetoc li a[href]:hover>span:nth-child(2){color:var(--sky)}
.event .dot svg{width:14px;height:14px}
.files .n .sub-mod{display:flex;align-items:center;gap:10px;color:var(--soft)}
@media (prefers-reduced-motion:reduce){*{transition:none!important;scroll-behavior:auto!important}}
/* highlight.js, matched to the palette */
.hljs-comment,.hljs-quote{color:#7d8aa0;font-style:italic}
.hljs-keyword,.hljs-selector-tag,.hljs-meta .hljs-keyword,.hljs-doctag,.hljs-section{color:#ff8a65}
.hljs-string,.hljs-regexp,.hljs-addition,.hljs-attribute .hljs-string{color:#9ece6a}
.hljs-number,.hljs-literal,.hljs-symbol,.hljs-bullet{color:#f9c97a}
.hljs-title,.hljs-title.function_,.hljs-function .hljs-title{color:#7dcfff}
.hljs-title.class_,.hljs-type,.hljs-built_in,.hljs-class .hljs-title{color:#c0a6ff}
.hljs-attr,.hljs-variable,.hljs-template-variable,.hljs-property,.hljs-params{color:#e6c07b}
.hljs-meta,.hljs-meta .hljs-string{color:#89ddff}
.hljs-tag,.hljs-name,.hljs-selector-id,.hljs-selector-class{color:#ff9e7a}
.hljs-deletion{color:#ff7b72}.hljs-emphasis{font-style:italic}.hljs-strong{font-weight:700}
.hljs-link{color:var(--sky)}.hljs-punctuation,.hljs-operator{color:#a9b4c6}
`;

export const VIEWER_JS = `(()=>{
const $=(s,r=document)=>r.querySelector(s),$$=(s,r=document)=>[...r.querySelectorAll(s)];
// The Worker never receives URL fragments. Keep the heading or line number
// on the explicit retry of the same path, never on the list restart.
const retry=$('.selection-actions a.primary');
if(retry&&location.hash)retry.hash=location.hash;
const now=Date.now();
const rel=t=>{const s=(now-t)/1e3;if(s<0)return null;const u=[[60,'second'],[60,'minute'],[24,'hour'],[30,'day']];let v=s;for(const[k,n]of u){if(v<k)return Math.max(1,Math.floor(v))+' '+n+(Math.floor(v)===1?'':'s')+' ago';v/=k}return null};
for(const e of $$('time[data-rel]')){const r=rel(Date.parse(e.dateTime));if(r)e.textContent=r}
for(const b of $$('[data-copy]'))b.addEventListener('click',async()=>{const t=b.dataset.copy||b.parentElement.querySelector('code,input')?.[b.parentElement.querySelector('input')?'value':'innerText']||'';try{await navigator.clipboard.writeText(t);if(b.dataset.done)return;b.dataset.done='1';const o=b.innerHTML;b.textContent='Copied';setTimeout(()=>{b.innerHTML=o;delete b.dataset.done},1200)}catch{}});
for(const v of $$('[data-view]'))v.addEventListener('click',e=>{e.preventDefault();const box=v.closest('.box');for(const a of $$('[data-view]',box))a.toggleAttribute('aria-current',a===v);for(const p of $$('[data-pane]',box))p.hidden=p.dataset.pane!==v.dataset.view});
const code=$('table.code');
if(code){
  const reader=code.closest('[data-windows]');
  const spans=reader?JSON.parse(reader.dataset.windows):null;
  const source=$('dialog.finder')?.dataset.source;
  const total=spans?spans.at(-1)[0]-1:code.rows.length;
  const notice=reader&&$('[data-notice]',reader);
  let current=0,anchor=0,active;
  const number=n=>n.toLocaleString('en-US');
  const update=()=>{
    if(!reader)return;
    $('[data-prev]',reader).disabled=current===0;
    $('[data-next]',reader).disabled=current+2===spans.length;
    $('[data-range]',reader).textContent='Lines '+number(spans[current][0])+'–'+number(spans[current+1][0]-1)+' of '+number(total);
  };
  // The generator cut these byte ranges on line boundaries. Decode no more
  // than one window and never interpret file contents as HTML.
  const load=async(index,signal)=>{
    const [first,start]=spans[index], [next,end]=spans[index+1];
    const limit=Number(reader.dataset.limit);
    if(end-start>limit&&next===first+1)return ['Line too long to display. Open Raw to read it.'];
    if(!source||end<=start||end-start>limit)throw Error();
    const res=await fetch(reader.dataset.raw+'?fg_source='+encodeURIComponent(source),{
      headers:{Range:'bytes='+start+'-'+(end-1)},signal,cache:'no-store',redirect:'error',mode:'same-origin'
    });
    if(res.status!==206||res.headers.get('x-frankengit-source')!==source||
       res.headers.get('content-range')!=='bytes '+start+'-'+(end-1)+'/'+spans.at(-1)[1]){
      await res.body?.cancel();
      if(res.status===409)return null;
      throw Error();
    }
    const bytes=await res.arrayBuffer();
    if(bytes.byteLength!==end-start)throw Error();
    // Only a BOM at byte zero is the file signature.
    const text=new TextDecoder('utf-8',{ignoreBOM:start!==0}).decode(bytes).replaceAll('\\r\\n','\\n');
    const lines=(text.endsWith('\\n')?text.slice(0,-1):text).split('\\n');
    if(lines.length!==next-first)throw Error();
    return lines;
  };
  const selection=()=>{
    const m=location.hash.match(/^#L([1-9]\\d*)(?:-L?([1-9]\\d*))?$/);
    if(!m)return [0,0];
    const a=+m[1],b=+(m[2]||a);
    return a>b?[b,a]:[a,b];
  };
  const show=async(scroll=true,focus)=>{
    active?.abort();
    if(notice)notice.replaceChildren();
    const [a,b]=selection();
    if(a)$('[data-view=code]')?.click();
    const target=focus??a;
    if(reader&&a>total){notice.textContent='This file ends at line '+number(total)+'.';return}
    if(reader){
      let lo=0,hi=spans.length-1;
      while(lo+1<hi){const mid=(lo+hi)>>1;if(spans[mid][0]<=target)lo=mid;else hi=mid}
      if(lo!==current){
        active=new AbortController();
        const {signal}=active;
        notice.textContent='Loading lines…';
        try{
          const lines=await load(lo,signal);
          if(signal.aborted)return;
          if(!lines){
            const latest=new URL(location.href);latest.search='';
            const link=document.createElement('a');
            link.href=latest.href;link.textContent='Open latest file';
            // A direct, unpinned fragment can already have this exact URL.
            if(!location.search)link.addEventListener('click',e=>{e.preventDefault();location.reload()});
            notice.textContent='The repository changed. ';notice.append(link);return;
          }
          const body=document.createElement('tbody');
          lines.forEach((text,i)=>{
            const n=spans[lo][0]+i;
            const row=body.insertRow();row.id='L'+n;
            const link=document.createElement('a');
            link.href='#L'+n;link.dataset.n=n;link.textContent=n;
            const label=row.insertCell();label.className='ln';label.append(link);
            const cell=row.insertCell();cell.className='lc';cell.textContent=text||' ';
          });
          code.tBodies[0].replaceWith(body);
          code.parentElement.scrollLeft=0;
          current=lo;update();notice.replaceChildren();
        }catch{
          if(signal.aborted)return;
          const retry=document.createElement('button');
          retry.type='button';retry.className='btn small';retry.textContent='Retry';
          retry.addEventListener('click',()=>show(scroll,focus));
          notice.textContent='Could not load those lines. ';notice.append(retry);return;
        }
      }
    }
    const start=spans?spans[current][0]:1;
    for(let i=0;i<code.rows.length;i++)code.rows[i].classList.toggle('hl',start+i>=a&&start+i<=b);
    if(scroll&&target)code.rows[target-start]?.scrollIntoView({block:'center'});
  };
  const select=(a,b,scroll,focus)=>{
    const url=new URL(location.href);
    if(reader&&source)url.searchParams.set('fg_source',source);
    url.hash='L'+a+(b>a?'-L'+b:'');
    history.replaceState(null,'',url);show(scroll,focus);
  };
  code.addEventListener('click',e=>{
    const link=e.target.closest('.ln a');if(!link)return;
    e.preventDefault();
    const n=+link.dataset.n;
    if(e.shiftKey&&anchor)select(Math.min(anchor,n),Math.max(anchor,n),false,n);
    else{anchor=n;select(n,n,false)}
  });
  if(reader){
    const input=$('[data-line]',reader);
    const go=()=>{if(input.reportValidity()){const n=input.valueAsNumber;select(n,n,true)}};
    const step=index=>{
      const n=spans[index][0], [a,b]=selection();
      if(b>a&&b>=n&&a<spans[index+1][0])select(a,b,true,Math.max(a,n));
      else select(n,n,true);
    };
    $('[data-prev]',reader).addEventListener('click',()=>step(current-1));
    $('[data-next]',reader).addEventListener('click',()=>step(current+1));
    $('[data-go]',reader).addEventListener('click',go);
    input.addEventListener('keydown',e=>{if(e.key==='Enter')go()});
    addEventListener('pagehide',()=>active?.abort());
    addEventListener('pageshow',e=>{if(e.persisted)show()});
    update();
  }
  addEventListener('hashchange',()=>show());show();
}
const dlg=$('dialog.finder');
if(dlg){const input=$('input',dlg),list=$('ol',dlg),{base,branch,source}=dlg.dataset;
const pin='?fg_source='+encodeURIComponent(source);
// The Worker can answer an older asset URL with this script. Install the
// controls next to the existing list so earlier HTML also supports paging.
list.insertAdjacentHTML('afterend','<div class="finder-pages" hidden><button class="btn small" type="button" data-prev>Previous</button><span role="status"></span><button class="btn small" type="button" data-next>Next</button></div>');
const prev=$('[data-prev]',dlg),next=$('[data-next]',dlg),pages=$('.finder-pages',dlg);
const size=60;
let active,files=null,results=[],sel=0,fragment='',query='';
const label=p=>typeof p==='string'?p:p.label;
const url=p=>base+(typeof p==='string'?'/blob/':'/blob-hex/')+encodeURIComponent(branch)+'/'+
  (typeof p==='string'?p.split('/').map(encodeURIComponent).join('/'):encodeURIComponent(p.hex))+pin+fragment;
const score=(path,q)=>{
  const lower=path.toLowerCase();
  let at=0,points=0;
  for(const ch of q){
    const i=lower.indexOf(ch,at);
    if(i<0)return -1;
    points+=at>0&&i===at?3:1;
    if(i===0||'/_-.'.includes(lower[i-1]))points+=2;
    at=i+ch.length;
  }
  return Math.max(0,points*100-path.length);
};
// A real Git path may contain a colon, hash, percent sign or whitespace.
// Recognize a line suffix only after checking the complete spelling.
const search=()=>{
  if(!files)return;
  let path=input.value;
  fragment='';
  const exists=name=>files.some(file=>label(file)===name);
  const line=path.match(/^(.+)(?::([1-9]\\d{0,7})|#L([1-9]\\d{0,7})(?:-L?([1-9]\\d{0,7}))?)$/);
  if(line&&!exists(path)){
    if(exists(line[1])){
      path=line[1];
      fragment='#L'+(line[2]||line[3])+(line[4]?'-L'+line[4]:'');
    }else if(line[2]){
      // In path:line:column prefer a real path:line filename. Otherwise
      // the viewer can locate the line but has no column selection.
      const diagnostic=line[1].match(/^(.+):([1-9]\\d{0,7})$/);
      if(diagnostic&&exists(diagnostic[1])){
        path=diagnostic[1];fragment='#L'+diagnostic[2];
      }
    }
  }
  query=path.toLowerCase().replace(/\\s+/g,'');
  if(!path)results=files;
  else{
    const ranked=[];
    for(const file of files){
      const name=label(file);
      const exact=name===path?(typeof file==='string'?2:1):0;
      if(fragment&&!exact)continue;
      const points=exact?0:score(name,query);
      if(points>=0)ranked.push({file,exact,points});
    }
    // Stable ties retain the generator's native path order.
    ranked.sort((a,b)=>b.exact-a.exact||b.points-a.points);
    results=ranked.map(r=>r.file);
  }
  sel=0;
  render();
};
const highlight=(node,path)=>{
  if(!query){node.textContent=path;return}
  let at=0,text='';
  for(const ch of path){
    const lower=ch.toLowerCase();
    if(at<query.length&&query.startsWith(lower,at)){
      const mark=document.createElement('mark');
      mark.textContent=ch;
      node.append(text,mark);text='';at+=lower.length;
    }else text+=ch;
  }
  node.append(text);
};
const pageStart=i=>i-i%size;
const select=()=>{
  const link=list.children[sel%size].firstElementChild;
  link.setAttribute('aria-selected','true');
  input.setAttribute('aria-activedescendant',link.id);
  link.scrollIntoView({block:'nearest'});
};
const render=()=>{
  const start=pageStart(sel),end=Math.min(start+size,results.length);
  pages.hidden=results.length<=size;
  prev.disabled=start===0;
  next.disabled=end===results.length;
  $('[role=status]',pages).textContent=results.length?(start+1)+'–'+end+' of '+results.length:'';
  list.replaceChildren();
  list.scrollTop=0;
  if(!results.length){
    input.removeAttribute('aria-activedescendant');
    const note=document.createElement('li');
    note.className='note';note.textContent='No matching files';list.append(note);return;
  }
  const rows=document.createDocumentFragment();
  for(let i=start;i<end;i++){
    const file=results[i],row=document.createElement('li'),link=document.createElement('a');
    row.setAttribute('role','presentation');
    link.id='finder:option:'+i;
    link.setAttribute('role','option');
    link.setAttribute('aria-selected','false');
    link.setAttribute('aria-posinset',i+1);
    link.setAttribute('aria-setsize',results.length);
    link.href=url(file);link.tabIndex=-1;
    if(typeof file!=='string'){
      const badge=document.createElement('span');
      badge.className='badge';badge.textContent='bytes';link.append(badge);
    }
    const name=document.createElement('span');
    name.className='filename';highlight(name,label(file));link.append(name);
    if(fragment)link.append(' '+fragment);
    row.append(link);rows.append(row);
  }
  list.append(rows);select();
};
const move=i=>{
  if(!results.length)return;
  const old=sel;
  sel=Math.max(0,Math.min(i,results.length-1));
  if(pageStart(old)!==pageStart(sel))render();
  else{
    list.children[old%size].firstElementChild.setAttribute('aria-selected','false');
    select();
  }
};
const clear=()=>{
  active?.abort();files=null;results=[];sel=0;fragment='';pages.hidden=true;
  input.removeAttribute('aria-activedescendant');list.replaceChildren();
};
const load=async()=>{
  clear();
  active=new AbortController();
  const {signal}=active;
  const note=document.createElement('li');
  note.className='note';note.setAttribute('role','status');note.textContent='Loading files…';list.append(note);
  input.focus();
  try{
    const res=await fetch(base+'/_files.json'+pin,{signal,cache:'no-store',redirect:'error'});
    if(signal.aborted)return;
    if(res.status===409||(res.ok&&res.headers.get('x-frankengit-source')!==source)){
      const link=document.createElement('a');
      link.href=base+'/';link.className='btn primary';link.textContent='Browse latest files';
      note.textContent='The repository changed.';note.append(document.createElement('br'),link);
      return;
    }
    if(!res.ok)throw Error();
    const rows=await res.json();
    if(signal.aborted)return;
    if(!Array.isArray(rows)||!rows.every(p=>typeof p==='string'||(typeof p?.label==='string'&&typeof p.hex==='string')))throw Error();
    files=rows;search();
  }catch{
    if(signal.aborted)return;
    files=null;results=[];
    const retry=document.createElement('button');
    retry.className='btn primary';retry.textContent='Retry';retry.addEventListener('click',load);
    note.textContent='Could not load the file list.';note.append(document.createElement('br'),retry);
  }
};
const open=()=>{if(!dlg.open){dlg.showModal();input.value='';load()}};
dlg.addEventListener('close',()=>{if(!dlg.open)clear()});
addEventListener('pagehide',()=>{if(dlg.open)dlg.close();clear()});
for(const b of $$('[data-finder]'))b.addEventListener('click',open);
addEventListener('keydown',e=>{const t=e.target;if(t.closest&&t.closest('input,textarea,select,[contenteditable]'))return;if(e.metaKey||e.ctrlKey||e.altKey)return;if(e.key==='t'||e.key==='/'){e.preventDefault();open()}});
input.addEventListener('input',search);
// A page button can disable itself on the last click. Keep Enter and
// subsequent typing on the newly selected result.
const turn=delta=>{move(pageStart(sel)+delta);input.focus({preventScroll:true})};
prev.addEventListener('click',()=>turn(-size));
next.addEventListener('click',()=>turn(size));
list.addEventListener('click',e=>{
  if(e.target.closest('a')&&!e.ctrlKey&&!e.metaKey&&!e.shiftKey&&!e.altKey)dlg.close();
});
input.addEventListener('keydown',e=>{
  if(!results.length||e.isComposing)return;
  switch(e.key){
    case 'ArrowDown':move(sel+1);break;
    case 'ArrowUp':move(sel-1);break;
    case 'PageDown':move(sel+size);break;
    case 'PageUp':move(sel-size);break;
    case 'Enter':list.children[sel%size].firstElementChild.click();break;
    default:return;
  }
  e.preventDefault();
});
dlg.addEventListener('click',e=>{if(e.target===dlg)dlg.close()})}
if(!(HTMLScriptElement.supports&&HTMLScriptElement.supports('speculationrules'))){const done=new Set();const warm=e=>{const a=e.target.closest&&e.target.closest('a[href^="/forge/"]');if(!a||done.has(a.href)||a.origin!==location.origin||/\\.git\\/|\\/raw\\//.test(a.pathname))return;done.add(a.href);const l=document.createElement('link');l.rel='prefetch';l.href=a.href;document.head.append(l)};addEventListener('pointerover',warm,{passive:true});addEventListener('touchstart',warm,{passive:true})}
})();`;

/**
 * Prerender a generated page once the pointer rests on a link to it (Chromium; others get the
 * prefetch in VIEWER_JS). Served at RULES_PATH and named by a Speculation-Rules response header,
 * so the pages carry no inline script. The live proxy (*.git) and raw blobs are never prerendered.
 */
export const SPECULATION_RULES = JSON.stringify({
  prerender: [
    {
      source: "document",
      where: { and: [{ href_matches: "/forge/*" }, { not: { href_matches: "/forge/*.git/*" } }, { not: { href_matches: "/forge/*/raw/*" } }] },
      eagerness: "moderate",
    },
  ],
});

export const CSS_PATH = `/forge/_v/${fnv(VIEWER_CSS)}.css`;
export const RULES_PATH = `/forge/_v/${fnv(SPECULATION_RULES)}.json`;
export const JS_PATH = `/forge/_v/${fnv(VIEWER_JS)}.js`;

const TABS: [Tab, string, keyof typeof ICON, string][] = [
  ["code", "Code", "code", ""],
  ["commits", "Commits", "commit", "commits/"],
  ["branches", "Branches", "branch", "branches/"],
  ["tags", "Tags", "tag", "tags/"],
  ["issues", "Issues", "issue", "issues/"],
  ["pulls", "Pull requests", "pull", "pulls/"],
];

function tabCount(tab: Tab, c: Chrome["counts"]) {
  switch (tab) {
    case "commits":
      return c.commits;
    case "branches":
      return c.branches;
    case "tags":
      return c.tags;
    case "issues":
      return c.issuesOpen;
    case "pulls":
      return c.pullsOpen;
    default:
      return undefined;
  }
}

// Keep selection links usable as ordinary URLs in a stored fragment. Bind only
// these renderer-owned links when the Worker knows which frame selected it.
// A discussion edit can then reuse every unchanged directory, even without JS.
export function selectionHref(path: string) {
  return `href="${esc(path)}" data-fg-select`;
}

function bindSelections(fragment: string, base: string, source: string) {
  if (!fragment.includes(" data-fg-select")) return fragment;
  return fragment.replace(/ href="([^"]+)" data-fg-select(?=[ >])/g, (match, href: string) => {
    if (!href.startsWith(base + "/")) return match;
    // Insert the query before a document fragment. The # in an escaped
    // apostrophe (&#39;) is part of the path. A literal & is escaped by esc.
    const hash = href.search(/(?<!&)#/);
    const path = hash < 0 ? href : href.slice(0, hash);
    const anchor = hash < 0 ? "" : href.slice(hash);
    const query = path.indexOf("?");
    if (query >= 0) {
      const search = path.slice(query);
      // Pager arguments are serialized by URLSearchParams, then HTML escaped.
      if (search !== "?state=closed" && !/^\?(?:state=closed&amp;)?page=[1-9][0-9]{0,5}$/.test(search)) return match;
    }
    return ` href="${path}${query < 0 ? "?" : "&amp;"}fg_source=${source}${anchor}"`;
  });
}

/** The complete page around one generated fragment. */
export function page(o: { chrome: DisplayFrame; title: string; tab: Tab; fragment: string; description?: string }) {
  const c = o.chrome;
  const base = `/forge/${c.slug}`;
  const repo = `${c.owner}/${c.name}`;
  const title = o.title.startsWith(repo) ? o.title : `${o.title} · ${repo}`;
  const desc = o.description ?? c.description;
  const pin = `?fg_source=${c.source}`;
  const tabs = TABS.map(([tab, label, icon, href]) => {
    const count = tabCount(tab, c.counts);
    return `<a href="${base}/${href}${pin}"${tab === o.tab ? ' aria-current="page"' : ""}>${ICON[icon]}${label}${count !== undefined ? ` <span class="count">${n(count)}</span>` : ""}</a>`;
  }).join("");
  const clone = c.cloneUrl && c.tip
    ? `<details class="clone"><summary class="btn primary">${ICON.code}Clone</summary><div class="pop"><p>Clone the latest snapshot over HTTPS from FrankenGit's own server:</p><div class="field"><input readonly value="git clone --depth 1 ${esc(c.cloneUrl)}" aria-label="Clone command"><button type="button" data-copy="git clone --depth 1 ${esc(c.cloneUrl)}" aria-label="Copy clone command">${ICON.copy}</button></div></div></details>`
    : "";
  const live = c.liveUi ? `<a class="btn" href="${esc(c.liveUi)}">${ICON.shield}fg serve-http UI</a>` : "";
  const at = c.tip === null ? `${esc(c.branch)} has no commits yet`
    : `${esc(c.branch)} at <a href="${base}/commit/${c.tip}${pin}"><code>${c.tip.slice(0, 10)}</code></a>`;
  return `<!doctype html><html lang="en" class="dark"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>${esc(title)}</title><meta name="description" content="${esc(desc)}"><meta name="theme-color" content="#05070b"><meta property="og:title" content="${esc(title)}"><meta property="og:description" content="${esc(desc)}"><meta property="og:site_name" content="FrankenGit"><link rel="icon" href="/icon.svg" type="image/svg+xml"><link rel="preload" href="/fonts/inter-latin.woff2" as="font" type="font/woff2" crossorigin><link rel="stylesheet" href="${CSS_PATH}"><script src="${JS_PATH}" defer></script></head><body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><div class="wrap"><a class="brand" href="/"><img src="/icon.svg" alt="" width="24" height="24"><span>FrankenGit</span></a><nav class="crumbs" aria-label="Location"><span class="sep">/</span><a href="/forge/">Forge</a><span class="sep">/</span><b><a href="${base}/" title="Open the latest repository view" style="color:inherit">${esc(c.name)}</a></b></nav><span class="grow"></span>${c.tip ? `<button type="button" class="finder-btn" data-finder aria-label="Go to file">${ICON.search}<span>Go to file</span><kbd>t</kbd></button>` : ""}</div></header>
<div class="repohead"><div class="wrap"><div class="repotitle"><h1>${ICON.repo}<a href="${base}/${pin}">${esc(c.owner)}</a><span>/</span><strong><a href="${base}/${pin}">${esc(c.name)}</a></strong></h1><span class="pill live" title="Served from FrankenGit's own forge (fg serve-http)"><i></i>FrankenGit forge</span><div class="repoactions">${live}${clone}</div></div>${c.description ? `<p class="repodesc">${esc(c.description)}</p>` : ""}<nav class="tabs" aria-label="Repository">${tabs}</nav></div></div>
<main id="main"><div class="wrap">${bindSelections(o.fragment, base, c.source)}</div></main>
<footer><div class="wrap"><span>Rendered from the refs FrankenGit's <code>fg serve-http</code> advertised at ${esc(c.generatedAt.replace("T", " ").replace(/\.\d+Z$/, " UTC"))}, ${at}.${c.upstream ? ` Migrated from <a href="${esc(c.upstream)}" rel="nofollow noopener">GitHub</a>; imported authors and dates are attribution text.` : ""}</span><span class="grow"></span><a href="/forge/">All repositories</a><a href="/">FrankenGit</a></div></footer>
${c.tip ? `<dialog class="finder" data-base="${base}" data-branch="${esc(c.branch)}" data-source="${c.source}" aria-label="Go to file">
<label>${ICON.search}<input type="text" placeholder="File name or path:line" autocomplete="off" spellcheck="false" aria-label="File name or path and line" role="combobox" aria-expanded="true" aria-controls="finder:files" aria-autocomplete="list"></label>
<ol id="finder:files" role="listbox" aria-label="Matching files"></ol>
<div class="hint"><span>↑↓ to move</span><span>↵ to open</span><span>esc to close</span></div></dialog>` : ""}
</body></html>`;
}
