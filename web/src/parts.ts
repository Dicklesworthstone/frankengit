import { escape } from "./layout";

/** The small tag on a figure: what kind of thing it is, so nothing on the page passes for more than it is. */
export type Kind = "live" | "model" | "example" | "recorded" | "registry";
const KIND: Record<Kind, string> = {
  live: "Live",
  model: "Interactive model",
  example: "Worked example",
  recorded: "Recorded run",
  registry: "From the repository",
};

/**
 * Where a figure's content comes from. A model runs a small TypeScript model of the rules in
 * the page; recorded and registry figures were read from the real binary or the checked-in
 * repository when the site was built.
 */
export type Source = "model" | "browser" | "fg" | "readme" | "reality" | "docs" | "cargo" | "code" | "registries" | "neg" | "forge";
const SOURCE: Record<Source, [string, string]> = {
  model: ["page model", "an animation of the protocol written for this page, in TypeScript"],
  browser: ["Web Crypto", "computed by your browser's own SHA-1 and SHA-256, using Git's object framing"],
  fg: ["fg binary", "recorded from a run of the real fg binary when this site was built"],
  readme: ["README", "quoted from the README's dated, revision-bound evidence"],
  reality: ["reality check", "read from docs/REALITY_CHECK_AND_BRIDGE_PLAN.md when this site was built"],
  docs: ["docs/", "read from the project's documentation when this site was built"],
  cargo: ["Cargo.lock", "read from the workspace Cargo.lock and crate roots when this site was built"],
  code: ["Rust source", "read from the project's Rust source when this site was built"],
  registries: ["registries/", "read from the project's machine-checked registries when this site was built"],
  neg: ["negative evidence", "read from registries/negative_evidence.tsv when this site was built"],
  forge: ["fg serve-http", "served live by FrankenGit's own HTTP server"],
};

export const icon = (name: keyof typeof ICONS) =>
  `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name]}</svg>`;
export const ICONS = {
  down: '<path d="M12 5v14M6 13l6 6 6-6"/>',
  right: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  out: '<path d="M8 6h10v10M18 6 6 18"/>',
  play: '<path d="M8 5.5v13l10.5-6.5z"/>',
  pause: '<path d="M9 5v14M15 5v14"/>',
  redo: '<path d="M4 12a8 8 0 1 0 2.6-5.9M4 4v5h5"/>',
  menu: '<path d="M4 8h16M4 16h16"/>',
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  cross: '<path d="M6 6l12 12M18 6 6 18"/>',
  star: '<path d="m12 3.6 2.6 5.3 5.8.8-4.2 4.1 1 5.8-5.2-2.7-5.2 2.7 1-5.8-4.2-4.1 5.8-.8z"/>',
  branch: '<circle cx="6" cy="6" r="2.2"/><circle cx="6" cy="18" r="2.2"/><circle cx="18" cy="8" r="2.2"/><path d="M6 8.2v7.6M18 10.2c0 4-3 5.3-9.8 6.2"/>',
  head: '<circle cx="12" cy="12" r="3.2"/><path d="M12 3v5.8M12 15.2V21M3 12h5.8M15.2 12H21"/>',
  retry: '<path d="M20 11a8 8 0 1 0-2.4 5.7M20 4v7h-7"/>',
  git: '<path d="m12 3 9 9-9 9-9-9z"/><circle cx="12" cy="8.5" r="1.3"/><circle cx="12" cy="15.5" r="1.3"/><path d="M12 9.8v4.4M13 9.5l2.6 2.5"/>',
  agent: '<rect x="5" y="7" width="14" height="11" rx="3"/><path d="M12 3v4M9.5 12h.01M14.5 12h.01M9 15h6"/>',
  proof: '<path d="M12 3 4 6v6c0 4.5 3.4 8 8 9 4.6-1 8-4.5 8-9V6z"/><path d="m8.8 12.2 2.2 2.2 4.4-4.6"/>',
  clock: '<circle cx="12" cy="12" r="8"/><path d="M12 7v5l3 2"/>',
  gauge: '<path d="M4 16a8 8 0 1 1 16 0"/><path d="m12 16 4-5"/><path d="M4 20h16"/>',
  lock: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
  terminal: '<rect x="3" y="4.5" width="18" height="15" rx="2.5"/><path d="m7 9.5 3 2.5-3 2.5M12.5 15H17"/>',
  globe: '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.6 2.6 2.6 14.4 0 17M12 3.5c-2.6 2.6-2.6 14.4 0 17"/>',
  file: '<path d="M6 3h9l4 4v14H6zM15 3v4h4M9 12h7M9 16h7"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.6-3.6"/>',
  copy: '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V5a1 1 0 0 0-1-1H5a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h3"/>',
} as const;

/** A heading with one phrase picked out: `One write *decides*.` */
export const title = (s: string) => escape(s).replace(/\*(.+?)\*/g, '<em class="g">$1</em>');

/** Inline copy: `code`, **bold** and [links](url). The text is ours, and is escaped all the same. */
export const copy = (s: string) =>
  escape(s)
    .replace(/`(.+?)`/g, "<code>$1</code>")
    .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    .replace(/\[(.+?)\]\((.+?)\)/g, (_, text, to) => `<a class="txt" href="${to}">${text}</a>`);

export interface Chapter {
  id: string;
  number: string;
  label: string;
  short: string;
  icon: keyof typeof ICONS;
  colour: string;
  title: string;
  thesis: string;
  sections: [id: string, label: string][];
  /** One plain sentence for search results and link previews of the chapter's own page, `/<id>/`. */
  blurb: string;
}

export const chapterOpen = (c: Chapter) => `
<div class="chapter" data-chapter="${c.id}" style="--chapter:${c.colour}">
<section class="opener" aria-labelledby="${c.id}-title"><div class="wrap" id="${c.id}" data-num="${c.number}"><div class="reveal">
<p class="kick"><span class="joint on" aria-hidden="true"></span><span class="num">${c.number}</span>${escape(c.label)}</p>
<h2 class="d2" id="${c.id}-title">${title(c.title)}</h2><p class="lede">${copy(c.thesis)}</p>
<ul class="opener-index">${c.sections.map(([id, label]) => `<li><a href="#${id}">${escape(label)}</a></li>`).join("")}</ul>
<p class="opener-link"><a href="/${c.id}/" title="A link to this chapter, with its own preview card">frankengit.com/${c.id}/</a></p></div></div></section>`;
export const chapterClose = "</div>";

export function section(o: {
  id: string;
  eyebrow: string;
  title: string;
  kicker?: string;
  /** A link into the docs, plan or README: what the link says, and where it goes. */
  more?: [text: string, href: string];
  body: string;
  layout?: "wide" | "split";
}) {
  const head = `<p class="kick small"><span class="joint on" aria-hidden="true"></span>${escape(o.eyebrow)}</p><h3 class="d3" id="${o.id}-title">${title(o.title)}</h3>`;
  const more = o.more ? `<a class="more" href="${o.more[1]}">${escape(o.more[0])}${icon("right")}</a>` : "";
  const kicker = o.kicker ? `<p class="kicker">${copy(o.kicker)}</p>` : "";
  return o.layout === "split"
    ? `<section class="sec split" id="${o.id}" aria-labelledby="${o.id}-title"><div class="wrap split-grid"><div class="sec-head reveal">${head}${kicker}${more}</div><div class="sec-body">${o.body}</div></div></section>`
    : `<section class="sec" id="${o.id}" aria-labelledby="${o.id}-title"><div class="wrap"><div class="sec-head wide reveal"><div>${head}${kicker}</div>${more}</div><div class="sec-body">${o.body}</div></div></section>`;
}

/** A figure: one line that says what to do with it, the thing itself, where its content comes from, and a footnote where one helps. */
export function figure(o: {
  name: string;
  todo: string;
  /** The FrankenGit crate(s) this figure runs in the reader's browser, compiled to WebAssembly. */
  engine?: string;
  kind?: Kind;
  source?: Source[];
  note?: string;
  body: string;
  className?: string;
  /** Height kept free until the script has drawn it: phone, tablet, desktop. */
  room?: [number, number, number];
}) {
  const room = o.room ? ` style="--hp:${o.room[0]}px;--ht:${o.room[1]}px;--hd:${o.room[2]}px"` : "";
  const sources = (o.source ?? [])
    .map((s) => `<span class="src" title="${escape(SOURCE[s][1])}"><i></i>${escape(SOURCE[s][0])}</span>`)
    .join("");
  const engine = o.engine ? engineBadge(o.engine) : "";
  return `<figure class="fig reveal ${o.engine ? "runs" : ""} ${o.className ?? ""}" id="fig-${o.name}" data-fig="${o.name}">
<header class="fig-head"><p class="todo">${copy(o.todo)}</p><div class="fig-tags">${sources}${engine}${o.kind ? `<span class="tagged ${o.kind}">${KIND[o.kind]}</span>` : ""}</div></header>
<div class="fig-body"${room}>${o.body}</div>${o.note ? `
<figcaption class="fig-foot">${copy(o.note)}</figcaption>` : ""}</figure>`;
}

/**
 * Names the crate a figure is running, in the reader's browser. The figure's script writes the
 * engine's measured run time into [data-ms] after each call (see `stamp` in figures/lib.ts).
 */
export const engineBadge = (crate: string) =>
  `<span class="eng" data-eng title="FrankenGit’s own Rust (${escape(crate)}), compiled to WebAssembly and running in your browser"><i aria-hidden="true"></i><b>${escape(crate)}</b><span>in this tab</span><em data-ms aria-live="polite"></em></span>`;

/** A static panel that is not a figure: the same frame, no script. */
export const panel = (body: string, className = "") => `<div class="panel reveal ${className}">${body}</div>`;

export const seg = (name: string, label: string, options: [value: string, text: string][], on: string) =>
  `<div class="seg" role="group" aria-label="${escape(label)}" data-seg="${name}">${options
    .map(([v, text]) => `<button type="button" data-v="${v}" aria-pressed="${v === on}">${escape(text)}</button>`)
    .join("")}</div>`;

export const toggle = (name: string, label: string, on = false) =>
  `<button type="button" class="toggle" data-toggle="${name}" aria-pressed="${on}"><i></i>${escape(label)}</button>`;

/** Embeds data for a figure's script in its markup, so the figure needs no second request. */
export const embed = (name: string, data: unknown) =>
  `<script type="application/json" data-embed="${name}">${JSON.stringify(data).replaceAll("<", "\\u003c")}</script>`;

/** A status chip, in the reality check's own vocabulary. */
export const status = (kind: string, text?: string) => `<span class="status ${escape(kind.toLowerCase().replace(/[^a-z]+/g, "-"))}">${escape(text ?? kind)}</span>`;

/** A code block with a copy button. Lines starting with `#` are comments. */
export function terminal(label: string, lines: string[]) {
  const body = lines
    .map((l) => (l.startsWith("#") ? `<span class="c">${escape(l)}</span>` : l.startsWith("$ ") ? `<span class="p">$</span> ${escape(l.slice(2))}` : escape(l)))
    .join("\n");
  const text = lines.filter((l) => !l.startsWith("#")).map((l) => l.replace(/^\$ /, "")).join("\n");
  return `<div class="term"><div class="term-bar"><span class="dots" aria-hidden="true"><i></i><i></i><i></i></span><span class="term-label">${escape(label)}</span><button type="button" class="copy" data-copy="${escape(text)}" aria-label="Copy commands">${icon("copy")}<span>Copy</span></button></div><pre><code>${body}</code></pre></div>`;
}

const ONES = "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen".split(" ");
const TENS = "twenty thirty forty fifty sixty seventy eighty ninety".split(" ");
export function spell(n: number, capital = false) {
  const s = n < 20 ? ONES[n]! : n < 100 ? `${TENS[Math.floor(n / 10) - 2]}${n % 10 ? `-${ONES[n % 10]}` : ""}` : String(n);
  return capital ? s[0]!.toUpperCase() + s.slice(1) : s;
}
export const grouped = (n: number) => n.toLocaleString("en-US");
